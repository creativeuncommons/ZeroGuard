use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use zeroguard::conformance::{
    base64url_encode_nopad, canonicalize_existing_principal, ceil_micro_usd, evaluate_approval,
    evaluate_approval_raw, evaluate_claim_policy_for_domain, evaluate_token_validation,
    evaluate_token_validation_raw, evaluate_tool_ladder, format_jcs_float, hmac_sha256,
    jcs_dumps_raw, jcs_dumps_strict, jcs_dumps_value, jcs_sha256_raw, jcs_sha256_value,
    parse_json_strict, parse_delegated_scp, sha256_hex, verify_approval_envelope,
    verify_approval_envelope_raw, GroupsState, TokenValidationProfile, ToolLadderInput,
    TrustDomain, APPROVAL_MAC_DOMAIN, MAX_JSON_BYTES,
};

fn load_vectors() -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest_dir.join("../../../tests/conformance_vectors/v2_core_vectors.json"),
        manifest_dir.join("../../EcosystemConvergenceSuite/tests/conformance_vectors/v2_core_vectors.json"),
        manifest_dir.join("tests/v2_core_vectors.json"),
    ];
    let path = candidates
        .iter()
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("v2_core_vectors.json not found in {:?}", candidates));
    let raw = fs::read_to_string(path).expect("failed to read v2_core_vectors.json");
    serde_json::from_str(&raw).expect("failed to parse v2_core_vectors.json")
}

#[test]
fn test_jcs_valid_and_reject_vectors() {
    let v = load_vectors();
    for case in v["jcs_rfc8785"]["valid_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let canon = if let Some(raw_in) = case.get("raw_json").and_then(|x| x.as_str()) {
            // Use exact std::str::parse::<f64>() via parse_json_strict (serde_json without float_roundtrip can lose 1 ULP)
            parse_json_strict(raw_in)
                .and_then(|s| jcs_dumps_strict(&s))
                .unwrap_or_else(|e| panic!("{}: {:?}", id, e))
        } else {
            jcs_dumps_value(&case["input"]).unwrap_or_else(|e| panic!("{}: {:?}", id, e))
        };
        assert_eq!(canon, case["expected_canonical"].as_str().unwrap(), "canon mismatch on {}", id);
        let digest = sha256_hex(canon.as_bytes());
        assert_eq!(digest, case["expected_sha256"].as_str().unwrap(), "sha256 mismatch on {}", id);
    }
    for case in v["jcs_rfc8785"]["reject_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let raw = case["raw_json"].as_str().unwrap();
        let expected_err = case["expected_error"].as_str().unwrap();
        let err = parse_json_strict(raw)
            .and_then(|s| jcs_dumps_strict(&s))
            .expect_err(&format!("expected error on {}", id));
        assert_eq!(err.code, expected_err, "error code mismatch on {}", id);
    }
}

#[test]
fn test_micro_usd_pricing_vectors() {
    let v = load_vectors();
    for case in v["micro_usd_budget"]["pricing_ceil_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let tokens = case["tokens"].as_i64().unwrap();
        let price = case["price_per_1m_micro_usd"].as_i64().unwrap();
        let res = ceil_micro_usd(tokens, price);
        if let Some(err_code) = case.get("expected_error").and_then(|x| x.as_str()) {
            assert_eq!(res.unwrap_err(), err_code, "overflow mismatch on {}", id);
        } else {
            assert_eq!(res.unwrap(), case["expected_micro_usd"].as_i64().unwrap(), "price mismatch on {}", id);
        }
    }
}

#[test]
fn test_identity_token_and_claim_policy_vectors() {
    let v = load_vectors();
    let d = &v["identity_token_validation"]["defaults"];
    let now_s = d["now_s"].as_i64().unwrap();
    let skew_s = d["clock_skew_s"].as_i64().unwrap();

    for case in v["identity_token_validation"]["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let domain = case["token_domain"].as_str().unwrap();
        let (iss, aud, tid) = if domain == "internal_zeromcp" {
            (
                d["trusted_internal_iss"].as_str().unwrap(),
                d["trusted_internal_aud"].as_str().unwrap(),
                d["trusted_internal_tenant"].as_str().unwrap(),
            )
        } else {
            (
                d["trusted_external_iss"].as_str().unwrap(),
                d["trusted_external_aud"].as_str().unwrap(),
                d["trusted_tid"].as_str().unwrap(),
            )
        };
        let req_deleg = case
            .get("require_delegated_user")
            .and_then(|x| x.as_bool())
            .unwrap_or(domain == "external_idp");
        let req_oid = case
            .get("require_oid")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        let sup_crit_owned: Vec<String> = case
            .get("supported_crit")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(|i| i.as_str().unwrap().to_string()).collect())
            .unwrap_or_default();
        let sup_crit_refs: Vec<&str> = sup_crit_owned.iter().map(|s| s.as_str()).collect();
        let prof = TokenValidationProfile {
            token_domain: domain,
            now_s,
            clock_skew_s: skew_s,
            trusted_iss: iss,
            trusted_aud: aud,
            trusted_tenant: tid,
            expected_token_purpose: if domain == "internal_zeromcp" {
                Some("tool_dispatch")
            } else {
                None
            },
            require_delegated_user: req_deleg,
            require_oid: req_oid,
            pinned_algs: None,
            supported_crit: &sup_crit_refs,
        };
        let (dec, err) = evaluate_token_validation(
            &prof,
            &case["header"],
            &case["claims"],
            case["signature_valid"].as_bool().unwrap(),
        );
        assert_eq!(dec, case["expected_decision"].as_str().unwrap(), "decision mismatch on {}", id);
        assert_eq!(err, case.get("expected_error").and_then(|x| x.as_str()), "err mismatch on {}", id);
        // Exercise raw-JSON accept & reject paths on every shared token vector
        let raw_h = serde_json::to_string(&case["header"]).unwrap();
        let raw_c = serde_json::to_string(&case["claims"]).unwrap();
        let (rdec, rerr) = evaluate_token_validation_raw(
            &prof,
            &raw_h,
            &raw_c,
            case["signature_valid"].as_bool().unwrap(),
        );
        assert_eq!((rdec, rerr), (dec, err), "raw token parity mismatch on {}", id);
    }

    let str_vec = |val: &Value, k: &str| -> Vec<String> {
        match val.get(k) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|i| i.as_str().expect("vector list item must be a string").to_string())
                .collect(),
            Some(other) => panic!("vector field {} must be an array, got {}", k, other),
        }
    };
    for case in v["identity_claim_policy"]["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let td = match case.get("trust_domain").and_then(|x| x.as_str()).unwrap_or("external_idp") {
            "internal_zeromcp" => TrustDomain::InternalZerocmp,
            _ => TrustDomain::ExternalIdp,
        };
        let absent = case.get("absent_groups_means_empty").and_then(|x| x.as_bool()).unwrap_or(false);
        let (gs, dec, err) = evaluate_claim_policy_for_domain(
            &case["claims"],
            td,
            &str_vec(case, "required_scopes"),
            &str_vec(case, "required_roles"),
            &str_vec(case, "required_groups"),
            &str_vec(case, "denied_groups"),
            absent,
        );
        if let Some(egs) = case.get("expected_groups_state").and_then(|x| x.as_str()) {
            let gs_str = format!("{:?}", gs).to_ascii_uppercase();
            assert_eq!(gs_str, egs, "groups_state mismatch on {}", id);
        }
        assert_eq!(dec, case["expected_decision"].as_str().unwrap(), "decision mismatch on {}", id);
        assert_eq!(err, case.get("expected_error").and_then(|x| x.as_str()), "err mismatch on {}", id);
    }
}

#[test]
fn test_tool_registry_pin_and_ladder_vectors() {
    let v = load_vectors();
    let pin = &v["tool_registry_and_access_mode"]["pinning_case"];
    let canon = jcs_dumps_value(&pin["metadata"]).unwrap();
    assert_eq!(canon, pin["expected_canonical"].as_str().unwrap());
    assert_eq!(sha256_hex(canon.as_bytes()), pin["expected_metadata_sha256"].as_str().unwrap());

    let str_vec = |val: &Value, k: &str| -> Vec<String> {
        match val.get(k) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|i| i.as_str().expect("vector list item must be a string").to_string())
                .collect(),
            Some(other) => panic!("vector field {} must be an array, got {}", k, other),
        }
    };
    for case in v["tool_registry_and_access_mode"]["ladder_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let gs = case.get("groups_state").and_then(|x| x.as_str()).map(|s| {
            if s.eq_ignore_ascii_case("KNOWN") {
                GroupsState::Known
            } else {
                GroupsState::Unknown
            }
        });
        let inp = ToolLadderInput {
            tool_name: case["tool_name"].as_str().unwrap().to_string(),
            tool_version: case.get("tool_version").and_then(|x| x.as_str()).map(String::from),
            registered: case.get("registered").and_then(|x| x.as_bool()).unwrap_or(true),
            revoked: case.get("revoked").and_then(|x| x.as_bool()).unwrap_or(false),
            blocked_deprecated: case.get("blocked_deprecated").and_then(|x| x.as_bool()).unwrap_or(false),
            admin_access_mode: case.get("admin_access_mode").and_then(|x| x.as_str()).map(String::from),
            expected_sha256: case.get("expected_sha256").and_then(|x| x.as_str()).map(String::from),
            actual_sha256: case.get("actual_sha256").and_then(|x| x.as_str()).map(String::from),
            expected_artifact_sha256: case.get("expected_artifact_sha256").and_then(|x| x.as_str()).map(String::from),
            actual_artifact_sha256: case.get("actual_artifact_sha256").and_then(|x| x.as_str()).map(String::from),
            expected_server_identity: case.get("expected_server_identity").and_then(|x| x.as_str()).map(String::from),
            actual_server_identity: case.get("actual_server_identity").and_then(|x| x.as_str()).map(String::from),
            deny_tools: str_vec(case, "deny_tools"),
            deny_access_modes: str_vec(case, "deny_access_modes"),
            allow_tools: match case.get("allow_tools") {
                None | Some(Value::Null) => None,
                Some(Value::Array(a)) => Some(
                    a.iter()
                        .map(|i| i.as_str().expect("allow_tools item must be a string").to_string())
                        .collect(),
                ),
                Some(other) => panic!("allow_tools must be null or array, got {}", other),
            },
            required_scopes: str_vec(case, "required_scopes"),
            required_roles: str_vec(case, "required_roles"),
            required_groups: str_vec(case, "required_groups"),
            denied_groups: str_vec(case, "denied_groups"),
            caller_scopes: str_vec(case, "caller_scopes"),
            caller_roles: str_vec(case, "caller_roles"),
            caller_groups: str_vec(case, "caller_groups"),
            groups_state: gs,
            has_data_access_policy: case.get("has_data_access_policy").and_then(|x| x.as_bool()).unwrap_or(false),
            has_privileged_grant: case.get("has_privileged_grant").and_then(|x| x.as_bool()).unwrap_or(false),
            requires_hitl: case.get("requires_hitl").and_then(|x| x.as_bool()).unwrap_or(false),
            dry_run: case.get("dry_run").and_then(|x| x.as_bool()).unwrap_or(false),
        };
        let (mode, dec, err) = evaluate_tool_ladder(&inp);
        if let Some(em) = case.get("expected_access_mode").and_then(|x| x.as_str()) {
            assert_eq!(mode, em, "access_mode mismatch on {}", id);
        }
        assert_eq!(dec, case["expected_decision"].as_str().unwrap(), "decision mismatch on {}", id);
        assert_eq!(err, case.get("expected_error").and_then(|x| x.as_str()), "err mismatch on {}", id);
    }
}

#[test]
fn test_approval_envelope_and_sod_vectors() {
    let v = load_vectors();
    let key = v["fixture_contract"]["test_hmac_key_utf8"].as_str().unwrap().as_bytes();
    let sec = &v["approval_digest_and_sod"];
    assert_eq!(jcs_sha256_value(&sec["base_action"]).unwrap(), sec["base_action_sha256"].as_str().unwrap());
    assert_eq!(jcs_sha256_value(&sec["swapped_args_action"]).unwrap(), sec["swapped_args_action_sha256"].as_str().unwrap());
    assert_eq!(jcs_sha256_value(&sec["missing_human_action"]).unwrap(), sec["missing_human_action_sha256"].as_str().unwrap());

    // Gate G1 conformance regressions:
    // 1. Exact Dragon4 shortest-roundtrip ties-to-even + boundary vectors
    assert_eq!(
        jcs_dumps_value(&serde_json::json!({"n": 1.0000000000000001e18})).unwrap(),
        r#"{"n":1000000000000000100}"#
    );
    assert_eq!(format_jcs_float(f64::from_bits(0x43143ff3c1cb0959)).unwrap(), "1424953923781206.2");
    assert_eq!(format_jcs_float(f64::from_bits(0x0000000000000001)).unwrap(), "5e-324");
    assert_eq!(format_jcs_float(f64::from_bits(0x7fefffffffffffff)).unwrap(), "1.7976931348623157e+308");
    assert_eq!(format_jcs_float(1.0).unwrap(), "1");
    assert_eq!(format_jcs_float(1e-6).unwrap(), "0.000001");
    assert_eq!(format_jcs_float(1e-7).unwrap(), "1e-7");
    assert_eq!(format_jcs_float(1e20).unwrap(), "100000000000000000000");
    assert_eq!(format_jcs_float(1e21).unwrap(), "1e+21");
    assert_eq!(format_jcs_float(-0.0).unwrap(), "0");
    // 2. i128::MIN / i64::MIN overflow safe check (no wrap in --release!)
    assert_eq!(
        parse_json_strict("{\"n\":-170141183460469231731687303715884105728}").unwrap_err().code,
        "INVALID_JSON_UNSAFE_INTEGER"
    );
    assert_eq!(
        jcs_dumps_value(&serde_json::json!({"n": i64::MIN})).unwrap_err().code,
        "INVALID_JSON_UNSAFE_INTEGER"
    );
    // 3. RFC 8259 strict grammar (leading zero, incomplete fraction, raw control char)
    assert!(parse_json_strict("{\"n\":01}").is_err());
    assert!(parse_json_strict("{\"n\":1.}").is_err());
    assert!(parse_json_strict("{\"s\":\"a\x01b\"}").is_err());
    // 4. Version-qualified deny_tools matches name@version
    let vq_inp = ToolLadderInput {
        tool_name: "db.drop".to_string(),
        tool_version: Some("1.0.0".to_string()),
        registered: true,
        admin_access_mode: Some("VERIFIED_READ".to_string()),
        deny_tools: vec!["db.drop@1.0.0".to_string()],
        ..Default::default()
    };
    assert_eq!(evaluate_tool_ladder(&vq_inp), ("VERIFIED_READ", "DENY", Some("ACCESS_MODE_DENIED")));
    // 5. Missing nonce / approver_id rejected in Rust approval evaluator
    let bad_env = serde_json::json!({
        "envelope_version": 1,
        "alg": "HS256",
        "kid": "approvals-k1",
        "payload": {"action_sha256": sec["base_action_sha256"], "expires_at_ms": "5000"},
        "sig": "invalid"
    });
    assert_eq!(
        evaluate_approval(&bad_env, key, "approvals-k1", sec["base_action_sha256"].as_str().unwrap(), 1000, "agent:t:b", Some("entra:t:h"), None, false, |_| Ok::<bool, &'static str>(true), "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_ENVELOPE_INVALID")
    );
    // 6. ASCII tenant/scheme, token_purpose, idtyp=id, HITL dry_run reads, signed missing-field tests, scoped_nonce
    assert_eq!(canonicalize_existing_principal("human:Acme:alice").unwrap(), "human:acme:alice");
    assert!(canonicalize_existing_principal("human:\u{00c9}CO:alice").is_err());
    assert!(canonicalize_existing_principal("human:a\u{212a}b:alice").is_err());
    assert!(canonicalize_existing_principal("1bad:acme:alice").is_err());
    assert!(canonicalize_existing_principal("human:acme:auth0|abc").is_err());
    assert!(canonicalize_existing_principal("human:acme:alice\x7f").is_err());
    assert!(canonicalize_existing_principal("human:acme:alice\x1f").is_err());
    assert!(canonicalize_existing_principal("human:acme:a%2f").is_err());
    assert!(canonicalize_existing_principal("human:acme:%61lice").is_err());
    assert_eq!(canonicalize_existing_principal("human:acme:auth0%7Cabc").unwrap(), "human:acme:auth0%7Cabc");
    // 64 nested containers with scalar allowed; 65 nested empty arrays rejected
    let ok64 = format!("{}0{}", "[".repeat(64), "]".repeat(64));
    assert!(parse_json_strict(&ok64).is_ok());
    let bad65_empty = format!("{}{}", "[".repeat(65), "]".repeat(65));
    assert_eq!(parse_json_strict(&bad65_empty).unwrap_err().code, "INVALID_JSON");
    // Fractional exp rejected in Rust
    let frac_claims = serde_json::json!({
        "iss": "https://zeromcp.local",
        "aud": "zeromcp-runtime",
        "tenant_id": "tenant_acme",
        "sub": "agent:tenant_acme:ops-bot",
        "token_purpose": "tool_dispatch",
        "exp": 1700002000.5
    });
    let tok_bad_purpose = serde_json::json!({
        "iss": "https://zeromcp.local",
        "aud": "zeromcp-runtime",
        "tenant_id": "tenant_acme",
        "sub": "agent:tenant_acme:ops-bot",
        "token_purpose": "wrong_purpose",
        "exp": 1700002000
    });
    let int_prof = TokenValidationProfile {
        token_domain: "internal_zeromcp",
        now_s: 1700001000,
        clock_skew_s: 60,
        trusted_iss: "https://zeromcp.local",
        trusted_aud: "zeromcp-runtime",
        trusted_tenant: "tenant_acme",
        expected_token_purpose: Some("tool_dispatch"),
        require_delegated_user: false,
        require_oid: true,
        pinned_algs: None,
        supported_crit: &[],
    };
    assert_eq!(
        evaluate_token_validation(&int_prof, &serde_json::json!({"alg": "HS256"}), &tok_bad_purpose, true),
        ("DENY", Some("INVALID_TOKEN_TYPE"))
    );
    assert_eq!(
        evaluate_token_validation(&int_prof, &serde_json::json!({"alg": "HS256"}), &frac_claims, true),
        ("DENY", Some("MISSING_CLAIM"))
    );
    // Raw-JSON strict APIs reject >u64::MAX, -(2^63)-1, duplicate keys, and preserve 1-ULP float precision
    assert_eq!(jcs_dumps_raw(r#"{"n":18446744073709551616}"#).unwrap_err().code, "INVALID_JSON_UNSAFE_INTEGER");
    assert_eq!(jcs_dumps_raw(r#"{"n":18446744073709551617}"#).unwrap_err().code, "INVALID_JSON_UNSAFE_INTEGER");
    assert_eq!(jcs_dumps_raw(r#"{"n":-9223372036854775809}"#).unwrap_err().code, "INVALID_JSON_UNSAFE_INTEGER");
    assert_eq!(jcs_dumps_raw(r#"{"a":1,"\u0061":2}"#).unwrap_err().code, "INVALID_JSON_DUPLICATE_KEY");
    assert_eq!(jcs_dumps_raw(r#"{"n":1.0000000000000001e+18}"#).unwrap(), r#"{"n":1000000000000000100}"#);
    assert!(jcs_sha256_raw(r#"{"n":18446744073709551616}"#).is_err());
    assert!(!verify_approval_envelope_raw(r#"{"envelope_version":1,"alg":"HS256","kid":"approvals-k1","payload":{"n":18446744073709551616},"sig":"AAAA"}"#, key, "approvals-k1"));
    assert_eq!(
        evaluate_token_validation_raw(&int_prof, r#"{"alg":"HS256","alg":"HS256"}"#, r#"{"iss":"https://zeromcp.local"}"#, true),
        ("DENY", Some("MISSING_CLAIM"))
    );
    assert_eq!(
        evaluate_approval_raw(r#"{"envelope_version":1,"alg":"HS256","kid":"approvals-k1","payload":{"x":18446744073709551616},"sig":"AAAA"}"#, key, "approvals-k1", &"a".repeat(64), 1000, "agent:acme:b", Some("human:acme:h"), None, false, |_| Ok::<bool, &'static str>(true), "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_ENVELOPE_INVALID")
    );
    // idtyp=id rejected even when require_delegated_user=false
    let ext_no_deleg = TokenValidationProfile {
        token_domain: "external_idp",
        now_s: 1700001000,
        clock_skew_s: 60,
        trusted_iss: "https://idp.example",
        trusted_aud: "api://gw",
        trusted_tenant: "tenant_a",
        expected_token_purpose: None,
        require_delegated_user: false,
        require_oid: true,
        pinned_algs: Some(&["RS256"]),
        supported_crit: &[],
    };
    assert_eq!(
        evaluate_token_validation(
            &ext_no_deleg,
            &serde_json::json!({"alg": "RS256"}),
            &serde_json::json!({"iss":"https://idp.example","aud":"api://gw","tid":"tenant_a","sub":"u1","idtyp":"id","scp":"r","exp":1700002000}),
            true
        ),
        ("DENY", Some("INVALID_TOKEN_TYPE"))
    );
    let hitl_read = ToolLadderInput {
        tool_name: "sf.read".to_string(),
        registered: true,
        admin_access_mode: Some("VERIFIED_READ".to_string()),
        requires_hitl: true,
        dry_run: false,
        ..Default::default()
    };
    assert_eq!(evaluate_tool_ladder(&hitl_read), ("VERIFIED_READ", "REQUIRE_APPROVAL", None));
    let hitl_read_dry = ToolLadderInput { dry_run: true, ..hitl_read };
    assert_eq!(evaluate_tool_ladder(&hitl_read_dry), ("VERIFIED_READ", "INTERCEPT_SHADOW", None));
    let empty_ver_tool = ToolLadderInput {
        tool_name: "sf.read".to_string(),
        tool_version: Some("".to_string()),
        registered: true,
        admin_access_mode: Some("VERIFIED_READ".to_string()),
        ..Default::default()
    };
    assert_eq!(evaluate_tool_ladder(&empty_ver_tool), ("UNCLASSIFIED", "DENY", Some("UNCLASSIFIED_DENY")));

    // Sign valid envelopes for missing-field, unknown requester scheme, mixed-case SoD, and scoped_nonce tests
    let sign_test = |payload: Value| -> Value {
        let mac_obj = serde_json::json!({
            "domain": APPROVAL_MAC_DOMAIN,
            "envelope_version": 1,
            "alg": "HS256",
            "kid": "approvals-k1",
            "payload": payload,
        });
        let canon = jcs_dumps_value(&mac_obj).unwrap();
        let sig = base64url_encode_nopad(&hmac_sha256(key, canon.as_bytes()));
        serde_json::json!({
            "envelope_version": 1,
            "alg": "HS256",
            "kid": "approvals-k1",
            "payload": payload,
            "sig": sig,
        })
    };
    let mut nonce_calls = 0usize;
    let env_missing_nonce = sign_test(serde_json::json!({
        "approval_id": "mn",
        "tenant_id": "acme",
        "action_sha256": "a".repeat(64),
        "expires_at_ms": "5000",
        "approver_id": "human:acme:alice",
        "approved_at_ms": "900",
        "approver_entitlement_ref": "role:ops"
    }));
    assert_eq!(
        evaluate_approval(&env_missing_nonce, key, "approvals-k1", &"a".repeat(64), 1000, "agent:acme:b", Some("human:acme:bob"), None, false, |_| { nonce_calls += 1; Ok::<bool, &'static str>(true) }, "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_ENVELOPE_INVALID")
    );
    let env_missing_approver = sign_test(serde_json::json!({
        "approval_id": "ma",
        "tenant_id": "acme",
        "action_sha256": "a".repeat(64),
        "nonce": "nm",
        "expires_at_ms": "5000",
        "approved_at_ms": "900",
        "approver_entitlement_ref": "role:ops"
    }));
    assert_eq!(
        evaluate_approval(&env_missing_approver, key, "approvals-k1", &"a".repeat(64), 1000, "agent:acme:b", Some("human:acme:bob"), None, false, |_| { nonce_calls += 1; Ok::<bool, &'static str>(true) }, "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_ENVELOPE_INVALID")
    );
    assert_eq!(nonce_calls, 0);

    let env_bot_approver = sign_test(serde_json::json!({
        "approval_id": "r4_bot",
        "tenant_id": "acme",
        "action_sha256": "a".repeat(64),
        "nonce": "n_bot",
        "expires_at_ms": "5000",
        "approver_id": "agent:acme:bot2",
        "approved_at_ms": "900",
        "approver_entitlement_ref": "role:ops"
    }));
    assert_eq!(
        evaluate_approval(&env_bot_approver, key, "approvals-k1", &"a".repeat(64), 1000, "agent:acme:bot1", Some("human:acme:alice"), None, false, |_| Ok::<bool, &'static str>(true), "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_SOD_VIOLATION")
    );
    let env_mixed_tenant = sign_test(serde_json::json!({
        "approval_id": "a_mix",
        "tenant_id": "acme",
        "action_sha256": "a".repeat(64),
        "nonce": "n:mix",
        "expires_at_ms": "5000",
        "approver_id": "human:Acme:alice",
        "approved_at_ms": "900",
        "approver_entitlement_ref": "role:ops"
    }));
    // Unknown requester scheme treated as non-human -> requires initiating_human/owner
    assert_eq!(
        evaluate_approval(&env_mixed_tenant, key, "approvals-k1", &"a".repeat(64), 1000, "workload:acme:x", None, None, false, |_| Ok::<bool, &'static str>(true), "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_SOD_VIOLATION")
    );
    assert_eq!(
        evaluate_approval(&env_mixed_tenant, key, "approvals-k1", &"a".repeat(64), 1000, "human:acme:alice", None, None, false, |_| Ok::<bool, &'static str>(true), "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_SOD_VIOLATION")
    );
    let mut seen_nonces = std::collections::HashSet::<String>::new();
    let mut last_nonce = String::new();
    let mut consume = |n: &str| -> Result<bool, &'static str> {
        last_nonce = n.to_string();
        Ok(seen_nonces.insert(n.to_string()))
    };
    assert_eq!(
        evaluate_approval(&env_mixed_tenant, key, "approvals-k1", &"a".repeat(64), 1000, "agent:acme:bob", Some("   "), None, false, |_| Ok::<bool, &'static str>(true), "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_SOD_VIOLATION")
    );
    assert_eq!(
        evaluate_approval(&env_mixed_tenant, key, "approvals-k1", &"a".repeat(64), 1000, "agent:acme:bob", Some("human:acme:carol"), None, false, &mut consume, "Enterprise Multi-Host VPC", false, true),
        ("ALLOW", None, false)
    );
    assert_eq!(
        evaluate_approval(&env_mixed_tenant, key, "approvals-k1", &"a".repeat(64), 1000, "agent:acme:bob", Some("human:acme:carol"), None, false, &mut consume, "Enterprise Multi-Host VPC", false, true).1,
        Some("APPROVAL_REPLAYED")
    );
    assert_eq!(last_nonce, r#"["acme","approvals-k1","n:mix"]"#);

    let d = &sec["defaults"];
    for case in sec["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let now_ms: i64 = case.get("now_ms").unwrap_or(&d["now_ms"]).as_str().unwrap().parse().unwrap();
        let nonce_used = case.get("nonce_already_used").unwrap_or(&d["nonce_already_used"]).as_bool().unwrap();
        let profile = case.get("deployment_profile").unwrap_or(&d["deployment_profile"]).as_str().unwrap();
        let allow_self = case.get("allow_local_self_approval").unwrap_or(&d["allow_local_self_approval"]).as_bool().unwrap();
        let entitled = case.get("approver_entitled").unwrap_or(&d["approver_entitled"]).as_bool().unwrap();
        let init_human = case.get("initiating_human").and_then(|x| x.as_str());
        let auto_owner = case.get("autonomous_owner_principal").and_then(|x| x.as_str());

        let (dec, err, sod_ovr) = evaluate_approval(
            &case["envelope"],
            key,
            "approvals-k1",
            case["computed_action_sha256"].as_str().unwrap(),
            now_ms,
            case["requester_principal"].as_str().unwrap(),
            init_human,
            auto_owner,
            nonce_used,
            |_| Ok::<bool, &'static str>(true),
            profile,
            allow_self,
            entitled,
        );
        assert_eq!(dec, case["expected_decision"].as_str().unwrap(), "decision mismatch on {}", id);
        assert_eq!(err, case.get("expected_error").and_then(|x| x.as_str()), "err mismatch on {}", id);
        if let Some(eo) = case.get("expected_sod_override").and_then(|x| x.as_bool()) {
            assert_eq!(sod_ovr, eo, "sod_override mismatch on {}", id);
        }
        // Exercise raw-JSON accept & reject paths on every shared approval vector
        let raw_env = serde_json::to_string(&case["envelope"]).unwrap();
        let (rdec, rerr, rsod) = evaluate_approval_raw(
            &raw_env,
            key,
            "approvals-k1",
            case["computed_action_sha256"].as_str().unwrap(),
            now_ms,
            case["requester_principal"].as_str().unwrap(),
            init_human,
            auto_owner,
            nonce_used,
            |_| Ok::<bool, &'static str>(true),
            profile,
            allow_self,
            entitled,
        );
        assert_eq!((rdec, rerr, rsod), (dec, err, sod_ovr), "raw approval parity mismatch on {}", id);
        if dec == "ALLOW" {
            assert!(verify_approval_envelope_raw(&raw_env, key, "approvals-k1"), "raw verify failed on {}", id);
        }
    }

    // Mixed-domain pinned_algs, C1 control char rejection, O(1)-space UTF-8 glob_match, raw JSON isolation
    let mixed_ext = TokenValidationProfile {
        token_domain: "external_idp",
        now_s: 1700001000,
        clock_skew_s: 60,
        trusted_iss: "https://idp.example",
        trusted_aud: "api://gw",
        trusted_tenant: "tenant_a",
        expected_token_purpose: None,
        require_delegated_user: true,
        require_oid: true,
        pinned_algs: Some(&["RS256", "HS256"]),
        supported_crit: &[],
    };
    assert_eq!(
        evaluate_token_validation(
            &mixed_ext,
            &serde_json::json!({"alg": "RS256"}),
            &serde_json::json!({"iss":"https://idp.example","aud":"api://gw","tid":"tenant_a","sub":"u1","scp":"r","exp":1700002000}),
            true
        ),
        ("DENY", Some("ALG_CONFUSION_DENIED"))
    );
    let mixed_int = TokenValidationProfile {
        token_domain: "internal_zeromcp",
        now_s: 1700001000,
        clock_skew_s: 60,
        trusted_iss: "https://zeromcp.local",
        trusted_aud: "zeromcp-runtime",
        trusted_tenant: "tenant_a",
        expected_token_purpose: Some("tool_dispatch"),
        require_delegated_user: false,
        require_oid: true,
        pinned_algs: Some(&["HS256", "RS256"]),
        supported_crit: &[],
    };
    assert_eq!(
        evaluate_token_validation(
            &mixed_int,
            &serde_json::json!({"alg": "HS256"}),
            &serde_json::json!({"iss":"https://zeromcp.local","aud":"zeromcp-runtime","tenant_id":"tenant_a","sub":"agent:tenant_a:b","token_purpose":"tool_dispatch","exp":1700002000}),
            true
        ),
        ("DENY", Some("ALG_CONFUSION_DENIED"))
    );
    assert!(canonicalize_existing_principal("human:acme:al\u{0085}ice").is_err());
    assert!(zeroguard::shell::glob_match("", ""));
    assert!(zeroguard::shell::glob_match("***", "abc"));
    assert!(zeroguard::shell::glob_match("sf.*@1.0.0+b?", "sf.query@1.0.0+b1"));
    assert!(!zeroguard::shell::glob_match("sf.*@1.0.0+b?", "sf.query@1.0.0-b1"));
    assert!(zeroguard::shell::glob_match("é*日本語?", "éabc日本語!"));
    assert!(!zeroguard::shell::glob_match("é*日本語?", "éabc日本語"));
    let long_pat = format!("a{}b{}c", "*".repeat(50), "*".repeat(50));
    let long_txt = format!("a{}b{}c", "x".repeat(2000), "y".repeat(2000));
    assert!(zeroguard::shell::glob_match(&long_pat, &long_txt));
    assert!(!zeroguard::shell::glob_match(&long_pat, &format!("{}z", long_txt)));
    // Shared raw-JSON isolation vectors (never round-tripped through serde_json::Value)
    let td = &v["identity_token_validation"]["defaults"];
    let raw_int_prof = TokenValidationProfile {
        token_domain: "internal_zeromcp",
        now_s: td["now_s"].as_i64().unwrap(),
        clock_skew_s: td["clock_skew_s"].as_i64().unwrap(),
        trusted_iss: td["trusted_internal_iss"].as_str().unwrap(),
        trusted_aud: td["trusted_internal_aud"].as_str().unwrap(),
        trusted_tenant: td["trusted_internal_tenant"].as_str().unwrap(),
        expected_token_purpose: Some("tool_dispatch"),
        require_delegated_user: false,
        require_oid: true,
        pinned_algs: None,
        supported_crit: &[],
    };
    for rc in v["raw_json_isolation_cases"].as_array().unwrap() {
        let id = rc["id"].as_str().unwrap();
        match rc["kind"].as_str().unwrap() {
            "token_claims" => {
                let (dec, err) = evaluate_token_validation_raw(
                    &raw_int_prof,
                    rc["raw_header"].as_str().unwrap(),
                    rc["raw_claims"].as_str().unwrap(),
                    true,
                );
                assert_eq!((dec, err), ("DENY", rc["expected_error"].as_str()), "raw mismatch on {}", id);
            }
            "approval_envelope" => {
                let (dec, err, _) = evaluate_approval_raw(
                    rc["raw_envelope"].as_str().unwrap(),
                    key,
                    "approvals-k1",
                    sec["base_action_sha256"].as_str().unwrap(),
                    1000,
                    "agent:11111111-1111-1111-1111-111111111111:ops-bot",
                    Some("entra:11111111-1111-1111-1111-111111111111:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
                    None,
                    false,
                    |_| Ok::<bool, &'static str>(true),
                    "Enterprise Multi-Host VPC",
                    false,
                    true,
                );
                assert_eq!((dec, err), ("DENY", rc["expected_error"].as_str()), "raw mismatch on {}", id);
            }
            other => panic!("unexpected raw_json_isolation_cases kind: {}", other),
        }
    }
    // Non-empty supported_crit profile rejected unconditionally in Gate G1
    for bad_crit in [&["b64"][..], &["x-ext"][..]] {
        let crit_prof = TokenValidationProfile {
            supported_crit: bad_crit,
            ..raw_int_prof.clone()
        };
        assert_eq!(
            evaluate_token_validation(
                &crit_prof,
                &serde_json::json!({"alg": "HS256"}),
                &serde_json::json!({"iss":"https://zeromcp.local","aud":"zeromcp-runtime","tenant_id":"tenant_acme","sub":"agent:tenant_acme:bot","token_purpose":"tool_dispatch","exp":1700002000}),
                true
            ),
            ("DENY", Some("UNKNOWN_CRIT"))
        );
    }
    // Typed token validator rejects non-object header/claims with MISSING_CLAIM
    assert_eq!(
        evaluate_token_validation(&raw_int_prof, &serde_json::json!([]), &serde_json::json!({}), true),
        ("DENY", Some("MISSING_CLAIM"))
    );
    assert_eq!(
        evaluate_token_validation(&raw_int_prof, &serde_json::json!({"alg": "HS256"}), &serde_json::json!([]), true),
        ("DENY", Some("MISSING_CLAIM"))
    );
    // Exact MAX_JSON_NODES boundary: 1 root array + 99_999 elements = 100_000 (ok), 100_000 elements = 100_001 (err)
    let ok_nodes = format!("[{}]", vec!["0"; 99_999].join(","));
    assert!(parse_json_strict(&ok_nodes).is_ok());
    let over_nodes = format!("[{}]", vec!["0"; 100_000].join(","));
    assert_eq!(parse_json_strict(&over_nodes).unwrap_err().code, "INVALID_JSON");
    // MAX_JSON_BYTES paired accept/reject boundary
    let exact_bytes = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES - 2));
    assert!(parse_json_strict(&exact_bytes).is_ok());
    let over_bytes = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES - 1));
    assert_eq!(parse_json_strict(&over_bytes).unwrap_err().code, "INVALID_JSON");
    // Lexical number-token length limit blocks compensating huge decimal exponents
    let huge_exp_float = format!("{{\"n\":0.{}1e+1030}}", "0".repeat(1025));
    assert_eq!(parse_json_strict(&huge_exp_float).unwrap_err().code, "INVALID_JSON");
    // Public parse_delegated_scp enforces exact idtyp
    assert!(parse_delegated_scp(&serde_json::json!({"idtyp": "app", "scp": "data.read"})).is_empty());
    assert!(parse_delegated_scp(&serde_json::json!({"idtyp": "APP", "scp": "data.read"})).is_empty());
    assert!(parse_delegated_scp(&serde_json::json!({"idtyp": "id", "scp": "data.read"})).is_empty());
    assert!(parse_delegated_scp(&serde_json::json!({"idtyp": "user", "scp": "data.read"})).contains("data.read"));
    assert!(parse_delegated_scp(&serde_json::json!({"scp": "data.read"})).contains("data.read"));
    // Safe-integer NumericDate range on typed token validator
    for bad_exp in [serde_json::json!(9007199254740992_i64), serde_json::json!(9223372036854775808_u64)] {
        let bad_c = serde_json::json!({
            "iss": "https://zeromcp.local",
            "aud": "zeromcp-runtime",
            "tenant_id": "tenant_acme",
            "sub": "agent:tenant_acme:bot",
            "token_purpose": "tool_dispatch",
            "exp": bad_exp
        });
        assert_eq!(
            evaluate_token_validation(&raw_int_prof, &serde_json::json!({"alg": "HS256"}), &bad_c, true),
            ("DENY", Some("MISSING_CLAIM"))
        );
    }
    // Fallible nonce consumer maps Err(_) to structured APPROVAL_REPLAYED denial
    let env_ok_case = &sec["cases"][0]["envelope"];
    let env_ok_raw = serde_json::to_string(env_ok_case).unwrap();
    let ok_sha = sec["cases"][0]["computed_action_sha256"].as_str().unwrap();
    let ok_req = sec["cases"][0]["requester_principal"].as_str().unwrap();
    let ok_ih = sec["cases"][0].get("initiating_human").and_then(|x| x.as_str());
    let ok_now: i64 = sec["defaults"]["now_ms"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        evaluate_approval(env_ok_case, key, "approvals-k1", ok_sha, ok_now, ok_req, ok_ih, None, false, |_| Err("db down"), "Enterprise Multi-Host VPC", false, true),
        ("DENY", Some("APPROVAL_REPLAYED"), false)
    );
    assert_eq!(
        evaluate_approval_raw(&env_ok_raw, key, "approvals-k1", ok_sha, ok_now, ok_req, ok_ih, None, false, |_| Err("db down"), "Enterprise Multi-Host VPC", false, true),
        ("DENY", Some("APPROVAL_REPLAYED"), false)
    );
    // Paired cryptographically signed boundary fixtures proving limits (not bad signatures) control rejection
    let mut keys_ok: Vec<String> = (0..99_994).map(|i| format!("k{}", i)).collect();
    keys_ok.sort();
    let ok_payload_canon = format!(
        "{{{}}}",
        keys_ok.iter().map(|k| format!("\"{}\":0", k)).collect::<Vec<_>>().join(",")
    );
    let ok_mac_in = format!(
        "{{\"alg\":\"HS256\",\"domain\":\"{}\",\"envelope_version\":1,\"kid\":\"approvals-k1\",\"payload\":{}}}",
        APPROVAL_MAC_DOMAIN, ok_payload_canon
    );
    let ok_sig = base64url_encode_nopad(&hmac_sha256(key, ok_mac_in.as_bytes()));
    let ok_env_raw = format!(
        "{{\"envelope_version\":1,\"alg\":\"HS256\",\"kid\":\"approvals-k1\",\"payload\":{},\"sig\":\"{}\"}}",
        ok_payload_canon, ok_sig
    );
    let ok_env_val: Value = serde_json::from_str(&ok_env_raw).unwrap();
    assert!(verify_approval_envelope(&ok_env_val, key, "approvals-k1"));
    assert!(verify_approval_envelope_raw(&ok_env_raw, key, "approvals-k1"));

    let mut keys_over: Vec<String> = (0..99_995).map(|i| format!("k{}", i)).collect();
    keys_over.sort();
    let over_payload_canon = format!(
        "{{{}}}",
        keys_over.iter().map(|k| format!("\"{}\":0", k)).collect::<Vec<_>>().join(",")
    );
    let over_mac_in = format!(
        "{{\"alg\":\"HS256\",\"domain\":\"{}\",\"envelope_version\":1,\"kid\":\"approvals-k1\",\"payload\":{}}}",
        APPROVAL_MAC_DOMAIN, over_payload_canon
    );
    let over_sig = base64url_encode_nopad(&hmac_sha256(key, over_mac_in.as_bytes()));
    let over_env_raw = format!(
        "{{\"envelope_version\":1,\"alg\":\"HS256\",\"kid\":\"approvals-k1\",\"payload\":{},\"sig\":\"{}\"}}",
        over_payload_canon, over_sig
    );
    let over_env_val: Value = serde_json::from_str(&over_env_raw).unwrap();
    assert!(!verify_approval_envelope(&over_env_val, key, "approvals-k1"));
    assert!(!verify_approval_envelope_raw(&over_env_raw, key, "approvals-k1"));

    // Paired signed depth boundary: 62 wraps (63 nested objects incl. payload root, innermost depth 63 < 64) -> true; 63 wraps (depth 64) -> false
    let deep63_canon = format!("{}{}", "{\"a\":".repeat(62), format!("{{}}{}", "}".repeat(62)));
    let deep63_mac = format!(
        "{{\"alg\":\"HS256\",\"domain\":\"{}\",\"envelope_version\":1,\"kid\":\"approvals-k1\",\"payload\":{}}}",
        APPROVAL_MAC_DOMAIN, deep63_canon
    );
    let deep63_sig = base64url_encode_nopad(&hmac_sha256(key, deep63_mac.as_bytes()));
    let deep63_raw = format!(
        "{{\"envelope_version\":1,\"alg\":\"HS256\",\"kid\":\"approvals-k1\",\"payload\":{},\"sig\":\"{}\"}}",
        deep63_canon, deep63_sig
    );
    let deep63_val: Value = serde_json::from_str(&deep63_raw).unwrap();
    assert!(verify_approval_envelope(&deep63_val, key, "approvals-k1"));
    assert!(verify_approval_envelope_raw(&deep63_raw, key, "approvals-k1"));

    let deep64_canon = format!("{}{}", "{\"a\":".repeat(63), format!("{{}}{}", "}".repeat(63)));
    let deep64_mac = format!(
        "{{\"alg\":\"HS256\",\"domain\":\"{}\",\"envelope_version\":1,\"kid\":\"approvals-k1\",\"payload\":{}}}",
        APPROVAL_MAC_DOMAIN, deep64_canon
    );
    let deep64_sig = base64url_encode_nopad(&hmac_sha256(key, deep64_mac.as_bytes()));
    let deep64_raw = format!(
        "{{\"envelope_version\":1,\"alg\":\"HS256\",\"kid\":\"approvals-k1\",\"payload\":{},\"sig\":\"{}\"}}",
        deep64_canon, deep64_sig
    );
    let deep64_val: Value = serde_json::from_str(&deep64_raw).unwrap();
    assert!(!verify_approval_envelope(&deep64_val, key, "approvals-k1"));
    assert!(!verify_approval_envelope_raw(&deep64_raw, key, "approvals-k1"));

    assert!(!verify_approval_envelope(env_ok_case, key, ""));
    assert!(!verify_approval_envelope_raw(&env_ok_raw, key, ""));
}

#[test]
fn test_gate_g2_policy_vectors() {
    use zeroguard::gateway_policy::{
        validate_gateway_endpoint, validate_gateway_request, CidrNet, EgressPolicy, EgressRule,
        RetentionAttestation, RetentionManifest,
    };

    let v = load_vectors();
    let g2 = &v["gate_g2_conformance"];

    for ec in g2["egress_cases"].as_array().unwrap() {
        let id = ec["id"].as_str().unwrap();
        let rules: Vec<EgressRule> = ec["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| EgressRule {
                allowed_cidrs: r["allowed_cidrs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| CidrNet::parse(c.as_str().unwrap()).unwrap())
                    .collect(),
                allowed_hosts: r["allowed_hosts"].as_array().map(|arr| {
                    arr.iter()
                        .map(|h| h.as_str().unwrap().to_string())
                        .collect()
                }),
                allowed_ports: r["allowed_ports"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p.as_u64().unwrap() as u16)
                    .collect(),
                allow_http_plaintext: r["allow_http_plaintext"].as_bool().unwrap(),
            })
            .collect();
        let pol = EgressPolicy {
            rules,
            policy_revision: 1,
        };
        let ips: Vec<&str> = ec["resolved_ips"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let res = pol.validate_resolved_ips(
            ec["host"].as_str().unwrap(),
            ec["port"].as_u64().unwrap() as u16,
            ec["scheme"].as_str().unwrap(),
            &ips,
        );
        if ec["expected_allowed"].as_bool().unwrap() {
            assert_eq!(
                res.unwrap_or_else(|e| panic!("{} failed unexpectedly: {}", id, e)),
                ec["expected_pinned_ip"].as_str().unwrap(),
                "pinned_ip mismatch on {}",
                id
            );
        } else {
            assert_eq!(
                res.expect_err(&format!("expected err on {}", id)),
                ec["expected_error"].as_str().unwrap(),
                "error code mismatch on {}",
                id
            );
        }
    }

    // ::/0 MUST NOT admit IPv4 addresses (only subnets of ::ffff:0:0/96 match IPv4)
    let v6_all = CidrNet::parse("::/0").unwrap();
    assert!(!v6_all.contains("169.254.169.254".parse().unwrap()));
    assert!(v6_all.contains("2001:db8::1".parse().unwrap()));
    let v6_mapped = CidrNet::parse("::ffff:10.0.0.0/104").unwrap();
    assert!(v6_mapped.contains("10.1.2.3".parse().unwrap()));
    assert!(!v6_mapped.contains("169.254.169.254".parse().unwrap()));

    // Literal host IP mismatch MUST be denied
    let lit_pol = EgressPolicy {
        rules: vec![EgressRule {
            allowed_cidrs: vec![CidrNet::parse("10.0.0.0/8").unwrap()],
            allowed_hosts: None,
            allowed_ports: vec![443],
            allow_http_plaintext: false,
        }],
        policy_revision: 1,
    };
    assert_eq!(
        lit_pol.validate_resolved_ips("169.254.169.254", 443, "https", &["10.0.0.5"]),
        Err("EGRESS_IP_DENIED")
    );

    for rc in g2["retention_cases"].as_array().unwrap() {
        let id = rc["id"].as_str().unwrap();
        let feats: Vec<String> = rc["feature_eligibility"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        let route_id = rc["route_id"].as_str().unwrap();
        let att = RetentionAttestation::new(
            route_id,
            rc["protocol"].as_str().unwrap(),
            "provider",
            rc["account_or_project"].as_str().unwrap(),
            rc["endpoint"].as_str().unwrap(),
            "model-v1",
            "us-east-1",
            "platform-sec",
            rc["verified_at_ms"].as_i64().unwrap(),
            rc["expires_at_ms"].as_i64().unwrap(),
            feats,
            vec![],
            rc["zdr_contractual_attestation_ref"]
                .as_str()
                .map(String::from),
        )
        .unwrap();
        let manifest = RetentionManifest::new(vec![att]).unwrap();
        assert_eq!(manifest.manifest_sha256().len(), 64);
        let req_feats: Vec<&str> = rc["requested_features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let (dec, err, ev) = manifest.evaluate(
            rc["query_route_id"].as_str().unwrap(),
            &req_feats,
            rc["now_ms"].as_i64().unwrap(),
            rc["query_account"].as_str(),
            None,
        );
        assert_eq!(dec, rc["expected_decision"].as_str().unwrap(), "decision mismatch on {}", id);
        assert_eq!(err, rc["expected_error"].as_str(), "error mismatch on {}", id);
        assert_eq!(ev, rc["expected_evidence_state"].as_str().unwrap(), "evidence mismatch on {}", id);
    }

    // Rust RetentionManifest rejects self-loops, cycles, cross-protocol fallbacks, and \u00a0 refs
    let self_loop = RetentionAttestation::new(
        "A", "openai", "p", "acct", "/v1/chat/completions", "m", "r", "o", 1, 10,
        vec!["chat_completions".into()], vec!["A".into()], None,
    ).unwrap();
    assert_eq!(RetentionManifest::new(vec![self_loop]).unwrap_err(), "RETENTION_FALLBACK_CYCLE");

    let cyc_a = RetentionAttestation::new(
        "A", "openai", "p", "acct", "/v1/chat/completions", "m", "r", "o", 1, 10,
        vec!["chat_completions".into()], vec!["B".into()], None,
    ).unwrap();
    let cyc_b = RetentionAttestation::new(
        "B", "openai", "p", "acct", "/v1/chat/completions", "m", "r", "o", 1, 10,
        vec!["chat_completions".into()], vec!["A".into()], None,
    ).unwrap();
    assert_eq!(RetentionManifest::new(vec![cyc_a, cyc_b]).unwrap_err(), "RETENTION_FALLBACK_CYCLE");

    let x_oa = RetentionAttestation::new(
        "OA", "openai", "p", "acct", "/v1/chat/completions", "m", "r", "o", 1, 10,
        vec!["chat_completions".into()], vec!["AN".into()], None,
    ).unwrap();
    let x_an = RetentionAttestation::new(
        "AN", "anthropic", "p", "acct", "/v1/messages", "m", "r", "o", 1, 10,
        vec!["messages".into()], vec![], None,
    ).unwrap();
    assert_eq!(RetentionManifest::new(vec![x_oa, x_an]).unwrap_err(), "RETENTION_FALLBACK_PROTOCOL_MISMATCH");

    assert_eq!(
        RetentionAttestation::new(
            "WS", "openai", "p", "acct", "/v1/chat/completions", "m", "r", "o", 1, 10,
            vec!["chat_completions".into()], vec![], Some("\u{00a0}".into()),
        ).unwrap_err(),
        "RETENTION_ATTESTATION_INVALID"
    );

    // Model binding check in Rust RetentionManifest
    let m_att = RetentionAttestation::new(
        "OA", "openai", "p", "acct", "/v1/chat/completions", "gpt-4o", "r", "o", 1, 10,
        vec!["chat_completions".into()], vec![], None,
    ).unwrap();
    let m_man = RetentionManifest::new(vec![m_att]).unwrap();
    assert_eq!(
        m_man.evaluate("OA", &["chat_completions"], 5, Some("acct"), Some("gpt-4o-search-preview")),
        ("DENY", Some("RETENTION_MODEL_MISMATCH"), "failed")
    );

    for ep in g2["gateway_endpoint_cases"].as_array().unwrap() {
        let method = ep["method"].as_str().unwrap();
        let path = ep["path"].as_str().unwrap();
        let res = validate_gateway_endpoint(method, path);
        if let Some(exp_proto) = ep.get("expected_protocol").and_then(|x| x.as_str()) {
            assert_eq!(res.unwrap(), exp_proto, "endpoint {} {}", method, path);
        } else {
            assert_eq!(
                res.unwrap_err(),
                ep["expected_error"].as_str().unwrap(),
                "endpoint err {} {}",
                method,
                path
            );
        }
    }

    for req in g2["gateway_request_cases"].as_array().unwrap() {
        let id = req["id"].as_str().unwrap();
        let betas: Vec<&str> = req["anthropic_betas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let allowed_betas: Vec<&str> = req["allowed_anthropic_betas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let res = validate_gateway_request(
            req["protocol"].as_str().unwrap(),
            &req["body"],
            &betas,
            &allowed_betas,
        );
        if let Some(exp_err) = req["expected_error"].as_str() {
            assert_eq!(res.unwrap_err(), exp_err, "gateway request err mismatch on {}", id);
        } else {
            assert!(res.is_ok(), "gateway request {} unexpectedly failed: {:?}", id, res);
        }
    }

    // Strict stream bool & Anthropic tool_choice validation
    assert_eq!(
        validate_gateway_request(
            "openai",
            &serde_json::json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "stream": 1}),
            &[], &[],
        ),
        Err("REQUEST_INVALID")
    );
    assert_eq!(
        validate_gateway_request(
            "anthropic",
            &serde_json::json!({"model": "claude", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}], "tool_choice": 123}),
            &[], &[],
        ),
        Err("REQUEST_INVALID")
    );
    assert!(validate_gateway_request(
        "anthropic",
        &serde_json::json!({"model": "claude", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}], "tool_choice": {"type": "tool", "name": "lookup"}}),
        &[], &[],
    ).is_ok());
    // Post-R3 strict nested allowlist & scalar parity checks (G2-R3-007)
    for bad in [
        serde_json::json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "response_format": {"type": "text", "note": "x"}}),
        serde_json::json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "tools": [{"type": "function", "function": {"name": "f", "extra": 1}}]}),
        serde_json::json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "tool_choice": {"type": "function", "function": {"name": "bad\nname"}}}),
        serde_json::json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi", "name": 42}]}),
    ] {
        assert_eq!(validate_gateway_request("openai", &bad, &[], &[]), Err("REQUEST_INVALID"));
    }
    assert_eq!(
        validate_gateway_request(
            "anthropic",
            &serde_json::json!({"model": "claude", "max_tokens": 10, "messages": [{"role": "assistant", "content": [{"type": "thinking", "thinking": "x", "signature": 5}]}]}),
            &[], &[],
        ),
        Err("REQUEST_INVALID")
    );
}

#[test]
fn test_gate_g3_runtime_vectors() {
    use zeroguard::g3_runtime::{
        evaluate_killswitch_rs, validate_readonly_sql_rs, verify_signed_webhook_rs,
        BudgetLedgerRs, ReservationStateRs,
    };

    let v = load_vectors();
    let g3 = &v["gate_g3_conformance"];

    // 1. Shared micro_usd_budget.reservation_state_cases
    for case in v["micro_usd_budget"]["reservation_state_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        if let Some(scopes_obj) = case.get("scopes").and_then(|x| x.as_object()) {
            let mut ledger = BudgetLedgerRs::new(true);
            let mut skeys = Vec::new();
            for (k, val) in scopes_obj {
                let lim: i64 = val["limit"].as_str().unwrap().parse().unwrap();
                let comm: i64 = val["committed"].as_str().unwrap().parse().unwrap();
                let resv: i64 = val["reserved"].as_str().unwrap().parse().unwrap();
                ledger.configure_scope(k, lim, comm, resv).unwrap();
                skeys.push(k.clone());
            }
            let req: i64 = case["request_reserve_micro_usd"].as_str().unwrap().parse().unwrap();
            let res = ledger.reserve("r1", &skeys, req);
            if let Some(exp_err) = case.get("expected_error").and_then(|x| x.as_str()) {
                assert_eq!(res.unwrap_err(), exp_err, "budget err mismatch on {}", id);
                // Verify zero partial mutation
                for (k, val) in scopes_obj {
                    let orig_resv: i64 = val["reserved"].as_str().unwrap().parse().unwrap();
                    assert_eq!(ledger.scopes[k].reserved, orig_resv, "partial mutation on {}", id);
                }
            } else {
                let rem = res.unwrap_or_else(|e| panic!("{}: {}", id, e));
                for (k, ev) in case["expected_remaining"].as_object().unwrap() {
                    let exp_rem: i64 = ev.as_str().unwrap().parse().unwrap();
                    assert_eq!(rem[k], exp_rem, "remaining mismatch on {}", id);
                }
            }
        } else if let Some(from_s) = case.get("from_state").and_then(|x| x.as_str()) {
            let op = case["op"].as_str().unwrap();
            let mut ledger = BudgetLedgerRs::new(true);
            ledger.configure_scope("session:s", 1_000_000, 0, 0).unwrap();
            let rsv_amt: i64 = case
                .get("reserved_micro_usd")
                .and_then(|x| x.as_str())
                .unwrap_or("50000")
                .parse()
                .unwrap();
            ledger.reserve("r1", &["session:s".to_string()], rsv_amt).unwrap();
            match from_s {
                "RESERVED" => {}
                "RELEASED" => { ledger.release("r1").unwrap(); }
                "DISPATCHED" => { ledger.mark_dispatched("r1").unwrap(); }
                "UNKNOWN_OUTCOME" => {
                    ledger.mark_dispatched("r1").unwrap();
                    ledger.mark_unknown_outcome("r1").unwrap();
                }
                "SETTLED" => {
                    let settled_act: i64 = case
                        .get("settled_actual_micro_usd")
                        .and_then(|x| x.as_str())
                        .unwrap_or("42500")
                        .parse()
                        .unwrap();
                    ledger.mark_dispatched("r1").unwrap();
                    ledger.settle("r1", settled_act).unwrap();
                }
                other => panic!("unexpected from_state {}", other),
            }
            match op {
                "DISPATCH_THEN_SETTLE" => {
                    ledger.mark_dispatched("r1").unwrap();
                    let act: i64 = case["actual_micro_usd"].as_str().unwrap().parse().unwrap();
                    let rec = ledger.settle("r1", act).unwrap();
                    assert_eq!(rec.released_micro_usd, case["expected_released_micro_usd"].as_str().unwrap().parse::<i64>().unwrap(), "{}", id);
                    assert_eq!(rec.overrun, case["expected_overrun"].as_bool().unwrap(), "{}", id);
                }
                "SETTLE" => {
                    let inc: i64 = case
                        .get("incoming_actual_micro_usd")
                        .or_else(|| case.get("actual_micro_usd"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("1000")
                        .parse()
                        .unwrap();
                    let sr = ledger.settle("r1", inc);
                    if let Some(exp_err) = case.get("expected_error").and_then(|x| x.as_str()) {
                        assert_eq!(sr.unwrap_err(), exp_err, "{}", id);
                    } else {
                        let rec = sr.unwrap();
                        if case.get("expected_decision").and_then(|x| x.as_str()) == Some("ALLOW_NOOP") {
                            assert!(rec.idempotent_replay, "{}", id);
                        } else {
                            assert_eq!(rec.overrun, case["expected_overrun"].as_bool().unwrap(), "{}", id);
                            assert_eq!(rec.breaker_tripped, case["expected_breaker_tripped"].as_bool().unwrap(), "{}", id);
                        }
                    }
                }
                "RELEASE" => {
                    assert_eq!(ledger.release("r1").unwrap_err(), case["expected_error"].as_str().unwrap(), "{}", id);
                }
                "STREAM_ABORT_OR_TIMEOUT" => {
                    ledger.mark_unknown_outcome("r1").unwrap();
                    assert_eq!(ledger.reservations["r1"].state, ReservationStateRs::UnknownOutcome, "{}", id);
                    assert_eq!(ledger.scopes["session:s"].reserved, rsv_amt, "{}", id);
                }
                "EXPIRE" => {
                    let er = ledger.expire("r1");
                    if let Some(exp_err) = case.get("expected_error").and_then(|x| x.as_str()) {
                        assert_eq!(er.unwrap_err(), exp_err, "{}", id);
                    } else {
                        assert!(er.is_ok(), "{}", id);
                        assert_eq!(ledger.reservations["r1"].state, ReservationStateRs::Expired, "{}", id);
                    }
                }
                other => panic!("unexpected op {}", other),
            }
        }
    }

    // 2. G3 Budget cases
    for case in g3["budget_state_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let mut ledger = BudgetLedgerRs::new(true);
        let mut skeys = Vec::new();
        for (k, lim_v) in case["limits"].as_object().unwrap() {
            ledger.configure_scope(k, lim_v.as_i64().unwrap(), 0, 0).unwrap();
            skeys.push(k.clone());
        }
        let res = ledger.reserve("r1", &skeys, case["reserve_amount"].as_i64().unwrap());
        if let Some(exp_err) = case.get("expected_error").and_then(|x| x.as_str()) {
            assert_eq!(res.unwrap_err(), exp_err, "{}", id);
        } else {
            ledger.mark_dispatched("r1").unwrap();
            let rec = ledger.settle("r1", case["actual_amount"].as_i64().unwrap()).unwrap();
            assert_eq!(rec.released_micro_usd, case["expected_released"].as_i64().unwrap(), "{}", id);
            assert_eq!(rec.overrun, case["expected_overrun"].as_bool().unwrap(), "{}", id);
        }
    }

    // 3. Killswitch cases
    for case in g3["killswitch_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let (acc, dec, err) = evaluate_killswitch_rs(
            case["active_killed"].as_bool().unwrap(),
            case["incoming_generation"].as_i64().unwrap(),
            case["last_verified_generation"].as_i64().unwrap(),
            case["incoming_digest"].as_str().unwrap(),
            case["last_verified_digest"].as_str(),
            case["now_ms"].as_i64().unwrap(),
            case["lease_expires_at_ms"].as_i64().unwrap(),
            case["is_sensitive"].as_bool().unwrap(),
            case["is_health_check"].as_bool().unwrap(),
        );
        assert_eq!(acc, case["expected_accepted"].as_bool().unwrap(), "{}", id);
        assert_eq!(dec, case["expected_decision"].as_str().unwrap(), "{}", id);
        assert_eq!(err, case["expected_error"].as_str(), "{}", id);
    }

    // 4. Read-only SQL cases
    for case in g3["readonly_sql_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let ok = validate_readonly_sql_rs(
            case["sql"].as_str().unwrap(),
            case["dialect"].as_str().unwrap(),
            case["allow_show"].as_bool().unwrap(),
        )
        .is_ok();
        assert_eq!(ok, case["expected_ok"].as_bool().unwrap(), "sql mismatch on {}", id);
    }

    // 5. Webhook cases
    let wh_key = v["fixture_contract"]["test_hmac_key_utf8"].as_str().unwrap().as_bytes();
    for case in g3["webhook_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let ts = case["timestamp"].as_str().unwrap();
        let body = case["body"].as_str().unwrap().as_bytes();
        let sig = if let Some(osig) = case.get("override_sig").and_then(|x| x.as_str()) {
            osig.to_string()
        } else {
            let mut msg = Vec::new();
            msg.extend_from_slice(ts.as_bytes());
            msg.push(b'.');
            msg.extend_from_slice(body);
            zeroguard::conformance::hmac_sha256(wh_key, &msg)
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect()
        };
        let res = verify_signed_webhook_rs(wh_key, ts, &sig, body, case["now_s"].as_i64().unwrap(), 300, 1024 * 1024);
        if case["expected_ok"].as_bool().unwrap() {
            assert!(res.is_ok(), "{}", id);
        } else {
            assert_eq!(res.unwrap_err(), case["expected_error"].as_str().unwrap(), "{}", id);
        }
    }

    // 6. R1 Audit Regression Tests (P0-07, P0-08, P1-15, P1-25, P1-26, P1-27)
    let mut lr = BudgetLedgerRs::new(true);
    lr.configure_scope("team:t1", 1000, i64::MAX - 10, 500).unwrap();
    // P0-08: reject duplicate scopes and duplicate reservation ID
    lr.configure_scope("team:t2", 1000, 0, 0).unwrap();
    assert_eq!(
        lr.reserve("dup_s", &["team:t2".to_string(), "team:t2".to_string()], 100).unwrap_err(),
        "BUDGET_INVALID_SCOPE"
    );
    lr.reserve("r_ok", &["team:t2".to_string()], 100).unwrap();
    assert_eq!(
        lr.reserve("r_ok", &["team:t2".to_string()], 100).unwrap_err(),
        "BUDGET_IDEMPOTENCY_CONFLICT"
    );
    // P0-07: settle overflow MUST NOT mutate reservation state
    let mut ov_l = BudgetLedgerRs::new(true);
    ov_l.configure_scope("team:a", 1000, 0, 0).unwrap();
    ov_l.configure_scope("team:b", i64::MAX, i64::MAX - 5, 0).unwrap();
    ov_l.reserve("ro", &["team:a".to_string(), "team:b".to_string()], 5).unwrap();
    ov_l.mark_dispatched("ro").unwrap();
    assert_eq!(ov_l.settle("ro", 10).unwrap_err(), "BUDGET_ARITHMETIC_OVERFLOW");
    assert_eq!(ov_l.reservations["ro"].state, ReservationStateRs::Dispatched);
    assert_eq!(ov_l.scopes["team:a"].committed, 0);
    // P1-15: equal generation with missing digest rejected
    assert_eq!(
        evaluate_killswitch_rs(false, 2, 2, "abc", None, 100, 500, false, false),
        (false, "DENY", Some("KILLSWITCH_CONFLICTING_STATE"))
    );
    // P1-26: unsupported SQL dialect rejected & nested comments respected
    assert_eq!(validate_readonly_sql_rs("SELECT 1", "bogus_db", false), Err("SQL_UNSUPPORTED_DIALECT"));
    assert!(validate_readonly_sql_rs("SELECT /* outer /* inner */ still */ 1", "postgres", false).is_ok());
    assert!(validate_readonly_sql_rs("SELECT /* outer /* inner */ 1", "postgres", false).is_err());
    // P1-27: timestamp > 19 digits rejected & i128 abs diff safe
    assert_eq!(verify_signed_webhook_rs(wh_key, "12345678901234567890", &"0".repeat(64), b"{}", 100, 300, 1024), Err("WEBHOOK_TIMESTAMP_INVALID"));
    assert_eq!(verify_signed_webhook_rs(wh_key, "100", &"0".repeat(64), b"{}", i64::MIN, 300, 1024), Err("WEBHOOK_TIMESTAMP_EXPIRED"));

    // 7. Gate G3.1 Shared Vectors & Parity Regressions (Opus 5.6 + Astra 6.3 reconciled)
    let g31 = &v["gate_g3_1_conformance"];
    for case in g31["sql_vectors"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let res = validate_readonly_sql_rs(
            case["sql"].as_str().unwrap(),
            case["dialect"].as_str().unwrap(),
            case["allow_show"].as_bool().unwrap(),
        );
        assert_eq!(res.is_ok(), case["expected_ok"].as_bool().unwrap(), "g3.1 sql mismatch on {} ({:?})", id, res);
    }

    // Delivery-ID bound webhook verifier (no fallback to unbound)
    use zeroguard::g3_runtime::verify_signed_webhook_bound_rs;
    for case in g31["bound_webhook_vectors"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let did = case["delivery_id"].as_str().unwrap();
        let ts = case["timestamp"].as_str().unwrap();
        let body = case["body"].as_str().unwrap().as_bytes();
        let mut msg = Vec::new();
        msg.extend_from_slice(ts.as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(did.as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(body);
        let sig: String = zeroguard::conformance::hmac_sha256(wh_key, &msg)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        let res = verify_signed_webhook_bound_rs(wh_key, did, ts, &sig, body, case["now_s"].as_i64().unwrap(), 300, 1024 * 1024);
        if case["expected_ok"].as_bool().unwrap() {
            assert!(res.is_ok(), "{}", id);
            // Swapping delivery_id must fail even with valid sig for another id
            assert_eq!(
                verify_signed_webhook_bound_rs(wh_key, "dlv-other", ts, &sig, body, case["now_s"].as_i64().unwrap(), 300, 1024 * 1024),
                Err("WEBHOOK_SIGNATURE_INVALID")
            );
        } else {
            assert_eq!(res.unwrap_err(), case["expected_error"].as_str().unwrap(), "{}", id);
        }
    }

    // BudgetLedgerRs Default=hard_ceiling(true), reconfigure preserves live balances, TTL enforced
    let mut bl = BudgetLedgerRs::default();
    assert!(bl.hard_ceiling());
    bl.configure_scope("team:t_cfg", 1000, 0, 0).unwrap();
    bl.reserve_with_ttl("r_ttl", &["team:t_cfg".to_string()], 250, 500, 1000).unwrap();
    bl.configure_scope("team:t_cfg", 2000, 0, 0).unwrap();
    assert_eq!(bl.scopes["team:t_cfg"].limit, 2000);
    assert_eq!(bl.scopes["team:t_cfg"].reserved, 250);
    assert_eq!(bl.expire_at("r_ttl", 1499), Err("BUDGET_RESERVATION_NOT_EXPIRED"));
    assert_eq!(bl.mark_dispatched_at("r_ttl", 1500), Err("BUDGET_RESERVATION_EXPIRED"));
    assert!(bl.expire_at("r_ttl", 1500).is_ok());
    assert_eq!(bl.scopes["team:t_cfg"].reserved, 0);
}

#[test]
fn test_gate_g4_runtime_vectors() {
    use std::collections::{HashMap, HashSet};
    use zeroguard::g4_runtime::{
        acl_filter_graph_traversal_rs, classify_otlp_response_rs, verify_audit_chain_rs,
        AuditChainEventRs, GraphIdentityRs, GroupMembershipStateRs, SymbolAclRs,
    };

    let v = load_vectors();
    let g4 = &v["gate_g4_conformance"];

    // 1. Audit chain verification vectors
    for case in g4["audit_chain_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let events: Vec<AuditChainEventRs> = case["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| AuditChainEventRs {
                seq_no: e["seq_no"].as_i64().unwrap(),
                event_id: e["event_id"].as_str().unwrap().to_string(),
                tenant_id: e["tenant_id"].as_str().unwrap().to_string(),
                event_class: e["event_class"].as_str().unwrap().to_string(),
                event_type: e["event_type"].as_str().unwrap().to_string(),
                actor_principal: e["actor_principal"].as_str().unwrap().to_string(),
                occurred_at_ms: e["occurred_at_ms"].as_i64().unwrap(),
                salted_payload_digest: e["salted_payload_digest"].as_str().unwrap().to_string(),
                tombstone_target_event_id: e["tombstone_target_event_id"].as_str().map(String::from),
                prev_hash: e["prev_hash"].as_str().unwrap().to_string(),
                event_hash: e["event_hash"].as_str().unwrap().to_string(),
            })
            .collect();
        let mut payloads: HashMap<String, (String, Vec<u8>)> = HashMap::new();
        for (k, val) in case["payloads"].as_object().unwrap() {
            payloads.insert(
                k.clone(),
                (
                    val["salt_b64"].as_str().unwrap().to_string(),
                    val["payload_utf8"].as_str().unwrap().as_bytes().to_vec(),
                ),
            );
        }
        let res = verify_audit_chain_rs(&events, &payloads);
        assert_eq!(res.chain_integrity_ok, case["expected_chain_ok"].as_bool().unwrap(), "{}", id);
        assert_eq!(res.available_count, case["expected_available"].as_u64().unwrap() as usize, "{}", id);
        assert_eq!(res.erased_tombstone_count, case["expected_erased_tombstone"].as_u64().unwrap() as usize, "{}", id);
        assert_eq!(res.missing_unexplained_count, case["expected_missing_unexplained"].as_u64().unwrap() as usize, "{}", id);
        assert_eq!(res.digest_mismatch_count, case["expected_digest_mismatch"].as_u64().unwrap() as usize, "{}", id);
        assert_eq!(res.error_code, case["expected_error"].as_str(), "{}", id);
    }

    // 2. OTLP partialSuccess classification vectors
    for case in g4["otlp_classification_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let got = classify_otlp_response_rs(
            case["status"].as_u64().unwrap() as u16,
            case["rejected"].as_u64().unwrap() as usize,
            case["sent"].as_u64().unwrap() as usize,
            case["attempt"].as_u64().unwrap() as usize,
            case["max_attempts"].as_u64().unwrap() as usize,
        );
        assert_eq!(got, case["expected"].as_str().unwrap(), "{}", id);
    }

    // 3. ACL-first AST code graph traversal vectors
    let to_set = |val: &Value| -> HashSet<String> {
        val.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect()
    };
    for case in g4["ast_acl_traversal_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let mut nodes: HashMap<String, SymbolAclRs> = HashMap::new();
        for (nid, a) in case["nodes"].as_object().unwrap() {
            nodes.insert(
                nid.clone(),
                SymbolAclRs {
                    tenant_id: a["tenant_id"].as_str().unwrap().to_string(),
                    required_scopes: to_set(&a["required_scopes"]),
                    required_groups: to_set(&a["required_groups"]),
                    denied_groups: to_set(&a["denied_groups"]),
                    allowed_principals: to_set(&a["allowed_principals"]),
                },
            );
        }
        let edges: Vec<(String, String)> = case["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_str().unwrap().to_string(), e[1].as_str().unwrap().to_string()))
            .collect();
        let ident_v = &case["identity"];
        let gms = if ident_v["group_membership_state"].as_str().unwrap() == "KNOWN" {
            GroupMembershipStateRs::Known
        } else {
            GroupMembershipStateRs::Unknown
        };
        let identity = GraphIdentityRs {
            tenant_id: ident_v["tenant_id"].as_str().unwrap().to_string(),
            principal_id: ident_v["principal_id"].as_str().unwrap().to_string(),
            scopes: to_set(&ident_v["scopes"]),
            groups: to_set(&ident_v["groups"]),
            group_membership_state: gms,
        };
        let seeds: Vec<String> = case["seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        let (kept_n, kept_e) = acl_filter_graph_traversal_rs(
            &nodes,
            &edges,
            &identity,
            &seeds,
            case["max_hops"].as_u64().unwrap() as usize,
            case["max_nodes"].as_u64().unwrap() as usize,
        );
        let exp_n: Vec<String> = case["expected_nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        let exp_e: Vec<(String, String)> = case["expected_edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_str().unwrap().to_string(), e[1].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(kept_n, exp_n, "nodes mismatch on {}", id);
        assert_eq!(kept_e, exp_e, "edges mismatch on {}", id);
    }
}
