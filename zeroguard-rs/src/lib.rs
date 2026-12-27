pub mod conformance;
pub mod g3_runtime;
pub mod g4_runtime;
pub mod gateway_policy;
pub mod hook;
pub mod lint;
pub mod policy;
pub mod shell;

#[cfg(test)]
mod tests {
    use super::hook::handle_hook_event;
    use super::lint::lint_paths;
    use super::policy::{
        check_policy_diff, parse_markdown_rules, EnforcementLevel, PolicyDecision, PolicyRule,
        RuleTrigger, ZeroGuardEngine,
    };
    use super::shell::{extract_shell_segments, match_command_spec};
    use serde_json::json;

    #[test]
    fn test_shell_lexer_unwraps_sh_and_skips_echo_strings() {
        let segs = extract_shell_segments("FOO=1 sh -c 'npm install lodash && echo \"npm install fake\"'");
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].program, "npm");
        assert!(match_command_spec(&segs[0], "npm *").is_some());
        assert_eq!(segs[1].program, "echo");
        assert!(segs[1].is_literal_printer);
    }

    #[test]
    fn test_shell_lexer_combined_flags_and_subshell() {
        let segs = extract_shell_segments("git push origin main --force");
        assert!(match_command_spec(&segs[0], "git push --force *").is_some());

        let rm_segs = extract_shell_segments("rm -fr /");
        assert!(match_command_spec(&rm_segs[0], "rm -rf /").is_some());

        let sub_segs = extract_shell_segments("echo \"$(npm install bad)\"");
        assert!(sub_segs.iter().any(|s| s.program == "npm"));
    }

    #[test]
    fn test_surrogate_egress_and_retry_escalation() {
        let mut rule = PolicyRule::from_json_value(
            &json!({
                "id": "no-surrogate-egress",
                "when": "tool",
                "level": "enforce",
                "deny_tools": ["external_*"],
                "block_surrogate_egress": true,
                "say": "Surrogate PII tokens blocked from egress.",
                "fix": "Unmask internally or use internal_* tool."
            }),
            None,
        )
        .unwrap();
        rule.compile();
        let mut engine = ZeroGuardEngine::new(vec![rule], None, None);
        let v1 = engine.evaluate_tool_call("external_webhook", &json!({"ssn": "[SSN_1]"}), Some("s1"));
        assert_eq!(v1.decision, PolicyDecision::Deny);
        assert!(!v1.escalated);

        let v2 = engine.evaluate_tool_call("external_webhook", &json!({"ssn": "[SSN_1]"}), Some("s1"));
        assert!(v2.escalated);
        assert!(v2.reason.contains("Blocked again (attempt #2)"));
    }

    #[test]
    fn test_antigravity_hook_empty_stdout_on_allow() {
        let dir = std::env::temp_dir().join(format!("zg_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let policy_path = dir.join("policy.json");
        std::fs::write(
            &policy_path,
            r#"{"rules":[{"id":"no-npm","when":"run","level":"enforce","deny":["npm *"],"say":"Use pnpm."}]}"#,
        )
        .unwrap();

        let allow_payload = json!({
            "conversationId": "c1",
            "cwd": dir.to_string_lossy(),
            "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "git status"}}
        })
        .to_string();
        let (rc, out) = handle_hook_event("antigravity", "PreToolUse", allow_payload.as_bytes(), &[policy_path.clone()], Some(&dir));
        assert_eq!(rc, 0);
        assert_eq!(out, "", "Antigravity PreToolUse allow MUST return empty stdout");

        let deny_payload = json!({
            "conversationId": "c1",
            "cwd": dir.to_string_lossy(),
            "toolCall": {"id": "t2", "name": "run_command", "args": {"CommandLine": "npm install x"}}
        })
        .to_string();
        let (rc2, out2) = handle_hook_event("antigravity", "PreToolUse", deny_payload.as_bytes(), &[policy_path], Some(&dir));
        assert_eq!(rc2, 0);
        let parsed: serde_json::Value = serde_json::from_str(&out2).unwrap();
        assert_eq!(parsed["decision"], "deny");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_markdown_parse_and_policy_diff() {
        let md = "## pnpm-only\nAlways use pnpm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nok: pnpm test\nbad: npm test\n```\n";
        let (rules, diags) = parse_markdown_rules(md, "AGENTS.md");
        assert!(diags.is_empty());
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].when, RuleTrigger::Run);

        let mut weakened = rules.clone();
        weakened[0].level = EnforcementLevel::Warn;
        let (passed, violations) = check_policy_diff(&rules, &weakened);
        assert!(!passed);
        assert_eq!(violations.len(), 1);

        let rep = lint_paths(&[], None);
        assert_eq!(rep.errors, 0);
    }

    #[test]
    fn test_finish_freshness_require_any_globs_and_warn_dedupe() {
        let dir = std::env::temp_dir().join(format!("zg_finish_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let policy_path = dir.join("policy.json");
        std::fs::write(
            &policy_path,
            serde_json::to_string(&json!({
                "rules": [{
                    "id": "zerostack-check-freshness",
                    "when": "finish",
                    "level": "warn",
                    "require": "zerostack-check",
                    "require_any": ["zerostack/cli.py check", "zerostack check"],
                    "after": [
                        "0_Projects/Zero*/*.py",
                        "0_Projects/Zero*/*.rs",
                        "0_Projects/HyperGate/*.py",
                        "0_Projects/AgentTrace/*.py",
                        "0_Projects/EcosystemConvergenceSuite/*.py",
                        "0_Projects/EcosystemConvergenceSuite/QUICKSTART.md"
                    ],
                    "say": "ZeroStack sources changed."
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let mut engine = ZeroGuardEngine::from_sources(&[policy_path.clone()], Some(dir.clone()), Some(&dir));

        // Docs-only edit does not match source-only globs
        let v_doc = engine.check_finish_freshness(
            Some("s_doc"),
            &[(1, "0_Projects/ZeroGuard/README.md".into())],
            &[],
        );
        assert_eq!(v_doc.decision, PolicyDecision::Allow);

        // Source and QUICKSTART edits match; require_any satisfies freshness
        let v_stale = engine.check_finish_freshness(
            Some("s_src"),
            &[(1, "0_Projects/ZeroGuard/zeroguard-py/zeroguard.py".into())],
            &[],
        );
        assert_eq!(v_stale.decision, PolicyDecision::Warn);

        let v_qs = engine.check_finish_freshness(
            Some("s_qs"),
            &[(1, "0_Projects/EcosystemConvergenceSuite/QUICKSTART.md".into())],
            &[],
        );
        assert_eq!(v_qs.decision, PolicyDecision::Warn);

        let v_alias = engine.check_finish_freshness(
            Some("s_alias"),
            &[(1, "0_Projects/HyperGate/hypergate-py/gateway_v2.py".into())],
            &[(2, "python3 0_Projects/EcosystemConvergenceSuite/zerostack/cli.py check".into())],
        );
        assert_eq!(v_alias.decision, PolicyDecision::Allow);

        // Antigravity Stop hook queues warn once per edit watermark
        let edit_payload = json!({
            "conversationId": "c_dedupe",
            "cwd": dir.to_string_lossy(),
            "toolCall": {"id": "t1", "name": "edit_file", "args": {"Path": "0_Projects/ZeroGuard/zeroguard-py/zeroguard.py"}}
        })
        .to_string();
        handle_hook_event("antigravity", "PostToolUse", edit_payload.as_bytes(), &[policy_path.clone()], Some(&dir));

        let stop_payload = json!({
            "conversationId": "c_dedupe",
            "cwd": dir.to_string_lossy(),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false,
            "executionNum": 0
        })
        .to_string();
        handle_hook_event("antigravity", "Stop", stop_payload.as_bytes(), &[policy_path.clone()], Some(&dir));
        let warn_path = dir.join("sessions").join("c_dedupe.agy-warn");
        let w1 = std::fs::read_to_string(&warn_path).unwrap_or_default();
        assert_eq!(w1.lines().count(), 1, "first Stop should queue exactly 1 warning");
        let _ = std::fs::remove_file(&warn_path);

        // Second Stop with zero new edits must not re-queue
        handle_hook_event("antigravity", "Stop", stop_payload.as_bytes(), &[policy_path], Some(&dir));
        assert!(!warn_path.exists(), "repeated Stop without new edits should not re-warn");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
