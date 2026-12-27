//! ZeroStack v2.0 Gate G4 Pure-Std Rust Runtime Parity Module (R1 Hardened)
//!
//! Zero new Cargo dependencies: built exclusively on std + existing `conformance` helpers
//! (`sha256_hex`, `jcs_dumps_value`, `constant_time_eq`) + `serde_json` + `sha2`.
//! Mirrors Python G4 kernels 1:1:
//! - `zeroloop-py/audit_outbox_v2.py::verify_audit_chain_kernel`
//! - `agenttrace-py/otlp_exporter_v2.py::classify_otlp_response`
//! - `hypergate-py/ast_code_graph.py::acl_filter_graph_traversal`

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::conformance::{constant_time_eq, jcs_dumps_value, sha256_hex};

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

// ---------------------------------------------------------------------------
// 1. Audit Chain Verification Kernel (mirrors `audit_outbox_v2.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AuditChainEventRs {
    pub seq_no: i64,
    pub event_id: String,
    pub tenant_id: String,
    pub event_class: String,
    pub event_type: String,
    pub actor_principal: String,
    pub occurred_at_ms: i64,
    pub salted_payload_digest: String,
    pub tombstone_target_event_id: Option<String>,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChainVerificationRs {
    pub chain_integrity_ok: bool,
    pub total_events: usize,
    pub available_count: usize,
    pub erased_tombstone_count: usize,
    pub missing_unexplained_count: usize,
    pub digest_mismatch_count: usize,
    pub unreadable_count: usize,
    pub tombstoned_but_present_count: usize,
    pub invalid_tombstone_count: usize,
    pub broken_at_seq: Option<i64>,
    pub error_code: Option<&'static str>,
    pub head_hash: String,
}

fn b64url_decode_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub fn base64url_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() {
        return Err("AUDIT_INVALID_BASE64");
    }
    let eq_count = input.bytes().rev().take_while(|&b| b == b'=').count();
    if eq_count > 2 {
        return Err("AUDIT_INVALID_BASE64");
    }
    let trimmed = &input[..input.len() - eq_count];
    if trimmed.is_empty() || trimmed.len() % 4 == 1 {
        return Err("AUDIT_INVALID_BASE64");
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let a = b64url_decode_char(bytes[i]).ok_or("AUDIT_INVALID_BASE64")?;
        let b = b64url_decode_char(bytes[i + 1]).ok_or("AUDIT_INVALID_BASE64")?;
        out.push((a << 2) | (b >> 4));
        if rem >= 3 {
            let c = b64url_decode_char(bytes[i + 2]).ok_or("AUDIT_INVALID_BASE64")?;
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if rem >= 4 {
                let d = b64url_decode_char(bytes[i + 3]).ok_or("AUDIT_INVALID_BASE64")?;
                out.push(((c & 0x03) << 6) | d);
            }
        }
        i += 4;
    }
    Ok(out)
}

pub fn compute_salted_payload_digest_rs(
    salt_b64: &str,
    canonical_payload_bytes: &[u8],
) -> Result<String, &'static str> {
    let salt_raw = base64url_decode(salt_b64)?;
    let salt_len: u32 = salt_raw
        .len()
        .try_into()
        .map_err(|_| "AUDIT_INVALID_SALT_LENGTH")?;
    let mut h = Sha256::new();
    h.update(b"zerostack.audit.payload.v1\x00");
    h.update(salt_len.to_be_bytes());
    h.update(&salt_raw);
    h.update(canonical_payload_bytes);
    let digest = h.finalize();
    Ok(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

#[allow(clippy::too_many_arguments)]
pub fn compute_chain_event_hash_rs(
    seq_no: i64,
    event_id: &str,
    tenant_id: &str,
    event_class: &str,
    event_type: &str,
    actor_principal: &str,
    occurred_at_ms: i64,
    salted_payload_digest: &str,
    tombstone_target_event_id: Option<&str>,
    prev_hash: &str,
) -> Result<String, &'static str> {
    let body = json!({
        "actor_principal": actor_principal,
        "event_class": event_class,
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at_ms": occurred_at_ms.to_string(),
        "prev_hash": prev_hash,
        "salted_payload_digest": salted_payload_digest,
        "seq_no": seq_no.to_string(),
        "tenant_id": tenant_id,
        "tombstone_target_event_id": tombstone_target_event_id.unwrap_or(""),
    });
    let canon = jcs_dumps_value(&body).map_err(|_| "AUDIT_JCS_ERROR")?;
    let mut buf = Vec::with_capacity(25 + canon.len());
    buf.extend_from_slice(b"zerostack.audit.chain.v1\x00");
    buf.extend_from_slice(canon.as_bytes());
    Ok(sha256_hex(&buf))
}

pub fn verify_audit_chain_rs(
    events: &[AuditChainEventRs],
    payloads: &HashMap<String, (String, Vec<u8>)>,
) -> AuditChainVerificationRs {
    verify_audit_chain_with_unreadable_rs(events, payloads, &HashSet::new())
}

pub fn verify_audit_chain_with_unreadable_rs(
    events: &[AuditChainEventRs],
    payloads: &HashMap<String, (String, Vec<u8>)>,
    unreadable_event_ids: &HashSet<String>,
) -> AuditChainVerificationRs {
    let mut prev = GENESIS_PREV_HASH.to_string();
    let mut seen_targets: HashMap<&str, (i64, &str, &str)> = HashMap::new();
    let mut valid_tombstones: HashSet<&str> = HashSet::new();
    let mut invalid_tombstones = 0usize;

    let mut available = 0usize;
    let mut erased_tombstoned = 0usize;
    let mut missing_unexplained = 0usize;
    let mut digest_mismatches = 0usize;
    let mut unreadable_cnt = 0usize;
    let mut tombstoned_present = 0usize;
    let mut chain_ok = true;
    let mut broken_seq: Option<i64> = None;
    let mut err_code: Option<&'static str> = None;
    let mut expected_seq: i64 = 1;

    // Pass 1: verify sequence, hash linkage, and strict tombstone semantics
    for ev in events {
        let mut event_ok = true;
        if ev.seq_no != expected_seq || !constant_time_eq(ev.prev_hash.as_bytes(), prev.as_bytes()) {
            event_ok = false;
            if chain_ok {
                chain_ok = false;
                broken_seq = Some(ev.seq_no);
                err_code = Some("AUDIT_CHAIN_LINK_BROKEN");
            }
        }
        let target_opt = ev
            .tombstone_target_event_id
            .as_deref()
            .filter(|s| !s.is_empty());
        let expected_hash_res = compute_chain_event_hash_rs(
            ev.seq_no,
            &ev.event_id,
            &ev.tenant_id,
            &ev.event_class,
            &ev.event_type,
            &ev.actor_principal,
            ev.occurred_at_ms,
            &ev.salted_payload_digest,
            target_opt,
            &ev.prev_hash,
        );
        let hash_ok = match expected_hash_res {
            Ok(h) if !h.is_empty() => constant_time_eq(h.as_bytes(), ev.event_hash.as_bytes()),
            _ => false,
        };
        if !hash_ok {
            event_ok = false;
            if chain_ok {
                chain_ok = false;
                broken_seq = Some(ev.seq_no);
                err_code = Some("AUDIT_EVENT_HASH_MISMATCH");
            }
        }

        if seen_targets.contains_key(ev.event_id.as_str()) {
            event_ok = false;
            if chain_ok {
                chain_ok = false;
                broken_seq = Some(ev.seq_no);
                err_code = Some("AUDIT_DUPLICATE_EVENT_ID");
            }
        }

        if ev.event_type == "ERASURE_TOMBSTONE" {
            let valid = event_ok && match target_opt {
                Some(tgt) => match seen_targets.get(tgt) {
                    Some(&(t_seq, t_ten, t_type)) => {
                        t_seq < ev.seq_no
                            && t_ten == ev.tenant_id.as_str()
                            && t_type != "ERASURE_TOMBSTONE"
                            && !valid_tombstones.contains(tgt)
                    }
                    None => false,
                },
                None => false,
            };
            if valid {
                if let Some(tgt) = target_opt {
                    valid_tombstones.insert(tgt);
                }
            } else {
                invalid_tombstones += 1;
                if chain_ok {
                    chain_ok = false;
                    broken_seq = Some(ev.seq_no);
                    err_code = Some("AUDIT_INVALID_TOMBSTONE");
                }
            }
        } else if target_opt.is_some() {
            invalid_tombstones += 1;
            if chain_ok {
                chain_ok = false;
                broken_seq = Some(ev.seq_no);
                err_code = Some("AUDIT_INVALID_TOMBSTONE");
            }
        }

        seen_targets.insert(
            ev.event_id.as_str(),
            (ev.seq_no, ev.tenant_id.as_str(), ev.event_type.as_str()),
        );
        prev = ev.event_hash.clone();
        expected_seq = ev.seq_no.saturating_add(1);
    }

    // Pass 2: independently report payload availability vs digest validity
    for ev in events {
        let eid = ev.event_id.as_str();
        if unreadable_event_ids.contains(eid) {
            unreadable_cnt += 1;
            if valid_tombstones.contains(eid) {
                tombstoned_present += 1;
            }
        } else if let Some((salt_b64, plain_bytes)) = payloads.get(eid) {
            if valid_tombstones.contains(eid) {
                tombstoned_present += 1;
            } else {
                match compute_salted_payload_digest_rs(salt_b64, plain_bytes) {
                    Ok(calc) if constant_time_eq(calc.as_bytes(), ev.salted_payload_digest.as_bytes()) => {
                        available += 1;
                    }
                    _ => {
                        digest_mismatches += 1;
                    }
                }
            }
        } else if valid_tombstones.contains(eid) {
            erased_tombstoned += 1;
        } else {
            missing_unexplained += 1;
        }
    }

    AuditChainVerificationRs {
        chain_integrity_ok: chain_ok,
        total_events: events.len(),
        available_count: available,
        erased_tombstone_count: erased_tombstoned,
        missing_unexplained_count: missing_unexplained,
        digest_mismatch_count: digest_mismatches,
        unreadable_count: unreadable_cnt,
        tombstoned_but_present_count: tombstoned_present,
        invalid_tombstone_count: invalid_tombstones,
        broken_at_seq: broken_seq,
        error_code: err_code,
        head_hash: prev,
    }
}

// ---------------------------------------------------------------------------
// 2. OTLP/HTTP JSON Response Classification (OTLP Spec Retry Table)
// ---------------------------------------------------------------------------

pub fn classify_otlp_response_rs(
    status_code: u16,
    rejected_count: usize,
    sent_count: usize,
    attempt: usize,
    max_attempts: usize,
) -> &'static str {
    if sent_count == 0 {
        return "EXPORTED";
    }
    if (200..300).contains(&status_code) {
        if rejected_count == 0 {
            return "EXPORTED";
        }
        if rejected_count < sent_count {
            return "PARTIAL_REJECTED";
        }
        if rejected_count == sent_count {
            return "PERMANENTLY_REJECTED";
        }
        return "INVALID_ACK";
    }
    // OTLP spec retryable HTTP status codes: 408, 429, 502, 503, 504 (+ transport error 0).
    // 500, 501, and all other 4xx/5xx are non-retryable per OpenTelemetry OTLP/HTTP spec.
    if status_code == 0 || matches!(status_code, 408 | 429 | 502 | 503 | 504) {
        return if attempt >= max_attempts {
            "DEAD_LETTERED"
        } else {
            "RETRYABLE"
        };
    }
    "PERMANENTLY_REJECTED"
}

// ---------------------------------------------------------------------------
// 3. ACL-First AST Code Graph Traversal (mirrors `ast_code_graph.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMembershipStateRs {
    Known,
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub struct SymbolAclRs {
    pub tenant_id: String,
    pub required_scopes: HashSet<String>,
    pub required_groups: HashSet<String>,
    pub denied_groups: HashSet<String>,
    pub allowed_principals: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct GraphIdentityRs {
    pub tenant_id: String,
    pub principal_id: String,
    pub scopes: HashSet<String>,
    pub groups: HashSet<String>,
    pub group_membership_state: GroupMembershipStateRs,
}

fn trim_ascii_ws(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

pub fn is_acl_authorized_rs(identity: &GraphIdentityRs, acl: &SymbolAclRs) -> bool {
    let id_ten = trim_ascii_ws(&identity.tenant_id);
    let acl_ten = trim_ascii_ws(&acl.tenant_id);
    let id_princ = trim_ascii_ws(&identity.principal_id);
    if id_ten.is_empty() || acl_ten.is_empty() || id_princ.is_empty() {
        return false;
    }
    if !id_ten.is_ascii() || !acl_ten.is_ascii() {
        return false;
    }
    if id_ten.to_ascii_lowercase() != acl_ten.to_ascii_lowercase() {
        return false;
    }
    if !acl.allowed_principals.is_empty() && !acl.allowed_principals.contains(&identity.principal_id)
    {
        return false;
    }
    if !acl.required_scopes.is_empty() && !acl.required_scopes.is_subset(&identity.scopes) {
        return false;
    }
    if !acl.required_groups.is_empty() || !acl.denied_groups.is_empty() {
        if identity.group_membership_state != GroupMembershipStateRs::Known {
            return false;
        }
        if !acl.denied_groups.is_empty() && !acl.denied_groups.is_disjoint(&identity.groups) {
            return false;
        }
        if !acl.required_groups.is_empty() && !acl.required_groups.is_subset(&identity.groups) {
            return false;
        }
    }
    true
}

pub fn acl_filter_graph_traversal_rs(
    nodes: &HashMap<String, SymbolAclRs>,
    edges: &[(String, String)],
    identity: &GraphIdentityRs,
    seeds: &[String],
    max_hops: usize,
    max_nodes: usize,
) -> (Vec<String>, Vec<(String, String)>) {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (src, dst) in edges {
        adj.entry(src.as_str()).or_default().push(dst.as_str());
    }
    for nbrs in adj.values_mut() {
        nbrs.sort_unstable();
        nbrs.dedup();
    }

    let sorted_seeds: BTreeSet<&str> = seeds.iter().map(|s| s.as_str()).collect();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut kept_nodes: Vec<String> = Vec::new();
    let mut kept_edges: Vec<(String, String)> = Vec::new();
    let mut queue: VecDeque<(&str, usize)> = VecDeque::new();

    for s in sorted_seeds {
        if let Some(acl) = nodes.get(s) {
            if is_acl_authorized_rs(identity, acl) {
                if kept_nodes.len() >= max_nodes {
                    break;
                }
                visited.insert(s);
                kept_nodes.push(s.to_string());
                queue.push_back((s, 0));
            }
        }
    }

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_hops {
            continue;
        }
        if let Some(nbrs) = adj.get(cur) {
            for &nxt in nbrs {
                let n_acl = match nodes.get(nxt) {
                    Some(a) => a,
                    None => continue,
                };
                if !is_acl_authorized_rs(identity, n_acl) {
                    // Never traverse through unauthorized intermediate nodes.
                    continue;
                }
                if !visited.contains(nxt) {
                    if kept_nodes.len() >= max_nodes {
                        continue;
                    }
                    visited.insert(nxt);
                    kept_nodes.push(nxt.to_string());
                    queue.push_back((nxt, depth + 1));
                }
                kept_edges.push((cur.to_string(), nxt.to_string()));
            }
        }
    }

    (kept_nodes, kept_edges)
}
