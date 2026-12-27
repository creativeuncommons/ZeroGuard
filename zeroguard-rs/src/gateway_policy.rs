//! ZeroGuard v2.0 Gate G2 — Pure-Rust EgressPolicy, Immutable RetentionManifest & Dual-Protocol Gateway Validation
//!
//! Zero new Cargo dependencies: built exclusively on Rust `std` + existing `serde_json`.
//! Mirrors `egress_policy.py`, `retention_policy.py`, and `gateway_v2.py` contracts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use serde_json::{json, Value};

use crate::conformance::jcs_sha256_value;

fn has_cc(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn is_non_blank_no_cc(s: &str) -> bool {
    !s.trim().is_empty() && !has_cc(s)
}

// ---------------------------------------------------------------------------
// EgressPolicy Parity (IPv4/IPv6 CIDR + strict ::ffff:0:0/96 IPv4 mapping)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128, prefix: u32 },
}

impl CidrNet {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.is_empty() || has_cc(raw) {
            return Err("EGRESS_IP_DENIED");
        }
        let (addr_s, prefix_s) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        let ip: IpAddr = addr_s.parse().map_err(|_| "EGRESS_IP_DENIED")?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_s {
                    Some(p) => p.parse().map_err(|_| "EGRESS_IP_DENIED")?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err("EGRESS_IP_DENIED");
                }
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_s {
                    Some(p) => p.parse().map_err(|_| "EGRESS_IP_DENIED")?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err("EGRESS_IP_DENIED");
                }
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                    prefix,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            // Match IPv4 ONLY against IPv6 CIDRs strictly within ::ffff:0:0/96
            (Self::V6 { network, mask, prefix }, IpAddr::V4(v4)) => {
                if prefix < 96 || (network >> 32) != 0xffff {
                    return false;
                }
                let mapped = u128::from(v4.to_ipv6_mapped());
                (mapped & mask) == network
            }
            _ => false,
        }
    }
}

fn normalize_ip_str(raw: &str) -> Result<IpAddr, &'static str> {
    if raw.is_empty() || has_cc(raw) || raw.contains('%') {
        return Err("EGRESS_IP_DENIED");
    }
    let ip: IpAddr = raw.parse().map_err(|_| "EGRESS_IP_DENIED")?;
    Ok(match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    })
}

fn is_valid_ascii_hostname(host: &str) -> bool {
    if host.is_empty() || !host.is_ascii() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let b = label.as_bytes();
        if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-') {
            return false;
        }
    }
    true
}

fn host_matches_pattern(host_low: &str, pat_low: &str) -> bool {
    if let Some(suffix) = pat_low.strip_prefix("*.") {
        host_low.ends_with(&format!(".{}", suffix)) && host_low.len() > suffix.len() + 1
    } else {
        host_low == pat_low
    }
}

#[derive(Debug, Clone)]
pub struct EgressRule {
    pub allowed_cidrs: Vec<CidrNet>,
    pub allowed_hosts: Option<Vec<String>>,
    pub allowed_ports: Vec<u16>,
    pub allow_http_plaintext: bool,
}

impl EgressRule {
    pub fn matches_target(&self, host_low: &str, port: u16, scheme: &str) -> bool {
        if scheme == "http" && !self.allow_http_plaintext {
            return false;
        }
        if !self.allowed_ports.contains(&port) {
            return false;
        }
        if let Some(hosts) = self.allowed_hosts.as_ref() {
            if !hosts.iter().any(|p| host_matches_pattern(host_low, &p.to_ascii_lowercase())) {
                return false;
            }
        }
        true
    }

    pub fn permits_ip(&self, ip: IpAddr) -> bool {
        self.allowed_cidrs.iter().any(|c| c.contains(ip))
    }
}

#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub rules: Vec<EgressRule>,
    pub policy_revision: u64,
}

impl EgressPolicy {
    /// Returns Ok(pinned_ip_string) iff host/port/scheme match AND EVERY resolved IP is allowed
    /// (and matches the normalized literal host IP if `host` is an IP literal).
    pub fn validate_resolved_ips(
        &self,
        host: &str,
        port: u16,
        scheme: &str,
        resolved_ips: &[&str],
    ) -> Result<String, &'static str> {
        if scheme != "https" && scheme != "http" {
            return Err("EGRESS_SCHEME_DENIED");
        }
        if port == 0 {
            return Err("EGRESS_PORT_DENIED");
        }
        if host.is_empty() || has_cc(host) || host.chars().any(char::is_whitespace) || host.contains('@') {
            return Err("EGRESS_HOST_DENIED");
        }
        let host_trimmed = host.trim_start_matches('[').trim_end_matches(']');
        if host_trimmed.is_empty() || !host_trimmed.is_ascii() {
            return Err("EGRESS_HOST_DENIED");
        }
        let host_low = host_trimmed.to_ascii_lowercase();
        let host_ip_opt = normalize_ip_str(&host_low).ok();
        if host_ip_opt.is_none() && !is_valid_ascii_hostname(&host_low) {
            return Err("EGRESS_HOST_DENIED");
        }
        if self.rules.is_empty() {
            return Err("EGRESS_DEFAULT_DENY");
        }
        let matching: Vec<&EgressRule> = self
            .rules
            .iter()
            .filter(|r| r.matches_target(&host_low, port, scheme))
            .collect();
        if matching.is_empty() {
            return Err("EGRESS_HOST_DENIED");
        }
        if resolved_ips.is_empty() {
            return Err("EGRESS_DNS_EMPTY");
        }
        let mut parsed: Vec<IpAddr> = Vec::with_capacity(resolved_ips.len());
        for raw_ip in resolved_ips {
            let ip = normalize_ip_str(raw_ip)?;
            if let Some(hip) = host_ip_opt {
                if ip != hip {
                    return Err("EGRESS_IP_DENIED");
                }
            }
            if !matching.iter().any(|r| r.permits_ip(ip)) {
                return Err("EGRESS_IP_DENIED");
            }
            parsed.push(ip);
        }
        let pinned = host_ip_opt.unwrap_or(parsed[0]);
        Ok(match pinned {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                let _: Ipv6Addr = v6;
                v6.to_string()
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Immutable, Validated & RFC 8785-Digested RetentionManifest Parity
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct RetentionAttestation {
    route_id: String,
    protocol: String,
    provider: String,
    account_or_project: String,
    endpoint: String,
    model: String,
    region: String,
    owner: String,
    verified_at_ms: i64,
    expires_at_ms: i64,
    feature_eligibility: HashSet<String>,
    authorized_fallbacks: Vec<String>,
    zdr_contractual_attestation_ref: Option<String>,
}

impl RetentionAttestation {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        route_id: &str,
        protocol: &str,
        provider: &str,
        account_or_project: &str,
        endpoint: &str,
        model: &str,
        region: &str,
        owner: &str,
        verified_at_ms: i64,
        expires_at_ms: i64,
        feature_eligibility: Vec<String>,
        authorized_fallbacks: Vec<String>,
        zdr_contractual_attestation_ref: Option<String>,
    ) -> Result<Self, &'static str> {
        for s in [route_id, provider, account_or_project, endpoint, model, region, owner] {
            if !is_non_blank_no_cc(s) {
                return Err("RETENTION_ATTESTATION_INVALID");
            }
        }
        let expected_ep = match protocol {
            "openai" => "/v1/chat/completions",
            "anthropic" => "/v1/messages",
            _ => return Err("RETENTION_ATTESTATION_INVALID"),
        };
        if endpoint != expected_ep {
            return Err("RETENTION_ATTESTATION_INVALID");
        }
        if verified_at_ms < 0 || verified_at_ms >= expires_at_ms {
            return Err("RETENTION_ATTESTATION_INVALID");
        }
        let mut feats = HashSet::new();
        for f in feature_eligibility {
            if !is_non_blank_no_cc(&f) {
                return Err("RETENTION_ATTESTATION_INVALID");
            }
            feats.insert(f);
        }
        let mut fb_seen = HashSet::new();
        for fb in &authorized_fallbacks {
            if !is_non_blank_no_cc(fb) || !fb_seen.insert(fb.as_str()) {
                return Err("RETENTION_ATTESTATION_INVALID");
            }
        }
        if let Some(ref r) = zdr_contractual_attestation_ref {
            if !is_non_blank_no_cc(r) {
                return Err("RETENTION_ATTESTATION_INVALID");
            }
        }
        Ok(Self {
            route_id: route_id.to_string(),
            protocol: protocol.to_string(),
            provider: provider.to_string(),
            account_or_project: account_or_project.to_string(),
            endpoint: endpoint.to_string(),
            model: model.to_string(),
            region: region.to_string(),
            owner: owner.to_string(),
            verified_at_ms,
            expires_at_ms,
            feature_eligibility: feats,
            authorized_fallbacks,
            zdr_contractual_attestation_ref,
        })
    }

    pub fn route_id(&self) -> &str {
        &self.route_id
    }

    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    fn to_digest_value(&self) -> Value {
        let mut feats: Vec<&String> = self.feature_eligibility.iter().collect();
        feats.sort();
        json!({
            "route_id": self.route_id,
            "protocol": self.protocol,
            "provider": self.provider,
            "account_or_project": self.account_or_project,
            "endpoint": self.endpoint,
            "model": self.model,
            "region": self.region,
            "owner": self.owner,
            "verified_at_ms": self.verified_at_ms.to_string(),
            "expires_at_ms": self.expires_at_ms.to_string(),
            "feature_eligibility": feats,
            "authorized_fallbacks": self.authorized_fallbacks,
            "zdr_contractual_attestation_ref": self.zdr_contractual_attestation_ref,
        })
    }
}

#[derive(Debug, Clone)]
pub struct RetentionManifest {
    attestations: BTreeMap<String, RetentionAttestation>,
    manifest_sha256: String,
}

impl RetentionManifest {
    pub fn new(entries: Vec<RetentionAttestation>) -> Result<Self, &'static str> {
        let mut by_id: BTreeMap<String, RetentionAttestation> = BTreeMap::new();
        for att in entries {
            if by_id.contains_key(&att.route_id) {
                return Err("RETENTION_ATTESTATION_INVALID");
            }
            by_id.insert(att.route_id.clone(), att);
        }
        // Validate fallback existence, same-protocol restriction, and no self-loops
        for (rid, att) in &by_id {
            for fb in &att.authorized_fallbacks {
                if fb == rid {
                    return Err("RETENTION_FALLBACK_CYCLE");
                }
                let target = by_id.get(fb).ok_or("RETENTION_FALLBACK_MISSING")?;
                if target.protocol != att.protocol {
                    return Err("RETENTION_FALLBACK_PROTOCOL_MISMATCH");
                }
            }
        }
        // DFS 3-color cycle detection
        let mut state: HashMap<&str, u8> = HashMap::new();
        fn visit<'a>(
            node: &'a str,
            by_id: &'a BTreeMap<String, RetentionAttestation>,
            state: &mut HashMap<&'a str, u8>,
        ) -> Result<(), &'static str> {
            match state.get(node).copied().unwrap_or(0) {
                1 => return Err("RETENTION_FALLBACK_CYCLE"),
                2 => return Ok(()),
                _ => {}
            }
            state.insert(node, 1);
            for nxt in &by_id[node].authorized_fallbacks {
                visit(nxt.as_str(), by_id, state)?;
            }
            state.insert(node, 2);
            Ok(())
        }
        for rid in by_id.keys() {
            visit(rid.as_str(), &by_id, &mut state)?;
        }
        let mut routes_map = serde_json::Map::new();
        for (rid, att) in &by_id {
            routes_map.insert(rid.clone(), att.to_digest_value());
        }
        let digest = jcs_sha256_value(&json!({"routes": Value::Object(routes_map)}))
            .map_err(|_| "RETENTION_ATTESTATION_INVALID")?;
        Ok(Self {
            attestations: by_id,
            manifest_sha256: digest,
        })
    }

    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    pub fn evaluate(
        &self,
        route_id: &str,
        requested_features: &[&str],
        now_ms: i64,
        account_or_project: Option<&str>,
        model: Option<&str>,
    ) -> (&'static str, Option<&'static str>, &'static str) {
        let att = match self.attestations.get(route_id) {
            Some(a) => a,
            None => return ("DENY", Some("RETENTION_POLICY_DENIED"), "absent"),
        };
        if let Some(acct) = account_or_project {
            if acct != att.account_or_project {
                return ("DENY", Some("RETENTION_POLICY_DENIED"), "failed");
            }
        }
        if let Some(m) = model {
            if m != att.model {
                return ("DENY", Some("RETENTION_MODEL_MISMATCH"), "failed");
            }
        }
        if now_ms < 0 || now_ms < att.verified_at_ms {
            return ("DENY", Some("RETENTION_ATTESTATION_INVALID"), "unverified");
        }
        if now_ms >= att.expires_at_ms {
            return ("DENY", Some("RETENTION_ATTESTATION_EXPIRED"), "stale");
        }
        for feat in requested_features {
            if !att.feature_eligibility.contains(*feat) {
                return ("DENY", Some("RETENTION_FEATURE_DENIED"), "failed");
            }
        }
        let ev = if att
            .zdr_contractual_attestation_ref
            .as_deref()
            .map_or(false, |s| !s.trim().is_empty())
        {
            "externally_attested"
        } else {
            "configured"
        };
        ("ALLOW", None, ev)
    }
}

// ---------------------------------------------------------------------------
// Dual-Protocol Endpoint & Request-Feature Allowlist Parity
// ---------------------------------------------------------------------------
pub fn validate_gateway_endpoint(method: &str, raw_path: &str) -> Result<&'static str, &'static str> {
    if has_cc(method) || has_cc(raw_path) {
        return Err("ENDPOINT_DENIED");
    }
    if raw_path.contains('?') || raw_path.contains('#') || raw_path.contains("..") || raw_path.contains("//") {
        return Err("ENDPOINT_DENIED");
    }
    match (method.to_ascii_uppercase().as_str(), raw_path) {
        ("POST", "/v1/chat/completions") => Ok("openai"),
        ("POST", "/v1/messages") => Ok("anthropic"),
        ("GET", "/health") => Ok("health"),
        _ => Err("ENDPOINT_DENIED"),
    }
}

fn validate_anthropic_tool_choice_rs(tc: &Value) -> Result<(), &'static str> {
    let obj = tc.as_object().ok_or("REQUEST_INVALID")?;
    let ttype = obj.get("type").and_then(|v| v.as_str()).ok_or("SERVER_TOOL_DENIED")?;
    match ttype {
        "auto" | "any" | "none" => {
            if obj.keys().any(|k| k != "type" && k != "disable_parallel_tool_use") {
                return Err("REQUEST_INVALID");
            }
        }
        "tool" => {
            if obj.keys().any(|k| k != "type" && k != "name" && k != "disable_parallel_tool_use") {
                return Err("REQUEST_INVALID");
            }
            if !obj.get("name").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc) {
                return Err("REQUEST_INVALID");
            }
        }
        _ => return Err("SERVER_TOOL_DENIED"),
    }
    if let Some(dpu) = obj.get("disable_parallel_tool_use") {
        if !dpu.is_boolean() {
            return Err("REQUEST_INVALID");
        }
    }
    Ok(())
}

fn validate_content_blocks_no_remote_fetch_rs(messages: &[Value], protocol: &str) -> Result<(), &'static str> {
    for msg in messages {
        let mobj = msg.as_object().ok_or("REQUEST_INVALID")?;
        let role = mobj.get("role").and_then(|v| v.as_str()).ok_or("REQUEST_INVALID")?;
        if protocol == "openai" {
            if !matches!(role, "system" | "developer" | "user" | "assistant" | "tool") {
                return Err("REQUEST_INVALID");
            }
            if mobj.contains_key("function_call") {
                return Err("SERVER_TOOL_DENIED");
            }
            if mobj.keys().any(|k| !matches!(k.as_str(), "role" | "content" | "name" | "tool_calls" | "tool_call_id" | "refusal")) {
                return Err("REQUEST_INVALID");
            }
            for sf in ["name", "refusal", "tool_call_id"] {
                if let Some(v) = mobj.get(sf) {
                    if !v.is_null() && !v.is_string() {
                        return Err("REQUEST_INVALID");
                    }
                }
            }
            if let Some(tcs) = mobj.get("tool_calls") {
                if !tcs.is_null() {
                    let arr = tcs.as_array().ok_or("REQUEST_INVALID")?;
                    for tc in arr {
                        let tobj = tc.as_object().ok_or("REQUEST_INVALID")?;
                        if tobj.keys().any(|k| !matches!(k.as_str(), "id" | "type" | "function")) {
                            return Err("REQUEST_INVALID");
                        }
                        if tobj.get("type").and_then(|v| v.as_str()) != Some("function") {
                            return Err("SERVER_TOOL_DENIED");
                        }
                        let fnobj = tobj.get("function").and_then(|v| v.as_object()).ok_or("REQUEST_INVALID")?;
                        if fnobj.keys().any(|k| !matches!(k.as_str(), "name" | "arguments")) {
                            return Err("REQUEST_INVALID");
                        }
                        if !fnobj.get("name").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc) {
                            return Err("REQUEST_INVALID");
                        }
                        let args_s = fnobj.get("arguments").and_then(|v| v.as_str()).ok_or("REQUEST_INVALID")?;
                        if args_s.trim().is_empty() {
                            return Err("REQUEST_INVALID");
                        }
                        let parsed = crate::conformance::parse_json_strict(args_s).map_err(|_| "REQUEST_INVALID")?;
                        if !matches!(parsed, crate::conformance::StrictJson::Obj(_)) {
                            return Err("REQUEST_INVALID");
                        }
                    }
                }
            }
            if let Some(content) = mobj.get("content") {
                if content.is_null() || content.is_string() {
                    continue;
                }
                let arr = content.as_array().ok_or("REQUEST_INVALID")?;
                for blk in arr {
                    let bobj = blk.as_object().ok_or("REQUEST_INVALID")?;
                    let btype = bobj.get("type").and_then(|v| v.as_str());
                    if btype == Some("image_url") || bobj.contains_key("image_url") {
                        return Err("SERVER_TOOL_DENIED");
                    }
                    if btype == Some("file") || bobj.contains_key("file_id") {
                        return Err("REQUEST_FIELD_DENIED");
                    }
                    if btype != Some("text") {
                        return Err("REQUEST_INVALID");
                    }
                    if bobj.keys().any(|k| !matches!(k.as_str(), "type" | "text"))
                        || !bobj.get("text").map_or(false, Value::is_string)
                    {
                        return Err("REQUEST_INVALID");
                    }
                }
            }
        } else {
            if !matches!(role, "user" | "assistant") {
                return Err("REQUEST_INVALID");
            }
            if mobj.keys().any(|k| !matches!(k.as_str(), "role" | "content")) {
                return Err("REQUEST_INVALID");
            }
            let content = mobj.get("content").ok_or("REQUEST_INVALID")?;
            if content.is_string() {
                continue;
            }
            let arr = content.as_array().ok_or("REQUEST_INVALID")?;
            for blk in arr {
                let bobj = blk.as_object().ok_or("REQUEST_INVALID")?;
                let btype = bobj.get("type").and_then(|v| v.as_str());
                match btype {
                    Some("text") => {
                        if bobj.keys().any(|k| !matches!(k.as_str(), "type" | "text" | "cache_control"))
                            || !bobj.get("text").map_or(false, Value::is_string)
                        {
                            return Err("REQUEST_INVALID");
                        }
                    }
                    Some("thinking") => {
                        if bobj.keys().any(|k| !matches!(k.as_str(), "type" | "thinking" | "signature"))
                            || !bobj.get("thinking").map_or(false, Value::is_string)
                        {
                            return Err("REQUEST_INVALID");
                        }
                        if let Some(sig) = bobj.get("signature") {
                            if !sig.is_string() {
                                return Err("REQUEST_INVALID");
                            }
                        }
                    }
                    Some("redacted_thinking") => {
                        if bobj.keys().any(|k| !matches!(k.as_str(), "type" | "data"))
                            || !bobj.get("data").map_or(false, Value::is_string)
                        {
                            return Err("REQUEST_INVALID");
                        }
                    }
                    Some("tool_use") => {
                        if bobj.keys().any(|k| !matches!(k.as_str(), "type" | "id" | "name" | "input" | "cache_control"))
                            || !bobj.get("id").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc)
                            || !bobj.get("name").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc)
                            || !bobj.get("input").map_or(false, Value::is_object)
                        {
                            return Err("REQUEST_INVALID");
                        }
                    }
                    Some("document") => {
                        if bobj.keys().any(|k| !matches!(k.as_str(), "type" | "source" | "title" | "context" | "cache_control")) {
                            return Err("REQUEST_INVALID");
                        }
                        for mf in ["title", "context"] {
                            if let Some(mv) = bobj.get(mf) {
                                if !mv.is_null() && !mv.is_string() {
                                    return Err("REQUEST_INVALID");
                                }
                            }
                        }
                        let src = bobj.get("source").and_then(|v| v.as_object()).ok_or("SERVER_TOOL_DENIED")?;
                        if src.keys().any(|k| !matches!(k.as_str(), "type" | "media_type" | "data"))
                            || src.get("type").and_then(|v| v.as_str()) != Some("text")
                            || !src.get("data").map_or(false, Value::is_string)
                        {
                            return Err("SERVER_TOOL_DENIED");
                        }
                    }
                    Some("tool_result") => {
                        if bobj.keys().any(|k| !matches!(k.as_str(), "type" | "tool_use_id" | "content" | "is_error" | "cache_control"))
                            || !bobj.get("tool_use_id").map_or(false, Value::is_string)
                        {
                            return Err("REQUEST_INVALID");
                        }
                        if let Some(rc) = bobj.get("content") {
                            if rc.is_null() || rc.is_string() {
                                continue;
                            }
                            let sub_arr = rc.as_array().ok_or("REQUEST_INVALID")?;
                            for sub in sub_arr {
                                let sobj = sub.as_object().ok_or("SERVER_TOOL_DENIED")?;
                                if sobj.get("type").and_then(|v| v.as_str()) != Some("text")
                                    || !sobj.get("text").map_or(false, Value::is_string)
                                {
                                    return Err("SERVER_TOOL_DENIED");
                                }
                                if sobj.keys().any(|k| !matches!(k.as_str(), "type" | "text" | "cache_control")) {
                                    return Err("REQUEST_INVALID");
                                }
                            }
                        }
                    }
                    _ => return Err("REQUEST_INVALID"),
                }
            }
        }
    }
    Ok(())
}

pub fn validate_gateway_request(
    protocol: &str,
    body: &Value,
    anthropic_betas: &[&str],
    allowed_anthropic_betas: &[&str],
) -> Result<(), &'static str> {
    let obj = body.as_object().ok_or("REQUEST_INVALID")?;
    match protocol {
        "openai" => {
            const ALLOWED: &[&str] = &[
                "model", "messages", "tools", "tool_choice", "parallel_tool_calls",
                "temperature", "top_p", "n", "stream", "stream_options", "stop",
                "max_tokens", "max_completion_tokens", "presence_penalty",
                "frequency_penalty", "logit_bias", "seed", "response_format",
                "reasoning_effort", "user", "store",
            ];
            if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
                return Err("REQUEST_FIELD_DENIED");
            }
            if !obj.get("model").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc) {
                return Err("REQUEST_INVALID");
            }
            if let Some(msgs) = obj.get("messages").and_then(|v| v.as_array()) {
                if msgs.is_empty() {
                    return Err("REQUEST_INVALID");
                }
                validate_content_blocks_no_remote_fetch_rs(msgs, "openai")?;
            } else {
                return Err("REQUEST_INVALID");
            }
            if let Some(stream) = obj.get("stream") {
                if !stream.is_boolean() {
                    return Err("REQUEST_INVALID");
                }
            }
            if let Some(store) = obj.get("store") {
                match store.as_bool() {
                    Some(true) => return Err("RETENTION_STORE_FORBIDDEN"),
                    Some(false) => {}
                    None => return Err("REQUEST_INVALID"),
                }
            }
            if let Some(rf) = obj.get("response_format") {
                if !rf.is_null() {
                    let rfobj = rf.as_object().ok_or("REQUEST_INVALID")?;
                    match rfobj.get("type").and_then(|v| v.as_str()) {
                        Some("text") | Some("json_object") => {
                            if rfobj.len() != 1 {
                                return Err("REQUEST_INVALID");
                            }
                        }
                        Some("json_schema") => {
                            if rfobj.len() != 2 || !rfobj.contains_key("json_schema") {
                                return Err("REQUEST_INVALID");
                            }
                            let jsobj = rfobj.get("json_schema").and_then(|v| v.as_object()).ok_or("REQUEST_INVALID")?;
                            if jsobj.keys().any(|k| !matches!(k.as_str(), "name" | "description" | "schema" | "strict"))
                                || !jsobj.get("name").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc)
                            {
                                return Err("REQUEST_INVALID");
                            }
                        }
                        _ => return Err("REQUEST_INVALID"),
                    }
                }
            }
            if let Some(tools) = obj.get("tools") {
                if !tools.is_null() {
                    let arr = tools.as_array().ok_or("REQUEST_INVALID")?;
                    for t in arr {
                        let tobj = t.as_object().ok_or("SERVER_TOOL_DENIED")?;
                        if tobj.keys().any(|k| !matches!(k.as_str(), "type" | "function")) {
                            return Err("REQUEST_INVALID");
                        }
                        if tobj.get("type").and_then(|v| v.as_str()) != Some("function") {
                            return Err("SERVER_TOOL_DENIED");
                        }
                        let fnobj = tobj.get("function").and_then(|v| v.as_object()).ok_or("REQUEST_INVALID")?;
                        if fnobj.keys().any(|k| !matches!(k.as_str(), "name" | "description" | "parameters" | "strict")) {
                            return Err("REQUEST_INVALID");
                        }
                        if !fnobj.get("name").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc) {
                            return Err("REQUEST_INVALID");
                        }
                    }
                }
            }
            if let Some(tc) = obj.get("tool_choice") {
                if !tc.is_null() {
                    if let Some(s) = tc.as_str() {
                        if !matches!(s, "none" | "auto" | "required") {
                            return Err("SERVER_TOOL_DENIED");
                        }
                    } else if let Some(tobj) = tc.as_object() {
                        if tobj.len() != 2 || tobj.get("type").and_then(|v| v.as_str()) != Some("function") {
                            return Err("SERVER_TOOL_DENIED");
                        }
                        let fnobj = tobj.get("function").and_then(|v| v.as_object()).ok_or("REQUEST_INVALID")?;
                        if fnobj.len() != 1
                            || !fnobj.get("name").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc)
                        {
                            return Err("REQUEST_INVALID");
                        }
                    } else {
                        return Err("REQUEST_INVALID");
                    }
                }
            }
            if !anthropic_betas.is_empty() {
                return Err("HEADER_DENIED");
            }
            Ok(())
        }
        "anthropic" => {
            const ALLOWED: &[&str] = &[
                "model", "messages", "system", "max_tokens", "tools", "tool_choice",
                "temperature", "top_p", "top_k", "stop_sequences", "stream", "thinking",
            ];
            if obj.contains_key("mcp_servers") || obj.contains_key("container") {
                return Err("SERVER_TOOL_DENIED");
            }
            if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
                return Err("REQUEST_FIELD_DENIED");
            }
            if !obj.get("model").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc) {
                return Err("REQUEST_INVALID");
            }
            if let Some(sys) = obj.get("system") {
                if !sys.is_null() && !sys.is_string() {
                    let sarr = sys.as_array().ok_or("REQUEST_INVALID")?;
                    for sb in sarr {
                        let sobj = sb.as_object().ok_or("REQUEST_INVALID")?;
                        if sobj.get("type").and_then(|v| v.as_str()) != Some("text")
                            || !sobj.get("text").map_or(false, Value::is_string)
                        {
                            return Err("SERVER_TOOL_DENIED");
                        }
                        if sobj.keys().any(|k| !matches!(k.as_str(), "type" | "text" | "cache_control")) {
                            return Err("REQUEST_INVALID");
                        }
                    }
                }
            }
            if let Some(msgs) = obj.get("messages").and_then(|v| v.as_array()) {
                if msgs.is_empty() {
                    return Err("REQUEST_INVALID");
                }
                validate_content_blocks_no_remote_fetch_rs(msgs, "anthropic")?;
            } else {
                return Err("REQUEST_INVALID");
            }
            if let Some(stream) = obj.get("stream") {
                if !stream.is_boolean() {
                    return Err("REQUEST_INVALID");
                }
            }
            if let Some(mt) = obj.get("max_tokens") {
                if !mt.as_i64().map_or(false, |n| n >= 1) {
                    return Err("REQUEST_INVALID");
                }
            }
            if let Some(tools) = obj.get("tools") {
                if !tools.is_null() {
                    let arr = tools.as_array().ok_or("REQUEST_INVALID")?;
                    for t in arr {
                        let tobj = t.as_object().ok_or("SERVER_TOOL_DENIED")?;
                        if tobj.keys().any(|k| !matches!(k.as_str(), "name" | "type" | "description" | "input_schema" | "input_examples" | "cache_control")) {
                            return Err("REQUEST_INVALID");
                        }
                        match tobj.get("type") {
                            None | Some(Value::Null) => {}
                            Some(Value::String(s)) if s == "custom" => {}
                            _ => return Err("SERVER_TOOL_DENIED"),
                        }
                        if !tobj.get("name").and_then(|v| v.as_str()).map_or(false, is_non_blank_no_cc) {
                            return Err("REQUEST_INVALID");
                        }
                    }
                }
            }
            if let Some(tc) = obj.get("tool_choice") {
                if !tc.is_null() {
                    validate_anthropic_tool_choice_rs(tc)?;
                }
            }
            for beta in anthropic_betas {
                if !allowed_anthropic_betas.contains(beta) {
                    return Err("SERVER_TOOL_DENIED");
                }
            }
            Ok(())
        }
        _ => Err("ENDPOINT_DENIED"),
    }
}
