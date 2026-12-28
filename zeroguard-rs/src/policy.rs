use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::shell::{extract_shell_segments, glob_match, match_command_spec};

pub const MAX_REASON_BYTES: usize = 600;
const SURROGATE_RE_SRC: &str = r"\[[A-Z][A-Z0-9_]{1,32}_\d+\]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementLevel {
    Shadow = 0,
    Warn = 1,
    Ask = 2,
    Enforce = 3,
}

impl EnforcementLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            EnforcementLevel::Shadow => "shadow",
            EnforcementLevel::Warn => "warn",
            EnforcementLevel::Ask => "ask",
            EnforcementLevel::Enforce => "enforce",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shadow" => Some(Self::Shadow),
            "warn" => Some(Self::Warn),
            "ask" => Some(Self::Ask),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleTrigger {
    Run,
    Write,
    Tool,
    Commit,
    Finish,
}

impl RuleTrigger {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "run" => Some(Self::Run),
            "write" => Some(Self::Write),
            "tool" => Some(Self::Tool),
            "commit" | "diff" => Some(Self::Commit),
            "finish" => Some(Self::Finish),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyDecision {
    Allow,
    Warn,
    Ask,
    Deny,
}

impl PolicyDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyDecision::Allow => "allow",
            PolicyDecision::Warn => "warn",
            PolicyDecision::Ask => "ask",
            PolicyDecision::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub when: RuleTrigger,
    #[serde(default = "default_enforce")]
    pub level: EnforcementLevel,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub exclude_pattern: Option<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub allow_tools: Option<Vec<String>>,
    #[serde(default)]
    pub deny_access_modes: Vec<String>,
    #[serde(default)]
    pub block_surrogate_egress: bool,
    #[serde(default, alias = "require_command")]
    pub require: Option<String>,
    #[serde(default)]
    pub require_any: Vec<String>,
    #[serde(default, alias = "after_paths")]
    pub after: Vec<String>,
    #[serde(default, alias = "use")]
    pub use_map: HashMap<String, String>,
    #[serde(default)]
    pub say: String,
    #[serde(default)]
    pub fix: String,
    #[serde(default)]
    pub ok: Vec<String>,
    #[serde(default)]
    pub bad: Vec<String>,
    #[serde(default)]
    pub max_level: Option<EnforcementLevel>,
    #[serde(default)]
    pub demote_reason: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub line: usize,
    #[serde(default)]
    pub quote: String,
    #[serde(default = "default_d")]
    pub destructiveness: f64,
    #[serde(default = "default_b")]
    pub blast_radius: f64,
    #[serde(default = "default_i")]
    pub irreversibility: f64,

    #[serde(skip)]
    pub compiled_pattern: Option<Regex>,
    #[serde(skip)]
    pub compiled_exclude_pattern: Option<Regex>,
    #[serde(skip)]
    pub regex_error: Option<String>,
}

fn default_enforce() -> EnforcementLevel {
    EnforcementLevel::Enforce
}
fn default_d() -> f64 {
    0.7
}
fn default_b() -> f64 {
    0.5
}
fn default_i() -> f64 {
    0.5
}

impl PolicyRule {
    pub fn compile(&mut self) {
        if let Some(max_lv) = self.max_level {
            if self.level > max_lv {
                self.level = max_lv;
            }
        }
        if let Some(ref pat) = self.pattern {
            match Regex::new(pat) {
                Ok(re) => self.compiled_pattern = Some(re),
                Err(e) => self.regex_error = Some(format!("invalid pattern regex: {e}")),
            }
        }
        if let Some(ref ep) = self.exclude_pattern {
            match Regex::new(ep) {
                Ok(re) => self.compiled_exclude_pattern = Some(re),
                Err(e) => self.regex_error = Some(format!("invalid exclude_pattern regex: {e}")),
            }
        }
    }

    pub fn from_json_value(val: &Value, source: Option<&str>) -> Result<Self, String> {
        let obj = val.as_object().ok_or_else(|| "rule must be JSON object".to_string())?;
        let id = obj
            .get("id")
            .or_else(|| obj.get("rule_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing rule id".to_string())?
            .to_string();
        let when_str = obj
            .get("when")
            .or_else(|| obj.get("trigger"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("rule '{id}' missing when/trigger"))?;
        let when = RuleTrigger::parse(when_str).ok_or_else(|| format!("invalid trigger '{when_str}'"))?;
        let level_str = obj.get("level").and_then(Value::as_str).unwrap_or("enforce");
        let level = EnforcementLevel::parse(level_str).ok_or_else(|| format!("invalid level '{level_str}'"))?;

        let read_list = |k: &str| -> Vec<String> {
            match obj.get(k) {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
                Some(Value::String(s)) => s
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            }
        };

        let mut use_map = HashMap::new();
        if let Some(Value::Object(m)) = obj.get("use") {
            for (k, v) in m {
                if let Some(vs) = v.as_str() {
                    use_map.insert(k.trim().to_string(), vs.trim().to_string());
                }
            }
        }

        let mut rule = PolicyRule {
            id,
            when,
            level,
            deny: read_list("deny"),
            pattern: obj.get("pattern").and_then(Value::as_str).map(str::to_string),
            exclude_pattern: obj.get("exclude_pattern").and_then(Value::as_str).map(str::to_string),
            deny_tools: read_list("deny_tools"),
            allow_tools: match obj.get("allow_tools") {
                Some(Value::Null) | None => None,
                Some(Value::Array(arr)) => Some(
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                ),
                Some(Value::String(s)) => Some(
                    s.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect(),
                ),
                _ => Some(Vec::new()),
            },
            deny_access_modes: read_list("deny_access_modes"),
            block_surrogate_egress: obj.get("block_surrogate_egress").and_then(Value::as_bool).unwrap_or(false),
            require: obj
                .get("require")
                .or_else(|| obj.get("require_command"))
                .and_then(Value::as_str)
                .map(str::to_string),
            require_any: read_list("require_any"),
            after: {
                let a = read_list("after");
                if a.is_empty() { read_list("after_paths") } else { a }
            },
            use_map,
            say: obj.get("say").and_then(Value::as_str).unwrap_or("").to_string(),
            fix: obj.get("fix").and_then(Value::as_str).unwrap_or("").to_string(),
            ok: read_list("ok"),
            bad: read_list("bad"),
            max_level: obj.get("max_level").and_then(Value::as_str).and_then(EnforcementLevel::parse),
            demote_reason: obj.get("demote_reason").and_then(Value::as_str).map(str::to_string),
            source: obj.get("source").and_then(Value::as_str).map(str::to_string).or_else(|| source.map(str::to_string)),
            line: obj.get("line").and_then(Value::as_u64).unwrap_or(0) as usize,
            quote: obj.get("quote").and_then(Value::as_str).unwrap_or("").to_string(),
            destructiveness: obj.get("destructiveness").and_then(Value::as_f64).unwrap_or(0.7),
            blast_radius: obj.get("blast_radius").and_then(Value::as_f64).unwrap_or(0.5),
            irreversibility: obj.get("irreversibility").and_then(Value::as_f64).unwrap_or(0.5),
            compiled_pattern: None,
            compiled_exclude_pattern: None,
            regex_error: None,
        };
        rule.compile();
        Ok(rule)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EvaluationVerdict {
    pub decision: PolicyDecision,
    pub allowed: bool,
    pub rule_id: Option<String>,
    pub level: Option<String>,
    pub reason: String,
    pub fix: String,
    pub risk_score: f64,
    pub attempt_count: usize,
    pub escalated: bool,
    pub latency_us: f64,
    pub rule_quote: String,
    pub matched_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LintDiagnostic {
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub severity: String,
    pub code: String,
    pub message: String,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalGrant {
    pub grant_id: String,
    pub kind: String,
    pub target: String,
    pub expires_at: f64,
    pub uses_remaining: usize,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SourceFingerprint {
    path: String,
    realpath: String,
    mtime_ns: u128,
    size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedPlan {
    version: u32,
    sources: Vec<SourceFingerprint>,
    rules: Vec<PolicyRule>,
}

pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let suffix = "...";
    let mut end = max_bytes.saturating_sub(suffix.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", s[..end].trim_end())
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in s.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() { "unnamed-rule".to_string() } else { out }
}

fn first_sentence(lines: &[String]) -> String {
    let joined = lines
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if joined.is_empty() {
        return String::new();
    }
    let bytes = joined.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'.' | b'!' | b'?') && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) {
            return joined[..=i].chars().take(180).collect();
        }
    }
    joined.chars().take(180).collect()
}

pub fn parse_markdown_rules(text: &str, source_path: &str) -> (Vec<PolicyRule>, Vec<LintDiagnostic>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut rules = Vec::new();
    let mut diags = Vec::new();
    let mut idx = 0usize;
    if lines.first().map(|s| s.trim()) == Some("---") {
        idx = 1;
        while idx < lines.len() && lines[idx].trim() != "---" {
            idx += 1;
        }
        idx += 1;
    }

    let heading_re = Regex::new(r"^\s{0,3}(#{1,6})(?:\s+(.*?))?\s*#*\s*$").unwrap();
    let fence_re = Regex::new(r"^(\s{0,3})(`{3,}|~{3,})(.*)$").unwrap();
    let bad_indent_re = Regex::new(r"^(\s{4,})(`{3,}|~{3,})(rule|scenario)\b").unwrap();

    let mut in_comment = false;
    let mut current_heading = String::new();
    let mut section_prose: Vec<String> = Vec::new();

    while idx < lines.len() {
        let line = lines[idx];
        let line_no = idx + 1;
        let stripped = line.trim_start();
        if in_comment {
            if line.contains("-->") {
                in_comment = false;
            }
            idx += 1;
            continue;
        }
        if stripped.starts_with("<!--") {
            if !stripped[4..].contains("-->") {
                in_comment = true;
            }
            idx += 1;
            continue;
        }
        if let Some(caps) = bad_indent_re.captures(line) {
            diags.push(LintDiagnostic {
                file: source_path.to_string(),
                line: line_no,
                col: 1,
                severity: "error".into(),
                code: "E001".into(),
                message: format!("Fenced `{}` block indented >=4 spaces is hidden.", &caps[3]),
                hint: "Reduce indentation to <=3 spaces.".into(),
            });
            idx += 1;
            continue;
        }
        if let Some(caps) = fence_re.captures(line) {
            let indent_str = &caps[1];
            let fence_tok = &caps[2];
            let info_raw = caps[3].trim();
            let fence_char = fence_tok.chars().next().unwrap();
            let fence_len = fence_tok.len();

            if fence_char == '`' && info_raw.contains('`') {
                section_prose.push(line.to_string());
                idx += 1;
                continue;
            }
            let mut body = Vec::new();
            let mut j = idx + 1;
            while j < lines.len() {
                let cand = lines[j].trim_end();
                let cand_s = cand.trim_start();
                let indent_len = cand.len() - cand_s.len();
                if indent_len <= 3
                    && cand_s.len() >= fence_len
                    && cand_s.chars().all(|c| c == fence_char)
                {
                    break;
                }
                let raw_b = if !indent_str.is_empty() && lines[j].starts_with(indent_str) {
                    &lines[j][indent_str.len()..]
                } else {
                    lines[j]
                };
                body.push(raw_b.to_string());
                j += 1;
            }
            let first_word = info_raw.split_whitespace().next().unwrap_or("");
            if first_word == "rule" {
                match parse_rule_block(&body, &current_heading, &section_prose, source_path, line_no) {
                    Ok(mut rule) => {
                        if let Some(ref err) = rule.regex_error {
                            diags.push(LintDiagnostic {
                                file: source_path.to_string(),
                                line: line_no,
                                col: 1,
                                severity: "error".into(),
                                code: "E001".into(),
                                message: format!("Rule '{}': {err}", rule.id),
                                hint: String::new(),
                            });
                        } else {
                            rule.compile();
                            rules.push(rule);
                        }
                    }
                    Err(err) => diags.push(LintDiagnostic {
                        file: source_path.to_string(),
                        line: line_no,
                        col: 1,
                        severity: "error".into(),
                        code: "E001".into(),
                        message: format!("Failed to parse rule block: {err}"),
                        hint: String::new(),
                    }),
                }
            }
            idx = j + 1;
            continue;
        }
        if let Some(hc) = heading_re.captures(line) {
            current_heading = hc.get(2).map(|m| m.as_str().trim().to_string()).unwrap_or_default();
            section_prose.clear();
            idx += 1;
            continue;
        }
        if !stripped.is_empty() {
            section_prose.push(line.to_string());
        }
        idx += 1;
    }

    (rules, diags)
}

fn parse_rule_block(
    body_lines: &[String],
    heading: &str,
    prose: &[String],
    source_path: &str,
    line_no: usize,
) -> Result<PolicyRule, String> {
    let key_re = Regex::new(r"^([a-z][a-z0-9_]*):(?:\s+(.*))?$").unwrap();
    let multi_keys = ["ok", "bad", "deny", "after", "deny_tools", "use", "require_any"];
    let mut singles: HashMap<String, String> = HashMap::new();
    let mut multis: HashMap<String, Vec<String>> = HashMap::new();
    let mut cur_key: Option<String> = None;

    for raw in body_lines {
        let stripped = raw.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if let Some(rest) = stripped.strip_prefix("- ") {
            if let Some(ref k) = cur_key {
                if multi_keys.contains(&k.as_str()) {
                    multis.entry(k.clone()).or_default().push(rest.trim().to_string());
                } else {
                    singles.insert(k.clone(), rest.trim().to_string());
                }
            }
            continue;
        }
        let caps = key_re.captures(raw).ok_or_else(|| format!("Invalid rule line: {raw}"))?;
        let k = caps[1].to_string();
        let v = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("").to_string();
        cur_key = Some(k.clone());
        if multi_keys.contains(&k.as_str()) {
            let entry = multis.entry(k).or_default();
            if !v.is_empty() {
                entry.push(v);
            }
        } else {
            singles.insert(k, v);
        }
    }

    let id = singles
        .get("id")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| if !heading.is_empty() { slugify(heading) } else { format!("rule-line-{line_no}") });
    let when_raw = singles.get("when").ok_or_else(|| format!("Rule '{id}' missing 'when:'"))?;
    let when = RuleTrigger::parse(when_raw).ok_or_else(|| format!("Invalid trigger '{when_raw}'"))?;
    let level_raw = singles.get("level").map(String::as_str).unwrap_or("enforce");
    let level = EnforcementLevel::parse(level_raw).ok_or_else(|| format!("Invalid level '{level_raw}'"))?;

    let split_comma_list = |k: &str| -> Vec<String> {
        multis
            .get(k)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .flat_map(|item| item.split(',').map(|s| s.trim().to_string()).collect::<Vec<_>>())
            .filter(|s| !s.is_empty())
            .collect()
    };

    let mut use_map = HashMap::new();
    for item in multis.get("use").cloned().unwrap_or_default() {
        if let Some((k, v)) = item.split_once("=>") {
            use_map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let mut rule = PolicyRule {
        id,
        when,
        level,
        deny: split_comma_list("deny"),
        pattern: singles.get("pattern").cloned(),
        exclude_pattern: singles.get("exclude_pattern").cloned(),
        deny_tools: split_comma_list("deny_tools"),
        allow_tools: if singles.contains_key("allow_tools") || multis.contains_key("allow_tools") {
            Some(split_comma_list("allow_tools"))
        } else {
            None
        },
        deny_access_modes: split_comma_list("deny_access_modes"),
        block_surrogate_egress: singles.get("block_surrogate_egress").map(|s| s == "true").unwrap_or(false),
        require: singles.get("require").cloned(),
        require_any: split_comma_list("require_any"),
        after: split_comma_list("after"),
        use_map,
        say: singles.get("say").cloned().unwrap_or_default(),
        fix: singles.get("fix").cloned().unwrap_or_default(),
        ok: multis.get("ok").cloned().unwrap_or_default(),
        bad: multis.get("bad").cloned().unwrap_or_default(),
        max_level: singles.get("max_level").and_then(|s| EnforcementLevel::parse(s)),
        demote_reason: singles.get("demote_reason").cloned(),
        source: Some(source_path.to_string()),
        line: line_no,
        quote: first_sentence(prose),
        destructiveness: 0.7,
        blast_radius: 0.5,
        irreversibility: 0.5,
        compiled_pattern: None,
        compiled_exclude_pattern: None,
        regex_error: None,
    };
    rule.compile();
    Ok(rule)
}

pub fn load_policy_file(path: &Path) -> (Vec<PolicyRule>, Vec<LintDiagnostic>) {
    let label = path.to_string_lossy().to_string();
    let Ok(raw) = fs::read_to_string(path) else {
        return (
            Vec::new(),
            vec![LintDiagnostic {
                file: label,
                line: 1,
                col: 1,
                severity: "error".into(),
                code: "E001".into(),
                message: format!("Policy file not found: {}", path.display()),
                hint: String::new(),
            }],
        );
    };
    if path.extension().and_then(|e| e.to_str()) == Some("json") {
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return (
                Vec::new(),
                vec![LintDiagnostic {
                    file: label,
                    line: 1,
                    col: 1,
                    severity: "error".into(),
                    code: "E001".into(),
                    message: "Invalid policy JSON".into(),
                    hint: String::new(),
                }],
            );
        };
        let arr = match val {
            Value::Object(ref m) => m.get("rules").and_then(Value::as_array).cloned().unwrap_or_default(),
            Value::Array(a) => a,
            _ => Vec::new(),
        };
        let mut rules = Vec::new();
        let mut diags = Vec::new();
        for (i, item) in arr.iter().enumerate() {
            match PolicyRule::from_json_value(item, Some(&label)) {
                Ok(r) => {
                    if let Some(ref err) = r.regex_error {
                        diags.push(LintDiagnostic {
                            file: label.clone(),
                            line: 1,
                            col: 1,
                            severity: "error".into(),
                            code: "E001".into(),
                            message: format!("Rule '{}': {err}", r.id),
                            hint: String::new(),
                        });
                    } else {
                        rules.push(r);
                    }
                }
                Err(e) => diags.push(LintDiagnostic {
                    file: label.clone(),
                    line: 1,
                    col: 1,
                    severity: "error".into(),
                    code: "E001".into(),
                    message: format!("Rule entry #{i} invalid: {e}"),
                    hint: String::new(),
                }),
            }
        }
        return (rules, diags);
    }
    parse_markdown_rules(&raw, &label)
}

fn fingerprint_sources(paths: &[PathBuf]) -> Vec<SourceFingerprint> {
    let mut sorted = paths.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut fps = Vec::new();
    for p in sorted {
        let Ok(meta) = fs::metadata(&p) else { continue };
        let Ok(mtime) = meta.modified() else { continue };
        let mtime_ns = mtime.duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let real = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        fps.push(SourceFingerprint {
            path: p.to_string_lossy().to_string(),
            realpath: real.to_string_lossy().to_string(),
            mtime_ns,
            size: meta.len(),
        });
    }
    fps
}

pub fn load_or_compile_plan(sources: &[PathBuf], cache_path: Option<&Path>) -> Vec<PolicyRule> {
    let existing: Vec<PathBuf> = sources.iter().filter(|p| p.exists()).cloned().collect();
    let fps = fingerprint_sources(&existing);
    if let Some(cp) = cache_path {
        if let Ok(raw) = fs::read_to_string(cp) {
            if let Ok(mut cached) = serde_json::from_str::<CachedPlan>(&raw) {
                if cached.version == 1 && cached.sources == fps {
                    for r in &mut cached.rules {
                        r.compile();
                    }
                    return cached.rules;
                }
            }
        }
    }

    let mut compiled = Vec::new();
    let mut seen = HashSet::new();
    for p in &existing {
        let (rules, _) = load_policy_file(p);
        for r in rules {
            if seen.insert(r.id.clone()) {
                compiled.push(r);
            }
        }
    }
    if let Some(cp) = cache_path {
        if let Some(parent) = cp.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let plan = CachedPlan {
            version: 1,
            sources: fps,
            rules: compiled.clone(),
        };
        if let Ok(json_str) = serde_json::to_string_pretty(&plan) {
            let tmp = cp.with_extension("tmp");
            if fs::write(&tmp, json_str).is_ok() {
                let _ = fs::rename(tmp, cp);
            }
        }
    }
    compiled
}

fn strip_verbatim_prefix(path_str: &str) -> String {
    let s = path_str.replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = s.strip_prefix("//?/") {
        rest.to_string()
    } else {
        s
    }
}

fn canonicalize_best_effort(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return PathBuf::from(strip_verbatim_prefix(&c.to_string_lossy()));
    }
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p.to_path_buf();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            missing_tail.push(name.to_os_string());
        } else {
            break;
        }
        if !cur.pop() {
            break;
        }
    }
    let mut base = fs::canonicalize(&cur)
        .map(|c| PathBuf::from(strip_verbatim_prefix(&c.to_string_lossy())))
        .unwrap_or(cur);
    for seg in missing_tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

fn resolve_home_dir() -> Option<String> {
    let raw = if cfg!(windows) {
        std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
    } else {
        std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
    };
    raw.ok()
        .map(|h| strip_verbatim_prefix(&h).trim_end_matches('/').to_string())
        .filter(|h| !h.is_empty())
}

fn expand_tilde(path_str: &str, home: Option<&str>) -> String {
    let norm = strip_verbatim_prefix(path_str);
    if let Some(h) = home {
        if norm == "~" {
            return h.to_string();
        }
        if let Some(rest) = norm.strip_prefix("~/") {
            return format!("{h}/{rest}");
        }
    }
    norm
}

fn normalize_dot_segments(path: &str) -> String {
    let norm = strip_verbatim_prefix(path);
    let is_abs = norm.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if is_abs {
                parts.pop();
            } else if let Some(&last) = parts.last() {
                if last != ".." {
                    parts.pop();
                } else {
                    parts.push(seg);
                }
            } else {
                parts.push(seg);
            }
        } else {
            parts.push(seg);
        }
    }
    let joined = parts.join("/");
    if is_abs {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

fn relative_to_root(target: &str, root: &str) -> Option<String> {
    let t = target.trim_end_matches('/');
    let r = root.trim_end_matches('/');
    if r.is_empty() {
        return None;
    }
    if cfg!(windows) {
        let t_low = t.to_ascii_lowercase();
        let r_low = r.to_ascii_lowercase();
        if t_low == r_low {
            return Some(String::new());
        }
        if t_low.starts_with(&format!("{r_low}/")) {
            return Some(t[r.len() + 1..].to_string());
        }
        None
    } else if t == r {
        Some(String::new())
    } else {
        t.strip_prefix(&format!("{r}/")).map(str::to_string)
    }
}

fn match_path_glob(path_str: &str, glob_pat: &str, workspace_root: Option<&Path>) -> bool {
    let home = resolve_home_dir();
    let norm = strip_verbatim_prefix(path_str);
    let expanded_path = expand_tilde(&norm, home.as_deref());
    let collapsed = normalize_dot_segments(&expanded_path);

    let mut cands = vec![norm.clone(), expanded_path.clone(), collapsed.clone()];
    if let Some(stripped) = norm.strip_prefix("./") {
        cands.push(stripped.to_string());
    }
    if Path::new(&collapsed).is_absolute() {
        let canon = canonicalize_best_effort(Path::new(&collapsed));
        cands.push(strip_verbatim_prefix(&canon.to_string_lossy()));
    }

    if let Some(root) = workspace_root {
        let root_norm = strip_verbatim_prefix(&root.to_string_lossy());
        let abs = if Path::new(&collapsed).is_absolute() {
            PathBuf::from(&collapsed)
        } else {
            PathBuf::from(&root_norm).join(&collapsed)
        };
        let lex_abs = normalize_dot_segments(&abs.to_string_lossy());
        let lex_root = normalize_dot_segments(&root_norm);
        if let Some(rel) = relative_to_root(&lex_abs, &lex_root) {
            cands.push(rel);
        }
        let canon_abs = canonicalize_best_effort(Path::new(&lex_abs));
        let canon_root = canonicalize_best_effort(root);
        let canon_abs_s = normalize_dot_segments(&canon_abs.to_string_lossy());
        let canon_root_s = normalize_dot_segments(&canon_root.to_string_lossy());
        if let Some(rel) = relative_to_root(&canon_abs_s, &canon_root_s) {
            cands.push(rel);
        }
    }

    let expanded_glob = expand_tilde(glob_pat, home.as_deref());
    let mut seen: Vec<String> = Vec::new();
    for cand in cands {
        if seen.contains(&cand) {
            continue;
        }
        seen.push(cand.clone());
        if glob_match(&expanded_glob, &cand) {
            return true;
        }
        if let Some(prefix) = expanded_glob.strip_suffix("/**") {
            if cand == prefix || cand.starts_with(&format!("{prefix}/")) {
                return true;
            }
        }
        if !expanded_glob.contains('/') {
            if let Some(fname) = Path::new(&cand).file_name().and_then(|s| s.to_str()) {
                if glob_match(&expanded_glob, fname) {
                    return true;
                }
            }
        }
    }
    false
}

fn contains_surrogate_tokens(val: &Value, re: &Regex, depth: usize) -> bool {
    if depth > 24 {
        return false;
    }
    match val {
        Value::String(s) => re.is_match(s),
        Value::Array(arr) => arr.iter().any(|v| contains_surrogate_tokens(v, re, depth + 1)),
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| re.is_match(k) || contains_surrogate_tokens(v, re, depth + 1)),
        _ => false,
    }
}

fn render_tpl(tpl: &str, program: &str, args_str: &str) -> String {
    let r = tpl.replace("{{program}}", program).replace("{{args}}", args_str);
    r.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn now_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub struct ZeroGuardEngine {
    pub rules: Vec<PolicyRule>,
    pub workspace_root: Option<PathBuf>,
    pub approvals_path: Option<PathBuf>,
    denial_counts: HashMap<(String, String, String), usize>,
    approvals: Vec<ApprovalGrant>,
    surrogate_re: Regex,
    last_hash: String,
    audit_seq: u64,
}

impl ZeroGuardEngine {
    pub fn new(rules: Vec<PolicyRule>, workspace_root: Option<PathBuf>, approvals_path: Option<PathBuf>) -> Self {
        let mut engine = Self {
            rules,
            workspace_root,
            approvals_path,
            denial_counts: HashMap::new(),
            approvals: Vec::new(),
            surrogate_re: Regex::new(SURROGATE_RE_SRC).unwrap(),
            last_hash: "0".repeat(64),
            audit_seq: 0,
        };
        engine.load_approvals();
        engine
    }

    pub fn from_sources(sources: &[PathBuf], workspace_root: Option<PathBuf>, state_dir: Option<&Path>) -> Self {
        let cache_path = state_dir.map(|d| d.join("plan.cache.json"));
        let rules = load_or_compile_plan(sources, cache_path.as_deref());
        let approvals_path = state_dir.map(|d| d.join("approvals.json"));
        Self::new(rules, workspace_root, approvals_path)
    }

    fn load_approvals(&mut self) {
        let Some(ref ap) = self.approvals_path else { return };
        let Ok(raw) = fs::read_to_string(ap) else { return };
        let Ok(list) = serde_json::from_str::<Vec<ApprovalGrant>>(&raw) else { return };
        let now = now_secs();
        self.approvals = list
            .into_iter()
            .filter(|g| g.expires_at > now && g.uses_remaining > 0)
            .collect();
    }

    fn save_approvals(&self) {
        let Some(ref ap) = self.approvals_path else { return };
        if let Some(parent) = ap.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(txt) = serde_json::to_string_pretty(&self.approvals) {
            let tmp = ap.with_extension("tmp");
            if fs::write(&tmp, txt).is_ok() {
                let _ = fs::rename(tmp, ap);
            }
        }
    }

    pub fn approve(&mut self, kind: &str, target: &str, ttl_secs: u64, uses: usize, reason: &str) -> ApprovalGrant {
        let g = ApprovalGrant {
            grant_id: format!("apr_{:08x}", (now_secs() * 1000.0) as u64 & 0xffff_ffff),
            kind: kind.trim().to_ascii_lowercase(),
            target: target.trim().to_string(),
            expires_at: now_secs() + ttl_secs.max(1) as f64,
            uses_remaining: uses.max(1),
            reason: reason.to_string(),
        };
        self.approvals.push(g.clone());
        self.save_approvals();
        g
    }

    pub fn list_approvals(&mut self) -> Vec<ApprovalGrant> {
        let now = now_secs();
        self.approvals.retain(|g| g.expires_at > now && g.uses_remaining > 0);
        self.approvals.clone()
    }

    pub fn clear_approvals(&mut self) {
        self.approvals.clear();
        self.save_approvals();
    }

    fn consume_approval(&mut self, kind: &str, target: &str) -> bool {
        let now = now_secs();
        self.approvals.retain(|g| g.expires_at > now && g.uses_remaining > 0);
        let norm = target.trim();
        let mut consumed = false;
        for g in &mut self.approvals {
            if g.kind == kind && (g.target == norm || glob_match(&g.target, norm)) {
                g.uses_remaining = g.uses_remaining.saturating_sub(1);
                consumed = true;
                break;
            }
        }
        if consumed {
            self.approvals.retain(|g| g.uses_remaining > 0);
            self.save_approvals();
        }
        consumed
    }

    fn finalize(
        &mut self,
        started: Instant,
        session_id: &str,
        trigger: &str,
        target_summary: &str,
        mut matched: Vec<(PolicyRule, String, String)>,
        approval_kind: Option<&str>,
    ) -> EvaluationVerdict {
        if matched.is_empty() {
            let lat = started.elapsed().as_secs_f64() * 1_000_000.0;
            self.record_audit_hash(session_id, trigger, target_summary, "allow", "", 0.0);
            return EvaluationVerdict {
                decision: PolicyDecision::Allow,
                allowed: true,
                rule_id: None,
                level: None,
                reason: String::new(),
                fix: String::new(),
                risk_score: 0.0,
                attempt_count: 0,
                escalated: false,
                latency_us: (lat * 100.0).round() / 100.0,
                rule_quote: String::new(),
                matched_rules: Vec::new(),
            };
        }

        matched.sort_by(|a, b| b.0.level.cmp(&a.0.level));
        let matched_ids: Vec<String> = matched.iter().map(|(r, _, _)| r.id.clone()).collect();
        let (top_rule, prog, args_str) = matched.remove(0);

        if let Some(ak) = approval_kind {
            if matches!(top_rule.level, EnforcementLevel::Enforce | EnforcementLevel::Ask)
                && self.consume_approval(ak, target_summary)
            {
                let lat = started.elapsed().as_secs_f64() * 1_000_000.0;
                return EvaluationVerdict {
                    decision: PolicyDecision::Allow,
                    allowed: true,
                    rule_id: Some(top_rule.id),
                    level: Some(top_rule.level.as_str().to_string()),
                    reason: "Allowed via one-time approval.".into(),
                    fix: String::new(),
                    risk_score: 0.1,
                    attempt_count: 0,
                    escalated: false,
                    latency_us: (lat * 100.0).round() / 100.0,
                    rule_quote: top_rule.quote,
                    matched_rules: matched_ids,
                };
            }
        }

        let decision = match top_rule.level {
            EnforcementLevel::Shadow => PolicyDecision::Allow,
            EnforcementLevel::Warn => PolicyDecision::Warn,
            EnforcementLevel::Ask => PolicyDecision::Ask,
            EnforcementLevel::Enforce => PolicyDecision::Deny,
        };
        let allowed = matches!(top_rule.level, EnforcementLevel::Shadow | EnforcementLevel::Warn);

        let mut attempt_count = 0usize;
        let mut escalated = false;
        if matches!(decision, PolicyDecision::Deny | PolicyDecision::Ask) {
            let key = (
                session_id.to_string(),
                top_rule.id.clone(),
                target_summary.chars().take(120).collect(),
            );
            let c = self.denial_counts.entry(key).or_insert(0);
            *c += 1;
            attempt_count = *c;
            escalated = attempt_count >= 2;
        }

        let fix_str = if !prog.is_empty() && top_rule.use_map.contains_key(&prog) {
            render_tpl(&top_rule.use_map[&prog], &prog, &args_str)
        } else if !top_rule.fix.is_empty() {
            render_tpl(&top_rule.fix, &prog, &args_str)
        } else {
            String::new()
        };

        let mut parts = Vec::new();
        if escalated {
            parts.push(format!("Blocked again (attempt #{attempt_count}). Do not retry the same action."));
        }
        let say = if top_rule.say.is_empty() {
            format!("Matched rule '{}'.", top_rule.id)
        } else {
            render_tpl(&top_rule.say, &prog, &args_str)
        };
        parts.push(format!("[{}] {say}", top_rule.id));
        if !top_rule.quote.is_empty() {
            parts.push(format!("Guidance: \"{}\"", top_rule.quote));
        }
        if !fix_str.is_empty() {
            parts.push(format!("fix: {fix_str}"));
        }
        let reason = truncate_utf8(&parts.join(" "), MAX_REASON_BYTES);

        let novelty = (0.20 + 0.15 * attempt_count.saturating_sub(1) as f64).min(1.0);
        let risk = ((0.35 * top_rule.destructiveness
            + 0.25 * top_rule.blast_radius
            + 0.20 * novelty
            + 0.20 * top_rule.irreversibility)
            * 1000.0)
            .round()
            / 1000.0;

        let lat = started.elapsed().as_secs_f64() * 1_000_000.0;
        self.record_audit_hash(session_id, trigger, target_summary, decision.as_str(), &top_rule.id, risk);
        EvaluationVerdict {
            decision,
            allowed,
            rule_id: Some(top_rule.id),
            level: Some(top_rule.level.as_str().to_string()),
            reason,
            fix: fix_str,
            risk_score: risk,
            attempt_count,
            escalated,
            latency_us: (lat * 100.0).round() / 100.0,
            rule_quote: top_rule.quote,
            matched_rules: matched_ids,
        }
    }

    fn record_audit_hash(
        &mut self,
        session_id: &str,
        trigger: &str,
        target: &str,
        decision: &str,
        rule_id: &str,
        risk: f64,
    ) {
        self.audit_seq += 1;
        let payload = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.audit_seq, session_id, trigger, target, decision, rule_id, risk, self.last_hash
        );
        let mut h = Sha256::new();
        h.update(payload.as_bytes());
        self.last_hash = format!("{:x}", h.finalize());
    }

    pub fn evaluate_command(&mut self, command: &str, session_id: Option<&str>) -> EvaluationVerdict {
        let started = Instant::now();
        let sid = session_id.unwrap_or("__default__");
        let run_rules: Vec<PolicyRule> = self
            .rules
            .iter()
            .filter(|r| r.when == RuleTrigger::Run)
            .cloned()
            .collect();
        if run_rules.is_empty() || command.trim().is_empty() {
            return self.finalize(started, sid, "run", command, Vec::new(), None);
        }

        let segments = extract_shell_segments(command);
        if let Some(bad_seg) = segments
            .iter()
            .find(|s| s.program == "__ZEROGUARD_DEPTH_LIMIT__" || s.program == "__ZEROGUARD_UNPARSEABLE_ENV_S__")
        {
            let is_env_s = bad_seg.program == "__ZEROGUARD_UNPARSEABLE_ENV_S__";
            let (rid, pat, say, fix) = if is_env_s {
                (
                    "zeroguard-unparseable-env-s",
                    "__ZEROGUARD_UNPARSEABLE_ENV_S__",
                    "Unparseable or empty `env -S`/`--split-string` payload (fail-closed).",
                    "Pass a valid quoted command string to env -S.",
                )
            } else {
                (
                    "zeroguard-depth-limit",
                    "__ZEROGUARD_DEPTH_LIMIT__",
                    "Shell command nesting depth limit (>8) exceeded (fail-closed).",
                    "Simplify nested shell wrappers.",
                )
            };
            let fail_rule = PolicyRule::from_json_value(
                &serde_json::json!({
                    "id": rid,
                    "when": "run",
                    "level": "enforce",
                    "deny": [pat],
                    "say": say,
                    "fix": fix
                }),
                None,
            )
            .expect("valid fail-closed rule");
            return self.finalize(
                started,
                sid,
                "run",
                command,
                vec![(fail_rule, pat.into(), String::new())],
                None,
            );
        }
        let mut matched = Vec::new();
        for rule in run_rules {
            if let Some(ref ex) = rule.compiled_exclude_pattern {
                if ex.is_match(command) {
                    continue;
                }
            }
            let mut hit: Option<(String, String)> = None;
            for seg in &segments {
                for spec in &rule.deny {
                    if let Some((prog, args)) = match_command_spec(seg, spec) {
                        hit = Some((prog, args));
                        break;
                    }
                }
                if hit.is_some() {
                    break;
                }
                if let Some(ref pat) = rule.compiled_pattern {
                    let target_txt = if seg.is_literal_printer {
                        seg.program.as_str()
                    } else {
                        seg.raw_text.as_str()
                    };
                    if pat.is_match(target_txt) {
                        hit = Some((seg.program.clone(), seg.tokens[1..].join(" ")));
                        break;
                    }
                }
            }
            if hit.is_none() && segments.is_empty() {
                if let Some(ref pat) = rule.compiled_pattern {
                    if pat.is_match(command) {
                        hit = Some((String::new(), command.to_string()));
                    }
                }
            }
            if let Some((prog, args)) = hit {
                matched.push((rule, prog, args));
            }
        }
        self.finalize(started, sid, "run", command, matched, Some("run"))
    }

    pub fn evaluate_write(&mut self, path: &str, session_id: Option<&str>) -> EvaluationVerdict {
        let started = Instant::now();
        let sid = session_id.unwrap_or("__default__");
        let write_rules: Vec<PolicyRule> = self
            .rules
            .iter()
            .filter(|r| r.when == RuleTrigger::Write)
            .cloned()
            .collect();
        let root = self.workspace_root.clone();
        let mut matched = Vec::new();
        for rule in write_rules {
            if let Some(ref ex) = rule.compiled_exclude_pattern {
                if ex.is_match(path) {
                    continue;
                }
            }
            let mut hit = rule.deny.iter().any(|pat| match_path_glob(path, pat, root.as_deref()));
            if !hit {
                if let Some(ref pat) = rule.compiled_pattern {
                    hit = pat.is_match(path);
                }
            }
            if hit {
                matched.push((rule, "write".to_string(), path.to_string()));
            }
        }
        self.finalize(started, sid, "write", path, matched, Some("write"))
    }

    pub fn evaluate_tool_call(&mut self, tool_name: &str, args: &Value, session_id: Option<&str>) -> EvaluationVerdict {
        let started = Instant::now();
        let sid = session_id.unwrap_or("__default__");
        let tool_rules: Vec<PolicyRule> = self
            .rules
            .iter()
            .filter(|r| r.when == RuleTrigger::Tool)
            .cloned()
            .collect();
        let mut matched = Vec::new();
        for rule in tool_rules {
            if let Some(ref allow) = rule.allow_tools {
                if !allow.iter().any(|p| glob_match(p, tool_name)) {
                    matched.push((rule, tool_name.to_string(), "ALLOWLIST_DENIED".to_string()));
                    continue;
                }
            }
            let pats = if rule.deny_tools.is_empty() { &rule.deny } else { &rule.deny_tools };
            let name_hit = pats.is_empty() || pats.iter().any(|p| glob_match(p, tool_name));
            if !name_hit {
                continue;
            }
            let triggered = if rule.block_surrogate_egress {
                contains_surrogate_tokens(args, &self.surrogate_re, 0)
            } else if let Some(ref pat) = rule.compiled_pattern {
                pat.is_match(&args.to_string())
            } else {
                !pats.is_empty()
            };
            if triggered {
                matched.push((rule, tool_name.to_string(), String::new()));
            }
        }
        self.finalize(started, sid, "tool", tool_name, matched, Some("tool"))
    }

    pub fn check_finish_freshness(
        &mut self,
        session_id: Option<&str>,
        edited: &[(u64, String)],
        passed: &[(u64, String)],
    ) -> EvaluationVerdict {
        let started = Instant::now();
        let sid = session_id.unwrap_or("__default__");
        let finish_rules: Vec<PolicyRule> = self
            .rules
            .iter()
            .filter(|r| r.when == RuleTrigger::Finish)
            .cloned()
            .collect();
        let root = self.workspace_root.clone();
        let mut matched = Vec::new();
        for rule in finish_rules {
            let mut req_cmds: Vec<String> = Vec::new();
            if let Some(ref req) = rule.require {
                if !req.trim().is_empty() {
                    req_cmds.push(req.clone());
                }
            }
            for alt in &rule.require_any {
                if !alt.trim().is_empty() {
                    req_cmds.push(alt.clone());
                }
            }
            if req_cmds.is_empty() {
                continue;
            }
            let relevant: Vec<u64> = edited
                .iter()
                .filter(|(_, p)| {
                    rule.after.is_empty()
                        || rule.after.iter().any(|pat| match_path_glob(p, pat, root.as_deref()))
                })
                .map(|(seq, _)| *seq)
                .collect();
            let Some(&last_edit) = relevant.iter().max() else {
                continue;
            };
            let req_specs: Vec<(String, String, Vec<String>)> = req_cmds
                .iter()
                .filter_map(|rc| {
                    let toks: Vec<&str> = rc.split_whitespace().collect();
                    let prog = toks.first()?;
                    let args: Vec<String> = toks[1..].iter().map(|s| s.to_string()).collect();
                    Some((rc.clone(), (*prog).to_string(), args))
                })
                .collect();
            let mut last_pass = 0u64;
            for (p_seq, cmd) in passed {
                if req_specs.iter().any(|(rc, _, _)| cmd.contains(rc)) {
                    last_pass = last_pass.max(*p_seq);
                    continue;
                }
                for seg in extract_shell_segments(cmd) {
                    if req_specs.iter().any(|(_, prog, args)| {
                        seg.program == *prog && args.iter().all(|rt| seg.tokens.iter().any(|t| t == rt))
                    }) {
                        last_pass = last_pass.max(*p_seq);
                    }
                }
            }
            if last_pass <= last_edit {
                matched.push((rule, "finish".into(), req_cmds[0].clone()));
            }
        }
        self.finalize(started, sid, "finish", "finish_freshness", matched, None)
    }
}

pub fn check_policy_diff(base_rules: &[PolicyRule], head_rules: &[PolicyRule]) -> (bool, Vec<String>) {
    let base_map: HashMap<&str, &PolicyRule> = base_rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let head_map: HashMap<&str, &PolicyRule> = head_rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut violations = Vec::new();
    for (rid, br) in &base_map {
        let Some(hr) = head_map.get(rid) else {
            violations.push(format!("Rule '{rid}' was removed without replacement."));
            continue;
        };
        if hr.level < br.level && hr.demote_reason.as_deref().map(str::trim).unwrap_or("").is_empty() {
            violations.push(format!(
                "Rule '{rid}' weakened from '{}' to '{}' without `demote_reason`.",
                br.level.as_str(),
                hr.level.as_str()
            ));
        }
        let head_deny: HashSet<&String> = hr.deny.iter().collect();
        let missing_deny: Vec<&String> = br.deny.iter().filter(|d| !head_deny.contains(d)).collect();
        if !missing_deny.is_empty() {
            violations.push(format!("Rule '{rid}' narrowed `deny` targets."));
        }
        let head_bad: HashSet<&String> = hr.bad.iter().collect();
        if br.bad.iter().any(|b| !head_bad.contains(b)) {
            violations.push(format!("Rule '{rid}' removed negative `bad:` fixtures."));
        }
    }
    (violations.is_empty(), violations)
}
