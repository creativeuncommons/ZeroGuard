use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::Serialize;

use crate::policy::{load_policy_file, EnforcementLevel, LintDiagnostic, PolicyDecision, PolicyRule, RuleTrigger, ZeroGuardEngine};

#[derive(Debug, Serialize)]
pub struct LintReport {
    pub files_scanned: usize,
    pub rules_count: usize,
    pub errors: usize,
    pub warnings: usize,
    pub estimated_tokens: usize,
    pub diagnostics: Vec<LintDiagnostic>,
}

fn discover_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in paths {
        if !p.exists() {
            out.push(p.clone());
            continue;
        }
        if p.is_file() {
            let real = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            if seen.insert(real) {
                out.push(p.clone());
            }
        } else if p.is_dir() {
            walk_dir(p, &mut out, &mut seen);
        }
    }
    out.sort();
    out
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_dir(&p, out, seen);
        } else if p.is_file() {
            if matches!(p.extension().and_then(|e| e.to_str()), Some("md" | "mdc" | "json")) {
                let real = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                if seen.insert(real) {
                    out.push(p);
                }
            }
        }
    }
}

pub fn lint_paths(paths: &[PathBuf], workspace_root: Option<&Path>) -> LintReport {
    let root = workspace_root
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let files = discover_files(paths);
    let mut all_rules: Vec<PolicyRule> = Vec::new();
    let mut diags: Vec<LintDiagnostic> = Vec::new();
    let mut total_chars = 0usize;
    let link_re = Regex::new(r"\[([^\]]+)\]\(([^)\s]+)\)").unwrap();
    let backtick_re = Regex::new(r"`([^`\n]+)`").unwrap();

    for f in &files {
        let label = f.to_string_lossy().to_string();
        if !f.exists() {
            diags.push(LintDiagnostic {
                file: label,
                line: 1,
                col: 1,
                severity: "error".into(),
                code: "E001".into(),
                message: format!("Path not found: {}", f.display()),
                hint: String::new(),
            });
            continue;
        }
        let (rules, p_diags) = load_policy_file(f);
        all_rules.extend(rules);
        diags.extend(p_diags);

        if f.extension().and_then(|e| e.to_str()) == Some("json") {
            continue;
        }
        let Ok(txt) = fs::read_to_string(f) else { continue };
        total_chars += txt.len();
        let mut in_fence = false;
        for (i, line) in txt.lines().enumerate() {
            let line_no = i + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            for cap in link_re.captures_iter(line) {
                let tgt = cap[2].split('#').next().unwrap_or("").trim();
                if tgt.is_empty()
                    || tgt.starts_with("http://")
                    || tgt.starts_with("https://")
                    || tgt.starts_with("mailto:")
                    || tgt.starts_with("conversation://")
                    || tgt.starts_with('#')
                {
                    continue;
                }
                let resolved = if let Some(fp) = tgt.strip_prefix("file://") {
                    PathBuf::from(fp)
                } else if tgt.starts_with('/') {
                    PathBuf::from(tgt)
                } else {
                    f.parent().unwrap_or(&root).join(tgt)
                };
                if !resolved.exists() && !root.join(tgt).exists() {
                    diags.push(LintDiagnostic {
                        file: label.clone(),
                        line: line_no,
                        col: 1,
                        severity: "warning".into(),
                        code: "W105".into(),
                        message: format!("Broken link `{tgt}` does not exist."),
                        hint: "Fix the path or remove the broken link.".into(),
                    });
                }
            }
            for cap in backtick_re.captures_iter(line) {
                let tok = cap[1].trim();
                if !tok.contains('/')
                    || tok.contains('*')
                    || tok.contains('{')
                    || tok.contains(' ')
                    || tok.starts_with("http")
                    || tok.starts_with('/')
                {
                    continue;
                }
                if let Some((parent, _)) = tok.rsplit_once('/') {
                    if !parent.is_empty()
                        && root.join(parent).is_dir()
                        && !root.join(tok).exists()
                        && !f.parent().unwrap_or(&root).join(tok).exists()
                    {
                        diags.push(LintDiagnostic {
                            file: label.clone(),
                            line: line_no,
                            col: 1,
                            severity: "warning".into(),
                            code: "W103".into(),
                            message: format!("Stale path reference `{tok}` does not exist."),
                            hint: String::new(),
                        });
                    }
                }
            }
        }
    }

    let default_file = files.first().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "<memory>".into());
    let mut seen_ids: HashMap<String, String> = HashMap::new();
    for r in &all_rules {
        let src = r.source.clone().unwrap_or_else(|| default_file.clone());
        if let Some(first) = seen_ids.get(&r.id) {
            diags.push(LintDiagnostic {
                file: src,
                line: r.line.max(1),
                col: 1,
                severity: "error".into(),
                code: "E002".into(),
                message: format!("Duplicate rule id '{}' (first in {first}).", r.id),
                hint: String::new(),
            });
            continue;
        }
        seen_ids.insert(r.id.clone(), src.clone());

        if r.level != EnforcementLevel::Shadow
            && (r.ok.is_empty() || r.bad.is_empty())
            && matches!(r.when, RuleTrigger::Run | RuleTrigger::Write | RuleTrigger::Tool)
        {
            diags.push(LintDiagnostic {
                file: src.clone(),
                line: r.line.max(1),
                col: 1,
                severity: "warning".into(),
                code: "W101".into(),
                message: format!("Rule '{}' should declare both `ok:` and `bad:` fixtures.", r.id),
                hint: String::new(),
            });
        }

        let mut single = ZeroGuardEngine::new(vec![r.clone()], Some(root.clone()), None);
        for bad_ex in &r.bad {
            let caught = match r.when {
                RuleTrigger::Run => single.evaluate_command(bad_ex, None).rule_id.as_deref() == Some(&r.id),
                RuleTrigger::Write => single.evaluate_write(bad_ex, None).rule_id.as_deref() == Some(&r.id),
                RuleTrigger::Tool => {
                    let v = serde_json::json!({"payload": bad_ex});
                    single.evaluate_tool_call(bad_ex, &v, None).rule_id.as_deref() == Some(&r.id)
                }
                _ => true,
            };
            if !caught {
                diags.push(LintDiagnostic {
                    file: src.clone(),
                    line: r.line.max(1),
                    col: 1,
                    severity: "error".into(),
                    code: "E003".into(),
                    message: format!("Rule '{}' failed to catch `bad:` fixture: {bad_ex}", r.id),
                    hint: String::new(),
                });
            }
        }
        for ok_ex in &r.ok {
            let caught = match r.when {
                RuleTrigger::Run => single.evaluate_command(ok_ex, None).rule_id.as_deref() == Some(&r.id),
                RuleTrigger::Write => single.evaluate_write(ok_ex, None).rule_id.as_deref() == Some(&r.id),
                RuleTrigger::Tool => {
                    let v = serde_json::json!({});
                    single.evaluate_tool_call(ok_ex, &v, None).rule_id.as_deref() == Some(&r.id)
                }
                _ => false,
            };
            if caught {
                diags.push(LintDiagnostic {
                    file: src.clone(),
                    line: r.line.max(1),
                    col: 1,
                    severity: "error".into(),
                    code: "E004".into(),
                    message: format!("Rule '{}' falsely matched `ok:` fixture: {ok_ex}", r.id),
                    hint: String::new(),
                });
            }
        }
    }

    // E005 cross-rule finish conflict check
    let mut full = ZeroGuardEngine::new(all_rules.clone(), Some(root), None);
    for r in &all_rules {
        if r.when == RuleTrigger::Finish {
            if let Some(req) = r.require.as_deref().or_else(|| r.require_any.first().map(String::as_str)) {
                let v = full.evaluate_command(req, None);
                if v.decision == PolicyDecision::Deny {
                    diags.push(LintDiagnostic {
                        file: r.source.clone().unwrap_or_else(|| default_file.clone()),
                        line: r.line.max(1),
                        col: 1,
                        severity: "error".into(),
                        code: "E005".into(),
                        message: format!("Finish rule '{}' requires '{}', blocked by '{:?}'.", r.id, req, v.rule_id),
                        hint: String::new(),
                    });
                }
            }
        }
    }

    let errors = diags.iter().filter(|d| d.severity == "error").count();
    let warnings = diags.iter().filter(|d| d.severity == "warning").count();
    LintReport {
        files_scanned: files.len(),
        rules_count: all_rules.len(),
        errors,
        warnings,
        estimated_tokens: total_chars / 4,
        diagnostics: diags,
    }
}
