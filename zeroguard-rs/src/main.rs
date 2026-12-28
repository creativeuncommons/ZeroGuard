use std::io::Read;
use std::path::PathBuf;
use std::process;

use serde_json::json;
use zeroguard::hook::handle_hook_event;
use zeroguard::lint::lint_paths;
use zeroguard::policy::{check_policy_diff, load_policy_file, ZeroGuardEngine};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        println!("ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)");
        return;
    };

    match cmd {
        "version" | "--version" | "-V" => {
            println!("ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)");
        }
        "setup" => {
            let mut harness = String::new();
            let mut dir = PathBuf::from(".");
            let mut binary_override: Option<PathBuf> = None;
            let mut policy_override: Option<PathBuf> = None;
            let mut dry_run = false;
            let mut force = false;
            let mut as_json = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--harness" if i + 1 < args.len() => {
                        harness = args[i + 1].to_ascii_lowercase();
                        i += 2;
                    }
                    "--dir" | "--target-dir" if i + 1 < args.len() => {
                        dir = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--binary" if i + 1 < args.len() => {
                        binary_override = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--policy" if i + 1 < args.len() => {
                        policy_override = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    "--force" => {
                        force = true;
                        i += 1;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            if !matches!(harness.as_str(), "antigravity" | "claude" | "codex" | "hermes" | "cursor") {
                eprintln!("usage: zeroguard setup --harness antigravity|claude|codex|hermes|cursor [--dir PATH] [--binary PATH] [--policy PATH] [--dry-run] [--force] [--json]");
                process::exit(2);
            }
            let exe = binary_override.unwrap_or_else(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("zeroguard")));
            let q = if cfg!(windows) { "\"" } else { "'" };
            let root = std::fs::canonicalize(&dir).unwrap_or(dir);
            let policy_path = policy_override.unwrap_or_else(|| root.join(".zeroguard").join("policy.json"));
            let inv = format!("{q}{}{q}", exe.display());
            let pol = format!("{q}{}{q}", policy_path.display());
            let starter_policy = json!({
                "version": 1,
                "rules": [
                    {"id": "no-destructive-force-push", "when": "run", "level": "enforce", "deny": ["git push --force *", "git push -f *"], "say": "Force-pushing shared branches is blocked.", "fix": "git push --force-with-lease {{args}}"},
                    {"id": "protect-secrets", "when": "write", "level": "enforce", "deny": [".secrets/**", "~/.ssh/**", "~/.aws/**"], "say": "Automated edits to credentials or private keys are blocked."},
                    {"id": "no-surrogate-egress", "when": "tool", "level": "enforce", "deny_tools": ["external_*", "mcp_external_*"], "block_surrogate_egress": true, "say": "Masked PII surrogate tokens cannot exit the enclave."}
                ]
            }).to_string() + "\n";
            let mut planned: Vec<(String, String)> = vec![(".zeroguard/policy.json".into(), starter_policy)];
            match harness.as_str() {
                "antigravity" => {
                    let cfg = json!({
                        "zeroguard": {
                            "PreToolUse": [
                                {"matcher": "run_command", "hooks": [{"type": "command", "command": format!("{inv} hook PreToolUse --harness antigravity --policy {pol}"), "timeout": 5}]},
                                {"matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content", "hooks": [{"type": "command", "command": format!("{inv} hook PreToolUse --harness antigravity --policy {pol}"), "timeout": 5}]}
                            ],
                            "PostToolUse": [{"matcher": "run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content", "hooks": [{"type": "command", "command": format!("{inv} hook PostToolUse --harness antigravity --policy {pol}"), "timeout": 5}]}],
                            "PostInvocation": [{"hooks": [{"type": "command", "command": format!("{inv} hook PostInvocation --harness antigravity --policy {pol}"), "timeout": 5}]}],
                            "Stop": [{"hooks": [{"type": "command", "command": format!("{inv} hook Stop --harness antigravity --policy {pol}"), "timeout": 5}]}]
                        }
                    });
                    planned.push((".agents/hooks.json".into(), serde_json::to_string_pretty(&cfg).unwrap() + "\n"));
                }
                "claude" => {
                    let cfg = json!({
                        "hooks": {
                            "PreToolUse": [{"matcher": "Bash|Write|Edit|MultiEdit", "hooks": [{"type": "command", "command": format!("{inv} hook PreToolUse --harness claude --policy {pol}")}]}],
                            "PostToolUse": [{"matcher": "Bash|Write|Edit|MultiEdit", "hooks": [{"type": "command", "command": format!("{inv} hook PostToolUse --harness claude --policy {pol}")}]}],
                            "Stop": [{"hooks": [{"type": "command", "command": format!("{inv} hook Stop --harness claude --policy {pol}")}]}]
                        }
                    });
                    planned.push((".claude/settings.json".into(), serde_json::to_string_pretty(&cfg).unwrap() + "\n"));
                }
                "codex" => {
                    let cfg = json!({
                        "hooks": {
                            "PreToolUse": [{"hooks": [{"type": "command", "command": format!("{inv} hook PreToolUse --harness codex --policy {pol}")}]}],
                            "PostToolUse": [{"hooks": [{"type": "command", "command": format!("{inv} hook PostToolUse --harness codex --policy {pol}")}]}],
                            "Stop": [{"hooks": [{"type": "command", "command": format!("{inv} hook Stop --harness codex --policy {pol}")}]}]
                        }
                    });
                    planned.push((".codex/hooks.json".into(), serde_json::to_string_pretty(&cfg).unwrap() + "\n"));
                }
                "hermes" => {
                    for (rel, ev) in [
                        (".hermes/hooks/zeroguard-hermes-pre-tool.sh", "pre_tool_call"),
                        (".hermes/hooks/zeroguard-hermes-pre-llm.sh", "pre_llm_call"),
                        (".hermes/hooks/zeroguard-hermes-post-tool.sh", "post_tool_call"),
                    ] {
                        planned.push((rel.into(), format!("#!/usr/bin/env bash\nset -euo pipefail\nexec {inv} hook {ev} --harness hermes --policy {pol}\n")));
                    }
                    let yaml = format!(
                        "# Merge into ~/.hermes/config.yaml\nhooks:\n  pre_tool_call:\n    - script: {}\n  pre_llm_call:\n    - script: {}\n  post_tool_call:\n    - script: {}\n",
                        root.join(".hermes/hooks/zeroguard-hermes-pre-tool.sh").display(),
                        root.join(".hermes/hooks/zeroguard-hermes-pre-llm.sh").display(),
                        root.join(".hermes/hooks/zeroguard-hermes-post-tool.sh").display(),
                    );
                    planned.push((".hermes/zeroguard-hooks.yaml".into(), yaml));
                }
                "cursor" => {
                    let py = if cfg!(windows) { "python" } else { "python3" };
                    let cfg = json!({"mcpServers": {"zeromcp": {"command": py, "args": ["-m", "zeromcp"]}}});
                    planned.push((".cursor/mcp.json".into(), serde_json::to_string_pretty(&cfg).unwrap() + "\n"));
                }
                _ => {}
            }
            let mut results = Vec::new();
            for (rel, content) in planned {
                let dest = root.join(&rel);
                let exists = dest.exists();
                let action = if exists && !force { "skip_existing" } else if exists { "overwrite" } else { "create" };
                if !dry_run && (action == "create" || action == "overwrite") {
                    if let Some(parent) = dest.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(&dest, content);
                    #[cfg(unix)]
                    if rel.ends_with(".sh") {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o700));
                    } else if rel == ".zeroguard/policy.json" {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600));
                    }
                }
                results.push(json!({"path": dest.display().to_string(), "rel_path": rel, "action": action}));
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&json!({"harness": harness, "dry_run": dry_run, "files": results})).unwrap());
            } else {
                for r in &results {
                    println!("[{}] {}", r["action"].as_str().unwrap_or(""), r["path"].as_str().unwrap_or(""));
                }
            }
        }
        "hook" => {
            let Some(event) = args.get(1) else {
                eprintln!("usage: zeroguard hook <Event> [--harness antigravity|claude|codex|hermes]");
                process::exit(2);
            };
            let mut harness = "antigravity".to_string();
            let mut policies: Vec<PathBuf> = Vec::new();
            let mut state_dir: Option<PathBuf> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--harness" if i + 1 < args.len() => {
                        harness = args[i + 1].clone();
                        i += 2;
                    }
                    "--policy" if i + 1 < args.len() => {
                        policies.push(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--state-dir" if i + 1 < args.len() => {
                        state_dir = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let mut buf = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut buf);
            let (rc, out) = handle_hook_event(&harness, event, &buf, &policies, state_dir.as_deref());
            if !out.is_empty() {
                print!("{out}");
            }
            process::exit(rc);
        }
        "try" => {
            let mut target = String::new();
            let mut write_path: Option<String> = None;
            let mut tool_name: Option<String> = None;
            let mut args_json = "{}".to_string();
            let mut policies: Vec<PathBuf> = Vec::new();
            let mut as_json = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--write" if i + 1 < args.len() => {
                        write_path = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--tool" if i + 1 < args.len() => {
                        tool_name = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--args-json" if i + 1 < args.len() => {
                        args_json = args[i + 1].clone();
                        i += 2;
                    }
                    "--policy" if i + 1 < args.len() => {
                        policies.push(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    other => {
                        target = other.to_string();
                        i += 1;
                    }
                }
            }
            if policies.is_empty() {
                policies = vec![
                    PathBuf::from(".zeroguard/policy.json"),
                    PathBuf::from("AGENTS.md"),
                    PathBuf::from("CLAUDE.md"),
                ];
            }
            let cwd = std::env::current_dir().ok();
            let mut engine = ZeroGuardEngine::from_sources(&policies, cwd, None);
            let verdict = if let Some(wp) = write_path {
                engine.evaluate_write(&wp, None)
            } else if let Some(tn) = tool_name {
                let val = serde_json::from_str(&args_json).unwrap_or_else(|_| json!({}));
                engine.evaluate_tool_call(&tn, &val, None)
            } else {
                engine.evaluate_command(&target, None)
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&verdict).unwrap());
            } else {
                println!(
                    "{} ({}) [{:.1} us]",
                    verdict.decision.as_str(),
                    verdict.rule_id.as_deref().unwrap_or("no rules matched"),
                    verdict.latency_us
                );
                if !verdict.reason.is_empty() {
                    println!("  {}", verdict.reason);
                }
            }
            process::exit(if verdict.allowed { 0 } else { 1 });
        }
        "lint" => {
            let mut paths: Vec<PathBuf> = Vec::new();
            let mut strict = false;
            let mut as_json = false;
            let mut root: Option<PathBuf> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--strict" => {
                        strict = true;
                        i += 1;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    "--root" if i + 1 < args.len() => {
                        root = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    other => {
                        paths.push(PathBuf::from(other));
                        i += 1;
                    }
                }
            }
            let report = lint_paths(&paths, root.as_deref());
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                for d in &report.diagnostics {
                    println!("{}:{}:{}: {}[{}]: {}", d.file, d.line, d.col, d.severity, d.code, d.message);
                }
                println!(
                    "Lint summary: {} files, {} rules, {} errors, {} warnings, ~{} tokens.",
                    report.files_scanned, report.rules_count, report.errors, report.warnings, report.estimated_tokens
                );
            }
            let failed = report.errors > 0 || (strict && report.warnings > 0);
            process::exit(if failed { 1 } else { 0 });
        }
        "approve" => {
            let mut target = String::new();
            let mut kind = "run".to_string();
            let mut ttl = 120u64;
            let mut uses = 1usize;
            let mut reason = String::new();
            let mut state_dir = PathBuf::from(".zeroguard");
            let mut list_only = false;
            let mut clear = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--kind" if i + 1 < args.len() => {
                        kind = args[i + 1].clone();
                        i += 2;
                    }
                    "--ttl" if i + 1 < args.len() => {
                        ttl = args[i + 1].parse().unwrap_or(120);
                        i += 2;
                    }
                    "--uses" if i + 1 < args.len() => {
                        uses = args[i + 1].parse().unwrap_or(1);
                        i += 2;
                    }
                    "--reason" if i + 1 < args.len() => {
                        reason = args[i + 1].clone();
                        i += 2;
                    }
                    "--state-dir" if i + 1 < args.len() => {
                        state_dir = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--list" => {
                        list_only = true;
                        i += 1;
                    }
                    "--clear" => {
                        clear = true;
                        i += 1;
                    }
                    other => {
                        target = other.to_string();
                        i += 1;
                    }
                }
            }
            let mut engine = ZeroGuardEngine::new(Vec::new(), None, Some(state_dir.join("approvals.json")));
            if clear {
                engine.clear_approvals();
                println!("Cleared all ZeroGuard approvals.");
                return;
            }
            if list_only {
                for g in engine.list_approvals() {
                    println!("{} | {} | {} | uses={}", g.grant_id, g.kind, g.target, g.uses_remaining);
                }
                return;
            }
            if target.is_empty() {
                eprintln!("error: target required unless --list or --clear");
                process::exit(2);
            }
            let g = engine.approve(&kind, &target, ttl, uses, &reason);
            println!("Approved {}: {} '{}' (uses={}, ttl={}s)", g.grant_id, g.kind, g.target, g.uses_remaining, ttl);
        }
        "check" => {
            if args.get(1).map(String::as_str) == Some("--policy-diff") && args.len() >= 4 {
                let (b_rules, b_diag) = load_policy_file(&PathBuf::from(&args[2]));
                let (h_rules, h_diag) = load_policy_file(&PathBuf::from(&args[3]));
                let (mut ok, mut violations) = check_policy_diff(&b_rules, &h_rules);
                if !b_diag.is_empty() || !h_diag.is_empty() {
                    ok = false;
                    for d in b_diag.into_iter().chain(h_diag.into_iter()) {
                        violations.push(d.message);
                    }
                }
                if ok {
                    println!("Policy diff PASSED ({} -> {} rules)", b_rules.len(), h_rules.len());
                    process::exit(0);
                } else {
                    for v in &violations {
                        println!("WEAKENING BLOCKED: {v}");
                    }
                    process::exit(1);
                }
            } else {
                eprintln!("usage: zeroguard check --policy-diff <BASE> <HEAD>");
                process::exit(2);
            }
        }
        _ => {
            eprintln!("Unknown command '{cmd}'");
            process::exit(2);
        }
    }
}
