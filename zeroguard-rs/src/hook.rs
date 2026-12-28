use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::policy::{truncate_utf8, PolicyDecision, ZeroGuardEngine, MAX_REASON_BYTES};

const AGY_FILE_TOOLS: &[&str] = &[
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "sed_file",
];

fn safe_session_id(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .take(128)
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if cleaned.is_empty() { "_".into() } else { cleaned }
}

fn find_repo_root(start: &Path) -> PathBuf {
    let abs = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    for anc in abs.ancestors() {
        if anc.join(".zeroguard").join("policy.json").exists() || anc.join(".git").exists() {
            return anc.to_path_buf();
        }
    }
    abs
}

fn queue_agy_warning(state_dir: &Path, session_id: &str, msg: &str) {
    let trimmed = msg.trim();
    if trimmed.is_empty() || session_id.is_empty() {
        return;
    }
    let path = state_dir.join("sessions").join(format!("{}.agy-warn", safe_session_id(session_id)));
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{trimmed}");
    }
}

fn drain_agy_warnings(state_dir: &Path, session_id: &str) -> String {
    let path = state_dir.join("sessions").join(format!("{}.agy-warn", safe_session_id(session_id)));
    if fs::symlink_metadata(&path).is_err() {
        return String::new();
    }
    let drain = state_dir
        .join("sessions")
        .join(format!("{}.agy-warn.drain-{}", safe_session_id(session_id), std::process::id()));
    if fs::rename(&path, &drain).is_err() {
        return String::new();
    }
    let content = fs::read_to_string(&drain).unwrap_or_default().trim().to_string();
    let _ = fs::remove_file(&drain);
    content
}

#[derive(Default, Serialize, Deserialize)]
struct AgySessionState {
    seq: u64,
    edited: Vec<(u64, String)>,
    passed: Vec<(u64, String)>,
    #[serde(default)]
    warned_finish_seq: u64,
}

fn update_agy_session_state(
    state_dir: &Path,
    session_id: &str,
    edited_path: Option<&str>,
    passed_command: Option<&str>,
) {
    let path = state_dir.join("sessions").join(format!("{}.state.json", safe_session_id(session_id)));
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let mut state = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<AgySessionState>(&s).ok())
        .unwrap_or_default();
    state.seq += 1;
    if let Some(ep) = edited_path {
        state.edited.push((state.seq, ep.to_string()));
    }
    if let Some(pc) = passed_command {
        state.passed.push((state.seq, pc.to_string()));
    }
    if let Ok(raw) = serde_json::to_string(&state) {
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, raw).is_ok() {
            let _ = fs::rename(tmp, path);
        }
    }
}

fn load_agy_session_state(state_dir: &Path, session_id: &str) -> AgySessionState {
    let path = state_dir.join("sessions").join(format!("{}.state.json", safe_session_id(session_id)));
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<AgySessionState>(&s).ok())
        .unwrap_or_default()
}

fn mark_agy_finish_warned(state_dir: &Path, session_id: &str, seq: u64) {
    let path = state_dir.join("sessions").join(format!("{}.state.json", safe_session_id(session_id)));
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let mut state = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<AgySessionState>(&s).ok())
        .unwrap_or_default();
    state.warned_finish_seq = state.warned_finish_seq.max(seq);
    if let Ok(raw) = serde_json::to_string(&state) {
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, raw).is_ok() {
            let _ = fs::rename(tmp, path);
        }
    }
}

fn record_session_denial_and_maybe_escalate(
    state_dir: &Path,
    session_id: &str,
    rule_id: Option<&str>,
    reason: &str,
) -> String {
    let Some(rid) = rule_id else {
        return reason.to_string();
    };
    if session_id.is_empty() {
        return reason.to_string();
    }
    let path = state_dir.join("sessions").join(format!("{}.denials.json", safe_session_id(session_id)));
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let mut counts: HashMap<String, usize> = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let next = counts.get(rid).copied().unwrap_or(0) + 1;
    counts.insert(rid.to_string(), next);
    if let Ok(raw) = serde_json::to_string(&counts) {
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, raw).is_ok() {
            let _ = fs::rename(tmp, path);
        }
    }
    if next >= 2 && !reason.starts_with("Blocked again") {
        return truncate_utf8(
            &format!("Blocked again (attempt #{next}). Do not retry the same action. {reason}"),
            MAX_REASON_BYTES,
        );
    }
    reason.to_string()
}

fn read_agy_step_exit_code(artifact_dir: &str, step_idx: u64) -> Option<i32> {
    if artifact_dir.is_empty() {
        return None;
    }
    let out_file = Path::new(artifact_dir)
        .join(".system_generated")
        .join("steps")
        .join(step_idx.to_string())
        .join("output.txt");
    let raw = fs::read_to_string(out_file).ok()?;
    for line in raw.lines().take(20) {
        if let Some(rest) = line.strip_prefix("Command exited with code ") {
            if let Some(code_str) = rest.strip_suffix('.') {
                if let Ok(code) = code_str.trim().parse::<i32>() {
                    return Some(code);
                }
            }
        }
    }
    None
}

pub fn handle_hook_event(
    harness: &str,
    event: &str,
    stdin_bytes: &[u8],
    explicit_policy: &[PathBuf],
    explicit_state_dir: Option<&Path>,
) -> (i32, String) {
    let h = harness.trim().to_ascii_lowercase();
    let ev_norm: String = event
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if std::env::var("ZEROGUARD").ok().as_deref() == Some("0")
        && std::env::var("ZEROGUARD_ALLOW_ENV_BYPASS").ok().as_deref() == Some("1")
    {
        return (0, String::new());
    }

    let payload: Value = if stdin_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(stdin_bytes) {
            Ok(v) if v.is_object() => v,
            _ => {
                return (
                    2,
                    json!({"decision": "deny", "reason": "Malformed hook JSON payload (fail-closed)"}).to_string(),
                );
            }
        }
    };

    let ws_first = payload
        .get("workspacePaths")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let cwd_str = payload.get("cwd").and_then(Value::as_str).unwrap_or("");
    let root = if let Some(ws) = ws_first {
        find_repo_root(Path::new(ws))
    } else if !cwd_str.is_empty() {
        find_repo_root(Path::new(cwd_str))
    } else {
        find_repo_root(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
    };

    let state_dir = explicit_state_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join(".zeroguard"));
    let sources: Vec<PathBuf> = if !explicit_policy.is_empty() {
        explicit_policy.to_vec()
    } else {
        vec![
            root.join(".zeroguard").join("policy.json"),
            root.join("AGENTS.md"),
            root.join("CLAUDE.md"),
            root.join(".agents").join("AGENTS.md"),
        ]
    };

    let mut engine = ZeroGuardEngine::from_sources(&sources, Some(root), Some(&state_dir));

    if matches!(h.as_str(), "antigravity" | "agy") {
        let session_id = payload
            .get("conversationId")
            .and_then(Value::as_str)
            .unwrap_or("agy_default");

        match ev_norm.as_str() {
            "postinvocation" => {
                let md = drain_agy_warnings(&state_dir, session_id);
                if md.is_empty() {
                    return (0, "{}".into());
                }
                let out = json!({
                    "injectSteps": [{
                        "systemMessage": {
                            "systemMessage": "",
                            "metadata": {"user_markdown": md}
                        }
                    }]
                });
                return (0, out.to_string());
            }
            "sessionstart" => return (0, "{}".into()),
            "pretooluse" => {
                let Some(call) = payload.get("toolCall").and_then(Value::as_object) else {
                    return (0, String::new());
                };
                let tname = call.get("name").and_then(Value::as_str).unwrap_or("");
                let args = call.get("args").cloned().unwrap_or(json!({}));

                let verdict = if tname == "run_command" {
                    let cmd = args.get("CommandLine").and_then(Value::as_str).unwrap_or("");
                    if cmd.is_empty() {
                        return (0, String::new());
                    }
                    engine.evaluate_command(cmd, Some(session_id))
                } else if AGY_FILE_TOOLS.contains(&tname) {
                    let fpath = ["Path", "TargetFile", "AbsolutePath"]
                        .iter()
                        .find_map(|k| args.get(*k).and_then(Value::as_str))
                        .unwrap_or("");
                    if fpath.is_empty() {
                        return (0, String::new());
                    }
                    engine.evaluate_write(fpath, Some(session_id))
                } else {
                    engine.evaluate_tool_call(tname, &args, Some(session_id))
                };

                return match verdict.decision {
                    PolicyDecision::Deny => {
                        let reason = record_session_denial_and_maybe_escalate(
                            &state_dir,
                            session_id,
                            verdict.rule_id.as_deref(),
                            &verdict.reason,
                        );
                        (0, json!({"decision": "deny", "reason": reason}).to_string())
                    }
                    PolicyDecision::Ask => {
                        let reason = record_session_denial_and_maybe_escalate(
                            &state_dir,
                            session_id,
                            verdict.rule_id.as_deref(),
                            &verdict.reason,
                        );
                        (0, json!({"decision": "ask", "reason": reason}).to_string())
                    }
                    PolicyDecision::Warn => {
                        queue_agy_warning(&state_dir, session_id, &format!("**ZeroGuard Warning**: {}", verdict.reason));
                        (0, String::new())
                    }
                    PolicyDecision::Allow => (0, String::new()),
                };
            }
            "posttooluse" => {
                let call = payload.get("toolCall").and_then(Value::as_object);
                let tname = call.and_then(|c| c.get("name")).and_then(Value::as_str).unwrap_or("");
                let args = call.and_then(|c| c.get("args")).cloned().unwrap_or(json!({}));
                if AGY_FILE_TOOLS.contains(&tname) {
                    if let Some(fpath) = ["Path", "TargetFile", "AbsolutePath"]
                        .iter()
                        .find_map(|k| args.get(*k).and_then(Value::as_str))
                    {
                        update_agy_session_state(&state_dir, session_id, Some(fpath), None);
                    }
                } else if tname == "run_command" {
                    let cmd = args.get("CommandLine").and_then(Value::as_str).unwrap_or("");
                    let fast_err = payload.get("error").and_then(Value::as_str).unwrap_or("");
                    if fast_err.trim().is_empty() && !cmd.is_empty() {
                        let art_dir = payload.get("artifactDirectoryPath").and_then(Value::as_str).unwrap_or("");
                        let code = payload
                            .get("stepIdx")
                            .and_then(Value::as_u64)
                            .and_then(|idx| read_agy_step_exit_code(art_dir, idx))
                            .unwrap_or(0);
                        if code == 0 {
                            update_agy_session_state(&state_dir, session_id, None, Some(cmd));
                        }
                    }
                }
                return (0, "{}".into());
            }
            "stop" => {
                let term = payload.get("terminationReason").and_then(Value::as_str).unwrap_or("");
                let cont = payload.get("continuationActive").and_then(Value::as_bool).unwrap_or(false);
                let exec_num = payload.get("executionNum").and_then(Value::as_u64).unwrap_or(0);
                if term != "NO_TOOL_CALL" || cont || exec_num > 0 {
                    return (0, "{}".into());
                }
                let st = load_agy_session_state(&state_dir, session_id);
                let verdict = engine.check_finish_freshness(Some(session_id), &st.edited, &st.passed);
                if verdict.decision == PolicyDecision::Deny {
                    return (0, json!({"decision": "continue", "reason": verdict.reason}).to_string());
                }
                if verdict.decision == PolicyDecision::Warn {
                    let latest_edit_seq = st.edited.iter().map(|(s, _)| *s).max().unwrap_or(0);
                    if latest_edit_seq > st.warned_finish_seq {
                        queue_agy_warning(&state_dir, session_id, &format!("**ZeroGuard Finish Warning**: {}", verdict.reason));
                        mark_agy_finish_warned(&state_dir, session_id, latest_edit_seq);
                    }
                }
                return (0, "{}".into());
            }
            _ => return (0, "{}".into()),
        }
    }

    if matches!(h.as_str(), "hermes" | "hermes-agent" | "hermes_agent") {
        let session_id = payload
            .get("session_id")
            .or_else(|| payload.get("conversation_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("hermes_default");

        if ev_norm == "sessionstart" {
            return (0, "{}".into());
        }

        if matches!(ev_norm.as_str(), "pretoolcall" | "pretooluse") {
            let tname = payload
                .get("tool_name")
                .or_else(|| payload.get("tool"))
                .or_else(|| payload.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let tinput = payload
                .get("tool_input")
                .filter(|v| v.is_object())
                .or_else(|| payload.get("arguments").filter(|v| v.is_object()))
                .or_else(|| payload.get("args").filter(|v| v.is_object()))
                .or_else(|| payload.get("input").filter(|v| v.is_object()))
                .cloned()
                .unwrap_or(json!({}));

            let verdict = if matches!(
                tname,
                "terminal" | "bash" | "Bash" | "shell" | "run_command" | "execute_command"
            ) {
                let cmd = tinput
                    .get("command")
                    .or_else(|| tinput.get("cmd"))
                    .or_else(|| tinput.get("CommandLine"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if cmd.is_empty() {
                    return (0, String::new());
                }
                engine.evaluate_command(cmd, Some(session_id))
            } else if matches!(
                tname,
                "write_file" | "edit_file" | "patch" | "apply_patch" | "replace_file" | "Write" | "Edit"
            ) {
                let fpath = tinput
                    .get("path")
                    .or_else(|| tinput.get("file_path"))
                    .or_else(|| tinput.get("target_file"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if fpath.is_empty() {
                    return (0, String::new());
                }
                engine.evaluate_write(fpath, Some(session_id))
            } else {
                engine.evaluate_tool_call(tname, &tinput, Some(session_id))
            };

            return match verdict.decision {
                PolicyDecision::Deny => {
                    let reason = record_session_denial_and_maybe_escalate(
                        &state_dir,
                        session_id,
                        verdict.rule_id.as_deref(),
                        &verdict.reason,
                    );
                    (2, json!({"decision": "deny", "reason": reason}).to_string())
                }
                PolicyDecision::Ask => {
                    let reason = record_session_denial_and_maybe_escalate(
                        &state_dir,
                        session_id,
                        verdict.rule_id.as_deref(),
                        &verdict.reason,
                    );
                    (2, json!({"decision": "ask", "reason": reason}).to_string())
                }
                PolicyDecision::Warn => (0, json!({"systemMessage": verdict.reason}).to_string()),
                PolicyDecision::Allow => (0, String::new()),
            };
        }

        if ev_norm == "prellmcall" {
            let verdict = engine.evaluate_tool_call("llm_request", &payload, Some(session_id));
            return match verdict.decision {
                PolicyDecision::Deny => {
                    let reason = record_session_denial_and_maybe_escalate(
                        &state_dir,
                        session_id,
                        verdict.rule_id.as_deref(),
                        &verdict.reason,
                    );
                    (2, json!({"decision": "deny", "reason": reason}).to_string())
                }
                PolicyDecision::Ask => {
                    let reason = record_session_denial_and_maybe_escalate(
                        &state_dir,
                        session_id,
                        verdict.rule_id.as_deref(),
                        &verdict.reason,
                    );
                    (2, json!({"decision": "ask", "reason": reason}).to_string())
                }
                PolicyDecision::Warn => (0, json!({"systemMessage": verdict.reason}).to_string()),
                PolicyDecision::Allow => (0, String::new()),
            };
        }

        if matches!(ev_norm.as_str(), "posttoolcall" | "posttooluse") {
            let tname = payload
                .get("tool_name")
                .or_else(|| payload.get("tool"))
                .or_else(|| payload.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let tinput = payload
                .get("tool_input")
                .filter(|v| v.is_object())
                .or_else(|| payload.get("arguments").filter(|v| v.is_object()))
                .or_else(|| payload.get("args").filter(|v| v.is_object()))
                .or_else(|| payload.get("input").filter(|v| v.is_object()))
                .cloned()
                .unwrap_or(json!({}));
            if matches!(
                tname,
                "write_file" | "edit_file" | "patch" | "apply_patch" | "replace_file" | "Write" | "Edit"
            ) {
                if let Some(fpath) = tinput
                    .get("path")
                    .or_else(|| tinput.get("file_path"))
                    .or_else(|| tinput.get("target_file"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    update_agy_session_state(&state_dir, session_id, Some(fpath), None);
                }
            } else if matches!(
                tname,
                "terminal" | "bash" | "Bash" | "shell" | "run_command" | "execute_command"
            ) {
                let cmd = tinput
                    .get("command")
                    .or_else(|| tinput.get("cmd"))
                    .or_else(|| tinput.get("CommandLine"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let resp = payload.get("tool_response");
                let has_top_err = payload
                    .get("error")
                    .map(|v| match v {
                        Value::Null => false,
                        Value::Bool(b) => *b,
                        Value::String(s) => !s.trim().is_empty(),
                        _ => true,
                    })
                    .unwrap_or(false);
                let has_resp_err = resp
                    .and_then(|r| r.get("is_error"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let exit_val = payload.get("exit_code").or_else(|| {
                    resp.and_then(|r| r.get("exit_code").or_else(|| r.get("returncode")))
                });
                let ec_ok = match exit_val {
                    None | Some(Value::Null) => true,
                    Some(v) => v.as_i64().map(|c| c == 0).unwrap_or(false),
                };
                if !has_top_err && !has_resp_err && !cmd.is_empty() && ec_ok {
                    update_agy_session_state(&state_dir, session_id, None, Some(cmd));
                }
            }
            return (0, "{}".into());
        }

        return (0, String::new());
    }

    // Claude / Codex fallback hook protocol
    let default_sid = format!("{h}_default");
    let session_id = payload
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_sid);
    if ev_norm == "pretooluse" {
        let tname = payload.get("tool_name").and_then(Value::as_str).unwrap_or("");
        let tinput = payload.get("tool_input").cloned().unwrap_or(json!({}));
        let verdict = if matches!(tname, "Bash" | "bash" | "run_command") {
            let cmd = tinput
                .get("command")
                .or_else(|| tinput.get("CommandLine"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if cmd.is_empty() {
                return (0, String::new());
            }
            engine.evaluate_command(cmd, Some(session_id))
        } else if matches!(tname, "Write" | "Edit" | "MultiEdit" | "apply_patch") {
            let fpath = tinput
                .get("file_path")
                .or_else(|| tinput.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if fpath.is_empty() {
                return (0, String::new());
            }
            engine.evaluate_write(fpath, Some(session_id))
        } else {
            engine.evaluate_tool_call(tname, &tinput, Some(session_id))
        };

        return match verdict.decision {
            PolicyDecision::Deny => (
                0,
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": verdict.reason
                    }
                })
                .to_string(),
            ),
            PolicyDecision::Ask => (
                0,
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "ask",
                        "permissionDecisionReason": verdict.reason
                    }
                })
                .to_string(),
            ),
            PolicyDecision::Warn => (0, json!({"systemMessage": verdict.reason}).to_string()),
            PolicyDecision::Allow => (0, String::new()),
        };
    }

    if ev_norm == "posttooluse" {
        let tname = payload.get("tool_name").and_then(Value::as_str).unwrap_or("");
        let tinput = payload.get("tool_input").cloned().unwrap_or(json!({}));
        if matches!(tname, "Write" | "Edit" | "MultiEdit" | "apply_patch") {
            if let Some(fpath) = tinput
                .get("file_path")
                .or_else(|| tinput.get("path"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                update_agy_session_state(&state_dir, session_id, Some(fpath), None);
            }
        } else if matches!(tname, "Bash" | "bash" | "run_command") {
            let cmd = tinput
                .get("command")
                .or_else(|| tinput.get("CommandLine"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let resp = payload.get("tool_response");
            let has_top_err = payload
                .get("error")
                .map(|v| match v {
                    Value::Null => false,
                    Value::Bool(b) => *b,
                    Value::String(s) => !s.trim().is_empty(),
                    _ => true,
                })
                .unwrap_or(false);
            let has_resp_err = resp
                .and_then(|r| r.get("is_error"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exit_val = payload.get("exit_code").or_else(|| {
                resp.and_then(|r| r.get("exit_code").or_else(|| r.get("returncode")))
            });
            let ec_ok = match exit_val {
                None | Some(Value::Null) => true,
                Some(v) => v.as_i64().map(|c| c == 0).unwrap_or(false),
            };
            if !has_top_err && !has_resp_err && !cmd.is_empty() && ec_ok {
                update_agy_session_state(&state_dir, session_id, None, Some(cmd));
            }
        }
        return (0, "{}".into());
    }

    if ev_norm == "stop" {
        if payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false) {
            return (0, String::new());
        }
        let st = load_agy_session_state(&state_dir, session_id);
        let verdict = engine.check_finish_freshness(Some(session_id), &st.edited, &st.passed);
        if verdict.decision == PolicyDecision::Deny {
            return (2, json!({"decision": "block", "reason": verdict.reason}).to_string());
        }
        if verdict.decision == PolicyDecision::Warn {
            return (0, json!({"systemMessage": verdict.reason}).to_string());
        }
        return (0, String::new());
    }

    (0, String::new())
}
