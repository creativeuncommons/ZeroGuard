use std::path::Path;

#[derive(Debug, Clone)]
pub struct ShellSegment {
    pub program: String,
    pub raw_program: String,
    pub tokens: Vec<String>,
    pub normalized_tokens: Vec<String>,
    pub raw_text: String,
    pub is_literal_printer: bool,
}

const SHELL_WRAPPERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];
const PREFIX_MODIFIERS: &[&str] = &[
    "env", "command", "builtin", "nohup", "time", "exec",
    "sudo", "timeout", "xargs", "stdbuf", "nice", "ionice",
];
const LITERAL_PRINTERS: &[&str] = &["echo", "printf"];

fn is_env_assign(tok: &str) -> bool {
    let Some(eq_idx) = tok.find('=') else {
        return false;
    };
    if eq_idx == 0 {
        return false;
    }
    let name = &tok[..eq_idx];
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn program_takes_flag_arg(program: &str, flag: &str) -> bool {
    match program {
        "git" => matches!(
            flag,
            "-C" | "-c" | "-m" | "-F" | "--message" | "--file" | "-S" | "--gpg-sign" | "--git-dir" | "--work-tree"
        ),
        "sudo" => matches!(flag, "-u" | "-g" | "-C" | "-D" | "-p" | "-h"),
        "timeout" => matches!(flag, "-s" | "-k" | "--signal" | "--kill-after"),
        "xargs" => matches!(flag, "-I" | "-n" | "-L" | "-P" | "-d" | "-a" | "-E"),
        "env" => matches!(flag, "-u" | "--unset" | "-C" | "--chdir"),
        "nice" => flag == "-n",
        _ => false,
    }
}

fn basename_str(s: &str) -> String {
    Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(s)
        .to_string()
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;
    while let Some(tc) = text[ti..].chars().next() {
        if let Some(pc) = pattern[pi..].chars().next() {
            if pc == '*' {
                star_idx = Some(pi);
                match_idx = ti;
                pi += 1;
                continue;
            }
            if pc == '?' || pc == tc {
                pi += pc.len_utf8();
                ti += tc.len_utf8();
                continue;
            }
        }
        if let Some(si) = star_idx {
            pi = si + 1;
            if let Some(mc) = text[match_idx..].chars().next() {
                match_idx += mc.len_utf8();
                ti = match_idx;
                continue;
            }
            return false;
        }
        return false;
    }
    while pattern[pi..].starts_with('*') {
        pi += 1;
    }
    pi == pattern.len()
}

fn tokenize_shell(command: &str) -> Vec<(String, bool)> {
    let chars: Vec<char> = command.chars().collect();
    let n = chars.len();
    let mut tokens = Vec::new();
    let mut buf = String::new();
    let mut was_quoted = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    let flush = |buf: &mut String, was_quoted: &mut bool, tokens: &mut Vec<(String, bool)>| {
        if !buf.is_empty() || *was_quoted {
            tokens.push((std::mem::take(buf), *was_quoted));
            *was_quoted = false;
        }
    };

    while i < n {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                buf.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if ch == '\\' && i + 1 < n && matches!(chars[i + 1], '"' | '\\' | '$' | '`') {
                buf.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            } else {
                buf.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            was_quoted = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            was_quoted = true;
            i += 1;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            buf.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if matches!(ch, ' ' | '\t' | '\r') {
            flush(&mut buf, &mut was_quoted, &mut tokens);
            i += 1;
            continue;
        }
        if matches!(ch, ';' | '\n') {
            flush(&mut buf, &mut was_quoted, &mut tokens);
            tokens.push((ch.to_string(), false));
            i += 1;
            continue;
        }
        if (ch == '&' && i + 1 < n && chars[i + 1] == '&') || (ch == '|' && i + 1 < n && chars[i + 1] == '|') {
            flush(&mut buf, &mut was_quoted, &mut tokens);
            let op: String = chars[i..i + 2].iter().collect();
            tokens.push((op, false));
            i += 2;
            continue;
        }
        if matches!(ch, '|' | '&' | '(' | ')' | '{' | '}') {
            flush(&mut buf, &mut was_quoted, &mut tokens);
            tokens.push((ch.to_string(), false));
            i += 1;
            continue;
        }
        buf.push(ch);
        i += 1;
    }
    flush(&mut buf, &mut was_quoted, &mut tokens);
    tokens
}

fn extract_subshell_expressions(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_single = false;
    while i < n {
        let ch = chars[i];
        if ch == '\'' && !in_single {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '\'' && in_single {
            in_single = false;
            i += 1;
            continue;
        }
        if !in_single && ch == '$' && i + 1 < n && chars[i + 1] == '(' {
            let mut depth = 1usize;
            let mut j = i + 2;
            let mut sub_s = false;
            let mut sub_d = false;
            while j < n && depth > 0 {
                let c = chars[j];
                if c == '\'' && !sub_d {
                    sub_s = !sub_s;
                } else if c == '"' && !sub_s {
                    sub_d = !sub_d;
                } else if !sub_s && !sub_d {
                    if c == '$' && j + 1 < n && chars[j + 1] == '(' {
                        depth += 1;
                        j += 1;
                    } else if c == '(' {
                        depth += 1;
                    } else if c == ')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
                j += 1;
            }
            let inner: String = chars[i + 2..j.min(n)].iter().collect();
            let trimmed = inner.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            i = j + 1;
            continue;
        }
        if !in_single && ch == '`' {
            let mut j = i + 1;
            while j < n && chars[j] != '`' {
                j += 1;
            }
            let inner: String = chars[i + 1..j.min(n)].iter().collect();
            let trimmed = inner.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    out
}

fn normalize_segment_tokens(program: &str, raw_tokens: &[String]) -> Vec<String> {
    let mut out = vec![program.to_string()];
    let mut skip_next = false;
    for tok in raw_tokens.iter().skip(1) {
        if skip_next {
            out.push(tok.clone());
            skip_next = false;
            continue;
        }
        if tok.starts_with('-') && !tok.starts_with("--") && tok.len() > 2 {
            let prefix = &tok[..2];
            if program_takes_flag_arg(program, prefix) {
                out.push(prefix.to_string());
                out.push(tok[2..].to_string());
                continue;
            }
            if tok[1..].chars().all(|c| c.is_ascii_alphabetic()) {
                let mut last = String::new();
                for ch in tok[1..].chars() {
                    last = format!("-{ch}");
                    out.push(last.clone());
                }
                if program_takes_flag_arg(program, &last) {
                    skip_next = true;
                }
                continue;
            }
        }
        out.push(tok.clone());
        if program_takes_flag_arg(program, tok) {
            skip_next = true;
        }
    }
    out
}

pub fn extract_shell_segments(command: &str) -> Vec<ShellSegment> {
    extract_shell_segments_depth(command, 0)
}

fn extract_shell_segments_depth(command: &str, depth: usize) -> Vec<ShellSegment> {
    if command.trim().is_empty() {
        return Vec::new();
    }
    if depth > 8 {
        return vec![ShellSegment {
            program: "__ZEROGUARD_DEPTH_LIMIT__".into(),
            raw_program: "__ZEROGUARD_DEPTH_LIMIT__".into(),
            tokens: vec!["__ZEROGUARD_DEPTH_LIMIT__".into()],
            normalized_tokens: vec!["__ZEROGUARD_DEPTH_LIMIT__".into()],
            raw_text: command.trim().chars().take(200).collect(),
            is_literal_printer: false,
        }];
    }
    let mut segments = Vec::new();
    for expr in extract_subshell_expressions(command) {
        segments.extend(extract_shell_segments_depth(&expr, depth + 1));
    }

    let tok_pairs = tokenize_shell(command);
    let mut raw_groups: Vec<Vec<(String, bool)>> = Vec::new();
    let mut cur: Vec<(String, bool)> = Vec::new();
    for (tok, quoted) in tok_pairs {
        if !quoted && matches!(tok.as_str(), ";" | "&&" | "||" | "|" | "&" | "\n" | "(" | ")" | "{" | "}") {
            if !cur.is_empty() {
                raw_groups.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push((tok, quoted));
        }
    }
    if !cur.is_empty() {
        raw_groups.push(cur);
    }

    for group in raw_groups {
        let mut idx = 0usize;
        while idx < group.len() {
            let (ref t, quoted) = group[idx];
            if !quoted && is_env_assign(t) {
                idx += 1;
                continue;
            }
            let base = basename_str(t);
            if PREFIX_MODIFIERS.contains(&base.as_str()) {
                idx += 1;
                if base == "env" {
                    let mut env_s_expanded = false;
                    let expand_env_split = |split_val: &str, tail_slice: &[(String, bool)], segs: &mut Vec<ShellSegment>| {
                        let mut s_quote = false;
                        let mut d_quote = false;
                        let mut esc = false;
                        for ch in split_val.chars() {
                            if esc {
                                esc = false;
                            } else if s_quote {
                                if ch == '\'' {
                                    s_quote = false;
                                }
                            } else if d_quote {
                                if ch == '\\' {
                                    esc = true;
                                } else if ch == '"' {
                                    d_quote = false;
                                }
                            } else if ch == '\\' {
                                esc = true;
                            } else if ch == '\'' {
                                s_quote = true;
                            } else if ch == '"' {
                                d_quote = true;
                            }
                        }
                        if split_val.trim().is_empty() || s_quote || d_quote || esc {
                            segs.push(ShellSegment {
                                program: "__ZEROGUARD_UNPARSEABLE_ENV_S__".into(),
                                raw_program: "__ZEROGUARD_UNPARSEABLE_ENV_S__".into(),
                                tokens: vec!["__ZEROGUARD_UNPARSEABLE_ENV_S__".into()],
                                normalized_tokens: vec!["__ZEROGUARD_UNPARSEABLE_ENV_S__".into()],
                                raw_text: split_val.chars().take(200).collect(),
                                is_literal_printer: false,
                            });
                        } else {
                            let tail_str = tail_slice
                                .iter()
                                .map(|(t, q)| {
                                    if *q {
                                        format!("'{}'", t.replace('\'', "'\\''"))
                                    } else {
                                        t.clone()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(" ");
                            let combined = format!("{} {}", split_val, tail_str).trim().to_string();
                            let nested = extract_shell_segments_depth(&combined, depth + 1);
                            if nested.is_empty() {
                                segs.push(ShellSegment {
                                    program: "__ZEROGUARD_UNPARSEABLE_ENV_S__".into(),
                                    raw_program: "__ZEROGUARD_UNPARSEABLE_ENV_S__".into(),
                                    tokens: vec!["__ZEROGUARD_UNPARSEABLE_ENV_S__".into()],
                                    normalized_tokens: vec!["__ZEROGUARD_UNPARSEABLE_ENV_S__".into()],
                                    raw_text: split_val.chars().take(200).collect(),
                                    is_literal_printer: false,
                                });
                            } else {
                                segs.extend(nested);
                            }
                        }
                    };
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && is_env_assign(nt) {
                            idx += 1;
                        } else if !nq && nt == "--" {
                            idx += 1;
                            break;
                        } else if !nq && matches!(nt.as_str(), "-" | "-i" | "-0" | "-v" | "--debug" | "--ignore-environment" | "--null") {
                            idx += 1;
                        } else if !nq && matches!(nt.as_str(), "-u" | "--unset" | "-C" | "--chdir" | "-a" | "--argv0" | "--block-signal" | "--default-signal" | "--ignore-signal") {
                            idx += if idx + 1 < group.len() { 2 } else { 1 };
                        } else if !nq && (
                            nt.starts_with("--unset=")
                            || nt.starts_with("--chdir=")
                            || nt.starts_with("--argv0=")
                            || nt.starts_with("--block-signal=")
                            || nt.starts_with("--default-signal=")
                            || nt.starts_with("--ignore-signal=")
                        ) {
                            idx += 1;
                        } else if matches!(nt.as_str(), "-S" | "--split-string") || nt.starts_with("--split-string=") {
                            if let Some(rest) = nt.strip_prefix("--split-string=") {
                                expand_env_split(rest, &group[idx + 1..], &mut segments);
                            } else if idx + 1 < group.len() {
                                let sv = group[idx + 1].0.clone();
                                expand_env_split(&sv, &group[idx + 2..], &mut segments);
                            } else {
                                expand_env_split("", &group[group.len()..], &mut segments);
                            }
                            env_s_expanded = true;
                            break;
                        } else if nt.starts_with('-') && !nt.starts_with("--") && nt.len() >= 2 {
                            let flags_part = &nt[1..];
                            let mut consumed = false;
                            for (byte_pos, ch) in flags_part.char_indices() {
                                if ch == 'S' {
                                    let attached = &flags_part[byte_pos + ch.len_utf8()..];
                                    if !attached.is_empty() {
                                        expand_env_split(attached, &group[idx + 1..], &mut segments);
                                    } else if idx + 1 < group.len() {
                                        let sv = group[idx + 1].0.clone();
                                        expand_env_split(&sv, &group[idx + 2..], &mut segments);
                                    } else {
                                        expand_env_split("", &group[group.len()..], &mut segments);
                                    }
                                    env_s_expanded = true;
                                    consumed = true;
                                    break;
                                }
                                if matches!(ch, 'u' | 'C' | 'a') {
                                    let rest = &flags_part[byte_pos + ch.len_utf8()..];
                                    if !rest.is_empty() {
                                        idx += 1;
                                    } else {
                                        idx += if idx + 1 < group.len() { 2 } else { 1 };
                                    }
                                    consumed = true;
                                    break;
                                }
                            }
                            if env_s_expanded {
                                break;
                            }
                            if !consumed {
                                idx += 1;
                            }
                        } else if !nq && nt.starts_with("--") {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                    if env_s_expanded {
                        idx = group.len();
                        break;
                    }
                } else if base == "nice" {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && nt == "--" {
                            idx += 1;
                            break;
                        } else if !nq && matches!(nt.as_str(), "-n" | "--adjustment") && idx + 1 < group.len() {
                            idx += 2;
                        } else if !nq && (nt.starts_with("--adjustment=") || nt.starts_with("-n")) {
                            idx += 1;
                        } else if !nq && nt.starts_with('-') && nt.len() >= 2 && {
                            let body = nt[1..].trim_start_matches(|c| c == '+' || c == '-');
                            !body.is_empty() && body.chars().all(|c| c.is_ascii_digit())
                        } {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                } else if base == "command" {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && nt == "--" {
                            idx += 1;
                            break;
                        } else if !nq && nt.starts_with('-') && nt.len() >= 2 && nt[1..].chars().all(|c| matches!(c, 'p' | 'v' | 'V')) {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                } else if base == "exec" {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && nt == "--" {
                            idx += 1;
                            break;
                        } else if !nq && nt == "-a" && idx + 1 < group.len() {
                            idx += 2;
                        } else if !nq && (nt.starts_with("-a") || (nt.starts_with('-') && nt.len() >= 2 && nt[1..].chars().all(|c| matches!(c, 'c' | 'l')))) {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                } else if base == "time" {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && nt == "--" {
                            idx += 1;
                            break;
                        } else if !nq && matches!(nt.as_str(), "-f" | "-o" | "--format" | "--output") && idx + 1 < group.len() {
                            idx += 2;
                        } else if !nq && nt.starts_with('-') {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                } else if matches!(base.as_str(), "builtin" | "nohup" | "setsid") {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && nt == "--" {
                            idx += 1;
                            break;
                        } else if !nq && nt.starts_with('-') {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                } else if base == "sudo" {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && matches!(nt.as_str(), "-u" | "-g" | "-C" | "-D" | "-p" | "-h") && idx + 1 < group.len() {
                            idx += 2;
                        } else if !nq && nt.starts_with('-') && nt != "--" {
                            idx += 1;
                        } else if !nq && nt == "--" {
                            idx += 1;
                            break;
                        } else {
                            break;
                        }
                    }
                } else if base == "timeout" {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && matches!(nt.as_str(), "-s" | "-k" | "--signal" | "--kill-after") && idx + 1 < group.len() {
                            idx += 2;
                        } else if !nq && nt.starts_with('-') {
                            idx += 1;
                        } else {
                            if idx < group.len() && group[idx].0.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                                idx += 1;
                            }
                            break;
                        }
                    }
                } else if matches!(base.as_str(), "xargs" | "stdbuf" | "ionice") {
                    while idx < group.len() {
                        let (ref nt, nq) = group[idx];
                        if !nq && matches!(nt.as_str(), "-I" | "-n" | "-L" | "-P" | "-d" | "-a" | "-E") && idx + 1 < group.len() {
                            idx += 2;
                        } else if !nq && nt.starts_with('-') {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                }
                continue;
            }
            break;
        }
        if idx >= group.len() {
            continue;
        }
        let cmd_tokens: Vec<String> = group[idx..].iter().map(|(t, _)| t.clone()).collect();
        let raw_prog = cmd_tokens[0].clone();
        let prog = basename_str(&raw_prog);
        let raw_text = cmd_tokens.join(" ");

        if prog == "eval" && cmd_tokens.len() >= 2 {
            let nested = cmd_tokens[1..].join(" ");
            segments.extend(extract_shell_segments_depth(&nested, depth + 1));
            continue;
        }

        if SHELL_WRAPPERS.contains(&prog.as_str()) && cmd_tokens.len() >= 3 {
            let mut c_idx = None;
            for i in 1..(cmd_tokens.len() - 1) {
                let f = &cmd_tokens[i];
                if f == "-c" || (f.starts_with('-') && !f.starts_with("--") && f[1..].contains('c')) {
                    c_idx = Some(i);
                    break;
                }
            }
            if let Some(ci) = c_idx {
                if ci + 1 < cmd_tokens.len() {
                    segments.extend(extract_shell_segments_depth(&cmd_tokens[ci + 1], depth + 1));
                    continue;
                }
            }
        }

        let norm_tokens = normalize_segment_tokens(&prog, &cmd_tokens);
        let is_lit = LITERAL_PRINTERS.contains(&prog.as_str());
        segments.push(ShellSegment {
            program: prog,
            raw_program: raw_prog,
            tokens: cmd_tokens,
            normalized_tokens: norm_tokens,
            raw_text,
            is_literal_printer: is_lit,
        });
    }
    segments
}

fn match_positional_globs(spec_pos: &[&str], cmd_pos: &[String]) -> bool {
    let (m, n) = (spec_pos.len(), cmd_pos.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if spec_pos[i - 1] == "*" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        let pat = spec_pos[i - 1];
        for j in 1..=n {
            if pat == "*" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else {
                dp[i][j] = dp[i - 1][j - 1] && glob_match(pat, &cmd_pos[j - 1]);
            }
        }
    }
    dp[m][n]
}

pub fn match_command_spec(segment: &ShellSegment, spec: &str) -> Option<(String, String)> {
    let spec_tokens: Vec<&str> = spec.split_whitespace().collect();
    if spec_tokens.is_empty() {
        return None;
    }
    let spec_prog = basename_str(spec_tokens[0]);
    if !glob_match(&spec_prog, &segment.program) && !glob_match(spec_tokens[0], &segment.raw_program) {
        return None;
    }
    let cmd_args = &segment.normalized_tokens[1..];
    let args_str = segment.tokens[1..].join(" ");

    let spec_owned: Vec<String> = spec_tokens.iter().map(|s| s.to_string()).collect();
    let spec_norm = normalize_segment_tokens(&spec_prog, &spec_owned);
    let spec_rest_owned = &spec_norm[1..];
    let spec_rest: Vec<&str> = spec_rest_owned.iter().map(String::as_str).collect();
    if spec_rest.as_slice() == ["*"]
        && !cmd_args.is_empty()
        && cmd_args.iter().all(|t| matches!(t.as_str(), "--help" | "-h" | "--version" | "-V"))
    {
        return None;
    }
    if spec_rest.is_empty() {
        return if cmd_args.is_empty() {
            Some((segment.program.clone(), args_str))
        } else {
            None
        };
    }

    let required_flags: Vec<&str> = spec_rest
        .iter()
        .copied()
        .filter(|t| t.starts_with('-') && !t.contains('*') && !t.contains('?'))
        .collect();
    let spec_pos: Vec<&str> = spec_rest
        .iter()
        .copied()
        .filter(|t| !required_flags.contains(t))
        .collect();

    let mut cmd_flags: Vec<String> = Vec::new();
    let mut cmd_pos: Vec<String> = Vec::new();
    let mut skip_val = false;
    for tok in cmd_args {
        if skip_val {
            cmd_pos.push(tok.clone());
            skip_val = false;
            continue;
        }
        if tok.starts_with('-') {
            cmd_flags.push(tok.clone());
            if program_takes_flag_arg(&segment.program, tok) {
                skip_val = true;
            }
        } else {
            cmd_pos.push(tok.clone());
        }
    }

    for rf in required_flags {
        if !cmd_flags.iter().any(|f| f == rf) {
            return None;
        }
    }
    if spec_pos.is_empty() {
        return Some((segment.program.clone(), args_str));
    }
    if match_positional_globs(&spec_pos, &cmd_pos) || match_positional_globs(&spec_rest, cmd_args) {
        return Some((segment.program.clone(), args_str));
    }
    None
}
