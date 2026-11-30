# ZeroGuard Technical Specification

**Version:** `0.1.0`  
**License:** Apache 2.0  
**Runtime Guarantee:** `0` third-party Python dependencies (`zeroguard-py`), cross-OS Rust parity (`zeroguard-rs`)

---

## 1. Rule Model & Triggers (`PolicyRule`)

Every rule declares an `id`, a lifecycle `when` trigger, and an `EnforcementLevel`:

| Trigger (`when`) | Evaluation Target | Match Keys | Fixture Semantics (`ok` / `bad`) |
| :--- | :--- | :--- | :--- |
| `run` | Decomposed shell command segments | `deny` (token specs), `pattern`, `exclude_pattern` | Shell command lines |
| `write` | Target file path (workspace-relative & canonicalized) | `deny` (path globs), `pattern`, `exclude_pattern` | File paths |
| `tool` | MCP / LLM tool dispatch (`tool_name`, `arguments`) | `deny_tools` / `deny`, `block_surrogate_egress`, `pattern` | Tool names or JSON `{tool, arguments}` |
| `commit` (`diff`) | Added diff lines | `pattern`, `after` (path globs) | Single added lines |
| `finish` | Session edit vs. passed-test ordering | `require` (command), `after` (path globs) | Ordered edit/pass trace |

### Enforcement Levels (`shadow` < `warn` < `ask` < `enforce`)
- `shadow`: Evaluates and records audit metrics silently; always allows execution.
- `warn`: Allows execution and surfaces non-blocking warning (`PostInvocation` markdown on Antigravity; `systemMessage` on Claude/Codex).
- `ask`: Requests interactive user confirmation (`{"decision":"ask"}`).
- `enforce`: Hard-blocks execution (`DENY` / `PolicyViolationError`), renders a `<= 600` byte `fix:` hint, and increments per-session retry counters.

---

## 2. Deterministic Shell Lexer Contract

1. **Operator Splitting:** Splits across `;`, `&&`, `||`, `|`, `&`, and newlines outside quotes.
2. **Subshell Extraction:** Recursively parses `$(...)` and backtick command substitutions (except inside single quotes).
3. **Wrapper & Assignment Unwrapping:** Strips `KEY=val`, `env`, `command`, `builtin`, `nohup`, `time`, `exec`, and recursively parses `sh -c`, `bash -lc`, `zsh -c`, `dash -c`, `ksh -c` (including bundled flags such as `-xc`).
4. **Combined Short Flags & Option Value Tracking:** Expands alphabetic short-flag bundles (`-fr` -> `-f`, `-r`, `-nm` -> `-n`, `-m`) while consuming option values (e.g. `git commit -m "npm install"`) as arguments rather than commands.
5. **Literal Printer Exemption:** `echo` and `printf` segments do not match command specs against quoted string literals (while subshells inside double quotes are still inspected).
6. **Wildcard & Flag-Order Matching:** Explicit flags in `deny` specs (e.g. `git push --force *`) match regardless of flag position after the program/subcommand; pure `prog *` specs exempt `--help`, `-h`, `--version`, `-V`.

---

## 3. Plan Cache & Symlink Invalidation (`plan.cache.json`)

Sources (`.zeroguard/policy.json`, `AGENTS.md`, `CLAUDE.md`, `.agents/AGENTS.md`) compile to `<state_dir>/plan.cache.json`. Each cached entry stores `{path, realpath, mtime_ns, size}`. If a file is modified or a symlink changes target (e.g., workspace profile switching), the fingerprint mismatches and triggers recompilation cleanly.

---

## 4. Static Linter Diagnostic Codes (`zeroguard lint`)

| Code | Severity | Meaning |
| :--- | :---: | :--- |
| `E001` | `error` | Parse failure, missing required field, invalid regex, or `>=4`-space indented rule fence |
| `E002` | `error` | Duplicate `rule_id` across scanned files |
| `E003` | `error` | Rule failed to trigger on one of its `bad:` fixtures |
| `E004` | `error` | Rule falsely matched one of its `ok:` fixtures |
| `E005` | `error` | Cross-rule conflict (`ok:`/`fix:` denied by another rule, or `run` rule blocking a `finish` test command) |
| `W101` | `warning` | `warn`/`ask`/`enforce` rule missing `ok:` or `bad:` fixture |
| `W102` | `warning` | Normative sentence with command/tool hint lacks backing rule (outside `Advice`/`Notes` or advice comment) |
| `W103` | `warning` | Stale backticked repo path whose parent directory exists |
| `W105` | `warning` | Broken local markdown link |
| `W106` | `warning` | Cross-file toolchain contradiction (`npm`/`pnpm`/`yarn`/`bun`, `pytest`/`unittest`, `ruff`/`flake8`, etc.) |
| `W107` | `warning` | Exact duplicate instruction paragraph (`>= 80` chars) across guidance files |

---

## 5. Surrogate PII Egress & Tamper-Evident Audit Chain

- **Surrogate Egress Detection:** Matches ZeroLeak surrogate tokens (`\[[A-Z][A-Z0-9_]{1,32}_\d+\]`) recursively across tool arguments without persisting raw PII.
- **Hash-Chained Audit Log:** Every evaluation appends an in-memory `AuditEntry` linking `sha256(seq|ts|session_id|trigger|safe_target|decision|rule_id|risk_score|prev_hash)`. `verify_audit_chain()` validates end-to-end integrity.

---

## 6. Coding-Agent Hook Contracts

### Antigravity (`--harness antigravity` / `agy`)
- `ZEROGUARD=0` short-circuits immediately with exit `0` and empty stdout.
- `PreToolUse` reads camelCase `toolCall` (`run_command` -> `args.CommandLine`; file tools -> `Path`/`TargetFile`/`AbsolutePath`).
  - **Pass-through safety:** `ALLOW`, `WARN`, `SHADOW`, and unexpected errors exit `0` with **empty stdout** (never `{}` and never `{"decision":"allow"}`, because Antigravity fails closed on invalid/non-empty unknown responses and `allow` would bypass native confirmations).
  - `DENY`: `{"decision": "deny", "reason": "..."}` (exit `0`).
  - `ASK`: `{"decision": "ask", "reason": "..."}` (exit `0`).
- `PostToolUse` updates `<state_dir>/sessions/<id>.state.json` (reading `<artifactDirectoryPath>/.system_generated/steps/<stepIdx>/output.txt` for `Command exited with code N.`) and returns `{}`.
- `PostInvocation` atomically drains `<state_dir>/sessions/<id>.agy-warn` into `injectSteps[].systemMessage.metadata.user_markdown` (or `{}`).
- `Stop` evaluates `when: finish` rules when `terminationReason == "NO_TOOL_CALL"` and `executionNum == 0` and not `continuationActive`, returning `{"decision":"continue","reason":...}` when enforced tests are stale.

### Claude Code / Codex CLI (`--harness claude` / `codex`)
- `PreToolUse` emits `hookSpecificOutput.permissionDecision` (`deny`/`ask`) or `systemMessage` (`warn`), and empty stdout on allow.
- `Stop` exits `2` with `{"decision":"block","reason":...}` when enforced finish checks fail.
