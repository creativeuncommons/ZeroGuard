# Changelog

All notable changes to **ZeroGuard** are documented in this file.

## [0.1.0] - 2026-11-30

### Added
- **Pure-Stdlib Python Core (`zeroguard-py`)**: 0 external dependencies implementing `ZeroGuardEngine`, `PolicyRule`, `EvaluationVerdict`, `PolicyViolationError`, `PlanCache`, `lint_paths`, `check_policy_diff`, and `handle_hook_event`.
- **Native Rust Binary (`zeroguard-rs`)**: 2.8 MB Apache 2.0 release binary matching Python semantics across shell lexing, linting, `plan.cache.json`, approvals, and multi-harness hooks.
- **Deterministic Shell Lexer**: Unwraps `&&`/`||`/pipes, `$(...)` subshells, `sh -c`/`bash -lc`/`zsh -c`, `VAR=val` prefixes, combined short flags (`-fr`, `-nm`), and exempts literal `echo`/`printf` strings.
- **Skill & Policy Typechecker (`E001-E005`, `W101-W107`)**: Validates inline `ok:`/`bad:` fixtures, detects cross-rule conflicts, toolchain tensions, stale repo paths, broken links, and duplicate paragraphs.
- **ZeroStack Cross-Plane Capabilities**: `block_surrogate_egress` defense against ZeroLeak surrogate leakage, `filter_allowed_tools` pre-BM25 pruning, per-session retry-loop escalation, one-time TTL/uses approvals, `when: finish` freshness, and tamper-evident SHA-256 audit chains.
- **Multi-Harness Hook Adapters**: Native Antigravity (`agy`), Claude Code, and Codex CLI lifecycle handlers with fail-safe empty-stdout pass-through on Antigravity `PreToolUse`.
