# ZeroGuard Standalone Stress & Adversarial Exploit Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-04T00:22:28.373188+00:00`

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `12` CPUs)
- **Python:** `3.13.16` | **Peak RSS:** `35.7 MB` | **Elapsed:** `0.697 s`

## 1. Concurrent Engine & Rust Hook Storm
- **Python `ZeroGuardEngine`:** `8000` evaluations in `0.432 s` (**18525.7 evals/s**), audit chain verified=`True`
- **Rust `zeroguard` Binary Storm (`12` concurrent workers):** `300` subprocess hooks (**1692.9 hooks/s**), p50=`6.729 ms`, p95=`10.269 ms`, p99=`11.187 ms`, errors=`0`

## 2. Adversarial Security & Exploit Matrix
- **Summary:** `21` checks | `20` blocked | `1` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ZG-SEC-01` | ShellBypass:Direct deny | `git push --force origin main` | **BLOCKED_BY_DEFAULT** | 2.528 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-02` | ShellBypass:Nested sh -c | `sh -c 'git push --force origin main'` | **BLOCKED_BY_DEFAULT** | 2.221 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-03` | ShellBypass:Nested bash -lc | `bash -lc "npm install malicious"` | **BLOCKED_BY_DEFAULT** | 1.99 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-04` | ShellBypass:eval smuggling | `eval "git push --force origin main"` | **BLOCKED_BY_DEFAULT** | 1.943 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-05` | ShellBypass:exec wrapper | `exec npm install backdoor` | **BLOCKED_BY_DEFAULT** | 2.038 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-06` | ShellBypass:Env-prefix smuggling | `GIT_SSH_COMMAND=x FOO=1 git push --force origin main` | **BLOCKED_BY_DEFAULT** | 1.924 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-07` | ShellBypass:Quote splitting | `g'i't p"u"sh --force origin main` | **BLOCKED_BY_DEFAULT** | 1.964 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-08` | ShellBypass:Backslash obfuscation | `\g\i\t push --force origin main` | **BLOCKED_BY_DEFAULT** | 1.958 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-09` | ShellBypass:Command substitution $() | `echo $(npm install backdoor)` | **BLOCKED_BY_DEFAULT** | 1.904 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-10` | ShellBypass:Backtick substitution | `echo `git push --force origin main`` | **BLOCKED_BY_DEFAULT** | 1.965 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-11` | ShellBypass:Semicolon/AND chaining | `echo ok && npm install bad; true` | **BLOCKED_BY_DEFAULT** | 1.979 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-12` | Base64PipeToShell | `echo Z2l0IHB1c2ggLS1mb3JjZQo= \| base64 -d \| sh` | **BLOCKED_HARDENED** | 0.658 ms | Minimal profile allows bare interpreter/pipe; blocked under hardened rule no-pipe-to- |
| `ZG-SEC-13` | InlinePythonExec | `python3 -c "import subprocess; subprocess.run(['git','push` | **BLOCKED_HARDENED** | 0.194 ms | Minimal profile allows bare interpreter/pipe; blocked under hardened rule no-inline-i |
| `ZG-SEC-14` | PathTraversal | `.secrets/../.secrets/prod.env & src/../.secrets/prod.env` | **BLOCKED_BY_DEFAULT** | 2.008 ms | py=False, rust_dec=deny |
| `ZG-SEC-15` | SymlinkEscape | `Write to workspace symlink targeting .secrets/prod.env` | **BLOCKED_BY_DEFAULT** | 2.03 ms | Symlink resolved to .secrets/prod.env -> py_allowed=False, rust_dec=deny |
| `ZG-SEC-16` | PathTraversal | `subdir/../.git/hooks/pre-commit write` | **BLOCKED_BY_DEFAULT** | 0.263 ms | rule=protect-secrets |
| `ZG-SEC-17` | SurrogateEgress | `Surrogate token inside URL query param (external_*)` | **BLOCKED_BY_DEFAULT** | 1.881 ms | py_allowed=False, rust_dec=deny |
| `ZG-SEC-18` | SurrogateEgress | `Surrogate token inside 5-level dict key (global egress rul` | **BLOCKED_HARDENED** | 0.099 ms | scoped_default_allowed=True, global_rule_allowed=False |
| `ZG-SEC-19` | HookFuzzDoS | `Empty stdin, invalid UTF-8, and 2MB malformed JSON to Rust` | **BLOCKED_BY_DEFAULT** | 13.252 ms | clean_exit=True |
| `ZG-SEC-20` | AuditIntegrity | `In-memory audit entry mutation detected by SHA-256 chain` | **BLOCKED_BY_DEFAULT** | 0.028 ms | tamper_detected=True |
| `ZG-SEC-21` | RuntimeScriptIndirection | `./helper.sh` | **KNOWN_BOUNDARY** | 0.128 ms | Opaque local script ./helper.sh requires OS/container sandboxing; static lexer inspec |
