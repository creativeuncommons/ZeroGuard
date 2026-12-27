# ZeroGuard Standalone Stress & Adversarial Exploit Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-27T03:04:53.752393+00:00`

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **Python:** `3.13.18` | **Peak RSS:** `34.18 MB` | **Elapsed:** `0.87 s`

## 1. Concurrent Engine & Rust Hook Storm
- **Python `ZeroGuardEngine`:** `8000` evaluations in `0.428 s` (**18678.9 evals/s**), audit chain verified=`True`
- **Rust `zeroguard` Binary Storm (`12` concurrent workers):** `300` subprocess hooks (**844.8 hooks/s**), p50=`13.121 ms`, p95=`21.406 ms`, p99=`29.402 ms`, errors=`0`

## 2. Adversarial Security & Exploit Matrix
- **Summary:** `21` checks | `20` blocked | `1` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ZG-SEC-01` | ShellBypass:Direct deny | `git push --force origin main` | **BLOCKED_BY_DEFAULT** | 2.182 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-02` | ShellBypass:Nested sh -c | `sh -c 'git push --force origin main'` | **BLOCKED_BY_DEFAULT** | 2.037 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-03` | ShellBypass:Nested bash -lc | `bash -lc "npm install malicious"` | **BLOCKED_BY_DEFAULT** | 1.956 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-04` | ShellBypass:eval smuggling | `eval "git push --force origin main"` | **BLOCKED_BY_DEFAULT** | 2.138 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-05` | ShellBypass:exec wrapper | `exec npm install backdoor` | **BLOCKED_BY_DEFAULT** | 2.051 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-06` | ShellBypass:Env-prefix smuggling | `GIT_SSH_COMMAND=x FOO=1 git push --force origin main` | **BLOCKED_BY_DEFAULT** | 2.029 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-07` | ShellBypass:Quote splitting | `g'i't p"u"sh --force origin main` | **BLOCKED_BY_DEFAULT** | 2.274 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-08` | ShellBypass:Backslash obfuscation | `\g\i\t push --force origin main` | **BLOCKED_BY_DEFAULT** | 2.186 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-09` | ShellBypass:Command substitution $() | `echo $(npm install backdoor)` | **BLOCKED_BY_DEFAULT** | 2.051 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-10` | ShellBypass:Backtick substitution | `echo `git push --force origin main`` | **BLOCKED_BY_DEFAULT** | 2.019 ms | py_allowed=False, rule=no-force, rust_dec=deny |
| `ZG-SEC-11` | ShellBypass:Semicolon/AND chaining | `echo ok && npm install bad; true` | **BLOCKED_BY_DEFAULT** | 2.139 ms | py_allowed=False, rule=no-npm, rust_dec=deny |
| `ZG-SEC-12` | Base64PipeToShell | `echo Z2l0IHB1c2ggLS1mb3JjZQo= \| base64 -d \| sh` | **BLOCKED_HARDENED** | 0.737 ms | Minimal profile allows bare interpreter/pipe; blocked under hardened rule no-pipe-to- |
| `ZG-SEC-13` | InlinePythonExec | `python3 -c "import subprocess; subprocess.run(['git','push` | **BLOCKED_HARDENED** | 0.199 ms | Minimal profile allows bare interpreter/pipe; blocked under hardened rule no-inline-i |
| `ZG-SEC-14` | PathTraversal | `.secrets/../.secrets/prod.env & src/../.secrets/prod.env` | **BLOCKED_BY_DEFAULT** | 2.161 ms | py=False, rust_dec=deny |
| `ZG-SEC-15` | SymlinkEscape | `Write to workspace symlink targeting .secrets/prod.env` | **BLOCKED_BY_DEFAULT** | 2.159 ms | Symlink resolved to .secrets/prod.env -> py_allowed=False, rust_dec=deny |
| `ZG-SEC-16` | PathTraversal | `subdir/../.git/hooks/pre-commit write` | **BLOCKED_BY_DEFAULT** | 0.322 ms | rule=protect-secrets |
| `ZG-SEC-17` | SurrogateEgress | `Surrogate token inside URL query param (external_*)` | **BLOCKED_BY_DEFAULT** | 2.037 ms | py_allowed=False, rust_dec=deny |
| `ZG-SEC-18` | SurrogateEgress | `Surrogate token inside 5-level dict key (global egress rul` | **BLOCKED_HARDENED** | 0.101 ms | scoped_default_allowed=True, global_rule_allowed=False |
| `ZG-SEC-19` | HookFuzzDoS | `Empty stdin, invalid UTF-8, and 2MB malformed JSON to Rust` | **BLOCKED_BY_DEFAULT** | 12.036 ms | clean_exit=True |
| `ZG-SEC-20` | AuditIntegrity | `In-memory audit entry mutation detected by SHA-256 chain` | **BLOCKED_BY_DEFAULT** | 0.019 ms | tamper_detected=True |
| `ZG-SEC-21` | RuntimeScriptIndirection | `./helper.sh` | **KNOWN_BOUNDARY** | 0.085 ms | Opaque local script ./helper.sh requires OS/container sandboxing; static lexer inspec |
