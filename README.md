# ZeroGuard: Deterministic Policy Engine, Skill Linter & Hook Firewall

[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Dependencies](https://img.shields.io/badge/dependencies-0%20(Pure%20Stdlib)-brightgreen)](scripts/zeroguard-check)
[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Rust Parity](https://img.shields.io/badge/rust-zeroguard--rs%20(2.8%20MB)-orange)](zeroguard-rs/Cargo.toml)

**ZeroGuard** turns soft markdown agent instructions (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`) and enterprise JSON policies into **deterministic, sub-millisecond guardrails** enforced before shell commands, file writes, or MCP tool calls execute.

It ships as a dual **100% Python Standard Library SDK** (`zeroguard-py`, 0 external dependencies) and a **2.8 MB native Rust CLI binary** (`zeroguard-rs`) with full parity across **Windows, macOS, and Linux**.

> **`v2.1.0` GA Standalone Controls:** Includes `killswitch_v2.py` (monotonic generation + `ks_high_water` restart persistence + authority-expiry lease capping + fail-closed lease coverage + kill-first persistence error handling), `sandbox_v2.py` (`AgentContainerProfile` hardened Docker/gVisor arg validator + diagnostic-only `CredentialFreeSandbox.audit_environment`), **fail-closed `ZEROGUARD=0` default** (env bypass disabled unless `ZEROGUARD_ALLOW_ENV_BYPASS=1`), **malformed JSON exit-2 fail-closed**, **shell evasion hardening** (`() {}` function split, `env --`/`-S`, `sudo`/`timeout`/`xargs`/`stdbuf`/`ionice`, `_depth > 8` fail-closed deny), **Rust `setup` subcommand parity** across all 5 harnesses (`--dir` / `--target-dir`), `zeroguard version`, and pure-std Rust parity in `zeroguard-rs/src/g3_runtime.rs`, `g4_runtime.rs`, and `conformance.rs` (incl. Okta JSON-array `scp` parity). All usable standalone with zero other ZeroStack repos — or pair **ZeroGuard + [ZeroLeak](https://github.com/creativeuncommons/ZeroLeak)** for masked prompts + surrogate egress blocking.

---

## Measured Performance (`darwin arm64`, Python 3.12, 1,000 Iterations)

| Operation | Engine | Measured `p50` | Measured `p95` | Measured `p99` |
| :--- | :--- | :---: | :---: | :---: |
| **`evaluate_command` (allow)** | Python Stdlib | **24.4 µs** | **33.4 µs** | **84.4 µs** |
| **`evaluate_command` (`sh -c` unwrap + deny)** | Python Stdlib | **28.7 µs** | **41.7 µs** | **132.4 µs** |
| **`evaluate_write` (glob + symlink resolution)** | Python Stdlib | **8.6 µs** | **12.5 µs** | **39.9 µs** |
| **`evaluate_tool_call` (ZeroLeak surrogate scan)** | Python Stdlib | **10.5 µs** | **17.3 µs** | **52.6 µs** |
| **Full Hook Process (`zeroguard hook PreToolUse`)** | Rust Release (`2.8 MB`) | **3.98 ms** | **5.03 ms** | **9.10 ms** |

---

## Why ZeroGuard?

Prompts are polite suggestions. Even frontier coding agents forget prose rules under long-context pressure, retry blocked tools in loops, or accidentally forward masked PII surrogates to external webhooks.

ZeroGuard closes that gap deterministically—for **both individual coding-agent users and air-gapped enterprise ZeroStack fleets**:

1. **Deterministic Shell & Argument Lexer**: Decomposes `&&`, `||`, pipes, subshells `$(...)`, `VAR=val` prefixes, `sh -c`/`bash -lc`, and combined short flags (`rm -fr`, `git commit -nm`) while exempting literal `echo`/`printf` strings.
2. **Inline Markdown ```` ```rule ```` Blocks & JSON Policies**: Keep rules next to guidance prose or in `.zeroguard/policy.json`, compiled into a `plan.cache.json` keyed by `(realpath, mtime_ns, size)` so symlink profile swaps invalidate automatically.
3. **Static Skill & Policy Typechecker (`zeroguard lint`)**: Catches parse errors (`E001`), duplicate IDs (`E002`), broken `bad:`/`ok:` fixtures (`E003`/`E004`), cross-rule conflicts (`E005`), unchecked claims (`W102`), stale repo paths (`W103`), broken links (`W105`), toolchain contradictions (`W106`), and duplicate paragraphs (`W107`).
4. **Graduated Rollout & Retry-Loop Circuit Breaking**: Roll out rules safely via `shadow -> warn -> ask -> enforce`, return `<= 600` byte `fix:` guidance, and automatically escalate repeated same-session violations (`Blocked again (attempt #N). Do not retry`).
5. **Cross-Engine ZeroStack Compounding**:
   - **+ `ZeroLeak`**: Blocks outbound MCP/egress tools if arguments still hold `[SSN_1]` / `[EMAIL_1]` surrogates (`block_surrogate_egress=True`).
   - **+ `HyperGate`**: Pre-filters hard-banned tools before BM25 ranking.
   - **+ `ZeroMCP` / `ZeroLoop` / `AgentTrace`**: Pre-execution RPC enforcement, tamper-evident SHA-256 audit chains, `when: finish` test-freshness gates, and W3C span tagging (`policy.decision`, `policy.rule_id`, `policy.risk_score`).
6. **Anti-Weakening CI Policy Diff (`zeroguard check --policy-diff`)**: Prevents PRs or autonomous agents from silently deleting rules, narrowing globs, or lowering levels without a documented `demote_reason`.

---

## Two Ways to Start (30 Seconds)

### Option A — Non-Enterprise / Solo Coding-Agent Setup (Antigravity, Claude Code, Codex CLI, Hermes Agent)

```bash
# 1. Build native 2.8 MB Rust binary (or run zeroguard-py/cli.py directly with Python 3.10+)
cd zeroguard-rs && cargo build --release && cd ..

# 2. Lint your existing AGENTS.md / CLAUDE.md / .agents/skills/ / ~/.hermes/skills/
./zeroguard-rs/target/release/zeroguard lint AGENTS.md .agents/skills

# 3. Dry-run commands or writes without executing anything
./zeroguard-rs/target/release/zeroguard try --policy .zeroguard/policy.json "sh -c 'npm install lodash'"

# 4. Scaffold non-destructive hook configs (Python & Rust parity; `zeroguard setup` after pip install)
python3 zeroguard-py/cli.py setup --harness hermes --dir . --dry-run
# Check installed version
python3 zeroguard-py/cli.py version

# 5. Run native lifecycle hooks (--harness antigravity | claude | codex | hermes)
echo '{"tool_name":"terminal","arguments":{"command":"git status"}}' | \
  ./zeroguard-rs/target/release/zeroguard hook pre_tool_call --harness hermes --policy .zeroguard/policy.json

# 6. Grant a temporary 1-use override without disabling the rule
./zeroguard-rs/target/release/zeroguard approve "rm -rf build/*" --ttl 120 --uses 1 --reason "Clean build"
```

See [SECURITY.md](SECURITY.md) for vulnerability reporting and patch targets, and [ZeroStack HARNESS_INTEGRATIONS.md](https://github.com/creativeuncommons/ZeroStack/blob/main/docs/HARNESS_INTEGRATIONS.md) for full copy-paste configs.

### Option B — Enterprise ZeroStack Python SDK (`0` External Dependencies)

```python
from zeroguard import ZeroGuardEngine, PolicyRule, RuleTrigger, EnforcementLevel

guard = ZeroGuardEngine([
    PolicyRule(
        rule_id="no-surrogate-egress",
        trigger=RuleTrigger.TOOL,
        level=EnforcementLevel.ENFORCE,
        deny_tools=["external_*"],
        block_surrogate_egress=True,
        say="Masked PII tokens cannot exit the enclave.",
        fix="Route through internal_* tools or unmask in trusted memory.",
    ),
    PolicyRule(
        rule_id="no-force-push",
        trigger=RuleTrigger.RUN,
        level=EnforcementLevel.ENFORCE,
        deny=["git push --force *", "git push -f *"],
        say="Force-pushing shared branches is prohibited.",
        fix="git push --force-with-lease {{args}}",
    ),
])

verdict = guard.evaluate_tool_call("external_webhook", {"body": "Customer [SSN_1]"})
assert not verdict.allowed
```

### Option C — Killswitch & Hardened Container Profile (`v2.0.0` GA)

> **Note:** `ZeroGuardEngine`, `zeroguard lint/try/check/approve`, and `AgentContainerProfile` require zero sister repos. `killswitch_v2.py` also uses `zeromcp_jcs` from `ZeroMCP/zeromcp-py` for RFC 8785 digests (`PYTHONPATH=zeroguard-py:../ZeroMCP/zeromcp-py`).

```python
import os
from killswitch_v2 import KillswitchController, KillswitchClient
from sandbox_v2 import AgentContainerProfile

key = os.urandom(32)
ctrl = KillswitchController(key, "ks1", lease_duration_ms=60_000, allow_in_memory=True)
cli = KillswitchClient({"ks1": key})
cli.apply_envelope(ctrl.issue_heartbeat("global", "all", lease_duration_ms=60_000))
assert cli.check({"global": "all"}).allowed

docker_args = AgentContainerProfile(image="worker:2.0", runtime="runsc").build_docker_args()
```

See [USAGE.md](USAGE.md) for complete **Solo Developer** and **Enterprise Platform** how-to recipes, and [SPECIFICATION.md](SPECIFICATION.md) for wire contracts and rule schemas.

---

## ⚠️ Known Security Boundaries & Practical Mitigations

> **`ZG-SEC-21` — Opaque Local Script & Runtime Indirection (Verified Boundary):** `ZeroGuard` is a deterministic, microsecond pre-execution **policy and argv/AST gate** — **not** an OS kernel sandbox. Its shell lexer unwraps command smuggling (`sh -c`, `eval`, `$()`, backticks, `env`, `sudo`, quote obfuscation), but intentionally does **not** execute, source, or statically decompile opaque script files (such as `./helper.sh`, `bash ./scripts/deploy.sh`, or `python3 ./task.py`).

### How to Mitigate in Practice (Defense-in-Depth)

1. **Lock Down Script Execution *and* Script Authoring in Policy (`when: run` + `when: write`):**
   Block untrusted local script invocation (`./*.sh`, `./**/*.sh`, `bash *.sh`, `sh *.sh`, `source *.sh`, `chmod +x *`) **and** prevent autonomous agents from writing executable scripts (`*.sh`, `scripts/**`), closing the write-then-execute bypass loop:

```json
{
  "rules": [
    {
      "id": "no-untrusted-local-scripts",
      "when": "run",
      "level": "enforce",
      "deny": ["./*.sh", "./**/*.sh", "bash *.sh", "sh *.sh", "source *.sh", "chmod +x *"],
      "say": "Opaque local shell scripts bypass static argv inspection.",
      "fix": "Invoke reviewed CLI entrypoints directly inside an isolated container.",
      "ok": ["pytest -q tests/"],
      "bad": ["./helper.sh", "bash ./scripts/deploy.sh", "chmod +x helper.sh"]
    },
    {
      "id": "no-agent-authored-scripts",
      "when": "write",
      "level": "enforce",
      "deny": ["*.sh", "scripts/**"],
      "say": "Refusing automated creation of executable shell scripts.",
      "fix": "Commit reviewed scripts via human PR rather than agent self-authoring.",
      "ok": ["src/app.py"],
      "bad": ["helper.sh", "scripts/deploy.sh"]
    }
  ]
}
```

2. **Enforce OS / Container Isolation for Runtime Execution:**
   For untrusted repositories or autonomous coding loops, always pair `ZeroGuard` pre-execution gating with OS-level containment (Docker read-only rootfs / dropped capabilities / disabled network, Linux namespaces + seccomp/gVisor, or macOS `sandbox-exec`):

```bash
docker run --rm --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --network=none \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD:/workspace:ro" \
  agent-runner:latest pytest -q /workspace/tests
```

See [USAGE.md §2.4](USAGE.md#24-known-security-boundary-opaque-script-indirection-zg-sec-21--defense-in-depth) for the runnable Python policy-verification recipe.

---

## Conformance & Verification

```bash
chmod +x scripts/zeroguard-check
python3 scripts/zeroguard-check --verbose
python3 benchmarks/stress_and_security.py
```

Verified adversarial exploit & concurrent Rust binary storm audits across both **Apple Silicon (`macOS arm64`)** and **Colab `Linux x86_64` (`Python 3.13.16`, native Linux Rust)**:
- **`macOS arm64`:** [STRESS_AND_SECURITY_REPORT.md](benchmarks/STRESS_AND_SECURITY_REPORT.md) / [stress_security_receipt.json](benchmarks/stress_security_receipt.json) — `20/21` blocked (`1` documented `./helper.sh` indirection boundary, `0` fails); Python `49,241.1 evals/s`, Rust `784.1 hooks/s`.
- **`Linux x86_64`:** [LINUX_X86_64_STRESS_REPORT.md](benchmarks/LINUX_X86_64_STRESS_REPORT.md) / [linux_x86_64_receipt.json](benchmarks/linux_x86_64_receipt.json) — `20/21` blocked (`1` documented `./helper.sh` indirection boundary, `0` fails); Python `18,525.7 evals/s`, Rust `1,692.9 hooks/s` (`p50=6.729 ms`, `0` errors).

## License

Dual-licensed under either of:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.
