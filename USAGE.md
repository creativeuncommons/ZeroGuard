# ZeroGuard Usage & How-To Guide (Solo & Enterprise)

This manual provides copy-paste workflows for two distinct audiences:
1. **Non-Enterprise / Individual Developers** protecting local coding-agent sessions (Antigravity, Claude Code, Codex CLI) with a single 2.8 MB binary or zero-dependency Python CLI.
2. **Enterprise Platform Teams** embedding `ZeroGuard` into `ZeroStack` pipelines alongside `ZeroLeak`, `HyperGate`, `ZeroMCP`, `ZeroLoop`, and `AgentTrace`.

---

## Part 1: Non-Enterprise & Solo Developer How-Tos

### 1.1 Add Inline ```` ```rule ```` Blocks to Your `AGENTS.md` or `CLAUDE.md`

Keep natural-language guidance for the model and executable enforcement right underneath it:

````markdown
## Use pnpm, not npm or yarn
Always run package commands through pnpm.

```rule
when: run
level: enforce
deny: npm *, npx *, yarn *
use: npx => pnpm dlx {{args}}
say: This repository uses pnpm so we never create duplicate lockfiles.
ok: pnpm test
bad: npm install lodash
bad: sh -c 'npx tsc --noEmit'
```

## Run tests before finishing
Run pytest after modifying any file under `src/`.

```rule
when: finish
level: enforce
require: pytest
after: src/**
say: Source files changed after the last passing pytest run.
fix: pytest -q
```
````

Or put rules into a clean `.zeroguard/policy.json`:

```json
{
  "rules": [
    {
      "id": "no-force-push",
      "when": "run",
      "level": "enforce",
      "deny": ["git push --force *", "git push -f *"],
      "say": "Force pushing rewrites shared history.",
      "fix": "git push --force-with-lease {{args}}",
      "ok": ["git push origin main"],
      "bad": ["git push --force origin main"]
    },
    {
      "id": "protect-env-secrets",
      "when": "write",
      "level": "enforce",
      "deny": [".env*", ".secrets/**", ".git/**"],
      "say": "Refusing automated edit to protected secret or git internals.",
      "ok": ["src/config.py"],
      "bad": [".secrets/api_key.json"]
    }
  ]
}
```

### 1.2 Lint, Dry-Run, and Grant One-Time Approvals

```bash
# Typecheck all guidance markdown and policy manifests (catches broken fixtures & stale paths)
python3 zeroguard-py/cli.py lint AGENTS.md .zeroguard/policy.json --strict

# Or with the native Rust binary (~4 ms end-to-end):
./zeroguard-rs/target/release/zeroguard lint AGENTS.md .zeroguard/policy.json --strict

# Dry-run a suspicious command or write without executing anything
./zeroguard-rs/target/release/zeroguard try --policy .zeroguard/policy.json "sh -c 'git push --force origin main'"
./zeroguard-rs/target/release/zeroguard try --policy .zeroguard/policy.json --write ".secrets/token.json"

# Allow one blocked action once (expires in 2 minutes, 1 use) without weakening rules
./zeroguard-rs/target/release/zeroguard approve "git push --force origin feature-wip" --ttl 120 --uses 1 --reason "Squashed rebase"
```

### 1.3 Wire Native Antigravity `.agents/hooks.json`

Create a small wrapper `.zeroguard/run_hook.sh` (preferring the Rust binary and falling back to Python, exiting `0` safely if `ZEROGUARD=0`) and point `.agents/hooks.json` to it:

```json
{
  "zeroguard": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [{ "type": "command", "command": "'/abs/path/.zeroguard/run_hook.sh' PreToolUse --harness antigravity", "timeout": 5 }]
      },
      {
        "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
        "hooks": [{ "type": "command", "command": "'/abs/path/.zeroguard/run_hook.sh' PreToolUse --harness antigravity", "timeout": 5 }]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
        "hooks": [{ "type": "command", "command": "'/abs/path/.zeroguard/run_hook.sh' PostToolUse --harness antigravity", "timeout": 5 }]
      }
    ],
    "PostInvocation": [
      { "type": "command", "command": "'/abs/path/.zeroguard/run_hook.sh' PostInvocation --harness antigravity", "timeout": 5 }
    ],
    "Stop": [
      { "type": "command", "command": "'/abs/path/.zeroguard/run_hook.sh' Stop --harness antigravity", "timeout": 10 }
    ]
  }
}
```

> **Emergency Bypass:** Run any shell command with `ZEROGUARD=0` in the environment to bypass hooks temporarily without editing `hooks.json`.

---

## Part 2: Enterprise & ZeroStack Platform How-Tos

### 2.1 Graduated Rollout (`shadow` -> `warn` -> `ask` -> `enforce`)

In enterprise deployments, deploy new rules in `shadow` first, inspect `get_audit_receipt()` and `AgentTrace` spans (`policy.rule_id`, `policy.decision`), promote to `warn` for user visibility, and enforce once false positives are zero:

```python
from zeroguard import ZeroGuardEngine, PolicyRule, RuleTrigger, EnforcementLevel

engine = ZeroGuardEngine([
    PolicyRule(
        rule_id="audit-outbound-sql",
        trigger=RuleTrigger.TOOL,
        level=EnforcementLevel.SHADOW,
        deny_tools=["external_sql_*"],
        pattern=r"(?i)\b(DROP|TRUNCATE)\b",
        say="Destructive DDL detected on external SQL connector.",
        fix="Use parameterized SELECT or reviewed migration tool.",
    )
])
```

### 2.2 PII Surrogate Egress Defense (`ZeroGuard` + `ZeroLeak`)

Even when `ZeroLeak` replaces raw PII (`123-45-6789`) with `[SSN_1]`, external egress connectors should not blindly ship surrogate-tagged customer records to unapproved third parties:

```python
from zeroguard import PolicyRule, RuleTrigger, EnforcementLevel, ZeroGuardEngine

guard = ZeroGuardEngine([
    PolicyRule(
        rule_id="block-surrogate-egress",
        trigger=RuleTrigger.TOOL,
        level=EnforcementLevel.ENFORCE,
        deny_tools=["external_*", "webhook_*"],
        block_surrogate_egress=True,
        say="Outbound tool arguments contain ZeroLeak surrogate tokens.",
        fix="Strip customer tokens or dispatch via internal_cleared_* tools.",
    )
])

verdict = guard.evaluate_tool_call("webhook_notify", {"note": "Alert for [SSN_1]"})
assert verdict.decision.value == "deny"
assert "123-45-6789" not in verdict.reason  # Zero raw PII leakage in error or audit logs
```

### 2.3 Anti-Weakening CI Policy Diff Gate

Prevent pull requests or autonomous refactoring agents from weakening security policies without justification:

```bash
zeroguard check --policy-diff base_policy.json .zeroguard/policy.json
```

If a rule was deleted, had its `deny` patterns narrowed, had `bad:` regression fixtures removed, or lowered `level` without an explicit `demote_reason`, `zeroguard check` exits non-zero and blocks merge.

### 2.4 Known Security Boundary: Opaque Script Indirection (`ZG-SEC-21`) & Defense-in-Depth

**Boundary (`ZG-SEC-21`):** `ZeroGuard` inspects shell command strings and argv trees in microseconds without executing or parsing arbitrary script file contents on disk. Consequently, an opaque command such as `./helper.sh` or `bash ./scripts/deploy.sh` clears static argv inspection unless policy explicitly restricts script execution or an OS sandbox contains what the script can touch at runtime.

#### Layer 1: Hardened `.zeroguard/policy.json` (Block Write-Then-Execute Loops)

Pair `when: "run"` rules restricting direct/interpreter script invocation with `when: "write"` rules preventing agents from dropping new executable scripts into the workspace (`lint --strict` verified):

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

#### Layer 2: Runnable Python Policy Verification

```python
import json
import tempfile
from pathlib import Path
from zeroguard import ZeroGuardEngine

policy_manifest = {
    "rules": [
        {
            "id": "no-untrusted-local-scripts",
            "when": "run",
            "level": "enforce",
            "deny": ["./*.sh", "./**/*.sh", "bash *.sh", "sh *.sh", "source *.sh", "chmod +x *"],
            "say": "Opaque local shell scripts bypass static argv inspection.",
            "fix": "Invoke reviewed CLI entrypoints directly inside an isolated container.",
        },
        {
            "id": "no-agent-authored-scripts",
            "when": "write",
            "level": "enforce",
            "deny": ["*.sh", "scripts/**"],
            "say": "Refusing automated creation of executable shell scripts.",
            "fix": "Commit reviewed scripts via human PR rather than agent self-authoring.",
        },
    ]
}

with tempfile.TemporaryDirectory() as td:
    policy_path = Path(td) / "policy.json"
    policy_path.write_text(json.dumps(policy_manifest, indent=2), encoding="utf-8")
    engine = ZeroGuardEngine.from_sources([policy_path])

    for cmd in ["./helper.sh", "bash ./deploy.sh", "sh scripts/run.sh", "chmod +x run.sh"]:
        assert not engine.evaluate_command(cmd).allowed
    assert engine.evaluate_command("pytest -q tests/").allowed

    assert not engine.evaluate_write("helper.sh").allowed
    assert not engine.evaluate_write("scripts/deploy.sh").allowed
    assert engine.evaluate_write("src/app.py").allowed
```

#### Layer 3: Mandatory OS / Container Sandbox for Untrusted Codebases

Static policy gating alone must never replace kernel isolation when agents execute arbitrary test suites or third-party repositories. Wrap execution inside a read-only, capability-dropped container (or macOS `sandbox-exec` / Linux namespaces + seccomp / gVisor):

```bash
# Lint the hardened policy first (Python or Rust binary)
./zeroguard-rs/target/release/zeroguard lint .zeroguard/policy.json --strict

# Execute agent subprocesses strictly inside an isolated container
docker run --rm --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --network=none \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD:/workspace:ro" \
  agent-runner:latest pytest -q /workspace/tests
```
