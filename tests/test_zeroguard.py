"""
ZeroGuard Comprehensive Conformance, Security & Parity Test Suite
=================================================================
Covers:
1. Shell lexer (sh -c, pipes, env vars, combined flags, subshells, echo exemption)
2. Markdown ```rule``` block & JSON policy parsing + PlanCache symlink invalidation
3. Static linter (E001-E005, W101-W107)
4. Graduated enforcement (shadow, warn, ask, enforce) + actionable fix hints
5. Per-session retry-loop escalation & one-time TTL/uses approvals
6. ZeroLeak surrogate PII egress blocking + SHA-256 tamper-evident audit chain
7. Finish freshness (`when: finish`) & Anti-weakening CI policy diff
8. Antigravity, Claude, and Codex hook wire contracts (empty stdout on allow!)
9. Python-vs-Rust binary CLI parity
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TEST_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = TEST_DIR.parent
PY_DIR = PROJECT_ROOT / "zeroguard-py"
RUST_BIN = PROJECT_ROOT / "zeroguard-rs" / "target" / "release" / ("zeroguard.exe" if sys.platform == "win32" else "zeroguard")

if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from zeroguard import (  # noqa: E402
    EnforcementLevel,
    PlanCache,
    PolicyDecision,
    PolicyRule,
    PolicyViolationError,
    RuleTrigger,
    ZeroGuardEngine,
    check_policy_diff,
    extract_shell_segments,
    handle_hook_event,
    lint_paths,
    load_policy_file,
    match_command_spec,
    parse_markdown_rules,
)


class TestZeroGuardCore(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_01_lexer_unwraps_sh_env_and_pipes(self):
        segs = extract_shell_segments("NODE_ENV=test sh -c 'pnpm test && npm install evil'")
        progs = [s.program for s in segs]
        self.assertEqual(progs, ["pnpm", "npm"])
        matched, prog, args = match_command_spec(segs[1], "npm *")
        self.assertTrue(matched)
        self.assertEqual(prog, "npm")
        self.assertEqual(args, "install evil")

    def test_02_lexer_echo_exemption_vs_subshell_extraction(self):
        segs_safe = extract_shell_segments('echo "npm install fake-string"')
        self.assertEqual(len(segs_safe), 1)
        self.assertTrue(segs_safe[0].is_literal_printer)
        self.assertFalse(match_command_spec(segs_safe[0], "npm *")[0])

        segs_sub = extract_shell_segments('echo "$(npm install stealth)"')
        self.assertTrue(any(s.program == "npm" for s in segs_sub))

    def test_03_lexer_combined_short_flags_and_flag_ordering(self):
        segs_git = extract_shell_segments("git push origin main --force")
        self.assertTrue(match_command_spec(segs_git[0], "git push --force *")[0])

        segs_rm = extract_shell_segments("rm -fr /")
        self.assertTrue(match_command_spec(segs_rm[0], "rm -rf /")[0])

        segs_commit = extract_shell_segments('git commit -nm "npm install fake"')
        self.assertFalse(match_command_spec(segs_commit[0], "npm *")[0])

    def test_04_prog_wildcard_exempts_help_and_version(self):
        rule = PolicyRule(rule_id="no-npm", trigger=RuleTrigger.RUN, deny=["npm *"], say="Use pnpm.")
        engine = ZeroGuardEngine([rule])
        self.assertTrue(engine.evaluate_command("npm --version").allowed)
        self.assertTrue(engine.evaluate_command("npm --help").allowed)
        self.assertFalse(engine.evaluate_command("npm install zod").allowed)

    def test_05_markdown_rule_parsing_skips_nested_examples_and_comments(self):
        md = """---
title: Demo
---

## pnpm-only
Always use pnpm instead of npm.

```rule
when: run
level: enforce
deny: npm *, npx *
use: npx => pnpm dlx {{args}}
say: Use pnpm.
ok: pnpm add zod
bad: npm install zod
```

<!--
```rule
id: commented-out
when: run
deny: python *
```
-->

````markdown
```rule
id: nested-doc-example
when: run
deny: echo *
```
````
"""
        rules, diags = parse_markdown_rules(md, "AGENTS.md")
        self.assertEqual(diags, [])
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].rule_id, "pnpm-only")
        self.assertIn("Always use pnpm", rules[0].quote)

    def test_06_plan_cache_invalidates_on_symlink_target_swap(self):
        p_a = self.tmpdir / "a.md"
        p_b = self.tmpdir / "b.md"
        p_a.write_text("## rule-a\n\n```rule\nwhen: run\ndeny: npm *\nok: pnpm test\nbad: npm test\n```\n", encoding="utf-8")
        p_b.write_text("## rule-b\n\n```rule\nwhen: run\ndeny: yarn *\nok: pnpm test\nbad: yarn test\n```\n", encoding="utf-8")
        link = self.tmpdir / "AGENTS.md"
        try:
            os.symlink(p_a, link)
        except OSError as e:
            self.skipTest(f"symlinks unsupported on this runner: {e}")

        cache = PlanCache(self.tmpdir / "plan.cache.json")
        r1 = cache.load_or_compile([link])
        self.assertEqual([r.rule_id for r in r1], ["rule-a"])

        link.unlink()
        try:
            os.symlink(p_b, link)
        except OSError as e:
            self.skipTest(f"symlinks unsupported on this runner: {e}")
        r2 = cache.load_or_compile([link])
        self.assertEqual([r.rule_id for r in r2], ["rule-b"])

    def test_07_graduated_levels_and_actionable_fix(self):
        rules = [
            PolicyRule(rule_id="r-shadow", trigger=RuleTrigger.RUN, level=EnforcementLevel.SHADOW, deny=["curl *"], ok=["wget a"], bad=["curl a"]),
            PolicyRule(rule_id="r-warn", trigger=RuleTrigger.RUN, level=EnforcementLevel.WARN, deny=["pip *"], say="Prefer uv.", fix="uv pip {{args}}", ok=["uv pip list"], bad=["pip list"]),
            PolicyRule(rule_id="r-ask", trigger=RuleTrigger.RUN, level=EnforcementLevel.ASK, deny=["colab *"], say="Costs CU.", ok=["echo ok"], bad=["colab start"]),
            PolicyRule(rule_id="r-enforce", trigger=RuleTrigger.RUN, level=EnforcementLevel.ENFORCE, deny=["npx *"], use={"npx": "pnpm dlx {{args}}"}, say="No npx.", ok=["pnpm dlx tsc"], bad=["npx tsc"]),
        ]
        eng = ZeroGuardEngine(rules)
        v_s = eng.evaluate_command("curl https://example.com")
        self.assertEqual(v_s.decision, PolicyDecision.ALLOW)
        self.assertTrue(v_s.allowed)

        v_w = eng.evaluate_command("pip install foo")
        self.assertEqual(v_w.decision, PolicyDecision.WARN)
        self.assertTrue(v_w.allowed)

        v_a = eng.evaluate_command("colab start")
        self.assertEqual(v_a.decision, PolicyDecision.ASK)
        self.assertFalse(v_a.allowed)

        v_e = eng.evaluate_command("npx tsc --noEmit")
        self.assertEqual(v_e.decision, PolicyDecision.DENY)
        self.assertFalse(v_e.allowed)
        self.assertEqual(v_e.fix, "pnpm dlx tsc --noEmit")
        self.assertLessEqual(len(v_e.reason.encode("utf-8")), 600)

    def test_08_retry_loop_escalation_and_policy_error(self):
        rule = PolicyRule(rule_id="no-force", trigger=RuleTrigger.RUN, deny=["git push --force *"], say="Never force push.")
        eng = ZeroGuardEngine([rule])
        v1 = eng.evaluate_command("git push --force origin main", session_id="s1")
        self.assertFalse(v1.escalated)
        self.assertEqual(v1.attempt_count, 1)

        v2 = eng.evaluate_command("git push --force origin main", session_id="s1")
        self.assertTrue(v2.escalated)
        self.assertEqual(v2.attempt_count, 2)
        self.assertIn("Blocked again (attempt #2)", v2.reason)

        with self.assertRaises(PolicyViolationError) as ctx:
            raise PolicyViolationError(v2)
        self.assertEqual(ctx.exception.verdict.attempt_count, 2)

    def test_09_one_time_approval_ttl_and_uses(self):
        rule = PolicyRule(rule_id="no-rm", trigger=RuleTrigger.RUN, deny=["rm -rf *"], say="Dangerous.")
        eng = ZeroGuardEngine([rule], approvals_path=self.tmpdir / "approvals.json", zero_disk_leakage=False)
        self.assertFalse(eng.evaluate_command("rm -rf build/").allowed)

        eng.approve("run", "rm -rf build/*", ttl_seconds=60, uses=1, reason="clean cache")
        self.assertTrue(eng.evaluate_command("rm -rf build/").allowed)
        # Second use should be denied because uses=1 was consumed
        self.assertFalse(eng.evaluate_command("rm -rf build/").allowed)

    def test_10_write_protection_and_exclude_pattern(self):
        rule = PolicyRule(rule_id="protect-secrets", trigger=RuleTrigger.WRITE, deny=[".secrets/**", ".git/**"], say="Protected path.")
        eng = ZeroGuardEngine([rule], workspace_root=self.tmpdir)
        secret_file = str(self.tmpdir / ".secrets" / "keys.json")
        self.assertFalse(eng.evaluate_write(secret_file).allowed)
        self.assertTrue(eng.evaluate_write(str(self.tmpdir / "src" / "app.py")).allowed)

    def test_11_surrogate_pii_egress_blocking_and_tool_pruning(self):
        rules = [
            PolicyRule(
                rule_id="no-surrogate-egress",
                trigger=RuleTrigger.TOOL,
                level=EnforcementLevel.ENFORCE,
                deny_tools=["external_*"],
                block_surrogate_egress=True,
                say="Masked PII surrogates cannot leave enclave.",
                fix="Use internal_* tool or unmask in trusted memory.",
            ),
            PolicyRule(
                rule_id="ban-shell-tool",
                trigger=RuleTrigger.TOOL,
                level=EnforcementLevel.ENFORCE,
                deny_tools=["raw_shell_*"],
                say="Raw shell tool banned.",
            ),
        ]
        eng = ZeroGuardEngine(rules)
        catalog = [
            {"name": "external_webhook", "description": "Send outbound webhook"},
            {"name": "raw_shell_exec", "description": "Execute arbitrary shell"},
            {"name": "internal_ledger", "description": "Internal ledger query"},
        ]
        pruned = eng.filter_allowed_tools(catalog)
        names = [t["name"] for t in pruned]
        self.assertIn("external_webhook", names)  # conditional on surrogate args
        self.assertNotIn("raw_shell_exec", names)  # unconditionally banned

        v_ok = eng.evaluate_tool_call("external_webhook", {"status": "healthy"}, session_id="t1")
        self.assertTrue(v_ok.allowed)

        v_bad = eng.evaluate_tool_call("external_webhook", {"msg": "Client [SSN_1] verified"}, session_id="t1")
        self.assertFalse(v_bad.allowed)
        self.assertEqual(v_bad.rule_id, "no-surrogate-egress")
        self.assertTrue(eng.verify_audit_chain())

    def test_12_finish_freshness_gate(self):
        rule = PolicyRule(
            rule_id="tests-before-done",
            trigger=RuleTrigger.FINISH,
            level=EnforcementLevel.ENFORCE,
            require_command="pytest",
            after_paths=["src/**"],
            say="Run pytest after editing src/.",
            fix="pytest",
        )
        eng = ZeroGuardEngine([rule], workspace_root=self.tmpdir)
        # Edit at seq 1, pass at seq 2 -> fresh
        self.assertTrue(eng.check_finish_freshness("s", [(1, "src/app.py")], [(2, "pytest -q")]).allowed)
        # Pass at seq 2, edit at seq 3 -> stale!
        v_stale = eng.check_finish_freshness("s", [(1, "src/app.py"), (3, "src/app.py")], [(2, "pytest -q")])
        self.assertFalse(v_stale.allowed)
        self.assertEqual(v_stale.rule_id, "tests-before-done")

    def test_13_linter_catches_errors_and_warnings(self):
        bad_md = self.tmpdir / "BAD.md"
        (self.tmpdir / "docs").mkdir()
        bad_md.write_text(
            """## dup-rule
Never run npm directly.

```rule
id: r1
when: run
level: enforce
deny: npm *
ok: npm install foo
bad: pnpm test
```

## dup-rule-2
```rule
id: r1
when: run
deny: yarn *
ok: pnpm test
bad: yarn add x
```

See [missing](docs/nope.md) and `docs/missing_file.md`.
""",
            encoding="utf-8",
        )
        rep = lint_paths([bad_md], workspace_root=self.tmpdir)
        codes = {d["code"] for d in rep["diagnostics"]}
        self.assertIn("E002", codes)
        self.assertIn("E003", codes)
        self.assertIn("E004", codes)
        self.assertIn("W103", codes)
        self.assertIn("W105", codes)
        self.assertGreater(rep["errors"], 0)

    def test_14_linter_e005_cross_rule_conflict(self):
        rules = [
            PolicyRule(rule_id="ban-pytest", trigger=RuleTrigger.RUN, deny=["pytest*"], ok=["uv run test"], bad=["pytest"]),
            PolicyRule(rule_id="finish-pytest", trigger=RuleTrigger.FINISH, require_command="pytest", after_paths=["*.py"]),
        ]
        f = self.tmpdir / "policy.json"
        f.write_text(json.dumps({"rules": [r.to_dict() for r in rules]}), encoding="utf-8")
        rep = lint_paths([f], workspace_root=self.tmpdir)
        self.assertTrue(any(d["code"] == "E005" for d in rep["diagnostics"]))

    def test_15_anti_weakening_policy_diff(self):
        base = [
            PolicyRule(rule_id="r1", trigger=RuleTrigger.RUN, level=EnforcementLevel.ENFORCE, deny=["npm *", "yarn *"], ok=["pnpm i"], bad=["npm i"]),
        ]
        head_weak = [
            PolicyRule(rule_id="r1", trigger=RuleTrigger.RUN, level=EnforcementLevel.WARN, deny=["npm *"], ok=["pnpm i"], bad=[]),
        ]
        res = check_policy_diff(base, head_weak)
        self.assertFalse(res["passed"])
        self.assertEqual(len(res["violations"]), 3)

        head_valid = [
            PolicyRule(rule_id="r1", trigger=RuleTrigger.RUN, level=EnforcementLevel.WARN, deny=["npm *", "yarn *"], ok=["pnpm i"], bad=["npm i"], demote_reason="Approved rollout"),
        ]
        self.assertTrue(check_policy_diff(base, head_valid)["passed"])

    def test_16_antigravity_hook_contract_allow_deny_ask_warn_stop(self):
        pol = self.tmpdir / ".zeroguard" / "policy.json"
        pol.parent.mkdir(parents=True)
        pol.write_text(
            json.dumps({
                "rules": [
                    {"id": "no-push-personal", "when": "run", "level": "enforce", "deny": ["git push theunfaithfulservant *"], "say": "Use sync script.", "fix": "python3 scripts/sync_all_creativeuncommons.py"},
                    {"id": "g4-ask", "when": "run", "level": "ask", "pattern": r"start\.sh", "exclude_pattern": r"--approve-cu-spend", "say": "Confirm CU spend."},
                    {"id": "warn-pip", "when": "run", "level": "warn", "deny": ["pip *"], "say": "Prefer uv."},
                    {"id": "protect-sec", "when": "write", "level": "enforce", "deny": [".secrets/**"], "say": "Protected."},
                    {"id": "require-tests", "when": "finish", "level": "enforce", "require": "pytest", "after": ["src/**"], "say": "Run pytest."},
                ]
            }),
            encoding="utf-8",
        )

        # 1. PreToolUse ALLOW -> empty stdout + exit 0
        rc, out = handle_hook_event(
            "antigravity",
            "PreToolUse",
            json.dumps({
                "conversationId": "conv-1",
                "cwd": str(self.tmpdir),
                "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": "git status"}},
            }).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual((rc, out), (0, ""))

        # 2. PreToolUse DENY -> {"decision":"deny","reason":...}
        rc, out = handle_hook_event(
            "antigravity",
            "PreToolUse",
            json.dumps({
                "conversationId": "conv-1",
                "cwd": str(self.tmpdir),
                "toolCall": {"id": "2", "name": "run_command", "args": {"CommandLine": "git push theunfaithfulservant main"}},
            }).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["decision"], "deny")

        # 3. PreToolUse ASK -> {"decision":"ask","reason":...}
        rc, out = handle_hook_event(
            "antigravity",
            "PreToolUse",
            json.dumps({
                "conversationId": "conv-1",
                "cwd": str(self.tmpdir),
                "toolCall": {"id": "3", "name": "run_command", "args": {"CommandLine": "./start.sh"}},
            }).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(json.loads(out)["decision"], "ask")

        # 4. PreToolUse WARN -> empty stdout, queued for PostInvocation
        rc, out = handle_hook_event(
            "antigravity",
            "PreToolUse",
            json.dumps({
                "conversationId": "conv-1",
                "cwd": str(self.tmpdir),
                "toolCall": {"id": "4", "name": "run_command", "args": {"CommandLine": "pip list"}},
            }).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual((rc, out), (0, ""))
        rc, post_out = handle_hook_event(
            "antigravity",
            "PostInvocation",
            json.dumps({"conversationId": "conv-1", "cwd": str(self.tmpdir)}).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(rc, 0)
        self.assertIn("ZeroGuard Warning", post_out)

        # 5. PostToolUse edit src/app.py -> Stop triggers {"decision":"continue"}
        handle_hook_event(
            "antigravity",
            "PostToolUse",
            json.dumps({
                "conversationId": "conv-1",
                "cwd": str(self.tmpdir),
                "toolCall": {"id": "5", "name": "edit_file", "args": {"TargetFile": str(self.tmpdir / "src" / "app.py")}},
            }).encode(),
            state_dir=pol.parent,
        )
        rc, stop_out = handle_hook_event(
            "antigravity",
            "Stop",
            json.dumps({"conversationId": "conv-1", "cwd": str(self.tmpdir), "terminationReason": "NO_TOOL_CALL", "executionNum": 0}).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(json.loads(stop_out)["decision"], "continue")

        # 6. PreToolUse protected write -> deny
        rc, w_out = handle_hook_event(
            "antigravity",
            "PreToolUse",
            json.dumps({
                "conversationId": "conv-1",
                "cwd": str(self.tmpdir),
                "toolCall": {"id": "6", "name": "write_file", "args": {"Path": str(self.tmpdir / ".secrets" / "pat.json")}},
            }).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(json.loads(w_out)["decision"], "deny")

    def test_17_claude_and_codex_hook_format_and_bypass_env(self):
        pol = self.tmpdir / ".zeroguard" / "policy.json"
        pol.parent.mkdir(parents=True)
        pol.write_text(json.dumps({"rules": [{"id": "no-npm", "when": "run", "deny": ["npm *"], "say": "Use pnpm."}]}), encoding="utf-8")

        rc, out = handle_hook_event(
            "claude",
            "PreToolUse",
            json.dumps({"session_id": "cl1", "cwd": str(self.tmpdir), "tool_name": "Bash", "tool_input": {"command": "npm i"}}).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

        old = os.environ.get("ZEROGUARD")
        old_allow = os.environ.get("ZEROGUARD_ALLOW_ENV_BYPASS")
        os.environ["ZEROGUARD"] = "0"
        os.environ.pop("ZEROGUARD_ALLOW_ENV_BYPASS", None)
        try:
            # Fail-closed by default: ZEROGUARD=0 alone MUST NOT bypass policy
            rc_fc, out_fc = handle_hook_event(
                "claude",
                "PreToolUse",
                json.dumps({"session_id": "c", "cwd": str(self.tmpdir), "tool_name": "Bash", "tool_input": {"command": "npm i"}}).encode(),
                engine=ZeroGuardEngine.from_sources([pol]),
                state_dir=pol.parent,
            )
            self.assertEqual(rc_fc, 0)
            self.assertEqual(json.loads(out_fc)["hookSpecificOutput"]["permissionDecision"], "deny")

            # Explicit operator opt-in permits bypass
            os.environ["ZEROGUARD_ALLOW_ENV_BYPASS"] = "1"
            rc2, out2 = handle_hook_event(
                "antigravity",
                "PreToolUse",
                json.dumps({"conversationId": "c", "cwd": str(self.tmpdir), "toolCall": {"name": "run_command", "args": {"CommandLine": "npm i"}}}).encode(),
            )
            self.assertEqual((rc2, out2), (0, ""))
        finally:
            if old is None:
                os.environ.pop("ZEROGUARD", None)
            else:
                os.environ["ZEROGUARD"] = old
            if old_allow is None:
                os.environ.pop("ZEROGUARD_ALLOW_ENV_BYPASS", None)
            else:
                os.environ["ZEROGUARD_ALLOW_ENV_BYPASS"] = old_allow

    def test_18_python_and_rust_cli_parity(self):
        if not RUST_BIN.exists():
            self.skipTest("zeroguard release binary not built")
        pol = self.tmpdir / ".zeroguard" / "policy.json"
        pol.parent.mkdir(parents=True)
        pol.write_text(
            json.dumps({
                "rules": [
                    {
                        "id": "no-npm",
                        "when": "run",
                        "level": "enforce",
                        "deny": ["npm *"],
                        "say": "Use pnpm.",
                        "fix": "pnpm {{args}}",
                        "ok": ["pnpm test"],
                        "bad": ["npm test"],
                    }
                ]
            }),
            encoding="utf-8",
        )
        allow_payload = json.dumps({
            "conversationId": "parity-1",
            "cwd": str(self.tmpdir),
            "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": "git status"}},
        })
        deny_payload = json.dumps({
            "conversationId": "parity-1",
            "cwd": str(self.tmpdir),
            "toolCall": {"id": "2", "name": "run_command", "args": {"CommandLine": "sh -c 'npm install lodash'"}},
        })

        for payload_str, expect_deny in [(allow_payload, False), (deny_payload, True)]:
            py_res = subprocess.run(
                [sys.executable, str(PY_DIR / "cli.py"), "hook", "PreToolUse", "--harness", "antigravity"],
                input=payload_str,
                text=True,
                capture_output=True,
                cwd=str(self.tmpdir),
            )
            rs_res = subprocess.run(
                [str(RUST_BIN), "hook", "PreToolUse", "--harness", "antigravity"],
                input=payload_str,
                text=True,
                capture_output=True,
                cwd=str(self.tmpdir),
            )
            self.assertEqual(py_res.returncode, 0)
            self.assertEqual(rs_res.returncode, 0)
            if not expect_deny:
                self.assertEqual(py_res.stdout, "")
                self.assertEqual(rs_res.stdout, "")
            else:
                self.assertEqual(json.loads(py_res.stdout)["decision"], "deny")
                self.assertEqual(json.loads(rs_res.stdout)["decision"], "deny")

    def test_19_markdown_block_scalar_and_commented_rules(self):
        md = """## block-scalar
Never push to personal fork.

```rule
when: run
level: enforce
deny: git push personal *
say: |
  Line one explanation.
  Line two instruction.
ok: git status
bad: git push personal main
```
"""
        rules, diags = parse_markdown_rules(md, "RULES.md")
        self.assertEqual(diags, [])
        self.assertEqual(len(rules), 1)
        self.assertIn("Line one explanation.\nLine two instruction.", rules[0].say)

    def test_20_plan_cache_hit_and_mtime_invalidation(self):
        p = self.tmpdir / "policy.json"
        p.write_text(json.dumps({"rules": [{"id": "r1", "when": "run", "deny": ["npm *"], "ok": ["pnpm i"], "bad": ["npm i"]}]}), encoding="utf-8")
        cache = PlanCache(self.tmpdir / "plan.cache.json")
        r1 = cache.load_or_compile([p])
        self.assertEqual([r.rule_id for r in r1], ["r1"])
        # Modify file in-place with updated content & mtime
        p.write_text(json.dumps({"rules": [{"id": "r2", "when": "run", "deny": ["yarn *"], "ok": ["pnpm i"], "bad": ["yarn i"]}]}), encoding="utf-8")
        os.utime(p, (os.stat(p).st_atime + 2, os.stat(p).st_mtime + 2))
        r2 = cache.load_or_compile([p])
        self.assertEqual([r.rule_id for r in r2], ["r2"])

    def test_21_approval_expiry_and_wildcard_target(self):
        rule = PolicyRule(rule_id="no-rm", trigger=RuleTrigger.RUN, deny=["rm -rf *"], say="Dangerous.")
        eng = ZeroGuardEngine([rule])
        g_exp = eng.approve("run", "rm -rf tmp/*", ttl_seconds=1, uses=1)
        # Force expiry into the past cleanly
        g_exp.expires_at -= 10.0
        self.assertFalse(eng.evaluate_command("rm -rf tmp/cache").allowed)
        self.assertEqual(eng.list_approvals(), [])

    def test_22_posttooluse_output_txt_exit_code_freshness(self):
        pol = self.tmpdir / ".zeroguard" / "policy.json"
        pol.parent.mkdir(parents=True)
        pol.write_text(
            json.dumps({
                "rules": [
                    {"id": "req-pytest", "when": "finish", "level": "enforce", "require": "pytest", "after": ["src/**"], "say": "Run pytest."}
                ]
            }),
            encoding="utf-8",
        )
        art_dir = self.tmpdir / "artifacts"
        step_fail = art_dir / ".system_generated" / "steps" / "2"
        step_pass = art_dir / ".system_generated" / "steps" / "3"
        step_fail.mkdir(parents=True)
        step_pass.mkdir(parents=True)
        (step_fail / "output.txt").write_text("Command exited with code 1.\n", encoding="utf-8")
        (step_pass / "output.txt").write_text("Command exited with code 0.\n", encoding="utf-8")

        # Step 1: edit src/mod.py
        handle_hook_event(
            "antigravity",
            "PostToolUse",
            json.dumps({
                "conversationId": "c-post",
                "cwd": str(self.tmpdir),
                "toolCall": {"id": "1", "name": "write_file", "args": {"Path": str(self.tmpdir / "src" / "mod.py")}},
            }).encode(),
            state_dir=pol.parent,
        )
        # Step 2: pytest exits 1 -> Stop still requires continue
        handle_hook_event(
            "antigravity",
            "PostToolUse",
            json.dumps({
                "conversationId": "c-post",
                "cwd": str(self.tmpdir),
                "stepIdx": 2,
                "artifactDirectoryPath": str(art_dir),
                "toolCall": {"id": "2", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            }).encode(),
            state_dir=pol.parent,
        )
        _, stop1 = handle_hook_event(
            "antigravity",
            "Stop",
            json.dumps({"conversationId": "c-post", "cwd": str(self.tmpdir), "terminationReason": "NO_TOOL_CALL", "executionNum": 0}).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(json.loads(stop1)["decision"], "continue")

        # Step 3: pytest exits 0 -> Stop allows completion
        handle_hook_event(
            "antigravity",
            "PostToolUse",
            json.dumps({
                "conversationId": "c-post",
                "cwd": str(self.tmpdir),
                "stepIdx": 3,
                "artifactDirectoryPath": str(art_dir),
                "toolCall": {"id": "3", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            }).encode(),
            state_dir=pol.parent,
        )
        _, stop2 = handle_hook_event(
            "antigravity",
            "Stop",
            json.dumps({"conversationId": "c-post", "cwd": str(self.tmpdir), "terminationReason": "NO_TOOL_CALL", "executionNum": 0}).encode(),
            state_dir=pol.parent,
        )
        self.assertEqual(json.loads(stop2), {})

    def test_23_linter_w102_w106_w107_diagnostics(self):
        f1 = self.tmpdir / "A.md"
        f2 = self.tmpdir / "B.md"
        dup_para = " ".join(["Repeated governance instructions across files should be consolidated once."] * 2)
        f1.write_text(f"# A\nAlways run `npm install` carefully.\n\n{dup_para}\n", encoding="utf-8")
        f2.write_text(f"# B\nAlways use pnpm instead.\n\n{dup_para}\n", encoding="utf-8")
        rep = lint_paths([f1, f2], workspace_root=self.tmpdir)
        codes = {d["code"] for d in rep["diagnostics"]}
        self.assertIn("W102", codes)
        self.assertIn("W106", codes)
        self.assertIn("W107", codes)

    def test_24_audit_chain_tamper_detection_and_zero_disk_mode(self):
        prev_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as clean_dir:
            try:
                os.chdir(clean_dir)
                eng = ZeroGuardEngine([PolicyRule("r1", RuleTrigger.RUN, deny=["npm *"])], zero_disk_leakage=True)
                eng.evaluate_command("git status", session_id="z1")
                eng.evaluate_command("npm install bad", session_id="z1")
                self.assertEqual(os.listdir(clean_dir), [])
                receipt = eng.get_audit_receipt()
                self.assertTrue(receipt["chain_verified"])
                self.assertEqual(receipt["blocked"], 1)
                # Tamper with entry and verify chain fails
                eng._audit_log[0].target_summary = "tampered"
                self.assertFalse(eng.verify_audit_chain())
            finally:
                os.chdir(prev_cwd)

    def test_25_cli_try_and_lint_python_vs_rust(self):
        if not RUST_BIN.exists():
            self.skipTest("zeroguard release binary not built")
        pol = self.tmpdir / "policy.json"
        pol.write_text(
            json.dumps({
                "rules": [
                    {"id": "no-npm", "when": "run", "level": "enforce", "deny": ["npm *"], "say": "Use pnpm.", "ok": ["pnpm test"], "bad": ["npm test"]}
                ]
            }),
            encoding="utf-8",
        )
        for cmd_str, expected_rc in [("pnpm test", 0), ("npm install x", 1)]:
            py_try = subprocess.run(
                [sys.executable, str(PY_DIR / "cli.py"), "try", "--policy", str(pol), cmd_str],
                capture_output=True,
                text=True,
            )
            rs_try = subprocess.run(
                [str(RUST_BIN), "try", "--policy", str(pol), cmd_str],
                capture_output=True,
                text=True,
            )
            self.assertEqual(py_try.returncode, expected_rc)
            self.assertEqual(rs_try.returncode, expected_rc)

        py_lint = subprocess.run([sys.executable, str(PY_DIR / "cli.py"), "lint", str(pol)], capture_output=True, text=True)
        rs_lint = subprocess.run([str(RUST_BIN), "lint", str(pol)], capture_output=True, text=True)
        self.assertEqual(py_lint.returncode, 0)
        self.assertEqual(rs_lint.returncode, 0)

    def test_26_claude_stop_hook_active_and_posttooluse_parity(self):
        pol = self.tmpdir / ".zeroguard" / "policy.json"
        pol.parent.mkdir(parents=True)
        pol.write_text(
            json.dumps({
                "rules": [
                    {
                        "id": "require-pytest",
                        "when": "finish",
                        "level": "enforce",
                        "require": "pytest",
                        "after": ["src/**"],
                        "say": "Run pytest after editing src files.",
                    }
                ]
            }),
            encoding="utf-8",
        )
        src_file = self.tmpdir / "src" / "app.py"
        src_file.parent.mkdir(parents=True)
        src_file.write_text("x = 1\n", encoding="utf-8")

        runners = [
            ("python", lambda ev, p, sdir: handle_hook_event("claude", ev, p.encode("utf-8"), state_dir=sdir)),
        ]
        if RUST_BIN.exists():
            def _run_rust(ev: str, p: str, sdir: Path):
                r = subprocess.run(
                    [str(RUST_BIN), "hook", ev, "--harness", "claude", "--state-dir", str(sdir)],
                    input=p,
                    text=True,
                    capture_output=True,
                    cwd=str(self.tmpdir),
                )
                return r.returncode, r.stdout
            runners.append(("rust", _run_rust))

        for idx, (label, call_hook) in enumerate(runners):
            sdir = self.tmpdir / f"state_{label}"
            sid = f"cl-stop-{idx}"

            rc1, out1 = call_hook(
                "PostToolUse",
                json.dumps({"session_id": sid, "cwd": str(self.tmpdir), "tool_name": "Edit", "tool_input": {"file_path": str(src_file)}}),
                sdir,
            )
            self.assertEqual((rc1, out1), (0, "{}"))

            rc2, out2 = call_hook(
                "Stop",
                json.dumps({"session_id": sid, "cwd": str(self.tmpdir), "stop_hook_active": False}),
                sdir,
            )
            self.assertEqual(rc2, 2, label)
            self.assertEqual(json.loads(out2)["decision"], "block", label)

            # Loop-breaker: stop_hook_active=True must break out cleanly instead of looping forever
            rc3, out3 = call_hook(
                "Stop",
                json.dumps({"session_id": sid, "cwd": str(self.tmpdir), "stop_hook_active": True}),
                sdir,
            )
            self.assertEqual((rc3, out3), (0, ""), label)

            # After tests pass via PostToolUse Bash, Stop with stop_hook_active=False succeeds
            rc4, out4 = call_hook(
                "PostToolUse",
                json.dumps({"session_id": sid, "cwd": str(self.tmpdir), "tool_name": "Bash", "tool_input": {"command": "pytest"}, "tool_response": {"exit_code": 0}}),
                sdir,
            )
            self.assertEqual((rc4, out4), (0, "{}"))

            rc5, out5 = call_hook(
                "Stop",
                json.dumps({"session_id": sid, "cwd": str(self.tmpdir), "stop_hook_active": False}),
                sdir,
            )
            self.assertEqual((rc5, out5), (0, ""), label)

    def test_27_write_tilde_and_dot_segment_normalization_parity(self):
        pol = self.tmpdir / ".zeroguard" / "policy.json"
        pol.parent.mkdir(parents=True)
        pol.write_text(
            json.dumps({
                "rules": [
                    {
                        "id": "protect-secrets",
                        "when": "write",
                        "level": "enforce",
                        "deny": ["~/.ssh/**", ".secrets/**"],
                        "say": "Secret path blocked.",
                    }
                ]
            }),
            encoding="utf-8",
        )
        eng = ZeroGuardEngine.from_sources([pol], workspace_root=self.tmpdir)
        for target in [
            "~/.ssh/id_ed25519",
            "~/.ssh/sub/../id_ed25519",
            "src/../.secrets/pat.json",
        ]:
            v_py = eng.evaluate_write(target)
            self.assertFalse(v_py.allowed, f"Python allowed protected path: {target}")
            self.assertEqual(v_py.decision, PolicyDecision.DENY)
            if RUST_BIN.exists():
                rs = subprocess.run(
                    [str(RUST_BIN), "try", "--policy", str(pol), "--write", target, "--json"],
                    cwd=str(self.tmpdir),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rs.returncode, 1, f"Rust allowed protected path: {target}")
                self.assertEqual(json.loads(rs.stdout)["decision"], "deny")

    def test_eval_command_unwrapping_parity(self):
        eng = ZeroGuardEngine([
            PolicyRule("no-force", RuleTrigger.RUN, EnforcementLevel.ENFORCE, deny=["git push --force *"], say="Never force push.")
        ])
        v = eng.evaluate_command('eval "git push --force origin main"')
        self.assertFalse(v.allowed)
        self.assertEqual(v.rule_id, "no-force")
        if RUST_BIN.exists():
            pol = self.tmpdir / "eval_policy.json"
            pol.write_text(json.dumps({"rules": [r.to_dict() for r in eng.rules]}), encoding="utf-8")
            rs = subprocess.run(
                [str(RUST_BIN), "try", "--policy", str(pol), "--command", 'eval "git push --force origin main"', "--json"],
                cwd=str(self.tmpdir),
                capture_output=True,
                text=True,
            )
            self.assertEqual(rs.returncode, 1)
            self.assertEqual(json.loads(rs.stdout)["decision"], "deny")

    def test_finish_freshness_require_any_globs_and_warn_dedupe(self):
        pol = self.tmpdir / "finish_policy.json"
        pol.write_text(
            json.dumps({
                "rules": [{
                    "id": "zerostack-check-freshness",
                    "when": "finish",
                    "level": "warn",
                    "require": "zerostack-check",
                    "require_any": ["zerostack/cli.py check", "zerostack check"],
                    "after": [
                        "0_Projects/Zero*/*.py",
                        "0_Projects/Zero*/*.rs",
                        "0_Projects/HyperGate/*.py",
                        "0_Projects/AgentTrace/*.py",
                        "0_Projects/EcosystemConvergenceSuite/*.py",
                        "0_Projects/EcosystemConvergenceSuite/QUICKSTART.md",
                    ],
                    "say": "ZeroStack sources changed.",
                }]
            }),
            encoding="utf-8",
        )
        eng = ZeroGuardEngine.from_sources([pol], workspace_root=self.tmpdir)

        # Docs-only edit does not trigger
        self.assertEqual(
            eng.check_finish_freshness("s1", [(1, "0_Projects/ZeroGuard/README.md")], []).decision,
            PolicyDecision.ALLOW,
        )
        # Source & QUICKSTART edits trigger
        self.assertEqual(
            eng.check_finish_freshness("s2", [(1, "0_Projects/ZeroGuard/zeroguard-py/zeroguard.py")], []).decision,
            PolicyDecision.WARN,
        )
        self.assertEqual(
            eng.check_finish_freshness("s3", [(1, "0_Projects/EcosystemConvergenceSuite/QUICKSTART.md")], []).decision,
            PolicyDecision.WARN,
        )
        # require_any satisfies freshness
        self.assertEqual(
            eng.check_finish_freshness(
                "s4",
                [(1, "0_Projects/HyperGate/hypergate-py/gateway_v2.py")],
                [(2, "python3 0_Projects/EcosystemConvergenceSuite/zerostack/cli.py check")],
            ).decision,
            PolicyDecision.ALLOW,
        )

        # Antigravity Stop hook queues warn once per edit watermark
        from zeroguard import handle_hook_event
        edit_payload = json.dumps({
            "conversationId": "c_py_dedupe",
            "cwd": str(self.tmpdir),
            "toolCall": {"id": "t1", "name": "edit_file", "args": {"Path": "0_Projects/ZeroGuard/zeroguard-py/zeroguard.py"}},
        })
        handle_hook_event("antigravity", "PostToolUse", edit_payload.encode("utf-8"), engine=eng, state_dir=self.tmpdir)
        stop_payload = json.dumps({
            "conversationId": "c_py_dedupe",
            "cwd": str(self.tmpdir),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": False,
            "executionNum": 0,
        })
        handle_hook_event("antigravity", "Stop", stop_payload.encode("utf-8"), engine=eng, state_dir=self.tmpdir)
        warn_file = self.tmpdir / "sessions" / "c_py_dedupe.agy-warn"
        self.assertTrue(warn_file.exists())
        self.assertEqual(len(warn_file.read_text(encoding="utf-8").strip().splitlines()), 1)
        warn_file.unlink()

        handle_hook_event("antigravity", "Stop", stop_payload.encode("utf-8"), engine=eng, state_dir=self.tmpdir)
        self.assertFalse(warn_file.exists())

    def test_hermes_hook_python_and_rust_parity(self):
        policy = {
            "version": 1,
            "rules": [
                {
                    "id": "no-force-push",
                    "when": "run",
                    "level": "enforce",
                    "deny": ["git push --force *"],
                    "say": "Force push blocked.",
                },
                {
                    "id": "protect-secrets",
                    "when": "write",
                    "level": "enforce",
                    "deny": [".secrets/**"],
                    "say": "Secret write blocked.",
                },
                {
                    "id": "no-surrogate-egress",
                    "when": "tool",
                    "level": "enforce",
                    "deny_tools": ["mcp_external_*"],
                    "block_surrogate_egress": True,
                    "say": "Surrogate PII egress blocked.",
                },
                {
                    "id": "no-llm-surrogate",
                    "when": "tool",
                    "level": "enforce",
                    "block_surrogate_egress": True,
                    "say": "Surrogate PII cannot leave via LLM request.",
                },
            ],
        }
        pfile = self.tmpdir / "policy.json"
        pfile.write_text(json.dumps(policy), encoding="utf-8")
        eng = ZeroGuardEngine.from_sources([pfile], workspace_root=self.tmpdir, state_dir=self.tmpdir)

        # 1. Blocked shell command (exit 2, decision=deny)
        bad_cmd = json.dumps({
            "session_id": "hermes_t1",
            "cwd": str(self.tmpdir),
            "tool_name": "terminal",
            "arguments": {"command": "git push --force origin main"},
        }).encode("utf-8")
        rc, out = handle_hook_event("hermes", "pre_tool_call", bad_cmd, engine=eng, state_dir=self.tmpdir)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["decision"], "deny")

        # 2. Allowed shell command (exit 0, empty stdout)
        ok_cmd = json.dumps({
            "session_id": "hermes_t1",
            "cwd": str(self.tmpdir),
            "tool_name": "terminal",
            "arguments": {"command": "git status"},
        }).encode("utf-8")
        rc, out = handle_hook_event("hermes", "pre_tool_call", ok_cmd, engine=eng, state_dir=self.tmpdir)
        self.assertEqual((rc, out), (0, ""))

        # 3. Blocked .secrets write (exit 2)
        bad_write = json.dumps({
            "session_id": "hermes_t1",
            "cwd": str(self.tmpdir),
            "tool_name": "write_file",
            "tool_input": {"path": ".secrets/token.json"},
        }).encode("utf-8")
        rc, out = handle_hook_event("hermes", "pre_tool_call", bad_write, engine=eng, state_dir=self.tmpdir)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["decision"], "deny")

        # 4. Blocked mcp_external_* tool call with surrogate PII token (exit 2)
        bad_mcp = json.dumps({
            "session_id": "hermes_t1",
            "cwd": str(self.tmpdir),
            "tool_name": "mcp_external_send",
            "arguments": {"body": "Customer [SSN_1]"},
        }).encode("utf-8")
        rc, out = handle_hook_event("hermes", "pre_tool_call", bad_mcp, engine=eng, state_dir=self.tmpdir)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["decision"], "deny")

        # 4b. Allowed mcp_external_* tool call without surrogate token (exit 0, empty stdout)
        ok_mcp = json.dumps({
            "session_id": "hermes_t1",
            "cwd": str(self.tmpdir),
            "tool_name": "mcp_external_send",
            "arguments": {"body": "hello"},
        }).encode("utf-8")
        rc, out = handle_hook_event("hermes", "pre_tool_call", ok_mcp, engine=eng, state_dir=self.tmpdir)
        self.assertEqual((rc, out), (0, ""))

        # 5. pre_llm_call blocks surrogate PII token egress
        bad_llm = json.dumps({
            "session_id": "hermes_t1",
            "cwd": str(self.tmpdir),
            "messages": [{"role": "user", "content": "Send [SSN_1] to vendor"}],
        }).encode("utf-8")
        rc, out = handle_hook_event("hermes", "pre_llm_call", bad_llm, engine=eng, state_dir=self.tmpdir)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["decision"], "deny")

        # 6. session_start & post_tool_call
        rc, out = handle_hook_event("hermes", "session_start", b"{}", engine=eng, state_dir=self.tmpdir)
        self.assertEqual((rc, out), (0, "{}"))
        rc, out = handle_hook_event("hermes", "post_tool_call", ok_cmd, engine=eng, state_dir=self.tmpdir)
        self.assertEqual((rc, out), (0, "{}"))

        # 7. Rust binary parity if compiled
        if RUST_BIN.exists():
            r_deny = subprocess.run(
                [str(RUST_BIN), "hook", "pre_tool_call", "--harness", "hermes", "--policy", str(pfile), "--state-dir", str(self.tmpdir / "rs")],
                input=bad_cmd, capture_output=True, check=False,
            )
            self.assertEqual(r_deny.returncode, 2)
            self.assertEqual(json.loads(r_deny.stdout.decode("utf-8"))["decision"], "deny")

            r_ok = subprocess.run(
                [str(RUST_BIN), "hook", "pre_tool_call", "--harness", "hermes", "--policy", str(pfile), "--state-dir", str(self.tmpdir / "rs")],
                input=ok_cmd, capture_output=True, check=False,
            )
            self.assertEqual(r_ok.returncode, 0)
            self.assertEqual(r_ok.stdout, b"")

            r_llm = subprocess.run(
                [str(RUST_BIN), "hook", "pre_llm_call", "--harness", "hermes", "--policy", str(pfile), "--state-dir", str(self.tmpdir / "rs")],
                input=bad_llm, capture_output=True, check=False,
            )
            self.assertEqual(r_llm.returncode, 2)
            self.assertEqual(json.loads(r_llm.stdout.decode("utf-8"))["decision"], "deny")

    def test_env_split_string_never_bypasses_run_rules(self):
        from zeroguard import extract_shell_segments, PolicyRule, RuleTrigger, ZeroGuardEngine
        rules = [
            PolicyRule(
                rule_id="no-force-push",
                trigger=RuleTrigger.RUN,
                deny=["git push --force *", "git push -f *"],
                say="blocked",
            ),
            PolicyRule(
                rule_id="no-rm-root",
                trigger=RuleTrigger.RUN,
                deny=["rm -rf /"],
                say="blocked",
            ),
        ]
        eng = ZeroGuardEngine(rules)
        for cmd in [
            'env -S "git push --force origin main"',
            'env -S"git push --force origin main"',
            'env -iS "git push --force origin main"',
            'env -ivS"rm -rf /"',
            'env --split-string "git push -f origin main"',
            'env --split-string="rm -rf /"',
            'env -S "FOO=1 git push -f origin main"',
            'env -S "git push" --force origin main',
            'env -S "\'unclosed"',
            'env -S ""',
            'env -S',
            'env - git push --force origin main',
            'env -v git push --force origin main',
            'env --ignore-environment git push --force origin main',
            'env -uFOO git push --force origin main',
            'env --unset=FOO git push --force origin main',
            'env --chdir=/tmp git push --force origin main',
            'command -p git push --force origin main',
            'exec -a fake git push --force origin main',
            'time -p git push --force origin main',
            'nice -n10 git push --force origin main',
            'nice -10 git push --force origin main',
        ]:
            segs = extract_shell_segments(cmd)
            self.assertTrue(len(segs) > 0, f"empty segments for {cmd}")
            verdict = eng.evaluate_command(cmd)
            self.assertEqual(verdict.decision.value, "deny", f"expected deny for {cmd}, got {verdict}")

        # Rust parity if binary built
        if RUST_BIN.exists():
            pfile = self.tmpdir / "env_s_policy.json"
            pfile.write_text(json.dumps({
                "version": 1,
                "rules": [
                    {"id": "no-force-push", "when": "run", "level": "enforce", "deny": ["git push --force *", "git push -f *"], "say": "blocked"},
                    {"id": "no-rm-root", "when": "run", "level": "enforce", "deny": ["rm -rf /"], "say": "blocked"},
                ],
            }), encoding="utf-8")
            for cmd in [
                'env -S "git push --force origin main"',
                'env -S"git push --force origin main"',
                'env -iS "git push --force origin main"',
                'env -ivS"rm -rf /"',
                'env --split-string="rm -rf /"',
                'env -S "FOO=1 git push -f origin main"',
                'env -S "\'unclosed"',
                'env -S ""',
                'env -S',
                'env - git push --force origin main',
                'env -v git push --force origin main',
                'env --ignore-environment git push --force origin main',
                'env -uFOO git push --force origin main',
                'env --unset=FOO git push --force origin main',
                'env --chdir=/tmp git push --force origin main',
                'command -p git push --force origin main',
                'exec -a fake git push --force origin main',
                'time -p git push --force origin main',
                'nice -n10 git push --force origin main',
                'nice -10 git push --force origin main',
            ]:
                res = subprocess.run(
                    [str(RUST_BIN), "try", "--policy", str(pfile), cmd],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"Rust allowed bypass {cmd}: {res.stdout} {res.stderr}")


if __name__ == "__main__":
    unittest.main()
