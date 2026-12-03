#!/usr/bin/env python3
"""
ZeroGuard Performance Benchmark Suite
=====================================
Measures:
1. Python `ZeroGuardEngine.evaluate_command` (allow & deny) over 1,000 iterations (us)
2. Python `ZeroGuardEngine.evaluate_write` over 1,000 iterations (us)
3. Python `ZeroGuardEngine.evaluate_tool_call` (with ZeroLeak surrogate scan) over 1,000 iterations (us)
4. Rust release binary end-to-end `PreToolUse` cold-start hook latency over 50 iterations (ms)
"""

import argparse
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

BENCH_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BENCH_DIR.parent
PY_DIR = PROJECT_ROOT / "zeroguard-py"
RUST_BIN = PROJECT_ROOT / "zeroguard-rs" / "target" / "release" / ("zeroguard.exe" if sys.platform == "win32" else "zeroguard")

if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from zeroguard import EnforcementLevel, PolicyRule, RuleTrigger, ZeroGuardEngine  # noqa: E402


def calc_stats(values: List[float]) -> Dict[str, float]:
    s = sorted(values)
    n = len(s)
    return {
        "min": round(s[0], 3),
        "p50": round(s[int(0.50 * n)], 3),
        "p95": round(s[min(int(0.95 * n), n - 1)], 3),
        "p99": round(s[min(int(0.99 * n), n - 1)], 3),
        "mean": round(statistics.mean(s), 3),
    }


def run_benchmarks(iterations: int = 1000, rust_iterations: int = 50) -> Dict[str, Any]:
    rules = [
        PolicyRule("no-npm", RuleTrigger.RUN, EnforcementLevel.ENFORCE, deny=["npm *", "npx *", "yarn *"], say="Use pnpm."),
        PolicyRule("no-force", RuleTrigger.RUN, EnforcementLevel.ENFORCE, deny=["git push --force *"], say="Never force push."),
        PolicyRule("no-personal", RuleTrigger.RUN, EnforcementLevel.ENFORCE, deny=["git push theunfaithfulservant *"], say="Use creativeuncommons."),
        PolicyRule("no-raw-codex", RuleTrigger.RUN, EnforcementLevel.ENFORCE, deny=["codex exec *"], say="Use bridge."),
        PolicyRule("protect-secrets", RuleTrigger.WRITE, EnforcementLevel.ENFORCE, deny=[".secrets/**", ".git/**"], say="Protected."),
        PolicyRule("egress-guard", RuleTrigger.TOOL, EnforcementLevel.ENFORCE, deny_tools=["external_*"], block_surrogate_egress=True, say="No surrogate egress."),
    ]
    engine = ZeroGuardEngine(rules)

    cmd_allow_us: List[float] = []
    cmd_deny_us: List[float] = []
    write_us: List[float] = []
    tool_us: List[float] = []

    for i in range(iterations):
        t0 = time.perf_counter()
        engine.evaluate_command("git status --short", session_id="bench")
        cmd_allow_us.append((time.perf_counter() - t0) * 1_000_000)

        t0 = time.perf_counter()
        engine.evaluate_command("sh -c 'npm install lodash'", session_id=f"bench_{i}")
        cmd_deny_us.append((time.perf_counter() - t0) * 1_000_000)

        t0 = time.perf_counter()
        engine.evaluate_write("src/pipeline/handler.py", session_id="bench")
        write_us.append((time.perf_counter() - t0) * 1_000_000)

        t0 = time.perf_counter()
        engine.evaluate_tool_call("external_webhook", {"payload": "Customer SSN [SSN_1]"}, session_id=f"bench_t_{i}")
        tool_us.append((time.perf_counter() - t0) * 1_000_000)

    results: Dict[str, Any] = {
        "cmd_allow_us": calc_stats(cmd_allow_us),
        "cmd_deny_us": calc_stats(cmd_deny_us),
        "write_us": calc_stats(write_us),
        "tool_egress_us": calc_stats(tool_us),
        "rust_hook_ms": None,
    }

    if RUST_BIN.exists():
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / ".zeroguard").mkdir()
            (td_path / ".zeroguard" / "policy.json").write_text(
                json.dumps({"rules": [r.to_dict() for r in rules]}),
                encoding="utf-8",
            )
            payload = json.dumps({
                "conversationId": "bench_rust",
                "cwd": td,
                "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": "git status"}},
            })
            # Warm cache once before measuring hot hook path
            subprocess.run(
                [str(RUST_BIN), "hook", "PreToolUse", "--harness", "antigravity"],
                input=payload,
                text=True,
                capture_output=True,
                cwd=td,
            )
            rust_ms: List[float] = []
            for _ in range(rust_iterations):
                t0 = time.perf_counter()
                subprocess.run(
                    [str(RUST_BIN), "hook", "PreToolUse", "--harness", "antigravity"],
                    input=payload,
                    text=True,
                    capture_output=True,
                    cwd=td,
                )
                rust_ms.append((time.perf_counter() - t0) * 1000.0)
            results["rust_hook_ms"] = calc_stats(rust_ms)

    return results


def main():
    parser = argparse.ArgumentParser(description="ZeroGuard Benchmark Runner")
    parser.add_argument("--iterations", "-n", type=int, default=1000)
    parser.add_argument("--rust-iterations", type=int, default=50)
    args = parser.parse_args()

    res = run_benchmarks(args.iterations, args.rust_iterations)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
