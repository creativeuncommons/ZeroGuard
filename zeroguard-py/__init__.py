"""
ZeroGuard Python SDK
====================
Zero-dependency deterministic policy firewall, skill typechecker, and multi-harness hook runtime.
"""

from .zeroguard import (
    ZeroGuardEngine,
    PolicyRule,
    EnforcementLevel,
    RuleTrigger,
    PolicyDecision,
    EvaluationVerdict,
    PolicyViolationError,
    LintDiagnostic,
    ApprovalGrant,
    AuditEntry,
    ShellSegment,
    PlanCache,
    extract_shell_segments,
    match_command_spec,
    parse_markdown_rules,
    load_policy_file,
    lint_paths,
    check_policy_diff,
    handle_hook_event,
    main,
    __version__,
)

__all__ = [
    "ZeroGuardEngine",
    "PolicyRule",
    "EnforcementLevel",
    "RuleTrigger",
    "PolicyDecision",
    "EvaluationVerdict",
    "PolicyViolationError",
    "LintDiagnostic",
    "ApprovalGrant",
    "AuditEntry",
    "ShellSegment",
    "PlanCache",
    "extract_shell_segments",
    "match_command_spec",
    "parse_markdown_rules",
    "load_policy_file",
    "lint_paths",
    "check_policy_diff",
    "handle_hook_event",
    "main",
    "__version__",
]
