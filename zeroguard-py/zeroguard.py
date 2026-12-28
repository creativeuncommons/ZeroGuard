"""
ZeroGuard: Deterministic Sub-Millisecond Policy Engine, Skill Linter & Hook Firewall
===================================================================================
Zero external runtime dependencies — 100% Python Standard Library.
Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import fnmatch
import hashlib
import json
import os
import re
import shlex
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__version__ = "2.1.0"

MAX_REASON_BYTES = 600
MAX_AUDIT_ENTRIES = 10_000
MAX_OUTPUT_READ_BYTES = 256 * 1024
MAX_WARN_QUEUE_BYTES = 64 * 1024

SURROGATE_TOKEN_RE = re.compile(r"\[[A-Z][A-Z0-9_]{1,32}_\d+\]")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
RULE_KEY_RE = re.compile(r"^([a-z][a-z0-9_]*):(?:\s+(.*))?$")
ATX_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})(?:\s+(.*?))?\s*#*\s*$")
FENCE_OPEN_RE = re.compile(r"^(\s{0,3})(`{3,}|~{3,})(.*)$")
BAD_INDENT_FENCE_RE = re.compile(r"^(\s{4,})(`{3,}|~{3,})(rule|scenario)\b")
BACKTICK_TOKEN_RE = re.compile(r"`([^`\n]+)`")
MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
NORMATIVE_WORD_RE = re.compile(r"\b(never|always|must|do not|don't|required|forbidden|prohibited)\b", re.I)

SHELL_OPERATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "{", "}"}
SHELL_WRAPPERS = {"sh", "bash", "zsh", "dash", "ksh"}
PREFIX_MODIFIERS = {"env", "command", "builtin", "nohup", "time", "exec", "sudo", "timeout", "xargs", "stdbuf", "nice", "ionice"}
LITERAL_ARG_COMMANDS = {"echo", "printf"}
FLAG_WITH_ARG_BY_PROGRAM: Dict[str, Set[str]] = {
    "git": {"-C", "-c", "-m", "-F", "--message", "--file", "-S", "--gpg-sign", "--git-dir", "--work-tree"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "nice": {"-n"},
    "sudo": {"-u", "-g", "-C", "-D", "-p", "-h"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-I", "-n", "-L", "-P", "-d", "-E"},
}

ADVICE_HEADING_RE = re.compile(r"\b(advice|guidelines|preferences|notes|style|tips)\b", re.I)
ADVICE_MARKER_RE = re.compile(r"^<!--\s*(?:zeroguard|ratchet)\s*:\s*advice\s*-->$", re.I)
ENFORCEABLE_CMD_HINT_RE = re.compile(
    r"(?:`[^`]+`|\b(?:npm|npx|pnpm|yarn|bun|pip|uv|poetry|pytest|unittest|ruff|flake8|eslint|biome|"
    r"git\s+push|git\s+reset|rm\s+-rf|sudo|chmod|codex\s+exec|claude\s+-p|docker|kubectl)\b)",
    re.I,
)

TOOLCHAIN_DOMAINS: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "js_pm": {
        "pnpm": ("pnpm", "pnpm-lock.yaml"),
        "npm": ("npm", "package-lock.json"),
        "yarn": ("yarn", "yarn.lock"),
        "bun": ("bun", "bun.lockb"),
    },
    "py_pm": {
        "uv": ("uv", "uv.lock"),
        "poetry": ("poetry", "poetry.lock"),
        "pipenv": ("pipenv", "Pipfile.lock"),
    },
    "py_test": {
        "pytest": ("pytest",),
        "unittest": ("unittest",),
    },
    "py_lint": {
        "ruff": ("ruff",),
        "flake8": ("flake8",),
    },
    "js_lint": {
        "biome": ("biome",),
        "eslint": ("eslint",),
    },
    "js_test": {
        "vitest": ("vitest",),
        "jest": ("jest",),
    },
}

ANTIGRAVITY_FILE_TOOLS = frozenset({
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "sed_file",
})


class EnforcementLevel(str, Enum):
    SHADOW = "shadow"
    WARN = "warn"
    ASK = "ask"
    ENFORCE = "enforce"

    @property
    def rank(self) -> int:
        return {"shadow": 0, "warn": 1, "ask": 2, "enforce": 3}[self.value]


class RuleTrigger(str, Enum):
    RUN = "run"
    WRITE = "write"
    TOOL = "tool"
    COMMIT = "commit"
    FINISH = "finish"


class PolicyDecision(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    ASK = "ask"
    DENY = "deny"


@dataclasses.dataclass
class PolicyRule:
    """Declarative policy rule enforceable across CLI hooks, ZeroMCP tools, or ZeroLoop finish gates."""

    rule_id: str
    trigger: RuleTrigger
    level: EnforcementLevel = EnforcementLevel.ENFORCE
    deny: List[str] = dataclasses.field(default_factory=list)
    pattern: Optional[str] = None
    exclude_pattern: Optional[str] = None
    deny_tools: List[str] = dataclasses.field(default_factory=list)
    allow_tools: Optional[List[str]] = None
    deny_access_modes: List[str] = dataclasses.field(default_factory=list)
    required_scopes: List[str] = dataclasses.field(default_factory=list)
    required_roles: List[str] = dataclasses.field(default_factory=list)
    required_groups: List[str] = dataclasses.field(default_factory=list)
    denied_groups: List[str] = dataclasses.field(default_factory=list)
    block_surrogate_egress: bool = False
    require_command: Optional[str] = None
    require_any: List[str] = dataclasses.field(default_factory=list)
    after_paths: List[str] = dataclasses.field(default_factory=list)
    use: Dict[str, str] = dataclasses.field(default_factory=dict)
    say: str = ""
    fix: str = ""
    ok: List[str] = dataclasses.field(default_factory=list)
    bad: List[str] = dataclasses.field(default_factory=list)
    max_level: Optional[EnforcementLevel] = None
    demote_reason: Optional[str] = None
    source: Optional[str] = None
    line: int = 0
    quote: str = ""
    destructiveness: float = 0.7
    blast_radius: float = 0.5
    irreversibility: float = 0.5

    _compiled_pattern: Optional[re.Pattern] = dataclasses.field(default=None, init=False, repr=False, compare=False)
    _compiled_exclude_pattern: Optional[re.Pattern] = dataclasses.field(default=None, init=False, repr=False, compare=False)
    _regex_error: Optional[str] = dataclasses.field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.trigger, str):
            trig_norm = self.trigger.strip().lower()
            if trig_norm == "diff":
                trig_norm = "commit"
            self.trigger = RuleTrigger(trig_norm)
        if isinstance(self.level, str):
            self.level = EnforcementLevel(self.level.strip().lower())
        if isinstance(self.max_level, str):
            self.max_level = EnforcementLevel(self.max_level.strip().lower())
        if self.max_level is not None and self.level.rank > self.max_level.rank:
            self.level = self.max_level
        if self.pattern:
            try:
                self._compiled_pattern = re.compile(self.pattern)
            except re.error as exc:
                self._regex_error = f"invalid pattern regex: {exc}"
        if self.exclude_pattern:
            try:
                self._compiled_exclude_pattern = re.compile(self.exclude_pattern)
            except re.error as exc:
                self._regex_error = f"invalid exclude_pattern regex: {exc}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.rule_id,
            "when": self.trigger.value,
            "level": self.level.value,
            "deny": list(self.deny),
            "pattern": self.pattern,
            "exclude_pattern": self.exclude_pattern,
            "deny_tools": list(self.deny_tools),
            "allow_tools": list(self.allow_tools) if self.allow_tools is not None else None,
            "deny_access_modes": list(self.deny_access_modes),
            "required_scopes": list(self.required_scopes),
            "required_roles": list(self.required_roles),
            "required_groups": list(self.required_groups),
            "denied_groups": list(self.denied_groups),
            "block_surrogate_egress": self.block_surrogate_egress,
            "require": self.require_command,
            "require_any": list(self.require_any),
            "after": list(self.after_paths),
            "use": dict(self.use),
            "say": self.say,
            "fix": self.fix,
            "ok": list(self.ok),
            "bad": list(self.bad),
            "max_level": self.max_level.value if self.max_level else None,
            "demote_reason": self.demote_reason,
            "source": self.source,
            "line": self.line,
            "quote": self.quote,
            "destructiveness": self.destructiveness,
            "blast_radius": self.blast_radius,
            "irreversibility": self.irreversibility,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: Optional[str] = None) -> "PolicyRule":
        rid = str(data.get("id") or data.get("rule_id") or "").strip()
        if not rid:
            raise ValueError("PolicyRule missing required 'id' or 'rule_id'")
        when_raw = data.get("when") or data.get("trigger")
        if not when_raw:
            raise ValueError(f"Rule '{rid}' missing required 'when' / 'trigger'")

        def _as_list(val: Any) -> List[str]:
            if val is None:
                return []
            if isinstance(val, list):
                return [str(x).strip() for x in val if str(x).strip()]
            return [x.strip() for x in str(val).split(",") if x.strip()]

        use_raw = data.get("use") or {}
        use_map: Dict[str, str] = {}
        if isinstance(use_raw, dict):
            use_map = {str(k).strip(): str(v).strip() for k, v in use_raw.items()}
        elif isinstance(use_raw, list):
            for item in use_raw:
                if "=>" in str(item):
                    k, v = str(item).split("=>", 1)
                    use_map[k.strip()] = v.strip()
        elif isinstance(use_raw, str) and "=>" in use_raw:
            k, v = use_raw.split("=>", 1)
            use_map[k.strip()] = v.strip()

        return cls(
            rule_id=rid,
            trigger=RuleTrigger("commit" if str(when_raw).lower() == "diff" else str(when_raw).lower()),
            level=EnforcementLevel(str(data.get("level", "enforce")).lower()),
            deny=_as_list(data.get("deny")),
            pattern=data.get("pattern"),
            exclude_pattern=data.get("exclude_pattern"),
            deny_tools=_as_list(data.get("deny_tools")),
            allow_tools=_as_list(data["allow_tools"]) if "allow_tools" in data and data.get("allow_tools") is not None else None,
            deny_access_modes=_as_list(data.get("deny_access_modes")),
            required_scopes=_as_list(data.get("required_scopes")),
            required_roles=_as_list(data.get("required_roles")),
            required_groups=_as_list(data.get("required_groups")),
            denied_groups=_as_list(data.get("denied_groups")),
            block_surrogate_egress=bool(data.get("block_surrogate_egress", False)),
            require_command=data.get("require") or data.get("require_command"),
            require_any=_as_list(data.get("require_any")),
            after_paths=_as_list(data.get("after") or data.get("after_paths")),
            use=use_map,
            say=str(data.get("say", "")),
            fix=str(data.get("fix", "")),
            ok=[str(x) for x in (data.get("ok") or [])] if isinstance(data.get("ok"), list) else ([str(data["ok"])] if data.get("ok") else []),
            bad=[str(x) for x in (data.get("bad") or [])] if isinstance(data.get("bad"), list) else ([str(data["bad"])] if data.get("bad") else []),
            max_level=EnforcementLevel(str(data["max_level"]).lower()) if data.get("max_level") else None,
            demote_reason=data.get("demote_reason"),
            source=data.get("source") or source,
            line=int(data.get("line", 0) or 0),
            quote=str(data.get("quote", "")),
            destructiveness=float(data.get("destructiveness", 0.7)),
            blast_radius=float(data.get("blast_radius", 0.5)),
            irreversibility=float(data.get("irreversibility", 0.5)),
        )


@dataclasses.dataclass
class EvaluationVerdict:
    decision: PolicyDecision
    allowed: bool
    rule_id: Optional[str] = None
    level: Optional[EnforcementLevel] = None
    reason: str = ""
    fix: str = ""
    risk_score: float = 0.0
    attempt_count: int = 0
    escalated: bool = False
    latency_us: float = 0.0
    rule_quote: str = ""
    matched_rules: List[str] = dataclasses.field(default_factory=list)


class PolicyViolationError(PermissionError):
    """Raised when ZeroGuard blocks an operation at ENFORCE level."""

    def __init__(self, verdict: EvaluationVerdict):
        self.verdict = verdict
        msg = verdict.reason or f"Blocked by ZeroGuard rule '{verdict.rule_id}'"
        if verdict.fix and verdict.fix not in msg:
            msg = f"{msg} fix: {verdict.fix}"
        super().__init__(_truncate_utf8(msg, MAX_REASON_BYTES))


@dataclasses.dataclass
class LintDiagnostic:
    file: str
    line: int
    col: int
    severity: str
    code: str
    message: str
    hint: str = ""
    enforceable: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "hint": self.hint,
        }
        if self.enforceable is not None:
            out["enforceable"] = self.enforceable
        return out


@dataclasses.dataclass
class ApprovalGrant:
    grant_id: str
    kind: str
    target: str
    expires_at: float
    uses_remaining: int
    reason: str = ""
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ApprovalGrant":
        return cls(
            grant_id=str(data["grant_id"]),
            kind=str(data["kind"]),
            target=str(data["target"]),
            expires_at=float(data["expires_at"]),
            uses_remaining=int(data["uses_remaining"]),
            reason=str(data.get("reason", "")),
            created_at=str(data.get("created_at", "")),
        )


@dataclasses.dataclass
class AuditEntry:
    seq: int
    timestamp: str
    session_id: str
    trigger: str
    target_summary: str
    decision: str
    rule_id: Optional[str]
    risk_score: float
    latency_us: float
    prev_hash: str
    entry_hash: str


@dataclasses.dataclass
class ShellSegment:
    program: str
    raw_program: str
    tokens: List[str]
    normalized_tokens: List[str]
    raw_text: str
    is_literal_printer: bool = False


def _truncate_utf8(text: str, max_bytes: int = MAX_REASON_BYTES) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    suffix = "..."
    cutoff = max(0, max_bytes - len(suffix.encode("utf-8")))
    trimmed = encoded[:cutoff].decode("utf-8", errors="ignore").rstrip()
    return trimmed + suffix


def _slugify(heading: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", heading.strip().lower()).strip("-")
    return slug or "unnamed-rule"


def _first_sentence(lines: Sequence[str]) -> str:
    joined = " ".join(ln.strip() for ln in lines if ln.strip())
    if not joined:
        return ""
    m = re.match(r"^(.*?[.!?])(?:\s|$)", joined)
    return (m.group(1) if m else joined)[:180]


def _tokenize_shell(command: str) -> List[Tuple[str, bool]]:
    """
    Lexes shell input into (token, was_quoted) pairs while keeping operators as unquoted tokens.
    """
    tokens: List[Tuple[str, bool]] = []
    buf: List[str] = []
    was_quoted = False
    i = 0
    n = len(command)
    in_single = False
    in_double = False

    def flush() -> None:
        nonlocal buf, was_quoted
        if buf or was_quoted:
            tokens.append(("".join(buf), was_quoted))
            buf = []
            was_quoted = False

    while i < n:
        ch = command[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == "\\" and i + 1 < n and command[i + 1] in ('"', "\\", "$", "`"):
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            else:
                buf.append(ch)
            i += 1
            continue

        if ch == "'":
            in_single = True
            was_quoted = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            was_quoted = True
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(command[i + 1])
            i += 2
            continue

        if ch in (" ", "\t", "\r"):
            flush()
            i += 1
            continue

        if ch in (";", "\n"):
            flush()
            tokens.append((ch, False))
            i += 1
            continue

        if command.startswith("&&", i) or command.startswith("||", i):
            flush()
            tokens.append((command[i:i + 2], False))
            i += 2
            continue

        if ch in ("|", "&", "(", ")", "{", "}"):
            flush()
            tokens.append((ch, False))
            i += 1
            continue

        buf.append(ch)
        i += 1

    flush()
    return tokens


def _extract_subshell_expressions(text: str) -> List[str]:
    """Extracts nested `$(...)` and backtick commands without honoring single-quoted strings."""
    exprs: List[str] = []
    n = len(text)
    i = 0
    in_single = False
    while i < n:
        ch = text[i]
        if ch == "'" and not in_single:
            in_single = True
            i += 1
            continue
        if ch == "'" and in_single:
            in_single = False
            i += 1
            continue
        if not in_single and text.startswith("$(", i):
            depth = 1
            j = i + 2
            sub_single = False
            sub_double = False
            while j < n and depth > 0:
                c = text[j]
                if c == "'" and not sub_double:
                    sub_single = not sub_single
                elif c == '"' and not sub_single:
                    sub_double = not sub_double
                elif not sub_single and not sub_double:
                    if text.startswith("$(", j):
                        depth += 1
                        j += 1
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            inner = text[i + 2:j].strip()
            if inner:
                exprs.append(inner)
            i = j + 1
            continue
        if not in_single and ch == "`":
            j = i + 1
            while j < n and text[j] != "`":
                j += 1
            inner = text[i + 1:j].strip()
            if inner:
                exprs.append(inner)
            i = j + 1
            continue
        i += 1
    return exprs


def _normalize_segment_tokens(program: str, raw_tokens: List[str]) -> List[str]:
    """
    Expands combined short flags (e.g. `-rf` -> `-r`, `-f`; `-nm` -> `-n`, `-m`)
    while skipping expansion for flag option values (`-m "npm install"`).
    """
    out = [program]
    arg_flags = FLAG_WITH_ARG_BY_PROGRAM.get(program, set())
    skip_next = False
    for tok in raw_tokens[1:]:
        if skip_next:
            out.append(tok)
            skip_next = False
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            # Handle attached short option values like `-Cpath` or `-mmsg` safely
            if tok[:2] in arg_flags:
                out.append(tok[:2])
                out.append(tok[2:])
                continue
            if tok[1:].isalpha():
                expanded = [f"-{ch}" for ch in tok[1:]]
                out.extend(expanded)
                if expanded[-1] in arg_flags:
                    skip_next = True
                continue
        out.append(tok)
        if tok in arg_flags:
            skip_next = True
    return out


def extract_shell_segments(command: str, _depth: int = 0) -> List[ShellSegment]:
    """
    Deterministically decomposes a shell command string into executable segments:
    - Splits across `;`, `&&`, `||`, `|`, `&`, and newlines.
    - Strips leading `KEY=val` assignments and `env`/`command`/`nohup` prefixes.
    - Recursively unwraps `sh -c`, `bash -lc`, `zsh -c`, `$(...)`, and backticks.
    - Marks `echo`/`printf` segments so quoted payload strings are not flagged as commands.
    """
    if not command or not command.strip():
        return []
    if _depth > 8:
        # Fail closed on excessive shell nesting depth (never silently ALLOW)
        return [ShellSegment(
            program="__ZEROGUARD_DEPTH_LIMIT__",
            raw_program="__ZEROGUARD_DEPTH_LIMIT__",
            tokens=["__ZEROGUARD_DEPTH_LIMIT__"],
            normalized_tokens=["__ZEROGUARD_DEPTH_LIMIT__"],
            raw_text=command.strip()[:200],
            is_literal_printer=False,
        )]

    segments: List[ShellSegment] = []

    # Extract subshell command substitutions from non-single-quoted regions
    for expr in _extract_subshell_expressions(command):
        segments.extend(extract_shell_segments(expr, _depth + 1))

    tok_pairs = _tokenize_shell(command)
    raw_groups: List[List[Tuple[str, bool]]] = []
    cur: List[Tuple[str, bool]] = []
    for tok, quoted in tok_pairs:
        if not quoted and tok in SHELL_OPERATORS:
            if cur:
                raw_groups.append(cur)
                cur = []
        else:
            cur.append((tok, quoted))
    if cur:
        raw_groups.append(cur)

    for group in raw_groups:
        idx = 0
        # Strip leading VAR=val assignments and prefix wrappers
        while idx < len(group):
            t, quoted = group[idx]
            if not quoted and ENV_ASSIGN_RE.match(t):
                idx += 1
                continue
            base = os.path.basename(t)
            if base in PREFIX_MODIFIERS:
                idx += 1
                if base == "env":
                    env_s_expanded = False

                    def _expand_env_split(split_val: str, tail_pairs: List[Tuple[str, bool]]) -> None:
                        try:
                            _s_quote = False
                            _d_quote = False
                            _esc = False
                            for _ch in split_val:
                                if _esc:
                                    _esc = False
                                elif _s_quote:
                                    if _ch == "'":
                                        _s_quote = False
                                elif _d_quote:
                                    if _ch == "\\":
                                        _esc = True
                                    elif _ch == '"':
                                        _d_quote = False
                                else:
                                    if _ch == "\\":
                                        _esc = True
                                    elif _ch == "'":
                                        _s_quote = True
                                    elif _ch == '"':
                                        _d_quote = True
                            if not split_val.strip() or _s_quote or _d_quote or _esc:
                                raise ValueError("unparseable env -S payload")
                            tail_str = " ".join(
                                f"'{t.replace(chr(39), chr(39)+chr(92)+chr(39)+chr(39))}'" if q else t
                                for t, q in tail_pairs
                            )
                            combined = f"{split_val} {tail_str}".strip()
                            nested_segs = extract_shell_segments(combined, _depth + 1)
                            if not nested_segs:
                                raise ValueError("empty env -S command")
                            segments.extend(nested_segs)
                        except Exception:
                            segments.append(ShellSegment(
                                program="__ZEROGUARD_UNPARSEABLE_ENV_S__",
                                raw_program="__ZEROGUARD_UNPARSEABLE_ENV_S__",
                                tokens=["__ZEROGUARD_UNPARSEABLE_ENV_S__"],
                                normalized_tokens=["__ZEROGUARD_UNPARSEABLE_ENV_S__"],
                                raw_text=split_val[:200],
                                is_literal_printer=False,
                            ))

                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and ENV_ASSIGN_RE.match(nt):
                            idx += 1
                        elif not nq and nt == "--":
                            idx += 1
                            break
                        elif not nq and nt in ("-", "-i", "-0", "-v", "--debug", "--ignore-environment", "--null"):
                            idx += 1
                        elif not nq and nt in ("-u", "--unset", "-C", "--chdir", "-a", "--argv0", "--block-signal", "--default-signal", "--ignore-signal"):
                            idx += 2 if idx + 1 < len(group) else 1
                        elif not nq and (
                            nt.startswith("--unset=")
                            or nt.startswith("--chdir=")
                            or nt.startswith("--argv0=")
                            or nt.startswith("--block-signal=")
                            or nt.startswith("--default-signal=")
                            or nt.startswith("--ignore-signal=")
                        ):
                            idx += 1
                        elif nt in ("-S", "--split-string") or nt.startswith("--split-string="):
                            if nt.startswith("--split-string="):
                                split_val = nt.split("=", 1)[1]
                                tail_pairs = group[idx + 1:]
                            elif idx + 1 < len(group):
                                split_val = group[idx + 1][0]
                                tail_pairs = group[idx + 2:]
                            else:
                                split_val = ""
                                tail_pairs = []
                            _expand_env_split(split_val, tail_pairs)
                            env_s_expanded = True
                            break
                        elif nt.startswith("-") and not nt.startswith("--") and len(nt) >= 2:
                            # Handle attached `-S<payload>` and clustered short flags like `-iS` / `-ivS<payload>` / `-uFOO`
                            flags_part = nt[1:]
                            consumed = False
                            for pos, ch in enumerate(flags_part):
                                if ch == "S":
                                    attached = flags_part[pos + 1:]
                                    if attached:
                                        _expand_env_split(attached, group[idx + 1:])
                                    elif idx + 1 < len(group):
                                        _expand_env_split(group[idx + 1][0], group[idx + 2:])
                                    else:
                                        _expand_env_split("", [])
                                    env_s_expanded = True
                                    consumed = True
                                    break
                                if ch in ("u", "C", "a"):
                                    if pos + 1 < len(flags_part):
                                        idx += 1
                                    else:
                                        idx += 2 if idx + 1 < len(group) else 1
                                    consumed = True
                                    break
                            if env_s_expanded:
                                break
                            if not consumed:
                                idx += 1
                        elif not nq and nt.startswith("--"):
                            # Unknown long option on env: skip so it never masquerades as program
                            idx += 1
                        else:
                            break
                    if env_s_expanded:
                        idx = len(group)
                        break
                elif base == "nice":
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt == "--":
                            idx += 1
                            break
                        elif not nq and nt in ("-n", "--adjustment") and idx + 1 < len(group):
                            idx += 2
                        elif not nq and (nt.startswith("--adjustment=") or nt.startswith("-n")):
                            idx += 1
                        elif not nq and re.fullmatch(r"-[+-]?[0-9]+", nt):
                            idx += 1
                        else:
                            break
                elif base == "command":
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt == "--":
                            idx += 1
                            break
                        elif not nq and re.fullmatch(r"-[pvV]+", nt):
                            idx += 1
                        else:
                            break
                elif base == "exec":
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt == "--":
                            idx += 1
                            break
                        elif not nq and nt == "-a" and idx + 1 < len(group):
                            idx += 2
                        elif not nq and (nt.startswith("-a") or re.fullmatch(r"-[cl]+", nt)):
                            idx += 1
                        else:
                            break
                elif base == "time":
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt == "--":
                            idx += 1
                            break
                        elif not nq and nt in ("-f", "-o", "--format", "--output") and idx + 1 < len(group):
                            idx += 2
                        elif not nq and nt.startswith("-"):
                            idx += 1
                        else:
                            break
                elif base in ("builtin", "nohup", "setsid"):
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt == "--":
                            idx += 1
                            break
                        elif not nq and nt.startswith("-"):
                            idx += 1
                        else:
                            break
                elif base == "sudo":
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt in ("-u", "-g", "-C", "-D", "-p", "-h") and idx + 1 < len(group):
                            idx += 2
                        elif not nq and nt.startswith("-") and nt != "--":
                            idx += 1
                        elif not nq and nt == "--":
                            idx += 1
                            break
                        else:
                            break
                elif base == "timeout":
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt in ("-s", "-k", "--signal", "--kill-after") and idx + 1 < len(group):
                            idx += 2
                        elif not nq and nt.startswith("-"):
                            idx += 1
                        else:
                            # Skip mandatory duration token (e.g., `10`, `30s`)
                            if idx < len(group) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?[smhd]?", group[idx][0]):
                                idx += 1
                            break
                elif base in ("xargs", "stdbuf", "ionice"):
                    while idx < len(group):
                        nt, nq = group[idx]
                        if not nq and nt in ("-I", "-n", "-L", "-P", "-d", "-E") and idx + 1 < len(group):
                            idx += 2
                        elif not nq and nt.startswith("-"):
                            idx += 1
                        else:
                            break
                continue
            break

        if idx >= len(group):
            continue

        cmd_tokens = [t for t, _ in group[idx:]]
        raw_prog = cmd_tokens[0]
        prog = os.path.basename(raw_prog)
        raw_text = " ".join(cmd_tokens)

        # Unwrap nested `eval "..."` / `eval git push --force` dynamically constructed shells
        if prog == "eval" and len(cmd_tokens) >= 2:
            segments.extend(extract_shell_segments(" ".join(cmd_tokens[1:]), _depth + 1))
            continue

        # Unwrap nested `sh -c '...'`, `bash -lc "..."`, `zsh -xc '...'`
        if prog in SHELL_WRAPPERS and len(cmd_tokens) >= 3:
            c_idx: Optional[int] = None
            for i in range(1, len(cmd_tokens) - 1):
                flag_tok = cmd_tokens[i]
                if flag_tok == "-c" or (
                    flag_tok.startswith("-") and not flag_tok.startswith("--") and "c" in flag_tok[1:]
                ):
                    c_idx = i
                    break
            if c_idx is not None and c_idx + 1 < len(cmd_tokens):
                nested = cmd_tokens[c_idx + 1]
                segments.extend(extract_shell_segments(nested, _depth + 1))
                continue

        norm_tokens = _normalize_segment_tokens(prog, cmd_tokens)
        is_literal = prog in LITERAL_ARG_COMMANDS
        segments.append(
            ShellSegment(
                program=prog,
                raw_program=raw_prog,
                tokens=cmd_tokens,
                normalized_tokens=norm_tokens,
                raw_text=raw_text,
                is_literal_printer=is_literal,
            )
        )

    return segments


def _match_positional_globs(spec_pos: List[str], cmd_pos: List[str]) -> bool:
    """Matches positional tokens against spec tokens supporting `*` (0+ tokens) and `prefix*` globs."""
    m, n = len(spec_pos), len(cmd_pos)
    dp = [[False] * (n + 1) for _ in range(m + 1)]
    dp[0][0] = True
    for i in range(1, m + 1):
        if spec_pos[i - 1] == "*":
            dp[i][0] = dp[i - 1][0]
    for i in range(1, m + 1):
        pat = spec_pos[i - 1]
        for j in range(1, n + 1):
            if pat == "*":
                dp[i][j] = dp[i - 1][j] or dp[i][j - 1]
            else:
                dp[i][j] = dp[i - 1][j - 1] and fnmatch.fnmatchcase(cmd_pos[j - 1], pat)
    return dp[m][n]


def match_command_spec(segment: ShellSegment, spec: str) -> Tuple[bool, str, str]:
    """
    Matches a `ShellSegment` against a pattern like:
      - `npm *`
      - `git push --force *`
      - `git push personal-remote *`
      - `rm -rf /`
    Returns `(matched, program, args_str)`.
    """
    spec_tokens = spec.strip().split()
    if not spec_tokens:
        return False, "", ""

    spec_prog = os.path.basename(spec_tokens[0])
    if not fnmatch.fnmatchcase(segment.program, spec_prog) and not fnmatch.fnmatchcase(segment.raw_program, spec_tokens[0]):
        return False, "", ""

    cmd_args = segment.normalized_tokens[1:]
    raw_args = segment.tokens[1:]
    args_str = " ".join(raw_args)

    # Exempt `--help` / `--version` on pure `prog *` wildcard rules
    if spec_tokens[1:] == ["*"] and cmd_args and all(t in ("--help", "-h", "--version", "-V") for t in cmd_args):
        return False, "", ""

    spec_rest = _normalize_segment_tokens(spec_prog, spec_tokens)[1:]
    if not spec_rest:
        return len(cmd_args) == 0, segment.program, args_str

    # Separate required explicit flags from positional/glob tokens so `git push origin main --force`
    # matches `git push --force *` even when `--force` appears after branch arguments.
    required_flags = [t for t in spec_rest if t.startswith("-") and "*" not in t and "?" not in t]
    spec_pos = [t for t in spec_rest if t not in required_flags]

    arg_flags_for_prog = FLAG_WITH_ARG_BY_PROGRAM.get(segment.program, set())
    cmd_flags: List[str] = []
    cmd_pos: List[str] = []
    skip_val = False
    for tok in cmd_args:
        if skip_val:
            cmd_pos.append(tok)
            skip_val = False
            continue
        if tok.startswith("-"):
            cmd_flags.append(tok)
            if tok in arg_flags_for_prog:
                skip_val = True
        else:
            cmd_pos.append(tok)

    for req_flag in required_flags:
        if req_flag not in cmd_flags:
            return False, "", ""

    if not spec_pos:
        return True, segment.program, args_str

    # If positional spec matches full cmd_pos OR spec matches raw cmd_args directly
    if _match_positional_globs(spec_pos, cmd_pos) or _match_positional_globs(spec_rest, cmd_args):
        return True, segment.program, args_str

    return False, "", ""


def _strip_echo_quoted_strings(segment: ShellSegment) -> str:
    if segment.is_literal_printer:
        return segment.program
    return segment.raw_text


def _render_template(template: str, program: str, args_str: str) -> str:
    rendered = template.replace("{{program}}", program).replace("{{args}}", args_str)
    return re.sub(r"\s{2,}", " ", rendered).strip()


def _parse_block_entries(body_lines: Sequence[str]) -> Dict[str, Any]:
    """Parses line-oriented `key: value` rule block syntax (with repeated keys, `- item`, and `|`)."""
    data: Dict[str, Any] = {}
    multi_keys = {"ok", "bad", "deny", "after", "deny_tools", "use", "require_any"}
    current_key: Optional[str] = None
    in_scalar = False
    scalar_lines: List[str] = []

    def finish_scalar() -> None:
        nonlocal in_scalar, scalar_lines, current_key
        if not in_scalar or current_key is None:
            return
        while scalar_lines and not scalar_lines[-1].strip():
            scalar_lines.pop()
        non_blank = [ln for ln in scalar_lines if ln.strip()]
        indent = min((len(ln) - len(ln.lstrip(" ")) for ln in non_blank), default=0)
        val = "\n".join(ln[indent:] if len(ln) >= indent else "" for ln in scalar_lines)
        if current_key in multi_keys:
            data.setdefault(current_key, []).append(val)
        else:
            data[current_key] = val
        in_scalar = False
        scalar_lines = []

    for raw in body_lines:
        if in_scalar:
            if not raw.strip() or raw.startswith(" "):
                scalar_lines.append(raw)
                continue
            finish_scalar()

        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("- ") and current_key is not None:
            item_val = stripped[2:].strip()
            if current_key in multi_keys:
                if not isinstance(data.get(current_key), list):
                    prev = data.get(current_key)
                    data[current_key] = [prev] if prev else []
                data[current_key].append(item_val)
            else:
                data[current_key] = item_val
            continue

        m = RULE_KEY_RE.match(raw)
        if not m:
            raise ValueError(f"Invalid rule block line: {raw!r}")
        key = m.group(1)
        val = (m.group(2) or "").strip()
        current_key = key

        if val == "|":
            in_scalar = True
            scalar_lines = []
            continue

        if key in multi_keys:
            lst = data.setdefault(key, [])
            if not isinstance(lst, list):
                lst = [lst] if lst else []
                data[key] = lst
            if val:
                lst.append(val)
        else:
            data[key] = val

    finish_scalar()
    return data


def parse_markdown_rules(text: str, source_path: str = "<memory>") -> Tuple[List[PolicyRule], List[LintDiagnostic]]:
    """
    Extracts fenced ```` ```rule ```` blocks from markdown guidance files while ignoring
    frontmatter, HTML comments, and nested outer examples (```` ````markdown ````).
    """
    lines = text.splitlines()
    rules: List[PolicyRule] = []
    diags: List[LintDiagnostic] = []

    idx = 0
    if lines and lines[0].strip() == "---":
        idx = 1
        while idx < len(lines) and lines[idx].strip() != "---":
            idx += 1
        idx += 1

    in_comment = False
    current_heading = ""
    section_prose: List[str] = []

    while idx < len(lines):
        line = lines[idx]
        line_no = idx + 1
        stripped = line.lstrip()

        if in_comment:
            if "-->" in line:
                in_comment = False
            idx += 1
            continue

        if stripped.startswith("<!--"):
            if "-->" not in stripped[4:]:
                in_comment = True
            idx += 1
            continue

        bad_indent = BAD_INDENT_FENCE_RE.match(line)
        if bad_indent:
            diags.append(
                LintDiagnostic(
                    file=source_path,
                    line=line_no,
                    col=1,
                    severity="error",
                    code="E001",
                    message=f"Fenced `{bad_indent.group(3)}` block indented >=4 spaces is hidden from markdown parsers.",
                    hint="Reduce indentation to <=3 spaces.",
                )
            )
            idx += 1
            continue

        fence_m = FENCE_OPEN_RE.match(line)
        if fence_m:
            indent_str, fence_tok, info_raw = fence_m.group(1), fence_m.group(2), fence_m.group(3).strip()
            fence_char = fence_tok[0]
            fence_len = len(fence_tok)

            # Inline triple backticks on a prose line (` ```rule``` `) do not open a fence
            if fence_char == "`" and "`" in info_raw:
                section_prose.append(line)
                idx += 1
                continue

            body_lines: List[str] = []
            j = idx + 1
            while j < len(lines):
                cand = lines[j].rstrip()
                cand_s = cand.lstrip()
                if (
                    len(cand) - len(cand_s) <= 3
                    and cand_s.startswith(fence_char * fence_len)
                    and not cand_s.strip(fence_char)
                ):
                    break
                raw_body = lines[j]
                if indent_str and raw_body.startswith(indent_str):
                    raw_body = raw_body[len(indent_str):]
                body_lines.append(raw_body)
                j += 1

            first_word = info_raw.split()[0] if info_raw else ""
            if first_word == "rule":
                try:
                    parsed = _parse_block_entries(body_lines)
                    if "id" not in parsed:
                        parsed["id"] = _slugify(current_heading) if current_heading else f"rule-line-{line_no}"
                    parsed.setdefault("quote", _first_sentence(section_prose))
                    parsed["line"] = line_no
                    rule = PolicyRule.from_dict(parsed, source=source_path)
                    if rule._regex_error:
                        diags.append(
                            LintDiagnostic(
                                file=source_path,
                                line=line_no,
                                col=1,
                                severity="error",
                                code="E001",
                                message=f"Rule '{rule.rule_id}': {rule._regex_error}",
                            )
                        )
                    else:
                        rules.append(rule)
                except Exception as exc:
                    diags.append(
                        LintDiagnostic(
                            file=source_path,
                            line=line_no,
                            col=1,
                            severity="error",
                            code="E001",
                            message=f"Failed to parse rule block: {exc}",
                        )
                    )
            idx = j + 1
            continue

        heading_m = ATX_HEADING_RE.match(line)
        if heading_m:
            current_heading = (heading_m.group(2) or "").strip()
            section_prose = []
            idx += 1
            continue

        if stripped:
            section_prose.append(line)
        idx += 1

    return rules, diags


def load_policy_file(path: os.PathLike[str] | str) -> Tuple[List[PolicyRule], List[LintDiagnostic]]:
    """Loads rules from either a `.json` policy manifest or a `.md` guidance file."""
    p = Path(path)
    if not p.exists():
        return [], [
            LintDiagnostic(
                file=str(p),
                line=1,
                col=1,
                severity="error",
                code="E001",
                message=f"Policy file does not exist: {p}",
            )
        ]

    raw_text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return [], [
                LintDiagnostic(
                    file=str(p),
                    line=exc.lineno,
                    col=exc.colno,
                    severity="error",
                    code="E001",
                    message=f"Invalid policy JSON: {exc.msg}",
                )
            ]
        raw_rules = payload.get("rules", []) if isinstance(payload, dict) else payload
        if not isinstance(raw_rules, list):
            return [], [
                LintDiagnostic(
                    file=str(p),
                    line=1,
                    col=1,
                    severity="error",
                    code="E001",
                    message="JSON policy must contain a list under 'rules' or a top-level list.",
                )
            ]
        rules: List[PolicyRule] = []
        diags: List[LintDiagnostic] = []
        for idx, item in enumerate(raw_rules):
            try:
                r = PolicyRule.from_dict(item, source=str(p))
                if r._regex_error:
                    diags.append(
                        LintDiagnostic(
                            file=str(p),
                            line=1,
                            col=1,
                            severity="error",
                            code="E001",
                            message=f"Rule '{r.rule_id}': {r._regex_error}",
                        )
                    )
                else:
                    rules.append(r)
            except Exception as exc:
                diags.append(
                    LintDiagnostic(
                        file=str(p),
                        line=1,
                        col=1,
                        severity="error",
                        code="E001",
                        message=f"Rule entry #{idx} invalid: {exc}",
                    )
                )
        return rules, diags

    return parse_markdown_rules(raw_text, source_path=str(p))


class PlanCache:
    """
    Compiled policy cache (`plan.cache.json`) avoiding markdown parsing on hot hook paths.
    Keys each source file by `(path, realpath, mtime_ns, size)` so symlink mode switches
    (such as `.agents/AGENTS.md` profile swaps) invalidate deterministically.
    """

    def __init__(self, cache_path: Path):
        self.cache_path = cache_path

    @staticmethod
    def _fingerprint(paths: Sequence[Path]) -> List[Dict[str, Any]]:
        fps: List[Dict[str, Any]] = []
        for p in sorted({Path(x) for x in paths}, key=lambda x: str(x)):
            if not p.exists():
                continue
            st = p.stat()
            fps.append({
                "path": str(p),
                "realpath": os.path.realpath(p),
                "mtime_ns": int(st.st_mtime_ns),
                "size": int(st.st_size),
            })
        return fps

    def load_or_compile(self, source_paths: Sequence[Path], *, allow_write: bool = True) -> List[PolicyRule]:
        existing = [Path(p) for p in source_paths if Path(p).exists()]
        fps = self._fingerprint(existing)
        if self.cache_path.exists():
            try:
                cached = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if cached.get("version") == 1 and cached.get("sources") == fps:
                    return [PolicyRule.from_dict(r) for r in cached.get("rules", [])]
            except Exception:
                pass

        compiled: List[PolicyRule] = []
        seen_ids: Set[str] = set()
        for src in existing:
            rules, _ = load_policy_file(src)
            for r in rules:
                if r.rule_id not in seen_ids:
                    seen_ids.add(r.rule_id)
                    compiled.append(r)

        if allow_write:
            try:
                self.cache_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.cache_path.with_suffix(".tmp")
                payload = {
                    "version": 1,
                    "sources": fps,
                    "rules": [r.to_dict() for r in compiled],
                }
                tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                os.replace(tmp, self.cache_path)
            except Exception:
                pass

        return compiled


def _risk_score_for_rule(rule: PolicyRule, attempt_count: int = 1) -> float:
    novelty = min(1.0, 0.20 + 0.15 * max(0, attempt_count - 1))
    score = (
        0.35 * rule.destructiveness
        + 0.25 * rule.blast_radius
        + 0.20 * novelty
        + 0.20 * rule.irreversibility
    )
    return round(min(1.0, max(0.0, score)), 3)


def _contains_surrogate_tokens(obj: Any, _depth: int = 0) -> bool:
    if _depth > 24 or obj is None:
        return False
    if isinstance(obj, str):
        return bool(SURROGATE_TOKEN_RE.search(obj))
    if isinstance(obj, dict):
        return any(
            (isinstance(k, str) and bool(SURROGATE_TOKEN_RE.search(k)))
            or _contains_surrogate_tokens(v, _depth + 1)
            for k, v in obj.items()
        )
    if isinstance(obj, (list, tuple)):
        return any(_contains_surrogate_tokens(item, _depth + 1) for item in obj)
    return False


def _expand_tilde(path_str: str, home: str) -> str:
    norm = path_str.replace("\\", "/")
    home_clean = home.rstrip("/")
    if norm == "~":
        return home_clean
    if norm.startswith("~/"):
        return f"{home_clean}/{norm[2:]}"
    return norm


def _match_path_glob(path_str: str, glob_pat: str, workspace_root: Optional[Path] = None) -> bool:
    home = os.path.expanduser("~").replace("\\", "/")
    norm_path = path_str.replace("\\", "/")
    expanded_path = _expand_tilde(norm_path, home)
    collapsed_path = os.path.normpath(expanded_path).replace("\\", "/")

    candidates = [norm_path, expanded_path, collapsed_path]
    if norm_path.startswith("./"):
        candidates.append(norm_path[2:])
    if os.path.isabs(expanded_path):
        try:
            candidates.append(os.path.realpath(expanded_path).replace("\\", "/"))
        except Exception:
            pass

    if workspace_root is not None:
        try:
            real_ws = os.path.realpath(workspace_root)
            if os.path.isabs(expanded_path):
                abs_target = os.path.abspath(expanded_path)
                real_target = os.path.realpath(expanded_path)
            else:
                abs_target = os.path.abspath(os.path.join(os.path.abspath(workspace_root), expanded_path))
                real_target = os.path.realpath(os.path.join(real_ws, expanded_path))
            for base_a, base_b in (
                (abs_target, os.path.abspath(workspace_root)),
                (real_target, real_ws),
            ):
                rel = os.path.relpath(base_a, base_b).replace("\\", "/")
                if not rel.startswith(".."):
                    candidates.append(rel)
        except Exception:
            pass

    expanded_glob = _expand_tilde(glob_pat, home)
    seen = set()
    for cand in candidates:
        if cand in seen:
            continue
        seen.add(cand)
        if fnmatch.fnmatchcase(cand, expanded_glob):
            return True
        if expanded_glob.endswith("/**"):
            prefix = expanded_glob[:-3]
            if cand == prefix or cand.startswith(prefix + "/"):
                return True
        if "/" not in expanded_glob and fnmatch.fnmatchcase(os.path.basename(cand), expanded_glob):
            return True
    return False


class ZeroGuardEngine:
    """
    Deterministic sub-millisecond policy firewall & runtime compliance engine.
    Executes with zero external runtime dependencies and volatile RAM audit logging.
    """

    def __init__(
        self,
        rules: Optional[Sequence[PolicyRule]] = None,
        workspace_root: Optional[os.PathLike[str] | str] = None,
        approvals_path: Optional[os.PathLike[str] | str] = None,
        zero_disk_leakage: bool = True,
    ):
        self.workspace_root = Path(workspace_root).resolve() if workspace_root else None
        self.approvals_path = Path(approvals_path) if approvals_path else None
        self.zero_disk_leakage = zero_disk_leakage
        self._lock = threading.RLock()
        self._rules: List[PolicyRule] = []
        self._rules_by_trigger: Dict[RuleTrigger, List[PolicyRule]] = {t: [] for t in RuleTrigger}
        self._denial_counts: Dict[Tuple[str, str, str], int] = {}
        self._approvals: List[ApprovalGrant] = []
        self._audit_log: collections.deque[AuditEntry] = collections.deque(maxlen=MAX_AUDIT_ENTRIES)
        self._audit_seq = 0
        self._last_audit_hash = "0" * 64
        self._total_evaluations = 0
        self._total_blocked = 0
        self._total_warned = 0
        self._total_asked = 0

        if rules:
            for r in rules:
                self.add_rule(r)
        if self.approvals_path and self.approvals_path.exists():
            self._load_approvals()

    @classmethod
    def from_sources(
        cls,
        source_paths: Sequence[os.PathLike[str] | str],
        workspace_root: Optional[os.PathLike[str] | str] = None,
        state_dir: Optional[os.PathLike[str] | str] = None,
        allow_cache_write: bool = True,
    ) -> "ZeroGuardEngine":
        paths = [Path(p) for p in source_paths]
        if state_dir:
            sdir = Path(state_dir)
            cache = PlanCache(sdir / "plan.cache.json")
            rules = cache.load_or_compile(paths, allow_write=allow_cache_write)
            approvals_path = sdir / "approvals.json"
            return cls(
                rules=rules,
                workspace_root=workspace_root,
                approvals_path=approvals_path,
                zero_disk_leakage=False,
            )
        rules = []
        for p in paths:
            if p.exists():
                loaded, _ = load_policy_file(p)
                rules.extend(loaded)
        return cls(rules=rules, workspace_root=workspace_root)

    @property
    def rules(self) -> List[PolicyRule]:
        with self._lock:
            return list(self._rules)

    def add_rule(self, rule: PolicyRule) -> "ZeroGuardEngine":
        with self._lock:
            self._rules = [r for r in self._rules if r.rule_id != rule.rule_id]
            self._rules.append(rule)
            self._rebuild_index()
        return self

    def _rebuild_index(self) -> None:
        buckets: Dict[RuleTrigger, List[PolicyRule]] = {t: [] for t in RuleTrigger}
        for r in self._rules:
            buckets[r.trigger].append(r)
        self._rules_by_trigger = buckets

    def _record_audit(
        self,
        session_id: str,
        trigger: str,
        target_summary: str,
        decision: PolicyDecision,
        rule_id: Optional[str],
        risk_score: float,
        latency_us: float,
    ) -> None:
        # Never store unbounded strings or raw secret literals in audit logs
        safe_target = _truncate_utf8(SURROGATE_TOKEN_RE.sub("[SURROGATE]", target_summary), 160)
        self._audit_seq += 1
        ts = datetime.now(timezone.utc).isoformat()
        payload = f"{self._audit_seq}|{ts}|{session_id}|{trigger}|{safe_target}|{decision.value}|{rule_id or ''}|{risk_score}|{self._last_audit_hash}"
        entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        entry = AuditEntry(
            seq=self._audit_seq,
            timestamp=ts,
            session_id=session_id,
            trigger=trigger,
            target_summary=safe_target,
            decision=decision.value,
            rule_id=rule_id,
            risk_score=risk_score,
            latency_us=round(latency_us, 2),
            prev_hash=self._last_audit_hash,
            entry_hash=entry_hash,
        )
        self._last_audit_hash = entry_hash
        self._audit_log.append(entry)

    def verify_audit_chain(self) -> bool:
        with self._lock:
            if not self._audit_log:
                return True
            prev = self._audit_log[0].prev_hash
            for entry in self._audit_log:
                if entry.prev_hash != prev:
                    return False
                payload = (
                    f"{entry.seq}|{entry.timestamp}|{entry.session_id}|{entry.trigger}|"
                    f"{entry.target_summary}|{entry.decision}|{entry.rule_id or ''}|{entry.risk_score}|{entry.prev_hash}"
                )
                expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                if expected != entry.entry_hash:
                    return False
                prev = entry.entry_hash
            return True

    def get_audit_receipt(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total_evaluations": self._total_evaluations,
                "blocked": self._total_blocked,
                "warned": self._total_warned,
                "asked": self._total_asked,
                "chain_length": len(self._audit_log),
                "chain_verified": self.verify_audit_chain(),
                "last_hash": self._last_audit_hash,
            }

    def _load_approvals(self) -> None:
        if not self.approvals_path or not self.approvals_path.exists():
            return
        try:
            raw = json.loads(self.approvals_path.read_text(encoding="utf-8"))
            now = time.time()
            self._approvals = [
                ApprovalGrant.from_dict(g)
                for g in raw
                if float(g.get("expires_at", 0)) > now and int(g.get("uses_remaining", 0)) > 0
            ]
        except Exception:
            self._approvals = []

    def _save_approvals(self) -> None:
        if not self.approvals_path or self.zero_disk_leakage:
            return
        try:
            self.approvals_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.approvals_path.with_suffix(".tmp")
            tmp.write_text(json.dumps([g.to_dict() for g in self._approvals], indent=2), encoding="utf-8")
            os.replace(tmp, self.approvals_path)
        except Exception:
            pass

    def approve(
        self,
        kind: str,
        target: str,
        ttl_seconds: int = 120,
        uses: int = 1,
        reason: str = "",
    ) -> ApprovalGrant:
        """Grants a scoped, TTL-bounded one-time override for a command, write path, or tool call."""
        with self._lock:
            grant = ApprovalGrant(
                grant_id=f"apr_{uuid.uuid4().hex[:10]}",
                kind=kind.lower().strip(),
                target=target.strip(),
                expires_at=time.time() + max(1, ttl_seconds),
                uses_remaining=max(1, uses),
                reason=reason,
                created_at=datetime.now(timezone.utc).isoformat(),
            )
            self._approvals.append(grant)
            self._save_approvals()
            return grant

    def list_approvals(self) -> List[ApprovalGrant]:
        with self._lock:
            now = time.time()
            self._approvals = [g for g in self._approvals if g.expires_at > now and g.uses_remaining > 0]
            return list(self._approvals)

    def clear_approvals(self) -> None:
        with self._lock:
            self._approvals.clear()
            self._save_approvals()

    def _consume_approval(self, kind: str, target: str) -> Optional[ApprovalGrant]:
        now = time.time()
        norm_target = target.strip()
        self._approvals = [g for g in self._approvals if g.expires_at > now and g.uses_remaining > 0]
        for g in self._approvals:
            if g.kind != kind:
                continue
            if g.target == norm_target or fnmatch.fnmatchcase(norm_target, g.target):
                g.uses_remaining -= 1
                self._approvals = [x for x in self._approvals if x.uses_remaining > 0]
                self._save_approvals()
                return g
        return None

    def _format_rule_feedback(
        self,
        rule: PolicyRule,
        program: str,
        args_str: str,
        attempt_count: int,
        escalated: bool,
    ) -> Tuple[str, str]:
        fix_str = ""
        if program and program in rule.use:
            fix_str = _render_template(rule.use[program], program, args_str)
        elif rule.fix:
            fix_str = _render_template(rule.fix, program, args_str)

        parts: List[str] = []
        if escalated:
            parts.append(f"Blocked again (attempt #{attempt_count}). Do not retry the same action.")
        base_say = _render_template(rule.say, program, args_str) if rule.say else f"Matched rule '{rule.rule_id}'."
        parts.append(f"[{rule.rule_id}] {base_say}")
        if rule.quote:
            parts.append(f"Guidance: \"{rule.quote}\"")
        if fix_str:
            parts.append(f"fix: {fix_str}")
        return _truncate_utf8(" ".join(parts), MAX_REASON_BYTES), fix_str

    def _finalize_verdict(
        self,
        *,
        t0: float,
        session_id: str,
        trigger: str,
        target_summary: str,
        matched: List[Tuple[PolicyRule, str, str]],
        check_approval_kind: Optional[str] = None,
    ) -> EvaluationVerdict:
        if not matched:
            lat_us = (time.perf_counter() - t0) * 1_000_000.0
            self._total_evaluations += 1
            self._record_audit(session_id, trigger, target_summary, PolicyDecision.ALLOW, None, 0.0, lat_us)
            return EvaluationVerdict(decision=PolicyDecision.ALLOW, allowed=True, latency_us=round(lat_us, 2))

        # Highest severity rule wins (`ENFORCE > ASK > WARN > SHADOW`)
        matched.sort(key=lambda item: item[0].level.rank, reverse=True)
        top_rule, prog, args_str = matched[0]
        matched_ids = [r.rule_id for r, _, _ in matched]

        if check_approval_kind and top_rule.level in (EnforcementLevel.ENFORCE, EnforcementLevel.ASK):
            if self._consume_approval(check_approval_kind, target_summary) is not None:
                lat_us = (time.perf_counter() - t0) * 1_000_000.0
                self._total_evaluations += 1
                self._record_audit(session_id, trigger, target_summary, PolicyDecision.ALLOW, f"approved:{top_rule.rule_id}", 0.1, lat_us)
                return EvaluationVerdict(
                    decision=PolicyDecision.ALLOW,
                    allowed=True,
                    rule_id=top_rule.rule_id,
                    level=top_rule.level,
                    reason=f"Allowed via one-time approval for rule '{top_rule.rule_id}'.",
                    latency_us=round(lat_us, 2),
                    matched_rules=matched_ids,
                )

        decision_map = {
            EnforcementLevel.SHADOW: PolicyDecision.ALLOW,
            EnforcementLevel.WARN: PolicyDecision.WARN,
            EnforcementLevel.ASK: PolicyDecision.ASK,
            EnforcementLevel.ENFORCE: PolicyDecision.DENY,
        }
        decision = decision_map[top_rule.level]
        allowed = top_rule.level in (EnforcementLevel.SHADOW, EnforcementLevel.WARN)

        attempt_count = 0
        escalated = False
        if decision in (PolicyDecision.DENY, PolicyDecision.ASK):
            key = (session_id, top_rule.rule_id, target_summary.strip()[:120])
            attempt_count = self._denial_counts.get(key, 0) + 1
            self._denial_counts[key] = attempt_count
            escalated = attempt_count >= 2

        reason, fix_str = self._format_rule_feedback(top_rule, prog, args_str, attempt_count, escalated)
        risk = _risk_score_for_rule(top_rule, attempt_count=max(1, attempt_count))
        lat_us = (time.perf_counter() - t0) * 1_000_000.0

        self._total_evaluations += 1
        if decision == PolicyDecision.DENY:
            self._total_blocked += 1
        elif decision == PolicyDecision.ASK:
            self._total_asked += 1
        elif decision == PolicyDecision.WARN:
            self._total_warned += 1

        self._record_audit(session_id, trigger, target_summary, decision, top_rule.rule_id, risk, lat_us)
        return EvaluationVerdict(
            decision=decision,
            allowed=allowed,
            rule_id=top_rule.rule_id,
            level=top_rule.level,
            reason=reason,
            fix=fix_str,
            risk_score=risk,
            attempt_count=attempt_count,
            escalated=escalated,
            latency_us=round(lat_us, 2),
            rule_quote=top_rule.quote,
            matched_rules=matched_ids,
        )

    def evaluate_command(
        self,
        command: str,
        session_id: Optional[str] = None,
        cwd: Optional[str] = None,
    ) -> EvaluationVerdict:
        t0 = time.perf_counter()
        sid = session_id or "__default__"
        with self._lock:
            run_rules = self._rules_by_trigger.get(RuleTrigger.RUN, [])
            if not run_rules or not command.strip():
                lat_us = (time.perf_counter() - t0) * 1_000_000.0
                self._total_evaluations += 1
                self._record_audit(sid, "run", command, PolicyDecision.ALLOW, None, 0.0, lat_us)
                return EvaluationVerdict(decision=PolicyDecision.ALLOW, allowed=True, latency_us=round(lat_us, 2))

            segments = extract_shell_segments(command)
            if any(seg.program in ("__ZEROGUARD_DEPTH_LIMIT__", "__ZEROGUARD_UNPARSEABLE_ENV_S__") for seg in segments):
                is_env_s = any(seg.program == "__ZEROGUARD_UNPARSEABLE_ENV_S__" for seg in segments)
                lat_us = (time.perf_counter() - t0) * 1_000_000.0
                self._total_evaluations += 1
                self._total_blocked += 1
                msg = (
                    "Unparseable or empty `env -S`/`--split-string` payload (fail-closed)."
                    if is_env_s
                    else "Shell command nesting depth limit (>8) exceeded (fail-closed)."
                )
                rid = "zeroguard-unparseable-env-s" if is_env_s else "zeroguard-depth-limit"
                self._record_audit(sid, "run", command, PolicyDecision.DENY, rid, 1.0, lat_us)
                return EvaluationVerdict(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    rule_id=rid,
                    reason=msg,
                    risk_score=1.0,
                    latency_us=round(lat_us, 2),
                )
            matched: List[Tuple[PolicyRule, str, str]] = []

            for rule in run_rules:
                if rule._compiled_exclude_pattern and rule._compiled_exclude_pattern.search(command):
                    continue
                rule_hit: Optional[Tuple[str, str]] = None
                for seg in segments:
                    for spec in rule.deny:
                        ok_match, prog, args_str = match_command_spec(seg, spec)
                        if ok_match:
                            rule_hit = (prog, args_str)
                            break
                    if rule_hit:
                        break
                    if rule._compiled_pattern is not None:
                        target_txt = _strip_echo_quoted_strings(seg)
                        if rule._compiled_pattern.search(target_txt):
                            rule_hit = (seg.program, " ".join(seg.tokens[1:]))
                            break
                if rule_hit is None and rule._compiled_pattern is not None and not segments:
                    if rule._compiled_pattern.search(command):
                        rule_hit = ("", command)
                if rule_hit is not None:
                    matched.append((rule, rule_hit[0], rule_hit[1]))

            return self._finalize_verdict(
                t0=t0,
                session_id=sid,
                trigger="run",
                target_summary=command,
                matched=matched,
                check_approval_kind="run",
            )

    def evaluate_write(
        self,
        path: str,
        content: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> EvaluationVerdict:
        t0 = time.perf_counter()
        sid = session_id or "__default__"
        with self._lock:
            write_rules = self._rules_by_trigger.get(RuleTrigger.WRITE, [])
            matched: List[Tuple[PolicyRule, str, str]] = []
            for rule in write_rules:
                if rule._compiled_exclude_pattern and rule._compiled_exclude_pattern.search(path):
                    continue
                hit = any(_match_path_glob(path, pat, self.workspace_root) for pat in rule.deny)
                if not hit and rule._compiled_pattern is not None:
                    if rule._compiled_pattern.search(path) or (content and rule._compiled_pattern.search(content)):
                        hit = True
                if hit:
                    matched.append((rule, "write", path))

            return self._finalize_verdict(
                t0=t0,
                session_id=sid,
                trigger="write",
                target_summary=path,
                matched=matched,
                check_approval_kind="write",
            )

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
        has_surrogate_tokens: Optional[bool] = None,
        access_mode: Optional[str] = None,
    ) -> EvaluationVerdict:
        t0 = time.perf_counter()
        sid = session_id or "__default__"
        args = arguments or {}
        with self._lock:
            tool_rules = self._rules_by_trigger.get(RuleTrigger.TOOL, [])
            if not tool_rules:
                lat_us = (time.perf_counter() - t0) * 1_000_000.0
                self._total_evaluations += 1
                self._record_audit(sid, "tool", tool_name, PolicyDecision.ALLOW, None, 0.0, lat_us)
                return EvaluationVerdict(decision=PolicyDecision.ALLOW, allowed=True, latency_us=round(lat_us, 2))

            surrogate_present: Optional[bool] = has_surrogate_tokens
            serialized_args: Optional[str] = None
            matched: List[Tuple[PolicyRule, str, str]] = []
            mode_norm = access_mode.strip().upper() if isinstance(access_mode, str) and access_mode.strip() else None

            for rule in tool_rules:
                # Default-deny allow_tools (None = unset; [] = deny ALL)
                if rule.allow_tools is not None:
                    if not any(fnmatch.fnmatchcase(tool_name, pat) for pat in rule.allow_tools):
                        matched.append((rule, tool_name, "ALLOWLIST_DENIED"))
                        continue

                # deny_access_modes check
                if rule.deny_access_modes and mode_norm:
                    denied_modes = {m.strip().upper() for m in rule.deny_access_modes if isinstance(m, str)}
                    if mode_norm in denied_modes:
                        matched.append((rule, tool_name, "ACCESS_MODE_DENIED"))
                        continue

                tool_patterns = rule.deny_tools or rule.deny
                name_hit = (not tool_patterns) or any(fnmatch.fnmatchcase(tool_name, pat) for pat in tool_patterns)
                if not name_hit:
                    continue

                rule_triggered = False
                if rule.block_surrogate_egress:
                    if surrogate_present is None:
                        surrogate_present = _contains_surrogate_tokens(args)
                    if surrogate_present:
                        rule_triggered = True
                elif rule._compiled_pattern is not None:
                    if serialized_args is None:
                        serialized_args = json.dumps(args, sort_keys=True, default=str)
                    if rule._compiled_pattern.search(serialized_args):
                        rule_triggered = True
                elif tool_patterns:
                    rule_triggered = True

                if rule_triggered:
                    matched.append((rule, tool_name, ""))

            return self._finalize_verdict(
                t0=t0,
                session_id=sid,
                trigger="tool",
                target_summary=tool_name,
                matched=matched,
                check_approval_kind="tool",
            )

    def evaluate_diff(self, diff_lines: Iterable[str], path: str = "", session_id: Optional[str] = None) -> EvaluationVerdict:
        t0 = time.perf_counter()
        sid = session_id or "__default__"
        with self._lock:
            commit_rules = self._rules_by_trigger.get(RuleTrigger.COMMIT, [])
            matched: List[Tuple[PolicyRule, str, str]] = []
            for rule in commit_rules:
                if rule.after_paths and path and not any(_match_path_glob(path, pat, self.workspace_root) for pat in rule.after_paths):
                    continue
                if rule._compiled_pattern is not None:
                    for ln in diff_lines:
                        if rule._compiled_pattern.search(ln):
                            matched.append((rule, "commit", path or ln[:80]))
                            break
            return self._finalize_verdict(
                t0=t0,
                session_id=sid,
                trigger="commit",
                target_summary=path or "diff",
                matched=matched,
            )

    def filter_allowed_tools(self, tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Pre-filters tool catalogs before HyperGate BM25 pruning, excluding tools
        unconditionally denied by `when: tool` + `level: enforce` rules (including
        explicit `allow_tools` allowlists where `[]` denies all tools).
        """
        with self._lock:
            tool_rules = self._rules_by_trigger.get(RuleTrigger.TOOL, [])
            hard_deny_patterns: List[str] = []
            hard_allowlists: List[List[str]] = []
            for rule in tool_rules:
                if (
                    rule.level == EnforcementLevel.ENFORCE
                    and not rule.block_surrogate_egress
                    and rule._compiled_pattern is None
                ):
                    if rule.allow_tools is not None:
                        hard_allowlists.append(list(rule.allow_tools))
                    hard_deny_patterns.extend(rule.deny_tools or rule.deny)

            if not hard_deny_patterns and not hard_allowlists:
                return tools

            filtered: List[Dict[str, Any]] = []
            for tool in tools:
                name = tool.get("name") or tool.get("function", {}).get("name") or ""
                if any(fnmatch.fnmatchcase(name, pat) for pat in hard_deny_patterns):
                    continue
                if any(not any(fnmatch.fnmatchcase(name, pat) for pat in al) for al in hard_allowlists):
                    continue
                filtered.append(tool)
            return filtered

    def check_finish_freshness(
        self,
        session_id: Optional[str],
        edited_paths: Sequence[Tuple[int, str]],
        passed_commands: Sequence[Tuple[int, str]],
    ) -> EvaluationVerdict:
        """
        Verifies `when: finish` freshness: if a file matching `after_paths` was edited
        at sequence `E`, at least one `require_command` pass must have sequence `P > E`.
        """
        t0 = time.perf_counter()
        sid = session_id or "__default__"
        with self._lock:
            finish_rules = self._rules_by_trigger.get(RuleTrigger.FINISH, [])
            matched: List[Tuple[PolicyRule, str, str]] = []
            for rule in finish_rules:
                req_cmds = (
                    ([rule.require_command] if rule.require_command else [])
                    + [c for c in rule.require_any if c]
                )
                if not req_cmds:
                    continue
                relevant_edits = [
                    seq for seq, p in edited_paths
                    if not rule.after_paths or any(_match_path_glob(p, pat, self.workspace_root) for pat in rule.after_paths)
                ]
                if not relevant_edits:
                    continue
                last_edit_seq = max(relevant_edits)
                req_specs = []
                for rc in req_cmds:
                    rtoks = rc.strip().split()
                    if rtoks:
                        req_specs.append((rc, os.path.basename(rtoks[0]), rtoks[1:]))
                last_pass_seq = -1
                for p_seq, cmd in passed_commands:
                    if any(rc in cmd for rc, _, _ in req_specs):
                        last_pass_seq = max(last_pass_seq, p_seq)
                        continue
                    segs = extract_shell_segments(cmd)
                    for seg in segs:
                        if any(seg.program == req_prog and all(rt in seg.tokens for rt in req_args) for _, req_prog, req_args in req_specs):
                            last_pass_seq = max(last_pass_seq, p_seq)
                if last_pass_seq <= last_edit_seq:
                    matched.append((rule, "finish", req_cmds[0]))

            return self._finalize_verdict(
                t0=t0,
                session_id=sid,
                trigger="finish",
                target_summary="finish_freshness",
                matched=matched,
            )


def _lint_rule_fixtures_and_conflicts(
    rules: Sequence[PolicyRule],
    default_file: str,
) -> List[LintDiagnostic]:
    diags: List[LintDiagnostic] = []
    seen_ids: Dict[str, PolicyRule] = {}

    for rule in rules:
        src = rule.source or default_file
        if rule.rule_id in seen_ids:
            diags.append(
                LintDiagnostic(
                    file=src,
                    line=rule.line or 1,
                    col=1,
                    severity="error",
                    code="E002",
                    message=f"Duplicate rule id '{rule.rule_id}' (first defined in {seen_ids[rule.rule_id].source or default_file}).",
                )
            )
            continue
        seen_ids[rule.rule_id] = rule

        if rule.level != EnforcementLevel.SHADOW and (not rule.ok or not rule.bad):
            if rule.trigger in (RuleTrigger.RUN, RuleTrigger.WRITE, RuleTrigger.TOOL):
                diags.append(
                    LintDiagnostic(
                        file=src,
                        line=rule.line or 1,
                        col=1,
                        severity="warning",
                        code="W101",
                        message=f"Rule '{rule.rule_id}' ({rule.level.value}) should declare both `ok:` and `bad:` fixtures.",
                    )
                )

        single_engine = ZeroGuardEngine(rules=[rule])
        for bad_ex in rule.bad:
            if rule.trigger == RuleTrigger.RUN:
                v = single_engine.evaluate_command(bad_ex)
                caught = v.rule_id == rule.rule_id
            elif rule.trigger == RuleTrigger.WRITE:
                v = single_engine.evaluate_write(bad_ex)
                caught = v.rule_id == rule.rule_id
            elif rule.trigger == RuleTrigger.TOOL:
                caught = _eval_tool_fixture(single_engine, bad_ex).rule_id == rule.rule_id
            elif rule.trigger == RuleTrigger.FINISH:
                caught = True
            else:
                caught = single_engine.evaluate_diff([bad_ex]).rule_id == rule.rule_id
            if not caught:
                diags.append(
                    LintDiagnostic(
                        file=src,
                        line=rule.line or 1,
                        col=1,
                        severity="error",
                        code="E003",
                        message=f"Rule '{rule.rule_id}' failed to catch `bad:` fixture: {bad_ex!r}",
                    )
                )

        for ok_ex in rule.ok:
            if rule.trigger == RuleTrigger.RUN:
                v = single_engine.evaluate_command(ok_ex)
                caught = v.rule_id == rule.rule_id
            elif rule.trigger == RuleTrigger.WRITE:
                v = single_engine.evaluate_write(ok_ex)
                caught = v.rule_id == rule.rule_id
            elif rule.trigger == RuleTrigger.TOOL:
                caught = _eval_tool_fixture(single_engine, ok_ex).rule_id == rule.rule_id
            elif rule.trigger == RuleTrigger.FINISH:
                caught = False
            else:
                caught = single_engine.evaluate_diff([ok_ex]).rule_id == rule.rule_id
            if caught:
                diags.append(
                    LintDiagnostic(
                        file=src,
                        line=rule.line or 1,
                        col=1,
                        severity="error",
                        code="E004",
                        message=f"Rule '{rule.rule_id}' falsely matched `ok:` fixture: {ok_ex!r}",
                    )
                )

    # Cross-rule conflict checks (E005)
    full_engine = ZeroGuardEngine(rules=rules)
    for rule in rules:
        src = rule.source or default_file
        if rule.trigger == RuleTrigger.RUN:
            for ok_ex in rule.ok:
                v = full_engine.evaluate_command(ok_ex)
                if v.rule_id and v.rule_id != rule.rule_id and v.decision == PolicyDecision.DENY:
                    diags.append(
                        LintDiagnostic(
                            file=src,
                            line=rule.line or 1,
                            col=1,
                            severity="error",
                            code="E005",
                            message=f"Rule '{rule.rule_id}' `ok:` example {ok_ex!r} is denied by '{v.rule_id}'.",
                        )
                    )
            if rule.fix and "{{" not in rule.fix and " " in rule.fix:
                first_cmd = rule.fix.splitlines()[0].strip()
                if re.match(r"^(git|npm|pnpm|yarn|python3?|pytest|cargo|gh|./)", first_cmd):
                    v = full_engine.evaluate_command(first_cmd)
                    if v.rule_id and v.decision == PolicyDecision.DENY:
                        diags.append(
                            LintDiagnostic(
                                file=src,
                                line=rule.line or 1,
                                col=1,
                                severity="error",
                                code="E005",
                                message=f"Rule '{rule.rule_id}' `fix:` command {first_cmd!r} is blocked by '{v.rule_id}'.",
                            )
                        )
        elif rule.trigger == RuleTrigger.FINISH:
            primary_req = rule.require_command or (rule.require_any[0] if rule.require_any else None)
            if primary_req:
                v = full_engine.evaluate_command(primary_req)
                if v.decision == PolicyDecision.DENY:
                    diags.append(
                        LintDiagnostic(
                            file=src,
                            line=rule.line or 1,
                            col=1,
                            severity="error",
                            code="E005",
                            message=f"Finish rule '{rule.rule_id}' requires {primary_req!r}, which is blocked by '{v.rule_id}'.",
                        )
                    )

    return diags


def _eval_tool_fixture(engine: ZeroGuardEngine, fixture: str) -> EvaluationVerdict:
    raw = fixture.strip()
    if raw.startswith("{"):
        payload = json.loads(raw)
        return engine.evaluate_tool_call(payload.get("tool", ""), payload.get("arguments", {}))
    if " " in raw:
        tool_name, args_part = raw.split(" ", 1)
        if args_part.strip().startswith("{"):
            return engine.evaluate_tool_call(tool_name.strip(), json.loads(args_part))
        return engine.evaluate_tool_call(tool_name.strip(), {"payload": args_part})
    return engine.evaluate_tool_call(raw, {})


def _discover_lint_files(paths: Sequence[os.PathLike[str] | str]) -> List[Path]:
    out: List[Path] = []
    seen_real: Set[str] = set()
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            out.append(p)
            continue
        if p.is_file():
            rp = os.path.realpath(p)
            if rp not in seen_real:
                seen_real.add(rp)
                out.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in (".md", ".mdc", ".json"):
                    rp = os.path.realpath(child)
                    if rp not in seen_real:
                        seen_real.add(rp)
                        out.append(child)
    return out


def lint_paths(
    paths: Sequence[os.PathLike[str] | str],
    workspace_root: Optional[os.PathLike[str] | str] = None,
) -> Dict[str, Any]:
    """
    Static typechecker for guidance markdown & JSON policies (`E001-E005`, `W101-W107`).
    """
    root = Path(workspace_root).resolve() if workspace_root else Path.cwd().resolve()
    files = _discover_lint_files(paths)
    all_rules: List[PolicyRule] = []
    diags: List[LintDiagnostic] = []
    para_seen: Dict[str, Tuple[str, int]] = {}
    toolchain_hits: Dict[str, Dict[str, List[str]]] = {dom: {} for dom in TOOLCHAIN_DOMAINS}
    total_chars = 0
    enforceable_claims = 0
    prose_claims = 0

    for f in files:
        rel_label = str(f)
        if not f.exists():
            diags.append(
                LintDiagnostic(file=rel_label, line=1, col=1, severity="error", code="E001", message=f"Path not found: {f}")
            )
            continue

        rules, parse_diags = load_policy_file(f)
        all_rules.extend(rules)
        diags.extend(parse_diags)

        if f.suffix.lower() == ".json":
            continue

        text = f.read_text(encoding="utf-8", errors="replace")
        total_chars += len(text)
        lines = text.splitlines()
        in_fence = False
        in_comment = False
        in_advice = False
        para_buf: List[str] = []
        para_start = 1

        def flush_para() -> None:
            nonlocal para_buf
            if not para_buf:
                return
            joined = " ".join(x.strip() for x in para_buf).strip()
            if len(joined) >= 80:
                norm_para = re.sub(r"\s+", " ", joined)
                if norm_para in para_seen:
                    prev_file, prev_line = para_seen[norm_para]
                    diags.append(
                        LintDiagnostic(
                            file=rel_label,
                            line=para_start,
                            col=1,
                            severity="warning",
                            code="W107",
                            message=f"Duplicate instruction paragraph also appears in {prev_file}:{prev_line}.",
                        )
                    )
                else:
                    para_seen[norm_para] = (rel_label, para_start)
            para_buf = []

        for idx, line in enumerate(lines, start=1):
            s = line.strip()
            if in_comment:
                if "-->" in line:
                    in_comment = False
                continue
            if ADVICE_MARKER_RE.match(s):
                in_advice = True
                continue
            if s.startswith("<!--"):
                if "-->" not in s[4:]:
                    in_comment = True
                continue
            if FENCE_OPEN_RE.match(line):
                flush_para()
                in_fence = not in_fence
                continue
            if in_fence:
                continue

            hm = ATX_HEADING_RE.match(line)
            if hm:
                flush_para()
                heading_txt = hm.group(2) or ""
                in_advice = bool(ADVICE_HEADING_RE.search(heading_txt))
                continue

            if not s:
                flush_para()
                para_start = idx + 1
                continue

            if not para_buf:
                para_start = idx
            para_buf.append(line)

            # W105: broken local markdown links
            for lm in MD_LINK_RE.finditer(line):
                tgt = lm.group(2).split("#")[0].strip()
                if not tgt or tgt.startswith(("http://", "https://", "mailto:", "conversation://", "#")):
                    continue
                resolved = Path(tgt[7:]) if tgt.startswith("file://") else (
                    Path(tgt) if tgt.startswith("/") else (f.parent / tgt).resolve()
                )
                if not resolved.exists() and not (root / tgt).exists():
                    diags.append(
                        LintDiagnostic(
                            file=rel_label,
                            line=idx,
                            col=lm.start() + 1,
                            severity="warning",
                            code="W105",
                            message=f"Broken link `{tgt}` does not exist.",
                            hint="Fix the path or remove the broken link.",
                        )
                    )

            # W103: stale backticked file path when parent dir exists in repo
            for bm in BACKTICK_TOKEN_RE.finditer(line):
                tok = bm.group(1).strip()
                if "/" not in tok or any(ch in tok for ch in ("*", "{", "}", " ", "<", ">", "$", "|")):
                    continue
                if tok.startswith(("http://", "https://", "file://", "/", "v0", "v1")):
                    continue
                parent = tok.rsplit("/", 1)[0]
                if parent and (root / parent).is_dir() and not (root / tok).exists() and not (f.parent / tok).exists():
                    diags.append(
                        LintDiagnostic(
                            file=rel_label,
                            line=idx,
                            col=bm.start() + 1,
                            severity="warning",
                            code="W103",
                            message=f"Stale path reference `{tok}` does not exist under `{parent}/`.",
                        )
                    )

            # W102: unchecked normative claim split (only warn if no rules cover file/phrase)
            if not in_advice and NORMATIVE_WORD_RE.search(line):
                is_enf = bool(ENFORCEABLE_CMD_HINT_RE.search(line))
                if is_enf:
                    enforceable_claims += 1
                    covered = any(
                        (d_pat.split()[0] in line.lower())
                        for r in rules
                        for d_pat in (r.deny + r.deny_tools)
                        if d_pat
                    )
                    if not covered and not s.startswith("|"):
                        diags.append(
                            LintDiagnostic(
                                file=rel_label,
                                line=idx,
                                col=1,
                                severity="warning",
                                code="W102",
                                message=f"Unchecked enforceable claim: {s[:110]}",
                                hint="Back with a ```rule``` block or JSON policy entry, or mark section as Advice.",
                                enforceable=True,
                            )
                        )
                else:
                    prose_claims += 1

            # W106: cross-file toolchain hits
            low = line.lower()
            for dom, tools_map in TOOLCHAIN_DOMAINS.items():
                for tool_name, needles in tools_map.items():
                    if re.search(rf"\b{re.escape(needles[0])}\b", low):
                        toolchain_hits[dom].setdefault(tool_name, []).append(f"{rel_label}:{idx}")

        flush_para()

    for dom, hit_map in toolchain_hits.items():
        if len(hit_map) > 1:
            tools_desc = ", ".join(f"{t} ({locs[0]})" for t, locs in sorted(hit_map.items()))
            first_loc = next(iter(hit_map.values()))[0]
            fpath, fline = first_loc.rsplit(":", 1)
            diags.append(
                LintDiagnostic(
                    file=fpath,
                    line=int(fline),
                    col=1,
                    severity="warning",
                    code="W106",
                    message=f"Cross-file toolchain tension in '{dom}': {tools_desc}",
                )
            )

    diags.extend(_lint_rule_fixtures_and_conflicts(all_rules, str(files[0]) if files else "<memory>"))
    errors = sum(1 for d in diags if d.severity == "error")
    warnings = sum(1 for d in diags if d.severity == "warning")
    return {
        "files_scanned": len(files),
        "rules_count": len(all_rules),
        "errors": errors,
        "warnings": warnings,
        "enforceable_claims": enforceable_claims,
        "prose_claims": prose_claims,
        "estimated_tokens": total_chars // 4,
        "diagnostics": [d.to_dict() for d in diags],
    }


def check_policy_diff(
    base_rules: Sequence[PolicyRule],
    head_rules: Sequence[PolicyRule],
) -> Dict[str, Any]:
    """
    Anti-weakening policy diff gate for CI: detects deleted rules, lowered enforcement
    levels lacking an explicit `demote_reason`, narrowed `deny` specs, or removed `bad` fixtures.
    """
    base_map = {r.rule_id: r for r in base_rules}
    head_map = {r.rule_id: r for r in head_rules}
    violations: List[str] = []

    for rid, br in base_map.items():
        hr = head_map.get(rid)
        if hr is None:
            violations.append(f"Rule '{rid}' was removed without replacement.")
            continue
        if hr.level.rank < br.level.rank and not (hr.demote_reason and hr.demote_reason.strip()):
            violations.append(
                f"Rule '{rid}' weakened from '{br.level.value}' to '{hr.level.value}' without `demote_reason`."
            )
        if br.deny and not set(br.deny).issubset(set(hr.deny)):
            missing = sorted(set(br.deny) - set(hr.deny))
            violations.append(f"Rule '{rid}' narrowed `deny` targets (removed {missing}).")
        if br.bad and not set(br.bad).issubset(set(hr.bad)):
            violations.append(f"Rule '{rid}' removed negative `bad:` regression fixtures.")

    return {
        "passed": len(violations) == 0,
        "violations": violations,
        "base_rule_count": len(base_map),
        "head_rule_count": len(head_map),
    }


def _safe_session_id(session_id: str) -> str:
    cleaned = "".join(ch if (ch.isascii() and (ch.isalnum() or ch in ("_", "-"))) else "_" for ch in session_id[:128])
    return cleaned or "_"


def _read_agy_step_exit_code(artifact_dir: str, step_idx: int) -> Optional[int]:
    if not artifact_dir:
        return None
    out_file = Path(artifact_dir) / ".system_generated" / "steps" / str(step_idx) / "output.txt"
    if not out_file.is_file():
        return None
    try:
        with open(out_file, "rb") as f:
            head = f.read(MAX_OUTPUT_READ_BYTES).decode("utf-8", errors="replace")
        m = re.search(r"Command exited with code (\d+)\.", head)
        return int(m.group(1)) if m else None
    except Exception:
        return None


def _queue_agy_warning(state_dir: Path, session_id: str, message: str) -> None:
    msg = message.strip()
    if not msg or not session_id:
        return
    qpath = state_dir / "sessions" / f"{_safe_session_id(session_id)}.agy-warn"
    qpath.parent.mkdir(parents=True, exist_ok=True)
    with open(qpath, "a", encoding="utf-8") as f:
        f.write(msg + "\n")


def _drain_agy_warnings(state_dir: Path, session_id: str) -> str:
    qpath = state_dir / "sessions" / f"{_safe_session_id(session_id)}.agy-warn"
    if not qpath.exists():
        return ""
    drain = qpath.with_name(f"{qpath.name}.drain-{os.getpid()}")
    try:
        os.replace(qpath, drain)
    except OSError:
        return ""
    try:
        content = drain.read_bytes()[:MAX_WARN_QUEUE_BYTES].decode("utf-8", errors="replace").strip()
    finally:
        try:
            drain.unlink(missing_ok=True)
        except OSError:
            pass
    return content


def _update_agy_session_state(
    state_dir: Path,
    session_id: str,
    *,
    edited_path: Optional[str] = None,
    passed_command: Optional[str] = None,
) -> None:
    spath = state_dir / "sessions" / f"{_safe_session_id(session_id)}.state.json"
    spath.parent.mkdir(parents=True, exist_ok=True)
    data: Dict[str, Any] = {"seq": 0, "edited": [], "passed": []}
    if spath.exists():
        try:
            data = json.loads(spath.read_text(encoding="utf-8"))
        except Exception:
            data = {"seq": 0, "edited": [], "passed": []}
    seq = int(data.get("seq", 0)) + 1
    data["seq"] = seq
    if edited_path:
        data.setdefault("edited", []).append([seq, edited_path])
    if passed_command:
        data.setdefault("passed", []).append([seq, passed_command])
    tmp = spath.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, spath)


def _load_agy_session_state(state_dir: Path, session_id: str) -> Tuple[List[Tuple[int, str]], List[Tuple[int, str]]]:
    spath = state_dir / "sessions" / f"{_safe_session_id(session_id)}.state.json"
    if not spath.exists():
        return [], []
    try:
        data = json.loads(spath.read_text(encoding="utf-8"))
        edits = [(int(s), str(p)) for s, p in data.get("edited", [])]
        passes = [(int(s), str(c)) for s, c in data.get("passed", [])]
        return edits, passes
    except Exception:
        return [], []


def _load_agy_finish_warned_seq(state_dir: Path, session_id: str) -> int:
    spath = state_dir / "sessions" / f"{_safe_session_id(session_id)}.state.json"
    if not spath.exists():
        return 0
    try:
        data = json.loads(spath.read_text(encoding="utf-8"))
        return int(data.get("warned_finish_seq", 0) or 0)
    except Exception:
        return 0


def _mark_agy_finish_warned(state_dir: Path, session_id: str, seq: int) -> None:
    spath = state_dir / "sessions" / f"{_safe_session_id(session_id)}.state.json"
    spath.parent.mkdir(parents=True, exist_ok=True)
    data: Dict[str, Any] = {"seq": 0, "edited": [], "passed": []}
    if spath.exists():
        try:
            data = json.loads(spath.read_text(encoding="utf-8"))
        except Exception:
            data = {"seq": 0, "edited": [], "passed": []}
    data["warned_finish_seq"] = max(int(data.get("warned_finish_seq", 0) or 0), int(seq))
    tmp = spath.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, spath)


def _find_repo_root(start: Path) -> Path:
    cur = start.resolve()
    for cand in (cur, *cur.parents):
        if (cand / ".zeroguard" / "policy.json").exists() or (cand / ".git").exists():
            return cand
    return cur


def _record_session_denial_and_maybe_escalate(
    state_dir: Path,
    session_id: str,
    rule_id: Optional[str],
    reason: str,
) -> str:
    if not rule_id or not session_id:
        return reason
    dpath = state_dir / "sessions" / f"{_safe_session_id(session_id)}.denials.json"
    dpath.parent.mkdir(parents=True, exist_ok=True)
    counts: Dict[str, int] = {}
    if dpath.exists():
        try:
            counts = json.loads(dpath.read_text(encoding="utf-8"))
        except Exception:
            counts = {}
    n = int(counts.get(rule_id, 0)) + 1
    counts[rule_id] = n
    tmp = dpath.with_suffix(".tmp")
    tmp.write_text(json.dumps(counts), encoding="utf-8")
    os.replace(tmp, dpath)
    if n >= 2 and not reason.startswith("Blocked again"):
        return _truncate_utf8(f"Blocked again (attempt #{n}). Do not retry the same action. {reason}", MAX_REASON_BYTES)
    return reason


def handle_hook_event(
    harness: str,
    event: str,
    payload_bytes: bytes,
    *,
    engine: Optional[ZeroGuardEngine] = None,
    state_dir: Optional[os.PathLike[str] | str] = None,
) -> Tuple[int, str]:
    """
    Translates native coding-agent hook payloads (`antigravity`, `claude`, `codex`, `hermes`) into
    deterministic `ZeroGuard` policy decisions.

    Antigravity safety invariant:
    - `PreToolUse` returns `(0, "")` (empty stdout) for `ALLOW`, `WARN`, `SHADOW`, or error.
      Never emit `{}` or non-zero exit codes on pass-through (Antigravity fails closed).
    """
    h = harness.strip().lower()
    ev = event.strip()
    ev_norm = ev.replace("-", "").replace("_", "").lower()

    # Only allow ZEROGUARD=0 bypass if explicitly permitted by env opt-in flag (default fail-closed!)
    if os.environ.get("ZEROGUARD") == "0" and os.environ.get("ZEROGUARD_ALLOW_ENV_BYPASS") == "1":
        return 0, ""

    try:
        payload = json.loads(payload_bytes.decode("utf-8")) if payload_bytes.strip() else {}
    except Exception:
        # Fail closed on malformed non-empty JSON payload
        if h in ("hermes", "claude", "codex", "antigravity", "agy"):
            return 2, json.dumps({"decision": "deny", "reason": "Malformed hook JSON payload (fail-closed)"})
        return 2, "Malformed hook JSON payload (fail-closed)"

    if not isinstance(payload, dict):
        return 2, json.dumps({"decision": "deny", "reason": "Hook payload must be a JSON object (fail-closed)"})

    ws_paths = payload.get("workspacePaths")
    cwd = str(payload.get("cwd") or "")
    if isinstance(ws_paths, list) and ws_paths and str(ws_paths[0]).strip():
        root = _find_repo_root(Path(str(ws_paths[0])))
    elif cwd:
        root = _find_repo_root(Path(cwd))
    else:
        root = _find_repo_root(Path.cwd())
    sdir = Path(state_dir) if state_dir else (root / ".zeroguard")

    if engine is None:
        sources = [
            root / ".zeroguard" / "policy.json",
            root / "AGENTS.md",
            root / "CLAUDE.md",
            root / ".agents" / "AGENTS.md",
        ]
        engine = ZeroGuardEngine.from_sources(sources, workspace_root=root, state_dir=sdir)

    if h in ("antigravity", "agy"):
        session_id = str(payload.get("conversationId") or "agy_default")

        if ev_norm == "postinvocation":
            md = _drain_agy_warnings(sdir, session_id)
            if not md:
                return 0, "{}"
            return 0, json.dumps({
                "injectSteps": [{
                    "systemMessage": {
                        "systemMessage": "",
                        "metadata": {"user_markdown": md},
                    }
                }]
            })

        if ev_norm == "sessionstart":
            return 0, "{}"

        if ev_norm == "pretooluse":
            call = payload.get("toolCall")
            if not isinstance(call, dict):
                return 0, ""
            tname = str(call.get("name") or "")
            args = call.get("args") if isinstance(call.get("args"), dict) else {}

            verdict: Optional[EvaluationVerdict] = None
            if tname == "run_command":
                cmd = str(args.get("CommandLine") or "")
                if cmd:
                    verdict = engine.evaluate_command(cmd, session_id=session_id, cwd=cwd)
            elif tname in ANTIGRAVITY_FILE_TOOLS:
                fpath = next((str(args[k]) for k in ("Path", "TargetFile", "AbsolutePath") if args.get(k)), "")
                if fpath:
                    verdict = engine.evaluate_write(fpath, session_id=session_id)
            else:
                verdict = engine.evaluate_tool_call(tname, args, session_id=session_id)

            if verdict is None:
                return 0, ""
            if verdict.decision == PolicyDecision.DENY:
                reason = _record_session_denial_and_maybe_escalate(sdir, session_id, verdict.rule_id, verdict.reason)
                return 0, json.dumps({"decision": "deny", "reason": reason})
            if verdict.decision == PolicyDecision.ASK:
                reason = _record_session_denial_and_maybe_escalate(sdir, session_id, verdict.rule_id, verdict.reason)
                return 0, json.dumps({"decision": "ask", "reason": reason})
            if verdict.decision == PolicyDecision.WARN:
                _queue_agy_warning(sdir, session_id, f"**ZeroGuard Warning**: {verdict.reason}")
                return 0, ""
            return 0, ""

        if ev_norm == "posttooluse":
            call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
            tname = str(call.get("name") or "")
            args = call.get("args") if isinstance(call.get("args"), dict) else {}
            if tname in ANTIGRAVITY_FILE_TOOLS:
                fpath = next((str(args[k]) for k in ("Path", "TargetFile", "AbsolutePath") if args.get(k)), "")
                if fpath:
                    _update_agy_session_state(sdir, session_id, edited_path=fpath)
            elif tname == "run_command":
                cmd = str(args.get("CommandLine") or "")
                fast_err = payload.get("error")
                step_idx = payload.get("stepIdx")
                art_dir = str(payload.get("artifactDirectoryPath") or "")
                if not fast_err and cmd:
                    code = _read_agy_step_exit_code(art_dir, int(step_idx)) if step_idx is not None else 0
                    if code == 0:
                        _update_agy_session_state(sdir, session_id, passed_command=cmd)
            return 0, "{}"

        if ev_norm == "stop":
            term_reason = str(payload.get("terminationReason") or "")
            cont_active = bool(payload.get("continuationActive", False))
            exec_num = int(payload.get("executionNum", 0) or 0)
            if term_reason != "NO_TOOL_CALL" or cont_active or exec_num > 0:
                return 0, "{}"
            edits, passes = _load_agy_session_state(sdir, session_id)
            verdict = engine.check_finish_freshness(session_id, edits, passes)
            if verdict.decision == PolicyDecision.DENY:
                return 0, json.dumps({"decision": "continue", "reason": verdict.reason})
            if verdict.decision == PolicyDecision.WARN:
                latest_edit_seq = max((s for s, _ in edits), default=0)
                warned_finish_seq = _load_agy_finish_warned_seq(sdir, session_id)
                if latest_edit_seq > warned_finish_seq:
                    _queue_agy_warning(sdir, session_id, f"**ZeroGuard Finish Warning**: {verdict.reason}")
                    _mark_agy_finish_warned(sdir, session_id, latest_edit_seq)
            return 0, "{}"

        return 0, "{}"

    if h in ("hermes", "hermes-agent", "hermes_agent"):
        session_id = str(payload.get("session_id") or payload.get("conversation_id") or "hermes_default")

        if ev_norm == "sessionstart":
            return 0, "{}"

        if ev_norm in ("pretoolcall", "pretooluse"):
            tname = str(payload.get("tool_name") or payload.get("tool") or payload.get("name") or "")
            raw_args = (
                payload.get("tool_input")
                if isinstance(payload.get("tool_input"), dict)
                else payload.get("arguments")
                if isinstance(payload.get("arguments"), dict)
                else payload.get("args")
                if isinstance(payload.get("args"), dict)
                else payload.get("input")
                if isinstance(payload.get("input"), dict)
                else {}
            )
            verdict: Optional[EvaluationVerdict] = None
            if tname in ("terminal", "bash", "Bash", "shell", "run_command", "execute_command"):
                cmd = str(raw_args.get("command") or raw_args.get("cmd") or raw_args.get("CommandLine") or "")
                if cmd:
                    verdict = engine.evaluate_command(cmd, session_id=session_id, cwd=cwd)
            elif tname in ("write_file", "edit_file", "patch", "apply_patch", "replace_file", "Write", "Edit"):
                fpath = str(raw_args.get("path") or raw_args.get("file_path") or raw_args.get("target_file") or "")
                if fpath:
                    verdict = engine.evaluate_write(fpath, session_id=session_id)
            else:
                verdict = engine.evaluate_tool_call(tname, raw_args, session_id=session_id)

            if verdict is None:
                return 0, ""
            if verdict.decision == PolicyDecision.DENY:
                reason = _record_session_denial_and_maybe_escalate(sdir, session_id, verdict.rule_id, verdict.reason)
                return 2, json.dumps({"decision": "deny", "reason": reason})
            if verdict.decision == PolicyDecision.ASK:
                reason = _record_session_denial_and_maybe_escalate(sdir, session_id, verdict.rule_id, verdict.reason)
                return 2, json.dumps({"decision": "ask", "reason": reason})
            if verdict.decision == PolicyDecision.WARN:
                return 0, json.dumps({"systemMessage": verdict.reason})
            return 0, ""

        if ev_norm == "prellmcall":
            verdict = engine.evaluate_tool_call("llm_request", payload, session_id=session_id)
            if verdict.decision == PolicyDecision.DENY:
                reason = _record_session_denial_and_maybe_escalate(sdir, session_id, verdict.rule_id, verdict.reason)
                return 2, json.dumps({"decision": "deny", "reason": reason})
            if verdict.decision == PolicyDecision.ASK:
                reason = _record_session_denial_and_maybe_escalate(sdir, session_id, verdict.rule_id, verdict.reason)
                return 2, json.dumps({"decision": "ask", "reason": reason})
            if verdict.decision == PolicyDecision.WARN:
                return 0, json.dumps({"systemMessage": verdict.reason})
            return 0, ""

        if ev_norm in ("posttoolcall", "posttooluse"):
            tname = str(payload.get("tool_name") or payload.get("tool") or payload.get("name") or "")
            raw_args = (
                payload.get("tool_input")
                if isinstance(payload.get("tool_input"), dict)
                else payload.get("arguments")
                if isinstance(payload.get("arguments"), dict)
                else payload.get("args")
                if isinstance(payload.get("args"), dict)
                else payload.get("input")
                if isinstance(payload.get("input"), dict)
                else {}
            )
            if tname in ("write_file", "edit_file", "patch", "apply_patch", "replace_file", "Write", "Edit"):
                fpath = str(raw_args.get("path") or raw_args.get("file_path") or raw_args.get("target_file") or "")
                if fpath:
                    _update_agy_session_state(sdir, session_id, edited_path=fpath)
            elif tname in ("terminal", "bash", "Bash", "shell", "run_command", "execute_command"):
                cmd = str(raw_args.get("command") or raw_args.get("cmd") or raw_args.get("CommandLine") or "")
                resp = payload.get("tool_response")
                exit_code = payload.get("exit_code")
                if exit_code is None and isinstance(resp, dict):
                    exit_code = resp.get("exit_code", resp.get("returncode"))
                has_err = bool(payload.get("error") or (isinstance(resp, dict) and resp.get("is_error")))
                try:
                    ec_ok = exit_code is None or int(exit_code) == 0
                except (TypeError, ValueError):
                    ec_ok = False
                if not has_err and cmd and ec_ok:
                    _update_agy_session_state(sdir, session_id, passed_command=cmd)
            return 0, "{}"

        return 0, ""

    # Claude Code / Codex CLI contract
    session_id = str(payload.get("session_id") or f"{h}_default")
    if ev_norm == "pretooluse":
        tname = str(payload.get("tool_name") or "")
        tinput = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        verdict = None
        if tname in ("Bash", "bash", "run_command"):
            cmd = str(tinput.get("command") or tinput.get("CommandLine") or "")
            if cmd:
                verdict = engine.evaluate_command(cmd, session_id=session_id, cwd=cwd)
        elif tname in ("Write", "Edit", "MultiEdit", "apply_patch"):
            fpath = str(tinput.get("file_path") or tinput.get("path") or "")
            if fpath:
                verdict = engine.evaluate_write(fpath, session_id=session_id)
        else:
            verdict = engine.evaluate_tool_call(tname, tinput, session_id=session_id)

        if verdict and verdict.decision == PolicyDecision.DENY:
            return 0, json.dumps({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": verdict.reason,
                }
            })
        if verdict and verdict.decision == PolicyDecision.ASK:
            return 0, json.dumps({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": verdict.reason,
                }
            })
        if verdict and verdict.decision == PolicyDecision.WARN:
            return 0, json.dumps({"systemMessage": verdict.reason})
        return 0, ""

    if ev_norm == "posttooluse":
        tname = str(payload.get("tool_name") or "")
        tinput = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        if tname in ("Write", "Edit", "MultiEdit", "apply_patch"):
            fpath = str(tinput.get("file_path") or tinput.get("path") or "")
            if fpath:
                _update_agy_session_state(sdir, session_id, edited_path=fpath)
        elif tname in ("Bash", "bash", "run_command"):
            cmd = str(tinput.get("command") or tinput.get("CommandLine") or "")
            resp = payload.get("tool_response")
            exit_code = payload.get("exit_code")
            if exit_code is None and isinstance(resp, dict):
                exit_code = resp.get("exit_code", resp.get("returncode"))
            has_err = bool(payload.get("error") or (isinstance(resp, dict) and resp.get("is_error")))
            try:
                ec_ok = exit_code is None or int(exit_code) == 0
            except (TypeError, ValueError):
                ec_ok = False
            if not has_err and cmd and ec_ok:
                _update_agy_session_state(sdir, session_id, passed_command=cmd)
        return 0, "{}"

    if ev_norm == "stop":
        if bool(payload.get("stop_hook_active", False)):
            return 0, ""
        edits, passes = _load_agy_session_state(sdir, session_id)
        verdict = engine.check_finish_freshness(session_id, edits, passes)
        if verdict.decision == PolicyDecision.DENY:
            return 2, json.dumps({"decision": "block", "reason": verdict.reason})
        if verdict.decision == PolicyDecision.WARN:
            return 0, json.dumps({"systemMessage": verdict.reason})
        return 0, ""

    return 0, ""


def setup_harness_config(
    harness: str,
    *,
    target_dir: os.PathLike[str] | str = ".",
    binary_path: Optional[str] = None,
    policy_path: Optional[str] = None,
    dry_run: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Generate ready-to-use ZeroGuard hook/MCP config files for a target coding harness.
    Supports: antigravity, claude, codex, hermes, cursor.
    Never overwrites existing config files unless `force=True`.
    """
    h = harness.strip().lower()
    aliases = {
        "agy": "antigravity",
        "claude-code": "claude",
        "codex-cli": "codex",
        "hermes-agent": "hermes",
        "hermes_agent": "hermes",
    }
    h = aliases.get(h, h)
    supported = ("antigravity", "claude", "codex", "hermes", "cursor")
    if h not in supported:
        raise ValueError(f"Unsupported harness {harness!r}. Expected one of: {', '.join(supported)}")

    root = Path(target_dir).resolve()
    zg_py_dir = Path(__file__).resolve().parent
    zg_root = zg_py_dir.parent
    default_rs_bin = zg_root / "zeroguard-rs" / "target" / "release" / ("zeroguard.exe" if sys.platform == "win32" else "zeroguard")
    is_win = sys.platform == "win32"
    q = '"' if is_win else "'"
    py_exe = "python" if is_win else "python3"
    if binary_path:
        invoker = f"{q}{binary_path}{q}"
    elif default_rs_bin.exists():
        invoker = f"{q}{default_rs_bin}{q}"
    else:
        invoker = f"{py_exe} {q}{zg_py_dir / 'cli.py'}{q}"

    eff_policy = str(Path(policy_path).resolve()) if policy_path else str(root / ".zeroguard" / "policy.json")
    planned: List[Dict[str, Any]] = []

    def _add(rel_path: str, content: str, mode: int = 0o644) -> None:
        dest = root / rel_path
        exists = dest.exists()
        action = "skip_existing" if (exists and not force) else ("overwrite" if exists else "create")
        planned.append({"path": str(dest), "rel_path": rel_path, "action": action, "mode": oct(mode), "content": content, "_mode": mode})

    starter_policy = json.dumps({
        "version": 1,
        "rules": [
            {
                "id": "no-destructive-force-push",
                "when": "run",
                "level": "enforce",
                "deny": ["git push --force *", "git push -f *"],
                "say": "Force-pushing shared branches is blocked.",
                "fix": "git push --force-with-lease {{args}}",
            },
            {
                "id": "protect-secrets",
                "when": "write",
                "level": "enforce",
                "deny": [".secrets/**", "~/.ssh/**", "~/.aws/**"],
                "say": "Automated edits to credentials or private keys are blocked.",
            },
            {
                "id": "no-surrogate-egress",
                "when": "tool",
                "level": "enforce",
                "deny_tools": ["external_*", "mcp_external_*"],
                "block_surrogate_egress": True,
                "say": "Masked PII surrogate tokens cannot exit the enclave.",
            },
        ],
    }, indent=2) + "\n"
    if not policy_path:
        _add(".zeroguard/policy.json", starter_policy, 0o600)

    if h == "antigravity":
        hooks_cfg = {
            "zeroguard": {
                "PreToolUse": [
                    {
                        "matcher": "run_command",
                        "hooks": [{"type": "command", "command": f"{invoker} hook PreToolUse --harness antigravity --policy {q}{eff_policy}{q}", "timeout": 5}],
                    },
                    {
                        "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
                        "hooks": [{"type": "command", "command": f"{invoker} hook PreToolUse --harness antigravity --policy {q}{eff_policy}{q}", "timeout": 5}],
                    },
                ],
                "PostToolUse": [
                    {
                        "matcher": "run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
                        "hooks": [{"type": "command", "command": f"{invoker} hook PostToolUse --harness antigravity --policy {q}{eff_policy}{q}", "timeout": 5}],
                    }
                ],
                "PostInvocation": [
                    {"hooks": [{"type": "command", "command": f"{invoker} hook PostInvocation --harness antigravity --policy {q}{eff_policy}{q}", "timeout": 5}]}
                ],
                "Stop": [
                    {"hooks": [{"type": "command", "command": f"{invoker} hook Stop --harness antigravity --policy {q}{eff_policy}{q}", "timeout": 5}]}
                ],
            }
        }
        _add(".agents/hooks.json", json.dumps(hooks_cfg, indent=2) + "\n")
    elif h == "claude":
        claude_cfg = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash|Write|Edit|MultiEdit",
                        "hooks": [{"type": "command", "command": f"{invoker} hook PreToolUse --harness claude --policy {q}{eff_policy}{q}"}],
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "Bash|Write|Edit|MultiEdit",
                        "hooks": [{"type": "command", "command": f"{invoker} hook PostToolUse --harness claude --policy {q}{eff_policy}{q}"}],
                    }
                ],
                "Stop": [
                    {"hooks": [{"type": "command", "command": f"{invoker} hook Stop --harness claude --policy {q}{eff_policy}{q}"}]}
                ],
            }
        }
        _add(".claude/settings.json", json.dumps(claude_cfg, indent=2) + "\n")
    elif h == "codex":
        codex_cfg = {
            "hooks": {
                "PreToolUse": [
                    {"hooks": [{"type": "command", "command": f"{invoker} hook PreToolUse --harness codex --policy {q}{eff_policy}{q}"}]}
                ],
                "PostToolUse": [
                    {"hooks": [{"type": "command", "command": f"{invoker} hook PostToolUse --harness codex --policy {q}{eff_policy}{q}"}]}
                ],
                "Stop": [
                    {"hooks": [{"type": "command", "command": f"{invoker} hook Stop --harness codex --policy {q}{eff_policy}{q}"}]}
                ],
            }
        }
        _add(".codex/hooks.json", json.dumps(codex_cfg, indent=2) + "\n")
    elif h == "hermes":
        pre_tool = root / ".hermes" / "hooks" / "zeroguard-hermes-pre-tool.sh"
        pre_llm = root / ".hermes" / "hooks" / "zeroguard-hermes-pre-llm.sh"
        post_tool = root / ".hermes" / "hooks" / "zeroguard-hermes-post-tool.sh"
        for rel_sh, ev_name in (
            (".hermes/hooks/zeroguard-hermes-pre-tool.sh", "pre_tool_call"),
            (".hermes/hooks/zeroguard-hermes-pre-llm.sh", "pre_llm_call"),
            (".hermes/hooks/zeroguard-hermes-post-tool.sh", "post_tool_call"),
        ):
            _add(
                rel_sh,
                f"#!/usr/bin/env bash\nset -euo pipefail\nexec {invoker} hook {ev_name} --harness hermes --policy '{eff_policy}'\n",
                0o700,
            )
        hermes_yaml = (
            "# Merge into ~/.hermes/config.yaml\n"
            "hooks:\n"
            "  pre_tool_call:\n"
            f"    - script: {pre_tool}\n"
            "  pre_llm_call:\n"
            f"    - script: {pre_llm}\n"
            "  post_tool_call:\n"
            f"    - script: {post_tool}\n"
        )
        _add(".hermes/zeroguard-hooks.yaml", hermes_yaml)
    elif h == "cursor":
        mcp_cfg = {
            "mcpServers": {
                "zeromcp": {
                    "command": py_exe,
                    "args": ["-m", "zeromcp"],
                }
            }
        }
        _add(".cursor/mcp.json", json.dumps(mcp_cfg, indent=2) + "\n")

    results: List[Dict[str, Any]] = []
    for item in planned:
        dest = Path(item["path"])
        act = item["action"]
        if not dry_run and act in ("create", "overwrite"):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(item["content"], encoding="utf-8")
            try:
                os.chmod(dest, item["_mode"])
            except OSError:
                pass
        results.append({
            "path": item["path"],
            "rel_path": item["rel_path"],
            "action": act,
            "mode": item["mode"],
        })

    return {
        "harness": h,
        "target_dir": str(root),
        "policy_path": eff_policy,
        "invoker": invoker,
        "dry_run": bool(dry_run),
        "files": results,
    }


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(prog="zeroguard", description="ZeroGuard Deterministic Policy Engine & Skill Linter")
    sub = parser.add_subparsers(dest="cmd")

    p_lint = sub.add_parser("lint", help="Lint guidance markdown and policy JSON files")
    p_lint.add_argument("paths", nargs="+", help="Files or directories to lint")
    p_lint.add_argument("--strict", action="store_true", help="Treat warnings as failures")
    p_lint.add_argument("--json", action="store_true", help="Emit JSON diagnostics")
    p_lint.add_argument("--root", default=None, help="Workspace root for path resolution")

    p_try = sub.add_parser("try", help="Dry-run command, write path, or tool call against policy")
    p_try.add_argument("target", nargs="?", default="", help="Command string (or path with --write)")
    p_try.add_argument("--write", default=None, help="File path to check against write rules")
    p_try.add_argument("--tool", default=None, help="Tool name to check against tool rules")
    p_try.add_argument("--args-json", default="{}", help="JSON tool arguments when --tool is used")
    p_try.add_argument("--policy", action="append", default=[], help="Policy JSON or markdown file(s)")
    p_try.add_argument("--json", action="store_true", help="Emit JSON verdict")

    p_hook = sub.add_parser("hook", help="Handle a coding-agent lifecycle hook event on stdin")
    p_hook.add_argument("event", help="PreToolUse | PostToolUse | PostInvocation | Stop | SessionStart | pre_tool_call | post_tool_call | pre_llm_call | session_start")
    p_hook.add_argument("--harness", default="antigravity", help="antigravity | claude | codex | hermes")
    p_hook.add_argument("--policy", action="append", default=[], help="Explicit policy source path(s)")
    p_hook.add_argument("--state-dir", default=None, help="Override ZeroGuard state directory")

    p_approve = sub.add_parser("approve", help="Grant a scoped one-time approval token")
    p_approve.add_argument("target", nargs="?", default="", help="Command or path pattern to allow")
    p_approve.add_argument("--kind", default="run", choices=["run", "write", "tool"])
    p_approve.add_argument("--ttl", type=int, default=120, help="Seconds until expiry (default: 120)")
    p_approve.add_argument("--uses", type=int, default=1, help="Max uses (default: 1)")
    p_approve.add_argument("--reason", default="", help="Justification")
    p_approve.add_argument("--state-dir", default=".zeroguard")
    p_approve.add_argument("--list", action="store_true", help="List active approvals")
    p_approve.add_argument("--clear", action="store_true", help="Clear all approvals")

    p_setup = sub.add_parser("setup", help="Generate ready-to-use ZeroGuard hook/MCP config for a harness")
    p_setup.add_argument("--harness", required=True, choices=["antigravity", "claude", "codex", "hermes", "cursor"])
    p_setup.add_argument("--dir", "--target-dir", dest="dir", default=".", help="Target workspace/home directory")
    p_setup.add_argument("--binary", default=None, help="Optional explicit zeroguard binary path")
    p_setup.add_argument("--policy", default=None, help="Optional explicit policy.json path")
    p_setup.add_argument("--dry-run", action="store_true", help="Preview generated files without writing")
    p_setup.add_argument("--force", action="store_true", help="Overwrite existing config files")
    p_setup.add_argument("--json", action="store_true", help="Emit JSON output")

    p_diff = sub.add_parser("check", help="Verify anti-weakening policy diff between base and head")
    p_diff.add_argument("--policy-diff", nargs=2, metavar=("BASE", "HEAD"), required=True)
    p_diff.add_argument("--json", action="store_true")

    p_allow = sub.add_parser("test-allowlist", help="Run declarative must_allow/must_deny allowlist unit tests")
    p_allow.add_argument("policy", help="Policy JSON file path")
    p_allow.add_argument("--cases", required=True, help="JSON test matrix file with must_allow/must_deny cases")
    p_allow.add_argument("--json", action="store_true")

    sub.add_parser("version", help="Print ZeroGuard version")

    args = parser.parse_args(argv)

    if args.cmd == "version" or args.cmd is None:
        print(f"ZeroGuard v{__version__} (Apache 2.0, 100% Python Standard Library)")
        sys.exit(0)

    if args.cmd == "lint":
        report = lint_paths(args.paths, workspace_root=args.root)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for d in report["diagnostics"]:
                print(f"{d['file']}:{d['line']}:{d['col']}: {d['severity']}[{d['code']}]: {d['message']}")
                if d.get("hint"):
                    print(f"  hint: {d['hint']}")
            print(
                f"Lint summary: {report['files_scanned']} files, {report['rules_count']} rules, "
                f"{report['errors']} errors, {report['warnings']} warnings, ~{report['estimated_tokens']} tokens."
            )
        failed = report["errors"] > 0 or (args.strict and report["warnings"] > 0)
        sys.exit(1 if failed else 0)

    if args.cmd == "try":
        sources = [Path(p) for p in args.policy] if args.policy else [Path(".zeroguard/policy.json"), Path("AGENTS.md"), Path("CLAUDE.md")]
        engine = ZeroGuardEngine.from_sources(sources, workspace_root=Path.cwd())
        if args.write:
            v = engine.evaluate_write(args.write)
        elif args.tool:
            v = engine.evaluate_tool_call(args.tool, json.loads(args.args_json))
        else:
            v = engine.evaluate_command(args.target)
        if args.json:
            print(json.dumps(dataclasses.asdict(v), default=str, indent=2))
        else:
            print(f"{v.decision.value} ({v.rule_id or 'no rules matched'}) [{v.latency_us:.1f} us]")
            if v.reason:
                print(f"  {v.reason}")
        sys.exit(0 if v.allowed else 1)

    if args.cmd == "hook":
        raw_in = sys.stdin.buffer.read()
        eng = ZeroGuardEngine.from_sources([Path(p) for p in args.policy], workspace_root=Path.cwd(), state_dir=args.state_dir or Path(".zeroguard")) if args.policy else None
        rc, out = handle_hook_event(args.harness, args.event, raw_in, engine=eng, state_dir=args.state_dir)
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
        sys.exit(rc)

    if args.cmd == "approve":
        sdir = Path(args.state_dir)
        engine = ZeroGuardEngine(approvals_path=sdir / "approvals.json", zero_disk_leakage=False)
        if args.clear:
            engine.clear_approvals()
            print("Cleared all ZeroGuard approvals.")
            sys.exit(0)
        if args.list:
            for g in engine.list_approvals():
                print(f"{g.grant_id} | {g.kind} | {g.target} | uses={g.uses_remaining} | exp={g.expires_at:.0f}")
            sys.exit(0)
        if not args.target:
            print("error: target required unless --list or --clear is set", file=sys.stderr)
            sys.exit(2)
        g = engine.approve(args.kind, args.target, ttl_seconds=args.ttl, uses=args.uses, reason=args.reason)
        print(f"Approved {g.grant_id}: {g.kind} {g.target!r} (uses={g.uses_remaining}, ttl={args.ttl}s)")
        sys.exit(0)

    if args.cmd == "check":
        base_rules, b_diag = load_policy_file(args.policy_diff[0])
        head_rules, h_diag = load_policy_file(args.policy_diff[1])
        res = check_policy_diff(base_rules, head_rules)
        if b_diag or h_diag:
            res["passed"] = False
            res["violations"].extend(d.message for d in (b_diag + h_diag) if d.severity == "error")
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            if res["passed"]:
                print(f"Policy diff PASSED ({res['base_rule_count']} -> {res['head_rule_count']} rules)")
            else:
                for v in res["violations"]:
                    print(f"WEAKENING BLOCKED: {v}")
        sys.exit(0 if res["passed"] else 1)

    if args.cmd == "test-allowlist":
        rules, diags = load_policy_file(args.policy)
        if any(d.severity == "error" for d in diags):
            print("Policy load failed with errors", file=sys.stderr)
            sys.exit(1)
        matrix = json.loads(Path(args.cases).read_text(encoding="utf-8"))
        res = run_allowlist_tests(rules, matrix)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Allowlist tests: {res['passed_count']}/{res['total']} passed (ok={res['passed']})")
            for f in res["failures"]:
                print(f"  FAIL: {f}")
        sys.exit(0 if res["passed"] else 1)

    if args.cmd == "setup":
        res = setup_harness_config(
            args.harness,
            target_dir=args.dir,
            binary_path=args.binary,
            policy_path=args.policy,
            dry_run=bool(args.dry_run),
            force=bool(args.force),
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"ZeroGuard setup ({res['harness']}) -> {res['target_dir']} (dry_run={res['dry_run']})")
            for item in res["files"]:
                print(f"  [{item['action']}] {item['rel_path']} ({item['mode']})")
        sys.exit(0)


def run_allowlist_tests(rules: Sequence[PolicyRule], cases: Dict[str, Any]) -> Dict[str, Any]:
    """Runs deterministic must_allow / must_deny tool allowlist unit tests."""
    engine = ZeroGuardEngine(rules=list(rules))
    failures: List[str] = []
    total = 0
    passed_count = 0

    for item in cases.get("must_allow", []):
        total += 1
        tool = item if isinstance(item, str) else str(item.get("tool", ""))
        args = {} if isinstance(item, str) else (item.get("args") or {})
        mode = None if isinstance(item, str) else item.get("access_mode")
        v = engine.evaluate_tool_call(tool, args, access_mode=mode)
        if v.allowed:
            passed_count += 1
        else:
            failures.append(f"must_allow {tool!r} was denied ({v.rule_id}: {v.reason})")

    for item in cases.get("must_deny", []):
        total += 1
        tool = item if isinstance(item, str) else str(item.get("tool", ""))
        args = {} if isinstance(item, str) else (item.get("args") or {})
        mode = None if isinstance(item, str) else item.get("access_mode")
        v = engine.evaluate_tool_call(tool, args, access_mode=mode)
        if not v.allowed:
            passed_count += 1
        else:
            failures.append(f"must_deny {tool!r} was allowed")

    return {"passed": len(failures) == 0, "total": total, "passed_count": passed_count, "failures": failures}


if __name__ == "__main__":
    main()
