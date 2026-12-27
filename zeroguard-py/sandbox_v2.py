#!/usr/bin/env python3
"""
ZeroGuard v2.0 — Credential-Free Agent Container Profile & Sandbox Audit
========================================================================
Pure Python standard library implementation for Gate G3:
- `AgentContainerProfile`: Builds and validates hardened Docker/gVisor CLI args
  enforcing `--read-only`, `--cap-drop=ALL`, `--network=none`,
  `--security-opt=no-new-privileges`, and `0o700`/`0o600` UDS proxy mount.
  Rejects `--privileged`, Docker socket mounts, `--network=host`, `--pid=host`,
  `--ipc=host`, `--cap-add`, and arbitrary `CONNECT` proxy flags.
- `CredentialFreeSandbox.audit_environment`: Diagnostic-only check flagging
  credential-like env vars inside an agent worker process without EVER echoing
  or logging secret values.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

_FORBIDDEN_ENV_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("api_key", re.compile(r"(?:^|_)(?:API_KEY|APIKEY|OPENAI_KEY|ANTHROPIC_KEY)(?:$|_)", re.I)),
    ("cloud_credential", re.compile(r"^(?:AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CLIENT_SECRET|GOOGLE_APPLICATION_CREDENTIALS|SNOWFLAKE_PASSWORD|DATABRICKS_TOKEN)$", re.I)),
    ("secret_or_token", re.compile(r"(?:^|_)(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|BEARER_TOKEN|GITHUB_TOKEN|GH_TOKEN|SLACK_TOKEN|DATABASE_URL|PGPASSWORD)(?:$|_)", re.I)),
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DOCKER_SOCK_SUBSTRINGS = ("docker.sock", "containerd.sock", "crio.sock", "podman.sock")


@dataclass(frozen=True)
class SandboxAuditReport:
    clean: bool
    flagged_var_names: Tuple[str, ...] = ()
    categories: Tuple[str, ...] = ()
    note: str = "Diagnostic only; secret values are never echoed or logged."


@dataclass(frozen=True)
class AgentContainerProfile:
    image: str
    uds_proxy_dir: str = "/run/zerostack"
    uds_socket_name: str = "gateway.sock"
    runtime: Optional[str] = None  # e.g., "runsc" (gVisor)
    memory_limit: str = "512m"
    pids_limit: int = 128
    user: str = "65532:65532"
    tmpfs_size: str = "64m"
    extra_readonly_mounts: Tuple[Tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if type(self.image) is not str or not self.image.strip() or _CONTROL_RE.search(self.image):
            raise ValueError("image must be a non-empty control-free string")
        if type(self.pids_limit) is not int or self.pids_limit < 1 or self.pids_limit > 4096:
            raise ValueError("pids_limit must be an int between 1 and 4096")
        if ".." in self.uds_proxy_dir.split("/") or not self.uds_proxy_dir.startswith("/"):
            raise ValueError("uds_proxy_dir must be an absolute path without '..'")
        if "/" in self.uds_socket_name or ".." in self.uds_socket_name or not self.uds_socket_name:
            raise ValueError("uds_socket_name must be a single filename segment")

    def build_docker_args(self) -> List[str]:
        args: List[str] = [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--cap-drop=ALL",
            "--network=none",
            "--security-opt=no-new-privileges",
            f"--user={self.user}",
            f"--memory={self.memory_limit}",
            f"--pids-limit={self.pids_limit}",
            f"--tmpfs=/tmp:rw,noexec,nosuid,size={self.tmpfs_size}",
            f"--mount=type=bind,source={self.uds_proxy_dir},target=/run/zerostack,readonly",
            f"-e",
            f"ZEROSTACK_GATEWAY_UDS=/run/zerostack/{self.uds_socket_name}",
        ]
        if self.runtime:
            args.insert(2, f"--runtime={self.runtime}")
        for src, dst in self.extra_readonly_mounts:
            if any(s in src.lower() or s in dst.lower() for s in _DOCKER_SOCK_SUBSTRINGS):
                raise ValueError("Refusing to mount container runtime socket")
            if ".." in src.split("/") or ".." in dst.split("/"):
                raise ValueError("Refusing mount path with '..' traversal")
            args.append(f"--mount=type=bind,source={src},target={dst},readonly")
        args.append(self.image)
        return args

    @staticmethod
    def validate_docker_args(args: Sequence[str]) -> Tuple[bool, List[str]]:
        """
        Validates a docker run command vector against ZeroStack credential-free VPC requirements.
        Returns `(ok, violations)`.
        """
        violations: List[str] = []
        joined = [str(a) for a in args]
        has_readonly = "--read-only" in joined
        has_cap_drop_all = "--cap-drop=ALL" in joined or any(
            i + 1 < len(joined) and joined[i] == "--cap-drop" and joined[i + 1] == "ALL"
            for i in range(len(joined))
        )
        has_network_none = "--network=none" in joined or "--net=none" in joined or any(
            i + 1 < len(joined) and joined[i] in ("--network", "--net") and joined[i + 1] == "none"
            for i in range(len(joined))
        )
        has_nnp = any(
            a in ("--security-opt=no-new-privileges", "--security-opt=no-new-privileges=true", "--security-opt=no-new-privileges:true")
            for a in joined
        ) or any(
            i + 1 < len(joined) and joined[i] == "--security-opt" and joined[i + 1].startswith("no-new-privileges")
            for i in range(len(joined))
        )

        if not has_readonly:
            violations.append("Missing required --read-only rootfs flag")
        if not has_cap_drop_all:
            violations.append("Missing required --cap-drop=ALL flag")
        if not has_network_none:
            violations.append("Missing required --network=none flag")
        if not has_nnp:
            violations.append("Missing required --security-opt=no-new-privileges flag")

        for i, tok in enumerate(joined):
            low = tok.lower()
            if tok == "--privileged" or low.startswith("--privileged="):
                violations.append("Forbidden --privileged flag")
            if tok.startswith("--cap-add") or (i > 0 and joined[i - 1] == "--cap-add"):
                violations.append(f"Forbidden capability grant: {tok}")
            if tok in ("--network=host", "--net=host", "--pid=host", "--ipc=host", "--uts=host"):
                violations.append(f"Forbidden host namespace sharing: {tok}")
            if i + 1 < len(joined) and tok in ("--network", "--net", "--pid", "--ipc", "--uts") and joined[i + 1].lower() == "host":
                violations.append(f"Forbidden host namespace sharing: {tok} {joined[i + 1]}")
            if any(s in low for s in _DOCKER_SOCK_SUBSTRINGS):
                violations.append(f"Forbidden container runtime socket mount: {tok}")
            if "http_proxy=" in low or "https_proxy=" in low or "all_proxy=" in low or "allow_connect" in low:
                violations.append(f"Forbidden arbitrary proxy/CONNECT configuration: {tok}")
            if (tok == "--user" and i + 1 < len(joined) and joined[i + 1].split(":")[0] in ("0", "root")):
                violations.append("Forbidden root container user")
            if tok.startswith("--user=") and tok.split("=", 1)[1].split(":")[0] in ("0", "root"):
                violations.append("Forbidden root container user")
            if tok.startswith("--mount=") and "readonly" not in low and "/tmp" not in low:
                violations.append(f"Bind mount must be readonly: {tok}")
            if (tok == "-v" or tok == "--volume") and i + 1 < len(joined):
                spec = joined[i + 1]
                if not spec.endswith(":ro"):
                    violations.append(f"Volume mount must end with ':ro': {spec}")

        return (len(violations) == 0), violations

    @staticmethod
    def validate_uds_directory_permissions(uds_dir: str, uds_socket_path: Optional[str] = None) -> Tuple[bool, List[str]]:
        """Verifies UDS proxy directory is 0o700 and socket file (if present) is 0o600."""
        issues: List[str] = []
        if not os.path.lexists(uds_dir):
            issues.append(f"UDS directory does not exist: {uds_dir}")
            return False, issues
        dst = os.lstat(uds_dir)
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
            issues.append(f"UDS directory must be a real directory (not symlink): {uds_dir}")
        elif stat.S_IMODE(dst.st_mode) != 0o700:
            issues.append(f"UDS directory mode must be 0o700, got {oct(stat.S_IMODE(dst.st_mode))}")
        elif dst.st_uid not in (os.getuid(), 0):
            issues.append(f"UDS directory must be owned by current user or root: {uds_dir}")
        if uds_socket_path and os.path.lexists(uds_socket_path):
            real_dir = os.path.realpath(uds_dir)
            real_sock = os.path.realpath(uds_socket_path)
            if not real_sock.startswith(real_dir + os.sep):
                issues.append(f"UDS socket escapes uds_dir: {uds_socket_path}")
            sst = os.lstat(uds_socket_path)
            if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode):
                issues.append(f"UDS socket path must be a real socket: {uds_socket_path}")
            elif stat.S_IMODE(sst.st_mode) != 0o600:
                issues.append(f"UDS socket mode must be 0o600, got {oct(stat.S_IMODE(sst.st_mode))}")
        return (len(issues) == 0), issues


class CredentialFreeSandbox:
    """Diagnostic-only auditor checking worker environments for leaked credential variables."""

    @staticmethod
    def audit_environment(env: Optional[Mapping[str, str]] = None) -> SandboxAuditReport:
        """
        Inspects environment variable NAMES only (values are NEVER copied, hashed, or echoed).
        """
        source = os.environ if env is None else env
        flagged: List[str] = []
        cats: List[str] = []
        for name in sorted(source.keys()):
            val = source.get(name, "")
            if not isinstance(val, str) or not val:
                continue
            for cat, pat in _FORBIDDEN_ENV_PATTERNS:
                if pat.search(name):
                    flagged.append(name)
                    if cat not in cats:
                        cats.append(cat)
                    break
        return SandboxAuditReport(
            clean=(len(flagged) == 0),
            flagged_var_names=tuple(flagged),
            categories=tuple(cats),
        )


__all__ = [
    "SandboxAuditReport",
    "AgentContainerProfile",
    "CredentialFreeSandbox",
]
