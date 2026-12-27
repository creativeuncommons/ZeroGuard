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
    ("api_key", re.compile(r"(?:^|_)(?:API_KEY|APIKEY|API_TOKEN|OPENAI_KEY|ANTHROPIC_KEY|NPM_TOKEN|PYPI_API_TOKEN|CLOUDFLARE_API_TOKEN|GITLAB_TOKEN|CI_JOB_TOKEN|SLACK_BOT_TOKEN)(?:$|_)", re.I)),
    ("cloud_credential", re.compile(r"^(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_WEB_IDENTITY_TOKEN_FILE|AZURE_CLIENT_SECRET|AZURE_STORAGE_CONNECTION_STRING|GOOGLE_APPLICATION_CREDENTIALS|SNOWFLAKE_PASSWORD|DATABRICKS_TOKEN|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|VAULT_TOKEN|KUBECONFIG|DOCKER_AUTH_CONFIG|SSH_AUTH_SOCK)$", re.I)),
    ("secret_or_token", re.compile(r"(?:^|_)(?:SECRET|PASSWORD|PASSWD|PASS|MYSQL_PWD|PGPASSWORD|PRIVATE_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|BEARER_TOKEN|GITHUB_TOKEN|GH_TOKEN|SLACK_TOKEN|DATABASE_URL|POSTGRES_URL|REDIS_URL|CONNECTION_STRING|CREDENTIAL|CREDENTIALS|DSN)(?:$|_)", re.I)),
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DOCKER_SOCK_SUBSTRINGS = ("docker.sock", "containerd.sock", "crio.sock", "podman.sock")
_FORBIDDEN_MOUNT_SOURCES = frozenset({
    "/", "/etc", "/root", "/run", "/var/run", "/boot", "/proc", "/sys", "/dev",
    "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers",
    "/usr", "/lib", "/sbin", "/bin",
})
_FORBIDDEN_MOUNT_PREFIXES = tuple(p + "/" for p in sorted(_FORBIDDEN_MOUNT_SOURCES) if p != "/")
_ALLOWED_MOUNT_KEYS = frozenset({"type", "source", "src", "target", "dst", "destination", "readonly", "ro"})
_ALLOWED_SECURITY_OPTS = frozenset({"no-new-privileges", "no-new-privileges=true", "no-new-privileges:true"})
_ALLOWED_LOG_DRIVERS = frozenset({"none", "local", "json-file"})
_REMOTE_LOG_OPT_KEYS = frozenset({
    "syslog-address", "syslog-facility", "syslog-tls-ca-cert", "syslog-tls-cert", "syslog-tls-key",
    "gelf-address", "fluentd-address", "awslogs-region", "awslogs-group", "awslogs-stream",
    "splunk-url", "splunk-token", "gcplogs-project", "logentries-token", "loki-url",
})
_NON_ROOT_USER_RE = re.compile(r"^[1-9][0-9]*:[1-9][0-9]*$")
_MEM_LIMIT_RE = re.compile(r"^[1-9][0-9]*[bBkKmMgG]?$")
_RUNTIME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ALLOWED_DOCKER_BOOL_FLAGS = frozenset({"--rm", "--read-only", "--init"})
_ALLOWED_DOCKER_VALUE_FLAGS = frozenset({
    "--runtime", "--cap-drop", "--network", "--net", "--security-opt",
    "--user", "-u", "--memory", "-m", "--memory-swap", "--cpus", "--pids-limit",
    "--tmpfs", "--mount", "--volume", "-v", "-e", "--env", "--name",
    "--workdir", "-w", "--label", "-l", "--entrypoint", "--platform", "--pull",
    "--stop-signal", "--stop-timeout", "--log-driver", "--log-opt",
})
_SINGLETON_DOCKER_FLAGS = frozenset({"--read-only", "--network", "--user", "--runtime", "--memory", "--pids-limit"})
_FORBIDDEN_DOCKER_FLAGS = frozenset({
    "--privileged", "--device", "--device-cgroup-rule", "--volumes-from",
    "--cap-add", "--userns", "--pid", "--ipc", "--uts", "--cgroupns",
    "--env-file", "--add-host", "--sysctl", "--oom-kill-disable",
    "--group-add", "--publish", "-p", "--publish-all", "-P", "--expose",
})


def _norm_abs_posix(p: str) -> str:
    import posixpath
    # Collapse repeated leading slashes because posixpath.normpath("//") == "//"
    collapsed = re.sub(r"^/+", "/", p)
    return posixpath.normpath(collapsed)


def _is_forbidden_mount_source(src: str) -> bool:
    if not src.startswith("/") or "," in src or _CONTROL_RE.search(src):
        return True
    if ".." in src.split("/"):
        return True
    norm = _norm_abs_posix(src)
    low = norm.lower()
    if any(s in low for s in _DOCKER_SOCK_SUBSTRINGS):
        return True
    # Explicitly permit dedicated ZeroStack UDS proxy directory under /run/zerostack
    if norm == "/run/zerostack" or norm.startswith("/run/zerostack/"):
        return False
    if norm in _FORBIDDEN_MOUNT_SOURCES:
        return True
    if norm.startswith(_FORBIDDEN_MOUNT_PREFIXES):
        return True
    # Reject ancestors of forbidden directories (e.g. /var, /var/lib) and credential dotdirs
    norm_slash = norm + "/"
    if any(fp.startswith(norm_slash) for fp in _FORBIDDEN_MOUNT_SOURCES if fp != "/"):
        return True
    parts_low = [seg.lower() for seg in norm.split("/") if seg]
    if any(seg in (".ssh", ".aws", ".docker", ".kube", ".gnupg") for seg in parts_low):
        return True
    return False


def _is_forbidden_env_key(env_key: str) -> bool:
    klow = env_key.strip().lower()
    if klow in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        return True
    return any(pat.search(env_key.strip()) for _cat, pat in _FORBIDDEN_ENV_PATTERNS)


def _validate_mount_spec(raw_spec: str, *, is_mount_flag: bool) -> Optional[str]:
    if _CONTROL_RE.search(raw_spec):
        return "Control character in mount spec"
    if is_mount_flag:
        fields: Dict[str, str] = {}
        seen_raw_keys: set[str] = set()
        seen_groups: set[str] = set()
        for part in raw_spec.split(","):
            item = part.strip()
            if not item:
                return "Empty segment in --mount spec"
            if "=" in item:
                k, v = item.split("=", 1)
                klow = k.strip().lower()
                val = v.strip()
            else:
                klow = item.lower()
                val = "true"
            if klow not in _ALLOWED_MOUNT_KEYS:
                return f"Unknown or disallowed --mount option key: {klow!r}"
            if klow in seen_raw_keys:
                return f"Duplicate --mount option key: {klow!r}"
            seen_raw_keys.add(klow)
            if klow in ("source", "src"):
                grp = "source"
            elif klow in ("target", "dst", "destination"):
                grp = "target"
            elif klow in ("readonly", "ro"):
                grp = "readonly"
            else:
                grp = klow
            if grp in seen_groups:
                return f"Aliased duplicate --mount option for {grp!r}"
            seen_groups.add(grp)
            fields[grp] = val
        mtype = fields.get("type", "volume").lower()
        if mtype != "bind":
            return "Only type=bind mounts are permitted in --mount"
        src = fields.get("source", "")
        dst = fields.get("target", "")
        if not src or not dst or not dst.startswith("/") or ".." in dst.split("/"):
            return "Invalid bind mount source/target"
        if _is_forbidden_mount_source(src):
            return "Forbidden bind mount source"
        ro_val = fields.get("readonly", "").lower()
        if ro_val not in ("true", "1"):
            return "Bind mount must be readonly=true"
        return None
    # -v / --volume syntax: source:target[:options]
    parts = raw_spec.split(":")
    if len(parts) < 3:
        return "Volume mount must include ':ro' option"
    src, dst, opts = parts[0], parts[1], parts[2]
    if _is_forbidden_mount_source(src):
        return "Forbidden volume mount source"
    if not dst.startswith("/") or ".." in dst.split("/") or "," in dst:
        return "Invalid volume mount target"
    opt_set = {o.strip().lower() for o in opts.split(",") if o.strip()}
    if "ro" not in opt_set or "rw" in opt_set:
        return "Volume mount must specify ':ro' without 'rw'"
    return None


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
        if (
            type(self.image) is not str
            or not self.image.strip()
            or self.image.strip().startswith("-")
            or _CONTROL_RE.search(self.image)
        ):
            raise ValueError("image must be a non-empty control-free string not starting with '-'")
        if type(self.pids_limit) is not int or self.pids_limit < 1 or self.pids_limit > 4096:
            raise ValueError("pids_limit must be an int between 1 and 4096")
        if type(self.user) is not str or not _NON_ROOT_USER_RE.fullmatch(self.user):
            raise ValueError("user must be non-root numeric '<uid>:<gid>' (e.g. '65532:65532')")
        if self.runtime is not None and (type(self.runtime) is not str or not _RUNTIME_RE.fullmatch(self.runtime)):
            raise ValueError("runtime must be a simple identifier (e.g. 'runsc')")
        if type(self.memory_limit) is not str or not _MEM_LIMIT_RE.fullmatch(self.memory_limit):
            raise ValueError("memory_limit must be a positive Docker memory string (e.g. '512m')")
        if type(self.tmpfs_size) is not str or not _MEM_LIMIT_RE.fullmatch(self.tmpfs_size):
            raise ValueError("tmpfs_size must be a positive Docker size string (e.g. '64m')")
        if (
            ".." in self.uds_proxy_dir.split("/")
            or not self.uds_proxy_dir.startswith("/")
            or "," in self.uds_proxy_dir
            or _CONTROL_RE.search(self.uds_proxy_dir)
        ):
            raise ValueError("uds_proxy_dir must be an absolute path without '..' or ','")
        if "/" in self.uds_socket_name or ".." in self.uds_socket_name or not self.uds_socket_name or _CONTROL_RE.search(self.uds_socket_name):
            raise ValueError("uds_socket_name must be a single filename segment")
        for src, dst in self.extra_readonly_mounts:
            if _is_forbidden_mount_source(src):
                raise ValueError(f"Refusing forbidden extra_readonly_mounts source: {src!r}")
            if not dst.startswith("/") or ".." in dst.split("/") or "," in dst or _CONTROL_RE.search(dst):
                raise ValueError(f"Refusing invalid extra_readonly_mounts target: {dst!r}")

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
            "-e",
            f"ZEROSTACK_GATEWAY_UDS=/run/zerostack/{self.uds_socket_name}",
        ]
        if self.runtime:
            args.insert(2, f"--runtime={self.runtime}")
        for src, dst in self.extra_readonly_mounts:
            args.append(f"--mount=type=bind,source={src},target={dst},readonly")
        args.append(self.image)
        ok, issues = self.validate_docker_args(args)
        if not ok:
            raise ValueError(f"Generated Docker args failed self-validation: {issues}")
        return args

    @staticmethod
    def validate_docker_args(args: Sequence[str]) -> Tuple[bool, List[str]]:
        """
        Structurally parses `docker run` options strictly BEFORE the `<image>` operand
        against ZeroStack credential-free VPC requirements. Returns `(ok, violations)`.
        """
        violations: List[str] = []
        toks = [str(a) for a in args]
        if not toks:
            return False, ["Empty docker command vector"]
        # Locate `run` subcommand (supports ["docker", "run", ...] or ["run", ...])
        idx = 0
        if toks[0].lower() in ("docker", "podman"):
            idx = 1
        if idx >= len(toks) or toks[idx] != "run":
            return False, ["Command vector must invoke 'run' subcommand"]
        idx += 1

        has_readonly = False
        has_cap_drop_all = False
        has_network_none = False
        has_nnp = False
        has_memory = False
        has_pids_limit = False
        has_safe_tmpfs = False
        user_val: Optional[str] = None
        seen_singletons: set[str] = set()
        found_image = False

        def _canonical_flag(f: str) -> str:
            if f == "--net":
                return "--network"
            if f == "-u":
                return "--user"
            if f == "-m":
                return "--memory"
            return f

        while idx < len(toks):
            tok = toks[idx]
            if tok == "--":
                idx += 1
                if idx < len(toks):
                    found_image = True
                break
            if not tok.startswith("-") or tok == "-":
                # First non-option token is `<image>`; everything after is container CMD!
                found_image = True
                break

            if "=" in tok:
                flag, val = tok.split("=", 1)
                has_eq = True
            elif len(tok) > 2 and tok[:2] in ("-v", "-u", "-e", "-m", "-p") and not tok.startswith("--"):
                flag, val = tok[:2], tok[2:]
                has_eq = True
            else:
                flag, val = tok, ""
                has_eq = False

            low_flag = flag.lower()
            canon = _canonical_flag(low_flag)

            if low_flag in _FORBIDDEN_DOCKER_FLAGS:
                violations.append(f"Forbidden docker flag: {tok}")
                idx += 1 if (has_eq or low_flag in ("--privileged", "--oom-kill-disable", "-p", "--publish-all")) else 2
                continue

            if low_flag in _ALLOWED_DOCKER_BOOL_FLAGS:
                if has_eq:
                    vlow = val.strip().lower()
                    if canon == "--read-only":
                        if canon in seen_singletons:
                            violations.append("Duplicate --read-only flag")
                        seen_singletons.add(canon)
                        if vlow in ("true", "1", ""):
                            has_readonly = True
                        else:
                            violations.append(f"Conflicting --read-only override: {tok}")
                else:
                    if canon == "--read-only":
                        if canon in seen_singletons:
                            violations.append("Duplicate --read-only flag")
                        seen_singletons.add(canon)
                        has_readonly = True
                idx += 1
                continue

            if low_flag not in _ALLOWED_DOCKER_VALUE_FLAGS:
                violations.append(f"Unknown or unapproved docker option before image: {tok}")
                idx += 1
                continue

            if not has_eq:
                if idx + 1 >= len(toks):
                    violations.append(f"Missing value for docker option: {flag}")
                    break
                val = toks[idx + 1]
                idx += 2
            else:
                idx += 1

            vlow = val.strip().lower()
            if canon in _SINGLETON_DOCKER_FLAGS:
                if canon in seen_singletons:
                    violations.append(f"Duplicate/conflicting singleton flag: {canon}")
                seen_singletons.add(canon)

            if canon == "--cap-drop":
                if val == "ALL":
                    has_cap_drop_all = True
            elif canon == "--network":
                if vlow == "none":
                    has_network_none = True
                else:
                    violations.append(f"Disallowed --network value (must be 'none'): {val}")
            elif canon == "--security-opt":
                if vlow not in _ALLOWED_SECURITY_OPTS:
                    violations.append(f"Unapproved --security-opt value: {val.split('=', 1)[0]}")
                else:
                    has_nnp = True
            elif canon == "--user":
                user_val = val.strip()
                if not _NON_ROOT_USER_RE.fullmatch(user_val):
                    violations.append("Container user must be non-root numeric '<uid>:<gid>'")
            elif canon == "--runtime":
                if not _RUNTIME_RE.fullmatch(val.strip()):
                    violations.append("Invalid runtime value")
            elif canon == "--memory":
                if not _MEM_LIMIT_RE.fullmatch(val.strip()):
                    violations.append("Invalid memory limit")
                else:
                    has_memory = True
            elif canon == "--pids-limit":
                raw_pids = val.strip()
                if not re.fullmatch(r"[1-9][0-9]*", raw_pids) or int(raw_pids) > 4096:
                    violations.append("pids-limit must be an integer between 1 and 4096")
                else:
                    has_pids_limit = True
            elif canon == "--log-driver":
                if vlow not in _ALLOWED_LOG_DRIVERS:
                    violations.append(f"Disallowed --log-driver (must be in {sorted(_ALLOWED_LOG_DRIVERS)})")
            elif canon == "--log-opt":
                lk = val.split("=", 1)[0].strip().lower()
                if lk in _REMOTE_LOG_OPT_KEYS:
                    violations.append(f"Forbidden remote --log-opt key: {lk}")
            elif canon == "--mount":
                err = _validate_mount_spec(val, is_mount_flag=True)
                if err:
                    violations.append(err)
            elif canon in ("-v", "--volume"):
                err = _validate_mount_spec(val, is_mount_flag=False)
                if err:
                    violations.append(err)
            elif canon in ("-e", "--env"):
                ek = val.split("=", 1)[0].strip()
                # Never echo env values in violation messages (may hold credentials)
                if _is_forbidden_env_key(ek) or "allow_connect" in val.lower():
                    violations.append(f"Forbidden environment variable key: {ek}")
            elif canon == "--tmpfs":
                parts_t = val.split(":", 1)
                tpath = parts_t[0].strip()
                if tpath != "/tmp" or ".." in tpath.split("/"):
                    violations.append("Unapproved --tmpfs target (only /tmp allowed)")
                elif len(parts_t) < 2:
                    violations.append("--tmpfs=/tmp must specify noexec,nosuid")
                else:
                    topts = {o.strip().lower() for o in parts_t[1].split(",") if o.strip()}
                    if "noexec" not in topts or "nosuid" not in topts:
                        violations.append("--tmpfs=/tmp must include noexec and nosuid")
                    elif topts & {"exec", "suid", "dev"}:
                        violations.append("--tmpfs=/tmp must not include exec, suid, or dev")
                    else:
                        has_safe_tmpfs = True

        if not found_image:
            violations.append("Missing container image operand")
        if not has_readonly:
            violations.append("Missing required --read-only rootfs flag")
        if not has_cap_drop_all:
            violations.append("Missing required --cap-drop=ALL flag")
        if not has_network_none:
            violations.append("Missing required --network=none flag")
        if not has_nnp:
            violations.append("Missing required --security-opt=no-new-privileges flag")
        if user_val is None:
            violations.append("Missing required non-root --user=<uid>:<gid> flag")
        if not has_memory:
            violations.append("Missing required --memory=<limit> flag")
        if not has_pids_limit:
            violations.append("Missing required --pids-limit=<1..4096> flag")
        if not has_safe_tmpfs:
            violations.append("Missing required --tmpfs=/tmp:rw,noexec,nosuid,... flag")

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
