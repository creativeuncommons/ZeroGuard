#!/usr/bin/env python3
"""
ZeroGuard v2.0 — Monotonic Killswitch Controller, Client & Authenticated Envelopes
===================================================================================
Pure Python standard library implementation conforming to CONFORMANCE_SPEC.md §6:
- Scopes: `global`, `tenant`, `team`, `provider`, `agent`, `tool`.
- Receipt statuses: `command_accepted` < `worker_acknowledged` < `enforcement_confirmed`
  (strict monotonic progression; client install emits `worker_acknowledged`).
- Strict RFC 8785 JCS HMAC-SHA256 envelopes (bounded signed i64 fields;
  NO non-repudiation claim).
- Cross-process monotonic generation allocation inside SQLite `BEGIN IMMEDIATE`
  transactions (never trusts stale in-memory cache; persists initial healthy state).
- Authority temporal freshness enforcement on client apply: rejects already-expired
  envelopes against `wall_clock_ms` and caps local monotonic lease to
  `min(lease_duration_ms, state.lease_expires_at_ms - wall_now_ms)`.
- Mandatory lease coverage: defaults `required_lease_scopes` to ALL supplied scopes
  plus `global:all`; rejects empty `required_lease_scopes=[]`.
- Equal-generation acceptance requires matching authenticated `state_digest`
  (missing previous digest fails closed!).

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

INT64_MAX = (1 << 63) - 1
KILLSWITCH_MAC_DOMAIN = "zerostack.killswitch.v1"
MIN_KILLSWITCH_KEY_BYTES = 32
VALID_KILLSWITCH_SCOPES = frozenset({"global", "tenant", "team", "provider", "agent", "tool"})
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_NONNEG_DEC_RE = re.compile(r"^(?:0|[1-9][0-9]{0,18})$")


class KillswitchReceiptStatus(str, Enum):
    COMMAND_ACCEPTED = "command_accepted"
    WORKER_ACKNOWLEDGED = "worker_acknowledged"
    ENFORCEMENT_CONFIRMED = "enforcement_confirmed"


_RECEIPT_RANK = {
    KillswitchReceiptStatus.COMMAND_ACCEPTED: 1,
    KillswitchReceiptStatus.WORKER_ACKNOWLEDGED: 2,
    KillswitchReceiptStatus.ENFORCEMENT_CONFIRMED: 3,
}


@dataclass(frozen=True)
class KillswitchState:
    scope_type: str
    scope_id: str
    active_killed: bool
    generation: int
    lease_expires_at_ms: int
    reason: str = ""
    issued_at_ms: int = 0
    state_digest: str = ""

    def __post_init__(self) -> None:
        if type(self.scope_type) is not str or self.scope_type not in VALID_KILLSWITCH_SCOPES:
            raise ValueError(f"Invalid killswitch scope_type: {self.scope_type!r}")
        if type(self.scope_id) is not str or not self.scope_id or _CONTROL_RE.search(self.scope_id):
            raise ValueError("Invalid killswitch scope_id")
        if type(self.active_killed) is not bool:
            raise ValueError("active_killed must be a real bool")
        for label, val in (
            ("generation", self.generation),
            ("lease_expires_at_ms", self.lease_expires_at_ms),
            ("issued_at_ms", self.issued_at_ms),
        ):
            if type(val) is not int or val < 0 or val > INT64_MAX:
                raise ValueError(f"{label} must be an int in [0, i64::MAX]")
        computed = compute_killswitch_state_digest(
            scope_type=self.scope_type,
            scope_id=self.scope_id,
            active_killed=self.active_killed,
            generation=self.generation,
            reason=self.reason,
        )
        if self.state_digest and self.state_digest != computed:
            raise ValueError("Provided state_digest does not match canonical killswitch state")
        object.__setattr__(self, "state_digest", computed)

    @property
    def scope_key(self) -> str:
        return f"{self.scope_type}:{self.scope_id}"


@dataclass(frozen=True)
class KillswitchDecision:
    allowed: bool
    decision: str  # "ALLOW" | "ALLOW_DEGRADED" | "DENY"
    error_code: Optional[str] = None
    reason: str = ""
    matched_scope: Optional[str] = None


@dataclass(frozen=True)
class KillswitchApplyResult:
    accepted: bool
    lease_renewed: bool
    error_code: Optional[str] = None
    reason: str = ""
    receipt_status: Optional[KillswitchReceiptStatus] = None


def _is_sqlite_wal_reset_safe(sqlite_version: Optional[str] = None) -> bool:
    raw = sqlite_version or sqlite3.sqlite_version
    nums = []
    for p in raw.split(".")[:3]:
        m = re.match(r"^([0-9]+)", p)
        nums.append(int(m.group(1)) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    maj, mino, pat = nums[0], nums[1], nums[2]
    return (maj, mino, pat) >= (3, 51, 3) or (maj == 3 and mino == 50 and pat >= 7) or (maj == 3 and mino == 44 and pat >= 6)


def _check_sqlite_wal_safety(*, single_coordinator: bool = False, vendor_backport_attested: bool = False) -> None:
    if type(single_coordinator) is not bool or type(vendor_backport_attested) is not bool:
        raise ValueError("SQLite WAL safety flags must be strict booleans")
    if not (_is_sqlite_wal_reset_safe() or single_coordinator or vendor_backport_attested):
        raise RuntimeError(
            f"SQLITE_WAL_UNSAFE: SQLite {sqlite3.sqlite_version} is outside patched WAL-reset branches "
            f"(>=3.51.3, 3.50.x>=3.50.7, 3.44.x>=3.44.6); pass single_coordinator=True or vendor_backport_attested=True."
        )


def _utf16_sort_key(s: str) -> bytes:
    """RFC 8785 §3.2.3 UTF-16 code-unit sorting key (big-endian)."""
    return s.encode("utf-16-be")


def _jcs_dumps_stdlib(obj: Any, _depth: int = 0) -> str:
    """Self-contained pure-stdlib RFC 8785 JSON canonicalizer for killswitch envelopes."""
    if _depth > 64:
        raise ValueError("JSON nesting depth exceeds 64")
    if obj is None:
        return "null"
    t = type(obj)
    if t is bool:
        return "true" if obj else "false"
    if t is int:
        if obj < -(1 << 53) + 1 or obj > (1 << 53) - 1:
            raise ValueError("Integer outside IEEE 754 safe range")
        return str(obj)
    if t is str:
        # Reject unpaired UTF-16 surrogates
        obj.encode("utf-8", errors="strict")
        return json.dumps(obj, ensure_ascii=False)
    if t is list:
        return "[" + ",".join(_jcs_dumps_stdlib(v, _depth + 1) for v in obj) + "]"
    if t is dict:
        items = []
        for k in sorted(obj.keys(), key=_utf16_sort_key):
            if type(k) is not str:
                raise ValueError("JSON object keys must be strings")
            k.encode("utf-8", errors="strict")
            items.append(json.dumps(k, ensure_ascii=False) + ":" + _jcs_dumps_stdlib(obj[k], _depth + 1))
        return "{" + ",".join(items) + "}"
    raise ValueError(f"Unsupported type for JCS canonicalization: {t.__name__}")


def _canon_dumps(obj: Any) -> str:
    return _jcs_dumps_stdlib(obj)


def compute_killswitch_state_digest(
    *,
    scope_type: str,
    scope_id: str,
    active_killed: bool,
    generation: int,
    reason: str = "",
) -> str:
    body = {
        "active_killed": active_killed,
        "generation": str(generation),
        "reason": reason,
        "scope_id": scope_id,
        "scope_type": scope_type,
    }
    return hashlib.sha256(_canon_dumps(body).encode("utf-8")).hexdigest()


def sign_killswitch_envelope(
    state: KillswitchState,
    secret: bytes,
    kid: str,
    *,
    lease_duration_ms: int = 30_000,
    envelope_version: int = 1,
) -> Dict[str, Any]:
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < MIN_KILLSWITCH_KEY_BYTES:
        raise ValueError(f"Killswitch HMAC key must be >= {MIN_KILLSWITCH_KEY_BYTES} bytes")
    if type(kid) is not str or not kid or _CONTROL_RE.search(kid):
        raise ValueError("Invalid kid")
    if type(lease_duration_ms) is not int or lease_duration_ms <= 0 or lease_duration_ms > INT64_MAX:
        raise ValueError("lease_duration_ms must be a positive int <= i64::MAX")
    payload = {
        "scope_type": state.scope_type,
        "scope_id": state.scope_id,
        "active_killed": state.active_killed,
        "generation": str(state.generation),
        "issued_at_ms": str(state.issued_at_ms),
        "lease_expires_at_ms": str(state.lease_expires_at_ms),
        "lease_duration_ms": str(lease_duration_ms),
        "reason": state.reason,
        "state_digest": state.state_digest,
    }
    mac_obj = {
        "alg": "HS256",
        "domain": KILLSWITCH_MAC_DOMAIN,
        "envelope_version": envelope_version,
        "kid": kid,
        "payload": payload,
    }
    sig = hmac.new(bytes(secret), _canon_dumps(mac_obj).encode("utf-8"), hashlib.sha256).digest()
    return {
        "envelope_version": envelope_version,
        "alg": "HS256",
        "kid": kid,
        "payload": payload,
        "sig": base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"),
    }


def verify_killswitch_envelope(
    envelope: Mapping[str, Any],
    keyring: Mapping[str, bytes],
) -> Tuple[bool, Optional[KillswitchState], int, str]:
    if not isinstance(envelope, Mapping):
        return False, None, 0, "Envelope must be a mapping"
    if set(envelope.keys()) != {"envelope_version", "alg", "kid", "payload", "sig"}:
        return False, None, 0, "Envelope must have exact 5 keys"
    if type(envelope["envelope_version"]) is not int or envelope["envelope_version"] != 1:
        return False, None, 0, "Unsupported envelope_version"
    if type(envelope["alg"]) is not str or envelope["alg"] != "HS256":
        return False, None, 0, "Unsupported alg"
    kid = envelope["kid"]
    if type(kid) is not str or kid not in keyring:
        return False, None, 0, "Unknown killswitch kid"
    secret = keyring[kid]
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < MIN_KILLSWITCH_KEY_BYTES:
        return False, None, 0, "Killswitch key too short"
    sig = envelope["sig"]
    if type(sig) is not str or not _B64URL_RE.fullmatch(sig):
        return False, None, 0, "Malformed signature encoding"
    payload = envelope["payload"]
    if not isinstance(payload, dict):
        return False, None, 0, "Payload must be an object"

    mac_obj = {
        "alg": "HS256",
        "domain": KILLSWITCH_MAC_DOMAIN,
        "envelope_version": 1,
        "kid": kid,
        "payload": payload,
    }
    try:
        canon_bytes = _canon_dumps(mac_obj).encode("utf-8")
    except Exception:
        return False, None, 0, "Malformed killswitch envelope payload (JCS canonicalization failed)"
    expected_mac = hmac.new(bytes(secret), canon_bytes, hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_mac).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(expected_b64.encode("ascii"), sig.encode("ascii")):
        return False, None, 0, "Killswitch HMAC mismatch"

    try:
        gen_s = payload["generation"]
        iss_s = payload["issued_at_ms"]
        exp_s = payload["lease_expires_at_ms"]
        dur_s = payload["lease_duration_ms"]
        for label, raw in (("generation", gen_s), ("issued_at_ms", iss_s), ("lease_expires_at_ms", exp_s), ("lease_duration_ms", dur_s)):
            if type(raw) is not str or not _NONNEG_DEC_RE.fullmatch(raw) or int(raw) > INT64_MAX:
                return False, None, 0, f"Field {label} must be canonical non-negative i64 decimal string"
        iss_ms = int(iss_s)
        exp_ms = int(exp_s)
        dur_ms = int(dur_s)
        if dur_ms <= 0 or exp_ms < iss_ms:
            return False, None, 0, "Invalid lease interval"
        state = KillswitchState(
            scope_type=payload["scope_type"],
            scope_id=payload["scope_id"],
            active_killed=payload["active_killed"],
            generation=int(gen_s),
            issued_at_ms=iss_ms,
            lease_expires_at_ms=exp_ms,
            reason=str(payload.get("reason", "")),
            state_digest=str(payload.get("state_digest", "")),
        )
        return True, state, dur_ms, ""
    except Exception as exc:
        return False, None, 0, f"Malformed killswitch payload: {exc}"


def evaluate_killswitch_decision(
    *,
    active_killed: bool,
    incoming_generation: int,
    last_verified_generation: int,
    incoming_state_digest: str,
    last_verified_state_digest: Optional[str],
    now_ms: int,
    lease_expires_at_ms: int,
    is_sensitive_or_mutating: bool = True,
    is_authorized_health_check: bool = False,
) -> Tuple[bool, str, Optional[str]]:
    """
    Pure CONFORMANCE_SPEC.md §6 decision kernel shared with Rust `evaluate_killswitch_rs`.
    Equal generation ALWAYS requires a present, matching authenticated digest.
    """
    if incoming_generation < last_verified_generation:
        return False, "DENY", "KILLSWITCH_STALE_GENERATION"
    if incoming_generation == last_verified_generation:
        if last_verified_state_digest is None or not hmac.compare_digest(
            incoming_state_digest.encode("utf-8"), last_verified_state_digest.encode("utf-8")
        ):
            return False, "DENY", "KILLSWITCH_CONFLICTING_STATE"
    if active_killed:
        return True, "DENY", "KILLSWITCH_ACTIVE"
    if now_ms >= lease_expires_at_ms:
        if is_authorized_health_check and not is_sensitive_or_mutating:
            return True, "ALLOW_DEGRADED", None
        return True, "DENY", "KILLSWITCH_LEASE_EXPIRED"
    return True, "ALLOW", None


def _default_clock_ms() -> int:
    return time.time_ns() // 1_000_000


def _default_mono_ms() -> int:
    return time.monotonic_ns() // 1_000_000


def _is_nonpersistent_sqlite_path(db_path: str) -> bool:
    s = db_path.strip()
    return not s or s == ":memory:" or "mode=memory" in s.lower()


def _open_wal_sqlite(db_path: str) -> sqlite3.Connection:
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None, check_same_thread=False)
    jm_row = conn.execute("PRAGMA journal_mode=WAL;").fetchone()
    jm = str(jm_row[0]).lower() if jm_row else ""
    if jm != "wal":
        conn.close()
        raise RuntimeError(f"SQLITE_WAL_UNSAFE: Failed to enable SQLite WAL journal_mode (got {jm!r})")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA busy_timeout=500;")
    return conn


class KillswitchController:
    """
    Authoritative Killswitch controller issuing strictly monotonic signed envelopes.
    Allocates generations inside SQLite `BEGIN IMMEDIATE` transactions so multiple
    processes sharing the DB never issue conflicting or regressed generations.
    """

    def __init__(
        self,
        signing_key: bytes,
        kid: str,
        *,
        db_path: Optional[str] = None,
        lease_duration_ms: int = 30_000,
        clock_ms: Optional[Callable[[], int]] = None,
        deployment_profile: str = "Solo/Local",
        allow_in_memory: Optional[bool] = None,
        single_coordinator: bool = False,
        vendor_backport_attested: bool = False,
    ):
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) < MIN_KILLSWITCH_KEY_BYTES:
            raise ValueError(f"signing_key must be >= {MIN_KILLSWITCH_KEY_BYTES} bytes")
        if type(kid) is not str or not kid:
            raise ValueError("kid must be non-empty")
        if type(lease_duration_ms) is not int or lease_duration_ms <= 0 or lease_duration_ms > INT64_MAX:
            raise ValueError("lease_duration_ms must be > 0 and <= i64::MAX")
        if (db_path is None or _is_nonpersistent_sqlite_path(db_path)) and deployment_profile != "Solo/Local" and allow_in_memory is not True:
            raise ValueError("Durable persistent db_path is required for KillswitchController outside Solo/Local (or pass allow_in_memory=True for tests)")
        self._key = bytes(signing_key)
        self._kid = kid
        self._lease_duration_ms = lease_duration_ms
        self._clock_ms = clock_ms or _default_clock_ms
        self._lock = threading.RLock()
        self._states: Dict[str, KillswitchState] = {}
        self._receipts: Dict[str, KillswitchReceiptStatus] = {}
        self._conn: Optional[sqlite3.Connection] = None
        self._closed: bool = False
        if db_path is not None:
            _check_sqlite_wal_safety(
                single_coordinator=single_coordinator,
                vendor_backport_attested=vendor_backport_attested,
            )
            self._conn = _open_wal_sqlite(db_path)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS killswitch_states (
                    scope_key TEXT PRIMARY KEY,
                    scope_type TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    active_killed INTEGER NOT NULL,
                    generation INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    state_digest TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                )
                """
            )
            self._load_persisted()

    def _load_persisted(self) -> None:
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT scope_type, scope_id, active_killed, generation, reason, state_digest, updated_at_ms FROM killswitch_states"
        ).fetchall()
        for st, sid, killed, gen, reason, digest, updated in rows:
            self._states[f"{st}:{sid}"] = KillswitchState(
                scope_type=str(st),
                scope_id=str(sid),
                active_killed=bool(killed),
                generation=int(gen),
                lease_expires_at_ms=0,
                issued_at_ms=int(updated),
                reason=str(reason),
                state_digest=str(digest),
            )

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def set_scope_state(
        self,
        scope_type: str,
        scope_id: str,
        *,
        killed: bool,
        reason: str = "",
        lease_duration_ms: Optional[int] = None,
    ) -> Tuple[Dict[str, Any], KillswitchReceiptStatus]:
        if type(killed) is not bool:
            raise ValueError("killed must be a real bool")
        dur = self._lease_duration_ms if lease_duration_ms is None else lease_duration_ms
        if type(dur) is not int or dur <= 0 or dur > INT64_MAX:
            raise ValueError("lease_duration_ms must be a positive int <= i64::MAX")
        now_ms = int(self._clock_ms())
        if now_ms < 0 or now_ms + dur > INT64_MAX:
            raise ValueError("clock_ms + lease_duration_ms exceeds i64::MAX")
        key = f"{scope_type}:{scope_id}"
        with self._lock:
            if self._closed:
                raise RuntimeError("KillswitchController is closed")
            if self._conn is not None:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = self._conn.execute(
                        "SELECT generation FROM killswitch_states WHERE scope_key = ?", (key,)
                    ).fetchone()
                    next_gen = (int(row[0]) + 1) if row is not None else 1
                    st = KillswitchState(
                        scope_type=scope_type, scope_id=scope_id, active_killed=killed,
                        generation=next_gen, issued_at_ms=now_ms, lease_expires_at_ms=now_ms + dur, reason=reason,
                    )
                    # Build signed envelope BEFORE mutating DB
                    env = sign_killswitch_envelope(st, self._key, self._kid, lease_duration_ms=dur)
                    self._conn.execute(
                        """
                        INSERT INTO killswitch_states (scope_key, scope_type, scope_id, active_killed, generation, reason, state_digest, updated_at_ms)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(scope_key) DO UPDATE SET
                            active_killed=excluded.active_killed,
                            generation=excluded.generation,
                            reason=excluded.reason,
                            state_digest=excluded.state_digest,
                            updated_at_ms=excluded.updated_at_ms
                        WHERE excluded.generation > killswitch_states.generation
                        """,
                        (key, st.scope_type, st.scope_id, 1 if st.active_killed else 0, st.generation, st.reason, st.state_digest, now_ms),
                    )
                    self._conn.execute("COMMIT;")
                except Exception:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK;")
                    raise
            else:
                prev = self._states.get(key)
                next_gen = (prev.generation + 1) if prev is not None else 1
                st = KillswitchState(
                    scope_type=scope_type, scope_id=scope_id, active_killed=killed,
                    generation=next_gen, issued_at_ms=now_ms, lease_expires_at_ms=now_ms + dur, reason=reason,
                )
                env = sign_killswitch_envelope(st, self._key, self._kid, lease_duration_ms=dur)
            self._states[key] = st
            self._receipts[f"{key}@{next_gen}"] = KillswitchReceiptStatus.COMMAND_ACCEPTED
            return env, KillswitchReceiptStatus.COMMAND_ACCEPTED

    def issue_heartbeat(self, scope_type: str, scope_id: str, *, lease_duration_ms: Optional[int] = None) -> Dict[str, Any]:
        dur = self._lease_duration_ms if lease_duration_ms is None else lease_duration_ms
        if type(dur) is not int or dur <= 0 or dur > INT64_MAX:
            raise ValueError("lease_duration_ms must be a positive int <= i64::MAX")
        now_ms = int(self._clock_ms())
        if now_ms < 0 or now_ms + dur > INT64_MAX:
            raise ValueError("clock_ms + lease_duration_ms exceeds i64::MAX")
        key = f"{scope_type}:{scope_id}"
        with self._lock:
            if self._closed:
                raise RuntimeError("KillswitchController is closed")
            if self._conn is not None:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = self._conn.execute(
                        "SELECT scope_type, scope_id, active_killed, generation, reason FROM killswitch_states WHERE scope_key = ?",
                        (key,),
                    ).fetchone()
                    if row is None:
                        st = KillswitchState(
                            scope_type=scope_type, scope_id=scope_id, active_killed=False,
                            generation=1, issued_at_ms=now_ms, lease_expires_at_ms=now_ms + dur, reason="healthy",
                        )
                        env = sign_killswitch_envelope(st, self._key, self._kid, lease_duration_ms=dur)
                        self._conn.execute(
                            "INSERT INTO killswitch_states (scope_key, scope_type, scope_id, active_killed, generation, reason, state_digest, updated_at_ms) VALUES (?, ?, ?, 0, 1, ?, ?, ?)",
                            (key, st.scope_type, st.scope_id, st.reason, st.state_digest, now_ms),
                        )
                    else:
                        st = KillswitchState(
                            scope_type=str(row[0]), scope_id=str(row[1]), active_killed=bool(row[2]),
                            generation=int(row[3]), issued_at_ms=now_ms, lease_expires_at_ms=now_ms + dur, reason=str(row[4]),
                        )
                        env = sign_killswitch_envelope(st, self._key, self._kid, lease_duration_ms=dur)
                    self._conn.execute("COMMIT;")
                except Exception:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK;")
                    raise
            else:
                prev = self._states.get(key)
                if prev is None:
                    st = KillswitchState(
                        scope_type=scope_type, scope_id=scope_id, active_killed=False,
                        generation=1, issued_at_ms=now_ms, lease_expires_at_ms=now_ms + dur, reason="healthy",
                    )
                else:
                    st = KillswitchState(
                        scope_type=prev.scope_type, scope_id=prev.scope_id, active_killed=prev.active_killed,
                        generation=prev.generation, issued_at_ms=now_ms, lease_expires_at_ms=now_ms + dur, reason=prev.reason,
                    )
                env = sign_killswitch_envelope(st, self._key, self._kid, lease_duration_ms=dur)
            self._states[key] = st
            return env

    def record_worker_ack(self, scope_key: str, generation: int, *, confirmed: bool = False) -> KillswitchReceiptStatus:
        target = KillswitchReceiptStatus.ENFORCEMENT_CONFIRMED if confirmed else KillswitchReceiptStatus.WORKER_ACKNOWLEDGED
        rkey = f"{scope_key}@{generation}"
        with self._lock:
            cur = self._receipts.get(rkey)
            if cur is not None and _RECEIPT_RANK[target] < _RECEIPT_RANK[cur]:
                return cur
            self._receipts[rkey] = target
            return target


@dataclass
class _ClientScopeEntry:
    state: KillswitchState
    received_mono_ms: int
    effective_lease_ms: int


class KillswitchClient:
    """
    Fail-closed worker-side killswitch client tracking lease elapsed age via monotonic clock
    and validating authority expiry on apply so historical envelopes cannot mint fresh leases.
    """

    def __init__(
        self,
        keyring: Mapping[str, bytes],
        *,
        mono_clock_ms: Optional[Callable[[], int]] = None,
        wall_clock_ms: Optional[Callable[[], int]] = None,
        high_water_db_path: Optional[str] = None,
        single_coordinator: bool = False,
        vendor_backport_attested: bool = False,
    ):
        self._keyring = {k: bytes(v) for k, v in keyring.items()}
        self._mono_ms = mono_clock_ms or _default_mono_ms
        self._wall_ms = wall_clock_ms or _default_clock_ms
        self._lock = threading.RLock()
        self._entries: Dict[str, _ClientScopeEntry] = {}
        self._hw_conn: Optional[sqlite3.Connection] = None
        if high_water_db_path is not None:
            _check_sqlite_wal_safety(
                single_coordinator=single_coordinator,
                vendor_backport_attested=vendor_backport_attested,
            )
            self._hw_conn = _open_wal_sqlite(high_water_db_path)
            self._hw_conn.execute(
                "CREATE TABLE IF NOT EXISTS ks_high_water ("
                "scope_key TEXT PRIMARY KEY, "
                "generation INTEGER NOT NULL, "
                "active_killed INTEGER NOT NULL DEFAULT 0, "
                "issued_at_ms INTEGER NOT NULL DEFAULT 0, "
                "state_digest TEXT NOT NULL)"
            )
            # Migrate older ks_high_water schemas missing active_killed / issued_at_ms
            hw_cols = {str(r[1]) for r in self._hw_conn.execute("PRAGMA table_info(ks_high_water)").fetchall()}
            if "active_killed" not in hw_cols:
                self._hw_conn.execute("ALTER TABLE ks_high_water ADD COLUMN active_killed INTEGER NOT NULL DEFAULT 0")
            if "issued_at_ms" not in hw_cols:
                self._hw_conn.execute("ALTER TABLE ks_high_water ADD COLUMN issued_at_ms INTEGER NOT NULL DEFAULT 0")
            # Load persisted generation, active_killed, issued_at_ms, and digest floor with EXPIRED lease
            for sk, gen, killed, iss_ms, dig in self._hw_conn.execute(
                "SELECT scope_key, generation, active_killed, issued_at_ms, state_digest FROM ks_high_water"
            ).fetchall():
                st_type, st_id = str(sk).split(":", 1)
                loaded_state = KillswitchState(
                    scope_type=st_type, scope_id=st_id, active_killed=bool(killed),
                    generation=int(gen), lease_expires_at_ms=0, issued_at_ms=int(iss_ms), reason="restart_floor",
                )
                object.__setattr__(loaded_state, "state_digest", str(dig))
                self._entries[str(sk)] = _ClientScopeEntry(
                    state=loaded_state,
                    received_mono_ms=0,
                    effective_lease_ms=0,
                )

    def close(self) -> None:
        with self._lock:
            if self._hw_conn is not None:
                try:
                    self._hw_conn.close()
                finally:
                    self._hw_conn = None

    def apply_envelope(
        self,
        envelope: Mapping[str, Any],
        *,
        from_authority_heartbeat: bool = False,
    ) -> KillswitchApplyResult:
        ok, state, dur_ms, err = verify_killswitch_envelope(envelope, self._keyring)
        if not ok or state is None:
            return KillswitchApplyResult(False, False, "KILLSWITCH_ENVELOPE_INVALID", err)

        now_mono = int(self._mono_ms())
        wall_now = int(self._wall_ms())
        key = state.scope_key
        with self._lock:
            cur = self._entries.get(key)
            if cur is not None:
                if state.generation < cur.state.generation:
                    return KillswitchApplyResult(
                        False, False, "KILLSWITCH_STALE_GENERATION",
                        f"Rejected stale generation {state.generation} < {cur.state.generation}",
                    )
                if state.generation == cur.state.generation:
                    if not hmac.compare_digest(state.state_digest.encode("utf-8"), cur.state.state_digest.encode("utf-8")):
                        return KillswitchApplyResult(
                            False, False, "KILLSWITCH_CONFLICTING_STATE",
                            f"Rejected conflicting state at equal generation {state.generation}",
                        )
                    if from_authority_heartbeat and state.issued_at_ms > cur.state.issued_at_ms:
                        if wall_now >= state.lease_expires_at_ms:
                            return KillswitchApplyResult(False, False, "KILLSWITCH_LEASE_EXPIRED", "Authority heartbeat already expired")
                        eff_lease = min(dur_ms, state.lease_expires_at_ms - wall_now)
                        if self._hw_conn is not None:
                            try:
                                self._hw_conn.execute("BEGIN IMMEDIATE;")
                                row = self._hw_conn.execute(
                                    "SELECT generation, state_digest, issued_at_ms FROM ks_high_water WHERE scope_key = ?", (key,)
                                ).fetchone()
                                if row is not None:
                                    db_gen, db_dig, db_iss = int(row[0]), str(row[1]), int(row[2])
                                    if state.generation < db_gen:
                                        self._hw_conn.execute("ROLLBACK;")
                                        return KillswitchApplyResult(False, False, "KILLSWITCH_STALE_GENERATION", f"DB generation {db_gen} > {state.generation}")
                                    if state.generation == db_gen and not hmac.compare_digest(state.state_digest.encode("utf-8"), db_dig.encode("utf-8")):
                                        self._hw_conn.execute("ROLLBACK;")
                                        return KillswitchApplyResult(False, False, "KILLSWITCH_CONFLICTING_STATE", "DB digest conflict at equal generation")
                                    if state.generation == db_gen and state.issued_at_ms < db_iss:
                                        self._hw_conn.execute("ROLLBACK;")
                                        return KillswitchApplyResult(
                                            True, False, None, "Heartbeat older than persisted issued_at_ms",
                                            receipt_status=KillswitchReceiptStatus.WORKER_ACKNOWLEDGED,
                                        )
                                self._hw_conn.execute(
                                    "INSERT INTO ks_high_water (scope_key, generation, active_killed, issued_at_ms, state_digest) VALUES (?, ?, ?, ?, ?) "
                                    "ON CONFLICT(scope_key) DO UPDATE SET generation=excluded.generation, active_killed=excluded.active_killed, "
                                    "issued_at_ms=excluded.issued_at_ms, state_digest=excluded.state_digest "
                                    "WHERE excluded.generation > ks_high_water.generation "
                                    "OR (excluded.generation = ks_high_water.generation AND excluded.issued_at_ms > ks_high_water.issued_at_ms)",
                                    (key, state.generation, 1 if state.active_killed else 0, state.issued_at_ms, state.state_digest),
                                )
                                self._hw_conn.execute("COMMIT;")
                            except BaseException:
                                try:
                                    if self._hw_conn.in_transaction:
                                        self._hw_conn.execute("ROLLBACK;")
                                except Exception:
                                    pass
                                return KillswitchApplyResult(False, False, "KILLSWITCH_PERSIST_ERROR", "Failed to persist heartbeat renewal")
                        self._entries[key] = _ClientScopeEntry(state=state, received_mono_ms=now_mono, effective_lease_ms=eff_lease)
                        return KillswitchApplyResult(
                            True, True, None, "Lease renewed by fresh authority heartbeat",
                            receipt_status=KillswitchReceiptStatus.WORKER_ACKNOWLEDGED,
                        )
                    return KillswitchApplyResult(
                        True, False, None, "Identical state accepted without lease renewal",
                        receipt_status=KillswitchReceiptStatus.WORKER_ACKNOWLEDGED,
                    )

            # Cap lease to remaining authority lifetime so replaying historical envelopes never mints a full lease
            if not state.active_killed and wall_now >= state.lease_expires_at_ms:
                eff_lease = 0
            else:
                remaining = max(0, state.lease_expires_at_ms - wall_now)
                eff_lease = min(dur_ms, remaining) if not state.active_killed else dur_ms

            # Apply verified KILL in memory BEFORE DB write so disk-full/SQLITE_BUSY can NEVER drop a kill!
            prev_entry = self._entries.get(key)
            if state.active_killed:
                self._entries[key] = _ClientScopeEntry(state=state, received_mono_ms=now_mono, effective_lease_ms=eff_lease)

            if self._hw_conn is not None:
                # Validate & persist against authoritative DB row
                try:
                    self._hw_conn.execute("BEGIN IMMEDIATE;")
                    row = self._hw_conn.execute(
                        "SELECT generation, state_digest, issued_at_ms FROM ks_high_water WHERE scope_key = ?", (key,)
                    ).fetchone()
                    if row is not None:
                        db_gen, db_dig, _db_iss = int(row[0]), str(row[1]), int(row[2])
                        if state.generation < db_gen:
                            self._hw_conn.execute("ROLLBACK;")
                            if prev_entry is not None:
                                self._entries[key] = prev_entry
                            else:
                                self._entries.pop(key, None)
                            return KillswitchApplyResult(False, False, "KILLSWITCH_STALE_GENERATION", f"DB generation {db_gen} > {state.generation}")
                        elif state.generation == db_gen and not hmac.compare_digest(state.state_digest.encode("utf-8"), db_dig.encode("utf-8")):
                            self._hw_conn.execute("ROLLBACK;")
                            if prev_entry is not None:
                                self._entries[key] = prev_entry
                            else:
                                self._entries.pop(key, None)
                            return KillswitchApplyResult(False, False, "KILLSWITCH_CONFLICTING_STATE", "DB digest conflict at equal generation")
                    self._hw_conn.execute(
                        "INSERT INTO ks_high_water (scope_key, generation, active_killed, issued_at_ms, state_digest) VALUES (?, ?, ?, ?, ?) "
                        "ON CONFLICT(scope_key) DO UPDATE SET generation=excluded.generation, active_killed=excluded.active_killed, "
                        "issued_at_ms=excluded.issued_at_ms, state_digest=excluded.state_digest "
                        "WHERE excluded.generation > ks_high_water.generation "
                        "OR (excluded.generation = ks_high_water.generation AND excluded.issued_at_ms > ks_high_water.issued_at_ms)",
                        (key, state.generation, 1 if state.active_killed else 0, state.issued_at_ms, state.state_digest),
                    )
                    self._hw_conn.execute("COMMIT;")
                except BaseException:
                    try:
                        if self._hw_conn.in_transaction:
                            self._hw_conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                    if state.active_killed:
                        return KillswitchApplyResult(
                            True, False, "KILLSWITCH_PERSIST_ERROR",
                            "Kill enforced in memory; persistence failed",
                            receipt_status=KillswitchReceiptStatus.WORKER_ACKNOWLEDGED,
                        )
                    return KillswitchApplyResult(False, False, "KILLSWITCH_PERSIST_ERROR", "Failed to persist high-water state")
            self._entries[key] = _ClientScopeEntry(state=state, received_mono_ms=now_mono, effective_lease_ms=eff_lease)
            return KillswitchApplyResult(
                True, (eff_lease > 0), None, "Killswitch state advanced",
                receipt_status=KillswitchReceiptStatus.WORKER_ACKNOWLEDGED,
            )

    def check(
        self,
        scopes: Mapping[str, str],
        *,
        is_sensitive_or_mutating: bool = True,
        is_authorized_health_check: bool = False,
        required_lease_scopes: Optional[Sequence[str]] = None,
    ) -> KillswitchDecision:
        now_mono = int(self._mono_ms())
        wall_now = int(self._wall_ms())
        with self._lock:
            check_keys = [f"{st}:{sid}" for st, sid in scopes.items()]
            if "global:all" not in check_keys:
                check_keys.insert(0, "global:all")
            for k in check_keys:
                ent = self._entries.get(k)
                if ent is not None and ent.state.active_killed:
                    return KillswitchDecision(
                        False, "DENY", "KILLSWITCH_ACTIVE",
                        f"Killswitch active on {k} (gen={ent.state.generation}): {ent.state.reason}",
                        matched_scope=k,
                    )

            if required_lease_scopes is None:
                # Fail-closed: EVERY supplied scope (plus global:all) requires a fresh lease
                lease_keys = list(check_keys)
            else:
                lease_keys = list(required_lease_scopes)
                if not lease_keys:
                    return KillswitchDecision(
                        False, "DENY", "KILLSWITCH_LEASE_EXPIRED",
                        "Empty required_lease_scopes rejected (fail-closed)",
                    )
                if "global:all" not in lease_keys:
                    lease_keys.insert(0, "global:all")
            for lk in lease_keys:
                ent = self._entries.get(lk)
                mono_expired = ent is None or ent.effective_lease_ms <= 0 or (now_mono - ent.received_mono_ms) >= ent.effective_lease_ms
                wall_expired = ent is not None and ent.state.lease_expires_at_ms > 0 and wall_now >= ent.state.lease_expires_at_ms
                if mono_expired or wall_expired:
                    if is_authorized_health_check and not is_sensitive_or_mutating:
                        return KillswitchDecision(
                            True, "ALLOW_DEGRADED", None,
                            f"Authorized health check allowed while lease unverified/expired on {lk}",
                            matched_scope=lk,
                        )
                    return KillswitchDecision(
                        False, "DENY", "KILLSWITCH_LEASE_EXPIRED",
                        f"Killswitch lease expired or unverified on {lk}",
                        matched_scope=lk,
                    )
            return KillswitchDecision(True, "ALLOW", None, "All killswitch scopes clear and lease fresh")


__all__ = [
    "KILLSWITCH_MAC_DOMAIN",
    "VALID_KILLSWITCH_SCOPES",
    "KillswitchReceiptStatus",
    "KillswitchState",
    "KillswitchDecision",
    "KillswitchApplyResult",
    "compute_killswitch_state_digest",
    "sign_killswitch_envelope",
    "verify_killswitch_envelope",
    "evaluate_killswitch_decision",
    "KillswitchController",
    "KillswitchClient",
]
