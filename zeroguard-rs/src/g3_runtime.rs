//! ZeroStack v2.0 Gate G3 Pure-Std Rust Runtime Parity Module (Hardened R2)
//!
//! Zero new Cargo dependencies: built exclusively on std + existing `conformance` helpers.
//! Addresses all Gate G3 Round 1 audit findings:
//! - P0-07: Atomic pre-validation before ANY scope or reservation mutation in `settle`.
//! - P0-08: Rejects duplicate scope keys & conflicting reservation IDs in `reserve`.
//! - P1-15: Equal-generation killswitch requires present matching authenticated digest.
//! - P1-25: Preserves breaker on reconfigure unless `reset_breaker=true`; fails closed
//!          on missing scopes or reserved balance underflow (no silent `.max(0)` clamp).
//! - P1-26: Rejects unsupported SQL dialects, matches Python dollar-quote tag grammar,
//!          forbids `EXPLAIN_ANALYZE`, and handles nested `/* ... */` block comments.
//! - P1-27: Bounded `<=19` digit webhook timestamp grammar + `i128` overflow-safe diff.

use std::collections::{HashMap, HashSet};

use crate::conformance::{constant_time_eq, hmac_sha256};

pub const INT64_MAX_I128: i128 = i64::MAX as i128;
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;

// ---------------------------------------------------------------------------
// 1. BudgetLedgerRs (CONFORMANCE_SPEC.md §2)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationStateRs {
    Reserved,
    Dispatched,
    Released,
    Expired,
    Settled,
    UnknownOutcome,
}

#[derive(Debug, Clone)]
pub struct ScopeBalanceRs {
    pub limit: i64,
    pub committed: i64,
    pub reserved: i64,
    pub breaker_tripped: bool,
}

#[derive(Debug, Clone)]
pub struct ReservationRs {
    pub id: String,
    pub state: ReservationStateRs,
    pub reserved_micro_usd: i64,
    pub actual_micro_usd: Option<i64>,
    pub released_micro_usd: i64,
    pub overrun: bool,
    pub breaker_tripped: bool,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementReceiptRs {
    pub released_micro_usd: i64,
    pub overrun: bool,
    pub breaker_tripped: bool,
    pub idempotent_replay: bool,
}

#[derive(Debug, Default)]
pub struct BudgetLedgerRs {
    pub scopes: HashMap<String, ScopeBalanceRs>,
    pub reservations: HashMap<String, ReservationRs>,
    hard_ceiling: bool,
}

impl BudgetLedgerRs {
    pub fn new(hard_ceiling: bool) -> Self {
        Self {
            scopes: HashMap::new(),
            reservations: HashMap::new(),
            hard_ceiling,
        }
    }

    pub fn hard_ceiling(&self) -> bool {
        self.hard_ceiling
    }

    pub fn set_hard_ceiling(&mut self, enabled: bool) -> Result<(), &'static str> {
        if self.hard_ceiling && !enabled {
            return Err("BUDGET_POLICY_IMMUTABLE");
        }
        self.hard_ceiling = enabled;
        Ok(())
    }

    pub fn configure_scope(
        &mut self,
        scope_key: &str,
        limit: i64,
        committed: i64,
        reserved: i64,
    ) -> Result<(), &'static str> {
        self.configure_scope_ext(scope_key, limit, committed, reserved, false)
    }

    pub fn configure_scope_ext(
        &mut self,
        scope_key: &str,
        limit: i64,
        committed: i64,
        reserved: i64,
        reset_breaker: bool,
    ) -> Result<(), &'static str> {
        if limit < 0 || committed < 0 || reserved < 0 {
            return Err("BUDGET_INVALID_AMOUNT");
        }
        let prev_brk = self
            .scopes
            .get(scope_key)
            .map(|s| s.breaker_tripped)
            .unwrap_or(false);
        self.scopes.insert(
            scope_key.to_string(),
            ScopeBalanceRs {
                limit,
                committed,
                reserved,
                breaker_tripped: if reset_breaker { false } else { prev_brk },
            },
        );
        Ok(())
    }

    pub fn reserve(
        &mut self,
        res_id: &str,
        scope_keys: &[String],
        amount: i64,
    ) -> Result<HashMap<String, i64>, &'static str> {
        if amount < 0 {
            return Err("BUDGET_INVALID_AMOUNT");
        }
        if scope_keys.is_empty() {
            return Err("BUDGET_INVALID_SCOPE");
        }
        if self.reservations.contains_key(res_id) {
            return Err("BUDGET_IDEMPOTENCY_CONFLICT");
        }
        let mut seen = HashSet::with_capacity(scope_keys.len());
        for sk in scope_keys {
            if !seen.insert(sk.as_str()) {
                return Err("BUDGET_INVALID_SCOPE");
            }
        }
        // Check ALL scopes before mutating ANY scope (atomic, zero partial mutation)
        let mut remaining = HashMap::with_capacity(scope_keys.len());
        let mut new_reserved: Vec<(String, i64)> = Vec::with_capacity(scope_keys.len());
        for sk in scope_keys {
            let sb = self.scopes.get(sk).ok_or("BUDGET_SCOPE_NOT_FOUND")?;
            if sb.breaker_tripped && self.hard_ceiling {
                return Err("BUDGET_BREAKER_OPEN");
            }
            let used = (sb.committed as i128)
                .checked_add(sb.reserved as i128)
                .and_then(|v| v.checked_add(amount as i128))
                .ok_or("BUDGET_ARITHMETIC_OVERFLOW")?;
            if used > INT64_MAX_I128 {
                return Err("BUDGET_ARITHMETIC_OVERFLOW");
            }
            let available = (sb.limit as i128) - (sb.committed as i128) - (sb.reserved as i128);
            if (amount as i128) > available {
                return Err("BUDGET_EXCEEDED");
            }
            let next_resv = sb
                .reserved
                .checked_add(amount)
                .ok_or("BUDGET_ARITHMETIC_OVERFLOW")?;
            new_reserved.push((sk.clone(), next_resv));
            remaining.insert(sk.clone(), (available - amount as i128) as i64);
        }
        for (sk, next_resv) in new_reserved {
            if let Some(sb) = self.scopes.get_mut(&sk) {
                sb.reserved = next_resv;
            }
        }
        self.reservations.insert(
            res_id.to_string(),
            ReservationRs {
                id: res_id.to_string(),
                state: ReservationStateRs::Reserved,
                reserved_micro_usd: amount,
                actual_micro_usd: None,
                released_micro_usd: 0,
                overrun: false,
                breaker_tripped: false,
                scopes: scope_keys.to_vec(),
            },
        );
        Ok(remaining)
    }

    pub fn mark_dispatched(&mut self, res_id: &str) -> Result<(), &'static str> {
        let r = self
            .reservations
            .get_mut(res_id)
            .ok_or("BUDGET_RESERVATION_NOT_FOUND")?;
        if r.state != ReservationStateRs::Reserved {
            return Err("BUDGET_INVALID_TRANSITION");
        }
        r.state = ReservationStateRs::Dispatched;
        Ok(())
    }

    fn release_or_expire(&mut self, res_id: &str, target: ReservationStateRs) -> Result<i64, &'static str> {
        let (amt, scopes) = {
            let r = self
                .reservations
                .get(res_id)
                .ok_or("BUDGET_RESERVATION_NOT_FOUND")?;
            if r.state != ReservationStateRs::Reserved {
                return Err("BUDGET_INVALID_TRANSITION");
            }
            (r.reserved_micro_usd, r.scopes.clone())
        };
        // Validate ALL scopes BEFORE mutating ANY state
        let mut updates: Vec<(String, i64)> = Vec::with_capacity(scopes.len());
        for sk in &scopes {
            let sb = self.scopes.get(sk).ok_or("BUDGET_INTEGRITY_ERROR")?;
            if sb.reserved < amt {
                return Err("BUDGET_INTEGRITY_ERROR");
            }
            updates.push((sk.clone(), sb.reserved - amt));
        }
        for (sk, next_resv) in updates {
            if let Some(sb) = self.scopes.get_mut(&sk) {
                sb.reserved = next_resv;
            }
        }
        if let Some(r) = self.reservations.get_mut(res_id) {
            r.state = target;
            r.released_micro_usd = amt;
        }
        Ok(amt)
    }

    pub fn release(&mut self, res_id: &str) -> Result<i64, &'static str> {
        self.release_or_expire(res_id, ReservationStateRs::Released)
    }

    pub fn expire(&mut self, res_id: &str) -> Result<(), &'static str> {
        self.release_or_expire(res_id, ReservationStateRs::Expired).map(|_| ())
    }

    pub fn mark_unknown_outcome(&mut self, res_id: &str) -> Result<(), &'static str> {
        let r = self
            .reservations
            .get_mut(res_id)
            .ok_or("BUDGET_RESERVATION_NOT_FOUND")?;
        if r.state != ReservationStateRs::Dispatched {
            return Err("BUDGET_INVALID_TRANSITION");
        }
        r.state = ReservationStateRs::UnknownOutcome;
        Ok(())
    }

    pub fn settle(&mut self, res_id: &str, actual: i64) -> Result<SettlementReceiptRs, &'static str> {
        if actual < 0 {
            return Err("BUDGET_INVALID_AMOUNT");
        }
        let (reserved, scopes) = {
            let r = self
                .reservations
                .get(res_id)
                .ok_or("BUDGET_RESERVATION_NOT_FOUND")?;
            if r.state == ReservationStateRs::Settled {
                if r.actual_micro_usd == Some(actual) {
                    return Ok(SettlementReceiptRs {
                        released_micro_usd: r.released_micro_usd,
                        overrun: r.overrun,
                        breaker_tripped: r.breaker_tripped,
                        idempotent_replay: true,
                    });
                }
                return Err("BUDGET_SETTLEMENT_CONFLICT");
            }
            if r.state != ReservationStateRs::Dispatched && r.state != ReservationStateRs::UnknownOutcome {
                return Err("BUDGET_INVALID_TRANSITION");
            }
            (r.reserved_micro_usd, r.scopes.clone())
        };

        let released = (reserved - actual).max(0);
        let overrun = actual > reserved;

        // Pre-validate EVERY scope update BEFORE mutating reservation or ANY scope (P0-07 fix)
        let mut updates: Vec<(String, i64, i64, bool)> = Vec::with_capacity(scopes.len());
        for sk in &scopes {
            let sb = self.scopes.get(sk).ok_or("BUDGET_INTEGRITY_ERROR")?;
            let new_comm = sb
                .committed
                .checked_add(actual)
                .ok_or("BUDGET_ARITHMETIC_OVERFLOW")?;
            if sb.reserved < reserved {
                return Err("BUDGET_INTEGRITY_ERROR");
            }
            let new_resv = sb.reserved - reserved;
            updates.push((sk.clone(), new_comm, new_resv, sb.breaker_tripped || overrun));
        }

        // All validations succeeded — apply mutations atomically
        for (sk, new_comm, new_resv, new_brk) in updates {
            if let Some(sb) = self.scopes.get_mut(&sk) {
                sb.committed = new_comm;
                sb.reserved = new_resv;
                sb.breaker_tripped = new_brk;
            }
        }
        if let Some(r) = self.reservations.get_mut(res_id) {
            r.state = ReservationStateRs::Settled;
            r.actual_micro_usd = Some(actual);
            r.released_micro_usd = released;
            r.overrun = overrun;
            r.breaker_tripped = overrun;
        }
        Ok(SettlementReceiptRs {
            released_micro_usd: released,
            overrun,
            breaker_tripped: overrun,
            idempotent_replay: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 2. Killswitch Evaluator (CONFORMANCE_SPEC.md §6)
// ---------------------------------------------------------------------------
pub fn evaluate_killswitch_rs(
    active_killed: bool,
    incoming_generation: i64,
    last_verified_generation: i64,
    incoming_state_digest: &str,
    last_verified_state_digest: Option<&str>,
    now_ms: i64,
    lease_expires_at_ms: i64,
    is_sensitive_or_mutating: bool,
    is_authorized_health_check: bool,
) -> (bool, &'static str, Option<&'static str>) {
    if incoming_generation < last_verified_generation {
        return (false, "DENY", Some("KILLSWITCH_STALE_GENERATION"));
    }
    if incoming_generation == last_verified_generation {
        match last_verified_state_digest {
            Some(prev) if constant_time_eq(incoming_state_digest.as_bytes(), prev.as_bytes()) => {}
            _ => return (false, "DENY", Some("KILLSWITCH_CONFLICTING_STATE")),
        }
    }
    if active_killed {
        return (true, "DENY", Some("KILLSWITCH_ACTIVE"));
    }
    if now_ms >= lease_expires_at_ms {
        if is_authorized_health_check && !is_sensitive_or_mutating {
            return (true, "ALLOW_DEGRADED", None);
        }
        return (true, "DENY", Some("KILLSWITCH_LEASE_EXPIRED"));
    }
    (true, "ALLOW", None)
}

// ---------------------------------------------------------------------------
// 3. Multi-Dialect Read-Only SQL Validator (parity with enterprise_sql_connector.py)
// ---------------------------------------------------------------------------
const SUPPORTED_DIALECTS: &[&str] = &[
    "generic", "sqlite", "postgres", "redshift", "snowflake",
    "bigquery", "databricks", "mssql", "oracle", "mysql", "duckdb",
];

const FORBIDDEN_SQL_KEYWORDS: &[&str] = &[
    "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "REPLACE",
    "DROP", "ALTER", "CREATE", "TRUNCATE", "RENAME",
    "GRANT", "REVOKE", "DENY",
    "COPY", "CALL", "EXEC", "EXECUTE", "ATTACH", "DETACH",
    "PRAGMA", "VACUUM", "REINDEX", "ANALYZE",
    "LOAD", "IMPORT", "EXPORT", "PUT", "GET", "REMOVE", "UNDROP",
    "SET", "RESET", "USE",
    "BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "LOCK", "UNLOCK",
    "DO", "PREPARE", "DEALLOCATE", "LISTEN", "NOTIFY", "UNLISTEN",
    "INTO", "OUTFILE", "DUMPFILE",
    "EXPLAIN_ANALYZE", "WAITFOR", "SHUTDOWN", "KILL", "INSTALL",
    "PG_READ_FILE", "PG_READ_BINARY_FILE", "PG_LS_DIR", "PG_STAT_FILE",
    "PG_SLEEP", "PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND",
    "LO_IMPORT", "LO_EXPORT", "LO_GET", "LO_PUT", "LO_UNLINK",
    "DBLINK", "DBLINK_EXEC", "DBLINK_CONNECT", "DBLINK_CONNECT_U",
    "XP_CMDSHELL", "SP_CONFIGURE", "SP_OACREATE", "SP_EXECUTESQL",
    "OPENROWSET", "OPENDATASOURCE", "OPENQUERY",
    "LOAD_FILE", "SYS_EXEC", "BENCHMARK", "SLEEP",
    "UTL_HTTP", "UTL_FILE", "UTL_TCP", "UTL_SMTP", "DBMS_PIPE", "DBMS_SCHEDULER",
    "READ_CSV", "READ_PARQUET", "READ_JSON", "HTTPURITYPE",
    "EXTERNAL_ACCESS", "SYSTEM",
];

pub fn validate_readonly_sql_rs(sql: &str, dialect: &str, allow_show: bool) -> Result<(), &'static str> {
    if sql.is_empty() || sql.chars().count() > 256_000 {
        return Err("SQL_INVALID");
    }
    for ch in sql.chars() {
        let code = ch as u32;
        if code == 0 || (code < 32 && ch != '\t' && ch != '\r' && ch != '\n') || code == 127 {
            return Err("SQL_CONTROL_CHAR");
        }
    }
    let d = dialect.to_ascii_lowercase();
    if !SUPPORTED_DIALECTS.contains(&d.as_str()) {
        return Err("SQL_UNSUPPORTED_DIALECT");
    }
    let allow_hash = d == "mysql" || d == "bigquery";
    let allow_bs_sq = d == "mysql" || d == "bigquery" || d == "snowflake" || d == "databricks";
    let allow_dollar = d == "postgres" || d == "redshift" || d == "snowflake" || d == "duckdb" || d == "generic";
    let allow_nested_comments = d == "postgres" || d == "redshift" || d == "snowflake" || d == "duckdb";

    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens: Vec<String> = Vec::new();
    let mut seen_semi = false;
    let mut tokens_after_semi = false;

    let mut push_tok = |tok: String, semi: bool| {
        if semi {
            tokens_after_semi = true;
        }
        tokens.push(tok);
    };

    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if allow_hash && b == b'#' {
            i += 1;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            if i + 2 < n && (bytes[i + 2] == b'!' || bytes[i + 2] == b'+') {
                return Err("SQL_FORBIDDEN_COMMENT");
            }
            i += 2;
            let mut depth = 1usize;
            while i + 1 < n && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    if i + 2 < n && (bytes[i + 2] == b'!' || bytes[i + 2] == b'+') {
                        return Err("SQL_FORBIDDEN_COMMENT");
                    }
                    if allow_nested_comments {
                        depth += 1;
                        i += 2;
                        continue;
                    }
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if depth != 0 {
                return Err("SQL_UNTERMINATED_COMMENT");
            }
            continue;
        }
        if b == b';' {
            if seen_semi {
                return Err("SQL_MULTI_STATEMENT");
            }
            seen_semi = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            i += 1;
            let mut closed = false;
            while i < n {
                if allow_bs_sq && bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL_UNTERMINATED_LITERAL");
            }
            push_tok("__STR__".to_string(), seen_semi);
            continue;
        }
        if allow_dollar && b == b'$' {
            // Dollar-quote tag must be empty (`$$`) OR start with ASCII letter/`_` (matching Python regex)
            let mut j = i + 1;
            let valid_tag = if j < n && bytes[j] == b'$' {
                true
            } else if j < n && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
                j += 1;
                while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                j < n && bytes[j] == b'$'
            } else {
                false
            };
            if valid_tag {
                let delim = &sql[i..=j];
                if let Some(pos) = sql[j + 1..].find(delim) {
                    i = j + 1 + pos + delim.len();
                    push_tok("__STR__".to_string(), seen_semi);
                    continue;
                } else {
                    return Err("SQL_UNTERMINATED_LITERAL");
                }
            }
            i += 1;
            push_tok("$".to_string(), seen_semi);
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut buf = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        buf.push('"');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                let ch_len = sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                buf.push_str(&sql[i..i + ch_len]);
                i += ch_len;
            }
            if !closed {
                return Err("SQL_UNTERMINATED_LITERAL");
            }
            let up = buf.to_ascii_uppercase();
            if up.starts_with("PG_")
                || up.starts_with("LO_")
                || up.starts_with("XP_")
                || up.starts_with("SP_")
                || up.starts_with("SYSTEM$")
                || up.starts_with("DBLINK")
                || up.starts_with("UTL_")
                || up.starts_with("DBMS_")
            {
                push_tok(up, seen_semi);
            } else {
                push_tok("__IDENT__".to_string(), seen_semi);
            }
            continue;
        }
        if b == b'`' {
            i += 1;
            let mut closed = false;
            while i < n {
                if bytes[i] == b'`' {
                    if i + 1 < n && bytes[i + 1] == b'`' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL_UNTERMINATED_LITERAL");
            }
            push_tok("__IDENT__".to_string(), seen_semi);
            continue;
        }
        if b == b'[' && (d == "mssql" || d == "generic") {
            i += 1;
            let mut closed = false;
            while i < n {
                if bytes[i] == b']' {
                    if i + 1 < n && bytes[i + 1] == b']' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL_UNTERMINATED_LITERAL");
            }
            push_tok("__IDENT__".to_string(), seen_semi);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') {
                i += 1;
            }
            push_tok(sql[start..i].to_ascii_uppercase(), seen_semi);
            continue;
        }
        if b.is_ascii_digit() {
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                i += 1;
            }
            push_tok("__NUM__".to_string(), seen_semi);
            continue;
        }
        let ch_len = sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        push_tok(sql[i..i + ch_len].to_string(), seen_semi);
        i += ch_len;
    }

    if tokens_after_semi {
        return Err("SQL_MULTI_STATEMENT");
    }
    if tokens.is_empty() {
        return Err("SQL_EMPTY");
    }
    match tokens[0].as_str() {
        "SELECT" | "WITH" => {}
        "EXPLAIN" => {
            if tokens.len() < 2 || (tokens[1] != "SELECT" && tokens[1] != "WITH") {
                return Err("SQL_NON_READONLY");
            }
        }
        "SHOW" if allow_show => {
            let ok_target = tokens.len() >= 2
                && matches!(
                    tokens[1].as_str(),
                    "TABLES" | "SCHEMAS" | "DATABASES" | "COLUMNS" | "VIEWS" | "WAREHOUSES"
                );
            if !ok_target {
                return Err("SQL_NON_READONLY");
            }
        }
        _ => return Err("SQL_NON_READONLY"),
    }

    for tok in &tokens {
        if FORBIDDEN_SQL_KEYWORDS.contains(&tok.as_str()) {
            return Err("SQL_FORBIDDEN_KEYWORD");
        }
        if tok.starts_with("SYSTEM$") {
            return Err("SQL_FORBIDDEN_KEYWORD");
        }
        if d == "mssql" && (tok.starts_with("XP_") || tok.starts_with("SP_")) {
            return Err("SQL_FORBIDDEN_KEYWORD");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Signed Webhook Verifier (parity with webhook_worker_v2.py)
// ---------------------------------------------------------------------------
fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn verify_signed_webhook_rs(
    secret: &[u8],
    timestamp_raw: &str,
    signature_hex: &str,
    body: &[u8],
    now_s: i64,
    max_skew_s: i64,
    max_payload_bytes: usize,
) -> Result<(), &'static str> {
    if secret.len() < MIN_WEBHOOK_SECRET_BYTES {
        return Err("WEBHOOK_CONFIG_INVALID");
    }
    if max_skew_s < 0 {
        return Err("WEBHOOK_CONFIG_INVALID");
    }
    if body.len() > max_payload_bytes {
        return Err("WEBHOOK_PAYLOAD_TOO_LARGE");
    }
    if timestamp_raw.is_empty()
        || timestamp_raw.len() > 19
        || (timestamp_raw.len() > 1 && timestamp_raw.starts_with('0'))
        || !timestamp_raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("WEBHOOK_TIMESTAMP_INVALID");
    }
    let ts: i64 = timestamp_raw.parse().map_err(|_| "WEBHOOK_TIMESTAMP_INVALID")?;
    let diff = (now_s as i128 - ts as i128).unsigned_abs();
    if diff > (max_skew_s as u128) {
        return Err("WEBHOOK_TIMESTAMP_EXPIRED");
    }
    let sig_norm = signature_hex
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or_else(|| signature_hex.trim())
        .to_ascii_lowercase();
    if sig_norm.len() != 64 || !sig_norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("WEBHOOK_SIGNATURE_INVALID");
    }
    let mut msg = Vec::with_capacity(timestamp_raw.len() + 1 + body.len());
    msg.extend_from_slice(timestamp_raw.as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(body);
    let mac_hex = to_hex_lower(&hmac_sha256(secret, &msg));
    if !constant_time_eq(mac_hex.as_bytes(), sig_norm.as_bytes()) {
        return Err("WEBHOOK_SIGNATURE_INVALID");
    }
    Ok(())
}
