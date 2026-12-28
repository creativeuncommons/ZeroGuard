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
// 1. BudgetLedgerRs (Pure Decision Kernel — CONFORMANCE_SPEC.md §2)
// ---------------------------------------------------------------------------
// NOTE: `BudgetLedgerRs` is a pure in-memory decision & arithmetic kernel for
// cross-language conformance parity testing. Durable storage, row locking
// (`SELECT ... FOR UPDATE` / SQLite WAL `BEGIN IMMEDIATE`), audit-intent
// persistence, and atomic nonce consumption reside exclusively in the Python
// authoritative runtime (`hypergate-py/budget_v2.py::BudgetLedgerV2`).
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
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementReceiptRs {
    pub released_micro_usd: i64,
    pub overrun: bool,
    pub breaker_tripped: bool,
    pub idempotent_replay: bool,
}

#[derive(Debug)]
pub struct BudgetLedgerRs {
    pub scopes: HashMap<String, ScopeBalanceRs>,
    pub reservations: HashMap<String, ReservationRs>,
    hard_ceiling: bool,
}

impl Default for BudgetLedgerRs {
    fn default() -> Self {
        Self::new(true)
    }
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
        // Preserve live committed/reserved balances and breaker on reconfigure (g3.1 P1-13)
        if let Some(existing) = self.scopes.get_mut(scope_key) {
            existing.limit = limit;
            if reset_breaker {
                existing.breaker_tripped = false;
            }
        } else {
            self.scopes.insert(
                scope_key.to_string(),
                ScopeBalanceRs {
                    limit,
                    committed,
                    reserved,
                    breaker_tripped: false,
                },
            );
        }
        Ok(())
    }

    pub fn restore_scope_balances(
        &mut self,
        scope_key: &str,
        limit: i64,
        committed: i64,
        reserved: i64,
        breaker_tripped: bool,
    ) -> Result<(), &'static str> {
        if limit < 0 || committed < 0 || reserved < 0 {
            return Err("BUDGET_INVALID_AMOUNT");
        }
        self.scopes.insert(
            scope_key.to_string(),
            ScopeBalanceRs {
                limit,
                committed,
                reserved,
                breaker_tripped,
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
        self.reserve_with_ttl(res_id, scope_keys, amount, i64::MAX, 0)
    }

    pub fn reserve_with_ttl(
        &mut self,
        res_id: &str,
        scope_keys: &[String],
        amount: i64,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<HashMap<String, i64>, &'static str> {
        if amount < 0 {
            return Err("BUDGET_INVALID_AMOUNT");
        }
        if ttl_ms <= 0 {
            return Err("BUDGET_INVALID_POLICY");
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
        let expires_at_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or("BUDGET_ARITHMETIC_OVERFLOW")?;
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
                expires_at_ms,
            },
        );
        Ok(remaining)
    }

    pub fn mark_dispatched(&mut self, res_id: &str) -> Result<(), &'static str> {
        self.mark_dispatched_at(res_id, 0)
    }

    pub fn mark_dispatched_at(&mut self, res_id: &str, now_ms: i64) -> Result<(), &'static str> {
        let r = self
            .reservations
            .get_mut(res_id)
            .ok_or("BUDGET_RESERVATION_NOT_FOUND")?;
        if r.state != ReservationStateRs::Reserved {
            return Err("BUDGET_INVALID_TRANSITION");
        }
        if now_ms >= r.expires_at_ms {
            return Err("BUDGET_RESERVATION_EXPIRED");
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

    pub fn expire_at(&mut self, res_id: &str, now_ms: i64) -> Result<(), &'static str> {
        let exp = {
            let r = self
                .reservations
                .get(res_id)
                .ok_or("BUDGET_RESERVATION_NOT_FOUND")?;
            if r.state != ReservationStateRs::Reserved {
                return Err("BUDGET_INVALID_TRANSITION");
            }
            r.expires_at_ms
        };
        if now_ms < exp {
            return Err("BUDGET_RESERVATION_NOT_EXPIRED");
        }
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
    "PG_LS_LOGDIR", "PG_LS_WALDIR", "PG_LS_TMPDIR", "PG_LS_ARCHIVE_STATUSDIR",
    "PG_SLEEP", "PG_SLEEP_FOR", "PG_SLEEP_UNTIL",
    "PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND",
    "QUERY_TO_XML", "QUERY_TO_XMLSCHEMA", "QUERY_TO_XML_AND_XMLSCHEMA", "TABLE_TO_XML",
    "SET_CONFIG",
    "LO_IMPORT", "LO_EXPORT", "LO_GET", "LO_PUT", "LO_UNLINK",
    "DBLINK", "DBLINK_EXEC", "DBLINK_CONNECT", "DBLINK_CONNECT_U",
    "DBLINK_SEND_QUERY", "DBLINK_OPEN",
    "BACKUP", "RESTORE", "DBCC",
    "XP_CMDSHELL", "SP_CONFIGURE", "SP_OACREATE", "SP_EXECUTESQL",
    "OPENROWSET", "OPENDATASOURCE", "OPENQUERY",
    "LOAD_FILE", "SYS_EXEC", "BENCHMARK", "SLEEP",
    "UTL_HTTP", "UTL_FILE", "UTL_TCP", "UTL_SMTP", "DBMS_PIPE", "DBMS_SCHEDULER",
    "READ_CSV", "READ_CSV_AUTO", "READ_PARQUET", "PARQUET_SCAN",
    "PARQUET_METADATA", "PARQUET_SCHEMA",
    "READ_JSON", "READ_JSON_AUTO", "READ_JSON_OBJECTS", "READ_TEXT", "READ_BLOB",
    "READ_NDJSON", "READ_NDJSON_AUTO", "READ_NDJSON_OBJECTS",
    "SQLITE_SCAN", "POSTGRES_SCAN", "MYSQL_SCAN",
    "QUERY", "QUERY_TABLE", "ICEBERG_SCAN", "DELTA_SCAN",
    "GLOB", "SNIFF_CSV", "SQLITE_ATTACH", "POSTGRES_ATTACH", "MYSQL_ATTACH",
    "HTTP_REQUEST", "READ_FILES", "REMOTE_QUERY", "AI_QUERY", "EXTERNAL_QUERY",
    "FN_XE_FILE_TARGET_READ_FILE", "FN_GET_AUDIT_FILE", "FN_TRACE_GETTABLE",
    "TS_STAT",
    "DECLARE", "REVERT", "RECONFIGURE", "WRITETEXT", "UPDATETEXT", "WHILE",
    "JAVA_METHOD", "REFLECT", "SECRET",
    "HTTPURITYPE",
    "EXTERNAL_ACCESS", "SYSTEM",
];

const DANGEROUS_QUOTED_PREFIXES: &[&str] = &[
    "PG_", "LO_", "XP_", "SP_", "SYSTEM$", "DBLINK", "UTL_", "DBMS_",
];

const GLOBAL_FORBIDDEN_PREFIXES: &[&str] = &[
    "PG_", "LO_", "DBLINK", "UTL_", "DBMS_", "SYSTEM$",
];

const DANGEROUS_QUOTED_EXACT: &[&str] = &[
    "LOAD_FILE", "SYS_EXEC", "BENCHMARK", "SLEEP",
    "QUERY_TO_XML", "QUERY_TO_XMLSCHEMA", "QUERY_TO_XML_AND_XMLSCHEMA", "TABLE_TO_XML",
    "SET_CONFIG", "BACKUP", "RESTORE", "DBCC",
    "OPENROWSET", "OPENDATASOURCE", "OPENQUERY",
    "READ_CSV", "READ_CSV_AUTO", "READ_PARQUET", "PARQUET_SCAN",
    "PARQUET_METADATA", "PARQUET_SCHEMA",
    "READ_JSON", "READ_JSON_AUTO", "READ_JSON_OBJECTS", "READ_TEXT", "READ_BLOB",
    "READ_NDJSON", "READ_NDJSON_AUTO", "READ_NDJSON_OBJECTS",
    "SQLITE_SCAN", "POSTGRES_SCAN", "MYSQL_SCAN",
    "QUERY_TABLE", "ICEBERG_SCAN", "DELTA_SCAN",
    "GLOB", "SNIFF_CSV", "SQLITE_ATTACH", "POSTGRES_ATTACH", "MYSQL_ATTACH",
    "HTTP_REQUEST", "READ_FILES", "REMOTE_QUERY", "AI_QUERY", "EXTERNAL_QUERY",
    "FN_XE_FILE_TARGET_READ_FILE", "FN_GET_AUDIT_FILE", "FN_TRACE_GETTABLE",
    "TS_STAT",
    "JAVA_METHOD", "REFLECT", "SECRET", "HTTPURITYPE",
];

fn emit_quoted_ident_token(ident: &str, dialect: &str) -> String {
    let up = ident.to_ascii_uppercase();
    if DANGEROUS_QUOTED_PREFIXES.iter().any(|p| up.starts_with(p))
        || DANGEROUS_QUOTED_EXACT.contains(&up.as_str())
    {
        up
    } else if dialect == "duckdb" && (ident.contains('.') || ident.contains('/') || ident.contains('\\')) {
        "__QPATH__".to_string()
    } else {
        "__IDENT__".to_string()
    }
}

fn is_ascii_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

pub fn validate_readonly_sql_rs(sql: &str, dialect: &str, allow_show: bool) -> Result<(), &'static str> {
    // Validate dialect FIRST (ASCII-only, matching Python validate_readonly_sql precedence)
    if !dialect.is_ascii() {
        return Err("SQL_UNSUPPORTED_DIALECT");
    }
    let d = dialect.to_ascii_lowercase();
    if !SUPPORTED_DIALECTS.contains(&d.as_str()) {
        return Err("SQL_UNSUPPORTED_DIALECT");
    }
    if sql.is_empty() || sql.chars().count() > 256_000 {
        return Err("SQL_INVALID");
    }
    for ch in sql.chars() {
        let code = ch as u32;
        if code == 0 || (code < 32 && ch != '\t' && ch != '\r' && ch != '\n') || code == 127 {
            return Err("SQL_CONTROL_CHAR");
        }
    }
    let allow_hash = d == "mysql" || d == "bigquery";
    let allow_slash_comment = d == "snowflake";
    let mysql_dash_ws = d == "mysql";
    let reject_cr_in_line_comment = d == "mysql";
    let allow_bs_sq = d == "mysql" || d == "bigquery" || d == "snowflake" || d == "databricks" || d == "redshift";
    let allow_bs_dq = d == "mysql" || d == "bigquery" || d == "databricks";
    let allow_bs_bt = d == "bigquery";
    let allow_raw_string = d == "databricks";
    let allow_escape_sq = d == "postgres" || d == "duckdb" || d == "snowflake" || d == "generic";
    let allow_triple = d == "bigquery";
    let allow_oracle_q = d == "oracle";
    let allow_dollar = d == "postgres" || d == "redshift" || d == "snowflake" || d == "duckdb" || d == "generic";
    let allow_nested_comments = d == "postgres" || d == "redshift" || d == "duckdb" || d == "mssql" || d == "databricks";
    let reject_nested_comments = d == "snowflake";

    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens: Vec<String> = Vec::new();
    let mut seen_semi = false;
    let mut tokens_after_semi = false;
    let prev_was_escape_str = std::cell::Cell::new(false);
    let saw_nl_since_escape = std::cell::Cell::new(false);

    let mut push_tok = |tok: String, semi: bool| {
        if semi {
            tokens_after_semi = true;
        }
        if tok != "__STR__" {
            prev_was_escape_str.set(false);
            saw_nl_since_escape.set(false);
        }
        tokens.push(tok);
    };

    let scan_quoted = |sql: &str, i: &mut usize, q: u8, allow_bs: bool, allow_double_q: bool| -> Result<String, &'static str> {
        let bytes = sql.as_bytes();
        let n = bytes.len();
        *i += 1;
        let mut buf = String::new();
        while *i < n {
            if allow_bs && bytes[*i] == b'\\' {
                if *i + 1 >= n {
                    return Err("SQL_UNTERMINATED_LITERAL");
                }
                let ch_len = sql[*i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                buf.push_str(&sql[*i + 1..*i + 1 + ch_len]);
                *i += 1 + ch_len;
                continue;
            }
            if bytes[*i] == q {
                if allow_double_q && *i + 1 < n && bytes[*i + 1] == q {
                    buf.push(q as char);
                    *i += 2;
                    continue;
                }
                *i += 1;
                return Ok(buf);
            }
            let ch_len = sql[*i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            buf.push_str(&sql[*i..*i + ch_len]);
            *i += ch_len;
        }
        Err("SQL_UNTERMINATED_LITERAL")
    };

    let scan_triple = |sql: &str, i: &mut usize, q: u8| -> Result<(), &'static str> {
        let bytes = sql.as_bytes();
        let n = bytes.len();
        *i += 3;
        while *i < n {
            if bytes[*i] == b'\\' {
                if *i + 1 >= n {
                    return Err("SQL_UNTERMINATED_LITERAL");
                }
                let ch_len = sql[*i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                *i += 1 + ch_len;
                continue;
            }
            if *i + 2 < n && bytes[*i] == q && bytes[*i + 1] == q && bytes[*i + 2] == q {
                *i += 3;
                return Ok(());
            }
            *i += 1;
        }
        Err("SQL_UNTERMINATED_LITERAL")
    };

    while i < n {
        let b = bytes[i];
        if is_ascii_ws_byte(b) {
            if prev_was_escape_str.get() && (b == b'\r' || b == b'\n') {
                saw_nl_since_escape.set(true);
            }
            i += 1;
            continue;
        }
        if b >= 0x80 {
            return Err("SQL_NON_ASCII_TOKEN");
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            let is_comment = !mysql_dash_ws || i + 2 >= n || is_ascii_ws_byte(bytes[i + 2]);
            if is_comment {
                i += 2;
                while i < n && bytes[i] != b'\n' {
                    if bytes[i] == b'\r' {
                        if reject_cr_in_line_comment {
                            return Err("SQL_FORBIDDEN_COMMENT");
                        }
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        if allow_slash_comment && b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if allow_hash && b == b'#' {
            i += 1;
            while i < n && bytes[i] != b'\n' {
                if bytes[i] == b'\r' {
                    if reject_cr_in_line_comment {
                        return Err("SQL_FORBIDDEN_COMMENT");
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            if i + 2 < n && (bytes[i + 2] == b'!' || bytes[i + 2] == b'+') {
                return Err("SQL_FORBIDDEN_COMMENT");
            }
            if i + 3 < n && (bytes[i + 2] == b'M' || bytes[i + 2] == b'm') && bytes[i + 3] == b'!' {
                return Err("SQL_FORBIDDEN_COMMENT");
            }
            i += 2;
            let mut depth = 1usize;
            while i + 1 < n && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    if i + 2 < n && (bytes[i + 2] == b'!' || bytes[i + 2] == b'+') {
                        return Err("SQL_FORBIDDEN_COMMENT");
                    }
                    if i + 3 < n && (bytes[i + 2] == b'M' || bytes[i + 2] == b'm') && bytes[i + 3] == b'!' {
                        return Err("SQL_FORBIDDEN_COMMENT");
                    }
                    if reject_nested_comments {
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
        if (b == b'U' || b == b'u') && i + 2 < n && bytes[i + 1] == b'&' && (bytes[i + 2] == b'"' || bytes[i + 2] == b'\'') {
            return Err("SQL_FORBIDDEN_SYNTAX");
        }
        if allow_oracle_q && (b == b'n' || b == b'N') && i + 2 < n && (bytes[i + 1] == b'q' || bytes[i + 1] == b'Q') && bytes[i + 2] == b'\'' {
            return Err("SQL_FORBIDDEN_SYNTAX");
        }
        if allow_raw_string && (b == b'r' || b == b'R') && i + 1 < n && (bytes[i + 1] == b'\'' || bytes[i + 1] == b'"') {
            let qchar = bytes[i + 1];
            i += 1;
            let _ = scan_quoted(sql, &mut i, qchar, false, false)?;
            push_tok("__STR__".to_string(), seen_semi);
            continue;
        }
        if allow_escape_sq && (b == b'E' || b == b'e') && i + 1 < n && bytes[i + 1] == b'\'' {
            i += 1;
            let _ = scan_quoted(sql, &mut i, b'\'', true, true)?;
            push_tok("__STR__".to_string(), seen_semi);
            prev_was_escape_str.set(true);
            saw_nl_since_escape.set(false);
            continue;
        }
        if allow_oracle_q && (b == b'q' || b == b'Q') && i + 1 < n && bytes[i + 1] == b'\'' {
            if i + 2 >= n {
                return Err("SQL_UNTERMINATED_LITERAL");
            }
            let opener = bytes[i + 2];
            if opener <= 32 || opener >= 127 {
                return Err("SQL_UNTERMINATED_LITERAL");
            }
            let closer = match opener {
                b'[' => b']',
                b'(' => b')',
                b'{' => b'}',
                b'<' => b'>',
                other => other,
            };
            let end_marker = [closer, b'\''];
            let end_s = std::str::from_utf8(&end_marker).unwrap_or("'");
            let pos = sql[i + 3..].find(end_s).ok_or("SQL_UNTERMINATED_LITERAL")?;
            i = i + 3 + pos + 2;
            push_tok("__STR__".to_string(), seen_semi);
            continue;
        }
        if allow_triple && (b == b'\'' || b == b'"') && i + 2 < n && bytes[i + 1] == b && bytes[i + 2] == b {
            scan_triple(sql, &mut i, b)?;
            push_tok("__STR__".to_string(), seen_semi);
            continue;
        }
        if b == b'\'' {
            if allow_escape_sq && prev_was_escape_str.get() && saw_nl_since_escape.get() {
                return Err("SQL_FORBIDDEN_SYNTAX");
            }
            let _ = scan_quoted(sql, &mut i, b'\'', allow_bs_sq, true)?;
            push_tok("__STR__".to_string(), seen_semi);
            continue;
        }
        if allow_dollar && b == b'$' {
            let prev_is_ident = i > 0 && {
                let pb = bytes[i - 1];
                pb.is_ascii_alphanumeric() || pb == b'_' || pb == b'$' || pb >= 0x80
            };
            if !prev_is_ident {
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
            }
            i += 1;
            push_tok("$".to_string(), seen_semi);
            continue;
        }
        if b == b'"' {
            let buf = scan_quoted(sql, &mut i, b'"', allow_bs_dq, true)?;
            if allow_bs_dq {
                push_tok("__STR__".to_string(), seen_semi);
            } else {
                push_tok(emit_quoted_ident_token(&buf, &d), seen_semi);
            }
            continue;
        }
        if b == b'`' {
            let buf = scan_quoted(sql, &mut i, b'`', allow_bs_bt, true)?;
            push_tok(emit_quoted_ident_token(&buf, &d), seen_semi);
            continue;
        }
        if b == b'[' && (d == "mssql" || d == "generic") {
            i += 1;
            let mut buf = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == b']' {
                    if i + 1 < n && bytes[i + 1] == b']' {
                        buf.push(']');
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
            push_tok(emit_quoted_ident_token(&buf, &d), seen_semi);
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
            let mut has_dot = false;
            while i < n && (bytes[i].is_ascii_digit() || (bytes[i] == b'.' && !has_dot)) {
                if bytes[i] == b'.' {
                    has_dot = true;
                }
                i += 1;
            }
            if i < n && (bytes[i] == b'e' || bytes[i] == b'E') {
                let mut j = i + 1;
                if j < n && (bytes[j] == b'+' || bytes[j] == b'-') {
                    j += 1;
                }
                if j < n && bytes[j].is_ascii_digit() {
                    i = j;
                    while i < n && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            if i < n && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                return Err("SQL_FORBIDDEN_SYNTAX");
            }
            push_tok("__NUM__".to_string(), seen_semi);
            continue;
        }
        push_tok((b as char).to_string(), seen_semi);
        i += 1;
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

    let mut from_stack: Vec<bool> = vec![false];
    for (idx, tok) in tokens.iter().enumerate() {
        let nxt = tokens.get(idx + 1).map(String::as_str).unwrap_or("");
        if idx > 0 && nxt == "(" && matches!(tok.as_str(), "REPLACE" | "GET") {
            continue;
        }
        if idx > 0 && !matches!(nxt, "(" | "TRANSACTION" | "SAVEPOINT") && matches!(tok.as_str(), "QUERY" | "RELEASE" | "START") {
            continue;
        }
        if FORBIDDEN_SQL_KEYWORDS.contains(&tok.as_str()) {
            return Err("SQL_FORBIDDEN_KEYWORD");
        }
        if GLOBAL_FORBIDDEN_PREFIXES.iter().any(|p| tok.starts_with(p)) {
            return Err("SQL_FORBIDDEN_KEYWORD");
        }
        if d == "mssql" && (tok.starts_with("XP_") || tok.starts_with("SP_")) {
            return Err("SQL_FORBIDDEN_KEYWORD");
        }
        if d == "duckdb" {
            match tok.as_str() {
                "(" => from_stack.push(false),
                ")" => {
                    if from_stack.len() > 1 {
                        from_stack.pop();
                    }
                }
                "FROM" | "JOIN" => {
                    if let Some(top) = from_stack.last_mut() {
                        *top = true;
                    }
                }
                "WHERE" | "GROUP" | "ORDER" | "HAVING" | "LIMIT" | "OFFSET"
                | "UNION" | "INTERSECT" | "EXCEPT" | "SELECT" | "WITH"
                | "QUALIFY" | "WINDOW" | "FETCH" | "ON" | "USING"
                | "VALUES" | "SET" => {
                    if let Some(top) = from_stack.last_mut() {
                        *top = false;
                    }
                }
                "__STR__" | "__QPATH__" => {
                    if from_stack.last().copied().unwrap_or(false) {
                        return Err("SQL_FORBIDDEN_KEYWORD");
                    }
                }
                _ => {}
            }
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

fn verify_signed_webhook_inner(
    secret: &[u8],
    timestamp_raw: &str,
    delivery_id: Option<&str>,
    signature_hex: &str,
    body: &[u8],
    now_s: i64,
    max_skew_s: i64,
    max_payload_bytes: usize,
) -> Result<(), &'static str> {
    if secret.len() < MIN_WEBHOOK_SECRET_BYTES {
        return Err("WEBHOOK_CONFIG_INVALID");
    }
    if max_skew_s < 0 || max_skew_s > 300 {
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
    let mut msg = match delivery_id {
        Some(did) => {
            if did.is_empty()
                || did.len() > 128
                || !did
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-')
            {
                return Err("WEBHOOK_DELIVERY_ID_INVALID");
            }
            let mut m = Vec::with_capacity(timestamp_raw.len() + 1 + did.len() + 1 + body.len());
            m.extend_from_slice(timestamp_raw.as_bytes());
            m.push(b'.');
            m.extend_from_slice(did.as_bytes());
            m.push(b'.');
            m.extend_from_slice(body);
            m
        }
        None => {
            let mut m = Vec::with_capacity(timestamp_raw.len() + 1 + body.len());
            m.extend_from_slice(timestamp_raw.as_bytes());
            m.push(b'.');
            m.extend_from_slice(body);
            m
        }
    };
    let mac_hex = to_hex_lower(&hmac_sha256(secret, &msg));
    msg.clear();
    if !constant_time_eq(mac_hex.as_bytes(), sig_norm.as_bytes()) {
        return Err("WEBHOOK_SIGNATURE_INVALID");
    }
    Ok(())
}

/// Legacy explicit unbound webhook signature verifier (`ts.body`).
pub fn verify_signed_webhook_rs(
    secret: &[u8],
    timestamp_raw: &str,
    signature_hex: &str,
    body: &[u8],
    now_s: i64,
    max_skew_s: i64,
    max_payload_bytes: usize,
) -> Result<(), &'static str> {
    verify_signed_webhook_inner(secret, timestamp_raw, None, signature_hex, body, now_s, max_skew_s, max_payload_bytes)
}

/// Default delivery-ID-bound webhook signature verifier (`ts.delivery_id.body`).
/// Never falls back to unbound verification on failure.
pub fn verify_signed_webhook_bound_rs(
    secret: &[u8],
    delivery_id: &str,
    timestamp_raw: &str,
    signature_hex: &str,
    body: &[u8],
    now_s: i64,
    max_skew_s: i64,
    max_payload_bytes: usize,
) -> Result<(), &'static str> {
    verify_signed_webhook_inner(secret, timestamp_raw, Some(delivery_id), signature_hex, body, now_s, max_skew_s, max_payload_bytes)
}
