use serde::{Deserialize, Serialize};

use crate::write_hooks::TouchedTables;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action")]
pub enum SqlRequest {
    #[serde(rename = "query")]
    Query {
        sql: String,
        #[serde(default)]
        params: Vec<SqlValue>,
        #[serde(default, rename = "maxRows")]
        max_rows: Option<usize>,
        #[serde(default, rename = "maxBytes")]
        max_bytes: Option<usize>,
    },
    #[serde(rename = "execute")]
    Execute {
        sql: String,
        #[serde(default)]
        params: Vec<SqlValue>,
        #[serde(default)]
        schema: Option<Vec<String>>,
    },
    #[serde(rename = "batch")]
    Batch { statements: Vec<SqlStatement> },
    #[serde(rename = "executeStatement", alias = "execute_statement")]
    ExecuteStatement {
        name: String,
        #[serde(default)]
        params: Vec<SqlValue>,
    },
    #[serde(rename = "export")]
    Export,
}

impl SqlRequest {
    /// Whether this request is write-class: `!is_read_only` from
    /// [`classify_sql`](super::parser::classify_sql), DML and DDL alike.
    ///
    /// The answer does not depend on the caller's abilities (TC-1581): a
    /// statement the caller may not run is still a write, so a denial is never
    /// read as "not a write". Only a statement that does not parse is treated
    /// as non-write; execution re-validates it and surfaces the true error.
    /// `ExecuteStatement` resolves the named statement from the same caveats
    /// execution uses and classifies its SQL: on the invocation-facts fallback
    /// the body is invoker-controlled, so it is parsed, never assumed
    /// read-only. An unresolvable name is non-write (execution fails with
    /// "statement not found" before any storage grows). `Export` is a read.
    pub fn is_write(&self, caveats: Option<&super::SqlCaveats>) -> bool {
        let is_write_sql = |sql: &str| {
            super::parser::classify_sql(sql)
                .map(|class| !class.is_read_only)
                .unwrap_or(false)
        };
        match self {
            SqlRequest::Query { sql, .. } => is_write_sql(sql),
            SqlRequest::Execute { sql, schema, .. } => {
                schema.as_ref().is_some_and(|s| !s.is_empty()) || is_write_sql(sql)
            }
            SqlRequest::Batch { statements } => statements.iter().any(|s| is_write_sql(&s.sql)),
            SqlRequest::ExecuteStatement { name, .. } => caveats
                .and_then(|c| c.find_statement(name))
                .is_some_and(|stmt| is_write_sql(&stmt.sql)),
            SqlRequest::Export => false,
        }
    }

    /// Whether any statement of this request sets a PRAGMA value
    /// ([`is_mutating_pragma_sql`](super::parser::is_mutating_pragma_sql)).
    /// Such a statement writes the database header although
    /// [`Self::is_write`] classifies PRAGMAs as reads.
    ///
    /// Every statement the request runs is inspected: the `schema` entries of
    /// an `Execute` as well as its `sql`, and the named statement of an
    /// `ExecuteStatement`, resolved from the same caveats execution uses (as
    /// [`Self::is_write`] does). An unresolvable name runs nothing. `Export`
    /// runs no statement.
    pub fn has_mutating_pragma(&self, caveats: Option<&super::SqlCaveats>) -> bool {
        let mutating = super::parser::is_mutating_pragma_sql;
        match self {
            SqlRequest::Query { sql, .. } => mutating(sql),
            SqlRequest::Execute { sql, schema, .. } => {
                mutating(sql)
                    || schema
                        .as_ref()
                        .is_some_and(|entries| entries.iter().any(|entry| mutating(entry)))
            }
            SqlRequest::Batch { statements } => statements.iter().any(|s| mutating(&s.sql)),
            SqlRequest::ExecuteStatement { name, .. } => caveats
                .and_then(|c| c.find_statement(name))
                .is_some_and(|stmt| mutating(&stmt.sql)),
            SqlRequest::Export => false,
        }
    }

    /// Whether this request may change the database: a write-class request
    /// or one that sets a PRAGMA value.
    pub fn may_mutate(&self, caveats: Option<&super::SqlCaveats>) -> bool {
        self.is_write(caveats) || self.has_mutating_pragma(caveats)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlStatement {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<SqlValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Serialize for SqlValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            SqlValue::Null => serializer.serialize_none(),
            SqlValue::Integer(i) => serializer.serialize_i64(*i),
            SqlValue::Real(f) => serializer.serialize_f64(*f),
            SqlValue::Text(s) => serializer.serialize_str(s),
            SqlValue::Blob(b) => serializer.serialize_bytes(b),
        }
    }
}

impl<'de> Deserialize<'de> for SqlValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SqlValueVisitor;

        impl<'de> serde::de::Visitor<'de> for SqlValueVisitor {
            type Value = SqlValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a SQL value (null, integer, real, string, or byte array)")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<SqlValue, E> {
                Ok(SqlValue::Null)
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<SqlValue, E> {
                Ok(SqlValue::Null)
            }

            fn visit_some<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<SqlValue, D::Error> {
                Deserialize::deserialize(deserializer)
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<SqlValue, E> {
                Ok(SqlValue::Integer(if v { 1 } else { 0 }))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<SqlValue, E> {
                Ok(SqlValue::Integer(v))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<SqlValue, E> {
                i64::try_from(v)
                    .map(SqlValue::Integer)
                    .map_err(|_| E::custom("SQLite integers must fit in signed 64 bits"))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<SqlValue, E> {
                Ok(SqlValue::Real(v))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<SqlValue, E> {
                Ok(SqlValue::Text(v.to_string()))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<SqlValue, E> {
                Ok(SqlValue::Text(v))
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<SqlValue, E> {
                Ok(SqlValue::Blob(v.to_vec()))
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<SqlValue, E> {
                Ok(SqlValue::Blob(v))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<SqlValue, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element::<u8>()? {
                    bytes.push(byte);
                }
                Ok(SqlValue::Blob(bytes))
            }
        }

        deserializer.deserialize_any(SqlValueVisitor)
    }
}

impl From<rusqlite::types::Value> for SqlValue {
    fn from(v: rusqlite::types::Value) -> Self {
        match v {
            rusqlite::types::Value::Null => SqlValue::Null,
            rusqlite::types::Value::Integer(i) => SqlValue::Integer(i),
            rusqlite::types::Value::Real(f) => SqlValue::Real(f),
            rusqlite::types::Value::Text(s) => SqlValue::Text(s),
            rusqlite::types::Value::Blob(b) => SqlValue::Blob(b),
        }
    }
}

impl From<&SqlValue> for rusqlite::types::Value {
    fn from(v: &SqlValue) -> Self {
        match v {
            SqlValue::Null => rusqlite::types::Value::Null,
            SqlValue::Integer(i) => rusqlite::types::Value::Integer(*i),
            SqlValue::Real(f) => rusqlite::types::Value::Real(*f),
            SqlValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
            SqlValue::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
        }
    }
}

#[cfg(test)]
mod request_tests {
    use super::*;

    #[test]
    fn publication_sdk_execute_statement_spelling_is_supported() {
        let request=serde_json::from_str::<SqlRequest>(r#"{"action":"execute_statement","name":"tinycloud.meetingPublication.v3","params":["{}"]}"#).unwrap();
        assert!(matches!(request, SqlRequest::ExecuteStatement { .. }));
    }

    #[test]
    fn query_deserializes_optional_camel_case_bounds() {
        let request: SqlRequest = serde_json::from_str(
            r#"{"action":"query","sql":"SELECT 1","maxRows":100,"maxBytes":1024}"#,
        )
        .unwrap();

        match request {
            SqlRequest::Query {
                max_rows,
                max_bytes,
                ..
            } => {
                assert_eq!(max_rows, Some(100));
                assert_eq!(max_bytes, Some(1024));
            }
            _ => panic!("expected query request"),
        }
    }

    #[test]
    fn a_pragma_value_is_found_in_named_statements_and_schema_entries() {
        use crate::sql::caveats::{PreparedStatement, SqlCaveats};

        let caveats = SqlCaveats {
            statements: Some(vec![
                PreparedStatement {
                    name: "set".into(),
                    sql: "PRAGMA user_version = 7".into(),
                },
                PreparedStatement {
                    name: "report".into(),
                    sql: "PRAGMA user_version".into(),
                },
            ]),
            ..Default::default()
        };
        let named = |name: &str| SqlRequest::ExecuteStatement {
            name: name.into(),
            params: vec![],
        };
        assert!(named("set").has_mutating_pragma(Some(&caveats)));
        assert!(named("set").may_mutate(Some(&caveats)));
        assert!(!named("report").has_mutating_pragma(Some(&caveats)));
        assert!(!named("report").may_mutate(Some(&caveats)));
        assert!(!named("missing").has_mutating_pragma(Some(&caveats)));
        assert!(!named("set").has_mutating_pragma(None));

        let execute = |schema: Option<Vec<String>>| SqlRequest::Execute {
            sql: "SELECT 1".into(),
            params: vec![],
            schema,
        };
        assert!(execute(Some(vec!["PRAGMA main.user_version(7)".into()])).has_mutating_pragma(None));
        assert!(execute(Some(vec![
            "CREATE TABLE t (a)".into(),
            "PRAGMA application_id = 5".into(),
        ]))
        .has_mutating_pragma(None));
        assert!(!execute(Some(vec!["PRAGMA user_version".into()])).has_mutating_pragma(None));
        assert!(!execute(None).has_mutating_pragma(None));
        assert!(!SqlRequest::Export.has_mutating_pragma(Some(&caveats)));
    }

    #[test]
    fn request_rejects_unsigned_integer_overflow() {
        let error = serde_json::from_str::<SqlRequest>(
            r#"{"action":"query","sql":"SELECT ?","params":[18446744073709551615]}"#,
        )
        .expect_err("u64 values above SQLite's signed integer range must fail");

        assert!(error.to_string().contains("signed 64 bits"));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SqlResponse {
    Query(QueryResponse),
    Execute(ExecuteResponse),
    Batch(BatchResponse),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryResponse {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlValue>>,
    pub row_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteResponse {
    pub changes: u64,
    pub last_insert_row_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchResponse {
    pub results: Vec<ExecuteResponse>,
}

#[derive(Debug, Clone)]
pub struct SqlExecutionResult {
    pub response: SqlResponse,
    pub write_targets: Vec<TouchedTables>,
    /// TC-3123: `write_row_ids[i]` is the rowid the statement behind
    /// `write_targets[i]` provably inserted (one single-table INSERT that
    /// changed exactly one row). `None`, or a missing entry, means unknown.
    pub write_row_ids: Vec<Option<i64>>,
}

/// Which part of a delegated caveat refused a request (TC-1791). `Write`,
/// `Table` and `Column` come from the authorizer; `Chain` means the
/// delegation chain's caveats could not be evaluated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaveatArm {
    Column,
    Table,
    Write,
    Chain,
}

impl CaveatArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Column => "column",
            Self::Table => "table",
            Self::Write => "write",
            Self::Chain => "chain",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SqlError {
    #[error("space_deleted")]
    SpaceDeleted,
    /// A delegated caveat refused the request. The text is fixed: it names the
    /// arm and nothing from the request.
    #[error("sql_caveat_violation: {}", .0.as_str())]
    CaveatViolation(CaveatArm),
    #[error("SQLite error: {0}")]
    Sqlite(String),
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
    #[error("Database not found")]
    DatabaseNotFound,
    #[error("sql_response_too_large: Response too large: {0} bytes (limit {1} bytes)")]
    ResponseTooLarge(u64, u64),
    #[error("sql_response_too_large: Response too large: row limit exceeded (limit {0} rows)")]
    RowLimitExceeded(usize),
    #[error("Quota exceeded")]
    QuotaExceeded,
    /// This space's export slots are held by in-flight response bodies.
    /// No new temporary file was created; a later retry may succeed.
    #[error("sql_export_busy: too many SQL exports in this space; retry the request")]
    ExportCapacityExceeded,
    /// The space is full and the request would have grown the database; it
    /// was undone.
    #[error("Write would grow a full database")]
    StorageWouldGrow,
    #[error("Invalid statement: {0}")]
    InvalidStatement(String),
    #[error("Schema error: {0}")]
    SchemaError(String),
    #[error("Read-only violation")]
    ReadOnlyViolation,
    #[error("Parse error: {0}")]
    ParseError(String),
    #[error("Internal error: {0}")]
    Internal(String),
    /// The durable store was briefly unreachable or too slow (a lost
    /// connection, an exhausted pool, a statement timeout), and no write of
    /// the request can have taken effect: hydration failed, or the artifact
    /// write was refused or never sent. A fresh request is safe (TC-1054).
    /// A failure after the write was sent is [`SqlError::OutcomeUnknown`].
    #[error("unavailable_retryable: database storage temporarily unavailable; retry the request")]
    Unavailable,
    /// A part reservation was positively refused before publication. Staged
    /// bookkeeping can have committed, but the request cannot be durable.
    #[error(
        "unavailable_retryable: database artifact replacement is in progress; retry the request"
    )]
    ReplacementBusy,
    /// The connection was lost after the request's write was sent: it may
    /// or may not have been applied. The client must read the database back
    /// before deciding to retry (TC-1054).
    #[error(
        "outcome_unknown: the write may have been applied; read the database back before retrying"
    )]
    OutcomeUnknown,
    /// The write would take the database past its size cap. Rolled back before
    /// COMMIT; nothing was applied (TC-1491). Also the answer when the
    /// database's whole checkpoint exceeds the single-statement artifact
    /// write limit: the local change is discarded, Postgres never saw it
    /// (TC-2961).
    #[error("sql_database_size_limit: the write would exceed the database size limit; no change was applied")]
    DatabaseSizeLimit,
    /// The hydrated checkpoint cannot be saved within the artifact write cap.
    #[error("sql_database_size_limit: the database is read-only because its stored checkpoint exceeds the save size limit; no change was applied")]
    DatabaseReadOnlySizeLimit,
    /// The database is larger than the node loads (TC-2961): its stored
    /// checkpoint or WAL delta exceeds the artifact read limit, so it was
    /// not loaded and nothing ran.
    #[error("sql_database_size_limit: the database is larger than this node loads; no change was applied")]
    DatabaseTooLargeToLoad,
    /// The node's disk cannot hold the write's worst-case growth next to the
    /// writes already in flight. Rolled back before COMMIT; nothing was
    /// applied, and a later retry may succeed (TC-1491).
    #[error("sql_disk_headroom: the node does not have room to commit this write; no change was applied")]
    DiskHeadroom,
    /// This node has a file for the database but no saved copy, and the file
    /// is damaged or not a database. It is left as it is.
    #[error("sql_local_copy_unreadable: the node cannot read its only copy of this database; the copy is unchanged")]
    LocalCopyUnreadable,
    /// COMMIT itself failed (disk error). The request is reported as rejected:
    /// Postgres was never written. If the failing fsync came after WAL frames
    /// were written, the commit can still appear when the file is next opened
    /// (it is discarded and re-hydrated while Postgres is master).
    #[error("sql_commit_failed: the write could not be committed locally; no change was applied")]
    CommitFailed,
    /// A bounded wait gave up before the request's write began, so nothing
    /// was applied (TC-1274). A retry after `Retry-After` is safe.
    #[error("sql_busy: {0}: the database is busy; retry the request")]
    Busy(SqlBusyStage),
    /// The request deadline was reached before the request's write began, so
    /// nothing was applied (TC-1274).
    #[error("request_timeout: no change was applied; retry the request with a new signature")]
    RequestTimeout,
}

/// Where a [`SqlError::Busy`] request was waiting when its bound expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlBusyStage {
    /// The per-(space, db) operation lock.
    LockWait,
    /// Joining a hydration of the database's local cache that is still
    /// writing its files.
    Hydration,
    /// Loading or saving the durable database artifact.
    ArtifactTransfer,
    /// Waiting for unpublished store-master backlog to drain within bounds.
    StoreBacklog,
}

impl SqlBusyStage {
    pub fn as_str(self) -> &'static str {
        match self {
            SqlBusyStage::LockWait => "lock_wait",
            SqlBusyStage::Hydration => "hydration",
            SqlBusyStage::ArtifactTransfer => "artifact_transfer",
            SqlBusyStage::StoreBacklog => "store_backlog",
        }
    }
}

impl std::fmt::Display for SqlBusyStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
