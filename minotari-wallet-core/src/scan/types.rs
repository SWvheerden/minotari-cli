use rusqlite::ErrorCode;
use thiserror::Error;

use crate::{db::WalletDbError, scan::block_processor::BlockProcessorError};

/// Errors that can occur during blockchain scanning operations.
///
/// This enum distinguishes between different error severities to enable
/// appropriate retry and recovery strategies.
#[derive(Debug, Error)]
pub enum ScanError {
    /// An unrecoverable error that should stop scanning entirely.
    ///
    /// Examples include database corruption, invalid cryptographic keys,
    /// or critical configuration errors.
    #[error("Fatal error: {0}")]
    Fatal(#[from] anyhow::Error),

    /// A temporary error that may resolve with retries.
    ///
    /// Examples include network connectivity issues, temporary server
    /// unavailability, or rate limiting responses.
    #[error("Intermittent error: {0}")]
    Intermittent(String),

    /// The scan operation exceeded the configured timeout after all retry attempts.
    ///
    /// The contained value indicates the number of retry attempts made.
    #[error("Scan timed out after {0} retries")]
    Timeout(u32),

    /// The base node sent block data the wallet cannot accept. Retrying later, or against
    /// another node, may succeed.
    #[error("Invalid data from base node: {0}")]
    InvalidNodeData(String),

    /// DB execution failed
    #[error("Database execution error: {0}")]
    DbError(#[from] WalletDbError),
}

impl ScanError {
    /// Whether a later scan may succeed without anyone fixing the wallet: the base node failed or sent data the
    /// wallet refused, or the database was briefly busy. `false` for local faults (the database, the keys, the
    /// configuration, a failed task).
    pub fn is_retryable(&self) -> bool {
        match self {
            ScanError::Intermittent(_) | ScanError::InvalidNodeData(_) | ScanError::Timeout(_) => true,
            ScanError::Fatal(_) => false,
            // r2d2 only fails to hand out a connection by timing out
            ScanError::DbError(WalletDbError::ConnectionError(_)) => true,
            ScanError::DbError(WalletDbError::Rusqlite(e)) => {
                matches!(
                    e.sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                )
            },
            ScanError::DbError(_) => false,
        }
    }
}

impl From<BlockProcessorError> for ScanError {
    fn from(e: BlockProcessorError) -> Self {
        ScanError::Fatal(e.into())
    }
}

/// Result of waiting for the next poll cycle in continuous scanning mode.
pub enum ContinuousWaitResult {
    /// Continue scanning from the specified height.
    Continue { resume_height: u64 },
    /// Scanning was cancelled via the cancellation token.
    Cancelled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqliteConnectionManager;
    use rusqlite::ffi;

    fn sqlite_error(code: i32) -> ScanError {
        ScanError::DbError(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None).into())
    }

    #[test]
    fn node_errors_and_a_busy_database_are_retryable_and_local_faults_are_not() {
        assert!(ScanError::Intermittent("down".to_string()).is_retryable());
        assert!(ScanError::InvalidNodeData("bad".to_string()).is_retryable());
        assert!(ScanError::Timeout(3).is_retryable());
        assert!(sqlite_error(ffi::SQLITE_BUSY).is_retryable());
        assert!(sqlite_error(ffi::SQLITE_LOCKED).is_retryable());

        let dir = tempfile::tempdir().expect("temp dir");
        let pool = r2d2::Pool::builder()
            .max_size(1)
            .connection_timeout(std::time::Duration::from_millis(10))
            .build(SqliteConnectionManager::file(dir.path().join("pool.db")))
            .expect("pool");
        let _held = pool.get().expect("conn");
        let timeout = pool.get().expect_err("the pool is exhausted");
        assert!(ScanError::DbError(timeout.into()).is_retryable());

        assert!(!ScanError::Fatal(anyhow::anyhow!("broken")).is_retryable());
        assert!(!sqlite_error(ffi::SQLITE_CONSTRAINT).is_retryable());
        assert!(!sqlite_error(ffi::SQLITE_CORRUPT).is_retryable());
        assert!(!ScanError::DbError(WalletDbError::Unexpected("x".to_string())).is_retryable());
        assert!(!ScanError::DbError(WalletDbError::InvalidPassphrase).is_retryable());
    }
}
