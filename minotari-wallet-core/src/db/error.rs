use rusqlite::ErrorCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WalletDbError {
    #[error("Database connection error: {0}")]
    ConnectionError(#[from] r2d2::Error),

    #[error("Database execution error: {0}")]
    Rusqlite(#[from] rusqlite::Error),

    #[error("Migration error: {0}")]
    Migration(#[from] rusqlite_migration::Error),

    #[error("Serialization/Deserialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    #[error("Row mapping error: {0}")]
    SerdeRusqlite(#[from] serde_rusqlite::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Cryptography error: {0}")]
    Crypt(String),

    #[error("Decoding error: {0}")]
    Decoding(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Duplicate entry: {0}")]
    DuplicateEntry(String),

    /// A UTXO could not be reserved because it was no longer `Unspent` when the
    /// conditional `UPDATE` ran.
    ///
    /// This means another writer (a second CLI invocation, the daemon's scan
    /// loop marking the output spent, or the unlocker) won the race between
    /// output selection and locking. The caller must abandon the selection —
    /// handing back a UTXO it does not own would let two transactions spend the
    /// same output.
    #[error("Output {output_id} is no longer unspent and cannot be locked for request {request_id}")]
    OutputLockConflict { output_id: i64, request_id: String },

    #[error("Key decryption failed: {0}")]
    DecryptionFailed(String),

    /// `session::unlock` was given a passphrase that does not decrypt the account.
    #[error("Invalid passphrase")]
    InvalidPassphrase,

    /// The operation needs the account's key session, and it is not unlocked.
    #[error("Account '{0}' is not unlocked")]
    NotUnlocked(String),

    #[error("Unexpected error: {0}")]
    Unexpected(String),
}

impl WalletDbError {
    /// Whether the database was only briefly unavailable (busy, locked, or no pooled connection in time), so the same
    /// operation may succeed later.
    pub fn is_transient(&self) -> bool {
        let is_busy = |e: &rusqlite::Error| {
            matches!(
                e.sqlite_error_code(),
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
            )
        };
        match self {
            // r2d2 fails to hand out a connection only by timing out, and adds the last error when it could not open
            // one at all: a lock is transient, anything else (not a database, cannot open, I/O) a local fault. It has
            // no other way to tell.
            WalletDbError::ConnectionError(e) => matches!(
                e.to_string().as_str(),
                "timed out waiting for connection"
                    | "timed out waiting for connection: database is locked"
                    | "timed out waiting for connection: database table is locked"
            ),
            WalletDbError::Rusqlite(e) => is_busy(e),
            WalletDbError::Migration(rusqlite_migration::Error::RusqliteError { err, .. }) => is_busy(err),
            _ => false,
        }
    }
}

// Convenience alias
pub type WalletDbResult<T> = Result<T, WalletDbError>;
