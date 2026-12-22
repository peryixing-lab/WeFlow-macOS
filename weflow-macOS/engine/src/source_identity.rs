// A path can be reused after a restore or a reinstall. Bind saved accounts to
// the session file, without including mutable SQLite pages, WAL, size or mtime.
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

use crate::protocol::EngineError;
use crate::vault::StoredAccount;
use crate::wcdb::{open_db_readonly, AccountDbLayout};

pub const CHANGED: &str = "ACCOUNT_SOURCE_IDENTITY_CHANGED";
pub const MIGRATION_FAILED: &str = "ACCOUNT_IDENTITY_MIGRATION_FAILED";

pub fn identify(path: &Path) -> Result<String, EngineError> {
    let invalid = || EngineError::validation("ACCOUNT_SOURCE_IDENTITY_INVALID");
    let mut file = File::open(path).map_err(|_| EngineError::validation("ACCOUNT_SOURCE_UNAVAILABLE"))?;
    let metadata = file.metadata().map_err(|_| invalid())?;
    if !metadata.is_file() {
        return Err(invalid());
    }
    // APFS device numbers can change on remount. Use the file number and
    // creation time together with the stable 16-byte database header.
    let created = metadata.created().ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|t| t.as_nanos()).unwrap_or_default();
    let mut header = [0u8; 16];
    file.read_exact(&mut header).map_err(|_| invalid())?;
    let mut digest = Sha256::new();
    digest.update(metadata.ino().to_le_bytes());
    digest.update(created.to_le_bytes());
    digest.update(header);
    Ok(hex::encode(digest.finalize()))
}

pub fn confirm(path: &Path, expected: &str) -> Result<(), EngineError> {
    if identify(path)? != expected {
        return Err(EngineError::validation(CHANGED));
    }
    Ok(())
}

// Legacy records have no file identity. Only trust a previously usable
// binding after a fresh, read-only probe, never a cached snapshot.
pub fn check(account: &StoredAccount, layout: &AccountDbLayout) -> Result<String, EngineError> {
    let current = identify(&layout.session_db)?;
    if let Some(saved) = &account.session_identity {
        if saved != &current {
            return Err(EngineError::validation(CHANGED));
        }
    } else if account.usable || account.verified {
        open_db_readonly(
            &layout.session_db,
            &layout.storage_root,
            account.database_key_hex.as_deref(),
            &account.per_db_keys,
            None,
        ).map_err(|_| EngineError::validation(MIGRATION_FAILED))?;
        confirm(&layout.session_db, &current)?;
    }
    Ok(current)
}
