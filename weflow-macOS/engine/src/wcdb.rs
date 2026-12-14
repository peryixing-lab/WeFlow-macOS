use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use md5::{Digest, Md5};
use quick_xml::events::Event;
use quick_xml::Reader;
use rusqlite::{params, types::ValueRef, Connection, OpenFlags};
use serde_json::Value;

use crate::protocol::EngineError;

static SNAPSHOT_COPY_LOCK: Mutex<()> = Mutex::new(());

pub const CHAT_EXPORT_MESSAGE_TYPES: &[&str] = &[
    "text",
    "image",
    "voice",
    "video",
    "emoji",
    "file",
    "link",
    "chat-record",
    "quote",
    "transfer",
    "red-packet",
    "call",
    "location",
    "card",
    "system",
    "other",
];

pub const AGGREGATE_CATEGORY_IDS: &[&str] = &[
    "text",
    "image",
    "voice",
    "video",
    "emoji",
    "link",
    "file",
    "mini_program",
    "location",
    "call",
    "transfer",
    "red_packet",
    "card",
    "pat",
    "other",
];

pub const CONTACT_CATEGORIES: &[&str] = &[
    "friend",
    "group",
    "enterprise_friend",
    "enterprise_group",
    "official",
    "service",
    "former_friend",
    "blocked",
];

#[derive(Debug, Clone)]
pub struct AccountDbLayout {
    pub storage_root: PathBuf,
    pub account_dir: PathBuf,
    pub session_db: PathBuf,
    pub contact_db: Option<PathBuf>,
    pub message_dbs: Vec<PathBuf>,
    pub hardlink_db: Option<PathBuf>,
    pub media_dbs: Vec<PathBuf>,
    pub emoticon_db: Option<PathBuf>,
    pub sns_db: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ConversationRow {
    pub id: String,
    pub kind: i32,
    pub display_name: String,
    pub avatar_uri: String,
    pub last_activity_unix_ms: i64,
    pub preview: String,
    pub sort_timestamp: Option<i64>,
    pub is_folded: Option<bool>,
    pub is_pinned: Option<bool>,
    pub official_account_kind: i32,
    pub unread_count: Option<u32>,
    pub is_muted: Option<bool>,
    pub remark: Option<String>,
    pub nickname: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ContactRow {
    pub username: String,
    pub display_name: String,
    pub alias: String,
    pub remark: String,
    pub nickname: String,
    pub avatar_ref: String,
    pub remote_avatar_ref: String,
    pub local_type: u32,
    pub flags: u64,
    pub verify_flag: u64,
    pub source_table: String,
    pub category: String,
    pub official_account_kind: String,
    pub signature: String,
    pub region_country: String,
    pub region_province: String,
    pub region_city: String,
    pub extra_buffer: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedMessage {
    pub id: String,
    pub conversation_id: String,
    pub local_id: i32,
    pub server_id: i64,
    pub sent_at_unix_ms: i64,
    pub sort_seq: i64,
    pub direction: i32, // 1=inbound, 2=outbound, 3=system, 0=unknown
    pub export_kind: &'static str,
    pub aggregate_category: &'static str,
    pub is_system: bool,
    pub text: String,
    pub raw_content: String,
    pub raw_source: String,
    pub sender_id: String,
    pub source_type: u64,
    pub voice_transcript: String,
    pub media_md5s: Vec<String>,
    pub media_size_bytes: Option<u64>,
    pub file_name: Option<String>,
    pub is_pat_all: bool,
    pub is_pat_self_mention: bool,
    pub display_json: Vec<u8>,
}

pub fn md5_hex(input: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn clean_account_subject_id(folder_name: &str) -> String {
    let trimmed = folder_name.trim();
    if let Some((prefix, suffix)) = trimmed.rsplit_once('_') {
        if suffix.len() == 4 && suffix.chars().all(|c| c.is_ascii_alphanumeric()) && !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    trimmed.to_string()
}

pub fn discover_storage_roots(source_location: &Path) -> Result<Vec<PathBuf>, EngineError> {
    if !source_location.exists() || !source_location.is_dir() {
        return Err(EngineError::validation("SOURCE_DIRECTORY_UNREADABLE"));
    }
    let canon = fs::canonicalize(source_location)
        .map_err(|_| EngineError::validation("SOURCE_DIRECTORY_UNREADABLE"))?;

    let mut roots = Vec::new();
    let mut seen = HashSet::new();

    fn try_push(
        roots: &mut Vec<PathBuf>,
        seen: &mut HashSet<String>,
        candidate: PathBuf,
    ) -> bool {
        if has_session_db(&candidate) {
            let key = candidate.to_string_lossy().to_string();
            if seen.insert(key) {
                roots.push(candidate);
            }
            true
        } else {
            false
        }
    }

    if try_push(&mut roots, &mut seen, canon.clone()) {
        return Ok(roots);
    }
    if try_push(&mut roots, &mut seen, canon.join("db_storage")) {
        return Ok(roots);
    }

    let entries = fs::read_dir(&canon)
        .map_err(|_| EngineError::validation("SOURCE_DIRECTORY_UNREADABLE"))?;
    let mut names: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir() && !p.is_symlink())
        .collect();
    names.sort();

    for entry in names {
        if roots.len() >= 32 {
            break;
        }
        let db_storage = entry.join("db_storage");
        if !try_push(&mut roots, &mut seen, db_storage) {
            let _ = try_push(&mut roots, &mut seen, entry);
        }
    }

    Ok(roots)
}

pub fn has_session_db(storage_root: &Path) -> bool {
    storage_root.join("session").join("session.db").is_file()
        || storage_root.join("session.db").is_file()
}

pub fn inspect_layout(storage_root: &Path) -> Result<AccountDbLayout, EngineError> {
    if !storage_root.is_dir() {
        return Err(EngineError::validation("NATIVE_QUERY_SOURCE_UNAVAILABLE"));
    }
    let session_db = if storage_root.join("session").join("session.db").is_file() {
        storage_root.join("session").join("session.db")
    } else if storage_root.join("session.db").is_file() {
        storage_root.join("session.db")
    } else {
        return Err(EngineError::validation("NATIVE_QUERY_SOURCE_UNAVAILABLE"));
    };

    let account_dir = if storage_root
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.eq_ignore_ascii_case("db_storage"))
        .unwrap_or(false)
    {
        storage_root.parent().unwrap_or(storage_root).to_path_buf()
    } else {
        storage_root.to_path_buf()
    };

    let contact_db = [
        storage_root.join("contact").join("contact.db"),
        storage_root.join("contact.db"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let hardlink_db = [
        storage_root.join("hardlink").join("hardlink.db"),
        storage_root.join("hardlink.db"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let emoticon_db = [
        storage_root.join("emoticon").join("emoticon.db"),
        storage_root.join("emoticon.db"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let sns_db = [
        storage_root.join("sns").join("sns.db"),
        storage_root.join("sns.db"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let mut message_dbs = Vec::new();
    let mut seen_msg_dbs = HashSet::new();
    for dir in [storage_root.join("message"), storage_root.to_path_buf()] {
        for prefix in ["message", "biz_message"] {
            for p in collect_numbered_dbs(&dir, prefix) {
                if seen_msg_dbs.insert(p.clone()) {
                    message_dbs.push(p);
                }
            }
        }
    }

    let mut media_dbs = Vec::new();
    let mut seen_media_dbs = HashSet::new();
    for dir in [
        storage_root.join("message"),
        storage_root.join("media"),
        storage_root.to_path_buf(),
    ] {
        for p in collect_numbered_dbs(&dir, "media") {
            if seen_media_dbs.insert(p.clone()) {
                media_dbs.push(p);
            }
        }
    }

    Ok(AccountDbLayout {
        storage_root: storage_root.to_path_buf(),
        account_dir,
        session_db,
        contact_db,
        message_dbs,
        hardlink_db,
        media_dbs,
        emoticon_db,
        sns_db,
    })
}

fn collect_numbered_dbs(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut found: Vec<(u64, String, PathBuf)> = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".db") {
            continue;
        }
        let stem = &lower[..lower.len() - 3];
        if stem == prefix {
            found.push((0, lower, path));
        } else if let Some(rest) = stem.strip_prefix(&format!("{prefix}_")) {
            if let Ok(num) = rest.parse::<u64>() {
                found.push((num, lower, path));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    found.into_iter().map(|x| x.2).collect()
}

/// Parses a JSON string (`all_keys.json` / `keys.json` format) into an optional default key and per-DB map.
pub fn parse_keys_json_str(text: &str) -> (Option<String>, HashMap<String, String>) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return (None, HashMap::new());
    };
    let mut map = HashMap::new();
    let mut single = None;
    parse_keys_json_value(&val, &mut single, &mut map);
    if single.is_none() && !map.is_empty() {
        single = map
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase().contains("session"))
            .map(|(_, v)| v.clone())
            .or_else(|| map.values().next().cloned());
    }
    (single, map)
}

/// Loads optional per-database keys from `all_keys.json`, `keys.json`, or `db_key.txt`
/// if the user placed them alongside the account directory.
pub fn load_optional_user_keys(layout: &AccountDbLayout) -> (Option<String>, HashMap<String, String>) {
    let mut candidates = vec![
        layout.storage_root.join("all_keys.json"),
        layout.storage_root.join("keys.json"),
        layout.account_dir.join("all_keys.json"),
        layout.account_dir.join("keys.json"),
    ];
    if let Some(parent) = layout.account_dir.parent() {
        candidates.push(parent.join("all_keys.json"));
        candidates.push(parent.join("keys.json"));
    }
    if let Ok(env_file) = std::env::var("ALPHA_MAC_KEY_FILE") {
        if !env_file.trim().is_empty() {
            candidates.insert(0, PathBuf::from(env_file.trim()));
        }
    }

    for path in candidates {
        if !path.is_file() {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&path) {
            let (single, map) = parse_keys_json_str(&text);
            if single.is_some() || !map.is_empty() {
                return (single, map);
            }
        }
    }

    for txt_path in [
        layout.storage_root.join("db_key.txt"),
        layout.account_dir.join("db_key.txt"),
    ] {
        if txt_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&txt_path) {
                if let Some(hex_key) = normalize_64_hex(&raw) {
                    return (Some(hex_key), HashMap::new());
                }
            }
        }
    }

    (None, HashMap::new())
}

fn parse_keys_json_value(val: &Value, single: &mut Option<String>, map: &mut HashMap<String, String>) {
    let Some(obj) = val.as_object() else {
        return;
    };
    if let Some(inner) = obj.get("keys") {
        parse_keys_json_value(inner, single, map);
    }
    for key_field in ["key", "db_key", "database_key", "enc_key"] {
        if let Some(s) = obj.get(key_field).and_then(|v| v.as_str()) {
            if let Some(h) = normalize_64_hex(s) {
                *single = Some(h);
            }
        }
    }
    for (k, v) in obj {
        if k.starts_with('_') {
            continue;
        }
        if let Some(s) = v.as_str() {
            if let Some(h) = normalize_64_hex(s) {
                map.insert(k.replace('\\', "/"), h);
            }
        } else if let Some(sub) = v.as_object() {
            for field in ["enc_key", "key", "raw_key"] {
                if let Some(s) = sub.get(field).and_then(|x| x.as_str()) {
                    if let Some(h) = normalize_64_hex(s) {
                        map.insert(k.replace('\\', "/"), h);
                        break;
                    }
                }
            }
        }
    }
}

pub fn normalize_64_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn is_plaintext_sqlite(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 16];
    let mut total = 0usize;
    while total < header.len() {
        match f.read(&mut header[total..]) {
            Ok(0) => return false,
            Ok(n) => total += n,
            Err(_) => return false,
        }
    }
    &header == b"SQLite format 3\0"
}

fn lookup_db_key<'a>(
    db_path: &Path,
    storage_root: &Path,
    default_key_hex: Option<&'a str>,
    per_db_keys: &'a HashMap<String, String>,
) -> Vec<&'a str> {
    let mut keys = Vec::new();
    if let Ok(rel) = db_path.strip_prefix(storage_root) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if let Some(v) = per_db_keys.get(&rel_str) {
            keys.push(v.as_str());
        }
        for (k, v) in per_db_keys {
            if k.eq_ignore_ascii_case(&rel_str) || k.ends_with(&format!("/{rel_str}")) {
                if !keys.contains(&v.as_str()) {
                    keys.push(v.as_str());
                }
            }
        }
    }
    if let Some(name) = db_path.file_name().and_then(|n| n.to_str()) {
        for (k, v) in per_db_keys {
            if (k.eq_ignore_ascii_case(name) || k.ends_with(&format!("/{name}")))
                && !keys.contains(&v.as_str())
            {
                keys.push(v.as_str());
            }
        }
    }
    if let Some(dk) = default_key_hex {
        if !keys.contains(&dk) {
            keys.push(dk);
        }
    }
    keys
}

fn file_stamp(path: &Path) -> Option<(u64, u128)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

fn prepare_snapshot_target(
    db_path: &Path,
    storage_root: &Path,
    snap_root: &Path,
) -> Option<PathBuf> {
    let rel = db_path
        .strip_prefix(storage_root)
        .unwrap_or_else(|_| Path::new(db_path.file_name().unwrap_or_default()));
    let target = snap_root.join(rel);
    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let wal_src = PathBuf::from(format!("{}-wal", db_path.display()));
    let db_sig = file_stamp(db_path).unwrap_or((0, 0));
    let wal_sig = file_stamp(&wal_src).unwrap_or((0, 0));
    let stamp = format!("{}:{}:{}:{}", db_sig.0, db_sig.1, wal_sig.0, wal_sig.1);
    let stamp_path = PathBuf::from(format!("{}.snapmeta", target.display()));

    let _guard = SNAPSHOT_COPY_LOCK.lock().unwrap();
    if target.is_file() {
        if let Ok(prev) = fs::read_to_string(&stamp_path) {
            if prev == stamp {
                return Some(target);
            }
        }
    }

    if fs::copy(db_path, &target).is_ok() {
        for ext in ["-wal", "-shm"] {
            let src_aux = PathBuf::from(format!("{}{ext}", db_path.display()));
            let dst_aux = PathBuf::from(format!("{}{ext}", target.display()));
            if src_aux.is_file() {
                let _ = fs::copy(&src_aux, &dst_aux);
            } else {
                let _ = fs::remove_file(&dst_aux);
            }
        }
        let _ = fs::write(&stamp_path, &stamp);
        Some(target)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenAttemptErr {
    KeyRejected,
    IoOrBusy,
}

fn is_io_or_busy_sqlite_err(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _) => matches!(
            ffi_err.code,
            rusqlite::ErrorCode::DatabaseBusy
                | rusqlite::ErrorCode::DatabaseLocked
                | rusqlite::ErrorCode::CannotOpen
                | rusqlite::ErrorCode::SystemIoFailure
                | rusqlite::ErrorCode::ReadOnly
        ),
        _ => false,
    }
}

pub fn open_db_readonly(
    db_path: &Path,
    storage_root: &Path,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
) -> Result<Connection, EngineError> {
    if !db_path.is_file() {
        return Err(EngineError::validation("NATIVE_QUERY_SOURCE_UNAVAILABLE"));
    }

    let mut page1 = [0u8; crate::key_extract::SQLCIPHER_PAGE_SIZE];
    let page1_len = {
        use std::io::Read;
        let mut f = fs::File::open(db_path)
            .map_err(|_| EngineError::validation("NATIVE_QUERY_SOURCE_UNAVAILABLE"))?;
        let mut total = 0usize;
        while total < page1.len() {
            match f.read(&mut page1[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => return Err(EngineError::validation("NATIVE_QUERY_SOURCE_UNAVAILABLE")),
            }
        }
        if total < 16 {
            return Err(EngineError::validation("NATIVE_QUERY_SOURCE_UNAVAILABLE"));
        }
        total
    };

    let plaintext = &page1[0..16] == b"SQLite format 3\0";
    let salt_hex = hex::encode(&page1[0..16]);
    let candidate_keys = lookup_db_key(db_path, storage_root, default_key_hex, per_db_keys);

    if !plaintext && candidate_keys.is_empty() {
        return Err(EngineError::validation("NATIVE_QUERY_DATABASE_KEY_INVALID"));
    }

    let mut raw_sqlcipher4_only = false;
    let effective_keys: Vec<&str> = if plaintext {
        Vec::new()
    } else if page1_len >= crate::key_extract::SQLCIPHER_PAGE_SIZE {
        let verified: Vec<&str> = candidate_keys
            .iter()
            .copied()
            .filter(|k| {
                crate::key_extract::decode_32_byte_key(k)
                    .map(|arr| crate::key_extract::verify_sqlcipher4_raw_key(&page1[..page1_len], &arr))
                    .unwrap_or(false)
            })
            .collect();
        if !verified.is_empty() {
            raw_sqlcipher4_only = true;
            verified
        } else if !per_db_keys.is_empty() {
            return Err(EngineError::validation("NATIVE_QUERY_DATABASE_KEY_INVALID"));
        } else {
            candidate_keys
        }
    } else {
        candidate_keys
    };

    // When a non-empty WAL exists alongside the DB, open an isolated cached snapshot copy so
    // uncheckpointed WAL messages are visible without locking or modifying WeChat's files.
    let wal_nonempty = PathBuf::from(format!("{}-wal", db_path.display()))
        .metadata()
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false);
    let mut tried_snapshot = false;

    if wal_nonempty {
        if let Some(snap_root) = snapshot_dir {
            if let Some(target) = prepare_snapshot_target(db_path, storage_root, snap_root) {
                tried_snapshot = true;
                match try_open_path(
                    &target,
                    plaintext,
                    &salt_hex,
                    &effective_keys,
                    raw_sqlcipher4_only,
                    false,
                ) {
                    Ok(conn) => return Ok(conn),
                    Err(OpenAttemptErr::KeyRejected) if !plaintext => {
                        return Err(EngineError::validation("NATIVE_QUERY_DATABASE_KEY_INVALID"));
                    }
                    Err(_) => {}
                }
            }
        }
    }

    match try_open_path(
        db_path,
        plaintext,
        &salt_hex,
        &effective_keys,
        raw_sqlcipher4_only,
        true,
    ) {
        Ok(conn) => return Ok(conn),
        Err(OpenAttemptErr::KeyRejected) if !plaintext => {
            return Err(EngineError::validation("NATIVE_QUERY_DATABASE_KEY_INVALID"));
        }
        Err(_) => {}
    }

    // Fallback: create an isolated snapshot copy if WeChat holds a lock or readonly open failed on WAL
    if !tried_snapshot {
        if let Some(snap_root) = snapshot_dir {
            if let Some(target) = prepare_snapshot_target(db_path, storage_root, snap_root) {
                if let Ok(conn) = try_open_path(
                    &target,
                    plaintext,
                    &salt_hex,
                    &effective_keys,
                    raw_sqlcipher4_only,
                    false,
                ) {
                    return Ok(conn);
                }
            }
        }
    }

    if plaintext {
        Err(EngineError::validation("NATIVE_WCDB_MESSAGES_FAILED"))
    } else {
        Err(EngineError::validation("NATIVE_QUERY_DATABASE_KEY_INVALID"))
    }
}

fn try_open_path(
    path: &Path,
    plaintext: bool,
    salt_hex: &str,
    candidate_keys: &[&str],
    raw_sqlcipher4_only: bool,
    strict_readonly: bool,
) -> Result<Connection, OpenAttemptErr> {
    let flags = if strict_readonly {
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };

    if plaintext {
        let conn = Connection::open_with_flags(path, flags).map_err(|_| OpenAttemptErr::IoOrBusy)?;
        let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));
        let _ = conn.execute_batch("PRAGMA query_only = ON;");
        if let Err(err) = conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get::<_, i64>(0)) {
            return Err(if is_io_or_busy_sqlite_err(&err) {
                OpenAttemptErr::IoOrBusy
            } else {
                OpenAttemptErr::KeyRejected
            });
        }
        return Ok(conn);
    }

    let mut saw_io_or_busy = false;
    for &raw_key in candidate_keys {
        let Some(key_hex) = normalize_64_hex(raw_key) else {
            continue;
        };

        let strategies = [
            // Strategy 1: WeChat 4.x WCDB raw 32-byte key + explicit 16-byte header salt (SQLCipher 4)
            format!(
                "PRAGMA key = \"x'{key_hex}{salt_hex}'\";
                 PRAGMA cipher_page_size = 4096;
                 PRAGMA kdf_iter = 256000;
                 PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                 PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;"
            ),
            // Strategy 2: SQLCipher 4 raw 32-byte key (header salt derived automatically)
            format!(
                "PRAGMA key = \"x'{key_hex}'\";
                 PRAGMA cipher_compatibility = 4;
                 PRAGMA cipher_page_size = 4096;
                 PRAGMA kdf_iter = 256000;
                 PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                 PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;"
            ),
            // Strategy 3: SQLCipher 4 passphrase key (hex string hashed with PBKDF2)
            format!(
                "PRAGMA key = '{key_hex}';
                 PRAGMA cipher_compatibility = 4;"
            ),
            // Strategy 4: SQLCipher 3 compatibility fallback
            format!(
                "PRAGMA key = \"x'{key_hex}'\";
                 PRAGMA cipher_compatibility = 3;"
            ),
        ];

        let active_strategies = if raw_sqlcipher4_only {
            &strategies[..2]
        } else {
            &strategies[..]
        };

        for pragma_sql in active_strategies {
            let conn = match Connection::open_with_flags(path, flags) {
                Ok(c) => c,
                Err(_) => {
                    saw_io_or_busy = true;
                    continue;
                }
            };
            let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));
            if conn.execute_batch(pragma_sql).is_err() {
                continue;
            }
            let _ = conn.execute_batch("PRAGMA query_only = ON;");
            match conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get::<_, i64>(0)) {
                Ok(_) => return Ok(conn),
                Err(err) => {
                    if is_io_or_busy_sqlite_err(&err) {
                        saw_io_or_busy = true;
                    }
                }
            }
        }
    }

    if saw_io_or_busy {
        Err(OpenAttemptErr::IoOrBusy)
    } else {
        Err(OpenAttemptErr::KeyRejected)
    }
}

fn table_exists(conn: &Connection, table_name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        params![table_name],
        |_| Ok(()),
    )
    .is_ok()
}

fn find_table_case_insensitive(conn: &Connection, desired: &str) -> Option<String> {
    if table_exists(conn, desired) {
        return Some(desired.to_string());
    }
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .ok()?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0)).ok()?;
    for name in rows.flatten() {
        if name.eq_ignore_ascii_case(desired) {
            return Some(name);
        }
    }
    None
}

fn table_columns(conn: &Connection, table_name: &str) -> HashSet<String> {
    let mut cols = HashSet::new();
    let escaped = table_name.replace('"', "\"\"");
    if let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info(\"{escaped}\")")) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) {
            for col in rows.flatten() {
                cols.insert(col.to_ascii_lowercase());
            }
        }
    }
    cols
}

fn val_to_string(v: ValueRef<'_>) -> String {
    match v {
        ValueRef::Null => String::new(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => f.to_string(),
        ValueRef::Text(bytes) => maybe_decompress_bytes(bytes),
        ValueRef::Blob(bytes) => maybe_decompress_bytes(bytes),
    }
}

fn val_to_i64(v: ValueRef<'_>) -> Option<i64> {
    match v {
        ValueRef::Integer(i) => Some(i),
        ValueRef::Real(f) => Some(f as i64),
        ValueRef::Text(b) => std::str::from_utf8(b).ok()?.trim().parse::<i64>().ok(),
        _ => None,
    }
}

pub fn maybe_decompress_bytes(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let bytes = if raw.len() >= 4 && raw[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        zstd::stream::decode_all(raw).unwrap_or_else(|_| raw.to_vec())
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8_lossy(&bytes);
    s.trim_end_matches('\0').to_string()
}

pub fn normalize_unix_ms(ts: i64) -> i64 {
    if ts <= 0 {
        0
    } else if ts < 10_000_000_000 {
        ts.saturating_mul(1000)
    } else {
        ts
    }
}

pub fn classify_conversation_kind(username: &str, session_type: i64) -> i32 {
    let lower = username.to_ascii_lowercase();
    if lower.ends_with("@chatroom") || lower.ends_with("@im.chatroom") {
        2 // GROUP
    } else if lower.starts_with("gh_")
        || matches!(lower.as_str(), "newsapp" | "brandservices" | "brandsessionholder")
        || session_type == 3
    {
        3 // OFFICIAL
    } else if matches!(
        lower.as_str(),
        "weixin"
            | "filehelper"
            | "fmessage"
            | "notifymessage"
            | "floatbottle"
            | "medianote"
            | "qmessage"
            | "qqmail"
            | "tmessage"
            | "weibo"
            | "lbsapp"
            | "shakeapp"
            | "feedsapp"
            | "voipapp"
            | "voicevoipapp"
            | "officialaccounts"
            | "service_notification"
            | "helper_entry"
    ) || session_type == 4
    {
        4 // SYSTEM
    } else {
        1 // DIRECT
    }
}

pub fn read_contacts_all(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
) -> Result<Vec<ContactRow>, EngineError> {
    let Some(contact_db) = &layout.contact_db else {
        return Ok(Vec::new());
    };
    let conn = open_db_readonly(
        contact_db,
        &layout.storage_root,
        default_key_hex,
        per_db_keys,
        snapshot_dir,
    )?;

    let mut result = Vec::new();
    let mut seen = HashSet::new();

    for table in ["contact", "Contact", "stranger", "Stranger"] {
        let Some(actual_table) = find_table_case_insensitive(&conn, table) else {
            continue;
        };
        if !seen.insert(actual_table.to_ascii_lowercase()) {
            continue;
        }
        let cols = table_columns(&conn, &actual_table);
        let col_or_null = |name: &str, alias: &str| -> String {
            if cols.contains(&name.to_ascii_lowercase()) {
                format!("{name} AS {alias}")
            } else {
                format!("'' AS {alias}")
            }
        };
        let int_or_zero = |name: &str, alias: &str| -> String {
            if cols.contains(&name.to_ascii_lowercase()) {
                format!("COALESCE({name}, 0) AS {alias}")
            } else {
                format!("0 AS {alias}")
            }
        };

        let username_col = if cols.contains("username") {
            "username"
        } else if cols.contains("user_name") {
            "user_name"
        } else {
            continue;
        };
        let nick_col = if cols.contains("nick_name") {
            "nick_name"
        } else if cols.contains("nickname") {
            "nickname"
        } else {
            "''"
        };
        let flag_col = if cols.contains("flag") {
            "flag"
        } else if cols.contains("flags") {
            "flags"
        } else {
            "0"
        };
        let verify_col = if cols.contains("verify_flag") {
            "verify_flag"
        } else {
            "0"
        };
        let extra_col = if cols.contains("extra_buffer") {
            "extra_buffer"
        } else if cols.contains("extrabuf") {
            "ExtraBuf"
        } else {
            "X''"
        };

        let sql = format!(
            "SELECT {username_col} AS username, \
                    {nick_col} AS nickname, \
                    {} , {}, {}, {}, {}, \
                    COALESCE({flag_col}, 0) AS flag_val, \
                    COALESCE({verify_col}, 0) AS verify_val, \
                    {}, {}, {}, {}, \
                    {extra_col} AS extra_buf \
             FROM \"{actual_table}\"",
            col_or_null("remark", "remark"),
            col_or_null("alias", "alias"),
            col_or_null("small_head_url", "small_head"),
            col_or_null("big_head_url", "big_head"),
            int_or_zero("local_type", "local_type"),
            col_or_null("signature", "signature"),
            col_or_null("country", "country"),
            col_or_null("province", "province"),
            col_or_null("city", "city"),
        );

        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let Ok(rows) = stmt.query_map([], |row| {
            let username: String = row.get(0).unwrap_or_default();
            let nickname: String = row.get(1).unwrap_or_default();
            let remark: String = row.get(2).unwrap_or_default();
            let alias: String = row.get(3).unwrap_or_default();
            let small_head: String = row.get(4).unwrap_or_default();
            let big_head: String = row.get(5).unwrap_or_default();
            let local_type: i64 = row.get(6).unwrap_or(0);
            let flag_val: i64 = row.get(7).unwrap_or(0);
            let verify_val: i64 = row.get(8).unwrap_or(0);
            let signature: String = row.get(9).unwrap_or_default();
            let country: String = row.get(10).unwrap_or_default();
            let province: String = row.get(11).unwrap_or_default();
            let city: String = row.get(12).unwrap_or_default();
            let extra_buf: Vec<u8> = match row.get_ref(13) {
                Ok(ValueRef::Blob(b)) => b.to_vec(),
                _ => Vec::new(),
            };
            Ok((
                username,
                nickname,
                remark,
                alias,
                small_head,
                big_head,
                local_type,
                flag_val,
                verify_val,
                signature,
                country,
                province,
                city,
                extra_buf,
            ))
        }) else {
            continue;
        };

        let is_stranger = actual_table.eq_ignore_ascii_case("stranger");
        for item in rows.flatten() {
            let (
                username,
                nickname,
                remark,
                alias,
                small_head,
                big_head,
                local_type,
                flag_val,
                verify_val,
                signature,
                country,
                province,
                city,
                extra_buf,
            ) = item;
            if username.trim().is_empty() {
                continue;
            }
            let display_name = if !remark.trim().is_empty() {
                remark.clone()
            } else if !nickname.trim().is_empty() {
                nickname.clone()
            } else if !alias.trim().is_empty() {
                alias.clone()
            } else {
                username.clone()
            };
            let flags = flag_val.max(0) as u64;
            let verify_flag = verify_val.max(0) as u64;
            let (category, official_kind) =
                classify_contact(&username, local_type.max(0) as u32, flags, verify_flag, is_stranger);
            let avatar = if !small_head.is_empty() {
                small_head
            } else {
                big_head.clone()
            };

            result.push(ContactRow {
                username,
                display_name,
                alias,
                remark,
                nickname,
                avatar_ref: avatar.clone(),
                remote_avatar_ref: if !big_head.is_empty() { big_head } else { avatar },
                local_type: local_type.max(0) as u32,
                flags,
                verify_flag,
                source_table: actual_table.clone(),
                category: category.to_string(),
                official_account_kind: official_kind.to_string(),
                signature,
                region_country: country,
                region_province: province,
                region_city: city,
                extra_buffer: extra_buf,
            });
        }
    }

    // Deduplicate by username, keeping primary `contact` table entry first
    let mut deduped = Vec::with_capacity(result.len());
    let mut seen_users = HashSet::new();
    for c in result {
        if seen_users.insert(c.username.clone()) {
            deduped.push(c);
        }
    }
    Ok(deduped)
}

fn classify_contact(
    username: &str,
    local_type: u32,
    flags: u64,
    verify_flag: u64,
    is_stranger: bool,
) -> (&'static str, &'static str) {
    let lower = username.to_ascii_lowercase();
    if lower.ends_with("@im.chatroom") {
        return ("enterprise_group", "");
    }
    if lower.ends_with("@chatroom") {
        return ("group", "");
    }
    if lower.ends_with("@openim") {
        return ("enterprise_friend", "");
    }
    if lower.starts_with("gh_") || (verify_flag & 8) != 0 {
        if (verify_flag & 24) == 24 {
            return ("service", "service");
        }
        return ("official", "subscription");
    }
    // Blacklisted bit (flag bit 3 / 0x08 in WCDB contact flags)
    if (flags & 0x08) != 0 {
        return ("blocked", "");
    }
    if is_stranger || local_type == 3 {
        return ("former_friend", "");
    }
    ("friend", "")
}

/// Detects the account owner's WeChat username from contacts (`subject_id` match or `local_type == 0`).
pub fn detect_self_username(contacts: &[ContactRow], subject_id: &str) -> Option<String> {
    let clean_sub = clean_account_subject_id(subject_id);
    if !subject_id.trim().is_empty() {
        if let Some(found) = contacts.iter().find(|c| {
            c.username.eq_ignore_ascii_case(subject_id)
                || (!clean_sub.is_empty()
                    && clean_account_subject_id(&c.username).eq_ignore_ascii_case(&clean_sub))
        }) {
            return Some(found.username.clone());
        }
    }
    contacts
        .iter()
        .find(|c| c.local_type == 0 && c.username.starts_with("wxid_"))
        .map(|c| c.username.clone())
}

fn discover_conversations_from_message_dbs(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
    contact_map: &HashMap<String, &ContactRow>,
) -> Vec<ConversationRow> {
    let md5_to_contact: HashMap<String, &ContactRow> = contact_map
        .values()
        .map(|c| (format!("msg_{}", md5_hex(&c.username)), *c))
        .collect();

    let mut agg: HashMap<String, (i64, u64)> = HashMap::new();
    for db_path in &layout.message_dbs {
        let Ok(conn) = open_db_readonly(
            db_path,
            &layout.storage_root,
            default_key_hex,
            per_db_keys,
            snapshot_dir,
        ) else {
            continue;
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND (name LIKE 'Msg\\_%' ESCAPE '\\' OR name LIKE 'msg\\_%' ESCAPE '\\')",
        ) else {
            continue;
        };
        let Ok(table_rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            continue;
        };
        for tbl in table_rows.flatten() {
            let escaped = tbl.replace('"', "\"\"");
            let Ok((cnt, max_ts)) = conn.query_row(
                &format!("SELECT COUNT(*), COALESCE(MAX(create_time), 0) FROM \"{escaped}\""),
                [],
                |r| Ok((r.get::<_, i64>(0).unwrap_or(0), r.get::<_, i64>(1).unwrap_or(0))),
            ) else {
                continue;
            };
            if cnt <= 0 {
                continue;
            }
            let lower_tbl = tbl.to_ascii_lowercase();
            let entry = agg.entry(lower_tbl).or_insert((0, 0));
            entry.0 = entry.0.max(normalize_unix_ms(max_ts));
            entry.1 = entry.1.saturating_add(cnt as u64);
        }
    }

    let mut items = Vec::with_capacity(agg.len());
    for (lower_tbl, (last_ms, msg_count)) in agg {
        let contact = md5_to_contact.get(&lower_tbl).copied();
        let username = contact
            .map(|c| c.username.clone())
            .unwrap_or_else(|| format!("Msg_{}", lower_tbl.strip_prefix("msg_").unwrap_or(&lower_tbl)));
        let kind = classify_conversation_kind(&username, 0);
        let display_name = contact
            .map(|c| c.display_name.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| username.clone());
        let avatar_uri = contact.map(|c| c.avatar_ref.clone()).unwrap_or_default();
        let official_kind = match contact.map(|c| c.official_account_kind.as_str()) {
            Some("subscription") => 1,
            Some("service") => 2,
            Some("enterprise") => 3,
            _ => 0,
        };
        let remark = contact
            .map(|c| c.remark.trim().to_string())
            .filter(|s| !s.is_empty());
        let nickname = contact
            .map(|c| c.nickname.trim().to_string())
            .filter(|s| !s.is_empty());
        items.push(ConversationRow {
            id: username,
            kind,
            display_name,
            avatar_uri,
            last_activity_unix_ms: last_ms,
            preview: format!("{msg_count} 条消息"),
            sort_timestamp: if last_ms > 0 { Some(last_ms) } else { None },
            is_folded: Some(false),
            is_pinned: Some(false),
            official_account_kind: official_kind,
            unread_count: Some(0),
            is_muted: Some(false),
            remark,
            nickname,
        });
    }
    items.sort_by(|a, b| {
        b.last_activity_unix_ms
            .cmp(&a.last_activity_unix_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    items
}

pub fn read_conversations_all(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
) -> Result<Vec<ConversationRow>, EngineError> {
    let conn = open_db_readonly(
        &layout.session_db,
        &layout.storage_root,
        default_key_hex,
        per_db_keys,
        snapshot_dir,
    )?;

    let contacts = read_contacts_all(layout, default_key_hex, per_db_keys, snapshot_dir)
        .unwrap_or_default();
    let contact_map: HashMap<String, &ContactRow> =
        contacts.iter().map(|c| (c.username.clone(), c)).collect();

    let Some(table) = find_table_case_insensitive(&conn, "SessionTable")
        .or_else(|| find_table_case_insensitive(&conn, "session"))
    else {
        let fallback = discover_conversations_from_message_dbs(
            layout,
            default_key_hex,
            per_db_keys,
            snapshot_dir,
            &contact_map,
        );
        if fallback.is_empty() {
            return Err(EngineError::validation("NATIVE_QUERY_SCHEMA_UNSUPPORTED"));
        }
        return Ok(fallback);
    };

    let cols = table_columns(&conn, &table);
    let username_col = if cols.contains("username") {
        "username"
    } else if cols.contains("user_name") {
        "user_name"
    } else {
        return Err(EngineError::validation("NATIVE_QUERY_SCHEMA_UNSUPPORTED"));
    };

    let sel = |name: &str, default_expr: &str| -> String {
        if cols.contains(&name.to_ascii_lowercase()) {
            name.to_string()
        } else {
            default_expr.to_string()
        }
    };

    let sql = format!(
        "SELECT {username_col}, {}, {}, {}, {}, {}, {}, {}, {} FROM \"{table}\"",
        sel("type", "0"),
        sel("unread_count", "0"),
        sel("is_hidden", "0"),
        sel("summary", "''"),
        sel("last_timestamp", "0"),
        sel("sort_timestamp", "0"),
        sel("status", "0"),
        sel("last_sender_display_name", "''"),
    );

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|_| EngineError::validation("NATIVE_WCDB_MESSAGES_FAILED"))?;
    let rows = stmt
        .query_map([], |row| {
            let username = val_to_string(row.get_ref(0)?);
            let stype = val_to_i64(row.get_ref(1)?).unwrap_or(0);
            let unread = val_to_i64(row.get_ref(2)?).unwrap_or(0);
            let is_hidden = val_to_i64(row.get_ref(3)?).unwrap_or(0);
            let summary = val_to_string(row.get_ref(4)?);
            let last_ts = val_to_i64(row.get_ref(5)?).unwrap_or(0);
            let sort_ts = val_to_i64(row.get_ref(6)?).unwrap_or(0);
            let status = val_to_i64(row.get_ref(7)?).unwrap_or(0);
            Ok((username, stype, unread, is_hidden, summary, last_ts, sort_ts, status))
        })
        .map_err(|_| EngineError::validation("NATIVE_WCDB_MESSAGES_FAILED"))?;

    let mut items = Vec::new();
    for entry in rows.flatten() {
        let (username, stype, unread, is_hidden, summary, last_ts, sort_ts, status) = entry;
        if username.trim().is_empty() {
            continue;
        }
        let kind = classify_conversation_kind(&username, stype);
        let contact = contact_map.get(&username);
        let display_name = contact
            .map(|c| c.display_name.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| username.clone());
        let avatar_uri = contact.map(|c| c.avatar_ref.clone()).unwrap_or_default();
        let official_kind = match contact.map(|c| c.official_account_kind.as_str()) {
            Some("subscription") => 1,
            Some("service") => 2,
            Some("enterprise") => 3,
            _ => 0,
        };
        let last_ms = normalize_unix_ms(last_ts);
        let sort_ms = normalize_unix_ms(sort_ts);
        let is_pinned = sort_ms > last_ms && sort_ms > 0;
        let is_muted = (status & 0x01) != 0 || (status & 0x04) != 0;

        let remark = contact
            .map(|c| c.remark.trim().to_string())
            .filter(|s| !s.is_empty());
        let nickname = contact
            .map(|c| c.nickname.trim().to_string())
            .filter(|s| !s.is_empty());

        items.push(ConversationRow {
            id: username,
            kind,
            display_name,
            avatar_uri,
            last_activity_unix_ms: last_ms,
            preview: summary,
            sort_timestamp: if sort_ms > 0 { Some(sort_ms) } else { None },
            is_folded: Some(is_hidden != 0),
            is_pinned: Some(is_pinned),
            official_account_kind: official_kind,
            unread_count: Some(unread.max(0) as u32),
            is_muted: Some(is_muted),
            remark,
            nickname,
        });
    }

    if items.is_empty() {
        let fallback = discover_conversations_from_message_dbs(
            layout,
            default_key_hex,
            per_db_keys,
            snapshot_dir,
            &contact_map,
        );
        if !fallback.is_empty() {
            return Ok(fallback);
        }
    }

    items.sort_by(|a, b| {
        let sa = a.sort_timestamp.unwrap_or(a.last_activity_unix_ms);
        let sb = b.sort_timestamp.unwrap_or(b.last_activity_unix_ms);
        sb.cmp(&sa)
            .then_with(|| b.last_activity_unix_ms.cmp(&a.last_activity_unix_ms))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(items)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageReadMode {
    Full,
    PrivateAggregate,
    AnnualAggregate,
}

struct OpenedMessageShard {
    conn: Connection,
    tables_lower: HashMap<String, String>,
    name2id: HashMap<i64, String>,
}

/// Reusable connection pool across `message_*.db` shards so aggregate analysis
/// and search open each shard, inspect `sqlite_master`, and cache `Name2Id` once.
pub struct MessageShardPool {
    shards: Vec<OpenedMessageShard>,
    total_configured_shards: usize,
    last_err: Option<EngineError>,
}

impl MessageShardPool {
    pub fn open(
        layout: &AccountDbLayout,
        default_key_hex: Option<&str>,
        per_db_keys: &HashMap<String, String>,
        snapshot_dir: Option<&Path>,
    ) -> Self {
        let mut shards = Vec::new();
        let mut last_err = None;
        for db_path in &layout.message_dbs {
            match open_db_readonly(
                db_path,
                &layout.storage_root,
                default_key_hex,
                per_db_keys,
                snapshot_dir,
            ) {
                Ok(conn) => {
                    let mut tables_lower = HashMap::new();
                    if let Ok(mut stmt) =
                        conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
                    {
                        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                            for name in rows.flatten() {
                                tables_lower.insert(name.to_ascii_lowercase(), name);
                            }
                        }
                    }
                    let name2id = read_name2id_map(&conn);
                    shards.push(OpenedMessageShard {
                        conn,
                        tables_lower,
                        name2id,
                    });
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Self {
            shards,
            total_configured_shards: layout.message_dbs.len(),
            last_err,
        }
    }

    #[cfg(test)]
    pub fn open_shard_count(&self) -> usize {
        self.shards.len()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_conversation_messages_with_mode(
        &self,
        conversation_id: &str,
        my_subject_id: &str,
        after_unix_ms: Option<i64>,
        before_unix_ms: Option<i64>,
        mode: MessageReadMode,
    ) -> Result<Vec<ParsedMessage>, EngineError> {
        if self.total_configured_shards > 0 && self.shards.is_empty() {
            return Err(self
                .last_err
                .clone()
                .unwrap_or_else(|| EngineError::validation("NATIVE_QUERY_DATABASE_KEY_INVALID")));
        }

        let lower_target = conversation_table_name(conversation_id).to_ascii_lowercase();
        let mut messages = Vec::new();
        let mut seen_keys: HashSet<(i64, i64, i32)> = HashSet::new();

        for shard in &self.shards {
            let Some(actual_table) = shard.tables_lower.get(&lower_target) else {
                continue;
            };
            read_messages_from_table(
                &shard.conn,
                actual_table,
                &shard.name2id,
                conversation_id,
                my_subject_id,
                after_unix_ms,
                before_unix_ms,
                mode,
                &mut seen_keys,
                &mut messages,
            );
        }

        if mode != MessageReadMode::PrivateAggregate {
            messages.sort_by(|a, b| {
                a.sent_at_unix_ms
                    .cmp(&b.sent_at_unix_ms)
                    .then_with(|| a.sort_seq.cmp(&b.sort_seq))
                    .then_with(|| a.local_id.cmp(&b.local_id))
            });
        }

        Ok(messages)
    }

    pub fn read_conversation_messages(
        &self,
        conversation_id: &str,
        my_subject_id: &str,
        after_unix_ms: Option<i64>,
        before_unix_ms: Option<i64>,
    ) -> Result<Vec<ParsedMessage>, EngineError> {
        self.read_conversation_messages_with_mode(
            conversation_id,
            my_subject_id,
            after_unix_ms,
            before_unix_ms,
            MessageReadMode::Full,
        )
    }
}

fn conversation_table_name(conversation_id: &str) -> String {
    if conversation_id.len() == 36
        && conversation_id.to_ascii_lowercase().starts_with("msg_")
        && conversation_id[4..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        conversation_id.to_string()
    } else {
        format!("Msg_{}", md5_hex(conversation_id))
    }
}

pub fn read_conversation_messages(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
    conversation_id: &str,
    my_subject_id: &str,
    after_unix_ms: Option<i64>,
    before_unix_ms: Option<i64>,
) -> Result<Vec<ParsedMessage>, EngineError> {
    let table_target = conversation_table_name(conversation_id);
    let mut messages = Vec::new();
    let mut seen_keys: HashSet<(i64, i64, i32)> = HashSet::new();
    let mut opened_any = false;
    let mut last_err: Option<EngineError> = None;

    for db_path in &layout.message_dbs {
        let conn = match open_db_readonly(
            db_path,
            &layout.storage_root,
            default_key_hex,
            per_db_keys,
            snapshot_dir,
        ) {
            Ok(c) => {
                opened_any = true;
                c
            }
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let Some(actual_table) = find_table_case_insensitive(&conn, &table_target) else {
            continue;
        };

        let name2id = read_name2id_map(&conn);
        read_messages_from_table(
            &conn,
            &actual_table,
            &name2id,
            conversation_id,
            my_subject_id,
            after_unix_ms,
            before_unix_ms,
            MessageReadMode::Full,
            &mut seen_keys,
            &mut messages,
        );
    }

    if !layout.message_dbs.is_empty() && !opened_any {
        if let Some(err) = last_err {
            return Err(err);
        }
    }

    messages.sort_by(|a, b| {
        a.sent_at_unix_ms
            .cmp(&b.sent_at_unix_ms)
            .then_with(|| a.sort_seq.cmp(&b.sort_seq))
            .then_with(|| a.local_id.cmp(&b.local_id))
    });

    Ok(messages)
}

#[allow(clippy::too_many_arguments)]
fn read_messages_from_table(
    conn: &Connection,
    actual_table: &str,
    name2id: &HashMap<i64, String>,
    conversation_id: &str,
    my_subject_id: &str,
    after_unix_ms: Option<i64>,
    before_unix_ms: Option<i64>,
    mode: MessageReadMode,
    seen_keys: &mut HashSet<(i64, i64, i32)>,
    out_messages: &mut Vec<ParsedMessage>,
) {
    let cols = table_columns(conn, actual_table);
    let sel = |name: &str, fallback: &str| -> String {
        if cols.contains(&name.to_ascii_lowercase()) {
            name.to_string()
        } else {
            fallback.to_string()
        }
    };

    let mut where_clauses = Vec::new();
    if let Some(after_ms) = after_unix_ms {
        if after_ms >= 0 {
            let sec = after_ms / 1000;
            where_clauses.push(format!("create_time >= {sec}"));
        }
    }
    if let Some(before_ms) = before_unix_ms {
        if before_ms > 0 {
            let sec = (before_ms + 999) / 1000;
            where_clauses.push(format!("create_time <= {sec}"));
        }
    }
    let where_sql = if where_clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    let is_group =
        conversation_id.ends_with("@chatroom") || conversation_id.ends_with("@im.chatroom");
    let lt_expr = sel("local_type", "1");
    let raw_msg_col = sel("message_content", "''");
    let raw_comp_col = sel("compress_content", "''");

    let (msg_expr, comp_expr, source_expr, packed_expr) = match mode {
        MessageReadMode::Full => (
            raw_msg_col,
            raw_comp_col,
            sel("source", "''"),
            sel("packed_info_data", "X''"),
        ),
        MessageReadMode::PrivateAggregate => {
            if is_group {
                (raw_msg_col, raw_comp_col, "''".to_string(), "X''".to_string())
            } else {
                let m = if raw_msg_col == "''" {
                    "''".to_string()
                } else {
                    format!("CASE WHEN ({lt_expr} & 4294967295) = 49 THEN {raw_msg_col} ELSE '' END")
                };
                let c = if raw_comp_col == "''" {
                    "''".to_string()
                } else {
                    format!("CASE WHEN ({lt_expr} & 4294967295) = 49 THEN {raw_comp_col} ELSE '' END")
                };
                (m, c, "''".to_string(), "X''".to_string())
            }
        }
        MessageReadMode::AnnualAggregate => {
            if is_group {
                (raw_msg_col, raw_comp_col, "''".to_string(), "X''".to_string())
            } else {
                let m = if raw_msg_col == "''" {
                    "''".to_string()
                } else {
                    format!(
                        "CASE WHEN ({lt_expr} & 4294967295) IN (1, 49) THEN {raw_msg_col} ELSE '' END"
                    )
                };
                let c = if raw_comp_col == "''" {
                    "''".to_string()
                } else {
                    format!(
                        "CASE WHEN ({lt_expr} & 4294967295) IN (1, 49) THEN {raw_comp_col} ELSE '' END"
                    )
                };
                (m, c, "''".to_string(), "X''".to_string())
            }
        }
    };

    let sql = format!(
        "SELECT {}, {}, {lt_expr}, {}, {}, {}, {}, {msg_expr}, {comp_expr}, {source_expr}, {packed_expr} FROM \"{actual_table}\" {where_sql}",
        sel("local_id", "rowid"),
        sel("server_id", "0"),
        sel("sort_seq", "0"),
        sel("real_sender_id", "0"),
        sel("create_time", "0"),
        sel("status", "0"),
    );

    let Ok(mut stmt) = conn.prepare(&sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let local_id = val_to_i64(row.get_ref(0)?).unwrap_or(0) as i32;
        let server_id = val_to_i64(row.get_ref(1)?).unwrap_or(0);
        let local_type = val_to_i64(row.get_ref(2)?).unwrap_or(1) as u64;
        let sort_seq = val_to_i64(row.get_ref(3)?).unwrap_or(0);
        let real_sender_id = val_to_i64(row.get_ref(4)?).unwrap_or(0);
        let create_time = val_to_i64(row.get_ref(5)?).unwrap_or(0);
        let status = val_to_i64(row.get_ref(6)?).unwrap_or(0);
        let message_content = val_to_string(row.get_ref(7)?);
        let compress_content = val_to_string(row.get_ref(8)?);
        let source = val_to_string(row.get_ref(9)?);
        let packed_info = match row.get_ref(10)? {
            ValueRef::Blob(b) | ValueRef::Text(b) => b.to_vec(),
            _ => Vec::new(),
        };
        Ok((
            local_id,
            server_id,
            local_type,
            sort_seq,
            real_sender_id,
            create_time,
            status,
            message_content,
            compress_content,
            source,
            packed_info,
        ))
    }) else {
        return;
    };

    for r in rows.flatten() {
        let (
            local_id,
            server_id,
            local_type,
            sort_seq,
            real_sender_id,
            create_time,
            status,
            message_content,
            compress_content,
            source,
            packed_info,
        ) = r;

        let sent_ms = normalize_unix_ms(create_time);
        if let Some(after) = after_unix_ms {
            if sent_ms <= after {
                continue;
            }
        }
        if let Some(before) = before_unix_ms {
            if sent_ms >= before {
                continue;
            }
        }

        let dedup_key = (sent_ms, sort_seq, local_id);
        if !seen_keys.insert(dedup_key) {
            continue;
        }

        let content = if !compress_content.is_empty() && message_content.is_empty() {
            compress_content
        } else {
            message_content
        };

        let mut sender_id = name2id.get(&real_sender_id).cloned().unwrap_or_default();

        let parsed = match mode {
            MessageReadMode::Full => parse_message_content(
                conversation_id,
                local_id,
                server_id,
                sent_ms,
                sort_seq,
                local_type,
                status,
                &content,
                &source,
                &packed_info,
                &mut sender_id,
                my_subject_id,
            ),
            MessageReadMode::PrivateAggregate | MessageReadMode::AnnualAggregate => {
                parse_message_aggregate_lite(
                    conversation_id,
                    local_id,
                    server_id,
                    sent_ms,
                    sort_seq,
                    local_type,
                    status,
                    &content,
                    &mut sender_id,
                    my_subject_id,
                    mode == MessageReadMode::AnnualAggregate,
                )
            }
        };
        out_messages.push(parsed);
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_message_aggregate_lite(
    conversation_id: &str,
    local_id: i32,
    server_id: i64,
    sent_at_unix_ms: i64,
    sort_seq: i64,
    local_type: u64,
    status: i64,
    raw_content: &str,
    sender_id: &mut String,
    my_subject_id: &str,
    keep_text: bool,
) -> ParsedMessage {
    let is_group =
        conversation_id.ends_with("@chatroom") || conversation_id.ends_with("@im.chatroom");
    let mut body_slice = raw_content;

    if is_group {
        if let Some((prefix, rest)) = raw_content.split_once(":\n") {
            let cand = prefix.trim();
            if !cand.is_empty() && cand.len() <= 128 && !cand.contains(' ') && !cand.contains('<')
            {
                if sender_id.is_empty() || sender_id == conversation_id {
                    *sender_id = cand.to_string();
                }
                body_slice = rest;
            }
        }
    } else if sender_id.is_empty() && status == 2 && !my_subject_id.is_empty() {
        *sender_id = my_subject_id.to_string();
    }

    let clean_my = clean_account_subject_id(my_subject_id);
    let clean_sender = clean_account_subject_id(sender_id);
    let is_self = !clean_my.is_empty()
        && (!clean_sender.is_empty() && clean_sender.eq_ignore_ascii_case(&clean_my));

    let base_type = (local_type & 0xFFFF_FFFF) as u32;
    let is_system = base_type == 10000 || base_type == 10002;
    let direction = if is_system {
        3
    } else if is_self || (status == 2 && sender_id.is_empty()) {
        2
    } else if !sender_id.is_empty() || !is_group {
        1
    } else {
        0
    };

    let (export_kind, aggregate_category) = match base_type {
        1 => ("text", "text"),
        3 => ("image", "image"),
        34 => ("voice", "voice"),
        42 => ("card", "card"),
        43 => ("video", "video"),
        47 => ("emoji", "emoji"),
        48 => ("location", "location"),
        49 => {
            let app_type = extract_xml_text(body_slice, "type")
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            match app_type {
                6 => ("file", "file"),
                8 => ("emoji", "emoji"),
                19 => ("chat-record", "other"),
                33 | 36 => ("link", "mini_program"),
                57 => ("quote", "text"),
                2000 => ("transfer", "transfer"),
                2001 | 2003 => ("red-packet", "red_packet"),
                _ => ("link", "link"),
            }
        }
        50 | 52 | 53 => ("call", "call"),
        10000 | 10002 => ("system", "other"),
        _ => ("other", "other"),
    };

    let text = if keep_text && base_type == 1 {
        body_slice.to_string()
    } else {
        String::new()
    };

    ParsedMessage {
        id: String::new(),
        conversation_id: String::new(),
        local_id,
        server_id,
        sent_at_unix_ms,
        sort_seq,
        direction,
        export_kind,
        aggregate_category,
        is_system,
        text,
        raw_content: String::new(),
        raw_source: String::new(),
        sender_id: std::mem::take(sender_id),
        source_type: local_type,
        voice_transcript: String::new(),
        media_md5s: Vec::new(),
        media_size_bytes: None,
        file_name: None,
        is_pat_all: false,
        is_pat_self_mention: false,
        display_json: Vec::new(),
    }
}

fn read_name2id_map(conn: &Connection) -> HashMap<i64, String> {
    let mut map = HashMap::new();
    let Some(table) = find_table_case_insensitive(conn, "Name2Id") else {
        return map;
    };
    let cols = table_columns(conn, &table);
    let user_col = if cols.contains("user_name") {
        "user_name"
    } else if cols.contains("username") {
        "username"
    } else {
        return map;
    };
    let sql = format!("SELECT rowid, {user_col} FROM \"{table}\"");
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
            for (id, name) in rows.flatten() {
                map.insert(id, name);
            }
        }
    }
    map
}

pub(crate) fn extract_32_hex_tokens(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start == 32 {
                let tok = String::from_utf8_lossy(&bytes[start..i]).to_ascii_lowercase();
                if seen.insert(tok.clone()) {
                    out.push(tok);
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn push_unique_md5(dst: &mut Vec<String>, cand: String) {
    let norm = cand.trim().to_ascii_lowercase();
    if !norm.is_empty() && !dst.iter().any(|existing| existing.eq_ignore_ascii_case(&norm)) {
        dst.push(norm);
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_message_content(
    conversation_id: &str,
    local_id: i32,
    server_id: i64,
    sent_at_unix_ms: i64,
    sort_seq: i64,
    local_type: u64,
    status: i64,
    raw_content: &str,
    raw_source: &str,
    packed_info: &[u8],
    sender_id: &mut String,
    my_subject_id: &str,
) -> ParsedMessage {
    let is_group = conversation_id.ends_with("@chatroom") || conversation_id.ends_with("@im.chatroom");
    let mut body = raw_content.to_string();

    if is_group {
        if let Some((prefix, rest)) = body.split_once(":\n") {
            let cand = prefix.trim();
            if !cand.is_empty() && cand.len() <= 128 && !cand.contains(' ') && !cand.contains('<') {
                if sender_id.is_empty() || sender_id == conversation_id {
                    *sender_id = cand.to_string();
                }
                body = rest.to_string();
            }
        }
    } else if sender_id.is_empty() && status == 2 && !my_subject_id.is_empty() {
        *sender_id = my_subject_id.to_string();
    }

    let clean_my = clean_account_subject_id(my_subject_id);
    let clean_sender = clean_account_subject_id(sender_id);
    let is_self = !clean_my.is_empty()
        && (!clean_sender.is_empty() && clean_sender.eq_ignore_ascii_case(&clean_my));

    let base_type = (local_type & 0xFFFF_FFFF) as u32;
    let is_system = base_type == 10000 || base_type == 10002;
    let direction = if is_system {
        3 // SYSTEM
    } else if is_self || (status == 2 && sender_id.is_empty()) {
        2 // OUTBOUND
    } else if !sender_id.is_empty() || !is_group {
        1 // INBOUND
    } else {
        0 // UNSPECIFIED
    };

    let export_kind: &'static str;
    let aggregate_category: &'static str;
    let mut display_text = body.clone();
    let mut media_md5s = Vec::new();
    let mut media_size_bytes = None;
    let mut file_name = None;
    let mut is_pat_all = false;
    let mut is_pat_self_mention = false;
    let mut display_json = Vec::new();

    match base_type {
        1 => {
            export_kind = "text";
            aggregate_category = "text";
            if is_group && !my_subject_id.is_empty() {
                let lower_source = raw_source.to_ascii_lowercase();
                if lower_source.contains("notify@all")
                    || lower_source.contains("announcement@all")
                    || body.contains("@所有人")
                {
                    is_pat_all = true;
                }
                if !is_self
                    && (lower_source.contains(&clean_my.to_ascii_lowercase())
                        || (!my_subject_id.is_empty() && lower_source.contains(&my_subject_id.to_ascii_lowercase())))
                {
                    is_pat_self_mention = true;
                }
            }
        }
        3 => {
            export_kind = "image";
            aggregate_category = "image";
            for tok in extract_32_hex_tokens(packed_info) {
                push_unique_md5(&mut media_md5s, tok);
            }
            if let Some(md5) = extract_xml_attr(&body, "img", "md5") {
                push_unique_md5(&mut media_md5s, md5);
            }
            if let Some(md5) = extract_xml_attr(&body, "img", "originsourcemd5") {
                push_unique_md5(&mut media_md5s, md5);
            }
            if let Some(md5) = extract_xml_attr(&body, "img", "cdnthumbmd5") {
                push_unique_md5(&mut media_md5s, md5);
            }
            if let Some(len_str) = extract_xml_attr(&body, "img", "length")
                .or_else(|| extract_xml_attr(&body, "img", "hdlength"))
            {
                media_size_bytes = len_str.parse::<u64>().ok();
            }
            display_text = "[图片]".to_string();
        }
        34 => {
            export_kind = "voice";
            aggregate_category = "voice";
            let dur_ms = extract_xml_attr(&body, "voicemsg", "voicelength")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            if dur_ms > 0 {
                display_text = format!("[语音 {}s]", (dur_ms + 500) / 1000);
                let obj = serde_json::json!({ "kind": "voice", "durationMs": dur_ms });
                display_json = serde_json::to_vec(&obj).unwrap_or_default();
            } else {
                display_text = "[语音]".to_string();
            }
        }
        42 => {
            export_kind = "card";
            aggregate_category = "card";
            let nick = extract_xml_attr(&body, "msg", "nickname").unwrap_or_default();
            let username = extract_xml_attr(&body, "msg", "username").unwrap_or_default();
            let alias = extract_xml_attr(&body, "msg", "alias").unwrap_or_default();
            display_text = if nick.is_empty() {
                "[名片]".to_string()
            } else {
                format!("[名片] {nick}")
            };
            let obj = serde_json::json!({
                "kind": "card",
                "contact": {
                    "username": username,
                    "nickname": nick,
                    "alias": alias,
                }
            });
            display_json = serde_json::to_vec(&obj).unwrap_or_default();
        }
        43 => {
            export_kind = "video";
            aggregate_category = "video";
            for tok in extract_32_hex_tokens(packed_info) {
                push_unique_md5(&mut media_md5s, tok);
            }
            if let Some(md5) = extract_xml_attr(&body, "videomsg", "md5") {
                push_unique_md5(&mut media_md5s, md5);
            }
            if let Some(md5) = extract_xml_attr(&body, "videomsg", "rawmd5") {
                push_unique_md5(&mut media_md5s, md5);
            }
            if let Some(md5) = extract_xml_attr(&body, "videomsg", "cdnthumbmd5") {
                push_unique_md5(&mut media_md5s, md5);
            }
            if let Some(len_str) = extract_xml_attr(&body, "videomsg", "length") {
                media_size_bytes = len_str.parse::<u64>().ok();
            }
            display_text = "[视频]".to_string();
        }
        47 => {
            export_kind = "emoji";
            aggregate_category = "emoji";
            if let Some(md5) = extract_xml_attr(&body, "emoji", "md5") {
                push_unique_md5(&mut media_md5s, md5);
            }
            for tok in extract_32_hex_tokens(packed_info) {
                push_unique_md5(&mut media_md5s, tok);
            }
            display_text = "[表情]".to_string();
        }
        48 => {
            export_kind = "location";
            aggregate_category = "location";
            let label = extract_xml_attr(&body, "location", "label")
                .or_else(|| extract_xml_attr(&body, "location", "poiname"))
                .unwrap_or_else(|| "位置".to_string());
            display_text = format!("[位置] {label}");
            if let (Some(lat), Some(lon)) = (
                extract_xml_attr(&body, "location", "x").and_then(|s| s.parse::<f64>().ok()),
                extract_xml_attr(&body, "location", "y").and_then(|s| s.parse::<f64>().ok()),
            ) {
                let obj = serde_json::json!({
                    "kind": "location",
                    "location": { "latitude": lat, "longitude": lon, "label": label }
                });
                display_json = serde_json::to_vec(&obj).unwrap_or_default();
            }
        }
        49 => {
            let app_type = extract_xml_text(&body, "type")
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let title = extract_xml_text(&body, "title").unwrap_or_default();
            let des = extract_xml_text(&body, "des").unwrap_or_default();
            let url = extract_xml_text(&body, "url").unwrap_or_default();
            let md5 = extract_xml_text(&body, "md5");
            if let Some(m) = md5 {
                push_unique_md5(&mut media_md5s, m);
            }
            for tok in extract_32_hex_tokens(packed_info) {
                push_unique_md5(&mut media_md5s, tok);
            }
            if let Some(tot) = extract_xml_text(&body, "totallen").and_then(|s| s.parse::<u64>().ok()) {
                media_size_bytes = Some(tot);
            }

            match app_type {
                6 => {
                    export_kind = "file";
                    aggregate_category = "file";
                    if !title.is_empty() {
                        file_name = Some(title.clone());
                    }
                    display_text = if title.is_empty() {
                        "[文件]".to_string()
                    } else {
                        format!("[文件] {title}")
                    };
                    let mut obj = serde_json::Map::new();
                    obj.insert("kind".to_string(), serde_json::json!("file"));
                    if !title.is_empty() {
                        obj.insert("fileName".to_string(), serde_json::json!(title));
                    }
                    if let Some(sz) = media_size_bytes {
                        obj.insert("fileSize".to_string(), serde_json::json!(sz.to_string()));
                    }
                    display_json = serde_json::to_vec(&Value::Object(obj)).unwrap_or_default();
                }
                8 => {
                    export_kind = "emoji";
                    aggregate_category = "emoji";
                    display_text = "[表情]".to_string();
                }
                19 => {
                    export_kind = "chat-record";
                    aggregate_category = "other";
                    display_text = if title.is_empty() {
                        "[聊天记录]".to_string()
                    } else {
                        format!("[聊天记录] {title}")
                    };
                }
                33 | 36 => {
                    export_kind = "link";
                    aggregate_category = "mini_program";
                    display_text = if title.is_empty() {
                        "[小程序]".to_string()
                    } else {
                        format!("[小程序] {title}")
                    };
                }
                57 => {
                    export_kind = "quote";
                    aggregate_category = "text";
                    display_text = if title.is_empty() { "[引用]".to_string() } else { title.clone() };
                }
                2000 => {
                    export_kind = "transfer";
                    aggregate_category = "transfer";
                    let fee = extract_xml_text(&body, "feedesc").unwrap_or_default();
                    display_text = if fee.is_empty() {
                        "[转账]".to_string()
                    } else {
                        format!("[转账] {fee}")
                    };
                }
                2001 | 2003 => {
                    export_kind = "red-packet";
                    aggregate_category = "red_packet";
                    let w = extract_xml_text(&body, "sendertitle").unwrap_or_default();
                    display_text = if w.is_empty() {
                        "[红包]".to_string()
                    } else {
                        format!("[红包] {w}")
                    };
                }
                _ => {
                    export_kind = "link";
                    aggregate_category = "link";
                    display_text = if !title.is_empty() {
                        title.clone()
                    } else if !des.is_empty() {
                        des.clone()
                    } else {
                        "[链接]".to_string()
                    };
                    let mut obj = serde_json::Map::new();
                    obj.insert("kind".to_string(), serde_json::json!("link"));
                    if !title.is_empty() {
                        obj.insert("title".to_string(), serde_json::json!(title));
                    }
                    if !des.is_empty() {
                        obj.insert("description".to_string(), serde_json::json!(des));
                    }
                    if url.starts_with("https://") && !url.contains("aes_key") {
                        obj.insert("linkUrl".to_string(), serde_json::json!(url));
                    }
                    display_json = serde_json::to_vec(&Value::Object(obj)).unwrap_or_default();
                }
            }
        }
        50 | 52 | 53 => {
            export_kind = "call";
            aggregate_category = "call";
            display_text = "[音视频通话]".to_string();
        }
        10000 => {
            export_kind = "system";
            aggregate_category = "other";
            display_text = strip_xml_tags(&body);
        }
        10002 => {
            export_kind = "system";
            if body.contains(r#"type="pat""#) || body.contains("<pat>") {
                aggregate_category = "pat";
            } else {
                aggregate_category = "other";
            }
            display_text = strip_xml_tags(&body);
        }
        _ => {
            export_kind = "other";
            aggregate_category = "other";
        }
    }

    let id = if server_id > 0 {
        format!("{local_id}:{server_id}")
    } else {
        local_id.to_string()
    };

    ParsedMessage {
        id,
        conversation_id: conversation_id.to_string(),
        local_id,
        server_id,
        sent_at_unix_ms,
        sort_seq,
        direction,
        export_kind,
        aggregate_category,
        is_system,
        text: display_text,
        raw_content: body,
        raw_source: raw_source.to_string(),
        sender_id: sender_id.clone(),
        source_type: local_type,
        voice_transcript: String::new(),
        media_md5s,
        media_size_bytes,
        file_name,
        is_pat_all,
        is_pat_self_mention,
        display_json,
    }
}

fn extract_xml_text(xml: &str, target_tag: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut in_target = false;
    let mut buf = Vec::new();
    let mut collected = String::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.name().as_ref() == target_tag.as_bytes() => {
                in_target = true;
                collected.clear();
            }
            Ok(Event::End(e)) if e.name().as_ref() == target_tag.as_bytes() => {
                if in_target {
                    return Some(collected);
                }
            }
            Ok(Event::Text(e)) if in_target => {
                if let Ok(t) = e.unescape() {
                    collected.push_str(&t);
                }
            }
            Ok(Event::CData(e)) if in_target => {
                collected.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

fn extract_xml_attr(xml: &str, tag: &str, attr_name: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) if e.name().as_ref() == tag.as_bytes() => {
                for attr in e.attributes().flatten() {
                    if attr.key.as_ref() == attr_name.as_bytes() {
                        if let Ok(val) = attr.unescape_value() {
                            return Some(val.into_owned());
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

fn strip_xml_tags(input: &str) -> String {
    if !input.contains('<') {
        return input.trim().to_string();
    }
    let mut reader = Reader::from_str(input);
    let mut out = String::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Text(e)) => {
                if let Ok(t) = e.unescape() {
                    out.push_str(&t);
                }
            }
            Ok(Event::CData(e)) => {
                out.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::Eof) => break,
            Err(_) => return input.trim().to_string(),
            _ => {}
        }
        buf.clear();
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        input.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn read_pb_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < bytes.len() && shift < 64 {
        let b = bytes[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

pub(crate) fn extract_rec_extra_buffer(extra: &[u8]) -> (Option<String>, Option<String>) {
    let mut dir3 = None;
    let mut sub_dir = None;
    let mut pos = 0usize;
    while pos < extra.len() {
        let Some(tag) = read_pb_varint(extra, &mut pos) else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                if read_pb_varint(extra, &mut pos).is_none() {
                    break;
                }
            }
            1 => {
                if pos.saturating_add(8) > extra.len() {
                    break;
                }
                pos += 8;
            }
            2 => {
                let Some(len_u64) = read_pb_varint(extra, &mut pos) else {
                    break;
                };
                let len = len_u64 as usize;
                if pos.saturating_add(len) > extra.len() {
                    break;
                }
                let slice = &extra[pos..pos + len];
                pos += len;
                if field_num == 1 || field_num == 3 {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            if field_num == 1 && dir3.is_none() {
                                dir3 = Some(trimmed.to_string());
                            } else if field_num == 3 && sub_dir.is_none() {
                                sub_dir = Some(trimmed.to_string());
                            }
                        }
                    }
                }
            }
            5 => {
                if pos.saturating_add(4) > extra.len() {
                    break;
                }
                pos += 4;
            }
            _ => break,
        }
    }
    (dir3, sub_dir)
}

fn is_32_hex_str(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_hardlink_candidates(
    account_dir: &Path,
    table: &str,
    row_type: i64,
    d1: &str,
    d2: &str,
    fname: &str,
    extra: &[u8],
) -> Option<PathBuf> {
    let mut cands: Vec<PathBuf> = Vec::new();
    let (dir3, sub_dir) = extract_rec_extra_buffer(extra);
    let attach_base = {
        let mut p = account_dir.join("msg").join("attach");
        if !d1.is_empty() {
            p = p.join(d1);
        }
        if !d2.is_empty() {
            p = p.join(d2);
        }
        p
    };

    if table.eq_ignore_ascii_case("image_hardlink_info_v4") {
        if row_type == 4 {
            if let Some(ref d3) = dir3 {
                cands.push(attach_base.join("Rec").join(d3).join("Img").join(fname));
                cands.push(attach_base.join("Rec").join(d3).join(fname));
            }
        }
        cands.push(attach_base.join("Img").join(fname));
        if !d1.is_empty() {
            cands.push(account_dir.join("msg").join("attach").join(d1).join("Img").join(fname));
        }
    } else if table.eq_ignore_ascii_case("video_hardlink_info_v4") {
        if row_type == 5 {
            if let Some(ref d3) = dir3 {
                cands.push(attach_base.join("Rec").join(d3).join("V").join(fname));
                cands.push(attach_base.join("Rec").join(d3).join(fname));
            }
        }
        if !d1.is_empty() {
            cands.push(account_dir.join("msg").join("video").join(d1).join(fname));
            if !d2.is_empty() {
                cands.push(
                    account_dir
                        .join("msg")
                        .join("video")
                        .join(d1)
                        .join(d2)
                        .join(fname),
                );
            }
        }
    } else if table.eq_ignore_ascii_case("file_hardlink_info_v4") {
        if row_type == 6 {
            if let Some(ref d3) = dir3 {
                if let Some(ref sd) = sub_dir {
                    cands.push(attach_base.join("Rec").join(d3).join("F").join(sd).join(fname));
                }
                cands.push(attach_base.join("Rec").join(d3).join("F").join(fname));
                cands.push(attach_base.join("Rec").join(d3).join(fname));
            }
        }
        if !d1.is_empty() {
            cands.push(account_dir.join("msg").join("file").join(d1).join(fname));
            if !d2.is_empty() {
                cands.push(
                    account_dir
                        .join("msg")
                        .join("file")
                        .join(d1)
                        .join(d2)
                        .join(fname),
                );
            }
        }
    }

    let mut fallback = account_dir.to_path_buf();
    if !d1.is_empty() {
        fallback = fallback.join(d1);
    }
    if !d2.is_empty() {
        fallback = fallback.join(d2);
    }
    cands.push(fallback.join(fname));

    cands.into_iter().find(|p| p.is_file())
}

/// Reads `hardlink/hardlink.db` mappings from lowercase MD5 -> resolved path under account dir.
pub fn read_hardlink_index(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
) -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    let Some(db_path) = &layout.hardlink_db else {
        return map;
    };
    let Ok(conn) = open_db_readonly(
        db_path,
        &layout.storage_root,
        default_key_hex,
        per_db_keys,
        snapshot_dir,
    ) else {
        return map;
    };

    for table in ["image_hardlink_info_v4", "video_hardlink_info_v4", "file_hardlink_info_v4"] {
        let Some(actual) = find_table_case_insensitive(&conn, table) else {
            continue;
        };
        let cols = table_columns(&conn, &actual);
        if !cols.contains("md5") || !cols.contains("file_name") {
            continue;
        }
        let dir_table = find_table_case_insensitive(&conn, "dir2id");
        if cols.contains("dir1") && cols.contains("dir2") && dir_table.is_some() {
            let dt = dir_table.unwrap();
            let type_expr = if cols.contains("type") { "h.type" } else { "0" };
            let extra_expr = if cols.contains("extra_buffer") {
                "h.extra_buffer"
            } else {
                "X''"
            };
            let sql = format!(
                "SELECT h.md5, d1.username, d2.username, h.file_name, {type_expr}, {extra_expr} \
                 FROM \"{actual}\" h \
                 LEFT JOIN \"{dt}\" d1 ON h.dir1 = d1.rowid \
                 LEFT JOIN \"{dt}\" d2 ON h.dir2 = d2.rowid"
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    let extra = match r.get_ref(5)? {
                        ValueRef::Blob(b) | ValueRef::Text(b) => b.to_vec(),
                        _ => Vec::new(),
                    };
                    Ok((
                        val_to_string(r.get_ref(0)?),
                        val_to_string(r.get_ref(1)?),
                        val_to_string(r.get_ref(2)?),
                        val_to_string(r.get_ref(3)?),
                        val_to_i64(r.get_ref(4)?).unwrap_or(0),
                        extra,
                    ))
                }) {
                    for (md5, d1, d2, fname, row_type, extra) in rows.flatten() {
                        if md5.is_empty() || fname.is_empty() {
                            continue;
                        }
                        if let Some(p) = resolve_hardlink_candidates(
                            &layout.account_dir,
                            table,
                            row_type,
                            &d1,
                            &d2,
                            &fname,
                            &extra,
                        ) {
                            if let Some(stem) = Path::new(&fname).file_stem().and_then(|s| s.to_str())
                            {
                                let stem_lower = stem.to_ascii_lowercase();
                                if is_32_hex_str(&stem_lower) {
                                    map.entry(stem_lower).or_insert_with(|| p.clone());
                                }
                            }
                            map.insert(md5.to_ascii_lowercase(), p);
                        }
                    }
                }
            }
        }
    }
    map
}

#[derive(Debug, Clone)]
pub struct StoreEmoticonEntry {
    pub package_md5: String,
    pub emoticon_offset: usize,
    pub emoticon_size: usize,
    pub thumb_offset: usize,
    pub thumb_size: usize,
}

pub fn read_store_emoticon_index(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
) -> HashMap<String, StoreEmoticonEntry> {
    let mut map = HashMap::new();
    let Some(db_path) = &layout.emoticon_db else {
        return map;
    };
    let Ok(conn) = open_db_readonly(
        db_path,
        &layout.storage_root,
        default_key_hex,
        per_db_keys,
        snapshot_dir,
    ) else {
        return map;
    };
    let Some(table) = find_table_case_insensitive(&conn, "kStoreEmoticonFilesTable") else {
        return map;
    };
    let cols = table_columns(&conn, &table);
    if !cols.contains("package_id_")
        || !cols.contains("md5_")
        || !cols.contains("emoticon_size_")
        || !cols.contains("emoticon_offset_")
    {
        return map;
    }
    let thumb_size_col = if cols.contains("thumb_size_") {
        "thumb_size_"
    } else {
        "0"
    };
    let thumb_off_col = if cols.contains("thumb_offset_") {
        "thumb_offset_"
    } else {
        "0"
    };
    let sql = format!(
        "SELECT package_id_, md5_, emoticon_offset_, emoticon_size_, {thumb_off_col}, {thumb_size_col} FROM \"{table}\""
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return map;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            val_to_string(r.get_ref(0)?),
            val_to_string(r.get_ref(1)?),
            val_to_i64(r.get_ref(2)?).unwrap_or(0),
            val_to_i64(r.get_ref(3)?).unwrap_or(0),
            val_to_i64(r.get_ref(4)?).unwrap_or(0),
            val_to_i64(r.get_ref(5)?).unwrap_or(0),
        ))
    }) else {
        return map;
    };
    for (pkg_id, md5_val, eoff, esz, toff, tsz) in rows.flatten() {
        let md5_lower = md5_val.trim().to_ascii_lowercase();
        if pkg_id.trim().is_empty() || md5_lower.is_empty() || esz <= 0 || eoff < 0 {
            continue;
        }
        map.insert(
            md5_lower,
            StoreEmoticonEntry {
                package_md5: md5_hex(pkg_id.trim()),
                emoticon_offset: eoff as usize,
                emoticon_size: esz as usize,
                thumb_offset: toff.max(0) as usize,
                thumb_size: tsz.max(0) as usize,
            },
        );
    }
    map
}

#[derive(Default)]
pub struct ConversationVoiceBlobs {
    pub by_svr_id: HashMap<i64, Vec<u8>>,
    pub by_local_id: HashMap<i32, Vec<u8>>,
}

/// Batch-reads voice payload blobs for a single conversation by opening each `media_*.db` once.
pub fn read_conversation_voice_blobs(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
    conversation_id: &str,
    voice_keys: &[(i64, i32)],
) -> ConversationVoiceBlobs {
    let mut out = ConversationVoiceBlobs::default();
    if voice_keys.is_empty() {
        return out;
    }

    let mut need_svr: HashSet<i64> = voice_keys
        .iter()
        .filter_map(|&(svr, _)| if svr > 0 { Some(svr) } else { None })
        .collect();
    let mut need_local: HashSet<i32> = voice_keys.iter().map(|&(_, lid)| lid).collect();
    let chat_id = md5_hex(conversation_id);

    for db_path in &layout.media_dbs {
        if need_svr.is_empty() && need_local.is_empty() {
            break;
        }
        let Ok(conn) = open_db_readonly(
            db_path,
            &layout.storage_root,
            default_key_hex,
            per_db_keys,
            snapshot_dir,
        ) else {
            continue;
        };
        let Some(table) = find_table_case_insensitive(&conn, "VoiceInfo") else {
            continue;
        };
        let cols = table_columns(&conn, &table);
        let data_col = if cols.contains("voice_data") {
            "voice_data"
        } else {
            continue;
        };

        if cols.contains("svr_id") && !need_svr.is_empty() {
            let sql = format!("SELECT {data_col} FROM \"{table}\" WHERE svr_id = ?1 LIMIT 1");
            if let Ok(mut stmt) = conn.prepare(&sql) {
                let pending: Vec<i64> = need_svr.iter().copied().collect();
                for svr_id in pending {
                    if let Ok(blob) = stmt.query_row(params![svr_id], |r| r.get::<_, Vec<u8>>(0)) {
                        if !blob.is_empty() {
                            out.by_svr_id.insert(svr_id, blob);
                            need_svr.remove(&svr_id);
                        }
                    }
                }
            }
        }

        if cols.contains("chat_name_id") && cols.contains("local_id") && !need_local.is_empty() {
            // Only query local_id fallback for items not yet resolved via svr_id.
            let remaining_locals: Vec<i32> = voice_keys
                .iter()
                .filter(|&&(svr, _)| svr <= 0 || !out.by_svr_id.contains_key(&svr))
                .map(|&(_, lid)| lid)
                .filter(|lid| need_local.contains(lid))
                .collect();
            if !remaining_locals.is_empty() {
                let sql = format!(
                    "SELECT v.{data_col} FROM \"{table}\" v JOIN Name2Id n ON v.chat_name_id = n.rowid WHERE (n.user_name = ?1 OR n.user_name = ?2) AND v.local_id = ?3 LIMIT 1"
                );
                if let Ok(mut stmt) = conn.prepare(&sql) {
                    for local_id in remaining_locals {
                        if !need_local.contains(&local_id) {
                            continue;
                        }
                        if let Ok(blob) = stmt.query_row(
                            params![conversation_id, &chat_id, local_id],
                            |r| r.get::<_, Vec<u8>>(0),
                        ) {
                            if !blob.is_empty() {
                                out.by_local_id.insert(local_id, blob);
                                need_local.remove(&local_id);
                            }
                        }
                    }
                }
            }
        }
    }

    out
}

/// Reads voice payload bytes from `media/media_*.db` by matching `svr_id` / `create_time` / `local_id`.
#[allow(dead_code)]
pub fn read_voice_blob(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
    conversation_id: &str,
    server_id: i64,
    local_id: i32,
) -> Option<Vec<u8>> {
    let chat_id = md5_hex(conversation_id);
    for db_path in &layout.media_dbs {
        let Ok(conn) = open_db_readonly(
            db_path,
            &layout.storage_root,
            default_key_hex,
            per_db_keys,
            snapshot_dir,
        ) else {
            continue;
        };
        let Some(table) = find_table_case_insensitive(&conn, "VoiceInfo") else {
            continue;
        };
        let cols = table_columns(&conn, &table);
        let data_col = if cols.contains("voice_data") {
            "voice_data"
        } else {
            continue;
        };
        if server_id > 0 && cols.contains("svr_id") {
            let sql = format!("SELECT {data_col} FROM \"{table}\" WHERE svr_id = ?1 LIMIT 1");
            if let Ok(blob) = conn.query_row(&sql, params![server_id], |r| r.get::<_, Vec<u8>>(0)) {
                if !blob.is_empty() {
                    return Some(blob);
                }
            }
        }
        if cols.contains("chat_name_id") && cols.contains("local_id") {
            let sql = format!(
                "SELECT v.{data_col} FROM \"{table}\" v JOIN Name2Id n ON v.chat_name_id = n.rowid WHERE (n.user_name = ?1 OR n.user_name = ?2) AND v.local_id = ?3 LIMIT 1"
            );
            if let Ok(blob) = conn.query_row(&sql, params![conversation_id, &chat_id, local_id], |r| {
                r.get::<_, Vec<u8>>(0)
            }) {
                if !blob.is_empty() {
                    return Some(blob);
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct SnsAnnualStats {
    pub posts: u64,
    pub post_types: BTreeMap<u32, u64>,
    pub likes_received: u64,
    pub top_likers: Vec<(String, u64)>,
    pub likes_given: u64,
    pub top_liked_authors: Vec<(String, u64)>,
}

pub fn read_sns_annual_stats(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
    my_subject_id: &str,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
) -> Option<SnsAnnualStats> {
    let sns_db = layout.sns_db.as_ref()?;
    let conn = open_db_readonly(
        sns_db,
        &layout.storage_root,
        default_key_hex,
        per_db_keys,
        snapshot_dir,
    )
    .ok()?;
    let table = find_table_case_insensitive(&conn, "SnsTimeLine")
        .or_else(|| find_table_case_insensitive(&conn, "feeds_v4"))?;
    let cols = table_columns(&conn, &table);
    let user_col = if cols.contains("user_name") {
        "user_name"
    } else if cols.contains("username") {
        "username"
    } else {
        return None;
    };
    let time_col = if cols.contains("create_time") {
        "create_time"
    } else {
        return None;
    };
    let type_col = if cols.contains("type") { "type" } else { "0" };

    let sql = format!("SELECT {user_col}, {time_col}, {type_col} FROM \"{table}\"");
    let mut stmt = conn.prepare(&sql).ok()?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                val_to_string(r.get_ref(0)?),
                val_to_i64(r.get_ref(1)?).unwrap_or(0),
                val_to_i64(r.get_ref(2)?).unwrap_or(0),
            ))
        })
        .ok()?;

    let clean_my = clean_account_subject_id(my_subject_id);
    let mut posts = 0u64;
    let mut post_types: BTreeMap<u32, u64> = BTreeMap::new();
    for (author, ts, ctype) in rows.flatten() {
        let ms = normalize_unix_ms(ts);
        if let Some(f) = from_unix_ms {
            if ms < f {
                continue;
            }
        }
        if let Some(t) = to_unix_ms {
            if ms >= t {
                continue;
            }
        }
        if !clean_my.is_empty() && clean_account_subject_id(&author).eq_ignore_ascii_case(&clean_my) {
            posts += 1;
            *post_types.entry(ctype.max(0) as u32).or_insert(0) += 1;
        }
    }

    Some(SnsAnnualStats {
        posts,
        post_types,
        likes_received: 0,
        top_likers: Vec::new(),
        likes_given: 0,
        top_liked_authors: Vec::new(),
    })
}
