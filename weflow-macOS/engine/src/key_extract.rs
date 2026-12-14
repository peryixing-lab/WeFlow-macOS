use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes256;
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use walkdir::WalkDir;

use crate::protocol::EngineError;
use crate::vault::new_uuid_v4;
use crate::wcdb::{
    is_plaintext_sqlite, normalize_64_hex, open_db_readonly, parse_keys_json_str,
};

pub const SQLCIPHER_PAGE_SIZE: usize = 4096;
pub const SQLCIPHER_KEY_SIZE: usize = 32;
pub const SQLCIPHER_SALT_SIZE: usize = 16;
pub const SQLCIPHER_IV_SIZE: usize = 16;
pub const SQLCIPHER_HMAC_SIZE: usize = 64;
pub const SQLCIPHER_RESERVE_SIZE: usize = 80; // IV (16) + HMAC-SHA512 (64)
pub const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone)]
pub struct EncryptedDbTarget {
    pub rel_path: String,
    pub full_path: PathBuf,
    pub salt_hex: String,
    pub page1: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedDbKey {
    pub enc_key: String,
    pub salt: String,
    pub verified_hmac: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExtractionReport {
    pub ok: bool,
    pub error_code: String,
    pub pid: u32,
    pub db_storage_root: String,
    pub total_encrypted_dbs: usize,
    pub matched_dbs: usize,
    pub regions_scanned: usize,
    pub bytes_scanned: u64,
    pub raw_paired_candidates: usize,
    pub raw_unpaired_candidates: usize,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub lldb_candidates_checked: usize,
    pub session_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wcdb_passphrase_hex: Option<String>,
    pub keys: BTreeMap<String, VerifiedDbKey>,
    pub unmatched_dbs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionMethod {
    Auto,
    Memscan,
    Lldb,
}

impl ExtractionMethod {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "memscan" => Some(Self::Memscan),
            "lldb" => Some(Self::Lldb),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractionOptions {
    pub requested_pid: u32,
    pub db_storage_root: PathBuf,
    pub wait_secs: u64,
    pub settle_secs: u64,
    pub method: ExtractionMethod,
    pub phase_file: Option<PathBuf>,
    pub parent_pid: Option<u32>,
    pub existing_keys: BTreeMap<String, VerifiedDbKey>,
    pub verbose_cli: bool,
    pub incremental_out_path: Option<PathBuf>,
    /// macOS: restart WeChat so the WCDB passphrase is derived under the lldb
    /// breakpoints. This is the zero-permission automatic path (no UI scripting).
    pub restart_wechat: bool,
    /// Optional append-only diagnostic log (paths and error codes only, never
    /// key material) used to explain failed automatic captures.
    pub log_file: Option<PathBuf>,
}

impl Default for ExtractionOptions {
    fn default() -> Self {
        Self {
            requested_pid: 0,
            db_storage_root: PathBuf::new(),
            wait_secs: 0,
            settle_secs: 8,
            method: ExtractionMethod::Auto,
            phase_file: None,
            parent_pid: None,
            existing_keys: BTreeMap::new(),
            verbose_cli: false,
            incremental_out_path: None,
            restart_wechat: false,
            log_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptedDbStats {
    pub rel_path: String,
    pub pages: u64,
    pub bytes: u64,
    pub tables: Vec<String>,
    pub method: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScanStats {
    pub regions_scanned: usize,
    pub bytes_scanned: u64,
    pub paired: HashSet<(String, String)>,
    pub unpaired: HashSet<String>,
}

/// RFC 2898 PBKDF2-HMAC-SHA512.
pub fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    if out_len == 0 || iterations == 0 {
        return vec![0u8; out_len];
    }
    let mut out = Vec::with_capacity(out_len);
    let mut block_idx = 1u32;
    while out.len() < out_len {
        let mut mac = <HmacSha512 as Mac>::new_from_slice(password)
            .expect("HMAC-SHA512 accepts any key size");
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u: [u8; 64] = mac.finalize().into_bytes().into();
        let mut t = u;

        for _ in 1..iterations {
            let mut inner = <HmacSha512 as Mac>::new_from_slice(password)
                .expect("HMAC-SHA512 accepts any key size");
            inner.update(&u);
            u = inner.finalize().into_bytes().into();
            for (tb, ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= *ub;
            }
        }

        let remaining = out_len - out.len();
        let take = remaining.min(t.len());
        out.extend_from_slice(&t[..take]);
        block_idx = block_idx.saturating_add(1);
    }
    out
}

/// Derives SQLCipher 4 HMAC key from raw 32-byte encryption key and 16-byte page-1 salt.
pub fn derive_mac_key(enc_key: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
    let mut mac_salt = [0u8; 16];
    for (dst, src) in mac_salt.iter_mut().zip(salt.iter()) {
        *dst = src ^ 0x3a;
    }
    let derived = pbkdf2_hmac_sha512(enc_key, &mac_salt, 2, SQLCIPHER_KEY_SIZE);
    let mut out = [0u8; 32];
    out.copy_from_slice(&derived[..32]);
    out
}

/// Verifies a raw 32-byte key against SQLCipher 4 Page 1 (AES-256-CBC, HMAC-SHA512, reserve=80).
pub fn verify_sqlcipher4_raw_key(page1: &[u8], enc_key: &[u8; 32]) -> bool {
    if page1.len() < SQLCIPHER_PAGE_SIZE || &page1[..16] == SQLITE_HEADER {
        return false;
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&page1[..SQLCIPHER_SALT_SIZE]);
    let mac_key = derive_mac_key(enc_key, &salt);

    let hmac_data = &page1[SQLCIPHER_SALT_SIZE..SQLCIPHER_PAGE_SIZE - SQLCIPHER_HMAC_SIZE];
    let stored_hmac = &page1[SQLCIPHER_PAGE_SIZE - SQLCIPHER_HMAC_SIZE..SQLCIPHER_PAGE_SIZE];

    let mut mac =
        <HmacSha512 as Mac>::new_from_slice(&mac_key).expect("HMAC-SHA512 accepts 32-byte key");
    mac.update(hmac_data);
    mac.update(&1u32.to_le_bytes());
    let computed: [u8; 64] = mac.finalize().into_bytes().into();

    let mut diff = 0u8;
    for (a, b) in computed.iter().zip(stored_hmac.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.len() % 16 != 0 {
        return Err("ciphertext length is not a multiple of 16 bytes".to_string());
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for chunk in ciphertext.chunks_exact(16) {
        let mut ct_block = [0u8; 16];
        ct_block.copy_from_slice(chunk);
        let mut block = ct_block;
        cipher.decrypt_block(GenericArray::from_mut_slice(&mut block));
        for (b, p) in block.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        out.extend_from_slice(&block);
        prev = ct_block;
    }
    Ok(out)
}

/// Decrypts one 4096-byte SQLCipher 4 page into a 4096-byte plaintext SQLite page.
pub fn decrypt_sqlcipher4_page(
    enc_key: &[u8; 32],
    page_data: &[u8],
    pgno: u32,
) -> Result<Vec<u8>, String> {
    if page_data.len() != SQLCIPHER_PAGE_SIZE {
        return Err(format!(
            "invalid page size: expected {}, got {}",
            SQLCIPHER_PAGE_SIZE,
            page_data.len()
        ));
    }
    let iv_start = SQLCIPHER_PAGE_SIZE - SQLCIPHER_RESERVE_SIZE;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&page_data[iv_start..iv_start + SQLCIPHER_IV_SIZE]);

    let mut page = Vec::with_capacity(SQLCIPHER_PAGE_SIZE);
    if pgno == 1 {
        let encrypted = &page_data[SQLCIPHER_SALT_SIZE..SQLCIPHER_PAGE_SIZE - SQLCIPHER_RESERVE_SIZE];
        let decrypted = aes256_cbc_decrypt(enc_key, &iv, encrypted)?;
        page.extend_from_slice(SQLITE_HEADER);
        page.extend_from_slice(&decrypted);
        page.extend_from_slice(&[0u8; SQLCIPHER_RESERVE_SIZE]);
    } else {
        let encrypted = &page_data[..SQLCIPHER_PAGE_SIZE - SQLCIPHER_RESERVE_SIZE];
        let decrypted = aes256_cbc_decrypt(enc_key, &iv, encrypted)?;
        page.extend_from_slice(&decrypted);
        page.extend_from_slice(&[0u8; SQLCIPHER_RESERVE_SIZE]);
    }
    Ok(page)
}

pub fn decode_32_byte_key(hex_str: &str) -> Option<[u8; 32]> {
    let normalized = normalize_64_hex(hex_str)?;
    let bytes = hex::decode(normalized).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

struct TempPathGuard(PathBuf);
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.0.is_dir() {
            let _ = fs::remove_dir_all(&self.0);
        } else {
            let _ = fs::remove_file(&self.0);
        }
    }
}

fn list_sqlite_tables(path: &Path) -> Result<Vec<String>, String> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open decrypted db failed: {e}"))?;
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .map_err(|e| format!("query sqlite_master failed: {e}"))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| format!("iterate sqlite_master failed: {e}"))?;
    Ok(rows.flatten().collect())
}

fn checkpoint_wal_into_temp_snapshot(
    db_path: &Path,
    storage_root: &Path,
    key_hex: &str,
    scratch_parent: &Path,
) -> Result<(TempPathGuard, PathBuf), String> {
    let private_snap_root = scratch_parent.join(format!(".tmp-wal-snap-{}", new_uuid_v4()));
    fs::create_dir_all(&private_snap_root)
        .map_err(|e| format!("create temp wal snap dir failed: {e}"))?;
    let snap_guard = TempPathGuard(private_snap_root.clone());

    let empty_map = HashMap::new();
    let conn = open_db_readonly(
        db_path,
        storage_root,
        Some(key_hex),
        &empty_map,
        Some(&private_snap_root),
    )
    .map_err(|e| format!("snapshot open failed: {}", e.code))?;

    conn.execute_batch(
        "PRAGMA query_only = OFF; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;",
    )
    .map_err(|e| format!("wal checkpoint failed: {e}"))?;
    drop(conn);

    let rel = db_path
        .strip_prefix(storage_root)
        .unwrap_or_else(|_| Path::new(db_path.file_name().unwrap_or_default()));
    let snap_db = private_snap_root.join(rel);
    if !snap_db.is_file() {
        return Err("checkpointed snapshot missing".to_string());
    }
    Ok((snap_guard, snap_db))
}

/// Decrypts an encrypted SQLCipher 4 database (or copies a plaintext SQLite database) to `out_path`.
/// Never modifies `db_path`.
pub fn decrypt_database_file(
    db_path: &Path,
    storage_root: &Path,
    out_path: &Path,
    key_hex: &str,
    _snapshot_dir: Option<&Path>,
) -> Result<DecryptedDbStats, String> {
    if !db_path.is_file() {
        return Err(format!("source database not found: {}", db_path.display()));
    }
    let parent = out_path
        .parent()
        .ok_or_else(|| "output path has no parent".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("create output dir failed: {e}"))?;

    let rel_path = db_path
        .strip_prefix(storage_root)
        .unwrap_or(db_path)
        .to_string_lossy()
        .replace('\\', "/");

    if is_plaintext_sqlite(db_path) {
        let tmp_out = parent.join(format!(".tmp-plain-{}.db", new_uuid_v4()));
        let _tmp_guard = TempPathGuard(tmp_out.clone());
        fs::copy(db_path, &tmp_out).map_err(|e| format!("copy plaintext db failed: {e}"))?;
        let tables = list_sqlite_tables(&tmp_out)?;
        let bytes = fs::metadata(&tmp_out).map(|m| m.len()).unwrap_or(0);
        fs::rename(&tmp_out, out_path).map_err(|e| format!("rename plaintext db failed: {e}"))?;
        return Ok(DecryptedDbStats {
            rel_path,
            pages: (bytes + SQLCIPHER_PAGE_SIZE as u64 - 1) / SQLCIPHER_PAGE_SIZE as u64,
            bytes,
            tables,
            method: "plaintext_copy".to_string(),
        });
    }

    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let has_nonempty_wal = wal_path
        .metadata()
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false);

    let mut _wal_snap_guard: Option<TempPathGuard> = None;
    let mut source_to_decrypt = db_path.to_path_buf();
    let mut method = "page_decrypt";
    if has_nonempty_wal {
        if let Ok((guard, snap_db)) =
            checkpoint_wal_into_temp_snapshot(db_path, storage_root, key_hex, parent)
        {
            _wal_snap_guard = Some(guard);
            source_to_decrypt = snap_db;
            method = "wal_checkpoint_page_decrypt";
        }
    }

    let enc_key =
        decode_32_byte_key(key_hex).ok_or_else(|| "invalid 64-hex database key".to_string())?;

    let mut fin =
        File::open(&source_to_decrypt).map_err(|e| format!("open source db failed: {e}"))?;
    let file_size = fin
        .metadata()
        .map_err(|e| format!("stat source db failed: {e}"))?
        .len();
    if file_size < SQLCIPHER_PAGE_SIZE as u64 {
        return Err(format!("encrypted db too small: {file_size} bytes"));
    }

    let mut page1 = [0u8; SQLCIPHER_PAGE_SIZE];
    fin.read_exact(&mut page1)
        .map_err(|e| format!("read page 1 failed: {e}"))?;
    if !verify_sqlcipher4_raw_key(&page1, &enc_key) {
        return Err("Page 1 HMAC verification failed".to_string());
    }

    let tmp_out = parent.join(format!(".tmp-dec-{}.db", new_uuid_v4()));
    let _tmp_guard = TempPathGuard(tmp_out.clone());
    {
        let mut fout =
            File::create(&tmp_out).map_err(|e| format!("create temp decrypted db failed: {e}"))?;
        let dec1 = decrypt_sqlcipher4_page(&enc_key, &page1, 1)?;
        fout.write_all(&dec1)
            .map_err(|e| format!("write page 1 failed: {e}"))?;

        let mut pgno = 2u32;
        let mut buf = [0u8; SQLCIPHER_PAGE_SIZE];
        loop {
            let mut read_total = 0usize;
            while read_total < SQLCIPHER_PAGE_SIZE {
                let n = fin
                    .read(&mut buf[read_total..])
                    .map_err(|e| format!("read page {pgno} failed: {e}"))?;
                if n == 0 {
                    break;
                }
                read_total += n;
            }
            if read_total == 0 {
                break;
            }
            if read_total < SQLCIPHER_PAGE_SIZE {
                buf[read_total..].fill(0);
            }
            let dec = decrypt_sqlcipher4_page(&enc_key, &buf, pgno)?;
            fout.write_all(&dec)
                .map_err(|e| format!("write page {pgno} failed: {e}"))?;
            pgno = pgno.saturating_add(1);
        }
        fout.flush()
            .map_err(|e| format!("flush decrypted db failed: {e}"))?;
    }

    let tables = list_sqlite_tables(&tmp_out)?;
    let bytes = fs::metadata(&tmp_out).map(|m| m.len()).unwrap_or(0);
    fs::rename(&tmp_out, out_path).map_err(|e| format!("rename decrypted db failed: {e}"))?;

    Ok(DecryptedDbStats {
        rel_path,
        pages: (bytes + SQLCIPHER_PAGE_SIZE as u64 - 1) / SQLCIPHER_PAGE_SIZE as u64,
        bytes,
        tables,
        method: method.to_string(),
    })
}

/// Collects all encrypted `.db` files under `db_storage_root` with their page-1 headers.
pub fn collect_encrypted_dbs(db_storage_root: &Path) -> Vec<EncryptedDbTarget> {
    let mut targets = Vec::new();
    if !db_storage_root.is_dir() {
        return targets;
    }

    for entry in WalkDir::new(db_storage_root)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".db") {
            continue;
        }
        let Ok(mut f) = File::open(path) else {
            continue;
        };
        let mut page1 = vec![0u8; SQLCIPHER_PAGE_SIZE];
        let mut total = 0usize;
        while total < SQLCIPHER_PAGE_SIZE {
            match f.read(&mut page1[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => {
                    total = 0;
                    break;
                }
            }
        }
        if total < SQLCIPHER_PAGE_SIZE || &page1[..16] == SQLITE_HEADER {
            continue;
        }
        let salt_hex = hex::encode(&page1[..SQLCIPHER_SALT_SIZE]);
        let rel_path = path
            .strip_prefix(db_storage_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        targets.push(EncryptedDbTarget {
            rel_path,
            full_path: path.to_path_buf(),
            salt_hex,
            page1,
        });
    }

    targets.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    targets
}

const MAX_PAIRED_CANDIDATES: usize = 4096;
const MAX_UNPAIRED_CANDIDATES: usize = 2048;

/// Scans an arbitrary memory buffer for SQLCipher `x'<64..192 hex>'` literals.
pub fn scan_buffer_for_key_patterns(
    buf: &[u8],
    out_paired: &mut HashSet<(String, String)>,
    out_unpaired: &mut HashSet<String>,
) {
    const MAX_HEX_LEN: usize = 192;
    if buf.len() < 67 {
        return;
    }
    let limit = buf.len() - 67;
    for i in 0..=limit {
        if (buf[i] != b'x' && buf[i] != b'X') || buf[i + 1] != b'\'' {
            continue;
        }
        let hex_start = i + 2;
        let max_end = (hex_start + MAX_HEX_LEN).min(buf.len().saturating_sub(1));
        let mut k = hex_start;
        while k <= max_end && buf[k].is_ascii_hexdigit() {
            k += 1;
        }
        let hex_len = k - hex_start;
        if k >= buf.len() || buf[k] != b'\'' || hex_len < 64 || hex_len > MAX_HEX_LEN {
            continue;
        }
        if hex_len == 64 {
            if out_unpaired.len() < MAX_UNPAIRED_CANDIDATES {
                let key = String::from_utf8_lossy(&buf[hex_start..k]).to_ascii_lowercase();
                out_unpaired.insert(key);
            }
        } else if (96..=MAX_HEX_LEN).contains(&hex_len) && hex_len % 2 == 0 {
            if out_paired.len() < MAX_PAIRED_CANDIDATES {
                let full = String::from_utf8_lossy(&buf[hex_start..k]).to_ascii_lowercase();
                let key = full[..64].to_string();
                let salt = full[full.len() - 32..].to_string();
                out_paired.insert((key, salt));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum LldbEvent {
    Ready {
        bps: usize,
        hooks: usize,
        arch: String,
        pid: u32,
    },
    RawKey(String),
    Pbkdf2 {
        password_hex: String,
        salt_hex: String,
        rounds: u32,
    },
    Passive {
        bursts: u32,
    },
    Burst {
        n: u32,
        secs: f64,
    },
    Resolved {
        bps: usize,
    },
    Detached {
        ok: bool,
    },
    Error(String),
}

pub fn parse_lldb_event_line(line: &str) -> Option<LldbEvent> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_KEY_RAW ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let key = val.get("k")?.as_str()?;
        return normalize_64_hex(key).map(LldbEvent::RawKey);
    }
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_KEY_PBKDF2 ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let password_hex = val.get("p")?.as_str()?.to_ascii_lowercase();
        let salt_hex = val.get("s")?.as_str()?.to_ascii_lowercase();
        let rounds = val.get("r")?.as_u64()? as u32;
        return Some(LldbEvent::Pbkdf2 {
            password_hex,
            salt_hex,
            rounds,
        });
    }
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_LLDB_READY ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let bps = val.get("bps").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let hooks = val.get("hooks").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let arch = val
            .get("arch")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let pid = val.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        return Some(LldbEvent::Ready { bps, hooks, arch, pid });
    }
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_LLDB_PASSIVE ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let bursts = val.get("bursts").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        return Some(LldbEvent::Passive { bursts });
    }
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_LLDB_BURST ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let n = val.get("n").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let secs = val.get("secs").and_then(|v| v.as_f64()).unwrap_or(0.0);
        return Some(LldbEvent::Burst { n, secs });
    }
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_LLDB_RESOLVED ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let bps = val.get("bps").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        return Some(LldbEvent::Resolved { bps });
    }
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_LLDB_DETACHED ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        return Some(LldbEvent::Detached { ok });
    }
    if let Some(rest) = trimmed.strip_prefix("WEFLOW_LLDB_ERROR ") {
        let val: serde_json::Value = serde_json::from_str(rest).ok()?;
        let msg = val
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        return Some(LldbEvent::Error(msg));
    }
    None
}

pub fn try_match_raw_key_hex(
    targets: &[EncryptedDbTarget],
    verified: &mut BTreeMap<String, VerifiedDbKey>,
    key_hex: &str,
) -> Vec<String> {
    let mut newly_matched = Vec::new();
    let Some(norm_key) = normalize_64_hex(key_hex) else {
        return newly_matched;
    };
    let Some(key_bytes) = decode_32_byte_key(&norm_key) else {
        return newly_matched;
    };
    for target in targets {
        if verified.contains_key(&target.rel_path) {
            continue;
        }
        if verify_sqlcipher4_raw_key(&target.page1, &key_bytes) {
            verified.insert(
                target.rel_path.clone(),
                VerifiedDbKey {
                    enc_key: norm_key.clone(),
                    salt: target.salt_hex.clone(),
                    verified_hmac: true,
                },
            );
            newly_matched.push(target.rel_path.clone());
        }
    }
    newly_matched
}

/// Derives every remaining database key from one captured passphrase.
///
/// WeChat 4.1+ keeps a single passphrase and derives each database key with
/// PBKDF2-HMAC-SHA512 (256 000 rounds) over that database's own salt.  One
/// captured passphrase therefore unlocks every encrypted database, including
/// message shards WeChat has not opened yet, without any user interaction.
pub(crate) fn derive_shared_passphrase_keys(
    targets: &[EncryptedDbTarget],
    verified: &mut BTreeMap<String, VerifiedDbKey>,
    passphrase: &[u8],
) -> Vec<String> {
    let pending: Vec<&EncryptedDbTarget> = targets
        .iter()
        .filter(|t| {
            !verified.contains_key(&t.rel_path) && t.salt_hex.len() == SQLCIPHER_SALT_SIZE * 2
        })
        .collect();
    if pending.is_empty() {
        return Vec::new();
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(pending.len());
    let chunk = pending.len().div_ceil(workers).max(1);
    let found = Mutex::new(Vec::<(String, String, String)>::new());
    std::thread::scope(|scope| {
        for part in pending.chunks(chunk) {
            let found = &found;
            scope.spawn(move || {
                let mut local = Vec::new();
                for target in part {
                    let Ok(salt) = hex::decode(target.salt_hex.trim()) else {
                        continue;
                    };
                    if salt.len() != SQLCIPHER_SALT_SIZE {
                        continue;
                    }
                    let derived =
                        pbkdf2_hmac_sha512(passphrase, &salt, 256_000, SQLCIPHER_KEY_SIZE);
                    if derived.len() != SQLCIPHER_KEY_SIZE {
                        continue;
                    }
                    let mut key = [0u8; SQLCIPHER_KEY_SIZE];
                    key.copy_from_slice(&derived);
                    if verify_sqlcipher4_raw_key(&target.page1, &key) {
                        local.push((
                            target.rel_path.clone(),
                            hex::encode(key),
                            target.salt_hex.clone(),
                        ));
                    }
                }
                if let Ok(mut guard) = found.lock() {
                    guard.extend(local);
                }
            });
        }
    });
    let found = found.into_inner().unwrap_or_default();
    let mut newly_matched = Vec::new();
    for (rel_path, enc_key, salt) in found {
        if verified.contains_key(&rel_path) {
            continue;
        }
        verified.insert(
            rel_path.clone(),
            VerifiedDbKey {
                enc_key,
                salt,
                verified_hmac: true,
            },
        );
        newly_matched.push(rel_path);
    }
    newly_matched
}

pub fn try_match_pbkdf2_candidate(
    targets: &[EncryptedDbTarget],
    verified: &mut BTreeMap<String, VerifiedDbKey>,
    password_hex: &str,
    salt_hex: &str,
    rounds: u32,
    expand_shared_passphrase: &mut bool,
    matched_passphrase_hex: &mut Option<String>,
) -> Vec<String> {
    let mut newly_matched = Vec::new();
    let Ok(pwd_bytes) = hex::decode(password_hex.trim()) else {
        return newly_matched;
    };
    if pwd_bytes.is_empty() {
        return newly_matched;
    }

    if pwd_bytes.len() == SQLCIPHER_KEY_SIZE {
        newly_matched.extend(try_match_raw_key_hex(targets, verified, password_hex));
    }

    if rounds == 256_000 && salt_hex.trim().len() == SQLCIPHER_SALT_SIZE * 2 {
        let Ok(salt_bytes) = hex::decode(salt_hex.trim()) else {
            return newly_matched;
        };
        if salt_bytes.len() != SQLCIPHER_SALT_SIZE {
            return newly_matched;
        }
        let matching_targets: Vec<&EncryptedDbTarget> = targets
            .iter()
            .filter(|t| {
                (!*expand_shared_passphrase || !verified.contains_key(&t.rel_path))
                    && t.salt_hex.eq_ignore_ascii_case(salt_hex.trim())
            })
            .collect();
        if matching_targets.is_empty() {
            return newly_matched;
        }
        let mut salt_matched = false;
        let derived = pbkdf2_hmac_sha512(&pwd_bytes, &salt_bytes, rounds, SQLCIPHER_KEY_SIZE);
        if derived.len() == SQLCIPHER_KEY_SIZE {
            let mut key_arr = [0u8; 32];
            key_arr.copy_from_slice(&derived);
            let derived_hex = hex::encode(key_arr);
            for target in matching_targets {
                if verify_sqlcipher4_raw_key(&target.page1, &key_arr) {
                    salt_matched = true;
                    if !verified.contains_key(&target.rel_path) {
                        verified.insert(
                            target.rel_path.clone(),
                            VerifiedDbKey {
                                enc_key: derived_hex.clone(),
                                salt: target.salt_hex.clone(),
                                verified_hmac: true,
                            },
                        );
                        newly_matched.push(target.rel_path.clone());
                    }
                }
            }
        }
        // The passphrase is proven valid for one database (even one already
        // present in a --merge vault).  WeChat 4.1+ uses the same passphrase
        // for every database, so record it and derive the remaining keys from
        // each file's own salt instead of waiting for WeChat to open every shard.
        if salt_matched {
            if matched_passphrase_hex.is_none() {
                *matched_passphrase_hex = Some(hex::encode(&pwd_bytes));
            }
            if !*expand_shared_passphrase {
                *expand_shared_passphrase = true;
                newly_matched.extend(derive_shared_passphrase_keys(targets, verified, &pwd_bytes));
            }
        }
    }

    newly_matched
}

pub fn load_existing_verified_keys(
    path: &Path,
    targets: &[EncryptedDbTarget],
) -> BTreeMap<String, VerifiedDbKey> {
    let mut out = BTreeMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return out;
    };
    let (single, map) = parse_keys_json_str(&text);
    for target in targets {
        let candidate = map
            .get(&target.rel_path)
            .cloned()
            .or_else(|| {
                let target_fname = Path::new(&target.rel_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                map.iter()
                    .find(|(k, _)| {
                        k.eq_ignore_ascii_case(&target.rel_path)
                            || (!k.contains('/')
                                && !k.contains('\\')
                                && !target_fname.is_empty()
                                && k.eq_ignore_ascii_case(target_fname))
                    })
                    .map(|(_, v)| v.clone())
            })
            .or_else(|| single.clone());

        let Some(key_hex) = candidate else {
            continue;
        };
        if let Some(key_bytes) = decode_32_byte_key(&key_hex) {
            if verify_sqlcipher4_raw_key(&target.page1, &key_bytes) {
                out.insert(
                    target.rel_path.clone(),
                    VerifiedDbKey {
                        enc_key: key_hex,
                        salt: target.salt_hex.clone(),
                        verified_hmac: true,
                    },
                );
            }
        }
    }
    out
}

pub fn build_lldb_capture_script() -> &'static str {
    r#"import json
import lldb
import os
import struct
import threading
import time

_LOCK = threading.Lock()
_STATE = {
    "target": None,
    "process": None,
    "bps": [],
    "hot_bps": [],
    "seen_raw": set(),
    "seen_pbkdf2": set(),
    "stopping": False,
    "detached": False,
    "is_arm64": True,
    "stop_file": os.environ.get("WEFLOW_LLDB_STOP_FILE", ""),
    "parent_pid": int(os.environ.get("WEFLOW_LLDB_PARENT_PID", "0") or "0"),
    "deadline": time.monotonic() + float(os.environ.get("WEFLOW_LLDB_MAX_SECS", "120") or "120"),
    # CCCrypt* fire for every decrypted SQLCipher page, so each hit freezes the
    # whole WeChat process while the Python callback runs.  Keep them on for a
    # short sweep only, then listen passively on the cold PBKDF2 hooks (one call
    # per opened database) and let the host request short timed sweeps again.
    "hot_secs": max(0.0, float(os.environ.get("WEFLOW_LLDB_HOT_SECS", "2") or "2")),
    "burst_secs": max(0.5, float(os.environ.get("WEFLOW_LLDB_BURST_SECS", "1.5") or "1.5")),
    "burst_file": os.environ.get("WEFLOW_LLDB_BURST_FILE", ""),
    "phase": "hot",
    "hot_until": time.monotonic(),
    "burst_until": 0.0,
    "bursts": 0,
    "resolved_bps": 0,
    "hot_started": False,
    # True while the watchdog itself interrupted WeChat to reprogram breakpoint
    # sites; the resume must be retried until it succeeds.
    "hot_hold": False,
}


def _reg_u64(frame, name):
    reg = frame.FindRegister(name)
    if not reg or not reg.IsValid():
        return None
    return reg.GetValueAsUnsigned()


def _read_stack_u64(process, sp, offset):
    if not sp:
        return None
    err = lldb.SBError()
    data = process.ReadMemory(sp + offset, 8, err)
    if not err.Success() or not data or len(data) < 8:
        return None
    return struct.unpack("<Q", data)[0]


def _emit(prefix, payload):
    try:
        print(prefix + " " + json.dumps(payload, separators=(",", ":")), flush=True)
    except Exception:
        pass


def _emit_raw_key(process, kptr):
    if not kptr:
        return
    err = lldb.SBError()
    data = process.ReadMemory(kptr, 32, err)
    if not err.Success() or not data or len(data) != 32:
        return
    key_hex = bytes(data).hex()
    seen = _STATE["seen_raw"]
    if key_hex in seen:
        return
    if len(seen) < 16384:
        seen.add(key_hex)
    _emit("WEFLOW_KEY_RAW", {"k": key_hex})


def on_cccrypt(frame, bp_loc, *rest):
    if _STATE["stopping"]:
        return False
    try:
        process = frame.GetThread().GetProcess()
        if _STATE["is_arm64"]:
            alg = _reg_u64(frame, "x1")
            kptr = _reg_u64(frame, "x3")
            klen = _reg_u64(frame, "x4")
        else:
            alg = _reg_u64(frame, "rsi")
            kptr = _reg_u64(frame, "rcx")
            klen = _reg_u64(frame, "r8")
        if klen == 32 and alg is not None and (alg & 0xFFFFFFFF) == 0:
            _emit_raw_key(process, kptr)
    except Exception:
        pass
    return False


def on_ccmode(frame, bp_loc, *rest):
    if _STATE["stopping"]:
        return False
    try:
        process = frame.GetThread().GetProcess()
        if _STATE["is_arm64"]:
            alg = _reg_u64(frame, "x2")
            kptr = _reg_u64(frame, "x5")
            klen = _reg_u64(frame, "x6")
        else:
            alg = _reg_u64(frame, "rdx")
            kptr = _reg_u64(frame, "r9")
            sp = _reg_u64(frame, "rsp")
            klen = _read_stack_u64(process, sp, 8)
        if klen == 32 and alg is not None and (alg & 0xFFFFFFFF) == 0:
            _emit_raw_key(process, kptr)
    except Exception:
        pass
    return False


def on_pbkdf2(frame, bp_loc, *rest):
    if _STATE["stopping"]:
        return False
    try:
        process = frame.GetThread().GetProcess()
        if _STATE["is_arm64"]:
            pptr = _reg_u64(frame, "x1")
            plen = _reg_u64(frame, "x2")
            sptr = _reg_u64(frame, "x3")
            slen = _reg_u64(frame, "x4")
            rounds = _reg_u64(frame, "x6")
        else:
            pptr = _reg_u64(frame, "rsi")
            plen = _reg_u64(frame, "rdx")
            sptr = _reg_u64(frame, "rcx")
            slen = _reg_u64(frame, "r8")
            sp = _reg_u64(frame, "rsp")
            rounds = _read_stack_u64(process, sp, 8)

        if rounds is None:
            return False
        rounds32 = rounds & 0xFFFFFFFF
        if rounds32 == 2 and plen == 32 and pptr:
            _emit_raw_key(process, pptr)
        elif rounds32 == 256000 and pptr and sptr and 0 < plen <= 128 and slen == 16:
            err1 = lldb.SBError()
            pdata = process.ReadMemory(pptr, plen, err1)
            err2 = lldb.SBError()
            sdata = process.ReadMemory(sptr, slen, err2)
            if err1.Success() and err2.Success() and pdata and sdata:
                p_hex = bytes(pdata).hex()
                s_hex = bytes(sdata).hex()
                pair = (p_hex, s_hex)
                seen = _STATE["seen_pbkdf2"]
                if pair not in seen:
                    if len(seen) < 2048:
                        seen.add(pair)
                    _emit("WEFLOW_KEY_PBKDF2", {"p": p_hex, "s": s_hex, "r": rounds32})
    except Exception:
        pass
    return False


def _clean_detach():
    with _LOCK:
        if _STATE["detached"]:
            return
        _STATE["stopping"] = True
        _STATE["detached"] = True
        for bp in _STATE["bps"]:
            try:
                bp.SetEnabled(False)
            except Exception:
                pass
        proc = _STATE["process"]
        ok = True
        try:
            if proc and proc.IsValid():
                st = proc.GetState()
                if st not in (lldb.eStateDetached, lldb.eStateExited, lldb.eStateInvalid):
                    if st != lldb.eStateStopped:
                        proc.Stop()
                        wait_until = time.monotonic() + 1.8
                        while time.monotonic() < wait_until:
                            cur = proc.GetState()
                            if cur in (lldb.eStateStopped, lldb.eStateDetached, lldb.eStateExited):
                                break
                            time.sleep(0.05)
                    cur = proc.GetState()
                    if cur not in (lldb.eStateDetached, lldb.eStateExited):
                        derr = proc.Detach()
                        ok = bool(derr.Success())
        except Exception:
            ok = False
        _emit("WEFLOW_LLDB_DETACHED", {"ok": ok})
        os._exit(0)


def _parent_dead(ppid):
    if ppid <= 1:
        return False
    try:
        os.kill(ppid, 0)
        return False
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except Exception:
        return False


def _resume_process(proc):
    for _ in range(20):
        if not proc.IsValid():
            return False
        try:
            err = proc.Continue()
            if err is None or err.Success():
                _STATE["hot_hold"] = False
                return True
        except Exception:
            pass
        time.sleep(0.05)
    return False


def _set_hot_enabled(enabled):
    """Toggle the page-level CommonCrypto hooks.

    lldb can only reprogram breakpoint sites while the process is stopped, so
    briefly interrupt WeChat when the state really has to change.  Returns False
    when the switch could not be applied and the caller should retry.
    """
    proc = _STATE["process"]
    if _STATE["stopping"] or _STATE["detached"]:
        return False
    if not proc or not proc.IsValid():
        return False
    with _LOCK:
        was_running = proc.GetState() == lldb.eStateRunning
        if was_running:
            try:
                proc.Stop()
            except Exception:
                return False
            _STATE["hot_hold"] = True
            wait_until = time.monotonic() + 2.0
            while time.monotonic() < wait_until:
                if proc.GetState() != lldb.eStateRunning:
                    break
                time.sleep(0.02)
            if not proc.IsValid() or proc.GetState() != lldb.eStateStopped:
                _STATE["hot_hold"] = False
                return False
        ok = True
        try:
            for bp in _STATE["hot_bps"]:
                try:
                    bp.SetEnabled(bool(enabled))
                except Exception:
                    ok = False
        finally:
            # Never leave WeChat frozen if the breakpoint update raised.
            if proc.IsValid() and proc.GetState() == lldb.eStateStopped and (was_running or _STATE["hot_hold"]):
                ok = _resume_process(proc) and ok
        return ok


def _check_breakpoints_resolved():
    try:
        total = sum(bp.GetNumLocations() for bp in _STATE["bps"])
    except Exception:
        return
    if total > _STATE["resolved_bps"]:
        _STATE["resolved_bps"] = total
        if not _STATE["hot_started"]:
            # Start the page-level sweep once CommonCrypto is actually loaded,
            # otherwise the hot window would burn while symbols are pending.
            _STATE["hot_started"] = True
            _STATE["hot_until"] = time.monotonic() + _STATE["hot_secs"]
        _emit("WEFLOW_LLDB_RESOLVED", {"bps": total})


def _phase_tick():
    now = time.monotonic()
    _check_breakpoints_resolved()
    phase = _STATE["phase"]
    if phase == "hot" and now >= _STATE["hot_until"]:
        if _set_hot_enabled(False):
            _STATE["phase"] = "passive"
            _emit("WEFLOW_LLDB_PASSIVE", {"bursts": _STATE["bursts"]})
        else:
            _STATE["hot_until"] = now + 0.5
        return
    if phase == "passive":
        burst_file = _STATE["burst_file"]
        if burst_file and os.path.exists(burst_file):
            try:
                os.remove(burst_file)
            except Exception:
                pass
            if _set_hot_enabled(True):
                _STATE["bursts"] += 1
                _STATE["phase"] = "burst"
                _STATE["burst_until"] = now + _STATE["burst_secs"]
                _emit("WEFLOW_LLDB_BURST", {"n": _STATE["bursts"], "secs": _STATE["burst_secs"]})
        return
    if phase == "burst" and now >= _STATE["burst_until"]:
        if _set_hot_enabled(False):
            _STATE["phase"] = "passive"
            _emit("WEFLOW_LLDB_PASSIVE", {"bursts": _STATE["bursts"]})
        else:
            _STATE["burst_until"] = now + 0.5


def _watchdog():
    stop_file = _STATE["stop_file"]
    ppid = _STATE["parent_pid"]
    while not _STATE["stopping"]:
        if stop_file and os.path.exists(stop_file):
            _clean_detach()
            return
        if _parent_dead(ppid):
            _clean_detach()
            return
        if time.monotonic() >= _STATE["deadline"]:
            _clean_detach()
            return
        proc = _STATE["process"]
        if proc and proc.IsValid():
            st = proc.GetState()
            if st in (lldb.eStateExited, lldb.eStateDetached):
                _STATE["stopping"] = True
                _emit("WEFLOW_LLDB_DETACHED", {"ok": True})
                os._exit(0)
        if _STATE["detached"]:
            return
        if _STATE["phase"] in ("hot", "passive", "burst"):
            _phase_tick()
        time.sleep(0.2)


def __lldb_init_module(debugger, internal_dict):
    try:
        debugger.HandleCommand("settings set auto-confirm true")
    except Exception:
        pass
    target = debugger.GetSelectedTarget()
    proc = target.GetProcess() if target and target.IsValid() else None
    if not target or not target.IsValid() or not proc or not proc.IsValid() or proc.GetProcessID() == 0:
        _emit("WEFLOW_LLDB_ERROR", {"msg": "attach_failed"})
        os._exit(1)

    triple = (target.GetTriple() or "").lower()
    _STATE["target"] = target
    _STATE["process"] = proc
    _STATE["is_arm64"] = ("arm64" in triple) or ("aarch64" in triple) or (not triple)

    hooks = (
        ("CCCrypt", "on_cccrypt", True),
        ("CCCryptorCreate", "on_cccrypt", True),
        ("CCCryptorCreateWithMode", "on_ccmode", True),
        ("CCKeyDerivationPBKDF", "on_pbkdf2", False),
    )
    total_locs = 0
    for sym, cb_name, hot in hooks:
        bp = target.BreakpointCreateByName(sym)
        if bp and bp.IsValid():
            bp.SetScriptCallbackFunction(f"{__name__}.{cb_name}")
            bp.SetAutoContinue(True)
            _STATE["bps"].append(bp)
            if hot:
                _STATE["hot_bps"].append(bp)
            total_locs += bp.GetNumLocations()

    # At launch time libcommonCrypto is not loaded yet, so these breakpoints are
    # pending: lldb resolves them as dyld loads each library. Never treat zero
    # locations as fatal here, or an attach-at-launch would always abort.
    _STATE["resolved_bps"] = total_locs
    _STATE["hot_until"] = time.monotonic() + _STATE["hot_secs"]
    t = threading.Thread(target=_watchdog, daemon=True)
    t.start()
    _emit("WEFLOW_LLDB_READY", {"bps": total_locs, "hooks": len(_STATE["bps"]), "arch": triple,
                                "pid": proc.GetProcessID(), "hot_secs": _STATE["hot_secs"]})
"#
}

/// Matches candidate keys against encrypted DB targets and cryptographically verifies Page 1 HMAC-SHA512.
pub fn match_and_verify_keys(
    targets: &[EncryptedDbTarget],
    paired: &HashSet<(String, String)>,
    unpaired: &HashSet<String>,
) -> BTreeMap<String, VerifiedDbKey> {
    let mut verified: BTreeMap<String, VerifiedDbKey> = BTreeMap::new();
    let mut salt_index: HashMap<&str, Vec<&EncryptedDbTarget>> = HashMap::new();
    for t in targets {
        salt_index.entry(t.salt_hex.as_str()).or_default().push(t);
    }

    let mut fallback_keys: Vec<(String, [u8; 32])> = Vec::new();
    let mut seen_fallback_hex: HashSet<String> = HashSet::new();

    // Pass 1: Direct salt match + HMAC-SHA512 verification (fastest & primary path)
    for (key_hex, salt_hex) in paired {
        let Some(key_bytes) = decode_32_byte_key(key_hex) else {
            continue;
        };
        if seen_fallback_hex.insert(key_hex.clone()) {
            fallback_keys.push((key_hex.clone(), key_bytes));
        }
        if let Some(matched_targets) = salt_index.get(salt_hex.as_str()) {
            for target in matched_targets {
                if verified.contains_key(&target.rel_path) {
                    continue;
                }
                if verify_sqlcipher4_raw_key(&target.page1, &key_bytes) {
                    verified.insert(
                        target.rel_path.clone(),
                        VerifiedDbKey {
                            enc_key: key_hex.clone(),
                            salt: target.salt_hex.clone(),
                            verified_hmac: true,
                        },
                    );
                }
            }
        }
    }

    // Pass 2: Cross-check remaining targets against all verified keys + unpaired 64-hex keys
    if verified.len() < targets.len() {
        for key_hex in unpaired {
            if fallback_keys.len() >= MAX_UNPAIRED_CANDIDATES {
                break;
            }
            if let Some(key_bytes) = decode_32_byte_key(key_hex) {
                if seen_fallback_hex.insert(key_hex.clone()) {
                    fallback_keys.push((key_hex.clone(), key_bytes));
                }
            }
        }

        for target in targets {
            if verified.contains_key(&target.rel_path) {
                continue;
            }
            for (key_hex, key_bytes) in &fallback_keys {
                if verify_sqlcipher4_raw_key(&target.page1, key_bytes) {
                    verified.insert(
                        target.rel_path.clone(),
                        VerifiedDbKey {
                            enc_key: key_hex.clone(),
                            salt: target.salt_hex.clone(),
                            verified_hmac: true,
                        },
                    );
                    break;
                }
            }
        }
    }

    verified
}

/// Resolves the real desktop user's HOME directory even when invoked via `sudo` or `osascript`.
/// Append-only diagnostic log for automatic key capture. It records phase
/// transitions, lldb diagnostics and counts (never key bytes) in
/// ~/Library/Logs/WeFlow-Lite/key-extraction.log so a failed capture can be
/// explained after the fact.
#[cfg(target_os = "macos")]
pub fn key_extraction_log_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let dir = home.join("Library").join("Logs").join("WeFlow-Lite");
    fs::create_dir_all(&dir).ok()?;
    Some(dir.join("key-extraction.log"))
}

#[cfg(target_os = "macos")]
fn key_log(path: Option<&Path>, message: impl AsRef<str>) {
    let Some(path) = path else {
        return;
    };
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .open(path)
    else {
        return;
    };
    let _ = writeln!(
        file,
        "{} {}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
        message.as_ref()
    );
}

pub fn resolve_real_user_home() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            let trimmed = sudo_user.trim();
            if !trimmed.is_empty() && trimmed != "root" {
                #[cfg(target_os = "macos")]
                {
                    if let Ok(out) = std::process::Command::new("dscl")
                        .args([".", "-read", &format!("/Users/{trimmed}"), "NFSHomeDirectory"])
                        .output()
                    {
                        if out.status.success() {
                            let s = String::from_utf8_lossy(&out.stdout);
                            if let Some(dir) = s.split_whitespace().last() {
                                let p = PathBuf::from(dir);
                                if p.is_dir() {
                                    return p;
                                }
                            }
                        }
                    }
                }
                let direct = PathBuf::from("/Users").join(trimmed);
                if direct.is_dir() {
                    return direct;
                }
            }
        }
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Auto-detects `xwechat_files/<account>/db_storage` directories on macOS, sorted by most recent activity.
pub fn auto_detect_macos_db_storage_dirs() -> Vec<PathBuf> {
    let home = resolve_real_user_home();
    let bases = [
        home.join("Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"),
        home.join("Documents/xwechat_files"),
        home.join("xwechat_files"),
    ];
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    let mut seen = HashSet::new();

    for base in bases {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || path.is_symlink() {
                continue;
            }
            let db_storage = path.join("db_storage");
            let session = db_storage.join("session/session.db");
            if session.is_file() {
                let canon = fs::canonicalize(&db_storage).unwrap_or(db_storage);
                if seen.insert(canon.clone()) {
                    let mtime = session
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::UNIX_EPOCH);
                    candidates.push((mtime, canon));
                }
            }
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().map(|x| x.1).collect()
}

/// Writes `all_keys.json` in `wechat-export-macos` format (`{ "rel/path.db": { "enc_key": "...", "salt": "..." } }`).
pub fn write_all_keys_json(
    out_path: &Path,
    keys: &BTreeMap<String, VerifiedDbKey>,
) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create parent dir failed: {e}"))?;
        }
    }
    let json = serde_json::to_string_pretty(keys)
        .map_err(|e| format!("serialize all_keys.json failed: {e}"))?;

    let tmp = out_path.with_extension(format!("tmp-{}", new_uuid_v4()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("create temp key file failed: {e}"))?;
        f.write_all(json.as_bytes())
            .map_err(|e| format!("write temp key file failed: {e}"))?;
        f.write_all(b"\n")
            .map_err(|e| format!("write newline failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("sync temp key file failed: {e}"))?;
    }

    #[cfg(target_os = "macos")]
    maybe_chown_to_sudo_user(&tmp);

    fs::rename(&tmp, out_path).map_err(|e| format!("rename key file failed: {e}"))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn maybe_chown_to_sudo_user(path: &Path) {
    use std::ffi::CString;
    let Ok(uid_str) = std::env::var("SUDO_UID") else {
        return;
    };
    let Ok(uid) = uid_str.trim().parse::<u32>() else {
        return;
    };
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(u32::MAX);
    if let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            let _ = macos_mach::chown(c_path.as_ptr(), uid, gid);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_mach {
    pub const KERN_SUCCESS: i32 = 0;
    pub const VM_PROT_READ: i32 = 0x01;
    pub const VM_PROT_WRITE: i32 = 0x02;
    pub const VM_REGION_BASIC_INFO_64: i32 = 9;
    pub const VM_REGION_BASIC_INFO_COUNT_64: u32 = 9;

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct VmRegionBasicInfo64 {
        pub protection: i32,
        pub max_protection: i32,
        pub inheritance: u32,
        pub shared: i32,
        pub reserved: i32,
        pub offset: u64,
        pub behavior: i32,
        pub user_wired_count: u16,
    }

    pub const LOCK_EX: i32 = 2;
    pub const LOCK_NB: i32 = 4;
    pub const LOCK_UN: i32 = 8;
    pub const SIGINT: std::os::raw::c_int = 2;
    pub const SIGTERM: std::os::raw::c_int = 15;
    pub const SIGCONT: std::os::raw::c_int = 18;

    extern "C" {
        pub static mach_task_self_: u32;
        pub fn task_for_pid(target_tport: u32, pid: i32, task: *mut u32) -> i32;
        pub fn mach_vm_region(
            target_task: u32,
            address: *mut u64,
            size: *mut u64,
            flavor: i32,
            info: *mut VmRegionBasicInfo64,
            info_cnt: *mut u32,
            object_name: *mut u32,
        ) -> i32;
        pub fn mach_vm_read(
            target_task: u32,
            address: u64,
            size: u64,
            data: *mut usize,
            data_cnt: *mut u32,
        ) -> i32;
        pub fn mach_vm_deallocate(target_task: u32, address: u64, size: u64) -> i32;
        pub fn mach_port_deallocate(task: u32, name: u32) -> i32;
        pub fn geteuid() -> u32;
        pub fn chown(path: *const std::os::raw::c_char, owner: u32, group: u32) -> i32;
        pub fn flock(fd: std::os::raw::c_int, operation: std::os::raw::c_int) -> std::os::raw::c_int;
        pub fn kill(pid: std::os::raw::c_int, sig: std::os::raw::c_int) -> std::os::raw::c_int;
        pub fn signal(
            sig: std::os::raw::c_int,
            handler: extern "C" fn(std::os::raw::c_int),
        ) -> usize;
    }

    pub struct MachPortGuard {
        pub port: u32,
        pub owned: bool,
    }

    impl Drop for MachPortGuard {
        fn drop(&mut self) {
            if self.owned && self.port != 0 {
                unsafe {
                    let _ = mach_port_deallocate(mach_task_self_, self.port);
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub fn is_sip_enabled() -> Option<bool> {
    let out = std::process::Command::new("csrutil")
        .arg("status")
        .output()
        .ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_ascii_lowercase();
    if combined.contains("debugging restrictions: disabled")
        || combined.contains("system integrity protection status: disabled")
    {
        return Some(false);
    }
    if combined.contains("system integrity protection status: enabled") {
        return Some(true);
    }
    None
}

#[cfg(target_os = "macos")]
pub fn find_wechat_pids() -> Result<Vec<u32>, EngineError> {
    let mut pids = Vec::new();
    for proc_name in ["WeChat", "Weixin"] {
        let Ok(out) = std::process::Command::new("pgrep")
            .args(["-x", proc_name])
            .output()
        else {
            continue;
        };
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Ok(pid) = line.trim().parse::<u32>() {
                    if pid > 0 && !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    Ok(pids)
}

#[cfg(target_os = "macos")]
pub fn resolve_target_wechat_pid(requested_pid: u32) -> Result<u32, EngineError> {
    if requested_pid > 0 {
        let ok = std::process::Command::new("ps")
            .args(["-p", &requested_pid.to_string(), "-o", "pid="])
            .output()
            .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
            .unwrap_or(false);
        if ok {
            return Ok(requested_pid);
        }
        return Err(EngineError::validation(
            "NATIVE_WECHAT_CAPTURE_TARGET_NOT_FOUND",
        ));
    }
    let pids = find_wechat_pids()?;
    match pids.len() {
        0 => Err(EngineError::validation(
            "NATIVE_WECHAT_CAPTURE_TARGET_NOT_FOUND",
        )),
        1 => Ok(pids[0]),
        _ => Err(EngineError::validation(
            "NATIVE_WECHAT_CAPTURE_TARGET_AMBIGUOUS",
        )),
    }
}

/// The logged-in GUI user (the console owner), not the root helper that runs us.
#[cfg(target_os = "macos")]
fn console_user_id() -> Option<u32> {
    let out = std::process::Command::new("stat")
        .args(["-f", "%u", "/dev/console"])
        .output()
        .ok()?;
    let uid = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .ok()?;
    // 0 means the login window owns the console: no GUI session to relaunch into.
    (uid != 0).then_some(uid)
}

/// Quits WeChat so it can be relaunched under the debugger. A plain SIGTERM is
/// used on purpose: Apple events would need an extra Automation permission.
#[cfg(target_os = "macos")]
pub fn quit_wechat_for_restart() -> Result<Vec<u32>, EngineError> {
    let pids = find_wechat_pids()?;
    if pids.is_empty() {
        return Err(EngineError::validation("NATIVE_WECHAT_CAPTURE_TARGET_NOT_FOUND"));
    }
    for pid in &pids {
        unsafe {
            let _ = macos_mach::kill(*pid as i32, macos_mach::SIGTERM);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let still_running = find_wechat_pids()
            .map(|remaining| remaining.iter().any(|pid| is_pid_alive(*pid)))
            .unwrap_or(false);
        if !still_running {
            return Ok(pids);
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err(EngineError::validation("WECHAT_RESTART_FAILED"))
}

/// The executable name of the running WeChat main process (WeChat or Weixin),
/// used by lldb's `process attach --waitfor`.
#[cfg(target_os = "macos")]
pub fn wechat_process_name() -> Option<String> {
    let pids = find_wechat_pids().ok()?;
    let pid = pids.first()?;
    let out = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Path::new(&path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.to_string())
}

/// Launches WeChat again in the console user's GUI session (the helper itself
/// runs as root, so a bare `open` would start WeChat as root).
#[cfg(target_os = "macos")]
pub fn launch_wechat_as_console_user() -> Result<(), EngineError> {
    let uid = console_user_id().ok_or_else(|| EngineError::validation("WECHAT_RESTART_FAILED"))?;
    let status = Command::new("launchctl")
        .args([
            "asuser",
            &uid.to_string(),
            "/usr/bin/open",
            "-b",
            "com.tencent.xinWeChat",
        ])
        .status()
        .map_err(|_| EngineError::validation("WECHAT_RESTART_FAILED"))?;
    if status.success() {
        return Ok(());
    }
    // Fall back to the conventional install location when LaunchServices does
    // not know the bundle identifier on this machine.
    let fallback = Command::new("launchctl")
        .args([
            "asuser",
            &uid.to_string(),
            "/usr/bin/open",
            "/Applications/WeChat.app",
        ])
        .status()
        .map_err(|_| EngineError::validation("WECHAT_RESTART_FAILED"))?;
    if fallback.success() {
        Ok(())
    } else {
        Err(EngineError::validation("WECHAT_RESTART_FAILED"))
    }
}

#[cfg(target_os = "macos")]
pub fn scan_task_memory_for_keys(task: u32) -> ScanStats {
    const CHUNK_SIZE: u64 = 2 * 1024 * 1024;
    const OVERLAP: u64 = 256;

    let mut stats = ScanStats::default();
    let mut addr: u64 = 0;

    loop {
        let mut size: u64 = 0;
        let mut info = macos_mach::VmRegionBasicInfo64::default();
        let mut info_cnt = macos_mach::VM_REGION_BASIC_INFO_COUNT_64;
        let mut obj_name: u32 = 0;

        let kr = unsafe {
            macos_mach::mach_vm_region(
                task,
                &mut addr,
                &mut size,
                macos_mach::VM_REGION_BASIC_INFO_64,
                &mut info,
                &mut info_cnt,
                &mut obj_name,
            )
        };
        if obj_name != 0 {
            unsafe {
                let _ = macos_mach::mach_port_deallocate(macos_mach::mach_task_self_, obj_name);
            }
        }
        if kr != macos_mach::KERN_SUCCESS {
            break;
        }
        if size == 0 {
            addr = addr.saturating_add(1);
            continue;
        }
        let Some(region_end) = addr.checked_add(size) else {
            break;
        };

        let rw = macos_mach::VM_PROT_READ | macos_mach::VM_PROT_WRITE;
        if (info.protection & rw) == rw {
            stats.regions_scanned += 1;
            let mut ca = addr;
            while ca < region_end {
                let cs = (region_end - ca).min(CHUNK_SIZE);
                let mut data: usize = 0;
                let mut dc: u32 = 0;
                let rkr = unsafe { macos_mach::mach_vm_read(task, ca, cs, &mut data, &mut dc) };
                if rkr == macos_mach::KERN_SUCCESS && data != 0 && dc > 0 {
                    let slice =
                        unsafe { std::slice::from_raw_parts(data as *const u8, dc as usize) };
                    stats.bytes_scanned = stats.bytes_scanned.saturating_add(dc as u64);
                    scan_buffer_for_key_patterns(slice, &mut stats.paired, &mut stats.unpaired);
                    unsafe {
                        let _ = macos_mach::mach_vm_deallocate(
                            macos_mach::mach_task_self_,
                            data as u64,
                            dc as u64,
                        );
                    }
                }
                if ca.saturating_add(cs) >= region_end {
                    break;
                }
                if cs > OVERLAP {
                    ca = ca.saturating_add(cs - OVERLAP);
                } else {
                    ca = ca.saturating_add(cs);
                }
            }
        }

        addr = region_end;
    }

    stats
}

fn write_phase_marker(phase_file: Option<&Path>, phase: &str) {
    if let Some(p) = phase_file {
        let _ = fs::write(p, format!("{phase}\n"));
    }
}

fn session_key_from_verified(keys: &BTreeMap<String, VerifiedDbKey>) -> Option<String> {
    keys.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("session/session.db") || k.eq_ignore_ascii_case("session.db"))
        .map(|(_, v)| v.enc_key.clone())
        .or_else(|| keys.values().next().map(|v| v.enc_key.clone()))
}

fn has_session_key(keys: &BTreeMap<String, VerifiedDbKey>) -> bool {
    keys.keys().any(|k| is_session_rel(k))
}

fn is_session_rel(rel: &str) -> bool {
    rel.eq_ignore_ascii_case("session/session.db") || rel.eq_ignore_ascii_case("session.db")
}

fn is_contact_rel(rel: &str) -> bool {
    rel.eq_ignore_ascii_case("contact/contact.db") || rel.eq_ignore_ascii_case("contact.db")
}

pub(crate) fn is_message_shard_rel_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let Some(stem) = fname.strip_suffix(".db") else {
        return false;
    };
    let Some(suffix) = stem.strip_prefix("message_") else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

pub fn message_shard_progress(
    targets: &[EncryptedDbTarget],
    verified: &BTreeMap<String, VerifiedDbKey>,
) -> (usize, usize) {
    let mut total = 0usize;
    let mut matched = 0usize;
    for t in targets {
        if is_message_shard_rel_path(&t.rel_path) {
            total += 1;
            if verified.contains_key(&t.rel_path) {
                matched += 1;
            }
        }
    }
    (matched, total)
}

pub fn has_all_message_shards(
    targets: &[EncryptedDbTarget],
    verified: &BTreeMap<String, VerifiedDbKey>,
) -> bool {
    let (matched, total) = message_shard_progress(targets, verified);
    total == 0 || matched >= total
}

pub fn has_core_keys(
    targets: &[EncryptedDbTarget],
    verified: &BTreeMap<String, VerifiedDbKey>,
) -> bool {
    if verified.is_empty() {
        return false;
    }
    let need_session = targets.iter().any(|t| is_session_rel(&t.rel_path));
    let need_contact = targets.iter().any(|t| is_contact_rel(&t.rel_path));

    (!need_session || verified.keys().any(|k| is_session_rel(k)))
        && (!need_contact || verified.keys().any(|k| is_contact_rel(k)))
        && has_all_message_shards(targets, verified)
}

pub fn should_stop_lldb_capture(
    targets: &[EncryptedDbTarget],
    verified: &BTreeMap<String, VerifiedDbKey>,
    had_existing_keys: bool,
    newly_matched: usize,
    last_match_elapsed: Option<Duration>,
    settle_secs: u64,
) -> bool {
    if !targets.is_empty() && verified.len() >= targets.len() {
        return true;
    }
    if had_existing_keys && newly_matched == 0 {
        return false;
    }
    if has_core_keys(targets, verified) {
        return last_match_elapsed
            .map(|d| d >= Duration::from_secs(settle_secs.max(3)))
            .unwrap_or(false);
    }
    if has_session_key(verified) && (!had_existing_keys || newly_matched > 0) {
        return last_match_elapsed
            .map(|d| d >= Duration::from_secs(settle_secs.max(25)))
            .unwrap_or(false);
    }
    false
}

#[cfg(target_os = "macos")]
const LLDB_BURST_INTERVAL_SECS_DEFAULT: f64 = 10.0;
#[cfg(target_os = "macos")]
const LLDB_MAX_BURSTS_DEFAULT: f64 = 20.0;

/// Decides when the host should request another short CommonCrypto sweep while
/// the lldb session listens passively. Sweeps are spaced out so WeChat stays
/// usable between them instead of freezing on every decrypted page.
#[cfg(target_os = "macos")]
pub fn should_request_lldb_burst(
    passive: bool,
    missing_targets: bool,
    bursts_requested: u32,
    max_bursts: u32,
    since_last: Option<Duration>,
    interval: Duration,
) -> bool {
    passive
        && missing_targets
        && bursts_requested < max_bursts
        && since_last.map_or(true, |elapsed| elapsed >= interval)
}

#[cfg(target_os = "macos")]
fn env_secs(name: &str, default: f64, min: f64, max: f64) -> f64 {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .map(|value| value.clamp(min, max))
        .unwrap_or(default)
}

#[cfg(target_os = "macos")]
fn emit_lldb_shard_phase(
    phase_file: Option<&Path>,
    targets: &[EncryptedDbTarget],
    verified: &BTreeMap<String, VerifiedDbKey>,
) {
    let (matched, total) = message_shard_progress(targets, verified);
    if total > 0 {
        write_phase_marker(
            phase_file,
            &format!("lldb_capturing_shards:{matched}:{total}"),
        );
    } else {
        write_phase_marker(phase_file, "lldb_capturing");
    }
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn reset_stop_request() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
extern "C" fn handle_stop_signal(_sig: std::os::raw::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
pub fn install_stop_signal_handlers() {
    unsafe {
        let _ = macos_mach::signal(macos_mach::SIGINT, handle_stop_signal);
        let _ = macos_mach::signal(macos_mach::SIGTERM, handle_stop_signal);
    }
}

#[cfg(target_os = "macos")]
pub struct ExtractProcessLock {
    _file: File,
}

#[cfg(target_os = "macos")]
impl ExtractProcessLock {
    pub fn acquire(wechat_pid: u32) -> Result<Self, EngineError> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let lock_path = PathBuf::from(format!("/tmp/weflow-extract-keys-pid-{wechat_pid}.lock"));
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o644)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                OpenOptions::new()
                    .read(true)
                    .open(&lock_path)
                    .map_err(|_| EngineError::validation("KEY_HELPER_BUSY"))?
            }
            Err(_) => return Err(EngineError::internal("KEY_HELPER_IO_FAILED")),
        };

        let rc = unsafe { macos_mach::flock(file.as_raw_fd(), macos_mach::LOCK_EX | macos_mach::LOCK_NB) };
        if rc != 0 {
            return Err(EngineError::validation("KEY_HELPER_BUSY"));
        }
        Ok(Self { _file: file })
    }
}

#[cfg(target_os = "macos")]
impl Drop for ExtractProcessLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = macos_mach::flock(self._file.as_raw_fd(), macos_mach::LOCK_UN);
        }
    }
}

#[cfg(target_os = "macos")]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { macos_mach::kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(1)
}

#[cfg(target_os = "macos")]
fn ensure_pid_not_stopped(pid: u32) {
    if pid == 0 {
        return;
    }
    if let Ok(out) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "state="])
        .output()
    {
        let st = String::from_utf8_lossy(&out.stdout);
        if st.trim().starts_with('T') {
            unsafe {
                let _ = macos_mach::kill(pid as i32, macos_mach::SIGCONT);
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn open_task_for_pid(pid: u32) -> Result<macos_mach::MachPortGuard, EngineError> {
    let mut task: u32 = 0;
    let kr = unsafe {
        macos_mach::task_for_pid(macos_mach::mach_task_self_, pid as i32, &mut task)
    };
    if kr != macos_mach::KERN_SUCCESS || task == 0 {
        if is_sip_enabled() == Some(true) {
            return Err(EngineError::validation("MACOS_SIP_PROTECTED"));
        }
        return Err(EngineError::validation(
            "NATIVE_WECHAT_CAPTURE_TARGET_ACCESS_DENIED",
        ));
    }
    Ok(macos_mach::MachPortGuard {
        port: task,
        owned: true,
    })
}

#[cfg(target_os = "macos")]
fn run_lldb_key_capture(
    wechat_pid: Option<u32>,
    wait_for_name: Option<&str>,
    launch: Option<Box<dyn Fn() -> Result<(), EngineError> + '_>>,
    targets: &[EncryptedDbTarget],
    verified: &mut BTreeMap<String, VerifiedDbKey>,
    had_existing_keys: bool,
    wait_secs: u64,
    opts: &ExtractionOptions,
) -> Result<(usize, usize, Option<String>), EngineError> {
    use std::os::unix::fs::OpenOptionsExt;

    let log = opts.log_file.as_deref();
    let wait_for_launch = wait_for_name.is_some();
    key_log(log, format!(
        "lldb: start mode={} pid={:?} name={:?} wait={}s",
        if wait_for_launch { "wait-for-launch" } else { "attach" },
        wechat_pid, wait_for_name, wait_secs
    ));
    let lldb_bin = Path::new("/usr/bin/lldb");
    if !lldb_bin.is_file() {
        return Err(EngineError::validation("MACOS_LLDB_UNAVAILABLE"));
    }

    let id_hex = new_uuid_v4().replace('-', "");
    let script_path = std::env::temp_dir().join(format!("weflow_lldb_{id_hex}.py"));
    let stop_file = std::env::temp_dir().join(format!("weflow_lldb_stop_{id_hex}.flag"));
    let burst_file = std::env::temp_dir().join(format!("weflow_lldb_burst_{id_hex}.flag"));
    let _script_guard = TempPathGuard(script_path.clone());
    let _stop_guard = TempPathGuard(stop_file.clone());
    let _burst_guard = TempPathGuard(burst_file.clone());

    let hot_secs = env_secs("WEFLOW_LLDB_HOT_SECS", 2.0, 0.0, 60.0);
    let burst_secs = env_secs("WEFLOW_LLDB_BURST_SECS", 1.5, 0.5, 10.0);
    let burst_interval = Duration::from_millis(
        (env_secs(
            "WEFLOW_LLDB_BURST_INTERVAL_SECS",
            LLDB_BURST_INTERVAL_SECS_DEFAULT,
            2.0,
            120.0,
        ) * 1000.0) as u64,
    );
    let max_bursts = env_secs(
        "WEFLOW_LLDB_MAX_BURSTS",
        LLDB_MAX_BURSTS_DEFAULT,
        0.0,
        240.0,
    ) as u32;

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&script_path)
            .map_err(|_| EngineError::internal("KEY_HELPER_IO_FAILED"))?;
        f.write_all(build_lldb_capture_script().as_bytes())
            .map_err(|_| EngineError::internal("KEY_HELPER_IO_FAILED"))?;
        f.sync_all()
            .map_err(|_| EngineError::internal("KEY_HELPER_IO_FAILED"))?;
    }

    write_phase_marker(opts.phase_file.as_deref(), "lldb_attaching");

    let import_cmd = format!("command script import {}", script_path.display());
    let max_internal_secs = wait_secs.saturating_add(if wait_for_launch { 45 } else { 15 });

    let mut args: Vec<String> = vec!["--no-lldbinit".to_string()];
    if let Some(name) = wait_for_name {
        // lldb waits for WeChat to appear and attaches at launch, before login
        // opens the databases; the breakpoints are installed while it is stopped.
        args.push("-o".to_string());
        args.push(format!("process attach --name {name} --waitfor"));
    } else {
        let pid = wechat_pid.ok_or_else(|| EngineError::internal("KEY_HELPER_STATE_INVALID"))?;
        args.push("-p".to_string());
        args.push(pid.to_string());
    }
    args.push("-o".to_string());
    args.push(import_cmd.clone());
    args.push("-o".to_string());
    args.push("process continue".to_string());

    key_log(log, format!("lldb: argv={args:?}"));
    let mut child = Command::new(lldb_bin)
        .args(&args)
        .env("WEFLOW_LLDB_STOP_FILE", &stop_file)
        .env("WEFLOW_LLDB_BURST_FILE", &burst_file)
        .env(
            "WEFLOW_LLDB_PARENT_PID",
            std::process::id().to_string(),
        )
        .env("WEFLOW_LLDB_MAX_SECS", max_internal_secs.to_string())
        .env("WEFLOW_LLDB_HOT_SECS", hot_secs.to_string())
        .env("WEFLOW_LLDB_BURST_SECS", burst_secs.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| EngineError::validation("MACOS_LLDB_UNAVAILABLE"))?;
    key_log(log, format!("lldb: spawned child pid={}", child.id()));

    if wait_for_launch {
        let Some(launch) = launch.as_ref() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(EngineError::internal("KEY_HELPER_STATE_INVALID"));
        };
        // Give lldb a moment to enter its wait-for-launch loop, then start WeChat
        // in the console user's GUI session.
        // lldb needs a moment to arm its wait-for-launch listener; launching too
        // early makes it miss the process forever (observed ~1 in 2 runs).
        std::thread::sleep(Duration::from_millis(2500));
        match launch() {
            Ok(()) => key_log(log, "lldb: wechat launch requested"),
            Err(error) => {
                key_log(log, format!("lldb: wechat launch failed: {}", error.code));
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    }

    let mut child_stdin = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| EngineError::internal("KEY_HELPER_IO_FAILED"))?;
    let stderr = child.stderr.take();

    enum PipeMsg {
        Stdout(String),
        Stderr(String),
        StdoutEof,
    }

    let (tx, rx) = mpsc::channel::<PipeMsg>();
    let tx_out = tx.clone();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx_out.send(PipeMsg::Stdout(line));
        }
        let _ = tx_out.send(PipeMsg::StdoutEof);
    });

    if let Some(err_pipe) = stderr {
        std::thread::spawn(move || {
            let reader = BufReader::new(err_pipe);
            for line in reader.lines().map_while(Result::ok) {
                let _ = tx.send(PipeMsg::Stderr(line));
            }
        });
    }

    let attach_deadline = Instant::now() + Duration::from_secs(if wait_for_launch { 25 } else { 15 });
    let mut capture_deadline: Option<Instant> = None;
    let mut ready = false;
    let mut wechat_pid = wechat_pid;
    let mut attach_error_msg = String::new();
    let mut candidates_checked = 0usize;
    let mut newly_matched = 0usize;
    let mut last_match_at: Option<Instant> = None;
    let mut seen_pbkdf2: HashSet<(String, String, u32)> = HashSet::new();
    let mut expand_shared_passphrase = false;
    let mut matched_passphrase_hex: Option<String> = None;
    let mut passive_seen = false;
    let mut bursts_requested = 0u32;
    let mut last_burst_at: Option<Instant> = None;
    let mut end_reason: &'static str = "unknown";
    let mut launch_retry_at: Option<Instant> = if wait_for_launch {
        Some(Instant::now() + Duration::from_secs(4))
    } else {
        None
    };

    if opts.verbose_cli {
        if wait_for_launch {
            eprintln!(
                "[weflow] 正在重启微信，并在其启动/自动登录的瞬间通过 lldb 捕获 WeChat 4.1+ / 4.2 数据库密钥（无需手动操作微信）..."
            );
        } else if let Some(pid) = wechat_pid {
            eprintln!(
                "[weflow] 正在通过 lldb 挂载微信进程 (PID {pid}) 以捕获 WeChat 4.1+ / 4.2 数据库密钥（最开始约 {hot_secs:.0} 秒微信会明显变慢，请先不要操作）..."
            );
        }
    }

    loop {
        if let Some(pp) = opts.parent_pid {
            if !is_pid_alive(pp) {
                end_reason = "parent_exited";
                break;
            }
        }
        if let Some(pf) = opts.phase_file.as_deref() {
            if !pf.exists() {
                end_reason = "phase_file_removed";
                break;
            }
        }
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            end_reason = "stop_requested";
            break;
        }
        if let Some(pid) = wechat_pid {
            if !is_pid_alive(pid) {
                end_reason = "wechat_exited";
                break;
            }
        }
        let now = Instant::now();
        if !ready && now >= attach_deadline {
            attach_error_msg = "lldb_attach_timeout".to_string();
            end_reason = "attach_timeout";
            break;
        }
        if let Some(deadline) = capture_deadline {
            if ready && now >= deadline {
                end_reason = "capture_deadline";
                break;
            }
        }
        if !ready && wait_for_launch {
            if let Some(retry_at) = launch_retry_at.take() {
                if now >= retry_at {
                    let running = find_wechat_pids().map(|p| !p.is_empty()).unwrap_or(false);
                    key_log(log, format!("lldb: launch check wechat_running={running}"));
                    if !running {
                        if let Some(launch) = launch.as_ref() {
                            match launch() {
                                Ok(()) => key_log(log, "lldb: wechat relaunch requested"),
                                Err(error) => key_log(log, format!("lldb: wechat relaunch failed: {}", error.code)),
                            }
                        }
                    }
                } else {
                    launch_retry_at = Some(retry_at);
                }
            }
        }
        if ready
            && should_stop_lldb_capture(
                targets,
                verified,
                had_existing_keys,
                newly_matched,
                last_match_at.map(|t| t.elapsed()),
                opts.settle_secs,
            )
        {
            end_reason = "settled";
            break;
        }

        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(PipeMsg::Stdout(line)) => {
                if let Some(ev) = parse_lldb_event_line(&line) {
                    match ev {
                        LldbEvent::Ready { bps, hooks: _, arch, pid } => {
                            // Attaching at launch often yields zero resolved
                            // locations until dyld loads CommonCrypto; the
                            // breakpoints are pending and resolve later.
                            ready = true;
                            wechat_pid = (pid != 0).then_some(pid);
                            capture_deadline = Some(Instant::now() + Duration::from_secs(wait_secs));
                            key_log(log, format!(
                                "lldb: ready bps={} wechat_pid={pid} arch={arch} pending={}",
                                bps,
                                bps == 0
                            ));
                            // The attach sweep still owns the debugger: tell the
                            // user to wait instead of asking for a search they
                            // cannot perform while WeChat is slowed down.
                            write_phase_marker(opts.phase_file.as_deref(), "lldb_capturing");
                            if opts.verbose_cli {
                                let (sm, st) = message_shard_progress(targets, verified);
                                let missing_shards: Vec<&str> = targets
                                    .iter()
                                    .filter(|t| {
                                        is_message_shard_rel_path(&t.rel_path)
                                            && !verified.contains_key(&t.rel_path)
                                    })
                                    .map(|t| t.rel_path.as_str())
                                    .collect();
                                eprintln!(
                                    "[weflow] lldb 已挂载（{} 个断点位置，当前消息分片 {}/{}）。最初约 {hot_secs:.0} 秒微信会明显变慢，请先不要操作；随后微信会自动恢复流畅，届时请按 ⌘F 全局搜索常见字（如“的”/“1”）并点开/滚动更早的历史聊天以解锁全部历史分片（按 Ctrl-C 可随时保存并安全分离）...",
                                    bps, sm, st
                                );
                                if !missing_shards.is_empty() {
                                    eprintln!("[weflow] 待解锁消息分片: {}", missing_shards.join(", "));
                                }
                            }
                        }
                        LldbEvent::RawKey(key_hex) => {
                            candidates_checked += 1;
                            let matched = try_match_raw_key_hex(targets, verified, &key_hex);
                            if !matched.is_empty() {
                                newly_matched += matched.len();
                                last_match_at = Some(Instant::now());
                                key_log(log, format!(
                                    "capture: raw key matched {:?} -> verified={}/{}",
                                    matched, verified.len(), targets.len()
                                ));
                                emit_lldb_shard_phase(opts.phase_file.as_deref(), targets, verified);
                                if let Some(out_p) = opts.incremental_out_path.as_deref() {
                                    let _ = write_all_keys_json(out_p, verified);
                                }
                                if opts.verbose_cli {
                                    for rel in matched {
                                        eprintln!(
                                            "[weflow] KEY FOUND ({}/{}) : {}",
                                            verified.len(),
                                            targets.len(),
                                            rel
                                        );
                                    }
                                }
                            }
                        }
                        LldbEvent::Pbkdf2 {
                            password_hex,
                            salt_hex,
                            rounds,
                        } => {
                            let dedup_key = (password_hex.clone(), salt_hex.clone(), rounds);
                            if seen_pbkdf2.insert(dedup_key) {
                                candidates_checked += 1;
                                let matched = try_match_pbkdf2_candidate(
                                    targets,
                                    verified,
                                    &password_hex,
                                    &salt_hex,
                                    rounds,
                                    &mut expand_shared_passphrase,
                                    &mut matched_passphrase_hex,
                                );
                                if !matched.is_empty() {
                                    newly_matched += matched.len();
                                    last_match_at = Some(Instant::now());
                                    key_log(log, format!(
                                        "capture: pbkdf2 matched {:?} rounds={rounds} -> verified={}/{}",
                                        matched, verified.len(), targets.len()
                                    ));
                                    emit_lldb_shard_phase(
                                        opts.phase_file.as_deref(),
                                        targets,
                                        verified,
                                    );
                                    if let Some(out_p) = opts.incremental_out_path.as_deref() {
                                        let _ = write_all_keys_json(out_p, verified);
                                    }
                                    if opts.verbose_cli {
                                        for rel in matched {
                                            eprintln!(
                                                "[weflow] KEY FOUND ({}/{}) : {}",
                                                verified.len(),
                                                targets.len(),
                                                rel
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        LldbEvent::Passive { bursts } => {
                            let first = !passive_seen;
                            passive_seen = true;
                            if first {
                                // Space the first sweep so the user gets a real
                                // responsive window before WeChat slows again.
                                last_burst_at = Some(Instant::now());
                                write_phase_marker(
                                    opts.phase_file.as_deref(),
                                    "lldb_capturing_passive",
                                );
                            }
                            if opts.verbose_cli {
                                eprintln!(
                                    "[weflow] 微信已恢复流畅（已补扫 {bursts} 次）。请按 ⌘F 搜索并打开/滚动更早的聊天；期间偶尔会有 1-2 秒短暂停顿，属正常现象..."
                                );
                            }
                        }
                        LldbEvent::Burst { n, secs } => {
                            if opts.verbose_cli {
                                eprintln!(
                                    "[weflow] 第 {n} 次短暂补扫（约 {secs:.1} 秒），此时微信会短暂卡顿..."
                                );
                            }
                        }
                        LldbEvent::Resolved { bps } => {
                            key_log(log, format!("lldb: breakpoints resolved bps={bps}"));
                        }
                        LldbEvent::Detached { .. } => {
                            end_reason = "debugger_detached";
                            break;
                        }
                        LldbEvent::Error(msg) => {
                            key_log(log, format!("lldb: script error {msg}"));
                            attach_error_msg = msg;
                            end_reason = "debugger_error";
                            break;
                        }
                    }
                } else {
                    let lower = line.to_ascii_lowercase();
                    if !ready
                        && (lower.contains("attach failed")
                            || lower.contains("unable to attach")
                            || lower.contains("no such process"))
                    {
                        key_log(log, format!("lldb: stdout attach failure: {line}"));
                        attach_error_msg = line;
                        end_reason = "attach_failed";
                        break;
                    }
                    if line.contains("error:") || line.contains("warning:") {
                        key_log(log, format!("lldb stdout: {line}"));
                    }
                }
            }
            Ok(PipeMsg::Stderr(err_line)) => {
                key_log(log, format!("lldb stderr: {err_line}"));
                let lower = err_line.to_ascii_lowercase();
                if !ready
                    && (lower.contains("attach failed")
                        || lower.contains("unable to attach")
                        || lower.contains("no such process")
                        || lower.contains("not permitted")
                        || lower.contains("denied"))
                {
                    attach_error_msg = err_line;
                    end_reason = "attach_failed";
                    break;
                }
            }
            Ok(PipeMsg::StdoutEof) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                end_reason = "debugger_exited";
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }

        // While parked on the cold PBKDF2 hooks, ask the debugger for a short
        // CCCrypt sweep now and then so databases that were already open before
        // the attach can still be sampled without pinning WeChat in the debugger.
        if ready
            && passive_seen
            && !burst_file.exists()
            && capture_deadline.map_or(true, |deadline| Instant::now() < deadline)
            && should_request_lldb_burst(
                passive_seen,
                targets.iter().any(|t| !verified.contains_key(&t.rel_path)),
                bursts_requested,
                max_bursts,
                last_burst_at.map(|t| t.elapsed()),
                burst_interval,
            )
            && fs::write(&burst_file, b"burst\n").is_ok()
        {
            bursts_requested += 1;
            last_burst_at = Some(Instant::now());
        }
    }

    key_log(log, format!(
        "lldb: loop ended reason={end_reason} ready={ready} verified={}/{} attach_error={:?}",
        verified.len(), targets.len(), attach_error_msg
    ));
    if let Ok(Some(status)) = child.try_wait() {
        key_log(log, format!("lldb: child already exited status={status}"));
    }

    // Signal clean detach via stop_file first so Python watchdog detaches cleanly.
    let _ = fs::write(&stop_file, b"stop\n");
    let wait_detach_start = Instant::now();
    let mut exited = false;
    while wait_detach_start.elapsed() < Duration::from_millis(2500) {
        if let Ok(Some(_)) = child.try_wait() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    if !exited {
        if let Some(mut stdin) = child_stdin.take() {
            let _ = stdin.write_all(
                b"settings set auto-confirm true\nprocess interrupt\nbreakpoint disable\nprocess detach\nquit\n",
            );
            let _ = stdin.flush();
        }
        let fallback_start = Instant::now();
        while fallback_start.elapsed() < Duration::from_millis(2500) {
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    } else {
        drop(child_stdin.take());
    }

    if !exited {
        let lldb_pid = child.id();
        unsafe {
            let _ = macos_mach::kill(lldb_pid as i32, macos_mach::SIGTERM);
        }
        let term_start = Instant::now();
        while term_start.elapsed() < Duration::from_millis(1500) {
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    if let Some(pid) = wechat_pid {
        ensure_pid_not_stopped(pid);
    }
    let _ = child.wait();
    key_log(log, format!(
        "lldb: capture finished verified={}/{}",
        verified.len(), targets.len()
    ));

    if !ready && !attach_error_msg.is_empty() && verified.is_empty() {
        if is_sip_enabled() == Some(true) {
            return Err(EngineError::validation("MACOS_SIP_PROTECTED"));
        }
        return Err(EngineError::validation("MACOS_LLDB_ATTACH_FAILED"));
    }

    Ok((candidates_checked, newly_matched, matched_passphrase_hex))
}

#[cfg(target_os = "macos")]
pub fn extract_keys_from_process_with_options(
    opts: ExtractionOptions,
) -> Result<KeyExtractionReport, EngineError> {
    if !opts.db_storage_root.is_dir() {
        return Err(EngineError::validation("SOURCE_DIRECTORY_UNREADABLE"));
    }

    let targets = collect_encrypted_dbs(&opts.db_storage_root);
    if targets.is_empty() {
        return Err(EngineError::validation("SOURCE_LAYOUT_NOT_FOUND"));
    }

    let log = opts.log_file.as_deref();
    key_log(log, format!(
        "=== capture start pid={} targets={} wait={}s restart={} existing={}",
        opts.requested_pid, targets.len(), opts.wait_secs, opts.restart_wechat, opts.existing_keys.len()
    ));
    let mut current_pid = resolve_target_wechat_pid(opts.requested_pid)?;
    let _proc_lock = ExtractProcessLock::acquire(current_pid)?;
    key_log(log, format!("resolved wechat pid={current_pid}"));

    let mut verified = opts.existing_keys.clone();
    let had_existing_keys = !verified.is_empty();
    let mut regions_scanned = 0usize;
    let mut bytes_scanned = 0u64;
    let mut raw_paired = 0usize;
    let mut raw_unpaired = 0usize;
    let mut used_memscan_match = false;

    if opts.method == ExtractionMethod::Memscan {
        let deadline = Instant::now() + Duration::from_secs(opts.wait_secs);
        let mut waiting_emitted = false;
        loop {
            let task_guard = open_task_for_pid(current_pid)?;
            if !waiting_emitted {
                write_phase_marker(opts.phase_file.as_deref(), "scanning");
            }
            let scan = scan_task_memory_for_keys(task_guard.port);
            drop(task_guard);

            regions_scanned = scan.regions_scanned;
            bytes_scanned = scan.bytes_scanned;
            raw_paired = scan.paired.len();
            raw_unpaired = scan.unpaired.len();

            let matched = match_and_verify_keys(&targets, &scan.paired, &scan.unpaired);
            for (k, v) in matched {
                verified.entry(k).or_insert(v);
            }

            let done = has_session_key(&verified) || (!verified.is_empty() && opts.wait_secs == 0);
            if done || opts.wait_secs == 0 || Instant::now() >= deadline {
                if verified.is_empty() {
                    return Err(EngineError::validation(if opts.wait_secs > 0 {
                        "KEY_CAPTURE_TIMEOUT"
                    } else {
                        "KEY_SCAN_NO_MATCH"
                    }));
                }
                let unmatched_dbs: Vec<String> = targets
                    .iter()
                    .filter(|t| !verified.contains_key(&t.rel_path))
                    .map(|t| t.rel_path.clone())
                    .collect();
                let session_key_hex = session_key_from_verified(&verified);
                return Ok(KeyExtractionReport {
                    ok: true,
                    error_code: String::new(),
                    pid: current_pid,
                    db_storage_root: opts.db_storage_root.to_string_lossy().to_string(),
                    total_encrypted_dbs: targets.len(),
                    matched_dbs: verified.len(),
                    regions_scanned,
                    bytes_scanned,
                    raw_paired_candidates: raw_paired,
                    raw_unpaired_candidates: raw_unpaired,
                    method: "mach_vm_scan".to_string(),
                    lldb_candidates_checked: 0,
                    session_key_hex,
                    wcdb_passphrase_hex: None,
                    keys: verified,
                    unmatched_dbs,
                });
            }

            if !waiting_emitted {
                write_phase_marker(opts.phase_file.as_deref(), "waiting_for_login");
                waiting_emitted = true;
            }
            std::thread::sleep(Duration::from_secs(2));
            if opts.requested_pid == 0 {
                if let Ok(next_pid) = resolve_target_wechat_pid(0) {
                    current_pid = next_pid;
                }
            }
        }
    }

    // Verify task_for_pid permission upfront in both Auto and Lldb modes.
    let task_guard = open_task_for_pid(current_pid)?;
    if opts.method == ExtractionMethod::Auto {
        write_phase_marker(opts.phase_file.as_deref(), "scanning");
        let scan = scan_task_memory_for_keys(task_guard.port);
        drop(task_guard);

        regions_scanned = scan.regions_scanned;
        bytes_scanned = scan.bytes_scanned;
        raw_paired = scan.paired.len();
        raw_unpaired = scan.unpaired.len();

        let matched = match_and_verify_keys(&targets, &scan.paired, &scan.unpaired);
        let before = verified.len();
        for (k, v) in matched {
            verified.entry(k).or_insert(v);
        }
        key_log(log, format!(
            "memscan regions={} bytes={} paired={} unpaired={} verified={}/{}",
            regions_scanned, bytes_scanned, raw_paired, raw_unpaired, verified.len(), targets.len()
        ));
        if verified.len() > before {
            used_memscan_match = true;
            if let Some(out_p) = opts.incremental_out_path.as_deref() {
                let _ = write_all_keys_json(out_p, &verified);
            }
        }

        let sufficient = verified.len() >= targets.len()
            || (!had_existing_keys && has_core_keys(&targets, &verified));
        key_log(log, format!("memscan sufficient={sufficient} verified={}/{}", verified.len(), targets.len()));
        if sufficient {
            let unmatched_dbs: Vec<String> = targets
                .iter()
                .filter(|t| !verified.contains_key(&t.rel_path))
                .map(|t| t.rel_path.clone())
                .collect();
            let session_key_hex = session_key_from_verified(&verified);
            return Ok(KeyExtractionReport {
                ok: true,
                error_code: String::new(),
                pid: current_pid,
                db_storage_root: opts.db_storage_root.to_string_lossy().to_string(),
                total_encrypted_dbs: targets.len(),
                matched_dbs: verified.len(),
                regions_scanned,
                bytes_scanned,
                raw_paired_candidates: raw_paired,
                raw_unpaired_candidates: raw_unpaired,
                method: "mach_vm_scan".to_string(),
                lldb_candidates_checked: 0,
                session_key_hex,
                wcdb_passphrase_hex: None,
                keys: verified,
                unmatched_dbs,
            });
        }
    } else {
        drop(task_guard);
    }

    // Stage 2: Automatic LLDB CommonCrypto capture (WeChat 4.1.10+ / 4.2.x).
    let lldb_wait_secs = if opts.wait_secs == 0 {
        90
    } else {
        opts.wait_secs.max(30)
    };
    let (lldb_candidates_checked, _newly_matched, wcdb_passphrase_hex) = if opts.restart_wechat {
        // WeChat derives the WCDB passphrase while it opens its database
        // connections. Relaunching it under the debugger captures that
        // derivation automatically: no UI scripting, no Accessibility grant and
        // no manual search inside WeChat.
        write_phase_marker(opts.phase_file.as_deref(), "restarting_wechat");
        if opts.verbose_cli {
            eprintln!(
                "[weflow] 正在重启微信，以便在其启动/自动登录的瞬间捕获数据库密钥（无需手动操作微信）..."
            );
        }
        // Resolve the executable name before WeChat is gone: newer builds use
        // "Weixin" instead of "WeChat" and lldb --waitfor must match it.
        let process_name = wechat_process_name().unwrap_or_else(|| "WeChat".to_string());
        key_log(log, format!("restart: resolved wechat process name={process_name}"));
        quit_wechat_for_restart()?;
        key_log(log, "restart: wechat exited, waiting for debugger attach at launch");
        // Let WeChat release its single-instance state before relaunching it.
        std::thread::sleep(Duration::from_millis(1200));
        let result = run_lldb_key_capture(
            None,
            Some(&process_name),
            Some(Box::new(launch_wechat_as_console_user)),
            &targets,
            &mut verified,
            had_existing_keys,
            lldb_wait_secs,
            &opts,
        );
        // WeChat is up again either way; track the new main pid for the report.
        match find_wechat_pids() {
            Ok(pids) if !pids.is_empty() => current_pid = pids[0],
            // Never leave the user without WeChat if the launch race was lost.
            _ => {
                let _ = launch_wechat_as_console_user();
            }
        }
        result?
    } else {
        run_lldb_key_capture(
            Some(current_pid),
            None,
            None,
            &targets,
            &mut verified,
            had_existing_keys,
            lldb_wait_secs,
            &opts,
        )?
    };

    key_log(log, format!(
        "capture: lldb candidates={} verified={}/{}",
        lldb_candidates_checked, verified.len(), targets.len()
    ));
    if verified.is_empty() {
        key_log(log, "capture failed: no verified keys");
        return Err(EngineError::validation("KEY_CAPTURE_TIMEOUT"));
    }
    // A restart capture that only recovered a few databases is a failed capture,
    // not a success: the caller must not connect with missing shard keys.
    if opts.restart_wechat && !has_core_keys(&targets, &verified) {
        key_log(log, format!(
            "capture incomplete: verified={}/{} core_keys_missing",
            verified.len(), targets.len()
        ));
        return Err(EngineError::validation("KEY_CAPTURE_INCOMPLETE"));
    }

    let method = if used_memscan_match {
        "mach_vm_scan+lldb_commoncrypto"
    } else {
        "lldb_commoncrypto"
    }
    .to_string();

    let unmatched_dbs: Vec<String> = targets
        .iter()
        .filter(|t| !verified.contains_key(&t.rel_path))
        .map(|t| t.rel_path.clone())
        .collect();
    let session_key_hex = session_key_from_verified(&verified);

    Ok(KeyExtractionReport {
        ok: true,
        error_code: String::new(),
        pid: current_pid,
        db_storage_root: opts.db_storage_root.to_string_lossy().to_string(),
        total_encrypted_dbs: targets.len(),
        matched_dbs: verified.len(),
        regions_scanned,
        bytes_scanned,
        raw_paired_candidates: raw_paired,
        raw_unpaired_candidates: raw_unpaired,
        method,
        lldb_candidates_checked,
        session_key_hex,
        wcdb_passphrase_hex,
        keys: verified,
        unmatched_dbs,
    })
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub fn extract_keys_from_process(
    requested_pid: u32,
    db_storage_root: &Path,
    wait_secs: u64,
    phase_file: Option<&Path>,
) -> Result<KeyExtractionReport, EngineError> {
    extract_keys_from_process_with_options(ExtractionOptions {
        requested_pid,
        db_storage_root: db_storage_root.to_path_buf(),
        wait_secs,
        phase_file: phase_file.map(|p| p.to_path_buf()),
        ..Default::default()
    })
}

#[cfg(target_os = "macos")]
fn shell_single_quote(arg: &str) -> Result<String, EngineError> {
    if arg.contains('\0') {
        return Err(EngineError::validation("DATABASE_KEY_ACQUISITION_REQUEST_INVALID"));
    }
    Ok(format!("'{}'", arg.replace('\'', "'\\''")))
}

#[cfg(target_os = "macos")]
pub fn invoke_privileged_key_extraction(
    pid: u32,
    db_storage_root: &Path,
    wait_secs: u64,
    existing_keys_path: Option<&Path>,
    on_phase: impl Fn(&str) + Send + 'static,
) -> Result<KeyExtractionReport, EngineError> {
    let phase_path = std::env::temp_dir().join(format!("weflow-key-phase-{}.txt", new_uuid_v4()));
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&phase_path)
            .map_err(|_| EngineError::internal("KEY_HELPER_IO_FAILED"))?;
    }
    let _phase_guard = TempPathGuard(phase_path.clone());

    // Restart WeChat for the capture unless explicitly opted out. This is what
    // makes the macOS flow fully automatic without any Accessibility permission.
    let restart_wechat = std::env::var("WEFLOW_NO_WECHAT_RESTART")
        .map(|value| value.trim() != "1")
        .unwrap_or(true);
    let log_path = key_extraction_log_path();

    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let stop_poller = stop.clone();
    let poll_path = phase_path.clone();

    let poller = std::thread::spawn(move || {
        let mut last = String::new();
        while !stop_poller.load(Ordering::SeqCst) {
            if let Ok(raw) = fs::read_to_string(&poll_path) {
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() && trimmed != last {
                    on_phase(&trimmed);
                    last = trimmed;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });

    if unsafe { macos_mach::geteuid() } == 0 {
        let existing_keys = existing_keys_path
            .filter(|p| p.is_file())
            .map(|p| {
                let targets = collect_encrypted_dbs(db_storage_root);
                load_existing_verified_keys(p, &targets)
            })
            .unwrap_or_default();
        let res = extract_keys_from_process_with_options(ExtractionOptions {
            requested_pid: pid,
            db_storage_root: db_storage_root.to_path_buf(),
            wait_secs,
            settle_secs: 8,
            method: ExtractionMethod::Auto,
            phase_file: Some(phase_path.clone()),
            parent_pid: None,
            existing_keys,
            verbose_cli: false,
            incremental_out_path: None,
            restart_wechat,
            log_file: log_path.clone(),
        });
        stop.store(true, Ordering::SeqCst);
        let _ = poller.join();
        return res;
    }

    let exe = std::env::current_exe()
        .map_err(|_| EngineError::internal("KEY_HELPER_PATH_INVALID"))?;

    let mut args = vec![
        exe.to_string_lossy().to_string(),
        "extract-keys".to_string(),
        "--pid".to_string(),
        pid.to_string(),
        "--db-dir".to_string(),
        db_storage_root.to_string_lossy().to_string(),
        "--wait".to_string(),
        wait_secs.to_string(),
        "--settle".to_string(),
        "8".to_string(),
        "--method".to_string(),
        "auto".to_string(),
        "--parent-pid".to_string(),
        std::process::id().to_string(),
        "--phase-file".to_string(),
        phase_path.to_string_lossy().to_string(),
        "--json".to_string(),
        "--no-write".to_string(),
        if restart_wechat {
            "--restart-wechat".to_string()
        } else {
            "--no-restart-wechat".to_string()
        },
    ];
    if let Some(merge_path) = existing_keys_path.filter(|p| p.is_file()) {
        args.push("--merge".to_string());
        args.push(merge_path.to_string_lossy().to_string());
    }
    if let Some(log_path) = log_path.as_ref() {
        args.push("--log-file".to_string());
        args.push(log_path.to_string_lossy().to_string());
    }

    let mut quoted = Vec::with_capacity(args.len());
    for a in &args {
        quoted.push(shell_single_quote(a)?);
    }
    let shell_cmd = quoted.join(" ");
    let applescript_cmd = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "do shell script \"{applescript_cmd}\" with administrator privileges without altering line endings"
    );

    let output = Command::new("osascript").args(["-e", &script]).output();

    stop.store(true, Ordering::SeqCst);
    let _ = poller.join();

    let out = output.map_err(|_| EngineError::internal("KEY_HELPER_START_FAILED"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
            return Err(EngineError::validation("MACOS_ADMIN_AUTH_CANCELED"));
        }
        return Err(EngineError::validation("KEY_HELPER_FAILED"));
    }

    let stdout_raw = String::from_utf8_lossy(&out.stdout).replace('\r', "\n");
    let json_line = stdout_raw
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with('{'))
        .ok_or_else(|| EngineError::internal("KEY_HELPER_OUTPUT_INVALID"))?;

    let report: KeyExtractionReport = serde_json::from_str(json_line)
        .map_err(|_| EngineError::internal("KEY_HELPER_OUTPUT_INVALID"))?;

    if !report.ok {
        let code = if report.error_code.is_empty() {
            "KEY_SCAN_NO_MATCH".to_string()
        } else {
            report.error_code
        };
        return Err(EngineError::validation(code));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pbkdf2_hmac_sha512_rfc_vector() {
        // Test vector: password="password", salt="salt", c=4096, dkLen=64 (RFC 7914 / Python hashlib)
        let derived = pbkdf2_hmac_sha512(b"password", b"salt", 4096, 64);
        assert_eq!(
            hex::encode(&derived[..16]),
            "d197b1b33db0143e018b12f3d1d1479e"
        );
    }

    #[test]
    fn test_scan_buffer_paired_and_unpaired_patterns() {
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let salt_hex = "aabbccddeeff00112233445566778899";
        let unpaired_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let blob = format!("junk_data x'{key_hex}{salt_hex}' middle X'{unpaired_hex}' end");

        let mut paired = HashSet::new();
        let mut unpaired = HashSet::new();
        scan_buffer_for_key_patterns(blob.as_bytes(), &mut paired, &mut unpaired);

        assert!(paired.contains(&(key_hex.to_string(), salt_hex.to_string())));
        assert!(unpaired.contains(&unpaired_hex.to_ascii_lowercase()));
    }

    #[test]
    fn test_sqlcipher4_verify_and_page_decrypt_roundtrip() {
        let tmp_dir = std::env::temp_dir().join(format!("weflow-sqlc4-test-{}", new_uuid_v4()));
        let _guard = TempPathGuard(tmp_dir.clone());
        let db_path = tmp_dir.join("session").join("session.db");
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();

        let key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let wrong_hex = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA key = \"x'{key_hex}'\";
                 PRAGMA cipher_page_size = 4096;
                 PRAGMA kdf_iter = 256000;
                 PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                 PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
                 CREATE TABLE SessionTable (username TEXT PRIMARY KEY, summary TEXT);
                 INSERT INTO SessionTable VALUES ('wxid_alice', '你好世界');"
            ))
            .unwrap();
        }

        let targets = collect_encrypted_dbs(&tmp_dir);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].rel_path, "session/session.db");

        let right_bytes = decode_32_byte_key(key_hex).unwrap();
        let wrong_bytes = decode_32_byte_key(wrong_hex).unwrap();
        assert!(verify_sqlcipher4_raw_key(&targets[0].page1, &right_bytes));
        assert!(!verify_sqlcipher4_raw_key(&targets[0].page1, &wrong_bytes));

        let out_path = tmp_dir.join("decrypted").join("session").join("session.db");
        let stats = decrypt_database_file(&db_path, &tmp_dir, out_path.as_path(), key_hex, None)
            .expect("decrypt_database_file should succeed");
        assert!(stats.tables.contains(&"SessionTable".to_string()));

        let plain = Connection::open_with_flags(&out_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let summary: String = plain
            .query_row("SELECT summary FROM SessionTable WHERE username='wxid_alice'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(summary, "你好世界");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_mach_vm_struct_layout_and_self_scan() {
        assert_eq!(std::mem::size_of::<macos_mach::VmRegionBasicInfo64>(), 36);
        assert_eq!(macos_mach::VM_REGION_BASIC_INFO_COUNT_64, 9);

        let tmp_dir = std::env::temp_dir().join(format!("weflow-mach-self-{}", new_uuid_v4()));
        let _guard = TempPathGuard(tmp_dir.clone());
        let db_path = tmp_dir.join("contact").join("contact.db");
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();

        let key_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA key = \"x'{key_hex}'\";
                 PRAGMA cipher_page_size = 4096;
                 PRAGMA kdf_iter = 256000;
                 PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                 PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
                 CREATE TABLE contact (username TEXT PRIMARY KEY, nick_name TEXT);
                 INSERT INTO contact VALUES ('wxid_bob', 'Bob');"
            ))
            .unwrap();
        }

        let targets = collect_encrypted_dbs(&tmp_dir);
        assert_eq!(targets.len(), 1);
        let salt_hex = targets[0].salt_hex.clone();

        // Place the exact WeChat/WCDB pragma literal in our process heap memory
        let pragma_bytes = format!("x'{key_hex}{salt_hex}'").into_bytes();
        std::hint::black_box(&pragma_bytes);

        let self_task = unsafe { macos_mach::mach_task_self_ };
        let scan = scan_task_memory_for_keys(self_task);
        assert!(scan.regions_scanned > 0);
        assert!(scan.bytes_scanned > 0);
        assert!(
            scan.paired.contains(&(key_hex.to_string(), salt_hex.clone())),
            "self-scan must find heap x'<96hex>' key+salt literal"
        );

        let verified = match_and_verify_keys(&targets, &scan.paired, &scan.unpaired);
        let entry = verified
            .get("contact/contact.db")
            .expect("contact/contact.db key must verify");
        assert_eq!(entry.enc_key, key_hex);
        assert!(entry.verified_hmac);
        drop(pragma_bytes);
    }

    #[test]
    fn test_scan_buffer_extended_hex_lengths() {
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let salt_hex = "11223344556677889900aabbccddeeff";
        let mid_64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mid_32 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let unp_hex = "9999999999999999999999999999999999999999999999999999999999999999";

        let s128 = format!("x'{key_hex}{mid_32}{salt_hex}'");
        let s192 = format!("X'{key_hex}{mid_64}{mid_32}{salt_hex}'");
        let blob = format!("{s128} | {s192} | x'{unp_hex}' | x'abcd'");

        let mut paired = HashSet::new();
        let mut unpaired = HashSet::new();
        scan_buffer_for_key_patterns(blob.as_bytes(), &mut paired, &mut unpaired);

        assert!(paired.contains(&(key_hex.to_string(), salt_hex.to_string())));
        assert!(unpaired.contains(unp_hex));
        assert!(!unpaired.contains("abcd"));
    }

    #[test]
    fn test_parse_lldb_event_lines() {
        assert_eq!(
            parse_lldb_event_line(r#"WEFLOW_LLDB_READY {"bps":4,"hooks":4,"arch":"arm64-apple-macosx","pid":4242}"#),
            Some(LldbEvent::Ready {
                bps: 4,
                hooks: 4,
                arch: "arm64-apple-macosx".to_string(),
                pid: 4242,
            })
        );
        let k = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        assert_eq!(
            parse_lldb_event_line(&format!(r#"WEFLOW_KEY_RAW {{"k":"{}"}}"#, k.to_ascii_uppercase())),
            Some(LldbEvent::RawKey(k.to_string()))
        );
        assert_eq!(
            parse_lldb_event_line(
                r#"WEFLOW_KEY_PBKDF2 {"p":"deadbeef","s":"00112233445566778899aabbccddeeff","r":256000}"#
            ),
            Some(LldbEvent::Pbkdf2 {
                password_hex: "deadbeef".to_string(),
                salt_hex: "00112233445566778899aabbccddeeff".to_string(),
                rounds: 256_000,
            })
        );
        assert_eq!(
            parse_lldb_event_line(r#"WEFLOW_LLDB_PASSIVE {"bursts":2}"#),
            Some(LldbEvent::Passive { bursts: 2 })
        );
        assert_eq!(
            parse_lldb_event_line(r#"WEFLOW_LLDB_BURST {"n":3,"secs":1.5}"#),
            Some(LldbEvent::Burst { n: 3, secs: 1.5 })
        );
        assert_eq!(
            parse_lldb_event_line(r#"WEFLOW_LLDB_RESOLVED {"bps":12}"#),
            Some(LldbEvent::Resolved { bps: 12 })
        );
        assert_eq!(
            parse_lldb_event_line(r#"WEFLOW_LLDB_DETACHED {"ok":true}"#),
            Some(LldbEvent::Detached { ok: true })
        );
        assert_eq!(
            parse_lldb_event_line(r#"WEFLOW_LLDB_ERROR {"msg":"attach_failed"}"#),
            Some(LldbEvent::Error("attach_failed".to_string()))
        );
        assert_eq!(parse_lldb_event_line("(lldb) Process 1234 resuming"), None);
    }

    #[test]
    fn test_pbkdf2_256000_candidate_verification() {
        let tmp_dir = std::env::temp_dir().join(format!("weflow-pbkdf2-test-{}", new_uuid_v4()));
        let _guard = TempPathGuard(tmp_dir.clone());
        let db_path = tmp_dir.join("session").join("session.db");
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();

        let passphrase = "test-master-passphrase";
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA key = '{passphrase}';
                 PRAGMA cipher_page_size = 4096;
                 PRAGMA kdf_iter = 256000;
                 PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                 PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
                 CREATE TABLE SessionTable (username TEXT PRIMARY KEY);
                 INSERT INTO SessionTable VALUES ('wxid_pbkdf2');"
            ))
            .unwrap();
        }

        let targets = collect_encrypted_dbs(&tmp_dir);
        assert_eq!(targets.len(), 1);
        let salt_hex = targets[0].salt_hex.clone();
        let pwd_hex = hex::encode(passphrase.as_bytes());

        let mut verified = BTreeMap::new();
        let mut expanded = false;
        let mut matched_pass = None;
        let matched = try_match_pbkdf2_candidate(
            &targets,
            &mut verified,
            &pwd_hex,
            &salt_hex,
            256_000,
            &mut expanded,
            &mut matched_pass,
        );
        assert_eq!(matched, vec!["session/session.db".to_string()]);
        assert_eq!(matched_pass.as_deref(), Some(pwd_hex.as_str()));
        let entry = verified.get("session/session.db").unwrap();
        assert!(entry.verified_hmac);
        assert_eq!(entry.salt, salt_hex);
    }

    #[test]
    fn test_shared_passphrase_derives_every_database_key() {
        let tmp_dir = std::env::temp_dir().join(format!("weflow-shared-pass-{}", new_uuid_v4()));
        let _guard = TempPathGuard(tmp_dir.clone());
        let passphrase = "shared-master-passphrase";
        let relatives = [
            "session/session.db",
            "message/message_0.db",
            "message/message_1.db",
        ];
        for rel in relatives {
            let path = tmp_dir.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA key = '{passphrase}';
                 PRAGMA cipher_page_size = 4096;
                 PRAGMA kdf_iter = 256000;
                 PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                 PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
                 CREATE TABLE t (id INTEGER PRIMARY KEY);
                 INSERT INTO t VALUES (1);"
            ))
            .unwrap();
        }

        let targets = collect_encrypted_dbs(&tmp_dir);
        assert_eq!(targets.len(), relatives.len());
        // SQLCipher derives a random salt per database file.
        assert_ne!(targets[0].salt_hex, targets[1].salt_hex);

        let session = targets
            .iter()
            .find(|t| t.rel_path == "session/session.db")
            .unwrap();
        let pwd_hex = hex::encode(passphrase.as_bytes());
        let mut verified = BTreeMap::new();
        let mut expanded = false;
        let mut matched_pass = None;
        // Only one (passphrase, salt) pair is captured: the other shards were
        // never opened by WeChat, yet their keys must still be derived.
        let matched = try_match_pbkdf2_candidate(
            &targets,
            &mut verified,
            &pwd_hex,
            &session.salt_hex,
            256_000,
            &mut expanded,
            &mut matched_pass,
        );
        assert!(expanded);
        assert_eq!(matched_pass.as_deref(), Some(pwd_hex.as_str()));
        assert_eq!(matched.len(), relatives.len());
        assert_eq!(verified.len(), relatives.len());
        for rel in relatives {
            assert!(verified.contains_key(rel), "missing {rel}");
        }

        // A second captured pair must not trigger the expensive derivation again.
        let mut expanded_again = true;
        let again = try_match_pbkdf2_candidate(
            &targets,
            &mut verified,
            &pwd_hex,
            &session.salt_hex,
            256_000,
            &mut expanded_again,
            &mut matched_pass,
        );
        assert!(again.is_empty());

        // --merge vault case: even if session/session.db already exists in
        // `verified`, matching its (passphrase, salt) still records the master
        // passphrase and derives any remaining unkeyed shards.
        let mut partial_verified = BTreeMap::new();
        partial_verified.insert(
            "session/session.db".to_string(),
            verified.get("session/session.db").unwrap().clone(),
        );
        let mut partial_expanded = false;
        let mut partial_pass = None;
        let partial_matched = try_match_pbkdf2_candidate(
            &targets,
            &mut partial_verified,
            &pwd_hex,
            &session.salt_hex,
            256_000,
            &mut partial_expanded,
            &mut partial_pass,
        );
        assert!(partial_expanded);
        assert_eq!(partial_pass.as_deref(), Some(pwd_hex.as_str()));
        assert_eq!(partial_matched.len(), 2);
        assert_eq!(partial_verified.len(), relatives.len());
    }

    #[test]
    fn test_lldb_capture_script_python_syntax() {
        let tmp_dir = std::env::temp_dir().join(format!("weflow-py-syntax-{}", new_uuid_v4()));
        let _guard = TempPathGuard(tmp_dir.clone());
        fs::create_dir_all(&tmp_dir).unwrap();
        let py_path = tmp_dir.join("weflow_lldb_syntax.py");
        fs::write(&py_path, build_lldb_capture_script()).unwrap();

        let out = Command::new("python3")
            .args(["-m", "py_compile", py_path.to_str().unwrap()])
            .output()
            .expect("python3 must be available");
        assert!(
            out.status.success(),
            "py_compile failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_lldb_stop_and_settle_decisions() {
        let mk_target = |rel: &str| EncryptedDbTarget {
            rel_path: rel.to_string(),
            full_path: PathBuf::from(rel),
            salt_hex: "00".repeat(16),
            page1: vec![0u8; SQLCIPHER_PAGE_SIZE],
        };
        let mk_key = || VerifiedDbKey {
            enc_key: "11".repeat(32),
            salt: "00".repeat(16),
            verified_hmac: true,
        };

        let targets = vec![
            mk_target("session/session.db"),
            mk_target("contact/contact.db"),
            mk_target("message/message_0.db"),
            mk_target("message/message_1.db"),
            mk_target("sns/sns.db"),
        ];

        let mut verified = BTreeMap::new();
        verified.insert("session/session.db".to_string(), mk_key());
        verified.insert("contact/contact.db".to_string(), mk_key());
        verified.insert("message/message_0.db".to_string(), mk_key());
        // Only 1/2 message shards captured: wait >= 25s quiet window before settling
        assert!(!should_stop_lldb_capture(&targets, &verified, false, 3, Some(Duration::from_secs(10)), 8));
        assert!(should_stop_lldb_capture(&targets, &verified, false, 3, Some(Duration::from_secs(26)), 8));

        // Re-run with existing partial shards and 0 newly matched -> do not stop even at 30s
        assert!(!should_stop_lldb_capture(&targets, &verified, true, 0, Some(Duration::from_secs(30)), 8));

        // Re-run where message_1 is newly captured -> all 2/2 message shards done -> settle at >= 8s
        verified.insert("message/message_1.db".to_string(), mk_key());
        assert!(!should_stop_lldb_capture(&targets, &verified, true, 1, Some(Duration::from_secs(5)), 8));
        assert!(should_stop_lldb_capture(&targets, &verified, true, 1, Some(Duration::from_secs(9)), 8));

        // All targets found (including optional sns.db) -> stop immediately even at 0s
        verified.insert("sns/sns.db".to_string(), mk_key());
        assert!(should_stop_lldb_capture(&targets, &verified, true, 2, Some(Duration::from_secs(0)), 8));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_lldb_burst_scheduling() {
        let interval = Duration::from_secs(10);
        // Only a passive listener may request a sweep.
        assert!(!should_request_lldb_burst(false, true, 0, 5, None, interval));
        // Missing targets with no earlier burst -> request one now.
        assert!(should_request_lldb_burst(true, true, 0, 5, None, interval));
        // Bursts stay spaced out so WeChat is usable between them.
        assert!(!should_request_lldb_burst(true, true, 1, 5, Some(Duration::from_secs(9)), interval));
        assert!(should_request_lldb_burst(true, true, 1, 5, Some(Duration::from_secs(10)), interval));
        // Nothing missing, or the burst budget is spent -> stay passive.
        assert!(!should_request_lldb_burst(true, false, 0, 5, None, interval));
        assert!(!should_request_lldb_burst(true, true, 5, 5, None, interval));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_extract_lock_single_instance() {
        let fake_pid = 999_900 + (std::process::id() % 99);
        let lock1 = ExtractProcessLock::acquire(fake_pid).expect("first lock should succeed");
        let second = ExtractProcessLock::acquire(fake_pid);
        assert!(second.is_err());
        assert_eq!(second.err().unwrap().code, "KEY_HELPER_BUSY");
        drop(lock1);
        let lock3 = ExtractProcessLock::acquire(fake_pid);
        assert!(lock3.is_ok());
        drop(lock3);
        let _ = fs::remove_file(format!("/tmp/weflow-extract-keys-pid-{fake_pid}.lock"));
    }
}
