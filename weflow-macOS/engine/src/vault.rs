use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::protocol::EngineError;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[derive(Debug, Clone)]
pub struct EnginePaths {
    pub data_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub root_key_file: PathBuf,
    pub snapshot_root: PathBuf,
    pub artifact_dir: PathBuf,
    pub media_cache_root: PathBuf,
    pub ffmpeg_path: Option<PathBuf>,
    pub installation_id: String,
}

impl EnginePaths {
    pub fn from_env() -> Self {
        let data_dir = env_path("ALPHA_DATA_DIR")
            .unwrap_or_else(|| std::env::temp_dir().join("weflow-lite-data"));
        let vault_dir =
            env_path("ALPHA_NATIVE_VAULT_DIR").unwrap_or_else(|| data_dir.join("vault"));
        let root_key_file = env_path("ALPHA_NATIVE_VAULT_ROOT_KEY_FILE")
            .or_else(|| env_path("ALPHA_NATIVE_VAULT_TICKET_KEY_FILE"))
            .unwrap_or_else(|| vault_dir.join("vault-root.key"));
        let snapshot_root =
            env_path("ALPHA_WCDB_SNAPSHOT_ROOT").unwrap_or_else(|| data_dir.join("snapshots"));
        let artifact_dir =
            env_path("ALPHA_ARTIFACT_DIR").unwrap_or_else(|| data_dir.join("artifacts"));
        let media_cache_root =
            env_path("ALPHA_MEDIA_CACHE_ROOT").unwrap_or_else(|| data_dir.join("media-cache"));
        let ffmpeg_path = env_path("ALPHA_FFMPEG_PATH").or_else(detect_ffmpeg);
        let installation_id = std::env::var("ALPHA_LICENSE_INSTALLATION_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

        Self {
            data_dir,
            vault_dir,
            root_key_file,
            snapshot_root,
            artifact_dir,
            media_cache_root,
            ffmpeg_path,
            installation_id,
        }
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

pub fn detect_ffmpeg() -> Option<PathBuf> {
    if let Some(env_p) = env_path("ALPHA_FFMPEG_PATH") {
        if env_p.is_file() {
            return Some(env_p);
        }
    }
    for candidate in ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg", "/usr/bin/ffmpeg"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn new_uuid_v4() -> String {
    uuid::Uuid::new_v4().to_string().to_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredAccount {
    pub id: String,
    pub data_source_path: String,
    #[serde(default)]
    pub session_identity: Option<String>,
    // New namespace only after the user explicitly re-registers a replaced file.
    #[serde(default)]
    pub storage_id: Option<String>,
    pub source_profile: String,
    pub subject_id: String,
    pub display_name: String,
    pub avatar_uri: String,
    pub schema_profile: String,
    pub handle_generation: u64,
    pub active_handle_generation: u64,
    pub selected: bool,
    pub open: bool,
    pub usable: bool,
    pub verified: bool,
    pub last_probe_at_unix_ms: Option<i64>,
    pub last_error_code: String,
    pub handle_error_code: String,
    pub database_key_hex: Option<String>,
    #[serde(default)]
    pub per_db_keys: HashMap<String, String>,
    #[serde(default)]
    pub wcdb_passphrase_hex: Option<String>,
    pub image_xor_key: Option<u8>,
    pub image_aes_key: Option<Vec<u8>>,
    #[serde(default)]
    pub image_sample_uri: String,
}

impl StoredAccount {
    pub fn storage_id(&self) -> &str {
        self.storage_id.as_deref().unwrap_or(&self.id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIntegrationApp {
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub all_conversations: bool,
    pub conversation_ids: Vec<String>,
    pub operations: Vec<String>,
    pub start_time_unix_ms: Option<i64>,
    pub end_time_unix_ms: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub credential_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredScheduleOptions {
    pub output_directory: String,
    pub output_layout: String,
    pub conflict_policy: String,
    pub display_name_preference: String,
    pub xlsx_columns: Vec<String>,
    pub avatars: bool,
    pub message_types: Vec<String>,
    pub media_kinds: Vec<String>,
    pub voice_transcripts: bool,
    pub range_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSchedule {
    pub account_id: String,
    pub schedule_id: String,
    pub conversation_id: String,
    pub formats: Vec<String>,
    pub include_media: bool,
    pub interval_seconds: u64,
    pub lookback_seconds: u64,
    pub next_run_unix_ms: i64,
    pub enabled: bool,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub conversation_ids: Vec<String>,
    pub options: Option<StoredScheduleOptions>,
    pub stop_at_unix_ms: Option<i64>,
    pub max_runs: u32,
    pub success_count: u32,
    pub last_success_unix_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRun {
    pub account_id: String,
    pub schedule_id: String,
    pub run_id: String,
    pub conversation_id: String,
    pub state: String,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub finished_at_unix_ms: Option<i64>,
    pub artifact_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAttempt {
    pub account_id: String,
    pub schedule_id: String,
    pub attempt_id: String,
    pub conversation_id: String,
    pub occurrence_unix_ms: i64,
    pub state: String,
    pub reason_code: String,
    pub run_id: String,
    pub preparation_count: u32,
    pub revision: u64,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub export_center: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultState {
    #[serde(default)]
    pub accounts: Vec<StoredAccount>,
    #[serde(default)]
    pub applications: Vec<StoredIntegrationApp>,
    #[serde(default)]
    pub schedules: Vec<StoredSchedule>,
    #[serde(default)]
    pub runs: Vec<StoredRun>,
    #[serde(default)]
    pub attempts: Vec<StoredAttempt>,
}

pub struct VaultStore {
    paths: EnginePaths,
    key: [u8; 32],
    state: Mutex<VaultState>,
}

impl VaultStore {
    pub fn open(paths: EnginePaths) -> Result<Arc<Self>, EngineError> {
        fs::create_dir_all(&paths.data_dir)
            .map_err(|_| EngineError::internal("RUNTIME_DATA_DIR_UNWRITABLE"))?;
        fs::create_dir_all(&paths.vault_dir)
            .map_err(|_| EngineError::internal("RUNTIME_DATA_DIR_UNWRITABLE"))?;
        fs::create_dir_all(&paths.snapshot_root)
            .map_err(|_| EngineError::internal("RUNTIME_DATA_DIR_UNWRITABLE"))?;
        fs::create_dir_all(&paths.artifact_dir)
            .map_err(|_| EngineError::internal("RUNTIME_DATA_DIR_UNWRITABLE"))?;
        fs::create_dir_all(&paths.media_cache_root)
            .map_err(|_| EngineError::internal("RUNTIME_DATA_DIR_UNWRITABLE"))?;

        let key = load_or_create_root_key(&paths.root_key_file)?;
        let state_path = paths.vault_dir.join("vault-state.enc");
        let state = if state_path.exists() {
            load_encrypted_state(&state_path, &key)?
        } else {
            VaultState::default()
        };

        Ok(Arc::new(Self {
            paths,
            key,
            state: Mutex::new(state),
        }))
    }

    pub fn paths(&self) -> &EnginePaths {
        &self.paths
    }

    pub fn read<T>(&self, f: impl FnOnce(&VaultState) -> T) -> T {
        let guard = self.state.lock().expect("vault mutex poisoned");
        f(&guard)
    }

    pub fn mutate<T>(&self, f: impl FnOnce(&mut VaultState) -> Result<T, EngineError>) -> Result<T, EngineError> {
        let mut guard = self.state.lock().expect("vault mutex poisoned");
        let mut draft = guard.clone();
        let result = f(&mut draft)?;
        self.save_locked(&draft)?;
        *guard = draft;
        Ok(result)
    }

    fn save_locked(&self, state: &VaultState) -> Result<(), EngineError> {
        let state_path = self.paths.vault_dir.join("vault-state.enc");
        let json = serde_json::to_vec(state).map_err(|_| EngineError::internal("VAULT_SAVE_FAILED"))?;
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| EngineError::internal("VAULT_KEY_INVALID"))?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, json.as_slice())
            .map_err(|_| EngineError::internal("VAULT_ENCRYPT_FAILED"))?;

        let mut blob = Vec::with_capacity(4 + 12 + ciphertext.len());
        blob.extend_from_slice(b"WFL1");
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);

        let tmp = self
            .paths
            .vault_dir
            .join(format!("vault-state.{}.tmp", new_uuid_v4()));
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut file = opts
                .open(&tmp)
                .map_err(|_| EngineError::internal("VAULT_WRITE_FAILED"))?;
            file.write_all(&blob)
                .map_err(|_| EngineError::internal("VAULT_WRITE_FAILED"))?;
            file.sync_all()
                .map_err(|_| EngineError::internal("VAULT_WRITE_FAILED"))?;
        }
        fs::rename(&tmp, &state_path).map_err(|_| EngineError::internal("VAULT_RENAME_FAILED"))?;
        Ok(())
    }
}

fn load_or_create_root_key(path: &Path) -> Result<[u8; 32], EngineError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| EngineError::internal("VAULT_DIRECTORY_UNWRITABLE"))?;
    }
    if path.exists() {
        let bytes = fs::read(path).map_err(|_| EngineError::internal("VAULT_KEY_UNREADABLE"))?;
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            #[cfg(unix)]
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            return Ok(key);
        }
        if bytes.len() == 64 || bytes.len() == 65 {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if let Ok(decoded) = hex::decode(text.trim()) {
                    if decoded.len() == 32 {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&decoded);
                        return Ok(key);
                    }
                }
            }
        }
        return Err(EngineError::internal("VAULT_ROOT_KEY_INVALID"));
    }

    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let tmp = path.with_extension(format!("tmp-{}", new_uuid_v4()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&tmp)
            .map_err(|_| EngineError::internal("VAULT_KEY_CREATE_FAILED"))?;
        file.write_all(&key)
            .map_err(|_| EngineError::internal("VAULT_KEY_CREATE_FAILED"))?;
        file.sync_all()
            .map_err(|_| EngineError::internal("VAULT_KEY_CREATE_FAILED"))?;
    }
    fs::rename(&tmp, path).map_err(|_| EngineError::internal("VAULT_KEY_CREATE_FAILED"))?;
    Ok(key)
}

fn load_encrypted_state(path: &Path, key: &[u8; 32]) -> Result<VaultState, EngineError> {
    let bytes = fs::read(path).map_err(|_| EngineError::internal("VAULT_READ_FAILED"))?;
    if bytes.len() < 4 + 12 + 16 || &bytes[0..4] != b"WFL1" {
        return Err(EngineError::internal("VAULT_STATE_INVALID"));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| EngineError::internal("VAULT_KEY_INVALID"))?;
    let nonce = Nonce::from_slice(&bytes[4..16]);
    let plaintext = cipher
        .decrypt(nonce, &bytes[16..])
        .map_err(|_| EngineError::internal("VAULT_DECRYPT_FAILED"))?;
    serde_json::from_slice(&plaintext).map_err(|_| EngineError::internal("VAULT_STATE_INVALID"))
}
