use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use crate::key_extract;
use crate::protocol::alpha::engine::v1::{
    Account, AccountHandleState, AccountState, AcquireDatabaseKeyRequest,
    AcquireDatabaseKeyResponse, ContactsRequest, ContactsResponse, Conversation,
    DatabaseKeyAcquisitionEvent, DiscoverAccountsRequest, DiscoverAccountsResponse,
    GetApplicationLockStatusResponse, ImportDatabaseKeyRequest, ImportDatabaseKeyResponse,
    ListAccountsResponse, ListConversationsRequest, ListConversationsResponse,
    ListMessagesRequest, ListMessagesResponse, Message, ReadAccountDataKeyRequest,
    ReadAccountDataKeyResponse, RemoveAccountRequest, RemoveAccountResponse,
    ResetApplicationLockRequest, ResetApplicationLockResponse, SearchMessagesRequest,
    SearchMessagesResponse, SearchResult, SelectAccountRequest, SelectAccountResponse,
    UnlockApplicationResponse, WatchDatabaseKeyAcquisitionRequest,
    WatchDatabaseKeyAcquisitionResponse,
};
use crate::protocol::alpha::key::v1::{
    KeyAcquisitionMode, KeyAcquisitionPhase, KeyCandidateEvidence,
};
use crate::protocol::alpha::native::v1::{
    ClassifiedContact, ContactCategoryCount, ContactDirectoryPage, ContactLookupResult,
    ListContactsResponse, NativeContactRecord,
};
use crate::protocol::alpha::security::v1::{
    ApplicationLockAvailability, ApplicationLockHardwareProtection, ApplicationLockStatus,
};
use crate::protocol::EngineError;
use crate::source_identity;
use crate::vault::{new_uuid_v4, now_unix_ms, StoredAccount, VaultStore};
use crate::wcdb::{
    clean_account_subject_id, detect_self_username, discover_storage_roots, inspect_layout,
    is_plaintext_sqlite, load_optional_user_keys, open_db_readonly, parse_keys_json_str,
    read_contacts_all, read_conversation_messages, read_conversations_all, MessageShardPool,
    CONTACT_CATEGORIES,
};

static ACQUISITION_EVENTS: Mutex<Option<HashMap<String, Vec<DatabaseKeyAcquisitionEvent>>>> =
    Mutex::new(None);
static ACTIVE_ACQUISITIONS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

struct ActiveAcquisitionGuard(String);
impl Drop for ActiveAcquisitionGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = ACTIVE_ACQUISITIONS.lock() {
            if let Some(set) = guard.as_mut() {
                set.remove(&self.0);
            }
        }
    }
}

fn record_acq_event(
    account_id: &str,
    phase: KeyAcquisitionPhase,
    step: u32,
    total: u32,
    message_key: &str,
    terminal: bool,
    error_code: &str,
) {
    let mut guard = ACQUISITION_EVENTS.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    let list = map.entry(account_id.to_string()).or_default();
    let seq = (list.len() as u64) + 1;
    list.push(DatabaseKeyAcquisitionEvent {
        event_seq: seq,
        phase: phase as i32,
        completed_steps: step,
        total_steps: total,
        message_key: message_key.to_string(),
        terminal,
        error_code: error_code.to_string(),
    });
}

pub fn default_app_lock_status() -> ApplicationLockStatus {
    ApplicationLockStatus {
        detected: true,
        usable: true,
        enabled: false,
        verified: true,
        locked: false,
        availability: ApplicationLockAvailability::NotProvisioned as i32,
        hardware_protection: ApplicationLockHardwareProtection::SoftwareBacked as i32,
        provider: "file".to_string(),
        error_code: String::new(),
        hello_configured: false,
        hello_available: false,
        password_configured: false,
        password_retry_after_ms: 0,
        password_failed_attempts: 0,
    }
}

pub fn to_wire_account(acc: &StoredAccount) -> Account {
    let state = if acc.open && acc.usable {
        AccountState::Ready as i32
    } else if !acc.last_error_code.is_empty() && !acc.usable {
        AccountState::Degraded as i32
    } else {
        AccountState::Discovered as i32
    };

    let handle_state = if acc.open {
        AccountHandleState::Open as i32
    } else if !acc.usable {
        AccountHandleState::WaitingForKey as i32
    } else if !acc.handle_error_code.is_empty() {
        AccountHandleState::Error as i32
    } else {
        AccountHandleState::Inactive as i32
    };

    Account {
        id: acc.id.clone(),
        source_profile: acc.source_profile.clone(),
        subject_id: acc.subject_id.clone(),
        display_name: acc.display_name.clone(),
        avatar_uri: acc.avatar_uri.clone(),
        capabilities: vec![
            "chat".to_string(),
            "contacts".to_string(),
            "export".to_string(),
            "analytics".to_string(),
            "annual-report".to_string(),
            "dual-report".to_string(),
            "image-decrypt".to_string(),
            "integration".to_string(),
        ],
        schema_profile: if acc.schema_profile.is_empty() {
            "wechat-v4".to_string()
        } else {
            acc.schema_profile.clone()
        },
        state,
        handle_generation: acc.handle_generation,
        last_probe_at_unix_ms: acc.last_probe_at_unix_ms,
        last_error_code: acc.last_error_code.clone(),
        selected: acc.selected,
        handle_state,
        active_handle_generation: acc.active_handle_generation,
        handle_error_code: acc.handle_error_code.clone(),
        detected: true,
        usable: acc.usable,
        enabled: acc.usable,
        verified: acc.verified,
        ready: acc.open && acc.usable,
        data_source_path: acc.data_source_path.clone(),
        removal_pending: false,
    }
}

pub fn handle_get_application_lock_status() -> GetApplicationLockStatusResponse {
    GetApplicationLockStatusResponse {
        status: Some(default_app_lock_status()),
    }
}

pub fn handle_unlock_application() -> UnlockApplicationResponse {
    UnlockApplicationResponse {
        status: Some(default_app_lock_status()),
    }
}

pub fn handle_reset_application_lock(
    vault: &VaultStore,
    req: ResetApplicationLockRequest,
) -> Result<ResetApplicationLockResponse, EngineError> {
    if req.confirmation != "RESET_APPLICATION_LOCK" {
        return Err(EngineError::validation("APP_LOCK_RESET_INVALID"));
    }
    let removed_account_ids = vault.mutate(|state| {
        let ids: Vec<String> = state.accounts.iter().map(|a| a.id.clone()).collect();
        state.accounts.clear();
        state.applications.clear();
        state.schedules.clear();
        state.runs.clear();
        state.attempts.clear();
        Ok(ids)
    })?;
    Ok(ResetApplicationLockResponse {
        status: Some(default_app_lock_status()),
        removed_account_ids,
        remaining_account_ids: Vec::new(),
    })
}

// Keep the original registration intact on disk. A temporarily disconnected
// volume or a failed legacy probe must never overwrite a working binding.
fn unavailable_account(acc: &StoredAccount, error: EngineError) -> Account {
    let mut wire = to_wire_account(acc);
    wire.selected = false;
    wire.ready = false;
    wire.usable = false;
    wire.enabled = false;
    wire.verified = false;
    wire.state = AccountState::Degraded as i32;
    wire.handle_state = AccountHandleState::Error as i32;
    wire.active_handle_generation = 0;
    wire.last_error_code = error.code.clone();
    wire.handle_error_code = error.code;
    wire
}

pub(crate) fn checked_layout(vault: &VaultStore, acc: &StoredAccount) -> Result<crate::wcdb::AccountDbLayout, EngineError> {
    let layout = inspect_layout(Path::new(&acc.data_source_path))?;
    let identity = source_identity::check(acc, &layout)?;
    if acc.session_identity.is_none() && (acc.verified || acc.usable) {
        vault.mutate(|state| {
            let current = state.accounts.iter_mut()
                .find(|a| a.id == acc.id && a.handle_generation == acc.handle_generation)
                .ok_or_else(|| EngineError::validation(source_identity::MIGRATION_FAILED))?;
            source_identity::confirm(&layout.session_db, &identity)?;
            current.session_identity = Some(identity);
            Ok(())
        }).map_err(|_| EngineError::validation(source_identity::MIGRATION_FAILED))?;
    }
    Ok(layout)
}

pub fn handle_list_accounts(vault: &VaultStore) -> ListAccountsResponse {
    let stored = vault.read(|state| state.accounts.clone());
    let accounts: Vec<_> = stored.iter().map(|acc| {
        // Listing should not scan every conversation shard on each refresh.
        let result = if let Some(saved) = &acc.session_identity {
            crate::wcdb::session_database(Path::new(&acc.data_source_path))
                .and_then(|path| source_identity::confirm(&path, saved))
        } else if acc.usable || acc.verified {
            checked_layout(vault, acc).map(|_| ())
        } else {
            Ok(())
        };
        if let Err(err) = result {
            return unavailable_account(acc, err);
        }
        to_wire_account(acc)
    }).collect();
    let selected_account_id = accounts.iter().find(|a| a.selected)
        .map(|a| a.id.clone()).unwrap_or_default();
    ListAccountsResponse { accounts, selected_account_id }
}

fn merge_vault_key_file(
    vault_key_path: &Path,
    candidate_key: &mut Option<String>,
    per_db_keys: &mut HashMap<String, String>,
) {
    if !vault_key_path.is_file() {
        return;
    }
    let Ok(text) = fs::read_to_string(vault_key_path) else {
        return;
    };
    let (vk, vmap) = parse_keys_json_str(&text);
    if candidate_key.is_none() {
        *candidate_key = vk;
    }
    for (k, v) in vmap {
        per_db_keys.entry(k).or_insert(v);
    }
}

/// Derives keys for any unkeyed encrypted SQLite database in `storage_root`
/// when a verified shared WCDB master passphrase is stored in the account
/// vault. Runs purely in-process (no `task_for_pid` / `lldb`), so future shards
/// such as `message_7.db` unlock automatically even after full SIP is restored.
pub(crate) fn sync_derived_shard_keys(
    storage_root: &Path,
    passphrase_hex: Option<&str>,
    per_db_keys: &mut HashMap<String, String>,
    vault_key_path: Option<&Path>,
) -> usize {
    let Some(pwd_bytes) = passphrase_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| hex::decode(s).ok())
        .filter(|b| !b.is_empty())
    else {
        return 0;
    };

    let targets = key_extract::collect_encrypted_dbs(storage_root);
    if targets.is_empty() {
        return 0;
    }

    let mut verified: BTreeMap<String, key_extract::VerifiedDbKey> = BTreeMap::new();
    for target in &targets {
        let candidate = per_db_keys.get(&target.rel_path).or_else(|| {
            per_db_keys
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&target.rel_path))
                .map(|(_, v)| v)
        });
        let Some(key_hex) = candidate else {
            continue;
        };
        let Some(key_bytes) = key_extract::decode_32_byte_key(key_hex) else {
            continue;
        };
        if key_extract::verify_sqlcipher4_raw_key(&target.page1, &key_bytes) {
            verified.insert(
                target.rel_path.clone(),
                key_extract::VerifiedDbKey {
                    enc_key: key_hex.to_ascii_lowercase(),
                    salt: target.salt_hex.clone(),
                    verified_hmac: true,
                },
            );
        }
    }

    if verified.len() >= targets.len() {
        return 0;
    }

    let newly = key_extract::derive_shared_passphrase_keys(&targets, &mut verified, &pwd_bytes);
    if !newly.is_empty() {
        for rel in &newly {
            if let Some(entry) = verified.get(rel) {
                per_db_keys.insert(rel.clone(), entry.enc_key.clone());
            }
        }
        if let Some(vp) = vault_key_path {
            let _ = key_extract::write_all_keys_json(vp, &verified);
        }
    }
    newly.len()
}

pub fn handle_discover_accounts(
    vault: &VaultStore,
    req: DiscoverAccountsRequest,
) -> Result<DiscoverAccountsResponse, EngineError> {
    let source = req.source_location.trim();
    if source.is_empty() {
        return Err(EngineError::validation("SOURCE_LOCATION_ID_REQUIRED"));
    }
    let roots = discover_storage_roots(Path::new(source))?;
    let root_strs: HashSet<String> = roots
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();

    let (accounts, selected_id) = vault.mutate(|state| {
        let mut unavailable = HashMap::new();
        for root in &roots {
            let root_str = root.to_string_lossy().to_string();
            let layout = inspect_layout(root)?;
            let folder_name = layout
                .account_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("wechat")
                .to_string();
            let subject_id = clean_account_subject_id(&folder_name);

            let (opt_key, opt_per_db) = load_optional_user_keys(&layout);
            let plaintext = is_plaintext_sqlite(&layout.session_db);

            if let Some(existing) = state
                .accounts
                .iter_mut()
                .find(|a| a.data_source_path == root_str)
            {
                let identity = match source_identity::check(existing, &layout) {
                    Ok(identity) => identity,
                    Err(err) => {
                        unavailable.insert(existing.id.clone(), unavailable_account(existing, err));
                        continue;
                    }
                };
                let vault_key_path = vault
                    .paths()
                    .vault_dir
                    .join(format!("keys-{}.json", existing.storage_id()));
                merge_vault_key_file(
                    &vault_key_path,
                    &mut existing.database_key_hex,
                    &mut existing.per_db_keys,
                );
                if existing.database_key_hex.is_none() && opt_key.is_some() {
                    existing.database_key_hex = opt_key;
                    for (k, v) in opt_per_db {
                        existing.per_db_keys.entry(k).or_insert(v);
                    }
                } else {
                    for (k, v) in opt_per_db {
                        existing.per_db_keys.entry(k).or_insert(v);
                    }
                }
                let _ = sync_derived_shard_keys(
                    &layout.storage_root,
                    existing.wcdb_passphrase_hex.as_deref(),
                    &mut existing.per_db_keys,
                    Some(&vault_key_path),
                );
                if existing.database_key_hex.is_some() || !existing.per_db_keys.is_empty() || plaintext
                {
                    if let Ok(conn) = open_db_readonly(
                        &layout.session_db,
                        &layout.storage_root,
                        existing.database_key_hex.as_deref(),
                        &existing.per_db_keys,
                        None,
                    ) {
                        drop(conn);
                        source_identity::confirm(&layout.session_db, &identity)?;
                        existing.session_identity = Some(identity);
                        existing.usable = true;
                        existing.verified = true;
                        existing.last_error_code.clear();
                    }
                }
            } else {
                let mut acc = StoredAccount {
                    id: new_uuid_v4(),
                    data_source_path: root_str,
                    session_identity: None,
                    storage_id: None,
                    source_profile: folder_name,
                    subject_id: subject_id.clone(),
                    display_name: subject_id,
                    avatar_uri: String::new(),
                    schema_profile: "wechat-v4".to_string(),
                    handle_generation: 1,
                    active_handle_generation: 0,
                    selected: false,
                    open: false,
                    usable: false,
                    verified: false,
                    last_probe_at_unix_ms: Some(now_unix_ms()),
                    last_error_code: String::new(),
                    handle_error_code: String::new(),
                    database_key_hex: opt_key,
                    per_db_keys: opt_per_db,
                    wcdb_passphrase_hex: None,
                    image_xor_key: None,
                    image_aes_key: None,
                    image_sample_uri: String::new(),
                };
                if acc.database_key_hex.is_some() || !acc.per_db_keys.is_empty() || plaintext {
                    let identity = source_identity::identify(&layout.session_db)?;
                    if let Ok(conn) = open_db_readonly(
                        &layout.session_db,
                        &layout.storage_root,
                        acc.database_key_hex.as_deref(),
                        &acc.per_db_keys,
                        None,
                    ) {
                        drop(conn);
                        source_identity::confirm(&layout.session_db, &identity)?;
                        acc.session_identity = Some(identity);
                        acc.usable = true;
                        acc.verified = true;
                        acc.open = true;
                        acc.active_handle_generation = acc.handle_generation;
                    }
                }
                state.accounts.push(acc);
            }
        }

        let matched: Vec<Account> = state
            .accounts
            .iter()
            .filter(|a| root_strs.contains(&a.data_source_path))
            .map(|a| unavailable.get(&a.id).cloned().unwrap_or_else(|| to_wire_account(a)))
            .collect();
        let selected = state
            .accounts
            .iter()
            .find(|a| a.selected && !unavailable.contains_key(&a.id))
            .map(|a| a.id.clone())
            .unwrap_or_default();
        Ok((matched, selected))
    })?;

    Ok(DiscoverAccountsResponse {
        accounts,
        selected_account_id: selected_id,
    })
}

fn enrich_account_profile_from_contacts(acc: &mut StoredAccount, snapshot_dir: &Path) {
    let Ok(layout) = inspect_layout(Path::new(&acc.data_source_path)) else {
        return;
    };
    let Ok(contacts) = read_contacts_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snapshot_dir),
    ) else {
        return;
    };
    let Some(self_username) = detect_self_username(&contacts, &acc.subject_id) else {
        return;
    };
    if let Some(self_contact) = contacts.iter().find(|c| c.username == self_username) {
        if !self_contact.nickname.trim().is_empty() {
            acc.display_name = self_contact.nickname.clone();
        }
        if !self_contact.avatar_ref.is_empty() {
            acc.avatar_uri = self_contact.avatar_ref.clone();
        }
    }
}

pub fn handle_import_database_key(
    vault: &VaultStore,
    req: ImportDatabaseKeyRequest,
) -> Result<ImportDatabaseKeyResponse, EngineError> {
    let account_id = req.account_id.trim().to_string();
    if account_id.is_empty() || req.database_key.len() != 32 {
        return Err(EngineError::validation("DATABASE_KEY_INVALID"));
    }
    let key_hex = hex::encode(&req.database_key).to_ascii_lowercase();

    let acc_snapshot = vault
        .read(|s| s.accounts.iter().find(|a| a.id == account_id).cloned())
        .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;

    let layout = inspect_layout(Path::new(&acc_snapshot.data_source_path))?;
    let identity = source_identity::identify(&layout.session_db)?;
    let replaced = acc_snapshot.session_identity.as_ref().is_some_and(|old| old != &identity);
    let mut merged_per_db = HashMap::new();
    if !replaced {
        let (_, opt_per_db) = load_optional_user_keys(&layout);
        merged_per_db = acc_snapshot.per_db_keys.clone();
        for (k, v) in opt_per_db {
            merged_per_db.entry(k).or_insert(v);
        }
    }

    let storage_id = if replaced { new_uuid_v4() } else { acc_snapshot.storage_id().to_string() };
    let snap_dir = vault.paths().snapshot_root.join(&storage_id);
    // Verify the key opens session.db (read-only)
    open_db_readonly(
        &layout.session_db,
        &layout.storage_root,
        Some(&key_hex),
        &merged_per_db,
        if replaced { None } else { Some(&snap_dir) },
    )
    .map_err(|_| EngineError::validation("DATABASE_KEY_INVALID"))?;

    let updated = vault.mutate(|state| {
        let acc = state
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
        if acc.handle_generation != acc_snapshot.handle_generation {
            return Err(EngineError::validation("ACCOUNT_DATA_KEY_STATE_CHANGED"));
        }
        source_identity::confirm(&layout.session_db, &identity)?;
        acc.session_identity = Some(identity);
        if replaced {
            // A manual confirmation for a replacement must not inherit secrets
            // or background access belonging to the previous database.
            acc.storage_id = Some(storage_id);
            acc.avatar_uri.clear();
            acc.display_name.clone_from(&acc.subject_id);
            acc.wcdb_passphrase_hex = None;
            acc.image_aes_key = None;
            acc.image_xor_key = None;
            acc.image_sample_uri.clear();
            state.schedules.iter_mut().filter(|s| s.account_id == account_id)
                .for_each(|s| s.enabled = false);
            for app in state.applications.iter_mut().filter(|a| a.account_id == account_id) {
                app.revoked_at.get_or_insert_with(now_unix_ms);
            }
        }
        acc.database_key_hex = Some(key_hex);
        acc.per_db_keys = merged_per_db;
        acc.usable = true;
        acc.verified = true;
        acc.open = true;
        acc.handle_generation += 1;
        acc.active_handle_generation = acc.handle_generation;
        acc.last_probe_at_unix_ms = Some(now_unix_ms());
        acc.last_error_code.clear();
        acc.handle_error_code.clear();
        enrich_account_profile_from_contacts(acc, &snap_dir);
        Ok(to_wire_account(acc))
    })?;

    Ok(ImportDatabaseKeyResponse {
        account: Some(updated),
    })
}

pub fn handle_acquire_database_key(
    vault: &VaultStore,
    req: AcquireDatabaseKeyRequest,
) -> Result<AcquireDatabaseKeyResponse, EngineError> {
    let account_id = req.account_id.trim().to_string();
    if account_id.is_empty() {
        return Err(EngineError::validation(
            "DATABASE_KEY_ACQUISITION_REQUEST_INVALID",
        ));
    }

    {
        let mut active = ACTIVE_ACQUISITIONS.lock().unwrap();
        let set = active.get_or_insert_with(HashSet::new);
        if !set.insert(account_id.clone()) {
            return Err(EngineError::validation("KEY_HELPER_BUSY"));
        }
    }
    let _active_guard = ActiveAcquisitionGuard(account_id.clone());

    record_acq_event(
        &account_id,
        KeyAcquisitionPhase::Discovering,
        1,
        5,
        "key.progress.discovering",
        false,
        "",
    );

    let acc_snapshot = vault
        .read(|s| s.accounts.iter().find(|a| a.id == account_id).cloned())
        .ok_or_else(|| {
            record_acq_event(
                &account_id,
                KeyAcquisitionPhase::Discovering,
                1,
                5,
                "key.progress.discovering",
                true,
                "ACCOUNT_NOT_FOUND",
            );
            EngineError::not_found("ACCOUNT_NOT_FOUND")
        })?;

    let layout = match inspect_layout(Path::new(&acc_snapshot.data_source_path)) {
        Ok(l) => l,
        Err(err) => {
            record_acq_event(
                &account_id,
                KeyAcquisitionPhase::Discovering,
                1,
                5,
                "key.progress.discovering",
                true,
                &err.code,
            );
            return Err(err);
        }
    };

    let identity = source_identity::check(&acc_snapshot, &layout)?;
    let snap_dir = vault.paths().snapshot_root.join(acc_snapshot.storage_id());
    let plaintext = is_plaintext_sqlite(&layout.session_db);

    let (opt_key, opt_per_db) = load_optional_user_keys(&layout);
    let mut merged_per_db = acc_snapshot.per_db_keys.clone();
    for (k, v) in opt_per_db {
        merged_per_db.entry(k).or_insert(v);
    }
    let mut candidate_key = acc_snapshot.database_key_hex.clone().or(opt_key);

    let vault_key_path = vault.paths().vault_dir.join(format!("keys-{}.json", acc_snapshot.storage_id()));
    merge_vault_key_file(&vault_key_path, &mut candidate_key, &mut merged_per_db);
    let _ = sync_derived_shard_keys(
        &layout.storage_root,
        acc_snapshot.wcdb_passphrase_hex.as_deref(),
        &mut merged_per_db,
        Some(&vault_key_path),
    );

    let primary_message_dbs: Vec<&std::path::PathBuf> = layout
        .message_dbs
        .iter()
        .filter(|mdb| {
            let rel = mdb
                .strip_prefix(&layout.storage_root)
                .unwrap_or(mdb.as_path())
                .to_string_lossy()
                .replace('\\', "/");
            key_extract::is_message_shard_rel_path(&rel)
        })
        .collect();
    // A vault that only holds the core databases must not look "ready": chat
    // history lives in the message shards, so keep extracting until every shard
    // has a verified key. Without this check a partial capture silently turns
    // into "connected but empty" exports and later retries never retry capture.
    let all_shards_keyed = primary_message_dbs.iter().all(|mdb| {
        let rel = mdb
            .strip_prefix(&layout.storage_root)
            .unwrap_or(mdb.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        merged_per_db.keys().any(|key| key.eq_ignore_ascii_case(&rel))
    });
    let msg_probe_list: Vec<&std::path::PathBuf> = if primary_message_dbs.is_empty() {
        layout.message_dbs.iter().collect()
    } else {
        primary_message_dbs
    };

    let keyfile_probes_ok = all_shards_keyed
        && (candidate_key.is_some() || !merged_per_db.is_empty())
        && open_db_readonly(
            &layout.session_db,
            &layout.storage_root,
            candidate_key.as_deref(),
            &merged_per_db,
            Some(&snap_dir),
        )
        .is_ok()
        && layout
            .contact_db
            .as_ref()
            .map(|cdb| {
                open_db_readonly(
                    cdb,
                    &layout.storage_root,
                    candidate_key.as_deref(),
                    &merged_per_db,
                    Some(&snap_dir),
                )
                .is_ok()
            })
            .unwrap_or(true)
        && (msg_probe_list.is_empty()
            || msg_probe_list.iter().all(|mdb| {
                open_db_readonly(
                    mdb,
                    &layout.storage_root,
                    candidate_key.as_deref(),
                    &merged_per_db,
                    Some(&snap_dir),
                )
                .is_ok()
            }));

    let mut provider = if plaintext {
        "macos-plaintext-db"
    } else {
        "macos-keyfile"
    };
    let mut locator_kind = "local-storage";
    let mut extracted_for_file: BTreeMap<String, key_extract::VerifiedDbKey> = BTreeMap::new();
    let mut captured_passphrase_hex = acc_snapshot.wcdb_passphrase_hex.clone();

    let force_extract = req.mode == KeyAcquisitionMode::MemoryScan as i32
        || req.mode == KeyAcquisitionMode::RuntimeCapture as i32;
    if !plaintext && (force_extract || !keyfile_probes_ok) {
        #[cfg(target_os = "macos")]
        {
            let pid = match key_extract::resolve_target_wechat_pid(req.process_id) {
                Ok(p) => p,
                Err(err) => {
                    record_acq_event(
                        &account_id,
                        KeyAcquisitionPhase::Discovering,
                        1,
                        5,
                        "key.progress.discovering",
                        true,
                        &err.code,
                    );
                    return Err(err);
                }
            };

            record_acq_event(
                &account_id,
                KeyAcquisitionPhase::Capturing,
                2,
                5,
                "key.progress.admin_authorization",
                false,
                "",
            );

            let existing_targets = key_extract::collect_encrypted_dbs(&layout.storage_root);
            if vault_key_path.is_file() {
                extracted_for_file =
                    key_extract::load_existing_verified_keys(&vault_key_path, &existing_targets);
            }

            let wait_secs = if req.timeout_seconds == 0 {
                180
            } else {
                req.timeout_seconds.clamp(10, 300) as u64
            };
            let acct_for_cb = account_id.clone();
            let report = match key_extract::invoke_privileged_key_extraction(
                pid,
                &layout.storage_root,
                wait_secs,
                vault_key_path.is_file().then_some(vault_key_path.as_path()),
                move |phase| match phase {
                    "waiting_for_login" => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Capturing,
                        3,
                        5,
                        "key.progress.waiting_for_login",
                        false,
                        "",
                    ),
                    "lldb_attaching" => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Capturing,
                        3,
                        5,
                        "key.progress.lldb_attaching",
                        false,
                        "",
                    ),
                    "restarting_wechat" => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Capturing,
                        3,
                        5,
                        "key.progress.restarting_wechat",
                        false,
                        "",
                    ),
                    "lldb_capturing" => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Capturing,
                        3,
                        5,
                        "key.progress.lldb_capturing",
                        false,
                        "",
                    ),
                    "lldb_capturing_passive" => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Capturing,
                        3,
                        5,
                        "key.progress.lldb_capturing_passive",
                        false,
                        "",
                    ),
                    "lldb_capturing_partial" => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Capturing,
                        3,
                        5,
                        "key.progress.lldb_capturing_partial",
                        false,
                        "",
                    ),
                    p if p.starts_with("lldb_capturing_shards:") => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Capturing,
                        3,
                        5,
                        &format!("key.progress.{p}"),
                        false,
                        "",
                    ),
                    _ => record_acq_event(
                        &acct_for_cb,
                        KeyAcquisitionPhase::Scanning,
                        3,
                        5,
                        "key.progress.scanning",
                        false,
                        "",
                    ),
                },
            ) {
                Ok(r) => r,
                Err(err) => {
                    record_acq_event(
                        &account_id,
                        KeyAcquisitionPhase::Scanning,
                        3,
                        5,
                        "key.progress.scanning",
                        true,
                        &err.code,
                    );
                    return Err(err);
                }
            };

            let used_lldb = report.method.contains("lldb");
            for (rel_path, entry) in report.keys {
                merged_per_db.insert(rel_path.clone(), entry.enc_key.clone());
                extracted_for_file.insert(rel_path, entry);
            }
            if let Some(sk) = report.session_key_hex {
                candidate_key = Some(sk);
            }
            if let Some(pass_hex) = report.wcdb_passphrase_hex {
                captured_passphrase_hex = Some(pass_hex);
            }
            provider = if used_lldb {
                "macos-lldb-hook"
            } else {
                "macos-mach-vm-scan"
            };
            locator_kind = if used_lldb {
                "wechat-lldb-commoncrypto"
            } else {
                "wechat-process-memory"
            };
        }

        #[cfg(not(target_os = "macos"))]
        {
            record_acq_event(
                &account_id,
                KeyAcquisitionPhase::Scanning,
                2,
                5,
                "key.progress.scanning",
                true,
                "KEY_ACQUISITION_UNSUPPORTED",
            );
            return Err(EngineError::validation("KEY_ACQUISITION_UNSUPPORTED"));
        }
    }

    record_acq_event(
        &account_id,
        KeyAcquisitionPhase::Verifying,
        4,
        5,
        "key.progress.verifying",
        false,
        "",
    );

    if open_db_readonly(
        &layout.session_db,
        &layout.storage_root,
        candidate_key.as_deref(),
        &merged_per_db,
        Some(&snap_dir),
    )
    .is_err()
    {
        record_acq_event(
            &account_id,
            KeyAcquisitionPhase::Verifying,
            4,
            5,
            "key.progress.verifying",
            true,
            "KEY_DATABASE_PROBE_FAILED",
        );
        return Err(EngineError::validation("KEY_DATABASE_PROBE_FAILED"));
    }

    record_acq_event(
        &account_id,
        KeyAcquisitionPhase::Sealing,
        5,
        5,
        "key.progress.sealing",
        false,
        "",
    );

    if !extracted_for_file.is_empty() {
        let _ = key_extract::write_all_keys_json(&vault_key_path, &extracted_for_file);
    }

    let updated = vault.mutate(|state| {
        let acc = state
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
        if acc.handle_generation != acc_snapshot.handle_generation {
            return Err(EngineError::validation("ACCOUNT_DATA_KEY_STATE_CHANGED"));
        }
        source_identity::confirm(&layout.session_db, &identity)?;
        acc.session_identity = Some(identity);
        if let Some(k) = candidate_key {
            acc.database_key_hex = Some(k);
        }
        for (k, v) in merged_per_db {
            acc.per_db_keys.insert(k, v);
        }
        if let Some(pass_hex) = captured_passphrase_hex {
            acc.wcdb_passphrase_hex = Some(pass_hex);
        }
        acc.usable = true;
        acc.verified = true;
        acc.open = true;
        acc.handle_generation += 1;
        acc.active_handle_generation = acc.handle_generation;
        acc.last_probe_at_unix_ms = Some(now_unix_ms());
        acc.last_error_code.clear();
        acc.handle_error_code.clear();
        enrich_account_profile_from_contacts(acc, &snap_dir);
        Ok(to_wire_account(acc))
    })?;

    record_acq_event(
        &account_id,
        KeyAcquisitionPhase::Completed,
        5,
        5,
        "key.progress.completed",
        true,
        "",
    );

    Ok(AcquireDatabaseKeyResponse {
        account: Some(updated),
        evidence: Some(KeyCandidateEvidence {
            provider: provider.to_string(),
            locator_kind: locator_kind.to_string(),
            target_fingerprint: Vec::new(),
            database_probe_succeeded: true,
        }),
    })
}

pub fn handle_watch_database_key_acquisition(
    req: WatchDatabaseKeyAcquisitionRequest,
) -> WatchDatabaseKeyAcquisitionResponse {
    let guard = ACQUISITION_EVENTS.lock().unwrap();
    let all = guard
        .as_ref()
        .and_then(|m| m.get(req.account_id.trim()))
        .cloned()
        .unwrap_or_default();
    let active = all.last().map(|e| !e.terminal).unwrap_or(false);
    let filtered: Vec<DatabaseKeyAcquisitionEvent> = all
        .into_iter()
        .filter(|e| e.event_seq > req.after_event_seq)
        .collect();
    let last_event_seq = filtered
        .last()
        .map(|e| e.event_seq)
        .unwrap_or(req.after_event_seq);
    WatchDatabaseKeyAcquisitionResponse {
        active,
        events: filtered,
        last_event_seq,
    }
}

#[cfg(test)]
pub(crate) fn test_push_acq_event(account_id: &str, terminal: bool) {
    record_acq_event(
        account_id,
        if terminal {
            KeyAcquisitionPhase::Completed
        } else {
            KeyAcquisitionPhase::Scanning
        },
        1,
        2,
        "key.progress.scanning",
        terminal,
        "",
    );
}

pub fn handle_select_account(
    vault: &VaultStore,
    req: SelectAccountRequest,
) -> Result<SelectAccountResponse, EngineError> {
    let account_id = req.account_id.trim().to_string();
    if account_id.is_empty() {
        return Err(EngineError::validation("ACCOUNT_ID_REQUIRED"));
    }

    let acc_snapshot = vault
        .read(|s| s.accounts.iter().find(|a| a.id == account_id).cloned())
        .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;

    let layout = inspect_layout(Path::new(&acc_snapshot.data_source_path))?;
    let identity = source_identity::check(&acc_snapshot, &layout)?;
    let snap_dir = vault.paths().snapshot_root.join(acc_snapshot.storage_id());
    let vault_key_path = vault.paths().vault_dir.join(format!("keys-{}.json", acc_snapshot.storage_id()));
    let (opt_key, opt_per_db) = load_optional_user_keys(&layout);
    let mut candidate_key = acc_snapshot.database_key_hex.clone().or(opt_key);
    let mut merged_per_db = acc_snapshot.per_db_keys.clone();
    merge_vault_key_file(&vault_key_path, &mut candidate_key, &mut merged_per_db);
    for (k, v) in opt_per_db {
        merged_per_db.entry(k).or_insert(v);
    }
    let _ = sync_derived_shard_keys(
        &layout.storage_root,
        acc_snapshot.wcdb_passphrase_hex.as_deref(),
        &mut merged_per_db,
        Some(&vault_key_path),
    );
    open_db_readonly(
        &layout.session_db,
        &layout.storage_root,
        candidate_key.as_deref(),
        &merged_per_db,
        Some(&snap_dir),
    )?;

    let (account, previous_account_id) = vault.mutate(|state| {
        let previous = state
            .accounts
            .iter()
            .find(|a| a.selected)
            .map(|a| a.id.clone())
            .unwrap_or_default();

        for acc in &mut state.accounts {
            acc.selected = acc.id == account_id;
        }
        let target = state
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
        source_identity::confirm(&layout.session_db, &identity)?;
        target.session_identity = Some(identity);
        if target.database_key_hex.is_none() {
            target.database_key_hex = candidate_key;
        }
        for (k, v) in merged_per_db {
            target.per_db_keys.insert(k, v);
        }
        target.usable = true;
        target.verified = true;
        target.open = true;
        target.handle_generation += 1;
        target.active_handle_generation = target.handle_generation;
        target.last_probe_at_unix_ms = Some(now_unix_ms());
        target.last_error_code.clear();
        target.handle_error_code.clear();
        enrich_account_profile_from_contacts(target, &snap_dir);
        Ok((to_wire_account(target), previous))
    })?;

    Ok(SelectAccountResponse {
        account: Some(account),
        previous_account_id,
    })
}

pub fn handle_remove_account(
    vault: &VaultStore,
    req: RemoveAccountRequest,
) -> Result<RemoveAccountResponse, EngineError> {
    let account_id = req.account_id.trim().to_string();
    if account_id.is_empty() {
        return Err(EngineError::validation("ACCOUNT_ID_REQUIRED"));
    }

    let (removed, selected_account_id) = vault.mutate(|state| {
        let len_before = state.accounts.len();
        state.accounts.retain(|a| a.id != account_id);
        let removed = state.accounts.len() < len_before;
        if removed {
            state.schedules.retain(|s| s.account_id != account_id);
            state.runs.retain(|r| r.account_id != account_id);
            state.attempts.retain(|a| a.account_id != account_id);
            state
                .applications
                .retain(|app| app.account_id != account_id);
        }
        let selected = state
            .accounts
            .iter()
            .find(|a| a.selected)
            .map(|a| a.id.clone())
            .unwrap_or_default();
        Ok((removed, selected))
    })?;

    if !removed {
        return Err(EngineError::not_found("ACCOUNT_NOT_FOUND"));
    }

    Ok(RemoveAccountResponse {
        removed: true,
        selected_account_id,
        confirmation_required: false,
        pending_operations: 0,
        recovery_retained: false,
    })
}

pub fn handle_read_account_data_key(
    vault: &VaultStore,
    req: ReadAccountDataKeyRequest,
) -> Result<ReadAccountDataKeyResponse, EngineError> {
    let account_id = req.account_id.trim();
    let acc = vault
        .read(|s| s.accounts.iter().find(|a| a.id == account_id).cloned())
        .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;

    if acc.handle_generation != req.account_generation {
        return Err(EngineError::validation("ACCOUNT_DATA_KEY_STATE_CHANGED"));
    }

    checked_layout(vault, &acc)?;
    let (encoding, value) = match req.key_kind.as_str() {
        "database" => {
            let k = acc
                .database_key_hex
                .clone()
                .ok_or_else(|| EngineError::not_found("ACCOUNT_DATA_KEY_NOT_FOUND"))?;
            ("hex".to_string(), k)
        }
        "image_xor" => {
            let x = acc
                .image_xor_key
                .ok_or_else(|| EngineError::not_found("ACCOUNT_DATA_KEY_NOT_FOUND"))?;
            ("hex-byte".to_string(), format!("0x{x:02X}"))
        }
        "image_aes" => {
            let bytes = acc
                .image_aes_key
                .clone()
                .ok_or_else(|| EngineError::not_found("ACCOUNT_DATA_KEY_NOT_FOUND"))?;
            if bytes.len() != 16 {
                return Err(EngineError::not_found("ACCOUNT_DATA_KEY_NOT_FOUND"));
            }
            if bytes.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
                (
                    "text".to_string(),
                    String::from_utf8(bytes).unwrap_or_default(),
                )
            } else {
                ("hex".to_string(), hex::encode(&bytes))
            }
        }
        _ => return Err(EngineError::validation("ACCOUNT_DATA_KEY_REQUEST_INVALID")),
    };

    Ok(ReadAccountDataKeyResponse {
        account_id: acc.id,
        key_kind: req.key_kind,
        account_generation: acc.handle_generation,
        encoding,
        value,
    })
}

pub fn require_open_account(
    vault: &VaultStore,
    account_id: &str,
) -> Result<(StoredAccount, crate::wcdb::AccountDbLayout, std::path::PathBuf), EngineError> {
    let trimmed = account_id.trim();
    if trimmed.is_empty() {
        return Err(EngineError::validation("ACCOUNT_ID_REQUIRED"));
    }
    let mut acc = vault
        .read(|s| s.accounts.iter().find(|a| a.id == trimmed).cloned())
        .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
    if !acc.usable {
        return Err(EngineError::validation("ACCOUNT_HANDLE_NOT_OPEN"));
    }
    let layout = checked_layout(vault, &acc)?;
    if acc.wcdb_passphrase_hex.is_some() {
        let candidate_dbs: Vec<&Path> = layout
            .message_dbs
            .iter()
            .map(|p| p.as_path())
            .chain(layout.sns_dbs.iter().map(|p| p.as_path()))
            .chain(layout.contact_db.as_deref())
            .chain(layout.head_image_db.as_deref())
            .chain(layout.emoticon_db.as_deref())
            .chain(layout.hardlink_db.as_deref())
            .collect();
        let missing_db_key = candidate_dbs.iter().any(|dbp| {
            if crate::wcdb::is_plaintext_sqlite(dbp) {
                return false;
            }
            let rel = dbp
                .strip_prefix(&layout.storage_root)
                .unwrap_or(*dbp)
                .to_string_lossy()
                .replace('\\', "/");
            !acc.per_db_keys
                .keys()
                .any(|k| k.eq_ignore_ascii_case(&rel))
        });
        if missing_db_key {
            let vault_key_path = vault.paths().vault_dir.join(format!("keys-{}.json", acc.storage_id()));
            let derived = sync_derived_shard_keys(
                &layout.storage_root,
                acc.wcdb_passphrase_hex.as_deref(),
                &mut acc.per_db_keys,
                Some(&vault_key_path),
            );
            if derived > 0 {
                let updated_keys = acc.per_db_keys.clone();
                let _ = vault.mutate(|state| {
                    if let Some(target) = state.accounts.iter_mut().find(|a| a.id == trimmed) {
                        for (k, v) in updated_keys {
                            target.per_db_keys.insert(k, v);
                        }
                    }
                    Ok(())
                });
            }
        }
    }
    let snap = vault.paths().snapshot_root.join(acc.storage_id());
    Ok((acc, layout, snap))
}

fn decode_offset_cursor(cursor: &[u8]) -> Result<usize, EngineError> {
    if cursor.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(cursor)
        .map_err(|_| EngineError::validation("CURSOR_INVALID"))?;
    let val = s
        .strip_prefix("off:")
        .ok_or_else(|| EngineError::validation("CURSOR_INVALID"))?;
    val.parse::<usize>()
        .map_err(|_| EngineError::validation("CURSOR_INVALID"))
}

pub fn handle_list_conversations(
    vault: &VaultStore,
    req: ListConversationsRequest,
) -> Result<ListConversationsResponse, EngineError> {
    let (acc, layout, snap) = require_open_account(vault, &req.account_id)?;
    let page_size = req
        .page
        .as_ref()
        .map(|p| p.page_size)
        .unwrap_or(100)
        .clamp(1, 1000) as usize;
    let offset = match req.page.as_ref() {
        Some(p) => decode_offset_cursor(&p.cursor)?,
        None => 0,
    };

    let all = read_conversations_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    )?;
    let total_count = all.len() as u32;
    let slice: Vec<_> = all.into_iter().skip(offset).take(page_size).collect();
    let has_more = offset + slice.len() < total_count as usize;
    let next_cursor = if has_more && !slice.is_empty() {
        format!("off:{}", offset + slice.len()).into_bytes()
    } else {
        Vec::new()
    };

    let items = slice
        .into_iter()
        .map(|c| Conversation {
            id: c.id,
            account_id: acc.id.clone(),
            kind: c.kind,
            display_name: c.display_name,
            avatar_uri: c.avatar_uri,
            last_activity_unix_ms: c.last_activity_unix_ms,
            preview: c.preview,
            sort_timestamp: c.sort_timestamp,
            is_folded: c.is_folded,
            is_pinned: c.is_pinned,
            official_account_kind: c.official_account_kind,
            unread_count: c.unread_count,
            is_muted: c.is_muted,
            remark: c.remark,
            nickname: c.nickname,
        })
        .collect();

    Ok(ListConversationsResponse {
        items,
        next_cursor,
        total_count: Some(total_count),
    })
}

pub fn handle_list_contacts(
    vault: &VaultStore,
    req: ContactsRequest,
) -> Result<ContactsResponse, EngineError> {
    let (acc, layout, snap) = require_open_account(vault, &req.account_id)?;
    let mut all = read_contacts_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    )?;

    if !req.ascending {
        all.reverse();
    } else {
        all.sort_by(|a, b| a.display_name.cmp(&b.display_name).then_with(|| a.username.cmp(&b.username)));
    }

    let q_lower = req.query.trim().to_ascii_lowercase();
    let matches_query = |c: &crate::wcdb::ContactRow| -> bool {
        if q_lower.is_empty() {
            return true;
        }
        c.display_name.to_ascii_lowercase().contains(&q_lower)
            || c.remark.to_ascii_lowercase().contains(&q_lower)
            || c.nickname.to_ascii_lowercase().contains(&q_lower)
            || c.alias.to_ascii_lowercase().contains(&q_lower)
            || c.username.to_ascii_lowercase().contains(&q_lower)
    };

    let to_native = |c: &crate::wcdb::ContactRow| NativeContactRecord {
        username: c.username.clone(),
        display_name: c.display_name.clone(),
        alias: c.alias.clone(),
        remark: c.remark.clone(),
        nickname: c.nickname.clone(),
        avatar_ref: c.avatar_ref.clone(),
        local_type: c.local_type,
        flags: c.flags,
        source_table: c.source_table.clone(),
        fields: Vec::new(),
        remote_avatar_ref: c.remote_avatar_ref.clone(),
    };

    let enrich_head_image = |rec: &mut NativeContactRecord| {
        if rec.avatar_ref.trim().is_empty() {
            if let Some(uri) = crate::wcdb::read_head_image_data_uri(
                &layout,
                acc.database_key_hex.as_deref(),
                &acc.per_db_keys,
                Some(&snap),
                &rec.username,
            ) {
                rec.avatar_ref = uri;
            }
        }
    };

    // Lookup support
    let lookup_result = req.lookup.as_ref().map(|lk| {
        let wanted: HashSet<&str> = lk.usernames.iter().map(|s| s.as_str()).collect();
        let enrich = lk.usernames.len() <= 32;
        ContactLookupResult {
            items: all
                .iter()
                .filter(|c| wanted.contains(c.username.as_str()))
                .map(|c| {
                    let mut rec = to_native(c);
                    if enrich {
                        enrich_head_image(&mut rec);
                    }
                    rec
                })
                .collect(),
        }
    });

    const CONTACT_EXACT_PREFIX: &str = "__alpha_contact_exact:";
    const CONTACT_TICKET_PREFIX: &str = "__alpha_contact_ticket:";
    let trimmed_q = req.query.trim();
    if let Some(exact_id) = trimmed_q.strip_prefix(CONTACT_EXACT_PREFIX) {
        let exact_id = exact_id.trim();
        let mut matched: Vec<NativeContactRecord> = Vec::new();
        if !exact_id.is_empty() {
            let found = all
                .iter()
                .find(|c| c.username == exact_id)
                .or_else(|| all.iter().find(|c| c.username.eq_ignore_ascii_case(exact_id)));
            if let Some(c) = found {
                let mut rec = to_native(c);
                enrich_head_image(&mut rec);
                matched.push(rec);
            } else {
                let nick = crate::wcdb::find_member_name_in_chatrooms(
                    &layout,
                    acc.database_key_hex.as_deref(),
                    &acc.per_db_keys,
                    Some(&snap),
                    exact_id,
                );
                let head_img = crate::wcdb::read_head_image_data_uri(
                    &layout,
                    acc.database_key_hex.as_deref(),
                    &acc.per_db_keys,
                    Some(&snap),
                    exact_id,
                );
                if nick.is_some() || head_img.is_some() {
                    matched.push(NativeContactRecord {
                        username: exact_id.to_string(),
                        display_name: nick.clone().unwrap_or_else(|| exact_id.to_string()),
                        alias: String::new(),
                        remark: String::new(),
                        nickname: nick.unwrap_or_default(),
                        avatar_ref: head_img.unwrap_or_default(),
                        local_type: 0,
                        flags: 0,
                        source_table: "chat_room".to_string(),
                        fields: Vec::new(),
                        remote_avatar_ref: String::new(),
                    });
                }
            }
        }
        let offset = req.offset as usize;
        let limit = req.limit.clamp(1, 1000) as usize;
        let items: Vec<NativeContactRecord> = matched.into_iter().skip(offset).take(limit).collect();
        return Ok(ContactsResponse {
            response: Some(ListContactsResponse {
                items,
                source_database: layout
                    .contact_db
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
                source_table: "contact".to_string(),
                directory: None,
                lookup: lookup_result,
            }),
        });
    }
    if let Some(ticket) = trimmed_q.strip_prefix(CONTACT_TICKET_PREFIX) {
        let ticket = ticket.trim();
        let offset = req.offset as usize;
        let limit = req.limit.clamp(1, 1000) as usize;
        let items: Vec<NativeContactRecord> = if ticket.is_empty() {
            Vec::new()
        } else {
            all.iter()
                .filter(|c| c.encrypt_username == ticket)
                .skip(offset)
                .take(limit)
                .map(|c| {
                    let mut rec = to_native(c);
                    enrich_head_image(&mut rec);
                    rec
                })
                .collect()
        };
        return Ok(ContactsResponse {
            response: Some(ListContactsResponse {
                items,
                source_database: layout
                    .contact_db
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
                source_table: "contact".to_string(),
                directory: None,
                lookup: lookup_result,
            }),
        });
    }

    // Directory page (when requested)
    let directory = req.directory.as_ref().map(|dir| {
        let mut cat_counts: HashMap<&str, u32> =
            CONTACT_CATEGORIES.iter().map(|&cat| (cat, 0u32)).collect();
        let query_matched: Vec<&crate::wcdb::ContactRow> =
            all.iter().filter(|c| matches_query(c)).collect();
        for c in &query_matched {
            if let Some(cnt) = cat_counts.get_mut(c.category.as_str()) {
                *cnt += 1;
            }
        }
        let counts: Vec<ContactCategoryCount> = CONTACT_CATEGORIES
            .iter()
            .map(|&cat| ContactCategoryCount {
                category: cat.to_string(),
                count: *cat_counts.get(cat).unwrap_or(&0),
            })
            .collect();

        let selected_cats: HashSet<&str> = dir.categories.iter().map(|s| s.as_str()).collect();
        let filtered: Vec<&crate::wcdb::ContactRow> = query_matched
            .into_iter()
            .filter(|c| selected_cats.is_empty() || selected_cats.contains(c.category.as_str()))
            .collect();

        let total = filtered.len() as u32;
        let offset = req.offset as usize;
        let limit = req.limit.clamp(1, 1000) as usize;
        let page_items: Vec<ClassifiedContact> = filtered
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|c| ClassifiedContact {
                contact: Some(to_native(c)),
                category: c.category.clone(),
                official_account_kind: c.official_account_kind.clone(),
                export_details: None,
            })
            .collect();
        let has_more = offset + page_items.len() < total as usize;

        ContactDirectoryPage {
            items: page_items,
            counts,
            total,
            has_more,
        }
    });

    let offset = req.offset as usize;
    let limit = req.limit.clamp(1, 1000) as usize;
    let items: Vec<NativeContactRecord> = all
        .iter()
        .filter(|c| matches_query(c))
        .skip(offset)
        .take(limit)
        .map(to_native)
        .collect();

    Ok(ContactsResponse {
        response: Some(ListContactsResponse {
            items,
            source_database: layout.contact_db.map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
            source_table: "contact".to_string(),
            directory,
            lookup: lookup_result,
        }),
    })
}

pub fn handle_list_messages(
    vault: &VaultStore,
    req: ListMessagesRequest,
) -> Result<ListMessagesResponse, EngineError> {
    let (acc, layout, snap) = require_open_account(vault, &req.account_id)?;
    let conv_id = req.conversation_id.trim();
    if conv_id.is_empty() {
        return Err(EngineError::validation("CONVERSATION_ID_REQUIRED"));
    }
    let page_size = req
        .page
        .as_ref()
        .map(|p| p.page_size)
        .unwrap_or(100)
        .clamp(1, 1000) as usize;
    let offset = match req.page.as_ref() {
        Some(p) => decode_offset_cursor(&p.cursor)?,
        None => 0,
    };

    let mut msgs = read_conversation_messages(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
        conv_id,
        &acc.subject_id,
        req.after_unix_ms,
        req.before_unix_ms,
    )?;

    if !req.ascending {
        msgs.reverse();
    }

    let total = msgs.len();
    let slice: Vec<_> = msgs.into_iter().skip(offset).take(page_size).collect();
    let has_more = offset + slice.len() < total;
    let next_cursor = if has_more && !slice.is_empty() {
        format!("off:{}", offset + slice.len()).into_bytes()
    } else {
        Vec::new()
    };

    let items = slice
        .into_iter()
        .map(|m| Message {
            id: m.id,
            conversation_id: m.conversation_id,
            source_id: m.sender_id.clone(),
            sent_at_unix_ms: m.sent_at_unix_ms,
            direction: m.direction,
            kind: m.export_kind.to_string(),
            text: m.text,
            refs: Vec::new(),
            local_id: m.local_id,
            server_id: m.server_id,
            voice_transcript: m.voice_transcript,
            sender_id: m.sender_id,
            platform_message_id: if m.server_id > 0 {
                m.server_id.to_string()
            } else {
                String::new()
            },
            source_type: m.source_type,
            mutation_locator: String::new(),
            media_resolve_token: String::new(),
            display_json: m.display_json,
            media_md5s: m.media_md5s,
            media_size_bytes: m.media_size_bytes,
            record_attach_id: String::new(),
            source_token: String::new(),
        })
        .collect();

    Ok(ListMessagesResponse {
        items,
        next_cursor,
        applied_after_unix_ms: req.after_unix_ms,
        applied_before_unix_ms: req.before_unix_ms,
    })
}

pub fn handle_search_messages(
    vault: &VaultStore,
    req: SearchMessagesRequest,
) -> Result<SearchMessagesResponse, EngineError> {
    let (acc, layout, snap) = require_open_account(vault, &req.account_id)?;
    let query = req.query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return Err(EngineError::validation("SEARCH_QUERY_EMPTY"));
    }

    let page_size = req
        .page
        .as_ref()
        .map(|p| p.page_size)
        .unwrap_or(50)
        .clamp(1, 500) as usize;
    let offset = match req.page.as_ref() {
        Some(p) => decode_offset_cursor(&p.cursor)?,
        None => 0,
    };

    let conv_ids: Vec<String> = if !req.conversation_id.trim().is_empty() {
        vec![req.conversation_id.trim().to_string()]
    } else {
        read_conversations_all(
            &layout,
            acc.database_key_hex.as_deref(),
            &acc.per_db_keys,
            Some(&snap),
        )?
        .into_iter()
        .map(|c| c.id)
        .collect()
    };

    let after_bound = req.from_unix_ms.map(|v| v.saturating_sub(1));
    let before_bound = req.to_unix_ms.map(|v| v.saturating_add(1));

    let shard_pool = MessageShardPool::open(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    );
    let mut hits = Vec::new();
    for cid in conv_ids {
        let Ok(msgs) = shard_pool.read_conversation_messages(
            &cid,
            &acc.subject_id,
            after_bound,
            before_bound,
        ) else {
            continue;
        };

        for m in msgs {
            if !req.sender_id.trim().is_empty() && m.sender_id != req.sender_id.trim() {
                continue;
            }
            if m.text.to_ascii_lowercase().contains(&query) {
                hits.push(SearchResult {
                    id: m.id,
                    account_id: acc.id.clone(),
                    conversation_id: m.conversation_id,
                    sent_at_unix_ms: m.sent_at_unix_ms,
                    sender_id: m.sender_id,
                    text: m.text,
                    source_type: m.source_type,
                    exact_identity: m.server_id > 0,
                    match_count: 1,
                });
            }
        }
    }

    if req.ascending {
        hits.sort_by_key(|h| h.sent_at_unix_ms);
    } else {
        hits.sort_by(|a, b| b.sent_at_unix_ms.cmp(&a.sent_at_unix_ms));
    }

    let total = hits.len();
    let slice: Vec<_> = hits.into_iter().skip(offset).take(page_size).collect();
    let has_more = offset + slice.len() < total;
    let next_cursor = if has_more && !slice.is_empty() {
        format!("off:{}", offset + slice.len()).into_bytes()
    } else {
        Vec::new()
    };

    Ok(SearchMessagesResponse {
        items: slice,
        next_cursor,
    })
}
