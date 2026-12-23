mod accounts;
mod aggregate;
mod aggregate_reports;
mod cli;
mod export;
mod integration;
mod key_extract;
mod media;
mod protocol;
mod schedules;
mod source_identity;
mod vault;
mod wcdb;

use std::io;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use prost::Message;
use rand::RngCore;

use crate::accounts::{
    handle_acquire_database_key, handle_discover_accounts, handle_get_application_lock_status,
    handle_import_database_key, handle_list_accounts, handle_list_contacts,
    handle_list_conversations, handle_list_messages, handle_read_account_data_key,
    handle_remove_account, handle_reset_application_lock, handle_search_messages,
    handle_select_account, handle_unlock_application, handle_watch_database_key_acquisition,
};
use crate::aggregate::{
    handle_cancel_aggregate_analysis, handle_start_aggregate_analysis,
    handle_watch_aggregate_analysis,
};
use crate::export::{
    handle_cancel_chat_export, handle_export_conversation, handle_get_chat_export_capabilities,
    handle_get_chat_export_stats, handle_list_chat_exports, handle_start_chat_export,
    handle_watch_chat_export,
};
use crate::integration::{
    handle_authenticate_integration_application, handle_call_integration,
    handle_create_integration_application, handle_list_integration_applications,
    handle_revoke_integration_application,
};
use crate::media::{handle_clear_image_key, handle_configure_image_key, handle_get_image_media_status};
use crate::protocol::alpha::common::v1::ProtocolVersion;
use crate::protocol::alpha::engine::v1::{
    ComponentVersion, GetCapabilitiesResponse, HelloResponse,
};
use crate::protocol::alpha::security::v1::EntitlementSnapshot;
use crate::protocol::alpha::transport::v1::{
    engine_client_frame, engine_server_frame, EngineClientFrame, EngineServerFrame,
};
use crate::protocol::{
    emit_watch_ready, err_frame, ok_frame, read_frame, write_frame, EngineError,
    SUPPORTED_METHOD_IDS,
};
use crate::schedules::{
    handle_delete_chat_export_schedule, handle_get_chat_export_attempt,
    handle_get_chat_export_run, handle_get_chat_export_schedule, handle_list_chat_export_attempts,
    handle_list_chat_export_runs, handle_list_chat_export_schedules,
    handle_retry_chat_export_attempt, handle_run_chat_export_schedule_now,
    handle_save_chat_export_schedule, spawn_scheduler,
};
use crate::vault::{now_unix_ms, EnginePaths, VaultStore};

fn handle_hello() -> HelloResponse {
    let mut server_nonce = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_nonce);
    HelloResponse {
        negotiated_protocol: Some(ProtocolVersion { major: 1, minor: 0 }),
        components: vec![ComponentVersion {
            component: "weflow-lite-runtime".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: "macos-open-runtime".to_string(),
            protocol_major: 1,
            protocol_minor: 0,
        }],
        server_nonce,
        supported_method_ids: SUPPORTED_METHOD_IDS.to_vec(),
        supports_export_time_range: true,
    }
}

fn handle_get_capabilities(vault: &VaultStore) -> GetCapabilitiesResponse {
    let now = now_unix_ms();
    let valid_until = now + 365 * 86_400_000;
    GetCapabilitiesResponse {
        entitlements: Some(EntitlementSnapshot {
            product_id: "weflow-lite".to_string(),
            installation_id: vault.paths().installation_id.clone(),
            grants: Vec::new(),
            lease_sequence: 1,
            policy_version: 1,
            grant_digest: Vec::new(),
            valid_until_unix_ms: valid_until,
            in_offline_grace: false,
        }),
    }
}

fn wrap<T>(
    request_id: u64,
    res: Result<T, EngineError>,
    f: impl FnOnce(T) -> engine_server_frame::Response,
) -> EngineServerFrame {
    match res {
        Ok(val) => ok_frame(request_id, f(val)),
        Err(err) => err.into_frame(request_id),
    }
}

fn dispatch_frame(vault: &Arc<VaultStore>, frame: EngineClientFrame) -> EngineServerFrame {
    let req_id = frame.request_id;
    let Some(request) = frame.request else {
        return err_frame(req_id, "REQUEST_EMPTY", "validation", false);
    };

    use engine_client_frame::Request as Req;
    use engine_server_frame::Response as Resp;

    match request {
        Req::Hello(_) => ok_frame(req_id, Resp::Hello(handle_hello())),
        Req::GetCapabilities(_) => {
            ok_frame(req_id, Resp::GetCapabilities(handle_get_capabilities(vault)))
        }
        Req::GetApplicationLockStatus(_) => ok_frame(
            req_id,
            Resp::GetApplicationLockStatus(handle_get_application_lock_status()),
        ),
        Req::UnlockApplication(_) => {
            ok_frame(req_id, Resp::UnlockApplication(handle_unlock_application()))
        }
        Req::ResetApplicationLock(r) => wrap(
            req_id,
            handle_reset_application_lock(vault, r),
            Resp::ResetApplicationLock,
        ),
        Req::ListAccounts(_) => ok_frame(req_id, Resp::ListAccounts(handle_list_accounts(vault))),
        Req::DiscoverAccounts(r) => wrap(
            req_id,
            handle_discover_accounts(vault, r),
            Resp::DiscoverAccounts,
        ),
        Req::SelectAccount(r) => {
            wrap(req_id, handle_select_account(vault, r), Resp::SelectAccount)
        }
        Req::RemoveAccount(r) => {
            wrap(req_id, handle_remove_account(vault, r), Resp::RemoveAccount)
        }
        Req::ImportDatabaseKey(r) => wrap(
            req_id,
            handle_import_database_key(vault, r),
            Resp::ImportDatabaseKey,
        ),
        Req::AcquireDatabaseKey(r) => wrap(
            req_id,
            handle_acquire_database_key(vault, r),
            Resp::AcquireDatabaseKey,
        ),
        Req::WatchDatabaseKeyAcquisition(r) => ok_frame(
            req_id,
            Resp::WatchDatabaseKeyAcquisition(handle_watch_database_key_acquisition(r)),
        ),
        Req::ReadAccountDataKey(r) => wrap(
            req_id,
            handle_read_account_data_key(vault, r),
            Resp::ReadAccountDataKey,
        ),
        Req::GetImageMediaStatus(r) => wrap(
            req_id,
            handle_get_image_media_status(vault, r),
            Resp::GetImageMediaStatus,
        ),
        Req::ConfigureImageKey(r) => wrap(
            req_id,
            handle_configure_image_key(vault, r),
            Resp::ConfigureImageKey,
        ),
        Req::ClearImageKey(r) => wrap(
            req_id,
            handle_clear_image_key(vault, r),
            Resp::ClearImageKey,
        ),
        Req::ListConversations(r) => wrap(
            req_id,
            handle_list_conversations(vault, r),
            Resp::ListConversations,
        ),
        Req::ListContacts(r) => wrap(req_id, handle_list_contacts(vault, r), Resp::ListContacts),
        Req::ListMessages(r) => wrap(req_id, handle_list_messages(vault, r), Resp::ListMessages),
        Req::SearchMessages(r) => {
            wrap(req_id, handle_search_messages(vault, r), Resp::SearchMessages)
        }
        Req::ExportConversation(r) => wrap(
            req_id,
            handle_export_conversation(vault, r),
            Resp::ExportConversation,
        ),
        Req::GetChatExportCapabilities(_) => ok_frame(
            req_id,
            Resp::GetChatExportCapabilities(handle_get_chat_export_capabilities()),
        ),
        Req::GetChatExportStats(r) => wrap(
            req_id,
            handle_get_chat_export_stats(vault, r),
            Resp::GetChatExportStats,
        ),
        Req::StartChatExport(r) => wrap(
            req_id,
            handle_start_chat_export(vault, r),
            Resp::StartChatExport,
        ),
        Req::ListChatExports(r) => ok_frame(
            req_id,
            Resp::ListChatExports(handle_list_chat_exports(r)),
        ),
        Req::WatchChatExport(r) => wrap(
            req_id,
            handle_watch_chat_export(r),
            Resp::WatchChatExport,
        ),
        Req::CancelChatExport(r) => wrap(
            req_id,
            handle_cancel_chat_export(r),
            Resp::CancelChatExport,
        ),
        Req::ListChatExportSchedules(r) => wrap(
            req_id,
            handle_list_chat_export_schedules(vault, r),
            Resp::ListChatExportSchedules,
        ),
        Req::GetChatExportSchedule(r) => wrap(
            req_id,
            handle_get_chat_export_schedule(vault, r),
            Resp::GetChatExportSchedule,
        ),
        Req::SaveChatExportSchedule(r) => wrap(
            req_id,
            handle_save_chat_export_schedule(vault, r),
            Resp::SaveChatExportSchedule,
        ),
        Req::DeleteChatExportSchedule(r) => wrap(
            req_id,
            handle_delete_chat_export_schedule(vault, r),
            Resp::DeleteChatExportSchedule,
        ),
        Req::RunChatExportScheduleNow(r) => wrap(
            req_id,
            handle_run_chat_export_schedule_now(vault, r),
            Resp::RunChatExportScheduleNow,
        ),
        Req::ListChatExportRuns(r) => wrap(
            req_id,
            handle_list_chat_export_runs(vault, r),
            Resp::ListChatExportRuns,
        ),
        Req::GetChatExportRun(r) => wrap(
            req_id,
            handle_get_chat_export_run(vault, r),
            Resp::GetChatExportRun,
        ),
        Req::ListChatExportAttempts(r) => wrap(
            req_id,
            handle_list_chat_export_attempts(vault, r),
            Resp::ListChatExportAttempts,
        ),
        Req::GetChatExportAttempt(r) => wrap(
            req_id,
            handle_get_chat_export_attempt(vault, r),
            Resp::GetChatExportAttempt,
        ),
        Req::RetryChatExportAttempt(r) => wrap(
            req_id,
            handle_retry_chat_export_attempt(vault, r),
            Resp::RetryChatExportAttempt,
        ),
        Req::StartAggregateAnalysis(r) => wrap(
            req_id,
            handle_start_aggregate_analysis(vault, r),
            Resp::StartAggregateAnalysis,
        ),
        Req::WatchAggregateAnalysis(r) => wrap(
            req_id,
            handle_watch_aggregate_analysis(r),
            Resp::WatchAggregateAnalysis,
        ),
        Req::CancelAggregateAnalysis(r) => wrap(
            req_id,
            handle_cancel_aggregate_analysis(r),
            Resp::CancelAggregateAnalysis,
        ),
        Req::CreateIntegrationApplication(r) => wrap(
            req_id,
            handle_create_integration_application(vault, r),
            Resp::CreateIntegrationApplication,
        ),
        Req::ListIntegrationApplications(_) => ok_frame(
            req_id,
            Resp::ListIntegrationApplications(handle_list_integration_applications(vault)),
        ),
        Req::AuthenticateIntegrationApplication(r) => wrap(
            req_id,
            handle_authenticate_integration_application(vault, r),
            Resp::AuthenticateIntegrationApplication,
        ),
        Req::RevokeIntegrationApplication(r) => wrap(
            req_id,
            handle_revoke_integration_application(vault, r),
            Resp::RevokeIntegrationApplication,
        ),
        Req::CallIntegration(r) => wrap(
            req_id,
            handle_call_integration(vault, r),
            Resp::CallIntegration,
        ),
    }
}

fn run_stdio_loop() -> i32 {
    let vault = match VaultStore::open(EnginePaths::from_env()) {
        Ok(v) => v,
        Err(err) => {
            eprintln!(
                r#"{{"schema":"alpha.diagnostic.v1","module":"runtime","operation":"watch","outcome":"failed","stage":"startup","code":"{}"}}"#,
                err.code
            );
            return 1;
        }
    };

    let stop_flag = Arc::new(AtomicBool::new(false));
    let scheduler = spawn_scheduler(vault.clone(), stop_flag.clone());

    emit_watch_ready();

    let stdin = io::stdin();
    let stdout = Arc::new(Mutex::new(io::stdout()));
    let mut reader = stdin.lock();
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();

    let exit_code = loop {
        workers.retain(|h| !h.is_finished());
        match read_frame(&mut reader) {
            Ok(Some(bytes)) => match EngineClientFrame::decode(bytes.as_slice()) {
                Ok(req_frame) => {
                    if matches!(
                        req_frame.request,
                        Some(engine_client_frame::Request::AcquireDatabaseKey(_))
                    ) {
                        let vault_bg = vault.clone();
                        let stdout_bg = stdout.clone();
                        workers.push(thread::spawn(move || {
                            let response_frame = dispatch_frame(&vault_bg, req_frame);
                            let mut guard = stdout_bg.lock().unwrap();
                            let _ = write_frame(&mut *guard, &response_frame);
                        }));
                    } else {
                        let response_frame = dispatch_frame(&vault, req_frame);
                        let mut guard = stdout.lock().unwrap();
                        if write_frame(&mut *guard, &response_frame).is_err() {
                            break 1;
                        }
                    }
                }
                Err(_) => {
                    let response_frame = err_frame(0, "FRAME_DECODE_FAILED", "protocol", false);
                    let mut guard = stdout.lock().unwrap();
                    if write_frame(&mut *guard, &response_frame).is_err() {
                        break 1;
                    }
                }
            },
            Ok(None) => break 0,
            Err(_) => break 1,
        }
    };

    for h in workers {
        let _ = h.join();
    }
    stop_flag.store(true, Ordering::SeqCst);
    let _ = scheduler.join();
    exit_code
}

fn main() {
    if std::env::args_os().len() > 1 {
        process::exit(cli::run_cli());
    }
    process::exit(run_stdio_loop());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use crate::protocol::alpha::engine::v1::{
        call_integration_request, ChatExportScheduleOptions, ChatExportSchedulePlan,
        ConfigureImageKeyRequest, ContactsRequest, CreateIntegrationApplicationRequest,
        DiscoverAccountsRequest, GetChatExportStatsRequest, GetImageMediaStatusRequest,
        ImportDatabaseKeyRequest, IntegrationGrant, ListChatExportRunsRequest,
        ListConversationsRequest, ListMessagesRequest, RunChatExportScheduleNowRequest,
        SaveChatExportScheduleRequest, SearchMessagesRequest, StartAggregateAnalysisRequest,
        StartChatExportRequest, WatchAggregateAnalysisRequest, WatchChatExportRequest,
    };
    use crate::vault::new_uuid_v4;
    use crate::wcdb::md5_hex;
    use rusqlite::Connection;

    const TEST_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_temp_dir(prefix: &str) -> (TempDirGuard, PathBuf) {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", new_uuid_v4()));
        fs::create_dir_all(&dir).unwrap();
        (TempDirGuard(dir.clone()), dir)
    }

    fn open_encrypted_db(path: &Path, key_hex: &str) -> Connection {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA key = \"x'{key_hex}'\"; PRAGMA cipher_compatibility = 4;"
        ))
        .unwrap();
        conn
    }

    struct Fixture {
        root: PathBuf,
        account_dir: PathBuf,
        db_storage: PathBuf,
        _guard: TempDirGuard,
    }

    fn create_synthetic_wechat_fixture() -> Fixture {
        let (guard, root) = make_temp_dir("weflow-rust-fixture");
        let xwechat = root.join("xwechat_files");
        let account_dir = xwechat.join("wxid_self_0001");
        let db_storage = account_dir.join("db_storage");

        // 1. session/session.db
        {
            let conn = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
            conn.execute_batch(
                "CREATE TABLE SessionTable (
                    username TEXT PRIMARY KEY,
                    type INTEGER,
                    unread_count INTEGER,
                    summary TEXT,
                    last_timestamp INTEGER,
                    sort_timestamp INTEGER,
                    is_hidden INTEGER,
                    is_pinned INTEGER
                );
                INSERT INTO SessionTable VALUES ('wxid_alice', 0, 1, 'hello', 1710000100, 1710000100, 0, 1);
                INSERT INTO SessionTable VALUES ('12345@chatroom', 2, 0, 'group', 1710000200, 1710000200, 0, 0);",
            )
            .unwrap();
        }

        // 2. contact/contact.db
        {
            let conn = open_encrypted_db(&db_storage.join("contact/contact.db"), TEST_KEY_HEX);
            conn.execute_batch(
                "CREATE TABLE contact (
                    username TEXT PRIMARY KEY,
                    alias TEXT,
                    remark TEXT,
                    nick_name TEXT,
                    local_type INTEGER,
                    flag INTEGER,
                    verify_flag INTEGER,
                    small_head_url TEXT,
                    big_head_url TEXT
                );
                INSERT INTO contact VALUES ('wxid_self_0001', 'me_alias', '', '我本人', 1, 0, 0, '', '');
                INSERT INTO contact VALUES ('wxid_alice', 'alice_id', '小美备注', 'Alice', 1, 0, 0, '', '');
                INSERT INTO contact VALUES ('12345@chatroom', '', '研发群', 'Core Team', 2, 0, 0, '', '');",
            )
            .unwrap();
        }

        // 3. message/message_0.db with Name2Id + Msg_<md5> (zstd compressed text, image, voice, mention)
        {
            let conn = open_encrypted_db(&db_storage.join("message/message_0.db"), TEST_KEY_HEX);
            let alice_tbl = format!("Msg_{}", md5_hex("wxid_alice"));
            let room_tbl = format!("Msg_{}", md5_hex("12345@chatroom"));
            conn.execute_batch(&format!(
                "CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
                 INSERT INTO Name2Id VALUES (1, 'wxid_self_0001');
                 INSERT INTO Name2Id VALUES (2, 'wxid_alice');
                 INSERT INTO Name2Id VALUES (3, '12345@chatroom');
                 CREATE TABLE {alice_tbl} (
                    local_id INTEGER PRIMARY KEY,
                    server_id INTEGER,
                    local_type INTEGER,
                    sort_seq INTEGER,
                    real_sender_id INTEGER,
                    create_time INTEGER,
                    message_content BLOB,
                    compress_content BLOB,
                    source TEXT
                 );
                 CREATE TABLE {room_tbl} (
                    local_id INTEGER PRIMARY KEY,
                    server_id INTEGER,
                    local_type INTEGER,
                    sort_seq INTEGER,
                    real_sender_id INTEGER,
                    create_time INTEGER,
                    message_content BLOB,
                    compress_content BLOB,
                    source TEXT
                 );"
            ))
            .unwrap();

            let compressed_reply = zstd::bulk::compress(b"zstd replied text", 3).unwrap();
            let t1 = 1710000000i64; // 2024-03-09
            let t2 = 1710000060i64;
            let t3 = 1710000120i64;
            let img_xml = "<msg><img md5=\"abcdef0123456789abcdef0123456789\" /></msg>";
            conn.execute(
                &format!("INSERT INTO {alice_tbl} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
                rusqlite::params![1, 9001i64, 1, t1 * 1000, 2, t1, "你好，周末见！", Vec::<u8>::new(), ""],
            )
            .unwrap();
            conn.execute(
                &format!("INSERT INTO {alice_tbl} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
                rusqlite::params![2, 9002i64, 1, t2 * 1000, 1, t2, Vec::<u8>::new(), compressed_reply, ""],
            )
            .unwrap();
            conn.execute(
                &format!("INSERT INTO {alice_tbl} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
                rusqlite::params![3, 9003i64, 3, t3 * 1000, 2, t3, img_xml, Vec::<u8>::new(), ""],
            )
            .unwrap();

            conn.execute(
                &format!("INSERT INTO {room_tbl} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
                rusqlite::params![
                    10,
                    9100i64,
                    1,
                    t2 * 1000,
                    2,
                    t2,
                    "wxid_alice:\n@所有人 请查收",
                    Vec::<u8>::new(),
                    "<msgsource><atuserlist>notify@all</atuserlist></msgsource>"
                ],
            )
            .unwrap();
        }

        // 4. hardlink/hardlink.db + XOR sample image (.dat)
        {
            let img_dir = account_dir.join("msg/attach").join(md5_hex("wxid_alice"));
            fs::create_dir_all(&img_dir).unwrap();
            // Valid JPEG header XORed with 0x5A
            let fake_jpg = [0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0xFF, 0xD9];
            let xored: Vec<u8> = fake_jpg.iter().map(|b| b ^ 0x5A).collect();
            let dat_path = img_dir.join("abcdef0123456789abcdef0123456789.dat");
            fs::write(&dat_path, &xored).unwrap();

            let conn = open_encrypted_db(&db_storage.join("hardlink/hardlink.db"), TEST_KEY_HEX);
            conn.execute_batch(
                "CREATE TABLE image_hardlink_info_v4 (md5 TEXT, file_name TEXT, dir1 TEXT, dir2 TEXT);
                 INSERT INTO image_hardlink_info_v4 VALUES ('abcdef0123456789abcdef0123456789', 'abcdef0123456789abcdef0123456789.dat', 'msg/attach', '');",
            )
            .unwrap();
        }

        // 5. media/media_0.db + sns/sns.db
        {
            let conn = open_encrypted_db(&db_storage.join("media/media_0.db"), TEST_KEY_HEX);
            conn.execute_batch(
                "CREATE TABLE VoiceInfo (svr_id INTEGER, local_id INTEGER, voice_data BLOB);",
            )
            .unwrap();

            let sns = open_encrypted_db(&db_storage.join("sns/sns.db"), TEST_KEY_HEX);
            sns.execute_batch(
                "CREATE TABLE SnsTimeLine (user_name TEXT, create_time INTEGER, type INTEGER);
                 INSERT INTO SnsTimeLine VALUES ('wxid_self_0001', 1710000000, 1);",
            )
            .unwrap();
        }

        Fixture {
            root,
            account_dir,
            db_storage,
            _guard: guard,
        }
    }

    fn make_vault(base: &Path) -> Arc<VaultStore> {
        let paths = EnginePaths {
            data_dir: base.join("data"),
            vault_dir: base.join("vault"),
            root_key_file: base.join("vault/vault-root.key"),
            snapshot_root: base.join("snapshots"),
            artifact_dir: base.join("artifacts"),
            media_cache_root: base.join("media"),
            ffmpeg_path: None,
            installation_id: new_uuid_v4(),
        };
        VaultStore::open(paths).unwrap()
    }

    #[test]
    fn database_identity_survives_writes_and_blocks_replacement() {
        let (_guard, root) = make_temp_dir("identity");
        let vault = make_vault(&root);
        let storage = root.join("wxid_test/db_storage");
        fs::create_dir_all(storage.join("session")).unwrap();
        let db = storage.join("session/session.db");
        Connection::open(&db).unwrap()
            .execute_batch("CREATE TABLE SessionTable (username TEXT)").unwrap();
        let discover = || handle_discover_accounts(&vault, DiscoverAccountsRequest {
            source_location: storage.to_string_lossy().to_string(),
        }).unwrap().accounts.remove(0);
        let account = discover();
        assert!(account.ready);
        Connection::open(&db).unwrap()
            .execute_batch("INSERT INTO SessionTable VALUES ('test')").unwrap();
        assert!(discover().ready);

        // A different file at the same location, even a byte-for-byte copy.
        let original = db.with_extension("original");
        fs::rename(&db, &original).unwrap();
        fs::copy(&original, &db).unwrap();
        let blocked = discover();
        assert_eq!(blocked.last_error_code, source_identity::CHANGED);
        assert!(!blocked.ready && !blocked.usable && !blocked.selected);
        assert_eq!(handle_list_accounts(&vault).accounts[0].handle_error_code, source_identity::CHANGED);
        assert_eq!(accounts::require_open_account(&vault, &account.id).unwrap_err().code,
                   source_identity::CHANGED);
        assert_eq!(handle_select_account(&vault, crate::protocol::alpha::engine::v1::SelectAccountRequest {
            account_id: account.id.clone(), ..Default::default()
        }).unwrap_err().code, source_identity::CHANGED);

        fs::rename(&original, &db).unwrap();
        assert!(accounts::require_open_account(&vault, &account.id).is_ok());
        assert_eq!(discover().id, account.id);

        fs::rename(&db, &original).unwrap();
        fs::copy(&original, &db).unwrap();
        let confirm = || handle_import_database_key(&vault, ImportDatabaseKeyRequest {
            account_id: account.id.clone(),
            database_key: vec![0; 32],
        });
        let saved = vault.read(|s| s.accounts[0].clone());
        fs::write(&db, [42; 128]).unwrap();
        assert!(confirm().is_err());
        assert_eq!(vault.read(|s| s.accounts[0].session_identity.clone()), saved.session_identity);
        fs::copy(&original, &db).unwrap();
        assert!(confirm().unwrap().account.unwrap().ready);
        let rebound = vault.read(|s| s.accounts[0].clone());
        assert_ne!(rebound.storage_id(), saved.storage_id());
        assert!(accounts::require_open_account(&vault, &account.id).is_ok());
    }

    #[test]
    fn legacy_identity_is_saved_only_after_validation() {
        let (_guard, root) = make_temp_dir("migration");
        let vault = make_vault(&root);
        let storage = root.join("db_storage");
        fs::create_dir_all(storage.join("session")).unwrap();
        let db = storage.join("session/session.db");
        fs::write(&db, [42; 128]).unwrap();
        vault.mutate(|state| {
            let mut old = serde_json::to_value(crate::vault::StoredAccount::default()).unwrap();
            old.as_object_mut().unwrap().remove("session_identity");
            old["id"] = "legacy".into();
            old["usable"] = true.into();
            old["data_source_path"] = storage.to_string_lossy().to_string().into();
            state.accounts.push(serde_json::from_value(old).unwrap());
            Ok(())
        }).unwrap();
        let file = root.join("vault/vault-state.enc");
        let before = fs::read(&file).unwrap();
        let failed = handle_list_accounts(&vault);
        assert_eq!(failed.accounts[0].last_error_code, source_identity::MIGRATION_FAILED);
        assert_eq!(fs::read(&file).unwrap(), before);
        assert!(vault.read(|s| s.accounts[0].session_identity.is_none()));

        fs::write(&db, []).unwrap();
        Connection::open(&db).unwrap()
            .execute_batch("CREATE TABLE SessionTable (username TEXT)").unwrap();
        assert!(handle_list_accounts(&vault).accounts[0].usable);
        let reopened = make_vault(&root);
        assert_eq!(reopened.read(|s| s.accounts[0].session_identity.clone()),
                   Some(source_identity::identify(&db).unwrap()));

        fs::write(&file, b"invalid").unwrap();
        assert!(VaultStore::open(vault.paths().clone()).is_err());
        assert_eq!(fs::read(file).unwrap(), b"invalid");
    }

    #[test]
    fn test_wcdb_and_all_modules_against_encrypted_fixture() {
        let fixture = create_synthetic_wechat_fixture();
        let (_vguard, vroot) = make_temp_dir("weflow-rust-vault");
        let vault = make_vault(&vroot);

        // Discover
        let disc = handle_discover_accounts(
            &vault,
            DiscoverAccountsRequest {
                source_location: fixture.account_dir.to_string_lossy().to_string(),
            },
        )
        .unwrap();
        assert_eq!(disc.accounts.len(), 1);
        let acc_id = disc.accounts[0].id.clone();

        // Import key
        let imp = handle_import_database_key(
            &vault,
            ImportDatabaseKeyRequest {
                account_id: acc_id.clone(),
                database_key: hex::decode(TEST_KEY_HEX).unwrap(),
            },
        )
        .unwrap();
        let open_acc = imp.account.unwrap();
        assert!(open_acc.verified);
        assert!(open_acc.usable);

        // Image XOR key auto-detect + configure
        let img_st = handle_get_image_media_status(
            &vault,
            GetImageMediaStatusRequest {
                account_id: acc_id.clone(),
                verify_sample: true,
            },
        )
        .unwrap();
        assert!(img_st.status.unwrap().detected);
        let img_cfg = handle_configure_image_key(
            &vault,
            ConfigureImageKeyRequest {
                account_id: acc_id.clone(),
                mode: 1,
                xor_key: 0,
                aes_key: Vec::new(),
            },
        )
        .unwrap();
        assert!(img_cfg.status.unwrap().verified);

        // Conversations, contacts, messages, search
        let convs = handle_list_conversations(
            &vault,
            ListConversationsRequest {
                account_id: acc_id.clone(),
                page: None,
            },
        )
        .unwrap();
        assert_eq!(convs.items.len(), 2);

        let contacts = handle_list_contacts(
            &vault,
            ContactsRequest {
                account_id: acc_id.clone(),
                query: String::new(),
                limit: 50,
                offset: 0,
                ascending: true,
                directory: None,
                lookup: None,
            },
        )
        .unwrap();
        assert!(contacts.response.unwrap().items.len() >= 2);

        let msgs = handle_list_messages(
            &vault,
            ListMessagesRequest {
                account_id: acc_id.clone(),
                conversation_id: "wxid_alice".to_string(),
                page: None,
                ascending: true,
                defer_media: Some(false),
                after_unix_ms: None,
                before_unix_ms: None,
            },
        )
        .unwrap();
        assert_eq!(msgs.items.len(), 3);
        assert_eq!(msgs.items[1].text, "zstd replied text");

        let searched = handle_search_messages(
            &vault,
            SearchMessagesRequest {
                account_id: acc_id.clone(),
                conversation_id: "wxid_alice".to_string(),
                query: "zstd".to_string(),
                page: None,
                ascending: true,
                group_by_conversation: false,
                sender_id: String::new(),
                from_unix_ms: None,
                to_unix_ms: None,
            },
        )
        .unwrap();
        assert_eq!(searched.items.len(), 1);

        // Export stats + all 10 formats via export job
        let stats = handle_get_chat_export_stats(
            &vault,
            GetChatExportStatsRequest {
                account_id: acc_id.clone(),
                conversation_ids: vec!["wxid_alice".to_string(), "missing_id".to_string()],
                refresh: false,
            },
        )
        .unwrap();
        assert_eq!(stats.items.len(), 1);
        assert_eq!(stats.items[0].total, 3);
        assert_eq!(stats.failed_conversation_ids, vec!["missing_id"]);

        let export_out = vroot.join("exports");
        fs::create_dir_all(&export_out).unwrap();
        for fmt in crate::export::SUPPORTED_EXPORT_FORMATS {
            let started = handle_start_chat_export(
                &vault,
                StartChatExportRequest {
                    account_id: acc_id.clone(),
                    conversation_ids: vec!["wxid_alice".to_string()],
                    format: (*fmt).to_string(),
                    output_directory: export_out.to_string_lossy().to_string(),
                    start_time_unix_ms: None,
                    end_time_unix_ms: None,
                    message_types: Vec::new(),
                    media_kinds: vec!["image".to_string()],
                    voice_transcripts: true,
                    utc_offset_minutes: 480,
                    output_layout: "job-folder".to_string(),
                    conflict_policy: String::new(),
                    display_name_preference: String::new(),
                    xlsx_columns: Vec::new(),
                    avatars: false,
                    cdn_fill_missing: false,
                },
            )
            .unwrap();
            let mut snap = None;
            for _ in 0..80 {
                let s = handle_watch_chat_export(WatchChatExportRequest {
                    job_id: started.job_id.clone(),
                })
                .unwrap();
                if s.state == "completed" {
                    snap = Some(s);
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let finished = snap.expect("export should finish");
            assert_eq!(finished.items.len(), 1);
            assert!(Path::new(&finished.items[0].path).is_file(), "missing doc for {fmt}");
            let manifest_raw = fs::read_to_string(&finished.items[0].media_manifest_path).unwrap();
            assert!(manifest_raw.contains("\"version\":1"));
        }

        // Schedule save + run_now + runs + attempts
        let sched_id = new_uuid_v4();
        let saved = handle_save_chat_export_schedule(
            &vault,
            SaveChatExportScheduleRequest {
                plan: Some(ChatExportSchedulePlan {
                    account_id: acc_id.clone(),
                    schedule_id: sched_id.clone(),
                    conversation_id: "wxid_alice".to_string(),
                    formats: vec!["json".to_string()],
                    include_media: true,
                    interval_seconds: 3600,
                    lookback_seconds: 0,
                    next_run_unix_ms: 0,
                    enabled: true,
                    created_at_unix_ms: 0,
                    updated_at_unix_ms: 0,
                    conversation_ids: vec!["wxid_alice".to_string()],
                    options: Some(ChatExportScheduleOptions {
                        output_directory: export_out.to_string_lossy().to_string(),
                        output_layout: "fixed".to_string(),
                        conflict_policy: "overwrite".to_string(),
                        display_name_preference: String::new(),
                        xlsx_columns: Vec::new(),
                        avatars: false,
                        message_types: Vec::new(),
                        media_kinds: vec!["image".to_string()],
                        voice_transcripts: true,
                        range_mode: "lookback".to_string(),
                    }),
                    stop_at_unix_ms: None,
                    max_runs: 0,
                    success_count: 0,
                    last_success_unix_ms: None,
                }),
                mode: 1,
                expected_updated_at_unix_ms: 0,
            },
        )
        .unwrap();
        let run_now = handle_run_chat_export_schedule_now(
            &vault,
            RunChatExportScheduleNowRequest {
                account_id: acc_id.clone(),
                schedule_id: sched_id.clone(),
                expected_updated_at_unix_ms: saved.updated_at_unix_ms,
            },
        )
        .unwrap();
        assert_eq!(run_now.outcome, "requested");
        let runs = handle_list_chat_export_runs(
            &vault,
            ListChatExportRunsRequest {
                account_id: acc_id.clone(),
                schedule_id: sched_id.clone(),
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(runs.records.len(), 1);
        assert!(vroot.join("artifacts").join(&runs.records[0].run_id).is_dir());

        // Aggregate all 6 scopes
        for (scope, conv_id, expected_ver) in [
            (1, "", "alpha-aggregate-v1"),
            (2, "12345@chatroom", "alpha-aggregate-v1"),
            (3, "", "alpha-annual-v2"),
            (4, "wxid_alice", "alpha-dual-v1"),
            (5, "", "alpha-mentions-v1"),
            (6, "", "alpha-footprint-v1"),
            (7, "12345@chatroom", "alpha-group-annual-v1"),
            (8, "", "alpha-groups-annual-v1"),
            (9, "", "alpha-moments-v1"),
            (10, "", "alpha-media-v1"),
            (11, "", "alpha-ledger-v1"),
            (12, "", "alpha-worklife-v1"),
            (13, "", "alpha-chronicle-v1"),
            (14, "", "alpha-shares-v1"),
        ] {
            let start = handle_start_aggregate_analysis(
                &vault,
                StartAggregateAnalysisRequest {
                    account_id: acc_id.clone(),
                    scope,
                    conversation_id: conv_id.to_string(),
                    excluded_conversation_ids: Vec::new(),
                    from_unix_ms: None,
                    to_unix_ms: None,
                    utc_offset_minutes: Some(480),
                    target_conversation_ids: Vec::new(),
                },
            )
            .unwrap();
            let mut done = None;
            for _ in 0..80 {
                let w = handle_watch_aggregate_analysis(WatchAggregateAnalysisRequest {
                    analysis_id: start.analysis_id.clone(),
                })
                .unwrap();
                if w.state == 2 {
                    done = Some(w);
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let report: serde_json::Value =
                serde_json::from_slice(&done.unwrap().report_json).unwrap();
            assert_eq!(report["algorithm_version"], expected_ver);
        }

        // Scope 15: circle report E2E
        let circle_start = handle_start_aggregate_analysis(
            &vault,
            StartAggregateAnalysisRequest {
                account_id: acc_id.clone(),
                scope: 15,
                conversation_id: String::new(),
                excluded_conversation_ids: Vec::new(),
                from_unix_ms: None,
                to_unix_ms: None,
                utc_offset_minutes: Some(480),
                target_conversation_ids: vec!["wxid_alice".to_string(), "wxid_bob".to_string()],
            },
        )
        .unwrap();
        let mut circle_done = None;
        for _ in 0..80 {
            let w = handle_watch_aggregate_analysis(WatchAggregateAnalysisRequest {
                analysis_id: circle_start.analysis_id.clone(),
            })
            .unwrap();
            if w.state == 2 {
                circle_done = Some(w);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let circle_report: serde_json::Value =
            serde_json::from_slice(&circle_done.unwrap().report_json).unwrap();
        assert_eq!(circle_report["algorithm_version"], "alpha-circle-v1");
        assert_eq!(circle_report["members"].as_array().unwrap().len(), 2);

        // Integration lifecycle
        let app_resp = handle_create_integration_application(
            &vault,
            CreateIntegrationApplicationRequest {
                grant: Some(IntegrationGrant {
                    name: "test-bot".to_string(),
                    account_id: acc_id.clone(),
                    all_conversations: true,
                    conversation_ids: Vec::new(),
                    operations: vec!["conversations.list".to_string()],
                    start_time_unix_ms: None,
                    end_time_unix_ms: None,
                    expires_at: now_unix_ms() + 60_000,
                }),
            },
        )
        .unwrap();
        let app_id = app_resp.application.unwrap().id;
        let call_res = handle_call_integration(
            &vault,
            crate::protocol::alpha::engine::v1::CallIntegrationRequest {
                application_id: app_id.clone(),
                credential: app_resp.credential.clone(),
                request: Some(call_integration_request::Request::ListConversations(
                    ListConversationsRequest {
                        account_id: acc_id,
                        page: None,
                    },
                )),
            },
        )
        .unwrap();
        assert!(call_res.response.is_some());
        let _ = fixture.db_storage;
    }

    #[test]
    fn test_per_db_keys_multi_shard_zstd_and_media_under_message() {
        let (_guard, root) = make_temp_dir("weflow-multishard");
        let account_dir = root.join("xwechat_files").join("wxid_self_0001");
        let db_storage = account_dir.join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("contact")).unwrap();
        fs::create_dir_all(db_storage.join("message")).unwrap();

        let k_sess = "1111111111111111111111111111111111111111111111111111111111111111";
        let k_cont = "2222222222222222222222222222222222222222222222222222222222222222";
        let k_msg0 = "3333333333333333333333333333333333333333333333333333333333333333";
        let k_msg1_unkeyed = "4444444444444444444444444444444444444444444444444444444444444444";
        let k_media0 = "5555555555555555555555555555555555555555555555555555555555555555";

        let open_sqlc4 = |rel: &str, key: &str| {
            let conn = Connection::open(db_storage.join(rel)).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA key = \"x'{key}'\";
                 PRAGMA cipher_page_size = 4096;
                 PRAGMA kdf_iter = 256000;
                 PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                 PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;"
            ))
            .unwrap();
            conn
        };

        // Empty SessionTable triggers fallback Msg_<md5> discovery
        {
            let conn = open_sqlc4("session/session.db", k_sess);
            conn.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY, type INTEGER);")
                .unwrap();
        }
        {
            let conn = open_sqlc4("contact/contact.db", k_cont);
            conn.execute_batch(
                "CREATE TABLE contact (username TEXT PRIMARY KEY, alias TEXT, remark TEXT, nick_name TEXT, local_type INTEGER, flag INTEGER, verify_flag INTEGER, small_head_url TEXT, big_head_url TEXT);
                 INSERT INTO contact VALUES ('wxid_self_0001', 'me', '', 'Self', 0, 0, 0, '', '');
                 INSERT INTO contact VALUES ('wxid_carol', 'carol', 'Carol 备注', 'Carol', 1, 0, 0, '', '');",
            )
            .unwrap();
        }
        let tbl = format!("Msg_{}", md5_hex("wxid_carol"));
        {
            let conn = open_sqlc4("message/message_0.db", k_msg0);
            let compressed = zstd::stream::encode_all("压缩后的文本消息".as_bytes(), 3).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
                 INSERT INTO Name2Id VALUES (1, 'wxid_self_0001'), (2, 'wxid_carol');
                 CREATE TABLE {tbl} (local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER, message_content TEXT, compress_content BLOB, source TEXT);"
            ))
            .unwrap();
            conn.prepare(&format!(
                "INSERT INTO {tbl} VALUES (1, 9001, 1, 1710000000000, 2, 1710000000, '', ?1, '')"
            ))
            .unwrap()
            .execute(rusqlite::params![compressed])
            .unwrap();
        }
        // Unkeyed shard (not in all_keys.json)
        {
            let conn = open_sqlc4("message/message_1.db", k_msg1_unkeyed);
            conn.execute_batch("CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);")
                .unwrap();
        }
        // media_0.db inside db_storage/message/
        {
            let conn = open_sqlc4("message/media_0.db", k_media0);
            conn.execute_batch(
                "CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
                 CREATE TABLE VoiceInfo (svr_id INTEGER, chat_name_id INTEGER, local_id INTEGER, voice_data BLOB);",
            )
            .unwrap();
        }

        let keys_json = serde_json::json!({
            "_metadata": { "note": "ignored" },
            "session/session.db": { "enc_key": k_sess },
            "contact/contact.db": { "enc_key": k_cont },
            "message/message_0.db": { "enc_key": k_msg0 },
            "message/media_0.db": { "enc_key": k_media0 },
        });
        fs::write(
            db_storage.join("all_keys.json"),
            serde_json::to_string_pretty(&keys_json).unwrap(),
        )
        .unwrap();

        let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
        assert_eq!(layout.media_dbs.len(), 1);
        assert!(layout.media_dbs[0].ends_with("message/media_0.db"));

        let (def_key, per_db) = crate::wcdb::load_optional_user_keys(&layout);
        assert!(!per_db.contains_key("_metadata"));

        let convs = crate::wcdb::read_conversations_all(
            &layout,
            def_key.as_deref(),
            &per_db,
            None,
        )
        .unwrap();
        assert_eq!(convs.len(), 1);
        assert_eq!(convs[0].id, "wxid_carol");
        assert_eq!(convs[0].display_name, "Carol 备注");

        let msgs = crate::wcdb::read_conversation_messages(
            &layout,
            def_key.as_deref(),
            &per_db,
            None,
            "wxid_carol",
            "wxid_self_0001",
            None,
            None,
        )
        .unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "压缩后的文本消息");
    }

    #[test]
    fn test_watch_database_key_acquisition_active_between_events() {
        let acct = format!("watch-test-{}", new_uuid_v4());
        crate::accounts::test_push_acq_event(&acct, false);
        let w1 = handle_watch_database_key_acquisition(
            crate::protocol::alpha::engine::v1::WatchDatabaseKeyAcquisitionRequest {
                account_id: acct.clone(),
                after_event_seq: 0,
            },
        );
        assert!(w1.active);
        assert_eq!(w1.events.len(), 1);

        // Next poll with caught-up cursor still sees active = true while non-terminal!
        let w2 = handle_watch_database_key_acquisition(
            crate::protocol::alpha::engine::v1::WatchDatabaseKeyAcquisitionRequest {
                account_id: acct.clone(),
                after_event_seq: w1.last_event_seq,
            },
        );
        assert!(w2.active);
        assert!(w2.events.is_empty());

        crate::accounts::test_push_acq_event(&acct, true);
        let w3 = handle_watch_database_key_acquisition(
            crate::protocol::alpha::engine::v1::WatchDatabaseKeyAcquisitionRequest {
                account_id: acct,
                after_event_seq: w1.last_event_seq,
            },
        );
        assert!(!w3.active);
        assert_eq!(w3.events.len(), 1);
    }

    #[test]
    fn test_message_shard_pool_fast_skip_unkeyed_and_mode_parity() {
        let (_guard, root) = make_temp_dir("weflow-shard-pool");
        let account_dir = root.join("xwechat_files").join("wxid_self_0001");
        let db_storage = account_dir.join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("contact")).unwrap();
        fs::create_dir_all(db_storage.join("message")).unwrap();

        let k_sess = "1111111111111111111111111111111111111111111111111111111111111111";
        let k_msg0 = "3333333333333333333333333333333333333333333333333333333333333333";

        {
            let conn = open_encrypted_db(&db_storage.join("session/session.db"), k_sess);
            conn.execute_batch(
                "CREATE TABLE SessionTable (username TEXT PRIMARY KEY, type INTEGER);
                 INSERT INTO SessionTable VALUES ('wxid_dave', 0);",
            )
            .unwrap();
        }
        {
            let conn = open_encrypted_db(&db_storage.join("contact/contact.db"), k_sess);
            conn.execute_batch(
                "CREATE TABLE contact (username TEXT PRIMARY KEY, alias TEXT, remark TEXT, nick_name TEXT, local_type INTEGER, flag INTEGER, verify_flag INTEGER, small_head_url TEXT, big_head_url TEXT);
                 INSERT INTO contact VALUES ('wxid_dave', '', '', 'Dave', 1, 0, 0, '', '');",
            )
            .unwrap();
        }

        let tbl = format!("Msg_{}", md5_hex("wxid_dave"));
        {
            let conn = open_encrypted_db(&db_storage.join("message/message_0.db"), k_msg0);
            conn.execute_batch(&format!(
                "CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
                 INSERT INTO Name2Id VALUES (1, 'wxid_self_0001'), (2, 'wxid_dave');
                 CREATE TABLE {tbl} (local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER, status INTEGER, message_content BLOB, compress_content BLOB, source TEXT);"
            ))
            .unwrap();

            let zstd_text = zstd::stream::encode_all("周末一起吃饭吗".as_bytes(), 3).unwrap();
            let base = 1710000000i64;
            let insert_sql = format!("INSERT INTO {tbl} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)");
            conn.execute(&insert_sql, rusqlite::params![1, 101i64, 1, base * 1000, 1, base, 2i64, "早安你好", Vec::<u8>::new(), ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![2, 102i64, 1, (base + 10) * 1000, 2, base + 10, 0i64, Vec::<u8>::new(), zstd_text, ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![3, 103i64, 3, (base + 20) * 1000, 2, base + 20, 0i64, "<msg><img md5=\"abcdef\" length=\"1024\" /></msg>", Vec::<u8>::new(), ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![4, 104i64, 34, (base + 30) * 1000, 1, base + 30, 2i64, "<msg><voicemsg voicelength=\"2500\" /></msg>", Vec::<u8>::new(), ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![5, 105i64, 49, (base + 40) * 1000, 2, base + 40, 0i64, "<msg><appmsg><title>report.pdf</title><type>6</type></appmsg></msg>", Vec::<u8>::new(), ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![6, 106i64, 49, (base + 50) * 1000, 1, base + 50, 2i64, "<msg><appmsg><title>好的收到</title><type>57</type></appmsg></msg>", Vec::<u8>::new(), ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![7, 107i64, 49, (base + 60) * 1000, 2, base + 60, 0i64, "<msg><appmsg><title>新闻链接</title><type>5</type></appmsg></msg>", Vec::<u8>::new(), ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![8, 108i64, 50, (base + 70) * 1000, 2, base + 70, 0i64, "", Vec::<u8>::new(), ""]).unwrap();
            conn.execute(&insert_sql, rusqlite::params![9, 109i64, 10000, (base + 80) * 1000, 0, base + 80, 0i64, "你们已添加了好友", Vec::<u8>::new(), ""]).unwrap();
        }

        for idx in 1..=4 {
            let unknown_key = format!("{:064x}", idx + 0x9000);
            let conn = open_encrypted_db(
                &db_storage.join(format!("message/message_{idx}.db")),
                &unknown_key,
            );
            conn.execute_batch("CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);")
                .unwrap();
        }

        let plain_path = root.join("plain_check.db");
        {
            let conn = Connection::open(&plain_path).unwrap();
            conn.execute_batch("CREATE TABLE t (x INT);").unwrap();
        }
        assert!(!crate::wcdb::is_plaintext_sqlite(&db_storage.join("message/message_0.db")));
        assert!(crate::wcdb::is_plaintext_sqlite(&plain_path));

        let mut per_db = std::collections::HashMap::new();
        per_db.insert("session/session.db".to_string(), k_sess.to_string());
        per_db.insert("contact/contact.db".to_string(), k_sess.to_string());
        per_db.insert("message/message_0.db".to_string(), k_msg0.to_string());

        let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
        let t0 = std::time::Instant::now();
        let pool = crate::wcdb::MessageShardPool::open(&layout, Some(k_sess), &per_db, None);
        let elapsed = t0.elapsed();
        assert_eq!(pool.open_shard_count(), 1);
        assert!(
            elapsed < Duration::from_millis(500),
            "unkeyed shards should be skipped immediately without PBKDF2 stalls, took {elapsed:?}"
        );

        let full = pool
            .read_conversation_messages_with_mode(
                "wxid_dave",
                "wxid_self_0001",
                None,
                None,
                crate::wcdb::MessageReadMode::Full,
            )
            .unwrap();
        let mut priv_agg = pool
            .read_conversation_messages_with_mode(
                "wxid_dave",
                "wxid_self_0001",
                None,
                None,
                crate::wcdb::MessageReadMode::PrivateAggregate,
            )
            .unwrap();
        priv_agg.sort_by(|a, b| {
            a.sent_at_unix_ms
                .cmp(&b.sent_at_unix_ms)
                .then_with(|| a.sort_seq.cmp(&b.sort_seq))
                .then_with(|| a.local_id.cmp(&b.local_id))
        });
        let annual_agg = pool
            .read_conversation_messages_with_mode(
                "wxid_dave",
                "wxid_self_0001",
                None,
                None,
                crate::wcdb::MessageReadMode::AnnualAggregate,
            )
            .unwrap();

        assert_eq!(full.len(), 9);
        assert_eq!(priv_agg.len(), full.len());
        assert_eq!(annual_agg.len(), full.len());

        for i in 0..full.len() {
            assert_eq!(priv_agg[i].is_system, full[i].is_system);
            assert_eq!(priv_agg[i].direction, full[i].direction);
            assert_eq!(priv_agg[i].aggregate_category, full[i].aggregate_category);
            assert_eq!(priv_agg[i].sent_at_unix_ms, full[i].sent_at_unix_ms);
            assert_eq!(priv_agg[i].sender_id, full[i].sender_id);

            assert_eq!(annual_agg[i].is_system, full[i].is_system);
            assert_eq!(annual_agg[i].direction, full[i].direction);
            assert_eq!(annual_agg[i].aggregate_category, full[i].aggregate_category);
            assert_eq!(annual_agg[i].export_kind, full[i].export_kind);
            assert_eq!(annual_agg[i].sent_at_unix_ms, full[i].sent_at_unix_ms);
            if annual_agg[i].export_kind == "text" {
                assert_eq!(annual_agg[i].text, full[i].text);
            }
        }
    }

    #[test]
    fn test_sync_derived_shard_keys_unlocks_new_shard_without_lldb() {
        let (_guard, root) = make_temp_dir("weflow-sync-shard");
        let db_storage = root.join("xwechat_files").join("wxid_self_0001").join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("message")).unwrap();

        let passphrase = "vault-persisted-passphrase";
        let passphrase_hex = hex::encode(passphrase.as_bytes());
        let open_with_passphrase = |rel: &str| {
            let conn = Connection::open(db_storage.join(rel)).unwrap();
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
        };

        open_with_passphrase("session/session.db");
        open_with_passphrase("message/message_0.db");

        let mut per_db = std::collections::HashMap::new();
        let derived_initial = crate::accounts::sync_derived_shard_keys(
            &db_storage,
            Some(&passphrase_hex),
            &mut per_db,
            None,
        );
        assert_eq!(derived_initial, 2);
        assert!(per_db.contains_key("session/session.db"));
        assert!(per_db.contains_key("message/message_0.db"));

        // Re-running when all existing targets are already keyed does zero work.
        assert_eq!(
            crate::accounts::sync_derived_shard_keys(
                &db_storage,
                Some(&passphrase_hex),
                &mut per_db,
                None,
            ),
            0
        );

        // Simulate WeChat creating a brand-new shard under full SIP.
        open_with_passphrase("message/message_7.db");
        let vault_key_path = root.join("keys-test.json");
        let derived_new = crate::accounts::sync_derived_shard_keys(
            &db_storage,
            Some(&passphrase_hex),
            &mut per_db,
            Some(&vault_key_path),
        );
        assert_eq!(derived_new, 1);
        assert!(per_db.contains_key("message/message_7.db"));
        assert!(vault_key_path.is_file());

        let conn = crate::wcdb::open_db_readonly(
            &db_storage.join("message/message_7.db"),
            &db_storage,
            None,
            &per_db,
            None,
        )
        .unwrap();
        let val: i64 = conn
            .query_row("SELECT id FROM t LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, 1);
    }

    #[test]
    fn test_sns_macos_xml_only_and_feedsv20_commentv20_and_auto_key_sync() {
        let (_guard, root) = make_temp_dir("weflow-sns-schemas");

        // Case 1: macOS WeChat 4.x SnsTimeLine(tid, user_name, content) with NO create_time/type columns
        {
            let acc_dir = root.join("acc1");
            let db_storage = acc_dir.join("db_storage");
            fs::create_dir_all(db_storage.join("session")).unwrap();
            fs::create_dir_all(db_storage.join("sns")).unwrap();
            let sess = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
            sess.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY);").unwrap();
            drop(sess);

            let sns = open_encrypted_db(&db_storage.join("sns/sns.db"), TEST_KEY_HEX);
            let xml = "<TimelineObject><username>wxid_owner</username><createTime>1710000000</createTime><contentDesc>今天天气真好</contentDesc><location city=\"杭州\" poiName=\"西湖\"/><ContentObject><contentStyle>1</contentStyle></ContentObject></TimelineObject>";
            sns.execute_batch(
                "CREATE TABLE SnsTimeLine (tid INTEGER PRIMARY KEY, user_name TEXT, content TEXT);",
            )
            .unwrap();
            sns.execute(
                "INSERT INTO SnsTimeLine VALUES (1001, 'wxid_owner', ?1)",
                rusqlite::params![xml],
            )
            .unwrap();
            drop(sns);

            let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
            let empty_keys = std::collections::HashMap::new();
            let data = crate::wcdb::read_sns_detailed_report(
                &layout,
                Some(TEST_KEY_HEX),
                &empty_keys,
                None,
                "wxid_owner",
                None,
                None,
            )
            .expect("should read XML-only SnsTimeLine");
            assert_eq!(data.posts.len(), 1);
            assert_eq!(data.posts[0].sent_at_unix_ms, 1_710_000_000_000);
            assert_eq!(data.posts[0].content_type, 1);
            assert_eq!(data.posts[0].caption, "今天天气真好");
            assert_eq!(data.posts[0].location, "杭州 · 西湖");

            let annual = crate::wcdb::read_sns_annual_stats(
                &layout,
                Some(TEST_KEY_HEX),
                &empty_keys,
                None,
                "wxid_owner",
                None,
                None,
            )
            .expect("annual stats delegates to detailed report");
            assert_eq!(annual.posts, 1);
            assert_eq!(annual.post_types.get(&1), Some(&1));
        }

        // Case 2: FeedsV20 + CommentV20 camelCase schema
        {
            let acc_dir = root.join("acc2");
            let db_storage = acc_dir.join("db_storage");
            fs::create_dir_all(db_storage.join("session")).unwrap();
            fs::create_dir_all(db_storage.join("sns")).unwrap();
            let sess = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
            sess.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY);").unwrap();
            drop(sess);

            let sns = open_encrypted_db(&db_storage.join("sns/sns.db"), TEST_KEY_HEX);
            sns.execute_batch(
                "CREATE TABLE FeedsV20 (FeedId TEXT, CreateTime INTEGER, Type INTEGER, UserName TEXT, Content TEXT);
                 CREATE TABLE CommentV20 (FeedId TEXT, FromUserName TEXT, ToUserName TEXT, CommentType INTEGER, CreateTime INTEGER);
                 INSERT INTO FeedsV20 VALUES ('f1', 1710000100, 2, 'wxid_me', '<TimelineObject><contentDesc>纯文字测试</contentDesc></TimelineObject>');
                 INSERT INTO FeedsV20 VALUES ('f2', 1710000200, 1, 'wxid_friend', '<TimelineObject><contentDesc>好友动态</contentDesc></TimelineObject>');
                 INSERT INTO CommentV20 VALUES ('f1', 'wxid_friend', 'wxid_me', 1, 1710000300);
                 INSERT INTO CommentV20 VALUES ('f1', 'wxid_bob', 'wxid_me', 2, 1710000400);
                 INSERT INTO CommentV20 VALUES ('f2', 'wxid_me', 'wxid_friend', 1, 1710000500);",
            )
            .unwrap();
            drop(sns);

            let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
            let empty_keys = std::collections::HashMap::new();
            let data = crate::wcdb::read_sns_detailed_report(
                &layout,
                Some(TEST_KEY_HEX),
                &empty_keys,
                None,
                "wxid_me",
                None,
                None,
            )
            .expect("should read FeedsV20 + CommentV20");
            assert_eq!(data.posts.len(), 1);
            assert_eq!(data.posts[0].content_type, 2);
            assert!(data.interactions_available);
            assert_eq!(data.likes_received, 1);
            assert_eq!(data.comments_received, 1);
            assert_eq!(data.likes_given, 1);
            assert_eq!(data.top_likers[0].0, "wxid_friend");
            assert_eq!(data.top_liked_authors[0].0, "wxid_friend");
        }

        // Case 3: require_open_account auto-derives missing sns/sns.db key from wcdb_passphrase_hex
        {
            let acc_dir = root.join("acc3");
            let db_storage = acc_dir.join("db_storage");
            fs::create_dir_all(db_storage.join("session")).unwrap();
            fs::create_dir_all(db_storage.join("sns")).unwrap();
            let passphrase = "sns-passphrase-2026!";
            let passphrase_hex = hex::encode(passphrase.as_bytes());

            let create_db = |rel: &str, sql: &str| {
                let conn = Connection::open(db_storage.join(rel)).unwrap();
                conn.execute_batch(&format!(
                    "PRAGMA key = '{passphrase}';
                     PRAGMA cipher_page_size = 4096;
                     PRAGMA kdf_iter = 256000;
                     PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
                     PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
                     {sql}"
                ))
                .unwrap();
            };
            create_db("session/session.db", "CREATE TABLE SessionTable (username TEXT PRIMARY KEY);");
            create_db("sns/sns.db", "CREATE TABLE SnsTimeLine (tid INTEGER PRIMARY KEY, user_name TEXT, content TEXT);");

            let mut per_db_keys = std::collections::HashMap::new();
            let derived_sess = crate::accounts::sync_derived_shard_keys(
                &db_storage,
                Some(&passphrase_hex),
                &mut per_db_keys,
                None,
            );
            assert_eq!(derived_sess, 2);
            // Drop sns/sns.db key so require_open_account must re-derive it.
            per_db_keys.remove("sns/sns.db");
            assert!(!per_db_keys.contains_key("sns/sns.db"));

            let (_vguard, vroot) = make_temp_dir("weflow-sns-vault");
            let vault = make_vault(&vroot);
            let acc_id = "acc-sns-sync".to_string();
            vault
                .mutate(|state| {
                    state.accounts.push(crate::vault::StoredAccount {
                        id: acc_id.clone(),
                        subject_id: "wxid_me".to_string(),
                        display_name: "我".to_string(),
                        data_source_path: db_storage.to_string_lossy().to_string(),
                        wcdb_passphrase_hex: Some(passphrase_hex.clone()),
                        per_db_keys,
                        usable: true,
                        verified: true,
                        selected: true,
                        session_identity: source_identity::identify(&db_storage.join("session/session.db")).ok(),
                        ..Default::default()
                    });
                    Ok(())
                })
                .unwrap();

            let (opened, _layout, _snap) = crate::accounts::require_open_account(&vault, &acc_id).unwrap();
            assert!(
                opened.per_db_keys.keys().any(|k| k.eq_ignore_ascii_case("sns/sns.db")),
                "require_open_account must derive missing sns/sns.db key"
            );
        }
    }

    #[test]
    fn test_sns_multi_table_multi_db_dedup_message_tmp3_and_malformed_xml() {
        let (_guard, root) = make_temp_dir("weflow-sns-multitable");
        let db_storage = root.join("acc").join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("sns")).unwrap();

        let sess = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
        sess.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY);").unwrap();
        drop(sess);

        // Timestamps in 2025 (UTC):
        let ts_2025_01: i64 = 1_736_000_000; // 2025-01-04
        let ts_2025_03: i64 = 1_741_000_000; // 2025-03-03
        let ts_2025_11: i64 = 1_762_000_000; // 2025-11-01
        let ts_2025_12: i64 = 1_765_000_000; // 2025-12-06

        let sns = open_encrypted_db(&db_storage.join("sns/sns.db"), TEST_KEY_HEX);
        sns.execute_batch(
            "CREATE TABLE SnsTimeLine (tid INTEGER PRIMARY KEY, user_name TEXT, content TEXT);
             CREATE TABLE SnsUserPage (tid INTEGER PRIMARY KEY, user_name TEXT, content TEXT);
             CREATE TABLE SnsMessage_tmp3 (
                 local_id INTEGER PRIMARY KEY,
                 create_time INTEGER,
                 type INTEGER,
                 feed_id TEXT,
                 from_username TEXT,
                 to_username TEXT,
                 content TEXT
             );",
        )
        .unwrap();

        let xml_2001 = format!(
            "<TimelineObject><username>wxid_me</username><createTime>{ts_2025_11}</createTime><contentDesc>十一月动态</contentDesc><ContentObject><contentStyle>2</contentStyle></ContentObject></TimelineObject>"
        );
        // Leading binary/non-XML prefix + unescaped '&' before <createTime>
        let mut blob_2002: Vec<u8> = vec![0x01, 0x02, 0x03];
        blob_2002.extend_from_slice(
            format!(
                "<TimelineObject><username>wxid_me</username><contentDesc>a & b 十二月</contentDesc><createTime>{ts_2025_12}</createTime><ContentObject><contentStyle>1</contentStyle></ContentObject></TimelineObject>"
            )
            .as_bytes(),
        );
        let xml_1001 = format!(
            "<TimelineObject><username>wxid_me</username><createTime>{ts_2025_03}</createTime><contentDesc>三月相册</contentDesc><ContentObject><contentStyle>2</contentStyle></ContentObject></TimelineObject>"
        );

        sns.execute(
            "INSERT INTO SnsTimeLine VALUES (2001, 'wxid_me', ?1)",
            rusqlite::params![xml_2001],
        )
        .unwrap();
        sns.execute(
            "INSERT INTO SnsTimeLine VALUES (2002, 'wxid_me', ?1)",
            rusqlite::params![blob_2002],
        )
        .unwrap();
        sns.execute(
            "INSERT INTO SnsUserPage VALUES (1001, 'wxid_me', ?1)",
            rusqlite::params![xml_1001],
        )
        .unwrap();
        // Duplicate tid=2002 in SnsUserPage must be deduplicated
        sns.execute(
            "INSERT INTO SnsUserPage VALUES (2002, 'wxid_me', ?1)",
            rusqlite::params![blob_2002],
        )
        .unwrap();

        sns.execute_batch(&format!(
            "INSERT INTO SnsMessage_tmp3 VALUES (1, {ts_2025_11}, 1, '2001', 'wxid_alice', 'wxid_me', '');
             INSERT INTO SnsMessage_tmp3 VALUES (2, {ts_2025_11}, 2, '2001', 'wxid_bob', 'wxid_me', '真不错');
             INSERT INTO SnsMessage_tmp3 VALUES (3, {ts_2025_11}, 5, '2001', 'wxid_sys', 'wxid_me', '');"
        ))
        .unwrap();
        drop(sns);

        // Second file sns/sns_1.db with older historical post
        let sns1 = open_encrypted_db(&db_storage.join("sns/sns_1.db"), TEST_KEY_HEX);
        sns1.execute_batch("CREATE TABLE SnsTimeLine (tid INTEGER PRIMARY KEY, user_name TEXT, content TEXT);")
            .unwrap();
        let xml_900 = format!(
            "<TimelineObject><username>wxid_me</username><createTime>{ts_2025_01}</createTime><contentDesc>一月历史</contentDesc><ContentObject><contentStyle>2</contentStyle></ContentObject></TimelineObject>"
        );
        sns1.execute(
            "INSERT INTO SnsTimeLine VALUES (900, 'wxid_me', ?1)",
            rusqlite::params![xml_900],
        )
        .unwrap();
        drop(sns1);

        let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
        assert_eq!(layout.sns_dbs.len(), 2, "must discover both sns.db and sns_1.db");

        let empty_keys = std::collections::HashMap::new();
        let data = crate::wcdb::read_sns_detailed_report(
            &layout,
            Some(TEST_KEY_HEX),
            &empty_keys,
            None,
            "wxid_me",
            None,
            None,
        )
        .expect("should merge across sns DBs and tables");

        assert_eq!(data.posts.len(), 4, "must return 4 unique posts without duplicates");
        assert_eq!(
            data.posts.iter().map(|p| p.sent_at_unix_ms).collect::<Vec<_>>(),
            vec![
                ts_2025_01 * 1000,
                ts_2025_03 * 1000,
                ts_2025_11 * 1000,
                ts_2025_12 * 1000,
            ]
        );
        assert_eq!(data.posts[3].caption, "a & b 十二月");
        assert_eq!(data.posts[3].content_type, 1);
        assert!(data.interactions_available);
        assert_eq!(data.likes_received, 1);
        assert_eq!(data.comments_received, 1);
    }

    #[test]
    fn test_pat_messages_wechat4_and_legacy_parity_and_shares_report() {
        let (_guard, root) = make_temp_dir("weflow-pat-parity");
        let db_storage = root.join("acc").join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("message")).unwrap();

        let sess = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
        sess.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY);").unwrap();
        drop(sess);

        let priv_tbl = format!("Msg_{}", crate::wcdb::md5_hex("wxid_dave"));
        let grp_tbl = format!("Msg_{}", crate::wcdb::md5_hex("room1@chatroom"));
        let conn = open_encrypted_db(&db_storage.join("message/message_0.db"), TEST_KEY_HEX);
        conn.execute_batch(&format!(
            "CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
             INSERT INTO Name2Id VALUES (1, 'wxid_self_0001'), (2, 'wxid_dave');
             CREATE TABLE {priv_tbl} (local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER, status INTEGER, message_content BLOB, compress_content BLOB, source TEXT);
             CREATE TABLE {grp_tbl} (local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER, status INTEGER, message_content BLOB, compress_content BLOB, source TEXT);"
        ))
        .unwrap();

        let pat4_xml = "<msg><patMsg><recordNum>2</recordNum><records><record><fromUser>wxid_self_0001</fromUser><pattedUser>wxid_dave</pattedUser><templete>\"${wxid_self_0001}\" 拍了拍 \"${wxid_dave}\"</templete></record><record><fromUser>wxid_dave</fromUser><pattedUser>wxid_self_0001</pattedUser><templete>\"${wxid_dave}\" 拍了拍 \"${wxid_self_0001}\"</templete></record></records></patMsg></msg>";
        let pat4_zstd = zstd::stream::encode_all(pat4_xml.as_bytes(), 3).unwrap();
        let base = 1_740_000_000i64;
        let insert_priv = format!("INSERT INTO {priv_tbl} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)");
        conn.execute(
            &insert_priv,
            rusqlite::params![1, 101i64, 266287972401i64, base * 1000, 0i64, base, 0i64, Vec::<u8>::new(), pat4_zstd, ""],
        )
        .unwrap();
        conn.execute(
            &insert_priv,
            rusqlite::params![2, 102i64, 10000i64, (base + 10) * 1000, 0i64, base + 10, 0i64, "你拍了拍\"Dave\"的肩膀", Vec::<u8>::new(), ""],
        )
        .unwrap();
        conn.execute(
            &insert_priv,
            rusqlite::params![3, 103i64, 10000i64, (base + 20) * 1000, 0i64, base + 20, 0i64, "\"Dave\"拍了拍你", Vec::<u8>::new(), ""],
        )
        .unwrap();
        conn.execute(
            &insert_priv,
            rusqlite::params![4, 104i64, 10000i64, (base + 30) * 1000, 0i64, base + 30, 0i64, "你们已添加了好友", Vec::<u8>::new(), ""],
        )
        .unwrap();
        conn.execute(
            &insert_priv,
            rusqlite::params![5, 105i64, 1i64, (base + 40) * 1000, 1i64, base + 40, 2i64, "哈哈我拍了拍他", Vec::<u8>::new(), ""],
        )
        .unwrap();

        let grp_pat = "<sysmsg type=\"patmsg\"><patMsg><fromUser>wxid_dave</fromUser><pattedUser>wxid_self_0001</pattedUser></patMsg></sysmsg>";
        let insert_grp = format!("INSERT INTO {grp_tbl} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)");
        conn.execute(
            &insert_grp,
            rusqlite::params![1, 201i64, 10002i64, (base + 50) * 1000, 2i64, base + 50, 0i64, grp_pat, Vec::<u8>::new(), ""],
        )
        .unwrap();
        drop(conn);

        let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
        let empty_keys = std::collections::HashMap::new();
        let pool = crate::wcdb::MessageShardPool::open(&layout, Some(TEST_KEY_HEX), &empty_keys, None);

        let full = pool
            .read_conversation_messages_with_mode(
                "wxid_dave",
                "wxid_self_0001",
                None,
                None,
                crate::wcdb::MessageReadMode::Full,
            )
            .unwrap();
        let mut priv_agg = pool
            .read_conversation_messages_with_mode(
                "wxid_dave",
                "wxid_self_0001",
                None,
                None,
                crate::wcdb::MessageReadMode::PrivateAggregate,
            )
            .unwrap();
        priv_agg.sort_by_key(|m| m.local_id);
        let annual_agg = pool
            .read_conversation_messages_with_mode(
                "wxid_dave",
                "wxid_self_0001",
                None,
                None,
                crate::wcdb::MessageReadMode::AnnualAggregate,
            )
            .unwrap();

        assert_eq!(full.len(), 5);
        assert_eq!(priv_agg.len(), 5);
        assert_eq!(annual_agg.len(), 5);
        for i in 0..5 {
            assert_eq!(priv_agg[i].is_system, full[i].is_system);
            assert_eq!(priv_agg[i].direction, full[i].direction);
            assert_eq!(priv_agg[i].aggregate_category, full[i].aggregate_category);
            assert_eq!(priv_agg[i].export_kind, full[i].export_kind);

            assert_eq!(annual_agg[i].is_system, full[i].is_system);
            assert_eq!(annual_agg[i].direction, full[i].direction);
            assert_eq!(annual_agg[i].aggregate_category, full[i].aggregate_category);
            assert_eq!(annual_agg[i].export_kind, full[i].export_kind);
        }

        // Row 1 (266287972401), Row 2 (你拍了拍), Row 3 (拍了拍你)
        assert_eq!(full[0].aggregate_category, "pat");
        assert!(!full[0].is_system);
        assert_eq!(full[0].direction, 2);
        assert_eq!(full[1].aggregate_category, "pat");
        assert!(!full[1].is_system);
        assert_eq!(full[1].direction, 2);
        assert_eq!(full[2].aggregate_category, "pat");
        assert!(!full[2].is_system);
        assert_eq!(full[2].direction, 1);

        // Non-pat 10000 and normal text 1
        assert!(full[3].is_system);
        assert_eq!(full[3].aggregate_category, "other");
        assert!(!full[4].is_system);
        assert_eq!(full[4].aggregate_category, "text");

        let grp_msgs = pool
            .read_conversation_messages("room1@chatroom", "wxid_self_0001", None, None)
            .unwrap();
        assert_eq!(grp_msgs.len(), 1);
        assert_eq!(grp_msgs[0].aggregate_category, "pat");
        assert!(!grp_msgs[0].is_system);

        let self_ids = crate::wcdb::collect_self_ids(
            &layout,
            Some(TEST_KEY_HEX),
            &empty_keys,
            None,
            "wxid_self_0001",
        );
        let per_conv = vec![
            (
                crate::aggregate::TargetConv {
                    id: "wxid_dave".to_string(),
                    display_name: "Dave".to_string(),
                },
                Ok(full),
            ),
            (
                crate::aggregate::TargetConv {
                    id: "room1@chatroom".to_string(),
                    display_name: "测试群".to_string(),
                },
                Ok(grp_msgs),
            ),
        ];
        let raw = crate::aggregate_reports::serialize_shares_report(
            &per_conv,
            &self_ids,
            0,
            None,
            None,
            480,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["pats"]["total"], 5);
        assert_eq!(v["pats"]["sent"], 2);
        assert_eq!(v["pats"]["received"], 2);
        assert_eq!(v["pats"]["group_pats"], 1);
        assert_eq!(v["pats"]["top_partners"][0]["conversation_id"], "wxid_dave");
        assert_eq!(v["pats"]["top_partners"][0]["count"], 4);
    }

    #[test]
    fn test_exclude_filehelper_emoticon_resolver_and_annual_summaries() {
        use aes::cipher::BlockEncrypt;
        use aes::Aes128;
        use md5::{Digest, Md5};

        let (_guard, root) = make_temp_dir("weflow-annual-summary-ext");
        let acc_dir = root.join("wxid_me_ab12");
        let db_storage = acc_dir.join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("message")).unwrap();
        fs::create_dir_all(db_storage.join("emoticon")).unwrap();
        fs::create_dir_all(acc_dir.join("cache/2026-12/Emoticon")).unwrap();

        // 1. Verify filehelper, weixin, gh_test, mphelper are excluded while wxid_* and @openim are kept
        let mk_conv = |id: &str, kind: i32, name: &str| crate::wcdb::ConversationRow {
            id: id.to_string(),
            kind,
            display_name: name.to_string(),
            avatar_uri: String::new(),
            last_activity_unix_ms: 0,
            preview: String::new(),
            sort_timestamp: None,
            is_folded: None,
            is_pinned: None,
            official_account_kind: 0,
            unread_count: None,
            is_muted: None,
            remark: None,
            nickname: None,
        };
        let all_convs = vec![
            mk_conv("wxid_alice", 1, "Alice"),
            mk_conv("123456@openim", 1, "企微同事"),
            mk_conv("filehelper", 1, "文件传输助手"), // even if stale DB tagged kind=1
            mk_conv("weixin", 1, "微信团队"),
            mk_conv("gh_test", 3, "公众号"),
            mk_conv("mphelper", 1, "公众平台助手"),
            mk_conv("room1@chatroom", 2, "测试群"),
        ];
        let empty_excl = std::collections::HashSet::new();
        for scope in [1, 3, 10, 13] {
            let (selected, _) =
                crate::aggregate::select_target_conversations(scope, "", &[], &all_convs, &empty_excl);
            let ids: Vec<&str> = selected.iter().map(|t| t.id.as_str()).collect();
            assert_eq!(ids, vec!["wxid_alice", "123456@openim"], "scope {scope} must keep only friends");
        }
        let (s14, _) =
            crate::aggregate::select_target_conversations(14, "", &[], &all_convs, &empty_excl);
        let ids14: Vec<&str> = s14.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(
            ids14,
            vec!["wxid_alice", "123456@openim", "room1@chatroom"],
            "scope 14 must exclude filehelper and system/official accounts"
        );

        // 2. Setup minimal session.db + emoticon.db with AES-128-CBC PersistStore bundle + >120KiB PNG cache
        let sess = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
        sess.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY);").unwrap();
        drop(sess);

        let large_md5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        // Build a valid >120 KiB PNG (160 KiB payload)
        let mut big_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        big_png.resize(160 * 1024, 0x33);
        fs::write(
            acc_dir.join(format!("cache/2026-12/Emoticon/{large_md5}_thumb.png")),
            &big_png,
        )
        .unwrap();

        let store_md5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let pkg_id = "pkg_demo_01";
        let pkg_md5 = crate::wcdb::md5_hex(pkg_id);
        let small_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D];
        let uin_dir = acc_dir.join("msg/mmkv");
        fs::create_dir_all(&uin_dir).unwrap();
        // Write uin candidate via key_info file or account folder suffix — easiest: use derive_emoticon_aes_key_candidates directly
        // Actually write account docs config under Documents/app_data/login/wxid_me/ so collect_uin_candidates picks it up
        let key_candidates = crate::media::derive_emoticon_aes_key_candidates(&acc_dir, Some("wxid_me"));
        let store_dir = acc_dir
            .join("business/emoticon/PersistStore")
            .join(&pkg_md5[..2]);
        fs::create_dir_all(&store_dir).unwrap();

        let bundle_bytes = if let Some(key) = key_candidates.first() {
            use aes::cipher::KeyInit;
            let cipher = Aes128::new(aes::cipher::generic_array::GenericArray::from_slice(key));
            let pad_len = 16 - (small_png.len() % 16);
            let mut plain = small_png.clone();
            plain.extend(std::iter::repeat(pad_len as u8).take(pad_len));
            let mut prev = *key;
            let mut ct = Vec::with_capacity(plain.len());
            for chunk in plain.chunks_exact(16) {
                let mut block = [0u8; 16];
                for i in 0..16 {
                    block[i] = chunk[i] ^ prev[i];
                }
                cipher.encrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block));
                ct.extend_from_slice(&block);
                prev = block;
            }
            ct
        } else {
            small_png.clone()
        };
        let _ = Md5::digest(b"");
        fs::write(store_dir.join(&pkg_md5), &bundle_bytes).unwrap();

        let emo_conn = open_encrypted_db(&db_storage.join("emoticon/emoticon.db"), TEST_KEY_HEX);
        emo_conn
            .execute_batch(&format!(
                "CREATE TABLE kStoreEmoticonFilesTable (package_id_ TEXT, md5_ TEXT, emoticon_offset_ INTEGER, emoticon_size_ INTEGER, thumb_offset_ INTEGER, thumb_size_ INTEGER);
                 INSERT INTO kStoreEmoticonFilesTable VALUES ('{pkg_id}', '{store_md5}', 0, {}, 0, {});",
                small_png.len(),
                small_png.len()
            ))
            .unwrap();
        drop(emo_conn);

        let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
        let acc = crate::vault::StoredAccount {
            id: "acc-summary".to_string(),
            subject_id: "wxid_me".to_string(),
            display_name: "我".to_string(),
            data_source_path: db_storage.to_string_lossy().to_string(),
            database_key_hex: Some(TEST_KEY_HEX.to_string()),
            usable: true,
            verified: true,
            selected: true,
            ..Default::default()
        };

        let mut resolver = crate::media::EmoticonPreviewResolver::new(&acc, &layout, None);
        let uri_big = resolver
            .load_preview_data_uri(large_md5)
            .expect("must load >120KiB PNG under cache/2026-12/Emoticon/<md5>_thumb.png");
        assert!(uri_big.starts_with("data:image/png;base64,"));
        let uri_store = resolver
            .load_preview_data_uri(store_md5)
            .expect("must load PersistStore entry");
        assert!(uri_store.starts_with("data:image/png;base64,"));

        // 3. Verify serialize_annual_report populates media_summary and shares_summary
        let mk_m = |id: i32, dir: i32, cat: &'static str, kind: &'static str, raw: &str, md5s: Vec<String>, voice_ms: Option<u64>| crate::wcdb::ParsedMessage {
            id: id.to_string(),
            conversation_id: "wxid_alice".to_string(),
            local_id: id,
            server_id: id as i64,
            sent_at_unix_ms: 1_740_000_000_000 + (id as i64) * 1000,
            sort_seq: id as i64,
            direction: dir,
            export_kind: kind,
            aggregate_category: cat,
            is_system: false,
            text: String::new(),
            raw_content: raw.to_string(),
            raw_source: String::new(),
            sender_id: if dir == 2 { "wxid_me" } else { "wxid_alice" }.to_string(),
            source_type: 1,
            voice_transcript: String::new(),
            media_md5s: md5s,
            media_size_bytes: None,
            voice_duration_ms: voice_ms,
            file_name: None,
            is_pat_all: false,
            is_pat_self_mention: false,
            display_json: Vec::new(),
        };

        let alice_msgs = vec![
            mk_m(1, 2, "emoji", "emoji", "", vec![large_md5.to_string()], None),
            mk_m(2, 1, "emoji", "emoji", "", vec![store_md5.to_string()], None),
            mk_m(3, 2, "voice", "voice", "", vec![], Some(12_500)),
            mk_m(4, 1, "link", "link", "<msg><appmsg><url>https://www.bilibili.com/video/BV1</url></appmsg></msg>", vec![], None),
            mk_m(5, 2, "mini_program", "link", "<msg><appmsg><sourcedisplayname>瑞幸咖啡</sourcedisplayname></appmsg></msg>", vec![], None),
            mk_m(6, 1, "location", "location", "<msg><location poiname=\"西湖\" city=\"杭州\" /></msg>", vec![], None),
            mk_m(7, 3, "pat", "system", "<msg><patMsg><fromUser>wxid_me</fromUser><pattedUser>wxid_alice</pattedUser></patMsg></msg>", vec![], None),
        ];

        let raw_ann = crate::aggregate::serialize_annual_report(
            &acc,
            &layout,
            &root,
            &[(
                crate::aggregate::TargetConv {
                    id: "wxid_alice".to_string(),
                    display_name: "Alice".to_string(),
                },
                Ok(alice_msgs),
            )],
            0,
            None,
            None,
            480,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw_ann).unwrap();
        assert_eq!(v["media_summary"]["emojis"], 2);
        assert_eq!(v["media_summary"]["voices"], 1);
        assert_eq!(v["media_summary"]["voice_duration_ms"], 12_500);
        assert_eq!(v["media_summary"]["total_media"], 3);
        assert_eq!(v["media_summary"]["top_emojis"].as_array().unwrap().len(), 2);
        assert!(v["media_summary"]["top_emojis"][0]["preview_data_uri"].as_str().unwrap().starts_with("data:image/png;base64,"));
        assert_eq!(v["media_summary"]["top_emoji_friend"]["conversation_id"], "wxid_alice");

        assert_eq!(v["shares_summary"]["total_shares"], 4);
        assert_eq!(v["shares_summary"]["links_count"], 1);
        assert_eq!(v["shares_summary"]["mini_programs_count"], 1);
        assert_eq!(v["shares_summary"]["locations_count"], 1);
        assert_eq!(v["shares_summary"]["pats_count"], 1);
        assert_eq!(v["shares_summary"]["pats_sent"], 1);
        assert_eq!(v["shares_summary"]["pats_received"], 0);
        assert_eq!(v["shares_summary"]["top_platforms"][0]["platform"], "哔哩哔哩");
        assert_eq!(v["shares_summary"]["top_apps"][0]["name"], "瑞幸咖啡");
        assert_eq!(v["shares_summary"]["top_places"][0]["label"], "西湖");
        assert_eq!(v["shares_summary"]["top_pat_friend"]["conversation_id"], "wxid_alice");
    }

    #[test]
    fn test_exact_contact_lookup_chatroom_ext_buffer_and_head_image() {
        let (_guard, root) = make_temp_dir("exact-contact-lookup");
        let acc_dir = root.join("wxid_me_abcd");
        let db_storage = acc_dir.join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("contact")).unwrap();
        fs::create_dir_all(db_storage.join("head_image")).unwrap();

        let sess = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
        sess.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY);").unwrap();
        drop(sess);

        let encode_varint = |mut v: u64, dst: &mut Vec<u8>| {
            loop {
                let mut b = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                dst.push(b);
                if v == 0 {
                    break;
                }
            }
        };
        let encode_str_field = |field: u64, s: &str, dst: &mut Vec<u8>| {
            encode_varint((field << 3) | 2, dst);
            encode_varint(s.len() as u64, dst);
            dst.extend_from_slice(s.as_bytes());
        };
        let encode_member = |wxid: &str, name: &str| -> Vec<u8> {
            let mut m = Vec::new();
            encode_str_field(1, wxid, &mut m);
            encode_str_field(2, name, &mut m);
            let mut wrap = Vec::new();
            encode_varint((1 << 3) | 2, &mut wrap);
            encode_varint(m.len() as u64, &mut wrap);
            wrap.extend_from_slice(&m);
            wrap
        };
        let raw_pb = encode_member("wxid_raw_member", "群友原始");
        let zstd_source = encode_member("wxid_zstd_member", "群友压缩");
        let zstd_pb = zstd::stream::encode_all(zstd_source.as_slice(), 0).unwrap();

        let c_conn = open_encrypted_db(&db_storage.join("contact/contact.db"), TEST_KEY_HEX);
        c_conn
            .execute_batch(
                "CREATE TABLE contact (username TEXT PRIMARY KEY, nick_name TEXT, remark TEXT, alias TEXT, small_head_url TEXT, big_head_url TEXT, local_type INTEGER, flag INTEGER, verify_flag INTEGER, encrypt_username TEXT);
                 CREATE TABLE stranger (username TEXT PRIMARY KEY, nick_name TEXT, remark TEXT, alias TEXT, small_head_url TEXT, big_head_url TEXT, local_type INTEGER, encrypt_username TEXT);
                 CREATE TABLE chat_room (username TEXT PRIMARY KEY, ext_buffer BLOB);
                 INSERT INTO contact VALUES ('wxid_merged', '', '', '', '', '', 1, 0, 0, '');
                 INSERT INTO stranger VALUES ('wxid_merged', '陌生人昵称', '', 'merged_alias', '', '', 3, 'v3_ticket_123');",
            )
            .unwrap();
        c_conn
            .execute(
                "INSERT INTO chat_room (username, ext_buffer) VALUES (?1, ?2)",
                rusqlite::params!["room_raw@chatroom", raw_pb],
            )
            .unwrap();
        c_conn
            .execute(
                "INSERT INTO chat_room (username, ext_buffer) VALUES (?1, ?2)",
                rusqlite::params!["room_zstd@chatroom", zstd_pb],
            )
            .unwrap();
        drop(c_conn);

        let jpeg_bytes: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0xFF, 0xD9];
        let h_conn = open_encrypted_db(&db_storage.join("head_image/head_image.db"), TEST_KEY_HEX);
        h_conn
            .execute_batch("CREATE TABLE head_image (username TEXT PRIMARY KEY, image_buffer BLOB);")
            .unwrap();
        h_conn
            .execute(
                "INSERT INTO head_image (username, image_buffer) VALUES (?1, ?2)",
                rusqlite::params!["wxid_merged", jpeg_bytes],
            )
            .unwrap();
        h_conn
            .execute(
                "INSERT INTO head_image (username, image_buffer) VALUES (?1, ?2)",
                rusqlite::params!["wxid_raw_member", jpeg_bytes],
            )
            .unwrap();
        drop(h_conn);

        let (_vguard, vroot) = make_temp_dir("exact-contact-vault");
        let vault = make_vault(&vroot);
        let disc = handle_discover_accounts(
            &vault,
            DiscoverAccountsRequest {
                source_location: acc_dir.to_string_lossy().to_string(),
            },
        )
        .unwrap();
        let acc_id = disc.accounts[0].id.clone();
        handle_import_database_key(
            &vault,
            ImportDatabaseKeyRequest {
                account_id: acc_id.clone(),
                database_key: hex::decode(TEST_KEY_HEX).unwrap(),
            },
        )
        .unwrap();

        let query_contacts = |q: &str| {
            handle_list_contacts(
                &vault,
                ContactsRequest {
                    account_id: acc_id.clone(),
                    query: q.to_string(),
                    limit: 10,
                    offset: 0,
                    ascending: true,
                    directory: None,
                    lookup: None,
                },
            )
            .unwrap()
            .response
            .unwrap()
            .items
        };

        let merged = query_contacts("__alpha_contact_exact:wxid_merged");
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].nickname, "陌生人昵称");
        assert_eq!(merged[0].alias, "merged_alias");
        assert!(merged[0].avatar_ref.starts_with("data:image/jpeg;base64,"));

        let ticket = query_contacts("__alpha_contact_ticket:v3_ticket_123");
        assert_eq!(ticket.len(), 1);
        assert_eq!(ticket[0].username, "wxid_merged");
        assert!(ticket[0].avatar_ref.starts_with("data:image/jpeg;base64,"));

        let raw_member = query_contacts("__alpha_contact_exact:wxid_raw_member");
        assert_eq!(raw_member.len(), 1);
        assert_eq!(raw_member[0].nickname, "群友原始");
        assert_eq!(raw_member[0].display_name, "群友原始");
        assert!(raw_member[0].avatar_ref.starts_with("data:image/jpeg;base64,"));

        let zstd_member = query_contacts("__alpha_contact_exact:wxid_zstd_member");
        assert_eq!(zstd_member.len(), 1);
        assert_eq!(zstd_member[0].nickname, "群友压缩");
        assert_eq!(zstd_member[0].display_name, "群友压缩");

        assert!(query_contacts("__alpha_contact_exact:wxid_missing").is_empty());
    }

    #[test]
    fn test_received_emoticon_resolution_and_cdn_url_policy() {
        let (_guard, root) = make_temp_dir("received-emoji-test");
        let acc_dir = root.join("wxid_me_abcd");
        let db_storage = acc_dir.join("db_storage");
        fs::create_dir_all(db_storage.join("session")).unwrap();
        fs::create_dir_all(db_storage.join("emoticon")).unwrap();
        fs::create_dir_all(acc_dir.join("business/emoticon/Cache")).unwrap();
        let conv_md5 = crate::wcdb::md5_hex("wxid_friend");
        fs::create_dir_all(acc_dir.join(format!("msg/attach/{conv_md5}/2026-12/Img"))).unwrap();

        let sess = open_encrypted_db(&db_storage.join("session/session.db"), TEST_KEY_HEX);
        sess.execute_batch("CREATE TABLE SessionTable (username TEXT PRIMARY KEY);").unwrap();
        drop(sess);

        let png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D];
        let encrypt_cbc = |plain_src: &[u8], key: &[u8; 16]| -> Vec<u8> {
            use aes::cipher::{BlockEncrypt, KeyInit};
            let cipher = aes::Aes128::new(aes::cipher::generic_array::GenericArray::from_slice(key));
            let pad_len = 16 - (plain_src.len() % 16);
            let mut plain = plain_src.to_vec();
            plain.extend(std::iter::repeat(pad_len as u8).take(pad_len));
            let mut prev = *key;
            let mut ct = Vec::with_capacity(plain.len());
            for chunk in plain.chunks_exact(16) {
                let mut block = [0u8; 16];
                for i in 0..16 {
                    block[i] = chunk[i] ^ prev[i];
                }
                cipher.encrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block));
                ct.extend_from_slice(&block);
                prev = block;
            }
            ct
        };

        // 1. externmd5 / kNonStoreEmoticonTable.extern_md5
        let ns_md5 = "11111111111111111111111111111111";
        let ns_ext_md5 = "22222222222222222222222222222222";
        fs::write(acc_dir.join(format!("business/emoticon/Cache/{ns_ext_md5}.png")), &png).unwrap();

        // 2. Per-emoji aeskey in business/emoticon/Cache/thumb_<md5>.bin
        let aes_md5 = "33333333333333333333333333333333";
        let emoji_key: [u8; 16] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01];
        fs::write(
            acc_dir.join(format!("business/emoticon/Cache/thumb_{aes_md5}.bin")),
            encrypt_cbc(&png, &emoji_key),
        )
        .unwrap();

        // 3. msg/attach/<conv_md5>/<md5>.dat
        let attach_md5 = "44444444444444444444444444444444";
        let xor_key = 0x5Au8;
        let xored_png: Vec<u8> = png.iter().map(|b| b ^ xor_key).collect();
        fs::write(
            acc_dir.join(format!("msg/attach/{conv_md5}/2026-12/Img/{attach_md5}.dat")),
            &xored_png,
        )
        .unwrap();

        // 4. ThumbStore-only entry (emoticon_size_ = 0, thumb_size_ > 0)
        let thumb_only_md5 = "55555555555555555555555555555555";
        let pkg_id = "pkg_thumb_only";
        let pkg_md5 = crate::wcdb::md5_hex(pkg_id);
        let thumb_store_dir = acc_dir.join("business/emoticon/ThumbStore").join(&pkg_md5[..2]);
        fs::create_dir_all(&thumb_store_dir).unwrap();
        fs::write(thumb_store_dir.join(&pkg_md5), &png).unwrap();

        let emo_conn = open_encrypted_db(&db_storage.join("emoticon/emoticon.db"), TEST_KEY_HEX);
        emo_conn
            .execute_batch(&format!(
                "CREATE TABLE kStoreEmoticonFilesTable (package_id_ TEXT, md5_ TEXT, emoticon_offset_ INTEGER, emoticon_size_ INTEGER, thumb_offset_ INTEGER, thumb_size_ INTEGER);
                 INSERT INTO kStoreEmoticonFilesTable VALUES ('{pkg_id}', '{thumb_only_md5}', 0, 0, 0, {});
                 CREATE TABLE kNonStoreEmoticonTable (md5 TEXT, extern_md5 TEXT, aes_key TEXT, cdn_url TEXT, thumb_url TEXT, encrypt_url TEXT, extern_url TEXT, tp_url TEXT);
                 INSERT INTO kNonStoreEmoticonTable VALUES ('{ns_md5}', '{ns_ext_md5}', '', '', '', '', '', '');",
                png.len()
            ))
            .unwrap();
        drop(emo_conn);

        let layout = crate::wcdb::inspect_layout(&db_storage).unwrap();
        let acc = crate::vault::StoredAccount {
            id: "acc-recv-emo".to_string(),
            subject_id: "wxid_me".to_string(),
            display_name: "我".to_string(),
            data_source_path: db_storage.to_string_lossy().to_string(),
            database_key_hex: Some(TEST_KEY_HEX.to_string()),
            image_xor_key: Some(xor_key),
            usable: true,
            verified: true,
            selected: true,
            ..Default::default()
        };

        let mut resolver = crate::media::EmoticonPreviewResolver::new(&acc, &layout, None);
        assert!(resolver
            .load_preview_data_uri_with_hint(ns_md5, None)
            .unwrap()
            .starts_with("data:image/png;base64,"));

        let mut aes_hint = crate::media::EmojiResolveHint::default();
        aes_hint.aes_keys.push(hex::encode(emoji_key));
        assert!(resolver
            .load_preview_data_uri_with_hint(aes_md5, Some(&aes_hint))
            .unwrap()
            .starts_with("data:image/png;base64,"));

        let mut attach_hint = crate::media::EmojiResolveHint::default();
        attach_hint.push_conv_md5(conv_md5);
        assert!(resolver
            .load_preview_data_uri_with_hint(attach_md5, Some(&attach_hint))
            .unwrap()
            .starts_with("data:image/png;base64,"));

        assert!(resolver
            .load_preview_data_uri_with_hint(thumb_only_md5, None)
            .unwrap()
            .starts_with("data:image/png;base64,"));

        // XML fallback with unescaped & in URL
        let meta = crate::wcdb::extract_emoji_xml_meta(
            r#"<msg><emoji md5="aaaa" externmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" aeskey="0102" cdnurl="http://emoji.qpic.cn/wx_emoji/abc?a=1&b=2" /></msg>"#,
        );
        assert_eq!(meta.extern_md5.as_deref(), Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        assert_eq!(meta.cdn_url.as_deref(), Some("http://emoji.qpic.cn/wx_emoji/abc?a=1&b=2"));

        // CDN URL allowlist / SSRF rejection
        assert!(crate::media::is_allowed_emoji_cdn_url("https://emoji.qpic.cn/wx_emoji/abc"));
        assert!(crate::media::is_allowed_emoji_cdn_url("http://mmbiz.qpic.cn/mmemoticon/xyz/0"));
        assert!(crate::media::is_allowed_emoji_cdn_url("https://vweixinf.tc.qq.com/download?a=1"));
        assert!(!crate::media::is_allowed_emoji_cdn_url("https://evil.com/emoji.png"));
        assert!(!crate::media::is_allowed_emoji_cdn_url("http://127.0.0.1/secret"));
        assert!(!crate::media::is_allowed_emoji_cdn_url("file:///etc/passwd"));
        assert!(!crate::media::is_allowed_emoji_cdn_url("https://user@emoji.qpic.cn/x"));
        assert!(!crate::media::is_allowed_emoji_cdn_url("https://emoji.qpic.cn:8080/x"));
        assert!(!crate::media::is_allowed_emoji_cdn_url("https://notqpic.cn/x"));
    }
}
