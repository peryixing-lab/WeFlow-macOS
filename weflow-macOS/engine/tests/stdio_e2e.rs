#[allow(dead_code)]
#[path = "../src/protocol.rs"]
mod protocol;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use md5::{Digest, Md5};
use prost::Message;
use rusqlite::Connection;

use crate::protocol::alpha::common::v1::ProtocolVersion;
use crate::protocol::alpha::engine::v1::{
    DiscoverAccountsRequest, GetChatExportCapabilitiesRequest, HelloRequest,
    ImportDatabaseKeyRequest, ListConversationsRequest,
};
use crate::protocol::alpha::transport::v1::{
    engine_client_frame, engine_server_frame, EngineClientFrame, EngineServerFrame,
};
use crate::protocol::{read_frame, SUPPORTED_METHOD_IDS};

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(prefix: &str) -> (TempDirGuard, PathBuf) {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    (TempDirGuard(dir.clone()), dir)
}

fn md5_hex(s: &str) -> String {
    let mut h = Md5::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn create_minimal_fixture(root: &Path) -> PathBuf {
    let account_dir = root.join("xwechat_files/wxid_subproc_01");
    let db_storage = account_dir.join("db_storage");
    fs::create_dir_all(db_storage.join("session")).unwrap();
    fs::create_dir_all(db_storage.join("contact")).unwrap();
    fs::create_dir_all(db_storage.join("message")).unwrap();

    for (rel, sql) in [
        (
            "session/session.db",
            "CREATE TABLE SessionTable (username TEXT PRIMARY KEY, type INTEGER, unread_count INTEGER, summary TEXT, last_timestamp INTEGER, sort_timestamp INTEGER, is_hidden INTEGER, is_pinned INTEGER);
             INSERT INTO SessionTable VALUES ('wxid_bob', 0, 0, 'hi', 1710000100, 1710000100, 0, 0);",
        ),
        (
            "contact/contact.db",
            "CREATE TABLE contact (username TEXT PRIMARY KEY, alias TEXT, remark TEXT, nick_name TEXT, local_type INTEGER, flag INTEGER, verify_flag INTEGER, small_head_url TEXT, big_head_url TEXT);
             INSERT INTO contact VALUES ('wxid_bob', 'bob', 'Bob Remark', 'Bob', 1, 0, 0, '', '');",
        ),
    ] {
        let conn = Connection::open(db_storage.join(rel)).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA key = \"x'{TEST_KEY_HEX}'\"; PRAGMA cipher_compatibility = 4; {sql}"
        ))
        .unwrap();
    }

    let tbl = format!("Msg_{}", md5_hex("wxid_bob"));
    let msg_conn = Connection::open(db_storage.join("message/message_0.db")).unwrap();
    msg_conn
        .execute_batch(&format!(
            "PRAGMA key = \"x'{TEST_KEY_HEX}'\"; PRAGMA cipher_compatibility = 4;
             CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
             INSERT INTO Name2Id VALUES (1, 'wxid_subproc_01'), (2, 'wxid_bob');
             CREATE TABLE {tbl} (local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER, message_content BLOB, compress_content BLOB, source TEXT);
             INSERT INTO {tbl} VALUES (1, 1001, 1, 1710000100000, 2, 1710000100, 'hello macOS WeFlow', X'', '');"
        ))
        .unwrap();

    account_dir
}

#[test]
fn test_subprocess_stdio_protobuf_roundtrip() {
    let (_guard, root) = make_temp_dir("weflow-stdio-e2e");
    let account_dir = create_minimal_fixture(&root);
    let bin = env!("CARGO_BIN_EXE_weflow-lite-runtime-release");

    let mut child = Command::new(bin)
        .env("ALPHA_DATA_DIR", root.join("data"))
        .env("ALPHA_ARTIFACT_DIR", root.join("artifacts"))
        .env("ALPHA_WCDB_SNAPSHOT_ROOT", root.join("snapshots"))
        .env("ALPHA_NATIVE_VAULT_DIR", root.join("vault"))
        .env("ALPHA_NATIVE_VAULT_KEY_PROVIDER", "file")
        .env("ALPHA_NATIVE_VAULT_ROOT_KEY_FILE", root.join("vault/root.key"))
        .env("ALPHA_MEDIA_CACHE_ROOT", root.join("media"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stderr_reader = BufReader::new(child.stderr.take().unwrap());
    let mut ready_line = String::new();
    stderr_reader.read_line(&mut ready_line).unwrap();
    assert!(ready_line.contains("LITE_RUNTIME_WATCH_READY"));

    let mut child_in = child.stdin.take().unwrap();
    let mut child_out = child.stdout.take().unwrap();

    let send_recv = |req_id: u64,
                     request: engine_client_frame::Request,
                     stdin: &mut std::process::ChildStdin,
                     stdout: &mut std::process::ChildStdout|
     -> EngineServerFrame {
        let frame = EngineClientFrame {
            request_id: req_id,
            request: Some(request),
        };
        let bytes = frame.encode_to_vec();
        stdin
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        stdin.write_all(&bytes).unwrap();
        stdin.flush().unwrap();
        let raw = read_frame(stdout).unwrap().expect("expected response frame");
        EngineServerFrame::decode(raw.as_slice()).unwrap()
    };

    let hello = send_recv(
        1,
        engine_client_frame::Request::Hello(HelloRequest {
            protocol: Some(ProtocolVersion { major: 1, minor: 0 }),
            desktop_version: env!("CARGO_PKG_VERSION").to_string(),
            desktop_build_id: "e2e".to_string(),
            client_nonce: vec![1, 2, 3],
            bootstrap_proof: Vec::new(),
        }),
        &mut child_in,
        &mut child_out,
    );
    let Some(engine_server_frame::Response::Hello(h)) = hello.response else {
        panic!("expected hello");
    };
    assert_eq!(h.supported_method_ids, SUPPORTED_METHOD_IDS);
    assert_eq!(h.components[0].version, env!("CARGO_PKG_VERSION"));
    assert!(h.supports_export_time_range);

    let disc = send_recv(
        2,
        engine_client_frame::Request::DiscoverAccounts(DiscoverAccountsRequest {
            source_location: account_dir.to_string_lossy().to_string(),
        }),
        &mut child_in,
        &mut child_out,
    );
    let Some(engine_server_frame::Response::DiscoverAccounts(da)) = disc.response else {
        panic!("expected discover");
    };
    assert_eq!(da.accounts.len(), 1);
    let acc_id = da.accounts[0].id.clone();

    let imp = send_recv(
        3,
        engine_client_frame::Request::ImportDatabaseKey(ImportDatabaseKeyRequest {
            account_id: acc_id.clone(),
            database_key: hex::decode(TEST_KEY_HEX).unwrap(),
        }),
        &mut child_in,
        &mut child_out,
    );
    assert!(imp.error.is_none());

    let convs = send_recv(
        4,
        engine_client_frame::Request::ListConversations(ListConversationsRequest {
            account_id: acc_id,
            page: None,
        }),
        &mut child_in,
        &mut child_out,
    );
    let Some(engine_server_frame::Response::ListConversations(lc)) = convs.response else {
        panic!("expected conversations");
    };
    assert_eq!(lc.items.len(), 1);
    assert_eq!(lc.items[0].display_name, "Bob Remark");
    assert_eq!(lc.items[0].remark.as_deref(), Some("Bob Remark"));
    assert_eq!(lc.items[0].nickname.as_deref(), Some("Bob"));

    let cap = send_recv(
        5,
        engine_client_frame::Request::GetChatExportCapabilities(
            GetChatExportCapabilitiesRequest {},
        ),
        &mut child_in,
        &mut child_out,
    );
    let Some(engine_server_frame::Response::GetChatExportCapabilities(c)) = cap.response else {
        panic!("expected export capabilities");
    };
    assert_eq!(c.max_conversations, 500);

    drop(child_in);
    let mut eof = [0u8; 1];
    assert_eq!(child_out.read(&mut eof).unwrap(), 0);
    assert!(child.wait().unwrap().success());
}

#[test]
fn test_cli_decrypt_dbs_and_export_chat_e2e() {
    let (_guard, root) = make_temp_dir("weflow-cli-e2e");
    let account_dir = root.join("xwechat_files/wxid_cli_01");
    let db_storage = account_dir.join("db_storage");
    fs::create_dir_all(db_storage.join("session")).unwrap();
    fs::create_dir_all(db_storage.join("contact")).unwrap();
    fs::create_dir_all(db_storage.join("message")).unwrap();

    let key_sess = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let key_cont = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let key_msg = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    let init_sqlc4 = |path: PathBuf, key: &str, sql: &str| {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA key = \"x'{key}'\";
             PRAGMA cipher_page_size = 4096;
             PRAGMA kdf_iter = 256000;
             PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
             PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
             {sql}"
        ))
        .unwrap();
    };

    init_sqlc4(
        db_storage.join("session/session.db"),
        key_sess,
        "CREATE TABLE SessionTable (username TEXT PRIMARY KEY, type INTEGER, unread_count INTEGER, summary TEXT, last_timestamp INTEGER, sort_timestamp INTEGER, is_hidden INTEGER, is_pinned INTEGER);
         INSERT INTO SessionTable VALUES ('wxid_dave', 0, 0, '晚安', 1710000100, 1710000100, 0, 0);",
    );
    init_sqlc4(
        db_storage.join("contact/contact.db"),
        key_cont,
        "CREATE TABLE contact (username TEXT PRIMARY KEY, alias TEXT, remark TEXT, nick_name TEXT, local_type INTEGER, flag INTEGER, verify_flag INTEGER, small_head_url TEXT, big_head_url TEXT);
         INSERT INTO contact VALUES ('wxid_cli_01', 'me', '', 'Me', 0, 0, 0, '', '');
         INSERT INTO contact VALUES ('wxid_dave', 'dave_id', 'Dave 备注', 'Dave', 1, 0, 0, '', '');",
    );

    let tbl = format!("Msg_{}", md5_hex("wxid_dave"));
    // Keep WAL open with uncommitted-checkpoint data while decrypting & exporting
    let msg_conn = Connection::open(db_storage.join("message/message_0.db")).unwrap();
    msg_conn
        .execute_batch(&format!(
            "PRAGMA key = \"x'{key_msg}'\";
             PRAGMA cipher_page_size = 4096;
             PRAGMA kdf_iter = 256000;
             PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
             PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
             PRAGMA journal_mode = WAL;
             CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
             INSERT INTO Name2Id VALUES (1, 'wxid_cli_01'), (2, 'wxid_dave');
             CREATE TABLE {tbl} (local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER, message_content BLOB, compress_content BLOB, source TEXT);
             INSERT INTO {tbl} VALUES (1, 2001, 1, 1710000050000, 2, 1710000050, '你好 CLI', X'', '');
             INSERT INTO {tbl} VALUES (2, 2002, 1, 1710000100000, 1, 1710000100, '晚安', X'', '');"
        ))
        .unwrap();

    let keys_path = root.join("all_keys.json");
    fs::write(
        &keys_path,
        format!(
            "{{\n  \"session/session.db\": {{\"enc_key\": \"{key_sess}\"}},\n  \"contact/contact.db\": {{\"enc_key\": \"{key_cont}\"}},\n  \"message/message_0.db\": {{\"enc_key\": \"{key_msg}\"}}\n}}\n"
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_weflow-lite-runtime-release");
    let dec_dir = root.join("decrypted");

    let dec_out = Command::new(bin)
        .args([
            "decrypt-dbs",
            "--db-dir",
            &db_storage.to_string_lossy(),
            "--keys",
            &keys_path.to_string_lossy(),
            "--out",
            &dec_dir.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        dec_out.status.success(),
        "decrypt-dbs failed: {}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    assert!(dec_dir.join("session/session.db").is_file());
    assert!(dec_dir.join("message/message_0.db").is_file());

    // Close live WAL writer after decrypt-dbs proved WAL-safe snapshot export works!
    drop(msg_conn);

    // Check plain sqlite can read decrypted DB directly
    let plain_msg = Connection::open(dec_dir.join("message/message_0.db")).unwrap();
    let cnt: i64 = plain_msg
        .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, 2);

    let list_out = Command::new(bin)
        .args([
            "export-chat",
            "--db-dir",
            &dec_dir.to_string_lossy(),
            "--list",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("Dave 备注"));
    assert!(list_stdout.contains("wxid_dave"));

    let export_dir = root.join("exported");
    let exp_out = Command::new(bin)
        .args([
            "export-chat",
            "--db-dir",
            &db_storage.to_string_lossy(),
            "--keys",
            &keys_path.to_string_lossy(),
            "--name",
            "Dave",
            "--formats",
            "txt,csv,json",
            "--out",
            &export_dir.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "export-chat failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );

    let txt = fs::read_to_string(export_dir.join("chat.txt")).unwrap();
    assert!(txt.contains("你好 CLI"));
    assert!(txt.contains("晚安"));

    let csv_bytes = fs::read(export_dir.join("chat.csv")).unwrap();
    assert_eq!(&csv_bytes[..3], &[0xEF, 0xBB, 0xBF]);
    let csv_str = String::from_utf8(csv_bytes[3..].to_vec()).unwrap();
    assert!(csv_str.contains("时间,发送者,发送者ID,类型,内容,附件"));
    assert!(csv_str.contains("你好 CLI"));

    let json_str = fs::read_to_string(export_dir.join("chat.json")).unwrap();
    assert!(json_str.contains("你好 CLI"));
    assert!(json_str.contains("Dave 备注"));
}
