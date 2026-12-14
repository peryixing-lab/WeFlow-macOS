use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, FixedOffset, TimeZone};
use walkdir::WalkDir;

use crate::export::{
    build_local_media_index, format_extension, process_media_for_messages, sanitize_folder_name,
    write_export_document, DirectExportParams, LocalMediaIndex, CHAT_EXPORT_MEDIA_KINDS,
    CHAT_EXPORT_XLSX_DEFAULT_COLUMNS,
};
use crate::key_extract::{
    auto_detect_macos_db_storage_dirs, collect_encrypted_dbs, decrypt_database_file,
    load_existing_verified_keys, write_all_keys_json, ExtractionMethod, ExtractionOptions,
    KeyExtractionReport,
};
use crate::media::{
    auto_derive_image_keys, derive_xor_key_from_legacy_dat, derive_xor_key_from_v4_tail,
    find_sample_dat_files,
};
use crate::vault::{detect_ffmpeg, new_uuid_v4, StoredAccount};
use crate::wcdb::{
    clean_account_subject_id, detect_self_username, inspect_layout, load_optional_user_keys,
    md5_hex, normalize_unix_ms, open_db_readonly, parse_keys_json_str, read_contacts_all,
    read_conversation_messages, read_conversations_all, AccountDbLayout, ContactRow,
    CHAT_EXPORT_MESSAGE_TYPES,
};

struct TempSnapDir(PathBuf);
impl TempSnapDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("weflow-cli-snap-{}", new_uuid_v4()));
        let _ = fs::create_dir_all(&dir);
        Self(dir)
    }
}
impl Drop for TempSnapDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn run_cli() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return 0;
    }

    match args[0].as_str() {
        "extract-keys" => cmd_extract_keys(&args[1..]),
        "decrypt-dbs" => cmd_decrypt_dbs(&args[1..]),
        "export-chat" => cmd_export_chat(&args[1..]),
        other => {
            eprintln!("未知子命令: {other}");
            print_usage();
            2
        }
    }
}

fn print_usage() {
    println!(
        r#"WeFlow macOS 微信密钥提取与聊天记录导出 CLI

用法:
  weflow-lite-runtime-release <command> [options]

子命令:
  extract-keys   从正在运行的微信进程提取数据库密钥并生成 all_keys.json
    --pid <PID>           指定微信主进程 PID（默认自动查找 WeChat）
    --db-dir <DIR>        指定 db_storage 或账号目录（默认自动检测）
    --out <FILE>          输出密钥文件路径（默认 ./all_keys.json）
    --wait <SECS>         最大等待秒数（默认 auto/lldb 模式 90 秒，memscan 模式 0）
    --settle <SECS>       捕获核心库后继续收集其余分片库的稳定秒数（默认 8）
    --method <MODE>       提取策略：auto（默认，先扫描后自动 lldb）| memscan | lldb
    --merge <FILE>        合并已有密钥文件（默认同步读取 --out 中已有有效密钥）
    --phase-file <FILE>   将当前阶段写入状态文件（内部使用）
    --parent-pid <PID>    父进程 PID（内部守护使用）
    --json                输出单行 JSON 结果
    --no-write            不写入密钥文件

  decrypt-dbs    使用 all_keys.json 将加密数据库批量解密为明文 SQLite
    --db-dir <DIR>        源 db_storage 目录（默认自动检测）
    --keys <FILE>         all_keys.json 路径（默认 ./all_keys.json）
    --out <DIR>           明文 SQLite 输出目录（默认 ./decrypted）

  export-chat    列出或导出聊天记录（支持加密库+密钥，或已解密目录）
    --db-dir <DIR>        db_storage 或 decrypted 目录（默认自动检测）
    --keys <FILE>         可选 all_keys.json / keys.json 路径
    --list                列出所有会话与消息统计
    --top <N>             --list 显示前 N 条会话（默认 30）
    --name <QUERY>        按昵称/备注/微信号模糊搜索并导出
    --username <ID>       按 wxid / chatroom ID 精确导出
    --all                 导出全部会话
    --formats <LIST>      导出格式，逗号分隔（默认 txt,csv,json；支持 html,markdown,xlsx,sql 等）
    --media               同时解密并导出图片/语音/视频/文件附件
    --my-wxid <ID>        手动指定自己的 wxid（默认自动识别）
    --out <DIR>           导出目录（默认 ./exported）
"#
    );
}

fn resolve_storage_root(raw: Option<&str>) -> Result<PathBuf, String> {
    if let Some(p) = raw {
        let base = PathBuf::from(p);
        if !base.exists() || !base.is_dir() {
            return Err(format!("目录不存在或不可读: {}", base.display()));
        }
        let sub = base.join("db_storage");
        if sub.is_dir()
            && (sub.join("session/session.db").is_file() || sub.join("session.db").is_file())
        {
            return Ok(fs::canonicalize(&sub).unwrap_or(sub));
        }
        return Ok(fs::canonicalize(&base).unwrap_or(base));
    }

    let detected = auto_detect_macos_db_storage_dirs();
    detected.into_iter().next().ok_or_else(|| {
        "未能自动检测到微信 db_storage 目录，请使用 --db-dir 手动指定".to_string()
    })
}

fn require_arg_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("参数 {flag} 缺少值"))
}

fn cmd_extract_keys(args: &[String]) -> i32 {
    let mut pid: u32 = 0;
    let mut db_dir_arg: Option<String> = None;
    let mut out_path = PathBuf::from("all_keys.json");
    let mut wait_secs: u64 = 0;
    let mut settle_secs: u64 = 8;
    let mut method = ExtractionMethod::Auto;
    let mut merge_path: Option<PathBuf> = None;
    let mut phase_file: Option<PathBuf> = None;
    let mut parent_pid: Option<u32> = None;
    let mut json_mode = false;
    let mut no_write = false;
    let mut restart_wechat = false;
    let mut log_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" => match require_arg_value(args, &mut i, "--pid").and_then(|v| {
                v.parse::<u32>()
                    .map_err(|_| format!("无效 PID: {v}"))
            }) {
                Ok(v) => pid = v,
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--db-dir" => match require_arg_value(args, &mut i, "--db-dir") {
                Ok(v) => db_dir_arg = Some(v),
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--out" | "-o" => match require_arg_value(args, &mut i, "--out") {
                Ok(v) => out_path = PathBuf::from(v),
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--wait" => match require_arg_value(args, &mut i, "--wait").and_then(|v| {
                v.parse::<u64>()
                    .map_err(|_| format!("无效等待秒数: {v}"))
            }) {
                Ok(v) => wait_secs = v,
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--settle" => match require_arg_value(args, &mut i, "--settle").and_then(|v| {
                v.parse::<u64>()
                    .map_err(|_| format!("无效稳定秒数: {v}"))
            }) {
                Ok(v) => settle_secs = v,
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--method" => match require_arg_value(args, &mut i, "--method").and_then(|v| {
                ExtractionMethod::parse(&v)
                    .ok_or_else(|| format!("无效提取方式 {v}（可选: auto, memscan, lldb）"))
            }) {
                Ok(v) => method = v,
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--merge" => match require_arg_value(args, &mut i, "--merge") {
                Ok(v) => merge_path = Some(PathBuf::from(v)),
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--phase-file" => match require_arg_value(args, &mut i, "--phase-file") {
                Ok(v) => phase_file = Some(PathBuf::from(v)),
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--parent-pid" => match require_arg_value(args, &mut i, "--parent-pid").and_then(|v| {
                v.parse::<u32>()
                    .map_err(|_| format!("无效父进程 PID: {v}"))
            }) {
                Ok(v) => parent_pid = Some(v),
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "--json" => json_mode = true,
            "--no-write" => no_write = true,
            "--restart-wechat" => restart_wechat = true,
            "--no-restart-wechat" => restart_wechat = false,
            "--log-file" => match require_arg_value(args, &mut i, "--log-file") {
                Ok(v) => log_file = Some(PathBuf::from(v)),
                Err(e) => return emit_extract_error(json_mode, "DATABASE_KEY_ACQUISITION_REQUEST_INVALID", &e),
            },
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other => {
                return emit_extract_error(
                    json_mode,
                    "DATABASE_KEY_ACQUISITION_REQUEST_INVALID",
                    &format!("未知参数: {other}"),
                );
            }
        }
        i += 1;
    }

    let db_storage = match resolve_storage_root(db_dir_arg.as_deref()) {
        Ok(p) => p,
        Err(msg) => return emit_extract_error(json_mode, "SOURCE_DIRECTORY_UNREADABLE", &msg),
    };

    let targets_for_merge = collect_encrypted_dbs(&db_storage);
    let existing_keys = if let Some(mp) = merge_path.as_deref() {
        load_existing_verified_keys(mp, &targets_for_merge)
    } else if !no_write && out_path.is_file() {
        load_existing_verified_keys(&out_path, &targets_for_merge)
    } else {
        BTreeMap::new()
    };

    #[cfg(target_os = "macos")]
    {
        crate::key_extract::reset_stop_request();
        crate::key_extract::install_stop_signal_handlers();

        match crate::key_extract::extract_keys_from_process_with_options(ExtractionOptions {
            requested_pid: pid,
            db_storage_root: db_storage,
            wait_secs,
            settle_secs,
            method,
            phase_file,
            parent_pid,
            existing_keys,
            verbose_cli: !json_mode,
            incremental_out_path: (!no_write).then(|| out_path.clone()),
            restart_wechat,
            log_file,
        }) {
            Ok(report) => {
                if !no_write {
                    if let Err(err) = write_all_keys_json(&out_path, &report.keys) {
                        return emit_extract_error(json_mode, "KEY_VAULT_SEAL_FAILED", &err);
                    }
                }
                if json_mode {
                    if let Ok(line) = serde_json::to_string(&report) {
                        println!("{line}");
                    }
                    return 0;
                }
                println!("============================================================");
                println!("  WeFlow macOS 微信密钥提取器");
                println!("============================================================");
                println!("WeChat PID   : {}", report.pid);
                println!("数据目录     : {}", report.db_storage_root);
                if !report.method.is_empty() {
                    println!("提取方式     : {}", report.method);
                }
                if report.bytes_scanned > 0 || report.regions_scanned > 0 {
                    println!(
                        "内存扫描     : {:.1} MB ({} 个可读写内存段)",
                        report.bytes_scanned as f64 / (1024.0 * 1024.0),
                        report.regions_scanned
                    );
                }
                if report.lldb_candidates_checked > 0 {
                    println!("LLDB 拦截    : {} 个唯一 AES/PBKDF2 候选密钥", report.lldb_candidates_checked);
                }
                println!(
                    "加密库匹配   : {}/{} 个数据库通过 HMAC-SHA512 校验\n",
                    report.matched_dbs, report.total_encrypted_dbs
                );
                println!("{:<32} {:<66} {}", "数据库", "密钥 (enc_key)", "Salt");
                println!("{}", "-".repeat(134));
                for (db, entry) in &report.keys {
                    println!("{:<32} {:<66} {}", db, entry.enc_key, entry.salt);
                }
                if !report.unmatched_dbs.is_empty() {
                    println!("\n以下数据库暂未收集到密钥（可在微信中打开对应历史聊天后再次运行以自动合并补充）：");
                    for u in &report.unmatched_dbs {
                        println!("  - {u}");
                    }
                }
                if !no_write {
                    println!("\n已保存密钥文件: {}", out_path.display());
                }
                0
            }
            Err(err) => {
                let hint = match err.code.as_str() {
                    "MACOS_SIP_PROTECTED" => {
                        "task_for_pid / lldb 挂载被系统 SIP 拦截（WeChat 4.1+/4.2+ 校验官方签名 5A4RE8SF68 与沙盒容器归属，不支持 codesign 本地重签绕过）。请在恢复模式执行 csrutil enable --without debug（或 csrutil disable）后提取一次密钥，保存后即可恢复完整 SIP 日常使用。"
                    }
                    "NATIVE_WECHAT_CAPTURE_TARGET_ACCESS_DENIED" => {
                        "无权读取或调试微信进程，请使用 sudo 运行，并确认已在恢复模式临时关闭 SIP 调试限制（csrutil enable --without debug 或 csrutil disable）。"
                    }
                    "NATIVE_WECHAT_CAPTURE_TARGET_NOT_FOUND" => {
                        "未找到正在运行的微信主进程，请先打开并登录微信。"
                    }
                    "KEY_HELPER_BUSY" => {
                        "已有另一个密钥提取任务正在针对同一微信进程运行，请等待其完成或退出后再试。"
                    }
                    "MACOS_LLDB_UNAVAILABLE" => {
                        "未找到 /usr/bin/lldb，请先执行 xcode-select --install 安装 Xcode Command Line Tools。"
                    }
                    "MACOS_LLDB_ATTACH_FAILED" => {
                        "lldb 挂载微信进程或设置 CommonCrypto 断点失败（WeChat 4.1+/4.2+ 不支持 codesign 重签绕过）。请确认已在恢复模式执行 csrutil enable --without debug（或 csrutil disable）且使用 sudo 运行。"
                    }
                    "KEY_CAPTURE_TIMEOUT" => {
                        "在等待时间内未能捕获到有效数据库密钥；请确认微信已开启自动登录（重启后会自行登录），或使用 --no-restart-wechat 后手动在微信中搜索一次。"
                    }
                    "KEY_CAPTURE_INCOMPLETE" => {
                        "自动重启抓取只拿到了部分数据库密钥。请重试；若反复失败，可使用 --no-restart-wechat 后手动在微信中搜索一次，并查看 ~/Library/Logs/WeFlow-Lite/key-extraction.log。"
                    }
                    "WECHAT_RESTART_FAILED" => {
                        "无法自动重启微信（退出超时或无法在桌面会话中启动）。请手动重启并登录微信后重试，或使用 --no-restart-wechat 手动搜索。"
                    }
                    _ => "未能匹配到有效数据库密钥，请确保微信已登录并加载聊天记录。",
                };
                emit_extract_error(json_mode, &err.code, hint)
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            pid,
            db_storage,
            out_path,
            wait_secs,
            settle_secs,
            method,
            merge_path,
            phase_file,
            parent_pid,
            existing_keys,
            no_write,
        );
        emit_extract_error(
            json_mode,
            "KEY_ACQUISITION_UNSUPPORTED",
            "extract-keys 仅支持 macOS",
        )
    }
}

fn emit_extract_error(json_mode: bool, code: &str, message: &str) -> i32 {
    if json_mode {
        let report = KeyExtractionReport {
            ok: false,
            error_code: code.to_string(),
            pid: 0,
            db_storage_root: String::new(),
            total_encrypted_dbs: 0,
            matched_dbs: 0,
            regions_scanned: 0,
            bytes_scanned: 0,
            raw_paired_candidates: 0,
            raw_unpaired_candidates: 0,
            method: String::new(),
            lldb_candidates_checked: 0,
            session_key_hex: None,
            wcdb_passphrase_hex: None,
            keys: BTreeMap::new(),
            unmatched_dbs: Vec::new(),
        };
        if let Ok(line) = serde_json::to_string(&report) {
            println!("{line}");
        }
        return 0;
    }
    eprintln!("[ERROR] {code}: {message}");
    1
}

fn resolve_keys_file_for_cli(
    keys_arg: Option<&str>,
    storage_root: &Path,
) -> Result<(Option<String>, HashMap<String, String>), String> {
    if let Some(p) = keys_arg {
        let path = PathBuf::from(p);
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("读取密钥文件 {} 失败: {e}", path.display()))?;
        let (single, map) = parse_keys_json_str(&text);
        if single.is_none() && map.is_empty() {
            return Err(format!("密钥文件 {} 中未解析到有效 64 位密钥", path.display()));
        }
        return Ok((single, map));
    }

    for cand in [
        PathBuf::from("all_keys.json"),
        storage_root.join("all_keys.json"),
        storage_root.join("keys.json"),
    ] {
        if cand.is_file() {
            if let Ok(text) = fs::read_to_string(&cand) {
                let (single, map) = parse_keys_json_str(&text);
                if single.is_some() || !map.is_empty() {
                    return Ok((single, map));
                }
            }
        }
    }

    Ok((None, HashMap::new()))
}

fn lookup_cli_key<'a>(
    rel_path: &str,
    default_key: Option<&'a str>,
    map: &'a HashMap<String, String>,
) -> Option<&'a str> {
    if let Some(v) = map.get(rel_path) {
        return Some(v.as_str());
    }
    for (k, v) in map {
        if k.eq_ignore_ascii_case(rel_path) || k.ends_with(&format!("/{rel_path}")) {
            return Some(v.as_str());
        }
    }
    let fname = Path::new(rel_path).file_name().and_then(|s| s.to_str())?;
    for (k, v) in map {
        if k.eq_ignore_ascii_case(fname) || k.ends_with(&format!("/{fname}")) {
            return Some(v.as_str());
        }
    }
    default_key
}

fn cmd_decrypt_dbs(args: &[String]) -> i32 {
    let mut db_dir_arg: Option<String> = None;
    let mut keys_arg: Option<String> = None;
    let mut out_dir = PathBuf::from("decrypted");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db-dir" => match require_arg_value(args, &mut i, "--db-dir") {
                Ok(v) => db_dir_arg = Some(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--keys" | "-k" => match require_arg_value(args, &mut i, "--keys") {
                Ok(v) => keys_arg = Some(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--out" | "-o" => match require_arg_value(args, &mut i, "--out") {
                Ok(v) => out_dir = PathBuf::from(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other => {
                eprintln!("[ERROR] 未知参数: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let storage_root = match resolve_storage_root(db_dir_arg.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[ERROR] {e}");
            return 1;
        }
    };
    let (default_key, per_db_keys) = match resolve_keys_file_for_cli(keys_arg.as_deref(), &storage_root)
    {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[ERROR] {e}");
            return 1;
        }
    };

    if default_key.is_none() && per_db_keys.is_empty() {
        eprintln!("[ERROR] 未找到 all_keys.json，请先运行 extract-keys 或通过 --keys 指定");
        return 1;
    }

    let _snap_guard = TempSnapDir::new();
    let mut db_files = Vec::new();
    for entry in WalkDir::new(&storage_root)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path().to_path_buf();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".db") {
            continue;
        }
        let rel = path
            .strip_prefix(&storage_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let sz = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        db_files.push((rel, path, sz));
    }
    db_files.sort_by_key(|x| x.2);

    println!("============================================================");
    println!("  WeFlow 数据库解密器 (SQLCipher 4)");
    println!("============================================================");
    println!("源目录  : {}", storage_root.display());
    println!("输出目录: {}", out_dir.display());
    println!("找到 {} 个数据库文件\n", db_files.len());

    let mut success = 0usize;
    let mut failed = 0usize;
    let mut total_bytes = 0u64;

    for (rel, path, sz) in &db_files {
        let Some(key_hex) = lookup_cli_key(rel, default_key.as_deref(), &per_db_keys) else {
            println!("SKIP: {rel} (无密钥)");
            failed += 1;
            continue;
        };
        let target_out = out_dir.join(rel);
        print!("解密: {rel} ({:.2} MB) ... ", *sz as f64 / (1024.0 * 1024.0));
        let _ = io::stdout().flush();

        match decrypt_database_file(
            path,
            &storage_root,
            &target_out,
            key_hex,
            Some(&_snap_guard.0),
        ) {
            Ok(stats) => {
                let preview: Vec<&str> = stats.tables.iter().take(5).map(|s| s.as_str()).collect();
                println!(
                    "OK [{}] ({} 个表: {}{})",
                    stats.method,
                    stats.tables.len(),
                    preview.join(", "),
                    if stats.tables.len() > 5 { ", ..." } else { "" }
                );
                success += 1;
                total_bytes += stats.bytes;
            }
            Err(err) => {
                println!("FAIL ({err})");
                failed += 1;
            }
        }
    }

    println!("\n============================================================");
    println!(
        "结果: {success} 成功, {failed} 跳过/失败, 共 {} 个文件",
        db_files.len()
    );
    println!(
        "输出总大小: {:.2} MB -> {}",
        total_bytes as f64 / (1024.0 * 1024.0),
        out_dir.display()
    );

    if success == 0 && !db_files.is_empty() {
        1
    } else {
        0
    }
}

fn load_cli_keys_with_fallback(
    keys_arg: Option<&str>,
    layout: &AccountDbLayout,
) -> Result<(Option<String>, HashMap<String, String>), String> {
    if let Some(p) = keys_arg {
        return resolve_keys_file_for_cli(Some(p), &layout.storage_root);
    }
    let (single, map) = load_optional_user_keys(layout);
    if single.is_some() || !map.is_empty() {
        return Ok((single, map));
    }
    resolve_keys_file_for_cli(None, &layout.storage_root)
}

fn cmd_export_chat(args: &[String]) -> i32 {
    let mut db_dir_arg: Option<String> = None;
    let mut keys_arg: Option<String> = None;
    let mut list_only = false;
    let mut top_n: usize = 30;
    let mut name_query: Option<String> = None;
    let mut username_exact: Option<String> = None;
    let mut export_all = false;
    let mut formats_raw = "txt,csv,json".to_string();
    let mut include_media = false;
    let mut my_wxid_arg: Option<String> = None;
    let mut out_dir = PathBuf::from("exported");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db-dir" => match require_arg_value(args, &mut i, "--db-dir") {
                Ok(v) => db_dir_arg = Some(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--keys" | "-k" => match require_arg_value(args, &mut i, "--keys") {
                Ok(v) => keys_arg = Some(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--list" | "-l" => list_only = true,
            "--top" => match require_arg_value(args, &mut i, "--top").and_then(|v| {
                v.parse::<usize>()
                    .map_err(|_| format!("无效数量: {v}"))
            }) {
                Ok(v) => top_n = v,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--name" | "-n" => match require_arg_value(args, &mut i, "--name") {
                Ok(v) => name_query = Some(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--username" | "-u" => match require_arg_value(args, &mut i, "--username") {
                Ok(v) => username_exact = Some(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--all" => export_all = true,
            "--formats" | "-f" => match require_arg_value(args, &mut i, "--formats") {
                Ok(v) => formats_raw = v,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--media" => include_media = true,
            "--my-wxid" => match require_arg_value(args, &mut i, "--my-wxid") {
                Ok(v) => my_wxid_arg = Some(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "--out" | "--output" | "-o" => match require_arg_value(args, &mut i, "--out") {
                Ok(v) => out_dir = PathBuf::from(v),
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return 2;
                }
            },
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other => {
                eprintln!("[ERROR] 未知参数: {other}");
                return 2;
            }
        }
        i += 1;
    }

    if !list_only && name_query.is_none() && username_exact.is_none() && !export_all {
        print_usage();
        return 2;
    }

    let storage_root = match resolve_storage_root(db_dir_arg.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[ERROR] {e}");
            return 1;
        }
    };
    let layout = match inspect_layout(&storage_root) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[ERROR] 无法识别数据库目录结构 ({}): {}", storage_root.display(), e.code);
            return 1;
        }
    };
    let (default_key, per_db_keys) = match load_cli_keys_with_fallback(keys_arg.as_deref(), &layout) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[ERROR] {e}");
            return 1;
        }
    };

    let _snap_guard = TempSnapDir::new();
    let snap_dir = _snap_guard.0.as_path();

    let contacts = read_contacts_all(
        &layout,
        default_key.as_deref(),
        &per_db_keys,
        Some(snap_dir),
    )
    .unwrap_or_default();
    let contact_map: HashMap<String, ContactRow> = contacts
        .iter()
        .cloned()
        .map(|c| (c.username.clone(), c))
        .collect();

    let folder_name = layout
        .account_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wechat")
        .to_string();
    let subject_fallback = clean_account_subject_id(&folder_name);
    let my_subject_id = my_wxid_arg
        .or_else(|| detect_self_username(&contacts, &subject_fallback))
        .unwrap_or(subject_fallback);

    let conversations = match read_conversations_all(
        &layout,
        default_key.as_deref(),
        &per_db_keys,
        Some(snap_dir),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[ERROR] 无法读取会话列表 ({}): 请确认密钥正确或数据库已解密", e.code);
            return 1;
        }
    };

    if list_only {
        println!(
            "\n{:<4} {:<8} {:<20} {:<24} {}",
            "序号", "消息数", "最近活动", "显示名", "会话ID"
        );
        println!("{}", "-".repeat(100));
        let conv_stats = compute_cli_conv_counts(
            &layout,
            default_key.as_deref(),
            &per_db_keys,
            Some(snap_dir),
        );
        let offset = FixedOffset::east_opt(8 * 3600).unwrap();
        for (idx, c) in conversations.iter().take(top_n).enumerate() {
            let stats_key = if c.id.len() == 36
                && c.id.to_ascii_lowercase().starts_with("msg_")
                && c.id[4..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                c.id.to_ascii_lowercase()
            } else {
                format!("msg_{}", md5_hex(&c.id))
            };
            let (cnt, max_ms) = conv_stats
                .get(&stats_key)
                .copied()
                .unwrap_or((0, c.last_activity_unix_ms));
            let ts_str = if max_ms > 0 {
                let dt: DateTime<FixedOffset> = offset
                    .timestamp_millis_opt(max_ms)
                    .single()
                    .unwrap_or_else(|| offset.timestamp_millis_opt(0).unwrap());
                dt.format("%Y-%m-%d %H:%M:%S").to_string()
            } else {
                "-".to_string()
            };
            println!(
                "{:<4} {:<8} {:<20} {:<24} {}",
                idx + 1,
                cnt,
                ts_str,
                c.display_name,
                c.id
            );
        }
        println!("\n共 {} 个会话", conversations.len());
        return 0;
    }

    let formats: Vec<String> = formats_raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if formats.is_empty() {
        eprintln!("[ERROR] 请通过 --formats 指定至少一种导出格式");
        return 2;
    }

    let mut targets: Vec<(String, String)> = Vec::new();
    if export_all {
        for c in &conversations {
            targets.push((c.id.clone(), c.display_name.clone()));
        }
    } else if let Some(uname) = username_exact {
        let display = contact_map
            .get(&uname)
            .map(|c| c.display_name.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                conversations
                    .iter()
                    .find(|c| c.id == uname)
                    .map(|c| c.display_name.clone())
            })
            .unwrap_or_else(|| uname.clone());
        targets.push((uname, display));
    } else if let Some(query) = name_query {
        let q = query.trim().to_ascii_lowercase();
        let mut matched: Vec<(String, String)> = Vec::new();
        for c in &contacts {
            if c.display_name.to_ascii_lowercase().contains(&q)
                || c.nickname.to_ascii_lowercase().contains(&q)
                || c.remark.to_ascii_lowercase().contains(&q)
                || c.alias.to_ascii_lowercase().contains(&q)
                || c.username.to_ascii_lowercase().contains(&q)
            {
                matched.push((c.username.clone(), c.display_name.clone()));
            }
        }
        if matched.is_empty() {
            for conv in &conversations {
                if conv.display_name.to_ascii_lowercase().contains(&q)
                    || conv.id.to_ascii_lowercase().contains(&q)
                {
                    matched.push((conv.id.clone(), conv.display_name.clone()));
                }
            }
        }
        if matched.is_empty() {
            eprintln!("未找到匹配 \"{query}\" 的联系人或会话");
            return 1;
        }
        if matched.len() == 1 {
            targets.push(matched.remove(0));
        } else {
            println!("找到 {} 个匹配会话：", matched.len());
            for (idx, (uid, disp)) in matched.iter().enumerate() {
                println!("  {}. {} ({})", idx + 1, disp, uid);
            }
            if atty_is_tty() {
                print!("\n请选择编号 [1-{}]: ", matched.len());
                let _ = io::stdout().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line).is_ok() {
                    if let Ok(choice) = line.trim().parse::<usize>() {
                        if choice >= 1 && choice <= matched.len() {
                            targets.push(matched.remove(choice - 1));
                        }
                    }
                }
                if targets.is_empty() {
                    eprintln!("已取消");
                    return 1;
                }
            } else {
                targets.push(matched.remove(0));
            }
        }
    }

    if let Err(e) = fs::create_dir_all(&out_dir) {
        eprintln!("[ERROR] 创建导出目录失败: {e}");
        return 1;
    }

    let mut image_xor_key = None;
    let mut image_aes_key = None;
    if include_media {
        if let Ok(derived) = auto_derive_image_keys(&layout.account_dir, Some(&my_subject_id)) {
            image_xor_key = Some(derived.xor_key);
            image_aes_key = Some(derived.aes_key);
        } else {
            for sample in find_sample_dat_files(&layout.account_dir, 8) {
                if let Ok(bytes) = fs::read(&sample) {
                    if let Some(k) = derive_xor_key_from_v4_tail(&bytes)
                        .or_else(|| derive_xor_key_from_legacy_dat(&bytes))
                    {
                        image_xor_key = Some(k);
                        break;
                    }
                }
            }
        }
    }

    let self_display = contact_map
        .get(&my_subject_id)
        .map(|c| c.display_name.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "我".to_string());

    let acc = StoredAccount {
        id: "cli".to_string(),
        data_source_path: storage_root.to_string_lossy().to_string(),
        source_profile: folder_name,
        subject_id: my_subject_id.clone(),
        display_name: self_display,
        schema_profile: "wechat-v4".to_string(),
        database_key_hex: default_key.clone(),
        per_db_keys: per_db_keys.clone(),
        image_xor_key,
        image_aes_key,
        ..Default::default()
    };

    let media_index = if include_media {
        build_local_media_index(&acc, &layout, Some(snap_dir), detect_ffmpeg())
    } else {
        LocalMediaIndex::empty(detect_ffmpeg())
    };
    let media_kinds: Vec<String> = if include_media {
        CHAT_EXPORT_MEDIA_KINDS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        Vec::new()
    };

    let mut exported_convs = 0usize;
    let mut exported_msgs = 0usize;

    for (conv_id, display_name) in &targets {
        let msgs = match read_conversation_messages(
            &layout,
            default_key.as_deref(),
            &per_db_keys,
            Some(snap_dir),
            conv_id,
            &my_subject_id,
            None,
            None,
        ) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("[WARN] 读取 {display_name} ({conv_id}) 失败: {}", e.code);
                continue;
            }
        };

        if msgs.is_empty() {
            println!("跳过空会话: {display_name} ({conv_id})");
            continue;
        }

        let conv_dir = if export_all {
            out_dir.join(sanitize_folder_name(display_name, conv_id))
        } else {
            out_dir.clone()
        };
        if let Err(e) = fs::create_dir_all(&conv_dir) {
            eprintln!("[ERROR] 创建目录 {} 失败: {e}", conv_dir.display());
            return 1;
        }

        let (media_saved, media_failed, _manifest, attachments) = if include_media {
            process_media_for_messages(
                &acc,
                &layout,
                snap_dir,
                conv_id,
                &msgs,
                &conv_dir,
                &media_kinds,
                &media_index,
                None,
                480,
            )
        } else {
            (0, 0, Vec::new(), HashMap::new())
        };

        for fmt in &formats {
            let ext = format_extension(fmt);
            let doc_path = conv_dir.join(format!("chat.{ext}"));
            let params = DirectExportParams {
                account_id: acc.id.clone(),
                conversation_ids: vec![conv_id.clone()],
                format: fmt.clone(),
                output_directory: conv_dir.clone(),
                start_time_unix_ms: None,
                end_time_unix_ms: None,
                message_types: CHAT_EXPORT_MESSAGE_TYPES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                media_kinds: media_kinds.clone(),
                voice_transcripts: true,
                utc_offset_minutes: 480,
                output_layout: "fixed".to_string(),
                conflict_policy: "overwrite".to_string(),
                display_name_preference: String::new(),
                xlsx_columns: CHAT_EXPORT_XLSX_DEFAULT_COLUMNS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                avatars: false,
            };
            if let Err(e) = write_export_document(
                &doc_path,
                fmt,
                &acc,
                conv_id,
                display_name,
                &msgs,
                &contact_map,
                &attachments,
                &params,
            ) {
                eprintln!("[ERROR] 写入 {} 失败: {}", doc_path.display(), e.code);
                return 1;
            }
            println!(
                "已导出 {} ({} 条消息): {}",
                display_name,
                msgs.len(),
                doc_path.display()
            );
        }
        if include_media {
            println!("  媒体文件: {media_saved} 成功, {media_failed} 未找到/失败");
        }
        exported_convs += 1;
        exported_msgs += msgs.len();
    }

    println!("\n导出完成: {exported_convs} 个会话, {exported_msgs} 条消息 -> {}", out_dir.display());
    if exported_convs == 0 {
        1
    } else {
        0
    }
}

fn compute_cli_conv_counts(
    layout: &AccountDbLayout,
    default_key_hex: Option<&str>,
    per_db_keys: &HashMap<String, String>,
    snapshot_dir: Option<&Path>,
) -> HashMap<String, (u64, i64)> {
    let mut out: HashMap<String, (u64, i64)> = HashMap::new();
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
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            continue;
        };
        for tbl in rows.flatten() {
            let escaped = tbl.replace('"', "\"\"");
            let Ok((cnt, max_ts)) = conn.query_row(
                &format!("SELECT COUNT(*), COALESCE(MAX(create_time), 0) FROM \"{escaped}\""),
                [],
                |r| Ok((r.get::<_, i64>(0).unwrap_or(0), r.get::<_, i64>(1).unwrap_or(0))),
            ) else {
                continue;
            };
            let entry = out.entry(tbl.to_ascii_lowercase()).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(cnt.max(0) as u64);
            entry.1 = entry.1.max(normalize_unix_ms(max_ts));
        }
    }
    out
}

fn atty_is_tty() -> bool {
    use std::io::IsTerminal;
    io::stdin().is_terminal()
}
