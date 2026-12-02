use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use chrono::{DateTime, FixedOffset, TimeZone, Utc};
use rust_xlsxwriter::Workbook;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::accounts::require_open_account;
use crate::media::{
    decode_voice_silk, decrypt_dat_bytes, decrypt_emoticon_bytes, decrypt_emoticon_store_bundle,
    detect_decrypted_media_format, is_wxgf_format, transcode_wxgf,
};
use crate::protocol::alpha::engine::v1::{
    CancelChatExportRequest, CancelChatExportResponse, ChatExportCategoryCount,
    ChatExportConversationStats, ChatExportJobItem, ChatExportJobSnapshot,
    ChatExportMediaKindProgress, ExportConversationRequest,
    ExportConversationResponse, GetChatExportCapabilitiesResponse, GetChatExportStatsRequest,
    GetChatExportStatsResponse, ListChatExportsRequest, ListChatExportsResponse,
    StartChatExportRequest, StartChatExportResponse, WatchChatExportRequest,
};
use crate::protocol::EngineError;
use crate::vault::{detect_ffmpeg, new_uuid_v4, now_unix_ms, StoredAccount, VaultStore};
use crate::wcdb::{
    md5_hex, read_contacts_all, read_conversation_messages, read_conversation_voice_blobs,
    read_conversations_all, read_hardlink_index, read_store_emoticon_index, AccountDbLayout,
    ContactRow, ConversationRow, ConversationVoiceBlobs, ParsedMessage, StoreEmoticonEntry,
    CHAT_EXPORT_MESSAGE_TYPES,
};

pub const CHAT_EXPORT_MEDIA_KINDS: &[&str] = &["image", "voice", "video", "emoji", "file"];
pub const CHAT_EXPORT_OPTIONS: &[&str] = &[
    "output-layout",
    "conflict-policy",
    "display-name",
    "xlsx-columns",
    "avatars",
];
pub const CHAT_EXPORT_XLSX_COLUMNS: &[&str] = &[
    "index",
    "time",
    "sender",
    "sender_id",
    "sender_nickname",
    "sender_remark",
    "group_nickname",
    "type",
    "content",
    "attachment",
];
pub const CHAT_EXPORT_XLSX_DEFAULT_COLUMNS: &[&str] = &[
    "index",
    "time",
    "sender",
    "sender_id",
    "type",
    "content",
    "attachment",
];
pub const SUPPORTED_EXPORT_FORMATS: &[&str] = &[
    "xlsx",
    "html",
    "markdown",
    "txt",
    "json",
    "chatlab-json",
    "chatlab-jsonl",
    "arkme-json",
    "sql",
    "weclone",
];
pub const MAX_EXPORT_CONVERSATIONS: u32 = 500;
pub const MAX_EXPORT_STATS_BATCH: usize = 100;

#[derive(Clone)]
struct JobEntry {
    snapshot: ChatExportJobSnapshot,
    canceled: Arc<AtomicBool>,
}

static EXPORT_JOBS: OnceLock<Mutex<HashMap<String, JobEntry>>> = OnceLock::new();

fn export_jobs() -> &'static Mutex<HashMap<String, JobEntry>> {
    EXPORT_JOBS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ManifestItem {
    pub(crate) status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) media_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) relative_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) original_filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) message_index_1based: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct IncrementalState {
    last_max_unix_ms: i64,
    last_document_path: String,
}

#[derive(Debug, Clone)]
pub struct DirectExportParams {
    pub account_id: String,
    pub conversation_ids: Vec<String>,
    pub format: String,
    pub output_directory: PathBuf,
    pub start_time_unix_ms: Option<i64>,
    pub end_time_unix_ms: Option<i64>,
    pub message_types: Vec<String>,
    pub media_kinds: Vec<String>,
    pub voice_transcripts: bool,
    pub utc_offset_minutes: i32,
    pub output_layout: String,
    pub conflict_policy: String,
    pub display_name_preference: String,
    pub xlsx_columns: Vec<String>,
    pub avatars: bool,
}

#[derive(Debug, Clone)]
pub struct ExportExecutionSummary {
    pub directory: PathBuf,
    pub items: Vec<ChatExportJobItem>,
    pub total_artifacts: u32,
    pub had_errors: bool,
    pub canceled: bool,
}

pub fn handle_get_chat_export_capabilities() -> GetChatExportCapabilitiesResponse {
    GetChatExportCapabilitiesResponse {
        message_types: CHAT_EXPORT_MESSAGE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        media_kinds: CHAT_EXPORT_MEDIA_KINDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        voice_transcripts: true,
        max_conversations: MAX_EXPORT_CONVERSATIONS,
        options: CHAT_EXPORT_OPTIONS.iter().map(|s| (*s).to_string()).collect(),
        xlsx_columns: CHAT_EXPORT_XLSX_COLUMNS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    }
}

pub fn handle_get_chat_export_stats(
    vault: &VaultStore,
    req: GetChatExportStatsRequest,
) -> Result<GetChatExportStatsResponse, EngineError> {
    let (acc, layout, snap) = require_open_account(vault, &req.account_id)?;
    if req.conversation_ids.is_empty() {
        return Err(EngineError::validation("CONVERSATION_IDS_REQUIRED"));
    }
    if req.conversation_ids.len() > MAX_EXPORT_STATS_BATCH {
        return Err(EngineError::validation("CONVERSATION_LIMIT_EXCEEDED"));
    }

    let known_convs: HashSet<String> = read_conversations_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    )
    .unwrap_or_default()
    .into_iter()
    .map(|c| c.id)
    .collect();

    let mut seen = HashSet::new();
    let mut items = Vec::new();
    let mut failed_conversation_ids = Vec::new();

    for raw_id in req.conversation_ids {
        let conv_id = raw_id.trim().to_string();
        if !seen.insert(conv_id.clone()) {
            continue;
        }
        if conv_id.is_empty() {
            failed_conversation_ids.push(raw_id);
            continue;
        }

        match read_conversation_messages(
            &layout,
            acc.database_key_hex.as_deref(),
            &acc.per_db_keys,
            Some(&snap),
            &conv_id,
            &acc.subject_id,
            None,
            None,
        ) {
            Ok(msgs) => {
                if msgs.is_empty() && !known_convs.contains(&conv_id) {
                    failed_conversation_ids.push(conv_id);
                    continue;
                }
                let mut counts_map: BTreeMap<&'static str, u64> = BTreeMap::new();
                let mut first_ms: i64 = 0;
                let mut last_ms: i64 = 0;
                for m in &msgs {
                    *counts_map.entry(m.export_kind).or_insert(0) += 1;
                    let ts = m.sent_at_unix_ms.max(0);
                    if ts > 0 {
                        if first_ms == 0 || ts < first_ms {
                            first_ms = ts;
                        }
                        if ts > last_ms {
                            last_ms = ts;
                        }
                    }
                }
                // Preserve canonical category order
                let mut counts = Vec::new();
                for cat in CHAT_EXPORT_MESSAGE_TYPES {
                    if let Some(&c) = counts_map.get(cat) {
                        if c > 0 {
                            counts.push(ChatExportCategoryCount {
                                category: (*cat).to_string(),
                                count: c,
                            });
                        }
                    }
                }
                if first_ms > last_ms {
                    last_ms = first_ms;
                }
                items.push(ChatExportConversationStats {
                    conversation_id: conv_id,
                    total: msgs.len() as u64,
                    counts,
                    first_message_unix_ms: first_ms.max(0),
                    last_message_unix_ms: last_ms.max(0),
                });
            }
            Err(_) => {
                failed_conversation_ids.push(conv_id);
            }
        }
    }

    Ok(GetChatExportStatsResponse {
        items,
        failed_conversation_ids,
    })
}

pub fn validate_and_normalize_export_params(
    req: StartChatExportRequest,
) -> Result<DirectExportParams, EngineError> {
    let account_id = req.account_id.trim().to_string();
    if account_id.is_empty() {
        return Err(EngineError::validation("ACCOUNT_ID_REQUIRED"));
    }
    if req.conversation_ids.is_empty() || req.conversation_ids.len() > MAX_EXPORT_CONVERSATIONS as usize {
        return Err(EngineError::validation("CONVERSATION_IDS_INVALID"));
    }
    let mut conv_ids = Vec::with_capacity(req.conversation_ids.len());
    let mut seen_conv = HashSet::new();
    for id in req.conversation_ids {
        let trimmed = id.trim().to_string();
        if trimmed.is_empty() || !seen_conv.insert(trimmed.clone()) {
            return Err(EngineError::validation("CONVERSATION_IDS_INVALID"));
        }
        conv_ids.push(trimmed);
    }

    let format = req.format.trim().to_lowercase();
    if !SUPPORTED_EXPORT_FORMATS.contains(&format.as_str()) {
        return Err(EngineError::validation("EXPORT_FORMAT_UNSUPPORTED"));
    }

    let out_str = req.output_directory.trim();
    if out_str.is_empty() {
        return Err(EngineError::validation("EXPORT_OUTPUT_DIRECTORY_REQUIRED"));
    }
    let output_directory = PathBuf::from(out_str);
    if !output_directory.is_absolute() {
        return Err(EngineError::validation("EXPORT_OUTPUT_DIRECTORY_NOT_ABSOLUTE"));
    }
    let meta = fs::symlink_metadata(&output_directory)
        .map_err(|_| EngineError::validation("EXPORT_OUTPUT_DIRECTORY_NOT_FOUND"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(EngineError::validation("EXPORT_OUTPUT_DIRECTORY_INVALID"));
    }

    if let (Some(start), Some(end)) = (req.start_time_unix_ms, req.end_time_unix_ms) {
        if start > end {
            return Err(EngineError::validation("EXPORT_TIME_RANGE_INVALID"));
        }
    }

    let message_types = if req.message_types.is_empty() {
        CHAT_EXPORT_MESSAGE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        let mut out = Vec::new();
        for t in req.message_types {
            if !CHAT_EXPORT_MESSAGE_TYPES.contains(&t.as_str()) {
                return Err(EngineError::validation("EXPORT_MESSAGE_TYPE_INVALID"));
            }
            if !out.contains(&t) {
                out.push(t);
            }
        }
        out
    };

    let mut media_kinds = Vec::new();
    for k in req.media_kinds {
        if !CHAT_EXPORT_MEDIA_KINDS.contains(&k.as_str()) {
            return Err(EngineError::validation("EXPORT_MEDIA_KIND_INVALID"));
        }
        if !media_kinds.contains(&k) {
            media_kinds.push(k);
        }
    }

    let output_layout = match req.output_layout.trim() {
        "" | "job-folder" => "job-folder".to_string(),
        "fixed" => "fixed".to_string(),
        _ => return Err(EngineError::validation("EXPORT_OUTPUT_LAYOUT_INVALID")),
    };

    let conflict_policy = match req.conflict_policy.trim() {
        "" | "keep-copies" => "keep-copies".to_string(),
        "overwrite" => "overwrite".to_string(),
        "incremental" => "incremental".to_string(),
        _ => return Err(EngineError::validation("EXPORT_CONFLICT_POLICY_INVALID")),
    };

    let display_name_preference = match req.display_name_preference.trim() {
        "" => "".to_string(),
        "remark" => "remark".to_string(),
        "group-nickname" => "group-nickname".to_string(),
        "nickname" => "nickname".to_string(),
        _ => return Err(EngineError::validation("EXPORT_DISPLAY_NAME_INVALID")),
    };

    let xlsx_columns = if req.xlsx_columns.is_empty() {
        CHAT_EXPORT_XLSX_DEFAULT_COLUMNS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        let mut cols = Vec::new();
        for c in req.xlsx_columns {
            if !CHAT_EXPORT_XLSX_COLUMNS.contains(&c.as_str()) {
                return Err(EngineError::validation("EXPORT_XLSX_COLUMN_INVALID"));
            }
            if !cols.contains(&c) {
                cols.push(c);
            }
        }
        cols
    };

    let utc_offset_minutes = req.utc_offset_minutes.clamp(-720, 840);

    Ok(DirectExportParams {
        account_id,
        conversation_ids: conv_ids,
        format,
        output_directory,
        start_time_unix_ms: req.start_time_unix_ms,
        end_time_unix_ms: req.end_time_unix_ms,
        message_types,
        media_kinds,
        voice_transcripts: req.voice_transcripts,
        utc_offset_minutes,
        output_layout,
        conflict_policy,
        display_name_preference,
        xlsx_columns,
        avatars: req.avatars,
    })
}

pub fn handle_start_chat_export(
    vault: &Arc<VaultStore>,
    req: StartChatExportRequest,
) -> Result<StartChatExportResponse, EngineError> {
    let params = validate_and_normalize_export_params(req)?;
    let (acc, layout, snap) = require_open_account(vault, &params.account_id)?;

    let job_id = new_uuid_v4();
    let now = now_unix_ms();

    let job_dir = resolve_job_directory(&params.output_directory, &params.output_layout, &job_id, now)?;

    let conv_rows = read_conversations_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    )
    .unwrap_or_default();
    let conv_name_map: HashMap<String, String> = conv_rows
        .iter()
        .map(|c| (c.id.clone(), c.display_name.clone()))
        .collect();

    let initial_items: Vec<ChatExportJobItem> = params
        .conversation_ids
        .iter()
        .map(|cid| ChatExportJobItem {
            conversation_id: cid.clone(),
            name: conv_name_map.get(cid).cloned().unwrap_or_else(|| cid.clone()),
            state: "pending".to_string(),
            phase: "reading".to_string(),
            messages_done: 0,
            messages_total: None,
            media_saved: 0,
            media_failed: 0,
            path: String::new(),
            media_manifest_path: String::new(),
            error_code: String::new(),
            unchanged: false,
            media_found: None,
            media_settled: None,
            media_indexing: false,
            media_kinds: params
                .media_kinds
                .iter()
                .map(|k| ChatExportMediaKindProgress {
                    kind: k.clone(),
                    expected: None,
                    found: 0,
                    saved: 0,
                    failed: 0,
                })
                .collect(),
        })
        .collect();

    let snapshot = ChatExportJobSnapshot {
        job_id: job_id.clone(),
        account_id: acc.id.clone(),
        state: "queued".to_string(),
        format: params.format.clone(),
        directory: job_dir.to_string_lossy().to_string(),
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        finished_at_unix_ms: None,
        items: initial_items,
        error_code: String::new(),
        kind: "chat".to_string(),
        cdn_fill: None,
        all_media_html_selected: Some(params.format == "html" && params.media_kinds.len() >= 4),
    };

    let canceled = Arc::new(AtomicBool::new(false));
    {
        let mut guard = export_jobs().lock().unwrap();
        guard.insert(
            job_id.clone(),
            JobEntry {
                snapshot,
                canceled: canceled.clone(),
            },
        );
    }

    let ffmpeg_path = vault.paths().ffmpeg_path.clone().or_else(detect_ffmpeg);
    let job_id_bg = job_id.clone();
    let job_dir_bg = job_dir.clone();
    thread::spawn(move || {
        let _ = execute_export_job(
            &acc,
            &layout,
            &snap,
            &params,
            &job_dir_bg,
            ffmpeg_path,
            Some((&job_id_bg, canceled.clone())),
        );
    });

    Ok(StartChatExportResponse { job_id })
}

pub fn handle_list_chat_exports(req: ListChatExportsRequest) -> ListChatExportsResponse {
    let account_id = req.account_id.trim();
    let guard = export_jobs().lock().unwrap();
    let mut jobs: Vec<ChatExportJobSnapshot> = guard
        .values()
        .filter(|entry| account_id.is_empty() || entry.snapshot.account_id == account_id)
        .map(|entry| entry.snapshot.clone())
        .collect();
    jobs.sort_by(|a, b| b.created_at_unix_ms.cmp(&a.created_at_unix_ms));
    ListChatExportsResponse { jobs }
}

pub fn handle_watch_chat_export(
    req: WatchChatExportRequest,
) -> Result<ChatExportJobSnapshot, EngineError> {
    let guard = export_jobs().lock().unwrap();
    guard
        .get(req.job_id.trim())
        .map(|e| e.snapshot.clone())
        .ok_or_else(|| EngineError::not_found("EXPORT_JOB_NOT_FOUND"))
}

pub fn handle_cancel_chat_export(
    req: CancelChatExportRequest,
) -> Result<CancelChatExportResponse, EngineError> {
    let mut guard = export_jobs().lock().unwrap();
    let entry = guard
        .get_mut(req.job_id.trim())
        .ok_or_else(|| EngineError::not_found("EXPORT_JOB_NOT_FOUND"))?;
    entry.canceled.store(true, Ordering::SeqCst);
    let st = entry.snapshot.state.as_str();
    if st == "queued" || st == "running" {
        entry.snapshot.state = "canceling".to_string();
        entry.snapshot.updated_at_unix_ms = now_unix_ms();
    }
    Ok(CancelChatExportResponse {})
}

pub fn run_export_job_blocking(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap_dir: &Path,
    params: &DirectExportParams,
) -> Result<ExportExecutionSummary, EngineError> {
    let now = now_unix_ms();
    let dummy_id = new_uuid_v4();
    let job_dir = resolve_job_directory(
        &params.output_directory,
        &params.output_layout,
        &dummy_id,
        now,
    )?;
    execute_export_job(acc, layout, snap_dir, params, &job_dir, detect_ffmpeg(), None)
}

pub fn handle_export_conversation(
    vault: &VaultStore,
    req: ExportConversationRequest,
) -> Result<ExportConversationResponse, EngineError> {
    let (acc, layout, snap) = require_open_account(vault, &req.account_id)?;
    let conv_id = req.conversation_id.trim().to_string();
    if conv_id.is_empty() {
        return Err(EngineError::validation("CONVERSATION_ID_REQUIRED"));
    }
    let format = req.format.trim().to_lowercase();
    if !SUPPORTED_EXPORT_FORMATS.contains(&format.as_str()) {
        return Err(EngineError::validation("EXPORT_FORMAT_UNSUPPORTED"));
    }
    let dest = PathBuf::from(req.destination_path.trim());
    if !dest.is_absolute() {
        return Err(EngineError::validation("EXPORT_DESTINATION_NOT_ABSOLUTE"));
    }
    let parent_dir = dest
        .parent()
        .ok_or_else(|| EngineError::validation("EXPORT_DESTINATION_INVALID"))?
        .to_path_buf();
    fs::create_dir_all(&parent_dir).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;

    let contacts = read_contacts_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    )
    .unwrap_or_default();
    let contact_map: HashMap<String, ContactRow> = contacts
        .into_iter()
        .map(|c| (c.username.clone(), c))
        .collect();
    let convs = read_conversations_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    )
    .unwrap_or_default();
    let conv_row = convs.into_iter().find(|c| c.id == conv_id);

    let msgs = read_conversation_messages(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
        &conv_id,
        &acc.subject_id,
        req.start_time_unix_ms,
        req.end_time_unix_ms,
    )?;

    let media_kinds: Vec<String> = if req.include_media {
        CHAT_EXPORT_MEDIA_KINDS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        Vec::new()
    };

    let ffmpeg_path = vault.paths().ffmpeg_path.clone().or_else(detect_ffmpeg);
    let media_index = if req.include_media {
        build_local_media_index(&acc, &layout, Some(&snap), ffmpeg_path)
    } else {
        LocalMediaIndex::empty(ffmpeg_path)
    };

    let stem = dest
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let manifest_path = parent_dir.join(format!("{stem}.manifest.json"));

    let params = DirectExportParams {
        account_id: acc.id.clone(),
        conversation_ids: vec![conv_id.clone()],
        format: format.clone(),
        output_directory: parent_dir.clone(),
        start_time_unix_ms: req.start_time_unix_ms,
        end_time_unix_ms: req.end_time_unix_ms,
        message_types: CHAT_EXPORT_MESSAGE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        media_kinds,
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

    let (media_included, media_failed, manifest_items, attachments) = process_media_for_messages(
        &acc,
        &layout,
        &snap,
        &conv_id,
        &msgs,
        &parent_dir,
        &params.media_kinds,
        &media_index,
        None,
        params.utc_offset_minutes,
    );

    write_manifest_file(&manifest_path, &manifest_items)?;
    let display_name = conv_row
        .as_ref()
        .map(|c| c.display_name.clone())
        .unwrap_or_else(|| conv_id.clone());

    write_export_document(
        &dest,
        &format,
        &acc,
        &conv_id,
        &display_name,
        &msgs,
        &contact_map,
        &attachments,
        &params,
    )?;

    Ok(ExportConversationResponse {
        destination_path: dest.to_string_lossy().to_string(),
        format,
        item_count: msgs.len() as u32,
        media_manifest_path: manifest_path.to_string_lossy().to_string(),
        media_included,
        media_failed,
    })
}

fn resolve_job_directory(
    output_dir: &Path,
    layout: &str,
    job_id: &str,
    now_ms: i64,
) -> Result<PathBuf, EngineError> {
    if layout == "fixed" {
        return Ok(output_dir.to_path_buf());
    }
    let dt = Utc
        .timestamp_millis_opt(now_ms)
        .single()
        .unwrap_or_else(Utc::now);
    let stamp = dt.format("%Y%m%d-%H%M%S");
    let short = &job_id[..8.min(job_id.len())];
    let dir = output_dir.join(format!("weflow-export-{stamp}-{short}"));
    fs::create_dir_all(&dir).map_err(|_| EngineError::internal("EXPORT_DIRECTORY_CREATE_FAILED"))?;
    Ok(dir)
}

fn update_job_snapshot(job_id: &str, f: impl FnOnce(&mut ChatExportJobSnapshot)) {
    let mut guard = EXPORT_JOBS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap();
    if let Some(entry) = guard.get_mut(job_id) {
        f(&mut entry.snapshot);
        entry.snapshot.updated_at_unix_ms = now_unix_ms();
    }
}

fn execute_export_job(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap_dir: &Path,
    params: &DirectExportParams,
    job_dir: &Path,
    ffmpeg_path: Option<PathBuf>,
    tracking: Option<(&str, Arc<AtomicBool>)>,
) -> Result<ExportExecutionSummary, EngineError> {
    let canceled_flag = tracking
        .as_ref()
        .map(|(_, c)| c.clone())
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));

    if let Some((jid, _)) = tracking {
        update_job_snapshot(jid, |s| {
            s.state = "running".to_string();
        });
    }

    let contacts = read_contacts_all(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snap_dir),
    )
    .unwrap_or_default();
    let contact_map: HashMap<String, ContactRow> = contacts
        .into_iter()
        .map(|c| (c.username.clone(), c))
        .collect();

    let convs = read_conversations_all(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snap_dir),
    )
    .unwrap_or_default();
    let conv_map: HashMap<String, ConversationRow> =
        convs.into_iter().map(|c| (c.id.clone(), c)).collect();

    let media_index = if params.media_kinds.is_empty() && !params.avatars {
        LocalMediaIndex::empty(ffmpeg_path)
    } else {
        build_local_media_index(acc, layout, Some(snap_dir), ffmpeg_path)
    };

    let allowed_types: HashSet<&str> = params.message_types.iter().map(|s| s.as_str()).collect();
    let mut final_items = Vec::with_capacity(params.conversation_ids.len());
    let mut total_artifacts = 0u32;
    let mut any_failed = false;
    let mut any_canceled = false;

    for (idx, conv_id) in params.conversation_ids.iter().enumerate() {
        if canceled_flag.load(Ordering::SeqCst) {
            any_canceled = true;
            let name = conv_map
                .get(conv_id)
                .map(|c| c.display_name.clone())
                .unwrap_or_else(|| conv_id.clone());
            let item = ChatExportJobItem {
                conversation_id: conv_id.clone(),
                name,
                state: "canceled".to_string(),
                phase: "writing".to_string(),
                messages_done: 0,
                messages_total: Some(0),
                media_saved: 0,
                media_failed: 0,
                path: String::new(),
                media_manifest_path: String::new(),
                error_code: String::new(),
                unchanged: false,
                media_found: None,
                media_settled: None,
                media_indexing: false,
                media_kinds: Vec::new(),
            };
            if let Some((jid, _)) = tracking {
                update_job_snapshot(jid, |s| {
                    if let Some(slot) = s.items.get_mut(idx) {
                        *slot = item.clone();
                    }
                });
            }
            final_items.push(item);
            continue;
        }

        let conv_display = conv_map
            .get(conv_id)
            .map(|c| c.display_name.clone())
            .or_else(|| contact_map.get(conv_id).map(|c| c.display_name.clone()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| conv_id.clone());

        if let Some((jid, _)) = tracking {
            update_job_snapshot(jid, |s| {
                if let Some(slot) = s.items.get_mut(idx) {
                    slot.state = "running".to_string();
                    slot.phase = "reading".to_string();
                    slot.name = conv_display.clone();
                }
            });
        }

        let conv_dir = job_dir.join(sanitize_folder_name(&conv_display, conv_id));
        if let Err(_) = fs::create_dir_all(&conv_dir) {
            any_failed = true;
            let item = failed_job_item(conv_id, &conv_display, "EXPORT_WRITE_FAILED");
            if let Some((jid, _)) = tracking {
                update_job_snapshot(jid, |s| {
                    if let Some(slot) = s.items.get_mut(idx) {
                        *slot = item.clone();
                    }
                });
            }
            final_items.push(item);
            continue;
        }

        let all_msgs = match read_conversation_messages(
            layout,
            acc.database_key_hex.as_deref(),
            &acc.per_db_keys,
            Some(snap_dir),
            conv_id,
            &acc.subject_id,
            params.start_time_unix_ms,
            params.end_time_unix_ms,
        ) {
            Ok(m) => m,
            Err(e) => {
                any_failed = true;
                let item = failed_job_item(conv_id, &conv_display, &e.code);
                if let Some((jid, _)) = tracking {
                    update_job_snapshot(jid, |s| {
                        if let Some(slot) = s.items.get_mut(idx) {
                            *slot = item.clone();
                        }
                    });
                }
                final_items.push(item);
                continue;
            }
        };

        let msgs: Vec<ParsedMessage> = all_msgs
            .into_iter()
            .filter(|m| allowed_types.contains(m.export_kind))
            .collect();

        // Handle incremental unchanged check when using fixed layout + incremental policy.
        let incremental_state_path = conv_dir.join(".weflow-incremental.json");
        let max_msg_ms = msgs
            .iter()
            .map(|m| m.sent_at_unix_ms)
            .max()
            .unwrap_or(0);
        if params.output_layout == "fixed" && params.conflict_policy == "incremental" {
            if let Ok(raw) = fs::read_to_string(&incremental_state_path) {
                if let Ok(prev) = serde_json::from_str::<IncrementalState>(&raw) {
                    let prev_doc = PathBuf::from(&prev.last_document_path);
                    let manifest_path = conv_dir.join("export-manifest.json");
                    if max_msg_ms <= prev.last_max_unix_ms && prev_doc.is_file() {
                        if !manifest_path.exists() {
                            let _ = write_manifest_file(&manifest_path, &[]);
                        }
                        let item = ChatExportJobItem {
                            conversation_id: conv_id.clone(),
                            name: conv_display.clone(),
                            state: "completed".to_string(),
                            phase: "writing".to_string(),
                            messages_done: msgs.len() as u64,
                            messages_total: Some(msgs.len() as u64),
                            media_saved: 0,
                            media_failed: 0,
                            path: prev_doc.to_string_lossy().to_string(),
                            media_manifest_path: manifest_path.to_string_lossy().to_string(),
                            error_code: String::new(),
                            unchanged: true,
                            media_found: Some(0),
                            media_settled: Some(0),
                            media_indexing: false,
                            media_kinds: Vec::new(),
                        };
                        total_artifacts += 1;
                        if let Some((jid, _)) = tracking {
                            update_job_snapshot(jid, |s| {
                                if let Some(slot) = s.items.get_mut(idx) {
                                    *slot = item.clone();
                                }
                            });
                        }
                        final_items.push(item);
                        continue;
                    }
                }
            }
        }

        if let Some((jid, _)) = tracking {
            update_job_snapshot(jid, |s| {
                if let Some(slot) = s.items.get_mut(idx) {
                    slot.phase = "media".to_string();
                    slot.messages_total = Some(msgs.len() as u64);
                }
            });
        }

        let (media_saved, media_failed, manifest_items, attachments) = process_media_for_messages(
            acc,
            layout,
            snap_dir,
            conv_id,
            &msgs,
            &conv_dir,
            &params.media_kinds,
            &media_index,
            if params.avatars {
                Some(&contact_map)
            } else {
                None
            },
            params.utc_offset_minutes,
        );

        let manifest_path = conv_dir.join("export-manifest.json");
        if let Err(e) = write_manifest_file(&manifest_path, &manifest_items) {
            any_failed = true;
            let item = failed_job_item(conv_id, &conv_display, &e.code);
            final_items.push(item);
            continue;
        }
        total_artifacts += 1 + media_saved;

        if let Some((jid, _)) = tracking {
            update_job_snapshot(jid, |s| {
                if let Some(slot) = s.items.get_mut(idx) {
                    slot.phase = "writing".to_string();
                    slot.media_saved = media_saved as u64;
                    slot.media_failed = media_failed as u64;
                }
            });
        }

        let ext = format_extension(&params.format);
        let base_stem = sanitize_file_stem(&conv_display, "chat");
        let doc_path = choose_output_document_path(
            &conv_dir,
            &base_stem,
            ext,
            &params.output_layout,
            &params.conflict_policy,
        );

        if let Err(e) = write_export_document(
            &doc_path,
            &params.format,
            acc,
            conv_id,
            &conv_display,
            &msgs,
            &contact_map,
            &attachments,
            params,
        ) {
            any_failed = true;
            let item = failed_job_item(conv_id, &conv_display, &e.code);
            if let Some((jid, _)) = tracking {
                update_job_snapshot(jid, |s| {
                    if let Some(slot) = s.items.get_mut(idx) {
                        *slot = item.clone();
                    }
                });
            }
            final_items.push(item);
            continue;
        }

        if params.output_layout == "fixed" && params.conflict_policy == "incremental" {
            let state = IncrementalState {
                last_max_unix_ms: max_msg_ms,
                last_document_path: doc_path.to_string_lossy().to_string(),
            };
            if let Ok(json) = serde_json::to_string_pretty(&state) {
                let _ = fs::write(&incremental_state_path, json);
            }
        }

        total_artifacts += 1;

        let kind_progress = build_kind_progress(&params.media_kinds, &manifest_items);
        let total_found: u64 = kind_progress.iter().map(|k| k.found).sum();
        let total_settled: u64 = kind_progress.iter().map(|k| k.saved + k.failed).sum();

        let item = ChatExportJobItem {
            conversation_id: conv_id.clone(),
            name: conv_display,
            state: "completed".to_string(),
            phase: "writing".to_string(),
            messages_done: msgs.len() as u64,
            messages_total: Some(msgs.len() as u64),
            media_saved: media_saved as u64,
            media_failed: media_failed as u64,
            path: doc_path.to_string_lossy().to_string(),
            media_manifest_path: manifest_path.to_string_lossy().to_string(),
            error_code: String::new(),
            unchanged: false,
            media_found: Some(total_found),
            media_settled: Some(total_settled),
            media_indexing: false,
            media_kinds: kind_progress,
        };

        if let Some((jid, _)) = tracking {
            update_job_snapshot(jid, |s| {
                if let Some(slot) = s.items.get_mut(idx) {
                    *slot = item.clone();
                }
            });
        }
        final_items.push(item);
    }

    let final_state = if any_canceled {
        "canceled"
    } else if any_failed {
        let all_failed = final_items.iter().all(|i| i.state == "failed");
        if all_failed {
            "failed"
        } else {
            "completed_with_errors"
        }
    } else {
        "completed"
    };

    if let Some((jid, _)) = tracking {
        let finished = now_unix_ms();
        update_job_snapshot(jid, |s| {
            s.state = final_state.to_string();
            s.finished_at_unix_ms = Some(finished);
            if any_failed {
                s.error_code = final_items
                    .iter()
                    .find(|i| !i.error_code.is_empty())
                    .map(|i| i.error_code.clone())
                    .unwrap_or_default();
            }
        });
    }

    Ok(ExportExecutionSummary {
        directory: job_dir.to_path_buf(),
        items: final_items,
        total_artifacts,
        had_errors: any_failed,
        canceled: any_canceled,
    })
}

fn failed_job_item(conv_id: &str, name: &str, code: &str) -> ChatExportJobItem {
    ChatExportJobItem {
        conversation_id: conv_id.to_string(),
        name: name.to_string(),
        state: "failed".to_string(),
        phase: "writing".to_string(),
        messages_done: 0,
        messages_total: None,
        media_saved: 0,
        media_failed: 0,
        path: String::new(),
        media_manifest_path: String::new(),
        error_code: code.to_string(),
        unchanged: false,
        media_found: None,
        media_settled: None,
        media_indexing: false,
        media_kinds: Vec::new(),
    }
}

fn build_kind_progress(
    requested_kinds: &[String],
    items: &[ManifestItem],
) -> Vec<ChatExportMediaKindProgress> {
    requested_kinds
        .iter()
        .map(|kind| {
            let mut found = 0u64;
            let mut saved = 0u64;
            let mut failed = 0u64;
            for item in items {
                if item.media_kind.as_deref() == Some(kind.as_str()) {
                    found += 1;
                    if item.status == "included" {
                        saved += 1;
                    } else {
                        failed += 1;
                    }
                }
            }
            ChatExportMediaKindProgress {
                kind: kind.clone(),
                expected: Some(found),
                found,
                saved,
                failed,
            }
        })
        .collect()
}

pub(crate) fn sanitize_folder_name(display: &str, fallback_id: &str) -> String {
    let stem = sanitize_file_stem(display, "");
    let id_clean = sanitize_file_stem(fallback_id, "conv");
    if stem.is_empty() || stem == id_clean {
        id_clean
    } else {
        let short_id = &id_clean[..id_clean.len().min(12)];
        format!("{stem}_{short_id}")
    }
}

pub(crate) fn sanitize_file_stem(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

pub(crate) fn format_extension(format: &str) -> &'static str {
    match format {
        "xlsx" => "xlsx",
        "csv" => "csv",
        "html" => "html",
        "markdown" => "md",
        "txt" => "txt",
        "json" => "json",
        "chatlab-json" => "json",
        "chatlab-jsonl" => "jsonl",
        "arkme-json" => "json",
        "sql" => "sql",
        "weclone" => "json",
        _ => "txt",
    }
}

fn choose_output_document_path(
    conv_dir: &Path,
    stem: &str,
    ext: &str,
    layout: &str,
    conflict_policy: &str,
) -> PathBuf {
    let direct = conv_dir.join(format!("{stem}.{ext}"));
    if layout != "fixed" || conflict_policy == "overwrite" || !direct.exists() {
        return direct;
    }
    for n in 1..1000u32 {
        let cand = conv_dir.join(format!("{stem} ({n}).{ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    conv_dir.join(format!("{stem}-{}.{ext}", now_unix_ms()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub(crate) struct LocalMediaIndex {
    pub hardlinks: HashMap<String, PathBuf>,
    pub attach_by_stem: HashMap<String, Vec<PathBuf>>,
    pub video_by_stem: HashMap<String, PathBuf>,
    pub file_by_name: HashMap<String, PathBuf>,
    pub file_by_stem: HashMap<String, PathBuf>,
    pub emoticon_files: HashMap<String, Vec<PathBuf>>,
    pub store_emoticons: HashMap<String, StoreEmoticonEntry>,
    pub emoticon_keys: Vec<[u8; 16]>,
    pub store_bundles: Mutex<HashMap<String, Option<Vec<u8>>>>,
    pub account_dir: PathBuf,
    pub ffmpeg_path: Option<PathBuf>,
}

impl LocalMediaIndex {
    pub(crate) fn empty(ffmpeg_path: Option<PathBuf>) -> Self {
        Self {
            hardlinks: HashMap::new(),
            attach_by_stem: HashMap::new(),
            video_by_stem: HashMap::new(),
            file_by_name: HashMap::new(),
            file_by_stem: HashMap::new(),
            emoticon_files: HashMap::new(),
            store_emoticons: HashMap::new(),
            emoticon_keys: Vec::new(),
            store_bundles: Mutex::new(HashMap::new()),
            account_dir: PathBuf::new(),
            ffmpeg_path,
        }
    }
}

fn is_32_hex_ascii(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn attach_variant_rank(path: &Path) -> u8 {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if fname.ends_with("_h.dat") {
        0
    } else if fname.ends_with("_t.dat") {
        3
    } else if fname.ends_with("_b.dat") || fname.ends_with("_c.dat") {
        2
    } else if fname.ends_with(".dat") {
        1
    } else {
        4
    }
}

fn extract_dat_base_stem(fname_lower: &str) -> Option<&str> {
    let stem = fname_lower.strip_suffix(".dat")?;
    let base = stem
        .strip_suffix("_h")
        .or_else(|| stem.strip_suffix("_t"))
        .or_else(|| stem.strip_suffix("_c"))
        .or_else(|| stem.strip_suffix("_b"))
        .unwrap_or(stem);
    if is_32_hex_ascii(base) {
        Some(base)
    } else {
        None
    }
}

fn collect_emoticon_dir_files(
    dir: &Path,
    out: &mut HashMap<String, Vec<PathBuf>>,
) {
    if !dir.is_dir() {
        return;
    }
    for entry in walkdir::WalkDir::new(dir)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if fname.ends_with(".icon") {
            continue;
        }
        let stem = fname.split('.').next().unwrap_or("");
        if is_32_hex_ascii(stem) {
            out.entry(stem.to_string())
                .or_default()
                .push(path.to_path_buf());
        }
    }
}

pub(crate) fn build_local_media_index(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap_dir: Option<&Path>,
    ffmpeg_path: Option<PathBuf>,
) -> LocalMediaIndex {
    let hardlinks = read_hardlink_index(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        snap_dir,
    );

    let mut attach_by_stem: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for rel in ["msg/attach", "FileStorage/MsgAttach"] {
        let attach_root = layout.account_dir.join(rel);
        if !attach_root.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&attach_root)
            .max_depth(6)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if let Some(base) = extract_dat_base_stem(&fname_lower) {
                attach_by_stem
                    .entry(base.to_string())
                    .or_default()
                    .push(entry.into_path());
            } else if let Some((stem, ext)) = fname_lower.rsplit_once('.') {
                if matches!(ext, "jpg" | "jpeg" | "png" | "gif" | "webp" | "mp4")
                    && is_32_hex_ascii(stem)
                {
                    attach_by_stem
                        .entry(stem.to_string())
                        .or_default()
                        .push(entry.into_path());
                }
            }
        }
    }
    for paths in attach_by_stem.values_mut() {
        paths.sort_by_key(|p| attach_variant_rank(p));
    }

    let mut video_by_stem: HashMap<String, PathBuf> = HashMap::new();
    for rel in ["msg/video", "FileStorage/Video"] {
        let video_root = layout.account_dir.join(rel);
        if !video_root.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&video_root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let stem = fname_lower
                .strip_suffix(".mp4")
                .or_else(|| fname_lower.strip_suffix(".mov"));
            if let Some(stem) = stem.filter(|s| !s.is_empty()) {
                video_by_stem
                    .entry(stem.to_string())
                    .or_insert_with(|| entry.into_path());
            }
        }
    }

    let mut file_by_name: HashMap<String, PathBuf> = HashMap::new();
    let mut file_by_stem: HashMap<String, PathBuf> = HashMap::new();
    for rel in ["msg/file", "FileStorage/File"] {
        let file_root = layout.account_dir.join(rel);
        if !file_root.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&file_root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            let path = entry.into_path();
            if let Some((stem, _)) = fname.rsplit_once('.') {
                let stem_lower = stem.to_ascii_lowercase();
                if is_32_hex_ascii(&stem_lower) {
                    file_by_stem
                        .entry(stem_lower)
                        .or_insert_with(|| path.clone());
                }
            } else if is_32_hex_ascii(&fname) {
                file_by_stem
                    .entry(fname.to_ascii_lowercase())
                    .or_insert_with(|| path.clone());
            }
            let lower = fname.to_ascii_lowercase();
            file_by_name.entry(fname).or_insert_with(|| path.clone());
            file_by_name.entry(lower).or_insert(path);
        }
    }

    let mut emoticon_files: HashMap<String, Vec<PathBuf>> = HashMap::new();
    // Priority: Persist -> cache/*/Emoticon -> Thumb
    collect_emoticon_dir_files(
        &layout.account_dir.join("business/emoticon/Persist"),
        &mut emoticon_files,
    );
    let cache_root = layout.account_dir.join("cache");
    if let Ok(entries) = fs::read_dir(&cache_root) {
        for entry in entries.flatten() {
            let emo_cache = entry.path().join("Emoticon");
            collect_emoticon_dir_files(&emo_cache, &mut emoticon_files);
        }
    }
    collect_emoticon_dir_files(
        &layout.account_dir.join("business/emoticon/Thumb"),
        &mut emoticon_files,
    );

    let store_emoticons = read_store_emoticon_index(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        snap_dir,
    );
    let subject_hint = if acc.subject_id.trim().is_empty() {
        None
    } else {
        Some(acc.subject_id.as_str())
    };
    let emoticon_keys = crate::media::derive_emoticon_aes_key_candidates(&layout.account_dir, subject_hint);

    LocalMediaIndex {
        hardlinks,
        attach_by_stem,
        video_by_stem,
        file_by_name,
        file_by_stem,
        emoticon_files,
        store_emoticons,
        emoticon_keys,
        store_bundles: Mutex::new(HashMap::new()),
        account_dir: layout.account_dir.clone(),
        ffmpeg_path,
    }
}

fn load_store_bundle_cached(
    index: &LocalMediaIndex,
    is_persist: bool,
    pkg_md5: &str,
) -> Option<Vec<u8>> {
    if pkg_md5.len() < 2 {
        return None;
    }
    let cache_key = format!("{}:{pkg_md5}", if is_persist { "P" } else { "T" });
    if let Some(cached) = index.store_bundles.lock().unwrap().get(&cache_key).cloned() {
        return cached;
    }
    let sub = if is_persist {
        "PersistStore"
    } else {
        "ThumbStore"
    };
    let path = index
        .account_dir
        .join("business")
        .join("emoticon")
        .join(sub)
        .join(&pkg_md5[..2])
        .join(pkg_md5);
    let decrypted = fs::read(&path)
        .ok()
        .and_then(|raw| decrypt_emoticon_store_bundle(&raw, &index.emoticon_keys));
    index
        .store_bundles
        .lock()
        .unwrap()
        .insert(cache_key, decrypted.clone());
    decrypted
}

fn finalize_emoticon_payload(
    raw_dec: Vec<u8>,
    ext_hint: &str,
    ffmpeg_path: Option<&Path>,
) -> (Vec<u8>, String) {
    if ext_hint == "wxgf" || is_wxgf_format(&raw_dec) {
        if let Some(trans) = transcode_wxgf(&raw_dec, ffmpeg_path, true) {
            return (trans.bytes, trans.ext.to_string());
        }
    }
    (raw_dec, ext_hint.to_string())
}

fn resolve_offline_emoji_bytes(
    msg: &ParsedMessage,
    index: &LocalMediaIndex,
    conv_md5: &str,
) -> Option<(Vec<u8>, String, Option<String>)> {
    let ffmpeg = index.ffmpeg_path.as_deref();
    let mut fallback_wxgf: Option<(Vec<u8>, String, Option<String>)> = None;

    for md5 in &msg.media_md5s {
        let key = md5.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        if let Some(paths) = index.emoticon_files.get(&key) {
            for p in paths {
                let Ok(raw) = fs::read(p) else {
                    continue;
                };
                if let Some(dec) = decrypt_emoticon_bytes(&raw, &index.emoticon_keys) {
                    let (bytes, ext) = finalize_emoticon_payload(dec.bytes, dec.ext, ffmpeg);
                    let orig = p.file_name().map(|n| n.to_string_lossy().to_string());
                    if ext != "wxgf" {
                        return Some((bytes, ext, orig));
                    }
                    if fallback_wxgf.is_none() {
                        fallback_wxgf = Some((bytes, ext, orig));
                    }
                }
            }
        }
        if let Some(entry) = index.store_emoticons.get(&key) {
            for (is_persist, off, sz) in [
                (true, entry.emoticon_offset, entry.emoticon_size),
                (false, entry.thumb_offset, entry.thumb_size),
            ] {
                if sz == 0 {
                    continue;
                }
                if let Some(bundle) = load_store_bundle_cached(index, is_persist, &entry.package_md5)
                {
                    if let Some(end) = off.checked_add(sz) {
                        if end <= bundle.len() {
                            let slice = &bundle[off..end];
                            if let Some((ext_hint, _)) = detect_decrypted_media_format(slice) {
                                let (bytes, ext) =
                                    finalize_emoticon_payload(slice.to_vec(), ext_hint, ffmpeg);
                                let orig_name = Some(format!("{key}.{ext}"));
                                if ext != "wxgf" {
                                    return Some((bytes, ext, orig_name));
                                }
                                if fallback_wxgf.is_none() {
                                    fallback_wxgf = Some((bytes, ext, orig_name));
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(p) = index.hardlinks.get(&key) {
            if let Ok(raw) = fs::read(p) {
                if let Some(dec) = decrypt_emoticon_bytes(&raw, &index.emoticon_keys) {
                    let (bytes, ext) = finalize_emoticon_payload(dec.bytes, dec.ext, ffmpeg);
                    return Some((
                        bytes,
                        ext,
                        p.file_name().map(|n| n.to_string_lossy().to_string()),
                    ));
                }
            }
        }
        if let Some(p) = probe_direct_attach_path(&index.account_dir, conv_md5, "emoji", &key) {
            if let Ok(raw) = fs::read(&p) {
                if let Some(dec) = decrypt_emoticon_bytes(&raw, &index.emoticon_keys) {
                    let (bytes, ext) = finalize_emoticon_payload(dec.bytes, dec.ext, ffmpeg);
                    return Some((
                        bytes,
                        ext,
                        p.file_name().map(|n| n.to_string_lossy().to_string()),
                    ));
                }
            }
        }
    }
    fallback_wxgf
}

fn push_unique_path(dst: &mut Vec<PathBuf>, p: PathBuf) {
    if p.is_file() && !dst.iter().any(|existing| existing == &p) {
        dst.push(p);
    }
}

struct MediaItemOutcome {
    included: bool,
    attachment: Option<(usize, String)>,
    manifest: ManifestItem,
}

#[derive(Default)]
struct FileNameRegistry(Mutex<HashMap<String, (String, String)>>);

fn format_ts_filename(unix_ms: i64, offset_minutes: i32) -> Option<String> {
    if unix_ms <= 0 {
        return None;
    }
    let offset = FixedOffset::east_opt(offset_minutes * 60)
        .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
    let dt: DateTime<FixedOffset> = offset.timestamp_millis_opt(unix_ms).single()?;
    Some(dt.format("%Y%m%d_%H%M%S").to_string())
}

fn build_timestamped_media_rel(
    kind: &str,
    sent_at_unix_ms: i64,
    utc_offset_minutes: i32,
    hash: &str,
    ext: &str,
) -> String {
    let short = &hash[..hash.len().min(8)];
    if let Some(ts) = format_ts_filename(sent_at_unix_ms, utc_offset_minutes) {
        format!("media/{kind}/{ts}_{short}.{ext}")
    } else {
        let mid = &hash[..hash.len().min(16)];
        format!("media/{kind}/{mid}.{ext}")
    }
}

fn sanitize_original_filename(raw_name: &str, fallback_ext: &str) -> Option<(String, String)> {
    let leaf = raw_name
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .trim();
    if leaf.is_empty() {
        return None;
    }
    let mut cleaned = String::with_capacity(leaf.len());
    for ch in leaf.chars() {
        if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control() {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    let cleaned = cleaned.trim().trim_start_matches('.').trim_end_matches(&['.', ' '][..]);
    if cleaned.is_empty() {
        return None;
    }

    let (raw_stem, clean_ext) = match cleaned.rsplit_once('.') {
        Some((s, e)) if !e.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            (s, e.to_ascii_lowercase())
        }
        _ => {
            let ext = fallback_ext.trim().trim_start_matches('.').to_ascii_lowercase();
            (cleaned, ext)
        }
    };

    let stem_trimmed = raw_stem.trim().trim_end_matches(&['.', ' '][..]);
    if stem_trimmed.is_empty() || is_32_hex_ascii(&stem_trimmed.to_ascii_lowercase()) {
        return None;
    }
    let mut end = stem_trimmed.len().min(180);
    while end > 0 && !stem_trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let stem = stem_trimmed[..end].trim_end().to_string();
    if stem.is_empty() {
        return None;
    }
    let ext = if clean_ext.is_empty() {
        "bin".to_string()
    } else {
        clean_ext
    };
    Some((stem, ext))
}

impl FileNameRegistry {
    fn reserve(
        &self,
        orig_name: Option<&str>,
        fallback_ext: &str,
        sent_at_unix_ms: i64,
        utc_offset_minutes: i32,
        hash: &str,
    ) -> String {
        let Some((stem, ext)) = orig_name.and_then(|n| sanitize_original_filename(n, fallback_ext)) else {
            return build_timestamped_media_rel("file", sent_at_unix_ms, utc_offset_minutes, hash, fallback_ext);
        };

        let mut map = self.0.lock().unwrap();
        let cand = format!("{stem}.{ext}");
        let key = cand.to_ascii_lowercase();
        if let Some((existing_exact, existing_hash)) = map.get(&key) {
            if existing_hash == hash {
                return format!("media/file/{existing_exact}");
            }
        } else {
            map.insert(key, (cand.clone(), hash.to_string()));
            return format!("media/file/{cand}");
        }

        let short = &hash[..hash.len().min(8)];
        let cand_short = format!("{stem}_{short}.{ext}");
        let key_short = cand_short.to_ascii_lowercase();
        if let Some((existing_exact, existing_hash)) = map.get(&key_short) {
            if existing_hash == hash {
                return format!("media/file/{existing_exact}");
            }
        } else {
            map.insert(key_short, (cand_short.clone(), hash.to_string()));
            return format!("media/file/{cand_short}");
        }

        let mut n = 2u32;
        loop {
            let next_cand = format!("{stem}_{short}_{n}.{ext}");
            let next_key = next_cand.to_ascii_lowercase();
            match map.get(&next_key) {
                Some((existing_exact, existing_hash)) if existing_hash == hash => {
                    return format!("media/file/{existing_exact}");
                }
                Some(_) => {
                    n += 1;
                }
                None => {
                    map.insert(next_key, (next_cand.clone(), hash.to_string()));
                    return format!("media/file/{next_cand}");
                }
            }
        }
    }
}

fn reserve_non_emoji_media_rel(
    kind: &str,
    orig_name: Option<&str>,
    ext: &str,
    sent_at_unix_ms: i64,
    utc_offset_minutes: i32,
    hash: &str,
    file_names: &FileNameRegistry,
) -> String {
    if kind == "file" {
        file_names.reserve(orig_name, ext, sent_at_unix_ms, utc_offset_minutes, hash)
    } else {
        build_timestamped_media_rel(kind, sent_at_unix_ms, utc_offset_minutes, hash, ext)
    }
}

fn make_media_error_manifest(
    status: &str,
    kind: &str,
    original_filename: &Option<String>,
    msg_idx_1: u64,
    error_code: &str,
) -> MediaItemOutcome {
    MediaItemOutcome {
        included: false,
        attachment: None,
        manifest: ManifestItem {
            status: status.to_string(),
            media_kind: Some(kind.to_string()),
            relative_path: None,
            original_filename: original_filename.clone(),
            message_index_1based: Some(msg_idx_1),
            note: None,
            error_code: Some(error_code.to_string()),
        },
    }
}

fn process_single_media_item(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    conv_md5: &str,
    conv_dir: &Path,
    media_index: &LocalMediaIndex,
    voice_blobs: &ConversationVoiceBlobs,
    file_names: &FileNameRegistry,
    utc_offset_minutes: i32,
    idx: usize,
    msg: &ParsedMessage,
    kind: &'static str,
) -> MediaItemOutcome {
    let msg_idx_1 = (idx + 1) as u64;

    if kind == "voice" {
        let blob = (msg.server_id > 0)
            .then(|| voice_blobs.by_svr_id.get(&msg.server_id))
            .flatten()
            .or_else(|| voice_blobs.by_local_id.get(&msg.local_id));
        if let Some(blob) = blob {
            let (voice_bytes, voice_ext, voice_note) =
                if let Some((decoded, ext)) =
                    decode_voice_silk(blob, media_index.ffmpeg_path.as_deref())
                {
                    (decoded, ext, "voice_transcoded")
                } else {
                    (blob.clone(), "silk", "voice_original_format")
                };
            let hash = sha256_hex(&voice_bytes);
            let rel = build_timestamped_media_rel(
                "voice",
                msg.sent_at_unix_ms,
                utc_offset_minutes,
                &hash,
                voice_ext,
            );
            let target = conv_dir.join(&rel);
            if save_media_bytes(&target, &voice_bytes).is_ok() {
                return MediaItemOutcome {
                    included: true,
                    attachment: Some((idx, rel.clone())),
                    manifest: ManifestItem {
                        status: "included".to_string(),
                        media_kind: Some("voice".to_string()),
                        relative_path: Some(rel),
                        original_filename: msg.file_name.clone(),
                        message_index_1based: Some(msg_idx_1),
                        note: Some(voice_note.to_string()),
                        error_code: None,
                    },
                };
            }
        }
        return make_media_error_manifest(
            "not_found",
            "voice",
            &msg.file_name,
            msg_idx_1,
            "export.media_not_found",
        );
    }

    if kind == "emoji" {
        if let Some((final_bytes, final_ext, orig_name)) =
            resolve_offline_emoji_bytes(msg, media_index, conv_md5)
        {
            let hash = sha256_hex(&final_bytes);
            let rel = format!("media/emoji/{hash}.{final_ext}");
            let target = conv_dir.join(&rel);
            return match save_media_bytes(&target, &final_bytes) {
                Ok(_) => MediaItemOutcome {
                    included: true,
                    attachment: Some((idx, rel.clone())),
                    manifest: ManifestItem {
                        status: "included".to_string(),
                        media_kind: Some("emoji".to_string()),
                        relative_path: Some(rel),
                        original_filename: msg.file_name.clone().or(orig_name),
                        message_index_1based: Some(msg_idx_1),
                        note: None,
                        error_code: None,
                    },
                },
                Err(_) => make_media_error_manifest(
                    "write_failed",
                    "emoji",
                    &msg.file_name,
                    msg_idx_1,
                    "export.media_write_failed",
                ),
            };
        }
        return make_media_error_manifest(
            "not_found",
            "emoji",
            &msg.file_name,
            msg_idx_1,
            "export.media_not_found",
        );
    }

    if kind == "image" {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for md5 in &msg.media_md5s {
            let key = md5.to_ascii_lowercase();
            if let Some(p) = media_index.hardlinks.get(&key) {
                push_unique_path(&mut candidates, p.clone());
            }
            if let Some(paths) = media_index.attach_by_stem.get(&key) {
                for p in paths {
                    push_unique_path(&mut candidates, p.clone());
                }
            }
        }
        if candidates.is_empty() {
            for md5 in &msg.media_md5s {
                if let Some(p) = probe_direct_attach_path(&layout.account_dir, conv_md5, kind, md5) {
                    push_unique_path(&mut candidates, p);
                }
            }
        }
        candidates.sort_by_key(|p| attach_variant_rank(p));

        if candidates.is_empty() {
            return make_media_error_manifest(
                "not_found",
                "image",
                &msg.file_name,
                msg_idx_1,
                "export.media_not_found",
            );
        }

        let mut resolved_image: Option<(Vec<u8>, String, PathBuf)> = None;
        let mut wxgf_fallback: Option<(Vec<u8>, String, PathBuf)> = None;
        let mut read_fail = false;
        let mut last_decrypt_err: Option<&'static str> = None;

        for cand_path in &candidates {
            let Ok(raw_bytes) = fs::read(cand_path) else {
                read_fail = true;
                continue;
            };
            match decrypt_dat_bytes(
                &raw_bytes,
                acc.image_xor_key,
                acc.image_aes_key.as_deref(),
            ) {
                Ok(dec) => {
                    if dec.ext == "wxgf" {
                        if let Some(jpg) = transcode_wxgf(
                            &dec.bytes,
                            media_index.ffmpeg_path.as_deref(),
                            false,
                        ) {
                            resolved_image =
                                Some((jpg.bytes, jpg.ext.to_string(), cand_path.clone()));
                            break;
                        }
                        if wxgf_fallback.is_none() {
                            wxgf_fallback =
                                Some((dec.bytes, dec.ext.to_string(), cand_path.clone()));
                        }
                    } else {
                        resolved_image =
                            Some((dec.bytes, dec.ext.to_string(), cand_path.clone()));
                        break;
                    }
                }
                Err(code) => {
                    last_decrypt_err = Some(code);
                }
            }
        }

        let final_choice = resolved_image.or(wxgf_fallback);
        let Some((final_bytes, final_ext, src_path)) = final_choice else {
            if let Some(code) = last_decrypt_err {
                let status = if code.contains("KEY") {
                    "missing_key"
                } else {
                    "invalid_payload"
                };
                return make_media_error_manifest(
                    status,
                    "image",
                    &msg.file_name,
                    msg_idx_1,
                    &format!("export.{}", code.to_lowercase()),
                );
            }
            return make_media_error_manifest(
                if read_fail { "read_failed" } else { "not_found" },
                "image",
                &msg.file_name,
                msg_idx_1,
                if read_fail {
                    "export.media_read_failed"
                } else {
                    "export.media_not_found"
                },
            );
        };

        let hash = sha256_hex(&final_bytes);
        let rel = build_timestamped_media_rel(
            "image",
            msg.sent_at_unix_ms,
            utc_offset_minutes,
            &hash,
            &final_ext,
        );
        let target = conv_dir.join(&rel);
        return match save_media_bytes(&target, &final_bytes) {
            Ok(_) => MediaItemOutcome {
                included: true,
                attachment: Some((idx, rel.clone())),
                manifest: ManifestItem {
                    status: "included".to_string(),
                    media_kind: Some("image".to_string()),
                    relative_path: Some(rel),
                    original_filename: msg
                        .file_name
                        .clone()
                        .or_else(|| src_path.file_name().map(|n| n.to_string_lossy().to_string())),
                    message_index_1based: Some(msg_idx_1),
                    note: None,
                    error_code: None,
                },
            },
            Err(_) => make_media_error_manifest(
                "write_failed",
                "image",
                &msg.file_name,
                msg_idx_1,
                "export.media_write_failed",
            ),
        };
    }

    // Remaining kinds: video and file
    let mut resolved_path: Option<PathBuf> = None;
    for md5 in &msg.media_md5s {
        let key = md5.to_ascii_lowercase();
        if let Some(p) = media_index.hardlinks.get(&key) {
            if kind != "video" || !p.to_string_lossy().to_ascii_lowercase().ends_with("_thumb.jpg") {
                resolved_path = Some(p.clone());
                break;
            }
        }
        if kind == "video" {
            if let Some(p) = media_index.video_by_stem.get(&key) {
                resolved_path = Some(p.clone());
                break;
            }
        } else if let Some(p) = media_index.file_by_stem.get(&key) {
            resolved_path = Some(p.clone());
            break;
        }
    }
    if resolved_path.is_none() && kind == "file" {
        if let Some(ref fname) = msg.file_name {
            let safe_name = !Path::new(fname)
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir));
            if safe_name {
                resolved_path = media_index
                    .file_by_name
                    .get(fname)
                    .or_else(|| media_index.file_by_name.get(&fname.to_ascii_lowercase()))
                    .cloned();
            }
        }
    }
    if resolved_path.is_none() {
        for md5 in &msg.media_md5s {
            if let Some(p) = probe_direct_attach_path(&layout.account_dir, conv_md5, kind, md5) {
                resolved_path = Some(p);
                break;
            }
        }
    }

    let Some(src_path) = resolved_path else {
        return make_media_error_manifest(
            "not_found",
            kind,
            &msg.file_name,
            msg_idx_1,
            "export.media_not_found",
        );
    };

    let ext_lower = src_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    if ext_lower == "dat" {
        let Ok(raw_bytes) = fs::read(&src_path) else {
            return make_media_error_manifest(
                "read_failed",
                kind,
                &msg.file_name,
                msg_idx_1,
                "export.media_read_failed",
            );
        };
        let (final_bytes, final_ext) =
            match decrypt_dat_bytes(&raw_bytes, acc.image_xor_key, acc.image_aes_key.as_deref()) {
                Ok(dec) => {
                    if dec.ext == "wxgf" {
                        if let Some(jpg) = transcode_wxgf(
                            &dec.bytes,
                            media_index.ffmpeg_path.as_deref(),
                            false,
                        ) {
                            (jpg.bytes, jpg.ext.to_string())
                        } else {
                            (dec.bytes, dec.ext.to_string())
                        }
                    } else {
                        (dec.bytes, dec.ext.to_string())
                    }
                }
                Err(code) => {
                    let status = if code.contains("KEY") {
                        "missing_key"
                    } else {
                        "invalid_payload"
                    };
                    return make_media_error_manifest(
                        status,
                        kind,
                        &msg.file_name,
                        msg_idx_1,
                        &format!("export.{}", code.to_lowercase()),
                    );
                }
            };
        let hash = sha256_hex(&final_bytes);
        let orig_str = msg
            .file_name
            .as_deref()
            .or_else(|| src_path.file_name().and_then(|n| n.to_str()));
        let rel = reserve_non_emoji_media_rel(
            kind,
            orig_str,
            &final_ext,
            msg.sent_at_unix_ms,
            utc_offset_minutes,
            &hash,
            file_names,
        );
        let target = conv_dir.join(&rel);
        return match save_media_bytes(&target, &final_bytes) {
            Ok(_) => MediaItemOutcome {
                included: true,
                attachment: Some((idx, rel.clone())),
                manifest: ManifestItem {
                    status: "included".to_string(),
                    media_kind: Some(kind.to_string()),
                    relative_path: Some(rel),
                    original_filename: msg
                        .file_name
                        .clone()
                        .or_else(|| src_path.file_name().map(|n| n.to_string_lossy().to_string())),
                    message_index_1based: Some(msg_idx_1),
                    note: None,
                    error_code: None,
                },
            },
            Err(_) => make_media_error_manifest(
                "write_failed",
                kind,
                &msg.file_name,
                msg_idx_1,
                "export.media_write_failed",
            ),
        };
    }

    let final_ext = if ext_lower.is_empty() {
        default_ext_for_kind(kind).to_string()
    } else {
        ext_lower
    };
    let Ok(hash) = sha256_file_streaming(&src_path) else {
        return make_media_error_manifest(
            "read_failed",
            kind,
            &msg.file_name,
            msg_idx_1,
            "export.media_read_failed",
        );
    };
    let orig_str = msg
        .file_name
        .as_deref()
        .or_else(|| src_path.file_name().and_then(|n| n.to_str()));
    let rel = reserve_non_emoji_media_rel(
        kind,
        orig_str,
        &final_ext,
        msg.sent_at_unix_ms,
        utc_offset_minutes,
        &hash,
        file_names,
    );
    let target = conv_dir.join(&rel);
    match copy_media_file_atomic(&src_path, &target) {
        Ok(_) => MediaItemOutcome {
            included: true,
            attachment: Some((idx, rel.clone())),
            manifest: ManifestItem {
                status: "included".to_string(),
                media_kind: Some(kind.to_string()),
                relative_path: Some(rel),
                original_filename: msg
                    .file_name
                    .clone()
                    .or_else(|| src_path.file_name().map(|n| n.to_string_lossy().to_string())),
                message_index_1based: Some(msg_idx_1),
                note: None,
                error_code: None,
            },
        },
        Err(_) => make_media_error_manifest(
            "write_failed",
            kind,
            &msg.file_name,
            msg_idx_1,
            "export.media_write_failed",
        ),
    }
}

pub(crate) fn process_media_for_messages(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap_dir: &Path,
    conv_id: &str,
    messages: &[ParsedMessage],
    conv_dir: &Path,
    requested_kinds: &[String],
    media_index: &LocalMediaIndex,
    avatar_contacts: Option<&HashMap<String, ContactRow>>,
    utc_offset_minutes: i32,
) -> (u32, u32, Vec<ManifestItem>, HashMap<usize, String>) {
    let requested: HashSet<&str> = requested_kinds.iter().map(|s| s.as_str()).collect();
    let conv_md5 = md5_hex(conv_id);
    let file_names = FileNameRegistry::default();

    let mut work_items: Vec<(usize, &'static str)> = Vec::new();
    let mut voice_keys: Vec<(i64, i32)> = Vec::new();
    let mut active_kinds: HashSet<&'static str> = HashSet::new();

    for (idx, msg) in messages.iter().enumerate() {
        let media_kind = match msg.export_kind {
            "image" => Some("image"),
            "voice" => Some("voice"),
            "video" => Some("video"),
            "emoji" => Some("emoji"),
            "file" => Some("file"),
            _ => None,
        };
        let Some(kind) = media_kind else {
            continue;
        };
        if !requested.contains(kind) {
            continue;
        }
        active_kinds.insert(kind);
        if kind == "voice" {
            voice_keys.push((msg.server_id, msg.local_id));
        }
        work_items.push((idx, kind));
    }

    for kind in active_kinds {
        let _ = fs::create_dir_all(conv_dir.join("media").join(kind));
    }

    let voice_blobs = if voice_keys.is_empty() {
        ConversationVoiceBlobs::default()
    } else {
        read_conversation_voice_blobs(
            layout,
            acc.database_key_hex.as_deref(),
            &acc.per_db_keys,
            Some(snap_dir),
            conv_id,
            &voice_keys,
        )
    };

    let worker_count = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(work_items.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let mut outcomes: Vec<(usize, MediaItemOutcome)> = Vec::with_capacity(work_items.len());

    if work_items.len() <= 1 || worker_count <= 1 {
        for (work_idx, &(idx, kind)) in work_items.iter().enumerate() {
            outcomes.push((
                work_idx,
                process_single_media_item(
                    acc,
                    layout,
                    &conv_md5,
                    conv_dir,
                    media_index,
                    &voice_blobs,
                    &file_names,
                    utc_offset_minutes,
                    idx,
                    &messages[idx],
                    kind,
                ),
            ));
        }
    } else {
        let worker_batches: Vec<Vec<(usize, MediaItemOutcome)>> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                handles.push(s.spawn(|| {
                    let mut local_out = Vec::new();
                    loop {
                        let work_idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if work_idx >= work_items.len() {
                            break;
                        }
                        let (idx, kind) = work_items[work_idx];
                        local_out.push((
                            work_idx,
                            process_single_media_item(
                                acc,
                                layout,
                                &conv_md5,
                                conv_dir,
                                media_index,
                                &voice_blobs,
                                &file_names,
                                utc_offset_minutes,
                                idx,
                                &messages[idx],
                                kind,
                            ),
                        ));
                    }
                    local_out
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        for batch in worker_batches {
            outcomes.extend(batch);
        }
        outcomes.sort_by_key(|(work_idx, _)| *work_idx);
    }

    let mut included = 0u32;
    let mut failed = 0u32;
    let mut manifest_items = Vec::with_capacity(outcomes.len());
    let mut msg_attachments = HashMap::new();

    for (_, outcome) in outcomes {
        if outcome.included {
            included += 1;
        } else {
            failed += 1;
        }
        if let Some((idx, rel)) = outcome.attachment {
            msg_attachments.insert(idx, rel);
        }
        manifest_items.push(outcome.manifest);
    }

    if let Some(contacts) = avatar_contacts {
        let mut sender_ids: HashSet<&str> = messages
            .iter()
            .filter(|m| !m.sender_id.is_empty())
            .map(|m| m.sender_id.as_str())
            .collect();
        sender_ids.insert(conv_id);
        for sid in sender_ids {
            if let Some(c) = contacts.get(sid) {
                let p = Path::new(&c.avatar_ref);
                if !c.avatar_ref.is_empty() && p.is_file() {
                    if let Ok(bytes) = fs::read(p) {
                        let hash = sha256_hex(&bytes);
                        let ext = p
                            .extension()
                            .and_then(|s| s.to_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("jpg");
                        let rel = format!("media/image/{hash}.{ext}");
                        let _ = save_media_bytes(&conv_dir.join(&rel), &bytes);
                    }
                }
            }
        }
    }

    (included, failed, manifest_items, msg_attachments)
}

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_sibling_path(target: &Path) -> std::io::Result<PathBuf> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent dir")
    })?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!(".weflow-tmp-{}-{seq}", std::process::id())))
}

fn save_media_bytes(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if target.exists() {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if target.exists() {
        return Ok(());
    }
    let tmp = temp_sibling_path(target)?;
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        if target.exists() {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

fn sha256_file_streaming(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn copy_media_file_atomic(src: &Path, target: &Path) -> std::io::Result<()> {
    if target.exists() {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if target.exists() {
        return Ok(());
    }
    let tmp = temp_sibling_path(target)?;
    if let Err(e) = fs::copy(src, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        if target.exists() {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

fn default_ext_for_kind(kind: &str) -> &'static str {
    match kind {
        "image" => "jpg",
        "voice" => "silk",
        "video" => "mp4",
        "emoji" => "gif",
        _ => "bin",
    }
}

fn probe_direct_attach_path(
    account_dir: &Path,
    conv_md5: &str,
    kind: &str,
    md5: &str,
) -> Option<PathBuf> {
    let md5_lower = md5.trim().to_ascii_lowercase();
    if md5_lower.len() < 16 {
        return None;
    }
    let dirs: &[PathBuf] = match kind {
        "image" => &[
            account_dir.join("msg/attach").join(conv_md5),
            account_dir.join("FileStorage/MsgAttach").join(conv_md5),
        ],
        "video" => &[
            account_dir.join("msg/video"),
            account_dir.join("FileStorage/Video"),
        ],
        "file" => &[
            account_dir.join("msg/file"),
            account_dir.join("FileStorage/File"),
        ],
        _ => &[account_dir.join("msg/attach").join(conv_md5)],
    };
    let exts: &[&str] = if kind == "video" {
        &["", ".mp4", ".mov"]
    } else {
        &["", ".dat", ".jpg", ".png", ".gif", ".mp4"]
    };

    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for ext in exts {
            let direct = dir.join(format!("{md5_lower}{ext}"));
            if direct.is_file() {
                return Some(direct);
            }
        }
    }
    None
}

fn write_manifest_file(path: &Path, items: &[ManifestItem]) -> Result<(), EngineError> {
    let mut file =
        fs::File::create(path).map_err(|_| EngineError::internal("EXPORT_MANIFEST_WRITE_FAILED"))?;
    writeln!(file, r#"{{"version":1,"items":["#)
        .map_err(|_| EngineError::internal("EXPORT_MANIFEST_WRITE_FAILED"))?;
    for (idx, item) in items.iter().enumerate() {
        let json = serde_json::to_string(item)
            .map_err(|_| EngineError::internal("EXPORT_MANIFEST_WRITE_FAILED"))?;
        let comma = if idx + 1 < items.len() { "," } else { "" };
        writeln!(file, "  {json}{comma}")
            .map_err(|_| EngineError::internal("EXPORT_MANIFEST_WRITE_FAILED"))?;
    }
    writeln!(file, "]}}").map_err(|_| EngineError::internal("EXPORT_MANIFEST_WRITE_FAILED"))?;
    Ok(())
}

pub(crate) fn format_ts(unix_ms: i64, offset_minutes: i32) -> String {
    let offset = FixedOffset::east_opt(offset_minutes * 60)
        .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
    let dt: DateTime<FixedOffset> = offset
        .timestamp_millis_opt(unix_ms)
        .single()
        .unwrap_or_else(|| offset.timestamp_millis_opt(0).unwrap());
    dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

pub(crate) struct SenderResolved {
    pub(crate) display: String,
    pub(crate) nickname: String,
    pub(crate) remark: String,
    pub(crate) group_nickname: String,
    pub(crate) id: String,
}

pub(crate) fn resolve_sender(
    msg: &ParsedMessage,
    acc: &StoredAccount,
    contacts: &HashMap<String, ContactRow>,
    pref: &str,
) -> SenderResolved {
    if msg.is_system {
        return SenderResolved {
            display: "系统消息".to_string(),
            nickname: "系统消息".to_string(),
            remark: String::new(),
            group_nickname: String::new(),
            id: "system".to_string(),
        };
    }
    if msg.direction == 2 || (!acc.subject_id.is_empty() && msg.sender_id == acc.subject_id) {
        let name = if acc.display_name.is_empty() {
            "我".to_string()
        } else {
            acc.display_name.clone()
        };
        return SenderResolved {
            display: name.clone(),
            nickname: name,
            remark: String::new(),
            group_nickname: String::new(),
            id: if msg.sender_id.is_empty() {
                acc.subject_id.clone()
            } else {
                msg.sender_id.clone()
            },
        };
    }

    let c = contacts.get(&msg.sender_id);
    let nickname = c
        .map(|row| row.nickname.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if msg.sender_id.is_empty() {
                msg.conversation_id.clone()
            } else {
                msg.sender_id.clone()
            }
        });
    let remark = c.map(|row| row.remark.clone()).unwrap_or_default();
    let group_nickname = String::new();
    let classic = c
        .map(|row| row.display_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| nickname.clone());

    let display = match pref {
        "remark" if !remark.is_empty() => remark.clone(),
        "nickname" if !nickname.is_empty() => nickname.clone(),
        "group-nickname" if !group_nickname.is_empty() => group_nickname.clone(),
        _ => classic,
    };

    SenderResolved {
        display,
        nickname,
        remark,
        group_nickname,
        id: msg.sender_id.clone(),
    }
}

fn rendered_text(msg: &ParsedMessage, voice_transcripts: bool) -> String {
    if msg.export_kind == "voice" && voice_transcripts && !msg.voice_transcript.is_empty() {
        if msg.text.is_empty() {
            format!("[语音] {}", msg.voice_transcript)
        } else {
            format!("{} ({})", msg.text, msg.voice_transcript)
        }
    } else if !msg.text.is_empty() {
        msg.text.clone()
    } else {
        format!("[{}]", msg.export_kind)
    }
}

pub(crate) fn write_export_document(
    path: &Path,
    format: &str,
    acc: &StoredAccount,
    conv_id: &str,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    match format {
        "xlsx" => write_xlsx(path, acc, messages, contacts, attachments, params),
        "csv" => write_csv_export(path, acc, messages, contacts, attachments, params),
        "html" => write_html(path, acc, conv_name, messages, contacts, attachments, params),
        "markdown" => write_markdown(path, acc, conv_name, messages, contacts, attachments, params),
        "txt" => write_txt(path, acc, conv_name, messages, contacts, attachments, params),
        "json" => write_json(path, acc, conv_id, conv_name, messages, contacts, attachments, params),
        "chatlab-json" => {
            write_chatlab_json(path, acc, conv_id, conv_name, messages, contacts, attachments, params)
        }
        "chatlab-jsonl" => {
            write_chatlab_jsonl(path, acc, conv_id, conv_name, messages, contacts, attachments, params)
        }
        "arkme-json" => {
            write_arkme_json(path, acc, conv_id, conv_name, messages, contacts, attachments, params)
        }
        "sql" => write_sql(path, acc, conv_id, messages, contacts, attachments, params),
        "weclone" => write_weclone_json(path, messages, params),
        _ => Err(EngineError::validation("EXPORT_FORMAT_UNSUPPORTED")),
    }
}

fn csv_escape_field(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Writes UTF-8 with BOM CSV (`时间,发送者,发送者ID,类型,内容,附件`) for Excel/Numbers compatibility.
pub fn write_csv_export(
    path: &Path,
    acc: &StoredAccount,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut f = fs::File::create(path).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    f.write_all(&[0xEF, 0xBB, 0xBF])
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    writeln!(f, "时间,发送者,发送者ID,类型,内容,附件")
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;

    for (idx, msg) in messages.iter().enumerate() {
        let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
        let ts = format_ts(msg.sent_at_unix_ms, params.utc_offset_minutes);
        let text = rendered_text(msg, params.voice_transcripts);
        let att = attachments.get(&idx).map(|s| s.as_str()).unwrap_or("");
        writeln!(
            f,
            "{},{},{},{},{},{}",
            csv_escape_field(&ts),
            csv_escape_field(&sender.display),
            csv_escape_field(&sender.id),
            csv_escape_field(msg.export_kind),
            csv_escape_field(&text),
            csv_escape_field(att),
        )
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    }
    Ok(())
}

fn write_xlsx(
    path: &Path,
    acc: &StoredAccount,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut wb = Workbook::new();
    let sheet = wb.add_worksheet();
    for (col_idx, col_name) in params.xlsx_columns.iter().enumerate() {
        let label = match col_name.as_str() {
            "index" => "序号",
            "time" => "时间",
            "sender" => "发送者",
            "sender_id" => "发送者ID",
            "sender_nickname" => "昵称",
            "sender_remark" => "备注",
            "group_nickname" => "群昵称",
            "type" => "类型",
            "content" => "内容",
            "attachment" => "附件",
            other => other,
        };
        sheet
            .write_string(0, col_idx as u16, label)
            .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    }

    for (row_idx, msg) in messages.iter().enumerate() {
        let excel_row = (row_idx + 1) as u32;
        let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
        let time_str = format_ts(msg.sent_at_unix_ms, params.utc_offset_minutes);
        let content = rendered_text(msg, params.voice_transcripts);
        let att = attachments.get(&row_idx).map(|s| s.as_str()).unwrap_or("");

        for (col_idx, col_name) in params.xlsx_columns.iter().enumerate() {
            let col = col_idx as u16;
            match col_name.as_str() {
                "index" => sheet
                    .write_number(excel_row, col, (row_idx + 1) as f64)
                    .map(|_| ()),
                "time" => sheet.write_string(excel_row, col, &time_str).map(|_| ()),
                "sender" => sheet
                    .write_string(excel_row, col, &sender.display)
                    .map(|_| ()),
                "sender_id" => sheet.write_string(excel_row, col, &sender.id).map(|_| ()),
                "sender_nickname" => sheet
                    .write_string(excel_row, col, &sender.nickname)
                    .map(|_| ()),
                "sender_remark" => sheet
                    .write_string(excel_row, col, &sender.remark)
                    .map(|_| ()),
                "group_nickname" => sheet
                    .write_string(excel_row, col, &sender.group_nickname)
                    .map(|_| ()),
                "type" => sheet
                    .write_string(excel_row, col, msg.export_kind)
                    .map(|_| ()),
                "content" => sheet.write_string(excel_row, col, &content).map(|_| ()),
                "attachment" => sheet.write_string(excel_row, col, att).map(|_| ()),
                _ => sheet.write_string(excel_row, col, "").map(|_| ()),
            }
            .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
        }
    }

    wb.save(path)
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    Ok(())
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn encode_relative_url_path(rel: &str) -> String {
    let mut out = String::with_capacity(rel.len());
    for &b in rel.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn display_attachment_basename(rel: &str) -> &str {
    Path::new(rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(rel)
}

fn write_html(
    path: &Path,
    acc: &StoredAccount,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut f = fs::File::create(path).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    writeln!(
        f,
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>{}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; background: #f6f7f9; color: #1f2329; margin: 0; padding: 24px; }}
.wrap {{ max-width: 860px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 24px; box-shadow: 0 2px 12px rgba(0,0,0,0.06); }}
h1 {{ font-size: 20px; margin: 0 0 16px; }}
.msg {{ padding: 10px 0; border-bottom: 1px solid #eef0f3; }}
.meta {{ font-size: 12px; color: #646a73; margin-bottom: 4px; }}
.sender {{ font-weight: 600; color: #1f2329; margin-right: 8px; }}
.body {{ white-space: pre-wrap; line-height: 1.5; }}
.media img, .media video {{ max-width: 360px; border-radius: 8px; margin-top: 8px; display: block; }}
</style>
</head>
<body>
<div class="wrap">
<h1>{}</h1>"#,
        escape_html(conv_name),
        escape_html(conv_name)
    )
    .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;

    for (idx, msg) in messages.iter().enumerate() {
        let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
        let ts = format_ts(msg.sent_at_unix_ms, params.utc_offset_minutes);
        let text = escape_html(&rendered_text(msg, params.voice_transcripts));
        writeln!(
            f,
            r#"<div class="msg"><div class="meta"><span class="sender">{}</span><span>{}</span></div><div class="body">{}</div>"#,
            escape_html(&sender.display),
            escape_html(&ts),
            text
        )
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
        if let Some(rel) = attachments.get(&idx) {
            let esc_url = escape_html(&encode_relative_url_path(rel));
            let esc_label = escape_html(display_attachment_basename(rel));
            let media_tag = match msg.export_kind {
                "image" | "emoji" => format!(r#"<img src="{esc_url}" alt="image" />"#),
                "video" => format!(r#"<video controls src="{esc_url}"></video>"#),
                "voice" => {
                    if rel.ends_with(".mp3") || rel.ends_with(".wav") || rel.ends_with(".ogg") {
                        format!(r#"<audio controls src="{esc_url}"></audio>"#)
                    } else {
                        format!(r#"<a href="{esc_url}">[语音文件: {esc_label}]</a>"#)
                    }
                }
                _ => format!(r#"<a href="{esc_url}">[附件: {esc_label}]</a>"#),
            };
            writeln!(f, r#"<div class="media">{media_tag}</div>"#)
                .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
        }
        writeln!(f, "</div>").map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    }

    writeln!(f, "</div></body></html>")
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    Ok(())
}

fn write_markdown(
    path: &Path,
    acc: &StoredAccount,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut f = fs::File::create(path).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    writeln!(f, "# {}\n", conv_name).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    for (idx, msg) in messages.iter().enumerate() {
        let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
        let ts = format_ts(msg.sent_at_unix_ms, params.utc_offset_minutes);
        let text = rendered_text(msg, params.voice_transcripts);
        writeln!(f, "### {} · `{}`\n", sender.display, ts)
            .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
        writeln!(f, "{}\n", text).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
        if let Some(rel) = attachments.get(&idx) {
            let encoded = encode_relative_url_path(rel);
            if matches!(msg.export_kind, "image" | "emoji") {
                writeln!(f, "![]({encoded})\n")
            } else {
                let label = display_attachment_basename(rel)
                    .replace('[', "\\[")
                    .replace(']', "\\]");
                writeln!(f, "[{label}]({encoded})\n")
            }
            .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
        }
    }
    Ok(())
}

fn write_txt(
    path: &Path,
    acc: &StoredAccount,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut f = fs::File::create(path).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    writeln!(f, "=== {} ===", conv_name)
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    for (idx, msg) in messages.iter().enumerate() {
        let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
        let ts = format_ts(msg.sent_at_unix_ms, params.utc_offset_minutes);
        let text = rendered_text(msg, params.voice_transcripts);
        if let Some(rel) = attachments.get(&idx) {
            writeln!(f, "[{}] {} ({}): {} [{}]", ts, sender.display, msg.export_kind, text, rel)
        } else {
            writeln!(f, "[{}] {} ({}): {}", ts, sender.display, msg.export_kind, text)
        }
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    }
    Ok(())
}

fn write_json(
    path: &Path,
    acc: &StoredAccount,
    conv_id: &str,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let rows: Vec<serde_json::Value> = messages
        .iter()
        .enumerate()
        .map(|(idx, msg)| {
            let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
            serde_json::json!({
                "index": idx + 1,
                "id": msg.id,
                "localId": msg.local_id,
                "serverId": msg.server_id.to_string(),
                "timestamp": msg.sent_at_unix_ms,
                "formattedTime": format_ts(msg.sent_at_unix_ms, params.utc_offset_minutes),
                "direction": msg.direction,
                "senderId": sender.id,
                "sender": sender.display,
                "type": msg.export_kind,
                "content": rendered_text(msg, params.voice_transcripts),
                "attachment": attachments.get(&idx),
            })
        })
        .collect();
    let doc = serde_json::json!({
        "version": 1,
        "accountId": acc.id,
        "conversation": {
            "id": conv_id,
            "name": conv_name,
        },
        "messages": rows,
    });
    let serialized = serde_json::to_string_pretty(&doc)
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    fs::write(path, serialized).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    Ok(())
}

fn write_chatlab_json(
    path: &Path,
    acc: &StoredAccount,
    conv_id: &str,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut members: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let msg_rows: Vec<serde_json::Value> = messages
        .iter()
        .enumerate()
        .map(|(idx, msg)| {
            let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
            members.entry(sender.id.clone()).or_insert_with(|| {
                serde_json::json!({
                    "platformId": sender.id,
                    "accountName": sender.display,
                })
            });
            serde_json::json!({
                "sender": sender.id,
                "accountName": sender.display,
                "timestamp": msg.sent_at_unix_ms / 1000,
                "type": chatlab_type_code(msg.export_kind),
                "content": rendered_text(msg, params.voice_transcripts),
                "attachment": attachments.get(&idx),
            })
        })
        .collect();
    let doc = serde_json::json!({
        "chatlab": {
            "version": "0.0.1",
            "exportedAt": now_unix_ms() / 1000,
            "generator": "WeFlow-Lite macOS",
        },
        "meta": {
            "name": conv_name,
            "platform": "wechat",
            "type": if conv_id.ends_with("@chatroom") { "group" } else { "private" },
            "groupId": conv_id,
        },
        "members": members.into_values().collect::<Vec<_>>(),
        "messages": msg_rows,
    });
    let serialized = serde_json::to_string_pretty(&doc)
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    fs::write(path, serialized).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    Ok(())
}

fn chatlab_type_code(kind: &str) -> u32 {
    match kind {
        "text" => 0,
        "image" => 1,
        "voice" => 2,
        "video" => 3,
        "file" => 4,
        "emoji" => 5,
        "link" => 7,
        "location" => 8,
        "system" => 80,
        _ => 99,
    }
}

fn write_chatlab_jsonl(
    path: &Path,
    acc: &StoredAccount,
    conv_id: &str,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut f = fs::File::create(path).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    let meta = serde_json::json!({
        "_type": "header",
        "chatlab": { "version": "0.0.1", "generator": "WeFlow-Lite macOS" },
        "meta": { "id": conv_id, "name": conv_name, "platform": "wechat" },
    });
    writeln!(f, "{}", meta).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    for (idx, msg) in messages.iter().enumerate() {
        let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
        let row = serde_json::json!({
            "_type": "message",
            "sender": sender.id,
            "accountName": sender.display,
            "timestamp": msg.sent_at_unix_ms / 1000,
            "type": chatlab_type_code(msg.export_kind),
            "content": rendered_text(msg, params.voice_transcripts),
            "attachment": attachments.get(&idx),
        });
        writeln!(f, "{}", row).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    }
    Ok(())
}

fn write_arkme_json(
    path: &Path,
    acc: &StoredAccount,
    conv_id: &str,
    conv_name: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let items: Vec<serde_json::Value> = messages
        .iter()
        .enumerate()
        .map(|(idx, msg)| {
            let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
            serde_json::json!({
                "seq": idx + 1,
                "id": msg.server_id.to_string(),
                "unixMs": msg.sent_at_unix_ms,
                "senderId": sender.id,
                "senderName": sender.display,
                "isSelf": msg.direction == 2,
                "category": msg.export_kind,
                "text": rendered_text(msg, params.voice_transcripts),
                "mediaPath": attachments.get(&idx),
            })
        })
        .collect();
    let doc = serde_json::json!({
        "schema": "arkme.v1",
        "account": acc.subject_id,
        "conversation": { "id": conv_id, "title": conv_name },
        "messages": items,
    });
    let serialized = serde_json::to_string_pretty(&doc)
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    fs::write(path, serialized).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    Ok(())
}

fn sql_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn write_sql(
    path: &Path,
    acc: &StoredAccount,
    conv_id: &str,
    messages: &[ParsedMessage],
    contacts: &HashMap<String, ContactRow>,
    attachments: &HashMap<usize, String>,
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut f = fs::File::create(path).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    writeln!(
        f,
        "CREATE TABLE IF NOT EXISTS exported_messages (\n  id INTEGER PRIMARY KEY,\n  conversation_id TEXT,\n  server_id TEXT,\n  sent_at_unix_ms INTEGER,\n  sender_id TEXT,\n  sender_name TEXT,\n  direction INTEGER,\n  msg_type TEXT,\n  content TEXT,\n  attachment TEXT\n);\nBEGIN;"
    )
    .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    for (idx, msg) in messages.iter().enumerate() {
        let sender = resolve_sender(msg, acc, contacts, &params.display_name_preference);
        let text = rendered_text(msg, params.voice_transcripts);
        let att = attachments
            .get(&idx)
            .map(|s| sql_quote(s))
            .unwrap_or_else(|| "NULL".to_string());
        writeln!(
            f,
            "INSERT INTO exported_messages VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}, {});",
            idx + 1,
            sql_quote(conv_id),
            sql_quote(&msg.server_id.to_string()),
            msg.sent_at_unix_ms,
            sql_quote(&sender.id),
            sql_quote(&sender.display),
            msg.direction,
            sql_quote(msg.export_kind),
            sql_quote(&text),
            att
        )
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    }
    writeln!(f, "COMMIT;").map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    Ok(())
}

fn write_weclone_json(
    path: &Path,
    messages: &[ParsedMessage],
    params: &DirectExportParams,
) -> Result<(), EngineError> {
    let mut pairs = Vec::new();
    let mut pending_inputs: Vec<String> = Vec::new();
    for msg in messages {
        if msg.is_system {
            continue;
        }
        let text = rendered_text(msg, params.voice_transcripts);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if msg.direction == 1 {
            pending_inputs.push(trimmed.to_string());
        } else if msg.direction == 2 && !pending_inputs.is_empty() {
            let instruction = pending_inputs.join("\n");
            pairs.push(serde_json::json!({
                "instruction": instruction,
                "input": "",
                "output": trimmed,
            }));
            pending_inputs.clear();
        }
    }
    let serialized = serde_json::to_string_pretty(&pairs)
        .map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    fs::write(path, serialized).map_err(|_| EngineError::internal("EXPORT_WRITE_FAILED"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_original_filename_cases() {
        assert_eq!(
            sanitize_original_filename("folder/项目方案 v2:最终版?.pdf", "bin"),
            Some(("项目方案 v2_最终版_".to_string(), "pdf".to_string()))
        );
        assert_eq!(
            sanitize_original_filename("...hidden_doc", "docx"),
            Some(("hidden_doc".to_string(), "docx".to_string()))
        );
        assert_eq!(
            sanitize_original_filename("0123456789abcdef0123456789abcdef.pdf", "pdf"),
            None
        );
        let long_cn = "测试文件名".repeat(50) + ".xlsx";
        let (stem, ext) = sanitize_original_filename(&long_cn, "bin").unwrap();
        assert_eq!(ext, "xlsx");
        assert!(stem.len() <= 180);
    }

    #[test]
    fn test_file_name_registry_dedup_and_collision() {
        let reg = FileNameRegistry::default();
        let h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        assert_eq!(
            reg.reserve(Some("Report 2026.pdf"), "pdf", 1_700_000_000_000, 480, h1),
            "media/file/Report 2026.pdf"
        );
        // Same content + different case reuses exact canonical path.
        assert_eq!(
            reg.reserve(Some("report 2026.pdf"), "pdf", 1_700_000_001_000, 480, h1),
            "media/file/Report 2026.pdf"
        );
        // Different content + colliding case gets 8-char hash suffix.
        assert_eq!(
            reg.reserve(Some("report 2026.pdf"), "pdf", 1_700_000_002_000, 480, h2),
            "media/file/report 2026_bbbbbbbb.pdf"
        );
    }

    #[test]
    fn test_timestamp_and_url_encoding() {
        assert_eq!(format_ts_filename(0, 480), None);
        assert_eq!(
            format_ts_filename(1_700_000_000_000, 480),
            Some("20231115_061320".to_string())
        );
        assert_eq!(
            build_timestamped_media_rel("image", 1_700_000_000_000, 480, "12345678abcdef", "jpg"),
            "media/image/20231115_061320_12345678.jpg"
        );
        assert_eq!(
            encode_relative_url_path("media/file/方案 #1 (最终).pdf"),
            "media/file/%E6%96%B9%E6%A1%88%20%231%20%28%E6%9C%80%E7%BB%88%29.pdf"
        );
    }
}
