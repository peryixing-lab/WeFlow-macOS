use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use chrono::{Datelike, Duration as ChronoDuration, FixedOffset, NaiveDate, TimeZone, Timelike};

use crate::accounts::require_open_account;
use crate::protocol::alpha::engine::v1::{
    CancelAggregateAnalysisRequest, CancelAggregateAnalysisResponse, StartAggregateAnalysisRequest,
    StartAggregateAnalysisResponse, WatchAggregateAnalysisRequest, WatchAggregateAnalysisResponse,
};
use crate::protocol::EngineError;
use crate::aggregate_reports::{
    classify_platform, extract_domain, extract_pat_events, serialize_chronicle_report,
    serialize_circle_report, serialize_group_annual_report, serialize_groups_annual_report,
    serialize_ledger_report, serialize_media_report, serialize_moments_report,
    serialize_shares_report, serialize_worklife_report,
};
use crate::media::{EmojiResolveHint, EmoticonPreviewResolver};
use crate::vault::{new_uuid_v4, now_unix_ms, StoredAccount, VaultStore};
use crate::wcdb::{
    classify_conversation_kind, collect_self_ids, extract_emoji_xml_meta, extract_xml_attr,
    extract_xml_text, md5_hex, read_chatroom_member_names, read_contacts_all,
    read_conversations_all, read_sns_annual_stats, AccountDbLayout, ConversationRow,
    MessageReadMode, MessageShardPool, ParsedMessage, AGGREGATE_CATEGORY_IDS,
};

const MAX_RANKED_CONVERSATIONS: usize = 20_000;
const MAX_RANKED_SENDERS: usize = 200;
const MAX_TOP_FRIENDS: usize = 10;
const MAX_ANNUAL_PHRASES: usize = 32;
const MAX_DUAL_PHRASES: usize = 20;
const MAX_MENTION_ITEMS: usize = 200;
const MAX_FOOTPRINT_SESSIONS: usize = 2_000;
const MAX_FOOTPRINT_MENTION_ITEMS: usize = 1_000;
const SESSION_GAP_MS: i64 = 5 * 60 * 1000;
const ANNUAL_SESSION_GAP_MS: i64 = 30 * 60 * 1000;
const MAX_REPLY_WINDOW_MS: i64 = 86_400_000;

#[derive(Clone)]
struct AggregateJob {
    snapshot: WatchAggregateAnalysisResponse,
    canceled: Arc<AtomicBool>,
    expires_at_unix_ms: u64,
}

static AGGREGATE_JOBS: OnceLock<Mutex<HashMap<String, AggregateJob>>> = OnceLock::new();

fn aggregate_jobs() -> &'static Mutex<HashMap<String, AggregateJob>> {
    AGGREGATE_JOBS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn handle_start_aggregate_analysis(
    vault: &Arc<VaultStore>,
    req: StartAggregateAnalysisRequest,
) -> Result<StartAggregateAnalysisResponse, EngineError> {
    let (acc, layout, snap) = require_open_account(vault, &req.account_id)?;
    let scope = req.scope;
    if !(1..=15).contains(&scope) {
        return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
    }
    let mut target_ids: Vec<String> = Vec::new();
    if scope == 15 {
        if !req.conversation_id.trim().is_empty() || !req.excluded_conversation_ids.is_empty() {
            return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
        }
        let mut seen = HashSet::new();
        for raw in &req.target_conversation_ids {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 256 || !seen.insert(trimmed.to_string()) {
                return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
            }
            target_ids.push(trimmed.to_string());
        }
        if !(2..=5).contains(&target_ids.len()) {
            return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
        }
    } else if !req.target_conversation_ids.is_empty() {
        return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
    } else if scope == 2 || scope == 4 || scope == 7 {
        if req.conversation_id.trim().is_empty() || !req.excluded_conversation_ids.is_empty() {
            return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
        }
    } else if !req.conversation_id.trim().is_empty() {
        return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
    }
    if (scope == 5 || scope == 8 || scope == 9) && !req.excluded_conversation_ids.is_empty() {
        return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
    }

    if let (Some(f), Some(t)) = (req.from_unix_ms, req.to_unix_ms) {
        if f < 0 || t <= f {
            return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
        }
    } else if let Some(f) = req.from_unix_ms {
        if f < 0 {
            return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
        }
    } else if let Some(t) = req.to_unix_ms {
        if t <= 0 {
            return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
        }
    }

    let utc_offset = req.utc_offset_minutes.unwrap_or(480);
    if !(-720..=840).contains(&utc_offset) {
        return Err(EngineError::validation("ANALYSIS_OPTIONS_INVALID"));
    }

    let all_convs = read_conversations_all(
        &layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(&snap),
    )
    .unwrap_or_default();

    let excluded: HashSet<String> = req
        .excluded_conversation_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let (targets, excluded_count) = select_target_conversations(
        scope,
        req.conversation_id.trim(),
        &target_ids,
        &all_convs,
        &excluded,
    );
    let conversations_total = targets.len() as u32;

    let analysis_id = format!("aggregate-{}", new_uuid_v4());
    let now = now_unix_ms();
    let expires_at = (now + 3_600_000) as u64;
    let canceled = Arc::new(AtomicBool::new(false));

    {
        let mut guard = aggregate_jobs().lock().unwrap();
        guard.insert(
            analysis_id.clone(),
            AggregateJob {
                snapshot: WatchAggregateAnalysisResponse {
                    analysis_id: analysis_id.clone(),
                    state: 1, // RUNNING
                    conversations_done: 0,
                    conversations_total,
                    conversations_failed: 0,
                    report_json: Vec::new(),
                    error_code: String::new(),
                },
                canceled: canceled.clone(),
                expires_at_unix_ms: expires_at,
            },
        );
    }

    let aid_bg = analysis_id.clone();
    let from_ms = req.from_unix_ms;
    let to_ms = req.to_unix_ms;
    let single_conv_id = req.conversation_id.trim().to_string();

    thread::spawn(move || {
        run_aggregate_job(
            &aid_bg,
            &acc,
            &layout,
            &snap,
            scope,
            &single_conv_id,
            &targets,
            excluded_count,
            from_ms,
            to_ms,
            utc_offset,
            canceled,
        );
    });

    Ok(StartAggregateAnalysisResponse {
        analysis_id,
        conversations_total,
        expires_at_unix_ms: expires_at,
    })
}

pub fn handle_watch_aggregate_analysis(
    req: WatchAggregateAnalysisRequest,
) -> Result<WatchAggregateAnalysisResponse, EngineError> {
    let guard = aggregate_jobs().lock().unwrap();
    let job = guard
        .get(req.analysis_id.trim())
        .ok_or_else(|| EngineError::not_found("ANALYSIS_NOT_FOUND"))?;
    let _ = job.expires_at_unix_ms;
    Ok(job.snapshot.clone())
}

pub fn handle_cancel_aggregate_analysis(
    req: CancelAggregateAnalysisRequest,
) -> Result<CancelAggregateAnalysisResponse, EngineError> {
    let mut guard = aggregate_jobs().lock().unwrap();
    let Some(job) = guard.get_mut(req.analysis_id.trim()) else {
        return Ok(CancelAggregateAnalysisResponse { canceled: false });
    };
    job.canceled.store(true, Ordering::SeqCst);
    if job.snapshot.state == 1 {
        job.snapshot.state = 4; // CANCELED
        job.snapshot.report_json.clear();
        job.snapshot.error_code.clear();
    }
    Ok(CancelAggregateAnalysisResponse { canceled: true })
}

#[derive(Clone)]
pub(crate) struct TargetConv {
    pub(crate) id: String,
    pub(crate) display_name: String,
}

fn is_direct_friend(c: &ConversationRow) -> bool {
    let lower = c.id.trim().to_ascii_lowercase();
    c.kind == 1
        && !lower.ends_with("@chatroom")
        && !lower.ends_with("@im.chatroom")
        && classify_conversation_kind(&c.id, 0) == 1
}

fn is_group_chat(c: &ConversationRow) -> bool {
    let lower = c.id.trim().to_ascii_lowercase();
    c.kind == 2 || lower.ends_with("@chatroom") || lower.ends_with("@im.chatroom")
}

pub(crate) fn select_target_conversations(
    scope: i32,
    single_conv_id: &str,
    multi_conv_ids: &[String],
    all_convs: &[ConversationRow],
    excluded: &HashSet<String>,
) -> (Vec<TargetConv>, usize) {
    let name_lookup: HashMap<&str, &str> = all_convs
        .iter()
        .map(|c| (c.id.as_str(), c.display_name.as_str()))
        .collect();

    match scope {
        2 | 4 | 7 => {
            let name = name_lookup
                .get(single_conv_id)
                .copied()
                .unwrap_or(single_conv_id);
            (
                vec![TargetConv {
                    id: single_conv_id.to_string(),
                    display_name: clamp_display_name(name),
                }],
                0,
            )
        }
        9 => (Vec::new(), 0),
        15 => {
            let out = multi_conv_ids
                .iter()
                .map(|id| {
                    let name = name_lookup.get(id.as_str()).copied().unwrap_or(id.as_str());
                    TargetConv {
                        id: id.clone(),
                        display_name: clamp_display_name(name),
                    }
                })
                .collect();
            (out, 0)
        }
        1 | 3 | 10 | 13 => {
            // direct friends only (exclude filehelper, system helpers, official accounts, groups)
            let mut out = Vec::new();
            let mut excl_cnt = 0usize;
            for c in all_convs {
                if is_direct_friend(c) {
                    if excluded.contains(&c.id) {
                        excl_cnt += 1;
                    } else {
                        out.push(TargetConv {
                            id: c.id.clone(),
                            display_name: clamp_display_name(&c.display_name),
                        });
                    }
                }
            }
            (out, excl_cnt)
        }
        5 | 8 => {
            // group chats only
            let mut out = Vec::new();
            let mut excl_cnt = 0usize;
            for c in all_convs {
                if is_group_chat(c) {
                    if excluded.contains(&c.id) {
                        excl_cnt += 1;
                    } else {
                        out.push(TargetConv {
                            id: c.id.clone(),
                            display_name: clamp_display_name(&c.display_name),
                        });
                    }
                }
            }
            (out, excl_cnt)
        }
        6 | 11 | 12 | 14 => {
            // direct friends & group chats (exclude filehelper, system helpers, official accounts)
            let mut out = Vec::new();
            let mut excl_cnt = 0usize;
            for c in all_convs {
                let is_friend = is_direct_friend(c);
                let is_group = is_group_chat(c);
                if !is_friend && !is_group {
                    continue;
                }
                if excluded.contains(&c.id) {
                    if is_friend {
                        excl_cnt += 1;
                    }
                } else {
                    out.push(TargetConv {
                        id: c.id.clone(),
                        display_name: clamp_display_name(&c.display_name),
                    });
                }
            }
            (out, excl_cnt)
        }
        _ => (Vec::new(), 0),
    }
}

fn clamp_utf16(s: &str, max_units: usize) -> String {
    let mut units = 0usize;
    let mut end_idx = 0usize;
    for (idx, ch) in s.char_indices() {
        let need = ch.len_utf16();
        if units + need > max_units {
            break;
        }
        units += need;
        end_idx = idx + ch.len_utf8();
    }
    s[..end_idx].to_string()
}

pub(crate) fn clamp_display_name(s: &str) -> String {
    clamp_utf16(s, 1024)
}

pub(crate) fn clamp_id(s: &str) -> String {
    clamp_utf16(s, 256)
}

pub(crate) fn clamp_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

pub(crate) fn valid_report_dt(off: FixedOffset, ts_ms: i64) -> Option<chrono::DateTime<FixedOffset>> {
    let dt = off.timestamp_millis_opt(ts_ms).single()?;
    if (1970..=9999).contains(&dt.year()) {
        Some(dt)
    } else {
        None
    }
}

fn update_aggregate(analysis_id: &str, f: impl FnOnce(&mut WatchAggregateAnalysisResponse)) {
    let mut guard = aggregate_jobs().lock().unwrap();
    if let Some(job) = guard.get_mut(analysis_id) {
        f(&mut job.snapshot);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_aggregate_job(
    analysis_id: &str,
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap: &std::path::Path,
    scope: i32,
    single_conv_id: &str,
    targets: &[TargetConv],
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
    canceled: Arc<AtomicBool>,
) {
    let mut per_conv: Vec<(TargetConv, Result<Vec<ParsedMessage>, String>)> =
        Vec::with_capacity(targets.len());
    let mut failed_total = 0u32;

    if canceled.load(Ordering::SeqCst) {
        update_aggregate(analysis_id, |s| {
            s.state = 4;
            s.report_json.clear();
        });
        return;
    }

    let shard_pool = MessageShardPool::open(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snap),
    );
    let read_mode = match scope {
        1 => MessageReadMode::PrivateAggregate,
        13 => MessageReadMode::AnnualAggregate,
        _ => MessageReadMode::Full,
    };

    for (idx, t) in targets.iter().enumerate() {
        if canceled.load(Ordering::SeqCst) {
            update_aggregate(analysis_id, |s| {
                s.state = 4;
                s.report_json.clear();
            });
            return;
        }
        let res = shard_pool
            .read_conversation_messages_with_mode(
                &t.id,
                &acc.subject_id,
                if scope == 13 { None } else { from_unix_ms },
                if scope == 13 { None } else { to_unix_ms },
                read_mode,
            )
            .map(|msgs| {
                if scope == 13 {
                    msgs
                } else if let Some(to) = to_unix_ms {
                    msgs.into_iter()
                        .filter(|m| m.sent_at_unix_ms < to)
                        .collect()
                } else {
                    msgs
                }
            })
            .map_err(|e| e.code);
        if res.is_err() {
            failed_total += 1;
        }
        per_conv.push((t.clone(), res));
        let done = (idx + 1) as u32;
        update_aggregate(analysis_id, |s| {
            s.conversations_done = done;
            s.conversations_failed = failed_total;
        });
    }

    if canceled.load(Ordering::SeqCst) {
        update_aggregate(analysis_id, |s| {
            s.state = 4;
            s.report_json.clear();
        });
        return;
    }

    let report_res: Result<Vec<u8>, &'static str> = match scope {
        1 => serialize_private_or_group_report(
            "private_chats",
            &per_conv,
            excluded_count,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
            &acc.subject_id,
        ),
        2 => serialize_private_or_group_report(
            "group_chat",
            &per_conv,
            excluded_count,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
            &acc.subject_id,
        ),
        3 => serialize_annual_report(
            acc,
            layout,
            snap,
            &per_conv,
            excluded_count,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
        ),
        4 => {
            let all_time_msgs = shard_pool
                .read_conversation_messages(single_conv_id, &acc.subject_id, None, None)
                .unwrap_or_default();
            serialize_dual_report(
                &per_conv,
                &all_time_msgs,
                from_unix_ms,
                to_unix_ms,
                utc_offset,
            )
        }
        5 => serialize_mentions_report(
            &per_conv,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
            &acc.subject_id,
            &acc.display_name,
        ),
        6 => serialize_footprint_report(
            &per_conv,
            excluded_count,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
            &acc.subject_id,
            &acc.display_name,
        ),
        7 => {
            let mut sender_names: HashMap<String, String> = HashMap::new();
            let contacts = read_contacts_all(
                layout,
                acc.database_key_hex.as_deref(),
                &acc.per_db_keys,
                Some(snap),
            )
            .unwrap_or_default();
            for c in contacts {
                let candidate = if !c.remark.trim().is_empty() {
                    c.remark.trim()
                } else if !c.nickname.trim().is_empty() {
                    c.nickname.trim()
                } else if !c.alias.trim().is_empty() {
                    c.alias.trim()
                } else {
                    c.display_name.trim()
                };
                if !candidate.is_empty() && candidate != c.username {
                    sender_names.insert(c.username, candidate.to_string());
                }
            }
            let room_names = read_chatroom_member_names(
                layout,
                acc.database_key_hex.as_deref(),
                &acc.per_db_keys,
                Some(snap),
                single_conv_id,
            );
            for (uid, nick) in room_names {
                let t = nick.trim();
                if !t.is_empty() && t != uid {
                    sender_names.insert(uid, t.to_string());
                }
            }
            serialize_group_annual_report(
                single_conv_id,
                &per_conv,
                from_unix_ms,
                to_unix_ms,
                utc_offset,
                &acc.subject_id,
                &acc.display_name,
                &sender_names,
            )
        }
        8 => serialize_groups_annual_report(
            &per_conv,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
            &acc.subject_id,
            &acc.display_name,
        ),
        9 => serialize_moments_report(
            acc,
            layout,
            snap,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
        ),
        10 => serialize_media_report(
            acc,
            layout,
            snap,
            &per_conv,
            excluded_count,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
        ),
        11 => serialize_ledger_report(
            &per_conv,
            excluded_count,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
        ),
        12 => serialize_worklife_report(
            acc,
            layout,
            snap,
            &per_conv,
            excluded_count,
            from_unix_ms,
            to_unix_ms,
            utc_offset,
        ),
        13 => serialize_chronicle_report(&per_conv, excluded_count, utc_offset),
        14 => {
            let self_ids = collect_self_ids(
                layout,
                acc.database_key_hex.as_deref(),
                &acc.per_db_keys,
                Some(snap),
                &acc.subject_id,
            );
            serialize_shares_report(
                &per_conv,
                &self_ids,
                excluded_count,
                from_unix_ms,
                to_unix_ms,
                utc_offset,
            )
        }
        15 => {
            let mut first_ever_map = HashMap::new();
            for t in targets {
                if let Ok(all_msgs) = shard_pool.read_conversation_messages_with_mode(
                    &t.id,
                    &acc.subject_id,
                    None,
                    None,
                    MessageReadMode::AnnualAggregate,
                ) {
                    if let Some(first_ms) = all_msgs
                        .iter()
                        .filter(|m| !m.is_system && m.sent_at_unix_ms > 0)
                        .map(|m| m.sent_at_unix_ms)
                        .min()
                    {
                        first_ever_map.insert(t.id.clone(), first_ms);
                    }
                }
            }
            serialize_circle_report(
                &per_conv,
                &first_ever_map,
                from_unix_ms,
                to_unix_ms,
                utc_offset,
            )
        }
        _ => Err("ANALYSIS_OPTIONS_INVALID"),
    };

    match report_res {
        Ok(bytes) => {
            update_aggregate(analysis_id, |s| {
                s.state = 2; // COMPLETED
                s.conversations_done = targets.len() as u32;
                s.conversations_failed = failed_total;
                s.report_json = bytes;
                s.error_code.clear();
            });
        }
        Err(code) => {
            update_aggregate(analysis_id, |s| {
                s.state = 3; // FAILED
                s.report_json.clear();
                s.error_code = code.to_string();
            });
        }
    }
}

pub(crate) fn fixed_offset(minutes: i32) -> FixedOffset {
    FixedOffset::east_opt(minutes * 60).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap())
}

fn local_jan1_ms(year: i32, offset_mins: i32) -> Option<i64> {
    let off = fixed_offset(offset_mins);
    off.with_ymd_and_hms(year, 1, 1, 0, 0, 0)
        .single()
        .map(|dt| dt.timestamp_millis())
}

pub(crate) fn detect_exact_year(
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    offset_mins: i32,
) -> Option<i32> {
    let (Some(f), Some(t)) = (from_unix_ms, to_unix_ms) else {
        return None;
    };
    let dt = fixed_offset(offset_mins).timestamp_millis_opt(f).single()?;
    let y = dt.year();
    if local_jan1_ms(y, offset_mins) == Some(f) && local_jan1_ms(y + 1, offset_mins) == Some(t) {
        Some(y)
    } else {
        None
    }
}

pub(crate) fn longest_consecutive_streak(dates: &BTreeSet<NaiveDate>) -> Option<(usize, String, String)> {
    if dates.is_empty() {
        return None;
    }
    let mut best_len = 0usize;
    let mut best_start = None;
    let mut best_end = None;

    let mut cur_len = 0usize;
    let mut cur_start = None;
    let mut prev: Option<NaiveDate> = None;

    for &d in dates {
        if let Some(p) = prev {
            if p + ChronoDuration::days(1) == d {
                cur_len += 1;
            } else {
                cur_len = 1;
                cur_start = Some(d);
            }
        } else {
            cur_len = 1;
            cur_start = Some(d);
        }
        if cur_len > best_len {
            best_len = cur_len;
            best_start = cur_start;
            best_end = Some(d);
        }
        prev = Some(d);
    }

    Some((
        best_len,
        best_start?.format("%Y-%m-%d").to_string(),
        best_end?.format("%Y-%m-%d").to_string(),
    ))
}

fn serialize_private_or_group_report(
    scope_name: &str,
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
    my_subject_id: &str,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let mut convs_analyzed = 0u64;
    let mut convs_with_msgs = 0u64;
    let mut convs_failed = 0u64;

    let mut total_messages = 0u64;
    let mut sent_messages = 0u64;
    let mut received_messages = 0u64;
    let mut unknown_messages = 0u64;
    let mut system_messages = 0u64;
    let mut first_ms: Option<i64> = None;
    let mut last_ms: Option<i64> = None;

    let mut cat_stats: BTreeMap<&'static str, (u64, u64, u64)> = BTreeMap::new();
    let mut hourly = [(0u64, 0u64, 0u64); 24];
    let mut weekday_hour = [[0u64; 24]; 7];
    let mut monthly: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut daily: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut active_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut day_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut top_convs: Vec<serde_json::Value> = Vec::new();
    let mut sender_counts: HashMap<String, (u64, bool)> = HashMap::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let non_sys: Vec<&ParsedMessage> = msgs.iter().filter(|m| !m.is_system).collect();
        let sys_cnt = msgs.len().saturating_sub(non_sys.len()) as u64;
        system_messages += sys_cnt;

        if non_sys.is_empty() && msgs.is_empty() {
            continue;
        }
        if !msgs.is_empty() {
            convs_with_msgs += 1;
        }

        let mut c_msgs = 0u64;
        let mut c_sent = 0u64;
        let mut c_recv = 0u64;
        let mut c_days: HashSet<NaiveDate> = HashSet::new();
        let mut c_first: Option<i64> = None;
        let mut c_last: Option<i64> = None;

        for m in msgs {
            if scope_name == "group_chat" && !m.is_system && !m.sender_id.is_empty() {
                let is_self = m.direction == 2 || m.sender_id == my_subject_id;
                let e = sender_counts.entry(m.sender_id.clone()).or_insert((0, is_self));
                e.0 += 1;
            }

            if m.is_system {
                continue;
            }

            total_messages += 1;
            c_msgs += 1;
            match m.direction {
                2 => {
                    sent_messages += 1;
                    c_sent += 1;
                }
                1 => {
                    received_messages += 1;
                    c_recv += 1;
                }
                _ => {
                    unknown_messages += 1;
                }
            }

            let ce = cat_stats.entry(m.aggregate_category).or_insert((0, 0, 0));
            ce.0 += 1;
            if m.direction == 2 {
                ce.1 += 1;
            } else if m.direction == 1 {
                ce.2 += 1;
            }

            if m.sent_at_unix_ms > 0 {
                first_ms = Some(first_ms.map_or(m.sent_at_unix_ms, |v| v.min(m.sent_at_unix_ms)));
                last_ms = Some(last_ms.map_or(m.sent_at_unix_ms, |v| v.max(m.sent_at_unix_ms)));
                c_first = Some(c_first.map_or(m.sent_at_unix_ms, |v| v.min(m.sent_at_unix_ms)));
                c_last = Some(c_last.map_or(m.sent_at_unix_ms, |v| v.max(m.sent_at_unix_ms)));

                if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                    let h = dt.hour() as usize;
                    let wd = dt.weekday().num_days_from_monday() as usize;
                    weekday_hour[wd][h] += 1;
                    let slot = &mut hourly[h];
                    match m.direction {
                        2 => slot.0 += 1,
                        1 => slot.1 += 1,
                        _ => slot.2 += 1,
                    }

                    let ym = dt.format("%Y-%m").to_string();
                    let me = monthly.entry(ym).or_insert((0, 0, 0));
                    match m.direction {
                        2 => me.0 += 1,
                        1 => me.1 += 1,
                        _ => me.2 += 1,
                    }

                    let date = dt.date_naive();
                    active_dates.insert(date);
                    c_days.insert(date);
                    let ds = date.format("%Y-%m-%d").to_string();
                    *day_totals.entry(ds.clone()).or_insert(0) += 1;
                    let de = daily.entry(ds).or_insert((0, 0, 0));
                    match m.direction {
                        2 => de.0 += 1,
                        1 => de.1 += 1,
                        _ => de.2 += 1,
                    }
                }
            }
        }

        if c_msgs > 0 && !conv.id.is_empty() {
            top_convs.push(serde_json::json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "messages": c_msgs,
                "sent": c_sent,
                "received": c_recv,
                "active_days": c_days.len() as u64,
                "first_message_unix_ms": c_first,
                "last_message_unix_ms": c_last,
            }));
        }
    }

    top_convs.sort_by(|a, b| {
        b["messages"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["messages"].as_u64().unwrap_or(0))
    });
    top_convs.truncate(MAX_RANKED_CONVERSATIONS);

    let distinct_senders = sender_counts.len() as u64;
    let mut top_senders: Vec<(String, u64, bool)> = sender_counts
        .into_iter()
        .map(|(id, (cnt, is_self))| (id, cnt, is_self))
        .collect();
    top_senders.sort_by(|a, b| b.1.cmp(&a.1));
    top_senders.truncate(MAX_RANKED_SENDERS);
    let top_senders_json: Vec<serde_json::Value> = top_senders
        .into_iter()
        .map(|(sender_id, messages, is_self)| {
            serde_json::json!({
                "sender_id": clamp_id(&sender_id),
                "messages": messages,
                "is_self": is_self,
            })
        })
        .collect();

    let (streak_days, streak_start, streak_end) = match longest_consecutive_streak(&active_dates) {
        Some((d, s, e)) => (d as u64, Some(s), Some(e)),
        None => (0, None, None),
    };

    let busiest_day = day_totals
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(date, messages)| serde_json::json!({ "date": date, "messages": messages }));

    let categories: Vec<serde_json::Value> = AGGREGATE_CATEGORY_IDS
        .iter()
        .map(|&cat| {
            let (m, s, r) = cat_stats.get(cat).copied().unwrap_or((0, 0, 0));
            serde_json::json!({ "category": cat, "messages": m, "sent": s, "received": r })
        })
        .collect();

    let hourly_json: Vec<serde_json::Value> = hourly
        .iter()
        .enumerate()
        .map(|(h, &(s, r, u))| serde_json::json!({ "hour": h, "sent": s, "received": r, "unknown": u }))
        .collect();

    let monthly_json: Vec<serde_json::Value> = monthly
        .into_iter()
        .map(|(month, (s, r, u))| serde_json::json!({ "month": month, "sent": s, "received": r, "unknown": u }))
        .collect();

    let daily_json: Vec<serde_json::Value> = daily
        .into_iter()
        .map(|(date, (s, r, u))| serde_json::json!({ "date": date, "sent": s, "received": r, "unknown": u }))
        .collect();

    let read_failure_reasons = if convs_failed > 0 {
        Some(vec![serde_json::json!({
            "code": "NATIVE_QUERY_SOURCE_UNAVAILABLE",
            "count": convs_failed,
        })])
    } else {
        None
    };

    let mut report = serde_json::json!({
        "algorithm_version": "alpha-aggregate-v1",
        "scope": scope_name,
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "conversations_analyzed": convs_analyzed,
        "conversations_with_messages": convs_with_msgs,
        "conversations_failed": convs_failed,
        "conversations_excluded": excluded_count as u64,
        "truncated": convs_failed > 0,
        "total_messages": total_messages,
        "sent_messages": sent_messages,
        "received_messages": received_messages,
        "unknown_direction_messages": unknown_messages,
        "system_messages": system_messages,
        "first_message_unix_ms": first_ms,
        "last_message_unix_ms": last_ms,
        "active_days": active_dates.len() as u64,
        "longest_streak_days": streak_days,
        "longest_streak_start": streak_start,
        "longest_streak_end": streak_end,
        "busiest_day": busiest_day,
        "categories": categories,
        "hourly": hourly_json,
        "weekday_hour_counts": weekday_hour,
        "monthly": monthly_json,
        "daily": daily_json,
        "top_conversations": top_convs,
        "top_senders": top_senders_json,
        "distinct_senders": distinct_senders,
    });
    if let Some(reasons) = read_failure_reasons {
        report["read_failure_reasons"] = serde_json::Value::Array(reasons);
    }

    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

#[derive(Default)]
pub(crate) struct ReplyAcc {
    pub(crate) count: u64,
    sum_ms: i128,
    pub(crate) fastest_ms: i64,
    pub(crate) slowest_ms: i64,
}

impl ReplyAcc {
    pub(crate) fn record(&mut self, delta: i64) {
        if !(0..=MAX_REPLY_WINDOW_MS).contains(&delta) {
            return;
        }
        if self.count == 0 {
            self.fastest_ms = delta;
            self.slowest_ms = delta;
        } else {
            self.fastest_ms = self.fastest_ms.min(delta);
            self.slowest_ms = self.slowest_ms.max(delta);
        }
        self.count += 1;
        self.sum_ms += delta as i128;
    }

    pub(crate) fn avg_f64(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            (self.sum_ms as f64 / self.count as f64).clamp(self.fastest_ms as f64, self.slowest_ms as f64)
        }
    }

    pub(crate) fn avg_u64(&self) -> u64 {
        if self.count == 0 {
            0
        } else {
            ((self.sum_ms as f64 / self.count as f64).round() as i64)
                .clamp(self.fastest_ms, self.slowest_ms) as u64
        }
    }
}

pub(crate) fn is_night_hour(hour: u32) -> bool {
    hour >= 22 || hour < 5
}

pub(crate) fn extract_phrases(texts: &[&str], limit: usize) -> Vec<(String, u64)> {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for raw in texts {
        let trimmed = raw.trim();
        let char_len = trimmed.chars().count();
        if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with('<') || char_len < 2 {
            continue;
        }
        let candidate = clamp_chars(trimmed, 200);
        *counts.entry(candidate).or_insert(0) += 1;
    }
    let mut vec: Vec<(String, u64)> = counts.into_iter().filter(|(_, c)| *c >= 2).collect();
    vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    vec.truncate(limit);
    vec
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn serialize_annual_report(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap: &std::path::Path,
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let year = detect_exact_year(from_unix_ms, to_unix_ms, utc_offset);
    let all_time = from_unix_ms.is_none() && to_unix_ms.is_none();

    let mut convs_analyzed = 0u64;
    let mut convs_with_msgs = 0u64;
    let mut convs_failed = 0u64;

    let mut total_messages = 0u64;
    let mut sent_messages = 0u64;
    let mut received_messages = 0u64;
    let mut unknown_messages = 0u64;
    let mut active_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut first_ms: Option<i64> = None;
    let mut last_ms: Option<i64> = None;
    let mut cat_counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut weekday_hour = [[0u64; 24]; 7];

    // period -> (total, HashMap<conv_id, (name, count)>)
    let mut period_stats: BTreeMap<String, (u64, HashMap<String, (String, u64)>)> =
        BTreeMap::new();
    let mut friend_totals: Vec<(String, String, u64, u64, u64)> = Vec::new();
    let mut night_by_friend: HashMap<String, (String, u64)> = HashMap::new();
    let mut total_night_messages = 0u64;

    let mut starts_mine = 0u64;
    let mut starts_peer = 0u64;
    let mut best_initiated: Option<(String, String, u64, u64)> = None;

    let mut reply_mine = ReplyAcc::default();
    let mut reply_peer = ReplyAcc::default();
    let mut friend_reply_pairs: Vec<(String, String, f64, u64)> = Vec::new();
    let mut friend_streaks: Vec<(String, String, usize, String, String)> = Vec::new();

    let mut day_totals: BTreeMap<String, (u64, HashMap<String, (String, u64)>)> = BTreeMap::new();
    let mut all_texts: Vec<String> = Vec::new();
    let mut per_friend_daily: Vec<(String, String, BTreeMap<NaiveDate, u64>)> = Vec::new();

    let self_ids = collect_self_ids(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snap),
        &acc.subject_id,
    );
    let mut media_images = 0u64;
    let mut media_voices = 0u64;
    let mut media_videos = 0u64;
    let mut media_emojis = 0u64;
    let mut media_calls = 0u64;
    let mut media_voice_duration_ms = 0u64;
    let mut emoji_md5_counts: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut emoji_hints: HashMap<String, EmojiResolveHint> = HashMap::new();
    let mut emoji_by_friend: HashMap<String, (String, u64)> = HashMap::new();

    let mut shares_links = 0u64;
    let mut shares_mini = 0u64;
    let mut shares_locs = 0u64;
    let mut shares_pats_sent = 0u64;
    let mut shares_pats_recv = 0u64;
    let mut shares_domains: HashMap<String, (String, u64)> = HashMap::new();
    let mut shares_apps: HashMap<String, u64> = HashMap::new();
    let mut shares_places: HashMap<String, u64> = HashMap::new();
    let mut pat_by_friend: HashMap<String, (String, u64)> = HashMap::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let non_sys: Vec<&ParsedMessage> = msgs.iter().filter(|m| !m.is_system).collect();
        if non_sys.is_empty() {
            continue;
        }
        convs_with_msgs += 1;

        let mut f_total = 0u64;
        let mut f_sent = 0u64;
        let mut f_recv = 0u64;
        let mut f_dates: BTreeSet<NaiveDate> = BTreeSet::new();
        let mut f_day_counts: BTreeMap<NaiveDate, u64> = BTreeMap::new();
        let mut f_starts_mine = 0u64;
        let mut f_starts_peer = 0u64;
        let mut f_reply_acc = ReplyAcc::default();
        let mut prev_msg_ts: Option<i64> = None;
        let mut prev_dir: Option<i32> = None;

        for m in non_sys {
            total_messages += 1;
            f_total += 1;
            match m.direction {
                2 => {
                    sent_messages += 1;
                    f_sent += 1;
                }
                1 => {
                    received_messages += 1;
                    f_recv += 1;
                }
                _ => {
                    unknown_messages += 1;
                }
            }
            *cat_counts.entry(m.aggregate_category).or_insert(0) += 1;
            if m.export_kind == "text" && !m.text.is_empty() {
                all_texts.push(m.text.clone());
            }
            match m.aggregate_category {
                "image" => media_images += 1,
                "voice" => {
                    media_voices += 1;
                    media_voice_duration_ms =
                        media_voice_duration_ms.saturating_add(m.voice_duration_ms.unwrap_or(0));
                }
                "video" => media_videos += 1,
                "emoji" => {
                    media_emojis += 1;
                    let ee = emoji_by_friend
                        .entry(conv.id.clone())
                        .or_insert_with(|| (conv.display_name.clone(), 0));
                    ee.1 += 1;
                    if let Some(md5) = m.media_md5s.first() {
                        let key = md5.to_ascii_lowercase();
                        let mc = emoji_md5_counts.entry(key.clone()).or_insert((0, 0, 0));
                        mc.0 += 1;
                        if m.direction == 2 {
                            mc.1 += 1;
                        } else {
                            mc.2 += 1;
                        }
                        let hint = emoji_hints.entry(key).or_default();
                        for alt in m.media_md5s.iter().skip(1) {
                            hint.push_alt_md5(alt);
                        }
                        hint.push_conv_md5(md5_hex(&conv.id));
                        if hint.needs_xml_meta() {
                            hint.merge_xml_meta(&extract_emoji_xml_meta(&m.raw_content));
                        }
                    }
                }
                "call" => media_calls += 1,
                "link" => {
                    shares_links += 1;
                    if let Some(url) = extract_xml_text(&m.raw_content, "url") {
                        if let Some(domain) = extract_domain(&url) {
                            let platform = classify_platform(&domain).to_string();
                            let de = shares_domains
                                .entry(domain)
                                .or_insert_with(|| (platform, 0));
                            de.1 += 1;
                        }
                    }
                }
                "mini_program" => {
                    shares_mini += 1;
                    let app_name = extract_xml_text(&m.raw_content, "sourcedisplayname")
                        .or_else(|| extract_xml_text(&m.raw_content, "title"))
                        .unwrap_or_default();
                    let t = app_name.trim();
                    if !t.is_empty() {
                        *shares_apps.entry(clamp_chars(t, 100)).or_insert(0) += 1;
                    }
                }
                "location" => {
                    shares_locs += 1;
                    let label = extract_xml_attr(&m.raw_content, "location", "poiname")
                        .or_else(|| extract_xml_attr(&m.raw_content, "location", "label"))
                        .or_else(|| extract_xml_attr(&m.raw_content, "location", "city"))
                        .unwrap_or_default();
                    let t = label.trim();
                    if !t.is_empty() {
                        *shares_places.entry(clamp_chars(t, 140)).or_insert(0) += 1;
                    }
                }
                "pat" => {
                    for pat_is_mine in
                        extract_pat_events(&m.raw_content, &m.text, m.direction, &self_ids)
                    {
                        if pat_is_mine {
                            shares_pats_sent += 1;
                        } else {
                            shares_pats_recv += 1;
                        }
                        let pe = pat_by_friend
                            .entry(conv.id.clone())
                            .or_insert_with(|| (conv.display_name.clone(), 0));
                        pe.1 += 1;
                    }
                }
                _ => {}
            }

            if m.sent_at_unix_ms > 0 {
                first_ms = Some(first_ms.map_or(m.sent_at_unix_ms, |v| v.min(m.sent_at_unix_ms)));
                last_ms = Some(last_ms.map_or(m.sent_at_unix_ms, |v| v.max(m.sent_at_unix_ms)));

                // Session initiative
                let is_new_session = match prev_msg_ts {
                    None => true,
                    Some(p) => m.sent_at_unix_ms - p > ANNUAL_SESSION_GAP_MS,
                };
                if is_new_session {
                    if m.direction == 2 {
                        starts_mine += 1;
                        f_starts_mine += 1;
                    } else if m.direction == 1 {
                        starts_peer += 1;
                        f_starts_peer += 1;
                    }
                }
                if let (Some(p_ts), Some(p_d)) = (prev_msg_ts, prev_dir) {
                    let delta = m.sent_at_unix_ms - p_ts;
                    if p_d == 1 && m.direction == 2 {
                        reply_mine.record(delta);
                        f_reply_acc.record(delta);
                    } else if p_d == 2 && m.direction == 1 {
                        reply_peer.record(delta);
                        f_reply_acc.record(delta);
                    }
                }
                prev_msg_ts = Some(m.sent_at_unix_ms);
                prev_dir = Some(m.direction);

                if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                    let h = dt.hour();
                    let wd = dt.weekday().num_days_from_monday() as usize;
                    weekday_hour[wd][h as usize] += 1;
                    if is_night_hour(h) {
                        total_night_messages += 1;
                        let ne = night_by_friend
                            .entry(conv.id.clone())
                            .or_insert_with(|| (conv.display_name.clone(), 0));
                        ne.1 += 1;
                    }

                    let period_key = if all_time {
                        dt.format("%Y").to_string()
                    } else {
                        dt.format("%Y-%m").to_string()
                    };
                    let p_entry = period_stats
                        .entry(period_key)
                        .or_insert_with(|| (0, HashMap::new()));
                    p_entry.0 += 1;
                    let fc = p_entry
                        .1
                        .entry(conv.id.clone())
                        .or_insert_with(|| (conv.display_name.clone(), 0));
                    fc.1 += 1;

                    let d = dt.date_naive();
                    active_dates.insert(d);
                    f_dates.insert(d);
                    *f_day_counts.entry(d).or_insert(0) += 1;

                    let ds = d.format("%Y-%m-%d").to_string();
                    let de = day_totals.entry(ds).or_insert_with(|| (0, HashMap::new()));
                    de.0 += 1;
                    let df = de
                        .1
                        .entry(conv.id.clone())
                        .or_insert_with(|| (conv.display_name.clone(), 0));
                    df.1 += 1;
                }
            }
        }

        if f_total > 0 {
            friend_totals.push((
                conv.id.clone(),
                conv.display_name.clone(),
                f_total,
                f_sent,
                f_recv,
            ));
            per_friend_daily.push((conv.id.clone(), conv.display_name.clone(), f_day_counts));
            if f_starts_mine > 0 {
                let take = best_initiated.as_ref().map_or(true, |b| {
                    (f_starts_mine, f_starts_peer) > (b.2, b.3)
                });
                if take {
                    best_initiated = Some((
                        conv.id.clone(),
                        conv.display_name.clone(),
                        f_starts_mine,
                        f_starts_peer,
                    ));
                }
            }
            if f_reply_acc.count >= 10 {
                friend_reply_pairs.push((
                    conv.id.clone(),
                    conv.display_name.clone(),
                    f_reply_acc.avg_f64(),
                    f_reply_acc.count,
                ));
            }
            if let Some((days, sd, ed)) = longest_consecutive_streak(&f_dates) {
                friend_streaks.push((conv.id.clone(), conv.display_name.clone(), days, sd, ed));
            }
        }
    }

    let friends_count = friend_totals.len() as u64;
    friend_totals.sort_by(|a, b| b.2.cmp(&a.2));
    let top_friends_json: Vec<serde_json::Value> = friend_totals
        .iter()
        .take(MAX_TOP_FRIENDS)
        .map(|(cid, name, m, s, r)| {
            serde_json::json!({
                "conversation_id": clamp_id(cid),
                "display_name": name,
                "messages": m,
                "sent": s,
                "received": r,
            })
        })
        .collect();

    // Build expected period axis
    let period_keys: Vec<String> = if let Some(y) = year {
        (1..=12).map(|m| format!("{y:04}-{m:02}")).collect()
    } else if all_time {
        if let (Some(&min_d), Some(&max_d)) = (active_dates.first(), active_dates.last()) {
            (min_d.year()..=max_d.year())
                .map(|y| format!("{y:04}"))
                .collect()
        } else {
            Vec::new()
        }
    } else if let (Some(f), Some(t)) = (from_unix_ms, to_unix_ms) {
        let mut keys = Vec::new();
        if let (Some(dt_f), Some(dt_t)) = (
            off.timestamp_millis_opt(f).single(),
            off.timestamp_millis_opt(t - 1).single(),
        ) {
            let mut y = dt_f.year();
            let mut m = dt_f.month();
            let end_ym = (dt_t.year(), dt_t.month());
            while (y, m) <= end_ym && keys.len() < 120 {
                keys.push(format!("{y:04}-{m:02}"));
                if m == 12 {
                    y += 1;
                    m = 1;
                } else {
                    m += 1;
                }
            }
        }
        keys
    } else {
        period_stats.keys().cloned().collect()
    };

    let monthly_companions: Vec<serde_json::Value> = period_keys
        .into_iter()
        .map(|period| {
            if let Some((period_messages, by_friend)) = period_stats.get(&period) {
                if *period_messages > 0 {
                    if let Some((cid, (dname, f_msgs))) =
                        by_friend.iter().max_by_key(|(_, (_, cnt))| *cnt)
                    {
                        return serde_json::json!({
                            "period": period,
                            "period_messages": period_messages,
                            "conversation_id": clamp_id(cid),
                            "display_name": dname,
                            "messages": f_msgs,
                        });
                    }
                }
            }
            serde_json::json!({
                "period": period,
                "period_messages": 0,
                "conversation_id": null,
                "display_name": null,
                "messages": null,
            })
        })
        .collect();

    let heatmap_peak = find_heatmap_peak(&weekday_hour);
    let night_companion = if total_night_messages == 0 {
        None
    } else {
        night_by_friend
            .into_iter()
            .max_by_key(|(_, (_, cnt))| *cnt)
            .map(|(cid, (name, n_cnt))| {
                let share = (n_cnt as f64 / total_night_messages as f64).clamp(0.0, 1.0);
                serde_json::json!({
                    "conversation_id": clamp_id(&cid),
                    "display_name": name,
                    "night_messages": n_cnt,
                    "total_night_messages": total_night_messages,
                    "share": share,
                })
            })
    };
    let night_share_of_all = if total_messages == 0 {
        None
    } else {
        Some((total_night_messages as f64 / total_messages as f64).clamp(0.0, 1.0))
    };

    let initiative_total = starts_mine + starts_peer;
    let initiative_rate_mine = if initiative_total == 0 {
        None
    } else {
        Some((starts_mine as f64 / initiative_total as f64).clamp(0.0, 1.0))
    };
    let top_initiated = if initiative_total == 0 {
        None
    } else {
        best_initiated.map(|(cid, name, sm, sp)| {
            serde_json::json!({
                "conversation_id": clamp_id(&cid),
                "display_name": name,
                "starts_mine": sm,
                "starts_peer": sp,
            })
        })
    };

    let fastest_friend = friend_reply_pairs
        .into_iter()
        .min_by(|a, b| a.2.total_cmp(&b.2))
        .map(|(cid, name, avg, replies)| {
            serde_json::json!({
                "conversation_id": clamp_id(&cid),
                "display_name": name,
                "average_ms": avg,
                "replies": replies,
            })
        });

    let balanced_friend = friend_totals
        .iter()
        .filter(|f| f.3 > 0 && f.4 > 0)
        .max_by(|a, b| {
            let bal_a = a.3.min(a.4) as f64 / a.3.max(a.4) as f64;
            let bal_b = b.3.min(b.4) as f64 / b.3.max(b.4) as f64;
            bal_a.total_cmp(&bal_b).then_with(|| a.2.cmp(&b.2))
        })
        .map(|(cid, name, _, sent, received)| {
            let bal = (*sent.min(received) as f64 / *sent.max(received) as f64).clamp(0.0, 1.0);
            serde_json::json!({
                "conversation_id": clamp_id(cid),
                "display_name": name,
                "sent": sent,
                "received": received,
                "balance": bal,
            })
        });

    let streak = friend_streaks
        .into_iter()
        .max_by_key(|s| s.2)
        .map(|(cid, name, days, sd, ed)| {
            serde_json::json!({
                "conversation_id": clamp_id(&cid),
                "display_name": name,
                "days": days,
                "start_date": sd,
                "end_date": ed,
            })
        });

    let account_streak = longest_consecutive_streak(&active_dates).map(|(days, sd, ed)| {
        serde_json::json!({
            "days": days,
            "start_date": sd,
            "end_date": ed,
        })
    });

    let busiest_day = day_totals
        .into_iter()
        .max_by_key(|(_, (cnt, _))| *cnt)
        .map(|(date, (messages, by_f))| {
            let top_friend = by_f
                .into_iter()
                .max_by_key(|(_, (_, cnt))| *cnt)
                .map(|(cid, (name, m))| {
                    serde_json::json!({
                        "conversation_id": clamp_id(&cid),
                        "display_name": name,
                        "messages": m,
                    })
                });
            serde_json::json!({
                "date": date,
                "messages": messages,
                "top_friend": top_friend,
            })
        });

    let fading_friend = compute_fading_friend(&active_dates, &per_friend_daily);

    let text_refs: Vec<&str> = all_texts.iter().map(|s| s.as_str()).collect();
    let phrases: Vec<serde_json::Value> = extract_phrases(&text_refs, MAX_ANNUAL_PHRASES)
        .into_iter()
        .map(|(text, count)| serde_json::json!({ "text": text, "count": count }))
        .collect();

    let moments = read_sns_annual_stats(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snap),
        &acc.subject_id,
        from_unix_ms,
        to_unix_ms,
    )
    .map(|sns| {
        let post_types: Vec<serde_json::Value> = sns
            .post_types
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .map(|(ct, count)| serde_json::json!({ "content_type": ct, "count": count }))
            .collect();
        let top_likers: Vec<serde_json::Value> = sns
            .top_likers
            .into_iter()
            .filter(|(u, c)| !u.is_empty() && *c > 0)
            .take(10)
            .map(|(username, count)| serde_json::json!({ "username": clamp_id(&username), "count": count }))
            .collect();
        let top_liked_authors: Vec<serde_json::Value> = sns
            .top_liked_authors
            .into_iter()
            .filter(|(u, c)| !u.is_empty() && *c > 0)
            .take(10)
            .map(|(username, count)| serde_json::json!({ "username": clamp_id(&username), "count": count }))
            .collect();
        serde_json::json!({
            "status": "ok",
            "available": true,
            "posts": sns.posts,
            "post_types": post_types,
            "likes_received": sns.likes_received,
            "top_likers": top_likers,
            "likes_given": sns.likes_given,
            "top_liked_authors": top_liked_authors,
        })
    });

    let distinct_emojis = emoji_md5_counts.len() as u64;
    let mut top_emo_vec: Vec<(String, u64, u64, u64)> = emoji_md5_counts
        .into_iter()
        .map(|(k, (t, s, r))| (k, t, s, r))
        .collect();
    top_emo_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_emo_vec.truncate(4);
    let mut emo_resolver = if top_emo_vec.is_empty() {
        None
    } else {
        Some(EmoticonPreviewResolver::new(acc, layout, Some(snap)))
    };
    let top_emojis_summary: Vec<serde_json::Value> = top_emo_vec
        .into_iter()
        .map(|(md5, count, sent, received)| {
            let preview = emo_resolver
                .as_mut()
                .and_then(|r| r.load_preview_data_uri_with_hint(&md5, emoji_hints.get(&md5)));
            serde_json::json!({
                "md5": clamp_chars(&md5, 64),
                "count": count,
                "sent": sent,
                "received": received,
                "preview_data_uri": preview,
            })
        })
        .collect();
    let top_emoji_friend = emoji_by_friend
        .into_iter()
        .max_by(|a, b| a.1 .1.cmp(&b.1 .1).then_with(|| b.0.cmp(&a.0)))
        .map(|(cid, (name, count))| {
            serde_json::json!({
                "conversation_id": clamp_id(&cid),
                "display_name": name,
                "count": count,
            })
        });
    let total_media = media_images + media_voices + media_videos + media_emojis + media_calls;
    let media_summary = serde_json::json!({
        "total_media": total_media,
        "images": media_images,
        "voices": media_voices,
        "videos": media_videos,
        "emojis": media_emojis,
        "calls": media_calls,
        "voice_duration_ms": media_voice_duration_ms,
        "distinct_emojis": distinct_emojis,
        "top_emojis": top_emojis_summary,
        "top_emoji_friend": top_emoji_friend,
    });

    let mut dom_rows: Vec<(String, String, u64)> = shares_domains
        .into_iter()
        .map(|(d, (p, c))| (p, d, c))
        .collect();
    dom_rows.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
    dom_rows.truncate(4);
    let top_platforms_summary: Vec<serde_json::Value> = dom_rows
        .into_iter()
        .map(|(platform, domain, count)| {
            serde_json::json!({ "platform": platform, "domain": domain, "count": count })
        })
        .collect();
    let mut app_rows: Vec<(String, u64)> = shares_apps.into_iter().collect();
    app_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    app_rows.truncate(3);
    let top_apps_summary: Vec<serde_json::Value> = app_rows
        .into_iter()
        .map(|(name, count)| serde_json::json!({ "name": name, "count": count }))
        .collect();
    let distinct_places = shares_places.len() as u64;
    let mut place_rows: Vec<(String, u64)> = shares_places.into_iter().collect();
    place_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    place_rows.truncate(3);
    let top_places_summary: Vec<serde_json::Value> = place_rows
        .into_iter()
        .map(|(label, count)| serde_json::json!({ "label": label, "count": count }))
        .collect();
    let top_pat_friend = pat_by_friend
        .into_iter()
        .max_by(|a, b| a.1 .1.cmp(&b.1 .1).then_with(|| b.0.cmp(&a.0)))
        .map(|(cid, (name, count))| {
            serde_json::json!({
                "conversation_id": clamp_id(&cid),
                "display_name": name,
                "count": count,
            })
        });
    let shares_pats_total = shares_pats_sent + shares_pats_recv;
    let shares_summary = serde_json::json!({
        "total_shares": shares_links + shares_mini + shares_locs + shares_pats_total,
        "links_count": shares_links,
        "mini_programs_count": shares_mini,
        "locations_count": shares_locs,
        "pats_count": shares_pats_total,
        "pats_sent": shares_pats_sent,
        "pats_received": shares_pats_recv,
        "distinct_places": distinct_places,
        "top_platforms": top_platforms_summary,
        "top_apps": top_apps_summary,
        "top_places": top_places_summary,
        "top_pat_friend": top_pat_friend,
    });

    let overview_cats: Vec<serde_json::Value> = AGGREGATE_CATEGORY_IDS
        .iter()
        .map(|&cat| serde_json::json!({ "category": cat, "messages": cat_counts.get(cat).copied().unwrap_or(0) }))
        .collect();

    let report = serde_json::json!({
        "algorithm_version": "alpha-annual-v2",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "conversations_analyzed": convs_analyzed,
        "conversations_with_messages": convs_with_msgs,
        "conversations_failed": convs_failed,
        "conversations_excluded": excluded_count as u64,
        "truncated": convs_failed > 0,
        "overview": {
            "total_messages": total_messages,
            "sent_messages": sent_messages,
            "received_messages": received_messages,
            "unknown_direction_messages": unknown_messages,
            "friends": friends_count,
            "active_days": active_dates.len() as u64,
            "first_message_unix_ms": first_ms,
            "last_message_unix_ms": last_ms,
            "categories": overview_cats,
        },
        "top_friends": top_friends_json,
        "monthly_companions": monthly_companions,
        "heatmap": {
            "weekday_hour_counts": weekday_hour,
            "peak": heatmap_peak,
        },
        "night_companion": night_companion,
        "night_share_of_all": night_share_of_all,
        "initiative": {
            "starts_mine": starts_mine,
            "starts_peer": starts_peer,
            "rate_mine": initiative_rate_mine,
            "top_initiated": top_initiated,
        },
        "response": {
            "mine": reply_acc_to_annual_json(&reply_mine),
            "peer": reply_acc_to_annual_json(&reply_peer),
            "fastest_friend": fastest_friend,
        },
        "balanced_friend": balanced_friend,
        "streak": streak,
        "account_streak": account_streak,
        "busiest_day": busiest_day,
        "fading_friend": fading_friend,
        "phrases": phrases,
        "moments": moments,
        "media_summary": media_summary,
        "shares_summary": shares_summary,
    });

    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

fn reply_acc_to_annual_json(acc: &ReplyAcc) -> serde_json::Value {
    if acc.count == 0 {
        serde_json::Value::Null
    } else {
        serde_json::json!({
            "count": acc.count,
            "average_ms": acc.avg_f64(),
            "fastest_ms": acc.fastest_ms,
        })
    }
}

pub(crate) fn find_heatmap_peak(grid: &[[u64; 24]; 7]) -> Option<serde_json::Value> {
    let mut best: Option<(usize, usize, u64)> = None;
    for (wd, row) in grid.iter().enumerate() {
        for (h, &val) in row.iter().enumerate() {
            if val > 0 && best.map_or(true, |b| val > b.2) {
                best = Some((wd, h, val));
            }
        }
    }
    best.map(|(weekday, hour, messages)| {
        serde_json::json!({
            "weekday": weekday,
            "hour": hour,
            "messages": messages,
        })
    })
}

fn compute_fading_friend(
    active_dates: &BTreeSet<NaiveDate>,
    per_friend_daily: &[(String, String, BTreeMap<NaiveDate, u64>)],
) -> Option<serde_json::Value> {
    let (Some(&first_d), Some(&last_d)) = (active_dates.first(), active_dates.last()) else {
        return None;
    };
    let span_days = (last_d - first_d).num_days();
    if span_days < 2 {
        return None;
    }
    let early_end = first_d + ChronoDuration::days(span_days / 2);
    let late_start = early_end + ChronoDuration::days(1);
    if late_start > last_d {
        return None;
    }

    let early_start_s = first_d.format("%Y-%m-%d").to_string();
    let early_end_s = early_end.format("%Y-%m-%d").to_string();
    let late_start_s = late_start.format("%Y-%m-%d").to_string();
    let late_end_s = last_d.format("%Y-%m-%d").to_string();

    let mut best: Option<(String, String, u64, u64, u64)> = None;
    for (cid, name, map) in per_friend_daily {
        let mut early = 0u64;
        let mut late = 0u64;
        for (&d, &cnt) in map {
            if d <= early_end {
                early += cnt;
            } else {
                late += cnt;
            }
        }
        if early >= 5 && early > late {
            let drop = early - late;
            if best.as_ref().map_or(true, |b| drop > b.4) {
                best = Some((cid.clone(), name.clone(), early, late, drop));
            }
        }
    }

    best.map(|(cid, name, early_messages, late_messages, _)| {
        serde_json::json!({
            "conversation_id": clamp_id(&cid),
            "display_name": name,
            "early_messages": early_messages,
            "late_messages": late_messages,
            "early_start": early_start_s,
            "early_end": early_end_s,
            "late_start": late_start_s,
            "late_end": late_end_s,
        })
    })
}

fn build_first_chat(msgs: &[ParsedMessage], off: FixedOffset) -> Option<serde_json::Value> {
    let eligible: Vec<&ParsedMessage> = msgs
        .iter()
        .filter(|m| m.direction <= 2 && m.sent_at_unix_ms > 0)
        .take(3)
        .collect();
    let first = *eligible.first()?;
    let dt = valid_report_dt(off, first.sent_at_unix_ms)?;
    let rows: Vec<serde_json::Value> = eligible
        .into_iter()
        .map(|m| {
            let text = if m.text.is_empty() {
                format!("[{}]", m.export_kind)
            } else {
                clamp_chars(&m.text, 500)
            };
            serde_json::json!({
                "direction": m.direction.clamp(0, 2),
                "sent_at_unix_ms": m.sent_at_unix_ms,
                "text": text,
            })
        })
        .collect();
    Some(serde_json::json!({
        "date": dt.format("%Y-%m-%d").to_string(),
        "sent_at_unix_ms": first.sent_at_unix_ms,
        "messages": rows,
    }))
}

fn serialize_dual_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    all_time_msgs: &[ParsedMessage],
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let year = detect_exact_year(from_unix_ms, to_unix_ms, utc_offset);
    let all_time = from_unix_ms.is_none() && to_unix_ms.is_none();

    let (conv, res) = per_conv
        .first()
        .ok_or("ANALYSIS_OPTIONS_INVALID")?;
    let msgs = res.as_ref().map_err(|_| "NATIVE_QUERY_SOURCE_UNAVAILABLE")?;

    let first_chat = build_first_chat(all_time_msgs, off);
    let range_first_chat = if year.is_some() {
        build_first_chat(msgs, off)
    } else {
        None
    };

    let mut total = 0u64;
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut unknown = 0u64;
    let mut words_mine = 0u64;
    let mut words_peer = 0u64;
    let mut text_mine = 0u64;
    let mut text_peer = 0u64;
    let mut images = 0u64;
    let mut voices = 0u64;
    let mut videos = 0u64;
    let mut emojis = 0u64;
    let mut night_messages = 0u64;
    let mut first_ms: Option<i64> = None;
    let mut last_ms: Option<i64> = None;

    let mut cat_stats: BTreeMap<&'static str, (u64, u64, u64)> = BTreeMap::new();
    let mut weekday_hour = [[0u64; 24]; 7];
    let mut monthly: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut active_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut day_totals: BTreeMap<String, u64> = BTreeMap::new();

    let mut starts_mine = 0u64;
    let mut starts_peer = 0u64;
    let mut reply_mine = ReplyAcc::default();
    let mut reply_peer = ReplyAcc::default();
    let mut prev_ts: Option<i64> = None;
    let mut prev_dir: Option<i32> = None;

    let mut phrase_counts: HashMap<String, (u64, u64)> = HashMap::new();

    for m in msgs {
        if m.is_system {
            continue;
        }
        total += 1;
        match m.direction {
            2 => sent += 1,
            1 => received += 1,
            _ => unknown += 1,
        }
        let ce = cat_stats.entry(m.aggregate_category).or_insert((0, 0, 0));
        ce.0 += 1;
        if m.direction == 2 {
            ce.1 += 1;
        } else if m.direction == 1 {
            ce.2 += 1;
        }

        match m.export_kind {
            "text" => {
                let chars = m.text.trim().chars().count() as u64;
                if m.direction == 2 {
                    text_mine += 1;
                    words_mine += chars;
                } else if m.direction == 1 {
                    text_peer += 1;
                    words_peer += chars;
                }
                let trimmed = m.text.trim();
                if !trimmed.is_empty()
                    && !trimmed.starts_with('[')
                    && !trimmed.starts_with('<')
                    && trimmed.chars().count() >= 2
                {
                    let key = clamp_chars(trimmed, 200);
                    let e = phrase_counts.entry(key).or_insert((0, 0));
                    if m.direction == 2 {
                        e.0 += 1;
                    } else if m.direction == 1 {
                        e.1 += 1;
                    }
                }
            }
            "image" => images += 1,
            "voice" => voices += 1,
            "video" => videos += 1,
            "emoji" => emojis += 1,
            _ => {}
        }

        if m.sent_at_unix_ms > 0 {
            first_ms = Some(first_ms.map_or(m.sent_at_unix_ms, |v| v.min(m.sent_at_unix_ms)));
            last_ms = Some(last_ms.map_or(m.sent_at_unix_ms, |v| v.max(m.sent_at_unix_ms)));

            let is_new = prev_ts.map_or(true, |p| m.sent_at_unix_ms - p > ANNUAL_SESSION_GAP_MS);
            if is_new {
                if m.direction == 2 {
                    starts_mine += 1;
                } else if m.direction == 1 {
                    starts_peer += 1;
                }
            }
            if let (Some(p_ts), Some(p_d)) = (prev_ts, prev_dir) {
                let delta = m.sent_at_unix_ms - p_ts;
                if p_d == 1 && m.direction == 2 {
                    reply_mine.record(delta);
                } else if p_d == 2 && m.direction == 1 {
                    reply_peer.record(delta);
                }
            }
            prev_ts = Some(m.sent_at_unix_ms);
            prev_dir = Some(m.direction);

            if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                let h = dt.hour();
                let wd = dt.weekday().num_days_from_monday() as usize;
                weekday_hour[wd][h as usize] += 1;
                if is_night_hour(h) {
                    night_messages += 1;
                }
                let ym = dt.format("%Y-%m").to_string();
                let me = monthly.entry(ym).or_insert((0, 0, 0));
                match m.direction {
                    2 => me.0 += 1,
                    1 => me.1 += 1,
                    _ => me.2 += 1,
                }
                let d = dt.date_naive();
                active_dates.insert(d);
                let ds = d.format("%Y-%m-%d").to_string();
                *day_totals.entry(ds).or_insert(0) += 1;
            }
        }
    }

    let heatmap_peak = find_heatmap_peak(&weekday_hour);

    let month_keys: Vec<String> = if let Some(y) = year {
        (1..=12).map(|m| format!("{y:04}-{m:02}")).collect()
    } else if let (Some(&min_d), Some(&max_d)) = (active_dates.first(), active_dates.last()) {
        let mut keys = Vec::new();
        let mut y = min_d.year();
        let mut m = min_d.month();
        let end_ym = (max_d.year(), max_d.month());
        while (y, m) <= end_ym && keys.len() < 240 {
            keys.push(format!("{y:04}-{m:02}"));
            if m == 12 {
                y += 1;
                m = 1;
            } else {
                m += 1;
            }
        }
        keys
    } else {
        Vec::new()
    };

    let monthly_json: Vec<serde_json::Value> = month_keys
        .into_iter()
        .map(|month| {
            let (s, r, u) = monthly.get(&month).copied().unwrap_or((0, 0, 0));
            serde_json::json!({ "month": month, "sent": s, "received": r, "unknown": u })
        })
        .collect();

    let init_total = starts_mine + starts_peer;
    let init_rate = if init_total == 0 {
        None
    } else {
        Some((starts_mine as f64 / init_total as f64).clamp(0.0, 1.0))
    };

    let streak = longest_consecutive_streak(&active_dates).map(|(days, sd, ed)| {
        serde_json::json!({
            "days": days,
            "start_date": sd,
            "end_date": ed,
        })
    });

    let busiest_day = day_totals
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(date, messages)| serde_json::json!({ "date": date, "messages": messages }));

    let mut shared = Vec::new();
    let mut mine_exc = Vec::new();
    let mut peer_exc = Vec::new();
    let mut sorted_phrases: Vec<(String, u64, u64)> = phrase_counts
        .into_iter()
        .filter(|(_, (m, p))| *m + *p >= 2)
        .map(|(t, (m, p))| (t, m, p))
        .collect();
    sorted_phrases.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)));
    for (t, m, p) in sorted_phrases {
        let entry = serde_json::json!({ "text": t, "mine": m, "peer": p });
        if m > 0 && p > 0 {
            if shared.len() < MAX_DUAL_PHRASES {
                shared.push(entry);
            }
        } else if m > p {
            if mine_exc.len() < MAX_DUAL_PHRASES {
                mine_exc.push(entry);
            }
        } else if peer_exc.len() < MAX_DUAL_PHRASES {
            peer_exc.push(entry);
        }
    }

    let cats_json: Vec<serde_json::Value> = AGGREGATE_CATEGORY_IDS
        .iter()
        .map(|&cat| {
            let (m, s, r) = cat_stats.get(cat).copied().unwrap_or((0, 0, 0));
            serde_json::json!({ "category": cat, "messages": m, "sent": s, "received": r })
        })
        .collect();

    let report = serde_json::json!({
        "algorithm_version": "alpha-dual-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "conversation_id": clamp_id(&conv.id),
        "display_name": conv.display_name,
        "year": year,
        "all_time": all_time,
        "first_chat": first_chat,
        "range_first_chat": range_first_chat,
        "totals": {
            "messages": total,
            "sent": sent,
            "received": received,
            "unknown": unknown,
            "words_mine": words_mine,
            "words_peer": words_peer,
            "text_messages_mine": text_mine,
            "text_messages_peer": text_peer,
            "images": images,
            "voices": voices,
            "videos": videos,
            "emojis": emojis,
            "active_days": active_dates.len() as u64,
            "first_message_unix_ms": first_ms,
            "last_message_unix_ms": last_ms,
            "night_messages": night_messages,
        },
        "categories": cats_json,
        "heatmap": {
            "weekday_hour_counts": weekday_hour,
            "peak": heatmap_peak,
        },
        "monthly": monthly_json,
        "initiative": {
            "starts_mine": starts_mine,
            "starts_peer": starts_peer,
            "rate_mine": init_rate,
        },
        "response": {
            "mine": reply_acc_to_dual_json(&reply_mine),
            "peer": reply_acc_to_dual_json(&reply_peer),
        },
        "streak": streak,
        "busiest_day": busiest_day,
        "phrases": {
            "shared": shared,
            "mine_exclusive": mine_exc,
            "peer_exclusive": peer_exc,
        },
    });

    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

fn reply_acc_to_dual_json(acc: &ReplyAcc) -> serde_json::Value {
    if acc.count == 0 {
        serde_json::Value::Null
    } else {
        serde_json::json!({
            "count": acc.count,
            "average_ms": acc.avg_f64(),
            "fastest_ms": acc.fastest_ms,
            "slowest_ms": acc.slowest_ms,
        })
    }
}

pub(crate) struct CollectedMention {
    pub(crate) conversation_id: String,
    pub(crate) message_id: String,
    pub(crate) server_id: Option<String>,
    pub(crate) sent_at_unix_ms: i64,
    pub(crate) sender_id: String,
    pub(crate) is_all: bool,
}

pub(crate) fn collect_group_mentions(
    conv_id: &str,
    msgs: &[ParsedMessage],
    my_subject_id: &str,
    my_display_name: &str,
) -> Vec<CollectedMention> {
    let mut out = Vec::new();
    for m in msgs {
        if m.sent_at_unix_ms <= 0 || m.direction == 2 {
            continue;
        }
        let is_all = m.is_pat_all
            || m.text.contains("@所有人")
            || m.raw_source.contains("notify@all");
        let is_self = m.is_pat_self_mention
            || (!my_subject_id.is_empty() && m.raw_source.contains(my_subject_id))
            || (!my_display_name.is_empty()
                && m.text.contains(&format!("@{}", my_display_name)));
        if !is_all && !is_self {
            continue;
        }
        out.push(CollectedMention {
            conversation_id: clamp_id(conv_id),
            message_id: m.local_id.to_string(),
            server_id: if m.server_id != 0 {
                Some(m.server_id.to_string())
            } else {
                None
            },
            sent_at_unix_ms: m.sent_at_unix_ms,
            sender_id: clamp_id(&m.sender_id),
            is_all,
        });
    }
    out
}

fn serialize_mentions_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
    my_subject_id: &str,
    my_display_name: &str,
) -> Result<Vec<u8>, &'static str> {
    let mut convs_analyzed = 0u64;
    let mut convs_with_mentions = 0u64;
    let mut convs_failed = 0u64;
    let mut mention_total = 0u64;
    let mut mention_all_total = 0u64;
    let mut groups = Vec::new();
    let mut all_items: Vec<CollectedMention> = Vec::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let found = collect_group_mentions(&conv.id, msgs, my_subject_id, my_display_name);
        if found.is_empty() {
            continue;
        }
        convs_with_mentions += 1;
        let mut g_mentions = 0u64;
        let mut g_all = 0u64;
        let mut latest = 0i64;
        for item in found {
            if item.is_all {
                g_all += 1;
                mention_all_total += 1;
            } else {
                g_mentions += 1;
                mention_total += 1;
            }
            latest = latest.max(item.sent_at_unix_ms);
            all_items.push(item);
        }
        groups.push(serde_json::json!({
            "conversation_id": clamp_id(&conv.id),
            "display_name": conv.display_name,
            "mentions": g_mentions,
            "mentions_all": g_all,
            "latest_unix_ms": latest,
        }));
    }

    all_items.sort_by(|a, b| b.sent_at_unix_ms.cmp(&a.sent_at_unix_ms));
    let total_found = mention_total + mention_all_total;
    all_items.truncate(MAX_MENTION_ITEMS);
    let items_truncated = total_found > all_items.len() as u64;

    let items_json: Vec<serde_json::Value> = all_items
        .into_iter()
        .map(|i| {
            serde_json::json!({
                "conversation_id": i.conversation_id,
                "message_id": i.message_id,
                "sent_at_unix_ms": i.sent_at_unix_ms,
                "sender_id": i.sender_id,
                "is_all": i.is_all,
            })
        })
        .collect();

    let report = serde_json::json!({
        "algorithm_version": "alpha-mentions-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "conversations_analyzed": convs_analyzed,
        "conversations_with_mentions": convs_with_mentions,
        "conversations_failed": convs_failed,
        "truncated": convs_failed > 0,
        "mention_total": mention_total,
        "mention_all_total": mention_all_total,
        "groups": groups,
        "items": items_json,
        "items_truncated": items_truncated,
    });
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

fn delay_json_u64(acc: &ReplyAcc) -> serde_json::Value {
    if acc.count == 0 {
        serde_json::Value::Null
    } else {
        serde_json::json!({
            "count": acc.count,
            "average_ms": acc.avg_u64(),
            "fastest_ms": acc.fastest_ms as u64,
            "slowest_ms": acc.slowest_ms as u64,
        })
    }
}

fn serialize_footprint_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
    my_subject_id: &str,
    my_display_name: &str,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);

    let mut priv_analyzed = 0u64;
    let mut priv_failed = 0u64;
    let mut inbound_people = 0u64;
    let mut replied_people = 0u64;
    let mut outbound_people = 0u64;
    let mut sent_total = 0u64;
    let mut recv_total = 0u64;
    let mut unknown_total = 0u64;
    let mut total_sessions = 0u64;
    let mut replied_sessions = 0u64;
    let mut opened_mine = 0u64;
    let mut opened_peer = 0u64;
    let mut opened_unknown = 0u64;
    let mut global_my_reply = ReplyAcc::default();
    let mut global_peer_reply = ReplyAcc::default();
    let mut hourly = [(0u64, 0u64, 0u64); 24];
    let mut daily: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut people_json: Vec<serde_json::Value> = Vec::new();

    struct RawSession {
        conversation_id: String,
        start_unix_ms: i64,
        end_unix_ms: i64,
        received: u64,
        sent: u64,
        unknown: u64,
        first_received_unix_ms: Option<i64>,
        first_reply_unix_ms: Option<i64>,
        opener: &'static str,
        anchor_message_id: String,
        anchor_server_id: Option<String>,
    }
    let mut all_sessions: Vec<RawSession> = Vec::new();

    let mut grp_analyzed = 0u64;
    let mut grp_with_mentions = 0u64;
    let mut grp_failed = 0u64;
    let mut mention_total = 0u64;
    let mut mention_all_total = 0u64;
    let mut mention_groups: Vec<serde_json::Value> = Vec::new();
    let mut all_mention_items: Vec<CollectedMention> = Vec::new();

    for (conv, res) in per_conv {
        if conv.id.ends_with("@chatroom") {
            let Ok(msgs) = res else {
                grp_failed += 1;
                continue;
            };
            grp_analyzed += 1;
            let found = collect_group_mentions(&conv.id, msgs, my_subject_id, my_display_name);
            if found.is_empty() {
                continue;
            }
            grp_with_mentions += 1;
            let mut gm = 0u64;
            let mut ga = 0u64;
            let mut latest = 0i64;
            for item in found {
                if item.is_all {
                    ga += 1;
                    mention_all_total += 1;
                } else {
                    gm += 1;
                    mention_total += 1;
                }
                latest = latest.max(item.sent_at_unix_ms);
                all_mention_items.push(item);
            }
            mention_groups.push(serde_json::json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "mentions": gm,
                "mentions_all": ga,
                "latest_unix_ms": latest,
            }));
            continue;
        }

        let Ok(msgs) = res else {
            priv_failed += 1;
            continue;
        };
        priv_analyzed += 1;

        let valid_msgs: Vec<&ParsedMessage> = msgs
            .iter()
            .filter(|m| !m.is_system && m.sent_at_unix_ms > 0)
            .collect();
        if valid_msgs.is_empty() {
            continue;
        }

        let mut p_sent = 0u64;
        let mut p_recv = 0u64;
        let mut p_unk = 0u64;
        let mut p_first = i64::MAX;
        let mut p_last = 0i64;
        let mut p_days: HashSet<NaiveDate> = HashSet::new();
        let mut p_sessions = 0u64;
        let mut p_replied_sessions = 0u64;
        let mut p_open_mine = 0u64;
        let mut p_open_peer = 0u64;
        let mut p_my_reply = ReplyAcc::default();
        let mut p_peer_reply = ReplyAcc::default();

        // Sessionize using 5-minute gap
        let mut s_start = 0usize;
        while s_start < valid_msgs.len() {
            let mut s_end = s_start;
            while s_end + 1 < valid_msgs.len()
                && valid_msgs[s_end + 1].sent_at_unix_ms - valid_msgs[s_end].sent_at_unix_ms
                    <= SESSION_GAP_MS
            {
                s_end += 1;
            }
            let slice = &valid_msgs[s_start..=s_end];
            let anchor = slice[0];
            let start_ms = anchor.sent_at_unix_ms;
            let end_ms = slice[slice.len() - 1].sent_at_unix_ms;
            let opener = match anchor.direction {
                2 => {
                    opened_mine += 1;
                    p_open_mine += 1;
                    "mine"
                }
                1 => {
                    opened_peer += 1;
                    p_open_peer += 1;
                    "peer"
                }
                _ => {
                    opened_unknown += 1;
                    "unknown"
                }
            };

            let mut s_recv = 0u64;
            let mut s_sent = 0u64;
            let mut s_unk = 0u64;
            let mut first_recv_ms: Option<i64> = None;
            let mut first_reply_ms: Option<i64> = None;
            let mut prev_dir: Option<i32> = None;
            let mut prev_ts: Option<i64> = None;

            for &m in slice {
                match m.direction {
                    2 => {
                        s_sent += 1;
                        p_sent += 1;
                        sent_total += 1;
                        if first_recv_ms.is_some() && first_reply_ms.is_none() {
                            first_reply_ms = Some(m.sent_at_unix_ms);
                        }
                    }
                    1 => {
                        s_recv += 1;
                        p_recv += 1;
                        recv_total += 1;
                        if first_recv_ms.is_none() {
                            first_recv_ms = Some(m.sent_at_unix_ms);
                        }
                    }
                    _ => {
                        s_unk += 1;
                        p_unk += 1;
                        unknown_total += 1;
                    }
                }
                if let (Some(pt), Some(pd)) = (prev_ts, prev_dir) {
                    let delta = m.sent_at_unix_ms - pt;
                    if pd == 1 && m.direction == 2 {
                        global_my_reply.record(delta);
                        p_my_reply.record(delta);
                    } else if pd == 2 && m.direction == 1 {
                        global_peer_reply.record(delta);
                        p_peer_reply.record(delta);
                    }
                }
                prev_ts = Some(m.sent_at_unix_ms);
                prev_dir = Some(m.direction);

                p_first = p_first.min(m.sent_at_unix_ms);
                p_last = p_last.max(m.sent_at_unix_ms);
                if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                    let slot = &mut hourly[dt.hour() as usize];
                    match m.direction {
                        2 => slot.0 += 1,
                        1 => slot.1 += 1,
                        _ => slot.2 += 1,
                    }
                    let d = dt.date_naive();
                    p_days.insert(d);
                    let de = daily
                        .entry(d.format("%Y-%m-%d").to_string())
                        .or_insert((0, 0, 0));
                    match m.direction {
                        2 => de.0 += 1,
                        1 => de.1 += 1,
                        _ => de.2 += 1,
                    }
                }
            }

            total_sessions += 1;
            p_sessions += 1;
            if first_reply_ms.is_some() {
                replied_sessions += 1;
                p_replied_sessions += 1;
            }

            all_sessions.push(RawSession {
                conversation_id: clamp_id(&conv.id),
                start_unix_ms: start_ms,
                end_unix_ms: end_ms,
                received: s_recv,
                sent: s_sent,
                unknown: s_unk,
                first_received_unix_ms: first_recv_ms,
                first_reply_unix_ms: first_reply_ms,
                opener,
                anchor_message_id: anchor.local_id.to_string(),
                anchor_server_id: if anchor.server_id != 0 {
                    Some(anchor.server_id.to_string())
                } else {
                    None
                },
            });

            s_start = s_end + 1;
        }

        if p_recv > 0 {
            inbound_people += 1;
            if p_replied_sessions > 0 {
                replied_people += 1;
            }
        }
        if p_sent > 0 {
            outbound_people += 1;
        }

        people_json.push(serde_json::json!({
            "conversation_id": clamp_id(&conv.id),
            "display_name": conv.display_name,
            "sent": p_sent,
            "received": p_recv,
            "unknown": p_unk,
            "first_unix_ms": p_first,
            "last_unix_ms": p_last,
            "active_days": (p_days.len().max(1)) as u64,
            "sessions": p_sessions,
            "replied_sessions": p_replied_sessions,
            "opened_mine": p_open_mine,
            "opened_peer": p_open_peer,
            "my_reply": delay_json_u64(&p_my_reply),
            "peer_reply": delay_json_u64(&p_peer_reply),
        }));
    }

    people_json.sort_by(|a, b| {
        let tot_a = a["sent"].as_u64().unwrap_or(0) + a["received"].as_u64().unwrap_or(0);
        let tot_b = b["sent"].as_u64().unwrap_or(0) + b["received"].as_u64().unwrap_or(0);
        tot_b.cmp(&tot_a)
    });
    people_json.truncate(MAX_RANKED_CONVERSATIONS);

    all_sessions.sort_by(|a, b| b.start_unix_ms.cmp(&a.start_unix_ms));
    all_sessions.truncate(MAX_FOOTPRINT_SESSIONS);
    let sessions_truncated = total_sessions > all_sessions.len() as u64;

    let sessions_json: Vec<serde_json::Value> = all_sessions
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "conversation_id": s.conversation_id,
                "start_unix_ms": s.start_unix_ms,
                "end_unix_ms": s.end_unix_ms,
                "received": s.received,
                "sent": s.sent,
                "unknown": s.unknown,
                "first_received_unix_ms": s.first_received_unix_ms,
                "first_reply_unix_ms": s.first_reply_unix_ms,
                "opener": s.opener,
                "anchor_message_id": s.anchor_message_id,
                "anchor_server_id": s.anchor_server_id,
            })
        })
        .collect();

    all_mention_items.sort_by(|a, b| b.sent_at_unix_ms.cmp(&a.sent_at_unix_ms));
    let total_m = mention_total + mention_all_total;
    all_mention_items.truncate(MAX_FOOTPRINT_MENTION_ITEMS);
    let items_truncated = total_m > all_mention_items.len() as u64;
    let mention_items_json: Vec<serde_json::Value> = all_mention_items
        .into_iter()
        .map(|i| {
            serde_json::json!({
                "conversation_id": i.conversation_id,
                "message_id": i.message_id,
                "server_id": i.server_id,
                "sent_at_unix_ms": i.sent_at_unix_ms,
                "sender_id": i.sender_id,
                "is_all": i.is_all,
            })
        })
        .collect();

    let hourly_json: Vec<serde_json::Value> = hourly
        .iter()
        .enumerate()
        .map(|(h, &(s, r, u))| serde_json::json!({ "hour": h, "sent": s, "received": r, "unknown": u }))
        .collect();
    let daily_json: Vec<serde_json::Value> = daily
        .into_iter()
        .map(|(date, (s, r, u))| serde_json::json!({ "date": date, "sent": s, "received": r, "unknown": u }))
        .collect();

    let report = serde_json::json!({
        "algorithm_version": "alpha-footprint-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "truncated": priv_failed + grp_failed > 0,
        "private": {
            "conversations_analyzed": priv_analyzed,
            "conversations_failed": priv_failed,
            "conversations_excluded": excluded_count as u64,
            "inbound_people": inbound_people,
            "replied_people": replied_people,
            "outbound_people": outbound_people,
            "sent_messages": sent_total,
            "received_messages": recv_total,
            "unknown_messages": unknown_total,
            "sessions": total_sessions,
            "replied_sessions": replied_sessions,
            "opened_mine": opened_mine,
            "opened_peer": opened_peer,
            "opened_unknown": opened_unknown,
            "my_reply": delay_json_u64(&global_my_reply),
            "peer_reply": delay_json_u64(&global_peer_reply),
            "people": people_json,
            "hourly": hourly_json,
            "daily": daily_json,
        },
        "sessions": sessions_json,
        "sessions_truncated": sessions_truncated,
        "mentions": {
            "conversations_analyzed": grp_analyzed,
            "conversations_with_mentions": grp_with_mentions,
            "conversations_failed": grp_failed,
            "mention_total": mention_total,
            "mention_all_total": mention_all_total,
            "groups": mention_groups,
            "items": mention_items_json,
            "items_truncated": items_truncated,
        },
    });

    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}
