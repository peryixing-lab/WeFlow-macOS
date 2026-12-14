use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use uuid::{Uuid, Version};

use crate::export::{
    run_export_job_blocking, CHAT_EXPORT_MEDIA_KINDS, CHAT_EXPORT_XLSX_COLUMNS,
    CHAT_EXPORT_XLSX_DEFAULT_COLUMNS, DirectExportParams, SUPPORTED_EXPORT_FORMATS,
};
use crate::protocol::alpha::engine::v1::{
    ChatExportAttemptRecord, ChatExportRunRecord, ChatExportScheduleOptions,
    ChatExportSchedulePlan, DeleteChatExportScheduleRequest, DeleteChatExportScheduleResponse,
    GetChatExportAttemptRequest, GetChatExportRunRequest, GetChatExportScheduleRequest,
    ListChatExportAttemptsRequest, ListChatExportAttemptsResponse, ListChatExportRunsRequest,
    ListChatExportRunsResponse, ListChatExportSchedulesRequest, ListChatExportSchedulesResponse,
    RetryChatExportAttemptRequest, RunChatExportScheduleNowRequest,
    RunChatExportScheduleNowResponse, SaveChatExportScheduleRequest,
};
use crate::protocol::EngineError;
use crate::vault::{
    new_uuid_v4, now_unix_ms, StoredAccount, StoredAttempt, StoredRun, StoredSchedule,
    StoredScheduleOptions, VaultStore,
};
use crate::wcdb::{inspect_layout, CHAT_EXPORT_MESSAGE_TYPES};

const MAX_SCHEDULE_INTERVAL_SECONDS: u64 = 2_678_400;
const MIN_SCHEDULE_INTERVAL_SECONDS: u64 = 60;
const MAX_SCHEDULE_LOOKBACK_SECONDS: u64 = 31_622_400;
const MAX_SCHEDULE_CONVERSATIONS: usize = 500;
const MAX_SCHEDULE_RUNS: u32 = 100_000;

fn parse_uuid_v4(raw: &str, err_code: &str) -> Result<String, EngineError> {
    let trimmed = raw.trim();
    let parsed = Uuid::parse_str(trimmed).map_err(|_| EngineError::validation(err_code))?;
    if parsed.is_nil() || parsed.get_version() != Some(Version::Random) {
        return Err(EngineError::validation(err_code));
    }
    let canonical = parsed.as_hyphenated().to_string();
    if trimmed != canonical {
        return Err(EngineError::validation(err_code));
    }
    Ok(canonical)
}

fn validate_conv_id(id: &str) -> Result<String, EngineError> {
    if id.is_empty()
        || id.trim() != id
        || id.len() > 1024
        || id.chars().any(|c| c.is_control())
    {
        return Err(EngineError::validation("CONVERSATION_ID_INVALID"));
    }
    Ok(id.to_string())
}

fn stored_options_to_wire(o: &StoredScheduleOptions) -> ChatExportScheduleOptions {
    ChatExportScheduleOptions {
        output_directory: o.output_directory.clone(),
        output_layout: o.output_layout.clone(),
        conflict_policy: o.conflict_policy.clone(),
        display_name_preference: o.display_name_preference.clone(),
        xlsx_columns: o.xlsx_columns.clone(),
        avatars: o.avatars,
        message_types: o.message_types.clone(),
        media_kinds: o.media_kinds.clone(),
        voice_transcripts: o.voice_transcripts,
        range_mode: o.range_mode.clone(),
    }
}

fn stored_plan_to_wire(s: &StoredSchedule) -> ChatExportSchedulePlan {
    let conv_ids = if s.conversation_ids.is_empty() {
        vec![s.conversation_id.clone()]
    } else {
        s.conversation_ids.clone()
    };
    ChatExportSchedulePlan {
        account_id: s.account_id.clone(),
        schedule_id: s.schedule_id.clone(),
        conversation_id: s.conversation_id.clone(),
        formats: s.formats.clone(),
        include_media: s.include_media,
        interval_seconds: s.interval_seconds,
        lookback_seconds: s.lookback_seconds,
        next_run_unix_ms: s.next_run_unix_ms,
        enabled: s.enabled,
        created_at_unix_ms: s.created_at_unix_ms,
        updated_at_unix_ms: s.updated_at_unix_ms,
        conversation_ids: conv_ids,
        options: s.options.as_ref().map(stored_options_to_wire),
        stop_at_unix_ms: s.stop_at_unix_ms,
        max_runs: s.max_runs,
        success_count: s.success_count,
        last_success_unix_ms: s.last_success_unix_ms,
    }
}

fn stored_run_to_wire(r: &StoredRun) -> ChatExportRunRecord {
    ChatExportRunRecord {
        account_id: r.account_id.clone(),
        schedule_id: r.schedule_id.clone(),
        run_id: r.run_id.clone(),
        conversation_id: r.conversation_id.clone(),
        state: r.state.clone(),
        created_at_unix_ms: r.created_at_unix_ms,
        updated_at_unix_ms: r.updated_at_unix_ms,
        finished_at_unix_ms: r.finished_at_unix_ms,
        artifact_count: r.artifact_count,
    }
}

fn stored_attempt_to_wire(a: &StoredAttempt) -> ChatExportAttemptRecord {
    ChatExportAttemptRecord {
        account_id: a.account_id.clone(),
        schedule_id: a.schedule_id.clone(),
        attempt_id: a.attempt_id.clone(),
        conversation_id: a.conversation_id.clone(),
        occurrence_unix_ms: a.occurrence_unix_ms,
        state: a.state.clone(),
        reason_code: a.reason_code.clone(),
        run_id: a.run_id.clone(),
        preparation_count: a.preparation_count,
        revision: a.revision,
        created_at_unix_ms: a.created_at_unix_ms,
        updated_at_unix_ms: a.updated_at_unix_ms,
        export_center: a.export_center,
    }
}

pub fn handle_list_chat_export_schedules(
    vault: &VaultStore,
    req: ListChatExportSchedulesRequest,
) -> Result<ListChatExportSchedulesResponse, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let limit = req.limit.clamp(1, 100) as usize;

    let mut matching: Vec<ChatExportSchedulePlan> = vault.read(|s| {
        s.schedules
            .iter()
            .filter(|p| p.account_id == account_id && (req.include_disabled || p.enabled))
            .map(stored_plan_to_wire)
            .collect()
    });
    matching.sort_by(|a, b| b.created_at_unix_ms.cmp(&a.created_at_unix_ms));
    let truncated = matching.len() > limit;
    matching.truncate(limit);
    Ok(ListChatExportSchedulesResponse {
        plans: matching,
        truncated,
    })
}

pub fn handle_get_chat_export_schedule(
    vault: &VaultStore,
    req: GetChatExportScheduleRequest,
) -> Result<ChatExportSchedulePlan, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let schedule_id = parse_uuid_v4(&req.schedule_id, "SCHEDULE_ID_INVALID")?;
    vault
        .read(|s| {
            s.schedules
                .iter()
                .find(|p| p.account_id == account_id && p.schedule_id == schedule_id)
                .map(stored_plan_to_wire)
        })
        .ok_or_else(|| EngineError::not_found("SCHEDULE_NOT_FOUND"))
}

pub fn handle_save_chat_export_schedule(
    vault: &VaultStore,
    req: SaveChatExportScheduleRequest,
) -> Result<ChatExportSchedulePlan, EngineError> {
    let plan = req
        .plan
        .ok_or_else(|| EngineError::validation("SCHEDULE_PLAN_REQUIRED"))?;
    let account_id = parse_uuid_v4(&plan.account_id, "ACCOUNT_ID_INVALID")?;
    let schedule_id = if plan.schedule_id.trim().is_empty() && req.mode == 1 {
        new_uuid_v4()
    } else {
        parse_uuid_v4(&plan.schedule_id, "SCHEDULE_ID_INVALID")?
    };

    if !vault.read(|s| s.accounts.iter().any(|a| a.id == account_id)) {
        return Err(EngineError::not_found("ACCOUNT_NOT_FOUND"));
    }

    let primary_conv = validate_conv_id(&plan.conversation_id)?;
    let conv_ids = if plan.conversation_ids.is_empty() {
        vec![primary_conv.clone()]
    } else {
        if plan.conversation_ids.len() > MAX_SCHEDULE_CONVERSATIONS {
            return Err(EngineError::validation("SCHEDULE_CONVERSATIONS_LIMIT"));
        }
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(plan.conversation_ids.len());
        for c in &plan.conversation_ids {
            let valid = validate_conv_id(c)?;
            if !seen.insert(valid.clone()) {
                return Err(EngineError::validation("SCHEDULE_CONVERSATIONS_DUPLICATE"));
            }
            out.push(valid);
        }
        if out[0] != primary_conv {
            return Err(EngineError::validation("SCHEDULE_CONVERSATIONS_MISMATCH"));
        }
        out
    };

    if plan.options.is_none() && conv_ids.len() != 1 {
        return Err(EngineError::validation("SCHEDULE_CLASSIC_SINGLE_CONV"));
    }

    if plan.formats.is_empty() {
        return Err(EngineError::validation("SCHEDULE_FORMATS_REQUIRED"));
    }
    let mut seen_fmt = HashSet::new();
    let mut formats = Vec::with_capacity(plan.formats.len());
    for f in &plan.formats {
        if !SUPPORTED_EXPORT_FORMATS.contains(&f.as_str()) || !seen_fmt.insert(f.clone()) {
            return Err(EngineError::validation("SCHEDULE_FORMAT_INVALID"));
        }
        formats.push(f.clone());
    }
    if plan.options.is_some() && formats.len() != 1 {
        return Err(EngineError::validation("SCHEDULE_CENTER_SINGLE_FORMAT"));
    }

    if plan.interval_seconds < MIN_SCHEDULE_INTERVAL_SECONDS
        || plan.interval_seconds > MAX_SCHEDULE_INTERVAL_SECONDS
    {
        return Err(EngineError::validation("SCHEDULE_INTERVAL_INVALID"));
    }
    if plan.lookback_seconds > MAX_SCHEDULE_LOOKBACK_SECONDS {
        return Err(EngineError::validation("SCHEDULE_LOOKBACK_INVALID"));
    }
    if plan.next_run_unix_ms < 0 {
        return Err(EngineError::validation("SCHEDULE_NEXT_RUN_INVALID"));
    }
    if plan.max_runs > MAX_SCHEDULE_RUNS {
        return Err(EngineError::validation("SCHEDULE_MAX_RUNS_INVALID"));
    }
    if let Some(stop) = plan.stop_at_unix_ms {
        if stop <= 0 {
            return Err(EngineError::validation("SCHEDULE_STOP_AT_INVALID"));
        }
    }

    let options = match plan.options {
        Some(o) => {
            let out_dir = Path::new(o.output_directory.trim());
            if o.output_directory.trim().is_empty() {
                return Err(EngineError::validation("SCHEDULE_OUTPUT_DIR_REQUIRED"));
            }
            if !matches!(o.output_layout.as_str(), "fixed" | "job-folder") {
                return Err(EngineError::validation("SCHEDULE_OUTPUT_LAYOUT_INVALID"));
            }
            if o.output_layout == "job-folder" && !o.conflict_policy.is_empty() {
                return Err(EngineError::validation("SCHEDULE_CONFLICT_POLICY_INVALID"));
            }
            if !matches!(
                o.conflict_policy.as_str(),
                "" | "keep-copies" | "overwrite" | "incremental"
            ) {
                return Err(EngineError::validation("SCHEDULE_CONFLICT_POLICY_INVALID"));
            }
            if !matches!(
                o.display_name_preference.as_str(),
                "" | "remark" | "group-nickname" | "nickname"
            ) {
                return Err(EngineError::validation("SCHEDULE_DISPLAY_NAME_INVALID"));
            }
            for col in &o.xlsx_columns {
                if !CHAT_EXPORT_XLSX_COLUMNS.contains(&col.as_str()) {
                    return Err(EngineError::validation("SCHEDULE_XLSX_COLUMN_INVALID"));
                }
            }
            for mt in &o.message_types {
                if !CHAT_EXPORT_MESSAGE_TYPES.contains(&mt.as_str()) {
                    return Err(EngineError::validation("SCHEDULE_MESSAGE_TYPE_INVALID"));
                }
            }
            for mk in &o.media_kinds {
                if !CHAT_EXPORT_MEDIA_KINDS.contains(&mk.as_str()) {
                    return Err(EngineError::validation("SCHEDULE_MEDIA_KIND_INVALID"));
                }
            }
            if !matches!(o.range_mode.as_str(), "lookback" | "since-last-success") {
                return Err(EngineError::validation("SCHEDULE_RANGE_MODE_INVALID"));
            }
            let _ = out_dir;
            Some(StoredScheduleOptions {
                output_directory: o.output_directory,
                output_layout: o.output_layout,
                conflict_policy: o.conflict_policy,
                display_name_preference: o.display_name_preference,
                xlsx_columns: o.xlsx_columns,
                avatars: o.avatars,
                message_types: o.message_types,
                media_kinds: o.media_kinds,
                voice_transcripts: o.voice_transcripts,
                range_mode: o.range_mode,
            })
        }
        None => None,
    };

    let now = now_unix_ms();
    let mode = req.mode;

    let saved = vault.mutate(|s| {
        match mode {
            1 => {
                // CREATE
                if req.expected_updated_at_unix_ms != 0 {
                    return Err(EngineError::validation("SCHEDULE_CAS_INVALID"));
                }
                if s.schedules
                    .iter()
                    .any(|p| p.account_id == account_id && p.schedule_id == schedule_id)
                {
                    return Err(EngineError::validation("SCHEDULE_ALREADY_EXISTS"));
                }
                let next_run = if plan.next_run_unix_ms > 0 {
                    plan.next_run_unix_ms
                } else {
                    now + (plan.interval_seconds as i64) * 1000
                };
                let stored = StoredSchedule {
                    account_id: account_id.clone(),
                    schedule_id: schedule_id.clone(),
                    conversation_id: primary_conv.clone(),
                    formats,
                    include_media: plan.include_media,
                    interval_seconds: plan.interval_seconds,
                    lookback_seconds: plan.lookback_seconds,
                    next_run_unix_ms: next_run,
                    enabled: plan.enabled,
                    created_at_unix_ms: now,
                    updated_at_unix_ms: now,
                    conversation_ids: conv_ids,
                    options,
                    stop_at_unix_ms: plan.stop_at_unix_ms,
                    max_runs: plan.max_runs,
                    success_count: 0,
                    last_success_unix_ms: None,
                };
                s.schedules.push(stored.clone());
                Ok(stored_plan_to_wire(&stored))
            }
            2 => {
                // REPLACE
                if req.expected_updated_at_unix_ms <= 0 {
                    return Err(EngineError::validation("SCHEDULE_CAS_INVALID"));
                }
                let idx = s
                    .schedules
                    .iter()
                    .position(|p| p.account_id == account_id && p.schedule_id == schedule_id)
                    .ok_or_else(|| EngineError::not_found("SCHEDULE_NOT_FOUND"))?;
                if s.schedules[idx].updated_at_unix_ms != req.expected_updated_at_unix_ms {
                    return Err(EngineError::validation("SCHEDULE_CONFLICT"));
                }
                let prev = &s.schedules[idx];
                let created_at = prev.created_at_unix_ms;
                let success_count = prev.success_count;
                let last_success = prev.last_success_unix_ms;
                let updated_at = now.max(created_at);
                let next_run = if plan.next_run_unix_ms > 0 {
                    plan.next_run_unix_ms
                } else {
                    now + (plan.interval_seconds as i64) * 1000
                };
                let stored = StoredSchedule {
                    account_id: account_id.clone(),
                    schedule_id: schedule_id.clone(),
                    conversation_id: primary_conv.clone(),
                    formats,
                    include_media: plan.include_media,
                    interval_seconds: plan.interval_seconds,
                    lookback_seconds: plan.lookback_seconds,
                    next_run_unix_ms: next_run,
                    enabled: plan.enabled,
                    created_at_unix_ms: created_at,
                    updated_at_unix_ms: updated_at,
                    conversation_ids: conv_ids,
                    options,
                    stop_at_unix_ms: plan.stop_at_unix_ms,
                    max_runs: plan.max_runs,
                    success_count,
                    last_success_unix_ms: last_success,
                };
                s.schedules[idx] = stored.clone();
                Ok(stored_plan_to_wire(&stored))
            }
            _ => Err(EngineError::validation("SCHEDULE_WRITE_MODE_INVALID")),
        }
    })?;

    Ok(saved)
}

pub fn handle_delete_chat_export_schedule(
    vault: &VaultStore,
    req: DeleteChatExportScheduleRequest,
) -> Result<DeleteChatExportScheduleResponse, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let schedule_id = parse_uuid_v4(&req.schedule_id, "SCHEDULE_ID_INVALID")?;
    if req.expected_updated_at_unix_ms <= 0 {
        return Err(EngineError::validation("SCHEDULE_CAS_INVALID"));
    }

    vault.mutate(|s| {
        let idx = s
            .schedules
            .iter()
            .position(|p| p.account_id == account_id && p.schedule_id == schedule_id)
            .ok_or_else(|| EngineError::not_found("SCHEDULE_NOT_FOUND"))?;
        if s.schedules[idx].updated_at_unix_ms != req.expected_updated_at_unix_ms {
            return Err(EngineError::validation("SCHEDULE_CONFLICT"));
        }
        s.schedules.remove(idx);
        Ok(())
    })?;

    Ok(DeleteChatExportScheduleResponse {
        account_id,
        schedule_id,
        deleted: true,
    })
}

pub fn handle_run_chat_export_schedule_now(
    vault: &VaultStore,
    req: RunChatExportScheduleNowRequest,
) -> Result<RunChatExportScheduleNowResponse, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let schedule_id = parse_uuid_v4(&req.schedule_id, "SCHEDULE_ID_INVALID")?;
    if req.expected_updated_at_unix_ms <= 0 {
        return Err(EngineError::validation("SCHEDULE_CAS_INVALID"));
    }

    let (schedule, account) = vault.mutate(|s| {
        let sched = s
            .schedules
            .iter()
            .find(|p| p.account_id == account_id && p.schedule_id == schedule_id)
            .cloned()
            .ok_or_else(|| EngineError::not_found("SCHEDULE_NOT_FOUND"))?;
        if sched.updated_at_unix_ms != req.expected_updated_at_unix_ms {
            return Err(EngineError::validation("SCHEDULE_CONFLICT"));
        }
        let acc = s
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
        Ok((sched, acc))
    })?;

    if !schedule.enabled {
        return Ok(RunChatExportScheduleNowResponse {
            plan: Some(stored_plan_to_wire(&schedule)),
            outcome: "disabled".to_string(),
        });
    }

    let updated = execute_schedule_occurrence(vault, &schedule, &account, None)?;
    Ok(RunChatExportScheduleNowResponse {
        plan: Some(stored_plan_to_wire(&updated)),
        outcome: "requested".to_string(),
    })
}

pub fn handle_list_chat_export_runs(
    vault: &VaultStore,
    req: ListChatExportRunsRequest,
) -> Result<ListChatExportRunsResponse, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let filter_sched = if req.schedule_id.trim().is_empty() {
        None
    } else {
        Some(parse_uuid_v4(&req.schedule_id, "SCHEDULE_ID_INVALID")?)
    };
    let limit = req.limit.clamp(1, 100) as usize;

    let mut records: Vec<ChatExportRunRecord> = vault.read(|s| {
        s.runs
            .iter()
            .filter(|r| {
                r.account_id == account_id
                    && filter_sched
                        .as_ref()
                        .map_or(true, |sid| &r.schedule_id == sid)
            })
            .map(stored_run_to_wire)
            .collect()
    });
    records.sort_by(|a, b| b.created_at_unix_ms.cmp(&a.created_at_unix_ms));
    let truncated = records.len() > limit;
    records.truncate(limit);
    Ok(ListChatExportRunsResponse { records, truncated })
}

pub fn handle_get_chat_export_run(
    vault: &VaultStore,
    req: GetChatExportRunRequest,
) -> Result<ChatExportRunRecord, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let run_id = parse_uuid_v4(&req.run_id, "RUN_ID_INVALID")?;
    vault
        .read(|s| {
            s.runs
                .iter()
                .find(|r| r.account_id == account_id && r.run_id == run_id)
                .map(stored_run_to_wire)
        })
        .ok_or_else(|| EngineError::not_found("RUN_NOT_FOUND"))
}

pub fn handle_list_chat_export_attempts(
    vault: &VaultStore,
    req: ListChatExportAttemptsRequest,
) -> Result<ListChatExportAttemptsResponse, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let filter_sched = if req.schedule_id.trim().is_empty() {
        None
    } else {
        Some(parse_uuid_v4(&req.schedule_id, "SCHEDULE_ID_INVALID")?)
    };
    let limit = req.limit.clamp(1, 100) as usize;

    let mut records: Vec<ChatExportAttemptRecord> = vault.read(|s| {
        s.attempts
            .iter()
            .filter(|a| {
                a.account_id == account_id
                    && filter_sched
                        .as_ref()
                        .map_or(true, |sid| &a.schedule_id == sid)
            })
            .map(stored_attempt_to_wire)
            .collect()
    });
    records.sort_by(|a, b| b.created_at_unix_ms.cmp(&a.created_at_unix_ms));
    let truncated = records.len() > limit;
    records.truncate(limit);
    Ok(ListChatExportAttemptsResponse { records, truncated })
}

pub fn handle_get_chat_export_attempt(
    vault: &VaultStore,
    req: GetChatExportAttemptRequest,
) -> Result<ChatExportAttemptRecord, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let attempt_id = parse_uuid_v4(&req.attempt_id, "ATTEMPT_ID_INVALID")?;
    vault
        .read(|s| {
            s.attempts
                .iter()
                .find(|a| a.account_id == account_id && a.attempt_id == attempt_id)
                .map(stored_attempt_to_wire)
        })
        .ok_or_else(|| EngineError::not_found("ATTEMPT_NOT_FOUND"))
}

pub fn handle_retry_chat_export_attempt(
    vault: &VaultStore,
    req: RetryChatExportAttemptRequest,
) -> Result<ChatExportAttemptRecord, EngineError> {
    let account_id = parse_uuid_v4(&req.account_id, "ACCOUNT_ID_INVALID")?;
    let attempt_id = parse_uuid_v4(&req.attempt_id, "ATTEMPT_ID_INVALID")?;
    if req.expected_revision == 0 {
        return Err(EngineError::validation("ATTEMPT_CAS_INVALID"));
    }

    let (attempt, schedule, account) = vault.mutate(|s| {
        let idx = s
            .attempts
            .iter()
            .position(|a| a.account_id == account_id && a.attempt_id == attempt_id)
            .ok_or_else(|| EngineError::not_found("ATTEMPT_NOT_FOUND"))?;
        if s.attempts[idx].revision != req.expected_revision {
            return Err(EngineError::validation("ATTEMPT_CONFLICT"));
        }
        let att = s.attempts[idx].clone();
        let sched = s
            .schedules
            .iter()
            .find(|p| p.account_id == account_id && p.schedule_id == att.schedule_id)
            .cloned();
        let acc = s
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
        Ok((att, sched, acc))
    })?;

    let Some(sched) = schedule else {
        let now = now_unix_ms();
        let updated = vault.mutate(|s| {
            let slot = s
                .attempts
                .iter_mut()
                .find(|a| a.attempt_id == attempt_id)
                .ok_or_else(|| EngineError::not_found("ATTEMPT_NOT_FOUND"))?;
            slot.state = "failed".to_string();
            slot.reason_code = "schedule_deleted".to_string();
            slot.run_id.clear();
            slot.preparation_count = slot.preparation_count.saturating_add(1);
            slot.revision = slot.revision.saturating_add(1);
            slot.updated_at_unix_ms = now.max(slot.created_at_unix_ms);
            Ok(stored_attempt_to_wire(slot))
        })?;
        return Ok(updated);
    };

    let _ = execute_schedule_occurrence(vault, &sched, &account, Some(&attempt))?;
    vault
        .read(|s| {
            s.attempts
                .iter()
                .find(|a| a.attempt_id == attempt_id)
                .map(stored_attempt_to_wire)
        })
        .ok_or_else(|| EngineError::not_found("ATTEMPT_NOT_FOUND"))
}

fn execute_schedule_occurrence(
    vault: &VaultStore,
    schedule: &StoredSchedule,
    account: &StoredAccount,
    existing_attempt: Option<&StoredAttempt>,
) -> Result<StoredSchedule, EngineError> {
    let now = now_unix_ms();
    let occurrence_ms = existing_attempt
        .map(|a| a.occurrence_unix_ms)
        .unwrap_or(now);

    if !account.usable {
        record_failed_or_skipped_attempt(
            vault,
            schedule,
            existing_attempt,
            occurrence_ms,
            "failed",
            "account_unavailable",
        )?;
        return Ok(schedule.clone());
    }

    let layout = match inspect_layout(Path::new(&account.data_source_path)) {
        Ok(l) => l,
        Err(_) => {
            record_failed_or_skipped_attempt(
                vault,
                schedule,
                existing_attempt,
                occurrence_ms,
                "failed",
                "account_unavailable",
            )?;
            return Ok(schedule.clone());
        }
    };
    let snap_dir = vault.paths().snapshot_root.join(&account.id);

    let run_id = new_uuid_v4();
    let artifact_run_dir = vault.paths().artifact_dir.join(&run_id);
    if fs::create_dir_all(&artifact_run_dir).is_err() {
        record_failed_or_skipped_attempt(
            vault,
            schedule,
            existing_attempt,
            occurrence_ms,
            "failed",
            "storage_unavailable",
        )?;
        return Ok(schedule.clone());
    }

    let conv_ids = if schedule.conversation_ids.is_empty() {
        vec![schedule.conversation_id.clone()]
    } else {
        schedule.conversation_ids.clone()
    };

    let (start_ms, end_ms) = match schedule.options.as_ref().map(|o| o.range_mode.as_str()) {
        Some("since-last-success") => {
            if let Some(prev) = schedule.last_success_unix_ms {
                (Some(prev), Some(now))
            } else if schedule.lookback_seconds > 0 {
                (Some(now - (schedule.lookback_seconds as i64) * 1000), Some(now))
            } else {
                (None, None)
            }
        }
        _ => {
            if schedule.lookback_seconds > 0 {
                (Some(now - (schedule.lookback_seconds as i64) * 1000), Some(now))
            } else {
                (None, None)
            }
        }
    };

    let (output_layout, conflict_policy, display_pref, xlsx_columns, avatars, msg_types, media_kinds, voice_transcripts) =
        if let Some(ref opts) = schedule.options {
            let mts = if opts.message_types.is_empty() {
                CHAT_EXPORT_MESSAGE_TYPES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                opts.message_types.clone()
            };
            let cols = if opts.xlsx_columns.is_empty() {
                CHAT_EXPORT_XLSX_DEFAULT_COLUMNS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                opts.xlsx_columns.clone()
            };
            let cp = if opts.conflict_policy.is_empty() {
                "keep-copies".to_string()
            } else {
                opts.conflict_policy.clone()
            };
            (
                opts.output_layout.clone(),
                cp,
                opts.display_name_preference.clone(),
                cols,
                opts.avatars,
                mts,
                opts.media_kinds.clone(),
                opts.voice_transcripts,
            )
        } else {
            let mks = if schedule.include_media {
                CHAT_EXPORT_MEDIA_KINDS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                Vec::new()
            };
            (
                "job-folder".to_string(),
                "keep-copies".to_string(),
                String::new(),
                CHAT_EXPORT_XLSX_DEFAULT_COLUMNS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                false,
                CHAT_EXPORT_MESSAGE_TYPES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                mks,
                true,
            )
        };

    let mut total_artifacts = 0u32;
    let mut had_errors = false;

    for fmt in &schedule.formats {
        let params = DirectExportParams {
            account_id: account.id.clone(),
            conversation_ids: conv_ids.clone(),
            format: fmt.clone(),
            output_directory: artifact_run_dir.clone(),
            start_time_unix_ms: start_ms,
            end_time_unix_ms: end_ms,
            message_types: msg_types.clone(),
            media_kinds: media_kinds.clone(),
            voice_transcripts,
            utc_offset_minutes: 480,
            output_layout: "fixed".to_string(),
            conflict_policy: "overwrite".to_string(),
            display_name_preference: display_pref.clone(),
            xlsx_columns: xlsx_columns.clone(),
            avatars,
        };
        match run_export_job_blocking(account, &layout, &snap_dir, &params) {
            Ok(summary) => {
                total_artifacts = total_artifacts.saturating_add(summary.total_artifacts.max(1));
                if summary.had_errors {
                    had_errors = true;
                }
            }
            Err(_) => {
                had_errors = true;
            }
        }

        // Also mirror to user-selected output_directory when present and writable
        if let Some(ref opts) = schedule.options {
            let user_out = Path::new(&opts.output_directory);
            if user_out.is_absolute() && user_out.is_dir() {
                let user_params = DirectExportParams {
                    output_directory: user_out.to_path_buf(),
                    output_layout: output_layout.clone(),
                    conflict_policy: conflict_policy.clone(),
                    ..params
                };
                if let Err(_) = run_export_job_blocking(account, &layout, &snap_dir, &user_params) {
                    had_errors = true;
                }
            }
        }
    }

    let finished = now_unix_ms().max(now);
    let run_state = if total_artifacts == 0 {
        "failed"
    } else if had_errors {
        "completed_with_errors"
    } else {
        "completed"
    };

    let attempt_id = existing_attempt
        .map(|a| a.attempt_id.clone())
        .unwrap_or_else(new_uuid_v4);

    let updated_sched = vault.mutate(|s| {
        s.runs.push(StoredRun {
            account_id: schedule.account_id.clone(),
            schedule_id: schedule.schedule_id.clone(),
            run_id: run_id.clone(),
            conversation_id: schedule.conversation_id.clone(),
            state: run_state.to_string(),
            created_at_unix_ms: now,
            updated_at_unix_ms: finished,
            finished_at_unix_ms: Some(finished),
            artifact_count: total_artifacts,
        });

        if let Some(slot) = s.attempts.iter_mut().find(|a| a.attempt_id == attempt_id) {
            slot.state = "submitted".to_string();
            slot.reason_code.clear();
            slot.run_id = run_id.clone();
            slot.preparation_count = slot.preparation_count.saturating_add(1);
            slot.revision = slot.revision.saturating_add(1);
            slot.updated_at_unix_ms = finished.max(slot.created_at_unix_ms);
        } else {
            s.attempts.push(StoredAttempt {
                account_id: schedule.account_id.clone(),
                schedule_id: schedule.schedule_id.clone(),
                attempt_id: attempt_id.clone(),
                conversation_id: schedule.conversation_id.clone(),
                occurrence_unix_ms: occurrence_ms,
                state: "submitted".to_string(),
                reason_code: String::new(),
                run_id: run_id.clone(),
                preparation_count: 1,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: finished,
                export_center: schedule.options.is_some(),
            });
        }

        if let Some(sched) = s
            .schedules
            .iter_mut()
            .find(|p| p.account_id == schedule.account_id && p.schedule_id == schedule.schedule_id)
        {
            if total_artifacts > 0 {
                sched.success_count = sched.success_count.saturating_add(1);
                sched.last_success_unix_ms = Some(finished);
            }
            sched.next_run_unix_ms = finished + (sched.interval_seconds as i64) * 1000;
            if (sched.max_runs > 0 && sched.success_count >= sched.max_runs)
                || sched
                    .stop_at_unix_ms
                    .is_some_and(|stop| sched.next_run_unix_ms >= stop)
            {
                sched.enabled = false;
            }
            sched.updated_at_unix_ms = finished.max(sched.created_at_unix_ms);
            Ok(sched.clone())
        } else {
            Ok(schedule.clone())
        }
    })?;

    Ok(updated_sched)
}

fn record_failed_or_skipped_attempt(
    vault: &VaultStore,
    schedule: &StoredSchedule,
    existing_attempt: Option<&StoredAttempt>,
    occurrence_ms: i64,
    state: &str,
    reason_code: &str,
) -> Result<(), EngineError> {
    let now = now_unix_ms();
    let attempt_id = existing_attempt
        .map(|a| a.attempt_id.clone())
        .unwrap_or_else(new_uuid_v4);
    vault.mutate(|s| {
        if let Some(slot) = s.attempts.iter_mut().find(|a| a.attempt_id == attempt_id) {
            slot.state = state.to_string();
            slot.reason_code = reason_code.to_string();
            slot.run_id.clear();
            slot.preparation_count = slot.preparation_count.saturating_add(1);
            slot.revision = slot.revision.saturating_add(1);
            slot.updated_at_unix_ms = now.max(slot.created_at_unix_ms);
        } else {
            s.attempts.push(StoredAttempt {
                account_id: schedule.account_id.clone(),
                schedule_id: schedule.schedule_id.clone(),
                attempt_id: attempt_id.clone(),
                conversation_id: schedule.conversation_id.clone(),
                occurrence_unix_ms: occurrence_ms,
                state: state.to_string(),
                reason_code: reason_code.to_string(),
                run_id: String::new(),
                preparation_count: 1,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                export_center: schedule.options.is_some(),
            });
        }
        Ok(())
    })
}

pub fn spawn_scheduler(vault: Arc<VaultStore>, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            for _ in 0..30 {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                thread::sleep(Duration::from_millis(500));
            }
            if stop.load(Ordering::SeqCst) {
                return;
            }
            let now = now_unix_ms();
            let due: Vec<(StoredSchedule, StoredAccount)> = vault.read(|s| {
                s.schedules
                    .iter()
                    .filter(|p| p.enabled && p.next_run_unix_ms > 0 && p.next_run_unix_ms <= now)
                    .filter_map(|p| {
                        if p.stop_at_unix_ms.is_some_and(|stop| now >= stop)
                            || (p.max_runs > 0 && p.success_count >= p.max_runs)
                        {
                            return None;
                        }
                        s.accounts
                            .iter()
                            .find(|a| a.id == p.account_id && a.usable)
                            .map(|a| (p.clone(), a.clone()))
                    })
                    .collect()
            });
            for (sched, acc) in due {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let _ = execute_schedule_occurrence(&vault, &sched, &acc, None);
            }
        }
    })
}
