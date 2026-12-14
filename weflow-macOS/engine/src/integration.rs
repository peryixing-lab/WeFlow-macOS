use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::accounts::{
    handle_list_accounts, handle_list_contacts, handle_list_conversations, handle_list_messages,
    handle_search_messages, require_open_account,
};
use crate::export::{
    handle_cancel_chat_export, handle_get_chat_export_capabilities, handle_start_chat_export,
    handle_watch_chat_export,
};
use crate::protocol::alpha::engine::v1::{
    call_integration_request, call_integration_response, AuthenticateIntegrationApplicationRequest,
    AuthenticateIntegrationApplicationResponse, CallIntegrationRequest, CallIntegrationResponse,
    CreateIntegrationApplicationRequest, CreateIntegrationApplicationResponse,
    IntegrationApplication, IntegrationGrant, ListIntegrationApplicationsResponse,
    RevokeIntegrationApplicationRequest, RevokeIntegrationApplicationResponse,
};
use crate::protocol::EngineError;
use crate::vault::{new_uuid_v4, now_unix_ms, StoredIntegrationApp, VaultStore};

const ALLOWED_INTEGRATION_OPERATIONS: &[&str] = &[
    "accounts.list",
    "conversations.list",
    "contacts.list",
    "messages.list",
    "messages.search",
    "exports.start",
];

static INTEGRATION_JOB_OWNERS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn job_owners() -> &'static Mutex<HashMap<String, String>> {
    INTEGRATION_JOB_OWNERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn sha256_hex(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex::encode(h.finalize())
}

fn to_wire_application(app: &StoredIntegrationApp) -> IntegrationApplication {
    IntegrationApplication {
        id: app.id.clone(),
        grant: Some(IntegrationGrant {
            name: app.name.clone(),
            account_id: app.account_id.clone(),
            all_conversations: app.all_conversations,
            conversation_ids: app.conversation_ids.clone(),
            operations: app.operations.clone(),
            start_time_unix_ms: app.start_time_unix_ms,
            end_time_unix_ms: app.end_time_unix_ms,
            expires_at: app.expires_at,
        }),
        created_at: app.created_at,
        revoked_at: app.revoked_at,
    }
}

pub fn handle_create_integration_application(
    vault: &VaultStore,
    req: CreateIntegrationApplicationRequest,
) -> Result<CreateIntegrationApplicationResponse, EngineError> {
    let grant = req
        .grant
        .ok_or_else(|| EngineError::validation("INTEGRATION_GRANT_REQUIRED"))?;
    let name = grant.name.trim().to_string();
    if name.is_empty() || name.len() > 128 {
        return Err(EngineError::validation("INTEGRATION_NAME_INVALID"));
    }
    let account_id = grant.account_id.trim().to_string();
    if account_id.is_empty() {
        return Err(EngineError::validation("ACCOUNT_ID_REQUIRED"));
    }
    if grant.operations.is_empty() {
        return Err(EngineError::validation("INTEGRATION_OPERATIONS_REQUIRED"));
    }
    let mut ops = Vec::with_capacity(grant.operations.len());
    let mut seen_ops = HashSet::new();
    for op in grant.operations {
        if !ALLOWED_INTEGRATION_OPERATIONS.contains(&op.as_str()) {
            return Err(EngineError::validation("INTEGRATION_OPERATION_INVALID"));
        }
        if seen_ops.insert(op.clone()) {
            ops.push(op);
        }
    }

    let now = now_unix_ms();
    if grant.expires_at <= now {
        return Err(EngineError::validation("INTEGRATION_EXPIRES_INVALID"));
    }
    if let (Some(s), Some(e)) = (grant.start_time_unix_ms, grant.end_time_unix_ms) {
        if s < 0 || e < s {
            return Err(EngineError::validation("INTEGRATION_TIME_RANGE_INVALID"));
        }
    }

    let conv_ids: Vec<String> = if grant.all_conversations {
        Vec::new()
    } else {
        grant
            .conversation_ids
            .into_iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect()
    };
    if !grant.all_conversations && conv_ids.is_empty() {
        return Err(EngineError::validation("INTEGRATION_CONVERSATIONS_REQUIRED"));
    }

    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);
    let credential = format!("wfi_{}", URL_SAFE_NO_PAD.encode(random));
    let app_id = new_uuid_v4();

    let stored = StoredIntegrationApp {
        id: app_id,
        name,
        account_id,
        all_conversations: grant.all_conversations,
        conversation_ids: conv_ids,
        operations: ops,
        start_time_unix_ms: grant.start_time_unix_ms,
        end_time_unix_ms: grant.end_time_unix_ms,
        expires_at: grant.expires_at,
        created_at: now,
        revoked_at: None,
        credential_sha256: sha256_hex(&credential),
    };

    let wire = vault.mutate(|s| {
        if !s.accounts.iter().any(|a| a.id == stored.account_id) {
            return Err(EngineError::not_found("ACCOUNT_NOT_FOUND"));
        }
        s.applications.push(stored.clone());
        Ok(to_wire_application(&stored))
    })?;

    Ok(CreateIntegrationApplicationResponse {
        application: Some(wire),
        credential,
    })
}

pub fn handle_list_integration_applications(
    vault: &VaultStore,
) -> ListIntegrationApplicationsResponse {
    let apps = vault.read(|s| {
        s.applications
            .iter()
            .map(to_wire_application)
            .collect()
    });
    ListIntegrationApplicationsResponse { applications: apps }
}

fn verify_credential(
    vault: &VaultStore,
    credential: &str,
) -> Result<(StoredIntegrationApp, u64), EngineError> {
    let trimmed = credential.trim();
    if trimmed.is_empty() {
        return Err(EngineError::new("UNAUTHORIZED", "auth"));
    }
    let digest = sha256_hex(trimmed);
    let now = now_unix_ms();

    vault.read(|s| {
        let app = s
            .applications
            .iter()
            .find(|a| a.credential_sha256 == digest)
            .cloned()
            .ok_or_else(|| EngineError::new("UNAUTHORIZED", "auth"))?;
        if app.revoked_at.is_some() || app.expires_at <= now {
            return Err(EngineError::new("AUTHORIZATION_REVOKED", "auth"));
        }
        let gen = s
            .accounts
            .iter()
            .find(|a| a.id == app.account_id)
            .map(|a| a.active_handle_generation)
            .unwrap_or(0);
        Ok((app, gen))
    })
}

pub fn handle_authenticate_integration_application(
    vault: &VaultStore,
    req: AuthenticateIntegrationApplicationRequest,
) -> Result<AuthenticateIntegrationApplicationResponse, EngineError> {
    let (app, active_handle_generation) = verify_credential(vault, &req.credential)?;
    Ok(AuthenticateIntegrationApplicationResponse {
        application: Some(to_wire_application(&app)),
        active_handle_generation,
    })
}

pub fn handle_revoke_integration_application(
    vault: &VaultStore,
    req: RevokeIntegrationApplicationRequest,
) -> Result<RevokeIntegrationApplicationResponse, EngineError> {
    let app_id = req.application_id.trim();
    if app_id.is_empty() {
        return Err(EngineError::validation("APPLICATION_ID_REQUIRED"));
    }
    let now = now_unix_ms();
    vault.mutate(|s| {
        let app = s
            .applications
            .iter_mut()
            .find(|a| a.id == app_id)
            .ok_or_else(|| EngineError::not_found("APPLICATION_NOT_FOUND"))?;
        if app.revoked_at.is_none() {
            app.revoked_at = Some(now);
        }
        Ok(())
    })?;
    Ok(RevokeIntegrationApplicationResponse { revoked: true })
}

fn require_op(app: &StoredIntegrationApp, op: &str) -> Result<(), EngineError> {
    if app.operations.iter().any(|o| o == op) {
        Ok(())
    } else {
        Err(EngineError::new("INTEGRATION_OPERATION_FORBIDDEN", "auth"))
    }
}

fn require_account_match(app: &StoredIntegrationApp, account_id: &str) -> Result<(), EngineError> {
    if account_id.trim() != app.account_id {
        return Err(EngineError::new("ACCOUNT_NOT_ACTIVE", "auth"));
    }
    Ok(())
}

fn require_conv_allowed(app: &StoredIntegrationApp, conv_id: &str) -> Result<(), EngineError> {
    if app.all_conversations {
        return Ok(());
    }
    if app.conversation_ids.iter().any(|c| c == conv_id) {
        Ok(())
    } else {
        Err(EngineError::new("CONVERSATION_NOT_GRANTED", "auth"))
    }
}

fn check_time_bounds(
    app: &StoredIntegrationApp,
    req_start: Option<i64>,
    req_end: Option<i64>,
) -> Result<(), EngineError> {
    if let Some(gs) = app.start_time_unix_ms {
        match req_start {
            Some(rs) if rs < gs => return Err(EngineError::new("TIME_RANGE_EXCEEDED", "auth")),
            None => return Err(EngineError::new("TIME_RANGE_EXCEEDED", "auth")),
            _ => {}
        }
    }
    if let Some(ge) = app.end_time_unix_ms {
        match req_end {
            Some(re) if re > ge => return Err(EngineError::new("TIME_RANGE_EXCEEDED", "auth")),
            None => return Err(EngineError::new("TIME_RANGE_EXCEEDED", "auth")),
            _ => {}
        }
    }
    Ok(())
}

pub fn handle_call_integration(
    vault: &Arc<VaultStore>,
    req: CallIntegrationRequest,
) -> Result<CallIntegrationResponse, EngineError> {
    let (app, _) = verify_credential(vault, &req.credential)?;
    if app.id != req.application_id.trim() {
        return Err(EngineError::new("UNAUTHORIZED", "auth"));
    }
    let _ = require_open_account(vault, &app.account_id)?;

    let inner = req
        .request
        .ok_or_else(|| EngineError::validation("INTEGRATION_REQUEST_EMPTY"))?;

    let resp = match inner {
        call_integration_request::Request::ListAccounts(_) => {
            require_op(&app, "accounts.list")?;
            let mut res = handle_list_accounts(vault);
            res.accounts.retain(|a| a.id == app.account_id);
            call_integration_response::Response::ListAccounts(res)
        }
        call_integration_request::Request::ListConversations(mut r) => {
            require_op(&app, "conversations.list")?;
            require_account_match(&app, &r.account_id)?;
            r.account_id = app.account_id.clone();
            let mut res = handle_list_conversations(vault, r)?;
            if !app.all_conversations {
                let allowed: HashSet<&str> =
                    app.conversation_ids.iter().map(|s| s.as_str()).collect();
                res.items.retain(|c| allowed.contains(c.id.as_str()));
            }
            call_integration_response::Response::ListConversations(res)
        }
        call_integration_request::Request::ListContacts(r) => {
            require_op(&app, "contacts.list")?;
            require_account_match(&app, &r.account_id)?;
            let res = handle_list_contacts(vault, r)?;
            call_integration_response::Response::ListContacts(res)
        }
        call_integration_request::Request::ListMessages(r) => {
            require_op(&app, "messages.list")?;
            require_account_match(&app, &r.account_id)?;
            require_conv_allowed(&app, &r.conversation_id)?;
            let eff_start = r.after_unix_ms.map(|v| v.saturating_add(1));
            let eff_end = r.before_unix_ms.map(|v| v.saturating_sub(1));
            check_time_bounds(&app, eff_start, eff_end)?;
            let res = handle_list_messages(vault, r)?;
            call_integration_response::Response::ListMessages(res)
        }
        call_integration_request::Request::SearchMessages(r) => {
            require_op(&app, "messages.search")?;
            require_account_match(&app, &r.account_id)?;
            require_conv_allowed(&app, &r.conversation_id)?;
            check_time_bounds(&app, r.from_unix_ms, r.to_unix_ms)?;
            let res = handle_search_messages(vault, r)?;
            call_integration_response::Response::SearchMessages(res)
        }
        call_integration_request::Request::GetChatExportCapabilities(_) => {
            require_op(&app, "exports.start")?;
            let res = handle_get_chat_export_capabilities();
            call_integration_response::Response::GetChatExportCapabilities(res)
        }
        call_integration_request::Request::StartChatExport(r) => {
            require_op(&app, "exports.start")?;
            require_account_match(&app, &r.account_id)?;
            if r.conversation_ids.is_empty() {
                return Err(EngineError::validation("CONVERSATION_IDS_INVALID"));
            }
            for cid in &r.conversation_ids {
                require_conv_allowed(&app, cid)?;
            }
            check_time_bounds(&app, r.start_time_unix_ms, r.end_time_unix_ms)?;
            let res = handle_start_chat_export(vault, r)?;
            job_owners()
                .lock()
                .unwrap()
                .insert(res.job_id.clone(), app.id.clone());
            call_integration_response::Response::StartChatExport(res)
        }
        call_integration_request::Request::WatchChatExport(r) => {
            require_op(&app, "exports.start")?;
            if job_owners().lock().unwrap().get(r.job_id.trim()) != Some(&app.id) {
                return Err(EngineError::new("UNAUTHORIZED", "auth"));
            }
            let res = handle_watch_chat_export(r)?;
            call_integration_response::Response::WatchChatExport(res)
        }
        call_integration_request::Request::CancelChatExport(r) => {
            require_op(&app, "exports.start")?;
            if job_owners().lock().unwrap().get(r.job_id.trim()) != Some(&app.id) {
                return Err(EngineError::new("UNAUTHORIZED", "auth"));
            }
            let res = handle_cancel_chat_export(r)?;
            call_integration_response::Response::CancelChatExport(res)
        }
    };

    Ok(CallIntegrationResponse {
        response: Some(resp),
    })
}
