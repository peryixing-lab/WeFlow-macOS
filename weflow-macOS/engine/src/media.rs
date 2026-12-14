use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes128;
use md5::{Digest, Md5};
use walkdir::WalkDir;

use crate::protocol::alpha::engine::v1::{
    ClearImageKeyRequest, ClearImageKeyResponse, ConfigureImageKeyRequest,
    ConfigureImageKeyResponse, GetImageMediaStatusRequest, GetImageMediaStatusResponse,
    ImageKeyConfigureMode, ImageMediaStatus,
};
use crate::protocol::alpha::key::v1::ImageKeyCandidateEvidence;
use crate::protocol::EngineError;
use crate::vault::VaultStore;
use crate::wcdb::inspect_layout;

const V1_MAGIC: [u8; 6] = [0x07, 0x08, 0x56, 0x31, 0x08, 0x07];
const V2_MAGIC: [u8; 6] = [0x07, 0x08, 0x56, 0x32, 0x08, 0x07];
const V1_DEFAULT_AES_KEY: &[u8; 16] = b"cfcd208495d565ef";

#[derive(Debug, Clone)]
pub struct DecryptedImage {
    pub bytes: Vec<u8>,
    pub ext: &'static str,
    pub mime: &'static str,
}

pub fn detect_raster_format(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(("jpg", "image/jpeg"));
    }
    if bytes.len() >= 8 && bytes[0..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(("png", "image/png"));
    }
    if bytes.len() >= 6 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        return Some(("gif", "image/gif"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("webp", "image/webp"));
    }
    if bytes.len() >= 14 && bytes[0] == b'B' && bytes[1] == b'M' {
        return Some(("bmp", "image/bmp"));
    }
    None
}

pub fn is_wxgf_format(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[0..4] == b"wxgf"
}

pub(crate) fn detect_decrypted_media_format(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if let Some(raster) = detect_raster_format(bytes) {
        return Some(raster);
    }
    if is_wxgf_format(bytes) {
        return Some(("wxgf", "image/wxgf"));
    }
    None
}

pub fn derive_xor_key_from_legacy_dat(bytes: &[u8]) -> Option<u8> {
    if bytes.len() < 8 {
        return None;
    }
    let prefixes: &[&[u8]] = &[
        &[0xFF, 0xD8, 0xFF],
        &[0x89, 0x50, 0x4E, 0x47],
        &[0x47, 0x49, 0x46, 0x38],
        &[0x52, 0x49, 0x46, 0x46],
        &[0x42, 0x4D],
    ];
    for prefix in prefixes {
        let key = bytes[0] ^ prefix[0];
        if prefix
            .iter()
            .enumerate()
            .all(|(i, expected)| (bytes[i] ^ key) == *expected)
        {
            return Some(key);
        }
    }
    None
}

pub fn derive_xor_key_from_v4_tail(bytes: &[u8]) -> Option<u8> {
    if bytes.len() < 17 || (&bytes[0..6] != &V1_MAGIC && &bytes[0..6] != &V2_MAGIC) {
        return None;
    }
    let xor_size = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    if xor_size < 2 || bytes.len() < xor_size {
        return None;
    }
    let n = bytes.len();
    let k1 = bytes[n - 2] ^ 0xFF;
    let k2 = bytes[n - 1] ^ 0xD9;
    if k1 == k2 {
        return Some(k1);
    }
    if xor_size >= 4 && n >= 4 {
        let png_end: [u8; 4] = [0xAE, 0x42, 0x60, 0x82];
        let pk = bytes[n - 4] ^ png_end[0];
        if (1..4).all(|i| (bytes[n - 4 + i] ^ png_end[i]) == pk) {
            return Some(pk);
        }
    }
    None
}

/// Mirrors WeChat 4.x `GetXorKey(uin)`:
/// returns the first non-zero byte among `uin`, `uin >> 1`, `uin >> 2`, `uin >> 3`.
pub fn derive_xor_key_from_uin(uin: u64) -> Option<u8> {
    for shift in 0..4 {
        let b = ((uin >> shift) & 0xff) as u8;
        if b != 0 {
            return Some(b);
        }
    }
    None
}

fn vote_xor_key(samples: &[Vec<u8>]) -> Option<u8> {
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for bytes in samples {
        let k = if bytes.len() >= 15 && (&bytes[0..6] == &V1_MAGIC || &bytes[0..6] == &V2_MAGIC) {
            derive_xor_key_from_v4_tail(bytes)
        } else {
            derive_xor_key_from_legacy_dat(bytes)
        };
        if let Some(key) = k {
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .max_by(|(ka, ca), (kb, cb)| ca.cmp(cb).then_with(|| kb.cmp(ka)))
        .map(|(k, _)| k)
}

fn aes_128_ecb_decrypt(
    ciphertext: &[u8],
    key: &[u8; 16],
    require_pkcs7: bool,
) -> Result<Vec<u8>, ()> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }
    if ciphertext.len() % 16 != 0 {
        return Err(());
    }
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut out = ciphertext.to_vec();
    for chunk in out.chunks_exact_mut(16) {
        let block = GenericArray::from_mut_slice(chunk);
        cipher.decrypt_block(block);
    }
    let mut unpadded = false;
    if let Some(&pad_len) = out.last() {
        let p = pad_len as usize;
        if (1..=16).contains(&p)
            && out.len() >= p
            && out[out.len() - p..].iter().all(|&b| b == pad_len)
        {
            out.truncate(out.len() - p);
            unpadded = true;
        }
    }
    if require_pkcs7 && !unpadded {
        return Err(());
    }
    Ok(out)
}

pub fn decrypt_dat_bytes(
    bytes: &[u8],
    xor_key: Option<u8>,
    aes_key: Option<&[u8]>,
) -> Result<DecryptedImage, &'static str> {
    if let Some((ext, mime)) = detect_raster_format(bytes) {
        return Ok(DecryptedImage {
            bytes: bytes.to_vec(),
            ext,
            mime,
        });
    }

    if bytes.len() >= 15 && (&bytes[0..6] == &V1_MAGIC || &bytes[0..6] == &V2_MAGIC) {
        let is_v1 = &bytes[0..6] == &V1_MAGIC;
        let aes_raw_size = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        let xor_size = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        let header_len = 15usize;
        let pkcs7_padded = if aes_raw_size == 0 {
            0
        } else {
            ((aes_raw_size / 16) + 1) * 16
        };
        let ceil16_padded = if aes_raw_size == 0 {
            0
        } else {
            ((aes_raw_size + 15) / 16) * 16
        };

        let (aes_padded, require_pkcs7) =
            if header_len.saturating_add(pkcs7_padded).saturating_add(xor_size) <= bytes.len() {
                (pkcs7_padded, aes_raw_size > 0)
            } else if header_len.saturating_add(ceil16_padded).saturating_add(xor_size)
                <= bytes.len()
            {
                (ceil16_padded, false)
            } else {
                return Err("invalid_payload");
            };

        let key_16: [u8; 16] = if let Some(k) = aes_key {
            if k.len() != 16 {
                return Err("missing_key");
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(k);
            arr
        } else if is_v1 {
            *V1_DEFAULT_AES_KEY
        } else {
            return Err("missing_key");
        };

        let aes_slice = &bytes[header_len..header_len + aes_padded];
        let decrypted_head =
            aes_128_ecb_decrypt(aes_slice, &key_16, require_pkcs7).map_err(|_| "invalid_payload")?;
        if require_pkcs7 && decrypted_head.len() != aes_raw_size {
            return Err("invalid_payload");
        }

        let raw_start = header_len + aes_padded;
        let raw_end = bytes.len() - xor_size;
        let effective_xor = xor_key.or_else(|| derive_xor_key_from_v4_tail(bytes)).unwrap_or(0);

        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(&decrypted_head);
        out.extend_from_slice(&bytes[raw_start..raw_end]);
        for &b in &bytes[raw_end..] {
            out.push(b ^ effective_xor);
        }

        let Some((ext, mime)) = detect_decrypted_media_format(&out) else {
            return Err("invalid_payload");
        };
        return Ok(DecryptedImage {
            bytes: out,
            ext,
            mime,
        });
    }

    // Legacy single-byte XOR `.dat`
    let key = xor_key
        .or_else(|| derive_xor_key_from_legacy_dat(bytes))
        .ok_or("missing_key")?;
    let out: Vec<u8> = bytes.iter().map(|&b| b ^ key).collect();
    let Some((ext, mime)) = detect_raster_format(&out) else {
        return Err("invalid_payload");
    };
    Ok(DecryptedImage {
        bytes: out,
        ext,
        mime,
    })
}

pub fn find_sample_dat_files(account_dir: &Path, limit: usize) -> Vec<PathBuf> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let roots = [
        account_dir.join("msg").join("attach"),
        account_dir.join("FileStorage").join("Image"),
        account_dir.join("FileStorage").join("Image2"),
        account_dir.join("msg"),
        account_dir.join("cache"),
    ];
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .max_depth(6)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("dat"))
                    .unwrap_or(false)
            {
                let buf = path.to_path_buf();
                if seen.insert(buf.clone()) {
                    results.push(buf);
                    if results.len() >= limit {
                        return results;
                    }
                }
            }
        }
    }
    results
}

#[derive(Debug, Clone)]
pub struct DerivedImageKeys {
    pub xor_key: u8,
    pub aes_key: Vec<u8>,
    pub sample_uri: String,
    pub checked: u32,
    pub matched: u32,
    pub provider: &'static str,
}

fn md5_lower_hex(input: &str) -> String {
    let digest = Md5::digest(input.as_bytes());
    hex::encode(digest)
}

fn split_account_folder_name(folder: &str) -> (Option<String>, Option<String>) {
    let Some((prefix, suffix)) = folder.rsplit_once('_') else {
        return (None, None);
    };
    if prefix.is_empty()
        || suffix.len() != 4
        || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return (None, None);
    }
    (Some(prefix.to_string()), Some(suffix.to_ascii_lowercase()))
}

fn collect_wechat_documents_roots(account_dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    if let Some(doc_root) = account_dir.parent().and_then(|p| p.parent()) {
        if doc_root.is_dir() && seen.insert(doc_root.to_path_buf()) {
            roots.push(doc_root.to_path_buf());
        }
    }
    let container_docs = crate::key_extract::resolve_real_user_home()
        .join("Library")
        .join("Containers")
        .join("com.tencent.xinWeChat")
        .join("Data")
        .join("Documents");
    if container_docs.is_dir() && seen.insert(container_docs.clone()) {
        roots.push(container_docs);
    }
    roots
}

fn extract_uin_from_kvcomm_filename(name: &str) -> Option<u64> {
    let rest = name
        .strip_prefix("key_reportnow_")
        .or_else(|| name.strip_prefix("key_"))
        .or_else(|| name.strip_prefix("reportnow_"))
        .or_else(|| name.strip_prefix("monitordata_"))
        .unwrap_or(name);
    let token = rest.split('_').next()?;
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<u64>().ok().filter(|&v| v > 0)
}

fn collect_uin_candidates(doc_roots: &[PathBuf], uin_md5_prefix: Option<&str>) -> Vec<u64> {
    let mut uin_set = HashSet::new();
    for doc_root in doc_roots {
        let mut scan_dirs = vec![
            doc_root.join("app_data").join("net").join("kvcomm"),
            doc_root.join("app_data").join("ilink").join("kvcomm"),
        ];
        let radium_ilink = doc_root.join("app_data").join("radium").join("ilink");
        if let Ok(entries) = fs::read_dir(&radium_ilink) {
            for entry in entries.flatten() {
                let kv = entry.path().join("kvcomm");
                if kv.is_dir() {
                    scan_dirs.push(kv);
                }
            }
        }
        for dir in scan_dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if let Some(uin) = extract_uin_from_kvcomm_filename(name) {
                    uin_set.insert(uin);
                }
            }
        }
    }

    let mut uins: Vec<u64> = uin_set.into_iter().collect();
    uins.sort_unstable();
    if let Some(prefix) = uin_md5_prefix {
        uins.sort_by_key(|uin| {
            let matches = md5_lower_hex(&uin.to_string()).starts_with(prefix);
            (!matches, *uin)
        });
    }
    uins
}

fn collect_username_candidates(
    account_dir: &Path,
    subject_id: Option<&str>,
    doc_roots: &[PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |val: String| {
        let trimmed = val.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    };

    if let Some(folder) = account_dir.file_name().and_then(|s| s.to_str()) {
        if let (Some(base), _) = split_account_folder_name(folder) {
            push(base);
        }
    }
    if let Some(subj) = subject_id {
        if let (Some(base), _) = split_account_folder_name(subj.trim()) {
            push(base);
        }
        push(subj.to_string());
    }
    if let Some(folder) = account_dir.file_name().and_then(|s| s.to_str()) {
        push(folder.to_string());
    }
    for doc_root in doc_roots {
        let login_dir = doc_root.join("app_data").join("login");
        let Ok(entries) = fs::read_dir(&login_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    push(name.to_string());
                }
            }
        }
    }
    out
}

pub fn auto_derive_image_keys(
    account_dir: &Path,
    subject_id: Option<&str>,
) -> Result<DerivedImageKeys, EngineError> {
    let sample_paths = find_sample_dat_files(account_dir, 32);
    if sample_paths.is_empty() {
        return Err(EngineError::validation("IMAGE_KEY_TEMPLATE_NOT_FOUND"));
    }

    let mut samples: Vec<Vec<u8>> = Vec::new();
    let mut first_sample_uri: Option<String> = None;
    for path in &sample_paths {
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > 20 * 1024 * 1024 {
            continue;
        }
        if first_sample_uri.is_none() {
            first_sample_uri = Some(path.to_string_lossy().to_string());
        }
        samples.push(bytes);
    }
    if samples.is_empty() {
        return Err(EngineError::validation("IMAGE_KEY_TEMPLATE_NOT_FOUND"));
    }

    let sample_uri = first_sample_uri.unwrap_or_default();
    let checked = samples.len() as u32;
    let derived_xor = vote_xor_key(&samples);
    let has_v2 = samples
        .iter()
        .any(|b| b.len() >= 15 && &b[0..6] == &V2_MAGIC);

    if has_v2 {
        let doc_roots = collect_wechat_documents_roots(account_dir);
        let uin_md5_prefix = account_dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|f| split_account_folder_name(f).1);
        let uins = collect_uin_candidates(&doc_roots, uin_md5_prefix.as_deref());
        let usernames = collect_username_candidates(account_dir, subject_id, &doc_roots);

        for uin in uins {
            let xor_cand = derived_xor.or_else(|| derive_xor_key_from_uin(uin)).unwrap_or(0);
            for username in &usernames {
                let hash_hex = md5_lower_hex(&format!("{uin}{username}"));
                let aes_key = hash_hex.as_bytes()[..16].to_vec();
                let matched = samples
                    .iter()
                    .filter(|b| decrypt_dat_bytes(b, Some(xor_cand), Some(&aes_key)).is_ok())
                    .count() as u32;
                if matched > 0 {
                    return Ok(DerivedImageKeys {
                        xor_key: xor_cand,
                        aes_key,
                        sample_uri,
                        checked,
                        matched,
                        provider: "macos-v2-derived",
                    });
                }
            }
        }
    }

    // Fallback for V1 `.dat` and legacy single-byte XOR `.dat`
    let v1_xor = derived_xor.unwrap_or(0);
    let matched = samples
        .iter()
        .filter(|b| decrypt_dat_bytes(b, Some(v1_xor), Some(V1_DEFAULT_AES_KEY)).is_ok())
        .count() as u32;
    if matched > 0 {
        return Ok(DerivedImageKeys {
            xor_key: v1_xor,
            aes_key: V1_DEFAULT_AES_KEY.to_vec(),
            sample_uri,
            checked,
            matched,
            provider: "macos-auto",
        });
    }

    Err(EngineError::validation("IMAGE_KEY_SCAN_NO_MATCH"))
}

fn verify_samples(
    account_dir: &Path,
    xor_key: Option<u8>,
    aes_key: Option<&[u8]>,
) -> (usize, usize, Option<PathBuf>) {
    let samples = find_sample_dat_files(account_dir, 12);
    let mut checked = 0usize;
    let mut matched = 0usize;
    let mut first_sample = None;
    for path in samples {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > 20 * 1024 * 1024 {
            continue;
        }
        checked += 1;
        if first_sample.is_none() {
            first_sample = Some(path.clone());
        }
        if decrypt_dat_bytes(&bytes, xor_key, aes_key).is_ok() {
            matched += 1;
        }
    }
    (checked, matched, first_sample)
}

fn build_status(
    detected: bool,
    enabled: bool,
    verified: bool,
    sample_uri: String,
    error_code: String,
) -> ImageMediaStatus {
    ImageMediaStatus {
        detected,
        usable: enabled && (verified || !detected),
        enabled,
        verified,
        automatic_supported: true,
        provider: "macos-local".to_string(),
        sample_uri,
        error_code,
        memory_scan_supported: false,
    }
}

pub fn handle_get_image_media_status(
    vault: &VaultStore,
    req: GetImageMediaStatusRequest,
) -> Result<GetImageMediaStatusResponse, EngineError> {
    let account_id = req.account_id.trim();
    if account_id.is_empty() {
        return Err(EngineError::validation("IMAGE_MEDIA_REQUEST_INVALID"));
    }
    let account = vault
        .read(|s| s.accounts.iter().find(|a| a.id == account_id).cloned())
        .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;

    let layout = inspect_layout(Path::new(&account.data_source_path)).ok();
    let enabled = account.image_xor_key.is_some() || account.image_aes_key.is_some();
    let mut verified = false;
    let mut detected = enabled;
    let mut sample_uri = account.image_sample_uri.clone();
    let mut error_code = String::new();

    if let Some(ref l) = layout {
        let samples = find_sample_dat_files(&l.account_dir, 6);
        if !samples.is_empty() {
            detected = true;
            if sample_uri.is_empty() {
                sample_uri = samples[0].to_string_lossy().to_string();
            }
            if req.verify_sample && enabled {
                let (checked, matched, _) = verify_samples(
                    &l.account_dir,
                    account.image_xor_key,
                    account.image_aes_key.as_deref(),
                );
                verified = matched > 0;
                if checked > 0 && matched == 0 {
                    error_code = "IMAGE_KEY_VERIFICATION_FAILED".to_string();
                }
            }
        } else if enabled {
            verified = true;
        }
    }

    Ok(GetImageMediaStatusResponse {
        status: Some(build_status(detected, enabled, verified, sample_uri, error_code)),
    })
}

pub fn handle_configure_image_key(
    vault: &VaultStore,
    req: ConfigureImageKeyRequest,
) -> Result<ConfigureImageKeyResponse, EngineError> {
    let account_id = req.account_id.trim().to_string();
    if account_id.is_empty() {
        return Err(EngineError::validation("IMAGE_KEY_REQUEST_INVALID"));
    }

    let mode = ImageKeyConfigureMode::try_from(req.mode).unwrap_or(ImageKeyConfigureMode::Unspecified);

    let account = vault
        .read(|s| s.accounts.iter().find(|a| a.id == account_id).cloned())
        .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;

    let layout = inspect_layout(Path::new(&account.data_source_path))?;

    match mode {
        ImageKeyConfigureMode::Manual => {
            if req.xor_key > 255 || req.aes_key.len() != 16 {
                return Err(EngineError::validation("IMAGE_KEY_REQUEST_INVALID"));
            }
            let xor_key = req.xor_key as u8;
            let aes_key = req.aes_key.clone();
            let (checked, matched, first_sample) =
                verify_samples(&layout.account_dir, Some(xor_key), Some(&aes_key));
            let sample_uri = first_sample
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();

            vault.mutate(|state| {
                let acc = state
                    .accounts
                    .iter_mut()
                    .find(|a| a.id == account_id)
                    .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
                acc.image_xor_key = Some(xor_key);
                acc.image_aes_key = Some(aes_key.clone());
                acc.image_sample_uri = sample_uri.clone();
                Ok(())
            })?;

            let verified = matched > 0 || checked == 0;
            let error_code = if checked > 0 && matched == 0 {
                "IMAGE_KEY_VERIFICATION_FAILED".to_string()
            } else {
                String::new()
            };

            Ok(ConfigureImageKeyResponse {
                status: Some(build_status(
                    true,
                    true,
                    verified,
                    sample_uri,
                    error_code,
                )),
                evidence: Some(ImageKeyCandidateEvidence {
                    provider: "macos-manual".to_string(),
                    dat_magic_verified: matched > 0,
                    verification: if matched > 0 {
                        "sample-verified".to_string()
                    } else {
                        "saved".to_string()
                    },
                    templates_checked: checked as u32,
                    matching_templates: matched as u32,
                    evidence_digest: Vec::new(),
                }),
            })
        }
        ImageKeyConfigureMode::Auto | ImageKeyConfigureMode::Memory => {
            let subject_hint = if account.subject_id.trim().is_empty() {
                None
            } else {
                Some(account.subject_id.as_str())
            };
            let derived = auto_derive_image_keys(&layout.account_dir, subject_hint)?;

            vault.mutate(|state| {
                let acc = state
                    .accounts
                    .iter_mut()
                    .find(|a| a.id == account_id)
                    .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
                acc.image_xor_key = Some(derived.xor_key);
                acc.image_aes_key = Some(derived.aes_key.clone());
                acc.image_sample_uri = derived.sample_uri.clone();
                Ok(())
            })?;

            Ok(ConfigureImageKeyResponse {
                status: Some(build_status(true, true, true, derived.sample_uri, String::new())),
                evidence: Some(ImageKeyCandidateEvidence {
                    provider: derived.provider.to_string(),
                    dat_magic_verified: true,
                    verification: "sample-verified".to_string(),
                    templates_checked: derived.checked,
                    matching_templates: derived.matched,
                    evidence_digest: Vec::new(),
                }),
            })
        }
        ImageKeyConfigureMode::Unspecified => {
            Err(EngineError::validation("IMAGE_KEY_REQUEST_INVALID"))
        }
    }
}

pub fn aes_128_cbc_decrypt(
    ciphertext: &[u8],
    key: &[u8; 16],
    iv: &[u8; 16],
) -> Result<Vec<u8>, ()> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(());
    }
    let cipher = Aes128::new(GenericArray::from_slice(key));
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
    let Some(&pad_len) = out.last() else {
        return Err(());
    };
    let p = pad_len as usize;
    if !(1..=16).contains(&p)
        || out.len() < p
        || !out[out.len() - p..].iter().all(|&b| b == pad_len)
    {
        return Err(());
    }
    out.truncate(out.len() - p);
    Ok(out)
}

pub fn derive_emoticon_aes_key_candidates(
    account_dir: &Path,
    subject_id: Option<&str>,
) -> Vec<[u8; 16]> {
    let doc_roots = collect_wechat_documents_roots(account_dir);
    let uin_md5_prefix = account_dir
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|f| split_account_folder_name(f).1);
    let uins = collect_uin_candidates(&doc_roots, uin_md5_prefix.as_deref());
    let usernames = collect_username_candidates(account_dir, subject_id, &doc_roots);

    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for uin in uins {
        for username in &usernames {
            let digest = Md5::digest(format!("{uin}{username}EMOTICON").as_bytes());
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&digest[..16]);
            if seen.insert(arr) {
                keys.push(arr);
            }
        }
    }
    keys
}

pub fn decrypt_emoticon_bytes(raw: &[u8], keys: &[[u8; 16]]) -> Option<DecryptedImage> {
    if let Some((ext, mime)) = detect_decrypted_media_format(raw) {
        return Some(DecryptedImage {
            bytes: raw.to_vec(),
            ext,
            mime,
        });
    }
    if raw.len() < 16 || raw.len() % 16 != 0 {
        return None;
    }
    for key in keys {
        let Ok(dec) = aes_128_cbc_decrypt(raw, key, key) else {
            continue;
        };
        if let Some((ext, mime)) = detect_decrypted_media_format(&dec) {
            return Some(DecryptedImage {
                bytes: dec,
                ext,
                mime,
            });
        }
    }
    None
}

pub fn decrypt_emoticon_store_bundle(raw: &[u8], keys: &[[u8; 16]]) -> Option<Vec<u8>> {
    if detect_decrypted_media_format(raw).is_some() {
        return Some(raw.to_vec());
    }
    if raw.len() < 16 || raw.len() % 16 != 0 {
        return None;
    }
    for key in keys {
        let Ok(dec) = aes_128_cbc_decrypt(raw, key, key) else {
            continue;
        };
        if detect_decrypted_media_format(&dec).is_some() {
            return Some(dec);
        }
    }
    None
}

fn find_hevc_start_offset(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(5)
        .position(|w| w == [0x00, 0x00, 0x00, 0x01, 0x40])
        .or_else(|| {
            bytes
                .windows(4)
                .position(|w| w == [0x00, 0x00, 0x01, 0x40])
        })
        .or_else(|| {
            bytes
                .windows(4)
                .position(|w| w == [0x00, 0x00, 0x00, 0x01])
        })
}

fn run_ffmpeg_pipe(ffmpeg_path: &Path, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new(ffmpeg_path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let output = std::thread::scope(|s| {
        s.spawn(move || {
            let _ = stdin.write_all(input);
            drop(stdin);
        });
        child.wait_with_output().ok()
    })?;
    if !output.status.success() || output.stdout.is_empty() {
        return None;
    }
    Some(output.stdout)
}

pub fn transcode_wxgf(
    bytes: &[u8],
    ffmpeg_path: Option<&Path>,
    prefer_gif: bool,
) -> Option<DecryptedImage> {
    if !is_wxgf_format(bytes) {
        return None;
    }
    let ffmpeg = ffmpeg_path?;
    let off = find_hevc_start_offset(bytes)?;
    let hevc = &bytes[off..];
    if hevc.is_empty() {
        return None;
    }
    if prefer_gif {
        if let Some(out) = run_ffmpeg_pipe(
            ffmpeg,
            &["-v", "error", "-f", "hevc", "-i", "pipe:0", "-f", "gif", "pipe:1"],
            hevc,
        ) {
            if let Some((ext, mime)) = detect_raster_format(&out) {
                return Some(DecryptedImage {
                    bytes: out,
                    ext,
                    mime,
                });
            }
        }
    }
    let out = run_ffmpeg_pipe(
        ffmpeg,
        &[
            "-v",
            "error",
            "-f",
            "hevc",
            "-i",
            "pipe:0",
            "-frames:v",
            "1",
            "-f",
            "image2pipe",
            "-vcodec",
            "mjpeg",
            "-q:v",
            "3",
            "pipe:1",
        ],
        hevc,
    )?;
    let (ext, mime) = detect_raster_format(&out)?;
    Some(DecryptedImage {
        bytes: out,
        ext,
        mime,
    })
}

pub fn wrap_pcm_as_wav(pcm_s16le: &[u8], sample_rate: u32, channels: u16) -> Vec<u8> {
    let bits_per_sample: u16 = 16;
    let block_align = channels * (bits_per_sample / 8);
    let byte_rate = sample_rate * block_align as u32;
    let data_len = pcm_s16le.len() as u32;
    let riff_len = 36u32.saturating_add(data_len);

    let mut wav = Vec::with_capacity(44 + pcm_s16le.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_len.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&block_align.to_le_bytes());
    wav.extend_from_slice(&bits_per_sample.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(pcm_s16le);
    wav
}

fn is_raw_amr_nb(blob: &[u8]) -> bool {
    if blob.len() < 6 {
        return false;
    }
    let mut i = 0usize;
    let mut frames = 0usize;
    while i < blob.len() {
        let toc = blob[i];
        // RFC 4867 storage format: F/unused/Q reserved bits (0x83) must be 0.
        if (toc & 0x83) != 0 {
            return false;
        }
        let ft = (toc >> 3) & 0x0F;
        let frame_size = match ft {
            0 => 13,
            1 => 14,
            2 => 16,
            3 => 18,
            4 => 20,
            5 => 21,
            6 => 27,
            7 => 32,
            8 => 6,
            15 => 1,
            _ => return false,
        };
        if i + frame_size > blob.len() {
            return false;
        }
        i += frame_size;
        frames += 1;
    }
    frames >= 2
}

fn decode_amr_via_ffmpeg(blob: &[u8], ffmpeg: &Path) -> Option<(Vec<u8>, &'static str)> {
    let mp3 = if blob.starts_with(b"#!AMR\n") || blob.starts_with(b"#!AMR-WB\n") {
        run_ffmpeg_pipe(
            ffmpeg,
            &[
                "-v",
                "error",
                "-f",
                "amr",
                "-i",
                "pipe:0",
                "-codec:a",
                "libmp3lame",
                "-q:a",
                "5",
                "-f",
                "mp3",
                "pipe:1",
            ],
            blob,
        )?
    } else if is_raw_amr_nb(blob) {
        let mut with_hdr = Vec::with_capacity(6 + blob.len());
        with_hdr.extend_from_slice(b"#!AMR\n");
        with_hdr.extend_from_slice(blob);
        run_ffmpeg_pipe(
            ffmpeg,
            &[
                "-v",
                "error",
                "-f",
                "amr",
                "-i",
                "pipe:0",
                "-codec:a",
                "libmp3lame",
                "-q:a",
                "5",
                "-f",
                "mp3",
                "pipe:1",
            ],
            &with_hdr,
        )?
    } else {
        return None;
    };
    Some((mp3, "mp3"))
}

pub fn decode_voice_silk(
    blob: &[u8],
    ffmpeg_path: Option<&Path>,
) -> Option<(Vec<u8>, &'static str)> {
    if blob.len() >= 3 && &blob[0..3] == b"ID3"
        || (blob.len() >= 2 && blob[0] == 0xFF && (blob[1] & 0xE0) == 0xE0)
    {
        return Some((blob.to_vec(), "mp3"));
    }
    if blob.len() >= 12 && &blob[0..4] == b"RIFF" && &blob[8..12] == b"WAVE" {
        return Some((blob.to_vec(), "wav"));
    }
    if let Some(ffmpeg) = ffmpeg_path {
        if let Some(amr_mp3) = decode_amr_via_ffmpeg(blob, ffmpeg) {
            return Some(amr_mp3);
        }
    }
    let pcm = silk_codec::decode_silk(blob, 24000).ok()?;
    if pcm.is_empty() {
        return None;
    }
    if let Some(ffmpeg) = ffmpeg_path {
        if let Some(mp3) = run_ffmpeg_pipe(
            ffmpeg,
            &[
                "-v",
                "error",
                "-f",
                "s16le",
                "-ar",
                "24000",
                "-ac",
                "1",
                "-i",
                "pipe:0",
                "-codec:a",
                "libmp3lame",
                "-q:a",
                "5",
                "-f",
                "mp3",
                "pipe:1",
            ],
            &pcm,
        ) {
            return Some((mp3, "mp3"));
        }
    }
    Some((wrap_pcm_as_wav(&pcm, 24000, 1), "wav"))
}

pub fn handle_clear_image_key(
    vault: &VaultStore,
    req: ClearImageKeyRequest,
) -> Result<ClearImageKeyResponse, EngineError> {
    let account_id = req.account_id.trim().to_string();
    if account_id.is_empty() {
        return Err(EngineError::validation("IMAGE_MEDIA_REQUEST_INVALID"));
    }
    vault.mutate(|state| {
        let acc = state
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
        acc.image_xor_key = None;
        acc.image_aes_key = None;
        Ok(())
    })?;
    Ok(ClearImageKeyResponse {
        status: Some(build_status(false, false, false, String::new(), String::new())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn aes_128_ecb_encrypt_pkcs7(plaintext: &[u8], key: &[u8; 16]) -> Vec<u8> {
        let cipher = Aes128::new(GenericArray::from_slice(key));
        let pad_len = 16 - (plaintext.len() % 16);
        let mut buf = plaintext.to_vec();
        buf.extend(std::iter::repeat(pad_len as u8).take(pad_len));
        for chunk in buf.chunks_exact_mut(16) {
            let block = GenericArray::from_mut_slice(chunk);
            cipher.encrypt_block(block);
        }
        buf
    }

    fn build_v2_dat(plain: &[u8], aes_raw_size: usize, xor_size: usize, aes_key: &[u8; 16], xor_key: u8) -> Vec<u8> {
        let head = &plain[..aes_raw_size];
        let mid_end = plain.len() - xor_size;
        let mid = &plain[aes_raw_size..mid_end];
        let tail = &plain[mid_end..];
        let enc_head = aes_128_ecb_encrypt_pkcs7(head, aes_key);

        let mut out = Vec::new();
        out.extend_from_slice(&V2_MAGIC);
        out.extend_from_slice(&(aes_raw_size as u32).to_le_bytes());
        out.extend_from_slice(&(xor_size as u32).to_le_bytes());
        out.push(0x01);
        out.extend_from_slice(&enc_head);
        out.extend_from_slice(mid);
        for &b in tail {
            out.push(b ^ xor_key);
        }
        out
    }

    fn make_temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("weflow-media-test-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_v2_pkcs7_1024_roundtrip_exact_bytes() {
        let mut plain = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01];
        plain.resize(1500, 0x42);
        plain[1498] = 0xFF;
        plain[1499] = 0xD9;

        let aes_key: [u8; 16] = *b"0123456789abcdef";
        let xor_key = 0xBB;
        // aes_raw_size = 1024 -> PKCS#7 ciphertext is 1040 bytes, leaving 1500 - 1024 - 128 = 348 raw gap bytes
        let dat = build_v2_dat(&plain, 1024, 128, &aes_key, xor_key);
        assert_eq!(dat.len(), 15 + 1040 + 348 + 128);

        let dec = decrypt_dat_bytes(&dat, Some(xor_key), Some(&aes_key)).unwrap();
        assert_eq!(dec.ext, "jpg");
        assert_eq!(dec.bytes.len(), plain.len());
        assert_eq!(dec.bytes, plain);
    }

    #[test]
    fn test_v2_wxgf_requires_valid_key() {
        let mut plain = b"wxgf\x13\x00\x02\x06\xa4\x00\x72\x00".to_vec();
        plain.resize(1200, 0x33);

        let aes_key: [u8; 16] = *b"abcdef0123456789";
        let wrong_key: [u8; 16] = *b"fedcba9876543210";
        let dat = build_v2_dat(&plain, 1024, 176, &aes_key, 0x5A);

        let dec = decrypt_dat_bytes(&dat, Some(0x5A), Some(&aes_key)).unwrap();
        assert_eq!(dec.ext, "wxgf");
        assert_eq!(dec.bytes, plain);
        assert!(decrypt_dat_bytes(&dat, Some(0x5A), Some(&wrong_key)).is_err());
    }

    #[test]
    fn test_derive_xor_tail_jpeg_png_and_uin() {
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpg.resize(200, 0x11);
        jpg[198] = 0xFF;
        jpg[199] = 0xD9;
        let dat_jpg = build_v2_dat(&jpg, 64, 64, b"0123456789abcdef", 0xBB);
        assert_eq!(derive_xor_key_from_v4_tail(&dat_jpg), Some(0xBB));

        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        png.resize(200, 0x22);
        png[196..200].copy_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        let dat_png = build_v2_dat(&png, 64, 64, b"0123456789abcdef", 0x7E);
        assert_eq!(derive_xor_key_from_v4_tail(&dat_png), Some(0x7E));

        assert_eq!(derive_xor_key_from_uin(12345678), Some(0x4E));
        assert_eq!(derive_xor_key_from_uin(0x100), Some(0x80));
        assert_eq!(derive_xor_key_from_uin(0), None);
    }

    #[test]
    fn test_auto_derive_v2_image_keys_from_kvcomm_and_account_dir() {
        let root = make_temp_test_dir("auto-v2");
        let kvcomm = root.join("app_data").join("net").join("kvcomm");
        let acc_dir = root
            .join("xwechat_files")
            .join("wxid_demo_account_25d5")
            .join("msg")
            .join("attach")
            .join("peer")
            .join("2025-01")
            .join("Img");
        fs::create_dir_all(&kvcomm).unwrap();
        fs::create_dir_all(&acc_dir).unwrap();

        // Noise UIN + matching UIN (md5("12345678") starts with "25d5")
        fs::write(kvcomm.join("key_999999_4066648333_1_1_1_3600_input.statistic"), b"").unwrap();
        fs::write(kvcomm.join("key_12345678_4066648333_1_1_1_3600_input.statistic"), b"").unwrap();

        let aes_hex = md5_lower_hex("12345678wxid_demo_account");
        let mut aes_key = [0u8; 16];
        aes_key.copy_from_slice(&aes_hex.as_bytes()[..16]);

        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'];
        jpg.resize(1300, 0x77);
        jpg[1298] = 0xFF;
        jpg[1299] = 0xD9;
        let dat = build_v2_dat(&jpg, 1024, 276, &aes_key, 0x4E);
        fs::write(acc_dir.join("sample.dat"), &dat).unwrap();

        let account_root = root.join("xwechat_files").join("wxid_demo_account_25d5");
        let derived = auto_derive_image_keys(&account_root, Some("wxid_fallback")).unwrap();
        assert_eq!(derived.xor_key, 0x4E);
        assert_eq!(derived.aes_key.as_slice(), &aes_key);
        assert_eq!(derived.matched, 1);
        assert_eq!(derived.provider, "macos-v2-derived");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_aes_cbc_emoticon_decryption() {
        use aes::cipher::BlockEncrypt;

        let mut plain = b"GIF89a\x01\x00\x01\x00\x00\x00\x00".to_vec();
        plain.resize(64, 0x2A);
        let key_digest = Md5::digest(b"12345678wxid_demo_accountEMOTICON");
        let mut key = [0u8; 16];
        key.copy_from_slice(&key_digest[..16]);

        let pad_len = 16 - (plain.len() % 16);
        let mut padded = plain.clone();
        padded.extend(std::iter::repeat(pad_len as u8).take(pad_len));

        let cipher = Aes128::new(GenericArray::from_slice(&key));
        let mut ct = Vec::with_capacity(padded.len());
        let mut prev = key;
        for chunk in padded.chunks_exact(16) {
            let mut block = [0u8; 16];
            for ((b, &p), &ivb) in block.iter_mut().zip(chunk.iter()).zip(prev.iter()) {
                *b = p ^ ivb;
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
            ct.extend_from_slice(&block);
            prev = block;
        }

        let dec = aes_128_cbc_decrypt(&ct, &key, &key).unwrap();
        assert_eq!(dec, plain);

        let wrong_key = [0x99u8; 16];
        let emo = decrypt_emoticon_bytes(&ct, &[wrong_key, key]).unwrap();
        assert_eq!(emo.ext, "gif");
        assert_eq!(emo.bytes, plain);
    }

    #[test]
    fn test_silk_voice_decode_to_wav_roundtrip() {
        // Generate 100ms of 24kHz silence/tone PCM (s16le) -> SILK -> WAV
        let mut pcm = Vec::with_capacity(2400 * 2);
        for i in 0..2400 {
            let sample: i16 = ((i % 60) as i16 - 30) * 200;
            pcm.extend_from_slice(&sample.to_le_bytes());
        }
        let silk = silk_codec::encode_silk(&pcm, 24000, 24000, true).unwrap();
        assert!(silk.starts_with(b"\x02#!SILK_V3"));

        let (wav, ext) = decode_voice_silk(&silk, None).unwrap();
        assert_eq!(ext, "wav");
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[36..40], b"data");
        assert!(wav.len() > 44);
    }

    #[test]
    fn test_raw_amr_nb_detection_and_decode() {
        // 4 frames of AMR-NB FT=1 (5.15 kbps, 14 bytes/frame, TOC=0x0c).
        let mut raw_amr = Vec::new();
        for _ in 0..4 {
            raw_amr.push(0x0c);
            raw_amr.extend_from_slice(&[0u8; 13]);
        }
        assert!(is_raw_amr_nb(&raw_amr));

        // Mixed valid frames: FT=0 (13 bytes) + FT=8 SID (6 bytes).
        let mut mixed = vec![0x04];
        mixed.extend_from_slice(&[0u8; 12]);
        mixed.push(0x44);
        mixed.extend_from_slice(&[0u8; 5]);
        assert!(is_raw_amr_nb(&mixed));

        // Truncated frame or non-AMR bytes must return false.
        assert!(!is_raw_amr_nb(&raw_amr[..raw_amr.len() - 1]));
        assert!(!is_raw_amr_nb(b"\x02#!SILK_V3abc"));

        if let Some(ffmpeg) = crate::vault::detect_ffmpeg() {
            let (mp3, ext) = decode_voice_silk(&raw_amr, Some(&ffmpeg)).unwrap();
            assert_eq!(ext, "mp3");
            assert!(
                mp3.starts_with(b"ID3")
                    || (mp3.len() >= 2 && mp3[0] == 0xFF && (mp3[1] & 0xE0) == 0xE0)
            );
        }
    }
}
