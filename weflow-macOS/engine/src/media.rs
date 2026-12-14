use std::fs;
use std::path::{Path, PathBuf};

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes128;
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
        Some(k1)
    } else {
        None
    }
}

fn aes_128_ecb_decrypt(ciphertext: &[u8], key: &[u8; 16]) -> Result<Vec<u8>, ()> {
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
    // Strip PKCS7 padding if valid
    if let Some(&pad_len) = out.last() {
        let p = pad_len as usize;
        if p >= 1 && p <= 16 && out.len() >= p && out[out.len() - p..].iter().all(|&b| b == pad_len)
        {
            out.truncate(out.len() - p);
        }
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
        let aes_padded = if aes_raw_size == 0 {
            0
        } else {
            ((aes_raw_size + 15) / 16) * 16
        };
        let header_len = 15usize;
        if header_len.saturating_add(aes_padded).saturating_add(xor_size) > bytes.len() {
            return Err("invalid_payload");
        }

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
        let decrypted_head = aes_128_ecb_decrypt(aes_slice, &key_16).map_err(|_| "invalid_payload")?;

        let raw_start = header_len + aes_padded;
        let raw_end = bytes.len() - xor_size;
        let effective_xor = xor_key.or_else(|| derive_xor_key_from_v4_tail(bytes)).unwrap_or(0);

        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(&decrypted_head);
        out.extend_from_slice(&bytes[raw_start..raw_end]);
        for &b in &bytes[raw_end..] {
            out.push(b ^ effective_xor);
        }

        let Some((ext, mime)) = detect_raster_format(&out) else {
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
    let roots = [
        account_dir.join("msg").join("attach"),
        account_dir.join("FileStorage").join("Image"),
        account_dir.join("FileStorage").join("Image2"),
        account_dir.join("msg"),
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
                results.push(path.to_path_buf());
                if results.len() >= limit {
                    return results;
                }
            }
        }
    }
    results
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
    if mode == ImageKeyConfigureMode::Memory {
        return Err(EngineError::validation("IMAGE_KEY_MEMORY_SCAN_UNSUPPORTED"));
    }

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
                    checked > 0 || true,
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
        ImageKeyConfigureMode::Auto => {
            let samples = find_sample_dat_files(&layout.account_dir, 16);
            if samples.is_empty() {
                return Err(EngineError::validation("IMAGE_SAMPLE_NOT_FOUND"));
            }
            let mut derived_xor: Option<u8> = None;
            let mut derived_aes: Option<Vec<u8>> = None;
            let mut checked = 0u32;
            let mut matched = 0u32;

            for path in &samples {
                let Ok(bytes) = fs::read(path) else {
                    continue;
                };
                checked += 1;
                if bytes.len() >= 15 && &bytes[0..6] == &V1_MAGIC {
                    if derived_xor.is_none() {
                        derived_xor = derive_xor_key_from_v4_tail(&bytes);
                    }
                    if derived_aes.is_none() {
                        derived_aes = Some(V1_DEFAULT_AES_KEY.to_vec());
                    }
                } else if bytes.len() >= 15 && &bytes[0..6] == &V2_MAGIC {
                    if derived_xor.is_none() {
                        derived_xor = derive_xor_key_from_v4_tail(&bytes);
                    }
                } else if derived_xor.is_none() {
                    derived_xor = derive_xor_key_from_legacy_dat(&bytes);
                }

                if decrypt_dat_bytes(&bytes, derived_xor, derived_aes.as_deref()).is_ok() {
                    matched += 1;
                }
            }

            if matched == 0 && derived_xor.is_none() {
                return Err(EngineError::validation("IMAGE_KEY_AUTO_UNAVAILABLE"));
            }
            if matched == 0 {
                // V2 `.dat` detected without an AES key
                return Err(EngineError::validation("IMAGE_KEY_AES_REQUIRED"));
            }

            let sample_uri = samples[0].to_string_lossy().to_string();
            let final_xor = derived_xor.unwrap_or(0);
            let final_aes = derived_aes.unwrap_or_else(|| V1_DEFAULT_AES_KEY.to_vec());

            vault.mutate(|state| {
                let acc = state
                    .accounts
                    .iter_mut()
                    .find(|a| a.id == account_id)
                    .ok_or_else(|| EngineError::not_found("ACCOUNT_NOT_FOUND"))?;
                acc.image_xor_key = Some(final_xor);
                acc.image_aes_key = Some(final_aes.clone());
                acc.image_sample_uri = sample_uri.clone();
                Ok(())
            })?;

            Ok(ConfigureImageKeyResponse {
                status: Some(build_status(true, true, true, sample_uri, String::new())),
                evidence: Some(ImageKeyCandidateEvidence {
                    provider: "macos-auto".to_string(),
                    dat_magic_verified: true,
                    verification: "sample-verified".to_string(),
                    templates_checked: checked,
                    matching_templates: matched,
                    evidence_digest: Vec::new(),
                }),
            })
        }
        ImageKeyConfigureMode::Memory | ImageKeyConfigureMode::Unspecified => {
            Err(EngineError::validation("IMAGE_KEY_REQUEST_INVALID"))
        }
    }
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
