// SPDX-License-Identifier: GPL-3.0-only
//! v04.10.03 mobile playback signer (`v5-sign.js` port, zero WASI).
//!
//! Used by:
//! - `GET /reading/bookapi/video_tab/multi_video_model/v1/` (playback streams)
//! - `POST /novel/player/multi_video_detail/preload/v1` (episode list + social stats)
//! - `POST /novel/player/multi_video_model/player/v1` (batch playback)

use crate::crypto::sm3::sm3;
use crate::crypto::tt_encrypt::{md5_bytes, md5_upper_hex};
use crate::crypto::{
    HASH_TABLE, aes_mix_columns, encode_query_pairs, get_iv, helios_with_license, key_hash,
    proto_bytes, proto_float, proto_sint, proto_str, rng_u32, sum_md5, url_encode_query_component,
    xmxor,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};
use std::sync::atomic::{AtomicI64, Ordering};

const V5_MAGIC: [u8; 16] = [
    0x2d, 0x4b, 0x4f, 0xca, 0x49, 0x75, 0x0d, 0x43, 0x3f, 0xb5, 0xae, 0x2c, 0x22, 0x6d, 0xcc, 0x56,
];
const V5_LICENSE: &str = "646637794";
const V5_SIGN_KEY: [u8; 32] = [
    0xb2, 0x3c, 0x2a, 0x47, 0x0a, 0x20, 0xd1, 0x05, 0xdc, 0x3f, 0x8c, 0x44, 0x38, 0xf8, 0x27, 0x2e,
    0xd4, 0x6d, 0x6c, 0x89, 0xff, 0xdc, 0xde, 0xdd, 0x51, 0x08, 0x69, 0x8d, 0x26, 0xe9, 0x48, 0x9d,
];
const V5_SBOX: [u8; 1024] = [
    0x53, 0x29, 0x0f, 0xe9, 0xe5, 0x1f, 0x31, 0x6f, 0x90, 0xf7, 0x4a, 0x7e, 0x03, 0x4d, 0x36, 0x77,
    0x84, 0xab, 0x49, 0x23, 0x7c, 0xd0, 0x13, 0x5c, 0xdc, 0x63, 0x2c, 0x32, 0x2f, 0xd3, 0xbe, 0x0e,
    0x26, 0x24, 0xa4, 0x17, 0xec, 0xd9, 0x15, 0x1a, 0x7f, 0xf6, 0x4f, 0x60, 0x73, 0x0a, 0x87, 0xf9,
    0x44, 0x5e, 0xc6, 0xad, 0xa2, 0xf8, 0x65, 0xd2, 0x2b, 0x69, 0x6c, 0x41, 0x88, 0xf2, 0x4c, 0x0d,
    0xf3, 0x7b, 0x75, 0x51, 0x0b, 0x93, 0x9f, 0x6b, 0xc2, 0xfe, 0x68, 0x83, 0xe6, 0x8b, 0xc8, 0xc7,
    0x22, 0x18, 0x1b, 0xa0, 0xbd, 0xb0, 0x8c, 0x98, 0x71, 0xb5, 0x0c, 0x9a, 0x16, 0xb4, 0x6e, 0xea,
    0x8e, 0xed, 0x20, 0xba, 0x4b, 0x8a, 0x14, 0xe0, 0xfc, 0xf1, 0x46, 0x8d, 0xbb, 0xef, 0x05, 0xa9,
    0x3e, 0x5a, 0x9d, 0x7d, 0xcf, 0x06, 0x89, 0x86, 0x35, 0xc1, 0xfd, 0x99, 0xf5, 0xde, 0x28, 0x7a,
    0x80, 0xc5, 0x94, 0xda, 0xaa, 0xb1, 0x9b, 0x62, 0x79, 0xfb, 0xd7, 0x50, 0x70, 0xcb, 0x52, 0xeb,
    0x25, 0x55, 0xc4, 0x56, 0xe3, 0x9e, 0x78, 0x39, 0x85, 0x38, 0x74, 0xe2, 0xf0, 0x01, 0x3a, 0xc0,
    0xb6, 0x47, 0x42, 0xd8, 0xca, 0x10, 0xe4, 0xb7, 0x9c, 0x95, 0x5d, 0xe8, 0xb8, 0x43, 0xce, 0x4e,
    0xd4, 0x64, 0xa6, 0xa7, 0x2e, 0xd5, 0x08, 0x09, 0x1c, 0x92, 0xe7, 0xb3, 0xee, 0xdd, 0x1e, 0x1d,
    0xd1, 0x2a, 0xfa, 0xc3, 0x21, 0x61, 0x8f, 0xa3, 0xd6, 0x5f, 0x91, 0x67, 0xc9, 0x82, 0xf4, 0x3d,
    0x66, 0xa5, 0x3c, 0x6a, 0x19, 0x97, 0x58, 0x5b, 0x34, 0x6d, 0xbf, 0x96, 0x72, 0xff, 0x37, 0xcd,
    0xbc, 0x07, 0x3b, 0x2d, 0xae, 0x11, 0x45, 0x33, 0x04, 0xdf, 0x00, 0x81, 0x54, 0x76, 0xb2, 0xa1,
    0x3f, 0xcc, 0xdb, 0x30, 0xb9, 0x57, 0xa8, 0xac, 0xaf, 0xe1, 0x27, 0x40, 0x02, 0x48, 0x59, 0x12,
    0x38, 0x92, 0x25, 0x63, 0xe3, 0x64, 0x06, 0xd3, 0x7a, 0x24, 0x10, 0x0b, 0x79, 0x02, 0xa0, 0x28,
    0x04, 0x4e, 0x21, 0x84, 0x53, 0xc2, 0xa3, 0x99, 0x19, 0x9c, 0x9d, 0x13, 0xdc, 0x40, 0xc5, 0x5b,
    0xa6, 0x7e, 0x50, 0x22, 0x73, 0x85, 0x0e, 0xbd, 0xc1, 0xa2, 0xe2, 0x18, 0x8b, 0x8f, 0x2d, 0x9e,
    0x3c, 0xb9, 0x09, 0xb8, 0xc4, 0x6a, 0x2a, 0x9f, 0x4a, 0x6d, 0xd9, 0x30, 0x07, 0xea, 0xfa, 0x65,
    0xb7, 0xb3, 0xa8, 0x81, 0xaa, 0x90, 0x8c, 0xc7, 0x4f, 0x0a, 0xd7, 0x6b, 0xbb, 0xb5, 0x86, 0x17,
    0xc3, 0x70, 0x12, 0xca, 0x05, 0xa4, 0x69, 0xfd, 0x44, 0xe6, 0x2e, 0xec, 0xf1, 0xe4, 0x27, 0x2c,
    0xe8, 0x60, 0xc0, 0xae, 0x5e, 0xad, 0xf9, 0x9b, 0x20, 0xd8, 0xf0, 0x23, 0x41, 0x74, 0x00, 0x6f,
    0x3f, 0x11, 0x0d, 0x76, 0x57, 0xd0, 0x16, 0x45, 0xd4, 0xef, 0xf8, 0xf7, 0x14, 0x71, 0xcb, 0xfe,
    0x1c, 0xb2, 0xf5, 0x26, 0x48, 0x72, 0x7b, 0xf3, 0xc9, 0xde, 0x55, 0x15, 0x3e, 0x03, 0x1b, 0x4d,
    0x61, 0x75, 0x7d, 0xb6, 0x3d, 0xbf, 0x77, 0x82, 0xee, 0xaf, 0xe9, 0x01, 0x8a, 0x88, 0x91, 0x36,
    0x2f, 0xb1, 0x47, 0x59, 0xac, 0x32, 0xba, 0xb0, 0x3b, 0x34, 0x9a, 0xeb, 0x5a, 0x37, 0x7c, 0x51,
    0x56, 0xbe, 0x4c, 0x8d, 0xfb, 0xe1, 0x3a, 0x68, 0x4b, 0xda, 0x39, 0xcf, 0x83, 0x66, 0x97, 0xc8,
    0x94, 0x54, 0x5f, 0xe0, 0xf2, 0x49, 0x1a, 0xce, 0xa9, 0xfc, 0x62, 0x52, 0xf4, 0xff, 0x1e, 0x0f,
    0xe7, 0x2b, 0xd2, 0xdf, 0x6e, 0x67, 0xa7, 0xf6, 0x35, 0xe5, 0xbc, 0xc6, 0xd1, 0xa5, 0xdd, 0x95,
    0x1d, 0x89, 0x96, 0x08, 0x87, 0xa1, 0x8e, 0xb4, 0x0c, 0x78, 0x5c, 0xdb, 0x1f, 0x80, 0xed, 0x42,
    0x29, 0x93, 0x33, 0xab, 0x98, 0xcd, 0xd6, 0x7f, 0x31, 0x6c, 0xd5, 0x43, 0x46, 0x58, 0x5d, 0xcc,
    0xd7, 0x59, 0xfb, 0x72, 0x27, 0x89, 0xb0, 0x88, 0x07, 0xcc, 0x0f, 0xda, 0x29, 0x3f, 0x7e, 0x5e,
    0x18, 0x19, 0xbb, 0x03, 0x53, 0x51, 0x70, 0x20, 0xb3, 0x1d, 0x3d, 0x00, 0x37, 0x49, 0x52, 0xbe,
    0xa2, 0xc4, 0x21, 0xe8, 0x62, 0x04, 0x0a, 0x9e, 0xc8, 0x92, 0xa0, 0x5b, 0x26, 0x6b, 0x7a, 0x0d,
    0x0c, 0xc3, 0x16, 0xf4, 0x83, 0xb8, 0x1a, 0xf3, 0x97, 0x15, 0x65, 0x7f, 0xfe, 0x32, 0xad, 0x8d,
    0xe0, 0xc1, 0x30, 0x77, 0x64, 0x60, 0x35, 0x23, 0x6e, 0xe5, 0x36, 0x3e, 0x5f, 0x90, 0x0e, 0x9a,
    0x7c, 0xf8, 0x50, 0xa8, 0x1c, 0xd9, 0x96, 0x0b, 0x6d, 0xf7, 0x33, 0x17, 0x22, 0x6f, 0x99, 0xea,
    0xa6, 0xff, 0xf1, 0x5c, 0xec, 0x34, 0xac, 0xb9, 0x82, 0x46, 0x63, 0x9b, 0x91, 0x8a, 0xb2, 0x85,
    0x14, 0x66, 0xa7, 0xcd, 0xfc, 0x4a, 0xd1, 0xb5, 0x2c, 0x2a, 0xe9, 0x5a, 0x58, 0xd3, 0x73, 0x4e,
    0x47, 0xdd, 0xd5, 0xb7, 0x56, 0x01, 0x93, 0xf6, 0x44, 0xef, 0x9c, 0x40, 0x8b, 0x7d, 0xee, 0x39,
    0xb4, 0xd6, 0xaa, 0xbf, 0x4d, 0xe7, 0x61, 0xe3, 0x25, 0x2d, 0x4c, 0x7b, 0xa3, 0x84, 0x31, 0x87,
    0x74, 0x5d, 0x55, 0xe6, 0xa5, 0xdb, 0x05, 0xd4, 0x2b, 0x45, 0xca, 0xed, 0x43, 0xc0, 0xc5, 0xd0,
    0xb6, 0x4b, 0xfa, 0x9d, 0x94, 0xa4, 0xa9, 0xd8, 0xf2, 0xf0, 0xe1, 0xa1, 0x08, 0xdc, 0xfd, 0x28,
    0x8f, 0xd2, 0xbc, 0x1f, 0xc7, 0xbd, 0x67, 0x54, 0x12, 0x13, 0x81, 0x69, 0xcb, 0x09, 0x24, 0x98,
    0x75, 0xba, 0x3b, 0x68, 0xcf, 0xb1, 0x11, 0x80, 0xaf, 0xae, 0x10, 0x4f, 0xc9, 0x78, 0x95, 0x71,
    0xc6, 0xdf, 0xce, 0x02, 0x41, 0x38, 0x86, 0x79, 0x6a, 0xe2, 0x1e, 0x3c, 0x48, 0x8c, 0xc2, 0x1b,
    0x9f, 0x42, 0x3a, 0x06, 0x6c, 0x2e, 0xab, 0xf9, 0x8e, 0x2f, 0xde, 0xeb, 0x57, 0x76, 0xe4, 0xf5,
    0xd0, 0x9a, 0x51, 0x5b, 0xa5, 0x8c, 0xbb, 0xab, 0x3e, 0x37, 0xb0, 0x9f, 0xd4, 0xf6, 0xd9, 0x24,
    0x4d, 0xf8, 0x05, 0x12, 0xe8, 0x4c, 0xd7, 0x95, 0x6b, 0xe3, 0x01, 0xcf, 0x64, 0xf1, 0x42, 0x9d,
    0x58, 0x57, 0x7c, 0xc2, 0x41, 0xf3, 0xa2, 0xc6, 0x55, 0x14, 0x4f, 0x81, 0xaa, 0xf9, 0x5a, 0x4e,
    0x10, 0x8d, 0xa8, 0x94, 0xb3, 0x89, 0x70, 0x56, 0x1a, 0xe9, 0x00, 0x26, 0x19, 0xfb, 0xba, 0xc9,
    0x1f, 0xa9, 0x22, 0xed, 0x20, 0x2b, 0xfc, 0x62, 0xcb, 0x08, 0xe0, 0xde, 0x2a, 0x7f, 0x36, 0x31,
    0x43, 0x5f, 0x8b, 0x47, 0xc8, 0xa3, 0xc5, 0x63, 0xb4, 0xdb, 0x40, 0x71, 0xce, 0x74, 0xc4, 0x6d,
    0xa6, 0xfa, 0x69, 0x6a, 0x9e, 0x28, 0x2d, 0x1e, 0x82, 0x5d, 0x66, 0x3b, 0x93, 0xbf, 0xd5, 0x6c,
    0x48, 0xdc, 0xe1, 0x88, 0x4b, 0xb1, 0x0f, 0xcc, 0xea, 0x06, 0x39, 0x29, 0xf7, 0x46, 0x44, 0x3f,
    0xd8, 0x30, 0xa4, 0x23, 0x2e, 0x53, 0xda, 0x21, 0xa1, 0xf2, 0xd1, 0xbd, 0xfe, 0xbc, 0x3a, 0x02,
    0xc1, 0x0a, 0x1b, 0x8a, 0xd3, 0x1d, 0x04, 0xfd, 0x61, 0x65, 0x90, 0xd2, 0x72, 0xac, 0x73, 0x7e,
    0x98, 0xeb, 0x33, 0xaf, 0x60, 0x52, 0x87, 0x16, 0xbe, 0xe7, 0x8e, 0xc0, 0xee, 0x86, 0x99, 0x03,
    0x11, 0x77, 0x27, 0x7d, 0x9c, 0xff, 0x32, 0x54, 0x2c, 0x67, 0xca, 0xf5, 0xf4, 0x45, 0x91, 0x68,
    0x13, 0x35, 0xae, 0x0e, 0x17, 0x8f, 0x34, 0x09, 0xa7, 0x80, 0x3d, 0xb8, 0x38, 0x92, 0xdd, 0xe5,
    0xb9, 0xb7, 0xf0, 0xc7, 0x50, 0xe2, 0x4a, 0xef, 0x07, 0x7b, 0xad, 0xd6, 0x78, 0xa0, 0x9b, 0x85,
    0x0b, 0x84, 0xec, 0x15, 0x97, 0xe4, 0x96, 0x3c, 0xb5, 0xe6, 0x75, 0xdf, 0x1c, 0x0d, 0x6f, 0xb6,
    0x18, 0x49, 0x6e, 0xcd, 0x76, 0xc3, 0x5c, 0x79, 0x83, 0x25, 0x59, 0x0c, 0x2f, 0xb2, 0x7a, 0x5e,
];

/// Output of v5 mobile playback signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V5SignedRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub khronos: u64,
    pub ticket: u64,
}

/// Deterministic RNG seeds for `sign_playback_v5_with_seeds`.
#[derive(Debug, Clone)]
pub struct V5Seeds {
    pub process_started_ms: u64,
    pub medusa_counter: i64,
    pub helios_random: u32,
    pub medusa_msg_rand: u32,
    pub medusa_nonce: u32,
    pub medusa_xm_rand: u32,
}

/// Device metadata fields bound inside real-device `medusa_v5` plaintext.
#[derive(Debug, Clone, Copy)]
pub struct V5MedusaParams<'a> {
    pub version_name: &'a str,
    pub device_id: &'a str,
    pub os_version: &'a str,
    pub device_type: &'a str,
    pub device_brand: &'a str,
    pub channel: &'a str,
}

const MEDUSA_NOT_SET: &str = "!notset!";
const MEDUSA_NO_PERM: &str = "!noperm!";
const MEDUSA_NO_PERM_INT: i64 = -888_888;
const MEDUSA_UNSET_COUNTER: i64 = 694_367;
/// Real-device status (field 21). Emulator value 377 is rejected with empty HTTP 200 since Nov 2026.
const MEDUSA_DEVICE_STATUS: i64 = 369;
/// Install-time anchor (2026-11-23 13:33 UTC), spread over the preceding 20 days per device_id.
const MEDUSA_INSTALL_ANCHOR_MS: i64 = 1_795_440_816_000;
const MEDUSA_DAY_MS: i64 = 86_400_000;
const MEDUSA_FIELD24_JSON: &str = r#"{"cmr":16777216,"cmr2":16777216,"un_h":2398682137,"vpn":0,"sts":27,"kd":0,"fkd":1963693275,"pd":1442983616,"lp":"2|520830913092|521433182354|2078052786776|1081701896","fl":"0|0|2523408538|2586339478|997724116|0|0|0|0|606600138","dyn":"","do":0,"tk":true}"#;

static MEDUSA_COUNTER: AtomicI64 = AtomicI64::new(0);

fn next_medusa_counter(now_ms: u64) -> i64 {
    let cur = MEDUSA_COUNTER.load(Ordering::Relaxed);
    if cur == 0 {
        let initial = 20 + (now_ms % 100) as i64;
        let _ = MEDUSA_COUNTER.compare_exchange(0, initial, Ordering::Relaxed, Ordering::Relaxed);
    }
    MEDUSA_COUNTER.fetch_add(1, Ordering::Relaxed) + 1
}

struct RealDeviceMetrics {
    install_ms: i64,
    storage_gb: f32,
    storage_free_gb: f32,
    memory_gb: f32,
    memory_free_gb: f32,
    pid: i64,
    ppid: i64,
}

fn derive_real_device_metrics(device_id: &str) -> RealDeviceMetrics {
    let mut hasher = Sha256::new();
    hasher.update(b"medusa-device\x00");
    hasher.update(device_id.as_bytes());
    let hash = hasher.finalize();
    let pick = |idx: usize, modulo: u32| -> u32 {
        let off = idx * 4;
        u32::from_le_bytes(hash[off..off + 4].try_into().unwrap()) % modulo
    };
    const STORAGE_TIERS: [f32; 5] = [106.83, 108.57, 229.36, 233.91, 487.62];
    const MEMORY_TIERS: [f32; 4] = [5.37, 7.42, 11.18, 15.07];
    let storage_gb = STORAGE_TIERS[pick(0, 5) as usize] + (pick(1, 400) as f32) / 1000.0;
    let storage_free_gb = storage_gb * (0.25 + (pick(5, 500) as f32) / 1000.0);
    let memory_gb = MEMORY_TIERS[pick(2, 4) as usize] + (pick(3, 90) as f32) / 1000.0;
    let memory_free_gb = 0.35 + (pick(6, 900) as f32) / 1000.0;
    let install_ms =
        MEDUSA_INSTALL_ANCHOR_MS - MEDUSA_DAY_MS - i64::from(pick(4, (20 * MEDUSA_DAY_MS) as u32));
    let pid_seed = pick(7, 25_000);
    let pid = 3_000 + i64::from(pid_seed);
    let ppid = 500 + i64::from((pid_seed / 37) % 700);
    RealDeviceMetrics {
        install_ms,
        storage_gb,
        storage_free_gb,
        memory_gb,
        memory_free_gb,
        pid,
        ppid,
    }
}

fn infer_brand(model: &str) -> &'static str {
    let upper = model.trim().to_ascii_uppercase();
    if upper.starts_with("PGT-") || upper.starts_with("PTP-") {
        "HONOR"
    } else if upper.starts_with("PK") {
        "OPPO"
    } else if upper.starts_with("V24") {
        "vivo"
    } else if upper.starts_with("PJZ") {
        "OnePlus"
    } else if upper.starts_with("25053") || upper.starts_with("24122") || upper.starts_with("24129")
    {
        "Redmi"
    } else {
        "Xiaomi"
    }
}

/// URL-encodes a single v5 query key or value (Java URLEncoder / JS `encodeValue` semantics).
pub fn url_encode_v5(s: &str) -> String {
    url_encode_query_component(s)
}

fn iv_of(query_sm3: &[u8; 32], body_md5: &[u8; 16], ts: u32) -> u32 {
    let iv = get_iv(0x2023_0928, query_sm3);
    let iv = get_iv(iv, body_md5);
    get_iv(iv, &ts.to_le_bytes())
}

/// Returns `0` iff `(iv & 15) == 12` (accepted v5 signing branch).
pub fn branch_v5(query_string: &str, body: Option<&[u8]>, ts: u32) -> u32 {
    let q = sm3(query_string.as_bytes());
    let digest = body.map(md5_bytes).unwrap_or([0u8; 16]);
    if (iv_of(&q, &digest, ts) & 15) == 12 {
        0
    } else {
        1
    }
}

/// Computes the 20-byte `hashF13V5` digest (requires `(iv & 15) == 12`).
pub fn hash_f13_v5(query_sm3: &[u8; 32], body_md5: &[u8; 16], ts: u32) -> Result<[u8; 20], String> {
    let low = iv_of(query_sm3, body_md5, ts) & 15;
    if low != 12 {
        return Err(format!("v5 hash branch unsupported: {low}"));
    }
    let iv_v1: u32 = 0x9d4a_97c2;
    let count = iv_v1.wrapping_add(ts);
    let mut tt = [0u32; 64];
    for i in 0..64 {
        tt[i] = HASH_TABLE[i].rotate_right(count.wrapping_add(1) & 31);
    }
    let shift = (count.wrapping_add(2)) & 7;
    let mut pad = [0u8; 4];
    for (dst, &seed) in pad.iter_mut().zip([0xfau32, 0x45, 0x61, 0xd7].iter()) {
        *dst = (((seed | (seed << 8)) >> shift) & 0xff) as u8;
    }

    let mut data = [0u8; 64];
    data[0..32].copy_from_slice(query_sm3);
    data[32..48].copy_from_slice(body_md5);
    data[48..52].copy_from_slice(&ts.to_le_bytes());
    data[52..56].copy_from_slice(&pad);
    data[56..64].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xa0]);

    let mut di = [0u32; 128];
    for i in 0..16 {
        di[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut di0 = di[0];
    for i in 0..112 {
        let x = di[i + 1];
        let y = di[i + 14];
        let r1 = x.rotate_left(14) ^ x.rotate_left(25) ^ (x >> 3);
        let r2 = y.rotate_left(13) ^ y.rotate_left(15) ^ (y >> 10);
        di[i + 16] = di0
            .wrapping_add(di[i + 9])
            .wrapping_add(r1)
            .wrapping_add(r2);
        di0 = x;
    }

    let initial_base: [u32; 8] = [
        0x7aba_4fc8,
        0x6716_6507,
        0x6403_fa00,
        0x340f_512f,
        984_304_912,
        3_005_047_866,
        2_874_125_293,
        2_152_413_264,
    ];
    let mut initial = [0u32; 8];
    for i in 0..8 {
        initial[i] = initial_base[i].rotate_right(count & 31);
    }

    let mut d = initial;
    for i in 0..96u32 {
        let base = iv_v1.wrapping_add(i) as usize;
        let n1 = ((d[4] ^ d[0]) & d[1]) ^ d[4];
        let n2 = d[1].rotate_left(26) ^ d[1].rotate_left(21) ^ d[1].rotate_left(7);
        let n4 = di[base & 127]
            .wrapping_add(n1)
            .wrapping_add(n2)
            .wrapping_add(tt[base & 63])
            .wrapping_add(d[6]);
        let n5 = d[3].rotate_left(30) ^ d[3].rotate_left(19) ^ d[3].rotate_left(10);
        let n6 = (d[3] & d[5]) | ((d[3] | d[5]) & d[2]);
        let old = d[7];
        d.rotate_right(1);
        d[7] = n5.wrapping_add(n6).wrapping_add(n4);
        d[0] = old.wrapping_add(n4);
    }

    let mut ret = [0u8; 32];
    for i in 0..8 {
        ret[i * 4..i * 4 + 4].copy_from_slice(&d[i].wrapping_add(initial[i]).to_be_bytes());
    }
    let mut folded = [0u8; 16];
    for i in 0..16 {
        folded[i] = ret[i] ^ ret[i + 16];
    }
    let check = sum_md5(&folded) | 0x20;
    let mut out = [0u8; 20];
    out[0..16].copy_from_slice(&folded);
    out[16..20].copy_from_slice(&check.to_le_bytes());
    Ok(out)
}

/// Custom v5 carrier cipher (`AesV3V5`).
pub fn aes_v3_v5(
    key: &[u8; 16],
    khronos: u32,
    source: &[u8],
    iv: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if source.len() < 248 {
        return Err("v5 AesV3 source too short".to_string());
    }
    let word = (khronos & 3) as usize;
    let sbox = &V5_SBOX[word * 256..(word + 1) * 256];
    const CONS: [[usize; 4]; 4] = [[2, 0, 3, 1], [1, 3, 2, 0], [3, 2, 1, 0], [2, 3, 1, 0]];
    const ORDERS: [[usize; 16]; 4] = [
        [0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11],
        [0, 9, 14, 11, 4, 13, 2, 3, 8, 1, 6, 15, 12, 5, 10, 7],
        [0, 9, 14, 3, 4, 13, 2, 15, 8, 1, 6, 11, 12, 5, 10, 7],
        [0, 9, 14, 15, 4, 13, 2, 3, 8, 1, 6, 11, 12, 5, 10, 7],
    ];
    const INITS: [u32; 4] = [0xbbb5_de72, 0xd463_8d5b, 0x92a5_f73b, 0x89f8_a1c9];

    let con = CONS[word];
    let order = ORDERS[word];
    let init = INITS[word];

    let mut expanded = [0u8; 48];
    let init_le = init.to_le_bytes();
    for i in 0..16 {
        expanded[i] = init_le[i & 3] ^ key[i];
    }
    let mut rounds: u32 = 8;
    for i in 4..12 {
        let at = 4 * (i - 1);
        let mut a = expanded[at];
        let mut b = expanded[at + 1];
        let mut c = expanded[at + 2];
        let mut d = expanded[at + 3];
        if (i & 3) == 0 {
            let t = (((init as i32) >> (rounds & 24)) as u8) ^ sbox[b as usize];
            b = sbox[c as usize];
            c = sbox[d as usize];
            d = sbox[a as usize];
            a = t;
        }
        rounds += 2;
        expanded[at + 4] = a ^ expanded[at - 12];
        expanded[at + 5] = b ^ expanded[at - 11];
        expanded[at + 6] = c ^ expanded[at - 10];
        expanded[at + 7] = d ^ expanded[at - 9];
    }
    let mut keys = [[0u8; 4]; 12];
    for i in 0..12 {
        keys[i].copy_from_slice(&expanded[i * 4..i * 4 + 4]);
    }

    let block_fn = |value: [u8; 16]| -> [u8; 16] {
        let mut rows = [[0u8; 4]; 4];
        for r in 0..4 {
            rows[r].copy_from_slice(&value[r * 4..r * 4 + 4]);
        }
        // addCon(rows, keys[0..4])
        for r in 0..4 {
            for c in 0..4 {
                rows[r][c] ^= keys[r][con[c]];
            }
        }
        for round in 1..3 {
            // sub
            for row in &mut rows {
                for cell in row.iter_mut() {
                    *cell = sbox[*cell as usize];
                }
            }
            let before = rows;
            for r in 0..4 {
                rows[r] = before[con[r]];
            }
            // shift
            let mut flat = [0u8; 16];
            for r in 0..4 {
                flat[r * 4..r * 4 + 4].copy_from_slice(&rows[r]);
            }
            for i in 0..16 {
                rows[i / 4][i % 4] = flat[order[i]];
            }
            if round == 1 {
                // shiftCon + aesMix
                let old = rows;
                for r in 0..4 {
                    for c in 0..4 {
                        rows[r][c] = old[r][con[c]];
                    }
                }
                aes_mix_columns(&mut rows);
            }
            // addCon(rows, keys[round*4..])
            for r in 0..4 {
                for c in 0..4 {
                    rows[r][c] ^= keys[round * 4 + r][con[c]];
                }
            }
        }
        // final add with keys[4..8]
        for r in 0..4 {
            for c in 0..4 {
                rows[r][c] ^= keys[4 + r][c];
            }
        }
        let mut out = [0u8; 16];
        for r in 0..4 {
            out[r * 4..r * 4 + 4].copy_from_slice(&rows[r]);
        }
        out
    };

    const WIRE: [u8; 8] = [6, 5, 3, 4, 2, 7, 1, 0];
    const COMPACT: [u8; 8] = [1, 7, 3, 6, 2, 0, 4, 5];

    let mut plaintext = [0u8; 32];
    for i in 0..31 {
        for j in 0..8 {
            plaintext[i] |= ((source[i * 8 + j] >> WIRE[j]) & 1) << COMPACT[j];
        }
    }
    plaintext[31] = 1;

    let mut x0 = [0u8; 16];
    for i in 0..16 {
        x0[i] = plaintext[i] ^ iv[i];
    }
    let first = block_fn(x0);
    let mut x1 = [0u8; 16];
    for i in 0..16 {
        x1[i] = plaintext[16 + i] ^ first[i];
    }
    let second = block_fn(x1);
    let mut key_stream = [0u8; 32];
    key_stream[0..16].copy_from_slice(&first);
    key_stream[16..32].copy_from_slice(&second);

    let mut out = Vec::with_capacity(1 + source.len());
    out.push(key_stream[31]);
    out.extend_from_slice(source);
    let body = &mut out[1..];
    for (i, &ks) in key_stream.iter().enumerate().take(31) {
        for j in 0..8 {
            let at = i * 8 + j;
            let bit = (ks >> COMPACT[j]) & 1;
            body[at] = (body[at] & !(1 << WIRE[j])) | (bit << WIRE[j]);
        }
    }
    Ok(out)
}

/// Computes the `x-helios` header for v5 playback requests.
pub fn helios_v5(ts: u32, random: u32) -> String {
    helios_with_license(ts, V5_LICENSE, random)
}

/// Computes the `x-medusa` header for v5 playback requests using the real-device protobuf layout.
pub fn medusa_v5(
    query_string: &str,
    body: Option<&[u8]>,
    ts: u32,
    params: V5MedusaParams<'_>,
    seeds: &V5Seeds,
) -> Result<String, String> {
    let query_sm3 = sm3(query_string.as_bytes());
    let body_md5 = body.map(md5_bytes).unwrap_or([0u8; 16]);
    let f13 = hash_f13_v5(&query_sm3, &body_md5, ts)?;
    // Clean real-device flags (zero risk bits); non-zero risk bits trigger empty HTTP 200 responses.
    let flags = [0u8; 8];

    let metrics = derive_real_device_metrics(params.device_id);
    let launch_ms = seeds.process_started_ms as i64;
    let now_ms = i64::from(ts) * 1000 + i64::from(seeds.medusa_msg_rand % 1000);
    let uptime = (i64::from(ts) - launch_ms / 1000).max(1);
    fn or_not_set(s: &str) -> &str {
        if s.is_empty() { MEDUSA_NOT_SET } else { s }
    }
    let brand = if params.device_brand.is_empty() {
        infer_brand(params.device_type)
    } else {
        params.device_brand
    };

    let mut device_info = Vec::with_capacity(256);
    proto_sint(&mut device_info, 1, 1);
    proto_str(&mut device_info, 3, "8662");
    proto_str(&mut device_info, 4, params.device_id);
    proto_str(&mut device_info, 5, MEDUSA_NOT_SET);
    proto_str(&mut device_info, 6, MEDUSA_NO_PERM);
    proto_sint(&mut device_info, 7, MEDUSA_NO_PERM_INT);
    proto_sint(&mut device_info, 8, MEDUSA_NO_PERM_INT);
    proto_sint(&mut device_info, 9, 2);
    proto_sint(&mut device_info, 10, MEDUSA_NO_PERM_INT);
    proto_str(&mut device_info, 11, MEDUSA_NOT_SET);
    proto_str(&mut device_info, 12, "Asia/Shanghai,8");
    proto_str(&mut device_info, 13, "zh_CN");
    proto_sint(&mut device_info, 14, 8);
    proto_float(&mut device_info, 16, metrics.storage_gb);
    proto_float(&mut device_info, 17, metrics.storage_free_gb);
    proto_float(&mut device_info, 18, metrics.memory_gb);
    proto_float(&mut device_info, 19, metrics.memory_free_gb);
    proto_float(&mut device_info, 20, metrics.storage_gb * 2.0);
    proto_float(&mut device_info, 21, metrics.storage_free_gb * 2.0);
    proto_str(&mut device_info, 22, or_not_set(params.os_version));
    proto_sint(&mut device_info, 23, 60);
    proto_sint(&mut device_info, 24, 10);
    proto_sint(&mut device_info, 25, metrics.install_ms);
    proto_sint(&mut device_info, 26, launch_ms + 540);
    proto_sint(&mut device_info, 27, metrics.install_ms);
    proto_sint(&mut device_info, 28, now_ms);
    proto_sint(&mut device_info, 29, 1);
    proto_str(&mut device_info, 30, or_not_set(params.device_type));
    proto_str(&mut device_info, 31, or_not_set(brand));
    proto_str(&mut device_info, 32, MEDUSA_NOT_SET);
    proto_str(&mut device_info, 33, MEDUSA_NOT_SET);
    proto_str(&mut device_info, 34, MEDUSA_NOT_SET);
    proto_str(&mut device_info, 35, or_not_set(brand));
    proto_str(&mut device_info, 36, MEDUSA_NOT_SET);
    proto_sint(&mut device_info, 38, 3);
    proto_sint(&mut device_info, 40, launch_ms);

    let mut env = Vec::with_capacity(device_info.len() + 96);
    proto_sint(&mut env, 1, uptime);
    proto_str(&mut env, 6, "v04.10.03.04-bugfix");
    proto_sint(&mut env, 7, metrics.pid);
    proto_str(&mut env, 8, params.channel);
    proto_bytes(&mut env, 12, &device_info);
    proto_bytes(&mut env, 13, &[]);
    proto_str(&mut env, 14, or_not_set(params.version_name));
    proto_sint(&mut env, 15, metrics.ppid);
    proto_sint(&mut env, 18, i64::from(ts) + 766_353_820);
    proto_sint(&mut env, 19, i64::from(ts) + 16);
    proto_sint(&mut env, 20, i64::from(ts) - 1_072_050_540);

    let mut nested15 = Vec::with_capacity(24);
    proto_sint(&mut nested15, 1, seeds.medusa_counter.max(1));
    proto_sint(&mut nested15, 2, 5);
    proto_sint(&mut nested15, 3, MEDUSA_UNSET_COUNTER);
    proto_sint(&mut nested15, 5, MEDUSA_UNSET_COUNTER);

    let mut message = Vec::with_capacity(env.len() + 384);
    proto_bytes(&mut message, 1, &V5_MAGIC);
    proto_sint(&mut message, 2, 5);
    proto_sint(&mut message, 3, i64::from(seeds.medusa_msg_rand));
    proto_str(&mut message, 4, "8662");
    proto_str(&mut message, 5, params.device_id);
    proto_str(&mut message, 6, V5_LICENSE);
    proto_str(&mut message, 7, params.version_name);
    proto_str(&mut message, 8, "v04.10.03-ml-android");
    proto_sint(&mut message, 9, 0x040a_0300);
    proto_bytes(&mut message, 10, &flags);
    proto_sint(&mut message, 12, i64::from(ts));
    proto_bytes(&mut message, 13, &f13);
    proto_bytes(&mut message, 14, &query_sm3[0..6]);
    proto_bytes(&mut message, 15, &nested15);
    proto_sint(&mut message, 17, i64::from(ts));
    proto_str(&mut message, 20, "none");
    proto_sint(&mut message, 21, MEDUSA_DEVICE_STATUS);
    proto_bytes(&mut message, 23, &env);
    proto_str(&mut message, 24, MEDUSA_FIELD24_JSON);

    let nonce = seeds.medusa_nonce;
    let (hash, seed) = key_hash(&V5_SIGN_KEY, nonce);
    let xored = xmxor(&message, &hash);
    let mut transformed = Vec::with_capacity(flags.len() + xored.len());
    transformed.extend_from_slice(&flags);
    transformed.extend_from_slice(&xored);
    transformed.reverse();
    for (i, byte) in transformed.iter_mut().enumerate() {
        *byte ^= seed[(!i) & 3];
    }

    let check =
        0x1800_0001u32 | (((query_sm3[0] & 63) as u32) << 14) | (((f13[0] & 63) as u32) << 8);
    let mut packed = Vec::with_capacity(11 + transformed.len());
    packed.push(0xca);
    packed.extend_from_slice(&seeds.medusa_xm_rand.to_le_bytes());
    packed.extend_from_slice(&check.to_le_bytes());
    packed.extend_from_slice(&transformed);
    packed.push(((nonce >> 16) & 0xff) as u8);
    packed.push(((nonce >> 24) & 0xff) as u8);

    let aes_key = md5_bytes(&V5_SIGN_KEY[0..16]);
    let aes_iv = md5_bytes(&V5_SIGN_KEY[16..32]);
    let encrypted = aes_v3_v5(&aes_key, ts, &packed, &aes_iv)?;

    let mut prefix = [0u8; 20];
    prefix[0..4].copy_from_slice(&5u32.to_le_bytes());
    prefix[4..20].copy_from_slice(&V5_MAGIC);
    let ts_le = ts.to_le_bytes();
    for (i, byte) in prefix.iter_mut().enumerate() {
        *byte ^= ts_le[i & 3];
    }

    let mut out = Vec::with_capacity(24 + encrypted.len());
    out.extend_from_slice(&prefix);
    out.push((nonce & 0xff) as u8);
    out.push(((nonce >> 8) & 0xff) as u8);
    out.push(0);
    out.push(1);
    out.extend_from_slice(&encrypted);
    Ok(STANDARD.encode(out))
}

fn find_query_value<'a>(pairs: &'a [(String, String)], key: &str, default: &'a str) -> &'a str {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or(default)
}

/// Deterministic variant of `sign_playback_v5` taking explicit seeds (for unit verification).
pub fn sign_playback_v5_with_seeds(
    base_url: &str,
    query_pairs: &[(String, String)],
    body: Option<&[u8]>,
    now_ms: u64,
    seeds: &V5Seeds,
) -> Result<V5SignedRequest, String> {
    let ts = (now_ms / 1000) as u32;
    let device_type = find_query_value(query_pairs, "device_type", "25053RT47C");
    let params = V5MedusaParams {
        version_name: find_query_value(query_pairs, "version_name", "7.4.9.32"),
        device_id: find_query_value(query_pairs, "device_id", ""),
        os_version: find_query_value(query_pairs, "os_version", "16"),
        device_type,
        device_brand: find_query_value(query_pairs, "device_brand", infer_brand(device_type)),
        channel: find_query_value(query_pairs, "channel", "xiaomi_8662_64"),
    };

    let mut pairs: Vec<(String, String)> = query_pairs.to_vec();
    let slot = match pairs.iter().position(|(k, _)| k == "_rticket") {
        Some(idx) => idx,
        None => {
            pairs.push(("_rticket".to_string(), String::new()));
            pairs.len() - 1
        }
    };

    for offset in 0..1024u64 {
        let ticket = now_ms + offset;
        pairs[slot].1 = ticket.to_string();
        let query = encode_query_pairs(&pairs);
        if branch_v5(&query, body, ts) != 0 {
            continue;
        }
        let url = format!("{base_url}?{query}");
        let helios = helios_v5(ts, seeds.helios_random);
        let medusa = medusa_v5(&query, body, ts, params, seeds)?;
        let mut headers = vec![
            ("x-khronos".to_string(), ts.to_string()),
            ("x-helios".to_string(), helios),
            ("x-medusa".to_string(), medusa),
        ];
        if let Some(body_bytes) = body {
            headers.push((
                "Content-Type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ));
            headers.push(("x-ss-stub".to_string(), md5_upper_hex(body_bytes)));
        }
        return Ok(V5SignedRequest {
            url,
            headers,
            khronos: ts as u64,
            ticket,
        });
    }
    Err("failed to find valid v5 playback signing ticket within 1024 offsets".to_string())
}

/// Signs a Hongguo v5 mobile playback / detail request using caller-provided clock and RNG.
pub fn sign_playback_v5(
    base_url: &str,
    query_pairs: &[(String, String)],
    body: Option<&[u8]>,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> V5SignedRequest {
    let seeds = V5Seeds {
        process_started_ms: now_ms.saturating_sub(15_000),
        medusa_counter: next_medusa_counter(now_ms),
        helios_random: rng_u32(rng),
        medusa_msg_rand: rng_u32(rng) & 0x7fff_ffff,
        medusa_nonce: rng_u32(rng) & 0x7fff_ffff,
        medusa_xm_rand: rng_u32(rng) & 0x7fff_ffff,
    };
    sign_playback_v5_with_seeds(base_url, query_pairs, body, now_ms, &seeds)
        .expect("v5 playback signing ticket search (1024 offsets, ~1/16 hit rate)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tt_encrypt::{decode_hex, encode_hex_lower};
    use serde_json::Value;

    fn header_map(headers: &[(String, String)]) -> std::collections::BTreeMap<&str, &str> {
        headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    fn pairs_in_url_order(
        expected_url: &str,
        obj: &serde_json::Map<String, Value>,
    ) -> Vec<(String, String)> {
        let query = expected_url.split_once('?').unwrap().1;
        let mut pairs = Vec::new();
        for part in query.split('&') {
            let key = part.split_once('=').map(|(k, _)| k).unwrap_or(part);
            if key == "_rticket" {
                continue;
            }
            if let Some(val) = obj.get(key) {
                pairs.push((key.to_string(), val.as_str().unwrap_or("").to_string()));
            }
        }
        assert_eq!(pairs.len(), obj.len());
        pairs
    }

    #[test]
    fn v5_carrier_upstream_fixtures_match_byte_for_byte() {
        let raw = include_str!("../../tests/fixtures/signing-v5-carrier.json");
        let rows: Vec<Value> = serde_json::from_str(raw).expect("signing-v5-carrier.json");
        assert_eq!(rows.len(), 4);
        for (idx, row) in rows.iter().enumerate() {
            let key: [u8; 16] = decode_hex(row["key"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let iv: [u8; 16] = decode_hex(row["iv"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let src = decode_hex(row["source"].as_str().unwrap()).unwrap();
            let ts = row["ts"].as_u64().unwrap() as u32;
            let expected = row["encrypted"].as_str().unwrap();
            let actual = aes_v3_v5(&key, ts, &src, &iv).unwrap();
            assert_eq!(
                encode_hex_lower(&actual),
                expected,
                "carrier fixture {idx} mismatch"
            );
        }
    }

    #[test]
    fn v5_f13_upstream_fixtures_match_byte_for_byte() {
        let raw = include_str!("../../tests/fixtures/signing-v5-f13.json");
        let rows: Vec<Value> = serde_json::from_str(raw).expect("signing-v5-f13.json");
        assert_eq!(rows.len(), 32);
        for (idx, row) in rows.iter().enumerate() {
            let query: [u8; 32] = decode_hex(row["query"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let body: [u8; 16] = decode_hex(row["body"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let ts = row["ts"].as_u64().unwrap() as u32;
            let expected = row["digest"].as_str().unwrap();
            let actual = hash_f13_v5(&query, &body, ts).unwrap();
            assert_eq!(
                encode_hex_lower(&actual[0..16]),
                expected,
                "f13 fixture {idx} mismatch"
            );
            assert_eq!(actual[16] & 0x24, 0x24, "f13 checksum bit 5 must be set");
        }
    }

    #[test]
    fn v5_golden_vectors_and_real_device_medusa_invariants() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");
        let proc_started = json["meta"]["fixed_process_started_ms"].as_u64().unwrap();
        let v5 = &json["v5_signer"];

        // 1. aes_v3_v5_variants
        for (idx, row) in v5["aes_v3_v5_variants"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let key: [u8; 16] = decode_hex(row["key_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let iv: [u8; 16] = decode_hex(row["iv_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let src = decode_hex(row["source_hex"].as_str().unwrap()).unwrap();
            let ts = row["ts"].as_u64().unwrap() as u32;
            let expected = row["expected_hex"].as_str().unwrap();
            let actual = aes_v3_v5(&key, ts, &src, &iv).unwrap();
            assert_eq!(
                encode_hex_lower(&actual),
                expected,
                "aes_v3_v5 variant {idx}"
            );
        }

        // 2. standalone helios_v5 & deterministic real-device medusa_v5
        let hv = &v5["helios_v5"];
        assert_eq!(
            helios_v5(
                hv["ts_sec"].as_u64().unwrap() as u32,
                hv["random_u32"].as_u64().unwrap() as u32
            ),
            hv["expected"].as_str().unwrap()
        );
        let mv = &v5["medusa_v5"];
        let mv_vals = &mv["values"];
        let mv_draws = &mv["rng_u32_draws"];
        let mv_seeds = V5Seeds {
            process_started_ms: proc_started,
            medusa_counter: 42,
            helios_random: 0,
            medusa_msg_rand: (mv_draws["medusa_msg_rand"].as_u64().unwrap() as u32) & 0x7fff_ffff,
            medusa_nonce: (mv_draws["medusa_nonce"].as_u64().unwrap() as u32) & 0x7fff_ffff,
            medusa_xm_rand: (mv_draws["medusa_xm_rand"].as_u64().unwrap() as u32) & 0x7fff_ffff,
        };
        let mv_params = V5MedusaParams {
            version_name: mv_vals["version_name"].as_str().unwrap(),
            device_id: mv_vals["device_id"].as_str().unwrap(),
            os_version: mv_vals["os_version"].as_str().unwrap(),
            device_type: mv_vals["device_type"].as_str().unwrap(),
            device_brand: "HONOR",
            channel: mv_vals["channel"].as_str().unwrap(),
        };
        let mv_out = medusa_v5(
            mv["query"].as_str().unwrap(),
            None,
            mv["ts_sec"].as_u64().unwrap() as u32,
            mv_params,
            &mv_seeds,
        )
        .unwrap();
        let mv_out_again = medusa_v5(
            mv["query"].as_str().unwrap(),
            None,
            mv["ts_sec"].as_u64().unwrap() as u32,
            mv_params,
            &mv_seeds,
        )
        .unwrap();
        assert_eq!(mv_out, mv_out_again, "medusa_v5 must be deterministic");
        let mv_decoded = STANDARD.decode(&mv_out).unwrap();
        // Real-device medusa payload carries full device_block + env + field 24 (> 450 bytes decoded).
        assert!(
            mv_decoded.len() > 450,
            "real-device medusa_v5 unexpectedly short: {} bytes",
            mv_decoded.len()
        );
        assert_eq!(
            url_encode_v5("7.4.3.32 ~!*'()"),
            "7.4.3.32%20~%21*%27%28%29"
        );

        // 3. GET video_tab & POST multi_video_detail ticket selection, f13, helios, and stub
        for case_name in ["get_video_tab", "post_multi_video_detail"] {
            let case = &v5[case_name];
            let base = case["base_url"].as_str().unwrap();
            let pairs = pairs_in_url_order(
                case["expected_url"].as_str().unwrap(),
                case["query_values"].as_object().unwrap(),
            );
            let body_opt = case
                .get("body_gzip_hex")
                .and_then(|v| v.as_str())
                .map(|h| decode_hex(h).unwrap());
            let now_ms = case["now_ms"].as_u64().unwrap();
            let draws = &case["rng_u32_draws"];
            let seeds = V5Seeds {
                process_started_ms: proc_started,
                medusa_counter: 42,
                helios_random: draws["helios_random"].as_u64().unwrap() as u32,
                medusa_msg_rand: (draws["medusa_msg_rand"].as_u64().unwrap() as u32) & 0x7fff_ffff,
                medusa_nonce: (draws["medusa_nonce"].as_u64().unwrap() as u32) & 0x7fff_ffff,
                medusa_xm_rand: (draws["medusa_xm_rand"].as_u64().unwrap() as u32) & 0x7fff_ffff,
            };

            let signed =
                sign_playback_v5_with_seeds(base, &pairs, body_opt.as_deref(), now_ms, &seeds)
                    .expect(case_name);
            assert_eq!(
                signed.url,
                case["expected_url"].as_str().unwrap(),
                "{case_name} url"
            );

            let expected_hdrs = case["expected_headers"].as_object().unwrap();
            let actual_hdrs = header_map(&signed.headers);
            assert_eq!(
                actual_hdrs.len(),
                expected_hdrs.len(),
                "{case_name} header count"
            );
            for (k, v) in expected_hdrs {
                if k == "x-medusa" {
                    assert!(
                        STANDARD
                            .decode(actual_hdrs.get("x-medusa").copied().unwrap())
                            .unwrap()
                            .len()
                            > 450
                    );
                } else {
                    assert_eq!(
                        actual_hdrs.get(k.as_str()).copied(),
                        Some(v.as_str().unwrap()),
                        "{case_name} header {k}"
                    );
                }
            }

            let q = case["expected_query"].as_str().unwrap();
            let body_md5 = body_opt.as_deref().map(md5_bytes).unwrap_or([0u8; 16]);
            let f13 = hash_f13_v5(&sm3(q.as_bytes()), &body_md5, signed.khronos as u32).unwrap();
            assert_eq!(
                encode_hex_lower(&f13),
                case["expected_hash_f13_v5_hex"].as_str().unwrap(),
                "{case_name} f13"
            );
        }

        // 4. Verify in-place _rticket preservation (used by multi_video_model/player/v1)
        let mut seed_state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rng = |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                seed_state = seed_state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *b = (seed_state >> 32) as u8;
            }
        };
        let ordered_pairs = vec![
            ("device_platform".into(), "android".into()),
            ("_rticket".into(), String::new()),
            ("aid".into(), "8662".into()),
            ("device_id".into(), "7000000000000000001".into()),
            ("device_type".into(), "25053RT47C".into()),
            ("device_brand".into(), "Redmi".into()),
        ];
        let signed = sign_playback_v5(
            "https://api5-normal-sinfonlineb.fqnovel.com/novel/player/multi_video_model/player/v1",
            &ordered_pairs,
            Some(br#"{"dr_scene":"player"}"#),
            1_798_000_000_000,
            &mut rng,
        );
        let q = signed.url.split_once('?').unwrap().1;
        assert!(q.starts_with("device_platform=android&_rticket="));
        assert_eq!(
            branch_v5(q, Some(br#"{"dr_scene":"player"}"#), signed.khronos as u32),
            0
        );
        assert!(header_map(&signed.headers).contains_key("x-medusa"));
    }
}
