// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust, zero-WASI Argus 551 + Ladon playback signer (`x-argus`, `x-ladon`).
//!
//! Used by:
//! - `POST /novel/player/video_detail/v1/` (episode catalog & drama metadata)
//! - `GET /reading/bookapi/video_tab/multi_video_model/v1/` (playback streams)
//!
//! Independently implemented from the public Argus 551 / Ladon wire protocol and pinned
//! against cross-implementation golden vectors (`aston314/hongguo-tv`, `hongguo-open-player`).

use aes::Aes128;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockEncryptMut, KeyIvInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::crypto::sm3::sm3;
use crate::crypto::tt_encrypt::{encode_hex_lower, md5_bytes};
use crate::crypto::{rng_u32, write_varint};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;

const PLAYER_LICENSE_ID: &str = "1611921764";
const DEFAULT_AID: &str = "1967";
const DEFAULT_DEVICE_MODEL: &str = "NX551J";

const ARGUS_SIGN_KEY: [u8; 32] = [
    0xfc, 0x78, 0xe0, 0xa9, 0x65, 0x7a, 0x0c, 0x74, 0x8c, 0xe5, 0x15, 0x59, 0x90, 0x3c, 0xcf, 0x03,
    0x51, 0x0e, 0x51, 0xd3, 0xcf, 0xf2, 0x32, 0xd7, 0x13, 0x43, 0xe8, 0x8a, 0x32, 0x1c, 0x53, 0x04,
];
const ARGUS_AES_KEY: [u8; 16] = [
    0xd3, 0x1e, 0x37, 0x18, 0x28, 0x8a, 0x10, 0x27, 0xba, 0xab, 0x59, 0xf1, 0x46, 0xa0, 0x9a, 0x9c,
];
const ARGUS_AES_IV: [u8; 16] = [
    0xea, 0x18, 0x0a, 0x03, 0x36, 0xed, 0x35, 0x2f, 0xcd, 0x24, 0xe4, 0xd5, 0x00, 0x18, 0xae, 0x54,
];
const ARGUS_MASK: [u8; 8] = [0xf2, 0xf7, 0xfc, 0xff, 0xf2, 0xf7, 0xfc, 0xff];
const ARGUS_TAIL: [u8; 9] = [0xea, 0xfb, 0x2c, 0xfe, 0x85, 0x68, 0x51, 0x91, 0x54];

fn pb_varint(out: &mut Vec<u8>, tag: u32, value: u32) {
    write_varint(out, (tag as u64) << 3);
    write_varint(out, value as u64);
}

fn pb_bytes(out: &mut Vec<u8>, tag: u32, value: &[u8]) {
    write_varint(out, ((tag as u64) << 3) | 2);
    write_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn pkcs7_pad16(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(data.len() + pad, pad as u8);
    out
}

fn percent_decode_query_part(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = hex_val(bytes[i + 1]);
                let lo = hex_val(bytes[i + 2]);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for part in query.split('&') {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        if percent_decode_query_part(k) == name {
            return Some(percent_decode_query_part(v));
        }
    }
    None
}

fn simon_key_schedule() -> [u64; 72] {
    let mut expanded = [0u64; 72];
    for (i, slot) in expanded.iter_mut().take(4).enumerate() {
        *slot = u64::from_le_bytes(ARGUS_SIGN_KEY[i * 8..i * 8 + 8].try_into().unwrap());
    }
    for i in 4..72 {
        let mut tmp = expanded[i - 1].rotate_right(3) ^ expanded[i - 3];
        tmp ^= tmp.rotate_right(1);
        let bit = (0x3dc9_4c3a_046d_678bu64 >> ((i - 4) % 62)) & 1;
        expanded[i] = (!expanded[i - 4]) ^ tmp ^ bit ^ 3;
    }
    expanded
}

fn simon_encrypt_in_place(blocks: &mut [u8]) {
    let keys = simon_key_schedule();
    for chunk in blocks.as_chunks_mut::<16>().0 {
        let mut x = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let mut y = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        for &rk in &keys {
            let prev = y;
            y = x ^ (y.rotate_left(1) & y.rotate_left(8)) ^ y.rotate_left(2) ^ rk;
            x = prev;
        }
        chunk[0..8].copy_from_slice(&x.to_le_bytes());
        chunk[8..16].copy_from_slice(&y.to_le_bytes());
    }
}

/// Computes the Argus 551 `x-argus` header bound to `query`, `body_md5`, `ts`, and identity fields.
pub fn argus_header(
    query: &str,
    body_md5: [u8; 16],
    ts: u32,
    nonce: u32,
    aid: &str,
    device_id: &str,
    install_id: &str,
) -> String {
    let body_hash = sm3(&body_md5);
    let query_hash = if query.is_empty() {
        sm3(&[0u8; 16])
    } else {
        sm3(query.as_bytes())
    };
    let aid_val = if aid.is_empty() || aid == "0" {
        DEFAULT_AID
    } else {
        aid
    };
    let version_name = query_param(query, "version_name").unwrap_or_default();
    let device_model = query_param(query, "device_type")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DEVICE_MODEL.to_string());

    let mut counters = Vec::with_capacity(24);
    pb_varint(&mut counters, 1, 1);
    pb_varint(&mut counters, 2, 1);
    pb_varint(&mut counters, 3, 1);
    pb_varint(&mut counters, 7, 0xc792_eccc);

    let mut device = Vec::with_capacity(32);
    pb_bytes(&mut device, 1, device_model.as_bytes());
    pb_varint(&mut device, 2, 8196);
    pb_varint(&mut device, 4, 0x80e0_d800);

    let mut bean = Vec::with_capacity(256);
    pb_varint(&mut bean, 1, 1_077_940_818);
    pb_varint(&mut bean, 2, 2);
    pb_varint(&mut bean, 3, nonce);
    pb_bytes(&mut bean, 4, aid_val.as_bytes());
    pb_bytes(&mut bean, 5, device_id.as_bytes());
    pb_bytes(&mut bean, 6, PLAYER_LICENSE_ID.as_bytes());
    pb_bytes(&mut bean, 7, version_name.as_bytes());
    pb_bytes(&mut bean, 8, b"v04.04.05-ov-android");
    pb_varint(&mut bean, 9, 134_744_640);
    pb_bytes(&mut bean, 10, &[0u8; 8]);
    pb_varint(&mut bean, 11, 0);
    pb_varint(&mut bean, 12, ts.wrapping_shl(1));
    pb_bytes(&mut bean, 13, &body_hash[..6]);
    pb_bytes(&mut bean, 14, &query_hash[..6]);
    pb_bytes(&mut bean, 15, &counters);
    pb_bytes(&mut bean, 16, install_id.as_bytes());
    pb_bytes(&mut bean, 20, b"none");
    pb_varint(&mut bean, 21, 738);
    pb_bytes(&mut bean, 23, &device);
    pb_varint(&mut bean, 25, 2);

    let mut plain = pkcs7_pad16(&bean);
    simon_encrypt_in_place(&mut plain);

    let mut frame = Vec::with_capacity(ARGUS_MASK.len() + plain.len() + ARGUS_TAIL.len() + 18);
    frame.extend_from_slice(&ARGUS_MASK);
    frame.extend_from_slice(&plain);
    frame.extend_from_slice(&ARGUS_TAIL);
    for (i, byte) in frame.iter_mut().enumerate().skip(ARGUS_MASK.len()) {
        *byte ^= ARGUS_MASK[i % ARGUS_MASK.len()];
    }
    frame.reverse();
    frame.extend_from_slice(b"ao");
    let mut padded = pkcs7_pad16(&frame);

    let encrypted_len = padded.len();
    let enc = Aes128CbcEnc::new(&ARGUS_AES_KEY.into(), &ARGUS_AES_IV.into())
        .encrypt_padded_mut::<NoPadding>(&mut padded, encrypted_len)
        .expect("PKCS#7 padded length is always a multiple of 16");

    let mut out = Vec::with_capacity(2 + enc.len());
    out.extend_from_slice(&[0xf2, 0x81]);
    out.extend_from_slice(enc);
    STANDARD.encode(out)
}

/// Computes the Ladon `x-ladon` header for timestamp `ts`, random 4-byte `nonce`, and `aid`.
pub fn ladon_header(ts: u32, nonce: u32, aid: &str) -> String {
    let seed = nonce.to_le_bytes();
    let aid_val = if aid.is_empty() { DEFAULT_AID } else { aid };
    let mut md5_in = Vec::with_capacity(4 + aid_val.len());
    md5_in.extend_from_slice(&seed);
    md5_in.extend_from_slice(aid_val.as_bytes());
    let hex_key = encode_hex_lower(&md5_bytes(&md5_in));
    let hb = hex_key.as_bytes();

    let mut k = u64::from_le_bytes(hb[0..8].try_into().unwrap());
    let mut pending = [
        u64::from_le_bytes(hb[8..16].try_into().unwrap()),
        u64::from_le_bytes(hb[16..24].try_into().unwrap()),
        u64::from_le_bytes(hb[24..32].try_into().unwrap()),
    ];
    let mut keys = [0u64; 34];
    for (i, slot) in keys.iter_mut().enumerate() {
        *slot = k;
        let x = (pending[0].rotate_right(8).wrapping_add(k)) ^ (i as u64);
        pending = [pending[1], pending[2], x];
        k = x ^ k.rotate_left(3);
    }

    let text = format!("{ts}-{PLAYER_LICENSE_ID}-{aid_val}");
    let mut plain = pkcs7_pad16(text.as_bytes());
    for block in plain.as_chunks_mut::<16>().0 {
        let mut a = u64::from_le_bytes(block[0..8].try_into().unwrap());
        let mut b = u64::from_le_bytes(block[8..16].try_into().unwrap());
        for &rk in &keys {
            b = rk ^ a.wrapping_add(b.rotate_right(8));
            a = b ^ a.rotate_left(3);
        }
        block[0..8].copy_from_slice(&a.to_le_bytes());
        block[8..16].copy_from_slice(&b.to_le_bytes());
    }

    let mut out = Vec::with_capacity(4 + plain.len());
    out.extend_from_slice(&seed);
    out.extend_from_slice(&plain);
    STANDARD.encode(out)
}

/// Deterministic Argus 551 + Ladon playback header builder for unit tests.
pub fn sign_player_headers_with_seeds(
    query: &str,
    body: Option<&[u8]>,
    ts: u32,
    argus_nonce: u32,
    ladon_nonce: u32,
) -> Vec<(String, String)> {
    let aid = query_param(query, "aid")
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| DEFAULT_AID.to_string());
    let device_id = query_param(query, "device_id").unwrap_or_default();
    let install_id = query_param(query, "iid").unwrap_or_default();
    let (body_md5, stub) = match body {
        Some(bytes) if !bytes.is_empty() => {
            let digest = md5_bytes(bytes);
            (digest, Some(encode_hex_lower(&digest)))
        }
        _ => ([0u8; 16], None),
    };

    let mut headers = vec![
        (
            "x-ss-req-ticket".to_string(),
            (ts as u64 * 1000).to_string(),
        ),
        ("x-khronos".to_string(), ts.to_string()),
        ("x-ladon".to_string(), ladon_header(ts, ladon_nonce, &aid)),
        (
            "x-argus".to_string(),
            argus_header(
                query,
                body_md5,
                ts,
                argus_nonce,
                &aid,
                &device_id,
                &install_id,
            ),
        ),
    ];
    if let Some(stub_hex) = stub {
        headers.push(("x-ss-stub".to_string(), stub_hex));
    }
    headers
}

/// Signs a playback or detail request with Argus 551 + Ladon headers using caller RNG.
pub fn sign_player_headers(
    query: &str,
    body: Option<&[u8]>,
    ts: u32,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Vec<(String, String)> {
    let argus_nonce = rng_u32(rng);
    let ladon_nonce = rng_u32(rng);
    sign_player_headers_with_seeds(query, body, ts, argus_nonce, ladon_nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_argus(query: &str, body: &[u8], ts: u32, nonce: u32) -> String {
        let body_md5 = if body.is_empty() {
            [0u8; 16]
        } else {
            md5_bytes(body)
        };
        let aid = query_param(query, "aid").unwrap_or_else(|| DEFAULT_AID.to_string());
        let device_id = query_param(query, "device_id").unwrap_or_default();
        let install_id = query_param(query, "iid").unwrap_or_default();
        argus_header(query, body_md5, ts, nonce, &aid, &device_id, &install_id)
    }

    #[test]
    fn ladon_golden_vectors_match_byte_for_byte() {
        const NONCE: u32 = 0x0403_0201;
        assert_eq!(
            ladon_header(1_700_000_000, NONCE, "1967"),
            "AQIDBKM7Y7bWnOIUXmTybD6/MpGbuge4sBwUJsyHVivhtMsH"
        );
        assert_eq!(
            ladon_header(1_800_000_000, NONCE, "8662"),
            "AQIDBPhgjvKhYEWp2lodHDSBnITF8APHUjBLe2ja98bNrRn+"
        );
    }

    #[test]
    fn argus_golden_vectors_match_byte_for_byte() {
        // Cross-implementation golden vectors (aston314/hongguo-tv + hongguo-open-player PR #92).
        assert_eq!(
            test_argus(
                "aid=1967&device_id=test-device&iid=test-install",
                b"",
                1_700_000_000,
                659_662_259
            ),
            "8oGwZRLe2V38m+1gfqIeLa2MoV9ZBWosW5Y0NXKHAB2aEYRF86eNA7rLWm6xUCiwYMBDI/yq5ajsCmDF+Zws9KOfZO0mqezSYjF9/D5C1EliRxXJBBuZBaQZJgT6gakwiRnJkm+8F1ZVFIFO9GxkdwLxdxYidY2sLQjAsG8q4241ayJ/0zOxsVJNlqzPs7PfJb83zY6J1eIUaugTB6QnbXOKEQUgLhiYC0Uszr1vBP2Vj1cgtWu0IgouGM/ie3CohEAkY2oOkN/W1leWheBszijv"
        );
        assert_eq!(
            test_argus(
                "aid=8662&device_id=7000000000000000001&iid=7000000000000000002&version_name=7.1.3.32&_rticket=1800000000999&ts=1800000000",
                br#"{"video_id":"123","biz_param":{"video_platform":3}}"#,
                1_800_000_000,
                u32::MAX
            ),
            "8oGzD48Lx0I+DCXDwk+l2r54SBRLSexXn2DlWQdGZE1UFZXj1GWup1ztpbF3eGeKcJAItaddhQwgYm7odM2byEYHtJ0pNvNUAoumWtQPqducerNIGe0Hs3z5V7oJDVgEySh6Kqc69jI8T+zU13SblzavSSZGSegC030jul66JPvjsBGzZoerKy88GDYDbumRNPCtqnfztLNNlGwmnA+0Tv+dnBC1xJ9rIEBThybfhq8wL5YqxxstLwuLGffOIlbxoQdheycfZBDpJG5kiK4eX7b3gr+PVkmCZBkJleZIYDl22UQS7nQGJKyu/a0U2MC7oWo="
        );
        assert_eq!(
            test_argus("", b"", 1_700_000_000, 0),
            "8oHyrVYEy1xDCDlx64ko40qC6JC9VYY/ZkjJzEl50iSFDw8Yfph1hupLxfKrA9GswSEz0Yi4goA7OQ4u+H8ECdOaHRbHCQV+QFNgNz4TTRpioctLgrN97GbIKIQgZJjNRNiwbGqa+jIbLonncbTbsGIMv2WphwNMhXazKSewxik7/ecf0/SUOIiVd/3LhLMGeCIy+/ngOQr9VXnvmCb8HyzUbr01+pgwc1OKSfU29+FP4vYSq2WdmLCpvopUNQZhB8U="
        );
        assert_eq!(
            argus_header(
                "aid=1967&device_id=dev_aaaaaaaa&iid=111",
                [0u8; 16],
                1_700_000_000,
                659_662_259,
                "1967",
                "dev_aaaaaaaa",
                ""
            ),
            "8oHyrVYEy1xDCDlx64ko40qC6JC9VYY/ZkjJzEl50iSFDw8Yfph1hupLxfKrA9GswSEz0Yi4goA7OQ4u+H8ECdOaQDL4GduQ3LULSq9Q4iSEGbS3L6G24GXChtnmPr6n46M2PLlKpXvF7uE0lhH4yD+X69FpdM41gQwx5Y5U3NdwXFaxlqYFszyp7dlUE6BEBWqwDsiAH8Jk9TGKr/jfHt4fVmMc9zRyNRdGeV0x6aP//x7aV+8Po8a/9KK3UNG5KEpmIgzRT6NUttkBP9gRNUh3"
        );
    }

    #[test]
    fn sign_player_headers_emits_required_headers_and_stub_only_for_body() {
        let q = "aid=8662&device_id=7001&iid=7002&version_name=7.4.3.32&device_type=25053RT47C";
        let get_hdrs = sign_player_headers_with_seeds(q, None, 1_798_000_000, 11, 22);
        assert_eq!(get_hdrs.len(), 4);
        assert!(get_hdrs.iter().all(|(k, _)| k != "x-ss-stub"));
        assert!(
            get_hdrs
                .iter()
                .any(|(k, v)| k == "x-argus" && v.starts_with("8o") && v.len() > 64)
        );

        let post_hdrs =
            sign_player_headers_with_seeds(q, Some(br#"{"series_id":"1"}"#), 1_798_000_000, 11, 22);
        assert_eq!(post_hdrs.len(), 5);
        assert!(
            post_hdrs
                .iter()
                .any(|(k, v)| k == "x-ss-stub" && v.len() == 32)
        );
    }
}
