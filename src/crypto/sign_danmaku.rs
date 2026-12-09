// SPDX-License-Identifier: GPL-3.0-only
//! Official Hongguo timed-danmaku signer (`danmaku-sign.js` port, zero WASI).
//!
//! Used by `POST https://api5-normal-sinfonlineb.fqnovel.com/novel/commentapi/comment/list/{vid}/v1/`.

use crate::crypto::sm3::sm3;
use crate::crypto::tt_encrypt::{encode_hex_lower, md5_bytes};
use crate::crypto::write_varint;
use aes::Aes128;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockEncryptMut, KeyIvInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;

const ARGUS_KEY: [u8; 32] = [
    0xac, 0x1a, 0xda, 0xae, 0x95, 0xa7, 0xaf, 0x94, 0xa5, 0x11, 0x4a, 0xb3, 0xb3, 0xa9, 0x7d, 0xd8,
    0x00, 0x50, 0xaa, 0x0a, 0x39, 0x31, 0x4c, 0x40, 0x52, 0x8c, 0xae, 0xc9, 0x52, 0x56, 0xc2, 0x8c,
];

/// Output of danmaku comment-list request signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DanmakuSignedRequest {
    pub raw_query: String,
    pub headers: Vec<(String, String)>,
    pub khronos: u64,
    pub ticket: u64,
}

fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(data.len() + pad, pad as u8);
    out
}

fn quote_plus(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Builds the lexicographically sorted `quote_plus`-encoded query string for danmaku requests.
pub fn build_query(stamp_ms: u64, device_id: &str, install_id: &str) -> String {
    let rticket = stamp_ms.to_string();
    let mut pairs: [(&str, &str); 21] = [
        ("aid", "8662"),
        ("app_name", "novelread"),
        ("version_code", "73532"),
        ("version_name", "7.3.5.32"),
        ("manifest_version_code", "73532"),
        ("update_version_code", "73532"),
        ("channel", "update_64"),
        ("device_platform", "android"),
        ("os", "android"),
        ("ssmix", "a"),
        ("device_type", "25053RT47C"),
        ("device_brand", "Redmi"),
        ("language", "zh"),
        ("os_api", "36"),
        ("os_version", "16"),
        ("resolution", "1280*2772"),
        ("dpi", "520"),
        ("ac", "wifi"),
        ("device_id", device_id),
        ("iid", install_id),
        ("_rticket", &rticket),
    ];
    pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&quote_plus(k));
        out.push('=');
        out.push_str(&quote_plus(v));
    }
    out
}

/// Computes `X-Gorgon` for the danmaku endpoint (preserving non-swapping RC4 `box[i] = box[j]`).
pub fn comment_x_gorgon(raw_query: &str, stamp: u64, nonce: &[u8; 11]) -> String {
    let head2 = ((nonce[0] % 7) + 1) << 5;
    let head3 = 0xe0 | (nonce[1] & 0x0f);

    let mut seed = [0u8; 20];
    let digest = md5_bytes(raw_query.as_bytes());
    seed[0..4].copy_from_slice(&digest[0..4]);
    seed[12..16].copy_from_slice(&[0, 1, 7, 4]);
    seed[16..20].copy_from_slice(&(stamp as u32).to_be_bytes());

    let key: [u8; 8] = [0x4a, 0x00, 0x16, head3, 0x47, 0x6c, 0x00, head2];

    let mut sbox = [0u8; 256];
    for (i, slot) in sbox.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j: usize = 0;
    for i in 0..256 {
        j = (j + sbox[i] as usize + key[i & 7] as usize) & 0xff;
        sbox[i] = sbox[j];
    }

    j = 0;
    for (offset, byte) in seed.iter_mut().enumerate() {
        let i = (offset + 1) & 0xff;
        j = (j + sbox[i] as usize) & 0xff;
        sbox[i] = sbox[j];
        *byte ^= sbox[(sbox[i] as usize + sbox[j] as usize) & 0xff];
    }

    for i in 0..20 {
        let next = seed[(i + 1) % 20];
        seed[i] = (seed[i].rotate_left(4) ^ next).reverse_bits() ^ 0xeb;
    }

    let mut out = [0u8; 26];
    out[0] = 0x84;
    out[1] = 0x04;
    out[2] = head2;
    out[3] = head3;
    out[4] = 0x00;
    out[5] = 0x00;
    out[6..26].copy_from_slice(&seed);
    encode_hex_lower(&out)
}

/// Computes `X-Ladon` for the danmaku endpoint (34-round 64-bit ARX cipher).
pub fn comment_ladon(aid: &str, stamp: u64, prefix: &[u8; 4]) -> String {
    let mut md5_in = Vec::with_capacity(4 + aid.len());
    md5_in.extend_from_slice(prefix);
    md5_in.extend_from_slice(aid.as_bytes());
    let digest_hex = encode_hex_lower(&md5_bytes(&md5_in));
    let d = digest_hex.as_bytes();

    let mut left = u64::from_le_bytes(d[0..8].try_into().unwrap());
    let mut right = u64::from_le_bytes(d[8..16].try_into().unwrap());
    let mut queue = vec![
        u64::from_le_bytes(d[16..24].try_into().unwrap()),
        u64::from_le_bytes(d[24..32].try_into().unwrap()),
    ];

    let mut keys = [0u64; 34];
    for (i, slot) in keys.iter_mut().enumerate() {
        *slot = left;
        let mixed = right.rotate_right(8).wrapping_add(left) ^ (i as u64);
        queue.push(mixed);
        left = mixed ^ left.rotate_left(3);
        right = queue[i];
    }

    let plain = format!("{stamp}-1611921764-3019");
    let mut data = pkcs7_pad(plain.as_bytes());
    for block in data.as_chunks_mut::<16>().0 {
        let mut bl = u64::from_le_bytes(block[0..8].try_into().unwrap());
        let mut br = u64::from_le_bytes(block[8..16].try_into().unwrap());
        for &key in &keys {
            br = key ^ bl.wrapping_add(br.rotate_right(8));
            bl = br ^ bl.rotate_left(3);
        }
        block[0..8].copy_from_slice(&bl.to_le_bytes());
        block[8..16].copy_from_slice(&br.to_le_bytes());
    }

    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&data);
    STANDARD.encode(out)
}

/// Computes `X-Argus` for the danmaku endpoint (Protobuf + Simon 64/128 + AES-128-CBC).
pub fn comment_argus(raw_query: &str, stamp: u64, nonce: &[u8; 11]) -> String {
    let mut parts = Vec::with_capacity(160);
    let pb_varint = |buf: &mut Vec<u8>, field: u64, value: u64| {
        write_varint(buf, field * 8);
        write_varint(buf, value);
    };
    let pb_bytes = |buf: &mut Vec<u8>, field: u64, value: &[u8]| {
        write_varint(buf, field * 8 + 2);
        write_varint(buf, value.len() as u64);
        buf.extend_from_slice(value);
    };

    pb_varint(&mut parts, 1, 0x2020_0929u64 * 2);
    pb_varint(&mut parts, 2, 2);
    let n3 = u32::from_le_bytes(nonce[6..10].try_into().unwrap()) as u64;
    pb_varint(&mut parts, 3, n3);
    pb_bytes(&mut parts, 4, b"3019");
    pb_bytes(&mut parts, 6, b"1611921764");
    pb_bytes(&mut parts, 7, b"6.8.1.32");
    pb_bytes(&mut parts, 8, b"v04.07.01-ml-android");
    pb_varint(&mut parts, 9, 135_135_744);
    pb_bytes(&mut parts, 10, &[0u8; 8]);
    pb_varint(&mut parts, 12, stamp.wrapping_mul(2));

    let body_hash = sm3(&[0u8; 16]);
    let query_hash = sm3(raw_query.as_bytes());
    pb_bytes(&mut parts, 13, &body_hash[0..6]);
    pb_bytes(&mut parts, 14, &query_hash[0..6]);

    let mut nested = vec![0x08u8, (2 + (nonce[10] % 49) * 2)];
    for field in [2u64, 3, 4] {
        write_varint(&mut nested, field * 8);
        write_varint(&mut nested, 1_388_734);
    }
    pb_bytes(&mut parts, 15, &nested);
    pb_bytes(&mut parts, 20, b"none");
    pb_varint(&mut parts, 21, 738);

    let mut data = pkcs7_pad(&parts);

    let mut deriv_in = [0u8; 68];
    deriv_in[0..32].copy_from_slice(&ARGUS_KEY);
    deriv_in[32..36].copy_from_slice(&[0x3c, 0xcc, 0x56, 0x7b]);
    deriv_in[36..68].copy_from_slice(&ARGUS_KEY);
    let derived = sm3(&deriv_in);

    let mut rounds = [0u64; 72];
    for i in 0..4 {
        rounds[i] = u64::from_le_bytes(derived[i * 8..i * 8 + 8].try_into().unwrap());
    }
    for i in 4..72 {
        let mut mixed = rounds[i - 1].rotate_right(3) ^ rounds[i - 3];
        mixed ^= mixed.rotate_right(1);
        let z_bit = (0x3dc9_4c3a_046d_678bu64 >> ((i - 4) % 62)) & 1;
        rounds[i] = (!rounds[i - 4]) ^ mixed ^ z_bit ^ 3;
    }

    for block in data.as_chunks_mut::<16>().0 {
        let mut left = u64::from_le_bytes(block[0..8].try_into().unwrap());
        let mut right = u64::from_le_bytes(block[8..16].try_into().unwrap());
        for &rk in &rounds {
            let next =
                left ^ (right.rotate_left(1) & right.rotate_left(8)) ^ right.rotate_left(2) ^ rk;
            left = right;
            right = next;
        }
        block[0..8].copy_from_slice(&left.to_le_bytes());
        block[8..16].copy_from_slice(&right.to_le_bytes());
    }

    const XOR_MASK: [u8; 8] = [0xd0, 0x4f, 0xfd, 0xff, 0xd0, 0x4f, 0xfd, 0xff];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= XOR_MASK[i & 7];
    }
    let mut reversed = Vec::with_capacity(8 + data.len());
    reversed.extend_from_slice(&XOR_MASK);
    reversed.extend_from_slice(&data);
    reversed.reverse();

    let mut container_raw = Vec::with_capacity(9 + reversed.len() + 2);
    container_raw.extend_from_slice(&[0xa6, 0xe7, 0x83, 0xee, 0x70, 0x01, 0x10, 0x09, 0x18]);
    container_raw.extend_from_slice(&reversed);
    container_raw.extend_from_slice(&[0x56, 0x7b]);
    let mut container = pkcs7_pad(&container_raw);

    let aes_key = md5_bytes(&ARGUS_KEY[0..16]);
    let aes_iv = md5_bytes(&ARGUS_KEY[16..32]);
    let container_len = container.len();
    let encrypted = Aes128CbcEnc::new(&aes_key.into(), &aes_iv.into())
        .encrypt_padded_mut::<NoPadding>(&mut container, container_len)
        .expect("container is PKCS#7 padded to a multiple of 16 bytes");

    let mut out = Vec::with_capacity(2 + encrypted.len());
    out.extend_from_slice(&[0x3c, 0xcc]);
    out.extend_from_slice(encrypted);
    STANDARD.encode(out)
}

/// Signs a danmaku comment-list request (`POST /novel/commentapi/comment/list/{vid}/v1/`).
pub fn sign_danmaku_request(
    _vid: &str,
    device_id: &str,
    install_id: &str,
    now_ms: u64,
    nonce: &[u8; 11],
) -> DanmakuSignedRequest {
    let khronos = now_ms / 1000;
    let ticket = khronos * 1000;
    let raw_query = build_query(now_ms, device_id, install_id);
    let prefix: [u8; 4] = nonce[2..6].try_into().unwrap();

    let headers = vec![
        (
            "X-Gorgon".to_string(),
            comment_x_gorgon(&raw_query, khronos, nonce),
        ),
        ("X-Khronos".to_string(), khronos.to_string()),
        ("X-SS-Req-Ticket".to_string(), ticket.to_string()),
        ("X-SS-STUB".to_string(), String::new()),
        (
            "X-Argus".to_string(),
            comment_argus(&raw_query, khronos, nonce),
        ),
        (
            "X-Ladon".to_string(),
            comment_ladon("8662", khronos, &prefix),
        ),
    ];

    DanmakuSignedRequest {
        raw_query,
        headers,
        khronos,
        ticket,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tt_encrypt::decode_hex;
    use serde_json::Value;

    #[test]
    fn danmaku_signer_matches_golden_vector() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");
        let dm = &json["danmaku_signer"];

        let stamp_ms = dm["stamp_ms"].as_u64().unwrap();
        let device_id = dm["device_id"].as_str().unwrap();
        let install_id = dm["install_id"].as_str().unwrap();
        let nonce: [u8; 11] = decode_hex(dm["nonce_11b_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        let signed = sign_danmaku_request(
            "7710505458045291545",
            device_id,
            install_id,
            stamp_ms,
            &nonce,
        );
        assert_eq!(signed.raw_query, dm["expected_raw_query"].as_str().unwrap());
        assert_eq!(signed.khronos, dm["stamp_sec"].as_u64().unwrap());

        let expected = dm["expected_headers"].as_object().unwrap();
        let actual: std::collections::BTreeMap<&str, &str> = signed
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(actual.len(), expected.len());
        for (k, v) in expected {
            assert_eq!(
                actual.get(k.as_str()).copied(),
                Some(v.as_str().unwrap()),
                "danmaku header {k} mismatch"
            );
        }
    }
}
