// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust helpers for `ttEncrypt` (anonymous device registration),
//! `decryptSpadeUrl` (`fallback_api` encrypted media URLs), MD5, gzip, and hex.

use crate::crypto::spade::decode_base64_flexible;
use aes::Aes128;
use aes::cipher::block_padding::{NoPadding, Pkcs7};
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use md5::{Digest as _, Md5};
use sha2::Sha512;
use std::io::{Read, Write};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// Protocol KDF salt shared by `ttEncrypt` (`device_register`) and `decryptSpadeUrl`.
pub const KDF_SALT: [u8; 64] = [
    0x4d, 0xd4, 0xc2, 0xe6, 0xb8, 0x31, 0x62, 0x09, 0x0e, 0x52, 0xb3, 0xc7, 0xa6, 0x73, 0x3b, 0xa4,
    0x1c, 0xb2, 0x46, 0x2b, 0x82, 0x9a, 0xb5, 0x8a, 0x19, 0x6b, 0x39, 0xdb, 0x57, 0x17, 0x75, 0x24,
    0xf4, 0x9b, 0xaf, 0x7f, 0x08, 0xe8, 0xd6, 0x8d, 0x26, 0xa7, 0x2e, 0x37, 0xc1, 0xa9, 0x5a, 0x2f,
    0x1f, 0x05, 0xa5, 0x18, 0x92, 0xae, 0xf2, 0x94, 0x97, 0x32, 0xb6, 0x2a, 0x38, 0xaa, 0xdd, 0x58,
];

const TT_ENCRYPT_MAGIC: [u8; 6] = [0x74, 0x63, 0x05, 0x10, 0x00, 0x00];
const MAX_GZIP_DECOMPRESS_BYTES: usize = 16 * 1024 * 1024;

/// Computes raw 16-byte MD5 digest.
pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// Computes uppercase 32-char hexadecimal MD5 digest (used for `x-ss-stub`).
pub fn md5_upper_hex(data: &[u8]) -> String {
    encode_hex_upper(&md5_bytes(data))
}

/// Encodes bytes as lowercase hexadecimal.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes bytes as uppercase hexadecimal.
pub fn encode_hex_upper(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string (case-insensitive) into raw bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err("hex string length must be even".to_string());
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Gzip-compresses `data` using pure-Rust `miniz_oxide`.
pub fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| format!("gzip write failed: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("gzip finish failed: {e}"))
}

/// Gzip-decompresses `data` with a 16 MiB safety cap.
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let decoder = GzDecoder::new(data);
    let mut limited = decoder.take((MAX_GZIP_DECOMPRESS_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip decompress failed: {e}"))?;
    if out.len() > MAX_GZIP_DECOMPRESS_BYTES {
        return Err("gzip payload exceeds 16 MiB limit".to_string());
    }
    Ok(out)
}

fn derive_sha512_key_iv(seed: &[u8]) -> ([u8; 16], [u8; 16]) {
    let h1 = Sha512::digest(seed);
    let mut hasher = Sha512::new();
    hasher.update(h1);
    hasher.update(KDF_SALT);
    let derived = hasher.finalize();
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&derived[0..16]);
    iv.copy_from_slice(&derived[16..32]);
    (key, iv)
}

/// Encrypts a pre-gzipped device-registration payload using the `ttEncrypt` wire format:
/// `0x746305100000 || random_salt(32B) || AES-128-CBC-PKCS7(SHA512(gzipped) || gzipped)`.
pub fn tt_encrypt_from_gzip(gzipped: &[u8], random_salt: &[u8; 32]) -> Result<Vec<u8>, String> {
    let (key, iv) = derive_sha512_key_iv(random_salt);
    let integrity = Sha512::digest(gzipped);
    let mut plaintext = Vec::with_capacity(64 + gzipped.len());
    plaintext.extend_from_slice(&integrity);
    plaintext.extend_from_slice(gzipped);

    let ciphertext =
        Aes128CbcEnc::new(&key.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(&plaintext);

    let mut out = Vec::with_capacity(TT_ENCRYPT_MAGIC.len() + random_salt.len() + ciphertext.len());
    out.extend_from_slice(&TT_ENCRYPT_MAGIC);
    out.extend_from_slice(random_salt);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Gzip-compresses `payload_json` and wraps it with `ttEncrypt`.
pub fn tt_encrypt_device_register(
    payload_json: &[u8],
    random_salt: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let gzipped = gzip_compress(payload_json)?;
    tt_encrypt_from_gzip(&gzipped, random_salt)
}

/// Decrypts an encrypted `fallback_api` (`vas-lf-x.snssdk.com`) media URL using `key_seed`.
pub fn decrypt_spade_url(ciphertext_b64: &str, key_seed_b64: &str) -> Result<String, String> {
    let trimmed = ciphertext_b64.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let raw = decode_base64_flexible(trimmed)?;
    if raw.len() < 5 {
        return Err("spade URL ciphertext too short".to_string());
    }
    if raw[0] != 0xa8 || raw[2] != 0x01 || raw[3] != 0x00 {
        return Err("spade URL header format error".to_string());
    }
    let cipher_len = ((raw.len() - 4) / 16) * 16;
    if cipher_len == 0 {
        return Err("spade URL ciphertext has no complete block".to_string());
    }
    let seed = decode_base64_flexible(key_seed_b64)?;
    let (key, iv) = derive_sha512_key_iv(&seed);

    let mut buf = raw[4..4 + cipher_len].to_vec();
    let decrypted = Aes128CbcDec::new(&key.into(), &iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| "spade URL AES-128-CBC decrypt failed".to_string())?;

    let mut end = decrypted.len();
    if end > 0 {
        let padding = decrypted[end - 1] as usize;
        if (1..=16).contains(&padding) && padding <= end {
            end -= padding;
        }
    }
    while end > 0 && decrypted[end - 1] == 0 {
        end -= 1;
    }
    String::from_utf8(decrypted[..end].to_vec())
        .map_err(|e| format!("spade URL plaintext is not valid UTF-8: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn tt_encrypt_matches_golden_vectors() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");

        for key in ["minimal_from_gzip_bytes", "full_device_register_request"] {
            let v = &json["tt_encrypt"][key];
            let gzipped = decode_hex(v["gzipped_hex"].as_str().unwrap()).unwrap();
            let salt_vec = decode_hex(v["random_32b_hex"].as_str().unwrap()).unwrap();
            let salt: [u8; 32] = salt_vec.try_into().unwrap();
            let expected_body = v["expected_body_hex"].as_str().unwrap();
            let expected_stub = v["expected_x_ss_stub"].as_str().unwrap();

            let actual = tt_encrypt_from_gzip(&gzipped, &salt).expect("tt_encrypt_from_gzip");
            assert_eq!(encode_hex_lower(&actual), expected_body, "ttEncrypt {key}");
            assert_eq!(md5_upper_hex(&actual), expected_stub, "x-ss-stub {key}");

            // Also verify end-to-end gzip + tt_encrypt_device_register roundtrip
            let pt_json = v["plaintext_json_utf8"].as_str().unwrap();
            let decompressed = gzip_decompress(&gzipped).unwrap();
            assert_eq!(decompressed, pt_json.as_bytes());
            let re_enc = tt_encrypt_device_register(pt_json.as_bytes(), &salt).unwrap();
            assert_eq!(&re_enc[..6], &TT_ENCRYPT_MAGIC);
            assert_eq!(&re_enc[6..38], &salt);
        }
    }

    #[test]
    fn decrypt_spade_url_matches_golden_vectors() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");

        for key in ["synthetic", "live"] {
            let v = &json["decrypt_spade_url"][key];
            if v.is_null() {
                continue;
            }
            let ct = v["ciphertext_b64"].as_str().unwrap();
            let seed = v["key_seed_b64"].as_str().unwrap();
            let expected = v["expected_url"].as_str().unwrap();
            let actual = decrypt_spade_url(ct, seed).expect("decrypt_spade_url");
            assert_eq!(actual, expected, "decrypt_spade_url mismatch on {key}");
        }
    }

    #[test]
    fn gzip_roundtrip() {
        let input = b"{\"series_id\":\"7710503618658454553\",\"dr_scene\":\"preload\"}";
        let gz = gzip_compress(input).unwrap();
        let plain = gzip_decompress(&gz).unwrap();
        assert_eq!(plain, input);
    }
}
