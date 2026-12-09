// SPDX-License-Identifier: GPL-3.0-only
//! Spade-A content key derivation (CENC AES-128 key from `encrypt_info.spade_a`).

use crate::crypto::tt_encrypt::decode_hex;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

/// Decodes a standard or URL-safe base64 string (with or without `=` padding).
pub(crate) fn decode_base64_flexible(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input
        .trim()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    let stripped = cleaned.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(stripped)
        .or_else(|_| STANDARD.decode(&cleaned))
        .map_err(|e| format!("invalid base64: {e}"))
}

/// Derives the 16-byte CENC AES-128 content key from a `spade_a` string.
pub fn derive_spade_key(spade_a: &str) -> Result<[u8; 16], String> {
    let raw = decode_base64_flexible(spade_a)?;
    if raw.len() < 3 {
        return Err("spade_a too short".to_string());
    }
    let k0 = (raw[0] ^ raw[1] ^ raw[2]) as usize;
    let v8 = (raw.len() + 47)
        .checked_sub(k0)
        .ok_or_else(|| "spade_a key offset underflow".to_string())?
        .min(raw.len() - 1);
    if v8 < 33 {
        return Err("spade_a key length invalid".to_string());
    }

    let mut work = raw[1..1 + v8].to_vec();
    let mut a = 0x55u8;
    let mut b = 0xfau8;
    for (i, byte) in work.iter_mut().enumerate() {
        let old = *byte;
        let prev = if (i & 1) == 1 { a } else { b };
        if (i & 1) == 1 {
            a = old;
        } else {
            b = old;
        }
        let pop = (i as u32).count_ones() as u8;
        *byte = 0xebu8.wrapping_sub(pop).wrapping_add(prev ^ old);
    }

    let hex_str =
        std::str::from_utf8(&work[1..33]).map_err(|_| "spade_a derived key is not valid ASCII")?;
    let bytes = decode_hex(hex_str)?;
    let key: [u8; 16] = bytes
        .try_into()
        .map_err(|_| "spade_a derived key must be 16 bytes".to_string())?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::derive_spade_key;
    use crate::crypto::tt_encrypt::encode_hex_lower;
    use serde_json::Value;

    #[test]
    fn spade_a_matches_golden_vectors() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");
        let cases = json["spade_a"].as_array().expect("spade_a array");
        assert!(cases.len() >= 3);
        for case in cases {
            let name = case["name"].as_str().unwrap_or("");
            let spade_a = case["spade_a"].as_str().expect("spade_a");
            let expected = case["expected_key_hex"].as_str().expect("expected_key_hex");
            let key = derive_spade_key(spade_a).expect("derive_spade_key");
            assert_eq!(
                encode_hex_lower(&key),
                expected,
                "spade_a mismatch on {name}"
            );
        }
    }

    #[test]
    fn spade_a_rejects_short_inputs() {
        assert!(derive_spade_key("").is_err());
        assert!(derive_spade_key("AA==").is_err());
    }
}
