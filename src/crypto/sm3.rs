// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust SM3 (GB/T 32905) cryptographic hash implementation (zero WASI).

const IV: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

/// Computes the 32-byte SM3 digest of `data`.
pub fn sm3(data: &[u8]) -> [u8; 32] {
    let padded_len = (data.len() + 9).div_ceil(64) * 64;
    let mut padded = vec![0u8; padded_len];
    padded[..data.len()].copy_from_slice(data);
    padded[data.len()] = 0x80;
    let bit_len = (data.len() as u64) * 8;
    padded[padded_len - 8..].copy_from_slice(&bit_len.to_be_bytes());

    let mut state = IV;
    let mut words = [0u32; 68];

    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            words[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..68 {
            let x = words[i - 16] ^ words[i - 9] ^ words[i - 3].rotate_left(15);
            words[i] = x
                ^ x.rotate_left(15)
                ^ x.rotate_left(23)
                ^ words[i - 13].rotate_left(7)
                ^ words[i - 6];
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let a12 = a.rotate_left(12);
            let t_j: u32 = if i < 16 { 0x79cc_4519 } else { 0x7a87_9d8a };
            let s1 = a12
                .wrapping_add(e)
                .wrapping_add(t_j.rotate_left(i as u32))
                .rotate_left(7);
            let s2 = s1 ^ a12;
            let ff = if i < 16 {
                a ^ b ^ c
            } else {
                (a & b) | (a & c) | (b & c)
            };
            let gg = if i < 16 {
                e ^ f ^ g
            } else {
                (e & f) | (!e & g)
            };
            let t1 = ff
                .wrapping_add(d)
                .wrapping_add(s2)
                .wrapping_add(words[i] ^ words[i + 4]);
            let t2 = gg.wrapping_add(h).wrapping_add(s1).wrapping_add(words[i]);

            d = c;
            c = b.rotate_left(9);
            b = a;
            a = t1;
            h = g;
            g = f.rotate_left(19);
            f = e;
            e = t2 ^ t2.rotate_left(9) ^ t2.rotate_left(17);
        }

        let next = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            state[i] ^= next[i];
        }
    }

    let mut digest = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::sm3;
    use crate::crypto::tt_encrypt::encode_hex_lower;
    use serde_json::Value;

    #[test]
    fn sm3_matches_golden_vectors() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");
        let cases = json["sm3"].as_array().expect("sm3 array");
        assert!(cases.len() >= 4);
        for case in cases {
            let name = case["name"].as_str().unwrap_or("");
            let input = case["input_utf8"].as_str().expect("input_utf8");
            let expected = case["expected_hex"].as_str().expect("expected_hex");
            let actual = encode_hex_lower(&sm3(input.as_bytes()));
            assert_eq!(actual, expected, "sm3 mismatch on case {name}");
        }
    }
}
