// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust, zero-WASI cryptography and ByteDance/Hongguo request signing suite.

pub mod sign_danmaku;
pub mod sign_player;
pub mod sign_v3;
pub mod sign_v5;
pub mod sm3;
pub mod spade;
pub mod tt_encrypt;

/// Shared 64-word table used by v3 and v5 `hash_f13` routines.
pub(crate) const HASH_TABLE: [u32; 64] = [
    0xebb6_4faf,
    0x07aa_dcc2,
    0xcf31_87bf,
    0xe011_38ff,
    0x6d0b_fcff,
    0x5a30_a3be,
    0xb41a_d638,
    0x3418_0eb8,
    0xf233_eb6f,
    0xb1a5_84cc,
    0xccc3_0dc7,
    0x47d1_db51,
    0xd556_53de,
    0x70a8_4fa1,
    0x5747_3c12,
    0xf76f_0288,
    0x2c07_7f0a,
    0xda0d_cad0,
    0xfbb8_6f6c,
    0xfdc4_cf00,
    0x688a_020d,
    0xe676_c6a6,
    0x8cd6_338b,
    0x1a3c_8d0e,
    0xcce8_b06b,
    0x6ad0_ed0b,
    0xa052_2717,
    0xdc71_ac83,
    0x2285_db71,
    0xd5b4_dda6,
    0x736f_8650,
    0x6560_306c,
    0x617c_e2a6,
    0xe423_417e,
    0x0a40_e143,
    0x544e_4032,
    0x88df_fb2a,
    0x716c_1ae0,
    0x4c46_7a88,
    0x05b2_3bb3,
    0xe1d0_b866,
    0xbaa3_dcb8,
    0xae33_74d3,
    0xc338_1a50,
    0x1702_f75b,
    0xfe6d_a368,
    0xf0b4_cf48,
    0x4e0f_fbb8,
    0x72aa_d10d,
    0x26c5_3a3d,
    0xf2bc_e0f6,
    0xb455_7581,
    0x4a25_7fdd,
    0x8c31_82a2,
    0xab0b_3b86,
    0x3d5d_fb14,
    0x4f10_3634,
    0xd37b_52d7,
    0x444e_ff16,
    0xeb0a_33d1,
    0x6ca8_6f6e,
    0x0028_4ba7,
    0x0838_7cfa,
    0x5fb3_7586,
];

pub(crate) fn get_iv(mut value: u32, data: &[u8]) -> u32 {
    for (i, &byte) in data.iter().enumerate() {
        let b = byte as u32;
        if (i & 1) == 0 {
            value = (value >> 4) ^ value ^ (value << 6) ^ b;
        } else {
            value = !((value >> 7) ^ value ^ (b | (value << 12)));
        }
    }
    value
}

pub(crate) fn sum_md5(data: &[u8]) -> u32 {
    let mut check: u32 = 0x2022_0420;
    for (i, &byte) in data.iter().take(12).enumerate() {
        let b = byte as u32;
        let temp = if (i & 1) == 0 {
            (check >> 3) ^ check
        } else {
            (check >> 5) ^ check
        };
        check = if (i & 1) == 0 {
            b ^ (check << 7)
        } else {
            !(b | (check << 11))
        };
        check ^= temp;
    }
    (check | 4) ^ 0x0100_0000
}

pub(crate) fn aes_mix_columns(rows: &mut [[u8; 4]; 4]) {
    let xtime = |x: u8| -> u8 { (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 } };
    for i in 0..4 {
        let t = rows[0][i] ^ rows[1][i] ^ rows[2][i] ^ rows[3][i];
        let u = rows[0][i];
        rows[0][i] ^= t ^ xtime(rows[0][i] ^ rows[1][i]);
        rows[1][i] ^= t ^ xtime(rows[1][i] ^ rows[2][i]);
        rows[2][i] ^= t ^ xtime(rows[2][i] ^ rows[3][i]);
        rows[3][i] ^= t ^ xtime(rows[3][i] ^ u);
    }
}

pub(crate) fn xmxor(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let len = data.len();
    let mut encoded = vec![0u8; len];
    for (i, &byte) in data.iter().enumerate() {
        let at = (i * 4) & 28;
        let d0 = key[at];
        let d1 = key[at + 1];
        let mut d2 = byte.rotate_left(4).wrapping_add(d0);
        d2 = (!d2) ^ d1;
        d2 = d2.rotate_left(3);
        d2 = d2.wrapping_add(d1);
        d2 ^= d0;
        encoded[len - i - 1] = !d2;
    }
    let last = encoded[len - 1] ^ encoded[len - 2];
    let first = encoded[0];
    encoded[0] = (!last).wrapping_add(first);
    encoded[1] = (encoded[0] ^ encoded[len - 1] ^ 254).wrapping_add(encoded[1]);
    encoded[2] = encoded[2].wrapping_add(last.wrapping_sub(first) ^ encoded[1].rotate_left(3) ^ 2);
    for i in 0..len.saturating_sub(4) {
        let temp = encoded[i + 2].rotate_left(3) ^ encoded[i + 1] ^ ((i + 3) as u8);
        encoded[i + 3] = (!temp).wrapping_add(encoded[i + 3]);
    }
    encoded[len - 1] ^= encoded[len - 2];
    let mut sum: u32 = 0;
    for &b in &encoded[1..] {
        sum = sum.wrapping_add(b as u32);
    }
    encoded[0] = (encoded[0] ^ encoded[1]).wrapping_add(sum as u8);
    encoded
}

pub(crate) fn key_hash(sign_key: &[u8; 32], random: u32) -> ([u8; 32], [u8; 4]) {
    let mut input = [0u8; 68];
    input[0..32].copy_from_slice(sign_key);
    input[32..36].copy_from_slice(&random.to_le_bytes());
    input[36..68].copy_from_slice(sign_key);
    let hash = sm3::sm3(&input);
    let d1 = (random >> 16) & 0xff;
    let d2 = !(((d1 << 11) | (random >> 24)) ^ (d1 >> 5) ^ d1);
    (hash, d2.to_le_bytes())
}

pub(crate) fn write_varint(out: &mut Vec<u8>, mut n: u64) {
    while n > 127 {
        out.push(((n & 127) | 128) as u8);
        n >>= 7;
    }
    out.push(n as u8);
}

pub(crate) fn zigzag_i64(value: i64) -> u64 {
    if value < 0 {
        value.unsigned_abs().wrapping_mul(2).wrapping_sub(1)
    } else {
        (value as u64).wrapping_mul(2)
    }
}

pub(crate) fn proto_sint(out: &mut Vec<u8>, tag: u32, value: i64) {
    write_varint(out, (tag as u64) << 3);
    write_varint(out, zigzag_i64(value));
}

pub(crate) fn proto_str(out: &mut Vec<u8>, tag: u32, value: &str) {
    if value.is_empty() {
        return;
    }
    proto_bytes(out, tag, value.as_bytes());
}

pub(crate) fn proto_bytes(out: &mut Vec<u8>, tag: u32, value: &[u8]) {
    write_varint(out, ((tag as u64) << 3) | 2);
    write_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

pub(crate) fn proto_float(out: &mut Vec<u8>, tag: u32, value: f32) {
    write_varint(out, ((tag as u64) << 3) | 5);
    out.extend_from_slice(&value.to_le_bytes());
}

/// Encodes a query key/value matching JS `encodeURIComponent` + `[!'()]` escaping (`~` and `*` literal).
pub(crate) fn url_encode_query_component(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'~');
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub(crate) fn encode_query_pairs(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&url_encode_query_component(k));
        out.push('=');
        out.push_str(&url_encode_query_component(v));
    }
    out
}

pub(crate) fn rng_u32(rng: &mut dyn FnMut(&mut [u8])) -> u32 {
    let mut buf = [0u8; 4];
    rng(&mut buf);
    u32::from_le_bytes(buf)
}

pub(crate) fn rng_u16(rng: &mut dyn FnMut(&mut [u8])) -> u16 {
    let mut buf = [0u8; 2];
    rng(&mut buf);
    u16::from_le_bytes(buf)
}

/// Shared 34-round 64-bit ARX cipher used by both v3 `helios` and v5 `helios_v5`.
pub(crate) fn helios_with_license(ts: u32, license: &str, random: u32) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let mut md5_in = Vec::with_capacity(8);
    md5_in.extend_from_slice(&random.to_le_bytes());
    md5_in.extend_from_slice(b"8662");
    let ascii = tt_encrypt::encode_hex_lower(&tt_encrypt::md5_bytes(&md5_in));
    let ascii_bytes = ascii.as_bytes();

    let mut words = Vec::with_capacity(38);
    for i in 0..4 {
        words.push(u64::from_le_bytes(
            ascii_bytes[i * 8..i * 8 + 8].try_into().unwrap(),
        ));
    }
    let mut table = Vec::with_capacity(35);
    table.push(words[0]);
    let mut b0 = words[0];
    let mut b8 = words[1];
    let mut queue: Vec<u64> = words[2..4].to_vec();

    for i in 0..34usize {
        let mut x8 = b8.rotate_right(8).wrapping_add(b0);
        x8 ^= i as u64;
        queue.push(x8);
        x8 ^= b0.rotate_right(61);
        table.push(x8);
        b0 = x8;
        b8 = queue[i];
    }

    let text = format!("{ts}-{license}-8662");
    let text_bytes = text.as_bytes();
    let pad_val = (16 - (text_bytes.len() % 16)) as u8;
    let padded_len = text_bytes.len() + pad_val as usize;
    let mut padded = vec![pad_val; padded_len];
    padded[..text_bytes.len()].copy_from_slice(text_bytes);

    let mut out = Vec::with_capacity(4 + padded_len);
    out.extend_from_slice(&random.to_le_bytes());
    for block in padded.as_chunks::<16>().0 {
        let mut a = u64::from_le_bytes(block[0..8].try_into().unwrap());
        let mut b = u64::from_le_bytes(block[8..16].try_into().unwrap());
        for &t in &table[..34] {
            b = t ^ a.wrapping_add(b.rotate_right(8));
            a = b ^ a.rotate_right(61);
        }
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&b.to_le_bytes());
    }
    STANDARD.encode(out)
}
