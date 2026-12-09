// SPDX-License-Identifier: GPL-3.0-only
//! Legacy v3 signer (`app-source.js` port, zero WASI).
//!
//! Used by App catalog (`category/landpage/v/`), hot rankings (`bookmall/cell/change/v`),
//! App search (`search/tab/v`), and actor APIs (`celebrity/{homepage,works}/v1/`).

use crate::crypto::sm3::sm3;
use crate::crypto::tt_encrypt::{encode_hex_lower, md5_bytes, md5_upper_hex};
use crate::crypto::{
    HASH_TABLE, aes_mix_columns, encode_query_pairs, get_iv, helios_with_license, key_hash,
    proto_bytes, proto_float, proto_sint, proto_str, rng_u16, rng_u32, sum_md5, xmxor,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

const V3_LICENSE: &str = "1588093228";
const V3_MAGIC: [u8; 16] = [
    0xf7, 0xe8, 0x5f, 0xfa, 0xd7, 0xd7, 0xdc, 0x3b, 0xd6, 0x2a, 0xc8, 0x70, 0x57, 0xcf, 0x61, 0x18,
];
const V3_SIGN_KEY: [u8; 32] = [
    0x8e, 0xbd, 0xfa, 0x38, 0x06, 0xec, 0xc5, 0xce, 0xe7, 0x94, 0x23, 0xe6, 0x02, 0x9e, 0xd8, 0x25,
    0x40, 0xbc, 0x22, 0x18, 0xbb, 0x7e, 0xae, 0xf7, 0x1c, 0xb6, 0x91, 0xf7, 0xaa, 0x8a, 0xa2, 0xf5,
];
const V3_AES_KEY: [u8; 16] = [
    0xf1, 0x59, 0x33, 0x76, 0x76, 0x6e, 0xa9, 0x8d, 0x34, 0xf3, 0x1b, 0x05, 0x7a, 0x9d, 0x5b, 0xe4,
];
const V3_AES_IV: [u8; 16] = [
    0x1f, 0xe1, 0x09, 0xa4, 0x12, 0x52, 0x83, 0xf4, 0x18, 0xde, 0x9e, 0x05, 0x1a, 0x96, 0x9e, 0x12,
];

const BRANCH2_SV: [u32; 64] = [
    0xa7ae_fe20,
    0x7149_f1d6,
    0x47e4_ca07,
    0xe9b5_8f67,
    0x93b9_24de,
    0xc614_d0f5,
    0x38af_e0ef,
    0xb2bb_ad73,
    0xe244_44c3,
    0x9d3a_ec9b,
    0xdf7b_37e4,
    0xd8b1_6d40,
    0xf8ac_31b8,
    0x76b9_a90b,
    0x31d8_33ee,
    0x953f_ce64,
    0x3535_95a4,
    0x4609_c13b,
    0x3692_5008,
    0x8c6d_0925,
    0x5df5_c177,
    0x1cfb_f52b,
    0x8a4f_a7f0,
    0x114c_a35e,
    0x8193_f984,
    0x7a7a_8733,
    0x316a_b4d5,
    0x3c20_cfc9,
    0xa6d8_4453,
    0x3a18_500c,
    0x798e_c47a,
    0x97a7_6b28,
    0x66c4_ff96,
    0x5171_6443,
    0x0dd2_fc3b,
    0xb569_6da7,
    0xbbeb_3ac5,
    0x5c53_d204,
    0xd326_08ce,
    0x7279_b9ec,
    0xf418_8ecf,
    0xf7d7_93db,
    0x332c_c491,
    0xab76_ae15,
    0x9beb_e727,
    0x18a0_1384,
    0x5be9_f8a7,
    0x5f90_a754,
    0x39b6_63c0,
    0x3667_3c83,
    0x7c92_f514,
    0x9d7d_94d7,
    0xe2e8_d9aa,
    0x5f7e_9ea9,
    0x7abd_4551,
    0x569e_05da,
    0x40a2_5632,
    0x3df5_a9a5,
    0xbab3_7d80,
    0x4542_86dc,
    0x3f5d_4e78,
    0x03d7_b75d,
    0xb1fe_4af7,
    0xa5ab_26a3,
];

const BRANCH2_ORDERS: [u8; 320] = [
    0x0f, 0x07, 0x04, 0x00, 0x09, 0x08, 0x03, 0x0a, 0x06, 0x0b, 0x05, 0x0d, 0x0e, 0x01, 0x0c, 0x02,
    0x0f, 0x05, 0x08, 0x0c, 0x00, 0x09, 0x02, 0x01, 0x03, 0x07, 0x0e, 0x06, 0x0b, 0x0a, 0x0d, 0x04,
    0x06, 0x05, 0x00, 0x07, 0x0c, 0x00, 0x0a, 0x04, 0x08, 0x0f, 0x01, 0x0b, 0x0d, 0x09, 0x02, 0x0e,
    0x06, 0x0b, 0x02, 0x05, 0x04, 0x03, 0x08, 0x01, 0x01, 0x07, 0x0a, 0x00, 0x0d, 0x0c, 0x09, 0x0e,
    0x0d, 0x07, 0x0e, 0x0f, 0x0b, 0x02, 0x08, 0x03, 0x0c, 0x05, 0x09, 0x01, 0x00, 0x04, 0x06, 0x0a,
    0x0d, 0x09, 0x02, 0x06, 0x0f, 0x0b, 0x0a, 0x04, 0x08, 0x07, 0x00, 0x0c, 0x05, 0x03, 0x01, 0x0e,
    0x0c, 0x09, 0x0f, 0x07, 0x06, 0x0f, 0x03, 0x0e, 0x02, 0x0d, 0x04, 0x05, 0x01, 0x0b, 0x0a, 0x00,
    0x0c, 0x05, 0x0a, 0x09, 0x0e, 0x08, 0x02, 0x04, 0x04, 0x07, 0x03, 0x0f, 0x01, 0x06, 0x0b, 0x00,
    0x0b, 0x0f, 0x04, 0x08, 0x02, 0x0a, 0x07, 0x00, 0x09, 0x0d, 0x06, 0x01, 0x0e, 0x03, 0x05, 0x0c,
    0x0b, 0x06, 0x0a, 0x05, 0x08, 0x02, 0x0c, 0x03, 0x07, 0x0f, 0x0e, 0x09, 0x0d, 0x00, 0x01, 0x04,
    0x09, 0x06, 0x08, 0x0f, 0x05, 0x08, 0x00, 0x04, 0x0a, 0x0b, 0x03, 0x0d, 0x01, 0x02, 0x0c, 0x0e,
    0x09, 0x0d, 0x0c, 0x06, 0x04, 0x07, 0x0a, 0x03, 0x03, 0x0f, 0x00, 0x08, 0x01, 0x05, 0x02, 0x0e,
    0x01, 0x00, 0x0d, 0x0f, 0x09, 0x0a, 0x0b, 0x0e, 0x04, 0x02, 0x08, 0x07, 0x03, 0x06, 0x0c, 0x05,
    0x01, 0x08, 0x0a, 0x0c, 0x0f, 0x09, 0x05, 0x06, 0x0b, 0x00, 0x03, 0x04, 0x02, 0x0e, 0x07, 0x0d,
    0x04, 0x08, 0x0f, 0x00, 0x0c, 0x0f, 0x0e, 0x0d, 0x0a, 0x01, 0x06, 0x02, 0x07, 0x09, 0x05, 0x03,
    0x04, 0x02, 0x05, 0x08, 0x0d, 0x0b, 0x0a, 0x06, 0x06, 0x00, 0x0e, 0x0f, 0x07, 0x0c, 0x09, 0x03,
    0x0a, 0x08, 0x04, 0x0f, 0x00, 0x0b, 0x01, 0x06, 0x0d, 0x0c, 0x07, 0x09, 0x03, 0x0e, 0x05, 0x02,
    0x0a, 0x07, 0x0b, 0x05, 0x0f, 0x00, 0x02, 0x0e, 0x01, 0x08, 0x03, 0x0d, 0x0c, 0x06, 0x09, 0x04,
    0x0d, 0x07, 0x0f, 0x08, 0x05, 0x0f, 0x06, 0x04, 0x0b, 0x0a, 0x0e, 0x0c, 0x09, 0x00, 0x02, 0x03,
    0x0d, 0x0c, 0x02, 0x07, 0x04, 0x01, 0x0b, 0x0e, 0x0e, 0x08, 0x06, 0x0f, 0x09, 0x05, 0x00, 0x03,
];

const V3_SBOX: [u8; 1024] = [
    0xfa, 0x7d, 0x08, 0x6b, 0x9c, 0x59, 0xb3, 0x4b, 0x04, 0x5f, 0x39, 0xd0, 0x38, 0x4a, 0x91, 0x99,
    0x00, 0x67, 0xa6, 0x20, 0x9f, 0xf5, 0x4d, 0x82, 0x73, 0x26, 0xee, 0xdf, 0x18, 0x66, 0x83, 0x33,
    0x80, 0x03, 0x19, 0xfb, 0xd9, 0xfe, 0xae, 0xaa, 0xa9, 0xb0, 0x52, 0xc6, 0x0b, 0xf3, 0x79, 0x25,
    0x4e, 0x78, 0xb4, 0x36, 0xac, 0x5d, 0x1a, 0x27, 0x9e, 0x88, 0xdb, 0xbd, 0x3c, 0x63, 0xec, 0x49,
    0x15, 0xc1, 0x30, 0x1f, 0xdc, 0xb8, 0x56, 0xd4, 0x6c, 0xcd, 0xca, 0x09, 0x43, 0xc8, 0x35, 0xa3,
    0xef, 0x1e, 0xf4, 0x96, 0xd2, 0xfc, 0x0e, 0x72, 0x7b, 0x94, 0x84, 0xd1, 0xea, 0x45, 0x5a, 0x62,
    0x02, 0x3f, 0xd3, 0x12, 0x81, 0x34, 0x2b, 0xdd, 0x7e, 0xe6, 0x28, 0xf2, 0xa5, 0x46, 0x13, 0x01,
    0x3b, 0x21, 0xf6, 0x61, 0x37, 0x29, 0x2a, 0x0d, 0xed, 0x8c, 0xaf, 0xbf, 0x9d, 0x5c, 0xbb, 0x24,
    0x76, 0x0f, 0x75, 0xe4, 0x53, 0x89, 0xe1, 0x98, 0x8d, 0xb1, 0x9a, 0x65, 0x70, 0x4f, 0x54, 0x4c,
    0x58, 0xab, 0x6e, 0x6f, 0x8b, 0x23, 0xc4, 0x07, 0x11, 0x0c, 0xba, 0xcf, 0xa0, 0xa4, 0x8e, 0xd8,
    0x05, 0x3d, 0x14, 0xb2, 0xda, 0x74, 0xc3, 0xd7, 0xe7, 0xbe, 0xd6, 0x7f, 0xde, 0x48, 0x16, 0x3e,
    0x85, 0x90, 0xa1, 0x55, 0xb7, 0x77, 0x42, 0x22, 0xc9, 0x86, 0x50, 0x2e, 0x17, 0xf9, 0x64, 0x31,
    0x2c, 0x9b, 0xf1, 0x6d, 0x1c, 0x44, 0x68, 0xe3, 0xe9, 0xa8, 0x93, 0x97, 0xcb, 0x32, 0x57, 0xeb,
    0xe5, 0x71, 0x6a, 0xad, 0xc0, 0xcc, 0xc7, 0xc5, 0xfd, 0x60, 0x1d, 0xa2, 0x2d, 0x47, 0xa7, 0xe2,
    0x51, 0x69, 0x5e, 0x7a, 0xce, 0x0a, 0x41, 0xb6, 0x95, 0x8f, 0xf7, 0xb9, 0x87, 0xe0, 0x3a, 0x06,
    0x10, 0x8a, 0xb5, 0xf8, 0x5b, 0xd5, 0xf0, 0xbc, 0x92, 0xff, 0x7c, 0x2f, 0xc2, 0xe8, 0x1b, 0x40,
    0xec, 0x1b, 0xda, 0xbd, 0xba, 0x98, 0x91, 0x0c, 0xb2, 0x2b, 0x83, 0x41, 0x34, 0x67, 0xfb, 0x0a,
    0xd8, 0x76, 0xb5, 0x46, 0x05, 0x59, 0x61, 0x23, 0x75, 0x90, 0x87, 0x2a, 0xe3, 0x50, 0x15, 0x4c,
    0xac, 0xb1, 0x79, 0xeb, 0xae, 0xe5, 0x95, 0x47, 0x04, 0x68, 0xf0, 0x86, 0x3d, 0x51, 0x8b, 0x0f,
    0xca, 0x8e, 0xe4, 0xb9, 0x4e, 0xf2, 0x12, 0x82, 0xbc, 0x0e, 0xd5, 0xf7, 0xef, 0x28, 0x25, 0xcf,
    0x5b, 0x5d, 0xe9, 0x6a, 0x55, 0x02, 0xe1, 0x33, 0xbe, 0x93, 0xe7, 0xf5, 0xad, 0x9d, 0x3e, 0x39,
    0x24, 0xa8, 0xe2, 0xfa, 0x17, 0x57, 0xd0, 0x7a, 0x0d, 0x08, 0x30, 0xd6, 0xb8, 0xa3, 0x8d, 0xfd,
    0x07, 0x9a, 0xc4, 0x1e, 0x6e, 0x22, 0x64, 0x97, 0xd2, 0x1d, 0xb0, 0xbf, 0x45, 0x66, 0x3f, 0x6c,
    0xdd, 0xdb, 0x27, 0x80, 0xa7, 0x11, 0xdc, 0xa6, 0xc5, 0x52, 0xf8, 0xc0, 0xb6, 0xc8, 0x5c, 0x00,
    0x73, 0x60, 0x7b, 0xa0, 0x19, 0x13, 0xaa, 0xc9, 0x35, 0x48, 0x4b, 0xd3, 0xa4, 0xcd, 0x9f, 0x99,
    0xf3, 0x10, 0x44, 0x40, 0x54, 0x7e, 0x29, 0xf4, 0x06, 0x1f, 0xa2, 0xab, 0xa1, 0x2f, 0x3c, 0xf6,
    0xaf, 0x85, 0x62, 0x36, 0x21, 0x7f, 0x5e, 0xdf, 0x20, 0x1a, 0xb3, 0xb4, 0xe6, 0xff, 0x72, 0x84,
    0x8f, 0x65, 0x26, 0x94, 0x5a, 0x77, 0xea, 0x43, 0x78, 0xc7, 0x4a, 0xcc, 0x2c, 0x14, 0x6b, 0xc6,
    0xe8, 0x74, 0x53, 0xfc, 0xd4, 0x1c, 0xce, 0x31, 0x70, 0x03, 0x18, 0x8c, 0x96, 0x38, 0x32, 0x89,
    0xf1, 0x3a, 0x5f, 0xd7, 0xf9, 0xa9, 0x69, 0xb7, 0x63, 0x37, 0x58, 0xc2, 0x3b, 0xc3, 0x71, 0xcb,
    0x9e, 0x92, 0x01, 0x8a, 0x0b, 0x4d, 0x88, 0x9b, 0xbb, 0x4f, 0x6d, 0x6f, 0xe0, 0xfe, 0xa5, 0x49,
    0xde, 0x56, 0x16, 0x09, 0xed, 0x9c, 0xc1, 0x2d, 0xee, 0x81, 0x7d, 0xd9, 0x7c, 0xd1, 0x2e, 0x42,
    0x5b, 0x4d, 0xc1, 0xa6, 0x5d, 0xea, 0x44, 0xfd, 0x45, 0x4e, 0x1b, 0xa1, 0x3f, 0xd1, 0x89, 0xe1,
    0x7d, 0x2f, 0xaa, 0xdb, 0xab, 0xad, 0x59, 0xcb, 0xb1, 0xce, 0x9a, 0x28, 0xc9, 0xe0, 0xf6, 0x70,
    0x39, 0x4a, 0xd7, 0xff, 0x30, 0xf5, 0xdd, 0xbc, 0x57, 0x3b, 0x11, 0x8d, 0xb2, 0xee, 0x00, 0xb6,
    0xe6, 0x1a, 0x5a, 0x7c, 0xf9, 0xde, 0xc4, 0xcd, 0x2e, 0x80, 0xbb, 0xb9, 0x4c, 0xa5, 0x9f, 0x84,
    0x08, 0xc6, 0x6f, 0x42, 0x6c, 0xf0, 0x27, 0xe7, 0x8b, 0x3a, 0x9c, 0x51, 0xfb, 0x67, 0x21, 0x75,
    0x41, 0x31, 0xa7, 0xca, 0x20, 0x43, 0x2a, 0xb7, 0xbf, 0xd9, 0x7a, 0xf2, 0xb5, 0xf8, 0x8c, 0x2c,
    0x23, 0x83, 0x4f, 0x8f, 0x60, 0xa0, 0x04, 0x13, 0x37, 0x14, 0xe3, 0x01, 0xc5, 0x63, 0x66, 0x5c,
    0x74, 0x81, 0xdf, 0x58, 0xbd, 0x68, 0x90, 0x3d, 0xd2, 0xb3, 0x34, 0xf4, 0x19, 0x93, 0x32, 0x29,
    0xd6, 0x49, 0xae, 0x0d, 0x4b, 0xd8, 0x07, 0x9e, 0xac, 0x1e, 0x2d, 0x0b, 0x40, 0xb8, 0x72, 0xba,
    0x76, 0x10, 0x71, 0xa8, 0xe4, 0x56, 0x1d, 0x48, 0xfe, 0xe5, 0xc2, 0x47, 0x91, 0xda, 0x87, 0x26,
    0x9d, 0x1f, 0x88, 0x6b, 0xc0, 0x98, 0xbe, 0x25, 0x09, 0x97, 0x33, 0xa3, 0x85, 0x16, 0x5e, 0x7f,
    0xdc, 0x6e, 0x54, 0xe9, 0xf7, 0xa9, 0xc8, 0xe8, 0xc3, 0x77, 0xd0, 0x82, 0x2b, 0xec, 0x02, 0x62,
    0x8a, 0x92, 0x0e, 0x3e, 0xb0, 0x0f, 0x05, 0xf3, 0xf1, 0x96, 0x78, 0x38, 0x86, 0x36, 0x18, 0x3c,
    0x24, 0xcf, 0x0a, 0xb4, 0x53, 0xcc, 0x61, 0x65, 0xa4, 0xc7, 0x94, 0xd5, 0x15, 0x7e, 0x6d, 0xef,
    0x79, 0x22, 0x35, 0x12, 0x6a, 0x8e, 0x52, 0x06, 0x55, 0x7b, 0x46, 0x64, 0x50, 0x95, 0xe2, 0x0c,
    0xed, 0xd3, 0x17, 0x03, 0xa2, 0x9b, 0x99, 0xeb, 0x1c, 0xfc, 0xaf, 0xd4, 0x73, 0x69, 0xfa, 0x5f,
    0xf7, 0x2c, 0x1e, 0xbf, 0xc8, 0xe1, 0xf3, 0x9f, 0x76, 0x80, 0x71, 0x48, 0xaa, 0x94, 0xad, 0x64,
    0xfb, 0x89, 0xc6, 0x60, 0xc3, 0x32, 0xb3, 0x4d, 0xd2, 0xe0, 0x44, 0xdd, 0x5f, 0xa8, 0xb1, 0xc7,
    0x68, 0x23, 0x34, 0xc9, 0x6d, 0x12, 0x7f, 0xb7, 0xeb, 0x15, 0xbe, 0xa9, 0xd1, 0x78, 0x93, 0xa0,
    0x0c, 0x92, 0xa4, 0xd7, 0x47, 0xe3, 0x8a, 0xc2, 0x70, 0xab, 0x26, 0x41, 0x9a, 0x79, 0xa7, 0xd8,
    0x14, 0x85, 0x8f, 0xc0, 0x6f, 0x56, 0xd0, 0x8c, 0x11, 0xb9, 0x2e, 0x3c, 0xe2, 0x9d, 0xcf, 0x0e,
    0xde, 0x03, 0x5d, 0x46, 0x3e, 0xcd, 0x38, 0x43, 0x0f, 0x33, 0x5a, 0xd9, 0x1a, 0x65, 0x6c, 0x22,
    0x3b, 0xfc, 0x30, 0xa6, 0x88, 0xea, 0x37, 0xa2, 0xb4, 0x8d, 0x8e, 0x51, 0x9c, 0xd6, 0x40, 0xee,
    0xf9, 0xf8, 0x84, 0xf4, 0xae, 0x97, 0xe9, 0xca, 0x0a, 0x45, 0x67, 0x57, 0x04, 0x2f, 0x83, 0x5c,
    0xd5, 0xc5, 0xc4, 0x82, 0xb6, 0xa3, 0x91, 0x98, 0x1f, 0x4a, 0xac, 0x96, 0x81, 0x6e, 0xcb, 0x1b,
    0x09, 0x08, 0xaf, 0x18, 0x95, 0x49, 0x7d, 0x54, 0xed, 0xfa, 0x16, 0x31, 0x3a, 0xda, 0xb8, 0x66,
    0xf5, 0xa5, 0xf1, 0xfe, 0x10, 0x01, 0x06, 0x74, 0xcc, 0x63, 0xdf, 0x7c, 0x28, 0x25, 0xf6, 0xce,
    0xb2, 0x4f, 0x8b, 0xe5, 0xbc, 0x87, 0x69, 0xbb, 0x86, 0x21, 0x07, 0x00, 0x36, 0xe7, 0x0b, 0x50,
    0x59, 0x9b, 0x1c, 0xe8, 0x62, 0x58, 0x19, 0x61, 0xf2, 0xbd, 0x27, 0x5e, 0xba, 0x1d, 0xe6, 0x99,
    0x42, 0x3d, 0x0d, 0x2a, 0xb5, 0xdc, 0x5b, 0x29, 0xf0, 0x2d, 0x4c, 0x53, 0x7b, 0x6a, 0x73, 0x4e,
    0x3f, 0x75, 0xff, 0x4b, 0xa1, 0x35, 0x17, 0x55, 0x72, 0x39, 0x20, 0xd3, 0xb0, 0xfd, 0xef, 0x02,
    0xec, 0x77, 0x7e, 0xe4, 0x2b, 0xdb, 0x90, 0xc1, 0x05, 0x9e, 0x7a, 0xd4, 0x52, 0x6b, 0x24, 0x13,
];

/// Output of v3 request signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3SignedRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub khronos: u64,
    pub ticket: u64,
}

/// Deterministic seeds for `build_medusa` and `sign_v3_request_with_seeds`.
#[derive(Debug, Clone)]
pub struct V3Seeds {
    pub process_nonce: String,
    pub process_started_ms: u64,
    pub x_gorgon_random: u16,
    pub helios_random: u32,
    pub medusa_message_rand: u32,
    pub medusa_env_launch: i64,
    pub medusa_env_pid: i64,
    pub medusa_random: u32,
    pub medusa_xm_rand: u32,
    pub medusa_env_ts_sec: i64,
}

/// Computes the `x-gorgon` header using ByteDance's non-swapping RC4 KSA (`s[i] = s[j]`).
pub fn x_gorgon(query: &str, body: Option<&[u8]>, timestamp: u32, random: u16) -> String {
    let mut input = [0u8; 20];
    input[0..4].copy_from_slice(&md5_bytes(query.as_bytes())[0..4]);
    if let Some(body_bytes) = body {
        input[4..8].copy_from_slice(&md5_bytes(body_bytes)[0..4]);
    }
    input[12..16].copy_from_slice(&67_503_104u32.to_le_bytes());
    input[16..20].copy_from_slice(&timestamp.to_be_bytes());

    let key: [u8; 8] = [
        0x4a,
        0x40,
        0x16,
        (random >> 8) as u8,
        0x47,
        0x6c,
        0x01,
        (random & 0xff) as u8,
    ];

    // INTENTIONAL non-swapping RC4 KSA & PRGA (`s[i] = s[j]` assignment, NOT swap).
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j: usize = 0;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 255;
        s[i] = s[j];
    }

    let mut i: usize = 0;
    let mut j: usize = 0;
    let mut out = [0u8; 20];
    for (idx, &val) in input.iter().enumerate() {
        i += 1;
        let x = s[i] as usize;
        j += x;
        let y = s[j & 255];
        s[i] = y;
        out[idx] = val ^ s[((y as usize) + (y as usize)) & 255];
    }

    for k in 0..20 {
        let v = out[k].rotate_right(4);
        let next = if k + 1 < 20 { out[k + 1] } else { out[0] };
        out[k] = !((next ^ v).reverse_bits() ^ 20);
    }

    let mut full = [0u8; 26];
    full[0] = 0x84;
    full[1] = 0x04;
    full[2] = (random & 0xff) as u8;
    full[3] = (random >> 8) as u8;
    full[4] = 0x40;
    full[5] = 0x01;
    full[6..26].copy_from_slice(&out);
    encode_hex_lower(&full)
}

/// Computes the v3 `x-helios` header (license `1588093228`).
pub fn helios(khronos: u32, random: u32) -> String {
    helios_with_license(khronos, V3_LICENSE, random)
}

/// Returns the v3 `hashF13` branch (`0`, `1`, or `2`) for a full URL (or raw query string).
pub fn branch_of(url_or_query: &str, body: Option<&[u8]>, khronos: u32) -> u32 {
    let query = url_or_query
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or(url_or_query);
    let body_md5 = body.map(md5_bytes).unwrap_or([0u8; 16]);
    let q_sm3 = sm3(query.as_bytes());
    let iv = get_iv(
        get_iv(get_iv(0x2023_0928, &q_sm3), &body_md5),
        &khronos.to_le_bytes(),
    );
    let low = iv & 15;
    low - (((low * 171) >> 9) * 3)
}

fn md5_v3_step(kind: usize, state: [u32; 4], m: u32, shift: u32, cnst: u32) -> u32 {
    let [a, b, c, d] = state;
    let f = match kind {
        0 => (b & c) | ((!b) & d),
        1 => (b & d) | (c & (!d)),
        2 => b ^ c ^ d,
        _ => c ^ (b | (!d)),
    };
    b.wrapping_add(
        a.wrapping_add(f)
            .wrapping_add(m)
            .wrapping_add(cnst)
            .rotate_left(shift),
    )
}

fn md5_sum_v3(message: &[u8; 64], count_v2: u32, orders: &[u8], count_v1: u32) -> [u8; 20] {
    let mut sv = [0u32; 64];
    for i in 0..64 {
        sv[i] = BRANCH2_SV[i].rotate_right(count_v1 & 31);
    }
    let start = [
        0x79e0_f2fbu32.rotate_right(count_v2 & 31),
        0xc8b5_2570u32.rotate_right(count_v2 & 31),
        0xebc2_f8cdu32.rotate_right(count_v2 & 31),
        0x7c10_4d93u32.rotate_right(count_v2 & 31),
    ];
    let end_count = (count_v2.wrapping_add(6)) & 255;
    let end = [
        0x19be_4866u32.rotate_right(end_count & 31),
        0xe859_86b4u32.rotate_right(end_count & 31),
        0xe19b_326eu32.rotate_right(end_count & 31),
        0x71d1_d7d4u32.rotate_right(end_count & 31),
    ];
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes(message[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let [mut a, mut b, mut c, mut d] = start;

    let round_shifts: [[u32; 16]; 4] = [
        [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22],
        [5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20],
        [4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23],
        [6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21],
    ];
    for (kind, shifts) in round_shifts.iter().enumerate() {
        let offset = kind * 16;
        for i in 0..16 {
            let phase = i & 3;
            let ord = orders[offset + i] as usize;
            let s = shifts[i];
            let k = sv[offset + i];
            match phase {
                0 => a = md5_v3_step(kind, [a, b, c, d], m[ord], s, k),
                1 => d = md5_v3_step(kind, [d, a, b, c], m[ord], s, k),
                2 => c = md5_v3_step(kind, [c, d, a, b], m[ord], s, k),
                _ => b = md5_v3_step(kind, [b, c, d, a], m[ord], s, k),
            }
        }
    }

    let mut ret = [0u8; 16];
    ret[0..4].copy_from_slice(&(start[0].wrapping_add(a) ^ end[0]).to_le_bytes());
    ret[4..8].copy_from_slice(&(start[1].wrapping_add(b) ^ end[1]).to_le_bytes());
    ret[8..12].copy_from_slice(&(start[2].wrapping_add(c) ^ end[2]).to_le_bytes());
    ret[12..16].copy_from_slice(&(start[3].wrapping_add(d) ^ end[3]).to_le_bytes());

    let mut out = [0u8; 20];
    out[0..16].copy_from_slice(&ret);
    out[16..20].copy_from_slice(&sum_md5(&ret).to_le_bytes());
    out
}

fn branch2_f13(
    iv: u32,
    query_sm3: &[u8; 32],
    body_md5: &[u8; 16],
    ts_bytes: &[u8; 4],
    khronos: u32,
) -> [u8; 20] {
    let v = (iv & 13) * 86;
    let iv_v0 = (((v >> 15) & 255) + ((v >> 8) & 255)) as usize;
    const N1: [u32; 5] = [
        0x8980_f29b,
        0xeb54_9c7f,
        0xb087_26db,
        0xd40c_b5e6,
        0xe8f5_59e4,
    ];
    let n1 = N1[iv_v0];
    let count_v1 = n1.wrapping_add(khronos).wrapping_add(1) & 255;
    let count_v2 = n1.wrapping_add(khronos);
    let shift = count_v2.wrapping_add(5) & 7;
    const SEED: [u32; 8] = [0x84, 0x96, 0x77, 0x9d, 0xd4, 0x15, 0x0b, 0xf8];
    let mut input = [0u8; 64];
    input[0..32].copy_from_slice(query_sm3);
    input[32..48].copy_from_slice(body_md5);
    input[48..52].copy_from_slice(ts_bytes);
    for (i, &s) in SEED.iter().enumerate() {
        input[52 + i] = (((s | (s << 8)) >> shift) & 255) as u8;
    }
    input[60..64].copy_from_slice(&[0xa0, 0x01, 0x00, 0x00]);
    md5_sum_v3(
        &input,
        count_v2,
        &BRANCH2_ORDERS[(iv_v0 << 6)..((iv_v0 + 1) << 6)],
        count_v1,
    )
}

/// Computes v3 `hashF13` across all 3 branches (20 bytes for branches 0/2, 36 bytes for branch 1).
pub fn hash_f13(
    query_sm3: &[u8; 32],
    body_md5: &[u8; 16],
    ts_bytes: &[u8; 4],
    khronos: u32,
) -> Vec<u8> {
    let iv = get_iv(get_iv(get_iv(0x2023_0928, query_sm3), body_md5), ts_bytes);
    let low = iv & 15;
    let iv_v0 = ((low * 171) >> 9) as usize;
    let branch = low - (iv_v0 as u32) * 3;
    if branch == 2 {
        return branch2_f13(iv, query_sm3, body_md5, ts_bytes, khronos).to_vec();
    }
    if branch != 0 {
        let mut concat48 = [0u8; 48];
        concat48[0..32].copy_from_slice(query_sm3);
        concat48[32..48].copy_from_slice(body_md5);
        let mut out = Vec::with_capacity(36);
        out.extend_from_slice(&query_sm3[0..16]);
        out.extend_from_slice(body_md5);
        out.extend_from_slice(&sum_md5(&concat48).to_le_bytes());
        return out;
    }

    const IV_V1_LIST: [u32; 6] = [
        0xc4a7_8580,
        0xb3c0_fd39,
        0xc58c_5686,
        0xc9aa_3ba7,
        0xf5a7_adf2,
        0x963c_2ed1,
    ];
    let iv_v1 = IV_V1_LIST[iv_v0];
    let count_v1 = iv_v1.wrapping_add(khronos).wrapping_add(1) & 255;
    let count_v2 = iv_v1.wrapping_add(khronos);
    let mut tt = [0u32; 64];
    for i in 0..64 {
        tt[i] = HASH_TABLE[i].rotate_right(count_v1 & 31);
    }
    let n0 = count_v2.wrapping_add(2) & 7;
    let mut pad = [0u8; 4];
    for (dst, &seed) in pad.iter_mut().zip([0xfau32, 0x45, 0x61, 0xd7].iter()) {
        *dst = (((seed | (seed << 8)) >> n0) & 255) as u8;
    }

    let mut data = [0u8; 64];
    data[0..32].copy_from_slice(query_sm3);
    data[32..48].copy_from_slice(body_md5);
    data[48..52].copy_from_slice(ts_bytes);
    data[52..56].copy_from_slice(&pad);
    data[56..64].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xa0]);

    let mut di = [0u32; 128];
    for i in 0..16 {
        di[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut di0 = di[0];
    for i in 0..112 {
        let di1 = di[i + 1];
        let di14 = di[i + 14];
        let r1 = di1.rotate_left(14) ^ di1.rotate_left(25) ^ (di1 >> 3);
        let r2 = di14.rotate_left(13) ^ di14.rotate_left(15) ^ (di14 >> 10);
        di[i + 16] = di0
            .wrapping_add(di[i + 9])
            .wrapping_add(r1)
            .wrapping_add(r2);
        di0 = di1;
    }

    const INIT_BASE: [u32; 8] = [
        0x7aba_4fc8,
        0x6716_6507,
        0x6403_fa00,
        0x340f_512f,
        984_304_912,
        3_005_047_866,
        2_874_125_293,
        2_152_413_264,
    ];
    let mut init = [0u32; 8];
    for i in 0..8 {
        init[i] = INIT_BASE[i].rotate_right(count_v2 & 31);
    }
    const CHOSEN: [[usize; 11]; 6] = [
        [101, 5, 7, 6, 3, 2, 1, 0, 5, 4, 3],
        [96, 0, 6, 7, 5, 3, 2, 1, 5, 4, 4],
        [96, 7, 6, 2, 1, 4, 0, 5, 4, 3, 5],
        [99, 3, 6, 2, 4, 5, 1, 0, 0, 7, 6],
        [96, 0, 5, 6, 7, 3, 1, 2, 5, 4, 4],
        [100, 2, 0, 3, 5, 4, 6, 7, 2, 1, 5],
    ];
    let c = CHOSEN[iv_v0];
    let mut d = init;
    for i in 0..c[0] {
        let base = iv_v1.wrapping_add(i as u32) as usize;
        let n0v = di[base & 127];
        let n1 = ((d[c[3]] ^ d[c[4]]) & d[c[1]]) ^ d[c[3]];
        let n2 = d[c[1]].rotate_left(26) ^ d[c[1]].rotate_left(21) ^ d[c[1]].rotate_left(7);
        let n4 = n0v
            .wrapping_add(n1)
            .wrapping_add(n2)
            .wrapping_add(tt[base & 63])
            .wrapping_add(d[c[5]]);
        let n5 = d[c[2]].rotate_left(30) ^ d[c[2]].rotate_left(19) ^ d[c[2]].rotate_left(10);
        let n6 = (d[c[2]] & d[c[6]]) | ((d[c[2]] | d[c[6]]) & d[c[7]]);
        let n7 = n5.wrapping_add(n6);
        let old = d[c[9]];
        d.rotate_right(1);
        d[c[10]] = n7.wrapping_add(n4);
        d[c[8]] = old.wrapping_add(n4);
    }

    let mut ret = [0u8; 32];
    for i in 0..8 {
        ret[i * 4..i * 4 + 4].copy_from_slice(&d[i].wrapping_add(init[i]).to_be_bytes());
    }
    let mut folded = [0u8; 16];
    for i in 0..16 {
        folded[i] = ret[i] ^ ret[i + 16];
    }
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&folded);
    out.extend_from_slice(&sum_md5(&folded).to_le_bytes());
    out
}

/// Custom v3 carrier cipher (`AesV3`).
pub fn aes_v3(
    key: &[u8; 16],
    khronos: u32,
    source: &[u8],
    iv: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if source.len() < 248 {
        return Err("v3 AesV3 source too short".to_string());
    }
    let word = (khronos & 3) as usize;
    let sbox = &V3_SBOX[word * 256..(word + 1) * 256];
    const CON2: [[usize; 4]; 4] = [[1, 0, 2, 3], [2, 0, 3, 1], [0, 1, 3, 2], [1, 0, 2, 3]];
    const ORDERS: [[usize; 16]; 4] = [
        [0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3],
        [0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11],
        [0, 9, 14, 7, 4, 13, 2, 11, 8, 1, 6, 3, 12, 5, 10, 15],
        [0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3],
    ];
    const INITS: [u32; 4] = [0xca02_5ddc, 0x823d_c546, 0xc942_0583, 0xc298_225f];

    let con2 = CON2[word];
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
        for r in 0..4 {
            for c in 0..4 {
                rows[r][c] ^= keys[r][con2[c]];
            }
        }
        for round in 1..3 {
            for row in &mut rows {
                for cell in row.iter_mut() {
                    *cell = sbox[*cell as usize];
                }
            }
            let before = rows;
            for r in 0..4 {
                rows[r] = before[con2[r]];
            }
            let mut flat = [0u8; 16];
            for r in 0..4 {
                flat[r * 4..r * 4 + 4].copy_from_slice(&rows[r]);
            }
            for i in 0..16 {
                rows[i / 4][i % 4] = flat[order[i]];
            }
            if round == 1 {
                let old = rows;
                for r in 0..4 {
                    for c in 0..4 {
                        rows[r][c] = old[r][con2[c]];
                    }
                }
                aes_mix_columns(&mut rows);
            }
            for r in 0..4 {
                for c in 0..4 {
                    rows[r][c] ^= keys[round * 4 + r][con2[c]];
                }
            }
        }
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

    let mut plaintext = [0u8; 32];
    for (i, slot) in plaintext.iter_mut().enumerate().take(31) {
        let at = i * 8;
        let n0 = (source[at] >> 4) & 2;
        let n1 = n0 | (source[at + 1] & 64);
        let n2 = n1 | ((source[at + 2] >> 2) & 1);
        let n3 = n2 | ((source[at + 3] << 3) & 128);
        let n4 = n3 | ((source[at + 4] >> 1) & 4);
        let n5 = n4 | ((source[at + 5] << 3) & 16);
        let n6 = n5 | ((source[at + 6] << 5) & 32);
        *slot = n6 | ((source[at + 7] >> 4) & 8);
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
    for (i, &k) in key_stream.iter().enumerate().take(31) {
        let at = i * 8;
        body[at] = (body[at] & 0xdf) | ((k << 4) & 32);
        body[at + 1] = (body[at + 1] & 0xbf) | (k & 64);
        body[at + 2] = (body[at + 2] & 0xfb) | ((k << 2) & 4);
        body[at + 3] = (body[at + 3] & 0xef) | ((k >> 3) & 16);
        body[at + 4] = (body[at + 4] & 0xf7) | (k.wrapping_add(k) & 8);
        body[at + 5] = (body[at + 5] & 0xfd) | ((k >> 3) & 2);
        body[at + 6] = (body[at + 6] & 0xfe) | ((k >> 5) & 1);
        body[at + 7] = (body[at + 7] & 0x7f) | ((k << 4) & 128);
    }
    Ok(out)
}

fn build_device_proto(device_id: &str, process_nonce: &str, process_started_ms: u64) -> Vec<u8> {
    let ps = process_started_ms as i64;
    let mut out = Vec::with_capacity(256);
    proto_sint(&mut out, 1, 1);
    proto_sint(&mut out, 2, 2);
    proto_str(&mut out, 3, "8662");
    proto_str(&mut out, 4, device_id);
    proto_str(&mut out, 5, process_nonce);
    proto_str(&mut out, 6, "!noperm!");
    proto_sint(&mut out, 7, -888_888);
    proto_sint(&mut out, 8, -888_888);
    proto_sint(&mut out, 9, 3);
    proto_sint(&mut out, 10, -888_888);
    proto_str(&mut out, 11, "!notset!");
    proto_str(&mut out, 12, "Asia/Shanghai,8");
    proto_str(&mut out, 13, "zh_CN");
    proto_sint(&mut out, 14, 4);
    for tag in 16..=21 {
        proto_float(&mut out, tag, 0.0);
    }
    proto_str(&mut out, 22, "16");
    proto_sint(&mut out, 23, 41);
    proto_sint(&mut out, 24, 36);
    proto_sint(&mut out, 25, ps);
    proto_sint(&mut out, 26, ps);
    proto_sint(&mut out, 27, ps);
    proto_sint(&mut out, 28, ps);
    proto_sint(&mut out, 29, -1);
    proto_str(&mut out, 30, "25053RT47C");
    proto_str(&mut out, 31, "Redmi");
    proto_str(&mut out, 32, "25053RT47C");
    proto_str(&mut out, 33, "25053RT47C");
    proto_str(&mut out, 34, "Xiaomi");
    proto_str(&mut out, 35, "Redmi");
    proto_str(&mut out, 36, "Redmi");
    proto_sint(&mut out, 38, 31);
    out
}

/// Computes the v3 `x-medusa` header using explicit deterministic seeds.
pub fn build_medusa(
    url_or_query: &str,
    body: Option<&[u8]>,
    khronos: u32,
    device_id: &str,
    version_name: &str,
    seeds: &V3Seeds,
) -> Result<String, String> {
    let query = url_or_query
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or(url_or_query);
    let body_md5 = body.map(md5_bytes).unwrap_or([0u8; 16]);
    let query_sm3 = sm3(query.as_bytes());
    let ts_bytes = khronos.to_le_bytes();
    let query_body_ts = hash_f13(&query_sm3, &body_md5, &ts_bytes, khronos);

    let mut nested = Vec::with_capacity(32);
    proto_sint(&mut nested, 1, 111);
    proto_sint(&mut nested, 2, 10);
    proto_sint(&mut nested, 3, 694_367);
    proto_sint(&mut nested, 5, 586_952_199);

    let dev_pb = build_device_proto(device_id, &seeds.process_nonce, seeds.process_started_ms);
    let mut env13 = Vec::with_capacity(24);
    proto_sint(&mut env13, 1, seeds.medusa_env_ts_sec);
    proto_sint(&mut env13, 2, -2);
    proto_sint(&mut env13, 4, 200);

    let mut env = Vec::with_capacity(dev_pb.len() + 96);
    proto_sint(&mut env, 1, seeds.medusa_env_launch);
    proto_sint(&mut env, 2, 146_331_399);
    proto_sint(&mut env, 3, 146_331_396);
    proto_sint(&mut env, 5, 7);
    proto_str(&mut env, 6, "v04.06.04.03-bugfix");
    proto_sint(&mut env, 7, seeds.medusa_env_pid);
    proto_bytes(&mut env, 12, &dev_pb);
    proto_bytes(&mut env, 13, &env13);
    proto_str(&mut env, 14, version_name);

    let mut qh_in = Vec::with_capacity(query.len() + 20);
    qh_in.extend_from_slice(query.as_bytes());
    qh_in.extend_from_slice(&body_md5);
    qh_in.extend_from_slice(b"none");
    let query_hash = sm3(&qh_in);

    let flags: [u8; 8] = [0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let mut message = Vec::with_capacity(env.len() + 320);
    proto_bytes(&mut message, 1, &V3_MAGIC);
    proto_sint(&mut message, 2, 3);
    proto_sint(&mut message, 3, seeds.medusa_message_rand as i64);
    proto_str(&mut message, 4, "8662");
    proto_str(&mut message, 5, device_id);
    proto_str(&mut message, 6, V3_LICENSE);
    proto_str(&mut message, 7, version_name);
    proto_str(&mut message, 8, "v04.06.04-ml-android");
    proto_sint(&mut message, 9, 67_503_104);
    proto_bytes(&mut message, 10, &flags);
    proto_sint(&mut message, 12, khronos as i64);
    proto_bytes(&mut message, 13, &query_body_ts);
    proto_bytes(&mut message, 14, &query_sm3[0..6]);
    proto_bytes(&mut message, 15, &nested);
    proto_str(&mut message, 16, &seeds.process_nonce);
    proto_sint(&mut message, 17, khronos as i64);
    proto_bytes(&mut message, 19, &query_hash);
    proto_str(&mut message, 20, "none");
    proto_sint(&mut message, 21, 312);
    proto_bytes(&mut message, 23, &env);
    proto_str(
        &mut message,
        24,
        r#"{"cmr":16777216,"cmr2":16777216,"un_h":1879194040,"vpn":0,"kd":0,"fkd":3672518972,"pd":-1872573247,"dyn":"","do":0,"tk":true}"#,
    );

    let random = seeds.medusa_random;
    let (hash, seed) = key_hash(&V3_SIGN_KEY, random);
    let xored = xmxor(&message, &hash);
    let mut transformed = Vec::with_capacity(flags.len() + xored.len());
    transformed.extend_from_slice(&flags);
    transformed.extend_from_slice(&xored);
    transformed.reverse();
    for (i, byte) in transformed.iter_mut().enumerate() {
        *byte ^= seed[(!i) & 3];
    }

    let check = (((query_sm3[0] & 63) as u32) << 14)
        | 0x1800_0001u32
        | (((query_body_ts[0] & 63) as u32) << 8);
    let mut packed = Vec::with_capacity(11 + transformed.len());
    packed.push(0x35);
    packed.extend_from_slice(&seeds.medusa_xm_rand.to_le_bytes());
    packed.extend_from_slice(&check.to_le_bytes());
    packed.extend_from_slice(&transformed);
    packed.push(((random >> 16) & 0xff) as u8);
    packed.push(((random >> 24) & 0xff) as u8);

    let encrypted = aes_v3(&V3_AES_KEY, khronos, &packed, &V3_AES_IV)?;

    let mut version = [0u8; 20];
    version[0..4].copy_from_slice(&3u32.to_le_bytes());
    version[4..20].copy_from_slice(&V3_MAGIC);
    let mut prefix = [0u8; 20];
    for i in (0..20).step_by(4) {
        let w = u32::from_le_bytes(version[i..i + 4].try_into().unwrap()) ^ khronos;
        prefix[i..i + 4].copy_from_slice(&w.to_le_bytes());
    }

    let mut out = Vec::with_capacity(24 + encrypted.len());
    out.extend_from_slice(&prefix);
    out.push((random & 0xff) as u8);
    out.push(((random >> 8) & 0xff) as u8);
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

/// Deterministic variant of `sign_v3_request` taking explicit seeds (for golden-vector verification).
pub fn sign_v3_request_with_seeds(
    base_url: &str,
    query_pairs: &[(String, String)],
    body: Option<&[u8]>,
    now_ms: u64,
    seeds: &V3Seeds,
) -> Result<V3SignedRequest, String> {
    let khronos = (now_ms / 1000) as u32;
    let device_id = find_query_value(query_pairs, "device_id", "");
    let version_name = find_query_value(query_pairs, "version_name", "7.3.5.32");

    for offset in 0..128u64 {
        let ticket = now_ms + offset;
        let mut pairs: Vec<(String, String)> = query_pairs
            .iter()
            .filter(|(k, _)| k != "ts" && k != "_rticket")
            .cloned()
            .collect();
        pairs.push(("ts".to_string(), khronos.to_string()));
        pairs.push(("_rticket".to_string(), ticket.to_string()));
        let query = encode_query_pairs(&pairs);
        if branch_of(&query, body, khronos) != 0 {
            continue;
        }
        let url = format!("{base_url}?{query}");
        let mut headers = vec![
            ("x-xs-from-web".to_string(), "0".to_string()),
            ("sdk-version".to_string(), "2".to_string()),
            ("x-ss-req-ticket".to_string(), ticket.to_string()),
            ("x-khronos".to_string(), khronos.to_string()),
            (
                "x-ladon".to_string(),
                STANDARD.encode(khronos.to_be_bytes()),
            ),
            (
                "x-argus".to_string(),
                STANDARD.encode(khronos.to_le_bytes()),
            ),
            (
                "x-gorgon".to_string(),
                x_gorgon(&query, body, khronos, seeds.x_gorgon_random),
            ),
            ("x-helios".to_string(), helios(khronos, seeds.helios_random)),
            (
                "x-medusa".to_string(),
                build_medusa(&query, body, khronos, device_id, version_name, seeds)?,
            ),
            ("x-tt-dt".to_string(), String::new()),
        ];
        if let Some(body_bytes) = body {
            headers.push((
                "Content-Type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ));
            headers.push(("x-ss-stub".to_string(), md5_upper_hex(body_bytes)));
        }
        return Ok(V3SignedRequest {
            url,
            headers,
            khronos: khronos as u64,
            ticket,
        });
    }
    Err("failed to find valid v3 signing ticket within 128 offsets".to_string())
}

/// Signs a v3 catalog / ranking / search / actor request using caller-provided clock and RNG.
pub fn sign_v3_request(
    base_url: &str,
    query_pairs: &[(String, String)],
    body: Option<&[u8]>,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> V3SignedRequest {
    let mut nonce_raw = [0u8; 18];
    rng(&mut nonce_raw);
    let seeds = V3Seeds {
        process_nonce: URL_SAFE_NO_PAD.encode(nonce_raw),
        process_started_ms: now_ms,
        x_gorgon_random: rng_u16(rng),
        helios_random: rng_u32(rng),
        medusa_message_rand: rng_u32(rng),
        medusa_env_launch: 100 + (rng_u32(rng) % 21) as i64,
        medusa_env_pid: 10_001 + (rng_u32(rng) % 2000) as i64,
        medusa_random: rng_u32(rng),
        medusa_xm_rand: rng_u32(rng),
        medusa_env_ts_sec: (now_ms / 1000) as i64,
    };
    sign_v3_request_with_seeds(base_url, query_pairs, body, now_ms, &seeds)
        .expect("v3 signing ticket search (128 offsets, ~1/3 hit rate)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tt_encrypt::decode_hex;
    use serde_json::Value;

    fn header_map(headers: &[(String, String)]) -> std::collections::BTreeMap<&str, &str> {
        headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    fn base_device_pairs(
        version_code: &str,
        version_name: &str,
        device_id: &str,
        iid: &str,
        cdid: &str,
    ) -> Vec<(String, String)> {
        vec![
            ("ac", "wifi"),
            ("channel", "update_64"),
            ("aid", "8662"),
            ("app_name", "novelread"),
            ("version_code", version_code),
            ("version_name", version_name),
            ("device_platform", "android"),
            ("os", "android"),
            ("ssmix", "a"),
            ("device_type", "25053RT47C"),
            ("device_brand", "Redmi"),
            ("language", "zh"),
            ("os_api", "36"),
            ("os_version", "16"),
            ("manifest_version_code", version_code),
            ("resolution", "1280*2772"),
            ("dpi", "520"),
            ("update_version_code", version_code),
            ("host_abi", "arm64-v8a"),
            ("dragon_device_type", "phone"),
            ("pv_player", version_code),
            ("compliance_status", "0"),
            ("need_personal_recommend", "1"),
            ("player_so_load", "1"),
            ("is_android_pad_screen", "0"),
            ("iid", iid),
            ("device_id", device_id),
            ("cdid", cdid),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    fn seeds_from_json(json: &Value, rng_obj: &Value) -> V3Seeds {
        V3Seeds {
            process_nonce: json["meta"]["fixed_process_nonce_b64url"]
                .as_str()
                .unwrap()
                .to_string(),
            process_started_ms: json["meta"]["fixed_process_started_ms"].as_u64().unwrap(),
            x_gorgon_random: rng_obj["x_gorgon_random_u16"].as_u64().unwrap() as u16,
            helios_random: rng_obj["helios_random_u32"].as_u64().unwrap() as u32,
            medusa_message_rand: rng_obj["medusa_message_rand_u32"].as_u64().unwrap() as u32,
            medusa_env_launch: rng_obj["medusa_env_launch"].as_i64().unwrap(),
            medusa_env_pid: rng_obj["medusa_env_pid"].as_i64().unwrap(),
            medusa_random: rng_obj["medusa_random_u32"].as_u64().unwrap() as u32,
            medusa_xm_rand: rng_obj["medusa_xm_rand_u32"].as_u64().unwrap() as u32,
            medusa_env_ts_sec: rng_obj["medusa_env_ts_sec"].as_i64().unwrap(),
        }
    }

    #[test]
    fn v3_primitives_match_golden_vectors() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");
        let v3 = &json["v3_signer"];

        // 1. x_gorgon (GET + POST)
        for row in v3["x_gorgon"].as_array().unwrap() {
            let name = row["name"].as_str().unwrap();
            let q = row["query"].as_str().unwrap();
            let body = row["body_hex"].as_str().map(|h| decode_hex(h).unwrap());
            let ts = row["timestamp"].as_u64().unwrap() as u32;
            let rand = row["random_u16"].as_u64().unwrap() as u16;
            let expected = row["expected"].as_str().unwrap();
            assert_eq!(
                x_gorgon(q, body.as_deref(), ts, rand),
                expected,
                "x_gorgon {name}"
            );
        }

        // 2. helios
        let h = &v3["helios"];
        assert_eq!(
            helios(
                h["khronos"].as_u64().unwrap() as u32,
                h["random_u32"].as_u64().unwrap() as u32
            ),
            h["expected"].as_str().unwrap()
        );

        // 3. hash_f13 all 3 branches (0, 1, 2)
        for row in v3["hash_f13_all_branches"].as_array().unwrap() {
            let br = row["branch"].as_u64().unwrap();
            let q_sm3: [u8; 32] = decode_hex(row["query_sm3_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let b_md5: [u8; 16] = decode_hex(row["body_md5_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let ts = row["khronos"].as_u64().unwrap() as u32;
            let actual = hash_f13(&q_sm3, &b_md5, &ts.to_le_bytes(), ts);
            assert_eq!(
                encode_hex_lower(&actual),
                row["expected_hex"].as_str().unwrap(),
                "hash_f13 branch {br}"
            );
        }

        // 4. branch_of
        for row in v3["branch_of"].as_array().unwrap() {
            let url = row["url"].as_str().unwrap();
            let body = row["body_hex"].as_str().map(|h| decode_hex(h).unwrap());
            let ts = row["khronos"].as_u64().unwrap() as u32;
            assert_eq!(
                branch_of(url, body.as_deref(), ts),
                row["expected_branch"].as_u64().unwrap() as u32
            );
        }

        // 5. aes_v3_variants
        for (idx, row) in v3["aes_v3_variants"].as_array().unwrap().iter().enumerate() {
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
            let actual = aes_v3(&key, ts, &src, &iv).unwrap();
            assert_eq!(
                encode_hex_lower(&actual),
                row["expected_hex"].as_str().unwrap(),
                "aes_v3 variant {idx}"
            );
        }

        // 6. standalone build_medusa
        let bm = &v3["build_medusa"];
        let rng = &bm["rng"];
        let seeds = V3Seeds {
            process_nonce: json["meta"]["fixed_process_nonce_b64url"]
                .as_str()
                .unwrap()
                .to_string(),
            process_started_ms: json["meta"]["fixed_process_started_ms"].as_u64().unwrap(),
            x_gorgon_random: 0,
            helios_random: 0,
            medusa_message_rand: rng["medusa_message_rand_u32"].as_u64().unwrap() as u32,
            medusa_env_launch: rng["medusa_env_launch"].as_i64().unwrap(),
            medusa_env_pid: rng["medusa_env_pid"].as_i64().unwrap(),
            medusa_random: rng["medusa_random_u32"].as_u64().unwrap() as u32,
            medusa_xm_rand: rng["medusa_xm_rand_u32"].as_u64().unwrap() as u32,
            medusa_env_ts_sec: rng["medusa_env_ts_sec"].as_i64().unwrap(),
        };
        let actual_medusa = build_medusa(
            bm["url"].as_str().unwrap(),
            None,
            bm["khronos"].as_u64().unwrap() as u32,
            bm["device_id"].as_str().unwrap(),
            bm["version_name"].as_str().unwrap(),
            &seeds,
        )
        .unwrap();
        assert_eq!(actual_medusa, bm["expected"].as_str().unwrap());
    }

    #[test]
    fn v3_full_requests_match_golden_vectors() {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let json: Value = serde_json::from_str(raw).expect("valid golden-vectors.json");
        let dev = &json["meta"]["fixed_device"];
        let device_id = dev["device_id"].as_str().unwrap();
        let iid = dev["iid"].as_str().unwrap();
        let cdid = dev["cdid"].as_str().unwrap();
        let v3 = &json["v3_signer"];

        // 1. GET search/tab/v
        {
            let case = &v3["get_search_tab"];
            let mut pairs = base_device_pairs("72232", "7.2.2.32", device_id, iid, cdid);
            pairs.extend(
                [
                    ("query", case["keyword"].as_str().unwrap()),
                    ("count", "20"),
                    ("tab_type", "11"),
                    ("bookshelf_search_plan", "4"),
                    ("use_correct", "true"),
                    ("user_is_login", "0"),
                    ("offset", "0"),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string())),
            );
            let seeds = seeds_from_json(&json, &case["rng"]);
            let signed = sign_v3_request_with_seeds(
                "https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/search/tab/v",
                &pairs,
                None,
                case["now_ms"].as_u64().unwrap(),
                &seeds,
            )
            .unwrap();
            assert_eq!(signed.url, case["expected_url"].as_str().unwrap());
            let actual = header_map(&signed.headers);
            let expected = case["expected_headers"].as_object().unwrap();
            for key in [
                "x-ss-req-ticket",
                "x-khronos",
                "x-ladon",
                "x-argus",
                "x-gorgon",
                "x-helios",
                "x-medusa",
                "x-tt-dt",
            ] {
                assert_eq!(
                    actual.get(key).copied(),
                    Some(expected[key].as_str().unwrap()),
                    "search header {key}"
                );
            }
        }

        // 2. GET cell/change/v (ranking)
        {
            let case = &v3["get_cell_change_rank"];
            let vals = case["values"].as_object().unwrap();
            let ordered_keys = [
                "tab_type",
                "client_req_type",
                "client_template",
                "background_selected_items",
                "category_id",
                "limit",
                "cell_sub_id",
                "gender",
                "cell_id",
                "selected_items",
                "sub_selected_items",
                "panel_selected_items",
                "offset",
                "session_id",
                "filter_ids",
                "unlimited_selector_change_type",
            ];
            let mut pairs: Vec<(String, String)> = ordered_keys
                .iter()
                .map(|&k| (k.to_string(), vals[k].as_str().unwrap().to_string()))
                .collect();
            assert_eq!(pairs.len(), vals.len());
            pairs.extend(base_device_pairs("73532", "7.3.5.32", device_id, iid, cdid));
            let seeds = seeds_from_json(&json, &case["rng"]);
            let signed = sign_v3_request_with_seeds(
                "https://api5-normal-sinfonlineb.fqnovel.com/reading/bookapi/bookmall/cell/change/v",
                &pairs,
                None,
                case["now_ms"].as_u64().unwrap(),
                &seeds,
            )
            .unwrap();
            assert_eq!(signed.url, case["expected_url"].as_str().unwrap());
            let actual = header_map(&signed.headers);
            let expected = case["expected_headers"].as_object().unwrap();
            for key in [
                "x-ss-req-ticket",
                "x-khronos",
                "x-ladon",
                "x-argus",
                "x-gorgon",
                "x-helios",
                "x-medusa",
                "x-tt-dt",
            ] {
                assert_eq!(
                    actual.get(key).copied(),
                    Some(expected[key].as_str().unwrap()),
                    "rank header {key}"
                );
            }
        }

        // 3. POST category/landpage/v/
        {
            let case = &v3["post_category_landpage"];
            let pairs = base_device_pairs("73532", "7.3.5.32", device_id, iid, cdid);
            let body = decode_hex(case["body_hex"].as_str().unwrap()).unwrap();
            let seeds = seeds_from_json(&json, &case["rng"]);
            let signed = sign_v3_request_with_seeds(
                "https://api5-normal-sinfonlineb.fqnovel.com/reading/distribution/category/landpage/v/",
                &pairs,
                Some(&body),
                case["now_ms"].as_u64().unwrap(),
                &seeds,
            )
            .unwrap();
            assert_eq!(signed.url, case["expected_url"].as_str().unwrap());
            let actual = header_map(&signed.headers);
            let expected = case["expected_headers"].as_object().unwrap();
            for key in [
                "x-ss-req-ticket",
                "x-khronos",
                "x-ladon",
                "x-argus",
                "x-gorgon",
                "x-helios",
                "x-medusa",
                "x-tt-dt",
                "Content-Type",
                "x-ss-stub",
            ] {
                assert_eq!(
                    actual.get(key).copied(),
                    Some(expected[key].as_str().unwrap()),
                    "category header {key}"
                );
            }
        }

        // 4. Public RNG API smoke check
        let pairs = base_device_pairs("73532", "7.3.5.32", device_id, iid, cdid);
        let mut s: u64 = 0x1234_5678_9abc_def0;
        let mut rng = |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *b = (s >> 32) as u8;
            }
        };
        let signed = sign_v3_request(
            "https://api5-normal-sinfonlineb.fqnovel.com/reading/distribution/category/landpage/v/",
            &pairs,
            Some(b"{}"),
            1_796_800_000_123,
            &mut rng,
        );
        assert_eq!(
            branch_of(&signed.url, Some(b"{}"), signed.khronos as u32),
            0
        );
        assert!(header_map(&signed.headers).contains_key("x-ss-stub"));
    }
}
