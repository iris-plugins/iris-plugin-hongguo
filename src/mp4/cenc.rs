//! Pure-Rust streaming CENC-AES-CTR decryptor for arbitrary MP4 byte ranges.

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde::{Deserialize, Serialize};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

/// One full-sample CENC-AES-CTR encrypted sample located in the remote MP4 stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSample {
    pub remote_offset: u64,
    pub size: u32,
    pub iv: [u8; 8],
}

/// Decrypts an arbitrary byte slice fetched from `[remote_start, remote_start + ciphertext.len())`
/// against a sorted list of [`EncryptedSample`] descriptors using AES-128-CTR.
///
/// Correctly handles arbitrary unaligned mid-AES-block offsets, partial blocks,
/// gaps between encrypted samples (left untouched), and spans crossing multiple samples.
pub(crate) fn decrypt_remote_slice(
    samples: &[EncryptedSample],
    remote_start: u64,
    ciphertext: &[u8],
    key: &[u8; 16],
) -> Vec<u8> {
    let mut out = ciphertext.to_vec();
    decrypt_remote_slice_in_place(samples, remote_start, &mut out, key);
    out
}

/// In-place variant of [`decrypt_remote_slice`].
pub(crate) fn decrypt_remote_slice_in_place(
    samples: &[EncryptedSample],
    remote_start: u64,
    buf: &mut [u8],
    key: &[u8; 16],
) {
    decrypt_remote_slice_in_place_with(samples, remote_start, buf, |iv, skip, data| {
        software_ctr(key, iv, skip, data)
    });
}

/// Applies the AES-128-CTR keystream of counter block `iv`, starting `skip` bytes into that
/// block, to `data` in the guest itself.
pub(crate) fn software_ctr(key: &[u8; 16], iv: &[u8; 16], skip: usize, data: &mut [u8]) {
    let mut cipher = Aes128Ctr::new(key.into(), iv.into());
    if skip > 0 {
        let mut discard = [0u8; 16];
        cipher.apply_keystream(&mut discard[..skip]);
    }
    cipher.apply_keystream(data);
}

/// Walks the encrypted samples overlapping `buf` and hands each run to `ctr(iv, skip, data)`,
/// which must XOR `data` with the AES-128-CTR keystream that starts `skip` (< 16) bytes into
/// counter block `iv`. Lets the stream role run the cipher natively in the host.
pub(crate) fn decrypt_remote_slice_in_place_with(
    samples: &[EncryptedSample],
    remote_start: u64,
    buf: &mut [u8],
    mut ctr: impl FnMut(&[u8; 16], usize, &mut [u8]),
) {
    if buf.is_empty() || samples.is_empty() {
        return;
    }

    let remote_end = remote_start.saturating_add(buf.len() as u64);
    // Binary search for the first sample whose end extends past `remote_start`.
    let start_idx = samples
        .partition_point(|s| s.remote_offset.saturating_add(u64::from(s.size)) <= remote_start);

    for sample in &samples[start_idx..] {
        if sample.remote_offset >= remote_end {
            break;
        }
        let sample_end = sample.remote_offset.saturating_add(u64::from(sample.size));
        let begin = remote_start.max(sample.remote_offset);
        let finish = remote_end.min(sample_end);
        if begin >= finish {
            continue;
        }

        let within_sample = begin - sample.remote_offset;
        let block_counter = within_sample / 16;
        let sub_block_offset = (within_sample % 16) as usize;

        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&sample.iv);
        iv[8..16].copy_from_slice(&block_counter.to_be_bytes());

        let slice_start = (begin - remote_start) as usize;
        let slice_end = (finish - remote_start) as usize;
        ctr(&iv, sub_block_offset, &mut buf[slice_start..slice_end]);
    }
}
