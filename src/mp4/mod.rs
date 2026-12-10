//! CENC-AES-CTR MP4 box parser, faststart `moov` rewriter, and streaming Range decryptor.

mod box_io;
pub(crate) mod cenc;

use serde::{Deserialize, Serialize};

pub use box_io::{MoovProbe, ProbeStep, TopLevelBox};
pub use cenc::EncryptedSample;

use box_io::{
    MAX_INLINE_FTYP_SIZE, MAX_MOOV_SIZE, MAX_SAMPLE_COUNT, MAX_TOP_LEVEL_BOXES,
    extract_track_samples, parse_boxes, rebuild_moov,
};

const COMPACT_MAGIC: [u8; 4] = *b"HGMP";
const COMPACT_VERSION: u8 = 1;
const COMPACT_MAX_SEGMENTS: usize = 256;
const COMPACT_MAX_INLINE_BYTES: usize = MAX_MOOV_SIZE + MAX_INLINE_FTYP_SIZE as usize;

/// One contiguous byte span in the rewritten virtual faststart MP4 file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VirtualSegment {
    /// Bytes served directly from memory (rebuilt `moov` and optionally cached `ftyp`).
    Inline { virtual_start: u64, bytes: Vec<u8> },
    /// Bytes fetched from the remote CDN MP4 and decrypted on the fly if overlapping CENC samples.
    Remote {
        virtual_start: u64,
        remote_offset: u64,
        size: u64,
    },
}

impl VirtualSegment {
    fn virtual_span(&self) -> (u64, u64) {
        match self {
            Self::Inline {
                virtual_start,
                bytes,
            } => (*virtual_start, bytes.len() as u64),
            Self::Remote {
                virtual_start,
                size,
                ..
            } => (*virtual_start, *size),
        }
    }
}

/// Action planned for a single `StreamRead(virtual_offset, max_len)` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadPlan {
    /// Request satisfied entirely from in-memory segments with zero HTTP round-trips.
    Immediate { bytes: Vec<u8>, eof: bool },
    /// Request requires one bounded HTTP Range GET (`bytes=remote_start-remote_end_inclusive`),
    /// optionally bracketed by in-memory prefix/suffix bytes.
    FetchRemote {
        remote_start: u64,
        remote_end_inclusive: u64,
        prefix_inline: Vec<u8>,
        suffix_inline: Vec<u8>,
        eof: bool,
    },
}

/// Complete faststart virtual layout and sorted CENC sample map for streaming decryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4StreamingPlan {
    pub virtual_size: u64,
    pub segments: Vec<VirtualSegment>,
    pub samples: Vec<EncryptedSample>,
}

/// Builds a faststart [`Mp4StreamingPlan`] from probed top-level boxes and raw `moov` bytes.
///
/// Rewrites `moov` identically to `hongguo-open-player`:
/// - Prunes `senc`, `saio`, `saiz`, `sgpd`, and `sbgp`
/// - Rewrites `encv` -> `hvc1`/`avc1` (from `sinf -> frma` or `hvcC`/`avcC` fallback) and
///   `enca` -> `mp4a`/etc., stripping `sinf`
/// - Places rebuilt `moov` immediately before the first `mdat` (faststart)
/// - Relocates every `stco` and `co64` chunk offset to its new virtual position
/// - Supports clear (unencrypted) MP4 passthrough cleanly
///
/// When `inline_ftyp` matches the `ftyp` box offset and size, `ftyp` is emitted as
/// [`VirtualSegment::Inline`] so `StreamRead(0, 4096)` serves `ftyp` + `moov` with zero HTTP calls.
pub fn build_streaming_plan(
    total_remote_size: u64,
    boxes: &[TopLevelBox],
    moov_bytes: &[u8],
    inline_ftyp: Option<(u64, &[u8])>,
) -> Result<Mp4StreamingPlan, String> {
    if boxes.len() > MAX_TOP_LEVEL_BOXES {
        return Err("Too many top-level MP4 boxes (exceeds 128)".into());
    }
    if boxes.iter().any(|b| &b.box_type == b"moof") {
        return Err("Fragmented MP4 is not supported".into());
    }
    if moov_bytes.len() > MAX_MOOV_SIZE {
        return Err("MP4 moov box exceeds 4 MiB limit".into());
    }

    for b in boxes {
        if b.header_size != 8 && b.header_size != 16 {
            return Err("Invalid top-level MP4 box header size".into());
        }
        if b.size < u64::from(b.header_size) {
            return Err("Invalid top-level MP4 box size".into());
        }
        let end = b
            .offset
            .checked_add(b.size)
            .ok_or_else(|| "Top-level MP4 box offset overflow".to_string())?;
        if end > total_remote_size {
            return Err("Top-level MP4 box exceeds total remote file size".into());
        }
    }

    let mut moov_box: Option<&TopLevelBox> = None;
    for b in boxes {
        if &b.box_type == b"moov" {
            if moov_box.is_some() {
                return Err("Duplicate moov box in MP4".into());
            }
            moov_box = Some(b);
        }
    }
    let moov_box = moov_box.ok_or_else(|| "MP4 requires moov and mdat".to_string())?;
    if moov_bytes.len() as u64 != moov_box.size {
        return Err("moov_bytes length does not match top-level moov box size".into());
    }

    let mut order: Vec<&TopLevelBox> = boxes.iter().filter(|b| &b.box_type != b"moov").collect();
    let first_media = order
        .iter()
        .position(|b| &b.box_type == b"mdat")
        .ok_or_else(|| "MP4 requires moov and mdat".to_string())?;
    order.insert(first_media, moov_box);

    let local_boxes = parse_boxes(moov_bytes, 0, moov_bytes.len(), 0)?;
    if local_boxes.len() != 1 || &local_boxes[0].box_type != b"moov" {
        return Err("Invalid moov box buffer".into());
    }

    let samples = extract_track_samples(moov_bytes, &local_boxes, total_remote_size)?;

    let rebuilt_moov = rebuild_moov(moov_bytes, &local_boxes, |old_offset, rebuilt_moov_size| {
        let mut dest: u64 = 0;
        for b in &order {
            if &b.box_type != b"moov" {
                let b_end = b
                    .offset
                    .checked_add(b.size)
                    .ok_or_else(|| "Top-level box offset overflow".to_string())?;
                if old_offset >= b.offset && old_offset < b_end {
                    return dest
                        .checked_add(old_offset - b.offset)
                        .ok_or_else(|| "Relocated virtual offset overflow".to_string());
                }
                dest = dest
                    .checked_add(b.size)
                    .ok_or_else(|| "Virtual MP4 size overflow".to_string())?;
            } else {
                dest = dest
                    .checked_add(rebuilt_moov_size)
                    .ok_or_else(|| "Virtual MP4 size overflow".to_string())?;
            }
        }
        Err("MP4 chunk offset outside non-moov media boxes".into())
    })?;

    let mut virtual_size: u64 = 0;
    let mut segments = Vec::with_capacity(order.len());
    let mut rebuilt_moov_slot = Some(rebuilt_moov);
    for b in &order {
        let seg = if &b.box_type == b"moov" {
            let bytes = rebuilt_moov_slot
                .take()
                .ok_or_else(|| "Duplicate moov box in reordered layout".to_string())?;
            let seg_len = bytes.len() as u64;
            let seg = VirtualSegment::Inline {
                virtual_start: virtual_size,
                bytes,
            };
            virtual_size = virtual_size
                .checked_add(seg_len)
                .ok_or_else(|| "Virtual MP4 size overflow".to_string())?;
            seg
        } else if &b.box_type == b"ftyp"
            && let Some((ftyp_off, ftyp_data)) = inline_ftyp
            && ftyp_off == b.offset
            && ftyp_data.len() as u64 == b.size
        {
            let seg = VirtualSegment::Inline {
                virtual_start: virtual_size,
                bytes: ftyp_data.to_vec(),
            };
            virtual_size = virtual_size
                .checked_add(b.size)
                .ok_or_else(|| "Virtual MP4 size overflow".to_string())?;
            seg
        } else {
            let seg = VirtualSegment::Remote {
                virtual_start: virtual_size,
                remote_offset: b.offset,
                size: b.size,
            };
            virtual_size = virtual_size
                .checked_add(b.size)
                .ok_or_else(|| "Virtual MP4 size overflow".to_string())?;
            seg
        };
        segments.push(seg);
    }

    Ok(Mp4StreamingPlan {
        virtual_size,
        segments,
        samples,
    })
}

impl Mp4StreamingPlan {
    /// Returns `true` if this plan contains CENC-encrypted samples requiring AES-128-CTR decryption.
    pub fn is_encrypted(&self) -> bool {
        !self.samples.is_empty()
    }

    /// Plans how to serve a read starting at `virtual_offset` for up to `max_len` bytes,
    /// capping any single upstream HTTP Range fetch to `max_remote_chunk` bytes.
    ///
    /// Guarantees `eof == (virtual_offset + produced_len == self.virtual_size)`.
    pub fn plan_read(
        &self,
        virtual_offset: u64,
        max_len: usize,
        max_remote_chunk: usize,
    ) -> Result<ReadPlan, String> {
        if max_remote_chunk == 0 {
            return Err("max_remote_chunk must be greater than zero".into());
        }
        if virtual_offset >= self.virtual_size {
            return Ok(ReadPlan::Immediate {
                bytes: Vec::new(),
                eof: true,
            });
        }
        if max_len == 0 {
            return Ok(ReadPlan::Immediate {
                bytes: Vec::new(),
                eof: false,
            });
        }

        let remaining = self.virtual_size - virtual_offset;
        let target_len = (max_len as u64).min(remaining);
        let target_end = virtual_offset + target_len;

        let mut cursor = virtual_offset;
        let mut prefix_inline = Vec::new();
        let mut remote_range: Option<(u64, u64)> = None;
        let mut suffix_inline = Vec::new();

        for seg in &self.segments {
            if cursor >= target_end {
                break;
            }
            let (seg_start, seg_size) = seg.virtual_span();
            let seg_end = seg_start
                .checked_add(seg_size)
                .ok_or_else(|| "Segment virtual span overflow".to_string())?;
            if seg_end <= cursor {
                continue;
            }
            if seg_start > cursor {
                return Err("Streaming plan segments have a gap at requested offset".into());
            }

            let take_end = target_end.min(seg_end);
            match seg {
                VirtualSegment::Inline {
                    virtual_start,
                    bytes,
                } => {
                    let rel_start = usize::try_from(cursor - *virtual_start)
                        .map_err(|_| "Inline segment offset overflow".to_string())?;
                    let rel_end = usize::try_from(take_end - *virtual_start)
                        .map_err(|_| "Inline segment offset overflow".to_string())?;
                    let slice = bytes
                        .get(rel_start..rel_end)
                        .ok_or_else(|| "Inline segment slice out of bounds".to_string())?;
                    if remote_range.is_none() {
                        prefix_inline.extend_from_slice(slice);
                    } else {
                        suffix_inline.extend_from_slice(slice);
                    }
                    cursor = take_end;
                }
                VirtualSegment::Remote {
                    virtual_start,
                    remote_offset,
                    ..
                } => {
                    if !suffix_inline.is_empty() {
                        break;
                    }
                    let seg_remote_start = remote_offset
                        .checked_add(cursor - *virtual_start)
                        .ok_or_else(|| "Remote segment offset overflow".to_string())?;
                    let want_remote = take_end - cursor;
                    match remote_range {
                        None => {
                            let take_remote = want_remote.min(max_remote_chunk as u64);
                            let seg_remote_end = seg_remote_start
                                .checked_add(take_remote)
                                .ok_or_else(|| "Remote range end overflow".to_string())?;
                            remote_range = Some((seg_remote_start, seg_remote_end));
                            cursor += take_remote;
                            if take_remote < want_remote {
                                break;
                            }
                        }
                        Some((r_start, r_end)) => {
                            let already_remote = r_end - r_start;
                            let budget = (max_remote_chunk as u64).saturating_sub(already_remote);
                            if seg_remote_start != r_end || budget == 0 {
                                break;
                            }
                            let take_remote = want_remote.min(budget);
                            let new_r_end = r_end
                                .checked_add(take_remote)
                                .ok_or_else(|| "Remote range end overflow".to_string())?;
                            remote_range = Some((r_start, new_r_end));
                            cursor += take_remote;
                            if take_remote < want_remote {
                                break;
                            }
                        }
                    }
                }
            }
        }

        if cursor == virtual_offset {
            return Err("Streaming plan segments do not cover requested virtual offset".into());
        }

        let eof = cursor == self.virtual_size;
        match remote_range {
            None => Ok(ReadPlan::Immediate {
                bytes: prefix_inline,
                eof,
            }),
            Some((r_start, r_end)) => Ok(ReadPlan::FetchRemote {
                remote_start: r_start,
                remote_end_inclusive: r_end - 1,
                prefix_inline,
                suffix_inline,
                eof,
            }),
        }
    }

    /// Decrypts a fetched remote slice covering `[remote_start, remote_start + ciphertext.len())`
    /// using AES-128-CTR over any overlapping encrypted samples in `self.samples`.
    pub fn decrypt_remote_slice(
        &self,
        remote_start: u64,
        ciphertext: &[u8],
        key: &[u8; 16],
    ) -> Vec<u8> {
        cenc::decrypt_remote_slice(&self.samples, remote_start, ciphertext, key)
    }

    /// Like [`Self::decrypt_remote_slice`], in place, with the AES-128-CTR keystream applied by
    /// `ctr(iv, skip, data)` (see [`cenc::decrypt_remote_slice_in_place_with`]).
    pub fn decrypt_remote_slice_in_place_with(
        &self,
        remote_start: u64,
        buf: &mut [u8],
        ctr: impl FnMut(&[u8; 16], usize, &mut [u8]),
    ) {
        cenc::decrypt_remote_slice_in_place_with(&self.samples, remote_start, buf, ctr);
    }

    /// Serializes this streaming plan into a compact little-endian binary format (`HGMP` v1)
    /// designed to stay well below Iris's 1 MiB `StreamContext.blob` limit.
    pub fn to_compact_bytes(&self) -> Vec<u8> {
        let inline_bytes: usize = self
            .segments
            .iter()
            .map(|seg| match seg {
                VirtualSegment::Inline { bytes, .. } => 1 + 8 + 4 + bytes.len(),
                VirtualSegment::Remote { .. } => 1 + 8 + 8 + 8,
            })
            .sum();
        let estimated = 4 + 1 + 8 + 4 + inline_bytes + 4 + self.samples.len() * 20;
        let mut out = Vec::with_capacity(estimated);

        out.extend_from_slice(&COMPACT_MAGIC);
        out.push(COMPACT_VERSION);
        out.extend_from_slice(&self.virtual_size.to_le_bytes());

        let seg_count = u32::try_from(self.segments.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&seg_count.to_le_bytes());
        for seg in &self.segments {
            match seg {
                VirtualSegment::Inline {
                    virtual_start,
                    bytes,
                } => {
                    out.push(0);
                    out.extend_from_slice(&virtual_start.to_le_bytes());
                    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(bytes);
                }
                VirtualSegment::Remote {
                    virtual_start,
                    remote_offset,
                    size,
                } => {
                    out.push(1);
                    out.extend_from_slice(&virtual_start.to_le_bytes());
                    out.extend_from_slice(&remote_offset.to_le_bytes());
                    out.extend_from_slice(&size.to_le_bytes());
                }
            }
        }

        let sample_count = u32::try_from(self.samples.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&sample_count.to_le_bytes());
        for sample in &self.samples {
            out.extend_from_slice(&sample.remote_offset.to_le_bytes());
            out.extend_from_slice(&sample.size.to_le_bytes());
            out.extend_from_slice(&sample.iv);
        }

        out
    }

    /// Deserializes a compact binary streaming plan previously encoded with [`Self::to_compact_bytes`].
    pub fn from_compact_bytes(data: &[u8]) -> Result<Self, String> {
        let mut cursor = 0usize;

        let read_exact = |cur: &mut usize, n: usize| -> Result<&[u8], String> {
            let end = cur
                .checked_add(n)
                .ok_or_else(|| "Compact plan cursor overflow".to_string())?;
            let slice = data
                .get(*cur..end)
                .ok_or_else(|| "Unexpected EOF decoding compact MP4 plan".to_string())?;
            *cur = end;
            Ok(slice)
        };

        let magic = read_exact(&mut cursor, 4)?;
        if magic != COMPACT_MAGIC {
            return Err("Invalid compact MP4 plan magic".into());
        }
        let version = read_exact(&mut cursor, 1)?[0];
        if version != COMPACT_VERSION {
            return Err(format!("Unsupported compact MP4 plan version: {version}"));
        }

        let virtual_size = u64::from_le_bytes(
            read_exact(&mut cursor, 8)?
                .try_into()
                .map_err(|_| "Invalid virtual_size".to_string())?,
        );
        let segment_count = u32::from_le_bytes(
            read_exact(&mut cursor, 4)?
                .try_into()
                .map_err(|_| "Invalid segment_count".to_string())?,
        ) as usize;
        if segment_count > COMPACT_MAX_SEGMENTS {
            return Err("Compact MP4 plan segment count exceeds limit".into());
        }

        let mut segments = Vec::with_capacity(segment_count);
        for _ in 0..segment_count {
            let tag = read_exact(&mut cursor, 1)?[0];
            match tag {
                0 => {
                    let virtual_start = u64::from_le_bytes(
                        read_exact(&mut cursor, 8)?
                            .try_into()
                            .map_err(|_| "Invalid inline virtual_start".to_string())?,
                    );
                    let len = u32::from_le_bytes(
                        read_exact(&mut cursor, 4)?
                            .try_into()
                            .map_err(|_| "Invalid inline len".to_string())?,
                    ) as usize;
                    if len > COMPACT_MAX_INLINE_BYTES {
                        return Err("Compact MP4 plan inline segment exceeds size limit".into());
                    }
                    let bytes = read_exact(&mut cursor, len)?.to_vec();
                    virtual_start
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| "Inline segment span overflow".to_string())?;
                    segments.push(VirtualSegment::Inline {
                        virtual_start,
                        bytes,
                    });
                }
                1 => {
                    let virtual_start = u64::from_le_bytes(
                        read_exact(&mut cursor, 8)?
                            .try_into()
                            .map_err(|_| "Invalid remote virtual_start".to_string())?,
                    );
                    let remote_offset = u64::from_le_bytes(
                        read_exact(&mut cursor, 8)?
                            .try_into()
                            .map_err(|_| "Invalid remote_offset".to_string())?,
                    );
                    let size = u64::from_le_bytes(
                        read_exact(&mut cursor, 8)?
                            .try_into()
                            .map_err(|_| "Invalid remote size".to_string())?,
                    );
                    virtual_start
                        .checked_add(size)
                        .ok_or_else(|| "Remote segment virtual span overflow".to_string())?;
                    remote_offset
                        .checked_add(size)
                        .ok_or_else(|| "Remote segment offset span overflow".to_string())?;
                    segments.push(VirtualSegment::Remote {
                        virtual_start,
                        remote_offset,
                        size,
                    });
                }
                other => {
                    return Err(format!("Invalid compact MP4 plan segment tag: {other}"));
                }
            }
        }

        let sample_count = u32::from_le_bytes(
            read_exact(&mut cursor, 4)?
                .try_into()
                .map_err(|_| "Invalid sample_count".to_string())?,
        ) as usize;
        if sample_count > MAX_SAMPLE_COUNT {
            return Err("Compact MP4 plan sample count exceeds limit".into());
        }
        let samples_bytes = sample_count
            .checked_mul(20)
            .ok_or_else(|| "Compact MP4 plan sample table size overflow".to_string())?;
        if data.len().saturating_sub(cursor) < samples_bytes {
            return Err("Truncated sample table in compact MP4 plan".into());
        }

        let mut samples = Vec::with_capacity(sample_count);
        for _ in 0..sample_count {
            let chunk = read_exact(&mut cursor, 20)?;
            let remote_offset = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            let size = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let iv = [
                chunk[12], chunk[13], chunk[14], chunk[15], chunk[16], chunk[17], chunk[18],
                chunk[19],
            ];
            samples.push(EncryptedSample {
                remote_offset,
                size,
                iv,
            });
        }

        if cursor != data.len() {
            return Err("Trailing bytes in compact MP4 plan".into());
        }

        Ok(Self {
            virtual_size,
            segments,
            samples,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mp4::box_io::parse_boxes;
    use aes::Aes128;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct GoldenFile {
        cenc_mp4: Vec<GoldenMp4Case>,
    }

    #[derive(Debug, Deserialize)]
    struct GoldenMp4Case {
        name: String,
        key_hex: String,
        encrypted_mp4_size: u64,
        encrypted_mp4_hex: String,
        expected_virtual_size: u64,
        expected_encrypted_flag: bool,
        expected_rebuilt_moov_size: usize,
        expected_rebuilt_moov_hex: String,
        expected_segments: Vec<GoldenSegment>,
        expected_samples: Vec<GoldenSample>,
        expected_decrypted_full_mp4_hex: String,
        range_slices: Vec<GoldenRangeSlice>,
    }

    #[derive(Debug, Deserialize)]
    struct GoldenSegment {
        start: u64,
        size: u64,
        kind: String,
        remote_offset: Option<u64>,
    }

    #[derive(Debug, Deserialize)]
    struct GoldenSample {
        remote_offset: u64,
        size: u32,
        iv_hex: String,
    }

    #[derive(Debug, Deserialize)]
    struct GoldenRangeSlice {
        name: String,
        start: u64,
        end_inclusive: u64,
        length: usize,
        expected_hex: String,
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn decode_hex_array<const N: usize>(s: &str) -> [u8; N] {
        let bytes = decode_hex(s);
        bytes.try_into().expect("exact hex array length")
    }

    fn load_golden_mp4_cases() -> Vec<GoldenMp4Case> {
        let raw = include_str!("../../tests/fixtures/golden-vectors.json");
        let parsed: GoldenFile = serde_json::from_str(raw).expect("parse golden-vectors.json");
        assert_eq!(parsed.cenc_mp4.len(), 2);
        parsed.cenc_mp4
    }

    struct ProbeResult {
        boxes: Vec<TopLevelBox>,
        moov_box: TopLevelBox,
        moov_bytes: Vec<u8>,
        ftyp_bytes: Option<(u64, Vec<u8>)>,
        requests: usize,
    }

    fn run_probe(remote: &[u8], initial_window: Option<usize>) -> ProbeResult {
        let mut probe = MoovProbe::new(remote.len() as u64);
        let mut requests = 0usize;
        let mut step = if let Some(win) = initial_window {
            requests += 1;
            let end = win.min(remote.len());
            probe
                .feed_chunk(0, &remote[..end])
                .expect("initial probe chunk")
        } else {
            probe.feed_chunk(0, &[]).expect("query initial range")
        };

        loop {
            match step {
                ProbeStep::NeedRange {
                    start,
                    end_inclusive,
                } => {
                    assert!(start <= end_inclusive);
                    assert!(end_inclusive < remote.len() as u64);
                    requests += 1;
                    let slice = &remote[start as usize..=end_inclusive as usize];
                    step = probe
                        .feed_chunk(start, slice)
                        .expect("feed requested probe range");
                }
                ProbeStep::Ready {
                    boxes,
                    moov_box,
                    moov_bytes,
                    ftyp_bytes,
                } => {
                    return ProbeResult {
                        boxes,
                        moov_box,
                        moov_bytes,
                        ftyp_bytes,
                        requests,
                    };
                }
            }
        }
    }

    fn read_virtual_range(
        plan: &Mp4StreamingPlan,
        remote: &[u8],
        key: &[u8; 16],
        start: u64,
        len: usize,
        max_remote_chunk: usize,
    ) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(len);
        let mut cursor = start;
        let target_end = (start + len as u64).min(plan.virtual_size);
        let mut http_calls = 0usize;

        while cursor < target_end {
            let want = (target_end - cursor) as usize;
            let read_plan = plan
                .plan_read(cursor, want, max_remote_chunk)
                .expect("plan_read succeeds");
            match read_plan {
                ReadPlan::Immediate { bytes, eof } => {
                    assert!(!bytes.is_empty());
                    cursor += bytes.len() as u64;
                    assert_eq!(eof, cursor == plan.virtual_size);
                    out.extend_from_slice(&bytes);
                }
                ReadPlan::FetchRemote {
                    remote_start,
                    remote_end_inclusive,
                    prefix_inline,
                    suffix_inline,
                    eof,
                } => {
                    http_calls += 1;
                    let remote_len = (remote_end_inclusive - remote_start + 1) as usize;
                    assert!(remote_len <= max_remote_chunk);
                    let cipher = &remote[remote_start as usize..=remote_end_inclusive as usize];
                    let plain = plan.decrypt_remote_slice(remote_start, cipher, key);
                    let produced = prefix_inline.len() + plain.len() + suffix_inline.len();
                    cursor += produced as u64;
                    assert_eq!(eof, cursor == plan.virtual_size);
                    out.extend_from_slice(&prefix_inline);
                    out.extend_from_slice(&plain);
                    out.extend_from_slice(&suffix_inline);
                }
            }
        }

        (out, http_calls)
    }

    fn assert_no_forbidden_cenc_boxes(moov_bytes: &[u8]) {
        let parsed = parse_boxes(moov_bytes, 0, moov_bytes.len(), 0).expect("valid rebuilt moov");
        let forbidden: &[&[u8; 4]] = &[b"senc", b"saio", b"saiz", b"sgpd", b"sbgp", b"sinf"];
        fn walk(data: &[u8], nodes: &[box_io::ParsedBox], forbidden: &[&[u8; 4]]) {
            for node in nodes {
                assert!(
                    !forbidden.contains(&&node.box_type),
                    "forbidden CENC box {:?} remained in rebuilt moov",
                    std::str::from_utf8(&node.box_type)
                );
                if &node.box_type == b"stsd" {
                    let content = node.offset + node.header_size as usize;
                    let count =
                        u32::from_be_bytes(data[content + 4..content + 8].try_into().unwrap())
                            as usize;
                    let mut p = content + 8;
                    for _ in 0..count {
                        let esize = u32::from_be_bytes(data[p..p + 4].try_into().unwrap()) as usize;
                        let etyp = &data[p + 4..p + 8];
                        assert_ne!(etyp, b"encv", "encv remained in rebuilt stsd");
                        assert_ne!(etyp, b"enca", "enca remained in rebuilt stsd");
                        let hdr = if matches!(etyp, b"avc1" | b"avc3" | b"hvc1" | b"hev1") {
                            78
                        } else {
                            28
                        };
                        if p + 8 + hdr < p + esize {
                            let kids = parse_boxes(data, p + 8 + hdr, p + esize, 0)
                                .expect("valid sample entry children");
                            walk(data, &kids, forbidden);
                        }
                        p += esize;
                    }
                }
                if let Some(children) = node.children.as_deref() {
                    walk(data, children, forbidden);
                }
            }
        }
        walk(moov_bytes, &parsed, forbidden);
    }

    fn make_box(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let size = (8 + body.len()) as u32;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(body);
        out
    }

    fn make_full_box(typ: &[u8; 4], ver_flags: u32, body: &[u8]) -> Vec<u8> {
        let mut full = Vec::with_capacity(4 + body.len());
        full.extend_from_slice(&ver_flags.to_be_bytes());
        full.extend_from_slice(body);
        make_box(typ, &full)
    }

    fn make_box_64(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let size = (16 + body.len()) as u64;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn make_ftyp() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(b"isom");
        body.extend_from_slice(&512u32.to_be_bytes());
        body.extend_from_slice(b"isomiso2mp41");
        make_box(b"ftyp", &body)
    }

    fn make_stsz(sizes: &[u32]) -> Vec<u8> {
        let mut body = Vec::with_capacity(8 + sizes.len() * 4);
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
        for &s in sizes {
            body.extend_from_slice(&s.to_be_bytes());
        }
        make_full_box(b"stsz", 0, &body)
    }

    fn make_stsc(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + entries.len() * 12);
        body.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for &(fc, spc, sdi) in entries {
            body.extend_from_slice(&fc.to_be_bytes());
            body.extend_from_slice(&spc.to_be_bytes());
            body.extend_from_slice(&sdi.to_be_bytes());
        }
        make_full_box(b"stsc", 0, &body)
    }

    fn make_stco(offsets: &[u32]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + offsets.len() * 4);
        body.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
        for &o in offsets {
            body.extend_from_slice(&o.to_be_bytes());
        }
        make_full_box(b"stco", 0, &body)
    }

    fn make_senc(ver_flags: u32, ivs: &[[u8; 8]]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + ivs.len() * 8);
        body.extend_from_slice(&(ivs.len() as u32).to_be_bytes());
        for iv in ivs {
            body.extend_from_slice(iv);
        }
        make_full_box(b"senc", ver_flags, &body)
    }

    fn make_video_stsd(entry_type: &[u8; 4], extra_children: &[Vec<u8>]) -> Vec<u8> {
        let mut entry_body = vec![0u8; 78];
        for child in extra_children {
            entry_body.extend_from_slice(child);
        }
        let entry = make_box(entry_type, &entry_body);
        let mut stsd_body = Vec::with_capacity(4 + entry.len());
        stsd_body.extend_from_slice(&1u32.to_be_bytes());
        stsd_body.extend_from_slice(&entry);
        make_full_box(b"stsd", 0, &stsd_body)
    }

    fn make_audio_stsd(
        entry_type: &[u8; 4],
        audio_version: u16,
        extra_children: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut entry_body = vec![0u8; 28];
        // `p + 16` in sample entry corresponds to byte offset 8 of entry_body.
        entry_body[8..10].copy_from_slice(&audio_version.to_be_bytes());
        for child in extra_children {
            entry_body.extend_from_slice(child);
        }
        let entry = make_box(entry_type, &entry_body);
        let mut stsd_body = Vec::with_capacity(4 + entry.len());
        stsd_body.extend_from_slice(&1u32.to_be_bytes());
        stsd_body.extend_from_slice(&entry);
        make_full_box(b"stsd", 0, &stsd_body)
    }

    fn wrap_stbl_in_moov(stbl_children: &[Vec<u8>]) -> Vec<u8> {
        let mut stbl_body = Vec::new();
        for c in stbl_children {
            stbl_body.extend_from_slice(c);
        }
        let stbl = make_box(b"stbl", &stbl_body);
        let minf = make_box(b"minf", &stbl);
        let mdia = make_box(b"mdia", &minf);
        let trak = make_box(b"trak", &mdia);
        make_box(b"moov", &trak)
    }

    #[test]
    fn golden_vectors_full_parity_and_range_slices() {
        let cases = load_golden_mp4_cases();
        assert_eq!(cases[0].name, "moov_before_mdat_hevc_aac");
        assert_eq!(cases[1].name, "mdat_before_moov_avc_aac_co64_faststart");

        for case in &cases {
            let encrypted = decode_hex(&case.encrypted_mp4_hex);
            assert_eq!(encrypted.len() as u64, case.encrypted_mp4_size);
            let key: [u8; 16] = decode_hex_array(&case.key_hex);
            let expected_rebuilt_moov = decode_hex(&case.expected_rebuilt_moov_hex);
            assert_eq!(expected_rebuilt_moov.len(), case.expected_rebuilt_moov_size);
            let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
            assert_eq!(expected_full.len() as u64, case.expected_virtual_size);

            // Probe both via 64 KiB prefix and via tiny incremental 16-byte initial window.
            let ProbeResult {
                boxes,
                moov_box,
                moov_bytes,
                ftyp_bytes,
                ..
            } = run_probe(&encrypted, Some(65_536));
            let ProbeResult {
                boxes: boxes_inc,
                moov_box: moov_box_inc,
                moov_bytes: moov_bytes_inc,
                ..
            } = run_probe(&encrypted, Some(16));
            assert_eq!(boxes, boxes_inc);
            assert_eq!(moov_box, moov_box_inc);
            assert_eq!(moov_bytes, moov_bytes_inc);

            // 1. Build plan WITHOUT inline_ftyp (exact segment parity with upstream JS).
            let plan = build_streaming_plan(case.encrypted_mp4_size, &boxes, &moov_bytes, None)
                .expect("build_streaming_plan");
            assert_eq!(
                plan.virtual_size, case.expected_virtual_size,
                "{}",
                case.name
            );
            assert_eq!(
                plan.is_encrypted(),
                case.expected_encrypted_flag,
                "{}",
                case.name
            );

            assert_eq!(plan.segments.len(), case.expected_segments.len());
            for (seg, exp) in plan.segments.iter().zip(&case.expected_segments) {
                match (seg, exp.kind.as_str()) {
                    (
                        VirtualSegment::Remote {
                            virtual_start,
                            remote_offset,
                            size,
                        },
                        "remote",
                    ) => {
                        assert_eq!(*virtual_start, exp.start);
                        assert_eq!(*size, exp.size);
                        assert_eq!(Some(*remote_offset), exp.remote_offset);
                    }
                    (
                        VirtualSegment::Inline {
                            virtual_start,
                            bytes,
                        },
                        "moov_buffer",
                    ) => {
                        assert_eq!(*virtual_start, exp.start);
                        assert_eq!(bytes.len() as u64, exp.size);
                        assert_eq!(
                            bytes, &expected_rebuilt_moov,
                            "rebuilt moov mismatch in {}",
                            case.name
                        );
                        assert_no_forbidden_cenc_boxes(bytes);
                    }
                    other => panic!("unexpected segment kind pair in {}: {:?}", case.name, other),
                }
            }

            assert_eq!(plan.samples.len(), case.expected_samples.len());
            for (sample, exp) in plan.samples.iter().zip(&case.expected_samples) {
                assert_eq!(sample.remote_offset, exp.remote_offset);
                assert_eq!(sample.size, exp.size);
                assert_eq!(sample.iv, decode_hex_array::<8>(&exp.iv_hex));
            }

            // Full output parity across large chunk size and awkward tiny chunk sizes (17, 40).
            for &chunk_cap in &[512 * 1024, 40, 17, 1] {
                let (full_out, _) = read_virtual_range(
                    &plan,
                    &encrypted,
                    &key,
                    0,
                    plan.virtual_size as usize,
                    chunk_cap,
                );
                assert_eq!(
                    full_out, expected_full,
                    "full output mismatch for {} with chunk_cap={}",
                    case.name, chunk_cap
                );
            }

            // All 4 golden range_slices per case (8 total across both cases).
            for slice in &case.range_slices {
                assert_eq!(
                    (slice.end_inclusive - slice.start + 1) as usize,
                    slice.length
                );
                let expected_slice = decode_hex(&slice.expected_hex);
                for &chunk_cap in &[512 * 1024, 31] {
                    let (got, _) = read_virtual_range(
                        &plan,
                        &encrypted,
                        &key,
                        slice.start,
                        slice.length,
                        chunk_cap,
                    );
                    assert_eq!(
                        got, expected_slice,
                        "range slice {}::{} mismatch with chunk_cap={}",
                        case.name, slice.name, chunk_cap
                    );
                }
            }

            // 2. Build plan WITH inline_ftyp captured from MoovProbe: identical bytes & zero HTTP for ftyp!
            let (ftyp_off, ftyp_data) = ftyp_bytes.expect("ftyp captured from prefix");
            let plan_inline = build_streaming_plan(
                case.encrypted_mp4_size,
                &boxes,
                &moov_bytes,
                Some((ftyp_off, &ftyp_data)),
            )
            .expect("build_streaming_plan with inline_ftyp");
            assert_eq!(plan_inline.virtual_size, plan.virtual_size);
            assert!(matches!(
                plan_inline.segments.first(),
                Some(VirtualSegment::Inline {
                    virtual_start: 0,
                    ..
                })
            ));

            let (full_inline, _) = read_virtual_range(
                &plan_inline,
                &encrypted,
                &key,
                0,
                plan_inline.virtual_size as usize,
                512 * 1024,
            );
            assert_eq!(full_inline, expected_full);

            for slice in &case.range_slices {
                let expected_slice = decode_hex(&slice.expected_hex);
                let (got, http_calls) = read_virtual_range(
                    &plan_inline,
                    &encrypted,
                    &key,
                    slice.start,
                    slice.length,
                    512 * 1024,
                );
                assert_eq!(got, expected_slice);
                if case.name == "moov_before_mdat_hevc_aac"
                    && slice.name == "header_ftyp_and_moov_prefix"
                {
                    assert_eq!(
                        http_calls, 0,
                        "ftyp + moov prefix read must require zero HTTP calls when inline_ftyp is set"
                    );
                }
            }

            // 3. Compact binary roundtrip for both plans.
            for p in [&plan, &plan_inline] {
                let encoded = p.to_compact_bytes();
                let decoded =
                    Mp4StreamingPlan::from_compact_bytes(&encoded).expect("decode compact plan");
                assert_eq!(&decoded, p);
            }
        }
    }

    #[test]
    fn inline_ftyp_and_4k_moov_serves_initial_4096_with_zero_http() {
        let ftyp = make_ftyp();
        // Build a clear moov > 4096 bytes by including a 5000-byte udta box.
        let mdat_payload = vec![0xAAu8; 128];
        let mdat = make_box(b"mdat", &mdat_payload);
        let udta = make_box(b"udta", &vec![0u8; 5000]);
        let stsd = make_video_stsd(b"hvc1", &[make_box(b"hvcC", &[1, 2, 3, 4])]);
        let stsz = make_stsz(&[128]);
        let stsc = make_stsc(&[(1, 1, 1)]);
        // Put mdat before moov in remote file so offset of sample is ftyp.len() + 8.
        let sample_off = (ftyp.len() + 8) as u32;
        let stco = make_stco(&[sample_off]);
        let mut moov = wrap_stbl_in_moov(&[stsd, stsz, stsc, stco]);
        // Append udta inside moov by rebuilding moov container with trak + udta.
        let trak_bytes = moov[8..].to_vec();
        let mut moov_body = trak_bytes;
        moov_body.extend_from_slice(&udta);
        moov = make_box(b"moov", &moov_body);
        assert!(moov.len() > 4096);

        let mut remote = Vec::new();
        remote.extend_from_slice(&ftyp);
        remote.extend_from_slice(&mdat);
        remote.extend_from_slice(&moov);

        let ProbeResult {
            boxes,
            moov_bytes,
            ftyp_bytes,
            ..
        } = run_probe(&remote, Some(65_536));
        let (ftyp_off, ftyp_data) = ftyp_bytes.expect("ftyp captured");
        let plan = build_streaming_plan(
            remote.len() as u64,
            &boxes,
            &moov_bytes,
            Some((ftyp_off, &ftyp_data)),
        )
        .expect("build plan");

        let read_plan = plan
            .plan_read(0, 4096, 512 * 1024)
            .expect("plan_read(0, 4096)");
        match read_plan {
            ReadPlan::Immediate { bytes, eof } => {
                assert_eq!(bytes.len(), 4096);
                assert!(!eof);
                assert_eq!(&bytes[..ftyp.len()], ftyp.as_slice());
                assert_eq!(&bytes[ftyp.len() + 4..ftyp.len() + 8], b"moov");
            }
            ReadPlan::FetchRemote { .. } => {
                panic!("expected Immediate zero-HTTP read for StreamRead(0, 4096)")
            }
        }
    }

    #[test]
    fn moov_probe_incremental_front_tail_largesize_and_eof_box() {
        let ftyp = make_ftyp();
        let sample_data = vec![0x55u8; 64];
        let mdat_64 = make_box_64(b"mdat", &sample_data);
        let stsd = make_video_stsd(b"avc1", &[make_box(b"avcC", &[1, 2, 3])]);
        let stsz = make_stsz(&[64]);
        let stsc = make_stsc(&[(1, 1, 1)]);
        let stco = make_stco(&[(ftyp.len() + 16) as u32]);
        let moov = wrap_stbl_in_moov(&[stsd, stsz, stsc, stco]);

        // Tail moov after 64-bit largesize mdat, probed incrementally starting with empty query.
        let mut tail_file = Vec::new();
        tail_file.extend_from_slice(&ftyp);
        tail_file.extend_from_slice(&mdat_64);
        tail_file.extend_from_slice(&moov);

        let ProbeResult {
            boxes,
            moov_box,
            moov_bytes,
            ftyp_bytes,
            ..
        } = run_probe(&tail_file, None);
        assert_eq!(boxes.len(), 3);
        assert_eq!(&boxes[1].box_type, b"mdat");
        assert_eq!(boxes[1].header_size, 16);
        assert_eq!(moov_box.offset, (ftyp.len() + mdat_64.len()) as u64);
        assert_eq!(moov_bytes, moov);
        assert_eq!(ftyp_bytes, Some((0, ftyp.clone())));

        // Synthetic >4 GiB remote file with 64-bit largesize mdat + tail moov (no giant RAM needed!).
        let giant_mdat_size: u64 = 5_000_000_000;
        let giant_total: u64 = ftyp.len() as u64 + giant_mdat_size + moov.len() as u64;
        let mut mdat_hdr = [0u8; 16];
        mdat_hdr[0..4].copy_from_slice(&1u32.to_be_bytes());
        mdat_hdr[4..8].copy_from_slice(b"mdat");
        mdat_hdr[8..16].copy_from_slice(&giant_mdat_size.to_be_bytes());
        let mut prefix = ftyp.clone();
        prefix.extend_from_slice(&mdat_hdr);
        prefix.resize(65_536, 0);

        let mut probe = MoovProbe::new(giant_total);
        let step1 = probe.feed_chunk(0, &prefix).expect("giant prefix");
        let moov_start = ftyp.len() as u64 + giant_mdat_size;
        assert_eq!(
            step1,
            ProbeStep::NeedRange {
                start: moov_start,
                end_inclusive: giant_total - 1,
            }
        );
        let step2 = probe
            .feed_chunk(moov_start, &moov)
            .expect("giant tail moov");
        match step2 {
            ProbeStep::Ready {
                boxes,
                moov_box,
                moov_bytes,
                ftyp_bytes,
            } => {
                assert_eq!(boxes.len(), 3);
                assert_eq!(boxes[1].size, giant_mdat_size);
                assert_eq!(boxes[1].header_size, 16);
                assert_eq!(moov_box.offset, moov_start);
                assert_eq!(moov_bytes, moov);
                assert_eq!(ftyp_bytes, Some((0, ftyp.clone())));
            }
            other => panic!("expected Ready, got {:?}", other),
        }

        // Front moov larger than 64 KiB prefix (requires 2nd Range GET for remainder + mdat header).
        let big_pad = make_box(b"udta", &vec![0xABu8; 70_000]);
        let mut big_moov_body = moov[8..].to_vec();
        big_moov_body.extend_from_slice(&big_pad);
        let big_moov = make_box(b"moov", &big_moov_body);
        let mdat_eof = {
            // size32 == 0 means extends to EOF!
            let mut b = Vec::new();
            b.extend_from_slice(&0u32.to_be_bytes());
            b.extend_from_slice(b"mdat");
            b.extend_from_slice(&[0x11u8; 40]);
            b
        };
        let mut front_big = Vec::new();
        front_big.extend_from_slice(&ftyp);
        front_big.extend_from_slice(&big_moov);
        front_big.extend_from_slice(&mdat_eof);

        let ProbeResult {
            boxes,
            moov_box,
            moov_bytes,
            ftyp_bytes,
            requests: reqs,
        } = run_probe(&front_big, Some(65_536));
        assert_eq!(
            reqs, 2,
            "large front moov + mdat lookahead should finish in 2 GETs"
        );
        assert_eq!(boxes.len(), 3);
        assert_eq!(boxes[2].size, mdat_eof.len() as u64);
        assert_eq!(moov_box.size, big_moov.len() as u64);
        assert_eq!(moov_bytes, big_moov);
        assert_eq!(ftyp_bytes, Some((0, ftyp)));
    }

    #[test]
    fn moov_probe_rejects_malformed_and_fragmented_mp4() {
        // File < 8 bytes
        assert!(MoovProbe::new(4).feed_chunk(0, &[0, 0, 0, 4]).is_err());

        // Fragmented MP4 (`moof`)
        let ftyp = make_ftyp();
        let moof = make_box(b"moof", &[0u8; 16]);
        let mut frag = ftyp.clone();
        frag.extend_from_slice(&moof);
        let err = MoovProbe::new(frag.len() as u64)
            .feed_chunk(0, &frag)
            .unwrap_err();
        assert!(err.contains("moof"), "unexpected err: {err}");

        // Exceeds 128 top-level boxes
        let mut many = Vec::new();
        for _ in 0..129 {
            many.extend_from_slice(&make_box(b"free", &[]));
        }
        let err = MoovProbe::new(many.len() as u64)
            .feed_chunk(0, &many)
            .unwrap_err();
        assert!(err.contains("128"), "unexpected err: {err}");

        // `moov` > 4 MiB
        let oversize_moov_len: u64 = (4 * 1024 * 1024) + 16;
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&(oversize_moov_len as u32).to_be_bytes());
        hdr.extend_from_slice(b"moov");
        let err = MoovProbe::new(oversize_moov_len)
            .feed_chunk(0, &hdr)
            .unwrap_err();
        assert!(err.contains("4 MiB"), "unexpected err: {err}");

        // Duplicate `moov`
        let moov = make_box(b"moov", &[]);
        let mut dup = moov.clone();
        dup.extend_from_slice(&moov);
        let err = MoovProbe::new(dup.len() as u64)
            .feed_chunk(0, &dup)
            .unwrap_err();
        assert!(err.contains("Duplicate"), "unexpected err: {err}");

        // Missing `moov`
        let mut no_moov = ftyp.clone();
        no_moov.extend_from_slice(&make_box(b"mdat", &[1, 2, 3, 4]));
        let err = MoovProbe::new(no_moov.len() as u64)
            .feed_chunk(0, &no_moov)
            .unwrap_err();
        assert!(err.contains("missing"), "unexpected err: {err}");

        // Truncated box exceeding total size
        let mut bad = Vec::new();
        bad.extend_from_slice(&100u32.to_be_bytes());
        bad.extend_from_slice(b"ftyp");
        bad.extend_from_slice(&[0u8; 8]);
        assert!(MoovProbe::new(16).feed_chunk(0, &bad).is_err());

        // Invalid box size < 8 (size = 4)
        let mut bad_small = Vec::new();
        bad_small.extend_from_slice(&4u32.to_be_bytes());
        bad_small.extend_from_slice(b"free");
        assert!(MoovProbe::new(8).feed_chunk(0, &bad_small).is_err());
    }

    #[test]
    fn clear_mp4_passthrough_and_faststart_relocation() {
        let ftyp = make_ftyp();
        let sample1 = b"CLEAR_VIDEO_FRAME_01_PAYLOAD".to_vec();
        let sample2 = b"CLEAR_AUDIO_FRAME_02".to_vec();
        let mut mdat_body = Vec::new();
        mdat_body.extend_from_slice(&sample1);
        mdat_body.extend_from_slice(&sample2);
        let mdat = make_box(b"mdat", &mdat_body);

        // Tail moov (mdat before moov) with clear avc1 + mp4a tracks.
        let chunk1_off = (ftyp.len() + 8) as u32;
        let chunk2_off = (ftyp.len() + 8 + sample1.len()) as u32;
        let v_stsd = make_video_stsd(b"avc1", &[make_box(b"avcC", &[1, 0x64, 0, 0x1f])]);
        let v_stsz = make_stsz(&[sample1.len() as u32]);
        let v_stsc = make_stsc(&[(1, 1, 1)]);
        let v_stco = make_stco(&[chunk1_off]);
        let v_trak = make_box(
            b"trak",
            &make_box(
                b"mdia",
                &make_box(
                    b"minf",
                    &make_box(b"stbl", &[v_stsd, v_stsz, v_stsc, v_stco].concat()),
                ),
            ),
        );

        let a_stsd = make_audio_stsd(b"mp4a", 0, &[make_box(b"esds", &[0, 0, 0, 0, 3, 4])]);
        let a_stsz = make_stsz(&[sample2.len() as u32]);
        let a_stsc = make_stsc(&[(1, 1, 1)]);
        let a_stco = make_stco(&[chunk2_off]);
        let a_trak = make_box(
            b"trak",
            &make_box(
                b"mdia",
                &make_box(
                    b"minf",
                    &make_box(b"stbl", &[a_stsd, a_stsz, a_stsc, a_stco].concat()),
                ),
            ),
        );
        let moov = make_box(b"moov", &[v_trak, a_trak].concat());

        let mut clear_mp4 = Vec::new();
        clear_mp4.extend_from_slice(&ftyp);
        clear_mp4.extend_from_slice(&mdat);
        clear_mp4.extend_from_slice(&moov);

        let ProbeResult {
            boxes,
            moov_bytes,
            ftyp_bytes,
            ..
        } = run_probe(&clear_mp4, Some(65_536));
        let (ftyp_off, ftyp_data) = ftyp_bytes.unwrap();
        let plan = build_streaming_plan(
            clear_mp4.len() as u64,
            &boxes,
            &moov_bytes,
            Some((ftyp_off, &ftyp_data)),
        )
        .expect("clear MP4 plan");

        assert!(!plan.is_encrypted());
        assert!(plan.samples.is_empty());
        assert_eq!(plan.virtual_size, clear_mp4.len() as u64);

        // Verify moov was moved before mdat and chunk offsets shifted by +moov.len().
        let dummy_key = [0u8; 16];
        let (rebuilt, _) = read_virtual_range(
            &plan,
            &clear_mp4,
            &dummy_key,
            0,
            plan.virtual_size as usize,
            512 * 1024,
        );
        let top = parse_boxes(&rebuilt, 0, rebuilt.len(), 0).expect("valid faststart clear MP4");
        assert_eq!(&top[0].box_type, b"ftyp");
        assert_eq!(&top[1].box_type, b"moov");
        assert_eq!(&top[2].box_type, b"mdat");

        // Verify clear sample bytes match at the relocated virtual offsets!
        let new_chunk1 = ftyp.len() + moov.len() + 8;
        let new_chunk2 = new_chunk1 + sample1.len();
        assert_eq!(
            &rebuilt[new_chunk1..new_chunk1 + sample1.len()],
            sample1.as_slice()
        );
        assert_eq!(
            &rebuilt[new_chunk2..new_chunk2 + sample2.len()],
            sample2.as_slice()
        );

        // Decrypt on clear plan is strict identity.
        assert_eq!(plan.decrypt_remote_slice(0, &mdat, &dummy_key), mdat);
    }

    #[test]
    fn encv_codec_fallback_without_sinf_and_malformed_box_rejections() {
        let ftyp = make_ftyp();
        let mdat = make_box(b"mdat", &[0x11u8; 32]);
        let sample_off = (ftyp.len() + 8) as u32;

        // 1. encv with hvcC and NO sinf -> infers `hvc1`.
        let moov_hevc_fallback = wrap_stbl_in_moov(&[
            make_video_stsd(b"encv", &[make_box(b"hvcC", &[1, 2, 3, 4])]),
            make_stsz(&[32]),
            make_stsc(&[(1, 1, 1)]),
            make_stco(&[sample_off]),
            make_senc(0, &[[1, 2, 3, 4, 5, 6, 7, 8]]),
        ]);
        let mut mp4 = [ftyp.clone(), mdat.clone(), moov_hevc_fallback.clone()].concat();
        let ProbeResult {
            boxes, moov_bytes, ..
        } = run_probe(&mp4, Some(65_536));
        let plan = build_streaming_plan(mp4.len() as u64, &boxes, &moov_bytes, None)
            .expect("hvcC fallback");
        if let VirtualSegment::Inline { bytes, .. } = &plan.segments[1] {
            assert!(bytes.windows(4).any(|w| w == b"hvc1"));
            assert_no_forbidden_cenc_boxes(bytes);
        } else {
            panic!("expected rebuilt moov inline segment");
        }

        // 2. encv with BOTH avcC and hvcC and no frma -> rejected.
        let moov_ambiguous = wrap_stbl_in_moov(&[
            make_video_stsd(b"encv", &[make_box(b"avcC", &[1]), make_box(b"hvcC", &[2])]),
            make_stsz(&[32]),
            make_stsc(&[(1, 1, 1)]),
            make_stco(&[sample_off]),
            make_senc(0, &[[0; 8]]),
        ]);
        mp4 = [ftyp.clone(), mdat.clone(), moov_ambiguous].concat();
        let ProbeResult {
            boxes, moov_bytes, ..
        } = run_probe(&mp4, Some(65_536));
        assert!(build_streaming_plan(mp4.len() as u64, &boxes, &moov_bytes, None).is_err());

        // 3. enca with audio sample entry version != 0 -> rejected.
        let sinf_mp4a = make_box(b"sinf", &make_box(b"frma", b"mp4a"));
        let moov_bad_audio_ver = wrap_stbl_in_moov(&[
            make_audio_stsd(b"enca", 1, &[sinf_mp4a]),
            make_stsz(&[32]),
            make_stsc(&[(1, 1, 1)]),
            make_stco(&[sample_off]),
            make_senc(0, &[[0; 8]]),
        ]);
        mp4 = [ftyp.clone(), mdat.clone(), moov_bad_audio_ver].concat();
        let ProbeResult {
            boxes, moov_bytes, ..
        } = run_probe(&mp4, Some(65_536));
        assert!(build_streaming_plan(mp4.len() as u64, &boxes, &moov_bytes, None).is_err());

        // 4. senc with subsample flag (flags = 2) -> rejected.
        let moov_subsamples = wrap_stbl_in_moov(&[
            make_video_stsd(b"encv", &[make_box(b"avcC", &[1, 2])]),
            make_stsz(&[32]),
            make_stsc(&[(1, 1, 1)]),
            make_stco(&[sample_off]),
            make_senc(2, &[[0; 8]]),
        ]);
        mp4 = [ftyp.clone(), mdat.clone(), moov_subsamples].concat();
        let ProbeResult {
            boxes, moov_bytes, ..
        } = run_probe(&mp4, Some(65_536));
        assert!(build_streaming_plan(mp4.len() as u64, &boxes, &moov_bytes, None).is_err());

        // 5. saio without senc -> rejected.
        let moov_external_aux = wrap_stbl_in_moov(&[
            make_video_stsd(b"avc1", &[make_box(b"avcC", &[1, 2])]),
            make_stsz(&[32]),
            make_stsc(&[(1, 1, 1)]),
            make_stco(&[sample_off]),
            make_full_box(b"saio", 0, &[0, 0, 0, 1, 0, 0, 0, 0]),
        ]);
        mp4 = [ftyp.clone(), mdat.clone(), moov_external_aux].concat();
        let ProbeResult {
            boxes, moov_bytes, ..
        } = run_probe(&mp4, Some(65_536));
        assert!(build_streaming_plan(mp4.len() as u64, &boxes, &moov_bytes, None).is_err());

        // 6. stsz sample count > 100,000 -> rejected.
        let mut huge_stsz_body = Vec::new();
        huge_stsz_body.extend_from_slice(&16u32.to_be_bytes()); // constant size 16
        huge_stsz_body.extend_from_slice(&100_001u32.to_be_bytes());
        let moov_too_many_samples = wrap_stbl_in_moov(&[
            make_video_stsd(b"avc1", &[make_box(b"avcC", &[1])]),
            make_full_box(b"stsz", 0, &huge_stsz_body),
            make_stsc(&[(1, 100_001, 1)]),
            make_stco(&[sample_off]),
        ]);
        mp4 = [ftyp.clone(), mdat.clone(), moov_too_many_samples].concat();
        let ProbeResult {
            boxes, moov_bytes, ..
        } = run_probe(&mp4, Some(65_536));
        assert!(build_streaming_plan(mp4.len() as u64, &boxes, &moov_bytes, None).is_err());

        // 7. Encrypted sample extending past file bounds -> rejected.
        let moov_oob_sample = wrap_stbl_in_moov(&[
            make_video_stsd(b"encv", &[make_box(b"avcC", &[1])]),
            make_stsz(&[9999]),
            make_stsc(&[(1, 1, 1)]),
            make_stco(&[sample_off]),
            make_senc(0, &[[0; 8]]),
        ]);
        mp4 = [ftyp.clone(), mdat.clone(), moov_oob_sample].concat();
        let ProbeResult {
            boxes, moov_bytes, ..
        } = run_probe(&mp4, Some(65_536));
        assert!(build_streaming_plan(mp4.len() as u64, &boxes, &moov_bytes, None).is_err());

        // 8. Excessive box nesting (> 32) -> rejected cleanly with no stack overflow.
        let mut deep = make_box(b"free", &[]);
        for _ in 0..35 {
            deep = make_box(b"udta", &deep);
        }
        assert!(parse_boxes(&deep, 0, deep.len(), 0).is_err());
    }

    #[test]
    fn decrypt_remote_slice_byte_by_byte_unaligned_matches_full() {
        type Aes128Ctr = ctr::Ctr128BE<Aes128>;
        let key = [0x42u8; 16];
        let iv1 = [1, 2, 3, 4, 5, 6, 7, 8];
        let iv2 = [9, 10, 11, 12, 13, 14, 15, 16];
        let plain1: Vec<u8> = (0u8..53).collect();
        let plain2: Vec<u8> = (100u8..147).collect();

        let encrypt = |iv8: [u8; 8], plain: &[u8]| -> Vec<u8> {
            let mut iv16 = [0u8; 16];
            iv16[..8].copy_from_slice(&iv8);
            let mut out = plain.to_vec();
            Aes128Ctr::new(&key.into(), &iv16.into()).apply_keystream(&mut out);
            out
        };

        let mut remote = vec![0xAAu8; 10]; // clear prefix
        remote.extend_from_slice(&encrypt(iv1, &plain1)); // [10..63)
        remote.extend_from_slice(&[0xBBu8; 5]); // clear gap [63..68)
        remote.extend_from_slice(&encrypt(iv2, &plain2)); // [68..115)
        remote.extend_from_slice(&[0xCCu8; 7]); // clear suffix [115..122)

        let mut expected = vec![0xAAu8; 10];
        expected.extend_from_slice(&plain1);
        expected.extend_from_slice(&[0xBBu8; 5]);
        expected.extend_from_slice(&plain2);
        expected.extend_from_slice(&[0xCCu8; 7]);

        let plan = Mp4StreamingPlan {
            virtual_size: remote.len() as u64,
            segments: vec![VirtualSegment::Remote {
                virtual_start: 0,
                remote_offset: 0,
                size: remote.len() as u64,
            }],
            samples: vec![
                EncryptedSample {
                    remote_offset: 10,
                    size: plain1.len() as u32,
                    iv: iv1,
                },
                EncryptedSample {
                    remote_offset: 68,
                    size: plain2.len() as u32,
                    iv: iv2,
                },
            ],
        };

        // Test every window size (1, 3, 7, 13, 16, 17, 122) across the entire stream.
        for step in [1usize, 3, 7, 13, 16, 17, remote.len()] {
            let mut reconstructed = Vec::new();
            let mut pos = 0usize;
            while pos < remote.len() {
                let end = (pos + step).min(remote.len());
                let dec = plan.decrypt_remote_slice(pos as u64, &remote[pos..end], &key);
                reconstructed.extend_from_slice(&dec);
                pos = end;
            }
            assert_eq!(reconstructed, expected, "mismatch at step={step}");
        }
    }

    #[test]
    fn compact_bytes_rejects_corrupted_and_truncated_inputs() {
        let plan = Mp4StreamingPlan {
            virtual_size: 100,
            segments: vec![
                VirtualSegment::Inline {
                    virtual_start: 0,
                    bytes: vec![1, 2, 3, 4],
                },
                VirtualSegment::Remote {
                    virtual_start: 4,
                    remote_offset: 10,
                    size: 96,
                },
            ],
            samples: vec![EncryptedSample {
                remote_offset: 10,
                size: 48,
                iv: [0x11; 8],
            }],
        };

        let encoded = plan.to_compact_bytes();
        assert_eq!(
            Mp4StreamingPlan::from_compact_bytes(&encoded).expect("valid roundtrip"),
            plan
        );

        // Bad magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(Mp4StreamingPlan::from_compact_bytes(&bad_magic).is_err());

        // Bad version
        let mut bad_ver = encoded.clone();
        bad_ver[4] = 99;
        assert!(Mp4StreamingPlan::from_compact_bytes(&bad_ver).is_err());

        // Truncated at every prefix length
        for len in 0..encoded.len() {
            assert!(
                Mp4StreamingPlan::from_compact_bytes(&encoded[..len]).is_err(),
                "expected error for truncated len={len}"
            );
        }

        // Trailing garbage byte
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(Mp4StreamingPlan::from_compact_bytes(&trailing).is_err());

        // Forged huge segment count
        let mut forged = Vec::new();
        forged.extend_from_slice(b"HGMP");
        forged.push(1);
        forged.extend_from_slice(&100u64.to_le_bytes());
        forged.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Mp4StreamingPlan::from_compact_bytes(&forged).is_err());
    }

    #[test]
    fn plan_read_eof_and_zero_len_edge_cases() {
        let plan = Mp4StreamingPlan {
            virtual_size: 10,
            segments: vec![VirtualSegment::Inline {
                virtual_start: 0,
                bytes: vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            }],
            samples: Vec::new(),
        };

        assert_eq!(
            plan.plan_read(10, 16, 1024).unwrap(),
            ReadPlan::Immediate {
                bytes: Vec::new(),
                eof: true,
            }
        );
        assert_eq!(
            plan.plan_read(99, 16, 1024).unwrap(),
            ReadPlan::Immediate {
                bytes: Vec::new(),
                eof: true,
            }
        );
        assert_eq!(
            plan.plan_read(0, 0, 1024).unwrap(),
            ReadPlan::Immediate {
                bytes: Vec::new(),
                eof: false,
            }
        );
        assert!(plan.plan_read(0, 5, 0).is_err());

        // Adjacent non-contiguous Remote segments split cleanly into two FetchRemote steps.
        let non_contig = Mp4StreamingPlan {
            virtual_size: 40,
            segments: vec![
                VirtualSegment::Remote {
                    virtual_start: 0,
                    remote_offset: 100,
                    size: 20,
                },
                VirtualSegment::Remote {
                    virtual_start: 20,
                    remote_offset: 500,
                    size: 20,
                },
            ],
            samples: Vec::new(),
        };
        assert_eq!(
            non_contig.plan_read(0, 40, 1024).unwrap(),
            ReadPlan::FetchRemote {
                remote_start: 100,
                remote_end_inclusive: 119,
                prefix_inline: Vec::new(),
                suffix_inline: Vec::new(),
                eof: false,
            }
        );
        assert_eq!(
            non_contig.plan_read(20, 20, 1024).unwrap(),
            ReadPlan::FetchRemote {
                remote_start: 500,
                remote_end_inclusive: 519,
                prefix_inline: Vec::new(),
                suffix_inline: Vec::new(),
                eof: true,
            }
        );
    }

    #[test]
    fn moov_probe_large_tail_moov_and_tiny_chunk_feeding() {
        let ftyp = make_ftyp();
        let mdat = make_box(b"mdat", &vec![0x77u8; 80_000]);
        let stsd = make_video_stsd(b"hvc1", &[make_box(b"hvcC", &[1, 2, 3, 4])]);
        let stsz = make_stsz(&[80_000]);
        let stsc = make_stsc(&[(1, 1, 1)]);
        let stco = make_stco(&[(ftyp.len() + 8) as u32]);
        let base_moov = wrap_stbl_in_moov(&[stsd, stsz, stsc, stco]);
        let big_pad = make_box(b"udta", &vec![0xCDu8; 70_000]);
        let mut big_moov_body = base_moov[8..].to_vec();
        big_moov_body.extend_from_slice(&big_pad);
        let big_moov = make_box(b"moov", &big_moov_body);
        assert!(big_moov.len() > 65_536);

        let file = [ftyp.clone(), mdat, big_moov.clone()].concat();
        let ProbeResult {
            boxes,
            moov_box,
            moov_bytes,
            ftyp_bytes,
            requests: reqs,
        } = run_probe(&file, Some(65_536));
        assert_eq!(reqs, 3, "large tail moov (>64 KiB) should finish in 3 GETs");
        assert_eq!(boxes.len(), 3);
        assert_eq!(moov_box.size, big_moov.len() as u64);
        assert_eq!(moov_bytes, big_moov);
        assert_eq!(ftyp_bytes, Some((0, ftyp)));

        // Also test feeding a 64-bit largesize box 5 bytes at a time!
        let mdat64 = make_box_64(b"mdat", &[0x22u8; 20]);
        let small_moov = make_box(b"moov", &[0x33u8; 16]);
        let tiny_file = [mdat64, small_moov.clone()].concat();
        let mut probe = MoovProbe::new(tiny_file.len() as u64);
        let mut step = probe.feed_chunk(0, &[]).expect("init");
        loop {
            match step {
                ProbeStep::NeedRange { start, .. } => {
                    let end = (start as usize + 5).min(tiny_file.len());
                    step = probe
                        .feed_chunk(start, &tiny_file[start as usize..end])
                        .expect("5-byte feed");
                }
                ProbeStep::Ready {
                    boxes, moov_bytes, ..
                } => {
                    assert_eq!(boxes.len(), 2);
                    assert_eq!(boxes[0].header_size, 16);
                    assert_eq!(moov_bytes, small_moov);
                    break;
                }
            }
        }
    }

    #[test]
    fn plan_read_prefix_and_suffix_inline_in_single_fetch_remote() {
        // Case 1 with inline_ftyp: Inline(ftyp 0..28) + Remote(free 28..60) + Inline(moov 60..522) + Remote(mdat 522..870)
        let cases = load_golden_mp4_cases();
        let case1 = &cases[1];
        let encrypted = decode_hex(&case1.encrypted_mp4_hex);
        let ProbeResult {
            boxes,
            moov_bytes,
            ftyp_bytes,
            ..
        } = run_probe(&encrypted, Some(65_536));
        let (ftyp_off, ftyp_data) = ftyp_bytes.unwrap();
        let plan = build_streaming_plan(
            case1.encrypted_mp4_size,
            &boxes,
            &moov_bytes,
            Some((ftyp_off, &ftyp_data)),
        )
        .unwrap();

        let rp = plan.plan_read(0, 80, 512 * 1024).unwrap();
        match rp {
            ReadPlan::FetchRemote {
                remote_start,
                remote_end_inclusive,
                prefix_inline,
                suffix_inline,
                eof,
            } => {
                assert_eq!(remote_start, 28);
                assert_eq!(remote_end_inclusive, 59);
                assert_eq!(prefix_inline.len(), 28);
                assert_eq!(suffix_inline.len(), 20);
                assert!(!eof);
            }
            other => panic!("expected FetchRemote with prefix+suffix inline, got {other:?}"),
        }
    }

    #[test]
    fn compact_bytes_stays_well_under_1mib_for_realistic_episode() {
        let samples: Vec<EncryptedSample> = (0..10_000u64)
            .map(|i| EncryptedSample {
                remote_offset: 65_536 + i * 500,
                size: 500,
                iv: i.to_be_bytes(),
            })
            .collect();
        let plan = Mp4StreamingPlan {
            virtual_size: 5_065_536,
            segments: vec![
                VirtualSegment::Inline {
                    virtual_start: 0,
                    bytes: vec![0xAB; 28],
                },
                VirtualSegment::Inline {
                    virtual_start: 28,
                    bytes: vec![0xCD; 60_000],
                },
                VirtualSegment::Remote {
                    virtual_start: 60_028,
                    remote_offset: 65_536,
                    size: 5_005_508,
                },
            ],
            samples,
        };

        let compact = plan.to_compact_bytes();
        assert!(
            compact.len() < 300 * 1024,
            "compact binary plan for 10k-sample episode should be < 300 KiB, got {} bytes",
            compact.len()
        );
        let decoded = Mp4StreamingPlan::from_compact_bytes(&compact).expect("roundtrip 10k plan");
        assert_eq!(decoded, plan);
    }
}
