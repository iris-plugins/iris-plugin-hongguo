//! Pure-Rust MP4 ISO-BMFF box parser, incremental `moov` probe, and `moov` rewriter.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::cenc::EncryptedSample;

/// Maximum box nesting depth allowed when parsing container trees.
pub const MAX_BOX_DEPTH: usize = 32;
/// Maximum number of top-level MP4 boxes scanned by [`MoovProbe`] or accepted in plans.
pub const MAX_TOP_LEVEL_BOXES: usize = 128;
/// Maximum allowed `moov` box size (4 MiB).
pub const MAX_MOOV_SIZE: usize = 4 * 1024 * 1024;
/// Maximum `ftyp` box size captured inline from the initial probe prefix (64 KiB).
pub const MAX_INLINE_FTYP_SIZE: u64 = 64 * 1024;
/// Maximum total samples across all tracks in a streaming plan.
pub const MAX_SAMPLE_COUNT: usize = 100_000;
/// Initial prefix window size requested when starting a probe at byte 0 (64 KiB).
const INITIAL_PROBE_WINDOW: u64 = 64 * 1024;

/// Summary of a top-level ISO-BMFF box discovered during probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopLevelBox {
    pub box_type: [u8; 4],
    pub offset: u64,
    pub size: u64,
    pub header_size: u8,
}

/// Output of each [`MoovProbe::feed_chunk`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStep {
    /// Additional remote byte range required to continue scanning top-level boxes or `moov`.
    NeedRange { start: u64, end_inclusive: u64 },
    /// All top-level boxes and the complete `moov` payload have been gathered.
    Ready {
        boxes: Vec<TopLevelBox>,
        moov_box: TopLevelBox,
        moov_bytes: Vec<u8>,
        ftyp_bytes: Option<(u64, Vec<u8>)>,
    },
}

/// Incremental state machine that scans top-level MP4 boxes and fetches `moov`
/// (whether front-loaded or tail-loaded) via bounded HTTP Range requests.
#[derive(Debug, Clone)]
pub struct MoovProbe {
    total_size: u64,
    boxes: Vec<TopLevelBox>,
    scan_offset: u64,
    header_buf: [u8; 16],
    header_len: usize,
    moov_box: Option<TopLevelBox>,
    moov_bytes: Vec<u8>,
    ftyp_bytes: Option<(u64, Vec<u8>)>,
    completed: bool,
}

impl MoovProbe {
    /// Creates a new incremental probe for a remote MP4 file of `total_size` bytes.
    pub fn new(total_size: u64) -> Self {
        Self {
            total_size,
            boxes: Vec::new(),
            scan_offset: 0,
            header_buf: [0u8; 16],
            header_len: 0,
            moov_box: None,
            moov_bytes: Vec::new(),
            ftyp_bytes: None,
            completed: false,
        }
    }

    /// Feeds a fetched byte chunk covering `[offset, offset + bytes.len())`.
    ///
    /// Passing an empty slice (`&[]`) queries the next required [`ProbeStep::NeedRange`].
    pub fn feed_chunk(&mut self, offset: u64, bytes: &[u8]) -> Result<ProbeStep, String> {
        if self.completed {
            return Err("MoovProbe has already completed".into());
        }
        if self.total_size < 8 {
            return Err("MP4 file smaller than minimum 8-byte box header".into());
        }

        let chunk_end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| "Chunk offset overflow".to_string())?;
        if chunk_end > self.total_size {
            return Err("Fed chunk exceeds MP4 total size".into());
        }

        let slice_from_chunk = |start: u64, max_needed: usize| -> Option<&[u8]> {
            if max_needed == 0 || start < offset || start >= chunk_end {
                return None;
            }
            let rel = usize::try_from(start - offset).ok()?;
            let avail = usize::try_from(chunk_end - start).ok()?;
            let take = avail.min(max_needed);
            bytes.get(rel..rel + take)
        };

        let mut progressed = false;

        loop {
            // Step 1: Finish accumulating the `moov` box bytes if we already discovered `moov`.
            if let Some(moov) = self.moov_box.as_ref() {
                let have = self.moov_bytes.len() as u64;
                if have < moov.size {
                    let need_start = moov
                        .offset
                        .checked_add(have)
                        .ok_or_else(|| "moov offset overflow".to_string())?;
                    let remaining = usize::try_from(moov.size - have)
                        .map_err(|_| "moov remaining size overflow".to_string())?;
                    if let Some(avail) = slice_from_chunk(need_start, remaining) {
                        self.moov_bytes.extend_from_slice(avail);
                        progressed = true;
                    }
                    let new_have = self.moov_bytes.len() as u64;
                    if new_have < moov.size {
                        if !bytes.is_empty() && !progressed {
                            return Err(format!(
                                "Fed chunk [{offset}..{chunk_end}) does not cover needed moov offset {need_start}"
                            ));
                        }
                        let next_start = moov.offset + new_have;
                        let moov_end = moov.offset + moov.size;
                        // When another top-level box follows `moov` (typically `mdat`), include
                        // up to 16 bytes of lookahead if the combined fetch stays within 4 MiB.
                        let end_inclusive = if moov_end < self.total_size
                            && moov_end.saturating_add(16).saturating_sub(next_start)
                                <= MAX_MOOV_SIZE as u64
                        {
                            moov_end.saturating_add(15).min(self.total_size - 1)
                        } else {
                            moov_end - 1
                        };
                        return Ok(ProbeStep::NeedRange {
                            start: next_start,
                            end_inclusive,
                        });
                    }
                }
            }

            // Step 2: Scan the next top-level box header at `self.scan_offset`.
            if self.scan_offset < self.total_size {
                if self.boxes.len() >= MAX_TOP_LEVEL_BOXES {
                    return Err("Too many top-level MP4 boxes (exceeds 128)".into());
                }
                let rem = self.total_size - self.scan_offset;
                if rem < 8 {
                    return Err("Truncated top-level MP4 box header".into());
                }

                // Gather the initial 8-byte header.
                if self.header_len < 8 {
                    let need_start = self.scan_offset + self.header_len as u64;
                    if let Some(avail) = slice_from_chunk(need_start, 8 - self.header_len) {
                        self.header_buf[self.header_len..self.header_len + avail.len()]
                            .copy_from_slice(avail);
                        self.header_len += avail.len();
                        progressed = true;
                    }
                    if self.header_len < 8 {
                        if !bytes.is_empty() && !progressed {
                            return Err(format!(
                                "Fed chunk [{offset}..{chunk_end}) does not cover box header offset {need_start}"
                            ));
                        }
                        return Ok(self.need_header_range());
                    }
                }

                let size32 = u32::from_be_bytes([
                    self.header_buf[0],
                    self.header_buf[1],
                    self.header_buf[2],
                    self.header_buf[3],
                ]);
                let needed_hdr = if size32 == 1 { 16usize } else { 8usize };

                // Gather the extended 64-bit `largesize` field if `size32 == 1`.
                if needed_hdr == 16 {
                    if rem < 16 {
                        return Err("Truncated 64-bit MP4 box header".into());
                    }
                    if self.header_len < 16 {
                        let need_start = self.scan_offset + self.header_len as u64;
                        if let Some(avail) = slice_from_chunk(need_start, 16 - self.header_len) {
                            self.header_buf[self.header_len..self.header_len + avail.len()]
                                .copy_from_slice(avail);
                            self.header_len += avail.len();
                            progressed = true;
                        }
                        if self.header_len < 16 {
                            if !bytes.is_empty() && !progressed {
                                return Err(format!(
                                    "Fed chunk [{offset}..{chunk_end}) does not cover 64-bit box header offset {need_start}"
                                ));
                            }
                            return Ok(self.need_header_range());
                        }
                    }
                }

                let box_type = [
                    self.header_buf[4],
                    self.header_buf[5],
                    self.header_buf[6],
                    self.header_buf[7],
                ];
                let size = if size32 == 1 {
                    u64::from_be_bytes([
                        self.header_buf[8],
                        self.header_buf[9],
                        self.header_buf[10],
                        self.header_buf[11],
                        self.header_buf[12],
                        self.header_buf[13],
                        self.header_buf[14],
                        self.header_buf[15],
                    ])
                } else if size32 == 0 {
                    rem
                } else {
                    u64::from(size32)
                };

                if size < needed_hdr as u64 {
                    return Err("Invalid top-level MP4 box size smaller than header".into());
                }
                let box_end = self
                    .scan_offset
                    .checked_add(size)
                    .ok_or_else(|| "Top-level MP4 box offset overflow".to_string())?;
                if box_end > self.total_size {
                    return Err("Top-level MP4 box exceeds total file size".into());
                }
                if &box_type == b"moof" {
                    return Err("Fragmented MP4 (moof) is not supported".into());
                }

                let top_box = TopLevelBox {
                    box_type,
                    offset: self.scan_offset,
                    size,
                    header_size: needed_hdr as u8,
                };

                if &box_type == b"ftyp"
                    && self.ftyp_bytes.is_none()
                    && size <= MAX_INLINE_FTYP_SIZE
                    && offset <= top_box.offset
                    && box_end <= chunk_end
                    && let (Ok(rel), Ok(len)) = (
                        usize::try_from(top_box.offset - offset),
                        usize::try_from(size),
                    )
                    && let Some(slice) = bytes.get(rel..rel + len)
                {
                    self.ftyp_bytes = Some((top_box.offset, slice.to_vec()));
                }

                if &box_type == b"moov" {
                    if self.moov_box.is_some() {
                        return Err("Duplicate moov box in MP4".into());
                    }
                    if size > MAX_MOOV_SIZE as u64 {
                        return Err("MP4 moov box exceeds 4 MiB limit".into());
                    }
                    let moov_len = usize::try_from(size)
                        .map_err(|_| "MP4 moov box size overflows usize".to_string())?;
                    self.moov_bytes = Vec::with_capacity(moov_len);
                    self.moov_bytes
                        .extend_from_slice(&self.header_buf[..needed_hdr]);
                    self.moov_box = Some(top_box.clone());
                }

                self.boxes.push(top_box);
                self.header_len = 0;
                self.scan_offset = box_end;
                progressed = true;
                continue;
            }

            // Step 3: All top-level boxes scanned and `moov` (if present) fully buffered.
            let moov_box = self
                .moov_box
                .take()
                .ok_or_else(|| "MP4 metadata (moov) is missing".to_string())?;
            let moov_bytes = std::mem::take(&mut self.moov_bytes);
            if moov_bytes.len() as u64 != moov_box.size {
                return Err("Incomplete moov box payload".into());
            }
            let boxes = std::mem::take(&mut self.boxes);
            let ftyp_bytes = self.ftyp_bytes.take();
            self.completed = true;
            return Ok(ProbeStep::Ready {
                boxes,
                moov_box,
                moov_bytes,
                ftyp_bytes,
            });
        }
    }

    fn need_header_range(&self) -> ProbeStep {
        let start = self.scan_offset + self.header_len as u64;
        let rem_from_scan = self.total_size - self.scan_offset;
        let end_inclusive = if self.scan_offset == 0 && self.header_len == 0 {
            (INITIAL_PROBE_WINDOW - 1).min(self.total_size - 1)
        } else if rem_from_scan <= INITIAL_PROBE_WINDOW && self.moov_box.is_none() {
            self.total_size - 1
        } else {
            self.scan_offset.saturating_add(15).min(self.total_size - 1)
        };
        ProbeStep::NeedRange {
            start,
            end_inclusive,
        }
    }
}

/// Parsed in-memory MP4 box node (offsets relative to the parsed slice).
#[derive(Debug, Clone)]
pub(crate) struct ParsedBox {
    pub box_type: [u8; 4],
    pub offset: usize,
    pub size: usize,
    pub header_size: u8,
    pub children: Option<Vec<ParsedBox>>,
}

pub(crate) fn read_u16_be(data: &[u8], off: usize) -> Result<u16, String> {
    let slice = data
        .get(off..off + 2)
        .ok_or_else(|| "Unexpected EOF reading u16".to_string())?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

pub(crate) fn read_u32_be(data: &[u8], off: usize) -> Result<u32, String> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| "Unexpected EOF reading u32".to_string())?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn read_u64_be(data: &[u8], off: usize) -> Result<u64, String> {
    let slice = data
        .get(off..off + 8)
        .ok_or_else(|| "Unexpected EOF reading u64".to_string())?;
    Ok(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn is_container_box(box_type: &[u8; 4]) -> bool {
    matches!(
        box_type,
        b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" | b"udta"
    )
}

fn is_pruned_cenc_box(box_type: &[u8; 4]) -> bool {
    matches!(box_type, b"senc" | b"saio" | b"saiz" | b"sgpd" | b"sbgp")
}

/// Parses a contiguous sequence of ISO-BMFF boxes within `data[start..end]`.
pub(crate) fn parse_boxes(
    data: &[u8],
    start: usize,
    end: usize,
    depth: usize,
) -> Result<Vec<ParsedBox>, String> {
    if depth > MAX_BOX_DEPTH {
        return Err("MP4 box nesting exceeds limit".into());
    }
    if start > end || end > data.len() {
        return Err("Invalid MP4 box slice bounds".into());
    }
    let mut boxes = Vec::new();
    let mut off = start;
    while off + 8 <= end {
        let size32 = read_u32_be(data, off)?;
        let box_type = [data[off + 4], data[off + 5], data[off + 6], data[off + 7]];
        let (size, hdr): (usize, usize) = if size32 == 1 {
            if off + 16 > end {
                return Err("Truncated 64-bit MP4 box header".into());
            }
            let size64 = read_u64_be(data, off + 8)?;
            let size = usize::try_from(size64)
                .map_err(|_| "MP4 64-bit box size overflows usize".to_string())?;
            (size, 16)
        } else if size32 == 0 {
            (end - off, 8)
        } else {
            (size32 as usize, 8)
        };

        if size < hdr {
            return Err("Invalid MP4 box size smaller than header".into());
        }
        let box_end = off
            .checked_add(size)
            .ok_or_else(|| "MP4 box end offset overflow".to_string())?;
        if box_end > end {
            return Err("Invalid MP4 box size exceeds parent bounds".into());
        }

        let children = if is_container_box(&box_type) {
            Some(parse_boxes(data, off + hdr, box_end, depth + 1)?)
        } else {
            None
        };
        boxes.push(ParsedBox {
            box_type,
            offset: off,
            size,
            header_size: hdr as u8,
            children,
        });
        off = box_end;
    }

    if off != end {
        return Err("Truncated trailing bytes in MP4 box container".into());
    }
    Ok(boxes)
}

fn collect_boxes_postorder<'a>(boxes: &'a [ParsedBox], out: &mut Vec<&'a ParsedBox>) {
    for b in boxes {
        if let Some(children) = b.children.as_deref() {
            collect_boxes_postorder(children, out);
        }
        out.push(b);
    }
}

fn collect_descendants_preorder<'a>(root: &'a ParsedBox, out: &mut Vec<&'a ParsedBox>) {
    if let Some(children) = root.children.as_deref() {
        for child in children {
            out.push(child);
            collect_descendants_preorder(child, out);
        }
    }
}

fn find_child<'a>(children: &'a [ParsedBox], box_type: &[u8; 4]) -> Option<&'a ParsedBox> {
    children.iter().find(|b| &b.box_type == box_type)
}

/// Extracts sorted encrypted sample metadata from all `stbl` tracks inside `moov`.
pub(crate) fn extract_track_samples(
    moov_bytes: &[u8],
    local_boxes: &[ParsedBox],
    total_remote_size: u64,
) -> Result<Vec<EncryptedSample>, String> {
    if local_boxes.iter().any(|b| &b.box_type == b"moof") {
        return Err("Fragmented MP4 is not supported".into());
    }

    let mut all_nodes = Vec::new();
    collect_boxes_postorder(local_boxes, &mut all_nodes);

    let mut sample_budget: usize = 0;
    let mut encrypted_samples = Vec::new();

    for node in all_nodes {
        if &node.box_type != b"stbl" {
            continue;
        }
        let children = node.children.as_deref().unwrap_or(&[]);
        let stsz = find_child(children, b"stsz");
        let stco = find_child(children, b"stco").or_else(|| find_child(children, b"co64"));
        let stsc = find_child(children, b"stsc");
        let senc = find_child(children, b"senc");
        let stsd = find_child(children, b"stsd");

        let mut track_encrypted = false;
        if let Some(stsd_box) = stsd {
            let hdr = stsd_box.header_size as usize;
            let stsd_end = stsd_box.offset + stsd_box.size;
            if stsd_box.offset + hdr + 8 > stsd_end {
                return Err("Truncated stsd box".into());
            }
            let count = read_u32_be(moov_bytes, stsd_box.offset + hdr + 4)? as usize;
            let mut cursor = stsd_box.offset + hdr + 8;
            if count > (stsd_end - cursor) / 8 {
                return Err("Invalid stsd sample description count".into());
            }
            for _ in 0..count {
                if cursor + 8 > stsd_end {
                    return Err("Truncated MP4 sample description".into());
                }
                let entry_size = read_u32_be(moov_bytes, cursor)? as usize;
                let entry_end = cursor
                    .checked_add(entry_size)
                    .ok_or_else(|| "Sample description size overflow".to_string())?;
                if entry_size < 8 || entry_end > stsd_end {
                    return Err("Invalid MP4 sample description size".into());
                }
                let entry_type = &moov_bytes[cursor + 4..cursor + 8];
                if entry_type == b"encv" || entry_type == b"enca" {
                    track_encrypted = true;
                }
                cursor = entry_end;
            }
        }

        if track_encrypted && (stsz.is_none() || stco.is_none() || stsc.is_none() || senc.is_none())
        {
            return Err("Unsupported encrypted MP4 track layout".into());
        }
        let (Some(stsz_box), Some(stco_box), Some(stsc_box)) = (stsz, stco, stsc) else {
            continue;
        };

        // Parse `stsz` (sample sizes).
        let stsz_hdr = stsz_box.header_size as usize;
        if stsz_hdr + 12 > stsz_box.size {
            return Err("Truncated stsz box".into());
        }
        let constant_size = read_u32_be(moov_bytes, stsz_box.offset + stsz_hdr + 4)?;
        let sample_count = read_u32_be(moov_bytes, stsz_box.offset + stsz_hdr + 8)? as usize;
        sample_budget = sample_budget
            .checked_add(sample_count)
            .ok_or_else(|| "MP4 sample count overflow".to_string())?;
        if sample_budget > MAX_SAMPLE_COUNT {
            return Err("MP4 sample count exceeds budget (100000)".into());
        }

        let sizes = if constant_size == 0 {
            let needed = sample_count
                .checked_mul(4)
                .and_then(|n| n.checked_add(stsz_hdr + 12))
                .ok_or_else(|| "stsz table size overflow".to_string())?;
            if needed > stsz_box.size {
                return Err("Invalid MP4 sample sizes table".into());
            }
            let mut out = Vec::with_capacity(sample_count);
            for i in 0..sample_count {
                out.push(read_u32_be(
                    moov_bytes,
                    stsz_box.offset + stsz_hdr + 12 + i * 4,
                )?);
            }
            out
        } else {
            vec![constant_size; sample_count]
        };

        // Parse `stco` or `co64` (chunk offsets).
        let stco_hdr = stco_box.header_size as usize;
        if stco_hdr + 8 > stco_box.size {
            return Err("Truncated stco/co64 box".into());
        }
        let chunk_count = read_u32_be(moov_bytes, stco_box.offset + stco_hdr + 4)? as usize;
        let chunk_stride: usize = if &stco_box.box_type == b"co64" { 8 } else { 4 };
        let needed_stco = chunk_count
            .checked_mul(chunk_stride)
            .and_then(|n| n.checked_add(stco_hdr + 8))
            .ok_or_else(|| "Chunk offset table size overflow".to_string())?;
        if needed_stco > stco_box.size {
            return Err("Invalid MP4 chunk offset table".into());
        }
        let mut chunk_offsets = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            let pos = stco_box.offset + stco_hdr + 8 + i * chunk_stride;
            let off = if chunk_stride == 8 {
                read_u64_be(moov_bytes, pos)?
            } else {
                u64::from(read_u32_be(moov_bytes, pos)?)
            };
            chunk_offsets.push(off);
        }

        // Parse `stsc` (sample-to-chunk table).
        let stsc_hdr = stsc_box.header_size as usize;
        if stsc_hdr + 8 > stsc_box.size {
            return Err("Truncated stsc box".into());
        }
        let stsc_count = read_u32_be(moov_bytes, stsc_box.offset + stsc_hdr + 4)? as usize;
        let needed_stsc = stsc_count
            .checked_mul(12)
            .and_then(|n| n.checked_add(stsc_hdr + 8))
            .ok_or_else(|| "stsc table size overflow".to_string())?;
        if needed_stsc > stsc_box.size {
            return Err("Invalid MP4 sample-to-chunk table".into());
        }
        let mut stsc_entries = Vec::with_capacity(stsc_count);
        for i in 0..stsc_count {
            let base = stsc_box.offset + stsc_hdr + 8 + i * 12;
            let first_chunk = read_u32_be(moov_bytes, base)?;
            let samples_per_chunk = read_u32_be(moov_bytes, base + 4)?;
            stsc_entries.push((first_chunk, samples_per_chunk));
        }

        // Parse `senc` (full-sample 8-byte IV CENC table).
        let mut ivs: Vec<[u8; 8]> = Vec::new();
        if let Some(senc_box) = senc {
            let senc_hdr = senc_box.header_size as usize;
            if senc_hdr + 8 > senc_box.size {
                return Err("Truncated senc box".into());
            }
            let ver_flags = read_u32_be(moov_bytes, senc_box.offset + senc_hdr)?;
            let senc_count = read_u32_be(moov_bytes, senc_box.offset + senc_hdr + 4)? as usize;
            let expected_senc_size = senc_count
                .checked_mul(8)
                .and_then(|n| n.checked_add(senc_hdr + 8))
                .ok_or_else(|| "senc size overflow".to_string())?;
            if ver_flags != 0 || senc_count != sample_count || senc_box.size != expected_senc_size {
                return Err(
                    "Unsupported CENC encryption layout (requires full samples and 8-byte IVs)"
                        .into(),
                );
            }
            ivs.reserve(senc_count);
            for i in 0..senc_count {
                let pos = senc_box.offset + senc_hdr + 8 + i * 8;
                let slice = moov_bytes
                    .get(pos..pos + 8)
                    .ok_or_else(|| "Truncated senc IV entry".to_string())?;
                let mut iv = [0u8; 8];
                iv.copy_from_slice(slice);
                ivs.push(iv);
            }
        }

        if senc.is_none()
            && children
                .iter()
                .any(|c| &c.box_type == b"saio" || &c.box_type == b"saiz")
        {
            return Err("Unsupported external CENC auxiliary data".into());
        }

        if sample_count > 0 && (stsc_entries.is_empty() || stsc_entries[0].0 != 1) {
            return Err("Invalid first MP4 chunk in stsc".into());
        }
        for (i, &(first_chunk, samples_per_chunk)) in stsc_entries.iter().enumerate() {
            if first_chunk < 1
                || (first_chunk as usize) > chunk_count
                || samples_per_chunk < 1
                || (samples_per_chunk as usize) > sample_count
                || (i > 0 && first_chunk <= stsc_entries[i - 1].0)
            {
                return Err("Invalid MP4 chunk mapping in stsc".into());
            }
        }

        // Expand chunk offsets into per-sample remote offsets.
        let mut sample_offsets = Vec::with_capacity(sample_count);
        let mut si = 0usize;
        if sample_count > 0 {
            for (i, &(first_chunk, samples_per_chunk)) in stsc_entries.iter().enumerate() {
                let start_ci = (first_chunk - 1) as usize;
                let end_ci = if i + 1 < stsc_entries.len() {
                    (stsc_entries[i + 1].0 - 1) as usize
                } else {
                    chunk_count
                };
                for &chunk_off in &chunk_offsets[start_ci..end_ci] {
                    let mut off = chunk_off;
                    for _ in 0..samples_per_chunk {
                        if si >= sample_count {
                            break;
                        }
                        sample_offsets.push(off);
                        off = off
                            .checked_add(u64::from(sizes[si]))
                            .ok_or_else(|| "MP4 sample offset overflow".to_string())?;
                        si += 1;
                    }
                }
            }
        }
        if si != sample_count {
            return Err("MP4 sample-to-chunk count mismatch".into());
        }

        for (idx, iv) in ivs.into_iter().enumerate() {
            let remote_offset = sample_offsets[idx];
            let size = sizes[idx];
            let sample_end = remote_offset
                .checked_add(u64::from(size))
                .ok_or_else(|| "Encrypted MP4 sample offset overflow".to_string())?;
            if sample_end > total_remote_size {
                return Err("Encrypted MP4 sample exceeds file bounds".into());
            }
            encrypted_samples.push(EncryptedSample {
                remote_offset,
                size,
                iv,
            });
        }
    }

    if encrypted_samples.len() > MAX_SAMPLE_COUNT {
        return Err("MP4 sample count exceeds streaming budget (100000)".into());
    }

    encrypted_samples.sort_by_key(|s| (s.remote_offset, s.size));

    Ok(encrypted_samples)
}

fn prune_box(node: &ParsedBox) -> ParsedBox {
    let children = node.children.as_ref().map(|kids| {
        kids.iter()
            .filter(|c| !is_pruned_cenc_box(&c.box_type))
            .map(prune_box)
            .collect()
    });
    ParsedBox {
        box_type: node.box_type,
        offset: node.offset,
        size: node.size,
        header_size: node.header_size,
        children,
    }
}

fn find_frma_codec(data: &[u8], children: &[ParsedBox]) -> Result<Option<[u8; 4]>, String> {
    let Some(sinf) = find_child(children, b"sinf") else {
        return Ok(None);
    };
    let sinf_children = parse_boxes(
        data,
        sinf.offset + sinf.header_size as usize,
        sinf.offset + sinf.size,
        0,
    )?;
    let Some(frma) = find_child(&sinf_children, b"frma") else {
        return Ok(None);
    };
    let payload_off = frma.offset + frma.header_size as usize;
    if frma.size != frma.header_size as usize + 4 {
        return Ok(None);
    }
    let raw = data
        .get(payload_off..payload_off + 4)
        .ok_or_else(|| "Truncated frma box".to_string())?;
    Ok(Some([raw[0], raw[1], raw[2], raw[3]]))
}

fn rewrite_stsd(data: &[u8], stsd: &ParsedBox) -> Result<Vec<u8>, String> {
    let hdr = stsd.header_size as usize;
    let stsd_end = stsd.offset + stsd.size;
    let content = stsd.offset + hdr;
    if content + 8 > stsd_end {
        return Err("Truncated stsd box".into());
    }
    let count = read_u32_be(data, content + 4)? as usize;
    let mut p = content + 8;
    if count > (stsd_end - p) / 8 {
        return Err("Invalid stsd entry count".into());
    }

    let mut entries: Vec<Vec<u8>> = Vec::with_capacity(count);
    for _ in 0..count {
        if p + 8 > stsd_end {
            return Err("Truncated stsd sample entry".into());
        }
        let esize = read_u32_be(data, p)? as usize;
        let entry_end = p
            .checked_add(esize)
            .ok_or_else(|| "stsd sample entry size overflow".to_string())?;
        if esize < 8 || entry_end > stsd_end {
            return Err("Invalid stsd sample entry size".into());
        }
        let etyp = &data[p + 4..p + 8];
        if etyp == b"encv" || etyp == b"enca" {
            let entry_hdr_size: usize = if etyp == b"encv" { 78 } else { 28 };
            let children_start = p + 8 + entry_hdr_size;
            if children_start > entry_end {
                return Err("Truncated encrypted sample entry header".into());
            }
            let children = parse_boxes(data, children_start, entry_end, 0)?;
            let new_type: [u8; 4] = if etyp == b"enca" {
                if read_u16_be(data, p + 16)? != 0 {
                    return Err("Unsupported audio sample entry version".into());
                }
                let codec = find_frma_codec(data, &children)?
                    .ok_or_else(|| "Unsupported protected audio codec".to_string())?;
                if !matches!(&codec, b"mp4a" | b"ac-3" | b"ec-3" | b"Opus" | b"fLaC") {
                    return Err("Unsupported protected audio codec".into());
                }
                codec
            } else {
                let original = find_frma_codec(data, &children)?;
                let has_avc = children.iter().any(|c| &c.box_type == b"avcC");
                let has_hevc = children.iter().any(|c| &c.box_type == b"hvcC");
                let codec = original
                    .or(if has_avc && !has_hevc {
                        Some(*b"avc1")
                    } else if has_hevc && !has_avc {
                        Some(*b"hvc1")
                    } else {
                        None
                    })
                    .ok_or_else(|| {
                        "Unable to determine original codec for encrypted video track".to_string()
                    })?;
                let valid = match &codec {
                    b"avc1" | b"avc3" => has_avc && !has_hevc,
                    b"hvc1" | b"hev1" => has_hevc && !has_avc,
                    _ => false,
                };
                if !valid {
                    return Err(
                        "Encrypted video codec does not match avcC/hvcC configuration box".into(),
                    );
                }
                codec
            };

            let extra_len: usize = children
                .iter()
                .filter(|c| &c.box_type != b"sinf")
                .map(|c| c.size)
                .sum();
            let total_entry_len = 8 + entry_hdr_size + extra_len;
            let total_entry_u32 = u32::try_from(total_entry_len)
                .map_err(|_| "Rewritten sample entry overflows u32".to_string())?;
            let mut full_entry = Vec::with_capacity(total_entry_len);
            full_entry.extend_from_slice(&total_entry_u32.to_be_bytes());
            full_entry.extend_from_slice(&new_type);
            full_entry.extend_from_slice(&data[p + 8..p + 8 + entry_hdr_size]);
            for child in children.iter().filter(|c| &c.box_type != b"sinf") {
                full_entry.extend_from_slice(&data[child.offset..child.offset + child.size]);
            }
            entries.push(full_entry);
        } else {
            entries.push(data[p..entry_end].to_vec());
        }
        p = entry_end;
    }

    let entries_len: usize = entries.iter().map(Vec::len).sum();
    let total_stsd_len = 16 + entries_len;
    let total_stsd_u32 = u32::try_from(total_stsd_len)
        .map_err(|_| "Rewritten stsd box overflows u32".to_string())?;
    let entry_count_u32 =
        u32::try_from(entries.len()).map_err(|_| "stsd entry count overflows u32".to_string())?;

    let mut full_stsd = Vec::with_capacity(total_stsd_len);
    full_stsd.extend_from_slice(&total_stsd_u32.to_be_bytes());
    full_stsd.extend_from_slice(b"stsd");
    full_stsd.extend_from_slice(&data[content..content + 4]);
    full_stsd.extend_from_slice(&entry_count_u32.to_be_bytes());
    for entry in entries {
        full_stsd.extend_from_slice(&entry);
    }
    Ok(full_stsd)
}

fn serialize_box(
    data: &[u8],
    node: &ParsedBox,
    patches: &BTreeMap<usize, Vec<u8>>,
) -> Result<Vec<u8>, String> {
    let Some(children) = node.children.as_deref() else {
        if let Some(patched) = patches.get(&node.offset) {
            return Ok(patched.clone());
        }
        return Ok(data[node.offset..node.offset + node.size].to_vec());
    };

    let mut body = Vec::new();
    for child in children {
        let serialized = serialize_box(data, child, patches)?;
        body.extend_from_slice(&serialized);
    }

    let hdr = node.header_size as usize;
    let total = hdr
        .checked_add(body.len())
        .ok_or_else(|| "Serialized MP4 box size overflow".to_string())?;
    let mut out = Vec::with_capacity(total);
    if hdr == 8 {
        let size_u32 = u32::try_from(total)
            .map_err(|_| "Serialized 32-bit MP4 container box overflows u32".to_string())?;
        out.extend_from_slice(&size_u32.to_be_bytes());
        out.extend_from_slice(&node.box_type);
    } else {
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&node.box_type);
        out.extend_from_slice(&(total as u64).to_be_bytes());
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// Rebuilds `moov` by pruning CENC boxes (`senc`/`saio`/`saiz`/`sgpd`/`sbgp`),
/// rewriting `encv`/`enca` sample entries to clear codecs without `sinf`, and
/// relocating all `stco`/`co64` chunk offsets via `relocate(old_offset, rebuilt_moov_size)`.
pub(crate) fn rebuild_moov<F>(
    moov_bytes: &[u8],
    local_boxes: &[ParsedBox],
    relocate: F,
) -> Result<Vec<u8>, String>
where
    F: Fn(u64, u64) -> Result<u64, String>,
{
    let moov_node = local_boxes
        .iter()
        .find(|b| &b.box_type == b"moov")
        .ok_or_else(|| "No moov box in metadata".to_string())?;

    let tree = prune_box(moov_node);
    let mut descendants = Vec::new();
    collect_descendants_preorder(&tree, &mut descendants);

    let mut patches: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for node in &descendants {
        if &node.box_type == b"stsd" {
            let rewritten = rewrite_stsd(moov_bytes, node)?;
            patches.insert(node.offset, rewritten);
        }
    }

    // Pass 1: determine exact rebuilt `moov` byte length (relocating `stco`/`co64`
    // entries in-place preserves every box's length).
    let first_pass = serialize_box(moov_bytes, &tree, &patches)?;
    let rebuilt_moov_size = first_pass.len() as u64;

    // Pass 2: rewrite every `stco` and `co64` chunk offset for the reordered virtual layout.
    for node in &descendants {
        if &node.box_type != b"stco" && &node.box_type != b"co64" {
            continue;
        }
        let hdr = node.header_size as usize;
        if hdr + 8 > node.size {
            return Err("Truncated stco/co64 box".into());
        }
        let count = read_u32_be(moov_bytes, node.offset + hdr + 4)? as usize;
        let stride: usize = if &node.box_type == b"co64" { 8 } else { 4 };
        let needed = count
            .checked_mul(stride)
            .and_then(|n| n.checked_add(hdr + 8))
            .ok_or_else(|| "Chunk offset table size overflow".to_string())?;
        if needed > node.size {
            return Err("Invalid MP4 chunk table".into());
        }

        let mut patched = moov_bytes[node.offset..node.offset + node.size].to_vec();
        for i in 0..count {
            let pos = hdr + 8 + i * stride;
            let old_offset = if stride == 8 {
                read_u64_be(&patched, pos)?
            } else {
                u64::from(read_u32_be(&patched, pos)?)
            };
            let new_offset = relocate(old_offset, rebuilt_moov_size)?;
            if stride == 8 {
                patched[pos..pos + 8].copy_from_slice(&new_offset.to_be_bytes());
            } else {
                let new_u32 = u32::try_from(new_offset)
                    .map_err(|_| "Relocated chunk offset exceeds 32-bit stco range".to_string())?;
                patched[pos..pos + 4].copy_from_slice(&new_u32.to_be_bytes());
            }
        }
        patches.insert(node.offset, patched);
    }

    serialize_box(moov_bytes, &tree, &patches)
}
