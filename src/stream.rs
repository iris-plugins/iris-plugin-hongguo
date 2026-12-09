//! `StreamStore` random-access encrypted MP4 streaming state machine for Iris `v0.0.24`.
//!
//! Runs inside Iris's isolated `Role::Stream` Wasm instance (64 MiB memory limit,
//! unwrapped `HostEvent`s, zero `HostCommand` replies allowed). Fetches bounded
//! upstream HTTP byte ranges (<= 256 KiB), caches decrypted blocks in a bounded
//! LRU cache (<= 4 MiB), and replies via `host.reply_stream` / `host.fail_stream`.

use std::collections::{BTreeMap, VecDeque};

use iris_plugin_sdk::{
    api::v2::{
        CHUNK_LIMIT, ErrorCode, Generation, HostCommand, HostEvent, Id, Role,
        task::Task,
        task_result::{HttpResult, ReadResult},
    },
    client::{Host, completed},
    ops,
    serde_json::Value,
};
use serde::{Deserialize, Serialize};

use crate::mp4::{Mp4StreamingPlan, ReadPlan, TopLevelBox, VirtualSegment, build_streaming_plan};

/// Recommended maximum byte budget for `StreamBlobPayload::Ready` before `ControlStore`
/// falls back to `StreamBlobPayload::LazyProbe` (leaves comfortable headroom below 1 MiB).
pub const STREAM_CONTEXT_SOFT_LIMIT: usize = 950 * 1024;

/// Hard Iris protocol limit on `StreamContext.blob` (`CHUNK_LIMIT` = 1 MiB).
pub const STREAM_CONTEXT_HARD_LIMIT: usize = CHUNK_LIMIT;

/// Maximum upstream remote byte range per `Task::HttpStart` (`Range` GET) request.
pub const DEFAULT_REMOTE_CHUNK_BYTES: usize = 256 * 1024;

/// Maximum bytes read per `Task::HttpRead` call.
const HTTP_READ_CHUNK_BYTES: u32 = 256 * 1024;

/// Upstream HTTP timeout inside `StreamStore` (Iris caps StreamStore HTTP at 30_000 ms).
const STREAM_HTTP_TIMEOUT_MS: u32 = 25_000;

/// Maximum decrypted blocks held in the per-session LRU cache (16 × 256 KiB = 4 MiB).
const CACHE_MAX_BLOCKS: usize = 16;

/// Hard byte ceiling for the decrypted LRU cache (4 MiB, well inside 64 MiB StreamStore RAM).
const CACHE_MAX_BYTES: usize = CACHE_MAX_BLOCKS * DEFAULT_REMOTE_CHUNK_BYTES;

/// Maximum file end accepted when an upstream ignores `Range` and replies with `200 OK`
/// for a non-zero start offset (prevents OOM on large videos).
const MAX_FULL_200_SLICE_END: u64 = 2 * 1024 * 1024;

/// Maximum `moov` size accepted in `LazyProbe` mode (mirrors `mp4::box_io::MAX_MOOV_SIZE`).
const MAX_LAZY_MOOV_SIZE: u64 = 4 * 1024 * 1024;

const CONTEXT_MAGIC: [u8; 4] = *b"HGSX";
const CONTEXT_VERSION: u8 = 1;
const CONTEXT_KIND_READY: u8 = 0;
const CONTEXT_KIND_LAZY: u8 = 1;
const MAX_CONTEXT_META_BYTES: usize = 128 * 1024;

/// Payload transferred from `ControlStore` to `StreamStore` via `StreamContext.blob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamBlobPayload {
    /// Pre-built compact `Mp4StreamingPlan` (fast path used by 99.9% of episodes).
    Ready {
        url: String,
        fallback_urls: Vec<String>,
        headers: Vec<(String, String)>,
        key: Option<[u8; 16]>,
        /// Compact binary bytes produced by `Mp4StreamingPlan::to_compact_bytes()`.
        plan_bytes: Vec<u8>,
    },
    /// Fallback when a giant episode's compact plan exceeds [`STREAM_CONTEXT_SOFT_LIMIT`]:
    /// `StreamStore` fetches `moov` once on the first `StreamRead` and builds the plan.
    LazyProbe {
        url: String,
        fallback_urls: Vec<String>,
        headers: Vec<(String, String)>,
        key: Option<[u8; 16]>,
        total_remote_size: u64,
        expected_virtual_size: u64,
        boxes: Vec<TopLevelBox>,
        moov_offset: u64,
        moov_size: u64,
        inline_ftyp: Option<(u64, Vec<u8>)>,
    },
}

#[derive(Serialize, Deserialize)]
struct ReadyMeta {
    url: String,
    #[serde(default)]
    fallback_urls: Vec<String>,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    key: Option<[u8; 16]>,
}

#[derive(Serialize, Deserialize)]
struct LazyMeta {
    url: String,
    #[serde(default)]
    fallback_urls: Vec<String>,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    key: Option<[u8; 16]>,
    total_remote_size: u64,
    expected_virtual_size: u64,
    boxes: Vec<TopLevelBox>,
    moov_offset: u64,
    moov_size: u64,
    #[serde(default)]
    inline_ftyp_offset: Option<u64>,
}

/// Encodes a [`StreamBlobPayload`] into the compact `HGSX` v1 binary envelope
/// (JSON metadata + unescaped raw binary tail so `plan_bytes` suffers zero JSON expansion),
/// enforcing Iris's 1 MiB [`STREAM_CONTEXT_HARD_LIMIT`].
pub fn encode_stream_context(payload: &StreamBlobPayload) -> Result<Vec<u8>, String> {
    let (kind, meta_bytes, tail_bytes): (u8, Vec<u8>, &[u8]) = match payload {
        StreamBlobPayload::Ready {
            url,
            fallback_urls,
            headers,
            key,
            plan_bytes,
        } => {
            if url.trim().is_empty() {
                return Err("StreamBlobPayload::Ready requires a non-empty url".into());
            }
            if plan_bytes.is_empty() {
                return Err("StreamBlobPayload::Ready requires non-empty plan_bytes".into());
            }
            let meta = ReadyMeta {
                url: url.clone(),
                fallback_urls: fallback_urls.clone(),
                headers: headers.clone(),
                key: *key,
            };
            let meta_bytes =
                serde_json::to_vec(&meta).map_err(|e| format!("serialize ReadyMeta: {e}"))?;
            (CONTEXT_KIND_READY, meta_bytes, plan_bytes.as_slice())
        }
        StreamBlobPayload::LazyProbe {
            url,
            fallback_urls,
            headers,
            key,
            total_remote_size,
            expected_virtual_size,
            boxes,
            moov_offset,
            moov_size,
            inline_ftyp,
        } => {
            if url.trim().is_empty() {
                return Err("StreamBlobPayload::LazyProbe requires a non-empty url".into());
            }
            if *moov_size == 0 || *moov_size > MAX_LAZY_MOOV_SIZE {
                return Err("StreamBlobPayload::LazyProbe invalid moov_size".into());
            }
            let (ftyp_off, ftyp_tail) = match inline_ftyp {
                Some((off, data)) => (Some(*off), data.as_slice()),
                None => (None, &[][..]),
            };
            let meta = LazyMeta {
                url: url.clone(),
                fallback_urls: fallback_urls.clone(),
                headers: headers.clone(),
                key: *key,
                total_remote_size: *total_remote_size,
                expected_virtual_size: *expected_virtual_size,
                boxes: boxes.clone(),
                moov_offset: *moov_offset,
                moov_size: *moov_size,
                inline_ftyp_offset: ftyp_off,
            };
            let meta_bytes =
                serde_json::to_vec(&meta).map_err(|e| format!("serialize LazyMeta: {e}"))?;
            (CONTEXT_KIND_LAZY, meta_bytes, ftyp_tail)
        }
    };

    if meta_bytes.len() > MAX_CONTEXT_META_BYTES {
        return Err("StreamBlobPayload metadata exceeds limit".into());
    }
    let total_len = 10usize
        .checked_add(meta_bytes.len())
        .and_then(|n| n.checked_add(tail_bytes.len()))
        .ok_or_else(|| "StreamBlobPayload length overflow".to_string())?;
    if total_len > STREAM_CONTEXT_HARD_LIMIT {
        return Err(format!(
            "StreamBlobPayload ({total_len} bytes) exceeds Iris 1 MiB blob limit ({STREAM_CONTEXT_HARD_LIMIT})"
        ));
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CONTEXT_MAGIC);
    out.push(CONTEXT_VERSION);
    out.push(kind);
    let meta_len = u32::try_from(meta_bytes.len())
        .map_err(|_| "StreamBlobPayload metadata length overflow".to_string())?;
    out.extend_from_slice(&meta_len.to_le_bytes());
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(tail_bytes);
    Ok(out)
}

/// Decodes a [`StreamBlobPayload`] previously encoded with [`encode_stream_context`].
pub fn decode_stream_context(bytes: &[u8]) -> Result<StreamBlobPayload, String> {
    if bytes.len() > STREAM_CONTEXT_HARD_LIMIT {
        return Err("StreamBlobPayload exceeds 1 MiB limit".into());
    }
    if bytes.len() < 10 {
        return Err("StreamBlobPayload too short".into());
    }
    if bytes[0..4] != CONTEXT_MAGIC {
        return Err("Invalid StreamBlobPayload magic".into());
    }
    if bytes[4] != CONTEXT_VERSION {
        return Err(format!(
            "Unsupported StreamBlobPayload version: {}",
            bytes[4]
        ));
    }
    let kind = bytes[5];
    let meta_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if meta_len > MAX_CONTEXT_META_BYTES {
        return Err("StreamBlobPayload metadata exceeds limit".into());
    }
    let meta_end = 10usize
        .checked_add(meta_len)
        .ok_or_else(|| "StreamBlobPayload metadata offset overflow".to_string())?;
    if meta_end > bytes.len() {
        return Err("Truncated StreamBlobPayload metadata".into());
    }
    let meta_slice = &bytes[10..meta_end];
    let tail_slice = &bytes[meta_end..];

    match kind {
        CONTEXT_KIND_READY => {
            let meta: ReadyMeta = serde_json::from_slice(meta_slice)
                .map_err(|e| format!("invalid ReadyMeta JSON: {e}"))?;
            if meta.url.trim().is_empty() {
                return Err("StreamBlobPayload::Ready url is empty".into());
            }
            if tail_slice.is_empty() {
                return Err("StreamBlobPayload::Ready missing plan_bytes".into());
            }
            Ok(StreamBlobPayload::Ready {
                url: meta.url,
                fallback_urls: meta.fallback_urls,
                headers: meta.headers,
                key: meta.key,
                plan_bytes: tail_slice.to_vec(),
            })
        }
        CONTEXT_KIND_LAZY => {
            let meta: LazyMeta = serde_json::from_slice(meta_slice)
                .map_err(|e| format!("invalid LazyMeta JSON: {e}"))?;
            if meta.url.trim().is_empty() {
                return Err("StreamBlobPayload::LazyProbe url is empty".into());
            }
            if meta.moov_size == 0 || meta.moov_size > MAX_LAZY_MOOV_SIZE {
                return Err("StreamBlobPayload::LazyProbe invalid moov_size".into());
            }
            let inline_ftyp = match meta.inline_ftyp_offset {
                Some(off) => Some((off, tail_slice.to_vec())),
                None => {
                    if !tail_slice.is_empty() {
                        return Err(
                            "StreamBlobPayload::LazyProbe unexpected trailing bytes without ftyp offset"
                                .into(),
                        );
                    }
                    None
                }
            };
            Ok(StreamBlobPayload::LazyProbe {
                url: meta.url,
                fallback_urls: meta.fallback_urls,
                headers: meta.headers,
                key: meta.key,
                total_remote_size: meta.total_remote_size,
                expected_virtual_size: meta.expected_virtual_size,
                boxes: meta.boxes,
                moov_offset: meta.moov_offset,
                moov_size: meta.moov_size,
                inline_ftyp,
            })
        }
        other => Err(format!("Unknown StreamBlobPayload kind: {other}")),
    }
}

struct CachedSpan {
    remote_start: u64,
    bytes: Vec<u8>,
}

impl CachedSpan {
    fn remote_end(&self) -> u64 {
        self.remote_start.saturating_add(self.bytes.len() as u64)
    }
}

#[derive(Default)]
struct DecryptedChunkCache {
    entries: VecDeque<CachedSpan>,
    total_bytes: usize,
}

impl DecryptedChunkCache {
    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns decrypted remote bytes covering `[start, end_inclusive]` if fully resident
    /// across one or more cached spans; promotes accessed entry on single-span hit.
    fn get_range(&mut self, start: u64, end_inclusive: u64) -> Option<Vec<u8>> {
        let target_end = end_inclusive.checked_add(1)?;
        if start >= target_end {
            return Some(Vec::new());
        }

        // Fast path: single cached span covers the entire requested remote range.
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.remote_start <= start && e.remote_end() >= target_end)
        {
            let entry = self.entries.remove(pos)?;
            let rel_start = usize::try_from(start - entry.remote_start).ok()?;
            let rel_end = usize::try_from(target_end - entry.remote_start).ok()?;
            let out = entry.bytes[rel_start..rel_end].to_vec();
            self.entries.push_back(entry);
            return Some(out);
        }

        // Multi-span path: assemble contiguous coverage across cached spans.
        let need_len = usize::try_from(target_end - start).ok()?;
        let mut out = Vec::with_capacity(need_len);
        let mut cursor = start;
        let mut touched = Vec::new();
        while cursor < target_end {
            let best = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.remote_start <= cursor && e.remote_end() > cursor)
                .max_by_key(|(_, e)| e.remote_end());
            let (idx, entry) = best?;
            let take_end = target_end.min(entry.remote_end());
            let rel_start = usize::try_from(cursor - entry.remote_start).ok()?;
            let rel_end = usize::try_from(take_end - entry.remote_start).ok()?;
            out.extend_from_slice(&entry.bytes[rel_start..rel_end]);
            touched.push(idx);
            cursor = take_end;
        }
        // Promote the last-touched span for simple LRU recency.
        if let Some(&last_idx) = touched.last()
            && let Some(entry) = self.entries.remove(last_idx)
        {
            self.entries.push_back(entry);
        }
        Some(out)
    }

    fn insert(&mut self, remote_start: u64, bytes: Vec<u8>) {
        if bytes.is_empty() || bytes.len() > DEFAULT_REMOTE_CHUNK_BYTES {
            return;
        }
        let new_end = remote_start.saturating_add(bytes.len() as u64);
        // Drop any existing entry completely subsumed by the newly inserted span.
        let mut idx = 0;
        while idx < self.entries.len() {
            let subsumed = self.entries[idx].remote_start >= remote_start
                && self.entries[idx].remote_end() <= new_end;
            if subsumed {
                if let Some(removed) = self.entries.remove(idx) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
                }
            } else {
                idx += 1;
            }
        }
        while self.entries.len() >= CACHE_MAX_BLOCKS
            || self.total_bytes.saturating_add(bytes.len()) > CACHE_MAX_BYTES
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        self.entries.push_back(CachedSpan {
            remote_start,
            bytes,
        });
    }
}

struct LazyProbeMeta {
    total_remote_size: u64,
    expected_virtual_size: u64,
    boxes: Vec<TopLevelBox>,
    moov_offset: u64,
    moov_size: u64,
    inline_ftyp: Option<(u64, Vec<u8>)>,
}

struct StreamSession {
    urls: Vec<String>,
    headers: Vec<(String, String)>,
    key: Option<[u8; 16]>,
    plan: Option<Mp4StreamingPlan>,
    lazy: Option<LazyProbeMeta>,
}

impl StreamSession {
    fn from_payload(payload: StreamBlobPayload) -> Result<Self, String> {
        match payload {
            StreamBlobPayload::Ready {
                url,
                fallback_urls,
                headers,
                key,
                plan_bytes,
            } => {
                let plan = Mp4StreamingPlan::from_compact_bytes(&plan_bytes)?;
                let mut urls = Vec::with_capacity(1 + fallback_urls.len());
                urls.push(url);
                urls.extend(fallback_urls.into_iter().filter(|u| !u.trim().is_empty()));
                Ok(Self {
                    urls,
                    headers,
                    key,
                    plan: Some(plan),
                    lazy: None,
                })
            }
            StreamBlobPayload::LazyProbe {
                url,
                fallback_urls,
                headers,
                key,
                total_remote_size,
                expected_virtual_size,
                boxes,
                moov_offset,
                moov_size,
                inline_ftyp,
            } => {
                let mut urls = Vec::with_capacity(1 + fallback_urls.len());
                urls.push(url);
                urls.extend(fallback_urls.into_iter().filter(|u| !u.trim().is_empty()));
                Ok(Self {
                    urls,
                    headers,
                    key,
                    plan: None,
                    lazy: Some(LazyProbeMeta {
                        total_remote_size,
                        expected_virtual_size,
                        boxes,
                        moov_offset,
                        moov_size,
                        inline_ftyp,
                    }),
                })
            }
        }
    }

    fn url_at(&self, index: usize) -> Option<&str> {
        self.urls.get(index).map(String::as_str)
    }

    fn range_headers(&self, start: u64, end_inclusive: u64) -> Vec<(String, String)> {
        let mut headers = Vec::with_capacity(self.headers.len() + 2);
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("range") || k.eq_ignore_ascii_case("accept-encoding") {
                continue;
            }
            headers.push((k.clone(), v.clone()));
        }
        headers.push(("Range".into(), format!("bytes={start}-{end_inclusive}")));
        headers.push(("Accept-Encoding".into(), "identity".into()));
        headers
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FetchPhase {
    HttpStart,
    HttpRead,
}

struct QueuedRead {
    request_id: Id,
    generation: Generation,
    offset: u64,
    len: u32,
}

struct PendingReadFetch {
    request_id: Id,
    virtual_offset: u64,
    requested_len: usize,
    remote_start: u64,
    remote_end_inclusive: u64,
    fetch_start: u64,
    fetch_end_inclusive: u64,
    prefix_inline: Vec<u8>,
    suffix_inline: Vec<u8>,
    eof: bool,
    url_index: usize,
    phase: FetchPhase,
    http_handle: Option<Id>,
    current_op: Option<Id>,
    response_is_full_200: bool,
    body: Vec<u8>,
}

struct PendingLazyMoov {
    owner_request: Option<Id>,
    url_index: usize,
    phase: FetchPhase,
    http_handle: Option<Id>,
    current_op: Option<Id>,
    response_is_full_200: bool,
    body: Vec<u8>,
}

#[derive(Clone, Copy)]
enum OpTarget {
    ReadFetch(Id),
    LazyMoov,
}

/// Async random-access streaming state machine for Iris `Role::Stream`.
///
/// Supports up to 4 concurrent `StreamRead` requests, bounded 256 KiB Range GETs,
/// 4 MiB decrypted LRU cache, `fallback_urls` failover, `LazyProbe` fallback,
/// and strict handle cleanup on reply/cancel/context refresh.
#[derive(Default)]
pub struct HongguoStreamState {
    role: Option<Role>,
    session: Option<StreamSession>,
    cache: DecryptedChunkCache,
    pending_reads: BTreeMap<Id, PendingReadFetch>,
    waiting_for_plan: Vec<QueuedRead>,
    lazy_moov: Option<PendingLazyMoov>,
    op_to_target: BTreeMap<Id, OpTarget>,
}

impl HongguoStreamState {
    /// Returns `true` once a valid streaming session context has been loaded.
    pub fn is_ready(&self) -> bool {
        self.session.is_some()
    }

    /// Number of currently in-flight remote `StreamRead` fetches.
    pub fn pending_read_count(&self) -> usize {
        self.pending_reads.len() + self.waiting_for_plan.len()
    }

    /// Number of decrypted blocks currently held in the bounded LRU cache.
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Handles a single unwrapped `StreamStore` event.
    ///
    /// **Host Invariant**: ALWAYS returns `Ok(Vec::new())` (zero `HostCommand`s).
    /// Returning any command from `Role::Stream` causes Iris to kill the `StreamStore`
    /// with `ErrorCode::Denied`.
    pub fn handle_event<H: Host>(
        &mut self,
        host: &mut H,
        event: HostEvent<Value>,
    ) -> Result<Vec<HostCommand>, ErrorCode> {
        match event {
            HostEvent::Init { role, .. } => {
                self.role = Some(role);
            }
            HostEvent::StreamInit { context_blob, .. } => {
                let bytes = match host.take_blob(context_blob) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        self.reset_session(host, false);
                        return Ok(Vec::new());
                    }
                };
                self.install_context(host, &bytes, false);
            }
            HostEvent::StreamContextChanged { context_blob, .. } => {
                let bytes = match host.take_blob(context_blob) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        self.reset_session(host, true);
                        return Ok(Vec::new());
                    }
                };
                self.install_context(host, &bytes, true);
            }
            HostEvent::StreamRead {
                request_id,
                generation,
                offset,
                len,
                ..
            } => {
                self.on_stream_read(host, request_id, generation, offset.0, len);
            }
            HostEvent::StreamReadCancelled { request_id, .. } => {
                self.on_stream_read_cancelled(host, request_id);
            }
            HostEvent::Completed {
                operation_id,
                result,
                ..
            } => {
                self.on_completed(host, operation_id, result);
            }
            HostEvent::Shutdown => {
                self.reset_session(host, false);
                self.role = None;
            }
            _ => {}
        }
        Ok(Vec::new())
    }

    fn install_context<H: Host>(&mut self, host: &mut H, bytes: &[u8], fail_existing: bool) {
        self.reset_session(host, fail_existing);
        if let Ok(payload) = decode_stream_context(bytes)
            && let Ok(session) = StreamSession::from_payload(payload)
        {
            self.session = Some(session);
        }
    }

    fn reset_session<H: Host>(&mut self, host: &mut H, fail_pending: bool) {
        self.op_to_target.clear();
        let pending = std::mem::take(&mut self.pending_reads);
        for (_, fetch) in pending {
            if let Some(handle) = fetch.http_handle {
                host.close(handle);
            }
            if fail_pending {
                fail_stream_best_effort(host, fetch.request_id, ErrorCode::StaleHandle);
            }
        }
        if let Some(lazy) = self.lazy_moov.take()
            && let Some(handle) = lazy.http_handle
        {
            host.close(handle);
        }
        let queued = std::mem::take(&mut self.waiting_for_plan);
        if fail_pending {
            for req in queued {
                fail_stream_best_effort(host, req.request_id, ErrorCode::StaleHandle);
            }
        }
        self.cache.clear();
        self.session = None;
    }

    fn on_stream_read<H: Host>(
        &mut self,
        host: &mut H,
        request_id: Id,
        generation: Generation,
        offset: u64,
        len: u32,
    ) {
        if len == 0 || (len as usize) > CHUNK_LIMIT {
            fail_stream_best_effort(host, request_id, ErrorCode::RangeInvalid);
            return;
        }
        let Some(session) = self.session.as_ref() else {
            fail_stream_best_effort(host, request_id, ErrorCode::BadState);
            return;
        };

        if session.plan.is_none() {
            if session.lazy.is_none() {
                fail_stream_best_effort(host, request_id, ErrorCode::BadState);
                return;
            }
            self.waiting_for_plan.push(QueuedRead {
                request_id,
                generation,
                offset,
                len,
            });
            if self.lazy_moov.is_none() {
                self.start_lazy_moov_fetch(host, Some(request_id), 0);
            }
            return;
        }

        self.dispatch_ready_read(host, request_id, offset, len);
    }

    fn dispatch_ready_read<H: Host>(
        &mut self,
        host: &mut H,
        request_id: Id,
        offset: u64,
        len: u32,
    ) {
        let Some(session) = self.session.as_ref() else {
            fail_stream_best_effort(host, request_id, ErrorCode::BadState);
            return;
        };
        let Some(plan) = session.plan.as_ref() else {
            fail_stream_best_effort(host, request_id, ErrorCode::BadState);
            return;
        };

        if offset > plan.virtual_size {
            fail_stream_best_effort(host, request_id, ErrorCode::RangeInvalid);
            return;
        }
        if offset == plan.virtual_size {
            reply_stream_best_effort(host, request_id, &[], true);
            return;
        }

        let read_plan = match plan.plan_read(offset, len as usize, DEFAULT_REMOTE_CHUNK_BYTES) {
            Ok(plan) => plan,
            Err(_) => {
                fail_stream_best_effort(host, request_id, ErrorCode::RangeInvalid);
                return;
            }
        };

        match read_plan {
            ReadPlan::Immediate { bytes, eof } => {
                let exact_eof = offset.saturating_add(bytes.len() as u64) == plan.virtual_size;
                if bytes.len() > len as usize || exact_eof != eof {
                    fail_stream_best_effort(host, request_id, ErrorCode::RangeInvalid);
                    return;
                }
                reply_stream_best_effort(host, request_id, &bytes, exact_eof);
            }
            ReadPlan::FetchRemote {
                remote_start,
                remote_end_inclusive,
                prefix_inline,
                suffix_inline,
                eof,
            } => {
                if let Some(cached) = self.cache.get_range(remote_start, remote_end_inclusive) {
                    let mut out = Vec::with_capacity(
                        prefix_inline.len() + cached.len() + suffix_inline.len(),
                    );
                    out.extend_from_slice(&prefix_inline);
                    out.extend_from_slice(&cached);
                    out.extend_from_slice(&suffix_inline);
                    let exact_eof = offset.saturating_add(out.len() as u64) == plan.virtual_size;
                    if out.len() > len as usize || exact_eof != eof {
                        fail_stream_best_effort(host, request_id, ErrorCode::RangeInvalid);
                        return;
                    }
                    reply_stream_best_effort(host, request_id, &out, exact_eof);
                    return;
                }

                let fetch_start = remote_start;
                let fetch_end_inclusive =
                    compute_prefetch_end(plan, remote_start, remote_end_inclusive);

                let fetch = PendingReadFetch {
                    request_id,
                    virtual_offset: offset,
                    requested_len: len as usize,
                    remote_start,
                    remote_end_inclusive,
                    fetch_start,
                    fetch_end_inclusive,
                    prefix_inline,
                    suffix_inline,
                    eof,
                    url_index: 0,
                    phase: FetchPhase::HttpStart,
                    http_handle: None,
                    current_op: None,
                    response_is_full_200: false,
                    body: Vec::new(),
                };
                self.pending_reads.insert(request_id, fetch);
                self.launch_read_http(host, request_id);
            }
        }
    }

    fn launch_read_http<H: Host>(&mut self, host: &mut H, request_id: Id) {
        loop {
            let (url_opt, headers, start, end) = {
                let Some(session) = self.session.as_ref() else {
                    self.abort_read_fetch(host, request_id, ErrorCode::BadState);
                    return;
                };
                let Some(fetch) = self.pending_reads.get(&request_id) else {
                    return;
                };
                (
                    session.url_at(fetch.url_index).map(str::to_owned),
                    session.range_headers(fetch.fetch_start, fetch.fetch_end_inclusive),
                    fetch.fetch_start,
                    fetch.fetch_end_inclusive,
                )
            };

            let Some(url) = url_opt else {
                self.abort_read_fetch(host, request_id, ErrorCode::IoError);
                return;
            };

            let task = Task::HttpStart {
                method: "GET".into(),
                url,
                headers,
                body_handle: None,
                stream_body: false,
                follow_redirects: true,
                timeout_ms: Some(STREAM_HTTP_TIMEOUT_MS),
                origin_grant: None,
            };

            match host.submit(&task) {
                Ok(op_id) => {
                    if let Some(fetch) = self.pending_reads.get_mut(&request_id) {
                        fetch.phase = FetchPhase::HttpStart;
                        fetch.current_op = Some(op_id);
                        fetch.response_is_full_200 = false;
                        fetch.body.clear();
                        fetch.fetch_start = start;
                        fetch.fetch_end_inclusive = end;
                    }
                    self.op_to_target
                        .insert(op_id, OpTarget::ReadFetch(request_id));
                    return;
                }
                Err(code) => {
                    let next_exists = self
                        .session
                        .as_ref()
                        .zip(self.pending_reads.get(&request_id))
                        .is_some_and(|(s, f)| f.url_index + 1 < s.urls.len());
                    if next_exists {
                        if let Some(fetch) = self.pending_reads.get_mut(&request_id) {
                            fetch.url_index += 1;
                        }
                        continue;
                    }
                    self.abort_read_fetch(host, request_id, code);
                    return;
                }
            }
        }
    }

    fn abort_read_fetch<H: Host>(&mut self, host: &mut H, request_id: Id, error: ErrorCode) {
        if let Some(fetch) = self.pending_reads.remove(&request_id) {
            if let Some(op) = fetch.current_op {
                self.op_to_target.remove(&op);
            }
            if let Some(handle) = fetch.http_handle {
                host.close(handle);
            }
        }
        fail_stream_best_effort(host, request_id, error);
    }

    fn retry_or_fail_read<H: Host>(&mut self, host: &mut H, request_id: Id, error: ErrorCode) {
        let can_retry = {
            let Some(fetch) = self.pending_reads.get_mut(&request_id) else {
                return;
            };
            if let Some(handle) = fetch.http_handle.take() {
                host.close(handle);
            }
            if let Some(op) = fetch.current_op.take() {
                self.op_to_target.remove(&op);
            }
            fetch.body.clear();
            let next_idx = fetch.url_index + 1;
            if self
                .session
                .as_ref()
                .is_some_and(|s| next_idx < s.urls.len())
            {
                fetch.url_index = next_idx;
                true
            } else {
                false
            }
        };

        if can_retry {
            self.launch_read_http(host, request_id);
        } else {
            self.abort_read_fetch(host, request_id, error);
        }
    }

    fn start_lazy_moov_fetch<H: Host>(
        &mut self,
        host: &mut H,
        owner_request: Option<Id>,
        mut url_index: usize,
    ) {
        loop {
            let (url_opt, headers) = {
                let Some(session) = self.session.as_ref() else {
                    self.fail_all_waiting_for_plan(host, ErrorCode::BadState);
                    return;
                };
                let Some(lazy) = session.lazy.as_ref() else {
                    self.fail_all_waiting_for_plan(host, ErrorCode::BadState);
                    return;
                };
                let end = match lazy
                    .moov_offset
                    .checked_add(lazy.moov_size)
                    .and_then(|v| v.checked_sub(1))
                {
                    Some(end) => end,
                    None => {
                        self.fail_all_waiting_for_plan(host, ErrorCode::RangeInvalid);
                        return;
                    }
                };
                (
                    session.url_at(url_index).map(str::to_owned),
                    session.range_headers(lazy.moov_offset, end),
                )
            };

            let Some(url) = url_opt else {
                self.fail_all_waiting_for_plan(host, ErrorCode::IoError);
                return;
            };

            let task = Task::HttpStart {
                method: "GET".into(),
                url,
                headers,
                body_handle: None,
                stream_body: false,
                follow_redirects: true,
                timeout_ms: Some(STREAM_HTTP_TIMEOUT_MS),
                origin_grant: None,
            };

            match host.submit(&task) {
                Ok(op_id) => {
                    self.lazy_moov = Some(PendingLazyMoov {
                        owner_request,
                        url_index,
                        phase: FetchPhase::HttpStart,
                        http_handle: None,
                        current_op: Some(op_id),
                        response_is_full_200: false,
                        body: Vec::new(),
                    });
                    self.op_to_target.insert(op_id, OpTarget::LazyMoov);
                    return;
                }
                Err(code) => {
                    let has_more = self
                        .session
                        .as_ref()
                        .is_some_and(|s| url_index + 1 < s.urls.len());
                    if has_more {
                        url_index += 1;
                        continue;
                    }
                    self.fail_all_waiting_for_plan(host, code);
                    return;
                }
            }
        }
    }

    fn fail_all_waiting_for_plan<H: Host>(&mut self, host: &mut H, error: ErrorCode) {
        if let Some(lazy) = self.lazy_moov.take() {
            if let Some(op) = lazy.current_op {
                self.op_to_target.remove(&op);
            }
            if let Some(handle) = lazy.http_handle {
                host.close(handle);
            }
        }
        let queued = std::mem::take(&mut self.waiting_for_plan);
        for req in queued {
            fail_stream_best_effort(host, req.request_id, error);
        }
    }

    fn retry_or_fail_lazy_moov<H: Host>(&mut self, host: &mut H, error: ErrorCode) {
        let next = if let Some(mut lazy) = self.lazy_moov.take() {
            if let Some(handle) = lazy.http_handle.take() {
                host.close(handle);
            }
            if let Some(op) = lazy.current_op.take() {
                self.op_to_target.remove(&op);
            }
            let next_idx = lazy.url_index + 1;
            if self
                .session
                .as_ref()
                .is_some_and(|s| next_idx < s.urls.len())
            {
                Some((lazy.owner_request, next_idx))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((owner, next_idx)) = next {
            self.start_lazy_moov_fetch(host, owner, next_idx);
        } else {
            self.fail_all_waiting_for_plan(host, error);
        }
    }

    fn on_stream_read_cancelled<H: Host>(&mut self, host: &mut H, request_id: Id) {
        if let Some(fetch) = self.pending_reads.remove(&request_id) {
            if let Some(op) = fetch.current_op {
                self.op_to_target.remove(&op);
            }
            if let Some(handle) = fetch.http_handle {
                host.close(handle);
            }
        }

        self.waiting_for_plan
            .retain(|req| req.request_id != request_id);

        if self
            .lazy_moov
            .as_ref()
            .is_some_and(|m| m.owner_request == Some(request_id))
            && let Some(lazy) = self.lazy_moov.take()
        {
            if let Some(op) = lazy.current_op {
                self.op_to_target.remove(&op);
            }
            if let Some(handle) = lazy.http_handle {
                host.close(handle);
            }
            if !self.waiting_for_plan.is_empty() {
                // Re-launch under session scope (`StreamReadCancelled` has bridge.read = None)
                // so remaining queued reads complete cleanly.
                self.start_lazy_moov_fetch(host, None, 0);
            }
        }
    }

    fn on_completed<H: Host>(&mut self, host: &mut H, operation_id: Id, result: Value) {
        let Some(target) = self.op_to_target.remove(&operation_id) else {
            // Defensively release any handle or blob carried by a late/orphaned completion.
            cleanup_orphaned_completion(host, result);
            return;
        };

        match target {
            OpTarget::ReadFetch(request_id) => {
                self.on_read_fetch_completed(host, request_id, result);
            }
            OpTarget::LazyMoov => {
                self.on_lazy_moov_completed(host, result);
            }
        }
    }

    fn on_read_fetch_completed<H: Host>(&mut self, host: &mut H, request_id: Id, result: Value) {
        let Some(phase) = self.pending_reads.get(&request_id).map(|f| f.phase) else {
            cleanup_orphaned_completion(host, result);
            return;
        };

        match phase {
            FetchPhase::HttpStart => {
                let response = match completed::<HttpResult>(result) {
                    Ok(HttpResult::Response {
                        stream_handle,
                        status,
                        headers,
                        ..
                    }) => (stream_handle, status, headers),
                    Ok(HttpResult::Upload { stream_handle, .. }) => {
                        host.close(stream_handle);
                        self.retry_or_fail_read(host, request_id, ErrorCode::BadState);
                        return;
                    }
                    Err(code) => {
                        self.retry_or_fail_read(host, request_id, code);
                        return;
                    }
                };
                let (stream_handle, status, headers) = response;
                let (fetch_start, fetch_end_inclusive) = {
                    let Some(fetch) = self.pending_reads.get(&request_id) else {
                        host.close(stream_handle);
                        return;
                    };
                    (fetch.fetch_start, fetch.fetch_end_inclusive)
                };

                let response_is_full_200 = match validate_range_response(
                    status,
                    &headers,
                    fetch_start,
                    fetch_end_inclusive,
                    MAX_FULL_200_SLICE_END,
                ) {
                    Ok(is_full_200) => is_full_200,
                    Err(code) => {
                        host.close(stream_handle);
                        self.retry_or_fail_read(host, request_id, code);
                        return;
                    }
                };

                let needed = if response_is_full_200 {
                    (fetch_end_inclusive + 1) as usize
                } else {
                    (fetch_end_inclusive - fetch_start + 1) as usize
                };
                let read_len = needed.min(HTTP_READ_CHUNK_BYTES as usize).max(1) as u32;
                match ops::http_read(host, stream_handle, read_len) {
                    Ok(op_id) => {
                        if let Some(fetch) = self.pending_reads.get_mut(&request_id) {
                            fetch.http_handle = Some(stream_handle);
                            fetch.phase = FetchPhase::HttpRead;
                            fetch.current_op = Some(op_id);
                            fetch.response_is_full_200 = response_is_full_200;
                            fetch.body.clear();
                        }
                        self.op_to_target
                            .insert(op_id, OpTarget::ReadFetch(request_id));
                    }
                    Err(code) => {
                        host.close(stream_handle);
                        self.retry_or_fail_read(host, request_id, code);
                    }
                }
            }
            FetchPhase::HttpRead => {
                let read_res = match completed::<ReadResult>(result) {
                    Ok(res) => res,
                    Err(code) => {
                        self.retry_or_fail_read(host, request_id, code);
                        return;
                    }
                };

                let chunk = match host.take_blob(read_res.blob) {
                    Ok(bytes) => bytes,
                    Err(code) => {
                        self.retry_or_fail_read(host, request_id, code);
                        return;
                    }
                };

                let (needed, max_allowed, stream_handle, next_step) = {
                    let Some(fetch) = self.pending_reads.get_mut(&request_id) else {
                        return;
                    };
                    let Some(handle) = fetch.http_handle else {
                        return;
                    };
                    let needed = if fetch.response_is_full_200 {
                        (fetch.fetch_end_inclusive + 1) as usize
                    } else {
                        (fetch.fetch_end_inclusive - fetch.fetch_start + 1) as usize
                    };
                    let max_allowed = needed.saturating_add(HTTP_READ_CHUNK_BYTES as usize);
                    if fetch.body.len().saturating_add(chunk.len()) > max_allowed {
                        (needed, max_allowed, handle, ReadProgress::Overflow)
                    } else {
                        fetch.body.extend_from_slice(&chunk);
                        if fetch.body.len() >= needed {
                            (needed, max_allowed, handle, ReadProgress::Complete)
                        } else if read_res.eof || chunk.is_empty() {
                            (needed, max_allowed, handle, ReadProgress::Truncated)
                        } else {
                            let rem = (needed - fetch.body.len())
                                .min(HTTP_READ_CHUNK_BYTES as usize)
                                .max(1) as u32;
                            (needed, max_allowed, handle, ReadProgress::More(rem))
                        }
                    }
                };
                let _ = max_allowed;

                match next_step {
                    ReadProgress::Overflow => {
                        self.retry_or_fail_read(host, request_id, ErrorCode::QuotaExceeded);
                    }
                    ReadProgress::Truncated => {
                        self.retry_or_fail_read(host, request_id, ErrorCode::IoError);
                    }
                    ReadProgress::More(rem) => match ops::http_read(host, stream_handle, rem) {
                        Ok(op_id) => {
                            if let Some(fetch) = self.pending_reads.get_mut(&request_id) {
                                fetch.current_op = Some(op_id);
                            }
                            self.op_to_target
                                .insert(op_id, OpTarget::ReadFetch(request_id));
                        }
                        Err(code) => {
                            self.retry_or_fail_read(host, request_id, code);
                        }
                    },
                    ReadProgress::Complete => {
                        let Some(mut fetch) = self.pending_reads.remove(&request_id) else {
                            host.close(stream_handle);
                            return;
                        };
                        // CRITICAL: Always close HttpHandle BEFORE calling reply_stream
                        // (reply_stream cancels request-bound child tokens).
                        if let Some(handle) = fetch.http_handle.take() {
                            host.close(handle);
                        }

                        let Some(session) = self.session.as_ref() else {
                            fail_stream_best_effort(host, request_id, ErrorCode::BadState);
                            return;
                        };
                        let Some(plan) = session.plan.as_ref() else {
                            fail_stream_best_effort(host, request_id, ErrorCode::BadState);
                            return;
                        };

                        let cipher_slice = if fetch.response_is_full_200 {
                            &fetch.body
                                [fetch.fetch_start as usize..=fetch.fetch_end_inclusive as usize]
                        } else {
                            &fetch.body[..needed]
                        };

                        let decrypted_span = match session.key {
                            Some(ref key) if plan.is_encrypted() => {
                                plan.decrypt_remote_slice(fetch.fetch_start, cipher_slice, key)
                            }
                            _ => cipher_slice.to_vec(),
                        };

                        let rel_start = (fetch.remote_start - fetch.fetch_start) as usize;
                        let rel_end = (fetch.remote_end_inclusive - fetch.fetch_start + 1) as usize;
                        let Some(req_plain) = decrypted_span.get(rel_start..rel_end) else {
                            fail_stream_best_effort(host, request_id, ErrorCode::RangeInvalid);
                            return;
                        };

                        let mut out = Vec::with_capacity(
                            fetch.prefix_inline.len() + req_plain.len() + fetch.suffix_inline.len(),
                        );
                        out.extend_from_slice(&fetch.prefix_inline);
                        out.extend_from_slice(req_plain);
                        out.extend_from_slice(&fetch.suffix_inline);

                        self.cache.insert(fetch.fetch_start, decrypted_span);

                        let exact_eof = fetch.virtual_offset.saturating_add(out.len() as u64)
                            == plan.virtual_size;
                        if out.len() > fetch.requested_len || exact_eof != fetch.eof {
                            fail_stream_best_effort(host, request_id, ErrorCode::RangeInvalid);
                            return;
                        }
                        reply_stream_best_effort(host, request_id, &out, exact_eof);
                    }
                }
            }
        }
    }

    fn on_lazy_moov_completed<H: Host>(&mut self, host: &mut H, result: Value) {
        let Some(phase) = self.lazy_moov.as_ref().map(|m| m.phase) else {
            cleanup_orphaned_completion(host, result);
            return;
        };

        let (moov_offset, moov_size) = {
            let Some(lazy) = self.session.as_ref().and_then(|s| s.lazy.as_ref()) else {
                cleanup_orphaned_completion(host, result);
                self.fail_all_waiting_for_plan(host, ErrorCode::BadState);
                return;
            };
            (lazy.moov_offset, lazy.moov_size)
        };
        let moov_end_inclusive = match moov_offset
            .checked_add(moov_size)
            .and_then(|v| v.checked_sub(1))
        {
            Some(end) => end,
            None => {
                cleanup_orphaned_completion(host, result);
                self.fail_all_waiting_for_plan(host, ErrorCode::RangeInvalid);
                return;
            }
        };

        match phase {
            FetchPhase::HttpStart => {
                let response = match completed::<HttpResult>(result) {
                    Ok(HttpResult::Response {
                        stream_handle,
                        status,
                        headers,
                        ..
                    }) => (stream_handle, status, headers),
                    Ok(HttpResult::Upload { stream_handle, .. }) => {
                        host.close(stream_handle);
                        self.retry_or_fail_lazy_moov(host, ErrorCode::BadState);
                        return;
                    }
                    Err(code) => {
                        self.retry_or_fail_lazy_moov(host, code);
                        return;
                    }
                };
                let (stream_handle, status, headers) = response;
                let response_is_full_200 = match validate_range_response(
                    status,
                    &headers,
                    moov_offset,
                    moov_end_inclusive,
                    MAX_LAZY_MOOV_SIZE,
                ) {
                    Ok(is_full_200) => is_full_200,
                    Err(code) => {
                        host.close(stream_handle);
                        self.retry_or_fail_lazy_moov(host, code);
                        return;
                    }
                };

                let needed = if response_is_full_200 {
                    (moov_end_inclusive + 1) as usize
                } else {
                    moov_size as usize
                };
                let read_len = needed.min(HTTP_READ_CHUNK_BYTES as usize).max(1) as u32;
                match ops::http_read(host, stream_handle, read_len) {
                    Ok(op_id) => {
                        if let Some(lazy) = self.lazy_moov.as_mut() {
                            lazy.http_handle = Some(stream_handle);
                            lazy.phase = FetchPhase::HttpRead;
                            lazy.current_op = Some(op_id);
                            lazy.response_is_full_200 = response_is_full_200;
                            lazy.body.clear();
                        }
                        self.op_to_target.insert(op_id, OpTarget::LazyMoov);
                    }
                    Err(code) => {
                        host.close(stream_handle);
                        self.retry_or_fail_lazy_moov(host, code);
                    }
                }
            }
            FetchPhase::HttpRead => {
                let read_res = match completed::<ReadResult>(result) {
                    Ok(res) => res,
                    Err(code) => {
                        self.retry_or_fail_lazy_moov(host, code);
                        return;
                    }
                };
                let chunk = match host.take_blob(read_res.blob) {
                    Ok(bytes) => bytes,
                    Err(code) => {
                        self.retry_or_fail_lazy_moov(host, code);
                        return;
                    }
                };

                let (needed, stream_handle, step) = {
                    let Some(lazy) = self.lazy_moov.as_mut() else {
                        return;
                    };
                    let Some(handle) = lazy.http_handle else {
                        return;
                    };
                    let needed = if lazy.response_is_full_200 {
                        (moov_end_inclusive + 1) as usize
                    } else {
                        moov_size as usize
                    };
                    let max_allowed = needed.saturating_add(HTTP_READ_CHUNK_BYTES as usize);
                    if lazy.body.len().saturating_add(chunk.len()) > max_allowed {
                        (needed, handle, ReadProgress::Overflow)
                    } else {
                        lazy.body.extend_from_slice(&chunk);
                        if lazy.body.len() >= needed {
                            (needed, handle, ReadProgress::Complete)
                        } else if read_res.eof || chunk.is_empty() {
                            (needed, handle, ReadProgress::Truncated)
                        } else {
                            let rem = (needed - lazy.body.len())
                                .min(HTTP_READ_CHUNK_BYTES as usize)
                                .max(1) as u32;
                            (needed, handle, ReadProgress::More(rem))
                        }
                    }
                };

                match step {
                    ReadProgress::Overflow => {
                        self.retry_or_fail_lazy_moov(host, ErrorCode::QuotaExceeded);
                    }
                    ReadProgress::Truncated => {
                        self.retry_or_fail_lazy_moov(host, ErrorCode::IoError);
                    }
                    ReadProgress::More(rem) => match ops::http_read(host, stream_handle, rem) {
                        Ok(op_id) => {
                            if let Some(lazy) = self.lazy_moov.as_mut() {
                                lazy.current_op = Some(op_id);
                            }
                            self.op_to_target.insert(op_id, OpTarget::LazyMoov);
                        }
                        Err(code) => {
                            self.retry_or_fail_lazy_moov(host, code);
                        }
                    },
                    ReadProgress::Complete => {
                        let Some(mut lazy_fetch) = self.lazy_moov.take() else {
                            host.close(stream_handle);
                            return;
                        };
                        if let Some(handle) = lazy_fetch.http_handle.take() {
                            host.close(handle);
                        }

                        let moov_bytes = if lazy_fetch.response_is_full_200 {
                            &lazy_fetch.body[moov_offset as usize..=moov_end_inclusive as usize]
                        } else {
                            &lazy_fetch.body[..needed]
                        };

                        let built = {
                            let Some(session) = self.session.as_mut() else {
                                self.fail_all_waiting_for_plan(host, ErrorCode::BadState);
                                return;
                            };
                            let Some(meta) = session.lazy.as_ref() else {
                                self.fail_all_waiting_for_plan(host, ErrorCode::BadState);
                                return;
                            };
                            let ftyp_ref = meta
                                .inline_ftyp
                                .as_ref()
                                .map(|(off, bytes)| (*off, bytes.as_slice()));
                            match build_streaming_plan(
                                meta.total_remote_size,
                                &meta.boxes,
                                moov_bytes,
                                ftyp_ref,
                            ) {
                                Ok(plan) if plan.virtual_size == meta.expected_virtual_size => {
                                    session.plan = Some(plan);
                                    session.lazy = None;
                                    Ok(())
                                }
                                Ok(_) => Err(ErrorCode::RangeInvalid),
                                Err(_) => Err(ErrorCode::InvalidArgument),
                            }
                        };

                        if let Err(code) = built {
                            self.fail_all_waiting_for_plan(host, code);
                            return;
                        }

                        let queued = std::mem::take(&mut self.waiting_for_plan);
                        for req in queued {
                            let _ = req.generation;
                            self.dispatch_ready_read(host, req.request_id, req.offset, req.len);
                        }
                    }
                }
            }
        }
    }
}

enum ReadProgress {
    Complete,
    More(u32),
    Truncated,
    Overflow,
}

/// Extends a remote Range fetch forward up to [`DEFAULT_REMOTE_CHUNK_BYTES`] within
/// the contiguous remote segment span so sequential reads hit the LRU cache.
fn compute_prefetch_end(
    plan: &Mp4StreamingPlan,
    remote_start: u64,
    remote_end_inclusive: u64,
) -> u64 {
    let mut contiguous_end = remote_end_inclusive;
    for seg in &plan.segments {
        let VirtualSegment::Remote {
            remote_offset,
            size,
            ..
        } = *seg
        else {
            continue;
        };
        if size == 0 {
            continue;
        }
        let seg_end_excl = remote_offset.saturating_add(size);
        let seg_end_incl = seg_end_excl - 1;
        if remote_start >= remote_offset && remote_start < seg_end_excl {
            contiguous_end = contiguous_end.max(seg_end_incl);
        } else if remote_offset == contiguous_end.saturating_add(1) {
            contiguous_end = seg_end_incl;
        }
    }
    let prefetch_cap = remote_start.saturating_add(DEFAULT_REMOTE_CHUNK_BYTES as u64 - 1);
    remote_end_inclusive.max(contiguous_end.min(prefetch_cap))
}

fn validate_range_response(
    status: u16,
    headers: &[(String, String)],
    fetch_start: u64,
    fetch_end_inclusive: u64,
    max_full_200_end: u64,
) -> Result<bool, ErrorCode> {
    match status {
        206 => {
            if let Some(cr) = header_value(headers, "content-range") {
                let parsed_start = parse_content_range_start(cr).ok_or(ErrorCode::RangeInvalid)?;
                if parsed_start != fetch_start {
                    return Err(ErrorCode::RangeInvalid);
                }
            }
            Ok(false)
        }
        200 => {
            if fetch_start > 0 && fetch_end_inclusive >= max_full_200_end {
                return Err(ErrorCode::RangeInvalid);
            }
            if let Some(cl) = header_value(headers, "content-length")
                && let Ok(content_len) = cl.trim().parse::<u64>()
                && content_len <= fetch_end_inclusive
            {
                return Err(ErrorCode::IoError);
            }
            Ok(true)
        }
        401 | 403 => Err(ErrorCode::AuthFailed),
        416 => Err(ErrorCode::RangeInvalid),
        _ => Err(ErrorCode::IoError),
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn parse_content_range_start(value: &str) -> Option<u64> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range_part, _) = rest.split_once('/')?;
    let (start_str, _) = range_part.split_once('-')?;
    start_str.trim().parse::<u64>().ok()
}

fn reply_stream_best_effort<H: Host>(host: &mut H, request_id: Id, bytes: &[u8], eof: bool) {
    let _ = host.reply_stream(request_id, bytes, eof);
}

fn fail_stream_best_effort<H: Host>(host: &mut H, request_id: Id, error: ErrorCode) {
    let _ = host.fail_stream(request_id, error);
}

fn cleanup_orphaned_completion<H: Host>(host: &mut H, result: Value) {
    if let Ok(HttpResult::Response { stream_handle, .. }) = completed::<HttpResult>(result.clone())
    {
        host.close(stream_handle);
        return;
    }
    if let Ok(HttpResult::Upload { stream_handle, .. }) = completed::<HttpResult>(result.clone()) {
        host.close(stream_handle);
        return;
    }
    if let Ok(read_res) = completed::<ReadResult>(result) {
        host.close(read_res.blob);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mp4::{MoovProbe, ProbeStep};
    use iris_plugin_sdk::{
        api::v2::WireU64,
        serde_json::json,
        testing::{MockHost, completed_err, completed_ok, init_event},
    };
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct StreamMockHost {
        inner: MockHost,
        replied: Vec<(Id, Vec<u8>, bool)>,
        failed: Vec<(Id, ErrorCode)>,
    }

    impl Host for StreamMockHost {
        fn submit(&mut self, task: &Task) -> Result<Id, ErrorCode> {
            self.inner.submit(task)
        }
        fn blob(&mut self, bytes: &[u8]) -> Result<Id, ErrorCode> {
            self.inner.blob(bytes)
        }
        fn take_blob(&mut self, id: Id) -> Result<Vec<u8>, ErrorCode> {
            self.inner.take_blob(id)
        }
        fn close(&mut self, id: Id) {
            self.inner.close(id)
        }
        fn reply_stream(
            &mut self,
            request: Id,
            bytes: &[u8],
            eof: bool,
        ) -> Result<usize, ErrorCode> {
            self.replied.push((request, bytes.to_vec(), eof));
            Ok(bytes.len())
        }
        fn fail_stream(&mut self, request: Id, error: ErrorCode) -> Result<(), ErrorCode> {
            self.failed.push((request, error));
            Ok(())
        }
    }

    #[derive(Debug, Deserialize)]
    struct GoldenFile {
        cenc_mp4: Vec<GoldenMp4Case>,
    }

    #[derive(Debug, Deserialize)]
    struct GoldenMp4Case {
        name: String,
        key_hex: String,
        encrypted_mp4_hex: String,
        expected_virtual_size: u64,
        expected_decrypted_full_mp4_hex: String,
        range_slices: Vec<GoldenRangeSlice>,
    }

    #[derive(Debug, Deserialize)]
    struct GoldenRangeSlice {
        name: String,
        start: u64,
        end_inclusive: u64,
        expected_hex: String,
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn decode_key(s: &str) -> [u8; 16] {
        decode_hex(s).try_into().expect("16-byte key")
    }

    fn load_golden_cases() -> Vec<GoldenMp4Case> {
        let raw = include_str!("../tests/fixtures/golden-vectors.json");
        let parsed: GoldenFile = serde_json::from_str(raw).expect("parse golden-vectors.json");
        assert_eq!(parsed.cenc_mp4.len(), 2);
        parsed.cenc_mp4
    }

    struct ProbedFixture {
        boxes: Vec<TopLevelBox>,
        moov_box: TopLevelBox,
        ftyp_bytes: Option<(u64, Vec<u8>)>,
        plan: Mp4StreamingPlan,
    }

    fn probe_and_plan(remote: &[u8]) -> ProbedFixture {
        let mut probe = MoovProbe::new(remote.len() as u64);
        let mut step = probe.feed_chunk(0, &[]).expect("initial probe");
        loop {
            match step {
                ProbeStep::NeedRange {
                    start,
                    end_inclusive,
                } => {
                    step = probe
                        .feed_chunk(start, &remote[start as usize..=end_inclusive as usize])
                        .expect("feed probe range");
                }
                ProbeStep::Ready {
                    boxes,
                    moov_box,
                    moov_bytes,
                    ftyp_bytes,
                } => {
                    let ftyp_ref = ftyp_bytes.as_ref().map(|(o, b)| (*o, b.as_slice()));
                    let plan =
                        build_streaming_plan(remote.len() as u64, &boxes, &moov_bytes, ftyp_ref)
                            .expect("build plan");
                    return ProbedFixture {
                        boxes,
                        moov_box,
                        ftyp_bytes,
                        plan,
                    };
                }
            }
        }
    }

    fn parse_range_header(headers: &[(String, String)]) -> (u64, u64) {
        let val = header_value(headers, "range").expect("Range header present");
        let rest = val.strip_prefix("bytes=").expect("bytes= prefix");
        let (s, e) = rest.split_once('-').expect("start-end");
        (s.parse().unwrap(), e.parse().unwrap())
    }

    struct MockHttpServer {
        body: Vec<u8>,
        fail_urls: BTreeMap<String, u16>,
        read_chunk_size: usize,
        next_handle: u64,
        open_streams: BTreeMap<Id, (Vec<u8>, usize)>,
        http_starts: usize,
    }

    impl MockHttpServer {
        fn new(body: Vec<u8>, read_chunk_size: usize) -> Self {
            Self {
                body,
                fail_urls: BTreeMap::new(),
                read_chunk_size,
                next_handle: 5000,
                open_streams: BTreeMap::new(),
                http_starts: 0,
            }
        }

        fn drive_all(&mut self, state: &mut HongguoStreamState, host: &mut StreamMockHost) {
            while let Some((op_id, task)) = host.inner.pop_task() {
                match task {
                    Task::HttpStart {
                        url,
                        headers,
                        method,
                        ..
                    } => {
                        assert_eq!(method, "GET");
                        assert_eq!(header_value(&headers, "accept-encoding"), Some("identity"));
                        self.http_starts += 1;
                        self.next_handle += 1;
                        let handle = Id(self.next_handle);
                        if let Some(&status) = self.fail_urls.get(&url) {
                            let ev = completed_ok(
                                op_id,
                                json!({
                                    "state": "response",
                                    "stream_handle": handle,
                                    "status": status,
                                    "url": url,
                                    "headers": [],
                                    "written": null
                                }),
                            );
                            let cmds = state.handle_event(host, ev).unwrap();
                            assert!(cmds.is_empty(), "StreamStore must never emit HostCommands");
                            continue;
                        }
                        let (start, end_incl) = parse_range_header(&headers);
                        let end = (end_incl as usize).min(self.body.len() - 1);
                        let slice = self.body[start as usize..=end].to_vec();
                        let cr = format!("bytes {start}-{end}/{}", self.body.len());
                        self.open_streams.insert(handle, (slice, 0));
                        let ev = completed_ok(
                            op_id,
                            json!({
                                "state": "response",
                                "stream_handle": handle,
                                "status": 206,
                                "url": url,
                                "headers": [["content-range", cr]],
                                "written": null
                            }),
                        );
                        let cmds = state.handle_event(host, ev).unwrap();
                        assert!(cmds.is_empty(), "StreamStore must never emit HostCommands");
                    }
                    Task::HttpRead { handle, len } => {
                        let (data, pos) = self
                            .open_streams
                            .get_mut(&handle)
                            .expect("open http handle");
                        let take = (len as usize)
                            .min(self.read_chunk_size)
                            .min(data.len().saturating_sub(*pos));
                        let chunk = data[*pos..*pos + take].to_vec();
                        *pos += take;
                        let eof = *pos >= data.len();
                        let blob_id = host.blob(&chunk).unwrap();
                        let ev = completed_ok(
                            op_id,
                            json!({
                                "eof": eof,
                                "text": null,
                                "blob": blob_id
                            }),
                        );
                        let cmds = state.handle_event(host, ev).unwrap();
                        assert!(cmds.is_empty(), "StreamStore must never emit HostCommands");
                    }
                    other => panic!("unexpected StreamStore task: {other:?}"),
                }
            }
        }
    }

    fn init_stream_store(
        state: &mut HongguoStreamState,
        host: &mut StreamMockHost,
        payload: &StreamBlobPayload,
    ) {
        let cmds = state.handle_event(host, init_event(Role::Stream)).unwrap();
        assert!(cmds.is_empty());
        let encoded = encode_stream_context(payload).expect("encode context");
        let blob_id = host.blob(&encoded).unwrap();
        let cmds = state
            .handle_event(
                host,
                HostEvent::StreamInit {
                    session: Id(1),
                    generation: Generation::default(),
                    context_blob: blob_id,
                },
            )
            .unwrap();
        assert!(cmds.is_empty());
        assert!(state.is_ready());
    }

    fn stream_read_event(request_id: u64, offset: u64, len: u32) -> HostEvent<Value> {
        HostEvent::StreamRead {
            request_id: Id(request_id),
            generation: Generation::default(),
            resource_id: "ep1".into(),
            offset: WireU64(offset),
            len,
        }
    }

    #[test]
    fn context_blob_encode_decode_roundtrip_and_limits() {
        let ready = StreamBlobPayload::Ready {
            url: "https://v3.fqnovelvod.com/a.mp4".into(),
            fallback_urls: vec!["https://v6.douyinvod.com/a.mp4".into()],
            headers: vec![("User-Agent".into(), "IrisTest/1.0".into())],
            key: Some([0xAB; 16]),
            plan_bytes: vec![1, 2, 3, 4, 5, 6],
        };
        let encoded = encode_stream_context(&ready).unwrap();
        assert!(encoded.len() < 300);
        assert_eq!(decode_stream_context(&encoded).unwrap(), ready);

        // Large compact plan suffers zero JSON expansion overhead (< 1 KiB envelope).
        let big_ready = StreamBlobPayload::Ready {
            url: "https://v3.fqnovelvod.com/a.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: Some([0x11; 16]),
            plan_bytes: vec![0x5Au8; 300 * 1024],
        };
        let big_encoded = encode_stream_context(&big_ready).unwrap();
        assert!(big_encoded.len() < 301 * 1024);
        assert_eq!(decode_stream_context(&big_encoded).unwrap(), big_ready);

        // Oversized payload (> 1 MiB) is rejected cleanly.
        let oversized = StreamBlobPayload::Ready {
            url: "https://v3.fqnovelvod.com/big.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: None,
            plan_bytes: vec![0u8; STREAM_CONTEXT_HARD_LIMIT],
        };
        assert!(encode_stream_context(&oversized).is_err());

        // Malformed magic/truncated inputs rejected without panic.
        assert!(decode_stream_context(b"BAD!").is_err());
        assert!(decode_stream_context(&encoded[..12]).is_err());
    }

    #[test]
    fn initial_4096_prefix_read_serves_immediately_with_zero_http_and_golden_parity() {
        for case in load_golden_cases() {
            let remote = decode_hex(&case.encrypted_mp4_hex);
            let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
            let key = decode_key(&case.key_hex);
            let probed = probe_and_plan(&remote);
            assert_eq!(probed.plan.virtual_size, case.expected_virtual_size);

            let payload = StreamBlobPayload::Ready {
                url: "https://v3.fqnovelvod.com/video.mp4".into(),
                fallback_urls: Vec::new(),
                headers: vec![("Referer".into(), "https://hongguoduanju.com/".into())],
                key: Some(key),
                plan_bytes: probed.plan.to_compact_bytes(),
            };

            let mut state = HongguoStreamState::default();
            let mut host = StreamMockHost::default();
            init_stream_store(&mut state, &mut host, &payload);

            // Probe prefix length covered by inline segments (`ftyp` + rebuilt `moov`).
            let inline_prefix_len = probed
                .plan
                .segments
                .iter()
                .take_while(|s| matches!(s, VirtualSegment::Inline { .. }))
                .map(|s| match s {
                    VirtualSegment::Inline { bytes, .. } => bytes.len(),
                    VirtualSegment::Remote { .. } => 0,
                })
                .sum::<usize>();
            assert!(
                inline_prefix_len > 0,
                "case {} must inline ftyp + moov",
                case.name
            );

            // Requesting inline prefix (up to 4096) replies synchronously with ZERO HTTP.
            let cmds = state
                .handle_event(
                    &mut host,
                    stream_read_event(10, 0, inline_prefix_len as u32),
                )
                .unwrap();
            assert!(cmds.is_empty());
            assert!(
                host.inner.tasks.is_empty(),
                "case {}: inline prefix must issue 0 HTTP tasks",
                case.name
            );
            assert_eq!(host.replied.len(), 1);
            let (req_id, bytes, eof) = &host.replied[0];
            assert_eq!(*req_id, Id(10));
            assert_eq!(*eof, inline_prefix_len as u64 == case.expected_virtual_size);
            assert_eq!(bytes.as_slice(), &expected_full[..inline_prefix_len]);
        }
    }

    #[test]
    fn full_file_multi_chunk_and_all_golden_range_slices_match_byte_for_byte() {
        for case in load_golden_cases() {
            let remote = decode_hex(&case.encrypted_mp4_hex);
            let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
            let key = decode_key(&case.key_hex);
            let probed = probe_and_plan(&remote);

            let payload = StreamBlobPayload::Ready {
                url: "https://v3.fqnovelvod.com/video.mp4".into(),
                fallback_urls: Vec::new(),
                headers: Vec::new(),
                key: Some(key),
                plan_bytes: probed.plan.to_compact_bytes(),
            };

            let mut state = HongguoStreamState::default();
            let mut host = StreamMockHost::default();
            // Force multi-chunk HttpRead (37 bytes per HttpRead!) to verify chunk assembly.
            let mut server = MockHttpServer::new(remote.clone(), 37);
            init_stream_store(&mut state, &mut host, &payload);

            // Read entire virtual MP4 sequentially in 64-byte slices (triggers Immediate + FetchRemote + Cache Hit).
            let mut assembled = Vec::new();
            let mut offset = 0u64;
            let mut req_seq = 100u64;
            while offset < case.expected_virtual_size {
                req_seq += 1;
                let cmds = state
                    .handle_event(&mut host, stream_read_event(req_seq, offset, 64))
                    .unwrap();
                assert!(cmds.is_empty());
                server.drive_all(&mut state, &mut host);
                assert!(
                    host.failed.is_empty(),
                    "unexpected failure: {:?}",
                    host.failed
                );
                let (rid, chunk, eof) = host.replied.pop().expect("reply delivered");
                assert_eq!(rid, Id(req_seq));
                assert!(!chunk.is_empty());
                assembled.extend_from_slice(&chunk);
                offset += chunk.len() as u64;
                assert_eq!(eof, offset == case.expected_virtual_size);
            }
            assert_eq!(
                assembled, expected_full,
                "case {}: full assembled MP4 mismatch",
                case.name
            );
            assert!(
                server.http_starts <= 2,
                "case {}: prefetch cache should serve sequential mdat reads with minimal HTTP (got {})",
                case.name,
                server.http_starts
            );
            // All opened HTTP handles must be closed cleanly.
            assert_eq!(host.inner.closed.len(), server.http_starts);

            // Now test every golden range_slice (unaligned mid-AES-block & moov/mdat boundaries)
            // on a fresh state to verify exact uncached behavior + second read cache hit.
            for (idx, slice) in case.range_slices.iter().enumerate() {
                let mut fresh_state = HongguoStreamState::default();
                let mut fresh_host = StreamMockHost::default();
                let mut fresh_server = MockHttpServer::new(remote.clone(), 19);
                init_stream_store(&mut fresh_state, &mut fresh_host, &payload);

                let slice_len = (slice.end_inclusive - slice.start + 1) as u32;
                let rid = 200 + idx as u64;
                let cmds = fresh_state
                    .handle_event(
                        &mut fresh_host,
                        stream_read_event(rid, slice.start, slice_len),
                    )
                    .unwrap();
                assert!(cmds.is_empty());
                fresh_server.drive_all(&mut fresh_state, &mut fresh_host);
                assert!(fresh_host.failed.is_empty());
                let (_, got, eof) = fresh_host.replied.pop().expect("slice reply");
                assert_eq!(
                    got,
                    decode_hex(&slice.expected_hex),
                    "case {} slice {} mismatch",
                    case.name,
                    slice.name
                );
                assert_eq!(
                    eof,
                    slice.start + got.len() as u64 == case.expected_virtual_size
                );
                let starts_after_first = fresh_server.http_starts;

                // Second read of exact same range must be a 100% cache hit (ZERO additional HTTP)!
                let cmds = fresh_state
                    .handle_event(
                        &mut fresh_host,
                        stream_read_event(rid + 100, slice.start, slice_len),
                    )
                    .unwrap();
                assert!(cmds.is_empty());
                assert!(
                    fresh_host.inner.tasks.is_empty(),
                    "case {} slice {}: second read must hit cache with 0 HTTP tasks",
                    case.name,
                    slice.name
                );
                assert_eq!(fresh_server.http_starts, starts_after_first);
                let (_, got2, eof2) = fresh_host.replied.pop().expect("cached reply");
                assert_eq!(got2, got);
                assert_eq!(eof2, eof);
            }
        }
    }

    #[test]
    fn fallback_urls_failover_on_403_and_500_and_fail_cleanly_when_exhausted() {
        let case = load_golden_cases().remove(0);
        let remote = decode_hex(&case.encrypted_mp4_hex);
        let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
        let key = decode_key(&case.key_hex);
        let probed = probe_and_plan(&remote);

        let primary = "https://bad1.fqnovelvod.com/v.mp4".to_string();
        let fallback1 = "https://bad2.douyinvod.com/v.mp4".to_string();
        let fallback2 = "https://good.qznovelvod.com/v.mp4".to_string();

        let payload = StreamBlobPayload::Ready {
            url: primary.clone(),
            fallback_urls: vec![fallback1.clone(), fallback2.clone()],
            headers: Vec::new(),
            key: Some(key),
            plan_bytes: probed.plan.to_compact_bytes(),
        };

        let mut state = HongguoStreamState::default();
        let mut host = StreamMockHost::default();
        let mut server = MockHttpServer::new(remote.clone(), 128);
        server.fail_urls.insert(primary.clone(), 403);
        server.fail_urls.insert(fallback1.clone(), 500);
        init_stream_store(&mut state, &mut host, &payload);

        // Read the tail of the virtual file (inside mdat).
        let read_start = case.expected_virtual_size - 64;
        let cmds = state
            .handle_event(&mut host, stream_read_event(1, read_start, 64))
            .unwrap();
        assert!(cmds.is_empty());
        server.drive_all(&mut state, &mut host);

        assert!(host.failed.is_empty());
        assert_eq!(
            server.http_starts, 3,
            "must try primary (403), fb1 (500), fb2 (206)"
        );
        assert_eq!(
            host.inner.closed.len(),
            3,
            "every HTTP handle must be closed"
        );
        let (rid, got, eof) = host.replied.pop().unwrap();
        assert_eq!(rid, Id(1));
        assert!(eof);
        assert_eq!(got, &expected_full[read_start as usize..]);

        // Now test complete exhaustion (all URLs return 403/network error).
        let mut state2 = HongguoStreamState::default();
        let mut host2 = StreamMockHost::default();
        let mut server2 = MockHttpServer::new(remote, 128);
        server2.fail_urls.insert(primary, 403);
        server2.fail_urls.insert(fallback1, 502);
        server2.fail_urls.insert(fallback2, 410);
        init_stream_store(&mut state2, &mut host2, &payload);

        let cmds = state2
            .handle_event(&mut host2, stream_read_event(2, read_start, 64))
            .unwrap();
        assert!(cmds.is_empty());
        server2.drive_all(&mut state2, &mut host2);
        assert!(host2.replied.is_empty());
        assert_eq!(host2.failed, vec![(Id(2), ErrorCode::IoError)]);
        assert_eq!(host2.inner.closed.len(), 3);
    }

    #[test]
    fn stream_read_cancelled_closes_active_http_handle_and_suppresses_reply() {
        let case = load_golden_cases().remove(0);
        let remote = decode_hex(&case.encrypted_mp4_hex);
        let key = decode_key(&case.key_hex);
        let probed = probe_and_plan(&remote);
        let payload = StreamBlobPayload::Ready {
            url: "https://v3.fqnovelvod.com/v.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: Some(key),
            plan_bytes: probed.plan.to_compact_bytes(),
        };

        let mut state = HongguoStreamState::default();
        let mut host = StreamMockHost::default();
        init_stream_store(&mut state, &mut host, &payload);

        // Start a remote read inside mdat.
        let read_start = case.expected_virtual_size - 80;
        let cmds = state
            .handle_event(&mut host, stream_read_event(77, read_start, 80))
            .unwrap();
        assert!(cmds.is_empty());
        let (http_start_op, task) = host.inner.pop();
        assert!(matches!(task, Task::HttpStart { .. }));

        // Deliver HTTP 206 response so StreamStore holds an open stream_handle and submits HttpRead.
        let stream_handle = Id(9001);
        let cmds = state
            .handle_event(
                &mut host,
                completed_ok(
                    http_start_op,
                    json!({
                        "state": "response",
                        "stream_handle": stream_handle,
                        "status": 206,
                        "url": "https://v3.fqnovelvod.com/v.mp4",
                        "headers": [],
                        "written": null
                    }),
                ),
            )
            .unwrap();
        assert!(cmds.is_empty());
        let (http_read_op, read_task) = host.inner.pop();
        assert!(matches!(
            read_task,
            Task::HttpRead { handle, .. } if handle == stream_handle
        ));
        assert_eq!(state.pending_read_count(), 1);

        // Cancel the read before HttpRead completes!
        let cmds = state
            .handle_event(
                &mut host,
                HostEvent::StreamReadCancelled {
                    request_id: Id(77),
                    generation: Generation::default(),
                },
            )
            .unwrap();
        assert!(cmds.is_empty());
        assert_eq!(state.pending_read_count(), 0);
        assert!(
            host.inner.closed.contains(&stream_handle),
            "active HttpHandle must be closed on StreamReadCancelled"
        );

        // Late completion after cancel must NEVER reply or fail and must close any late blob.
        let late_blob = host.blob(b"stale-bytes").unwrap();
        let cmds = state
            .handle_event(
                &mut host,
                completed_ok(
                    http_read_op,
                    json!({
                        "eof": true,
                        "text": null,
                        "blob": late_blob
                    }),
                ),
            )
            .unwrap();
        assert!(cmds.is_empty());
        assert!(host.replied.is_empty());
        assert!(host.failed.is_empty());
        assert!(host.inner.closed.contains(&late_blob));
    }

    #[test]
    fn lazy_probe_fallback_fetches_moov_builds_plan_and_serves_concurrent_reads() {
        let case = load_golden_cases().remove(1); // mdat_before_moov_avc_aac_co64_faststart
        let remote = decode_hex(&case.encrypted_mp4_hex);
        let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
        let key = decode_key(&case.key_hex);
        let probed = probe_and_plan(&remote);

        let payload = StreamBlobPayload::LazyProbe {
            url: "https://v3.fqnovelvod.com/big.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: Some(key),
            total_remote_size: remote.len() as u64,
            expected_virtual_size: case.expected_virtual_size,
            boxes: probed.boxes,
            moov_offset: probed.moov_box.offset,
            moov_size: probed.moov_box.size,
            inline_ftyp: probed.ftyp_bytes,
        };

        let mut state = HongguoStreamState::default();
        let mut host = StreamMockHost::default();
        let mut server = MockHttpServer::new(remote, 96);
        init_stream_store(&mut state, &mut host, &payload);

        // Fire two concurrent StreamReads before moov finishes downloading!
        let cmds1 = state
            .handle_event(&mut host, stream_read_event(1, 0, 128))
            .unwrap();
        let cmds2 = state
            .handle_event(
                &mut host,
                stream_read_event(2, case.expected_virtual_size - 64, 64),
            )
            .unwrap();
        assert!(cmds1.is_empty() && cmds2.is_empty());
        assert_eq!(
            host.inner.tasks.len(),
            1,
            "only 1 moov fetch should be queued"
        );

        server.drive_all(&mut state, &mut host);

        assert!(host.failed.is_empty(), "failures: {:?}", host.failed);
        assert_eq!(host.replied.len(), 2);
        let by_id: BTreeMap<Id, (Vec<u8>, bool)> = host
            .replied
            .drain(..)
            .map(|(id, b, eof)| (id, (b, eof)))
            .collect();
        assert_eq!(by_id[&Id(1)].0, &expected_full[..128]);
        assert!(!by_id[&Id(1)].1);
        assert_eq!(
            by_id[&Id(2)].0,
            &expected_full[(case.expected_virtual_size - 64) as usize..]
        );
        assert!(by_id[&Id(2)].1);
    }

    #[test]
    fn context_changed_clears_stale_state_and_rotates_url_cleanly() {
        let case = load_golden_cases().remove(0);
        let remote = decode_hex(&case.encrypted_mp4_hex);
        let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
        let key = decode_key(&case.key_hex);
        let probed = probe_and_plan(&remote);

        let old_payload = StreamBlobPayload::Ready {
            url: "https://expired.fqnovelvod.com/v.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: Some(key),
            plan_bytes: probed.plan.to_compact_bytes(),
        };
        let new_payload = StreamBlobPayload::Ready {
            url: "https://fresh.fqnovelvod.com/v.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: Some(key),
            plan_bytes: probed.plan.to_compact_bytes(),
        };

        let mut state = HongguoStreamState::default();
        let mut host = StreamMockHost::default();
        init_stream_store(&mut state, &mut host, &old_payload);

        // Start a read on the old URL.
        let read_start = case.expected_virtual_size - 48;
        let cmds = state
            .handle_event(&mut host, stream_read_event(10, read_start, 48))
            .unwrap();
        assert!(cmds.is_empty());
        let (old_op, _) = host.inner.pop();

        // Rotate context before old read finishes.
        let new_blob = host
            .blob(&encode_stream_context(&new_payload).unwrap())
            .unwrap();
        let cmds = state
            .handle_event(
                &mut host,
                HostEvent::StreamContextChanged {
                    session: Id(1),
                    generation: Generation {
                        media: Id(0),
                        seek: Id(0),
                        context: Id(2),
                    },
                    context_blob: new_blob,
                },
            )
            .unwrap();
        assert!(cmds.is_empty());
        assert_eq!(host.failed, vec![(Id(10), ErrorCode::StaleHandle)]);
        host.failed.clear();

        // Late error from old op is cleanly ignored.
        let cmds = state
            .handle_event(&mut host, completed_err(old_op, ErrorCode::Cancelled, None))
            .unwrap();
        assert!(cmds.is_empty());

        // Subsequent read uses the fresh URL and succeeds!
        let mut server = MockHttpServer::new(remote, 128);
        server
            .fail_urls
            .insert("https://expired.fqnovelvod.com/v.mp4".into(), 403);
        let cmds = state
            .handle_event(&mut host, stream_read_event(11, read_start, 48))
            .unwrap();
        assert!(cmds.is_empty());
        server.drive_all(&mut state, &mut host);
        assert!(host.failed.is_empty());
        let (rid, got, eof) = host.replied.pop().unwrap();
        assert_eq!(rid, Id(11));
        assert!(eof);
        assert_eq!(got, &expected_full[read_start as usize..]);
    }

    #[test]
    fn four_concurrent_stream_reads_interleaved_complete_cleanly() {
        let case = load_golden_cases().remove(0);
        let remote = decode_hex(&case.encrypted_mp4_hex);
        let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
        let key = decode_key(&case.key_hex);
        let probed = probe_and_plan(&remote);
        let payload = StreamBlobPayload::Ready {
            url: "https://v3.fqnovelvod.com/concurrent.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: Some(key),
            plan_bytes: probed.plan.to_compact_bytes(),
        };

        let mut state = HongguoStreamState::default();
        let mut host = StreamMockHost::default();
        let mut server = MockHttpServer::new(remote, 41);
        init_stream_store(&mut state, &mut host, &payload);

        let vlen = case.expected_virtual_size;
        let requests = [
            (1u64, vlen - 180, 40u32),
            (2, vlen - 140, 45),
            (3, vlen - 95, 50),
            (4, vlen - 45, 45),
        ];
        for (rid, off, len) in requests {
            let cmds = state
                .handle_event(&mut host, stream_read_event(rid, off, len))
                .unwrap();
            assert!(cmds.is_empty());
        }
        assert_eq!(state.pending_read_count(), 4);
        assert_eq!(host.inner.tasks.len(), 4);

        // Interleave completions in reverse task order to verify per-request isolation.
        host.inner.tasks.make_contiguous().reverse();
        server.drive_all(&mut state, &mut host);

        assert!(host.failed.is_empty());
        assert_eq!(state.pending_read_count(), 0);
        assert_eq!(host.replied.len(), 4);
        let by_id: BTreeMap<Id, (Vec<u8>, bool)> = host
            .replied
            .drain(..)
            .map(|(id, bytes, eof)| (id, (bytes, eof)))
            .collect();
        for (rid, off, len) in requests {
            let (got, eof) = &by_id[&Id(rid)];
            assert_eq!(
                got.as_slice(),
                &expected_full[off as usize..(off + u64::from(len)) as usize]
            );
            assert_eq!(*eof, off + u64::from(len) == vlen);
        }
        assert_eq!(host.inner.closed.len(), server.http_starts);
    }

    #[test]
    fn http_200_full_response_slices_and_decrypts_cleanly() {
        let case = load_golden_cases().remove(0);
        let remote = decode_hex(&case.encrypted_mp4_hex);
        let expected_full = decode_hex(&case.expected_decrypted_full_mp4_hex);
        let key = decode_key(&case.key_hex);
        let probed = probe_and_plan(&remote);
        let payload = StreamBlobPayload::Ready {
            url: "https://v3.fqnovelvod.com/no-range.mp4".into(),
            fallback_urls: Vec::new(),
            headers: Vec::new(),
            key: Some(key),
            plan_bytes: probed.plan.to_compact_bytes(),
        };

        let mut state = HongguoStreamState::default();
        let mut host = StreamMockHost::default();
        init_stream_store(&mut state, &mut host, &payload);

        let read_start = case.expected_virtual_size - 50;
        assert!(
            state
                .handle_event(&mut host, stream_read_event(9, read_start, 50))
                .unwrap()
                .is_empty()
        );
        let (start_op, _) = host.inner.pop();
        let handle = Id(777);
        assert!(
            state
                .handle_event(
                    &mut host,
                    completed_ok(
                        start_op,
                        json!({
                            "state": "response",
                            "stream_handle": handle,
                            "status": 200,
                            "url": "https://v3.fqnovelvod.com/no-range.mp4",
                            "headers": [["content-length", remote.len().to_string()]],
                            "written": null
                        }),
                    ),
                )
                .unwrap()
                .is_empty()
        );
        let (read_op, _) = host.inner.pop();
        let blob = host.blob(&remote).unwrap();
        assert!(
            state
                .handle_event(
                    &mut host,
                    completed_ok(read_op, json!({ "eof": true, "text": null, "blob": blob })),
                )
                .unwrap()
                .is_empty()
        );
        assert!(host.failed.is_empty());
        assert!(host.inner.closed.contains(&handle));
        let (rid, got, eof) = host.replied.pop().unwrap();
        assert_eq!(rid, Id(9));
        assert!(eof);
        assert_eq!(got, &expected_full[read_start as usize..]);
    }

    #[test]
    fn lru_cache_evicts_oldest_blocks_and_respects_16_block_cap() {
        let mut cache = DecryptedChunkCache::default();
        let block_size = DEFAULT_REMOTE_CHUNK_BYTES;
        for i in 0..20u64 {
            cache.insert(i * block_size as u64, vec![i as u8; block_size]);
            assert!(cache.len() <= CACHE_MAX_BLOCKS);
            assert!(cache.total_bytes <= CACHE_MAX_BYTES);
        }
        assert_eq!(cache.len(), CACHE_MAX_BLOCKS);
        // Oldest 4 blocks (0..4) evicted; newest 16 (4..20) remain.
        assert!(cache.get_range(0, 15).is_none());
        let hit = cache
            .get_range(4 * block_size as u64, 4 * block_size as u64 + 7)
            .expect("block 4 still resident");
        assert_eq!(hit, vec![4u8; 8]);
        // Touching block 4 promoted it to MRU, so inserting block 20 evicts block 5 instead!
        cache.insert(20 * block_size as u64, vec![20u8; block_size]);
        assert!(
            cache
                .get_range(4 * block_size as u64, 4 * block_size as u64 + 3)
                .is_some()
        );
        assert!(
            cache
                .get_range(5 * block_size as u64, 5 * block_size as u64 + 3)
                .is_none()
        );
    }
}
