// SPDX-License-Identifier: GPL-3.0-only
//! Signed App requests and parsers for the logged-in account's bookshelf (favorites) and watch
//! history, plus the anonymous batch series metadata used to fill imported favorites.

use std::fmt;

use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

use crate::account::StoredCredential;
use crate::api::{
    APP_VERSION_CODE, APP_VERSION_NAME, HttpFailure, HttpRequestSpec, device_profile_by_id,
    is_allowed_cover_url, normalize_cover_url, sanitize_set_cookies,
};
use crate::crypto::sign_v5::sign_playback_v5;
use crate::state::{DeviceSession, HistoryEntry, SeriesMeta};

/// App API host for bookshelf / history / batch metadata calls.
pub const CLOUD_HOST: &str = "api5-normal-lq.fqnovel.com";
/// Series per batch bookshelf write request.
pub const UPDATE_BATCH: usize = 20;
/// Series per batch metadata request.
///
/// `/novel/player/multi_video_detail/preload/v1` returns each drama's full `video_list`
/// uncompressed (up to ~0.7 MiB for a 655–1000 episode drama), so keeping batches small
/// prevents single responses from exceeding `MAX_API_BODY_BYTES` (8 MiB).
pub const META_BATCH: usize = 4;
/// Server code for an anonymous (not logged in) caller.
pub const CODE_NOT_LOGGED_IN: i64 = 101_144;
/// Server code returned by `multi_video_detail/preload/v1` when every requested series is
/// delisted or unavailable (`debug_info: "pack ret empty"`).
const CODE_SERIES_META_EMPTY: i64 = 101_000;
pub(crate) const MAX_CLOUD_ROWS: usize = 200;

/// Why a cloud call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudError {
    /// The account session was not accepted (expired or never valid for the App API).
    NotLoggedIn,
    Service(i64),
    InvalidList(&'static str),
    OversizedList(&'static str),
    IncompleteBookshelf,
    DeviceUnavailable,
    Http(HttpFailure),
    Other(String),
}

impl std::fmt::Display for CloudError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLoggedIn => f.write_str("not logged in"),
            Self::Service(code) => write!(f, "cloud error {code}"),
            Self::InvalidList(key) => write!(f, "invalid cloud list: {key}"),
            Self::OversizedList(key) => write!(f, "oversized cloud list: {key}"),
            Self::IncompleteBookshelf => f.write_str("incomplete bookshelf"),
            Self::DeviceUnavailable => f.write_str("device session unavailable"),
            Self::Http(err) => err.fmt(f),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

/// One watch-progress row uploaded when an episode starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryUpload {
    pub series_id: String,
    pub vid: String,
    pub episode_index: u32,
    pub episode_count: u32,
    pub position_ms: u64,
    pub duration_ms: u64,
    pub is_multi_season: bool,
    pub season_index: u32,
}

fn is_numeric_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 30 && s.bytes().all(|b| b.is_ascii_digit())
}

fn cloud_query(device: &DeviceSession, extra: &[(&str, String)]) -> Vec<(String, String)> {
    let profile = device_profile_by_id(&device.profile_id);
    let mut pairs: Vec<(String, String)> = [
        ("aid", "8662"),
        ("app_name", "novelread"),
        ("version_code", APP_VERSION_CODE),
        ("version_name", APP_VERSION_NAME),
        ("channel", profile.channel),
        ("device_platform", "android"),
        ("device_type", profile.model),
        ("device_brand", profile.brand),
        ("os_version", profile.os_version),
        ("update_version_code", APP_VERSION_CODE),
        ("manifest_version_code", APP_VERSION_CODE),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    pairs.push(("iid".to_string(), device.install_id.clone()));
    pairs.push(("cdid".to_string(), device.cdid.clone()));
    pairs.push(("device_id".to_string(), device.device_id.clone()));
    for (k, v) in extra {
        pairs.push((k.to_string(), v.clone()));
    }
    pairs
}

/// Account cookies plus this device's identity cookies.
fn cloud_cookie(device: &DeviceSession, cred: Option<&StoredCredential>) -> String {
    let device_cookie =
        sanitize_set_cookies(std::slice::from_ref(&device.cookie), &device.install_id);
    let mut parts: Vec<String> = cred
        .map(|c| {
            c.account_cookie_pairs()
                .map(|(n, v)| format!("{n}={v}"))
                .collect()
        })
        .unwrap_or_default();
    if !device_cookie.is_empty() {
        parts.push(device_cookie);
    }
    parts.join("; ")
}

fn push_header(headers: &mut Vec<(String, String)>, name: &str, value: impl Into<String>) {
    let val = value.into();
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
    {
        *existing = val;
    } else {
        headers.push((name.to_string(), val));
    }
}

fn merge_headers(headers: &mut Vec<(String, String)>, extra: Vec<(String, String)>) {
    for (k, v) in extra {
        push_header(headers, &k, v);
    }
}

fn signed_request(
    device: &DeviceSession,
    cred: Option<&StoredCredential>,
    path: &str,
    extra_query: &[(&str, String)],
    body: Option<Value>,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    let body = body
        .map(|v| serde_json::to_vec(&v).map_err(|e| format!("encode cloud body: {e}")))
        .transpose()?;
    let query = cloud_query(device, extra_query);
    let signed = sign_playback_v5(
        &format!("https://{CLOUD_HOST}{path}"),
        &query,
        body.as_deref(),
        now_ms,
        rng,
    );
    let profile = device_profile_by_id(&device.profile_id);
    let mut headers = vec![
        (
            "User-Agent".to_string(),
            profile.cronet_ua(APP_VERSION_CODE),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("X-SS-DP".to_string(), "8662".to_string()),
        ("Sdk-Version".to_string(), "2".to_string()),
    ];
    if let Some(cred) = cred {
        push_header(&mut headers, "Passport-Sdk-Version", "6031190");
        push_header(&mut headers, "X-Tt-Store-Region", "cn");
        push_header(&mut headers, "X-Tt-Store-Region-Src", "did");
        if let Some(token) = cred.token.as_deref() {
            push_header(&mut headers, "X-Tt-Token", token);
        }
    }
    // `sign_playback_v5` already emits `Content-Type` and `x-ss-stub` for POST bodies;
    // merging case-insensitively guarantees no duplicate headers on the wire.
    merge_headers(&mut headers, signed.headers);
    if body.is_some()
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        push_header(
            &mut headers,
            "Content-Type",
            "application/json; charset=utf-8",
        );
    }
    let cookie = cloud_cookie(device, cred);
    if !cookie.is_empty() {
        push_header(&mut headers, "Cookie", cookie);
    }
    Ok(HttpRequestSpec {
        url: signed.url,
        method: if body.is_some() { "POST" } else { "GET" },
        headers,
        body,
    })
}

/// `GET /reading/bookapi/bookshelf/video/list/v`: the account's favorited series.
pub fn build_bookshelf_list_request(
    device: &DeviceSession,
    cred: &StoredCredential,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    signed_request(
        device,
        Some(cred),
        "/reading/bookapi/bookshelf/video/list/v",
        &[("target_user_id", cred.uid.clone())],
        None,
        now_ms,
        rng,
    )
}

/// `POST /reading/bookapi/bookshelf/video/update/v`: adds (`true`) or removes favorites.
pub fn build_bookshelf_update_request(
    device: &DeviceSession,
    cred: &StoredCredential,
    ops: &[(String, bool)],
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    if ops.is_empty() || ops.iter().any(|(sid, _)| !is_numeric_id(sid)) {
        return Err("invalid bookshelf update".to_string());
    }
    let list: Vec<Value> = ops
        .iter()
        .map(|(sid, add)| {
            json!({
                "book_id": sid,
                "book_type": 2,
                "modify_time": now_ms,
                "video_shelf_operate_type": if *add { 0 } else { 1 },
            })
        })
        .collect();
    let body = json!({
        "is_cancelled": false,
        "shark_extra": {
            "enter_from": "0",
            "previous_page": "0",
            "page_list": "0",
            "is_active_behavior": "1",
            "inactive_type": "0"
        },
        "update_bookshelf_video_list": list,
    });
    signed_request(
        device,
        Some(cred),
        "/reading/bookapi/bookshelf/video/update/v",
        &[],
        Some(body),
        now_ms,
        rng,
    )
}

/// `GET /reading/bookapi/read_history/list/v`: first page of the account's watch history.
pub fn build_history_list_request(
    device: &DeviceSession,
    cred: &StoredCredential,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    signed_request(
        device,
        Some(cred),
        "/reading/bookapi/read_history/list/v",
        &[
            ("limit", "0".to_string()),
            ("offset", "0".to_string()),
            ("book_type", "2".to_string()),
            ("full_field", "false".to_string()),
            ("query_soft_deleted", "false".to_string()),
            ("last_min_read_timestamp_ms", "0".to_string()),
            ("is_first_load", "true".to_string()),
        ],
        None,
        now_ms,
        rng,
    )
}

/// `POST /reading/bookapi/read_history/update/v`: uploads one episode's progress.
pub fn build_history_update_request(
    device: &DeviceSession,
    cred: &StoredCredential,
    row: &HistoryUpload,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    if !is_numeric_id(&row.series_id) || !is_numeric_id(&row.vid) || row.episode_index == 0 {
        return Err("invalid history upload".to_string());
    }
    let book_id: u64 = row
        .series_id
        .trim()
        .parse()
        .map_err(|_| "invalid numeric book_id".to_string())?;
    let vid: u64 = row
        .vid
        .trim()
        .parse()
        .map_err(|_| "invalid numeric vid".to_string())?;
    let body = json!({
        "update_datas": [{
            "book_id": book_id,
            "book_type": 2,
            "vid": vid,
            "vid_index": row.episode_index,
            "chapter_index": 0,
            "current_play_position": row.position_ms,
            "player_accumulate_total_time": row.position_ms,
            "read_timestamp_ms": now_ms,
            "update_timestamp_ms": now_ms,
            "duration": row.duration_ms,
            "episode_cnt": row.episode_count,
            "is_delete": false,
            "is_interactive_game": false,
            "is_listen_mode": false,
            "is_multi_season": u8::from(row.is_multi_season),
            "season_index": row.season_index,
            "digged_count": 0,
            "user_digg": false,
            "origin_novel_book_id": 0,
            "recent_reads": 0,
            "retain_video_play_time": 0,
            "series_play_cnt": 0,
            "tone_id": 0,
            "use_soft_delete": false,
            "meet_guide_comment_tag": false,
            "user_playlet_comment_flag": false
        }]
    });
    signed_request(
        device,
        Some(cred),
        "/reading/bookapi/read_history/update/v",
        &[],
        Some(body),
        now_ms,
        rng,
    )
}

/// `POST /novel/player/multi_video_detail/preload/v1` for up to [`META_BATCH`] series at once.
pub fn build_series_meta_request(
    device: &DeviceSession,
    series_ids: &[String],
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    if series_ids.is_empty()
        || series_ids.len() > META_BATCH
        || series_ids.iter().any(|sid| !is_numeric_id(sid))
    {
        return Err("invalid series metadata batch".to_string());
    }
    let body = json!({
        "dr_scene": "preload",
        "series_id": series_ids.join(","),
        "biz_param": {
            "detail_page_version": 0,
            "disable_digg_stat": true,
            "disable_video_relate_book": true,
            "need_all_video_definition": false,
            "need_mp4_align": false,
            "source": 7,
            "use_os_player": false,
            "use_server_dns": false
        }
    });
    signed_request(
        device,
        None,
        "/novel/player/multi_video_detail/preload/v1",
        &[],
        Some(body),
        now_ms,
        rng,
    )
}

fn json_i64(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_u64(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_id(v: Option<&Value>) -> Option<String> {
    let id = match v? {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.as_u64()?.to_string(),
        _ => return None,
    };
    is_numeric_id(&id).then_some(id)
}

fn json_text(obj: &Value, keys: &[&str]) -> String {
    keys.iter()
        .filter_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or_default()
        .to_string()
}

fn clean_cover(raw: &str) -> String {
    let url = normalize_cover_url(raw);
    if is_allowed_cover_url(&url) {
        url
    } else {
        String::new()
    }
}

/// Seconds-or-milliseconds timestamp to milliseconds.
fn to_ms(ts: u64) -> u64 {
    if ts > 0 && ts < 100_000_000_000 {
        ts * 1000
    } else {
        ts
    }
}

/// Checks the App `{code, message, data}` envelope and returns `data`.
fn cloud_data(body: &[u8]) -> Result<Value, CloudError> {
    let mut root: Value =
        serde_json::from_slice(body).map_err(|_| CloudError::Other("invalid cloud JSON".into()))?;
    let code = json_i64(root.get("code")).unwrap_or(-1);
    if code == CODE_NOT_LOGGED_IN {
        return Err(CloudError::NotLoggedIn);
    }
    if code != 0 {
        // Server messages can echo request values. Only pass the numeric code to logs.
        return Err(CloudError::Service(code));
    }
    Ok(root.get_mut("data").map(Value::take).unwrap_or(Value::Null))
}

/// Parses a write acknowledgement.
pub fn parse_cloud_ack(body: &[u8]) -> Result<(), CloudError> {
    cloud_data(body).map(|_| ())
}

// A bookshelf read drives subsequent writes. Only an explicit empty list or null
// may stand for zero rows, never an absent key or a different response shape.
fn cloud_rows<'a>(data: &'a Value, key: &'static str) -> Result<&'a [Value], CloudError> {
    match data.get(key) {
        Some(Value::Null) => Ok(&[]),
        Some(Value::Array(rows)) if rows.len() <= MAX_CLOUD_ROWS => Ok(rows),
        Some(Value::Array(_)) => Err(CloudError::OversizedList(key)),
        _ => Err(CloudError::InvalidList(key)),
    }
}

/// Parses the bookshelf into `(series_id, collected_at_ms)`, newest first.
pub fn parse_bookshelf_list(body: &[u8]) -> Result<Vec<(String, u64)>, CloudError> {
    let data = cloud_data(body)?;
    // Reconciliation infers removals from absence. A page cannot establish
    // that a series is missing from the full shelf.
    if let Some(more) = data.get("has_more") {
        match more.as_bool() {
            Some(false) => {}
            Some(true) => return Err(CloudError::IncompleteBookshelf),
            None => return Err(CloudError::InvalidList("has_more")),
        }
    }
    let mut out = Vec::new();
    for row in cloud_rows(&data, "video_shelf_info")? {
        let sid = json_id(row.get("series_id"))
            .or_else(|| json_id(row.get("book_id")))
            .ok_or(CloudError::InvalidList("bookshelf row"))?;
        let at = to_ms(json_u64(row.get("collect_time")).unwrap_or(0));
        out.push((sid, at));
    }
    out.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|(sid, _)| seen.insert(sid.clone()));
    Ok(out)
}

/// Parses the first history page into local history rows (deleted rows skipped).
pub fn parse_history_list(body: &[u8]) -> Result<Vec<HistoryEntry>, CloudError> {
    let data = cloud_data(body)?;
    cloud_rows(&data, "data_list")?
        .iter()
        .filter(|row| {
            !row.get("is_delete")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .map(|row| {
            let series_id = json_id(row.get("book_id_str"))
                .or_else(|| json_id(row.get("book_id")))
                .ok_or(CloudError::InvalidList("history row"))?;
            let index = json_u64(row.get("vid_index")).unwrap_or(0).min(100_000) as u32;
            Ok(HistoryEntry {
                series_id,
                title: json_text(row, &["book_name", "series_title"]),
                cover: clean_cover(&json_text(row, &["thumb_url", "cover"])),
                vertical: true,
                episode_count: json_u64(row.get("episode_cnt")).unwrap_or(0).min(100_000) as u32,
                last_vid: json_id(row.get("vid")).unwrap_or_default(),
                last_episode_index: index,
                watched_indices: if index > 0 { vec![index] } else { Vec::new() },
                updated_at_ms: to_ms(json_u64(row.get("read_timestamp_ms")).unwrap_or(0)),
                last_position_ms: json_u64(row.get("current_play_position")).unwrap_or(0),
                is_multi_season: row
                    .get("is_multi_season")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                season_index: json_u64(row.get("season_index"))
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|&n| n > 0 && n <= 1000),
                album_id: json_id(row.get("related_album_id")),
            })
        })
        .collect()
}

/// Parses batch series metadata keyed by series id using a streaming deserializer that skips
/// `video_list` episode payloads and other unused fields to stay well within Wasm memory/CPU
/// budgets even for 1000-episode dramas.
pub fn parse_series_meta(body: &[u8]) -> Result<Vec<SeriesMeta>, CloudError> {
    // Serde's type diagnostics can contain raw values returned by the server.
    let env: SeriesMetaEnvelope = serde_json::from_slice(body)
        .map_err(|_| CloudError::Other("invalid cloud metadata".into()))?;
    let code = env.code.unwrap_or(-1);
    // Metadata is fetched anonymously. Its errors cannot expire the user's session.
    // Upstream returns code 101000 ("pack ret empty") when every series ID in the batch is
    // delisted or unavailable; treat that as an empty metadata result instead of failing sync.
    if code == CODE_SERIES_META_EMPTY
        && env.empty_batch
        && env.metas.as_ref().is_none_or(Vec::is_empty)
    {
        return Ok(Vec::new());
    }
    if code != 0 {
        return Err(CloudError::Service(code));
    }
    env.metas
        .ok_or_else(|| CloudError::Other("missing cloud metadata".into()))
}

#[derive(Default)]
struct FlexI64(Option<i64>);

impl<'de> serde::Deserialize<'de> for FlexI64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexI64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("integer or numeric string")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexI64(Some(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexI64(i64::try_from(v).ok()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexI64(v.trim().parse().ok()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexI64(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexI64(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexI64(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexI64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexI64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexI64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct FlexU64(Option<u64>);

impl<'de> serde::Deserialize<'de> for FlexU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexU64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unsigned integer or numeric string")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexU64(Some(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexU64(u64::try_from(v).ok()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexU64(v.trim().parse().ok()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexU64(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexU64(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexU64(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexU64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexU64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexU64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct FlexStr(Option<String>);

impl<'de> serde::Deserialize<'de> for FlexStr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexStr;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string or ignored JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                Ok(FlexStr((!trimmed.is_empty()).then(|| trimmed.to_string())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    Ok(FlexStr(None))
                } else if trimmed.len() == v.len() {
                    Ok(FlexStr(Some(v)))
                } else {
                    Ok(FlexStr(Some(trimmed.to_string())))
                }
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexStr(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexStr(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexStr(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FlexStr(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FlexStr(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexStr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexStr(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexStr(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct FlexBool(Option<bool>);

impl<'de> serde::Deserialize<'de> for FlexBool {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexBool;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or ignored JSON value")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(FlexBool(Some(v)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexBool(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexBool(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FlexBool(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FlexBool(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexBool(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FlexBool(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexBool(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexBool(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Peeks only `vertical` from the first element of `video_list` and skips the rest in O(1) memory.
#[derive(Default)]
struct FirstEpisodeVertical(Option<bool>);

impl<'de> serde::Deserialize<'de> for FirstEpisodeVertical {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EpVertical(Option<bool>);
        impl<'de> serde::Deserialize<'de> for EpVertical {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = EpVertical;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("episode object")
                    }
                    fn visit_map<A: MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut vertical = None;
                        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                            if key == "vertical" {
                                vertical = map.next_value::<FlexBool>()?.0;
                            } else {
                                map.next_value::<IgnoredAny>()?;
                            }
                        }
                        Ok(EpVertical(vertical))
                    }
                    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                        Ok(EpVertical(None))
                    }
                    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                        Ok(EpVertical(None))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<IgnoredAny>()?.is_some() {}
                        Ok(EpVertical(None))
                    }
                }
                deserializer.deserialize_any(V)
            }
        }

        struct SeqV;
        impl<'de> Visitor<'de> for SeqV {
            type Value = FirstEpisodeVertical;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("video_list array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let first = seq.next_element::<EpVertical>()?.and_then(|ep| ep.0);
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FirstEpisodeVertical(first))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FirstEpisodeVertical(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FirstEpisodeVertical(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FirstEpisodeVertical(None))
            }
        }
        deserializer.deserialize_any(SeqV)
    }
}

#[derive(Default)]
struct RawVideoDataMeta {
    series_title: Option<String>,
    series_name: Option<String>,
    title: Option<String>,
    series_cover: Option<String>,
    cover: Option<String>,
    episode_count: u32,
    vertical: Option<bool>,
    first_ep_vertical: Option<bool>,
    is_multi_season: Option<bool>,
    season_index: Option<u32>,
    related_album_id: Option<String>,
}

impl<'de> serde::Deserialize<'de> for RawVideoDataMeta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawVideoDataMeta;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("video_data object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawVideoDataMeta::default();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "series_title" => out.series_title = map.next_value::<FlexStr>()?.0,
                        "series_name" => out.series_name = map.next_value::<FlexStr>()?.0,
                        "title" => out.title = map.next_value::<FlexStr>()?.0,
                        "series_cover" => out.series_cover = map.next_value::<FlexStr>()?.0,
                        "cover" => out.cover = map.next_value::<FlexStr>()?.0,
                        "episode_cnt" => {
                            out.episode_count =
                                map.next_value::<FlexU64>()?.0.unwrap_or(0).min(100_000) as u32;
                        }
                        "vertical" => out.vertical = map.next_value::<FlexBool>()?.0,
                        "is_multi_season" => out.is_multi_season = map.next_value::<FlexBool>()?.0,
                        "season_index" => {
                            out.season_index = map
                                .next_value::<FlexU64>()?
                                .0
                                .and_then(|n| u32::try_from(n).ok())
                                .filter(|&n| n > 0 && n <= 1000);
                        }
                        "related_album_id" => {
                            out.related_album_id =
                                map.next_value::<FlexStr>()?.0.filter(|s| is_numeric_id(s));
                        }
                        "video_list" => {
                            out.first_ep_vertical = map.next_value::<FirstEpisodeVertical>()?.0;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVideoDataMeta::default())
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVideoDataMeta::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct RawSeriesEntry {
    video_data: Option<RawVideoDataMeta>,
}

impl<'de> serde::Deserialize<'de> for RawSeriesEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawSeriesEntry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("series metadata entry")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut video_data = None;
                let mut unknown_keys = false;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key == "video_data" {
                        video_data = map.next_value::<Option<RawVideoDataMeta>>()?;
                    } else {
                        unknown_keys = true;
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                if unknown_keys && video_data.is_none() {
                    return Err(de::Error::custom("missing series video data"));
                }
                Ok(RawSeriesEntry { video_data })
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawSeriesEntry { video_data: None })
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawSeriesEntry { video_data: None })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("invalid series metadata entry"));
                }
                Ok(RawSeriesEntry { video_data: None })
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct SeriesMetaDataMap(Vec<SeriesMeta>);

impl<'de> serde::Deserialize<'de> for SeriesMetaDataMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SeriesMetaDataMap;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("series metadata map or null")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                let mut unknown_keys = false;
                while let Some(sid) = map.next_key::<String>()? {
                    if !is_numeric_id(&sid) {
                        unknown_keys = true;
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    let entry = map.next_value::<RawSeriesEntry>()?;
                    if let Some(vd) = entry.video_data {
                        let title = vd
                            .series_title
                            .or(vd.series_name)
                            .or(vd.title)
                            .unwrap_or_default();
                        let cover =
                            clean_cover(vd.series_cover.or(vd.cover).as_deref().unwrap_or(""));
                        let album_id = vd.related_album_id;
                        let is_multi_season =
                            vd.is_multi_season.unwrap_or(false) || album_id.is_some();
                        out.push(SeriesMeta {
                            series_id: sid,
                            title,
                            cover,
                            episode_count: vd.episode_count,
                            vertical: vd.vertical.or(vd.first_ep_vertical),
                            is_multi_season,
                            season_index: vd.season_index,
                            album_id,
                        });
                    }
                }
                if unknown_keys && out.is_empty() {
                    return Err(de::Error::custom("missing series metadata entries"));
                }
                Ok(SeriesMetaDataMap(out))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(SeriesMetaDataMap(Vec::new()))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(SeriesMetaDataMap(Vec::new()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("invalid series metadata map"));
                }
                Ok(SeriesMetaDataMap(Vec::new()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct SeriesMetaEnvelope {
    code: Option<i64>,
    empty_batch: bool,
    metas: Option<Vec<SeriesMeta>>,
}

impl<'de> serde::Deserialize<'de> for SeriesMetaEnvelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SeriesMetaEnvelope;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("series metadata response object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = SeriesMetaEnvelope::default();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "code" => out.code = map.next_value::<FlexI64>()?.0,
                        "debug_info" => {
                            out.empty_batch =
                                map.next_value::<FlexStr>()?.0.as_deref() == Some("pack ret empty");
                        }
                        "data" => out.metas = Some(map.next_value::<SeriesMetaDataMap>()?.0),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> DeviceSession {
        DeviceSession {
            device_id: "3427596767620026".into(),
            install_id: "3427596767624122".into(),
            cdid: "11111111-2222-4333-8444-555555555555".into(),
            cookie: "store-region=cn-bj; store-region-src=did; install_id=3427596767624122".into(),
            created_at_ms: 1,
            sticky_video_tab_host: None,
            sticky_host_until_ms: 0,
            profile_id: String::new(),
        }
    }

    fn cred() -> StoredCredential {
        StoredCredential {
            uid: "42".into(),
            cookie: "sessionid=s1; sid_tt=s1; install_id=999".into(),
            token: Some("tok".into()),
        }
    }

    fn rng() -> impl FnMut(&mut [u8]) {
        let mut n = 7u8;
        move |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_mul(31).wrapping_add(17);
                *b = n;
            }
        }
    }

    fn header<'a>(spec: &'a HttpRequestSpec, name: &str) -> Option<&'a str> {
        spec.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn cloud_requests_are_signed_and_carry_account_cookies() {
        let list = build_bookshelf_list_request(&device(), &cred(), 1_796_810_000_000, &mut rng())
            .unwrap();
        assert_eq!(list.method, "GET");
        assert!(list.url.starts_with(
            "https://api5-normal-lq.fqnovel.com/reading/bookapi/bookshelf/video/list/v?"
        ));
        assert!(list.url.contains("target_user_id=42"));
        let cookie = header(&list, "Cookie").unwrap();
        assert!(cookie.starts_with("sessionid=s1; sid_tt=s1; store-region=cn-bj"));
        assert!(cookie.ends_with("install_id=3427596767624122"));
        assert!(!cookie.contains("999"));
        assert_eq!(header(&list, "X-Tt-Token"), Some("tok"));
        assert!(header(&list, "X-Khronos").is_some() || header(&list, "x-khronos").is_some());

        let update = build_bookshelf_update_request(
            &device(),
            &cred(),
            &[("7710503618658454553".into(), true), ("1001".into(), false)],
            1_796_810_000_000,
            &mut rng(),
        )
        .unwrap();
        assert_eq!(update.method, "POST");
        let body: Value = serde_json::from_slice(update.body.as_deref().unwrap()).unwrap();
        let ops = body["update_bookshelf_video_list"].as_array().unwrap();
        assert_eq!(ops[0]["book_id"], "7710503618658454553");
        assert_eq!(ops[0]["video_shelf_operate_type"], 0);
        assert_eq!(ops[1]["video_shelf_operate_type"], 1);
        assert!(build_bookshelf_update_request(&device(), &cred(), &[], 1, &mut rng()).is_err());
        assert!(
            build_bookshelf_update_request(
                &device(),
                &cred(),
                &[("x".into(), true)],
                1,
                &mut rng()
            )
            .is_err()
        );

        let upload = HistoryUpload {
            series_id: "7710503618658454553".into(),
            vid: "7710505458045291545".into(),
            episode_index: 6,
            episode_count: 78,
            position_ms: 0,
            duration_ms: 95_000,
            is_multi_season: false,
            season_index: 0,
        };
        let hist =
            build_history_update_request(&device(), &cred(), &upload, 5, &mut rng()).unwrap();
        let body: Value = serde_json::from_slice(hist.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["update_datas"][0]["vid_index"], 6);
        assert_eq!(body["update_datas"][0]["book_id"], 7710503618658454553u64);
        assert_eq!(body["update_datas"][0]["vid"], 7710505458045291545u64);
        assert_eq!(body["update_datas"][0]["is_multi_season"], 0);
        assert!(build_history_list_request(&device(), &cred(), 5, &mut rng()).is_ok());

        let meta =
            build_series_meta_request(&device(), &["1".into(), "2".into()], 5, &mut rng()).unwrap();
        let body: Value = serde_json::from_slice(meta.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["series_id"], "1,2");
        assert!(header(&meta, "X-Tt-Token").is_none());
        assert!(!header(&meta, "Cookie").unwrap().contains("sessionid"));
        for spec in [&list, &update, &hist, &meta] {
            let mut seen = std::collections::BTreeSet::new();
            for (k, _) in &spec.headers {
                let lower = k.to_ascii_lowercase();
                assert!(seen.insert(lower.clone()), "duplicate header {lower}");
            }
        }
        let too_many: Vec<String> = (0..=META_BATCH).map(|i| (i + 1).to_string()).collect();
        assert!(build_series_meta_request(&device(), &too_many, 5, &mut rng()).is_err());
    }

    #[test]
    fn cloud_lists_require_a_known_shape_but_accept_empty_rows() {
        for empty in ["[]", "null"] {
            let catalog = format!(r#"{{"code":0,"data":{{"video_shelf_info":{empty}}}}}"#);
            let history = format!(r#"{{"code":0,"data":{{"data_list":{empty}}}}}"#);
            assert!(parse_bookshelf_list(catalog.as_bytes()).unwrap().is_empty());
            assert!(parse_history_list(history.as_bytes()).unwrap().is_empty());
        }
        for malformed in [
            r#"{"code":0}"#,
            r#"{"code":0,"data":{}}"#,
            r#"{"code":0,"data":{"video_shelf_info":"private","data_list":{}}}"#,
            r#"{"code":0,"data":{"video_shelf_info":[42],"data_list":[false]}}"#,
        ] {
            assert!(parse_bookshelf_list(malformed.as_bytes()).is_err());
            assert!(parse_history_list(malformed.as_bytes()).is_err());
        }
        let page = br#"{"code":0,"data":{"video_shelf_info":[],"data_list":[],"has_more":true}}"#;
        assert_eq!(
            parse_bookshelf_list(page),
            Err(CloudError::IncompleteBookshelf)
        );
        assert!(parse_history_list(page).unwrap().is_empty());
        assert!(
            parse_bookshelf_list(br#"{"code":0,"data":{"video_shelf_info":[],"has_more":false}}"#)
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_bookshelf_list(
                br#"{"code":0,"data":{"video_shelf_info":[],"has_more":"false"}}"#
            )
            .is_err()
        );
        assert_eq!(parse_cloud_ack(br#"{"code":0}"#), Ok(()));
    }

    #[test]
    fn cloud_list_limit_rejects_partial_merges_before_row_filtering() {
        for count in [MAX_CLOUD_ROWS, MAX_CLOUD_ROWS + 1] {
            let rows: Vec<_> = (1..=count).map(|id| json!({"book_id": id})).collect();
            let body = serde_json::to_vec(&json!({
                "code": 0,
                "data": {"video_shelf_info": rows, "data_list": rows},
            }))
            .unwrap();
            if count == MAX_CLOUD_ROWS {
                assert_eq!(parse_bookshelf_list(&body).unwrap().len(), count);
                assert_eq!(parse_history_list(&body).unwrap().len(), count);
            } else {
                assert!(parse_bookshelf_list(&body).is_err());
                assert!(parse_history_list(&body).is_err());
            }
        }
    }

    #[test]
    fn cloud_metadata_does_not_treat_unexpected_payloads_as_delisted() {
        for empty in ["{}", "[]", "null"] {
            let body = format!(r#"{{"code":0,"data":{empty}}}"#);
            assert!(parse_series_meta(body.as_bytes()).unwrap().is_empty());
        }
        for malformed in [
            r#"{"code":0}"#,
            r#"{"code":0,"data":[{"series_id":"42"}]}"#,
            r#"{"code":0,"data":{"unexpected":"private"}}"#,
            r#"{"code":0,"data":{"42":{"unexpected":"private"}}}"#,
            r#"{"code":0,"data":{"42":["private"]}}"#,
            r#"{"code":0,"data":"private"}"#,
        ] {
            let error = parse_series_meta(malformed.as_bytes()).unwrap_err();
            assert!(!error.to_string().contains("private"));
        }
    }

    #[test]
    fn cloud_responses_parse_and_classify_errors() {
        let shelf =
            br#"{"code":0,"message":"success","data":{"max_bookshelf_cnt":500,"video_shelf_info":[
            {"series_id":"7710503618658454553","collect_time":1796800000},
            {"series_id":7710503618658454554,"collect_time":1796900000000},
            {"series_id":"7710503618658454553","collect_time":1}]}}"#;
        let rows = parse_bookshelf_list(shelf).unwrap();
        assert_eq!(
            rows,
            vec![
                ("7710503618658454554".to_string(), 1_796_900_000_000),
                ("7710503618658454553".to_string(), 1_796_800_000_000),
            ]
        );
        assert_eq!(
            parse_bookshelf_list(br#"{"code":101144,"message":"need login"}"#),
            Err(CloudError::NotLoggedIn)
        );
        assert!(matches!(
            parse_cloud_ack(br#"{"code":5,"message":"bad"}"#),
            Err(CloudError::Service(5))
        ));
        assert_eq!(parse_cloud_ack(br#"{"code":0,"data":{}}"#), Ok(()));

        let history = r#"{"code":0,"data":{"has_more":false,"data_list":[
            {"book_id_str":"7710503618658454553","book_name":"初见玫瑰","thumb_url":"https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image","episode_cnt":78,"vid":"7710505458045291545","vid_index":6,"read_timestamp_ms":1796800000000,"is_delete":false},
            {"book_id_str":"7710503618658454554","is_delete":true},
            {"book_id_str":"7710503618658454555","thumb_url":"https://evil.example/x.png","vid_index":0}]}}"#.as_bytes();
        let rows = parse_history_list(history).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].title, "初见玫瑰");
        assert_eq!(rows[0].last_episode_index, 6);
        assert_eq!(rows[0].watched_indices, vec![6]);
        assert!(rows[0].cover.starts_with("https://"));
        assert!(rows[1].cover.is_empty());

        let meta = r#"{"code":0,"data":{"7710503618658454553":{"video_data":{"series_title":"初见玫瑰","series_cover":"https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image","episode_cnt":78,"vertical":true,"video_list":[{"vid":"1","vertical":false},{"vid":"2"}]}},"7710503618658454554":{"video_data":{"series_title":"流式测试","series_cover":"https://p3-novel.byteimg.com/novel-pic/def~tplv-shrink:640:0.image","episode_cnt":"120","video_list":[{"vid":"1","vertical":false},{"vid":"2","vertical":true}]}},"bogus":{"video_data":{}}}}"#.as_bytes();
        let metas = parse_series_meta(meta).unwrap();
        assert_eq!(metas.len(), 2);
        let first = metas
            .iter()
            .find(|m| m.series_id == "7710503618658454553")
            .unwrap();
        assert_eq!(first.title, "初见玫瑰");
        assert_eq!(first.episode_count, 78);
        assert_eq!(first.vertical, Some(true));
        let second = metas
            .iter()
            .find(|m| m.series_id == "7710503618658454554")
            .unwrap();
        assert_eq!(second.title, "流式测试");
        assert_eq!(second.episode_count, 120);
        assert_eq!(second.vertical, Some(false));

        // A service error must not mark every ID in the batch as unavailable.
        let failure = br#"{"code":101000,"data":{},"message":"private server diagnostic"}"#;
        assert_eq!(parse_series_meta(failure), Err(CloudError::Service(101000)));
        assert_eq!(
            parse_series_meta(br#"{"code":101144}"#),
            Err(CloudError::Service(CODE_NOT_LOGGED_IN))
        );
        assert_eq!(
            parse_cloud_ack(failure).unwrap_err().to_string(),
            "cloud error 101000"
        );

        // Delisted/empty batch code 101000 and null data map resolve to empty metadata.
        assert_eq!(
            parse_series_meta(
                r#"{"code":101000,"data":{},"debug_info":"pack ret empty","message":"服务异常"}"#
                    .as_bytes()
            )
            .unwrap(),
            Vec::new()
        );
        assert_eq!(
            parse_series_meta(br#"{"code":0,"data":null}"#).unwrap(),
            Vec::new()
        );
    }
}
