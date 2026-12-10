// SPDX-License-Identifier: GPL-3.0-only
//! Signed App requests and parsers for the logged-in account's bookshelf (favorites) and watch
//! history, plus the anonymous batch series metadata used to fill imported favorites.

use serde_json::{Value, json};

use crate::account::StoredCredential;
use crate::api::{
    HttpRequestSpec, V5_PLAYBACK_UA, is_allowed_cover_url, normalize_cover_url,
    sanitize_set_cookies,
};
use crate::crypto::sign_v5::sign_playback_v5;
use crate::state::{DeviceSession, HistoryEntry, SeriesMeta};

/// App API host for bookshelf / history / batch metadata calls.
pub const CLOUD_HOST: &str = "api5-normal-lq.fqnovel.com";
/// Series per batch metadata request.
pub const META_BATCH: usize = 20;
/// Server code for an anonymous (not logged in) caller.
pub const CODE_NOT_LOGGED_IN: i64 = 101_144;
const MAX_CLOUD_ROWS: usize = 200;

/// Why a cloud call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudError {
    /// The account session was not accepted (expired or never valid for the App API).
    NotLoggedIn,
    Other(String),
}

impl std::fmt::Display for CloudError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLoggedIn => f.write_str("not logged in"),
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
}

fn is_numeric_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 30 && s.bytes().all(|b| b.is_ascii_digit())
}

fn cloud_query(device: &DeviceSession, extra: &[(&str, String)]) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = [
        ("aid", "8662"),
        ("app_name", "novelread"),
        ("version_code", "73932"),
        ("version_name", "7.3.9.32"),
        ("channel", "vivo_8662_64"),
        ("device_platform", "android"),
        ("device_type", "PGT-AN10"),
        ("os_version", "12"),
        ("update_version_code", "73932"),
        ("manifest_version_code", "73932"),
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
    let mut headers = vec![
        ("User-Agent".to_string(), V5_PLAYBACK_UA.to_string()),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("X-SS-DP".to_string(), "8662".to_string()),
        ("Sdk-Version".to_string(), "2".to_string()),
    ];
    if body.is_some() {
        headers.push((
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ));
    }
    if let Some(cred) = cred {
        headers.push(("Passport-Sdk-Version".to_string(), "6031190".to_string()));
        headers.push(("X-Tt-Store-Region".to_string(), "cn".to_string()));
        headers.push(("X-Tt-Store-Region-Src".to_string(), "did".to_string()));
        if let Some(token) = cred.token.as_deref() {
            headers.push(("X-Tt-Token".to_string(), token.to_string()));
        }
    }
    headers.extend(signed.headers);
    let cookie = cloud_cookie(device, cred);
    if !cookie.is_empty() {
        headers.push(("Cookie".to_string(), cookie));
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
    let body = json!({
        "update_datas": [{
            "book_id": row.series_id,
            "book_type": 2,
            "vid": row.vid,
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
            "is_multi_season": false,
            "season_index": 0,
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
            "disable_digg_stat": false,
            "disable_video_relate_book": false,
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
    let root: Value = serde_json::from_slice(body)
        .map_err(|e| CloudError::Other(format!("cloud invalid JSON: {e}")))?;
    let code = json_i64(root.get("code")).unwrap_or(-1);
    if code == CODE_NOT_LOGGED_IN {
        return Err(CloudError::NotLoggedIn);
    }
    if code != 0 {
        let msg: String = root
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(60)
            .collect();
        return Err(CloudError::Other(format!("cloud error {code}: {msg}")));
    }
    Ok(root.get("data").cloned().unwrap_or(Value::Null))
}

/// Parses a write acknowledgement.
pub fn parse_cloud_ack(body: &[u8]) -> Result<(), CloudError> {
    cloud_data(body).map(|_| ())
}

/// Parses the bookshelf into `(series_id, collected_at_ms)`, newest first.
pub fn parse_bookshelf_list(body: &[u8]) -> Result<Vec<(String, u64)>, CloudError> {
    let data = cloud_data(body)?;
    let mut out: Vec<(String, u64)> = data
        .get("video_shelf_info")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .take(MAX_CLOUD_ROWS)
                .filter_map(|row| {
                    let sid =
                        json_id(row.get("series_id")).or_else(|| json_id(row.get("book_id")))?;
                    let at = to_ms(json_u64(row.get("collect_time")).unwrap_or(0));
                    Some((sid, at))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|(sid, _)| seen.insert(sid.clone()));
    Ok(out)
}

/// Parses the first history page into local history rows (deleted rows skipped).
pub fn parse_history_list(body: &[u8]) -> Result<Vec<HistoryEntry>, CloudError> {
    let data = cloud_data(body)?;
    let rows = data
        .get("data_list")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(rows
        .iter()
        .take(MAX_CLOUD_ROWS)
        .filter(|row| {
            !row.get("is_delete")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .filter_map(|row| {
            let series_id =
                json_id(row.get("book_id_str")).or_else(|| json_id(row.get("book_id")))?;
            let index = json_u64(row.get("vid_index")).unwrap_or(0).min(100_000) as u32;
            Some(HistoryEntry {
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
            })
        })
        .collect())
}

/// Parses batch series metadata keyed by series id.
pub fn parse_series_meta(body: &[u8]) -> Result<Vec<SeriesMeta>, String> {
    let data = cloud_data(body).map_err(|e| e.to_string())?;
    let map = data
        .as_object()
        .ok_or_else(|| "series metadata missing data map".to_string())?;
    Ok(map
        .iter()
        .filter(|(sid, _)| is_numeric_id(sid))
        .filter_map(|(sid, entry)| {
            let vd = entry.get("video_data")?;
            Some(SeriesMeta {
                series_id: sid.clone(),
                title: json_text(vd, &["series_title", "series_name", "title"]),
                cover: clean_cover(&json_text(vd, &["series_cover", "cover"])),
                episode_count: json_u64(vd.get("episode_cnt")).unwrap_or(0).min(100_000) as u32,
                vertical: vd.get("vertical").and_then(Value::as_bool),
            })
        })
        .collect())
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
        };
        let hist =
            build_history_update_request(&device(), &cred(), &upload, 5, &mut rng()).unwrap();
        let body: Value = serde_json::from_slice(hist.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["update_datas"][0]["vid_index"], 6);
        assert_eq!(body["update_datas"][0]["book_id"], "7710503618658454553");
        assert!(build_history_list_request(&device(), &cred(), 5, &mut rng()).is_ok());

        let meta =
            build_series_meta_request(&device(), &["1".into(), "2".into()], 5, &mut rng()).unwrap();
        let body: Value = serde_json::from_slice(meta.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["series_id"], "1,2");
        assert!(header(&meta, "X-Tt-Token").is_none());
        assert!(!header(&meta, "Cookie").unwrap().contains("sessionid"));
        let too_many: Vec<String> = (0..21).map(|i| i.to_string()).collect();
        assert!(build_series_meta_request(&device(), &too_many, 5, &mut rng()).is_err());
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
            Err(CloudError::Other(_))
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

        let meta = r#"{"code":0,"data":{"7710503618658454553":{"video_data":{"series_title":"初见玫瑰","series_cover":"https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image","episode_cnt":78,"vertical":true}},"bogus":{"video_data":{}}}}"#.as_bytes();
        let metas = parse_series_meta(meta).unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].title, "初见玫瑰");
        assert_eq!(metas[0].episode_count, 78);
        assert_eq!(metas[0].vertical, Some(true));
    }
}
