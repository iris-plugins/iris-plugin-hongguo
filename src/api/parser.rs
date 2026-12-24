// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust, zero-WASI response parsers, HTML `_ROUTER_DATA` extractor,
//! search relevance filter, and CENC-aware stream selector for Hongguo.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::api::requests::{chart_selector_pair, is_valid_theme_id};
use crate::api::{
    clean_escaped_url, extract_url_host, is_allowed_fallback_api_url, is_allowed_media_url,
    normalize_cover_url, sanitize_set_cookies,
};
use crate::crypto::spade::{decode_base64_flexible, derive_spade_key};
use crate::crypto::tt_encrypt::{decrypt_spade_url, gzip_decompress};
use crate::state::{
    CategoryFilter, ChartSlug, DanmakuItem, DeviceSession, DramaDetail, DramaSummary, EpisodeInfo,
    FeedCursor, QualityPref,
};

const MAX_DANMAKU_TEXT_CHARS: usize = 200;
const MAX_DANMAKU_OFFSET_MS: u64 = 604_800_000; // 7 days

/// Single video rendition extracted from `video_tab`, `multi_video_model`, or `fallback_api`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCandidate {
    pub main_url: String,
    pub backup_url: Option<String>,
    pub definition: String,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    pub size: Option<u64>,
    pub bitrate: u64,
    pub spade_a: Option<String>,
    pub kid: Option<String>,
    pub encrypted: bool,
}

/// Parsed episode playback model containing candidate renditions and optional fallback API URL.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedPlayModel {
    pub video_id: String,
    pub duration_secs: f64,
    pub url_expire_secs: u64,
    pub fallback_api_url: Option<String>,
    pub candidates: Vec<StreamCandidate>,
}

/// Final compatible stream chosen by [`select_best_stream`], ready for CENC/streaming playback.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedStream {
    pub primary_url: String,
    pub fallback_urls: Vec<String>,
    pub key: Option<[u8; 16]>,
    pub definition: String,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    pub vertical: bool,
    pub duration_secs: f64,
    pub url_expire_secs: u64,
}

/// Normalized feed page returned by rank, category, and search parsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedPageResult {
    pub items: Vec<DramaSummary>,
    pub themes: Vec<CategoryFilter>,
    pub next_cursor: FeedCursor,
}

/// Normalized timed danmaku page returned by [`parse_danmaku_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DanmakuPageResult {
    pub items: Vec<DanmakuItem>,
    pub has_more: bool,
    pub next_offset_ms: u64,
}

/// Decompresses a gzip HTTP body when either gzip magic bytes (`0x1f 0x8b`) or a
/// `Content-Encoding: gzip` header is present (Iris `Task::HttpRead` does not auto-decompress).
pub fn maybe_decompress_body(headers: &[(String, String)], raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let has_gzip_magic = raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b;
    let has_gzip_header = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-encoding") && v.to_ascii_lowercase().contains("gzip")
    });
    if has_gzip_magic || has_gzip_header {
        gzip_decompress(raw)
    } else {
        Ok(raw.to_vec())
    }
}

/// Parses an anonymous `device_register` JSON response + `Set-Cookie` headers into a [`DeviceSession`].
pub fn parse_device_register_response(
    body: &[u8],
    set_cookies: &[String],
    cdid: &str,
    profile_id: &str,
    now_ms: u64,
) -> Result<DeviceSession, String> {
    let root = parse_json_object(body, "device_register")?;
    check_business_code(&root, "device_register")?;

    let device_id = response_numeric_id(&root, "device_id")
        .ok_or_else(|| "device_register response missing valid device_id".to_string())?;
    let install_id = response_numeric_id(&root, "install_id")
        .ok_or_else(|| "device_register response missing valid install_id".to_string())?;
    let cookie = sanitize_set_cookies(set_cookies, &install_id);

    Ok(DeviceSession {
        device_id,
        install_id,
        cdid: cdid.trim().to_string(),
        cookie,
        created_at_ms: now_ms,
        sticky_video_tab_host: None,
        sticky_host_until_ms: 0,
        profile_id: profile_id.trim().to_string(),
    })
}

/// Extracts the balanced JSON object assigned to `window._ROUTER_DATA = {...}` or
/// `_ROUTER_DATA = {...}` inside Hongguo SSR HTML.
pub fn extract_router_data_json(html: &str) -> Result<Value, String> {
    const MARKER: &str = "_ROUTER_DATA";
    let mut search_from = 0usize;
    let mut fallback_value: Option<Value> = None;

    while let Some(rel) = html[search_from..].find(MARKER) {
        let pos = search_from + rel;
        search_from = pos + MARKER.len();

        // Reject partial identifier matches like `MY_ROUTER_DATA`, but allow `window._ROUTER_DATA`
        // and `>_ROUTER_DATA`.
        if pos > 0 {
            let prev = html.as_bytes()[pos - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }

        let after_marker = &html[pos + MARKER.len()..];
        let trimmed_eq = after_marker.trim_start();
        let Some(after_eq) = trimmed_eq.strip_prefix('=') else {
            continue;
        };
        let trimmed_obj = after_eq.trim_start();
        if !trimmed_obj.starts_with('{') {
            continue;
        }
        let start_offset = html.len() - trimmed_obj.len();
        if let Some(json_slice) = extract_balanced_json_object(&html[start_offset..])
            && let Ok(val) = serde_json::from_str::<Value>(json_slice)
            && let Some(obj) = val.as_object()
        {
            if obj.contains_key("loaderData") {
                return Ok(val);
            }
            if !obj.is_empty() && fallback_value.is_none() {
                fallback_value = Some(val);
            }
        }
    }

    fallback_value.ok_or_else(|| "missing _ROUTER_DATA JSON payload in HTML".to_string())
}

/// Parses `https://hongguoduanju.com/` SSR HTML into named home recommendation sections.
pub fn parse_web_home_html(html: &str) -> Result<Vec<(String, Vec<DramaSummary>)>, String> {
    let router = extract_router_data_json(html)?;
    let loader = router
        .get("loaderData")
        .and_then(Value::as_object)
        .ok_or_else(|| "web home HTML missing loaderData".to_string())?;

    let page = loader
        .get("page")
        .and_then(Value::as_object)
        .or_else(|| {
            loader.values().find_map(|v| {
                let obj = v.as_object()?;
                if obj.contains_key("homeSections") || obj.contains_key("bannerList") {
                    Some(obj)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| "web home HTML missing page loaderData".to_string())?;

    let mut sections: Vec<(String, Vec<DramaSummary>)> = Vec::new();

    if let Some(home_sections) = page.get("homeSections").and_then(Value::as_array) {
        for (idx, sec) in home_sections.iter().enumerate() {
            let Some(obj) = sec.as_object() else {
                continue;
            };
            let title = clean_text(
                first_non_empty_str(obj, &["tab_name", "title", "name"])
                    .unwrap_or_else(|| format!("推荐专区 {}", idx + 1)),
            );
            let list = obj
                .get("video_list")
                .or_else(|| obj.get("list"))
                .or_else(|| obj.get("items"))
                .and_then(Value::as_array);
            let Some(arr) = list else {
                continue;
            };
            let items = parse_web_snake_drama_list(arr);
            if !items.is_empty() {
                sections.push((title, items));
            }
        }
    }

    if let Some(banners) = page.get("bannerList").and_then(Value::as_array) {
        let items = parse_web_snake_drama_list(banners);
        if !items.is_empty() {
            sections.push(("焦点推荐".to_string(), items));
        }
    }

    if sections.is_empty() {
        return Err("web home HTML contained no drama sections".to_string());
    }
    Ok(sections)
}

/// Parses `https://hongguoduanju.com/rank/{slug}` SSR HTML into a [`FeedPageResult`].
pub fn parse_web_rank_html(html: &str, chart: ChartSlug) -> Result<FeedPageResult, String> {
    let router = extract_router_data_json(html)?;
    let loader = router
        .get("loaderData")
        .and_then(Value::as_object)
        .ok_or_else(|| "web rank HTML missing loaderData".to_string())?;

    let expected_key = format!("rank_{}/page", chart.web_slug());
    let entry = loader
        .get(&expected_key)
        .and_then(Value::as_object)
        .or_else(|| {
            loader.values().find_map(|v| {
                let obj = v.as_object()?;
                if obj.get("content").and_then(|c| c.get("rankList")).is_some() {
                    Some(obj)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("web rank HTML missing content for {}", chart.as_str()))?;

    let content = entry
        .get("content")
        .and_then(Value::as_object)
        .ok_or_else(|| "web rank HTML missing content object".to_string())?;
    let rank_list = content
        .get("rankList")
        .and_then(Value::as_array)
        .ok_or_else(|| "web rank HTML missing rankList array".to_string())?;

    let mut seen = BTreeSet::new();
    let mut items = Vec::with_capacity(rank_list.len());
    for row in rank_list {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let series_id = first_numeric_id(obj, &["seriesId", "series_id", "id"]);
        let title = clean_text(
            first_non_empty_str(obj, &["title", "series_title", "series_name"]).unwrap_or_default(),
        );
        let Some(series_id) = series_id else {
            continue;
        };
        if title.is_empty() || !seen.insert(series_id.clone()) {
            continue;
        }
        let cover = normalize_cover_url(
            &first_non_empty_str(obj, &["cover", "series_cover"]).unwrap_or_default(),
        );
        let intro = clean_text(
            first_non_empty_str(obj, &["description", "series_intro"]).unwrap_or_default(),
        );
        let episode_count = json_u64(obj.get("episodeCount"))
            .or_else(|| json_u64(obj.get("episode_cnt")))
            .map(|v| v as u32)
            .unwrap_or(0);
        let score = first_non_empty_str(obj, &["scoreText", "score"])
            .map(clean_text)
            .filter(|s| !s.is_empty());
        let heat_text = first_non_empty_str(obj, &["heatText", "primaryMetricText"])
            .map(clean_text)
            .filter(|s| !s.is_empty());
        let tags = extract_tags(obj, 4);

        items.push(DramaSummary {
            series_id,
            title,
            cover,
            intro,
            episode_count,
            score,
            heat_text,
            tags,
            vertical: obj.get("vertical").and_then(Value::as_bool),
            content_type: json_u64(obj.get("content_type")).map(|v| v as u32),
            first_vid: None,
        });
    }

    let pagination = content.get("pagination").and_then(Value::as_object);
    let page_num = pagination
        .and_then(|p| json_u64(p.get("pageNum")))
        .or_else(|| json_u64(entry.get("pageNum")))
        .unwrap_or(1) as u32;
    let total_pages = pagination
        .and_then(|p| json_u64(p.get("totalPages")))
        .unwrap_or(1) as u32;
    let has_next_url = pagination
        .and_then(|p| p.get("nextUrl"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let has_more = !items.is_empty() && (page_num < total_pages || has_next_url) && page_num < 50;

    Ok(FeedPageResult {
        next_cursor: FeedCursor {
            page: page_num.saturating_add(1),
            offset: items.len() as u64,
            has_more,
            ..Default::default()
        },
        items,
        themes: Vec::new(),
    })
}

/// Parses `https://hongguoduanju.com/category/{slug}` SSR HTML into a [`FeedPageResult`].
pub fn parse_web_category_html(html: &str) -> Result<FeedPageResult, String> {
    let router = extract_router_data_json(html)?;
    let loader = router
        .get("loaderData")
        .and_then(Value::as_object)
        .ok_or_else(|| "web category HTML missing loaderData".to_string())?;

    let entry = loader
        .get("category_$")
        .and_then(Value::as_object)
        .or_else(|| {
            loader.values().find_map(|v| {
                let obj = v.as_object()?;
                if obj.contains_key("recommendList") {
                    Some(obj)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| "web category HTML missing category_$ loaderData".to_string())?;

    let recommend_list = entry
        .get("recommendList")
        .and_then(Value::as_array)
        .ok_or_else(|| "web category HTML missing recommendList".to_string())?;
    let items = parse_web_snake_drama_list(recommend_list);

    let mut themes = Vec::new();
    let mut seen_theme = BTreeSet::new();
    if let Some(selectors) = entry.get("selectorList").and_then(Value::as_array) {
        for row in selectors {
            let Some(row_items) = row.get("items").and_then(Value::as_array) else {
                continue;
            };
            for item in row_items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let raw_id =
                    first_non_empty_str(obj, &["selector_item_id", "id"]).unwrap_or_default();
                let id = if is_valid_theme_id(&raw_id) {
                    raw_id
                } else if let Some(cate_id) = obj
                    .get("category_json_ids")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|v| json_str(Some(v)))
                    .filter(|s| {
                        !s.is_empty() && s.len() <= 8 && s.bytes().all(|b| b.is_ascii_digit())
                    })
                {
                    format!("cate_{cate_id}")
                } else {
                    raw_id
                };
                let label = clean_text(
                    first_non_empty_str(obj, &["show_name", "name", "label"]).unwrap_or_default(),
                );
                if !id.is_empty() && !label.is_empty() && seen_theme.insert(id.clone()) {
                    themes.push(CategoryFilter { id, label });
                }
            }
        }
    }

    let pagination = entry.get("pagination").and_then(Value::as_object);
    let page_num = pagination
        .and_then(|p| json_u64(p.get("pageNum")))
        .unwrap_or(1) as u32;
    let total_pages = pagination
        .and_then(|p| json_u64(p.get("totalPages")))
        .unwrap_or(1) as u32;
    let has_more = !items.is_empty() && page_num < total_pages && page_num < 50;

    Ok(FeedPageResult {
        next_cursor: FeedCursor {
            page: page_num.saturating_add(1),
            offset: items.len() as u64,
            has_more,
            ..Default::default()
        },
        items,
        themes,
    })
}

/// Parses a v3-signed App hot-ranking JSON response (`GET /reading/bookapi/bookmall/cell/change/v`).
///
/// Handles `video_data` being either an array or a single object, validates selected chart
/// identity when `cell_selector` is present, filters by chart `content_type`, and parses
/// 19-digit integer or string IDs losslessly.
pub fn parse_app_rank_response(body: &[u8], chart: ChartSlug) -> Result<FeedPageResult, String> {
    let root = parse_json_object(body, "app rank")?;
    if root.get("code").is_none() {
        return Err("app rank response missing code field".to_string());
    }
    check_business_code(&root, "app rank")?;

    let data = root
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| "app rank response missing data object".to_string())?;
    let view = data
        .get("cell_view")
        .and_then(Value::as_object)
        .ok_or_else(|| "app rank response missing cell_view".to_string())?;
    let cell_data = view
        .get("cell_data")
        .and_then(Value::as_array)
        .ok_or_else(|| "app rank response missing cell_data array".to_string())?;

    // Guard against upstream silently substituting another chart.
    let (expected_outer, expected_inner) = chart_selector_pair(chart);
    if let Some(outer_items) = view
        .get("cell_selector")
        .and_then(|cs| cs.get("outer_row"))
        .and_then(|r| r.get("items"))
        .and_then(Value::as_array)
        && let Some(selected) = outer_items
            .iter()
            .find(|item| item.get("is_selected").and_then(Value::as_bool) == Some(true))
    {
        let outer_id = selected
            .get("selector_item_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let inner_id = selected
            .get("sub_cell_selector")
            .and_then(|s| s.get("outer_row"))
            .and_then(|r| r.get("items"))
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|i| i.get("is_selected").and_then(Value::as_bool) == Some(true))
            })
            .and_then(|i| i.get("selector_item_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if outer_id != expected_outer || (!inner_id.is_empty() && inner_id != expected_inner) {
            return Err(format!(
                "app rank selector mismatch: expected ({expected_outer}, {expected_inner}), got ({outer_id}, {inner_id})"
            ));
        }
    }

    let mut rows: Vec<&serde_json::Map<String, Value>> = Vec::new();
    let mut saw_actor_cells = false;
    for cell in cell_data {
        let Some(cell_obj) = cell.as_object() else {
            continue;
        };
        if cell_obj
            .get("ugc_user_data")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        {
            saw_actor_cells = true;
        }
        match cell_obj.get("video_data") {
            Some(Value::Array(arr)) => {
                for v in arr {
                    if let Some(obj) = v.as_object() {
                        rows.push(obj);
                    }
                }
            }
            Some(Value::Object(obj)) => {
                rows.push(obj);
            }
            _ => {}
        }
    }

    if rows.is_empty() && saw_actor_cells {
        return Err("app rank response returned actor chart instead of dramas".to_string());
    }

    let allowed_types: &[u32] = match chart {
        ChartSlug::RecommendDrama
        | ChartSlug::HotDrama
        | ChartSlug::NewDrama
        | ChartSlug::HotSearchDrama
        | ChartSlug::MustWatchDrama
        | ChartSlug::SeriesAlbum => &[1, 1004],
        ChartSlug::HotRealDrama => &[1],
        ChartSlug::HotComicDrama | ChartSlug::HotAiDrama => &[1004],
    };
    let items = parse_app_video_cards(&rows, Some(allowed_types));
    if !rows.is_empty() && items.is_empty() {
        return Err("app rank response contained no valid matching dramas".to_string());
    }

    let has_more_raw = data
        .get("has_more")
        .and_then(Value::as_bool)
        .or_else(|| view.get("has_more").and_then(Value::as_bool))
        .unwrap_or(false);
    let next_offset = json_u64(data.get("next_offset"))
        .or_else(|| json_u64(view.get("next_offset")))
        .unwrap_or(0);
    let session_id = json_str(data.get("session_id"))
        .or_else(|| json_str(view.get("session_id")))
        .unwrap_or_default();
    let has_more =
        has_more_raw && !session_id.is_empty() && session_id.len() <= 4096 && next_offset > 0;

    Ok(FeedPageResult {
        items,
        themes: Vec::new(),
        next_cursor: FeedCursor {
            offset: next_offset,
            session_id,
            has_more,
            ..Default::default()
        },
    })
}

/// Parses a v3-signed App category landpage response (`POST /reading/distribution/category/landpage/v/`).
///
/// Extracts `selector_rows` (`category_dim_theme`) into `themes` and normalizes `video_data` cards.
pub fn parse_app_category_response(body: &[u8]) -> Result<FeedPageResult, String> {
    let root = parse_json_object(body, "app category")?;
    if root.get("code").is_none() {
        return Err("app category response missing code field".to_string());
    }
    check_business_code(&root, "app category")?;

    let data = root
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| "app category response missing data object".to_string())?;
    let video_arr = data
        .get("video_data")
        .and_then(Value::as_array)
        .ok_or_else(|| "app category response missing video_data array".to_string())?;

    let rows: Vec<&serde_json::Map<String, Value>> =
        video_arr.iter().filter_map(Value::as_object).collect();
    let items = parse_app_video_cards(&rows, Some(&[1, 1004]));
    if !rows.is_empty() && items.is_empty() {
        return Err("app category response contained no valid dramas".to_string());
    }

    let mut themes = Vec::new();
    let mut seen_theme = BTreeSet::new();
    if let Some(selector_rows) = data.get("selector_rows").and_then(Value::as_array)
        && let Some(theme_row) = selector_rows
            .iter()
            .find(|row| row.get("type").and_then(Value::as_str) == Some("category_dim_theme"))
        && let Some(theme_items) = theme_row.get("items").and_then(Value::as_array)
    {
        for item in theme_items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let id = json_str(obj.get("selector_item_id")).unwrap_or_default();
            let label = clean_text(json_str(obj.get("show_name")).unwrap_or_default());
            if is_valid_theme_id(&id) && !label.is_empty() && seen_theme.insert(id.clone()) {
                themes.push(CategoryFilter { id, label });
            }
        }
    }

    let has_more_raw = data
        .get("has_more")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let next_offset = json_u64(data.get("next_offset")).unwrap_or(0);
    let session_id = json_str(data.get("session_id")).unwrap_or_default();
    let has_more =
        has_more_raw && !session_id.is_empty() && session_id.len() <= 4096 && next_offset > 0;

    Ok(FeedPageResult {
        items,
        themes,
        next_cursor: FeedCursor {
            offset: next_offset,
            session_id,
            has_more,
            ..Default::default()
        },
    })
}

fn find_cell_video(
    cell: &serde_json::Map<String, Value>,
) -> Option<&serde_json::Map<String, Value>> {
    match cell.get("video_data") {
        Some(Value::Array(arr)) => arr.iter().find_map(|v| {
            let obj = v.as_object()?;
            first_numeric_id(obj, &["series_id"]).map(|_| obj)
        }),
        Some(Value::Object(obj)) => first_numeric_id(obj, &["series_id"]).map(|_| obj),
        _ => None,
    }
}

fn is_unplayable_search_album(video: &serde_json::Map<String, Value>) -> bool {
    if json_u64(video.get("content_type")) == Some(1003) {
        return true;
    }
    video.get("album_info").is_some_and(|v| !v.is_null())
        && first_numeric_id(video, &["vid"]).is_none()
}

/// Parses a v3-signed App search JSON response (`GET /reading/bookapi/search/tab/v`).
///
/// Supports `tab_type=29` (7.3.9.32 feed tab) with fallback to `tab_type=11`, extracts nested
/// `lynx_data.cell_data` cards, skips unplayable `content_type == 1003` albums, promotes alias
/// titles, and cuts off pagination once upstream enters its unrelated recommendation tail.
pub fn parse_app_search_response(body: &[u8], query: &str) -> Result<FeedPageResult, String> {
    let root = parse_json_object(body, "app search")?;
    check_business_code(&root, "app search")?;

    let tabs = root
        .get("search_tabs")
        .and_then(Value::as_array)
        .or_else(|| {
            root.get("data")
                .and_then(|d| d.get("search_tabs"))
                .and_then(Value::as_array)
        })
        .ok_or_else(|| "app search response missing search_tabs".to_string())?;

    let tab = tabs
        .iter()
        .find(|t| json_u64(t.get("tab_type")) == Some(29))
        .or_else(|| {
            tabs.iter()
                .find(|t| json_u64(t.get("tab_type")) == Some(11))
        })
        .and_then(Value::as_object)
        .ok_or_else(|| "app search response missing drama search tab (29/11)".to_string())?;

    let cells = tab
        .get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let filter_by_query = !query.trim().is_empty();
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    let mut top_video_count = 0usize;
    let mut top_matched_count = 0usize;
    let mut trailing_unmatched = 0usize;

    let mut push_candidate = |src_cell: &serde_json::Map<String, Value>,
                              video: &serde_json::Map<String, Value>,
                              nested: bool| {
        if is_unplayable_search_album(video) {
            return;
        }
        let Some(series_id) = first_numeric_id(video, &["series_id"]) else {
            return;
        };
        let highlight_title = src_cell
            .get("search_high_light")
            .and_then(|h| h.get("title"))
            .and_then(|t| t.get("text"))
            .and_then(Value::as_str);
        let base_title = clean_text(
            highlight_title
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .or_else(|| first_non_empty_str(video, &["title", "series_title", "series_name"]))
                .or_else(|| first_non_empty_str(src_cell, &["cell_name"]))
                .unwrap_or_default(),
        );
        let alias_title = clean_text(
            src_cell
                .get("search_high_light")
                .and_then(|h| h.get("alias_name"))
                .and_then(|t| t.get("text"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .or_else(|| first_non_empty_str(video, &["alias_name"]))
                .unwrap_or_default(),
        );
        let title = if !base_title.is_empty()
            && !alias_title.is_empty()
            && (alias_title.starts_with(&base_title) || alias_title.ends_with(&base_title))
        {
            alias_title
        } else {
            base_title
        };
        if title.is_empty() || !seen.insert(series_id.clone()) {
            return;
        }

        if filter_by_query {
            let searchable: [&Value; 8] = [
                video.get("alias_name").unwrap_or(&Value::Null),
                video.get("series_intro").unwrap_or(&Value::Null),
                video.get("video_desc").unwrap_or(&Value::Null),
                src_cell.get("series_intro").unwrap_or(&Value::Null),
                video.get("tags").unwrap_or(&Value::Null),
                video.get("category_list").unwrap_or(&Value::Null),
                video.get("celebrities").unwrap_or(&Value::Null),
                src_cell.get("search_high_light").unwrap_or(&Value::Null),
            ];
            let matched = matches_search_keyword(query, &title, &searchable);
            if !nested {
                top_video_count += 1;
                if matched {
                    top_matched_count += 1;
                    trailing_unmatched = 0;
                } else {
                    trailing_unmatched += 1;
                }
            }
            if !matched {
                return;
            }
        }

        let cover = normalize_cover_url(
            &first_non_empty_str(video, &["cover", "series_cover"]).unwrap_or_default(),
        );
        let intro = clean_text(
            first_non_empty_str(video, &["series_intro", "video_desc"])
                .or_else(|| first_non_empty_str(src_cell, &["series_intro"]))
                .unwrap_or_default(),
        );
        let episode_count = parse_episode_count(video);
        let score = format_score_field(video);
        let heat_text = extract_heat_text(video);
        let tags = extract_tags(video, 4);

        items.push(DramaSummary {
            series_id,
            title,
            cover,
            intro,
            episode_count,
            score,
            heat_text,
            tags,
            vertical: video.get("vertical").and_then(Value::as_bool),
            content_type: json_u64(video.get("content_type")).map(|v| v as u32),
            first_vid: first_numeric_id(video, &["vid"]),
        });
    };

    for cell in cells {
        let Some(cell_obj) = cell.as_object() else {
            continue;
        };
        if let Some(video) = find_cell_video(cell_obj) {
            push_candidate(cell_obj, video, false);
        }

        // Extract nested `lynx_data.cell_data` (may be JSON-encoded string or object) or `cell_data`.
        let parsed_lynx: Option<Value> = match cell_obj.get("lynx_data") {
            Some(Value::String(s)) => serde_json::from_str::<Value>(s).ok(),
            _ => None,
        };
        let lynx_ref = match cell_obj.get("lynx_data") {
            Some(Value::Object(_)) => cell_obj.get("lynx_data"),
            _ => parsed_lynx.as_ref(),
        };
        let sub_cells = lynx_ref
            .and_then(|v| v.get("cell_data"))
            .and_then(Value::as_array)
            .or_else(|| cell_obj.get("cell_data").and_then(Value::as_array));
        if let Some(arr) = sub_cells {
            for sub in arr {
                if let Some(sub_obj) = sub.as_object()
                    && let Some(sub_video) = find_cell_video(sub_obj)
                {
                    push_candidate(sub_obj, sub_video, true);
                }
            }
        }
    }

    let reached_recommendation_tail = filter_by_query
        && (items.is_empty()
            || trailing_unmatched >= 10
            || (trailing_unmatched >= 8 && top_matched_count * 4 <= top_video_count));
    let has_more = !reached_recommendation_tail
        && !items.is_empty()
        && tab.get("has_more").and_then(Value::as_bool) == Some(true);
    let next_offset = json_u64(tab.get("next_offset")).unwrap_or(items.len() as u64);
    let search_id = json_str(tab.get("search_id")).unwrap_or_default();
    let passback = json_str(tab.get("passback")).unwrap_or_default();

    Ok(FeedPageResult {
        items,
        themes: Vec::new(),
        next_cursor: FeedCursor {
            offset: next_offset,
            search_id,
            passback,
            has_more,
            ..Default::default()
        },
    })
}

/// Parses a v5-signed `POST /novel/player/multi_video_detail/preload/v1` response into a
/// [`DramaDetail`] with strict `series_id` verification and episodes sorted ascending by `index`.
///
/// Uses streaming typed `serde` deserialization (skipping all unused fields with `IgnoredAny`)
/// so large 655–1,000+ episode payloads stay well inside Iris's 2s Wasm callback deadline.
pub fn parse_detail_preload_response(
    body: &[u8],
    expected_series_id: &str,
) -> Result<DramaDetail, String> {
    let expected = expected_series_id.trim();
    if expected.is_empty() || !expected.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid expected_series_id: {expected_series_id}"));
    }
    if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
        return Err("detail preload response body is empty".to_string());
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    let root = DetailRootSeed { expected }
        .deserialize(&mut de)
        .map_err(|e| format!("detail preload invalid JSON: {e}"))?;
    de.end()
        .map_err(|e| format!("detail preload invalid JSON: {e}"))?;

    if let Some(code) = root.error_code {
        let msg = root.error_msg.unwrap_or_else(|| format!("code={code}"));
        return Err(format!("detail preload rejected by server ({code}: {msg})"));
    }

    if !root.has_data_map {
        return Err("detail preload response missing data map".to_string());
    }

    // Strict series_id lookup: never take an unmatched map entry.
    let entry = root
        .matched_entry
        .ok_or_else(|| format!("detail preload response missing series_id {expected}"))?;
    let mut vd = entry
        .video_data
        .ok_or_else(|| format!("detail preload response missing video_data for {expected}"))?;

    if let Some(actual_id) = vd.series_id_str.0.as_deref().or(vd.series_id.0.as_deref())
        && actual_id != expected
    {
        return Err(format!(
            "detail preload series_id mismatch: expected {expected}, got {actual_id}"
        ));
    }

    let video_list = vd
        .video_list
        .take()
        .ok_or_else(|| "detail preload response missing video_list".to_string())?;

    let raw_series_cover = first_non_empty_opt(&[
        vd.series_cover.0.as_deref(),
        vd.cover_url.0.as_deref(),
        vd.cover.0.as_deref(),
    ]);
    let series_cover = raw_series_cover
        .map(normalize_cover_url)
        .unwrap_or_default();

    let mut episodes = Vec::with_capacity(video_list.len());
    for maybe_ep in video_list {
        let Some(ep) = maybe_ep.0 else {
            continue;
        };
        if let Some(ep_sid) = ep.series_id.0.as_deref()
            && ep_sid != expected
        {
            return Err(format!(
                "detail preload episode belongs to different series: expected {expected}, got {ep_sid}"
            ));
        }
        let Some(vid) = ep.vid.0 else {
            continue;
        };
        let index = ep.vid_index.0.unwrap_or(0) as u32;
        let raw_title = ep.title.0.as_deref().map(clean_text).unwrap_or_default();
        let title = if raw_title.is_empty() {
            if index > 0 {
                format!("第 {index} 集")
            } else {
                format!("第 {} 集", episodes.len() + 1)
            }
        } else {
            raw_title
        };
        let raw_ep_cover = first_non_empty_opt(&[
            ep.cover.0.as_deref(),
            ep.episode_cover.0.as_deref(),
            ep.cover_url.0.as_deref(),
        ]);
        let ep_cover = match raw_ep_cover {
            Some(c) if raw_series_cover == Some(c) && !series_cover.is_empty() => {
                series_cover.clone()
            }
            Some(c) => {
                let norm = normalize_cover_url(c);
                if norm.is_empty() {
                    series_cover.clone()
                } else {
                    norm
                }
            }
            None => series_cover.clone(),
        };
        let duration_secs = ep.duration.0.unwrap_or(0.0).max(0.0);
        let vertical = ep.vertical.0.unwrap_or(true);
        let comment_count = ep.comment_count.0.unwrap_or(0);
        let digg_count = ep.digged_count.0.or(ep.digg_count.0).unwrap_or(0);

        episodes.push(EpisodeInfo {
            vid,
            index,
            title,
            cover: ep_cover,
            duration_secs,
            vertical,
            comment_count,
            digg_count,
        });
    }

    if episodes.is_empty() {
        return Err(format!(
            "detail preload returned empty episode list for {expected}"
        ));
    }

    // Sort ascending by episode index (stable tie-breaker by vid).
    episodes.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.vid.cmp(&b.vid)));

    let title = first_non_empty_opt(&[
        vd.series_title.0.as_deref(),
        vd.series_name.0.as_deref(),
        vd.title.0.as_deref(),
    ])
    .map(clean_text)
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "未命名短剧".to_string());
    let cover = if !series_cover.is_empty() {
        series_cover
    } else {
        episodes
            .first()
            .map(|e| e.cover.clone())
            .unwrap_or_default()
    };
    let intro = first_non_empty_opt(&[vd.series_intro.0.as_deref(), vd.video_desc.0.as_deref()])
        .map(clean_text)
        .unwrap_or_default();
    let episode_count = parse_episode_count_typed(&vd).max(episodes.len() as u32);
    let vertical = vd
        .vertical
        .0
        .unwrap_or_else(|| episodes.first().map(|e| e.vertical).unwrap_or(true));
    let score = format_score_typed(&vd);
    let heat_text = extract_heat_text_typed(&vd);
    let tags = extract_tags_typed(&vd, 6);
    let album_id = vd.related_album_id.0;
    let season_index = vd
        .season_index
        .0
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0 && n <= 1000);
    let is_multi_season = vd.is_multi_season.0.unwrap_or(false) || album_id.is_some();

    Ok(DramaDetail {
        series_id: expected.to_string(),
        title,
        cover,
        intro,
        episode_count,
        vertical,
        score,
        heat_text,
        tags,
        episodes,
        is_multi_season,
        season_index,
        album_id,
    })
}

fn parse_video_model_row(
    row: &serde_json::Map<String, Value>,
    expected_vid: &str,
) -> Result<ResolvedPlayModel, String> {
    let raw_model = row
        .get("video_model")
        .ok_or_else(|| format!("video_tab entry for {expected_vid} missing video_model"))?;

    let parsed_owned: Value;
    let model_obj = match raw_model {
        Value::String(s) => {
            parsed_owned = serde_json::from_str(s)
                .map_err(|e| format!("video_tab video_model JSON string parse error: {e}"))?;
            parsed_owned.as_object().ok_or_else(|| {
                "video_tab video_model string did not decode to JSON object".to_string()
            })?
        }
        Value::Object(obj) => obj,
        _ => return Err("video_tab video_model has unsupported JSON type".to_string()),
    };

    let key_seed = model_obj
        .get("key_seed")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    parse_play_model_object(model_obj, expected_vid, key_seed)
}

fn find_video_model_row<'a>(
    data: &'a serde_json::Map<String, Value>,
    expected_vid: &str,
) -> Option<&'a serde_json::Map<String, Value>> {
    if let Some(vmd) = data.get("video_model_data").and_then(Value::as_object) {
        vmd.get(expected_vid).and_then(Value::as_object)
    } else if let Some(group) = data.get("1004").and_then(Value::as_object) {
        group.get(expected_vid).and_then(Value::as_object)
    } else if let Some(direct_row) = data.get(expected_vid).and_then(Value::as_object) {
        Some(direct_row)
    } else if data.contains_key("video_model") {
        Some(data)
    } else {
        None
    }
}

/// Parses a playback model response from `GET /reading/bookapi/video_tab/multi_video_model/v1/`,
/// `POST /novel/player/multi_video_model/player/v1`, or `POST /novel/player/video_model/v1/`.
///
/// Supports `data.video_model_data[vid].video_model`, `data["1004"][vid].video_model`,
/// `data[vid].video_model`, and `data.video_model` (either JSON string or object), and decodes
/// plain, Base64-encoded, or spade-encrypted (`key_seed`) media URLs.
pub fn parse_video_tab_response(body: &[u8], vid: &str) -> Result<ResolvedPlayModel, String> {
    let expected_vid = vid.trim();
    if expected_vid.is_empty() {
        return Err("vid must not be empty".to_string());
    }

    let root = parse_json_object(body, "video_tab")?;
    check_business_code(&root, "video_tab")?;

    let data = root
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| "video_tab response missing data object".to_string())?;

    let row = find_video_model_row(data, expected_vid)
        .ok_or_else(|| format!("video_tab response missing entry for vid {expected_vid}"))?;
    parse_video_model_row(row, expected_vid)
}

/// Parses a batch `POST /novel/player/multi_video_model/player/v1` response, strictly requiring
/// `primary_vid` while extracting any additional valid prefetched models from `batch_vids`.
pub fn parse_player_v5_batch_response(
    body: &[u8],
    primary_vid: &str,
    batch_vids: &[String],
) -> Result<(ResolvedPlayModel, Vec<(String, ResolvedPlayModel)>), String> {
    let primary = primary_vid.trim();
    if primary.is_empty() {
        return Err("primary_vid must not be empty".to_string());
    }

    let root = parse_json_object(body, "player_v5")?;
    check_business_code(&root, "player_v5")?;

    let data = root
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| "player_v5 response missing data object".to_string())?;

    let primary_row = find_video_model_row(data, primary)
        .ok_or_else(|| format!("player_v5 response missing entry for vid {primary}"))?;
    let primary_model = parse_video_model_row(primary_row, primary)?;

    let mut extras = Vec::new();
    for raw_vid in batch_vids {
        let vid = raw_vid.trim();
        if vid.is_empty() || vid == primary {
            continue;
        }
        if let Some(row) = find_video_model_row(data, vid)
            && let Ok(model) = parse_video_model_row(row, vid)
            && !model.candidates.is_empty()
        {
            extras.push((vid.to_string(), model));
        }
    }

    Ok((primary_model, extras))
}

/// Parses a `fallback_api` (`/video/fplay/...`) JSON response, decrypting `main_url` /
/// `backup_url_1` via `key_seed` when present.
pub fn parse_fallback_play_response(body: &[u8]) -> Result<ResolvedPlayModel, String> {
    let root = parse_json_object(body, "fallback_api")?;
    check_business_code(&root, "fallback_api")?;

    let info = if let Some(video_info) = root.get("video_info").and_then(Value::as_object) {
        check_business_code(video_info, "fallback_api video_info")?;
        video_info
            .get("data")
            .and_then(Value::as_object)
            .ok_or_else(|| "fallback_api video_info missing data object".to_string())?
    } else if let Some(data) = root.get("data").and_then(Value::as_object) {
        data
    } else {
        return Err("fallback_api response missing video_info.data".to_string());
    };

    let key_seed = info
        .get("key_seed")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let model = parse_play_model_object(info, "", key_seed)?;
    if model.candidates.is_empty() {
        return Err("fallback_api response yielded no playable candidates".to_string());
    }
    Ok(model)
}

/// Selects the best compatible stream from `model` according to `pref`.
///
/// Guarantees:
/// - Always excludes `bytevc2` / `bvc2` (and unknown codecs).
/// - Accepts `h264`/`avc*` (rank 0) over `bytevc1`/`hevc`/`h265`/`hvc1`/`hev1` (rank 1).
/// - Honors `QualityPref` target short-side resolution (or highest short-side for `Auto`),
///   falling back to the lowest higher compatible tier when lower tiers are all `bytevc2`.
/// - Deprioritizes `v9-reading-video*` hosts behind non-`v9` CDN URLs.
/// - Derives the 16-byte CENC key from `spade_a` whenever `encrypted == true` (or `spade_a` present).
/// - Validates all returned URLs against [`is_allowed_media_url`].
pub fn select_best_stream(
    model: &ResolvedPlayModel,
    pref: QualityPref,
) -> Result<SelectedStream, String> {
    if model.candidates.is_empty() {
        return Err("play model contains no stream candidates".to_string());
    }

    struct Scored<'a> {
        cand: &'a StreamCandidate,
        codec_rank: u8,
        codec_label: &'static str,
        short_side: u32,
        has_non_v9: bool,
    }

    let mut saw_bytevc2 = false;
    let mut scored: Vec<Scored<'_>> = Vec::new();

    for cand in &model.candidates {
        let lower_codec = cand.codec.trim().to_ascii_lowercase();
        let (codec_rank, codec_label) = match lower_codec.as_str() {
            "h264" | "avc" | "avc1" => (0u8, "h264"),
            s if s.starts_with("avc1.") => (0u8, "h264"),
            "bytevc1" | "hevc" | "h265" | "h265_hvc1" | "hvc1" | "hev1" => (1u8, "hevc"),
            s if s.starts_with("hvc1.") || s.starts_with("hev1.") => (1u8, "hevc"),
            "bytevc2" | "bvc2" => {
                saw_bytevc2 = true;
                continue;
            }
            _ => continue,
        };

        let short_side = candidate_short_side(cand);
        let has_non_v9 = candidate_urls_in_order(cand)
            .into_iter()
            .any(|u| is_allowed_media_url(&u) && !is_v9_throttled_host(&u));

        scored.push(Scored {
            cand,
            codec_rank,
            codec_label,
            short_side,
            has_non_v9,
        });
    }

    if scored.is_empty() {
        if saw_bytevc2 {
            return Err("only unsupported bytevc2 streams available".to_string());
        }
        return Err("no compatible H.264/HEVC stream candidates available".to_string());
    }

    match pref.target_short_side() {
        None => {
            // Auto: highest short-side resolution first, then H.264 > HEVC, then non-v9, then bitrate.
            scored.sort_by(|a, b| {
                b.short_side
                    .cmp(&a.short_side)
                    .then_with(|| a.codec_rank.cmp(&b.codec_rank))
                    .then_with(|| b.has_non_v9.cmp(&a.has_non_v9))
                    .then_with(|| b.cand.bitrate.cmp(&a.cand.bitrate))
            });
        }
        Some(target) => {
            // Capped quality preference: prefer highest compatible rendition <= target;
            // if every <= target rendition was excluded (e.g. ep6 where 360p-720p are bytevc2
            // and only 1080p is bytevc1), fall back gracefully to the smallest > target rendition.
            scored.sort_by(|a, b| {
                let a_fits = a.short_side > 0 && a.short_side <= target;
                let b_fits = b.short_side > 0 && b.short_side <= target;
                b_fits
                    .cmp(&a_fits)
                    .then_with(|| {
                        if a_fits {
                            b.short_side.cmp(&a.short_side)
                        } else {
                            let a_known = a.short_side > 0;
                            let b_known = b.short_side > 0;
                            b_known
                                .cmp(&a_known)
                                .then_with(|| a.short_side.cmp(&b.short_side))
                        }
                    })
                    .then_with(|| a.codec_rank.cmp(&b.codec_rank))
                    .then_with(|| b.has_non_v9.cmp(&a.has_non_v9))
                    .then_with(|| b.cand.bitrate.cmp(&a.cand.bitrate))
            });
        }
    }

    let mut last_err = String::from("no candidate had a valid allowlisted media URL");
    for entry in scored {
        let cand = entry.cand;
        let key = if cand.encrypted {
            let Some(spade) = cand
                .spade_a
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                last_err = "encrypted stream candidate missing spade_a".to_string();
                continue;
            };
            match derive_spade_key(spade) {
                Ok(k) => Some(k),
                Err(e) => {
                    last_err = format!("failed to derive spade_a key: {e}");
                    continue;
                }
            }
        } else if let Some(spade) = cand
            .spade_a
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match derive_spade_key(spade) {
                Ok(k) => Some(k),
                Err(e) => {
                    last_err = format!("failed to derive spade_a key: {e}");
                    continue;
                }
            }
        } else {
            None
        };

        let mut valid_urls = Vec::new();
        for url in candidate_urls_in_order(cand) {
            if is_allowed_media_url(&url) && !valid_urls.contains(&url) {
                valid_urls.push(url);
            }
        }
        if valid_urls.is_empty() {
            last_err = "candidate URLs failed allowlist validation".to_string();
            continue;
        }

        // Deprioritize `v9-reading-video*` hosts behind non-`v9` CDN URLs.
        let (mut ordered, v9_urls): (Vec<String>, Vec<String>) = valid_urls
            .into_iter()
            .partition(|u| !is_v9_throttled_host(u));
        ordered.extend(v9_urls);

        let primary_url = ordered.remove(0);
        let definition = if cand.definition.trim().is_empty() {
            if entry.short_side > 0 {
                format!("{}p", entry.short_side)
            } else {
                "auto".to_string()
            }
        } else {
            cand.definition.trim().to_string()
        };

        return Ok(SelectedStream {
            primary_url,
            fallback_urls: ordered,
            key,
            definition,
            codec: entry.codec_label.to_string(),
            width: cand.width,
            height: cand.height,
            vertical: cand.height > cand.width,
            duration_secs: model.duration_secs,
            url_expire_secs: model.url_expire_secs,
        });
    }

    Err(last_err)
}

/// Parses a timed danmaku response (`POST /novel/commentapi/comment/list/{vid}/v1/`).
pub fn parse_danmaku_response(body: &[u8]) -> Result<DanmakuPageResult, String> {
    let root = parse_json_object(body, "danmaku")?;
    check_business_code(&root, "danmaku")?;

    let Some(data) = root.get("data").and_then(Value::as_object) else {
        return Ok(DanmakuPageResult {
            items: Vec::new(),
            has_more: false,
            next_offset_ms: 0,
        });
    };

    let mut next_ms: Option<u64> = None;
    let mut explicit_has_more: Option<bool> = None;

    if let Some(extra) = data.get("extra").and_then(Value::as_object)
        && let Some(t) = json_u64(extra.get("next_query_danmaku_list_time"))
    {
        next_ms = Some(t);
    }

    if let Some(info) = data.get("common_list_info").and_then(Value::as_object) {
        if let Some(flag) = info.get("has_more") {
            explicit_has_more = parse_loose_bool(flag);
        }
        if let Some(cursor_val) = info.get("cursor") {
            let parsed_cursor: Option<Value> = match cursor_val {
                Value::String(s) if s.trim_start().starts_with('{') => serde_json::from_str(s).ok(),
                Value::Object(_) => Some(cursor_val.clone()),
                _ => None,
            };
            if let Some(cursor_obj) = parsed_cursor.as_ref().and_then(Value::as_object) {
                for key in ["end_offset_time", "next_offset_time", "offset"] {
                    if let Some(cand) = json_u64(cursor_obj.get(key)) {
                        next_ms = Some(next_ms.map_or(cand, |prev| prev.max(cand)));
                        break;
                    }
                }
            }
        }
    }

    let (has_more, next_offset_ms) = if explicit_has_more == Some(false) {
        (false, 0)
    } else {
        let next = next_ms.unwrap_or(0);
        let more = explicit_has_more.unwrap_or(next > 0) && next > 0;
        (more, if more { next } else { 0 })
    };

    let mut items = Vec::new();
    if let Some(rows) = data.get("data_list").and_then(Value::as_array) {
        for row in rows {
            let Some(comment) = row.get("comment").and_then(Value::as_object) else {
                continue;
            };
            let Some(common) = comment.get("common").and_then(Value::as_object) else {
                continue;
            };
            // Only keep approved/visible comments (`status == 1` or `"1"`).
            if let Some(status) = common.get("status") {
                let status_ok = match status {
                    Value::Number(n) => n.as_u64() == Some(1),
                    Value::String(s) => s.trim() == "1",
                    _ => false,
                };
                if !status_ok {
                    continue;
                }
            }

            let raw_text = common
                .get("content")
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let text = clean_control_chars(raw_text);
            if text.is_empty() || text.chars().count() > MAX_DANMAKU_TEXT_CHARS {
                continue;
            }

            let offset_val = comment
                .get("expand")
                .and_then(|e| e.get("offset_time"))
                .or_else(|| comment.get("offset_time"));
            let Some(offset_ms) = parse_nonneg_ms(offset_val) else {
                continue;
            };
            if offset_ms > MAX_DANMAKU_OFFSET_MS {
                continue;
            }

            let likes = comment
                .get("stat")
                .and_then(|s| s.get("digg_count"))
                .and_then(|v| json_u64(Some(v)))
                .unwrap_or(0);

            items.push(DanmakuItem {
                text,
                offset_ms,
                likes,
            });
        }
    }

    items.sort_by_key(|item| item.offset_ms);

    Ok(DanmakuPageResult {
        items,
        has_more,
        next_offset_ms,
    })
}

// ---------------------------------------------------------------------------
// Zero-Value streaming typed deserializers for large detail preload responses
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FlexibleOptString(Option<String>);

impl<'de> Deserialize<'de> for FlexibleOptString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleOptString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string, number, or ignored JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexibleOptString(Some(v.trim().to_string())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.len() == v.len() {
                    Ok(FlexibleOptString(Some(v)))
                } else {
                    Ok(FlexibleOptString(Some(trimmed.to_string())))
                }
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexibleOptString(Some(v.to_string())))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexibleOptString(Some(v.to_string())))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(FlexibleOptString(Some(v.to_string())))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexibleOptString(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptString(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptString(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptString(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptString(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn validate_numeric_id_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 30
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && trimmed.bytes().any(|b| b != b'0')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

#[derive(Default)]
struct FlexibleOptNumericId(Option<String>);

impl<'de> Deserialize<'de> for FlexibleOptNumericId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleOptNumericId;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("numeric ID string or positive integer")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexibleOptNumericId(validate_numeric_id_str(v)))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                if !trimmed.is_empty()
                    && trimmed.len() <= 30
                    && trimmed.bytes().all(|b| b.is_ascii_digit())
                    && trimmed.bytes().any(|b| b != b'0')
                {
                    if trimmed.len() == v.len() {
                        Ok(FlexibleOptNumericId(Some(v)))
                    } else {
                        Ok(FlexibleOptNumericId(Some(trimmed.to_string())))
                    }
                } else {
                    Ok(FlexibleOptNumericId(None))
                }
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexibleOptNumericId((v > 0).then(|| v.to_string())))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexibleOptNumericId((v > 0).then(|| v.to_string())))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexibleOptNumericId(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexibleOptNumericId(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptNumericId(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptNumericId(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptNumericId(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptNumericId(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct FlexibleOptU64(Option<u64>);

impl<'de> Deserialize<'de> for FlexibleOptU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleOptU64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unsigned integer or numeric string")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexibleOptU64(Some(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexibleOptU64(u64::try_from(v).ok()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexibleOptU64(v.trim().parse::<u64>().ok()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexibleOptU64(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexibleOptU64(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptU64(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptU64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptU64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptU64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct FlexibleOptI64(Option<i64>);

impl<'de> Deserialize<'de> for FlexibleOptI64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleOptI64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("signed integer or numeric string")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexibleOptI64(Some(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexibleOptI64(i64::try_from(v).ok()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexibleOptI64(v.trim().parse::<i64>().ok()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexibleOptI64(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexibleOptI64(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptI64(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptI64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptI64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptI64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct FlexibleOptF64(Option<f64>);

impl<'de> Deserialize<'de> for FlexibleOptF64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleOptF64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("finite number or numeric string")
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(FlexibleOptF64(v.is_finite().then_some(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexibleOptF64(Some(v as f64)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexibleOptF64(Some(v as f64)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexibleOptF64(
                    v.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
                ))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexibleOptF64(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptF64(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptF64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptF64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptF64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct FlexibleOptBool(Option<bool>);

impl<'de> Deserialize<'de> for FlexibleOptBool {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleOptBool;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("boolean or ignored JSON value")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(FlexibleOptBool(Some(v)))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FlexibleOptBool(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FlexibleOptBool(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexibleOptBool(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FlexibleOptBool(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptBool(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexibleOptBool(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptBool(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexibleOptBool(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawHotScoreData {
    text: FlexibleOptString,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawSubTitleItem {
    content: FlexibleOptString,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawTagObject {
    name: FlexibleOptString,
    tag_name: FlexibleOptString,
    title: FlexibleOptString,
}

struct RawTagItem(Option<String>);

impl<'de> Deserialize<'de> for RawTagItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawTagItem;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("tag string or tag object")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RawTagItem(Some(v.to_string())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(RawTagItem(Some(v)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name = None;
                let mut tag_name = None;
                let mut title = None;
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    match key.as_ref() {
                        "name" => name = map.next_value::<FlexibleOptString>()?.0,
                        "tag_name" => tag_name = map.next_value::<FlexibleOptString>()?.0,
                        "title" => title = map.next_value::<FlexibleOptString>()?.0,
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let picked = [name, tag_name, title]
                    .into_iter()
                    .flatten()
                    .find(|s| !s.is_empty());
                Ok(RawTagItem(picked))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawTagItem(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawTagItem(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawTagItem(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawTagItem(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawTagItem(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawTagItem(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawTagItem(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDetailEpisode {
    series_id: FlexibleOptNumericId,
    vid: FlexibleOptNumericId,
    vid_index: FlexibleOptU64,
    title: FlexibleOptString,
    cover: FlexibleOptString,
    episode_cover: FlexibleOptString,
    cover_url: FlexibleOptString,
    duration: FlexibleOptF64,
    vertical: FlexibleOptBool,
    comment_count: FlexibleOptU64,
    digged_count: FlexibleOptU64,
    digg_count: FlexibleOptU64,
}

struct RawMaybeEpisode(Option<RawDetailEpisode>);

impl<'de> Deserialize<'de> for RawMaybeEpisode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawMaybeEpisode;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("episode object or ignored value")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let ep = RawDetailEpisode::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(RawMaybeEpisode(Some(ep)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawMaybeEpisode(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawMaybeEpisode(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawMaybeEpisode(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawMaybeEpisode(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawMaybeEpisode(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawMaybeEpisode(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawMaybeEpisode(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawMaybeEpisode(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDetailVideoData {
    series_id: FlexibleOptNumericId,
    series_id_str: FlexibleOptNumericId,
    series_title: FlexibleOptString,
    series_name: FlexibleOptString,
    title: FlexibleOptString,
    series_cover: FlexibleOptString,
    cover_url: FlexibleOptString,
    cover: FlexibleOptString,
    series_intro: FlexibleOptString,
    video_desc: FlexibleOptString,
    episode_cnt: FlexibleOptU64,
    episode_count: FlexibleOptU64,
    #[serde(rename = "episodeCount")]
    episode_count_camel: FlexibleOptU64,
    episode_right_text: FlexibleOptString,
    sub_title: FlexibleOptString,
    vertical: FlexibleOptBool,
    #[serde(rename = "scoreText")]
    score_text: FlexibleOptString,
    score: FlexibleOptString,
    rating: FlexibleOptF64,
    hot_score_data: Option<RawHotScoreData>,
    rec_text: FlexibleOptString,
    #[serde(rename = "heatText")]
    heat_text_camel: FlexibleOptString,
    #[serde(rename = "primaryMetricText")]
    primary_metric_text: FlexibleOptString,
    hot_score: FlexibleOptU64,
    play_cnt: FlexibleOptU64,
    sub_title_list: Option<Vec<RawSubTitleItem>>,
    tags: Option<Vec<RawTagItem>>,
    category_list: Option<Vec<RawTagObject>>,
    category_schema: FlexibleOptString,
    is_multi_season: FlexibleOptBool,
    season_index: FlexibleOptU64,
    related_album_id: FlexibleOptNumericId,
    video_list: Option<Vec<RawMaybeEpisode>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDetailEntry {
    video_data: Option<RawDetailVideoData>,
}

struct DetailDataMapSeed<'a> {
    expected: &'a str,
}

impl<'de> DeserializeSeed<'de> for DetailDataMapSeed<'_> {
    type Value = (bool, Option<RawDetailEntry>);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a> {
            expected: &'a str,
        }
        impl<'de> Visitor<'de> for V<'_> {
            type Value = (bool, Option<RawDetailEntry>);
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("detail data map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut matched = None;
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    if key.as_ref() == self.expected {
                        matched = map.next_value::<Option<RawDetailEntry>>()?;
                    } else if key.as_ref() == "video_data" && matched.is_none() {
                        if let Some(vd) = map.next_value::<Option<RawDetailVideoData>>()? {
                            matched = Some(RawDetailEntry {
                                video_data: Some(vd),
                            });
                        }
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok((true, matched))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok((false, None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok((false, None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok((false, None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok((false, None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok((false, None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok((false, None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok((false, None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok((false, None))
            }
        }
        deserializer.deserialize_any(V {
            expected: self.expected,
        })
    }
}

struct DetailRootParsed {
    error_code: Option<i64>,
    error_msg: Option<String>,
    has_data_map: bool,
    matched_entry: Option<RawDetailEntry>,
}

struct DetailRootSeed<'a> {
    expected: &'a str,
}

impl<'de> DeserializeSeed<'de> for DetailRootSeed<'_> {
    type Value = DetailRootParsed;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a> {
            expected: &'a str,
        }
        impl<'de> Visitor<'de> for V<'_> {
            type Value = DetailRootParsed;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("detail preload response JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut error_code = None;
                let mut error_msg = None;
                let mut has_data_map = false;
                let mut matched_entry = None;

                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    match key.as_ref() {
                        "code" | "Code" | "status_code" => {
                            if let Some(c) = map.next_value::<FlexibleOptI64>()?.0
                                && c != 0
                                && error_code.is_none()
                            {
                                error_code = Some(c);
                            }
                        }
                        "message" | "msg" | "Message" => {
                            if error_msg.is_none() {
                                if let Some(m) = map.next_value::<FlexibleOptString>()?.0
                                    && !m.is_empty()
                                {
                                    error_msg = Some(m);
                                }
                            } else {
                                let _: IgnoredAny = map.next_value()?;
                            }
                        }
                        "data" => {
                            if error_code.is_some() {
                                let _: IgnoredAny = map.next_value()?;
                            } else {
                                let (is_map, entry) = map.next_value_seed(DetailDataMapSeed {
                                    expected: self.expected,
                                })?;
                                has_data_map = is_map;
                                matched_entry = entry;
                            }
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(DetailRootParsed {
                    error_code,
                    error_msg,
                    has_data_map,
                    matched_entry,
                })
            }
        }
        deserializer.deserialize_map(V {
            expected: self.expected,
        })
    }
}

fn first_non_empty_opt<'a>(opts: &[Option<&'a str>]) -> Option<&'a str> {
    opts.iter()
        .copied()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
}

fn parse_episode_count_from_text(text: &str) -> Option<u32> {
    let pos = text.find('集')?;
    let before = &text[..pos];
    let digits_rev: String = before
        .trim_end()
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits_rev.is_empty() {
        return None;
    }
    let digits: String = digits_rev.chars().rev().collect();
    digits.parse::<u32>().ok().filter(|&n| n > 0)
}

fn parse_episode_count_typed(vd: &RawDetailVideoData) -> u32 {
    if let Some(n) = vd
        .episode_cnt
        .0
        .or(vd.episode_count.0)
        .or(vd.episode_count_camel.0)
        && n > 0
    {
        return n as u32;
    }
    for text in [
        vd.episode_right_text.0.as_deref(),
        vd.sub_title.0.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(n) = parse_episode_count_from_text(text) {
            return n;
        }
    }
    0
}

fn format_score_typed(vd: &RawDetailVideoData) -> Option<String> {
    if let Some(s) = first_non_empty_opt(&[vd.score_text.0.as_deref(), vd.score.0.as_deref()]) {
        let cleaned = clean_text(s);
        if !cleaned.is_empty() && cleaned != "0" && cleaned != "0.0" {
            return Some(cleaned);
        }
    }
    if let Some(rating) = vd.rating.0
        && rating > 0.0
    {
        return Some(format!("{rating:.1}"));
    }
    None
}

fn extract_heat_text_typed(vd: &RawDetailVideoData) -> Option<String> {
    if let Some(text) = vd
        .hot_score_data
        .as_ref()
        .and_then(|h| h.text.0.as_deref())
        .map(clean_text)
        .filter(|s| !s.is_empty())
    {
        return Some(text);
    }
    if let Some(text) = first_non_empty_opt(&[
        vd.rec_text.0.as_deref(),
        vd.heat_text_camel.0.as_deref(),
        vd.primary_metric_text.0.as_deref(),
    ])
    .map(clean_text)
    .filter(|s| !s.is_empty())
    {
        return Some(text);
    }
    if let Some(hot) = vd.hot_score.0.filter(|&v| v > 0) {
        return Some(format_cn_count(hot, "热度"));
    }
    if let Some(plays) = vd.play_cnt.0.filter(|&v| v > 0) {
        return Some(format_cn_count(plays, "播放"));
    }
    None
}

fn extract_tags_typed(vd: &RawDetailVideoData, max_tags: usize) -> Vec<String> {
    let mut tags = Vec::new();
    if let Some(arr) = vd.sub_title_list.as_deref() {
        for item in arr {
            if let Some(content) = item.content.0.as_deref() {
                push_unique_tag(&mut tags, content, max_tags);
            }
        }
    }
    if tags.is_empty()
        && let Some(arr) = vd.tags.as_deref()
    {
        for item in arr {
            if let Some(s) = item.0.as_deref() {
                push_unique_tag(&mut tags, s, max_tags);
            }
        }
    }
    if tags.is_empty()
        && let Some(arr) = vd.category_list.as_deref()
    {
        for item in arr {
            if let Some(s) = first_non_empty_opt(&[
                item.name.0.as_deref(),
                item.tag_name.0.as_deref(),
                item.title.0.as_deref(),
            ]) {
                push_unique_tag(&mut tags, s, max_tags);
            }
        }
    }
    if tags.is_empty()
        && let Some(schema_str) = vd.category_schema.0.as_deref()
        && let Ok(arr) = serde_json::from_str::<Vec<RawTagObject>>(schema_str)
    {
        for item in arr {
            if let Some(name) = item.name.0.as_deref() {
                push_unique_tag(&mut tags, name, max_tags);
            }
        }
    }
    tags
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn parse_json_object(body: &[u8], label: &str) -> Result<serde_json::Map<String, Value>, String> {
    if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(format!("{label} response body is empty"));
    }
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("{label} invalid JSON: {e}"))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(format!("{label} response is not a JSON object")),
    }
}

fn check_business_code(obj: &serde_json::Map<String, Value>, label: &str) -> Result<(), String> {
    for key in ["code", "Code", "status_code"] {
        if let Some(v) = obj.get(key) {
            if v.is_null() {
                continue;
            }
            let num = match v {
                Value::Number(n) => n.as_i64(),
                Value::String(s) => s.trim().parse::<i64>().ok(),
                _ => None,
            };
            if let Some(code) = num
                && code != 0
            {
                let msg = first_non_empty_str(obj, &["message", "msg", "Message"])
                    .unwrap_or_else(|| format!("code={code}"));
                return Err(format!("{label} rejected by server ({code}: {msg})"));
            }
        }
    }
    Ok(())
}

fn response_numeric_id(obj: &serde_json::Map<String, Value>, name: &str) -> Option<String> {
    let str_key = format!("{name}_str");
    if let Some(id) = json_numeric_id(obj.get(&str_key)) {
        return Some(id);
    }
    json_numeric_id(obj.get(name))
}

fn json_numeric_id(val: Option<&Value>) -> Option<String> {
    let raw = match val? {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.as_u64()?.to_string(),
        _ => return None,
    };
    if !raw.is_empty()
        && raw.len() <= 30
        && raw.bytes().all(|b| b.is_ascii_digit())
        && raw.bytes().any(|b| b != b'0')
    {
        Some(raw)
    } else {
        None
    }
}

fn first_numeric_id(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(id) = json_numeric_id(obj.get(key)) {
            return Some(id);
        }
    }
    None
}

fn json_str(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn first_non_empty_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(s) = json_str(obj.get(key))
            && !s.is_empty()
        {
            return Some(s);
        }
    }
    None
}

fn json_u64(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn json_f64(val: Option<&Value>) -> Option<f64> {
    match val? {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn parse_nonneg_ms(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u)
            } else {
                let f = n.as_f64()?;
                if f.is_finite() && f >= 0.0 && f <= (u64::MAX as f64) {
                    Some(f as u64)
                } else {
                    None
                }
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(u) = trimmed.parse::<u64>() {
                Some(u)
            } else {
                let f = trimmed.parse::<f64>().ok()?;
                if f.is_finite() && f >= 0.0 && f <= (u64::MAX as f64) {
                    Some(f as u64)
                } else {
                    None
                }
            }
        }
        _ => None,
    }
}

fn parse_loose_bool(val: &Value) -> Option<bool> {
    match val {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|v| v != 0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn extract_balanced_json_object(s: &str) -> Option<&str> {
    if !s.starts_with('{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;

    for (idx, ch) in s.char_indices() {
        if in_string {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else {
            match ch {
                '"' => in_string = true,
                '{' => depth += 1,
                '}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(&s[..=idx]);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn clean_text(raw: impl AsRef<str>) -> String {
    let s = raw.as_ref().trim();
    if !s.contains('<')
        && !s.contains('&')
        && !s.contains("  ")
        && !s.chars().any(|c| c.is_whitespace() && c != ' ')
    {
        return s.to_string();
    }
    let stripped = strip_html_tags(s);
    let decoded = stripped
        .replace("&nbsp;", " ")
        .replace("&NBSP;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#039;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clean_control_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f || ch == '\u{2028}' || ch == '\u{2029}' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn normalize_search_text(raw: &str) -> String {
    let cleaned = clean_text(raw);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        let mapped = match ch {
            '\u{3000}' => ' ',
            '\u{FF01}'..='\u{FF5E}' => char::from_u32((ch as u32) - 0xFEE0).unwrap_or(ch),
            other => other,
        };
        for lc in mapped.to_lowercase() {
            out.push(lc);
        }
    }
    out
}

fn collect_searchable_value(val: &Value, buf: &mut String) {
    match val {
        Value::String(s) => {
            if !s.is_empty() {
                buf.push(' ');
                buf.push_str(&normalize_search_text(s));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_searchable_value(item, buf);
            }
        }
        Value::Object(obj) => {
            for key in ["name", "nickname", "tag_name", "title", "text", "sub_title"] {
                if let Some(v) = obj.get(key) {
                    collect_searchable_value(v, buf);
                }
            }
        }
        _ => {}
    }
}

fn matches_search_keyword(query: &str, title: &str, extra_fields: &[&Value]) -> bool {
    let norm_query = normalize_search_text(query);
    let terms: Vec<&str> = norm_query.split_whitespace().collect();
    if terms.is_empty() {
        return true;
    }
    let mut metadata = normalize_search_text(title);
    for field in extra_fields {
        collect_searchable_value(field, &mut metadata);
    }
    terms.iter().all(|term| metadata.contains(term))
}

fn parse_episode_count(obj: &serde_json::Map<String, Value>) -> u32 {
    if let Some(n) = json_u64(obj.get("episode_cnt"))
        .or_else(|| json_u64(obj.get("episode_count")))
        .or_else(|| json_u64(obj.get("episodeCount")))
        && n > 0
    {
        return n as u32;
    }
    for key in ["episode_right_text", "sub_title"] {
        if let Some(text) = obj.get(key).and_then(Value::as_str)
            && let Some(pos) = text.find('集')
        {
            let before = &text[..pos];
            let digits_rev: String = before
                .trim_end()
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits_rev.is_empty() {
                let digits: String = digits_rev.chars().rev().collect();
                if let Ok(n) = digits.parse::<u32>()
                    && n > 0
                {
                    return n;
                }
            }
        }
    }
    0
}

fn format_score_field(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(s) = first_non_empty_str(obj, &["scoreText", "score"]) {
        let cleaned = clean_text(s);
        if !cleaned.is_empty() && cleaned != "0" && cleaned != "0.0" {
            return Some(cleaned);
        }
    }
    if let Some(rating) = json_f64(obj.get("rating"))
        && rating > 0.0
    {
        return Some(format!("{rating:.1}"));
    }
    None
}

fn extract_heat_text(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(text) = obj
        .get("hot_score_data")
        .and_then(|h| h.get("text"))
        .and_then(Value::as_str)
        .map(clean_text)
        .filter(|s| !s.is_empty())
    {
        return Some(text);
    }
    if let Some(text) = first_non_empty_str(obj, &["rec_text", "heatText", "primaryMetricText"])
        .map(clean_text)
        .filter(|s| !s.is_empty())
    {
        return Some(text);
    }
    if let Some(hot) = json_u64(obj.get("hot_score")).filter(|&v| v > 0) {
        return Some(format_cn_count(hot, "热度"));
    }
    if let Some(plays) = json_u64(obj.get("play_cnt")).filter(|&v| v > 0) {
        return Some(format_cn_count(plays, "播放"));
    }
    None
}

fn format_cn_count(count: u64, suffix: &str) -> String {
    if count >= 100_000_000 {
        format!("{:.1}亿{suffix}", count as f64 / 100_000_000.0)
    } else if count >= 10_000 {
        format!("{}万{suffix}", count / 10_000)
    } else {
        format!("{count}{suffix}")
    }
}

fn push_unique_tag(tags: &mut Vec<String>, raw: &str, max_tags: usize) {
    if tags.len() >= max_tags {
        return;
    }
    let cleaned = clean_text(raw);
    if !cleaned.is_empty() && !tags.contains(&cleaned) {
        tags.push(cleaned);
    }
}

fn extract_tags(obj: &serde_json::Map<String, Value>, max_tags: usize) -> Vec<String> {
    let mut tags = Vec::new();
    if let Some(arr) = obj.get("sub_title_list").and_then(Value::as_array) {
        for item in arr {
            if let Some(content) = item.get("content").and_then(Value::as_str) {
                push_unique_tag(&mut tags, content, max_tags);
            }
        }
    }
    if tags.is_empty()
        && let Some(arr) = obj.get("tags").and_then(Value::as_array)
    {
        for item in arr {
            match item {
                Value::String(s) => push_unique_tag(&mut tags, s, max_tags),
                Value::Object(m) => {
                    if let Some(s) = first_non_empty_str(m, &["name", "tag_name", "title"]) {
                        push_unique_tag(&mut tags, &s, max_tags);
                    }
                }
                _ => {}
            }
        }
    }
    if tags.is_empty()
        && let Some(arr) = obj.get("category_list").and_then(Value::as_array)
    {
        for item in arr {
            if let Some(m) = item.as_object()
                && let Some(s) = first_non_empty_str(m, &["name", "tag_name", "title"])
            {
                push_unique_tag(&mut tags, &s, max_tags);
            }
        }
    }
    if tags.is_empty()
        && let Some(schema_str) = obj.get("category_schema").and_then(Value::as_str)
        && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(schema_str)
    {
        for item in arr {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                push_unique_tag(&mut tags, name, max_tags);
            }
        }
    }
    tags
}

fn parse_web_snake_drama_list(list: &[Value]) -> Vec<DramaSummary> {
    let mut seen = BTreeSet::new();
    let mut items = Vec::with_capacity(list.len());
    for row in list {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let Some(series_id) = first_numeric_id(obj, &["series_id", "seriesId", "id"]) else {
            continue;
        };
        let title = clean_text(
            first_non_empty_str(obj, &["series_name", "series_title", "title"]).unwrap_or_default(),
        );
        if title.is_empty() || !seen.insert(series_id.clone()) {
            continue;
        }
        let cover = normalize_cover_url(
            &first_non_empty_str(obj, &["series_cover", "cover"]).unwrap_or_default(),
        );
        let intro = clean_text(
            first_non_empty_str(obj, &["series_intro", "description"]).unwrap_or_default(),
        );
        let episode_count = parse_episode_count(obj);
        let score = format_score_field(obj);
        let heat_text = extract_heat_text(obj);
        let tags = extract_tags(obj, 4);

        items.push(DramaSummary {
            series_id,
            title,
            cover,
            intro,
            episode_count,
            score,
            heat_text,
            tags,
            vertical: obj.get("vertical").and_then(Value::as_bool),
            content_type: json_u64(obj.get("content_type")).map(|v| v as u32),
            first_vid: first_numeric_id(obj, &["vid"]),
        });
    }
    items
}

fn parse_app_video_cards(
    rows: &[&serde_json::Map<String, Value>],
    allowed_content_types: Option<&[u32]>,
) -> Vec<DramaSummary> {
    let mut seen = BTreeSet::new();
    let mut items = Vec::with_capacity(rows.len());
    for obj in rows {
        let Some(series_id) = first_numeric_id(obj, &["series_id", "series_id_str"]) else {
            continue;
        };
        let content_type = json_u64(obj.get("content_type")).map(|v| v as u32);
        if let Some(allowed) = allowed_content_types {
            match content_type {
                Some(ct) if allowed.contains(&ct) => {}
                Some(_) => continue,
                None => continue,
            }
        }
        let title = clean_text(
            first_non_empty_str(obj, &["title", "series_title", "series_name"]).unwrap_or_default(),
        );
        if title.is_empty() || !seen.insert(series_id.clone()) {
            continue;
        }
        let cover = normalize_cover_url(
            &first_non_empty_str(obj, &["cover", "series_cover"]).unwrap_or_default(),
        );
        let intro = clean_text(
            first_non_empty_str(obj, &["video_desc", "series_intro"]).unwrap_or_default(),
        );
        let episode_count = parse_episode_count(obj);
        let score = format_score_field(obj);
        let heat_text = extract_heat_text(obj);
        let tags = extract_tags(obj, 4);

        items.push(DramaSummary {
            series_id,
            title,
            cover,
            intro,
            episode_count,
            score,
            heat_text,
            tags,
            vertical: obj.get("vertical").and_then(Value::as_bool),
            content_type,
            first_vid: first_numeric_id(obj, &["vid"]),
        });
    }
    items
}

fn extract_fallback_api_url(val: Option<&Value>) -> Option<String> {
    let raw = match val? {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('{') {
                serde_json::from_str::<Value>(trimmed)
                    .ok()
                    .and_then(|v| {
                        v.get("fallback_api")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| trimmed.to_string())
            } else {
                trimmed.to_string()
            }
        }
        Value::Object(obj) => obj
            .get("fallback_api")
            .and_then(Value::as_str)
            .map(str::to_string)?,
        Value::Array(arr) => arr.first()?.as_str()?.to_string(),
        _ => return None,
    };
    let cleaned = clean_escaped_url(&raw);
    if is_allowed_fallback_api_url(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

fn resolve_candidate_url(raw: &str, key_seed: Option<&str>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return Some(clean_escaped_url(trimmed));
    }
    let decoded = decode_base64_flexible(trimmed).ok()?;
    if decoded.is_empty() {
        return None;
    }
    if decoded[0] == 0xa8 {
        let seed = key_seed?;
        return decrypt_spade_url(trimmed, seed)
            .ok()
            .map(|u| clean_escaped_url(&u))
            .filter(|u| !u.is_empty());
    }
    let as_str = std::str::from_utf8(&decoded).ok()?.trim();
    if as_str.starts_with("https://") || as_str.starts_with("http://") {
        Some(clean_escaped_url(as_str))
    } else {
        None
    }
}

fn parse_play_model_object(
    model: &serde_json::Map<String, Value>,
    fallback_vid: &str,
    key_seed: Option<&str>,
) -> Result<ResolvedPlayModel, String> {
    let video_id =
        first_non_empty_str(model, &["video_id"]).unwrap_or_else(|| fallback_vid.to_string());
    let duration_secs = json_f64(model.get("video_duration"))
        .unwrap_or(0.0)
        .max(0.0);
    let url_expire_secs = json_u64(model.get("url_expire")).unwrap_or(0);
    let fallback_api_url = extract_fallback_api_url(model.get("fallback_api"));

    let raw_items: Vec<&serde_json::Map<String, Value>> = match model.get("video_list") {
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_object).collect(),
        Some(Value::Object(map)) => map.values().filter_map(Value::as_object).collect(),
        _ => Vec::new(),
    };

    let mut candidates = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        let meta = item.get("video_meta").and_then(Value::as_object);
        let main_raw = item.get("main_url").and_then(Value::as_str).unwrap_or("");
        let backup_raw = item
            .get("backup_url")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                item.get("backup_url_1")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                item.get("backup_url_list")
                    .and_then(Value::as_array)
                    .and_then(|arr| {
                        arr.iter()
                            .find_map(|v| v.as_str().filter(|s| !s.trim().is_empty()))
                    })
            })
            .unwrap_or("");

        let main_resolved = resolve_candidate_url(main_raw, key_seed);
        let backup_resolved = resolve_candidate_url(backup_raw, key_seed);

        let (main_url, backup_url) = match (main_resolved, backup_resolved) {
            (Some(m), b) => (m, b),
            (None, Some(b)) => (b, None),
            (None, None) => continue,
        };

        let definition = first_non_empty_str(item, &["definition", "quality_desc"])
            .or_else(|| meta.and_then(|m| first_non_empty_str(m, &["definition", "quality_desc"])))
            .unwrap_or_default();
        let codec = first_non_empty_str(item, &["codec_type"])
            .or_else(|| meta.and_then(|m| first_non_empty_str(m, &["codec_type"])))
            .unwrap_or_default()
            .to_ascii_lowercase();

        let (width, height) = extract_dimensions(item, meta);
        let size =
            json_u64(item.get("size")).or_else(|| meta.and_then(|m| json_u64(m.get("size"))));
        let bitrate = json_u64(item.get("bitrate"))
            .or_else(|| meta.and_then(|m| json_u64(m.get("bitrate"))))
            .or_else(|| meta.and_then(|m| json_u64(m.get("real_bitrate"))))
            .unwrap_or(0);

        let enc_info = item.get("encrypt_info").and_then(Value::as_object);
        let spade_a = first_non_empty_str(item, &["spade_a"])
            .or_else(|| enc_info.and_then(|e| first_non_empty_str(e, &["spade_a"])));
        let kid = first_non_empty_str(item, &["kid"])
            .or_else(|| enc_info.and_then(|e| first_non_empty_str(e, &["kid"])));

        let encrypted = if let Some(ei) = enc_info {
            ei.get("encrypt").and_then(parse_loose_bool).unwrap_or(true)
        } else if let Some(flag) = item.get("encrypt").and_then(parse_loose_bool) {
            flag
        } else {
            spade_a.is_some()
        };

        candidates.push(StreamCandidate {
            main_url,
            backup_url,
            definition,
            codec,
            width,
            height,
            size,
            bitrate,
            spade_a,
            kid,
            encrypted,
        });
    }

    if candidates.is_empty() && fallback_api_url.is_none() {
        return Err("video_model has neither video_list candidates nor fallback_api".to_string());
    }

    Ok(ResolvedPlayModel {
        video_id,
        duration_secs,
        url_expire_secs,
        fallback_api_url,
        candidates,
    })
}

fn extract_dimensions(
    item: &serde_json::Map<String, Value>,
    meta: Option<&serde_json::Map<String, Value>>,
) -> (u32, u32) {
    let pairs = [
        (item.get("vwidth"), item.get("vheight")),
        (item.get("width"), item.get("height")),
        (
            meta.and_then(|m| m.get("vwidth")),
            meta.and_then(|m| m.get("vheight")),
        ),
        (
            meta.and_then(|m| m.get("width")),
            meta.and_then(|m| m.get("height")),
        ),
    ];
    for (w_val, h_val) in pairs {
        if let (Some(w), Some(h)) = (json_u64(w_val), json_u64(h_val))
            && w > 0
            && h > 0
        {
            return (w as u32, h as u32);
        }
    }
    (0, 0)
}

fn candidate_short_side(cand: &StreamCandidate) -> u32 {
    if cand.width > 0 && cand.height > 0 {
        return cand.width.min(cand.height);
    }
    let lower = cand.definition.trim().to_ascii_lowercase();
    let digits: String = lower
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if let Ok(n) = digits.parse::<u32>()
        && n > 0
    {
        return n;
    }
    match lower.as_str() {
        "4k" => 2160,
        "2k" => 1440,
        "fhd" | "fullhd" => 1080,
        "hd" => 720,
        "sd" => 480,
        "ld" => 360,
        _ => 0,
    }
}

fn candidate_urls_in_order(cand: &StreamCandidate) -> Vec<String> {
    let mut urls = Vec::with_capacity(2);
    if !cand.main_url.is_empty() {
        urls.push(cand.main_url.clone());
    }
    if let Some(bak) = cand.backup_url.as_ref()
        && !bak.is_empty()
    {
        urls.push(bak.clone());
    }
    urls
}

fn is_v9_throttled_host(url: &str) -> bool {
    extract_url_host(url).is_some_and(|host| host.starts_with("v9-reading-video"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tt_encrypt::{encode_hex_lower, gzip_compress};
    use serde_json::json;

    const GOLDEN_JSON: &str = include_str!("../../tests/fixtures/golden-vectors.json");

    #[test]
    fn maybe_decompress_body_handles_plain_magic_and_header() {
        let plain = br#"{"code":0,"ok":true}"#;
        assert_eq!(maybe_decompress_body(&[], plain).unwrap(), plain);

        let gz = gzip_compress(plain).unwrap();
        // Decompresses by magic bytes even without Content-Encoding header.
        assert_eq!(maybe_decompress_body(&[], &gz).unwrap(), plain);
        // Decompresses with Content-Encoding: gzip header.
        let hdrs = vec![("Content-Encoding".to_string(), "gzip".to_string())];
        assert_eq!(maybe_decompress_body(&hdrs, &gz).unwrap(), plain);
        // Empty body stays empty.
        assert!(maybe_decompress_body(&hdrs, &[]).unwrap().is_empty());
    }

    #[test]
    fn parse_device_register_response_strips_ttreq_and_reads_19_digit_ids() {
        let body = br#"{
            "server_time": 1796799566,
            "device_id": 3427596767620026,
            "install_id": 3427596767624122,
            "device_id_str": "3427596767620026",
            "install_id_str": "3427596767624122"
        }"#;
        let cookies = vec![
            "ttreq=1$secret_token; Path=/".to_string(),
            "store-region=cn-bj; Path=/".to_string(),
            "store-region-src=did; Path=/".to_string(),
            "install_id=3427596767624122; Path=/".to_string(),
        ];
        let sess = parse_device_register_response(
            body,
            &cookies,
            "11111111-2222-4333-8444-555555555555",
            "redmi-25053rt47c",
            1_796_800_000_000,
        )
        .unwrap();
        assert_eq!(sess.device_id, "3427596767620026");
        assert_eq!(sess.install_id, "3427596767624122");
        assert_eq!(sess.profile_id, "redmi-25053rt47c");
        assert!(!sess.cookie.to_ascii_lowercase().contains("ttreq"));
        assert!(sess.cookie.contains("install_id=3427596767624122"));
    }

    #[test]
    fn extract_router_data_handles_strings_braces_escapes_and_both_prefixes() {
        let html_no_window = r#"<html><script>_ROUTER_DATA = {"loaderData":{"page":{"title":"a}b\"c{d","homeSections":[{"tab_name":"热播短剧","video_list":[{"series_id":"7711686067681758270","series_title":"贴地武夫","series_cover":"https://p3-reading-sign.fqnovelpic.com/novel-pic/abc~tplv.heic?x=1","episode_cnt":655}]}]}}};</script><script>try{}catch(e){_ROUTER_DATA={}}</script></html>"#;
        let val = extract_router_data_json(html_no_window).unwrap();
        assert_eq!(val["loaderData"]["page"]["title"], "a}b\"c{d");

        let sections = parse_web_home_html(html_no_window).unwrap();
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].0, "热播短剧");
        assert_eq!(sections[0].1[0].series_id, "7711686067681758270");
        assert_eq!(
            sections[0].1[0].cover,
            "https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image"
        );

        let html_window = r#"<script>window._ROUTER_DATA = {"loaderData":{"rank_hot-drama/page":{"content":{"rankList":[{"seriesId":"7710503618658454553","title":"初见玫瑰","cover":"https://p6-novel.byteimg.com/novel-pic/rose~tplv-shrink:640:0.image","episodeCount":78,"scoreText":"9.4分","heatText":"7271万热度","tags":["都市","甜宠"]}],"pagination":{"pageNum":1,"totalPages":5}}}}};</script>"#;
        let rank = parse_web_rank_html(html_window, ChartSlug::HotDrama).unwrap();
        assert_eq!(rank.items.len(), 1);
        assert_eq!(rank.items[0].title, "初见玫瑰");
        assert_eq!(rank.items[0].episode_count, 78);
        assert!(rank.next_cursor.has_more);
        assert_eq!(rank.next_cursor.page, 2);

        let html_cat = r#"<script>_ROUTER_DATA = {"loaderData":{"category_$":{"recommendList":[{"series_id":"7711953701363010622","series_name":"荣耀归来","series_cover":"https://p6-novel.byteimg.com/novel-pic/xyz~tplv-shrink:640:0.image","episode_cnt":106,"rating":9.3,"tags":["都市"]}],"selectorList":[{"items":[{"selector_item_id":"romance","show_name":"爱情","category_json_ids":["5000"]},{"selector_item_id":"urban","show_name":"都市"}]}],"pagination":{"pageNum":1,"totalPages":34}}}};</script>"#;
        let cat = parse_web_category_html(html_cat).unwrap();
        assert_eq!(cat.items.len(), 1);
        assert_eq!(cat.items[0].score.as_deref(), Some("9.3"));
        assert_eq!(cat.themes.len(), 2);
        assert_eq!(cat.themes[0].id, "cate_5000");
        assert_eq!(cat.themes[0].label, "爱情");
        assert_eq!(cat.themes[1].id, "urban");
        assert_eq!(cat.themes[1].label, "都市");
        assert!(cat.next_cursor.has_more);
    }

    #[test]
    fn parse_app_rank_handles_19_digit_int_and_string_ids_and_object_vs_array_video_data() {
        let raw = r#"{
            "code": 0,
            "data": {
                "has_more": true,
                "next_offset": 10,
                "session_id": "sess_abc",
                "cell_view": {
                    "cell_data": [
                        {
                            "video_data": [
                                {
                                    "series_id": 7711686067681758270,
                                    "vid": 7711686075948747800,
                                    "title": "贴地武夫",
                                    "cover": "https://p3-reading-sign.fqnovelpic.com/novel-pic/d317~tplv.heic?sig=1",
                                    "episode_cnt": 655,
                                    "vertical": false,
                                    "content_type": 1004,
                                    "sub_title_list": [{"content": "玄幻"}]
                                }
                            ]
                        },
                        {
                            "video_data": {
                                "series_id": "7710503618658454553",
                                "vid": "7710505458045291545",
                                "title": "初见玫瑰",
                                "cover": "https://p6-novel.byteimg.com/novel-pic/rose~tplv.heic",
                                "episode_cnt": 78,
                                "vertical": true,
                                "content_type": 1
                            }
                        }
                    ]
                }
            }
        }"#;

        // HotDrama accepts both 1 and 1004.
        let all = parse_app_rank_response(raw.as_bytes(), ChartSlug::HotDrama).unwrap();
        assert_eq!(all.items.len(), 2);
        assert_eq!(all.items[0].series_id, "7711686067681758270");
        assert_eq!(
            all.items[0].first_vid.as_deref(),
            Some("7711686075948747800")
        );
        assert_eq!(all.items[0].vertical, Some(false));
        assert_eq!(all.items[1].series_id, "7710503618658454553");
        assert_eq!(all.items[1].vertical, Some(true));
        assert!(all.next_cursor.has_more);
        assert_eq!(all.next_cursor.offset, 10);
        assert_eq!(all.next_cursor.session_id, "sess_abc");

        // HotRealDrama keeps only content_type == 1.
        let real = parse_app_rank_response(raw.as_bytes(), ChartSlug::HotRealDrama).unwrap();
        assert_eq!(real.items.len(), 1);
        assert_eq!(real.items[0].series_id, "7710503618658454553");
    }

    #[test]
    fn parse_app_category_extracts_themes_and_dramas() {
        let body = json!({
            "code": 0,
            "data": {
                "has_more": true,
                "next_offset": 15,
                "session_id": "cat_sess",
                "selector_rows": [
                    {
                        "type": "genre",
                        "items": [{"selector_item_id": "short_play", "show_name": "真人剧"}]
                    },
                    {
                        "type": "category_dim_theme",
                        "items": [
                            {"selector_item_id": "cate_5000", "show_name": "爱情"},
                            {"selector_item_id": "cate_5004", "show_name": "悬疑"},
                            {"selector_item_id": "invalid_id", "show_name": "忽略"}
                        ]
                    }
                ],
                "video_data": [
                    {
                        "series_id": "7710503618658454553",
                        "title": "初见玫瑰",
                        "cover": "https://p3-reading-sign.fqnovelpic.com/novel-pic/rose~tplv.heic",
                        "episode_cnt": 78,
                        "content_type": 1,
                        "category_schema": "[{\"name\":\"都市爱情\"},{\"name\":\"甜宠\"}]"
                    }
                ]
            }
        });
        let res = parse_app_category_response(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert_eq!(res.themes.len(), 2);
        assert_eq!(res.themes[0].id, "cate_5000");
        assert_eq!(res.themes[0].label, "爱情");
        assert_eq!(res.items.len(), 1);
        assert_eq!(res.items[0].tags, vec!["都市爱情", "甜宠"]);
    }

    #[test]
    fn parse_app_search_supports_tab29_lynx_nested_album_filter_alias_and_tail_cutoff() {
        let body = json!({
            "code": 0,
            "search_tabs": [
                {
                    "tab_type": 29,
                    "has_more": true,
                    "next_offset": 6,
                    "search_id": "s123",
                    "passback": "p456",
                    "data": [
                        {"cell_id": 1, "book_id": "9999999999"},
                        {
                            "search_high_light": {"title": {"text": "<em>初见玫瑰</em>"}},
                            "video_data": [{
                                "series_id": "7710503618658454553",
                                "vid": "7710505458045291545",
                                "title": "初见玫瑰",
                                "alias_name": "初见玫瑰第二季",
                                "cover": "https://p3-reading-sign.fqnovelpic.com/novel-pic/rose~tplv.heic",
                                "episode_cnt": 78
                            }]
                        },
                        {
                            "video_data": [{
                                "series_id": "7710503618658454888",
                                "title": "初见玫瑰合集",
                                "content_type": 1003
                            }]
                        },
                        {
                            "lynx_data": serde_json::to_string(&json!({
                                "cell_data": [{
                                    "video_data": [{
                                        "series_id": "7710503618658454777",
                                        "vid": "7710505458045291777",
                                        "title": "玫瑰恋人",
                                        "episode_cnt": 60
                                    }]
                                }]
                            })).unwrap()
                        },
                        {
                            "video_data": [{
                                "series_id": "7710503618658454999",
                                "vid": "7710505458045291999",
                                "title": "完全不相关短剧",
                                "cover": "https://p3-novel.byteimg.com/novel-pic/玫瑰_url_only~tplv-shrink:640:0.image",
                                "episode_cnt": 100
                            }]
                        }
                    ]
                }
            ]
        });
        let raw = serde_json::to_vec(&body).unwrap();
        let res = parse_app_search_response(&raw, "玫瑰").unwrap();
        assert_eq!(res.items.len(), 2);
        assert_eq!(res.items[0].title, "初见玫瑰第二季");
        assert_eq!(res.items[1].series_id, "7710503618658454777");
        assert!(res.next_cursor.has_more);
        assert_eq!(res.next_cursor.search_id, "s123");
        assert_eq!(res.next_cursor.passback, "p456");
        assert_eq!(res.next_cursor.offset, 6);

        // Searching by numeric series_id must NOT match via series_id or cover URL.
        let by_id = parse_app_search_response(&raw, "7710503618658454999").unwrap();
        assert!(by_id.items.is_empty());
        assert!(!by_id.next_cursor.has_more);
    }

    #[test]
    fn parse_detail_preload_enforces_strict_series_id_and_sorts_episodes() {
        let body = json!({
            "code": 0,
            "data": {
                "7710503618658454553": {
                    "video_data": {
                        "series_id": "7710503618658454553",
                        "series_title": "初见玫瑰",
                        "series_cover": "https://p3-reading-sign.fqnovelpic.com/novel-pic/rose~tplv.heic",
                        "episode_cnt": 3,
                        "is_multi_season": true,
                        "season_index": 2,
                        "related_album_id": 7532136688617786430u64,
                        "video_list": [
                            {"vid": "300", "vid_index": 3, "title": "第三集", "duration": 110, "vertical": true, "comment_count": 50, "digged_count": 500},
                            {"vid": "100", "vid_index": 1, "title": "", "duration": 123, "vertical": true, "comment_count": 8511, "digged_count": 168321},
                            {"vid": "200", "vid_index": 2, "title": "第二集", "duration": 120, "vertical": true}
                        ]
                    }
                }
            }
        });
        let raw = serde_json::to_vec(&body).unwrap();

        let detail = parse_detail_preload_response(&raw, "7710503618658454553").unwrap();
        assert_eq!(detail.title, "初见玫瑰");
        assert!(detail.is_multi_season);
        assert_eq!(detail.season_index, Some(2));
        assert_eq!(detail.album_id.as_deref(), Some("7532136688617786430"));
        assert_eq!(detail.episodes.len(), 3);
        assert_eq!(detail.episodes[0].index, 1);
        assert_eq!(detail.episodes[0].vid, "100");
        assert_eq!(detail.episodes[0].title, "第 1 集");
        assert_eq!(detail.episodes[1].index, 2);
        assert_eq!(detail.episodes[2].index, 3);

        // Mismatched expected_series_id MUST fail closed!
        assert!(parse_detail_preload_response(&raw, "9999999999999999999").is_err());
        // Empty body MUST fail closed!
        assert!(parse_detail_preload_response(&[], "7710503618658454553").is_err());

        // Large 1,000-episode detail payload with heavy unused fields parses cleanly & sorts.
        let mut big_eps = Vec::with_capacity(1000);
        for idx in (1..=1000u32).rev() {
            big_eps.push(json!({
                "vid": 7711686075948740000u64 + u64::from(idx),
                "vid_index": idx,
                "series_id": 7711686067681758270u64,
                "title": format!("第{idx}集"),
                "cover": "https://p3-reading-sign.fqnovelpic.com/novel-pic/shared~tplv.heic?x=1",
                "duration": 120,
                "vertical": false,
                "comment_count": idx,
                "digged_count": idx * 10,
                "unused_nested": {"pallas_fid_labels": "x".repeat(256), "arr": [1, 2, 3, 4, 5]}
            }));
        }
        let big_body = json!({
            "code": 0,
            "data": {
                "9999999999999999999": {"video_data": {"series_title": "ignored"}},
                "7711686067681758270": {
                    "video_data": {
                        "series_id": 7711686067681758270u64,
                        "series_title": "千集长剧",
                        "series_cover": "https://p3-reading-sign.fqnovelpic.com/novel-pic/shared~tplv.heic?x=1",
                        "episode_cnt": 1000,
                        "vertical": false,
                        "hot_score": 57680000,
                        "category_schema": "[{\"name\":\"玄幻\"},{\"name\":\"热血\"}]",
                        "celebrities": [{"nickname": "ignored", "avatar": "https://example.com"}],
                        "video_list": big_eps
                    }
                }
            }
        });
        let big_detail = parse_detail_preload_response(
            &serde_json::to_vec(&big_body).unwrap(),
            "7711686067681758270",
        )
        .unwrap();
        assert_eq!(big_detail.episodes.len(), 1000);
        assert_eq!(big_detail.episodes[0].index, 1);
        assert_eq!(big_detail.episodes[999].index, 1000);
        assert!(!big_detail.vertical);
        assert_eq!(big_detail.tags, vec!["玄幻", "热血"]);
        assert_eq!(big_detail.heat_text.as_deref(), Some("5768万热度"));

        // Direct `data.video_data` layout returned by `POST /novel/player/video_detail/v1/`.
        let direct_body = json!({
            "code": 0,
            "data": {
                "video_data": {
                    "series_id": "7710503618658454553",
                    "series_title": "初见玫瑰",
                    "episode_cnt": 1,
                    "video_list": [
                        {"vid": "100", "vid_index": 1, "series_id": "7710503618658454553", "title": "第一集", "duration": 90, "vertical": true}
                    ]
                }
            }
        });
        let direct_raw = serde_json::to_vec(&direct_body).unwrap();
        let direct_detail =
            parse_detail_preload_response(&direct_raw, "7710503618658454553").unwrap();
        assert_eq!(direct_detail.episodes.len(), 1);
        assert_eq!(direct_detail.episodes[0].vid, "100");
        assert!(parse_detail_preload_response(&direct_raw, "9999999999999999999").is_err());

        // Server error code fails closed even if data is absent.
        let err_body = br#"{"code":103001,"message":"invalid param"}"#;
        let err = parse_detail_preload_response(err_body, "7710503618658454553").unwrap_err();
        assert!(err.contains("103001"));
    }

    #[test]
    fn parse_video_tab_double_json_and_select_best_stream_excludes_bytevc2_and_deprioritizes_v9() {
        let gv: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
        let spade_a = gv["spade_a"][0]["spade_a"].as_str().unwrap();
        let expected_key_hex = gv["spade_a"][0]["expected_key_hex"].as_str().unwrap();

        // Mirrors live ep6 where 360p-720p are bytevc2 and only 1080p is bytevc1,
        // and tests v9-reading-video* deprioritization behind non-v9 backup_url!
        let inner_model = json!({
            "video_id": "v03ebeg10000dc2vqbi7dld5o4tqj730",
            "video_duration": 166.65,
            "url_expire": 1796821369,
            "fallback_api": {"fallback_api": "https://vas-lf-x.snssdk.com/video/fplay/test"},
            "video_list": [
                {
                    "main_url": "https://v5-reading-video-a.qznovelvod.com/720p.mp4",
                    "video_meta": {"definition": "720p", "codec_type": "bytevc2", "vwidth": 720, "vheight": 1280, "bitrate": 212888},
                    "encrypt_info": {"encrypt": true, "spade_a": spade_a}
                },
                {
                    "main_url": "https://v9-reading-video-a.qznovelvod.com/1080p.mp4",
                    "backup_url": "https://v26-reading-videocdn302.qznovelvod.com/1080p.mp4",
                    "video_meta": {"definition": "1080p", "codec_type": "bytevc1", "vwidth": 1080, "vheight": 1920, "bitrate": 391794, "size": 8252728},
                    "encrypt_info": {"encrypt": true, "kid": "6b0d9843f8818b5d6f601662000debeb", "spade_a": spade_a}
                }
            ]
        });

        let outer = json!({
            "code": 0,
            "data": {
                "video_model_data": {
                    "7710505458045291545": {
                        "video_model": serde_json::to_string(&inner_model).unwrap()
                    }
                }
            }
        });

        let model =
            parse_video_tab_response(&serde_json::to_vec(&outer).unwrap(), "7710505458045291545")
                .unwrap();
        assert_eq!(model.candidates.len(), 2);
        assert_eq!(
            model.fallback_api_url.as_deref(),
            Some("https://vas-lf-x.snssdk.com/video/fplay/test")
        );

        // Even with P720 requested, bytevc2 720p MUST be excluded and 1080p bytevc1 selected!
        let selected = select_best_stream(&model, QualityPref::P720).unwrap();
        assert_eq!(selected.definition, "1080p");
        assert_eq!(selected.codec, "hevc");
        assert!(selected.vertical);
        assert_eq!(selected.width, 1080);
        assert_eq!(selected.height, 1920);
        assert_eq!(encode_hex_lower(&selected.key.unwrap()), expected_key_hex);
        // v9-reading-video-a MUST be deprioritized behind v26-reading-videocdn302!
        assert_eq!(
            selected.primary_url,
            "https://v26-reading-videocdn302.qznovelvod.com/1080p.mp4"
        );
        assert_eq!(
            selected.fallback_urls,
            vec!["https://v9-reading-video-a.qznovelvod.com/1080p.mp4"]
        );

        // Also verify object-encoded video_model works identically.
        let outer_obj = json!({
            "code": 0,
            "data": {
                "video_model_data": {
                    "7710505458045291545": {
                        "video_model": inner_model
                    }
                }
            }
        });
        let model_obj = parse_video_tab_response(
            &serde_json::to_vec(&outer_obj).unwrap(),
            "7710505458045291545",
        )
        .unwrap();
        assert_eq!(model_obj.candidates.len(), 2);

        // Verify `multi_video_model/player/v1` (`data["1004"][vid]`) and Base64-encoded URLs.
        use base64::Engine as _;
        let b64_main = base64::engine::general_purpose::STANDARD
            .encode("https://v5-reading-video-b.qznovelvod.com/720p.mp4");
        let b64_bak = base64::engine::general_purpose::STANDARD
            .encode("https://v9-reading-videocdn.qznovelvod.com/720p.mp4");
        let grouped = json!({
            "code": 0,
            "data": {
                "1004": {
                    "7710505458045291545": {
                        "video_model": serde_json::to_string(&json!({
                            "video_id": "v_b64",
                            "video_duration": 90.0,
                            "url_expire": 1798126664,
                            "video_list": [{
                                "definition": "720p",
                                "codec_type": "bytevc1",
                                "vwidth": 720,
                                "vheight": 1280,
                                "bitrate": 400000,
                                "main_url": b64_main,
                                "backup_url_1": b64_bak,
                                "encrypt": true,
                                "spade_a": spade_a
                            }]
                        })).unwrap()
                    }
                }
            }
        });
        let parsed_b64 = parse_video_tab_response(
            &serde_json::to_vec(&grouped).unwrap(),
            "7710505458045291545",
        )
        .unwrap();
        let selected_b64 = select_best_stream(&parsed_b64, QualityPref::Auto).unwrap();
        assert_eq!(
            selected_b64.primary_url,
            "https://v5-reading-video-b.qznovelvod.com/720p.mp4"
        );
        assert_eq!(
            selected_b64.fallback_urls,
            vec!["https://v9-reading-videocdn.qznovelvod.com/720p.mp4"]
        );
    }

    #[test]
    fn parse_fallback_play_response_decrypts_live_golden_key_seed_fixture() {
        let gv: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
        let live = &gv["decrypt_spade_url"]["live"];
        let key_seed = live["key_seed_b64"].as_str().unwrap();
        let cipher = live["ciphertext_b64"].as_str().unwrap();
        let expected_url = live["expected_url"].as_str().unwrap();
        let spade_a = gv["spade_a"][0]["spade_a"].as_str().unwrap();

        let payload = json!({
            "Code": 0,
            "video_info": {
                "code": 0,
                "data": {
                    "video_id": "v_live_test",
                    "video_duration": 123.34,
                    "url_expire": 1796821326,
                    "key_seed": key_seed,
                    "video_list": {
                        "video_1": {
                            "main_url": cipher,
                            "backup_url_1": cipher,
                            "definition": "720p",
                            "codec_type": "h264",
                            "vwidth": 1280,
                            "vheight": 720,
                            "bitrate": 500000,
                            "spade_a": spade_a
                        }
                    }
                }
            }
        });

        let model = parse_fallback_play_response(&serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(model.candidates.len(), 1);
        assert_eq!(model.candidates[0].main_url, expected_url);

        let selected = select_best_stream(&model, QualityPref::Auto).unwrap();
        assert_eq!(selected.primary_url, expected_url);
        assert_eq!(selected.codec, "h264");
        assert!(!selected.vertical);
        assert!(selected.key.is_some());
    }

    #[test]
    fn parse_danmaku_response_handles_cursor_json_and_filters_status() {
        let body = json!({
            "code": 0,
            "data": {
                "extra": {},
                "common_list_info": {
                    "has_more": true,
                    "cursor": "{\"end_offset_time\": 30000}"
                },
                "data_list": [
                    {
                        "comment": {
                            "common": {"status": 1, "content": {"text": "好甜\n哈哈"}},
                            "expand": {"offset_time": 12000},
                            "stat": {"digg_count": 42}
                        }
                    },
                    {
                        "comment": {
                            "common": {"status": 2, "content": {"text": "待审核应过滤"}},
                            "expand": {"offset_time": 5000},
                            "stat": {"digg_count": 1}
                        }
                    }
                ]
            }
        });
        let page = parse_danmaku_response(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert!(page.has_more);
        assert_eq!(page.next_offset_ms, 30_000);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].text, "好甜 哈哈");
        assert_eq!(page.items[0].offset_ms, 12_000);
        assert_eq!(page.items[0].likes, 42);

        // Explicit has_more == false stops pagination even if cursor has end_offset_time.
        let end_body = json!({
            "code": 0,
            "data": {
                "extra": {"next_query_danmaku_list_time": 60000},
                "common_list_info": {
                    "has_more": false,
                    "cursor": "{\"end_offset_time\": 60000}"
                },
                "data_list": []
            }
        });
        let end_page = parse_danmaku_response(&serde_json::to_vec(&end_body).unwrap()).unwrap();
        assert!(!end_page.has_more);
        assert_eq!(end_page.next_offset_ms, 0);
    }

    #[test]
    fn select_best_stream_enforces_codec_quality_host_allowlist_and_spade_rules() {
        let gv: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
        let spade_a = gv["spade_a"][0]["spade_a"].as_str().unwrap().to_string();

        // 1. ByteVC2-only fails with explicit error.
        let bvc2_only = ResolvedPlayModel {
            video_id: "v1".to_string(),
            duration_secs: 60.0,
            url_expire_secs: 1_796_821_369,
            fallback_api_url: None,
            candidates: vec![StreamCandidate {
                main_url: "https://v5-reading-video-a.qznovelvod.com/720p.mp4".to_string(),
                backup_url: None,
                definition: "720p".to_string(),
                codec: "bytevc2".to_string(),
                width: 720,
                height: 1280,
                size: None,
                bitrate: 300_000,
                spade_a: Some(spade_a.clone()),
                kid: None,
                encrypted: true,
            }],
        };
        let err = select_best_stream(&bvc2_only, QualityPref::Auto).unwrap_err();
        assert!(err.contains("bytevc2"), "unexpected error: {err}");

        // 2. Same resolution: h264 beats bytevc1/hevc; unknown 0 resolution never beats 1080p under P720;
        //    disallowed host URLs are skipped; landscape sets vertical=false.
        let mixed = ResolvedPlayModel {
            video_id: "v2".to_string(),
            duration_secs: 120.0,
            url_expire_secs: 1_796_821_369,
            fallback_api_url: None,
            candidates: vec![
                StreamCandidate {
                    main_url: "https://v5-reading-video-a.qznovelvod.com/unknown.mp4".to_string(),
                    backup_url: None,
                    definition: "".to_string(),
                    codec: "h264".to_string(),
                    width: 0,
                    height: 0,
                    size: None,
                    bitrate: 100_000,
                    spade_a: None,
                    kid: None,
                    encrypted: false,
                },
                StreamCandidate {
                    main_url: "https://evil.example.com/1080p.mp4".to_string(),
                    backup_url: None,
                    definition: "1080p".to_string(),
                    codec: "h264".to_string(),
                    width: 1920,
                    height: 1080,
                    size: None,
                    bitrate: 900_000,
                    spade_a: None,
                    kid: None,
                    encrypted: false,
                },
                StreamCandidate {
                    main_url: "https://v26-reading-videocdn302.qznovelvod.com/1080_hevc.mp4"
                        .to_string(),
                    backup_url: None,
                    definition: "1080p".to_string(),
                    codec: "bytevc1".to_string(),
                    width: 1882,
                    height: 1080,
                    size: None,
                    bitrate: 800_000,
                    spade_a: Some(spade_a.clone()),
                    kid: None,
                    encrypted: true,
                },
                StreamCandidate {
                    main_url: "http://v26-reading-videocdn302.qznovelvod.com/insecure.mp4"
                        .to_string(),
                    backup_url: Some(
                        "https://v11-reading-videocdn302.qznovelvod.com/1080_h264.mp4".to_string(),
                    ),
                    definition: "1080p".to_string(),
                    codec: "avc1".to_string(),
                    width: 1882,
                    height: 1080,
                    size: None,
                    bitrate: 700_000,
                    spade_a: Some(spade_a),
                    kid: None,
                    encrypted: true,
                },
            ],
        };
        let picked = select_best_stream(&mixed, QualityPref::P720).unwrap();
        assert_eq!(picked.definition, "1080p");
        assert_eq!(picked.codec, "h264");
        assert!(!picked.vertical);
        assert_eq!(
            picked.primary_url,
            "https://v11-reading-videocdn302.qznovelvod.com/1080_h264.mp4"
        );
        assert!(picked.fallback_urls.is_empty());
        assert!(picked.key.is_some());
    }

    #[test]
    fn parse_app_rank_rejects_selector_mismatch_and_actor_charts() {
        let mismatch = json!({
            "code": 0,
            "data": {
                "cell_view": {
                    "cell_selector": {
                        "outer_row": {
                            "items": [{
                                "selector_item_id": "human",
                                "is_selected": true,
                                "sub_cell_selector": {
                                    "outer_row": {
                                        "items": [{"selector_item_id": "human_hot_play", "is_selected": true}]
                                    }
                                }
                            }]
                        }
                    },
                    "cell_data": []
                }
            }
        });
        assert!(
            parse_app_rank_response(&serde_json::to_vec(&mismatch).unwrap(), ChartSlug::HotDrama)
                .is_err()
        );

        let actors = json!({
            "code": 0,
            "data": {
                "cell_view": {
                    "cell_data": [{"ugc_user_data": [{"actor_id_str": "123", "user_name": "演员"}]}]
                }
            }
        });
        assert!(
            parse_app_rank_response(&serde_json::to_vec(&actors).unwrap(), ChartSlug::HotDrama)
                .is_err()
        );
    }

    #[test]
    fn parse_fallback_empty_backup_url_falls_through_to_backup_url_1() {
        let payload = json!({
            "code": 0,
            "video_info": {
                "code": 0,
                "data": {
                    "video_id": "v_empty_bak",
                    "video_duration": 90.0,
                    "url_expire": 1796821369,
                    "video_list": {
                        "video_1": {
                            "main_url": "https://v9-reading-video-a.qznovelvod.com/main.mp4",
                            "backup_url": "",
                            "backup_url_1": "https://v26-reading-videocdn302.qznovelvod.com/bak1.mp4",
                            "definition": "720p",
                            "codec_type": "h264",
                            "vwidth": 720,
                            "vheight": 1280
                        }
                    }
                }
            }
        });
        let model = parse_fallback_play_response(&serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(
            model.candidates[0].backup_url.as_deref(),
            Some("https://v26-reading-videocdn302.qznovelvod.com/bak1.mp4")
        );
        let sel = select_best_stream(&model, QualityPref::Auto).unwrap();
        assert_eq!(
            sel.primary_url,
            "https://v26-reading-videocdn302.qznovelvod.com/bak1.mp4"
        );
        assert_eq!(
            sel.fallback_urls,
            vec!["https://v9-reading-video-a.qznovelvod.com/main.mp4"]
        );
    }
}
