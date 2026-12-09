// SPDX-License-Identifier: GPL-3.0-only
//! `MediaSource` (`source_id: "hongguo"`) virtual folder tree, entry ID codec,
//! paginated `SourcePage` builders, and `ResolvedMedia` (`StreamSource::RandomAccess`) builder.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iris_plugin_sdk::{
    api::{
        RemoteResource, SelectOption, SourceEntryKind, StreamVariant,
        v2::{
            Capability, ErrorCode, Id, WireU64,
            source::{
                BreadcrumbItem, PlaylistEntry, ResolvedMedia, SourceEntry, SourceFilter, SourcePage,
            },
            stream::StreamContext,
        },
    },
    client::Host,
    source::{PageBuilder, SourceEntryBuilder, StreamBuilder},
};

use crate::{
    api::{
        is_allowed_cover_url, normalize_cover_url, parser::SelectedStream,
        requests::media_download_headers,
    },
    mp4::{Mp4StreamingPlan, TopLevelBox},
    presets::SOURCE_ID,
    state::{
        CategoryFilter, CategorySlug, ChartSlug, DramaDetail, DramaSummary, EpisodeInfo,
        FeedCursor, PluginPersistedState, QualityPref,
    },
    stream::{STREAM_CONTEXT_SOFT_LIMIT, StreamBlobPayload, encode_stream_context},
};

/// Context-menu action ID on drama/episode `SourceEntry` items to toggle favorites.
pub const ENTRY_ACT_FAV_TOGGLE: &str = "fav_toggle";

/// Context-menu action ID on drama `SourceEntry` folders to play from episode 1.
pub const ENTRY_ACT_PLAY_EP1: &str = "play_ep1";

/// Filter ID for category genre theme chips inside Iris's native Source Browser.
pub const FILTER_THEME_ID: &str = "theme";

/// Conservative serialized JSON budget for `ResolvedMedia` (including `playlist`),
/// leaving generous headroom below Iris's 64 KiB `MESSAGE_LIMIT`.
const RESOLVED_MEDIA_JSON_BUDGET: usize = 48 * 1024;

/// Maximum playlist entries Iris accepts in `ResolvedMedia.playlist`.
const MAX_PLAYLIST_ENTRIES: usize = 1_000;

/// Parsed virtual folder path inside the `hongguo` media source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderPath {
    Root,
    Home,
    RankRoot,
    Rank(ChartSlug),
    CategoryRoot,
    Category(CategorySlug),
    Favorites,
    History,
    Drama(String),
}

/// Parsed entry identifier passed to `SourceResolve` or `SourceEntryAction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveTarget {
    Drama { series_id: String },
    Episode { series_id: String, vid: String },
}

/// Metadata required to construct a `StreamBlobPayload::LazyProbe` fallback if a giant
/// episode's compact `Mp4StreamingPlan` ever exceeds [`STREAM_CONTEXT_SOFT_LIMIT`].
pub struct LazyFallbackInfo<'a> {
    pub total_remote_size: u64,
    pub boxes: &'a [TopLevelBox],
    pub moov_box: &'a TopLevelBox,
    pub inline_ftyp: Option<(u64, &'a [u8])>,
}

/// Canonical drama folder/playable entry ID: `drama/<series_id>`.
pub fn drama_entry_id(series_id: &str) -> String {
    format!("drama/{}", series_id.trim())
}

/// Canonical episode video entry ID: `ep/<series_id>/<vid>`.
pub fn episode_entry_id(series_id: &str, vid: &str) -> String {
    format!("ep/{}/{}", series_id.trim(), vid.trim())
}

/// Parses an optional Iris `SourceBrowse.folder_id` into a typed [`FolderPath`].
pub fn parse_folder_id(raw: Option<&str>) -> Option<FolderPath> {
    let trimmed = raw.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return Some(FolderPath::Root);
    }
    match trimmed {
        "home" => Some(FolderPath::Home),
        "rank" => Some(FolderPath::RankRoot),
        "category" => Some(FolderPath::CategoryRoot),
        "favorites" => Some(FolderPath::Favorites),
        "history" => Some(FolderPath::History),
        other => {
            if let Some(slug) = other.strip_prefix("rank/") {
                ChartSlug::from_slug(slug).map(FolderPath::Rank)
            } else if let Some(slug) = other.strip_prefix("cat/") {
                CategorySlug::from_slug(slug).map(FolderPath::Category)
            } else if let Some(sid) = other.strip_prefix("drama/") {
                let sid = sid.trim();
                is_clean_id_segment(sid).then(|| FolderPath::Drama(sid.to_string()))
            } else {
                None
            }
        }
    }
}

/// Parses a `SourceResolve.entry_id` or `SourceEntryAction.entry_id`.
pub fn parse_entry_id(raw: &str) -> Option<ResolveTarget> {
    let trimmed = raw.trim();
    if let Some(sid) = trimmed.strip_prefix("drama/") {
        let sid = sid.trim();
        return is_clean_id_segment(sid).then(|| ResolveTarget::Drama {
            series_id: sid.to_string(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("ep/") {
        let (sid, vid) = rest.split_once('/')?;
        let sid = sid.trim();
        let vid = vid.trim();
        if is_clean_id_segment(sid) && is_clean_id_segment(vid) {
            return Some(ResolveTarget::Episode {
                series_id: sid.to_string(),
                vid: vid.to_string(),
            });
        }
    }
    None
}

/// Encodes a [`FeedCursor`] into an opaque ASCII `next_page` cursor string.
pub fn encode_feed_cursor(cursor: &FeedCursor) -> Option<String> {
    if !cursor.has_more {
        return None;
    }
    let json = serde_json::to_vec(cursor).ok()?;
    let encoded = format!("fc:{}", URL_SAFE_NO_PAD.encode(json));
    (encoded.len() <= 4096).then_some(encoded)
}

/// Decodes a `SourceBrowse.page` token back into a [`FeedCursor`] (defaults cleanly on absence/error).
pub fn decode_feed_cursor(raw: Option<&str>) -> FeedCursor {
    let Some(token) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return FeedCursor::default();
    };
    if let Some(b64) = token.strip_prefix("fc:")
        && let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64)
        && let Ok(cursor) = serde_json::from_slice::<FeedCursor>(&bytes)
    {
        return cursor;
    }
    if let Ok(page) = token.parse::<u32>() {
        return FeedCursor {
            page,
            ..FeedCursor::default()
        };
    }
    FeedCursor::default()
}

/// Decodes a simple `off:<usize>` pagination cursor for local slices (favorites/history/episodes).
pub fn decode_offset_cursor(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().strip_prefix("off:"))
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(0)
}

/// Builds the root folder page (`folder_id: None`) listing all 5 top-level Hongguo virtual folders.
pub fn build_root_page(persisted: &PluginPersistedState) -> Result<SourcePage, ErrorCode> {
    let mut page = PageBuilder::new(SOURCE_ID, "红果短剧").breadcrumb(None, "红果短剧");

    let fav_sub = if persisted.favorites.is_empty() {
        "尚未收藏短剧".to_string()
    } else {
        format!("已收藏 {} 部短剧", persisted.favorites.len())
    };
    let hist_sub = if persisted.history.is_empty() {
        "暂无观看记录".to_string()
    } else {
        format!("最近观看 {} 部短剧", persisted.history.len())
    };

    let entries = [
        SourceEntryBuilder::folder("home", "首页热播")
            .subtitle("热门短剧精选推荐分区")
            .badge("推荐")
            .build(),
        SourceEntryBuilder::folder("rank", "热门榜单")
            .subtitle("全站热榜 · 真人 · 漫剧 · AI短剧")
            .badge("4 榜")
            .build(),
        SourceEntryBuilder::folder("category", "分类精选")
            .subtitle("按频道与题材标签筛选短剧")
            .badge("3 频道")
            .build(),
        SourceEntryBuilder::folder("favorites", "追剧收藏")
            .subtitle(fav_sub)
            .badge(format!("{} 部", persisted.favorites.len()))
            .build(),
        SourceEntryBuilder::folder("history", "观看历史")
            .subtitle(hist_sub)
            .badge(format!("{} 条", persisted.history.len()))
            .build(),
    ];

    for entry in entries {
        let _ = page.try_push(entry)?;
    }
    Ok(page.build())
}

/// Builds the `rank` folder page listing the 4 Hongguo ranking charts.
pub fn build_rank_root_page() -> Result<SourcePage, ErrorCode> {
    let mut page = PageBuilder::new(SOURCE_ID, "热门榜单")
        .folder_id(Some("rank".into()))
        .parent_id(None)
        .breadcrumb(None, "红果短剧")
        .breadcrumb(Some("rank".into()), "热门榜单");

    for chart in ChartSlug::ALL {
        let entry = SourceEntryBuilder::folder(format!("rank/{}", chart.as_str()), chart.label())
            .subtitle("红果官方热度排行")
            .badge("榜单")
            .build();
        let _ = page.try_push(entry)?;
    }
    Ok(page.build())
}

/// Builds the `category` folder page listing the 3 Hongguo channels.
pub fn build_category_root_page() -> Result<SourcePage, ErrorCode> {
    let mut page = PageBuilder::new(SOURCE_ID, "分类精选")
        .folder_id(Some("category".into()))
        .parent_id(None)
        .breadcrumb(None, "红果短剧")
        .breadcrumb(Some("category".into()), "分类精选");

    for cat in CategorySlug::ALL {
        let entry = SourceEntryBuilder::folder(format!("cat/{}", cat.as_str()), cat.label())
            .subtitle("支持按细分题材筛选")
            .badge("频道")
            .build();
        let _ = page.try_push(entry)?;
    }
    Ok(page.build())
}

/// Builds a [`SourceFilter`] for category genre themes (`id: "theme"`).
pub fn build_theme_source_filter(
    themes: &[CategoryFilter],
    selected: Option<&str>,
) -> Option<SourceFilter> {
    if themes.is_empty() {
        return None;
    }
    let mut options = Vec::with_capacity(themes.len().min(63) + 1);
    options.push(SelectOption {
        value: "all".into(),
        label: "全部题材".into(),
    });
    let mut seen = std::collections::BTreeSet::new();
    seen.insert("all".to_string());
    for theme in themes.iter().take(63) {
        let id = sanitize_single_line(&theme.id, 128);
        let label = sanitize_single_line(&theme.label, 64);
        if id.is_empty() || label.is_empty() || !seen.insert(id.clone()) {
            continue;
        }
        options.push(SelectOption { value: id, label });
    }
    let valid_selected = selected
        .map(str::trim)
        .filter(|s| seen.contains(*s))
        .map(str::to_string)
        .or_else(|| Some("all".into()));

    Some(SourceFilter {
        id: FILTER_THEME_ID.into(),
        label: "题材".into(),
        options,
        selected: valid_selected,
        required: false,
    })
}

/// Builds a [`SourcePage`] containing clickable/playable drama folders (`drama/<series_id>`).
#[allow(clippy::too_many_arguments)]
pub fn build_drama_list_page(
    folder_id: Option<String>,
    parent_id: Option<String>,
    title: &str,
    breadcrumbs: Vec<BreadcrumbItem>,
    items: &[DramaSummary],
    next_cursor: Option<&FeedCursor>,
    filters: Vec<SourceFilter>,
    persisted: &PluginPersistedState,
) -> Result<SourcePage, ErrorCode> {
    let mut page = PageBuilder::new(SOURCE_ID, sanitize_single_line(title, 128))
        .folder_id(folder_id)
        .parent_id(parent_id)
        .breadcrumbs(breadcrumbs)
        .next_page(next_cursor.and_then(encode_feed_cursor));

    for filter in filters {
        page = page.filter(filter);
    }

    for drama in items {
        if let Some(entry) = drama_summary_to_entry(drama, persisted)
            && !page.try_push(entry)?
        {
            break;
        }
    }
    Ok(page.build())
}

/// Builds the `favorites` folder page from persisted favorite dramas.
pub fn build_favorites_page(
    persisted: &PluginPersistedState,
    offset: usize,
) -> Result<SourcePage, ErrorCode> {
    let page = PageBuilder::new(SOURCE_ID, "追剧收藏")
        .folder_id(Some("favorites".into()))
        .parent_id(None)
        .breadcrumb(None, "红果短剧")
        .breadcrumb(Some("favorites".into()), "追剧收藏");

    let entries = persisted.favorites.iter().skip(offset).filter_map(|fav| {
        if !is_clean_id_segment(&fav.series_id) {
            return None;
        }
        let hist = persisted.history_for(&fav.series_id);
        let mut builder = SourceEntryBuilder::folder(
            drama_entry_id(&fav.series_id),
            clean_or_fallback(&fav.title, &fav.series_id),
        )
        .playable_folder(true)
        .badge(format_drama_badge(fav.episode_count, Some(fav.vertical)))
        .action(
            ENTRY_ACT_FAV_TOGGLE,
            "取消追剧",
            Some("star-fill".to_string()),
        )
        .action(ENTRY_ACT_PLAY_EP1, "从第1集播放", Some("play".to_string()));

        if let Some(thumb) = cover_remote(&fav.cover) {
            builder = builder.thumbnail(thumb);
        }
        if let Some(h) = hist {
            builder = builder.subtitle(format!("看到第 {} 集", h.last_episode_index.max(1)));
            if let Some(ratio) = compute_watched_ratio(h, fav.episode_count) {
                builder = builder.watched_ratio(ratio);
            }
        } else {
            builder = builder.subtitle(if fav.vertical {
                "竖屏短剧"
            } else {
                "横屏短剧"
            });
        }
        Some(builder.build())
    });

    Ok(page
        .push_paged(entries, offset, |next| format!("off:{next}"))?
        .build())
}

/// Builds the `history` folder page from persisted watch history.
pub fn build_history_page(
    persisted: &PluginPersistedState,
    offset: usize,
) -> Result<SourcePage, ErrorCode> {
    let page = PageBuilder::new(SOURCE_ID, "观看历史")
        .folder_id(Some("history".into()))
        .parent_id(None)
        .breadcrumb(None, "红果短剧")
        .breadcrumb(Some("history".into()), "观看历史");

    let entries = persisted.history.iter().skip(offset).filter_map(|hist| {
        if !is_clean_id_segment(&hist.series_id) {
            return None;
        }
        let is_fav = persisted.is_favorite(&hist.series_id);
        let sub = if hist.episode_count > 0 {
            format!(
                "续播第 {} / {} 集 · 已看 {} 集",
                hist.last_episode_index.max(1),
                hist.episode_count,
                hist.watched_indices.len().max(1)
            )
        } else {
            format!("续播第 {} 集", hist.last_episode_index.max(1))
        };
        let mut builder = SourceEntryBuilder::folder(
            drama_entry_id(&hist.series_id),
            clean_or_fallback(&hist.title, &hist.series_id),
        )
        .playable_folder(true)
        .subtitle(sub)
        .badge(format_drama_badge(hist.episode_count, Some(hist.vertical)))
        .action(
            ENTRY_ACT_FAV_TOGGLE,
            if is_fav {
                "取消追剧"
            } else {
                "加入追剧"
            },
            Some(if is_fav { "star-fill" } else { "star" }.to_string()),
        )
        .action(ENTRY_ACT_PLAY_EP1, "从第1集播放", Some("play".to_string()));

        if let Some(thumb) = cover_remote(&hist.cover) {
            builder = builder.thumbnail(thumb);
        }
        if let Some(ratio) = compute_watched_ratio(hist, hist.episode_count) {
            builder = builder.watched_ratio(ratio);
        }
        Some(builder.build())
    });

    Ok(page
        .push_paged(entries, offset, |next| format!("off:{next}"))?
        .build())
}

/// Builds the paginated episode list page for `drama/<series_id>`.
pub fn build_drama_episodes_page(
    detail: &DramaDetail,
    persisted: &PluginPersistedState,
    offset: usize,
) -> Result<SourcePage, ErrorCode> {
    let title = clean_or_fallback(&detail.title, &detail.series_id);
    let folder = drama_entry_id(&detail.series_id);
    let page = PageBuilder::new(SOURCE_ID, title.clone())
        .folder_id(Some(folder.clone()))
        .parent_id(Some("home".into()))
        .breadcrumb(None, "红果短剧")
        .breadcrumb(Some(folder), title);

    let is_fav = persisted.is_favorite(&detail.series_id);
    let hist = persisted.history_for(&detail.series_id);
    let drama_cover = cover_remote(&detail.cover);

    let entries = detail
        .episodes
        .iter()
        .enumerate()
        .skip(offset)
        .filter_map(|(idx, ep)| {
            if !is_clean_id_segment(&ep.vid) {
                return None;
            }
            let ep_num = if ep.index > 0 {
                ep.index
            } else {
                (idx + 1) as u32
            };
            let ep_name = format_episode_title(ep_num, &ep.title, &detail.title);
            let watched = hist.is_some_and(|h| h.is_episode_watched(ep_num));
            let mut builder = SourceEntryBuilder::media(
                episode_entry_id(&detail.series_id, &ep.vid),
                ep_name,
                SourceEntryKind::Video,
            )
            .badge(if ep.vertical { "竖屏" } else { "横屏" })
            .watched_ratio(if watched { 1.0 } else { 0.0 })
            .variants(quality_variants())
            .action(
                ENTRY_ACT_FAV_TOGGLE,
                if is_fav {
                    "取消追剧"
                } else {
                    "加入追剧"
                },
                Some(if is_fav { "star-fill" } else { "star" }.to_string()),
            );

            if ep.duration_secs.is_finite()
                && ep.duration_secs > 0.0
                && ep.duration_secs < 7.0 * 86_400.0
            {
                builder = builder.duration(ep.duration_secs);
            }
            if let Some(sub) = format_episode_meta_subtitle(ep) {
                builder = builder.subtitle(sub);
            }
            if let Some(thumb) = cover_remote(&ep.cover).or_else(|| drama_cover.clone()) {
                builder = builder.thumbnail(thumb);
            }
            Some(builder.build())
        });

    Ok(page
        .push_paged(entries, offset, |next| format!("off:{next}"))?
        .build())
}

/// Constructs [`ResolvedMedia`] (`StreamSource::RandomAccess` + episode `playlist`) for playback.
///
/// - Encodes `StreamBlobPayload::Ready` (or falls back to `StreamBlobPayload::LazyProbe` if the
///   compact plan exceeds [`STREAM_CONTEXT_SOFT_LIMIT`]) and transfers the blob handle.
/// - Sets `size: Some(WireU64(plan.virtual_size))` so Iris relay emits `Accept-Ranges: bytes`.
/// - Populates `playlist` with drama episodes (capped by [`RESOLVED_MEDIA_JSON_BUDGET`] and
///   [`MAX_PLAYLIST_ENTRIES`]) so `PageUp`/`PageDown` and `on_eof: "next"` work natively.
#[allow(clippy::too_many_arguments)]
pub fn build_resolved_media<H: Host>(
    host: &mut H,
    detail: &DramaDetail,
    ep: &EpisodeInfo,
    selected: &SelectedStream,
    plan: &Mp4StreamingPlan,
    lazy_fallback: LazyFallbackInfo<'_>,
    active_quality: QualityPref,
    now_ms: u64,
) -> Result<ResolvedMedia, ErrorCode> {
    let headers = media_download_headers();
    let ready_payload = StreamBlobPayload::Ready {
        url: selected.primary_url.clone(),
        fallback_urls: selected.fallback_urls.clone(),
        headers: headers.clone(),
        key: selected.key,
        plan_bytes: plan.to_compact_bytes(),
    };

    let encoded_context = match encode_stream_context(&ready_payload) {
        Ok(bytes) if bytes.len() <= STREAM_CONTEXT_SOFT_LIMIT => bytes,
        _ => {
            let lazy_payload = StreamBlobPayload::LazyProbe {
                url: selected.primary_url.clone(),
                fallback_urls: selected.fallback_urls.clone(),
                headers,
                key: selected.key,
                total_remote_size: lazy_fallback.total_remote_size,
                expected_virtual_size: plan.virtual_size,
                boxes: lazy_fallback.boxes.to_vec(),
                moov_offset: lazy_fallback.moov_box.offset,
                moov_size: lazy_fallback.moov_box.size,
                inline_ftyp: lazy_fallback
                    .inline_ftyp
                    .map(|(off, bytes)| (off, bytes.to_vec())),
            };
            encode_stream_context(&lazy_payload).map_err(|_| ErrorCode::QuotaExceeded)?
        }
    };

    let context_blob = host.scoped_blob(&encoded_context)?.transfer();

    // Only set expires_unix_ms when strictly in the future so Iris host never rejects with StaleHandle.
    let expires_unix_ms = if selected.url_expire_secs > 0 {
        let ms = selected.url_expire_secs.saturating_mul(1000);
        (ms > now_ms.saturating_add(5_000)).then_some(WireU64(ms))
    } else {
        None
    };

    let ep_num = ep.index.max(1);
    let drama_title = clean_or_fallback(&detail.title, &detail.series_id);
    let stream_title = if detail.total_episodes() > 0 {
        format!("{drama_title} · 第 {ep_num}/{} 集", detail.total_episodes())
    } else {
        format!("{drama_title} · 第 {ep_num} 集")
    };

    let resource_id = format!("ep_{}.mp4", sanitize_resource_part(&ep.vid));
    let builder = StreamBuilder::random_access(
        resource_id,
        Some(plan.virtual_size),
        StreamContext {
            version: Id(1),
            blob: context_blob,
            origin_grants: Vec::new(),
            transports: vec![Capability::NetHttp],
            expires_unix_ms,
        },
    )
    .source_entry(SOURCE_ID, episode_entry_id(&detail.series_id, &ep.vid))
    .title(sanitize_single_line(&stream_title, 256))
    .kind(SourceEntryKind::Video)
    .variants(
        quality_variants(),
        Some(active_quality.as_str().to_string()),
    );

    // Populate playlist entries safely within Iris's 64 KiB MESSAGE_LIMIT and 1000-entry host cap
    // using O(1) incremental byte-budget accounting per entry (avoids O(N^2) JSON re-serialization
    // under Wasmtime Pulley64) plus a single final exact-size invariant check.
    let mut media = builder.build();
    let mut json_bytes = serde_json::to_vec(&media)
        .map_err(|_| ErrorCode::Internal)?
        .len();

    let current_pos = detail
        .episodes
        .iter()
        .position(|e| e.vid == ep.vid)
        .unwrap_or(0);
    let window_start = if detail.episodes.len() <= 240 {
        0
    } else {
        current_pos.saturating_sub(30)
    };
    for (idx, item) in detail
        .episodes
        .iter()
        .enumerate()
        .skip(window_start)
        .take(MAX_PLAYLIST_ENTRIES)
    {
        if !is_clean_id_segment(&item.vid) {
            break;
        }
        let num = if item.index > 0 {
            item.index
        } else {
            (idx + 1) as u32
        };
        let duration = (item.duration_secs.is_finite()
            && item.duration_secs > 0.0
            && item.duration_secs < 7.0 * 86_400.0)
            .then_some(item.duration_secs);
        let entry = PlaylistEntry {
            source_id: SOURCE_ID.to_string(),
            entry_id: episode_entry_id(&detail.series_id, &item.vid),
            title: sanitize_single_line(&format!("{drama_title} · 第 {num} 集"), 256),
            kind: Some(SourceEntryKind::Video),
            duration,
            subtitle: Some(if item.vertical { "竖屏" } else { "横屏" }.to_string()),
        };
        let entry_len = serde_json::to_vec(&entry)
            .map_err(|_| ErrorCode::Internal)?
            .len();
        if json_bytes + entry_len + 1 > RESOLVED_MEDIA_JSON_BUDGET {
            break;
        }
        json_bytes += entry_len + 1;
        media.playlist.push(entry);
    }

    while serde_json::to_vec(&media)
        .map_err(|_| ErrorCode::Internal)?
        .len()
        > RESOLVED_MEDIA_JSON_BUDGET
        && media.playlist.pop().is_some()
    {}

    Ok(media)
}

/// Returns the standardized quality selector variants exposed on episode entries and streams.
pub fn quality_variants() -> Vec<StreamVariant> {
    QualityPref::ALL
        .iter()
        .map(|q| StreamVariant {
            id: q.as_str().to_string(),
            label: q.label().to_string(),
        })
        .collect()
}

fn drama_summary_to_entry(
    drama: &DramaSummary,
    persisted: &PluginPersistedState,
) -> Option<SourceEntry> {
    if !is_clean_id_segment(&drama.series_id) {
        return None;
    }
    let is_fav = persisted.is_favorite(&drama.series_id);
    let hist = persisted.history_for(&drama.series_id);

    let mut builder = SourceEntryBuilder::folder(
        drama_entry_id(&drama.series_id),
        clean_or_fallback(&drama.title, &drama.series_id),
    )
    .playable_folder(true)
    .badge(format_drama_badge(drama.episode_count, drama.vertical))
    .action(
        ENTRY_ACT_FAV_TOGGLE,
        if is_fav {
            "取消追剧"
        } else {
            "加入追剧"
        },
        Some(if is_fav { "star-fill" } else { "star" }.to_string()),
    )
    .action(ENTRY_ACT_PLAY_EP1, "从第1集播放", Some("play".to_string()));

    if let Some(sub) = format_drama_subtitle(drama, hist) {
        builder = builder.subtitle(sub);
    }
    let desc = sanitize_multiline(&drama.intro, 480);
    if !desc.is_empty() {
        builder = builder.description(desc);
    }
    if let Some(thumb) = cover_remote(&drama.cover) {
        builder = builder.thumbnail(thumb);
    }
    if let Some(h) = hist
        && let Some(ratio) = compute_watched_ratio(h, drama.episode_count)
    {
        builder = builder.watched_ratio(ratio);
    }

    Some(builder.build())
}

fn format_drama_badge(episode_count: u32, vertical: Option<bool>) -> String {
    let orient = vertical.map(|v| if v { "竖屏" } else { "横屏" });
    let raw = match (episode_count > 0, orient) {
        (true, Some(o)) => format!("全{episode_count}集·{o}"),
        (true, None) => format!("全{episode_count}集"),
        (false, Some(o)) => o.to_string(),
        (false, None) => "短剧".to_string(),
    };
    truncate_utf8(&raw, 30)
}

fn format_drama_subtitle(
    drama: &DramaSummary,
    hist: Option<&crate::state::HistoryEntry>,
) -> Option<String> {
    let mut parts = Vec::with_capacity(4);
    if let Some(h) = hist
        && h.last_episode_index > 0
    {
        parts.push(format!("看到第{}集", h.last_episode_index));
    }
    if let Some(score) = drama.score.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_single_line(&format!("{score}分"), 24));
    }
    if let Some(heat) = drama.heat_text.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_single_line(heat, 32));
    }
    if !drama.tags.is_empty() {
        let joined: Vec<String> = drama
            .tags
            .iter()
            .take(3)
            .map(|t| sanitize_single_line(t, 20))
            .filter(|t| !t.is_empty())
            .collect();
        if !joined.is_empty() {
            parts.push(joined.join("/"));
        }
    }
    (!parts.is_empty()).then(|| truncate_utf8(&parts.join(" · "), 240))
}

fn format_episode_title(ep_num: u32, ep_title: &str, drama_title: &str) -> String {
    let clean = sanitize_single_line(ep_title, 120);
    if !clean.is_empty()
        && clean != drama_title.trim()
        && !clean.starts_with(&format!("第{ep_num}集"))
    {
        truncate_utf8(&format!("第 {ep_num} 集 · {clean}"), 200)
    } else {
        format!("第 {ep_num} 集")
    }
}

fn format_episode_meta_subtitle(ep: &EpisodeInfo) -> Option<String> {
    let mut parts = Vec::with_capacity(3);
    if ep.duration_secs.is_finite() && ep.duration_secs > 0.0 {
        let secs = ep.duration_secs.round() as u64;
        parts.push(format!("{:02}:{:02}", secs / 60, secs % 60));
    }
    if ep.digg_count > 0 {
        parts.push(format!("赞 {}", ep.digg_count));
    }
    if ep.comment_count > 0 {
        parts.push(format!("评 {}", ep.comment_count));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn compute_watched_ratio(
    hist: &crate::state::HistoryEntry,
    fallback_episode_count: u32,
) -> Option<f32> {
    let total = hist.episode_count.max(fallback_episode_count);
    if total == 0 {
        return None;
    }
    let watched = hist
        .watched_indices
        .len()
        .max(usize::from(hist.last_episode_index > 0)) as f32;
    Some((watched / total as f32).clamp(0.0, 1.0))
}

fn cover_remote(raw_url: &str) -> Option<RemoteResource> {
    let normalized = normalize_cover_url(raw_url);
    let trimmed = normalized.trim();
    if !is_allowed_cover_url(trimmed) || trimmed.len() > 2048 {
        return None;
    }
    Some(RemoteResource {
        url: trimmed.to_string(),
        headers: Vec::new(),
        origin_grant: None,
    })
}

fn is_clean_id_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains('/')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn sanitize_resource_part(raw: &str) -> String {
    let mut out: String = raw
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        .take(64)
        .map(char::from)
        .collect();
    if out.is_empty() {
        out.push_str("video");
    }
    out
}

fn clean_or_fallback(raw: &str, id: &str) -> String {
    let clean = sanitize_single_line(raw, 200);
    if clean.is_empty() {
        format!("短剧 {}", sanitize_resource_part(id))
    } else {
        clean
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || is_bidi_control(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    truncate_utf8(cleaned.trim(), max_bytes)
}

fn sanitize_multiline(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| (!c.is_control() || c == '\n' || c == '\t') && !is_bidi_control(c))
        .collect();
    truncate_utf8(cleaned.trim(), max_bytes)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mp4::{MoovProbe, ProbeStep, build_streaming_plan};
    use crate::state::HistoryEntry;
    use crate::stream::decode_stream_context;
    use iris_plugin_sdk::api::v2::{MESSAGE_LIMIT, stream::StreamSource};
    use iris_plugin_sdk::testing::MockHost;

    #[test]
    fn folder_and_entry_id_codecs_roundtrip_and_reject_invalid() {
        assert_eq!(parse_folder_id(None), Some(FolderPath::Root));
        assert_eq!(parse_folder_id(Some("")), Some(FolderPath::Root));
        assert_eq!(parse_folder_id(Some("home")), Some(FolderPath::Home));
        assert_eq!(parse_folder_id(Some("rank")), Some(FolderPath::RankRoot));
        assert_eq!(
            parse_folder_id(Some("rank/hot-drama")),
            Some(FolderPath::Rank(ChartSlug::HotDrama))
        );
        assert_eq!(
            parse_folder_id(Some("cat/real-drama")),
            Some(FolderPath::Category(CategorySlug::RealDrama))
        );
        assert_eq!(
            parse_folder_id(Some("favorites")),
            Some(FolderPath::Favorites)
        );
        assert_eq!(parse_folder_id(Some("history")), Some(FolderPath::History));
        assert_eq!(
            parse_folder_id(Some("drama/7598772971283008537")),
            Some(FolderPath::Drama("7598772971283008537".into()))
        );
        assert_eq!(parse_folder_id(Some("rank/unknown")), None);
        assert_eq!(parse_folder_id(Some("drama/../etc")), None);

        assert_eq!(
            parse_entry_id(&drama_entry_id("12345")),
            Some(ResolveTarget::Drama {
                series_id: "12345".into()
            })
        );
        assert_eq!(
            parse_entry_id(&episode_entry_id("12345", "67890")),
            Some(ResolveTarget::Episode {
                series_id: "12345".into(),
                vid: "67890".into()
            })
        );
        assert_eq!(parse_entry_id("ep/123/456/789"), None);
        assert_eq!(parse_entry_id("other/123"), None);

        let cur = FeedCursor {
            page: 2,
            offset: 20,
            session_id: "sess".into(),
            search_id: "sid".into(),
            passback: "pb".into(),
            has_more: true,
        };
        let encoded = encode_feed_cursor(&cur).unwrap();
        assert_eq!(decode_feed_cursor(Some(&encoded)), cur);
    }

    #[test]
    fn pages_stay_within_message_limit_even_for_655_episode_drama() {
        let mut persisted = PluginPersistedState::default();
        persisted.record_watch(HistoryEntry {
            series_id: "7001".into(),
            title: "超长热剧".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/abc.heic".into(),
            vertical: true,
            episode_count: 655,
            last_vid: "8005".into(),
            last_episode_index: 5,
            watched_indices: vec![1, 2, 3, 4, 5],
            updated_at_ms: 1000,
        });

        let root = build_root_page(&persisted).unwrap();
        assert_eq!(root.entries.len(), 5);
        assert_eq!(build_rank_root_page().unwrap().entries.len(), 4);
        assert_eq!(build_category_root_page().unwrap().entries.len(), 3);

        let detail = DramaDetail {
            series_id: "7001".into(),
            title: "超长热剧".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/abc.heic".into(),
            intro: "测试简介".into(),
            episode_count: 655,
            vertical: true,
            score: Some("9.2".into()),
            heat_text: None,
            tags: vec!["都市".into()],
            episodes: (1..=655)
                .map(|i| EpisodeInfo {
                    vid: format!("{}", 8000 + i),
                    index: i,
                    title: format!("第{i}集 反转"),
                    cover: String::new(),
                    duration_secs: 95.0,
                    vertical: true,
                    comment_count: 10,
                    digg_count: 20,
                })
                .collect(),
        };

        let page1 = build_drama_episodes_page(&detail, &persisted, 0).unwrap();
        assert!(!page1.entries.is_empty());
        assert!(page1.next_page.is_some());
        assert!(serde_json::to_vec(&page1).unwrap().len() < MESSAGE_LIMIT);
        assert_eq!(page1.entries[0].watched_ratio, Some(1.0));
        assert_eq!(page1.entries[5].watched_ratio, Some(0.0));
    }

    #[test]
    fn build_resolved_media_creates_valid_random_access_and_bounded_playlist() {
        #[derive(serde::Deserialize)]
        struct Golden {
            cenc_mp4: Vec<GoldenCase>,
        }
        #[derive(serde::Deserialize)]
        struct GoldenCase {
            key_hex: String,
            encrypted_mp4_hex: String,
        }
        let g: Golden =
            serde_json::from_str(include_str!("../tests/fixtures/golden-vectors.json")).unwrap();
        let hex_decode = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let remote = hex_decode(&g.cenc_mp4[0].encrypted_mp4_hex);
        let key: [u8; 16] = hex_decode(&g.cenc_mp4[0].key_hex).try_into().unwrap();

        let mut probe = MoovProbe::new(remote.len() as u64);
        let mut step = probe.feed_chunk(0, &[]).unwrap();
        let (boxes, moov_box, moov_bytes, ftyp_bytes) = loop {
            match step {
                ProbeStep::NeedRange {
                    start,
                    end_inclusive,
                } => {
                    step = probe
                        .feed_chunk(start, &remote[start as usize..=end_inclusive as usize])
                        .unwrap();
                }
                ProbeStep::Ready {
                    boxes,
                    moov_box,
                    moov_bytes,
                    ftyp_bytes,
                } => break (boxes, moov_box, moov_bytes, ftyp_bytes),
            }
        };
        let plan = build_streaming_plan(
            remote.len() as u64,
            &boxes,
            &moov_bytes,
            ftyp_bytes.as_ref().map(|(o, b)| (*o, b.as_slice())),
        )
        .unwrap();

        let detail = DramaDetail {
            series_id: "7001".into(),
            title: "玫瑰陷阱".into(),
            episode_count: 350,
            vertical: true,
            episodes: (1..=350)
                .map(|i| EpisodeInfo {
                    vid: format!("{}", 9000 + i),
                    index: i,
                    title: format!("第{i}集"),
                    duration_secs: 90.0,
                    vertical: true,
                    ..EpisodeInfo::default()
                })
                .collect(),
            ..DramaDetail::default()
        };
        let selected = SelectedStream {
            primary_url: "https://v3.fqnovelvod.com/ep1.mp4".into(),
            fallback_urls: vec!["https://v6.douyinvod.com/ep1.mp4".into()],
            key: Some(key),
            definition: "1080p".into(),
            codec: "hevc".into(),
            width: 1080,
            height: 1920,
            vertical: true,
            duration_secs: 90.0,
            url_expire_secs: 1_800_000_000,
        };

        let mut host = MockHost::default();
        let media = build_resolved_media(
            &mut host,
            &detail,
            &detail.episodes[0],
            &selected,
            &plan,
            LazyFallbackInfo {
                total_remote_size: remote.len() as u64,
                boxes: &boxes,
                moov_box: &moov_box,
                inline_ftyp: ftyp_bytes.as_ref().map(|(o, b)| (*o, b.as_slice())),
            },
            QualityPref::Auto,
            1_796_800_000_000,
        )
        .unwrap();

        assert!(serde_json::to_vec(&media).unwrap().len() < MESSAGE_LIMIT);
        assert!(!media.playlist.is_empty());
        assert_eq!(media.playlist[0].entry_id, "ep/7001/9001");

        let StreamSource::RandomAccess {
            resource_id,
            size,
            context,
        } = &media.stream.source
        else {
            panic!("expected RandomAccess stream");
        };
        assert_eq!(resource_id, "ep_9001.mp4");
        assert_eq!(*size, Some(WireU64(plan.virtual_size)));
        assert_eq!(context.transports, vec![Capability::NetHttp]);
        assert_eq!(context.expires_unix_ms, Some(WireU64(1_800_000_000_000)));
        let blob_bytes = host.blobs.get(&context.blob).expect("blob transferred");
        let decoded = decode_stream_context(blob_bytes).unwrap();
        assert!(matches!(decoded, StreamBlobPayload::Ready { .. }));

        // Cover URL allowlist & HTTP->HTTPS upgrade hygiene check.
        assert!(cover_remote("https://evil.example.com/a.jpg").is_none());
        assert!(cover_remote("http://evil.example.com/a.jpg").is_none());
        let upgraded = cover_remote("http://p3-novel.byteimg.com/novel-pic/abc.heic").unwrap();
        assert!(upgraded.url.starts_with("https://p3-novel.byteimg.com/"));
    }
}
