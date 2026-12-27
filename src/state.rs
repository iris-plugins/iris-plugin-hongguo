//! Canonical domain models, UI view state, and bounded persistent state for `iris-plugin-hongguo`.
//!
//! Kept intentionally independent of `api`, `crypto`, and `mp4` so all modules share one schema.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::presets::{
    ACT_TAB_CATEGORY, ACT_TAB_RANK, ACT_TAB_RECOMMEND, ACT_TAB_SEARCH, SPEED_STEPS, speed_at,
};

fn is_false(v: &bool) -> bool {
    !*v
}

/// Current persisted state schema version.
pub const PERSISTED_SCHEMA_VERSION: u32 = 1;

/// Iris plugin state key (`is_valid_id`, <= 64 bytes).
pub const STATE_STORAGE_KEY: &str = "hongguo_state_v1";

/// Maximum watch history entries retained in persistent storage.
pub const MAX_HISTORY_ENTRIES: usize = 60;

/// Maximum favorited dramas retained in persistent storage.
pub const MAX_FAVORITE_ENTRIES: usize = 100;

/// Maximum pending cloud favorite removals remembered while offline / logged out.
pub const MAX_PENDING_UNFAVORITES: usize = 100;

/// Maximum watched episode indices stored per history item.
pub const MAX_WATCHED_INDICES_PER_HISTORY: usize = 120;

/// Conservative JSON byte cap (well below Iris's 48 KiB raw state value limit).
pub const MAX_PERSISTED_STATE_BYTES: usize = 44 * 1024;

const MAX_STORED_TITLE_BYTES: usize = 160;
const MAX_STORED_COVER_BYTES: usize = 256;

/// Persisted anonymous Hongguo device session (`device_register`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceSession {
    pub device_id: String,
    pub install_id: String,
    pub cdid: String,
    pub cookie: String,
    pub created_at_ms: u64,
    pub sticky_video_tab_host: Option<String>,
    pub sticky_host_until_ms: u64,
    pub profile_id: String,
}

impl DeviceSession {
    /// Returns `true` when the session holds usable device registration identifiers.
    pub fn is_valid(&self) -> bool {
        !self.device_id.trim().is_empty() && !self.install_id.trim().is_empty()
    }

    /// Returns the sticky working `video_tab` host if still fresh at `now_ms`.
    pub fn active_sticky_host(&self, now_ms: u64) -> Option<&str> {
        if now_ms < self.sticky_host_until_ms {
            self.sticky_video_tab_host
                .as_deref()
                .filter(|h| !h.is_empty())
        } else {
            None
        }
    }
}

/// Preferred video resolution cap (note: `bytevc2` streams are always excluded by the resolver).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityPref {
    #[default]
    Auto,
    P1080,
    P720,
    P540,
    P480,
}

impl QualityPref {
    pub const ALL: [Self; 5] = [Self::Auto, Self::P1080, Self::P720, Self::P540, Self::P480];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::P1080 => "p1080",
            Self::P720 => "p720",
            Self::P540 => "p540",
            Self::P480 => "p480",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "p1080" | "1080p" => Self::P1080,
            "p720" | "720p" => Self::P720,
            "p540" | "540p" => Self::P540,
            "p480" | "480p" => Self::P480,
            _ => Self::Auto,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "自动画质",
            Self::P1080 => "1080p 超清",
            Self::P720 => "720p 高清",
            Self::P540 => "540p 标清",
            Self::P480 => "480p 流畅",
        }
    }

    /// Optional preferred short-side pixel target (`None` picks the highest compatible rendition).
    pub const fn target_short_side(self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::P1080 => Some(1080),
            Self::P720 => Some(720),
            Self::P540 => Some(540),
            Self::P480 => Some(480),
        }
    }
}

/// Ranking chart slugs supported by Hongguo web and App APIs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChartSlug {
    RecommendDrama,
    #[default]
    HotDrama,
    NewDrama,
    HotSearchDrama,
    MustWatchDrama,
    SeriesAlbum,
    HotRealDrama,
    HotComicDrama,
    HotAiDrama,
}

impl ChartSlug {
    pub const ALL: [Self; 9] = [
        Self::RecommendDrama,
        Self::HotDrama,
        Self::NewDrama,
        Self::HotSearchDrama,
        Self::MustWatchDrama,
        Self::SeriesAlbum,
        Self::HotRealDrama,
        Self::HotComicDrama,
        Self::HotAiDrama,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecommendDrama => "recommend-drama",
            Self::HotDrama => "hot-drama",
            Self::NewDrama => "new-drama",
            Self::HotSearchDrama => "hot-search",
            Self::MustWatchDrama => "must-watch",
            Self::SeriesAlbum => "series-album",
            Self::HotRealDrama => "hot-real-drama",
            Self::HotComicDrama => "hot-comic-drama",
            Self::HotAiDrama => "hot-ai-drama",
        }
    }

    /// Corresponding `hongguoduanju.com/rank/{slug}` fallback route when App rank is unavailable.
    pub const fn web_slug(self) -> &'static str {
        match self {
            Self::HotRealDrama => "hot-real-drama",
            Self::HotComicDrama => "hot-comic-drama",
            Self::HotAiDrama => "hot-ai-drama",
            Self::RecommendDrama
            | Self::HotDrama
            | Self::NewDrama
            | Self::HotSearchDrama
            | Self::MustWatchDrama
            | Self::SeriesAlbum => "hot-drama",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::RecommendDrama => "推荐榜",
            Self::HotDrama => "全站热榜",
            Self::NewDrama => "新剧榜",
            Self::HotSearchDrama => "热搜榜",
            Self::MustWatchDrama => "必看榜",
            Self::SeriesAlbum => "系列剧榜",
            Self::HotRealDrama => "真人热剧",
            Self::HotComicDrama => "漫剧热榜",
            Self::HotAiDrama => "AI短剧榜",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim() {
            "recommend-drama" => Some(Self::RecommendDrama),
            "hot-drama" => Some(Self::HotDrama),
            "new-drama" => Some(Self::NewDrama),
            "hot-search" => Some(Self::HotSearchDrama),
            "must-watch" => Some(Self::MustWatchDrama),
            "series-album" => Some(Self::SeriesAlbum),
            "hot-real-drama" => Some(Self::HotRealDrama),
            "hot-comic-drama" => Some(Self::HotComicDrama),
            "hot-ai-drama" => Some(Self::HotAiDrama),
            _ => None,
        }
    }
}

/// Top-level drama category slugs supported by Hongguo web and App APIs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CategorySlug {
    #[default]
    RealDrama,
    ComicDrama,
    AiDrama,
}

impl CategorySlug {
    pub const ALL: [Self; 3] = [Self::RealDrama, Self::ComicDrama, Self::AiDrama];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RealDrama => "real-drama",
            Self::ComicDrama => "comic-drama",
            Self::AiDrama => "ai-drama",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::RealDrama => "真人短剧",
            Self::ComicDrama => "漫剧",
            Self::AiDrama => "AI短剧",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim() {
            "real-drama" => Some(Self::RealDrama),
            "comic-drama" => Some(Self::ComicDrama),
            "ai-drama" => Some(Self::AiDrama),
            _ => None,
        }
    }
}

/// Top-level page inside the Hongguo sidebar.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidebarPage {
    #[default]
    Watching,
    Discover,
    Mine,
}

/// Active feed tab inside the sidebar's 「发现」 page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavTab {
    #[default]
    Recommend,
    Rank,
    Category,
    Search,
}

impl NavTab {
    pub const ALL: [Self; 4] = [Self::Recommend, Self::Rank, Self::Category, Self::Search];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Recommend => "推荐",
            Self::Rank => "榜单",
            Self::Category => "分类",
            Self::Search => "搜索",
        }
    }

    pub const fn action_id(self) -> &'static str {
        match self {
            Self::Recommend => ACT_TAB_RECOMMEND,
            Self::Rank => ACT_TAB_RANK,
            Self::Category => ACT_TAB_CATEGORY,
            Self::Search => ACT_TAB_SEARCH,
        }
    }
}

/// Sub-list shown inside the sidebar's 「我的」 page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MineSub {
    #[default]
    Favorites,
    History,
}

/// Compact drama card returned by home sections, rankings, categories, and search.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DramaSummary {
    pub series_id: String,
    pub title: String,
    pub cover: String,
    pub intro: String,
    pub episode_count: u32,
    pub score: Option<String>,
    pub heat_text: Option<String>,
    pub tags: Vec<String>,
    pub vertical: Option<bool>,
    pub content_type: Option<u32>,
    pub first_vid: Option<String>,
}

/// Single episode entry within a [`DramaDetail`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EpisodeInfo {
    pub vid: String,
    pub index: u32,
    pub title: String,
    pub cover: String,
    pub duration_secs: f64,
    pub vertical: bool,
    pub comment_count: u64,
    pub digg_count: u64,
}

/// Full drama detail including complete episode catalog from signed App API.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DramaDetail {
    pub series_id: String,
    pub title: String,
    pub cover: String,
    pub intro: String,
    pub episode_count: u32,
    pub vertical: bool,
    pub score: Option<String>,
    pub heat_text: Option<String>,
    pub tags: Vec<String>,
    pub episodes: Vec<EpisodeInfo>,
    /// Native upstream multi-season metadata from `multi_video_detail/preload/v1`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_multi_season: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub season_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_id: Option<String>,
}

/// Compact reference to one season belonging to a multi-season `related_album_id` group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeasonRef {
    pub series_id: String,
    pub title: String,
    pub cover: String,
    pub episode_count: u32,
    pub season_index: u32,
    pub album_id: String,
}

impl DramaDetail {
    /// Finds an episode by its numeric `vid` string.
    pub fn find_episode_by_vid(&self, vid: &str) -> Option<&EpisodeInfo> {
        self.episodes.iter().find(|ep| ep.vid == vid)
    }

    /// Finds an episode by 1-based episode index.
    pub fn find_episode_by_index(&self, index: u32) -> Option<&EpisodeInfo> {
        self.episodes.iter().find(|ep| ep.index == index)
    }

    /// Returns the adjacent episode relative to `current_vid` (`delta = +1` for next, `-1` for prev).
    pub fn adjacent_episode(&self, current_vid: &str, delta: i32) -> Option<&EpisodeInfo> {
        let pos = self.episodes.iter().position(|ep| ep.vid == current_vid)?;
        let target = pos.checked_add_signed(delta as isize)?;
        self.episodes.get(target)
    }

    /// Total known episode count (max of declared `episode_count` and loaded `episodes.len()`).
    pub fn total_episodes(&self) -> u32 {
        self.episode_count.max(self.episodes.len() as u32)
    }
}

/// Theme/genre filter chip returned by the category landpage endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CategoryFilter {
    pub id: String,
    pub label: String,
}

/// Single timed comment / danmaku item fetched for an episode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DanmakuItem {
    pub text: String,
    pub offset_ms: u64,
    pub likes: u64,
}

/// Persisted watch history record for one drama series.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryEntry {
    pub series_id: String,
    pub title: String,
    pub cover: String,
    pub vertical: bool,
    pub episode_count: u32,
    pub last_vid: String,
    pub last_episode_index: u32,
    pub watched_indices: Vec<u32>,
    pub updated_at_ms: u64,
    /// Playback position in `last_vid`, in milliseconds (0 = from the start).
    pub last_position_ms: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_multi_season: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub season_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_id: Option<String>,
}

impl HistoryEntry {
    pub fn is_episode_watched(&self, episode_index: u32) -> bool {
        self.watched_indices.binary_search(&episode_index).is_ok()
            || self.watched_indices.contains(&episode_index)
    }

    fn normalize(&mut self) {
        self.title = truncate_utf8(&self.title, MAX_STORED_TITLE_BYTES);
        self.cover = truncate_utf8(&self.cover, MAX_STORED_COVER_BYTES);
        if self.last_episode_index > 0 {
            self.watched_indices.push(self.last_episode_index);
        }
        self.watched_indices.retain(|&idx| idx > 0);
        self.watched_indices.sort_unstable();
        self.watched_indices.dedup();
        if self.watched_indices.len() > MAX_WATCHED_INDICES_PER_HISTORY {
            let keep_from = self.watched_indices.len() - MAX_WATCHED_INDICES_PER_HISTORY;
            self.watched_indices.drain(..keep_from);
        }
    }
}

/// Persisted favorite / follow-drama record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FavoriteEntry {
    pub series_id: String,
    pub title: String,
    pub cover: String,
    pub vertical: bool,
    pub episode_count: u32,
    pub added_at_ms: u64,
    /// `true` once this favorite is known to exist on the logged-in account's cloud bookshelf.
    pub synced: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_multi_season: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub season_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_id: Option<String>,
}

impl FavoriteEntry {
    fn normalize(&mut self) {
        self.title = truncate_utf8(&self.title, MAX_STORED_TITLE_BYTES);
        self.cover = truncate_utf8(&self.cover, MAX_STORED_COVER_BYTES);
    }
}

/// Non-secret profile of the logged-in Hongguo account (cookies live in the host secret store).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountProfile {
    pub uid: String,
    pub name: String,
    pub logged_in_at_ms: u64,
}

impl AccountProfile {
    fn normalize(&mut self) {
        self.name = truncate_utf8(&self.name, 96);
        self.uid = truncate_utf8(&self.uid, 32);
    }
}

/// Cloud bookshelf metadata used to fill in favorites imported from the account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeriesMeta {
    pub series_id: String,
    pub title: String,
    pub cover: String,
    pub episode_count: u32,
    pub vertical: Option<bool>,
    pub is_multi_season: bool,
    pub season_index: Option<u32>,
    pub album_id: Option<String>,
}

/// User-configurable plugin settings persisted across sessions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginSettings {
    pub quality: QualityPref,
    pub danmaku_enabled: bool,
    pub speed_index: usize,
    pub default_portrait: bool,
    pub auto_next: bool,
    /// Upload watch progress to the logged-in Hongguo account.
    pub cloud_sync: bool,
    /// Automatically open the next linked season when the final episode of a multi-season drama ends.
    pub auto_next_season: bool,
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            quality: QualityPref::Auto,
            danmaku_enabled: true,
            speed_index: 0,
            default_portrait: true,
            auto_next: true,
            cloud_sync: true,
            auto_next_season: true,
        }
    }
}

impl PluginSettings {
    /// Returns the effective playback speed multiplier from `SPEED_STEPS`.
    pub fn playback_speed(&self) -> f64 {
        speed_at(self.speed_index)
    }

    /// Clamps `speed_index` into `0..SPEED_STEPS.len()`.
    pub fn normalize(&mut self) {
        if self.speed_index >= SPEED_STEPS.len() {
            self.speed_index %= SPEED_STEPS.len();
        }
    }
}

/// Root persisted plugin state stored in Iris plugin storage (`Task::StateWrite`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginPersistedState {
    pub schema_version: u32,
    pub device: Option<DeviceSession>,
    pub settings: PluginSettings,
    pub favorites: Vec<FavoriteEntry>,
    pub history: Vec<HistoryEntry>,
    pub account: Option<AccountProfile>,
    /// Favorites removed locally that may still exist on the cloud bookshelf.
    pub pending_unfavorites: Vec<String>,
    pub last_cloud_sync_ms: u64,
}

impl Default for PluginPersistedState {
    fn default() -> Self {
        Self {
            schema_version: PERSISTED_SCHEMA_VERSION,
            device: None,
            settings: PluginSettings::default(),
            favorites: Vec::new(),
            history: Vec::new(),
            account: None,
            pending_unfavorites: Vec::new(),
            last_cloud_sync_ms: 0,
        }
    }
}

impl PluginPersistedState {
    /// Returns `true` if `series_id` is in the user's favorites list.
    pub fn is_favorite(&self, series_id: &str) -> bool {
        !series_id.is_empty() && self.favorites.iter().any(|f| f.series_id == series_id)
    }

    /// Toggles `entry.series_id` in favorites, returning `true` if now favorited.
    ///
    /// Removing a favorite that is known to be on the cloud bookshelf remembers it in
    /// [`Self::pending_unfavorites`] so a later cloud merge cannot bring it back.
    pub fn toggle_favorite(&mut self, mut entry: FavoriteEntry) -> bool {
        if entry.series_id.trim().is_empty() {
            return false;
        }
        if let Some(pos) = self
            .favorites
            .iter()
            .position(|f| f.series_id == entry.series_id)
        {
            let removed = self.favorites.remove(pos);
            if removed.synced {
                self.remember_unfavorite(&removed.series_id);
            }
            false
        } else {
            entry.synced = false;
            entry.normalize();
            self.pending_unfavorites
                .retain(|sid| *sid != entry.series_id);
            self.favorites.insert(0, entry);
            self.prune();
            true
        }
    }

    /// Queues a bookshelf removal for the next sync (bounded; oldest dropped first).
    pub fn remember_unfavorite(&mut self, series_id: &str) {
        if !self.pending_unfavorites.iter().any(|s| s == series_id) {
            self.pending_unfavorites.push(series_id.to_string());
        }
        if self.pending_unfavorites.len() > MAX_PENDING_UNFAVORITES {
            let drop = self.pending_unfavorites.len() - MAX_PENDING_UNFAVORITES;
            self.pending_unfavorites.drain(..drop);
        }
    }

    /// Marks the given favorites as present on the cloud bookshelf.
    pub fn mark_favorites_synced(&mut self, series_ids: &[String]) {
        for fav in &mut self.favorites {
            if series_ids.contains(&fav.series_id) {
                fav.synced = true;
            }
        }
    }

    /// Forgets pending cloud removals that the server has acknowledged.
    pub fn clear_pending_unfavorites(&mut self, series_ids: &[String]) {
        self.pending_unfavorites
            .retain(|sid| !series_ids.iter().any(|done| done == sid));
    }

    /// Unions the cloud bookshelf into local favorites without ever dropping local entries.
    ///
    /// `cloud` holds `(series_id, collect_time_ms)` newest first. Cloud-only ids are imported
    /// as placeholders (title/cover filled later by [`Self::apply_series_meta`]) only while there
    /// is free room under [`MAX_FAVORITE_ENTRIES`], so an import never evicts local favorites.
    /// Returns the imported ids.
    pub fn merge_cloud_favorites(&mut self, cloud: &[(String, u64)]) -> Vec<String> {
        let mut imported = Vec::new();
        for (sid, collected_ms) in cloud {
            if sid.trim().is_empty() || self.pending_unfavorites.iter().any(|p| p == sid) {
                continue;
            }
            if let Some(local) = self.favorites.iter_mut().find(|f| f.series_id == *sid) {
                local.synced = true;
                continue;
            }
            if self.favorites.len() >= MAX_FAVORITE_ENTRIES {
                continue;
            }
            self.favorites.push(FavoriteEntry {
                series_id: sid.clone(),
                vertical: true,
                added_at_ms: *collected_ms,
                synced: true,
                ..Default::default()
            });
            imported.push(sid.clone());
        }
        self.fill_favorite_meta_from_history();
        self.prune();
        imported
    }

    /// Backfills missing title / cover / episode count on favorites from already-known local
    /// watch history so imported cloud favorites avoid unnecessary metadata fetches.
    pub fn fill_favorite_meta_from_history(&mut self) {
        for fav in &mut self.favorites {
            if !fav.title.trim().is_empty() && !fav.cover.trim().is_empty() {
                continue;
            }
            if let Some(hist) = self.history.iter().find(|h| h.series_id == fav.series_id) {
                if fav.title.trim().is_empty() && !hist.title.trim().is_empty() {
                    fav.title = hist.title.clone();
                }
                if fav.cover.trim().is_empty() && !hist.cover.trim().is_empty() {
                    fav.cover = hist.cover.clone();
                }
                if fav.episode_count == 0 {
                    fav.episode_count = hist.episode_count;
                }
                fav.normalize();
            }
        }
    }

    /// Fills missing title / cover / episode count on favorites and history from cloud metadata.
    pub fn apply_series_meta(&mut self, metas: &[SeriesMeta]) {
        for meta in metas {
            if let Some(fav) = self
                .favorites
                .iter_mut()
                .find(|f| f.series_id == meta.series_id)
            {
                if fav.title.trim().is_empty() && !meta.title.trim().is_empty() {
                    fav.title = meta.title.clone();
                }
                if fav.cover.trim().is_empty() && !meta.cover.trim().is_empty() {
                    fav.cover = meta.cover.clone();
                }
                if fav.episode_count == 0 {
                    fav.episode_count = meta.episode_count;
                }
                if let Some(vertical) = meta.vertical {
                    fav.vertical = vertical;
                }
                if meta.is_multi_season {
                    fav.is_multi_season = true;
                }
                if fav.season_index.is_none() {
                    fav.season_index = meta.season_index;
                }
                if fav.album_id.is_none() {
                    fav.album_id = meta.album_id.clone();
                }
                fav.normalize();
            }
            if let Some(hist) = self
                .history
                .iter_mut()
                .find(|h| h.series_id == meta.series_id)
            {
                if meta.is_multi_season {
                    hist.is_multi_season = true;
                }
                if hist.season_index.is_none() {
                    hist.season_index = meta.season_index;
                }
                if hist.album_id.is_none() {
                    hist.album_id = meta.album_id.clone();
                }
            }
        }
    }

    /// Series ids of favorites still missing a title or cover.
    pub fn favorites_missing_meta(&self) -> Vec<String> {
        self.favorites
            .iter()
            .filter(|f| f.title.trim().is_empty() || f.cover.trim().is_empty())
            .map(|f| f.series_id.clone())
            .collect()
    }

    /// Series ids of local favorites not yet uploaded to the cloud bookshelf.
    pub fn unsynced_favorites(&self) -> Vec<String> {
        self.favorites
            .iter()
            .filter(|f| !f.synced)
            .map(|f| f.series_id.clone())
            .collect()
    }

    /// Merges cloud watch history (newer progress wins; watched episodes are unioned).
    pub fn merge_cloud_history(&mut self, rows: Vec<HistoryEntry>) {
        for row in rows {
            if row.series_id.trim().is_empty() {
                continue;
            }
            match self
                .history
                .iter_mut()
                .find(|h| h.series_id == row.series_id)
            {
                Some(local) => {
                    local
                        .watched_indices
                        .extend(row.watched_indices.iter().copied());
                    if row.updated_at_ms > local.updated_at_ms && !row.last_vid.is_empty() {
                        local.last_vid = row.last_vid.clone();
                        local.last_episode_index = row.last_episode_index;
                        local.last_position_ms = row.last_position_ms;
                        local.updated_at_ms = row.updated_at_ms;
                    }
                    if local.title.trim().is_empty() {
                        local.title = row.title.clone();
                    }
                    if local.cover.trim().is_empty() {
                        local.cover = row.cover.clone();
                    }
                    if local.episode_count == 0 {
                        local.episode_count = row.episode_count;
                    }
                }
                None => self.history.push(row),
            }
        }
        self.fill_favorite_meta_from_history();
        self.prune();
    }

    /// Clears the account profile and per-account sync markers (local favorites are kept).
    pub fn forget_account(&mut self) {
        self.account = None;
        self.pending_unfavorites.clear();
        self.last_cloud_sync_ms = 0;
        for fav in &mut self.favorites {
            fav.synced = false;
        }
    }

    /// Looks up persisted watch history for `series_id`.
    pub fn history_for(&self, series_id: &str) -> Option<&HistoryEntry> {
        self.history.iter().find(|h| h.series_id == series_id)
    }

    /// Records or merges a watch history update, keeping most recently watched first.
    pub fn record_watch(&mut self, mut entry: HistoryEntry) {
        if entry.series_id.trim().is_empty() {
            return;
        }
        if let Some(pos) = self
            .history
            .iter()
            .position(|h| h.series_id == entry.series_id)
        {
            let existing = self.history.remove(pos);
            entry.watched_indices.extend(existing.watched_indices);
            if entry.title.is_empty() {
                entry.title = existing.title;
            }
            if entry.cover.is_empty() {
                entry.cover = existing.cover;
            }
            if entry.episode_count == 0 {
                entry.episode_count = existing.episode_count;
            }
            if !entry.is_multi_season {
                entry.is_multi_season = existing.is_multi_season;
            }
            if entry.season_index.is_none() {
                entry.season_index = existing.season_index;
            }
            if entry.album_id.is_none() {
                entry.album_id = existing.album_id;
            }
        }
        entry.normalize();
        self.history.insert(0, entry);
        self.fill_favorite_meta_from_history();
        self.prune();
    }

    /// Deduplicates, sorts newest-first, normalizes fields, and enforces entry count caps
    /// (`MAX_HISTORY_ENTRIES = 60`, `MAX_FAVORITE_ENTRIES = 100`).
    pub fn prune(&mut self) {
        self.schema_version = PERSISTED_SCHEMA_VERSION;
        self.settings.normalize();

        // History: newest first, deduplicated by series_id, capped at 60.
        self.history
            .sort_by_key(|h| std::cmp::Reverse(h.updated_at_ms));
        let mut seen_hist = BTreeSet::new();
        self.history
            .retain(|h| !h.series_id.trim().is_empty() && seen_hist.insert(h.series_id.clone()));
        self.history.truncate(MAX_HISTORY_ENTRIES);
        for item in &mut self.history {
            item.normalize();
        }

        // Favorites: newest first, deduplicated by series_id, capped at 100.
        self.favorites
            .sort_by_key(|f| std::cmp::Reverse(f.added_at_ms));
        let mut seen_fav = BTreeSet::new();
        self.favorites
            .retain(|f| !f.series_id.trim().is_empty() && seen_fav.insert(f.series_id.clone()));
        self.favorites.truncate(MAX_FAVORITE_ENTRIES);
        for item in &mut self.favorites {
            item.normalize();
        }

        let mut seen_pending = BTreeSet::new();
        self.pending_unfavorites
            .retain(|sid| !sid.trim().is_empty() && seen_pending.insert(sid.clone()));
        if self.pending_unfavorites.len() > MAX_PENDING_UNFAVORITES {
            let drop = self.pending_unfavorites.len() - MAX_PENDING_UNFAVORITES;
            self.pending_unfavorites.drain(..drop);
        }
        if let Some(account) = self.account.as_mut() {
            account.normalize();
        }
    }

    /// Prunes and serializes state into compact JSON guaranteed to stay under
    /// [`MAX_PERSISTED_STATE_BYTES`] (well below Iris's 48 KiB raw state value quota).
    pub fn to_json_bounded(&mut self) -> Result<String, serde_json::Error> {
        self.prune();
        let mut json = serde_json::to_string(self)?;
        if json.len() <= MAX_PERSISTED_STATE_BYTES {
            return Ok(json);
        }

        // Phase 1: shrink per-entry watched_indices lists down to last 16 indices.
        for h in &mut self.history {
            if h.watched_indices.len() > 16 {
                let keep_from = h.watched_indices.len() - 16;
                h.watched_indices.drain(..keep_from);
            }
        }
        json = serde_json::to_string(self)?;
        if json.len() <= MAX_PERSISTED_STATE_BYTES {
            return Ok(json);
        }

        // Phase 2: trim oldest history entries while needed.
        while json.len() > MAX_PERSISTED_STATE_BYTES && !self.history.is_empty() {
            let new_len = (self.history.len() * 3) / 4;
            self.history.truncate(new_len);
            json = serde_json::to_string(self)?;
        }

        // Phase 3: trim oldest favorites only if still over budget.
        while json.len() > MAX_PERSISTED_STATE_BYTES && !self.favorites.is_empty() {
            let new_len = (self.favorites.len() * 3) / 4;
            self.favorites.truncate(new_len);
            json = serde_json::to_string(self)?;
        }

        Ok(json)
    }
}

/// Live metadata for the currently playing Hongguo episode.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NowPlayingState {
    pub series_id: String,
    pub drama_title: String,
    pub vid: String,
    pub episode_index: u32,
    pub episode_count: u32,
    pub vertical: bool,
    pub width: u32,
    pub height: u32,
    pub definition: String,
    pub codec: String,
    pub duration_secs: f64,
    pub paused: bool,
    /// Last playback position the host reported for this episode.
    pub position_secs: f64,
    /// Set once the host opened this episode; progress before that belongs to the previous one.
    pub opened: bool,
    /// Position last written to history, so unchanged progress is not saved again.
    pub saved_position_ms: Option<u64>,
    pub is_multi_season: bool,
    pub season_index: Option<u32>,
    pub album_id: Option<String>,
}

/// Pagination cursor shared by rankings, categories, and search feeds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedCursor {
    pub page: u32,
    pub offset: u64,
    pub session_id: String,
    pub search_id: String,
    pub passback: String,
    pub has_more: bool,
    /// Dramas listed by earlier pages of a chart; `None` once a page's place is unknown.
    pub listed: Option<u32>,
}

impl FeedCursor {
    pub fn is_first_page(&self) -> bool {
        self.page <= 1 && self.offset == 0 && self.session_id.is_empty()
    }

    /// Dramas listed before the page this cursor asks for.
    pub fn listed_before(&self) -> Option<u32> {
        if self.is_first_page() {
            Some(0)
        } else {
            self.listed
        }
    }
}

/// Progress of an in-flight web QR login, rendered by the login modal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginStage {
    #[default]
    Loading,
    Waiting,
    Scanned,
    Confirming,
    Expired,
    Failed,
}

/// Login modal view model (never holds the QR token or cookies).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoginView {
    pub stage: LoginStage,
    pub qr_rows: Vec<String>,
    pub message: Option<String>,
}

/// Cloud sync status shown next to the account line.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudView {
    /// `true` once the stored credential has been loaded for the persisted profile.
    pub ready: bool,
    pub syncing: bool,
    pub error: Option<String>,
    /// The server rejected the stored login; the account line offers to scan again.
    pub relogin: bool,
}

/// Ephemeral in-memory UI state rendered by `crate::ui`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiViewState {
    pub active_preset: Option<String>,
    pub page: SidebarPage,
    pub active_tab: NavTab,
    pub mine_sub: MineSub,
    pub login: Option<LoginView>,
    pub cloud: CloudView,
    pub home_section_idx: usize,
    pub home_sections: Vec<(String, Vec<DramaSummary>)>,
    pub chart: ChartSlug,
    pub rank_items: Vec<DramaSummary>,
    pub rank_cursor: FeedCursor,
    pub category: CategorySlug,
    pub category_themes: Vec<CategoryFilter>,
    pub selected_theme: Option<String>,
    pub category_items: Vec<DramaSummary>,
    pub category_cursor: FeedCursor,
    pub search_query: String,
    pub search_items: Vec<DramaSummary>,
    pub search_cursor: FeedCursor,
    /// Episode page of the sidebar's now-playing grid.
    pub episode_chunk: usize,
    pub now_playing: Option<NowPlayingState>,
    pub loading_label: Option<String>,
    pub error_banner: Option<String>,
    pub danmaku_count: usize,
    /// Linked seasons sharing `now_playing.album_id`, sorted by `season_index`.
    pub current_seasons: Vec<SeasonRef>,
    /// True while background multi-season discovery is running for the active drama.
    pub season_discovery_loading: bool,
    /// Set when the final episode ends and a next linked season is available.
    pub season_ended_next: Option<SeasonRef>,
}

/// Formats a concise season badge (`"第2季"`) for a positive 1-based season index.
pub fn format_season_badge(season_index: Option<u32>) -> Option<String> {
    let idx = season_index.filter(|&n| n > 0 && n <= 1000)?;
    Some(format!("第{idx}季"))
}

/// Extracts the common series title stem by stripping trailing season markers
/// (e.g. `第二季`, `第2部`, `（下）`, ` 2`) while preserving multi-digit years like `1988`.
pub fn extract_series_stem(title: &str) -> Option<String> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut base = trimmed;
    let mut stripped = false;
    for (open, close) in [('（', '）'), ('(', ')'), ('【', '】'), ('[', ']')] {
        if let Some(inner_start) = base.rfind(open)
            && base.ends_with(close)
        {
            let inner = base[inner_start + open.len_utf8()..base.len() - close.len_utf8()].trim();
            if is_season_marker_token(inner) {
                base = base[..inner_start].trim_end();
                stripped = true;
                break;
            }
        }
    }

    if !stripped {
        if let Some(stem) = strip_trailing_di_season(base) {
            base = stem;
            stripped = true;
        } else {
            for suffix in ["上季", "下季", "中季", "上部", "下部", "续集"] {
                if let Some(stem) = base.strip_suffix(suffix) {
                    base = stem;
                    stripped = true;
                    break;
                }
            }
        }
    }

    if !stripped {
        for roman in [" IV", " III", " II", "·IV", "·III", "·II"] {
            if let Some(stem) = base.strip_suffix(roman) {
                base = stem;
                stripped = true;
                break;
            }
        }
    }
    if !stripped
        && let Some(last) = base.chars().next_back()
        && ('2'..='9').contains(&last)
    {
        let before = &base[..base.len() - last.len_utf8()];
        let prev_is_digit = before
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_digit());
        if !prev_is_digit && !before.is_empty() {
            base = before;
            stripped = true;
        }
    }

    if !stripped {
        return None;
    }

    let cleaned = base
        .trim_end_matches(|c: char| {
            c.is_whitespace() || matches!(c, '·' | '-' | '—' | ':' | '：' | '之' | '，' | ',')
        })
        .trim();
    if cleaned.chars().count() < 2 {
        return None;
    }
    Some(cleaned.to_string())
}

fn is_season_marker_token(token: &str) -> bool {
    if matches!(
        token,
        "上" | "中" | "下" | "上季" | "下季" | "上部" | "下部" | "续集" | "完结篇"
    ) {
        return true;
    }
    strip_trailing_di_season(token).is_some_and(|rest| rest.is_empty())
}

fn strip_trailing_di_season(s: &str) -> Option<&str> {
    let unit = s.chars().next_back()?;
    if !matches!(unit, '季' | '部' | '辑' | '卷') {
        return None;
    }
    let before_unit = &s[..s.len() - unit.len_utf8()];
    let di_pos = before_unit.rfind('第')?;
    let num_part = before_unit[di_pos + '第'.len_utf8()..].trim();
    if num_part.is_empty() || num_part.chars().count() > 4 {
        return None;
    }
    let valid_num = num_part.chars().all(|c| {
        c.is_ascii_digit()
            || matches!(
                c,
                '零' | '〇'
                    | '一'
                    | '二'
                    | '两'
                    | '三'
                    | '四'
                    | '五'
                    | '六'
                    | '七'
                    | '八'
                    | '九'
                    | '十'
                    | '百'
            )
    });
    valid_num.then_some(&s[..di_pos])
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

    #[test]
    fn persisted_state_roundtrips_and_defaults_cleanly() {
        let mut state = PluginPersistedState {
            schema_version: PERSISTED_SCHEMA_VERSION,
            device: Some(DeviceSession {
                device_id: "3427596767620026".into(),
                install_id: "3427596767624122".into(),
                cdid: "11111111-2222-4333-8444-555555555555".into(),
                cookie: "store-region=cn-bj; store-region-src=did; install_id=3427596767624122"
                    .into(),
                created_at_ms: 1_796_800_000_000,
                sticky_video_tab_host: Some("api5-normal-sinfonlineb.fqnovel.com".into()),
                sticky_host_until_ms: 1_796_800_600_000,
                profile_id: String::new(),
            }),
            settings: PluginSettings {
                quality: QualityPref::P1080,
                danmaku_enabled: true,
                speed_index: 2,
                default_portrait: true,
                auto_next: true,
                cloud_sync: true,
                auto_next_season: true,
            },
            favorites: Vec::new(),
            history: Vec::new(),
            account: None,
            pending_unfavorites: Vec::new(),
            last_cloud_sync_ms: 0,
        };

        assert!(state.toggle_favorite(FavoriteEntry {
            series_id: "7710503618658454553".into(),
            title: "初见玫瑰".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image".into(),
            vertical: true,
            episode_count: 78,
            added_at_ms: 100,
            synced: false,
            ..Default::default()
        }));
        assert!(state.is_favorite("7710503618658454553"));

        state.record_watch(HistoryEntry {
            series_id: "7710503618658454553".into(),
            title: "初见玫瑰".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image".into(),
            vertical: true,
            episode_count: 78,
            last_vid: "7710505458045291545".into(),
            last_episode_index: 6,
            watched_indices: vec![1, 2, 3, 6],
            updated_at_ms: 200,
            last_position_ms: 0,
            ..Default::default()
        });

        let encoded = state.to_json_bounded().unwrap();
        let decoded: PluginPersistedState = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, state);
        assert_eq!(decoded.settings.playback_speed(), 1.5);
        assert!(decoded.device.as_ref().unwrap().is_valid());
        assert_eq!(
            decoded
                .device
                .as_ref()
                .unwrap()
                .active_sticky_host(1_796_800_100_000),
            Some("api5-normal-sinfonlineb.fqnovel.com")
        );
        assert_eq!(
            decoded
                .device
                .as_ref()
                .unwrap()
                .active_sticky_host(1_796_800_700_000),
            None
        );

        // Toggle favorite off removes it cleanly.
        assert!(!state.toggle_favorite(FavoriteEntry {
            series_id: "7710503618658454553".into(),
            ..Default::default()
        }));
        assert!(!state.is_favorite("7710503618658454553"));
    }

    #[test]
    fn persisted_state_prunes_caps_and_stays_under_48_kib_budget() {
        let mut state = PluginPersistedState::default();
        for i in 0..140u64 {
            state.history.push(HistoryEntry {
                series_id: format!("771050361865845{:04}", i),
                title: format!("超长测试短剧标题第{i}部·豪门重生甜宠爽剧全集完整版"),
                cover: format!(
                    "https://p3-novel.byteimg.com/novel-pic/hash_{i:016x}~tplv-shrink:640:0.image"
                ),
                vertical: i % 2 == 0,
                episode_count: 100,
                last_vid: format!("771050545804529{:04}", i),
                last_episode_index: 99,
                watched_indices: (1..=200).collect(),
                updated_at_ms: i * 1000,
                last_position_ms: 0,
                ..Default::default()
            });
        }
        // Add duplicate series_id to verify dedup keeps newest.
        state.history.push(HistoryEntry {
            series_id: "7710503618658450139".into(),
            title: "older dup".into(),
            updated_at_ms: 1,
            ..Default::default()
        });

        for i in 0..180u64 {
            state.favorites.push(FavoriteEntry {
                series_id: format!("881050361865845{:04}", i),
                title: format!("收藏短剧第{i}部·古装权谋悬疑微短剧"),
                cover: format!(
                    "https://p3-novel.byteimg.com/novel-pic/fav_{i:016x}~tplv-shrink:640:0.image"
                ),
                vertical: true,
                episode_count: 80,
                added_at_ms: i * 1000,
                synced: false,
                ..Default::default()
            });
        }

        state.prune();
        assert_eq!(state.history.len(), MAX_HISTORY_ENTRIES);
        assert_eq!(state.favorites.len(), MAX_FAVORITE_ENTRIES);
        assert_eq!(state.history[0].series_id, "7710503618658450139");
        assert!(state.history[0].title.contains("139"));
        assert!(
            state
                .history
                .iter()
                .all(|h| h.watched_indices.len() <= MAX_WATCHED_INDICES_PER_HISTORY)
        );

        let json = state.to_json_bounded().unwrap();
        assert!(
            json.len() < 48 * 1024,
            "serialized state {} bytes must stay strictly under 48 KiB",
            json.len()
        );
        assert!(
            json.len() <= MAX_PERSISTED_STATE_BYTES,
            "serialized state {} bytes must stay within {} byte soft cap",
            json.len(),
            MAX_PERSISTED_STATE_BYTES
        );
    }

    #[test]
    fn cloud_favorite_merge_never_drops_local_and_respects_pending_removals() {
        let mut state = PluginPersistedState::default();
        assert!(state.toggle_favorite(FavoriteEntry {
            series_id: "1001".into(),
            title: "本机收藏".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/local.image".into(),
            added_at_ms: 10,
            ..Default::default()
        }));
        assert_eq!(state.unsynced_favorites(), vec!["1001".to_string()]);

        let imported = state.merge_cloud_favorites(&[
            ("1001".into(), 5),
            ("2002".into(), 20),
            ("3003".into(), 30),
        ]);
        assert_eq!(imported, vec!["2002".to_string(), "3003".to_string()]);
        assert!(state.favorites.iter().all(|f| f.synced));
        assert_eq!(state.favorites_missing_meta().len(), 2);

        // Removing a synced favorite remembers it so the next merge cannot resurrect it.
        assert!(!state.toggle_favorite(FavoriteEntry {
            series_id: "2002".into(),
            ..Default::default()
        }));
        assert_eq!(state.pending_unfavorites, vec!["2002".to_string()]);
        assert!(
            state
                .merge_cloud_favorites(&[("2002".into(), 20)])
                .is_empty()
        );
        assert!(!state.is_favorite("2002"));
        state.clear_pending_unfavorites(&["2002".to_string()]);
        assert!(state.pending_unfavorites.is_empty());

        state.apply_series_meta(&[SeriesMeta {
            series_id: "3003".into(),
            title: "云端剧".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/x.image".into(),
            episode_count: 80,
            vertical: Some(true),
            ..Default::default()
        }]);
        assert!(state.favorites_missing_meta().is_empty());

        state.account = Some(AccountProfile {
            uid: "42".into(),
            name: "红果用户".into(),
            logged_in_at_ms: 1,
        });
        state.forget_account();
        assert!(state.account.is_none());
        assert_eq!(state.favorites.len(), 2, "logout keeps local favorites");
        assert!(state.favorites.iter().all(|f| !f.synced));
    }

    #[test]
    fn slugs_and_drama_detail_helpers_work() {
        for chart in ChartSlug::ALL {
            assert_eq!(ChartSlug::from_slug(chart.as_str()), Some(chart));
            assert!(!chart.label().is_empty());
        }
        for cat in CategorySlug::ALL {
            assert_eq!(CategorySlug::from_slug(cat.as_str()), Some(cat));
            assert!(!cat.label().is_empty());
        }
        for q in QualityPref::ALL {
            assert_eq!(QualityPref::from_str_lossy(q.as_str()), q);
            assert!(!q.label().is_empty());
        }

        let detail = DramaDetail {
            series_id: "100".into(),
            title: "测试剧".into(),
            episode_count: 3,
            episodes: vec![
                EpisodeInfo {
                    vid: "v1".into(),
                    index: 1,
                    ..Default::default()
                },
                EpisodeInfo {
                    vid: "v2".into(),
                    index: 2,
                    ..Default::default()
                },
                EpisodeInfo {
                    vid: "v3".into(),
                    index: 3,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert_eq!(detail.adjacent_episode("v1", 1).unwrap().vid, "v2");
        assert_eq!(detail.adjacent_episode("v2", -1).unwrap().vid, "v1");
        assert!(detail.adjacent_episode("v1", -1).is_none());
        assert!(detail.adjacent_episode("v3", 1).is_none());
    }

    #[test]
    fn series_stem_extractor_handles_chinese_seasons_and_preserves_years() {
        assert_eq!(
            extract_series_stem("一夕错认，两世浮沉我不奉陪了第二季").as_deref(),
            Some("一夕错认，两世浮沉我不奉陪了")
        );
        assert_eq!(
            extract_series_stem("反向拿捏第2季").as_deref(),
            Some("反向拿捏")
        );
        assert_eq!(
            extract_series_stem("霸总追妻（下）").as_deref(),
            Some("霸总追妻")
        );
        assert_eq!(extract_series_stem("云渺 2").as_deref(), Some("云渺"));
        assert_eq!(extract_series_stem("重生1988"), None);
        assert_eq!(extract_series_stem("第2季"), None);
        assert_eq!(format_season_badge(Some(2)).as_deref(), Some("第2季"));
        assert_eq!(format_season_badge(Some(0)), None);
    }
}
