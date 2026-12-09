//! Canonical domain models, UI view state, and bounded persistent state for `iris-plugin-hongguo`.
//!
//! Kept intentionally independent of `api`, `crypto`, and `mp4` so all modules share one schema.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::presets::{
    ACT_TAB_CATEGORY, ACT_TAB_EPISODES, ACT_TAB_LIBRARY, ACT_TAB_RANK, ACT_TAB_RECOMMEND,
    ACT_TAB_SEARCH, SPEED_STEPS, speed_at,
};

/// Current persisted state schema version.
pub const PERSISTED_SCHEMA_VERSION: u32 = 1;

/// Iris plugin state key (`is_valid_id`, <= 64 bytes).
pub const STATE_STORAGE_KEY: &str = "hongguo_state_v1";

/// Maximum watch history entries retained in persistent storage.
pub const MAX_HISTORY_ENTRIES: usize = 60;

/// Maximum favorited dramas retained in persistent storage.
pub const MAX_FAVORITE_ENTRIES: usize = 100;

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
            Self::Auto => "自动最高画质（推荐）",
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
    #[default]
    HotDrama,
    HotRealDrama,
    HotComicDrama,
    HotAiDrama,
}

impl ChartSlug {
    pub const ALL: [Self; 4] = [
        Self::HotDrama,
        Self::HotRealDrama,
        Self::HotComicDrama,
        Self::HotAiDrama,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotDrama => "hot-drama",
            Self::HotRealDrama => "hot-real-drama",
            Self::HotComicDrama => "hot-comic-drama",
            Self::HotAiDrama => "hot-ai-drama",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::HotDrama => "全站热榜",
            Self::HotRealDrama => "真人热剧",
            Self::HotComicDrama => "漫剧热榜",
            Self::HotAiDrama => "AI短剧榜",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim() {
            "hot-drama" => Some(Self::HotDrama),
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

/// Active tab inside the Hongguo sidebar workbench.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavTab {
    #[default]
    Recommend,
    Rank,
    Category,
    Search,
    Episodes,
    Library,
}

impl NavTab {
    pub const ALL: [Self; 6] = [
        Self::Recommend,
        Self::Rank,
        Self::Category,
        Self::Search,
        Self::Episodes,
        Self::Library,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Recommend => "推荐",
            Self::Rank => "榜单",
            Self::Category => "分类",
            Self::Search => "搜索",
            Self::Episodes => "选集",
            Self::Library => "追剧",
        }
    }

    pub const fn action_id(self) -> &'static str {
        match self {
            Self::Recommend => ACT_TAB_RECOMMEND,
            Self::Rank => ACT_TAB_RANK,
            Self::Category => ACT_TAB_CATEGORY,
            Self::Search => ACT_TAB_SEARCH,
            Self::Episodes => ACT_TAB_EPISODES,
            Self::Library => ACT_TAB_LIBRARY,
        }
    }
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
}

impl FavoriteEntry {
    fn normalize(&mut self) {
        self.title = truncate_utf8(&self.title, MAX_STORED_TITLE_BYTES);
        self.cover = truncate_utf8(&self.cover, MAX_STORED_COVER_BYTES);
    }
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
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            quality: QualityPref::Auto,
            danmaku_enabled: true,
            speed_index: 0,
            default_portrait: true,
            auto_next: true,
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
}

impl Default for PluginPersistedState {
    fn default() -> Self {
        Self {
            schema_version: PERSISTED_SCHEMA_VERSION,
            device: None,
            settings: PluginSettings::default(),
            favorites: Vec::new(),
            history: Vec::new(),
        }
    }
}

impl PluginPersistedState {
    /// Returns `true` if `series_id` is in the user's favorites list.
    pub fn is_favorite(&self, series_id: &str) -> bool {
        !series_id.is_empty() && self.favorites.iter().any(|f| f.series_id == series_id)
    }

    /// Toggles `entry.series_id` in favorites, returning `true` if now favorited.
    pub fn toggle_favorite(&mut self, mut entry: FavoriteEntry) -> bool {
        if entry.series_id.trim().is_empty() {
            return false;
        }
        if let Some(pos) = self
            .favorites
            .iter()
            .position(|f| f.series_id == entry.series_id)
        {
            self.favorites.remove(pos);
            false
        } else {
            entry.normalize();
            self.favorites.insert(0, entry);
            self.prune();
            true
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
        }
        entry.normalize();
        self.history.insert(0, entry);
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
}

/// Ephemeral in-memory UI state rendered by `crate::ui`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiViewState {
    pub active_preset: Option<String>,
    pub active_tab: NavTab,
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
    pub selected_drama: Option<DramaDetail>,
    pub episode_chunk: usize,
    pub now_playing: Option<NowPlayingState>,
    pub loading_label: Option<String>,
    pub error_banner: Option<String>,
    pub danmaku_count: usize,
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
            }),
            settings: PluginSettings {
                quality: QualityPref::P1080,
                danmaku_enabled: true,
                speed_index: 2,
                default_portrait: true,
                auto_next: true,
            },
            favorites: Vec::new(),
            history: Vec::new(),
        };

        assert!(state.toggle_favorite(FavoriteEntry {
            series_id: "7710503618658454553".into(),
            title: "初见玫瑰".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image".into(),
            vertical: true,
            episode_count: 78,
            added_at_ms: 100,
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
}
