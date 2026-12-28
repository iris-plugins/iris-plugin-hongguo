// SPDX-License-Identifier: GPL-3.0-only
//! Hongguo short drama plugin for Iris Media Player (protocol v2 / ABI v2).
//!
//! Exports a dual-role Wasm guest (`ControlStore` + isolated `StreamStore`):
//! - `Role::Stream`: routed exclusively to [`stream::HongguoStreamState`] (returns zero `HostCommand`s).
//! - `Role::Control`: managed by [`HongguoControlPlugin`] for catalog browsing, anonymous device
//!   registration, CENC MP4 probing, binge-watching presets/commands, watch history, and danmaku.

pub mod account;
pub mod api;
pub mod crypto;
pub mod mp4;
pub mod presets;
pub mod source;
pub mod state;
pub mod stream;
pub mod ui;

mod account_flow;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use iris_plugin_sdk::{
    api::{
        SidebarTab, SourceErrorKind,
        v2::{
            ErrorCode, Generation, HostCommand, HostEvent, Id, LogLevel, Role,
            enhance::OverlayWindow,
            source::SourcePage,
            task::{CredentialBucket, Task},
            task_result::{HttpResult, ReadResult, StoreRead, StoreWrite},
        },
    },
    client::{Host, Init, completed},
    ops, preset,
    serde_json::Value,
    ui::{playback, set_statuses, set_toolbar, toast},
    window::WindowMap,
};

use crate::{
    account::{
        ACCOUNT_SECRET_KEY, CookieJar, MAX_LOGIN_REDIRECT_HOPS, PASSPORT_HOME_URL,
        QR_ATTEMPT_TTL_MS, QrPollStatus, StoredCredential, build_account_info_request,
        build_check_qrconnect_request, build_get_qrcode_request, build_login_hop_request,
        build_logout_request,
        cloud::{
            CloudError, HistoryUpload, META_BATCH, UPDATE_BATCH, build_bookshelf_list_request,
            build_bookshelf_update_request, build_history_list_request,
            build_history_update_request, build_series_meta_request, parse_bookshelf_list,
            parse_cloud_ack, parse_history_list, parse_series_meta,
        },
        decode_credential, encode_credential, is_login_hop_allowed, parse_account_info_response,
        parse_check_qrconnect_response, parse_get_qrcode_response,
        qr::png_to_qr_rows,
        resolve_location, response_location, response_tt_token,
    },
    api::{
        DETAIL_HOSTS, DEVICE_REGISTER_HOSTS, DeviceProfile, HttpFailure, HttpRequestSpec,
        MAX_PLAYER_V5_BATCH, VIDEO_TAB_HOSTS,
        parser::{
            FeedPageResult, ResolvedPlayModel, SelectedStream, maybe_decompress_body,
            parse_app_category_response, parse_app_rank_response, parse_app_search_response,
            parse_danmaku_response, parse_detail_preload_response, parse_device_register_response,
            parse_fallback_play_response, parse_player_v5_batch_response, parse_video_tab_response,
            parse_web_category_html, parse_web_home_html, parse_web_rank_html, select_best_stream,
        },
        pick_device_profile,
        requests::{
            build_app_category_request, build_app_rank_request, build_app_search_request,
            build_danmaku_request, build_detail_preload_request, build_device_register_request,
            build_fallback_play_request, build_player_v5_request, build_video_detail_request,
            build_video_tab_request, build_web_category_request, build_web_home_request,
            build_web_rank_request, media_download_headers,
        },
    },
    mp4::{MoovProbe, ProbeStep, build_streaming_plan},
    presets::{
        ACT_CLEAR_HISTORY, ACT_EP_CHUNK_PICK, ACT_LOAD_MORE, ACT_LOGIN, ACT_LOGIN_CANCEL,
        ACT_LOGIN_POLL, ACT_LOGIN_REFRESH, ACT_LOGOUT, ACT_MINE_FAVORITES, ACT_MINE_HISTORY,
        ACT_OPEN_EPISODES, ACT_PAGE_DISCOVER, ACT_PAGE_MINE, ACT_PAGE_WATCHING,
        ACT_PREFIX_CATEGORY, ACT_PREFIX_CHART, ACT_PREFIX_EP_CHUNK, ACT_PREFIX_FAV,
        ACT_PREFIX_HOME_SECTION, ACT_PREFIX_PLAY_DRAMA, ACT_PREFIX_PLAY_EP,
        ACT_PREFIX_SWITCH_SEASON, ACT_PRESET_IMMERSE, ACT_PRESET_LANDSCAPE, ACT_PRESET_PORTRAIT,
        ACT_REFRESH, ACT_RESET_DEVICE, ACT_SEARCH_CLEAR, ACT_SEARCH_SEASONS, ACT_SEARCH_SUBMIT,
        ACT_SYNC_NOW, ACT_TAB_CATEGORY, ACT_TAB_RANK, ACT_TAB_RECOMMEND, ACT_TAB_SEARCH,
        ACT_THEME_PICK, ALL_SOURCE_IDS, CMD_CYCLE_SPEED, CMD_EXIT_PRESET, CMD_LIBRARY,
        CMD_NEXT_DRAMA, CMD_NEXT_EPISODE, CMD_PORTRAIT_WINDOW, CMD_PREV_DRAMA, CMD_PREV_EPISODE,
        CMD_RESTORE_WINDOW, CMD_SEARCH, CMD_SETTINGS, CMD_TOGGLE_DANMAKU, CMD_TOGGLE_DRAWER,
        CMD_TOGGLE_FAVORITE, CMD_TOGGLE_IMMERSE, CMD_TOGGLE_ORIENTATION, DANMAKU_TRACK_ID,
        MODAL_LOGIN_ID, MODAL_SETTINGS_ID, PRESET_IMMERSE, PRESET_LANDSCAPE, PRESET_PORTRAIT,
        SOURCE_CATEGORY, SOURCE_FAVORITES, SOURCE_HISTORY, SOURCE_ID, SOURCE_RANK,
        format_speed_label, is_own_source, next_orientation_preset, next_speed,
        normalize_preset_id, preset_short_label, recommended_preset_for_orientation,
    },
    source::{
        ENTRY_ACT_FAV_TOGGLE, FolderPath, LazyFallbackInfo, ListedDrama, ResolveTarget,
        build_channel_filter, build_chart_filter, build_drama_episodes_page, build_drama_list_page,
        build_favorites_page, build_history_page, build_resolved_media, build_theme_filter,
        category_from_filters, chart_from_filters, decode_feed_cursor, decode_kept_cursor,
        decode_offset_cursor, drama_entry_id, episode_entry_id, parse_entry_id, parse_folder_id,
    },
    state::{
        AccountProfile, CategoryFilter, CategorySlug, ChartSlug, CloudView, DeviceSession,
        DramaDetail, DramaSummary, EpisodeInfo, FavoriteEntry, FeedCursor, HistoryEntry,
        LoginStage, LoginView, MineSub, NavTab, NowPlayingState, PluginPersistedState, QualityPref,
        STATE_STORAGE_KEY, SeasonRef, SeriesMeta, SidebarPage, UiViewState, extract_series_stem,
    },
    stream::HongguoStreamState,
    ui::{
        EPISODE_CHUNK_SIZE, TimedCue, build_danmaku_cues, build_login_modal, build_settings_modal,
        build_sidebar, build_statuses, build_toolbar, slice_danmaku_cues_for_window,
    },
};

/// Maximum number of cached album->seasons mappings held in memory.
const MAX_ALBUM_SEASONS_CACHE: usize = 64;

/// Maximum candidate dramas verified per multi-season discovery search.
const MAX_SEASON_SEARCH_CANDIDATES: usize = 12;

/// Default HTTP body limit for HTML/JSON API responses in `ControlStore` (8 MiB).
const MAX_API_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Maximum bytes accepted per `MoovProbe` Range GET response (4 MiB + 64 KiB headroom).
const MAX_PROBE_BODY_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024;

/// Initial MP4 prefix window fetched by `MoovProbe` (512 KiB). Faststart episodes keep
/// `ftyp` + `moov` (typically 150–300 KiB) at the front, so one request usually covers them.
/// Saved progress below this restarts the episode from the beginning.
const RESUME_MIN_SECS: f64 = 5.0;
/// Progress this close to the end counts as finished.
const RESUME_END_MARGIN_SECS: f64 = 3.0;
/// Playback progress is saved after this much movement (and on pause, episode change, close).
const PROGRESS_SAVE_STEP_SECS: f64 = 15.0;
/// Watch history older than this is downloaded again before a series starts playing.
const HISTORY_MAX_AGE_ON_PLAY_MS: u64 = 15_000;
/// Watch history older than this is downloaded again when the sidebar opens.
const HISTORY_MAX_AGE_ON_SIDEBAR_MS: u64 = 60_000;
const INITIAL_MP4_PROBE_END: u64 = 512 * 1024 - 1;

/// Safety cap on iterative `MoovProbe` HTTP range hops per episode resolution.
const MAX_MP4_PROBE_STEPS: usize = 16;

/// ControlStore HTTP request timeout (ms).
const CONTROL_HTTP_TIMEOUT_MS: u32 = 25_000;

/// Chunk size per `Task::HttpRead` in `ControlStore`.
const CONTROL_HTTP_READ_CHUNK: u32 = 256 * 1024;

/// Sticky working `video_tab` host TTL (10 minutes).
const STICKY_HOST_TTL_MS: u64 = 10 * 60 * 1_000;

/// Cooldown after anonymous device registration failure (60 seconds).
const DEVICE_COOLDOWN_MS: u64 = 60 * 1_000;

/// Minimum interval between automatic anonymous device rotations after empty/110001 risk responses.
const DEVICE_ROTATE_COOLDOWN_MS: u64 = 30 * 1_000;

/// Number of `video_detail/v1/` hosts + 2 `multi_video_detail/preload/v1` V5 fallback routes.
const DETAIL_ROUTE_COUNT: usize = DETAIL_HOSTS.len() + 2;

/// Number of `video_tab` (Argus 551/Ladon) fallback hosts tried after primary `player/v1`.
const VIDEO_TAB_FALLBACK_HOST_LIMIT: usize = 2;

/// In-memory LRU capacity for fetched `DramaDetail` catalogs.
const MAX_DETAIL_CACHE: usize = 24;

/// In-memory LRU capacity for prefetched episode [`ResolvedPlayModel`] entries.
const MAX_PLAY_MODEL_CACHE: usize = 32;

/// Allow two intervening swipes for a metadata request. Only immediate
/// neighbors are submitted for video read-ahead.
const LINK_LOOKAHEAD: i32 = 3;

/// Safety margin before upstream `url_expire` (60s) when reusing a cached play model.
const PLAY_MODEL_EXPIRE_MARGIN_MS: u64 = 60 * 1_000;

/// Fallback TTL (20 minutes) for cached play models when upstream omits `url_expire`.
const PLAY_MODEL_FALLBACK_TTL_MS: u64 = 20 * 60 * 1_000;

/// Fallback epoch ms used when `host.clock(false)` returns 0 (e.g. unconfigured `MockHost`).
const FALLBACK_EPOCH_MS: u64 = 1_796_800_000_000;

/// Longest search query sent to the catalog APIs (characters).
const MAX_SEARCH_QUERY_CHARS: usize = 64;

/// Cap on metadata batches fetched for imported favorites per sync round
/// (`25 * META_BATCH(4) = 100 = MAX_FAVORITE_ENTRIES`).
const MAX_META_BATCHES: usize = 25;

/// Maximum concurrent cloud HTTP requests kept in flight at once so sync never hits Iris's
/// per-plugin `ControlHttp` quota (`8`) or starves browsing / playback requests.
const MAX_IN_FLIGHT_CLOUD_HTTP: usize = 2;

/// Cap on remembered unavailable series metadata IDs in memory.
const MAX_UNAVAILABLE_META_IDS: usize = 500;

/// Shown on the account line when the stored login no longer works.
const RELOGIN_MESSAGE: &str = "登录已失效，请重新扫码登录";

/// Login modal note while a status poll failed and the timer keeps retrying.
const LOGIN_RETRY_MESSAGE: &str = "网络不太稳定，正在重试…";

/// Detail page line when a drama's episode catalog could not be fetched.
const DETAIL_FAILED_MESSAGE: &str = "剧集目录没有拉取成功，请稍后重试";

/// Dual-role root plugin exported via `export_typed_plugin!`.
#[derive(Default)]
pub struct HongguoPlugin {
    role: Option<Role>,
    control: HongguoControlPlugin,
    stream: HongguoStreamState,
}

impl HongguoPlugin {
    pub fn on_event<H: Host>(
        &mut self,
        event: HostEvent<Value>,
        host: &mut H,
    ) -> Result<Vec<HostCommand>, ErrorCode> {
        match event {
            HostEvent::Init { role, .. } => {
                self.role = Some(role);
                match role {
                    Role::Stream => self.stream.handle_event(host, event),
                    Role::Control => self.control.handle_init(host, event),
                }
            }
            HostEvent::StreamInit { .. }
            | HostEvent::StreamRead { .. }
            | HostEvent::StreamReadCancelled { .. }
            | HostEvent::StreamContextChanged { .. } => self.stream.handle_event(host, event),
            HostEvent::Completed { .. } if self.role == Some(Role::Stream) => {
                self.stream.handle_event(host, event)
            }
            HostEvent::Shutdown => {
                if self.role == Some(Role::Stream) {
                    let _ = self.stream.handle_event(host, HostEvent::Shutdown);
                }
                self.control.shutdown(host);
                self.role = None;
                Ok(Vec::new())
            }
            other => self.control.handle_event(host, other),
        }
    }
}

iris_plugin_sdk::export_typed_plugin!(HongguoPlugin, |plugin, event| {
    plugin.on_event(event, &mut iris_plugin_sdk::client::WasmHost)
});

// ---------------------------------------------------------------------------
// ControlStore state & async job model
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct WindowCtx {
    current_media: Option<(Id, Generation)>,
    // The shared control store can be resolving another window's episode.
    opened_vid: Option<String>,
    overlay_generation: Option<Generation>,
    overlay_window: Option<OverlayWindow>,
    sidebar_open: bool,
    sidebar_mode: Option<SidebarTab>,
}

impl WindowCtx {
    fn overlay_target(&self) -> Option<(Id, Generation)> {
        let (media, _) = self.current_media?;
        let generation = self.overlay_generation?;
        Some((media, generation))
    }
}

struct EpisodeDanmakuCache {
    activity: Vec<iris_plugin_sdk::api::v2::enhance::ActivitySample>,
    vid: String,
    cues: Vec<TimedCue>,
}

enum HttpPhase {
    Start,
    Read,
}

struct PendingHttp {
    kind: HttpJobKind,
    phase: HttpPhase,
    handle: Option<Id>,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    max_body_bytes: usize,
    binary_raw: bool,
    cancel_request_id: Option<Id>,
}

struct HttpDone {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum FeedTarget {
    Sidebar { append: bool },
    SourceBrowse { request_id: Id },
}

struct CachedPlayModel {
    vid: String,
    model: ResolvedPlayModel,
    cached_at_ms: u64,
}

struct ResolvePipeline {
    request_id: Id,
    series_id: String,
    target_vid: Option<String>,
    quality: QualityPref,
    detail: Option<DramaDetail>,
    episode: Option<EpisodeInfo>,
    selected: Option<SelectedStream>,
    playback_hosts: Vec<String>,
    player_v5_idx: usize,
    video_tab_idx: usize,
    in_video_tab: bool,
    batch_vids: Vec<String>,
    from_play_cache: bool,
    detail_host_idx: usize,
    risk_empty_streak: u8,
    device_rotated: bool,
    fallback_api_url: Option<String>,
    probe_urls: Vec<String>,
    probe_url_idx: usize,
    probe: Option<MoovProbe>,
    probe_step_count: usize,
    probe_range_start: u64,
    probe_range_end: u64,
    warm_prefix: Vec<u8>,
    /// Where playback starts in the chosen episode (resume point), in seconds.
    start_secs: f64,
    /// Already waited once for a watch-history download.
    history_waited: bool,
}

enum HttpJobKind {
    DeviceRegister {
        cdid: String,
        profile: &'static DeviceProfile,
        host_idx: usize,
    },
    WebHome {
        source_request_id: Option<Id>,
    },
    AppRank {
        chart: ChartSlug,
        cursor: FeedCursor,
        target: FeedTarget,
    },
    WebRank {
        chart: ChartSlug,
        listed: Option<u32>,
        target: FeedTarget,
    },
    AppCategory {
        category: CategorySlug,
        theme_id: Option<String>,
        cursor: FeedCursor,
        target: FeedTarget,
    },
    WebCategory {
        category: CategorySlug,
        target: FeedTarget,
    },
    AppSearch {
        query: String,
        target: FeedTarget,
    },
    DetailForBrowse {
        request_id: Id,
        series_id: String,
        offset: usize,
        host_idx: usize,
        risk_empty_streak: u8,
        device_rotated: bool,
    },
    ResolveDetail(Box<ResolvePipeline>),
    ResolveVideoTab(Box<ResolvePipeline>),
    PreloadEpisodes {
        window: Id,
        series_id: String,
        batch: Vec<String>,
    },
    ResolveFallbackPlay(Box<ResolvePipeline>),
    ResolveMp4Probe(Box<ResolvePipeline>),
    PreviewHeader {
        preload_id: Id,
        url: String,
    },
    Danmaku {
        series_id: String,
        vid: String,
        duration_secs: f64,
        page_idx: u8,
        accumulated: Vec<crate::state::DanmakuItem>,
    },
    LoginQr {
        attempt: u64,
    },
    LoginPoll {
        attempt: u64,
    },
    LoginHop {
        attempt: u64,
        url: String,
    },
    AccountInfo {
        attempt: u64,
    },
    Logout,
    Cloud {
        call: CloudCall,
        round: Option<u64>,
    },
    SeasonSearch {
        album_id: String,
    },
    SeasonMetaVerify {
        album_id: String,
    },
}

impl HttpJobKind {
    /// Login hops are followed by hand so every hop's `Set-Cookie` is kept; the 3xx is the answer.
    fn manual_redirects(&self) -> bool {
        matches!(self, Self::LoginHop { .. } | Self::Logout)
    }

    fn is_login(&self) -> bool {
        matches!(
            self,
            Self::LoginQr { .. }
                | Self::LoginPoll { .. }
                | Self::LoginHop { .. }
                | Self::AccountInfo { .. }
        )
    }
}

/// One signed call to the logged-in account's cloud bookshelf or watch history.
enum CloudCall {
    FavoritesList,
    /// `(series_id, add)` pairs; `false` removes the series from the bookshelf.
    FavoritesUpdate {
        ops: Vec<(String, bool)>,
    },
    HistoryList,
    HistoryUpdate(HistoryUpload),
    SeriesMeta {
        ids: Vec<String>,
    },
}

impl CloudCall {
    fn label(&self) -> &'static str {
        match self {
            Self::FavoritesList => "favorites_list",
            Self::FavoritesUpdate { .. } => "favorites_update",
            Self::HistoryList => "history_list",
            Self::HistoryUpdate(_) => "history_update",
            Self::SeriesMeta { .. } => "series_meta",
        }
    }

    /// Metadata backfill is best-effort UI enrichment; a single delisted drama must not fail sync.
    fn is_best_effort(&self) -> bool {
        matches!(self, Self::SeriesMeta { .. })
    }
}

/// Plugin modal the host is showing for us. Refreshes re-send the login and settings modals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ModalKind {
    #[default]
    None,
    Login,
    Settings,
}

/// In-flight web QR login. The poll token and cookies stay in memory only.
struct LoginAttempt {
    attempt: u64,
    token: String,
    jar: CookieJar,
    tt_token: Option<String>,
    started_ms: u64,
    hops: u8,
    /// Modal shown again when the attempt ends.
    return_to: ModalKind,
}

/// Secret-store writes waiting for the host.
enum SecretWrite {
    /// A finished login, committed once the host has stored the credential.
    Login {
        attempt: u64,
        profile: AccountProfile,
        credential: StoredCredential,
    },
    /// Logout, or a login that was cancelled while its credential was being stored.
    Clear,
}

enum DeviceWork {
    AppRank {
        chart: ChartSlug,
        cursor: FeedCursor,
        target: FeedTarget,
    },
    AppCategory {
        category: CategorySlug,
        theme_id: Option<String>,
        cursor: FeedCursor,
        target: FeedTarget,
    },
    AppSearch {
        query: String,
        cursor: FeedCursor,
        target: FeedTarget,
    },
    DetailForBrowse {
        request_id: Id,
        series_id: String,
        offset: usize,
        device_rotated: bool,
    },
    Resolve(Box<ResolvePipeline>),
    Danmaku {
        series_id: String,
        vid: String,
        duration_secs: f64,
    },
    Cloud {
        call: CloudCall,
        round: Option<u64>,
    },
    SeasonSearch {
        album_id: String,
        query: String,
    },
    SeasonMetaVerify {
        album_id: String,
        ids: Vec<String>,
    },
}

/// Complete `ControlStore` plugin state machine.
#[derive(Default)]
pub struct HongguoControlPlugin {
    init: Init,
    windows: WindowMap<WindowCtx>,
    active_window: Option<Id>,
    persisted: PluginPersistedState,
    state_loaded: bool,
    state_load_failed: bool,
    state_read_op: Option<Id>,
    state_write_ops: BTreeSet<Id>,
    view: UiViewState,
    detail_cache: VecDeque<DramaDetail>,
    play_model_cache: VecDeque<CachedPlayModel>,
    danmaku_cache: Option<EpisodeDanmakuCache>,
    in_flight_http: BTreeMap<Id, PendingHttp>,
    device_reg_in_flight: bool,
    device_reg_cooldown_until_ms: u64,
    device_last_rotated_ms: u64,
    last_rotated_profile_id: Option<String>,
    pending_after_device: Vec<DeviceWork>,
    rng_fallback_state: u64,
    modal: ModalKind,
    /// Account credential from the host secret store; never written to plugin state.
    credential: Option<StoredCredential>,
    secret_read_op: Option<Id>,
    secret_write_ops: BTreeMap<Id, SecretWrite>,
    login: Option<LoginAttempt>,
    login_seq: u64,
    /// Current sync round; calls tagged with an older round no longer count toward it.
    cloud_round: u64,
    cloud_round_pending: usize,
    cloud_round_error: Option<String>,
    /// Bounded queue for cloud calls waiting for a free concurrency slot.
    pending_cloud_calls: VecDeque<(CloudCall, Option<u64>)>,
    /// Series IDs whose metadata could not be resolved (e.g. delisted); skipped within this session.
    unavailable_meta_ids: BTreeSet<String>,
    /// A watch-history download is in flight; resolves wait for it to pick the episode.
    history_fetch_in_flight: bool,
    last_history_fetch_ms: u64,
    /// Resolves parked until the in-flight history download lands.
    history_waiters: Vec<ResolvePipeline>,
    /// Open browse requests. Pages are built with `SOURCE_ID` and no folder for search results;
    /// the requested source and folder are written back on the way out (Iris checks both).
    browse_sources: BTreeMap<Id, BrowseOrigin>,
    /// Chart last shown in the 「榜单」 tab. Iris forgets chips when a drama is opened, so going
    /// back relies on this.
    browse_chart: ChartSlug,
    /// Channel and genre last shown in the 「分类」 tab.
    browse_category: (CategorySlug, Option<String>),
    /// Dramas on screen in the open tab or search.
    listing: Option<Listing>,
    /// A star was clicked and Iris was asked to refresh: the next request for the same list gets
    /// the loaded rows again, so the list neither shrinks nor changes order under the user.
    replay_listing: bool,
    /// True only while handling a `HostEvent::Window` turn (window-scoped host commands allowed).
    in_window_turn: bool,
    /// Multi-season album groups keyed by upstream `related_album_id`.
    album_seasons: BTreeMap<String, Vec<SeasonRef>>,
    /// Album IDs whose background season discovery already completed in this session.
    album_discovered: BTreeSet<String>,
    /// Album IDs currently running background season discovery.
    album_discovery_in_flight: BTreeSet<String>,
}

struct BrowseOrigin {
    source_id: &'static str,
    /// Folder a search was started from; its results must name it.
    search_folder: Option<String>,
    /// Page asked for; `None` starts the list.
    cursor: Option<FeedCursor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ListingKey {
    Home,
    Chart(ChartSlug),
    Category(CategorySlug, Option<String>),
    Search(String),
}

/// A drama list as Iris shows it: every page loaded so far.
struct Listing {
    key: ListingKey,
    rows: Vec<ListedDrama>,
    themes: Vec<CategoryFilter>,
    next: FeedCursor,
    /// False when the rows before a page are unknown.
    from_start: bool,
}

/// Most browse requests remembered in `browse_sources`; Iris answers or cancels each one.
const MAX_BROWSE_SOURCES: usize = 64;

impl HongguoControlPlugin {
    pub fn persisted_state(&self) -> &PluginPersistedState {
        &self.persisted
    }

    pub fn view_state(&self) -> &UiViewState {
        &self.view
    }

    fn handle_init<H: Host>(
        &mut self,
        host: &mut H,
        event: HostEvent<Value>,
    ) -> Result<Vec<HostCommand>, ErrorCode> {
        if let Some(init) = Init::from_event(&event) {
            self.init = init;
        }
        self.ensure_state_loaded(host);
        Ok(Vec::new())
    }

    fn shutdown<H: Host>(&mut self, host: &mut H) {
        let pending = std::mem::take(&mut self.in_flight_http);
        for (_, job) in pending {
            if let Some(handle) = job.handle {
                host.close(handle);
            }
        }
        self.pending_after_device.clear();
        self.play_model_cache.clear();
        self.device_reg_in_flight = false;
        self.windows.clear();
        self.active_window = None;
        self.modal = ModalKind::None;
        self.login = None;
        self.view.login = None;
        self.cloud_round = self.cloud_round.wrapping_add(1);
        self.cloud_round_pending = 0;
        self.cloud_round_error = None;
        self.pending_cloud_calls.clear();
        self.unavailable_meta_ids.clear();
        self.view.cloud.syncing = false;
        self.in_window_turn = false;
        self.album_discovery_in_flight.clear();
        self.view.season_discovery_loading = false;
        self.view.season_ended_next = None;
    }

    pub fn handle_event<H: Host>(
        &mut self,
        host: &mut H,
        event: HostEvent<Value>,
    ) -> Result<Vec<HostCommand>, ErrorCode> {
        match event {
            HostEvent::WindowClosed { window } => {
                self.cancel_episode_links(host, window);
                self.windows.remove(window);
                if self.active_window == Some(window) {
                    self.active_window = None;
                }
                Ok(Vec::new())
            }
            HostEvent::Window {
                window,
                generation,
                body,
            } => {
                self.active_window = Some(window);
                let mut ctx = self
                    .windows
                    .route(
                        window,
                        generation,
                        |state, old, new| {
                            if old.media != new.media {
                                state.current_media = None;
                                state.opened_vid = None;
                                state.overlay_generation = None;
                                state.overlay_window = None;
                            }
                        },
                        |state| state.clone(),
                    )
                    .unwrap_or_default();

                let mut cmds = Vec::new();
                self.in_window_turn = true;
                self.handle_control_body(host, generation, &mut ctx, *body, &mut cmds);
                self.in_window_turn = false;
                self.retarget_source_pages(&mut cmds);

                // Write updated window context back into WindowMap.
                let _ = self.windows.route(
                    window,
                    generation,
                    |_, _, _| {},
                    |state| {
                        *state = ctx;
                    },
                );
                Ok(cmds)
            }
            unwrapped => {
                let mut ctx = WindowCtx::default();
                let mut cmds = Vec::new();
                self.handle_control_body(
                    host,
                    Generation::default(),
                    &mut ctx,
                    unwrapped,
                    &mut cmds,
                );
                self.retarget_source_pages(&mut cmds);
                Ok(cmds)
            }
        }
    }

    fn handle_control_body<H: Host>(
        &mut self,
        host: &mut H,
        window_gen: Generation,
        win: &mut WindowCtx,
        event: HostEvent<Value>,
        cmds: &mut Vec<HostCommand>,
    ) {
        match event {
            HostEvent::WindowOpened { snapshot } => {
                if let Some(media) = snapshot.and_then(|s| s.media) {
                    win.current_media = Some((media, window_gen));
                }
                self.ensure_state_loaded(host);
                if self.view.home_sections.is_empty() && !self.has_home_fetch_in_flight() {
                    self.start_web_home(host, None);
                }
                self.push_ui_refresh(cmds);
            }
            HostEvent::VideoPreloaded {
                preload_id,
                resource,
            } => {
                // The host already holds this range. No speculative playback,
                // fallback retries or history mutation for previews.
                if win.current_media.is_some()
                    && self
                        .view
                        .now_playing
                        .as_ref()
                        .is_some_and(|np| np.opened && win.opened_vid.as_ref() == Some(&np.vid))
                    && let Some((gesture, _, _)) =
                        self.preview_target(&resource.url, self.now_ms(host))
                {
                    let mut headers = resource.headers;
                    headers.push(("Range".into(), format!("bytes=0-{INITIAL_MP4_PROBE_END}")));
                    let spec = HttpRequestSpec {
                        url: resource.url.clone(),
                        method: "GET",
                        headers,
                        body: None,
                    };
                    let _ = self.start_http(
                        host,
                        spec,
                        HttpJobKind::PreviewHeader {
                            preload_id,
                            url: resource.url,
                        },
                        INITIAL_MP4_PROBE_END as usize + 1,
                        true,
                        None,
                    );
                    self.refill_episode_links(host, Some(gesture), cmds);
                }
            }
            HostEvent::MediaOpened {
                generation,
                snapshot,
            } => {
                win.current_media = snapshot.media.map(|m| (m, generation));
                win.opened_vid = snapshot
                    .media
                    .and_then(|_| self.view.now_playing.as_ref().map(|np| np.vid.clone()));
                win.overlay_generation = snapshot.media.map(|_| generation);
                win.overlay_window = None;
                if let Some(np) = self.view.now_playing.as_mut() {
                    np.paused = snapshot.paused;
                    if snapshot.duration.is_finite() && snapshot.duration > 0. {
                        np.duration_secs = snapshot.duration;
                    }
                    np.opened = true;
                    if snapshot.position.is_finite() && snapshot.position > 0.0 {
                        np.position_secs = snapshot.position;
                    }
                }
                let speed = self.persisted.settings.playback_speed();
                if (speed - 1.0).abs() > 0.01 {
                    cmds.push(playback::set_speed(speed));
                }
                // Persist watch history & sticky host outside SourceResolve's request_cancel scope.
                self.save_state(host, false);
                self.save_progress(host, cmds);
                // Launch auto-danmaku & multi-season discovery outside SourceResolve's cancel scope.
                self.ensure_danmaku_for_now_playing(host, win, cmds);
                if let Some(detail) = self.playing_detail().cloned() {
                    if snapshot.media.is_some() {
                        let ready = self.episode_preloads(&detail, self.now_ms(host));
                        if !ready.is_empty() {
                            cmds.push(playback::preload_swipes(ready));
                        }
                        self.refill_episode_links(host, None, cmds);
                    }
                    self.maybe_discover_seasons_for_detail(host, &detail, cmds);
                }
                self.push_ui_refresh(cmds);
            }
            HostEvent::StateChanged {
                generation,
                snapshot,
            } => {
                if let Some(media) = snapshot.media {
                    win.current_media = Some((media, generation));
                }
                if let Some(np) = self.view.now_playing.as_mut()
                    && np.paused != snapshot.paused
                {
                    np.paused = snapshot.paused;
                    if snapshot.duration.is_finite() && snapshot.duration > 0. {
                        np.duration_secs = snapshot.duration;
                    }
                    self.push_ui_refresh(cmds);
                }
            }
            HostEvent::Tick {
                position, paused, ..
            } => self.on_progress_tick(host, position, paused, cmds),
            HostEvent::MediaEnded { .. } => {
                // Finished: the next play of this series starts at the following episode.
                if let Some(np) = self.view.now_playing.as_mut()
                    && np.duration_secs > 0.0
                {
                    np.position_secs = np.duration_secs;
                }
                self.save_progress(host, cmds);

                // If the final episode of a multi-season drama ended and a next season is known,
                // either auto-advance or surface a one-tap next-season CTA in the sidebar.
                if let Some(np) = self.view.now_playing.clone()
                    && np.episode_count > 0
                    && np.episode_index >= np.episode_count
                    && let Some(next_season) =
                        self.next_season_for(&np.series_id, np.album_id.as_deref(), np.season_index)
                {
                    self.view.season_ended_next = Some(next_season.clone());
                    let season_idx = next_season.season_index.max(1);
                    if self.persisted.settings.auto_next_season && self.in_window_turn {
                        cmds.push(playback::open_source_entry(
                            SOURCE_ID,
                            drama_entry_id(&next_season.series_id),
                            None,
                            Some(next_season.title),
                        ));
                        cmds.push(playback::show_osd(format!(
                            "本季已播完，自动切换至第{season_idx}季"
                        )));
                    } else if self.in_window_turn {
                        cmds.push(playback::show_osd(format!(
                            "本季已播完 · 侧栏可一键继续看第{season_idx}季"
                        )));
                    }
                }
                self.push_ui_refresh(cmds);
            }
            HostEvent::MediaClosed { .. } => {
                self.save_progress(host, cmds);
                win.current_media = None;
                win.opened_vid = None;
                win.overlay_generation = None;
                win.overlay_window = None;
                self.view.now_playing = None;
                self.view.danmaku_count = 0;
                self.view.current_seasons.clear();
                self.view.season_discovery_loading = false;
                self.view.season_ended_next = None;
                self.push_ui_refresh(cmds);
            }
            HostEvent::OverlayWindowChanged {
                media,
                generation,
                window,
            } => {
                win.current_media = Some((media, window_gen));
                win.overlay_generation = Some(generation);
                win.overlay_window = Some(window);
                self.ensure_danmaku_for_now_playing(host, win, cmds);
            }
            HostEvent::PresetActivated => {
                if self.view.active_preset.is_none() {
                    self.view.active_preset = Some(PRESET_PORTRAIT.to_string());
                }
                if self.view.home_sections.is_empty() && !self.has_home_fetch_in_flight() {
                    self.start_web_home(host, None);
                }
                self.push_ui_refresh(cmds);
            }
            HostEvent::PresetDeactivated => {
                self.view.active_preset = None;
                self.push_ui_refresh(cmds);
            }
            HostEvent::WorkspaceChanged {
                sidebar_open,
                sidebar_mode,
                ..
            } => {
                if sidebar_open && !win.sidebar_open {
                    // Show what was watched on the phone meanwhile.
                    self.refresh_history_if_stale(host, HISTORY_MAX_AGE_ON_SIDEBAR_MS, cmds);
                }
                win.sidebar_open = sidebar_open;
                win.sidebar_mode = Some(sidebar_mode);
            }
            HostEvent::Command { id, snapshot } => {
                if let Some(media) = snapshot.and_then(|s| s.media) {
                    win.current_media = Some((media, window_gen));
                }
                self.handle_user_command(host, win, &id, None, cmds);
            }
            HostEvent::Action {
                id,
                value,
                snapshot,
            } => {
                if let Some(media) = snapshot.and_then(|s| s.media) {
                    win.current_media = Some((media, window_gen));
                }
                self.handle_user_command(host, win, &id, value.as_deref(), cmds);
            }
            HostEvent::ModalSubmit { id, values, .. } => {
                self.handle_modal_submit(host, win, &id, &values, cmds);
            }
            HostEvent::ModalCancel { id } => {
                self.handle_modal_cancel(host, &id, cmds);
            }
            HostEvent::SourceBrowse {
                request_id,
                source_id,
                folder_id,
                page,
                query,
                filters,
            } => {
                self.handle_source_browse(
                    host,
                    request_id,
                    &source_id,
                    folder_id.as_deref(),
                    page.as_deref(),
                    query.as_deref(),
                    &filters,
                    cmds,
                );
            }
            HostEvent::SourceResolve {
                request_id,
                source_id,
                entry_id,
                variant,
                ..
            } => {
                self.handle_source_resolve(
                    host,
                    request_id,
                    &source_id,
                    &entry_id,
                    variant.as_deref(),
                    cmds,
                );
            }
            HostEvent::SourceEntryAction {
                source_id,
                entry_id,
                action_id,
                ..
            } => {
                self.handle_source_entry_action(host, &source_id, &entry_id, &action_id, cmds);
            }
            HostEvent::RequestCancelled { request_id } => {
                self.cancel_request(host, request_id);
            }
            HostEvent::Completed {
                operation_id,
                result,
                ..
            } => {
                self.handle_completed(host, win, operation_id, result, cmds);
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // User Commands, Sidebar Actions & Modals (user-initiated)
    // -----------------------------------------------------------------------

    fn handle_user_command<H: Host>(
        &mut self,
        host: &mut H,
        win: &mut WindowCtx,
        id: &str,
        value: Option<&str>,
        cmds: &mut Vec<HostCommand>,
    ) {
        match id {
            ACT_PRESET_PORTRAIT => {
                self.activate_preset_cmd(PRESET_PORTRAIT, cmds);
            }
            ACT_PRESET_LANDSCAPE => {
                self.activate_preset_cmd(PRESET_LANDSCAPE, cmds);
            }
            ACT_PRESET_IMMERSE => {
                self.activate_preset_cmd(PRESET_IMMERSE, cmds);
            }
            CMD_EXIT_PRESET => {
                self.view.active_preset = None;
                cmds.push(preset::deactivate_preset());
                cmds.push(playback::show_osd("已退回 Iris 默认模式"));
                self.push_ui_refresh(cmds);
            }
            CMD_PORTRAIT_WINDOW => cmds.push(playback::set_portrait_window(true)),
            CMD_RESTORE_WINDOW => cmds.push(playback::set_portrait_window(false)),
            CMD_TOGGLE_ORIENTATION => {
                let target = next_orientation_preset(self.view.active_preset.as_deref());
                self.activate_preset_cmd(target, cmds);
            }
            CMD_TOGGLE_IMMERSE => {
                let active = self
                    .view
                    .active_preset
                    .as_deref()
                    .and_then(normalize_preset_id);
                let target = if active == Some(PRESET_IMMERSE) {
                    let prefer_portrait = self
                        .view
                        .now_playing
                        .as_ref()
                        .map_or(self.persisted.settings.default_portrait, |np| np.vertical);
                    recommended_preset_for_orientation(prefer_portrait)
                } else {
                    PRESET_IMMERSE
                };
                self.activate_preset_cmd(target, cmds);
            }
            CMD_TOGGLE_DRAWER => {
                let next_open = !win.sidebar_open;
                win.sidebar_open = next_open;
                win.sidebar_mode = Some(SidebarTab::Browse);
                cmds.push(playback::focus_sidebar(
                    Some(next_open),
                    Some(SidebarTab::Browse),
                ));
            }
            ACT_OPEN_EPISODES => {
                // Iris owns the episode grid and its selection in both window layouts.
                win.sidebar_open = true;
                win.sidebar_mode = Some(SidebarTab::Playlist);
                cmds.push(playback::focus_sidebar(
                    Some(true),
                    Some(SidebarTab::Playlist),
                ));
            }
            CMD_NEXT_EPISODE => {
                self.step_episode(1, cmds);
            }
            CMD_PREV_EPISODE => {
                self.step_episode(-1, cmds);
            }
            CMD_NEXT_DRAMA | CMD_PREV_DRAMA => {
                self.step_drama(id == CMD_NEXT_DRAMA, cmds);
            }
            CMD_CYCLE_SPEED => {
                let (next_idx, next_spd) = next_speed(self.persisted.settings.speed_index);
                self.persisted.settings.speed_index = next_idx;
                self.save_state(host, true);
                cmds.push(playback::set_speed(next_spd));
                cmds.push(playback::show_osd(format!(
                    "倍速 {}",
                    format_speed_label(next_spd)
                )));
                self.push_ui_refresh(cmds);
            }
            CMD_TOGGLE_FAVORITE => {
                if let Some(entry) = self.current_favorite_candidate(host) {
                    self.toggle_favorite_entry(host, entry, cmds);
                } else {
                    cmds.push(playback::show_osd("当前没有可收藏的短剧"));
                }
            }
            CMD_TOGGLE_DANMAKU => {
                self.persisted.settings.danmaku_enabled = !self.persisted.settings.danmaku_enabled;
                self.save_state(host, true);
                if self.persisted.settings.danmaku_enabled {
                    cmds.push(playback::show_osd("短剧弹幕已开启"));
                    self.ensure_danmaku_for_now_playing(host, win, cmds);
                } else {
                    cmds.push(playback::show_osd("短剧弹幕已关闭"));
                    if let Some((media, generation)) = win.overlay_target() {
                        cmds.push(HostCommand::ClearTimedOverlay {
                            media,
                            generation,
                            track: DANMAKU_TRACK_ID.to_string(),
                        });
                    }
                }
                self.push_ui_refresh(cmds);
            }
            CMD_LIBRARY => {
                self.view.page = SidebarPage::Discover;
                self.view.error_banner = None;
                self.ensure_tab_loaded(host, cmds);
                self.focus_plugin_sidebar(win, cmds);
                self.push_ui_refresh(cmds);
            }
            CMD_SEARCH => {
                self.view.page = SidebarPage::Discover;
                self.view.active_tab = NavTab::Search;
                self.view.error_banner = None;
                self.focus_plugin_sidebar(win, cmds);
                self.push_ui_refresh(cmds);
            }
            CMD_SETTINGS => {
                self.open_settings(host, cmds);
            }
            ACT_PAGE_WATCHING => {
                self.view.page = SidebarPage::Watching;
                self.view.error_banner = None;
                self.push_ui_refresh(cmds);
            }
            ACT_PAGE_DISCOVER => {
                self.view.page = SidebarPage::Discover;
                self.view.error_banner = None;
                self.ensure_tab_loaded(host, cmds);
                self.push_ui_refresh(cmds);
            }
            ACT_PAGE_MINE => {
                self.view.page = SidebarPage::Mine;
                self.view.error_banner = None;
                self.refresh_history_if_stale(host, HISTORY_MAX_AGE_ON_SIDEBAR_MS, cmds);
                self.push_ui_refresh(cmds);
            }
            ACT_TAB_RECOMMEND => self.switch_tab(host, NavTab::Recommend, cmds),
            ACT_TAB_RANK => self.switch_tab(host, NavTab::Rank, cmds),
            ACT_TAB_CATEGORY => self.switch_tab(host, NavTab::Category, cmds),
            ACT_TAB_SEARCH => self.switch_tab(host, NavTab::Search, cmds),
            ACT_MINE_FAVORITES => {
                self.view.page = SidebarPage::Mine;
                self.view.mine_sub = MineSub::Favorites;
                self.view.error_banner = None;
                self.push_ui_refresh(cmds);
            }
            ACT_MINE_HISTORY => {
                self.view.page = SidebarPage::Mine;
                self.view.mine_sub = MineSub::History;
                self.view.error_banner = None;
                self.refresh_history_if_stale(host, HISTORY_MAX_AGE_ON_SIDEBAR_MS, cmds);
                self.push_ui_refresh(cmds);
            }
            ACT_REFRESH => {
                self.refresh_active_tab(host, cmds);
            }
            ACT_LOAD_MORE => {
                self.load_more_active_tab(host, cmds);
            }
            ACT_SEARCH_SUBMIT => {
                let raw = value.map_or_else(|| self.view.search_query.clone(), str::to_string);
                self.submit_search(host, win, &raw, cmds);
            }
            ACT_SEARCH_CLEAR => {
                self.view.search_query.clear();
                self.view.search_items.clear();
                self.view.search_cursor = FeedCursor::default();
                self.view.page = SidebarPage::Discover;
                self.view.active_tab = NavTab::Recommend;
                self.view.error_banner = None;
                self.ensure_tab_loaded(host, cmds);
                self.push_ui_refresh(cmds);
            }
            ACT_EP_CHUNK_PICK => {
                if let Some(chunk) = value.and_then(|v| v.trim().parse::<usize>().ok()) {
                    self.view.episode_chunk = chunk;
                    self.push_ui_refresh(cmds);
                }
            }
            ACT_THEME_PICK => {
                let theme_raw = value.unwrap_or("all").trim();
                self.view.page = SidebarPage::Discover;
                self.view.active_tab = NavTab::Category;
                self.view.selected_theme = if theme_raw.is_empty() || theme_raw == "all" {
                    None
                } else {
                    Some(theme_raw.to_string())
                };
                self.view.category_items.clear();
                self.view.category_cursor = FeedCursor::default();
                self.start_category_fetch(
                    host,
                    self.view.category,
                    self.view.selected_theme.clone(),
                    FeedCursor::default(),
                    FeedTarget::Sidebar { append: false },
                    cmds,
                );
                self.push_ui_refresh(cmds);
            }
            ACT_LOGIN | ACT_LOGIN_REFRESH => self.begin_login(host, cmds),
            ACT_LOGIN_POLL => self.poll_login(host, cmds),
            ACT_LOGIN_CANCEL => {
                let return_to = self.cancel_login(host);
                self.return_from_login(host, return_to, cmds);
                self.push_ui_refresh(cmds);
            }
            ACT_LOGOUT => self.logout(host, cmds),
            ACT_SYNC_NOW => {
                if self.credential.is_some() {
                    self.start_sync(host, cmds);
                } else if self.persisted.account.is_some() {
                    self.begin_login(host, cmds);
                }
            }
            ACT_RESET_DEVICE => {
                self.last_rotated_profile_id =
                    self.persisted.device.as_ref().map(|d| d.profile_id.clone());
                self.persisted.device = None;
                self.play_model_cache.clear();
                self.device_reg_cooldown_until_ms = 0;
                self.device_last_rotated_ms = 0;
                self.save_state(host, true);
                if self.modal == ModalKind::Settings {
                    self.modal = ModalKind::None;
                }
                cmds.push(HostCommand::CloseModal {
                    id: Some(MODAL_SETTINGS_ID.to_string()),
                });
                cmds.push(toast("已重置匿名设备会话，下次拉取剧集时自动重新注册"));
                self.push_ui_refresh(cmds);
            }
            ACT_CLEAR_HISTORY => {
                self.persisted.history.clear();
                self.save_state(host, true);
                cmds.push(playback::show_osd("已清空观看记录"));
                self.push_ui_refresh(cmds);
            }
            other => {
                self.handle_parameterized_action(host, other, cmds);
            }
        }
    }

    fn handle_parameterized_action<H: Host>(
        &mut self,
        host: &mut H,
        action_id: &str,
        cmds: &mut Vec<HostCommand>,
    ) {
        if let Some(idx_str) = action_id.strip_prefix(ACT_PREFIX_HOME_SECTION) {
            if let Ok(idx) = idx_str.parse::<usize>()
                && idx < self.view.home_sections.len()
            {
                self.view.home_section_idx = idx;
                self.push_ui_refresh(cmds);
            }
        } else if let Some(slug_str) = action_id.strip_prefix(ACT_PREFIX_CHART) {
            if let Some(chart) = ChartSlug::from_slug(slug_str) {
                self.view.chart = chart;
                self.view.active_tab = NavTab::Rank;
                self.view.rank_items.clear();
                self.view.rank_cursor = FeedCursor::default();
                self.start_rank_fetch(
                    host,
                    chart,
                    FeedCursor::default(),
                    FeedTarget::Sidebar { append: false },
                    cmds,
                );
                self.push_ui_refresh(cmds);
            }
        } else if let Some(slug_str) = action_id.strip_prefix(ACT_PREFIX_CATEGORY) {
            if let Some(category) = CategorySlug::from_slug(slug_str) {
                self.view.category = category;
                self.view.active_tab = NavTab::Category;
                self.view.selected_theme = None;
                self.view.category_themes.clear();
                self.view.category_items.clear();
                self.view.category_cursor = FeedCursor::default();
                self.start_category_fetch(
                    host,
                    category,
                    None,
                    FeedCursor::default(),
                    FeedTarget::Sidebar { append: false },
                    cmds,
                );
                self.push_ui_refresh(cmds);
            }
        } else if let Some(series_id) = action_id.strip_prefix(ACT_PREFIX_PLAY_DRAMA) {
            self.view.page = SidebarPage::Watching;
            let title = self.find_drama_title(series_id);
            cmds.push(playback::open_source_entry(
                SOURCE_ID,
                drama_entry_id(series_id),
                None,
                title,
            ));
            self.push_ui_refresh(cmds);
        } else if let Some(rest) = action_id.strip_prefix(ACT_PREFIX_PLAY_EP) {
            if let Some((series_id, vid)) = rest.split_once('.') {
                self.view.page = SidebarPage::Watching;
                let title = self.find_drama_title(series_id);
                cmds.push(playback::open_source_entry(
                    SOURCE_ID,
                    episode_entry_id(series_id, vid),
                    None,
                    title,
                ));
                self.push_ui_refresh(cmds);
            }
        } else if let Some(chunk_str) = action_id.strip_prefix(ACT_PREFIX_EP_CHUNK) {
            if let Ok(chunk) = chunk_str.parse::<usize>() {
                self.view.episode_chunk = chunk;
                self.push_ui_refresh(cmds);
            }
        } else if let Some(series_id) = action_id.strip_prefix(ACT_PREFIX_FAV) {
            let entry = self.build_favorite_entry_for_series(host, series_id);
            self.toggle_favorite_entry(host, entry, cmds);
        } else if let Some(series_id) = action_id.strip_prefix(ACT_PREFIX_SWITCH_SEASON) {
            if !series_id.is_empty() {
                self.view.season_ended_next = None;
                let title = self
                    .view
                    .current_seasons
                    .iter()
                    .find(|s| s.series_id == series_id)
                    .map(|s| s.title.clone())
                    .or_else(|| self.find_drama_title(series_id));
                cmds.push(playback::open_source_entry(
                    SOURCE_ID,
                    drama_entry_id(series_id),
                    None,
                    title,
                ));
                self.push_ui_refresh(cmds);
            }
        } else if action_id == ACT_SEARCH_SEASONS
            && let Some(np) = self.view.now_playing.clone()
        {
            let query = extract_series_stem(&np.drama_title)
                .unwrap_or_else(|| np.drama_title.trim().to_string());
            if !query.is_empty() {
                self.view.search_query = query.clone();
                self.view.active_tab = NavTab::Search;
                cmds.push(HostCommand::FocusSidebar {
                    open: Some(true),
                    mode: Some(iris_plugin_sdk::api::SidebarTab::Browse),
                });
                cmds.push(HostCommand::OpenSourceFolder {
                    source_id: SOURCE_ID.to_string(),
                    folder_id: None,
                });
                self.start_search_fetch(
                    host,
                    query,
                    FeedCursor::default(),
                    FeedTarget::Sidebar { append: false },
                    cmds,
                );
                self.push_ui_refresh(cmds);
            }
        }
    }

    fn handle_modal_submit<H: Host>(
        &mut self,
        host: &mut H,
        win: &mut WindowCtx,
        modal_id: &str,
        values: &BTreeMap<String, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        if modal_id == MODAL_SETTINGS_ID {
            if let Some(q) = values.get("quality") {
                self.persisted.settings.quality = QualityPref::from_str_lossy(q);
            }
            let prev_speed = self.persisted.settings.speed_index;
            if let Some(si) = values
                .get("speed_index")
                .and_then(|v| v.parse::<usize>().ok())
            {
                self.persisted.settings.speed_index = si;
                self.persisted.settings.normalize();
            }
            let prev_danmaku = self.persisted.settings.danmaku_enabled;
            if let Some(dm) = values.get("danmaku_enabled") {
                self.persisted.settings.danmaku_enabled = parse_bool_str(dm);
            }
            if let Some(dp) = values.get("default_portrait") {
                self.persisted.settings.default_portrait = parse_bool_str(dp);
            }
            let prev_cloud_sync = self.persisted.settings.cloud_sync;
            if let Some(cs) = values.get("cloud_sync") {
                self.persisted.settings.cloud_sync = parse_bool_str(cs);
            }
            if let Some(ans) = values.get("auto_next_season") {
                self.persisted.settings.auto_next_season = parse_bool_str(ans);
            }
            self.save_state(host, true);
            if self.modal == ModalKind::Settings {
                self.modal = ModalKind::None;
            }
            cmds.push(HostCommand::CloseModal {
                id: Some(MODAL_SETTINGS_ID.to_string()),
            });
            if !prev_cloud_sync && self.persisted.settings.cloud_sync {
                self.start_sync(host, cmds);
            }

            if self.persisted.settings.speed_index != prev_speed {
                cmds.push(playback::set_speed(
                    self.persisted.settings.playback_speed(),
                ));
            }
            if prev_danmaku != self.persisted.settings.danmaku_enabled {
                if self.persisted.settings.danmaku_enabled {
                    self.ensure_danmaku_for_now_playing(host, win, cmds);
                } else if let Some((media, generation)) = win.overlay_target() {
                    cmds.push(HostCommand::ClearTimedOverlay {
                        media,
                        generation,
                        track: DANMAKU_TRACK_ID.to_string(),
                    });
                }
            }
            cmds.push(playback::show_osd("红果短剧设置已保存"));
            self.push_ui_refresh(cmds);
        }
    }

    /// Esc, the scrim, × or the footer cancel dismissed one of our modals.
    fn handle_modal_cancel<H: Host>(
        &mut self,
        host: &mut H,
        modal_id: &str,
        cmds: &mut Vec<HostCommand>,
    ) {
        let kind = match modal_id {
            MODAL_LOGIN_ID => ModalKind::Login,
            MODAL_SETTINGS_ID => ModalKind::Settings,
            _ => return,
        };
        let showing = self.modal == kind;
        if showing {
            self.modal = ModalKind::None;
        }
        match kind {
            ModalKind::Login => {
                // Like the 取消 button: back to settings if opened from there.
                let return_to = self.cancel_login(host);
                if showing && return_to == ModalKind::Settings {
                    self.modal = return_to;
                }
            }
            ModalKind::Settings | ModalKind::None => {}
        }
        self.push_ui_refresh(cmds);
    }

    // -----------------------------------------------------------------------
    // Library & modal navigation
    // -----------------------------------------------------------------------

    /// Records which modal is up; leaving the login modal ends its attempt.
    fn set_modal<H: Host>(&mut self, host: &mut H, kind: ModalKind) {
        if self.modal == ModalKind::Login && kind != ModalKind::Login {
            self.cancel_login(host);
        }
        self.modal = kind;
    }

    fn focus_plugin_sidebar(&self, win: &mut WindowCtx, cmds: &mut Vec<HostCommand>) {
        win.sidebar_open = true;
        win.sidebar_mode = Some(SidebarTab::Browse);
        cmds.push(playback::focus_sidebar(
            Some(true),
            Some(SidebarTab::Browse),
        ));
    }

    fn open_settings<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        self.set_modal(host, ModalKind::Settings);
        self.push_ui_refresh(cmds);
    }

    fn switch_tab<H: Host>(&mut self, host: &mut H, tab: NavTab, cmds: &mut Vec<HostCommand>) {
        self.view.page = SidebarPage::Discover;
        self.view.active_tab = tab;
        self.view.error_banner = None;
        self.ensure_tab_loaded(host, cmds);
        self.push_ui_refresh(cmds);
    }

    /// Starts the first page of the active tab's feed when it has none yet.
    fn ensure_tab_loaded<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        match self.view.active_tab {
            NavTab::Recommend => {
                if self.view.home_sections.is_empty() && !self.has_home_fetch_in_flight() {
                    self.start_web_home(host, None);
                }
            }
            NavTab::Rank => {
                if self.view.rank_items.is_empty() {
                    self.start_rank_fetch(
                        host,
                        self.view.chart,
                        FeedCursor::default(),
                        FeedTarget::Sidebar { append: false },
                        cmds,
                    );
                }
            }
            NavTab::Category => {
                if self.view.category_items.is_empty() {
                    self.start_category_fetch(
                        host,
                        self.view.category,
                        self.view.selected_theme.clone(),
                        FeedCursor::default(),
                        FeedTarget::Sidebar { append: false },
                        cmds,
                    );
                }
            }
            NavTab::Search => {}
        }
    }

    /// Runs a search and shows its results on the sidebar's Discover/Search tab.
    fn submit_search<H: Host>(
        &mut self,
        host: &mut H,
        win: &mut WindowCtx,
        raw: &str,
        cmds: &mut Vec<HostCommand>,
    ) {
        let query = clean_query(raw);
        if query.is_empty() {
            cmds.push(toast("请输入要搜索的剧名"));
            return;
        }
        self.view.page = SidebarPage::Discover;
        self.view.active_tab = NavTab::Search;
        self.view.error_banner = None;
        self.view.search_query = query.clone();
        self.view.search_items.clear();
        self.view.search_cursor = FeedCursor::default();
        self.start_search_fetch(
            host,
            query,
            FeedCursor::default(),
            FeedTarget::Sidebar { append: false },
            cmds,
        );
        self.focus_plugin_sidebar(win, cmds);
        self.push_ui_refresh(cmds);
    }

    fn handle_source_entry_action<H: Host>(
        &mut self,
        host: &mut H,
        source_id: &str,
        entry_id: &str,
        action_id: &str,
        cmds: &mut Vec<HostCommand>,
    ) {
        if !is_own_source(source_id) {
            return;
        }
        let Some(target) = parse_entry_id(entry_id) else {
            return;
        };
        let series_id = match &target {
            ResolveTarget::Drama { series_id } | ResolveTarget::Episode { series_id, .. } => {
                series_id.as_str()
            }
        };
        if action_id == ENTRY_ACT_FAV_TOGGLE {
            let entry = self.build_favorite_entry_for_series(host, series_id);
            self.toggle_favorite_entry(host, entry, cmds);
            // The star shows on every tab, and 收藏 lists the result. Iris refreshes the open one.
            self.replay_listing = true;
            for source_id in ALL_SOURCE_IDS {
                cmds.push(HostCommand::RefreshSource {
                    source_id: source_id.to_string(),
                });
            }
        }
    }

    fn activate_preset_cmd(&mut self, preset_id: &'static str, cmds: &mut Vec<HostCommand>) {
        self.view.active_preset = Some(preset_id.to_string());
        cmds.push(preset::set_preset(Some(presets::build_preset_spec(
            preset_id,
        ))));
        cmds.push(preset::activate_preset());
        if let Some(label) = preset_short_label(preset_id) {
            cmds.push(playback::show_osd(format!("已切换至红果 · {label}")));
        }
        self.push_ui_refresh(cmds);
    }

    fn cancel_episode_links<H: Host>(&mut self, host: &mut H, window: Id) {
        self.close_jobs(host, |job| {
            matches!(&job.kind, HttpJobKind::PreloadEpisodes { window: owner, .. } if *owner == window)
        });
    }

    /// A link missing for the very next swipe is urgent. Farther links
    /// share control I/O with video read-ahead, so wait until the host
    /// has the neighbor's header before starting that direction's batch.
    fn refill_episode_links<H: Host>(
        &mut self,
        host: &mut H,
        buffered: Option<iris_plugin_sdk::ViewportGesture>,
        cmds: &mut Vec<HostCommand>,
    ) {
        use iris_plugin_sdk::ViewportGesture::{SwipeDown, SwipeUp};
        let (Some(window), Some(np), Some(detail)) = (
            self.active_window,
            self.view.now_playing.as_ref(),
            self.playing_detail(),
        ) else {
            return;
        };
        let now = self.now_ms(host);
        let missing = (1..=LINK_LOOKAHEAD)
            .flat_map(|distance| [distance, -distance])
            .find_map(|delta| {
                let ep = detail.adjacent_episode(&np.vid, delta)?;
                self.get_cached_play_model(&ep.vid, now)
                    .is_none()
                    .then_some((ep, delta))
            });
        let Some((ep, delta)) = missing else { return };
        let trigger = match delta {
            1 | -1 => None,
            n if n > 0 => Some(SwipeUp),
            _ => Some(SwipeDown),
        };
        if buffered != trigger || self.get_cached_play_model(&np.vid, now).is_none() {
            return;
        }
        if self.in_flight_http.values().any(|job| {
            matches!(&job.kind, HttpJobKind::PreloadEpisodes { window: owner, series_id, batch }
                if *owner == window && series_id == &detail.series_id && batch.contains(&ep.vid))
        }) {
            return;
        }
        let Some(device) = self.persisted.device.clone() else {
            return;
        };
        let Some(endpoint) = device.active_sticky_host(now) else {
            return;
        };
        let series_id = detail.series_id.clone();
        let batch = self.collect_prefetch_vids(Some(detail), &ep.vid, delta.signum(), now);
        // A non-adjacent jump can make the previous batch irrelevant.
        // Only one background address request may run in this window.
        self.cancel_episode_links(host, window);
        let refs: Vec<_> = batch.iter().map(String::as_str).collect();
        let count = batch.len();
        if let Ok(spec) = self.with_rng(host, |rng| {
            build_player_v5_request(&device, endpoint, &refs, now, rng)
        }) && self
            .start_http(
                host,
                spec,
                HttpJobKind::PreloadEpisodes {
                    window,
                    series_id,
                    batch,
                },
                MAX_API_BODY_BYTES,
                false,
                None,
            )
            .is_ok()
        {
            cmds.push(HostCommand::Log {
                level: LogLevel::Debug,
                message: format!("episode batch requested distance={delta} count={count}"),
            });
        }
    }

    /// Select only fresh links in playback quality order. No speculative
    /// resolve, playback state, or history update.
    fn episode_preloads(
        &self,
        detail: &DramaDetail,
        now: u64,
    ) -> Vec<(
        iris_plugin_sdk::ViewportGesture,
        iris_plugin_sdk::api::RemoteResource,
    )> {
        self.neighbor_streams(detail, now)
            .map(|(gesture, _, selected)| {
                (
                    gesture,
                    iris_plugin_sdk::api::RemoteResource {
                        url: selected.primary_url,
                        headers: media_download_headers(),
                        origin_grant: None,
                    },
                )
            })
            .collect()
    }

    fn neighbor_streams<'a>(
        &'a self,
        detail: &'a DramaDetail,
        now: u64,
    ) -> impl Iterator<
        Item = (
            iris_plugin_sdk::api::v2::ViewportGesture,
            &'a EpisodeInfo,
            SelectedStream,
        ),
    > + 'a {
        use iris_plugin_sdk::api::v2::ViewportGesture::{SwipeDown, SwipeUp};
        [(SwipeUp, 1), (SwipeDown, -1)]
            .into_iter()
            .filter_map(move |(gesture, delta)| {
                let ep = detail.adjacent_episode(&self.view.now_playing.as_ref()?.vid, delta)?;
                let model = self.get_cached_play_model(&ep.vid, now)?;
                let selected = select_best_stream(model, self.persisted.settings.quality).ok()?;
                Some((gesture, ep, selected))
            })
    }

    fn preview_target(
        &self,
        url: &str,
        now: u64,
    ) -> Option<(
        iris_plugin_sdk::api::v2::ViewportGesture,
        &EpisodeInfo,
        SelectedStream,
    )> {
        self.neighbor_streams(self.playing_detail()?, now)
            .find(|(_, _, sel)| sel.primary_url == url)
    }

    fn predecode_episode<H: Host>(
        &self,
        host: &mut H,
        preload_id: Id,
        url: &str,
        header: HttpDone,
    ) -> Option<HostCommand> {
        if header.status != 206 {
            return None;
        }
        let now = self.now_ms(host);
        let (gesture, episode, selected) = self.preview_target(url, now)?;
        let total = parse_total_size_from_headers(header.status, &header.headers, &header.body)?;
        let ProbeStep::Ready {
            boxes,
            moov_box,
            moov_bytes,
            ftyp_bytes,
        } = MoovProbe::new(total).feed_chunk(0, &header.body).ok()?
        else {
            return None;
        };
        let ftyp = ftyp_bytes
            .as_ref()
            .map(|(offset, bytes)| (*offset, bytes.as_slice()));
        let plan = build_streaming_plan(total, &boxes, &moov_bytes, ftyp).ok()?;
        let builder = crate::source::episode_stream(
            host,
            episode,
            &selected,
            &plan,
            LazyFallbackInfo {
                total_remote_size: total,
                prefix: &[],
                boxes: &boxes,
                moov_box: &moov_box,
                inline_ftyp: ftyp,
            },
            now,
        )
        .ok()?;
        Some(playback::predecode_video(
            preload_id,
            gesture,
            Some(builder.build().stream.source),
        ))
    }

    fn step_episode(&mut self, delta: i32, cmds: &mut Vec<HostCommand>) {
        // Gestures, toolbar and shortcuts navigate the same drama. Falling through
        // to the host queue here could open an unrelated item or wrap the series.
        let Some((np, detail)) = self.view.now_playing.as_ref().zip(self.playing_detail()) else {
            cmds.push(playback::show_osd("当前剧集信息不可用"));
            return;
        };
        if let Some(adj) = detail.adjacent_episode(&np.vid, delta) {
            let title = format!("{} · 第 {} 集", detail.title, adj.index.max(1));
            cmds.push(playback::open_source_entry(
                SOURCE_ID,
                episode_entry_id(&detail.series_id, &adj.vid),
                None,
                Some(title),
            ));
            cmds.push(playback::show_osd(format!(
                "{} · 第 {} 集",
                if delta > 0 { "下一集" } else { "上一集" },
                adj.index.max(1)
            )));
            return;
        }
        cmds.push(playback::show_osd(if delta > 0 {
            "已经是最后一集"
        } else {
            "已经是第一集"
        }));
    }

    fn step_drama(&mut self, forward: bool, cmds: &mut Vec<HostCommand>) {
        let candidates: Vec<(String, String)> = self.collect_active_drama_candidates();
        if candidates.is_empty() {
            cmds.push(playback::show_osd("暂无可切换的短剧片单"));
            return;
        }
        let current_sid = self
            .view
            .now_playing
            .as_ref()
            .map(|np| np.series_id.as_str());
        let next_idx = current_sid
            .and_then(|sid| candidates.iter().position(|(id, _)| id == sid))
            .map(|pos| {
                if forward {
                    (pos + 1) % candidates.len()
                } else {
                    (pos + candidates.len() - 1) % candidates.len()
                }
            })
            .unwrap_or(if forward { 0 } else { candidates.len() - 1 });
        let (next_sid, next_title) = &candidates[next_idx];
        cmds.push(playback::open_source_entry(
            SOURCE_ID,
            drama_entry_id(next_sid),
            None,
            Some(next_title.clone()),
        ));
        cmds.push(playback::show_osd(format!("换剧 · {next_title}")));
    }

    fn collect_active_drama_candidates(&self) -> Vec<(String, String)> {
        let from_summaries = |list: &[DramaSummary]| -> Vec<(String, String)> {
            list.iter()
                .map(|d| (d.series_id.clone(), d.title.clone()))
                .collect()
        };
        let primary = if self.view.page == SidebarPage::Mine {
            match self.view.mine_sub {
                MineSub::Favorites => self
                    .persisted
                    .favorites
                    .iter()
                    .map(|f| (f.series_id.clone(), f.title.clone()))
                    .collect(),
                MineSub::History => self
                    .persisted
                    .history
                    .iter()
                    .map(|h| (h.series_id.clone(), h.title.clone()))
                    .collect(),
            }
        } else {
            match self.view.active_tab {
                NavTab::Recommend => self
                    .view
                    .home_sections
                    .get(self.view.home_section_idx)
                    .map(|(_, items)| from_summaries(items))
                    .unwrap_or_default(),
                NavTab::Rank => from_summaries(&self.view.rank_items),
                NavTab::Category => from_summaries(&self.view.category_items),
                NavTab::Search => from_summaries(&self.view.search_items),
            }
        };
        if !primary.is_empty() {
            return primary;
        }
        for (_, items) in &self.view.home_sections {
            if !items.is_empty() {
                return from_summaries(items);
            }
        }
        if !self.view.rank_items.is_empty() {
            return from_summaries(&self.view.rank_items);
        }
        self.persisted
            .favorites
            .iter()
            .map(|f| (f.series_id.clone(), f.title.clone()))
            .collect()
    }

    // -----------------------------------------------------------------------
    // MediaSource Browse & Resolve
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn handle_source_browse<H: Host>(
        &mut self,
        host: &mut H,
        request_id: Id,
        source_id: &str,
        folder_id: Option<&str>,
        page: Option<&str>,
        query: Option<&str>,
        filters: &BTreeMap<String, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let replay = std::mem::take(&mut self.replay_listing) && page.is_none();
        let Some(source_id) = ALL_SOURCE_IDS.into_iter().find(|id| *id == source_id) else {
            cmds.push(source_error(request_id, "未知的红果短剧数据源"));
            return;
        };
        let query = query.map(str::trim).filter(|s| !s.is_empty());
        if self.browse_sources.len() >= MAX_BROWSE_SOURCES {
            self.browse_sources.pop_first();
        }
        self.browse_sources.insert(
            request_id,
            BrowseOrigin {
                source_id,
                search_folder: query.and(folder_id).map(str::to_string),
                cursor: page.map(|_| decode_feed_cursor(page)),
            },
        );

        if let Some(from) = decode_kept_cursor(page) {
            self.emit_listing(request_id, from, false, cmds);
            return;
        }

        if let Some(q) = query {
            if replay && self.has_listing(&ListingKey::Search(q.to_string())) {
                self.emit_listing(request_id, 0, true, cmds);
                return;
            }
            let cur = decode_feed_cursor(page);
            self.start_search_fetch(
                host,
                q.to_string(),
                cur,
                FeedTarget::SourceBrowse { request_id },
                cmds,
            );
            return;
        }

        let Some(path) = parse_folder_id(folder_id) else {
            cmds.push(source_error(request_id, "无效的红果目录路径"));
            return;
        };

        match path {
            FolderPath::Root => match source_id {
                SOURCE_RANK => {
                    if let Some(chart) = chart_from_filters(filters) {
                        self.browse_chart = chart;
                    }
                    if replay && self.has_listing(&ListingKey::Chart(self.browse_chart)) {
                        self.emit_listing(request_id, 0, true, cmds);
                        return;
                    }
                    self.start_rank_fetch(
                        host,
                        self.browse_chart,
                        decode_feed_cursor(page),
                        FeedTarget::SourceBrowse { request_id },
                        cmds,
                    );
                }
                SOURCE_CATEGORY => {
                    if let Some(picked) = category_from_filters(filters) {
                        self.browse_category = picked;
                    }
                    let (channel, theme_id) = self.browse_category.clone();
                    if replay && self.has_listing(&ListingKey::Category(channel, theme_id.clone()))
                    {
                        self.emit_listing(request_id, 0, true, cmds);
                        return;
                    }
                    self.start_category_fetch(
                        host,
                        channel,
                        theme_id,
                        decode_feed_cursor(page),
                        FeedTarget::SourceBrowse { request_id },
                        cmds,
                    );
                }
                SOURCE_FAVORITES => push_source_page(
                    request_id,
                    build_favorites_page(&self.persisted, decode_offset_cursor(page)),
                    "构建收藏列表失败",
                    cmds,
                ),
                SOURCE_HISTORY => push_source_page(
                    request_id,
                    build_history_page(&self.persisted, decode_offset_cursor(page)),
                    "构建历史列表失败",
                    cmds,
                ),
                // 「推荐」 shows the home feed.
                _ => {
                    if replay && self.has_listing(&ListingKey::Home) {
                        self.emit_listing(request_id, 0, true, cmds);
                    } else if !self.view.home_sections.is_empty() {
                        self.list_home(request_id, cmds);
                    } else {
                        self.start_web_home(host, Some(request_id));
                    }
                }
            },
            FolderPath::Drama(series_id) => {
                let offset = decode_offset_cursor(page);
                if let Some(detail) = self.get_cached_detail(&series_id) {
                    match build_drama_episodes_page(&detail, &self.persisted, offset) {
                        Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                            request_id,
                            page: Box::new(p),
                        }),
                        Err(_) => cmds.push(source_error(request_id, "构建选集列表失败")),
                    }
                } else {
                    self.ensure_device_or_run(
                        host,
                        DeviceWork::DetailForBrowse {
                            request_id,
                            series_id,
                            offset,
                            device_rotated: false,
                        },
                        cmds,
                    );
                }
            }
        }
    }

    fn handle_source_resolve<H: Host>(
        &mut self,
        host: &mut H,
        request_id: Id,
        source_id: &str,
        entry_id: &str,
        variant: Option<&str>,
        cmds: &mut Vec<HostCommand>,
    ) {
        if !is_own_source(source_id) {
            cmds.push(source_error(request_id, "未知的红果短剧数据源"));
            return;
        }
        let Some(target) = parse_entry_id(entry_id) else {
            cmds.push(source_error(request_id, "无效的短剧或集数 ID"));
            return;
        };

        let (series_id, target_vid) = match target {
            ResolveTarget::Drama { series_id } => (series_id, None),
            ResolveTarget::Episode { series_id, vid } => (series_id, Some(vid)),
        };
        let quality = variant
            .map(QualityPref::from_str_lossy)
            .unwrap_or(self.persisted.settings.quality);

        let cached_detail = self.get_cached_detail(&series_id);
        let pipeline = Box::new(ResolvePipeline {
            request_id,
            series_id,
            target_vid,
            quality,
            detail: cached_detail,
            episode: None,
            selected: None,
            playback_hosts: Vec::new(),
            player_v5_idx: 0,
            video_tab_idx: 0,
            in_video_tab: false,
            batch_vids: Vec::new(),
            from_play_cache: false,
            detail_host_idx: 0,
            risk_empty_streak: 0,
            device_rotated: false,
            fallback_api_url: None,
            probe_urls: Vec::new(),
            probe_url_idx: 0,
            probe: None,
            probe_step_count: 0,
            probe_range_start: 0,
            probe_range_end: INITIAL_MP4_PROBE_END,
            warm_prefix: Vec::new(),
            start_secs: 0.0,
            history_waited: false,
        });

        // Picks up progress made on the phone; downloads while the catalog is fetched.
        self.refresh_history_if_stale(host, HISTORY_MAX_AGE_ON_PLAY_MS, cmds);
        self.ensure_device_or_run(host, DeviceWork::Resolve(pipeline), cmds);
    }

    // -----------------------------------------------------------------------
    // Async Orchestration & Single-Flight Device Registration
    // -----------------------------------------------------------------------

    /// Writes the requested source id and search folder into pages answered for [`Self::browse_sources`].
    fn retarget_source_pages(&mut self, cmds: &mut [HostCommand]) {
        if self.browse_sources.is_empty() {
            return;
        }
        for cmd in cmds {
            match cmd {
                HostCommand::ProvideSourcePage { request_id, page } => {
                    if let Some(origin) = self.browse_sources.remove(request_id) {
                        page.source_id = origin.source_id.to_string();
                        if origin.search_folder.is_some() {
                            page.folder_id = origin.search_folder;
                        }
                    }
                }
                HostCommand::SourceError { request_id, .. } => {
                    self.browse_sources.remove(request_id);
                }
                _ => {}
            }
        }
    }

    fn now_ms<H: Host>(&self, host: &mut H) -> u64 {
        let ms = host.clock(false).map(|id| id.0).unwrap_or(0);
        if ms > 0 { ms } else { FALLBACK_EPOCH_MS }
    }

    fn ensure_state_loaded<H: Host>(&mut self, host: &mut H) {
        if self.state_loaded || self.state_read_op.is_some() {
            return;
        }
        if let Ok(op_id) = ops::state_read(host, STATE_STORAGE_KEY) {
            self.state_read_op = Some(op_id);
        }
    }

    fn save_state<H: Host>(&mut self, host: &mut H, explicit_user_mutation: bool) {
        // Fail-closed: never overwrite corrupted persisted data on background writes.
        if self.state_load_failed && !explicit_user_mutation {
            return;
        }
        if let Ok(json) = self.persisted.to_json_bounded()
            && let Ok(op_id) = ops::state_write(host, STATE_STORAGE_KEY, Some(json))
        {
            self.state_write_ops.insert(op_id);
        }
    }

    fn ensure_device_or_run<H: Host>(
        &mut self,
        host: &mut H,
        work: DeviceWork,
        cmds: &mut Vec<HostCommand>,
    ) {
        if let Some(dev) = self
            .persisted
            .device
            .as_ref()
            .filter(|d| d.is_valid())
            .cloned()
        {
            self.execute_device_work(host, &dev, work, cmds);
            return;
        }

        let now = self.now_ms(host);
        if now < self.device_reg_cooldown_until_ms {
            self.fallback_device_work_on_unavailable(host, work, cmds);
            return;
        }

        self.pending_after_device.push(work);
        if !self.device_reg_in_flight {
            let exclude = self.last_rotated_profile_id.clone();
            let profile = self.with_rng(host, |rng| pick_device_profile(exclude.as_deref(), rng));
            self.start_device_register_attempt(host, profile, 0, cmds);
        }
    }

    fn start_device_register_attempt<H: Host>(
        &mut self,
        host: &mut H,
        profile: &'static DeviceProfile,
        host_idx: usize,
        cmds: &mut Vec<HostCommand>,
    ) {
        let now = self.now_ms(host);
        let Some(&reg_host) = DEVICE_REGISTER_HOSTS.get(host_idx) else {
            self.device_reg_in_flight = false;
            self.device_reg_cooldown_until_ms = now.saturating_add(DEVICE_COOLDOWN_MS);
            let queued = std::mem::take(&mut self.pending_after_device);
            for w in queued {
                self.fallback_device_work_on_unavailable(host, w, cmds);
            }
            self.pump_cloud_queue(host, cmds);
            return;
        };

        let built = self.with_rng(host, |rng| {
            build_device_register_request(reg_host, profile, now, rng)
        });
        match built {
            Ok((spec, cdid)) => {
                self.device_reg_in_flight = true;
                if self
                    .start_http(
                        host,
                        spec,
                        HttpJobKind::DeviceRegister {
                            cdid,
                            profile,
                            host_idx,
                        },
                        MAX_API_BODY_BYTES,
                        false,
                        None,
                    )
                    .is_err()
                {
                    self.start_device_register_attempt(host, profile, host_idx + 1, cmds);
                }
            }
            Err(_) => {
                self.start_device_register_attempt(host, profile, host_idx + 1, cmds);
            }
        }
    }

    /// Rotates the persisted anonymous device once per cooldown window after empty/110001
    /// risk responses, then re-queues `work` behind fresh registration.
    fn maybe_rotate_device_for_work<H: Host>(
        &mut self,
        host: &mut H,
        work: DeviceWork,
        cmds: &mut Vec<HostCommand>,
    ) -> bool {
        let now = self.now_ms(host);
        if self.device_last_rotated_ms > 0
            && now
                < self
                    .device_last_rotated_ms
                    .saturating_add(DEVICE_ROTATE_COOLDOWN_MS)
        {
            return false;
        }
        self.last_rotated_profile_id = self.persisted.device.as_ref().map(|d| d.profile_id.clone());
        self.persisted.device = None;
        self.play_model_cache.clear();
        self.device_reg_cooldown_until_ms = 0;
        self.device_last_rotated_ms = now;
        self.save_state(host, false);
        log_warn(
            cmds,
            "hongguo device: rotating anonymous device after empty/risk response".to_string(),
        );
        self.ensure_device_or_run(host, work, cmds);
        true
    }

    fn execute_device_work<H: Host>(
        &mut self,
        host: &mut H,
        device: &DeviceSession,
        work: DeviceWork,
        cmds: &mut Vec<HostCommand>,
    ) {
        let now = self.now_ms(host);
        match work {
            DeviceWork::AppRank {
                chart,
                cursor,
                target,
            } => {
                let spec = self.with_rng(host, |rng| {
                    build_app_rank_request(device, chart, &cursor, now, rng)
                });
                let cancel_id = target_request_id(&target);
                if self
                    .start_http(
                        host,
                        spec,
                        HttpJobKind::AppRank {
                            chart,
                            cursor: cursor.clone(),
                            target,
                        },
                        MAX_API_BODY_BYTES,
                        false,
                        cancel_id,
                    )
                    .is_err()
                {
                    let fallback_target = match cancel_id {
                        Some(rid) => FeedTarget::SourceBrowse { request_id: rid },
                        None => FeedTarget::Sidebar {
                            append: cursor.offset > 0,
                        },
                    };
                    self.start_web_rank(host, chart, &cursor, fallback_target);
                }
            }
            DeviceWork::AppCategory {
                category,
                theme_id,
                cursor,
                target,
            } => {
                let built = self.with_rng(host, |rng| {
                    build_app_category_request(
                        device,
                        category,
                        theme_id.as_deref(),
                        &cursor,
                        now,
                        rng,
                    )
                });
                let cancel_id = target_request_id(&target);
                match built {
                    Ok(spec) => {
                        if self
                            .start_http(
                                host,
                                spec,
                                HttpJobKind::AppCategory {
                                    category,
                                    theme_id,
                                    cursor: cursor.clone(),
                                    target,
                                },
                                MAX_API_BODY_BYTES,
                                false,
                                cancel_id,
                            )
                            .is_err()
                        {
                            let fallback_target = match cancel_id {
                                Some(rid) => FeedTarget::SourceBrowse { request_id: rid },
                                None => FeedTarget::Sidebar {
                                    append: cursor.offset > 0,
                                },
                            };
                            self.start_web_category(
                                host,
                                category,
                                cursor.page.max(1),
                                fallback_target,
                            );
                        }
                    }
                    Err(_) => {
                        self.start_web_category(host, category, cursor.page.max(1), target);
                    }
                }
            }
            DeviceWork::AppSearch {
                query,
                cursor,
                target,
            } => {
                let spec = self.with_rng(host, |rng| {
                    build_app_search_request(device, &query, &cursor, now, rng)
                });
                let cancel_id = target_request_id(&target);
                if self
                    .start_http(
                        host,
                        spec,
                        HttpJobKind::AppSearch { query, target },
                        MAX_API_BODY_BYTES,
                        false,
                        cancel_id,
                    )
                    .is_err()
                    && let Some(rid) = cancel_id
                {
                    cmds.push(source_error(rid, "搜索请求提交失败"));
                }
            }
            DeviceWork::DetailForBrowse {
                request_id,
                series_id,
                offset,
                device_rotated,
            } => {
                self.start_detail_for_browse(
                    host,
                    device,
                    request_id,
                    series_id,
                    offset,
                    0,
                    0,
                    device_rotated,
                    cmds,
                );
            }
            DeviceWork::Resolve(pipeline) => {
                self.advance_resolve_pipeline(host, device, pipeline, cmds);
            }
            DeviceWork::Danmaku {
                series_id,
                vid,
                duration_secs,
            } => {
                self.start_danmaku_page(
                    host,
                    device,
                    series_id,
                    vid,
                    duration_secs,
                    0,
                    0,
                    Vec::new(),
                );
            }
            DeviceWork::Cloud { call, round } => {
                self.start_cloud_call(host, device, call, round, cmds);
            }
            DeviceWork::SeasonSearch { album_id, query } => {
                let spec = self.with_rng(host, |rng| {
                    build_app_search_request(device, &query, &FeedCursor::default(), now, rng)
                });
                if self
                    .start_http(
                        host,
                        spec,
                        HttpJobKind::SeasonSearch {
                            album_id: album_id.clone(),
                        },
                        MAX_API_BODY_BYTES,
                        false,
                        None,
                    )
                    .is_err()
                {
                    self.finish_season_verify_if_idle(&album_id, cmds);
                }
            }
            DeviceWork::SeasonMetaVerify { album_id, ids } => {
                let spec = self.with_rng(host, |rng| {
                    build_series_meta_request(device, &ids, now, rng)
                });
                match spec {
                    Ok(spec) => {
                        if self
                            .start_http(
                                host,
                                spec,
                                HttpJobKind::SeasonMetaVerify {
                                    album_id: album_id.clone(),
                                },
                                MAX_API_BODY_BYTES,
                                false,
                                None,
                            )
                            .is_err()
                        {
                            self.finish_season_verify_if_idle(&album_id, cmds);
                        }
                    }
                    Err(_) => {
                        self.finish_season_verify_if_idle(&album_id, cmds);
                    }
                }
            }
        }
    }

    fn fallback_device_work_on_unavailable<H: Host>(
        &mut self,
        host: &mut H,
        work: DeviceWork,
        cmds: &mut Vec<HostCommand>,
    ) {
        match work {
            DeviceWork::AppRank {
                chart,
                cursor,
                target,
            } => {
                self.start_web_rank(host, chart, &cursor, target);
            }
            DeviceWork::AppCategory {
                category,
                cursor,
                target,
                ..
            } => {
                self.start_web_category(host, category, cursor.page.max(1), target);
            }
            DeviceWork::AppSearch { target, .. } => match target {
                FeedTarget::Sidebar { .. } => {
                    self.view.loading_label = None;
                    self.view.error_banner = Some("搜索服务暂时不可用，请稍后重试".into());
                    self.push_ui_refresh(cmds);
                }
                FeedTarget::SourceBrowse { request_id } => {
                    cmds.push(source_error(request_id, "红果搜索服务暂时不可用"));
                }
            },
            DeviceWork::DetailForBrowse { request_id, .. } => {
                cmds.push(source_error(
                    request_id,
                    "匿名设备注册失败，无法拉取剧集目录",
                ));
            }
            DeviceWork::Resolve(pipeline) => {
                cmds.push(source_error(
                    pipeline.request_id,
                    "匿名设备注册失败，无法解析短剧播放地址",
                ));
            }
            DeviceWork::Danmaku { .. } => {}
            DeviceWork::Cloud { call, round } => {
                if matches!(call, CloudCall::HistoryList) {
                    self.history_fetch_done(host, cmds);
                }
                log_warn(
                    cmds,
                    format!(
                        "hongguo cloud ({}): anonymous device session unavailable",
                        call.label()
                    ),
                );
                let failure = (!call.is_best_effort()).then_some(CloudError::DeviceUnavailable);
                self.cloud_call_done(host, round, failure, cmds);
            }
            DeviceWork::SeasonSearch { album_id, .. }
            | DeviceWork::SeasonMetaVerify { album_id, .. } => {
                self.finish_season_verify_if_idle(&album_id, cmds);
            }
        }
    }

    fn with_rng<H: Host, R>(
        &mut self,
        host: &mut H,
        f: impl FnOnce(&mut dyn FnMut(&mut [u8])) -> R,
    ) -> R {
        let mut seed = self.rng_fallback_state;
        let mut closure = |buf: &mut [u8]| {
            if host.random(buf).is_err() {
                for chunk in buf.chunks_mut(8) {
                    seed = seed
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let bytes = seed.to_le_bytes();
                    chunk.copy_from_slice(&bytes[..chunk.len()]);
                }
            }
        };
        let res = f(&mut closure);
        self.rng_fallback_state = seed;
        res
    }

    fn start_http<H: Host>(
        &mut self,
        host: &mut H,
        spec: HttpRequestSpec,
        kind: HttpJobKind,
        max_body_bytes: usize,
        binary_raw: bool,
        cancel_request_id: Option<Id>,
    ) -> Result<Id, ErrorCode> {
        let follow_redirects = !kind.manual_redirects();
        let op_id = if let Some(body) = spec.body {
            let mut blob = host.scoped_blob(&body)?;
            let body_id = blob.id();
            blob.host().submit(&Task::HttpStart {
                method: spec.method.to_string(),
                url: spec.url,
                headers: spec.headers,
                body_handle: Some(body_id),
                stream_body: false,
                follow_redirects,
                timeout_ms: Some(CONTROL_HTTP_TIMEOUT_MS),
                origin_grant: None,
            })?
        } else {
            host.submit(&Task::HttpStart {
                method: spec.method.to_string(),
                url: spec.url,
                headers: spec.headers,
                body_handle: None,
                stream_body: false,
                follow_redirects,
                timeout_ms: Some(CONTROL_HTTP_TIMEOUT_MS),
                origin_grant: None,
            })?
        };

        self.in_flight_http.insert(
            op_id,
            PendingHttp {
                kind,
                phase: HttpPhase::Start,
                handle: None,
                status: 0,
                headers: Vec::new(),
                body: Vec::new(),
                max_body_bytes,
                binary_raw,
                cancel_request_id,
            },
        );
        Ok(op_id)
    }

    fn cancel_request<H: Host>(&mut self, host: &mut H, request_id: Id) {
        self.browse_sources.remove(&request_id);
        self.close_jobs(host, |job| job.cancel_request_id == Some(request_id));
        self.pending_after_device
            .retain(|w| device_work_request_id(w) != Some(request_id));
        self.history_waiters.retain(|p| p.request_id != request_id);
    }

    /// Drops in-flight HTTP jobs (and their streams) that match `pred`.
    fn close_jobs<H: Host>(&mut self, host: &mut H, pred: impl Fn(&PendingHttp) -> bool) {
        let ops: Vec<Id> = self
            .in_flight_http
            .iter()
            .filter(|(_, job)| pred(job))
            .map(|(op, _)| *op)
            .collect();
        for op in ops {
            if let Some(job) = self.in_flight_http.remove(&op) {
                if let Some(handle) = job.handle {
                    host.close(handle);
                }
                host.close(op);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Individual HTTP starters
    // -----------------------------------------------------------------------

    fn has_home_fetch_in_flight(&self) -> bool {
        self.in_flight_http
            .values()
            .any(|j| matches!(j.kind, HttpJobKind::WebHome { .. }))
    }

    fn start_web_home<H: Host>(&mut self, host: &mut H, source_request_id: Option<Id>) {
        if source_request_id.is_none() {
            self.view.loading_label = Some("拉取推荐片单".into());
        }
        let _ = self.start_http(
            host,
            build_web_home_request(),
            HttpJobKind::WebHome { source_request_id },
            MAX_API_BODY_BYTES,
            false,
            source_request_id,
        );
    }

    fn start_rank_fetch<H: Host>(
        &mut self,
        host: &mut H,
        chart: ChartSlug,
        cursor: FeedCursor,
        target: FeedTarget,
        cmds: &mut Vec<HostCommand>,
    ) {
        if matches!(target, FeedTarget::Sidebar { .. }) {
            self.view.loading_label = Some(format!("加载{}", chart.label()));
        }
        self.ensure_device_or_run(
            host,
            DeviceWork::AppRank {
                chart,
                cursor,
                target,
            },
            cmds,
        );
    }

    fn start_web_rank<H: Host>(
        &mut self,
        host: &mut H,
        chart: ChartSlug,
        cursor: &FeedCursor,
        target: FeedTarget,
    ) {
        let cancel_id = target_request_id(&target);
        // The website restarts at page 1 when the App feed breaks off midway, so those rows
        // have no known place.
        let listed = if cursor.page > 1 || cursor.is_first_page() {
            cursor.listed_before()
        } else {
            None
        };
        let _ = self.start_http(
            host,
            build_web_rank_request(chart, cursor.page.max(1)),
            HttpJobKind::WebRank {
                chart,
                listed,
                target,
            },
            MAX_API_BODY_BYTES,
            false,
            cancel_id,
        );
    }

    fn start_category_fetch<H: Host>(
        &mut self,
        host: &mut H,
        category: CategorySlug,
        theme_id: Option<String>,
        cursor: FeedCursor,
        target: FeedTarget,
        cmds: &mut Vec<HostCommand>,
    ) {
        if matches!(target, FeedTarget::Sidebar { .. }) {
            self.view.loading_label = Some(format!("加载{}", category.label()));
        }
        self.ensure_device_or_run(
            host,
            DeviceWork::AppCategory {
                category,
                theme_id,
                cursor,
                target,
            },
            cmds,
        );
    }

    fn start_web_category<H: Host>(
        &mut self,
        host: &mut H,
        category: CategorySlug,
        page: u32,
        target: FeedTarget,
    ) {
        let cancel_id = target_request_id(&target);
        let _ = self.start_http(
            host,
            build_web_category_request(category, page),
            HttpJobKind::WebCategory { category, target },
            MAX_API_BODY_BYTES,
            false,
            cancel_id,
        );
    }

    fn start_search_fetch<H: Host>(
        &mut self,
        host: &mut H,
        query: String,
        cursor: FeedCursor,
        target: FeedTarget,
        cmds: &mut Vec<HostCommand>,
    ) {
        if matches!(target, FeedTarget::Sidebar { .. }) {
            self.view.loading_label = Some(format!("搜索「{query}」"));
        }
        self.ensure_device_or_run(
            host,
            DeviceWork::AppSearch {
                query,
                cursor,
                target,
            },
            cmds,
        );
    }

    fn build_detail_attempt<H: Host>(
        &mut self,
        host: &mut H,
        device: &DeviceSession,
        series_id: &str,
        attempt: usize,
    ) -> Option<Result<HttpRequestSpec, String>> {
        let now = self.now_ms(host);
        if let Some(&api_host) = DETAIL_HOSTS.get(attempt) {
            Some(self.with_rng(host, |rng| {
                build_video_detail_request(device, api_host, series_id, now, rng)
            }))
        } else if attempt == DETAIL_HOSTS.len() {
            Some(self.with_rng(host, |rng| {
                build_detail_preload_request(device, DETAIL_HOSTS[0], series_id, now, rng)
            }))
        } else if attempt == DETAIL_HOSTS.len() + 1 {
            Some(self.with_rng(host, |rng| {
                build_detail_preload_request(device, "reading.snssdk.com", series_id, now, rng)
            }))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_detail_for_browse<H: Host>(
        &mut self,
        host: &mut H,
        device: &DeviceSession,
        request_id: Id,
        series_id: String,
        offset: usize,
        host_idx: usize,
        risk_empty_streak: u8,
        device_rotated: bool,
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(built) = self.build_detail_attempt(host, device, &series_id, host_idx) else {
            cmds.push(source_error(request_id, DETAIL_FAILED_MESSAGE));
            return;
        };
        match built {
            Ok(spec) => {
                if self
                    .start_http(
                        host,
                        spec,
                        HttpJobKind::DetailForBrowse {
                            request_id,
                            series_id,
                            offset,
                            host_idx,
                            risk_empty_streak,
                            device_rotated,
                        },
                        MAX_API_BODY_BYTES,
                        false,
                        Some(request_id),
                    )
                    .is_err()
                {
                    cmds.push(source_error(request_id, "提交剧集目录请求失败"));
                }
            }
            Err(_) => cmds.push(source_error(request_id, "无效的短剧 ID")),
        }
    }

    fn advance_resolve_pipeline<H: Host>(
        &mut self,
        host: &mut H,
        device: &DeviceSession,
        mut pipeline: Box<ResolvePipeline>,
        cmds: &mut Vec<HostCommand>,
    ) {
        // Stage 1: Ensure DramaDetail is loaded (`video_detail/v1/` primary + V5 `preload/v1` fallback).
        if pipeline.detail.is_none() {
            let sid = pipeline.series_id.clone();
            let Some(built) =
                self.build_detail_attempt(host, device, &sid, pipeline.detail_host_idx)
            else {
                cmds.push(source_error(pipeline.request_id, "无法拉取剧集详情"));
                return;
            };
            match built {
                Ok(spec) => {
                    let rid = pipeline.request_id;
                    if self
                        .start_http(
                            host,
                            spec,
                            HttpJobKind::ResolveDetail(pipeline),
                            MAX_API_BODY_BYTES,
                            false,
                            Some(rid),
                        )
                        .is_err()
                    {
                        cmds.push(source_error(rid, "提交剧集详情请求失败"));
                    }
                }
                Err(_) => cmds.push(source_error(pipeline.request_id, "无效的短剧 ID")),
            }
            return;
        }

        // Stage 2: Pick target EpisodeInfo if not yet selected.
        if pipeline.episode.is_none() {
            if self.history_fetch_in_flight && !pipeline.history_waited {
                // The account's history may move the resume point (e.g. watched on the phone).
                pipeline.history_waited = true;
                self.history_waiters.push(*pipeline);
                return;
            }
            let Some(detail) = pipeline.detail.as_ref() else {
                cmds.push(source_error(pipeline.request_id, "缺少剧集详情"));
                return;
            };
            let history = self.persisted.history_for(&detail.series_id);
            let chosen = if let Some(ref vid) = pipeline.target_vid {
                detail.find_episode_by_vid(vid).map(|ep| {
                    let start = history
                        .filter(|h| h.last_vid == ep.vid)
                        .map_or(0.0, |h| resume_offset(h.last_position_ms, ep.duration_secs));
                    (ep.clone(), start)
                })
            } else {
                // `playable_folder: true` -> resume where the account left off, or ep 1.
                history
                    .and_then(|h| resume_point(h, detail))
                    .map(|(ep, start)| (ep.clone(), start))
                    .or_else(|| detail.episodes.first().map(|ep| (ep.clone(), 0.0)))
            };
            let Some((ep, start)) = chosen else {
                cmds.push(source_error(pipeline.request_id, "该短剧暂无可播放集数"));
                return;
            };
            pipeline.episode = Some(ep);
            pipeline.start_secs = start;
        }

        // Stage 3: Fetch play model (cache -> batch `multi_video_model/player/v1` V5 primary ->
        // `video_tab` Argus 551/Ladon secondary -> `fallback_api`).
        if pipeline.selected.is_none() {
            let now = self.now_ms(host);
            let vid = pipeline
                .episode
                .as_ref()
                .map(|e| e.vid.clone())
                .unwrap_or_default();

            if pipeline.player_v5_idx == 0
                && pipeline.video_tab_idx == 0
                && let Some(cached) = self.get_cached_play_model(&vid, now)
                && let Ok(selected) = select_best_stream(cached, pipeline.quality)
            {
                pipeline.selected = Some(selected);
                pipeline.from_play_cache = true;
                self.start_mp4_probe_range(host, pipeline, cmds);
                return;
            }

            if pipeline.playback_hosts.is_empty() {
                let mut hosts = Vec::with_capacity(VIDEO_TAB_HOSTS.len());
                if let Some(sticky) = device.active_sticky_host(now) {
                    hosts.push(sticky.to_string());
                }
                for &h in &VIDEO_TAB_HOSTS {
                    if !hosts.iter().any(|existing| existing == h) {
                        hosts.push(h.to_string());
                    }
                }
                pipeline.playback_hosts = hosts;
                pipeline.player_v5_idx = 0;
                pipeline.video_tab_idx = 0;
            }

            if let Some(api_host) = pipeline.playback_hosts.get(pipeline.player_v5_idx).cloned() {
                let batch_vids = self.collect_prefetch_vids(pipeline.detail.as_ref(), &vid, 0, now);
                let batch_refs: Vec<&str> = batch_vids.iter().map(String::as_str).collect();
                let built = self.with_rng(host, |rng| {
                    build_player_v5_request(device, &api_host, &batch_refs, now, rng)
                });
                if let Ok(spec) = built {
                    pipeline.in_video_tab = false;
                    pipeline.batch_vids = batch_vids;
                    let rid = pipeline.request_id;
                    if self
                        .start_http(
                            host,
                            spec,
                            HttpJobKind::ResolveVideoTab(pipeline),
                            MAX_API_BODY_BYTES,
                            false,
                            Some(rid),
                        )
                        .is_err()
                    {
                        cmds.push(source_error(rid, "提交播放地址请求失败"));
                    }
                    return;
                }
                pipeline.player_v5_idx = pipeline.playback_hosts.len();
            }

            if pipeline.video_tab_idx < VIDEO_TAB_FALLBACK_HOST_LIMIT
                && let Some(api_host) = pipeline.playback_hosts.get(pipeline.video_tab_idx).cloned()
            {
                let spec = self.with_rng(host, |rng| {
                    build_video_tab_request(device, &api_host, &vid, now, rng)
                });
                pipeline.in_video_tab = true;
                pipeline.batch_vids.clear();
                let rid = pipeline.request_id;
                if self
                    .start_http(
                        host,
                        spec,
                        HttpJobKind::ResolveVideoTab(pipeline),
                        MAX_API_BODY_BYTES,
                        false,
                        Some(rid),
                    )
                    .is_err()
                {
                    cmds.push(source_error(rid, "提交备用播放地址请求失败"));
                }
                return;
            }

            if let Some(fb_url) = pipeline.fallback_api_url.take() {
                let rid = pipeline.request_id;
                if self
                    .start_http(
                        host,
                        build_fallback_play_request(&fb_url),
                        HttpJobKind::ResolveFallbackPlay(pipeline),
                        MAX_API_BODY_BYTES,
                        false,
                        Some(rid),
                    )
                    .is_err()
                {
                    cmds.push(source_error(rid, "提交备用播放接口请求失败"));
                }
                return;
            }

            cmds.push(source_error(
                pipeline.request_id,
                "未获取到兼容的 H.264/HEVC 播放地址",
            ));
            return;
        }

        // Stage 4: Launch initial or next MoovProbe HTTP Range GET.
        self.start_mp4_probe_range(host, pipeline, cmds);
    }

    fn start_mp4_probe_range<H: Host>(
        &mut self,
        host: &mut H,
        mut pipeline: Box<ResolvePipeline>,
        cmds: &mut Vec<HostCommand>,
    ) {
        if pipeline.probe_urls.is_empty()
            && let Some(sel) = pipeline.selected.as_ref()
        {
            pipeline.probe_urls.push(sel.primary_url.clone());
            pipeline
                .probe_urls
                .extend(sel.fallback_urls.iter().cloned());
            pipeline.probe_url_idx = 0;
        }

        let Some(url) = pipeline.probe_urls.get(pipeline.probe_url_idx).cloned() else {
            // If all CDN URLs from an in-memory prefetched model failed (e.g. early token expiry),
            // evict that cached entry once and transparently re-fetch fresh URLs from Stage 3.
            if pipeline.from_play_cache {
                if let Some(ep) = pipeline.episode.as_ref() {
                    self.evict_cached_play_model(&ep.vid);
                }
                pipeline.from_play_cache = false;
                pipeline.selected = None;
                pipeline.probe_urls.clear();
                pipeline.probe_url_idx = 0;
                pipeline.probe = None;
                pipeline.probe_step_count = 0;
                pipeline.probe_range_start = 0;
                pipeline.probe_range_end = INITIAL_MP4_PROBE_END;
                if let Some(dev) = self.persisted.device.clone() {
                    self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                    return;
                }
            }
            cmds.push(source_error(pipeline.request_id, "视频文件头探测失败"));
            return;
        };

        let mut headers = media_download_headers();
        headers.push((
            "Range".into(),
            format!(
                "bytes={}-{}",
                pipeline.probe_range_start, pipeline.probe_range_end
            ),
        ));
        let spec = HttpRequestSpec {
            url,
            method: "GET",
            headers,
            body: None,
        };
        let rid = pipeline.request_id;
        if self
            .start_http(
                host,
                spec,
                HttpJobKind::ResolveMp4Probe(pipeline),
                MAX_PROBE_BODY_BYTES,
                true,
                Some(rid),
            )
            .is_err()
        {
            cmds.push(source_error(rid, "提交 MP4 元数据探测请求失败"));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_danmaku_page<H: Host>(
        &mut self,
        host: &mut H,
        device: &DeviceSession,
        series_id: String,
        vid: String,
        duration_secs: f64,
        cursor_offset_ms: u64,
        page_idx: u8,
        accumulated: Vec<crate::state::DanmakuItem>,
    ) {
        let now = self.now_ms(host);
        let spec = self.with_rng(host, |rng| {
            build_danmaku_request(device, &series_id, &vid, cursor_offset_ms, now, rng)
        });
        let _ = self.start_http(
            host,
            spec,
            HttpJobKind::Danmaku {
                series_id,
                vid,
                duration_secs,
                page_idx,
                accumulated,
            },
            MAX_API_BODY_BYTES,
            false,
            None,
        );
    }

    fn refresh_active_tab<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        self.view.error_banner = None;
        match self.view.active_tab {
            NavTab::Recommend => {
                self.start_web_home(host, None);
            }
            NavTab::Rank => {
                self.view.rank_items.clear();
                self.view.rank_cursor = FeedCursor::default();
                self.start_rank_fetch(
                    host,
                    self.view.chart,
                    FeedCursor::default(),
                    FeedTarget::Sidebar { append: false },
                    cmds,
                );
            }
            NavTab::Category => {
                self.view.category_items.clear();
                self.view.category_cursor = FeedCursor::default();
                self.start_category_fetch(
                    host,
                    self.view.category,
                    self.view.selected_theme.clone(),
                    FeedCursor::default(),
                    FeedTarget::Sidebar { append: false },
                    cmds,
                );
            }
            NavTab::Search => {
                let q = self.view.search_query.trim().to_string();
                if !q.is_empty() {
                    self.view.search_items.clear();
                    self.view.search_cursor = FeedCursor::default();
                    self.start_search_fetch(
                        host,
                        q,
                        FeedCursor::default(),
                        FeedTarget::Sidebar { append: false },
                        cmds,
                    );
                }
            }
        }
        self.push_ui_refresh(cmds);
    }

    fn load_more_active_tab<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        match self.view.active_tab {
            NavTab::Rank if self.view.rank_cursor.has_more => {
                let cur = self.view.rank_cursor.clone();
                self.start_rank_fetch(
                    host,
                    self.view.chart,
                    cur,
                    FeedTarget::Sidebar { append: true },
                    cmds,
                );
            }
            NavTab::Category if self.view.category_cursor.has_more => {
                let cur = self.view.category_cursor.clone();
                self.start_category_fetch(
                    host,
                    self.view.category,
                    self.view.selected_theme.clone(),
                    cur,
                    FeedTarget::Sidebar { append: true },
                    cmds,
                );
            }
            NavTab::Search if self.view.search_cursor.has_more => {
                let q = self.view.search_query.trim().to_string();
                if !q.is_empty() {
                    let cur = self.view.search_cursor.clone();
                    self.start_search_fetch(
                        host,
                        q,
                        cur,
                        FeedTarget::Sidebar { append: true },
                        cmds,
                    );
                }
            }
            _ => {}
        }
        self.push_ui_refresh(cmds);
    }

    // -----------------------------------------------------------------------
    // Async Task Completions
    // -----------------------------------------------------------------------

    fn handle_completed<H: Host>(
        &mut self,
        host: &mut H,
        win: &mut WindowCtx,
        operation_id: Id,
        result: Value,
        cmds: &mut Vec<HostCommand>,
    ) {
        if self.state_read_op == Some(operation_id) {
            self.state_read_op = None;
            match completed::<StoreRead>(result) {
                Ok(store) => {
                    if let Some(raw) = store.store_value {
                        match serde_json::from_str::<PluginPersistedState>(&raw) {
                            Ok(mut parsed) => {
                                parsed.prune();
                                self.persisted = parsed;
                                self.state_loaded = true;
                            }
                            Err(_) => {
                                // Fail-closed: preserve corrupt disk record rather than overwriting.
                                self.state_load_failed = true;
                            }
                        }
                    } else {
                        self.state_loaded = true;
                    }
                }
                Err(_) => {
                    self.state_load_failed = true;
                }
            }
            if self.state_loaded {
                self.load_credential(host);
            }
            self.push_ui_refresh(cmds);
            return;
        }

        if self.state_write_ops.remove(&operation_id) {
            return;
        }

        if let Some(write) = self.secret_write_ops.remove(&operation_id) {
            let stored = completed::<StoreWrite>(result).is_ok_and(|w| w.stored);
            self.on_secret_written(host, write, stored, cmds);
            return;
        }

        if self.secret_read_op == Some(operation_id) {
            self.secret_read_op = None;
            self.on_credential_read(host, result, cmds);
            return;
        }

        let Some(mut job) = self.in_flight_http.remove(&operation_id) else {
            return;
        };

        match job.phase {
            HttpPhase::Start => match completed::<HttpResult>(result) {
                Ok(HttpResult::Response {
                    stream_handle,
                    status,
                    headers,
                    ..
                }) => {
                    if job.kind.manual_redirects() {
                        // Only the status, `Location` and `Set-Cookie` matter for a login hop.
                        host.close(stream_handle);
                        self.on_http_finished(
                            host,
                            win,
                            job.kind,
                            Ok(HttpDone {
                                status,
                                headers,
                                body: Vec::new(),
                            }),
                            cmds,
                        );
                        return;
                    }
                    if !(200..=299).contains(&status) {
                        host.close(stream_handle);
                        self.on_http_finished(
                            host,
                            win,
                            job.kind,
                            Err(HttpFailure::Status(status)),
                            cmds,
                        );
                        return;
                    }
                    job.handle = Some(stream_handle);
                    job.status = status;
                    job.headers = headers;
                    job.phase = HttpPhase::Read;
                    match ops::http_read(host, stream_handle, CONTROL_HTTP_READ_CHUNK) {
                        Ok(next_op) => {
                            self.in_flight_http.insert(next_op, job);
                        }
                        Err(code) => {
                            host.close(stream_handle);
                            self.on_http_finished(
                                host,
                                win,
                                job.kind,
                                Err(HttpFailure::Operation("http_read", code)),
                                cmds,
                            );
                        }
                    }
                }
                Ok(HttpResult::Upload { stream_handle, .. }) => {
                    host.close(stream_handle);
                    self.on_http_finished(
                        host,
                        win,
                        job.kind,
                        Err(HttpFailure::Response("unexpected upload response".into())),
                        cmds,
                    );
                }
                Err(code) => {
                    self.on_http_finished(
                        host,
                        win,
                        job.kind,
                        Err(HttpFailure::Operation("http_start", code)),
                        cmds,
                    );
                }
            },
            HttpPhase::Read => match completed::<ReadResult>(result) {
                Ok(read_res) => {
                    let bytes = match host.take_blob(read_res.blob) {
                        Ok(b) => b,
                        Err(code) => {
                            if let Some(h) = job.handle.take() {
                                host.close(h);
                            }
                            self.on_http_finished(
                                host,
                                win,
                                job.kind,
                                Err(HttpFailure::Operation("take_blob", code)),
                                cmds,
                            );
                            return;
                        }
                    };
                    if job.body.len().saturating_add(bytes.len()) > job.max_body_bytes {
                        if let Some(h) = job.handle.take() {
                            host.close(h);
                        }
                        self.on_http_finished(
                            host,
                            win,
                            job.kind,
                            Err(HttpFailure::Response("response body exceeds limit".into())),
                            cmds,
                        );
                        return;
                    }
                    job.body.extend_from_slice(&bytes);

                    if read_res.eof || bytes.is_empty() {
                        if let Some(h) = job.handle.take() {
                            host.close(h);
                        }
                        let body = if job.binary_raw {
                            Ok(job.body)
                        } else {
                            maybe_decompress_body(&job.headers, &job.body)
                        };
                        match body {
                            Ok(decoded) => {
                                self.on_http_finished(
                                    host,
                                    win,
                                    job.kind,
                                    Ok(HttpDone {
                                        status: job.status,
                                        headers: job.headers,
                                        body: decoded,
                                    }),
                                    cmds,
                                );
                            }
                            Err(err) => {
                                self.on_http_finished(
                                    host,
                                    win,
                                    job.kind,
                                    Err(HttpFailure::Response(err)),
                                    cmds,
                                );
                            }
                        }
                    } else if let Some(handle) = job.handle {
                        match ops::http_read(host, handle, CONTROL_HTTP_READ_CHUNK) {
                            Ok(next_op) => {
                                self.in_flight_http.insert(next_op, job);
                            }
                            Err(code) => {
                                host.close(handle);
                                self.on_http_finished(
                                    host,
                                    win,
                                    job.kind,
                                    Err(HttpFailure::Operation("http_read", code)),
                                    cmds,
                                );
                            }
                        }
                    }
                }
                Err(code) => {
                    if let Some(h) = job.handle.take() {
                        host.close(h);
                    }
                    self.on_http_finished(
                        host,
                        win,
                        job.kind,
                        Err(HttpFailure::Operation("http_read", code)),
                        cmds,
                    );
                }
            },
        }
    }

    fn on_http_finished<H: Host>(
        &mut self,
        host: &mut H,
        win: &mut WindowCtx,
        kind: HttpJobKind,
        outcome: Result<HttpDone, HttpFailure>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let diagnostic = |e: HttpFailure| e.to_string();
        match kind {
            HttpJobKind::DeviceRegister {
                cdid,
                profile,
                host_idx,
            } => {
                let now = self.now_ms(host);
                let parsed = outcome.map_err(diagnostic).and_then(|done| {
                    let set_cookies: Vec<String> = done
                        .headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                        .map(|(_, v)| v.clone())
                        .collect();
                    parse_device_register_response(&done.body, &set_cookies, &cdid, profile.id, now)
                });
                match parsed {
                    Ok(dev) => {
                        self.device_reg_in_flight = false;
                        self.persisted.device = Some(dev.clone());
                        self.device_reg_cooldown_until_ms = 0;
                        self.save_state(host, false);
                        let queued = std::mem::take(&mut self.pending_after_device);
                        for work in queued {
                            self.execute_device_work(host, &dev, work, cmds);
                        }
                        self.pump_cloud_queue(host, cmds);
                    }
                    Err(err) => {
                        if host_idx + 1 < DEVICE_REGISTER_HOSTS.len() {
                            self.start_device_register_attempt(host, profile, host_idx + 1, cmds);
                        } else {
                            self.device_reg_in_flight = false;
                            log_warn(cmds, format!("hongguo device_register: {err}"));
                            self.device_reg_cooldown_until_ms =
                                now.saturating_add(DEVICE_COOLDOWN_MS);
                            let queued = std::mem::take(&mut self.pending_after_device);
                            for work in queued {
                                self.fallback_device_work_on_unavailable(host, work, cmds);
                            }
                            self.pump_cloud_queue(host, cmds);
                        }
                    }
                }
            }
            HttpJobKind::WebHome { source_request_id } => {
                self.view.loading_label = None;
                let parsed = outcome.map_err(diagnostic).and_then(|done| {
                    let html = std::str::from_utf8(&done.body)
                        .map_err(|_| "home HTML is not valid UTF-8".to_string())?;
                    parse_web_home_html(html)
                });
                match parsed {
                    Ok(sections) => {
                        self.view.error_banner = None;
                        self.view.home_sections = sections;
                        self.view.home_section_idx = 0;
                        if let Some(rid) = source_request_id {
                            self.list_home(rid, cmds);
                        }
                    }
                    Err(err) => {
                        log_warn(cmds, format!("hongguo home: {err}"));
                        if let Some(rid) = source_request_id {
                            cmds.push(source_error(rid, "红果首页没有加载出来，请稍后重试"));
                        } else {
                            self.view.error_banner =
                                Some("推荐没有加载出来，请检查网络后重试".into());
                        }
                    }
                }
                self.push_ui_refresh(cmds);
            }
            HttpJobKind::AppRank {
                chart,
                cursor,
                target,
            } => {
                let parsed = outcome
                    .map_err(diagnostic)
                    .and_then(|done| parse_app_rank_response(&done.body, chart))
                    .and_then(|res| {
                        if res.items.is_empty() {
                            Err("empty App rank".into())
                        } else {
                            Ok(res)
                        }
                    });
                match parsed {
                    Ok(feed) => {
                        self.deliver_rank_feed(chart, cursor.listed_before(), feed, target, cmds)
                    }
                    Err(_) => {
                        self.start_web_rank(host, chart, &cursor, target);
                    }
                }
            }
            HttpJobKind::WebRank {
                chart,
                listed,
                target,
            } => {
                let parsed = outcome.map_err(diagnostic).and_then(|done| {
                    let html = std::str::from_utf8(&done.body)
                        .map_err(|_| "rank HTML is not valid UTF-8".to_string())?;
                    parse_web_rank_html(html, chart)
                });
                match parsed {
                    Ok(feed) => self.deliver_rank_feed(chart, listed, feed, target, cmds),
                    Err(err) => {
                        log_warn(cmds, format!("hongguo rank: {err}"));
                        self.deliver_feed_error(target, "榜单没有加载出来，请稍后重试", cmds)
                    }
                }
            }
            HttpJobKind::AppCategory {
                category,
                theme_id,
                cursor,
                target,
            } => {
                let parsed = outcome
                    .map_err(diagnostic)
                    .and_then(|done| parse_app_category_response(&done.body))
                    .and_then(|res| {
                        if res.items.is_empty() {
                            Err("empty App category".into())
                        } else {
                            Ok(res)
                        }
                    });
                match parsed {
                    Ok(feed) => self.deliver_category_feed(
                        category,
                        theme_id.as_deref(),
                        feed,
                        target,
                        cmds,
                    ),
                    Err(_) => {
                        self.start_web_category(host, category, cursor.page.max(1), target);
                    }
                }
            }
            HttpJobKind::WebCategory {
                category, target, ..
            } => {
                let parsed = outcome.map_err(diagnostic).and_then(|done| {
                    let html = std::str::from_utf8(&done.body)
                        .map_err(|_| "category HTML is not valid UTF-8".to_string())?;
                    parse_web_category_html(html)
                });
                match parsed {
                    Ok(feed) => self.deliver_category_feed(category, None, feed, target, cmds),
                    Err(err) => {
                        log_warn(cmds, format!("hongguo category: {err}"));
                        self.deliver_feed_error(target, "分类没有加载出来，请稍后重试", cmds)
                    }
                }
            }
            HttpJobKind::AppSearch { query, target, .. } => {
                let parsed = outcome
                    .map_err(diagnostic)
                    .and_then(|done| parse_app_search_response(&done.body, &query));
                match parsed {
                    Ok(feed) => self.deliver_search_feed(&query, feed, target, cmds),
                    Err(err) => {
                        log_warn(cmds, format!("hongguo search: {err}"));
                        self.deliver_feed_error(
                            target,
                            "搜索没有完成，请稍后重试或换个关键词",
                            cmds,
                        )
                    }
                }
            }
            HttpJobKind::DetailForBrowse {
                request_id,
                series_id,
                offset,
                host_idx,
                risk_empty_streak,
                device_rotated,
            } => {
                let risk_empty = is_risk_or_empty_outcome(&outcome);
                let parsed = outcome
                    .map_err(diagnostic)
                    .and_then(|done| parse_detail_preload_response(&done.body, &series_id));
                match parsed {
                    Ok(detail) => {
                        self.cache_detail(detail.clone());
                        match build_drama_episodes_page(&detail, &self.persisted, offset) {
                            Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                                request_id,
                                page: Box::new(p),
                            }),
                            Err(_) => cmds.push(source_error(request_id, "构建选集页面失败")),
                        }
                    }
                    Err(err) => {
                        let next_streak = if risk_empty {
                            risk_empty_streak.saturating_add(1)
                        } else {
                            0
                        };
                        let should_rotate = !device_rotated
                            && ((next_streak >= 2)
                                || (host_idx + 1 >= DETAIL_ROUTE_COUNT && risk_empty));
                        if should_rotate
                            && self.maybe_rotate_device_for_work(
                                host,
                                DeviceWork::DetailForBrowse {
                                    request_id,
                                    series_id: series_id.clone(),
                                    offset,
                                    device_rotated: true,
                                },
                                cmds,
                            )
                        {
                            return;
                        }
                        if host_idx + 1 < DETAIL_ROUTE_COUNT
                            && let Some(dev) = self.persisted.device.clone()
                        {
                            self.start_detail_for_browse(
                                host,
                                &dev,
                                request_id,
                                series_id,
                                offset,
                                host_idx + 1,
                                next_streak,
                                device_rotated,
                                cmds,
                            );
                        } else {
                            log_warn(cmds, format!("hongguo detail: {err}"));
                            cmds.push(source_error(request_id, DETAIL_FAILED_MESSAGE));
                        }
                    }
                }
            }
            HttpJobKind::ResolveDetail(mut pipeline) => {
                let risk_empty = is_risk_or_empty_outcome(&outcome);
                let parsed = outcome.map_err(diagnostic).and_then(|done| {
                    parse_detail_preload_response(&done.body, &pipeline.series_id)
                });
                match parsed {
                    Ok(detail) => {
                        self.cache_detail(detail.clone());
                        pipeline.detail = Some(detail);
                        pipeline.risk_empty_streak = 0;
                        if let Some(dev) = self.persisted.device.clone() {
                            self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                        } else {
                            cmds.push(source_error(pipeline.request_id, "缺少匿名设备会话"));
                        }
                    }
                    Err(_) => {
                        pipeline.risk_empty_streak = if risk_empty {
                            pipeline.risk_empty_streak.saturating_add(1)
                        } else {
                            0
                        };
                        pipeline.detail_host_idx += 1;
                        let should_rotate = !pipeline.device_rotated
                            && ((pipeline.risk_empty_streak >= 2)
                                || (pipeline.detail_host_idx >= DETAIL_ROUTE_COUNT && risk_empty));
                        if should_rotate {
                            let mut retry = take_pipeline_for_retry(&mut pipeline);
                            retry.detail_host_idx = 0;
                            retry.risk_empty_streak = 0;
                            retry.device_rotated = true;
                            if self.maybe_rotate_device_for_work(
                                host,
                                DeviceWork::Resolve(retry),
                                cmds,
                            ) {
                                return;
                            }
                        }
                        if let Some(dev) = self.persisted.device.clone() {
                            self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                        } else {
                            cmds.push(source_error(pipeline.request_id, "拉取剧集详情失败"));
                        }
                    }
                }
            }
            HttpJobKind::PreloadEpisodes {
                window,
                series_id,
                batch,
            } => {
                // Control HTTP survives a media change. The link cache is keyed
                // by episode, so a reply during the gap between two opens is
                // useful even though there is no active video to notify yet.
                let Some(np) = self.view.now_playing.as_ref() else {
                    return;
                };
                if self.active_window != Some(window)
                    || np.series_id != series_id
                    || (np.opened && win.opened_vid.as_ref().is_some_and(|vid| vid != &np.vid))
                {
                    return;
                }
                let publish = np.opened
                    && win.current_media.is_some()
                    && win.opened_vid.as_ref() == Some(&np.vid);
                let (Ok(done), Some(first)) = (outcome, batch.first()) else {
                    return;
                };
                let Ok((primary, extras)) =
                    parse_player_v5_batch_response(&done.body, first, &batch)
                else {
                    return;
                };
                let now = self.now_ms(host);
                let before = self
                    .playing_detail()
                    .filter(|_| publish)
                    .map(|detail| self.episode_preloads(detail, now));
                let mut added = 0;
                for (vid, model) in std::iter::once((first.clone(), primary)).chain(extras) {
                    if self.get_cached_play_model(&vid, now).is_none() {
                        self.cache_play_model(vid, model, now);
                        added += 1;
                    }
                }
                cmds.push(HostCommand::Log {
                    level: LogLevel::Debug,
                    message: format!("episode batch cached count={added}"),
                });
                if let (Some(before), Some(detail)) = (before, self.playing_detail()) {
                    let ready = self.episode_preloads(detail, now);
                    if ready != before {
                        cmds.push(playback::preload_swipes(ready));
                    }
                }
            }
            HttpJobKind::ResolveVideoTab(mut pipeline) => {
                let vid = pipeline
                    .episode
                    .as_ref()
                    .map(|e| e.vid.clone())
                    .unwrap_or_default();
                let in_video_tab = pipeline.in_video_tab;
                let current_host = if in_video_tab {
                    pipeline.playback_hosts.get(pipeline.video_tab_idx).cloned()
                } else {
                    pipeline.playback_hosts.get(pipeline.player_v5_idx).cloned()
                };
                let risk_empty = is_risk_or_empty_outcome(&outcome);
                let parsed: Result<(ResolvedPlayModel, Vec<(String, ResolvedPlayModel)>), String> =
                    outcome.map_err(diagnostic).and_then(|done| {
                        if in_video_tab {
                            parse_video_tab_response(&done.body, &vid).map(|m| (m, Vec::new()))
                        } else {
                            parse_player_v5_batch_response(&done.body, &vid, &pipeline.batch_vids)
                        }
                    });

                match parsed {
                    Ok((model, prefetched)) => {
                        let now = self.now_ms(host);
                        pipeline.risk_empty_streak = 0;
                        if pipeline.fallback_api_url.is_none() {
                            pipeline.fallback_api_url = model.fallback_api_url.clone();
                        }
                        for (extra_vid, extra_model) in prefetched {
                            self.cache_play_model(extra_vid, extra_model, now);
                        }
                        match select_best_stream(&model, pipeline.quality) {
                            Ok(selected) => {
                                self.cache_play_model(vid, model, now);
                                if let Some(working_host) = current_host {
                                    if let Some(dev) = self.persisted.device.as_mut() {
                                        dev.sticky_video_tab_host = Some(working_host);
                                        dev.sticky_host_until_ms =
                                            now.saturating_add(STICKY_HOST_TTL_MS);
                                    }
                                    self.save_state(host, false);
                                }
                                pipeline.selected = Some(selected);
                                pipeline.from_play_cache = false;
                                if let Some(dev) = self.persisted.device.clone() {
                                    self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                                }
                            }
                            Err(_) => {
                                // A well-formed answer without a playable codec will not improve
                                // on another host of the same route: advance to the next route.
                                if in_video_tab {
                                    pipeline.video_tab_idx = VIDEO_TAB_FALLBACK_HOST_LIMIT;
                                } else {
                                    pipeline.player_v5_idx = pipeline.playback_hosts.len();
                                }
                                if let Some(dev) = self.persisted.device.clone() {
                                    self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                                }
                            }
                        }
                    }
                    Err(_) => {
                        pipeline.risk_empty_streak = if risk_empty {
                            pipeline.risk_empty_streak.saturating_add(1)
                        } else {
                            0
                        };
                        if in_video_tab {
                            pipeline.video_tab_idx += 1;
                        } else {
                            pipeline.player_v5_idx += 1;
                            // Two consecutive empty/risk answers on primary `player/v1` switch
                            // straight to the secondary `video_tab` route before rotating device.
                            if pipeline.risk_empty_streak >= 2 {
                                pipeline.player_v5_idx = pipeline.playback_hosts.len();
                            }
                        }
                        let exhausted_both = pipeline.player_v5_idx
                            >= pipeline.playback_hosts.len()
                            && pipeline.video_tab_idx >= VIDEO_TAB_FALLBACK_HOST_LIMIT;
                        let should_rotate =
                            !pipeline.device_rotated && exhausted_both && risk_empty;
                        if should_rotate {
                            let mut retry = take_pipeline_for_retry(&mut pipeline);
                            retry.playback_hosts.clear();
                            retry.player_v5_idx = 0;
                            retry.video_tab_idx = 0;
                            retry.in_video_tab = false;
                            retry.batch_vids.clear();
                            retry.risk_empty_streak = 0;
                            retry.device_rotated = true;
                            if self.maybe_rotate_device_for_work(
                                host,
                                DeviceWork::Resolve(retry),
                                cmds,
                            ) {
                                return;
                            }
                        }
                        if let Some(dev) = self.persisted.device.clone() {
                            self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                        }
                    }
                }
            }
            HttpJobKind::ResolveFallbackPlay(mut pipeline) => {
                let parsed = outcome
                    .map_err(diagnostic)
                    .and_then(|done| parse_fallback_play_response(&done.body))
                    .and_then(|model| select_best_stream(&model, pipeline.quality));
                match parsed {
                    Ok(selected) => {
                        pipeline.selected = Some(selected);
                        if let Some(dev) = self.persisted.device.clone() {
                            self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                        }
                    }
                    Err(err) => {
                        // Some episodes are published only in ByteDance's bytevc2 codec, which
                        // the resolver skips; say so in plain words instead of the parser's.
                        let message = if err.contains("bytevc2") {
                            "这一集只有暂不支持的 bytevc2 编码，可以先看其他集".to_string()
                        } else {
                            format!("解析备用播放地址失败：{err}")
                        };
                        cmds.push(source_error(pipeline.request_id, message));
                    }
                }
            }
            HttpJobKind::PreviewHeader { preload_id, url } => {
                if win.current_media.is_some()
                    && let Ok(header) = outcome
                    && let Some(command) = self.predecode_episode(host, preload_id, &url, header)
                {
                    cmds.push(command);
                }
            }
            HttpJobKind::ResolveMp4Probe(mut pipeline) => {
                self.handle_mp4_probe_completion(
                    host,
                    &mut pipeline,
                    outcome.map_err(diagnostic),
                    cmds,
                );
            }
            HttpJobKind::Danmaku {
                series_id,
                vid,
                duration_secs,
                page_idx,
                mut accumulated,
            } => {
                let mut should_commit = false;
                if let Ok(done) = outcome
                    && let Ok(page) = parse_danmaku_response(&done.body)
                {
                    accumulated.extend(page.items);
                    if page.has_more
                        && page_idx < 1
                        && accumulated.len() < 160
                        && let Some(dev) = self.persisted.device.clone()
                    {
                        self.start_danmaku_page(
                            host,
                            &dev,
                            series_id,
                            vid,
                            duration_secs,
                            page.next_offset_ms,
                            page_idx + 1,
                            accumulated,
                        );
                        return;
                    }
                    should_commit = true;
                } else if !accumulated.is_empty() {
                    // Preserve cues collected on earlier page(s) when a follow-up page fails.
                    should_commit = true;
                }

                if should_commit {
                    let activity = iris_plugin_sdk::source::audience_activity(
                        duration_secs,
                        accumulated
                            .iter()
                            .map(|d| (d.offset_ms, d.likes, d.text.as_str())),
                    );
                    let cues = build_danmaku_cues(&accumulated, duration_secs);
                    let count = cues.len();
                    self.danmaku_cache = Some(EpisodeDanmakuCache {
                        activity,
                        vid: vid.clone(),
                        cues,
                    });
                    if self
                        .view
                        .now_playing
                        .as_ref()
                        .is_some_and(|np| np.vid == vid)
                    {
                        self.view.danmaku_count = count;
                        self.emit_activity(win, cmds);
                        self.maybe_emit_danmaku_overlay(host, win, cmds);
                        self.push_ui_refresh(cmds);
                    }
                }
            }
            kind @ (HttpJobKind::LoginQr { .. }
            | HttpJobKind::LoginPoll { .. }
            | HttpJobKind::LoginHop { .. }
            | HttpJobKind::AccountInfo { .. }) => {
                self.on_login_http(host, kind, outcome.map_err(diagnostic), cmds);
            }
            // Best effort; the local logout already happened.
            HttpJobKind::Logout => {}
            HttpJobKind::Cloud { call, round } => {
                self.on_cloud_finished(host, call, round, outcome, cmds);
            }
            HttpJobKind::SeasonSearch { album_id } => {
                self.on_season_search_finished(host, &album_id, outcome.map_err(diagnostic), cmds);
            }
            HttpJobKind::SeasonMetaVerify { album_id } => {
                self.on_season_meta_verify_finished(&album_id, outcome.map_err(diagnostic), cmds);
            }
        }
    }

    fn handle_mp4_probe_completion<H: Host>(
        &mut self,
        host: &mut H,
        pipeline: &mut ResolvePipeline,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let done = match outcome {
            Ok(done) => done,
            Err(_) => {
                // Fail over to next CDN fallback URL and restart probe cleanly.
                pipeline.probe_url_idx += 1;
                pipeline.probe = None;
                pipeline.probe_step_count = 0;
                pipeline.probe_range_start = 0;
                pipeline.probe_range_end = INITIAL_MP4_PROBE_END;
                let cloned = take_pipeline_for_retry(pipeline);
                self.start_mp4_probe_range(host, cloned, cmds);
                return;
            }
        };

        if pipeline.probe.is_none() {
            let total_size = parse_total_size_from_headers(done.status, &done.headers, &done.body);
            let Some(total) = total_size.filter(|&n| n >= 16) else {
                pipeline.probe_url_idx += 1;
                pipeline.probe_range_start = 0;
                pipeline.probe_range_end = INITIAL_MP4_PROBE_END;
                let cloned = take_pipeline_for_retry(pipeline);
                self.start_mp4_probe_range(host, cloned, cmds);
                return;
            };
            // Pass the actual initial probe to the playback store, including
            // on cache misses. A CDN retry starts with its own probe.
            pipeline.warm_prefix = done.body.clone();
            pipeline.probe = Some(MoovProbe::new(total));
        }

        let probe_offset = pipeline.probe_range_start;
        let step_result = pipeline
            .probe
            .as_mut()
            .expect("probe initialized")
            .feed_chunk(probe_offset, &done.body);

        match step_result {
            Ok(ProbeStep::NeedRange {
                start,
                end_inclusive,
            }) => {
                pipeline.probe_step_count += 1;
                if pipeline.probe_step_count > MAX_MP4_PROBE_STEPS {
                    cmds.push(source_error(
                        pipeline.request_id,
                        "MP4 头部结构探测步数超限",
                    ));
                    return;
                }
                pipeline.probe_range_start = start;
                pipeline.probe_range_end = end_inclusive;
                let next_box = take_pipeline_for_retry(pipeline);
                self.start_mp4_probe_range(host, next_box, cmds);
            }
            Ok(ProbeStep::Ready {
                boxes,
                moov_box,
                moov_bytes,
                ftyp_bytes,
            }) => {
                let total_remote_size = boxes
                    .iter()
                    .filter_map(|b| b.offset.checked_add(b.size))
                    .max()
                    .unwrap_or(done.body.len() as u64);
                let plan = match build_streaming_plan(
                    total_remote_size,
                    &boxes,
                    &moov_bytes,
                    ftyp_bytes.as_ref().map(|(o, b)| (*o, b.as_slice())),
                ) {
                    Ok(plan) => plan,
                    Err(err) => {
                        cmds.push(source_error(
                            pipeline.request_id,
                            format!("MP4 解密布局构建失败：{err}"),
                        ));
                        return;
                    }
                };

                let (Some(detail), Some(ep), Some(selected)) = (
                    pipeline.detail.as_ref(),
                    pipeline.episode.as_ref(),
                    pipeline.selected.as_ref(),
                ) else {
                    cmds.push(source_error(pipeline.request_id, "播放上下文不完整"));
                    return;
                };

                // Hand the stream role the CDN URL the probe just proved working first; the
                // primary may have failed (403/timeout) and would cost another round trip.
                let reordered;
                let selected = match pipeline.probe_urls.get(pipeline.probe_url_idx) {
                    Some(working) if pipeline.probe_url_idx > 0 => {
                        reordered = prefer_working_url(selected, working);
                        &reordered
                    }
                    _ => selected,
                };
                let now = self.now_ms(host);
                let mut media = match build_resolved_media(
                    host,
                    detail,
                    ep,
                    selected,
                    &plan,
                    LazyFallbackInfo {
                        prefix: &pipeline.warm_prefix,
                        total_remote_size,
                        boxes: &boxes,
                        moov_box: &moov_box,
                        inline_ftyp: ftyp_bytes.as_ref().map(|(o, b)| (*o, b.as_slice())),
                    },
                    pipeline.quality,
                    now,
                ) {
                    Ok(m) => m,
                    Err(code) => {
                        cmds.push(source_error(
                            pipeline.request_id,
                            format!("构造播放流失败 ({code:?})"),
                        ));
                        return;
                    }
                };

                if pipeline.start_secs > 0.0 {
                    media.start_position_secs = Some(pipeline.start_secs);
                }

                let ep_num = ep.index.max(1);
                let duration_secs = if selected.duration_secs > 0.0 {
                    selected.duration_secs
                } else {
                    ep.duration_secs
                };

                // Keep how far the outgoing episode got before it is replaced.
                self.save_progress(host, cmds);
                self.view.now_playing = Some(NowPlayingState {
                    series_id: detail.series_id.clone(),
                    drama_title: detail.title.clone(),
                    vid: ep.vid.clone(),
                    episode_index: ep_num,
                    episode_count: detail.total_episodes(),
                    vertical: selected.vertical,
                    width: selected.width,
                    height: selected.height,
                    definition: selected.definition.clone(),
                    codec: selected.codec.clone(),
                    duration_secs,
                    paused: false,
                    position_secs: pipeline.start_secs,
                    is_multi_season: detail.is_multi_season,
                    season_index: detail.season_index,
                    album_id: detail.album_id.clone(),
                    ..NowPlayingState::default()
                });
                self.view.season_ended_next = None;
                // The sidebar's episode grid reads the playing catalog from the cache.
                self.cache_detail(detail.clone());
                if let Some(pos) = detail.episodes.iter().position(|e| e.vid == ep.vid) {
                    self.view.episode_chunk = pos / EPISODE_CHUNK_SIZE;
                }
                self.view.danmaku_count = 0;
                self.danmaku_cache = None;

                self.persisted.record_watch(HistoryEntry {
                    series_id: detail.series_id.clone(),
                    title: detail.title.clone(),
                    cover: detail.cover.clone(),
                    vertical: selected.vertical,
                    episode_count: detail.total_episodes(),
                    last_vid: ep.vid.clone(),
                    last_episode_index: ep_num,
                    watched_indices: vec![ep_num],
                    updated_at_ms: now,
                    last_position_ms: (pipeline.start_secs * 1000.0) as u64,
                    is_multi_season: detail.is_multi_season,
                    season_index: detail.season_index,
                    album_id: detail.album_id.clone(),
                });

                cmds.push(HostCommand::ResolveStream {
                    request_id: pipeline.request_id,
                    media: Box::new(media),
                });

                // Inform user via OSD if video orientation differs from active Hongguo preset.
                if let Some(active_preset) = self
                    .view
                    .active_preset
                    .as_deref()
                    .and_then(normalize_preset_id)
                {
                    match (active_preset, selected.vertical) {
                        (PRESET_PORTRAIT | PRESET_IMMERSE, false) => {
                            cmds.push(playback::show_osd(
                                "当前为横屏剧 16:9，按 V 或点侧栏可切横屏模式",
                            ));
                        }
                        (PRESET_LANDSCAPE, true) => {
                            cmds.push(playback::show_osd(
                                "当前为竖屏剧 9:16，按 V 或点侧栏可切竖屏模式",
                            ));
                        }
                        _ => {}
                    }
                }

                // Do NOT submit background HTTP (danmaku) or StateWrite tasks here:
                // handle_mp4_probe_completion runs inside SourceResolve's request_cancel scope,
                // which drops immediately once ResolveStream hands off to playback. Both watch
                // history persistence and deduplicated auto-danmaku run in window-scoped
                // MediaOpened / OverlayWindowChanged instead.

                self.push_ui_refresh(cmds);
            }
            Err(err) => {
                cmds.push(source_error(
                    pipeline.request_id,
                    format!("MP4 盒子解析失败：{err}"),
                ));
            }
        }
    }

    // -----------------------------------------------------------------------
    // Feed delivery & UI refresh helpers
    // -----------------------------------------------------------------------

    fn deliver_rank_feed(
        &mut self,
        chart: ChartSlug,
        listed: Option<u32>,
        mut feed: FeedPageResult,
        target: FeedTarget,
        cmds: &mut Vec<HostCommand>,
    ) {
        match target {
            FeedTarget::Sidebar { append } => {
                self.view.loading_label = None;
                self.view.error_banner = None;
                if append {
                    extend_unique_dramas(&mut self.view.rank_items, feed.items);
                } else {
                    self.view.rank_items = feed.items;
                }
                self.view.rank_cursor = feed.next_cursor;
                self.push_ui_refresh(cmds);
            }
            FeedTarget::SourceBrowse { request_id } => {
                feed.next_cursor.listed = listed.map(|n| n.saturating_add(feed.items.len() as u32));
                self.list_feed(request_id, ListingKey::Chart(chart), listed, feed, cmds);
            }
        }
    }

    fn deliver_category_feed(
        &mut self,
        category: CategorySlug,
        selected_theme: Option<&str>,
        feed: FeedPageResult,
        target: FeedTarget,
        cmds: &mut Vec<HostCommand>,
    ) {
        match target {
            FeedTarget::Sidebar { append } => {
                self.view.loading_label = None;
                self.view.error_banner = None;
                if !feed.themes.is_empty() {
                    self.view.category_themes = feed.themes;
                }
                if append {
                    extend_unique_dramas(&mut self.view.category_items, feed.items);
                } else {
                    self.view.category_items = feed.items;
                }
                self.view.category_cursor = feed.next_cursor;
                self.push_ui_refresh(cmds);
            }
            FeedTarget::SourceBrowse { request_id } => {
                let key = ListingKey::Category(category, selected_theme.map(str::to_string));
                self.list_feed(request_id, key, None, feed, cmds);
            }
        }
    }

    fn deliver_search_feed(
        &mut self,
        query: &str,
        feed: FeedPageResult,
        target: FeedTarget,
        cmds: &mut Vec<HostCommand>,
    ) {
        match target {
            FeedTarget::Sidebar { append } => {
                self.view.loading_label = None;
                self.view.error_banner = None;
                if append {
                    extend_unique_dramas(&mut self.view.search_items, feed.items);
                } else {
                    self.view.search_items = feed.items;
                }
                self.view.search_cursor = feed.next_cursor;
                self.push_ui_refresh(cmds);
            }
            FeedTarget::SourceBrowse { request_id } => {
                let key = ListingKey::Search(query.to_string());
                self.list_feed(request_id, key, None, feed, cmds);
            }
        }
    }

    fn deliver_feed_error(
        &mut self,
        target: FeedTarget,
        message: &str,
        cmds: &mut Vec<HostCommand>,
    ) {
        match target {
            FeedTarget::Sidebar { .. } => {
                self.view.loading_label = None;
                self.view.error_banner = Some(message.to_string());
                self.push_ui_refresh(cmds);
            }
            FeedTarget::SourceBrowse { request_id } => {
                cmds.push(source_error(request_id, message));
            }
        }
    }

    fn list_home(&mut self, request_id: Id, cmds: &mut Vec<HostCommand>) {
        let feed = FeedPageResult {
            items: flatten_home_sections(&self.view.home_sections),
            themes: Vec::new(),
            next_cursor: FeedCursor::default(),
        };
        self.list_feed(request_id, ListingKey::Home, None, feed, cmds);
    }

    /// Adds a downloaded page to the list on screen, or starts a new list, and answers with it.
    /// `listed` is how many dramas of a chart come before this page.
    fn list_feed(
        &mut self,
        request_id: Id,
        key: ListingKey,
        listed: Option<u32>,
        feed: FeedPageResult,
        cmds: &mut Vec<HostCommand>,
    ) {
        let rows = (1u32..).zip(feed.items).map(|(place, drama)| ListedDrama {
            rank: listed.map(|n| n.saturating_add(place)),
            drama,
        });
        let cursor = self
            .browse_sources
            .get(&request_id)
            .and_then(|origin| origin.cursor.as_ref());
        let from = match (&mut self.listing, cursor) {
            (Some(list), Some(cursor)) if list.key == key && list.next == *cursor => {
                let from = list.rows.len();
                list.rows.extend(rows);
                list.next = feed.next_cursor;
                from
            }
            _ => {
                self.listing = Some(Listing {
                    key,
                    rows: rows.collect(),
                    themes: feed.themes,
                    next: feed.next_cursor,
                    from_start: cursor.is_none(),
                });
                0
            }
        };
        self.emit_listing(request_id, from, false, cmds);
    }

    fn has_listing(&self, key: &ListingKey) -> bool {
        self.listing
            .as_ref()
            .is_some_and(|list| list.from_start && list.key == *key)
    }

    /// Answers with the loaded rows starting at `from`; `whole` replaces the list on screen.
    fn emit_listing(&self, request_id: Id, from: usize, whole: bool, cmds: &mut Vec<HostCommand>) {
        let Some(list) = &self.listing else {
            cmds.push(source_error(request_id, "列表已过期，请刷新"));
            return;
        };
        let (title, filters) = match &list.key {
            ListingKey::Home => ("推荐".to_string(), Vec::new()),
            ListingKey::Chart(chart) => {
                (chart.label().to_string(), vec![build_chart_filter(*chart)])
            }
            ListingKey::Category(channel, theme) => {
                let mut filters = vec![build_channel_filter(*channel)];
                filters.extend(build_theme_filter(*channel, &list.themes, theme.as_deref()));
                (channel.label().to_string(), filters)
            }
            ListingKey::Search(query) => (format!("搜索：{query}"), Vec::new()),
        };
        push_source_page(
            request_id,
            build_drama_list_page(
                &title,
                &list.rows,
                from,
                Some(&list.next),
                &filters,
                &self.persisted,
                whole,
            ),
            "构建列表页面失败",
            cmds,
        );
    }

    fn has_danmaku_fetch_in_flight(&self, vid: &str) -> bool {
        self.in_flight_http
            .values()
            .any(|j| matches!(&j.kind, HttpJobKind::Danmaku { vid: job_vid, .. } if job_vid == vid))
            || self
                .pending_after_device
                .iter()
                .any(|w| matches!(w, DeviceWork::Danmaku { vid: w_vid, .. } if w_vid == vid))
    }

    fn ensure_danmaku_for_now_playing<H: Host>(
        &mut self,
        host: &mut H,
        win: &WindowCtx,
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(np) = self.view.now_playing.clone() else {
            return;
        };
        if self.danmaku_cache.as_ref().is_some_and(|c| c.vid == np.vid) {
            if win.overlay_window.is_none() {
                self.emit_activity(win, cmds);
            }
            self.maybe_emit_danmaku_overlay(host, win, cmds);
            return;
        }
        if self.has_danmaku_fetch_in_flight(&np.vid) {
            return;
        }
        self.ensure_device_or_run(
            host,
            DeviceWork::Danmaku {
                series_id: np.series_id,
                vid: np.vid,
                duration_secs: np.duration_secs,
            },
            cmds,
        );
    }

    fn emit_activity(&self, win: &WindowCtx, cmds: &mut Vec<HostCommand>) {
        if let Some((media, generation)) = win.overlay_target()
            && let Some(cache) = &self.danmaku_cache
            && !cache.activity.is_empty()
            && self
                .view
                .now_playing
                .as_ref()
                .is_some_and(|np| np.vid == cache.vid)
        {
            cmds.push(HostCommand::SetTimelineMeta {
                media,
                generation,
                chapters: vec![],
                heat: vec![],
                skip: vec![],
                activity: cache.activity.clone(),
            });
        }
    }

    fn maybe_emit_danmaku_overlay<H: Host>(
        &self,
        host: &mut H,
        win: &WindowCtx,
        cmds: &mut Vec<HostCommand>,
    ) {
        if !self.persisted.settings.danmaku_enabled {
            return;
        }
        let (Some((media, generation)), Some(window)) =
            (win.overlay_target(), win.overlay_window.as_ref())
        else {
            return;
        };
        let Some(np) = self.view.now_playing.as_ref() else {
            return;
        };
        let Some(cache) = self.danmaku_cache.as_ref().filter(|c| c.vid == np.vid) else {
            return;
        };
        let sliced = slice_danmaku_cues_for_window(&cache.cues, window.start_ms.0, window.end_ms.0);
        let Ok(json) = serde_json::to_vec(&sliced) else {
            return;
        };
        if let Ok(blob) = host.scoped_blob(&json) {
            let cues_id = blob.transfer();
            cmds.push(HostCommand::SetTimedOverlay {
                media,
                generation,
                track: DANMAKU_TRACK_ID.to_string(),
                window_revision: window.revision,
                cues: cues_id,
            });
        }
    }

    /// Re-sends the sidebar, badges, toolbar and the open modal. The host ignores a modal whose
    /// content did not change, and keeps what the user typed or toggled in one that did.
    fn push_ui_refresh(&self, cmds: &mut Vec<HostCommand>) {
        cmds.push(HostCommand::SetSidebar {
            panel: Some(Box::new(build_sidebar(
                &self.persisted,
                &self.view,
                self.playing_detail(),
            ))),
        });
        cmds.push(set_statuses(build_statuses(&self.persisted, &self.view)));
        cmds.push(set_toolbar(build_toolbar(&self.persisted, &self.view)));
        let modal = match self.modal {
            ModalKind::Login => self.view.login.as_ref().map(build_login_modal),
            ModalKind::Settings => Some(build_settings_modal(&self.persisted, &self.view)),
            ModalKind::None => None,
        };
        if let Some(modal) = modal
            && self.in_window_turn
        {
            cmds.push(HostCommand::OpenModal {
                modal: Box::new(modal),
            });
        }
    }

    // -----------------------------------------------------------------------
    // Multi-Season Discovery & Linking
    // -----------------------------------------------------------------------

    fn record_season_ref(&mut self, album_id: &str, incoming: SeasonRef) {
        if album_id.is_empty() || incoming.series_id.is_empty() {
            return;
        }
        if self.album_seasons.len() >= MAX_ALBUM_SEASONS_CACHE
            && !self.album_seasons.contains_key(album_id)
            && let Some(first_key) = self.album_seasons.keys().next().cloned()
        {
            self.album_seasons.remove(&first_key);
        }
        let list = self.album_seasons.entry(album_id.to_string()).or_default();
        if let Some(existing) = list.iter_mut().find(|s| s.series_id == incoming.series_id) {
            if !incoming.title.is_empty() {
                existing.title = incoming.title;
            }
            if !incoming.cover.is_empty() {
                existing.cover = incoming.cover;
            }
            if incoming.episode_count > 0 {
                existing.episode_count = incoming.episode_count;
            }
            if incoming.season_index > 0 {
                existing.season_index = incoming.season_index;
            }
            if !incoming.album_id.is_empty() {
                existing.album_id = incoming.album_id;
            }
        } else {
            list.push(incoming);
        }
        list.sort_by(|a, b| {
            let ak = if a.season_index == 0 {
                u32::MAX
            } else {
                a.season_index
            };
            let bk = if b.season_index == 0 {
                u32::MAX
            } else {
                b.season_index
            };
            ak.cmp(&bk).then_with(|| a.series_id.cmp(&b.series_id))
        });
    }

    pub(crate) fn absorb_seasons_from_metas(&mut self, metas: &[SeriesMeta]) {
        for m in metas {
            let Some(album_id) = m.album_id.as_deref().filter(|a| !a.is_empty()) else {
                continue;
            };
            self.record_season_ref(
                album_id,
                SeasonRef {
                    series_id: m.series_id.clone(),
                    title: m.title.clone(),
                    cover: m.cover.clone(),
                    episode_count: m.episode_count,
                    season_index: m.season_index.unwrap_or(0),
                    album_id: album_id.to_string(),
                },
            );
        }
        self.sync_current_seasons_view();
    }

    fn seed_album_seasons_from_local(&mut self, album_id: &str) {
        let mut refs = Vec::new();
        for d in &self.detail_cache {
            if d.album_id.as_deref() == Some(album_id) {
                refs.push(SeasonRef {
                    series_id: d.series_id.clone(),
                    title: d.title.clone(),
                    cover: d.cover.clone(),
                    episode_count: d.total_episodes(),
                    season_index: d.season_index.unwrap_or(0),
                    album_id: album_id.to_string(),
                });
            }
        }
        for f in &self.persisted.favorites {
            if f.album_id.as_deref() == Some(album_id) {
                refs.push(SeasonRef {
                    series_id: f.series_id.clone(),
                    title: f.title.clone(),
                    cover: f.cover.clone(),
                    episode_count: f.episode_count,
                    season_index: f.season_index.unwrap_or(0),
                    album_id: album_id.to_string(),
                });
            }
        }
        for h in &self.persisted.history {
            if h.album_id.as_deref() == Some(album_id) {
                refs.push(SeasonRef {
                    series_id: h.series_id.clone(),
                    title: h.title.clone(),
                    cover: h.cover.clone(),
                    episode_count: h.episode_count,
                    season_index: h.season_index.unwrap_or(0),
                    album_id: album_id.to_string(),
                });
            }
        }
        for r in refs {
            self.record_season_ref(album_id, r);
        }
    }

    fn sync_current_seasons_view(&mut self) {
        let album_id = self
            .view
            .now_playing
            .as_ref()
            .and_then(|np| np.album_id.as_deref())
            .filter(|a| !a.is_empty())
            .map(str::to_string);
        match album_id {
            Some(aid) => {
                self.view.current_seasons =
                    self.album_seasons.get(&aid).cloned().unwrap_or_default();
                self.view.season_discovery_loading = self.album_discovery_in_flight.contains(&aid);
            }
            None => {
                self.view.current_seasons.clear();
                self.view.season_discovery_loading = false;
            }
        }
    }

    fn maybe_discover_seasons_for_detail<H: Host>(
        &mut self,
        host: &mut H,
        detail: &DramaDetail,
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(album_id) = detail.album_id.as_deref().filter(|a| !a.is_empty()) else {
            self.sync_current_seasons_view();
            return;
        };
        self.record_season_ref(
            album_id,
            SeasonRef {
                series_id: detail.series_id.clone(),
                title: detail.title.clone(),
                cover: detail.cover.clone(),
                episode_count: detail.total_episodes(),
                season_index: detail.season_index.unwrap_or(0),
                album_id: album_id.to_string(),
            },
        );
        self.seed_album_seasons_from_local(album_id);
        self.sync_current_seasons_view();

        if (!detail.is_multi_season && detail.season_index.is_none())
            || self.album_discovered.contains(album_id)
            || self.album_discovery_in_flight.contains(album_id)
        {
            return;
        }
        let stem =
            extract_series_stem(&detail.title).unwrap_or_else(|| detail.title.trim().to_string());
        if stem.is_empty() {
            return;
        }
        self.album_discovery_in_flight.insert(album_id.to_string());
        self.sync_current_seasons_view();
        self.ensure_device_or_run(
            host,
            DeviceWork::SeasonSearch {
                album_id: album_id.to_string(),
                query: stem,
            },
            cmds,
        );
    }

    fn on_season_search_finished<H: Host>(
        &mut self,
        host: &mut H,
        album_id: &str,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        let items = outcome
            .and_then(|done| parse_app_search_response(&done.body, ""))
            .map(|feed| feed.items)
            .unwrap_or_default();

        let known_ids: BTreeSet<String> = self
            .album_seasons
            .get(album_id)
            .map(|list| list.iter().map(|s| s.series_id.clone()).collect())
            .unwrap_or_default();

        let mut to_verify = Vec::new();
        let mut seen = BTreeSet::new();
        for item in items {
            if item.series_id.is_empty()
                || known_ids.contains(&item.series_id)
                || !seen.insert(item.series_id.clone())
            {
                continue;
            }
            if let Some(cached) = self.get_cached_detail(&item.series_id) {
                if cached.album_id.as_deref() == Some(album_id) {
                    let episode_count = cached.total_episodes();
                    self.record_season_ref(
                        album_id,
                        SeasonRef {
                            series_id: cached.series_id,
                            title: cached.title,
                            cover: cached.cover,
                            episode_count,
                            season_index: cached.season_index.unwrap_or(0),
                            album_id: album_id.to_string(),
                        },
                    );
                }
                continue;
            }
            to_verify.push(item.series_id);
            if to_verify.len() >= MAX_SEASON_SEARCH_CANDIDATES {
                break;
            }
        }

        if to_verify.is_empty() {
            self.finish_season_verify_if_idle(album_id, cmds);
            return;
        }

        for chunk in to_verify.chunks(META_BATCH) {
            self.ensure_device_or_run(
                host,
                DeviceWork::SeasonMetaVerify {
                    album_id: album_id.to_string(),
                    ids: chunk.to_vec(),
                },
                cmds,
            );
        }
        self.finish_season_verify_if_idle(album_id, cmds);
    }

    fn on_season_meta_verify_finished(
        &mut self,
        album_id: &str,
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        if let Ok(done) = outcome
            && let Ok(metas) = parse_series_meta(&done.body)
        {
            self.persisted.apply_series_meta(&metas);
            self.absorb_seasons_from_metas(&metas);
        }
        self.finish_season_verify_if_idle(album_id, cmds);
    }

    fn finish_season_verify_if_idle(&mut self, album_id: &str, cmds: &mut Vec<HostCommand>) {
        let still_running = self.in_flight_http.values().any(|job| {
            matches!(
                &job.kind,
                HttpJobKind::SeasonSearch { album_id: a }
                    | HttpJobKind::SeasonMetaVerify { album_id: a }
                    if a == album_id
            )
        }) || self.pending_after_device.iter().any(|work| {
            matches!(
                work,
                DeviceWork::SeasonSearch { album_id: a, .. }
                    | DeviceWork::SeasonMetaVerify { album_id: a, .. }
                    if a == album_id
            )
        });
        if !still_running {
            self.album_discovery_in_flight.remove(album_id);
            self.album_discovered.insert(album_id.to_string());
        }
        self.sync_current_seasons_view();
        self.push_ui_refresh(cmds);
    }

    fn next_season_for(
        &self,
        current_series_id: &str,
        album_id: Option<&str>,
        current_season_index: Option<u32>,
    ) -> Option<SeasonRef> {
        let album_id = album_id.filter(|a| !a.is_empty())?;
        let seasons = self.album_seasons.get(album_id)?;
        if seasons.len() < 2 {
            return None;
        }
        if let Some(cur) = current_season_index.filter(|&i| i > 0) {
            if let Some(exact) = seasons
                .iter()
                .find(|s| s.season_index == cur + 1 && s.series_id != current_series_id)
            {
                return Some(exact.clone());
            }
            return seasons
                .iter()
                .find(|s| s.season_index > cur && s.series_id != current_series_id)
                .cloned();
        }
        let pos = seasons
            .iter()
            .position(|s| s.series_id == current_series_id)?;
        seasons.get(pos + 1).cloned()
    }

    /// Catalog of the drama that is playing (cover and episode grid in the sidebar).
    fn playing_detail(&self) -> Option<&DramaDetail> {
        let sid = self.view.now_playing.as_ref()?.series_id.as_str();
        self.detail_cache.iter().rev().find(|d| d.series_id == sid)
    }

    /// Saves how far the playing episode got to local history and, when signed in, to the
    /// account. Skipped until the host opened the episode, and when nothing moved.
    fn save_progress<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        let Some(np) = self
            .view
            .now_playing
            .as_mut()
            .filter(|np| np.opened && !np.series_id.is_empty())
        else {
            return;
        };
        let position_ms = (np.position_secs.max(0.0) * 1000.0) as u64;
        if np.saved_position_ms == Some(position_ms) {
            return;
        }
        np.saved_position_ms = Some(position_ms);
        self.record_now_playing_watched(host, position_ms);
        self.upload_watch_progress(host, position_ms, cmds);
    }

    /// Host progress tick (5 Hz): saves every [`PROGRESS_SAVE_STEP_SECS`] of playback and on pause.
    fn on_progress_tick<H: Host>(
        &mut self,
        host: &mut H,
        position: f64,
        paused: bool,
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(np) = self.view.now_playing.as_mut().filter(|np| np.opened) else {
            return;
        };
        if position.is_finite() && position >= 0.0 {
            np.position_secs = position;
        }
        let saved_secs = np.saved_position_ms.unwrap_or(0) as f64 / 1000.0;
        let paused_now = paused && !np.paused;
        let moved = (np.position_secs - saved_secs).abs() >= PROGRESS_SAVE_STEP_SECS;
        if np.paused != paused {
            np.paused = paused;
            self.push_ui_refresh(cmds);
        }
        if paused_now || (!paused && moved) {
            self.save_progress(host, cmds);
        }
    }

    fn record_now_playing_watched<H: Host>(&mut self, host: &mut H, position_ms: u64) {
        let Some(np) = self.view.now_playing.clone() else {
            return;
        };
        let now = self.now_ms(host);
        let cover = self
            .get_cached_detail(&np.series_id)
            .map(|d| d.cover)
            .unwrap_or_default();
        self.persisted.record_watch(HistoryEntry {
            series_id: np.series_id,
            title: np.drama_title,
            cover,
            vertical: np.vertical,
            episode_count: np.episode_count,
            last_vid: np.vid,
            last_episode_index: np.episode_index.max(1),
            watched_indices: vec![np.episode_index.max(1)],
            updated_at_ms: now,
            last_position_ms: position_ms,
            is_multi_season: np.is_multi_season,
            season_index: np.season_index,
            album_id: np.album_id,
        });
        self.save_state(host, false);
    }

    fn cache_detail(&mut self, detail: DramaDetail) {
        self.detail_cache
            .retain(|d| d.series_id != detail.series_id);
        while self.detail_cache.len() >= MAX_DETAIL_CACHE {
            self.detail_cache.pop_front();
        }
        self.detail_cache.push_back(detail);
    }

    fn get_cached_detail(&self, series_id: &str) -> Option<DramaDetail> {
        self.detail_cache
            .iter()
            .find(|d| d.series_id == series_id)
            .cloned()
    }

    fn cache_play_model(&mut self, vid: String, model: ResolvedPlayModel, now_ms: u64) {
        if vid.is_empty() || model.candidates.is_empty() {
            return;
        }
        self.play_model_cache.retain(|e| e.vid != vid);
        while self.play_model_cache.len() >= MAX_PLAY_MODEL_CACHE {
            self.play_model_cache.pop_front();
        }
        self.play_model_cache.push_back(CachedPlayModel {
            vid,
            model,
            cached_at_ms: now_ms,
        });
    }

    fn get_cached_play_model(&self, vid: &str, now_ms: u64) -> Option<&ResolvedPlayModel> {
        let entry = self.play_model_cache.iter().find(|e| e.vid == vid)?;
        let fresh = if entry.model.url_expire_secs > 0 {
            entry.model.url_expire_secs.saturating_mul(1000)
                > now_ms.saturating_add(PLAY_MODEL_EXPIRE_MARGIN_MS)
        } else {
            now_ms.saturating_sub(entry.cached_at_ms) < PLAY_MODEL_FALLBACK_TTL_MS
        };
        fresh.then_some(&entry.model)
    }

    fn evict_cached_play_model(&mut self, vid: &str) {
        self.play_model_cache.retain(|e| e.vid != vid);
    }

    /// Collect the requested episode and uncached neighbors in swipe order.
    fn collect_prefetch_vids(
        &self,
        detail: Option<&DramaDetail>,
        primary_vid: &str,
        step: i32,
        now_ms: u64,
    ) -> Vec<String> {
        let mut out = Vec::with_capacity(MAX_PLAYER_V5_BATCH);
        if !primary_vid.is_empty() {
            out.push(primary_vid.to_string());
        }
        let Some(detail) = detail else {
            return out;
        };
        let Some(pos) = detail.episodes.iter().position(|e| e.vid == primary_vid) else {
            return out;
        };
        // A direct open may resume in the middle of a drama. Include the
        // previous episode after the next one. A refill proceeds in one direction.
        let mut next = detail.episodes[pos + 1..].iter();
        let mut prev = detail.episodes[..pos].iter().rev();
        let first = if step < 0 { prev.next() } else { next.next() };
        let opposite = if step == 0 { prev.next() } else { None };
        let remaining = std::iter::from_fn(|| if step < 0 { prev.next() } else { next.next() });
        for ep in first.into_iter().chain(opposite).chain(remaining) {
            if out.len() >= MAX_PLAYER_V5_BATCH {
                break;
            }
            if !ep.vid.is_empty()
                && !out.iter().any(|v| v == &ep.vid)
                && self.get_cached_play_model(&ep.vid, now_ms).is_none()
            {
                out.push(ep.vid.clone());
            }
        }
        out
    }

    fn find_drama_title(&self, series_id: &str) -> Option<String> {
        if let Some(d) = self.detail_cache.iter().find(|d| d.series_id == series_id) {
            return Some(d.title.clone());
        }
        for (_, list) in &self.view.home_sections {
            if let Some(d) = list.iter().find(|d| d.series_id == series_id) {
                return Some(d.title.clone());
            }
        }
        for list in [
            &self.view.rank_items,
            &self.view.category_items,
            &self.view.search_items,
        ] {
            if let Some(d) = list.iter().find(|d| d.series_id == series_id) {
                return Some(d.title.clone());
            }
        }
        if let Some(f) = self
            .persisted
            .favorites
            .iter()
            .find(|f| f.series_id == series_id)
        {
            return Some(f.title.clone());
        }
        self.persisted
            .history_for(series_id)
            .map(|h| h.title.clone())
    }

    fn current_favorite_candidate<H: Host>(&self, host: &mut H) -> Option<FavoriteEntry> {
        let sid = self
            .view
            .now_playing
            .as_ref()
            .map(|np| np.series_id.as_str())
            .filter(|s| !s.is_empty())?;
        Some(self.build_favorite_entry_for_series(host, sid))
    }

    fn build_favorite_entry_for_series<H: Host>(
        &self,
        host: &mut H,
        series_id: &str,
    ) -> FavoriteEntry {
        let now = self.now_ms(host);
        if let Some(d) = self.detail_cache.iter().find(|d| d.series_id == series_id) {
            return FavoriteEntry {
                series_id: d.series_id.clone(),
                title: d.title.clone(),
                cover: d.cover.clone(),
                vertical: d.vertical,
                episode_count: d.total_episodes(),
                added_at_ms: now,
                synced: false,
                is_multi_season: d.is_multi_season,
                season_index: d.season_index,
                album_id: d.album_id.clone(),
            };
        }
        if let Some(np) = self
            .view
            .now_playing
            .as_ref()
            .filter(|np| np.series_id == series_id)
        {
            return FavoriteEntry {
                series_id: np.series_id.clone(),
                title: np.drama_title.clone(),
                cover: String::new(),
                vertical: np.vertical,
                episode_count: np.episode_count,
                added_at_ms: now,
                synced: false,
                is_multi_season: np.is_multi_season,
                season_index: np.season_index,
                album_id: np.album_id.clone(),
            };
        }
        for summary in self
            .view
            .home_sections
            .iter()
            .flat_map(|(_, items)| items.iter())
            .chain(self.view.rank_items.iter())
            .chain(self.view.category_items.iter())
            .chain(self.view.search_items.iter())
            .chain(
                self.listing
                    .iter()
                    .flat_map(|list| list.rows.iter().map(|row| &row.drama)),
            )
        {
            if summary.series_id == series_id {
                return FavoriteEntry {
                    series_id: summary.series_id.clone(),
                    title: summary.title.clone(),
                    cover: summary.cover.clone(),
                    vertical: summary.vertical.unwrap_or(true),
                    episode_count: summary.episode_count,
                    added_at_ms: now,
                    synced: false,
                    ..FavoriteEntry::default()
                };
            }
        }
        if let Some(h) = self.persisted.history_for(series_id) {
            return FavoriteEntry {
                series_id: h.series_id.clone(),
                title: h.title.clone(),
                cover: h.cover.clone(),
                vertical: h.vertical,
                episode_count: h.episode_count,
                added_at_ms: now,
                synced: false,
                is_multi_season: h.is_multi_season,
                season_index: h.season_index,
                album_id: h.album_id.clone(),
            };
        }
        FavoriteEntry {
            series_id: series_id.to_string(),
            title: format!("短剧 {series_id}"),
            cover: String::new(),
            vertical: true,
            episode_count: 0,
            added_at_ms: now,
            synced: false,
            ..FavoriteEntry::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Module-private helpers
// ---------------------------------------------------------------------------

/// Sends a diagnostic line to the host log (redacted and rate-limited there). Never pass
/// cookies, tokens or other credentials.
fn log_warn(cmds: &mut Vec<HostCommand>, message: impl Into<String>) {
    cmds.push(HostCommand::Log {
        level: LogLevel::Warn,
        message: message.into(),
    });
}

/// Search box text as sent to the catalog: one trimmed line of at most 64 characters.
fn clean_query(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_SEARCH_QUERY_CHARS)
        .collect::<String>()
        .trim_end()
        .to_string()
}

fn source_error(request_id: Id, message: impl Into<String>) -> HostCommand {
    HostCommand::SourceError {
        request_id,
        message: message.into(),
        kind: SourceErrorKind::Network,
        focus_field: None,
    }
}

fn target_request_id(target: &FeedTarget) -> Option<Id> {
    match target {
        FeedTarget::Sidebar { .. } => None,
        FeedTarget::SourceBrowse { request_id } => Some(*request_id),
    }
}

fn device_work_request_id(work: &DeviceWork) -> Option<Id> {
    match work {
        DeviceWork::AppRank { target, .. }
        | DeviceWork::AppCategory { target, .. }
        | DeviceWork::AppSearch { target, .. } => target_request_id(target),
        DeviceWork::DetailForBrowse { request_id, .. } => Some(*request_id),
        DeviceWork::Resolve(pipeline) => Some(pipeline.request_id),
        DeviceWork::Danmaku { .. }
        | DeviceWork::Cloud { .. }
        | DeviceWork::SeasonSearch { .. }
        | DeviceWork::SeasonMetaVerify { .. } => None,
    }
}

/// Returns `selected` with `working` as the primary URL and every other URL kept as a fallback.
fn prefer_working_url(selected: &SelectedStream, working: &str) -> SelectedStream {
    let mut out = selected.clone();
    let mut urls = vec![out.primary_url.clone()];
    urls.extend(out.fallback_urls.iter().cloned());
    urls.retain(|u| u != working);
    out.primary_url = working.to_owned();
    out.fallback_urls = urls;
    out
}

/// Where a series resumes: the last episode at its saved position, or the following episode
/// when that one was watched to the end.
fn resume_point<'a>(
    history: &HistoryEntry,
    detail: &'a DramaDetail,
) -> Option<(&'a EpisodeInfo, f64)> {
    let ep = detail
        .find_episode_by_vid(&history.last_vid)
        .or_else(|| detail.find_episode_by_index(history.last_episode_index))?;
    let position = history.last_position_ms as f64 / 1000.0;
    if ep.duration_secs > 0.0
        && position >= ep.duration_secs - RESUME_END_MARGIN_SECS
        && let Some(next) = detail.find_episode_by_index(ep.index + 1)
    {
        return Some((next, 0.0));
    }
    Some((
        ep,
        resume_offset(history.last_position_ms, ep.duration_secs),
    ))
}

/// Start offset for a saved position: none near either end of the episode.
fn resume_offset(position_ms: u64, duration_secs: f64) -> f64 {
    let position = position_ms as f64 / 1000.0;
    if position < RESUME_MIN_SECS
        || (duration_secs > 0.0 && position >= duration_secs - RESUME_END_MARGIN_SECS)
    {
        return 0.0;
    }
    position
}

fn is_risk_or_empty_outcome(outcome: &Result<HttpDone, HttpFailure>) -> bool {
    let Ok(done) = outcome else {
        return false;
    };
    if done.body.is_empty() || done.body.iter().all(|b| b.is_ascii_whitespace()) {
        return true;
    }
    serde_json::from_slice::<Value>(&done.body)
        .ok()
        .and_then(|v| {
            v.get("code")
                .or_else(|| v.get("Code"))
                .or_else(|| v.get("status_code"))
                .and_then(|c| c.as_i64().or_else(|| c.as_str()?.trim().parse().ok()))
        })
        == Some(110_001)
}

fn take_pipeline_for_retry(p: &mut ResolvePipeline) -> Box<ResolvePipeline> {
    Box::new(ResolvePipeline {
        request_id: p.request_id,
        series_id: std::mem::take(&mut p.series_id),
        target_vid: p.target_vid.take(),
        quality: p.quality,
        detail: p.detail.take(),
        episode: p.episode.take(),
        selected: p.selected.take(),
        playback_hosts: std::mem::take(&mut p.playback_hosts),
        player_v5_idx: p.player_v5_idx,
        video_tab_idx: p.video_tab_idx,
        in_video_tab: p.in_video_tab,
        batch_vids: std::mem::take(&mut p.batch_vids),
        from_play_cache: p.from_play_cache,
        detail_host_idx: p.detail_host_idx,
        risk_empty_streak: p.risk_empty_streak,
        device_rotated: p.device_rotated,
        fallback_api_url: p.fallback_api_url.take(),
        probe_urls: std::mem::take(&mut p.probe_urls),
        probe_url_idx: p.probe_url_idx,
        probe: p.probe.take(),
        probe_step_count: p.probe_step_count,
        probe_range_start: p.probe_range_start,
        probe_range_end: p.probe_range_end,
        warm_prefix: std::mem::take(&mut p.warm_prefix),
        start_secs: p.start_secs,
        history_waited: p.history_waited,
    })
}

fn parse_total_size_from_headers(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Option<u64> {
    if status == 206
        && let Some((_, cr)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-range"))
        && let Some((_, total_str)) = cr.rsplit_once('/')
        && let Ok(total) = total_str.trim().parse::<u64>()
    {
        return Some(total);
    }
    if let Some((_, cl)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && let Ok(len) = cl.trim().parse::<u64>()
        && status == 200
    {
        return Some(len);
    }
    if !body.is_empty() {
        Some(body.len() as u64)
    } else {
        None
    }
}

fn push_source_page(
    request_id: Id,
    page: Result<SourcePage, ErrorCode>,
    failure: &str,
    cmds: &mut Vec<HostCommand>,
) {
    cmds.push(match page {
        Ok(page) => HostCommand::ProvideSourcePage {
            request_id,
            page: Box::new(page),
        },
        Err(_) => source_error(request_id, failure),
    });
}

fn flatten_home_sections(sections: &[(String, Vec<DramaSummary>)]) -> Vec<DramaSummary> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_, list) in sections {
        for item in list {
            if seen.insert(item.series_id.clone()) {
                out.push(item.clone());
            }
        }
    }
    out
}

fn extend_unique_dramas(target: &mut Vec<DramaSummary>, incoming: Vec<DramaSummary>) {
    let mut seen: BTreeSet<String> = target.iter().map(|d| d.series_id.clone()).collect();
    for item in incoming {
        if seen.insert(item.series_id.clone()) {
            target.push(item);
        }
    }
}

fn parse_bool_str(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use iris_plugin_sdk::{
        api::v2::{WireU64, stream::StreamSource},
        serde_json::json,
        testing::{MockHost, completed_ok, init_event, scoped_event},
    };

    #[derive(Default)]
    struct DualTestHost {
        inner: MockHost,
        recorded_blobs: BTreeMap<Id, Vec<u8>>,
        replied: Vec<(Id, Vec<u8>, bool)>,
        failed: Vec<(Id, ErrorCode)>,
    }

    impl Host for DualTestHost {
        fn submit(&mut self, task: &Task) -> Result<Id, ErrorCode> {
            self.inner.submit(task)
        }
        fn blob(&mut self, bytes: &[u8]) -> Result<Id, ErrorCode> {
            let id = self.inner.blob(bytes)?;
            self.recorded_blobs.insert(id, bytes.to_vec());
            Ok(id)
        }
        fn take_blob(&mut self, id: Id) -> Result<Vec<u8>, ErrorCode> {
            self.inner.take_blob(id)
        }
        fn close(&mut self, id: Id) {
            self.inner.close(id)
        }
        fn random(&mut self, bytes: &mut [u8]) -> Result<(), ErrorCode> {
            self.inner.random(bytes)
        }
        fn clock(&mut self, monotonic: bool) -> Result<Id, ErrorCode> {
            self.inner.clock(monotonic)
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

    fn boot_control_plugin() -> (HongguoPlugin, DualTestHost, Generation) {
        let mut plugin = HongguoPlugin::default();
        let mut host = DualTestHost::default();
        host.inner.clock_ms = 1_796_800_000_000;
        let gen0 = Generation::default();

        assert!(
            plugin
                .on_event(init_event(Role::Control), &mut host)
                .unwrap()
                .is_empty()
        );
        // Complete initial empty StateRead.
        let (state_op, task) = host.inner.pop();
        assert!(matches!(task, Task::StateRead { key } if key == STATE_STORAGE_KEY));
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    completed_ok(state_op, json!({ "store_value": null, "revision": "1" })),
                ),
                &mut host,
            )
            .unwrap();

        let cmds = plugin
            .on_event(
                scoped_event(1, gen0, HostEvent::WindowOpened { snapshot: None }),
                &mut host,
            )
            .unwrap();
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::SetSidebar { .. }))
        );
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::SetStatuses { .. }))
        );
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::SetToolbar { .. }))
        );
        // Drain initial home fetch task so caller starts with clean task queue.
        let _ = host.inner.take_all_tasks();

        (plugin, host, gen0)
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_http_response(
        plugin: &mut HongguoPlugin,
        host: &mut DualTestHost,
        gen0: Generation,
        op_id: Id,
        status: u16,
        headers: Vec<(String, String)>,
        body: &[u8],
        window_wrapped: bool,
    ) -> Vec<HostCommand> {
        let handle = Id(8000 + op_id.0);
        let resp_ev = completed_ok(
            op_id,
            json!({
                "state": "response",
                "stream_handle": handle,
                "status": status,
                "url": "https://mock.fqnovel.com/",
                "headers": headers,
                "written": null
            }),
        );
        let ev1 = if window_wrapped {
            scoped_event(1, gen0, resp_ev)
        } else {
            resp_ev
        };
        let mut all_cmds = plugin.on_event(ev1, host).unwrap();
        if !(200..=299).contains(&status) {
            return all_cmds;
        }
        // Pop the HttpRead submitted for this handle.
        let idx = host
            .inner
            .tasks
            .iter()
            .position(|(_, t)| matches!(t, Task::HttpRead { handle: h, .. } if *h == handle))
            .expect("expected HttpRead for handle");
        let (read_op, _) = host.inner.tasks.remove(idx).unwrap();
        let blob_id = host.blob(body).unwrap();
        let read_ev = completed_ok(
            read_op,
            json!({
                "eof": true,
                "text": null,
                "blob": blob_id
            }),
        );
        let ev2 = if window_wrapped {
            scoped_event(1, gen0, read_ev)
        } else {
            read_ev
        };
        all_cmds.extend(plugin.on_event(ev2, host).unwrap());
        all_cmds
    }

    #[test]
    fn prefer_working_url_promotes_probe_url_and_keeps_others_as_fallbacks() {
        let selected = SelectedStream {
            primary_url: "https://a/v".into(),
            fallback_urls: vec!["https://b/v".into(), "https://c/v".into()],
            key: None,
            definition: String::new(),
            codec: String::new(),
            width: 0,
            height: 0,
            vertical: true,
            duration_secs: 0.0,
            url_expire_secs: 0,
        };
        let out = prefer_working_url(&selected, "https://b/v");
        assert_eq!(out.primary_url, "https://b/v");
        assert_eq!(out.fallback_urls, vec!["https://a/v", "https://c/v"]);
    }

    #[test]
    fn control_commands_presets_settings_and_modals_work_end_to_end() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();

        // PresetActivated updates active_preset cleanly.
        let cmds = plugin
            .on_event(scoped_event(1, gen0, HostEvent::PresetActivated), &mut host)
            .unwrap();
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::SetSidebar { .. }))
        );
        assert_eq!(
            plugin.control.view_state().active_preset.as_deref(),
            Some(PRESET_PORTRAIT)
        );

        for (id, enabled) in [(CMD_PORTRAIT_WINDOW, true), (CMD_RESTORE_WINDOW, false)] {
            let out = plugin
                .on_event(scoped_event(1, gen0, command(id)), &mut host)
                .unwrap();
            assert!(out.iter().any(|c| matches!(c, HostCommand::SetPortraitWindow { enabled: value } if *value == enabled)));
            assert!(!out.iter().any(|c| matches!(
                c,
                HostCommand::ActivatePreset { .. } | HostCommand::SetPreset { .. }
            )));
            assert_eq!(
                plugin.control.view_state().active_preset.as_deref(),
                Some(PRESET_PORTRAIT)
            );
        }

        // CMD_TOGGLE_ORIENTATION switches portrait -> landscape via user-initiated Command.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_TOGGLE_ORIENTATION.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::SetPreset { preset: Some(spec) } if spec.name == "红果横屏看剧 16:9"
        )));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::ActivatePreset { active: true }))
        );

        // CMD_TOGGLE_IMMERSE activates binge-immerse.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_TOGGLE_IMMERSE.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::SetPreset { preset: Some(spec) } if spec.name == "红果纯享沉浸 · 竖屏置顶"
        )));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::ActivatePreset { active: true }))
        );

        // CMD_EXIT_PRESET deactivates back to default Iris mode.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_EXIT_PRESET.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::ActivatePreset { active: false }))
        );

        // CMD_CYCLE_SPEED advances 1.0x -> 1.25x and saves state.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_CYCLE_SPEED.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::SetSpeed { speed } if (*speed - 1.25).abs() < 0.01
        )));
        assert!(
            host.inner.tasks.iter().any(
                |(_, t)| matches!(t, Task::StateWrite { key, .. } if key == STATE_STORAGE_KEY)
            )
        );

        // CMD_SEARCH focuses the sidebar on Discover/Search without a pop-up modal.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_SEARCH.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert_eq!(plugin.control.view.page, SidebarPage::Discover);
        assert_eq!(plugin.control.view.active_tab, NavTab::Search);
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::FocusSidebar {
                open: Some(true),
                mode: Some(SidebarTab::Browse)
            }
        )));

        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_SETTINGS.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::OpenModal { modal } if modal.id == MODAL_SETTINGS_ID
        )));

        // CMD_TOGGLE_DANMAKU toggles danmaku off & emits ClearTimedOverlay if media open.
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::MediaOpened {
                        generation: gen0,
                        snapshot: iris_plugin_sdk::api::v2::source::PlaybackSnapshot {
                            media: Some(Id(42)),
                            ..Default::default()
                        },
                    },
                ),
                &mut host,
            )
            .unwrap();
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_TOGGLE_DANMAKU.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(!plugin.control.persisted_state().settings.danmaku_enabled);
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::ClearTimedOverlay { track, .. } if track == DANMAKU_TRACK_ID
        )));

        // Re-enabling danmaku via MODAL_SETTINGS_ID while now_playing is active fetches danmaku
        // with business_param.book_id == series_id!
        plugin.control.persisted.device = Some(DeviceSession {
            device_id: "3427596767620026".into(),
            install_id: "3427596767624122".into(),
            cdid: "00000000-0000-4000-8000-000000000001".into(),
            cookie: "store-region=cn-bj".into(),
            created_at_ms: 1_796_800_000_000,
            sticky_video_tab_host: None,
            sticky_host_until_ms: 0,
            profile_id: String::new(),
        });
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: "7777".into(),
            drama_title: "测试热剧".into(),
            vid: "8888".into(),
            episode_index: 1,
            episode_count: 50,
            vertical: true,
            width: 1080,
            height: 1920,
            definition: "1080p".into(),
            codec: "hevc".into(),
            duration_secs: 90.0,
            paused: false,
            opened: true,
            ..NowPlayingState::default()
        });
        let _ = host.inner.take_all_tasks();
        let mut settings_vals = BTreeMap::new();
        settings_vals.insert("danmaku_enabled".into(), "true".into());
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::ModalSubmit {
                        id: MODAL_SETTINGS_ID.into(),
                        values: settings_vals,
                        action: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(plugin.control.persisted_state().settings.danmaku_enabled);
        let dm_body_id = host
            .inner
            .tasks
            .iter()
            .find_map(|(_, t)| match t {
                Task::HttpStart {
                    url,
                    body_handle: Some(bid),
                    ..
                } if url.contains("/comment/list/8888/v1/") => Some(*bid),
                _ => None,
            })
            .expect("MODAL_SETTINGS_ID enabling danmaku must submit danmaku HTTP request");
        let dm_body = std::str::from_utf8(host.recorded_blobs.get(&dm_body_id).unwrap()).unwrap();
        assert!(
            dm_body.contains("\"book_id\":\"7777\""),
            "danmaku payload must populate business_param.book_id with series_id: {dm_body}"
        );

        // CMD_TOGGLE_FAVORITE on now-playing drama persists favorite cleanly.
        plugin.control.cache_detail(DramaDetail {
            series_id: "7777".into(),
            title: "测试热剧".into(),
            episode_count: 50,
            vertical: true,
            ..DramaDetail::default()
        });
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::Command {
                        id: CMD_TOGGLE_FAVORITE.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(plugin.control.persisted_state().is_favorite("7777"));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::ShowOsd { .. }))
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn browse(
        plugin: &mut HongguoPlugin,
        host: &mut DualTestHost,
        generation: Generation,
        rid: u64,
        source_id: &str,
        folder_id: Option<&str>,
        query: Option<&str>,
        filters: &[(&str, &str)],
    ) -> Vec<HostCommand> {
        let event = HostEvent::SourceBrowse {
            request_id: Id(rid),
            source_id: source_id.into(),
            folder_id: folder_id.map(str::to_string),
            page: None,
            query: query.map(str::to_string),
            filters: filters
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        plugin
            .on_event(scoped_event(1, generation, event), host)
            .unwrap()
    }

    fn source_page(cmds: &[HostCommand], rid: u64) -> &SourcePage {
        cmds.iter()
            .find_map(|c| match c {
                HostCommand::ProvideSourcePage { request_id, page } if *request_id == Id(rid) => {
                    Some(page.as_ref())
                }
                _ => None,
            })
            .expect("source page")
    }

    fn selected(page: &SourcePage, filter: &str) -> Option<String> {
        let f = page.filters.iter().find(|f| f.id == filter).unwrap();
        f.selected.clone()
    }

    #[test]
    fn rank_and_category_tabs_list_dramas_and_remember_the_chips() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(test_device());
        let card = json!({
            "series_id": "7001", "vid": "8001", "title": "剧一", "episode_cnt": 80,
            "cover": "https://p3-novel.byteimg.com/novel-pic/abc.heic",
            "vertical": true, "content_type": 1
        });
        let category = json!({ "code": 0, "data": {
            "video_data": [card],
            "selector_rows": [{ "type": "category_dim_theme", "items": [
                { "selector_item_id": "cate_5000", "show_name": "爱情" }
            ]}]
        }})
        .to_string();
        let answer = |plugin: &mut HongguoPlugin, host: &mut DualTestHost| {
            let op = take_http(host, "/category/landpage/").op;
            deliver_http_response(
                plugin,
                host,
                gen0,
                op,
                200,
                vec![],
                category.as_bytes(),
                true,
            )
        };

        // Pick a genre, open a drama, come back: Iris sends no chips, the tab stays put.
        let picked: &[(&str, &str)] = &[
            ("channel", "comic-drama"),
            ("theme", "comic-drama:cate_5000"),
        ];
        for (rid, filters) in [(1, picked), (2, &[][..])] {
            browse(
                &mut plugin,
                &mut host,
                gen0,
                rid,
                SOURCE_CATEGORY,
                None,
                None,
                filters,
            );
            let cmds = answer(&mut plugin, &mut host);
            let page = source_page(&cmds, rid);
            assert_eq!(page.source_id, SOURCE_CATEGORY);
            assert_eq!(page.folder_id, None);
            assert_eq!(page.entries[0].id, "drama/7001");
            assert_eq!(selected(page, "channel").as_deref(), Some("comic-drama"));
            assert_eq!(
                selected(page, "theme").as_deref(),
                Some("comic-drama:cate_5000")
            );
        }
        // 「不限」 clears the genre and keeps the channel.
        let any = &[("channel", "comic-drama")];
        browse(
            &mut plugin,
            &mut host,
            gen0,
            3,
            SOURCE_CATEGORY,
            None,
            None,
            any,
        );
        let cmds = answer(&mut plugin, &mut host);
        let page = source_page(&cmds, 3);
        assert_eq!(selected(page, "channel").as_deref(), Some("comic-drama"));
        assert_eq!(selected(page, "theme"), None);

        // The chart tab opens on 全站热榜, then keeps the picked chart.
        assert_eq!(plugin.control.browse_chart, ChartSlug::HotDrama);
        let new_chart = &[("chart", "new-drama")];
        browse(
            &mut plugin,
            &mut host,
            gen0,
            4,
            SOURCE_RANK,
            None,
            None,
            new_chart,
        );
        browse(
            &mut plugin,
            &mut host,
            gen0,
            5,
            SOURCE_RANK,
            None,
            None,
            &[],
        );
        assert_eq!(plugin.control.browse_chart, ChartSlug::NewDrama);
        let feed = FeedPageResult {
            items: vec![DramaSummary {
                series_id: "7001".into(),
                title: "剧一".into(),
                ..Default::default()
            }],
            themes: Vec::new(),
            next_cursor: FeedCursor {
                offset: 20,
                session_id: "s".into(),
                has_more: true,
                ..Default::default()
            },
        };
        let mut cmds = Vec::new();
        let target = FeedTarget::SourceBrowse { request_id: Id(5) };
        plugin
            .control
            .deliver_rank_feed(ChartSlug::NewDrama, Some(20), feed, target, &mut cmds);
        let page = source_page(&cmds, 5);
        assert_eq!(selected(page, "chart").as_deref(), Some("new-drama"));
        assert_eq!(page.entries[0].subtitle.as_deref(), Some("第 21 名"));
        assert_eq!(
            decode_feed_cursor(page.next_page.as_deref()).listed_before(),
            Some(21)
        );
    }

    #[test]
    fn starring_a_chart_row_sends_the_loaded_rows_again() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        let feed = |ids: std::ops::Range<u32>, offset: u64| FeedPageResult {
            items: ids
                .map(|n| DramaSummary {
                    series_id: n.to_string(),
                    title: format!("剧{n}"),
                    episode_count: 80,
                    ..Default::default()
                })
                .collect(),
            themes: Vec::new(),
            next_cursor: FeedCursor {
                offset,
                has_more: true,
                ..Default::default()
            },
        };
        let on_page = |rid: u64, page: Option<String>| HostEvent::SourceBrowse {
            request_id: Id(rid),
            source_id: SOURCE_RANK.into(),
            folder_id: None,
            page,
            query: None,
            filters: BTreeMap::new(),
        };
        let mut page = None;
        for (rid, ids, listed) in [(1, 1..4, 0), (2, 4..7, 3)] {
            plugin
                .on_event(scoped_event(1, gen0, on_page(rid, page)), &mut host)
                .unwrap();
            let mut cmds = Vec::new();
            plugin.control.deliver_rank_feed(
                ChartSlug::HotDrama,
                Some(listed),
                feed(ids, 20 * rid),
                FeedTarget::SourceBrowse {
                    request_id: Id(rid),
                },
                &mut cmds,
            );
            let sent = source_page(&cmds, rid);
            assert_eq!(sent.entries.len(), 3);
            page = sent.next_page.clone();
        }

        let star = HostEvent::SourceEntryAction {
            source_id: SOURCE_RANK.into(),
            folder_id: None,
            entry_id: "drama/5".into(),
            action_id: ENTRY_ACT_FAV_TOGGLE.into(),
        };
        let cmds = plugin
            .on_event(scoped_event(1, gen0, star), &mut host)
            .unwrap();
        for source in [SOURCE_RANK, SOURCE_CATEGORY] {
            assert!(cmds.iter().any(
                |c| matches!(c, HostCommand::RefreshSource { source_id } if source_id == source)
            ));
        }
        // The favorite takes its title from the row.
        assert_eq!(plugin.control.persisted.favorites[0].title, "剧5");

        // The refresh gets both pages, the new star and the same next page, with no download.
        let refreshed = plugin
            .on_event(scoped_event(1, gen0, on_page(3, None)), &mut host)
            .unwrap();
        let sent = source_page(&refreshed, 3);
        let stars: Vec<_> = sent
            .entries
            .iter()
            .map(|e| e.actions[0].icon.as_deref() == Some("star-fill"))
            .collect();
        assert_eq!(stars, [false, false, false, false, true, false]);
        assert_eq!(sent.entries[4].subtitle.as_deref(), Some("第 5 名"));
        assert_eq!(sent.next_page, page);
        assert_eq!(sent.source_id, SOURCE_RANK);

        // Any other request downloads the chart again.
        let fresh = plugin
            .on_event(scoped_event(1, gen0, on_page(4, None)), &mut host)
            .unwrap();
        assert!(
            !fresh
                .iter()
                .any(|c| matches!(c, HostCommand::ProvideSourcePage { .. }))
        );
    }

    #[test]
    fn source_browse_search_entry_action_and_media_ended_history() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();

        // 1. Tabs answer without a folder of their own; pages carry the requested source id.
        for (rid, source_id) in [(103, SOURCE_HISTORY), (104, SOURCE_FAVORITES)] {
            let cmds = browse(
                &mut plugin,
                &mut host,
                gen0,
                rid,
                source_id,
                None,
                None,
                &[],
            );
            let page = source_page(&cmds, rid);
            assert_eq!(page.source_id, source_id);
            assert!(page.folder_id.is_none() && page.breadcrumbs.is_empty());
        }
        assert!(plugin.control.browse_sources.is_empty());
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceBrowse {
                        request_id: Id(105),
                        source_id: "hongguo_unknown".into(),
                        folder_id: None,
                        page: None,
                        query: None,
                        filters: BTreeMap::new(),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::SourceError {
                request_id: Id(105),
                ..
            }
        )));

        // 2. SourceBrowse with search query registers device (when absent) then runs App Search (tab_type=29).
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceBrowse {
                        request_id: Id(102),
                        source_id: SOURCE_RANK.into(),
                        folder_id: Some("drama/7001".into()),
                        page: None,
                        query: Some("玫瑰".into()),
                        filters: BTreeMap::new(),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.is_empty());
        let (reg_op, reg_task) = host.inner.pop();
        assert!(matches!(reg_task, Task::HttpStart { url, .. } if url.contains("device_register")));
        let reg_body = json!({
            "device_id_str": "3427596767620026",
            "install_id_str": "3427596767624122"
        });
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            reg_op,
            200,
            vec![],
            reg_body.to_string().as_bytes(),
            true,
        );
        let search_op = take_http(&mut host, "/reading/bookapi/search/tab/v");
        let search_json = json!({
            "code": 0,
            "search_tabs": [{
                "tab_type": 29,
                "has_more": false,
                "next_offset": 1,
                "data": [{
                    "video_data": [{
                        "series_id": "7598772971283008537",
                        "vid": "7600001",
                        "title": "玫瑰陷阱",
                        "cover": "https://p3-novel.byteimg.com/novel-pic/abc.heic",
                        "series_intro": "悬疑反转短剧",
                        "episode_cnt": 80,
                        "vertical": true
                    }]
                }]
            }]
        });
        let cmds = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            search_op.op,
            200,
            vec![],
            search_json.to_string().as_bytes(),
            true,
        );
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::ProvideSourcePage { request_id: Id(102), page }
                if page.entries.len() == 1
                    && page.entries[0].id == "drama/7598772971283008537"
                    // Iris rejects results that do not name the place the search started from.
                    && page.source_id == SOURCE_RANK
                    && page.folder_id.as_deref() == Some("drama/7001")
        )));

        // 3. SourceEntryAction fav_toggle adds favorite and refreshes source.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceEntryAction {
                        source_id: SOURCE_ID.into(),
                        folder_id: None,
                        entry_id: "drama/7598772971283008537".into(),
                        action_id: ENTRY_ACT_FAV_TOGGLE.into(),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(
            plugin
                .control
                .persisted_state()
                .is_favorite("7598772971283008537")
        );
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::RefreshSource { source_id } if source_id == SOURCE_ID
        )));

        // 4. MediaEnded persists watch history.
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: "7598772971283008537".into(),
            drama_title: "玫瑰陷阱".into(),
            vid: "7600001".into(),
            episode_index: 3,
            episode_count: 80,
            vertical: true,
            opened: true,
            ..Default::default()
        });
        let _ = host.inner.take_all_tasks();
        let _ = plugin
            .on_event(
                scoped_event(1, gen0, HostEvent::MediaEnded { generation: gen0 }),
                &mut host,
            )
            .unwrap();
        let hist = plugin
            .control
            .persisted_state()
            .history_for("7598772971283008537")
            .expect("watch history recorded on MediaEnded");
        assert_eq!(hist.last_episode_index, 3);
        assert!(hist.is_episode_watched(3));
        assert!(
            host.inner.tasks.iter().any(
                |(_, t)| matches!(t, Task::StateWrite { key, .. } if key == STATE_STORAGE_KEY)
            )
        );
    }

    #[test]
    fn full_resolve_pipeline_feeds_stream_store_and_decrypts_golden_mp4_byte_for_byte() {
        #[derive(serde::Deserialize)]
        struct Golden {
            cenc_mp4: Vec<GoldenMp4>,
        }
        #[derive(serde::Deserialize)]
        struct GoldenMp4 {
            key_hex: String,
            encrypted_mp4_hex: String,
            expected_virtual_size: u64,
            expected_decrypted_full_mp4_hex: String,
        }
        let golden: Golden =
            serde_json::from_str(include_str!("../tests/fixtures/golden-vectors.json")).unwrap();
        let decode_hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };

        let mp4_case = &golden.cenc_mp4[1];
        let encrypted_mp4 = decode_hex(&mp4_case.encrypted_mp4_hex);
        let expected_plain_mp4 = decode_hex(&mp4_case.expected_decrypted_full_mp4_hex);
        let target_key = decode_hex(&mp4_case.key_hex);

        let spade_token = make_spade_token_for_hex_key(&mp4_case.key_hex);
        assert_eq!(
            crate::crypto::spade::derive_spade_key(&spade_token).unwrap(),
            target_key.as_slice()
        );

        let (mut control_plugin, mut host, gen0) = boot_control_plugin();

        // Trigger SourceResolve for `drama/7598772971283008537` (playable folder!).
        let cmds = control_plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceResolve {
                        request_id: Id(500),
                        source_id: SOURCE_ID.into(),
                        folder_id: None,
                        entry_id: "drama/7598772971283008537".into(),
                        variant: Some("auto".into()),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.is_empty());

        // Step 1: Device registration request submitted.
        let (reg_op, reg_task) = host.inner.pop();
        assert!(matches!(reg_task, Task::HttpStart { url, .. } if url.contains("device_register")));
        let reg_body = json!({
            "device_id_str": "3427596767620026",
            "install_id_str": "3427596767624122"
        });
        let cmds = deliver_http_response(
            &mut control_plugin,
            &mut host,
            gen0,
            reg_op,
            200,
            vec![(
                "set-cookie".into(),
                "store-region=cn-bj; ttreq=BAD; install_id=3427596767624122".into(),
            )],
            reg_body.to_string().as_bytes(),
            true,
        );
        assert!(cmds.is_empty());

        // Drain state_write for device registration.
        let detail_idx = host
            .inner
            .tasks
            .iter()
            .position(
                |(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains("video_detail")),
            )
            .expect("expected detail request");
        let (detail_op, _) = host.inner.tasks.remove(detail_idx).unwrap();

        // Step 2: Deliver DramaDetail preload response.
        let detail_body = json!({
            "code": 0,
            "data": {
                "7598772971283008537": {
                    "video_data": {
                        "series_id": "7598772971283008537",
                        "series_name": "测试快启剧",
                        "series_cover": "https://p3-novel.byteimg.com/novel-pic/abc.heic",
                        "series_intro": "测试",
                        "episode_cnt": 2,
                        "vertical": false,
                        "video_list": [
                            { "vid": "7600001", "vid_index": 1, "title": "第一集", "duration": 90.0, "vertical": false },
                            { "vid": "7600002", "vid_index": 2, "title": "第二集", "duration": 95.0, "vertical": false }
                        ]
                    }
                }
            }
        });
        let _ = deliver_http_response(
            &mut control_plugin,
            &mut host,
            gen0,
            detail_op,
            200,
            vec![],
            detail_body.to_string().as_bytes(),
            true,
        );

        // Step 3: Deliver primary batch player/v1 response with spade_a + encrypted stream URL.
        let tab_idx = host
            .inner
            .tasks
            .iter()
            .position(
                |(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains("/novel/player/multi_video_model/player/v1")),
            )
            .expect("expected player/v1 request");
        let (tab_op, _) = host.inner.tasks.remove(tab_idx).unwrap();
        let video_model_inner = json!({
            "video_id": "v0200fg10000test",
            "video_duration": 90.0,
            "url_expire": 1_800_000_000u64,
            "video_list": {
                "video_1": {
                    "definition": "1080p",
                    "codec_type": "h264",
                    "vwidth": 1920,
                    "vheight": 1080,
                    "bitrate": 2_000_000,
                    "size": encrypted_mp4.len(),
                    "main_url": "https://v3.fqnovelvod.com/ep1.mp4",
                    "backup_url_1": "https://v6.douyinvod.com/ep1.mp4",
                    "spade_a": spade_token,
                    "encrypt": true
                }
            }
        });
        let tab_body = json!({
            "code": 0,
            "data": {
                "1004": {
                    "7600001": {
                        "video_model": video_model_inner.to_string()
                    }
                }
            }
        });
        let _ = deliver_http_response(
            &mut control_plugin,
            &mut host,
            gen0,
            tab_op,
            200,
            vec![],
            tab_body.to_string().as_bytes(),
            true,
        );

        // Step 4: Drive MoovProbe HTTP Range requests until ResolveStream is emitted!
        let mut resolved_media = None;
        for _ in 0..8 {
            let Some(probe_idx) = host.inner.tasks.iter().position(
                |(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains("fqnovelvod.com")),
            ) else {
                break;
            };
            let (probe_op, task) = host.inner.tasks.remove(probe_idx).unwrap();
            let Task::HttpStart { headers, .. } = task else {
                unreachable!();
            };
            let range_val = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                .map(|(_, v)| v.as_str())
                .expect("Range header on probe");
            let (rs, re) = range_val
                .strip_prefix("bytes=")
                .unwrap()
                .split_once('-')
                .unwrap();
            let s: usize = rs.parse().unwrap();
            let e: usize = re.parse::<usize>().unwrap().min(encrypted_mp4.len() - 1);
            let slice = &encrypted_mp4[s..=e];
            let cr = format!("bytes {s}-{e}/{}", encrypted_mp4.len());
            let cmds = deliver_http_response(
                &mut control_plugin,
                &mut host,
                gen0,
                probe_op,
                206,
                vec![("content-range".into(), cr)],
                slice,
                true,
            );
            for cmd in cmds {
                if let HostCommand::ResolveStream {
                    request_id: Id(500),
                    media,
                } = cmd
                {
                    resolved_media = Some(*media);
                }
            }
            if resolved_media.is_some() {
                break;
            }
        }

        let media = resolved_media.expect("ControlStore must emit ResolveStream");
        assert_eq!(media.playlist.len(), 2);
        assert_eq!(media.playlist[0].entry_id, "ep/7598772971283008537/7600001");
        assert_eq!(media.playlist[1].entry_id, "ep/7598772971283008537/7600002");

        // ResolveStream must NOT spawn danmaku inside SourceResolve's request_cancel scope.
        assert!(
            !host.inner.tasks.iter().any(
                |(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains("/comment/list/"))
            ),
            "danmaku must not be spawned inside handle_mp4_probe_completion (request_cancel scope)"
        );

        // Window-scoped MediaOpened + OverlayWindowChanged must trigger StateWrite and exactly one
        // deduplicated danmaku HTTP request with business_param.book_id == series_id.
        let _ = host.inner.take_all_tasks();
        let _ = control_plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::MediaOpened {
                        generation: gen0,
                        snapshot: iris_plugin_sdk::api::v2::source::PlaybackSnapshot {
                            media: Some(Id(700)),
                            ..Default::default()
                        },
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(
            host.inner.tasks.iter().any(
                |(_, t)| matches!(t, Task::StateWrite { key, .. } if key == STATE_STORAGE_KEY)
            ),
            "MediaOpened must persist watch history outside SourceResolve's request_cancel scope"
        );
        let _ = control_plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::OverlayWindowChanged {
                        media: Id(700),
                        generation: gen0,
                        window: OverlayWindow {
                            revision: Id(1),
                            start_ms: WireU64(0),
                            end_ms: WireU64(30_000),
                        },
                    },
                ),
                &mut host,
            )
            .unwrap();
        let dm_tasks: Vec<_> = host
            .inner
            .tasks
            .iter()
            .filter_map(|(_, t)| match t {
                Task::HttpStart {
                    url,
                    body_handle: Some(bid),
                    ..
                } if url.contains("/comment/list/7600001/v1/") => Some(*bid),
                _ => None,
            })
            .collect();
        assert_eq!(
            dm_tasks.len(),
            1,
            "MediaOpened + OverlayWindowChanged must deduplicate auto-danmaku to exactly 1 request"
        );
        let dm_body = std::str::from_utf8(host.recorded_blobs.get(&dm_tasks[0]).unwrap()).unwrap();
        assert!(
            dm_body.contains("\"book_id\":\"7598772971283008537\""),
            "auto-danmaku body must set book_id to series_id: {dm_body}"
        );

        let StreamSource::RandomAccess {
            size,
            context,
            resource_id,
        } = media.stream.source
        else {
            panic!("expected StreamSource::RandomAccess");
        };
        assert_eq!(size, Some(WireU64(mp4_case.expected_virtual_size)));
        let context_bytes = host
            .inner
            .blobs
            .get(&context.blob)
            .expect("transferred stream context blob")
            .clone();

        // Step 5: Feed emitted StreamContext.blob straight into an isolated Role::Stream instance
        // and verify byte-for-byte decrypted faststart MP4 output!
        let mut stream_plugin = HongguoPlugin::default();
        let mut shost = DualTestHost::default();
        assert!(
            stream_plugin
                .on_event(init_event(Role::Stream), &mut shost)
                .unwrap()
                .is_empty()
        );
        let sblob = shost.blob(&context_bytes).unwrap();
        assert!(
            stream_plugin
                .on_event(
                    HostEvent::StreamInit {
                        preview_bytes: None,
                        session: Id(99),
                        generation: Generation::default(),
                        context_blob: sblob,
                    },
                    &mut shost,
                )
                .unwrap()
                .is_empty()
        );

        let mut decrypted_full = Vec::new();
        let mut offset = 0u64;
        let mut rid = 1u64;
        while offset < mp4_case.expected_virtual_size {
            assert!(
                stream_plugin
                    .on_event(
                        HostEvent::StreamRead {
                            request_id: Id(rid),
                            generation: Generation::default(),
                            resource_id: resource_id.clone(),
                            offset: WireU64(offset),
                            len: 128,
                        },
                        &mut shost,
                    )
                    .unwrap()
                    .is_empty()
            );
            while let Some((op_id, task)) = shost.inner.pop_task() {
                match task {
                    Task::HttpStart { headers, .. } => {
                        let range_val = headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                            .map(|(_, v)| v.as_str())
                            .unwrap();
                        let (rs, re) = range_val
                            .strip_prefix("bytes=")
                            .unwrap()
                            .split_once('-')
                            .unwrap();
                        let s: usize = rs.parse().unwrap();
                        let e: usize = re.parse::<usize>().unwrap().min(encrypted_mp4.len() - 1);
                        let cr = format!("bytes {s}-{e}/{}", encrypted_mp4.len());
                        let cmds = deliver_http_response(
                            &mut stream_plugin,
                            &mut shost,
                            Generation::default(),
                            op_id,
                            206,
                            vec![("content-range".into(), cr)],
                            &encrypted_mp4[s..=e],
                            false,
                        );
                        assert!(cmds.is_empty());
                    }
                    other => panic!("unexpected stream task: {other:?}"),
                }
            }
            assert!(shost.failed.is_empty());
            let (_, bytes, eof) = shost.replied.pop().expect("stream reply");
            decrypted_full.extend_from_slice(&bytes);
            offset += bytes.len() as u64;
            assert_eq!(eof, offset == mp4_case.expected_virtual_size);
            rid += 1;
        }
        assert_eq!(
            decrypted_full, expected_plain_mp4,
            "end-to-end ControlStore -> StreamStore decrypted MP4 must match golden fixture byte-for-byte"
        );
    }

    #[test]
    fn danmaku_page_two_failure_preserves_page_one_cues_and_emits_overlay() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(DeviceSession {
            device_id: "3427596767620026".into(),
            install_id: "3427596767624122".into(),
            cdid: "00000000-0000-4000-8000-000000000002".into(),
            cookie: "store-region=cn-bj".into(),
            created_at_ms: 1_796_800_000_000,
            sticky_video_tab_host: None,
            sticky_host_until_ms: 0,
            profile_id: String::new(),
        });
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: "7777".into(),
            drama_title: "测试弹幕剧".into(),
            vid: "8888".into(),
            episode_index: 1,
            episode_count: 10,
            vertical: true,
            width: 1080,
            height: 1920,
            definition: "1080p".into(),
            codec: "hevc".into(),
            duration_secs: 90.0,
            paused: false,
            opened: true,
            ..NowPlayingState::default()
        });

        // OverlayWindowChanged without prior MediaOpened still launches auto-danmaku once.
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::OverlayWindowChanged {
                        media: Id(701),
                        generation: gen0,
                        window: OverlayWindow {
                            revision: Id(2),
                            start_ms: WireU64(0),
                            end_ms: WireU64(30_000),
                        },
                    },
                ),
                &mut host,
            )
            .unwrap();
        let dm1_idx = host
            .inner
            .tasks
            .iter()
            .position(|(_, t)| {
                matches!(t, Task::HttpStart { url, .. } if url.contains("/comment/list/8888/v1/"))
            })
            .expect("expected page-1 danmaku request");
        let (dm1_op, _) = host.inner.tasks.remove(dm1_idx).unwrap();

        // Page 1 returns 2 items + has_more = true -> spawns page 2.
        let page1_body = json!({
            "code": 0,
            "data": {
                "common_list_info": {
                    "has_more": true,
                    "cursor": "{\"end_offset_time\": 30000}"
                },
                "data_list": [
                    {
                        "comment": {
                            "common": { "status": 1, "content": { "text": "第一页弹幕A" } },
                            "expand": { "offset_time": 2000 },
                            "stat": { "digg_count": 12 }
                        }
                    },
                    {
                        "comment": {
                            "common": { "status": 1, "content": { "text": "第一页弹幕B" } },
                            "expand": { "offset_time": 5000 },
                            "stat": { "digg_count": 7 }
                        }
                    }
                ]
            }
        });
        let cmds = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            dm1_op,
            200,
            vec![],
            page1_body.to_string().as_bytes(),
            true,
        );
        assert!(cmds.is_empty());

        let dm2_idx = host
            .inner
            .tasks
            .iter()
            .position(|(_, t)| {
                matches!(t, Task::HttpStart { url, .. } if url.contains("/comment/list/8888/v1/"))
            })
            .expect("expected page-2 danmaku request");
        let (dm2_op, _) = host.inner.tasks.remove(dm2_idx).unwrap();

        // Page 2 fails with HTTP 500 -> page 1 cues must still be preserved and emitted!
        let cmds =
            deliver_http_response(&mut plugin, &mut host, gen0, dm2_op, 500, vec![], b"", true);
        assert_eq!(plugin.control.view_state().danmaku_count, 2);
        assert!(cmds.iter().any(|c| matches!(c,HostCommand::SetTimelineMeta{activity,heat,..} if heat.is_empty() && activity.len()==2 && activity[0].likes==12)));
        let cues_blob_id = cmds
            .iter()
            .find_map(|c| match c {
                HostCommand::SetTimedOverlay {
                    media: Id(701),
                    track,
                    window_revision: Id(2),
                    cues,
                    ..
                } if track == DANMAKU_TRACK_ID => Some(*cues),
                _ => None,
            })
            .expect("page-2 failure must still emit SetTimedOverlay with page-1 cues");
        let cues_json: Value =
            serde_json::from_slice(host.inner.blobs.get(&cues_blob_id).unwrap()).unwrap();
        assert_eq!(cues_json.as_array().unwrap().len(), 2);
    }

    #[test]
    fn toggle_danmaku_preserves_post_seek_overlay_generation_across_stale_events() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        let media_id = Id(42);
        let gen_seek0 = Generation {
            media: media_id,
            seek: Id(0),
            ..gen0
        };
        let gen_seek1 = Generation {
            seek: Id(1),
            ..gen_seek0
        };

        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: "7777".into(),
            drama_title: "测试弹幕剧".into(),
            vid: "8888".into(),
            episode_index: 1,
            episode_count: 10,
            vertical: true,
            width: 1080,
            height: 1920,
            definition: "1080p".into(),
            codec: "hevc".into(),
            duration_secs: 90.0,
            paused: false,
            opened: true,
            ..NowPlayingState::default()
        });
        plugin.control.danmaku_cache = Some(EpisodeDanmakuCache {
            activity: Vec::new(),
            vid: "8888".into(),
            cues: build_danmaku_cues(
                &[crate::state::DanmakuItem {
                    text: "seek 后弹幕仍然可控".into(),
                    offset_ms: 12_000,
                    likes: 10,
                }],
                90.0,
            ),
        });

        let snap = iris_plugin_sdk::api::v2::source::PlaybackSnapshot {
            media: Some(media_id),
            ..Default::default()
        };

        // 1. MediaOpened at seek=0.
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::MediaOpened {
                        generation: gen_seek0,
                        snapshot: snap.clone(),
                    },
                ),
                &mut host,
            )
            .unwrap();

        // 2. Host advances overlay_generation.seek to 1 on seek and sends OverlayWindowChanged.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::OverlayWindowChanged {
                        media: media_id,
                        generation: gen_seek1,
                        window: OverlayWindow {
                            revision: Id(3),
                            start_ms: WireU64(10_000),
                            end_ms: WireU64(40_000),
                        },
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                HostCommand::SetTimedOverlay {
                    media,
                    generation,
                    track,
                    window_revision: Id(3),
                    ..
                } if *media == media_id && *generation == gen_seek1 && track == DANMAKU_TRACK_ID
            )),
            "OverlayWindowChanged must emit SetTimedOverlay with seek=1"
        );

        // 3. Stale StateChanged arrives with window generation (seek=0).
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::StateChanged {
                        generation: gen_seek0,
                        snapshot: snap.clone(),
                    },
                ),
                &mut host,
            )
            .unwrap();

        // 4. Command(CMD_TOGGLE_DANMAKU) OFF arrives with window generation (seek=0) + snapshot.
        //    ClearTimedOverlay MUST still carry seek=1, NOT stale seek=0!
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::Command {
                        id: CMD_TOGGLE_DANMAKU.into(),
                        snapshot: Some(snap.clone()),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(!plugin.control.persisted_state().settings.danmaku_enabled);
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                HostCommand::ClearTimedOverlay {
                    media,
                    generation,
                    track,
                } if *media == media_id
                    && *generation == gen_seek1
                    && generation.seek == Id(1)
                    && track == DANMAKU_TRACK_ID
            )),
            "ClearTimedOverlay after seek must carry seek=1, got {cmds:?}"
        );

        // 5. Action(CMD_TOGGLE_DANMAKU) ON arrives with window generation (seek=0) + snapshot.
        //    SetTimedOverlay MUST restore cues with seek=1!
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::Action {
                        id: CMD_TOGGLE_DANMAKU.into(),
                        value: None,
                        snapshot: Some(snap.clone()),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(plugin.control.persisted_state().settings.danmaku_enabled);
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                HostCommand::SetTimedOverlay {
                    media,
                    generation,
                    track,
                    window_revision: Id(3),
                    ..
                } if *media == media_id
                    && *generation == gen_seek1
                    && generation.seek == Id(1)
                    && track == DANMAKU_TRACK_ID
            )),
            "SetTimedOverlay when re-enabling danmaku after seek must carry seek=1, got {cmds:?}"
        );

        // 6. Disabling via MODAL_SETTINGS_ID after seek also clears with seek=1.
        let mut settings_vals = BTreeMap::new();
        settings_vals.insert("danmaku_enabled".into(), "false".into());
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::ModalSubmit {
                        id: MODAL_SETTINGS_ID.into(),
                        values: settings_vals,
                        action: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                HostCommand::ClearTimedOverlay {
                    media,
                    generation,
                    track,
                } if *media == media_id
                    && *generation == gen_seek1
                    && track == DANMAKU_TRACK_ID
            )),
            "MODAL_SETTINGS_ID disabling danmaku after seek must clear with seek=1, got {cmds:?}"
        );

        // 7. MediaClosed clears overlay_generation so subsequent toggle emits no ClearTimedOverlay.
        plugin.control.persisted.settings.danmaku_enabled = true;
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::MediaClosed {
                        generation: gen_seek0,
                    },
                ),
                &mut host,
            )
            .unwrap();
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen_seek0,
                    HostEvent::Command {
                        id: CMD_TOGGLE_DANMAKU.into(),
                        snapshot: None,
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, HostCommand::ClearTimedOverlay { .. })),
            "MediaClosed must clear overlay_generation"
        );
    }

    /// Encodes a 32-char hex key into a valid Hongguo `spade_a` Base64 string whose
    /// `derive_spade_key` recovers the exact 16-byte key.
    fn make_spade_token_for_hex_key(hex_key: &str) -> String {
        assert_eq!(hex_key.len(), 32);
        let mut plain = [0u8; 33];
        plain[1..33].copy_from_slice(hex_key.as_bytes());
        let mut enc = [0u8; 33];
        let mut a = 0x55u8;
        let mut b = 0xfau8;
        for i in 0..33 {
            let prev = if (i & 1) == 1 { a } else { b };
            let pop = (i as u32).count_ones() as u8;
            let diff = plain[i].wrapping_sub(0xebu8.wrapping_sub(pop));
            let old = diff ^ prev;
            enc[i] = old;
            if (i & 1) == 1 {
                a = old;
            } else {
                b = old;
            }
        }
        let raw0 = 48u8 ^ enc[0] ^ enc[1];
        let mut raw = Vec::with_capacity(34);
        raw.push(raw0);
        raw.extend_from_slice(&enc);
        STANDARD.encode(raw)
    }
    // -----------------------------------------------------------------------
    // Library navigation, QR login and cloud favorites
    // -----------------------------------------------------------------------

    const SESSION_COOKIE: &str = "sess-7Hq2Lx9";
    const CSRF_COOKIE: &str = "csrf-K3v8Pz1";
    const QR_TOKEN: &str = "qrtok-5Rw1";

    struct HttpCall {
        op: Id,
        url: String,
        headers: Vec<(String, String)>,
        follow_redirects: bool,
        body: Option<String>,
        body_bytes: Option<Vec<u8>>,
    }

    fn send(
        plugin: &mut HongguoPlugin,
        host: &mut DualTestHost,
        gen0: Generation,
        event: HostEvent<Value>,
    ) -> Vec<HostCommand> {
        plugin.on_event(scoped_event(1, gen0, event), host).unwrap()
    }

    fn action(id: &str) -> HostEvent<Value> {
        HostEvent::Action {
            id: id.into(),
            value: None,
            snapshot: None,
        }
    }

    fn command(id: &str) -> HostEvent<Value> {
        HostEvent::Command {
            id: id.into(),
            snapshot: None,
        }
    }

    fn submit(id: &str, pairs: &[(&str, &str)]) -> HostEvent<Value> {
        HostEvent::ModalSubmit {
            id: id.into(),
            values: pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            action: None,
        }
    }

    fn opens_modal(cmds: &[HostCommand], id: &str) -> bool {
        cmds.iter()
            .any(|c| matches!(c, HostCommand::OpenModal { modal } if modal.id == id))
    }

    fn closes_modal(cmds: &[HostCommand], id: &str) -> bool {
        cmds.iter()
            .any(|c| matches!(c, HostCommand::CloseModal { id: Some(closed) } if closed == id))
    }

    fn toasts(cmds: &[HostCommand]) -> Vec<String> {
        cmds.iter()
            .filter_map(|c| match c {
                HostCommand::ShowToast { message } => Some(message.clone()),
                _ => None,
            })
            .collect()
    }

    fn count_http(host: &DualTestHost, needle: &str) -> usize {
        host.inner
            .tasks
            .iter()
            .filter(|(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains(needle)))
            .count()
    }

    /// Takes the queued `HttpStart` whose URL contains `needle`.
    fn take_http(host: &mut DualTestHost, needle: &str) -> HttpCall {
        let idx = host
            .inner
            .tasks
            .iter()
            .position(|(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains(needle)))
            .unwrap_or_else(|| panic!("no HttpStart for {needle}"));
        let Some((
            op,
            Task::HttpStart {
                url,
                headers,
                follow_redirects,
                body_handle,
                ..
            },
        )) = host.inner.tasks.remove(idx)
        else {
            unreachable!()
        };
        let body_bytes = body_handle.and_then(|h| host.recorded_blobs.get(&h).cloned());
        let body = body_bytes
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        HttpCall {
            op,
            url,
            headers,
            follow_redirects,
            body,
            body_bytes,
        }
    }

    fn cookie_header(call: &HttpCall) -> &str {
        call.headers
            .iter()
            .find(|(k, _)| k == "Cookie")
            .map_or("", |(_, v)| v.as_str())
    }

    /// Delivers only a response head: login hops never read a body.
    fn deliver_http_head(
        plugin: &mut HongguoPlugin,
        host: &mut DualTestHost,
        gen0: Generation,
        op_id: Id,
        status: u16,
        headers: Vec<(String, String)>,
    ) -> Vec<HostCommand> {
        let event = completed_ok(
            op_id,
            json!({
                "state": "response",
                "stream_handle": Id(8000 + op_id.0),
                "status": status,
                "url": "https://hongguoduanju.com/",
                "headers": headers,
                "written": null
            }),
        );
        send(plugin, host, gen0, event)
    }

    fn take_secret_write(host: &mut DualTestHost) -> (Id, Option<String>) {
        let idx = host
            .inner
            .tasks
            .iter()
            .position(|(_, t)| matches!(t, Task::SecretWrite { .. }))
            .expect("expected SecretWrite");
        let Some((op, Task::SecretWrite { bucket, key, value })) = host.inner.tasks.remove(idx)
        else {
            unreachable!()
        };
        assert!(matches!(bucket, CredentialBucket::Plugin));
        assert_eq!(key, ACCOUNT_SECRET_KEY);
        (op, value)
    }

    fn login_stage(plugin: &HongguoPlugin) -> LoginStage {
        plugin
            .control
            .view
            .login
            .as_ref()
            .expect("login view")
            .stage
    }

    fn test_device() -> DeviceSession {
        DeviceSession {
            device_id: "3427596767620026".into(),
            install_id: "3427596767624122".into(),
            cdid: "00000000-0000-4000-8000-000000000001".into(),
            cookie: "store-region=cn-bj".into(),
            created_at_ms: 1_796_800_000_000,
            sticky_video_tab_host: None,
            sticky_host_until_ms: 0,
            profile_id: String::new(),
        }
    }

    fn logged_in_plugin() -> (HongguoPlugin, DualTestHost, Generation) {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(test_device());
        plugin.control.persisted.account = Some(AccountProfile {
            uid: "42".into(),
            name: "小红".into(),
            logged_in_at_ms: 1,
        });
        plugin.control.credential = Some(StoredCredential {
            uid: "42".into(),
            cookie: format!("sessionid={SESSION_COOKIE}"),
            token: None,
        });
        plugin.control.view.cloud.ready = true;
        let _ = host.inner.take_all_tasks();
        (plugin, host, gen0)
    }

    /// Runs a QR login from the 扫码登录 button up to the secret-store write of the credential.
    fn login_until_secret_write(
        plugin: &mut HongguoPlugin,
        host: &mut DualTestHost,
        gen0: Generation,
        seen: &mut Vec<HostCommand>,
    ) -> Id {
        let cmds = send(plugin, host, gen0, action(ACT_LOGIN));
        assert!(opens_modal(&cmds, MODAL_LOGIN_ID));
        seen.extend(cmds);
        let qr = take_http(host, "/passport/web/get_qrcode/");
        assert!(cookie_header(&qr).is_empty());
        let png = STANDARD.encode(crate::account::qr::tests::sample_qr_png());
        let body = format!(
            r#"{{"data":{{"token":"{QR_TOKEN}","qrcode":"data:image/png;base64,{png}","error_code":0}},"message":"success"}}"#
        );
        seen.extend(deliver_http_response(
            plugin,
            host,
            gen0,
            qr.op,
            200,
            vec![(
                "set-cookie".into(),
                format!("passport_csrf_token={CSRF_COOKIE}; Path=/"),
            )],
            body.as_bytes(),
            true,
        ));
        assert_eq!(login_stage(plugin), LoginStage::Waiting);
        assert_eq!(
            plugin.control.view.login.as_ref().unwrap().qr_rows.len(),
            21
        );

        // The modal timer polls with the token and the jar; ticks never stack polls.
        seen.extend(send(plugin, host, gen0, action(ACT_LOGIN_POLL)));
        seen.extend(send(plugin, host, gen0, action(ACT_LOGIN_POLL)));
        assert_eq!(count_http(host, "check_qrconnect"), 1);
        let poll = take_http(host, "check_qrconnect");
        assert!(poll.url.contains(&format!("token={QR_TOKEN}")));
        assert!(cookie_header(&poll).contains(CSRF_COOKIE));
        seen.extend(deliver_http_response(
            plugin,
            host,
            gen0,
            poll.op,
            200,
            vec![],
            br#"{"data":{"status":"2"},"message":"success"}"#,
            true,
        ));
        assert_eq!(login_stage(plugin), LoginStage::Scanned);

        seen.extend(send(plugin, host, gen0, action(ACT_LOGIN_POLL)));
        let poll = take_http(host, "check_qrconnect");
        seen.extend(deliver_http_response(
            plugin,
            host,
            gen0,
            poll.op,
            200,
            vec![],
            br#"{"data":{"status":"3","redirect_url":"https://hongguoduanju.com/passport/sso/cb/?ticket=t9"},"message":"success"}"#,
            true,
        ));
        assert_eq!(login_stage(plugin), LoginStage::Confirming);

        // Redirects are followed by hand, so every hop's Set-Cookie lands in the jar.
        let hop = take_http(host, "/passport/sso/cb/?ticket=t9");
        assert!(!hop.follow_redirects);
        seen.extend(deliver_http_head(
            plugin,
            host,
            gen0,
            hop.op,
            302,
            vec![
                (
                    "set-cookie".into(),
                    format!("sessionid={SESSION_COOKIE}; Path=/; Domain=.hongguoduanju.com"),
                ),
                ("location".into(), "/".into()),
            ],
        ));
        let hop = take_http(host, "https://hongguoduanju.com/");
        assert_eq!(hop.url, "https://hongguoduanju.com/");
        assert!(!hop.follow_redirects);
        assert!(cookie_header(&hop).contains(SESSION_COOKIE));
        seen.extend(deliver_http_head(plugin, host, gen0, hop.op, 200, vec![]));

        let info = take_http(host, "/passport/account/info/v2/");
        assert!(cookie_header(&info).contains(SESSION_COOKIE));
        seen.extend(deliver_http_response(
            plugin,
            host,
            gen0,
            info.op,
            200,
            vec![],
            r#"{"data":{"user_id_str":"42","name":"小红"},"message":"success"}"#.as_bytes(),
            true,
        ));

        // The credential goes to the secret store; nothing is committed before the host stored it.
        let (op, value) = take_secret_write(host);
        assert!(value.as_deref().is_some_and(|v| v.contains(SESSION_COOKIE)));
        assert!(plugin.control.persisted.account.is_none());
        assert!(plugin.control.credential.is_none());
        op
    }

    #[test]
    fn qr_login_follows_redirects_and_keeps_the_credential_out_of_plugin_state() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.settings.cloud_sync = false;
        let mut seen = send(&mut plugin, &mut host, gen0, command(CMD_SETTINGS));
        assert!(opens_modal(&seen, MODAL_SETTINGS_ID));
        let _ = host.inner.take_all_tasks();

        let op = login_until_secret_write(&mut plugin, &mut host, gen0, &mut seen);
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            completed_ok(op, json!({ "stored": true, "revision": "2" })),
        );
        assert!(opens_modal(&cmds, MODAL_SETTINGS_ID), "back to settings");
        assert_eq!(toasts(&cmds), vec!["已登录红果账号".to_string()]);
        seen.extend(cmds);
        assert_eq!(plugin.control.modal, ModalKind::Settings);
        assert!(plugin.control.view.login.is_none());
        assert!(plugin.control.credential.is_some());
        assert_eq!(
            plugin
                .control
                .persisted
                .account
                .as_ref()
                .map(|a| a.uid.as_str()),
            Some("42")
        );

        // Plugin state keeps the profile only; no state write or command carries a secret.
        let writes: Vec<String> = host
            .inner
            .tasks
            .iter()
            .filter_map(|(_, t)| match t {
                Task::StateWrite { value: Some(v), .. } => Some(v.clone()),
                _ => None,
            })
            .collect();
        assert!(writes.iter().any(|v| v.contains("小红")));
        let leaks = |s: &str| {
            [SESSION_COOKIE, CSRF_COOKIE, QR_TOKEN]
                .iter()
                .any(|x| s.contains(x))
        };
        assert!(!writes.iter().any(|v| leaks(v)));
        assert!(!seen.iter().any(|c| leaks(&format!("{c:?}"))));

        // Logout keeps local data, clears the secret and ends the web session best-effort.
        let cmds = send(&mut plugin, &mut host, gen0, action(ACT_LOGOUT));
        assert_eq!(
            toasts(&cmds),
            vec!["已退出红果账号，本机的收藏和观看记录都还在".to_string()]
        );
        assert!(plugin.control.persisted.account.is_none());
        assert!(plugin.control.credential.is_none());
        assert_eq!(take_secret_write(&mut host).1, None);
        assert!(!take_http(&mut host, "/passport/web/logout/").follow_redirects);
    }

    #[test]
    fn login_cancelled_while_saving_removes_the_stored_credential() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.settings.cloud_sync = false;
        let op = login_until_secret_write(&mut plugin, &mut host, gen0, &mut Vec::new());

        let _ = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::ModalCancel {
                id: MODAL_LOGIN_ID.into(),
            },
        );
        assert_eq!(plugin.control.modal, ModalKind::None);
        assert!(plugin.control.view.login.is_none());
        let _ = send(
            &mut plugin,
            &mut host,
            gen0,
            completed_ok(op, json!({ "stored": true, "revision": "2" })),
        );
        assert!(plugin.control.persisted.account.is_none());
        assert!(plugin.control.credential.is_none());
        assert_eq!(
            take_secret_write(&mut host).1,
            None,
            "the orphan is removed"
        );
    }

    #[test]
    fn login_cancel_returns_to_the_modal_it_was_opened_from() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        let _ = send(&mut plugin, &mut host, gen0, command(CMD_SETTINGS));
        let cmds = send(&mut plugin, &mut host, gen0, action(ACT_LOGIN));
        assert!(opens_modal(&cmds, MODAL_LOGIN_ID));
        assert_eq!(count_http(&host, "/passport/web/get_qrcode/"), 1);

        // Esc on the QR modal goes back to settings and drops the attempt's requests.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::ModalCancel {
                id: MODAL_LOGIN_ID.into(),
            },
        );
        assert!(opens_modal(&cmds, MODAL_SETTINGS_ID));
        assert_eq!(plugin.control.modal, ModalKind::Settings);
        assert!(plugin.control.login.is_none());
        assert!(
            plugin
                .control
                .in_flight_http
                .values()
                .all(|j| !j.kind.is_login())
        );

        // The 取消 button from a login opened without a modal just closes it.
        let _ = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::ModalCancel {
                id: MODAL_SETTINGS_ID.into(),
            },
        );
        let _ = send(&mut plugin, &mut host, gen0, action(ACT_LOGIN));
        let cmds = send(&mut plugin, &mut host, gen0, action(ACT_LOGIN_CANCEL));
        assert!(closes_modal(&cmds, MODAL_LOGIN_ID));
        assert_eq!(plugin.control.modal, ModalKind::None);
    }

    #[test]
    fn favorites_mirror_to_the_bookshelf_until_the_login_expires() {
        let (mut plugin, mut host, gen0) = logged_in_plugin();
        let fav = format!("{ACT_PREFIX_FAV}7001");
        let ack = br#"{"code":0,"message":"success","data":{}}"#;

        let cmds = send(&mut plugin, &mut host, gen0, action(&fav));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::ShowOsd { message } if message == "已收藏"))
        );
        let call = take_http(&mut host, "/bookshelf/video/update/");
        assert!(cookie_header(&call).contains(SESSION_COOKIE));
        let body = call.body.unwrap_or_default();
        assert!(body.contains(r#""book_id":"7001""#));
        assert!(body.contains(r#""video_shelf_operate_type":0"#));
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            call.op,
            200,
            vec![],
            ack,
            true,
        );
        assert!(
            plugin
                .control
                .persisted
                .favorites
                .iter()
                .any(|f| f.series_id == "7001" && f.synced)
        );

        // Removing a synced favorite removes it from the bookshelf too.
        let _ = send(&mut plugin, &mut host, gen0, action(&fav));
        assert_eq!(
            plugin.control.persisted.pending_unfavorites,
            vec!["7001".to_string()]
        );
        let call = take_http(&mut host, "/bookshelf/video/update/");
        assert!(
            call.body
                .unwrap_or_default()
                .contains(r#""video_shelf_operate_type":1"#)
        );
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            call.op,
            200,
            vec![],
            ack,
            true,
        );
        assert!(plugin.control.persisted.pending_unfavorites.is_empty());

        // An expired login asks for a new scan and pauses uploads; local favorites stay.
        let _ = send(&mut plugin, &mut host, gen0, action(&fav));
        let call = take_http(&mut host, "/bookshelf/video/update/");
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            call.op,
            200,
            vec![],
            br#"{"code":101144,"message":"need login"}"#,
            true,
        );
        assert!(plugin.control.view.cloud.relogin);
        assert_eq!(
            plugin.control.view.cloud.error.as_deref(),
            Some(RELOGIN_MESSAGE)
        );
        assert!(plugin.control.persisted.is_favorite("7001"));
        let _ = send(
            &mut plugin,
            &mut host,
            gen0,
            action(&format!("{ACT_PREFIX_FAV}7002")),
        );
        assert!(plugin.control.persisted.is_favorite("7002"));
        assert_eq!(count_http(&host, "/bookshelf/"), 0);
    }

    fn three_episode_detail() -> DramaDetail {
        episode_detail(3)
    }

    fn episode_detail(count: u32) -> DramaDetail {
        DramaDetail {
            series_id: "7598772971283008537".into(),
            title: "续播测试剧".into(),
            episodes: (1..=count)
                .map(|i| EpisodeInfo {
                    vid: format!("760000{i}"),
                    index: i,
                    duration_secs: 90.0,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn viewport_bindings_open_the_expected_episode_and_drama() {
        let (mut plugin, mut host, generation) = boot_control_plugin();
        let detail = three_episode_detail();
        let sid = detail.series_id.clone();
        plugin.control.cache_detail(detail);
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: sid.clone(),
            vid: "7600002".into(),
            ..Default::default()
        });
        plugin.control.view.page = SidebarPage::Discover;
        plugin.control.view.active_tab = NavTab::Search;
        plugin.control.view.search_items = ["100", sid.as_str(), "200"]
            .into_iter()
            .map(|id| DramaSummary {
                series_id: id.into(),
                title: id.into(),
                ..Default::default()
            })
            .collect();
        use iris_plugin_sdk::ViewportGesture::*;
        let manifest: iris_plugin_sdk::api::v2::Manifest =
            serde_json::from_str(include_str!("../plugin.json")).unwrap();
        assert_eq!(
            manifest.viewport_gestures[&DoubleClick],
            CMD_TOGGLE_FAVORITE
        );
        for (g, expected) in [
            (SwipeUp, episode_entry_id(&sid, "7600003")),
            (SwipeDown, episode_entry_id(&sid, "7600001")),
            (SwipeLeft, drama_entry_id("200")),
            (SwipeRight, drama_entry_id("100")),
        ] {
            let cmds = plugin
                .on_event(
                    scoped_event(1, generation, command(&manifest.viewport_gestures[&g])),
                    &mut host,
                )
                .unwrap();
            let entries = cmds
                .iter()
                .filter_map(|cmd| {
                    if let HostCommand::OpenSourceEntry { entry_id, .. } = cmd {
                        Some(entry_id)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(entries, vec![&expected]);
        }
    }

    #[test]
    fn media_opened_preloads_fresh_neighbors_in_swipe_order_without_opening_them() {
        let (mut plugin, mut host, generation) = boot_control_plugin();
        let detail = three_episode_detail();
        plugin.control.cache_detail(detail.clone());
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: detail.series_id.clone(),
            vid: detail.episodes[1].vid.clone(),
            episode_index: 2,
            ..Default::default()
        });
        let now = plugin.control.now_ms(&mut host);
        for ep in &detail.episodes {
            let model = ResolvedPlayModel {
                video_id: ep.vid.clone(),
                duration_secs: 90.,
                url_expire_secs: 0,
                fallback_api_url: None,
                candidates: vec![crate::api::parser::StreamCandidate {
                    main_url: format!("https://v3.fqnovelvod.com/{}.mp4", ep.index),
                    backup_url: None,
                    definition: "720p".into(),
                    codec: "h264".into(),
                    width: 720,
                    height: 1280,
                    size: None,
                    bitrate: 1000,
                    spade_a: None,
                    kid: None,
                    encrypted: false,
                }],
            };
            plugin.control.cache_play_model(ep.vid.clone(), model, now);
        }
        let commands = plugin
            .on_event(
                scoped_event(
                    1,
                    generation,
                    HostEvent::MediaOpened {
                        generation,
                        snapshot: iris_plugin_sdk::api::v2::source::PlaybackSnapshot {
                            media: Some(Id(700)),
                            ..Default::default()
                        },
                    },
                ),
                &mut host,
            )
            .unwrap();
        let videos = commands
            .iter()
            .find_map(|cmd| match cmd {
                HostCommand::PreloadVideos {
                    videos,
                    swipe_targets,
                } => {
                    assert_eq!(swipe_targets.get(&SwipeUp), Some(&0));
                    assert_eq!(swipe_targets.get(&SwipeDown), Some(&1));
                    Some(videos)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            videos.iter().map(|v| v.url.as_str()).collect::<Vec<_>>(),
            [
                "https://v3.fqnovelvod.com/3.mp4",
                "https://v3.fqnovelvod.com/1.mp4"
            ]
        );
        assert!(
            videos
                .iter()
                .all(|v| v.headers == media_download_headers() && v.origin_grant.is_none())
        );
        assert!(
            !commands
                .iter()
                .any(|cmd| matches!(cmd, HostCommand::OpenSourceEntry { .. }))
        );
        assert!(
            plugin
                .control
                .episode_preloads(&detail, now + PLAY_MODEL_FALLBACK_TTL_MS)
                .is_empty()
        );
        use iris_plugin_sdk::api::v2::ViewportGesture::{SwipeDown, SwipeUp};
        for (video, direction) in videos.iter().zip([SwipeUp, SwipeDown]) {
            let (gesture, _, _) = plugin.control.preview_target(&video.url, now).unwrap();
            assert_eq!(gesture, direction);
        }
        let emitted = plugin
            .on_event(
                scoped_event(
                    1,
                    generation,
                    HostEvent::VideoPreloaded {
                        preload_id: Id(820),
                        resource: videos[0].clone(),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(emitted.is_empty());
        let header = take_http(&mut host, "/3.mp4");
        assert!(
            header
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("range") && v == "bytes=0-524287")
        );
        plugin.control.view.now_playing.as_mut().unwrap().vid = detail.episodes[0].vid.clone();
        assert!(plugin.control.preview_target(&videos[0].url, now).is_none());
        let stale = deliver_http_response(
            &mut plugin,
            &mut host,
            generation,
            header.op,
            206,
            vec![("Content-Range".into(), "bytes 0-3/20".into())],
            b"data",
            true,
        );
        assert!(!stale.iter().any(|c| matches!(
            c,
            HostCommand::PredecodeVideo { .. } | HostCommand::ResolveStream { .. }
        )));
        let first = plugin.control.episode_preloads(&detail, now);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].1.url, "https://v3.fqnovelvod.com/2.mp4");
    }

    fn batch_body(episodes: &[EpisodeInfo]) -> Vec<u8> {
        let mut models = json!({});
        for ep in episodes {
            let vid = &ep.vid;
            models[vid] = json!({"video_model":json!({
                "video_id":vid, "video_duration":90.0, "video_list":[
                    {"definition":"720p","codec_type":"h264","main_url":format!("https://v3.fqnovelvod.com/{vid}.mp4")}
                ]
            }).to_string()});
        }
        serde_json::to_vec(&json!({"code":0,"data":{"1004":models}})).unwrap()
    }

    #[test]
    fn link_lookahead_survives_handoff_without_restarting_or_notifying_the_old_episode() {
        use iris_plugin_sdk::ViewportGesture::{SwipeDown, SwipeUp};
        const ENDPOINT: &str = "/multi_video_model/player/v1";
        let (mut plugin, mut host, generation) = boot_control_plugin();
        let detail = episode_detail(12);
        let mut device = test_device();
        device.sticky_video_tab_host = Some(VIDEO_TAB_HOSTS[0].into());
        device.sticky_host_until_ms = u64::MAX;
        plugin.control.persisted.device = Some(device);
        plugin.control.cache_detail(detail.clone());
        let now = plugin.control.now_ms(&mut host);
        for ep in &detail.episodes[..5] {
            let (model, _) =
                parse_player_v5_batch_response(&batch_body(std::slice::from_ref(ep)), &ep.vid, &[])
                    .unwrap();
            plugin.control.cache_play_model(ep.vid.clone(), model, now);
        }
        let open = |plugin: &mut HongguoPlugin, host: &mut DualTestHost, index: u64| {
            let generation = Generation {
                media: Id(index),
                ..generation
            };
            plugin.control.view.now_playing = Some(NowPlayingState {
                series_id: detail.series_id.clone(),
                vid: detail.episodes[index as usize - 1].vid.clone(),
                episode_index: index as u32,
                ..Default::default()
            });
            send(
                plugin,
                host,
                generation,
                HostEvent::MediaOpened {
                    generation,
                    snapshot: iris_plugin_sdk::api::v2::source::PlaybackSnapshot {
                        media: Some(Id(100 + index)),
                        ..Default::default()
                    },
                },
            )
        };
        for index in 1..=4 {
            let commands = open(&mut plugin, &mut host, index);
            let (videos, targets) = commands
                .iter()
                .find_map(|cmd| match cmd {
                    HostCommand::PreloadVideos {
                        videos,
                        swipe_targets,
                    } => Some((videos, swipe_targets)),
                    _ => None,
                })
                .unwrap();
            let current = Generation {
                media: Id(index),
                ..generation
            };
            let notify = |plugin: &mut HongguoPlugin, host: &mut DualTestHost, gesture| {
                let pos = usize::from(targets[&gesture]);
                send(
                    plugin,
                    host,
                    current,
                    HostEvent::VideoPreloaded {
                        preload_id: Id(1000 + 2 * index + pos as u64),
                        resource: videos[pos].clone(),
                    },
                );
            };
            if index > 1 {
                notify(&mut plugin, &mut host, SwipeDown);
            }
            assert_eq!(count_http(&host, ENDPOINT), usize::from(index > 3));
            notify(&mut plugin, &mut host, SwipeUp);
            assert_eq!(count_http(&host, ENDPOINT), usize::from(index >= 3));
        }
        let request = take_http(&mut host, ENDPOINT);
        let HttpJobKind::PreloadEpisodes { batch, .. } =
            &plugin.control.in_flight_http[&request.op].kind
        else {
            panic!("expected a link batch")
        };
        assert_eq!(
            batch,
            &detail.episodes[5..10]
                .iter()
                .map(|ep| ep.vid.clone())
                .collect::<Vec<_>>()
        );
        // A reply can arrive after the generation bump, before MediaOpened.
        let new_generation = Generation {
            media: Id(5),
            ..generation
        };
        plugin.control.view.now_playing.as_mut().unwrap().opened = false;
        let response = deliver_http_response(
            &mut plugin,
            &mut host,
            new_generation,
            request.op,
            200,
            vec![],
            &batch_body(&detail.episodes[5..10]),
            true,
        );
        assert!(!response.iter().any(|c| matches!(
            c,
            HostCommand::PreloadVideos { .. } | HostCommand::OpenSourceEntry { .. }
        )));
        assert!(
            detail.episodes[5..10]
                .iter()
                .all(|ep| plugin.control.get_cached_play_model(&ep.vid, now).is_some())
        );
        let cmds = open(&mut plugin, &mut host, 5);
        assert!(cmds.iter().any(|cmd| matches!(cmd,
            HostCommand::PreloadVideos { videos, .. }
                if videos.len() == 2 && videos[0].url.ends_with("7600006.mp4")
                    && videos[1].url.ends_with("7600004.mp4")
        )));
        assert_eq!(count_http(&host, ENDPOINT), 0);
    }

    #[test]
    fn reverse_link_refill_keeps_the_ready_neighbor_and_closes_with_its_window() {
        let (mut plugin, mut host, generation) = boot_control_plugin();
        let detail = episode_detail(12);
        let mut device = test_device();
        device.sticky_video_tab_host = Some(VIDEO_TAB_HOSTS[0].into());
        device.sticky_host_until_ms = u64::MAX;
        plugin.control.persisted.device = Some(device);
        plugin.control.cache_detail(detail.clone());
        let now = plugin.control.now_ms(&mut host);
        for ep in &detail.episodes[6..] {
            let (model, _) =
                parse_player_v5_batch_response(&batch_body(std::slice::from_ref(ep)), &ep.vid, &[])
                    .unwrap();
            plugin.control.cache_play_model(ep.vid.clone(), model, now);
        }
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: detail.series_id.clone(),
            vid: detail.episodes[6].vid.clone(),
            episode_index: 7,
            ..Default::default()
        });
        let cmds = send(
            &mut plugin,
            &mut host,
            generation,
            HostEvent::MediaOpened {
                generation,
                snapshot: iris_plugin_sdk::api::v2::source::PlaybackSnapshot {
                    media: Some(Id(700)),
                    ..Default::default()
                },
            },
        );
        assert!(cmds.iter().any(
            |cmd| matches!(cmd, HostCommand::PreloadVideos { videos, .. }
            if videos.len() == 1 && videos[0].url.ends_with("7600008.mp4"))
        ));
        let call = take_http(&mut host, "/multi_video_model/player/v1");
        let HttpJobKind::PreloadEpisodes { batch, .. } =
            &plugin.control.in_flight_http[&call.op].kind
        else {
            panic!("expected a link batch")
        };
        assert_eq!(
            batch,
            &detail.episodes[1..6]
                .iter()
                .rev()
                .map(|ep| ep.vid.clone())
                .collect::<Vec<_>>()
        );
        for window in [Id(2), Id(1)] {
            plugin
                .on_event(HostEvent::WindowClosed { window }, &mut host)
                .unwrap();
            assert_eq!(host.inner.closed.contains(&call.op), window == Id(1));
        }
        assert!(!plugin.control.in_flight_http.contains_key(&call.op));
    }

    #[test]
    fn missing_neighbor_refills_without_opening_or_overwriting_a_later_episode() {
        let (mut plugin, mut host, generation) = boot_control_plugin();
        let detail = three_episode_detail();
        let mut device = test_device();
        device.sticky_video_tab_host = Some(VIDEO_TAB_HOSTS[0].to_string());
        device.sticky_host_until_ms = u64::MAX;
        plugin.control.persisted.device = Some(device);
        plugin.control.cache_detail(detail.clone());
        let vid = &detail.episodes[0].vid;
        let next = &detail.episodes[1].vid;
        let body = batch_body(&detail.episodes[..2]);
        let (model, _) = parse_player_v5_batch_response(&body, vid, &[]).unwrap();
        let now = plugin.control.now_ms(&mut host);
        plugin.control.cache_play_model(vid.clone(), model, now);
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: detail.series_id.clone(),
            vid: vid.clone(),
            episode_index: 1,
            ..Default::default()
        });
        for stale in [false, true] {
            plugin.control.evict_cached_play_model(next);
            let commands = plugin
                .on_event(
                    scoped_event(
                        1,
                        generation,
                        HostEvent::MediaOpened {
                            generation,
                            snapshot: iris_plugin_sdk::api::v2::source::PlaybackSnapshot {
                                media: Some(Id(9)),
                                ..Default::default()
                            },
                        },
                    ),
                    &mut host,
                )
                .unwrap();
            assert!(!commands.iter().any(|cmd| matches!(
                cmd,
                HostCommand::OpenSourceEntry { .. } | HostCommand::PreloadVideos { .. }
            )));
            let call = take_http(&mut host, "/multi_video_model/player/v1");
            if stale {
                plugin.control.view.now_playing.as_mut().unwrap().vid = next.clone();
            }
            let out = deliver_http_response(
                &mut plugin,
                &mut host,
                generation,
                call.op,
                200,
                vec![],
                &body,
                true,
            );
            assert_eq!(
                plugin.control.get_cached_play_model(next, now).is_some(),
                !stale
            );
            assert_eq!(
                out.iter().any(
                    |cmd| matches!(cmd, HostCommand::PreloadVideos {videos,..} if videos.len()==1)
                ),
                !stale
            );
        }
    }

    #[test]
    fn episode_commands_follow_the_series_without_wrapping_or_opening_the_host_queue() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        let detail = three_episode_detail();
        plugin.control.cache_detail(detail.clone());
        for (current, id, expected) in [
            (1, CMD_PREV_EPISODE, None),
            (1, CMD_NEXT_EPISODE, Some(2)),
            (2, CMD_PREV_EPISODE, Some(1)),
            (2, CMD_NEXT_EPISODE, Some(3)),
            (3, CMD_NEXT_EPISODE, None),
        ] {
            plugin.control.view.now_playing = Some(NowPlayingState {
                series_id: detail.series_id.clone(),
                vid: format!("760000{current}"),
                episode_index: current,
                ..Default::default()
            });
            let out = plugin
                .on_event(scoped_event(1, gen0, command(id)), &mut host)
                .unwrap();
            assert!(
                !out.iter()
                    .any(|c| matches!(c, HostCommand::OpenNext | HostCommand::OpenPrevious))
            );
            let targets: Vec<_> = out
                .iter()
                .filter_map(|c| match c {
                    HostCommand::OpenSourceEntry {
                        source_id,
                        entry_id,
                        ..
                    } => {
                        assert_eq!(source_id, SOURCE_ID);
                        Some(entry_id.clone())
                    }
                    _ => None,
                })
                .collect();
            let entries: Vec<_> = expected
                .into_iter()
                .map(|i| episode_entry_id(&detail.series_id, &format!("760000{i}")))
                .collect();
            assert_eq!(targets, entries);
            if expected.is_none() {
                assert!(out.iter().any(|c| matches!(c, HostCommand::ShowOsd { .. })));
            }
        }
    }

    #[test]
    fn resume_point_continues_saved_episode_or_moves_past_finished_one() {
        let detail = three_episode_detail();
        let mut hist = HistoryEntry {
            series_id: detail.series_id.clone(),
            last_vid: "7600002".into(),
            last_episode_index: 2,
            last_position_ms: 40_000,
            ..Default::default()
        };
        let (ep, start) = resume_point(&hist, &detail).unwrap();
        assert_eq!((ep.index, start), (2, 40.0));

        // Watched to the end: the next episode from the start.
        hist.last_position_ms = 88_000;
        let (ep, start) = resume_point(&hist, &detail).unwrap();
        assert_eq!((ep.index, start), (3, 0.0));

        // The last episode stays put; a barely started one restarts.
        hist.last_vid = "7600003".into();
        hist.last_episode_index = 3;
        assert_eq!(resume_point(&hist, &detail).unwrap().0.index, 3);
        assert_eq!(resume_offset(3_000, 90.0), 0.0);
        assert_eq!(resume_offset(30_000, 0.0), 30.0);
    }

    #[test]
    fn playing_a_series_waits_for_account_history_and_resumes_phone_progress() {
        let (mut plugin, mut host, gen0) = logged_in_plugin();
        plugin.control.cache_detail(three_episode_detail());
        plugin.control.persisted.record_watch(HistoryEntry {
            series_id: "7598772971283008537".into(),
            last_vid: "7600001".into(),
            last_episode_index: 1,
            updated_at_ms: 1,
            ..Default::default()
        });

        let _ = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::SourceResolve {
                request_id: Id(500),
                source_id: SOURCE_ID.into(),
                folder_id: None,
                entry_id: "drama/7598772971283008537".into(),
                variant: Some("auto".into()),
            },
        );
        // The catalog is cached, so only the account history is awaited.
        let history = take_http(&mut host, "/read_history/list/");
        assert_eq!(
            count_http(&host, "/novel/player/multi_video_model/player/v1"),
            0
        );

        // The phone got to episode 2, 40 s in.
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            history.op,
            200,
            vec![],
            br#"{"code":0,"data":{"has_more":false,"data_list":[{"book_id_str":"7598772971283008537","book_name":"resume","episode_cnt":3,"vid":"7600002","vid_index":2,"current_play_position":40000,"read_timestamp_ms":1796800000000,"is_delete":false}]}}"#,
            true,
        );
        let pv5 = take_http(&mut host, "/novel/player/multi_video_model/player/v1");
        let pv5_plain =
            crate::crypto::tt_encrypt::gzip_decompress(pv5.body_bytes.as_deref().unwrap()).unwrap();
        let pv5_json: Value = serde_json::from_slice(&pv5_plain).unwrap();
        assert_eq!(
            pv5_json["mixed_video_id_map"]["1004"],
            json!(["7600002", "7600003", "7600001"])
        );
        let start = plugin
            .control
            .in_flight_http
            .values()
            .find_map(|job| match &job.kind {
                HttpJobKind::ResolveVideoTab(p) => Some(p.start_secs),
                _ => None,
            })
            .expect("player_v5 job");
        assert_eq!(start, 40.0);

        // A second play right after does not download the history again.
        let _ = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::SourceResolve {
                request_id: Id(501),
                source_id: SOURCE_ID.into(),
                folder_id: None,
                entry_id: "drama/7598772971283008537".into(),
                variant: Some("auto".into()),
            },
        );
        assert_eq!(count_http(&host, "/read_history/list/"), 0);
        assert_eq!(
            count_http(&host, "/novel/player/multi_video_model/player/v1"),
            1
        );
    }

    #[test]
    fn playback_progress_is_saved_and_uploaded_as_it_moves() {
        let (mut plugin, mut host, gen0) = logged_in_plugin();
        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: "7598772971283008537".into(),
            drama_title: "续播测试剧".into(),
            vid: "7600002".into(),
            episode_index: 2,
            episode_count: 3,
            duration_secs: 90.0,
            ..Default::default()
        });
        let tick = |position: f64, paused: bool| HostEvent::Tick {
            generation: gen0,
            position,
            duration: 90.0,
            paused,
        };
        // Ticks before the host opened the episode belong to the previous one.
        let _ = send(&mut plugin, &mut host, gen0, tick(70.0, false));
        assert!(
            plugin
                .control
                .persisted
                .history_for("7598772971283008537")
                .is_none()
        );

        plugin.control.view.now_playing.as_mut().unwrap().opened = true;
        // Saved every 15 s of movement (MediaOpened saves the start).
        let _ = send(&mut plugin, &mut host, gen0, tick(5.0, false));
        assert_eq!(count_http(&host, "/read_history/update/"), 0);
        let _ = send(&mut plugin, &mut host, gen0, tick(16.0, false));
        let up = take_http(&mut host, "/read_history/update/");
        assert!(
            up.body
                .unwrap()
                .contains(r#""current_play_position":16000"#)
        );
        let _ = send(&mut plugin, &mut host, gen0, tick(21.0, false));
        assert_eq!(count_http(&host, "/read_history/update/"), 0);

        // Pausing saves at once; the same position is not saved twice.
        let _ = send(&mut plugin, &mut host, gen0, tick(23.5, true));
        let up = take_http(&mut host, "/read_history/update/");
        assert!(
            up.body
                .unwrap()
                .contains(r#""current_play_position":23500"#)
        );
        let _ = send(&mut plugin, &mut host, gen0, tick(23.5, true));
        assert_eq!(count_http(&host, "/read_history/update/"), 0);
        let hist = plugin
            .control
            .persisted
            .history_for("7598772971283008537")
            .unwrap();
        assert_eq!(
            (hist.last_vid.as_str(), hist.last_position_ms),
            ("7600002", 23_500)
        );

        // Ending the episode records it as finished.
        let _ = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::MediaEnded { generation: gen0 },
        );
        let hist = plugin
            .control
            .persisted
            .history_for("7598772971283008537")
            .unwrap();
        assert_eq!(hist.last_position_ms, 90_000);
    }

    #[test]
    fn sync_round_merges_cloud_lists_then_uploads_local_favorites() {
        let (mut plugin, mut host, gen0) = logged_in_plugin();
        plugin.control.persisted.toggle_favorite(FavoriteEntry {
            series_id: "1001".into(),
            title: "本机收藏".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/local.image".into(),
            ..Default::default()
        });

        let _ = send(&mut plugin, &mut host, gen0, action(ACT_SYNC_NOW));
        assert!(plugin.control.view.cloud.syncing);
        let shelf = take_http(&mut host, "/bookshelf/video/list/");
        let history = take_http(&mut host, "/read_history/list/");
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            history.op,
            200,
            vec![],
            r#"{"code":0,"data":{"has_more":false,"data_list":[{"book_id_str":"3003","book_name":"云端在看","episode_cnt":40,"vid":"3003901","vid_index":5,"read_timestamp_ms":1796800000000,"is_delete":false}]}}"#.as_bytes(),
            true,
        );
        assert!(plugin.control.persisted.history_for("3003").is_some());
        assert!(
            plugin.control.view.cloud.syncing,
            "the bookshelf is still loading"
        );

        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            shelf.op,
            200,
            vec![],
            br#"{"code":0,"message":"success","data":{"video_shelf_info":[{"series_id":"2002","collect_time":1796800000}]}}"#,
            true,
        );
        assert!(plugin.control.persisted.is_favorite("2002"));
        assert!(
            plugin.control.view.cloud.syncing,
            "uploads and metadata still run"
        );
        let upload = take_http(&mut host, "/bookshelf/video/update/");
        assert!(
            upload
                .body
                .unwrap_or_default()
                .contains(r#""book_id":"1001""#)
        );
        let meta = take_http(&mut host, "/multi_video_detail/preload/");
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            upload.op,
            200,
            vec![],
            br#"{"code":0,"data":{}}"#,
            true,
        );
        assert!(plugin.control.persisted.favorites.iter().all(|f| f.synced));
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            meta.op,
            200,
            vec![],
            r#"{"code":0,"data":{"2002":{"video_data":{"series_title":"云端剧","series_cover":"https://p3-novel.byteimg.com/novel-pic/c.image","episode_cnt":80,"vertical":true}}}}"#.as_bytes(),
            true,
        );
        let imported = plugin
            .control
            .persisted
            .favorites
            .iter()
            .find(|f| f.series_id == "2002")
            .unwrap();
        assert_eq!(imported.title, "云端剧");
        assert!(
            !plugin.control.view.cloud.syncing,
            "the round ends with its last call"
        );
        assert!(plugin.control.view.cloud.error.is_none());
        assert!(plugin.control.persisted.last_cloud_sync_ms > 0);
    }

    #[test]
    fn sync_round_bounds_cloud_concurrency_and_survives_unavailable_series_meta() {
        let (mut plugin, mut host, gen0) = logged_in_plugin();
        // 25 local unsynced favorites -> 2 FavoritesUpdate batches (20 + 5).
        for i in 0..25u64 {
            plugin.control.persisted.toggle_favorite(FavoriteEntry {
                series_id: format!("{}", 1000 + i),
                title: format!("本机剧 {i}"),
                cover: "https://p3-novel.byteimg.com/novel-pic/local.image".into(),
                added_at_ms: 100 + i,
                ..Default::default()
            });
        }

        let _ = send(&mut plugin, &mut host, gen0, action(ACT_SYNC_NOW));
        assert_eq!(plugin.control.active_cloud_count(), 2);
        let shelf = take_http(&mut host, "/bookshelf/video/list/");
        let history = take_http(&mut host, "/read_history/list/");

        // HistoryList includes drama 2000 so it should backfill without needing SeriesMeta.
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            history.op,
            200,
            vec![],
            r#"{"code":0,"data":{"has_more":false,"data_list":[{"book_id_str":"2000","book_name":"历史已带标题","thumb_url":"https://p3-novel.byteimg.com/novel-pic/h.image","episode_cnt":30,"vid":"200001","vid_index":2,"read_timestamp_ms":1796800000000,"is_delete":false}]}}"#.as_bytes(),
            true,
        );

        // Bookshelf returns 13 cloud dramas (2000..=2012); 2000 is filled from history,
        // leaving 12 IDs -> 3 SeriesMeta batches of 4, plus 2 FavoritesUpdate batches = 5 calls.
        let shelf_rows: Vec<String> = (2000..=2012)
            .map(|id| format!(r#"{{"series_id":"{id}","collect_time":1796800000}}"#))
            .collect();
        let shelf_body = format!(
            r#"{{"code":0,"message":"success","data":{{"video_shelf_info":[{}]}}}}"#,
            shelf_rows.join(",")
        );
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            shelf.op,
            200,
            vec![],
            shelf_body.as_bytes(),
            true,
        );

        // Never exceeds MAX_IN_FLIGHT_CLOUD_HTTP (2); high-priority FavoritesUpdate runs first.
        assert_eq!(
            plugin.control.active_cloud_count(),
            MAX_IN_FLIGHT_CLOUD_HTTP
        );
        let upd1 = take_http(&mut host, "/bookshelf/video/update/");
        let upd2 = take_http(&mut host, "/bookshelf/video/update/");
        assert_eq!(count_http(&host, "/multi_video_detail/preload/"), 0);

        for op in [upd1.op, upd2.op] {
            let _ = deliver_http_response(
                &mut plugin,
                &mut host,
                gen0,
                op,
                200,
                vec![],
                br#"{"code":0,"data":{}}"#,
                true,
            );
            assert!(plugin.control.active_cloud_count() <= MAX_IN_FLIGHT_CLOUD_HTTP);
        }

        // Now SeriesMeta batches drain at most 2 at a time (3 batches of 4).
        let meta1 = take_http(&mut host, "/multi_video_detail/preload/");
        let meta2 = take_http(&mut host, "/multi_video_detail/preload/");
        assert_eq!(
            plugin.control.active_cloud_count(),
            MAX_IN_FLIGHT_CLOUD_HTTP
        );
        // The same code identifies both an explicitly empty batch and a temporary failure.
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            meta1.op,
            200,
            vec![],
            r#"{"code":101000,"data":{},"debug_info":"pack ret empty","message":"服务异常"}"#
                .as_bytes(),
            true,
        );
        let meta3 = take_http(&mut host, "/multi_video_detail/preload/");
        let delisted = plugin.control.unavailable_meta_ids.clone();
        assert_eq!(delisted.len(), META_BATCH);
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            meta2.op,
            200,
            vec![],
            br#"{"code":101000,"data":{},"message":"service unavailable"}"#,
            true,
        );
        assert_eq!(
            plugin.control.unavailable_meta_ids, delisted,
            "the temporary failure must leave the whole second batch retryable"
        );
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            meta3.op,
            200,
            vec![],
            r#"{"code":0,"data":{"2009":{"video_data":{"series_title":"成功剧","series_cover":"https://p3-novel.byteimg.com/novel-pic/ok.image","episode_cnt":60,"video_list":[{"vertical":true}]}}}}"#.as_bytes(),
            true,
        );

        assert!(!plugin.control.view.cloud.syncing);
        assert!(
            plugin.control.view.cloud.error.is_none(),
            "best-effort series_meta failures must not fail the sync round"
        );
        assert!(plugin.control.persisted.last_cloud_sync_ms > 0);
        let from_hist = plugin
            .control
            .persisted
            .favorites
            .iter()
            .find(|f| f.series_id == "2000")
            .unwrap();
        assert_eq!(from_hist.title, "历史已带标题");
        let resolved = plugin
            .control
            .persisted
            .favorites
            .iter()
            .find(|f| f.series_id == "2009")
            .unwrap();
        assert_eq!(resolved.title, "成功剧");
        assert!(delisted.is_subset(&plugin.control.unavailable_meta_ids));
    }

    #[test]
    fn invalid_cloud_shelf_preserves_local_changes_without_uploading() {
        let mut rows: Vec<_> = (1..=account::cloud::MAX_CLOUD_ROWS)
            .map(|id| json!({"series_id": id}))
            .collect();
        // Truncating would hide the already present local favorite and upload it again.
        rows.push(json!({"series_id": "1001"}));
        for (data, hint) in [
            (json!({"video_shelf_info": "private"}), "列表格式异常"),
            (json!({"video_shelf_info": rows}), "条数超过"),
            (
                json!({"video_shelf_info": [], "has_more": true}),
                "书架不完整",
            ),
        ] {
            let (mut plugin, mut host, gen0) = logged_in_plugin();
            plugin.control.persisted.last_cloud_sync_ms = 123;
            plugin.control.persisted.toggle_favorite(FavoriteEntry {
                series_id: "1001".into(),
                title: "本机收藏".into(),
                ..Default::default()
            });
            plugin.control.persisted.remember_unfavorite("1002");
            let _ = send(&mut plugin, &mut host, gen0, action(ACT_SYNC_NOW));
            let shelf = take_http(&mut host, "/bookshelf/video/list/");
            let history = take_http(&mut host, "/read_history/list/");
            let body = serde_json::to_vec(&json!({
                "code": 0, "data": data,
            }))
            .unwrap();
            let cmds = deliver_http_response(
                &mut plugin,
                &mut host,
                gen0,
                shelf.op,
                200,
                vec![],
                &body,
                true,
            );
            assert!(!cmds.iter().any(
                |c| matches!(c, HostCommand::Log { message, .. } if message.contains("private"))
            ));
            let _ = deliver_http_response(
                &mut plugin,
                &mut host,
                gen0,
                history.op,
                200,
                vec![],
                br#"{"code":0,"data":{"data_list":[]}}"#,
                true,
            );
            assert_eq!(count_http(&host, "/bookshelf/video/update/"), 0);
            assert_eq!(count_http(&host, "/multi_video_detail/preload/"), 0);
            assert_eq!(plugin.control.persisted.favorites.len(), 1);
            assert_eq!(plugin.control.persisted.unsynced_favorites(), ["1001"]);
            assert_eq!(plugin.control.persisted.pending_unfavorites, ["1002"]);
            assert!(!plugin.control.view.cloud.syncing);
            assert!(
                plugin
                    .control
                    .view
                    .cloud
                    .error
                    .as_deref()
                    .unwrap()
                    .contains(hint)
            );
            assert_eq!(plugin.control.persisted.last_cloud_sync_ms, 123);
        }
    }

    #[test]
    fn malformed_cloud_history_does_not_undo_valid_shelf_sync_or_mark_the_round_successful() {
        for history_first in [true, false] {
            let (mut plugin, mut host, gen0) = logged_in_plugin();
            plugin.control.persisted.last_cloud_sync_ms = 123;
            plugin.control.persisted.toggle_favorite(FavoriteEntry {
                series_id: "1001".into(),
                title: "本机收藏".into(),
                cover: "https://p3-novel.byteimg.com/novel-pic/local.image".into(),
                ..Default::default()
            });
            plugin.control.persisted.record_watch(HistoryEntry {
                series_id: "1001".into(),
                last_position_ms: 2345,
                ..Default::default()
            });
            let _ = send(&mut plugin, &mut host, gen0, action(ACT_SYNC_NOW));
            let mut replies = [
                (
                    "/bookshelf/video/list/",
                    r#"{"code":0,"data":{"video_shelf_info":[]}}"#,
                ),
                (
                    "/read_history/list/",
                    r#"{"code":0,"data":{"data_list":{}}}"#,
                ),
            ];
            if history_first {
                replies.reverse();
            }
            for (path, body) in replies {
                let call = take_http(&mut host, path);
                let _ = deliver_http_response(
                    &mut plugin,
                    &mut host,
                    gen0,
                    call.op,
                    200,
                    vec![],
                    body.as_bytes(),
                    true,
                );
            }
            let update = take_http(&mut host, "/bookshelf/video/update/");
            assert!(update.body.unwrap().contains(r#""book_id":"1001""#));
            assert!(plugin.control.view.cloud.syncing);
            let _ = deliver_http_response(
                &mut plugin,
                &mut host,
                gen0,
                update.op,
                200,
                vec![],
                br#"{"code":0}"#,
                true,
            );
            assert!(plugin.control.persisted.favorites[0].synced);
            assert_eq!(
                plugin
                    .control
                    .persisted
                    .history_for("1001")
                    .unwrap()
                    .last_position_ms,
                2345
            );
            assert!(!plugin.control.view.cloud.syncing);
            assert_eq!(
                plugin.control.view.cloud.error.as_deref(),
                Some("同步没有完成（红果返回的列表格式异常），请稍后重试")
            );
            assert_eq!(plugin.control.persisted.last_cloud_sync_ms, 123);
        }
    }

    #[test]
    fn malformed_cloud_metadata_can_be_retried_next_sync() {
        let (mut plugin, mut host, gen0) = logged_in_plugin();
        for meta in [
            r#"{"code":0,"data":[{"series_id":"42"}]}"#,
            r#"{"code":0,"data":{"42":{"video_data":{"series_title":"Recovered"}}}}"#,
        ] {
            let _ = send(&mut plugin, &mut host, gen0, action(ACT_SYNC_NOW));
            for (path, body) in [
                (
                    "/read_history/list/",
                    r#"{"code":0,"data":{"data_list":[]}}"#,
                ),
                (
                    "/bookshelf/video/list/",
                    r#"{"code":0,"data":{"video_shelf_info":[{"series_id":"42"}]}}"#,
                ),
                ("/multi_video_detail/preload/", meta),
            ] {
                let call = take_http(&mut host, path);
                let _ = deliver_http_response(
                    &mut plugin,
                    &mut host,
                    gen0,
                    call.op,
                    200,
                    vec![],
                    body.as_bytes(),
                    true,
                );
            }
            assert!(!plugin.control.view.cloud.syncing);
            assert!(plugin.control.view.cloud.error.is_none());
            assert!(!plugin.control.unavailable_meta_ids.contains("42"));
        }
        assert_eq!(plugin.control.persisted.favorites[0].title, "Recovered");
    }

    #[test]
    fn sync_round_reports_concise_error_and_call_label_when_bookshelf_fails() {
        for (code, hint) in [
            (100103, "同步请求参数被拒绝（100103），请检查红果插件更新"),
            (101000, "红果服务暂时不可用（101000），请稍后再同步"),
        ] {
            let (mut plugin, mut host, gen0) = logged_in_plugin();
            let previous_sync = plugin.control.persisted.last_cloud_sync_ms;
            let _ = send(&mut plugin, &mut host, gen0, action(ACT_SYNC_NOW));
            let shelf = take_http(&mut host, "/bookshelf/video/list/");
            let history = take_http(&mut host, "/read_history/list/");
            let body =
                serde_json::json!({"code":code, "message":"private server diagnostic"}).to_string();
            let cmds = deliver_http_response(
                &mut plugin,
                &mut host,
                gen0,
                shelf.op,
                200,
                vec![],
                body.as_bytes(),
                true,
            );
            assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::Log { message, .. }
                if message.contains("hongguo cloud (favorites_list)")
                    && message.contains(&code.to_string()) && !message.contains("private server diagnostic")
        )));
            let _ = deliver_http_response(
                &mut plugin,
                &mut host,
                gen0,
                history.op,
                200,
                vec![],
                br#"{"code":0,"data":{"has_more":false,"data_list":[]}}"#,
                true,
            );
            assert!(!plugin.control.view.cloud.syncing);
            assert_eq!(plugin.control.view.cloud.error.as_deref(), Some(hint));
            assert_eq!(plugin.control.persisted.last_cloud_sync_ms, previous_sync);
        }
    }

    #[test]
    fn sidebar_browse_search_play_and_settings() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(test_device());

        // CMD_LIBRARY opens the sidebar on the Discover page without a modal.
        let cmds = send(&mut plugin, &mut host, gen0, command(CMD_LIBRARY));
        assert_eq!(plugin.control.view.page, SidebarPage::Discover);
        assert_eq!(plugin.control.modal, ModalKind::None);
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::FocusSidebar {
                open: Some(true),
                mode: Some(SidebarTab::Browse)
            }
        )));
        let _ = host.inner.take_all_tasks();

        // An empty query emits a toast and starts nothing.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::Action {
                id: ACT_SEARCH_SUBMIT.into(),
                value: Some("  \n ".into()),
                snapshot: None,
            },
        );
        assert_eq!(toasts(&cmds), vec!["请输入要搜索的剧名".to_string()]);
        assert!(host.inner.tasks.is_empty());

        // A query is cleaned to one line and searched in Discover/Search.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::Action {
                id: ACT_SEARCH_SUBMIT.into(),
                value: Some("  霸道\t总裁  ".into()),
                snapshot: None,
            },
        );
        assert_eq!(plugin.control.view.page, SidebarPage::Discover);
        assert_eq!(plugin.control.view.active_tab, NavTab::Search);
        assert_eq!(plugin.control.view.search_query, "霸道 总裁");
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::FocusSidebar {
                open: Some(true),
                mode: Some(SidebarTab::Browse)
            }
        )));
        assert!(
            host.inner
                .tasks
                .iter()
                .any(|(_, t)| matches!(t, Task::HttpStart { .. }))
        );
        let _ = host.inner.take_all_tasks();

        // Clearing search returns to Discover/Recommend.
        let _ = send(&mut plugin, &mut host, gen0, action(ACT_SEARCH_CLEAR));
        assert_eq!(plugin.control.view.active_tab, NavTab::Recommend);
        assert!(plugin.control.view.search_query.is_empty());

        // Picking a drama starts playback and switches back to the Watching page.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            action(&format!("{ACT_PREFIX_PLAY_DRAMA}7001")),
        );
        assert_eq!(plugin.control.view.page, SidebarPage::Watching);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::OpenSourceEntry { .. }))
        );

        // Settings close themselves after saving.
        let cmds = send(&mut plugin, &mut host, gen0, command(CMD_SETTINGS));
        assert!(opens_modal(&cmds, MODAL_SETTINGS_ID));
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            submit(MODAL_SETTINGS_ID, &[("cloud_sync", "false")]),
        );
        assert!(closes_modal(&cmds, MODAL_SETTINGS_ID));
        assert!(!opens_modal(&cmds, MODAL_SETTINGS_ID));
        assert_eq!(plugin.control.modal, ModalKind::None);
        assert!(!plugin.control.persisted.settings.cloud_sync);
    }

    #[test]
    fn multi_season_linking_advances_on_media_ended_and_switches_via_sidebar_action() {
        let mut plugin = HongguoPlugin::default();
        let mut host = DualTestHost::default();
        let gen0 = Generation::default();

        plugin.control.view.now_playing = Some(NowPlayingState {
            series_id: "7001".into(),
            drama_title: "初见玫瑰第一季".into(),
            vid: "9080".into(),
            episode_index: 80,
            episode_count: 80,
            is_multi_season: true,
            season_index: Some(1),
            album_id: Some("99001".into()),
            opened: true,
            ..NowPlayingState::default()
        });
        plugin.control.absorb_seasons_from_metas(&[
            SeriesMeta {
                series_id: "7001".into(),
                title: "初见玫瑰第一季".into(),
                episode_count: 80,
                is_multi_season: true,
                season_index: Some(1),
                album_id: Some("99001".into()),
                ..SeriesMeta::default()
            },
            SeriesMeta {
                series_id: "7002".into(),
                title: "初见玫瑰第二季".into(),
                episode_count: 60,
                is_multi_season: true,
                season_index: Some(2),
                album_id: Some("99001".into()),
                ..SeriesMeta::default()
            },
            SeriesMeta {
                series_id: "8888".into(),
                title: "无关剧".into(),
                episode_count: 50,
                is_multi_season: true,
                season_index: Some(2),
                album_id: Some("77777".into()),
                ..SeriesMeta::default()
            },
        ]);

        assert_eq!(plugin.control.view.current_seasons.len(), 2);
        assert_eq!(plugin.control.view.current_seasons[0].series_id, "7001");
        assert_eq!(plugin.control.view.current_seasons[1].series_id, "7002");

        // Final episode ends with auto_next_season enabled -> auto-opens season 2.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::MediaEnded { generation: gen0 },
        );
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::OpenSourceEntry { source_id, entry_id, .. }
                if source_id == SOURCE_ID && entry_id == "drama/7002"
        )));

        // Switching season via sidebar action emits OpenSourceEntry and clears ended banner.
        let switch_cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            action(&format!("{ACT_PREFIX_SWITCH_SEASON}7002")),
        );
        assert!(switch_cmds.iter().any(|c| matches!(
            c,
            HostCommand::OpenSourceEntry { source_id, entry_id, .. }
                if source_id == SOURCE_ID && entry_id == "drama/7002"
        )));
        assert!(plugin.control.view.season_ended_next.is_none());
    }

    #[test]
    fn device_register_falls_back_across_hosts_and_rotates_on_empty_detail_responses() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(test_device());

        // Trigger DetailForBrowse on a persisted (poisoned) device.
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceBrowse {
                        request_id: Id(901),
                        source_id: SOURCE_ID.into(),
                        folder_id: Some("drama/7598772971283008537".into()),
                        page: None,
                        query: None,
                        filters: BTreeMap::new(),
                    },
                ),
                &mut host,
            )
            .unwrap();

        // Two consecutive empty HTTP 200 responses trigger automatic anonymous device rotation.
        let d1 = take_http(&mut host, "/novel/player/video_detail/v1/");
        let _ = deliver_http_response(&mut plugin, &mut host, gen0, d1.op, 200, vec![], b"", true);
        let d2 = take_http(&mut host, "/novel/player/video_detail/v1/");
        let _ = deliver_http_response(&mut plugin, &mut host, gen0, d2.op, 200, vec![], b"", true);

        // First device_register host fails -> falls back to second host in DEVICE_REGISTER_HOSTS!
        let r1 = take_http(&mut host, DEVICE_REGISTER_HOSTS[0]);
        let _ = deliver_http_response(&mut plugin, &mut host, gen0, r1.op, 502, vec![], b"", true);
        let r2 = take_http(&mut host, DEVICE_REGISTER_HOSTS[1]);
        let reg_body = json!({
            "device_id_str": "9999596767620026",
            "install_id_str": "9999596767624122"
        });
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            r2.op,
            200,
            vec![],
            reg_body.to_string().as_bytes(),
            true,
        );
        assert_eq!(
            plugin.control.persisted.device.as_ref().unwrap().device_id,
            "9999596767620026"
        );

        // Retried detail request now succeeds with direct `data.video_data` layout!
        let d3 = take_http(&mut host, "/novel/player/video_detail/v1/");
        let detail_body = json!({
            "code": 0,
            "data": {
                "video_data": {
                    "series_id": "7598772971283008537",
                    "series_title": "轮换恢复剧",
                    "episode_cnt": 1,
                    "video_list": [
                        { "vid": "7600001", "vid_index": 1, "title": "第1集", "duration": 90.0, "vertical": true }
                    ]
                }
            }
        });
        let cmds = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            d3.op,
            200,
            vec![],
            detail_body.to_string().as_bytes(),
            true,
        );
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::ProvideSourcePage { request_id: Id(901), page } if page.entries.len() == 1
        )));
    }

    #[test]
    fn playback_falls_back_from_player_v5_to_video_tab_route() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(test_device());
        plugin.control.cache_detail(DramaDetail {
            series_id: "7598772971283008537".into(),
            title: "备用取流剧".into(),
            episode_count: 1,
            vertical: true,
            episodes: vec![EpisodeInfo {
                vid: "7600001".into(),
                index: 1,
                title: "第1集".into(),
                duration_secs: 90.0,
                vertical: true,
                ..EpisodeInfo::default()
            }],
            ..DramaDetail::default()
        });

        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceResolve {
                        request_id: Id(902),
                        source_id: SOURCE_ID.into(),
                        folder_id: None,
                        entry_id: "ep/7598772971283008537/7600001".into(),
                        variant: None,
                    },
                ),
                &mut host,
            )
            .unwrap();

        // Fail every primary player/v1 host with HTTP 500 (non-empty/non-risk, so no rotation yet)
        // -> pipeline must fall through to secondary `GET .../video_tab/multi_video_model/v1/`!
        for _ in 0..VIDEO_TAB_HOSTS.len() {
            let pv5_op = take_http(&mut host, "/novel/player/multi_video_model/player/v1");
            let _ = deliver_http_response(
                &mut plugin,
                &mut host,
                gen0,
                pv5_op.op,
                500,
                vec![],
                b"{}",
                true,
            );
        }
        let vt_op = take_http(&mut host, "video_tab");
        assert!(vt_op.url.contains("video_id=7600001"), "{}", vt_op.url);
        let vt_body = json!({
            "code": 0,
            "data": {
                "video_model_data": {
                    "7600001": {
                        "video_model": serde_json::to_string(&json!({
                            "video_id": "v_fallback_vt",
                            "video_duration": 90.0,
                            "url_expire": 1_800_000_000u64,
                            "video_list": [{
                                "definition": "720p",
                                "codec_type": "h264",
                                "vwidth": 720,
                                "vheight": 1280,
                                "bitrate": 1_000_000,
                                "main_url": "https://v3.fqnovelvod.com/vt_ep1.mp4",
                                "encrypt": false
                            }]
                        })).unwrap()
                    }
                }
            }
        });
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            vt_op.op,
            200,
            vec![],
            vt_body.to_string().as_bytes(),
            true,
        );
        // Should immediately start MoovProbe against the selected video_tab media URL!
        assert_eq!(count_http(&host, "v3.fqnovelvod.com/vt_ep1.mp4"), 1);
    }

    #[test]
    fn batch_player_v5_prefetches_next_episodes_handles_expiry_and_evicts_on_cdn_failure() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(test_device());
        plugin.control.cache_detail(DramaDetail {
            series_id: "7598772971283008537".into(),
            title: "批量预取短剧".into(),
            episode_count: 6,
            vertical: true,
            episodes: (1..=6)
                .map(|i| EpisodeInfo {
                    vid: format!("{}", 7600000 + i),
                    index: i,
                    title: format!("第{i}集"),
                    duration_secs: 90.0,
                    vertical: true,
                    ..EpisodeInfo::default()
                })
                .collect(),
            ..DramaDetail::default()
        });

        // 1. Resolve ep 1 -> one batch player/v1 request carrying ep 1..=5 (capped at 5).
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceResolve {
                        request_id: Id(910),
                        source_id: SOURCE_ID.into(),
                        folder_id: None,
                        entry_id: "ep/7598772971283008537/7600001".into(),
                        variant: Some("auto".into()),
                    },
                ),
                &mut host,
            )
            .unwrap();
        let pv5 = take_http(&mut host, "/novel/player/multi_video_model/player/v1");
        let pv5_plain =
            crate::crypto::tt_encrypt::gzip_decompress(pv5.body_bytes.as_deref().unwrap()).unwrap();
        let pv5_json: Value = serde_json::from_slice(&pv5_plain).unwrap();
        assert_eq!(
            pv5_json["mixed_video_id_map"]["1004"],
            json!(["7600001", "7600002", "7600003", "7600004", "7600005"])
        );

        let ep_model = |name: &str, expire: u64| {
            serde_json::to_string(&json!({
                "video_id": name,
                "video_duration": 90.0,
                "url_expire": expire,
                "video_list": [
                    {
                        "definition": "1080p",
                        "codec_type": "h264",
                        "vwidth": 1080,
                        "vheight": 1920,
                        "bitrate": 2_000_000,
                        "main_url": format!("https://v3.fqnovelvod.com/{name}_1080.mp4"),
                        "encrypt": false
                    },
                    {
                        "definition": "720p",
                        "codec_type": "h264",
                        "vwidth": 720,
                        "vheight": 1280,
                        "bitrate": 1_000_000,
                        "main_url": format!("https://v3.fqnovelvod.com/{name}_720.mp4"),
                        "encrypt": false
                    }
                ]
            }))
            .unwrap()
        };
        let batch_body = json!({
            "code": 0,
            "data": {
                "1004": {
                    "7600001": { "video_model": ep_model("ep1", 1_800_000_000) },
                    "7600002": { "video_model": ep_model("ep2", 1_800_000_000) },
                    // Already expired relative to FALLBACK_EPOCH_MS (1_796_800_000_000 ms).
                    "7600003": { "video_model": ep_model("ep3", 1_796_800_010) }
                }
            }
        });
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            pv5.op,
            200,
            vec![],
            batch_body.to_string().as_bytes(),
            true,
        );
        let _ = take_http(&mut host, "v3.fqnovelvod.com/ep1_1080.mp4");

        // 2. Resolve ep 2 (720p) -> cache hit! Zero Stage 3 network calls, jumps straight to CDN probe!
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceResolve {
                        request_id: Id(911),
                        source_id: SOURCE_ID.into(),
                        folder_id: None,
                        entry_id: "ep/7598772971283008537/7600002".into(),
                        variant: Some("p720".into()),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert_eq!(
            count_http(&host, "/novel/player/multi_video_model/player/v1"),
            0
        );
        assert_eq!(count_http(&host, "video_tab"), 0);
        let ep2_probe = take_http(&mut host, "v3.fqnovelvod.com/ep2_720.mp4");

        // 3. Simulate cached CDN URL returning 403 -> evicts ep 2 from cache and transparently
        // re-fetches fresh URLs from player/v1!
        let _ = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            ep2_probe.op,
            403,
            vec![],
            b"",
            true,
        );
        let refreshed = take_http(&mut host, "/novel/player/multi_video_model/player/v1");
        let refreshed_plain =
            crate::crypto::tt_encrypt::gzip_decompress(refreshed.body_bytes.as_deref().unwrap())
                .unwrap();
        let refreshed_json: Value = serde_json::from_slice(&refreshed_plain).unwrap();
        assert_eq!(refreshed_json["mixed_video_id_map"]["1004"][0], "7600002");

        // 4. Resolve ep 3 (within 60s expiry margin) -> cache miss -> issues fresh player/v1 batch!
        let _ = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceResolve {
                        request_id: Id(912),
                        source_id: SOURCE_ID.into(),
                        folder_id: None,
                        entry_id: "ep/7598772971283008537/7600003".into(),
                        variant: Some("auto".into()),
                    },
                ),
                &mut host,
            )
            .unwrap();
        let ep3_req = take_http(&mut host, "/novel/player/multi_video_model/player/v1");
        let ep3_plain =
            crate::crypto::tt_encrypt::gzip_decompress(ep3_req.body_bytes.as_deref().unwrap())
                .unwrap();
        let ep3_json: Value = serde_json::from_slice(&ep3_plain).unwrap();
        assert_eq!(
            ep3_json["mixed_video_id_map"]["1004"],
            json!(["7600003", "7600004", "7600002", "7600005", "7600006"])
        );
    }
}
