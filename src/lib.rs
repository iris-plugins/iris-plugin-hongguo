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
        SidebarTab,
        v2::{
            ErrorCode, Generation, HostCommand, HostEvent, Id, LogLevel, Role,
            enhance::OverlayWindow,
            source::BreadcrumbItem,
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
            CloudError, HistoryUpload, META_BATCH, build_bookshelf_list_request,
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
        DETAIL_HOSTS, HttpRequestSpec, VIDEO_TAB_HOSTS,
        parser::{
            FeedPageResult, ResolvedPlayModel, SelectedStream, maybe_decompress_body,
            parse_app_category_response, parse_app_rank_response, parse_app_search_response,
            parse_danmaku_response, parse_detail_preload_response, parse_device_register_response,
            parse_fallback_play_response, parse_video_tab_response, parse_web_category_html,
            parse_web_home_html, parse_web_rank_html, parse_web_search_response,
            select_best_stream,
        },
        requests::{
            build_app_category_request, build_app_rank_request, build_app_search_request,
            build_danmaku_request, build_detail_preload_request, build_device_register_request,
            build_fallback_play_request, build_video_tab_request, build_web_category_request,
            build_web_home_request, build_web_rank_request, build_web_search_request,
            media_download_headers,
        },
    },
    mp4::{MoovProbe, ProbeStep, build_streaming_plan},
    presets::{
        ACT_CLEAR_HISTORY, ACT_EP_CHUNK_PICK, ACT_LIB_BACK, ACT_LOAD_MORE, ACT_LOGIN,
        ACT_LOGIN_CANCEL, ACT_LOGIN_POLL, ACT_LOGIN_REFRESH, ACT_LOGOUT, ACT_MINE_FAVORITES,
        ACT_MINE_HISTORY, ACT_OPEN_EPISODES, ACT_PREFIX_CATEGORY, ACT_PREFIX_CHART,
        ACT_PREFIX_DRAMA, ACT_PREFIX_EP_CHUNK, ACT_PREFIX_FAV, ACT_PREFIX_HOME_SECTION,
        ACT_PREFIX_PLAY_DRAMA, ACT_PREFIX_PLAY_EP, ACT_PREFIX_THEME, ACT_PRESET_IMMERSE,
        ACT_PRESET_LANDSCAPE, ACT_PRESET_PORTRAIT, ACT_REFRESH, ACT_RESET_DEVICE,
        ACT_SEARCH_SUBMIT, ACT_SYNC_NOW, ACT_TAB_CATEGORY, ACT_TAB_LIBRARY, ACT_TAB_RANK,
        ACT_TAB_RECOMMEND, ACT_TAB_SEARCH, CMD_CYCLE_SPEED, CMD_EXIT_PRESET, CMD_LIBRARY,
        CMD_NEXT_DRAMA, CMD_NEXT_EPISODE, CMD_PREV_EPISODE, CMD_SEARCH, CMD_SETTINGS,
        CMD_TOGGLE_DANMAKU, CMD_TOGGLE_DRAWER, CMD_TOGGLE_FAVORITE, CMD_TOGGLE_IMMERSE,
        CMD_TOGGLE_ORIENTATION, DANMAKU_TRACK_ID, MODAL_LIBRARY_ID, MODAL_LOGIN_ID,
        MODAL_SETTINGS_ID, PRESET_IMMERSE, PRESET_LANDSCAPE, PRESET_PORTRAIT, SOURCE_ID,
        format_speed_label, next_orientation_preset, next_speed, normalize_preset_id,
        preset_short_label, recommended_preset_for_orientation,
    },
    source::{
        ENTRY_ACT_FAV_TOGGLE, ENTRY_ACT_PLAY_EP1, FILTER_THEME_ID, FolderPath, LazyFallbackInfo,
        ResolveTarget, build_category_root_page, build_drama_episodes_page, build_drama_list_page,
        build_favorites_page, build_history_page, build_rank_root_page, build_resolved_media,
        build_root_page, build_theme_source_filter, decode_feed_cursor, decode_offset_cursor,
        drama_entry_id, episode_entry_id, parse_entry_id, parse_folder_id,
    },
    state::{
        AccountProfile, CategorySlug, ChartSlug, CloudView, DeviceSession, DramaDetail,
        DramaSummary, EpisodeInfo, FavoriteEntry, FeedCursor, HistoryEntry, LoginStage, LoginView,
        MineSub, NavTab, NowPlayingState, PluginPersistedState, QualityPref, STATE_STORAGE_KEY,
        UiViewState,
    },
    stream::HongguoStreamState,
    ui::{
        EPISODE_CHUNK_SIZE, TimedCue, build_danmaku_cues, build_library_modal, build_login_modal,
        build_settings_modal, build_sidebar, build_statuses, build_toolbar,
        slice_danmaku_cues_for_window,
    },
};

/// Default HTTP body limit for HTML/JSON API responses in `ControlStore` (8 MiB).
const MAX_API_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Maximum bytes accepted per `MoovProbe` Range GET response (4 MiB + 64 KiB headroom).
const MAX_PROBE_BODY_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024;

/// Initial MP4 prefix window fetched by `MoovProbe` (64 KiB).
const INITIAL_MP4_PROBE_END: u64 = 65_535;

/// Safety cap on iterative `MoovProbe` HTTP range hops per episode resolution.
const MAX_MP4_PROBE_STEPS: usize = 16;

/// ControlStore HTTP request timeout (ms).
const CONTROL_HTTP_TIMEOUT_MS: u32 = 25_000;

/// Chunk size per `Task::HttpRead` in `ControlStore`.
const CONTROL_HTTP_READ_CHUNK: u32 = 256 * 1024;

/// Sticky working `video_tab` host TTL (10 minutes).
const STICKY_HOST_TTL_MS: u64 = 10 * 60 * 1_000;

/// Cooldown after anonymous device registration failure or all-empty App responses (60 seconds).
const DEVICE_COOLDOWN_MS: u64 = 60 * 1_000;

/// In-memory LRU capacity for fetched `DramaDetail` catalogs.
const MAX_DETAIL_CACHE: usize = 24;

/// Fallback epoch ms used when `host.clock(false)` returns 0 (e.g. unconfigured `MockHost`).
const FALLBACK_EPOCH_MS: u64 = 1_796_800_000_000;

/// Longest search query sent to the catalog APIs (characters).
const MAX_SEARCH_QUERY_CHARS: usize = 64;

/// Cap on metadata batches fetched for imported favorites per sync round.
const MAX_META_BATCHES: usize = 10;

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

struct ResolvePipeline {
    request_id: Id,
    series_id: String,
    target_vid: Option<String>,
    quality: QualityPref,
    detail: Option<DramaDetail>,
    episode: Option<EpisodeInfo>,
    selected: Option<SelectedStream>,
    video_tab_hosts: Vec<String>,
    video_tab_idx: usize,
    detail_host_idx: usize,
    fallback_api_url: Option<String>,
    probe_urls: Vec<String>,
    probe_url_idx: usize,
    probe: Option<MoovProbe>,
    probe_step_count: usize,
    probe_range_start: u64,
    probe_range_end: u64,
}

enum HttpJobKind {
    DeviceRegister {
        cdid: String,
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
    WebSearch {
        query: String,
        page: u32,
        target: FeedTarget,
    },
    AppSearch {
        query: String,
        target: FeedTarget,
    },
    DetailForSidebar {
        series_id: String,
        host_idx: usize,
    },
    DetailForBrowse {
        request_id: Id,
        series_id: String,
        offset: usize,
        host_idx: usize,
    },
    ResolveDetail(Box<ResolvePipeline>),
    ResolveVideoTab(Box<ResolvePipeline>),
    ResolveFallbackPlay(Box<ResolvePipeline>),
    ResolveMp4Probe(Box<ResolvePipeline>),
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

/// Plugin modal the host is showing for us. Refreshes re-send the library and login modals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ModalKind {
    #[default]
    None,
    Library,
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
    DetailForSidebar {
        series_id: String,
    },
    DetailForBrowse {
        request_id: Id,
        series_id: String,
        offset: usize,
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
    danmaku_cache: Option<EpisodeDanmakuCache>,
    in_flight_http: BTreeMap<Id, PendingHttp>,
    device_reg_in_flight: bool,
    device_reg_cooldown_until_ms: u64,
    pending_after_device: Vec<DeviceWork>,
    rng_fallback_state: u64,
    modal: ModalKind,
    /// Series whose catalog the library detail page is waiting for.
    detail_pending: Option<String>,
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
}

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
        self.device_reg_in_flight = false;
        self.windows.clear();
        self.active_window = None;
        self.modal = ModalKind::None;
        self.login = None;
        self.view.login = None;
        self.cloud_round = self.cloud_round.wrapping_add(1);
        self.cloud_round_pending = 0;
        self.view.cloud.syncing = false;
    }

    pub fn handle_event<H: Host>(
        &mut self,
        host: &mut H,
        event: HostEvent<Value>,
    ) -> Result<Vec<HostCommand>, ErrorCode> {
        match event {
            HostEvent::WindowClosed { window } => {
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
                                state.overlay_generation = None;
                                state.overlay_window = None;
                            }
                        },
                        |state| state.clone(),
                    )
                    .unwrap_or_default();

                let mut cmds = Vec::new();
                self.handle_control_body(host, generation, &mut ctx, *body, &mut cmds);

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
            HostEvent::MediaOpened {
                generation,
                snapshot,
            } => {
                win.current_media = snapshot.media.map(|m| (m, generation));
                win.overlay_generation = snapshot.media.map(|_| generation);
                win.overlay_window = None;
                if let Some(np) = self.view.now_playing.as_mut() {
                    np.paused = snapshot.paused;
                }
                let speed = self.persisted.settings.playback_speed();
                if (speed - 1.0).abs() > 0.01 {
                    cmds.push(playback::set_speed(speed));
                }
                // Persist watch history & sticky host outside SourceResolve's request_cancel scope.
                self.save_state(host, false);
                self.upload_watch_progress(host, cmds);
                // Launch auto-danmaku outside SourceResolve's request_cancel scope (deduplicated).
                self.ensure_danmaku_for_now_playing(host, win, cmds);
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
                    self.push_ui_refresh(cmds);
                }
            }
            HostEvent::MediaEnded { .. } => {
                self.record_now_playing_watched(host);
                self.push_ui_refresh(cmds);
            }
            HostEvent::MediaClosed { .. } => {
                self.record_now_playing_watched(host);
                win.current_media = None;
                win.overlay_generation = None;
                win.overlay_window = None;
                self.view.now_playing = None;
                self.view.danmaku_count = 0;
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
            HostEvent::PresetActivated { preset_id } => {
                self.view.active_preset = normalize_preset_id(&preset_id).map(str::to_string);
                if self.view.home_sections.is_empty() && !self.has_home_fetch_in_flight() {
                    self.start_web_home(host, None);
                }
                self.push_ui_refresh(cmds);
            }
            HostEvent::PresetDeactivated { .. } => {
                self.view.active_preset = None;
                self.push_ui_refresh(cmds);
            }
            HostEvent::WorkspaceChanged {
                sidebar_open,
                sidebar_mode,
                ..
            } => {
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
            HostEvent::ModalSubmit { id, values } => {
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
                win.sidebar_mode = Some(SidebarTab::Plugins);
                cmds.push(playback::focus_sidebar(
                    Some(next_open),
                    Some(SidebarTab::Plugins),
                ));
            }
            ACT_OPEN_EPISODES => {
                // The full episode list of what is playing lives on its library detail page.
                match self
                    .view
                    .now_playing
                    .as_ref()
                    .map(|np| np.series_id.clone())
                    .filter(|sid| !sid.is_empty())
                {
                    Some(sid) => self.open_drama_detail(host, &sid, cmds),
                    None => self.show_library(host, cmds),
                }
            }
            CMD_NEXT_EPISODE => {
                self.step_episode(1, cmds);
            }
            CMD_PREV_EPISODE => {
                self.step_episode(-1, cmds);
            }
            CMD_NEXT_DRAMA => {
                self.play_next_drama(cmds);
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
                self.view.detail_open = false;
                self.detail_pending = None;
                self.ensure_tab_loaded(host, cmds);
                self.show_library(host, cmds);
            }
            CMD_SEARCH => {
                self.view.active_tab = NavTab::Search;
                self.view.detail_open = false;
                self.detail_pending = None;
                self.view.error_banner = None;
                self.show_library(host, cmds);
            }
            CMD_SETTINGS => {
                self.open_settings(host, cmds);
            }
            ACT_TAB_RECOMMEND => self.switch_tab(host, NavTab::Recommend, cmds),
            ACT_TAB_RANK => self.switch_tab(host, NavTab::Rank, cmds),
            ACT_TAB_CATEGORY => self.switch_tab(host, NavTab::Category, cmds),
            ACT_TAB_SEARCH => self.switch_tab(host, NavTab::Search, cmds),
            ACT_TAB_LIBRARY => self.switch_tab(host, NavTab::Library, cmds),
            ACT_MINE_FAVORITES => {
                self.view.mine_sub = MineSub::Favorites;
                self.switch_tab(host, NavTab::Library, cmds);
            }
            ACT_MINE_HISTORY => {
                self.view.mine_sub = MineSub::History;
                self.switch_tab(host, NavTab::Library, cmds);
            }
            ACT_LIB_BACK => {
                self.view.detail_open = false;
                self.detail_pending = None;
                self.view.error_banner = None;
                self.push_ui_refresh(cmds);
            }
            ACT_REFRESH => {
                if self.modal == ModalKind::Library && self.view.detail_open {
                    self.refresh_detail(host, cmds);
                } else {
                    self.refresh_active_tab(host, cmds);
                }
            }
            ACT_LOAD_MORE => {
                self.load_more_active_tab(host, cmds);
            }
            ACT_SEARCH_SUBMIT => {
                let raw = value.map_or_else(|| self.view.search_query.clone(), str::to_string);
                self.submit_search(host, &raw, cmds);
            }
            ACT_EP_CHUNK_PICK => {
                if let Some(chunk) = value.and_then(|v| v.trim().parse::<usize>().ok()) {
                    self.view.episode_chunk = chunk;
                    self.push_ui_refresh(cmds);
                }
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
                self.persisted.device = None;
                self.device_reg_cooldown_until_ms = 0;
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
        } else if let Some(theme_raw) = action_id.strip_prefix(ACT_PREFIX_THEME) {
            self.view.selected_theme = if theme_raw == "all" {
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
        } else if let Some(series_id) = action_id.strip_prefix(ACT_PREFIX_DRAMA) {
            self.open_drama_detail(host, series_id, cmds);
        } else if let Some(series_id) = action_id.strip_prefix(ACT_PREFIX_PLAY_DRAMA) {
            self.close_library(cmds);
            let title = self.find_drama_title(series_id);
            cmds.push(playback::open_source_entry(
                SOURCE_ID,
                drama_entry_id(series_id),
                None,
                title,
            ));
        } else if let Some(rest) = action_id.strip_prefix(ACT_PREFIX_PLAY_EP) {
            if let Some((series_id, vid)) = rest.split_once('.') {
                self.close_library(cmds);
                let title = self.find_drama_title(series_id);
                cmds.push(playback::open_source_entry(
                    SOURCE_ID,
                    episode_entry_id(series_id, vid),
                    None,
                    title,
                ));
            }
        } else if let Some(chunk_str) = action_id.strip_prefix(ACT_PREFIX_EP_CHUNK) {
            if let Ok(chunk) = chunk_str.parse::<usize>() {
                if self.modal == ModalKind::Library && self.view.detail_open {
                    self.view.detail_chunk = chunk;
                } else {
                    self.view.episode_chunk = chunk;
                }
                self.push_ui_refresh(cmds);
            }
        } else if let Some(series_id) = action_id.strip_prefix(ACT_PREFIX_FAV) {
            let entry = self.build_favorite_entry_for_series(host, series_id);
            self.toggle_favorite_entry(host, entry, cmds);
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
        match modal_id {
            MODAL_LIBRARY_ID => {
                let query = clean_query(values.get("q").map_or("", String::as_str));
                if query.is_empty() {
                    // Shown inline under the search box; it also unlocks the form.
                    cmds.push(toast("请输入要搜索的剧名"));
                    return;
                }
                self.submit_search(host, &query, cmds);
            }
            MODAL_SETTINGS_ID => {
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
            _ => {}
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
            MODAL_LIBRARY_ID => ModalKind::Library,
            MODAL_LOGIN_ID => ModalKind::Login,
            MODAL_SETTINGS_ID => ModalKind::Settings,
            _ => return,
        };
        let showing = self.modal == kind;
        if showing {
            self.modal = ModalKind::None;
        }
        match kind {
            ModalKind::Library => {
                self.view.detail_open = false;
                self.detail_pending = None;
            }
            ModalKind::Login => {
                // Like the 取消 button: back to the library or settings it was opened from.
                let return_to = self.cancel_login(host);
                if showing && matches!(return_to, ModalKind::Library | ModalKind::Settings) {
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

    fn show_library<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        self.set_modal(host, ModalKind::Library);
        self.push_ui_refresh(cmds);
    }

    fn open_settings<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        self.set_modal(host, ModalKind::Settings);
        self.push_ui_refresh(cmds);
    }

    /// Closes the library before playback starts, so the video is not hidden behind it.
    fn close_library(&mut self, cmds: &mut Vec<HostCommand>) {
        if self.modal == ModalKind::Library {
            self.modal = ModalKind::None;
            cmds.push(HostCommand::CloseModal {
                id: Some(MODAL_LIBRARY_ID.to_string()),
            });
        }
        self.view.detail_open = false;
        self.detail_pending = None;
    }

    fn switch_tab<H: Host>(&mut self, host: &mut H, tab: NavTab, cmds: &mut Vec<HostCommand>) {
        self.view.active_tab = tab;
        self.view.detail_open = false;
        self.detail_pending = None;
        self.view.error_banner = None;
        self.ensure_tab_loaded(host, cmds);
        self.show_library(host, cmds);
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
            NavTab::Search | NavTab::Library => {}
        }
    }

    /// Shows a drama's detail page (cover, actions, every episode) in the library.
    fn open_drama_detail<H: Host>(
        &mut self,
        host: &mut H,
        series_id: &str,
        cmds: &mut Vec<HostCommand>,
    ) {
        self.view.detail_open = true;
        self.view.error_banner = None;
        if let Some(cached) = self.get_cached_detail(series_id) {
            self.view.detail_chunk = self.default_detail_chunk(&cached);
            self.view.selected_drama = Some(cached);
            self.detail_pending = None;
        } else {
            self.view.selected_drama = None;
            self.view.detail_chunk = 0;
            self.detail_pending = Some(series_id.to_string());
            self.ensure_device_or_run(
                host,
                DeviceWork::DetailForSidebar {
                    series_id: series_id.to_string(),
                },
                cmds,
            );
        }
        self.show_library(host, cmds);
    }

    /// Re-fetches the catalog shown (or awaited) by the library detail page.
    fn refresh_detail<H: Host>(&mut self, host: &mut H, cmds: &mut Vec<HostCommand>) {
        let series_id = self.detail_pending.clone().or_else(|| {
            self.view
                .selected_drama
                .as_ref()
                .map(|d| d.series_id.clone())
        });
        self.view.error_banner = None;
        if let Some(series_id) = series_id {
            self.detail_pending = Some(series_id.clone());
            self.ensure_device_or_run(host, DeviceWork::DetailForSidebar { series_id }, cmds);
        }
        self.push_ui_refresh(cmds);
    }

    /// Episode page holding what is playing, else the last watched episode.
    fn default_detail_chunk(&self, detail: &DramaDetail) -> usize {
        let vid = self
            .view
            .now_playing
            .as_ref()
            .filter(|np| np.series_id == detail.series_id)
            .map(|np| np.vid.as_str())
            .or_else(|| {
                self.persisted
                    .history_for(&detail.series_id)
                    .map(|h| h.last_vid.as_str())
            });
        vid.and_then(|vid| detail.episodes.iter().position(|e| e.vid == vid))
            .map_or(0, |pos| pos / EPISODE_CHUNK_SIZE)
    }

    /// Runs a search and shows its results on the library's search tab.
    fn submit_search<H: Host>(&mut self, host: &mut H, raw: &str, cmds: &mut Vec<HostCommand>) {
        let query = clean_query(raw);
        self.view.active_tab = NavTab::Search;
        self.view.detail_open = false;
        self.detail_pending = None;
        self.view.error_banner = None;
        self.view.search_query = query.clone();
        if !query.is_empty() {
            self.view.search_items.clear();
            self.view.search_cursor = FeedCursor::default();
            self.start_search_fetch(host, query, 1, FeedTarget::Sidebar { append: false });
        }
        self.show_library(host, cmds);
    }

    fn handle_source_entry_action<H: Host>(
        &mut self,
        host: &mut H,
        source_id: &str,
        entry_id: &str,
        action_id: &str,
        cmds: &mut Vec<HostCommand>,
    ) {
        if source_id != SOURCE_ID {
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
        match action_id {
            ENTRY_ACT_FAV_TOGGLE => {
                let entry = self.build_favorite_entry_for_series(host, series_id);
                self.toggle_favorite_entry(host, entry, cmds);
                cmds.push(HostCommand::RefreshSource {
                    source_id: SOURCE_ID.to_string(),
                });
            }
            ENTRY_ACT_PLAY_EP1 => {
                let title = self.find_drama_title(series_id);
                if let Some(detail) = self.get_cached_detail(series_id)
                    && let Some(first_ep) = detail.episodes.first()
                {
                    cmds.push(playback::open_source_entry(
                        SOURCE_ID,
                        episode_entry_id(series_id, &first_ep.vid),
                        None,
                        title,
                    ));
                } else {
                    cmds.push(playback::open_source_entry(
                        SOURCE_ID,
                        drama_entry_id(series_id),
                        None,
                        title,
                    ));
                }
            }
            _ => {}
        }
    }

    fn activate_preset_cmd(&mut self, preset_id: &'static str, cmds: &mut Vec<HostCommand>) {
        self.view.active_preset = Some(preset_id.to_string());
        cmds.push(preset::activate_preset(preset_id));
        if let Some(label) = preset_short_label(preset_id) {
            cmds.push(playback::show_osd(format!("已切换至红果 · {label}")));
        }
        self.push_ui_refresh(cmds);
    }

    fn step_episode(&mut self, delta: i32, cmds: &mut Vec<HostCommand>) {
        if let Some(np) = self.view.now_playing.as_ref()
            && let Some(detail) = self.playing_detail()
            && let Some(adj) = detail.adjacent_episode(&np.vid, delta)
        {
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
        cmds.push(if delta > 0 {
            HostCommand::OpenNext
        } else {
            HostCommand::OpenPrevious
        });
    }

    fn play_next_drama(&mut self, cmds: &mut Vec<HostCommand>) {
        let candidates: Vec<(String, String)> = self.collect_active_drama_candidates();
        if candidates.is_empty() {
            cmds.push(playback::show_osd("暂无可切换的短剧片单"));
            return;
        }
        let current_sid = self
            .view
            .now_playing
            .as_ref()
            .map(|np| np.series_id.as_str())
            .or_else(|| {
                self.view
                    .selected_drama
                    .as_ref()
                    .map(|d| d.series_id.as_str())
            });
        let next_idx = current_sid
            .and_then(|sid| candidates.iter().position(|(id, _)| id == sid))
            .map(|pos| (pos + 1) % candidates.len())
            .unwrap_or(0);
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
        let primary = match self.view.active_tab {
            NavTab::Recommend => self
                .view
                .home_sections
                .get(self.view.home_section_idx)
                .map(|(_, items)| from_summaries(items))
                .unwrap_or_default(),
            NavTab::Rank => from_summaries(&self.view.rank_items),
            NavTab::Category => from_summaries(&self.view.category_items),
            NavTab::Search => from_summaries(&self.view.search_items),
            NavTab::Library => self
                .persisted
                .favorites
                .iter()
                .map(|f| (f.series_id.clone(), f.title.clone()))
                .collect(),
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
        if source_id != SOURCE_ID {
            cmds.push(source_error(request_id, "未知的红果短剧数据源"));
            return;
        }

        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            let cur = decode_feed_cursor(page);
            let page_num = cur.page.max(1);
            self.start_search_fetch(
                host,
                q.to_string(),
                page_num,
                FeedTarget::SourceBrowse { request_id },
            );
            return;
        }

        let Some(path) = parse_folder_id(folder_id) else {
            cmds.push(source_error(request_id, "无效的红果目录路径"));
            return;
        };

        match path {
            FolderPath::Root => match build_root_page(&self.persisted) {
                Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                    request_id,
                    page: Box::new(p),
                }),
                Err(_) => cmds.push(source_error(request_id, "构建红果根目录失败")),
            },
            FolderPath::RankRoot => match build_rank_root_page() {
                Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                    request_id,
                    page: Box::new(p),
                }),
                Err(_) => cmds.push(source_error(request_id, "构建榜单目录失败")),
            },
            FolderPath::CategoryRoot => match build_category_root_page() {
                Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                    request_id,
                    page: Box::new(p),
                }),
                Err(_) => cmds.push(source_error(request_id, "构建分类目录失败")),
            },
            FolderPath::Favorites => {
                let offset = decode_offset_cursor(page);
                match build_favorites_page(&self.persisted, offset) {
                    Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                        request_id,
                        page: Box::new(p),
                    }),
                    Err(_) => cmds.push(source_error(request_id, "构建收藏列表失败")),
                }
            }
            FolderPath::History => {
                let offset = decode_offset_cursor(page);
                match build_history_page(&self.persisted, offset) {
                    Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                        request_id,
                        page: Box::new(p),
                    }),
                    Err(_) => cmds.push(source_error(request_id, "构建历史列表失败")),
                }
            }
            FolderPath::Home => {
                if !self.view.home_sections.is_empty() {
                    let items = flatten_home_sections(&self.view.home_sections);
                    self.emit_home_browse_page(request_id, &items, cmds);
                } else {
                    self.start_web_home(host, Some(request_id));
                }
            }
            FolderPath::Rank(chart) => {
                let cursor = decode_feed_cursor(page);
                self.start_rank_fetch(
                    host,
                    chart,
                    cursor,
                    FeedTarget::SourceBrowse { request_id },
                    cmds,
                );
            }
            FolderPath::Category(category) => {
                let cursor = decode_feed_cursor(page);
                let theme_id = filters
                    .get(FILTER_THEME_ID)
                    .map(String::as_str)
                    .filter(|v| !v.is_empty() && *v != "all")
                    .map(str::to_string);
                self.start_category_fetch(
                    host,
                    category,
                    theme_id,
                    cursor,
                    FeedTarget::SourceBrowse { request_id },
                    cmds,
                );
            }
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
        if source_id != SOURCE_ID {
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
            video_tab_hosts: Vec::new(),
            video_tab_idx: 0,
            detail_host_idx: 0,
            fallback_api_url: None,
            probe_urls: Vec::new(),
            probe_url_idx: 0,
            probe: None,
            probe_step_count: 0,
            probe_range_start: 0,
            probe_range_end: INITIAL_MP4_PROBE_END,
        });

        self.ensure_device_or_run(host, DeviceWork::Resolve(pipeline), cmds);
    }

    // -----------------------------------------------------------------------
    // Async Orchestration & Single-Flight Device Registration
    // -----------------------------------------------------------------------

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
            let mut rng_seed = self.rng_fallback_state;
            let mut rng_fn = |buf: &mut [u8]| {
                if host.random(buf).is_err() {
                    for chunk in buf.chunks_mut(8) {
                        rng_seed = rng_seed
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1442695040888963407);
                        let bytes = rng_seed.to_le_bytes();
                        chunk.copy_from_slice(&bytes[..chunk.len()]);
                    }
                }
            };
            let built = build_device_register_request(now, &mut rng_fn);
            self.rng_fallback_state = rng_seed;

            match built {
                Ok((spec, cdid)) => {
                    self.device_reg_in_flight = true;
                    if self
                        .start_http(
                            host,
                            spec,
                            HttpJobKind::DeviceRegister { cdid },
                            MAX_API_BODY_BYTES,
                            false,
                            None,
                        )
                        .is_err()
                    {
                        self.device_reg_in_flight = false;
                        self.device_reg_cooldown_until_ms = now.saturating_add(DEVICE_COOLDOWN_MS);
                        let queued = std::mem::take(&mut self.pending_after_device);
                        for w in queued {
                            self.fallback_device_work_on_unavailable(host, w, cmds);
                        }
                    }
                }
                Err(_) => {
                    self.device_reg_cooldown_until_ms = now.saturating_add(DEVICE_COOLDOWN_MS);
                    let queued = std::mem::take(&mut self.pending_after_device);
                    for w in queued {
                        self.fallback_device_work_on_unavailable(host, w, cmds);
                    }
                }
            }
        }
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
                    let page_num = cursor.page.max(1);
                    let fallback_target = match cancel_id {
                        Some(rid) => FeedTarget::SourceBrowse { request_id: rid },
                        None => FeedTarget::Sidebar {
                            append: cursor.offset > 0,
                        },
                    };
                    self.start_web_rank(host, chart, page_num, fallback_target);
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
            DeviceWork::DetailForSidebar { series_id } => {
                self.start_detail_for_sidebar(host, device, series_id, 0);
            }
            DeviceWork::DetailForBrowse {
                request_id,
                series_id,
                offset,
            } => {
                self.start_detail_for_browse(host, device, request_id, series_id, offset, 0, cmds);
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
                self.start_web_rank(host, chart, cursor.page.max(1), target);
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
            DeviceWork::DetailForSidebar { series_id } => {
                if self.detail_pending.as_deref() == Some(series_id.as_str()) {
                    self.view.error_banner =
                        Some("暂时连不上红果服务，剧集目录没有拉取成功，请稍后重试".into());
                }
                self.push_ui_refresh(cmds);
            }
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
            DeviceWork::Cloud { round, .. } => {
                log_warn(cmds, "hongguo cloud: anonymous device session unavailable");
                self.cloud_call_done(
                    host,
                    round,
                    Some(CloudError::Other("device session unavailable".into())),
                    cmds,
                );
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
        self.close_jobs(host, |job| job.cancel_request_id == Some(request_id));
        self.pending_after_device
            .retain(|w| device_work_request_id(w) != Some(request_id));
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
        page: u32,
        target: FeedTarget,
    ) {
        let cancel_id = target_request_id(&target);
        let _ = self.start_http(
            host,
            build_web_rank_request(chart, page),
            HttpJobKind::WebRank { chart, target },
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
        page: u32,
        target: FeedTarget,
    ) {
        if matches!(target, FeedTarget::Sidebar { .. }) {
            self.view.loading_label = Some(format!("搜索「{query}」"));
        }
        let cancel_id = target_request_id(&target);
        let _ = self.start_http(
            host,
            build_web_search_request(&query, page),
            HttpJobKind::WebSearch {
                query,
                page,
                target,
            },
            MAX_API_BODY_BYTES,
            false,
            cancel_id,
        );
    }

    fn start_detail_for_sidebar<H: Host>(
        &mut self,
        host: &mut H,
        device: &DeviceSession,
        series_id: String,
        host_idx: usize,
    ) {
        let awaited = self.detail_pending.as_deref() == Some(series_id.as_str());
        let Some(&api_host) = DETAIL_HOSTS.get(host_idx) else {
            if awaited {
                self.view.error_banner = Some(DETAIL_FAILED_MESSAGE.into());
            }
            return;
        };
        let now = self.now_ms(host);
        let built = self.with_rng(host, |rng| {
            build_detail_preload_request(device, api_host, &series_id, now, rng)
        });
        let started = built.is_ok_and(|spec| {
            self.start_http(
                host,
                spec,
                HttpJobKind::DetailForSidebar {
                    series_id,
                    host_idx,
                },
                MAX_API_BODY_BYTES,
                false,
                None,
            )
            .is_ok()
        });
        if !started && awaited {
            self.view.error_banner = Some(DETAIL_FAILED_MESSAGE.into());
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
        cmds: &mut Vec<HostCommand>,
    ) {
        let Some(&api_host) = DETAIL_HOSTS.get(host_idx) else {
            cmds.push(source_error(request_id, "拉取剧集目录失败"));
            return;
        };
        let now = self.now_ms(host);
        let built = self.with_rng(host, |rng| {
            build_detail_preload_request(device, api_host, &series_id, now, rng)
        });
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
        // Stage 1: Ensure DramaDetail is loaded.
        if pipeline.detail.is_none() {
            let Some(&api_host) = DETAIL_HOSTS.get(pipeline.detail_host_idx) else {
                cmds.push(source_error(pipeline.request_id, "无法拉取剧集详情"));
                return;
            };
            let now = self.now_ms(host);
            let sid = pipeline.series_id.clone();
            let built = self.with_rng(host, |rng| {
                build_detail_preload_request(device, api_host, &sid, now, rng)
            });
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
            let Some(detail) = pipeline.detail.as_ref() else {
                cmds.push(source_error(pipeline.request_id, "缺少剧集详情"));
                return;
            };
            let chosen = if let Some(ref vid) = pipeline.target_vid {
                detail.find_episode_by_vid(vid).cloned()
            } else {
                // `playable_folder: true` -> resume last watched episode or ep 1.
                self.persisted
                    .history_for(&detail.series_id)
                    .and_then(|h| {
                        detail
                            .find_episode_by_vid(&h.last_vid)
                            .or_else(|| detail.find_episode_by_index(h.last_episode_index))
                    })
                    .or_else(|| detail.episodes.first())
                    .cloned()
            };
            let Some(ep) = chosen else {
                cmds.push(source_error(pipeline.request_id, "该短剧暂无可播放集数"));
                return;
            };
            pipeline.episode = Some(ep);
        }

        // Stage 3: Fetch video_tab play model (sticky host first, then remaining VIDEO_TAB_HOSTS).
        if pipeline.selected.is_none() {
            let now = self.now_ms(host);
            if pipeline.video_tab_hosts.is_empty() {
                let mut hosts = Vec::with_capacity(VIDEO_TAB_HOSTS.len());
                if let Some(sticky) = device.active_sticky_host(now) {
                    hosts.push(sticky.to_string());
                }
                for &h in &VIDEO_TAB_HOSTS {
                    if !hosts.iter().any(|existing| existing == h) {
                        hosts.push(h.to_string());
                    }
                }
                pipeline.video_tab_hosts = hosts;
                pipeline.video_tab_idx = 0;
            }

            if let Some(api_host) = pipeline
                .video_tab_hosts
                .get(pipeline.video_tab_idx)
                .cloned()
            {
                let vid = pipeline
                    .episode
                    .as_ref()
                    .map(|e| e.vid.clone())
                    .unwrap_or_default();
                let spec = self.with_rng(host, |rng| {
                    build_video_tab_request(device, &api_host, &vid, now, rng)
                });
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
                    self.start_search_fetch(host, q, 1, FeedTarget::Sidebar { append: false });
                }
            }
            NavTab::Library => {}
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
                    let next_page = self.view.search_cursor.page.max(1);
                    self.start_search_fetch(
                        host,
                        q,
                        next_page,
                        FeedTarget::Sidebar { append: true },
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
                            Err(format!("HTTP {status}")),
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
                                Err(format!("http_read error: {code:?}")),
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
                        Err("unexpected upload response".into()),
                        cmds,
                    );
                }
                Err(code) => {
                    self.on_http_finished(
                        host,
                        win,
                        job.kind,
                        Err(format!("http_start error: {code:?}")),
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
                                Err(format!("take_blob error: {code:?}")),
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
                            Err("response body exceeds limit".into()),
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
                                self.on_http_finished(host, win, job.kind, Err(err), cmds);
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
                                    Err(format!("http_read error: {code:?}")),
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
                        Err(format!("http_read error: {code:?}")),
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
        outcome: Result<HttpDone, String>,
        cmds: &mut Vec<HostCommand>,
    ) {
        match kind {
            HttpJobKind::DeviceRegister { cdid } => {
                self.device_reg_in_flight = false;
                let now = self.now_ms(host);
                let parsed = outcome.and_then(|done| {
                    let set_cookies: Vec<String> = done
                        .headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                        .map(|(_, v)| v.clone())
                        .collect();
                    parse_device_register_response(&done.body, &set_cookies, &cdid, now)
                });
                let queued = std::mem::take(&mut self.pending_after_device);
                match parsed {
                    Ok(dev) => {
                        self.persisted.device = Some(dev.clone());
                        self.device_reg_cooldown_until_ms = 0;
                        self.save_state(host, false);
                        for work in queued {
                            self.execute_device_work(host, &dev, work, cmds);
                        }
                    }
                    Err(_) => {
                        self.device_reg_cooldown_until_ms = now.saturating_add(DEVICE_COOLDOWN_MS);
                        for work in queued {
                            self.fallback_device_work_on_unavailable(host, work, cmds);
                        }
                    }
                }
            }
            HttpJobKind::WebHome { source_request_id } => {
                self.view.loading_label = None;
                let parsed = outcome.and_then(|done| {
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
                            let flat = flatten_home_sections(&self.view.home_sections);
                            self.emit_home_browse_page(rid, &flat, cmds);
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
                    .and_then(|done| parse_app_rank_response(&done.body, chart))
                    .and_then(|res| {
                        if res.items.is_empty() {
                            Err("empty App rank".into())
                        } else {
                            Ok(res)
                        }
                    });
                match parsed {
                    Ok(feed) => self.deliver_rank_feed(chart, feed, target, cmds),
                    Err(_) => {
                        self.start_web_rank(host, chart, cursor.page.max(1), target);
                    }
                }
            }
            HttpJobKind::WebRank { chart, target, .. } => {
                let parsed = outcome.and_then(|done| {
                    let html = std::str::from_utf8(&done.body)
                        .map_err(|_| "rank HTML is not valid UTF-8".to_string())?;
                    parse_web_rank_html(html, chart)
                });
                match parsed {
                    Ok(feed) => self.deliver_rank_feed(chart, feed, target, cmds),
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
                let parsed = outcome.and_then(|done| {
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
            HttpJobKind::WebSearch {
                query,
                page,
                target,
            } => {
                let parsed = outcome
                    .and_then(|done| parse_web_search_response(&done.body, &query))
                    .and_then(|res| {
                        if res.items.is_empty() {
                            Err("empty web search".into())
                        } else {
                            Ok(res)
                        }
                    });
                match parsed {
                    Ok(feed) => self.deliver_search_feed(&query, feed, target, cmds),
                    Err(_) => {
                        let cursor = FeedCursor {
                            page,
                            ..FeedCursor::default()
                        };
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
                }
            }
            HttpJobKind::AppSearch { query, target, .. } => {
                let parsed = outcome.and_then(|done| parse_app_search_response(&done.body));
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
            HttpJobKind::DetailForSidebar {
                series_id,
                host_idx,
            } => {
                let parsed =
                    outcome.and_then(|done| parse_detail_preload_response(&done.body, &series_id));
                match parsed {
                    Ok(detail) => {
                        self.cache_detail(detail.clone());
                        if self.detail_pending.as_deref() == Some(series_id.as_str()) {
                            self.detail_pending = None;
                            let same = self
                                .view
                                .selected_drama
                                .as_ref()
                                .is_some_and(|d| d.series_id == series_id);
                            if !same {
                                self.view.detail_chunk = self.default_detail_chunk(&detail);
                            }
                            self.view.selected_drama = Some(detail);
                            self.view.error_banner = None;
                        }
                        self.push_ui_refresh(cmds);
                    }
                    Err(err) => {
                        if host_idx + 1 < DETAIL_HOSTS.len()
                            && let Some(dev) = self.persisted.device.clone()
                        {
                            self.start_detail_for_sidebar(host, &dev, series_id, host_idx + 1);
                        } else {
                            log_warn(cmds, format!("hongguo detail: {err}"));
                            if self.detail_pending.as_deref() == Some(series_id.as_str()) {
                                self.view.error_banner = Some(DETAIL_FAILED_MESSAGE.into());
                            }
                        }
                        self.push_ui_refresh(cmds);
                    }
                }
            }
            HttpJobKind::DetailForBrowse {
                request_id,
                series_id,
                offset,
                host_idx,
            } => {
                let parsed =
                    outcome.and_then(|done| parse_detail_preload_response(&done.body, &series_id));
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
                        if host_idx + 1 < DETAIL_HOSTS.len()
                            && let Some(dev) = self.persisted.device.clone()
                        {
                            self.start_detail_for_browse(
                                host,
                                &dev,
                                request_id,
                                series_id,
                                offset,
                                host_idx + 1,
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
                let parsed = outcome.and_then(|done| {
                    parse_detail_preload_response(&done.body, &pipeline.series_id)
                });
                match parsed {
                    Ok(detail) => {
                        self.cache_detail(detail.clone());
                        pipeline.detail = Some(detail);
                        if let Some(dev) = self.persisted.device.clone() {
                            self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                        } else {
                            cmds.push(source_error(pipeline.request_id, "缺少匿名设备会话"));
                        }
                    }
                    Err(_) => {
                        pipeline.detail_host_idx += 1;
                        if let Some(dev) = self.persisted.device.clone() {
                            self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                        } else {
                            cmds.push(source_error(pipeline.request_id, "拉取剧集详情失败"));
                        }
                    }
                }
            }
            HttpJobKind::ResolveVideoTab(mut pipeline) => {
                let vid = pipeline
                    .episode
                    .as_ref()
                    .map(|e| e.vid.clone())
                    .unwrap_or_default();
                let current_host = pipeline
                    .video_tab_hosts
                    .get(pipeline.video_tab_idx)
                    .cloned();
                let parsed: Result<ResolvedPlayModel, String> =
                    outcome.and_then(|done| parse_video_tab_response(&done.body, &vid));

                match parsed {
                    Ok(model) => {
                        if pipeline.fallback_api_url.is_none() {
                            pipeline.fallback_api_url = model.fallback_api_url.clone();
                        }
                        match select_best_stream(&model, pipeline.quality) {
                            Ok(selected) => {
                                if let Some(working_host) = current_host {
                                    let now = self.now_ms(host);
                                    if let Some(dev) = self.persisted.device.as_mut() {
                                        dev.sticky_video_tab_host = Some(working_host);
                                        dev.sticky_host_until_ms =
                                            now.saturating_add(STICKY_HOST_TTL_MS);
                                    }
                                    self.save_state(host, false);
                                }
                                pipeline.selected = Some(selected);
                                if let Some(dev) = self.persisted.device.clone() {
                                    self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                                }
                            }
                            Err(_) => {
                                pipeline.video_tab_idx += 1;
                                if let Some(dev) = self.persisted.device.clone() {
                                    self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                                }
                            }
                        }
                    }
                    Err(_) => {
                        pipeline.video_tab_idx += 1;
                        if let Some(dev) = self.persisted.device.clone() {
                            self.advance_resolve_pipeline(host, &dev, pipeline, cmds);
                        }
                    }
                }
            }
            HttpJobKind::ResolveFallbackPlay(mut pipeline) => {
                let parsed = outcome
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
            HttpJobKind::ResolveMp4Probe(mut pipeline) => {
                self.handle_mp4_probe_completion(host, &mut pipeline, outcome, cmds);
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
                    let cues = build_danmaku_cues(&accumulated, duration_secs);
                    let count = cues.len();
                    self.danmaku_cache = Some(EpisodeDanmakuCache {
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
                        self.maybe_emit_danmaku_overlay(host, win, cmds);
                        self.push_ui_refresh(cmds);
                    }
                }
            }
            kind @ (HttpJobKind::LoginQr { .. }
            | HttpJobKind::LoginPoll { .. }
            | HttpJobKind::LoginHop { .. }
            | HttpJobKind::AccountInfo { .. }) => {
                self.on_login_http(host, kind, outcome, cmds);
            }
            // Best effort; the local logout already happened.
            HttpJobKind::Logout => {}
            HttpJobKind::Cloud { call, round } => {
                self.on_cloud_finished(host, call, round, outcome, cmds);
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

                let now = self.now_ms(host);
                let media = match build_resolved_media(
                    host,
                    detail,
                    ep,
                    selected,
                    &plan,
                    LazyFallbackInfo {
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

                let ep_num = ep.index.max(1);
                let duration_secs = if selected.duration_secs > 0.0 {
                    selected.duration_secs
                } else {
                    ep.duration_secs
                };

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
                });
                // The sidebar's episode grid reads the playing catalog from the cache.
                self.cache_detail(detail.clone());
                if self
                    .view
                    .selected_drama
                    .as_ref()
                    .is_some_and(|d| d.series_id == detail.series_id)
                {
                    self.view.selected_drama = Some(detail.clone());
                }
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
        feed: FeedPageResult,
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
                let folder = format!("rank/{}", chart.as_str());
                let breadcrumbs = vec![
                    BreadcrumbItem {
                        folder_id: None,
                        label: "红果短剧".into(),
                    },
                    BreadcrumbItem {
                        folder_id: Some("rank".into()),
                        label: "热门榜单".into(),
                    },
                    BreadcrumbItem {
                        folder_id: Some(folder.clone()),
                        label: chart.label().into(),
                    },
                ];
                match build_drama_list_page(
                    Some(folder),
                    Some("rank".into()),
                    chart.label(),
                    breadcrumbs,
                    &feed.items,
                    Some(&feed.next_cursor),
                    Vec::new(),
                    &self.persisted,
                ) {
                    Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                        request_id,
                        page: Box::new(p),
                    }),
                    Err(_) => cmds.push(source_error(request_id, "构建榜单页面失败")),
                }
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
                let folder = format!("cat/{}", category.as_str());
                let breadcrumbs = vec![
                    BreadcrumbItem {
                        folder_id: None,
                        label: "红果短剧".into(),
                    },
                    BreadcrumbItem {
                        folder_id: Some("category".into()),
                        label: "分类精选".into(),
                    },
                    BreadcrumbItem {
                        folder_id: Some(folder.clone()),
                        label: category.label().into(),
                    },
                ];
                let filters: Vec<_> = build_theme_source_filter(&feed.themes, selected_theme)
                    .into_iter()
                    .collect();
                match build_drama_list_page(
                    Some(folder),
                    Some("category".into()),
                    category.label(),
                    breadcrumbs,
                    &feed.items,
                    Some(&feed.next_cursor),
                    filters,
                    &self.persisted,
                ) {
                    Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                        request_id,
                        page: Box::new(p),
                    }),
                    Err(_) => cmds.push(source_error(request_id, "构建分类页面失败")),
                }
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
                let title = format!("搜索：{query}");
                let breadcrumbs = vec![
                    BreadcrumbItem {
                        folder_id: None,
                        label: "红果短剧".into(),
                    },
                    BreadcrumbItem {
                        folder_id: None,
                        label: title.clone(),
                    },
                ];
                match build_drama_list_page(
                    None,
                    None,
                    &title,
                    breadcrumbs,
                    &feed.items,
                    Some(&feed.next_cursor),
                    Vec::new(),
                    &self.persisted,
                ) {
                    Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                        request_id,
                        page: Box::new(p),
                    }),
                    Err(_) => cmds.push(source_error(request_id, "构建搜索结果页面失败")),
                }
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

    fn emit_home_browse_page(
        &self,
        request_id: Id,
        items: &[DramaSummary],
        cmds: &mut Vec<HostCommand>,
    ) {
        let breadcrumbs = vec![
            BreadcrumbItem {
                folder_id: None,
                label: "红果短剧".into(),
            },
            BreadcrumbItem {
                folder_id: Some("home".into()),
                label: "首页热播".into(),
            },
        ];
        match build_drama_list_page(
            Some("home".into()),
            None,
            "首页热播",
            breadcrumbs,
            items,
            None,
            Vec::new(),
            &self.persisted,
        ) {
            Ok(p) => cmds.push(HostCommand::ProvideSourcePage {
                request_id,
                page: Box::new(p),
            }),
            Err(_) => cmds.push(source_error(request_id, "构建首页页面失败")),
        }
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
        if !self.persisted.settings.danmaku_enabled {
            return;
        }
        let Some(np) = self.view.now_playing.clone() else {
            return;
        };
        if self.danmaku_cache.as_ref().is_some_and(|c| c.vid == np.vid) {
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
            ModalKind::Library => Some(build_library_modal(&self.persisted, &self.view)),
            ModalKind::Login => self.view.login.as_ref().map(build_login_modal),
            ModalKind::Settings => Some(build_settings_modal(&self.persisted, &self.view)),
            ModalKind::None => None,
        };
        if let Some(modal) = modal {
            cmds.push(HostCommand::OpenModal {
                modal: Box::new(modal),
            });
        }
    }

    /// Catalog of the drama that is playing (cover and episode grid in the sidebar).
    fn playing_detail(&self) -> Option<&DramaDetail> {
        let sid = self.view.now_playing.as_ref()?.series_id.as_str();
        self.detail_cache
            .iter()
            .rev()
            .find(|d| d.series_id == sid)
            .or_else(|| {
                self.view
                    .selected_drama
                    .as_ref()
                    .filter(|d| d.series_id == sid)
            })
    }

    fn record_now_playing_watched<H: Host>(&mut self, host: &mut H) {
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
            .or_else(|| {
                self.view
                    .selected_drama
                    .as_ref()
                    .map(|d| d.series_id.as_str())
            })
            .filter(|s| !s.is_empty())?;
        Some(self.build_favorite_entry_for_series(host, sid))
    }

    fn build_favorite_entry_for_series<H: Host>(
        &self,
        host: &mut H,
        series_id: &str,
    ) -> FavoriteEntry {
        let now = self.now_ms(host);
        if let Some(d) = self
            .view
            .selected_drama
            .as_ref()
            .filter(|d| d.series_id == series_id)
            .or_else(|| self.detail_cache.iter().find(|d| d.series_id == series_id))
        {
            return FavoriteEntry {
                series_id: d.series_id.clone(),
                title: d.title.clone(),
                cover: d.cover.clone(),
                vertical: d.vertical,
                episode_count: d.total_episodes(),
                added_at_ms: now,
                synced: false,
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
        DeviceWork::DetailForSidebar { .. }
        | DeviceWork::Danmaku { .. }
        | DeviceWork::Cloud { .. } => None,
    }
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
        video_tab_hosts: std::mem::take(&mut p.video_tab_hosts),
        video_tab_idx: p.video_tab_idx,
        detail_host_idx: p.detail_host_idx,
        fallback_api_url: p.fallback_api_url.take(),
        probe_urls: std::mem::take(&mut p.probe_urls),
        probe_url_idx: p.probe_url_idx,
        probe: p.probe.take(),
        probe_step_count: p.probe_step_count,
        probe_range_start: p.probe_range_start,
        probe_range_end: p.probe_range_end,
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
    fn control_commands_presets_settings_and_modals_work_end_to_end() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();

        // PresetActivated updates active_preset cleanly.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::PresetActivated {
                        preset_id: format!("plugin:hongguo.drama:{PRESET_PORTRAIT}"),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::SetSidebar { .. }))
        );
        assert_eq!(
            plugin.control.view_state().active_preset.as_deref(),
            Some(PRESET_PORTRAIT)
        );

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
            HostCommand::ActivatePreset { preset_id: Some(id) } if id == PRESET_LANDSCAPE
        )));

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
            HostCommand::ActivatePreset { preset_id: Some(id) } if id == PRESET_IMMERSE
        )));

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
                .any(|c| matches!(c, HostCommand::ActivatePreset { preset_id: None }))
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

        // CMD_SEARCH & CMD_SETTINGS open respective modals.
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
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::OpenModal { modal } if modal.id == MODAL_LIBRARY_ID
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

        // CMD_TOGGLE_FAVORITE on selected drama persists favorite cleanly.
        plugin.control.view.selected_drama = Some(DramaDetail {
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

    #[test]
    fn source_browse_search_entry_action_and_media_ended_history() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();

        // 1. SourceBrowse root returns 5 virtual folders synchronously.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceBrowse {
                        request_id: Id(101),
                        source_id: SOURCE_ID.into(),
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
            HostCommand::ProvideSourcePage { request_id: Id(101), page } if page.entries.len() == 5
        )));

        // 2. SourceBrowse with search query triggers web search and delivers filtered page.
        let cmds = plugin
            .on_event(
                scoped_event(
                    1,
                    gen0,
                    HostEvent::SourceBrowse {
                        request_id: Id(102),
                        source_id: SOURCE_ID.into(),
                        folder_id: None,
                        page: None,
                        query: Some("玫瑰".into()),
                        filters: BTreeMap::new(),
                    },
                ),
                &mut host,
            )
            .unwrap();
        assert!(cmds.is_empty());
        let (search_op, task) = host.inner.pop();
        assert!(matches!(task, Task::HttpStart { url, .. } if url.contains("hongguoduanju.com")));
        let search_json = json!({
            "code": 0,
            "searchList": [{
                "video_data": {
                    "series_id": "7598772971283008537",
                    "series_name": "玫瑰陷阱",
                    "series_cover": "https://p3-novel.byteimg.com/novel-pic/abc.heic",
                    "series_intro": "悬疑反转短剧",
                    "episode_cnt": 80,
                    "vertical": true
                }
            }]
        });
        let cmds = deliver_http_response(
            &mut plugin,
            &mut host,
            gen0,
            search_op,
            200,
            vec![],
            search_json.to_string().as_bytes(),
            true,
        );
        assert!(cmds.iter().any(|c| matches!(
            c,
            HostCommand::ProvideSourcePage { request_id: Id(102), page }
                if page.entries.len() == 1 && page.entries[0].id == "drama/7598772971283008537"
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
            .position(|(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains("multi_video_detail")))
            .expect("expected detail preload request");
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

        // Step 3: Deliver video_tab response with spade_a + encrypted stream URL.
        let tab_idx = host
            .inner
            .tasks
            .iter()
            .position(
                |(_, t)| matches!(t, Task::HttpStart { url, .. } if url.contains("video_tab")),
            )
            .expect("expected video_tab request");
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
                "video_model_data": {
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
        });
        plugin.control.danmaku_cache = Some(EpisodeDanmakuCache {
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
        let body = body_handle
            .and_then(|h| host.recorded_blobs.get(&h))
            .map(|b| String::from_utf8_lossy(b).into_owned());
        HttpCall {
            op,
            url,
            headers,
            follow_redirects,
            body,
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
        let mut seen = send(&mut plugin, &mut host, gen0, command(CMD_LIBRARY));
        assert!(opens_modal(&seen, MODAL_LIBRARY_ID));
        let _ = host.inner.take_all_tasks();

        let op = login_until_secret_write(&mut plugin, &mut host, gen0, &mut seen);
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            completed_ok(op, json!({ "stored": true, "revision": "2" })),
        );
        assert!(opens_modal(&cmds, MODAL_LIBRARY_ID), "back to the library");
        assert_eq!(toasts(&cmds), vec!["已登录红果账号".to_string()]);
        seen.extend(cmds);
        assert_eq!(plugin.control.modal, ModalKind::Library);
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
    fn library_search_detail_play_and_dismissal() {
        let (mut plugin, mut host, gen0) = boot_control_plugin();
        plugin.control.persisted.device = Some(test_device());

        let cmds = send(&mut plugin, &mut host, gen0, command(CMD_SEARCH));
        assert!(opens_modal(&cmds, MODAL_LIBRARY_ID));
        assert_eq!(plugin.control.view.active_tab, NavTab::Search);
        let _ = host.inner.take_all_tasks();

        // An empty query is answered inline under the box and starts nothing.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            submit(MODAL_LIBRARY_ID, &[("q", "  \n ")]),
        );
        assert_eq!(toasts(&cmds), vec!["请输入要搜索的剧名".to_string()]);
        assert!(host.inner.tasks.is_empty());

        // A query is cleaned to one line and searched on the search tab.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            submit(MODAL_LIBRARY_ID, &[("q", "  霸道\t总裁  ")]),
        );
        assert!(opens_modal(&cmds, MODAL_LIBRARY_ID));
        assert_eq!(plugin.control.view.search_query, "霸道 总裁");
        assert!(
            host.inner
                .tasks
                .iter()
                .any(|(_, t)| matches!(t, Task::HttpStart { .. }))
        );
        let _ = host.inner.take_all_tasks();

        // A drama opens its detail page in the library and waits for its catalog.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            action(&format!("{ACT_PREFIX_DRAMA}7001")),
        );
        assert!(opens_modal(&cmds, MODAL_LIBRARY_ID));
        assert!(plugin.control.view.detail_open);
        assert_eq!(plugin.control.detail_pending.as_deref(), Some("7001"));
        assert!(
            host.inner
                .tasks
                .iter()
                .any(|(_, t)| matches!(t, Task::HttpStart { .. }))
        );

        // Playing an episode closes the library so the video is visible.
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            action(&format!("{ACT_PREFIX_PLAY_EP}7001.8001")),
        );
        assert!(closes_modal(&cmds, MODAL_LIBRARY_ID));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, HostCommand::OpenSourceEntry { .. }))
        );
        assert_eq!(plugin.control.modal, ModalKind::None);
        assert!(plugin.control.detail_pending.is_none());

        // Esc closes the library.
        let _ = send(&mut plugin, &mut host, gen0, command(CMD_LIBRARY));
        let cmds = send(
            &mut plugin,
            &mut host,
            gen0,
            HostEvent::ModalCancel {
                id: MODAL_LIBRARY_ID.into(),
            },
        );
        assert!(!opens_modal(&cmds, MODAL_LIBRARY_ID));
        assert_eq!(plugin.control.modal, ModalKind::None);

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
}
