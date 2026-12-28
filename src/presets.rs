//! Declarative workspace presets, command/action identifiers, and binge-mode helpers
//! for Hongguo short-drama playback on Iris `v0.0.24`.

/// Plugin identifier declared in `plugin.json`.
pub const PLUGIN_ID: &str = "hongguo.drama";

/// Primary media source (「推荐」) declared in `plugin.json`. Episodes, playlists and resolves
/// always use this id; the other sources only open a different top-level folder.
pub const SOURCE_ID: &str = "hongguo";

/// The other sources, shown by Iris as tabs next to 「推荐」.
pub const SOURCE_RANK: &str = "hongguo_rank";
pub const SOURCE_CATEGORY: &str = "hongguo_category";
pub const SOURCE_FAVORITES: &str = "hongguo_favorites";
pub const SOURCE_HISTORY: &str = "hongguo_history";

/// Every declared source id in manifest order (Iris shows the tabs in this order).
pub const ALL_SOURCE_IDS: [&str; 5] = [
    SOURCE_ID,
    SOURCE_RANK,
    SOURCE_CATEGORY,
    SOURCE_FAVORITES,
    SOURCE_HISTORY,
];

/// Whether `id` is one of this plugin's sources.
pub fn is_own_source(id: &str) -> bool {
    ALL_SOURCE_IDS.contains(&id)
}

/// Portrait 9:16 binge-watching workspace preset ID.
pub const PRESET_PORTRAIT: &str = "binge-portrait";

/// Landscape 16:9 binge-watching workspace preset ID.
pub const PRESET_LANDSCAPE: &str = "binge-landscape";

/// Borderless always-on-top immersive portrait preset ID (sidebar collapsed for continuous aspect lock).
pub const PRESET_IMMERSE: &str = "binge-immerse";

/// All declared Hongguo preset IDs in display order.
pub const ALL_PRESET_IDS: [&str; 3] = [PRESET_PORTRAIT, PRESET_LANDSCAPE, PRESET_IMMERSE];

/// Modal & timed-overlay identifiers.
pub const MODAL_LOGIN_ID: &str = "hongguo_login";
pub const MODAL_SETTINGS_ID: &str = "hongguo_settings";
pub const DANMAKU_TRACK_ID: &str = "hongguo_danmaku";

/// Declared command IDs (matching `plugin.json` `commands[].id`).
pub const CMD_PORTRAIT_WINDOW: &str = "portrait_window";
pub const CMD_RESTORE_WINDOW: &str = "restore_window";
pub const CMD_LIBRARY: &str = "library";
pub const CMD_NEXT_EPISODE: &str = "next_episode";
pub const CMD_PREV_EPISODE: &str = "prev_episode";
pub const CMD_PREV_DRAMA: &str = "prev_drama";
pub const CMD_NEXT_DRAMA: &str = "next_drama";
pub const CMD_TOGGLE_ORIENTATION: &str = "toggle_orientation";
pub const CMD_TOGGLE_IMMERSE: &str = "toggle_immerse";
pub const CMD_TOGGLE_DRAWER: &str = "toggle_drawer";
pub const CMD_SEARCH: &str = "search";
pub const CMD_CYCLE_SPEED: &str = "cycle_speed";
pub const CMD_TOGGLE_FAVORITE: &str = "toggle_favorite";
pub const CMD_TOGGLE_DANMAKU: &str = "toggle_danmaku";
pub const CMD_EXIT_PRESET: &str = "exit_preset";
pub const CMD_SETTINGS: &str = "settings";

/// The first [`CONTEXT_COMMAND_COUNT`] commands act on the playing drama; Iris shows them as
/// buttons under the playlist title and in the right-click menu.
pub const CONTEXT_COMMAND_COUNT: usize = 5;

/// All declared command IDs in manifest order.
pub const ALL_COMMAND_IDS: [&str; 16] = [
    CMD_TOGGLE_FAVORITE,
    CMD_TOGGLE_DANMAKU,
    CMD_CYCLE_SPEED,
    CMD_TOGGLE_ORIENTATION,
    CMD_PORTRAIT_WINDOW,
    CMD_RESTORE_WINDOW,
    CMD_LIBRARY,
    CMD_NEXT_EPISODE,
    CMD_PREV_EPISODE,
    CMD_PREV_DRAMA,
    CMD_NEXT_DRAMA,
    CMD_TOGGLE_IMMERSE,
    CMD_TOGGLE_DRAWER,
    CMD_SEARCH,
    CMD_EXIT_PRESET,
    CMD_SETTINGS,
];

/// Static UI action IDs dispatched by sidebar widgets, toolbar buttons, and status badges.
pub const ACT_PRESET_PORTRAIT: &str = "preset_portrait";
pub const ACT_PRESET_LANDSCAPE: &str = "preset_landscape";
pub const ACT_PRESET_IMMERSE: &str = "preset_immerse";
pub const ACT_EXIT_PRESET: &str = CMD_EXIT_PRESET;

pub const ACT_LIBRARY: &str = CMD_LIBRARY;
pub const ACT_NEXT_EPISODE: &str = CMD_NEXT_EPISODE;
pub const ACT_PREV_EPISODE: &str = CMD_PREV_EPISODE;
pub const ACT_NEXT_DRAMA: &str = CMD_NEXT_DRAMA;
pub const ACT_TOGGLE_ORIENTATION: &str = CMD_TOGGLE_ORIENTATION;
pub const ACT_TOGGLE_IMMERSE: &str = CMD_TOGGLE_IMMERSE;
pub const ACT_TOGGLE_DRAWER: &str = CMD_TOGGLE_DRAWER;
pub const ACT_SEARCH: &str = CMD_SEARCH;
pub const ACT_CYCLE_SPEED: &str = CMD_CYCLE_SPEED;
pub const ACT_TOGGLE_FAVORITE: &str = CMD_TOGGLE_FAVORITE;
pub const ACT_TOGGLE_DANMAKU: &str = CMD_TOGGLE_DANMAKU;
pub const ACT_SETTINGS: &str = CMD_SETTINGS;

pub const ACT_PAGE_WATCHING: &str = "page_watching";
pub const ACT_PAGE_DISCOVER: &str = "page_discover";
pub const ACT_PAGE_MINE: &str = "page_mine";

pub const ACT_TAB_RECOMMEND: &str = "tab_recommend";
pub const ACT_TAB_RANK: &str = "tab_rank";
pub const ACT_TAB_CATEGORY: &str = "tab_category";
pub const ACT_TAB_SEARCH: &str = "tab_search";
pub const ACT_MINE_FAVORITES: &str = "mine_favorites";
pub const ACT_MINE_HISTORY: &str = "mine_history";

pub const ACT_OPEN_EPISODES: &str = "open_episodes";
/// Sidebar episode-page drop-down (`value` = zero-based chunk index).
pub const ACT_EP_CHUNK_PICK: &str = "ep_chunk_pick";
/// Sidebar category theme drop-down (`value` = theme id or `"all"`).
pub const ACT_THEME_PICK: &str = "theme_pick";
pub const ACT_REFRESH: &str = "refresh_feed";
pub const ACT_LOAD_MORE: &str = "load_more";
pub const ACT_SEARCH_SUBMIT: &str = "search_submit";
pub const ACT_SEARCH_CLEAR: &str = "search_clear";
pub const ACT_RESET_DEVICE: &str = "reset_device";
pub const ACT_CLEAR_HISTORY: &str = "clear_history";

/// Account (web QR login) and cloud-sync action IDs.
pub const ACT_LOGIN: &str = "login";
pub const ACT_LOGIN_POLL: &str = "login_poll";
pub const ACT_LOGIN_REFRESH: &str = "login_refresh";
pub const ACT_LOGIN_CANCEL: &str = "login_cancel";
pub const ACT_LOGOUT: &str = "logout";
pub const ACT_SYNC_NOW: &str = "sync_now";

/// Parameterized action ID prefixes (dot-separated so every ID passes `iris_api::is_valid_id`).
pub const ACT_PREFIX_HOME_SECTION: &str = "home_sec.";
pub const ACT_PREFIX_CHART: &str = "chart.";
pub const ACT_PREFIX_CATEGORY: &str = "cat.";
pub const ACT_PREFIX_PLAY_DRAMA: &str = "play.";
pub const ACT_PREFIX_PLAY_EP: &str = "ep.";
pub const ACT_PREFIX_EP_CHUNK: &str = "chunk.";
pub const ACT_PREFIX_FAV: &str = "fav.";
pub const ACT_PREFIX_SWITCH_SEASON: &str = "season.";
pub const ACT_SEARCH_SEASONS: &str = "search_seasons";

/// Supported playback speed steps cycled by `cycle_speed` (keeps indices 0..=3 stable for
/// existing persisted settings while adding official 3.0× and 0.75× tiers).
pub const SPEED_STEPS: [f64; 6] = [1.0, 1.25, 1.5, 2.0, 3.0, 0.75];

/// Returns the speed multiplier for `index` (clamped/wrapped safely into `SPEED_STEPS`).
pub fn speed_at(index: usize) -> f64 {
    SPEED_STEPS[index % SPEED_STEPS.len()]
}

/// Advances to the next speed step in `SPEED_STEPS`, returning `(next_index, next_speed)`.
pub fn next_speed(current_index: usize) -> (usize, f64) {
    let next_idx = (current_index.wrapping_add(1)) % SPEED_STEPS.len();
    (next_idx, SPEED_STEPS[next_idx])
}

/// Formats a speed multiplier as a concise badge/button label (e.g. `"1.0×"`, `"1.25×"`, `"0.75×"`).
pub fn format_speed_label(speed: f64) -> String {
    if (speed - 0.75).abs() < 0.01 {
        "0.75×".to_string()
    } else if (speed - 1.25).abs() < 0.01 {
        "1.25×".to_string()
    } else if (speed - 1.5).abs() < 0.01 {
        "1.5×".to_string()
    } else if (speed - 2.0).abs() < 0.01 {
        "2.0×".to_string()
    } else if (speed - 3.0).abs() < 0.01 {
        "3.0×".to_string()
    } else {
        format!("{speed:.1}×")
    }
}

/// Normalizes either a bare preset ID (`"binge-portrait"`) or a canonical host preset ID
/// (`"plugin:hongguo.drama:binge-portrait"`) to its static Hongguo preset ID.
pub fn normalize_preset_id(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed == "plugin:hongguo.drama" {
        return Some(PRESET_PORTRAIT);
    }
    let bare = trimmed
        .strip_prefix("plugin:hongguo.drama:")
        .unwrap_or(trimmed);
    match bare {
        PRESET_PORTRAIT => Some(PRESET_PORTRAIT),
        PRESET_LANDSCAPE => Some(PRESET_LANDSCAPE),
        PRESET_IMMERSE => Some(PRESET_IMMERSE),
        _ => None,
    }
}

/// Builds the runtime [`PresetSpec`] corresponding to one of Hongguo's binge layouts
/// (for dynamic switching via `HostCommand::SetPreset` under Plugin API `0.1.6`).
pub fn build_preset_spec(preset_id: &str) -> iris_plugin_sdk::api::PresetSpec {
    use iris_plugin_sdk::api::{
        AspectMode, PresetDockStyle, PresetOnEof, PresetOsdAnchor, PresetSide, PresetWindowFrame,
        SidebarTab,
    };
    use iris_plugin_sdk::preset::{PresetBuilder, PresetLayoutBuilder, PresetPlaybackBuilder};

    let base_playback = PresetPlaybackBuilder::new()
        .on_eof(PresetOnEof::Next)
        .single_click_pause(true)
        .seek_step(5.0)
        .aspect(AspectMode::Original);

    match normalize_preset_id(preset_id).unwrap_or(PRESET_PORTRAIT) {
        PRESET_LANDSCAPE => PresetBuilder::new("红果横屏看剧 16:9")
            .description("无边框暗夜横屏 16:9 追剧布局，右侧常驻红果选剧面板并自动连播")
            .icon("filmstrip")
            .open_source(SOURCE_ID)
            .layout(
                PresetLayoutBuilder::new()
                    .self_theme()
                    .window_frame(PresetWindowFrame::Frameless)
                    .dock_style(PresetDockStyle::Standard)
                    .fit_window_to_video(true)
                    .window_size(1280.0, 540.0)
                    .directory_side(PresetSide::Right)
                    .directory_width(320.0)
                    .directory_open(true)
                    .sidebar_mode(SidebarTab::Browse)
                    .exclusive_sidebar(true)
                    .osd_anchor(PresetOsdAnchor::TopCenter),
            )
            .playback(base_playback)
            .build(),
        PRESET_IMMERSE => PresetBuilder::new("红果纯享沉浸 · 竖屏置顶")
            .description("无边框收起侧栏并置顶窗口，全平台持续锁定视频原始比例与底缘悬浮条")
            .icon("pin")
            .open_source(SOURCE_ID)
            .layout(
                PresetLayoutBuilder::new()
                    .self_theme()
                    .window_frame(PresetWindowFrame::Frameless)
                    .dock_style(PresetDockStyle::Standard)
                    .fit_window_to_video(true)
                    .window_size(480.0, 854.0)
                    .directory_open(false)
                    .sidebar_mode(SidebarTab::Browse)
                    .exclusive_sidebar(true)
                    .always_on_top(true)
                    .osd_anchor(PresetOsdAnchor::TopCenter),
            )
            .playback(base_playback)
            .build(),
        _ => PresetBuilder::new("红果竖屏刷剧 9:16")
            .description("无边框暗夜竖屏 9:16 追剧布局，右侧常驻红果选剧面板并自动连播")
            .icon("video")
            .open_source(SOURCE_ID)
            .layout(
                PresetLayoutBuilder::new()
                    .self_theme()
                    .window_frame(PresetWindowFrame::Frameless)
                    .dock_style(PresetDockStyle::Standard)
                    .fit_window_to_video(true)
                    .window_size(800.0, 854.0)
                    .directory_side(PresetSide::Right)
                    .directory_width(320.0)
                    .directory_open(true)
                    .sidebar_mode(SidebarTab::Browse)
                    .exclusive_sidebar(true)
                    .osd_anchor(PresetOsdAnchor::TopCenter),
            )
            .playback(base_playback)
            .build(),
    }
}

/// Returns `true` when `preset_id` refers to one of Hongguo's declared presets
/// (either bare or prefixed with `"plugin:hongguo.drama:"`).
pub fn is_hongguo_preset(preset_id: &str) -> bool {
    normalize_preset_id(preset_id).is_some()
}

/// Returns a concise Chinese label for a Hongguo preset ID.
pub fn preset_short_label(preset_id: &str) -> Option<&'static str> {
    match normalize_preset_id(preset_id)? {
        PRESET_PORTRAIT => Some("竖屏 9:16"),
        PRESET_LANDSCAPE => Some("横屏 16:9"),
        PRESET_IMMERSE => Some("沉浸置顶"),
        _ => None,
    }
}

/// Recommends the standard docked preset matching a drama's aspect orientation.
pub const fn recommended_preset_for_orientation(is_portrait: bool) -> &'static str {
    if is_portrait {
        PRESET_PORTRAIT
    } else {
        PRESET_LANDSCAPE
    }
}

/// Computes the target preset when toggling between portrait and landscape modes.
pub fn next_orientation_preset(current: Option<&str>) -> &'static str {
    match current.and_then(normalize_preset_id) {
        Some(PRESET_PORTRAIT | PRESET_IMMERSE) => PRESET_LANDSCAPE,
        Some(PRESET_LANDSCAPE) | None => PRESET_PORTRAIT,
        _ => PRESET_PORTRAIT,
    }
}

/// Returns `true` if `current` is currently in a portrait-oriented preset (`binge-portrait` or `binge-immerse`).
pub fn is_portrait_preset(current: Option<&str>) -> bool {
    matches!(
        current.and_then(normalize_preset_id),
        Some(PRESET_PORTRAIT | PRESET_IMMERSE)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_plugin_sdk::api::{
        AspectMode, PresetDockStyle, PresetOnEof, PresetOsdAnchor, PresetSide, PresetThemeSpec,
        PresetWindowFrame, SidebarTab, ThemeMode, is_valid_hex_color, is_valid_id,
        v2::{Capability, Manifest, ViewportGesture},
    };
    use std::collections::BTreeSet;

    const MANIFEST_JSON: &str = include_str!("../plugin.json");

    #[test]
    fn plugin_manifest_deserializes_and_validates_strictly() {
        let manifest: Manifest =
            serde_json::from_str(MANIFEST_JSON).expect("plugin.json must decode into v2::Manifest");
        manifest
            .validate()
            .expect("plugin.json must pass Manifest::validate()");

        assert_eq!(manifest.id, PLUGIN_ID);
        assert_eq!(manifest.name, "红果短剧");
        assert_eq!(manifest.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(manifest.api_version.as_deref(), Some("0.0.10"));
        assert_eq!(
            manifest.viewport_gestures,
            [
                (ViewportGesture::SwipeUp, CMD_NEXT_EPISODE.to_owned()),
                (ViewportGesture::SwipeDown, CMD_PREV_EPISODE.to_owned()),
                (ViewportGesture::SwipeLeft, CMD_NEXT_DRAMA.to_owned()),
                (ViewportGesture::SwipeRight, CMD_PREV_DRAMA.to_owned()),
                (ViewportGesture::DoubleClick, CMD_TOGGLE_FAVORITE.to_owned()),
            ]
            .into()
        );
        assert_eq!(manifest.protocol, 2);
        assert_eq!(manifest.abi, 2);
        assert_eq!(manifest.entry.as_deref(), Some("plugin.wasm"));
        assert_eq!(manifest.settings_command_id.as_deref(), Some(CMD_SETTINGS));

        let expected_perms = [
            Capability::NetHttp,
            Capability::MediaSource,
            Capability::MediaEnhance,
            Capability::ReadState,
            Capability::ControlPlayback,
            Capability::Secrets,
            Capability::UiTheme,
            Capability::UiSidebar,
            Capability::UiModal,
            Capability::UiStatus,
            Capability::UiToolbar,
            Capability::UiOverlay,
            Capability::Notifications,
        ];
        assert_eq!(manifest.permissions.len(), expected_perms.len());
        for cap in expected_perms {
            assert!(
                manifest.permissions.contains(&cap),
                "missing capability {cap:?}"
            );
        }

        assert!(!manifest.network.net_public);
        assert!(manifest.network.public_ports.is_empty());
        assert!(manifest.network.tcp_targets.is_empty());
        let hosts: Vec<&str> = manifest
            .network
            .net_hosts
            .iter()
            .map(|r| r.host.as_str())
            .collect();
        for required in [
            "hongguoduanju.com",
            "*.hongguoduanju.com",
            "*.fqnovel.com",
            "*.snssdk.com",
            "*.qznovelvod.com",
            "*.fqnovelvod.com",
            "*.douyinvod.com",
            "*.byteimg.com",
            "*.fqnovelpic.com",
            "*.douyinpic.com",
        ] {
            assert!(hosts.contains(&required), "missing host rule {required}");
        }
        for rule in &manifest.network.net_hosts {
            assert_eq!(rule.schemes, vec!["https".to_string()]);
            assert_eq!(rule.ports, vec![443]);
        }

        assert_eq!(manifest.sources.len(), ALL_SOURCE_IDS.len());
        for ((src, expected_id), tab) in manifest
            .sources
            .iter()
            .zip(ALL_SOURCE_IDS)
            .zip(["推荐", "榜单", "分类", "收藏", "历史"])
        {
            assert_eq!(src.id, expected_id);
            // Iris uses the text after the last 「 · 」 as the tab label.
            assert_eq!(src.name, format!("{} · {tab}", manifest.name));
            assert_eq!(src.icon.as_deref(), Some("video"));
            assert_eq!(src.badge.as_deref(), Some("红果"));
            // Remote search only; favorites/history have no search yet.
            assert_eq!(src.supports_search, !matches!(tab, "收藏" | "历史"));
            assert!(!src.requires_auth);
            assert!(!src.configurable);
            assert!(!src.removable);
        }

        assert_eq!(
            manifest.subscribe_events,
            vec!["media_ended", "media_closed", "workspace_changed"]
        );

        assert_eq!(manifest.commands.len(), ALL_COMMAND_IDS.len());
        assert!(
            manifest.commands.iter().filter(|c| c.context_menu).count() <= 16,
            "context_menu command count must not exceed 16"
        );
        for (idx, (cmd, expected_id)) in manifest
            .commands
            .iter()
            .zip(ALL_COMMAND_IDS.iter())
            .enumerate()
        {
            assert_eq!(cmd.id, *expected_id);
            let in_action_row = idx < CONTEXT_COMMAND_COUNT;
            assert_eq!(cmd.context_menu, in_action_row, "command {}", cmd.id);
            if in_action_row {
                // Iris drops the 「插件名：」 prefix for the button text.
                let prefix = format!("{}：", manifest.name);
                assert!(cmd.title.starts_with(&prefix), "command {}", cmd.id);
            }
            assert!(
                cmd.shortcut_hint.as_deref().is_some_and(|s| !s.is_empty()),
                "command {} missing shortcut_hint",
                cmd.id
            );
        }
    }

    #[test]
    fn plugin_manifest_theme_and_presets_meet_host_bounds() {
        let manifest: Manifest = serde_json::from_str(MANIFEST_JSON).unwrap();
        let theme = manifest.theme.as_ref().expect("theme must be declared");
        assert_eq!(theme.mode, Some(ThemeMode::Dark));
        assert_eq!(theme.corner_radius, Some(0.0));
        assert_eq!(theme.line.as_deref(), Some("#00000000"));
        assert_eq!(theme.accent.as_deref(), Some("#FF4D5A"));

        for color in [
            &theme.window_bg,
            &theme.panel,
            &theme.hover,
            &theme.selected,
            &theme.line,
            &theme.line_strong,
            &theme.text,
            &theme.text_muted,
            &theme.text_dim,
            &theme.text_faint,
            &theme.accent,
            &theme.accent_text,
            &theme.danger,
            &theme.overlay,
            &theme.scrim,
            &theme.titlebar_bg,
            &theme.dock_bg,
            &theme.sidebar_bg,
            &theme.card_bg,
            &theme.timeline_track,
            &theme.timeline_buffer,
            &theme.timeline_fill,
            &theme.timeline_ab,
            &theme.timeline_marker,
        ]
        .into_iter()
        .flatten()
        {
            assert!(is_valid_hex_color(color), "invalid hex color {color}");
        }

        let shell = theme.shell.as_ref().expect("theme.shell must be declared");
        assert_eq!(shell.hide_dividers, Some(true));
        assert_eq!(shell.floating_dock_max_width, Some(0.0));
        assert_eq!(shell.dock_margin, Some(0.0));

        let manifest_preset = manifest.preset.as_ref().expect("primary preset required");
        assert_eq!(manifest_preset.name, "红果竖屏刷剧 9:16");
        let all_specs = [
            manifest_preset.clone(),
            build_preset_spec(PRESET_LANDSCAPE),
            build_preset_spec(PRESET_IMMERSE),
        ];

        for preset in &all_specs {
            assert_eq!(preset.open_source_id.as_deref(), Some(SOURCE_ID));
            assert!(preset.name.len() <= 64);
            assert!(preset.description.as_ref().is_none_or(|d| d.len() <= 160));
            preset.validate().expect("preset spec must validate");

            let layout = preset.layout.as_ref().expect("preset layout required");
            assert_eq!(layout.theme, Some(PresetThemeSpec::SelfTheme));
            assert_eq!(layout.window_frame, Some(PresetWindowFrame::Frameless));
            assert_eq!(layout.dock_style, Some(PresetDockStyle::Standard));
            assert_eq!(layout.fit_window_to_video, Some(true));
            assert_eq!(layout.sidebar_mode, Some(SidebarTab::Browse));
            assert_eq!(layout.exclusive_sidebar, Some(true));
            assert_eq!(layout.osd_anchor, Some(PresetOsdAnchor::TopCenter));
            if let Some([w, h]) = layout.window_size {
                assert!((480.0..=7680.0).contains(&w));
                assert!((300.0..=4320.0).contains(&h));
            }
            if let Some(dw) = layout.directory_width {
                assert!((160.0..=640.0).contains(&dw));
            }

            let pb = preset.playback.as_ref().expect("preset playback required");
            assert_eq!(pb.on_eof, Some(PresetOnEof::Next));
            assert_eq!(pb.single_click_pause, Some(true));
            assert_eq!(pb.seek_step, Some(5.0));
            assert_eq!(pb.aspect, Some(AspectMode::Original));
        }

        let portrait = &all_specs[0];
        let p_layout = portrait.layout.as_ref().unwrap();
        assert_eq!(p_layout.window_size, Some([800.0, 854.0]));
        assert_eq!(p_layout.directory_side, Some(PresetSide::Right));
        assert_eq!(p_layout.directory_width, Some(320.0));
        assert_eq!(p_layout.directory_open, Some(true));

        let landscape = &all_specs[1];
        let l_layout = landscape.layout.as_ref().unwrap();
        assert_eq!(l_layout.window_size, Some([1280.0, 540.0]));
        assert_eq!(l_layout.directory_side, Some(PresetSide::Right));
        assert_eq!(l_layout.directory_open, Some(true));

        let immerse = &all_specs[2];
        let i_layout = immerse.layout.as_ref().unwrap();
        assert_eq!(i_layout.window_size, Some([480.0, 854.0]));
        assert_eq!(i_layout.directory_open, Some(false));
        assert_eq!(i_layout.always_on_top, Some(true));
    }

    #[test]
    fn binge_presets_claim_an_exclusive_sidebar() {
        let raw: serde_json::Value = serde_json::from_str(MANIFEST_JSON).unwrap();
        assert_eq!(
            raw["preset"]["layout"]["exclusive_sidebar"],
            serde_json::Value::Bool(true),
            "primary preset must claim the sidebar"
        );
    }

    #[test]
    fn preset_and_speed_helpers_behave_consistently() {
        assert_eq!(next_speed(0), (1, 1.25));
        assert_eq!(next_speed(1), (2, 1.5));
        assert_eq!(next_speed(2), (3, 2.0));
        assert_eq!(next_speed(3), (4, 3.0));
        assert_eq!(next_speed(4), (5, 0.75));
        assert_eq!(next_speed(5), (0, 1.0));
        assert_eq!(speed_at(99), 2.0);
        assert_eq!(format_speed_label(0.75), "0.75×");
        assert_eq!(format_speed_label(1.0), "1.0×");
        assert_eq!(format_speed_label(1.25), "1.25×");
        assert_eq!(format_speed_label(1.5), "1.5×");
        assert_eq!(format_speed_label(2.0), "2.0×");
        assert_eq!(format_speed_label(3.0), "3.0×");

        assert!(is_hongguo_preset(PRESET_PORTRAIT));
        assert!(is_hongguo_preset("plugin:hongguo.drama:binge-landscape"));
        assert!(is_hongguo_preset("plugin:hongguo.drama:binge-immerse"));
        assert!(!is_hongguo_preset("default"));
        assert!(!is_hongguo_preset("plugin:other:binge-portrait"));

        assert_eq!(recommended_preset_for_orientation(true), PRESET_PORTRAIT);
        assert_eq!(recommended_preset_for_orientation(false), PRESET_LANDSCAPE);

        assert_eq!(
            next_orientation_preset(Some(PRESET_PORTRAIT)),
            PRESET_LANDSCAPE
        );
        assert_eq!(
            next_orientation_preset(Some(PRESET_IMMERSE)),
            PRESET_LANDSCAPE
        );
        assert_eq!(
            next_orientation_preset(Some(PRESET_LANDSCAPE)),
            PRESET_PORTRAIT
        );
        assert_eq!(next_orientation_preset(None), PRESET_PORTRAIT);

        let all_static_actions = [
            ACT_PRESET_PORTRAIT,
            ACT_PRESET_LANDSCAPE,
            ACT_PRESET_IMMERSE,
            ACT_EXIT_PRESET,
            ACT_NEXT_EPISODE,
            ACT_PREV_EPISODE,
            ACT_NEXT_DRAMA,
            ACT_TOGGLE_ORIENTATION,
            ACT_TOGGLE_IMMERSE,
            ACT_TOGGLE_DRAWER,
            ACT_SEARCH,
            ACT_CYCLE_SPEED,
            ACT_TOGGLE_FAVORITE,
            ACT_TOGGLE_DANMAKU,
            ACT_SETTINGS,
            ACT_PAGE_WATCHING,
            ACT_PAGE_DISCOVER,
            ACT_PAGE_MINE,
            ACT_TAB_RECOMMEND,
            ACT_TAB_RANK,
            ACT_TAB_CATEGORY,
            ACT_TAB_SEARCH,
            ACT_MINE_FAVORITES,
            ACT_MINE_HISTORY,
            ACT_LIBRARY,
            ACT_LOGIN,
            ACT_LOGIN_POLL,
            ACT_LOGIN_REFRESH,
            ACT_LOGIN_CANCEL,
            ACT_LOGOUT,
            ACT_SYNC_NOW,
            ACT_OPEN_EPISODES,
            ACT_EP_CHUNK_PICK,
            ACT_THEME_PICK,
            ACT_REFRESH,
            ACT_LOAD_MORE,
            ACT_SEARCH_SUBMIT,
            ACT_SEARCH_CLEAR,
            ACT_RESET_DEVICE,
            ACT_CLEAR_HISTORY,
        ];
        let mut unique = BTreeSet::new();
        for id in all_static_actions {
            assert!(is_valid_id(id), "invalid action id {id}");
            assert!(unique.insert(id), "duplicate action id {id}");
        }
    }
}
