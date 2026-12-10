//! Pure declarative UI builders for the Hongguo short-drama plugin (Iris `v0.0.24` widgets).
//!
//! - Sidebar: search, the now-playing card with its episode grid, poster rows for continue
//!   watching / favorites / recommendations, and the account line. Iris hides plugin toolbar
//!   buttons and status badges while the video is narrower than about 620 px (the portrait and
//!   immerse presets), so the sidebar carries every main control.
//! - Library modal: a tabbed poster grid and a drama detail page with the episode grid.
//! - Login modal: the QR code as a `PixelGrid`, polled by a modal timer.
//!
//! Every builder stays inside host validation limits (container depth <= 4, <= 512 widgets,
//! valid ids, built-in icon names) and sanitizes upstream text against control / bidi characters.

use iris_plugin_sdk::{
    api::{
        ButtonSpec, Color, PluginModal, RemoteResource, SelectOption, SidebarPanel, StatusBadge,
        ToolbarButton, Widget, is_valid_id,
        v2::{
            WireU64,
            enhance::{CueContent, CueLayout},
        },
    },
    ui::{ModalBuilder, SectionBuilder, SidebarBuilder, StatusBadgeBuilder, ToolbarButtonBuilder},
};

pub use iris_plugin_sdk::api::v2::enhance::TimedCue;

use crate::{
    account::{DEFAULT_ACCOUNT_NAME, QR_POLL_INTERVAL_MS},
    presets::{
        ACT_CLEAR_HISTORY, ACT_CYCLE_SPEED, ACT_EP_CHUNK_PICK, ACT_EXIT_PRESET, ACT_LIB_BACK,
        ACT_LIBRARY, ACT_LOAD_MORE, ACT_LOGIN, ACT_LOGIN_CANCEL, ACT_LOGIN_POLL, ACT_LOGIN_REFRESH,
        ACT_LOGOUT, ACT_MINE_FAVORITES, ACT_MINE_HISTORY, ACT_NEXT_EPISODE, ACT_OPEN_EPISODES,
        ACT_PREFIX_CATEGORY, ACT_PREFIX_CHART, ACT_PREFIX_DRAMA, ACT_PREFIX_EP_CHUNK,
        ACT_PREFIX_FAV, ACT_PREFIX_HOME_SECTION, ACT_PREFIX_PLAY_DRAMA, ACT_PREFIX_PLAY_EP,
        ACT_PREFIX_THEME, ACT_PRESET_IMMERSE, ACT_PRESET_LANDSCAPE, ACT_PRESET_PORTRAIT,
        ACT_PREV_EPISODE, ACT_REFRESH, ACT_RESET_DEVICE, ACT_SEARCH_SUBMIT, ACT_SETTINGS,
        ACT_SYNC_NOW, ACT_TOGGLE_DANMAKU, ACT_TOGGLE_DRAWER, ACT_TOGGLE_FAVORITE,
        ACT_TOGGLE_ORIENTATION, MODAL_LIBRARY_ID, MODAL_LOGIN_ID, MODAL_SETTINGS_ID,
        PRESET_IMMERSE, PRESET_LANDSCAPE, PRESET_PORTRAIT, SPEED_STEPS, format_speed_label,
        normalize_preset_id, preset_short_label,
    },
    state::{
        AccountProfile, CategorySlug, ChartSlug, DanmakuItem, DramaDetail, DramaSummary,
        HistoryEntry, LoginStage, LoginView, MineSub, NavTab, NowPlayingState,
        PluginPersistedState, QualityPref, UiViewState,
    },
};

/// Episodes per page in every episode grid (keeps 600+ episode dramas compact).
pub const EPISODE_CHUNK_SIZE: usize = 30;

/// Most posters rendered in one library grid (pagination appends to the same list).
pub const MAX_GRID_POSTERS: usize = 120;

/// Maximum timed danmaku cues emitted per episode build.
pub const MAX_DANMAKU_CUES: usize = 160;

/// Non-obstructive upper-band vertical lanes (`0.06..=0.32`) keeping faces and bottom captions clear.
pub const DANMAKU_LANES: [f32; 5] = [0.06, 0.125, 0.19, 0.255, 0.32];

/// Default display duration for each positioned danmaku cue (milliseconds; host cap 30,000 ms).
pub const DANMAKU_DURATION_MS: u64 = 4_200;

/// Minimum quiet gap between consecutive cues sharing the same lane (milliseconds).
pub const DANMAKU_MIN_GAP_MS: u64 = 350;

const CORAL_HIGHLIGHT_HEX: &str = "#FF6B76";
const DANMAKU_HOT_TEXT_HEX: &str = "#FFD6DA";
const DANMAKU_PILL_BG_HEX: &str = "#0B0D14B8";

/// Library modal width. Iris clamps a modal to the window, so the 480 px immerse preset gets a
/// 456 px modal (three posters per row) and the docked presets get six posters per row.
const LIBRARY_MODAL_WIDTH: f32 = 760.0;
const LIBRARY_MODAL_MAX_HEIGHT: f32 = 820.0;
const LOGIN_MODAL_WIDTH: f32 = 400.0;
const LOGIN_MODAL_MAX_HEIGHT: f32 = 680.0;
const SETTINGS_MODAL_WIDTH: f32 = 520.0;
const SETTINGS_MODAL_MAX_HEIGHT: f32 = 720.0;

const POSTER_ASPECT: f32 = 0.75;
const POSTER_RADIUS: f32 = 6.0;
const NOW_PLAYING_COVER_WIDTH: f32 = 60.0;
const DETAIL_COVER_WIDTH: f32 = 128.0;

/// Poster geometry. Iris renders image captions in `text_xs` (10 px) and wraps them, so each
/// caption line is cut to `caption_units` (ASCII = 1 unit, anything else = 2) to keep every
/// poster in a wrapping row at the same two-line height.
#[derive(Clone, Copy)]
struct PosterStyle {
    width: f32,
    caption_units: usize,
    rich_meta: bool,
}

/// Three per row (3 × 76 px + 2 × 8 px gaps = 244 px). The sidebar body is the sidebar width
/// minus 42 px: 262 px in the portrait preset (Iris caps its 320 px hint at 38 % of the 800 px
/// window), 278 px in landscape and 246 px at Iris's default 288 px sidebar.
const SIDEBAR_POSTER: PosterStyle = PosterStyle {
    width: 76.0,
    caption_units: 13,
    rich_meta: false,
};
/// Six per row in the 732 px library body, three in the immerse preset's 428 px body.
const GRID_POSTER: PosterStyle = PosterStyle {
    width: 112.0,
    caption_units: 17,
    rich_meta: true,
};
const SIDEBAR_POSTER_GAP: f32 = 8.0;
const GRID_POSTER_GAP: f32 = 10.0;

const SIDEBAR_ROW_POSTERS: usize = 3;
const SIDEBAR_IDLE_RECOMMEND_POSTERS: usize = 6;
/// The sidebar switches its episode-page picker from pills to a drop-down beyond this.
const MAX_SIDEBAR_CHUNK_PILLS: usize = 6;
const MAX_MODAL_CHUNK_PILLS: usize = 36;
const MAX_THEME_PILLS: usize = 24;
const MAX_DETAIL_TAGS: usize = 5;

/// Neutral poster shown when a drama has no trusted cover URL.
const PLACEHOLDER_COVER_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 128"><rect width="96" height="128" fill="#1C1E26"/><path d="M40 50 L62 64 L40 78 Z" fill="#4A4E5C"/></svg>"##;

const SHORTCUT_HINT: &str = "在 Iris「设置 → 快捷键」里可以给红果命令（片库、切集、收藏、横竖屏、沉浸、倍速、弹幕等）绑定按键，命令面板会显示每条命令的建议按键。暂停、快进等播放按键沿用 Iris 自己的快捷键方案。";

// ---------------------------------------------------------------------------
// Sidebar
// ---------------------------------------------------------------------------

/// Builds the Hongguo sidebar. `playing` is the cached catalog of the now-playing drama (cover
/// and episode grid); it is ignored when it belongs to another series.
pub fn build_sidebar(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    playing: Option<&DramaDetail>,
) -> SidebarPanel {
    let mut panel = SidebarBuilder::new("红果短剧").section(top_section(view));
    if let Some(np) = view.now_playing.as_ref() {
        let detail = playing.filter(|d| d.series_id == np.series_id);
        panel = panel.section(now_playing_section(persisted, view, np, detail));
        if let Some(detail) = detail.filter(|d| !d.episodes.is_empty()) {
            panel = panel.section(sidebar_episode_section(persisted, view, np, detail));
        }
    }
    if let Some(section) = continue_watching_section(persisted, view) {
        panel = panel.section(section);
    }
    panel
        .section(favorites_section(persisted))
        .section(recommend_section(view))
        .section(account_section(persisted, view))
        .build()
}

fn top_section(view: &UiViewState) -> SectionBuilder {
    let mut section = SectionBuilder::new("")
        .input(
            "hg_q",
            None,
            sanitize_single_line(&view.search_query, 128),
            "搜索剧名、角色或题材",
            Some(ACT_SEARCH_SUBMIT.to_string()),
        )
        .button_group(vec![
            icon_pill(
                "片库",
                ACT_LIBRARY,
                "filmstrip",
                false,
                "推荐、榜单、分类、搜索和我的收藏",
            ),
            icon_pill(
                "设置",
                ACT_SETTINGS,
                "settings",
                false,
                "画质、倍速、弹幕和红果账号",
            ),
        ]);
    for widget in status_banner(view) {
        section = section.widget(widget);
    }
    section
}

fn now_playing_section(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    np: &NowPlayingState,
    detail: Option<&DramaDetail>,
) -> SectionBuilder {
    let title = fallback_title(&np.drama_title, &np.series_id);
    let cover = detail
        .map(|d| d.cover.as_str())
        .filter(|c| !c.is_empty())
        .or_else(|| {
            persisted
                .history_for(&np.series_id)
                .map(|h| h.cover.as_str())
        })
        .or_else(|| {
            persisted
                .favorites
                .iter()
                .find(|f| f.series_id == np.series_id)
                .map(|f| f.cover.as_str())
        })
        .unwrap_or("");
    let is_fav = persisted.is_favorite(&np.series_id);

    let mut meta = episode_position_text(np.episode_index, np.episode_count);
    meta.push_str(if np.vertical {
        " · 竖屏"
    } else {
        " · 横屏"
    });
    let definition = sanitize_single_line(&np.definition, 16);
    if !definition.is_empty() {
        meta.push_str(" · ");
        meta.push_str(&definition);
    }

    let controls = Widget::ButtonGroup {
        buttons: vec![
            icon_pill("上集", ACT_PREV_EPISODE, "prev", false, "上一集"),
            icon_pill("下集", ACT_NEXT_EPISODE, "next", true, "下一集"),
            icon_pill(
                if is_fav { "已收藏" } else { "收藏" },
                ACT_TOGGLE_FAVORITE,
                if is_fav { "star-fill" } else { "star" },
                is_fav,
                if is_fav {
                    "取消收藏"
                } else {
                    "收藏这部剧"
                },
            ),
        ],
    };
    let card = Widget::Row {
        children: vec![
            cover_image(
                cover,
                NOW_PLAYING_COVER_WIDTH,
                None,
                Some(ACT_OPEN_EPISODES.to_string()),
            ),
            Widget::Column {
                children: vec![
                    styled_label(truncate_chars(&title, 30), false, true, Some(13.0), None),
                    plain_label(meta, true),
                    controls,
                ],
                gap: Some(6.0),
            },
        ],
        gap: Some(10.0),
        wrap: false,
    };

    let mut section = SectionBuilder::new("正在播放").widget(card);
    if let Some(cta) = orientation_cta(view, np) {
        section = section.widget(cta);
    }
    section.button_group(mode_pills(persisted, view))
}

/// Offers the matching docked preset when the drama's orientation disagrees with the layout.
fn orientation_cta(view: &UiViewState, np: &NowPlayingState) -> Option<Widget> {
    let active = view
        .active_preset
        .as_deref()
        .and_then(normalize_preset_id)?;
    let (label, action) = match (active, np.vertical) {
        (PRESET_PORTRAIT | PRESET_IMMERSE, false) => {
            ("这是横屏剧 · 切到横屏 16:9", ACT_PRESET_LANDSCAPE)
        }
        (PRESET_LANDSCAPE, true) => ("这是竖屏剧 · 切到竖屏 9:16", ACT_PRESET_PORTRAIT),
        _ => return None,
    };
    Some(button(
        label,
        action,
        Some("aspect"),
        true,
        Some("按剧集画面方向切换窗口布局"),
    ))
}

fn mode_pills(persisted: &PluginPersistedState, view: &UiViewState) -> Vec<ButtonSpec> {
    let active = view.active_preset.as_deref().and_then(normalize_preset_id);
    let speed = persisted.settings.playback_speed();
    let danmaku = persisted.settings.danmaku_enabled;
    let mut pills = vec![
        tip(
            pill(
                "竖屏 9:16",
                ACT_PRESET_PORTRAIT,
                active == Some(PRESET_PORTRAIT),
            ),
            "竖屏刷剧布局，右侧是选集栏",
        ),
        tip(
            pill(
                "横屏 16:9",
                ACT_PRESET_LANDSCAPE,
                active == Some(PRESET_LANDSCAPE),
            ),
            "横屏追剧布局，右侧是选集栏",
        ),
        tip(
            pill(
                "沉浸置顶",
                ACT_PRESET_IMMERSE,
                active == Some(PRESET_IMMERSE),
            ),
            "收起侧栏的竖屏小窗，窗口置顶",
        ),
        tip(
            pill(
                format!("倍速 {}", format_speed_label(speed)),
                ACT_CYCLE_SPEED,
                (speed - 1.0).abs() > 0.01,
            ),
            "循环切换 1.0× / 1.25× / 1.5× / 2.0×",
        ),
        tip(
            pill(
                if danmaku { "弹幕 开" } else { "弹幕 关" },
                ACT_TOGGLE_DANMAKU,
                danmaku,
            ),
            "开关画面顶部的弹幕",
        ),
    ];
    if active.is_some() {
        pills.push(tip(
            pill("退出刷剧模式", ACT_EXIT_PRESET, false),
            "恢复 Iris 默认布局",
        ));
    }
    pills
}

fn sidebar_episode_section(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    np: &NowPlayingState,
    detail: &DramaDetail,
) -> SectionBuilder {
    let chunks = chunk_count(detail);
    let chunk = view.episode_chunk.min(chunks.saturating_sub(1));
    let mut section = SectionBuilder::new(format!("选集 · 共 {} 集", detail.total_episodes()));
    if chunks > MAX_SIDEBAR_CHUNK_PILLS {
        section = section.widget(chunk_select(detail, chunk, chunks));
    } else if chunks > 1 {
        section = section.widget(chunk_pills(detail, chunk, MAX_SIDEBAR_CHUNK_PILLS));
    }
    section.widget(episode_grid(
        detail,
        chunk,
        Some(np.vid.as_str()),
        persisted.history_for(&detail.series_id),
    ))
}

fn continue_watching_section(
    persisted: &PluginPersistedState,
    view: &UiViewState,
) -> Option<SectionBuilder> {
    let playing = view.now_playing.as_ref().map(|np| np.series_id.as_str());
    let entries: Vec<&HistoryEntry> = persisted
        .history
        .iter()
        .filter(|h| Some(h.series_id.as_str()) != playing)
        .collect();
    let posters: Vec<Widget> = entries
        .iter()
        .filter_map(|h| {
            let action = make_prefixed_action(ACT_PREFIX_PLAY_DRAMA, &h.series_id)?;
            Some(poster(
                &h.cover,
                &fallback_title(&h.title, &h.series_id),
                &history_progress(h),
                Some(action),
                SIDEBAR_POSTER,
            ))
        })
        .take(SIDEBAR_ROW_POSTERS)
        .collect();
    if posters.is_empty() {
        return None;
    }
    let mut section = SectionBuilder::new("继续观看").row(posters, Some(SIDEBAR_POSTER_GAP), true);
    if entries.len() > SIDEBAR_ROW_POSTERS {
        section = section.button_group(vec![pill(
            format!("全部观看记录 · {}", persisted.history.len()),
            ACT_MINE_HISTORY,
            false,
        )]);
    }
    Some(section)
}

fn favorites_section(persisted: &PluginPersistedState) -> SectionBuilder {
    let total = persisted.favorites.len();
    if total == 0 {
        return SectionBuilder::new("我的收藏").label(
            "还没有收藏。播放时点「收藏」，喜欢的剧会出现在这里。",
            true,
            false,
        );
    }
    let posters: Vec<Widget> = persisted
        .favorites
        .iter()
        .filter_map(|f| {
            let action = make_prefixed_action(ACT_PREFIX_PLAY_DRAMA, &f.series_id)?;
            let meta = persisted
                .history_for(&f.series_id)
                .map_or_else(|| episode_total_text(f.episode_count), history_progress);
            Some(poster(
                &f.cover,
                &fallback_title(&f.title, &f.series_id),
                &meta,
                Some(action),
                SIDEBAR_POSTER,
            ))
        })
        .take(SIDEBAR_ROW_POSTERS)
        .collect();
    let mut section = SectionBuilder::new(format!("我的收藏 · {total}")).row(
        posters,
        Some(SIDEBAR_POSTER_GAP),
        true,
    );
    if total > SIDEBAR_ROW_POSTERS {
        section = section.button_group(vec![pill("全部收藏", ACT_MINE_FAVORITES, false)]);
    }
    section
}

fn recommend_section(view: &UiViewState) -> SectionBuilder {
    let sections = &view.home_sections;
    let idx = view.home_section_idx.min(sections.len().saturating_sub(1));
    let library = icon_pill(
        "打开片库",
        ACT_LIBRARY,
        "filmstrip",
        false,
        "看更多推荐、榜单和分类",
    );
    let Some((name, items)) = sections.get(idx) else {
        let hint = if view.loading_label.is_some() {
            "正在加载推荐…"
        } else {
            "推荐还没加载出来，打开片库看看。"
        };
        return SectionBuilder::new("推荐")
            .label(hint, true, false)
            .button_group(vec![library]);
    };

    let limit = if view.now_playing.is_some() {
        SIDEBAR_ROW_POSTERS
    } else {
        SIDEBAR_IDLE_RECOMMEND_POSTERS
    };
    let posters: Vec<Widget> = items
        .iter()
        .filter_map(|d| summary_poster(d, ACT_PREFIX_PLAY_DRAMA, SIDEBAR_POSTER))
        .take(limit)
        .collect();
    let heading = Some(sanitize_single_line(name, 48))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "推荐".to_string());
    let mut section = SectionBuilder::new(heading);
    section = if posters.is_empty() {
        section.label("这一栏暂时没有内容。", true, false)
    } else {
        section.row(posters, Some(SIDEBAR_POSTER_GAP), true)
    };

    let mut pills = vec![library];
    if sections.len() > 1 {
        let next = (idx + 1) % sections.len();
        if let Some(action) = make_prefixed_action(ACT_PREFIX_HOME_SECTION, &next.to_string()) {
            let next_name = sanitize_single_line(&sections[next].0, 48);
            pills.push(tip(
                pill("换一批", action, false),
                format!("换到「{next_name}」"),
            ));
        }
    }
    section.button_group(pills)
}

fn account_section(persisted: &PluginPersistedState, view: &UiViewState) -> SectionBuilder {
    let section = SectionBuilder::new("红果账号");
    let Some(account) = persisted.account.as_ref() else {
        return section
            .label(
                "登录后，收藏和观看记录可以和手机上的红果短剧互通。",
                true,
                false,
            )
            .button_group(vec![tip(
                pill("扫码登录", ACT_LOGIN, true),
                "用手机红果短剧 App 扫码登录",
            )]);
    };
    let (status, alert) = cloud_status(persisted, view);
    let section = section.widget(Widget::Column {
        children: vec![
            styled_label(display_name(account), false, true, None, None),
            status_label(status, alert),
        ],
        gap: Some(2.0),
    });
    let action = if view.cloud.relogin {
        tip(
            pill("重新扫码登录", ACT_LOGIN, true),
            "登录已失效，重新扫码后继续同步",
        )
    } else {
        ButtonSpec {
            disabled: view.cloud.syncing,
            ..tip(
                pill("立即同步", ACT_SYNC_NOW, false),
                "把本机收藏和观看记录与红果账号合并",
            )
        }
    };
    section.button_group(vec![action])
}

/// Account sync status line and whether it reports a problem.
fn cloud_status(persisted: &PluginPersistedState, view: &UiViewState) -> (String, bool) {
    if view.cloud.syncing {
        return ("正在同步…".to_string(), false);
    }
    if let Some(err) = view
        .cloud
        .error
        .as_deref()
        .map(|e| sanitize_single_line(e, 160))
        .filter(|e| !e.is_empty())
    {
        return (err, true);
    }
    if !view.cloud.ready {
        return ("正在读取登录信息…".to_string(), false);
    }
    if !persisted.settings.cloud_sync {
        return ("自动同步已关闭，可在设置里打开".to_string(), false);
    }
    if persisted.last_cloud_sync_ms == 0 {
        return ("还没同步过".to_string(), false);
    }
    ("收藏和观看记录已同步".to_string(), false)
}

// ---------------------------------------------------------------------------
// Status badges & toolbar
// ---------------------------------------------------------------------------

/// Builds up to 3 status badges (Iris shows them only when the video is at least ~760 px wide).
pub fn build_statuses(persisted: &PluginPersistedState, view: &UiViewState) -> Vec<StatusBadge> {
    let mut badges = Vec::with_capacity(3);
    let active_preset = view.active_preset.as_deref().and_then(normalize_preset_id);

    if let Some(np) = view.now_playing.as_ref() {
        let mut tip_text = sanitize_single_line(&np.drama_title, 120);
        if !np.definition.is_empty() {
            tip_text.push_str(" · ");
            tip_text.push_str(&sanitize_single_line(&np.definition, 24));
        }
        if !np.codec.is_empty() {
            tip_text.push(' ');
            tip_text.push_str(&sanitize_single_line(&np.codec, 24));
        }
        tip_text.push_str(" · 点击查看全部剧集");
        badges.push(
            StatusBadgeBuilder::new(
                "hg_ep",
                episode_position_text(np.episode_index, np.episode_count),
            )
            .tooltip(tip_text)
            .accent(true)
            .action(ACT_OPEN_EPISODES)
            .build(),
        );
    } else if let Some(pid) = active_preset {
        let label = preset_short_label(pid).unwrap_or("刷剧模式");
        badges.push(
            StatusBadgeBuilder::new("hg_ep", format!("红果·{label}"))
                .tooltip("点击展开或收起红果侧栏")
                .accent(true)
                .action(ACT_TOGGLE_DRAWER)
                .build(),
        );
    } else {
        badges.push(
            StatusBadgeBuilder::new("hg_ep", "红果短剧")
                .tooltip("点击展开或收起红果侧栏")
                .action(ACT_TOGGLE_DRAWER)
                .build(),
        );
    }

    let mode_text = if let Some(pid) = active_preset {
        preset_short_label(pid).unwrap_or("竖屏 9:16")
    } else if let Some(np) = view.now_playing.as_ref() {
        if np.vertical {
            "竖屏 9:16"
        } else {
            "横屏 16:9"
        }
    } else if persisted.settings.default_portrait {
        "竖屏 9:16"
    } else {
        "横屏 16:9"
    };
    badges.push(
        StatusBadgeBuilder::new("hg_mode", mode_text)
            .tooltip("点击在竖屏 9:16 和横屏 16:9 布局间切换")
            .accent(active_preset.is_some())
            .action(ACT_TOGGLE_ORIENTATION)
            .build(),
    );

    let speed = persisted.settings.playback_speed();
    if (speed - 1.0).abs() > 0.01 {
        badges.push(
            StatusBadgeBuilder::new("hg_speed", format_speed_label(speed))
                .tooltip("当前倍速，点击循环切换")
                .accent(true)
                .action(ACT_CYCLE_SPEED)
                .build(),
        );
    } else if view.now_playing.is_some() {
        let dm_text = if persisted.settings.danmaku_enabled {
            if view.danmaku_count > 0 {
                format!("弹幕 {}", view.danmaku_count)
            } else {
                "弹幕 开".to_string()
            }
        } else {
            "弹幕 关".to_string()
        };
        badges.push(
            StatusBadgeBuilder::new("hg_dm", dm_text)
                .tooltip("点击开关画面顶部的弹幕")
                .accent(persisted.settings.danmaku_enabled)
                .action(ACT_TOGGLE_DANMAKU)
                .build(),
        );
    }

    badges
}

/// Builds the 5 icon-only toolbar buttons (Iris shows them when the video is >= ~620 px wide).
pub fn build_toolbar(persisted: &PluginPersistedState, view: &UiViewState) -> Vec<ToolbarButton> {
    let is_fav = view
        .now_playing
        .as_ref()
        .is_some_and(|np| persisted.is_favorite(&np.series_id));
    vec![
        ToolbarButtonBuilder::new("hg_tb_lib", "片库", ACT_LIBRARY)
            .icon("filmstrip")
            .tooltip("打开红果片库")
            .build(),
        ToolbarButtonBuilder::new("hg_tb_prev", "上集", ACT_PREV_EPISODE)
            .icon("prev")
            .tooltip("上一集")
            .build(),
        ToolbarButtonBuilder::new("hg_tb_next", "下集", ACT_NEXT_EPISODE)
            .icon("next")
            .accent(view.now_playing.is_some())
            .tooltip("下一集")
            .build(),
        ToolbarButtonBuilder::new("hg_tb_eps", "选集", ACT_OPEN_EPISODES)
            .icon("layers")
            .tooltip("查看本剧全部剧集")
            .build(),
        ToolbarButtonBuilder::new(
            "hg_tb_fav",
            if is_fav { "已收藏" } else { "收藏" },
            ACT_TOGGLE_FAVORITE,
        )
        .icon(if is_fav { "star-fill" } else { "star" })
        .active(is_fav)
        .accent(is_fav)
        .tooltip(if is_fav {
            "取消收藏"
        } else {
            "收藏这部剧"
        })
        .build(),
    ]
}

// ---------------------------------------------------------------------------
// Library modal
// ---------------------------------------------------------------------------

/// Builds the library modal: the tabbed poster grid, or the detail page of
/// [`UiViewState::selected_drama`] while [`UiViewState::detail_open`] is set.
pub fn build_library_modal(persisted: &PluginPersistedState, view: &UiViewState) -> PluginModal {
    let modal = ModalBuilder::new(MODAL_LIBRARY_ID, "红果片库")
        .width(LIBRARY_MODAL_WIDTH)
        .max_height(LIBRARY_MODAL_MAX_HEIGHT);
    if view.detail_open {
        return library_detail(modal.hide_footer(true), persisted, view).build();
    }

    let tabs = NavTab::ALL
        .iter()
        .map(|tab| pill(tab.label(), tab.action_id(), *tab == view.active_tab))
        .collect();
    let mut modal = modal.button_group(tabs);
    let body = match view.active_tab {
        NavTab::Recommend => recommend_tab(view),
        NavTab::Rank => rank_tab(view),
        NavTab::Category => category_tab(view),
        NavTab::Search => search_tab(view),
        NavTab::Library => mine_tab(persisted, view),
    };
    for widget in body {
        modal = modal.widget(widget);
    }
    if view.active_tab == NavTab::Search {
        // Enter in the query field or the footer button submits `q`.
        modal.submit_label("搜索").cancel_label("关闭").build()
    } else {
        modal.hide_footer(true).build()
    }
}

fn recommend_tab(view: &UiViewState) -> Vec<Widget> {
    let mut out = Vec::new();
    let idx = view
        .home_section_idx
        .min(view.home_sections.len().saturating_sub(1));
    if view.home_sections.len() > 1 {
        let buttons = view
            .home_sections
            .iter()
            .enumerate()
            .filter_map(|(i, (name, _))| {
                let action = make_prefixed_action(ACT_PREFIX_HOME_SECTION, &i.to_string())?;
                Some(pill(sanitize_single_line(name, 48), action, i == idx))
            })
            .collect();
        out.push(Widget::ButtonGroup { buttons });
    }
    let items = view
        .home_sections
        .get(idx)
        .map_or(&[][..], |(_, items)| items.as_slice());
    out.extend(feed_body(view, items, false, "推荐还没加载出来。", true));
    out
}

fn rank_tab(view: &UiViewState) -> Vec<Widget> {
    let buttons = ChartSlug::ALL
        .iter()
        .filter_map(|chart| {
            let action = make_prefixed_action(ACT_PREFIX_CHART, chart.as_str())?;
            Some(pill(chart.label(), action, *chart == view.chart))
        })
        .collect();
    let mut out = vec![Widget::ButtonGroup { buttons }];
    out.extend(feed_body(
        view,
        &view.rank_items,
        view.rank_cursor.has_more,
        "这个榜单暂时没有内容。",
        true,
    ));
    out
}

fn category_tab(view: &UiViewState) -> Vec<Widget> {
    let buttons = CategorySlug::ALL
        .iter()
        .filter_map(|category| {
            let action = make_prefixed_action(ACT_PREFIX_CATEGORY, category.as_str())?;
            Some(pill(category.label(), action, *category == view.category))
        })
        .collect();
    let mut out = vec![Widget::ButtonGroup { buttons }];
    if !view.category_themes.is_empty() {
        let mut themes = vec![pill(
            "全部题材",
            format!("{ACT_PREFIX_THEME}all"),
            view.selected_theme.is_none(),
        )];
        themes.extend(
            view.category_themes
                .iter()
                .filter_map(|theme| {
                    let action = make_prefixed_action(ACT_PREFIX_THEME, &theme.id)?;
                    let label = sanitize_single_line(&theme.label, 32);
                    (!label.is_empty()).then(|| {
                        pill(
                            label,
                            action,
                            view.selected_theme.as_deref() == Some(theme.id.as_str()),
                        )
                    })
                })
                .take(MAX_THEME_PILLS),
        );
        out.push(Widget::ButtonGroup { buttons: themes });
    }
    out.extend(feed_body(
        view,
        &view.category_items,
        view.category_cursor.has_more,
        "这个分类暂时没有内容。",
        true,
    ));
    out
}

fn search_tab(view: &UiViewState) -> Vec<Widget> {
    let query = sanitize_single_line(&view.search_query, 128);
    let empty_hint = if query.is_empty() {
        "输入关键词后按回车或点「搜索」。".to_string()
    } else {
        format!(
            "没有找到「{}」相关的短剧，换个关键词试试。",
            truncate_chars(&query, 24)
        )
    };
    let has_query = !query.is_empty();
    let mut out = vec![Widget::Input {
        id: "q".to_string(),
        label: None,
        value: query,
        placeholder: "输入剧名、角色或题材，按回车搜索".to_string(),
        secret: false,
        action_id: None,
    }];
    out.extend(feed_body(
        view,
        &view.search_items,
        view.search_cursor.has_more,
        &empty_hint,
        has_query,
    ));
    out
}

fn mine_tab(persisted: &PluginPersistedState, view: &UiViewState) -> Vec<Widget> {
    let sub = view.mine_sub;
    let mut out = vec![
        Widget::ButtonGroup {
            buttons: vec![
                pill(
                    format!("收藏 · {}", persisted.favorites.len()),
                    ACT_MINE_FAVORITES,
                    sub == MineSub::Favorites,
                ),
                pill(
                    format!("观看记录 · {}", persisted.history.len()),
                    ACT_MINE_HISTORY,
                    sub == MineSub::History,
                ),
            ],
        },
        mine_account_line(persisted, view),
    ];

    let posters: Vec<Widget> = match sub {
        MineSub::Favorites => persisted
            .favorites
            .iter()
            .filter_map(|f| {
                let action = make_prefixed_action(ACT_PREFIX_DRAMA, &f.series_id)?;
                let meta = persisted
                    .history_for(&f.series_id)
                    .map_or_else(|| episode_total_text(f.episode_count), history_progress);
                Some(poster(
                    &f.cover,
                    &fallback_title(&f.title, &f.series_id),
                    &meta,
                    Some(action),
                    GRID_POSTER,
                ))
            })
            .take(MAX_GRID_POSTERS)
            .collect(),
        MineSub::History => persisted
            .history
            .iter()
            .filter_map(|h| {
                let action = make_prefixed_action(ACT_PREFIX_DRAMA, &h.series_id)?;
                Some(poster(
                    &h.cover,
                    &fallback_title(&h.title, &h.series_id),
                    &history_progress(h),
                    Some(action),
                    GRID_POSTER,
                ))
            })
            .take(MAX_GRID_POSTERS)
            .collect(),
    };
    if posters.is_empty() {
        let hint = match sub {
            MineSub::Favorites => "还没有收藏。打开一部剧点「收藏」，或播放时点侧栏里的「收藏」。",
            MineSub::History => "还没有观看记录。",
        };
        out.push(note(vec![plain_label(hint, true)]));
    } else {
        out.push(Widget::Row {
            children: posters,
            gap: Some(GRID_POSTER_GAP),
            wrap: true,
        });
    }
    if sub == MineSub::History && !persisted.history.is_empty() {
        let tooltip = if persisted.account.is_some() {
            "只清空本机记录，红果账号里的记录下次同步时会回来"
        } else {
            "清空本机观看记录"
        };
        out.push(button(
            "清空本机观看记录",
            ACT_CLEAR_HISTORY,
            None,
            false,
            Some(tooltip),
        ));
    }
    out
}

fn mine_account_line(persisted: &PluginPersistedState, view: &UiViewState) -> Widget {
    let children = match persisted.account.as_ref() {
        Some(account) => {
            let (status, alert) = cloud_status(persisted, view);
            vec![
                status_label(format!("{} · {status}", display_name(account)), alert),
                if view.cloud.relogin {
                    button("重新扫码登录", ACT_LOGIN, None, true, None)
                } else {
                    Widget::Button {
                        label: "立即同步".to_string(),
                        action_id: ACT_SYNC_NOW.to_string(),
                        icon: Some("refresh".to_string()),
                        accent: false,
                        color: None,
                        disabled: view.cloud.syncing,
                        tooltip: Some("把本机收藏和观看记录与红果账号合并".to_string()),
                    }
                },
            ]
        }
        None => vec![
            plain_label("登录红果账号后，收藏和观看记录可以和手机互通。", true),
            button("扫码登录", ACT_LOGIN, None, true, None),
        ],
    };
    Widget::Row {
        children,
        gap: Some(8.0),
        wrap: false,
    }
}

/// Status line, poster grid (opening the detail page), "load more", and the empty-state hint.
fn feed_body(
    view: &UiViewState,
    items: &[DramaSummary],
    has_more: bool,
    empty_hint: &str,
    offer_retry: bool,
) -> Vec<Widget> {
    let mut out = status_banner(view);
    let posters: Vec<Widget> = items
        .iter()
        .filter_map(|d| summary_poster(d, ACT_PREFIX_DRAMA, GRID_POSTER))
        .take(MAX_GRID_POSTERS)
        .collect();
    if posters.is_empty() {
        if out.is_empty() {
            out.push(note(vec![plain_label(empty_hint, true)]));
            if offer_retry {
                out.push(button(
                    "重新加载",
                    ACT_REFRESH,
                    Some("refresh"),
                    false,
                    None,
                ));
            }
        }
        return out;
    }
    out.push(Widget::Row {
        children: posters,
        gap: Some(GRID_POSTER_GAP),
        wrap: true,
    });
    if has_more && view.loading_label.is_none() && items.len() < MAX_GRID_POSTERS {
        out.push(button("加载更多", ACT_LOAD_MORE, None, false, None));
    }
    out
}

fn library_detail(
    modal: ModalBuilder,
    persisted: &PluginPersistedState,
    view: &UiViewState,
) -> ModalBuilder {
    let back = button("返回片库", ACT_LIB_BACK, None, false, None);
    let Some(detail) = view.selected_drama.as_ref() else {
        let mut modal = modal;
        let banner = error_banner_only(view);
        if banner.is_empty() {
            modal = modal.widget(note(vec![plain_label("正在加载剧集详情…", true)]));
        }
        for widget in banner {
            modal = modal.widget(widget);
        }
        return modal.widget(back);
    };

    let sid = detail.series_id.as_str();
    let title = fallback_title(&detail.title, sid);
    let history = persisted.history_for(sid);
    let playing = view.now_playing.as_ref().filter(|np| np.series_id == sid);
    let is_fav = persisted.is_favorite(sid);
    let play_action = make_prefixed_action(ACT_PREFIX_PLAY_DRAMA, sid);

    let mut actions = Vec::with_capacity(3);
    if let Some(action) = play_action.clone() {
        let (label, disabled) = match (playing, history) {
            (Some(np), _) => (format!("正在播放第{}集", np.episode_index.max(1)), true),
            (None, Some(h)) if h.last_episode_index > 0 => {
                (format!("续播第{}集", h.last_episode_index), false)
            }
            _ => ("从第1集播放".to_string(), false),
        };
        actions.push(Widget::Button {
            label,
            action_id: action,
            icon: Some("play".to_string()),
            accent: true,
            color: None,
            disabled,
            tooltip: None,
        });
    }
    if let Some(action) = make_prefixed_action(ACT_PREFIX_FAV, sid) {
        actions.push(button(
            if is_fav { "已收藏" } else { "收藏" },
            &action,
            Some(if is_fav { "star-fill" } else { "star" }),
            false,
            Some(if is_fav {
                "取消收藏"
            } else {
                "收藏这部剧"
            }),
        ));
    }
    actions.push(back);

    let mut info = vec![
        styled_label(truncate_chars(&title, 40), false, true, Some(16.0), None),
        plain_label(detail_meta(detail), true),
    ];
    let tags: Vec<Widget> = detail
        .tags
        .iter()
        .map(|t| sanitize_single_line(t, 24))
        .filter(|t| !t.is_empty())
        .take(MAX_DETAIL_TAGS)
        .map(|text| Widget::Badge {
            text,
            color: None,
            bg: None,
            icon: None,
            action_id: None,
        })
        .collect();
    if !tags.is_empty() {
        info.push(Widget::Row {
            children: tags,
            gap: Some(4.0),
            wrap: true,
        });
    }
    let intro = truncate_chars(&sanitize_single_line(&detail.intro, 1200), 140);
    if !intro.is_empty() {
        info.push(plain_label(intro, true));
    }
    info.push(Widget::Row {
        children: actions,
        gap: Some(8.0),
        wrap: true,
    });

    let mut modal = modal.widget(Widget::Row {
        children: vec![
            cover_image(
                &detail.cover,
                DETAIL_COVER_WIDTH,
                None,
                play_action.filter(|_| playing.is_none()),
            ),
            Widget::Column {
                children: info,
                gap: Some(6.0),
            },
        ],
        gap: Some(14.0),
        wrap: false,
    });
    for widget in error_banner_only(view) {
        modal = modal.widget(widget);
    }
    if detail.episodes.is_empty() {
        return modal.widget(note(vec![plain_label("剧集目录还没加载出来。", true)]));
    }

    let chunks = chunk_count(detail);
    let chunk = view.detail_chunk.min(chunks.saturating_sub(1));
    modal = modal.widget(note(vec![styled_label(
        format!("选集 · 共 {} 集", detail.total_episodes()),
        false,
        true,
        None,
        None,
    )]));
    if chunks > 1 {
        modal = modal.widget(chunk_pills(detail, chunk, MAX_MODAL_CHUNK_PILLS));
    }
    modal.widget(episode_grid(
        detail,
        chunk,
        playing.map(|np| np.vid.as_str()),
        history,
    ))
}

// ---------------------------------------------------------------------------
// Login & settings modals
// ---------------------------------------------------------------------------

/// Builds the QR login modal. The poll timer runs only while a QR code is waiting for a scan.
pub fn build_login_modal(login: &LoginView) -> PluginModal {
    let mut modal = ModalBuilder::new(MODAL_LOGIN_ID, "扫码登录红果账号")
        .subtitle("登录后，收藏和观看记录可以在手机和 Iris 之间同步")
        .width(LOGIN_MODAL_WIDTH)
        .max_height(LOGIN_MODAL_MAX_HEIGHT)
        .hide_footer(true);
    if matches!(login.stage, LoginStage::Waiting | LoginStage::Scanned) {
        modal = modal.timer(QR_POLL_INTERVAL_MS, ACT_LOGIN_POLL);
    }
    let show_qr = !login.qr_rows.is_empty()
        && matches!(
            login.stage,
            LoginStage::Waiting | LoginStage::Scanned | LoginStage::Confirming
        );
    if show_qr {
        modal = modal.widget(Widget::PixelGrid {
            label: "登录二维码".to_string(),
            rows: login.qr_rows.clone(),
            copy_text: None,
            caption: Some("用手机上的红果短剧 App 扫码".to_string()),
        });
    }

    let (headline, alert) = match login.stage {
        LoginStage::Loading => ("正在获取二维码…", false),
        LoginStage::Waiting => ("等待扫码", false),
        LoginStage::Scanned => ("已扫码，请在手机上确认登录", false),
        LoginStage::Confirming => ("正在登录…", false),
        LoginStage::Expired => ("二维码已过期，点「刷新二维码」重新获取", true),
        LoginStage::Failed => ("登录没有成功", true),
    };
    let mut status = vec![styled_label(
        headline,
        false,
        true,
        Some(13.0),
        alert.then(coral),
    )];
    if let Some(message) = login
        .message
        .as_deref()
        .map(|m| sanitize_single_line(m, 240))
        .filter(|m| !m.is_empty())
    {
        status.push(plain_label(message, true));
    }
    status.push(plain_label(
        "登录凭据只保存在本机 Iris 的凭据库里，不会写进日志。",
        true,
    ));

    let retry = matches!(login.stage, LoginStage::Expired | LoginStage::Failed);
    modal
        .widget(note(status))
        .widget(Widget::Row {
            children: vec![
                button(
                    "刷新二维码",
                    ACT_LOGIN_REFRESH,
                    Some("refresh"),
                    retry,
                    None,
                ),
                button("取消", ACT_LOGIN_CANCEL, None, false, None),
            ],
            gap: Some(8.0),
            wrap: false,
        })
        .build()
}

/// Builds the settings modal (`MODAL_SETTINGS_ID`).
pub fn build_settings_modal(persisted: &PluginPersistedState, view: &UiViewState) -> PluginModal {
    let quality_options: Vec<SelectOption> = QualityPref::ALL
        .iter()
        .map(|q| SelectOption {
            value: q.as_str().to_string(),
            label: q.label().to_string(),
        })
        .collect();

    let speed_idx = persisted.settings.speed_index % SPEED_STEPS.len();
    let speed_options: Vec<SelectOption> = SPEED_STEPS
        .iter()
        .enumerate()
        .map(|(i, &s)| SelectOption {
            value: i.to_string(),
            label: format!("{} 倍速", format_speed_label(s)),
        })
        .collect();

    let device_status = match persisted.device.as_ref().filter(|d| d.is_valid()) {
        Some(dev) => {
            let chars: Vec<char> = dev.device_id.chars().collect();
            let tail: String = chars[chars.len().saturating_sub(4)..].iter().collect();
            format!("已注册匿名设备（尾号 {tail}）")
        }
        None => "尚未注册（第一次播放时自动匿名注册）".to_string(),
    };

    let mut modal = ModalBuilder::new(MODAL_SETTINGS_ID, "红果短剧设置")
        .subtitle("红果账号、画质、倍速、弹幕和默认布局")
        .width(SETTINGS_MODAL_WIDTH)
        .max_height(SETTINGS_MODAL_MAX_HEIGHT);
    modal = match persisted.account.as_ref() {
        Some(account) => {
            let (status, alert) = cloud_status(persisted, view);
            let sync = if view.cloud.relogin {
                tip(
                    pill("重新扫码登录", ACT_LOGIN, true),
                    "登录已失效，重新扫码后继续同步",
                )
            } else {
                ButtonSpec {
                    disabled: view.cloud.syncing,
                    ..tip(
                        pill("立即同步", ACT_SYNC_NOW, false),
                        "把本机收藏和观看记录与红果账号合并",
                    )
                }
            };
            modal
                .stat(
                    "红果账号",
                    format!("{} · {status}", display_name(account)),
                    !alert,
                )
                .button_group(vec![
                    sync,
                    tip(
                        pill("退出登录", ACT_LOGOUT, false),
                        "退出后本机收藏和记录保留，只是不再同步",
                    ),
                ])
        }
        None => modal
            .stat("红果账号", "未登录", false)
            .button_group(vec![tip(
                pill("扫码登录", ACT_LOGIN, true),
                "用手机红果短剧 App 扫码登录",
            )]),
    };
    modal
        .toggle(
            "cloud_sync",
            "自动同步收藏和观看进度到红果账号",
            persisted.settings.cloud_sync,
            None,
        )
        .divider()
        .select(
            "quality",
            Some("画质（自动跳过不兼容的 bytevc2 编码）".to_string()),
            persisted.settings.quality.as_str(),
            quality_options,
            None,
        )
        .select(
            "speed_index",
            Some("默认倍速".to_string()),
            speed_idx.to_string(),
            speed_options,
            None,
        )
        .toggle(
            "danmaku_enabled",
            "在画面顶部显示弹幕",
            persisted.settings.danmaku_enabled,
            None,
        )
        .toggle(
            "default_portrait",
            "默认使用竖屏 9:16 刷剧布局",
            persisted.settings.default_portrait,
            None,
        )
        .divider()
        .stat("匿名设备会话", device_status, false)
        .button(
            "重置匿名设备会话（播放异常时使用）",
            ACT_RESET_DEVICE,
            Some("refresh".to_string()),
            false,
        )
        .divider()
        .column(vec![plain_label(SHORTCUT_HINT, true)], None)
        .submit_label("保存设置")
        .cancel_label("取消")
        .build()
}

// ---------------------------------------------------------------------------
// Danmaku
// ---------------------------------------------------------------------------

/// Converts episode danmaku comments into non-overlapping, upper-band `TimedCue` entries.
///
/// Cues are staggered across [`DANMAKU_LANES`] (`0.06..=0.32`) with translucent obsidian pills
/// so portrait faces and bottom subtitles stay unobstructed.
pub fn build_danmaku_cues(items: &[DanmakuItem], duration_secs: f64) -> Vec<TimedCue> {
    if items.is_empty() {
        return Vec::new();
    }

    let max_end_ms = if duration_secs.is_finite() && duration_secs > 0.0 {
        (duration_secs * 1000.0).round() as u64
    } else {
        u64::MAX
    };

    // Prepare clean, sorted candidates: earliest offset first, higher likes win ties.
    let mut candidates: Vec<(u64, u64, String)> = items
        .iter()
        .filter_map(|item| {
            let cleaned = sanitize_single_line(&item.text, 144);
            let trimmed = truncate_chars(cleaned.trim(), 42);
            if trimmed.is_empty() {
                return None;
            }
            Some((item.offset_ms, item.likes, trimmed))
        })
        .collect();

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut lane_free_at = [0u64; DANMAKU_LANES.len()];
    let mut cues = Vec::with_capacity(candidates.len().min(MAX_DANMAKU_CUES));
    let mut next_lane_hint = 0usize;

    for (offset_ms, likes, text) in candidates {
        if cues.len() >= MAX_DANMAKU_CUES {
            break;
        }
        if max_end_ms != u64::MAX && offset_ms >= max_end_ms.saturating_sub(800) {
            continue;
        }

        let remaining = max_end_ms.saturating_sub(offset_ms);
        let dur_ms = DANMAKU_DURATION_MS.min(remaining).clamp(1_000, 30_000);

        // Pick a free lane using round-robin starting at `next_lane_hint`.
        let mut chosen_lane = None;
        for step in 0..DANMAKU_LANES.len() {
            let lane = (next_lane_hint + step) % DANMAKU_LANES.len();
            if lane_free_at[lane] <= offset_ms {
                chosen_lane = Some(lane);
                break;
            }
        }
        let Some(lane) = chosen_lane else {
            // All 5 upper lanes occupied at this instant; skip to avoid visual clutter.
            continue;
        };

        lane_free_at[lane] = offset_ms
            .saturating_add(dur_ms)
            .saturating_add(DANMAKU_MIN_GAP_MS);
        next_lane_hint = (lane + 1) % DANMAKU_LANES.len();

        let is_hot = likes >= 500;
        let id = format!("dm_{}", cues.len());
        cues.push(TimedCue {
            id,
            start_ms: WireU64(offset_ms),
            duration_ms: WireU64(dur_ms),
            layout: CueLayout::Positioned {
                x: 0.5,
                y: DANMAKU_LANES[lane],
            },
            content: CueContent::Text {
                text,
                size: if likes >= 100 { 15 } else { 14 },
                color: if is_hot {
                    Color::Hex(DANMAKU_HOT_TEXT_HEX.to_string())
                } else {
                    Color::White
                },
                bold: is_hot,
                opacity: Some(0.90),
                bg: Some(Color::Hex(DANMAKU_PILL_BG_HEX.to_string())),
            },
        });
    }

    cues
}

/// Filters prebuilt episode cues to those strictly fitting inside Iris's active `OverlayWindow`
/// (`start_ms >= window_start_ms && start_ms + duration_ms <= window_end_ms`), avoiding `OutOfWindow`.
pub fn slice_danmaku_cues_for_window(
    cues: &[TimedCue],
    window_start_ms: u64,
    window_end_ms: u64,
) -> Vec<TimedCue> {
    cues.iter()
        .filter(|cue| {
            let start = cue.start_ms.0;
            let Some(end) = start.checked_add(cue.duration_ms.0) else {
                return false;
            };
            start >= window_start_ms && end <= window_end_ms
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Shared widget pieces
// ---------------------------------------------------------------------------

/// Loading / error line shared by the sidebar and the library modal.
fn status_banner(view: &UiViewState) -> Vec<Widget> {
    if let Some(err) = view
        .error_banner
        .as_deref()
        .map(|e| sanitize_single_line(e, 240))
        .filter(|e| !e.is_empty())
    {
        return vec![Widget::Row {
            children: vec![
                status_label(format!("出错了：{err}"), true),
                button(
                    "重试",
                    ACT_REFRESH,
                    Some("refresh"),
                    false,
                    Some("重新加载当前列表"),
                ),
            ],
            gap: Some(8.0),
            wrap: false,
        }];
    }
    if let Some(label) = view
        .loading_label
        .as_deref()
        .map(|l| sanitize_single_line(l, 64))
        .filter(|l| !l.is_empty())
    {
        return vec![note(vec![plain_label(format!("加载中 · {label}…"), true)])];
    }
    Vec::new()
}

/// The error line alone: on the detail page a loading line would belong to some feed.
fn error_banner_only(view: &UiViewState) -> Vec<Widget> {
    if view
        .error_banner
        .as_deref()
        .is_some_and(|e| !e.trim().is_empty())
    {
        status_banner(view)
    } else {
        Vec::new()
    }
}

fn episode_grid(
    detail: &DramaDetail,
    chunk: usize,
    current_vid: Option<&str>,
    history: Option<&HistoryEntry>,
) -> Widget {
    let start = (chunk * EPISODE_CHUNK_SIZE).min(detail.episodes.len());
    let end = (start + EPISODE_CHUNK_SIZE).min(detail.episodes.len());
    let digits = if detail.total_episodes() >= 100 { 3 } else { 2 };
    let buttons = detail.episodes[start..end]
        .iter()
        .filter_map(|ep| {
            let action = make_episode_action(&detail.series_id, &ep.vid)?;
            let index = ep.index;
            let current = current_vid == Some(ep.vid.as_str());
            let watched = !current && history.is_some_and(|h| h.is_episode_watched(index));
            let tooltip = if current {
                format!("第 {index} 集 · 正在播放")
            } else if watched {
                format!("第 {index} 集 · 看过")
            } else {
                format!("第 {index} 集")
            };
            Some(ButtonSpec {
                label: format!("{index:0digits$}"),
                action_id: action,
                icon: None,
                accent: current,
                color: watched.then_some(Color::Dim),
                disabled: false,
                tooltip: Some(tooltip),
            })
        })
        .collect();
    Widget::ButtonGroup { buttons }
}

fn chunk_count(detail: &DramaDetail) -> usize {
    detail.episodes.len().div_ceil(EPISODE_CHUNK_SIZE)
}

fn chunk_label(detail: &DramaDetail, chunk: usize) -> String {
    let start = chunk * EPISODE_CHUNK_SIZE;
    let end = (start + EPISODE_CHUNK_SIZE).min(detail.episodes.len());
    let first = detail
        .episodes
        .get(start)
        .map_or(start as u32 + 1, |e| e.index);
    let last = detail
        .episodes
        .get(end.saturating_sub(1))
        .map_or(end as u32, |e| e.index);
    format!("{first}-{last}")
}

fn chunk_pills(detail: &DramaDetail, active: usize, max_pills: usize) -> Widget {
    let buttons = visible_chunk_indices(chunk_count(detail), active, max_pills)
        .into_iter()
        .filter_map(|idx| {
            let action = make_prefixed_action(ACT_PREFIX_EP_CHUNK, &idx.to_string())?;
            Some(pill(chunk_label(detail, idx), action, idx == active))
        })
        .collect();
    Widget::ButtonGroup { buttons }
}

fn chunk_select(detail: &DramaDetail, active: usize, chunks: usize) -> Widget {
    Widget::Select {
        id: "hg_chunk".to_string(),
        label: None,
        selected: active.to_string(),
        options: (0..chunks)
            .map(|idx| SelectOption {
                value: idx.to_string(),
                label: format!("第 {} 集", chunk_label(detail, idx)),
            })
            .collect(),
        action_id: Some(ACT_EP_CHUNK_PICK.to_string()),
    }
}

fn summary_poster(drama: &DramaSummary, prefix: &str, style: PosterStyle) -> Option<Widget> {
    let action = make_prefixed_action(prefix, &drama.series_id)?;
    Some(poster(
        &drama.cover,
        &fallback_title(&drama.title, &drama.series_id),
        &summary_meta(drama, style.rich_meta),
        Some(action),
        style,
    ))
}

/// A cover image with a two-line caption (title / meta), each line cut to fit the poster width.
fn poster(
    cover: &str,
    title: &str,
    meta: &str,
    action_id: Option<String>,
    style: PosterStyle,
) -> Widget {
    let caption = format!(
        "{}\n{}",
        caption_line(&sanitize_single_line(title, 160), style.caption_units),
        caption_line(&sanitize_single_line(meta, 64), style.caption_units)
    );
    cover_image(cover, style.width, Some(caption), action_id)
}

fn cover_image(
    url: &str,
    width: f32,
    caption: Option<String>,
    action_id: Option<String>,
) -> Widget {
    let (remote, svg) = match cover_thumbnail(url) {
        Some(remote) => (Some(remote), None),
        None => (None, Some(PLACEHOLDER_COVER_SVG.to_string())),
    };
    Widget::Image {
        remote,
        svg,
        width: Some(width),
        height: None,
        aspect_ratio: Some(POSTER_ASPECT),
        radius: Some(POSTER_RADIUS),
        caption,
        action_id,
    }
}

fn plain_label(text: impl Into<String>, muted: bool) -> Widget {
    styled_label(text, muted, false, None, None)
}

fn styled_label(
    text: impl Into<String>,
    muted: bool,
    bold: bool,
    size: Option<f32>,
    color: Option<Color>,
) -> Widget {
    Widget::Label {
        text: text.into(),
        muted,
        mono: false,
        color,
        size,
        bold,
    }
}

fn status_label(text: impl Into<String>, alert: bool) -> Widget {
    styled_label(text, !alert, false, None, alert.then(coral))
}

fn coral() -> Color {
    Color::Hex(CORAL_HIGHLIGHT_HEX.to_string())
}

/// Wraps text widgets in a column; Iris boxes top-level modal labels, nested ones stay plain.
fn note(children: Vec<Widget>) -> Widget {
    Widget::Column {
        children,
        gap: Some(4.0),
    }
}

fn button(
    label: impl Into<String>,
    action_id: &str,
    icon: Option<&str>,
    accent: bool,
    tooltip: Option<&str>,
) -> Widget {
    Widget::Button {
        label: label.into(),
        action_id: action_id.to_string(),
        icon: icon.map(str::to_string),
        accent,
        color: None,
        disabled: false,
        tooltip: tooltip.map(str::to_string),
    }
}

fn pill(label: impl Into<String>, action_id: impl Into<String>, accent: bool) -> ButtonSpec {
    ButtonSpec {
        label: label.into(),
        action_id: action_id.into(),
        icon: None,
        accent,
        color: None,
        disabled: false,
        tooltip: None,
    }
}

fn icon_pill(label: &str, action_id: &str, icon: &str, accent: bool, tooltip: &str) -> ButtonSpec {
    ButtonSpec {
        icon: Some(icon.to_string()),
        ..tip(pill(label, action_id, accent), tooltip)
    }
}

fn tip(spec: ButtonSpec, tooltip: impl Into<String>) -> ButtonSpec {
    ButtonSpec {
        tooltip: Some(tooltip.into()),
        ..spec
    }
}

// ---------------------------------------------------------------------------
// Formatting, ID, URL, and text sanitization helpers
// ---------------------------------------------------------------------------

fn display_name(account: &AccountProfile) -> String {
    let name = sanitize_single_line(&account.name, 64);
    if name.is_empty() {
        DEFAULT_ACCOUNT_NAME.to_string()
    } else {
        name
    }
}

fn episode_position_text(index: u32, count: u32) -> String {
    if count > 0 {
        format!("第 {}/{} 集", index.max(1), count)
    } else {
        format!("第 {} 集", index.max(1))
    }
}

fn episode_total_text(count: u32) -> String {
    if count > 0 {
        format!("全{count}集")
    } else {
        "短剧".to_string()
    }
}

fn history_progress(entry: &HistoryEntry) -> String {
    if entry.last_episode_index > 0 {
        format!("看到第{}集", entry.last_episode_index)
    } else {
        episode_total_text(entry.episode_count)
    }
}

fn summary_meta(drama: &DramaSummary, rich: bool) -> String {
    let mut parts = Vec::with_capacity(2);
    if drama.episode_count > 0 {
        parts.push(format!("全{}集", drama.episode_count));
    }
    if rich || parts.is_empty() {
        if let Some(score) = drama.score.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(format!("{}分", sanitize_single_line(score, 8)));
        } else if let Some(heat) = drama.heat_text.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(sanitize_single_line(heat, 24));
        }
    }
    if parts.is_empty() {
        "短剧".to_string()
    } else {
        parts.join(" · ")
    }
}

fn detail_meta(detail: &DramaDetail) -> String {
    let mut parts = vec![
        if detail.vertical { "竖屏" } else { "横屏" }.to_string(),
        format!("全 {} 集", detail.total_episodes()),
    ];
    if let Some(score) = detail.score.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(format!("{} 分", sanitize_single_line(score, 8)));
    }
    if let Some(heat) = detail.heat_text.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_single_line(heat, 24));
    }
    parts.join(" · ")
}

/// Cuts `text` to `max_units` display units (ASCII = 1, anything else = 2), ending with "…".
fn caption_line(text: &str, max_units: usize) -> String {
    let units = |c: char| if c.is_ascii() { 1 } else { 2 };
    if text.chars().map(units).sum::<usize>() <= max_units {
        return text.to_string();
    }
    let budget = max_units.saturating_sub(2);
    let mut used = 0;
    let mut out = String::new();
    for c in text.chars() {
        let u = units(c);
        if used + u > budget {
            break;
        }
        used += u;
        out.push(c);
    }
    out.truncate(out.trim_end().len());
    out.push('…');
    out
}

fn visible_chunk_indices(total_chunks: usize, active_chunk: usize, max_chips: usize) -> Vec<usize> {
    if total_chunks <= max_chips {
        return (0..total_chunks).collect();
    }
    let half = max_chips / 2;
    let start = active_chunk
        .saturating_sub(half)
        .min(total_chunks.saturating_sub(max_chips));
    let end = (start + max_chips).min(total_chunks);
    let mut out: Vec<usize> = (start..end).collect();
    if let Some(first) = out.first_mut() {
        *first = 0;
    }
    if let Some(last) = out.last_mut() {
        *last = total_chunks - 1;
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn fallback_title(raw: &str, series_id: &str) -> String {
    let clean = sanitize_single_line(raw, 120);
    if clean.is_empty() {
        format!("短剧 {}", sanitize_id_part(series_id, 24))
    } else {
        clean
    }
}

fn cover_thumbnail(url: &str) -> Option<RemoteResource> {
    let normalized = crate::api::normalize_cover_url(url);
    if normalized.is_empty()
        || normalized.len() > 2048
        || !crate::api::is_allowed_cover_url(&normalized)
    {
        return None;
    }
    Some(RemoteResource {
        url: normalized,
        headers: Vec::new(),
        origin_grant: None,
    })
}

fn make_prefixed_action(prefix: &str, raw_id: &str) -> Option<String> {
    let max_part = 64usize.saturating_sub(prefix.len());
    let clean = sanitize_id_part(raw_id, max_part);
    if clean.is_empty() {
        return None;
    }
    let full = format!("{prefix}{clean}");
    is_valid_id(&full).then_some(full)
}

fn make_episode_action(series_id: &str, vid: &str) -> Option<String> {
    let clean_sid = sanitize_id_part(series_id, 24);
    let clean_vid = sanitize_id_part(vid, 24);
    if clean_sid.is_empty() || clean_vid.is_empty() {
        return None;
    }
    let full = format!("{ACT_PREFIX_PLAY_EP}{clean_sid}.{clean_vid}");
    is_valid_id(&full).then_some(full)
}

fn sanitize_id_part(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_dot = false;
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
            prev_dot = false;
        } else if ch == '.' && !prev_dot && !out.is_empty() {
            out.push('.');
            prev_dot = true;
        }
    }
    while out.ends_with(['.', '-', '_']) {
        out.pop();
    }
    while out.starts_with(['.', '-', '_']) {
        out.remove(0);
    }
    out
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut prev_space = false;
    for ch in raw.chars() {
        if is_bidi_control(ch) {
            continue;
        }
        let mapped = if ch.is_control() || ch == '\u{007f}' {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use iris_plugin_sdk::api::SidebarSection;

    use super::*;
    use crate::state::{
        CategoryFilter, DeviceSession, EpisodeInfo, FavoriteEntry, FeedCursor, MineSub,
    };

    /// Exact list of Iris built-in icons from `crates/iris/src/assets.rs`.
    const VALID_IRIS_ICONS: &[&str] = &[
        "play",
        "pause",
        "prev",
        "next",
        "star",
        "star-fill",
        "fullscreen",
        "fullscreen-exit",
        "panel-left",
        "panel-right",
        "subtitles",
        "audio",
        "volume",
        "volume-mute",
        "video",
        "photo",
        "fit",
        "plus",
        "minus",
        "settings",
        "folder-open",
        "refresh",
        "repeat",
        "rotate",
        "close",
        "minimize",
        "maximize",
        "restore",
        "check",
        "pin",
        "search",
        "sort",
        "camera",
        "info",
        "more",
        "folder",
        "arrow-up",
        "filmstrip",
        "music",
        "flip-h",
        "aspect",
        "puzzle",
        "command",
        "globe",
        "layers",
        "sliders",
        "bookmark",
        "link",
        "menu",
    ];

    fn assert_single_line_clean(s: &str) {
        assert!(
            !s.chars().any(|c| c.is_control() || is_bidi_control(c)),
            "dirty single-line text: {s:?}"
        );
    }

    fn assert_multiline_clean(s: &str) {
        assert!(
            !s.chars()
                .any(|c| (c.is_control() && c != '\n' && c != '\t') || is_bidi_control(c)),
            "dirty text: {s:?}"
        );
    }

    fn assert_icon_valid(icon: &Option<String>) {
        if let Some(name) = icon {
            assert!(is_valid_id(name), "invalid icon id {name}");
            assert!(
                VALID_IRIS_ICONS.contains(&name.as_str()),
                "unknown Iris icon name {name}"
            );
        }
    }

    fn assert_button_spec(spec: &ButtonSpec) {
        assert_multiline_clean(&spec.label);
        assert!(spec.label.len() <= 256);
        assert!(
            is_valid_id(&spec.action_id),
            "bad action_id {}",
            spec.action_id
        );
        assert_icon_valid(&spec.icon);
        if let Some(t) = &spec.tooltip {
            assert_multiline_clean(t);
            assert!(t.len() <= 512);
        }
    }

    /// Mirrors `crates/iris-plugin-host/src/validation/ui.rs` widget tree validation.
    fn audit_widgets(
        widgets: &[Widget],
        depth: usize,
        ids: &mut BTreeSet<String>,
        count: &mut usize,
        max_depth: &mut usize,
    ) {
        assert!(depth <= 4, "widget container depth {depth} > 4");
        *max_depth = (*max_depth).max(depth);
        *count += widgets.len();
        assert!(*count <= 512, "widget count {} > 512", *count);

        for w in widgets {
            match w {
                Widget::Label { text, size, .. } => {
                    assert_multiline_clean(text);
                    if let Some(size) = size {
                        assert!((8.0..=64.0).contains(size));
                    }
                }
                Widget::Stat { label, value, .. } => {
                    assert_multiline_clean(label);
                    assert_multiline_clean(value);
                }
                Widget::Button {
                    label,
                    action_id,
                    icon,
                    tooltip,
                    ..
                } => {
                    assert_multiline_clean(label);
                    assert!(is_valid_id(action_id), "bad button action_id {action_id}");
                    assert_icon_valid(icon);
                    if let Some(t) = tooltip {
                        assert_multiline_clean(t);
                    }
                }
                Widget::ButtonGroup { buttons } => {
                    *count += buttons.len();
                    assert!(*count <= 512, "widget count {} > 512", *count);
                    buttons.iter().for_each(assert_button_spec);
                }
                Widget::Input { id, action_id, .. } => {
                    assert!(is_valid_id(id), "bad input id {id}");
                    assert!(ids.insert(id.clone()), "duplicate widget id {id}");
                    if let Some(act) = action_id {
                        assert!(is_valid_id(act), "bad input action_id {act}");
                    }
                }
                Widget::Toggle { id, action_id, .. } => {
                    assert!(is_valid_id(id), "bad toggle id {id}");
                    assert!(ids.insert(id.clone()), "duplicate widget id {id}");
                    if let Some(act) = action_id {
                        assert!(is_valid_id(act));
                    }
                }
                Widget::Select {
                    id,
                    selected,
                    options,
                    action_id,
                    ..
                } => {
                    assert!(is_valid_id(id), "bad select id {id}");
                    assert!(ids.insert(id.clone()), "duplicate widget id {id}");
                    if let Some(act) = action_id {
                        assert!(is_valid_id(act));
                    }
                    *count += options.len();
                    assert!(*count <= 512);
                    let mut values = BTreeSet::new();
                    for o in options {
                        assert!(values.insert(o.value.clone()), "duplicate option value");
                        assert!(o.label.len() <= 256);
                    }
                    assert!(
                        options.iter().any(|o| o.value == *selected),
                        "select {id} missing selected value {selected}"
                    );
                }
                Widget::ListItem { .. } => panic!("redesigned UI no longer uses list items"),
                Widget::Row { children, gap, .. } | Widget::Column { children, gap } => {
                    if let Some(gap) = gap {
                        assert!((0.0..=64.0).contains(gap));
                    }
                    audit_widgets(children, depth + 1, ids, count, max_depth);
                }
                Widget::Card { children, .. } => {
                    audit_widgets(children, depth + 1, ids, count, max_depth);
                }
                Widget::Badge {
                    text,
                    icon,
                    action_id,
                    ..
                } => {
                    assert_single_line_clean(text);
                    assert!(text.len() <= 128);
                    assert_icon_valid(icon);
                    if let Some(act) = action_id {
                        assert!(is_valid_id(act), "bad badge action_id {act}");
                    }
                }
                Widget::Image {
                    remote,
                    svg,
                    width,
                    height,
                    aspect_ratio,
                    radius,
                    caption,
                    action_id,
                } => {
                    assert!(
                        remote.is_some() != svg.is_some(),
                        "image needs exactly one of remote / svg"
                    );
                    if let Some(remote) = remote {
                        assert!(remote.url.starts_with("https://"), "{}", remote.url);
                        assert!(remote.headers.is_empty());
                    }
                    if let Some(svg) = svg {
                        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
                        assert!(!svg.contains("&#") && !svg.contains("href"));
                    }
                    for dim in [width, height].into_iter().flatten() {
                        assert!((8.0..=1024.0).contains(dim));
                    }
                    if let Some(aspect) = aspect_ratio {
                        assert!((0.1..=10.0).contains(aspect));
                    }
                    if let Some(radius) = radius {
                        assert!((0.0..=64.0).contains(radius));
                    }
                    if let Some(caption) = caption {
                        assert_multiline_clean(caption);
                        assert!(caption.len() <= 512);
                    }
                    if let Some(act) = action_id {
                        assert!(is_valid_id(act), "bad image action_id {act}");
                    }
                }
                Widget::PixelGrid { rows, .. } => {
                    assert!(rows.len() <= 177);
                    let width = rows.first().map_or(0, String::len);
                    assert!(width <= 177);
                    assert!(
                        rows.iter()
                            .all(|r| r.len() == width && r.bytes().all(|b| b"01# ".contains(&b)))
                    );
                }
                Widget::Divider
                | Widget::Progress { .. }
                | Widget::Slider { .. }
                | Widget::Link { .. } => {}
            }
        }
    }

    fn audit_sidebar(panel: &SidebarPanel) -> (usize, usize, usize) {
        assert!(panel.sections.len() <= 64, "too many sections");
        let mut ids = BTreeSet::new();
        let mut count = 0usize;
        let mut max_depth = 0usize;
        for sec in &panel.sections {
            assert_multiline_clean(&sec.heading);
            audit_widgets(&sec.widgets, 0, &mut ids, &mut count, &mut max_depth);
        }
        (panel.sections.len(), count, max_depth)
    }

    fn audit_modal(modal: &PluginModal) -> (usize, usize) {
        assert!(is_valid_id(&modal.id));
        if let Some(w) = modal.width {
            assert!((320.0..=920.0).contains(&w));
        }
        if let Some(h) = modal.max_height {
            assert!((240.0..=820.0).contains(&h));
        }
        if let Some(timer) = &modal.timer {
            assert!((250..=300_000).contains(&timer.interval_ms));
            assert!(is_valid_id(&timer.action_id));
        }
        let mut ids = BTreeSet::new();
        let mut count = 0usize;
        let mut max_depth = 0usize;
        audit_widgets(&modal.widgets, 0, &mut ids, &mut count, &mut max_depth);
        (count, max_depth)
    }

    /// Every action id reachable from `widgets`, in render order.
    fn actions_in(widgets: &[Widget]) -> Vec<String> {
        let mut out = Vec::new();
        for w in widgets {
            match w {
                Widget::Button { action_id, .. } => out.push(action_id.clone()),
                Widget::ButtonGroup { buttons } => {
                    out.extend(buttons.iter().map(|b| b.action_id.clone()));
                }
                Widget::Image { action_id, .. }
                | Widget::Badge { action_id, .. }
                | Widget::Input { action_id, .. }
                | Widget::Select { action_id, .. } => out.extend(action_id.clone()),
                Widget::Row { children, .. }
                | Widget::Column { children, .. }
                | Widget::Card { children, .. } => out.extend(actions_in(children)),
                _ => {}
            }
        }
        out
    }

    /// `(caption, action)` of every captioned poster image in `widgets`.
    fn posters_in(widgets: &[Widget]) -> Vec<(String, Option<String>)> {
        let mut out = Vec::new();
        for w in widgets {
            match w {
                Widget::Image {
                    caption: Some(caption),
                    action_id,
                    ..
                } => out.push((caption.clone(), action_id.clone())),
                Widget::Row { children, .. }
                | Widget::Column { children, .. }
                | Widget::Card { children, .. } => out.extend(posters_in(children)),
                _ => {}
            }
        }
        out
    }

    fn all_button_specs(widgets: &[Widget]) -> Vec<ButtonSpec> {
        let mut out = Vec::new();
        for w in widgets {
            match w {
                Widget::ButtonGroup { buttons } => out.extend(buttons.iter().cloned()),
                Widget::Row { children, .. }
                | Widget::Column { children, .. }
                | Widget::Card { children, .. } => out.extend(all_button_specs(children)),
                _ => {}
            }
        }
        out
    }

    fn section<'a>(panel: &'a SidebarPanel, heading_prefix: &str) -> &'a SidebarSection {
        panel
            .sections
            .iter()
            .find(|s| s.heading.starts_with(heading_prefix))
            .unwrap_or_else(|| panic!("missing sidebar section {heading_prefix}"))
    }

    fn has_section(panel: &SidebarPanel, heading_prefix: &str) -> bool {
        panel
            .sections
            .iter()
            .any(|s| s.heading.starts_with(heading_prefix))
    }

    fn display_units(s: &str) -> usize {
        s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
    }

    fn sample_drama(idx: u64, vertical: bool) -> DramaSummary {
        DramaSummary {
            series_id: format!("771168606768175{idx:04}"),
            title: format!("热门测试短剧之重生归来的千金大小姐 {idx}\u{202E}\n含控制字符"),
            cover: "https://p3-novel.byteimg.com/novel-pic/sample~tplv-shrink:640:0.image".into(),
            intro: "精彩短剧简介内容".into(),
            episode_count: 88,
            score: Some("8.9".into()),
            heat_text: Some("3569万热播".into()),
            tags: vec!["都市".into(), "悬疑".into()],
            vertical: Some(vertical),
            content_type: Some(1),
            first_vid: Some(format!("771168607594874{idx:04}")),
        }
    }

    fn sample_detail(series_id: &str, episodes: u32, vertical: bool) -> DramaDetail {
        DramaDetail {
            series_id: series_id.into(),
            title: "玄幻长篇测试剧".into(),
            cover: "https://p3-novel.byteimg.com/novel-pic/long~tplv-shrink:640:0.image".into(),
            intro: "超长剧集测试\u{202E}简介".into(),
            episode_count: episodes,
            vertical,
            score: Some("8.1".into()),
            heat_text: Some("3569万热播".into()),
            tags: vec!["玄幻".into(), "逆袭".into(), "\u{202E}".into()],
            episodes: (1..=episodes)
                .map(|n| EpisodeInfo {
                    vid: format!("{series_id}{n:04}"),
                    index: n,
                    title: format!("第{n}集"),
                    vertical,
                    ..Default::default()
                })
                .collect(),
        }
    }

    fn now_playing_for(
        detail: &DramaDetail,
        episode_index: u32,
        vertical: bool,
    ) -> NowPlayingState {
        NowPlayingState {
            series_id: detail.series_id.clone(),
            drama_title: detail.title.clone(),
            vid: detail
                .find_episode_by_index(episode_index)
                .unwrap()
                .vid
                .clone(),
            episode_index,
            episode_count: detail.total_episodes(),
            vertical,
            width: if vertical { 1080 } else { 1920 },
            height: if vertical { 1920 } else { 1080 },
            definition: "1080p".into(),
            codec: "HEVC".into(),
            duration_secs: 125.0,
            paused: false,
        }
    }

    fn rich_persisted(logged_in: bool) -> PluginPersistedState {
        let mut persisted = PluginPersistedState {
            device: Some(DeviceSession {
                device_id: "3427596767620026".into(),
                install_id: "3427596767624122".into(),
                ..Default::default()
            }),
            account: logged_in.then(|| AccountProfile {
                uid: "12345".into(),
                name: "追剧达人\u{202E}".into(),
                logged_in_at_ms: 1,
            }),
            ..Default::default()
        };
        for i in 0..80u64 {
            persisted.favorites.push(FavoriteEntry {
                series_id: format!("771050361865845{i:04}"),
                title: format!("收藏的剧 {i}"),
                cover: "https://p3-novel.byteimg.com/novel-pic/fav~tplv-shrink:640:0.image".into(),
                vertical: i % 2 == 0,
                episode_count: 78,
                added_at_ms: 10_000 - i,
                synced: logged_in,
            });
        }
        for i in 0..60u64 {
            persisted.history.push(HistoryEntry {
                series_id: format!("771050361865845{i:04}"),
                title: format!("看过的剧 {i}"),
                cover: if i == 1 {
                    String::new()
                } else {
                    "https://p3-novel.byteimg.com/novel-pic/hist~tplv-shrink:640:0.image".into()
                },
                vertical: i % 2 == 0,
                episode_count: 78,
                last_vid: format!("771050545804529{i:04}"),
                last_episode_index: 12,
                watched_indices: vec![1, 2, 12],
                updated_at_ms: 10_000 - i,
            });
        }
        persisted
    }

    fn feed_view() -> UiViewState {
        let feed: Vec<DramaSummary> = (0..60).map(|i| sample_drama(i, i % 2 == 0)).collect();
        UiViewState {
            active_preset: Some(PRESET_PORTRAIT.into()),
            home_sections: vec![
                ("热播短剧".into(), feed.clone()),
                ("热播真人剧".into(), feed.clone()),
            ],
            rank_items: (0..150).map(|i| sample_drama(i, true)).collect(),
            rank_cursor: FeedCursor {
                has_more: true,
                ..Default::default()
            },
            category_themes: (0..40)
                .map(|i| CategoryFilter {
                    id: format!("cate_{}", 5000 + i),
                    label: format!("题材{i}"),
                })
                .collect(),
            selected_theme: Some("cate_5001".into()),
            category_items: feed.clone(),
            category_cursor: FeedCursor {
                has_more: true,
                ..Default::default()
            },
            search_query: "玫瑰".into(),
            search_items: feed,
            ..Default::default()
        }
    }

    #[test]
    fn sidebar_while_playing_a_long_drama_stays_within_host_limits() {
        let mut persisted = rich_persisted(true);
        let detail = sample_detail("7711686067681758270", 655, false);
        persisted.history.insert(
            0,
            HistoryEntry {
                series_id: detail.series_id.clone(),
                title: detail.title.clone(),
                last_episode_index: 310,
                watched_indices: vec![301, 302, 309],
                updated_at_ms: 20_000,
                ..Default::default()
            },
        );
        let mut view = feed_view();
        view.now_playing = Some(now_playing_for(&detail, 310, false));
        view.episode_chunk = 10;
        view.loading_label = Some("拉取剧集列表".into());
        view.cloud.ready = true;
        view.danmaku_count = 142;

        let panel = build_sidebar(&persisted, &view, Some(&detail));
        let (sections, widgets, depth) = audit_sidebar(&panel);
        assert!(sections <= 8, "unexpected section count {sections}");
        assert!(widgets < 200, "sidebar should stay light, got {widgets}");
        assert!(depth <= 2, "sidebar nesting depth {depth}");

        // The now-playing card carries episode controls, favorite, presets and the CTA.
        let playing = section(&panel, "正在播放");
        let actions = actions_in(&playing.widgets);
        for expected in [
            ACT_PREV_EPISODE,
            ACT_NEXT_EPISODE,
            ACT_TOGGLE_FAVORITE,
            ACT_OPEN_EPISODES,
            ACT_PRESET_PORTRAIT,
            ACT_PRESET_LANDSCAPE,
            ACT_PRESET_IMMERSE,
            ACT_CYCLE_SPEED,
            ACT_TOGGLE_DANMAKU,
            ACT_EXIT_PRESET,
        ] {
            assert!(actions.iter().any(|a| a == expected), "missing {expected}");
        }
        // Landscape drama inside the portrait preset -> one-click switch to landscape.
        assert!(playing.widgets.iter().any(|w| matches!(
            w,
            Widget::Button { action_id, accent: true, .. } if action_id == ACT_PRESET_LANDSCAPE
        )));

        // 22 pages -> drop-down picker; the grid shows page 11 with 3-digit labels.
        let episodes = section(&panel, "选集 · 共 655 集");
        let Some(Widget::Select {
            selected,
            options,
            action_id,
            ..
        }) = episodes.widgets.first()
        else {
            panic!("long dramas use a page drop-down");
        };
        assert_eq!(selected, "10");
        assert_eq!(options.len(), 22);
        assert_eq!(options[10].label, "第 301-330 集");
        assert_eq!(action_id.as_deref(), Some(ACT_EP_CHUNK_PICK));
        let pills = all_button_specs(&episodes.widgets);
        assert_eq!(pills.len(), EPISODE_CHUNK_SIZE);
        assert_eq!(pills[0].label, "301");
        let current: Vec<_> = pills.iter().filter(|p| p.accent).collect();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].label, "310");
        let watched: Vec<_> = pills
            .iter()
            .filter(|p| p.color == Some(Color::Dim))
            .map(|p| p.label.as_str())
            .collect();
        assert_eq!(watched, vec!["301", "302", "309"]);

        // Continue watching skips the playing drama and links to the full history.
        let resume = section(&panel, "继续观看");
        let posters = posters_in(&resume.widgets);
        assert_eq!(posters.len(), 3);
        assert!(
            posters
                .iter()
                .all(|(_, act)| act.as_deref().is_some_and(|a| a
                    .starts_with(ACT_PREFIX_PLAY_DRAMA)
                    && !a.ends_with(&detail.series_id)))
        );
        assert!(actions_in(&resume.widgets).contains(&ACT_MINE_HISTORY.to_string()));

        assert_eq!(
            posters_in(&section(&panel, "我的收藏 · 80").widgets).len(),
            3
        );
        assert_eq!(posters_in(&section(&panel, "热播短剧").widgets).len(), 3);
        let account = section(&panel, "红果账号");
        assert!(actions_in(&account.widgets).contains(&ACT_SYNC_NOW.to_string()));
        assert!(!serde_json::to_string(account).unwrap().contains('\u{202E}'));
    }

    #[test]
    fn idle_sidebar_invites_browsing_and_login() {
        let persisted = PluginPersistedState::default();
        let mut view = feed_view();
        view.active_preset = None;

        let panel = build_sidebar(&persisted, &view, None);
        audit_sidebar(&panel);
        assert!(!has_section(&panel, "正在播放"));
        assert!(!has_section(&panel, "选集"));
        assert!(!has_section(&panel, "继续观看"));

        let top = &panel.sections[0];
        assert!(top.heading.is_empty());
        assert!(top.widgets.iter().any(|w| matches!(
            w,
            Widget::Input { id, action_id: Some(act), .. } if id == "hg_q" && act == ACT_SEARCH_SUBMIT
        )));
        let top_actions = actions_in(&top.widgets);
        assert!(top_actions.contains(&ACT_LIBRARY.to_string()));
        assert!(top_actions.contains(&ACT_SETTINGS.to_string()));

        let recommend = section(&panel, "热播短剧");
        let posters = posters_in(&recommend.widgets);
        assert_eq!(posters.len(), SIDEBAR_IDLE_RECOMMEND_POSTERS);
        assert!(posters.iter().all(|(_, act)| {
            act.as_deref()
                .is_some_and(|a| a.starts_with(ACT_PREFIX_PLAY_DRAMA))
        }));
        let pills = all_button_specs(&recommend.widgets);
        assert!(
            pills
                .iter()
                .any(|p| p.label == "换一批" && p.action_id == "home_sec.1")
        );

        let favorites = section(&panel, "我的收藏");
        assert!(
            favorites
                .widgets
                .iter()
                .any(|w| matches!(w, Widget::Label { .. }))
        );

        let account = section(&panel, "红果账号");
        assert!(
            all_button_specs(&account.widgets)
                .iter()
                .any(|p| p.action_id == ACT_LOGIN && p.accent)
        );
    }

    #[test]
    fn poster_captions_keep_two_lines_that_fit_the_poster() {
        let mut persisted = rich_persisted(false);
        persisted.favorites[0].title = "超级超级超级长的短剧名字重生之我在古代当王爷".into();
        persisted.favorites[1].title = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".into();
        persisted.favorites[2].title = String::new();
        let view = feed_view();

        let panel = build_sidebar(&persisted, &view, None);
        let mut sidebar_posters = Vec::new();
        for sec in &panel.sections {
            sidebar_posters.extend(posters_in(&sec.widgets));
        }
        assert!(sidebar_posters.len() >= 9);
        for (caption, _) in &sidebar_posters {
            let lines: Vec<&str> = caption.split('\n').collect();
            assert_eq!(lines.len(), 2, "caption {caption:?}");
            for line in lines {
                assert!(!line.is_empty());
                assert!(
                    display_units(line) <= SIDEBAR_POSTER.caption_units,
                    "{line:?} too wide for the sidebar poster"
                );
            }
        }
        assert!(
            sidebar_posters
                .iter()
                .any(|(c, _)| c.starts_with("短剧 77105"))
        );

        let modal = build_library_modal(&persisted, &view);
        for (caption, _) in posters_in(&modal.widgets) {
            let lines: Vec<&str> = caption.split('\n').collect();
            assert_eq!(lines.len(), 2);
            assert!(
                lines
                    .iter()
                    .all(|l| display_units(l) <= GRID_POSTER.caption_units)
            );
        }
        assert_eq!(caption_line("短剧", 13), "短剧");
        assert_eq!(caption_line("一二三四五六七八", 13), "一二三四五…");
    }

    #[test]
    fn library_list_tabs_pass_host_validation() {
        let persisted = rich_persisted(true);
        let mut view = feed_view();
        view.cloud.ready = true;

        for tab in NavTab::ALL {
            for sub in [MineSub::Favorites, MineSub::History] {
                view.active_tab = tab;
                view.mine_sub = sub;
                let modal = build_library_modal(&persisted, &view);
                let (count, depth) = audit_modal(&modal);
                assert!(count <= 512, "tab {tab:?}: {count} widgets");
                assert!(depth <= 1, "tab {tab:?}: depth {depth}");
                assert_eq!(modal.id, MODAL_LIBRARY_ID);
                assert_eq!(modal.hide_footer, tab != NavTab::Search);

                let Some(Widget::ButtonGroup { buttons }) = modal.widgets.first() else {
                    panic!("tab strip comes first");
                };
                assert_eq!(buttons.len(), NavTab::ALL.len());
                for (button, candidate) in buttons.iter().zip(NavTab::ALL) {
                    assert_eq!(button.accent, candidate == tab);
                }
                let posters = posters_in(&modal.widgets);
                assert!(!posters.is_empty(), "tab {tab:?} shows posters");
                assert!(posters.len() <= MAX_GRID_POSTERS);
                assert!(posters.iter().all(|(_, act)| {
                    act.as_deref()
                        .is_some_and(|a| a.starts_with(ACT_PREFIX_DRAMA))
                }));
            }
        }

        view.active_tab = NavTab::Rank;
        let rank = build_library_modal(&persisted, &view);
        assert_eq!(posters_in(&rank.widgets).len(), MAX_GRID_POSTERS);
        assert!(
            !actions_in(&rank.widgets).contains(&ACT_LOAD_MORE.to_string()),
            "grid is full, no more pages"
        );
        view.rank_items.truncate(40);
        let rank = build_library_modal(&persisted, &view);
        assert!(actions_in(&rank.widgets).contains(&ACT_LOAD_MORE.to_string()));

        view.active_tab = NavTab::Category;
        let category = build_library_modal(&persisted, &view);
        let pills = all_button_specs(&category.widgets);
        assert!(
            pills
                .iter()
                .any(|p| p.action_id == "theme.all" && !p.accent)
        );
        assert!(
            pills
                .iter()
                .any(|p| p.action_id == "theme.cate_5001" && p.accent)
        );
        assert_eq!(
            pills
                .iter()
                .filter(|p| p.action_id.starts_with(ACT_PREFIX_THEME))
                .count(),
            MAX_THEME_PILLS + 1
        );

        view.active_tab = NavTab::Search;
        let search = build_library_modal(&persisted, &view);
        assert_eq!(search.submit_label.as_deref(), Some("搜索"));
        assert!(
            search.widgets.iter().any(
                |w| matches!(w, Widget::Input { id, value, .. } if id == "q" && value == "玫瑰")
            )
        );
        view.search_items.clear();
        view.search_query.clear();
        let empty_search = build_library_modal(&persisted, &view);
        assert!(!actions_in(&empty_search.widgets).contains(&ACT_REFRESH.to_string()));

        view.active_tab = NavTab::Library;
        view.mine_sub = MineSub::History;
        let history = build_library_modal(&persisted, &view);
        let actions = actions_in(&history.widgets);
        assert!(actions.contains(&ACT_CLEAR_HISTORY.to_string()));
        assert!(actions.contains(&ACT_SYNC_NOW.to_string()));

        let logged_out = PluginPersistedState::default();
        let mine = build_library_modal(&logged_out, &view);
        let actions = actions_in(&mine.widgets);
        assert!(actions.contains(&ACT_LOGIN.to_string()));
        assert!(!actions.contains(&ACT_CLEAR_HISTORY.to_string()));
        assert!(posters_in(&mine.widgets).is_empty());

        view.active_tab = NavTab::Rank;
        view.rank_items.clear();
        view.error_banner = Some("HTTP 502\n网关错误".into());
        let failed = build_library_modal(&persisted, &view);
        audit_modal(&failed);
        assert!(actions_in(&failed.widgets).contains(&ACT_REFRESH.to_string()));
    }

    #[test]
    fn library_detail_offers_play_favorite_back_and_episodes() {
        let mut persisted = rich_persisted(false);
        let detail = sample_detail("7710503618658450001", 88, true);
        persisted
            .history
            .retain(|h| h.series_id != detail.series_id);
        persisted.history.insert(
            0,
            HistoryEntry {
                series_id: detail.series_id.clone(),
                last_episode_index: 12,
                watched_indices: vec![1, 2, 12],
                updated_at_ms: 99_999,
                ..Default::default()
            },
        );
        let mut view = UiViewState {
            detail_open: true,
            selected_drama: Some(detail.clone()),
            detail_chunk: 0,
            ..Default::default()
        };

        let modal = build_library_modal(&persisted, &view);
        let (count, depth) = audit_modal(&modal);
        assert!(count < 120, "detail widgets {count}");
        assert!(depth <= 3, "detail depth {depth}");
        assert!(modal.hide_footer);

        let play = format!("{ACT_PREFIX_PLAY_DRAMA}{}", detail.series_id);
        let fav = format!("{ACT_PREFIX_FAV}{}", detail.series_id);
        let actions = actions_in(&modal.widgets);
        for expected in [
            play.as_str(),
            fav.as_str(),
            ACT_LIB_BACK,
            "chunk.0",
            "chunk.2",
        ] {
            assert!(actions.iter().any(|a| a == expected), "missing {expected}");
        }
        let json = serde_json::to_string(&modal).unwrap();
        assert!(json.contains("续播第12集"));
        assert!(json.contains("已收藏"), "favorited drama shows its state");
        assert!(!json.contains('\u{202E}'));
        let episode_pills: Vec<_> = all_button_specs(&modal.widgets)
            .into_iter()
            .filter(|p| p.action_id.starts_with(ACT_PREFIX_PLAY_EP))
            .collect();
        assert_eq!(episode_pills.len(), EPISODE_CHUNK_SIZE);
        assert_eq!(episode_pills[0].label, "01");
        assert_eq!(episode_pills[0].color, Some(Color::Dim));

        // Playing this drama: the play button turns into a disabled "now playing" state.
        view.now_playing = Some(now_playing_for(&detail, 5, true));
        let modal = build_library_modal(&persisted, &view);
        let json = serde_json::to_string(&modal).unwrap();
        assert!(json.contains("正在播放第5集"));
        let playing_pill = all_button_specs(&modal.widgets)
            .into_iter()
            .find(|p| p.accent && p.action_id.starts_with(ACT_PREFIX_PLAY_EP))
            .expect("current episode highlighted");
        assert_eq!(playing_pill.label, "05");

        // Still loading: a hint plus the back button.
        view.selected_drama = None;
        let loading = build_library_modal(&persisted, &view);
        audit_modal(&loading);
        assert!(actions_in(&loading.widgets).contains(&ACT_LIB_BACK.to_string()));
        assert!(
            serde_json::to_string(&loading)
                .unwrap()
                .contains("正在加载剧集详情")
        );
    }

    #[test]
    fn login_modal_polls_only_while_waiting_for_a_scan() {
        let rows: Vec<String> = (0..21)
            .map(|i| {
                if i % 2 == 0 {
                    "1".repeat(21)
                } else {
                    "0".repeat(21)
                }
            })
            .collect();
        for stage in [
            LoginStage::Loading,
            LoginStage::Waiting,
            LoginStage::Scanned,
            LoginStage::Confirming,
            LoginStage::Expired,
            LoginStage::Failed,
        ] {
            let login = LoginView {
                stage,
                qr_rows: rows.clone(),
                message: Some("服务器说：\u{202E}稍后再试".into()),
            };
            let modal = build_login_modal(&login);
            audit_modal(&modal);
            assert_eq!(modal.id, MODAL_LOGIN_ID);
            assert!(modal.hide_footer);
            let polling = matches!(stage, LoginStage::Waiting | LoginStage::Scanned);
            assert_eq!(modal.timer.is_some(), polling, "{stage:?}");
            if let Some(timer) = &modal.timer {
                assert_eq!(timer.interval_ms, QR_POLL_INTERVAL_MS);
                assert_eq!(timer.action_id, ACT_LOGIN_POLL);
            }
            let shows_qr = modal
                .widgets
                .iter()
                .any(|w| matches!(w, Widget::PixelGrid { .. }));
            assert_eq!(
                shows_qr,
                matches!(
                    stage,
                    LoginStage::Waiting | LoginStage::Scanned | LoginStage::Confirming
                ),
                "{stage:?}"
            );
            let actions = actions_in(&modal.widgets);
            assert!(actions.contains(&ACT_LOGIN_REFRESH.to_string()));
            assert!(actions.contains(&ACT_LOGIN_CANCEL.to_string()));
            let json = serde_json::to_string(&modal).unwrap();
            assert!(json.contains("稍后再试") && !json.contains('\u{202E}'));
        }
    }

    #[test]
    fn statuses_toolbar_and_settings_pass_host_validation() {
        let mut persisted = rich_persisted(false);
        persisted.settings.speed_index = 2; // 1.5x
        let detail = sample_detail("7710503618658450000", 78, true);
        let view = UiViewState {
            active_preset: Some(PRESET_PORTRAIT.into()),
            now_playing: Some(now_playing_for(&detail, 6, true)),
            danmaku_count: 96,
            ..Default::default()
        };

        let statuses = build_statuses(&persisted, &view);
        assert!(!statuses.is_empty() && statuses.len() <= 3);
        let mut status_ids = BTreeSet::new();
        for b in &statuses {
            assert!(is_valid_id(&b.id));
            assert!(status_ids.insert(&b.id));
            assert_single_line_clean(&b.text);
            if let Some(act) = &b.action_id {
                assert!(is_valid_id(act));
            }
        }
        assert_eq!(statuses[0].text, "第 6/78 集");

        let toolbar = build_toolbar(&persisted, &view);
        assert_eq!(toolbar.len(), 5);
        let mut tb_ids = BTreeSet::new();
        for btn in &toolbar {
            assert!(is_valid_id(&btn.id));
            assert!(tb_ids.insert(&btn.id));
            assert!(is_valid_id(&btn.action_id));
            assert_single_line_clean(&btn.label);
            assert!(btn.icon.is_some(), "toolbar buttons render icon-only");
            assert_icon_valid(&btn.icon);
        }
        let fav = toolbar.iter().find(|b| b.id == "hg_tb_fav").unwrap();
        assert_eq!(
            fav.icon.as_deref(),
            Some("star-fill"),
            "series 0 is a favorite"
        );

        let settings = build_settings_modal(&persisted, &view);
        audit_modal(&settings);
        let actions = actions_in(&settings.widgets);
        assert!(actions.contains(&ACT_LOGIN.to_string()));
        assert!(!actions.contains(&ACT_LOGOUT.to_string()));
        assert!(
            settings.widgets.iter().any(
                |w| matches!(w, Widget::Toggle { id, checked: true, .. } if id == "cloud_sync")
            )
        );
        assert!(
            !settings
                .widgets
                .iter()
                .any(|w| matches!(w, Widget::Toggle { id, .. } if id == "auto_next")),
            "unwired auto_next toggle must not be rendered"
        );

        persisted.account = Some(AccountProfile {
            uid: "1".into(),
            name: String::new(),
            logged_in_at_ms: 1,
        });
        let settings = build_settings_modal(&persisted, &view);
        audit_modal(&settings);
        let actions = actions_in(&settings.widgets);
        assert!(actions.contains(&ACT_LOGOUT.to_string()));
        assert!(actions.contains(&ACT_SYNC_NOW.to_string()));
        assert!(!actions.contains(&ACT_LOGIN.to_string()));
        assert!(
            serde_json::to_string(&settings)
                .unwrap()
                .contains(DEFAULT_ACCOUNT_NAME)
        );

        // A stored login that stopped working offers a fresh scan instead of a dead sync button.
        let mut relogin = view.clone();
        relogin.cloud.relogin = true;
        relogin.cloud.error = Some("登录已失效，请重新扫码登录".into());
        let settings = build_settings_modal(&persisted, &relogin);
        audit_modal(&settings);
        let actions = actions_in(&settings.widgets);
        assert!(actions.contains(&ACT_LOGIN.to_string()));
        assert!(actions.contains(&ACT_LOGOUT.to_string()));
        assert!(!actions.contains(&ACT_SYNC_NOW.to_string()));
    }

    #[test]
    fn cover_thumbnail_normalizes_and_enforces_allowed_https_hosts() {
        let normalized = cover_thumbnail(
            "http://p3-reading-sign.fqnovelpic.com/novel-pic/abc123~tplv-noop.heic?x-expires=1",
        )
        .expect("trusted novel-pic cover should normalize");
        assert_eq!(
            normalized.url,
            "https://p3-novel.byteimg.com/novel-pic/abc123~tplv-shrink:640:0.image"
        );
        assert!(normalized.headers.is_empty());

        let upgraded = cover_thumbnail("http://p26-sign.douyinpic.com/img/cover.jpg")
            .expect("trusted douyinpic cover should upgrade to https");
        assert_eq!(upgraded.url, "https://p26-sign.douyinpic.com/img/cover.jpg");

        assert!(cover_thumbnail("https://evil.example/cover.jpg").is_none());
        assert!(cover_thumbnail("http://evil.example/cover.jpg").is_none());
        assert!(cover_thumbnail("https://byteimg.com/bare-apex.jpg").is_none());
        assert!(cover_thumbnail("").is_none());

        // Untrusted or missing covers fall back to the inline placeholder poster.
        assert!(matches!(
            cover_image("https://evil.example/cover.jpg", 84.0, None, None),
            Widget::Image {
                remote: None,
                svg: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn danmaku_cues_stagger_upper_lanes_respect_bounds_and_slice_windows() {
        let mut items = Vec::new();
        // 8 colliding items at t=10s -> at most 5 lanes emitted simultaneously, highest likes kept!
        for i in 0..8u64 {
            items.push(DanmakuItem {
                text: format!("高能弹幕 #{i}\r\n测试"),
                offset_ms: 10_000,
                likes: (i + 1) * 100,
            });
        }
        // Spread items across a 120s episode
        for i in 0..220u64 {
            items.push(DanmakuItem {
                text: format!("剧情评论 {i}"),
                offset_ms: 20_000 + i * 450,
                likes: i % 600,
            });
        }
        // Empty / control-only item should be dropped
        items.push(DanmakuItem {
            text: "\n\t\u{202E}  ".into(),
            offset_ms: 5_000,
            likes: 9999,
        });
        // Past-end item should be dropped
        items.push(DanmakuItem {
            text: "超时弹幕".into(),
            offset_ms: 130_000,
            likes: 500,
        });

        let cues = build_danmaku_cues(&items, 120.0);
        assert!(!cues.is_empty());
        assert!(cues.len() <= MAX_DANMAKU_CUES);

        let mut seen_ids = BTreeSet::new();
        let mut at_10s_lanes = Vec::new();
        for cue in &cues {
            assert!(is_valid_id(&cue.id), "invalid cue id {}", cue.id);
            assert!(seen_ids.insert(cue.id.clone()), "duplicate cue id");
            assert!(
                (1..=30_000).contains(&cue.duration_ms.0),
                "invalid duration {}",
                cue.duration_ms.0
            );
            assert!(cue.start_ms.0 + cue.duration_ms.0 <= 120_000);
            match &cue.layout {
                CueLayout::Positioned { x, y } => {
                    assert!((*x - 0.5).abs() < 1e-6);
                    assert!((0.06..=0.32).contains(y), "lane y={y} outside 0.06..=0.32");
                    if cue.start_ms.0 == 10_000 {
                        at_10s_lanes.push(*y);
                    }
                }
                other => panic!("expected Positioned layout, got {other:?}"),
            }
            match &cue.content {
                CueContent::Text {
                    text,
                    size,
                    opacity,
                    bg,
                    ..
                } => {
                    assert!(!text.is_empty());
                    assert_single_line_clean(text);
                    assert!((8..=160).contains(size));
                    assert!((0.0..=1.0).contains(&opacity.unwrap()));
                    assert!(bg.is_some());
                }
                _ => panic!("expected Text cue content"),
            }
        }
        // Exactly 5 colliding cues emitted at 10s, each on a distinct lane!
        assert_eq!(at_10s_lanes.len(), DANMAKU_LANES.len());
        let unique_lanes: BTreeSet<u32> =
            at_10s_lanes.iter().map(|y| (y * 1000.0) as u32).collect();
        assert_eq!(unique_lanes.len(), DANMAKU_LANES.len());

        // Window slicing honors OverlayBank strict [start, end] containment.
        let window_slice = slice_danmaku_cues_for_window(&cues, 10_000, 60_000);
        assert!(!window_slice.is_empty());
        assert!(
            window_slice
                .iter()
                .all(|c| c.start_ms.0 >= 10_000 && c.start_ms.0 + c.duration_ms.0 <= 60_000)
        );
    }
}
