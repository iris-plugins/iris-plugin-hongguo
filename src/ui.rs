//! Pure declarative UI builders for Hongguo short-drama binge mode on Iris `v0.0.24`.
//!
//! All builders enforce host quotas and validation invariants:
//! - Sidebar `<= 64` sections, `<= 512` expanded widgets, container nesting depth `<= 4`
//! - Status bar `<= 3` badges (host cap 8), Toolbar `<= 7` buttons (host cap 32)
//! - All IDs & action IDs satisfy `iris_api::is_valid_id`, all icons match Iris built-in icons
//! - All upstream text sanitized against control/bidi characters

use std::collections::BTreeSet;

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
    presets::{
        ACT_CLEAR_HISTORY, ACT_CYCLE_SPEED, ACT_EXIT_PRESET, ACT_LOAD_MORE, ACT_NEXT_DRAMA,
        ACT_NEXT_EPISODE, ACT_OPEN_EPISODES, ACT_PREFIX_CATEGORY, ACT_PREFIX_CHART,
        ACT_PREFIX_DRAMA, ACT_PREFIX_EP_CHUNK, ACT_PREFIX_FAV, ACT_PREFIX_HOME_SECTION,
        ACT_PREFIX_PLAY_DRAMA, ACT_PREFIX_PLAY_EP, ACT_PREFIX_THEME, ACT_PRESET_IMMERSE,
        ACT_PRESET_LANDSCAPE, ACT_PRESET_PORTRAIT, ACT_PREV_EPISODE, ACT_REFRESH, ACT_RESET_DEVICE,
        ACT_SEARCH, ACT_SEARCH_SUBMIT, ACT_SETTINGS, ACT_TOGGLE_DANMAKU, ACT_TOGGLE_DRAWER,
        ACT_TOGGLE_FAVORITE, ACT_TOGGLE_ORIENTATION, MODAL_SEARCH_ID, MODAL_SETTINGS_ID,
        PRESET_IMMERSE, PRESET_LANDSCAPE, PRESET_PORTRAIT, SPEED_STEPS, format_speed_label,
        is_hongguo_preset, is_portrait_preset, normalize_preset_id, preset_short_label,
    },
    state::{
        CategorySlug, ChartSlug, DanmakuItem, DramaSummary, NavTab, NowPlayingState,
        PluginPersistedState, QualityPref, UiViewState,
    },
};

/// Number of episodes shown per chunk in the Episodes tab (keeps 655+ ep dramas compact).
pub const EPISODE_CHUNK_SIZE: usize = 30;

/// Maximum feed cards rendered at once inside the sidebar so widget count stays well below 512.
pub const MAX_FEED_ITEMS_SHOWN: usize = 40;

/// Maximum favorites / history rows shown per sub-section in the Library tab.
pub const MAX_LIBRARY_ITEMS_SHOWN: usize = 30;

/// Maximum genre theme filter chips rendered in the Category tab.
pub const MAX_THEME_CHIPS_SHOWN: usize = 16;

/// Maximum chunk chips rendered simultaneously in the Episodes tab.
pub const MAX_CHUNK_CHIPS_SHOWN: usize = 36;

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

/// Builds the complete Hongguo short-drama sidebar panel.
pub fn build_sidebar(persisted: &PluginPersistedState, view: &UiViewState) -> SidebarPanel {
    let mut panel = SidebarBuilder::new("红果短剧");
    let mut used_ids = BTreeSet::new();

    // 1. Top Preset Mode Strip
    panel = panel.section(build_preset_strip_section(view));

    // 2. Now Playing Card (when an episode is active)
    if let Some(np) = view.now_playing.as_ref() {
        panel = panel.section(build_now_playing_section(persisted, view, np));
    }

    // 3. 6-Tab Navigation + Loading/Error Banner
    panel = panel.section(build_navigation_section(view));

    // 4. Active Tab Content
    match view.active_tab {
        NavTab::Recommend => {
            panel = panel.section(build_recommend_section(view, &mut used_ids));
        }
        NavTab::Rank => {
            panel = panel.section(build_rank_section(view, &mut used_ids));
        }
        NavTab::Category => {
            panel = panel.section(build_category_section(view, &mut used_ids));
        }
        NavTab::Search => {
            panel = panel.section(build_search_section(view, &mut used_ids));
        }
        NavTab::Episodes => {
            panel = panel.section(build_episodes_section(persisted, view, &mut used_ids));
        }
        NavTab::Library => {
            panel = panel
                .section(build_favorites_section(persisted, view, &mut used_ids))
                .section(build_history_section(persisted, view, &mut used_ids));
        }
    }

    // 5. Collapsible Shortcuts & Binge Guide
    panel = panel.section(build_shortcuts_guide_section());

    panel.build()
}

/// Builds up to 3 crisp status badges for the Iris control bar status slot.
pub fn build_statuses(persisted: &PluginPersistedState, view: &UiViewState) -> Vec<StatusBadge> {
    let mut badges = Vec::with_capacity(3);
    let active_preset = view.active_preset.as_deref().and_then(normalize_preset_id);

    // Badge 1: Current episode or Hongguo active indicator
    if let Some(np) = view.now_playing.as_ref() {
        let ep_text = if np.episode_count > 0 {
            format!("第 {}/{} 集", np.episode_index.max(1), np.episode_count)
        } else {
            format!("第 {} 集", np.episode_index.max(1))
        };
        let mut tip = sanitize_single_line(&np.drama_title, 120);
        if !np.definition.is_empty() {
            tip.push_str(" · ");
            tip.push_str(&sanitize_single_line(&np.definition, 24));
        }
        if !np.codec.is_empty() {
            tip.push(' ');
            tip.push_str(&sanitize_single_line(&np.codec, 24));
        }
        badges.push(
            StatusBadgeBuilder::new("hg_ep", ep_text)
                .tooltip(tip)
                .accent(true)
                .action(ACT_OPEN_EPISODES)
                .build(),
        );
    } else if let Some(pid) = active_preset {
        let label = preset_short_label(pid).unwrap_or("刷剧模式");
        badges.push(
            StatusBadgeBuilder::new("hg_ep", format!("红果·{label}"))
                .tooltip("当前处于红果短剧工作区预设，点击展开选剧侧栏")
                .accent(true)
                .action(ACT_TOGGLE_DRAWER)
                .build(),
        );
    } else {
        badges.push(
            StatusBadgeBuilder::new("hg_ep", "红果短剧")
                .tooltip("点击展开红果短剧面板")
                .action(ACT_TOGGLE_DRAWER)
                .build(),
        );
    }

    // Badge 2: Active preset / orientation toggle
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
            .tooltip("点击一键切换竖屏 9:16 / 横屏 16:9 预设 (V)")
            .accent(active_preset.is_some())
            .action(ACT_TOGGLE_ORIENTATION)
            .build(),
    );

    // Badge 3: Playback speed or danmaku status when active
    let speed = persisted.settings.playback_speed();
    if (speed - 1.0).abs() > 0.01 {
        badges.push(
            StatusBadgeBuilder::new("hg_speed", format_speed_label(speed))
                .tooltip("当前追剧倍速，点击循环切换 (X)")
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
                .tooltip("点击开关顶部定时弹幕 (D)")
                .accent(persisted.settings.danmaku_enabled)
                .action(ACT_TOGGLE_DANMAKU)
                .build(),
        );
    }

    badges
}

/// Builds 7 binge-watching control-bar toolbar buttons (`<= 7` buttons).
pub fn build_toolbar(persisted: &PluginPersistedState, view: &UiViewState) -> Vec<ToolbarButton> {
    let active_series = active_series_id(view);
    let is_fav = active_series.is_some_and(|sid| persisted.is_favorite(sid));
    let speed_text = format_speed_label(persisted.settings.playback_speed());
    let in_preset = view.active_preset.as_deref().is_some_and(is_hongguo_preset);
    let orient_label = if is_portrait_preset(view.active_preset.as_deref())
        || view.now_playing.as_ref().is_some_and(|np| np.vertical)
    {
        "横屏"
    } else {
        "竖屏"
    };

    vec![
        ToolbarButtonBuilder::new("hg_tb_prev", "上集", ACT_PREV_EPISODE)
            .icon("prev")
            .tooltip("上一集 (K / PageUp)")
            .build(),
        ToolbarButtonBuilder::new("hg_tb_next", "下集", ACT_NEXT_EPISODE)
            .icon("next")
            .accent(view.now_playing.is_some())
            .tooltip("下一集 (J / PageDown)")
            .build(),
        ToolbarButtonBuilder::new("hg_tb_eps", "选集", ACT_OPEN_EPISODES)
            .icon("layers")
            .active(view.active_tab == NavTab::Episodes)
            .tooltip("打开当前短剧选集抽屉 (E)")
            .build(),
        ToolbarButtonBuilder::new("hg_tb_orient", orient_label, ACT_TOGGLE_ORIENTATION)
            .icon("aspect")
            .active(in_preset)
            .tooltip("在竖屏 9:16 与横屏 16:9 追剧预设间一键切换 (V)")
            .build(),
        ToolbarButtonBuilder::new("hg_tb_speed", speed_text, ACT_CYCLE_SPEED)
            .icon("sliders")
            .active(
                !persisted
                    .settings
                    .speed_index
                    .is_multiple_of(SPEED_STEPS.len()),
            )
            .tooltip("循环切换追剧倍速 1.0× / 1.25× / 1.5× / 2.0× (X)")
            .build(),
        ToolbarButtonBuilder::new(
            "hg_tb_fav",
            if is_fav { "已追剧" } else { "追剧" },
            ACT_TOGGLE_FAVORITE,
        )
        .icon(if is_fav { "star-fill" } else { "star" })
        .active(is_fav)
        .accent(is_fav)
        .tooltip("收藏或取消追剧 (S)")
        .build(),
        ToolbarButtonBuilder::new("hg_tb_exit", "退回默认", ACT_EXIT_PRESET)
            .icon("restore")
            .active(false)
            .tooltip("退出红果预设并恢复 Iris 本地视频播放 (Alt+Shift+Q)")
            .build(),
    ]
}

/// Builds the quick-search modal (`MODAL_SEARCH_ID`).
pub fn build_search_modal(query: &str) -> PluginModal {
    ModalBuilder::new(MODAL_SEARCH_ID, "搜索红果短剧")
        .subtitle("输入剧名、角色或题材关键词，优先通过 Web 主通道搜索并自动兜底 App 接口")
        .width(460.0)
        .max_height(280.0)
        .input(
            "query",
            "搜索关键词",
            sanitize_single_line(query, 128),
            "例如：玫瑰、重生、悬疑、古装…",
        )
        .submit_label("立即搜索")
        .cancel_label("取消")
        .build()
}

/// Builds the settings modal (`MODAL_SETTINGS_ID`).
pub fn build_settings_modal(persisted: &PluginPersistedState) -> PluginModal {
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
            label: format!("{} 追剧倍速", format_speed_label(s)),
        })
        .collect();

    let device_status = match persisted.device.as_ref().filter(|d| d.is_valid()) {
        Some(dev) => {
            let tail: String = dev
                .device_id
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            format!("已注册匿名设备（尾号 {tail}）")
        }
        None => "尚未注册（首次播放剧集时自动匿名注册）".to_string(),
    };

    ModalBuilder::new(MODAL_SETTINGS_ID, "红果短剧设置")
        .subtitle("配置清晰度偏好、追剧倍速、顶部弹幕、默认方向预设与匿名设备会话")
        .width(520.0)
        .max_height(640.0)
        .select(
            "quality",
            Some("画质偏好（自动跳过不兼容的 bytevc2 编码）".to_string()),
            persisted.settings.quality.as_str(),
            quality_options,
            None,
        )
        .select(
            "speed_index",
            Some("默认追剧倍速".to_string()),
            speed_idx.to_string(),
            speed_options,
            None,
        )
        .toggle(
            "danmaku_enabled",
            "开启顶部非遮挡定时弹幕",
            persisted.settings.danmaku_enabled,
            None,
        )
        .toggle(
            "default_portrait",
            "默认优先使用竖屏 9:16 刷剧预设",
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
        .label(
            "快捷键提示：内置 PageUp/PageDown 切集、Space 暂停、←/→ 快进 5s、Tab 侧栏、T 置顶；\n可在 Iris「设置 → 快捷键」为红果命令绑定 J/K/N/V/I/E///X/S/D 与 Alt+Shift+Q。",
            true,
            false,
        )
        .submit_label("保存设置")
        .cancel_label("取消")
        .build()
}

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
// Internal sidebar section builders
// ---------------------------------------------------------------------------

fn build_preset_strip_section(view: &UiViewState) -> SectionBuilder {
    let active = view.active_preset.as_deref().and_then(normalize_preset_id);
    let in_preset = active.is_some();

    let buttons = vec![
        ButtonSpec {
            label: "竖屏 9:16".to_string(),
            action_id: ACT_PRESET_PORTRAIT.to_string(),
            icon: Some("video".to_string()),
            accent: active == Some(PRESET_PORTRAIT),
            color: None,
            disabled: false,
            tooltip: Some("激活无边框竖屏 9:16 刷剧工作区".to_string()),
        },
        ButtonSpec {
            label: "横屏 16:9".to_string(),
            action_id: ACT_PRESET_LANDSCAPE.to_string(),
            icon: Some("filmstrip".to_string()),
            accent: active == Some(PRESET_LANDSCAPE),
            color: None,
            disabled: false,
            tooltip: Some("激活无边框横屏 16:9 看剧工作区".to_string()),
        },
        ButtonSpec {
            label: "沉浸置顶".to_string(),
            action_id: ACT_PRESET_IMMERSE.to_string(),
            icon: Some("pin".to_string()),
            accent: active == Some(PRESET_IMMERSE),
            color: None,
            disabled: false,
            tooltip: Some("收起侧栏并置顶，保持连续视频比例锁 (I)".to_string()),
        },
        ButtonSpec {
            label: "退回默认".to_string(),
            action_id: ACT_EXIT_PRESET.to_string(),
            icon: Some("restore".to_string()),
            accent: false,
            color: if in_preset {
                Some(Color::Hex(CORAL_HIGHLIGHT_HEX.to_string()))
            } else {
                Some(Color::Muted)
            },
            disabled: !in_preset,
            tooltip: Some("退出红果预设并恢复 Iris 本地视频播放 (Alt+Shift+Q)".to_string()),
        },
    ];

    let hint = if let Some(pid) = active {
        format!(
            "已启用「{}」· 返回本地播放请点「退回默认」",
            preset_short_label(pid).unwrap_or(pid)
        )
    } else {
        "未启用专用预设 · 点击上方模式进入无边框追剧布局".to_string()
    };

    SectionBuilder::new("追剧工作区")
        .button_group(buttons)
        .label(hint, true, false)
}

fn build_now_playing_section(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    np: &NowPlayingState,
) -> SectionBuilder {
    let active_preset = view.active_preset.as_deref().and_then(normalize_preset_id);
    let is_fav = persisted.is_favorite(&np.series_id);
    let speed = persisted.settings.playback_speed();
    let speed_str = format_speed_label(speed);

    let mut chips = Vec::with_capacity(4);
    let ep_badge = if np.episode_count > 0 {
        format!("第 {} / {} 集", np.episode_index.max(1), np.episode_count)
    } else {
        format!("第 {} 集", np.episode_index.max(1))
    };
    chips.push(Widget::Badge {
        text: ep_badge,
        color: Some(Color::White),
        bg: Some(Color::Accent),
        icon: None,
        action_id: Some(ACT_OPEN_EPISODES.to_string()),
    });
    chips.push(Widget::Badge {
        text: if np.vertical {
            "竖屏 9:16".to_string()
        } else {
            "横屏 16:9".to_string()
        },
        color: Some(Color::White),
        bg: Some(Color::Dark),
        icon: None,
        action_id: None,
    });
    if !np.definition.is_empty() || !np.codec.is_empty() {
        let tech = match (np.definition.trim(), np.codec.trim()) {
            ("", c) => sanitize_single_line(c, 32),
            (d, "") => sanitize_single_line(d, 32),
            (d, c) => sanitize_single_line(&format!("{d} · {c}"), 40),
        };
        if !tech.is_empty() {
            chips.push(Widget::Badge {
                text: tech,
                color: Some(Color::Muted),
                bg: Some(Color::Dark),
                icon: None,
                action_id: None,
            });
        }
    }
    if np.paused {
        chips.push(Widget::Badge {
            text: "已暂停".to_string(),
            color: Some(Color::Muted),
            bg: Some(Color::Dark),
            icon: None,
            action_id: None,
        });
    }

    let mut card_children = vec![Widget::Row {
        children: chips,
        gap: Some(6.0),
        wrap: true,
    }];

    // Smart orientation mismatch CTA
    if let Some(mismatch_cta) = build_orientation_mismatch_cta(active_preset, np.vertical) {
        card_children.push(mismatch_cta);
    }

    // Row 1: episode & drama navigation
    let at_first = np.episode_index <= 1;
    let at_last = np.episode_count > 0 && np.episode_index >= np.episode_count;
    card_children.push(Widget::ButtonGroup {
        buttons: vec![
            ButtonSpec {
                label: "上集".to_string(),
                action_id: ACT_PREV_EPISODE.to_string(),
                icon: Some("prev".to_string()),
                accent: false,
                color: None,
                disabled: at_first,
                tooltip: Some("上一集 (K / PageUp)".to_string()),
            },
            ButtonSpec {
                label: "下集".to_string(),
                action_id: ACT_NEXT_EPISODE.to_string(),
                icon: Some("next".to_string()),
                accent: !at_last,
                color: None,
                disabled: at_last,
                tooltip: Some("下一集 (J / PageDown)".to_string()),
            },
            ButtonSpec {
                label: "换剧".to_string(),
                action_id: ACT_NEXT_DRAMA.to_string(),
                icon: Some("refresh".to_string()),
                accent: false,
                color: None,
                disabled: false,
                tooltip: Some("切换到片单中的下一部短剧 (N)".to_string()),
            },
        ],
    });

    // Row 2: speed, favorite, danmaku
    let dm_label = if persisted.settings.danmaku_enabled {
        if view.danmaku_count > 0 {
            format!("弹幕({})", view.danmaku_count)
        } else {
            "弹幕开".to_string()
        }
    } else {
        "弹幕关".to_string()
    };
    card_children.push(Widget::ButtonGroup {
        buttons: vec![
            ButtonSpec {
                label: format!("倍速 {speed_str}"),
                action_id: ACT_CYCLE_SPEED.to_string(),
                icon: Some("sliders".to_string()),
                accent: !persisted
                    .settings
                    .speed_index
                    .is_multiple_of(SPEED_STEPS.len()),
                color: None,
                disabled: false,
                tooltip: Some("循环切换倍速 (X)".to_string()),
            },
            ButtonSpec {
                label: if is_fav { "已追剧" } else { "追剧" }.to_string(),
                action_id: ACT_TOGGLE_FAVORITE.to_string(),
                icon: Some(if is_fav { "star-fill" } else { "star" }.to_string()),
                accent: is_fav,
                color: None,
                disabled: false,
                tooltip: Some("加入或移出我的追剧 (S)".to_string()),
            },
            ButtonSpec {
                label: dm_label,
                action_id: ACT_TOGGLE_DANMAKU.to_string(),
                icon: Some("subtitles".to_string()),
                accent: persisted.settings.danmaku_enabled,
                color: None,
                disabled: false,
                tooltip: Some("开关顶部定时弹幕 (D)".to_string()),
            },
        ],
    });

    let title = sanitize_single_line(&np.drama_title, 120);
    SectionBuilder::new("正在播放").card(
        Some(if title.is_empty() {
            "红果短剧".to_string()
        } else {
            title
        }),
        card_children,
        true,
    )
}

fn build_orientation_mismatch_cta(
    active_preset: Option<&str>,
    is_vertical: bool,
) -> Option<Widget> {
    match (active_preset, is_vertical) {
        (Some(PRESET_PORTRAIT | PRESET_IMMERSE), false) => Some(Widget::Button {
            label: "当前为横屏剧 · 一键切横屏 16:9".to_string(),
            action_id: ACT_PRESET_LANDSCAPE.to_string(),
            icon: Some("filmstrip".to_string()),
            accent: true,
            color: Some(Color::Hex(CORAL_HIGHLIGHT_HEX.to_string())),
            disabled: false,
            tooltip: Some("切换到横屏 16:9 预设以获得最佳观感".to_string()),
        }),
        (Some(PRESET_LANDSCAPE), true) => Some(Widget::Button {
            label: "当前为竖屏剧 · 一键切竖屏 9:16".to_string(),
            action_id: ACT_PRESET_PORTRAIT.to_string(),
            icon: Some("video".to_string()),
            accent: true,
            color: Some(Color::Hex(CORAL_HIGHLIGHT_HEX.to_string())),
            disabled: false,
            tooltip: Some("切换到竖屏 9:16 预设以匹配手机短剧画幅".to_string()),
        }),
        _ => None,
    }
}

fn build_navigation_section(view: &UiViewState) -> SectionBuilder {
    let tab_btn = |tab: NavTab| ButtonSpec {
        label: tab.label().to_string(),
        action_id: tab.action_id().to_string(),
        icon: None,
        accent: view.active_tab == tab,
        color: None,
        disabled: false,
        tooltip: None,
    };

    let mut sec = SectionBuilder::new("红果剧库")
        .button_group(vec![
            tab_btn(NavTab::Recommend),
            tab_btn(NavTab::Rank),
            tab_btn(NavTab::Category),
        ])
        .button_group(vec![
            tab_btn(NavTab::Search),
            tab_btn(NavTab::Episodes),
            tab_btn(NavTab::Library),
        ]);

    if let Some(loading) = view.loading_label.as_deref() {
        let cleaned = sanitize_single_line(loading, 120);
        if !cleaned.is_empty() {
            sec = sec.badge(format!("加载中 · {cleaned}"), Some(Color::Accent), None);
        }
    }

    if let Some(err) = view.error_banner.as_deref() {
        let cleaned = sanitize_multiline(err, 256);
        if !cleaned.is_empty() {
            sec = sec
                .widget(Widget::Label {
                    text: format!("提示：{cleaned}"),
                    muted: false,
                    mono: false,
                    color: Some(Color::Hex(CORAL_HIGHLIGHT_HEX.to_string())),
                    size: None,
                    bold: false,
                })
                .button("重新加载", ACT_REFRESH, Some("refresh".to_string()), false);
        }
    }

    sec
}

fn build_recommend_section(view: &UiViewState, used_ids: &mut BTreeSet<String>) -> SectionBuilder {
    let mut sec = SectionBuilder::new("精选推荐");

    if !view.home_sections.is_empty() {
        let active_idx = view
            .home_section_idx
            .min(view.home_sections.len().saturating_sub(1));
        let buttons: Vec<ButtonSpec> = view
            .home_sections
            .iter()
            .take(6)
            .enumerate()
            .map(|(idx, (name, _))| ButtonSpec {
                label: sanitize_single_line(name, 32),
                action_id: format!("{ACT_PREFIX_HOME_SECTION}{idx}"),
                icon: None,
                accent: idx == active_idx,
                color: None,
                disabled: false,
                tooltip: None,
            })
            .collect();
        sec = sec.button_group(buttons);

        let items = &view.home_sections[active_idx].1;
        if items.is_empty() {
            sec = sec.label("该推荐分区暂无短剧", true, false).button(
                "刷新推荐",
                ACT_REFRESH,
                Some("refresh".to_string()),
                false,
            );
        } else {
            sec = append_drama_list(sec, "rec", items, view, false, used_ids);
        }
    } else {
        sec = sec
            .label("暂无推荐片单，点击刷新拉取红果热门短剧", true, false)
            .button("加载推荐", ACT_REFRESH, Some("refresh".to_string()), true);
    }

    sec
}

fn build_rank_section(view: &UiViewState, used_ids: &mut BTreeSet<String>) -> SectionBuilder {
    let mut sec = SectionBuilder::new(format!("热门榜单 · {}", view.chart.label()));

    let row1: Vec<ButtonSpec> = ChartSlug::ALL[..2]
        .iter()
        .map(|&slug| ButtonSpec {
            label: slug.label().to_string(),
            action_id: format!("{ACT_PREFIX_CHART}{}", slug.as_str()),
            icon: None,
            accent: view.chart == slug,
            color: None,
            disabled: false,
            tooltip: None,
        })
        .collect();
    let row2: Vec<ButtonSpec> = ChartSlug::ALL[2..]
        .iter()
        .map(|&slug| ButtonSpec {
            label: slug.label().to_string(),
            action_id: format!("{ACT_PREFIX_CHART}{}", slug.as_str()),
            icon: None,
            accent: view.chart == slug,
            color: None,
            disabled: false,
            tooltip: None,
        })
        .collect();
    sec = sec.button_group(row1).button_group(row2);

    if view.rank_items.is_empty() {
        sec = sec.label("榜单数据未加载", true, false).button(
            "加载榜单",
            ACT_REFRESH,
            Some("refresh".to_string()),
            true,
        );
    } else {
        sec = append_drama_list(sec, "rk", &view.rank_items, view, true, used_ids);
        if view.rank_cursor.has_more {
            sec = sec.button(
                "加载更多榜单",
                ACT_LOAD_MORE,
                Some("more".to_string()),
                false,
            );
        }
    }

    sec
}

fn build_category_section(view: &UiViewState, used_ids: &mut BTreeSet<String>) -> SectionBuilder {
    let mut sec = SectionBuilder::new(format!("频道分类 · {}", view.category.label()));

    let cat_buttons: Vec<ButtonSpec> = CategorySlug::ALL
        .iter()
        .map(|&slug| ButtonSpec {
            label: slug.label().to_string(),
            action_id: format!("{ACT_PREFIX_CATEGORY}{}", slug.as_str()),
            icon: None,
            accent: view.category == slug,
            color: None,
            disabled: false,
            tooltip: None,
        })
        .collect();
    sec = sec.button_group(cat_buttons);

    if !view.category_themes.is_empty() {
        let mut chips = Vec::with_capacity(MAX_THEME_CHIPS_SHOWN + 1);
        let all_selected = view.selected_theme.is_none();
        chips.push(Widget::Badge {
            text: "全部题材".to_string(),
            color: Some(if all_selected {
                Color::White
            } else {
                Color::Muted
            }),
            bg: Some(if all_selected {
                Color::Accent
            } else {
                Color::Dark
            }),
            icon: None,
            action_id: Some(format!("{ACT_PREFIX_THEME}all")),
        });
        for filter in view.category_themes.iter().take(MAX_THEME_CHIPS_SHOWN) {
            let Some(action_id) = make_prefixed_action(ACT_PREFIX_THEME, &filter.id) else {
                continue;
            };
            let label = sanitize_single_line(&filter.label, 32);
            if label.is_empty() {
                continue;
            }
            let selected = view.selected_theme.as_deref() == Some(filter.id.as_str());
            chips.push(Widget::Badge {
                text: label,
                color: Some(if selected { Color::White } else { Color::Muted }),
                bg: Some(if selected { Color::Accent } else { Color::Dark }),
                icon: None,
                action_id: Some(action_id),
            });
        }
        sec = sec.row(chips, Some(4.0), true);
    }

    if view.category_items.is_empty() {
        sec = sec.label("当前分类暂无片单", true, false).button(
            "刷新分类",
            ACT_REFRESH,
            Some("refresh".to_string()),
            true,
        );
    } else {
        sec = append_drama_list(sec, "cat", &view.category_items, view, false, used_ids);
        if view.category_cursor.has_more {
            sec = sec.button(
                "加载更多短剧",
                ACT_LOAD_MORE,
                Some("more".to_string()),
                false,
            );
        }
    }

    sec
}

fn build_search_section(view: &UiViewState, used_ids: &mut BTreeSet<String>) -> SectionBuilder {
    let mut sec = SectionBuilder::new("搜索短剧");

    let input_id = allocate_unique_id("search_input", used_ids);
    sec = sec
        .input(
            input_id,
            None,
            sanitize_single_line(&view.search_query, 128),
            "输入剧名 / 题材，按 Enter 或点「提交」搜索…",
            Some(ACT_SEARCH_SUBMIT.to_string()),
        )
        .widget(Widget::Button {
            label: "弹窗搜索".to_string(),
            action_id: ACT_SEARCH.to_string(),
            icon: Some("command".to_string()),
            accent: false,
            color: None,
            disabled: false,
            tooltip: Some("打开快捷键搜索窗口 (/)".to_string()),
        });

    if view.search_items.is_empty() {
        let msg = if view.search_query.trim().is_empty() {
            "输入关键词开始搜索，支持剧名、演员和题材"
        } else {
            "未找到相关短剧，可尝试更短的关键词"
        };
        sec = sec.label(msg, true, false);
    } else {
        sec = append_drama_list(sec, "srch", &view.search_items, view, false, used_ids);
        if view.search_cursor.has_more {
            sec = sec.button(
                "加载更多结果",
                ACT_LOAD_MORE,
                Some("more".to_string()),
                false,
            );
        }
    }

    sec
}

fn build_episodes_section(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    used_ids: &mut BTreeSet<String>,
) -> SectionBuilder {
    let Some(drama) = view.selected_drama.as_ref() else {
        return SectionBuilder::new("选集目录")
            .label(
                "尚未打开具体剧集，先在推荐、榜单或搜索中点击任意短剧",
                true,
                false,
            )
            .button(
                "去推荐挑剧",
                NavTab::Recommend.action_id(),
                Some("video".to_string()),
                true,
            );
    };

    let mut sec = SectionBuilder::new(format!("选集 · {}", sanitize_single_line(&drama.title, 64)));

    // Drama summary card (depth 2 max: Card -> Row -> Badge)
    let is_fav = persisted.is_favorite(&drama.series_id);
    let history = persisted.history_for(&drama.series_id);
    let total_eps = drama.total_episodes();

    let mut meta_chips = vec![
        Widget::Badge {
            text: if drama.vertical {
                "竖屏 9:16".to_string()
            } else {
                "横屏 16:9".to_string()
            },
            color: Some(Color::White),
            bg: Some(Color::Accent),
            icon: None,
            action_id: None,
        },
        Widget::Badge {
            text: format!("全 {total_eps} 集"),
            color: Some(Color::White),
            bg: Some(Color::Dark),
            icon: None,
            action_id: None,
        },
    ];
    if let Some(score) = drama.score.as_deref().filter(|s| !s.trim().is_empty()) {
        meta_chips.push(Widget::Badge {
            text: sanitize_single_line(&format!("{score} 分"), 24),
            color: Some(Color::Muted),
            bg: Some(Color::Dark),
            icon: None,
            action_id: None,
        });
    }
    if let Some(heat) = drama.heat_text.as_deref().filter(|s| !s.trim().is_empty()) {
        meta_chips.push(Widget::Badge {
            text: sanitize_single_line(heat, 32),
            color: Some(Color::Muted),
            bg: Some(Color::Dark),
            icon: None,
            action_id: None,
        });
    }

    let mut card_children = vec![Widget::Row {
        children: meta_chips,
        gap: Some(5.0),
        wrap: true,
    }];
    let intro = sanitize_single_line(&drama.intro, 180);
    if !intro.is_empty() {
        card_children.push(Widget::Label {
            text: truncate_chars(&intro, 72),
            muted: true,
            mono: false,
            color: None,
            size: None,
            bold: false,
        });
    }

    let mut header_btns = Vec::with_capacity(3);
    if let Some(play_action) = make_prefixed_action(ACT_PREFIX_PLAY_DRAMA, &drama.series_id) {
        let resume_label = match history {
            Some(h) if h.last_episode_index > 0 => format!("续播第{}集", h.last_episode_index),
            _ => "立即播放".to_string(),
        };
        header_btns.push(ButtonSpec {
            label: resume_label,
            action_id: play_action,
            icon: Some("play".to_string()),
            accent: true,
            color: None,
            disabled: false,
            tooltip: None,
        });
    }
    if let Some(fav_action) = make_prefixed_action(ACT_PREFIX_FAV, &drama.series_id) {
        header_btns.push(ButtonSpec {
            label: if is_fav { "已追剧" } else { "追剧" }.to_string(),
            action_id: fav_action,
            icon: Some(if is_fav { "star-fill" } else { "star" }.to_string()),
            accent: is_fav,
            color: None,
            disabled: false,
            tooltip: None,
        });
    }
    header_btns.push(ButtonSpec {
        label: "刷新".to_string(),
        action_id: ACT_REFRESH.to_string(),
        icon: Some("refresh".to_string()),
        accent: false,
        color: None,
        disabled: false,
        tooltip: None,
    });
    card_children.push(Widget::ButtonGroup {
        buttons: header_btns,
    });

    sec = sec.card(None, card_children, false);

    if drama.episodes.is_empty() {
        return sec.label("剧集列表为空，点击上方「刷新」重试", true, false);
    }

    // 30-episode chunking keeps 655+ episode dramas compact and well under 512 widgets
    let total_chunks = drama.episodes.len().div_ceil(EPISODE_CHUNK_SIZE);
    let active_chunk = view.episode_chunk.min(total_chunks.saturating_sub(1));

    if total_chunks > 1 {
        let chunk_indices =
            visible_chunk_indices(total_chunks, active_chunk, MAX_CHUNK_CHIPS_SHOWN);
        let chunk_chips: Vec<Widget> = chunk_indices
            .into_iter()
            .map(|chunk_idx| {
                let start_pos = chunk_idx * EPISODE_CHUNK_SIZE;
                let end_pos = (start_pos + EPISODE_CHUNK_SIZE).min(drama.episodes.len());
                let first_num = drama
                    .episodes
                    .get(start_pos)
                    .map_or(start_pos + 1, |e| e.index.max(1) as usize);
                let last_num = drama
                    .episodes
                    .get(end_pos.saturating_sub(1))
                    .map_or(end_pos, |e| e.index.max(1) as usize);
                let is_cur = chunk_idx == active_chunk;
                Widget::Badge {
                    text: format!("{first_num}-{last_num}"),
                    color: Some(if is_cur { Color::White } else { Color::Muted }),
                    bg: Some(if is_cur { Color::Accent } else { Color::Dark }),
                    icon: None,
                    action_id: Some(format!("{ACT_PREFIX_EP_CHUNK}{chunk_idx}")),
                }
            })
            .collect();
        sec = sec.row(chunk_chips, Some(4.0), true);
    }

    let start = active_chunk * EPISODE_CHUNK_SIZE;
    let end = (start + EPISODE_CHUNK_SIZE).min(drama.episodes.len());
    let playing_vid = view
        .now_playing
        .as_ref()
        .filter(|np| np.series_id == drama.series_id)
        .map(|np| np.vid.as_str());

    for (rel_idx, ep) in drama.episodes[start..end].iter().enumerate() {
        let ep_num = if ep.index > 0 {
            ep.index
        } else {
            (start + rel_idx + 1) as u32
        };
        let Some(action_id) = make_episode_action(&drama.series_id, &ep.vid) else {
            continue;
        };
        let item_id = allocate_unique_id(
            &format!("ep_{ep_num}_{}", sanitize_id_part(&ep.vid, 24)),
            used_ids,
        );

        let is_playing = playing_vid == Some(ep.vid.as_str());
        let is_watched = history.is_some_and(|h| h.is_episode_watched(ep_num));

        let clean_ep_title = sanitize_single_line(&ep.title, 80);
        let title = if !clean_ep_title.is_empty()
            && clean_ep_title != drama.title.trim()
            && !clean_ep_title.starts_with(&format!("第{ep_num}集"))
        {
            format!("第 {ep_num} 集 · {}", truncate_chars(&clean_ep_title, 26))
        } else {
            format!("第 {ep_num} 集")
        };

        let subtitle = format_episode_subtitle(ep.duration_secs, ep.digg_count, ep.comment_count);
        let (badge, badge_color) = if is_playing {
            (Some("播放中".to_string()), Some(Color::Accent))
        } else if is_watched {
            (Some("已看".to_string()), Some(Color::Muted))
        } else {
            (None, None)
        };

        sec = sec.widget(Widget::ListItem {
            id: item_id,
            title,
            subtitle,
            badge,
            active: is_playing,
            action_id,
            thumbnail: None,
            badge_color,
            secondary_action: None,
        });
    }

    sec
}

fn build_favorites_section(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    used_ids: &mut BTreeSet<String>,
) -> SectionBuilder {
    let total = persisted.favorites.len();
    let heading = if total > MAX_LIBRARY_ITEMS_SHOWN {
        format!("我的追剧 ({total} · 显示前 {MAX_LIBRARY_ITEMS_SHOWN})")
    } else {
        format!("我的追剧 ({total})")
    };
    let mut sec = SectionBuilder::new(heading);

    if persisted.favorites.is_empty() {
        return sec.label("暂无收藏剧集，播放时按 S 或点「追剧」加入列表", true, false);
    }

    let active_sid = active_series_id(view);
    for (idx, fav) in persisted
        .favorites
        .iter()
        .take(MAX_LIBRARY_ITEMS_SHOWN)
        .enumerate()
    {
        let Some(play_action) = make_prefixed_action(ACT_PREFIX_PLAY_DRAMA, &fav.series_id) else {
            continue;
        };
        let secondary =
            make_prefixed_action(ACT_PREFIX_DRAMA, &fav.series_id).map(|act| ButtonSpec {
                label: "选集".to_string(),
                action_id: act,
                icon: None,
                accent: false,
                color: None,
                disabled: false,
                tooltip: Some("查看全部剧集".to_string()),
            });
        let item_id = allocate_unique_id(
            &format!("fav_{idx}_{}", sanitize_id_part(&fav.series_id, 24)),
            used_ids,
        );
        let orient = if fav.vertical { "竖屏" } else { "横屏" };
        let hist_hint = persisted
            .history_for(&fav.series_id)
            .filter(|h| h.last_episode_index > 0)
            .map(|h| format!(" · 看到第{}集", h.last_episode_index))
            .unwrap_or_default();
        let subtitle = Some(format!("{orient}{hist_hint}"));
        let badge = (fav.episode_count > 0).then(|| format!("{}集", fav.episode_count));
        let active = active_sid == Some(fav.series_id.as_str());

        sec = sec.widget(Widget::ListItem {
            id: item_id,
            title: fallback_title(&fav.title, &fav.series_id),
            subtitle,
            badge,
            active,
            action_id: play_action,
            thumbnail: cover_thumbnail(&fav.cover),
            badge_color: active.then_some(Color::Accent),
            secondary_action: secondary,
        });
    }

    sec
}

fn build_history_section(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    used_ids: &mut BTreeSet<String>,
) -> SectionBuilder {
    let total = persisted.history.len();
    let heading = if total > MAX_LIBRARY_ITEMS_SHOWN {
        format!("观看历史 ({total} · 显示前 {MAX_LIBRARY_ITEMS_SHOWN})")
    } else {
        format!("观看历史 ({total})")
    };
    let mut sec = SectionBuilder::new(heading);

    if persisted.history.is_empty() {
        return sec.label(
            "暂无观看记录，点击任意短剧即可自动记录续播进度",
            true,
            false,
        );
    }

    let active_sid = active_series_id(view);
    for (idx, hist) in persisted
        .history
        .iter()
        .take(MAX_LIBRARY_ITEMS_SHOWN)
        .enumerate()
    {
        let Some(play_action) = make_prefixed_action(ACT_PREFIX_PLAY_DRAMA, &hist.series_id) else {
            continue;
        };
        let secondary =
            make_prefixed_action(ACT_PREFIX_DRAMA, &hist.series_id).map(|act| ButtonSpec {
                label: "选集".to_string(),
                action_id: act,
                icon: None,
                accent: false,
                color: None,
                disabled: false,
                tooltip: Some("展开剧集列表".to_string()),
            });
        let item_id = allocate_unique_id(
            &format!("hist_{idx}_{}", sanitize_id_part(&hist.series_id, 24)),
            used_ids,
        );
        let progress = if hist.episode_count > 0 {
            format!(
                "续播第 {} / {} 集 · 已看 {} 集",
                hist.last_episode_index.max(1),
                hist.episode_count,
                hist.watched_indices.len().max(1)
            )
        } else {
            format!("续播第 {} 集", hist.last_episode_index.max(1))
        };
        let active = active_sid == Some(hist.series_id.as_str());

        sec = sec.widget(Widget::ListItem {
            id: item_id,
            title: fallback_title(&hist.title, &hist.series_id),
            subtitle: Some(progress),
            badge: Some(if hist.vertical { "竖屏" } else { "横屏" }.to_string()),
            active,
            action_id: play_action,
            thumbnail: cover_thumbnail(&hist.cover),
            badge_color: active.then_some(Color::Accent),
            secondary_action: secondary,
        });
    }

    sec.button(
        "清空观看历史",
        ACT_CLEAR_HISTORY,
        Some("close".to_string()),
        false,
    )
}

fn build_shortcuts_guide_section() -> SectionBuilder {
    SectionBuilder::new("快捷键 & 刷剧指南")
        .collapsible(true)
        .collapsed(true)
        .label(
            "内置即用快捷键：\n• PageUp / PageDown：上一集 / 下一集\n• Space / 单击画面：暂停 / 继续\n• ← / →：快退 / 快进 5 秒   • [ / ]：调速\n• Tab：开关侧栏   • T：窗口置顶   • Alt+W：贴合比例",
            true,
            false,
        )
        .label(
            "推荐自定义绑定（Iris 设置 → 快捷键 / 右键菜单）：\n• J / K：下一集 / 上一集   • N：换剧\n• V：切换竖屏/横屏   • I：沉浸置顶   • E：选集侧栏\n• /：搜索   • X：倍速   • S：追剧   • D：弹幕\n• Alt+Shift+Q：退回 Iris 默认模式",
            true,
            false,
        )
        .button(
            "红果短剧设置",
            ACT_SETTINGS,
            Some("settings".to_string()),
            false,
        )
}

fn append_drama_list(
    mut sec: SectionBuilder,
    scope: &str,
    items: &[DramaSummary],
    view: &UiViewState,
    show_rank_prefix: bool,
    used_ids: &mut BTreeSet<String>,
) -> SectionBuilder {
    let active_sid = active_series_id(view);
    for (idx, drama) in items.iter().take(MAX_FEED_ITEMS_SHOWN).enumerate() {
        let Some(play_action) = make_prefixed_action(ACT_PREFIX_PLAY_DRAMA, &drama.series_id)
        else {
            continue;
        };
        let secondary =
            make_prefixed_action(ACT_PREFIX_DRAMA, &drama.series_id).map(|act| ButtonSpec {
                label: "选集".to_string(),
                action_id: act,
                icon: None,
                accent: false,
                color: None,
                disabled: false,
                tooltip: Some("查看完整剧集列表".to_string()),
            });
        let item_id = allocate_unique_id(
            &format!("{scope}_{idx}_{}", sanitize_id_part(&drama.series_id, 24)),
            used_ids,
        );
        let raw_title = fallback_title(&drama.title, &drama.series_id);
        let title = if show_rank_prefix {
            format!("#{} {raw_title}", idx + 1)
        } else {
            raw_title
        };
        let subtitle = format_drama_subtitle(drama);
        let badge = (drama.episode_count > 0).then(|| format!("{}集", drama.episode_count));
        let active = active_sid == Some(drama.series_id.as_str());

        sec = sec.widget(Widget::ListItem {
            id: item_id,
            title,
            subtitle,
            badge,
            active,
            action_id: play_action,
            thumbnail: cover_thumbnail(&drama.cover),
            badge_color: active.then_some(Color::Accent),
            secondary_action: secondary,
        });
    }
    sec
}

// ---------------------------------------------------------------------------
// Formatting, ID, URL, and text sanitization helpers
// ---------------------------------------------------------------------------

fn active_series_id(view: &UiViewState) -> Option<&str> {
    view.now_playing
        .as_ref()
        .map(|np| np.series_id.as_str())
        .or_else(|| view.selected_drama.as_ref().map(|d| d.series_id.as_str()))
        .filter(|s| !s.is_empty())
}

fn format_drama_subtitle(drama: &DramaSummary) -> Option<String> {
    let mut parts = Vec::with_capacity(4);
    if let Some(vertical) = drama.vertical {
        parts.push(if vertical { "竖屏" } else { "横屏" }.to_string());
    }
    if let Some(score) = drama.score.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_single_line(&format!("{score}分"), 20));
    }
    if let Some(heat) = drama.heat_text.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_single_line(heat, 28));
    }
    if !drama.tags.is_empty() {
        let joined: Vec<String> = drama
            .tags
            .iter()
            .take(2)
            .map(|t| sanitize_single_line(t, 20))
            .filter(|t| !t.is_empty())
            .collect();
        if !joined.is_empty() {
            parts.push(joined.join("/"));
        }
    }
    if parts.is_empty() {
        let intro = sanitize_single_line(&drama.intro, 96);
        if !intro.is_empty() {
            parts.push(truncate_chars(&intro, 32));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn format_episode_subtitle(duration_secs: f64, diggs: u64, comments: u64) -> Option<String> {
    let mut parts = Vec::with_capacity(3);
    if duration_secs.is_finite() && duration_secs > 0.0 {
        let total = duration_secs.round() as u64;
        parts.push(format!("{:02}:{:02}", total / 60, total % 60));
    }
    if diggs > 0 {
        parts.push(format!("赞 {}", format_compact_count(diggs)));
    }
    if comments > 0 {
        parts.push(format!("评 {}", format_compact_count(comments)));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn format_compact_count(n: u64) -> String {
    if n >= 10_000 {
        format!("{:.1}万", n as f64 / 10_000.0)
    } else {
        n.to_string()
    }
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

fn allocate_unique_id(preferred: &str, used: &mut BTreeSet<String>) -> String {
    let base = sanitize_id_part(preferred, 54);
    let base = if base.is_empty() {
        "item".to_string()
    } else {
        base
    };
    if is_valid_id(&base) && used.insert(base.clone()) {
        return base;
    }
    for n in 1..10_000u32 {
        let candidate = format!("{base}_{n}");
        if is_valid_id(&candidate) && used.insert(candidate.clone()) {
            return candidate;
        }
    }
    let fallback = format!("w_{}", used.len());
    used.insert(fallback.clone());
    fallback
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

fn sanitize_multiline(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        if is_bidi_control(ch) || (ch.is_control() && ch != '\n' && ch != '\t') || ch == '\u{007f}'
        {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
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
    use super::*;
    use crate::state::{
        CategoryFilter, DeviceSession, DramaDetail, EpisodeInfo, FavoriteEntry, FeedCursor,
        HistoryEntry,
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
                Widget::Label { text, .. } => assert_multiline_clean(text),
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
                    for b in buttons {
                        assert_multiline_clean(&b.label);
                        assert!(is_valid_id(&b.action_id), "bad action_id {}", b.action_id);
                        assert_icon_valid(&b.icon);
                    }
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
                    assert!(
                        options.iter().any(|o| o.value == *selected),
                        "select {id} missing selected value {selected}"
                    );
                }
                Widget::ListItem {
                    id,
                    title,
                    subtitle,
                    badge,
                    action_id,
                    thumbnail,
                    secondary_action,
                    ..
                } => {
                    assert!(is_valid_id(id), "bad list_item id {id}");
                    assert!(ids.insert(id.clone()), "duplicate widget id {id}");
                    assert_multiline_clean(title);
                    if let Some(sub) = subtitle {
                        assert_multiline_clean(sub);
                    }
                    if let Some(b) = badge {
                        assert_multiline_clean(b);
                    }
                    assert!(is_valid_id(action_id), "bad action_id {action_id}");
                    if let Some(thumb) = thumbnail {
                        assert!(
                            thumb.url.starts_with("https://") || thumb.url.starts_with("http://")
                        );
                        assert!(thumb.headers.is_empty());
                    }
                    if let Some(sec) = secondary_action {
                        *count += 1;
                        assert!(is_valid_id(&sec.action_id));
                        assert_icon_valid(&sec.icon);
                    }
                }
                Widget::Row { children, .. }
                | Widget::Column { children, .. }
                | Widget::Card { children, .. } => {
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
                Widget::Divider
                | Widget::Progress { .. }
                | Widget::Slider { .. }
                | Widget::PixelGrid { .. }
                | Widget::Link { .. }
                | Widget::Image { .. } => {}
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
        assert!(count <= 512, "sidebar widget count {count} > 512");
        assert!(max_depth <= 4, "sidebar nesting depth {max_depth} > 4");
        (panel.sections.len(), count, max_depth)
    }

    fn sample_drama(idx: u64, vertical: bool) -> DramaSummary {
        DramaSummary {
            series_id: format!("771168606768175{:04}", idx),
            title: format!("热门测试短剧 {idx}\u{202E}\n含控制字符"),
            cover: "https://p3-novel.byteimg.com/novel-pic/sample~tplv-shrink:640:0.image".into(),
            intro: "精彩短剧简介内容".into(),
            episode_count: 88,
            score: Some("8.9".into()),
            heat_text: Some("3569万热播".into()),
            tags: vec!["都市".into(), "悬疑".into()],
            vertical: Some(vertical),
            content_type: Some(1),
            first_vid: Some(format!("771168607594874{:04}", idx)),
        }
    }

    #[test]
    fn sidebar_stays_within_host_limits_for_655_episode_drama_and_all_tabs() {
        let mut persisted = PluginPersistedState {
            device: Some(DeviceSession {
                device_id: "3427596767620026".into(),
                install_id: "3427596767624122".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        for i in 0..80u64 {
            persisted.favorites.push(FavoriteEntry {
                series_id: format!("771050361865845{:04}", i),
                title: format!("追剧收藏 {i}"),
                cover: "https://p3-novel.byteimg.com/novel-pic/fav~tplv-shrink:640:0.image".into(),
                vertical: i % 2 == 0,
                episode_count: 78,
                added_at_ms: i * 100,
            });
            persisted.history.push(HistoryEntry {
                series_id: format!("771050361865845{:04}", i),
                title: format!("观看历史 {i}"),
                cover: "https://p3-novel.byteimg.com/novel-pic/hist~tplv-shrink:640:0.image".into(),
                vertical: i % 2 == 0,
                episode_count: 78,
                last_vid: format!("771050545804529{:04}", i),
                last_episode_index: 12,
                watched_indices: vec![1, 2, 12],
                updated_at_ms: i * 100,
            });
        }

        let episodes: Vec<EpisodeInfo> = (1..=655u32)
            .map(|n| EpisodeInfo {
                vid: format!("771168607594874{:04}", n),
                index: n,
                title: format!("第{n}集 剧情反转"),
                cover: String::new(),
                duration_secs: 125.0,
                vertical: false,
                comment_count: 1500,
                digg_count: 28000,
            })
            .collect();

        let feed: Vec<DramaSummary> = (0..60).map(|i| sample_drama(i, i % 2 == 0)).collect();
        let themes: Vec<CategoryFilter> = (0..24)
            .map(|i| CategoryFilter {
                id: format!("cate_{}", 5000 + i),
                label: format!("题材{i}"),
            })
            .collect();

        let mut view = UiViewState {
            active_preset: Some(PRESET_PORTRAIT.into()),
            active_tab: NavTab::Episodes,
            home_section_idx: 0,
            home_sections: vec![
                ("热播短剧".into(), feed.clone()),
                ("热播真人剧".into(), feed.clone()),
                ("热播漫剧".into(), feed.clone()),
                ("热播AI剧".into(), feed.clone()),
            ],
            chart: ChartSlug::HotDrama,
            rank_items: feed.clone(),
            rank_cursor: FeedCursor {
                has_more: true,
                ..Default::default()
            },
            category: CategorySlug::RealDrama,
            category_themes: themes,
            selected_theme: Some("cate_5000".into()),
            category_items: feed.clone(),
            category_cursor: FeedCursor {
                has_more: true,
                ..Default::default()
            },
            search_query: "玫瑰".into(),
            search_items: feed,
            search_cursor: FeedCursor {
                has_more: true,
                ..Default::default()
            },
            selected_drama: Some(DramaDetail {
                series_id: "7711686067681758270".into(),
                title: "玄幻655集长漫剧".into(),
                cover: "https://p3-novel.byteimg.com/novel-pic/long~tplv-shrink:640:0.image".into(),
                intro: "超长剧集测试".into(),
                episode_count: 655,
                vertical: false,
                score: Some("8.1".into()),
                heat_text: Some("3569万热播".into()),
                tags: vec!["玄幻".into()],
                episodes,
            }),
            episode_chunk: 10,
            now_playing: Some(NowPlayingState {
                series_id: "7711686067681758270".into(),
                drama_title: "玄幻655集长漫剧".into(),
                vid: "7711686075948740310".into(),
                episode_index: 310,
                episode_count: 655,
                vertical: false, // landscape playing inside portrait preset -> triggers CTA!
                width: 1882,
                height: 1080,
                definition: "1080p".into(),
                codec: "HEVC".into(),
                duration_secs: 125.0,
                paused: false,
            }),
            loading_label: Some("拉取剧集列表".into()),
            error_banner: None,
            danmaku_count: 142,
        };

        for tab in NavTab::ALL {
            view.active_tab = tab;
            let panel = build_sidebar(&persisted, &view);
            let (secs, widgets, depth) = audit_sidebar(&panel);
            assert!(
                (4..=10).contains(&secs),
                "tab {tab:?}: unexpected sections {secs}"
            );
            assert!(
                widgets < 220,
                "tab {tab:?}: expected compact widget count (<220), got {widgets}"
            );
            assert!(depth <= 2, "tab {tab:?}: expected depth <= 2, got {depth}");
        }

        // Verify search tab uses Input submit + modal search without duplicate dead Search button.
        view.active_tab = NavTab::Search;
        let search_panel = build_sidebar(&persisted, &view);
        let search_sec = search_panel
            .sections
            .iter()
            .find(|s| s.heading == "搜索短剧")
            .expect("search section must exist");
        assert!(search_sec.widgets.iter().any(|w| matches!(
            w,
            Widget::Input {
                action_id: Some(act),
                ..
            } if act == ACT_SEARCH_SUBMIT
        )));
        assert!(search_sec.widgets.iter().any(|w| matches!(
            w,
            Widget::Button { action_id, .. } if action_id == ACT_SEARCH
        )));
        assert!(!search_sec.widgets.iter().any(|w| matches!(
            w,
            Widget::Button { action_id, .. } if action_id == ACT_SEARCH_SUBMIT
        )));
        assert!(!search_sec.widgets.iter().any(|w| matches!(
            w,
            Widget::ButtonGroup { buttons } if buttons.iter().any(|b| b.action_id == ACT_SEARCH_SUBMIT)
        )));

        // Verify drama list items keep concise badges and compact secondary buttons so titles
        // remain readable alongside thumbnails at 280–320px sidebar width.
        view.active_tab = NavTab::Recommend;
        let rec_panel = build_sidebar(&persisted, &view);
        let rec_sec = rec_panel
            .sections
            .iter()
            .find(|s| s.heading == "精选推荐")
            .expect("recommend section must exist");
        let list_items: Vec<_> = rec_sec
            .widgets
            .iter()
            .filter_map(|w| match w {
                Widget::ListItem {
                    badge,
                    secondary_action,
                    ..
                } => Some((badge, secondary_action)),
                _ => None,
            })
            .collect();
        assert!(!list_items.is_empty());
        for (badge, sec) in list_items {
            assert_eq!(badge.as_deref(), Some("88集"));
            let sec = sec.as_ref().expect("drama row keeps secondary action");
            assert_eq!(sec.label, "选集");
            assert!(
                sec.icon.is_none(),
                "compact secondary action omits icon so drama title gets maximum width"
            );
        }

        // Verify orientation mismatch CTA appears when playing landscape in portrait preset.
        view.active_tab = NavTab::Episodes;
        let panel = build_sidebar(&persisted, &view);
        let serialized = serde_json::to_string(&panel).unwrap();
        assert!(serialized.contains("一键切横屏 16:9"));
        assert!(serialized.contains("退回默认"));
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
    }

    #[test]
    fn statuses_toolbar_and_modals_pass_host_validation() {
        let mut persisted = PluginPersistedState::default();
        persisted.settings.speed_index = 2; // 1.5x
        let view = UiViewState {
            active_preset: Some(PRESET_PORTRAIT.into()),
            now_playing: Some(NowPlayingState {
                series_id: "7710503618658454553".into(),
                drama_title: "初见玫瑰".into(),
                vid: "7710505458045291545".into(),
                episode_index: 6,
                episode_count: 78,
                vertical: true,
                width: 1080,
                height: 1920,
                definition: "1080p".into(),
                codec: "HEVC".into(),
                duration_secs: 123.0,
                paused: false,
            }),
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

        let toolbar = build_toolbar(&persisted, &view);
        assert_eq!(toolbar.len(), 7);
        let mut tb_ids = BTreeSet::new();
        for btn in &toolbar {
            assert!(is_valid_id(&btn.id));
            assert!(tb_ids.insert(&btn.id));
            assert!(is_valid_id(&btn.action_id));
            assert_single_line_clean(&btn.label);
            assert_icon_valid(&btn.icon);
        }

        let search_modal = build_search_modal("玫瑰\n测试");
        assert!(is_valid_id(&search_modal.id));
        assert!(search_modal.width.unwrap() >= 320.0 && search_modal.width.unwrap() <= 920.0);
        assert!(
            search_modal.max_height.unwrap() >= 240.0 && search_modal.max_height.unwrap() <= 820.0
        );
        let mut ids = BTreeSet::new();
        let mut count = 0;
        let mut max_depth = 0;
        audit_widgets(
            &search_modal.widgets,
            0,
            &mut ids,
            &mut count,
            &mut max_depth,
        );

        let settings_modal = build_settings_modal(&persisted);
        assert!(is_valid_id(&settings_modal.id));
        assert!(
            !settings_modal
                .widgets
                .iter()
                .any(|w| matches!(w, Widget::Toggle { id, .. } if id == "auto_next")),
            "unwired auto_next toggle must not be rendered in settings modal"
        );
        let mut ids2 = BTreeSet::new();
        let mut count2 = 0;
        let mut max_depth2 = 0;
        audit_widgets(
            &settings_modal.widgets,
            0,
            &mut ids2,
            &mut count2,
            &mut max_depth2,
        );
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
