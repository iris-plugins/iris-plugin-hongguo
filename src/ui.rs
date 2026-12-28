//! Pure declarative UI builders for the Hongguo short-drama plugin (Iris `v0.0.24` widgets).
//!
//! - Sidebar panel: the plugin's settings page (account and sync status, playback settings,
//!   window layouts). Iris itself lists dramas (the five source tabs) and episodes (playlist).
//! - Login modal: the QR code as a `PixelGrid`, polled by a modal timer.
//! - Settings modal: account, quality, speed, danmaku and layout defaults.
//!
//! Every builder stays inside host validation limits (container depth <= 4, <= 512 widgets,
//! valid ids, built-in icon names) and sanitizes upstream text against control / bidi characters.

use iris_plugin_sdk::{
    api::{
        ButtonSpec, Color, PluginModal, SelectOption, SidebarPanel, StatusBadge, ToolbarButton,
        Widget,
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
        ACT_CYCLE_SPEED, ACT_EXIT_PRESET, ACT_LIBRARY, ACT_LOGIN, ACT_LOGIN_CANCEL, ACT_LOGIN_POLL,
        ACT_LOGIN_REFRESH, ACT_LOGOUT, ACT_NEXT_EPISODE, ACT_OPEN_EPISODES,
        ACT_PREFIX_SWITCH_SEASON, ACT_PRESET_IMMERSE, ACT_PRESET_LANDSCAPE, ACT_PRESET_PORTRAIT,
        ACT_PREV_EPISODE, ACT_RESET_DEVICE, ACT_SEARCH_SEASONS, ACT_SETTINGS, ACT_SYNC_NOW,
        ACT_TOGGLE_DANMAKU, ACT_TOGGLE_DRAWER, ACT_TOGGLE_FAVORITE, ACT_TOGGLE_ORIENTATION,
        MODAL_LOGIN_ID, MODAL_SETTINGS_ID, PRESET_IMMERSE, PRESET_LANDSCAPE, PRESET_PORTRAIT,
        SPEED_STEPS, format_speed_label, normalize_preset_id, preset_short_label,
    },
    state::{
        AccountProfile, DanmakuItem, DramaDetail, LoginStage, LoginView, PluginPersistedState,
        QualityPref, UiViewState, format_season_badge,
    },
};

/// Episodes per page in every episode grid (keeps 600+ episode dramas compact).
pub const EPISODE_CHUNK_SIZE: usize = 30;

/// Most posters rendered in one sidebar grid (Discover / Mine favorites).
pub const MAX_SIDEBAR_GRID_POSTERS: usize = 60;

/// Most watch-history list rows rendered on the Mine history tab.
pub const MAX_SIDEBAR_HISTORY_ROWS: usize = 30;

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

const LOGIN_MODAL_WIDTH: f32 = 400.0;
const LOGIN_MODAL_MAX_HEIGHT: f32 = 680.0;
const SETTINGS_MODAL_WIDTH: f32 = 520.0;
const SETTINGS_MODAL_MAX_HEIGHT: f32 = 720.0;

const SHORTCUT_HINT: &str = "在 Iris「设置 → 快捷键」里可以给红果命令（片库、切集、收藏、横竖屏、沉浸、倍速、弹幕等）绑定按键，命令面板会显示每条命令的建议按键。暂停、快进等播放按键沿用 Iris 自己的快捷键方案。";

// ---------------------------------------------------------------------------
// Sidebar
// ---------------------------------------------------------------------------

/// Builds the Hongguo panel. Iris lists the dramas itself (Browse tabs 推荐 / 榜单 / 分类 / 收藏 /
/// 历史, episodes in the playlist), so the panel is the plugin's settings page: the account with
/// its sync status, the current playback settings and the window layouts.
pub fn build_sidebar(
    persisted: &PluginPersistedState,
    view: &UiViewState,
    _playing: Option<&DramaDetail>,
) -> SidebarPanel {
    let mut builder = SidebarBuilder::new("红果短剧")
        .section(account_section(persisted, view))
        .section(playback_settings_section(persisted))
        .section(layout_section(view));
    if let Some(seasons) = seasons_section(view) {
        builder = builder.section(seasons);
    }
    builder.build()
}

/// Optional linked-seasons section shown only while a multi-season drama is active.
fn seasons_section(view: &UiViewState) -> Option<SectionBuilder> {
    let np = view.now_playing.as_ref()?;
    let has_multiple = view.current_seasons.len() > 1;
    let has_ended_next = view.season_ended_next.is_some();
    if !has_multiple && !has_ended_next && !np.is_multi_season {
        return None;
    }
    let mut section = SectionBuilder::new("分季切换");
    if let Some(next) = view.season_ended_next.as_ref() {
        let label = format_season_badge(Some(next.season_index))
            .map(|b| format!("本季已完结 · 继续看{b}"))
            .unwrap_or_else(|| "本季已完结 · 看下一季".to_string());
        section = section.button_group(vec![tip(
            pill(
                label,
                format!("{ACT_PREFIX_SWITCH_SEASON}{}", next.series_id),
                true,
            ),
            sanitize_single_line(&next.title, 120),
        )]);
    }
    if has_multiple {
        let pills: Vec<ButtonSpec> = view
            .current_seasons
            .iter()
            .take(12)
            .map(|s| {
                let active = s.series_id == np.series_id;
                let text = format_season_badge(Some(s.season_index))
                    .unwrap_or_else(|| sanitize_single_line(&s.title, 20));
                tip(
                    pill(
                        text,
                        format!("{ACT_PREFIX_SWITCH_SEASON}{}", s.series_id),
                        active,
                    ),
                    sanitize_single_line(&s.title, 120),
                )
            })
            .collect();
        section = section.button_group(pills);
    } else if view.season_discovery_loading {
        section = section.label("正在关联同系列分季…", true, false);
    } else {
        section = section.button_group(vec![tip(
            pill("搜索同系列其他季", ACT_SEARCH_SEASONS, false),
            "按剧名搜索同系列关联分季",
        )]);
    }
    Some(section)
}

/// Current quality, speed, danmaku and default layout; edited in the settings dialog.
fn playback_settings_section(persisted: &PluginPersistedState) -> SectionBuilder {
    let settings = &persisted.settings;
    let speed = SPEED_STEPS[settings.speed_index % SPEED_STEPS.len()];
    SectionBuilder::new("播放")
        .stat("画质", settings.quality.label(), false)
        .stat("倍速", format!("{} 倍速", format_speed_label(speed)), false)
        .stat(
            "弹幕",
            if settings.danmaku_enabled {
                "开"
            } else {
                "关"
            },
            false,
        )
        .stat(
            "默认布局",
            if settings.default_portrait {
                "竖屏 9:16"
            } else {
                "横屏 16:9"
            },
            false,
        )
        .button_group(vec![tip(
            pill("更改设置", ACT_SETTINGS, false),
            "画质、倍速、弹幕、默认布局和自动同步",
        )])
}

// --- 在看 -------------------------------------------------------------------

/// Window layouts.
fn layout_section(view: &UiViewState) -> SectionBuilder {
    let active = view.active_preset.as_deref().and_then(normalize_preset_id);
    let mut pills = vec![
        tip(
            pill(
                "竖屏 9:16",
                ACT_PRESET_PORTRAIT,
                active == Some(PRESET_PORTRAIT),
            ),
            "竖屏刷剧布局，右侧是红果侧栏",
        ),
        tip(
            pill(
                "横屏 16:9",
                ACT_PRESET_LANDSCAPE,
                active == Some(PRESET_LANDSCAPE),
            ),
            "横屏追剧布局，右侧是红果侧栏",
        ),
        tip(
            pill(
                "沉浸置顶",
                ACT_PRESET_IMMERSE,
                active == Some(PRESET_IMMERSE),
            ),
            "收起侧栏的竖屏小窗，窗口置顶",
        ),
    ];
    if active.is_some() {
        pills.push(tip(
            pill("退出刷剧模式", ACT_EXIT_PRESET, false),
            "恢复 Iris 默认布局",
        ));
    }
    SectionBuilder::new("画面布局").button_group(pills)
}

// --- 发现 -------------------------------------------------------------------

// --- 我的 -------------------------------------------------------------------

fn account_section(persisted: &PluginPersistedState, view: &UiViewState) -> SectionBuilder {
    let section = SectionBuilder::new("红果账号");
    let Some(account) = persisted.account.as_ref() else {
        return section
            .label(
                "登录后，观看进度、收藏和观看记录都和手机上的红果短剧互通。",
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
        visible_when: None,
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
                "把本机收藏、观看记录和进度与红果账号合并",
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
    ("进度、收藏和观看记录已同步".to_string(), false)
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

/// The host projects marked buttons into the active stream’s portrait window in this order.
pub fn build_toolbar(persisted: &PluginPersistedState, view: &UiViewState) -> Vec<ToolbarButton> {
    let is_fav = view
        .now_playing
        .as_ref()
        .is_some_and(|np| persisted.is_favorite(&np.series_id));
    let speed = persisted.settings.playback_speed();
    let changed_speed = (speed - 1.0).abs() > 0.01;
    let speed_label = if changed_speed {
        format_speed_label(speed)
    } else {
        "倍速".to_owned()
    };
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
            .portrait_rail(true)
            .tooltip("查看本剧全部剧集")
            .build(),
        ToolbarButtonBuilder::new(
            "hg_tb_fav",
            if is_fav { "已收藏" } else { "收藏" },
            ACT_TOGGLE_FAVORITE,
        )
        .icon(if is_fav { "star-fill" } else { "star" })
        .portrait_rail(true)
        .active(is_fav)
        .accent(is_fav)
        .tooltip(if is_fav {
            "取消收藏"
        } else {
            "收藏这部剧"
        })
        .build(),
        ToolbarButtonBuilder::new("hg_tb_danmaku", "弹幕", ACT_TOGGLE_DANMAKU)
            .icon("subtitles")
            .portrait_rail(true)
            .active(persisted.settings.danmaku_enabled)
            .tooltip(if persisted.settings.danmaku_enabled {
                "关闭弹幕"
            } else {
                "开启弹幕"
            })
            .build(),
        ToolbarButtonBuilder::new("hg_tb_speed", speed_label, ACT_CYCLE_SPEED)
            .icon("sliders")
            .portrait_rail(true)
            .active(changed_speed)
            .tooltip(format!("切换倍速 · {}", format_speed_label(speed)))
            .build(),
    ]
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
            visible_when: None,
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
        .toggle(
            "auto_next_season",
            "多季短剧播完本季后自动续播下一季",
            persisted.settings.auto_next_season,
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
        visible_when: None,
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
        visible_when: None,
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

    use iris_plugin_sdk::api::{SidebarSection, is_valid_id};

    use super::*;
    use crate::state::{DeviceSession, EpisodeInfo, FavoriteEntry};
    use crate::{
        presets::{ACT_PREFIX_PLAY_DRAMA, ACT_PREFIX_PLAY_EP},
        state::{HistoryEntry, NowPlayingState},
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
                    assert!(is_valid_id(id), "bad list item id {id}");
                    assert!(ids.insert(id.clone()), "duplicate widget id {id}");
                    assert_multiline_clean(title);
                    if let Some(sub) = subtitle {
                        assert_multiline_clean(sub);
                    }
                    if let Some(b) = badge {
                        assert_multiline_clean(b);
                    }
                    assert!(
                        is_valid_id(action_id),
                        "bad list item action_id {action_id}"
                    );
                    if let Some(remote) = thumbnail {
                        assert!(remote.url.starts_with("https://"), "{}", remote.url);
                        assert!(remote.headers.is_empty());
                    }
                    if let Some(sec) = secondary_action {
                        *count += 1;
                        assert!(*count <= 512, "widget count {} > 512", *count);
                        assert_button_spec(sec);
                    }
                }
                Widget::Row { children, gap, .. } | Widget::Column { children, gap, .. } => {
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
                | Widget::RichText { .. }
                | Widget::Collection { .. }
                | Widget::TextArea { .. }
                | Widget::Document { .. }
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
                Widget::ListItem {
                    action_id,
                    secondary_action,
                    ..
                } => {
                    out.push(action_id.clone());
                    if let Some(sec) = secondary_action {
                        out.push(sec.action_id.clone());
                    }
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
            ..Default::default()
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
            ..NowPlayingState::default()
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
                ..Default::default()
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
                last_position_ms: 0,
                ..Default::default()
            });
        }
        persisted
    }

    #[test]
    fn sidebar_is_a_settings_page_without_drama_lists() {
        let detail = sample_detail("7710503618658450000", 96, true);
        let mut view = UiViewState {
            active_preset: Some(PRESET_PORTRAIT.into()),
            now_playing: Some(now_playing_for(&detail, 12, true)),
            ..Default::default()
        };
        view.cloud.ready = true;

        for logged_in in [false, true] {
            let persisted = rich_persisted(logged_in);
            let panel = build_sidebar(&persisted, &view, Some(&detail));
            let (sections, widgets, depth) = audit_sidebar(&panel);
            assert_eq!(sections, 3);
            assert!(widgets <= 64 && depth <= 4);

            // Account, playback settings and layouts only: Iris lists dramas and episodes.
            assert!(has_section(&panel, "红果账号"));
            assert!(has_section(&panel, "播放"));
            assert!(has_section(&panel, "画面布局"));
            let all: Vec<Widget> = panel
                .sections
                .iter()
                .flat_map(|s| s.widgets.clone())
                .collect();
            let actions = actions_in(&all);
            assert!(
                actions
                    .iter()
                    .all(|a| !a.starts_with(ACT_PREFIX_PLAY_DRAMA)
                        && !a.starts_with(ACT_PREFIX_PLAY_EP)),
                "panel must not list dramas or episodes: {actions:?}"
            );
            assert!(actions.contains(&ACT_SETTINGS.to_string()));
            assert!(actions.contains(&ACT_PRESET_LANDSCAPE.to_string()));
            assert!(actions.contains(&ACT_EXIT_PRESET.to_string()));
            assert_eq!(actions.contains(&ACT_LOGIN.to_string()), !logged_in);
            assert_eq!(actions.contains(&ACT_SYNC_NOW.to_string()), logged_in);
        }

        let persisted = rich_persisted(true);
        let playback = section(&build_sidebar(&persisted, &view, None), "播放").clone();
        let text = serde_json::to_string(&playback).unwrap();
        assert!(text.contains(persisted.settings.quality.label()));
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
        assert_eq!(toolbar.len(), 7);
        assert_eq!(
            toolbar
                .iter()
                .filter(|b| b.portrait_rail)
                .map(|b| b.action_id.as_str())
                .collect::<Vec<_>>(),
            [
                ACT_OPEN_EPISODES,
                ACT_TOGGLE_FAVORITE,
                ACT_TOGGLE_DANMAKU,
                ACT_CYCLE_SPEED
            ]
        );
        assert_eq!(
            toolbar
                .iter()
                .find(|b| b.action_id == ACT_TOGGLE_DANMAKU)
                .unwrap()
                .active,
            persisted.settings.danmaku_enabled
        );
        let mut faster = persisted.clone();
        faster.settings.speed_index = 1;
        assert!(
            build_toolbar(&faster, &view)
                .iter()
                .any(|b| b.action_id == ACT_CYCLE_SPEED && b.label == "1.25×" && b.active)
        );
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
