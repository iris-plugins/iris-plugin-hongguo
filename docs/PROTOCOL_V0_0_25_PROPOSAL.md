# RFC: Iris Plugin Protocol `v0.0.25` Additive Extensions for Specialized Media Modes

> **Historical document.** Written against Iris v0.0.24 and not a description of the current plugin API. Iris v0.0.43 uses plugin API `0.0.3`, which decodes manifests strictly and no longer has `Init.features` or `Manifest.presets`; the focused sidebar proposed here exists as `layout.exclusive_sidebar`. See the [current plugin docs](https://iris-plugins.github.io/iris-website/en/plugins/overview/).

- **Status**: Archived draft (Motivated by `iris-plugin-hongguo` on Iris `v0.0.24`)
- **Baseline Audited**: Iris tag `v0.0.24` (`db92f7da`) & `main` (`fed7a9ba`)
- **Compatibility**: 100% additive & backwards-compatible with `protocol = 2`, `abi = 2` (leverages existing open-key tolerant decoding on `PresetLayoutSpec`, `PresetPlaybackSpec`, and `UiShellSpec`, gated by `Init.features`).

---

## Motivation

Building a specialized short-drama binge-watching experience (`iris-plugin-hongguo`) on Iris `v0.0.24` proved that `v0.0.24`'s declarative `UiShellSpec`, `Manifest.presets`, `StreamSource::RandomAccess`, and `TimedCue` primitives already cover ~85% of the desired UX cleanly.

However, three concrete host-level gaps remain when a plugin wants to deliver a focused, appliance-like sub-mode (portrait/landscape short drama player, anime/danmaku mode, podcast/radio mode) that restores Iris's standard local player cleanly upon exiting the preset:

1. **Aspect-Locked Resize-Only Window Geometry & Portrait Min-Width**
2. **Preset-Scoped Focused Sidebar (Hiding Local-File Entry Points While Active)**
3. **Preset-Scoped Ephemeral Keybinding Overrides**

This RFC proposes minimal, security-bounded, strictly additive extensions to `iris-api`, `iris-app`, and `iris` without introducing raw window-handle access or raw keyboard listeners to Wasm guests.

---

## Proposal 1: Declarative Window Aspect Lock, Resize-Only Mode & Portrait Min-Width

### Current Gaps on `v0.0.24` / `main`
- **Hardcoded portrait floor**: `MIN_WINDOW_SIZE = (480.0, 300.0)` in `crates/iris-app/src/workbench/window_fit.rs:8` forces any 9:16 portrait video to a minimum size of `480 × 853` logical points, which exceeds or crowds 13–14" laptop displays (`~900pt` usable work-area height) and prevents compact picture-in-picture-style binge windows (`320 × 569` or `360 × 640`).
- **No pre-playback aspect lock**: `fit_window_to_video: "on"` only locks interactive drag resizing once mpv emits `video-out-params/{dw,dh}`; before the first frame decodes (or between episodes), the user can freely distort the window away from 9:16 / 16:9.
- **No `resizable_only` window mode**: Users can accidentally maximize or enter fullscreen when double-clicking or hitting window zoom controls, breaking the compact portrait companion layout.
- **Sidebar interaction regression on `main` (`b10e2745`)**: `WindowShell::fit_window_to_video_active()` pauses aspect locking whenever `directory_open == true`, forcing plugins to choose between keeping their episode drawer open or keeping aspect lock active.

### Proposed Schema (`crates/iris-api/src/{workbench.rs, preset.rs}`)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowResizeMode {
    Normal,
    /// Allows aspect-locked edge/corner drag resizing while disabling maximize/zoom & fullscreen buttons.
    ResizableOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum AspectLockSpec {
    /// Lock to active video frame aspect (existing `fit_window_to_video` behavior).
    Video,
    /// Lock video viewport to 9:16 immediately (including idle/loading states).
    Ratio9x16,
    /// Lock video viewport to 16:9 immediately.
    Ratio16x9,
    /// Lock to a custom positive ratio `[w, h]` (host-clamped `0.25..=4.0`).
    Custom { ratio: [f32; 2] },
}
```

Additive fields on `PresetLayoutSpec` (and optional mirror in `UiShellSpec`):
- `locked_aspect: Option<AspectLockSpec>` (requires `ControlPlayback` or `UiTheme` for programmatic activation)
- `window_resize_mode: Option<WindowResizeMode>` (requires `ControlPlayback`)
- `min_window_width: Option<f32>` (host-clamped `260.0..=480.0`; only honored below `480.0` when `titlebar == TitlebarMode::Hidden` and `directory_open == false`, so standard docked chrome never clips!)
- `fit_with_sidebar: Option<bool>` — when `true` and `directory_open == true`, lock the **video viewport** (`window_width - sidebar_width`) to the target aspect rather than disabling aspect lock altogether.

### Host Implementation Notes
- `crates/iris-app/src/workbench/window_fit.rs`: accept per-window `effective_min_window_size` (`(min_w, 300.0)`) and fallback aspect ratio from `AspectLockSpec` when `video_size` is `None`.
- macOS (`NSWindow`) & Windows (`WM_SIZING` / `WS_MAXIMIZEBOX`): apply `contentAspectRatio` (or viewport-adjusted `WM_SIZING` constraint) continuously while preset is active; suppress zoom/maximize when `ResizableOnly`; restore original `MIN_WINDOW_SIZE` and window style bits atomically on `PresetDeactivated`.
- Feature flag in `Init.features`: `"presets_window_lock_v2"`.

---

## Proposal 2: Preset-Scoped Focused Sidebar (`hidden_sidebar_tabs` & `hide_local_entry_points`)

### Current Gaps on `v0.0.24`
- Even when a preset sets `sidebar_mode: "plugins"` and `open_source_id: "hongguo"`, the host sidebar (`crates/iris/src/ui/sidebar/mod.rs`) always exposes built-in `[Files, Sources, Queue]` tabs (`effective_sidebar_tabs`), the `"返回本地"` button, empty-state Open File / Open Folder / Open URL CTAs, and drag-and-drop local playback.
- Users who intentionally switch into a dedicated streaming/short-drama preset see local-video UI clutter that belongs in the `"default"` preset.

### Proposed Schema (`crates/iris-api/src/preset.rs`)

Additive fields on `PresetLayoutSpec`:
```rust
pub struct PresetLayoutSpec {
    // ... existing v0.0.24 fields ...
    /// Built-in host sidebar tabs to hide while this preset is active (e.g. `["files", "sources", "queue"]`).
    #[serde(default)]
    pub hidden_sidebar_tabs: Vec<SidebarTab>,
    /// Hides local-file entry points ("返回本地", empty-state Open File/Folder CTAs,
    /// and local folder actions) while this preset is active.
    #[serde(default)]
    pub hide_local_entry_points: Option<bool>,
}
```

### Security & Escape-Hatch Invariants (Non-Negotiable)
1. **Never empty sidebar**: Host ensures at least one visible sidebar tab remains (if `hidden_sidebar_tabs` omits `SidebarTab::Plugins` and the owning plugin renders a sidebar, `Plugins` stays active; otherwise host keeps `Files`).
2. **Host-owned Exit Preset escape hatch**: Whenever `hide_local_entry_points == Some(true)` or any sidebar tab is hidden, the host itself MUST render a compact, non-hideable `"退出预设 / 退回默认"` pill in the sidebar footer (and retain the reserved emergency shortcut `reset_appearance`), guaranteeing no plugin can ever trap the user.
3. **Ephemeral baseline restore**: Neither field is ever persisted into `settings.conf`; switching back to `"default"` (or disabling/crashing the plugin) restores all sidebar tabs and local entry points atomically.
4. **Capability parity**: Programmatic self-activation via `HostCommand::ActivatePreset` requires `Capability::UiSidebar` (already checked in `crates/iris-app/src/plugins/presets.rs:257`).
- Feature flag in `Init.features`: `"presets_focused_sidebar_v2"`.

---

## Proposal 3: Preset-Scoped Declarative Keybinding Overrides (`PresetSpec.keybindings`)

### Current Gaps on `v0.0.24`
- `CommandSpec.shortcut_hint` (`crates/iris-api/src/manifest.rs:35`) is strictly display-only; plugins cannot provide ergonomic single-key binge shortcuts (`J`/`K` next/prev episode, `V` portrait/landscape toggle, `I` immerse mode, `D` danmaku) out of the box.
- Users must manually bind 10–12 commands globally in Settings → Shortcuts, which can collide with their preferred local-video keymap (e.g. remapping `Up`/`Down` to episode switching in short-drama mode vs volume adjustment in local cinema mode).

### Proposed Schema (`crates/iris-api/src/preset.rs`)

Additive field on `PresetSpec`:
```rust
/// Safe allowlisted target for a preset-scoped keybinding override.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum PresetKeyTarget {
    /// Invokes one of THIS plugin's own declared `Manifest.commands[].id`.
    Command { id: String },
    /// Invokes a safe allowlisted host playback action (`"open_next"`, `"open_prev"`,
    /// `"toggle_playback"`, `"seek_backward"`, `"seek_forward"`, `"toggle_always_on_top"`,
    /// `"toggle_sidebar"`, `"exit_preset"`).
    HostAction { action: String },
}

pub struct PresetSpec {
    // ... existing v0.0.24 fields ...
    /// Optional ephemeral keybinding overlay (`canonical_key_chord -> PresetKeyTarget`, max 16 entries)
    /// active ONLY while this preset is selected.
    #[serde(default)]
    pub keybindings: BTreeMap<String, PresetKeyTarget>,
}
```

### Security, Conflict & UX Invariants
1. **No raw keyboard events to Wasm**: Host resolves shortcuts purely inside Iris's existing `Keymap` dispatcher (`crates/iris-core/src/keymap` & `crates/iris-app/src/workbench/shortcuts.rs`).
2. **Strict reserved-chord rejection**: Host validates every key chord via `keymap::canonical_binding`, rejecting:
   - `keymap::reserved_shortcut` (`reset_appearance`)
   - `keymap::os_reserved_window_shortcut` (`⌘Q`, `⌘W`, `⌘H`, `⌘M`, `Alt+F4`, etc.)
   - Bare text-editing keys while any text input / modal / search field has focus (GPUI key context guard).
3. **Consent & transparency**:
   - Preset picker displays a small `"含 N 项临时快捷键"` badge and lets the user toggle `"允许该预设使用临时快捷键"` (default opt-in on first preset activation or install review).
   - User-customized shortcuts in `keymap.json` can optionally take precedence over preset defaults.
4. **Zero persistence pollution**: Preset keybindings live in an in-memory overlay layered above `Keymap` only while the preset is active and are dropped immediately on `PresetDeactivated`, crash, or plugin disable.
- Feature flag in `Init.features`: `"presets_keymap_v2"`.

---

## Graceful Upgrade Path for `iris-plugin-hongguo`

Because `PresetLayoutSpec` and `UiShellSpec` already ignore unknown keys on `v0.0.24` and `Init.features` advertises host capabilities at startup:

| Feature | Behavior on Iris `v0.0.24` | Enhanced Behavior on Iris `v0.0.25+` |
|---|---|---|
| Aspect lock & compact portrait | `window_size: [480, 854]`, `fit_window_to_video: "on"`, plus dedicated `binge-immerse` preset | Adds `locked_aspect: { mode: "ratio9x16" }`, `window_resize_mode: "resizable_only"`, `min_window_width: 320.0`, `fit_with_sidebar: true` |
| Focused sidebar | Opens `sidebar_mode: "plugins"` + prominent `"退回默认"` button in sidebar & toolbar | Adds `hidden_sidebar_tabs: ["files", "sources", "queue"]`, `hide_local_entry_points: true` with host escape pill |
| Binge shortcuts | Built-in `PageUp`/`PageDown` + 12 commands with `shortcut_hint` + right-click context menu | Adds ephemeral `keybindings` (`j`/`k`/`n`/`v`/`i`/`e`/`/`/`x`/`s`/`d`/`alt-shift-q`) scoped exclusively to Hongguo presets |
