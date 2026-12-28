[简体中文](README.md) · English

# Hongguo Short Drama Plugin (`hongguo.drama` · Protocol 2 / ABI 2)

The player uses timed comment counts, likes and short previews to build an activity curve. Hiding the overlay keeps the curve enabled. This requires the media enhancement permission.

Hongguo 0.0.6 requires Iris with plugin API 0.0.10. On the video surface, swipe up/down for the next/previous episode, left/right for the next/previous drama, or double-click to toggle favorites. Disable these in Mouse & Gestures → Plugin gestures.

A standalone **Hongguo Short Drama Wasm sandbox plugin** for [Iris Media Player](https://github.com/Alpenl/iris) (Plugin API `0.0.10`). Compiled in pure Rust to `wasm32-unknown-unknown` with zero WASI and zero external processes, it brings native browse tabs, streaming encrypted MP4 playback, a binge-watching preset with three layouts, multi-season linking, optional QR account sync, and top timed danmaku.

## Portrait playback

Use the Iris command palette to enter the portrait window or restore the previous window. The side rail exposes favorites, episode selection, danmaku and playback speed. Existing layout presets still control the workspace.

Hongguo selects adjacent episodes and prepares upcoming batches of playback URLs. Iris reads video prefixes and decodes preview frames. During a swipe the preview shows the target frame when ready, or the cover while waiting. Cancelling a swipe or reaching a series boundary keeps the current episode.

This branch pins the SDK to an Iris source revision. Use a host supporting API 0.0.10. Published packages retain their own minimum API requirements.

## Features

- **Borderless Dark Theme (`红果暗夜极简`)**: Obsidian background (`#090A0E`) with coral-red accents (`#FF4D5A` / `#FF6B76`) and no dividers. The workspace presets add a frameless window that you move by dragging the picture.
- **One Binge-Watching Preset, Three Layouts**: Iris's preset menu lists one preset, **红果竖屏刷剧 9:16** (portrait). The plugin switches between portrait `9:16`, landscape `16:9` and always-on-top immersive layouts, from its settings panel or its commands. All three set `exclusive_sidebar: true`, so the sidebar stays on Hongguo until you leave the preset.
- **Streaming Encrypted MP4 Decryption (`StreamSource::RandomAccess`)**: Uses anonymous device registration and v5 signed API requests to fetch complete episode catalogs and direct streams, automatically skipping unsupported `bytevc2` tracks in favor of `h264`/`hevc`, and performing `moov` faststart remuxing + AES-128-CTR decryption on demand inside ~1–2 MiB of memory.
- **Two-Page Sidebar Integration (`Playlist / Browse`)**:
  - **Browse**: Single **红果短剧** location entry with five tabs (`Recommend / Rank / Category / Favorites / History`), remote search on Recommend/Rank/Category, and resume-from-last-episode playback. Rank opens on the overall hot chart with chips for all nine charts, Category picks channel and genre on one page, and History shows how many episodes are left. Going back from a drama keeps the chips you picked.
  - **Playlist**: Up to 450+ slimmed ordinal episode entries (`第 N 集`) displayed as a compact episode number grid, with **Favorite / Danmaku / Speed / Portrait-Landscape** action buttons under the title.
  - **Settings Panel**: Focused on account sync status, playback preferences, window layouts, and **Season Switching (`分季切换`)** when playing multi-season dramas.
- **Native Multi-Season Drama Linking (`v0.3.0`)**: Parses upstream `is_multi_season`, `season_index`, and `related_album_id` metadata, verifies sibling seasons automatically, surfaces a compact **分季切换** section in the sidebar, and optionally auto-advances to the next season when the final episode finishes (`auto_next_season`).
- **Optional QR Code Sign-In & Cloud Sync**: Scan with the Hongguo mobile app to merge favorites and watch history across devices. Account credentials are stored in Iris's OS credential vault (`secrets`), never written to plugin state or logs.
- **Non-Obstructive Top Timed Danmaku**: Renders timed comments via Iris `TimedCue` across 5 upper viewport lanes (`6%–32%`) without covering faces or bottom subtitles.

## Permissions

| Permission | Purpose |
| --- | --- |
| `net_http` | Communicate only with the allowlisted Hongguo / ByteDance API, VOD CDN, and cover domains (`net_public: false`). |
| `media_source` | Provide the five Hongguo browse tabs, search, episode catalog, and encrypted `RandomAccess` stream resolution. |
| `read_state` | Observe active playback state and position for resume, progress sync, danmaku alignment, and season end handoff. |
| `control_playback` | Apply preferred playback speed and switch episodes or linked seasons. |
| `secrets` | Store Hongguo QR login session credentials securely in Iris's OS credential vault. |
| `ui_theme` | Register the `红果暗夜极简` borderless dark theme and shell layout. |
| `ui_sidebar` | Render the Account, Settings, Window Layout, and Multi-Season Switcher panel. |
| `ui_modal` | Show the QR sign-in modal (`PixelGrid`) and Settings dialog. |
| `ui_status` | Display episode position, orientation mode, speed, and danmaku status badges. |
| `ui_toolbar` | Provide Library, Prev/Next Episode, Episodes, Favorite, Danmaku and Speed controls. |
| `ui_overlay` | Emit windowed upper-band timed danmaku cues (`TimedCue`). |
| `notifications` | Show toast/OSD feedback for favorites, layout switches, settings saves, and season transitions. |

## Installation

### Option 1: Install from GitHub inside Iris (Recommended)
1. Open **Iris → Settings → Plugins → Discover → Manual Install → GitHub Repository…**.
2. Enter `iris-plugins/iris-plugin-hongguo`. Iris verifies `SHA256SUMS` from Releases and opens the permission review prompt.
3. Click **红果短剧** under `Browse → Locations`, or switch to the **红果竖屏刷剧 9:16** preset.

### Option 2: Manual `.irisplugin` Install
1. Download the latest `hongguo.drama.irisplugin` (and `SHA256SUMS`) from **GitHub Releases**.
2. Open **Iris → Settings → Plugins → Discover → Manual Install → Local Package…**, select the file, and confirm permissions.

## Compatibility & Verified Platforms

- **Iris** · Protocol 2 / ABI 2 · API `0.0.10`.
- **Verified platforms**: Unit tests, Clippy (native + `wasm32-unknown-unknown`), manifest validation, and reproducible Wasm packaging verified on macOS, Windows, and Linux CI (`ubuntu-24.04`).

## Local Development & Reproducible Packaging

Requires Rust `1.100.0` with the `wasm32-unknown-unknown` target (declared in `rust-toolchain.toml`):

```bash
# Manifest validation, formatting, Clippy, and unit tests
python3 -B scripts/pack.py --manifest-only-check
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown --release -- -D warnings
cargo test --locked

# Reproducible release Wasm build & packaging
python3 -B scripts/pack.py --locked --verify-reproducible --unversioned-copy
```

## License

Licensed under **[GPL-3.0-only](LICENSE)**.
