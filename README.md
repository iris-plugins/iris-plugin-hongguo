简体中文 · [English](README.en.md)

# 红果短剧 · Iris 专用刷剧插件 (`iris-plugin-hongguo`)

面向 **Iris Media Player（`v0.0.41+`，Protocol v2 / ABI v2，插件接口 `0.0.2`；v0.0.40 及更早请用 [v0.3.0](https://github.com/iris-plugins/iris-plugin-hongguo/releases/tag/v0.3.0)）** 打造的红果短剧专用追剧 Wasm 插件：纯 Rust 编译至 `wasm32-unknown-unknown`（零 WASI、零外部进程依赖），无需 VIP，开箱支持在 Iris 浏览页按推荐 / 榜单 / 分类 / 收藏 / 历史挑剧、全集 1080p 加密 MP4 边下边解、无边框暗夜追剧界面、竖屏 9:16 / 横屏 16:9 / 沉浸置顶三套工作区预设与顶部非遮挡定时弹幕；登录可选，扫码登录后收藏和观看记录与手机上的红果短剧互通。

---

## 核心特性

- **极简无边框「红果暗夜极简」主题**：深曜石底色（`#090A0E`）搭配红果珊瑚红强调色（`#FF4D5A` / `#FF6B76`），零分割线（`hide_dividers: true`）；三套预设切到无边框窗口（`window_frame: frameless`）与悬浮控制栏（`dock_style: floating`）。
- **三套专用刷剧工作区预设**：一键切入竖屏 9:16、横屏 16:9 或纯享沉浸置顶模式；播放中检测到横/竖屏与当前预设不匹配时，侧栏直接给出「一键切换」提示；点击**退回默认**即可完整恢复 Iris 原生本地视频播放界面（不污染 `settings.conf`）。
- **全集加密 MP4 流式解密 (`StreamSource::RandomAccess`)**：通过匿名设备注册 + v5 签名拉取完整剧集列表与直链，自动避开 libmpv 不支持的 `bytevc2` 私有编码（优先选择 `h264` / `hevc` 高清流；某一集只有 `bytevc2` 时会直接提示这一集暂时放不了），在 `StreamStore` 中按 Range 分片完成 `moov` 快启重排与 AES-128-CTR 实时解密，全程常驻内存仅 1–2 MiB。
- **适配 Iris 两页侧栏（需要带「播放列表 / 浏览」两页侧栏的 Iris 版本）**：
  - **浏览**：红果在「位置」里占一项，进去后是 **推荐 / 榜单 / 分类 / 收藏 / 历史** 五个标签（对应插件的五个来源），推荐、榜单、分类上方有搜索框。点剧从续播点或第 1 集开始播。
  - **播放列表**：整部剧的集数排在「接下来」里，标题只用「第 N 集」，集数多时 Iris 用号码格显示。标题下的按钮是 **收藏 / 弹幕 / 倍速 / 切换竖屏/横屏**（同样出现在右键菜单）。
  - **设置**（浏览页齿轮）：红果账号和同步状态、当前画质 / 倍速 / 弹幕 / 默认布局（「更改设置」打开设置窗口），以及竖屏 / 横屏 / 沉浸三种画面布局。插件面板里不再放片库和选集。
- **多季短剧自动关联与分季切换（v0.3.0）**：自动解析 `related_album_id` 与 `season_index`，在播放多季短剧时自动发现并关联同系列其他季，侧栏提供「分季切换」入口，支持本季播完自动续播下一季（可在设置中开关）。
- **扫码登录与同步（可选）**：用手机上的红果短剧 App 扫码登录。登录凭据只存进 Iris 的凭据库，不写进插件状态和日志。登录后收藏和观看记录与红果账号合并：同步不会删掉本机收藏；在 Iris 里取消的收藏会同步到账号；在手机上取消的收藏不会自动从 Iris 删除。
- **顶部非遮挡定时弹幕**：采用 Iris `TimedCue` 窗口化定时覆盖层，将弹幕错峰排布于视口上方 `6%–32%` 的 5 条轨道中，不遮挡人物主体与底部字幕。
- **最小权限网络白名单**：不申请宽泛的 `net_public`，仅向 `hongguoduanju.com` 及必要的 `*.fqnovel.com`、`*.snssdk.com`、VOD CDN 与封面图域名开放 HTTPS 443 访问，并声明 `sensitive_keys` 防止设备 Cookie、签名头与 `spade_a` 泄露至日志。

---

## 三套刷剧工作区预设

| 预设名称 | ID | 窗口初始尺寸 | 侧栏状态 | 置顶 | 贴合视频比例 | 适用场景 |
|---|---|---|---|---|---|---|
| **红果竖屏刷剧 9:16** | `binge-portrait` | `800 × 854` | 右侧展开（`320px`） | 否 | `on` | 日常刷竖屏短剧，边看边选集/挑剧（`~496×854` 竖屏视口 + `~304px` 侧栏） |
| **红果横屏看剧 16:9** | `binge-landscape` | `1280 × 540` | 右侧展开（`320px`） | 否 | `on` | 观看横屏漫剧、AI 剧或传统横屏短剧（`960×540` 无黑边 16:9 视口 + `320px` 侧栏） |
| **红果纯享沉浸 · 竖屏置顶** | `binge-immerse` | `480 × 854` | 收起 | **是** | `on` | 悬浮置顶专注追剧；收起侧栏保证在 `v0.0.24` 及 `main` 上均持续锁定视频比例（播放横屏剧时窗口按视频比例变为约 `848 × 477`） |

> **刷剧模式（独占预设）**：三套预设都声明了 `layout.exclusive_sidebar: true`。在两页侧栏的 Iris 上，预设生效期间侧栏仍是「播放列表 / 浏览」两页，但浏览的根直接是红果（不出现首页、本机文件夹和其他插件），其他插件的工具栏按钮和状态徽章隐藏。退出预设后恢复原来的侧栏。

> **如何退回本地视频模式？**
> 点击红果侧栏顶部、底栏工具条上的 **「退回默认」** 按钮，或在右键菜单 / 命令面板（`⌘P` / `Ctrl+P`）执行 **「退回 Iris 默认模式」**（推荐快捷键 `Alt+Shift+Q`），即可还原 Iris 默认工作区与本地文件源。

---

## 安装方式

### 方式一：在 Iris 内通过 GitHub 仓库安装（推荐）

1. 打开 **Iris Media Player（`v0.0.41+`）**，进入 **设置 → 插件 → 发现 → 手动安装 → GitHub 仓库…**。
2. 输入 `iris-plugins/iris-plugin-hongguo`，Iris 会自动校验 Release 的 `SHA256SUMS` 并弹出权限审阅确认安装。
3. 在侧栏 **浏览** 页的「位置」里点 **红果短剧**，或通过 Iris 工作区预设选择器切换到 **红果竖屏刷剧 9:16** 即可开始刷剧。

### 方式二：手动下载 `.irisplugin` 发布包

1. 前往本仓库 **GitHub Releases** 下载最新的 `hongguo.drama.irisplugin`（或 `hongguo.drama-v0.2.0.irisplugin`，附 `SHA256SUMS` 校验）。
2. 打开 **Iris → 设置 → 插件 → 安装插件包**，选择安装包并在权限审阅弹窗中核对权限与域名白名单后确认安装。

### 方式三：源码构建与开发者模式加载

```bash
# 1. 编译优化后的 Wasm 产物并打包确定性 .irisplugin
cargo build --release --target wasm32-unknown-unknown
python3 -B scripts/pack.py

# 产出路径：
#   dist/hongguo.drama-v0.2.0.irisplugin
#   dist/SHA256SUMS

# 2. 若需本地开发热重载（Iris DevTools 模式）：
python3 -B scripts/pack.py --dev-dir dist/dev
```

---

## 快捷键与刷剧操控

### 1. Iris 内置即用快捷键（安装后直接生效）

| 快捷键 | 功能 |
|---|---|
| `PageUp` / `PageDown` | 上一集 / 下一集（自动对接红果剧集播放列表） |
| `Space` / 单击画面 | 暂停 / 继续播放 |
| `←` / `→` | 快退 / 快进 5 秒（预设已设 `seek_step: 5.0`） |
| `[` / `]` | 减速 / 加速播放 |
| `Tab` | 展开 / 收起红果侧栏 |
| `T` | 窗口置顶开关 |
| `Alt+W` | 贴合视频比例开关 |
| `⌘P` / `Ctrl+P` | 打开命令面板搜索红果命令 |

### 2. 红果插件命令与推荐自定义按键

由于 Iris `v0.0.24` 的 `shortcut_hint` 仅作展示提示，不会自动覆盖用户全局键位，建议打开 **Iris 设置 → 快捷键 → 插件命令** 按下表一键绑定（13 条命令都在命令面板里；前 4 条「红果短剧：收藏 / 弹幕 / 倍速 / 切换竖屏/横屏」是针对正在播放的剧的动作，同时出现在右键菜单和播放列表标题下的按钮行）。表中的大写字母在命令面板里显示为 Shift + 字母（macOS 上是 `⇧`），和 Iris 默认键位不冲突：

| 命令 ID | 功能 | 推荐快捷键 |
|---|---|---|
| `toggle_favorite` | 红果短剧：收藏（收藏或取消收藏当前短剧） | `S` |
| `toggle_danmaku` | 红果短剧：弹幕（开关顶部定时弹幕） | `D` |
| `cycle_speed` | 红果短剧：倍速（`1.0×` / `1.25×` / `1.5×` / `2.0×` 循环） | `X` |
| `toggle_orientation` | 红果短剧：切换竖屏/横屏（9:16 / 16:9 布局） | `V` |
| `library` | 打开红果片库（侧栏浏览页） | `B` |
| `next_episode` | 下一集 | `J` |
| `prev_episode` | 上一集 | `K` |
| `next_drama` | 换一部热剧 | `N` |
| `toggle_immerse` | 切换纯享沉浸置顶 | `I` |
| `toggle_drawer` | 展开 / 收起侧栏 | `E` |
| `search` | 搜索红果短剧 | `/` |
| `exit_preset` | 退回 Iris 默认模式 | `Alt+Shift+Q` |
| `settings` | 打开红果短剧设置 | `Alt+,` |

---

## 本地开发、测试与打包

需 Rust `1.100.0` 工具链及 `wasm32-unknown-unknown` 目标（仓库 `rust-toolchain.toml` 已声明）：

```bash
# 格式检查
cargo fmt --all -- --check

# 全量单元测试（含加密签名黄金向量、CENC MP4 重写与 UI 门禁校验）
cargo test

# 严格 Clippy 检查
cargo clippy --all-targets -- -D warnings

# Wasm 零 WASI 编译检查
cargo check --target wasm32-unknown-unknown

# 发布版编译 + 确定性打包（Stored ZIP + SHA256SUMS）
cargo build --release --target wasm32-unknown-unknown
python3 -B scripts/pack.py
```

---

## Iris `v0.0.24` 协议边界说明

本插件严格遵循 Iris `v0.0.24` 正式协议（零未定义字段），充分利用了当前版本支持的无边框壳层、工作区预设、媒体源、`RandomAccess` 流式解密和窗口化定时覆盖层。以下三项更深度的宿主原生体验在 `v0.0.24` 协议层暂未开放，已整理为增量演进提案见 [docs/PROTOCOL_V0_0_25_PROPOSAL.md](docs/PROTOCOL_V0_0_25_PROPOSAL.md)：

1. **窗口比例锁与更低竖屏最小宽度**：当前 `fit_window_to_video` 依赖视频帧元数据加载后触发，且受限于全局 `MIN_WINDOW_SIZE = 480×300`（竖屏 9:16 最小约 `480×854`）以及 Iris `main` 上展开侧栏时暂停比例锁的策略——因此本插件额外提供了默认收起侧栏的 **「红果纯享沉浸 · 竖屏置顶」** 预设以保证全版本连续比例锁。
2. **预设级隐藏宿主内置标签**：由 `layout.exclusive_sidebar` 实现（两页侧栏的浏览根锁定为红果，其他插件的工具栏和状态徽章也隐藏），本插件三套预设均已开启。命令面板和「打开文件」等菜单入口仍可用，宿主没有隐藏它们。
3. **预设作用域快捷键自动覆写**：当前 `shortcut_hint` 仅作提示，需用户在「设置 → 快捷键」中手动绑定；`v0.0.25` 提案定义了受控、可审阅且退出预设即自动撤销的预设级临时键位层。

---

## 许可协议与致谢

- 本项目遵循 **[GPL-3.0-only](LICENSE)** 开源协议。
- 协议调研、匿名设备注册、签名算法与 CENC-AES-CTR MP4 流式解密方案参考并致谢开源项目 [`zfdang/hongguo-open-player`](https://github.com/zfdang/hongguo-open-player)（GPL-3.0-only）及相关上游社区研究成果。
- 本插件仅作为第三方开源播放器 Iris 的社区扩展工具，不存储或分发任何受版权保护的影视内容。
