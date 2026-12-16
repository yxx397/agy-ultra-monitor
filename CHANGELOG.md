# Changelog

All notable changes to this project will be documented in this file.

## [1.4.0] - 2026-12-16

### Added & Hardened
- **纯 Node.js 零依赖 HTTP CONNECT 代理隧道（全链路穿透非 TUN 系统代理）**：
  - `probe.mjs` 新增 `requestHttpsViaHttpProxy` 与 `fetchWithSystemProxy`，当原生 `fetch` 直连超时或失败时自动走环境变量或 macOS `scutil` / Windows 注册表系统代理隧道；
  - 覆盖远端上报（`POST /api/family-usage/ingest`）、入组配对（`POST /api/family-usage/enroll`）、GitHub 版本检查与不可变标签热更新下载；Bearer 令牌严格仅在进程内 TLS 隧道传输、绝不经过子进程命令行。
- **Token 采集与缓存最终加固**：
  - 修复跨目录同名 `.db` 经 `liveStepFingerprints` 去重后被合并覆盖丢失增量步骤的边界缺陷；
  - 持久化 `scan-cache.json` 改用紧凑数组格式（体积缩减 ~65%）并自动淘汰 36 天前过期条目；守护进程启动时自动裁剪超过 5MB 的 `agent.log`。
- **多账号与多端隔离彻底加固 + 被动配额兜底**：
  - 严格隔离原生通道（`desktopApp` / `ide` / `cli`），一端登录个人号绝不传染给另一端未检测到邮箱的通道；
  - 修复 `statusline-hook` 最近观测邮箱 5 分钟后“失忆”退回旧 `lastEmail` 的漏洞（延长有效窗口至 24 小时），补全 `user_email` / `userEmail` / `account.email` / `user.email` 提取与换绑账号自动重置旧状态；
  - `statusline-hook.mjs` 新增被动捕获官方 CLI 配额快照（`lastQuota`），`agy usage --json` 超时/不可用时 0ms 无缝兜底。
- **自动升级与跨平台自重启加固**：
  - Windows 自动重启改用纯 Node 1.5s 延迟 `detached + windowsHide` 拉起新进程，彻底摆脱 `wscript.exe` / VBScript 依赖（兼容 Windows 11 24H2 与企业组策略）；
  - `syncRepoBeforeInstall` 全部 `git` 命令补齐 `windowsHide: true` 消除 Windows 后台闪黑框；
  - `runAutoUpdateCheck` 增加 90 秒防死锁 TTL，定时循环新增磁盘 `version.json > runningVersion` 漂移自愈重启。

## [1.3.9] - 2026-12-16

### Fixed
- **彻底根治 `agy usage --json` 超时阻塞导致 25s Watchdog 死循环（同时冻结 Token 上报与心跳升级）**：
  - `findAgyBinaries` 按真实路径去重，找到已安装的绝对路径 `agy` 后不再重复追加裸 `"agy"`，消除同一二进制超时跑两遍（实测从 48 秒降至 ≤10 秒）；
  - `queryAgyCliUsage` 单次超时缩至 `5s`、总预算封顶 `11s`；`collectSample` 中提前刷新 `lastAgyQuotaMono` 并套独立 `8s` 软超时，即使配额命令挂死也绝不阻塞 Token 扫描与远端心跳上报（`pushRemoteSnapshot` 超时同步放宽至 `8s`）。
- **修复非 TUN 系统代理环境下自动升级无法触发的问题**：
  - 新增 `parseWindowsSystemProxy`、`detectSystemProxyEnv` 与 `fetchTextWithProxyFallback`（仅用于公开只读 GitHub Releases API 与不可变标签 `vX.Y.Z` 下载，绝不传递任何凭据），当 Node 原生 `fetch` 直连 GitHub 失败时自动回退系统内置 `curl` 并注入环境变量代理 / macOS `scutil` / Windows 注册表系统代理；
  - `checkRemoteVersion` 超时放宽至 `8s`，自动更新失败冷却从 `30 分钟` 缩短至 `10 分钟`，`performRestart` 补充异常兜底退出由 `launchd`/`systemd` 自动拉起新进程。

## [1.3.8] - 2026-12-16

### Fixed
- **全面重构本地 Token 采集引擎，彻底解决部分成员用量不增长问题**：
  - **极速 `steps` 主查询 + 零依赖全平台 SQLite 兜底**：优先单条 SQL 读取 `steps`（`step_type IN (15, 23) AND status IN (3, 5, 6, 7)`，完整涵盖主对话轮次、上下文压缩调用与 compacted 历史状态，不再依赖 `gen_metadata` 表，`timeout` 提升至 `1500ms`），并静默 Node 22 `node:sqlite` `ExperimentalWarning`；内置纯 JS 只读 WAL 帧合并器与 SQLite3 B-tree 表页解析器，Node 22+ 遇 WAL 锁自动合并快照重试，Node 20 依次回退单 SQL `sqlite3` → `python3` → 纯 JS B-tree，确保 macOS / Windows / Linux 全平台可读。
  - **修复失败缓存污染与 WAL 缓存漏检**：读取 `.db` 失败时不再将 `{}` 写入缓存（保留旧缓存并下轮自动重试）；缓存键拆分为 `mtimeMs` / `size` / `walMtimeMs` / `walSize` 四元组（归一化 0 字节空 `-wal` 防伪失效），并新增持久化磁盘扫描缓存 `scan-cache.json`，大幅降低冷热扫描耗时、消除 25s 看门狗超时死循环。
  - **全端只读账号识别 + 按通道（Per-Surface）异账号隔离**：新增 `detectLocalAccountsBySurface`（只读 `app_storage.json`、`state.vscdb`、`antigravity-oauth-token` / `jetski-standalone-oauth-token`，零弹窗不存凭据），按 `desktopApp` / `ide` / `cli` / `orca` / `t3code` / `acp` 独立归属过滤，彻底避免单端登录个人号误杀其他端家庭组用量；同步接入 `install.mjs` 自动账号识别。
  - **补齐跨平台会话路径、Fork 去重与字段解析**：扩展覆盖 Windows 跨盘 Orca slots、旧版 Orca ACP 目录、T3 Code 托管目录及 `ORCA_USER_DATA_PATH` / `XDG_CONFIG_HOME` / `GEMINI_HOME` / `T3CODE_HOME`；按物理 `dev:ino` 去重、跳过 `.db.migrating`、用 step metadata SHA-256 短指纹跨 `.db` 去重托管 fork 步骤，并跳过托管 `non-oauth` API Key 与明确的异账号目录；补齐 Protobuf `f[7]` 时间戳兜底与 `transcript.jsonl` 的 `cache_creation_tokens` / `cache_write_tokens` 统计。

## [1.3.7] - 2026-12-14

### Fixed
- **正确识别 Antigravity 2.0 Desktop App（standalone/hub 无命令行 `--csrf_token` 模式）**：
  - `probe.mjs` 新增 `parseStandaloneAntigravityLine` 与 `discoverAntigravityStandaloneProcesses`，准确识别 Antigravity 2.0 Desktop App 启动的 `language_server --standalone --override_ide_name antigravity --subclient_type hub ... --read_host_bridge_token_from_stdin` 进程与版本号（不再误判为 `not_running`），同时保持远端上报 `status: "unreachable"` 向后兼容；
  - `dashboard.html` 与 `--doctor` 清晰显示 `Antigravity 2.0 App` 运行状态（提示 Token 已正常统计，并明确说明因 2.0 安全收紧不再暴露本地配额凭证，如需 5h/每周配额窗口与邮箱自动识别可安装并登录官方 `agy` CLI）；
  - 扩展 `findAgyBinaries()` 候选路径，覆盖 `/Applications/Antigravity.app/Contents/Resources/bin/agy`、`~/.nvm`、`~/.volta`、`~/.bun`、`~/.npm-global` 及 Windows `resources/bin/agy.exe`。

## [1.3.6] - 2026-12-14

### Fixed
- **彻底隔离非家庭组账号切换后的 Token 混算**：
  - `statusline-hook.mjs` 在检测到非家庭组邮箱会话时，立即将新会话 `session_id` 写入 `foreignSessions` 排除表并更新最近观测邮箱；`probeAgyTranscriptTokens` 扫描本地 `.db` / `transcript.jsonl` 时直接跳过非家庭组会话（快于 30 秒闪切也不漏网）；
  - `agent.mjs` 新增持久化排除账本 `account-filter.json`（`applyForeignAccountFilter`）：在非家庭组 CLI/IDE 账号活跃期间自动记录全盘 `.db` / `transcript.jsonl` 的日级与分钟级 Token 增量，切回家庭组账号（或重启守护进程）后永久精准扣减，确保切走不统计、切回也不混算，且不影响原有历史家庭组数据。

## [1.3.5] - 2026-12-14

### Added
- **多设备独立上报支持（持久化 `deviceId` 设备指纹）**：
  - 安装器（`install.mjs`）自动在本地目录生成并持久化唯一 `deviceId`（`dev_<32hex>`），并在配对（`/api/family-usage/enroll`）与心跳上报（`/api/family-usage/ingest`）中携带 `deviceId` 与 `deviceName`；
  - 同一账号可在多台电脑使用同一配对码同时安装，每台电脑获得独立上报令牌互不踢下线，远端管理看板自动合并求和多台电脑消耗；本机 `127.0.0.1:4318` 看板继续专注展示当前电脑本机消耗；
  - 存量老设备升级到 `v1.3.5` 后自动生成并回填本地 `deviceId`，后续重装可精准复用原设备记录不重复占坑。

### Fixed
- 修复 `install.mjs --download` 离线引导下载路径引用旧变量 `GITHUB_RAW_BASE` 的问题，统一使用 `GITHUB_RAW_REPO/main`。

## [1.3.4] - 2026-12-14

### Changed
- **优化周/月消耗卡片排版**：标题右侧胶囊仅保留简洁周期起点（如 `12-10 22:30 起` / `12-01 起`），下方新增独立三栏指标条整齐展示 **日均 / 峰值 / 总计** 并精简 Token 小数位显示，消除长胶囊拥挤感。

## [1.3.3] - 2026-12-14

### Changed
- **统计周期改为「每周 / 每月」并精准对齐 Gemini 周限起始时间**：
  - 本机 `127.0.0.1:4318` 看板将「近 7 天 / 近 15 天 / 近 30 天」滚动窗口改为 **「每周」**（自动按 `gemini-weekly` 的 `resetAt - 7d` 反推精确周期起始日期与小时，无周重置时间时回退至自然周周一）与 **「每月」**（自然月 1 日起至今日），不再因跨零点滑出旧一天导致本周汇总变少；
  - 左侧「Gemini · 每周」配额卡同步展示反推后的完整周限起止时间（如 `周期 12-10 22:30 ～ 12-17 22:30`）；
  - `probe.mjs` / `statusline-hook.mjs` / `agent.mjs` 新增近 10 天分钟级时间戳分桶，精确过滤周限起始日 `startAt` 之后的 Token（排除当日重启前的上一周期消耗），并通过 `agyCli.weeklyCycle` 上报远端看板，同时将日活跃窗口扩展至 31 天以完整覆盖 31 天自然月。

## [1.3.2] - 2026-12-13

### Security
- **严格锁定仅从 GitHub 精确不可变标签拉取更新**：彻底移除从远端同步服务端镜像下载可执行代码的回退路径。版本检查改为仅查 GitHub Releases API 与 `raw.githubusercontent.com`；自动/手动升级改为仅从 `https://raw.githubusercontent.com/yxx397/agy-ultra-monitor/vX.Y.Z/` 精确 tag 拉取并校验 `version.json` 与标签一致，既绕开 `main` 分支 CDN 缓存、保持 30 秒极速更新，又确保 100% 只执行 GitHub 公开源码。

## [1.3.1] - 2026-12-13

### Changed
- **本机 127 看板聚焦 Gemini 配额与柱状图可读性**：
  - 左侧「当前配额窗口」仅展示 `Gemini · 5h` 与 `Gemini · 每周` 两张卡片（不展示 Claude/GPT 卡片），远端管理看板上报数据不受影响；
  - 右侧「每日 Token 消耗」柱状图新增纵坐标刻度与水平参考线，并在柱子上方直观标注每日消耗的 `M` 数值。

## [1.3.0] - 2026-12-13

### Added
- **原生支持 Antigravity IDE 桌面版精确 Token 统计（零依赖）**：内置只读 SQLite（`node:sqlite`，Node 20 自动回退 `sqlite3` CLI）+ Protobuf 数值解析器，直接读取 `~/.gemini/antigravity/conversations/*.db`、`~/.gemini/antigravity-ide/conversations/*.db`、`~/.config/antigravity/conversations/*.db` 及 `ANTIGRAVITY_DATA_DIR` 下 `gen_metadata` / `steps` / `trajectory_metadata_blob` 中的 Token 计数（含输入、缓存读写、可见输出与思考 Token），跨表与 `transcript.jsonl` 按会话 ID 精确去重，并感知 `.db-wal` 实时更新。

### Fixed
- **过滤 SQLite 辅助文件防会话多算**：`probeAgyCliActivity` 跳过 `.db-wal` / `.db-shm` / `.db-journal` 辅助文件，避免单个 `.db` 会话被重复计入。

## [1.2.6] - 2026-12-13

### Fixed
- **修复 macOS 热更新重启自杀缺陷**：移除 `scheduleAgentRestart` 中在被 `launchd` 托管进程内部调用的 `launchctl bootout`（会立即 `SIGTERM` 终止自身导致后续 `bootstrap` 无法执行），恢复为先 `launchctl kickstart -k`、仅在未加载时 `bootstrap`，确保 macOS 后台无感升级稳定重启。

## [1.2.5] - 2026-12-13

### Added
- **上报客户端版本号**：心跳上报 `POST /api/family-usage/ingest` 新增 `agentVersion` 字段（如 `"1.2.5"`）并纳入幂等键摘要，便于远端家庭组管理面板实时展示各成员设备的客户端版本与升级进度。

## [1.2.4] - 2026-12-13

### Fixed
- **全链路契约与跨时区一致性**：`probeAgyCliActivity` 统一使用北京时间日期桶并避免夏令时跳日，彻底修复非东八区/WSL UTC 机器当日 Token 丢失；客户端所有配额模型截断至 ≤16 项、规范化空字段与 `resetAt` ISO 格式，杜绝触发服务端 400 丢包。
- **性能与增量解析优化**：`probeAgyTranscriptTokens` 跳过 35 天前陈旧会话并按字节偏移增量读取追加日志，大幅降低大对话文件的 CPU/IO 开销；`queryAntigravityQuota` 并发探测多端口并支持 IPv6 `::1` 与 `0.0.0.0` 监听；修复 `remainingPct: 1` 被误乘 100 的缺陷。
- **跨平台安装 / 升级 / 卸载全闭环**：修复 Windows `detectLocalAccount` `file://` URL 动态导入失败、Windows 每 30 秒 PowerShell 弹窗、带空格 `.cmd` 路径执行、IPv6 系统代理方括号；热更新同步刷新 macOS `launchd` plist 与 Linux `systemd` unit（含引号与环境变量）、替换失败自动回滚、重启前先释放 4318 端口并按 `agent.pid` 防双进程漂移；Linux 卸载先停服务再删 unit。
- **时钟、异账号与安全扫描加固**：`staleThresholdMs` 改用单调时钟防快钟风暴上报；失败上报保留上次 `lastSuccessAt`；启动时固化运行版本号防自锁；`overlayLiveHookTelemetry` 与 `agy CLI` 补齐异账号过滤；`dashboard.html` 适配手机顶栏折行、修复非法日期 `NaN` 并在后台自动更新重启后自动刷新；`scripts/check.mjs` 修复 `base64url` 密钥正则与 Node 20.0 兼容。

## [1.2.3] - 2026-12-13

### Fixed
- **并发比对全源取最高版本**：`checkRemoteVersion` 改为并发查询 GitHub 与服务端镜像并取最高语义版本，彻底消除 `raw.githubusercontent.com` Fastly CDN 5 分钟旧缓存导致手动「检查更新」误报“已是最新”的问题。

## [1.2.2] - 2026-12-13

### Added
- **30 秒心跳即时推送自动更新**：支持解析 `POST /api/family-usage/ingest` 响应中的可选字段 `latestAgentVersion`，发现远端新版本后当场在 30 秒内触发语法校验与无感重启升级；后台兜底轮询同步缩短至 5 分钟（启动 60 秒后首次检查）。
- **版本感知防 CDN 旧缓存**：`runSelfUpgrade` 先核对目标源的 `version.json` 是否已达 `targetVersion`，若 GitHub raw 处于 CDN 缓存延迟期，自动回落至已即时更新的远端镜像源下载，消除等待延迟。

## [1.2.1] - 2026-12-13

### Fixed
- **Antigravity 桌面版（macOS）配额探测修复**：`launchd` 环境变量补齐 `/usr/sbin` 与 `/sbin`，`probe.mjs` 改用 `ps -ww` 与 `/usr/sbin/lsof` 避免无 TTY 截断 `--csrf_token` 或找不到 `lsof`；桌面版 Connect-RPC 补齐标准 `metadata` 请求体并兼容 `groups/buckets` 响应结构；未安装 `agy` CLI 时在本机看板给出中文桌面版诊断说明。
- **休眠唤醒卡死防护与打开 127 即时刷新**：采样循环增加 25 秒顶层看门狗超时，本地 RPC 补齐 `close`/`error` 与硬超时兜底，防止跨休眠半开连接阻塞后续上报；访问 `/api/local-status` 发现快照陈旧时立刻触发异步采样刷新。

## [1.2.0] - 2026-12-12

### Added
- **后台自动无感更新（默认常开）**：守护进程在启动 90 秒后及之后每 30 分钟自动检查 GitHub `version.json`（服务端镜像兜底），检测到新版本后自动拉取并无感重启，无需手动点按钮；同一版本升级失败后自动冷却 30 分钟防死循环，与手动更新共享并发锁。
- **原子暂存 + 语法完整性校验**：`runSelfUpgrade` 升级时先写入临时目录，逐一校验 `version.json`、`dashboard.html` 及所有 `.mjs` 文件的 Node 语法（`node --check`），全部通过后再原子替换，避免半截下载损坏本地进程。

## [1.1.2] - 2026-12-12

### Fixed
- **macOS 后台系统代理自动适配**：`queryAgyCliUsage` 在 macOS 后台服务（`launchd`）首次请求配额失败且未设置显式代理环境变量时，自动通过 `scutil --proxy` 检测当前激活的系统代理（HTTP/HTTPS/SOCKS）并重试，解决非 TUN 模式下配额窗口为空的问题。
- **macOS `launchd` 代理与路径补齐**：`install.mjs` 自动保留无凭据的本地代理环境变量与 `~/.local/bin` 路径，`findAgyBinaries` 扩展更多 `agy` 安装路径候选。
- **本机看板配额诊断提示**：当未读取到配额窗口时，在本机看板空态卡片中直接展示 `quotaError` 精简诊断信息。

## [1.1.1] - 2026-12-12

### Fixed
- **WSL2 / 休眠时钟漂移校准**：上报心跳时优先使用服务端 `serverTime`（或 HTTP `Date` 响应头）校准时钟偏移，避免 Windows 休眠后 WSL2 慢钟导致本地看板长期显示「几十分钟前」及服务端误判乱序。
- **Linux / WSL2 子进程超时硬防护与单飞调度**：给 `agy usage --json` / `ps` / `lsof` 增加 `SIGKILL` 强制超时兜底，防止孤儿进程持有管道导致采样循环卡死；定时采样改为单飞递归调度，并使用单调时钟计算配额刷新间隔。
- **本机断连状态可见**：本机看板连续 2 次无法连接 `127.0.0.1` 监控进程时，自动切换为「本机监控进程已断开」提示，避免停留在旧的绿色「正常同步」画面。

## [1.1.0] - 2026-12-11

### Changed
- **单按钮两段式智能更新**：右上角更新按钮改为「检查更新 → 检测到新版本才高亮升级」；服务端 `/api/upgrade` 同步校验远端版本，已是最新时安全跳过，不再无脑拉取与重启。
- **本机看板视觉统一**：移除背景方格线、统一 4 张状态卡与 4 张配额卡边框配色（新增统一钴蓝单击选中高亮）、精简 20× 折算参考文案（仅保留高缓存口径）。

## [1.0.0] - 2026-12-11

### Added
- **零依赖全通道监控**：支持 `agy` CLI、Orca 与 Antigravity IDE 的实时配额百分比、重置倒计时与近 7 / 30 天交互 Token 吞吐统计（流式解析 `transcript.jsonl` + `statusLine` 增量钩子）。
- **单命令双模式安装**：`node install.mjs` 统一入口——输入管理员配对码（`agp_...` 自包含远端地址与入组密钥）即自动同步，直接按回车即进入纯本机离线模式。
- **2026 年 12 月订阅额度对照表**：内置 Google AI Pro（1×）/ Ultra 5× / Ultra 20× 吞吐基准参考。
- **纵深安全加固**：本机 `127.0.0.1` DNS Rebinding 防护、严格 CSP、CSRF 校验、HTTPS-only 远端策略、`0600` 配置文件权限、上游 `statusLine` 写权限防篡改检查。
- **跨平台开机自启 & 一键热更新**：支持 macOS (`launchd`)、Windows (`schtasks` / Startup)、Linux (`systemd --user`) 与看板右上角无感热更新 / 彻底卸载。
- **开源工程基建**：三平台 GitHub Actions CI（macOS / Linux / Windows，Node 20 & 22）、零依赖/语法/隐私静态扫描脚本 `scripts/check.mjs` 与开放同步协议文档 `docs/PROTOCOL.md`。
