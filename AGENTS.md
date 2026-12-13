# AGENTS.md

`agy-ultra-monitor`：零第三方依赖的 Google AI Ultra 20× / Pro 本地配额与 Token 监控守护进程，支持纯本机模式与自包含配对码（`agp_...`）远端同步。

## 硬性约束
- **零外部依赖**：`package.json` 不得添加 `dependencies` 或 `devDependencies`，仅使用 Node.js `>= 20` 内置模块（含 Node 22.5+ 原生 `node:sqlite`，Node 20 优雅回退 `sqlite3` CLI）。
- **隐私与去品牌**：严禁出现真实个人邮箱、内网路径、真实令牌或任何私站域名/品牌（`scripts/check.mjs` 强制门禁）。
- **只读数值统计**：读取 `transcript.jsonl` 与 SQLite `.db` 时仅提取数值 Token 与时间戳，绝不读取、打印或上传对话文本与凭据。
- **代码来源唯一信任 GitHub**：版本检测仅查 GitHub Releases API 与 `raw.githubusercontent.com/.../main/version.json`；热更新严格只从不可变标签 `https://raw.githubusercontent.com/yxx397/agy-ultra-monitor/vX.Y.Z/` 拉取并校验 `version.json === targetVersion`，严禁从远端同步服务端下载可执行代码。
- **本机安全边界**：UI 仅绑定 `127.0.0.1` 并校验 `Host`（防 DNS Rebinding）与 `X-Agy-Local` CSRF 头；远端同步强制 HTTPS（回环调试除外）；`config.json` 与 `agent.pid` 权限 `0600`。

## 架构与数据口径
- 6 个运行时文件：`probe.mjs`、`agent.mjs`、`install.mjs`、`statusline-hook.mjs`、`dashboard.html`、`version.json`。
- **远端协议**：仅通过 `docs/PROTOCOL.md` 定义的 `POST /api/family-usage/enroll` 与 `POST /api/family-usage/ingest` 通信；心跳上报携带 `agentVersion` 并接收服务端 `serverTime` 与 `latestAgentVersion`（纯版本号触发器，不拉代码）。
- **Token 全通道统计（按会话 ID 去重）**：同时扫描 `brain/<id>/.system_generated/logs/transcript.jsonl`（字节偏移增量读取）与 `conversations/*.db`（Antigravity IDE / CLI / Orca，解析 `gen_metadata` / `steps` / `trajectory_metadata_blob` Protobuf 数值并监听 `.db-wal` 变更）；`probeAgyCliActivity` 跳过 `.db-wal` / `.db-shm` / `.db-journal`。
- **127 本地看板口径**：左侧配额区仅展示 Gemini 2 张卡片（过滤 Claude/GPT，不影响全量 4 卡上报）；右侧柱图带 Y 轴刻度与柱顶 `M` 数值标注。

## 跨平台踩坑（修改前必读）
1. **macOS `launchd` 热重启严禁 `bootout`**：在被 `launchd` 托管的进程内部调用 `launchctl bootout` 会立即给自身发 `SIGTERM` 导致后续 `bootstrap` 永不执行。热重启必须先 `launchctl kickstart -k`，仅在未加载时 `bootstrap`（已有单测门禁）。
2. **macOS `launchd` 极简环境**：`buildLaunchdPlist` 必须显式注入 `~/.local/bin`、`/opt/homebrew/bin`、`/usr/local/bin`、`/usr/bin`、`/bin`、`/usr/sbin`、`/sbin` 及不含 `@` 凭据的代理环境变量；`probe.mjs` 优先调 `/usr/sbin/lsof`、`/usr/sbin/scutil`，并用 `ps -ww -eo pid=,args=` 防截断 `--csrf_token`。
3. **时钟与防卡死**：采样陈旧度用 `performance.now()` 单调时钟；WSL2 慢时钟靠 `serverTime` 中点校准（RTT < 3s 且偏差 ≥ 15s）；子进程须设 `killSignal: "SIGKILL"` + 硬超时；采样循环套 `runWithWatchdog(25s)` 单飞递归 `setTimeout`。
4. **Windows / Linux**：动态 `import()` 须转 `pathToFileURL`；PowerShell 探测加 `-NonInteractive` + `windowsHide: true`；Linux `systemd` 卸载须先停用服务再删 unit 文件。

## 命令与发版流程
- `npm run check`（语法/版本/零依赖/隐私扫描）· `npm test`（全量 `node --test`）· `npm run demo`（本地预览）
- 发版顺序：同步改 `version.json`、`package.json`、`README.md`、`CHANGELOG.md` → `npm run check && npm test` → 提交并推送 `main` 与 `vX.Y.Z` tag → `gh release create vX.Y.Z --latest` → 确认 `raw.githubusercontent.com/.../vX.Y.Z/version.json` 可达后，再同步并部署远端站点。
