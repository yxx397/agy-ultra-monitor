# AGENTS.md

## 项目定位
`agy-ultra-monitor` 是一个**零第三方依赖**、可逐行审阅的 Google AI Ultra 20× / Pro 配额与交互 Token 监控工具，支持纯本机独立运行与基于自包含配对码（`agp_...`）的可选远端同步。

## 硬性约束
- **零外部依赖**：`package.json` 中不得引入任何 `dependencies` 或 `devDependencies`，仅允许使用 Node.js `>= 20` 内置模块。
- **隐私与去品牌红线**：仓库内严禁出现任何真实个人邮箱、内网主机名、密钥令牌或第三方私站品牌名（由 `scripts/check.mjs` 自动拦截）。
- **只读数值统计**：扫描本地会话或 `transcript.jsonl` 时仅提取 Token 数值与时间戳，绝不读取、输出或上传对话正文、提示词或密钥文件。
- **安装即审阅**：成员克隆仓库后执行 `node install.mjs` 时必须优先复制本地目录内已审阅的文件，不从外部拉取未知脚本。
- **安全边界**：本机 UI 仅绑定 `127.0.0.1` 并强制校验 `Host`（防 DNS Rebinding）与 `X-Agy-Local` CSRF 头；远端同步仅允许 `HTTPS`（回环地址调试除外）；配置文件权限为 `0600`。

## 常用命令
- `npm run check`：语法检查、版本一致性检查、零依赖与隐私/禁止词扫描
- `npm test`：运行全量 `node --test` 单元测试
- `npm run demo`：使用脱敏示例数据在 `http://127.0.0.1:4318` 预览看板

## 仓库边界与协议解耦
- 本仓是**完全独立的开源客户端仓库**，包含 `probe.mjs`、`agent.mjs`、`install.mjs`、`statusline-hook.mjs`、`dashboard.html`、`version.json` 共 6 个核心运行时文件。
- 任意兼容自托管看板（远端服务端）只通过 `docs/PROTOCOL.md` 定义的 `POST /api/family-usage/enroll` 与 `POST /api/family-usage/ingest` JSON 协议与本仓交互；服务端若托管镜像文件用于下载兜底，应以本仓发布版本为唯一上游同步来源，不在服务端侧分叉修改客户端源码。

## 跨平台与线上运维踩坑经验（修改前必读）
1. **macOS `launchd` 环境变量极简陷阱**：
   - `launchd` 后台服务默认**不包含** `/usr/sbin`（`lsof`、`scutil` 所在目录）、`~/.local/bin`（`agy` 默认安装目录）以及用户 shell 的代理变量（`HTTPS_PROXY` / `HTTP_PROXY`）。
   - `buildLaunchdPlist` 必须显式包含 `~/.local/bin`、`/opt/homebrew/bin`、`/usr/local/bin`、`/usr/bin`、`/bin`、`/usr/sbin`、`/sbin`，并仅保留**不含 `@` 凭据**的本地代理地址；运行期 `probe.mjs` 调用 `lsof` / `scutil` 时须优先使用 `/usr/sbin/lsof` 与 `/usr/sbin/scutil`，并在首次拉取配额失败时自动用 `scutil --proxy` 兜底重试。
2. **Antigravity 桌面版（IDE）vs `agy` CLI 探针差异**：
   - 仅安装 Antigravity 桌面版、未安装 `agy` CLI 的机器，运行 `agy usage --json` 会返回 `ENOENT`（正常现象），配额只能依赖运行中的桌面版 `language_server` 本地 Connect-RPC。
   - Unix 侧探测进程必须使用 `ps -ww -eo pid=,args=`（防无 TTY 环境下截断 `--csrf_token`）；RPC 请求需携带标准 `metadata` 载荷，且响应解析同时兼容新版 `groups/buckets` 与旧版 `clientModelConfigs`。
   - `agy usage --json` 输出**不含账号邮箱**；邮箱来源只有运行中的 IDE `userStatus.email` 或终端交互触发的 `statusline-hook.mjs`（`agy-telemetry.json`）。
3. **休眠唤醒、WSL2 时钟漂移与子进程防卡死**：
   - Windows 笔记本休眠唤醒后，WSL2 虚拟机时钟常落后宿主机数十分钟，导致本地看板长期显示「几十分钟前」且服务端单调校验判 `stale`。客户端必须用服务端响应的 `serverTime`（或 HTTP `Date` 头）计算 `serverClockOffsetMs` 校准 `lastSuccessAt` 与 `reportedAt`。
   - Linux/WSL2 下 `execFile` 默认 `SIGTERM` 可能被派生子进程继承 stdout/stderr 管道阻塞，因此子进程执行必须带 `killSignal: "SIGKILL"` + 独立硬超时；本地 HTTP RPC 需监听 `close`/`error` + 独立定时器；采样主循环必须套**顶层看门狗超时**（`runWithWatchdog`）并采用单飞递归 `setTimeout`，绝不能让一次挂起永久终止定时上报。
   - 宿主机休眠唤醒后用户立即打开 `127.0.0.1:4318` 时，`/api/local-status` 检测到缓存数据陈旧应立刻异步触发一次即时采样，避免用户盯着「56 分钟前」干等。
4. **自动更新防炸与版本门禁**：
   - 后台自动更新默认开启（配对模式下随 30 秒心跳响应里的 `latestAgentVersion` 即时触发 ≤30 秒升级；兜底定时检查启动 60 秒后首次执行、之后每 5 分钟一次），升级文件必须先落入临时暂存目录，先校验下载源的 `version.json >= targetVersion` 防 CDN 旧缓存，再逐一校验 `version.json`、`dashboard.html` 与全部 `.mjs`（`node --check`）后原子 `rename` 替换；同一版本失败自动冷却 30 分钟，避免网络异常引发重启死循环。
   - 每次发版必须同步更新 `version.json`、`package.json`、`README.md`、`CHANGELOG.md`，先通过 `npm run check` 与 `npm test`，打 tag 推送后再执行 `gh release create vX.Y.Z --latest` 同步更新 GitHub Releases 栏。
