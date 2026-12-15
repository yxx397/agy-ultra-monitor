# Agy Ultra Monitor

> **零依赖、可逐行审阅的 Google AI Ultra 20× / Pro 配额与交互 Token 实时监控面板。**  
> 支持 Antigravity CLI (`agy`)、Orca 与 Antigravity IDE，开机后台静默运行，本机打开 `http://127.0.0.1:4318` 即可查看实时配额与每周（对齐 Gemini 周限起始时间）/ 每月消耗趋势。

[![CI](https://github.com/yxx397/agy-ultra-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/yxx397/agy-ultra-monitor/actions/workflows/ci.yml)
![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-2E7D32)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-0284C7)
![License: MIT](https://img.shields.io/badge/license-MIT-64748B)
![Version](https://img.shields.io/badge/version-v1.3.8-111827)

![Agy Ultra Monitor 本机看板预览](docs/preview.png)

---

## 核心特性

- **零第三方依赖**：100% 纯 Node.js（`>= 20`）标准库编写，无 `node_modules`，无编译产物，几分钟即可完整通读全部 5 个源码文件。
- **全通道 Token 统计**：自动覆盖 `agy` 终端 CLI、Orca 后台会话与 Antigravity IDE（支持零依赖只读解析新版 IDE/CLI SQLite `.db` 会话数据库中的 `gen_metadata`/`steps` Protobuf 用量字段，以及流式读取 `transcript.jsonl` 和 `statusLine` 钩子，按会话 ID 去重不双算），精确区分**总吞吐**与**纯新输入/输出**（高缓存命中）。
- **双模式一步安装**：同一条安装命令，提示时**输入配对码**即同步到远端看板，**直接按回车**即进入纯本机离线模式（零外部联网）。
- **2026 年 12 月额度对照**：内置 Google AI Pro（1×）/ Ultra 5× / Ultra 20× 每周基准额度参考表，实时换算消耗水位。
- **安全与隐私优先**：仅监听 `127.0.0.1`，内置 DNS Rebinding 防护、严格 CSP、Origin + 自定义头 CSRF 校验、HTTPS-only 远端限制与 `0600` 配置文件权限。
- **跨平台开机自启 & 自动静默更新**：支持 macOS (`launchd`)、Windows (`schtasks` / 启动项)、Linux (`systemd --user`)；后台定时检测 GitHub 新版本并在语法校验通过后自动无感升级重启，看板右上角亦支持手动立即检查。

---

## 快速安装

> **前置要求**：本机已安装 [Node.js >= 20](https://nodejs.org/) 和 Git（macOS / Windows / Linux 通用）。

```bash
git clone https://github.com/yxx397/agy-ultra-monitor.git
cd agy-ultra-monitor
node install.mjs
```

运行 `node install.mjs` 后会提示输入配对码，按你的实际场景二选一即可：

- **需要同步到远端看板**：粘贴管理员发给你的配对码（`agp_...`，已内置远端地址与配对凭证）后回车，自动完成配对并开机后台同步。
- **仅在本机自己查看**：**什么都不填，直接按回车**，即进入纯本机独立模式（不向任何远端服务器发送数据）。

安装完成后，浏览器打开 **[http://127.0.0.1:4318](http://127.0.0.1:4318)** 即可查看实时配额与消耗趋势。

> **免安装先体验 UI**：运行 `node agent.mjs --demo` 即可用内置脱敏示例数据预览完整界面，不会写入配置也不会发起任何网络请求。

---

## 常用维护命令

| 操作 | 命令 |
| :--- | :--- |
| **查看本机看板** | 浏览器打开 `http://127.0.0.1:4318` |
| **自动 / 手动无感更新** | 配对模式下每次 30 秒心跳随服务端下发的 `latestAgentVersion` 实时触发无感升级（≤30 秒到位），纯本机模式每 5 分钟自动检测 GitHub 新版本；也可随时在 `http://127.0.0.1:4318` 点击右上角 **「检查更新 / 升级」** |
| **多账号锁定（可选）** | 如果本机登录过多个 Google 账号，安装时追加 `--account member@example.com` 仅统计指定账号 |
| **彻底卸载** | 打开 `http://127.0.0.1:4318` 点击右上角 **「卸载本机服务」**，或终端执行 `node ~/.agy-ultra-monitor/install.mjs --uninstall`（Windows：`node "$HOME\.agy-ultra-monitor\install.mjs" --uninstall`） |

---

## 隐私与安全边界

全部运行代码仅包含 5 个文件，零混淆、零打包、零外部依赖：

| 文件 | 职责 | 数据边界 |
| :--- | :--- | :--- |
| [`probe.mjs`](./probe.mjs) | 采集 `agy usage --json`、本机 IDE 配额与会话 Token 数值 | 流式读取 `transcript.jsonl`，仅提取 `input_tokens` / `output_tokens` / `cache_read_tokens` 与时间戳，**绝不读取对话正文、提示词、代码或文件名** |
| [`statusline-hook.mjs`](./statusline-hook.mjs) | 响应 `agy` 官方 `statusLine` 钩子记录实时增量 | 仅写入本机 `~/.agy-ultra-monitor/agy-telemetry.json`，保留并串行透传用户原有的 `statusLine` |
| [`agent.mjs`](./agent.mjs) | 常驻采集循环、本机 `127.0.0.1:4318` 看板与可选远端同步 | 强制校验 `Host`（防 DNS Rebinding）与 `X-Agy-Local` CSRF 头；纯本机模式下零外网请求；远端同步仅允许 `HTTPS` |
| [`install.mjs`](./install.mjs) | 跨平台开机自启安装、自包含 `agp_` 配对码解析、原地热更新与彻底卸载 | 仅复制当前已审阅的本地源码至 `~/.agy-ultra-monitor`，配置文件以 `0600` 权限落盘 |
| [`dashboard.html`](./dashboard.html) | 本机可视化状态页 | 100% 内联零外链静态页，CSP 禁用外部脚本与图片请求 |

- **绝不触碰**：`~/.ssh`、浏览器 Cookie、系统钥匙串、环境变量、`.env`、对话正文或任何项目源码。
- 更多安全机制与漏洞披露说明见 [`SECURITY.md`](./SECURITY.md)。

---

## 自托管后端协议

如果你希望搭建自己的团队 / 家庭组汇总看板，本项目采用完全开放的 JSON 协议（支持任何兼容后端）：

- 管理员端将服务端地址与入组密钥编码为 `agp_<base64url({"s":"https://your-dashboard.example","k":"famj_..."})>` 分发给成员，客户端自动解析并仅通过 HTTPS 通信。
- 完整的 `POST /api/family-usage/enroll` 与 `POST /api/family-usage/ingest` 协议规范请查看 [`docs/PROTOCOL.md`](./docs/PROTOCOL.md)。

---

## 本地开发与校验

```bash
npm run check   # 语法检查、源码零依赖校验、禁止词与隐私扫描
npm test        # 全部自动化单元测试（Node 内置 node:test）
npm run demo    # 使用脱敏模拟数据在 127.0.0.1:4318 预览看板
```

## License

[MIT](./LICENSE)
