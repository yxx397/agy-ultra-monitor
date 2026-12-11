# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-12-11

### Added
- **零依赖全通道监控**：支持 `agy` CLI、Orca 与 Antigravity IDE 的实时配额百分比、重置倒计时与近 7 / 30 天交互 Token 吞吐统计（流式解析 `transcript.jsonl` + `statusLine` 增量钩子）。
- **单命令双模式安装**：`node install.mjs` 统一入口——输入管理员配对码（`agp_...` 自包含远端地址与入组密钥）即自动同步，直接按回车即进入纯本机离线模式。
- **2026 年 12 月订阅额度对照表**：内置 Google AI Pro（1×）/ Ultra 5× / Ultra 20× 吞吐基准参考。
- **纵深安全加固**：本机 `127.0.0.1` DNS Rebinding 防护、严格 CSP、CSRF 校验、HTTPS-only 远端策略、`0600` 配置文件权限、上游 `statusLine` 写权限防篡改检查。
- **跨平台开机自启 & 一键热更新**：支持 macOS (`launchd`)、Windows (`schtasks` / Startup)、Linux (`systemd --user`) 与看板右上角无感热更新 / 彻底卸载。
- **开源工程基建**：三平台 GitHub Actions CI（macOS / Linux / Windows，Node 20 & 22）、零依赖/语法/隐私静态扫描脚本 `scripts/check.mjs` 与开放同步协议文档 `docs/PROTOCOL.md`。
