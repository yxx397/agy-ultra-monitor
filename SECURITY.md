# Security Policy

## 支持的版本

| Version | Supported |
| :--- | :--- |
| `1.x` | ✅ |

## 内置安全防线

1. **零第三方依赖**：全部运行代码仅依赖 Node.js `>= 20` 标准库，杜绝供应链投毒风险。
2. **仅本机回环监听 + DNS Rebinding 防护**：本机看板仅绑定 `127.0.0.1`，且强制校验 HTTP `Host` 头为回环地址；所有高危操作（`/api/upgrade`、`/api/uninstall`）强制校验同源 `Origin` 与 `X-Agy-Local: 1` 自定义请求头。
3. **严格 CSP 与安全响应头**：本机看板响应头携带 `Content-Security-Policy`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。
4. **HTTPS-Only 远端同步**：无论是自包含配对码（`agp_...`）内置地址还是手动传入的 `--server`，非本机回环地址一律强制要求 `https://`，拒绝降级明文 HTTP 与 `file://` 等非法协议。
5. **最小权限落盘与路径防御**：配置文件 `~/.agy-ultra-monitor/config.json` 与上游钩子配置以 `0600` 权限保存；POSIX 下执行上游 `statusLine` 透传前会校验文件未被同组/全局可写（`0o022`）；安装路径拒绝含 shell 注入元字符的路径。
6. **最小数据边界**：流式读取 `transcript.jsonl` 时仅解析数值 Token 字段与时间戳，绝不读取或传输对话正文、提示词、代码、Cookie、`.ssh` 或 `.env`。

## 漏洞反馈

如发现任何安全隐患或隐私边界问题，请勿在公开 Issue 中直接披露可复现利用细节，请通过 GitHub Security Advisories（**Security → Report a vulnerability**）私密提交，我们将在 48 小时内响应并发布修复版本。
