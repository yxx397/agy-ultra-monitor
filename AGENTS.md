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
