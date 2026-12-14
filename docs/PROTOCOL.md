# 远端同步协议规范（Protocol v1）

`agy-ultra-monitor` 默认支持**纯本机离线运行**（不连接任何外部服务器）。  
当用户选择与自托管看板或家庭组 / 团队汇总服务配对时，客户端采用以下开放的 HTTPS JSON 协议。

---

## 1. 自包含配对码（`agp_...`）

为了免去成员手动输入服务端域名与密钥的繁琐操作，服务端可将同步地址与入组密钥编码为单串自包含配对码：

```text
agp_<base64url(JSON.stringify({ "s": "https://your-dashboard.example", "k": "famj_<20-80 chars>" }))>
```

- `s`：远端服务 Origin，**必须为 `https://`**（本机调试允许 `http://127.0.0.1` / `localhost`）。
- `k`：管理员下发的入组密钥（`/^famj_[a-zA-Z0-9_-]{20,80}$/`）。
- 客户端在本地解码后，仅向 `s` 发起一次入组请求并保存返回的单设备专属 `token`，不会将入组密钥长期留存在磁盘。

---

## 2. 设备入组：`POST /api/family-usage/enroll`

### 请求头
```http
Authorization: Bearer <k>
Content-Type: application/json
```

### 请求体
```json
{
  "deviceName": "Workstation",
  "accountEmail": "member@example.com",
  "platform": "darwin/arm64",
  "idempotencyKey": "32-char-hex"
}
```

### 响应（`200` / `201`）
```json
{
  "member": {
    "id": "member_id",
    "remark": "Workstation",
    "accountEmailMasked": "me***@e***.com",
    "channel": "agy"
  },
  "token": "fqa_device_specific_bearer_token",
  "reused": false
}
```

---

## 3. 指标上报：`POST /api/family-usage/ingest`

### 请求头
```http
Authorization: Bearer <device_token>
Content-Type: application/json
```

### 请求体（仅含数值指标与脱敏统计，绝不含对话正文）
```json
{
  "idempotencyKey": "sha256-minute-bucket",
  "sampledAt": "2026-12-11T08:00:00.000Z",
  "channel": "agy",
  "platform": "darwin/arm64",
  "agentVersion": "1.0.0",
  "accountEmail": "member@example.com",
  "models": [
    {
      "modelId": "gemini-5h",
      "label": "Gemini · 5h",
      "usedPct": 12.5,
      "remainingPct": 87.5,
      "resetAt": "2026-12-11T11:30:00.000Z"
    }
  ],
  "activity": {
    "activeSessionsToday": 14,
    "totalSessions": 86,
    "dailyActivity30": [
      {
        "date": "2026-12-11",
        "sessions": 14,
        "bytes": 0,
        "tokens": 65400000,
        "freshTokens": 3100000,
        "cacheReadTokens": 62300000
      }
    ],
    "weeklyCycle": {
      "startAt": "2026-12-10T14:30:17.000Z",
      "resetAt": "2026-12-17T14:30:17.000Z",
      "startDate": "2026-12-10",
      "startDayTokens": 45710000
    }
  },
  "delta": {
    "poolDropPct": 0.4,
    "agyTurns": 2,
    "agyBytes": 0,
    "geminiRequests": 0,
    "geminiTokens": 0
  }
}
```

### 响应
- `200 OK`：服务端已落库并校验幂等键；支持可选返回：
  ```json
  {
    "accepted": true,
    "duplicate": false,
    "stale": false,
    "serverTime": "2026-12-12T16:55:00.000Z",
    "latestAgentVersion": "1.2.2"
  }
  ```
  - `serverTime`（可选）：服务端 UTC 时间，用于自动校准 WSL2 / 休眠慢钟偏移；
  - `latestAgentVersion`（可选）：服务端宣告的最新客户端语义版本号，客户端在 30 秒心跳中检测到更新后将立即触发校验与无感热更新。
- `401 / 403`：设备令牌已被管理员停用或吊销，本机看板仍可正常离线查看。
