import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const MAX_SESSIONS = 200;
const MAX_DAILY_DAYS = 35;
const MAX_RECENT_MINUTES = 500;
const RECENT_MINUTES_WINDOW_MS = 48 * 3600_000;

export function defaultAgentDir() {
  return process.env.AGY_MONITOR_DIR || join(os.homedir(), ".agy-ultra-monitor");
}

function readJsonSafe(filePath, fallback) {
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : fallback;
  } catch {
    return fallback;
  }
}

function toBeijingDateKey(date = new Date()) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Shanghai",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(date);
}

function normalizeHookQuotaBuckets(payload) {
  const groups = payload?.quota?.groups ?? payload?.usage?.groups ?? payload?.groups;
  if (!Array.isArray(groups)) return null;
  const buckets = [];
  for (const group of groups) {
    const rawGroup = String(group?.name || "").replace(/[\0\r\n]+/g, " ").trim().slice(0, 80);
    const shortGroup = /claude|gpt/i.test(rawGroup) ? "Claude/GPT" : /gemini/i.test(rawGroup) ? "Gemini" : rawGroup;
    for (const b of group?.buckets ?? []) {
      const frac = b?.remaining_fraction ?? b?.remainingFraction;
      if (typeof frac !== "number" || !Number.isFinite(frac)) continue;
      const clamped = Math.min(1, Math.max(0, frac));
      const cleanWindow = String(b?.window || "").replace(/[\0\r\n]+/g, " ").trim().slice(0, 24) || null;
      const windowTag = cleanWindow === "5h" ? "5h" : cleanWindow === "weekly" ? "每周" : (cleanWindow || "");
      const modelId = String(b?.id || `${shortGroup || "quota"}-${cleanWindow || "quota"}`).replace(/[\0\r\n]+/g, " ").trim().slice(0, 80) || "quota";
      const label = (shortGroup && windowTag ? `${shortGroup} · ${windowTag}` : String(b?.name || b?.id || "Quota")).replace(/[\0\r\n]+/g, " ").trim().slice(0, 80) || "Quota";
      const rawReset = b?.reset_time ?? b?.resetAt;
      const resetMs = typeof rawReset === "string" ? Date.parse(rawReset) : Number.NaN;
      buckets.push({
        modelId,
        label,
        groupName: rawGroup || null,
        window: cleanWindow,
        remainingPct: Number((clamped * 100).toFixed(2)),
        usedPct: Number(((1 - clamped) * 100).toFixed(2)),
        resetAt: Number.isFinite(resetMs) ? new Date(resetMs).toISOString() : null,
      });
    }
  }
  if (buckets.length === 0) return null;
  const order = { "gemini-5h": 0, "gemini-weekly": 1, "3p-5h": 2, "3p-weekly": 3 };
  buckets.sort((a, b) => (order[a.modelId] ?? 99) - (order[b.modelId] ?? 99));
  return buckets.slice(0, 16);
}

export function extractStatuslineMetrics(payload) {
  if (!payload || typeof payload !== "object") return null;
  const sessionId = String(payload.session_id || payload.conversation_id || "").trim();
  const rawEmailCandidate =
    payload.email
    ?? payload.user_email
    ?? payload.userEmail
    ?? payload.account?.email
    ?? payload.user?.email
    ?? "";
  const rawEmail = typeof rawEmailCandidate === "string" ? rawEmailCandidate.trim().toLowerCase() : "";
  const email = rawEmail.includes("@") ? rawEmail : null;
  const quotaBuckets = normalizeHookQuotaBuckets(payload);
  if (!sessionId && !email && !quotaBuckets) return null;

  const ctx = payload.context_window && typeof payload.context_window === "object" ? payload.context_window : {};
  const inputTokens = Number(ctx.total_input_tokens);
  const outputTokens = Number(ctx.total_output_tokens);
  const totalTokensFallback = Number(ctx.total_tokens);

  let totalTokens = 0;
  if (Number.isFinite(inputTokens) || Number.isFinite(outputTokens)) {
    totalTokens = Math.max(0, Math.round((Number.isFinite(inputTokens) ? inputTokens : 0) + (Number.isFinite(outputTokens) ? outputTokens : 0)));
  } else if (Number.isFinite(totalTokensFallback)) {
    totalTokens = Math.max(0, Math.round(totalTokensFallback));
  }

  return {
    sessionId,
    email,
    inputTokens: Number.isFinite(inputTokens) ? Math.max(0, Math.round(inputTokens)) : 0,
    outputTokens: Number.isFinite(outputTokens) ? Math.max(0, Math.round(outputTokens)) : 0,
    totalTokens,
    quotaBuckets,
  };
}

export function recordStatuslinePayload(
  payload,
  {
    agentDir = defaultAgentDir(),
    now = new Date(),
  } = {},
) {
  const metrics = extractStatuslineMetrics(payload);
  if (!metrics) return { recorded: false, reason: "missing_session" };

  const config = readJsonSafe(join(agentDir, "config.json"), {});
  const expectedAccount = typeof config.account === "string" ? config.account.trim().toLowerCase() : "";
  const telemetryPath = join(agentDir, "agy-telemetry.json");
  const state = readJsonSafe(telemetryPath, {
    expectedAccount,
    sessions: {},
    foreignSessions: {},
    daily: {},
    recentMinutes: {},
    lastEmail: null,
    lastObservedEmail: null,
    lastObservedAt: null,
    lastQuota: null,
    updatedAt: null,
  });
  // Reset cached account-scoped telemetry cleanly if the user rebound this device to a different family account
  const prevExpected = typeof state.expectedAccount === "string" ? state.expectedAccount.trim().toLowerCase() : "";
  if (expectedAccount && prevExpected && prevExpected !== expectedAccount) {
    state.sessions = {};
    state.foreignSessions = {};
    state.daily = {};
    state.recentMinutes = {};
    state.lastEmail = null;
    state.lastQuota = null;
  }
  state.expectedAccount = expectedAccount;
  if (!state.sessions || typeof state.sessions !== "object") state.sessions = {};
  if (!state.foreignSessions || typeof state.foreignSessions !== "object") state.foreignSessions = {};
  if (!state.daily || typeof state.daily !== "object") state.daily = {};
  if (!state.recentMinutes || typeof state.recentMinutes !== "object") state.recentMinutes = {};

  const nowIso = now.toISOString();
  const persistTelemetry = () => {
    const foreignEntries = Object.entries(state.foreignSessions)
      .sort((a, b) => String(b[1] || "").localeCompare(String(a[1] || "")))
      .slice(0, MAX_SESSIONS);
    state.foreignSessions = Object.fromEntries(foreignEntries);
    mkdirSync(agentDir, { recursive: true, mode: 0o700 });
    const tmpPath = `${telemetryPath}.${process.pid}.${Date.now()}.tmp`;
    try {
      writeFileSync(tmpPath, JSON.stringify(state), { encoding: "utf8", mode: 0o600 });
      let renamed = false;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          renameSync(tmpPath, telemetryPath);
          renamed = true;
          break;
        } catch (err) {
          if ((err?.code === "EPERM" || err?.code === "EBUSY") && attempt < 2) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
            continue;
          }
          throw err;
        }
      }
      if (!renamed) throw new Error("rename failed");
      return true;
    } catch {
      try { rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
      return false;
    }
  };

  if (expectedAccount && metrics.email && metrics.email !== expectedAccount) {
    let foreignSessionRecorded = false;
    if (metrics.sessionId && !state.sessions[metrics.sessionId]) {
      state.foreignSessions[metrics.sessionId] = nowIso;
      foreignSessionRecorded = true;
    }
    state.lastObservedEmail = metrics.email;
    state.lastObservedAt = nowIso;
    state.updatedAt = nowIso;
    persistTelemetry();
    return { recorded: false, reason: "account_mismatch", foreignSessionRecorded };
  }

  let tokensDelta = 0;

  if (metrics.sessionId) {
    const prevSession = state.sessions[metrics.sessionId];
    const prevTotal = Number(prevSession?.totalTokens ?? 0);
    const prevInput = Number(prevSession?.inputTokens ?? 0);
    const prevOutput = Number(prevSession?.outputTokens ?? 0);
    tokensDelta = metrics.totalTokens > prevTotal ? metrics.totalTokens - prevTotal : 0;
    const inputDelta = metrics.inputTokens > prevInput ? metrics.inputTokens - prevInput : 0;
    const outputDelta = metrics.outputTokens > prevOutput ? metrics.outputTokens - prevOutput : 0;

    state.sessions[metrics.sessionId] = {
      email: metrics.email || prevSession?.email || null,
      inputTokens: Math.max(prevInput, metrics.inputTokens),
      outputTokens: Math.max(prevOutput, metrics.outputTokens),
      totalTokens: Math.max(prevTotal, metrics.totalTokens),
      updatedAt: nowIso,
    };

    if (tokensDelta > 0) {
      const todayKey = toBeijingDateKey(now);
      const dayBucket = state.daily[todayKey] || { totalTokens: 0, inputTokens: 0, outputTokens: 0, turns: 0 };
      state.daily[todayKey] = {
        totalTokens: Number(dayBucket.totalTokens || 0) + tokensDelta,
        inputTokens: Number(dayBucket.inputTokens || 0) + inputDelta,
        outputTokens: Number(dayBucket.outputTokens || 0) + outputDelta,
        turns: Number(dayBucket.turns || 0) + 1,
      };
      const minuteKey = String(Math.floor(now.getTime() / 60_000));
      state.recentMinutes[minuteKey] = Number(state.recentMinutes[minuteKey] || 0) + tokensDelta;
    }
  }

  if (metrics.quotaBuckets) {
    state.lastQuota = {
      observedAt: nowIso,
      email: metrics.email || state.lastEmail || null,
      buckets: metrics.quotaBuckets,
    };
  }
  if (metrics.email) {
    state.lastEmail = metrics.email;
    state.lastObservedEmail = metrics.email;
    state.lastObservedAt = nowIso;
  }
  state.updatedAt = nowIso;

  const sessionEntries = Object.entries(state.sessions)
    .sort((a, b) => String(b[1]?.updatedAt || "").localeCompare(String(a[1]?.updatedAt || "")))
    .slice(0, MAX_SESSIONS);
  state.sessions = Object.fromEntries(sessionEntries);

  const dayEntries = Object.entries(state.daily)
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-MAX_DAILY_DAYS);
  state.daily = Object.fromEntries(dayEntries);

  const minRecentMinute = Math.floor((now.getTime() - RECENT_MINUTES_WINDOW_MS) / 60_000);
  const minuteEntries = Object.entries(state.recentMinutes)
    .filter(([k, v]) => Number(k) >= minRecentMinute && Number(v) > 0)
    .sort((a, b) => Number(a[0]) - Number(b[0]))
    .slice(-MAX_RECENT_MINUTES);
  state.recentMinutes = Object.fromEntries(minuteEntries);

  if (!persistTelemetry()) {
    return { recorded: false, reason: "write_failed" };
  }

  return { recorded: true, tokensDelta, email: state.lastEmail };
}

export function isSafeUpstreamFile(filePath, platform = process.platform) {
  if (platform === "win32") return true;
  try {
    const st = statSync(filePath);
    return st.isFile() && (st.mode & 0o022) === 0;
  } catch {
    return false;
  }
}

function forwardToUpstream(rawStdin, agentDir) {
  const upstreamPath = join(agentDir, "statusline-upstream.json");
  if (!isSafeUpstreamFile(upstreamPath)) return;
  const upstream = readJsonSafe(upstreamPath, null);
  const cmd = typeof upstream?.command === "string" ? upstream.command.trim() : "";
  if (!cmd || cmd.includes("statusline-hook.mjs")) return;
  const res = spawnSync(cmd, {
    shell: true,
    input: rawStdin,
    encoding: "utf8",
    timeout: 1500,
    windowsHide: true,
  });
  if (res.stdout) process.stdout.write(res.stdout);
}

function isMainModule() {
  return Boolean(process.argv[1]) && process.argv[1].endsWith("statusline-hook.mjs");
}

async function readStdinWithTimeout(timeoutMs = 1000) {
  return await new Promise((resolve) => {
    const chunks = [];
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString("utf8"));
    };
    const timer = setTimeout(done, timeoutMs);
    process.stdin.on("data", (chunk) => chunks.push(chunk));
    process.stdin.on("end", done);
    process.stdin.on("error", done);
    process.stdin.resume();
  });
}

if (isMainModule()) {
  const agentDir = dirname(fileURLToPath(import.meta.url));
  const raw = await readStdinWithTimeout(1000);
  if (raw.trim()) {
    try {
      const payload = JSON.parse(raw);
      recordStatuslinePayload(payload, { agentDir });
    } catch {
      // Never block CLI statusLine rendering on malformed input
    }
    forwardToUpstream(raw, agentDir);
  }
}
