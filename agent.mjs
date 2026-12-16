import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { access, mkdir, readFile } from "node:fs/promises";
import { createServer } from "node:http";
import os from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeGeminiWeeklyCycle,
  computePoolDelta,
  defaultAgyStatePaths,
  detectLocalAccountsBySurface,
  discoverAgyCliProcesses,
  discoverAntigravityProcesses,
  discoverAntigravityStandaloneProcesses,
  fetchTextWithProxyFallback,
  fetchWithSystemProxy,
  probeAgyCliActivity,
  probeAgyTranscriptTokens,
  queryAgyCliUsage,
  queryAntigravityQuota,
  readGeminiTelemetryDelta,
  sumTokensOnDaySince,
} from "./probe.mjs";
import { DEVICE_ID_RE, ensurePersistentDeviceId, runSelfUpgrade, runUninstaller, scheduleAgentRestart } from "./install.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const GITHUB_VERSION_URL = "https://raw.githubusercontent.com/yxx397/agy-ultra-monitor/main/version.json";
const GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/yxx397/agy-ultra-monitor/releases/latest";
const VERSION_CACHE_TTL_MS = 10 * 60_000;
const VERSION_FAIL_RETRY_MS = 30_000;
const VERSION_FORCE_MIN_INTERVAL_MS = 3_000;
const AUTO_UPDATE_INITIAL_DELAY_MS = 60_000;
const AUTO_UPDATE_INTERVAL_MS = 5 * 60_000;
const AUTO_UPDATE_FAILURE_COOLDOWN_MS = 10 * 60_000;
const AGY_QUOTA_SOFT_TIMEOUT_MS = 8_000;
const SAMPLE_WATCHDOG_MS = 25_000;

export function readLocalVersion(dir = __dirname) {
  try {
    const parsed = JSON.parse(readFileSync(join(dir, "version.json"), "utf8"));
    const v = typeof parsed?.version === "string" ? parsed.version.trim().replace(/^v/i, "") : "";
    return /^\d+\.\d+\.\d+/.test(v) ? v : "0.0.0";
  } catch {
    return "0.0.0";
  }
}

export function compareSemver(a, b) {
  const parse = (v) => String(v || "0.0.0").trim().replace(/^v/i, "").split(".").slice(0, 3).map((n) => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i += 1) {
    if ((pa[i] ?? 0) > (pb[i] ?? 0)) return 1;
    if ((pa[i] ?? 0) < (pb[i] ?? 0)) return -1;
  }
  return 0;
}

export async function checkRemoteVersion({
  currentVersion = readLocalVersion(),
  fetchImpl = fetch,
} = {}) {
  const ts = Date.now();
  const sources = [
    {
      url: GITHUB_LATEST_RELEASE_URL,
      source: "github-release",
      headers: { Accept: "application/vnd.github+json", "User-Agent": "agy-ultra-monitor" },
      extract: (data) => (typeof data?.tag_name === "string" ? data.tag_name : ""),
    },
    {
      url: `${GITHUB_VERSION_URL}?t=${ts}`,
      source: "github",
      headers: undefined,
      extract: (data) => (typeof data?.version === "string" ? data.version : ""),
    },
  ];
  const results = await Promise.all(sources.map(async (item) => {
    try {
      const res = await fetchTextWithProxyFallback(item.url, {
        headers: item.headers || {},
        timeoutMs: 8_000,
        fetchImpl,
      });
      if (!res.ok || !res.text) return null;
      const data = JSON.parse(res.text);
      const latest = item.extract(data).trim().replace(/^v/i, "");
      if (!/^\d+\.\d+\.\d+$/.test(latest)) return null;
      return { latest, source: item.source };
    } catch {
      return null;
    }
  }));

  // Pick the highest semver across GitHub Releases API (uncached) and raw main/version.json
  let best = null;
  for (const r of results) {
    if (!r) continue;
    if (!best || compareSemver(r.latest, best.latest) > 0) {
      best = r;
    }
  }
  if (best) {
    return {
      current: currentVersion,
      latest: best.latest,
      updateAvailable: compareSemver(best.latest, currentVersion) > 0,
      source: best.source,
      checkedAt: new Date().toISOString(),
    };
  }
  return {
    current: currentVersion,
    latest: null,
    updateAvailable: false,
    source: null,
    checkedAt: new Date().toISOString(),
  };
}

export function parseSemverTag(raw) {
  const cleaned = typeof raw === "string" ? raw.trim().replace(/^v/i, "") : "";
  return /^\d+\.\d+\.\d+$/.test(cleaned) ? cleaned : null;
}

const AUTO_UPDATE_LOCK_TTL_MS = 90_000;

export async function runAutoUpdateCheck({
  currentVersion = readLocalVersion(),
  serverOrigin = "",
  installDir = dirname(defaultAgentConfigPath()),
  hintedLatestVersion = null,
  checkVersionFn = () => checkRemoteVersion({ currentVersion, serverOrigin }),
  upgradeFn = (dir, opts) => runSelfUpgrade(dir, opts),
  restartFn = (dir) => scheduleAgentRestart(dir),
  state = {},
  nowMs = Date.now(),
} = {}) {
  // Auto-release stuck upgrading lock after 90s so a stalled restart never permanently disables future upgrades
  if (state.upgrading) {
    const started = Number(state.upgradingStartedAt || 0);
    if (!started || (nowMs >= started && nowMs - started < AUTO_UPDATE_LOCK_TTL_MS)) {
      return { action: "skipped", reason: "in_flight" };
    }
    state.upgrading = false;
  }
  const hinted = parseSemverTag(hintedLatestVersion);
  const ver = hinted && compareSemver(hinted, currentVersion) > 0
    ? { current: currentVersion, latest: hinted, updateAvailable: true, source: "ingest" }
    : await checkVersionFn();
  if (!ver?.updateAvailable || !ver.latest || compareSemver(ver.latest, currentVersion) <= 0) {
    return { action: "up_to_date", version: ver };
  }
  if (
    state.lastAutoUpgradeFailedVersion === ver.latest
    && typeof state.lastAutoUpgradeFailedAt === "number"
    && nowMs - state.lastAutoUpgradeFailedAt < AUTO_UPDATE_FAILURE_COOLDOWN_MS
  ) {
    return { action: "skipped", reason: "cooldown", latest: ver.latest };
  }
  state.upgrading = true;
  state.upgradingStartedAt = nowMs;
  try {
    const result = await upgradeFn(installDir, { targetVersion: ver.latest });
    console.log(`[agy-monitor] 发现新版本 v${ver.latest}（当前 v${currentVersion}），已自动更新，正在无感重启…`);
    await restartFn(installDir);
    return { action: "upgraded", latest: ver.latest, source: result?.source ?? null };
  } catch (err) {
    state.upgrading = false;
    state.upgradingStartedAt = 0;
    state.lastAutoUpgradeFailedVersion = ver.latest;
    state.lastAutoUpgradeFailedAt = nowMs;
    console.warn(`[agy-monitor] 自动更新至 v${ver.latest} 失败，将在稍后重试: ${err?.message || err}`);
    return { action: "failed", latest: ver.latest, error: err?.message || String(err) };
  }
}

export const defaultAgentConfigPath = () => join(process.env.AGY_MONITOR_DIR || join(os.homedir(), ".agy-ultra-monitor"), "config.json");

export function resolveIngestEndpoint(endpointOrServer) {
  const raw = String(endpointOrServer || "").trim();
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "::1" || parsed.hostname === "[::1]";
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
      return "";
    }
  } catch {
    return "";
  }
  if (/\/api\/family-usage\/ingest\/?$/.test(raw)) return raw.replace(/\/+$/, "");
  return `${raw.replace(/\/+$/, "")}/api/family-usage/ingest`;
}

export function isAllowedLoopbackHost(host) {
  return typeof host === "string" && /^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/i.test(host.trim());
}

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:",
};

export function loadSavedConfig(configPath = defaultAgentConfigPath()) {
  try {
    const parsed = JSON.parse(readFileSync(configPath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export function loadHookTelemetry(telemetryPath) {
  try {
    const parsed = JSON.parse(readFileSync(telemetryPath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : { daily: {}, foreignSessions: {}, lastEmail: null };
  } catch {
    return { daily: {}, foreignSessions: {}, lastEmail: null };
  }
}

export function loadScanCache(cachePath) {
  const map = new Map();
  if (!cachePath) return map;
  try {
    const parsed = JSON.parse(readFileSync(cachePath, "utf8"));
    const entries = parsed && typeof parsed === "object" && parsed.entries && typeof parsed.entries === "object"
      ? parsed.entries
      : null;
    if (!entries) return map;
    for (const [k, v] of Object.entries(entries)) {
      if (v && typeof v === "object") map.set(k, v);
    }
  } catch {
    // Missing or corrupt cache starts fresh cleanly
  }
  return map;
}

export function saveScanCache(cachePath, cacheMap, nowMs = Date.now()) {
  if (!cachePath || !(cacheMap instanceof Map)) return false;
  const dir = dirname(cachePath);
  const tmpPath = `${cachePath}.${process.pid}.${Date.now()}.tmp`;
  const minMtimeMs = nowMs - 36 * 86_400_000;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const entries = {};
    for (const [k, v] of cacheMap.entries()) {
      if (!v || typeof v !== "object") continue;
      const latest = Math.max(Number(v.mtimeMs || 0), Number(v.walMtimeMs || 0));
      if (latest > 0 && latest < minMtimeMs) continue;
      entries[k] = v;
    }
    writeFileSync(tmpPath, JSON.stringify({ v: 2, entries }), { encoding: "utf8", mode: 0o600 });
    renameSync(tmpPath, cachePath);
    return true;
  } catch {
    try { rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
    return false;
  }
}

export function loadAccountFilterLedger(ledgerPath) {
  try {
    const parsed = JSON.parse(readFileSync(ledgerPath, "utf8"));
    if (parsed && typeof parsed === "object") {
      return {
        expectedAccount: typeof parsed.expectedAccount === "string" ? parsed.expectedAccount.trim().toLowerCase() : "",
        initialized: Boolean(parsed.initialized),
        prevRawDaily: parsed.prevRawDaily && typeof parsed.prevRawDaily === "object" ? parsed.prevRawDaily : {},
        excludedDaily: parsed.excludedDaily && typeof parsed.excludedDaily === "object" ? parsed.excludedDaily : {},
        prevRawMinutes: parsed.prevRawMinutes && typeof parsed.prevRawMinutes === "object" ? parsed.prevRawMinutes : {},
        excludedMinutes: parsed.excludedMinutes && typeof parsed.excludedMinutes === "object" ? parsed.excludedMinutes : {},
        surfaces: parsed.surfaces && typeof parsed.surfaces === "object" ? parsed.surfaces : {},
        updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : null,
      };
    }
  } catch {
    // Missing or unreadable ledger
  }
  return {
    expectedAccount: "",
    initialized: false,
    prevRawDaily: {},
    excludedDaily: {},
    prevRawMinutes: {},
    excludedMinutes: {},
    surfaces: {},
    updatedAt: null,
  };
}

export function saveAccountFilterLedger(ledgerPath, ledger) {
  if (!ledgerPath) return false;
  const dir = dirname(ledgerPath);
  const tmpPath = `${ledgerPath}.${process.pid}.${Date.now()}.tmp`;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(tmpPath, JSON.stringify(ledger), { encoding: "utf8", mode: 0o600 });
    renameSync(tmpPath, ledgerPath);
    return true;
  } catch {
    try { rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
    return false;
  }
}

function runSingleSurfaceFilter(inputSlot, { normExpected, activeEmail, rawDaily, rawMinutesByDay, dayCutoff, minCutoff }) {
  const normActive = typeof activeEmail === "string" && activeEmail.includes("@") ? activeEmail.trim().toLowerCase() : null;
  const slot = inputSlot && typeof inputSlot === "object"
    ? {
        initialized: Boolean(inputSlot.initialized),
        prevRawDaily: { ...(inputSlot.prevRawDaily || {}) },
        excludedDaily: { ...(inputSlot.excludedDaily || {}) },
        prevRawMinutes: Object.fromEntries(
          Object.entries(inputSlot.prevRawMinutes || {})
            .filter(([k, v]) => k >= minCutoff && v && typeof v === "object")
            .map(([k, v]) => [k, { ...v }]),
        ),
        excludedMinutes: Object.fromEntries(
          Object.entries(inputSlot.excludedMinutes || {})
            .filter(([k, v]) => k >= minCutoff && v && typeof v === "object")
            .map(([k, v]) => [k, { ...v }]),
        ),
      }
    : {
        initialized: false,
        prevRawDaily: {},
        excludedDaily: {},
        prevRawMinutes: {},
        excludedMinutes: {},
      };

  for (const key of Object.keys(slot.prevRawDaily)) {
    if (key < dayCutoff) delete slot.prevRawDaily[key];
  }
  for (const key of Object.keys(slot.excludedDaily)) {
    if (key < dayCutoff) delete slot.excludedDaily[key];
  }

  const isForeign = Boolean(normActive && normActive !== normExpected);
  let dirty = !slot.initialized;

  if (isForeign && slot.initialized) {
    for (const [dayKey, entry] of Object.entries(rawDaily || {})) {
      if (dayKey < dayCutoff) continue;
      const curr = Math.max(0, Math.round(Number(entry?.totalTokens ?? 0)));
      const prev = Math.max(0, Math.round(Number(slot.prevRawDaily[dayKey] ?? 0)));
      if (curr > prev) {
        slot.excludedDaily[dayKey] = Math.max(0, Math.round(Number(slot.excludedDaily[dayKey] ?? 0))) + (curr - prev);
        dirty = true;
      }
    }
    for (const [dayKey, dayMins] of Object.entries(rawMinutesByDay || {})) {
      if (dayKey < minCutoff || !dayMins || typeof dayMins !== "object") continue;
      const prevDayMins = slot.prevRawMinutes[dayKey] || {};
      const exclDayMins = slot.excludedMinutes[dayKey] || (slot.excludedMinutes[dayKey] = {});
      for (const [minKey, rawVal] of Object.entries(dayMins)) {
        const curr = Math.max(0, Math.round(Number(rawVal ?? 0)));
        const prev = Math.max(0, Math.round(Number(prevDayMins[minKey] ?? 0)));
        if (curr > prev) {
          exclDayMins[minKey] = Math.max(0, Math.round(Number(exclDayMins[minKey] ?? 0))) + (curr - prev);
          dirty = true;
        }
      }
    }
  }

  const nextPrevRawDaily = {};
  for (const [dayKey, entry] of Object.entries(rawDaily || {})) {
    if (dayKey < dayCutoff) continue;
    const curr = Math.max(0, Math.round(Number(entry?.totalTokens ?? 0)));
    if (curr !== Number(slot.prevRawDaily[dayKey] ?? 0)) dirty = true;
    nextPrevRawDaily[dayKey] = curr;
  }
  slot.prevRawDaily = nextPrevRawDaily;

  const nextPrevRawMinutes = {};
  for (const [dayKey, dayMins] of Object.entries(rawMinutesByDay || {})) {
    if (dayKey < minCutoff || !dayMins || typeof dayMins !== "object") continue;
    const copied = {};
    for (const [minKey, rawVal] of Object.entries(dayMins)) {
      const curr = Math.max(0, Math.round(Number(rawVal ?? 0)));
      if (curr > 0) copied[minKey] = curr;
      if (curr !== Number(slot.prevRawMinutes[dayKey]?.[minKey] ?? 0)) dirty = true;
    }
    if (Object.keys(copied).length > 0) nextPrevRawMinutes[dayKey] = copied;
  }
  slot.prevRawMinutes = nextPrevRawMinutes;
  slot.initialized = true;

  if (isForeign) {
    return { isForeign: true, daily: {}, minutesByDay: {}, freshTokens: 0, cacheReadTokens: 0, slot, dirty };
  }

  const filteredDaily = {};
  let freshTokens = 0;
  let cacheReadTokens = 0;
  for (const [dayKey, entry] of Object.entries(rawDaily || {})) {
    if (dayKey < dayCutoff) continue;
    const rawTotal = Math.max(0, Math.round(Number(entry?.totalTokens ?? 0)));
    const excl = Math.max(0, Math.round(Number(slot.excludedDaily[dayKey] ?? 0)));
    const kept = Math.max(0, rawTotal - excl);
    if (kept <= 0) continue;
    const ratio = rawTotal > 0 ? kept / rawTotal : 0;
    const keptFresh = Math.round(Number(entry?.freshTokens ?? 0) * ratio);
    const keptCache = Math.round(Number(entry?.cacheReadTokens ?? 0) * ratio);
    filteredDaily[dayKey] = {
      totalTokens: kept,
      freshTokens: keptFresh,
      cacheReadTokens: keptCache,
    };
    freshTokens += keptFresh;
    cacheReadTokens += keptCache;
  }

  const filteredMinutesByDay = {};
  for (const [dayKey, dayMins] of Object.entries(rawMinutesByDay || {})) {
    if (dayKey < minCutoff || !dayMins || typeof dayMins !== "object") continue;
    const exclDayMins = slot.excludedMinutes[dayKey] || {};
    const outMins = {};
    for (const [minKey, rawVal] of Object.entries(dayMins)) {
      const kept = Math.max(0, Math.round(Number(rawVal ?? 0)) - Math.max(0, Math.round(Number(exclDayMins[minKey] ?? 0))));
      if (kept > 0) outMins[minKey] = kept;
    }
    if (Object.keys(outMins).length > 0) filteredMinutesByDay[dayKey] = outMins;
  }

  return { isForeign: false, daily: filteredDaily, minutesByDay: filteredMinutesByDay, freshTokens, cacheReadTokens, slot, dirty };
}

// Tracks per-surface (or disk-wide) transcript/.db token deltas observed while a non-family account is active,
// and permanently subtracts those foreign deltas after the user switches back to the family account.
// Per-surface mode prevents a personal account on one client (e.g. IDE) from zeroing out family usage on another (e.g. CLI/Desktop App/Orca).
export function applyForeignAccountFilter(
  inputLedger,
  {
    expectedAccount = "",
    activeEmail = null,
    activeEmailBySurface = null,
    rawDaily = {},
    rawMinutesByDay = {},
    rawBySurface = null,
    now = new Date(),
  } = {},
) {
  const normExpected = typeof expectedAccount === "string" ? expectedAccount.trim().toLowerCase() : "";
  if (!normExpected) {
    return {
      isForeign: false,
      daily: rawDaily,
      minutesByDay: rawMinutesByDay,
      freshTokens: Object.values(rawDaily).reduce((s, d) => s + Number(d?.freshTokens ?? 0), 0),
      cacheReadTokens: Object.values(rawDaily).reduce((s, d) => s + Number(d?.cacheReadTokens ?? 0), 0),
      ledger: inputLedger,
      dirty: false,
    };
  }

  const dayCutoff = BEIJING_DATE_FMT.format(new Date(now.getTime() - 35 * 86_400_000));
  const minCutoff = BEIJING_DATE_FMT.format(new Date(now.getTime() - 10 * 86_400_000));
  const sameAccount = inputLedger?.expectedAccount === normExpected;

  const surfaceNames = rawBySurface && typeof rawBySurface === "object"
    ? Object.keys(rawBySurface).filter((k) => rawBySurface[k] && typeof rawBySurface[k] === "object")
    : [];

  if (surfaceNames.length > 0 && activeEmailBySurface && typeof activeEmailBySurface === "object") {
    const prevSurfaces = sameAccount && inputLedger?.surfaces && typeof inputLedger.surfaces === "object"
      ? inputLedger.surfaces
      : {};
    const allSurfaceKeys = new Set([...Object.keys(prevSurfaces), ...surfaceNames]);
    const nextSurfaces = {};
    const combinedDaily = {};
    const combinedMinutes = {};
    const combinedPrevRaw = {};
    const combinedExcl = {};
    let totalFresh = 0;
    let totalCache = 0;
    let anyDirty = !sameAccount || !inputLedger?.initialized;
    let anyNonForeignActiveSurface = false;
    let anyForeignSurface = false;

    for (const surface of allSurfaceKeys) {
      const surfData = rawBySurface[surface] || { daily: {}, minutesByDay: {} };
      // Respect explicit per-surface email (including explicit `null` for unknown native surface)
      // so a personal login on one client never contaminates an unrelated native surface.
      const surfActive = Object.prototype.hasOwnProperty.call(activeEmailBySurface, surface)
        ? activeEmailBySurface[surface]
        : (activeEmail ?? null);
      const existingSlot = prevSurfaces[surface]
        || (sameAccount && allSurfaceKeys.size === 1 && inputLedger?.initialized
          ? {
              initialized: inputLedger.initialized,
              prevRawDaily: inputLedger.prevRawDaily,
              excludedDaily: inputLedger.excludedDaily,
              prevRawMinutes: inputLedger.prevRawMinutes,
              excludedMinutes: inputLedger.excludedMinutes,
            }
          : null);
      const res = runSingleSurfaceFilter(existingSlot, {
        normExpected,
        activeEmail: surfActive,
        rawDaily: surfData.daily || {},
        rawMinutesByDay: surfData.minutesByDay || {},
        dayCutoff,
        minCutoff,
      });
      nextSurfaces[surface] = res.slot;
      if (res.dirty) anyDirty = true;
      if (res.isForeign) {
        anyForeignSurface = true;
      } else {
        anyNonForeignActiveSurface = true;
        totalFresh += res.freshTokens;
        totalCache += res.cacheReadTokens;
        for (const [dayKey, entry] of Object.entries(res.daily)) {
          const dst = combinedDaily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
          dst.totalTokens += entry.totalTokens;
          dst.freshTokens += entry.freshTokens;
          dst.cacheReadTokens += entry.cacheReadTokens;
          combinedDaily[dayKey] = dst;
        }
        for (const [dayKey, dayMins] of Object.entries(res.minutesByDay)) {
          const dst = combinedMinutes[dayKey] || (combinedMinutes[dayKey] = {});
          for (const [minKey, tok] of Object.entries(dayMins)) {
            dst[minKey] = (dst[minKey] || 0) + tok;
          }
        }
      }
      for (const [d, v] of Object.entries(res.slot.prevRawDaily || {})) {
        combinedPrevRaw[d] = (combinedPrevRaw[d] || 0) + v;
      }
      for (const [d, v] of Object.entries(res.slot.excludedDaily || {})) {
        combinedExcl[d] = (combinedExcl[d] || 0) + v;
      }
    }

    const ledger = {
      expectedAccount: normExpected,
      initialized: true,
      prevRawDaily: combinedPrevRaw,
      excludedDaily: combinedExcl,
      prevRawMinutes: {},
      excludedMinutes: {},
      surfaces: nextSurfaces,
      updatedAt: anyDirty ? now.toISOString() : (sameAccount ? (inputLedger.updatedAt || null) : null),
    };
    const allForeign = anyForeignSurface && !anyNonForeignActiveSurface;
    return {
      isForeign: allForeign,
      daily: combinedDaily,
      minutesByDay: combinedMinutes,
      freshTokens: totalFresh,
      cacheReadTokens: totalCache,
      ledger,
      dirty: anyDirty,
    };
  }

  // Legacy single-layer mode (used when caller passes aggregate rawDaily without per-surface breakdown)
  const single = runSingleSurfaceFilter(sameAccount ? inputLedger : null, {
    normExpected,
    activeEmail,
    rawDaily,
    rawMinutesByDay,
    dayCutoff,
    minCutoff,
  });
  const dirty = !sameAccount || single.dirty;
  const ledger = {
    expectedAccount: normExpected,
    initialized: true,
    prevRawDaily: single.slot.prevRawDaily,
    excludedDaily: single.slot.excludedDaily,
    prevRawMinutes: single.slot.prevRawMinutes,
    excludedMinutes: single.slot.excludedMinutes,
    surfaces: sameAccount && inputLedger?.surfaces ? inputLedger.surfaces : {},
    updatedAt: dirty ? now.toISOString() : (sameAccount ? (inputLedger.updatedAt || null) : null),
  };
  return {
    isForeign: single.isForeign,
    daily: single.daily,
    minutesByDay: single.minutesByDay,
    freshTokens: single.freshTokens,
    cacheReadTokens: single.cacheReadTokens,
    ledger,
    dirty,
  };
}

const BEIJING_DATE_FMT = new Intl.DateTimeFormat("en-CA", {
  timeZone: "Asia/Shanghai",
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});

export function sumHookRecentMinutesOnDaySince(recentMinutes, dayKey, startMs) {
  if (!recentMinutes || typeof recentMinutes !== "object" || !dayKey || !Number.isFinite(startMs)) return 0;
  const startMinute = Math.floor(startMs / 60_000);
  let sum = 0;
  for (const [minKey, tok] of Object.entries(recentMinutes)) {
    const m = Number(minKey);
    const v = Number(tok);
    if (!Number.isFinite(m) || m < startMinute || !Number.isFinite(v) || v <= 0) continue;
    if (BEIJING_DATE_FMT.format(new Date(m * 60_000)) === dayKey) {
      sum += v;
    }
  }
  return Math.round(sum);
}

export function overlayLiveHookTelemetry(snapshot, telemetryPath, expectedAccount = "") {
  if (!snapshot || !telemetryPath) return snapshot;
  const hook = loadHookTelemetry(telemetryPath);
  const hookDaily = hook.daily && typeof hook.daily === "object" ? hook.daily : {};
  const hookEmail = typeof hook.lastEmail === "string" && hook.lastEmail.includes("@") ? hook.lastEmail.trim().toLowerCase() : null;
  const normalizedExpected = typeof expectedAccount === "string" ? expectedAccount.trim().toLowerCase() : "";
  if (normalizedExpected && hookEmail && hookEmail !== normalizedExpected) {
    return snapshot;
  }
  const baseDaily = Array.isArray(snapshot.agyCli?.dailyActivity30) ? snapshot.agyCli.dailyActivity30 : [];
  if (baseDaily.length === 0 && Object.keys(hookDaily).length === 0 && !hookEmail) return snapshot;

  const byDate = new Map(baseDaily.map((d) => [d.date, { ...d }]));
  for (const [date, entry] of Object.entries(hookDaily)) {
    const tokens = Math.max(0, Math.round(Number(entry?.totalTokens ?? 0)));
    const existing = byDate.get(date);
    if (existing) {
      existing.tokens = Math.max(Number(existing.tokens ?? 0), tokens);
    } else if (tokens > 0) {
      byDate.set(date, { date, sessions: 0, bytes: 0, tokens });
    }
  }
  const mergedDaily = [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date)).slice(-31);
  const totalHookTokens = mergedDaily.reduce((sum, d) => sum + Number(d.tokens ?? 0), 0);
  const resolvedAccountEmail = snapshot.agyCli?.accountEmail || hookEmail || null;

  let mergedWeeklyCycle = snapshot.agyCli?.weeklyCycle ?? null;
  if (mergedWeeklyCycle && typeof mergedWeeklyCycle.startAt === "string" && typeof mergedWeeklyCycle.startDate === "string") {
    const startMs = Date.parse(mergedWeeklyCycle.startAt);
    const hookStartDayTokens = sumHookRecentMinutesOnDaySince(hook.recentMinutes, mergedWeeklyCycle.startDate, startMs);
    const dayCap = mergedDaily.find((d) => d.date === mergedWeeklyCycle.startDate)?.tokens ?? 0;
    mergedWeeklyCycle = {
      ...mergedWeeklyCycle,
      startDayTokens: Math.min(dayCap, Math.max(Number(mergedWeeklyCycle.startDayTokens ?? 0), hookStartDayTokens)),
    };
  }

  return {
    ...snapshot,
    familyAccount: normalizedExpected || snapshot.antigravity?.accountEmail || resolvedAccountEmail || snapshot.familyAccount || null,
    agyCli: snapshot.agyCli
      ? {
          ...snapshot.agyCli,
          accountEmail: resolvedAccountEmail,
          dailyActivity30: mergedDaily,
          weeklyCycle: mergedWeeklyCycle,
        }
      : snapshot.agyCli,
    stats: {
      ...snapshot.stats,
      agyHookTokens: totalHookTokens,
    },
  };
}

export function parseArgs(argv = process.argv.slice(2), configOverride) {
  let configPath = defaultAgentConfigPath();
  let hasExplicitConfig = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--config" && argv[i + 1]) {
      configPath = argv[i + 1];
      hasExplicitConfig = true;
    }
  }
  const isDemo = argv.includes("--demo");
  const saved = configOverride ?? (isDemo && !hasExplicitConfig ? {} : loadSavedConfig(configPath));
  const savedEndpoint = resolveIngestEndpoint(saved.endpoint || saved.server || "");
  const envEndpoint = resolveIngestEndpoint(process.env.AGY_MONITOR_INGEST_ENDPOINT || process.env.AGY_MONITOR_SERVER || "");

  const cleanHost = os.hostname().replace(/\.local$/i, "").replace(/[\0\r\n]+/g, " ").trim() || "本机设备";
  const savedDeviceId = typeof saved.deviceId === "string" ? saved.deviceId.trim().toLowerCase() : "";
  const opts = {
    configPath,
    member: process.env.AGY_MONITOR_MEMBER || saved.member || cleanHost,
    deviceName: (typeof saved.deviceName === "string" && saved.deviceName.trim()) || cleanHost,
    deviceId: DEVICE_ID_RE.test(savedDeviceId) ? savedDeviceId : "",
    account: (process.env.AGY_MONITOR_ACCOUNT || saved.account || "").trim().toLowerCase(),
    endpoint: envEndpoint || savedEndpoint || "",
    token: process.env.AGY_MONITOR_TOKEN || saved.token || "",
    otelFile: process.env.GEMINI_TELEMETRY_OUTFILE || saved.otelFile || "",
    intervalSec: Number(saved.intervalSec) > 0 ? Math.max(5, Number(saved.intervalSec)) : 30,
    uiPort: 4318,
    uiPortExplicit: false,
    noUi: false,
    once: false,
    demo: false,
    doctor: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--config" && argv[i + 1]) i += 1;
    else if (arg === "--member" && argv[i + 1]) opts.member = argv[++i];
    else if (arg === "--account" && argv[i + 1]) opts.account = argv[++i].trim().toLowerCase();
    else if (arg === "--endpoint" && argv[i + 1]) opts.endpoint = resolveIngestEndpoint(argv[++i]);
    else if (arg === "--server" && argv[i + 1]) opts.endpoint = resolveIngestEndpoint(argv[++i]);
    else if (arg === "--token" && argv[i + 1]) opts.token = argv[++i];
    else if (arg === "--otel-file" && argv[i + 1]) opts.otelFile = argv[++i];
    else if (arg === "--interval" && argv[i + 1]) opts.intervalSec = Math.max(5, Number(argv[++i]) || 30);
    else if (arg === "--ui-port" && argv[i + 1]) {
      const parsed = Number(argv[++i]);
      if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) {
        opts.uiPort = parsed;
        opts.uiPortExplicit = true;
      }
    }
    else if (arg === "--no-ui") opts.noUi = true;
    else if (arg === "--once") opts.once = true;
    else if (arg === "--demo") opts.demo = true;
    else if (arg === "--doctor") opts.doctor = true;
  }
  return opts;
}

export function buildIdempotencyKey(memberName, reportedAtIso, digest) {
  const bucket = reportedAtIso.slice(0, 16); // minute-level dedup window
  return createHash("sha256")
    .update(`${memberName}|${bucket}|${digest}`)
    .digest("hex")
    .slice(0, 32);
}

export function parseServerTimeMs(bodyData, headerDate) {
  const fromBody = typeof bodyData?.serverTime === "string" ? Date.parse(bodyData.serverTime) : Number.NaN;
  if (Number.isFinite(fromBody)) return fromBody;
  const fromHeader = typeof headerDate === "string" ? Date.parse(headerDate) : Number.NaN;
  return Number.isFinite(fromHeader) ? fromHeader : null;
}

export function getCalibratedNowIso(clockOffsetMs = 0, nowMs = Date.now()) {
  const safeOffset = Number.isFinite(clockOffsetMs) ? clockOffsetMs : 0;
  return new Date(nowMs + safeOffset).toISOString();
}

function sanitizeSafeText(raw, maxLen, fallback = "device") {
  const cleaned = String(raw ?? "").replace(/[\0\r\n]+/g, " ").trim().slice(0, maxLen).trim();
  return cleaned || fallback;
}

export async function collectSample(state, opts) {
  const calibratedNow = new Date(Date.now() + (Number.isFinite(state.serverClockOffsetMs) ? state.serverClockOffsetMs : 0));
  const nowIso = calibratedNow.toISOString();
  let antigravity = { status: "not_running", pid: null, port: null, method: null, accountEmail: null, models: [] };

  let foreignIdeEmail = null;
  if (opts.demo) {
    antigravity = {
      status: "connected",
      pid: 48210,
      port: 49152,
      method: "DemoMock",
      accountEmail: opts.account || "member@example.com",
      models: [
        { modelId: "gemini-5h", label: "Gemini · 5h", window: "5h", remainingPct: 91.6, usedPct: 8.4, resetAt: new Date(Date.now() + 9_600_000).toISOString() },
        { modelId: "gemini-weekly", label: "Gemini · 每周", window: "weekly", remainingPct: 84.2, usedPct: 15.8, resetAt: new Date(Date.now() + 5 * 86_400_000).toISOString() },
        { modelId: "3p-5h", label: "Claude/GPT · 5h", window: "5h", remainingPct: 96.5, usedPct: 3.5, resetAt: new Date(Date.now() + 11_200_000).toISOString() },
        { modelId: "3p-weekly", label: "Claude/GPT · 每周", window: "weekly", remainingPct: 92.0, usedPct: 8.0, resetAt: new Date(Date.now() + 5 * 86_400_000).toISOString() },
      ],
    };
  } else {
    const procs = await discoverAntigravityProcesses();
    for (const proc of procs) {
      const result = await queryAntigravityQuota(proc);
      if (result.status === "connected") {
        // Skip unrelated non-family IDE sessions for quota reporting, but remember foreign IDE email for token exclusion
        if (opts.account && result.accountEmail && result.accountEmail !== opts.account) {
          if (!foreignIdeEmail) foreignIdeEmail = result.accountEmail;
          continue;
        }
        antigravity = result;
        break;
      }
      if (antigravity.status === "not_running") antigravity = result;
    }
    if (antigravity.status === "not_running" && !foreignIdeEmail) {
      const standaloneProcs = await (opts.discoverStandaloneImpl ? opts.discoverStandaloneImpl() : discoverAntigravityStandaloneProcesses());
      if (standaloneProcs.length > 0) {
        const firstApp = standaloneProcs[0];
        antigravity = {
          status: "unreachable",
          reason: "app_standalone_no_csrf",
          appVersion: firstApp.version ?? null,
          pid: firstApp.pid,
          port: null,
          method: "StandaloneApp",
          accountEmail: null,
          models: [],
        };
      }
    }
  }

  const delta = computePoolDelta(state.prevModels, antigravity.models);
  if (antigravity.models.length > 0) {
    state.prevModels = antigravity.models;
    const avg = Number((antigravity.models.reduce((s, m) => s + m.remainingPct, 0) / antigravity.models.length).toFixed(1));
    state.historyPct.push(avg);
    if (state.historyPct.length > 24) state.historyPct.shift();
    if (delta.dropPct > 0) state.stats.localDropEvents += 1;
  }

  const otel = await readGeminiTelemetryDelta(opts.otelFile, state.otelOffset);
  state.otelOffset = otel.nextOffset;
  state.stats.geminiRequests += otel.requestCount;
  state.stats.geminiTokens += otel.totalTokens;

  const configDir = dirname(opts.configPath || defaultAgentConfigPath());
  const telemetryPath = state.telemetryPath || join(configDir, "agy-telemetry.json");
  const filterLedgerPath = opts.filterLedgerPath || join(configDir, "account-filter.json");
  const scanCachePath = opts.scanCachePath !== undefined
    ? opts.scanCachePath
    : (opts.demo || opts.agyPaths ? "" : join(configDir, "scan-cache.json"));
  if (!opts.demo && scanCachePath && !state.scanCacheLoaded) {
    state.scanCacheLoaded = true;
    if (!(state.transcriptCache instanceof Map) || state.transcriptCache.size === 0) {
      state.transcriptCache = loadScanCache(scanCachePath);
    }
  }
  const hookState = opts.demo ? { daily: {}, foreignSessions: {}, lastEmail: null, lastObservedEmail: null, lastObservedAt: null } : loadHookTelemetry(telemetryPath);
  const hookObservedEmail = typeof hookState.lastObservedEmail === "string" && hookState.lastObservedEmail.includes("@")
    ? hookState.lastObservedEmail.trim().toLowerCase()
    : null;
  const hookObservedMs = typeof hookState.lastObservedAt === "string" ? Date.parse(hookState.lastObservedAt) : Number.NaN;
  const hookObservedRecent = Boolean(
    hookObservedEmail
    && Number.isFinite(hookObservedMs)
    && Math.abs(calibratedNow.getTime() - hookObservedMs) <= 5 * 60_000,
  );
  // Keep trusting lastObservedEmail for 24h so a foreign account switch never "forgets" after 5 minutes and reverts to an older lastEmail
  const hookObservedValid = Boolean(
    hookObservedEmail
    && Number.isFinite(hookObservedMs)
    && Math.abs(calibratedNow.getTime() - hookObservedMs) <= 24 * 3600_000,
  );
  const hookAccountSwitched = Boolean(hookObservedRecent && hookObservedEmail !== state.lastObservedHookEmail);
  if (hookObservedRecent) state.lastObservedHookEmail = hookObservedEmail;

  const monoNow = performance.now();
  const shouldRefreshAgyQuota = !opts.demo
    && (hookAccountSwitched || !state.lastAgyQuotaMono || monoNow < state.lastAgyQuotaMono || monoNow - state.lastAgyQuotaMono >= 60_000);

  const foreignSessionIds = new Set(Object.keys(hookState.foreignSessions || {}));
  const agyPaths = opts.agyPaths || defaultAgyStatePaths();
  const resolveLocalAccounts = () => {
    if (opts.demo) return Promise.resolve({ desktopApp: null, ide: null, cli: null, primary: null });
    if (opts.localAccounts && typeof opts.localAccounts === "object") return Promise.resolve(opts.localAccounts);
    if (opts.agyPaths) return Promise.resolve({ desktopApp: null, ide: null, cli: null, primary: null });
    return detectLocalAccountsBySurface({ expectedAccount: opts.account || "" }).catch(() => ({ desktopApp: null, ide: null, cli: null, primary: null }));
  };
  // Advance lastAgyQuotaMono up front and bound quota refresh with an independent soft timeout so a slow/hung
  // `agy usage --json` subprocess NEVER stalls token scanning or remote heartbeat ingestion into a 25s watchdog loop.
  if (shouldRefreshAgyQuota) {
    state.lastAgyQuotaMono = monoNow;
  }
  const runBoundedQuotaRefresh = () => {
    if (!shouldRefreshAgyQuota) return Promise.resolve(state.agyQuota);
    const softTimeoutMs = Number(opts.quotaSoftTimeoutMs) > 0 ? Number(opts.quotaSoftTimeoutMs) : AGY_QUOTA_SOFT_TIMEOUT_MS;
    const queryFn = typeof opts.queryAgyQuotaImpl === "function"
      ? opts.queryAgyQuotaImpl
      : () => queryAgyCliUsage(opts.agyBinaries);
    let timer = null;
    return Promise.race([
      Promise.resolve().then(queryFn).catch(() => null),
      new Promise((resolveTimeout) => {
        timer = setTimeout(() => {
          resolveTimeout(
            state.agyQuota?.buckets?.length
              ? state.agyQuota
              : { status: "unavailable", binary: null, accountEmail: null, buckets: [], error: `quota refresh timed out (${softTimeoutMs}ms)` },
          );
        }, softTimeoutMs);
        timer.unref?.();
      }),
    ]).finally(() => {
      if (timer) clearTimeout(timer);
    });
  };
  const [agyProcs, agyActivity, agyQuotaResult, transcriptTokens, localAccounts] = await Promise.all([
    opts.demo ? Promise.resolve([{ pid: 17427, command: "agy" }]) : discoverAgyCliProcesses(),
    probeAgyCliActivity(agyPaths, state.agyFileSizes, calibratedNow),
    runBoundedQuotaRefresh(),
    opts.demo
      ? Promise.resolve({ daily: {}, minutesByDay: {}, bySurface: {}, totalTokens: 0, freshTokens: 0, cacheReadTokens: 0, fileCount: 0, nextCache: state.transcriptCache || new Map(), cacheDirty: false })
      : probeAgyTranscriptTokens(agyPaths, state.transcriptCache, calibratedNow, {
          excludedSessionIds: foreignSessionIds,
          expectedAccount: opts.account || "",
        }),
    resolveLocalAccounts(),
  ]);
  if (shouldRefreshAgyQuota) {
    state.lastAgyQuotaMono = performance.now();
    if (agyQuotaResult) state.agyQuota = agyQuotaResult;
  }

  state.agyFileSizes = agyActivity.nextSizes;
  state.transcriptCache = transcriptTokens.nextCache;
  if (!opts.demo && scanCachePath && transcriptTokens.cacheDirty) {
    saveScanCache(scanCachePath, transcriptTokens.nextCache);
  }
  state.stats.agyTurns += agyActivity.turnsDelta;
  state.stats.agyBytes += agyActivity.bytesDelta;

  const hookDailyRaw = hookState.daily && typeof hookState.daily === "object" ? hookState.daily : {};
  const hookEmail = typeof hookState.lastEmail === "string" && hookState.lastEmail.includes("@") ? hookState.lastEmail.trim().toLowerCase() : null;
  const rawQuotaEmail = state.agyQuota?.accountEmail || null;
  const cliActiveEmail = rawQuotaEmail || (hookObservedValid ? hookObservedEmail : null) || localAccounts?.cli || hookEmail || null;
  const skipCliForForeignAccount = Boolean(opts.account && cliActiveEmail && cliActiveEmail !== opts.account);

  let agyQuota = state.agyQuota || { status: "unavailable", binary: null, buckets: [] };
  // Passive statusLine quota fallback (zero-latency, zero-subprocess): if `agy usage --json` is unavailable/timed out
  // and the active CLI account is NOT foreign, reuse fresh quota buckets captured passively within the last 6 hours.
  if (
    !skipCliForForeignAccount
    && (!Array.isArray(agyQuota.buckets) || agyQuota.buckets.length === 0)
    && hookState.lastQuota
    && Array.isArray(hookState.lastQuota.buckets)
    && hookState.lastQuota.buckets.length > 0
  ) {
    const qObsMs = Date.parse(hookState.lastQuota.observedAt || "");
    const qEmail = typeof hookState.lastQuota.email === "string" ? hookState.lastQuota.email.trim().toLowerCase() : null;
    const qFresh = Number.isFinite(qObsMs) && Math.abs(calibratedNow.getTime() - qObsMs) <= 6 * 3600_000;
    const qAccountOk = !opts.account || !qEmail || qEmail === opts.account;
    if (qFresh && qAccountOk) {
      agyQuota = {
        ...agyQuota,
        status: "connected",
        binary: agyQuota.binary || "statusline-hook",
        accountEmail: agyQuota.accountEmail || qEmail,
        buckets: hookState.lastQuota.buckets,
        error: null,
      };
    }
  }
  const effectiveDelta = antigravity.models.length > 0 ? delta : computePoolDelta(state.prevAgyModels, agyQuota.buckets);
  if (agyQuota.buckets.length > 0) {
    state.prevAgyModels = agyQuota.buckets;
    if (antigravity.models.length === 0 && effectiveDelta.dropPct > 0) {
      state.stats.localDropEvents += 1;
    }
  }

  const desktopAppActiveEmail = localAccounts?.desktopApp || antigravity.accountEmail || null;
  const ideActiveEmail = antigravity.accountEmail || localAccounts?.ide || foreignIdeEmail || null;

  // Backfill Antigravity 2.0 Desktop App / IDE accountEmail when standalone mode lacks --csrf_token RPC
  if (!opts.demo && !antigravity.accountEmail) {
    const guiEmail = desktopAppActiveEmail || ideActiveEmail;
    if (guiEmail && (!opts.account || guiEmail === opts.account)) {
      antigravity = { ...antigravity, accountEmail: guiEmail };
    }
  }

  // Strictly isolate native surfaces: a foreign account on one surface (e.g. CLI) must NEVER be projected onto
  // an unrelated native surface (e.g. Desktop App or IDE) whose own account was not observed as foreign.
  const nativeEmails = [desktopAppActiveEmail, ideActiveEmail, cliActiveEmail].filter(Boolean);
  const anyNativeMatchesFamily = Boolean(opts.account && nativeEmails.includes(opts.account));
  const hostedFallbackEmail = anyNativeMatchesFamily
    ? opts.account
    : (cliActiveEmail || desktopAppActiveEmail || ideActiveEmail || null);
  const detectedActiveEmail = anyNativeMatchesFamily
    ? opts.account
    : (antigravity.accountEmail
      || desktopAppActiveEmail
      || (foreignIdeEmail && agyProcs.length === 0 && !cliActiveEmail ? foreignIdeEmail : null)
      || cliActiveEmail
      || ideActiveEmail
      || foreignIdeEmail
      || null);
  const activeEmailBySurface = {
    desktopApp: desktopAppActiveEmail,
    ide: ideActiveEmail,
    cli: cliActiveEmail,
    orca: hostedFallbackEmail,
    t3code: hostedFallbackEmail,
    acp: hostedFallbackEmail,
  };

  const currentLedger = state.accountFilterLedger || (opts.demo ? null : loadAccountFilterLedger(filterLedgerPath));
  const filterResult = opts.demo
    ? {
        isForeign: false,
        daily: {},
        minutesByDay: {},
        freshTokens: 0,
        cacheReadTokens: 0,
        ledger: currentLedger,
        dirty: false,
      }
    : applyForeignAccountFilter(currentLedger, {
        expectedAccount: opts.account || "",
        activeEmail: detectedActiveEmail,
        activeEmailBySurface,
        rawDaily: transcriptTokens.daily || {},
        rawMinutesByDay: transcriptTokens.minutesByDay || {},
        rawBySurface: transcriptTokens.bySurface || null,
        now: calibratedNow,
      });
  if (!opts.demo && filterResult.ledger) {
    state.accountFilterLedger = filterResult.ledger;
    if (filterResult.dirty) {
      saveAccountFilterLedger(filterLedgerPath, filterResult.ledger);
    }
  }

  const skipTranscriptForForeignAccount = filterResult.isForeign;
  const transcriptDaily = skipTranscriptForForeignAccount ? {} : (filterResult.daily || {});
  const transcriptMinutesByDay = skipTranscriptForForeignAccount ? {} : (filterResult.minutesByDay || {});
  const hookDaily = skipCliForForeignAccount ? {} : hookDailyRaw;
  const filteredAgyQuotas = skipCliForForeignAccount ? [] : agyQuota.buckets;

  const demoTokenSeries = [42_000_000, 118_500_000, 64_200_000, 95_800_000, 38_400_000, 146_000_000, 182_300_000];
  const byDate = new Map(agyActivity.dailyActivity30.map((d) => [d.date, { ...d, tokens: 0 }]));
  if (!opts.demo) {
    for (const key of new Set([...Object.keys(transcriptDaily), ...Object.keys(hookDaily)])) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(key)) continue;
      if (!byDate.has(key)) {
        byDate.set(key, { date: key, sessions: 0, bytes: 0, tokens: 0 });
      }
    }
  }
  const orderedDaily = [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date)).slice(-31);
  const dailyWithTokens = orderedDaily.map((d, idx, arr) => {
    if (opts.demo) {
      const fromEnd = arr.length - 1 - idx;
      const demoIdx = demoTokenSeries.length - 1 - fromEnd;
      const tokens = demoIdx >= 0 ? demoTokenSeries[demoIdx] : 0;
      const sessions = demoIdx >= 0 ? [8, 22, 14, 19, 9, 27, 31][demoIdx] : 0;
      return { ...d, sessions, tokens };
    }
    return {
      ...d,
      sessions: Math.min(10_000, Math.max(0, Math.round(Number(d.sessions ?? 0)))),
      bytes: Math.min(10_000_000_000, Math.max(0, Math.round(Number(d.bytes ?? 0)))),
      tokens: Math.min(100_000_000_000, Math.max(
        0,
        Math.round(Number(transcriptDaily[d.date]?.totalTokens ?? 0)),
        Math.round(Number(hookDaily[d.date]?.totalTokens ?? 0)),
      )),
    };
  });
  const totalHookTokens = dailyWithTokens.reduce((sum, d) => sum + d.tokens, 0);

  const effectiveModels = antigravity.models.length > 0 ? antigravity.models : filteredAgyQuotas;
  const rawWeeklyCycle = computeGeminiWeeklyCycle(effectiveModels, calibratedNow);
  let weeklyCycle = null;
  if (rawWeeklyCycle) {
    const startDayRowTokens = dailyWithTokens.find((d) => d.date === rawWeeklyCycle.startDate)?.tokens ?? 0;
    let startDayTokens = startDayRowTokens;
    if (!opts.demo) {
      const transcriptStartTokens = skipTranscriptForForeignAccount
        ? 0
        : sumTokensOnDaySince(transcriptMinutesByDay, rawWeeklyCycle.startDate, rawWeeklyCycle.startMs);
      const hookStartTokens = skipCliForForeignAccount
        ? 0
        : sumHookRecentMinutesOnDaySince(hookState.recentMinutes, rawWeeklyCycle.startDate, rawWeeklyCycle.startMs);
      startDayTokens = Math.min(
        100_000_000_000,
        Math.max(0, Math.min(startDayRowTokens, Math.max(transcriptStartTokens, hookStartTokens))),
      );
    }
    weeklyCycle = {
      startAt: rawWeeklyCycle.startAt,
      resetAt: rawWeeklyCycle.resetAt,
      startDate: rawWeeklyCycle.startDate,
      startDayTokens,
    };
  }

  const agyCli = {
    status: agyProcs.length > 0 ? "running" : agyQuota.status === "connected" || agyActivity.totalSessions > 0 ? "idle" : "not_found",
    pids: agyProcs.map((p) => p.pid),
    quotaStatus: agyQuota.status,
    quotaError: agyQuota.error ?? null,
    quotaSource: agyQuota.binary ? "agy usage --json" : null,
    accountEmail: cliActiveEmail,
    quotas: filteredAgyQuotas,
    totalSessions: Math.min(100_000, Math.max(0, agyActivity.totalSessions)),
    activeSessionsToday: Math.min(10_000, Math.max(0, agyActivity.activeSessionsToday)),
    lastActivityAt: agyActivity.lastActivityAt,
    dailyActivity30: dailyWithTokens,
    weeklyCycle,
  };

  const snapshot = {
    memberName: sanitizeSafeText(opts.member, 80, "device"),
    deviceName: sanitizeSafeText(opts.deviceName || opts.member, 60, "device"),
    deviceId: DEVICE_ID_RE.test(String(opts.deviceId || "").trim().toLowerCase())
      ? String(opts.deviceId).trim().toLowerCase()
      : null,
    familyAccount: opts.account || antigravity.accountEmail || agyCli.accountEmail || null,
    platform: sanitizeSafeText(`${process.platform}/${process.arch}`, 40, "unknown"),
    agentVersion: parseSemverTag(opts.runningVersion) || readLocalVersion(),
    updatedAt: nowIso,
    endpoint: opts.endpoint || null,
    geminiTelemetryPath: opts.otelFile || null,
    antigravity,
    agyCli,
    delta: effectiveDelta,
    stats: {
      ...state.stats,
      agyHookTokens: totalHookTokens,
      freshTokens: skipTranscriptForForeignAccount ? 0 : filterResult.freshTokens,
      cacheReadTokens: skipTranscriptForForeignAccount ? 0 : filterResult.cacheReadTokens,
    },
    historyPct: [...state.historyPct],
    sync: state.sync ? { ...state.sync } : { status: "local_only", lastSuccessAt: null, lastError: null },
  };

  if (!opts.demo && opts.endpoint && opts.token) {
    const syncResult = await pushRemoteSnapshot(opts.endpoint, opts.token, snapshot, {
      agyTurnsDelta: Math.min(10_000, Math.max(0, agyActivity.turnsDelta)),
      agyBytesDelta: Math.min(1_000_000_000, Math.max(0, agyActivity.bytesDelta)),
      geminiRequestsDelta: Math.min(10_000, Math.max(0, otel.requestCount)),
      geminiTokensDelta: Math.min(100_000_000, Math.max(0, otel.totalTokens)),
      hookTokensTotal: totalHookTokens,
      effectiveModels,
      fetchImpl: opts.fetchImpl,
    });
    if (syncResult.status === "ok" && typeof syncResult.clockOffsetMs === "number" && Number.isFinite(syncResult.clockOffsetMs)) {
      state.serverClockOffsetMs = Math.abs(syncResult.clockOffsetMs) >= 15_000 ? syncResult.clockOffsetMs : 0;
    }
    const publicSync = {
      status: syncResult.status,
      lastSuccessAt: syncResult.status === "ok" ? syncResult.lastSuccessAt : (state.sync?.lastSuccessAt ?? null),
      lastError: syncResult.lastError,
    };
    state.sync = publicSync;
    snapshot.sync = { ...publicSync };
    if (syncResult.latestAgentVersion && typeof opts.onRemoteVersion === "function") {
      void Promise.resolve(opts.onRemoteVersion(syncResult.latestAgentVersion)).catch(() => {});
    }
  }

  state.lastSampleMono = performance.now();
  state.latest = snapshot;
  return snapshot;
}

async function pushRemoteSnapshot(endpoint, token, snapshot, intervalDelta) {
  const models = intervalDelta.effectiveModels ?? snapshot.antigravity.models;
  const modelsDigest = models.map((m) => `${m.modelId}:${m.remainingPct}`).join(",");
  const weeklyDigest = snapshot.agyCli.weeklyCycle
    ? `${snapshot.agyCli.weeklyCycle.startAt}:${snapshot.agyCli.weeklyCycle.startDayTokens}`
    : "";
  const agyDigest = `${snapshot.agyCli.status}:${snapshot.agyCli.activeSessionsToday}:${intervalDelta.agyTurnsDelta}:${intervalDelta.hookTokensTotal ?? 0}:${weeklyDigest}`;
  const otelDigest = `${intervalDelta.geminiRequestsDelta}:${intervalDelta.geminiTokensDelta}`;
  const payload = {
    memberName: snapshot.memberName,
    ...(snapshot.deviceName ? { deviceName: snapshot.deviceName } : {}),
    ...(snapshot.deviceId ? { deviceId: snapshot.deviceId } : {}),
    familyAccount: snapshot.familyAccount,
    platform: snapshot.platform,
    agentVersion: snapshot.agentVersion,
    reportedAt: snapshot.updatedAt,
    idempotencyKey: buildIdempotencyKey(snapshot.deviceId || snapshot.memberName, snapshot.updatedAt, `${snapshot.agentVersion || ""}|${modelsDigest}|${agyDigest}|${otelDigest}`),
    antigravity: {
      status: snapshot.antigravity.status,
      accountEmail: snapshot.antigravity.accountEmail,
      models: snapshot.antigravity.models,
    },
    agyCli: {
      status: snapshot.agyCli.status,
      quotaStatus: snapshot.agyCli.quotaStatus,
      accountEmail: snapshot.agyCli.accountEmail,
      quotas: snapshot.agyCli.quotas,
      activeSessionsToday: snapshot.agyCli.activeSessionsToday,
      totalSessions: snapshot.agyCli.totalSessions,
      lastActivityAt: snapshot.agyCli.lastActivityAt,
      dailyActivity30: snapshot.agyCli.dailyActivity30,
      ...(snapshot.agyCli.weeklyCycle ? { weeklyCycle: snapshot.agyCli.weeklyCycle } : {}),
    },
    delta: {
      poolDropPct: snapshot.delta.dropPct,
      agyTurns: intervalDelta.agyTurnsDelta,
      agyBytes: intervalDelta.agyBytesDelta,
      geminiRequests: intervalDelta.geminiRequestsDelta,
      geminiTokens: intervalDelta.geminiTokensDelta,
    },
  };

  try {
    const fetchFn = intervalDelta.fetchImpl || fetch;
    const localBeforeMs = Date.now();
    const res = await fetchWithSystemProxy(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(payload),
      timeoutMs: 8000,
      fetchImpl: fetchFn,
    });
    const localAfterMs = Date.now();
    const rttMs = Math.max(0, localAfterMs - localBeforeMs);
    const localMidMs = Math.round((localBeforeMs + localAfterMs) / 2);
    const bodyData = await res.json().catch(() => null);
    const serverMs = parseServerTimeMs(bodyData, res.headers?.get?.("date"));
    const clockOffsetMs = res.ok && serverMs !== null && rttMs < 3000 ? serverMs - localMidMs : null;
    const latestAgentVersion = parseSemverTag(bodyData?.latestAgentVersion);
    if (!res.ok) {
      const msg = `HTTP ${res.status}`;
      console.warn(`[agy-monitor] Remote ingest returned ${msg}`);
      return { status: "error", lastSuccessAt: null, lastError: msg, clockOffsetMs: null, latestAgentVersion };
    }
    const successIso = serverMs !== null ? new Date(serverMs).toISOString() : new Date(localAfterMs).toISOString();
    return { status: "ok", lastSuccessAt: successIso, lastError: null, clockOffsetMs, latestAgentVersion };
  } catch (err) {
    console.warn(`[agy-monitor] Remote ingest unreachable: ${err.message}`);
    return { status: "error", lastSuccessAt: null, lastError: err.message, clockOffsetMs: null, latestAgentVersion: null };
  }
}

export function runWithWatchdog(taskFn, timeoutMs = SAMPLE_WATCHDOG_MS) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error(`Sample timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref?.();
    Promise.resolve()
      .then(taskFn)
      .then(
        (res) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(res);
        },
        (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        },
      );
  });
}

export async function startUiServer(state, port, allowEphemeralFallback = false, onUninstall, onUpgrade, versionOpts = {}) {
  const html = await readFile(join(__dirname, "dashboard.html"), "utf8");
  const startedAt = state.startedAt || new Date().toISOString();
  const currentVersion = versionOpts.currentVersion || readLocalVersion();
  const checkVersionFn = versionOpts.checkVersionFn
    || (() => checkRemoteVersion({ currentVersion, serverOrigin: state.serverOrigin || "" }));
  let versionInfo = { current: currentVersion, latest: null, updateAvailable: false, source: null, checkedAt: null };
  let lastVersionCheckMs = 0;
  let lastVersionCheckSucceeded = false;
  let versionCheckInflight = null;
  const refreshVersion = (force = false) => {
    const now = Date.now();
    const minInterval = force
      ? VERSION_FORCE_MIN_INTERVAL_MS
      : lastVersionCheckSucceeded
        ? VERSION_CACHE_TTL_MS
        : VERSION_FAIL_RETRY_MS;
    if (lastVersionCheckMs > 0 && now - lastVersionCheckMs < minInterval) {
      return Promise.resolve(versionInfo);
    }
    if (!versionCheckInflight) {
      versionCheckInflight = Promise.resolve(checkVersionFn())
        .then((res) => {
          if (res && typeof res === "object") {
            versionInfo = { ...versionInfo, ...res, current: currentVersion };
            lastVersionCheckSucceeded = Boolean(res.latest);
          } else {
            lastVersionCheckSucceeded = false;
          }
          lastVersionCheckMs = Date.now();
          return versionInfo;
        })
        .catch(() => {
          lastVersionCheckSucceeded = false;
          lastVersionCheckMs = Date.now();
          return versionInfo;
        })
        .finally(() => {
          versionCheckInflight = null;
        });
    }
    return versionCheckInflight;
  };
  if (!versionOpts.skipInitialCheck) {
    void refreshVersion(false);
  }
  const isUpgrading = () => Boolean(state.upgrading);
  const setUpgrading = (v) => { state.upgrading = v; };
  const isValidLocalMutation = (req) => {
    const origin = req.headers.origin;
    const host = req.headers.host;
    const localHeader = req.headers["x-agy-local"];
    return Boolean(localHeader === "1" && origin && host && isAllowedLoopbackHost(host) && origin === `http://${host}`);
  };
  const createAppServer = () => createServer((req, res) => {
    if (!isAllowedLoopbackHost(req.headers.host)) {
      res.writeHead(403, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: "Forbidden host" }));
      return;
    }
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (req.method === "GET" && url.pathname === "/api/local-status") {
      if (typeof versionOpts.onStaleRequest === "function") {
        const staleThresholdMs = Number(versionOpts.staleThresholdMs) > 0 ? Number(versionOpts.staleThresholdMs) : 45_000;
        const lastMono = typeof state.lastSampleMono === "number" ? state.lastSampleMono : null;
        const isStaleByMono = lastMono !== null
          ? (performance.now() < lastMono || performance.now() - lastMono >= staleThresholdMs)
          : (() => {
              const lastUpdatedMs = Date.parse(state.latest?.updatedAt || "");
              return !Number.isFinite(lastUpdatedMs) || Date.now() - lastUpdatedMs >= staleThresholdMs;
            })();
        if (isStaleByMono) {
          void Promise.resolve(versionOpts.onStaleRequest()).catch(() => {});
        }
      }
      const forceCheck = url.searchParams.get("checkUpdate") === "1";
      const respond = (ver) => {
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        const liveSnapshot = overlayLiveHookTelemetry(state.latest, state.telemetryPath, state.account);
        res.end(JSON.stringify({ startedAt, version: ver, ...liveSnapshot }));
      };
      if (forceCheck) {
        void refreshVersion(true).then(respond);
      } else {
        void refreshVersion(false);
        respond(versionInfo);
      }
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/upgrade") {
      if (!isValidLocalMutation(req)) {
        res.writeHead(403, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "Forbidden" }));
        return;
      }
      if (isUpgrading()) {
        res.writeHead(409, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "正在更新中，请稍候" }));
        return;
      }
      if (typeof onUpgrade !== "function") {
        res.writeHead(501, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "当前模式不支持一键更新" }));
        return;
      }
      const forceUpgrade = url.searchParams.get("force") === "1";
      setUpgrading(true);
      Promise.resolve(forceUpgrade ? versionInfo : refreshVersion(true))
        .then((ver) => {
          if (!forceUpgrade && !ver?.updateAvailable) {
            setUpgrading(false);
            res.writeHead(200, {
              ...SECURITY_HEADERS,
              "Content-Type": "application/json; charset=utf-8",
              "Cache-Control": "no-store",
            });
            res.end(JSON.stringify({ ok: true, skipped: true, reason: "up_to_date", version: ver }));
            return null;
          }
          return Promise.resolve(onUpgrade(ver?.latest || "")).then((result) => {
            res.writeHead(200, {
              ...SECURITY_HEADERS,
              "Content-Type": "application/json; charset=utf-8",
              "Cache-Control": "no-store",
            });
            const { afterResponse, ...publicResult } = result || {};
            res.end(JSON.stringify({ ok: true, ...publicResult }));
            if (typeof afterResponse === "function") {
              setTimeout(() => {
                Promise.resolve(afterResponse()).catch((err) => {
                  setUpgrading(false);
                  console.warn(`[agy-monitor] Restart after upgrade failed: ${err?.message || err}`);
                });
              }, 150);
            } else {
              setUpgrading(false);
            }
            return null;
          });
        })
        .catch((err) => {
          setUpgrading(false);
          res.writeHead(500, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ ok: false, error: err?.message || "更新失败" }));
        });
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/uninstall") {
      if (!isValidLocalMutation(req)) {
        res.writeHead(403, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "Forbidden" }));
        return;
      }
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify({ ok: true }));
      if (typeof onUninstall === "function") {
        setTimeout(() => {
          void onUninstall();
        }, 80);
      }
      return;
    }
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(html);
      return;
    }
    res.writeHead(404, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
  });

  const listenOnPort = (targetPort) => new Promise((resolve, reject) => {
    const srv = createAppServer();
    srv.once("error", reject);
    srv.listen(targetPort, "127.0.0.1", () => {
      srv.removeListener("error", reject);
      resolve(srv);
    });
  });

  for (let attempt = 0; attempt < 4; attempt += 1) {
    try {
      return await listenOnPort(port);
    } catch (err) {
      if (err?.code === "EADDRINUSE" && port !== 0 && attempt < 3 && allowEphemeralFallback) {
        await new Promise((r) => setTimeout(r, 400));
        continue;
      }
      if (allowEphemeralFallback && err?.code === "EADDRINUSE" && port !== 0) {
        console.warn(`[agy-monitor] 端口 ${port} 已被占用，自动切换至空闲端口继续运行`);
        return await listenOnPort(0);
      }
      throw err;
    }
  }
}

async function runDoctor(opts) {
  const major = Number(process.versions.node.split(".")[0]);
  const paths = defaultAgyStatePaths();
  const dirChecks = await Promise.all(paths.conversationDirs.map(async (dir) => {
    try {
      await access(dir);
      return { dir, exists: true };
    } catch {
      return { dir, exists: false };
    }
  }));

  const [agProcs, standaloneProcs, agyProcs, agyActivity, agyQuota, localAccounts, tokenProbe] = await Promise.all([
    discoverAntigravityProcesses(),
    discoverAntigravityStandaloneProcesses(),
    discoverAgyCliProcesses(),
    probeAgyCliActivity(paths, new Map()),
    queryAgyCliUsage(),
    detectLocalAccountsBySurface({ expectedAccount: opts.account || "" }).catch(() => ({ desktopApp: null, ide: null, cli: null, primary: null })),
    probeAgyTranscriptTokens(paths, new Map(), new Date(), { expectedAccount: opts.account || "" }).catch(() => ({ totalTokens: 0, fileCount: 0, bySurface: {} })),
  ]);

  const maskEmail = (email) => {
    if (!email || !email.includes("@")) return null;
    const [local, domain] = email.split("@");
    return `${local.slice(0, 2)}***@${domain}`;
  };
  const tokenBySurface = {};
  for (const [surface, data] of Object.entries(tokenProbe.bySurface || {})) {
    tokenBySurface[surface] = Object.values(data.daily || {}).reduce((sum, d) => sum + Number(d?.totalTokens || 0), 0);
  }

  const standaloneNoQuotaHint = standaloneProcs.length > 0 && agProcs.length === 0 && agyQuota.status !== "connected"
    ? "已检测到运行中的 Antigravity 2.0 桌面版（Token 消耗可通过 .db/transcript.jsonl 正常统计），但新版 App 不再在命令行暴露 --csrf_token；如需 5h/每周配额窗口与自动邮箱识别，请安装并登录官方 agy CLI。"
    : null;

  const report = {
    nodeVersion: process.versions.node,
    nodeSupported: major >= 20,
    platform: `${process.platform}/${process.arch}`,
    familyAccount: opts.account ? maskEmail(opts.account) : null,
    localAccountsBySurface: {
      desktopApp: maskEmail(localAccounts.desktopApp),
      ide: maskEmail(localAccounts.ide),
      cli: maskEmail(localAccounts.cli),
    },
    agyCliProcesses: agyProcs.map((p) => p.pid),
    agyCliQuotaStatus: agyQuota.status,
    agyCliBinary: agyQuota.binary,
    agyCliQuotaError: agyQuota.error ?? null,
    agyCliQuotas: agyQuota.buckets,
    agyConversationDirs: dirChecks,
    agyTotalSessions: agyActivity.totalSessions,
    agyActiveToday: agyActivity.activeSessionsToday,
    agyLastActivityAt: agyActivity.lastActivityAt,
    scannedTokenSessions: tokenProbe.fileCount,
    scannedTotalTokens: tokenProbe.totalTokens,
    scannedTokensBySurface: tokenBySurface,
    antigravityIdeProcesses: agProcs.map((p) => ({ pid: p.pid, ports: p.ports })),
    antigravityStandaloneProcesses: standaloneProcs.map((p) => ({ pid: p.pid, version: p.version, mode: p.mode })),
    ...(standaloneNoQuotaHint ? { hint: standaloneNoQuotaHint } : {}),
    geminiOtelConfigured: Boolean(opts.otelFile),
    remoteConfigured: Boolean(opts.endpoint && opts.token),
  };
  console.log(JSON.stringify(report, null, 2));
}

async function main() {
  const major = Number(process.versions.node.split(".")[0]);
  if (major < 20) {
    console.error(`[agy-monitor] 需要 Node.js >= 20（当前 ${process.versions.node}），推荐 Node.js 22/24`);
    process.exit(1);
  }

  const opts = parseArgs();
  if (opts.doctor) {
    await runDoctor(opts);
    return;
  }

  const runningVersion = readLocalVersion();
  opts.runningVersion = runningVersion;
  const state = {
    prevModels: [],
    prevAgyModels: [],
    agyQuota: null,
    lastAgyQuotaMono: 0,
    lastSampleMono: 0,
    serverClockOffsetMs: 0,
    otelOffset: 0,
    agyFileSizes: new Map(),
    transcriptCache: new Map(),
    historyPct: [],
    stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
    sync: opts.endpoint && opts.token
      ? { status: "pending", lastSuccessAt: null, lastError: null }
      : { status: "local_only", lastSuccessAt: null, lastError: null },
    latest: null,
    startedAt: new Date().toISOString(),
    serverOrigin: opts.endpoint ? (() => { try { return new URL(opts.endpoint).origin; } catch { return ""; } })() : "",
    telemetryPath: join(dirname(opts.configPath), "agy-telemetry.json"),
    account: opts.account || "",
  };

  if (opts.once) {
    await runWithWatchdog(() => collectSample(state, opts), SAMPLE_WATCHDOG_MS);
    console.log(JSON.stringify(state.latest, null, 2));
    return;
  }

  let server = null;
  let timer = null;
  let autoUpdateTimer = null;
  let stopped = false;
  let sampleInFlight = false;
  let lastSampleStartMono = 0;
  const installDir = dirname(opts.configPath);
  const pidPath = join(installDir, "agent.pid");

  const cleanupPidFile = () => {
    try {
      const existing = readFileSync(pidPath, "utf8").trim();
      if (existing === String(process.pid)) rmSync(pidPath, { force: true });
    } catch {
      // Ignore missing pid file
    }
  };
  if (!opts.demo) {
    await mkdir(installDir, { recursive: true, mode: 0o700 }).catch(() => {});
    // Trim oversized daemon log (>5MB) on startup to prevent unbounded disk growth
    try {
      const logPath = join(installDir, "agent.log");
      const st = statSync(logPath);
      if (st.isFile() && st.size > 5 * 1024 * 1024) {
        const buf = readFileSync(logPath);
        writeFileSync(logPath, buf.subarray(Math.max(0, buf.length - 200 * 1024)));
      }
    } catch { /* ignore */ }
    try { writeFileSync(pidPath, `${process.pid}\n`, { encoding: "utf8", mode: 0o600 }); } catch { /* ignore */ }
    if (!opts.deviceId) {
      const savedCfg = loadSavedConfig(opts.configPath);
      const ensuredId = await ensurePersistentDeviceId(installDir, savedCfg);
      opts.deviceId = ensuredId;
      if (savedCfg && Object.keys(savedCfg).length > 0 && savedCfg.deviceId !== ensuredId) {
        try {
          writeFileSync(
            opts.configPath,
            JSON.stringify({ ...savedCfg, deviceId: ensuredId, ...(savedCfg.deviceName ? {} : { deviceName: opts.deviceName }) }, null, 2),
            { encoding: "utf8", mode: 0o600 },
          );
        } catch { /* ignore */ }
      }
    }
  }

  const closeUiServer = () => new Promise((resolveClose) => {
    if (!server) {
      resolveClose();
      return;
    }
    const srv = server;
    server = null;
    srv.close(() => resolveClose());
    srv.closeAllConnections?.();
    setTimeout(resolveClose, 500).unref();
  });

  const shutdown = () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    if (autoUpdateTimer) clearTimeout(autoUpdateTimer);
    cleanupPidFile();
    void closeUiServer().finally(() => process.exit(0));
  };

  const performRestart = async (dir) => {
    stopped = true;
    if (timer) clearTimeout(timer);
    if (autoUpdateTimer) clearTimeout(autoUpdateTimer);
    cleanupPidFile();
    await closeUiServer();
    try {
      await scheduleAgentRestart(dir);
    } catch (err) {
      console.warn(`[agy-monitor] Restart fallback exit: ${err?.message || err}`);
      setTimeout(() => process.exit(1), 500).unref();
    }
  };

  const triggerAutoUpdate = (hintedLatestVersion = null) => {
    if (stopped || opts.demo) return Promise.resolve();
    if (hintedLatestVersion && compareSemver(hintedLatestVersion, runningVersion) <= 0) {
      return Promise.resolve();
    }
    return runAutoUpdateCheck({
      currentVersion: runningVersion,
      serverOrigin: state.serverOrigin || "",
      installDir,
      hintedLatestVersion,
      state,
      restartFn: performRestart,
    }).catch((err) => {
      console.warn(`[agy-monitor] Auto-update check error: ${err?.message || err}`);
    });
  };

  if (!opts.demo) {
    opts.onRemoteVersion = (latestVer) => triggerAutoUpdate(latestVer);
  }

  const runBoundedSample = async () => {
    if (stopped) return;
    const monoNow = performance.now();
    if (sampleInFlight && monoNow >= lastSampleStartMono && monoNow - lastSampleStartMono < SAMPLE_WATCHDOG_MS + 5_000) return;
    sampleInFlight = true;
    lastSampleStartMono = monoNow;
    try {
      await runWithWatchdog(() => collectSample(state, opts), SAMPLE_WATCHDOG_MS);
    } catch (err) {
      console.warn(`[agy-monitor] Probe error: ${err?.message || err}`);
    } finally {
      sampleInFlight = false;
    }
  };

  if (!opts.noUi) {
    server = await startUiServer(
      state,
      opts.uiPort,
      !opts.uiPortExplicit,
      async () => {
        await runUninstaller(installDir, { fromSelf: true });
        shutdown();
      },
      async (targetVersion = "") => {
        const res = await runSelfUpgrade(installDir, { targetVersion });
        return {
          source: res.source,
          updatedCommits: res.updatedCommits,
          restarting: true,
          afterResponse: () => performRestart(installDir),
        };
      },
      {
        currentVersion: runningVersion,
        staleThresholdMs: Math.max(45_000, opts.intervalSec * 1500),
        onStaleRequest: runBoundedSample,
      },
    );
    const addr = server.address();
    const activePort = typeof addr === "object" && addr ? addr.port : opts.uiPort;
    console.log(`[agy-monitor] 本机看板已启动: http://127.0.0.1:${activePort}`);
  }
  console.log(
    `[agy-monitor] 设备 "${opts.member}" 守护运行中 · 每 ${opts.intervalSec}s 采样一次`
    + (opts.endpoint ? ` · 上报至 ${opts.endpoint}` : " · 仅本机模式")
    + (!opts.demo ? " · 已启用后台自动更新" : ""),
  );

  // Run initial sample after UI server and onRemoteVersion hook are ready, bounded by watchdog
  await runBoundedSample();

  // Single-flight recursive timer with watchdog prevents sleep/wake or hung sockets from ever stalling sync
  const scheduleNextSample = () => {
    if (stopped) return;
    timer = setTimeout(async () => {
      if (stopped) return;
      await runBoundedSample();
      scheduleNextSample();
    }, opts.intervalSec * 1000);
  };
  scheduleNextSample();

  if (!opts.demo) {
    const scheduleAutoUpdate = (delayMs) => {
      if (stopped) return;
      autoUpdateTimer = setTimeout(async () => {
        if (stopped) return;
        try {
          // Self-heal if disk version.json is already newer than runningVersion (e.g. files swapped but prior restart was interrupted)
          const diskVer = readLocalVersion(installDir);
          if (diskVer && compareSemver(diskVer, runningVersion) > 0) {
            console.log(`[agy-monitor] 检测到磁盘已就绪新版本 v${diskVer}（当前运行 v${runningVersion}），正在自动重启切换…`);
            await performRestart(installDir);
            return;
          }
          await triggerAutoUpdate(null);
        } finally {
          scheduleAutoUpdate(AUTO_UPDATE_INTERVAL_MS);
        }
      }, delayMs);
    };
    scheduleAutoUpdate(AUTO_UPDATE_INITIAL_DELAY_MS);
  }
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    const self = realpathSync(fileURLToPath(import.meta.url));
    const entry = realpathSync(resolve(process.argv[1]));
    return process.platform === "win32" ? self.toLowerCase() === entry.toLowerCase() : self === entry;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  main().catch((err) => {
    console.error(`[agy-monitor] Fatal: ${err.message}`);
    process.exit(1);
  });
}
