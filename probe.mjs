import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { access, open, readdir, stat } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import { basename, join } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

function execFileBounded(command, args, options = {}) {
  const timeoutMs = Number(options.timeout) > 0 ? Number(options.timeout) : 10_000;
  return new Promise((resolve, reject) => {
    let settled = false;
    const child = execFile(
      command,
      args,
      { ...options, timeout: timeoutMs, killSignal: "SIGKILL" },
      (err, stdout, stderr) => {
        if (settled) return;
        settled = true;
        clearTimeout(hardTimer);
        if (err) reject(err);
        else resolve({ stdout, stderr });
      },
    );
    // Guard against orphaned subprocesses inheriting stdout/stderr pipes after timeout on Linux/WSL2
    const hardTimer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // Process already exited
      }
      const err = new Error(`Command timed out after ${timeoutMs}ms`);
      err.code = "ETIMEDOUT";
      reject(err);
    }, timeoutMs + 1500);
    hardTimer.unref?.();
  });
}

const CSRF_TOKEN_RE = /--csrf_token(?:=|\s+)([^\s"']+)/;
const PORT_FLAG_RE = /--(?:https?_server_port|server_port|extension_server_port)(?:=|\s+)(\d+)/;
const IDE_VERSION_RE = /--override_ide_version(?:=|\s+)([^\s"']+)/;
const STANDALONE_AG_RE = /(?:--standalone\b|--subclient_type(?:=|\s+)hub\b|--read_host_bridge_token_from_stdin\b)/i;
// Match `agy` / `agy.exe` / `agy.cmd` as the actual executable (supports subcommands like `agy acp` and spaces inside dirs).
const AGY_EXEC_MATCH_RE = /^(?:"([^"]*?[/\\]agy(?:\.exe|\.cmd)?)"|([^\n]*?[/\\]agy(?:\.exe|\.cmd)?|agy(?:\.exe|\.cmd)?))(?:\s|$)/i;

export function parseStandaloneAntigravityLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return null;
  const match = trimmed.match(/^(\d+)\s+(.+)$/);
  if (!match) return null;
  const pid = Number(match[1]);
  const command = match[2];
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (!/language_server/i.test(command)) return null;
  if (CSRF_TOKEN_RE.test(command)) return null;
  if (!/antigravity/i.test(command) || !STANDALONE_AG_RE.test(command)) return null;
  const verMatch = command.match(IDE_VERSION_RE);
  return {
    pid,
    mode: "app_standalone_no_csrf",
    version: verMatch ? verMatch[1].slice(0, 32) : null,
  };
}

export function parseProcessLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return null;
  const match = trimmed.match(/^(\d+)\s+(.+)$/);
  if (!match) return null;
  const pid = Number(match[1]);
  const command = match[2];
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (!/language_server/i.test(command)) return null;
  const csrfMatch = command.match(CSRF_TOKEN_RE);
  if (!csrfMatch) return null;
  const portMatch = command.match(PORT_FLAG_RE);
  const hintedPort = portMatch ? Number(portMatch[1]) : 0;
  return {
    pid,
    csrfToken: csrfMatch[1],
    hintedPort: hintedPort > 0 && hintedPort <= 65535 ? hintedPort : null,
  };
}

export function parseListeningPorts(output) {
  const ports = new Set();
  for (const line of output.split(/\r?\n/)) {
    const match = line.match(/(?:127\.0\.0\.1|0\.0\.0\.0|\[::1\]|\[::\]|\*|localhost):(\d{2,5})\s*(?:\(LISTEN\)|$)/i)
      ?? line.match(/^\s*(\d{2,5})\s*$/);
    if (!match) continue;
    const port = Number(match[1]);
    if (port > 0 && port <= 65535) ports.add(port);
  }
  return [...ports];
}

async function discoverUnixProcesses() {
  const { stdout } = await execFileBounded("ps", ["-ww", "-eo", "pid=,args="], { timeout: 3000 });
  const candidates = [];
  for (const line of stdout.split(/\r?\n/)) {
    const parsed = parseProcessLine(line);
    if (parsed) candidates.push(parsed);
  }
  const lsofBins = process.platform === "darwin" ? ["/usr/sbin/lsof", "lsof"] : ["lsof", "/usr/sbin/lsof"];
  const results = [];
  for (const proc of candidates) {
    let ports = [];
    for (const lsofBin of lsofBins) {
      try {
        const { stdout: lsofOut } = await execFileBounded(
          lsofBin,
          ["-nP", "-iTCP", "-sTCP:LISTEN", "-a", "-p", String(proc.pid)],
          { timeout: 3000 },
        );
        ports = parseListeningPorts(lsofOut);
        if (ports.length) break;
      } catch {
        // Try next lsof candidate or fall back to hinted port
      }
    }
    if (!ports.length && proc.hintedPort) ports = [proc.hintedPort];
    if (ports.length) results.push({ pid: proc.pid, csrfToken: proc.csrfToken, ports });
  }
  return results;
}

async function discoverWindowsProcesses() {
  const script = [
    "$procs = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'language_server' -and $_.CommandLine -match '--csrf_token' };",
    "foreach ($p in $procs) {",
    "  $ports = (Get-NetTCPConnection -OwningProcess $p.ProcessId -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort) -join ',';",
    "  Write-Output \"$($p.ProcessId)|$ports|$($p.CommandLine)\";",
    "}",
  ].join(" ");
  const { stdout } = await execFileBounded("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], {
    timeout: 5000,
    windowsHide: true,
  });
  const results = [];
  for (const line of stdout.split(/\r?\n/)) {
    const parts = line.trim().split("|");
    if (parts.length < 3) continue;
    const pid = Number(parts[0]);
    const portList = parts[1]
      .split(",")
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    const parsed = parseProcessLine(`${pid} ${parts.slice(2).join("|")}`);
    if (!parsed) continue;
    const ports = portList.length ? portList : parsed.hintedPort ? [parsed.hintedPort] : [];
    if (ports.length) results.push({ pid, csrfToken: parsed.csrfToken, ports });
  }
  return results;
}

export async function discoverAntigravityProcesses(platform = process.platform) {
  try {
    if (platform === "win32") return await discoverWindowsProcesses();
    return await discoverUnixProcesses();
  } catch {
    return [];
  }
}

export async function discoverAntigravityStandaloneProcesses(platform = process.platform) {
  try {
    if (platform === "win32") {
      const script = [
        "$procs = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'language_server' -and $_.CommandLine -match 'antigravity' -and $_.CommandLine -notmatch '--csrf_token' };",
        "foreach ($p in $procs) { Write-Output \"$($p.ProcessId) $($p.CommandLine)\"; }",
      ].join(" ");
      const { stdout } = await execFileBounded("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], {
        timeout: 5000,
        windowsHide: true,
      });
      return stdout.split(/\r?\n/).map(parseStandaloneAntigravityLine).filter(Boolean);
    }
    const { stdout } = await execFileBounded("ps", ["-ww", "-eo", "pid=,args="], { timeout: 3000 });
    return stdout.split(/\r?\n/).map(parseStandaloneAntigravityLine).filter(Boolean);
  } catch {
    return [];
  }
}

export function extractAccountEmail(payload) {
  const email = payload?.userStatus?.email
    ?? payload?.userStatus?.userTier?.email
    ?? payload?.email
    ?? null;
  return typeof email === "string" && email.includes("@") ? email.trim().toLowerCase() : null;
}

function sanitizeContractText(raw, maxLen, fallback = "") {
  const cleaned = String(raw ?? "")
    .replace(/[\0\r\n]+/g, " ")
    .trim()
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

function normalizeResetIso(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

export function normalizeQuotaResponse(payload) {
  if (!payload || typeof payload !== "object") return [];
  const groupedBuckets = normalizeAgyUsagePayload(payload);
  if (groupedBuckets.length > 0) return groupedBuckets.slice(0, 16);

  const rawModels =
    payload.userStatus?.cascadeModelConfigData?.clientModelConfigs
    ?? payload.cascadeModelConfigData?.clientModelConfigs
    ?? payload.clientModelConfigs
    ?? payload.modelQuotas
    ?? payload.quotas
    ?? [];
  if (!Array.isArray(rawModels)) return [];

  const seen = new Map();
  for (const item of rawModels) {
    if (!item || typeof item !== "object") continue;
    const info = item.quotaInfo ?? item;
    let remainingPct;
    const rawFraction = info.remainingFraction ?? info.remaining_fraction;
    const rawPct = info.remainingPct;
    if (typeof rawFraction === "number" && Number.isFinite(rawFraction)) {
      remainingPct = rawFraction > 1 ? Math.min(100, Math.max(0, rawFraction)) : Math.min(100, Math.max(0, rawFraction * 100));
    } else if (typeof rawPct === "number" && Number.isFinite(rawPct)) {
      remainingPct = Math.min(100, Math.max(0, rawPct));
    } else {
      continue;
    }
    const roundedRemaining = Number(remainingPct.toFixed(1));
    const usedPct = Number((100 - roundedRemaining).toFixed(1));
    const rawLabel = [item.label, item.displayName, item.modelOrAlias?.model, item.modelId].find((v) => typeof v === "string" && v.trim());
    const label = sanitizeContractText(rawLabel, 80, "Unknown");
    const rawModelId = [item.modelOrAlias?.model, item.modelId, label].find((v) => typeof v === "string" && v.trim());
    const modelId = sanitizeContractText(rawModelId, 80, label);
    const resetAt = normalizeResetIso(info.resetTime ?? info.resetAt);

    if (!seen.has(label)) {
      seen.set(label, {
        modelId,
        label,
        remainingPct: roundedRemaining,
        usedPct,
        resetAt,
      });
      if (seen.size >= 16) break;
    }
  }
  return [...seen.values()];
}

function loopbackPostJson(scheme, hostname, port, path, headers, bodyText, timeoutMs = 2500) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      resolve(val);
    };
    const client = scheme === "https" ? https : http;
    const req = client.request({
      hostname,
      port,
      path,
      method: "POST",
      headers: {
        ...headers,
        "Content-Length": Buffer.byteLength(bodyText),
      },
      // Loopback language_server often uses an ephemeral self-signed local TLS cert.
      ...(scheme === "https" ? { rejectUnauthorized: false } : {}),
    }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
          done(null);
          return;
        }
        try {
          done(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch {
          done(null);
        }
      });
      res.on("close", () => done(null));
      res.on("error", () => done(null));
    });
    const hardTimer = setTimeout(() => {
      req.destroy();
      done(null);
    }, timeoutMs + 500);
    hardTimer.unref?.();
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      done(null);
    });
    req.on("error", () => done(null));
    req.write(bodyText);
    req.end();
  });
}

const IDE_RPC_BODY = JSON.stringify({
  metadata: {
    ideName: "antigravity",
    extensionName: "antigravity",
    locale: "en",
  },
});

async function postConnectRpc(port, csrfToken, method) {
  const path = `/exa.language_server_pb.LanguageServerService/${method}`;
  const headers = {
    "Content-Type": "application/json",
    "Connect-Protocol-Version": "1",
    "x-codeium-csrf-token": csrfToken,
  };
  for (const hostname of ["127.0.0.1", "::1"]) {
    for (const scheme of ["https", "http"]) {
      const json = await loopbackPostJson(scheme, hostname, port, path, headers, IDE_RPC_BODY, 1800);
      if (!json) continue;
      const models = normalizeQuotaResponse(json);
      if (models.length > 0) {
        return { ok: true, method, models, accountEmail: extractAccountEmail(json) };
      }
    }
  }
  return null;
}

export async function queryAntigravityQuota({ pid, csrfToken, ports }) {
  const methods = ["RetrieveUserQuotaSummary", "GetUserStatus"];
  const targetPorts = (ports || []).slice(0, 6);
  // Probe ports in parallel so multi-port language_server instances never blow the sample watchdog
  const results = await Promise.all(targetPorts.map(async (port) => {
    for (const method of methods) {
      const result = await postConnectRpc(port, csrfToken, method);
      if (result) {
        return {
          status: "connected",
          pid,
          port,
          method: result.method,
          accountEmail: result.accountEmail,
          models: result.models,
        };
      }
    }
    return null;
  }));
  const matched = results.find(Boolean);
  if (matched) return matched;
  return { status: "unreachable", pid, port: targetPorts[0] ?? null, method: null, accountEmail: null, models: [] };
}

export function computePoolDelta(previousModels, currentModels) {
  if (!Array.isArray(previousModels) || !previousModels.length || !Array.isArray(currentModels)) {
    return { dropPct: 0, affectedModels: 0, resetDetected: false };
  }
  const prevByLabel = new Map(previousModels.map((m) => [m.label, m.remainingPct]));
  let maxDrop = 0;
  let affected = 0;
  let resetDetected = false;

  for (const curr of currentModels) {
    const prev = prevByLabel.get(curr.label);
    if (typeof prev !== "number") continue;
    const diff = prev - curr.remainingPct;
    if (diff > 0.05) {
      affected += 1;
      if (diff > maxDrop) maxDrop = diff;
    } else if (diff < -10) {
      resetDetected = true;
    }
  }
  return {
    dropPct: Number(maxDrop.toFixed(1)),
    affectedModels: affected,
    resetDetected,
  };
}

export async function readGeminiTelemetryDelta(filePath, offset = 0) {
  if (!filePath) return { nextOffset: 0, requestCount: 0, totalTokens: 0, models: {} };
  try {
    const info = await stat(filePath);
    const startOffset = info.size < offset ? 0 : offset;
    if (info.size === startOffset) return { nextOffset: startOffset, requestCount: 0, totalTokens: 0, models: {} };

    const handle = await open(filePath, "r");
    try {
      const length = info.size - startOffset;
      const buf = Buffer.alloc(length);
      await handle.read(buf, 0, length, startOffset);
      const text = buf.toString("utf8");
      const lastNewline = text.lastIndexOf("\n");
      const completeSlice = lastNewline === -1 ? "" : text.slice(0, lastNewline + 1);
      const consumedBytes = Buffer.byteLength(completeSlice, "utf8");

      let requestCount = 0;
      let totalTokens = 0;
      const models = {};

      for (const line of completeSlice.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const event = JSON.parse(line);
          const attrs = event.attributes ?? event;
          const model = attrs.model ?? attrs["gen_ai.request.model"] ?? "gemini-cli";
          const tokens = Number(attrs.total_tokens ?? attrs.totalTokens ?? attrs["gen_ai.usage.total_tokens"] ?? 0);
          const isApiEvent =
            /api_response|generate_content|llm/i.test(String(event.name ?? event.event ?? ""))
            || tokens > 0;
          if (!isApiEvent) continue;
          requestCount += 1;
          if (Number.isFinite(tokens) && tokens > 0) totalTokens += tokens;
          models[model] = (models[model] ?? 0) + 1;
        } catch {
          // Ignore malformed/partial telemetry records
        }
      }

      return {
        nextOffset: startOffset + consumedBytes,
        requestCount,
        totalTokens,
        models,
      };
    } finally {
      await handle.close();
    }
  } catch {
    return { nextOffset: offset, requestCount: 0, totalTokens: 0, models: {} };
  }
}

export function parseAgyCliLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return null;
  const match = trimmed.match(/^(\d+)\s+(.+)$/);
  if (!match) return null;
  const pid = Number(match[1]);
  const command = match[2];
  if (!Number.isInteger(pid) || pid <= 0) return null;
  // Ignore our own agent/grep/shell wrappers
  if (/family-quota-agent|agent\.mjs/i.test(command)) return null;
  const execMatch = command.match(AGY_EXEC_MATCH_RE);
  if (!execMatch) return null;
  const executable = execMatch[1] ?? execMatch[2] ?? "";
  // Reject wrapper commands passing agy as an argument (e.g. `wrapper /path/to/agy` or `bash -c /path/to/agy`)
  if (!execMatch[1] && /\s(?:[-/\\]|--)/.test(executable)) return null;
  return { pid, command };
}

export async function discoverAgyCliProcesses(platform = process.platform) {
  try {
    if (platform === "win32") {
      const cmd = [
        "$procs = Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^agy(\\.exe)?$' -or $_.CommandLine -match '(^|[\\\\/\"])agy(\\.exe|\\.cmd)?(\\s|\"|$)' };",
        "foreach ($p in $procs) { $c = if ($p.CommandLine) { $p.CommandLine } else { $p.Name }; Write-Output \"$($p.ProcessId) $c\"; }",
      ].join(" ");
      const { stdout } = await execFileAsync("powershell", ["-NoProfile", "-NonInteractive", "-Command", cmd], {
        timeout: 4000,
        windowsHide: true,
      });
      return stdout.split(/\r?\n/).map(parseAgyCliLine).filter(Boolean);
    }
    const { stdout } = await execFileBounded("ps", ["-ww", "-eo", "pid=,args="], { timeout: 3000 });
    return stdout.split(/\r?\n/).map(parseAgyCliLine).filter(Boolean);
  } catch {
    return [];
  }
}

export function defaultAgyStatePaths(homeDir = os.homedir()) {
  const homes = new Set([homeDir]);
  if (process.env.USERPROFILE) homes.add(process.env.USERPROFILE);
  const roots = new Set();
  for (const h of homes) {
    roots.add(join(h, ".gemini", "antigravity-cli"));
    roots.add(join(h, ".gemini", "antigravity"));
    roots.add(join(h, ".gemini", "antigravity-ide"));
    roots.add(join(h, ".gemini", "antigravity-backup"));
    roots.add(join(h, ".gemini", "antigravity-acp"));
    roots.add(join(h, ".config", "antigravity"));
  }
  if (process.env.GEMINI_CLI_HOME) {
    roots.add(join(process.env.GEMINI_CLI_HOME, "antigravity-cli"));
  }
  const conversationDirsSet = new Set();
  const brainDirsSet = new Set();
  const metaFilesSet = new Set();
  for (const root of roots) {
    conversationDirsSet.add(join(root, "conversations"));
    brainDirsSet.add(join(root, "brain"));
    metaFilesSet.add(join(root, "cli.log"));
    metaFilesSet.add(join(root, "history.jsonl"));
  }
  if (process.env.ANTIGRAVITY_DATA_DIR) {
    for (const rawEntry of process.env.ANTIGRAVITY_DATA_DIR.split(",")) {
      const entry = rawEntry.trim();
      if (!entry) continue;
      if (basename(entry) === "conversations") {
        conversationDirsSet.add(entry);
      } else {
        conversationDirsSet.add(join(entry, "conversations"));
        brainDirsSet.add(join(entry, "brain"));
      }
    }
  }
  const orcaSessionRoots = new Set();
  for (const h of homes) {
    orcaSessionRoots.add(join(h, "Library", "Application Support", "orca", "agy-sessions"));
    orcaSessionRoots.add(join(h, ".config", "orca", "agy-sessions"));
    orcaSessionRoots.add(join(h, ".local", "share", "orca", "agy-sessions"));
  }
  if (process.env.APPDATA) orcaSessionRoots.add(join(process.env.APPDATA, "orca", "agy-sessions"));
  if (process.env.LOCALAPPDATA) orcaSessionRoots.add(join(process.env.LOCALAPPDATA, "orca", "agy-sessions"));
  return {
    conversationDirs: [...conversationDirsSet],
    brainDirs: [...brainDirsSet],
    orcaSessionRoots: [...orcaSessionRoots],
    metaFiles: [...metaFilesSet],
  };
}

const BEIJING_DATE_FMT = new Intl.DateTimeFormat("en-CA", {
  timeZone: "Asia/Shanghai",
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});

function formatBeijingDateKey(date) {
  return BEIJING_DATE_FMT.format(date);
}

async function expandOrcaSubdirs(orcaSessionRoots = [], leaf) {
  const dirs = [];
  for (const root of orcaSessionRoots) {
    try {
      const entries = await readdir(root, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        dirs.push(join(root, entry.name, leaf));
      }
    } catch {
      // Directory may not exist on machines without Orca
    }
  }
  return dirs;
}

function buildBeijingDateKeys(days, now = new Date()) {
  const todayKey = formatBeijingDateKey(now);
  const [y, m, d] = todayKey.split("-").map(Number);
  const baseUtc = Date.UTC(y, m - 1, d);
  const keys = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    keys.push(new Date(baseUtc - i * 86_400_000).toISOString().slice(0, 10));
  }
  return { todayKey, keys };
}

// Metadata-only probe (stat size & mtimeMs); never reads conversation contents or credentials.
export async function probeAgyCliActivity(paths = defaultAgyStatePaths(), prevSizes = new Map(), now = new Date()) {
  const { todayKey, keys } = buildBeijingDateKeys(31, now);
  const dailyMap = new Map();
  for (const key of keys) {
    dailyMap.set(key, { date: key, sessions: 0, bytes: 0 });
  }

  const nextSizes = new Map(prevSizes);
  // Deduplicate sessions by basename in case multiple directories mirror the same session ID
  const sessionsById = new Map();
  let bytesDelta = 0;
  let turnsDelta = 0;
  let latestMtimeMs = 0;

  const orcaConvDirs = await expandOrcaSubdirs(paths.orcaSessionRoots, "conversations");
  const allConvDirs = [...(paths.conversationDirs || []), ...orcaConvDirs];

  for (const dir of allConvDirs) {
    try {
      const entries = await readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isFile()) continue;
        // Skip SQLite auxiliary WAL/SHM/journal sidecar files so a single .db session is not triple-counted
        if (/\.(?:db-wal|db-shm|db-journal|sqlite-wal|sqlite-shm)$/i.test(entry.name)) continue;
        const fullPath = join(dir, entry.name);
        try {
          const info = await stat(fullPath);
          if (info.mtimeMs > latestMtimeMs) latestMtimeMs = info.mtimeMs;

          const idKey = basename(entry.name);
          const existing = sessionsById.get(idKey);
          if (!existing || info.mtimeMs > existing.mtimeMs) {
            sessionsById.set(idKey, { mtimeMs: info.mtimeMs, size: info.size });
          }

          const prev = prevSizes.get(fullPath);
          if (typeof prev === "number" && info.size > prev) {
            const diff = info.size - prev;
            bytesDelta += diff;
            if (diff >= 256) turnsDelta += 1;
          }
          nextSizes.set(fullPath, info.size);
        } catch {
          // Ignore transient files
        }
      }
    } catch {
      // Directory may not exist on machines without CLI
    }
  }

  let activeSessionsToday = 0;
  for (const s of sessionsById.values()) {
    const dayKey = formatBeijingDateKey(new Date(s.mtimeMs));
    if (dayKey === todayKey) activeSessionsToday += 1;
    const bucket = dailyMap.get(dayKey);
    if (bucket) {
      bucket.sessions += 1;
      bucket.bytes += s.size;
    }
  }

  const metaFiles = paths.metaFiles ?? (paths.cliLogPath ? [paths.cliLogPath] : []);
  for (const metaPath of metaFiles) {
    try {
      const info = await stat(metaPath);
      if (info.mtimeMs > latestMtimeMs) latestMtimeMs = info.mtimeMs;
      const prev = prevSizes.get(metaPath);
      if (typeof prev === "number" && info.size > prev) {
        const diff = info.size - prev;
        bytesDelta += diff;
        if (metaPath.endsWith("history.jsonl")) turnsDelta += 1;
      }
      nextSizes.set(metaPath, info.size);
    } catch {
      // Optional log/history files
    }
  }

  return {
    nextSizes,
    totalSessions: sessionsById.size,
    activeSessionsToday,
    bytesDelta,
    turnsDelta,
    lastActivityAt: latestMtimeMs > 0 ? new Date(latestMtimeMs).toISOString() : null,
    dailyActivity30: [...dailyMap.values()],
  };
}

// Zero-dependency read-only Protobuf + SQLite parser for Antigravity IDE/CLI conversation `.db` files
// (gen_metadata / steps / trajectory_metadata_blob). Extracts ONLY numeric token counters & timestamps.
let sqliteModulePromise = null;

async function loadNodeSqlite() {
  if (!sqliteModulePromise) {
    sqliteModulePromise = import("node:sqlite").catch(() => null);
  }
  return sqliteModulePromise;
}

function readProtoVarint(buf, startPos) {
  let value = 0n;
  let shift = 0n;
  let pos = startPos;
  while (pos < buf.length && shift <= 63n) {
    const byte = buf[pos++];
    const payload = BigInt(byte & 0x7f);
    if (shift === 63n && payload > 1n) return null;
    value |= payload << shift;
    if ((byte & 0x80) === 0) {
      return { value, nextPos: pos };
    }
    shift += 7n;
  }
  return null;
}

function decodeProtoFields(buf) {
  if (!buf || buf.length === 0) return [];
  const fields = [];
  let pos = 0;
  while (pos < buf.length) {
    const tagRes = readProtoVarint(buf, pos);
    if (!tagRes) return null;
    pos = tagRes.nextPos;
    const number = Number(tagRes.value >> 3n);
    if (!Number.isSafeInteger(number) || number <= 0) return null;
    const wire = Number(tagRes.value & 7n);
    if (wire === 0) {
      const valRes = readProtoVarint(buf, pos);
      if (!valRes) return null;
      pos = valRes.nextPos;
      fields.push({ number, wire, value: valRes.value });
    } else if (wire === 1) {
      if (pos + 8 > buf.length) return null;
      pos += 8;
      fields.push({ number, wire, value: null });
    } else if (wire === 2) {
      const lenRes = readProtoVarint(buf, pos);
      if (!lenRes) return null;
      const len = Number(lenRes.value);
      pos = lenRes.nextPos;
      if (!Number.isSafeInteger(len) || len < 0 || pos + len > buf.length) return null;
      fields.push({ number, wire, value: buf.subarray(pos, pos + len) });
      pos += len;
    } else if (wire === 5) {
      if (pos + 4 > buf.length) return null;
      pos += 4;
      fields.push({ number, wire, value: null });
    } else {
      return null;
    }
  }
  return fields;
}

function protoSafeInt(bigintVal) {
  if (typeof bigintVal !== "bigint" || bigintVal <= 0n) return 0;
  if (bigintVal > BigInt(Number.MAX_SAFE_INTEGER)) return Number.MAX_SAFE_INTEGER;
  return Number(bigintVal);
}

function protoFieldVarint(fields, number) {
  for (let i = fields.length - 1; i >= 0; i -= 1) {
    if (fields[i].number === number && fields[i].wire === 0) return fields[i].value;
  }
  return null;
}

function protoFieldBytes(fields, number) {
  for (let i = 0; i < fields.length; i += 1) {
    if (fields[i].number === number && fields[i].wire === 2) return fields[i].value;
  }
  return null;
}

function protoFieldBytesAll(fields, number) {
  const out = [];
  for (let i = 0; i < fields.length; i += 1) {
    if (fields[i].number === number && fields[i].wire === 2) out.push(fields[i].value);
  }
  return out;
}

function protoFieldText(fields, number) {
  for (let i = fields.length - 1; i >= 0; i -= 1) {
    if (fields[i].number === number && fields[i].wire === 2) {
      const text = Buffer.from(fields[i].value).toString("utf8").trim();
      if (text) return text;
    }
  }
  return null;
}

function parseProtoTimestampMs(blob) {
  const fields = decodeProtoFields(blob);
  if (!fields) return null;
  const seconds = protoSafeInt(protoFieldVarint(fields, 1));
  if (seconds <= 0) return null;
  const nanos = Math.min(999_999_999, protoSafeInt(protoFieldVarint(fields, 2)));
  const ms = seconds * 1000 + Math.floor(nanos / 1_000_000);
  // Sanity-check timestamp between 2000-01-01 and 2100-01-01
  if (!Number.isFinite(ms) || ms < 946_684_800_000 || ms > 4_102_444_800_000) return null;
  return ms;
}

function parseProtoModelUsage(blob) {
  const fields = decodeProtoFields(blob);
  if (!fields) return null;
  const modelId = protoSafeInt(protoFieldVarint(fields, 1));
  const inputTokens = protoSafeInt(protoFieldVarint(fields, 2));
  const totalOutputTokens = protoSafeInt(protoFieldVarint(fields, 3));
  const cacheCreationTokens = protoSafeInt(protoFieldVarint(fields, 4));
  const cacheReadTokens = protoSafeInt(protoFieldVarint(fields, 5));
  const reasoningTokens = protoSafeInt(protoFieldVarint(fields, 9));
  const visibleOutputTokens = protoSafeInt(protoFieldVarint(fields, 10));
  const messageId = protoFieldText(fields, 7);
  const responseId = protoFieldText(fields, 11);
  const providerAssignedMessageId = protoFieldText(fields, 12);
  const identityKeys = [];
  if (responseId) identityKeys.push(`response:${responseId}`);
  if (providerAssignedMessageId) identityKeys.push(`provider:${providerAssignedMessageId}`);
  if (messageId) identityKeys.push(`message:${messageId}`);
  const tokenBearing =
    inputTokens > 0
    || totalOutputTokens > 0
    || cacheCreationTokens > 0
    || cacheReadTokens > 0
    || reasoningTokens > 0
    || visibleOutputTokens > 0;
  return {
    modelId,
    inputTokens,
    totalOutputTokens,
    cacheCreationTokens,
    cacheReadTokens,
    reasoningTokens,
    visibleOutputTokens,
    identityKeys,
    tokenBearing,
  };
}

function dropPrimaryUsageMirror(primary, retries) {
  if (!primary || !retries.length) return retries;
  const idx = retries.findIndex((r) => (
    r.modelId === primary.modelId
    && r.inputTokens === primary.inputTokens
    && r.totalOutputTokens === primary.totalOutputTokens
    && r.cacheCreationTokens === primary.cacheCreationTokens
    && r.cacheReadTokens === primary.cacheReadTokens
    && r.reasoningTokens === primary.reasoningTokens
    && r.visibleOutputTokens === primary.visibleOutputTokens
    && r.identityKeys.every((id) => primary.identityKeys.includes(id))
  ));
  if (idx !== -1) retries.splice(idx, 1);
  return retries;
}

function parseProtoRetryUsages(fields, fieldNumber) {
  const out = [];
  for (const blob of protoFieldBytesAll(fields, fieldNumber)) {
    const retryFields = decodeProtoFields(blob);
    if (!retryFields) continue;
    const usageBlob = protoFieldBytes(retryFields, 2);
    if (!usageBlob) continue;
    const usage = parseProtoModelUsage(usageBlob);
    if (usage) out.push(usage);
  }
  return out;
}

function parseProtoStepIndices(rootFields) {
  const out = [];
  for (const field of rootFields) {
    if (field.number !== 2) continue;
    if (field.wire === 0) {
      out.push(protoSafeInt(field.value));
    } else if (field.wire === 2) {
      let pos = 0;
      const packed = field.value;
      while (pos < packed.length) {
        const res = readProtoVarint(packed, pos);
        if (!res) break;
        out.push(protoSafeInt(res.value));
        pos = res.nextPos;
      }
    }
  }
  return out;
}

function parseProtoGeneratorMetadata(blob) {
  const root = decodeProtoFields(blob);
  if (!root) return null;
  const chatModelBlob = protoFieldBytes(root, 1);
  if (!chatModelBlob) return null;
  const chatModel = decodeProtoFields(chatModelBlob);
  if (!chatModel) return null;
  const usageBlob = protoFieldBytes(chatModel, 4);
  const usage = usageBlob ? parseProtoModelUsage(usageBlob) : null;
  const retryUsages = dropPrimaryUsageMirror(usage, parseProtoRetryUsages(chatModel, 17));
  let timestampMs = null;
  const genInfoBlob = protoFieldBytes(chatModel, 9);
  if (genInfoBlob) {
    const genInfo = decodeProtoFields(genInfoBlob);
    const tsBlob = genInfo ? protoFieldBytes(genInfo, 4) : null;
    if (tsBlob) timestampMs = parseProtoTimestampMs(tsBlob);
  }
  return {
    usage,
    retryUsages,
    timestampMs,
    stepIndices: parseProtoStepIndices(root),
  };
}

function parseProtoStepMetadata(blob) {
  const fields = decodeProtoFields(blob);
  if (!fields) return null;
  const usageBlob = protoFieldBytes(fields, 9);
  const usage = usageBlob ? parseProtoModelUsage(usageBlob) : null;
  const retryUsages = dropPrimaryUsageMirror(usage, parseProtoRetryUsages(fields, 28));
  const tsBlob = protoFieldBytes(fields, 8) || protoFieldBytes(fields, 1);
  const timestampMs = tsBlob ? parseProtoTimestampMs(tsBlob) : null;
  return { usage, retryUsages, timestampMs };
}

function parseProtoTrajectoryTimestampMs(blob) {
  const fields = decodeProtoFields(blob);
  if (!fields) return null;
  const tsBlob = protoFieldBytes(fields, 2);
  return tsBlob ? parseProtoTimestampMs(tsBlob) : null;
}

function deduplicateAntigravityUsageEvents(events) {
  const slots = [];
  const identityIndex = new Map();

  const mergeInto = (target, dup) => {
    target.inputTokens = Math.max(target.inputTokens, dup.inputTokens);
    target.outputTokens = Math.max(target.outputTokens, dup.outputTokens);
    target.cacheCreationTokens = Math.max(target.cacheCreationTokens, dup.cacheCreationTokens);
    target.cacheReadTokens = Math.max(target.cacheReadTokens, dup.cacheReadTokens);
    target.reasoningTokens = Math.max(target.reasoningTokens, dup.reasoningTokens);
    target.totalOutputTokens = Math.max(
      target.totalOutputTokens,
      dup.totalOutputTokens,
      target.outputTokens + target.reasoningTokens,
    );
    if (
      dup.timestampRank > target.timestampRank
      || (dup.timestampRank === target.timestampRank && dup.timestampMs < target.timestampMs)
    ) {
      target.timestampMs = dup.timestampMs;
      target.timestampRank = dup.timestampRank;
    }
    for (const id of dup.identities) {
      if (!target.identities.includes(id)) target.identities.push(id);
    }
  };

  for (const event of events) {
    const matched = new Set();
    for (const id of event.identities) {
      const idx = identityIndex.get(id);
      if (idx !== undefined) matched.add(idx);
    }
    if (matched.size === 0) {
      const targetIdx = slots.length;
      for (const id of event.identities) identityIndex.set(id, targetIdx);
      slots.push(event);
      continue;
    }
    const sorted = [...matched].sort((a, b) => a - b);
    const targetIdx = sorted[0];
    const target = slots[targetIdx];
    for (let i = 1; i < sorted.length; i += 1) {
      const dupIdx = sorted[i];
      const dup = slots[dupIdx];
      if (dup) {
        mergeInto(target, dup);
        slots[dupIdx] = null;
      }
    }
    mergeInto(target, event);
    for (const id of target.identities) identityIndex.set(id, targetIdx);
  }
  return slots.filter(Boolean);
}

async function readAntigravityDbRowsViaCli(dbPath) {
  const runHexQuery = async (sqlText) => {
    try {
      const { stdout } = await execFileBounded(
        "sqlite3",
        ["-readonly", "-separator", "|", dbPath, sqlText],
        { timeout: 2500 },
      );
      return stdout.split(/\r?\n/).filter(Boolean);
    } catch {
      return null;
    }
  };
  const tableLines = await runHexQuery("SELECT name FROM sqlite_master WHERE type='table'");
  if (!tableLines) return null;
  const tables = new Set(tableLines.map((l) => l.trim()));
  if (!tables.has("gen_metadata")) return null;

  const parsePairRows = (lines) => {
    const out = [];
    for (const line of lines || []) {
      const sep = line.indexOf("|");
      if (sep === -1) continue;
      const idx = Number.parseInt(line.slice(0, sep), 10);
      const hex = line.slice(sep + 1).trim();
      if (!Number.isFinite(idx) || !hex) continue;
      out.push({ idx, blob: Buffer.from(hex, "hex") });
    }
    return out;
  };

  const genLines = await runHexQuery("SELECT idx, hex(data) FROM gen_metadata ORDER BY idx ASC");
  if (!genLines) return null;
  const stepLines = tables.has("steps")
    ? await runHexQuery("SELECT idx, hex(metadata) FROM steps WHERE metadata IS NOT NULL ORDER BY idx ASC")
    : [];
  const trajLines = tables.has("trajectory_metadata_blob")
    ? await runHexQuery("SELECT hex(data) FROM trajectory_metadata_blob ORDER BY rowid ASC")
    : [];

  return {
    genRows: parsePairRows(genLines),
    stepRows: parsePairRows(stepLines),
    trajBlobs: (trajLines || []).map((h) => h.trim()).filter(Boolean).map((h) => Buffer.from(h, "hex")),
  };
}

function readAntigravityDbRowsViaNative(dbPath, DatabaseSync) {
  let db = null;
  try {
    db = new DatabaseSync(dbPath, { readOnly: true, timeout: 500 });
    const pageRow = db.prepare("PRAGMA page_count").get();
    const pageCount = Number(pageRow?.page_count ?? Object.values(pageRow || {})[0] ?? 0);
    if (!Number.isFinite(pageCount) || pageCount <= 0) return null;

    const tables = new Set(
      db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => String(r.name)),
    );
    if (!tables.has("gen_metadata")) return null;

    const toBuf = (val) => (val instanceof Uint8Array ? Buffer.from(val.buffer, val.byteOffset, val.byteLength) : null);
    const genRows = db.prepare("SELECT idx, data FROM gen_metadata ORDER BY idx ASC").all()
      .map((r) => ({ idx: Number(r.idx), blob: toBuf(r.data) }))
      .filter((r) => Number.isFinite(r.idx) && r.blob);
    const stepRows = tables.has("steps")
      ? db.prepare("SELECT idx, metadata FROM steps WHERE metadata IS NOT NULL ORDER BY idx ASC").all()
          .map((r) => ({ idx: Number(r.idx), blob: toBuf(r.metadata) }))
          .filter((r) => Number.isFinite(r.idx) && r.blob)
      : [];
    const trajBlobs = tables.has("trajectory_metadata_blob")
      ? db.prepare("SELECT data FROM trajectory_metadata_blob ORDER BY rowid ASC").all()
          .map((r) => toBuf(r.data))
          .filter(Boolean)
      : [];
    return { genRows, stepRows, trajBlobs };
  } catch {
    return null;
  } finally {
    try { db?.close(); } catch { /* ignore */ }
  }
}

export async function parseAntigravitySqliteDb(
  dbPath,
  { sessionId = null, cutoffKey = "", minuteCutoffKey = "", minutesOut = null, sqliteMod = undefined } = {},
) {
  const mod = sqliteMod !== undefined ? sqliteMod : await loadNodeSqlite();
  const rows = mod?.DatabaseSync
    ? readAntigravityDbRowsViaNative(dbPath, mod.DatabaseSync)
    : await readAntigravityDbRowsViaCli(dbPath);
  if (!rows) return null;

  const sid = sessionId || basename(dbPath, ".db") || "unknown";
  let trajectoryTimestampMs = null;
  for (const blob of rows.trajBlobs) {
    const candidate = parseProtoTrajectoryTimestampMs(blob);
    if (candidate !== null) {
      trajectoryTimestampMs = candidate;
      break;
    }
  }

  const parsedSteps = [];
  for (const row of rows.stepRows) {
    const meta = parseProtoStepMetadata(row.blob);
    if (meta) parsedSteps.push({ idx: row.idx, meta });
  }
  const parsedGens = [];
  for (const row of rows.genRows) {
    const meta = parseProtoGeneratorMetadata(row.blob);
    if (meta) parsedGens.push({ idx: row.idx, meta });
  }

  const genIdentities = (idx, stepIndices) => (
    stepIndices.length > 0
      ? stepIndices.map((sIdx) => `step:${sid}:${sIdx}`)
      : [`gen:${sid}:${idx}`]
  );

  // Build earliest timestamp lookup per identity (matches ccusage Antigravity parser)
  const identityTimestamps = new Map();
  const recordIdentityTs = (id, tsMs, rank) => {
    const prev = identityTimestamps.get(id);
    if (!prev || rank > prev.rank || (rank === prev.rank && tsMs < prev.tsMs)) {
      identityTimestamps.set(id, { tsMs, rank });
    }
  };
  for (const { idx, meta } of parsedSteps) {
    if (meta.timestampMs === null) continue;
    recordIdentityTs(`step:${sid}:${idx}`, meta.timestampMs, 3);
    for (const u of [meta.usage, ...meta.retryUsages].filter(Boolean)) {
      for (const id of u.identityKeys) recordIdentityTs(id, meta.timestampMs, 3);
    }
  }
  for (const { idx, meta } of parsedGens) {
    if (meta.timestampMs === null) continue;
    for (const id of genIdentities(idx, meta.stepIndices)) recordIdentityTs(id, meta.timestampMs, 3);
    for (const u of [meta.usage, ...meta.retryUsages].filter(Boolean)) {
      for (const id of u.identityKeys) recordIdentityTs(id, meta.timestampMs, 3);
    }
  }

  const events = [];
  const pushUsage = (usage, tsMs, fallbackIds) => {
    if (!usage || !usage.tokenBearing) return;
    const identities = usage.identityKeys.length > 0 ? [...usage.identityKeys] : [...fallbackIds];
    let resolvedTs = tsMs !== null ? { tsMs, rank: 3 } : null;
    if (!resolvedTs) {
      for (const id of [...identities, ...fallbackIds]) {
        const hit = identityTimestamps.get(id);
        if (hit) {
          resolvedTs = hit;
          break;
        }
      }
    }
    if (!resolvedTs && trajectoryTimestampMs !== null) {
      resolvedTs = { tsMs: trajectoryTimestampMs, rank: 1 };
    }
    if (!resolvedTs) return;

    for (const id of identities) recordIdentityTs(id, resolvedTs.tsMs, resolvedTs.rank);

    const totalOutputTokens = Math.max(usage.totalOutputTokens, usage.visibleOutputTokens + usage.reasoningTokens);
    const outputTokens = Math.max(usage.visibleOutputTokens, Math.max(0, totalOutputTokens - usage.reasoningTokens));
    const reasoningTokens = Math.max(usage.reasoningTokens, Math.max(0, totalOutputTokens - outputTokens));
    events.push({
      timestampMs: resolvedTs.tsMs,
      timestampRank: resolvedTs.rank,
      inputTokens: usage.inputTokens,
      outputTokens,
      cacheCreationTokens: usage.cacheCreationTokens,
      cacheReadTokens: usage.cacheReadTokens,
      reasoningTokens,
      totalOutputTokens,
      identities,
    });
  };

  for (const { idx, meta } of parsedSteps) {
    pushUsage(meta.usage, meta.timestampMs, [`step:${sid}:${idx}`]);
    for (const retry of meta.retryUsages) pushUsage(retry, meta.timestampMs, []);
  }
  for (const { idx, meta } of parsedGens) {
    pushUsage(meta.usage, meta.timestampMs, genIdentities(idx, meta.stepIndices));
    for (const retry of meta.retryUsages) pushUsage(retry, meta.timestampMs, []);
  }

  const deduped = deduplicateAntigravityUsageEvents(events);
  const daily = {};
  for (const ev of deduped) {
    const dayKey = formatBeijingDateKey(new Date(ev.timestampMs));
    if (cutoffKey && dayKey < cutoffKey) continue;
    const fresh = ev.inputTokens + ev.cacheCreationTokens + ev.totalOutputTokens;
    const cacheRead = ev.cacheReadTokens;
    const total = fresh + cacheRead;
    if (total <= 0) continue;
    const bucket = daily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
    bucket.totalTokens += total;
    bucket.freshTokens += fresh;
    bucket.cacheReadTokens += cacheRead;
    daily[dayKey] = bucket;
    if (minutesOut && (!minuteCutoffKey || dayKey >= minuteCutoffKey)) {
      const minKey = String(Math.floor(ev.timestampMs / 60_000));
      const dayMins = minutesOut[dayKey] || (minutesOut[dayKey] = {});
      dayMins[minKey] = (dayMins[minKey] || 0) + total;
    }
  }
  return daily;
}

const WEEKLY_WINDOW_MS = 7 * 86_400_000;
const MAX_FUTURE_RESET_MS = 8 * 86_400_000;

export function computeGeminiWeeklyCycle(quotas = [], now = new Date()) {
  const list = Array.isArray(quotas) ? quotas : [];
  const weeklyQ = list.find((q) => (
    q && (q.modelId === "gemini-weekly" || (q.window === "weekly" && /gemini/i.test(`${q.groupName || ""} ${q.label || ""} ${q.modelId || ""}`)))
  ));
  if (!weeklyQ || typeof weeklyQ.resetAt !== "string") return null;
  const resetMs = Date.parse(weeklyQ.resetAt);
  const nowMs = now instanceof Date ? now.getTime() : Date.now();
  if (!Number.isFinite(resetMs) || resetMs <= nowMs || resetMs > nowMs + MAX_FUTURE_RESET_MS) {
    return null;
  }
  const startMs = resetMs - WEEKLY_WINDOW_MS;
  return {
    startAt: new Date(startMs).toISOString(),
    resetAt: new Date(resetMs).toISOString(),
    startDate: formatBeijingDateKey(new Date(startMs)),
    startMs,
    resetMs,
  };
}

export function sumTokensOnDaySince(minutesByDay, dayKey, startMs) {
  if (!minutesByDay || typeof minutesByDay !== "object" || !dayKey || !Number.isFinite(startMs)) return 0;
  const dayMins = minutesByDay[dayKey];
  if (!dayMins || typeof dayMins !== "object") return 0;
  const startMinute = Math.floor(startMs / 60_000);
  let sum = 0;
  for (const [minKey, tok] of Object.entries(dayMins)) {
    const m = Number(minKey);
    const v = Number(tok);
    if (Number.isFinite(m) && m >= startMinute && Number.isFinite(v) && v > 0) {
      sum += v;
    }
  }
  return Math.round(sum);
}

// Extracts ONLY numeric token counters (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens)
// & timestamps from local agy/Orca/IDE transcript.jsonl and Antigravity SQLite `.db` files; never extracts, stores, or uploads message text.
export async function probeAgyTranscriptTokens(
  paths = defaultAgyStatePaths(),
  cache = new Map(),
  now = new Date(),
  { excludedSessionIds = null } = {},
) {
  const excludedSet = excludedSessionIds instanceof Set
    ? excludedSessionIds
    : Array.isArray(excludedSessionIds)
      ? new Set(excludedSessionIds)
      : null;
  const orcaBrainDirs = await expandOrcaSubdirs(paths.orcaSessionRoots, "brain");
  const allBrainDirs = [...(paths.brainDirs || []), ...orcaBrainDirs];
  const orcaConvDirs = await expandOrcaSubdirs(paths.orcaSessionRoots, "conversations");
  const allConvDirs = [...(paths.conversationDirs || []), ...orcaConvDirs];
  const cutoffMs = now.getTime() - 35 * 86_400_000;
  const cutoffKey = formatBeijingDateKey(new Date(now.getTime() - 34 * 86_400_000));
  const minuteCutoffKey = formatBeijingDateKey(new Date(now.getTime() - 9 * 86_400_000));

  // Deduplicate transcript.jsonl by conversation directory ID in case mirrored dirs exist
  const filesByConvId = new Map();
  for (const brainDir of allBrainDirs) {
    try {
      const entries = await readdir(brainDir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const transcriptPath = join(brainDir, entry.name, ".system_generated", "logs", "transcript.jsonl");
        try {
          const info = await stat(transcriptPath);
          if (!info.isFile() || info.size === 0 || info.mtimeMs < cutoffMs) continue;
          const prev = filesByConvId.get(entry.name);
          if (!prev || info.mtimeMs > prev.mtimeMs) {
            filesByConvId.set(entry.name, { path: transcriptPath, mtimeMs: info.mtimeMs, size: info.size });
          }
        } catch {
          // Conversation may not have a transcript.jsonl file yet
        }
      }
    } catch {
      // Brain directory may not exist
    }
  }

  // Discover Antigravity IDE / CLI / Orca SQLite conversation `.db` files (include WAL mtime/size for live freshness)
  const dbFilesByConvId = new Map();
  for (const convDir of allConvDirs) {
    try {
      const entries = await readdir(convDir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isFile() || !entry.name.endsWith(".db")) continue;
        const dbPath = join(convDir, entry.name);
        try {
          const info = await stat(dbPath);
          if (!info.isFile() || info.size === 0) continue;
          let effectiveMtime = info.mtimeMs;
          let effectiveSize = info.size;
          try {
            const walInfo = await stat(`${dbPath}-wal`);
            if (walInfo.isFile()) {
              effectiveMtime = Math.max(effectiveMtime, walInfo.mtimeMs);
              effectiveSize += walInfo.size;
            }
          } catch {
            // No active WAL file
          }
          if (effectiveMtime < cutoffMs) continue;
          const convId = entry.name.slice(0, -3);
          const prev = dbFilesByConvId.get(convId);
          if (!prev || effectiveMtime > prev.mtimeMs) {
            dbFilesByConvId.set(convId, { path: dbPath, mtimeMs: effectiveMtime, size: effectiveSize });
          }
        } catch {
          // Ignore transient db files
        }
      }
    } catch {
      // Conversation directory may not exist
    }
  }

  const cloneDaily = (src) => {
    const out = {};
    for (const [k, v] of Object.entries(src || {})) {
      out[k] = { totalTokens: v.totalTokens, freshTokens: v.freshTokens, cacheReadTokens: v.cacheReadTokens };
    }
    return out;
  };
  const cloneMinutesByDay = (src) => {
    const out = {};
    for (const [dayKey, dayMins] of Object.entries(src || {})) {
      if (dayKey < minuteCutoffKey || !dayMins || typeof dayMins !== "object") continue;
      out[dayKey] = { ...dayMins };
    }
    return out;
  };

  const nextCache = new Map();
  // Merge transcript.jsonl and .db per conversation ID so sessions having both (CLI / Orca) are never double-counted
  const perConvDaily = new Map();
  const perConvMinutes = new Map();
  const mergeConvDaily = (convId, srcDaily, srcMinutes) => {
    if (!srcDaily) return;
    let target = perConvDaily.get(convId);
    if (!target) {
      target = {};
      perConvDaily.set(convId, target);
    }
    let targetMin = perConvMinutes.get(convId);
    if (!targetMin) {
      targetMin = {};
      perConvMinutes.set(convId, targetMin);
    }
    for (const [dayKey, entry] of Object.entries(srcDaily)) {
      if (dayKey < cutoffKey || entry.totalTokens <= 0) continue;
      const existing = target[dayKey];
      if (!existing || entry.totalTokens > existing.totalTokens) {
        target[dayKey] = {
          totalTokens: entry.totalTokens,
          freshTokens: entry.freshTokens,
          cacheReadTokens: entry.cacheReadTokens,
        };
        if (dayKey >= minuteCutoffKey) {
          targetMin[dayKey] = srcMinutes?.[dayKey] ? { ...srcMinutes[dayKey] } : null;
        }
      }
    }
  };

  for (const [convId, fileInfo] of filesByConvId.entries()) {
    const cached = cache instanceof Map ? cache.get(fileInfo.path) : null;
    const hasCachedMinutes = Boolean(cached && cached.minutesByDay && typeof cached.minutesByDay === "object");
    let fileDaily = null;
    let fileMinutes = null;
    let consumedOffset = 0;

    if (cached && hasCachedMinutes && cached.mtimeMs === fileInfo.mtimeMs && cached.size === fileInfo.size) {
      fileDaily = cached.daily;
      fileMinutes = cached.minutesByDay;
      consumedOffset = cached.offset ?? fileInfo.size;
    } else {
      const canReadIncremental = Boolean(cached && hasCachedMinutes && typeof cached.offset === "number" && cached.offset > 0 && fileInfo.size >= cached.offset);
      const startOffset = canReadIncremental ? cached.offset : 0;
      fileDaily = canReadIncremental ? cloneDaily(cached.daily) : {};
      fileMinutes = canReadIncremental ? cloneMinutesByDay(cached.minutesByDay) : {};
      consumedOffset = startOffset;

      try {
        const stream = createReadStream(fileInfo.path, { start: startOffset });
        let carry = Buffer.alloc(0);
        try {
          for await (const chunk of stream) {
            const buf = carry.length > 0 ? Buffer.concat([carry, chunk]) : chunk;
            let lineStart = 0;
            while (lineStart < buf.length) {
              const nlIdx = buf.indexOf(0x0a, lineStart);
              if (nlIdx === -1) break;
              const lineBuf = buf.subarray(lineStart, nlIdx);
              consumedOffset += (nlIdx - lineStart) + 1;
              lineStart = nlIdx + 1;
              const line = lineBuf.toString("utf8");
              if (!line.includes("\"output_tokens\"")) continue;
              try {
                const obj = JSON.parse(line);
                const inp = Number(obj.input_tokens);
                const out = Number(obj.output_tokens);
                const cacheRead = Number(obj.cache_read_tokens);
                const safeInp = Number.isFinite(inp) && inp > 0 ? Math.round(inp) : 0;
                const safeOut = Number.isFinite(out) && out > 0 ? Math.round(out) : 0;
                const safeCache = Number.isFinite(cacheRead) && cacheRead > 0 ? Math.round(cacheRead) : 0;
                const total = safeInp + safeOut + safeCache;
                if (total <= 0) continue;
                const dt = typeof obj.created_at === "string" ? new Date(obj.created_at) : null;
                if (!dt || Number.isNaN(dt.getTime())) continue;
                const dayKey = formatBeijingDateKey(dt);
                if (dayKey < cutoffKey) continue;
                const bucket = fileDaily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
                bucket.totalTokens += total;
                bucket.freshTokens += safeInp + safeOut;
                bucket.cacheReadTokens += safeCache;
                fileDaily[dayKey] = bucket;
                if (dayKey >= minuteCutoffKey) {
                  const minKey = String(Math.floor(dt.getTime() / 60_000));
                  const dayMins = fileMinutes[dayKey] || (fileMinutes[dayKey] = {});
                  dayMins[minKey] = (dayMins[minKey] || 0) + total;
                }
              } catch {
                // Ignore malformed JSONL line
              }
            }
            carry = lineStart < buf.length ? Buffer.from(buf.subarray(lineStart)) : Buffer.alloc(0);
          }
          // Handle final line without trailing newline (leave offset before partial line unless valid JSON)
          if (carry.length > 0) {
            const tail = carry.toString("utf8");
            if (tail.includes("\"output_tokens\"")) {
              try {
                const obj = JSON.parse(tail);
                const inp = Number(obj.input_tokens);
                const out = Number(obj.output_tokens);
                const cacheRead = Number(obj.cache_read_tokens);
                const safeInp = Number.isFinite(inp) && inp > 0 ? Math.round(inp) : 0;
                const safeOut = Number.isFinite(out) && out > 0 ? Math.round(out) : 0;
                const safeCache = Number.isFinite(cacheRead) && cacheRead > 0 ? Math.round(cacheRead) : 0;
                const total = safeInp + safeOut + safeCache;
                const dt = typeof obj.created_at === "string" ? new Date(obj.created_at) : null;
                if (total > 0 && dt && !Number.isNaN(dt.getTime())) {
                  const dayKey = formatBeijingDateKey(dt);
                  if (dayKey >= cutoffKey) {
                    const bucket = fileDaily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
                    bucket.totalTokens += total;
                    bucket.freshTokens += safeInp + safeOut;
                    bucket.cacheReadTokens += safeCache;
                    fileDaily[dayKey] = bucket;
                    if (dayKey >= minuteCutoffKey) {
                      const minKey = String(Math.floor(dt.getTime() / 60_000));
                      const dayMins = fileMinutes[dayKey] || (fileMinutes[dayKey] = {});
                      dayMins[minKey] = (dayMins[minKey] || 0) + total;
                    }
                  }
                }
                consumedOffset += carry.length;
              } catch {
                // Partial trailing write in progress; keep consumedOffset before it for next tick
              }
            } else {
              consumedOffset += carry.length;
            }
          }
        } finally {
          stream.destroy();
        }
      } catch {
        // Ignore unreadable transient file
      }
    }
    nextCache.set(fileInfo.path, { mtimeMs: fileInfo.mtimeMs, size: fileInfo.size, offset: consumedOffset, daily: fileDaily, minutesByDay: fileMinutes });
    mergeConvDaily(convId, fileDaily, fileMinutes);
  }

  const sqliteMod = dbFilesByConvId.size > 0 ? await loadNodeSqlite() : null;
  for (const [convId, dbInfo] of dbFilesByConvId.entries()) {
    const cacheKey = `db:${dbInfo.path}`;
    const cached = cache instanceof Map ? cache.get(cacheKey) : null;
    const hasCachedMinutes = Boolean(cached && cached.minutesByDay && typeof cached.minutesByDay === "object");
    let dbDaily = null;
    let dbMinutes = null;
    if (cached && hasCachedMinutes && cached.mtimeMs === dbInfo.mtimeMs && cached.size === dbInfo.size) {
      dbDaily = cached.daily;
      dbMinutes = cached.minutesByDay;
    } else {
      dbMinutes = {};
      dbDaily = (await parseAntigravitySqliteDb(dbInfo.path, { sessionId: convId, cutoffKey, minuteCutoffKey, minutesOut: dbMinutes, sqliteMod })) || {};
    }
    nextCache.set(cacheKey, { mtimeMs: dbInfo.mtimeMs, size: dbInfo.size, daily: dbDaily, minutesByDay: dbMinutes });
    mergeConvDaily(convId, dbDaily, dbMinutes);
  }

  const daily = {};
  for (const [convId, convDays] of perConvDaily.entries()) {
    if (excludedSet?.has(convId)) continue;
    for (const [dayKey, entry] of Object.entries(convDays)) {
      if (dayKey < cutoffKey) continue;
      const dst = daily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
      dst.totalTokens += entry.totalTokens;
      dst.freshTokens += entry.freshTokens;
      dst.cacheReadTokens += entry.cacheReadTokens;
      daily[dayKey] = dst;
    }
  }

  const minutesByDay = {};
  for (const [convId, convMins] of perConvMinutes.entries()) {
    if (excludedSet?.has(convId)) continue;
    for (const [dayKey, dayMins] of Object.entries(convMins)) {
      if (dayKey < minuteCutoffKey || !dayMins) continue;
      const dst = minutesByDay[dayKey] || (minutesByDay[dayKey] = {});
      for (const [minKey, tok] of Object.entries(dayMins)) {
        dst[minKey] = (dst[minKey] || 0) + tok;
      }
    }
  }

  let totalTokens = 0;
  let freshTokens = 0;
  let cacheReadTokens = 0;
  for (const entry of Object.values(daily)) {
    totalTokens += entry.totalTokens;
    freshTokens += entry.freshTokens;
    cacheReadTokens += entry.cacheReadTokens;
  }

  const uniqueConvIds = new Set([...filesByConvId.keys(), ...dbFilesByConvId.keys()].filter((id) => !excludedSet?.has(id)));
  return {
    daily,
    minutesByDay,
    totalTokens,
    freshTokens,
    cacheReadTokens,
    fileCount: uniqueConvIds.size,
    nextCache,
  };
}

export function normalizeAgyUsagePayload(payload) {
  const groups = payload?.command?.data?.groups ?? payload?.data?.groups ?? payload?.groups;
  if (!Array.isArray(groups)) return [];

  const buckets = [];
  for (const group of groups) {
    const rawGroupName = sanitizeContractText(group?.name, 80, "");
    const shortGroup = /claude|gpt/i.test(rawGroupName) ? "Claude/GPT" : /gemini/i.test(rawGroupName) ? "Gemini" : rawGroupName;
    for (const b of group?.buckets ?? []) {
      const frac = b?.remaining_fraction ?? b?.remainingFraction;
      if (typeof frac !== "number" || !Number.isFinite(frac)) continue;
      const clampedFrac = Math.min(1, Math.max(0, frac));
      const remainingPct = Number((clampedFrac * 100).toFixed(2));
      const usedPct = Number(((1 - clampedFrac) * 100).toFixed(2));
      const cleanWindow = sanitizeContractText(b.window, 24, "") || null;
      const windowTag = cleanWindow === "5h" ? "5h" : cleanWindow === "weekly" ? "每周" : (cleanWindow || "");
      const modelId = sanitizeContractText(b.id || `${shortGroup || "quota"}-${cleanWindow || "quota"}`, 80, "quota");
      const label = sanitizeContractText(
        shortGroup && windowTag ? `${shortGroup} · ${windowTag}` : (b.name || b.id || "Quota"),
        80,
        "Quota",
      );
      buckets.push({
        modelId,
        label,
        groupName: rawGroupName || null,
        window: cleanWindow,
        remainingPct,
        usedPct,
        resetAt: normalizeResetIso(b.reset_time ?? b.resetAt),
        description: typeof b.description === "string" ? b.description : null,
      });
    }
  }
  // Order: Gemini 5h, Gemini 每周, Claude/GPT 5h, Claude/GPT 每周
  const order = { "gemini-5h": 0, "gemini-weekly": 1, "3p-5h": 2, "3p-weekly": 3 };
  buckets.sort((a, b) => (order[a.modelId] ?? 99) - (order[b.modelId] ?? 99));
  return buckets.slice(0, 16);
}

export function parseMacSystemProxy(scutilOutput) {
  const text = String(scutilOutput || "");
  if (!text) return null;
  const readStr = (key) => {
    const m = text.match(new RegExp(`^\\s*${key}\\s*:\\s*([^\\s\\r\\n]+)\\s*$`, "m"));
    return m ? m[1].trim() : "";
  };
  const readInt = (key) => {
    const v = Number(readStr(key));
    return Number.isInteger(v) && v > 0 && v <= 65535 ? v : 0;
  };
  const isSafeHost = (h) => Boolean(h) && /^[a-zA-Z0-9._:-]+$/.test(h) && !h.includes("@");
  const formatHost = (h) => (h.includes(":") && !h.startsWith("[") ? `[${h}]` : h);

  const env = {};
  if (readInt("HTTPSEnable") === 1) {
    const host = readStr("HTTPSProxy");
    const port = readInt("HTTPSPort");
    if (isSafeHost(host) && port) env.HTTPS_PROXY = `http://${formatHost(host)}:${port}`;
  }
  if (readInt("HTTPEnable") === 1) {
    const host = readStr("HTTPProxy");
    const port = readInt("HTTPPort");
    if (isSafeHost(host) && port) env.HTTP_PROXY = `http://${formatHost(host)}:${port}`;
  }
  if (readInt("SOCKSEnable") === 1) {
    const host = readStr("SOCKSProxy");
    const port = readInt("SOCKSPort");
    if (isSafeHost(host) && port) env.ALL_PROXY = `socks5://${formatHost(host)}:${port}`;
  }
  if (!env.HTTPS_PROXY && env.HTTP_PROXY) env.HTTPS_PROXY = env.HTTP_PROXY;
  if (!env.HTTPS_PROXY && env.ALL_PROXY) env.HTTPS_PROXY = env.ALL_PROXY;
  return Object.keys(env).length > 0 ? env : null;
}

export async function detectMacSystemProxyEnv(platform = process.platform) {
  if (platform !== "darwin") return null;
  for (const bin of ["/usr/sbin/scutil", "scutil"]) {
    try {
      const { stdout } = await execFileBounded(bin, ["--proxy"], { timeout: 2500 });
      return parseMacSystemProxy(stdout);
    } catch {
      // Try next scutil path
    }
  }
  return null;
}

export async function findAgyBinaries(platform = process.platform, homeDir = os.homedir()) {
  const candidates = [];
  if (process.env.AGY_BIN) candidates.push(process.env.AGY_BIN);
  if (platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA || join(homeDir, "AppData", "Local");
    const appData = process.env.APPDATA || join(homeDir, "AppData", "Roaming");
    candidates.push(
      join(homeDir, ".local", "bin", "agy.exe"),
      join(homeDir, ".gemini", "antigravity-cli", "bin", "agy.exe"),
      join(homeDir, ".antigravity", "bin", "agy.exe"),
      join(localAppData, "Programs", "Antigravity", "agy.exe"),
      join(localAppData, "Programs", "Antigravity", "resources", "bin", "agy.exe"),
      join(localAppData, "Antigravity", "agy.exe"),
      join(appData, "npm", "agy.cmd"),
      "agy.exe",
      "agy.cmd",
      "agy",
    );
  } else {
    candidates.push(
      join(homeDir, ".local", "bin", "agy"),
      join(homeDir, ".gemini", "antigravity-cli", "bin", "agy"),
      join(homeDir, ".antigravity", "bin", "agy"),
      join(homeDir, ".npm-global", "bin", "agy"),
      join(homeDir, ".volta", "bin", "agy"),
      join(homeDir, ".bun", "bin", "agy"),
      "/opt/homebrew/bin/agy",
      "/usr/local/bin/agy",
      ...(platform === "darwin" ? [
        "/Applications/Antigravity.app/Contents/Resources/app/bin/agy",
        "/Applications/Antigravity.app/Contents/Resources/bin/agy",
      ] : []),
      "agy",
    );
    try {
      const nvmDir = join(homeDir, ".nvm", "versions", "node");
      const versions = await readdir(nvmDir);
      for (const ver of versions.sort().reverse()) {
        candidates.push(join(nvmDir, ver, "bin", "agy"));
      }
    } catch {
      // No nvm directory
    }
  }
  const existing = [];
  for (const bin of new Set(candidates)) {
    if (!bin.includes("/") && !bin.includes("\\")) {
      existing.push(bin);
      continue;
    }
    try {
      await access(bin);
      existing.push(bin);
    } catch {
      // Binary not at this path
    }
  }
  return existing;
}

export function parseAgyUsageStdout(stdout) {
  const text = String(stdout || "").trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    const lines = text.split(/\r?\n/).reverse();
    for (const line of lines) {
      const s = line.trim();
      if (!s.startsWith("{") || !s.endsWith("}")) continue;
      try {
        const parsed = JSON.parse(s);
        if (parsed && typeof parsed === "object" && (parsed.command || parsed.groups || parsed.data)) {
          return parsed;
        }
      } catch {
        // Keep scanning lines
      }
    }
    return null;
  }
}

export function buildAgyUsageExecSpec(bin, platform = process.platform) {
  // On Windows Node >=20.12, invoking .cmd/.bat directly with execFile throws EINVAL unless routed through cmd.exe.
  if (platform === "win32" && (/\.(?:cmd|bat)$/i.test(bin) || bin === "agy")) {
    const quotedBin = /\s/.test(bin) ? `"${bin.replaceAll('"', "")}"` : bin;
    return {
      command: "cmd.exe",
      args: ["/d", "/s", "/c", `${quotedBin} usage --json`],
      windowsVerbatimArguments: /\s/.test(bin),
    };
  }
  return { command: bin, args: ["usage", "--json"], windowsVerbatimArguments: false };
}

export async function queryAgyCliUsage(
  binCandidates,
  platform = process.platform,
  {
    execImpl = execFileBounded,
    detectProxyImpl = detectMacSystemProxyEnv,
    baseEnv = process.env,
  } = {},
) {
  const bins = binCandidates ?? await findAgyBinaries(platform);
  const tryBins = async (extraEnv) => {
    let lastError = null;
    for (const bin of bins) {
      try {
        const spec = buildAgyUsageExecSpec(bin, platform);
        const { stdout } = await execImpl(spec.command, spec.args, {
          timeout: 12_000,
          maxBuffer: 1024 * 1024,
          windowsHide: true,
          ...(spec.windowsVerbatimArguments ? { windowsVerbatimArguments: true } : {}),
          ...(extraEnv ? { env: { ...baseEnv, ...extraEnv } } : {}),
        });
        const json = parseAgyUsageStdout(stdout);
        if (!json || json.status !== "SUCCESS") {
          lastError = json?.error || json?.status || "non-success output";
          continue;
        }
        const buckets = normalizeAgyUsagePayload(json);
        if (buckets.length > 0) {
          return { status: "connected", binary: bin, accountEmail: extractAccountEmail(json), buckets, error: null };
        }
      } catch (err) {
        lastError = err?.code || err?.message || "exec failed";
      }
    }
    return { status: "unavailable", binary: null, accountEmail: null, buckets: [], error: lastError };
  };

  const first = await tryBins(null);
  if (first.status === "connected") return first;

  // On macOS launchd background services, shell proxy vars are omitted even when system proxy is enabled.
  const hasExplicitProxy = Boolean(
    baseEnv.HTTPS_PROXY || baseEnv.https_proxy || baseEnv.HTTP_PROXY || baseEnv.http_proxy || baseEnv.ALL_PROXY || baseEnv.all_proxy,
  );
  if (platform === "darwin" && !hasExplicitProxy && bins.length > 0) {
    const sysProxy = await detectProxyImpl(platform);
    if (sysProxy) {
      const retried = await tryBins(sysProxy);
      if (retried.status === "connected") return retried;
      return { ...retried, error: retried.error || first.error };
    }
  }
  return first;
}
