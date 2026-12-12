import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { access, open, readdir, stat } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import { basename, join } from "node:path";
import { createInterface } from "node:readline";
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
// Match `agy` / `agy.exe` / `agy.cmd` as the actual executable (supports subcommands like `agy acp` and spaces inside dirs).
const AGY_EXEC_MATCH_RE = /^(?:"([^"]*?[/\\]agy(?:\.exe|\.cmd)?)"|([^\n]*?[/\\]agy(?:\.exe|\.cmd)?|agy(?:\.exe|\.cmd)?))(?:\s|$)/i;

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
    const match = line.match(/(?:127\.0\.0\.1|\[::1\]|\*|localhost):(\d{2,5})\s*(?:\(LISTEN\)|$)/i)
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
  const { stdout } = await execFileAsync("powershell", ["-NoProfile", "-Command", script], { timeout: 5000 });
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

export function extractAccountEmail(payload) {
  const email = payload?.userStatus?.email
    ?? payload?.userStatus?.userTier?.email
    ?? payload?.email
    ?? null;
  return typeof email === "string" && email.includes("@") ? email.trim().toLowerCase() : null;
}

export function normalizeQuotaResponse(payload) {
  if (!payload || typeof payload !== "object") return [];
  const groupedBuckets = normalizeAgyUsagePayload(payload);
  if (groupedBuckets.length > 0) return groupedBuckets;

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
    const rawFrac = info.remainingFraction ?? info.remaining_fraction ?? info.remainingPct;
    if (typeof rawFrac !== "number" || !Number.isFinite(rawFrac)) continue;
    const remainingPct = rawFrac > 1 ? Math.min(100, Math.max(0, rawFrac)) : Math.min(100, Math.max(0, rawFrac * 100));
    const roundedRemaining = Number(remainingPct.toFixed(1));
    const usedPct = Number((100 - roundedRemaining).toFixed(1));
    const label = String(item.label ?? item.displayName ?? item.modelOrAlias?.model ?? item.modelId ?? "Unknown").trim();
    const modelId = String(item.modelOrAlias?.model ?? item.modelId ?? label).trim();
    const resetAt = typeof info.resetTime === "string" ? info.resetTime : typeof info.resetAt === "string" ? info.resetAt : null;

    if (!seen.has(label)) {
      seen.set(label, {
        modelId,
        label,
        remainingPct: roundedRemaining,
        usedPct,
        resetAt,
      });
    }
  }
  return [...seen.values()];
}

function loopbackPostJson(scheme, port, path, headers, bodyText, timeoutMs = 2500) {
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
      hostname: "127.0.0.1",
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
  for (const scheme of ["https", "http"]) {
    const json = await loopbackPostJson(scheme, port, path, headers, IDE_RPC_BODY);
    if (!json) continue;
    const models = normalizeQuotaResponse(json);
    if (models.length > 0) {
      return { ok: true, method, models, accountEmail: extractAccountEmail(json) };
    }
  }
  return null;
}

export async function queryAntigravityQuota({ pid, csrfToken, ports }) {
  const methods = ["RetrieveUserQuotaSummary", "GetUserStatus"];
  for (const port of ports) {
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
  }
  return { status: "unreachable", pid, port: ports[0] ?? null, method: null, accountEmail: null, models: [] };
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
  }
  if (process.env.GEMINI_CLI_HOME) {
    roots.add(join(process.env.GEMINI_CLI_HOME, "antigravity-cli"));
  }
  const conversationDirs = [];
  const brainDirs = [];
  const metaFiles = [];
  for (const root of roots) {
    conversationDirs.push(join(root, "conversations"));
    brainDirs.push(join(root, "brain"));
    metaFiles.push(join(root, "cli.log"), join(root, "history.jsonl"));
  }
  const orcaSessionRoots = new Set();
  for (const h of homes) {
    orcaSessionRoots.add(join(h, "Library", "Application Support", "orca", "agy-sessions"));
    orcaSessionRoots.add(join(h, ".config", "orca", "agy-sessions"));
    orcaSessionRoots.add(join(h, ".local", "share", "orca", "agy-sessions"));
  }
  if (process.env.APPDATA) orcaSessionRoots.add(join(process.env.APPDATA, "orca", "agy-sessions"));
  if (process.env.LOCALAPPDATA) orcaSessionRoots.add(join(process.env.LOCALAPPDATA, "orca", "agy-sessions"));
  return { conversationDirs, brainDirs, orcaSessionRoots: [...orcaSessionRoots], metaFiles };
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

function formatLocalDateKey(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

// Metadata-only probe (stat size & mtimeMs); never reads conversation contents or credentials.
export async function probeAgyCliActivity(paths = defaultAgyStatePaths(), prevSizes = new Map(), now = new Date()) {
  const startOfDayMs = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const dailyMap = new Map();
  for (let i = 29; i >= 0; i -= 1) {
    const d = new Date(startOfDayMs - i * 86_400_000);
    dailyMap.set(formatLocalDateKey(d), { date: formatLocalDateKey(d), sessions: 0, bytes: 0 });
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
    if (s.mtimeMs >= startOfDayMs) activeSessionsToday += 1;
    const dayKey = formatLocalDateKey(new Date(s.mtimeMs));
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

// Extracts ONLY numeric token counters (input_tokens, output_tokens, cache_read_tokens) & timestamps
// from local agy/Orca/IDE transcript.jsonl files; never extracts, stores, or uploads message text.
export async function probeAgyTranscriptTokens(
  paths = defaultAgyStatePaths(),
  cache = new Map(),
  now = new Date(),
) {
  const orcaBrainDirs = await expandOrcaSubdirs(paths.orcaSessionRoots, "brain");
  const allBrainDirs = [...(paths.brainDirs || []), ...orcaBrainDirs];
  const cutoffKey = formatBeijingDateKey(new Date(now.getTime() - 34 * 86_400_000));

  // Deduplicate by conversation directory ID in case mirrored dirs exist
  const filesByConvId = new Map();
  for (const brainDir of allBrainDirs) {
    try {
      const entries = await readdir(brainDir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const transcriptPath = join(brainDir, entry.name, ".system_generated", "logs", "transcript.jsonl");
        try {
          const info = await stat(transcriptPath);
          if (!info.isFile() || info.size === 0) continue;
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

  const nextCache = new Map();
  const daily = {};

  for (const fileInfo of filesByConvId.values()) {
    const cached = cache instanceof Map ? cache.get(fileInfo.path) : null;
    let fileDaily = null;
    if (cached && cached.mtimeMs === fileInfo.mtimeMs && cached.size === fileInfo.size) {
      fileDaily = cached.daily;
    } else {
      fileDaily = {};
      try {
        const stream = createReadStream(fileInfo.path, { encoding: "utf8" });
        const rl = createInterface({ input: stream, crlfDelay: Infinity });
        try {
          for await (const line of rl) {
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
            } catch {
              // Ignore malformed/partial JSONL line
            }
          }
        } finally {
          rl.close();
          stream.destroy();
        }
      } catch {
        // Ignore unreadable transient file
      }
    }
    nextCache.set(fileInfo.path, { mtimeMs: fileInfo.mtimeMs, size: fileInfo.size, daily: fileDaily });

    for (const [dayKey, entry] of Object.entries(fileDaily)) {
      if (dayKey < cutoffKey) continue;
      const dst = daily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
      dst.totalTokens += entry.totalTokens;
      dst.freshTokens += entry.freshTokens;
      dst.cacheReadTokens += entry.cacheReadTokens;
      daily[dayKey] = dst;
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

  return {
    daily,
    totalTokens,
    freshTokens,
    cacheReadTokens,
    fileCount: filesByConvId.size,
    nextCache,
  };
}

export function normalizeAgyUsagePayload(payload) {
  const groups = payload?.command?.data?.groups ?? payload?.data?.groups ?? payload?.groups;
  if (!Array.isArray(groups)) return [];

  const buckets = [];
  for (const group of groups) {
    const groupName = String(group?.name ?? "").trim();
    const shortGroup = /claude|gpt/i.test(groupName) ? "Claude/GPT" : /gemini/i.test(groupName) ? "Gemini" : groupName;
    for (const b of group?.buckets ?? []) {
      const frac = b?.remaining_fraction ?? b?.remainingFraction;
      if (typeof frac !== "number" || !Number.isFinite(frac)) continue;
      const clampedFrac = Math.min(1, Math.max(0, frac));
      const remainingPct = Number((clampedFrac * 100).toFixed(2));
      const usedPct = Number(((1 - clampedFrac) * 100).toFixed(2));
      const windowTag = b.window === "5h" ? "5h" : b.window === "weekly" ? "每周" : String(b.window || "");
      buckets.push({
        modelId: String(b.id || `${shortGroup}-${b.window || "quota"}`),
        label: shortGroup && windowTag ? `${shortGroup} · ${windowTag}` : String(b.name || b.id || "Quota"),
        groupName,
        window: b.window || null,
        remainingPct,
        usedPct,
        resetAt: typeof b.reset_time === "string" && b.reset_time ? b.reset_time : null,
        description: typeof b.description === "string" ? b.description : null,
      });
    }
  }
  // Order: Gemini 5h, Gemini 每周, Claude/GPT 5h, Claude/GPT 每周
  const order = { "gemini-5h": 0, "gemini-weekly": 1, "3p-5h": 2, "3p-weekly": 3 };
  buckets.sort((a, b) => (order[a.modelId] ?? 99) - (order[b.modelId] ?? 99));
  return buckets;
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

  const env = {};
  if (readInt("HTTPSEnable") === 1) {
    const host = readStr("HTTPSProxy");
    const port = readInt("HTTPSPort");
    if (isSafeHost(host) && port) env.HTTPS_PROXY = `http://${host}:${port}`;
  }
  if (readInt("HTTPEnable") === 1) {
    const host = readStr("HTTPProxy");
    const port = readInt("HTTPPort");
    if (isSafeHost(host) && port) env.HTTP_PROXY = `http://${host}:${port}`;
  }
  if (readInt("SOCKSEnable") === 1) {
    const host = readStr("SOCKSProxy");
    const port = readInt("SOCKSPort");
    if (isSafeHost(host) && port) env.ALL_PROXY = `socks5://${host}:${port}`;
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
      join(localAppData, "Programs", "Antigravity", "agy.exe"),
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
      "/opt/homebrew/bin/agy",
      "/usr/local/bin/agy",
      ...(platform === "darwin" ? ["/Applications/Antigravity.app/Contents/Resources/app/bin/agy"] : []),
      "agy",
    );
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
    return { command: "cmd.exe", args: ["/d", "/s", "/c", bin, "usage", "--json"] };
  }
  return { command: bin, args: ["usage", "--json"] };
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
