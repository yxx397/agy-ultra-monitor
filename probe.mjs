import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createReadStream, existsSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { access, open, readdir, stat } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import { basename, dirname, join, resolve, win32 } from "node:path";
import tls from "node:tls";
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

function expandLeadingTilde(p, homeDir) {
  return typeof p === "string" ? p.trim().replace(/^~(?=$|[\\/])/, () => homeDir) : "";
}

export function inferSurfaceFromPath(dirPath) {
  const norm = String(dirPath || "").replace(/\\/g, "/").toLowerCase();
  if (/\/agy-sessions\/[^/]+(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "orca";
  if (/\/\.gemini\/sessions\/[a-f0-9]{32}(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "orca";
  if (/\/antigravity-(?:agy-)?chat\/antigravity-acp(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "orca";
  if (/\/providers\/antigravity\/[a-f0-9]{64}\/antigravity-acp(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "t3code";
  if (/\/antigravity-acp(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "acp";
  if (/\/antigravity-cli(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "cli";
  if (/\/antigravity-ide(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "ide";
  if (/\/antigravity(?:-backup)?(?:\/(?:conversations|brain))?\/?$/.test(norm)) return "desktopApp";
  return "cli";
}

export function isHostedSurface(surface) {
  return surface === "orca" || surface === "t3code" || surface === "acp";
}

export function defaultAgyStatePaths(homeDir = os.homedir(), {
  platform = process.platform,
  env = homeDir === os.homedir() ? process.env : process.env,
} = {}) {
  const homes = new Set([homeDir]);
  if (env.USERPROFILE) homes.add(env.USERPROFILE);
  if (platform === "win32" && env.HOMEDRIVE && env.HOMEPATH) {
    homes.add(`${env.HOMEDRIVE}${env.HOMEPATH}`);
  }
  const roots = new Set();
  for (const h of homes) {
    roots.add(join(h, ".gemini", "antigravity-cli"));
    roots.add(join(h, ".gemini", "antigravity"));
    roots.add(join(h, ".gemini", "antigravity-ide"));
    roots.add(join(h, ".gemini", "antigravity-backup"));
    roots.add(join(h, ".gemini", "antigravity-acp"));
    roots.add(join(h, ".config", "antigravity"));
  }
  if (env.GEMINI_CLI_HOME) {
    const cliHome = expandLeadingTilde(env.GEMINI_CLI_HOME, homeDir);
    if (cliHome) roots.add(join(cliHome, "antigravity-cli"));
  }
  if (env.GEMINI_HOME) {
    const gemHome = expandLeadingTilde(env.GEMINI_HOME, homeDir);
    if (gemHome) {
      roots.add(join(gemHome, "antigravity"));
      roots.add(join(gemHome, "antigravity-cli"));
      roots.add(join(gemHome, "antigravity-ide"));
      roots.add(join(gemHome, "antigravity-acp"));
    }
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
  if (env.ANTIGRAVITY_DATA_DIR) {
    for (const rawEntry of env.ANTIGRAVITY_DATA_DIR.split(",")) {
      const entry = expandLeadingTilde(rawEntry, homeDir);
      if (!entry) continue;
      if (basename(entry) === "conversations") {
        conversationDirsSet.add(entry);
      } else {
        conversationDirsSet.add(join(entry, "conversations"));
        brainDirsSet.add(join(entry, "brain"));
      }
    }
  }

  // Orca managed session roots + legacy shared Orca ACP homes + Windows cross-volume slots
  const orcaBaseDirs = new Set();
  if (env.ORCA_USER_DATA_PATH) {
    const customOrca = expandLeadingTilde(env.ORCA_USER_DATA_PATH, homeDir);
    if (customOrca) orcaBaseDirs.add(customOrca);
  }
  if (env.XDG_CONFIG_HOME) {
    const xdg = expandLeadingTilde(env.XDG_CONFIG_HOME, homeDir);
    if (xdg) orcaBaseDirs.add(join(xdg, "orca"));
  }
  for (const h of homes) {
    orcaBaseDirs.add(join(h, "Library", "Application Support", "orca"));
    orcaBaseDirs.add(join(h, ".config", "orca"));
    orcaBaseDirs.add(join(h, ".local", "share", "orca"));
  }
  if (env.APPDATA) orcaBaseDirs.add(join(env.APPDATA, "orca"));
  if (env.LOCALAPPDATA) orcaBaseDirs.add(join(env.LOCALAPPDATA, "orca"));

  const orcaSessionRoots = new Set();
  for (const base of orcaBaseDirs) {
    orcaSessionRoots.add(join(base, "agy-sessions"));
    for (const folder of ["antigravity-chat", "antigravity-agy-chat"]) {
      conversationDirsSet.add(join(base, folder, "antigravity-acp", "conversations"));
      brainDirsSet.add(join(base, folder, "antigravity-acp", "brain"));
    }
  }
  // Windows cross-volume Orca slots live under %USERPROFILE%\.gemini\sessions\<32hex>
  if (platform === "win32") {
    const primaryOrca = env.ORCA_USER_DATA_PATH
      ? expandLeadingTilde(env.ORCA_USER_DATA_PATH, homeDir)
      : (env.APPDATA ? join(env.APPDATA, "orca") : "");
    for (const h of homes) {
      const geminiDir = join(h, ".gemini");
      if (!primaryOrca || win32.isAbsolute(win32.relative(geminiDir, primaryOrca))) {
        orcaSessionRoots.add(join(geminiDir, "sessions"));
      }
    }
  }

  // T3 Code hosted Antigravity provider slots (~/.t3/{userdata,dev}/providers/antigravity/<64hex>/antigravity-acp)
  const t3SessionRoots = new Set();
  const customT3Home = env.T3CODE_HOME ? expandLeadingTilde(env.T3CODE_HOME, homeDir) : "";
  if (customT3Home) {
    t3SessionRoots.add(join(customT3Home, "userdata", "providers", "antigravity"));
  } else {
    for (const h of homes) {
      t3SessionRoots.add(join(h, ".t3", "userdata", "providers", "antigravity"));
      t3SessionRoots.add(join(h, ".t3", "dev", "providers", "antigravity"));
    }
  }

  return {
    conversationDirs: [...conversationDirsSet],
    brainDirs: [...brainDirsSet],
    orcaSessionRoots: [...orcaSessionRoots],
    t3SessionRoots: [...t3SessionRoots],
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

async function expandHostedSubdirs(sessionRoots = [], nestedParts = [], leaf, slotPattern = null) {
  const dirs = [];
  for (const root of sessionRoots || []) {
    try {
      const entries = await readdir(root, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        if (slotPattern && !slotPattern.test(entry.name)) continue;
        dirs.push(join(root, entry.name, ...nestedParts, leaf));
      }
    } catch {
      // Directory may not exist on machines without this host
    }
  }
  return dirs;
}

async function expandOrcaSubdirs(orcaSessionRoots = [], leaf) {
  return expandHostedSubdirs(orcaSessionRoots, [], leaf);
}

async function expandT3Subdirs(t3SessionRoots = [], leaf) {
  return expandHostedSubdirs(t3SessionRoots, ["antigravity-acp"], leaf, /^[a-f0-9]{64}$/i);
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
  const t3ConvDirs = await expandT3Subdirs(paths.t3SessionRoots, "conversations");
  const allConvDirs = [...(paths.conversationDirs || []), ...orcaConvDirs, ...t3ConvDirs];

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

// Zero-dependency read-only Protobuf + SQLite parser for Antigravity IDE/CLI/Desktop/Orca/T3/ACP `.db` files.
// Extracts ONLY numeric token counters, timestamps, and short step fingerprints (never conversation text or secrets).
const SCAN_CACHE_VERSION = 2;
const STEP_USAGE_SQL =
  "SELECT idx, metadata FROM steps WHERE step_type IN (15, 23) AND status IN (3, 5, 6, 7) AND metadata IS NOT NULL ORDER BY idx ASC";
const IDE_STATE_AUTH_QUERY =
  "SELECT key, value FROM ItemTable WHERE key IN ('google.google-antigravity', 'antigravityAuthStatus')";

let sqliteModulePromise = null;
let cliSqliteAvailable = null;
let cliSqliteSupportsReadonly = true;
let pythonSqliteBin = undefined;

export function suppressSqliteExperimentalWarning(proc = globalThis.process) {
  if (!proc || typeof proc.emitWarning !== "function") return false;
  if (proc.emitWarning.__agySqliteQuiet) return true;
  const origEmitWarning = proc.emitWarning;
  const wrapped = function agyQuietSqliteEmitWarning(warning, ...args) {
    const msg = typeof warning === "string" ? warning : String(warning?.message || "");
    const opt = args[0];
    const type = typeof opt === "string"
      ? opt
      : String((opt && typeof opt === "object" ? opt.type : "") || warning?.name || "");
    if (type === "ExperimentalWarning" && /sqlite/i.test(msg)) return;
    return origEmitWarning.call(this, warning, ...args);
  };
  wrapped.__agySqliteQuiet = true;
  proc.emitWarning = wrapped;
  return true;
}

async function loadNodeSqlite() {
  if (!sqliteModulePromise) {
    suppressSqliteExperimentalWarning();
    sqliteModulePromise = import("node:sqlite").catch(() => null);
  }
  return sqliteModulePromise;
}

// Pure-JS read-only SQLite WAL (Write-Ahead Log) frame merger (SQLite fileformat2 WAL spec).
// Lets snapshot readers see live uncommitted-to-main-db WAL transactions without locking or mutating source files.
const WAL_MAGIC_LE = 0x377f0682;
const WAL_MAGIC_BE = 0x377f0683;
const WAL_FORMAT_VERSION = 3007000;
const WAL_HEADER_SIZE = 32;
const WAL_FRAME_HEADER_SIZE = 24;
const MAX_WAL_OUTPUT_BYTES = 256 * 1024 * 1024;

function walChecksumBytes(bytes, offset, length, bigEndian, s0Init, s1Init) {
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, length);
  const littleEndian = !bigEndian;
  let s0 = s0Init >>> 0;
  let s1 = s1Init >>> 0;
  for (let i = 0; i + 8 <= length; i += 8) {
    const x0 = view.getUint32(i, littleEndian);
    const x1 = view.getUint32(i + 4, littleEndian);
    s0 = (s0 + x0 + s1) >>> 0;
    s1 = (s1 + x1 + s0) >>> 0;
  }
  return [s0, s1];
}

function readSqlitePageSize(dbBytes) {
  if (!dbBytes || dbBytes.length < 100) return 0;
  const view = new DataView(dbBytes.buffer, dbBytes.byteOffset, 100);
  const raw = view.getUint16(16, false);
  if (raw === 1) return 65536;
  if (raw >= 512 && (raw & (raw - 1)) === 0) return raw;
  return 0;
}

export function mergeSqliteWalBuffers(dbBytes, walBytes) {
  if (!(dbBytes instanceof Uint8Array) || dbBytes.length < 100) return dbBytes;
  const pageSize = readSqlitePageSize(dbBytes);
  if (!pageSize) return dbBytes;

  const hasWalFlag = dbBytes[18] === 2 || dbBytes[19] === 2;
  const normalizeLegacyCopy = () => {
    if (!hasWalFlag) return dbBytes;
    const copy = new Uint8Array(dbBytes);
    copy[18] = 1;
    copy[19] = 1;
    return copy;
  };

  if (!(walBytes instanceof Uint8Array) || walBytes.length < WAL_HEADER_SIZE) {
    return normalizeLegacyCopy();
  }
  const walView = new DataView(walBytes.buffer, walBytes.byteOffset, walBytes.byteLength);
  const magic = walView.getUint32(0, false);
  if (magic !== WAL_MAGIC_LE && magic !== WAL_MAGIC_BE) return normalizeLegacyCopy();

  const bigEndianChecksum = magic === WAL_MAGIC_BE;
  const formatVersion = walView.getUint32(4, false);
  const walPageSize = walView.getUint32(8, false);
  if (formatVersion !== WAL_FORMAT_VERSION || walPageSize !== pageSize) return normalizeLegacyCopy();

  const salt1 = walView.getUint32(16, false);
  const salt2 = walView.getUint32(20, false);
  const headerCsum0 = walView.getUint32(24, false);
  const headerCsum1 = walView.getUint32(28, false);
  const [calcH0, calcH1] = walChecksumBytes(walBytes, 0, 24, bigEndianChecksum, 0, 0);
  if (calcH0 !== headerCsum0 || calcH1 !== headerCsum1) return normalizeLegacyCopy();

  const frameSize = WAL_FRAME_HEADER_SIZE + pageSize;
  let s0 = calcH0;
  let s1 = calcH1;
  let pending = [];
  const committedPages = new Map();
  let finalDbPages = Math.floor(dbBytes.length / pageSize);

  for (let offset = WAL_HEADER_SIZE; offset + frameSize <= walBytes.length; offset += frameSize) {
    const pageNumber = walView.getUint32(offset, false);
    const dbSizeAfterCommit = walView.getUint32(offset + 4, false);
    const fSalt1 = walView.getUint32(offset + 8, false);
    const fSalt2 = walView.getUint32(offset + 12, false);
    const fCsum0 = walView.getUint32(offset + 16, false);
    const fCsum1 = walView.getUint32(offset + 20, false);

    if (pageNumber === 0 || fSalt1 !== salt1 || fSalt2 !== salt2) break;

    const [t0, t1] = walChecksumBytes(walBytes, offset, 8, bigEndianChecksum, s0, s1);
    const [nextS0, nextS1] = walChecksumBytes(walBytes, offset + WAL_FRAME_HEADER_SIZE, pageSize, bigEndianChecksum, t0, t1);
    if (nextS0 !== fCsum0 || nextS1 !== fCsum1) break;

    s0 = nextS0;
    s1 = nextS1;
    pending.push({ pageNumber, dataOffset: offset + WAL_FRAME_HEADER_SIZE });

    if (dbSizeAfterCommit > 0) {
      for (const frame of pending) committedPages.set(frame.pageNumber, frame.dataOffset);
      finalDbPages = dbSizeAfterCommit;
      pending = [];
    }
  }

  if (committedPages.size === 0) return normalizeLegacyCopy();

  const maxAllowedOutBytes = Math.min(
    MAX_WAL_OUTPUT_BYTES,
    Math.max(dbBytes.length, 0) + walBytes.length + pageSize * 16,
  );
  const outLen = Math.max(finalDbPages * pageSize, pageSize);
  if (!Number.isSafeInteger(outLen) || outLen <= 0 || outLen > maxAllowedOutBytes) {
    return normalizeLegacyCopy();
  }
  const out = new Uint8Array(outLen);
  out.set(dbBytes.subarray(0, Math.min(dbBytes.length, outLen)), 0);

  for (const [pageNumber, dataOffset] of committedPages.entries()) {
    if (pageNumber < 1 || pageNumber > finalDbPages) continue;
    const dest = (pageNumber - 1) * pageSize;
    if (dest + pageSize <= out.length) {
      out.set(walBytes.subarray(dataOffset, dataOffset + pageSize), dest);
    }
  }
  if (out.length >= 20) {
    out[18] = 1;
    out[19] = 1;
  }
  return out;
}

export function readSqliteFileWithWal(filePath) {
  const dbBuf = readFileSync(filePath);
  const dbBytes = new Uint8Array(dbBuf.buffer, dbBuf.byteOffset, dbBuf.byteLength);
  const walPath = `${filePath}-wal`;
  let walBytes = null;
  if (existsSync(walPath)) {
    try {
      const walBuf = readFileSync(walPath);
      walBytes = new Uint8Array(walBuf.buffer, walBuf.byteOffset, walBuf.byteLength);
    } catch {
      walBytes = null;
    }
  }
  return mergeSqliteWalBuffers(dbBytes, walBytes);
}

// Pure-JS read-only SQLite3 table B-tree reader (zero-dependency fallback for Node 20 without sqlite3/python3).
function readSqliteVarint(buf, offset) {
  let value = 0n;
  for (let i = 0; i < 8; i += 1) {
    if (offset + i >= buf.length) return null;
    const byte = buf[offset + i];
    value = (value << 7n) | BigInt(byte & 0x7f);
    if ((byte & 0x80) === 0) {
      return { value: Number(value), nextOffset: offset + i + 1 };
    }
  }
  if (offset + 8 >= buf.length) return null;
  value = (value << 8n) | BigInt(buf[offset + 8]);
  return { value: Number(value), nextOffset: offset + 9 };
}

function readSignedBigEndianInt(buf, offset, byteLen) {
  if (offset + byteLen > buf.length) return 0;
  let val = 0n;
  for (let i = 0; i < byteLen; i += 1) {
    val = (val << 8n) | BigInt(buf[offset + i]);
  }
  const signBit = 1n << BigInt(byteLen * 8 - 1);
  if ((val & signBit) !== 0n) {
    val -= 1n << BigInt(byteLen * 8);
  }
  return Number(val);
}

function decodeSqliteRecord(payload) {
  if (!payload || payload.length === 0) return null;
  const hdrRes = readSqliteVarint(payload, 0);
  if (!hdrRes || hdrRes.value < hdrRes.nextOffset || hdrRes.value > payload.length) return null;
  const headerEnd = hdrRes.value;
  let pos = hdrRes.nextOffset;
  const serialTypes = [];
  while (pos < headerEnd) {
    const stRes = readSqliteVarint(payload, pos);
    if (!stRes) return null;
    serialTypes.push(stRes.value);
    pos = stRes.nextOffset;
  }
  let valPos = headerEnd;
  const values = [];
  for (const st of serialTypes) {
    if (st === 0) {
      values.push(null);
    } else if (st === 1) {
      values.push(readSignedBigEndianInt(payload, valPos, 1));
      valPos += 1;
    } else if (st === 2) {
      values.push(readSignedBigEndianInt(payload, valPos, 2));
      valPos += 2;
    } else if (st === 3) {
      values.push(readSignedBigEndianInt(payload, valPos, 3));
      valPos += 3;
    } else if (st === 4) {
      values.push(readSignedBigEndianInt(payload, valPos, 4));
      valPos += 4;
    } else if (st === 5) {
      values.push(readSignedBigEndianInt(payload, valPos, 6));
      valPos += 6;
    } else if (st === 6) {
      values.push(readSignedBigEndianInt(payload, valPos, 8));
      valPos += 8;
    } else if (st === 7) {
      if (valPos + 8 > payload.length) return null;
      const dv = new DataView(payload.buffer, payload.byteOffset + valPos, 8);
      values.push(dv.getFloat64(0, false));
      valPos += 8;
    } else if (st === 8) {
      values.push(0);
    } else if (st === 9) {
      values.push(1);
    } else if (st >= 12 && st % 2 === 0) {
      const len = (st - 12) / 2;
      if (valPos + len > payload.length) return null;
      values.push(Buffer.from(payload.subarray(valPos, valPos + len)));
      valPos += len;
    } else if (st >= 13 && st % 2 === 1) {
      const len = (st - 13) / 2;
      if (valPos + len > payload.length) return null;
      values.push(Buffer.from(payload.subarray(valPos, valPos + len)).toString("utf8"));
      valPos += len;
    } else {
      values.push(null);
    }
  }
  return values;
}

function parseCreateTableColumns(createSql) {
  if (typeof createSql !== "string") return [];
  const openIdx = createSql.indexOf("(");
  const closeIdx = createSql.lastIndexOf(")");
  if (openIdx === -1 || closeIdx <= openIdx) return [];
  const body = createSql.slice(openIdx + 1, closeIdx);
  const defs = [];
  let cur = "";
  let depth = 0;
  let quote = "";
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = "";
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") {
      quote = ch;
      cur += ch;
    } else if (ch === "(") {
      depth += 1;
      cur += ch;
    } else if (ch === ")") {
      depth = Math.max(0, depth - 1);
      cur += ch;
    } else if (ch === "," && depth === 0) {
      defs.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) defs.push(cur.trim());

  const cols = [];
  for (const rawDef of defs) {
    if (!rawDef) continue;
    const upper = rawDef.toUpperCase();
    if (/^(?:PRIMARY\s+KEY|UNIQUE|CHECK|FOREIGN\s+KEY|CONSTRAINT)\b/.test(upper)) continue;
    const nameMatch = rawDef.match(/^(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][A-Za-z0-9_$]*))/);
    if (!nameMatch) continue;
    const name = (nameMatch[1] || nameMatch[2] || nameMatch[3] || nameMatch[4] || "").toLowerCase();
    const isIntPk = /\bINTEGER\s+PRIMARY\s+KEY\b/i.test(rawDef) && !/\bDESC\b/i.test(rawDef);
    cols.push({ name, isIntPk });
  }
  return cols;
}

export function scanSqliteBtreeTable(dbBytes, rootPage, onRow) {
  if (!(dbBytes instanceof Uint8Array) || dbBytes.length < 100) return false;
  const magic = Buffer.from(dbBytes.subarray(0, 16)).toString("ascii");
  if (magic !== "SQLite format 3\0") return false;
  const pageSize = readSqlitePageSize(dbBytes);
  if (!pageSize) return false;
  const reserved = dbBytes[20];
  const usableSize = pageSize - reserved;
  if (usableSize < 480) return false;
  const maxPageNum = Math.floor(dbBytes.length / pageSize);
  const visited = new Set();

  const readPayloadWithOverflow = (pageBuf, localOffset, payloadLen) => {
    const X = usableSize - 35;
    if (payloadLen <= X) {
      if (localOffset + payloadLen > pageBuf.length) return null;
      return pageBuf.subarray(localOffset, localOffset + payloadLen);
    }
    const M = Math.floor(((usableSize - 12) * 32) / 255) - 23;
    const K = M + ((payloadLen - M) % (usableSize - 4));
    const localLen = K <= X ? K : M;
    if (localOffset + localLen + 4 > pageBuf.length) return null;
    const out = Buffer.allocUnsafe(payloadLen);
    out.set(pageBuf.subarray(localOffset, localOffset + localLen), 0);
    let written = localLen;
    let nextOverflow = new DataView(pageBuf.buffer, pageBuf.byteOffset + localOffset + localLen, 4).getUint32(0, false);
    let hops = 0;
    const maxHops = Math.ceil(payloadLen / Math.max(1, usableSize - 4)) + 4;
    while (written < payloadLen && nextOverflow >= 1 && nextOverflow <= maxPageNum && hops < maxHops) {
      hops += 1;
      const ovStart = (nextOverflow - 1) * pageSize;
      if (ovStart + usableSize > dbBytes.length) return null;
      const ovPage = dbBytes.subarray(ovStart, ovStart + usableSize);
      const nextPtr = new DataView(ovPage.buffer, ovPage.byteOffset, 4).getUint32(0, false);
      const take = Math.min(usableSize - 4, payloadLen - written);
      out.set(ovPage.subarray(4, 4 + take), written);
      written += take;
      nextOverflow = nextPtr;
    }
    return written === payloadLen ? out : null;
  };

  const walkPage = (pageNum) => {
    if (!Number.isInteger(pageNum) || pageNum < 1 || pageNum > maxPageNum || visited.has(pageNum)) return;
    visited.add(pageNum);
    const pageStart = (pageNum - 1) * pageSize;
    if (pageStart + pageSize > dbBytes.length) return;
    const pageBuf = dbBytes.subarray(pageStart, pageStart + pageSize);
    const hdrOff = pageNum === 1 ? 100 : 0;
    const pageType = pageBuf[hdrOff];
    const dv = new DataView(pageBuf.buffer, pageBuf.byteOffset, pageBuf.byteLength);
    const cellCount = dv.getUint16(hdrOff + 3, false);

    if (pageType === 0x05) {
      // Interior table B-tree page
      const rightMost = dv.getUint32(hdrOff + 8, false);
      const ptrStart = hdrOff + 12;
      for (let i = 0; i < cellCount; i += 1) {
        if (ptrStart + i * 2 + 2 > pageBuf.length) break;
        const cellOff = dv.getUint16(ptrStart + i * 2, false);
        if (cellOff + 4 > pageBuf.length) continue;
        const childPage = dv.getUint32(cellOff, false);
        walkPage(childPage);
      }
      if (rightMost >= 1) walkPage(rightMost);
    } else if (pageType === 0x0d) {
      // Leaf table B-tree page
      const ptrStart = hdrOff + 8;
      for (let i = 0; i < cellCount; i += 1) {
        if (ptrStart + i * 2 + 2 > pageBuf.length) break;
        const cellOff = dv.getUint16(ptrStart + i * 2, false);
        const lenRes = readSqliteVarint(pageBuf, cellOff);
        if (!lenRes) continue;
        const rowIdRes = readSqliteVarint(pageBuf, lenRes.nextOffset);
        if (!rowIdRes) continue;
        const payload = readPayloadWithOverflow(pageBuf, rowIdRes.nextOffset, lenRes.value);
        if (!payload) continue;
        const cols = decodeSqliteRecord(payload);
        if (cols) onRow(rowIdRes.value, cols);
      }
    }
  };

  walkPage(rootPage);
  return true;
}

export function readAntigravityDbRowsViaPureJs(dbPath) {
  try {
    const dbBytes = readSqliteFileWithWal(dbPath);
    const tables = new Map();
    const ok = scanSqliteBtreeTable(dbBytes, 1, (_rowid, cols) => {
      if (cols[0] === "table" && typeof cols[1] === "string" && Number.isInteger(cols[3]) && cols[3] >= 1) {
        tables.set(cols[1], { rootPage: cols[3], columns: parseCreateTableColumns(cols[4]) });
      }
    });
    if (!ok || (!tables.has("steps") && !tables.has("gen_metadata"))) return null;

    const colVal = (rowid, cols, defs, targetName) => {
      const idx = defs.findIndex((c) => c.name === targetName);
      if (idx === -1) return undefined;
      const val = cols[idx];
      return val === null && defs[idx].isIntPk ? rowid : val;
    };
    const toBuf = (val) => (val instanceof Uint8Array ? Buffer.from(val.buffer, val.byteOffset, val.byteLength) : null);

    const stepsMeta = tables.get("steps");
    const hasStepTypeFilter = Boolean(
      stepsMeta
      && stepsMeta.columns.some((c) => c.name === "step_type")
      && stepsMeta.columns.some((c) => c.name === "status")
      && stepsMeta.columns.some((c) => c.name === "metadata"),
    );

    const stepRows = [];
    const genRows = [];
    const trajBlobs = [];

    if (hasStepTypeFilter) {
      scanSqliteBtreeTable(dbBytes, stepsMeta.rootPage, (rowid, cols) => {
        const st = Number(colVal(rowid, cols, stepsMeta.columns, "step_type"));
        const status = Number(colVal(rowid, cols, stepsMeta.columns, "status"));
        if ((st !== 15 && st !== 23) || (status !== 3 && status !== 5 && status !== 6 && status !== 7)) return;
        const blob = toBuf(colVal(rowid, cols, stepsMeta.columns, "metadata"));
        if (!blob) return;
        const idxRaw = colVal(rowid, cols, stepsMeta.columns, "idx");
        stepRows.push({ idx: Number.isFinite(Number(idxRaw)) ? Number(idxRaw) : rowid, blob });
      });
      if (tables.has("trajectory_metadata_blob")) {
        const trajMeta = tables.get("trajectory_metadata_blob");
        scanSqliteBtreeTable(dbBytes, trajMeta.rootPage, (rowid, cols) => {
          const blob = toBuf(colVal(rowid, cols, trajMeta.columns, "data"));
          if (blob) trajBlobs.push(blob);
        });
      }
      return { fastStepsOnly: true, genRows, stepRows, trajBlobs };
    }

    if (tables.has("gen_metadata")) {
      const genMeta = tables.get("gen_metadata");
      scanSqliteBtreeTable(dbBytes, genMeta.rootPage, (rowid, cols) => {
        const blob = toBuf(colVal(rowid, cols, genMeta.columns, "data"));
        if (!blob) return;
        const idxRaw = colVal(rowid, cols, genMeta.columns, "idx");
        genRows.push({ idx: Number.isFinite(Number(idxRaw)) ? Number(idxRaw) : rowid, blob });
      });
    }
    if (stepsMeta && stepsMeta.columns.some((c) => c.name === "metadata")) {
      scanSqliteBtreeTable(dbBytes, stepsMeta.rootPage, (rowid, cols) => {
        const blob = toBuf(colVal(rowid, cols, stepsMeta.columns, "metadata"));
        if (!blob) return;
        const idxRaw = colVal(rowid, cols, stepsMeta.columns, "idx");
        stepRows.push({ idx: Number.isFinite(Number(idxRaw)) ? Number(idxRaw) : rowid, blob });
      });
    }
    if (tables.has("trajectory_metadata_blob")) {
      const trajMeta = tables.get("trajectory_metadata_blob");
      scanSqliteBtreeTable(dbBytes, trajMeta.rootPage, (rowid, cols) => {
        const blob = toBuf(colVal(rowid, cols, trajMeta.columns, "data"));
        if (blob) trajBlobs.push(blob);
      });
    }
    return { fastStepsOnly: false, genRows, stepRows, trajBlobs };
  } catch {
    return null;
  }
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
  // Align with Antigravity step metadata timestamp fallback order: field 8 -> field 7 -> field 1
  const timestampMs =
    parseProtoTimestampMs(protoFieldBytes(fields, 8))
    ?? parseProtoTimestampMs(protoFieldBytes(fields, 7))
    ?? parseProtoTimestampMs(protoFieldBytes(fields, 1))
    ?? null;
  const fingerprint = createHash("sha256").update(blob).digest("base64url").slice(0, 22);
  return { usage, retryUsages, timestampMs, fingerprint };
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
    if (!target.fingerprint && dup.fingerprint) target.fingerprint = dup.fingerprint;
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
  if (cliSqliteAvailable === false) return null;
  const runSql = async (sqlText) => {
    const baseArgs = ["-separator", "|", dbPath, sqlText];
    const args = cliSqliteSupportsReadonly ? ["-readonly", ...baseArgs] : baseArgs;
    try {
      const { stdout } = await execFileBounded("sqlite3", args, { timeout: 3000, maxBuffer: 32 * 1024 * 1024 });
      cliSqliteAvailable = true;
      return stdout.split(/\r?\n/).filter(Boolean);
    } catch (err) {
      if (err?.code === "ENOENT") {
        cliSqliteAvailable = false;
        return null;
      }
      if (cliSqliteSupportsReadonly && /unknown option|readonly/i.test(String(err?.stderr || err?.message || ""))) {
        cliSqliteSupportsReadonly = false;
        try {
          const { stdout } = await execFileBounded("sqlite3", baseArgs, { timeout: 3000, maxBuffer: 32 * 1024 * 1024 });
          cliSqliteAvailable = true;
          return stdout.split(/\r?\n/).filter(Boolean);
        } catch {
          return null;
        }
      }
      return null;
    }
  };

  // Fast single-invocation path for modern Antigravity DBs (`steps` with `step_type` + `status`)
  const fastLines = await runSql(
    "SELECT idx, hex(metadata) FROM steps WHERE step_type IN (15, 23) AND status IN (3, 5, 6, 7) AND metadata IS NOT NULL ORDER BY idx ASC;",
  );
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
  if (fastLines !== null) {
    return { fastStepsOnly: true, genRows: [], stepRows: parsePairRows(fastLines), trajBlobs: [] };
  }
  if (cliSqliteAvailable === false) return null;

  // Fallback for older / custom schemas without step_type/status columns
  const tableLines = await runSql("SELECT name FROM sqlite_master WHERE type='table'");
  if (!tableLines) return null;
  const tables = new Set(tableLines.map((l) => l.trim()));
  if (!tables.has("gen_metadata") && !tables.has("steps")) return null;

  const genLines = tables.has("gen_metadata")
    ? await runSql("SELECT idx, hex(data) FROM gen_metadata ORDER BY idx ASC")
    : [];
  const stepLines = tables.has("steps")
    ? await runSql("SELECT idx, hex(metadata) FROM steps WHERE metadata IS NOT NULL ORDER BY idx ASC")
    : [];
  const trajLines = tables.has("trajectory_metadata_blob")
    ? await runSql("SELECT hex(data) FROM trajectory_metadata_blob ORDER BY rowid ASC")
    : [];

  return {
    fastStepsOnly: false,
    genRows: parsePairRows(genLines),
    stepRows: parsePairRows(stepLines),
    trajBlobs: (trajLines || []).map((h) => h.trim()).filter(Boolean).map((h) => Buffer.from(h, "hex")),
  };
}

const PY_SQLITE_READ_SCRIPT = [
  "import json, sqlite3, sys",
  "p = sys.argv[1]",
  "con = sqlite3.connect(f'file:{p}?mode=ro', uri=True, timeout=1.5)",
  "cur = con.cursor()",
  "tables = {r[0] for r in cur.execute(\"SELECT name FROM sqlite_master WHERE type='table'\")}",
  "out = {'fastStepsOnly': False, 'genRows': [], 'stepRows': [], 'trajBlobs': []}",
  "if 'steps' in tables:",
  "  cols = {r[1] for r in cur.execute('PRAGMA table_info(steps)')}",
  "  if {'step_type', 'status', 'metadata'}.issubset(cols):",
  "    out['fastStepsOnly'] = True",
  "    out['stepRows'] = [[r[0], r[1].hex()] for r in cur.execute('SELECT idx, metadata FROM steps WHERE step_type IN (15, 23) AND status IN (3, 5, 6, 7) AND metadata IS NOT NULL ORDER BY idx ASC') if r[1]]",
  "  elif 'metadata' in cols:",
  "    out['stepRows'] = [[r[0], r[1].hex()] for r in cur.execute('SELECT idx, metadata FROM steps WHERE metadata IS NOT NULL ORDER BY idx ASC') if r[1]]",
  "if not out['fastStepsOnly'] and 'gen_metadata' in tables:",
  "  out['genRows'] = [[r[0], r[1].hex()] for r in cur.execute('SELECT idx, data FROM gen_metadata ORDER BY idx ASC') if r[1]]",
  "if 'trajectory_metadata_blob' in tables and not out['fastStepsOnly']:",
  "  out['trajBlobs'] = [r[0].hex() for r in cur.execute('SELECT data FROM trajectory_metadata_blob ORDER BY rowid ASC') if r[0]]",
  "con.close()",
  "print(json.dumps(out))",
].join("\n");

async function readAntigravityDbRowsViaPython(dbPath) {
  if (pythonSqliteBin === null) return null;
  const candidates = pythonSqliteBin ? [pythonSqliteBin] : (process.platform === "win32" ? ["python", "python3"] : ["python3", "python"]);
  let anyFound = false;
  for (const bin of candidates) {
    try {
      const { stdout } = await execFileBounded(bin, ["-c", PY_SQLITE_READ_SCRIPT, dbPath], {
        timeout: 3000,
        maxBuffer: 32 * 1024 * 1024,
        windowsHide: true,
      });
      pythonSqliteBin = bin;
      anyFound = true;
      const parsed = JSON.parse(stdout);
      if (!parsed || typeof parsed !== "object") return null;
      return {
        fastStepsOnly: Boolean(parsed.fastStepsOnly),
        genRows: (parsed.genRows || []).map(([idx, hex]) => ({ idx: Number(idx), blob: Buffer.from(hex, "hex") })),
        stepRows: (parsed.stepRows || []).map(([idx, hex]) => ({ idx: Number(idx), blob: Buffer.from(hex, "hex") })),
        trajBlobs: (parsed.trajBlobs || []).map((hex) => Buffer.from(hex, "hex")),
      };
    } catch (err) {
      if (err?.code !== "ENOENT") {
        anyFound = true;
        pythonSqliteBin = bin;
        return null;
      }
    }
  }
  if (!anyFound) pythonSqliteBin = null;
  return null;
}

function queryNativeDatabaseRows(db) {
  const tables = new Set(
    db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => String(r.name)),
  );
  if (!tables.has("steps") && !tables.has("gen_metadata")) return null;

  const toBuf = (val) => (val instanceof Uint8Array ? Buffer.from(val.buffer, val.byteOffset, val.byteLength) : null);

  if (tables.has("steps")) {
    const stepCols = new Set(db.prepare("PRAGMA table_info(steps)").all().map((r) => String(r.name)));
    if (stepCols.has("step_type") && stepCols.has("status") && stepCols.has("metadata")) {
      const stepRows = db.prepare(STEP_USAGE_SQL).all()
        .map((r) => ({ idx: Number(r.idx), blob: toBuf(r.metadata) }))
        .filter((r) => Number.isFinite(r.idx) && r.blob);
      const trajBlobs = tables.has("trajectory_metadata_blob") && stepRows.length > 0
        ? db.prepare("SELECT data FROM trajectory_metadata_blob ORDER BY rowid ASC LIMIT 1").all()
            .map((r) => toBuf(r.data))
            .filter(Boolean)
        : [];
      return { fastStepsOnly: true, genRows: [], stepRows, trajBlobs };
    }
  }

  const genRows = tables.has("gen_metadata")
    ? db.prepare("SELECT idx, data FROM gen_metadata ORDER BY idx ASC").all()
        .map((r) => ({ idx: Number(r.idx), blob: toBuf(r.data) }))
        .filter((r) => Number.isFinite(r.idx) && r.blob)
    : [];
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
  return { fastStepsOnly: false, genRows, stepRows, trajBlobs };
}

function readAntigravityDbRowsViaNative(dbPath, DatabaseSync) {
  let db = null;
  try {
    db = new DatabaseSync(dbPath, { readOnly: true, timeout: 1500 });
    return queryNativeDatabaseRows(db);
  } catch {
    // Retry via pure-JS WAL-merged snapshot if direct readOnly open hit WAL/shm lock or permission error
    let snapPath = "";
    let snapDb = null;
    try {
      const merged = readSqliteFileWithWal(dbPath);
      if (!merged || merged.length < 100) return null;
      snapPath = join(os.tmpdir(), `agy-snap-${process.pid}-${randomBytes(6).toString("hex")}.db`);
      writeFileSync(snapPath, merged, { mode: 0o600 });
      snapDb = new DatabaseSync(snapPath, { readOnly: true, timeout: 1000 });
      return queryNativeDatabaseRows(snapDb);
    } catch {
      return null;
    } finally {
      try { snapDb?.close(); } catch { /* ignore */ }
      if (snapPath) {
        try { rmSync(snapPath, { force: true }); } catch { /* ignore */ }
      }
    }
  } finally {
    try { db?.close(); } catch { /* ignore */ }
  }
}

async function readAntigravityDbRows(dbPath, sqliteMod) {
  if (sqliteMod?.DatabaseSync) {
    return readAntigravityDbRowsViaNative(dbPath, sqliteMod.DatabaseSync);
  }
  // Node 20 fallback chain: single-query sqlite3 CLI -> python3 sqlite3 -> pure-JS WAL + B-tree reader
  const fromCli = await readAntigravityDbRowsViaCli(dbPath);
  if (fromCli) return fromCli;
  const fromPy = await readAntigravityDbRowsViaPython(dbPath);
  if (fromPy) return fromPy;
  return readAntigravityDbRowsViaPureJs(dbPath);
}

export async function parseAntigravitySqliteDb(
  dbPath,
  { sessionId = null, cutoffKey = "", minuteCutoffKey = "", minutesOut = null, entriesOut = null, sqliteMod = undefined } = {},
) {
  const mod = sqliteMod !== undefined ? sqliteMod : await loadNodeSqlite();
  const rows = await readAntigravityDbRows(dbPath, mod);
  if (!rows) return null;

  const sid = sessionId || basename(dbPath, ".db") || "unknown";
  let trajectoryTimestampMs = null;
  for (const blob of rows.trajBlobs || []) {
    const candidate = parseProtoTrajectoryTimestampMs(blob);
    if (candidate !== null) {
      trajectoryTimestampMs = candidate;
      break;
    }
  }

  const parsedSteps = [];
  for (const row of rows.stepRows || []) {
    const meta = parseProtoStepMetadata(row.blob);
    if (meta) parsedSteps.push({ idx: row.idx, meta });
  }
  const parsedGens = [];
  if (!rows.fastStepsOnly) {
    for (const row of rows.genRows || []) {
      const meta = parseProtoGeneratorMetadata(row.blob);
      if (meta) parsedGens.push({ idx: row.idx, meta });
    }
  }

  const genIdentities = (idx, stepIndices) => (
    stepIndices.length > 0
      ? stepIndices.map((sIdx) => `step:${sid}:${sIdx}`)
      : [`gen:${sid}:${idx}`]
  );

  // Build earliest timestamp lookup per identity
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
  const pushUsage = (usage, tsMs, fallbackIds, fingerprint = "") => {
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
      fingerprint,
    });
  };

  for (const { idx, meta } of parsedSteps) {
    pushUsage(meta.usage, meta.timestampMs, [`step:${sid}:${idx}`], meta.fingerprint);
    for (const retry of meta.retryUsages) pushUsage(retry, meta.timestampMs, [], "");
  }
  for (const { idx, meta } of parsedGens) {
    pushUsage(meta.usage, meta.timestampMs, genIdentities(idx, meta.stepIndices), "");
    for (const retry of meta.retryUsages) pushUsage(retry, meta.timestampMs, [], "");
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
    const minKey = (!minuteCutoffKey || dayKey >= minuteCutoffKey) ? String(Math.floor(ev.timestampMs / 60_000)) : "";
    if (minutesOut && minKey) {
      const dayMins = minutesOut[dayKey] || (minutesOut[dayKey] = {});
      dayMins[minKey] = (dayMins[minKey] || 0) + total;
    }
    if (Array.isArray(entriesOut)) {
      entriesOut.push({
        ts: ev.timestampMs,
        day: dayKey,
        min: minKey,
        total,
        fresh,
        cacheRead,
        fp: ev.fingerprint || "",
      });
    }
  }
  return daily;
}

// Read-only local active account detection across Desktop App, IDE, CLI, and hosted frontends.
// Extracts ONLY normalized lowercase email addresses in memory (zero OS Keychain prompts, never logs/stores tokens).
const EMAIL_BASIC_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const NON_OAUTH_HOSTED_AUTH_TYPES = new Set([
  "gemini-api-key",
  "agent-platform",
  "vertex-ai",
  "api-key",
]);

function normalizeLocalEmail(raw) {
  const s = String(raw || "").trim().toLowerCase();
  return s && EMAIL_BASIC_RE.test(s) ? s : "";
}

function decodeJwtEmailPayloadOnly(jwt) {
  if (typeof jwt !== "string" || !jwt.includes(".")) return "";
  const parts = jwt.trim().split(".");
  if (parts.length < 2 || !parts[1]) return "";
  try {
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return normalizeLocalEmail(claims?.email || "");
  } catch {
    return "";
  }
}

function safeMtimeMsSync(filePath) {
  try {
    return statSync(filePath).mtimeMs || 0;
  } catch {
    return 0;
  }
}

export function readEmailFromOAuthTokenFile(tokPath) {
  if (!tokPath || !existsSync(tokPath)) return { email: "", mtimeMs: 0 };
  try {
    let raw = readFileSync(tokPath, "utf8").trim();
    if (raw.startsWith("go-keyring-base64:")) {
      raw = Buffer.from(raw.slice("go-keyring-base64:".length), "base64").toString("utf8").trim();
    } else if (raw.startsWith("go-keyring-encoded:")) {
      const hex = raw.slice("go-keyring-encoded:".length);
      if (/^(?:[\da-f]{2})+$/i.test(hex)) {
        raw = Buffer.from(hex, "hex").toString("utf8").trim();
      }
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return { email: "", mtimeMs: 0 };
    const email =
      normalizeLocalEmail(parsed.id_token_email || parsed.email || parsed.token?.email || "")
      || decodeJwtEmailPayloadOnly(parsed.id_token || parsed.token?.id_token || "");
    return { email, mtimeMs: email ? safeMtimeMsSync(tokPath) : 0 };
  } catch {
    return { email: "", mtimeMs: 0 };
  }
}

export function inspectHostedRootAuth(conversationsDir) {
  if (!conversationsDir) return { kind: "unverified", authType: "", email: null };
  const appDataDir = dirname(conversationsDir);
  let authType = "";
  const settingsPath = join(appDataDir, "settings.json");
  if (existsSync(settingsPath)) {
    try {
      const parsed = JSON.parse(readFileSync(settingsPath, "utf8"));
      const rawType = String(parsed?.auth?.type || "").trim().toLowerCase();
      if (rawType) {
        authType = rawType;
        if (NON_OAUTH_HOSTED_AUTH_TYPES.has(rawType)) {
          return { kind: "non-oauth", authType: rawType, email: null };
        }
      }
    } catch {
      // Ignore malformed settings.json
    }
  }

  let best = { email: "", mtimeMs: 0 };
  for (const filename of ["antigravity-oauth-token", "acp_token.json"]) {
    const res = readEmailFromOAuthTokenFile(join(appDataDir, filename));
    if (res.email && res.mtimeMs >= best.mtimeMs) best = res;
  }
  if (best.email) {
    return { kind: "oauth", authType: authType || "oauth", email: best.email };
  }
  return { kind: "unverified", authType, email: null };
}

function readEmailFromDesktopAppStorage(filePath) {
  if (!filePath || !existsSync(filePath)) return { email: "", mtimeMs: 0 };
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8"));
    if (!parsed || typeof parsed !== "object") return { email: "", mtimeMs: 0 };
    const email = normalizeLocalEmail(
      parsed["agy.onboarding.lastLoginUsername"]
      || parsed["agy.auth.email"]
      || parsed.email
      || parsed.userEmail
      || parsed.account?.email
      || "",
    );
    return { email, mtimeMs: email ? safeMtimeMsSync(filePath) : 0 };
  } catch {
    return { email: "", mtimeMs: 0 };
  }
}

function extractEmailFromIdeStateValues(readValue) {
  const decodeVal = (raw) => {
    if (raw === null || raw === undefined) return "";
    if (typeof raw === "string") return raw;
    if (Buffer.isBuffer(raw) || raw instanceof Uint8Array) return Buffer.from(raw).toString("utf8");
    return String(raw);
  };
  const parseJsonVal = (key) => {
    const raw = decodeVal(readValue(key));
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null;
    }
  };
  // Antigravity 2.x standalone IDE (`google.google-antigravity`)
  const extState = parseJsonVal("google.google-antigravity");
  if (extState) {
    let storage = extState["antigravity-storage"];
    if (typeof storage === "string") {
      try { storage = JSON.parse(storage); } catch { storage = null; }
    }
    const email = normalizeLocalEmail(
      storage?.["agy.onboarding.lastLoginUsername"]
      || storage?.["agy.auth.email"]
      || storage?.email
      || storage?.userEmail
      || storage?.account?.email
      || extState["agy.onboarding.lastLoginUsername"]
      || extState["agy.auth.email"]
      || extState.email
      || extState.account?.email
      || "",
    );
    if (email) return email;
  }
  // Antigravity 1.x VS Code fork (`antigravityAuthStatus`)
  const authStatus = parseJsonVal("antigravityAuthStatus");
  if (authStatus) {
    const email = normalizeLocalEmail(authStatus.email || authStatus.account?.email || "");
    if (email) return email;
  }
  return "";
}

async function readEmailFromIdeStateDb(dbPath, sqliteMod) {
  if (!dbPath || !existsSync(dbPath)) return "";
  if (sqliteMod?.DatabaseSync) {
    let db = null;
    try {
      db = new sqliteMod.DatabaseSync(dbPath, { readOnly: true, timeout: 1000 });
      const rows = db.prepare(IDE_STATE_AUTH_QUERY).all();
      const byKey = new Map(rows.map((r) => [String(r?.key || ""), r?.value]));
      return extractEmailFromIdeStateValues((k) => byKey.get(k));
    } catch {
      // Fall through to pure-JS B-tree reader
    } finally {
      try { db?.close(); } catch { /* ignore */ }
    }
  }
  try {
    const bytes = readSqliteFileWithWal(dbPath);
    let itemRoot = 0;
    let itemCols = [];
    scanSqliteBtreeTable(bytes, 1, (_rowid, cols) => {
      if (cols[0] === "table" && cols[1] === "ItemTable" && Number.isInteger(cols[3])) {
        itemRoot = cols[3];
        itemCols = parseCreateTableColumns(cols[4]);
      }
    });
    if (!itemRoot) return "";
    const keyIdx = itemCols.findIndex((c) => c.name === "key");
    const valIdx = itemCols.findIndex((c) => c.name === "value");
    if (keyIdx === -1 || valIdx === -1) return "";
    const byKey = new Map();
    scanSqliteBtreeTable(bytes, itemRoot, (_rowid, cols) => {
      const k = typeof cols[keyIdx] === "string" ? cols[keyIdx] : "";
      if (k === "google.google-antigravity" || k === "antigravityAuthStatus") {
        byKey.set(k, cols[valIdx]);
      }
    });
    return extractEmailFromIdeStateValues((k) => byKey.get(k));
  } catch {
    return "";
  }
}

export async function detectLocalAccountsBySurface({
  homeDir = os.homedir(),
  platform = process.platform,
  env = homeDir === os.homedir() ? process.env : {},
  expectedAccount = "",
  sqliteMod = undefined,
} = {}) {
  const normExpected = normalizeLocalEmail(expectedAccount);
  const useEnvDirs = homeDir === os.homedir() || env !== process.env;

  // 1. Antigravity 2.0 Desktop App (`app_storage.json`)
  let appStoragePaths = [];
  if (platform === "darwin") {
    appStoragePaths = [join(homeDir, "Library", "Application Support", "Antigravity", "app_storage.json")];
  } else if (platform === "win32") {
    const appData = (useEnvDirs && env.APPDATA) || join(homeDir, "AppData", "Roaming");
    const localAppData = (useEnvDirs && env.LOCALAPPDATA) || join(homeDir, "AppData", "Local");
    appStoragePaths = [
      join(appData, "Antigravity", "app_storage.json"),
      join(localAppData, "Antigravity", "app_storage.json"),
    ];
  } else {
    const xdg = (useEnvDirs && env.XDG_CONFIG_HOME) || join(homeDir, ".config");
    appStoragePaths = [join(xdg, "Antigravity", "app_storage.json")];
  }
  let desktopApp = null;
  let desktopAppMtime = 0;
  for (const p of appStoragePaths) {
    const res = readEmailFromDesktopAppStorage(p);
    if (res.email && res.mtimeMs >= desktopAppMtime) {
      desktopApp = res.email;
      desktopAppMtime = res.mtimeMs;
    }
  }

  // 2. Antigravity 2.x standalone IDE & 1.x VS Code fork (`state.vscdb`)
  const ideDirNames = ["Antigravity IDE", "Antigravity"];
  const ideDbPaths = ideDirNames.map((dirName) => {
    if (platform === "darwin") {
      return join(homeDir, "Library", "Application Support", dirName, "User", "globalStorage", "state.vscdb");
    }
    if (platform === "win32") {
      const appData = (useEnvDirs && env.APPDATA) || join(homeDir, "AppData", "Roaming");
      return join(appData, dirName, "User", "globalStorage", "state.vscdb");
    }
    const xdg = (useEnvDirs && env.XDG_CONFIG_HOME) || join(homeDir, ".config");
    return join(xdg, dirName, "User", "globalStorage", "state.vscdb");
  });
  const mod = sqliteMod !== undefined ? sqliteMod : await loadNodeSqlite();
  const ideMatches = [];
  for (const p of ideDbPaths) {
    if (!existsSync(p)) continue;
    const email = await readEmailFromIdeStateDb(p, mod);
    if (email) ideMatches.push({ email, mtimeMs: safeMtimeMsSync(p) });
  }
  let ide = null;
  let ideMtime = 0;
  if (ideMatches.length > 0) {
    const exact = normExpected ? ideMatches.find((m) => m.email === normExpected) : null;
    const chosen = exact || ideMatches.reduce((best, cur) => (cur.mtimeMs > best.mtimeMs ? cur : best), ideMatches[0]);
    ide = chosen.email;
    ideMtime = chosen.mtimeMs;
  }

  // 3. agy CLI OAuth token files
  const cliTokenPaths = [
    join(homeDir, ".gemini", "antigravity-cli", "antigravity-oauth-token"),
    join(homeDir, ".gemini", "jetski-standalone-oauth-token"),
  ];
  let cli = null;
  let cliMtime = 0;
  for (const p of cliTokenPaths) {
    const res = readEmailFromOAuthTokenFile(p);
    if (res.email && res.mtimeMs >= cliMtime) {
      cli = res.email;
      cliMtime = res.mtimeMs;
    }
  }

  const candidates = [
    ...(desktopApp ? [{ surface: "desktopApp", email: desktopApp, mtimeMs: desktopAppMtime }] : []),
    ...(ide ? [{ surface: "ide", email: ide, mtimeMs: ideMtime }] : []),
    ...(cli ? [{ surface: "cli", email: cli, mtimeMs: cliMtime }] : []),
  ];
  let primary = null;
  if (candidates.length > 0) {
    const exact = normExpected ? candidates.find((c) => c.email === normExpected) : null;
    const chosen = exact || candidates.reduce((best, cur) => (cur.mtimeMs > best.mtimeMs ? cur : best), candidates[0]);
    primary = chosen.email;
  }

  return { desktopApp, ide, cli, primary };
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

function parseTranscriptJsonlRecord(line, cutoffKey, minuteCutoffKey, fileDaily, fileMinutes) {
  if (!line || (!line.includes("\"output_tokens\"") && !line.includes("\"input_tokens\"") && !line.includes("\"cache_read_tokens\""))) {
    return false;
  }
  const obj = JSON.parse(line);
  const inp = Number(obj.input_tokens);
  const out = Number(obj.output_tokens);
  const cacheRead = Number(obj.cache_read_tokens);
  const cacheWrite = Number(obj.cache_creation_tokens ?? obj.cache_write_tokens ?? 0);
  const safeInp = Number.isFinite(inp) && inp > 0 ? Math.round(inp) : 0;
  const safeOut = Number.isFinite(out) && out > 0 ? Math.round(out) : 0;
  const safeCacheRead = Number.isFinite(cacheRead) && cacheRead > 0 ? Math.round(cacheRead) : 0;
  const safeCacheWrite = Number.isFinite(cacheWrite) && cacheWrite > 0 ? Math.round(cacheWrite) : 0;
  const fresh = safeInp + safeOut + safeCacheWrite;
  const total = fresh + safeCacheRead;
  if (total <= 0) return true;
  const dt = typeof obj.created_at === "string" ? new Date(obj.created_at) : null;
  if (!dt || Number.isNaN(dt.getTime())) return true;
  const dayKey = formatBeijingDateKey(dt);
  if (dayKey < cutoffKey) return true;
  const bucket = fileDaily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
  bucket.totalTokens += total;
  bucket.freshTokens += fresh;
  bucket.cacheReadTokens += safeCacheRead;
  fileDaily[dayKey] = bucket;
  if (dayKey >= minuteCutoffKey) {
    const minKey = String(Math.floor(dt.getTime() / 60_000));
    const dayMins = fileMinutes[dayKey] || (fileMinutes[dayKey] = {});
    dayMins[minKey] = (dayMins[minKey] || 0) + total;
  }
  return true;
}

// Extracts ONLY numeric token counters (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens)
// & timestamps from local agy/Orca/IDE/Desktop/T3/ACP transcript.jsonl and SQLite `.db` files; never extracts, stores, or uploads message text.
export async function probeAgyTranscriptTokens(
  paths = defaultAgyStatePaths(),
  cache = new Map(),
  now = new Date(),
  { excludedSessionIds = null, expectedAccount = "", sqliteMod: sqliteModOverride = undefined } = {},
) {
  const excludedSet = excludedSessionIds instanceof Set
    ? excludedSessionIds
    : Array.isArray(excludedSessionIds)
      ? new Set(excludedSessionIds)
      : null;
  const normExpected = normalizeLocalEmail(expectedAccount);

  const orcaBrainDirs = await expandOrcaSubdirs(paths.orcaSessionRoots, "brain");
  const t3BrainDirs = await expandT3Subdirs(paths.t3SessionRoots, "brain");
  const allBrainDirs = [...(paths.brainDirs || []), ...orcaBrainDirs, ...t3BrainDirs];
  const orcaConvDirs = await expandOrcaSubdirs(paths.orcaSessionRoots, "conversations");
  const t3ConvDirs = await expandT3Subdirs(paths.t3SessionRoots, "conversations");
  const allConvDirs = [...(paths.conversationDirs || []), ...orcaConvDirs, ...t3ConvDirs];

  const cutoffMs = now.getTime() - 35 * 86_400_000;
  const cutoffKey = formatBeijingDateKey(new Date(now.getTime() - 34 * 86_400_000));
  const minuteCutoffKey = formatBeijingDateKey(new Date(now.getTime() - 9 * 86_400_000));

  // Deduplicate physical directories by dev:ino (fallback realpath) so symlinks/aliases are scanned once
  const dedupeDirs = (dirList) => {
    const physical = new Map();
    for (const dir of dirList) {
      try {
        const realDir = realpathSync.native ? realpathSync.native(dir) : realpathSync(dir);
        const surface = inferSurfaceFromPath(realDir);
        const st = statSync(realDir, { bigint: true });
        const id = st.ino ? `${st.dev}:${st.ino}` : realDir;
        const existing = physical.get(id);
        if (!existing || (isHostedSurface(surface) && !isHostedSurface(existing.surface))) {
          physical.set(id, { dir, realDir, surface });
        }
      } catch {
        // Directory may not exist
      }
    }
    return [...physical.values()];
  };

  // Evaluate native dirs first for transcript.jsonl, hosted dirs first for inode reservation
  const physicalBrainDirs = dedupeDirs(allBrainDirs);
  const physicalConvDirs = dedupeDirs(allConvDirs).sort(
    (a, b) => Number(isHostedSurface(b.surface)) - Number(isHostedSurface(a.surface)),
  );

  // 1. Discover transcript.jsonl files (deduplicated by conversation ID)
  const filesByConvId = new Map();
  for (const { dir: brainDir, realDir, surface } of physicalBrainDirs) {
    if (isHostedSurface(surface)) {
      const auth = inspectHostedRootAuth(realDir);
      if (auth.kind === "non-oauth" || (normExpected && auth.kind === "oauth" && auth.email && auth.email !== normExpected)) {
        continue;
      }
    }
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
            filesByConvId.set(entry.name, { path: transcriptPath, mtimeMs: info.mtimeMs, size: info.size, surface });
          }
        } catch {
          // Conversation may not have transcript.jsonl
        }
      }
    } catch {
      // Ignore inaccessible brain dir
    }
  }

  // 2. Discover Antigravity SQLite `.db` files with physical inode dedup, separate WAL stats, & hosted auth filter
  const seenDbInodes = new Set();
  const discoveredDbs = [];
  for (const { dir: convDir, realDir, surface } of physicalConvDirs) {
    const hosted = isHostedSurface(surface);
    let rootExcluded = false;
    if (hosted) {
      const auth = inspectHostedRootAuth(realDir);
      if (auth.kind === "non-oauth" || (normExpected && auth.kind === "oauth" && auth.email && auth.email !== normExpected)) {
        rootExcluded = true;
      }
    }
    try {
      const entries = await readdir(convDir, { withFileTypes: true });
      const names = new Set(entries.map((e) => e.name));
      for (const entry of entries) {
        if (!entry.name.endsWith(".db")) continue;
        if (!entry.isFile() && !entry.isSymbolicLink()) continue;
        if (hosted && entry.isSymbolicLink()) continue;
        const dbPath = join(convDir, entry.name);
        // Reserve inode for migrating/excluded hosted DBs so hardlink aliases in native roots never leak
        if (rootExcluded || (surface === "orca" && names.has(`${entry.name}.migrating`))) {
          try {
            const bi = statSync(dbPath, { bigint: true });
            seenDbInodes.add(bi.ino ? `${bi.dev}:${bi.ino}` : (realpathSync.native ? realpathSync.native(dbPath) : realpathSync(dbPath)));
          } catch { /* ignore */ }
          continue;
        }
        try {
          const info = await stat(dbPath);
          if (!info.isFile() || info.size === 0) continue;
          const bi = statSync(dbPath, { bigint: true });
          const fileId = bi.ino ? `${bi.dev}:${bi.ino}` : (realpathSync.native ? realpathSync.native(dbPath) : realpathSync(dbPath));
          if (seenDbInodes.has(fileId)) continue;
          seenDbInodes.add(fileId);

          let walMtimeMs = 0;
          let walSize = 0;
          try {
            const walInfo = await stat(`${dbPath}-wal`);
            if (walInfo.isFile() && walInfo.size > 0) {
              walMtimeMs = walInfo.mtimeMs;
              walSize = walInfo.size;
            }
          } catch {
            // No active WAL sidecar
          }
          const latestMtime = Math.max(info.mtimeMs, walMtimeMs);
          if (latestMtime < cutoffMs) continue;
          const convId = entry.name.slice(0, -3);
          discoveredDbs.push({
            convId,
            path: dbPath,
            surface,
            mtimeMs: info.mtimeMs,
            size: info.size,
            walMtimeMs,
            walSize,
            birthtimeMs: info.birthtimeMs > 0 ? info.birthtimeMs : 0,
            latestMtime,
          });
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
  let cacheDirty = false;

  // Per-conversation & per-surface merge so sessions having both transcript.jsonl and .db are never double-counted
  const perConvSurface = new Map();
  const perConvDaily = new Map();
  const perConvMinutes = new Map();
  const mergeConvDaily = (convId, surface, srcDaily, srcMinutes) => {
    if (!srcDaily) return;
    if (!perConvSurface.has(convId)) perConvSurface.set(convId, surface);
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
        perConvSurface.set(convId, surface);
      }
    }
  };

  // 3. Parse transcript.jsonl files incrementally
  for (const [convId, fileInfo] of filesByConvId.entries()) {
    const cached = cache instanceof Map ? cache.get(fileInfo.path) : null;
    const hasValidCache = Boolean(
      cached
      && cached.v === SCAN_CACHE_VERSION
      && cached.minutesByDay
      && typeof cached.minutesByDay === "object",
    );
    let fileDaily = null;
    let fileMinutes = null;
    let consumedOffset = 0;

    if (hasValidCache && cached.mtimeMs === fileInfo.mtimeMs && cached.size === fileInfo.size) {
      fileDaily = cached.daily;
      fileMinutes = cached.minutesByDay;
      consumedOffset = cached.offset ?? fileInfo.size;
    } else {
      cacheDirty = true;
      const canReadIncremental = Boolean(
        hasValidCache
        && typeof cached.offset === "number"
        && cached.offset > 0
        && fileInfo.size >= cached.offset,
      );
      const startOffset = canReadIncremental ? cached.offset : 0;
      fileDaily = canReadIncremental ? cloneDaily(cached.daily) : {};
      fileMinutes = canReadIncremental ? cloneMinutesByDay(cached.minutesByDay) : {};
      consumedOffset = startOffset;

      let readOk = false;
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
              try {
                parseTranscriptJsonlRecord(lineBuf.toString("utf8"), cutoffKey, minuteCutoffKey, fileDaily, fileMinutes);
              } catch {
                // Ignore malformed JSONL line
              }
            }
            carry = lineStart < buf.length ? Buffer.from(buf.subarray(lineStart)) : Buffer.alloc(0);
          }
          if (carry.length > 0) {
            const tail = carry.toString("utf8");
            if (tail.includes("\"output_tokens\"") || tail.includes("\"input_tokens\"") || tail.includes("\"cache_read_tokens\"")) {
              try {
                parseTranscriptJsonlRecord(tail, cutoffKey, minuteCutoffKey, fileDaily, fileMinutes);
                consumedOffset += carry.length;
              } catch {
                // Partial trailing write in progress; leave consumedOffset before it for next tick
              }
            } else {
              consumedOffset += carry.length;
            }
          }
          readOk = true;
        } finally {
          stream.destroy();
        }
      } catch {
        // Unreadable transient file: retain previous cached data if present
        if (hasValidCache) {
          fileDaily = cached.daily;
          fileMinutes = cached.minutesByDay;
          consumedOffset = cached.offset ?? 0;
        }
      }
      if (readOk) {
        nextCache.set(fileInfo.path, {
          v: SCAN_CACHE_VERSION,
          mtimeMs: fileInfo.mtimeMs,
          size: fileInfo.size,
          offset: consumedOffset,
          surface: fileInfo.surface,
          daily: fileDaily,
          minutesByDay: fileMinutes,
        });
      } else if (hasValidCache) {
        nextCache.set(fileInfo.path, cached);
      }
      mergeConvDaily(convId, fileInfo.surface, fileDaily, fileMinutes);
      continue;
    }
    nextCache.set(fileInfo.path, cached);
    mergeConvDaily(convId, fileInfo.surface, fileDaily, fileMinutes);
  }

  // 4. Parse SQLite `.db` files with 4-tuple WAL-aware cache & never caching failed reads
  const sqliteMod = sqliteModOverride !== undefined
    ? sqliteModOverride
    : (discoveredDbs.length > 0 ? await loadNodeSqlite() : null);

  const unpackStepEntry = (raw) => {
    if (Array.isArray(raw)) {
      const ts = Number(raw[0]);
      if (!Number.isFinite(ts) || ts <= 0) return null;
      const day = formatBeijingDateKey(new Date(ts));
      const min = day >= minuteCutoffKey ? String(Math.floor(ts / 60_000)) : "";
      return { ts, day, min, total: Number(raw[1]) || 0, fresh: Number(raw[2]) || 0, cacheRead: Number(raw[3]) || 0, fp: String(raw[4] || "") };
    }
    if (raw && typeof raw === "object" && Number.isFinite(Number(raw.ts))) {
      return {
        ts: Number(raw.ts),
        day: typeof raw.day === "string" ? raw.day : formatBeijingDateKey(new Date(Number(raw.ts))),
        min: typeof raw.min === "string" ? raw.min : "",
        total: Number(raw.total) || 0,
        fresh: Number(raw.fresh) || 0,
        cacheRead: Number(raw.cacheRead) || 0,
        fp: String(raw.fp || ""),
      };
    }
    return null;
  };
  const packStepEntries = (entries) => (entries || [])
    .filter((e) => e && Number.isFinite(e.ts) && e.ts > 0 && e.total > 0)
    .map((e) => [e.ts, e.total, e.fresh, e.cacheRead, e.fp || ""]);

  const parsedDbResults = [];
  for (const dbInfo of discoveredDbs) {
    const cacheKey = `db:${dbInfo.path}`;
    const cached = cache instanceof Map ? cache.get(cacheKey) : null;
    const hasValidCache = Boolean(
      cached
      && cached.v === SCAN_CACHE_VERSION
      && cached.daily
      && typeof cached.daily === "object"
      && cached.minutesByDay
      && typeof cached.minutesByDay === "object"
      && Array.isArray(cached.entries),
    );
    if (
      hasValidCache
      && cached.mtimeMs === dbInfo.mtimeMs
      && cached.size === dbInfo.size
      && (cached.walMtimeMs ?? 0) === dbInfo.walMtimeMs
      && (cached.walSize ?? 0) === dbInfo.walSize
    ) {
      nextCache.set(cacheKey, cached);
      parsedDbResults.push({
        dbInfo,
        daily: cached.daily,
        minutesByDay: cached.minutesByDay,
        entries: cached.entries.map(unpackStepEntry).filter(Boolean),
      });
      continue;
    }

    const dbMinutes = {};
    const dbEntries = [];
    const parsedDaily = await parseAntigravitySqliteDb(dbInfo.path, {
      sessionId: dbInfo.convId,
      cutoffKey,
      minuteCutoffKey,
      minutesOut: dbMinutes,
      entriesOut: dbEntries,
      sqliteMod,
    });

    if (parsedDaily === null) {
      // Read failed (e.g., transient SQLITE_BUSY): NEVER poison cache with empty `{}`; keep prior cache if any
      if (hasValidCache) {
        nextCache.set(cacheKey, cached);
        parsedDbResults.push({
          dbInfo,
          daily: cached.daily,
          minutesByDay: cached.minutesByDay,
          entries: cached.entries.map(unpackStepEntry).filter(Boolean),
        });
      }
      continue;
    }

    cacheDirty = true;
    const nextRecord = {
      v: SCAN_CACHE_VERSION,
      mtimeMs: dbInfo.mtimeMs,
      size: dbInfo.size,
      walMtimeMs: dbInfo.walMtimeMs,
      walSize: dbInfo.walSize,
      surface: dbInfo.surface,
      daily: parsedDaily,
      minutesByDay: dbMinutes,
      entries: packStepEntries(dbEntries),
    };
    nextCache.set(cacheKey, nextRecord);
    parsedDbResults.push({ dbInfo, daily: parsedDaily, minutesByDay: dbMinutes, entries: dbEntries });
  }

  // 5. Cross-DB step fingerprint deduplication for hosted forks (native DBs take precedence, older hosted parents before forks)
  const earliestEntryTs = (entries) => {
    let min = Infinity;
    for (const e of entries || []) {
      if (e && Number.isFinite(e.ts) && e.ts > 0 && e.ts < min) min = e.ts;
    }
    return min;
  };
  parsedDbResults.sort((a, b) => {
    const aHosted = isHostedSurface(a.dbInfo.surface) ? 1 : 0;
    const bHosted = isHostedSurface(b.dbInfo.surface) ? 1 : 0;
    if (aHosted !== bHosted) return aHosted - bHosted;
    if (a.dbInfo.birthtimeMs > 0 && b.dbInfo.birthtimeMs > 0 && a.dbInfo.birthtimeMs !== b.dbInfo.birthtimeMs) {
      return a.dbInfo.birthtimeMs - b.dbInfo.birthtimeMs;
    }
    const aFirst = earliestEntryTs(a.entries);
    const bFirst = earliestEntryTs(b.entries);
    if (aFirst !== bFirst) return aFirst - bFirst;
    if ((a.entries?.length || 0) !== (b.entries?.length || 0)) {
      return (a.entries?.length || 0) - (b.entries?.length || 0);
    }
    if (a.dbInfo.mtimeMs !== b.dbInfo.mtimeMs) return a.dbInfo.mtimeMs - b.dbInfo.mtimeMs;
    return a.dbInfo.path.localeCompare(b.dbInfo.path);
  });

  // Accumulate deduplicated DB increments per (convId, surface) before merging with transcript.jsonl,
  // so two distinct DB files sharing a basename never overwrite each other's post-fork increments.
  const dbAccumByConv = new Map();
  const addDbContrib = (convId, surface, srcDaily, srcMinutes) => {
    if (!srcDaily) return;
    let rec = dbAccumByConv.get(convId);
    if (!rec) {
      rec = { surface, daily: {}, minutesByDay: {} };
      dbAccumByConv.set(convId, rec);
    }
    for (const [dayKey, entry] of Object.entries(srcDaily)) {
      if (dayKey < cutoffKey || !entry || entry.totalTokens <= 0) continue;
      const dst = rec.daily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
      dst.totalTokens += entry.totalTokens;
      dst.freshTokens += entry.freshTokens;
      dst.cacheReadTokens += entry.cacheReadTokens;
      rec.daily[dayKey] = dst;
    }
    for (const [dayKey, dayMins] of Object.entries(srcMinutes || {})) {
      if (dayKey < minuteCutoffKey || !dayMins) continue;
      const dst = rec.minutesByDay[dayKey] || (rec.minutesByDay[dayKey] = {});
      for (const [minKey, tok] of Object.entries(dayMins)) {
        dst[minKey] = (dst[minKey] || 0) + tok;
      }
    }
  };

  const liveStepFingerprints = new Set();
  for (const item of parsedDbResults) {
    const { dbInfo, entries } = item;
    if (!isHostedSurface(dbInfo.surface)) {
      const repeats = new Map();
      for (const e of entries || []) {
        if (!e.fp) continue;
        const ord = repeats.get(e.fp) || 0;
        repeats.set(e.fp, ord + 1);
        liveStepFingerprints.add(`${e.fp}:${ord}`);
      }
      addDbContrib(dbInfo.convId, dbInfo.surface, item.daily, item.minutesByDay);
      continue;
    }

    // Hosted DB: exclude steps already counted by a native DB or earlier hosted parent fork
    const hasFingerprints = (entries || []).some((e) => Boolean(e.fp));
    if (!hasFingerprints) {
      addDbContrib(dbInfo.convId, dbInfo.surface, item.daily, item.minutesByDay);
      continue;
    }
    const repeats = new Map();
    const dedupDaily = {};
    const dedupMinutes = {};
    for (const e of entries) {
      if (e.fp) {
        const ord = repeats.get(e.fp) || 0;
        repeats.set(e.fp, ord + 1);
        const key = `${e.fp}:${ord}`;
        if (liveStepFingerprints.has(key)) continue;
        liveStepFingerprints.add(key);
      }
      if (e.day < cutoffKey || e.total <= 0) continue;
      const bucket = dedupDaily[e.day] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
      bucket.totalTokens += e.total;
      bucket.freshTokens += e.fresh;
      bucket.cacheReadTokens += e.cacheRead;
      dedupDaily[e.day] = bucket;
      if (e.min && e.day >= minuteCutoffKey) {
        const dm = dedupMinutes[e.day] || (dedupMinutes[e.day] = {});
        dm[e.min] = (dm[e.min] || 0) + e.total;
      }
    }
    addDbContrib(dbInfo.convId, dbInfo.surface, dedupDaily, dedupMinutes);
  }

  for (const [convId, rec] of dbAccumByConv.entries()) {
    mergeConvDaily(convId, rec.surface, rec.daily, rec.minutesByDay);
  }

  // 6. Aggregate total and per-surface daily & minute buckets
  const daily = {};
  const minutesByDay = {};
  const bySurface = {};
  const ensureSurface = (surface) => {
    if (!bySurface[surface]) bySurface[surface] = { daily: {}, minutesByDay: {} };
    return bySurface[surface];
  };

  for (const [convId, convDays] of perConvDaily.entries()) {
    if (excludedSet?.has(convId)) continue;
    const surface = perConvSurface.get(convId) || "cli";
    const surfBucket = ensureSurface(surface);
    for (const [dayKey, entry] of Object.entries(convDays)) {
      if (dayKey < cutoffKey) continue;
      const dst = daily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
      dst.totalTokens += entry.totalTokens;
      dst.freshTokens += entry.freshTokens;
      dst.cacheReadTokens += entry.cacheReadTokens;
      daily[dayKey] = dst;

      const sDst = surfBucket.daily[dayKey] || { totalTokens: 0, freshTokens: 0, cacheReadTokens: 0 };
      sDst.totalTokens += entry.totalTokens;
      sDst.freshTokens += entry.freshTokens;
      sDst.cacheReadTokens += entry.cacheReadTokens;
      surfBucket.daily[dayKey] = sDst;
    }
  }

  for (const [convId, convMins] of perConvMinutes.entries()) {
    if (excludedSet?.has(convId)) continue;
    const surface = perConvSurface.get(convId) || "cli";
    const surfBucket = ensureSurface(surface);
    for (const [dayKey, dayMins] of Object.entries(convMins)) {
      if (dayKey < minuteCutoffKey || !dayMins) continue;
      const dst = minutesByDay[dayKey] || (minutesByDay[dayKey] = {});
      const sDst = surfBucket.minutesByDay[dayKey] || (surfBucket.minutesByDay[dayKey] = {});
      for (const [minKey, tok] of Object.entries(dayMins)) {
        dst[minKey] = (dst[minKey] || 0) + tok;
        sDst[minKey] = (sDst[minKey] || 0) + tok;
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

  const uniqueConvIds = new Set(
    [...filesByConvId.keys(), ...discoveredDbs.map((d) => d.convId)].filter((id) => !excludedSet?.has(id)),
  );
  return {
    daily,
    minutesByDay,
    bySurface,
    totalTokens,
    freshTokens,
    cacheReadTokens,
    fileCount: uniqueConvIds.size,
    nextCache,
    cacheDirty,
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

export function parseWindowsSystemProxy(regOutput) {
  const text = String(regOutput || "");
  if (!text) return null;
  const enableMatch = text.match(/ProxyEnable\s+REG_DWORD\s+0x([0-9a-f]+)/i);
  if (!enableMatch || Number.parseInt(enableMatch[1], 16) !== 1) return null;
  const serverMatch = text.match(/ProxyServer\s+REG_SZ\s+([^\r\n]+)/i);
  const raw = serverMatch ? serverMatch[1].trim() : "";
  if (!raw || raw.includes("@") || /[\0\r\n]/.test(raw)) return null;

  const isSafeEndpoint = (ep) => {
    const cleaned = ep.replace(/^https?:\/\//i, "").replace(/^socks5?:\/\//i, "");
    return /^[a-zA-Z0-9._:\[\]-]+:\d{1,5}$/.test(cleaned);
  };
  const normalizeProxyUrl = (ep, defaultScheme = "http") => {
    const trimmed = ep.trim();
    if (!trimmed || trimmed.includes("@")) return "";
    if (/^(?:https?|socks5?):\/\//i.test(trimmed)) return isSafeEndpoint(trimmed) ? trimmed : "";
    return isSafeEndpoint(trimmed) ? `${defaultScheme}://${trimmed}` : "";
  };

  const env = {};
  if (raw.includes("=")) {
    for (const part of raw.split(";")) {
      const idx = part.indexOf("=");
      if (idx <= 0) continue;
      const proto = part.slice(0, idx).trim().toLowerCase();
      const target = part.slice(idx + 1).trim();
      if (proto === "https") {
        const u = normalizeProxyUrl(target, "http");
        if (u) env.HTTPS_PROXY = u;
      } else if (proto === "http") {
        const u = normalizeProxyUrl(target, "http");
        if (u) env.HTTP_PROXY = u;
      } else if (proto === "socks" || proto === "socks5") {
        const u = normalizeProxyUrl(target, "socks5");
        if (u) env.ALL_PROXY = u;
      }
    }
  } else {
    const u = normalizeProxyUrl(raw, "http");
    if (u) {
      env.HTTPS_PROXY = u;
      env.HTTP_PROXY = u;
    }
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

export async function detectSystemProxyEnv(platform = process.platform) {
  if (platform === "darwin") return detectMacSystemProxyEnv(platform);
  if (platform === "win32") {
    try {
      const { stdout } = await execFileBounded(
        "reg",
        ["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"],
        { timeout: 2500, windowsHide: true },
      );
      return parseWindowsSystemProxy(stdout);
    } catch {
      return null;
    }
  }
  return null;
}

function resolveSafeProxyEnv(baseEnv = process.env) {
  const safe = {};
  for (const key of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy"]) {
    const val = typeof baseEnv?.[key] === "string" ? baseEnv[key].trim() : "";
    if (val && !val.includes("@") && !/[\0\r\n]/.test(val)) safe[key] = val;
  }
  return safe;
}

function pickHttpProxyUrl(proxyEnv) {
  if (!proxyEnv || typeof proxyEnv !== "object") return "";
  const candidates = [proxyEnv.HTTPS_PROXY, proxyEnv.https_proxy, proxyEnv.HTTP_PROXY, proxyEnv.http_proxy];
  for (const raw of candidates) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (/^http:\/\/[^@\s/]+(?::\d{1,5})?\/?$/i.test(trimmed)) return trimmed;
  }
  return "";
}

// Pure-Node zero-dependency HTTPS request over an HTTP CONNECT proxy tunnel.
// Keeps Authorization headers strictly in-process (never passed to external CLI argv) and enforces TLS verification.
export function requestHttpsViaHttpProxy(
  targetUrl,
  proxyUrl,
  { method = "GET", headers = {}, body = null, timeoutMs = 8_000 } = {},
) {
  return new Promise((resolve, reject) => {
    let target;
    let proxy;
    try {
      target = new URL(targetUrl);
      proxy = new URL(proxyUrl);
    } catch (err) {
      reject(err);
      return;
    }
    if (target.protocol !== "https:" || proxy.protocol !== "http:" || proxy.username || proxy.password) {
      reject(new Error("Unsupported target or proxy URL"));
      return;
    }
    const targetPort = Number(target.port) || 443;
    const proxyPort = Number(proxy.port) || 80;
    const authority = `${target.hostname}:${targetPort}`;
    let settled = false;
    let connectReq = null;
    let tlsSocket = null;
    let innerReq = null;

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (err) {
        try { innerReq?.destroy(); } catch { /* ignore */ }
        try { tlsSocket?.destroy(); } catch { /* ignore */ }
        try { connectReq?.destroy(); } catch { /* ignore */ }
        reject(err);
      } else {
        resolve(val);
      }
    };

    const hardTimer = setTimeout(() => {
      const err = new Error(`Proxy request timed out after ${timeoutMs}ms`);
      err.code = "ETIMEDOUT";
      finish(err);
    }, timeoutMs + 500);
    hardTimer.unref?.();

    connectReq = http.request({
      host: proxy.hostname,
      port: proxyPort,
      method: "CONNECT",
      path: authority,
      headers: { Host: authority },
    });
    connectReq.on("error", (err) => finish(err));
    connectReq.on("connect", (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        finish(new Error(`Proxy CONNECT failed (${res.statusCode})`));
        return;
      }
      if (head && head.length > 0) socket.unshift(head);
      tlsSocket = tls.connect({
        socket,
        servername: target.hostname,
        rejectUnauthorized: true,
      });
      tlsSocket.on("error", (err) => finish(err));

      const bodyBuf = body === null || body === undefined ? null : Buffer.from(String(body), "utf8");
      const reqHeaders = {
        Host: target.host,
        Connection: "close",
        ...headers,
        ...(bodyBuf ? { "Content-Length": String(bodyBuf.length) } : {}),
      };
      innerReq = https.request(
        {
          createConnection: () => tlsSocket,
          hostname: target.hostname,
          port: targetPort,
          path: `${target.pathname}${target.search}`,
          method,
          headers: reqHeaders,
        },
        (innerRes) => {
          const chunks = [];
          innerRes.on("data", (c) => chunks.push(c));
          innerRes.on("end", () => {
            const text = Buffer.concat(chunks).toString("utf8");
            const status = innerRes.statusCode ?? 0;
            const resHeaders = innerRes.headers || {};
            finish(null, {
              ok: status >= 200 && status < 300,
              status,
              text,
              headers: {
                get: (name) => {
                  const v = resHeaders[String(name || "").toLowerCase()];
                  return Array.isArray(v) ? v.join(", ") : (v ?? null);
                },
              },
            });
          });
          innerRes.on("error", (err) => finish(err));
        },
      );
      innerReq.on("error", (err) => finish(err));
      if (bodyBuf) innerReq.write(bodyBuf);
      innerReq.end();
    });
    connectReq.end();
  });
}

// Authenticated-safe HTTPS fetch with pure-Node HTTP CONNECT system-proxy fallback (used for remote ingest POSTs).
// Never shells out to curl so Bearer tokens stay strictly inside Node process memory.
export async function fetchWithSystemProxy(
  url,
  {
    method = "GET",
    headers = {},
    body = undefined,
    timeoutMs = 8_000,
    fetchImpl = fetch,
    detectProxyImpl = detectSystemProxyEnv,
    proxyRequestImpl = requestHttpsViaHttpProxy,
    platform = process.platform,
    baseEnv = process.env,
    allowProxyFallback = undefined,
  } = {},
) {
  try {
    return await fetchImpl(url, {
      method,
      headers,
      ...(body !== undefined ? { body } : {}),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (directErr) {
    const canProxy = allowProxyFallback ?? (fetchImpl === fetch);
    if (!canProxy || !String(url || "").startsWith("https://")) throw directErr;
    const safeEnv = resolveSafeProxyEnv(baseEnv);
    const hasEnvProxy = Boolean(safeEnv.HTTPS_PROXY || safeEnv.https_proxy || safeEnv.HTTP_PROXY || safeEnv.http_proxy);
    const proxyEnv = hasEnvProxy ? safeEnv : await detectProxyImpl(platform).catch(() => null);
    const httpProxy = pickHttpProxyUrl(proxyEnv);
    if (!httpProxy) throw directErr;
    const proxied = await proxyRequestImpl(url, httpProxy, { method, headers, body, timeoutMs });
    return {
      ok: proxied.ok,
      status: proxied.status,
      headers: proxied.headers,
      text: async () => proxied.text,
      json: async () => JSON.parse(proxied.text),
      via: "http-connect-proxy",
    };
  }
}

// Public read-only HTTPS GET helper with pure-Node HTTP CONNECT proxy & system curl fallback
// (for GitHub version checks & immutable tag downloads; never pass secrets or Bearer tokens here).
export async function fetchTextWithProxyFallback(
  url,
  {
    headers = {},
    timeoutMs = 8_000,
    fetchImpl = fetch,
    execImpl = execFileBounded,
    detectProxyImpl = detectSystemProxyEnv,
    proxyRequestImpl = requestHttpsViaHttpProxy,
    platform = process.platform,
    baseEnv = process.env,
    allowCurlFallback = undefined,
  } = {},
) {
  let fetchError = null;
  try {
    const res = await fetchImpl(url, {
      cache: "no-store",
      ...(headers && Object.keys(headers).length > 0 ? { headers } : {}),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.ok) {
      const text = typeof res.text === "function"
        ? await res.text()
        : (typeof res.json === "function" ? JSON.stringify(await res.json()) : "");
      return { ok: true, status: res.status ?? 200, text, via: "fetch" };
    }
    fetchError = new Error(`HTTP ${res.status}`);
    fetchError.status = res.status;
  } catch (err) {
    fetchError = err;
  }

  // Only fall back to proxy / system curl when using real global fetch (or explicitly enabled in tests)
  const canFallback = allowCurlFallback ?? (fetchImpl === fetch);
  if (!canFallback) {
    return {
      ok: false,
      status: fetchError?.status ?? 0,
      text: "",
      error: fetchError?.message || "fetch failed",
      via: "fetch",
    };
  }

  // Resolve safe proxy env (prefer explicit env vars without credentials, else OS system proxy)
  const safeProxyEnv = resolveSafeProxyEnv(baseEnv);
  const hasEnvProxy = Boolean(
    safeProxyEnv.HTTPS_PROXY || safeProxyEnv.https_proxy || safeProxyEnv.HTTP_PROXY || safeProxyEnv.http_proxy || safeProxyEnv.ALL_PROXY || safeProxyEnv.all_proxy,
  );
  const sysProxy = hasEnvProxy ? null : await detectProxyImpl(platform).catch(() => null);
  const effectiveProxy = hasEnvProxy ? safeProxyEnv : sysProxy;

  // If fetch returned a definitive HTTP 4xx/5xx without any proxy configured, don't mask it
  if (fetchError?.status >= 400 && !effectiveProxy) {
    return {
      ok: false,
      status: fetchError.status,
      text: "",
      error: fetchError.message,
      via: "fetch",
    };
  }

  // Try pure-Node HTTP CONNECT tunnel first when an HTTP/HTTPS system proxy is configured
  const httpProxy = pickHttpProxyUrl(effectiveProxy);
  if (httpProxy && String(url || "").startsWith("https://")) {
    try {
      const proxied = await proxyRequestImpl(url, httpProxy, { method: "GET", headers, timeoutMs });
      if (proxied.ok) {
        return { ok: true, status: proxied.status, text: proxied.text, via: "http-connect-proxy" };
      }
      fetchError = new Error(`HTTP ${proxied.status}`);
      fetchError.status = proxied.status;
    } catch {
      // Fall through to curl (e.g. SOCKS5 or proxy quirk)
    }
  }

  const curlBins = platform === "win32"
    ? ["curl.exe", "curl"]
    : platform === "darwin"
      ? ["/usr/bin/curl", "curl"]
      : ["curl", "/usr/bin/curl"];
  const maxSec = Math.max(3, Math.ceil(timeoutMs / 1000));
  const connectSec = Math.min(maxSec, 6);
  const headerArgs = [];
  for (const [k, v] of Object.entries(headers || {})) {
    if (!k || v === undefined || v === null || /[\0\r\n]/.test(`${k}${v}`)) continue;
    headerArgs.push("-H", `${k}: ${v}`);
  }
  const curlArgs = [
    "-fsSL",
    "--max-time",
    String(maxSec),
    "--connect-timeout",
    String(connectSec),
    ...headerArgs,
    url,
  ];
  const mergedEnv = effectiveProxy ? { ...baseEnv, ...effectiveProxy } : baseEnv;

  let curlErr = null;
  for (const bin of curlBins) {
    try {
      const { stdout } = await execImpl(bin, curlArgs, {
        timeout: timeoutMs + 2000,
        maxBuffer: 8 * 1024 * 1024,
        windowsHide: true,
        env: mergedEnv,
      });
      return { ok: true, status: 200, text: stdout, via: effectiveProxy ? "curl-proxy" : "curl" };
    } catch (err) {
      curlErr = err;
      if (err?.code !== "ENOENT") break;
    }
  }
  return {
    ok: false,
    status: fetchError?.status ?? 0,
    text: "",
    error: fetchError?.message || curlErr?.message || "network failed",
    via: "curl",
  };
}

export async function findAgyBinaries(platform = process.platform, homeDir = os.homedir()) {
  const absCandidates = [];
  const bareCandidates = platform === "win32" ? ["agy.exe", "agy.cmd", "agy"] : ["agy"];
  if (process.env.AGY_BIN) {
    if (process.env.AGY_BIN.includes("/") || process.env.AGY_BIN.includes("\\")) absCandidates.push(process.env.AGY_BIN);
    else bareCandidates.unshift(process.env.AGY_BIN);
  }
  if (platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA || join(homeDir, "AppData", "Local");
    const appData = process.env.APPDATA || join(homeDir, "AppData", "Roaming");
    absCandidates.push(
      join(homeDir, ".local", "bin", "agy.exe"),
      join(homeDir, ".gemini", "antigravity-cli", "bin", "agy.exe"),
      join(homeDir, ".antigravity", "bin", "agy.exe"),
      join(localAppData, "Programs", "Antigravity", "agy.exe"),
      join(localAppData, "Programs", "Antigravity", "resources", "bin", "agy.exe"),
      join(localAppData, "Antigravity", "agy.exe"),
      join(appData, "npm", "agy.cmd"),
    );
  } else {
    absCandidates.push(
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
    );
    try {
      const nvmDir = join(homeDir, ".nvm", "versions", "node");
      const versions = await readdir(nvmDir);
      for (const ver of versions.sort().reverse()) {
        absCandidates.push(join(nvmDir, ver, "bin", "agy"));
      }
    } catch {
      // No nvm directory
    }
  }

  const existing = [];
  const seenReal = new Set();
  for (const bin of new Set(absCandidates)) {
    try {
      await access(bin);
      let realKey = bin;
      try {
        realKey = realpathSync(bin);
      } catch {
        // Keep original path if realpath fails
      }
      if (platform === "win32") realKey = realKey.toLowerCase();
      if (seenReal.has(realKey)) continue;
      seenReal.add(realKey);
      existing.push(bin);
    } catch {
      // Binary not at this path
    }
  }
  // Only fall back to bare PATH lookup when no absolute binary exists (prevents running the same agy twice on timeout)
  if (existing.length > 0) return existing;
  return [...new Set(bareCandidates)];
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
    perCallTimeoutMs = 5_000,
    totalBudgetMs = 11_000,
  } = {},
) {
  const bins = binCandidates ?? await findAgyBinaries(platform);
  const startedMs = performance.now();
  const remainingMs = () => Math.max(0, totalBudgetMs - (performance.now() - startedMs));

  const tryBins = async (extraEnv) => {
    let lastError = null;
    for (const bin of bins) {
      const rem = remainingMs();
      if (rem < 1200) {
        lastError = lastError || "ETIMEDOUT";
        break;
      }
      const callTimeout = Math.min(perCallTimeoutMs, Math.max(1500, Math.floor(rem)));
      try {
        const spec = buildAgyUsageExecSpec(bin, platform);
        const { stdout } = await execImpl(spec.command, spec.args, {
          timeout: callTimeout,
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
        // If an installed binary timed out or failed (not ENOENT), stop duplicating identical timeouts across mirrors
        if (err?.code !== "ENOENT" && (bin.includes("/") || bin.includes("\\"))) {
          break;
        }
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
  if (platform === "darwin" && !hasExplicitProxy && bins.length > 0 && remainingMs() >= 1500) {
    const sysProxy = await detectProxyImpl(platform);
    if (sysProxy) {
      const retried = await tryBins(sysProxy);
      if (retried.status === "connected") return retried;
      return { ...retried, error: retried.error || first.error };
    }
  }
  return first;
}
