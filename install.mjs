import { execFile, spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import { access, chmod, copyFile, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import { dirname, join, resolve } from "node:path";
import { stdin, stdout } from "node:process";
import { createInterface } from "node:readline/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const RUNTIME_FILES = ["probe.mjs", "agent.mjs", "install.mjs", "statusline-hook.mjs", "dashboard.html", "version.json"];

const GITHUB_RAW_REPO = "https://raw.githubusercontent.com/yxx397/agy-ultra-monitor";
const GITHUB_LATEST_RELEASE_API = "https://api.github.com/repos/yxx397/agy-ultra-monitor/releases/latest";
const SEMVER_TAG_RE = /^v?(\d+\.\d+\.\d+)$/i;
const RAW_PAIRING_KEY_RE = /^famj_[a-zA-Z0-9_-]{20,80}$/;
const BUNDLED_PAIRING_RE = /^agp_[a-zA-Z0-9_-]{16,512}$/;
export const DEVICE_ID_RE = /^dev_[a-f0-9]{16,64}$/;

export async function ensurePersistentDeviceId(installDir, existingConfig = null) {
  const fromConfig = typeof existingConfig?.deviceId === "string" ? existingConfig.deviceId.trim().toLowerCase() : "";
  if (DEVICE_ID_RE.test(fromConfig)) {
    return fromConfig;
  }
  const filePath = join(installDir, "device-id");
  try {
    const fromFile = (await readFile(filePath, "utf8")).trim().toLowerCase();
    if (DEVICE_ID_RE.test(fromFile)) {
      return fromFile;
    }
  } catch {
    // Generate a fresh device fingerprint below
  }
  const generated = `dev_${randomBytes(16).toString("hex")}`;
  try {
    await mkdir(installDir, { recursive: true, mode: 0o700 });
    await writeFile(filePath, `${generated}\n`, "utf8");
    if (process.platform !== "win32") {
      await chmod(filePath, 0o600);
    }
  } catch {
    // Non-fatal in read-only test dirs
  }
  return generated;
}

export function resolveServerOrigin(rawServer) {
  const value = String(rawServer || "").trim();
  if (!value) return "";
  const parsed = new URL(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(value) ? value : `https://${value}`);
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "::1" || parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`不安全的服务端协议 (${parsed.protocol})：远程同步仅允许 HTTPS（本机 127.0.0.1 调试除外）`);
  }
  return parsed.origin;
}

export function encodePairingCode(serverOrigin, joinKey) {
  const origin = resolveServerOrigin(serverOrigin);
  if (!origin) {
    throw new Error("生成配对码失败：缺少有效的服务端地址");
  }
  const key = normalizePairingCode(joinKey);
  if (!RAW_PAIRING_KEY_RE.test(key)) {
    throw new Error("生成配对码失败：配对密钥格式无效");
  }
  const encoded = Buffer.from(JSON.stringify({ s: origin, k: key }), "utf8").toString("base64url");
  return `agp_${encoded}`;
}

export function decodePairingCode(raw, fallbackServer = "") {
  const cleaned = normalizePairingCode(raw);
  if (!cleaned) return null;
  if (cleaned.startsWith("agp_")) {
    if (!BUNDLED_PAIRING_RE.test(cleaned)) {
      throw new Error("配对码格式无效，请确认已完整复制（应以 agp_ 开头）");
    }
    let parsed = null;
    try {
      parsed = JSON.parse(Buffer.from(cleaned.slice(4), "base64url").toString("utf8"));
    } catch {
      throw new Error("配对码解析失败，请确认已完整复制（应以 agp_ 开头）");
    }
    const origin = resolveServerOrigin(typeof parsed?.s === "string" ? parsed.s : "");
    const key = normalizePairingCode(typeof parsed?.k === "string" ? parsed.k : "");
    if (!origin || !RAW_PAIRING_KEY_RE.test(key)) {
      throw new Error("配对码内容无效，请向管理员重新获取");
    }
    return { server: origin, joinToken: key, format: "bundled" };
  }
  if (RAW_PAIRING_KEY_RE.test(cleaned)) {
    const origin = resolveServerOrigin(fallbackServer);
    if (!origin) {
      throw new Error("该配对码未内置同步地址，请使用管理员提供的 agp_ 配对码，或通过 --server <URL> 指定地址");
    }
    return { server: origin, joinToken: cleaned, format: "legacy" };
  }
  throw new Error("配对码格式无效，请向管理员核对；若只需纯本机监控请直接按回车");
}

export function isValidPairingCodeFormat(code) {
  const cleaned = normalizePairingCode(code);
  if (!cleaned) return false;
  if (cleaned.startsWith("agp_")) {
    try {
      return Boolean(decodePairingCode(cleaned));
    } catch {
      return false;
    }
  }
  return RAW_PAIRING_KEY_RE.test(cleaned);
}

export function assertSafeInstallDir(dirPath) {
  const resolved = resolve(String(dirPath || ""));
  if (!resolved || /[\0\r\n&|<>^%"]/.test(resolved)) {
    throw new Error("安装目录路径包含不安全字符，已取消执行");
  }
  return resolved;
}

export function normalizePairingCode(raw) {
  return String(raw || "").trim().replace(/^["']|["']$/g, "").trim();
}

export function parseInstallArgs(argv = process.argv.slice(2)) {
  const opts = {
    server: resolveServerOrigin(process.env.AGY_MONITOR_SERVER || ""),
    joinToken: normalizePairingCode(process.env.AGY_MONITOR_PAIRING || process.env.AGY_MONITOR_JOIN || ""),
    memberToken: normalizePairingCode(process.env.AGY_MONITOR_TOKEN || ""),
    member: (process.env.AGY_MONITOR_MEMBER_NAME || "").trim(),
    account: (process.env.AGY_MONITOR_ACCOUNT || "").trim().toLowerCase(),
    dir: join(os.homedir(), ".agy-ultra-monitor"),
    localOnly: false,
    noAutostart: false,
    forceDownload: false,
    uninstall: false,
    noUpdate: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--server" && argv[i + 1]) opts.server = resolveServerOrigin(argv[++i]);
    else if (arg === "--join" && argv[i + 1]) opts.joinToken = normalizePairingCode(argv[++i]);
    else if (arg === "--token" && argv[i + 1]) opts.memberToken = normalizePairingCode(argv[++i]);
    else if (arg === "--member" && argv[i + 1]) opts.member = argv[++i].trim();
    else if (arg === "--account" && argv[i + 1]) opts.account = argv[++i].trim().toLowerCase();
    else if (arg === "--dir" && argv[i + 1]) opts.dir = assertSafeInstallDir(argv[++i]);
    else if (arg === "--local") opts.localOnly = true;
    else if (arg === "--no-autostart") opts.noAutostart = true;
    else if (arg === "--download") opts.forceDownload = true;
    else if (arg === "--uninstall") opts.uninstall = true;
    else if (arg === "--no-update") opts.noUpdate = true;
  }
  return opts;
}

function escapeXml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

export function pickSafeProxyEnv(sourceEnv = process.env) {
  const keys = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy"];
  const picked = {};
  for (const key of keys) {
    const raw = typeof sourceEnv?.[key] === "string" ? sourceEnv[key].trim() : "";
    if (!raw || /[\0\r\n]/.test(raw) || raw.includes("@")) continue;
    picked[key] = raw;
  }
  return picked;
}

export function buildLaunchdPlist({ nodePath, agentPath, logPath, pathEnv, proxyEnv = {} }) {
  const mergedPath = [pathEnv, join(os.homedir(), ".local", "bin"), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    .filter(Boolean)
    .join(":");
  const safeProxy = pickSafeProxyEnv(proxyEnv);
  const extraEnvEntries = Object.entries(safeProxy)
    .map(([k, v]) => `    <key>${escapeXml(k)}</key>\n    <string>${escapeXml(v)}</string>`)
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.agy-ultra-monitor.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>${escapeXml(nodePath)}</string>
    <string>${escapeXml(agentPath)}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${escapeXml(mergedPath)}</string>${extraEnvEntries ? `\n${extraEnvEntries}` : ""}
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>3</integer>
  <key>StandardOutPath</key>
  <string>${escapeXml(logPath)}</string>
  <key>StandardErrorPath</key>
  <string>${escapeXml(logPath)}</string>
</dict>
</plist>
`;
}

export function buildWindowsVbs(nodePath, agentPath) {
  const q = (s) => String(s).replaceAll('"', '""');
  return [
    'Set sh = CreateObject("WScript.Shell")',
    `sh.Run """" & "${q(nodePath)}" & """ """ & "${q(agentPath)}" & """", 0, False`,
    "",
  ].join("\r\n");
}

async function promptPairingCode() {
  console.log("\nAgy Ultra Monitor 安装向导");
  console.log("  · 有配对码：粘贴后自动同步到远端看板");
  console.log("  · 无配对码：直接按回车，仅在本机独立运行（不向外部传数据）");
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const answer = await rl.question("请输入配对码（直接回车进入纯本机模式）: ");
    return normalizePairingCode(answer);
  } finally {
    rl.close();
  }
}

async function installRuntimeFiles(installDir, serverOrigin, forceDownload) {
  await mkdir(installDir, { recursive: true, mode: 0o700 });
  for (const file of RUNTIME_FILES) {
    const dest = join(installDir, file);
    const localSrc = join(__dirname, file);
    let copiedLocal = false;
    if (!forceDownload) {
      try {
        await access(localSrc);
        if (resolve(localSrc) !== resolve(dest)) {
          await copyFile(localSrc, dest);
        }
        copiedLocal = true;
      } catch {
        // Standalone installer downloaded to temp dir -> fetch from GitHub / server
      }
    }
    if (!copiedLocal) {
      const urls = [`${GITHUB_RAW_REPO}/main/${file}`];
      let downloaded = false;
      let lastErr = "";
      for (const url of urls) {
        try {
          const res = await fetch(url);
          if (res.ok) {
            await writeFile(dest, await res.text(), "utf8");
            downloaded = true;
            break;
          }
          lastErr = `${url} (${res.status})`;
        } catch (err) {
          lastErr = `${url} (${err.message})`;
        }
      }
      if (!downloaded) throw new Error(`下载 ${file} 失败: ${lastErr}`);
    }
  }
}

async function readJsonFileSafe(filePath) {
  try {
    const parsed = JSON.parse(await readFile(filePath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

async function detectLocalAccount(probeModulePath, installDir) {
  if (installDir) {
    const telemetry = await readJsonFileSafe(join(installDir, "agy-telemetry.json"));
    const cachedEmail = typeof telemetry?.lastEmail === "string" ? telemetry.lastEmail.trim().toLowerCase() : "";
    if (cachedEmail.includes("@")) return cachedEmail;
  }
  try {
    const probe = await import(pathToFileURL(resolve(probeModulePath)).href);
    const agyQuota = await probe.queryAgyCliUsage();
    if (agyQuota?.accountEmail) return agyQuota.accountEmail;
    const procs = await probe.discoverAntigravityProcesses();
    for (const proc of procs) {
      const res = await probe.queryAntigravityQuota(proc);
      if (res?.status === "connected" && res.accountEmail) return res.accountEmail;
    }
    if (typeof probe.detectLocalAccountsBySurface === "function") {
      const localAccounts = await probe.detectLocalAccountsBySurface();
      if (localAccounts?.primary) return localAccounts.primary;
    }
  } catch {
    // Non-fatal: enrollment still works with device hostname fallback
  }
  return null;
}

async function enrollWithGroupKey(serverOrigin, joinToken, payload, probeModulePath = "") {
  let doFetch = (url, init) => fetch(url, init);
  if (probeModulePath && existsSync(probeModulePath)) {
    try {
      const probe = await import(pathToFileURL(resolve(probeModulePath)).href);
      if (typeof probe.fetchWithSystemProxy === "function") {
        doFetch = (url, init) => probe.fetchWithSystemProxy(url, {
          method: init.method,
          headers: init.headers,
          body: init.body,
          timeoutMs: 12_000,
        });
      }
    } catch {
      // Keep default fetch
    }
  }
  const res = await doFetch(`${serverOrigin}/api/family-usage/enroll`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${joinToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      ...payload,
      idempotencyKey: randomBytes(16).toString("hex"),
    }),
  });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = null;
  }
  if (!res.ok || !data?.token) {
    if (res.status === 401) throw new Error("配对码无效或已停用，请向管理员重新获取");
    if (res.status === 403) throw new Error("该设备或账号已被管理员停用");
    if (res.status === 409) throw new Error("家庭组成员数或该账号绑定设备数已达上限，请联系管理员清理后再试");
    const msg = data?.error || text || `HTTP ${res.status}`;
    throw new Error(`配对失败 (${res.status}): ${msg}`);
  }
  return data;
}

async function installMacLaunchd(installDir) {
  const launchAgentsDir = join(os.homedir(), "Library", "LaunchAgents");
  const plistPath = join(launchAgentsDir, "com.agy-ultra-monitor.agent.plist");
  const logPath = join(installDir, "agent.log");
  await mkdir(launchAgentsDir, { recursive: true });
  await writeFile(
    plistPath,
    buildLaunchdPlist({
      nodePath: process.execPath,
      agentPath: join(installDir, "agent.mjs"),
      logPath,
      pathEnv: process.env.PATH || "",
      proxyEnv: process.env,
    }),
    "utf8",
  );
  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  if (uid !== null) {
    await execFileAsync("launchctl", ["bootout", `gui/${uid}/com.agy-ultra-monitor.agent`]).catch(() => {});
    await execFileAsync("launchctl", ["bootstrap", `gui/${uid}`, plistPath]).catch(async () => {
      await execFileAsync("launchctl", ["unload", plistPath]).catch(() => {});
      await execFileAsync("launchctl", ["load", "-w", plistPath]);
    });
  }
  return { mode: "launchd", target: plistPath };
}

export function buildSystemdService({ nodePath, agentPath, pathEnv = "", proxyEnv = {} }) {
  const mergedPath = [pathEnv, join(os.homedir(), ".local", "bin"), "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    .filter(Boolean)
    .join(":");
  const escapeSystemdVal = (v) => String(v).replaceAll("\\", "\\\\").replaceAll('"', '\\"');
  const safeProxy = pickSafeProxyEnv(proxyEnv);
  const envLines = [
    `Environment="PATH=${escapeSystemdVal(mergedPath)}"`,
    ...Object.entries(safeProxy).map(([k, v]) => `Environment="${escapeSystemdVal(k)}=${escapeSystemdVal(v)}"`),
  ];
  return [
    "[Unit]",
    "Description=Agy Ultra Monitor",
    "After=network-online.target",
    "",
    "[Service]",
    `ExecStart="${escapeSystemdVal(nodePath)}" "${escapeSystemdVal(agentPath)}"`,
    ...envLines,
    "Restart=always",
    "RestartSec=10",
    "",
    "[Install]",
    "WantedBy=default.target",
    "",
  ].join("\n");
}

async function stopRecordedAgentProcess(installDir) {
  const pidPath = join(installDir, "agent.pid");
  try {
    const raw = (await readFile(pidPath, "utf8")).trim();
    const pid = Number.parseInt(raw, 10);
    if (Number.isInteger(pid) && pid > 0 && pid !== process.pid) {
      try {
        process.kill(pid, "SIGTERM");
        await new Promise((r) => setTimeout(r, 400));
      } catch {
        // Already exited or not permitted
      }
    }
  } catch {
    // No pid file present
  }
}

async function installWindowsBackground(installDir) {
  await stopRecordedAgentProcess(installDir);
  const vbsPath = join(installDir, "start-hidden.vbs");
  await writeFile(vbsPath, buildWindowsVbs(process.execPath, join(installDir, "agent.mjs")), "utf8");

  let mode = "windows-startup";
  let target = vbsPath;
  try {
    await execFileAsync("schtasks", [
      "/Create",
      "/F",
      "/SC",
      "ONLOGON",
      "/TN",
      "AgyUltraMonitor",
      "/TR",
      `wscript.exe "${vbsPath}"`,
    ], { windowsHide: true });
    mode = "windows-schtasks";
    target = "AgyUltraMonitor";
  } catch {
    const appData = process.env.APPDATA || join(os.homedir(), "AppData", "Roaming");
    const startupDir = join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
    await mkdir(startupDir, { recursive: true });
    target = join(startupDir, "AgyUltraMonitor.vbs");
    await copyFile(vbsPath, target);
  }

  spawn("wscript.exe", [vbsPath], { detached: true, stdio: "ignore", windowsHide: true }).unref();
  return { mode, target };
}

async function installLinuxBackground(installDir) {
  const systemdDir = join(os.homedir(), ".config", "systemd", "user");
  const servicePath = join(systemdDir, "agy-ultra-monitor.service");
  await mkdir(systemdDir, { recursive: true });
  await writeFile(
    servicePath,
    buildSystemdService({
      nodePath: process.execPath,
      agentPath: join(installDir, "agent.mjs"),
      pathEnv: process.env.PATH || "",
      proxyEnv: process.env,
    }),
    "utf8",
  );

  try {
    await execFileAsync("systemctl", ["--user", "daemon-reload"]);
    await execFileAsync("systemctl", ["--user", "enable", "--now", "agy-ultra-monitor.service"]);
    await execFileAsync("systemctl", ["--user", "restart", "agy-ultra-monitor.service"]).catch(() => {});
    return { mode: "systemd-user", target: servicePath };
  } catch {
    await stopRecordedAgentProcess(installDir);
    spawn(process.execPath, [join(installDir, "agent.mjs")], { detached: true, stdio: "ignore" }).unref();
    return { mode: "linux-detached", target: join(installDir, "agent.mjs") };
  }
}

export function defaultAgySettingsPath(homeDir = os.homedir()) {
  return join(homeDir, ".gemini", "antigravity-cli", "settings.json");
}

export async function configureAgyStatuslineHook(
  installDir,
  {
    nodePath = process.execPath,
    settingsPath = defaultAgySettingsPath(),
  } = {},
) {
  const settingsDir = dirname(settingsPath);
  if (!existsSync(settingsDir)) return { configured: false, reason: "no_agy_dir" };

  let settings = {};
  try {
    settings = JSON.parse(await readFile(settingsPath, "utf8")) || {};
  } catch {
    settings = {};
  }

  const hookPath = join(installDir, "statusline-hook.mjs");
  const existing = settings.statusLine;
  const isOurs = typeof existing?.command === "string" && existing.command.includes("statusline-hook.mjs");
  if (existing && !isOurs) {
    const upstreamPath = join(installDir, "statusline-upstream.json");
    await writeFile(upstreamPath, JSON.stringify(existing, null, 2), "utf8");
    if (process.platform !== "win32") {
      await chmod(upstreamPath, 0o600);
    }
  }

  settings.statusLine = {
    type: "command",
    command: `"${nodePath}" "${hookPath}"`,
    stack_with_default: typeof existing?.stack_with_default === "boolean" ? existing.stack_with_default : true,
  };
  await writeFile(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, "utf8");
  return { configured: true, settingsPath };
}

export async function restoreAgyStatuslineHook(
  installDir,
  {
    settingsPath = defaultAgySettingsPath(),
  } = {},
) {
  if (!existsSync(settingsPath)) return { restored: false };
  let settings = {};
  try {
    settings = JSON.parse(await readFile(settingsPath, "utf8")) || {};
  } catch {
    return { restored: false };
  }
  const existingCmd = typeof settings.statusLine?.command === "string" ? settings.statusLine.command : "";
  if (!existingCmd.includes("statusline-hook.mjs")) return { restored: false };

  const upstreamPath = join(installDir, "statusline-upstream.json");
  if (existsSync(upstreamPath)) {
    try {
      settings.statusLine = JSON.parse(await readFile(upstreamPath, "utf8"));
    } catch {
      delete settings.statusLine;
    }
  } else {
    delete settings.statusLine;
  }
  await writeFile(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, "utf8");
  return { restored: true };
}

export async function runUninstaller(installDir = join(os.homedir(), ".agy-ultra-monitor"), { fromSelf = false } = {}) {
  await restoreAgyStatuslineHook(installDir).catch(() => {});
  if (process.platform === "darwin") {
    const uid = typeof process.getuid === "function" ? process.getuid() : null;
    if (!fromSelf) await stopRecordedAgentProcess(installDir);
    await rm(join(os.homedir(), "Library", "LaunchAgents", "com.agy-ultra-monitor.agent.plist"), { force: true });
    await rm(installDir, { recursive: true, force: true });
    if (uid !== null) {
      await execFileAsync("launchctl", ["bootout", `gui/${uid}/com.agy-ultra-monitor.agent`]).catch(() => {});
    }
  } else if (process.platform === "win32") {
    await execFileAsync("schtasks", ["/Delete", "/TN", "AgyUltraMonitor", "/F"], { windowsHide: true }).catch(() => {});
    const appData = process.env.APPDATA || join(os.homedir(), "AppData", "Roaming");
    await rm(join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "AgyUltraMonitor.vbs"), { force: true });
    if (fromSelf) {
      await rm(join(installDir, "config.json"), { force: true });
      spawn("cmd.exe", ["/d", "/s", "/c", `ping -n 2 127.0.0.1 >nul & rmdir /s /q "${installDir}"`], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
      }).unref();
    } else {
      await stopRecordedAgentProcess(installDir);
      const safeMatch = installDir.replaceAll("'", "''");
      await execFileAsync("powershell", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like '*${safeMatch}*' -or $_.CommandLine -like '*.agy-ultra-monitor*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }`,
      ], { windowsHide: true }).catch(() => {});
      await rm(installDir, { recursive: true, force: true });
    }
  } else {
    // Stop service BEFORE deleting unit file so systemd can unload and terminate the process cleanly
    await execFileAsync("systemctl", ["--user", "disable", "--now", "agy-ultra-monitor.service"]).catch(() => {});
    if (!fromSelf) await stopRecordedAgentProcess(installDir);
    await rm(join(os.homedir(), ".config", "systemd", "user", "agy-ultra-monitor.service"), { force: true });
    await execFileAsync("systemctl", ["--user", "daemon-reload"]).catch(() => {});
    await rm(installDir, { recursive: true, force: true });
  }
  return { uninstalled: true, dir: installDir };
}

export async function syncRepoBeforeInstall(repoDir = __dirname, execGit = execFileAsync) {
  if (!existsSync(join(repoDir, ".git"))) return { status: "not_git" };
  try {
    const { stdout: dirty } = await execGit("git", ["-C", repoDir, "status", "--porcelain"], { timeout: 3000, windowsHide: true });
    if (dirty.trim()) return { status: "dirty" };
    await execGit("git", ["-C", repoDir, "fetch", "--quiet", "origin", "main"], { timeout: 5000, windowsHide: true });
    const { stdout: countOut } = await execGit(
      "git",
      ["-C", repoDir, "rev-list", "--count", "HEAD..origin/main"],
      { timeout: 3000, windowsHide: true },
    );
    const behind = Number(countOut.trim()) || 0;
    if (behind <= 0) return { status: "up_to_date", behind: 0 };
    await execGit("git", ["-C", repoDir, "pull", "--ff-only", "origin", "main"], { timeout: 10_000, windowsHide: true });
    return { status: "updated", behind };
  } catch {
    return { status: "skipped" };
  }
}

export async function runInstaller(opts = parseInstallArgs(), helpers = {}) {
  const major = Number(process.versions.node.split(".")[0]);
  if (major < 20) {
    throw new Error(`需要 Node.js >= 20（当前 ${process.versions.node}），请先前往 https://nodejs.org 安装后重试`);
  }
  const safeDir = assertSafeInstallDir(opts.dir);
  opts = { ...opts, dir: safeDir };
  if (opts.uninstall) {
    return await runUninstaller(opts.dir);
  }
  if (!opts.noUpdate && !opts.noAutostart && process.env.AGY_MONITOR_UPDATED !== "1" && isMainModule()) {
    const syncRes = await syncRepoBeforeInstall(__dirname);
    if (syncRes.status === "updated") {
      console.log(`[agy-monitor] 已自动拉取最新代码（更新 ${syncRes.behind} 个提交），继续安装…`);
      const child = spawnSync(
        process.execPath,
        [fileURLToPath(import.meta.url), ...process.argv.slice(2)],
        { stdio: "inherit", env: { ...process.env, AGY_MONITOR_UPDATED: "1" } },
      );
      process.exit(child.status ?? 0);
    }
  }

  const configPath = join(opts.dir, "config.json");
  const existingConfig = await readJsonFileSafe(configPath);
  const existingServer = resolveServerOrigin(existingConfig?.server || "");
  let effectiveServer = resolveServerOrigin(opts.server || "");
  let isLocalOnly = Boolean(opts.localOnly);
  const canReuseExisting = Boolean(
    !isLocalOnly
    && !opts.memberToken
    && !opts.joinToken
    && typeof existingConfig?.token === "string"
    && existingConfig.token.trim()
    && existingServer
    && (!effectiveServer || existingServer === effectiveServer),
  );
  if (canReuseExisting && !effectiveServer) {
    effectiveServer = existingServer;
  }

  let rawJoinCode = opts.joinToken;
  if (!isLocalOnly && !opts.memberToken && !rawJoinCode && !canReuseExisting) {
    if (typeof helpers.promptFn === "function") {
      rawJoinCode = normalizePairingCode(await helpers.promptFn(effectiveServer));
    } else if (stdin.isTTY) {
      rawJoinCode = await promptPairingCode();
    } else {
      throw new Error("非交互终端下缺少参数：请直接运行 node install.mjs 按提示操作，或使用 --join <配对码> / --local");
    }
    if (!rawJoinCode) {
      isLocalOnly = true;
    }
  }

  let effectiveJoinToken = "";
  if (!isLocalOnly && rawJoinCode) {
    const decoded = decodePairingCode(rawJoinCode, effectiveServer);
    effectiveServer = decoded.server;
    effectiveJoinToken = decoded.joinToken;
  }
  if (!isLocalOnly && opts.memberToken && !effectiveServer) {
    throw new Error("使用 --token 时必须通过 --server <HTTPS地址> 指定远端同步地址");
  }

  await installRuntimeFiles(opts.dir, effectiveServer, opts.forceDownload);

  const savedAccount = typeof existingConfig?.account === "string" ? existingConfig.account.trim().toLowerCase() : "";
  const detectedEmail = opts.account || savedAccount || await detectLocalAccount(join(opts.dir, "probe.mjs"), opts.dir);
  const deviceId = await ensurePersistentDeviceId(opts.dir, existingConfig);
  const cleanHost = os.hostname().replace(/\.local$/i, "").replace(/[\0\r\n]+/g, " ").trim();
  const rawDeviceName = opts.member || (canReuseExisting && typeof existingConfig?.deviceName === "string" && existingConfig.deviceName.trim()) || (canReuseExisting && typeof existingConfig?.member === "string" && existingConfig.member.trim()) || cleanHost || "本机设备";
  const deviceName = rawDeviceName.replace(/[\0\r\n]+/g, " ").trim().slice(0, 60) || "本机设备";

  let token = isLocalOnly ? "" : (opts.memberToken || (canReuseExisting ? existingConfig.token.trim() : ""));
  let remark = deviceName;
  if (!isLocalOnly && !token) {
    const enrolled = await enrollWithGroupKey(
      effectiveServer,
      effectiveJoinToken,
      {
        deviceName,
        deviceId,
        accountEmail: detectedEmail || null,
        platform: `${process.platform}/${process.arch}`,
      },
      join(opts.dir, "probe.mjs"),
    );
    token = enrolled.token;
    remark = enrolled.member?.remark || deviceName;
  }

  const repoDir = existsSync(join(__dirname, ".git"))
    ? __dirname
    : (typeof existingConfig?.repoDir === "string" && existingConfig.repoDir.trim() ? existingConfig.repoDir.trim() : "");

  await writeFile(
    configPath,
    JSON.stringify({
      server: isLocalOnly ? "" : effectiveServer,
      endpoint: isLocalOnly ? "" : `${effectiveServer}/api/family-usage/ingest`,
      token,
      member: remark,
      deviceId,
      deviceName,
      account: detectedEmail || "",
      ...(repoDir ? { repoDir } : {}),
      installedAt: existingConfig?.installedAt || new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }, null, 2),
    "utf8",
  );
  if (process.platform !== "win32") {
    await chmod(configPath, 0o600);
  }

  let service = { mode: "skipped", target: configPath };
  if (!opts.noAutostart) {
    await configureAgyStatuslineHook(opts.dir).catch(() => {});
    if (process.platform === "darwin") service = await installMacLaunchd(opts.dir);
    else if (process.platform === "win32") service = await installWindowsBackground(opts.dir);
    else service = await installLinuxBackground(opts.dir);
  }

  return { configPath, remark, account: detectedEmail, server: isLocalOnly ? "" : effectiveServer, service, upgraded: canReuseExisting, localOnly: isLocalOnly };
}

async function verifyRuntimeFiles(dir, files) {
  for (const file of files) {
    const fullPath = join(dir, file);
    const content = await readFile(fullPath, "utf8");
    if (!content.trim()) {
      throw new Error(`校验失败：${file} 内容为空`);
    }
    if (file === "version.json") {
      const parsed = JSON.parse(content);
      const ver = typeof parsed?.version === "string" ? parsed.version.trim().replace(/^v/i, "") : "";
      if (!/^\d+\.\d+\.\d+/.test(ver)) {
        throw new Error(`校验失败：version.json 版本号无效`);
      }
    } else if (file.endsWith(".html")) {
      if (!/<!doctype html>/i.test(content) || !content.includes("</html>")) {
        throw new Error(`校验失败：${file} HTML 结构不完整`);
      }
    } else if (file.endsWith(".mjs")) {
      await execFileAsync(process.execPath, ["--check", fullPath], { timeout: 5000, windowsHide: true });
    }
  }
}

async function readVersionFromDir(dir) {
  try {
    const parsed = JSON.parse(await readFile(join(dir, "version.json"), "utf8"));
    return typeof parsed?.version === "string" ? parsed.version.trim().replace(/^v/i, "") : "";
  } catch {
    return "";
  }
}

function compareSemverLocal(a, b) {
  const parse = (v) => String(v || "0.0.0").trim().replace(/^v/i, "").split(".").slice(0, 3).map((n) => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i += 1) {
    if ((pa[i] ?? 0) > (pb[i] ?? 0)) return 1;
    if ((pa[i] ?? 0) < (pb[i] ?? 0)) return -1;
  }
  return 0;
}

export async function runSelfUpgrade(
  installDir = join(os.homedir(), ".agy-ultra-monitor"),
  {
    server,
    repoDir,
    targetVersion = "",
    execGit = execFileAsync,
    fetchImpl = fetch,
    skipHook = false,
  } = {},
) {
  const configPath = join(installDir, "config.json");
  const existingConfig = await readJsonFileSafe(configPath);
  const serverOrigin = resolveServerOrigin(server || existingConfig?.server || "");

  const candidates = [
    repoDir,
    typeof existingConfig?.repoDir === "string" ? existingConfig.repoDir.trim() : "",
    join(os.homedir(), "agy-ultra-monitor"),
  ].filter(Boolean);

  await mkdir(installDir, { recursive: true, mode: 0o700 });
  const stageDir = join(installDir, `.upgrade-stage-${process.pid}-${Date.now()}`);
  await mkdir(stageDir, { recursive: true, mode: 0o700 });

  let source = "github";
  let updatedCommits = 0;
  let resolvedRepoDir = "";

  try {
    for (const candidate of candidates) {
      if (!existsSync(join(candidate, ".git"))) continue;
      const syncRes = await syncRepoBeforeInstall(candidate, execGit);
      if (syncRes.status === "updated" || syncRes.status === "up_to_date") {
        if (targetVersion) {
          const repoVer = await readVersionFromDir(candidate);
          if (!repoVer || compareSemverLocal(repoVer, targetVersion) < 0) {
            continue;
          }
        }
        let copiedAll = true;
        for (const file of RUNTIME_FILES) {
          const src = join(candidate, file);
          const staged = join(stageDir, file);
          try {
            await access(src);
            await copyFile(src, staged);
          } catch {
            copiedAll = false;
            break;
          }
        }
        if (copiedAll) {
          source = "git";
          updatedCommits = syncRes.behind ?? 0;
          resolvedRepoDir = candidate;
          break;
        }
      }
    }

    if (source !== "git") {
      // Load proxy-aware public fetch helper from probe.mjs when present (standalone install.mjs still works without it)
      let fetchPublicText = async (url, headers = {}) => {
        const res = await fetchImpl(url, {
          cache: "no-store",
          ...(headers && Object.keys(headers).length > 0 ? { headers } : {}),
          signal: AbortSignal.timeout(12_000),
        });
        const text = !res.ok
          ? ""
          : typeof res.text === "function"
            ? await res.text()
            : (typeof res.json === "function" ? JSON.stringify(await res.json()) : "");
        return { ok: res.ok, status: res.status ?? 200, text };
      };
      if (fetchImpl === fetch) {
        for (const probeCandidate of [join(installDir, "probe.mjs"), join(__dirname, "probe.mjs")]) {
          if (!existsSync(probeCandidate)) continue;
          try {
            const probe = await import(pathToFileURL(resolve(probeCandidate)).href);
            if (typeof probe.fetchTextWithProxyFallback === "function") {
              fetchPublicText = (url, headers = {}) => probe.fetchTextWithProxyFallback(url, {
                headers,
                timeoutMs: 12_000,
                fetchImpl,
              });
              break;
            }
          } catch {
            // Keep default fetch
          }
        }
      }

      // Strictly download runtime code ONLY from immutable GitHub release tags (never from third-party sync servers)
      const cleanTargetMatch = String(targetVersion || "").trim().match(SEMVER_TAG_RE);
      let resolvedTagVer = cleanTargetMatch ? cleanTargetMatch[1] : "";
      if (!resolvedTagVer) {
        const relRes = await fetchPublicText(GITHUB_LATEST_RELEASE_API, {
          Accept: "application/vnd.github+json",
          "User-Agent": "agy-ultra-monitor",
        });
        if (!relRes.ok) {
          throw new Error(`查询 GitHub 最新 Release 失败 (${relRes.status || relRes.error || "network"})`);
        }
        const relData = JSON.parse(relRes.text);
        const tagMatch = String(relData?.tag_name || "").trim().match(SEMVER_TAG_RE);
        if (!tagMatch) {
          throw new Error("GitHub 最新 Release 标签格式无效");
        }
        resolvedTagVer = tagMatch[1];
      }

      const tagRef = `v${resolvedTagVer}`;
      const tagBase = `${GITHUB_RAW_REPO}/${tagRef}`;
      const verRes = await fetchPublicText(`${tagBase}/version.json`);
      if (!verRes.ok) {
        throw new Error(`下载更新失败: ${tagBase}/version.json (${verRes.status || verRes.error || "network"})`);
      }
      const verText = verRes.text;
      let remoteVer = "";
      try {
        const parsed = JSON.parse(verText);
        remoteVer = typeof parsed?.version === "string" ? parsed.version.trim().replace(/^v/i, "") : "";
      } catch {
        remoteVer = "";
      }
      if (!remoteVer || compareSemverLocal(remoteVer, resolvedTagVer) !== 0) {
        throw new Error(`GitHub 标签 ${tagRef} 的 version.json 校验不匹配 (got ${remoteVer || "unknown"})`);
      }
      await writeFile(join(stageDir, "version.json"), verText, "utf8");

      for (const file of RUNTIME_FILES) {
        if (file === "version.json") continue;
        const url = `${tagBase}/${file}`;
        const res = await fetchPublicText(url);
        if (!res.ok) {
          throw new Error(`下载更新失败: ${url} (${res.status || res.error || "network"})`);
        }
        await writeFile(join(stageDir, file), res.text, "utf8");
      }
      source = `github:${tagRef}`;
    }

    await verifyRuntimeFiles(stageDir, RUNTIME_FILES);

    const backupDir = join(installDir, `.upgrade-backup-${process.pid}-${Date.now()}`);
    await mkdir(backupDir, { recursive: true, mode: 0o700 });
    const replaced = [];
    try {
      for (const file of RUNTIME_FILES) {
        const dest = join(installDir, file);
        if (existsSync(dest)) {
          await copyFile(dest, join(backupDir, file));
        }
        let moved = false;
        for (let attempt = 0; attempt < 3; attempt += 1) {
          try {
            await rename(join(stageDir, file), dest);
            moved = true;
            break;
          } catch (err) {
            if ((err?.code === "EPERM" || err?.code === "EBUSY") && attempt < 2) {
              await new Promise((r) => setTimeout(r, 80));
              continue;
            }
            throw err;
          }
        }
        if (moved) replaced.push(file);
      }
    } catch (swapErr) {
      // Roll back partially replaced files so runtime stays consistent
      for (const file of replaced) {
        const bak = join(backupDir, file);
        if (existsSync(bak)) {
          await copyFile(bak, join(installDir, file)).catch(() => {});
        }
      }
      throw swapErr;
    } finally {
      await rm(backupDir, { recursive: true, force: true }).catch(() => {});
    }
  } finally {
    await rm(stageDir, { recursive: true, force: true }).catch(() => {});
  }

  if (existingConfig) {
    await writeFile(
      configPath,
      JSON.stringify({
        ...existingConfig,
        ...(resolvedRepoDir ? { repoDir: resolvedRepoDir } : {}),
        updatedAt: new Date().toISOString(),
      }, null, 2),
      "utf8",
    );
    if (process.platform !== "win32") {
      await chmod(configPath, 0o600);
    }
  }

  if (!skipHook) {
    await configureAgyStatuslineHook(installDir).catch(() => {});
    // Keep existing service descriptor (PATH / /usr/sbin / ExecStart quoting) up to date across hot upgrades
    if (process.platform === "darwin") {
      const plistPath = join(os.homedir(), "Library", "LaunchAgents", "com.agy-ultra-monitor.agent.plist");
      if (existsSync(plistPath)) {
        await writeFile(
          plistPath,
          buildLaunchdPlist({
            nodePath: process.execPath,
            agentPath: join(installDir, "agent.mjs"),
            logPath: join(installDir, "agent.log"),
            pathEnv: process.env.PATH || "",
            proxyEnv: process.env,
          }),
          "utf8",
        ).catch(() => {});
      }
    } else if (process.platform !== "win32") {
      const servicePath = join(os.homedir(), ".config", "systemd", "user", "agy-ultra-monitor.service");
      if (existsSync(servicePath)) {
        await writeFile(
          servicePath,
          buildSystemdService({
            nodePath: process.execPath,
            agentPath: join(installDir, "agent.mjs"),
            pathEnv: process.env.PATH || "",
            proxyEnv: process.env,
          }),
          "utf8",
        ).catch(() => {});
        await execFileAsync("systemctl", ["--user", "daemon-reload"]).catch(() => {});
      }
    }
  }

  return { ok: true, source, updatedCommits, repoDir: resolvedRepoDir || null, server: serverOrigin };
}

export async function scheduleAgentRestart(installDir = join(os.homedir(), ".agy-ultra-monitor")) {
  const agentPath = join(installDir, "agent.mjs");
  const respawnDelayedUnix = () => {
    spawn("sh", ["-c", 'sleep 1; exec "$0" "$1"', process.execPath, agentPath], {
      detached: true,
      stdio: "ignore",
    }).unref();
    process.exit(0);
  };
  if (process.platform === "darwin") {
    const uid = typeof process.getuid === "function" ? process.getuid() : null;
    const plistPath = join(os.homedir(), "Library", "LaunchAgents", "com.agy-ultra-monitor.agent.plist");
    if (uid !== null && existsSync(plistPath)) {
      const target = `gui/${uid}/com.agy-ultra-monitor.agent`;
      // NEVER call `launchctl bootout` from inside the launchd-managed process itself:
      // bootout immediately sends SIGTERM to this process before any subsequent bootstrap can run.
      try {
        await execFileAsync("launchctl", ["kickstart", "-k", target]);
        setTimeout(() => process.exit(0), 1200).unref();
        return { mode: "launchd-kickstart" };
      } catch {
        try {
          await execFileAsync("launchctl", ["bootstrap", `gui/${uid}`, plistPath]);
          setTimeout(() => process.exit(0), 1200).unref();
          return { mode: "launchd-bootstrap" };
        } catch {
          // Fall through to detached respawn
        }
      }
    }
    respawnDelayedUnix();
  }
  if (process.platform === "win32") {
    const vbsPath = join(installDir, "start-hidden.vbs");
    await writeFile(vbsPath, buildWindowsVbs(process.execPath, agentPath), "utf8").catch(() => {});
    // Use pure Node detached delayed respawn instead of wscript.exe so Windows 11 24H2 / enterprise policies disabling VBScript never orphan the daemon
    const respawnScript = 'const { spawn } = require("node:child_process"); setTimeout(() => { spawn(process.execPath, [process.argv[1]], { detached: true, stdio: "ignore", windowsHide: true }).unref(); }, 1500);';
    spawn(process.execPath, ["-e", respawnScript, agentPath], {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    }).unref();
    process.exit(0);
  }
  try {
    await execFileAsync("systemctl", ["--user", "daemon-reload"]).catch(() => {});
    await execFileAsync("systemctl", ["--user", "restart", "agy-ultra-monitor.service"]);
    setTimeout(() => process.exit(0), 1200).unref();
    return { mode: "systemd-restart" };
  } catch {
    respawnDelayedUnix();
  }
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
  runInstaller()
    .then((res) => {
      if (res.uninstalled) {
        console.log(`[agy-monitor] 已停用开机自启并清理本地配置 (${res.dir})`);
        return;
      }
      if (res.localOnly) {
        console.log(`[agy-monitor] 已启用纯本机独立模式 (${res.remark})，不向任何远端服务器发送数据`);
      } else if (res.upgraded) {
        console.log(`[agy-monitor] 已检测到本机配对，完成原地升级 (${res.remark}) -> ${res.server}（无需重输配对码）`);
      } else {
        console.log(`[agy-monitor] 配对成功 (${res.remark}) -> ${res.server}`);
      }
      if (!res.localOnly && !res.account) {
        console.log(`[agy-monitor] 提示：暂未自动识别到登录邮箱（如仅使用 Antigravity 2.0 桌面版，建议安装并登录官方 agy CLI 以同步 5h/每周配额与邮箱，或运行 node install.mjs --account <邮箱> 手动绑定）`);
      }
      console.log(`[agy-monitor] 已设置为开机后台自动运行 (${res.service.mode})，本机状态页: http://127.0.0.1:4318`);
    })
    .catch((err) => {
      console.error(`[agy-monitor] 安装失败: ${err.message}`);
      process.exit(1);
    });
}
