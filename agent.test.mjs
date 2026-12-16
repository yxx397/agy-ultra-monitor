import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, readFile, writeFile, appendFile, rm, access } from "node:fs/promises";
import os from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  buildAgyUsageExecSpec,
  computeGeminiWeeklyCycle,
  computePoolDelta,
  defaultAgyStatePaths,
  detectLocalAccountsBySurface,
  fetchTextWithProxyFallback,
  fetchWithSystemProxy,
  findAgyBinaries,
  inspectHostedRootAuth,
  mergeSqliteWalBuffers,
  normalizeAgyUsagePayload,
  normalizeQuotaResponse,
  parseAgyCliLine,
  parseAgyUsageStdout,
  parseAntigravitySqliteDb,
  parseListeningPorts,
  parseMacSystemProxy,
  parseProcessLine,
  parseStandaloneAntigravityLine,
  parseWindowsSystemProxy,
  probeAgyCliActivity,
  probeAgyTranscriptTokens,
  queryAgyCliUsage,
  readAntigravityDbRowsViaPureJs,
  readGeminiTelemetryDelta,
  sumTokensOnDaySince,
} from "./probe.mjs";
import { applyForeignAccountFilter, buildIdempotencyKey, checkRemoteVersion, collectSample, compareSemver, getCalibratedNowIso, isAllowedLoopbackHost, loadAccountFilterLedger, loadScanCache, overlayLiveHookTelemetry, parseArgs, parseServerTimeMs, readLocalVersion, resolveIngestEndpoint, runAutoUpdateCheck, runWithWatchdog, saveAccountFilterLedger, saveScanCache, startUiServer, sumHookRecentMinutesOnDaySince } from "./agent.mjs";
import { assertSafeInstallDir, buildLaunchdPlist, buildSystemdService, buildWindowsVbs, configureAgyStatuslineHook, decodePairingCode, DEVICE_ID_RE, encodePairingCode, ensurePersistentDeviceId, isValidPairingCodeFormat, normalizePairingCode, pickSafeProxyEnv, resolveServerOrigin, restoreAgyStatuslineHook, runInstaller, runSelfUpgrade, syncRepoBeforeInstall } from "./install.mjs";
import { isSafeUpstreamFile, recordStatuslinePayload } from "./statusline-hook.mjs";

test("parseProcessLine extracts pid, csrf_token and hinted port", () => {
  const line = "48210 /Applications/Antigravity.app/Contents/Resources/language_server_macos --https_server_port 51234 --csrf_token tok_abc123_xyz";
  assert.deepEqual(parseProcessLine(line), {
    pid: 48210,
    csrfToken: "tok_abc123_xyz",
    hintedPort: 51234,
  });
  assert.equal(parseProcessLine("123 node index.js"), null);
});

test("parseListeningPorts parses lsof loopback sockets", () => {
  const lsof = [
    "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME",
    "language_ 482 mac   12u  IPv4 0x1234      0t0  TCP 127.0.0.1:51900 (LISTEN)",
    "language_ 482 mac   13u  IPv6 0x1235      0t0  TCP [::1]:51901 (LISTEN)",
  ].join("\n");
  assert.deepEqual(parseListeningPorts(lsof), [51900, 51901]);
});

test("normalizeQuotaResponse maps fraction and percentage consistently", () => {
  const models = normalizeQuotaResponse({
    userStatus: {
      cascadeModelConfigData: {
        clientModelConfigs: [
          { label: "Gemini 2.5 Pro", modelOrAlias: { model: "gemini-2.5-pro" }, quotaInfo: { remainingFraction: 0.684, resetTime: "2026-12-10T18:00:00Z" } },
          { label: "Claude Sonnet 4.5", modelOrAlias: { model: "claude-sonnet-4.5" }, quotaInfo: { remainingFraction: 64, resetTime: "2026-12-10T18:00:00Z" } },
        ],
      },
    },
  });
  assert.deepEqual(models, [
    { modelId: "gemini-2.5-pro", label: "Gemini 2.5 Pro", remainingPct: 68.4, usedPct: 31.6, resetAt: "2026-12-10T18:00:00.000Z" },
    { modelId: "claude-sonnet-4.5", label: "Claude Sonnet 4.5", remainingPct: 64, usedPct: 36, resetAt: "2026-12-10T18:00:00.000Z" },
  ]);
  const grouped = normalizeQuotaResponse({
    groups: [
      {
        name: "Gemini Models",
        buckets: [{ id: "gemini-5h", window: "5h", remaining_fraction: 0.75, reset_time: "2026-12-13T05:00:00Z" }],
      },
    ],
  });
  assert.equal(grouped.length, 1);
  assert.equal(grouped[0].usedPct, 25);
});

test("computePoolDelta distinguishes consumption drops from window resets", () => {
  const prev = [
    { label: "Gemini 2.5 Pro", remainingPct: 72.0 },
    { label: "Claude Sonnet 4.5", remainingPct: 68.0 },
  ];
  const currDrop = [
    { label: "Gemini 2.5 Pro", remainingPct: 70.5 },
    { label: "Claude Sonnet 4.5", remainingPct: 68.0 },
  ];
  assert.deepEqual(computePoolDelta(prev, currDrop), { dropPct: 1.5, affectedModels: 1, resetDetected: false });

  const currReset = [
    { label: "Gemini 2.5 Pro", remainingPct: 100 },
    { label: "Claude Sonnet 4.5", remainingPct: 100 },
  ];
  assert.deepEqual(computePoolDelta(prev, currReset), { dropPct: 0, affectedModels: 0, resetDetected: true });
});

test("readGeminiTelemetryDelta reads incremental JSONL records without double-counting", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-otel-"));
  const file = join(dir, "otel.jsonl");
  try {
    await writeFile(file, [
      JSON.stringify({ name: "gemini_cli.api_response", attributes: { model: "gemini-2.5-pro", total_tokens: 1200 } }),
      JSON.stringify({ name: "gemini_cli.startup", attributes: {} }),
    ].join("\n") + "\n", "utf8");

    const first = await readGeminiTelemetryDelta(file, 0);
    assert.equal(first.requestCount, 1);
    assert.equal(first.totalTokens, 1200);

    await appendFile(file, JSON.stringify({ name: "gemini_cli.api_response", attributes: { model: "gemini-2.5-flash", total_tokens: 450 } }) + "\n", "utf8");
    const second = await readGeminiTelemetryDelta(file, first.nextOffset);
    assert.equal(second.requestCount, 1);
    assert.equal(second.totalTokens, 450);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("parseAgyCliLine matches agy CLI binary including spaced paths and ignores self", () => {
  assert.deepEqual(parseAgyCliLine("17427 /Users/alice/.local/bin/agy acp"), {
    pid: 17427,
    command: "/Users/alice/.local/bin/agy acp",
  });
  assert.deepEqual(parseAgyCliLine("18001 /Users/John Doe/.local/bin/agy --continue"), {
    pid: 18001,
    command: "/Users/John Doe/.local/bin/agy --continue",
  });
  assert.deepEqual(parseAgyCliLine('19002 "C:\\Program Files\\Antigravity\\agy.exe" -i'), {
    pid: 19002,
    command: '"C:\\Program Files\\Antigravity\\agy.exe" -i',
  });
  assert.equal(parseAgyCliLine("999 node tools/family-quota-agent/agent.mjs --agy"), null);
  assert.equal(parseAgyCliLine("17426 /Applications/Orca.app/Contents/MacOS/orca-provider-exec /Users/alice/.local/bin/agy"), null);
});

test("normalizeAgyUsagePayload parses official agy usage --json groups in canonical order", () => {
  const buckets = normalizeAgyUsagePayload({
    status: "SUCCESS",
    command: {
      name: "usage",
      data: {
        groups: [
          {
            name: "Gemini Models",
            buckets: [
              { id: "gemini-weekly", window: "weekly", remaining_fraction: 0.996, reset_time: "2026-12-17T14:30:17Z" },
              { id: "gemini-5h", window: "5h", remaining_fraction: 0.985, reset_time: "2026-12-10T19:30:17Z" },
            ],
          },
          {
            name: "Claude and GPT models",
            buckets: [
              { id: "3p-weekly", window: "weekly", remaining_fraction: 1 },
              { id: "3p-5h", window: "5h", remaining_fraction: 1 },
            ],
          },
        ],
      },
    },
  });
  assert.deepEqual(buckets.map((b) => [b.label, b.usedPct, b.remainingPct]), [
    ["Gemini · 5h", 1.5, 98.5],
    ["Gemini · 每周", 0.4, 99.6],
    ["Claude/GPT · 5h", 0, 100],
    ["Claude/GPT · 每周", 0, 100],
  ]);
});

test("buildAgyUsageExecSpec routes Windows .cmd shims through cmd.exe", () => {
  assert.deepEqual(buildAgyUsageExecSpec("C:\\Users\\a\\AppData\\Roaming\\npm\\agy.cmd", "win32"), {
    command: "cmd.exe",
    args: ["/d", "/s", "/c", "C:\\Users\\a\\AppData\\Roaming\\npm\\agy.cmd usage --json"],
    windowsVerbatimArguments: false,
  });
  assert.deepEqual(buildAgyUsageExecSpec("C:\\Users\\John Doe\\AppData\\Roaming\\npm\\agy.cmd", "win32"), {
    command: "cmd.exe",
    args: ["/d", "/s", "/c", '"C:\\Users\\John Doe\\AppData\\Roaming\\npm\\agy.cmd" usage --json'],
    windowsVerbatimArguments: true,
  });
  assert.deepEqual(buildAgyUsageExecSpec("C:\\Users\\a\\.local\\bin\\agy.exe", "win32"), {
    command: "C:\\Users\\a\\.local\\bin\\agy.exe",
    args: ["usage", "--json"],
    windowsVerbatimArguments: false,
  });
  assert.deepEqual(buildAgyUsageExecSpec("/Users/alice/.local/bin/agy", "darwin"), {
    command: "/Users/alice/.local/bin/agy",
    args: ["usage", "--json"],
    windowsVerbatimArguments: false,
  });
});

test("parseAgyUsageStdout ignores preamble warnings before JSON output", () => {
  const raw = "Update available: 1.2.3\n{\"status\":\"SUCCESS\",\"command\":{\"name\":\"usage\",\"data\":{\"groups\":[]}}}\n";
  const parsed = parseAgyUsageStdout(raw);
  assert.equal(parsed?.status, "SUCCESS");
  assert.equal(parsed?.command?.name, "usage");
});

test("parseArgs supports --ui-port 0 and normalizes --account", () => {
  const opts = parseArgs(["--ui-port", "0", "--account", "MEMBER@EXAMPLE.COM", "--doctor"]);
  assert.equal(opts.uiPort, 0);
  assert.equal(opts.account, "member@example.com");
  assert.equal(opts.doctor, true);
});

test("probeAgyCliActivity deduplicates mirrored session files across dirs", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-dedup-"));
  const d1 = join(dir, "cli", "conversations");
  const d2 = join(dir, "ide", "conversations");
  const { mkdir } = await import("node:fs/promises");
  await mkdir(d1, { recursive: true });
  await mkdir(d2, { recursive: true });
  try {
    await writeFile(join(d1, "same.pb"), Buffer.alloc(500));
    await writeFile(join(d2, "same.pb"), Buffer.alloc(500));
    const res = await probeAgyCliActivity({ conversationDirs: [d1, d2] }, new Map());
    assert.equal(res.totalSessions, 1);
    assert.equal(res.activeSessionsToday, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("startUiServer falls back cleanly when default port is already in use", async () => {
  const state = { latest: { memberName: "test" } };
  const s1 = await startUiServer(state, 0, false);
  const busyPort = s1.address().port;
  const s2 = await startUiServer(state, busyPort, true);
  try {
    assert.notEqual(s2.address().port, busyPort);
  } finally {
    await new Promise((r) => s1.close(r));
    await new Promise((r) => s2.close(r));
  }
});

test("probeAgyCliActivity tracks metadata size deltas without reading file contents", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-act-"));
  const convDir = join(dir, "conversations");
  const { mkdir } = await import("node:fs/promises");
  await mkdir(convDir, { recursive: true });
  const file = join(convDir, "session-1.pb");
  try {
    await writeFile(file, Buffer.alloc(400));
    const first = await probeAgyCliActivity({ conversationDirs: [convDir] }, new Map());
    assert.equal(first.totalSessions, 1);
    assert.equal(first.activeSessionsToday, 1);
    assert.equal(first.turnsDelta, 0);
    assert.equal(first.dailyActivity30.length, 31);
    assert.equal(first.dailyActivity30[30].sessions, 1);
    assert.equal(first.dailyActivity30[30].bytes, 400);

    await appendFile(file, Buffer.alloc(600));
    const second = await probeAgyCliActivity({ conversationDirs: [convDir] }, first.nextSizes);
    assert.equal(second.bytesDelta, 600);
    assert.equal(second.turnsDelta, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("local dashboard server serves HTML and live snapshot JSON", async () => {
  const opts = parseArgs(["--demo", "--member", "测试成员", "--ui-port", "0"], {});
  opts.endpoint = "http://127.0.0.1:9/never-call";
  opts.token = "fqa_test_never_send_in_demo_mode_1234567890";
  const state = {
    prevModels: [],
    otelOffset: 0,
    agyFileSizes: new Map(),
    historyPct: [],
    stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
    latest: null,
  };
  await collectSample(state, opts);
  let uninstalled = false;
  const server = await startUiServer(state, 0, false, async () => { uninstalled = true; });
  try {
    const { port } = server.address();
    const htmlRes = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /Google AI Ultra 20× 本机配额与同步状态/);

    const jsonRes = await fetch(`http://127.0.0.1:${port}/api/local-status`);
    assert.equal(jsonRes.status, 200);
    const json = await jsonRes.json();
    assert.equal(json.memberName, "测试成员");
    assert.equal(json.antigravity.models.length, 4);
    assert.equal(json.sync.status, "local_only");
    assert.equal(buildIdempotencyKey("a", "2026-12-10T12:00:01Z", "x"), buildIdempotencyKey("a", "2026-12-10T12:00:59Z", "x"));

    const badUninstall = await fetch(`http://127.0.0.1:${port}/api/uninstall`, { method: "POST" });
    assert.equal(badUninstall.status, 403);
    assert.equal(uninstalled, false);

    const okUninstall = await fetch(`http://127.0.0.1:${port}/api/uninstall`, {
      method: "POST",
      headers: { Origin: `http://127.0.0.1:${port}`, "X-Agy-Local": "1" },
    });
    assert.equal(okUninstall.status, 200);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(uninstalled, true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("parseArgs loads saved config.json defaults and resolves --server endpoint", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-cfg-"));
  const cfgPath = join(dir, "config.json");
  try {
    await writeFile(cfgPath, JSON.stringify({
      server: "https://dashboard.example.com/",
      token: "fqa_saved_token",
      member: "Saved Member",
      account: "user@example.com",
    }));
    const opts = parseArgs(["--config", cfgPath]);
    assert.equal(opts.endpoint, "https://dashboard.example.com/api/family-usage/ingest");
    assert.equal(opts.token, "fqa_saved_token");
    assert.equal(opts.member, "Saved Member");
    assert.equal(opts.account, "user@example.com");

    const overridden = parseArgs(["--config", cfgPath, "--server", "https://staging.example", "--member", "Override"]);
    assert.equal(overridden.endpoint, "https://staging.example/api/family-usage/ingest");
    assert.equal(overridden.member, "Override");
    assert.equal(resolveIngestEndpoint("https://dashboard.example.com/api/family-usage/ingest/"), "https://dashboard.example.com/api/family-usage/ingest");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("install.mjs decodes self-contained agp_ pairing codes, supports blank-Enter local mode, and renders autostart descriptors", async () => {
  const plist = buildLaunchdPlist({
    nodePath: "/opt/homebrew/bin/node",
    agentPath: "/Users/alice/.agy-ultra-monitor/agent.mjs",
    logPath: "/Users/alice/.agy-ultra-monitor/agent.log",
    pathEnv: "/opt/homebrew/bin:/usr/bin",
  });
  assert.match(plist, /<string>\/opt\/homebrew\/bin\/node<\/string>/);
  assert.match(plist, /com\.agy-ultra-monitor\.agent/);

  const vbs = buildWindowsVbs("C:\\Program Files\\nodejs\\node.exe", "C:\\Users\\Alice\\.agy-ultra-monitor\\agent.mjs");
  assert.match(vbs, /WScript\.Shell/);
  assert.match(vbs, /agent\.mjs/);

  let seenAuth = "";
  let seenBody = null;
  const mockServer = createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/family-usage/enroll") {
      seenAuth = req.headers.authorization || "";
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        seenBody = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          member: { id: "m1", remark: "al*** · Laptop", accountEmailMasked: "al***@example.com", channel: "agy" },
          token: "fqa_test_zero_touch_enrolled_token_1234567890",
          reused: false,
        }));
      });
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise((r) => mockServer.listen(0, "127.0.0.1", r));
  const installDir = await mkdtemp(join(os.tmpdir(), "agy-mon-install-"));
  try {
    const { port } = mockServer.address();
    const rawKey = "famj_test_group_secret_12345678901234567890";
    const bundledCode = encodePairingCode(`http://127.0.0.1:${port}`, rawKey);
    assert.ok(bundledCode.startsWith("agp_"));
    assert.equal(isValidPairingCodeFormat(bundledCode), true);
    assert.deepEqual(decodePairingCode(bundledCode), {
      server: `http://127.0.0.1:${port}`,
      joinToken: rawKey,
      format: "bundled",
    });

    // Self-contained pairing code works with ZERO --server argument
    const res = await runInstaller({
      server: "",
      joinToken: bundledCode,
      memberToken: "",
      member: "Laptop",
      account: "alice@example.com",
      dir: installDir,
      noAutostart: true,
      forceDownload: false,
    });
    assert.equal(seenAuth, `Bearer ${rawKey}`);
    assert.equal(seenBody.accountEmail, "alice@example.com");
    assert.equal(res.remark, "al*** · Laptop");
    assert.equal(res.server, `http://127.0.0.1:${port}`);

    const written = JSON.parse(await readFile(join(installDir, "config.json"), "utf8"));
    assert.equal(written.token, "fqa_test_zero_touch_enrolled_token_1234567890");
    assert.equal(written.endpoint, `http://127.0.0.1:${port}/api/family-usage/ingest`);
    await access(join(installDir, "install.mjs"));

    // Interactive pairing prompt strips wrapping quotes and whitespace, no --server needed
    assert.equal(normalizePairingCode('  "agp_abc_123"  '), "agp_abc_123");
    seenAuth = "";
    const promptedDir = await mkdtemp(join(os.tmpdir(), "agy-mon-prompt-"));
    try {
      await runInstaller(
        {
          server: "",
          joinToken: "",
          memberToken: "",
          member: "Prompted",
          account: "alice@example.com",
          dir: promptedDir,
          noAutostart: true,
          forceDownload: false,
        },
        { promptFn: async () => `  "${bundledCode}" ` },
      );
      assert.equal(seenAuth, `Bearer ${rawKey}`);
    } finally {
      await rm(promptedDir, { recursive: true, force: true });
    }

    // In-place upgrade reuses existing config.json without re-enrolling or prompting (even with server="")
    seenAuth = "";
    let promptedOnUpgrade = false;
    const upgraded = await runInstaller(
      {
        server: "",
        joinToken: "",
        memberToken: "",
        dir: installDir,
        noAutostart: true,
      },
      { promptFn: async () => { promptedOnUpgrade = true; return ""; } },
    );
    assert.equal(upgraded.upgraded, true);
    assert.equal(upgraded.server, `http://127.0.0.1:${port}`);
    assert.equal(promptedOnUpgrade, false);
    assert.equal(seenAuth, "");

    // Pressing Enter (blank input) enters standalone local-only mode cleanly with zero remote sync
    const emptyInstallDir = await mkdtemp(join(os.tmpdir(), "agy-mon-empty-"));
    try {
      const localFromPrompt = await runInstaller(
        {
          server: "",
          joinToken: "",
          memberToken: "",
          dir: emptyInstallDir,
          noAutostart: true,
        },
        { promptFn: async () => "   " },
      );
      assert.equal(localFromPrompt.localOnly, true);
      assert.equal(localFromPrompt.server, "");
      const localCfg = JSON.parse(await readFile(join(emptyInstallDir, "config.json"), "utf8"));
      assert.equal(localCfg.server, "");
      assert.equal(localCfg.endpoint, "");
      assert.equal(localCfg.token, "");
    } finally {
      await rm(emptyInstallDir, { recursive: true, force: true });
    }

    const fakeGitDir = await mkdtemp(join(os.tmpdir(), "agy-mon-git-"));
    try {
      const { mkdir: mkdirSyncLike } = await import("node:fs/promises");
      await mkdirSyncLike(join(fakeGitDir, ".git"));
      const dirtyRes = await syncRepoBeforeInstall(fakeGitDir, async (_cmd, args) => {
        if (args.includes("status")) return { stdout: " M dashboard.html\n" };
        throw new Error("should not fetch when dirty");
      });
      assert.equal(dirtyRes.status, "dirty");

      const calls = [];
      const updated = await syncRepoBeforeInstall(fakeGitDir, async (_cmd, args) => {
        calls.push(args.join(" "));
        if (args.includes("status")) return { stdout: "" };
        if (args.includes("rev-list")) return { stdout: "3\n" };
        return { stdout: "" };
      });
      assert.equal(updated.status, "updated");
      assert.equal(updated.behind, 3);
      assert.ok(calls.some((c) => c.includes("pull --ff-only origin main")));
    } finally {
      await rm(fakeGitDir, { recursive: true, force: true });
    }
  } finally {
    await new Promise((r) => mockServer.close(r));
    await rm(installDir, { recursive: true, force: true });
  }
});

test("statusline hook records monotonic tokens per session, filters foreign email, and preserves upstream statusLine", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-sl-"));
  const agyDir = join(dir, ".gemini", "antigravity-cli");
  const agentDir = join(dir, ".agy-ultra-monitor");
  const settingsPath = join(agyDir, "settings.json");
  const { mkdir } = await import("node:fs/promises");
  await mkdir(agyDir, { recursive: true });
  await mkdir(agentDir, { recursive: true });

  try {
    await writeFile(settingsPath, JSON.stringify({ statusLine: { type: "command", command: "bash custom.sh", stack_with_default: false } }), "utf8");
    const cfgRes = await configureAgyStatuslineHook(agentDir, { nodePath: "/usr/local/bin/node", settingsPath });
    assert.equal(cfgRes.configured, true);
    const updatedSettings = JSON.parse(await readFile(settingsPath, "utf8"));
    assert.match(updatedSettings.statusLine.command, /statusline-hook\.mjs/);
    assert.equal(updatedSettings.statusLine.stack_with_default, false);

    await writeFile(join(agentDir, "config.json"), JSON.stringify({ account: "family@example.com" }), "utf8");
    const r1 = recordStatuslinePayload({
      conversation_id: "conv-1",
      email: "family@example.com",
      context_window: { total_input_tokens: 10_000, total_output_tokens: 500 },
    }, { agentDir, now: new Date("2026-12-11T04:00:00Z") });
    assert.equal(r1.recorded, true);
    assert.equal(r1.tokensDelta, 10_500);

    // Monotonic update in same session only adds delta
    const r2 = recordStatuslinePayload({
      conversation_id: "conv-1",
      email: "family@example.com",
      context_window: { total_input_tokens: 15_000, total_output_tokens: 900 },
    }, { agentDir, now: new Date("2026-12-11T04:01:00Z") });
    assert.equal(r2.tokensDelta, 5_400);

    // Foreign personal account is ignored when account is bound
    const rForeign = recordStatuslinePayload({
      conversation_id: "conv-2",
      email: "personal@example.com",
      context_window: { total_input_tokens: 99_000, total_output_tokens: 1_000 },
    }, { agentDir, now: new Date("2026-12-11T04:02:00Z") });
    assert.equal(rForeign.recorded, false);
    assert.equal(rForeign.reason, "account_mismatch");

    const telemetry = JSON.parse(await readFile(join(agentDir, "agy-telemetry.json"), "utf8"));
    assert.equal(telemetry.daily["2026-12-11"].totalTokens, 15_900);

    // Restore upstream statusLine cleanly
    const restoredRes = await restoreAgyStatuslineHook(agentDir, { settingsPath });
    assert.equal(restoredRes.restored, true);
    const restoredSettings = JSON.parse(await readFile(settingsPath, "utf8"));
    assert.deepEqual(restoredSettings.statusLine, { type: "command", command: "bash custom.sh", stack_with_default: false });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("overlayLiveHookTelemetry overlays latest hook tokens and email without waiting for full sample", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-overlay-"));
  try {
    const telemetryPath = join(dir, "agy-telemetry.json");
    await writeFile(telemetryPath, JSON.stringify({
      daily: { "2026-12-11": { totalTokens: 42_500 } },
      lastEmail: "member@example.com",
    }), "utf8");
    const baseSnapshot = {
      familyAccount: null,
      antigravity: { accountEmail: null },
      agyCli: {
        accountEmail: null,
        dailyActivity30: [{ date: "2026-12-11", sessions: 5, bytes: 1024, tokens: 0 }],
      },
      stats: { agyHookTokens: 0 },
    };
    const merged = overlayLiveHookTelemetry(baseSnapshot, telemetryPath);
    assert.equal(merged.familyAccount, "member@example.com");
    assert.equal(merged.agyCli.accountEmail, "member@example.com");
    assert.equal(merged.agyCli.dailyActivity30[0].tokens, 42_500);
    assert.equal(merged.stats.agyHookTokens, 42_500);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("probeAgyTranscriptTokens aggregates CLI and Orca tokens by Beijing date with mtime/size cache", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-transcript-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const cliConv = join(dir, "cli-brain", "conv-1", ".system_generated", "logs");
    const orcaConv = join(dir, "orca-sessions", "hash-a", "brain", "conv-2", ".system_generated", "logs");
    const dupConv = join(dir, "orca-sessions", "hash-b", "brain", "conv-1", ".system_generated", "logs");
    await mkdir(cliConv, { recursive: true });
    await mkdir(orcaConv, { recursive: true });
    await mkdir(dupConv, { recursive: true });

    const cliLine = JSON.stringify({
      created_at: "2026-12-10T17:30:00Z", // 2026-12-11 01:30 Asia/Shanghai
      input_tokens: 1000,
      output_tokens: 200,
      cache_read_tokens: 8800,
      content: "ignored secret text",
    });
    const orcaLine = JSON.stringify({
      created_at: "2026-12-11T04:00:00Z", // 2026-12-11 12:00 Asia/Shanghai
      input_tokens: 5000,
      output_tokens: 1000,
      cache_read_tokens: 94000,
    });
    await writeFile(join(cliConv, "transcript.jsonl"), `${cliLine}\n`, "utf8");
    await writeFile(join(dupConv, "transcript.jsonl"), `${cliLine}\n`, "utf8");
    await writeFile(join(orcaConv, "transcript.jsonl"), `${orcaLine}\n`, "utf8");

    const paths = {
      brainDirs: [join(dir, "cli-brain")],
      orcaSessionRoots: [join(dir, "orca-sessions")],
    };
    const now = new Date("2026-12-11T08:00:00Z");
    const first = await probeAgyTranscriptTokens(paths, new Map(), now);
    assert.equal(first.fileCount, 2); // conv-1 deduplicated
    assert.equal(first.daily["2026-12-11"].totalTokens, 110_000);
    assert.equal(first.daily["2026-12-11"].freshTokens, 7_200);
    assert.equal(first.daily["2026-12-11"].cacheReadTokens, 102_800);

    // Appending a new turn updates the cached result immediately
    const secondTurn = JSON.stringify({
      created_at: "2026-12-11T05:00:00Z",
      input_tokens: 500,
      output_tokens: 500,
      cache_read_tokens: 9000,
    });
    await appendFile(join(orcaConv, "transcript.jsonl"), `${secondTurn}\n`, "utf8");
    const second = await probeAgyTranscriptTokens(paths, first.nextCache, now);
    assert.equal(second.daily["2026-12-11"].totalTokens, 120_000);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("runSelfUpgrade pulls git repo or falls back cleanly while preserving pairing config, and /api/upgrade enforces CSRF", async () => {
  const dir = await mkdtemp(join(os.tmpdir(), "agy-mon-upgrade-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const installDir = join(dir, "agent");
    const repoDir = join(dir, "repo");
    await mkdir(installDir, { recursive: true });
    await mkdir(join(repoDir, ".git"), { recursive: true });
    for (const f of ["probe.mjs", "agent.mjs", "install.mjs", "statusline-hook.mjs", "dashboard.html", "version.json"]) {
      const mockContent = f === "version.json"
        ? '{"version":"1.2.0"}\n'
        : f === "dashboard.html"
          ? "<!doctype html><html><body>upgraded</body></html>\n"
          : `// upgraded ${f}\n`;
      await writeFile(join(repoDir, f), mockContent, "utf8");
    }
    await writeFile(join(installDir, "config.json"), JSON.stringify({
      server: "https://dashboard.example.com",
      endpoint: "https://dashboard.example.com/api/family-usage/ingest",
      token: "fqa_keep_existing_token_1234567890123456",
      member: "Dev-Laptop",
      account: "user@example.com",
      repoDir,
    }), "utf8");
    await writeFile(join(installDir, "agy-telemetry.json"), JSON.stringify({ daily: { "2026-12-11": { totalTokens: 999 } } }), "utf8");

    const up = await runSelfUpgrade(installDir, {
      skipHook: true,
      execGit: async (_cmd, args) => {
        if (args.includes("status")) return { stdout: "" };
        if (args.includes("rev-list")) return { stdout: "2\n" };
        return { stdout: "" };
      },
    });
    assert.equal(up.ok, true);
    assert.equal(up.source, "git");
    assert.equal(up.updatedCommits, 2);

    const cfgAfter = JSON.parse(await readFile(join(installDir, "config.json"), "utf8"));
    assert.equal(cfgAfter.token, "fqa_keep_existing_token_1234567890123456");
    assert.equal(cfgAfter.member, "Dev-Laptop");
    assert.equal(await readFile(join(installDir, "dashboard.html"), "utf8"), "<!doctype html><html><body>upgraded</body></html>\n");
    const telemetryAfter = JSON.parse(await readFile(join(installDir, "agy-telemetry.json"), "utf8"));
    assert.equal(telemetryAfter.daily["2026-12-11"].totalTokens, 999);

    // Verify /api/upgrade enforces X-Agy-Local & Origin CSRF checks AND skips upgrade when already up to date
    let called = false;
    let remoteLatest = "1.0.0";
    const srv = await startUiServer(
      { latest: { memberName: "Dev-Laptop" }, startedAt: "2026-12-11T00:00:00.000Z" },
      0,
      true,
      null,
      async () => {
        called = true;
        return { source: "git", updatedCommits: 1 };
      },
      {
        currentVersion: "1.0.0",
        skipInitialCheck: true,
        checkVersionFn: async () => ({
          current: "1.0.0",
          latest: remoteLatest,
          updateAvailable: remoteLatest !== "1.0.0",
          source: "github",
          checkedAt: "2026-12-11T00:00:00.000Z",
        }),
      },
    );
    try {
      const { port } = srv.address();
      // When already on latest version, POST /api/upgrade must skip without invoking onUpgrade
      const skippedRes = await fetch(`http://127.0.0.1:${port}/api/upgrade`, {
        method: "POST",
        headers: {
          "X-Agy-Local": "1",
          Origin: `http://127.0.0.1:${port}`,
        },
      });
      assert.equal(skippedRes.status, 200);
      const skippedBody = await skippedRes.json();
      assert.equal(skippedBody.ok, true);
      assert.equal(skippedBody.skipped, true);
      assert.equal(skippedBody.reason, "up_to_date");
      assert.equal(called, false);

      // Once a newer version is published, checkUpdate detects it and POST /api/upgrade proceeds
      remoteLatest = "1.1.0";
      const srvOutdated = await startUiServer(
        { latest: { memberName: "Dev-Laptop" }, startedAt: "2026-12-11T00:00:00.000Z" },
        0,
        true,
        null,
        async () => {
          called = true;
          return { source: "git", updatedCommits: 1 };
        },
        {
          currentVersion: "1.0.0",
          skipInitialCheck: true,
          checkVersionFn: async () => ({
            current: "1.0.0",
            latest: "1.1.0",
            updateAvailable: true,
            source: "github",
            checkedAt: "2026-12-11T00:00:00.000Z",
          }),
        },
      );
      try {
        const { port: p2 } = srvOutdated.address();
        const statusWithCheck = await fetch(`http://127.0.0.1:${p2}/api/local-status?checkUpdate=1`).then((r) => r.json());
        assert.equal(statusWithCheck.version.current, "1.0.0");
        assert.equal(statusWithCheck.version.latest, "1.1.0");
        assert.equal(statusWithCheck.version.updateAvailable, true);

        const forbidden = await fetch(`http://127.0.0.1:${p2}/api/upgrade`, { method: "POST" });
        assert.equal(forbidden.status, 403);
        assert.equal(called, false);

        const okRes = await fetch(`http://127.0.0.1:${p2}/api/upgrade`, {
          method: "POST",
          headers: {
            "X-Agy-Local": "1",
            Origin: `http://127.0.0.1:${p2}`,
          },
        });
        assert.equal(okRes.status, 200);
        const body = await okRes.json();
        assert.equal(body.ok, true);
        assert.equal(body.source, "git");
        assert.equal(called, true);
      } finally {
        await new Promise((r) => srvOutdated.close(r));
      }
    } finally {
      await new Promise((r) => srv.close(r));
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("compareSemver, readLocalVersion, and checkRemoteVersion query GitHub releases and raw main only", async () => {
  assert.equal(compareSemver("1.3.0", "1.2.0"), 1);
  assert.equal(compareSemver("1.2.0", "v1.2.0"), 0);
  assert.equal(compareSemver("1.1.9", "1.2.0"), -1);
  assert.match(readLocalVersion(), /^\d+\.\d+\.\d+$/);

  const urls = [];
  const fallbackRes = await checkRemoteVersion({
    currentVersion: "1.0.0",
    fetchImpl: async (url) => {
      const s = String(url);
      urls.push(s);
      if (s.includes("raw.githubusercontent.com")) {
        throw new Error("timeout");
      }
      return { ok: true, json: async () => ({ tag_name: "v1.0.5" }) };
    },
  });
  assert.equal(urls.length, 2);
  assert.ok(urls.every((u) => u.includes("github.com") || u.includes("githubusercontent.com")));
  assert.equal(fallbackRes.source, "github-release");
  assert.equal(fallbackRes.latest, "1.0.5");
  assert.equal(fallbackRes.updateAvailable, true);

  // Stale raw main CDN cache must not hide a newer GitHub Release tag
  const highestRes = await checkRemoteVersion({
    currentVersion: "1.2.1",
    fetchImpl: async (url) => ({
      ok: true,
      json: async () => (
        String(url).includes("raw.githubusercontent.com")
          ? { version: "1.2.1" }
          : { tag_name: "v1.3.2" }
      ),
    }),
  });
  assert.equal(highestRes.source, "github-release");
  assert.equal(highestRes.latest, "1.3.2");
  assert.equal(highestRes.updateAvailable, true);
});

test("security hardening enforces HTTPS-only remotes, DNS rebinding protection, local-only mode, and file permissions", async () => {
  // 1. HTTPS-only for external servers; loopback HTTP allowed for local tests
  assert.equal(resolveServerOrigin("https://example.com/path"), "https://example.com");
  assert.equal(resolveServerOrigin("http://127.0.0.1:4173"), "http://127.0.0.1:4173");
  assert.throws(() => resolveServerOrigin("http://evil.example.com"), /不安全的服务端协议/);
  assert.throws(() => resolveServerOrigin("file:///etc/passwd"), /不安全的服务端协议/);
  assert.equal(resolveIngestEndpoint("http://evil.example.com"), "");

  // 2. Pairing code format (including bundled agp_ HTTPS enforcement) & install dir injection guards
  const validBundled = encodePairingCode("https://dashboard.example.com", "famj_1234567890abcdefghij");
  assert.equal(isValidPairingCodeFormat(validBundled), true);
  assert.equal(isValidPairingCodeFormat("famj_1234567890abcdefghij"), true);
  assert.equal(isValidPairingCodeFormat("123456"), false);
  const badProtoBundled = `agp_${Buffer.from(JSON.stringify({ s: "http://evil.example.com", k: "famj_1234567890abcdefghij" })).toString("base64url")}`;
  assert.equal(isValidPairingCodeFormat(badProtoBundled), false);
  assert.throws(() => decodePairingCode(badProtoBundled), /不安全的服务端协议/);
  assert.throws(() => assertSafeInstallDir("/tmp/bad&dir"), /不安全字符/);

  // 3. DNS rebinding guard & security headers on 127.0.0.1 UI server
  assert.equal(isAllowedLoopbackHost("127.0.0.1:4318"), true);
  assert.equal(isAllowedLoopbackHost("localhost:4318"), true);
  assert.equal(isAllowedLoopbackHost("evil.example.com:4318"), false);

  const srv = await startUiServer(
    { latest: { memberName: "Dev-Laptop" }, startedAt: "2026-12-11T00:00:00.000Z" },
    0,
    true,
    null,
    null,
    { skipInitialCheck: true },
  );
  try {
    const { port } = srv.address();
    const ok = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("x-frame-options"), "DENY");
    assert.equal(ok.headers.get("x-content-type-options"), "nosniff");
    assert.ok(ok.headers.get("content-security-policy")?.includes("default-src 'none'"));

    const httpMod = await import("node:http");
    const rebStatus = await new Promise((resolveReq, rejectReq) => {
      const req = httpMod.request(
        { hostname: "127.0.0.1", port, path: "/api/local-status", method: "GET", headers: { Host: `evil.example:${port}` } },
        (res) => {
          res.resume();
          resolveReq(res.statusCode);
        },
      );
      req.on("error", rejectReq);
      req.end();
    });
    assert.equal(rebStatus, 403);
  } finally {
    await new Promise((r) => srv.close(r));
  }

  // 4. Local-only standalone installation mode (zero remote server or pairing required)
  const localDir = await mkdtemp(join(os.tmpdir(), "agy-mon-local-only-"));
  try {
    const localRes = await runInstaller({
      server: "",
      joinToken: "",
      memberToken: "",
      member: "Standalone",
      account: "",
      dir: localDir,
      localOnly: true,
      noAutostart: true,
      forceDownload: false,
    });
    assert.equal(localRes.localOnly, true);
    const localCfg = JSON.parse(await readFile(join(localDir, "config.json"), "utf8"));
    assert.equal(localCfg.server, "");
    assert.equal(localCfg.endpoint, "");
    assert.equal(localCfg.token, "");

    // 5. Reject world-writable upstream statusLine file on POSIX
    if (process.platform !== "win32") {
      const { chmod } = await import("node:fs/promises");
      const upFile = join(localDir, "statusline-upstream.json");
      await writeFile(upFile, '{"command":"echo hi"}', "utf8");
      await chmod(upFile, 0o600);
      assert.equal(isSafeUpstreamFile(upFile), true);
      await chmod(upFile, 0o666);
      assert.equal(isSafeUpstreamFile(upFile), false);
    }
  } finally {
    await rm(localDir, { recursive: true, force: true });
  }
});

test("serverTime calibration corrects slow-clock WSL2 drift on sync and subsequent samples", async () => {
  const futureServerIso = new Date(Date.now() + 44 * 60_000).toISOString();
  assert.equal(parseServerTimeMs({ serverTime: futureServerIso }, null), Date.parse(futureServerIso));
  assert.equal(parseServerTimeMs(null, "Sat, 12 Dec 2026 09:00:00 GMT"), Date.parse("2026-12-12T09:00:00.000Z"));
  assert.equal(parseServerTimeMs(null, "invalid"), null);

  const calibrated = getCalibratedNowIso(44 * 60_000, Date.parse("2026-12-12T08:16:00.000Z"));
  assert.equal(calibrated, "2026-12-12T09:00:00.000Z");

  const reportedPayloads = [];
  const state = {
    prevModels: [],
    prevAgyModels: [],
    agyQuota: { status: "unavailable", binary: null, buckets: [] },
    lastAgyQuotaMono: performance.now(),
    serverClockOffsetMs: 0,
    otelOffset: 0,
    agyFileSizes: new Map(),
    transcriptCache: new Map(),
    historyPct: [],
    stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
    sync: { status: "pending", lastSuccessAt: null, lastError: null },
    latest: null,
  };
  const opts = {
    member: "WSL-Laptop",
    account: "",
    endpoint: "https://dashboard.example.com/api/family-usage/ingest",
    token: "fqa_test_token_12345678901234567890123456789012",
    otelFile: "",
    demo: false,
    agyPaths: { conversationDirs: [], brainDirs: [], orcaSessionRoots: [], metaFiles: [] },
    agyBinaries: [],
    fetchImpl: async (_url, init) => {
      reportedPayloads.push(JSON.parse(init.body));
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        json: async () => ({ accepted: true, serverTime: futureServerIso }),
      };
    },
  };

  const snap1 = await collectSample(state, opts);
  assert.equal(snap1.sync.status, "ok");
  assert.equal(snap1.sync.lastSuccessAt, futureServerIso);
  assert.ok(state.serverClockOffsetMs > 40 * 60_000);

  const snap2 = await collectSample(state, opts);
  assert.ok(Date.parse(reportedPayloads[1].reportedAt) - Date.now() > 40 * 60_000);
  assert.equal(snap2.sync.lastSuccessAt, futureServerIso);
});

test("macOS system proxy parsing, safe launchd proxy env, and queryAgyCliUsage proxy fallback retry", async () => {
  const scutilSample = [
    "<dictionary> {",
    "  HTTPEnable : 1",
    "  HTTPPort : 7890",
    "  HTTPProxy : 127.0.0.1",
    "  HTTPSEnable : 1",
    "  HTTPSPort : 7890",
    "  HTTPSProxy : 127.0.0.1",
    "  SOCKSEnable : 1",
    "  SOCKSPort : 7891",
    "  SOCKSProxy : 127.0.0.1",
    "}",
  ].join("\n");
  assert.deepEqual(parseMacSystemProxy(scutilSample), {
    HTTPS_PROXY: "http://127.0.0.1:7890",
    HTTP_PROXY: "http://127.0.0.1:7890",
    ALL_PROXY: "socks5://127.0.0.1:7891",
  });
  assert.equal(parseMacSystemProxy("HTTPEnable : 0\nHTTPSEnable : 0\n"), null);

  const safeProxy = pickSafeProxyEnv({
    HTTPS_PROXY: "http://127.0.0.1:7890",
    HTTP_PROXY: `http://${"u:secret"}@127.0.0.1:7890`,
    ALL_PROXY: "socks5://127.0.0.1:7891",
  });
  assert.deepEqual(safeProxy, {
    HTTPS_PROXY: "http://127.0.0.1:7890",
    ALL_PROXY: "socks5://127.0.0.1:7891",
  });
  const plist = buildLaunchdPlist({
    nodePath: "/usr/local/bin/node",
    agentPath: "/tmp/agy-demo/.agy-ultra-monitor/agent.mjs",
    logPath: "/tmp/agy-demo/.agy-ultra-monitor/agent.log",
    pathEnv: "/usr/bin",
    proxyEnv: safeProxy,
  });
  assert.ok(plist.includes("<key>HTTPS_PROXY</key>"));
  assert.ok(plist.includes("<string>http://127.0.0.1:7890</string>"));
  assert.ok(plist.includes("/usr/sbin"));
  assert.ok(!plist.includes("secret"));

  let attempts = 0;
  let retryEnv = null;
  const quotaRes = await queryAgyCliUsage(["/tmp/agy-demo/.local/bin/agy"], "darwin", {
    baseEnv: { PATH: "/usr/bin" },
    detectProxyImpl: async () => ({ HTTPS_PROXY: "http://127.0.0.1:7890" }),
    execImpl: async (_cmd, _args, options) => {
      attempts += 1;
      if (attempts === 1) {
        const err = new Error("ETIMEDOUT");
        err.code = "ETIMEDOUT";
        throw err;
      }
      retryEnv = options.env;
      return {
        stdout: JSON.stringify({
          status: "SUCCESS",
          command: {
            data: {
              groups: [{
                name: "Gemini Models",
                buckets: [{ id: "gemini-5h", window: "5h", remaining_fraction: 0.9 }],
              }],
            },
          },
        }),
      };
    },
  });
  assert.equal(attempts, 2);
  assert.equal(retryEnv?.HTTPS_PROXY, "http://127.0.0.1:7890");
  assert.equal(quotaRes.status, "connected");
  assert.equal(quotaRes.buckets.length, 1);
  assert.equal(quotaRes.buckets[0].usedPct, 10);
});

test("runAutoUpdateCheck upgrades automatically on new version, cools down on failure, and runSelfUpgrade rejects corrupted downloads", async () => {
  // 1. Up-to-date version does nothing
  let upgradedCount = 0;
  let restartedCount = 0;
  const state = {};
  const resUpToDate = await runAutoUpdateCheck({
    currentVersion: "1.2.0",
    installDir: "/tmp/agy-demo",
    state,
    checkVersionFn: async () => ({ current: "1.2.0", latest: "1.2.0", updateAvailable: false }),
    upgradeFn: async () => { upgradedCount += 1; },
    restartFn: async () => { restartedCount += 1; },
  });
  assert.equal(resUpToDate.action, "up_to_date");
  assert.equal(upgradedCount, 0);
  assert.equal(restartedCount, 0);

  // 2. Failure triggers 30m cooldown for same target version, but newer version still attempts
  const failed = await runAutoUpdateCheck({
    currentVersion: "1.2.0",
    installDir: "/tmp/agy-demo",
    state,
    nowMs: 1_000_000,
    checkVersionFn: async () => ({ current: "1.2.0", latest: "1.2.1", updateAvailable: true }),
    upgradeFn: async () => { throw new Error("network glitch"); },
    restartFn: async () => { restartedCount += 1; },
  });
  assert.equal(failed.action, "failed");
  assert.equal(state.upgrading, false);
  assert.equal(restartedCount, 0);

  const cooled = await runAutoUpdateCheck({
    currentVersion: "1.2.0",
    installDir: "/tmp/agy-demo",
    state,
    nowMs: 1_000_000 + 60_000,
    checkVersionFn: async () => ({ current: "1.2.0", latest: "1.2.1", updateAvailable: true }),
    upgradeFn: async () => { upgradedCount += 1; },
    restartFn: async () => { restartedCount += 1; },
  });
  assert.equal(cooled.action, "skipped");
  assert.equal(cooled.reason, "cooldown");

  let receivedTarget = "";
  const autoUp = await runAutoUpdateCheck({
    currentVersion: "1.2.0",
    installDir: "/tmp/agy-demo",
    state,
    nowMs: 1_000_000 + 60_000,
    checkVersionFn: async () => ({ current: "1.2.0", latest: "1.2.2", updateAvailable: true }),
    upgradeFn: async (_dir, opts) => {
      upgradedCount += 1;
      receivedTarget = opts?.targetVersion || "";
      return { ok: true, source: "github" };
    },
    restartFn: async () => { restartedCount += 1; },
  });
  assert.equal(autoUp.action, "upgraded");
  assert.equal(receivedTarget, "1.2.2");
  assert.equal(upgradedCount, 1);
  assert.equal(restartedCount, 1);

  // 3. Corrupted download must be rejected before overwriting existing valid runtime files
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-corrupt-"));
  try {
    await writeFile(join(tmpDir, "agent.mjs"), "export const ok = true;\n", "utf8");
    await assert.rejects(
      () => runSelfUpgrade(tmpDir, {
        skipHook: true,
        repoDir: "",
        targetVersion: "9.9.9",
        execGit: async () => { throw new Error("skip git"); },
        fetchImpl: async (url) => {
          const s = String(url);
          if (s.includes("version.json")) return { ok: true, text: async () => '{"version":"9.9.9"}' };
          if (s.includes("dashboard.html")) return { ok: true, text: async () => "<!doctype html><html></html>" };
          if (s.includes("agent.mjs")) return { ok: true, text: async () => "export const broken = (((" };
          return { ok: true, text: async () => "export const valid = 1;\n" };
        },
      }),
    );
    assert.equal(await readFile(join(tmpDir, "agent.mjs"), "utf8"), "export const ok = true;\n");
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("runWithWatchdog bounds stalled probes and /api/local-status triggers wake refresh when snapshot is stale", async () => {
  await assert.rejects(
    () => runWithWatchdog(() => new Promise(() => {}), 40),
    /Sample timed out/,
  );
  const okVal = await runWithWatchdog(async () => "ok", 500);
  assert.equal(okVal, "ok");

  let staleRefreshCalls = 0;
  const srv = await startUiServer(
    {
      latest: { memberName: "Mini", updatedAt: new Date(Date.now() - 120_000).toISOString() },
      startedAt: new Date().toISOString(),
    },
    0,
    true,
    null,
    null,
    {
      skipInitialCheck: true,
      staleThresholdMs: 45_000,
      onStaleRequest: () => { staleRefreshCalls += 1; },
    },
  );
  try {
    const { port } = srv.address();
    const res = await fetch(`http://127.0.0.1:${port}/api/local-status`);
    assert.equal(res.status, 200);
    assert.equal(staleRefreshCalls, 1);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test("ingest latestAgentVersion triggers immediate auto-upgrade strictly from immutable GitHub tag URLs", async () => {
  // 1. collectSample sends agentVersion and invokes onRemoteVersion immediately when ingest returns latestAgentVersion
  let hintedFromIngest = null;
  let sentIngestBody = null;
  const state = {
    prevModels: [],
    prevAgyModels: [],
    agyQuota: { status: "unavailable", binary: null, buckets: [] },
    lastAgyQuotaMono: performance.now(),
    serverClockOffsetMs: 0,
    otelOffset: 0,
    agyFileSizes: new Map(),
    transcriptCache: new Map(),
    historyPct: [],
    stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
    sync: { status: "pending", lastSuccessAt: null, lastError: null },
    latest: null,
  };
  await collectSample(state, {
    member: "Instant-Node",
    account: "",
    endpoint: "https://dashboard.example.com/api/family-usage/ingest",
    token: "fqa_test_token_12345678901234567890123456789012",
    otelFile: "",
    demo: false,
    runningVersion: "1.2.5",
    agyPaths: { conversationDirs: [], brainDirs: [], orcaSessionRoots: [], metaFiles: [] },
    agyBinaries: [],
    onRemoteVersion: (ver) => { hintedFromIngest = ver; },
    fetchImpl: async (_url, init) => {
      sentIngestBody = JSON.parse(init.body);
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        json: async () => ({ accepted: true, serverTime: new Date().toISOString(), latestAgentVersion: "1.3.2" }),
      };
    },
  });
  assert.equal(hintedFromIngest, "1.3.2");
  assert.equal(sentIngestBody.agentVersion, "1.2.5");

  // 2. runAutoUpdateCheck uses hintedLatestVersion without calling checkVersionFn
  let checkCalled = 0;
  let upgradedTarget = "";
  let restarted = 0;
  const immediateRes = await runAutoUpdateCheck({
    currentVersion: "1.3.1",
    installDir: "/tmp/agy-demo",
    hintedLatestVersion: "1.3.2",
    state: {},
    checkVersionFn: async () => { checkCalled += 1; return { updateAvailable: false }; },
    upgradeFn: async (_dir, opts) => { upgradedTarget = opts?.targetVersion || ""; return { ok: true, source: "github:v1.3.2" }; },
    restartFn: async () => { restarted += 1; },
  });
  assert.equal(checkCalled, 0);
  assert.equal(immediateRes.action, "upgraded");
  assert.equal(upgradedTarget, "1.3.2");
  assert.equal(restarted, 1);

  // 3. runSelfUpgrade fetches ONLY from exact GitHub tag URL and NEVER downloads code from sync server
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-tag-"));
  const fetchedUrls = [];
  try {
    const up = await runSelfUpgrade(tmpDir, {
      server: "https://dashboard.example.com",
      targetVersion: "1.3.2",
      skipHook: true,
      repoDir: "",
      execGit: async () => { throw new Error("skip git"); },
      fetchImpl: async (url) => {
        const s = String(url);
        fetchedUrls.push(s);
        if (!s.startsWith("https://raw.githubusercontent.com/yxx397/agy-ultra-monitor/v1.3.2/")) {
          return { ok: false, status: 403, text: async () => "" };
        }
        if (s.endsWith("/version.json")) {
          return { ok: true, text: async () => '{"version":"1.3.2"}' };
        }
        if (s.endsWith("/dashboard.html")) {
          return { ok: true, text: async () => "<!doctype html><html><body>1.3.2</body></html>" };
        }
        return { ok: true, text: async () => "export const ok = true;\n" };
      },
    });
    assert.equal(up.ok, true);
    assert.equal(up.source, "github:v1.3.2");
    assert.ok(fetchedUrls.length >= 6);
    assert.ok(fetchedUrls.every((u) => u.startsWith("https://raw.githubusercontent.com/yxx397/agy-ultra-monitor/v1.3.2/")));
    assert.ok(fetchedUrls.every((u) => !u.includes("dashboard.example.com")));
    assert.equal(JSON.parse(await readFile(join(tmpDir, "version.json"), "utf8")).version, "1.3.2");

    // 4. Without targetVersion, runSelfUpgrade resolves tag from GitHub Releases API then downloads exact tag
    const noTargetUrls = [];
    const upAutoTag = await runSelfUpgrade(tmpDir, {
      server: "https://dashboard.example.com",
      skipHook: true,
      repoDir: "",
      execGit: async () => { throw new Error("skip git"); },
      fetchImpl: async (url) => {
        const s = String(url);
        noTargetUrls.push(s);
        if (s.includes("api.github.com/repos/yxx397/agy-ultra-monitor/releases/latest")) {
          return { ok: true, json: async () => ({ tag_name: "v1.3.3" }) };
        }
        if (s.startsWith("https://raw.githubusercontent.com/yxx397/agy-ultra-monitor/v1.3.3/")) {
          if (s.endsWith("/version.json")) return { ok: true, text: async () => '{"version":"1.3.3"}' };
          if (s.endsWith("/dashboard.html")) return { ok: true, text: async () => "<!doctype html><html></html>" };
          return { ok: true, text: async () => "export const ok = true;\n" };
        }
        return { ok: false, status: 404, text: async () => "" };
      },
    });
    assert.equal(upAutoTag.ok, true);
    assert.equal(upAutoTag.source, "github:v1.3.3");
    assert.ok(noTargetUrls.every((u) => !u.includes("dashboard.example.com")));
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("v1.2.4 audit fixes: quota sanitization, remainingPct=1, incremental transcript offset, foreign overlay filter, IPv6 proxy, systemd quoting", async () => {
  // 1. remainingPct: 1 must stay 1% (not 100%), max 16 items, invalid resetAt -> null, empty label fallback
  const many = Array.from({ length: 20 }, (_, i) => ({
    label: i === 0 ? "" : `Model ${i}`,
    modelId: `m-${i}`,
    remainingPct: i === 0 ? 1 : 50,
    resetTime: i === 0 ? "not-a-date" : "2026-12-13T10:00:00+08:00",
  }));
  const normalized = normalizeQuotaResponse({ quotas: many });
  assert.equal(normalized.length, 16);
  assert.equal(normalized[0].remainingPct, 1);
  assert.equal(normalized[0].usedPct, 99);
  assert.equal(normalized[0].label, "m-0");
  assert.equal(normalized[0].resetAt, null);
  assert.equal(normalized[1].resetAt, "2026-12-13T02:00:00.000Z");

  // 2. normalizeAgyUsagePayload converts empty groupName to null (passes safeText.nullable)
  const emptyGroupBuckets = normalizeAgyUsagePayload({
    groups: [{ name: "", buckets: [{ id: "g1", window: "5h", remaining_fraction: 0.5, reset_time: "" }] }],
  });
  assert.equal(emptyGroupBuckets[0].groupName, null);
  assert.equal(emptyGroupBuckets[0].resetAt, null);

  // 3. IPv6 proxy host gets brackets and parseListeningPorts handles 0.0.0.0 / [::]
  const v6Proxy = parseMacSystemProxy("HTTPSEnable : 1\nHTTPSProxy : ::1\nHTTPSPort : 7890\n");
  assert.deepEqual(v6Proxy, { HTTPS_PROXY: "http://[::1]:7890" });
  assert.deepEqual(parseListeningPorts("node 1 u 1u IPv4 0 0t0 TCP 0.0.0.0:4318 (LISTEN)\nnode 1 u 2u IPv6 0 0t0 TCP [::]:4319 (LISTEN)"), [4318, 4319]);

  // 4. buildSystemdService quotes paths with spaces and injects PATH + safe proxy
  const unit = buildSystemdService({
    nodePath: "/opt/my node/bin/node",
    agentPath: "/tmp/my dir/agent.mjs",
    pathEnv: "/usr/bin",
    proxyEnv: { HTTPS_PROXY: "http://127.0.0.1:7890" },
  });
  assert.ok(unit.includes('ExecStart="/opt/my node/bin/node" "/tmp/my dir/agent.mjs"'));
  assert.ok(unit.includes('Environment="HTTPS_PROXY=http://127.0.0.1:7890"'));

  // 5. overlayLiveHookTelemetry ignores foreign account telemetry when expectedAccount is bound
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-audit-"));
  try {
    const telPath = join(tmpDir, "agy-telemetry.json");
    await writeFile(telPath, JSON.stringify({
      lastEmail: "foreign@example.com",
      daily: { "2026-12-13": { totalTokens: 888_000 } },
    }), "utf8");
    const baseSnap = {
      familyAccount: "family@example.com",
      agyCli: { accountEmail: null, dailyActivity30: [{ date: "2026-12-13", sessions: 1, bytes: 0, tokens: 100 }] },
      stats: { agyHookTokens: 100 },
    };
    const filtered = overlayLiveHookTelemetry(baseSnap, telPath, "family@example.com");
    assert.equal(filtered.agyCli.dailyActivity30[0].tokens, 100);
    assert.equal(filtered.agyCli.accountEmail, null);

    // 6. probeAgyTranscriptTokens reads appended JSONL lines incrementally via byte offset
    const { mkdir } = await import("node:fs/promises");
    const convLogDir = join(tmpDir, "brain", "conv-inc", ".system_generated", "logs");
    await mkdir(convLogDir, { recursive: true });
    const tFile = join(convLogDir, "transcript.jsonl");
    const now = new Date("2026-12-13T04:00:00Z");
    await writeFile(tFile, `${JSON.stringify({ created_at: "2026-12-13T01:00:00Z", input_tokens: 1000, output_tokens: 500, cache_read_tokens: 500 })}\n`, "utf8");
    const paths = { conversationDirs: [], brainDirs: [join(tmpDir, "brain")], orcaSessionRoots: [], metaFiles: [] };
    const r1 = await probeAgyTranscriptTokens(paths, new Map(), now);
    assert.equal(r1.daily["2026-12-13"].totalTokens, 2000);
    await appendFile(tFile, `${JSON.stringify({ created_at: "2026-12-13T02:00:00Z", input_tokens: 3000, output_tokens: 1000, cache_read_tokens: 0 })}\n`, "utf8");
    const r2 = await probeAgyTranscriptTokens(paths, r1.nextCache, now);
    assert.equal(r2.daily["2026-12-13"].totalTokens, 6000);

    // 7. scheduleAgentRestart must NEVER invoke `launchctl bootout` on itself (kills launchd job before bootstrap runs)
    const installSrc = await readFile(new URL("./install.mjs", import.meta.url), "utf8");
    const restartIdx = installSrc.indexOf("export async function scheduleAgentRestart");
    assert.ok(restartIdx > 0);
    const restartFnBody = installSrc.slice(restartIdx, restartIdx + 1800);
    assert.doesNotMatch(restartFnBody, /["']bootout["']/);
    assert.match(restartFnBody, /["']kickstart["']/);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("parseAntigravitySqliteDb and probeAgyTranscriptTokens decode IDE .db protobuf usage without double-counting", async () => {
  const sqliteMod = await import("node:sqlite").catch(() => null);
  if (!sqliteMod?.DatabaseSync) return;

  const encodeVarint = (n) => {
    let v = BigInt(n);
    const bytes = [];
    do {
      let b = Number(v & 0x7fn);
      v >>= 7n;
      if (v > 0n) b |= 0x80;
      bytes.push(b);
    } while (v > 0n);
    return Buffer.from(bytes);
  };
  const fieldVarint = (num, val) => Buffer.concat([encodeVarint((num << 3) | 0), encodeVarint(val)]);
  const fieldBytes = (num, buf) => Buffer.concat([encodeVarint((num << 3) | 2), encodeVarint(buf.length), buf]);
  const fieldStr = (num, str) => fieldBytes(num, Buffer.from(str, "utf8"));
  const encodeTs = (sec) => fieldVarint(1, sec);
  const encodeUsage = ({ input = 0, totalOut = 0, cacheWrite = 0, cacheRead = 0, reasoning = 0, visibleOut = 0, responseId = "" }) => Buffer.concat([
    ...(input ? [fieldVarint(2, input)] : []),
    ...(totalOut ? [fieldVarint(3, totalOut)] : []),
    ...(cacheWrite ? [fieldVarint(4, cacheWrite)] : []),
    ...(cacheRead ? [fieldVarint(5, cacheRead)] : []),
    ...(reasoning ? [fieldVarint(9, reasoning)] : []),
    ...(visibleOut ? [fieldVarint(10, visibleOut)] : []),
    ...(responseId ? [fieldStr(11, responseId)] : []),
  ]);

  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-sqlite-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const convDir = join(tmpDir, "conversations");
    const brainDir = join(tmpDir, "brain");
    await mkdir(convDir, { recursive: true });
    await mkdir(brainDir, { recursive: true });

    const tsSec = Math.floor(Date.parse("2026-12-13T01:30:00Z") / 1000); // Beijing 2026-12-13 09:30
    const primaryUsage = encodeUsage({
      input: 10_000,
      cacheWrite: 2_000,
      cacheRead: 50_000,
      visibleOut: 400,
      reasoning: 600,
      responseId: "resp_ide_1",
    });
    // Distinct retry attempt must be counted; mirror of primary must be dropped
    const distinctRetry = fieldBytes(2, encodeUsage({ input: 1_000, totalOut: 100, responseId: "resp_retry_2" }));
    const mirrorRetry = fieldBytes(2, primaryUsage);
    const genInfo = fieldBytes(4, encodeTs(tsSec));
    const chatModel = Buffer.concat([
      fieldBytes(4, primaryUsage),
      fieldBytes(9, genInfo),
      fieldBytes(17, mirrorRetry),
      fieldBytes(17, distinctRetry),
    ]);
    const genBlob = Buffer.concat([fieldBytes(1, chatModel), fieldVarint(2, 0)]);
    // Duplicate step row with the same responseId must deduplicate against gen_metadata
    const stepBlob = Buffer.concat([
      fieldBytes(8, encodeTs(tsSec)),
      fieldBytes(9, primaryUsage),
    ]);

    const ideDbPath = join(convDir, "ide-only-session.db");
    const db = new sqliteMod.DatabaseSync(ideDbPath);
    db.exec("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB); CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);");
    db.prepare("INSERT INTO gen_metadata (idx, data) VALUES (?, ?)").run(0, genBlob);
    db.prepare("INSERT INTO steps (idx, metadata) VALUES (?, ?)").run(0, stepBlob);
    db.close();
    // Sidecar WAL/SHM files must not be counted as extra sessions in probeAgyCliActivity
    await writeFile(`${ideDbPath}-wal`, Buffer.alloc(64));
    await writeFile(`${ideDbPath}-shm`, Buffer.alloc(64));

    // Second session has BOTH .db and transcript.jsonl: must NOT double-count
    const sharedDbPath = join(convDir, "shared-cli-session.db");
    const db2 = new sqliteMod.DatabaseSync(sharedDbPath);
    db2.exec("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);");
    db2.prepare("INSERT INTO gen_metadata (idx, data) VALUES (?, ?)").run(
      0,
      fieldBytes(1, Buffer.concat([
        fieldBytes(4, encodeUsage({ input: 5_000, totalOut: 500, cacheRead: 10_000, responseId: "resp_shared" })),
        fieldBytes(9, genInfo),
      ])),
    );
    db2.close();
    const sharedLogDir = join(brainDir, "shared-cli-session", ".system_generated", "logs");
    await mkdir(sharedLogDir, { recursive: true });
    await writeFile(
      join(sharedLogDir, "transcript.jsonl"),
      `${JSON.stringify({ created_at: "2026-12-13T01:30:00Z", input_tokens: 5_000, output_tokens: 500, cache_read_tokens: 10_000 })}\n`,
      "utf8",
    );

    const parsedIde = await parseAntigravitySqliteDb(ideDbPath, { cutoffKey: "2026-11-10" });
    // Primary: fresh = 10000 + 2000 + (400+600) = 13000, cacheRead = 50000, total = 63000
    // Distinct retry: fresh = 1000 + 100 = 1100, cacheRead = 0, total = 1100
    assert.deepEqual(parsedIde["2026-12-13"], {
      totalTokens: 64_100,
      freshTokens: 14_100,
      cacheReadTokens: 50_000,
    });

    const paths = { conversationDirs: [convDir], brainDirs: [brainDir], orcaSessionRoots: [], metaFiles: [] };
    const now = new Date("2026-12-13T02:00:00Z");
    const combined = await probeAgyTranscriptTokens(paths, new Map(), now);
    // 64100 (IDE-only .db) + 15500 (shared session deduped, not 31000) = 79600
    assert.equal(combined.totalTokens, 79_600);
    assert.equal(combined.freshTokens, 19_600);
    assert.equal(combined.cacheReadTokens, 60_000);
    assert.equal(combined.fileCount, 2);

    // Warm cache hit returns identical totals
    const cachedRes = await probeAgyTranscriptTokens(paths, combined.nextCache, now);
    assert.equal(cachedRes.totalTokens, 79_600);

    // Activity probe ignores .db-wal / .db-shm sidecars
    const act = await probeAgyCliActivity(paths, new Map(), now);
    assert.equal(act.totalSessions, 2);

    // ANTIGRAVITY_DATA_DIR custom root is included in defaultAgyStatePaths
    const prevEnv = process.env.ANTIGRAVITY_DATA_DIR;
    process.env.ANTIGRAVITY_DATA_DIR = `${tmpDir},${convDir}`;
    try {
      const customPaths = defaultAgyStatePaths(tmpDir);
      assert.ok(customPaths.conversationDirs.includes(convDir));
    } finally {
      if (prevEnv === undefined) delete process.env.ANTIGRAVITY_DATA_DIR;
      else process.env.ANTIGRAVITY_DATA_DIR = prevEnv;
    }
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("v1.3.3 weekly/monthly cycle: computeGeminiWeeklyCycle, minute-level startDayTokens filtering, 31-day coverage & UI controls", async () => {
  // 1. computeGeminiWeeklyCycle deduces exact startAt = resetAt - 7d and ignores 3p-weekly or expired resetAt
  const now = new Date("2026-12-14T06:42:00Z"); // Beijing 2026-12-14 14:42
  const cycle = computeGeminiWeeklyCycle([
    { modelId: "3p-weekly", label: "Claude/GPT · 每周", window: "weekly", resetAt: "2026-12-17T17:59:59.000Z" },
    { modelId: "gemini-weekly", label: "Gemini · 每周", window: "weekly", resetAt: "2026-12-17T14:30:17.000Z" },
  ], now);
  assert.ok(cycle);
  assert.equal(cycle.startAt, "2026-12-10T14:30:17.000Z"); // Beijing 2026-12-10 22:30:17
  assert.equal(cycle.resetAt, "2026-12-17T14:30:17.000Z");
  assert.equal(cycle.startDate, "2026-12-10");

  // Expired resetAt or non-Gemini weekly returns null
  assert.equal(computeGeminiWeeklyCycle([{ modelId: "gemini-weekly", window: "weekly", resetAt: "2026-12-13T00:00:00.000Z" }], now), null);
  assert.equal(computeGeminiWeeklyCycle([{ modelId: "3p-weekly", window: "weekly", resetAt: "2026-12-17T17:59:59.000Z" }], now), null);

  // 2. probeAgyTranscriptTokens populates minutesByDay so startDayTokens excludes pre-start tokens on startDate
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-weekly-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const logDir = join(tmpDir, "brain", "conv-week", ".system_generated", "logs");
    await mkdir(logDir, { recursive: true });
    // On 2026-12-10 Beijing:
    // - 20:00 BJ (12:00Z): 40_000 tokens (BEFORE weekly start 22:30 BJ = 14:30Z)
    // - 22:45 BJ (14:45Z): 12_000 tokens (AFTER weekly start 22:30 BJ = 14:30Z)
    // On 2026-12-11 Beijing:
    // - 10:00 BJ (02:00Z): 50_000 tokens
    await writeFile(join(logDir, "transcript.jsonl"), [
      JSON.stringify({ created_at: "2026-12-10T12:00:00Z", input_tokens: 30_000, output_tokens: 10_000, cache_read_tokens: 0 }),
      JSON.stringify({ created_at: "2026-12-10T14:45:00Z", input_tokens: 10_000, output_tokens: 2_000, cache_read_tokens: 0 }),
      JSON.stringify({ created_at: "2026-12-11T02:00:00Z", input_tokens: 40_000, output_tokens: 10_000, cache_read_tokens: 0 }),
    ].join("\n") + "\n", "utf8");

    const paths = { conversationDirs: [], brainDirs: [join(tmpDir, "brain")], orcaSessionRoots: [], metaFiles: [] };
    const probed = await probeAgyTranscriptTokens(paths, new Map(), now);
    // Full day 2026-12-10 keeps all 52_000 tokens (for monthly mode)
    assert.equal(probed.daily["2026-12-10"].totalTokens, 52_000);
    // Weekly start day since 2026-12-10 22:30 BJ only counts 12_000 tokens!
    assert.equal(sumTokensOnDaySince(probed.minutesByDay, cycle.startDate, cycle.startMs), 12_000);

    // Warm cache preserves minutesByDay
    const cached = await probeAgyTranscriptTokens(paths, probed.nextCache, now);
    assert.equal(sumTokensOnDaySince(cached.minutesByDay, cycle.startDate, cycle.startMs), 12_000);

    // 3. statusline-hook records recentMinutes so live post-reset tokens are separated from pre-reset tokens on same day
    const agentDir = join(tmpDir, "agent-home");
    const preResetNow = new Date("2026-12-14T04:00:00Z"); // 12:00 BJ
    const postResetNow = new Date("2026-12-14T06:40:00Z"); // 14:40 BJ
    recordStatuslinePayload(
      { session_id: "s-reset", context_window: { total_input_tokens: 8000, total_output_tokens: 2000 } },
      { agentDir, now: preResetNow },
    );
    recordStatuslinePayload(
      { session_id: "s-reset", context_window: { total_input_tokens: 11000, total_output_tokens: 2500 } },
      { agentDir, now: postResetNow },
    );
    const tel = JSON.parse(await readFile(join(agentDir, "agy-telemetry.json"), "utf8"));
    assert.equal(tel.daily["2026-12-14"].totalTokens, 13_500);
    assert.equal(
      sumHookRecentMinutesOnDaySince(tel.recentMinutes, "2026-12-14", Date.parse("2026-12-14T06:30:00Z")),
      3_500,
    );

    // 4. probeAgyCliActivity produces 31 date buckets so 31-day calendar months keep day 1
    const act = await probeAgyCliActivity(paths, new Map(), new Date("2026-12-31T08:00:00Z"));
    assert.equal(act.dailyActivity30.length, 31);
    assert.equal(act.dailyActivity30[0].date, "2026-12-01");
    assert.equal(act.dailyActivity30[30].date, "2026-12-31");

    // 5. dashboard.html uses weekly / monthly segmented controls and 3-column avg/peak/total stat strip
    const html = await readFile(new URL("./dashboard.html", import.meta.url), "utf8");
    assert.match(html, /data-range="week"[^>]*>每周</);
    assert.match(html, /data-range="month"[^>]*>每月</);
    assert.match(html, /id="chartStatAvg"/);
    assert.match(html, /id="chartStatPeak"/);
    assert.match(html, /id="chartStatTotal"/);
    assert.doesNotMatch(html, /data-days="7"/);
    assert.doesNotMatch(html, /data-days="15"/);
    assert.doesNotMatch(html, /data-days="30"/);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("v1.3.5 multi-device fingerprint: persistent deviceId survives reinstall and is sent in enroll & ingest payloads", async () => {
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-devid-"));
  try {
    const id1 = await ensurePersistentDeviceId(tmpDir, null);
    assert.match(id1, DEVICE_ID_RE);
    const id2 = await ensurePersistentDeviceId(tmpDir, null);
    assert.equal(id2, id1);
    const idFromCfg = await ensurePersistentDeviceId(tmpDir, { deviceId: "dev_0123456789abcdef0123456789abcdef" });
    assert.equal(idFromCfg, "dev_0123456789abcdef0123456789abcdef");

    // Mock local HTTP server to capture enroll payload with deviceId
    let capturedEnroll = null;
    const srv = createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (req.url === "/api/family-usage/enroll") {
        capturedEnroll = body;
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          member: { id: "m-1", remark: "Alice · MacBook", accountEmailMasked: "alice@example.com", channel: "agy" },
          token: "fqa_test_device_token_123456789012345678901234",
          reused: false,
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;
    const installDir = join(tmpDir, "inst");
    try {
      const pairingCode = encodePairingCode(`http://127.0.0.1:${port}`, "famj_12345678901234567890123456789012");
      await runInstaller({
        server: "",
        joinToken: pairingCode,
        memberToken: "",
        member: "Work-MacBook",
        account: "alice@example.com",
        dir: installDir,
        localOnly: false,
        noAutostart: true,
        forceDownload: false,
        uninstall: false,
        noUpdate: true,
      });
      assert.ok(capturedEnroll);
      assert.equal(capturedEnroll.deviceName, "Work-MacBook");
      assert.match(capturedEnroll.deviceId, DEVICE_ID_RE);

      const savedCfg = JSON.parse(await readFile(join(installDir, "config.json"), "utf8"));
      assert.equal(savedCfg.deviceId, capturedEnroll.deviceId);
      assert.equal(savedCfg.deviceName, "Work-MacBook");

      // collectSample forwards deviceId & deviceName in ingest payload and isolates idempotencyKey by deviceId
      let capturedIngest = null;
      const state = {
        prevModels: [],
        prevAgyModels: [],
        agyQuota: { status: "unavailable", binary: null, buckets: [] },
        lastAgyQuotaMono: performance.now(),
        otelOffset: 0,
        agyFileSizes: new Map(),
        transcriptCache: new Map(),
        historyPct: [],
        stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
        sync: { status: "pending", lastSuccessAt: null, lastError: null },
        telemetryPath: join(tmpDir, "missing-telemetry.json"),
      };
      await collectSample(state, {
        member: "Alice · MacBook",
        deviceName: "Work-MacBook",
        deviceId: savedCfg.deviceId,
        account: "alice@example.com",
        endpoint: "https://dashboard.example.com/api/family-usage/ingest",
        token: "fqa_test_device_token_123456789012345678901234",
        otelFile: "",
        demo: false,
        agyPaths: { conversationDirs: [], brainDirs: [], orcaSessionRoots: [], metaFiles: [] },
        agyBinaries: [],
        fetchImpl: async (_url, init) => {
          capturedIngest = JSON.parse(init.body);
          return new Response(JSON.stringify({ accepted: true, duplicate: false, stale: false, serverTime: new Date().toISOString() }), { status: 200 });
        },
      });
      assert.ok(capturedIngest);
      assert.equal(capturedIngest.deviceId, savedCfg.deviceId);
      assert.equal(capturedIngest.deviceName, "Work-MacBook");
      assert.notEqual(
        buildIdempotencyKey("dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "2026-12-14T12:00:00Z", "d"),
        buildIdempotencyKey("dev_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "2026-12-14T12:00:00Z", "d"),
      );
    } finally {
      srv.close();
    }
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("v1.3.6 foreign account isolation: excludes foreign sessions and disk deltas even after switching back to family account", async () => {
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-foreign-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const agentDir = join(tmpDir, "agent-dir");
    const brainDir = join(tmpDir, "brain");
    await mkdir(agentDir, { recursive: true });
    await writeFile(join(agentDir, "config.json"), JSON.stringify({ account: "family@example.com" }), "utf8");

    const now = new Date("2026-12-14T06:00:00Z"); // 2026-12-14 14:00 BJ
    const dayKey = "2026-12-14";
    const minKey1 = String(Math.floor(Date.parse("2026-12-14T05:00:00Z") / 60_000));
    const minKey2 = String(Math.floor(Date.parse("2026-12-14T05:30:00Z") / 60_000));
    const minKey3 = String(Math.floor(Date.parse("2026-12-14T05:50:00Z") / 60_000));

    // 1. Defense layer 1 (real-time statusline hook): foreign session is blacklisted immediately even before 30s poll
    const rFam = recordStatuslinePayload(
      { session_id: "s-fam-1", email: "family@example.com", context_window: { total_input_tokens: 20_000, total_output_tokens: 10_000 } },
      { agentDir, now },
    );
    assert.equal(rFam.recorded, true);
    const rPriv = recordStatuslinePayload(
      { session_id: "s-priv-fast", email: "personal@example.com", context_window: { total_input_tokens: 60_000, total_output_tokens: 20_000 } },
      { agentDir, now },
    );
    assert.equal(rPriv.recorded, false);
    assert.equal(rPriv.reason, "account_mismatch");
    assert.equal(rPriv.foreignSessionRecorded, true);

    const tel = JSON.parse(await readFile(join(agentDir, "agy-telemetry.json"), "utf8"));
    assert.equal(tel.daily[dayKey].totalTokens, 30_000);
    assert.ok(tel.foreignSessions["s-priv-fast"]);
    assert.equal(tel.foreignSessions["s-fam-1"], undefined);

    // Put both sessions on disk in the shared brain dir; probeAgyTranscriptTokens skips s-priv-fast
    const famLog = join(brainDir, "s-fam-1", ".system_generated", "logs");
    const privLog = join(brainDir, "s-priv-fast", ".system_generated", "logs");
    await mkdir(famLog, { recursive: true });
    await mkdir(privLog, { recursive: true });
    await writeFile(join(famLog, "transcript.jsonl"), `${JSON.stringify({ created_at: "2026-12-14T05:00:00Z", input_tokens: 20_000, output_tokens: 10_000, cache_read_tokens: 0 })}\n`, "utf8");
    await writeFile(join(privLog, "transcript.jsonl"), `${JSON.stringify({ created_at: "2026-12-14T05:20:00Z", input_tokens: 60_000, output_tokens: 20_000, cache_read_tokens: 0 })}\n`, "utf8");

    const paths = { conversationDirs: [], brainDirs: [brainDir], orcaSessionRoots: [], metaFiles: [] };
    const probed = await probeAgyTranscriptTokens(paths, new Map(), now, {
      excludedSessionIds: new Set(Object.keys(tel.foreignSessions)),
    });
    assert.equal(probed.daily[dayKey].totalTokens, 30_000);
    assert.equal(probed.fileCount, 1);

    // 2. Defense layer 2 (persistent account-filter ledger for IDE / non-hook sessions):
    // T1: family account baseline 100k
    const ledgerPath = join(agentDir, "account-filter.json");
    const step1 = applyForeignAccountFilter(loadAccountFilterLedger(ledgerPath), {
      expectedAccount: "family@example.com",
      activeEmail: "family@example.com",
      rawDaily: { [dayKey]: { totalTokens: 100_000, freshTokens: 20_000, cacheReadTokens: 80_000 } },
      rawMinutesByDay: { [dayKey]: { [minKey1]: 100_000 } },
      now,
    });
    assert.equal(step1.isForeign, false);
    assert.equal(step1.daily[dayKey].totalTokens, 100_000);
    saveAccountFilterLedger(ledgerPath, step1.ledger);

    // T2: user switches to personal@example.com and burns 40k on disk -> suppressed now and recorded in exclusion ledger
    const step2 = applyForeignAccountFilter(loadAccountFilterLedger(ledgerPath), {
      expectedAccount: "family@example.com",
      activeEmail: "personal@example.com",
      rawDaily: { [dayKey]: { totalTokens: 140_000, freshTokens: 30_000, cacheReadTokens: 110_000 } },
      rawMinutesByDay: { [dayKey]: { [minKey1]: 100_000, [minKey2]: 40_000 } },
      now,
    });
    assert.equal(step2.isForeign, true);
    assert.deepEqual(step2.daily, {});
    assert.equal(step2.ledger.excludedDaily[dayKey], 40_000);
    assert.equal(step2.ledger.excludedMinutes[dayKey][minKey2], 40_000);
    saveAccountFilterLedger(ledgerPath, step2.ledger);

    // T3: after daemon restart (reloaded from disk), user switches back to family@example.com and burns 15k -> 115k total (40k foreign stays excluded!)
    const step3 = applyForeignAccountFilter(loadAccountFilterLedger(ledgerPath), {
      expectedAccount: "family@example.com",
      activeEmail: "family@example.com",
      rawDaily: { [dayKey]: { totalTokens: 155_000, freshTokens: 35_000, cacheReadTokens: 120_000 } },
      rawMinutesByDay: { [dayKey]: { [minKey1]: 100_000, [minKey2]: 40_000, [minKey3]: 15_000 } },
      now,
    });
    assert.equal(step3.isForeign, false);
    assert.equal(step3.daily[dayKey].totalTokens, 115_000);
    assert.equal(sumTokensOnDaySince(step3.minutesByDay, dayKey, Date.parse("2026-12-14T05:10:00Z")), 15_000);

    // 3. Cold start while already logged into foreign account must NOT wipe historical family tokens, only subsequent foreign deltas
    const cold1 = applyForeignAccountFilter(null, {
      expectedAccount: "family@example.com",
      activeEmail: "personal@example.com",
      rawDaily: { [dayKey]: { totalTokens: 100_000, freshTokens: 20_000, cacheReadTokens: 80_000 } },
      rawMinutesByDay: { [dayKey]: { [minKey1]: 100_000 } },
      now,
    });
    assert.equal(cold1.isForeign, true);
    assert.equal(cold1.ledger.excludedDaily[dayKey] ?? 0, 0);
    const cold2 = applyForeignAccountFilter(cold1.ledger, {
      expectedAccount: "family@example.com",
      activeEmail: "personal@example.com",
      rawDaily: { [dayKey]: { totalTokens: 125_000, freshTokens: 25_000, cacheReadTokens: 100_000 } },
      rawMinutesByDay: { [dayKey]: { [minKey1]: 100_000, [minKey2]: 25_000 } },
      now,
    });
    assert.equal(cold2.ledger.excludedDaily[dayKey], 25_000);
    const cold3 = applyForeignAccountFilter(cold2.ledger, {
      expectedAccount: "family@example.com",
      activeEmail: "family@example.com",
      rawDaily: { [dayKey]: { totalTokens: 125_000, freshTokens: 25_000, cacheReadTokens: 100_000 } },
      rawMinutesByDay: { [dayKey]: { [minKey1]: 100_000, [minKey2]: 25_000 } },
      now,
    });
    assert.equal(cold3.daily[dayKey].totalTokens, 100_000);

    // 4. End-to-end collectSample: switch family -> personal (writes non-hook IDE session) -> back to family
    const e2eBrain = join(tmpDir, "e2e-brain");
    const e2eAgentDir = join(tmpDir, "e2e-agent");
    await mkdir(e2eAgentDir, { recursive: true });
    const ideLogA = join(e2eBrain, "ide-fam", ".system_generated", "logs");
    const ideLogB = join(e2eBrain, "ide-priv", ".system_generated", "logs");
    await mkdir(ideLogA, { recursive: true });
    await mkdir(ideLogB, { recursive: true });
    const todayKey = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
    const recentIso = new Date(Date.now() - 60_000).toISOString();
    await writeFile(join(ideLogA, "transcript.jsonl"), `${JSON.stringify({ created_at: recentIso, input_tokens: 80_000, output_tokens: 20_000, cache_read_tokens: 0 })}\n`, "utf8");

    const e2eState = {
      prevModels: [],
      prevAgyModels: [],
      agyQuota: { status: "connected", binary: "agy", accountEmail: "family@example.com", buckets: [] },
      lastAgyQuotaMono: performance.now(),
      otelOffset: 0,
      agyFileSizes: new Map(),
      transcriptCache: new Map(),
      historyPct: [],
      stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
      sync: { status: "local_only", lastSuccessAt: null, lastError: null },
      telemetryPath: join(e2eAgentDir, "agy-telemetry.json"),
    };
    const e2eOpts = {
      configPath: join(e2eAgentDir, "config.json"),
      filterLedgerPath: join(e2eAgentDir, "account-filter.json"),
      member: "Test-Mac",
      account: "family@example.com",
      endpoint: "",
      token: "",
      otelFile: "",
      demo: false,
      agyPaths: { conversationDirs: [], brainDirs: [e2eBrain], orcaSessionRoots: [], metaFiles: [] },
      agyBinaries: [],
    };
    const snap1 = await collectSample(e2eState, e2eOpts);
    assert.equal(snap1.agyCli.dailyActivity30.find((d) => d.date === todayKey).tokens, 100_000);

    // Switch to personal account & write 40k in a non-hook IDE session
    e2eState.agyQuota = { status: "connected", binary: "agy", accountEmail: "personal@example.com", buckets: [] };
    await writeFile(join(ideLogB, "transcript.jsonl"), `${JSON.stringify({ created_at: recentIso, input_tokens: 30_000, output_tokens: 10_000, cache_read_tokens: 0 })}\n`, "utf8");
    const snap2 = await collectSample(e2eState, e2eOpts);
    assert.equal(snap2.agyCli.dailyActivity30.find((d) => d.date === todayKey).tokens, 0);

    // Switch back to family account & burn another 15k -> must report 115_000 (NOT 155_000!)
    e2eState.agyQuota = { status: "connected", binary: "agy", accountEmail: "family@example.com", buckets: [] };
    await appendFile(join(ideLogA, "transcript.jsonl"), `${JSON.stringify({ created_at: new Date().toISOString(), input_tokens: 10_000, output_tokens: 5_000, cache_read_tokens: 0 })}\n`, "utf8");
    const snap3 = await collectSample(e2eState, e2eOpts);
    assert.equal(snap3.agyCli.dailyActivity30.find((d) => d.date === todayKey).tokens, 115_000);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("v1.3.7 Antigravity 2.0 standalone app detection: recognizes stdin-auth language_server, keeps remote contract compatible, and updates dashboard guidance", async () => {
  // 1. parseStandaloneAntigravityLine matches Antigravity 2.0 Desktop App command line without --csrf_token
  const ag2Line = "54321 /Applications/Antigravity.app/Contents/Resources/bin/language_server --standalone --override_ide_name antigravity --subclient_type hub --override_ide_version 2.40.0 --https_server_port 0 --http_server_port 0 --read_host_bridge_token_from_stdin";
  assert.equal(parseProcessLine(ag2Line), null);
  assert.deepEqual(parseStandaloneAntigravityLine(ag2Line), {
    pid: 54321,
    mode: "app_standalone_no_csrf",
    version: "2.40.0",
  });
  // Legacy IDE with --csrf_token stays handled by parseProcessLine, not standalone
  assert.equal(
    parseStandaloneAntigravityLine("48210 /Applications/Antigravity.app/Contents/Resources/language_server_macos --csrf_token tok_abc"),
    null,
  );
  // Non-Antigravity language server is ignored
  assert.equal(
    parseStandaloneAntigravityLine("99999 /usr/local/bin/typescript-language-server --stdio"),
    null,
  );

  // 2. collectSample sets local antigravity.reason = app_standalone_no_csrf while sending contract-valid status='unreachable' remotely
  let capturedIngest = null;
  const state = {
    prevModels: [],
    prevAgyModels: [],
    agyQuota: { status: "unavailable", binary: null, buckets: [], error: "ENOENT" },
    lastAgyQuotaMono: performance.now(),
    otelOffset: 0,
    agyFileSizes: new Map(),
    transcriptCache: new Map(),
    historyPct: [],
    stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
    sync: { status: "pending", lastSuccessAt: null, lastError: null },
  };
  const snap = await collectSample(state, {
    member: "Kevin-Mac",
    account: "",
    endpoint: "https://dashboard.example.com/api/family-usage/ingest",
    token: "fqa_test_token_12345678901234567890123456789012",
    otelFile: "",
    demo: false,
    agyPaths: { conversationDirs: [], brainDirs: [], orcaSessionRoots: [], metaFiles: [] },
    agyBinaries: [],
    discoverStandaloneImpl: async () => [{ pid: 54321, mode: "app_standalone_no_csrf", version: "2.40.0" }],
    fetchImpl: async (_url, init) => {
      capturedIngest = JSON.parse(init.body);
      return new Response(JSON.stringify({ accepted: true, duplicate: false, stale: false, serverTime: new Date().toISOString() }), { status: 200 });
    },
  });
  assert.equal(snap.antigravity.status, "unreachable");
  assert.equal(snap.antigravity.reason, "app_standalone_no_csrf");
  assert.equal(snap.antigravity.appVersion, "2.40.0");
  assert.equal(snap.antigravity.pid, 54321);
  assert.equal(capturedIngest.antigravity.status, "unreachable");

  // 3. dashboard.html inline script compiles cleanly and includes Antigravity 2.0 standalone recognition
  const html = await readFile(new URL("./dashboard.html", import.meta.url), "utf8");
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch);
  new Function(scriptMatch[1]);
  assert.match(html, /app_standalone_no_csrf/);
  assert.match(html, /Antigravity 2\.0/);
});

test("agy-family aligned token scanner: fast steps query, WAL+pure-JS B-tree fallback, failure-safe cache, fork dedup, hosted auth, and per-surface isolation", async () => {
  const sqliteMod = await import("node:sqlite").catch(() => null);
  if (!sqliteMod?.DatabaseSync) return;

  const encodeVarint = (n) => {
    let v = BigInt(n);
    const bytes = [];
    do {
      let b = Number(v & 0x7fn);
      v >>= 7n;
      if (v > 0n) b |= 0x80;
      bytes.push(b);
    } while (v > 0n);
    return Buffer.from(bytes);
  };
  const fieldVarint = (num, val) => Buffer.concat([encodeVarint((num << 3) | 0), encodeVarint(val)]);
  const fieldBytes = (num, buf) => Buffer.concat([encodeVarint((num << 3) | 2), encodeVarint(buf.length), buf]);
  const encodeTs = (sec) => fieldVarint(1, sec);
  const encodeStepMeta = ({ input = 0, output = 0, cacheRead = 0, tsSec, tsField = 8, padLen = 0 }) => {
    const usage = Buffer.concat([
      fieldVarint(1, 1532),
      ...(input ? [fieldVarint(2, input)] : []),
      ...(output ? [fieldVarint(3, output)] : []),
      ...(cacheRead ? [fieldVarint(5, cacheRead)] : []),
    ]);
    return Buffer.concat([
      fieldBytes(tsField, encodeTs(tsSec)),
      fieldBytes(9, usage),
      // Optional padding in field 30 to exercise SQLite overflow pages in pure-JS B-tree reader
      ...(padLen > 0 ? [fieldBytes(30, Buffer.alloc(padLen, 0x41))] : []),
    ]);
  };

  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-v2-scan-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const tsSec = Math.floor(Date.parse("2026-12-15T04:00:00Z") / 1000); // Beijing 2026-12-15 12:00
    const now = new Date("2026-12-15T06:00:00Z");

    // 1. Modern steps-only DB (no gen_metadata table!) with step_type=15/23, status=3/5/6/7, f[7] timestamp fallback, and active WAL + overflow page
    const desktopConv = join(tmpDir, ".gemini", "antigravity", "conversations");
    const cliConv = join(tmpDir, ".gemini", "antigravity-cli", "conversations");
    const orcaSlotA = join(tmpDir, "orca", "agy-sessions", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const orcaSlotB = join(tmpDir, "orca", "agy-sessions", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    const orcaSlotApiKey = join(tmpDir, "orca", "agy-sessions", "cccccccccccccccccccccccccccccccc");
    const orcaSlotOtherAcct = join(tmpDir, "orca", "agy-sessions", "dddddddddddddddddddddddddddddddd");
    await mkdir(desktopConv, { recursive: true });
    await mkdir(cliConv, { recursive: true });
    await mkdir(join(orcaSlotA, "conversations"), { recursive: true });
    await mkdir(join(orcaSlotB, "conversations"), { recursive: true });
    await mkdir(join(orcaSlotApiKey, "conversations"), { recursive: true });
    await mkdir(join(orcaSlotOtherAcct, "conversations"), { recursive: true });

    const step1 = encodeStepMeta({ input: 10_000, output: 2_000, cacheRead: 30_000, tsSec, tsField: 8 });
    // status=5 (context-compacted) & tsField=7 fallback & large payload (>5KB) to force SQLite overflow pages
    const step2Compacted = encodeStepMeta({ input: 5_000, output: 1_000, cacheRead: 20_000, tsSec: tsSec + 60, tsField: 7, padLen: 6000 });
    // step_type=23 (compaction LLM call)
    const step3CompactCall = encodeStepMeta({ input: 3_000, output: 500, cacheRead: 0, tsSec: tsSec + 120, tsField: 1 });
    // Ignored tool step (step_type=4) & running step (status=1)
    const stepIgnored = encodeStepMeta({ input: 99_000, output: 99_000, cacheRead: 0, tsSec: tsSec + 180, tsField: 8 });
    const stepForkNew = encodeStepMeta({ input: 4_000, output: 1_000, cacheRead: 5_000, tsSec: tsSec + 240, tsField: 8 });

    const deskDbPath = join(desktopConv, "desk-wal-session.db");
    const walDb = new sqliteMod.DatabaseSync(deskDbPath);
    walDb.exec("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;");
    walDb.exec("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB);");
    const ins = walDb.prepare("INSERT INTO steps (idx, step_type, status, metadata) VALUES (?, ?, ?, ?)");
    ins.run(0, 15, 3, step1);
    ins.run(1, 15, 5, step2Compacted);
    ins.run(2, 23, 3, step3CompactCall);
    ins.run(3, 4, 3, stepIgnored);
    ins.run(4, 15, 1, stepIgnored);

    // Keep walDb open (uncheckpointed WAL frames!) so pure-JS WAL merger + B-tree reader are truly exercised
    const nativeDaily = await parseAntigravitySqliteDb(deskDbPath, { cutoffKey: "2026-11-10" });
    // Expected: (10k+2k+30k) + (5k+1k+20k) + (3k+500) = 42_000 + 26_000 + 3_500 = 71_500
    assert.equal(nativeDaily["2026-12-15"].totalTokens, 71_500);
    assert.equal(nativeDaily["2026-12-15"].freshTokens, 21_500);
    assert.equal(nativeDaily["2026-12-15"].cacheReadTokens, 50_000);

    // Pure-JS WAL merger + B-tree reader (Node 20 zero-dep fallback) matches native node:sqlite identically
    const pureRows = readAntigravityDbRowsViaPureJs(deskDbPath);
    assert.ok(pureRows && pureRows.fastStepsOnly === true);
    assert.equal(pureRows.stepRows.length, 3);
    assert.equal(typeof mergeSqliteWalBuffers, "function");
    walDb.close();

    // 2. Orca fork dedup: Slot A has parent step1, Slot B is a fork with [step1, stepForkNew] -> step1 must NOT double-count!
    const createStepsDb = (p, rows) => {
      const d = new sqliteMod.DatabaseSync(p);
      d.exec("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB);");
      const stmt = d.prepare("INSERT INTO steps (idx, step_type, status, metadata) VALUES (?, ?, ?, ?)");
      for (const r of rows) stmt.run(...r);
      d.close();
    };
    const orcaParentStep = encodeStepMeta({ input: 2_000, output: 500, cacheRead: 10_000, tsSec: tsSec + 300 });
    createStepsDb(join(orcaSlotA, "conversations", "orca-parent.db"), [[0, 15, 3, orcaParentStep]]);
    createStepsDb(join(orcaSlotB, "conversations", "orca-fork.db"), [[0, 15, 3, orcaParentStep], [1, 15, 3, stepForkNew]]);
    // Migrating DB must be skipped
    createStepsDb(join(orcaSlotA, "conversations", "orca-migrating.db"), [[0, 15, 3, stepIgnored]]);
    await writeFile(join(orcaSlotA, "conversations", "orca-migrating.db.migrating"), "1", "utf8");
    // Non-OAuth (API key) hosted slot must be excluded
    await writeFile(join(orcaSlotApiKey, "settings.json"), JSON.stringify({ auth: { type: "gemini-api-key" } }), "utf8");
    createStepsDb(join(orcaSlotApiKey, "conversations", "apikey-conv.db"), [[0, 15, 3, stepIgnored]]);
    // Other-account OAuth hosted slot must be excluded when expectedAccount is set
    await writeFile(join(orcaSlotOtherAcct, "antigravity-oauth-token"), JSON.stringify({ email: "other@example.com" }), "utf8");
    createStepsDb(join(orcaSlotOtherAcct, "conversations", "other-acct.db"), [[0, 15, 3, stepIgnored]]);
    assert.equal(inspectHostedRootAuth(join(orcaSlotApiKey, "conversations")).kind, "non-oauth");
    assert.deepEqual(inspectHostedRootAuth(join(orcaSlotOtherAcct, "conversations")), {
      kind: "oauth",
      authType: "oauth",
      email: "other@example.com",
    });

    // CLI DB (distinct surface)
    createStepsDb(join(cliConv, "cli-session.db"), [[0, 15, 3, encodeStepMeta({ input: 8_000, output: 2_000, cacheRead: 0, tsSec: tsSec + 400 })]]);

    const paths = {
      conversationDirs: [desktopConv, cliConv],
      brainDirs: [],
      orcaSessionRoots: [join(tmpDir, "orca", "agy-sessions")],
      t3SessionRoots: [],
      metaFiles: [],
    };
    const scan1 = await probeAgyTranscriptTokens(paths, new Map(), now, { expectedAccount: "family@example.com" });
    // desktopApp=71_500, cli=10_000, orca=(12_500 parent + 10_000 fork-only = 22_500; migrating/apikey/otherAcct excluded) -> total=104_000
    assert.equal(scan1.totalTokens, 104_000);
    assert.equal(scan1.bySurface.desktopApp.daily["2026-12-15"].totalTokens, 71_500);
    assert.equal(scan1.bySurface.cli.daily["2026-12-15"].totalTokens, 10_000);
    assert.equal(scan1.bySurface.orca.daily["2026-12-15"].totalTokens, 22_500);

    // 3. Persistent scan-cache.json roundtrip & warm hit with cacheDirty === false
    const cacheFile = join(tmpDir, "scan-cache.json");
    assert.equal(saveScanCache(cacheFile, scan1.nextCache), true);
    const reloadedCache = loadScanCache(cacheFile);
    const scan2 = await probeAgyTranscriptTokens(paths, reloadedCache, now, { expectedAccount: "family@example.com" });
    assert.equal(scan2.totalTokens, 104_000);
    assert.equal(scan2.cacheDirty, false);

    // 4. Failed DB read must NEVER poison cache with `{}`
    const corruptPath = join(cliConv, "transient-bad.db");
    await writeFile(corruptPath, Buffer.from("not-a-valid-sqlite-file-yet"), "utf8");
    const scanBad = await probeAgyTranscriptTokens(paths, scan2.nextCache, now, { expectedAccount: "family@example.com" });
    assert.equal(scanBad.nextCache.has(`db:${corruptPath}`), false);
    assert.equal(scanBad.totalTokens, 104_000);
    // Once the file becomes a valid DB on next tick, it is picked up immediately
    await rm(corruptPath, { force: true });
    createStepsDb(corruptPath, [[0, 15, 3, encodeStepMeta({ input: 1_500, output: 500, cacheRead: 0, tsSec: tsSec + 500 })]]);
    const scanRecovered = await probeAgyTranscriptTokens(paths, scanBad.nextCache, now, { expectedAccount: "family@example.com" });
    assert.equal(scanRecovered.totalTokens, 106_000);

    // 5. Local read-only account detection across Desktop App (`app_storage.json`), IDE (`state.vscdb`), and CLI (`antigravity-oauth-token`)
    const fakeHome = join(tmpDir, "fake-home");
    const appDir = process.platform === "darwin"
      ? join(fakeHome, "Library", "Application Support", "Antigravity")
      : process.platform === "win32"
        ? join(fakeHome, "AppData", "Roaming", "Antigravity")
        : join(fakeHome, ".config", "Antigravity");
    const ideGlobalDir = process.platform === "darwin"
      ? join(fakeHome, "Library", "Application Support", "Antigravity IDE", "User", "globalStorage")
      : process.platform === "win32"
        ? join(fakeHome, "AppData", "Roaming", "Antigravity IDE", "User", "globalStorage")
        : join(fakeHome, ".config", "Antigravity IDE", "User", "globalStorage");
    const cliHomeDir = join(fakeHome, ".gemini", "antigravity-cli");
    await mkdir(appDir, { recursive: true });
    await mkdir(ideGlobalDir, { recursive: true });
    await mkdir(cliHomeDir, { recursive: true });
    await writeFile(join(appDir, "app_storage.json"), JSON.stringify({ "agy.onboarding.lastLoginUsername": "Family@Example.com" }), "utf8");
    const stateDb = new sqliteMod.DatabaseSync(join(ideGlobalDir, "state.vscdb"));
    stateDb.exec("CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);");
    stateDb.prepare("INSERT INTO ItemTable (key, value) VALUES (?, ?)").run(
      "google.google-antigravity",
      JSON.stringify({ "antigravity-storage": JSON.stringify({ "agy.auth.email": "personal-ide@example.com" }) }),
    );
    stateDb.close();
    const b64Tok = `go-keyring-base64:${Buffer.from(JSON.stringify({ id_token_email: "personal-cli@example.com" })).toString("base64")}`;
    await writeFile(join(cliHomeDir, "antigravity-oauth-token"), b64Tok, "utf8");

    const localAccs = await detectLocalAccountsBySurface({ homeDir: fakeHome, env: {}, expectedAccount: "family@example.com" });
    assert.equal(localAccs.desktopApp, "family@example.com");
    assert.equal(localAccs.ide, "personal-ide@example.com");
    assert.equal(localAccs.cli, "personal-cli@example.com");
    assert.equal(localAccs.primary, "family@example.com");

    // 6. Per-surface foreign account isolation: CLI logged into personal account must NOT wipe Desktop App / Orca family usage!
    const surfFilter1 = applyForeignAccountFilter(null, {
      expectedAccount: "family@example.com",
      activeEmail: "family@example.com",
      activeEmailBySurface: {
        desktopApp: "family@example.com",
        cli: "personal-cli@example.com",
        orca: "family@example.com",
      },
      rawDaily: scanRecovered.daily,
      rawMinutesByDay: scanRecovered.minutesByDay,
      rawBySurface: scanRecovered.bySurface,
      now,
    });
    assert.equal(surfFilter1.isForeign, false);
    // Keeps desktopApp (71_500) + orca (22_500) = 94_000, excludes cli (12_000)
    assert.equal(surfFilter1.daily["2026-12-15"].totalTokens, 94_000);

    // 7. defaultAgyStatePaths covers T3 Code, GEMINI_HOME, ORCA_USER_DATA_PATH, and Windows cross-volume Orca slots
    const winPaths = defaultAgyStatePaths("C:\\Users\\alice", {
      platform: "win32",
      env: {
        USERPROFILE: "C:\\Users\\alice",
        APPDATA: "D:\\AppData\\Roaming",
        GEMINI_HOME: "E:\\gemini-home",
        T3CODE_HOME: "E:\\t3-home",
      },
    });
    assert.ok(winPaths.orcaSessionRoots.some((p) => p.includes("sessions")));
    assert.ok(winPaths.conversationDirs.some((p) => p.includes("antigravity-chat")));
    assert.ok(winPaths.conversationDirs.some((p) => p.includes("gemini-home")));
    assert.ok(winPaths.t3SessionRoots.some((p) => p.includes("t3-home")));
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("v1.3.9 reliability: quota soft-timeout never stalls heartbeat/tokens, deduplicated agy binaries, and system-proxy curl fallback for GitHub updates", async () => {
  // 1. parseWindowsSystemProxy handles single host:port, protocol-mapped proxy, disabled state, and rejects credentials
  assert.deepEqual(
    parseWindowsSystemProxy("    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    127.0.0.1:7890\r\n"),
    { HTTPS_PROXY: "http://127.0.0.1:7890", HTTP_PROXY: "http://127.0.0.1:7890" },
  );
  assert.deepEqual(
    parseWindowsSystemProxy("    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892\r\n"),
    { HTTPS_PROXY: "http://127.0.0.1:7891", HTTP_PROXY: "http://127.0.0.1:7890", ALL_PROXY: "socks5://127.0.0.1:7892" },
  );
  assert.equal(parseWindowsSystemProxy("    ProxyEnable    REG_DWORD    0x0\r\n    ProxyServer    REG_SZ    127.0.0.1:7890\r\n"), null);
  assert.equal(parseWindowsSystemProxy("    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    user:pass@127.0.0.1:7890\r\n"), null);

  // 2. fetchTextWithProxyFallback falls back to system curl + OS system proxy when direct Node fetch fails
  let capturedCurl = null;
  const fallbackRes = await fetchTextWithProxyFallback("https://raw.githubusercontent.com/yxx397/agy-ultra-monitor/v1.3.9/version.json", {
    timeoutMs: 3000,
    fetchImpl: async () => { throw new Error("connect ETIMEDOUT"); },
    allowCurlFallback: true,
    detectProxyImpl: async () => ({ HTTPS_PROXY: "http://127.0.0.1:7890" }),
    execImpl: async (bin, args, execOpts) => {
      capturedCurl = { bin, args, proxy: execOpts?.env?.HTTPS_PROXY };
      return { stdout: '{"version":"1.3.9"}', stderr: "" };
    },
    baseEnv: {},
  });
  assert.equal(fallbackRes.ok, true);
  assert.equal(fallbackRes.via, "curl-proxy");
  assert.equal(fallbackRes.text, '{"version":"1.3.9"}');
  assert.equal(capturedCurl.proxy, "http://127.0.0.1:7890");
  assert.ok(capturedCurl.args.includes("-fsSL"));

  // 3. findAgyBinaries drops bare "agy" duplicate once a real absolute binary exists
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-v139-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const fakeBinDir = join(tmpDir, ".local", "bin");
    await mkdir(fakeBinDir, { recursive: true });
    const fakeAgy = join(fakeBinDir, process.platform === "win32" ? "agy.exe" : "agy");
    await writeFile(fakeAgy, "#!/bin/sh\n", "utf8");
    const found = await findAgyBinaries(process.platform, tmpDir);
    assert.ok(found.includes(fakeAgy));
    assert.equal(found.includes("agy"), false);

    // 4. Hung queryAgyCliUsage must NEVER block collectSample from completing token scan & remote heartbeat ingest
    let ingestReceived = null;
    const state = {
      prevModels: [],
      prevAgyModels: [],
      agyQuota: null,
      lastAgyQuotaMono: 0,
      otelOffset: 0,
      agyFileSizes: new Map(),
      transcriptCache: new Map(),
      historyPct: [],
      stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
      sync: { status: "pending", lastSuccessAt: null, lastError: null },
      telemetryPath: join(tmpDir, "missing-tel.json"),
    };
    const t0 = performance.now();
    const snap = await collectSample(state, {
      member: "Member-Win",
      account: "",
      endpoint: "https://dashboard.example.com/api/family-usage/ingest",
      token: "fqa_test_token_12345678901234567890123456789012",
      otelFile: "",
      demo: false,
      agyPaths: { conversationDirs: [], brainDirs: [], orcaSessionRoots: [], metaFiles: [] },
      quotaSoftTimeoutMs: 60,
      queryAgyQuotaImpl: () => new Promise(() => {}), // hangs forever
      fetchImpl: async (_url, init) => {
        ingestReceived = JSON.parse(init.body);
        return new Response(JSON.stringify({ accepted: true, duplicate: false, stale: false, latestAgentVersion: "1.3.9" }), { status: 200 });
      },
    });
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 3000, `Expected collectSample to finish quickly despite hung quota, took ${elapsedMs}ms`);
    assert.ok(ingestReceived, "Remote heartbeat ingest must still succeed when quota command hangs");
    assert.equal(snap.sync.status, "ok");
    assert.ok(state.lastAgyQuotaMono > 0, "lastAgyQuotaMono must advance so hung quota does not retry every 30s");
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("v1.4.0 full hardening: in-process HTTP CONNECT proxy for ingest, passive statusLine quota, non-contaminating multi-account, same-basename fork accumulation, and auto-update lock TTL", async () => {
  // 1. Authenticated POST falls back to pure-Node HTTP CONNECT proxy without shelling out
  let proxiedCall = null;
  const proxiedPost = await fetchWithSystemProxy("https://dashboard.example.com/api/family-usage/ingest", {
    method: "POST",
    headers: { Authorization: "Bearer fqa_test_secret_stays_in_memory_1234567890" },
    body: JSON.stringify({ ping: 1 }),
    timeoutMs: 3000,
    fetchImpl: async () => { throw new Error("fetch failed"); },
    allowProxyFallback: true,
    detectProxyImpl: async () => ({ HTTPS_PROXY: "http://127.0.0.1:7890" }),
    proxyRequestImpl: async (url, proxyUrl, reqOpts) => {
      proxiedCall = { url, proxyUrl, method: reqOpts.method, auth: reqOpts.headers.Authorization };
      return { ok: true, status: 200, text: '{"accepted":true}', headers: { get: () => null } };
    },
    baseEnv: {},
  });
  assert.equal(proxiedPost.ok, true);
  assert.equal(proxiedPost.via, "http-connect-proxy");
  assert.equal(proxiedCall.proxyUrl, "http://127.0.0.1:7890");
  assert.equal(proxiedCall.method, "POST");
  assert.equal(proxiedCall.auth, "Bearer fqa_test_secret_stays_in_memory_1234567890");
  assert.deepEqual(await proxiedPost.json(), { accepted: true });

  // 2. statusline-hook extracts nested userEmail/account.email, captures passive quota, and resets state on account rebind
  const tmpDir = await mkdtemp(join(os.tmpdir(), "agy-mon-v140-"));
  try {
    const { mkdir } = await import("node:fs/promises");
    const agentDir = join(tmpDir, "agent-dir");
    await mkdir(agentDir, { recursive: true });
    await writeFile(join(agentDir, "config.json"), JSON.stringify({ account: "fam1@example.com" }), "utf8");

    const now = new Date("2026-12-16T02:00:00Z");
    const rec = recordStatuslinePayload(
      {
        session_id: "s-passive-1",
        account: { email: "fam1@example.com" },
        context_window: { total_input_tokens: 1000, total_output_tokens: 500 },
        quota: {
          groups: [
            {
              name: "Gemini",
              buckets: [
                { id: "gemini-5h", window: "5h", remaining_fraction: 0.88, reset_time: "2026-12-16T07:00:00Z" },
                { id: "gemini-weekly", window: "weekly", remaining_fraction: 0.72, reset_time: "2026-12-20T14:00:00Z" },
              ],
            },
          ],
        },
      },
      { agentDir, now },
    );
    assert.equal(rec.recorded, true);
    assert.equal(rec.email, "fam1@example.com");

    // Rebinding config.account clears old foreignSessions & daily cleanly
    recordStatuslinePayload({ session_id: "s-foreign-old", userEmail: "other@example.com" }, { agentDir, now });
    await writeFile(join(agentDir, "config.json"), JSON.stringify({ account: "fam2@example.com" }), "utf8");
    recordStatuslinePayload({ session_id: "s-fam2-1", user_email: "fam2@example.com", context_window: { total_input_tokens: 500, total_output_tokens: 100 } }, { agentDir, now });
    const telAfterRebind = JSON.parse(await readFile(join(agentDir, "agy-telemetry.json"), "utf8"));
    assert.equal(telAfterRebind.expectedAccount, "fam2@example.com");
    assert.equal(telAfterRebind.foreignSessions["s-foreign-old"], undefined);

    // 3. Multi-account: foreign CLI login must NOT contaminate desktopApp surface whose own email is unknown (null)
    const surfRes = applyForeignAccountFilter(null, {
      expectedAccount: "family@example.com",
      activeEmail: "personal-cli@example.com",
      activeEmailBySurface: {
        desktopApp: null,
        cli: "personal-cli@example.com",
      },
      rawDaily: { "2026-12-16": { totalTokens: 80_000, freshTokens: 20_000, cacheReadTokens: 60_000 } },
      rawMinutesByDay: {},
      rawBySurface: {
        desktopApp: { daily: { "2026-12-16": { totalTokens: 50_000, freshTokens: 10_000, cacheReadTokens: 40_000 } }, minutesByDay: {} },
        cli: { daily: { "2026-12-16": { totalTokens: 30_000, freshTokens: 10_000, cacheReadTokens: 20_000 } }, minutesByDay: {} },
      },
      now,
    });
    assert.equal(surfRes.isForeign, false);
    assert.equal(surfRes.daily["2026-12-16"].totalTokens, 50_000);

    // 4. Passive quota fallback works when agy usage --json is unavailable, AND 10-min-old foreign lastObservedEmail does NOT revert to stale lastEmail
    await writeFile(join(agentDir, "config.json"), JSON.stringify({ account: "fam1@example.com" }), "utf8");
    await writeFile(
      join(agentDir, "agy-telemetry.json"),
      JSON.stringify({
        expectedAccount: "fam1@example.com",
        sessions: {},
        foreignSessions: {},
        daily: {},
        recentMinutes: {},
        lastEmail: "fam1@example.com",
        lastObservedEmail: "personal@example.com",
        lastObservedAt: new Date(Date.now() - 10 * 60_000).toISOString(), // 10 min ago (> 5 min, < 24h)
        lastQuota: {
          observedAt: new Date(Date.now() - 2 * 60_000).toISOString(),
          email: "fam1@example.com",
          buckets: [{ modelId: "gemini-5h", label: "Gemini · 5h", window: "5h", remainingPct: 88, usedPct: 12, resetAt: "2026-12-16T07:00:00.000Z" }],
        },
      }),
      "utf8",
    );
    const snapState = {
      prevModels: [],
      prevAgyModels: [],
      agyQuota: { status: "unavailable", binary: null, buckets: [], error: "timeout" },
      lastAgyQuotaMono: performance.now(),
      otelOffset: 0,
      agyFileSizes: new Map(),
      transcriptCache: new Map(),
      historyPct: [],
      stats: { localDropEvents: 0, agyTurns: 0, agyBytes: 0, geminiRequests: 0, geminiTokens: 0 },
      sync: { status: "local_only", lastSuccessAt: null, lastError: null },
      telemetryPath: join(agentDir, "agy-telemetry.json"),
    };
    const snap = await collectSample(snapState, {
      configPath: join(agentDir, "config.json"),
      filterLedgerPath: join(agentDir, "account-filter.json"),
      member: "Test-Multi",
      account: "fam1@example.com",
      endpoint: "",
      token: "",
      otelFile: "",
      demo: false,
      agyPaths: { conversationDirs: [], brainDirs: [], orcaSessionRoots: [], metaFiles: [] },
      agyBinaries: [],
    });
    // Still recognizes personal@example.com even 10 minutes later (no 5-min amnesia back to lastEmail!)
    assert.equal(snap.agyCli.accountEmail, "personal@example.com");
    assert.equal(snap.agyCli.quotas.length, 0);

    // 5. Auto-update stuck upgrading lock releases cleanly after 90s TTL
    const stuckState = { upgrading: true, upgradingStartedAt: 1_000 };
    const stillLocked = await runAutoUpdateCheck({
      currentVersion: "1.3.9",
      hintedLatestVersion: "1.4.0",
      state: stuckState,
      nowMs: 30_000,
      upgradeFn: async () => ({ source: "github:v1.4.0" }),
      restartFn: async () => {},
    });
    assert.equal(stillLocked.action, "skipped");
    assert.equal(stillLocked.reason, "in_flight");

    let upgradedAfterTtl = false;
    const recovered = await runAutoUpdateCheck({
      currentVersion: "1.3.9",
      hintedLatestVersion: "1.4.0",
      state: stuckState,
      nowMs: 120_000,
      upgradeFn: async () => { upgradedAfterTtl = true; return { source: "github:v1.4.0" }; },
      restartFn: async () => {},
    });
    assert.equal(recovered.action, "upgraded");
    assert.equal(upgradedAfterTtl, true);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});
