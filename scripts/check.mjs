import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const jsFiles = [
  "probe.mjs",
  "agent.mjs",
  "install.mjs",
  "statusline-hook.mjs",
  "agent.test.mjs",
  "scripts/check.mjs",
];

// 1. Node syntax check on all JS files
for (const file of jsFiles) {
  execFileSync(process.execPath, ["--check", join(root, file)], { stdio: "inherit" });
}

// 2. Verify zero third-party dependencies & version consistency
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const ver = JSON.parse(readFileSync(join(root, "version.json"), "utf8"));
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  throw new Error("Zero-dependency policy violated: package.json contains dependencies");
}
if (pkg.devDependencies && Object.keys(pkg.devDependencies).length > 0) {
  throw new Error("Zero-dependency policy violated: package.json contains devDependencies");
}
if (pkg.version !== ver.version) {
  throw new Error(`Version mismatch: package.json (${pkg.version}) !== version.json (${ver.version})`);
}

// 3. Verify all runtime imports use only node:* or relative ./ paths
const runtimeFiles = ["probe.mjs", "agent.mjs", "install.mjs", "statusline-hook.mjs"];
const importRe = /(?:import|from)\s+["']([^"']+)["']/g;
for (const file of runtimeFiles) {
  const src = readFileSync(join(root, file), "utf8");
  for (const match of src.matchAll(importRe)) {
    const spec = match[1];
    if (!spec.startsWith("node:") && !spec.startsWith("./") && !spec.startsWith("../")) {
      throw new Error(`Disallowed external import "${spec}" in ${file}`);
    }
  }
}

// 4. Privacy, secret & strict external-domain allowlist scan across tracked source/doc files
const forbiddenPatterns = [
  { name: "real consumer email", re: /[a-zA-Z0-9._%+-]+@(?:gmail|qq|163|126|icloud|outlook|hotmail|yahoo)\.com\b/i },
  { name: "real device bearer token", re: /\bfqa_(?!test_|keep_)[a-zA-Z0-9_-]{32,}\b/ },
  { name: "real group pairing key", re: /\bfamj_(?!1234|test_)[a-zA-Z0-9_-]{24,}\b/ },
  { name: "real bundled pairing code", re: /\bagp_[a-zA-Z0-9_-]{32,}\b/ },
  { name: "private key block", re: /-----BEGIN [A-Z ]+PRIVATE KEY-----/ },
  { name: "personal macOS home path", re: /\/Users\/(?!alice\b|John\b)[a-zA-Z0-9._-]+\b/ },
];

const allowedHosts = new Set([
  "github.com",
  "api.github.com",
  "raw.githubusercontent.com",
  "img.shields.io",
  "nodejs.org",
  "www.apple.com",
  "127.0.0.1",
  "localhost",
  "example.com",
  "dashboard.example.com",
  "your-dashboard.example",
  "staging.example",
  "evil.example.com",
]);

const urlRe = /https?:\/\/([a-zA-Z0-9.-]+)/g;
const skipDirs = new Set([".git", "node_modules"]);
const textExts = new Set([".mjs", ".js", ".json", ".html", ".md", ".yml", ".yaml", ".txt"]);

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    if (skipDirs.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

for (const filePath of walk(root)) {
  const rel = filePath.slice(root.length + 1).replaceAll("\\", "/");
  if (rel === "scripts/check.mjs") continue;
  const dot = rel.lastIndexOf(".");
  const ext = dot >= 0 ? rel.slice(dot).toLowerCase() : "";
  if (!textExts.has(ext) && rel !== "LICENSE") continue;
  const content = readFileSync(filePath, "utf8");
  for (const rule of forbiddenPatterns) {
    if (rule.re.test(content)) {
      throw new Error(`Security/privacy scan failed (${rule.name}) in ${rel}`);
    }
  }
  for (const match of content.matchAll(urlRe)) {
    const host = match[1].toLowerCase();
    if (!allowedHosts.has(host)) {
      throw new Error(`Unauthorized external host "${host}" in ${rel}`);
    }
  }
}

console.log(`[check] OK: ${jsFiles.length} JS files syntax-checked, v${pkg.version} synced, 0 external deps, 0 leaks.`);
