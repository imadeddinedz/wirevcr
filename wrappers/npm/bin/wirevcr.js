#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const PKG = require("../package.json");
const REPO = process.env.WIREVCR_REPO || "imadeddinedz/wirevcr";
const VERSION = process.env.WIREVCR_VERSION || `v${PKG.version}`;

function detectTarget() {
  const isAndroid =
    process.platform === "android" ||
    Boolean(process.env.ANDROID_ROOT) ||
    Boolean(process.env.TERMUX_VERSION);

  let goOS;
  if (isAndroid) {
    goOS = "android";
  } else if (process.platform === "linux") {
    goOS = "linux";
  } else if (process.platform === "darwin") {
    goOS = "darwin";
  } else if (process.platform === "win32") {
    goOS = "windows";
  } else {
    throw new Error(`Unsupported platform: ${process.platform}`);
  }

  let goArch;
  if (process.arch === "x64") {
    goArch = "amd64";
  } else if (process.arch === "arm64") {
    goArch = "arm64";
  } else {
    throw new Error(`Unsupported CPU architecture: ${process.arch}`);
  }

  if (goOS === "windows" && goArch === "arm64") {
    goArch = "amd64";
  }
  return { goOS, goArch, ext: goOS === "windows" ? ".zip" : ".tar.gz", exe: goOS === "windows" ? "wirevcr.exe" : "wirevcr" };
}

function findInPath(exeName) {
  const pathEnv = process.env.PATH || "";
  const sep = process.platform === "win32" ? ";" : ":";
  const selfReal = fs.realpathSync(__filename);
  for (const dir of pathEnv.split(sep)) {
    if (!dir) continue;
    const candidate = path.join(dir, exeName);
    try {
      const st = fs.statSync(candidate);
      if (st.isFile() && fs.realpathSync(candidate) !== selfReal) {
        return candidate;
      }
    } catch {
      // ignore missing path entries
    }
  }
  return null;
}

async function fetchBuffer(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} downloading ${url}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

async function ensureBinary() {
  if (process.env.WIREVCR_BIN) {
    return process.env.WIREVCR_BIN;
  }
  const { goOS, goArch, ext, exe } = detectTarget();
  const tag = VERSION.startsWith("v") ? VERSION : `v${VERSION}`;
  const verNoV = tag.slice(1);

  const pathMatch = findInPath(exe);
  if (pathMatch && process.env.WIREVCR_FORCE_DOWNLOAD !== "1") {
    return pathMatch;
  }

  const cacheDir = path.join(os.homedir(), ".cache", "wirevcr", "npm", tag, `${goOS}_${goArch}`);
  const binPath = path.join(cacheDir, exe);
  if (fs.existsSync(binPath)) {
    return binPath;
  }

  fs.mkdirSync(cacheDir, { recursive: true });
  const archive = `wirevcr_${verNoV}_${goOS}_${goArch}${ext}`;
  const baseUrl = `https://github.com/${REPO}/releases/download/${tag}`;

  const [archiveBytes, checksumText] = await Promise.all([
    fetchBuffer(`${baseUrl}/${archive}`),
    fetchBuffer(`${baseUrl}/checksums.txt`).then((b) => b.toString("utf8")),
  ]);

  let expected = null;
  for (const line of checksumText.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 2 && parts[1] === archive) {
      expected = parts[0].toLowerCase();
      break;
    }
  }
  if (!expected) {
    throw new Error(`Checksum entry missing for ${archive}`);
  }

  const actual = crypto.createHash("sha256").update(archiveBytes).digest("hex").toLowerCase();
  if (actual !== expected) {
    throw new Error(`SHA-256 mismatch for ${archive}: expected ${expected}, got ${actual}`);
  }

  const archivePath = path.join(cacheDir, archive);
  fs.writeFileSync(archivePath, archiveBytes);
  try {
    if (goOS === "windows") {
      const ps = spawnSync(
        "powershell",
        ["-NoProfile", "-Command", `Expand-Archive -Path '${archivePath}' -DestinationPath '${cacheDir}' -Force`],
        { stdio: "inherit" }
      );
      if (ps.status !== 0) throw new Error("Expand-Archive failed");
    } else {
      const untar = spawnSync("tar", ["-xzf", archivePath, "-C", cacheDir], { stdio: "inherit" });
      if (untar.status !== 0) throw new Error("tar extraction failed");
      fs.chmodSync(binPath, 0o755);
    }
  } finally {
    fs.rmSync(archivePath, { force: true });
  }
  return binPath;
}

ensureBinary()
  .then((binPath) => {
    const child = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
    if (child.error) {
      console.error(`wirevcr launch error: ${child.error.message}`);
      process.exit(1);
    }
    process.exit(child.status === null ? 1 : child.status);
  })
  .catch((err) => {
    console.error(`wirevcr wrapper error: ${err.message}`);
    process.exit(1);
  });
