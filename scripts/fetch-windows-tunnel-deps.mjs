#!/usr/bin/env node
// Fetches, verifies (SHA-256), and stages pinned Windows tunnel sidecar dependencies
// (`mihomo.exe` and `wintun.dll`) plus GPLv3 notice (`THIRD_PARTY_LICENSES/mihomo-GPLv3.txt`).
//
// Usage:
//   node scripts/fetch-windows-tunnel-deps.mjs [--out-dir DIR] [--github-env PATH]
//   node scripts/fetch-windows-tunnel-deps.mjs --self-test
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..');
const LICENSE_SRC = join(REPO_ROOT, 'THIRD_PARTY_LICENSES', 'mihomo-GPLv3.txt');

export const PINNED_DEPS = Object.freeze({
  mihomo: Object.freeze({
    name: 'MetaCubeX/mihomo',
    version: 'v1.19.35',
    url: 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip',
    archiveSha256: 'ef7dd4dfd66a3c0f89325b6a69a946ca0962f5419c2e35df70d64647cde5dc6a',
    zipEntry: 'mihomo-windows-amd64-compatible.exe',
    outName: 'mihomo.exe',
    binarySha256: 'c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27',
    envVar: 'ZASTAVA_MIHOMO_SHA256',
  }),
  wintun: Object.freeze({
    name: 'WireGuard Wintun',
    version: '0.14.1',
    url: 'https://www.wintun.net/builds/wintun-0.14.1.zip',
    archiveSha256: '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
    zipEntry: join('wintun', 'bin', 'amd64', 'wintun.dll'),
    outName: 'wintun.dll',
    binarySha256: 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
    envVar: 'ZASTAVA_WINTUN_SHA256',
  }),
});

export function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function sha256File(filePath) {
  return sha256Buffer(readFileSync(filePath));
}

export function verifySha256(filePath, expectedHex, label) {
  const actual = sha256File(filePath);
  const want = expectedHex.toLowerCase();
  if (actual !== want) {
    throw new Error(`SHA-256 mismatch for ${label} (${filePath}): expected ${want}, got ${actual}`);
  }
  return actual;
}

function extractZip(zipPath, destDir) {
  mkdirSync(destDir, { recursive: true });
  if (process.platform === 'win32') {
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `Expand-Archive -LiteralPath '${zipPath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`,
      ],
      { stdio: 'inherit' },
    );
    return;
  }
  execFileSync('unzip', ['-oq', zipPath, '-d', destDir], { stdio: 'inherit' });
}

async function downloadFile(url, destPath) {
  const res = await fetch(url, {
    headers: { 'User-Agent': 'zastava-ci-fetch/1.0' },
    redirect: 'follow',
  });
  if (!res.ok) {
    throw new Error(`Failed to download ${url}: HTTP ${res.status} ${res.statusText}`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  writeFileSync(destPath, buf);
}

function parseArgs(argv) {
  const args = {
    outDir: join(process.env.RUNNER_TEMP || tmpdir(), 'tunnel-resources'),
    githubEnv: null,
    selfTest: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--self-test') {
      args.selfTest = true;
    } else if (a === '--out-dir') {
      args.outDir = argv[++i];
      if (!args.outDir) throw new Error('--out-dir requires a value');
    } else if (a === '--github-env') {
      args.githubEnv = argv[++i];
      if (!args.githubEnv) throw new Error('--github-env requires a value');
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return args;
}

function runSelfTest() {
  const shaRe = /^[0-9a-f]{64}$/;
  for (const [key, dep] of Object.entries(PINNED_DEPS)) {
    assert.ok(dep.url.startsWith('https://'), `${key} url must be https`);
    assert.ok(!dep.url.includes('/latest/'), `${key} url must be pinned, not /latest/`);
    assert.match(dep.archiveSha256, shaRe, `${key} archiveSha256 must be 64-char hex`);
    assert.match(dep.binarySha256, shaRe, `${key} binarySha256 must be 64-char hex`);
  }
  assert.ok(existsSync(LICENSE_SRC), `Missing license file: ${LICENSE_SRC}`);

  const tempDir = mkdtempSync(join(tmpdir(), 'zastava-fetch-selftest-'));
  try {
    const sample = join(tempDir, 'sample.bin');
    writeFileSync(sample, 'zastava-sha256-test');
    const expected = sha256Buffer(Buffer.from('zastava-sha256-test'));
    assert.equal(verifySha256(sample, expected.toUpperCase(), 'sample'), expected);
    assert.throws(
      () => verifySha256(sample, '0'.repeat(64), 'sample'),
      /SHA-256 mismatch/,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
  console.log('fetch-windows-tunnel-deps.mjs --self-test: OK');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.selfTest) {
    runSelfTest();
    return;
  }

  if (!existsSync(LICENSE_SRC)) {
    throw new Error(`Missing required license notice: ${LICENSE_SRC}`);
  }

  const outDir = resolve(args.outDir);
  mkdirSync(outDir, { recursive: true });

  const workDir = mkdtempSync(join(tmpdir(), 'zastava-tunnel-deps-'));
  try {
    const envLines = [];
    for (const [key, dep] of Object.entries(PINNED_DEPS)) {
      const zipPath = join(workDir, `${key}.zip`);
      const extractDir = join(workDir, `${key}-extract`);
      console.log(`Downloading ${dep.name} ${dep.version} from ${dep.url}...`);
      await downloadFile(dep.url, zipPath);
      verifySha256(zipPath, dep.archiveSha256, `${key} archive`);
      extractZip(zipPath, extractDir);

      const extractedBin = join(extractDir, dep.zipEntry);
      if (!existsSync(extractedBin)) {
        throw new Error(`Expected entry '${dep.zipEntry}' not found in ${key} archive`);
      }
      const verifiedHex = verifySha256(extractedBin, dep.binarySha256, `${key} binary (${dep.outName})`);
      const destBin = join(outDir, dep.outName);
      copyFileSync(extractedBin, destBin);
      console.log(`Verified & staged ${dep.outName} (SHA-256: ${verifiedHex})`);
      envLines.push(`${dep.envVar}=${verifiedHex}`);
    }

    const licenseOutDir = join(outDir, 'THIRD_PARTY_LICENSES');
    mkdirSync(licenseOutDir, { recursive: true });
    copyFileSync(LICENSE_SRC, join(licenseOutDir, 'mihomo-GPLv3.txt'));
    console.log(`Staged THIRD_PARTY_LICENSES/mihomo-GPLv3.txt -> ${licenseOutDir}`);

    if (args.githubEnv) {
      appendFileSync(args.githubEnv, `${envLines.join('\n')}\n`, 'utf8');
      console.log(`Appended ${envLines.length} env vars to ${args.githubEnv}`);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err?.stack || String(err));
    process.exit(1);
  });
}
