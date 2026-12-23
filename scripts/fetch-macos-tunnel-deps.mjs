#!/usr/bin/env node
// Fetches, verifies (SHA-256), optionally combines (universal lipo) & signs pinned macOS
// `mihomo` sidecar dependency (`v1.19.35`) plus GPLv3 notice (`THIRD_PARTY_LICENSES/mihomo-GPLv3.txt`).
//
// Usage:
//   node scripts/fetch-macos-tunnel-deps.mjs [--arch arm64|x64|universal] [--out DIR] [--sign IDENTITY] [--github-env PATH]
//   node scripts/fetch-macos-tunnel-deps.mjs --self-test
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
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
import { gunzipSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..');
const LICENSE_SRC = join(REPO_ROOT, 'THIRD_PARTY_LICENSES', 'mihomo-GPLv3.txt');

export const PINNED_MACOS_DEPS = Object.freeze({
  version: 'v1.19.35',
  repo: 'MetaCubeX/mihomo',
  arm64: Object.freeze({
    asset: 'mihomo-darwin-arm64-v1.19.35.gz',
    url: 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-darwin-arm64-v1.19.35.gz',
    archiveSha256: '82964a173f0c8741e22cf361dd9b78da1e8840c02ec0a1af6b5aa849a684aed7',
    binarySha256: '059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05',
  }),
  x64: Object.freeze({
    asset: 'mihomo-darwin-amd64-v1.19.35.gz',
    url: 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-darwin-amd64-v1.19.35.gz',
    archiveSha256: 'ead02f9ad65da4d19419a28010c5b08196af80a7861bf947a8eb58682879c0b1',
    binarySha256: '83649fde02efe951e6256e67b657ee69784984480fe9c98710fc599a2ece1c7d',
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

export function normalizeArch(raw) {
  const v = String(raw || 'universal').trim().toLowerCase();
  if (v === 'arm64' || v === 'aarch64') return 'arm64';
  if (v === 'x64' || v === 'amd64' || v === 'x86_64') return 'x64';
  if (v === 'universal') return 'universal';
  throw new Error(`Unsupported --arch '${raw}'. Expected arm64, x64, or universal.`);
}

export function parseArgs(argv) {
  const args = {
    arch: 'universal',
    outDir: join(REPO_ROOT, '.ci-macos-tunnel-resources'),
    sign: null,
    githubEnv: null,
    selfTest: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--self-test') {
      args.selfTest = true;
    } else if (a === '--arch') {
      const val = argv[++i];
      if (!val) throw new Error('--arch requires a value');
      args.arch = normalizeArch(val);
    } else if (a === '--out' || a === '--out-dir') {
      const val = argv[++i];
      if (!val) throw new Error(`${a} requires a value`);
      args.outDir = val;
    } else if (a === '--sign') {
      if (i + 1 >= argv.length) throw new Error('--sign requires an identity value');
      args.sign = argv[++i];
    } else if (a === '--github-env') {
      const val = argv[++i];
      if (!val) throw new Error('--github-env requires a value');
      args.githubEnv = val;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return args;
}

export function buildManifest({ arch, signed, signIdentity, verifiedInputs, finalSha256 }) {
  return {
    name: PINNED_MACOS_DEPS.repo,
    version: PINNED_MACOS_DEPS.version,
    arch,
    signed,
    signIdentity: signed ? signIdentity : null,
    envVar: 'ZASTAVA_MIHOMO_SHA256',
    finalSha256,
    inputs: verifiedInputs,
    license: 'THIRD_PARTY_LICENSES/mihomo-GPLv3.txt',
  };
}

async function downloadBuffer(url) {
  const res = await fetch(url, {
    headers: { 'User-Agent': 'zastava-ci-fetch/1.0' },
    redirect: 'follow',
  });
  if (!res.ok) {
    throw new Error(`Failed to download ${url}: HTTP ${res.status} ${res.statusText}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

function codesignBinary(binPath, identity) {
  if (!identity) return false;
  if (identity === '-') {
    execFileSync('codesign', ['--force', '-s', '-', binPath], { stdio: 'inherit' });
    return true;
  }
  execFileSync(
    'codesign',
    ['--force', '--options', 'runtime', '--timestamp', '-s', identity, binPath],
    { stdio: 'inherit' },
  );
  return true;
}

function runSelfTest() {
  const shaRe = /^[0-9a-f]{64}$/;
  for (const key of ['arm64', 'x64']) {
    const dep = PINNED_MACOS_DEPS[key];
    assert.ok(dep.url.startsWith('https://'), `${key} url must be https`);
    assert.ok(!dep.url.includes('/latest/'), `${key} url must be pinned, not /latest/`);
    assert.ok(dep.url.includes(PINNED_MACOS_DEPS.version), `${key} url must contain pinned version`);
    assert.match(dep.archiveSha256, shaRe, `${key} archiveSha256 must be 64-char hex`);
    assert.match(dep.binarySha256, shaRe, `${key} binarySha256 must be 64-char hex`);
  }
  assert.notEqual(PINNED_MACOS_DEPS.arm64.archiveSha256, PINNED_MACOS_DEPS.x64.archiveSha256);
  assert.notEqual(PINNED_MACOS_DEPS.arm64.binarySha256, PINNED_MACOS_DEPS.x64.binarySha256);
  assert.ok(existsSync(LICENSE_SRC), `Missing license file: ${LICENSE_SRC}`);

  assert.deepEqual(
    parseArgs(['--arch', 'arm64', '--out', '/tmp/out', '--sign', '-']),
    { arch: 'arm64', outDir: '/tmp/out', sign: '-', githubEnv: null, selfTest: false },
  );
  assert.deepEqual(
    parseArgs(['--arch', 'amd64', '--out-dir', '/tmp/out2', '--github-env', '/tmp/env']),
    { arch: 'x64', outDir: '/tmp/out2', sign: null, githubEnv: '/tmp/env', selfTest: false },
  );
  assert.equal(normalizeArch('x86_64'), 'x64');
  assert.equal(normalizeArch('universal'), 'universal');
  assert.throws(() => parseArgs(['--arch', 'sparc']), /Unsupported --arch/);
  assert.throws(() => parseArgs(['--unknown']), /Unknown argument/);

  const tempDir = mkdtempSync(join(tmpdir(), 'zastava-macos-fetch-selftest-'));
  try {
    const sample = join(tempDir, 'mihomo');
    writeFileSync(sample, 'zastava-macos-sha256-test');
    const expected = sha256Buffer(Buffer.from('zastava-macos-sha256-test'));
    assert.equal(verifySha256(sample, expected.toUpperCase(), 'mihomo'), expected);
    assert.throws(() => verifySha256(sample, '0'.repeat(64), 'mihomo'), /SHA-256 mismatch/);

    const manifest = buildManifest({
      arch: 'universal',
      signed: true,
      signIdentity: '-',
      verifiedInputs: { arm64: PINNED_MACOS_DEPS.arm64.binarySha256 },
      finalSha256: expected,
    });
    assert.equal(manifest.envVar, 'ZASTAVA_MIHOMO_SHA256');
    assert.equal(manifest.finalSha256, expected);
    assert.equal(manifest.signed, true);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
  console.log('fetch-macos-tunnel-deps.mjs --self-test: OK');
}

async function fetchAndVerifyArch(key, workDir) {
  const dep = PINNED_MACOS_DEPS[key];
  console.log(`Downloading ${dep.asset} (${PINNED_MACOS_DEPS.version})...`);
  const gzBuf = await downloadBuffer(dep.url);
  const gzPath = join(workDir, dep.asset);
  writeFileSync(gzPath, gzBuf);
  verifySha256(gzPath, dep.archiveSha256, `${key} archive (${dep.asset})`);

  const binBuf = gunzipSync(gzBuf);
  const binPath = join(workDir, `mihomo-${key}`);
  writeFileSync(binPath, binBuf);
  chmodSync(binPath, 0o755);
  verifySha256(binPath, dep.binarySha256, `${key} binary`);
  return {
    binPath,
    info: {
      asset: dep.asset,
      archiveSha256: dep.archiveSha256,
      binarySha256: dep.binarySha256,
    },
  };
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
  const destBin = join(outDir, 'mihomo');

  const workDir = mkdtempSync(join(tmpdir(), 'zastava-macos-tunnel-deps-'));
  try {
    const verifiedInputs = {};
    if (args.arch === 'universal') {
      const arm = await fetchAndVerifyArch('arm64', workDir);
      const x64 = await fetchAndVerifyArch('x64', workDir);
      verifiedInputs.arm64 = arm.info;
      verifiedInputs.x64 = x64.info;
      execFileSync('lipo', ['-create', arm.binPath, x64.binPath, '-output', destBin], {
        stdio: 'inherit',
      });
    } else {
      const single = await fetchAndVerifyArch(args.arch, workDir);
      verifiedInputs[args.arch] = single.info;
      copyFileSync(single.binPath, destBin);
    }
    chmodSync(destBin, 0o755);

    const signed = codesignBinary(destBin, args.sign);
    const finalSha256 = sha256File(destBin);

    const licenseOutDir = join(outDir, 'THIRD_PARTY_LICENSES');
    mkdirSync(licenseOutDir, { recursive: true });
    copyFileSync(LICENSE_SRC, join(licenseOutDir, 'mihomo-GPLv3.txt'));

    const manifest = buildManifest({
      arch: args.arch,
      signed,
      signIdentity: args.sign,
      verifiedInputs,
      finalSha256,
    });
    writeFileSync(join(outDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    if (args.githubEnv) {
      appendFileSync(args.githubEnv, `ZASTAVA_MIHOMO_SHA256=${finalSha256}\n`, 'utf8');
    }
    console.log(`ZASTAVA_MIHOMO_SHA256=${finalSha256}`);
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
