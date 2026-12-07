#!/usr/bin/env node
/**
 * surfcore-pack-dev.mjs
 * Zero-dependency strict ZIP packager & offline validator for SurfCore
 * Extension Packs (surfcore.extension-entry/1, surfcore.capabilities/2,
 * surfcore.reflex-bundle/1) and Kernel Packs (surfcore.kernel/1).
 *
 * Guarantees deterministic, zero-gap, UTF-8, Unix-regular-file ZIP archives
 * that pass SurfCore's kernel/store/zip.js + tools/extension-inspect.mjs.
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

/* ── CRC32 (IEEE 802.3) ─────────────────────────────────────────────── */
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function sha256Hex(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

/* ── Strict Zero-Gap Deterministic ZIP Writer ───────────────────────── */
// Fixed DOS timestamp: 2026-12-08 00:00:00 (deterministic reproducible builds)
const FIXED_DOS_TIME = 0x0000;
const FIXED_DOS_DATE = ((2026 - 1980) << 9) | (12 << 5) | 8;
const UTF8_FLAG = 0x0800; // bit 11 UTF-8, bit 3 (data descriptor) strictly 0
const VERSION_MADE_BY_UNIX = (3 << 8) | 20; // Unix + ZIP 2.0
const VERSION_NEEDED = 20;
const UNIX_REGULAR_FILE_ATTR = ((0o100644) << 16) >>> 0;

/**
 * Build a zero-gap, deterministic ZIP buffer from [{ name, data: Buffer }].
 * @param {Array<{name: string, data: Buffer}>} rawEntries
 * @returns {Buffer}
 */
export function createStrictZipBuffer(rawEntries) {
  const entries = [...rawEntries]
    .map(e => ({
      name: String(e.name).replace(/\\/g, '/').replace(/^\.\//, ''),
      data: Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data),
    }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const seenLower = new Set();
  for (const e of entries) {
    if (!e.name || e.name.startsWith('/') || e.name.endsWith('/') || /^[A-Za-z]:/.test(e.name) || /[\x00-\x1f\x7f]/.test(e.name)) {
      throw new Error(`Invalid ZIP entry path: ${e.name}`);
    }
    const segs = e.name.split('/');
    if (segs.some(s => !s || s === '.' || s === '..')) {
      throw new Error(`Invalid ZIP entry path segment: ${e.name}`);
    }
    const key = e.name.normalize('NFC').toLowerCase();
    if (seenLower.has(key)) throw new Error(`Duplicate case-insensitive ZIP entry: ${e.name}`);
    seenLower.add(key);
  }

  const localChunks = [];
  const centralChunks = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const uncompressed = entry.data;
    const checksum = crc32(uncompressed);
    const deflated = zlib.deflateRawSync(uncompressed, { level: 9 });
    const useDeflate = deflated.length < uncompressed.length;
    const method = useDeflate ? 8 : 0;
    const compressed = useDeflate ? deflated : uncompressed;

    // Local File Header (30 bytes + name)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(VERSION_NEEDED, 4);
    lfh.writeUInt16LE(UTF8_FLAG, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(FIXED_DOS_TIME, 10);
    lfh.writeUInt16LE(FIXED_DOS_DATE, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len

    localChunks.push(lfh, nameBuf, compressed);

    // Central Directory Header (46 bytes + name)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(VERSION_MADE_BY_UNIX, 4);
    cdh.writeUInt16LE(VERSION_NEEDED, 6);
    cdh.writeUInt16LE(UTF8_FLAG, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(FIXED_DOS_TIME, 12);
    cdh.writeUInt16LE(FIXED_DOS_DATE, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra len
    cdh.writeUInt16LE(0, 32); // comment len
    cdh.writeUInt16LE(0, 34); // disk start
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE(UNIX_REGULAR_FILE_ATTR, 38);
    cdh.writeUInt32LE(offset, 42);

    centralChunks.push(cdh, nameBuf);
    offset += 30 + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4); // disk num
  eocd.writeUInt16LE(0, 6); // cd disk
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment len

  return Buffer.concat([...localChunks, centralDir, eocd]);
}

/* ── Offline SurfCore Pack & Contract Validators ────────────────────── */
const FORBIDDEN_PATH_RULES = [
  { id: 'native-binary', re: /\.(node|dll|so|dylib|exe|msi|bat|cmd|ps1|vbs)$/i },
  { id: 'vendor-dir', re: /(^|\/)node_modules(\/|$)/ },
  { id: 'lockfile', re: /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$/ },
  { id: 'credentials', re: /(^|\/)(config\.json|\.env(\..+)?|credentials?\.json|state\/)/i },
  { id: 'vcs', re: /(^|\/)\.git(\/|$)/ },
  { id: 'reserved-meta', re: /^(kernel|runtime)\/|^(_origin\.json|_policy\.json)$/ },
];

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

// Secret / personal privacy leak patterns (must be zero in all public packs)
const SECRET_LEAK_RULES = [
  { id: 'openai-key', re: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { id: 'github-pat', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { id: 'aws-key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'local-win-user-path', re: /[A-Za-z]:\\Users\\[^\\\s"'`]+\\/i },
  { id: 'local-unix-home-path', re: /(?:^|[\s"'`])\/(?:Users|home)\/[^/\s"'`]+\// },
];

export function collectDirectoryFiles(dir) {
  const root = path.resolve(dir);
  const files = [];
  function walk(cur, prefix) {
    const entries = fs.readdirSync(cur, { withFileTypes: true });
    for (const ent of entries) {
      if (ent.isSymbolicLink()) throw new Error(`Symlink forbidden in SurfCore pack: ${path.join(prefix, ent.name)}`);
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        walk(full, rel);
      } else if (ent.isFile()) {
        files.push({ name: rel, fullPath: full, data: fs.readFileSync(full) });
      }
    }
  }
  walk(root, '');
  files.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return files;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function exactKeys(v, expected) {
  if (!isPlainObject(v)) return false;
  const k = Object.keys(v).sort();
  const e = [...expected].sort();
  return k.length === e.length && k.every((x, i) => x === e[i]);
}

function validButlerPolicyOffline(p) {
  if (!exactKeys(p, ['schema', 'all']) || p.schema !== 'surfcore.butler-policy/1') return false;
  if (!Array.isArray(p.all) || p.all.length < 1 || p.all.length > 64) return false;
  const seen = new Set();
  for (const c of p.all) {
    if (!isPlainObject(c) || typeof c.id !== 'string' || !/^[a-z][a-z0-9._-]{0,95}$/.test(c.id) || seen.has(c.id)) return false;
    seen.add(c.id);
    if (!Array.isArray(c.path) || c.path.length < 2 || c.path.length > 10 || !['scope', 'parameters'].includes(c.path[0])) return false;
    if (!c.path.every(k => typeof k === 'string' && /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(k))) return false;
    if (c.op === 'eq' && !exactKeys(c, ['id', 'path', 'op', 'value'])) return false;
    else if (c.op === 'in' && (!exactKeys(c, ['id', 'path', 'op', 'values']) || !Array.isArray(c.values) || !c.values.length)) return false;
    else if (c.op === 'range' && (!exactKeys(c, ['id', 'path', 'op', 'min', 'max']) || typeof c.min !== 'number' || typeof c.max !== 'number' || c.min > c.max)) return false;
    else if (!['eq', 'in', 'range'].includes(c.op)) return false;
  }
  return true;
}

export function validateExtensionDir(dir) {
  const errors = [];
  const files = collectDirectoryFiles(dir);
  const byName = new Map(files.map(f => [f.name, f]));

  // 1. Path & privacy rules
  for (const f of files) {
    for (const seg of f.name.split('/')) {
      if (WINDOWS_RESERVED.test(seg) || /[. ]$/.test(seg)) errors.push(`Invalid Windows path segment: ${f.name}`);
    }
    for (const rule of FORBIDDEN_PATH_RULES) {
      if (rule.re.test(f.name)) errors.push(`Forbidden path (${rule.id}): ${f.name}`);
    }
    const text = f.data.toString('utf8');
    for (const secretRule of SECRET_LEAK_RULES) {
      if (secretRule.re.test(text)) errors.push(`Potential secret/local-path leak (${secretRule.id}) in ${f.name}`);
    }
  }

  // 2. Required root files
  for (const req of ['pack.json', 'capabilities.json', 'assembly.json']) {
    if (!byName.has(req)) errors.push(`Missing required root file: ${req}`);
  }
  if (!files.some(f => f.name === 'LICENSE' || /^LICENSE\.[^/]+$/.test(f.name))) {
    errors.push('Missing LICENSE file at package root');
  }
  if (errors.length) return { ok: false, errors, fileCount: files.length };

  // 3. pack.json
  const pack = JSON.parse(byName.get('pack.json').data.toString('utf8'));
  const allowedPackKeys = new Set(['publisher', 'name', 'version', 'protocol', 'entry', 'description', 'capabilityDefaultDisabled', 'reflexBundle']);
  for (const k of Object.keys(pack)) {
    if (!allowedPackKeys.has(k)) errors.push(`Unexpected pack.json field: ${k}`);
  }
  if (!/^[a-z][a-z0-9_-]{1,31}$/.test(pack.name || '')) errors.push(`Invalid pack.name: ${pack.name}`);
  if (pack.protocol !== 1) errors.push(`pack.protocol must be 1, got ${pack.protocol}`);
  if (!pack.entry || !byName.has(pack.entry)) errors.push(`Missing entry file: ${pack.entry}`);

  // 4. assembly.json
  const assembly = JSON.parse(byName.get('assembly.json').data.toString('utf8'));
  if (assembly.schema !== 'surfcore.extension-entry/1' || assembly.factory !== 'createExtension') {
    errors.push('assembly.json must use schema surfcore.extension-entry/1 and factory createExtension');
  }
  if (!Array.isArray(assembly.nativeEntries) || !assembly.nativeEntries.length) {
    errors.push('assembly.json nativeEntries must be a non-empty array');
  }

  // 5. capabilities.json
  const caps = JSON.parse(byName.get('capabilities.json').data.toString('utf8'));
  if (!exactKeys(caps, ['schema', 'gateScheme', 'identity', 'capabilities'])) {
    errors.push('capabilities.json top-level keys mismatch');
  }
  if (caps.schema !== 'surfcore.capabilities/2' || caps.gateScheme !== 'butler1-kernel2-module3') {
    errors.push('capabilities.json must use surfcore.capabilities/2 and butler1-kernel2-module3');
  }
  if (caps.identity?.publisher !== pack.publisher || caps.identity?.name !== pack.name || caps.identity?.version !== pack.version) {
    errors.push('capabilities.json identity does not match pack.json');
  }
  const capIds = new Set();
  const entryIds = new Set();
  for (const c of caps.capabilities ?? []) {
    capIds.add(c.id);
    if (![1, 2, 3].includes(c.gate?.level)) errors.push(`Invalid gate.level on ${c.id}`);
    if (c.gate?.level === 1 && !validButlerPolicyOffline(c.gate.policy)) {
      errors.push(`Invalid surfcore.butler-policy/1 on level-1 capability ${c.id}`);
    }
    for (const ent of c.entries ?? []) {
      if (entryIds.has(ent)) errors.push(`Duplicate capability entry: ${ent}`);
      entryIds.add(ent);
    }
  }
  for (const ne of assembly.nativeEntries ?? []) {
    if (!capIds.has(ne)) errors.push(`assembly.nativeEntries references unknown capability: ${ne}`);
  }

  // 6. Optional reflex.json
  if (pack.reflexBundle) {
    if (pack.reflexBundle !== 'reflex.json') errors.push('pack.reflexBundle must be "reflex.json"');
    if (byName.has('reflex-config.json')) errors.push('reflex-config.json must not be bundled alongside reflex.json');
    if (!byName.has('reflex.json')) {
      errors.push('Declared reflexBundle "reflex.json" not found');
    } else {
      const reflex = JSON.parse(byName.get('reflex.json').data.toString('utf8'));
      if (reflex.schema !== 'surfcore.reflex-bundle/1' || !Array.isArray(reflex.arcs) || !reflex.arcs.length) {
        errors.push('reflex.json must use surfcore.reflex-bundle/1 with non-empty arcs');
      } else {
        for (const arc of reflex.arcs) {
          for (const ch of arc.changes ?? []) {
            const target = byName.get(ch.path);
            if (!target) {
              errors.push(`reflex arc ${arc.id} change target missing: ${ch.path}`);
            } else {
              const actualSha = sha256Hex(target.data);
              if (!Array.isArray(ch.before) || !ch.before.includes(actualSha)) {
                errors.push(`reflex arc ${arc.id} change ${ch.path} before-hash mismatch (actual: ${actualSha})`);
              }
            }
          }
        }
      }
    }
  }

  return { ok: errors.length === 0, errors, fileCount: files.length, identity: caps.identity };
}

export function validateKernelPackJson(doc) {
  const errors = [];
  if (!exactKeys(doc, ['schema', 'id', 'name', 'source'])) {
    errors.push('Kernel pack JSON must have exact keys: schema, id, name, source');
  }
  if (doc.schema !== 'surfcore.kernel/1') errors.push(`Invalid kernel schema: ${doc.schema}`);
  if (typeof doc.id !== 'string' || !/^[a-z][a-z0-9.-]{1,79}$/.test(doc.id)) errors.push(`Invalid kernel id: ${doc.id}`);
  if (typeof doc.name !== 'string' || doc.name.trim() !== doc.name || doc.name.length < 1 || doc.name.length > 80) {
    errors.push(`Invalid kernel name: ${doc.name}`);
  }
  if (typeof doc.source !== 'string' || doc.source.length === 0 || Buffer.byteLength(doc.source, 'utf8') > 800_000) {
    errors.push('Invalid kernel source size');
  }
  if (!/export\s+(?:async\s+)?function\s+createKernel\b/.test(doc.source || '')) {
    errors.push('Kernel source must export function createKernel');
  }
  for (const secretRule of SECRET_LEAK_RULES) {
    if (secretRule.re.test(doc.source || '')) errors.push(`Potential secret/local-path leak (${secretRule.id}) in kernel source`);
  }
  return { ok: errors.length === 0, errors, bytes: Buffer.byteLength(doc.source || '', 'utf8') };
}

/* ── Pack & Build Commands ──────────────────────────────────────────── */
export function packExtensionDir(dir, outZipPath) {
  const check = validateExtensionDir(dir);
  if (!check.ok) {
    throw new Error(`Validation failed for ${dir}:\n  - ${check.errors.join('\n  - ')}`);
  }
  const files = collectDirectoryFiles(dir);
  const zipBuf = createStrictZipBuffer(files.map(f => ({ name: f.name, data: f.data })));
  fs.mkdirSync(path.dirname(outZipPath), { recursive: true });
  fs.writeFileSync(outZipPath, zipBuf);
  return { outZipPath, bytes: zipBuf.length, sha256: sha256Hex(zipBuf), fileCount: files.length, identity: check.identity };
}

export function buildKernelPack(kernelDir, outJsonPath) {
  const metaPath = path.join(kernelDir, 'kernel-pack.meta.json');
  const srcPath = path.join(kernelDir, 'index.mjs');
  const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
  const source = fs.readFileSync(srcPath, 'utf8');
  const doc = {
    schema: 'surfcore.kernel/1',
    id: meta.id,
    name: meta.name,
    source,
  };
  const check = validateKernelPackJson(doc);
  if (!check.ok) {
    throw new Error(`Kernel validation failed for ${kernelDir}:\n  - ${check.errors.join('\n  - ')}`);
  }
  const jsonText = JSON.stringify(doc, null, 2) + '\n';
  fs.mkdirSync(path.dirname(outJsonPath), { recursive: true });
  fs.writeFileSync(outJsonPath, jsonText, 'utf8');
  const buf = Buffer.from(jsonText, 'utf8');
  return { outJsonPath, bytes: buf.length, sourceBytes: check.bytes, sha256: sha256Hex(buf), id: doc.id, name: doc.name };
}

export function syncReflexHashes(extDir) {
  const realRoot = fs.realpathSync(path.resolve(extDir));
  const reflexPath = path.join(realRoot, 'reflex.json');
  if (!fs.existsSync(reflexPath)) return false;
  const reflex = JSON.parse(fs.readFileSync(reflexPath, 'utf8'));
  let changed = false;
  for (const arc of reflex.arcs ?? []) {
    for (const ch of arc.changes ?? []) {
      const rel = String(ch.path ?? '').replace(/\\/g, '/');
      if (!rel || rel.startsWith('/') || /^[A-Za-z]:/.test(rel) || rel.split('/').some(s => !s || s === '.' || s === '..')) {
        throw new Error(`Unsafe reflex change path: ${ch.path}`);
      }
      const targetPath = path.resolve(realRoot, rel);
      const relativeCheck = path.relative(realRoot, targetPath);
      if (!relativeCheck || relativeCheck.startsWith('..') || path.isAbsolute(relativeCheck)) {
        throw new Error(`Reflex change path escapes package directory: ${ch.path}`);
      }
      if (fs.existsSync(targetPath)) {
        if (fs.lstatSync(targetPath).isSymbolicLink()) {
          throw new Error(`Symlink forbidden in reflex target: ${ch.path}`);
        }
        const realTarget = fs.realpathSync(targetPath);
        const realRel = path.relative(realRoot, realTarget);
        if (!realRel || realRel.startsWith('..') || path.isAbsolute(realRel)) {
          throw new Error(`Reflex change realpath escapes package directory: ${ch.path}`);
        }
        const digest = sha256Hex(fs.readFileSync(realTarget));
        if (!Array.isArray(ch.before) || ch.before.length !== 1 || ch.before[0] !== digest) {
          ch.before = [digest];
          changed = true;
        }
      }
    }
  }
  if (changed) fs.writeFileSync(reflexPath, JSON.stringify(reflex, null, 2) + '\n', 'utf8');
  return changed;
}

const EXTENSION_DIRS = ['dejavu', 'charter-guard-ark', 'mo-ledger', 'fishpond-guard'];

function runBuildAll() {
  const distDir = path.join(ROOT_DIR, 'dist');
  fs.mkdirSync(distDir, { recursive: true });
  const checksums = [];

  // 1. Kernel pack
  const kernelDir = path.join(ROOT_DIR, 'packages', 'echo-huanqi-kernel');
  const kernelOut = path.join(distDir, 'agentsoul-echo-huanqi-kernel.surfcore-kernel.json');
  const kRes = buildKernelPack(kernelDir, kernelOut);
  checksums.push(`${kRes.sha256}  ${path.basename(kernelOut)}`);
  console.log(`[KERNEL] ${kRes.id} -> ${path.basename(kernelOut)} (${kRes.bytes} B, src ${kRes.sourceBytes} B, sha256=${kRes.sha256.slice(0, 12)})`);

  // 2. Extension packs
  for (const dirName of EXTENSION_DIRS) {
    const extDir = path.join(ROOT_DIR, 'packages', dirName);
    const pack = JSON.parse(fs.readFileSync(path.join(extDir, 'pack.json'), 'utf8'));
    const outName = `${pack.name}-${pack.version}.zip`;
    const outPath = path.join(distDir, outName);
    const res = packExtensionDir(extDir, outPath);
    checksums.push(`${res.sha256}  ${outName}`);
    console.log(`[EXT]    ${pack.publisher}/${pack.name}@${pack.version} -> ${outName} (${res.fileCount} files, ${res.bytes} B, sha256=${res.sha256.slice(0, 12)})`);
  }

  fs.writeFileSync(path.join(distDir, 'SHA256SUMS.txt'), checksums.join('\n') + '\n', 'utf8');
  console.log(`[DONE]   Wrote dist/SHA256SUMS.txt (${checksums.length} artifacts)`);
}

function runValidateAll() {
  let ok = true;
  const kernelDir = path.join(ROOT_DIR, 'packages', 'echo-huanqi-kernel');
  const meta = JSON.parse(fs.readFileSync(path.join(kernelDir, 'kernel-pack.meta.json'), 'utf8'));
  const source = fs.readFileSync(path.join(kernelDir, 'index.mjs'), 'utf8');
  const kCheck = validateKernelPackJson({ schema: 'surfcore.kernel/1', id: meta.id, name: meta.name, source });
  if (!kCheck.ok) {
    ok = false;
    console.error(`[FAIL] kernel ${meta.id}:`, kCheck.errors);
  } else {
    console.log(`[OK]   kernel ${meta.id} (${kCheck.bytes} B)`);
  }

  for (const dirName of EXTENSION_DIRS) {
    const extDir = path.join(ROOT_DIR, 'packages', dirName);
    const res = validateExtensionDir(extDir);
    if (!res.ok) {
      ok = false;
      console.error(`[FAIL] extension ${dirName}:`, res.errors);
    } else {
      console.log(`[OK]   extension ${res.identity.publisher}/${res.identity.name}@${res.identity.version} (${res.fileCount} files)`);
    }
  }
  if (!ok) process.exit(1);
}

/* ── CLI Dispatch ───────────────────────────────────────────────────── */
if (path.resolve(process.argv[1] || '') === __filename) {
  const [cmd, arg1, arg2] = process.argv.slice(2);
  try {
    if (cmd === 'build-all') {
      runBuildAll();
    } else if (cmd === 'validate-all') {
      runValidateAll();
    } else if (cmd === 'sync-reflex' && arg1) {
      const updated = syncReflexHashes(path.resolve(arg1));
      console.log(updated ? `Updated reflex.json hashes in ${arg1}` : `reflex.json hashes already up to date in ${arg1}`);
    } else if (cmd === 'pack' && arg1 && arg2) {
      const res = packExtensionDir(path.resolve(arg1), path.resolve(arg2));
      console.log(JSON.stringify(res, null, 2));
    } else if (cmd === 'inspect' && arg1) {
      const res = validateExtensionDir(path.resolve(arg1));
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
    } else {
      console.error('Usage: surfcore-pack-dev.mjs <build-all|validate-all|pack <dir> <out.zip>|inspect <dir>|sync-reflex <dir>>');
      process.exit(2);
    }
  } catch (err) {
    console.error('[ERROR]', err?.message || err);
    process.exit(1);
  }
}
