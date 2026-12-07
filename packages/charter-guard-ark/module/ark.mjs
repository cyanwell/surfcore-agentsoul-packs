/**
 * Zero-Secret Migration Ark exporter & cryptographic verifier.
 * Fail-closed 9-pattern secret scanning; never echoes matched secret values.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

const WINDOWS_RESERVED_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

const PEM_HEADER_RE = new RegExp(
  '-----BEGIN\\s+(?:RSA\\s+|EC\\s+|DSA\\s+|OPENSSH\\s+|PGP\\s+|ENCRYPTED\\s+)?PRIVATE\\s+KEY-----',
  'i'
);

/**
 * 9 fail-closed secret detection patterns.
 * Any single hit aborts export or fails verification.
 */
export const ARK_SECRET_PATTERNS = Object.freeze([
  {
    id: 'openai_api_key',
    re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: 'github_pat',
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  },
  {
    id: 'aws_access_key',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: 'pem_private_key',
    re: PEM_HEADER_RE,
  },
  {
    id: 'jwt_token',
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  },
  {
    id: 'bearer_token',
    re: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/i,
  },
  {
    id: 'slack_token',
    re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
  },
  {
    id: 'generic_secret_assignment',
    re: /\b(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|access[_-]?token|client[_-]?secret)\s*[:=]\s*["']?(?!\[REDACTED)[^\s"';,}]{8,}["']?/i,
  },
  {
    id: 'db_connection_with_password',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s/@]+:[^@\s/]+@[^\s/]+/i,
  },
]);

function sha256Hex(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

function sanitizeBundleId(bundleName) {
  const raw = typeof bundleName === 'string' ? bundleName.trim() : '';
  if (!raw || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(raw) || raw.includes('..')) {
    return null;
  }
  return raw;
}

/**
 * Reject path traversal, absolute paths, Windows drive prefixes, null bytes,
 * and Windows reserved segment names.
 */
export function validateSafeRelativePath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.length > 256) {
    return { ok: false, error: 'Path must be a non-empty string up to 256 chars.' };
  }
  if (/[\x00-\x1f\x7f]/.test(relPath)) {
    return { ok: false, error: 'Path contains control characters.' };
  }
  if (relPath.startsWith('/') || relPath.startsWith('\\') || /^[A-Za-z]:/.test(relPath)) {
    return { ok: false, error: 'Absolute paths and drive prefixes are forbidden.' };
  }
  const normalized = relPath.replace(/\\/g, '/');
  if (normalized.endsWith('/') || normalized.includes('//')) {
    return { ok: false, error: 'Path cannot have trailing or empty segments.' };
  }
  const segments = normalized.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      return { ok: false, error: 'Path traversal segments (. or ..) are forbidden.' };
    }
    if (WINDOWS_RESERVED_RE.test(seg) || /[. ]$/.test(seg)) {
      return { ok: false, error: `Invalid Windows path segment "${seg}".` };
    }
  }
  if (normalized.toLowerCase() === 'ark-manifest.json') {
    return { ok: false, error: 'ark-manifest.json is reserved for the Ark manifest.' };
  }
  return { ok: true, normalized };
}

function normalizePathForCompare(p) {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function resolveRealOrLexical(p) {
  const resolved = path.resolve(p);
  if (fs.existsSync(resolved)) {
    return fs.realpathSync(resolved);
  }
  const parent = path.dirname(resolved);
  if (parent !== resolved && fs.existsSync(parent)) {
    return path.join(fs.realpathSync(parent), path.basename(resolved));
  }
  return resolved;
}

function assertNoSymlinkChain(baseDir, targetPath) {
  const realBase = fs.realpathSync(path.resolve(baseDir));
  const rel = path.relative(realBase, path.resolve(targetPath));
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return false;
  let cur = realBase;
  for (const seg of rel.split(path.sep).filter(Boolean)) {
    cur = path.join(cur, seg);
    if (fs.existsSync(cur) && fs.lstatSync(cur).isSymbolicLink()) {
      return false;
    }
  }
  return true;
}

function ensureInsideBase(baseDir, targetPath) {
  const realBase = normalizePathForCompare(resolveRealOrLexical(baseDir));
  const realTarget = normalizePathForCompare(resolveRealOrLexical(targetPath));
  const rel = path.relative(realBase, realTarget);
  return Boolean(rel) && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Fail-closed 9-pattern scanner across a list of { path, content } entries.
 * Never returns matched secret text—only path, ruleId, and 1-based line number.
 */
export function scanFilesForSecrets(files) {
  const findings = [];
  for (const file of files) {
    const content = typeof file.content === 'string' ? file.content : Buffer.from(file.content).toString('utf8');
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const pattern of ARK_SECRET_PATTERNS) {
        if (pattern.re.test(line)) {
          findings.push({
            path: file.path,
            ruleId: pattern.id,
            line: i + 1,
          });
        }
      }
    }
  }
  return findings;
}

function computeBundleDigest(entries) {
  const canonical = entries
    .map((e) => `${e.path}\t${e.bytes}\t${e.sha256}`)
    .join('\n');
  return sha256Hex(canonical);
}

function collectFilesFromSafeSubdir(dataDir, sourceSubdir, maxFiles) {
  const relCheck = validateSafeRelativePath(sourceSubdir);
  if (!relCheck.ok) {
    throw new Error(`Invalid sourceSubdir: ${relCheck.error}`);
  }
  if (!fs.existsSync(dataDir) || fs.lstatSync(dataDir).isSymbolicLink()) {
    throw new Error('dataDir must exist and must not be a symbolic link.');
  }
  const realDataDir = fs.realpathSync(path.resolve(dataDir));
  const root = path.resolve(realDataDir, relCheck.normalized);
  if (!assertNoSymlinkChain(realDataDir, root) || !ensureInsideBase(realDataDir, root) || !fs.existsSync(root) || fs.lstatSync(root).isSymbolicLink() || !fs.statSync(root).isDirectory()) {
    throw new Error('sourceSubdir must point to an existing non-symlink directory inside dataDir.');
  }
  const out = [];
  function walk(cur, prefix) {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      if (ent.isSymbolicLink()) {
        throw new Error(`Symbolic link forbidden in Ark source: ${prefix ? `${prefix}/${ent.name}` : ent.name}`);
      }
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        walk(full, rel);
      } else if (ent.isFile()) {
        if (out.length >= maxFiles) {
          throw new Error(`File count exceeds maxFiles limit (${maxFiles}).`);
        }
        out.push({ path: rel, content: fs.readFileSync(full, 'utf8') });
      }
    }
  }
  walk(root, '');
  return out;
}

/**
 * Export a zero-secret migration Ark bundle.
 */
export function exportArk(params = {}, dataDir = null) {
  if (params.includeSecrets !== false) {
    return {
      ok: false,
      blocked: true,
      reason: 'secrets_must_be_excluded',
      errors: ['includeSecrets must be explicitly false for Ark export.'],
    };
  }

  const maxFiles = Number.isSafeInteger(params.maxFiles) ? params.maxFiles : 200;
  if (maxFiles < 1 || maxFiles > 200) {
    return {
      ok: false,
      blocked: true,
      reason: 'invalid_max_files',
      errors: ['maxFiles must be an integer between 1 and 200.'],
    };
  }

  const safeBundleId = sanitizeBundleId(params.bundleName || 'ark-bundle');
  if (!safeBundleId) {
    return {
      ok: false,
      blocked: true,
      reason: 'invalid_bundle_name',
      errors: ['bundleName must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ without "..".'],
    };
  }

  let rawFiles = [];
  if (Array.isArray(params.files)) {
    rawFiles = params.files;
  } else if (typeof params.sourceSubdir === 'string' && dataDir) {
    try {
      rawFiles = collectFilesFromSafeSubdir(dataDir, params.sourceSubdir, maxFiles);
    } catch (err) {
      return {
        ok: false,
        blocked: true,
        reason: 'source_read_failed',
        errors: [err.message],
      };
    }
  } else {
    return {
      ok: false,
      blocked: true,
      reason: 'missing_files',
      errors: ['Provide either files[] or a valid sourceSubdir inside dataDir.'],
    };
  }

  if (rawFiles.length === 0) {
    return {
      ok: false,
      blocked: true,
      reason: 'empty_bundle',
      errors: ['Ark bundle must contain at least one file.'],
    };
  }
  if (rawFiles.length > maxFiles) {
    return {
      ok: false,
      blocked: true,
      reason: 'too_many_files',
      errors: [`File count (${rawFiles.length}) exceeds maxFiles (${maxFiles}).`],
    };
  }

  // 1. Validate and normalize all paths (zero traversal, zero case-insensitive collisions).
  const normalizedFiles = [];
  const seenLower = new Set();
  for (const item of rawFiles) {
    if (!item || typeof item !== 'object' || typeof item.content !== 'string') {
      return {
        ok: false,
        blocked: true,
        reason: 'invalid_file_entry',
        errors: ['Each file entry must be { path: string, content: string }.'],
      };
    }
    const pCheck = validateSafeRelativePath(item.path);
    if (!pCheck.ok) {
      return {
        ok: false,
        blocked: true,
        reason: 'unsafe_path',
        errors: [`Unsafe file path "${item.path}": ${pCheck.error}`],
      };
    }
    const key = pCheck.normalized.normalize('NFC').toLowerCase();
    if (seenLower.has(key)) {
      return {
        ok: false,
        blocked: true,
        reason: 'duplicate_path',
        errors: [`Duplicate or case-colliding file path: ${pCheck.normalized}`],
      };
    }
    seenLower.add(key);
    normalizedFiles.push({ path: pCheck.normalized, content: item.content });
  }

  normalizedFiles.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  // 2. Fail-closed 9-pattern secret scan (zero secret echo).
  const findings = scanFilesForSecrets(normalizedFiles);
  if (findings.length > 0) {
    return {
      ok: false,
      blocked: true,
      reason: 'secret_detected',
      findings,
      errors: [`Export blocked fail-closed: ${findings.length} secret pattern hit(s) detected.`],
    };
  }

  // 3. Build deterministic manifest.
  const entries = normalizedFiles.map((f) => {
    const buf = Buffer.from(f.content, 'utf8');
    return {
      path: f.path,
      bytes: buf.length,
      sha256: sha256Hex(buf),
    };
  });

  const bundleDigest = computeBundleDigest(entries);
  const manifest = {
    schema: 'agentsoul.ark-manifest/1',
    bundleId: safeBundleId,
    createdAt: new Date().toISOString(),
    fileCount: entries.length,
    bundleDigest,
    files: entries,
  };

  // 4. Write to dataDir/arks/<safeBundleId> unless dryRun is explicitly true or dataDir unavailable.
  let outputDir = null;
  if (dataDir && params.dryRun !== true) {
    fs.mkdirSync(dataDir, { recursive: true });
    if (fs.lstatSync(dataDir).isSymbolicLink()) {
      return {
        ok: false,
        blocked: true,
        reason: 'unsafe_output_dir',
        errors: ['Extension dataDir must not be a symbolic link.'],
      };
    }
    const realDataDir = fs.realpathSync(path.resolve(dataDir));
    const arksRoot = path.resolve(realDataDir, 'arks');
    if (fs.existsSync(arksRoot) && fs.lstatSync(arksRoot).isSymbolicLink()) {
      return {
        ok: false,
        blocked: true,
        reason: 'unsafe_output_dir',
        errors: ['dataDir/arks must not be a symbolic link.'],
      };
    }
    fs.mkdirSync(arksRoot, { recursive: true });
    const realArksRoot = fs.realpathSync(arksRoot);
    const targetDir = path.resolve(realArksRoot, safeBundleId);
    if (!ensureInsideBase(realArksRoot, targetDir)) {
      return {
        ok: false,
        blocked: true,
        reason: 'unsafe_output_dir',
        errors: ['Resolved Ark target directory escapes dataDir/arks.'],
      };
    }
    if (fs.existsSync(targetDir)) {
      if (fs.lstatSync(targetDir).isSymbolicLink()) {
        return {
          ok: false,
          blocked: true,
          reason: 'unsafe_output_dir',
          errors: ['Target Ark directory must not be a symbolic link.'],
        };
      }
      fs.rmSync(targetDir, { recursive: true, force: true });
    }
    fs.mkdirSync(targetDir, { recursive: true });
    const realTargetDir = fs.realpathSync(targetDir);
    for (const f of normalizedFiles) {
      const dest = path.resolve(realTargetDir, f.path);
      if (!ensureInsideBase(realTargetDir, dest) || !assertNoSymlinkChain(realTargetDir, dest)) {
        return {
          ok: false,
          blocked: true,
          reason: 'unsafe_path',
          errors: [`Resolved file destination escapes bundle root or crosses symlink: ${f.path}`],
        };
      }
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, f.content, 'utf8');
    }
    const manifestDest = path.join(realTargetDir, 'ark-manifest.json');
    if (fs.existsSync(manifestDest) && fs.lstatSync(manifestDest).isSymbolicLink()) {
      return {
        ok: false,
        blocked: true,
        reason: 'unsafe_path',
        errors: ['ark-manifest.json destination must not be a symbolic link.'],
      };
    }
    fs.writeFileSync(
      manifestDest,
      JSON.stringify(manifest, null, 2) + '\n',
      'utf8'
    );
    outputDir = realTargetDir;
  }

  return {
    ok: true,
    blocked: false,
    bundleId: safeBundleId,
    bundleDigest,
    fileCount: entries.length,
    outputDir,
    manifest,
  };
}

/**
 * Verify an Ark bundle either from inline { manifest, files } or from disk
 * (bundleId under dataDir/arks or an explicit arkDir inside dataDir).
 */
export function verifyArk(params = {}, dataDir = null) {
  const errors = [];
  let manifest = null;
  let files = [];

  if (params.manifest && Array.isArray(params.files)) {
    manifest = params.manifest;
    files = params.files;
  } else {
    if (!dataDir) {
      return {
        ok: false,
        verifiedFiles: 0,
        errors: ['Disk Ark verification requires an extension dataDir; provide inline { manifest, files } when dataDir is unavailable.'],
      };
    }
    if (!fs.existsSync(dataDir) || fs.lstatSync(dataDir).isSymbolicLink()) {
      return { ok: false, verifiedFiles: 0, errors: ['Extension dataDir does not exist or is a symbolic link.'] };
    }
    const realDataDir = fs.realpathSync(path.resolve(dataDir));
    let targetDir = null;
    if (typeof params.bundleId === 'string') {
      const safeId = sanitizeBundleId(params.bundleId);
      if (!safeId) {
        return { ok: false, verifiedFiles: 0, errors: ['Invalid bundleId format.'] };
      }
      const arksRoot = path.resolve(realDataDir, 'arks');
      targetDir = path.resolve(arksRoot, safeId);
      if (!ensureInsideBase(arksRoot, targetDir) || !assertNoSymlinkChain(realDataDir, targetDir)) {
        return { ok: false, verifiedFiles: 0, errors: ['bundleId escapes dataDir/arks or traverses a symbolic link.'] };
      }
    } else if (typeof params.arkDir === 'string') {
      targetDir = path.resolve(params.arkDir);
      if (!ensureInsideBase(realDataDir, targetDir) || !assertNoSymlinkChain(realDataDir, targetDir)) {
        return { ok: false, verifiedFiles: 0, errors: ['arkDir must reside inside extension dataDir without symbolic links.'] };
      }
    } else {
      return { ok: false, verifiedFiles: 0, errors: ['Provide inline { manifest, files }, bundleId, or arkDir.'] };
    }

    if (!fs.existsSync(targetDir) || fs.lstatSync(targetDir).isSymbolicLink() || !fs.statSync(targetDir).isDirectory()) {
      return { ok: false, verifiedFiles: 0, errors: ['Target Ark directory does not exist or is a symbolic link.'] };
    }
    const manifestPath = path.join(targetDir, 'ark-manifest.json');
    if (!fs.existsSync(manifestPath) || fs.lstatSync(manifestPath).isSymbolicLink()) {
      return { ok: false, verifiedFiles: 0, errors: ['Missing or symbolic-link ark-manifest.json in target Ark directory.'] };
    }
    try {
      manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    } catch {
      return { ok: false, verifiedFiles: 0, errors: ['ark-manifest.json is not valid JSON.'] };
    }

    function walkDisk(cur, prefix) {
      for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
        const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
        const full = path.join(cur, ent.name);
        if (ent.isSymbolicLink()) {
          errors.push(`Symbolic link forbidden in Ark bundle: ${rel}`);
          continue;
        }
        if (ent.isDirectory()) {
          walkDisk(full, rel);
        } else if (ent.isFile()) {
          if (rel.toLowerCase() === 'ark-manifest.json') continue;
          files.push({ path: rel, content: fs.readFileSync(full, 'utf8') });
        }
      }
    }
    walkDisk(targetDir, '');
  }

  if (!manifest || manifest.schema !== 'agentsoul.ark-manifest/1' || !Array.isArray(manifest.files)) {
    return { ok: false, verifiedFiles: 0, errors: ['Invalid or unsupported ark-manifest schema.'] };
  }

  // 1. Validate all manifest paths and actual file paths (zero traversal).
  const actualByPath = new Map();
  for (const f of files) {
    if (!f || typeof f !== 'object' || typeof f.content !== 'string') {
      errors.push('Encountered malformed file entry during verification.');
      continue;
    }
    const pCheck = validateSafeRelativePath(f.path);
    if (!pCheck.ok) {
      errors.push(`Unsafe actual file path "${f.path}": ${pCheck.error}`);
      continue;
    }
    if (actualByPath.has(pCheck.normalized)) {
      errors.push(`Duplicate actual file path: ${pCheck.normalized}`);
      continue;
    }
    actualByPath.set(pCheck.normalized, f.content);
  }

  const manifestEntries = [];
  const seenManifestPaths = new Set();
  let verifiedFiles = 0;

  for (const entry of manifest.files) {
    const pCheck = validateSafeRelativePath(entry?.path);
    if (!pCheck.ok) {
      errors.push(`Unsafe manifest path "${entry?.path}": ${pCheck.error}`);
      continue;
    }
    if (seenManifestPaths.has(pCheck.normalized)) {
      errors.push(`Duplicate manifest path: ${pCheck.normalized}`);
      continue;
    }
    seenManifestPaths.add(pCheck.normalized);

    if (!actualByPath.has(pCheck.normalized)) {
      errors.push(`Missing file listed in manifest: ${pCheck.normalized}`);
      continue;
    }
    const content = actualByPath.get(pCheck.normalized);
    const buf = Buffer.from(content, 'utf8');
    const actualSha = sha256Hex(buf);
    if (actualSha !== entry.sha256) {
      errors.push(`SHA-256 mismatch on ${pCheck.normalized}: expected ${entry.sha256}, got ${actualSha}`);
    } else if (!Number.isSafeInteger(entry.bytes) || entry.bytes !== buf.length) {
      errors.push(`Byte length mismatch on ${pCheck.normalized}: expected ${entry.bytes}, got ${buf.length}`);
    } else {
      verifiedFiles++;
    }
    manifestEntries.push({ path: pCheck.normalized, bytes: buf.length, sha256: actualSha });
  }

  for (const actualPath of actualByPath.keys()) {
    if (!seenManifestPaths.has(actualPath)) {
      errors.push(`Unexpected extra file not listed in manifest: ${actualPath}`);
    }
  }

  // 2. Verify bundleDigest against canonical sorted manifest entries.
  const sortedExpected = [...manifest.files]
    .filter((e) => e && typeof e.path === 'string')
    .map((e) => ({ path: e.path.replace(/\\/g, '/'), bytes: e.bytes, sha256: e.sha256 }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const recomputedDigest = computeBundleDigest(sortedExpected);
  if (recomputedDigest !== manifest.bundleDigest) {
    errors.push(`bundleDigest mismatch: expected ${manifest.bundleDigest}, recomputed ${recomputedDigest}`);
  }
  if (manifest.fileCount !== manifest.files.length) {
    errors.push(`fileCount mismatch: manifest says ${manifest.fileCount}, entries=${manifest.files.length}`);
  }

  // 3. Re-run fail-closed 9-pattern zero-secret scan.
  const secretFindings = scanFilesForSecrets(
    [...actualByPath.entries()].map(([p, content]) => ({ path: p, content }))
  );
  if (secretFindings.length > 0) {
    for (const hit of secretFindings) {
      errors.push(`Secret detected (${hit.ruleId}) in ${hit.path} at line ${hit.line}`);
    }
  }

  return {
    ok: errors.length === 0,
    verifiedFiles,
    bundleDigest: recomputedDigest,
    secretFindings,
    errors,
  };
}
