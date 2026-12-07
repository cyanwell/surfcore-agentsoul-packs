/**
 * AgentSoul ECHO + Huanqi Decorator Kernel Pack (surfcore.kernel/1)
 * MIT License — Zero external dependencies, Node.js 22.13+ built-ins only.
 *
 * Decorates a SurfCore kernel instance with:
 *  1. ECHO Hybrid Retrieval Mirror (node:sqlite FTS5 BM25 + Float32 cosine + 1-hop graph RRF)
 *  2. Huanqi Anti-Degradation Brake (4-gram containment, trailing cycle detector, DeclWindow, DegradationTracker)
 *  3. KV-Cache Static Prefix & <runtime_tail> Guard
 *  4. Enhanced snapshot() telemetry & deterministic close() cleanup
 */
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import fs from 'node:fs';
import { createHash } from 'node:crypto';

const RUNTIME_TAIL_OPEN = '<runtime_tail>';
const RUNTIME_TAIL_CLOSE = '</runtime_tail>';

/* ============================================================================
 * Utilities
 * ========================================================================== */

function sha256Hex(input) {
  return createHash('sha256').update(String(input ?? ''), 'utf8').digest('hex');
}

function normalizeWhitespace(text) {
  return String(text ?? '').replace(/\s+/g, ' ').trim();
}

function recordIdOf(rec) {
  if (!rec || typeof rec !== 'object') return '';
  if (typeof rec.id === 'string' && rec.id.trim()) return rec.id.trim();
  if (typeof rec.admissionId === 'string' && rec.admissionId.trim()) return rec.admissionId.trim();
  const from = rec.from ?? {};
  const payload = JSON.stringify([
    String(from.adapter ?? ''),
    String(from.channel ?? ''),
    String(from.kind ?? ''),
    String(from.actor ?? ''),
    Number(from.at ?? rec.ts ?? 0) || 0,
    String(rec.text ?? ''),
  ]);
  return `rec_${sha256Hex(payload).slice(0, 24)}`;
}

function extractVectorFromRecord(rec, explicitVector) {
  const candidate = explicitVector
    ?? (Array.isArray(rec?.vector) || rec?.vector instanceof Float32Array ? rec.vector : null)
    ?? (Array.isArray(rec?.vector?.values) ? rec.vector.values : null);
  if (!candidate || typeof candidate.length !== 'number' || candidate.length === 0) return null;
  const f32 = new Float32Array(candidate.length);
  let sumSq = 0;
  for (let i = 0; i < candidate.length; i += 1) {
    const v = Number(candidate[i]);
    if (!Number.isFinite(v)) return null;
    f32[i] = v;
    sumSq += v * v;
  }
  const norm = Math.sqrt(sumSq);
  if (!Number.isFinite(norm) || norm <= 0) return null;
  return {
    f32,
    blob: Buffer.from(f32.buffer, f32.byteOffset, f32.byteLength),
    norm,
  };
}

function blobToFloat32(blob) {
  if (!blob || typeof blob.byteLength !== 'number' || blob.byteLength < 4 || (blob.byteLength % 4) !== 0) {
    return null;
  }
  const aligned = new Uint8Array(blob.byteLength);
  aligned.set(blob);
  return new Float32Array(aligned.buffer);
}

function cosineSimilarity(queryF32, queryNorm, docF32, docNorm) {
  if (!queryF32 || !docF32 || queryF32.length !== docF32.length || queryNorm <= 0 || docNorm <= 0) {
    return 0;
  }
  let dot = 0;
  for (let i = 0; i < queryF32.length; i += 1) {
    dot += queryF32[i] * docF32[i];
  }
  return dot / (queryNorm * docNorm);
}

/**
 * Extract safe lexical tokens (alphanumeric words + CJK 2-grams / singletons)
 * for FTS5 indexing and query escaping.
 */
function extractSafeTokens(raw, maxTokens = 48) {
  const s = String(raw ?? '').toLowerCase();
  const seen = new Set();
  const tokens = [];
  const push = (tok) => {
    if (!tok || seen.has(tok) || tokens.length >= maxTokens) return;
    seen.add(tok);
    tokens.push(tok);
  };

  const latinMatches = s.match(/[a-z0-9]+/g) ?? [];
  for (const w of latinMatches) {
    push(w.length > 64 ? w.slice(0, 64) : w);
  }

  const cjkRuns = s.match(/[\u3400-\u9fff\uf900-\ufaff]+/g) ?? [];
  for (const run of cjkRuns) {
    if (run.length === 1) {
      push(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        push(run.slice(i, i + 2));
      }
    }
  }
  return tokens;
}

function buildFtsIndexText(rawText) {
  const clean = String(rawText ?? '').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, ' ');
  const cjkRuns = clean.match(/[\u3400-\u9fff\uf900-\ufaff]+/g);
  if (!cjkRuns || !cjkRuns.length) return clean;
  const grams = [];
  const seen = new Set();
  for (const run of cjkRuns) {
    if (run.length === 1) {
      if (!seen.has(run)) { seen.add(run); grams.push(run); }
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        const g = run.slice(i, i + 2);
        if (!seen.has(g)) { seen.add(g); grams.push(g); }
      }
    }
  }
  return grams.length ? `${clean} ${grams.join(' ')}` : clean;
}

export function buildSafeFtsQuery(rawQuery) {
  const tokens = extractSafeTokens(rawQuery, 48);
  if (!tokens.length) return '';
  return tokens
    .map((tok) => `"${tok.replace(/["\x00-\x1f]/g, '')}"`)
    .filter((tok) => tok.length > 2)
    .join(' OR ');
}

/* ============================================================================
 * 1. ECHO Hybrid Retrieval Mirror (node:sqlite DatabaseSync)
 * ========================================================================== */

export function createEchoIndex({ stateDir = null, now = () => Date.now() } = {}) {
  const dbPath = stateDir ? path.join(stateDir, 'echo-index.sqlite') : ':memory:';
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA busy_timeout = 5000;');
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS echo_docs (
      id TEXT PRIMARY KEY,
      channel TEXT,
      actor TEXT,
      kind TEXT,
      text TEXT,
      tags TEXT,
      importance REAL,
      ts INTEGER,
      vec BLOB,
      vec_norm REAL
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS echo_fts USING fts5(
      id UNINDEXED,
      text,
      tags,
      tokenize='unicode61'
    );
    CREATE TABLE IF NOT EXISTS echo_edges (
      src TEXT,
      dst TEXT,
      kind TEXT,
      weight REAL,
      ts INTEGER,
      PRIMARY KEY(src, dst, kind)
    );
    CREATE INDEX IF NOT EXISTS idx_echo_edges_src ON echo_edges(src);
    CREATE INDEX IF NOT EXISTS idx_echo_edges_dst ON echo_edges(dst);
    CREATE INDEX IF NOT EXISTS idx_echo_docs_channel ON echo_docs(channel);
    CREATE INDEX IF NOT EXISTS idx_echo_docs_ts ON echo_docs(ts);
  `);

  const stmtUpsertDoc = db.prepare(`
    INSERT INTO echo_docs (id, channel, actor, kind, text, tags, importance, ts, vec, vec_norm)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      channel = excluded.channel,
      actor = excluded.actor,
      kind = excluded.kind,
      text = excluded.text,
      tags = excluded.tags,
      importance = excluded.importance,
      ts = excluded.ts,
      vec = COALESCE(excluded.vec, echo_docs.vec),
      vec_norm = COALESCE(excluded.vec_norm, echo_docs.vec_norm)
  `);
  const stmtDocRowid = db.prepare('SELECT rowid AS rid FROM echo_docs WHERE id = ?');
  const stmtDeleteFtsByRowid = db.prepare('DELETE FROM echo_fts WHERE rowid = ?');
  const stmtInsertFtsByRowid = db.prepare('INSERT INTO echo_fts (rowid, id, text, tags) VALUES (?, ?, ?, ?)');
  const stmtUpsertEdge = db.prepare(`
    INSERT INTO echo_edges (src, dst, kind, weight, ts)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(src, dst, kind) DO UPDATE SET
      weight = excluded.weight,
      ts = excluded.ts
  `);
  const stmtDocById = db.prepare(
    'SELECT id, channel, actor, kind, text, tags, importance, ts FROM echo_docs WHERE id = ?'
  );
  const stmtNeighbors = db.prepare(`
    SELECT src, dst, kind, weight, ts
    FROM echo_edges
    WHERE src = ? OR dst = ?
    ORDER BY weight DESC, ts DESC
    LIMIT ?
  `);
  const stmtCountDocs = db.prepare('SELECT COUNT(*) AS cnt FROM echo_docs');
  const stmtCountEdges = db.prepare('SELECT COUNT(*) AS cnt FROM echo_edges');
  const stmtCountVec = db.prepare('SELECT COUNT(*) AS cnt FROM echo_docs WHERE vec IS NOT NULL');

  let closed = false;

  function assertOpen() {
    if (closed) throw new Error('ECHO SQLite index is closed');
  }

  function parseTagsField(raw) {
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return String(raw).split(/\s+/).filter(Boolean);
    }
  }

  function formatDocRow(row) {
    return {
      id: row.id,
      channel: row.channel ?? '',
      actor: row.actor ?? null,
      kind: row.kind ?? '',
      text: row.text ?? '',
      tags: parseTagsField(row.tags),
      importance: Number(row.importance) || 0,
      ts: Number(row.ts) || 0,
    };
  }

  function indexRecord(rec, vector = null) {
    assertOpen();
    if (!rec || typeof rec !== 'object') return { id: '', indexed: false, hasVector: false };
    const text = String(rec.text ?? '');
    const tagsArr = Array.isArray(rec.tags) ? rec.tags.map(String) : [];
    if (!text.trim() && !tagsArr.length && !vector) {
      return { id: recordIdOf(rec), indexed: false, hasVector: false };
    }

    const id = recordIdOf(rec);
    const channel = String(rec.channel ?? rec.from?.channel ?? '');
    const actor = rec.actor ?? rec.from?.actor ?? null;
    const kind = String(rec.kind ?? rec.from?.kind ?? rec.source ?? '');
    const importance = Number.isFinite(Number(rec.importance)) ? Number(rec.importance) : 0;
    const ts = Number(rec.ts ?? rec.from?.at ?? now()) || Date.now();
    const tagsJson = JSON.stringify(tagsArr);
    const ftsText = buildFtsIndexText(text);
    const ftsTags = buildFtsIndexText(tagsArr.join(' '));
    const vecPack = extractVectorFromRecord(rec, vector);

    db.exec('BEGIN');
    try {
      stmtUpsertDoc.run(
        id,
        channel,
        actor === null ? null : String(actor),
        kind,
        text,
        tagsJson,
        importance,
        ts,
        vecPack ? vecPack.blob : null,
        vecPack ? vecPack.norm : null,
      );
      const rowidRow = stmtDocRowid.get(id);
      if (rowidRow && rowidRow.rid !== undefined) {
        stmtDeleteFtsByRowid.run(rowidRow.rid);
        stmtInsertFtsByRowid.run(rowidRow.rid, id, ftsText, ftsTags);
      }
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      throw err;
    }

    return { id, indexed: true, hasVector: Boolean(vecPack) };
  }

  function addEdge(src, dst, kind = 'related', weight = 1.0) {
    assertOpen();
    const s = String(src ?? '').trim();
    const d = String(dst ?? '').trim();
    if (!s || !d || s === d) return { ok: false };
    const k = String(kind ?? 'related').trim() || 'related';
    const w = Number.isFinite(Number(weight)) ? Math.max(0, Number(weight)) : 1.0;
    const ts = Number(now()) || Date.now();
    stmtUpsertEdge.run(s, d, k, w, ts);
    return { ok: true, src: s, dst: d, kind: k, weight: w, ts };
  }

  function neighbors(id, limit = 20) {
    assertOpen();
    const key = String(id ?? '').trim();
    if (!key) return [];
    const lim = Math.max(1, Math.min(200, Math.floor(Number(limit) || 20)));
    const rows = stmtNeighbors.all(key, key, lim);
    return rows.map((edge) => {
      const peerId = edge.src === key ? edge.dst : edge.src;
      const direction = edge.src === key ? 'out' : 'in';
      const docRow = stmtDocById.get(peerId);
      return {
        id: peerId,
        direction,
        kind: edge.kind,
        weight: Number(edge.weight) || 0,
        ts: Number(edge.ts) || 0,
        doc: docRow ? formatDocRow(docRow) : null,
      };
    });
  }

  function search(query = '', opts = {}) {
    assertOpen();
    const limit = Math.max(1, Math.min(100, Math.floor(Number(opts.limit) || 10)));
    const channelFilter = typeof opts.channel === 'string' && opts.channel ? opts.channel : null;
    const kindFilter = typeof opts.kind === 'string' && opts.kind ? opts.kind : null;
    const ftsWeight = Number.isFinite(Number(opts.ftsWeight)) ? Number(opts.ftsWeight) : 0.5;
    const vecWeight = Number.isFinite(Number(opts.vecWeight)) ? Number(opts.vecWeight) : 0.35;
    const graphWeight = Number.isFinite(Number(opts.graphWeight)) ? Number(opts.graphWeight) : 0.15;
    const rrfK = Math.max(1, Number(opts.rrfK) || 60);
    const expandGraph = opts.expandGraph !== false;

    const candidates = new Map();
    const ensureCandidate = (row) => {
      let entry = candidates.get(row.id);
      if (!entry) {
        entry = {
          doc: formatDocRow(row),
          ftsRank: 0,
          ftsRaw: 0,
          vecRank: 0,
          vecSim: 0,
          graphRaw: 0,
          graphRank: 0,
        };
        candidates.set(row.id, entry);
      }
      return entry;
    };

    // Stage 1: FTS5 BM25
    const safeFts = buildSafeFtsQuery(query);
    if (safeFts) {
      const whereParts = ['echo_fts MATCH ?'];
      const params = [safeFts];
      if (channelFilter) { whereParts.push('d.channel = ?'); params.push(channelFilter); }
      if (kindFilter) { whereParts.push('d.kind = ?'); params.push(kindFilter); }
      params.push(Math.max(limit * 4, 24));

      const sql = `
        SELECT d.id, d.channel, d.actor, d.kind, d.text, d.tags, d.importance, d.ts,
               bm25(echo_fts) AS bm25_score
        FROM echo_fts
        JOIN echo_docs d ON d.id = echo_fts.id
        WHERE ${whereParts.join(' AND ')}
        ORDER BY bm25_score ASC, d.ts DESC
        LIMIT ?
      `;
      try {
        const ftsRows = db.prepare(sql).all(...params);
        for (let i = 0; i < ftsRows.length; i += 1) {
          const row = ftsRows[i];
          const entry = ensureCandidate(row);
          entry.ftsRank = i + 1;
          entry.ftsRaw = -Number(row.bm25_score || 0);
        }
      } catch {
        // Fallback safety: malformed FTS5 input must never crash retrieval
      }
    }

    // Stage 2: Pure-JS Float32 Cosine Similarity
    const queryVec = opts.vector ? extractVectorFromRecord(null, opts.vector) : null;
    if (queryVec) {
      const whereParts = ['vec IS NOT NULL', 'vec_norm > 0'];
      const params = [];
      if (channelFilter) { whereParts.push('channel = ?'); params.push(channelFilter); }
      if (kindFilter) { whereParts.push('kind = ?'); params.push(kindFilter); }

      const vecRows = db.prepare(`
        SELECT id, channel, actor, kind, text, tags, importance, ts, vec, vec_norm
        FROM echo_docs
        WHERE ${whereParts.join(' AND ')}
      `).all(...params);

      const scoredVec = [];
      for (const row of vecRows) {
        const docF32 = blobToFloat32(row.vec);
        const sim = cosineSimilarity(queryVec.f32, queryVec.norm, docF32, Number(row.vec_norm) || 0);
        if (sim > 0) scoredVec.push({ row, sim });
      }
      scoredVec.sort((a, b) => b.sim - a.sim);
      const topVec = scoredVec.slice(0, Math.max(limit * 4, 24));
      for (let i = 0; i < topVec.length; i += 1) {
        const { row, sim } = topVec[i];
        const entry = ensureCandidate(row);
        entry.vecRank = i + 1;
        entry.vecSim = sim;
      }
    }

    // Stage 3: 1-hop Graph Expansion from top lexical/vector seeds
    if (expandGraph && candidates.size > 0 && graphWeight > 0) {
      const seeds = [...candidates.values()]
        .map((c) => {
          const base =
            (c.ftsRank ? ftsWeight / (rrfK + c.ftsRank) : 0) +
            (c.vecRank ? vecWeight / (rrfK + c.vecRank) : 0);
          return { id: c.doc.id, base };
        })
        .filter((s) => s.base > 0)
        .sort((a, b) => b.base - a.base)
        .slice(0, Math.min(8, Math.max(limit, 4)));

      const graphAccum = new Map();
      for (const seed of seeds) {
        const edges = stmtNeighbors.all(seed.id, seed.id, 16);
        for (const edge of edges) {
          const peerId = edge.src === seed.id ? edge.dst : edge.src;
          const w = Number(edge.weight) || 0;
          if (w <= 0) continue;
          graphAccum.set(peerId, (graphAccum.get(peerId) || 0) + seed.base * w);
        }
      }

      const graphRanked = [...graphAccum.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, Math.max(limit * 3, 16));

      let rankIdx = 0;
      for (const [peerId, gScore] of graphRanked) {
        const docRow = stmtDocById.get(peerId);
        if (!docRow) continue;
        if (channelFilter && docRow.channel !== channelFilter) continue;
        if (kindFilter && docRow.kind !== kindFilter) continue;
        rankIdx += 1;
        const entry = ensureCandidate(docRow);
        entry.graphRank = rankIdx;
        entry.graphRaw = gScore;
      }
    }

    // Stage 4: Weighted RRF Fusion
    const results = [];
    for (const c of candidates.values()) {
      const ftsScore = c.ftsRank ? ftsWeight / (rrfK + c.ftsRank) : 0;
      const vecScore = c.vecRank
        ? (vecWeight / (rrfK + c.vecRank)) + (vecWeight * 0.005 * c.vecSim)
        : 0;
      const graphScore = c.graphRank ? graphWeight / (rrfK + c.graphRank) : 0;
      const total = ftsScore + vecScore + graphScore;
      if (total <= 0) continue;
      results.push({
        ...c.doc,
        score: Number(total.toFixed(6)),
        breakdown: {
          fts: Number(ftsScore.toFixed(6)),
          vector: Number(vecScore.toFixed(6)),
          graph: Number(graphScore.toFixed(6)),
          cosine: Number(c.vecSim.toFixed(6)),
        },
      });
    }

    results.sort((a, b) => (b.score - a.score) || (b.ts - a.ts));
    return results.slice(0, limit);
  }

  function stats() {
    if (closed) {
      return { docs: 0, edges: 0, vectorized: 0, dbPath, closed: true };
    }
    return {
      docs: Number(stmtCountDocs.get()?.cnt || 0),
      edges: Number(stmtCountEdges.get()?.cnt || 0),
      vectorized: Number(stmtCountVec.get()?.cnt || 0),
      dbPath,
      closed: false,
    };
  }

  function close() {
    if (closed) return { ok: true, alreadyClosed: true };
    closed = true;
    try {
      db.close();
    } catch {
      // Ignore close errors if already finalized
    }
    return { ok: true, alreadyClosed: false };
  }

  return { indexRecord, search, addEdge, neighbors, stats, close };
}

/* ============================================================================
 * 2. Huanqi (Anti-Degradation Pure Brake System)
 * ========================================================================== */

/**
 * Character n-gram containment ratio in [0, 1].
 * Measures |grams(a) ∩ grams(b)| / min(|grams(a)|, |grams(b)|).
 */
export function ngramContainment(a, b, n = 4) {
  const sA = normalizeWhitespace(a).toLowerCase();
  const sB = normalizeWhitespace(b).toLowerCase();
  const size = Math.max(1, Math.floor(Number(n) || 4));
  if (!sA || !sB) return 0;
  if (sA.length < size || sB.length < size) {
    return sA === sB ? 1 : 0;
  }

  const gramsA = new Set();
  for (let i = 0; i <= sA.length - size; i += 1) {
    gramsA.add(sA.slice(i, i + size));
  }
  const gramsB = new Set();
  for (let i = 0; i <= sB.length - size; i += 1) {
    gramsB.add(sB.slice(i, i + size));
  }

  const denom = Math.min(gramsA.size, gramsB.size);
  if (denom === 0) return 0;

  let overlap = 0;
  const [smaller, larger] = gramsA.size <= gramsB.size ? [gramsA, gramsB] : [gramsB, gramsA];
  for (const g of smaller) {
    if (larger.has(g)) overlap += 1;
  }
  return Number((overlap / denom).toFixed(4));
}

/**
 * Detect exact trailing periodic repetition at the end of a generation.
 * Catches LLM degenerate repetition loops.
 */
export function detectTrailingCycle(text, minUnit = 6, minRepeats = 3) {
  const s = String(text ?? '').trimEnd();
  const unitMin = Math.max(1, Math.floor(Number(minUnit) || 6));
  const repMin = Math.max(2, Math.floor(Number(minRepeats) || 3));
  const len = s.length;

  if (len < unitMin * repMin) {
    return { detected: false, unit: '', unitLength: 0, repeats: 0, tailRatio: 0 };
  }

  const maxUnitLen = Math.min(Math.floor(len / repMin), 512);
  for (let unitLen = unitMin; unitLen <= maxUnitLen; unitLen += 1) {
    const unit = s.slice(len - unitLen);
    if (!unit.trim()) continue;
    let repeats = 1;
    let cursor = len - unitLen * 2;
    while (cursor >= 0 && s.slice(cursor, cursor + unitLen) === unit) {
      repeats += 1;
      cursor -= unitLen;
    }
    if (repeats >= repMin) {
      return {
        detected: true,
        unit,
        unitLength: unitLen,
        repeats,
        tailRatio: Number(((unitLen * repeats) / len).toFixed(4)),
      };
    }
  }

  return { detected: false, unit: '', unitLength: 0, repeats: 0, tailRatio: 0 };
}

/**
 * Sliding window of recent assistant turns for cross-turn repetition detection.
 */
export class DeclWindow {
  constructor(maxSize = 8) {
    this.maxSize = Math.max(1, Math.floor(Number(maxSize) || 8));
    this._items = [];
  }

  push(text, meta = {}) {
    const normalized = String(text ?? '');
    if (!normalized.trim()) return this._items.length;
    this._items.push({ text: normalized, ts: Date.now(), meta });
    while (this._items.length > this.maxSize) {
      this._items.shift();
    }
    return this._items.length;
  }

  entries() {
    return this._items.slice();
  }

  size() {
    return this._items.length;
  }

  clear() {
    this._items.length = 0;
  }

  maxContainment(text, n = 4) {
    let bestScore = 0;
    let matchedIndex = -1;
    for (let i = 0; i < this._items.length; i += 1) {
      const score = ngramContainment(text, this._items[i].text, n);
      if (score > bestScore) {
        bestScore = score;
        matchedIndex = i;
      }
    }
    return { score: bestScore, matchedIndex };
  }
}

/**
 * Tracks consecutive degradation signals across turns and drives
 * healthy | warning | braked state transitions.
 */
export class DegradationTracker {
  constructor(cfg = {}) {
    this.ngramSize = Math.max(2, Math.floor(Number(cfg.ngramSize) || 4));
    this.windowSize = Math.max(1, Math.floor(Number(cfg.windowSize) || 8));
    this.warnThreshold = Number.isFinite(Number(cfg.warnThreshold)) ? Number(cfg.warnThreshold) : 0.55;
    this.brakeThreshold = Number.isFinite(Number(cfg.brakeThreshold)) ? Number(cfg.brakeThreshold) : 0.78;
    this.consecutiveToBrake = Math.max(1, Math.floor(Number(cfg.consecutiveToBrake) || 2));
    this.minUnit = Math.max(1, Math.floor(Number(cfg.minUnit) || 6));
    this.minRepeats = Math.max(2, Math.floor(Number(cfg.minRepeats) || 3));
    this.minTextLen = Math.max(1, Math.floor(Number(cfg.minTextLen) || 12));

    this.window = new DeclWindow(this.windowSize);
    this._state = 'healthy';
    this._consecutiveDegraded = 0;
    this._totalTurns = 0;
    this._warningCount = 0;
    this._brakeCount = 0;
    this._lastScore = 0;
    this._lastReason = 'ok';
    this._lastCycleDetected = false;
  }

  /**
   * Pure read-only evaluation of candidate text against current window & cycle rules.
   */
  analyze(text) {
    const raw = String(text ?? '');
    const trimmed = normalizeWhitespace(raw);
    const cycle = detectTrailingCycle(raw, this.minUnit, this.minRepeats);

    if (cycle.detected) {
      return {
        state: 'braked',
        score: 1,
        reason: 'trailing-cycle',
        cycleDetected: true,
        cycle,
        maxContainment: 1,
        matchedIndex: -1,
      };
    }

    const cross = trimmed.length >= this.minTextLen
      ? this.window.maxContainment(trimmed, this.ngramSize)
      : { score: 0, matchedIndex: -1 };

    let state = 'healthy';
    let reason = 'ok';
    const nextConsecutive = this._consecutiveDegraded + 1;

    if (cross.score >= this.brakeThreshold) {
      reason = 'high-ngram-repetition';
      state = (cross.score >= 0.9 || nextConsecutive >= this.consecutiveToBrake) ? 'braked' : 'warning';
    } else if (cross.score >= this.warnThreshold) {
      reason = 'ngram-repetition';
      state = nextConsecutive >= this.consecutiveToBrake ? 'braked' : 'warning';
    }

    return {
      state,
      score: cross.score,
      reason,
      cycleDetected: false,
      cycle,
      maxContainment: cross.score,
      matchedIndex: cross.matchedIndex,
    };
  }

  /**
   * Analyze a produced turn, update degradation state machine, and append to DeclWindow.
   */
  recordTurn(text, meta = {}) {
    const result = this.analyze(text);
    this._totalTurns += 1;

    if (result.state === 'healthy') {
      this._consecutiveDegraded = 0;
      this._state = 'healthy';
    } else {
      this._consecutiveDegraded += 1;
      if (result.state === 'braked' || this._consecutiveDegraded >= this.consecutiveToBrake) {
        this._state = 'braked';
        this._brakeCount += 1;
      } else {
        this._state = 'warning';
        this._warningCount += 1;
      }
    }

    this._lastScore = result.score;
    this._lastReason = result.reason;
    this._lastCycleDetected = result.cycleDetected;

    if (String(text ?? '').trim()) {
      this.window.push(text, meta);
    }

    return {
      state: this._state,
      score: result.score,
      reason: result.reason,
      cycleDetected: result.cycleDetected,
      cycle: result.cycle,
      consecutiveDegraded: this._consecutiveDegraded,
    };
  }

  status() {
    return {
      state: this._state,
      consecutiveDegraded: this._consecutiveDegraded,
      totalTurns: this._totalTurns,
      warningCount: this._warningCount,
      brakeCount: this._brakeCount,
      windowSize: this.windowSize,
      windowUsed: this.window.size(),
      lastScore: this._lastScore,
      lastReason: this._lastReason,
      lastCycleDetected: this._lastCycleDetected,
    };
  }

  reset() {
    this.window.clear();
    this._state = 'healthy';
    this._consecutiveDegraded = 0;
    this._totalTurns = 0;
    this._warningCount = 0;
    this._brakeCount = 0;
    this._lastScore = 0;
    this._lastReason = 'ok';
    this._lastCycleDetected = false;
    return this.status();
  }
}

/* ============================================================================
 * 3. KV Cache Static Prefix + <runtime_tail> Guard
 * ========================================================================== */

const DYNAMIC_CONTAMINATION_RE = /\b20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|\b1[6-9]\d{11}\b/;

export function createPromptCache() {
  let totalComposed = 0;
  let hits = 0;
  let misses = 0;
  let prefixSwitches = 0;
  let contaminationWarnings = 0;
  let lastPrefixHash = null;
  const seenHashes = new Set();

  function hashPrefix(staticPrefix) {
    return sha256Hex(String(staticPrefix ?? ''));
  }

  function compose(staticPrefix = '', runtimeTail = '') {
    const prefix = String(staticPrefix ?? '');
    const tail = String(runtimeTail ?? '');
    const digest = hashPrefix(prefix);

    totalComposed += 1;
    if (lastPrefixHash !== null && digest === lastPrefixHash) {
      hits += 1;
    } else {
      misses += 1;
      if (lastPrefixHash !== null) prefixSwitches += 1;
    }
    lastPrefixHash = digest;
    seenHashes.add(digest);

    if (prefix && DYNAMIC_CONTAMINATION_RE.test(prefix)) {
      contaminationWarnings += 1;
    }

    if (!tail) return prefix;
    const block = `${RUNTIME_TAIL_OPEN}\n${tail}\n${RUNTIME_TAIL_CLOSE}`;
    return prefix ? `${prefix}\n${block}` : block;
  }

  function extractRuntimeTail(prompt) {
    const s = String(prompt ?? '');
    const openIdx = s.lastIndexOf(RUNTIME_TAIL_OPEN);
    if (openIdx === -1) return '';
    const contentStart = openIdx + RUNTIME_TAIL_OPEN.length;
    const closeIdx = s.indexOf(RUNTIME_TAIL_CLOSE, contentStart);
    if (closeIdx === -1) return '';
    return s.slice(contentStart, closeIdx).replace(/^\r?\n/, '').replace(/\r?\n$/, '');
  }

  function stats() {
    const hitRate = totalComposed > 0 ? Number((hits / totalComposed).toFixed(4)) : 0;
    return {
      totalComposed,
      hits,
      misses,
      hitRate,
      prefixSwitches,
      uniquePrefixes: seenHashes.size,
      lastPrefixHash,
      contaminationWarnings,
    };
  }

  return { compose, extractRuntimeTail, hashPrefix, stats };
}

/* ============================================================================
 * 4. SurfCore Kernel Pack Entry: createKernel(options, deps)
 * ========================================================================== */

export async function createKernel(options = {}, deps = {}) {
  const defaultFactory = deps?.defaultFactory;
  if (typeof defaultFactory !== 'function') {
    throw new TypeError(
      'agentsoul.echo-huanqi kernel requires deps.defaultFactory (a SurfCore kernel factory function)'
    );
  }

  const base = await defaultFactory(options);
  if (!base || typeof base !== 'object') {
    throw new Error('deps.defaultFactory did not return a valid SurfCore kernel instance');
  }

  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const echo = createEchoIndex({ stateDir: options.stateDir ?? null, now });
  const huanqiTracker = new DegradationTracker(options.huanqi ?? {});
  const promptCache = createPromptCache();

  let closed = false;
  let unsubscribeMemory = null;
  let origIngest = null;
  let origRead = null;
  let origRecall = null;
  let memoryPatchedInPlace = false;
  // One-shot read->recall vector relay for SurfCore handle(), where memory.read
  // receives ingestCtx.vector but the immediate memory.recall does not.
  let pendingReadVector = null;
  let vectorRelayHits = 0;

  function backfillFromMemory() {
    if (closed) return 0;
    let count = 0;
    const records = typeof base.memory?.snapshot === 'function' ? base.memory.snapshot() : [];
    const vectorById = new Map();
    if (typeof base.memory?.vector === 'function') {
      try {
        for (const vRec of base.memory.vector() ?? []) {
          const vec = extractVectorFromRecord(vRec, null);
          if (vec) vectorById.set(recordIdOf(vRec), vec.f32);
        }
      } catch {
        // Vector snapshot unavailable; continue with narrative records
      }
    }
    if (Array.isArray(records)) {
      for (const rec of records) {
        if (!rec || typeof rec !== 'object') continue;
        const vec = vectorById.get(recordIdOf(rec)) ?? null;
        const res = echo.indexRecord(rec, vec);
        if (res.indexed) count += 1;
      }
    }
    return count;
  }

  // Track record IDs indexed synchronously by wrappedIngest so the microtask
  // subscribeMemory callback does not write the same record twice.
  const syncedByIngest = new Set();

  // Subscribe to SurfCore memory stream (owner viewer); handles any out-of-band
  // admissions (e.g. rememberOnce) without duplicating synchronous ingest writes.
  if (typeof base.subscribeMemory === 'function') {
    try {
      const ownerViewer = { channelId: '__echo_owner__', isOwner: true, kind: 'private' };
      const unsub = base.subscribeMemory(
        ownerViewer,
        (rec) => {
          if (!closed && rec && rec.duplicate !== true) {
            const rid = recordIdOf(rec);
            if (syncedByIngest.delete(rid)) return;
            try { echo.indexRecord(rec); } catch {}
          }
        },
        () => {},
      );
      if (typeof unsub === 'function') unsubscribeMemory = unsub;
    } catch {
      unsubscribeMemory = null;
    }
  }

  // Build wrapped memory.ingest and memory.recall preserving strict visibility gates
  function makeWrappedIngest(rawIngest) {
    return function wrappedIngest(event = {}, ctx = {}) {
      const record = rawIngest.call(this, event, ctx);
      if (!closed && record && record.duplicate !== true) {
        try {
          echo.indexRecord(record, ctx?.vector ?? null);
          if (unsubscribeMemory) {
            const rid = recordIdOf(record);
            if (syncedByIngest.size > 4096) syncedByIngest.clear();
            syncedByIngest.add(rid);
          }
        } catch {}
      }
      return record;
    };
  }

  function makeWrappedRead(rawRead) {
    return function wrappedRead(viewer = {}, opts = {}) {
      if (!closed && opts && Array.isArray(opts.vector) && opts.vector.length > 0) {
        pendingReadVector = {
          vector: opts.vector,
          text: String(opts.text ?? ''),
          channelId: String(viewer?.channelId ?? ''),
          isOwner: viewer?.isOwner === true,
          at: Number(now()) || Date.now(),
        };
      } else {
        pendingReadVector = null;
      }
      return rawRead.call(this, viewer, opts);
    };
  }

  function consumeRelayedVector(params = {}) {
    if (Array.isArray(params?.vector) && params.vector.length > 0) {
      pendingReadVector = null;
      return params.vector;
    }
    if (!pendingReadVector) return null;
    const saved = pendingReadVector;
    pendingReadVector = null; // Strictly one-shot to avoid cross-turn leakage
    const currentNow = Number(now()) || Date.now();
    if (currentNow - saved.at > 5000) return null;
    const viewer = params?.viewer ?? {};
    if (String(params?.text ?? '') !== saved.text) return null;
    if (String(viewer?.channelId ?? '') !== saved.channelId) return null;
    if ((viewer?.isOwner === true) !== saved.isOwner) return null;
    vectorRelayHits += 1;
    return saved.vector;
  }

  function makeWrappedRecall(rawRecall) {
    return function wrappedRecall(params = {}) {
      const baseResults = rawRecall.call(this, params);
      const list = Array.isArray(baseResults) ? [...baseResults] : [];
      const queryVector = consumeRelayedVector(params);
      if (closed) return list;

      const max = Math.max(0, Number(params?.max ?? 3));
      if (list.length >= max) return list;

      const queryParts = [];
      if (typeof params?.text === 'string' && params.text.trim()) queryParts.push(params.text);
      if (Array.isArray(params?.tags) && params.tags.length) queryParts.push(params.tags.join(' '));
      const queryText = queryParts.join(' ').trim();
      if (!queryText && !queryVector) return list;

      // Strict visibility gate: only records inside base.memory.visible(viewer) may ever be returned
      const viewer = params?.viewer ?? {};
      const visibleList = typeof base.memory?.visible === 'function'
        ? base.memory.visible(viewer)
        : [];
      if (!Array.isArray(visibleList) || visibleList.length === 0) return list;

      const visibleById = new Map();
      for (const rec of visibleList) {
        if (!rec || rec.silent === true) continue;
        visibleById.set(recordIdOf(rec), rec);
      }
      if (visibleById.size === 0) return list;

      const excludeRec = params?.exclude ?? null;
      const excludeId = excludeRec ? recordIdOf(excludeRec) : '';
      const seenIds = new Set();
      const seenRefs = new Set();
      for (const item of list) {
        if (item?.record) {
          seenRefs.add(item.record);
          seenIds.add(recordIdOf(item.record));
        }
      }

      let hits = [];
      try {
        // Pre-filter by channel for non-owner viewers so private memories cannot crowd out Top-K slots
        const channelHint = viewer?.isOwner === true
          ? null
          : (typeof viewer?.channelId === 'string' && viewer.channelId ? viewer.channelId : null);
        hits = echo.search(queryText, {
          limit: Math.max(max * 4, 16),
          vector: queryVector,
          ...(channelHint ? { channel: channelHint } : {}),
        });
      } catch {
        return list;
      }

      for (const hit of hits) {
        if (list.length >= max) break;
        if (!hit?.id || hit.id === excludeId || seenIds.has(hit.id)) continue;
        const candidate = visibleById.get(hit.id);
        if (!candidate || candidate === excludeRec || seenRefs.has(candidate)) continue;
        seenIds.add(hit.id);
        seenRefs.add(candidate);
        list.push({ record: candidate, score: hit.score, via: 'echo' });
      }
      return list;
    };
  }

  let exposedMemory = base.memory;
  if (base.memory && typeof base.memory === 'object') {
    const canPatchInPlace = !Object.isFrozen(base.memory) && Object.isExtensible(base.memory);
    if (canPatchInPlace) {
      if (typeof base.memory.ingest === 'function') {
        origIngest = base.memory.ingest;
        base.memory.ingest = makeWrappedIngest(origIngest);
      }
      if (typeof base.memory.read === 'function') {
        origRead = base.memory.read;
        base.memory.read = makeWrappedRead(origRead);
      }
      if (typeof base.memory.recall === 'function') {
        origRecall = base.memory.recall;
        base.memory.recall = makeWrappedRecall(origRecall);
      }
      memoryPatchedInPlace = true;
    } else {
      const memClone = Object.create(Object.getPrototypeOf(base.memory));
      Object.defineProperties(memClone, Object.getOwnPropertyDescriptors(base.memory));
      if (typeof base.memory.ingest === 'function') {
        memClone.ingest = makeWrappedIngest(base.memory.ingest.bind(base.memory));
      }
      if (typeof base.memory.read === 'function') {
        memClone.read = makeWrappedRead(base.memory.read.bind(base.memory));
      }
      if (typeof base.memory.recall === 'function') {
        memClone.recall = makeWrappedRecall(base.memory.recall.bind(base.memory));
      }
      exposedMemory = memClone;
    }
  }

  // Initial backfill from existing memory snapshot
  backfillFromMemory();

  // Construct decorated kernel preserving every property, getter, and method on base
  const decorated = Object.create(Object.getPrototypeOf(base));
  Object.defineProperties(decorated, Object.getOwnPropertyDescriptors(base));

  if (exposedMemory !== base.memory) {
    Object.defineProperty(decorated, 'memory', {
      value: exposedMemory,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  const origRespond = typeof base.respond === 'function' ? base.respond.bind(base) : null;
  const origLoad = typeof base.load === 'function' ? base.load.bind(base) : null;
  const origSnapshot = typeof base.snapshot === 'function' ? base.snapshot.bind(base) : null;

  decorated.load = function load(...args) {
    const res = origLoad ? origLoad(...args) : null;
    if (res !== null && !closed) {
      try { backfillFromMemory(); } catch {}
    }
    return res;
  };

  decorated.respond = async function respond(event = {}, viewer = {}, request = {}) {
    if (!origRespond) {
      throw new Error('Base SurfCore kernel does not implement respond()');
    }
    const result = await origRespond(event, viewer, request);
    if (!result || typeof result !== 'object') return result;

    const intents = Array.isArray(result.intents) ? result.intents : [];
    const sayTexts = intents
      .filter((intent) => intent && intent.kind === 'say' && typeof intent.text === 'string' && intent.text.trim())
      .map((intent) => intent.text);

    let huanqiInfo;
    if (sayTexts.length > 0) {
      const combined = sayTexts.join('\n');
      const check = huanqiTracker.recordTurn(combined, {
        channel: event?.from?.channel ?? null,
        actor: event?.from?.actor ?? null,
      });
      if (check.state === 'braked' || check.state === 'warning') {
        try {
          base.audit?.record?.({
            kind: check.state === 'braked' ? 'huanqi.braked' : 'huanqi.warning',
            state: check.state,
            score: check.score,
            reason: check.reason,
            cycleDetected: check.cycleDetected,
            channel: event?.from?.channel ?? null,
          });
        } catch {}
      }
      huanqiInfo = {
        state: check.state,
        score: check.score,
        reason: check.reason,
        cycleDetected: check.cycleDetected,
      };
    } else {
      const st = huanqiTracker.status();
      huanqiInfo = {
        state: st.state,
        score: 0,
        reason: 'no-say-intent',
        cycleDetected: false,
      };
    }

    return { ...result, huanqi: huanqiInfo };
  };

  decorated.snapshot = function snapshot(...args) {
    const baseSnap = origSnapshot ? origSnapshot(...args) : {};
    return {
      ...baseSnap,
      echo: { ...echo.stats(), vectorRelayHits },
      huanqi: huanqiTracker.status(),
      promptCache: promptCache.stats(),
    };
  };

  decorated.echo = echo;
  decorated.huanqi = {
    analyze: (text) => huanqiTracker.analyze(text),
    recordTurn: (text, meta) => huanqiTracker.recordTurn(text, meta),
    status: () => huanqiTracker.status(),
    reset: () => huanqiTracker.reset(),
    ngramContainment,
    detectTrailingCycle,
    window: huanqiTracker.window,
  };
  decorated.promptCache = promptCache;

  decorated.close = function close() {
    if (closed) return { ok: true, alreadyClosed: true };
    closed = true;

    if (typeof unsubscribeMemory === 'function') {
      try { unsubscribeMemory(); } catch {}
      unsubscribeMemory = null;
    }
    pendingReadVector = null;
    if (memoryPatchedInPlace && base.memory) {
      try {
        if (origIngest) base.memory.ingest = origIngest;
        if (origRead) base.memory.read = origRead;
        if (origRecall) base.memory.recall = origRecall;
      } catch {}
      memoryPatchedInPlace = false;
    }

    echo.close();
    if (typeof base.close === 'function') {
      try { base.close(); } catch {}
    }
    return { ok: true, alreadyClosed: false };
  };

  return decorated;
}
