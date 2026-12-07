import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  ALLOWED_APPEND_KINDS,
  ALLOWED_COMMITMENT_LEVELS,
  initMoLedgerSchema,
  redactText,
  validateRef,
} from './schema.mjs';

function resolveDbPath(dataDir) {
  if (typeof dataDir === 'string' && dataDir.trim().length > 0 && dataDir.trim() !== ':memory:') {
    return path.join(path.resolve(dataDir.trim()), 'mo-ledger.sqlite');
  }
  return ':memory:';
}

function resolveNow(now) {
  if (typeof now === 'number' && Number.isFinite(now) && now > 0) {
    return Math.floor(now);
  }
  return Date.now();
}

function formatEntry(row) {
  if (!row) return null;
  return {
    seq: row.seq,
    kind: row.kind,
    summary: row.summary,
    detail: row.detail,
    feel: row.feel,
    ref: row.ref,
    actor: row.actor,
    channel: row.channel,
    humanSigned: row.human_signed === 1,
    signerId: row.signer_id,
    butlerReceipt: row.butler_receipt,
    createdAt: row.created_at,
  };
}

function parseMoSeqRef(ref) {
  if (typeof ref !== 'string' || !ref.startsWith('墨:')) return null;
  const tail = ref.slice('墨:'.length).trim();
  if (!/^\d+$/.test(tail)) return null;
  const num = Number.parseInt(tail, 10);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

export class MoLedgerModule {
  constructor(options = {}) {
    this._defaultDataDir = options?.dataDir ?? options?.storageDir ?? options?.stateDir ?? null;
    this._db = null;
    this._dbPath = null;
  }

  get dbPath() {
    return this._dbPath;
  }

  get isOpen() {
    return this._db !== null;
  }

  open(ctx = {}) {
    const dataDir =
      ctx?.dataDir ?? ctx?.storageDir ?? ctx?.stateDir ?? this._defaultDataDir ?? null;
    const targetPath = resolveDbPath(dataDir);
    if (this._db && this._dbPath === targetPath) {
      return { ok: true, dbPath: this._dbPath };
    }
    if (this._db) {
      this.close();
    }
    if (targetPath !== ':memory:') {
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    }
    const db = new DatabaseSync(targetPath);
    if (targetPath !== ':memory:') {
      db.exec('PRAGMA journal_mode = WAL;');
    }
    db.exec('PRAGMA busy_timeout = 5000;');
    initMoLedgerSchema(db);
    this._db = db;
    this._dbPath = targetPath;
    return { ok: true, dbPath: this._dbPath };
  }

  ensureOpen() {
    if (!this._db) {
      this.open({});
    }
    return this._db;
  }

  close() {
    if (this._db) {
      try {
        this._db.close();
      } finally {
        this._db = null;
        this._dbPath = null;
      }
    }
    return { ok: true };
  }

  _redactFields(parameters) {
    const summaryRes = redactText(parameters.summary.trim());
    const detailRes =
      parameters.detail !== undefined && parameters.detail !== null
        ? redactText(String(parameters.detail))
        : { text: null, count: 0 };
    const feelRes =
      parameters.feel !== undefined && parameters.feel !== null
        ? redactText(String(parameters.feel))
        : { text: null, count: 0 };
    return {
      summary: summaryRes.text,
      detail: detailRes.text,
      feel: feelRes.text,
      redactedCount: summaryRes.count + detailRes.count + feelRes.count,
    };
  }

  append(parameters = {}, meta = {}) {
    const kind = typeof parameters.kind === 'string' ? parameters.kind.trim() : '';
    if (kind === 'promise') {
      return {
        ok: false,
        code: 'PROMISE_REQUIRES_LEVEL1',
        error:
          "kind 'promise' cannot be written via mo.append; use level-1 capability 'mo.promise' with humanSigned=true, signerId, and butlerReceipt",
      };
    }
    if (!ALLOWED_APPEND_KINDS.includes(kind)) {
      return {
        ok: false,
        code: 'INVALID_KIND',
        error: `kind must be one of: ${ALLOWED_APPEND_KINDS.join(', ')}`,
      };
    }
    if (typeof parameters.summary !== 'string' || !parameters.summary.trim()) {
      return {
        ok: false,
        code: 'INVALID_SUMMARY',
        error: 'parameters.summary must be a non-empty string',
      };
    }

    const refCheck = validateRef(parameters.ref);
    if (!refCheck.ok) {
      return refCheck;
    }

    const { summary, detail, feel, redactedCount: baseRedacted } = this._redactFields(parameters);
    const refLocatorRedacted = redactText(refCheck.locator);
    const safeRef = `${refCheck.prefix}${refLocatorRedacted.text}`;
    const redactedCount = baseRedacted + refLocatorRedacted.count;
    const actor =
      typeof parameters.actor === 'string' && parameters.actor.trim()
        ? parameters.actor.trim()
        : typeof meta?.scope?.actor === 'string' && meta.scope.actor.trim()
          ? meta.scope.actor.trim()
          : null;
    const channel =
      typeof parameters.channel === 'string' && parameters.channel.trim()
        ? parameters.channel.trim()
        : typeof meta?.scope?.channel === 'string' && meta.scope.channel.trim()
          ? meta.scope.channel.trim()
          : null;
    const createdAt = Date.now();

    const db = this.ensureOpen();
    const info = db
      .prepare(
        `INSERT INTO mo_entries
          (kind, summary, detail, feel, ref, actor, channel, human_signed, signer_id, butler_receipt, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?)`,
      )
      .run(kind, summary, detail, feel, safeRef, actor, channel, createdAt);

    const row = db
      .prepare('SELECT * FROM mo_entries WHERE seq = ?')
      .get(Number(info.lastInsertRowid));

    return {
      ok: true,
      entry: formatEntry(row),
      redactedCount,
    };
  }

  promise(parameters = {}, meta = {}) {
    if (parameters.humanSigned !== true) {
      return {
        ok: false,
        code: 'HUMAN_SIGNATURE_REQUIRED',
        error: 'mo.promise requires parameters.humanSigned === true',
      };
    }
    if (meta?.scope?.isOwner !== true) {
      return {
        ok: false,
        code: 'OWNER_SCOPE_REQUIRED',
        error: 'mo.promise requires scope.isOwner === true',
      };
    }

    const commitmentLevel =
      typeof parameters.commitmentLevel === 'string' ? parameters.commitmentLevel.trim() : '';
    if (!ALLOWED_COMMITMENT_LEVELS.includes(commitmentLevel)) {
      return {
        ok: false,
        code: 'INVALID_COMMITMENT_LEVEL',
        error: `parameters.commitmentLevel must be one of: ${ALLOWED_COMMITMENT_LEVELS.join(', ')}`,
      };
    }

    if (typeof parameters.summary !== 'string' || !parameters.summary.trim()) {
      return {
        ok: false,
        code: 'INVALID_SUMMARY',
        error: 'parameters.summary must be a non-empty string',
      };
    }

    const refCheck = validateRef(parameters.ref);
    if (!refCheck.ok) {
      return refCheck;
    }

    const signerIdCandidate =
      typeof parameters.signerId === 'string' && parameters.signerId.trim()
        ? parameters.signerId.trim()
        : typeof meta?.scope?.signerId === 'string' && meta.scope.signerId.trim()
          ? meta.scope.signerId.trim()
          : typeof meta?.scope?.ownerId === 'string' && meta.scope.ownerId.trim()
            ? meta.scope.ownerId.trim()
            : '';

    if (!signerIdCandidate) {
      return {
        ok: false,
        code: 'SIGNER_ID_REQUIRED',
        error: 'mo.promise requires a non-empty signerId (parameters.signerId or scope.signerId)',
      };
    }

    let butlerReceipt =
      typeof parameters.butlerReceipt === 'string' && parameters.butlerReceipt.trim()
        ? parameters.butlerReceipt.trim()
        : typeof meta?.scope?.butlerReceipt === 'string' && meta.scope.butlerReceipt.trim()
          ? meta.scope.butlerReceipt.trim()
          : '';

    if (!butlerReceipt && typeof meta?.requestId === 'string' && meta.requestId.trim()) {
      butlerReceipt = `butler:${meta.requestId.trim()}:${signerIdCandidate}:${commitmentLevel}`;
    }

    if (!butlerReceipt) {
      return {
        ok: false,
        code: 'BUTLER_RECEIPT_REQUIRED',
        error: 'mo.promise requires butlerReceipt or an audited requestId in scope',
      };
    }

    const { summary, detail, feel, redactedCount: baseRedacted } = this._redactFields(parameters);
    const refLocatorRedacted = redactText(refCheck.locator);
    const safeRef = `${refCheck.prefix}${refLocatorRedacted.text}`;
    const redactedCount = baseRedacted + refLocatorRedacted.count;
    const actor =
      typeof parameters.actor === 'string' && parameters.actor.trim()
        ? parameters.actor.trim()
        : signerIdCandidate;
    const channel =
      typeof parameters.channel === 'string' && parameters.channel.trim()
        ? parameters.channel.trim()
        : typeof meta?.scope?.channel === 'string' && meta.scope.channel.trim()
          ? meta.scope.channel.trim()
          : null;
    const createdAt = Date.now();

    const db = this.ensureOpen();
    const info = db
      .prepare(
        `INSERT INTO mo_entries
          (kind, summary, detail, feel, ref, actor, channel, human_signed, signer_id, butler_receipt, created_at)
         VALUES ('promise', ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      )
      .run(
        summary,
        detail,
        feel,
        safeRef,
        actor,
        channel,
        signerIdCandidate,
        butlerReceipt,
        createdAt,
      );

    const row = db
      .prepare('SELECT * FROM mo_entries WHERE seq = ?')
      .get(Number(info.lastInsertRowid));

    return {
      ok: true,
      entry: formatEntry(row),
      commitmentLevel,
      redactedCount,
    };
  }

  list(parameters = {}) {
    const db = this.ensureOpen();
    const clauses = [];
    const values = [];

    if (typeof parameters.kind === 'string' && parameters.kind.trim()) {
      clauses.push('kind = ?');
      values.push(parameters.kind.trim());
    }
    if (typeof parameters.channel === 'string' && parameters.channel.trim()) {
      clauses.push('channel = ?');
      values.push(parameters.channel.trim());
    }
    if (typeof parameters.sinceSeq === 'number' && Number.isFinite(parameters.sinceSeq)) {
      clauses.push('seq > ?');
      values.push(Math.floor(parameters.sinceSeq));
    }

    const order = String(parameters.order || 'desc').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    const limit =
      typeof parameters.limit === 'number' && Number.isFinite(parameters.limit) && parameters.limit > 0
        ? Math.min(500, Math.floor(parameters.limit))
        : 50;

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db
      .prepare(`SELECT * FROM mo_entries ${whereSql} ORDER BY seq ${order} LIMIT ?`)
      .all(...values, limit);

    return {
      ok: true,
      count: rows.length,
      order: order.toLowerCase(),
      entries: rows.map(formatEntry),
    };
  }

  trace(parameters = {}) {
    const hasSeq = typeof parameters.seq === 'number' && Number.isInteger(parameters.seq) && parameters.seq > 0;
    const hasRef = typeof parameters.ref === 'string' && parameters.ref.trim().length > 0;

    if (!hasSeq && !hasRef) {
      return {
        ok: false,
        code: 'INVALID_TRACE_QUERY',
        error: 'mo.trace requires either a positive integer parameters.seq or a non-empty parameters.ref',
      };
    }

    const db = this.ensureOpen();
    const bySeq = new Map();
    let anchor = null;
    let targetRef = null;

    if (hasSeq) {
      const row = db.prepare('SELECT * FROM mo_entries WHERE seq = ?').get(parameters.seq);
      if (!row) {
        return { ok: false, code: 'NOT_FOUND', error: `No Mo Ledger entry found for seq=${parameters.seq}` };
      }
      anchor = row;
      targetRef = row.ref;
      bySeq.set(row.seq, row);

      // Include entries sharing the exact same ref.
      for (const sameRefRow of db
        .prepare('SELECT * FROM mo_entries WHERE ref = ? ORDER BY seq ASC')
        .all(row.ref)) {
        bySeq.set(sameRefRow.seq, sameRefRow);
      }

      // Walk upward through 墨:<seq> pointer links (cycle-safe).
      const visited = new Set([row.seq]);
      let cursor = row;
      for (let hop = 0; hop < 32; hop += 1) {
        const parentSeq = parseMoSeqRef(cursor.ref);
        if (!parentSeq || visited.has(parentSeq)) break;
        visited.add(parentSeq);
        const parentRow = db.prepare('SELECT * FROM mo_entries WHERE seq = ?').get(parentSeq);
        if (!parentRow) break;
        bySeq.set(parentRow.seq, parentRow);
        cursor = parentRow;
      }
    } else {
      const refCheck = validateRef(parameters.ref);
      if (!refCheck.ok) {
        return refCheck;
      }
      targetRef = refCheck.normalized;
      const rows = db
        .prepare('SELECT * FROM mo_entries WHERE ref = ? ORDER BY seq ASC')
        .all(targetRef);
      for (const r of rows) {
        bySeq.set(r.seq, r);
      }

      const linkedSeq = parseMoSeqRef(targetRef);
      if (linkedSeq) {
        const targetRow = db.prepare('SELECT * FROM mo_entries WHERE seq = ?').get(linkedSeq);
        if (targetRow) {
          bySeq.set(targetRow.seq, targetRow);
          anchor = targetRow;
        }
      }

      if (!anchor && rows.length > 0) {
        anchor = rows[0];
      }
      if (bySeq.size === 0) {
        return { ok: false, code: 'NOT_FOUND', error: `No Mo Ledger entry found for ref=${targetRef}` };
      }
    }

    const referencedBy = anchor
      ? db
          .prepare('SELECT * FROM mo_entries WHERE ref = ? ORDER BY seq ASC')
          .all(`墨:${anchor.seq}`)
          .map(formatEntry)
      : [];

    for (const child of referencedBy) {
      if (!bySeq.has(child.seq)) {
        const raw = db.prepare('SELECT * FROM mo_entries WHERE seq = ?').get(child.seq);
        if (raw) bySeq.set(raw.seq, raw);
      }
    }

    const chain = [...bySeq.values()]
      .sort((a, b) => a.seq - b.seq)
      .map(formatEntry);

    return {
      ok: true,
      anchor: formatEntry(anchor),
      ref: targetRef,
      count: chain.length,
      chain,
      referencedBy,
    };
  }
}
