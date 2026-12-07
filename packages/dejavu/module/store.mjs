import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS recognition_cards (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  claim TEXT NOT NULL,
  topic TEXT NOT NULL DEFAULT '',
  confirm_count INTEGER NOT NULL DEFAULT 1,
  conflict_count INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'stable',
  updated_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recognition_cards_subject
  ON recognition_cards(subject);
CREATE INDEX IF NOT EXISTS idx_recognition_cards_topic
  ON recognition_cards(topic);
CREATE INDEX IF NOT EXISTS idx_recognition_cards_state
  ON recognition_cards(state);

CREATE TABLE IF NOT EXISTS armed_tokens (
  token_id TEXT PRIMARY KEY,
  channel TEXT NOT NULL,
  card_ids TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_armed_tokens_channel
  ON armed_tokens(channel);
`;

export function resolveDbPath(dataDir) {
  if (typeof dataDir === 'string' && dataDir.trim().length > 0 && dataDir.trim() !== ':memory:') {
    return path.join(path.resolve(dataDir.trim()), 'dejavu.sqlite');
  }
  return ':memory:';
}

export class DejaVuStore {
  constructor(defaultDataDir = null) {
    this._defaultDataDir = defaultDataDir;
    this._db = null;
    this._dbPath = null;
  }

  get dbPath() {
    return this._dbPath;
  }

  get isOpen() {
    return this._db !== null;
  }

  open(dataDir = this._defaultDataDir) {
    const targetPath = resolveDbPath(dataDir ?? this._defaultDataDir);
    if (this._db && this._dbPath === targetPath) {
      return this._db;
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
    db.exec(SCHEMA_SQL);
    this._db = db;
    this._dbPath = targetPath;
    return this._db;
  }

  ensureOpen() {
    if (!this._db) {
      return this.open(this._defaultDataDir);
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

  findCardById(id) {
    const db = this.ensureOpen();
    return db.prepare('SELECT * FROM recognition_cards WHERE id = ?').get(id) ?? null;
  }

  findActiveCardBySubject(subject) {
    const db = this.ensureOpen();
    return (
      db
        .prepare(
          `SELECT * FROM recognition_cards
           WHERE subject = ? AND state != 'superseded'
           ORDER BY updated_at DESC, created_at DESC
           LIMIT 1`,
        )
        .get(subject) ?? null
    );
  }

  insertCard(card) {
    const db = this.ensureOpen();
    db.prepare(
      `INSERT INTO recognition_cards
        (id, subject, claim, topic, confirm_count, conflict_count, state, updated_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      card.id,
      card.subject,
      card.claim,
      card.topic,
      card.confirm_count,
      card.conflict_count,
      card.state,
      card.updated_at,
      card.created_at,
    );
    return this.findCardById(card.id);
  }

  updateCard(id, patch) {
    const db = this.ensureOpen();
    db.prepare(
      `UPDATE recognition_cards
       SET claim = ?, topic = ?, confirm_count = ?, conflict_count = ?, state = ?, updated_at = ?
       WHERE id = ?`,
    ).run(
      patch.claim,
      patch.topic,
      patch.confirm_count,
      patch.conflict_count,
      patch.state,
      patch.updated_at,
      id,
    );
    return this.findCardById(id);
  }

  listCards({ subject, topic, query, includeSuperseded = false } = {}) {
    const db = this.ensureOpen();
    const clauses = [];
    const params = [];

    if (!includeSuperseded) {
      clauses.push("state != 'superseded'");
    }
    if (typeof subject === 'string' && subject.trim()) {
      clauses.push('subject = ?');
      params.push(subject.trim());
    }
    if (typeof topic === 'string' && topic.trim()) {
      clauses.push('topic = ?');
      params.push(topic.trim());
    }
    if (typeof query === 'string' && query.trim()) {
      const pattern = `%${query.trim().toLowerCase()}%`;
      clauses.push('(lower(subject) LIKE ? OR lower(claim) LIKE ? OR lower(topic) LIKE ?)');
      params.push(pattern, pattern, pattern);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    return db
      .prepare(`SELECT * FROM recognition_cards ${whereSql} ORDER BY updated_at DESC, created_at DESC`)
      .all(...params);
  }

  getCardsByIds(ids) {
    if (!Array.isArray(ids) || ids.length === 0) return [];
    const db = this.ensureOpen();
    const placeholders = ids.map(() => '?').join(', ');
    const rows = db
      .prepare(`SELECT * FROM recognition_cards WHERE id IN (${placeholders})`)
      .all(...ids);
    const byId = new Map(rows.map((r) => [r.id, r]));
    return ids.map((id) => byId.get(id)).filter(Boolean);
  }

  insertArmedToken({ tokenId, channel, cardIds, note, expiresAt, createdAt }) {
    const db = this.ensureOpen();
    db.prepare(
      `INSERT INTO armed_tokens
        (token_id, channel, card_ids, note, expires_at, consumed_at, created_at)
       VALUES (?, ?, ?, ?, ?, NULL, ?)`,
    ).run(tokenId, channel, JSON.stringify(cardIds), note, expiresAt, createdAt);
    return db.prepare('SELECT * FROM armed_tokens WHERE token_id = ?').get(tokenId);
  }

  consumeTokenAtomically({ tokenId, channel = null, now }) {
    const db = this.ensureOpen();
    db.exec('BEGIN IMMEDIATE');
    try {
      let result;
      if (typeof channel === 'string' && channel.trim().length > 0) {
        result = db
          .prepare(
            `UPDATE armed_tokens
             SET consumed_at = ?
             WHERE token_id = ?
               AND channel = ?
               AND consumed_at IS NULL
               AND expires_at > ?`,
          )
          .run(now, tokenId, channel.trim(), now);
      } else {
        result = db
          .prepare(
            `UPDATE armed_tokens
             SET consumed_at = ?
             WHERE token_id = ?
               AND consumed_at IS NULL
               AND expires_at > ?`,
          )
          .run(now, tokenId, now);
      }

      if (result.changes !== 1) {
        db.exec('ROLLBACK');
        return null;
      }

      const row = db.prepare('SELECT * FROM armed_tokens WHERE token_id = ?').get(tokenId);
      const cardIds = JSON.parse(row.card_ids || '[]');
      const cards = this.getCardsByIds(cardIds);
      db.exec('COMMIT');
      return { token: row, cardIds, cards };
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // Ignore rollback error if transaction already closed.
      }
      throw err;
    }
  }
}
