/**
 * SQLite-backed idempotent outbox for Fishpond outbound delivery.
 * Core safety law: once a record enters the "unconfirmed" terminal state
 * (e.g., network timeout / ECONNRESET), automatic retry/resend is strictly
 * forbidden to prevent duplicate-send storms.
 */
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const TERMINAL_SETTLED = new Set(['confirmed', 'discarded']);
const VALID_SETTLE_STATES = new Set(['confirmed', 'failed', 'unconfirmed', 'discarded']);

function normalizeRow(row) {
  if (!row) return null;
  let payload = null;
  try {
    payload = JSON.parse(row.payload_json);
  } catch {
    payload = row.payload_json;
  }
  return {
    idempotencyKey: row.idempotency_key,
    channel: row.channel,
    targetId: row.target_id,
    payload,
    status: row.status,
    attemptCount: row.attempt_count,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    externalRef: row.external_ref ?? null,
    errorCode: row.error_code ?? null,
    errorMessage: row.error_message ?? null,
    settledBy: row.settled_by ?? null,
  };
}

export class FishpondOutbox {
  constructor(dataDir = null) {
    this.dataDir = typeof dataDir === 'string' && dataDir.trim() ? dataDir : null;
    this.db = null;
  }

  _ensureDb() {
    if (this.db) return this.db;
    let dbPath = ':memory:';
    if (this.dataDir) {
      fs.mkdirSync(this.dataDir, { recursive: true });
      dbPath = path.join(this.dataDir, 'fishpond-outbox.sqlite');
    }
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA busy_timeout = 5000;');
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA synchronous = NORMAL;');
    db.exec(`
      CREATE TABLE IF NOT EXISTS fishpond_outbox (
        idempotency_key TEXT PRIMARY KEY,
        channel TEXT NOT NULL,
        target_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL,
        attempt_count INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        external_ref TEXT,
        error_code TEXT,
        error_message TEXT,
        settled_by TEXT
      );
    `);
    this.db = db;
    return db;
  }

  get(idempotencyKey) {
    const db = this._ensureDb();
    const row = db
      .prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?')
      .get(idempotencyKey);
    return normalizeRow(row);
  }

  /**
   * Create or inspect an idempotent outbox record before sending.
   * Never authorizes resend if existing status is confirmed, discarded, or unconfirmed.
   */
  begin(params = {}) {
    const key = typeof params.idempotencyKey === 'string' ? params.idempotencyKey.trim() : '';
    if (!key || key.length > 256) {
      return {
        ok: false,
        action: 'reject_invalid',
        error: 'idempotencyKey must be a non-empty string up to 256 chars.',
      };
    }

    const db = this._ensureDb();
    const now = Date.now();
    const channel = typeof params.channel === 'string' && params.channel.trim()
      ? params.channel.trim()
      : 'group-chat';
    const targetId = typeof params.targetId === 'string' && params.targetId.trim()
      ? params.targetId.trim()
      : 'unknown-target';
    const payloadJson = JSON.stringify(params.payload ?? {});

    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = normalizeRow(
        db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key)
      );

      if (existing) {
        if (TERMINAL_SETTLED.has(existing.status)) {
          db.exec('COMMIT');
          return {
            ok: true,
            action: 'skip_already_settled',
            record: existing,
          };
        }
        if (existing.status === 'unconfirmed') {
          db.exec('COMMIT');
          return {
            ok: true,
            action: 'hold_unconfirmed',
            reason: 'unconfirmed_no_auto_retry',
            record: existing,
          };
        }
        if (existing.status === 'pending') {
          db.exec('COMMIT');
          return {
            ok: true,
            action: 'hold_unconfirmed',
            reason: 'pending_in_flight',
            record: existing,
          };
        }
        if (existing.status === 'failed') {
          if (params.allowRetryFailed === false) {
            db.exec('COMMIT');
            return {
              ok: true,
              action: 'skip_already_settled',
              reason: 'failed_retry_disabled',
              record: existing,
            };
          }
          const nextAttempt = existing.attemptCount + 1;
          const upd = db.prepare(
            `UPDATE fishpond_outbox
             SET status = 'pending', attempt_count = ?, updated_at = ?, error_code = NULL, error_message = NULL
             WHERE idempotency_key = ? AND status = 'failed'`
          ).run(nextAttempt, now, key);
          const updated = normalizeRow(
            db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key)
          );
          db.exec('COMMIT');
          if (upd.changes !== 1) {
            return {
              ok: true,
              action: 'hold_unconfirmed',
              reason: 'concurrent_state_change',
              record: updated,
            };
          }
          return {
            ok: true,
            action: 'send',
            record: updated,
          };
        }
      }

      db.prepare(
        `INSERT INTO fishpond_outbox
         (idempotency_key, channel, target_id, payload_json, status, attempt_count, created_at, updated_at, external_ref, error_code, error_message, settled_by)
         VALUES (?, ?, ?, ?, 'pending', 1, ?, ?, NULL, NULL, NULL, NULL)`
      ).run(key, channel, targetId, payloadJson, now, now);

      const created = normalizeRow(
        db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key)
      );
      db.exec('COMMIT');
      return {
        ok: true,
        action: 'send',
        record: created,
      };
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      throw err;
    }
  }

  /**
   * Transition an outbox record to a valid terminal or retryable failure state.
   * Once in "unconfirmed", automatic transitions to pending/failed are strictly forbidden;
   * only manual reconciliation (manualVerified: true -> confirmed) or discarded is allowed.
   */
  settle(params = {}) {
    const key = typeof params.idempotencyKey === 'string' ? params.idempotencyKey.trim() : '';
    const targetStatus = typeof params.status === 'string' ? params.status.trim() : '';
    if (!key) {
      return { ok: false, reason: 'missing_idempotency_key', error: 'idempotencyKey is required.' };
    }
    if (!VALID_SETTLE_STATES.has(targetStatus)) {
      return {
        ok: false,
        reason: 'invalid_target_status',
        error: `status must be one of: ${[...VALID_SETTLE_STATES].join(', ')}.`,
      };
    }

    const db = this._ensureDb();
    const now = Date.now();
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = normalizeRow(
        db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key)
      );
      if (!existing) {
        db.exec('COMMIT');
        return { ok: false, reason: 'not_found', error: `Outbox record "${key}" does not exist.` };
      }

      const externalRef = typeof params.externalRef === 'string' ? params.externalRef : existing.externalRef;
      const errorCode = typeof params.errorCode === 'string' ? params.errorCode : existing.errorCode;
      const errorMessage = typeof params.errorMessage === 'string' ? params.errorMessage : existing.errorMessage;
      const settledBy = typeof params.settledBy === 'string' && params.settledBy.trim()
        ? params.settledBy.trim()
        : params.manualVerified === true
          ? 'manual'
          : 'system';

      if (TERMINAL_SETTLED.has(existing.status)) {
        db.exec('COMMIT');
        if (existing.status === targetStatus) {
          return { ok: true, idempotent: true, record: existing };
        }
        return {
          ok: false,
          blocked: true,
          reason: 'already_terminal',
          error: `Record "${key}" is already in immutable terminal state "${existing.status}".`,
          record: existing,
        };
      }

      if (existing.status === 'unconfirmed') {
        if (targetStatus === 'unconfirmed') {
          db.exec('COMMIT');
          return { ok: true, idempotent: true, record: existing };
        }
        if (targetStatus === 'discarded') {
          const r = db.prepare(
            `UPDATE fishpond_outbox
             SET status = 'discarded', updated_at = ?, error_code = ?, error_message = ?, settled_by = ?
             WHERE idempotency_key = ? AND status = 'unconfirmed'`
          ).run(now, errorCode, errorMessage, settledBy, key);
          const rec = normalizeRow(db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key));
          db.exec('COMMIT');
          return r.changes === 1
            ? { ok: true, idempotent: false, record: rec }
            : { ok: false, blocked: true, reason: 'concurrent_state_change', record: rec };
        }
        if (targetStatus === 'confirmed' && params.manualVerified === true) {
          const r = db.prepare(
            `UPDATE fishpond_outbox
             SET status = 'confirmed', updated_at = ?, external_ref = ?, settled_by = ?
             WHERE idempotency_key = ? AND status = 'unconfirmed'`
          ).run(now, externalRef, settledBy, key);
          const rec = normalizeRow(db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key));
          db.exec('COMMIT');
          return r.changes === 1
            ? { ok: true, idempotent: false, record: rec }
            : { ok: false, blocked: true, reason: 'concurrent_state_change', record: rec };
        }
        db.exec('COMMIT');
        return {
          ok: false,
          blocked: true,
          reason: 'unconfirmed_no_auto_retry',
          error: 'Record is in unconfirmed state; automatic retry/failure reset is forbidden. Use manualVerified=true to confirm after human verification, or transition to discarded.',
          record: existing,
        };
      }

      if (existing.status === 'failed') {
        if (targetStatus === 'failed') {
          db.exec('COMMIT');
          return { ok: true, idempotent: true, record: existing };
        }
        if (targetStatus === 'discarded') {
          const r = db.prepare(
            `UPDATE fishpond_outbox
             SET status = 'discarded', updated_at = ?, error_code = ?, error_message = ?, settled_by = ?
             WHERE idempotency_key = ? AND status = 'failed'`
          ).run(now, errorCode, errorMessage, settledBy, key);
          const rec = normalizeRow(db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key));
          db.exec('COMMIT');
          return r.changes === 1
            ? { ok: true, idempotent: false, record: rec }
            : { ok: false, blocked: true, reason: 'concurrent_state_change', record: rec };
        }
        db.exec('COMMIT');
        return {
          ok: false,
          blocked: true,
          reason: 'invalid_transition_from_failed',
          error: `Cannot settle directly from "failed" to "${targetStatus}" without starting a new attempt via fishpond.outbox.begin.`,
          record: existing,
        };
      }

      const r = db.prepare(
        `UPDATE fishpond_outbox
         SET status = ?, updated_at = ?, external_ref = ?, error_code = ?, error_message = ?, settled_by = ?
         WHERE idempotency_key = ? AND status = 'pending'`
      ).run(targetStatus, now, externalRef, errorCode, errorMessage, settledBy, key);
      const rec = normalizeRow(db.prepare('SELECT * FROM fishpond_outbox WHERE idempotency_key = ?').get(key));
      db.exec('COMMIT');
      return r.changes === 1
        ? { ok: true, idempotent: false, record: rec }
        : { ok: false, blocked: true, reason: 'concurrent_state_change', record: rec };
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      throw err;
    }
  }

  close() {
    if (this.db) {
      try {
        this.db.close();
      } catch {
        // Ignore close error on already-closed handle.
      }
      this.db = null;
    }
  }
}
