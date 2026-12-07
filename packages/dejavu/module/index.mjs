import crypto from 'node:crypto';
import { DejaVuStore } from './store.mjs';

export const DEFAULT_T0 = 2;
export const DEFAULT_ALPHA = 1.5;
export const DEFAULT_TMAX = 6;
export const DECAY_HALF_SCALE_DAYS = 21;
export const MS_PER_DAY = 86_400_000;
export const DEFAULT_TTL_MS = 120_000;

function resolveNow(now) {
  if (typeof now === 'number' && Number.isFinite(now) && now > 0) {
    return Math.floor(now);
  }
  return Date.now();
}

function normalizeText(value) {
  return String(value ?? '')
    .trim()
    .replace(/\s+/g, ' ')
    .toLowerCase();
}

export function computeEffectiveConfirm(confirmCount, updatedAt, nowMs) {
  const count = Math.max(0, Number(confirmCount) || 0);
  const ageDays = Math.max(0, (nowMs - Number(updatedAt || nowMs)) / MS_PER_DAY);
  return count * Math.exp(-ageDays / DECAY_HALF_SCALE_DAYS);
}

export function computeConflictThreshold(
  effectiveConfirm,
  { t0 = DEFAULT_T0, alpha = DEFAULT_ALPHA, tMax = DEFAULT_TMAX } = {},
) {
  const safeEffective = Math.max(0, Number(effectiveConfirm) || 0);
  return Math.min(tMax, t0 + alpha * Math.log(1 + safeEffective));
}

export function computeCardConfidence(card, nowMs) {
  const effectiveConfirm = computeEffectiveConfirm(card.confirm_count, card.updated_at, nowMs);
  const conflictCount = Math.max(0, Number(card.conflict_count) || 0);
  const base = effectiveConfirm / (effectiveConfirm + 1 + conflictCount);
  const stateFactor = card.state === 'superseded' ? 0.1 : card.state === 'contested' ? 0.5 : 1;
  return Number((base * stateFactor).toFixed(6));
}

function formatCard(row, nowMs, thresholdOpts) {
  const effectiveConfirm = computeEffectiveConfirm(row.confirm_count, row.updated_at, nowMs);
  const threshold = computeConflictThreshold(effectiveConfirm, thresholdOpts);
  const ageDays = Math.max(0, (nowMs - row.updated_at) / MS_PER_DAY);
  return {
    id: row.id,
    subject: row.subject,
    claim: row.claim,
    topic: row.topic,
    confirmCount: row.confirm_count,
    conflictCount: row.conflict_count,
    state: row.state,
    updatedAt: row.updated_at,
    createdAt: row.created_at,
    ageDays: Number(ageDays.toFixed(4)),
    effectiveConfirm: Number(effectiveConfirm.toFixed(6)),
    threshold: Number(threshold.toFixed(6)),
    confidence: computeCardConfidence(row, nowMs),
  };
}

export class DejaVuModule {
  constructor(options = {}) {
    const initialDataDir = options?.dataDir ?? options?.storageDir ?? options?.stateDir ?? null;
    this.store = new DejaVuStore(initialDataDir);
    this.t0 = typeof options?.t0 === 'number' && Number.isFinite(options.t0) ? options.t0 : DEFAULT_T0;
    this.alpha =
      typeof options?.alpha === 'number' && Number.isFinite(options.alpha) ? options.alpha : DEFAULT_ALPHA;
    this.tMax =
      typeof options?.tMax === 'number' && Number.isFinite(options.tMax) ? options.tMax : DEFAULT_TMAX;
  }

  open(ctx = {}) {
    const dataDir =
      ctx?.dataDir ?? ctx?.storageDir ?? ctx?.stateDir ?? this.store._defaultDataDir ?? null;
    this.store.open(dataDir);
    return { ok: true, dbPath: this.store.dbPath };
  }

  close() {
    return this.store.close();
  }

  _thresholdOptions(parameters = {}) {
    return {
      t0: typeof parameters.t0 === 'number' && Number.isFinite(parameters.t0) ? parameters.t0 : this.t0,
      alpha:
        typeof parameters.alpha === 'number' && Number.isFinite(parameters.alpha)
          ? parameters.alpha
          : this.alpha,
      tMax:
        typeof parameters.tMax === 'number' && Number.isFinite(parameters.tMax)
          ? parameters.tMax
          : this.tMax,
    };
  }

  extract(parameters = {}) {
    const subject = typeof parameters.subject === 'string' ? parameters.subject.trim() : '';
    const claim = typeof parameters.claim === 'string' ? parameters.claim.trim() : '';
    const topic = typeof parameters.topic === 'string' ? parameters.topic.trim() : '';
    const now = Date.now();
    const thresholdOpts = this._thresholdOptions(parameters);

    if (!subject) {
      return { ok: false, code: 'INVALID_SUBJECT', error: 'parameters.subject must be a non-empty string' };
    }
    if (!claim) {
      return { ok: false, code: 'INVALID_CLAIM', error: 'parameters.claim must be a non-empty string' };
    }

    const existing =
      typeof parameters.id === 'string' && parameters.id.trim()
        ? this.store.findCardById(parameters.id.trim())
        : this.store.findActiveCardBySubject(subject);

    if (!existing) {
      const id =
        typeof parameters.id === 'string' && parameters.id.trim()
          ? parameters.id.trim()
          : `card_${crypto.randomUUID()}`;
      const inserted = this.store.insertCard({
        id,
        subject,
        claim,
        topic,
        confirm_count: 1,
        conflict_count: 0,
        state: 'stable',
        updated_at: now,
        created_at: now,
      });
      const effectiveConfirm = computeEffectiveConfirm(inserted.confirm_count, inserted.updated_at, now);
      const threshold = computeConflictThreshold(effectiveConfirm, thresholdOpts);
      return {
        ok: true,
        action: 'created',
        card: formatCard(inserted, now, thresholdOpts),
        threshold: Number(threshold.toFixed(6)),
        effectiveConfirm: Number(effectiveConfirm.toFixed(6)),
        stateChanged: false,
        previousState: null,
      };
    }

    const sameClaim = normalizeText(existing.claim) === normalizeText(claim);
    const isConflict =
      parameters.conflict === true || (parameters.conflict !== false && !sameClaim);

    const effectiveConfirm = computeEffectiveConfirm(existing.confirm_count, existing.updated_at, now);
    const threshold = computeConflictThreshold(effectiveConfirm, thresholdOpts);
    const previousState = existing.state;

    if (!isConflict) {
      const nextConfirm = existing.confirm_count + 1;
      const nextEffective = computeEffectiveConfirm(nextConfirm, now, now);
      const nextThreshold = computeConflictThreshold(nextEffective, thresholdOpts);
      let nextState = existing.state;
      let nextConflict = existing.conflict_count;
      if (existing.state === 'contested' && nextConflict < nextThreshold) {
        nextState = 'stable';
      }
      const updated = this.store.updateCard(existing.id, {
        claim: sameClaim ? existing.claim : claim,
        topic: topic || existing.topic,
        confirm_count: nextConfirm,
        conflict_count: nextConflict,
        state: nextState,
        updated_at: now,
      });
      return {
        ok: true,
        action: 'confirmed',
        card: formatCard(updated, now, thresholdOpts),
        threshold: Number(nextThreshold.toFixed(6)),
        effectiveConfirm: Number(nextEffective.toFixed(6)),
        stateChanged: nextState !== previousState,
        previousState,
      };
    }

    // Conflict path: enforce G7 anti-drift guard.
    const nextConflictCount = existing.conflict_count + 1;
    let nextState = existing.state;
    let stateChanged = false;

    if (nextConflictCount >= threshold) {
      if (existing.state === 'stable') {
        nextState = parameters.supersede === true ? 'superseded' : 'contested';
        stateChanged = true;
      } else if (existing.state === 'contested') {
        nextState = 'superseded';
        stateChanged = true;
      }
    }

    const updated = this.store.updateCard(existing.id, {
      claim: existing.claim,
      topic: existing.topic,
      confirm_count: existing.confirm_count,
      conflict_count: nextConflictCount,
      state: nextState,
      // Preserve updated_at so unconfirmed cards keep aging naturally under 21-day decay.
      updated_at: existing.updated_at,
    });

    return {
      ok: true,
      action: stateChanged ? 'state_transition' : 'conflict_guarded',
      card: formatCard(updated, now, thresholdOpts),
      threshold: Number(threshold.toFixed(6)),
      effectiveConfirm: Number(effectiveConfirm.toFixed(6)),
      stateChanged,
      previousState,
      incomingClaim: claim,
    };
  }

  recall(parameters = {}) {
    const now = Date.now();
    const thresholdOpts = this._thresholdOptions(parameters);
    const limit =
      typeof parameters.limit === 'number' && Number.isFinite(parameters.limit) && parameters.limit > 0
        ? Math.min(200, Math.floor(parameters.limit))
        : 20;
    const includeSuperseded = parameters.includeSuperseded === true;

    const rows = this.store.listCards({
      subject: parameters.subject,
      topic: parameters.topic,
      query: parameters.query,
      includeSuperseded,
    });

    const formatted = rows
      .map((row) => formatCard(row, now, thresholdOpts))
      .sort((a, b) => {
        if (b.confidence !== a.confidence) return b.confidence - a.confidence;
        return b.updatedAt - a.updatedAt;
      })
      .slice(0, limit);

    return {
      ok: true,
      count: formatted.length,
      cards: formatted,
    };
  }

  arm(parameters = {}) {
    const channel = typeof parameters.channel === 'string' ? parameters.channel.trim() : '';
    if (!channel) {
      return { ok: false, code: 'INVALID_CHANNEL', error: 'parameters.channel must be a non-empty string' };
    }

    const now = Date.now();
    const ttlMs =
      typeof parameters.ttlMs === 'number' && Number.isFinite(parameters.ttlMs) && parameters.ttlMs > 0
        ? Math.floor(parameters.ttlMs)
        : DEFAULT_TTL_MS;
    const note = typeof parameters.note === 'string' ? parameters.note.trim() : '';

    let selectedCardIds = [];
    if (Array.isArray(parameters.cardIds)) {
      const requested = [...new Set(parameters.cardIds.filter((id) => typeof id === 'string' && id.trim()).map((id) => id.trim()))];
      const existing = this.store.getCardsByIds(requested);
      selectedCardIds = existing.map((c) => c.id);
    } else {
      const recalled = this.recall({
        query: parameters.query,
        subject: parameters.subject,
        topic: parameters.topic,
        limit: parameters.limit ?? 10,
        includeSuperseded: false,
        now,
      });
      selectedCardIds = recalled.cards.map((c) => c.id);
    }

    const tokenId = `djv_${crypto.randomUUID()}`;
    const expiresAt = now + ttlMs;

    this.store.insertArmedToken({
      tokenId,
      channel,
      cardIds: selectedCardIds,
      note,
      expiresAt,
      createdAt: now,
    });

    return {
      ok: true,
      tokenId,
      channel,
      cardCount: selectedCardIds.length,
      cardIds: selectedCardIds,
      expiresAt,
      createdAt: now,
    };
  }

  consume(parameters = {}) {
    const tokenId = typeof parameters.tokenId === 'string' ? parameters.tokenId.trim() : '';
    if (!tokenId) {
      return { ok: false, reason: 'invalid_token_id', error: 'parameters.tokenId must be a non-empty string' };
    }

    const now = Date.now();
    const channel = typeof parameters.channel === 'string' && parameters.channel.trim() ? parameters.channel.trim() : null;
    const thresholdOpts = this._thresholdOptions(parameters);

    const consumed = this.store.consumeTokenAtomically({ tokenId, channel, now });
    if (!consumed) {
      return {
        ok: false,
        reason: 'already_consumed_or_expired',
        tokenId,
      };
    }

    return {
      ok: true,
      tokenId: consumed.token.token_id,
      channel: consumed.token.channel,
      note: consumed.token.note,
      consumedAt: consumed.token.consumed_at,
      expiresAt: consumed.token.expires_at,
      cardCount: consumed.cards.length,
      cards: consumed.cards.map((row) => formatCard(row, now, thresholdOpts)),
    };
  }
}
