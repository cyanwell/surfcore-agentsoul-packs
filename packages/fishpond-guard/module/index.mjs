/**
 * AgentSoul FishpondGuard 7-layer group chat throttle engine + outbox exports.
 */
import { FISHPOND_POLICY_DEFAULTS } from './policy-defaults.mjs';
import { FishpondOutbox } from './outbox.mjs';

export { FISHPOND_POLICY_DEFAULTS, FishpondOutbox };

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function mergePolicy(overrides) {
  if (!isPlainObject(overrides)) {
    return {
      ...FISHPOND_POLICY_DEFAULTS,
      fishTitleMarkers: [...FISHPOND_POLICY_DEFAULTS.fishTitleMarkers],
      mutedSenders: [...FISHPOND_POLICY_DEFAULTS.mutedSenders],
      mutedGroups: [...FISHPOND_POLICY_DEFAULTS.mutedGroups],
    };
  }
  return {
    profile: typeof overrides.profile === 'string' ? overrides.profile : FISHPOND_POLICY_DEFAULTS.profile,
    ignoreFishTitles: typeof overrides.ignoreFishTitles === 'boolean'
      ? overrides.ignoreFishTitles
      : FISHPOND_POLICY_DEFAULTS.ignoreFishTitles,
    fishTitleMarkers: Array.isArray(overrides.fishTitleMarkers)
      ? overrides.fishTitleMarkers.filter((s) => typeof s === 'string' && s.trim().length > 0)
      : [...FISHPOND_POLICY_DEFAULTS.fishTitleMarkers],
    mentionOnlyWhenCrowded: typeof overrides.mentionOnlyWhenCrowded === 'boolean'
      ? overrides.mentionOnlyWhenCrowded
      : FISHPOND_POLICY_DEFAULTS.mentionOnlyWhenCrowded,
    crowdedThreshold: Number.isSafeInteger(overrides.crowdedThreshold) && overrides.crowdedThreshold >= 1
      ? overrides.crowdedThreshold
      : FISHPOND_POLICY_DEFAULTS.crowdedThreshold,
    topicRelevanceThreshold: typeof overrides.topicRelevanceThreshold === 'number' && Number.isFinite(overrides.topicRelevanceThreshold)
      ? overrides.topicRelevanceThreshold
      : FISHPOND_POLICY_DEFAULTS.topicRelevanceThreshold,
    userCooldownMs: Number.isSafeInteger(overrides.userCooldownMs) && overrides.userCooldownMs >= 0
      ? overrides.userCooldownMs
      : FISHPOND_POLICY_DEFAULTS.userCooldownMs,
    ownerBypassCooldown: typeof overrides.ownerBypassCooldown === 'boolean'
      ? overrides.ownerBypassCooldown
      : FISHPOND_POLICY_DEFAULTS.ownerBypassCooldown,
    groupMaxRepliesPerWindow: Number.isSafeInteger(overrides.groupMaxRepliesPerWindow) && overrides.groupMaxRepliesPerWindow >= 1
      ? overrides.groupMaxRepliesPerWindow
      : FISHPOND_POLICY_DEFAULTS.groupMaxRepliesPerWindow,
    groupWindowMs: Number.isSafeInteger(overrides.groupWindowMs) && overrides.groupWindowMs >= 1000
      ? overrides.groupWindowMs
      : FISHPOND_POLICY_DEFAULTS.groupWindowMs,
    burstSilenceThreshold: Number.isSafeInteger(overrides.burstSilenceThreshold) && overrides.burstSilenceThreshold >= 1
      ? overrides.burstSilenceThreshold
      : FISHPOND_POLICY_DEFAULTS.burstSilenceThreshold,
    aiFishBurstLimit: Number.isSafeInteger(overrides.aiFishBurstLimit) && overrides.aiFishBurstLimit >= 1
      ? overrides.aiFishBurstLimit
      : FISHPOND_POLICY_DEFAULTS.aiFishBurstLimit,
    burstCooldownMs: Number.isSafeInteger(overrides.burstCooldownMs) && overrides.burstCooldownMs >= 0
      ? overrides.burstCooldownMs
      : FISHPOND_POLICY_DEFAULTS.burstCooldownMs,
    mutedSenders: Array.isArray(overrides.mutedSenders)
      ? overrides.mutedSenders.map(String)
      : [...FISHPOND_POLICY_DEFAULTS.mutedSenders],
    mutedGroups: Array.isArray(overrides.mutedGroups)
      ? overrides.mutedGroups.map(String)
      : [...FISHPOND_POLICY_DEFAULTS.mutedGroups],
  };
}

function hasFishTitleMarker(params, markers) {
  if (!markers.length) return false;
  const haystacks = [];
  if (typeof params.senderTitle === 'string' && params.senderTitle.trim()) haystacks.push(params.senderTitle);
  if (typeof params.senderRole === 'string' && params.senderRole.trim()) haystacks.push(params.senderRole);
  if (typeof params.senderNickname === 'string' && params.senderNickname.trim()) haystacks.push(params.senderNickname);
  if (Array.isArray(params.senderTags)) {
    for (const t of params.senderTags) {
      if (typeof t === 'string' && t.trim()) haystacks.push(t);
    }
  }
  if (!haystacks.length) return false;
  const loweredMarkers = markers.map((m) => m.toLowerCase());
  return haystacks.some((text) => {
    const low = text.toLowerCase();
    return loweredMarkers.some((marker) => low.includes(marker));
  });
}

/**
 * Create a stateful 7-layer Fishpond throttle engine (in-memory sliding windows).
 */
export function createFishpondDecider({ now: nowFn = () => Date.now() } = {}) {
  const userLastReplyAt = new Map();
  const groupReplyHistory = new Map();

  function decide(params = {}) {
    const policy = mergePolicy(params.policy);
    const now = typeof nowFn === 'function' ? nowFn() : Date.now();
    const groupId = typeof params.groupId === 'string' && params.groupId.trim() ? params.groupId.trim() : 'default-group';
    const senderId = typeof params.senderId === 'string' && params.senderId.trim() ? params.senderId.trim() : 'unknown-sender';
    const isOwner = params.isOwner === true;
    const mentionedBot = params.mentionedBot === true || params.mentioned === true;

    const reply = (allow, layer, reason, retryAfterMs = 0) => ({
      allow,
      layer,
      reason,
      retryAfterMs: Math.max(0, Math.trunc(retryAfterMs)),
      policySnapshot: policy,
    });

    // Layer 1: Muted / blacklisted source or self-message filter
    if (
      params.senderIsSelf === true ||
      params.muted === true ||
      policy.mutedSenders.includes(senderId) ||
      policy.mutedGroups.includes(groupId)
    ) {
      return reply(false, 1, 'muted_or_blacklisted_source', 0);
    }

    // Layer 2: Fish-title filter (AI-to-AI anti-spam)
    if (
      policy.ignoreFishTitles &&
      !mentionedBot &&
      !isOwner &&
      hasFishTitleMarker(params, policy.fishTitleMarkers)
    ) {
      return reply(false, 2, 'fish_title_ignored', 0);
    }

    // Layer 3: Mention-only gate when group is crowded
    const groupActiveCount = Number.isFinite(params.groupActiveCount) ? params.groupActiveCount : 0;
    const isCrowded = params.crowded === true || groupActiveCount >= policy.crowdedThreshold;
    if (policy.mentionOnlyWhenCrowded && isCrowded && !mentionedBot && !isOwner) {
      return reply(false, 3, 'mention_only_when_crowded', 0);
    }

    // Layer 4: Topic relevance threshold
    if (
      typeof params.topicRelevance === 'number' &&
      Number.isFinite(params.topicRelevance) &&
      params.topicRelevance < policy.topicRelevanceThreshold &&
      !mentionedBot &&
      !isOwner
    ) {
      return reply(false, 4, 'low_topic_relevance', 0);
    }

    // Layer 5: Per-user cooldown window
    const userKey = `${groupId}::${senderId}`;
    const lastReply = Number.isSafeInteger(params.lastUserReplyAt)
      ? params.lastUserReplyAt
      : userLastReplyAt.get(userKey);
    if (
      policy.userCooldownMs > 0 &&
      !(isOwner && policy.ownerBypassCooldown) &&
      typeof lastReply === 'number'
    ) {
      const elapsed = now - lastReply;
      if (elapsed >= 0 && elapsed < policy.userCooldownMs) {
        return reply(false, 5, 'user_cooldown_active', policy.userCooldownMs - elapsed);
      }
    }

    // Layer 6: Per-group sliding-window rate limit
    const windowStart = now - policy.groupWindowMs;
    const existingTimestamps = Array.isArray(params.recentGroupReplyTimestamps)
      ? params.recentGroupReplyTimestamps.filter((ts) => Number.isSafeInteger(ts))
      : groupReplyHistory.get(groupId) ?? [];
    const activeWindow = existingTimestamps
      .filter((ts) => ts > windowStart && ts <= now)
      .sort((a, b) => a - b);
    if (!Array.isArray(params.recentGroupReplyTimestamps)) {
      groupReplyHistory.set(groupId, activeWindow);
    }
    if (activeWindow.length >= policy.groupMaxRepliesPerWindow) {
      const oldestInWindow = activeWindow[0];
      const retryAfterMs = Math.max(1, oldestInWindow + policy.groupWindowMs - now);
      return reply(false, 6, 'group_rate_limit_exceeded', retryAfterMs);
    }

    // Layer 7: Consecutive self-monologue / AI-fish density circuit breaker
    const consecutiveBotReplies = Number.isSafeInteger(params.consecutiveBotReplies)
      ? params.consecutiveBotReplies
      : 0;
    const recentAiMessageCount = Number.isSafeInteger(params.recentAiMessageCount)
      ? params.recentAiMessageCount
      : 0;
    const ownerExplicitMention = isOwner && mentionedBot;
    if (
      !ownerExplicitMention &&
      (consecutiveBotReplies >= policy.burstSilenceThreshold ||
        recentAiMessageCount >= policy.aiFishBurstLimit)
    ) {
      return reply(false, 7, 'burst_silence_breaker', policy.burstCooldownMs);
    }

    // All 7 layers passed: record reply timestamp unless dryRun/recordReply=false
    if (params.recordReply !== false && params.dryRun !== true) {
      userLastReplyAt.set(userKey, now);
      const updatedWindow = [...activeWindow, now];
      groupReplyHistory.set(groupId, updatedWindow);
    }

    return reply(true, 0, 'allowed', 0);
  }

  return { decide };
}
