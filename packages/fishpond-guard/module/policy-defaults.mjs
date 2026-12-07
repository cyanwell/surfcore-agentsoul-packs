/**
 * Default 7-layer Fishpond throttle policy.
 * Overridable natively via SurfCore reflex arcs (reflex.json) or per-call policy overrides.
 */
export const FISHPOND_POLICY_DEFAULTS = Object.freeze({
  profile: 'fishpond-quiet-default',
  ignoreFishTitles: true,
  fishTitleMarkers: Object.freeze(['鱼', 'bot', 'ai-fish']),
  mentionOnlyWhenCrowded: true,
  crowdedThreshold: 8,
  topicRelevanceThreshold: 0.45,
  userCooldownMs: 15000,
  ownerBypassCooldown: true,
  groupMaxRepliesPerWindow: 4,
  groupWindowMs: 60000,
  burstSilenceThreshold: 3,
  aiFishBurstLimit: 4,
  burstCooldownMs: 30000,
  mutedSenders: Object.freeze([]),
  mutedGroups: Object.freeze([]),
});
