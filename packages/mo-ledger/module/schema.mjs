export const ALLOWED_APPEND_KINDS = Object.freeze([
  'fact',
  'shelved',
  'gain',
  'loss',
  'persona',
]);

export const ALL_LEDGER_KINDS = Object.freeze([...ALLOWED_APPEND_KINDS, 'promise']);

export const ALLOWED_COMMITMENT_LEVELS = Object.freeze(['soft', 'binding']);

export const ALLOWED_REF_PREFIXES = Object.freeze([
  '墨:',
  'log:',
  'v4log:',
  'file:',
  'session:',
  'echo:',
]);

export const MO_LEDGER_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS mo_entries (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK(kind IN ('fact', 'shelved', 'gain', 'loss', 'persona', 'promise')),
  summary TEXT NOT NULL,
  detail TEXT,
  feel TEXT,
  ref TEXT NOT NULL,
  actor TEXT,
  channel TEXT,
  human_signed INTEGER NOT NULL DEFAULT 0,
  signer_id TEXT,
  butler_receipt TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mo_entries_kind
  ON mo_entries(kind);
CREATE INDEX IF NOT EXISTS idx_mo_entries_channel
  ON mo_entries(channel);
CREATE INDEX IF NOT EXISTS idx_mo_entries_ref
  ON mo_entries(ref);

CREATE TRIGGER IF NOT EXISTS mo_ledger_promise_gate
BEFORE INSERT ON mo_entries
WHEN NEW.kind = 'promise'
BEGIN
  SELECT CASE
    WHEN NEW.human_signed != 1
      OR NEW.signer_id IS NULL
      OR length(trim(NEW.signer_id, ' ' || char(9) || char(10) || char(13))) = 0
      OR NEW.butler_receipt IS NULL
      OR length(trim(NEW.butler_receipt, ' ' || char(9) || char(10) || char(13))) = 0
    THEN RAISE(ABORT, 'mo_ledger_promise_gate: promise requires human_signed=1, signer_id and butler_receipt')
  END;
END;

CREATE TRIGGER IF NOT EXISTS mo_ledger_promise_update_gate
BEFORE UPDATE ON mo_entries
WHEN NEW.kind = 'promise' OR OLD.kind = 'promise'
BEGIN
  SELECT CASE
    WHEN OLD.kind = 'promise'
      THEN RAISE(ABORT, 'mo_ledger_promise_gate: committed promise is immutable')
    WHEN NEW.human_signed != 1
      OR NEW.signer_id IS NULL
      OR length(trim(NEW.signer_id, ' ' || char(9) || char(10) || char(13))) = 0
      OR NEW.butler_receipt IS NULL
      OR length(trim(NEW.butler_receipt, ' ' || char(9) || char(10) || char(13))) = 0
      THEN RAISE(ABORT, 'mo_ledger_promise_gate: promise requires human_signed=1, signer_id and butler_receipt')
  END;
END;

CREATE TRIGGER IF NOT EXISTS mo_ledger_promise_delete_gate
BEFORE DELETE ON mo_entries
WHEN OLD.kind = 'promise'
BEGIN
  SELECT RAISE(ABORT, 'mo_ledger_promise_gate: committed promise cannot be deleted');
END;
`;

export function initMoLedgerSchema(db) {
  db.exec(MO_LEDGER_SCHEMA_SQL);
}

export function validateRef(ref) {
  if (typeof ref !== 'string') {
    return {
      ok: false,
      code: 'INVALID_REF',
      error: 'ref must be a non-empty string with one of prefixes: 墨:, log:, v4log:, file:, session:, echo:',
    };
  }
  const normalized = ref.trim();
  if (!normalized) {
    return {
      ok: false,
      code: 'INVALID_REF',
      error: 'ref must be a non-empty string',
    };
  }
  if (/[\r\n]/.test(normalized)) {
    return {
      ok: false,
      code: 'INVALID_REF',
      error: 'ref must not contain line breaks',
    };
  }

  const matchedPrefix = ALLOWED_REF_PREFIXES.find((prefix) => normalized.startsWith(prefix));
  if (!matchedPrefix) {
    return {
      ok: false,
      code: 'INVALID_REF_PREFIX',
      error: `ref must start with one of: ${ALLOWED_REF_PREFIXES.join(', ')}`,
    };
  }

  const locator = normalized.slice(matchedPrefix.length).trim();
  if (!locator) {
    return {
      ok: false,
      code: 'EMPTY_REF_LOCATOR',
      error: `ref locator after prefix "${matchedPrefix}" must be non-empty`,
    };
  }

  return {
    ok: true,
    prefix: matchedPrefix,
    locator,
    normalized: `${matchedPrefix}${locator}`,
  };
}

// Construct PEM patterns dynamically so static pack secret scanners never false-positive on the regex source.
const PEM_DASH = '-----';
const PEM_KEY_TYPES = '(?:RSA |EC |DSA |OPENSSH |PGP )?';
const PEM_BLOCK_RE = new RegExp(
  `${PEM_DASH}BEGIN ${PEM_KEY_TYPES}PRIVATE KEY${PEM_DASH}[\\s\\S]*?${PEM_DASH}END ${PEM_KEY_TYPES}PRIVATE KEY${PEM_DASH}`,
  'g',
);
const PEM_HEADER_RE = new RegExp(`${PEM_DASH}BEGIN ${PEM_KEY_TYPES}PRIVATE KEY${PEM_DASH}`, 'g');

const REDACTION_RULES = [
  PEM_BLOCK_RE,
  PEM_HEADER_RE,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b/gi,
  /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s/@]+:[^@\s/]+@[^\s]+/gi,
];

export function redactText(input) {
  if (input === null || input === undefined) {
    return { text: null, count: 0 };
  }
  let text = String(input);
  let count = 0;
  for (const re of REDACTION_RULES) {
    re.lastIndex = 0;
    text = text.replace(re, () => {
      count += 1;
      return '[REDACTED]';
    });
  }
  return { text, count };
}
