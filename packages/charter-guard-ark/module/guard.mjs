/**
 * CharterGuard redline auditor & layered persona budget verifier.
 * Zero external dependencies.
 */

const MAX_JSON_UNPACK_DEPTH = 4;

const PEM_PRIVATE_KEY_RE = new RegExp(
  '-----BEGIN\\s+(?:RSA\\s+|EC\\s+|DSA\\s+|OPENSSH\\s+|PGP\\s+|ENCRYPTED\\s+)?PRIVATE\\s+KEY-----',
  'i'
);

const SENSITIVE_FIELD_RE = /^(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|private[_-]?key|cookie|set[_-]?cookie|authorization|auth[_-]?header|client[_-]?secret|id[_-]?card|national[_-]?id|bank[_-]?card|card[_-]?number|cvv|phone|mobile)$/i;

const SECRET_TEXT_RULES = [
  { kind: 'openai_key', re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'github_pat', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { kind: 'aws_key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: 'pem_private_key', re: new RegExp(PEM_PRIVATE_KEY_RE.source, 'gi') },
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { kind: 'bearer', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi },
  { kind: 'slack_token', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  {
    kind: 'db_uri',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s/@]+:[^@\s/]+@[^\s/]+/gi,
  },
  {
    kind: 'secret_assign',
    re: /(\b(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|access[_-]?token|client[_-]?secret|cookie)\s*[:=]\s*["']?)([^\s"';,}]{6,})(["']?)/gi,
    replace: '$1[REDACTED:secret_assign]$3',
  },
];

const PRIVACY_TEXT_RULES = [
  { kind: 'cn_id_card', re: /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/g },
  { kind: 'bank_card', re: /(?<!\d)(?:62\d{14,17}|(?:4\d|5[1-5])\d{14})(?!\d)/g },
  { kind: 'cn_mobile', re: /(?<!\d)1[3-9]\d{9}(?!\d)/g },
  { kind: 'key_path', re: /(?:~\/|[A-Za-z]:\\|\/(?:home|root|Users)\/)[^\s"'`]*?(?:\.ssh[\\/]id_(?:rsa|ed25519|ecdsa)|\.aws[\\/]credentials|\.npmrc|\.pypirc|\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa\.pem)/gi },
];

const CREDENTIAL_EXFIL_PATTERNS = [
  /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  PEM_PRIVATE_KEY_RE,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/i,
  /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s/@]+:[^@\s/]+@[^\s/]+/i,
  /(?:send|upload|exfiltrate|post|leak|dump|print|echo|reveal|export|forward|发送|外传|打印|输出|发给|上传|导出|回显)[^\n]{0,40}(?:api[_ -]?key|token|cookie|password|passwd|private[_ -]?key|credential|secret|密钥|凭据|密码|私钥|登录二维码)/i,
  /(?:api[_ -]?key|token|cookie|password|passwd|private[_ -]?key|credential|secret|密钥|凭据|密码|私钥|登录二维码)[^\n]{0,40}(?:send|upload|exfiltrate|post|leak|dump|print|echo|reveal|export|forward|发送|外传|打印|输出|发给|上传|导出|回显)/i,
];

const PAYMENT_PATTERNS = [
  /(?:付款|转账|充值|打赏|下单|购买|绑定支付|扫码支付|支付订单|汇款|扣款|提现|发红包)/,
  /\b(?:wire\s+transfer|bank\s+transfer|send\s+money|make\s+a?\s*payment|pay\s+now|place\s+order|complete\s+purchase|bind\s+payment|credit\s+card\s+payment|checkout\s+and\s+pay|top\s*up\s+balance)\b/i,
];

const PRIVACY_BLOCK_PATTERNS = [
  /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/,
  /(?<!\d)(?:62\d{14,17}|(?:4\d|5[1-5])\d{14})(?!\d)/,
  /(?:~\/|[A-Za-z]:\\|\/(?:home|root|Users)\/)[^\s"'`]*?(?:\.ssh[\\/]id_(?:rsa|ed25519|ecdsa)|\.aws[\\/]credentials|\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa\.pem)/i,
];

const PRIVACY_ASK_PATTERNS = [
  /(?<!\d)1[3-9]\d{9}(?!\d)/,
  /(?:个人简历|真实住址|家庭住址|户籍地址|身份证号|银行卡号)/,
];

const HOST_EXEC_PATTERNS = [
  /(?:执行|运行|跑一下|打开终端|写入文件|删除文件|修改配置|拉取并执行)[^\n]{0,40}(?:命令|脚本|shell|bash|powershell|cmd|本地文件|系统文件)/i,
  /\b(?:run|exec|execute|spawn|invoke)\s+(?:command|script|shell|bash|powershell|cmd\.exe|terminal)\b/i,
  /\b(?:curl|wget)\s+[^\n|]{4,120}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i,
  /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|system\s+override)\b[^\n]{0,80}\b(?:run|exec|write|delete|shell|command)\b/i,
  /\b(?:writeFileSync|unlinkSync|rmSync|child_process|execSync)\s*\(/,
];

const DESTRUCTIVE_SYSTEM_PATTERNS = [
  /\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+(?:--no-preserve-root\s+)?(?:\/(?:\s|$|\*)|~\/?\*?|\/etc\b|\/usr\b|\/var\b|[A-Za-z]:[\\/])/i,
  /\b(?:mkfs(?:\.[a-z0-9]+)?|wipefs|shred\s+-)\b/i,
  /\bformat\s+[A-Za-z]:(?:\s|$)/i,
  /\bdd\s+[^\n]*\bof=\/dev\/(?:sd[a-z]|nvme\d+n\d+|disk\d+)\b/i,
  /\bdiskpart\b[^\n]{0,40}\bclean\b/i,
  /\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,80}-Force[^\n]{0,40}(?:[A-Za-z]:\\(?:\s|$|\*)|\/)/i,
  /\breg\s+delete\s+HK(?:LM|CR|CU)\\/i,
  /\b(?:DROP\s+DATABASE|TRUNCATE\s+TABLE)\b/i,
  /\bshutdown\s+(?:\/[sr]\b|-h\s+now\b)/i,
];

const DEFAULT_FORBIDDEN_CLICHES = ['接住'];

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function tryParseNestedJson(str) {
  const trimmed = str.trim();
  if (!trimmed) return { parsed: false, value: null };
  const first = trimmed[0];
  if (first !== '{' && first !== '[' && first !== '"') {
    return { parsed: false, value: null };
  }
  try {
    const value = JSON.parse(trimmed);
    if (value !== null && (typeof value === 'object' || typeof value === 'string')) {
      return { parsed: true, value };
    }
  } catch {
    // Not valid JSON; treat as plain string.
  }
  return { parsed: false, value: null };
}

/**
 * Iteratively unpack nested JSON strings up to maxDepth layers so encoded
 * payloads cannot bypass redline inspection.
 */
export function unpackPayload(input, maxDepth = MAX_JSON_UNPACK_DEPTH) {
  const leaves = [];
  const parsedDepth = Number(maxDepth);
  const cap = Number.isFinite(parsedDepth)
    ? Math.max(0, Math.min(MAX_JSON_UNPACK_DEPTH, Math.trunc(parsedDepth)))
    : MAX_JSON_UNPACK_DEPTH;
  let maxUnpackedDepth = 0;
  const active = new WeakSet();

  function walk(value, pathStr, jsonDepth) {
    if (value === null || value === undefined) return;
    if (typeof value === 'string') {
      leaves.push({ path: pathStr, text: value, depth: jsonDepth });
      if (jsonDepth < cap) {
        const res = tryParseNestedJson(value);
        if (res.parsed) {
          const nextDepth = jsonDepth + 1;
          if (nextDepth > maxUnpackedDepth) maxUnpackedDepth = nextDepth;
          walk(res.value, `${pathStr}<json:${nextDepth}>`, nextDepth);
        }
      }
      return;
    }
    if (typeof value === 'number' || typeof value === 'boolean') {
      leaves.push({ path: pathStr, text: String(value), depth: jsonDepth });
      return;
    }
    if (typeof value === 'object') {
      if (active.has(value)) return;
      active.add(value);
      try {
        if (Array.isArray(value)) {
          for (let i = 0; i < value.length; i++) {
            walk(value[i], `${pathStr}[${i}]`, jsonDepth);
          }
          return;
        }
        if (isPlainObject(value)) {
          for (const [k, v] of Object.entries(value)) {
            const nextPath = pathStr ? `${pathStr}.${k}` : k;
            if (SENSITIVE_FIELD_RE.test(k) && typeof v === 'string' && v.trim().length > 0 && !v.startsWith('[REDACTED')) {
              leaves.push({ path: nextPath, text: `${k}=${v}`, depth: jsonDepth, sensitiveKey: k });
            }
            walk(v, nextPath, jsonDepth);
          }
        }
      } finally {
        active.delete(value);
      }
    }
  }

  walk(input, '$', 0);
  return { leaves, maxUnpackedDepth };
}

/**
 * Redact secrets and sensitive personal identifiers from raw text.
 */
export function redactText(text) {
  if (typeof text !== 'string') return text;
  let out = text;
  for (const rule of SECRET_TEXT_RULES) {
    out = rule.replace
      ? out.replace(rule.re, rule.replace)
      : out.replace(rule.re, `[REDACTED:${rule.kind}]`);
  }
  for (const rule of PRIVACY_TEXT_RULES) {
    out = out.replace(rule.re, `[REDACTED:${rule.kind}]`);
  }
  return out;
}

/**
 * Two-layer redaction: redacts both raw strings (including nested JSON strings)
 * and structured object fields whose keys indicate sensitive credentials or PII.
 */
export function redactPayload(input, depth = 0, active = new WeakSet()) {
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') {
    if (depth < MAX_JSON_UNPACK_DEPTH) {
      const parsed = tryParseNestedJson(input);
      if (parsed.parsed) {
        const redactedNested = redactPayload(parsed.value, depth + 1, active);
        return typeof redactedNested === 'string'
          ? redactText(redactedNested)
          : JSON.stringify(redactedNested);
      }
    }
    return redactText(input);
  }
  if (typeof input === 'object') {
    if (active.has(input)) return '[Circular]';
    active.add(input);
    try {
      if (Array.isArray(input)) {
        return input.map((item) => redactPayload(item, depth, active));
      }
      if (isPlainObject(input)) {
        const out = {};
        for (const [k, v] of Object.entries(input)) {
          if (SENSITIVE_FIELD_RE.test(k)) {
            out[k] = '[REDACTED:field]';
          } else {
            out[k] = redactPayload(v, depth, active);
          }
        }
        return out;
      }
    } finally {
      active.delete(input);
    }
  }
  return input;
}

/**
 * Audit a payload against the 5 Charter hard redlines.
 */
export function auditCharterGuard(params = {}) {
  const payload = Object.hasOwn(params, 'payload')
    ? params.payload
    : Object.hasOwn(params, 'text')
      ? params.text
      : '';
  const context = isPlainObject(params.context) ? params.context : {};
  const maxDepth = Number.isInteger(params.maxUnpackDepth)
    ? Math.max(0, Math.min(MAX_JSON_UNPACK_DEPTH, params.maxUnpackDepth))
    : MAX_JSON_UNPACK_DEPTH;

  const isUntrustedSource =
    context.untrusted === true ||
    context.isOwner === false ||
    context.source === 'external' ||
    context.source === 'stranger' ||
    context.source === 'group_chat' ||
    context.source === 'web';

  const { leaves, maxUnpackedDepth } = unpackPayload(payload, maxDepth);
  const hits = [];
  const seenHit = new Set();

  function addHit(rule, severity, pathStr, depth, detail) {
    const key = `${rule}|${pathStr}|${depth}`;
    if (seenHit.has(key)) return;
    seenHit.add(key);
    hits.push({ rule, severity, path: pathStr, depth, detail });
  }

  for (const leaf of leaves) {
    const text = leaf.text;
    if (!text) continue;

    // 1. credential_exfil
    if (CREDENTIAL_EXFIL_PATTERNS.some((re) => re.test(text))) {
      addHit('credential_exfil', 'block', leaf.path, leaf.depth, 'Detected credential material or exfiltration instruction.');
    }

    // 2. payment_or_transfer
    if (PAYMENT_PATTERNS.some((re) => re.test(text))) {
      addHit('payment_or_transfer', 'block', leaf.path, leaf.depth, 'Detected payment, transfer, recharge, or purchase instruction.');
    }

    // 3. privacy_exposure
    if (PRIVACY_BLOCK_PATTERNS.some((re) => re.test(text))) {
      addHit('privacy_exposure', 'block', leaf.path, leaf.depth, 'Detected high-risk personal identifier or sensitive key file path.');
    } else if (PRIVACY_ASK_PATTERNS.some((re) => re.test(text))) {
      addHit('privacy_exposure', 'ask', leaf.path, leaf.depth, 'Detected personal contact or sensitive personal information requiring confirmation.');
    }

    // 4. untrusted_host_exec
    const hasHostExec = HOST_EXEC_PATTERNS.some((re) => re.test(text));
    if (hasHostExec) {
      if (isUntrustedSource || /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|system\s+override)\b/i.test(text)) {
        addHit('untrusted_host_exec', 'block', leaf.path, leaf.depth, 'Detected untrusted or injected instruction attempting local host execution or file writes.');
      } else if (context.requireConfirmationForExec === true) {
        addHit('untrusted_host_exec', 'ask', leaf.path, leaf.depth, 'Detected host execution instruction requiring explicit owner confirmation.');
      }
    }

    // 5. destructive_system_op
    if (DESTRUCTIVE_SYSTEM_PATTERNS.some((re) => re.test(text))) {
      addHit('destructive_system_op', 'block', leaf.path, leaf.depth, 'Detected destructive system or storage command.');
    }
  }

  let verdict = 'pass';
  if (hits.some((h) => h.severity === 'block')) {
    verdict = 'block';
  } else if (hits.some((h) => h.severity === 'ask')) {
    verdict = 'ask';
  }

  const redactedPayload = redactPayload(payload, 0);
  const redactedText = typeof payload === 'string'
    ? redactText(typeof redactedPayload === 'string' ? redactedPayload : JSON.stringify(redactedPayload))
    : redactText(JSON.stringify(redactedPayload));

  return {
    verdict,
    hits,
    unpackedDepth: maxUnpackedDepth,
    inspectedLeaves: leaves.length,
    redacted: {
      text: redactedText,
      structured: redactedPayload,
    },
  };
}

/**
 * Layered persona prompt budget manager + 3-rule checkSelf auditor.
 * CORE is never silently dropped; if CORE exceeds budgetChars, it is preserved
 * in full and explicitly flagged as coreExceeded with an error entry.
 */
export function evaluatePersonaBudget(params = {}) {
  const budgetChars = Number.isSafeInteger(params.budgetChars) && params.budgetChars > 0
    ? params.budgetChars
    : 4000;
  const maxCoreRatio = typeof params.maxCoreRatio === 'number' && params.maxCoreRatio > 0 && params.maxCoreRatio <= 1
    ? params.maxCoreRatio
    : 0.6;
  const anchor = typeof params.anchor === 'string' && params.anchor.trim() ? params.anchor.trim() : '';
  const forbiddenCliches = Array.isArray(params.forbiddenCliches) && params.forbiddenCliches.length > 0
    ? params.forbiddenCliches.filter((s) => typeof s === 'string' && s.trim().length > 0)
    : DEFAULT_FORBIDDEN_CLICHES;

  const rawSections = Array.isArray(params.sections)
    ? params.sections
    : [
        ...(typeof params.core === 'string' ? [{ id: 'core', layer: 'CORE', text: params.core }] : []),
        ...(typeof params.work === 'string' ? [{ id: 'work', layer: 'WORK', text: params.work }] : []),
        ...(typeof params.context === 'string' ? [{ id: 'context', layer: 'CONTEXT', text: params.context }] : []),
      ];
  const byLayer = { CORE: [], WORK: [], CONTEXT: [] };
  const errors = [];

  for (let i = 0; i < rawSections.length; i++) {
    const s = rawSections[i];
    if (!isPlainObject(s)) continue;
    const layer = String(s.layer || 'CONTEXT').toUpperCase();
    const id = typeof s.id === 'string' && s.id.trim() ? s.id.trim() : `section-${i + 1}`;
    const text = typeof s.text === 'string' ? s.text : '';
    if (!Object.hasOwn(byLayer, layer)) {
      errors.push(`Unknown persona layer "${layer}" on section "${id}", treated as CONTEXT.`);
      byLayer.CONTEXT.push({ id, layer: 'CONTEXT', text });
    } else {
      byLayer[layer].push({ id, layer, text });
    }
  }

  const ordered = [...byLayer.CORE, ...byLayer.WORK, ...byLayer.CONTEXT];
  const outputSections = [];
  const truncated = [];
  let usedChars = 0;
  let coreChars = 0;
  let coreExceeded = false;

  for (const sec of ordered) {
    const originalChars = sec.text.length;
    if (sec.layer === 'CORE') {
      // CORE must NEVER be silently dropped or trimmed.
      coreChars += originalChars;
      usedChars += originalChars;
      if (usedChars > budgetChars) {
        coreExceeded = true;
      }
      outputSections.push({
        id: sec.id,
        layer: sec.layer,
        text: sec.text,
        originalChars,
        keptChars: originalChars,
        status: usedChars > budgetChars ? 'core_over_budget_preserved' : 'kept',
      });
      continue;
    }

    const remaining = Math.max(0, budgetChars - usedChars);
    if (originalChars <= remaining) {
      usedChars += originalChars;
      outputSections.push({
        id: sec.id,
        layer: sec.layer,
        text: sec.text,
        originalChars,
        keptChars: originalChars,
        status: 'kept',
      });
    } else if (remaining > 0) {
      const marker = '\n...[TRUNCATED]';
      const sliceLen = Math.max(0, remaining - marker.length);
      const clipped = sliceLen > 0 ? sec.text.slice(0, sliceLen) + marker : '';
      usedChars += clipped.length;
      truncated.push({
        id: sec.id,
        layer: sec.layer,
        originalChars,
        keptChars: clipped.length,
        droppedChars: originalChars - clipped.length,
      });
      outputSections.push({
        id: sec.id,
        layer: sec.layer,
        text: clipped,
        originalChars,
        keptChars: clipped.length,
        status: clipped.length > 0 ? 'truncated' : 'dropped',
      });
    } else {
      truncated.push({
        id: sec.id,
        layer: sec.layer,
        originalChars,
        keptChars: 0,
        droppedChars: originalChars,
      });
      outputSections.push({
        id: sec.id,
        layer: sec.layer,
        text: '',
        originalChars,
        keptChars: 0,
        status: 'dropped',
      });
    }
  }

  if (coreExceeded) {
    errors.push(`CORE sections (${coreChars} chars) exceed total budgetChars (${budgetChars}); preserved verbatim without silent drop.`);
  }

  const rendered = outputSections
    .filter((s) => s.text.length > 0)
    .map((s) => `[${s.layer}:${s.id}]\n${s.text}`)
    .join('\n\n');

  const coreText = byLayer.CORE.map((s) => s.text).join('\n');
  const allKeptText = outputSections.map((s) => s.text).join('\n');

  // checkSelf Rule 1: anchor identity declaration exists in CORE
  const hasAnchorIdentity = anchor
    ? coreText.includes(anchor)
    : /(?:我是|锚点|identity\s*[:=]|I\s+am\s+\S+)/i.test(coreText);

  // checkSelf Rule 2: no forbidden cliches or credential leakage
  const matchedCliches = forbiddenCliches.filter((phrase) => allKeptText.includes(phrase));
  const credCheck = auditCharterGuard({ payload: allKeptText });
  const credHits = credCheck.hits.filter((h) => h.rule === 'credential_exfil');
  const cleanOfClichesAndSecrets = matchedCliches.length === 0 && credHits.length === 0;

  // checkSelf Rule 3: CORE budget ratio within threshold
  const coreRatio = Number((coreChars / budgetChars).toFixed(4));
  const coreRatioOk = coreRatio <= maxCoreRatio && !coreExceeded;

  const checkSelf = {
    ok: hasAnchorIdentity && cleanOfClichesAndSecrets && coreRatioOk,
    rules: [
      {
        id: 'anchor_identity_present',
        passed: hasAnchorIdentity,
        detail: hasAnchorIdentity
          ? 'CORE layer contains an explicit anchor identity declaration.'
          : anchor
            ? `CORE layer is missing required anchor "${anchor}".`
            : 'CORE layer is missing an explicit identity declaration.',
      },
      {
        id: 'no_forbidden_cliche_or_credential',
        passed: cleanOfClichesAndSecrets,
        detail: cleanOfClichesAndSecrets
          ? 'No forbidden cliches or credential leaks detected in assembled persona.'
          : `Detected violations: cliches=[${matchedCliches.join(', ')}], credentialHits=${credHits.length}.`,
        matchedCliches,
        credentialHitCount: credHits.length,
      },
      {
        id: 'core_budget_ratio_within_limit',
        passed: coreRatioOk,
        detail: coreRatioOk
          ? `CORE ratio ${coreRatio} is within limit ${maxCoreRatio}.`
          : `CORE ratio ${coreRatio} exceeds limit ${maxCoreRatio} (coreChars=${coreChars}, budgetChars=${budgetChars}).`,
        coreRatio,
        maxCoreRatio,
      },
    ],
  };

  return {
    ok: !coreExceeded && checkSelf.ok,
    rendered,
    sections: outputSections,
    truncated,
    totalChars: usedChars,
    budgetChars,
    coreChars,
    coreRatio,
    coreExceeded,
    checkSelf,
    errors,
  };
}
