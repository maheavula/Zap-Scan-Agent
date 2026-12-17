'use strict';

/**
 * Secret masking and log redaction utilities.
 * Ensures credentials, tokens, cookies, and registered runtime secrets
 * never leak into logs, error messages, metadata, or plan files.
 */

const registeredSecrets = new Set();

const SENSITIVE_KEY_RE =
  /(pass(word|phrase)?|secret|token|api[-_]?key|auth(orization)?|cookie|set-cookie|session|credential|totp|otp|private[-_]?key|bearer)/i;

const ENV_SECRET_NAMES = [
  'ZAP_AGENT_PASS',
  'ZAP_AGENT_USER',
  'ZAP_AGENT_TOTP_SECRET',
  'ZAP_SESSION_SECRET',
  'ANTHROPIC_API_KEY',
  'OPENAI_API_KEY',
  'GEMINI_API_KEY'
];

function registerSecret(value) {
  if (typeof value === 'string' && value.length >= 3) {
    registeredSecrets.add(value);
  }
}

function clearRegisteredSecrets() {
  registeredSecrets.clear();
}

function collectActiveSecrets(extraSecrets = []) {
  const all = new Set(registeredSecrets);
  for (const name of ENV_SECRET_NAMES) {
    const val = process.env[name];
    if (typeof val === 'string' && val.length >= 3) {
      all.add(val);
    }
  }
  if (Array.isArray(extraSecrets)) {
    for (const item of extraSecrets) {
      if (typeof item === 'string' && item.length >= 3) {
        all.add(item);
      }
    }
  }
  return Array.from(all).sort((a, b) => b.length - a.length);
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Mask known secrets and common credential patterns in arbitrary text.
 */
function maskSecrets(input, extraSecrets = []) {
  if (input === null || input === undefined) return '';
  let text = typeof input === 'string' ? input : String(input);

  // 1. Replace exact registered/env secret literals and URL-encoded forms
  for (const secret of collectActiveSecrets(extraSecrets)) {
    const forms = [secret];
    try {
      const encoded = encodeURIComponent(secret);
      if (encoded !== secret && encoded.length >= 3) {
        forms.push(encoded);
      }
    } catch {
      // Ignore encoding edge cases
    }
    for (const form of forms) {
      text = text.replace(new RegExp(escapeRegExp(form), 'g'), '[REDACTED]');
    }
  }

  // 2. Redact URL embedded credentials: https://user:pass@host -> https://[REDACTED]@host
  text = text.replace(/(https?:\/\/)([^/\s:@]+:[^/\s@]+)@/gi, '$1[REDACTED]@');

  // 3. Redact Bearer / Basic tokens
  text = text.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{6,}/gi, '$1 [REDACTED]');

  // 4. Redact common key=value or key: value secret pairs
  text = text.replace(
    /((?:password|passwd|pwd|secret|token|api[_-]?key|totp|otp|session[_-]?id|cookie|authorization)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,&;\r\n]+)/gi,
    '$1[REDACTED]'
  );

  // 5. Redact known provider token prefixes
  text = text.replace(/\b(sk-ant-[A-Za-z0-9\-_]{10,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b/g, '[REDACTED]');

  return text;
}

/**
 * Deeply redact an object or array for safe logging / JSON persistence.
 */
function redactObject(value, extraSecrets = [], seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return maskSecrets(value, extraSecrets);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (value instanceof Error) {
    return {
      name: value.name,
      message: maskSecrets(value.message, extraSecrets),
      code: value.code
    };
  }
  if (typeof value !== 'object') return '[UNSERIALIZABLE]';
  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item, extraSecrets, seen));
  }

  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_KEY_RE.test(k)) {
      out[k] = v ? '[REDACTED]' : '';
    } else {
      out[k] = redactObject(v, extraSecrets, seen);
    }
  }
  return out;
}

module.exports = {
  registerSecret,
  clearRegisteredSecrets,
  maskSecrets,
  redactObject
};
