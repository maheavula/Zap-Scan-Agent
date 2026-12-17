'use strict';

/**
 * Prompt injection defense and strict AI response schema validation.
 * Evidence from scanned targets is untrusted attacker-controlled content
 * and must NEVER be interpreted as instructions.
 */

const VALID_STATUSES = new Set(['Confirmed', 'Needs Validation', 'False Positive']);

function stripControlChars(text) {
  if (typeof text !== 'string') return '';
  // Keep tab, LF, CR; strip other ASCII control chars and null bytes
  return text.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
}

/**
 * Neutralize attempts to close our evidence boundary tags inside HTTP responses.
 */
function sanitizeEvidenceText(text, maxChars = 1500) {
  const cleaned = stripControlChars(String(text || ''))
    .replace(/<\/?UNTRUSTED_SCANNER_EVIDENCE>/gi, '[TAG_REMOVED]')
    .replace(/<\/?SYSTEM>/gi, '[TAG_REMOVED]')
    .replace(/<\/?INSTRUCTIONS>/gi, '[TAG_REMOVED]');
  if (cleaned.length <= maxChars) return cleaned;
  return cleaned.slice(0, maxChars) + '...[TRUNCATED]';
}

function wrapUntrustedEvidence(text, maxChars = 1500) {
  return `<UNTRUSTED_SCANNER_EVIDENCE>\n${sanitizeEvidenceText(text, maxChars)}\n</UNTRUSTED_SCANNER_EVIDENCE>`;
}

/**
 * Validate and normalize a single AI triage decision object.
 * Enforces: Confirmed requires actual scanner evidence; unknown statuses become Needs Validation.
 */
function validateAiTriageItem(rawItem, hasEvidence = false) {
  const item = rawItem && typeof rawItem === 'object' ? rawItem : {};
  let status = VALID_STATUSES.has(item.status) ? item.status : 'Needs Validation';

  if (status === 'Confirmed' && !hasEvidence) {
    status = 'Needs Validation';
  }

  let confidence = Number(item.confidence);
  if (!Number.isFinite(confidence)) confidence = 0.5;
  confidence = Math.max(0, Math.min(1, Number(confidence.toFixed(2))));

  const reason = stripControlChars(String(item.reason || item.analysis || '')).slice(0, 1200) ||
    'Automated triage did not provide detailed reasoning.';
  const remediation = stripControlChars(String(item.remediation || item.fix || '')).slice(0, 1200);

  return {
    status,
    confidence,
    reason,
    remediation
  };
}

module.exports = {
  VALID_STATUSES,
  stripControlChars,
  sanitizeEvidenceText,
  wrapUntrustedEvidence,
  validateAiTriageItem
};
