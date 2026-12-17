'use strict';

const { maskSecrets, redactObject } = require('./guard/masking');

/**
 * Error catalog and secret-safe error handling.
 */

const ERROR_CATALOG = Object.freeze({
  TARGET_NOT_APPROVED: { retryable: false, maxRetries: 0, category: 'governance' },
  INVALID_INPUT: { retryable: false, maxRetries: 0, category: 'validation' },
  CONFIG_ERROR: { retryable: false, maxRetries: 0, category: 'config' },
  AUTH_FAILED: { retryable: true, maxRetries: 3, category: 'auth' },
  AUTH_METHOD_UNSUPPORTED: { retryable: false, maxRetries: 0, category: 'auth' },
  SESSION_EXPIRED: { retryable: true, maxRetries: 2, category: 'auth' },
  NETWORK_TIMEOUT: { retryable: true, maxRetries: 3, category: 'network' },
  NETWORK_ERROR: { retryable: true, maxRetries: 3, category: 'network' },
  SSRF_BLOCKED: { retryable: false, maxRetries: 0, category: 'security' },
  HOST_PIN_VIOLATION: { retryable: false, maxRetries: 0, category: 'security' },
  ZAP_PORT_BUSY: { retryable: true, maxRetries: 3, category: 'zap_port' },
  ZAP_TIMEOUT: { retryable: false, maxRetries: 0, category: 'zap_timeout' },
  ZAP_PROCESS_ERROR: { retryable: true, maxRetries: 1, category: 'zap' },
  ZAP_REPORT_INVALID: { retryable: true, maxRetries: 1, category: 'zap' },
  AI_TIMEOUT: { retryable: true, maxRetries: 1, category: 'ai' },
  AI_FAILED: { retryable: false, maxRetries: 0, category: 'ai' },
  RUN_LOCKED: { retryable: false, maxRetries: 0, category: 'concurrency' },
  SCAN_ABORTED: { retryable: false, maxRetries: 0, category: 'abort' },
  UNKNOWN_ERROR: { retryable: false, maxRetries: 0, category: 'unknown' }
});

class ScanError extends Error {
  constructor(code, message, retryable = false, maxRetries = 0) {
    const safeMsg = maskSecrets(message || 'Unknown error');
    super(safeMsg);
    this.name = 'ScanError';
    this.code = code || 'UNKNOWN_ERROR';
    this.retryable = Boolean(retryable);
    this.maxRetries = Number.isFinite(maxRetries) ? maxRetries : 0;
  }
}

function createError(code, message) {
  const spec = ERROR_CATALOG[code] || ERROR_CATALOG.UNKNOWN_ERROR;
  return new ScanError(code, message, spec.retryable, spec.maxRetries);
}

function logError(error, context = {}, logger = console.error) {
  const safeMessage = maskSecrets(error && error.message ? error.message : String(error));
  const safeContext = redactObject(context);
  const code = error && error.code ? error.code : 'UNKNOWN_ERROR';
  const entry = {
    level: 'ERROR',
    timestamp: new Date().toISOString(),
    code,
    message: safeMessage,
    context: safeContext
  };
  if (typeof logger === 'function') {
    logger(JSON.stringify(entry));
  }
  return entry;
}

module.exports = {
  ERROR_CATALOG,
  ScanError,
  createError,
  logError
};
