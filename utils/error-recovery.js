'use strict';

const { ERROR_CATALOG } = require('./error-handler');

/**
 * Error categorization and deterministic recovery action planner.
 * Unknown errors always stop the run instead of retrying indefinitely.
 */

function categorizeError(error) {
  if (!error) return 'unknown';
  if (error.code && ERROR_CATALOG[error.code]) {
    return ERROR_CATALOG[error.code].category;
  }
  const netCodes = new Set(['ETIMEDOUT', 'ECONNRESET', 'ECONNREFUSED', 'EAI_AGAIN', 'ENOTFOUND']);
  if (error.code && netCodes.has(error.code)) {
    return 'network';
  }
  if (error.code === 'EADDRINUSE') {
    return 'zap_port';
  }
  return 'unknown';
}

function getRecoveryActions(error) {
  const category = categorizeError(error);
  switch (category) {
    case 'network':
      return { action: 'retry', retryable: true, reason: 'Transient network error' };
    case 'auth':
      return {
        action: error && error.code === 'AUTH_METHOD_UNSUPPORTED' ? 'stop' : 'change_auth_method',
        retryable: !(error && error.code === 'AUTH_METHOD_UNSUPPORTED'),
        reason: 'Switch or retry authentication strategy'
      };
    case 'zap_port':
      return { action: 'change_port', retryable: true, reason: 'Select another ZAP port in fallback range' };
    case 'zap':
    case 'ai':
      return {
        action: error && error.retryable ? 'retry' : 'fallback_or_stop',
        retryable: Boolean(error && error.retryable),
        reason: 'Subprocess failure; retry once or fall back'
      };
    case 'governance':
    case 'security':
    case 'validation':
    case 'config':
    case 'concurrency':
    case 'abort':
    case 'zap_timeout':
    case 'unknown':
    default:
      return { action: 'stop', retryable: false, reason: 'Non-retryable or unknown error; stopping safely' };
  }
}

function calculateBackoff(attempt, baseDelayMs = 1000, multiplier = 2, maxDelayMs = 30000) {
  const exp = baseDelayMs * Math.pow(multiplier, Math.max(0, attempt));
  const jitter = Math.floor(Math.random() * 200);
  return Math.min(maxDelayMs, Math.round(exp + jitter));
}

module.exports = {
  categorizeError,
  getRecoveryActions,
  calculateBackoff
};
