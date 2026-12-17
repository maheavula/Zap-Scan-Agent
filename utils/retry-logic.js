'use strict';

/**
 * Exponential backoff retry manager with jitter.
 * Retries ONLY errors explicitly marked retryable === true.
 */

class RetryManager {
  constructor(maxRetries = 3, backoffMultiplier = 2, baseDelayMs = 1000) {
    this.maxRetries = Math.max(0, Number(maxRetries) || 0);
    this.backoffMultiplier = Math.max(1, Number(backoffMultiplier) || 2);
    this.baseDelayMs = Math.max(10, Number(baseDelayMs) || 1000);
  }

  sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  computeDelay(attempt) {
    const exp = this.baseDelayMs * Math.pow(this.backoffMultiplier, attempt);
    const jitter = Math.floor(Math.random() * Math.min(250, Math.max(10, exp * 0.2)));
    return Math.round(exp + jitter);
  }

  async execute(operation, name = 'operation') {
    let lastError;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      try {
        return await operation(attempt);
      } catch (err) {
        lastError = err;
        const isRetryable = Boolean(err && err.retryable === true);
        const allowedForError =
          err && Number.isFinite(err.maxRetries) ? Math.min(this.maxRetries, err.maxRetries) : this.maxRetries;

        if (!isRetryable || attempt >= allowedForError) {
          throw err;
        }
        const delayMs = this.computeDelay(attempt);
        await this.sleep(delayMs);
      }
    }
    throw lastError || new Error(`RetryManager failed during ${name}`);
  }
}

module.exports = {
  RetryManager
};
