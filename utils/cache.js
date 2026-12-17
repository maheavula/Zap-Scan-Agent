'use strict';

const crypto = require('crypto');

/**
 * Target-scoped result cache for optional AI note reuse.
 * Rule: never cache anything across different targets without the target in the key.
 */

class ResultCache {
  constructor({ maxEntries = 500, ttlMs = 3600000 } = {}) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.store = new Map();
  }

  _makeKey(targetOrigin, findingType, risk) {
    if (!targetOrigin || typeof targetOrigin !== 'string') {
      throw new Error('ResultCache requires a non-empty targetOrigin in cache key');
    }
    const raw = `${targetOrigin.toLowerCase()}|${String(findingType || '').toLowerCase()}|${String(risk || '').toLowerCase()}`;
    return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
  }

  compressBody(text, maxChars = 500) {
    if (!text) return '';
    const singleLine = String(text).replace(/\s+/g, ' ').trim();
    if (singleLine.length <= maxChars) return singleLine;
    return singleLine.slice(0, maxChars) + '...';
  }

  cacheNote(targetOrigin, findingType, risk, note) {
    const key = this._makeKey(targetOrigin, findingType, risk);
    if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) this.store.delete(oldestKey);
    }
    this.store.set(key, {
      note,
      expiresAt: Date.now() + this.ttlMs
    });
    return key;
  }

  getNote(targetOrigin, findingType, risk) {
    const key = this._makeKey(targetOrigin, findingType, risk);
    const entry = this.store.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    return entry.note;
  }

  clear() {
    this.store.clear();
  }
}

module.exports = {
  ResultCache
};
