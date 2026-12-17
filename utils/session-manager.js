'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');

/**
 * Encrypted session store.
 * Rule: off by default; restrictive file permissions (0o600); delete expired entries.
 * Uses AES-256-GCM authenticated encryption.
 */

class SessionManager {
  constructor(options = {}) {
    this.enabled = options.enabled !== undefined ? Boolean(options.enabled) : config.auth.sessionCacheEnabled;
    this.sessionDir = path.resolve(options.sessionDir || config.auth.sessionDir);
    this.ttlSec = options.ttlSec || config.auth.sessionTtlSec;
    this._key = this._deriveKey(options.secret || process.env.ZAP_SESSION_SECRET || '');
  }

  _deriveKey(secret) {
    if (!secret) return null;
    if (/^[0-9a-f]{64}$/i.test(secret)) {
      return Buffer.from(secret, 'hex');
    }
    return crypto.scryptSync(secret, 'zap-agent-session-salt-v1', 32);
  }

  getSessionPath(targetUrl) {
    const hash = crypto.createHash('sha256').update(String(targetUrl || '').toLowerCase(), 'utf8').digest('hex').slice(0, 24);
    return path.join(this.sessionDir, `sess_${hash}.enc`);
  }

  encrypt(plaintextObj) {
    if (!this._key) {
      throw new Error('ZAP_SESSION_SECRET must be set when session caching is enabled');
    }
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this._key, iv);
    const json = JSON.stringify(plaintextObj);
    const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return JSON.stringify({
      v: 1,
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: ciphertext.toString('base64')
    });
  }

  decrypt(payloadStr) {
    if (!this._key) {
      throw new Error('ZAP_SESSION_SECRET must be set to decrypt stored sessions');
    }
    const parsed = JSON.parse(payloadStr);
    const iv = Buffer.from(parsed.iv, 'base64');
    const tag = Buffer.from(parsed.tag, 'base64');
    const data = Buffer.from(parsed.data, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this._key, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
    return JSON.parse(plaintext);
  }

  saveSess(targetUrl, sessionData) {
    if (!this.enabled) return null;
    fs.mkdirSync(this.sessionDir, { recursive: true, mode: 0o700 });
    const filePath = this.getSessionPath(targetUrl);
    const envelope = {
      targetUrl,
      savedAt: Date.now(),
      expiresAt: Date.now() + this.ttlSec * 1000,
      sessionData
    };
    const encrypted = this.encrypt(envelope);
    fs.writeFileSync(filePath, encrypted, { encoding: 'utf8', mode: 0o600 });
    return filePath;
  }

  loadSession(targetUrl) {
    if (!this.enabled) return null;
    const filePath = this.getSessionPath(targetUrl);
    if (!fs.existsSync(filePath)) return null;
    try {
      const raw = fs.readFileSync(filePath, 'utf8');
      const envelope = this.decrypt(raw);
      if (!this.isSessionValid(envelope)) {
        fs.unlinkSync(filePath);
        return null;
      }
      return envelope.sessionData;
    } catch {
      // Corrupt or wrong key: remove stale session file safely
      try {
        fs.unlinkSync(filePath);
      } catch {
        // Ignore
      }
      return null;
    }
  }

  isSessionValid(envelope) {
    if (!envelope || typeof envelope !== 'object') return false;
    return Number(envelope.expiresAt) > Date.now();
  }

  async refreshSession(targetUrl, refreshFn) {
    const existing = this.loadSession(targetUrl);
    if (existing) return existing;
    if (typeof refreshFn !== 'function') return null;
    const fresh = await refreshFn();
    if (fresh && this.enabled) {
      this.saveSess(targetUrl, fresh);
    }
    return fresh;
  }
}

module.exports = {
  SessionManager
};
