'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { redactObject } = require('./masking');

const GENESIS_HASH = '0'.repeat(64);

/**
 * Canonical JSON stringification (sorted keys) for deterministic hash chaining.
 */
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function computeEntryHash(prevHash, entryWithoutHash) {
  const payload = `${prevHash}|${canonicalJson(entryWithoutHash)}`;
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Tamper-evident SHA-256 hash-chained audit logger.
 */
class AuditLogChain {
  constructor(logFilePath) {
    this.logFilePath = path.resolve(logFilePath);
    this.seq = 0;
    this.prevHash = GENESIS_HASH;
    fs.mkdirSync(path.dirname(this.logFilePath), { recursive: true });
    this._resumeIfExists();
  }

  _resumeIfExists() {
    if (!fs.existsSync(this.logFilePath)) return;
    const raw = fs.readFileSync(this.logFilePath, 'utf8').trim();
    if (!raw) return;
    const lines = raw.split(/\r?\n/);
    const last = JSON.parse(lines[lines.length - 1]);
    this.seq = last.seq + 1;
    this.prevHash = last.hash;
  }

  append(event, data = {}) {
    const safeData = redactObject(data);
    const body = {
      seq: this.seq,
      timestamp: new Date().toISOString(),
      event: String(event),
      data: safeData,
      prevHash: this.prevHash
    };
    const hash = computeEntryHash(this.prevHash, body);
    const fullEntry = { ...body, hash };
    fs.appendFileSync(this.logFilePath, JSON.stringify(fullEntry) + '\n', {
      encoding: 'utf8',
      mode: 0o600
    });
    this.prevHash = hash;
    this.seq += 1;
    return fullEntry;
  }
}

/**
 * Verify every entry in an audit-chain.jsonl file for tampering, gaps, or reordering.
 */
function verifyLogChain(logFilePath) {
  if (!fs.existsSync(logFilePath)) {
    return { valid: false, count: 0, error: 'Log file not found' };
  }
  const raw = fs.readFileSync(logFilePath, 'utf8').trim();
  if (!raw) {
    return { valid: true, count: 0, error: null };
  }
  const lines = raw.split(/\r?\n/);
  let expectedPrev = GENESIS_HASH;

  for (let i = 0; i < lines.length; i++) {
    let parsed;
    try {
      parsed = JSON.parse(lines[i]);
    } catch (err) {
      return { valid: false, count: i, error: `Corrupt JSON at line ${i + 1}: ${err.message}` };
    }

    if (parsed.seq !== i) {
      return { valid: false, count: i, error: `Sequence mismatch at line ${i + 1}: expected ${i}, got ${parsed.seq}` };
    }
    if (parsed.prevHash !== expectedPrev) {
      return { valid: false, count: i, error: `Previous hash mismatch at seq ${i}` };
    }
    const { hash, ...body } = parsed;
    const expectedHash = computeEntryHash(expectedPrev, body);
    if (hash !== expectedHash) {
      return { valid: false, count: i, error: `Hash verification failed at seq ${i}` };
    }
    expectedPrev = hash;
  }

  return { valid: true, count: lines.length, headHash: expectedPrev, error: null };
}

module.exports = {
  GENESIS_HASH,
  AuditLogChain,
  verifyLogChain
};
