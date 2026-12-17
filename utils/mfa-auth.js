'use strict';

const crypto = require('crypto');
const readline = require('readline');
const { registerSecret } = require('./guard/masking');

/**
 * Optional one-time code (TOTP / OTP) step executor.
 * Rule: prompts time out; the shared key is never logged.
 */

function decodeBase32(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = String(input || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const output = [];

  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

/**
 * RFC 6238 TOTP computation using HMAC-SHA1.
 */
function computeTOTP(secret, digits = 6, period = 30, timestampMs = Date.now()) {
  if (!secret) throw new Error('TOTP shared secret is required');
  registerSecret(secret);
  const key = decodeBase32(secret);
  if (key.length === 0) throw new Error('Invalid Base32 TOTP secret');

  const counter = Math.floor(timestampMs / 1000 / period);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);

  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const codeInt =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const mod = Math.pow(10, digits);
  return String(codeInt % mod).padStart(digits, '0');
}

class ExtraStepExecutor {
  constructor(options = {}) {
    this.promptTimeoutMs = options.promptTimeoutMs || 30000;
  }

  generateTOTPCode(secret, digits = 6, period = 30) {
    return computeTOTP(secret, digits, period);
  }

  promptUserForOTP(timeoutMs = this.promptTimeoutMs) {
    return new Promise((resolve, reject) => {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      const timer = setTimeout(() => {
        rl.close();
        reject(new Error(`OTP prompt timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref();

      rl.question('Enter one-time verification code: ', (answer) => {
        clearTimeout(timer);
        rl.close();
        const cleaned = String(answer || '').trim();
        if (!cleaned) return reject(new Error('Empty OTP code entered'));
        resolve(cleaned);
      });
    });
  }

  async signInWithExtraStep({ totpSecret, submitOtpFn }) {
    const code = totpSecret
      ? this.generateTOTPCode(totpSecret)
      : await this.promptUserForOTP();
    if (typeof submitOtpFn === 'function') {
      return submitOtpFn(code);
    }
    return { ok: true, codeProvided: true };
  }
}

module.exports = {
  computeTOTP,
  ExtraStepExecutor
};
