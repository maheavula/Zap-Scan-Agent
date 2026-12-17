'use strict';

const http = require('http');
const https = require('https');
const config = require('../config');
const { createError } = require('./error-handler');
const { RetryManager } = require('./retry-logic');
const { parseHttpUrl, assertSafeTargetResolution, isSameApprovedOrigin } = require('./guard/target-guard');
const { RESOURCE_CAPS } = require('./guard/limits');

/**
 * Hardened HTTP client:
 * - Fixed User-Agent identity string
 * - Strict timeouts & max response byte cap
 * - No automatic redirects (so callers pin every hop to approved hosts)
 * - Optional self-signed TLS allowance ONLY for local/test targets when explicitly configured
 * - DNS/SSRF validation prior to request
 */

class HardenedHttpClient {
  constructor(options = {}) {
    this.userAgent = options.userAgent || config.http.userAgent;
    this.timeoutMs = options.timeoutMs || config.http.timeoutMs;
    this.allowInsecureTestTls =
      options.allowInsecureTestTls !== undefined
        ? Boolean(options.allowInsecureTestTls)
        : config.http.allowInsecureTestTls;
    this.maxResponseBytes = options.maxResponseBytes || RESOURCE_CAPS.maxResponseBytes;
    this.retryManager = new RetryManager(
      options.maxRetries ?? config.retry.maxAttempts,
      options.backoffMultiplier ?? config.retry.backoffMultiplier,
      options.baseDelayMs ?? config.retry.baseDelayMs
    );
  }

  async requestOnce(rawUrl, options = {}) {
    const parsed = parseHttpUrl(rawUrl);

    if (options.pinnedHost && !isSameApprovedOrigin(parsed.toString(), options.pinnedHost)) {
      throw createError('HOST_PIN_VIOLATION', `Blocked off-host request to ${parsed.hostname}`);
    }

    if (!options.skipDnsCheck) {
      await assertSafeTargetResolution(parsed, {
        allowPrivateNetwork: Boolean(options.allowPrivateNetwork)
      }).catch((err) => {
        throw createError('SSRF_BLOCKED', err.message);
      });
    }

    const method = (options.method || 'GET').toUpperCase();
    const headers = {
      'User-Agent': this.userAgent,
      Accept: '*/*',
      ...(options.headers || {})
    };

    const body = options.body !== undefined && options.body !== null ? String(options.body) : null;
    if (body !== null && headers['Content-Length'] === undefined && headers['content-length'] === undefined) {
      headers['Content-Length'] = Buffer.byteLength(body, 'utf8');
    }

    const transport = parsed.protocol === 'https:' ? https : http;
    const reqOptions = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method,
      headers,
      timeout: options.timeoutMs || this.timeoutMs
    };

    if (parsed.protocol === 'https:' && this.allowInsecureTestTls && options.allowPrivateNetwork) {
      reqOptions.rejectUnauthorized = false;
    }

    return new Promise((resolve, reject) => {
      const req = transport.request(reqOptions, (res) => {
        const chunks = [];
        let total = 0;

        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > this.maxResponseBytes) {
            req.destroy();
            reject(createError('NETWORK_ERROR', `Response exceeded max size of ${this.maxResponseBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
            url: parsed.toString()
          });
        });
      });

      req.on('timeout', () => {
        req.destroy();
        reject(createError('NETWORK_TIMEOUT', `HTTP ${method} ${parsed.origin}${parsed.pathname} timed out`));
      });

      req.on('error', (err) => {
        reject(createError('NETWORK_ERROR', `HTTP request failed: ${err.message}`));
      });

      if (body !== null) {
        req.write(body);
      }
      req.end();
    });
  }

  async request(rawUrl, options = {}) {
    if (options.retry === false) {
      return this.requestOnce(rawUrl, options);
    }
    return this.retryManager.execute(() => this.requestOnce(rawUrl, options), `HTTP ${options.method || 'GET'}`);
  }

  get(url, options = {}) {
    return this.request(url, { ...options, method: 'GET' });
  }

  post(url, body, options = {}) {
    return this.request(url, { ...options, method: 'POST', body });
  }
}

const defaultClient = new HardenedHttpClient();

module.exports = {
  HardenedHttpClient,
  httpClient: defaultClient
};
