'use strict';

const { httpClient } = require('./http-client');
const { isSameApprovedOrigin, parseHttpUrl } = require('./guard/target-guard');

/**
 * Discovers API/login endpoints on the approved host only.
 * Rule: stay on the approved host; resolve every found path against base and reject other hosts.
 */

const LOGIN_ROUTE_RE = /['"`](\/[a-zA-Z0-9_./-]*(?:login|signin|sign-in|auth|session|token|oauth)[a-zA-Z0-9_./-]*)['"`]/gi;

function _toAbsolute(candidatePath, baseUrl) {
  if (!candidatePath || typeof candidatePath !== 'string') return null;
  const trimmed = candidatePath.trim();
  if (!trimmed || /^(javascript|data|mailto|vbscript):/i.test(trimmed)) return null;
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (!['http:', 'https:'].includes(resolved.protocol)) return null;
    if (!isSameApprovedOrigin(resolved.toString(), baseUrl)) return null;
    return resolved.toString();
  } catch {
    return null;
  }
}

async function _checkSwaggerDocs(baseUrl, client = httpClient, httpOpts = {}) {
  const endpoints = [];
  const docPaths = ['/openapi.json', '/swagger.json', '/v3/api-docs', '/swagger/v1/swagger.json'];

  for (const p of docPaths) {
    const url = _toAbsolute(p, baseUrl);
    if (!url) continue;
    try {
      const res = await client.get(url, { ...httpOpts, pinnedHost: baseUrl, retry: false, timeoutMs: 4000 });
      if (res.status >= 200 && res.status < 300 && res.body && res.body.trim().startsWith('{')) {
        const spec = JSON.parse(res.body);
        if (spec && spec.paths && typeof spec.paths === 'object') {
          for (const route of Object.keys(spec.paths)) {
            if (/(login|signin|auth|token|session)/i.test(route)) {
              const abs = _toAbsolute(route, baseUrl);
              if (abs) endpoints.push({ url: abs, source: 'openapi', path: route });
            }
          }
        }
      }
    } catch {
      // Optional probe failure ignored
    }
  }
  return endpoints;
}

async function _scanJsBundles(baseUrl, pageHtml = '', client = httpClient, httpOpts = {}) {
  const endpoints = [];
  const scriptSrcRe = /<script[^>]+src=["']([^"']+)["']/gi;
  const bundleUrls = [];
  let m;
  while ((m = scriptSrcRe.exec(pageHtml || '')) !== null && bundleUrls.length < 5) {
    const abs = _toAbsolute(m[1], baseUrl);
    if (abs) bundleUrls.push(abs);
  }

  // Also scan inline scripts in pageHtml
  while ((m = LOGIN_ROUTE_RE.exec(pageHtml || '')) !== null) {
    const abs = _toAbsolute(m[1], baseUrl);
    if (abs) endpoints.push({ url: abs, source: 'html-inline', path: m[1] });
  }

  for (const bundleUrl of bundleUrls) {
    try {
      const res = await client.get(bundleUrl, { ...httpOpts, pinnedHost: baseUrl, retry: false, timeoutMs: 4000 });
      if (res.status >= 200 && res.status < 300 && res.body) {
        let match;
        const re = new RegExp(LOGIN_ROUTE_RE.source, 'gi');
        while ((match = re.exec(res.body)) !== null) {
          const abs = _toAbsolute(match[1], baseUrl);
          if (abs) endpoints.push({ url: abs, source: 'js-bundle', path: match[1] });
        }
      }
    } catch {
      // Ignore unreachable JS bundle
    }
  }
  return endpoints;
}

async function _checkRobotsTxt(baseUrl, client = httpClient, httpOpts = {}) {
  const endpoints = [];
  const url = _toAbsolute('/robots.txt', baseUrl);
  if (!url) return endpoints;
  try {
    const res = await client.get(url, { ...httpOpts, pinnedHost: baseUrl, retry: false, timeoutMs: 4000 });
    if (res.status >= 200 && res.status < 300 && res.body) {
      for (const line of res.body.split(/\r?\n/)) {
        const m = line.match(/^(?:Disallow|Allow):\s*(\S+)/i);
        if (m && /(login|signin|auth|admin|portal)/i.test(m[1])) {
          const abs = _toAbsolute(m[1].replace(/\*.*$/, ''), baseUrl);
          if (abs) endpoints.push({ url: abs, source: 'robots.txt', path: m[1] });
        }
      }
    }
  } catch {
    // Ignore
  }
  return endpoints;
}

async function discoverLoginEndpoint(baseUrl, pageHtml = '', options = {}) {
  parseHttpUrl(baseUrl);
  const client = options.client || httpClient;
  const httpOpts = { allowPrivateNetwork: Boolean(options.allowPrivateNetwork) };

  const [swagger, bundles, robots] = await Promise.all([
    _checkSwaggerDocs(baseUrl, client, httpOpts),
    _scanJsBundles(baseUrl, pageHtml, client, httpOpts),
    _checkRobotsTxt(baseUrl, client, httpOpts)
  ]);

  const seen = new Set();
  const deduped = [];
  for (const item of [...swagger, ...bundles, ...robots]) {
    if (!seen.has(item.url) && isSameApprovedOrigin(item.url, baseUrl)) {
      seen.add(item.url);
      deduped.push(item);
    }
  }

  return {
    baseUrl,
    endpoints: deduped
  };
}

module.exports = {
  _toAbsolute,
  _checkSwaggerDocs,
  _scanJsBundles,
  _checkRobotsTxt,
  discoverLoginEndpoint
};
