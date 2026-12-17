'use strict';

const net = require('net');
const dns = require('dns').promises;

/**
 * Target validation and SSRF / host-pinning guard (without static allow-list file).
 * Enforces:
 * - http / https schemes only
 * - No embedded credentials (user:pass@host)
 * - No shell metacharacters or control bytes
 * - Unconditional blocking of cloud metadata endpoints & link-local 169.254.0.0/16
 * - Private RFC1918 LAN IP protection (opt-in via allowPrivateTargets) while permitting localhost test labs
 * - Origin pinning for redirects, form actions, and discovered API endpoints
 */

const ALLOWED_SCHEMES = new Set(['http:', 'https:']);

function isLoopbackHost(hostOrIp) {
  const h = String(hostOrIp || '').toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h.startsWith('127.');
}

function isPrivateOrReservedIp(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const cleaned = ip.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();

  if (cleaned.startsWith('::ffff:')) {
    return isPrivateOrReservedIp(cleaned.slice(7));
  }

  if (net.isIPv4(cleaned)) {
    const parts = cleaned.split('.').map((n) => Number.parseInt(n, 10));
    const [a, b] = parts;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
  }

  if (net.isIPv6(cleaned)) {
    if (cleaned === '::' || cleaned === '::1') return true;
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) return true;
    if (
      cleaned.startsWith('fe8') ||
      cleaned.startsWith('fe9') ||
      cleaned.startsWith('fea') ||
      cleaned.startsWith('feb')
    ) {
      return true;
    }
    if (cleaned.startsWith('ff')) return true;
    return false;
  }

  return false;
}

function isCloudMetadataTarget(hostname) {
  const h = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  return (
    h === '169.254.169.254' ||
    h === 'metadata.google.internal' ||
    h === 'metadata.goog' ||
    h === '100.100.100.200'
  );
}

function parseHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error('Target URL must be a non-empty string');
  }
  const trimmed = rawUrl.trim();
  if (/[\s\r\n\0`$|;&<>]/.test(trimmed)) {
    throw new Error('Target URL contains unsafe control or shell characters');
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL: "${trimmed}"`);
  }

  if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
    throw new Error(`Unsupported URL scheme "${parsed.protocol}". Only http and https are allowed`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials in target URL are forbidden');
  }

  if (!parsed.hostname) {
    throw new Error('Target URL is missing a hostname');
  }

  if (isCloudMetadataTarget(parsed.hostname)) {
    throw new Error(`Blocked cloud metadata endpoint: ${parsed.hostname}`);
  }

  return parsed;
}

function effectivePort(parsedUrl) {
  if (parsedUrl.port) return Number.parseInt(parsedUrl.port, 10);
  return parsedUrl.protocol === 'https:' ? 443 : 80;
}

/**
 * Validate a scan target URL without requiring an approved-targets.json file.
 * Blocks unsafe schemes, embedded credentials, cloud metadata, and unapproved private RFC1918 LAN IPs.
 */
function validateScanTarget(rawUrl, options = {}) {
  const parsed = parseHttpUrl(rawUrl);
  const hostLower = parsed.hostname.toLowerCase();
  const schemeLower = parsed.protocol.replace(':', '').toLowerCase();
  const port = effectivePort(parsed);
  const allowPrivate = Boolean(options.allowPrivateTargets);
  const isLoopback = isLoopbackHost(hostLower);

  if (net.isIP(hostLower) && isPrivateOrReservedIp(hostLower) && !isLoopback && !allowPrivate) {
    throw new Error(
      `Private/reserved IP target "${parsed.hostname}" is blocked by default (pass --allow-private or set ZAP_AGENT_ALLOW_PRIVATE_TARGETS=true)`
    );
  }

  return {
    normalizedUrl: parsed.toString(),
    origin: parsed.origin,
    hostname: parsed.hostname,
    port,
    scheme: schemeLower,
    approval: {
      allowPrivateNetwork: allowPrivate || isLoopback
    }
  };
}

/**
 * Verify DNS resolution does not point to cloud metadata or private IPs (anti-DNS-rebinding SSRF check).
 */
async function assertSafeTargetResolution(parsedOrUrl, { allowPrivateNetwork = false } = {}) {
  const parsed = typeof parsedOrUrl === 'string' ? parseHttpUrl(parsedOrUrl) : parsedOrUrl;
  if (isCloudMetadataTarget(parsed.hostname)) {
    throw new Error(`Blocked cloud metadata host: ${parsed.hostname}`);
  }
  if (net.isIP(parsed.hostname)) {
    if (isCloudMetadataTarget(parsed.hostname) || (!allowPrivateNetwork && isPrivateOrReservedIp(parsed.hostname))) {
      throw new Error(`Blocked private IP target: ${parsed.hostname}`);
    }
    return [parsed.hostname];
  }

  const records = await dns.lookup(parsed.hostname, { all: true });
  const ips = records.map((r) => r.address);
  for (const ip of ips) {
    if (isCloudMetadataTarget(ip) || (!allowPrivateNetwork && isPrivateOrReservedIp(ip))) {
      throw new Error(`DNS resolution for "${parsed.hostname}" points to restricted IP ${ip}`);
    }
  }
  return ips;
}

/**
 * Host pinning check for redirects, form actions, and discovered API routes.
 */
function isSameApprovedOrigin(candidateUrl, targetHostOrOrigin, { allowSubdomains = false } = {}) {
  let candidate;
  try {
    candidate = parseHttpUrl(candidateUrl);
  } catch {
    return false;
  }

  let baseHost;
  try {
    baseHost = targetHostOrOrigin.includes('://')
      ? new URL(targetHostOrOrigin).hostname.toLowerCase()
      : targetHostOrOrigin.toLowerCase();
  } catch {
    return false;
  }

  const candHost = candidate.hostname.toLowerCase();
  if (candHost === baseHost) return true;
  if (allowSubdomains && candHost.endsWith(`.${baseHost}`)) return true;
  return false;
}

module.exports = {
  isLoopbackHost,
  isPrivateOrReservedIp,
  isCloudMetadataTarget,
  parseHttpUrl,
  validateScanTarget,
  validateApprovedTarget: validateScanTarget,
  assertSafeTargetResolution,
  isSameApprovedOrigin
};
