'use strict';

/**
 * Static offline remediation knowledge base.
 * Rule: static text only; no network or subprocess calls.
 */

const REMEDIATION_TABLE = Object.freeze({
  'sql injection':
    'Use parameterized queries / prepared statements for all database access, enforce least-privilege database accounts, and validate input types and lengths server-side.',
  'cross site scripting':
    'Apply context-aware output encoding (HTML body, attribute, JS, URL), enforce a strict Content-Security-Policy header, and mark session cookies HttpOnly.',
  xss:
    'Apply context-aware output encoding, use safe DOM APIs (textContent instead of innerHTML), and deploy a strict Content-Security-Policy.',
  ssrf:
    'Enforce an explicit allow-list of permitted destination hosts/ports, block loopback/private/link-local/metadata IP ranges after DNS resolution, and restrict outbound egress.',
  'server side request forgery':
    'Enforce destination allow-lists, block private/metadata IP ranges, disable HTTP redirects on server-side fetchers, and isolate outbound network traffic.',
  ssti:
    'Never pass user input into template strings. Pass user data only as template context variables and enable strict template sandboxing.',
  xxe:
    'Disable DOCTYPE declarations and external entity resolution (DTDs) in the XML parser, or migrate endpoints to JSON.',
  'command injection':
    'Avoid invoking OS shells with user input. Use parameterized process APIs (execFile/spawn with shell: false), strict allow-list validation, and least-privilege service accounts.',
  deserialization:
    'Avoid deserializing untrusted binary or object streams. Use data-only formats like JSON with schema validation and cryptographic integrity verification.',
  'request smuggling':
    'Normalize HTTP framing end-to-end, align front-end proxy and back-end server versions, prefer end-to-end HTTP/2, and reject ambiguous Content-Length/Transfer-Encoding headers.',
  'open redirect':
    'Restrict redirects to relative paths or an explicit allow-list of approved destinations, or show an interstitial confirmation page for external links.',
  csrf:
    'Require unpredictable anti-CSRF tokens on state-changing requests, set session cookies with SameSite=Lax or Strict, and verify Origin/Referer headers server-side.',
  jwt:
    'Enforce an explicit signature algorithm allow-list (reject "none"), use strong asymmetric or 256-bit+ keys, and validate exp, iss, and aud claims.',
  oauth:
    'Require exact redirect_uri matching, enforce state and PKCE (S256), use the authorization code flow, and issue minimal scopes.',
  idor:
    'Perform server-side object-level ownership and authorization checks on every request rather than trusting client-supplied identifiers.',
  graphql:
    'Disable schema introspection in production, enforce query depth and complexity limits, require authentication, and apply field-level authorization.',
  'file upload':
    'Validate uploaded file types by magic bytes and content, rename files with random identifiers, enforce size caps, and store uploads outside the web root.',
  'content security policy':
    'Configure a strict Content-Security-Policy header avoiding unsafe-inline and unsafe-eval, specifying explicit script-src and object-src directives.',
  'anti-clickjacking':
    'Set X-Frame-Options: DENY (or SAMEORIGIN) and Content-Security-Policy frame-ancestors to prevent framing by untrusted origins.',
  cookie:
    'Set Secure, HttpOnly, and SameSite=Lax/Strict flags on all sensitive and session cookies.',
  'strict-transport-security':
    'Enable Strict-Transport-Security with a max-age of at least 31536000 seconds and includeSubDomains over HTTPS.'
});

const GENERIC_FALLBACK =
  'Review the captured evidence, verify server-side input validation and authorization controls, apply least-privilege configuration, and harden relevant HTTP security headers.';

function lookup(findingType) {
  if (!findingType || typeof findingType !== 'string') {
    return GENERIC_FALLBACK;
  }
  const normalized = findingType.toLowerCase().trim();
  if (REMEDIATION_TABLE[normalized]) {
    return REMEDIATION_TABLE[normalized];
  }
  // Sort keys longest-first for best loose match
  const keys = Object.keys(REMEDIATION_TABLE).sort((a, b) => b.length - a.length);
  for (const key of keys) {
    if (normalized.includes(key)) {
      return REMEDIATION_TABLE[key];
    }
  }
  return GENERIC_FALLBACK;
}

module.exports = {
  REMEDIATION_TABLE,
  GENERIC_FALLBACK,
  lookup
};
