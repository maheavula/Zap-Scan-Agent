'use strict';

const { httpClient } = require('./http-client');
const { parseHttpUrl, isSameApprovedOrigin } = require('./guard/target-guard');
const { RESOURCE_CAPS } = require('./guard/limits');
const { parseFormFields } = require('./auth-detector-advanced');
const { createError } = require('./error-handler');

/**
 * Form-based sign-in executor.
 * Follows redirects manually to preserve Set-Cookie headers across every hop,
 * pins all hops to the approved target origin, and validates session gracefully.
 */

function extractSession(response = {}) {
  const rawSetCookies = response.headers?.['set-cookie'];
  const list = Array.isArray(rawSetCookies) ? rawSetCookies : rawSetCookies ? [rawSetCookies] : [];
  const pairs = [];
  for (const raw of list) {
    const nv = String(raw).split(';')[0].trim();
    if (nv && nv.includes('=')) pairs.push(nv);
  }
  const cookieHeader = pairs.join('; ');

  let bearerToken = '';
  const authHeader = response.headers?.authorization || response.headers?.Authorization || '';
  const bearerMatch = String(authHeader).match(/^Bearer\s+(\S+)/i);
  if (bearerMatch) bearerToken = bearerMatch[1];

  if (!bearerToken && typeof response.body === 'string' && response.body.trim().startsWith('{')) {
    try {
      const json = JSON.parse(response.body);
      bearerToken = json.access_token || json.token || json.jwt || (json.authentication && json.authentication.token) || '';
    } catch {
      // Non-JSON response body
    }
  }

  return {
    cookieHeader,
    bearerToken: String(bearerToken || '')
  };
}

class FormAuthExecutor {
  constructor(options = {}) {
    this.client = options.client || httpClient;
    this.timeout = options.timeoutMs || Number(process.env.ZAP_SESSION_TIMEOUT) || 30000;
    this.maxRedirects = options.maxRedirects || RESOURCE_CAPS.maxRedirects;
    this.allowPrivateNetwork = Boolean(options.allowPrivateNetwork);
  }

  validateCredentials(credentials = {}) {
    const endpoint = credentials.endpoint || credentials.loginUrl;
    if (!endpoint) throw createError('INVALID_INPUT', 'Login endpoint URL is required');
    parseHttpUrl(endpoint);
    if (!credentials.username && !credentials.userValue) {
      throw createError('INVALID_INPUT', 'Username is required for form authentication');
    }
    if (!credentials.password && !credentials.secretValue) {
      throw createError('INVALID_INPUT', 'Password is required for form authentication');
    }
  }

  _mergeCookies(jar, setCookieHeaders) {
    const list = Array.isArray(setCookieHeaders)
      ? setCookieHeaders
      : setCookieHeaders
        ? [setCookieHeaders]
        : [];
    for (const raw of list) {
      const nv = String(raw).split(';')[0].trim();
      const eqIdx = nv.indexOf('=');
      if (eqIdx > 0) {
        jar.set(nv.slice(0, eqIdx).trim(), String(raw).trim());
      }
    }
  }

  _jarToCookieHeader(jar) {
    return Array.from(jar.values())
      .map((c) => c.split(';')[0].trim())
      .filter(Boolean)
      .join('; ');
  }

  async prepareForm(credentials = {}) {
    const endpoint = credentials.endpoint || credentials.loginUrl;
    const loginPageUrl = credentials.loginPageUrl || credentials.loginUrl || endpoint;
    const parsedEndpoint = parseHttpUrl(endpoint);
    const parsedPage = parseHttpUrl(loginPageUrl);

    const jar = new Map();
    let hiddenFields = { ...(credentials.additionalFields || {}) };
    let userField = credentials.usernameFieldName || credentials.userField || 'username';
    let passField = credentials.passwordFieldName || credentials.secretField || 'password';
    let targetEndpoint = parsedEndpoint.toString();

    try {
      const pageRes = await this.client.get(parsedPage.toString(), {
        pinnedHost: parsedPage.origin,
        allowPrivateNetwork: this.allowPrivateNetwork,
        timeoutMs: this.timeout,
        retry: false
      });
      this._mergeCookies(jar, pageRes.headers?.['set-cookie']);
      const forms = parseFormFields(pageRes.body, parsedPage.toString());
      if (forms.selected) {
        hiddenFields = { ...forms.selected.hiddenFields, ...hiddenFields };
        if (!credentials.usernameFieldName && !credentials.userField && forms.selected.usernameField) {
          userField = forms.selected.usernameField;
        }
        if (!credentials.passwordFieldName && !credentials.secretField && forms.selected.passwordField) {
          passField = forms.selected.passwordField;
        }
        if (!credentials.endpoint && forms.selected.endpoint) {
          targetEndpoint = forms.selected.endpoint;
        }
      }
    } catch {
      // Proceed even if GET login page failed and endpoint was explicitly supplied
    }

    if (!isSameApprovedOrigin(targetEndpoint, parsedPage.origin)) {
      throw createError('HOST_PIN_VIOLATION', `Form action escaped approved host: ${targetEndpoint}`);
    }

    const username = credentials.username ?? credentials.userValue ?? '';
    const password = credentials.password ?? credentials.secretValue ?? '';

    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(hiddenFields)) {
      if (v !== undefined && v !== null) params.set(k, String(v));
    }
    params.set(userField, username);
    params.set(passField, password);

    const headers = {
      'Content-Type': 'application/x-www-form-urlencoded'
    };
    const initCookie = this._jarToCookieHeader(jar);
    if (initCookie) headers.Cookie = initCookie;

    return {
      endpoint: targetEndpoint,
      approvedOrigin: parsedEndpoint.origin,
      method: (credentials.method || 'POST').toUpperCase(),
      headers,
      body: params.toString(),
      cookieJar: jar
    };
  }

  async postAndFollow(prepared) {
    const jar = prepared.cookieJar instanceof Map ? prepared.cookieJar : new Map();
    let url = prepared.endpoint;

    let response = await this.client.requestOnce(url, {
      method: prepared.method === 'GET' ? 'GET' : 'POST',
      headers: prepared.headers,
      body: prepared.method === 'GET' ? null : prepared.body,
      pinnedHost: prepared.approvedOrigin,
      allowPrivateNetwork: this.allowPrivateNetwork,
      timeoutMs: this.timeout
    });
    this._mergeCookies(jar, response.headers?.['set-cookie']);

    for (
      let hop = 0;
      hop < this.maxRedirects &&
      response.status >= 300 &&
      response.status < 400 &&
      response.headers?.location;
      hop++
    ) {
      const nextUrl = new URL(response.headers.location, url).toString();
      const parsedNext = parseHttpUrl(nextUrl);
      if (!isSameApprovedOrigin(parsedNext.toString(), prepared.approvedOrigin)) {
        throw createError('HOST_PIN_VIOLATION', `Redirect Location escaped approved host: ${parsedNext.hostname}`);
      }
      url = parsedNext.toString();
      const cookieHeader = this._jarToCookieHeader(jar);
      response = await this.client.requestOnce(url, {
        method: 'GET',
        headers: cookieHeader ? { Cookie: cookieHeader } : {},
        pinnedHost: prepared.approvedOrigin,
        allowPrivateNetwork: this.allowPrivateNetwork,
        timeoutMs: this.timeout
      });
      this._mergeCookies(jar, response.headers?.['set-cookie']);
    }

    return {
      ...response,
      finalUrl: url,
      headers: {
        ...(response.headers || {}),
        'set-cookie': Array.from(jar.values())
      }
    };
  }

  async validateSession(baseUrl, session, verifyUrl = null) {
    const parsed = parseHttpUrl(baseUrl);
    const headers = {};
    if (session.cookieHeader) headers.Cookie = session.cookieHeader;
    if (session.bearerToken) headers.Authorization = `Bearer ${session.bearerToken}`;

    if (verifyUrl) {
      const parsedVerify = parseHttpUrl(verifyUrl);
      if (!isSameApprovedOrigin(parsedVerify.toString(), parsed.origin)) {
        throw createError('HOST_PIN_VIOLATION', `Validation URL escaped approved host: ${parsedVerify.hostname}`);
      }
      const res = await this.client.requestOnce(parsedVerify.toString(), {
        method: 'GET',
        headers,
        pinnedHost: parsed.origin,
        allowPrivateNetwork: this.allowPrivateNetwork,
        timeoutMs: this.timeout
      });
      const hasPass = /<input\b[^>]*type\s*=\s*["']?password["']?/i.test(res.body || '');
      const valid = res.status < 400 && !hasPass;
      return { valid, status: res.status };
    }

    // Best-effort probe of common identity paths (a miss only adds a warning, never fails auth)
    for (const probePath of ['/me', '/user/profile', '/api/identity']) {
      try {
        const probeUrl = new URL(probePath, parsed.origin).toString();
        const res = await this.client.requestOnce(probeUrl, {
          method: 'GET',
          headers,
          pinnedHost: parsed.origin,
          allowPrivateNetwork: this.allowPrivateNetwork,
          timeoutMs: 4000
        });
        if (res.status >= 200 && res.status < 300) {
          return { valid: true, status: res.status, path: probePath };
        }
      } catch {
        // Ignore probe failures
      }
    }

    return { valid: true, warning: 'Standard identity probe endpoints unavailable; relying on login response session' };
  }

  async authenticate(credentials = {}) {
    this.validateCredentials(credentials);
    const prepared = await this.prepareForm(credentials);
    const response = await this.postAndFollow(prepared);
    const session = extractSession(response);

    if (response.status === 401) return { success: false, error: 'Invalid Credentials (401)', status: 401 };
    if (response.status === 403) return { success: false, error: 'Forbidden (403)', status: 403 };
    if (response.status === 429) return { success: false, error: 'Rate Limited (429)', status: 429 };
    if (response.status >= 400) return { success: false, error: `Login failed: HTTP ${response.status}`, status: response.status };

    // Also fail if login POST stayed on a page with a password prompt AND issued no session
    if (!session.cookieHeader && !session.bearerToken) {
      return { success: false, error: 'Session validation failed: no session cookie or bearer token returned' };
    }

    const validation = await this.validateSession(
      credentials.targetUrl || prepared.endpoint,
      session,
      credentials.verifyUrl || null
    );
    if (credentials.verifyUrl && !validation.valid) {
      return { success: false, error: `Verify URL check failed (HTTP ${validation.status})` };
    }

    return {
      success: true,
      session: {
        ...session,
        finalUrl: response.finalUrl
      },
      validation
    };
  }

  // Compatibility wrapper for callers using signIn()
  async signIn(details = {}) {
    const res = await this.authenticate(details);
    if (!res.success) {
      return { ok: false, method: 'form', reason: res.error };
    }
    return {
      ok: true,
      method: 'form',
      cookies: res.session.cookieHeader,
      bearerToken: res.session.bearerToken,
      finalUrl: res.session.finalUrl
    };
  }
}

module.exports = {
  extractSession,
  FormAuthExecutor,
  FormSignInExecutor: FormAuthExecutor
};
