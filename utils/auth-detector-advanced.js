'use strict';

const { httpClient } = require('./http-client');
const { parseHttpUrl, isSameApprovedOrigin } = require('./guard/target-guard');

/**
 * Structure-based authentication mechanism detector.
 * Anchors on <input type="password"> to locate login form, endpoint action,
 * username field (textual input immediately preceding password), and CSRF hidden fields.
 */

const ADV_AUTH_TYPES = Object.freeze({
  FORM_BASED: 'FORM_BASED',
  FEDERATED: 'FEDERATED',
  MFA: 'MFA',
  HEADER: 'HEADER',
  NONE: 'NONE'
});

function assertHttpUrl(url) {
  return parseHttpUrl(url);
}

function getAttr(tag, attrName) {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = tag.match(re);
  if (!m) return '';
  return m[1] ?? m[2] ?? m[3] ?? '';
}

function parseFormFields(html, baseUrl = '') {
  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let formMatch;

  while ((formMatch = formRe.exec(String(html || ''))) !== null) {
    const formAttrs = formMatch[1] || '';
    const formBody = formMatch[2] || '';
    const rawAction = getAttr(formAttrs, 'action');
    const method = (getAttr(formAttrs, 'method') || 'POST').toUpperCase();

    let resolvedAction = rawAction;
    if (baseUrl) {
      try {
        const candidate = rawAction ? new URL(rawAction, baseUrl).toString() : baseUrl;
        resolvedAction = isSameApprovedOrigin(candidate, baseUrl) ? candidate : baseUrl;
      } catch {
        resolvedAction = baseUrl;
      }
    }

    const inputs = [];
    const inputRe = /<input\b([^>]*)>/gi;
    let inMatch;
    while ((inMatch = inputRe.exec(formBody)) !== null) {
      const attrs = inMatch[1] || '';
      const type = (getAttr(attrs, 'type') || 'text').toLowerCase();
      const name = getAttr(attrs, 'name') || getAttr(attrs, 'id');
      const value = getAttr(attrs, 'value');
      const placeholder = getAttr(attrs, 'placeholder');
      inputs.push({ type, name, value, placeholder });
    }

    const textual = (i) => ['text', 'email', 'tel', 'number'].includes(i.type);
    const passwordIdx = inputs.findIndex((i) => i.type === 'password');
    const passwordInput = passwordIdx !== -1 ? inputs[passwordIdx] : null;

    let usernameInput = null;
    if (passwordInput) {
      const before = inputs.slice(0, passwordIdx).filter(textual);
      usernameInput = before[before.length - 1] || inputs.find(textual) || null;
    } else {
      usernameInput = inputs.find((i) => textual(i) && /user|email|login|uid|usr|account/i.test(i.name || '')) || null;
    }

    const hiddenFields = {};
    let csrfField = null;
    for (const inp of inputs) {
      if (inp.type === 'hidden' && inp.name) {
        hiddenFields[inp.name] = inp.value;
        if (!csrfField && /csrf|xsrf|nonce|token|authenticity|requestverification/i.test(inp.name)) {
          csrfField = { name: inp.name, value: inp.value };
        }
      }
    }

    forms.push({
      action: rawAction,
      endpoint: resolvedAction,
      method,
      hasPassword: Boolean(passwordInput),
      hasPasswordField: Boolean(passwordInput),
      hasUsername: Boolean(usernameInput),
      usernameField: usernameInput ? usernameInput.name : null,
      userField: usernameInput ? usernameInput.name : null,
      passwordField: passwordInput ? passwordInput.name : null,
      secretField: passwordInput ? passwordInput.name : null,
      hiddenFields,
      csrfField,
      fieldNames: inputs.map((i) => i.name).filter(Boolean),
      inputs
    });
  }

  // Prefer form with a password field
  const selected = forms.find((f) => f.hasPassword) || forms[0] || null;
  return Object.assign(forms, { selected });
}

function detectFederatedProvider(redirectTarget = '', html = '') {
  const combined = `${redirectTarget || ''}\n${html || ''}`.toLowerCase();
  const providers = [];
  if (/(accounts\.google\.com|sign in with google|google-oauth)/i.test(combined)) providers.push('google');
  if (/(login\.microsoftonline\.com|sign in with microsoft|azure ad)/i.test(combined)) providers.push('microsoft');
  if (/(github\.com\/login\/oauth|sign in with github)/i.test(combined)) providers.push('github');
  if (/(\/oauth\/authorize|openid-connect|keycloak|auth0|okta)/i.test(combined)) providers.push('oidc-oauth');
  return providers;
}

function detectMFAIndicators(html = '') {
  const text = String(html || '');
  const detected = /(\btotp\b|\bmfa\b|\b2fa\b|one[- ]time\s*(?:code|password)|verification\s*code|authenticator\s*app)/i.test(
    text
  );
  return detected;
}

function detectAuthHeaders(headers = {}) {
  const wwwAuth = String(headers['www-authenticate'] || headers['WWW-Authenticate'] || '');
  if (!wwwAuth) return null;
  if (/basic/i.test(wwwAuth)) return 'basic';
  if (/bearer/i.test(wwwAuth)) return 'bearer';
  if (/digest/i.test(wwwAuth)) return 'digest';
  return 'http-auth';
}

async function detectAuthMechanism(targetUrl, options = {}) {
  const parsed = assertHttpUrl(targetUrl);
  const client = options.client || httpClient;
  let res;

  if (options.html !== undefined) {
    res = {
      status: options.status || 200,
      headers: options.headers || {},
      body: options.html,
      url: parsed.toString()
    };
  } else {
    try {
      res = await client.get(parsed.toString(), {
        pinnedHost: parsed.origin,
        allowPrivateNetwork: Boolean(options.allowPrivateNetwork),
        retry: false
      });
    } catch (err) {
      return {
        type: ADV_AUTH_TYPES.NONE,
        mechanism: 'none',
        confidence: 0,
        metadata: { endpoint: parsed.toString(), fieldNames: [] },
        details: {},
        mfaDetected: false,
        federatedProviders: [],
        error: err.message
      };
    }
  }

  const redirectTarget = res.headers?.location || '';
  const forms = parseFormFields(res.body, parsed.toString());
  const selected = forms.selected;
  const federated = detectFederatedProvider(redirectTarget, res.body);
  const mfaDetected = detectMFAIndicators(res.body);
  const headerMethod = detectAuthHeaders(res.headers);

  const signals = [];
  if (selected && (selected.hasPassword || selected.hasUsername)) {
    signals.push({
      type: ADV_AUTH_TYPES.FORM_BASED,
      mechanism: 'form',
      confidence: selected.hasPassword ? 0.76 : 0.45
    });
  }
  if (federated.length > 0) {
    signals.push({
      type: ADV_AUTH_TYPES.FEDERATED,
      mechanism: 'federated',
      confidence: 0.88
    });
  }
  if (mfaDetected && !(selected && selected.hasPassword)) {
    signals.push({
      type: ADV_AUTH_TYPES.MFA,
      mechanism: 'mfa',
      confidence: 0.82
    });
  }
  if (headerMethod) {
    signals.push({
      type: ADV_AUTH_TYPES.HEADER,
      mechanism: headerMethod,
      confidence: headerMethod === 'basic' ? 0.95 : 0.35
    });
  }

  if (signals.length === 0) {
    return {
      type: ADV_AUTH_TYPES.NONE,
      mechanism: 'none',
      confidence: 0.4,
      metadata: { endpoint: parsed.toString(), fieldNames: [] },
      details: {},
      mfaDetected,
      federatedProviders: federated,
      error: null
    };
  }

  signals.sort((a, b) => b.confidence - a.confidence);
  const winner = signals[0];

  const metadata = {
    endpoint: selected ? selected.endpoint : parsed.toString(),
    actionUrl: selected ? selected.endpoint : parsed.toString(),
    method: selected ? selected.method : 'POST',
    usernameField: selected ? selected.usernameField : null,
    userField: selected ? selected.usernameField : null,
    passwordField: selected ? selected.passwordField : null,
    secretField: selected ? selected.passwordField : null,
    hiddenFields: selected ? selected.hiddenFields : {},
    csrfField: selected ? selected.csrfField : null,
    fieldNames: selected ? selected.fieldNames : [],
    redirectTarget,
    wwwAuthenticate: res.headers?.['www-authenticate'] || ''
  };

  return {
    type: winner.type,
    mechanism: winner.mechanism,
    confidence: winner.confidence,
    metadata,
    details: metadata,
    mfaDetected,
    federatedProviders: federated,
    error: null
  };
}

module.exports = {
  ADV_AUTH_TYPES,
  assertHttpUrl,
  parseFormFields,
  detectFederatedProvider,
  detectMFAIndicators,
  detectAuthHeaders,
  detectAuthMechanism
};
