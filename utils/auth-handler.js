'use strict';

const { maskSecrets, registerSecret } = require('./guard/masking');
const { parseHttpUrl, isSameApprovedOrigin } = require('./guard/target-guard');
const { httpClient } = require('./http-client');
const { FormAuthExecutor } = require('./form-auth');
const { browserLogin } = require('./browser-login');
const { ExtraStepExecutor } = require('./mfa-auth');

/**
 * AuthHandler: turns resolved credentials/sessions into ZAP Replacer header rules
 * and manages direct non-intelligent auth methods safely without leaking secrets.
 */

const AUTH_TYPES = Object.freeze({
  NONE: 'none',
  COOKIE: 'cookie',
  BEARER: 'bearer',
  BASIC: 'basic',
  HEADER: 'header',
  FORM: 'form',
  BROWSER: 'browser',
  MFA: 'mfa'
});

function replacerRule(index, headerName, headerValue, description = 'AuthHeader') {
  if (!headerName || !headerValue) return [];
  return [
    '-config',
    `replacer.full_list(${index}).description=${description}`,
    '-config',
    `replacer.full_list(${index}).enabled=true`,
    '-config',
    `replacer.full_list(${index}).matchtype=REQ_HEADER`,
    '-config',
    `replacer.full_list(${index}).matchstr=${headerName}`,
    '-config',
    `replacer.full_list(${index}).regex=false`,
    '-config',
    `replacer.full_list(${index}).replacement=${headerValue}`
  ];
}

class AuthHandler {
  constructor(authConfig = {}, deps = {}) {
    this.config = { ...authConfig };
    this.authConfig = this.config;
    this.client = deps.client || httpClient;
    this.formExecutor =
      deps.formExecutor ||
      new FormAuthExecutor({
        client: this.client,
        allowPrivateNetwork: Boolean(this.config.allowPrivateNetwork)
      });
    this.browserLoginFn = deps.browserLoginFn || browserLogin;
    this.mfaExecutor = deps.mfaExecutor || new ExtraStepExecutor();
    this.logger = deps.logger || null;

    for (const k of ['password', 'headerValue', 'cookieValue', 'cookieHeader', 'token', 'totpSecret']) {
      if (this.config[k]) registerSecret(this.config[k]);
    }
  }

  _looksLikeHtmlPage(body = '', headers = {}) {
    const ct = String(headers['content-type'] || headers['Content-Type'] || '').toLowerCase();
    if (ct.includes('text/html')) return true;
    return /<!doctype\s+html|<html\b/i.test(String(body));
  }

  async _post(url, body, headers = {}, origin = null) {
    const parsed = parseHttpUrl(url);
    if (origin && !isSameApprovedOrigin(parsed.toString(), origin)) {
      throw new Error('Blocked off-host POST during authentication');
    }
    return this.client.requestOnce(parsed.toString(), {
      method: 'POST',
      headers,
      body,
      pinnedHost: origin || parsed.origin,
      allowPrivateNetwork: Boolean(this.config.allowPrivateNetwork)
    });
  }

  _headerArgs(headerName, headerValue, description = 'AuthHeader') {
    return replacerRule(0, headerName, headerValue, description);
  }

  _cookieArgs(cookieStr, description = 'pre-provided session cookie') {
    if (!cookieStr) return [];
    return replacerRule(0, 'Cookie', cookieStr, description);
  }

  _basicAuth() {
    const userValue = this.config.username ?? process.env.ZAP_AGENT_USER ?? '';
    const secretValue = this.config.password ?? process.env.ZAP_AGENT_PASS ?? '';
    if (!userValue || !secretValue) {
      return { ok: false, method: 'basic', reason: 'Missing credentials for HTTP Basic authentication' };
    }
    const token = Buffer.from(`${userValue}:${secretValue}`, 'utf8').toString('base64');
    registerSecret(token);
    const zapReplacerArgs = this._headerArgs('Authorization', `Basic ${token}`, 'BasicAuth');
    return {
      ok: true,
      method: 'basic',
      description: 'HTTP Basic Authorization header',
      reason: 'Configured HTTP Basic authentication',
      zapReplacerArgs,
      replacerArgs: zapReplacerArgs,
      zapLogin: {
        enabled: true,
        method: 'basic',
        realm: this.config.realm || ''
      }
    };
  }

  async _formAuth() {
    const userValue = this.config.username ?? process.env.ZAP_AGENT_USER ?? '';
    const secretValue = this.config.password ?? process.env.ZAP_AGENT_PASS ?? '';
    const loginUrl = this.config.loginUrl || this.config.targetUrl;

    if (!userValue || !secretValue) {
      return { ok: false, method: 'form', reason: 'Missing username or password for form authentication' };
    }

    const res = await this.formExecutor.signIn({
      loginUrl,
      verifyUrl: this.config.verifyUrl,
      userValue,
      secretValue,
      userField: this.config.userField,
      secretField: this.config.secretField
    });

    if (!res.ok) {
      return { ok: false, method: 'form', reason: res.reason || 'Form sign-in failed' };
    }

    const zapReplacerArgs = res.cookies
      ? this._cookieArgs(res.cookies, 'FormAuthCookie')
      : res.bearerToken
        ? this._headerArgs('Authorization', `Bearer ${res.bearerToken}`, 'FormAuthBearer')
        : [];

    return {
      ok: true,
      method: 'form',
      reason: 'Form authentication succeeded',
      zapReplacerArgs,
      replacerArgs: zapReplacerArgs,
      zapLogin: {
        enabled: true,
        method: 'form',
        loginPageUrl: loginUrl,
        loginRequestUrl: loginUrl,
        userField: this.config.userField || 'username',
        passField: this.config.secretField || 'password'
      }
    };
  }

  async resolve() {
    try {
      const type = String(this.config.type || this.config.method || 'none').toLowerCase();
      if (this.logger) this.logger(`Resolving strategy: ${type}`);

      switch (type) {
        case AUTH_TYPES.NONE:
          return {
            ok: true,
            method: 'none',
            description: 'unauthenticated scan',
            reason: 'Unauthenticated scan selected',
            zapReplacerArgs: [],
            replacerArgs: [],
            zapLogin: null
          };

        case AUTH_TYPES.COOKIE: {
          const cookieStr =
            this.config.cookieHeader ||
            (this.config.cookieName && this.config.cookieValue
              ? `${this.config.cookieName}=${this.config.cookieValue}`
              : this.config.cookieValue || '');
          if (!cookieStr) {
            return { ok: false, method: 'cookie', reason: 'Missing session cookie value' };
          }
          const zapReplacerArgs = this._cookieArgs(cookieStr, 'SessionCookie');
          return {
            ok: true,
            method: 'cookie',
            description: 'login session passed to ZAP (Replacer add-on)',
            reason: 'Configured session cookie',
            zapReplacerArgs,
            replacerArgs: zapReplacerArgs,
            zapLogin: null
          };
        }

        case AUTH_TYPES.BEARER: {
          const token = this.config.token || this.config.bearerToken || this.config.headerValue || '';
          if (!token) {
            return { ok: false, method: 'bearer', reason: 'Missing bearer token' };
          }
          const zapReplacerArgs = this._headerArgs('Authorization', `Bearer ${token}`, 'BearerAuth');
          return {
            ok: true,
            method: 'bearer',
            description: 'bearer token passed to ZAP (Replacer add-on)',
            reason: 'Configured Bearer token',
            zapReplacerArgs,
            replacerArgs: zapReplacerArgs,
            zapLogin: null
          };
        }

        case AUTH_TYPES.HEADER: {
          const name = this.config.headerName || 'Authorization';
          const val = this.config.headerValue || '';
          if (!val) return { ok: false, method: 'header', reason: 'Missing auth header value' };
          const zapReplacerArgs = this._headerArgs(name, val);
          return {
            ok: true,
            method: 'header',
            description: `${name} header passed to ZAP`,
            reason: `Configured ${name} header`,
            zapReplacerArgs,
            replacerArgs: zapReplacerArgs,
            zapLogin: null
          };
        }

        case AUTH_TYPES.BASIC:
          return this._basicAuth();

        case AUTH_TYPES.BROWSER:
        case 'spa': {
          const userValue = this.config.username ?? process.env.ZAP_AGENT_USER ?? '';
          const secretValue = this.config.password ?? process.env.ZAP_AGENT_PASS ?? '';
          const res = await this.browserLoginFn({
            loginUrl: this.config.loginUrl || this.config.targetUrl,
            userValue,
            secretValue
          });
          if (!res.ok) {
            return { ok: false, method: 'browser', reason: 'Browser login did not capture session or login request' };
          }
          const zapReplacerArgs = res.cookies ? this._cookieArgs(res.cookies) : [];
          return {
            ok: true,
            method: 'browser',
            description: 'browser login session passed to ZAP',
            reason: 'Browser login succeeded',
            zapReplacerArgs,
            replacerArgs: zapReplacerArgs,
            zapLogin: {
              enabled: true,
              method: /application\/json/i.test(res.contentType || '') ? 'json' : 'form',
              loginPageUrl: this.config.loginUrl || this.config.targetUrl,
              loginRequestUrl: res.loginRequestUrl,
              requestDataTemplate: res.requestDataTemplate
            }
          };
        }

        case AUTH_TYPES.MFA:
        case 'otp':
        case 'totp': {
          const totpSecret = this.config.totpSecret ?? process.env.ZAP_AGENT_TOTP_SECRET ?? '';
          const res = await this.mfaExecutor.signInWithExtraStep({ totpSecret });
          return {
            ok: Boolean(res.ok),
            method: 'mfa',
            reason: res.ok ? 'MFA/OTP step resolved' : 'MFA/OTP step failed',
            zapReplacerArgs: [],
            replacerArgs: [],
            zapLogin: null
          };
        }

        case AUTH_TYPES.FORM:
          return await this._formAuth();

        default:
          return { ok: false, method: type, reason: `Unsupported auth method: ${type}` };
      }
    } catch (err) {
      return {
        ok: false,
        method: this.config.type || this.config.method || 'unknown',
        reason: maskSecrets(err && err.message ? err.message : 'Authentication failed')
      };
    }
  }
}

module.exports = {
  AUTH_TYPES,
  replacerRule,
  AuthHandler
};
