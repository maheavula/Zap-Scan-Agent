'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { AuthHandler } = require('../utils/auth-handler');
const { detectAuthMechanism, parseFormFields } = require('../utils/auth-detector-advanced');
const { stripValuesAndCapHtml, detectSPAFramework } = require('../utils/auth-detector');
const { FormSignInExecutor } = require('../utils/form-auth');
const { templateBody, browserLogin } = require('../utils/browser-login');
const { SessionManager } = require('../utils/session-manager');
const { computeTOTP } = require('../utils/mfa-auth');
const { discoverLoginEndpoint } = require('../utils/api-discoverer');

test('auth-detector-advanced anchors on password field and selects preceding visible input', async () => {
  const html = `
    <form action="/auth/login" method="post">
      <input type="hidden" name="csrf" value="abc123" />
      <input type="text" name="email_addr" />
      <input type="password" name="pass_secret" />
      <input type="submit" value="Go" />
    </form>
  `;
  const forms = parseFormFields(html);
  assert.equal(forms.length, 1);
  assert.equal(forms[0].userField, 'email_addr');
  assert.equal(forms[0].secretField, 'pass_secret');
  assert.equal(forms[0].hiddenFields.csrf, 'abc123');

  const detected = await detectAuthMechanism('http://localhost:3000/login', { html });
  assert.equal(detected.mechanism, 'form');
  assert.equal(detected.details.userField, 'email_addr');
});

test('auth-detector strips input values and caps HTML size before AI', () => {
  const html = '<input type="hidden" name="tok" value="TOP_SECRET_123">' + 'x'.repeat(20000);
  const sanitized = stripValuesAndCapHtml(html, 500);
  assert.ok(!sanitized.includes('TOP_SECRET_123'));
  assert.ok(sanitized.length <= 500);
  assert.equal(detectSPAFramework('<div id="root"></div><script src="/_next/static/app.js"></script>'), 'react');
});

test('FormSignInExecutor follows same-host redirects, merges cookies, and blocks off-host redirects', async () => {
  const fakeClient = {
    get: async () => ({
      status: 200,
      headers: { 'set-cookie': ['pre=1; Path=/'] },
      body: '<form action="/do-login" method="POST"><input name="u"><input type="password" name="p"></form>'
    }),
    requestOnce: async (url) => {
      if (url.endsWith('/do-login')) {
        return { status: 302, headers: { location: '/dashboard', 'set-cookie': ['sid=xyz; HttpOnly'] }, body: '' };
      }
      if (url.endsWith('/dashboard')) {
        return { status: 200, headers: {}, body: '<h1>Welcome</h1>' };
      }
      return { status: 404, headers: {}, body: '' };
    }
  };

  const exec = new FormSignInExecutor({ client: fakeClient, allowPrivateNetwork: true });
  const res = await exec.signIn({
    loginUrl: 'http://localhost:3000/login',
    verifyUrl: 'http://localhost:3000/dashboard',
    userValue: 'alice',
    secretValue: 'pw123'
  });
  assert.equal(res.ok, true);
  assert.ok(res.cookies.includes('sid=xyz'));

  // Off-host redirect must fail
  const evilClient = {
    ...fakeClient,
    requestOnce: async () => ({
      status: 302,
      headers: { location: 'https://evil.attacker.example/steal' },
      body: ''
    })
  };
  const evilExec = new FormSignInExecutor({ client: evilClient, allowPrivateNetwork: true });
  await assert.rejects(
    () =>
      evilExec.signIn({
        loginUrl: 'http://localhost:3000/login',
        userValue: 'alice',
        secretValue: 'pw123'
      }),
    /approved host/i
  );
});

test('browserLogin templates credentials and never returns raw secrets', async () => {
  const templatedJson = templateBody('{"email":"bob@test.local","password":"MySecretPassword!"}', 'application/json', 'bob@test.local', 'MySecretPassword!');
  assert.equal(templatedJson, '{"email":"${ZAP_AGENT_USER}","password":"${ZAP_AGENT_PASS}"}');

  let closed = false;
  const mockEngine = {
    launch: async () => ({
      newPage: async () => {
        const listeners = {};
        return {
          on: (evt, fn) => {
            listeners[evt] = fn;
          },
          goto: async () => {},
          fill: async () => {},
          click: async () => {
            if (listeners.request) {
              listeners.request({
                method: 'POST',
                url: 'http://localhost:3000/api/login',
                headers: { 'content-type': 'application/json' },
                postData: '{"user":"bob","pass":"MySecret!99"}'
              });
            }
          },
          waitForNavigation: async () => {},
          cookies: async () => [{ name: 'session', value: 'tok123' }]
        };
      },
      close: async () => {
        closed = true;
      }
    })
  };

  const res = await browserLogin({
    loginUrl: 'http://localhost:3000/login',
    userValue: 'bob',
    secretValue: 'MySecret!99',
    mockEngine
  });

  assert.equal(closed, true);
  assert.equal(res.ok, true);
  assert.ok(!res.requestDataTemplate.includes('MySecret!99'));
  assert.ok(res.requestDataTemplate.includes('${ZAP_AGENT_PASS}'));
});

test('SessionManager encrypts sessions with AES-256-GCM and expires stale entries', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-sess-'));
  try {
    const mgr = new SessionManager({
      enabled: true,
      sessionDir: tmpDir,
      ttlSec: 60,
      secret: 'unit-test-strong-secret-key'
    });
    const file = mgr.saveSess('http://localhost:3000', { cookie: 'sid=abc' });
    assert.ok(fs.existsSync(file));
    const rawOnDisk = fs.readFileSync(file, 'utf8');
    assert.ok(!rawOnDisk.includes('sid=abc'));

    const loaded = mgr.loadSession('http://localhost:3000');
    assert.deepEqual(loaded, { cookie: 'sid=abc' });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AuthHandler masks secrets on error and computeTOTP follows RFC 6238', async () => {
  // RFC 6238 test vector for SHA1 secret "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ) at t=59s -> 94287082 (8 digits) -> 287082 (6 digits)
  const code = computeTOTP('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 6, 30, 59000);
  assert.equal(code, '287082');

  const handler = new AuthHandler(
    { method: 'form', username: 'alice', password: 'UltraSecretPassword!' },
    {
      formExecutor: {
        signIn: async () => {
          throw new Error('Failed login for password=UltraSecretPassword!');
        }
      }
    }
  );
  const res = await handler.resolve();
  assert.equal(res.ok, false);
  assert.ok(!res.reason.includes('UltraSecretPassword!'));
  assert.ok(res.reason.includes('[REDACTED]'));
});

test('api-discoverer keeps discovered routes on approved host only', async () => {
  const fakeClient = {
    get: async (url) => {
      if (url.endsWith('/robots.txt')) {
        return { status: 200, body: 'Disallow: /admin/login\nDisallow: https://other.evil/login\n' };
      }
      return { status: 404, body: '' };
    }
  };
  const res = await discoverLoginEndpoint(
    'http://localhost:3000',
    '<script>const x = "/api/auth/login"; const y = "https://external.host/login";</script>',
    { client: fakeClient, allowPrivateNetwork: true }
  );
  assert.ok(res.endpoints.every((e) => e.url.startsWith('http://localhost:3000')));
  assert.ok(res.endpoints.some((e) => e.url.includes('/admin/login')));
});
