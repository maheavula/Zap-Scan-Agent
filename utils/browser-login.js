'use strict';

const { BrowserAutomation } = require('./browser-automation');
const { parseHttpUrl } = require('./guard/target-guard');

/**
 * Browser-driven sign-in for Single Page Applications (SPAs).
 * Rule: close the browser in a finally block, enforce a timeout,
 * and return the templated request body using ${ZAP_AGENT_USER} / ${ZAP_AGENT_PASS},
 * never raw secret values.
 */

function templateBody(postData, contentType = '', userValue = '', secretValue = '') {
  if (!postData || typeof postData !== 'string') return '';
  const isJson = /application\/json/i.test(contentType) || postData.trim().startsWith('{');

  if (isJson) {
    try {
      const obj = JSON.parse(postData);
      const replaceDeep = (node) => {
        if (typeof node === 'string') {
          if (userValue && node === userValue) return '${ZAP_AGENT_USER}';
          if (secretValue && node === secretValue) return '${ZAP_AGENT_PASS}';
          let out = node;
          if (userValue) out = out.split(userValue).join('${ZAP_AGENT_USER}');
          if (secretValue) out = out.split(secretValue).join('${ZAP_AGENT_PASS}');
          return out;
        }
        if (Array.isArray(node)) return node.map(replaceDeep);
        if (node && typeof node === 'object') {
          const next = {};
          for (const [k, v] of Object.entries(node)) {
            next[k] = replaceDeep(v);
          }
          return next;
        }
        return node;
      };
      return JSON.stringify(replaceDeep(obj));
    } catch {
      // Fall through to string replacement
    }
  }

  let templated = postData;
  const pairs = [
    [userValue, '${ZAP_AGENT_USER}'],
    [secretValue, '${ZAP_AGENT_PASS}']
  ];
  for (const [raw, placeholder] of pairs) {
    if (!raw) continue;
    templated = templated.split(encodeURIComponent(raw)).join(placeholder);
    templated = templated.split(raw).join(placeholder);
  }
  return templated;
}

async function browserLogin({ loginUrl, userValue, secretValue, timeoutMs = 30000, mockEngine = null }) {
  parseHttpUrl(loginUrl);
  const browser = new BrowserAutomation({ mockEngine });
  let capturedRequest = null;

  try {
    await browser.launch();

    if (browser.page && typeof browser.page.on === 'function') {
      browser.page.on('request', (req) => {
        const method = typeof req.method === 'function' ? req.method() : req.method;
        if (String(method).toUpperCase() === 'POST') {
          const postData = typeof req.postData === 'function' ? req.postData() : req.postData;
          const headers = typeof req.headers === 'function' ? req.headers() : req.headers || {};
          const url = typeof req.url === 'function' ? req.url() : req.url;
          if (postData && ((secretValue && postData.includes(secretValue)) || /login|auth|signin/i.test(url || ''))) {
            capturedRequest = {
              url,
              contentType: headers['content-type'] || headers['Content-Type'] || '',
              postData
            };
          }
        }
      });
    }

    await browser.navigate(loginUrl, timeoutMs);
    await browser.fillLikelyLogin(userValue, secretValue);
    await browser.clickButton();
    await browser.waitForNavigation(Math.min(10000, timeoutMs));

    const cookies = await browser.extractCookies();
    const cookieHeader = Array.isArray(cookies)
      ? cookies.map((c) => `${c.name}=${c.value}`).join('; ')
      : '';

    const templated = capturedRequest
      ? templateBody(capturedRequest.postData, capturedRequest.contentType, userValue, secretValue)
      : '';

    // Never return raw secret values
    if (secretValue && templated.includes(secretValue)) {
      throw new Error('Failed to template secret out of recorded browser request');
    }

    return {
      ok: Boolean(cookieHeader || templated),
      method: 'browser',
      loginRequestUrl: capturedRequest ? capturedRequest.url : loginUrl,
      contentType: capturedRequest ? capturedRequest.contentType : 'application/x-www-form-urlencoded',
      requestDataTemplate: templated,
      cookies: cookieHeader
    };
  } finally {
    await browser.close();
  }
}

module.exports = {
  templateBody,
  browserLogin
};
