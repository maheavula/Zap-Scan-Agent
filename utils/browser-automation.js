'use strict';

/**
 * Optional headless browser automation wrapper (loads playwright/puppeteer lazily).
 * Rule: no page script execution beyond what is needed; always call close().
 */

function requireOptional(name) {
  try {
    return require(name);
  } catch {
    return null;
  }
}

class BrowserAutomation {
  constructor(options = {}) {
    this.options = options;
    this.browser = null;
    this.context = null;
    this.page = null;
    this.engine = null;
  }

  async launch() {
    if (this.options.mockEngine) {
      this.engine = this.options.mockEngine;
      this.browser = await this.engine.launch({ headless: true });
      this.page = await this.browser.newPage();
      return true;
    }

    const pw = requireOptional('playwright');
    if (pw && pw.chromium) {
      this.engine = 'playwright';
      this.browser = await pw.chromium.launch({ headless: true });
      this.context = await this.browser.newContext();
      this.page = await this.context.newPage();
      return true;
    }

    const pup = requireOptional('puppeteer');
    if (pup) {
      this.engine = 'puppeteer';
      this.browser = await pup.launch({ headless: 'new', args: ['--no-sandbox'] });
      this.page = await this.browser.newPage();
      return true;
    }

    throw new Error('No browser automation library installed (install optional playwright or puppeteer for SPA login)');
  }

  async navigate(url, timeoutMs = 30000) {
    if (!this.page) throw new Error('Browser not launched');
    await this.page.goto(url, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
  }

  async fillForm(userSelector, secretSelector, userValue, secretValue) {
    if (!this.page) throw new Error('Browser not launched');
    await this.page.fill(userSelector, userValue);
    await this.page.fill(secretSelector, secretValue);
  }

  async fillLikelyLogin(userValue, secretValue) {
    if (!this.page) throw new Error('Browser not launched');
    const passSelector = 'input[type="password"]';
    const userSelector = 'input[type="email"], input[type="text"], input[name*="user" i], input[name*="email" i]';
    await this.page.fill(userSelector, userValue);
    await this.page.fill(passSelector, secretValue);
  }

  async clickButton(selector = 'button[type="submit"], input[type="submit"]') {
    if (!this.page) throw new Error('Browser not launched');
    await this.page.click(selector);
  }

  async waitForNavigation(timeoutMs = 15000) {
    if (!this.page) throw new Error('Browser not launched');
    if (typeof this.page.waitForNavigation === 'function') {
      await this.page.waitForNavigation({ timeout: timeoutMs }).catch(() => {});
    }
  }

  async extractCookies() {
    if (!this.page) return [];
    if (this.context && typeof this.context.cookies === 'function') {
      return this.context.cookies();
    }
    if (typeof this.page.cookies === 'function') {
      return this.page.cookies();
    }
    return [];
  }

  async close() {
    try {
      if (this.context && typeof this.context.close === 'function') {
        await this.context.close().catch(() => {});
      }
      if (this.browser && typeof this.browser.close === 'function') {
        await this.browser.close().catch(() => {});
      }
    } finally {
      this.context = null;
      this.page = null;
      this.browser = null;
    }
  }
}

module.exports = {
  requireOptional,
  BrowserAutomation
};
