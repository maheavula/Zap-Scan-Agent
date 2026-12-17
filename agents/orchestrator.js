'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');
const guard = require('../utils/guard');
const { createError, logError } = require('../utils/error-handler');
const { categorizeError, calculateBackoff, getRecoveryActions } = require('../utils/error-recovery');
const { AuthHandler } = require('../utils/auth-handler');
const { ADV_AUTH_TYPES, detectAuthMechanism } = require('../utils/auth-detector-advanced');
const { FormAuthExecutor } = require('../utils/form-auth');
const { ExtraStepExecutor } = require('../utils/mfa-auth');
const { browserLogin } = require('../utils/browser-login');
const { SessionManager } = require('../utils/session-manager');
const { spawnZapScan } = require('../utils/zap-executor');
const { detectBrowser } = require('../utils/zap-addons');
const { AnalysisAgent } = require('./analysis');
const { generateHtmlReport } = require('../templates/report-template');
const {
  TerminalFlowUI,
  c,
  truncate,
  formatDuration,
  progressBar
} = require('../utils/terminal-ui');

/**
 * OrchestratorAgent:
 * Implements the 4-phase pipeline ([1/4] AUTHENTICATE -> [2/4] SCAN -> [3/4] VALIDATE -> [4/4] REPORT)
 * with intelligent form/browser/MFA authentication, redacted auth.log, run lock,
 * kill switch, tamper-evident audit-chain.jsonl, and hacker-styled live output.
 */

function guessField(fieldNames = [], pattern) {
  for (const n of fieldNames || []) {
    if (pattern.test(String(n))) return String(n);
  }
  return null;
}

function normalizeMechanismType(raw) {
  const s = String(raw || '').toUpperCase();
  if (s === 'FORM' || s === 'FORM_BASED') return ADV_AUTH_TYPES.FORM_BASED;
  if (s === 'MFA') return ADV_AUTH_TYPES.MFA;
  if (s === 'FEDERATED') return ADV_AUTH_TYPES.FEDERATED;
  if (s === 'HEADER') return ADV_AUTH_TYPES.HEADER;
  return ADV_AUTH_TYPES.NONE;
}

function mechanismFromConfig(authConfig = {}, targetUrl = '') {
  return {
    type: ADV_AUTH_TYPES.FORM_BASED,
    confidence: 0.76,
    metadata: {
      endpoint: authConfig.endpoint || authConfig.loginUrl || targetUrl,
      loginPageUrl: authConfig.loginUrl || targetUrl,
      fieldNames: [],
      hiddenFields: {}
    },
    error: null
  };
}

function sessionSummary(session = {}) {
  return {
    hasCookie: Boolean(session.cookieHeader || session.sessionCookie),
    hasBearer: Boolean(session.bearerToken || session.accessToken),
    finalUrl: session.finalUrl || ''
  };
}

function reportTimestamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_` +
    `${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
  );
}

class OrchestratorAgent {
  constructor(options = {}) {
    this.logDir = path.resolve(options.logDir || config.logDir);
    this.allowPrivateTargets =
      options.allowPrivateTargets !== undefined
        ? Boolean(options.allowPrivateTargets)
        : config.allowPrivateTargets;
    this.lockPath = options.lockPath || path.join(this.logDir, '.scan.lock');
    this.killSwitch = options.killSwitch || new KillSwitchProxy();
    this.quiet = Boolean(options.quiet);
    this.ui = options.ui || new TerminalFlowUI({ quiet: this.quiet, aiEngine: config.ai.cliBin });
    this.deps = options.deps || {};
  }

  _generateRunId() {
    return `scan_${Date.now()}`;
  }

  _isIntelligentAuth(authConfig = {}) {
    const t = authConfig?.type || authConfig?.method || 'none';
    return ['auto', 'form', 'mfa', 'FORM_BASED', 'MFA'].includes(t);
  }

  _selfHealAuth(currentMethod, attempt) {
    const fallbackChain = {
      form: ['browser', 'none'],
      browser: ['form', 'none'],
      spa: ['browser', 'form', 'none'],
      basic: ['header', 'none'],
      header: ['none'],
      cookie: ['none']
    };
    const candidates = fallbackChain[currentMethod] || ['none'];
    return candidates[Math.min(attempt, candidates.length - 1)] || 'none';
  }

  async detectAuth(targetUrl, authConfig = {}, allowPrivateNetwork = false) {
    const detector = this.deps.detectAuthMechanism || detectAuthMechanism;
    let detected = await detector(authConfig.loginUrl || targetUrl, { allowPrivateNetwork });
    const hasCreds = Boolean(
      (authConfig.username || process.env.ZAP_AUTH_USERNAME || process.env.ZAP_AGENT_USER) &&
        (authConfig.password || process.env.ZAP_AUTH_PASSWORD || process.env.ZAP_AGENT_PASS)
    );
    if (normalizeMechanismType(detected.type) === ADV_AUTH_TYPES.NONE && hasCreds) {
      detected = mechanismFromConfig({ ...authConfig, type: 'form' }, targetUrl);
    }
    return detected;
  }

  askAuthQuestions(targetUrl, authConfig = {}, detected = {}) {
    const metadata = detected.metadata || {};
    const fieldNames = metadata.fieldNames || [];
    const formFound = fieldNames.some((n) => /pass|pwd/i.test(String(n)));

    // Form's own action (e.g. login.jsp -> /doLogin) wins over user-typed loginPageUrl
    const endpoint =
      authConfig.endpoint ||
      (formFound && metadata.endpoint) ||
      authConfig.loginUrl ||
      metadata.endpoint ||
      targetUrl;

    const usernameFieldName =
      authConfig.usernameFieldName ||
      authConfig.userField ||
      metadata.usernameField ||
      guessField(fieldNames, /user|email|login|uid|usr|account/i) ||
      'username';

    const passwordFieldName =
      authConfig.passwordFieldName ||
      authConfig.secretField ||
      metadata.passwordField ||
      guessField(fieldNames, /pass|pwd/i) ||
      'password';

    const username =
      authConfig.username ?? process.env.ZAP_AUTH_USERNAME ?? process.env.ZAP_AGENT_USER ?? '';
    const password =
      authConfig.password ?? process.env.ZAP_AUTH_PASSWORD ?? process.env.ZAP_AGENT_PASS ?? '';

    const additionalFields = {
      ...(metadata.hiddenFields || {}),
      ...(authConfig.additionalFields || {})
    };
    const csrfToken = metadata.csrfField ? metadata.csrfField.name : null;

    if (password) guard.registerSecret(password);

    return {
      targetUrl,
      loginPageUrl: authConfig.loginUrl || metadata.loginPageUrl || targetUrl,
      verifyUrl: authConfig.verifyUrl || null,
      endpoint,
      usernameFieldName,
      passwordFieldName,
      username,
      password,
      additionalFields,
      csrfToken,
      mfaMethod: authConfig.mfaMethod || process.env.ZAP_AUTH_MFA_METHOD || 'totp',
      totpSecret: authConfig.totpSecret || process.env.ZAP_AUTH_TOTP_SECRET || process.env.ZAP_AGENT_TOTP_SECRET || '',
      allowPrivateNetwork: Boolean(authConfig.allowPrivateNetwork)
    };
  }

  async executeAuth(type, responses, authLog) {
    authLog('auth_attempt_start', {
      type,
      username: responses.username,
      endpoint: responses.endpoint
    });
    this.ui.detail('Auth attempt start');

    const norm = normalizeMechanismType(type);
    if (norm === ADV_AUTH_TYPES.NONE) {
      return { success: true, session: {} };
    }
    if (norm === ADV_AUTH_TYPES.MFA) {
      const mfa = new ExtraStepExecutor();
      const res = await mfa.signInWithExtraStep({ totpSecret: responses.totpSecret });
      return res.ok ? { success: true, session: {} } : { success: false, error: 'MFA verification failed' };
    }

    const executor = this.deps.formAuthExecutor || new FormAuthExecutor({
      allowPrivateNetwork: responses.allowPrivateNetwork
    });
    return executor.authenticate(responses);
  }

  async _sessionToZapResult(session = {}, description = 'authenticated session') {
    if (session.cookieHeader || session.sessionCookie) {
      const handler = new AuthHandler(
        {
          type: 'cookie',
          cookieHeader: session.cookieHeader || session.sessionCookie
        },
        {
          logger: (msg) => this.ui.info(msg)
        }
      );
      const res = await handler.resolve();
      return {
        ...res,
        ok: true,
        method: 'cookie',
        description: res.description || description
      };
    }

    if (session.bearerToken || session.accessToken) {
      const handler = new AuthHandler(
        {
          type: 'bearer',
          token: session.bearerToken || session.accessToken
        },
        {
          logger: (msg) => this.ui.info(msg)
        }
      );
      const res = await handler.resolve();
      return {
        ...res,
        ok: true,
        method: 'bearer',
        description: res.description || description
      };
    }

    return {
      ok: true,
      method: 'none',
      description: 'unauthenticated scan',
      zapReplacerArgs: [],
      replacerArgs: []
    };
  }

  _nativeLogin(mechanism, responses) {
    // Returns null when the form carries a CSRF-style hidden token (session replacer handles it)
    if (responses.csrfToken) return null;
    if (!responses.username || !responses.password) return null;

    return {
      enabled: true,
      method: 'form',
      loginUrl: responses.endpoint,
      loginRequestUrl: responses.endpoint,
      loginPageUrl: responses.loginPageUrl,
      userField: responses.usernameFieldName,
      passField: responses.passwordFieldName,
      username: responses.username,
      password: responses.password,
      extraFields: responses.additionalFields
    };
  }

  async _resolveIntelligentAuth(input, authLog, auditLog) {
    const authConfig = { ...(input.authConfig || input.auth || {}) };
    const allowPrivateNetwork = Boolean(input.allowPrivateNetwork);
    authConfig.allowPrivateNetwork = allowPrivateNetwork;

    this.ui.info(`Resolving authentication (${authConfig.type || authConfig.method || 'auto'})`);

    // 1. Optional session reuse (only if explicitly enabled via ZAP_SESSION_CACHE_ENABLED=true)
    const sessionManager =
      this.deps.sessionManager ||
      new SessionManager({
        enabled: config.auth.sessionCacheEnabled && process.env.ZAP_STORE_SESSION !== 'false'
      });

    if (sessionManager.enabled) {
      const cached = sessionManager.loadSession(input.targetUrl);
      if (cached) {
        authLog('auth_session_reused', sessionSummary(cached));
        this.ui.detail('Reused persisted authenticated session');
        return this._sessionToZapResult(cached, 'persisted authenticated session');
      }
    }

    // 2. Detect auth mechanism from login page or target URL
    const mechanism = await this.detectAuth(input.targetUrl, authConfig, allowPrivateNetwork);
    authLog('auth_detection_result', { type: mechanism.type, confidence: mechanism.confidence });
    this.ui.detail(`Auth detection result (type=${mechanism.type}, confidence=${mechanism.confidence})`);

    // 3. Answer auth questions from form metadata + user input / env
    const responses = this.askAuthQuestions(input.targetUrl, authConfig, mechanism);
    authLog('auth_questions_answered', {
      targetUrl: responses.targetUrl,
      endpoint: responses.endpoint,
      loginPageUrl: responses.loginPageUrl,
      username: responses.username
    });
    this.ui.detail(
      `Auth questions answered (targetUrl=${responses.targetUrl}, endpoint=${responses.endpoint}, loginPageUrl=${responses.loginPageUrl}, username=${responses.username})`
    );

    // 4. Execute form/MFA authentication
    let result;
    try {
      result = await this.executeAuth(mechanism.type, responses, authLog);
    } catch (err) {
      result = { success: false, error: err.message, status: err.status || 0 };
    }

    // 5. Fallbacks on failure: browser automation -> backoff retry on rate-limit
    if (!result.success) {
      const wantsBrowser =
        responses.username &&
        responses.password &&
        normalizeMechanismType(mechanism.type) === ADV_AUTH_TYPES.FORM_BASED &&
        !responses.csrfToken &&
        process.env.ZAP_ENABLE_BROWSER_AUTOMATION !== 'false';

      if (wantsBrowser) {
        try {
          const browserRunner = this.deps.browserLoginFn || browserLogin;
          const b = await browserRunner({
            loginUrl: responses.loginPageUrl || input.targetUrl,
            userValue: responses.username,
            secretValue: responses.password
          });
          if (b && b.ok) {
            result = {
              success: true,
              browser: b,
              session: { cookieHeader: b.cookies || '' }
            };
          }
        } catch {
          // Proceed to recovery / unauthenticated fallback
        }
      }

      if (!result.success && result.status === 429) {
        const cat = categorizeError({ code: 'NETWORK_TIMEOUT' });
        if (cat === 'network') {
          await new Promise((r) => setTimeout(r, Math.min(2000, calculateBackoff(1))));
          result = await this.executeAuth(mechanism.type, responses, authLog).catch((e) => ({
            success: false,
            error: e.message
          }));
        }
      }
    }

    if (result.success) {
      if (sessionManager.enabled) {
        sessionManager.saveSess(input.targetUrl, result.session);
      }
      authLog('auth_execution_success', sessionSummary(result.session));
      this.ui.detail('Auth execution success');

      const zapResult = await this._sessionToZapResult(
        result.session,
        `authenticated via ${mechanism.type}`
      );
      const zapLogin = result.browser
        ? {
            enabled: true,
            method: /application\/json/i.test(result.browser.contentType || '') ? 'json' : 'form',
            loginPageUrl: responses.loginPageUrl,
            loginRequestUrl: result.browser.loginRequestUrl,
            requestDataTemplate: result.browser.requestDataTemplate,
            username: responses.username,
            password: responses.password
          }
        : this._nativeLogin(mechanism, responses);

      if (auditLog) auditLog.append('auth_resolved', { method: zapResult.method, ok: true });
      return { ...zapResult, zapLogin };
    }

    authLog('auth_execution_failed', { error: result.error });
    if (auditLog) auditLog.append('auth_failed', { reason: result.error });

    return {
      ok: false,
      method: 'form',
      reason: result.error || 'Authentication failed',
      zapReplacerArgs: [],
      replacerArgs: [],
      zapLogin: null
    };
  }

  async _resolveAuthWithHealing(input, logFn, scanDir, auditLog) {
    const authConfig = input.authConfig || input.auth || { method: 'none' };
    const authLogPath = scanDir ? path.join(scanDir, 'auth.log') : null;
    const authLog = (event, data = {}) => {
      const redacted = guard.redactObject({ timestamp: new Date().toISOString(), event, ...data });
      if (authLogPath) {
        fs.appendFileSync(authLogPath, JSON.stringify(redacted) + '\n', { encoding: 'utf8', mode: 0o600 });
      }
      if (typeof logFn === 'function') logFn(event, redacted);
    };

    if (this._isIntelligentAuth(authConfig) && !this.deps.authHandlerFactory) {
      return this._resolveIntelligentAuth(input, authLog, auditLog);
    }

    const initialMethod = String(authConfig.type || authConfig.method || 'none').toLowerCase();
    if (initialMethod === 'none') {
      this.ui.info('Resolving authentication (none)');
      this.ui.info('Resolving strategy: unauthenticated');
      return { ok: true, method: 'none', reason: 'Unauthenticated scan', replacerArgs: [], zapReplacerArgs: [], zapLogin: null };
    }

    let currentMethod = initialMethod;
    const maxAttempts = config.auth.maxAttempts;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const handler = this.deps.authHandlerFactory
        ? this.deps.authHandlerFactory({ ...authConfig, method: currentMethod })
        : new AuthHandler({ ...authConfig, method: currentMethod }, { logger: (m) => this.ui.info(m) });

      const result = await handler.resolve();
      authLog('auth_attempt', { attempt: attempt + 1, method: currentMethod, ok: result.ok, reason: result.reason });

      if (result.ok) {
        return result;
      }

      const nextMethod = this._selfHealAuth(currentMethod, attempt);
      if (nextMethod === 'none' && attempt + 1 >= maxAttempts) {
        return result;
      }
      currentMethod = nextMethod;
    }

    return { ok: false, method: currentMethod, reason: 'Exhausted authentication healing attempts' };
  }

  async _generateReports(scanDir, reportData, prefix) {
    const pyScript = path.resolve(__dirname, 'triage', 'report_generator.py');
    const tmpInput = path.join(scanDir, '.report-data.tmp.json');

    if (fs.existsSync(pyScript) && !this.deps.skipPythonReport) {
      try {
        fs.writeFileSync(tmpInput, JSON.stringify(reportData), 'utf8');
        const res = await guard.safeSpawn(
          config.ai.pythonBin,
          [pyScript, '--input', tmpInput, '--output-dir', scanDir, '--prefix', prefix],
          { timeoutMs: 30000 }
        );
        if (res.code === 0 && fs.existsSync(path.join(scanDir, `${prefix}.html`))) {
          return {
            ok: true,
            generator: 'python',
            htmlPath: path.join(scanDir, `${prefix}.html`),
            mdPath: path.join(scanDir, `${prefix}.md`),
            jsonPath: path.join(scanDir, `${prefix}.json`),
            summaryPath: path.join(scanDir, 'triage-summary.json')
          };
        }
      } catch {
        // Fall through to JS template fallback
      } finally {
        if (fs.existsSync(tmpInput)) fs.unlinkSync(tmpInput);
      }
    }

    const htmlPath = path.join(scanDir, `${prefix}.html`);
    const jsonPath = path.join(scanDir, `${prefix}.json`);
    const summaryPath = path.join(scanDir, 'triage-summary.json');
    fs.writeFileSync(htmlPath, generateHtmlReport(reportData), 'utf8');
    fs.writeFileSync(jsonPath, JSON.stringify(reportData, null, 2), 'utf8');
    fs.writeFileSync(
      summaryPath,
      JSON.stringify(
        {
          runId: reportData.scanMetadata.runId,
          targetUrl: reportData.scanMetadata.targetUrl,
          totalFindings: reportData.findings.length
        },
        null,
        2
      ),
      'utf8'
    );

    return { ok: true, generator: 'js-fallback', htmlPath, jsonPath, summaryPath };
  }

  async run(input = {}) {
    const startedAt = new Date().toISOString();
    const startMs = Date.now();
    const allowPrivate =
      input.allowPrivateTargets !== undefined ? Boolean(input.allowPrivateTargets) : this.allowPrivateTargets;
    const scanMode = input.scanMode === 'deep' ? 'deep' : 'quick';

    if (input.auth) {
      guard.registerSecret(input.auth.password);
      guard.registerSecret(input.auth.headerValue);
      guard.registerSecret(input.auth.cookieValue);
      guard.registerSecret(input.auth.totpSecret);
    }

    this.ui.info(`Starting ${scanMode} scan of: ${input.targetUrl}`);

    // Input & SSRF validation BEFORE acquiring lock
    let validatedTarget;
    try {
      validatedTarget = guard.validateScanTarget(input.targetUrl, {
        allowPrivateTargets: allowPrivate
      });
      if (!this.deps.skipDnsCheck) {
        await guard.assertSafeTargetResolution(validatedTarget.normalizedUrl, {
          allowPrivateNetwork: validatedTarget.approval.allowPrivateNetwork
        });
      }
    } catch (err) {
      throw createError('TARGET_NOT_APPROVED', err.message);
    }

    const runId = guard.assertSafeRunId(input.runId || this._generateRunId());
    const scanDir = guard.assertPathWithin(this.logDir, runId);
    fs.mkdirSync(scanDir, { recursive: true });

    const lock = new guard.RunLock(this.lockPath);
    try {
      lock.acquire(runId);
    } catch (err) {
      throw createError('RUN_LOCKED', err.message);
    }

    this.ui.ok('Input validated');

    const auditLog = new guard.AuditLogChain(path.join(scanDir, 'audit-chain.jsonl'));
    const sigintHandler = () => this.killSwitch.trigger('Received SIGINT');
    const sigtermHandler = () => this.killSwitch.trigger('Received SIGTERM');
    process.once('SIGINT', sigintHandler);
    process.once('SIGTERM', sigtermHandler);

    try {
      auditLog.append('run_started', {
        runId,
        targetUrl: validatedTarget.normalizedUrl,
        scanMode,
        aiEngine: config.ai.cliBin
      });

      this.killSwitch.throwIfAborted();

      // ━━ [1/4] AUTHENTICATE ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      this.ui.startPhase(1, 'AUTHENTICATE');
      const authResult = await this._resolveAuthWithHealing(
        {
          ...input,
          targetUrl: validatedTarget.normalizedUrl,
          allowPrivateNetwork: validatedTarget.approval.allowPrivateNetwork
        },
        (evt, data) => auditLog.append(evt, data),
        scanDir,
        auditLog
      );

      if (!authResult.ok && (input.auth?.method || input.authConfig?.type || 'none') !== 'none' && !input.allowAuthFallbackToUnauth) {
        this.ui.failPhase(1, authResult.reason || 'Authentication failed');
        throw createError('AUTH_FAILED', authResult.reason || 'Authentication failed');
      }
      this.ui.completePhase(1);
      this.killSwitch.throwIfAborted();

      // ━━ [2/4] SCAN ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      this.ui.startPhase(2, 'SCAN');
      this.ui.info('Launching OWASP ZAP');
      this.ui.detail('[zap_spawn] Attempt 1/3');
      this.ui.info(
        `Mode: ${scanMode} (${
          scanMode === 'deep'
            ? 'spider, JavaScript spider, passive scan, strong active scan'
            : 'spider and active scan'
        })`
      );
      const loginLabel =
        authResult.zapLogin && scanMode === 'deep'
          ? 'ZAP will log in to the application itself'
          : authResult.method === 'none'
            ? 'unauthenticated scan'
            : 'login session is passed to ZAP with the Replacer add-on';
      this.ui.info(`Authentication: ${loginLabel}`);
      if (scanMode === 'deep') {
        const b = detectBrowser();
        const bName = b.id.includes('chrome')
          ? 'Chrome'
          : b.id.includes('edge')
            ? 'Edge'
            : b.id.includes('firefox')
              ? 'Firefox'
              : b.id;
        this.ui.info(`JavaScript spider browser: ${bName}`);
      }

      const zapRunner = this.deps.spawnZapScan || spawnZapScan;
      const scanStartMs = Date.now();
      const zapResult = await zapRunner({
        targetUrl: validatedTarget.normalizedUrl,
        authReplacerArgs: authResult.zapReplacerArgs || authResult.replacerArgs || [],
        zapLogin: authResult.zapLogin || null,
        scanScope: input.scope || {},
        outputDir: scanDir,
        scanId: runId,
        scanMode,
        killSwitch: this.killSwitch.inner,
        auditLog,
        onEvent: (evt, info = {}) => {
          if (evt === 'spawning') {
            this.ui.detail(`Spawning: ${info.command} -cmd -port ${info.port} ...`);
          } else if (evt === 'started') {
            const pidPart = info.pid ? `pid ${info.pid}, ` : '';
            this.ui.ok(`ZAP started (${pidPart}${scanMode} scan)`);
            this.ui.info('Scan running');
            this.ui.detail(`Polling for report: ${info.reportPath}`);
          } else if (evt === 'stage') {
            if (info.state === 'started') {
              this.ui.info(`${info.label} started`);
            } else if (info.state === 'finished') {
              const urlNote = info.urlsFound ? ` (${info.urlsFound} URLs found)` : '';
              this.ui.ok(`${info.label} finished in ${formatDuration(info.elapsedSec)}${urlNote}`);
            }
          } else if (evt === 'heartbeat') {
            this.ui.detail(`Running: ${info.label} (elapsed ${formatDuration(info.elapsedSec)})`);
          } else if (evt === 'spider_started') {
            this.ui.info('Spider started');
          } else if (evt === 'active_started') {
            this.ui.info('Active scan started');
          }
        },
        mockRunner: this.deps.mockZapRunner
      });

      this.ui.stopSpinner();
      const scanElapsedSec = Number(((Date.now() - scanStartMs) / 1000).toFixed(1));
      const coverage = zapResult.progress
        ? zapResult.progress.summarize({ reportPath: zapResult.reportPath })
        : { mode: scanMode, urlsReached: 0, elapsedSec: scanElapsedSec, stageDurationsSec: {}, stageUrls: {} };

      this.ui.ok(`Scan completed in ${formatDuration(scanElapsedSec)}`);
      this.ui.info('Scan coverage');

      const stages = coverage.stageDurationsSec || {};
      const stageUrls = coverage.stageUrls || {};
      const phaseNotes = coverage.phaseNotes || {};
      const covRows = [
        ['Spider', 'done', formatDuration(stages.spider ?? 0), String(stageUrls.spider || '-'), phaseNotes.spider || '']
      ];
      if (scanMode === 'deep') {
        covRows.push([
          'JavaScript spider',
          stages.spiderAjax !== undefined ? 'done' : 'skipped',
          formatDuration(stages.spiderAjax ?? 0),
          String(stageUrls.spiderAjax || '-'),
          phaseNotes.spiderAjax || ''
        ]);
        covRows.push(['Passive scan', 'done', formatDuration(stages.passiveScan ?? 0), '-', phaseNotes.passiveScan || '']);
      }
      covRows.push([
        'Active scan',
        'done',
        formatDuration(stages.activeScan ?? scanElapsedSec),
        String(coverage.urlsReached || '-'),
        phaseNotes.activeScan || ''
      ]);
      this.ui.table(['Phase', 'Result', 'Time', 'URLs found', 'Note'], covRows, ['left', 'left', 'right', 'right', 'left']);

      this.ui.detail(`Scan mode    ·  ${scanMode === 'deep' ? 'Deep' : 'Quick'}`);
      this.ui.detail(`Login        ·  ${loginLabel}`);
      this.ui.detail(`Active scan  ·  ${phaseNotes.activeScan || 'ran to completion'}`);
      this.ui.detail(`Scan time    ·  ${formatDuration(scanElapsedSec)}`);

      auditLog.append('zap_completed', {
        ok: zapResult.ok,
        urlsReached: coverage.urlsReached,
        shallowWarning: coverage.shallowWarning || null
      });
      this.ui.completePhase(2);
      this.killSwitch.throwIfAborted();

      // ━━ [3/4] VALIDATE ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      this.ui.startPhase(3, 'VALIDATE');
      const aiEnabled = input.aiEnabled !== undefined ? Boolean(input.aiEnabled) : config.ai.enabled;
      this.ui.info('Handing the ZAP report to the triage agent');
      this.ui.info(`Starting two-pass AI validation (${aiEnabled ? config.ai.cliBin : 'deterministic fallback'})`);
      this.ui.detail('Pass 1 validates every finding; Pass 2 retries any that stay undecided');
      this.ui.info(`Loading ZAP report: ${path.basename(zapResult.reportPath)}`);

      const analysisAgent =
        this.deps.analysisAgent ||
        new AnalysisAgent({
          aiEnabled,
          mockCli: this.deps.mockAiCli || null,
          usePythonTriage: this.deps.usePythonTriage !== undefined ? this.deps.usePythonTriage : true,
          onProgress: (ev) => {
            if (ev.event === 'parsed') {
              this.ui.ok(`Parsed ${ev.count} finding type(s) from the ZAP report`);
              this.ui.info(`${ev.count} finding type(s) queued for validation`);
              this.ui.info(`Pass 1  ${aiEnabled ? config.ai.cliBin : 'Rule-based'} validation (4 false-positive gates)`);
            } else if (ev.event === 'batch_start') {
              const preview = truncate(ev.names.join(', '), 62);
              this.ui.detail(`batch ${ev.batchIndex}/${ev.totalBatches} ${progressBar((ev.batchIndex - 1) / ev.totalBatches, 16, true)} ${preview}`);
            } else if (ev.event === 'batch_done') {
              this.ui.detail(
                `batch ${ev.batchIndex}/${ev.totalBatches} ${progressBar(ev.batchIndex / ev.totalBatches, 16, true)} done: ${ev.confirmed} confirmed, ${ev.falsePositive} false positive, ${ev.undecided} undecided`
              );
            }
          }
        });

      const analysisResult = await analysisAgent.run({
        reportPath: zapResult.reportPath,
        targetUrl: validatedTarget.normalizedUrl,
        scanDir
      });

      const confirmedCount = analysisResult.findings.filter((f) => f.status === 'Confirmed').length;
      const fpCount = analysisResult.findings.filter((f) => f.status === 'False Positive').length;
      const needsCount = analysisResult.findings.filter((f) => f.status === 'Needs Validation').length;

      this.ui.ok(`Triage finished: ${analysisResult.findings.length} finding type(s), ${confirmedCount} confirmed, ${fpCount} false positive`);
      this.ui.ok(`Scan dir → ${path.relative(process.cwd(), scanDir) || scanDir}`);
      auditLog.append('analysis_completed', { findingCount: analysisResult.findings.length });
      this.ui.completePhase(3);

      // ━━ [4/4] REPORT ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      this.ui.startPhase(4, 'REPORT');
      const completedAt = new Date().toISOString();
      const durationSec = Number(((Date.now() - startMs) / 1000).toFixed(2));
      const scanMetadata = guard.redactObject({
        runId,
        targetUrl: validatedTarget.normalizedUrl,
        scanMode,
        aiEngine: aiEnabled ? config.ai.cliBin : 'disabled',
        authMethod: authResult.method,
        startedAt,
        completedAt,
        durationSec,
        coverage: {
          ...coverage,
          mode: scanMode,
          authentication: authResult.method === 'none' ? 'none' : loginLabel,
          urlsFound: {
            spider: stageUrls.spider ?? coverage.urlsReached ?? null,
            javascriptSpider: scanMode === 'deep' ? (stageUrls.spiderAjax ?? null) : null
          },
          activeScanRan: true,
          findings: {
            attackPayloads: analysisResult.findings.reduce(
              (acc, f) => acc + (f.instances || []).filter((i) => i && i.attack).length,
              0
            )
          },
          durationSeconds: Math.round(scanElapsedSec)
        }
      });

      fs.writeFileSync(path.join(scanDir, 'metadata.json'), JSON.stringify(scanMetadata, null, 2), 'utf8');

      const reportPrefix = `security_report_${reportTimestamp()}`;
      const reportRes = await this._generateReports(
        scanDir,
        { scanMetadata, findings: analysisResult.findings },
        reportPrefix
      );

      auditLog.append('reports_generated', {
        generator: reportRes.generator,
        htmlPath: path.basename(reportRes.htmlPath)
      });

      this.ui.ok(`Scan and triage complete in ${formatDuration(durationSec)}`);

      const total = Math.max(1, analysisResult.findings.length);
      const pctStr = (n) => `${((n / total) * 100).toFixed(1)} %`;
      this.ui.table(
        ['Verdict', 'Count', 'Share', 'Distribution'],
        [
          [c('brightRed', '● CONFIRMED'), String(confirmedCount), pctStr(confirmedCount), progressBar(confirmedCount / total, 20, true)],
          [c('gray', '● FALSE POSITIVE'), String(fpCount), pctStr(fpCount), progressBar(fpCount / total, 20, true)],
          [c('amber', '● NEEDS REVIEW'), String(needsCount), pctStr(needsCount), progressBar(needsCount / total, 20, true)],
          [c('bold', 'TOTAL'), String(analysisResult.findings.length), '100.0 %', '']
        ],
        ['left', 'right', 'right', 'left']
      );

      if (analysisResult.findings.length > 0) {
        const vulnRows = analysisResult.findings.map((f, idx) => {
          const vid = `VULN-${String(idx + 1).padStart(3, '0')}`;
          const verdictLabel =
            f.status === 'Confirmed'
              ? c('brightRed', '● CONFIRMED')
              : f.status === 'False Positive'
                ? c('gray', '● FALSE POSITIVE')
                : c('amber', '● NEEDS REVIEW');
          const conf = `${Math.round((Number(f.ai_confidence) || 0.5) * 100)} %`;
          return [vid, truncate(f.name, 56), f.risk || 'Informational', verdictLabel, conf];
        });
        this.ui.table(['ID', 'Finding', 'Severity', 'Verdict', 'Conf.'], vulnRows, ['left', 'left', 'left', 'left', 'right']);
      }

      this.ui.detail(`HTML report  ·  ${reportRes.htmlPath}`);
      if (reportRes.mdPath) this.ui.detail(`Markdown     ·  ${reportRes.mdPath}`);
      this.ui.detail(`JSON data    ·  ${reportRes.jsonPath}`);

      const medHighCount = analysisResult.findings.filter(
        (f) => f.status !== 'False Positive' && ['High', 'Medium'].includes(f.risk)
      ).length;
      if (medHighCount > 0) {
        this.ui.info(`Found ${medHighCount} High/Medium-severity issue(s). Review the HTML report for remediation guidance.`);
      }

      return {
        ok: true,
        runId,
        scanDir,
        targetUrl: validatedTarget.normalizedUrl,
        scanMode,
        authMethod: authResult.method,
        coverage,
        findingCount: analysisResult.findings.length,
        findings: analysisResult.findings,
        reports: reportRes
      };
    } catch (err) {
      this.ui.stopSpinner();
      const recovery = getRecoveryActions(err);
      logError(err, { runId, recoveryAction: recovery.action });
      auditLog.append('run_failed', {
        code: err.code || 'UNKNOWN_ERROR',
        message: guard.maskSecrets(err.message),
        recoveryAction: recovery.action
      });
      throw err;
    } finally {
      this.ui.stopSpinner();
      process.removeListener('SIGINT', sigintHandler);
      process.removeListener('SIGTERM', sigtermHandler);
      lock.release();
    }
  }
}

class KillSwitchProxy {
  constructor() {
    this.inner = new guard.KillSwitch();
  }
  trigger(reason) {
    this.inner.trigger(reason);
  }
  throwIfAborted() {
    this.inner.throwIfAborted();
  }
}

module.exports = {
  OrchestratorAgent
};
