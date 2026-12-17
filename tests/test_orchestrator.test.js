'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { OrchestratorAgent } = require('../agents/orchestrator');
const { verifyLogChain } = require('../utils/guard/log-chain');
const { main: cliMain } = require('../main');
const { buildAiArgs, isAgyBin } = require('../utils/claude-cli');
const { renderBanner, progressBar, renderFlowStepper } = require('../utils/terminal-ui');

const SAMPLE_ZAP_XML = `<?xml version="1.0"?>
<OWASPZAPReport version="2.15.0">
  <site name="http://localhost:3000">
    <alerts>
      <alertitem>
        <pluginid>40018</pluginid>
        <alert>SQL Injection</alert>
        <riskcode>3</riskcode>
        <riskdesc>High (Medium)</riskdesc>
        <confidence>Medium</confidence>
        <desc>SQL injection may be possible.</desc>
        <solution>Use prepared statements.</solution>
        <instances>
          <instance>
            <uri>http://localhost:3000/api/items?id=1</uri>
            <method>GET</method>
            <param>id</param>
            <attack>1' OR '1'='1</attack>
            <evidence>SQLite error near syntax</evidence>
          </instance>
        </instances>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>`;

test('OrchestratorAgent completes 5-phase pipeline with fake ZAP and fake AI', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-orch-'));
  try {
    const orch = new OrchestratorAgent({
      logDir: tmpDir,
      quiet: true,
      deps: {
        skipDnsCheck: true,
        usePythonTriage: false,
        mockZapRunner: async ({ outputDir, progress }) => {
          const reportPath = path.join(outputDir, 'zap-report.xml');
          fs.writeFileSync(reportPath, SAMPLE_ZAP_XML, 'utf8');
          progress.feed('Job spider started');
          progress.feed('Found 12 urls');
          return { ok: true, mode: 'quick', reportPath, progress };
        },
        mockAiCli: async () =>
          JSON.stringify([
            {
              index: 0,
              status: 'Confirmed',
              confidence: 0.92,
              reason: 'SQLite syntax error directly reflects injected quote.',
              remediation: 'Use parameterized SQL queries.'
            }
          ])
      }
    });

    const result = await orch.run({
      targetUrl: 'http://localhost:3000',
      scanMode: 'quick',
      runId: 'test_run_001'
    });

    assert.equal(result.ok, true);
    assert.equal(result.runId, 'test_run_001');
    assert.equal(result.findingCount, 1);
    assert.equal(result.findings[0].status, 'Confirmed');
    assert.ok(fs.existsSync(result.reports.htmlPath));
    assert.ok(fs.existsSync(path.join(result.scanDir, 'metadata.json')));

    const chainStatus = verifyLogChain(path.join(result.scanDir, 'audit-chain.jsonl'));
    assert.equal(chainStatus.valid, true);
    assert.ok(chainStatus.count >= 4);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('OrchestratorAgent self-heals authentication across methods', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-heal-'));
  const attempted = [];
  try {
    const orch = new OrchestratorAgent({
      logDir: tmpDir,
      quiet: true,
      deps: {
        skipDnsCheck: true,
        usePythonTriage: false,
        authHandlerFactory: (cfg) => ({
          resolve: async () => {
            attempted.push(cfg.method);
            if (cfg.method === 'form') {
              return { ok: false, method: 'form', reason: 'SPA rendered form' };
            }
            return { ok: true, method: cfg.method, reason: 'Healed via browser', replacerArgs: [] };
          }
        }),
        mockZapRunner: async ({ outputDir, progress }) => {
          const reportPath = path.join(outputDir, 'zap-report.xml');
          fs.writeFileSync(reportPath, SAMPLE_ZAP_XML, 'utf8');
          return { ok: true, mode: 'quick', reportPath, progress };
        }
      }
    });

    const res = await orch.run({
      targetUrl: 'http://localhost:3000',
      auth: { method: 'form', username: 'alice', password: 'secret-value-123' },
      aiEnabled: false,
      runId: 'heal_run_001'
    });

    assert.deepEqual(attempted, ['form', 'browser']);
    assert.equal(res.authMethod, 'browser');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('main.js refuses SSRF metadata target with exit code 2', async () => {
  const code = await cliMain(['--target', 'http://169.254.169.254/latest/meta-data/'], { quiet: true });
  assert.equal(code, 2);
});

test('Antigravity CLI (agy) & Copilot CLI args builders + hacker terminal UI helpers work cleanly', () => {
  const { isCopilotBin } = require('../utils/claude-cli');
  assert.equal(isAgyBin('agy'), true);
  assert.equal(isAgyBin('C:\\Users\\demo\\AppData\\Local\\agy\\bin\\agy.exe'), true);
  const { args, stdinData } = buildAiArgs('agy', 'Analyze finding', 60000);
  assert.equal(stdinData, null);
  assert.ok(args.includes('--disable-slash-commands'));
  assert.ok(args.includes('--sandbox'));
  assert.ok(args.includes('-p=Analyze finding'));

  assert.equal(isCopilotBin('copilot'), true);
  assert.equal(isCopilotBin('C:\\npm\\copilot.cmd'), true);
  const copilotCmd = buildAiArgs('copilot', 'Analyze finding', 60000);
  assert.deepEqual(copilotCmd.args, ['-p', 'Analyze finding', '--silent']);
  assert.equal(copilotCmd.stdinData, null);

  const banner = renderBanner({ aiEngine: 'agy' });
  assert.ok(banner.includes('ANTIGRAVITY'));
  assert.ok(progressBar(50).includes('█') && progressBar(50).includes('░'));
  assert.ok(renderFlowStepper(2, new Set([1])).includes('2.SCAN'));
});

test('OrchestratorAgent intelligent auto auth resolves form action, cookie replacer, and redacts auth.log', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-intauth-'));
  try {
    const { detectAuthMechanism } = require('../utils/auth-detector-advanced');
    const { FormAuthExecutor } = require('../utils/form-auth');

    const fakeClient = {
      get: async () => ({
        status: 200,
        headers: { 'set-cookie': ['PRE=1; Path=/'] },
        body: '<form action="doLogin" method="POST"><input type="text" name="uid"><input type="password" name="passw"></form>'
      }),
      requestOnce: async (url) => {
        if (url.endsWith('/doLogin')) {
          return { status: 302, headers: { location: '/bank/main.jsp', 'set-cookie': ['JSESSIONID=abc999; Path=/'] }, body: '' };
        }
        return { status: 200, headers: {}, body: '<h1>Account Summary</h1>' };
      }
    };

    let capturedZapArgs = [];
    let capturedZapLogin = null;

    const orch = new OrchestratorAgent({
      logDir: tmpDir,
      quiet: true,
      deps: {
        skipDnsCheck: true,
        usePythonTriage: false,
        detectAuthMechanism: (url, opts) => detectAuthMechanism(url, { ...opts, client: fakeClient }),
        formAuthExecutor: new FormAuthExecutor({ client: fakeClient, allowPrivateNetwork: true }),
        mockZapRunner: async ({ outputDir, authReplacerArgs, zapLogin, progress }) => {
          capturedZapArgs = authReplacerArgs;
          capturedZapLogin = zapLogin;
          const reportPath = path.join(outputDir, 'zap-report.xml');
          fs.writeFileSync(reportPath, SAMPLE_ZAP_XML, 'utf8');
          return { ok: true, mode: 'quick', reportPath, progress };
        }
      }
    });

    const res = await orch.run({
      targetUrl: 'http://localhost:3000',
      authConfig: {
        type: 'auto',
        loginUrl: 'http://localhost:3000/login.jsp',
        username: 'admin',
        password: 'SuperSecretAdminPassword'
      },
      aiEnabled: false,
      runId: 'int_auth_001'
    });

    assert.equal(res.ok, true);
    assert.equal(res.authMethod, 'cookie');
    assert.ok(capturedZapArgs.some((a) => String(a).includes('JSESSIONID=abc999')));
    assert.equal(capturedZapLogin.loginUrl, 'http://localhost:3000/doLogin');
    assert.equal(capturedZapLogin.userField, 'uid');
    assert.equal(capturedZapLogin.passField, 'passw');

    const authLogText = fs.readFileSync(path.join(res.scanDir, 'auth.log'), 'utf8');
    assert.ok(authLogText.includes('auth_detection_result'));
    assert.ok(authLogText.includes('auth_execution_success'));
    assert.ok(!authLogText.includes('SuperSecretAdminPassword'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
