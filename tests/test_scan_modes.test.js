'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildCommand, buildQuickArgs, buildDeepArgs, pickZapPort } = require('../utils/zap-launch');
const { buildDeepPlan } = require('../utils/zap-plan');
const { ZapProgress } = require('../utils/zap-coverage');
const { parseZapXml } = require('../utils/xml-parser');
const { generateHtmlReport } = require('../templates/report-template');
const { rebuildReportForRun } = require('../generate-report');

test('zap-launch builds argument arrays (never single shell strings) and picks free port', async () => {
  const quick = buildQuickArgs({ targetUrl: 'http://localhost:3000', reportPath: '/tmp/r.xml', port: 8080 });
  assert.ok(Array.isArray(quick));
  assert.ok(quick.includes('-quickurl'));

  const deep = buildDeepArgs({ planPath: '/tmp/plan.yaml', port: 8090 });
  assert.ok(deep.includes('-autorun'));

  const jarCmd = buildCommand('/opt/zap/zap.jar', deep);
  assert.equal(jarCmd.command, 'java');
  assert.ok(jarCmd.args.includes('-jar'));

  // Regression: zap.bat alongside zap-2.17.0.jar bypasses cmd.exe batch wrapper cleanly
  const tmpZapDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-bin-'));
  try {
    const batPath = path.join(tmpZapDir, 'zap.bat');
    const jarPath = path.join(tmpZapDir, 'zap-2.17.0.jar');
    fs.writeFileSync(batPath, 'java -jar zap-2.17.0.jar %*\n', 'utf8');
    fs.writeFileSync(jarPath, '', 'utf8');
    const batCmd = buildCommand(batPath, ['-config', 'replacer.full_list(0).replacement=a=1&b=2%3']);
    assert.equal(batCmd.command, 'java');
    assert.equal(batCmd.cwd, tmpZapDir);
    assert.ok(batCmd.args.includes(jarPath));
  } finally {
    fs.rmSync(tmpZapDir, { recursive: true, force: true });
  }

  const port = await pickZapPort(8080, 8090, 8199);
  assert.ok(port >= 8080);
});

test('zap-plan uses env var placeholders and never embeds raw secrets', () => {
  process.env.ZAP_AGENT_USER = 'test-user-01';
  process.env.ZAP_AGENT_PASS = 'SuperSecretPassValue!';
  try {
    const yaml = buildDeepPlan({
      targetUrl: 'http://localhost:3000',
      reportDir: '/tmp/out',
      zapLogin: { enabled: true, method: 'form', loginPageUrl: 'http://localhost:3000/login' }
    });
    assert.ok(yaml.includes('${ZAP_AGENT_USER}'));
    assert.ok(yaml.includes('${ZAP_AGENT_PASS}'));
    assert.ok(!yaml.includes('SuperSecretPassValue!'));
    assert.ok(yaml.includes('maxDuration: 5'));
    assert.ok(yaml.includes('maxDuration: 8'));
    assert.ok(yaml.includes('maxDuration: 3'));
    assert.ok(yaml.includes('maxScanDurationInMins: 20'));
  } finally {
    delete process.env.ZAP_AGENT_USER;
    delete process.env.ZAP_AGENT_PASS;
  }
});

test('ZapProgress tolerates arbitrary lines, emits stage events, and flags shallow coverage', () => {
  const events = [];
  const prog = new ZapProgress('deep', (ev) => events.push(ev));
  prog.feed('random unrecognized zap output ###');
  prog.feed('Job spider started');
  prog.feed('Job spider finished, found 1 URLs');
  prog.feed('Job spiderAjax started');
  prog.feed('Job spiderAjax finished');
  prog.feed('Job passiveScan-wait started');
  prog.feed('Job passiveScan-wait finished');
  prog.feed('Job activeScan started');
  prog.feed('Job activeScan finished');
  const summary = prog.summarize();
  assert.equal(summary.urlsReached, 1);
  assert.ok(summary.shallowWarning.includes('Shallow scan coverage'));
  assert.ok(events.some((e) => e.stage === 'spider' && e.state === 'started'));
  assert.ok(events.some((e) => e.stage === 'spiderAjax' && e.state === 'finished'));
  assert.ok(events.some((e) => e.stage === 'passiveScan' && e.state === 'finished'));
  assert.ok(events.some((e) => e.stage === 'activeScan' && e.state === 'finished'));
});

test('xml-parser parses findings, caps instances, and rejects XXE DOCTYPE', () => {
  assert.throws(
    () => parseZapXml('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><OWASPZAPReport/>'),
    /DOCTYPE/i
  );

  const xml = `<OWASPZAPReport><site name="http://localhost:3000"><alerts><alertitem>
    <pluginid>40012</pluginid><alert>XSS</alert><riskcode>3</riskcode>
    <instances>
      <instance><uri>http://localhost:3000/1</uri><method>GET</method><evidence>e1</evidence></instance>
      <instance><uri>http://localhost:3000/2</uri><method>GET</method><evidence>e2</evidence></instance>
      <instance><uri>http://localhost:3000/3</uri><method>GET</method><evidence>e3</evidence></instance>
    </instances>
  </alertitem></alerts></site></OWASPZAPReport>`;

  const findings = parseZapXml(xml, 2);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].instances.length, 2);
  assert.equal(findings[0].instanceCount, 3);
});

test('report-template escapes XSS and generate-report rebuilds existing run folder', async () => {
  const html = generateHtmlReport({
    scanMetadata: { targetUrl: 'http://localhost:3000', scanMode: 'quick' },
    findings: [
      {
        name: '<script>alert(1)</script>',
        risk: 'High',
        status: 'Confirmed',
        reason: '<img src=x onerror=alert(2)>',
        remediation: 'Escape output'
      }
    ]
  });
  assert.ok(html.includes('Content-Security-Policy'));
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-rebuild-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'metadata.json'),
      JSON.stringify({ runId: 'r1', targetUrl: 'http://localhost:3000', scanMode: 'quick', durationSec: 12.5 })
    );
    fs.writeFileSync(
      path.join(tmpDir, 'zap-report.xml'),
      '<OWASPZAPReport><site name="http://localhost:3000"><alerts><alertitem><pluginid>10202</pluginid><alert>CSRF</alert><riskcode>2</riskcode></alertitem></alerts></site></OWASPZAPReport>'
    );

    const rebuilt = await rebuildReportForRun(tmpDir, { usePython: false });
    assert.equal(rebuilt.ok, true);
    assert.ok(fs.existsSync(path.join(tmpDir, 'report.html')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'report.json')));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Timeout rules: 60s per-request limit, phase limit notes, ceiling check, and 12-line ZAP tail', async () => {
  const { pollForCompletion } = require('../utils/zap-executor');
  const { intEnv } = require('../config');

  // 1. Quick & deep args include 60s request timeout
  const quick = buildQuickArgs({ targetUrl: 'http://localhost:3000', reportPath: '/tmp/r.xml', port: 8080 });
  assert.ok(quick.includes('connection.timeoutInSecs=60'));

  // 2. Settings above ceiling are refused
  process.env._TEST_CEILING = '999';
  try {
    assert.throws(() => intEnv('_TEST_CEILING', 20, { min: 1, max: 120 }), /Out-of-range/i);
  } finally {
    delete process.env._TEST_CEILING;
  }

  // 3. Phase limit detection creates report note
  const prog = new ZapProgress('deep', null, {
    spider: 5,
    spiderAjax: 8,
    passiveScan: 3,
    activeScan: 20
  });
  for (let i = 1; i <= 15; i++) prog.feed(`ZAP log line ${i}`);
  prog.feed('Job activeScan started');
  prog.feed('Job activeScan finished: stopped due to maxScanDuration time limit');
  const cov = prog.summarize();
  assert.equal(cov.phaseNotes.activeScan, 'Active scan stopped at its 20 minute limit');
  assert.ok(cov.limitNotes.includes('Active scan stopped at its 20 minute limit'));
  assert.equal(prog.getLastLines(12).length, 12);

  // 4. pollForCompletion detects stabilized valid report & includes last 12 lines on failure
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-poll-'));
  try {
    const rep = path.join(tmpDir, 'zap-report.xml');
    fs.writeFileSync(rep, '<OWASPZAPReport></OWASPZAPReport>', 'utf8');
    const okRes = await pollForCompletion({
      reportPath: rep,
      childDonePromise: new Promise(() => {}),
      progress: prog,
      pollIntervalMs: 20,
      heartbeatIntervalMs: 5000
    });
    assert.equal(okRes.ready, true);

    const missingRep = path.join(tmpDir, 'missing.xml');
    await assert.rejects(
      () =>
        pollForCompletion({
          reportPath: missingRep,
          childDonePromise: Promise.resolve({ code: 1 }),
          progress: prog,
          pollIntervalMs: 10
        }),
      /Last ZAP output:[\s\S]*ZAP log line 15/
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
