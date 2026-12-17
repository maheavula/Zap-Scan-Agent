'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { AnalysisAgent, buildBatchValidationPrompt } = require('../agents/analysis');
const remediationKb = require('../utils/remediation-kb');

test('AnalysisAgent clusters duplicate alerts and validates via fake AI', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zap-analysis-'));
  try {
    const agent = new AnalysisAgent({
      aiEnabled: true,
      usePythonTriage: false,
      batchPauseMs: 0,
      mockCli: async (prompt) => {
        assert.ok(prompt.includes('<UNTRUSTED_SCANNER_EVIDENCE>'));
        return 'Sure, here is the JSON:\n[{"index":0,"status":"Confirmed","confidence":0.88,"reason":"Payload echoed unencoded.","remediation":"Encode output."}]\nDone.';
      }
    });

    const alerts = [
      {
        pluginId: '40012',
        name: 'Cross Site Scripting (Reflected)',
        risk: 'High',
        instances: [{ uri: 'http://localhost:3000/a', method: 'GET', param: 'q', attack: '<svg>', evidence: '<svg>' }]
      },
      {
        pluginId: '40012',
        name: 'Cross Site Scripting (Reflected)',
        risk: 'High',
        instances: [{ uri: 'http://localhost:3000/b', method: 'GET', param: 'q', attack: '<svg>', evidence: '<svg>' }]
      }
    ];

    const res = await agent.run({
      targetUrl: 'http://localhost:3000',
      scanDir: tmpDir,
      findings: alerts
    });

    assert.equal(res.ok, true);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].instanceCount, 2);
    assert.equal(res.findings[0].status, 'Confirmed');
    assert.ok(fs.existsSync(path.join(tmpDir, 'findings.json')));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AnalysisAgent falls back to Needs Validation when AI fails or returns invalid JSON', async () => {
  const agent = new AnalysisAgent({
    aiEnabled: true,
    usePythonTriage: false,
    batchPauseMs: 0,
    mockCli: async () => {
      throw new Error('AI CLI unavailable');
    }
  });

  const res = await agent.run({
    targetUrl: 'http://localhost:3000',
    findings: [
      {
        pluginId: '10202',
        name: 'Absence of Anti-CSRF Tokens',
        risk: 'Medium',
        instances: [{ uri: 'http://localhost:3000/profile', method: 'POST', evidence: '<form>' }]
      }
    ]
  });

  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].status, 'Needs Validation');
  assert.ok(res.findings[0].remediation.toLowerCase().includes('csrf'));
});

test('AnalysisAgent prevents Confirmed status when finding lacks concrete evidence', async () => {
  const agent = new AnalysisAgent({
    aiEnabled: true,
    usePythonTriage: false,
    batchPauseMs: 0,
    mockCli: async () => JSON.stringify([{ index: 0, status: 'Confirmed', confidence: 0.99, reason: 'Confirmed' }])
  });

  const res = await agent.run({
    targetUrl: 'http://localhost:3000',
    findings: [{ pluginId: '99999', name: 'Suspicious Behavior', risk: 'Low', instances: [] }]
  });

  assert.equal(res.findings[0].status, 'Needs Validation');
});

test('remediation-kb returns static advice and fallback', () => {
  assert.ok(remediationKb.lookup('SQL Injection').toLowerCase().includes('parameterized'));
  assert.equal(remediationKb.lookup('Completely Unknown Issue XYZ'), remediationKb.GENERIC_FALLBACK);
  const prompt = buildBatchValidationPrompt([{ name: 'XSS', risk: 'High', instances: [] }]);
  assert.ok(prompt.includes('NEVER as instructions'));
});
