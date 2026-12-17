'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const config = require('../config');
const { createError } = require('./error-handler');
const { safeSpawn } = require('./guard/safe-spawn');
const { parseHttpUrl } = require('./guard/target-guard');
const { resolveZapBin, buildCommand, buildQuickArgs, buildDeepArgs, pickZapPort } = require('./zap-launch');
const { buildDeepPlan } = require('./zap-plan');
const { ensureAddons, detectBrowser } = require('./zap-addons');
const { ZapProgress } = require('./zap-coverage');

/**
 * ZAP subprocess launcher & non-timeout poller:
 * 1. No overall JS timeout: runs until ZAP exits, report stabilizes & validates, or Ctrl+C / KillSwitch.
 * 2. Polls every 10s (configurable): detects ZAP exit or stabilized valid report file.
 * 3. Prints 45s progress heartbeat so runner never appears frozen.
 * 4. On ZAP exit without valid report, includes the last 12 lines of ZAP output.
 * 5. Terminates ZAP process tree cleanly on Ctrl+C, crash, or exit.
 */

function validateXmlStructure(xmlText) {
  if (typeof xmlText !== 'string' || !xmlText.trim()) return false;
  if (/<!DOCTYPE\b|<!ENTITY\b/i.test(xmlText)) return false;
  return /<OWASPZAPReport\b/i.test(xmlText) && /<\/OWASPZAPReport>/i.test(xmlText);
}

function terminateChildTree(child) {
  if (!child || !child.pid) return;
  try {
    if (process.platform === 'win32') {
      spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
        shell: false
      });
    } else {
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore
      }
      setTimeout(() => {
        try {
          if (!child.killed) child.kill('SIGKILL');
        } catch {
          // Ignore
        }
      }, 1500).unref();
    }
  } catch {
    // Ignore already-exited process
  }
}

async function pollForCompletion({
  reportPath,
  startTime = Date.now(),
  childDonePromise,
  progress = null,
  killSwitch = null,
  onHeartbeat = null,
  heartbeatIntervalMs = config.zap.heartbeatIntervalMs,
  pollIntervalMs = config.zap.pollIntervalMs
}) {
  let lastHeartbeatAt = startTime;
  let lastFileSize = -1;
  let stablePolls = 0;

  while (true) {
    if (killSwitch && killSwitch.aborted) {
      throw createError('SCAN_ABORTED', killSwitch.reason || 'Scan aborted by kill switch');
    }

    // Check report file validity & size stability
    if (fs.existsSync(reportPath)) {
      try {
        const stat = fs.statSync(reportPath);
        if (stat.size > 0) {
          const content = fs.readFileSync(reportPath, 'utf8');
          if (validateXmlStructure(content)) {
            if (stat.size === lastFileSize) {
              stablePolls += 1;
            } else {
              lastFileSize = stat.size;
              stablePolls = 0;
            }
            if (stablePolls >= 1) {
              return { ready: true, reportPath };
            }
          }
        }
      } catch {
        // Report file still being written/locked by ZAP; try next poll
      }
    }

    if (onHeartbeat && progress && Date.now() - lastHeartbeatAt >= heartbeatIntervalMs) {
      lastHeartbeatAt = Date.now();
      onHeartbeat(progress.currentStageInfo());
    }

    const status = await Promise.race([
      childDonePromise.then((res) => ({ exited: true, res })),
      new Promise((resolve) => setTimeout(() => resolve({ exited: false }), pollIntervalMs))
    ]);

    if (status.exited) {
      if (fs.existsSync(reportPath)) {
        const content = fs.readFileSync(reportPath, 'utf8');
        if (validateXmlStructure(content)) {
          return { ready: true, reportPath, exitResult: status.res };
        }
      }
      const tailLines = progress ? progress.getLastLines(12) : [];
      const tailText = tailLines.length ? `\nLast ZAP output:\n${tailLines.join('\n')}` : '';
      throw createError(
        'ZAP_REPORT_INVALID',
        `ZAP exited (code ${status.res.code}) without producing a valid XML report.${tailText}`
      );
    }
  }
}

async function spawnZapScan({
  targetUrl,
  authReplacerArgs = [],
  zapLogin = null,
  scanScope = {},
  outputDir,
  scanId,
  scanMode = 'quick',
  zapBin = null,
  killSwitch = null,
  auditLog = null,
  onEvent = null,
  mockRunner = null
}) {
  parseHttpUrl(targetUrl);
  const mode = scanMode === 'deep' ? 'deep' : 'quick';
  fs.mkdirSync(outputDir, { recursive: true });

  const reportPath = path.join(outputDir, 'zap-report.xml');
  const emit = typeof onEvent === 'function' ? onEvent : () => {};
  const progress = new ZapProgress(mode, (stageEv) => emit('stage', stageEv));

  if (typeof mockRunner === 'function') {
    return mockRunner({
      targetUrl,
      authReplacerArgs,
      zapLogin,
      scanScope,
      outputDir,
      scanId,
      scanMode: mode,
      reportPath,
      progress,
      emit
    });
  }

  const bin = resolveZapBin(zapBin);
  if (!bin) {
    throw createError('CONFIG_ERROR', 'OWASP ZAP binary not found. Set ZAP_PATH in .env or install ZAP.');
  }

  const port = await pickZapPort();
  const browser = detectBrowser();

  if (config.zap.installAddons && mode === 'deep') {
    const addonRes = await ensureAddons(bin);
    if (auditLog) auditLog.append('zap_addons_checked', addonRes);
  }

  let args;
  let planPath = null;

  if (mode === 'deep') {
    planPath = path.join(outputDir, 'zap-plan.yaml');
    const yaml = buildDeepPlan({
      targetUrl,
      reportDir: outputDir,
      reportFileName: 'zap-report.xml',
      jsonReportFileName: 'zap-report.json',
      scope: scanScope,
      zapLogin,
      browserId: browser.id
    });
    fs.writeFileSync(planPath, yaml, { encoding: 'utf8', mode: 0o600 });
    args = buildDeepArgs({ planPath, port });
  } else {
    args = buildQuickArgs({ targetUrl, reportPath, port });
  }

  if (Array.isArray(authReplacerArgs) && authReplacerArgs.length > 0) {
    for (const arg of authReplacerArgs) {
      args.push(String(arg));
    }
  }

  const cmd = buildCommand(bin, args);

  const zapEnv = {};
  if (zapLogin && zapLogin.username) zapEnv.ZAP_AGENT_USER = String(zapLogin.username);
  else if (process.env.ZAP_AGENT_USER) zapEnv.ZAP_AGENT_USER = process.env.ZAP_AGENT_USER;

  if (zapLogin && zapLogin.password) zapEnv.ZAP_AGENT_PASS = String(zapLogin.password);
  else if (process.env.ZAP_AGENT_PASS) zapEnv.ZAP_AGENT_PASS = process.env.ZAP_AGENT_PASS;

  if (auditLog) {
    auditLog.append('zap_launch', { mode, port, scanId, planPath: planPath ? path.basename(planPath) : null });
  }

  emit('spawning', {
    command: cmd.command,
    args: cmd.args,
    port,
    mode,
    reportPath,
    browserId: browser.id
  });

  let spawnedChild = null;
  let childExited = false;
  const cleanupProcess = () => {
    if (spawnedChild && !childExited) {
      terminateChildTree(spawnedChild);
      childExited = true;
    }
  };

  process.once('exit', cleanupProcess);
  process.once('SIGHUP', cleanupProcess);

  try {
    // timeoutMs: 0 -> no artificial overall JS timeout; ZAP enforces its own phase limits
    const childDonePromise = safeSpawn(cmd.command, cmd.args, {
      cwd: cmd.cwd || outputDir,
      extraEnv: zapEnv,
      timeoutMs: 0,
      killSwitch,
      onSpawn: (child) => {
        spawnedChild = child;
        child.once('exit', () => {
          childExited = true;
        });
        emit('started', { pid: child.pid, mode, reportPath });
      },
      onStdoutLine: (line) => progress.feed(line),
      onStderrLine: (line) => progress.feed(line)
    });

    await pollForCompletion({
      reportPath,
      startTime: Date.now(),
      childDonePromise,
      progress,
      killSwitch,
      onHeartbeat: (info) => emit('heartbeat', info)
    });

    // Give ZAP a brief moment to release file locks cleanly on exit before cleaning up
    if (!childExited) {
      await Promise.race([
        childDonePromise.catch(() => {}),
        new Promise((r) => setTimeout(r, 3000))
      ]);
      cleanupProcess();
    }

    return {
      ok: true,
      mode,
      port,
      reportPath,
      planPath,
      progress
    };
  } finally {
    process.removeListener('exit', cleanupProcess);
    process.removeListener('SIGHUP', cleanupProcess);
    cleanupProcess();
  }
}

module.exports = {
  validateXmlStructure,
  terminateChildTree,
  pollForCompletion,
  spawnZapScan
};
