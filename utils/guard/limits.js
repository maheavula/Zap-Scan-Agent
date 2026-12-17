'use strict';

const fs = require('fs');
const path = require('path');

/**
 * Resource limits, stage caps, atomic run lock, and kill switch.
 */

const STAGE_LIMITS_MINUTES = Object.freeze({
  spider: 5,
  ajaxSpider: 8,
  passiveWait: 3,
  activeScan: 20
});

const RESOURCE_CAPS = Object.freeze({
  maxRedirects: 5,
  maxResponseBytes: 2 * 1024 * 1024,
  maxHtmlToAiBytes: 16384,
  maxAiOutputBytes: 524288,
  maxInstancesPerFinding: 10,
  maxFindings: 500,
  maxBatchSize: 4
});

const RUN_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;

/**
 * Validate run-id strictly to prevent path traversal into logs/scans/.
 */
function assertSafeRunId(runId) {
  if (typeof runId !== 'string' || !RUN_ID_RE.test(runId)) {
    throw new Error(`Invalid run-id "${runId}". Must match ${RUN_ID_RE}`);
  }
  return runId;
}

/**
 * Resolve a child path safely within baseDir (prevents directory traversal).
 */
function assertPathWithin(baseDir, targetPath) {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(baseDir, targetPath);
  if (
    resolvedTarget !== resolvedBase &&
    !resolvedTarget.startsWith(resolvedBase + path.sep)
  ) {
    throw new Error(`Path traversal blocked: "${targetPath}" escapes "${resolvedBase}"`);
  }
  return resolvedTarget;
}

/**
 * Atomic file-based run lock to avoid concurrent ZAP / port collisions.
 */
class RunLock {
  constructor(lockPath, staleMs = 2 * 60 * 60 * 1000) {
    this.lockPath = path.resolve(lockPath);
    this.staleMs = staleMs;
    this.acquired = false;
  }

  acquire(runId) {
    fs.mkdirSync(path.dirname(this.lockPath), { recursive: true });
    const payload = JSON.stringify({
      pid: process.pid,
      runId: runId || 'unknown',
      acquiredAt: new Date().toISOString()
    });

    try {
      fs.writeFileSync(this.lockPath, payload, { flag: 'wx', mode: 0o600 });
      this.acquired = true;
      return true;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      // Check if existing lock is stale
      try {
        const stat = fs.statSync(this.lockPath);
        if (Date.now() - stat.mtimeMs > this.staleMs) {
          fs.unlinkSync(this.lockPath);
          fs.writeFileSync(this.lockPath, payload, { flag: 'wx', mode: 0o600 });
          this.acquired = true;
          return true;
        }
      } catch {
        // Race or unreadable lock; refuse below
      }
      throw new Error(`Another scan appears to be running (lock exists at ${this.lockPath})`);
    }
  }

  release() {
    if (!this.acquired) return;
    try {
      if (fs.existsSync(this.lockPath)) {
        fs.unlinkSync(this.lockPath);
      }
    } finally {
      this.acquired = false;
    }
  }
}

/**
 * Cooperative kill switch that tracks active child processes and aborts cleanly.
 */
class KillSwitch {
  constructor() {
    this.aborted = false;
    this.reason = null;
    this.children = new Set();
    this.listeners = new Set();
  }

  registerChild(child) {
    if (!child) return () => {};
    this.children.add(child);
    const cleanup = () => this.children.delete(child);
    child.once('exit', cleanup);
    return cleanup;
  }

  onAbort(fn) {
    if (typeof fn === 'function') this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  trigger(reason = 'Aborted by kill switch') {
    if (this.aborted) return;
    this.aborted = true;
    this.reason = reason;

    for (const child of this.children) {
      try {
        if (!child.killed) {
          child.kill('SIGTERM');
          setTimeout(() => {
            try {
              if (!child.killed) child.kill('SIGKILL');
            } catch {
              // Ignore already-exited child
            }
          }, 1500).unref();
        }
      } catch {
        // Ignore kill failures
      }
    }

    for (const fn of this.listeners) {
      try {
        fn(reason);
      } catch {
        // Never throw from abort listener
      }
    }
  }

  throwIfAborted() {
    if (this.aborted) {
      const err = new Error(this.reason || 'Scan aborted');
      err.code = 'SCAN_ABORTED';
      throw err;
    }
  }
}

module.exports = {
  STAGE_LIMITS_MINUTES,
  RESOURCE_CAPS,
  assertSafeRunId,
  assertPathWithin,
  RunLock,
  KillSwitch
};
