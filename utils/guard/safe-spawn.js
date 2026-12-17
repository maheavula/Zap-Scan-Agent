'use strict';

const { spawn } = require('child_process');
const path = require('path');

/**
 * Safe subprocess execution:
 * - Always shell: false (except explicit Windows .bat handling via cmd /d /c? No! Even .bat can be launched safely or via java -jar / direct exe without user strings in shell)
 * - Minimal allow-listed environment
 * - Strict timeout + output byte caps
 */

const BASE_ENV_KEYS =
  process.platform === 'win32'
    ? ['PATH', 'PATHEXT', 'SYSTEMROOT', 'COMSPEC', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE', 'JAVA_HOME', 'HOME']
    : ['PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'JAVA_HOME', 'DISPLAY'];

function buildMinimalEnv(extraEnv = {}) {
  const env = {};
  for (const key of BASE_ENV_KEYS) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  for (const [k, v] of Object.entries(extraEnv || {})) {
    if (v !== undefined && v !== null) {
      env[k] = String(v);
    }
  }
  return env;
}

/**
 * On Windows, .bat/.cmd scripts cannot be directly spawned with shell:false on all Node versions
 * unless routed cleanly without concatenating args into a single command string.
 * Wait: Node 20+ rejects .bat/.cmd with EINVAL when shell:false unless handled explicitly.
 * We validate arguments contain no shell metacharacters and prefer direct binaries (java -jar / exe).
 */
function assertSafeArgs(args) {
  if (!Array.isArray(args)) {
    throw new Error('Arguments must be an array');
  }
  for (const arg of args) {
    if (typeof arg !== 'string') {
      throw new Error('Every argument must be a string');
    }
    if (/[\0\r\n]/.test(arg)) {
      throw new Error('Argument contains null byte or newline');
    }
  }
}

function safeSpawn(bin, args = [], options = {}) {
  assertSafeArgs(args);
  const {
    cwd,
    extraEnv = {},
    timeoutMs = 300000,
    maxOutputBytes = 524288,
    stdinData = null,
    onStdoutLine = null,
    onStderrLine = null,
    onSpawn = null,
    killSwitch = null
  } = options;

  const isWinBatch = process.platform === 'win32' && /\.(bat|cmd)$/i.test(path.basename(bin));
  let spawnBin = bin;
  let spawnArgs = args;

  if (isWinBatch) {
    // Validate no cmd metacharacters before passing through cmd.exe /d /s /c with individual args
    for (const a of args) {
      if (/[&|<>^%!"]/.test(a)) {
        throw new Error('Refusing unsafe metacharacters when invoking Windows batch wrapper');
      }
    }
    spawnBin = process.env.COMSPEC || 'cmd.exe';
    spawnArgs = ['/d', '/s', '/c', bin, ...args];
  }

  return new Promise((resolve, reject) => {
    const child = spawn(spawnBin, spawnArgs, {
      cwd,
      env: buildMinimalEnv(extraEnv),
      shell: false,
      windowsHide: true
    });

    if (typeof onSpawn === 'function') {
      try {
        onSpawn(child);
      } catch {
        // Ignore callback errors
      }
    }

    const unregisterKill = killSwitch ? killSwitch.registerChild(child) : () => {};

    let stdout = '';
    let stderr = '';
    let totalBytes = 0;
    let truncated = false;
    let timedOut = false;
    let settled = false;
    let stdoutBuf = '';
    let stderrBuf = '';

    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      unregisterKill();
      if (err) reject(err);
      else resolve(result);
    };

    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            try {
              child.kill('SIGTERM');
              setTimeout(() => {
                try {
                  if (!child.killed) child.kill('SIGKILL');
                } catch {
                  // Ignore
                }
              }, 1500).unref();
            } catch {
              // Ignore
            }
          }, timeoutMs)
        : null;

    if (timer) timer.unref();

    const appendChunk = (chunk, isErr) => {
      const str = chunk.toString('utf8');
      if (isErr && onStderrLine) {
        stderrBuf += str;
        const lines = stderrBuf.split(/\r?\n/);
        stderrBuf = lines.pop() || '';
        for (const l of lines) onStderrLine(l);
      } else if (!isErr && onStdoutLine) {
        stdoutBuf += str;
        const lines = stdoutBuf.split(/\r?\n/);
        stdoutBuf = lines.pop() || '';
        for (const l of lines) onStdoutLine(l);
      }

      if (totalBytes >= maxOutputBytes) {
        truncated = true;
        return;
      }
      const remaining = maxOutputBytes - totalBytes;
      const slice = Buffer.byteLength(str, 'utf8') > remaining ? str.slice(0, remaining) : str;
      totalBytes += Buffer.byteLength(slice, 'utf8');
      if (isErr) stderr += slice;
      else stdout += slice;
      if (totalBytes >= maxOutputBytes) truncated = true;
    };

    child.stdout.on('data', (c) => appendChunk(c, false));
    child.stderr.on('data', (c) => appendChunk(c, true));

    child.on('error', (err) => {
      finish(err);
    });

    child.on('close', (code, signal) => {
      if (stdoutBuf && onStdoutLine) onStdoutLine(stdoutBuf);
      if (stderrBuf && onStderrLine) onStderrLine(stderrBuf);

      if (timedOut) {
        const err = new Error(`Process timed out after ${timeoutMs}ms`);
        err.code = 'ETIMEDOUT';
        err.stdout = stdout;
        err.stderr = stderr;
        return finish(err);
      }

      finish(null, {
        code: code ?? -1,
        signal,
        stdout,
        stderr,
        truncated
      });
    });

    if (stdinData !== null && stdinData !== undefined) {
      try {
        child.stdin.write(stdinData);
        child.stdin.end();
      } catch {
        // Ignore broken pipe if child exited early
      }
    } else {
      try {
        child.stdin.end();
      } catch {
        // Ignore
      }
    }
  });
}

module.exports = {
  buildMinimalEnv,
  assertSafeArgs,
  safeSpawn
};
