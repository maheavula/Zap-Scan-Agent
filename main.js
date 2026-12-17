'use strict';

const config = require('./config');
const { validateScanTarget, registerSecret, maskSecrets } = require('./utils/guard');
const { OrchestratorAgent } = require('./agents/orchestrator');
const { renderBanner, c } = require('./utils/terminal-ui');
const { runChecks } = require('./check-config');
const { runChat } = require('./chat');

/**
 * Single-command entry point for ZAP Scan Agent:
 * - Running `node main.js` (or `npm start`) with no target runs pre-flight checks
 *   and immediately starts the interactive 6-question scan flow.
 * - Passing `--target <url>` runs non-interactive CLI mode (still verifying readiness first).
 */

function printHelp() {
  console.log(renderBanner({ aiEngine: config.ai.cliBin }));
  console.log(`
${c('bold', 'USAGE')}
  npm start                         Verify environment and launch interactive scan wizard
  node main.js --target <url> ...   Run directly with CLI flags

${c('bold', 'OPTIONS')}
  --target, -t <url>        Target HTTP/HTTPS URL
  --mode, -m <quick|deep>   Scan mode (default: quick)
  --auth <method>           auto | none | form | basic | header | cookie | browser (default: none)
  --login-url <url>         Login page URL (for form/browser/auto auth)
  --verify-url <url>        Authenticated page URL to verify session
  --user <username>         Username (prefer ZAP_AGENT_USER env var)
  --pass-env <VAR>          Env var name holding password (default: ZAP_AGENT_PASS)
  --include <regex>         Additional scope include regex (repeatable)
  --exclude <regex>         Additional scope exclude regex (repeatable)
  --allow-private           Allow private RFC1918 LAN IP targets (cloud metadata still blocked)
  --no-ai                   Disable AI triage pass (fallback to deterministic rules)
  --skip-check              Skip pre-flight dependency check
  --run-id <id>             Explicit safe run ID (alphanumeric, -, _)
  --help, -h                Show this help text
`);
}

function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    targetUrl: '',
    scanMode: config.zap.scanMode,
    auth: { method: 'none', type: 'none' },
    scope: { includePatterns: [], excludePatterns: [] },
    allowPrivateTargets: config.allowPrivateTargets,
    aiEnabled: config.ai.enabled,
    skipCheck: false,
    runId: null,
    help: false
  };

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for flag ${flag}`);
      i += 1;
      return argv[i];
    };

    switch (flag) {
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--target':
      case '-t':
        opts.targetUrl = next();
        break;
      case '--mode':
      case '-m': {
        const mode = next().toLowerCase();
        if (mode !== 'quick' && mode !== 'deep') {
          throw new Error(`Invalid mode "${mode}". Allowed: quick, deep`);
        }
        opts.scanMode = mode;
        break;
      }
      case '--auth': {
        const m = next().toLowerCase();
        opts.auth.method = m;
        opts.auth.type = m;
        break;
      }
      case '--login-url':
        opts.auth.loginUrl = next();
        break;
      case '--verify-url':
        opts.auth.verifyUrl = next();
        break;
      case '--user':
        opts.auth.username = next();
        break;
      case '--pass-env': {
        const varName = next();
        if (!/^[A-Z0-9_]+$/i.test(varName)) throw new Error('Invalid environment variable name');
        opts.auth.password = process.env[varName] || '';
        registerSecret(opts.auth.password);
        break;
      }
      case '--include':
        opts.scope.includePatterns.push(next());
        break;
      case '--exclude':
        opts.scope.excludePatterns.push(next());
        break;
      case '--allow-private':
        opts.allowPrivateTargets = true;
        break;
      case '--no-ai':
        opts.aiEnabled = false;
        break;
      case '--skip-check':
        opts.skipCheck = true;
        break;
      case '--run-id':
        opts.runId = next();
        break;
      default:
        throw new Error(`Unknown flag: ${flag}`);
    }
  }

  return opts;
}

async function main(argv = process.argv.slice(2), deps = {}) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`Argument error: ${err.message}`);
    return 1;
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  // Single-command interactive launch when invoked without --target
  if (!opts.targetUrl) {
    return runChat({ skipPreflight: opts.skipCheck });
  }

  if (!opts.skipCheck && !deps.orchestrator && !deps.quiet) {
    const check = runChecks();
    if (!check.ok) {
      return 1;
    }
  }

  try {
    validateScanTarget(opts.targetUrl, {
      allowPrivateTargets: opts.allowPrivateTargets
    });
  } catch (err) {
    console.error(`Target refused: ${maskSecrets(err.message)}`);
    return 2;
  }

  const orchestrator =
    deps.orchestrator ||
    new OrchestratorAgent({
      quiet: Boolean(deps.quiet),
      deps
    });
  try {
    await orchestrator.run(opts);
    return 0;
  } catch (err) {
    console.error(`Scan failed: ${maskSecrets(err.message)}`);
    return 1;
  }
}

if (require.main === module) {
  main().then((code) => process.exit(code));
}

module.exports = {
  parseArgs,
  printHelp,
  main
};
