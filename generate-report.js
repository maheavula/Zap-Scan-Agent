'use strict';

const fs = require('fs');
const path = require('path');
const config = require('./config');
const { parseZapReport } = require('./utils/xml-parser');
const { AnalysisAgent } = require('./agents/analysis');
const { generateHtmlReport } = require('./templates/report-template');
const { safeSpawn } = require('./utils/guard/safe-spawn');

/**
 * Stand-alone report rebuilder:
 * Supports:
 *   node generate-report.js <path-to-run-folder>
 *   node generate-report.js --scan <scanId>
 *   node generate-report.js --xml <path-to-zap-report.xml>
 *   node generate-report.js                   (auto-picks latest scan folder)
 */

function clusterAlerts(alerts = []) {
  const agent = new AnalysisAgent({ aiEnabled: false, usePythonTriage: false });
  return agent._clusterAlerts(alerts);
}

function readDuration(runDir) {
  const metaPath = path.join(runDir, 'metadata.json');
  if (!fs.existsSync(metaPath)) return 0;
  try {
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (meta.durationSec !== undefined) return meta.durationSec;
    if (meta.duration !== undefined) return meta.duration;
    if (meta.startedAt && meta.completedAt) {
      return Number(((new Date(meta.completedAt) - new Date(meta.startedAt)) / 1000).toFixed(2));
    }
    return 0;
  } catch {
    return 0;
  }
}

async function rebuildReportForRun(runDir, options = {}) {
  const absDir = path.resolve(runDir);
  if (!fs.existsSync(absDir)) {
    throw new Error(`Run folder not found: ${absDir}`);
  }

  const metaPath = path.join(absDir, 'metadata.json');
  const metadata = fs.existsSync(metaPath) ? JSON.parse(fs.readFileSync(metaPath, 'utf8')) : {};
  const durationSec = readDuration(absDir);
  if (durationSec) metadata.durationSec = durationSec;
  if (!metadata.runId) metadata.runId = path.basename(absDir);

  const findingsJsonPath = path.join(absDir, 'findings.json');
  const zapXmlPath = options.xmlPath || path.join(absDir, 'zap-report.xml');
  const zapJsonPath = path.join(absDir, 'zap-report.json');

  let findings = [];
  if (!options.xmlPath && fs.existsSync(findingsJsonPath)) {
    const data = JSON.parse(fs.readFileSync(findingsJsonPath, 'utf8'));
    findings = Array.isArray(data.findings) ? data.findings : Array.isArray(data.items) ? data.items : [];
  } else if (fs.existsSync(zapXmlPath)) {
    findings = clusterAlerts(parseZapReport(zapXmlPath));
    if (!metadata.targetUrl && findings[0] && findings[0].site) {
      metadata.targetUrl = findings[0].site;
    }
  } else if (fs.existsSync(zapJsonPath)) {
    findings = clusterAlerts(parseZapReport(zapJsonPath));
  } else {
    throw new Error(`No findings.json, zap-report.xml, or zap-report.json found in ${absDir}`);
  }

  const payload = { scanMetadata: metadata, findings };
  const tempInput = path.join(absDir, '.rebuild-input.tmp.json');
  const pyGenerator = path.resolve(__dirname, 'agents', 'triage', 'report_generator.py');

  let usedPython = false;
  if (options.usePython !== false && fs.existsSync(pyGenerator)) {
    try {
      fs.writeFileSync(tempInput, JSON.stringify(payload), 'utf8');
      const res = await safeSpawn(config.ai.pythonBin, [pyGenerator, '--input', tempInput, '--output-dir', absDir], {
        timeoutMs: 30000
      });
      if (res.code === 0) usedPython = true;
    } finally {
      if (fs.existsSync(tempInput)) fs.unlinkSync(tempInput);
    }
  }

  if (!usedPython) {
    fs.writeFileSync(path.join(absDir, 'report.html'), generateHtmlReport(payload), 'utf8');
    fs.writeFileSync(path.join(absDir, 'report.json'), JSON.stringify(payload, null, 2), 'utf8');
  }

  return { ok: true, runDir: absDir, usedPython, count: findings.length };
}

async function main(argv = process.argv.slice(2)) {
  if (argv.includes('-h') || argv.includes('--help')) {
    console.log('Usage: node generate-report.js [<run-folder> | --scan <scanId> | --xml <zap-report.xml>]');
    return 0;
  }

  let runDir = null;
  let xmlPath = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--xml' && argv[i + 1]) xmlPath = path.resolve(argv[++i]);
    else if (argv[i] === '--scan' && argv[i + 1]) runDir = path.join(config.logDir, argv[++i]);
    else if (!argv[i].startsWith('-')) runDir = argv[i];
  }

  if (!runDir && xmlPath) {
    runDir = path.dirname(xmlPath);
  }
  if (!runDir) {
    const scansDir = path.resolve(config.logDir);
    if (!fs.existsSync(scansDir)) throw new Error(`No scans directory found at ${scansDir}`);
    const dirs = fs
      .readdirSync(scansDir)
      .filter((d) => d.startsWith('scan_') && fs.statSync(path.join(scansDir, d)).isDirectory())
      .sort();
    if (!dirs.length) throw new Error(`No scan directories found in ${scansDir}`);
    runDir = path.join(scansDir, dirs[dirs.length - 1]);
  }

  const res = await rebuildReportForRun(runDir, { xmlPath });
  console.log(`Rebuilt reports in ${res.runDir} (${res.count} findings)`);
  return 0;
}

if (require.main === module) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(err.message);
      process.exit(1);
    });
}

module.exports = {
  clusterAlerts,
  readDuration,
  rebuildReportForRun,
  main
};
