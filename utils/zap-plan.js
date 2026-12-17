'use strict';

const path = require('path');
const config = require('../config');
const { parseHttpUrl } = require('./guard/target-guard');

/**
 * ZAP Automation Framework YAML plan builder for deep mode.
 * Rule: sign-in values appear ONLY as environment variable references
 * (${ZAP_AGENT_USER} and ${ZAP_AGENT_PASS}), never as plaintext secrets.
 */

function escapeRegex(text) {
  return String(text || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function yamlScalar(val) {
  const s = String(val ?? '');
  if (/[\r\n\0]/.test(s)) {
    throw new Error('YAML scalar contains forbidden newline or null byte');
  }
  // Always single-quote or double-quote safely to prevent YAML injection
  return JSON.stringify(s);
}

function contextPatterns(targetUrl, scopeConfig = {}) {
  const parsed = parseHttpUrl(targetUrl);
  const originRegex = `${escapeRegex(parsed.origin)}.*`;
  const include = [originRegex];

  if (Array.isArray(scopeConfig.includePatterns)) {
    for (const pat of scopeConfig.includePatterns) {
      if (typeof pat === 'string' && pat.trim()) {
        include.push(pat.trim());
      }
    }
  }

  const defaultExcludes = [
    '.*(logout|logoff|signout|sign-out).*',
    '.*\\.(png|jpg|jpeg|gif|svg|woff2?|ttf|eot|ico|css|map)(\\?.*)?$'
  ];
  const exclude = [...defaultExcludes];
  if (Array.isArray(scopeConfig.excludePatterns)) {
    for (const pat of scopeConfig.excludePatterns) {
      if (typeof pat === 'string' && pat.trim()) {
        exclude.push(pat.trim());
      }
    }
  }

  return { include, exclude };
}

function loginBody(zapLogin = {}) {
  if (zapLogin.requestDataTemplate) {
    return String(zapLogin.requestDataTemplate);
  }
  const userField = zapLogin.userField || 'username';
  const passField = zapLogin.passField || 'password';
  return `${encodeURIComponent(userField)}=\${ZAP_AGENT_USER}&${encodeURIComponent(passField)}=\${ZAP_AGENT_PASS}`;
}

function loggedOutPattern(zapLogin = {}) {
  if (zapLogin.loggedOutPattern) {
    return String(zapLogin.loggedOutPattern);
  }
  return '(?i)(login|sign\\s*in|unauthorized|session\\s*expired|401|403)';
}

/**
 * Build a complete ZAP Automation Framework YAML plan.
 * Verifies no secret literals appear in the generated YAML.
 */
function buildDeepPlan(options = {}) {
  const {
    targetUrl,
    reportDir,
    reportFileName = 'zap-report.xml',
    jsonReportFileName = 'zap-report.json',
    scope = {},
    zapLogin = null,
    browserId = 'chrome-headless',
    stageLimits = {}
  } = options;

  const parsed = parseHttpUrl(targetUrl);
  const patterns = contextPatterns(parsed.toString(), scope);

  const spiderMax = Number(stageLimits.spiderMaxMinutes || config.zap.spiderMaxMinutes);
  const ajaxMax = Number(stageLimits.ajaxSpiderMaxMinutes || config.zap.ajaxSpiderMaxMinutes);
  const passiveMax = Number(stageLimits.passiveWaitMaxMinutes || config.zap.passiveWaitMaxMinutes);
  const activeMax = Number(stageLimits.activeScanMaxMinutes || config.zap.activeScanMaxMinutes);
  const ruleMax = Number(stageLimits.ruleMaxMinutes || config.zap.ruleMaxMinutes);
  const threads = Number(stageLimits.threadsPerHost || config.zap.threadsPerHost);

  const lines = [
    'env:',
    '  contexts:',
    '    - name: "TargetContext"',
    '      urls:',
    `        - ${yamlScalar(parsed.origin)}`,
    '      includePaths:'
  ];

  for (const inc of patterns.include) {
    lines.push(`        - ${yamlScalar(inc)}`);
  }

  lines.push('      excludePaths:');
  for (const exc of patterns.exclude) {
    lines.push(`        - ${yamlScalar(exc)}`);
  }

  if (zapLogin && zapLogin.enabled) {
    const method = zapLogin.method || 'form';
    lines.push('      authentication:');
    if (method === 'http' || method === 'basic') {
      lines.push('        method: "http"');
      lines.push('        parameters:');
      lines.push(`          hostname: ${yamlScalar(parsed.hostname)}`);
      lines.push(`          port: ${parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80}`);
      lines.push(`          realm: ${yamlScalar(zapLogin.realm || '')}`);
    } else if (method === 'json') {
      lines.push('        method: "json"');
      lines.push('        parameters:');
      lines.push(`          loginPageUrl: ${yamlScalar(zapLogin.loginPageUrl || parsed.origin)}`);
      lines.push(`          loginRequestUrl: ${yamlScalar(zapLogin.loginRequestUrl || zapLogin.loginPageUrl || parsed.origin)}`);
      lines.push(`          loginRequestBody: ${yamlScalar(loginBody(zapLogin))}`);
    } else {
      lines.push('        method: "form"');
      lines.push('        parameters:');
      lines.push(`          loginPageUrl: ${yamlScalar(zapLogin.loginPageUrl || parsed.origin)}`);
      lines.push(`          loginRequestUrl: ${yamlScalar(zapLogin.loginRequestUrl || zapLogin.loginPageUrl || parsed.origin)}`);
      lines.push(`          loginRequestBody: ${yamlScalar(loginBody(zapLogin))}`);
    }
    lines.push('        verification:');
    lines.push('          method: "response"');
    lines.push(`          loggedOutRegex: ${yamlScalar(loggedOutPattern(zapLogin))}`);
    if (zapLogin.loggedInPattern) {
      lines.push(`          loggedInRegex: ${yamlScalar(zapLogin.loggedInPattern)}`);
    }
    lines.push('      sessionManagement:');
    lines.push('        method: "cookie"');
    lines.push('      users:');
    lines.push('        - name: "zap_agent_user"');
    lines.push('          credentials:');
    lines.push('            username: "${ZAP_AGENT_USER}"');
    lines.push('            password: "${ZAP_AGENT_PASS}"');
  }

  lines.push('  parameters:');
  lines.push('    failOnError: false');
  lines.push('    failOnWarning: false');
  lines.push('    progressToStdout: true');
  lines.push('');
  lines.push('jobs:');
  lines.push('  - type: passiveScan-config');
  lines.push('    parameters:');
  lines.push('      maxAlertsPerRule: 20');
  lines.push('      scanOnlyInScope: true');
  lines.push('  - type: spider');
  lines.push('    parameters:');
  lines.push('      context: "TargetContext"');
  if (zapLogin && zapLogin.enabled) {
    lines.push('      user: "zap_agent_user"');
  }
  lines.push(`      maxDuration: ${spiderMax}`);
  lines.push('      maxDepth: 5');
  lines.push('      maxChildren: 20');
  lines.push('  - type: spiderAjax');
  lines.push('    parameters:');
  lines.push('      context: "TargetContext"');
  if (zapLogin && zapLogin.enabled) {
    lines.push('      user: "zap_agent_user"');
  }
  lines.push(`      browserId: ${yamlScalar(browserId)}`);
  lines.push(`      maxDuration: ${ajaxMax}`);
  lines.push('      maxCrawlDepth: 5');
  lines.push('      numberOfBrowsers: 1');
  lines.push('  - type: passiveScan-wait');
  lines.push('    parameters:');
  lines.push(`      maxDuration: ${passiveMax}`);
  lines.push('  - type: activeScan');
  lines.push('    parameters:');
  lines.push('      context: "TargetContext"');
  if (zapLogin && zapLogin.enabled) {
    lines.push('      user: "zap_agent_user"');
  }
  lines.push(`      maxScanDurationInMins: ${activeMax}`);
  lines.push(`      maxRuleDurationInMins: ${ruleMax}`);
  lines.push(`      threadPerHost: ${threads}`);
  lines.push('  - type: report');
  lines.push('    parameters:');
  lines.push('      template: "traditional-xml"');
  lines.push(`      reportDir: ${yamlScalar(path.resolve(reportDir || '.'))}`);
  lines.push(`      reportFile: ${yamlScalar(reportFileName)}`);
  lines.push('  - type: report');
  lines.push('    parameters:');
  lines.push('      template: "traditional-json"');
  lines.push(`      reportDir: ${yamlScalar(path.resolve(reportDir || '.'))}`);
  lines.push(`      reportFile: ${yamlScalar(jsonReportFileName)}`);

  const yaml = lines.join('\n') + '\n';

  // Defense-in-depth check: ensure runtime secrets never got interpolated into YAML
  for (const envName of ['ZAP_AGENT_PASS', 'ZAP_AGENT_USER']) {
    const secretVal = process.env[envName];
    if (secretVal && secretVal.length >= 3 && yaml.includes(secretVal)) {
      throw new Error(`Security violation: raw secret from ${envName} detected in generated ZAP plan`);
    }
  }

  return yaml;
}

module.exports = {
  escapeRegex,
  contextPatterns,
  loginBody,
  loggedOutPattern,
  buildDeepPlan
};
