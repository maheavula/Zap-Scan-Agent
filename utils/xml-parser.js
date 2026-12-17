'use strict';

const fs = require('fs');
const config = require('../config');

/**
 * Hardened ZAP XML/JSON report parser.
 * - Rejects XML containing DOCTYPE/ENTITY declarations (XXE prevention)
 * - Tolerates missing fields
 * - Caps instance counts per finding
 */

function decodeXmlEntities(str) {
  if (!str) return '';
  return String(str)
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(Number.parseInt(d, 10)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/&amp;/g, '&');
}

function stripHtmlTags(str) {
  return decodeXmlEntities(str).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function extractTag(xmlBlock, tagName) {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const m = xmlBlock.match(re);
  return m ? decodeXmlEntities(m[1]).trim() : '';
}

function extractAllTags(xmlBlock, tagName) {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tagName}>`, 'gi');
  const results = [];
  let m;
  while ((m = re.exec(xmlBlock)) !== null) {
    results.push(m[1]);
  }
  return results;
}

function normalizeRiskLabel(rawRisk, rawRiskCode) {
  const val = String(rawRisk ?? rawRiskCode ?? '').trim().toLowerCase();
  if (val === '3' || val.startsWith('high')) return 'High';
  if (val === '2' || val.startsWith('med')) return 'Medium';
  if (val === '1' || val.startsWith('low')) return 'Low';
  if (val === '0' || val.startsWith('info')) return 'Informational';
  return 'Informational';
}

function normalizeAlert(item = {}, siteName = '', maxInstances = config.limits.maxInstancesPerFinding) {
  const rawInstances = Array.isArray(item.instances) ? item.instances : [];
  const totalInstances = rawInstances.length || Number(item.count) || 0;
  const cappedInstances = rawInstances.slice(0, maxInstances).map((inst) => ({
    uri: String(inst.uri || ''),
    method: String(inst.method || 'GET').toUpperCase(),
    param: String(inst.param || ''),
    attack: String(inst.attack || ''),
    evidence: String(inst.evidence || ''),
    otherinfo: String(inst.otherinfo || '')
  }));

  return {
    pluginId: String(item.pluginid || item.pluginId || item.alertRef || ''),
    name: String(item.alert || item.name || 'Unnamed Finding').trim(),
    risk: normalizeRiskLabel(item.risk || item.riskdesc, item.riskcode),
    riskCode: String(item.riskcode ?? ''),
    confidence: String(item.confidence || 'Medium'),
    cweid: String(item.cweid || ''),
    wascid: String(item.wascid || ''),
    site: String(siteName || item.site || ''),
    description: stripHtmlTags(item.desc || item.description || ''),
    solution: stripHtmlTags(item.solution || ''),
    reference: stripHtmlTags(item.reference || ''),
    instanceCount: totalInstances,
    instances: cappedInstances
  };
}

function parseZapXml(xmlText, maxInstances = config.limits.maxInstancesPerFinding) {
  if (/<!DOCTYPE\b|<!ENTITY\b/i.test(xmlText)) {
    throw new Error('Blocked unsafe XML containing DOCTYPE or ENTITY declarations');
  }

  const findings = [];
  const siteRe = /<site\b([^>]*)>([\s\S]*?)<\/site>/gi;
  let siteMatch;
  let foundSite = false;

  while ((siteMatch = siteRe.exec(xmlText)) !== null) {
    foundSite = true;
    const attrs = siteMatch[1] || '';
    const siteBody = siteMatch[2] || '';
    const nameMatch = attrs.match(/\bname="([^"]*)"/i);
    const siteName = nameMatch ? decodeXmlEntities(nameMatch[1]) : '';

    const alertBlocks = extractAllTags(siteBody, 'alertitem');
    for (const block of alertBlocks) {
      const instanceBlocks = extractAllTags(block, 'instance');
      const instances = instanceBlocks.map((ib) => ({
        uri: extractTag(ib, 'uri'),
        method: extractTag(ib, 'method'),
        param: extractTag(ib, 'param'),
        attack: extractTag(ib, 'attack'),
        evidence: extractTag(ib, 'evidence'),
        otherinfo: extractTag(ib, 'otherinfo')
      }));

      findings.push(
        normalizeAlert(
          {
            pluginid: extractTag(block, 'pluginid'),
            alertRef: extractTag(block, 'alertRef'),
            alert: extractTag(block, 'alert') || extractTag(block, 'name'),
            riskcode: extractTag(block, 'riskcode'),
            riskdesc: extractTag(block, 'riskdesc'),
            confidence: extractTag(block, 'confidence'),
            cweid: extractTag(block, 'cweid'),
            wascid: extractTag(block, 'wascid'),
            desc: extractTag(block, 'desc'),
            solution: extractTag(block, 'solution'),
            reference: extractTag(block, 'reference'),
            count: extractTag(block, 'count'),
            instances
          },
          siteName,
          maxInstances
        )
      );
    }
  }

  // Fallback if report has <alertitem> without <site> wrapper
  if (!foundSite) {
    const alertBlocks = extractAllTags(xmlText, 'alertitem');
    for (const block of alertBlocks) {
      const instanceBlocks = extractAllTags(block, 'instance');
      const instances = instanceBlocks.map((ib) => ({
        uri: extractTag(ib, 'uri'),
        method: extractTag(ib, 'method'),
        param: extractTag(ib, 'param'),
        attack: extractTag(ib, 'attack'),
        evidence: extractTag(ib, 'evidence'),
        otherinfo: extractTag(ib, 'otherinfo')
      }));
      findings.push(
        normalizeAlert(
          {
            pluginid: extractTag(block, 'pluginid'),
            alert: extractTag(block, 'alert') || extractTag(block, 'name'),
            riskcode: extractTag(block, 'riskcode'),
            riskdesc: extractTag(block, 'riskdesc'),
            confidence: extractTag(block, 'confidence'),
            cweid: extractTag(block, 'cweid'),
            desc: extractTag(block, 'desc'),
            solution: extractTag(block, 'solution'),
            instances
          },
          '',
          maxInstances
        )
      );
    }
  }

  return findings.slice(0, config.limits.maxFindings);
}

function parseZapReport(reportPath) {
  if (!reportPath || !fs.existsSync(reportPath)) {
    throw new Error(`ZAP report file not found: ${reportPath}`);
  }
  const raw = fs.readFileSync(reportPath, 'utf8').trim();
  if (!raw) return [];

  if (reportPath.toLowerCase().endsWith('.json') || raw.startsWith('{') || raw.startsWith('[')) {
    const data = JSON.parse(raw);
    const findings = [];
    if (Array.isArray(data.site)) {
      for (const site of data.site) {
        const siteName = site['@name'] || site.name || '';
        for (const alert of site.alerts || []) {
          findings.push(normalizeAlert(alert, siteName));
        }
      }
    } else if (Array.isArray(data.findings)) {
      for (const alert of data.findings) {
        findings.push(normalizeAlert(alert));
      }
    }
    return findings.slice(0, config.limits.maxFindings);
  }

  return parseZapXml(raw);
}

module.exports = {
  normalizeRiskLabel,
  normalizeAlert,
  parseZapXml,
  parseZapReport
};
