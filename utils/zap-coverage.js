'use strict';

const fs = require('fs');
const config = require('../config');

/**
 * ZAP stdout progress tracker, last-N-line buffer, phase-limit detector & coverage summarizer.
 * Rule: parsing must never throw; unknown lines are ignored.
 */

const STAGE_LABELS = {
  spider: 'Spider',
  spiderAjax: 'JavaScript spider',
  passiveScan: 'Passive scan',
  activeScan: 'Active scan',
  report: 'Report'
};

class ZapProgress {
  constructor(mode = 'quick', onStageEvent = null, stageLimits = null) {
    this.mode = mode === 'deep' ? 'deep' : 'quick';
    this.onStageEvent = typeof onStageEvent === 'function' ? onStageEvent : () => {};
    this.limitsMin = stageLimits || {
      spider: config.zap.spiderMaxMinutes,
      spiderAjax: config.zap.ajaxSpiderMaxMinutes,
      passiveScan: config.zap.passiveWaitMaxMinutes,
      activeScan: config.zap.activeScanMaxMinutes
    };
    this.startedAt = Date.now();
    this.stages = {};
    this.currentStage = 'init';
    this.urlsDiscovered = 0;
    this.activeProgressPct = 0;
    this.warnings = [];
    this.recentLines = [];
  }

  getLastLines(count = 12) {
    return this.recentLines.slice(-count);
  }

  _recordLine(line) {
    this.recentLines.push(line);
    if (this.recentLines.length > 50) {
      this.recentLines.shift();
    }
  }

  _startStage(name) {
    if (this.currentStage === name && this.stages[name] && !this.stages[name].endedAt) {
      return;
    }
    if (this.currentStage && this.stages[this.currentStage] && !this.stages[this.currentStage].endedAt) {
      this._finishStage(this.currentStage);
    }
    this.currentStage = name;
    this.stages[name] = {
      startedAt: Date.now(),
      endedAt: null,
      urlsFound: 0,
      hitLimit: false,
      limitNote: null
    };
    this.onStageEvent({
      stage: name,
      label: STAGE_LABELS[name] || name,
      state: 'started',
      elapsedSec: 0,
      urlsFound: null
    });
  }

  _markStageLimitIfReached(name, explicitFlag = false) {
    const st = this.stages[name];
    const limitMin = this.limitsMin[name];
    if (!st || !limitMin) return;
    const elapsedSec = ((st.endedAt || Date.now()) - st.startedAt) / 1000;
    if (explicitFlag || elapsedSec >= limitMin * 60 - 2) {
      st.hitLimit = true;
      st.limitNote = `${STAGE_LABELS[name] || name} stopped at its ${limitMin} minute limit`;
    }
  }

  _finishStage(name, urlsFound = null, explicitLimitHit = false) {
    const st = this.stages[name];
    if (!st || st.endedAt) return;
    st.endedAt = Date.now();
    if (urlsFound !== null && Number.isFinite(urlsFound)) {
      st.urlsFound = urlsFound;
    }
    this._markStageLimitIfReached(name, explicitLimitHit);
    const elapsedSec = Number(((st.endedAt - st.startedAt) / 1000).toFixed(1));
    this.onStageEvent({
      stage: name,
      label: STAGE_LABELS[name] || name,
      state: 'finished',
      elapsedSec,
      urlsFound: st.urlsFound || null,
      limitNote: st.limitNote || null
    });
  }

  currentStageInfo() {
    const st = this.stages[this.currentStage];
    const label = STAGE_LABELS[this.currentStage] || 'Scan';
    const started = st ? st.startedAt : this.startedAt;
    const elapsedSec = Math.round((Date.now() - started) / 1000);
    return { stage: this.currentStage, label, elapsedSec };
  }

  feed(rawLine) {
    try {
      const line = String(rawLine || '').trim();
      if (!line) return;
      this._recordLine(line);

      const urlCountMatch = line.match(/(?:found|visited|added|urls?)[:\s]+(\d+)(?:\s+urls?)?/i);
      const lineUrls = urlCountMatch ? Number.parseInt(urlCountMatch[1], 10) : null;
      if (lineUrls !== null && Number.isFinite(lineUrls)) {
        if (lineUrls > this.urlsDiscovered) this.urlsDiscovered = lineUrls;
        if (this.stages[this.currentStage]) {
          this.stages[this.currentStage].urlsFound = Math.max(
            this.stages[this.currentStage].urlsFound || 0,
            lineUrls
          );
        }
      }

      const explicitLimitHit = /(maxDuration|maxScanDuration|time\s*limit|duration\s*limit|stopped\s+due\s+to.*limit|reached\s+maximum\s+duration)/i.test(
        line
      );

      // Spider
      if (
        /Job\s+spider\s+started/i.test(line) ||
        /Spider\s+started/i.test(line) ||
        /^Spidering\b/i.test(line) ||
        /Spider\s+progress\s+\d+%/i.test(line)
      ) {
        if (!this.stages.spider) this._startStage('spider');
      }
      if (
        /Job\s+spider\s+finished/i.test(line) ||
        /Spider\s+completed/i.test(line) ||
        /Spider\s+progress\s+100%/i.test(line) ||
        (this.currentStage === 'spider' && explicitLimitHit)
      ) {
        if (!this.stages.spider) this._startStage('spider');
        this._finishStage('spider', lineUrls, explicitLimitHit);
      }

      // AJAX / JavaScript Spider
      if (/Job\s+spiderAjax\s+started/i.test(line) || /AJAX\s+Spider\s+started/i.test(line)) {
        this._startStage('spiderAjax');
      }
      if (
        /Job\s+spiderAjax\s+finished/i.test(line) ||
        /AJAX\s+Spider\s+stopped/i.test(line) ||
        (this.currentStage === 'spiderAjax' && explicitLimitHit)
      ) {
        if (!this.stages.spiderAjax) this._startStage('spiderAjax');
        this._finishStage('spiderAjax', lineUrls, explicitLimitHit);
      }

      // Passive scan
      if (/Job\s+passiveScan-wait\s+started/i.test(line)) {
        this._startStage('passiveScan');
      }
      if (
        /Job\s+passiveScan-wait\s+finished/i.test(line) ||
        (this.currentStage === 'passiveScan' && explicitLimitHit)
      ) {
        if (!this.stages.passiveScan) this._startStage('passiveScan');
        this._finishStage('passiveScan', null, explicitLimitHit);
      }

      // Active scan
      if (
        /Job\s+activeScan\s+started/i.test(line) ||
        /Active\s+Scan\s+started/i.test(line) ||
        /^Active\s+scanning\b/i.test(line) ||
        /Active\s+Scan\s+progress\s+\d+%/i.test(line)
      ) {
        if (!this.stages.activeScan) this._startStage('activeScan');
      }
      if (
        /Job\s+activeScan\s+finished/i.test(line) ||
        /Active\s+Scan\s+completed/i.test(line) ||
        /Active\s+Scan\s+progress\s+100%/i.test(line) ||
        (this.currentStage === 'activeScan' && explicitLimitHit)
      ) {
        if (!this.stages.activeScan) this._startStage('activeScan');
        this._finishStage('activeScan', null, explicitLimitHit);
      }

      // Report stage
      if (/Job\s+report\s+started/i.test(line) || /Writing\s+report/i.test(line)) {
        if (this.currentStage && this.stages[this.currentStage] && !this.stages[this.currentStage].endedAt) {
          this._finishStage(this.currentStage);
        }
        this._startStage('report');
      }

      const pctMatch = line.match(/(\d{1,3})%/);
      if (pctMatch) {
        const pct = Number.parseInt(pctMatch[1], 10);
        if (Number.isFinite(pct) && pct >= 0 && pct <= 100) {
          this.activeProgressPct = Math.max(this.activeProgressPct, pct);
        }
      }
    } catch {
      // Never throw during progress line parsing
    }
  }

  summarize({ reportPath, findings = [] } = {}) {
    try {
      const uniqueUrls = new Set();
      if (Array.isArray(findings)) {
        for (const f of findings) {
          if (Array.isArray(f.instances)) {
            for (const inst of f.instances) {
              if (inst && inst.uri) uniqueUrls.add(String(inst.uri).split('?')[0]);
            }
          }
        }
      }

      if (reportPath && fs.existsSync(reportPath)) {
        const raw = fs.readFileSync(reportPath, 'utf8');
        const uriMatches = raw.match(/<uri>([^<]+)<\/uri>/gi) || [];
        for (const tag of uriMatches) {
          const val = tag.replace(/<\/?uri>/gi, '').trim();
          if (val) uniqueUrls.add(val.split('?')[0]);
        }
      }

      const urlCount = Math.max(this.urlsDiscovered, uniqueUrls.size);
      const shallowWarning =
        urlCount <= 2
          ? `Shallow scan coverage detected (${urlCount} unique URL(s) reached). Check authentication, scope, or AJAX spider settings.`
          : null;

      const stageDurationsSec = {};
      const stageUrls = {};
      const phaseNotes = {};
      const limitNotes = [];
      const now = Date.now();

      for (const [name, st] of Object.entries(this.stages)) {
        const end = st.endedAt || now;
        stageDurationsSec[name] = Number(((end - st.startedAt) / 1000).toFixed(2));
        if (st.urlsFound) stageUrls[name] = st.urlsFound;
        if (!st.endedAt) this._markStageLimitIfReached(name, false);
        if (st.limitNote) {
          phaseNotes[name] = st.limitNote;
          limitNotes.push(st.limitNote);
        }
      }

      return {
        mode: this.mode,
        elapsedSec: Number(((now - this.startedAt) / 1000).toFixed(2)),
        urlsReached: urlCount,
        sampleUrls: Array.from(uniqueUrls).slice(0, 25),
        stageDurationsSec,
        stageUrls,
        phaseNotes,
        limitNotes,
        shallowWarning
      };
    } catch {
      return {
        mode: this.mode,
        elapsedSec: 0,
        urlsReached: this.urlsDiscovered,
        sampleUrls: [],
        stageDurationsSec: {},
        stageUrls: {},
        phaseNotes: {},
        limitNotes: [],
        shallowWarning: 'Coverage summary unavailable due to parse fallback'
      };
    }
  }
}

module.exports = {
  STAGE_LABELS,
  ZapProgress
};
