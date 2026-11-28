'use strict';
// Pure JS parser and report builder for OSV-Scanner JSON reports (`osv-scanner --format json`).

const SEV_RANK = { critical: 4, high: 3, moderate: 2, medium: 2, low: 1, info: 0 };

function csvEscape(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function normPath(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function parseNumericScore(val) {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'string') {
    const n = Number(val.trim());
    if (Number.isFinite(n) && n >= 0 && n <= 10) return n;
  }
  return null;
}

function inferSeverity(vuln, groupMaxScore) {
  const dbSev = String((vuln.database_specific && vuln.database_specific.severity) || '').trim().toLowerCase();
  const numScore = parseNumericScore(groupMaxScore);

  let sev = 'info';
  if (numScore !== null) {
    if (numScore >= 9.0) sev = 'critical';
    else if (numScore >= 7.0) sev = 'high';
    else if (numScore >= 4.0) sev = 'moderate';
    else if (numScore > 0) sev = 'low';
  }
  if (dbSev === 'critical') sev = 'critical';
  else if (dbSev === 'high' && SEV_RANK[sev] < SEV_RANK.high) sev = 'high';
  else if ((dbSev === 'moderate' || dbSev === 'medium') && SEV_RANK[sev] < SEV_RANK.moderate) sev = 'moderate';
  else if (dbSev === 'low' && SEV_RANK[sev] < SEV_RANK.low) sev = 'low';

  if (sev === 'info') {
    const vector = Array.isArray(vuln.severity) && vuln.severity[0] ? String(vuln.severity[0].score || '') : '';
    if (/C:H\/I:H\/A:H/.test(vector)) sev = 'critical';
    else if (/AV:N/.test(vector) && /C:H|I:H|A:H/.test(vector)) sev = 'high';
    else if (vector) sev = 'moderate';
  }

  const badge = sev === 'critical' ? 'CRIT' : sev === 'high' ? 'HIGH' : sev === 'moderate' ? 'WARN' : 'INFO';
  return { severity: sev, badge, cvss: numScore };
}

function extractFixedVersions(vuln, pkgName) {
  const fixed = new Set();
  const affected = Array.isArray(vuln.affected) ? vuln.affected : [];
  for (const af of affected) {
    if (af && af.package && af.package.name && pkgName && af.package.name !== pkgName) continue;
    const ranges = Array.isArray(af && af.ranges) ? af.ranges : [];
    for (const r of ranges) {
      const events = Array.isArray(r && r.events) ? r.events : [];
      for (const ev of events) {
        if (ev && typeof ev.fixed === 'string' && ev.fixed.trim()) fixed.add(ev.fixed.trim());
      }
    }
  }
  return Array.from(fixed).sort();
}

function parseOsvScanner(input, fileName = 'osv-scanner.json') {
  const raw = Buffer.isBuffer(input) ? input.toString('utf8') : String(input == null ? '' : input);
  if (!raw.trim()) throw new Error(`File "${fileName}" is empty.`);
  let data;
  try {
    data = JSON.parse(raw);
  } catch (e) {
    throw new Error(`Invalid JSON in "${fileName}": ${e.message}`);
  }
  if (!data || typeof data !== 'object' || !Array.isArray(data.results)) {
    throw new Error(`Unrecognized OSV-Scanner JSON format in "${fileName}": missing top-level "results" array.`);
  }

  const totalLines = raw.split(/\r?\n/).length;
  const rows = [];
  const lockfiles = new Set();
  const ecosystems = new Map();
  const pkgCounts = new Map();
  const lockfileCounts = new Map();

  let criticalCount = 0;
  let highCount = 0;
  let moderateCount = 0;
  let lowCount = 0;
  let fixableCount = 0;

  for (const res of data.results) {
    const srcPath = normPath((res && res.source && res.source.path) || fileName);
    const srcType = String((res && res.source && res.source.type) || 'lockfile');
    lockfiles.add(srcPath);

    const packages = Array.isArray(res && res.packages) ? res.packages : [];
    for (const entry of packages) {
      const pkg = (entry && entry.package) || {};
      const pkgName = String(pkg.name || 'unknown-package');
      const pkgVersion = String(pkg.version || 'unknown');
      const ecosystem = String(pkg.ecosystem || 'Unknown');

      const groupScoreById = new Map();
      const groups = Array.isArray(entry && entry.groups) ? entry.groups : [];
      for (const g of groups) {
        const ids = Array.isArray(g && g.ids) ? g.ids : [];
        for (const gid of ids) {
          if (g.max_severity != null) groupScoreById.set(String(gid), g.max_severity);
        }
      }

      const vulns = Array.isArray(entry && entry.vulnerabilities) ? entry.vulnerabilities : [];
      for (const v of vulns) {
        if (!v || typeof v !== 'object') continue;
        const id = String(v.id || 'OSV-UNKNOWN');
        const aliases = Array.isArray(v.aliases) ? v.aliases.map(String) : [];
        const cve = aliases.find((a) => /^CVE-/i.test(a)) || aliases[0] || '';
        const { severity, badge, cvss } = inferSeverity(v, groupScoreById.get(id));
        const fixedVersions = extractFixedVersions(v, pkgName);
        const fixable = fixedVersions.length > 0;
        const summary = String(v.summary || v.details || 'No advisory summary provided.').replace(/\s+/g, ' ').trim();
        const details = String(v.details || summary).trim();
        const refs = Array.isArray(v.references) ? v.references.map((r) => r && r.url).filter(Boolean) : [];
        const vector = Array.isArray(v.severity) && v.severity[0] ? String(v.severity[0].score || '') : '';

        if (severity === 'critical') criticalCount += 1;
        else if (severity === 'high') highCount += 1;
        else if (severity === 'moderate') moderateCount += 1;
        else lowCount += 1;
        if (fixable) fixableCount += 1;

        const isHotspot = severity === 'critical' || severity === 'high' || (cvss !== null && cvss >= 7.0);
        const pkgKey = `${ecosystem}:${pkgName}@${pkgVersion}`;
        pkgCounts.set(pkgKey, (pkgCounts.get(pkgKey) || 0) + 1);
        lockfileCounts.set(srcPath, (lockfileCounts.get(srcPath) || 0) + 1);

        if (!ecosystems.has(ecosystem)) {
          ecosystems.set(ecosystem, { name: ecosystem, count: 0, critical: 0, warnings: 0, fixable: 0 });
        }
        const eco = ecosystems.get(ecosystem);
        eco.count += 1;
        if (severity === 'critical' || severity === 'high') eco.critical += 1;
        else eco.warnings += 1;
        if (fixable) eco.fixable += 1;

        rows.push({
          index: rows.length,
          id,
          name: cve ? `${id} (${cve})` : id,
          cve,
          aliases,
          pkgName,
          pkgVersion,
          packageSpec: `${pkgName}@${pkgVersion}`,
          ecosystem,
          path: srcPath,
          sourceType: srcType,
          scope: `${pkgName}@${pkgVersion}`,
          severity,
          badge,
          cvss: cvss !== null ? cvss.toFixed(1) : '',
          cvssNum: cvss,
          vector,
          fixedVersions,
          fixedDisplay: fixable ? fixedVersions.join(', ') : 'No fix listed',
          fixable,
          kind: isHotspot ? 'hotspot' : 'advisory',
          recordType: fixable ? 'fixable' : 'unfixed',
          errorCount: severity === 'critical' || severity === 'high' ? 1 : 0,
          warningCount: severity === 'moderate' ? 1 : 0,
          summary,
          details,
          references: refs,
          published: String(v.published || ''),
          modified: String(v.modified || ''),
        });
      }
    }
  }

  rows.sort((a, b) => {
    const rDiff = (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0);
    if (rDiff !== 0) return rDiff;
    const cDiff = (b.cvssNum || 0) - (a.cvssNum || 0);
    if (cDiff !== 0) return cDiff;
    return a.id.localeCompare(b.id);
  });
  rows.forEach((r, i) => { r.index = i; });

  const hotspots = rows.filter((r) => r.kind === 'hotspot');
  const categories = Array.from(ecosystems.values()).sort((a, b) => b.critical - a.critical || b.count - a.count || a.name.localeCompare(b.name));

  const findings = [];
  if (criticalCount > 0) {
    findings.push({
      code: 'CRITICAL_VULNERABILITIES',
      severity: 'error',
      message: `${criticalCount} critical-severity OSV advisories require immediate patching or mitigation.`,
    });
  }
  if (highCount > 0) {
    findings.push({
      code: 'HIGH_CVSS_EXPOSURES',
      severity: 'error',
      message: `${highCount} high-severity advisories (CVSS 7.0+) were detected across scanned dependencies.`,
    });
  }
  if (fixableCount > 0) {
    findings.push({
      code: 'FIXABLE_UPGRADES_AVAILABLE',
      severity: 'warning',
      message: `${fixableCount} of ${rows.length} vulnerabilities already list a fixed release version.`,
    });
  }
  const multiCvePkgs = Array.from(pkgCounts.entries()).filter(([, c]) => c >= 2).sort((a, b) => b[1] - a[1]);
  if (multiCvePkgs.length > 0) {
    findings.push({
      code: 'MULTI_CVE_PACKAGES',
      severity: 'warning',
      message: `${multiCvePkgs.length} package(s) carry multiple advisories, led by ${multiCvePkgs[0][0]} (${multiCvePkgs[0][1]}).`,
    });
  }
  const topLock = Array.from(lockfileCounts.entries()).sort((a, b) => b[1] - a[1])[0];
  if (topLock && topLock[1] >= 3) {
    findings.push({
      code: 'LOCKFILE_CONCENTRATION',
      severity: 'warning',
      message: `${topLock[0]} accounts for ${topLock[1]} of ${rows.length} reported vulnerabilities.`,
    });
  }

  const meta = {
    issueCount: rows.length,
    criticalCount,
    highCount,
    moderateCount,
    lowCount,
    fixableCount,
    packageCount: pkgCounts.size,
    lockfileCount: lockfiles.size,
    ecosystemCount: categories.length,
  };

  const stats = {
    rowCount: rows.length,
    hotspotCount: hotspots.length,
    categoryCount: categories.length,
    findingErrors: findings.filter((f) => f.severity === 'error').length,
    findingWarnings: findings.filter((f) => f.severity === 'warning').length,
  };

  return { fileName, totalLines, meta, stats, rows, hotspots, categories, findings };
}

function buildAuditMarkdown(entries) {
  const lines = ['# OSV-Scanner Supply-Chain Security Audit', ''];
  let totalVulns = 0;
  let totalCrit = 0;
  let totalHigh = 0;
  let totalFix = 0;
  for (const e of entries) {
    totalVulns += e.parsed.meta.issueCount;
    totalCrit += e.parsed.meta.criticalCount;
    totalHigh += e.parsed.meta.highCount;
    totalFix += e.parsed.meta.fixableCount;
  }
  lines.push(`Reports audited: ${entries.length}`);
  lines.push(`Total vulnerabilities: ${totalVulns} (Critical: ${totalCrit}, High: ${totalHigh}, Fixable: ${totalFix})`);
  lines.push('');

  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`);
    lines.push('');
    lines.push(`- Vulnerabilities: ${parsed.meta.issueCount}`);
    lines.push(`- Critical / High: ${parsed.meta.criticalCount} / ${parsed.meta.highCount}`);
    lines.push(`- Fixable upgrades: ${parsed.meta.fixableCount}`);
    lines.push(`- Affected packages: ${parsed.meta.packageCount} across ${parsed.meta.ecosystemCount} ecosystem(s)`);
    lines.push('');
    if (parsed.findings.length) {
      lines.push('### Audit findings');
      for (const f of parsed.findings) lines.push(`- [${f.code}] ${f.message}`);
      lines.push('');
    }
    if (parsed.hotspots.length) {
      lines.push('### Critical and high hotspots');
      lines.push('| Severity | Advisory | Package | Ecosystem | Fixed Version | Lockfile |');
      lines.push('| --- | --- | --- | --- | --- | --- |');
      for (const h of parsed.hotspots.slice(0, 25)) {
        lines.push(`| ${h.badge} | ${h.name} | ${h.packageSpec} | ${h.ecosystem} | ${h.fixedDisplay} | ${h.path} |`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function rowKey(r) {
  return `${r.id}::${r.ecosystem}::${r.pkgName}::${r.path}`;
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.rows.map((r) => [rowKey(r), r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [rowKey(r), r]));

  const added = [];
  const resolved = [];
  const persisting = [];
  for (const [k, r] of rightMap.entries()) {
    if (!leftMap.has(k)) added.push(r);
    else persisting.push(r);
  }
  for (const [k, r] of leftMap.entries()) {
    if (!rightMap.has(k)) resolved.push(r);
  }

  const lines = [
    '# OSV-Scanner Report Diff',
    '',
    `Baseline: ${leftName} (${leftParsed.meta.issueCount} vulnerabilities, ${leftParsed.meta.criticalCount} critical, ${leftParsed.meta.highCount} high)`,
    `Comparison: ${rightName} (${rightParsed.meta.issueCount} vulnerabilities, ${rightParsed.meta.criticalCount} critical, ${rightParsed.meta.highCount} high)`,
    '',
    `- Newly introduced: ${added.length}`,
    `- Resolved: ${resolved.length}`,
    `- Persisting: ${persisting.length}`,
    '',
  ];
  if (added.length) {
    lines.push('## Newly introduced vulnerabilities');
    for (const r of added) lines.push(`- [${r.badge}] ${r.name} in ${r.packageSpec} (${r.ecosystem}, ${r.path}) - fixed: ${r.fixedDisplay}`);
    lines.push('');
  }
  if (resolved.length) {
    lines.push('## Resolved vulnerabilities');
    for (const r of resolved) lines.push(`- [${r.badge}] ${r.name} in ${r.packageSpec} (${r.ecosystem}, ${r.path})`);
    lines.push('');
  }
  if (persisting.length) {
    lines.push('## Persisting vulnerabilities');
    for (const r of persisting.slice(0, 30)) lines.push(`- [${r.badge}] ${r.name} in ${r.packageSpec} (${r.ecosystem}) - fixed: ${r.fixedDisplay}`);
    lines.push('');
  }
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# OSV-Scanner Vulnerability Inventory (${fileName})`,
    '',
    '| Badge | Severity | CVSS | Advisory | CVE | Ecosystem | Package | Fixed Version | Lockfile | Summary |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.badge} | ${r.severity} | ${r.cvss || '-'} | ${r.id} | ${r.cve || '-'} | ${r.ecosystem} | ${r.packageSpec} | ${r.fixedDisplay} | ${r.path} | ${r.summary.replace(/\|/g, '/')} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = 'badge,severity,cvss,advisory,cve,ecosystem,package,version,fixed_version,lockfile,summary';
  const body = parsed.rows.map((r) => [
    r.badge, r.severity, r.cvss, r.id, r.cve, r.ecosystem, r.pkgName, r.pkgVersion, r.fixedDisplay, r.path, r.summary,
  ].map(csvEscape).join(','));
  return [header, ...body].join('\n') + '\n';
}

module.exports = {
  parseOsvScanner,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
