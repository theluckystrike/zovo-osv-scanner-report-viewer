'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseOsvScanner,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/osvscanner');
const { OsvScannerViewModel } = require('../src/view');

const SAMPLE1 = path.join(__dirname, '..', 'samples', 'platform_deps.osv.json');
const SAMPLE2 = path.join(__dirname, '..', 'samples', 'platform_deps_v2.osv.json');

test('parses OSV-Scanner JSON sample cleanly', () => {
  const parsed = parseOsvScanner(fs.readFileSync(SAMPLE1), 'platform_deps.osv.json');
  assert.equal(parsed.meta.issueCount, 7);
  assert.equal(parsed.meta.criticalCount, 1);
  assert.equal(parsed.meta.highCount, 3);
  assert.equal(parsed.meta.moderateCount, 2);
  assert.equal(parsed.meta.lowCount, 1);
  assert.equal(parsed.meta.fixableCount, 6);
  assert.equal(parsed.meta.lockfileCount, 4);
  assert.equal(parsed.meta.ecosystemCount, 4);
});

test('extracts CVE aliases, CVSS scores, and fixed versions', () => {
  const parsed = parseOsvScanner(fs.readFileSync(SAMPLE1), 'platform_deps.osv.json');
  const ssh = parsed.rows.find((r) => r.id === 'GO-2024-3321');
  assert.ok(ssh);
  assert.equal(ssh.cve, 'CVE-2024-45337');
  assert.equal(ssh.badge, 'CRIT');
  assert.equal(ssh.cvss, '9.1');
  assert.equal(ssh.fixedDisplay, '0.31.0');
  assert.equal(ssh.ecosystem, 'Go');
});

test('detects critical hotspots, multi-CVE packages, and lockfile concentration', () => {
  const parsed = parseOsvScanner(fs.readFileSync(SAMPLE1), 'platform_deps.osv.json');
  assert.equal(parsed.hotspots.length, 4);
  assert.ok(parsed.findings.some((f) => f.code === 'CRITICAL_VULNERABILITIES'));
  assert.ok(parsed.findings.some((f) => f.code === 'HIGH_CVSS_EXPOSURES'));
  assert.ok(parsed.findings.some((f) => f.code === 'FIXABLE_UPGRADES_AVAILABLE'));
  assert.ok(parsed.findings.some((f) => f.code === 'MULTI_CVE_PACKAGES'));
  assert.ok(parsed.findings.some((f) => f.code === 'LOCKFILE_CONCENTRATION'));
});

test('rejects empty or non-OSV JSON cleanly', () => {
  assert.throws(() => parseOsvScanner('', 'empty.json'), /empty/i);
  assert.throws(() => parseOsvScanner('{"foo":"bar"}', 'other.json'), /Unrecognized OSV-Scanner/i);
});

test('OsvScannerViewModel filters by kind and text and returns detail', () => {
  const parsed = parseOsvScanner(fs.readFileSync(SAMPLE1), 'platform_deps.osv.json');
  const vm = new OsvScannerViewModel(parsed, 'platform_deps.osv.json', 4096);
  assert.equal(vm.setFilter({ kind: 'critical', text: '' }), 1);
  assert.equal(vm.setFilter({ kind: 'unfixed', text: 'openssl' }), 1);
  const first = vm.rows(0, 1)[0];
  assert.ok(first);
  assert.equal(vm.detail(first.index).id, 'RUSTSEC-2024-0357');
});

test('builds Markdown security audit report', () => {
  const parsed = parseOsvScanner(fs.readFileSync(SAMPLE1), 'platform_deps.osv.json');
  const md = buildAuditMarkdown([{ fileName: 'platform_deps.osv.json', parsed }]);
  assert.match(md, /OSV-Scanner Supply-Chain Security Audit/);
  assert.match(md, /GO-2024-3321/);
  assert.match(md, /CRITICAL_VULNERABILITIES/);
});

test('builds Markdown diff between v1 and v2 OSV-Scanner reports', () => {
  const p1 = parseOsvScanner(fs.readFileSync(SAMPLE1), 'platform_deps.osv.json');
  const p2 = parseOsvScanner(fs.readFileSync(SAMPLE2), 'platform_deps_v2.osv.json');
  const md = buildDiffMarkdown('platform_deps.osv.json', p1, 'platform_deps_v2.osv.json', p2);
  assert.match(md, /OSV-Scanner Report Diff/);
  assert.match(md, /GHSA-ccgv-vj62-xf9h/);
  assert.match(md, /GO-2024-3321/);
});

test('builds Markdown and CSV vulnerability inventories', () => {
  const parsed = parseOsvScanner(fs.readFileSync(SAMPLE1), 'platform_deps.osv.json');
  const md = buildInventoryMarkdown(parsed, 'platform_deps.osv.json');
  const csv = buildInventoryCsv(parsed);
  assert.match(md, /OSV-Scanner Vulnerability Inventory/);
  assert.match(csv, /^badge,severity,cvss,advisory,cve,ecosystem,package,version,fixed_version,lockfile,summary/);
  assert.match(csv, /CVE-2024-45337/);
});
