# OSV-Scanner Report Viewer

Inspect `osv-scanner --format json` vulnerability reports locally with zero network calls. Works 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Running `osv-scanner scan --format json` across Go, Python, Java, Rust, and npm lockfiles writes a nested JSON artifact full of advisory arrays, range events, and CVSS strings. Reading raw JSON slows down dependency triage. This viewer parses OSV-Scanner JSON in pure JavaScript and ranks critical CVEs, fixable package upgrades, and lockfile hotspots right in your editor. Your dependency manifests never leave your machine.

![OSV-Scanner Report Viewer showing critical CVEs, fixable upgrades, affected packages, and lockfile exposures](https://github.com/theluckystrike/zovo-osv-scanner-report-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- OSV-Scanner JSON reports saved as `osv-scanner.json`, `osv-report.json`, `*.osv.json`, or `*.osv-scanner.json`.
- Any OSV-Scanner `.json` output via right-click Open in OSV-Scanner Report Viewer.

## The free part

- Summary bar displays total vulnerabilities, critical and high counts, fixable upgrades, affected packages, and scanned lockfiles.
- Vulnerabilities table ranks every advisory with severity badges (`CRIT`, `HIGH`, `WARN`, `INFO`), OSV and CVE IDs, package version, fixed release, and summary.
- Hotspots view isolates critical and high CVSS advisories so urgent supply-chain blockers sit at the top.
- Registries view groups findings across Go, PyPI, Maven, crates.io, npm, RubyGems, and Packagist with fixable counts.
- Findings view flags critical exposures, available upgrades, multi-CVE packages, and concentrated lockfiles.

## The Pro tools, with 1 free try

Pro adds audit, diff, and export actions inside the viewer toolbar and Command Palette. Generate a Markdown supply-chain security audit for one report or a whole folder, compare two OSV-Scanner builds in Markdown to spot new CVEs and patched advisories, or export Markdown and CSV vulnerability inventories locally. Your first try of each Pro tool is free. One Zovo Pro key covers all 400+ offline extensions, $19 Personal or $59 Team of 5 (11.80 per seat) with a PDF receipt for company expense budgets (`https://license.zovo.one/buy`).

Open VSX / PayPal & Cards (29 USD one-time via GitHub Sponsors): https://github.com/sponsors/theluckystrike?frequency=one-time&amount=29

## Why not open osv-scanner.json as raw text

An OSV-Scanner JSON artifact buries critical `CVE` aliases and fixed release versions deep inside nested `affected[].ranges[].events[]` blocks. Opening it here puts critical CVEs, upgrade targets, and affected lockfiles in front of you right away.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-osv-scanner-report-viewer/](https://vscode.zovo.one/extensions/zovo-osv-scanner-report-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [SBOM Viewer](https://open-vsx.org/extension/zovo/zovo-sbom-viewer)
- [Grype Report Viewer](https://open-vsx.org/extension/zovo/zovo-grype-report-viewer)
- [Trivy & OPA Policy Viewer](https://open-vsx.org/extension/zovo/zovo-trivy-opa-policy-viewer)
