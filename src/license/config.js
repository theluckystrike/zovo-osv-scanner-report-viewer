'use strict';
// Zovo Pro config for OSV-Scanner Report Viewer.
module.exports = {
  "gumroad_pro": "",
  "gumroad_pro_url": "",
  "gumroad_team": "",
  "pro_extensions": 22,
  "card_buy_url": "https://license.zovo.one/buy/zovo-pro",
  "listing": "osvscanner",
  "pro_info": {
    "triesKey": "zovoOsvScanner.proTrial",
    "tools": [
      {
        "id": "auditOsvScanner",
        "title": "Audit OSV-Scanner vulnerability report",
        "line": "Generates a Markdown supply-chain security audit covering critical CVEs, fixable upgrades, affected ecosystems, and hotspot packages for one report or a folder."
      },
      {
        "id": "diffOsvScanner",
        "title": "Compare two OSV-Scanner reports",
        "line": "Compares two OSV-Scanner JSON reports in Markdown to isolate newly introduced vulnerabilities, patched advisories, and persisting exposures."
      },
      {
        "id": "exportOsvScannerInventory",
        "title": "Export OSV-Scanner vulnerability inventory",
        "line": "Writes Markdown and CSV inventories of OSV advisories, CVE aliases, affected packages, fixed versions, and lockfile paths locally."
      }
    ]
  }
};
