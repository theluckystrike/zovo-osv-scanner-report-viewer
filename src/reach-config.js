'use strict';
module.exports = {
  prefix: 'zovoOsvScanner',
  sku: 'zovo-pro',
  triesKey: 'zovoOsvScanner.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditOsvScanner', title: 'Audit OSV-Scanner vulnerability report', command: 'zovoOsvScanner.auditOsvScanner' },
    { id: 'diffOsvScanner', title: 'Compare two OSV-Scanner reports', command: 'zovoOsvScanner.diffOsvScanner' },
    { id: 'exportOsvScannerInventory', title: 'Export OSV-Scanner vulnerability inventory', command: 'zovoOsvScanner.exportOsvScannerInventory' },
  ],
};
