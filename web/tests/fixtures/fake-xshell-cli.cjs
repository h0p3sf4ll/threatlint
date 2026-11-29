'use strict';
// Stand-in for `threatlint detect-xshell fleet --collect-dir` in tests. Records what it received, then behaves per
// FAKE_XSHELL_MODE. It only writes collected input files and an index, as the real collect-only mode does.
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const value = flag => args[args.indexOf(flag) + 1];
const record = process.env.FAKE_XSHELL_RECORD;
const targets = JSON.parse(fs.readFileSync(value('--targets-file'), 'utf8'));
if (record) fs.writeFileSync(record, JSON.stringify({ args, targets, credentials: process.env.THREATLINT_XSHELL_CREDENTIALS }));
const mode = process.env.FAKE_XSHELL_MODE || 'ok';
const emit = event => process.stderr.write(`${JSON.stringify(event)}\n`);
if (mode === 'hang') { emit({ event: 'plan', total: 3 }); setInterval(() => {}, 1000); return; }
if (mode === 'fail') {
  const token = JSON.parse(process.env.THREATLINT_XSHELL_CREDENTIALS).connections[0].token;
  process.stderr.write(`Traceback: secret source line with ${token}\n`);
  emit({ event: 'error', error: `GitHub rejected credential ${token}` });
  process.exit(2);
}
const root = value('--collect-dir');
if (!root || !args.includes('--collect-dir')) { emit({ event: 'error', error: 'the Workbench must only collect' }); process.exit(2); }
emit({ event: 'plan', total: 2 });
process.stderr.write('free-form log line that must never be retained\n');
const web = { provider: 'github', organization: 'acme', project: '', repository: 'acme/web', branch: 'main', commit: 'a'.repeat(40), folder: 'github/acme/web/main',
  status: mode === 'empty' ? 'not-applicable' : 'collected', files: mode === 'empty' ? [] : ['package-lock.json', 'package.json'], skipped: [], notes: [] };
const api = { provider: 'github', organization: 'acme', project: '', repository: 'acme/api', branch: 'main', commit: '', folder: 'github/acme/api/main',
  status: 'error', files: [], skipped: [], notes: [], error: 'GitHub API returned 404' };
if (web.files.length) {
  const folder = path.join(root, 'github', 'acme', 'web', 'main');
  fs.mkdirSync(folder, { recursive: true });
  fs.writeFileSync(path.join(folder, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/next': { version: '15.1.0' } } }));
  fs.writeFileSync(path.join(folder, 'package.json'), '{"dependencies":{"next":"15.1.0"}}');
  fs.writeFileSync(path.join(folder, '.threatlint-tree.txt'), 'app/page.tsx\npackage-lock.json\npackage.json\n');
}
emit({ event: 'target', index: 1, total: 2, provider: 'github', repository: 'acme/web', branch: 'main', status: web.status });
emit({ event: 'target', index: 2, total: 2, provider: 'github', repository: 'acme/api', branch: 'main', status: 'error' });
const index = { schema: 'threatlint.detect-xshell.collection/v1', generated: '2026-11-29T00:00:00Z',
  summary: { targets: 2, collected: web.files.length ? 1 : 0, notApplicable: web.files.length ? 0 : 1, errors: 1, files: web.files.length, bytes: 120 },
  results: [web, api], notes: [] };
fs.writeFileSync(path.join(root, 'index.json'), JSON.stringify(index));
fs.writeFileSync(value('--output'), JSON.stringify(index));
emit({ event: 'done' });
