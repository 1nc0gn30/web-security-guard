import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const GuardShare = require('../public/guard_share.js');

test('isValidTarget accepts http(s) URLs, rejects junk', () => {
  assert.equal(GuardShare.isValidTarget('https://example.com'), true);
  assert.equal(GuardShare.isValidTarget('http://localhost:8080/path'), true);
  assert.equal(GuardShare.isValidTarget('https://google.com/search?q=x'), true);
  assert.equal(GuardShare.isValidTarget('ftp://example.com'), false);
  assert.equal(GuardShare.isValidTarget('https://user:pass@example.com'), false);
  assert.equal(GuardShare.isValidTarget('https://exa mple.com'), false);
  assert.equal(GuardShare.isValidTarget('not a url'), false);
  assert.equal(GuardShare.isValidTarget(''), false);
  assert.equal(GuardShare.isValidTarget(null), false);
  assert.equal(GuardShare.isValidTarget('https://' + 'a'.repeat(250) + '.com'), false);
});

test('parseGuardView reads tab+target, drops invalid', () => {
  assert.deepEqual(
    GuardShare.parseGuardView('?tab=tab-csp&target=' + encodeURIComponent('https://example.com')),
    { tab: 'tab-csp', target: 'https://example.com' }
  );
  assert.equal(GuardShare.parseGuardView('?tab=tab-evil&target=notaurl'), null);
  assert.deepEqual(GuardShare.parseGuardView('?tab=tab-mcp'), { tab: 'tab-mcp' });
  assert.equal(GuardShare.parseGuardView(''), null);
});

test('buildGuardQuery round-trips through parseGuardView', () => {
  const o = { tab: 'tab-ssl', target: 'https://github.com' };
  assert.deepEqual(GuardShare.parseGuardView(GuardShare.buildGuardQuery(o)), o);
});

test('buildGuardQuery drops invalid values silently', () => {
  assert.equal(GuardShare.buildGuardQuery({ tab: 'nope', target: 'bad' }), '');
  assert.ok(GuardShare.buildGuardQuery({ tab: 'tab-diff' }).includes('tab=tab-diff'));
});

test('TABS matches the eight studio tabs', () => {
  assert.deepEqual(GuardShare.TABS, ['tab-auditor', 'tab-ssl', 'tab-diff', 'tab-patcher', 'tab-csp', 'tab-sri', 'tab-wcag', 'tab-mcp']);
});
