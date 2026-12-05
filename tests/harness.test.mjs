// tests/harness.test.mjs - cli81: `trooth harness`, the frozen measurement harnesses.
// A manifest's SHA-256 over canonical JSON is its version. A run sends its one POST only with an approval signed by
// the approver key the manifest file names, for that exact version and those exact arguments, used once, and it
// carries an Idempotency-Key. Show, list, keygen, approve and kappa make no network call; status is one GET. The
// manifests here are made up (tests/fixtures/harness): Trooth's real ones are private.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { APPROVER_KEY_PRINTED, approvalProblem, approverKeyPath, canonical, dashboardOnly, cohenKappa, digestOf, estimate, harnessMain, kappaReport, loadManifests, makeApproval, manifestProblems, newApproverKey, parseCsv, versionOf } from '../bin/lib/harness.mjs';

const BIN = new URL('../bin/trooth.mjs', import.meta.url).pathname;
const FIXTURE = new URL('./fixtures/harness/manifests.json', import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), 'harness-'));
const KEY = newApproverKey();
const OTHER = newApproverKey();
writeFileSync(join(dir, 'approver.pem'), KEY.privatePem);
writeFileSync(join(dir, 'other.pem'), OTHER.privatePem);
const BODY = JSON.stringify({ items: [{ name: 'example', group: 'a', questions: ['What is the support email?'] }] });
writeFileSync(join(dir, 'body.json'), BODY);
const fixture = JSON.parse(readFileSync(FIXTURE, 'utf8'));
fixture.approver_public_key = KEY.publicB64;
fixture.harnesses.find((h) => h.id === 'beta').routes.run.body_sha256 = createHash('sha256').update(BODY).digest('hex');
const MANIFESTS = join(dir, 'manifests.json');
writeFileSync(MANIFESTS, JSON.stringify(fixture));
const H = (id) => fixture.harnesses.find((h) => h.id === id);
const M = ['--manifests', MANIFESTS];
let n = 0;
const approvalFile = (h, args = {}, pem = KEY.privatePem, opts = {}) => { const f = join(dir, `a${n++}.json`); writeFileSync(f, JSON.stringify(makeApproval(h, args, pem, opts))); return f; };

const run = (args, env = {}) => new Promise((resolve) => {
  const p = spawn(process.execPath, [BIN, ...args], { env: { PATH: process.env.PATH, TROOTH_CONFIG_DIR: env.TROOTH_CONFIG_DIR || mkdtempSync(join(tmpdir(), 'trooth-')), TROOTH_NO_UPDATE_NOTIFIER: '1', CI: '1', TROOTH_KEYCHAIN: 'memory', ...env } });
  let out = '', err = '';
  p.stdout.on('data', (d) => (out += d));
  p.stderr.on('data', (d) => (err += d));
  p.on('close', (code) => resolve({ code, out, err }));
});
async function recorder() {
  const hits = [];
  const s = http.createServer((req, res) => { let b = ''; req.on('data', (d) => (b += d)); req.on('end', () => { hits.push({ method: req.method, url: req.url, body: b, auth: req.headers.authorization || '', idem: req.headers['idempotency-key'] || '', approval: req.headers['trooth-harness-approval'] || '' }); res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}'); }); });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${s.address().port}`, hits, close: () => { s.closeAllConnections(); s.close(); } };
}
const mkio = () => { const o = { lines: [], errs: [], json: null }; return { o, io: { out: (l) => o.lines.push(l), errLine: (l) => o.errs.push(l), emitJson: (j) => (o.json = j), asJson: false } }; };
const stub = () => { const calls = []; const env = { TROOTH_CONFIG_DIR: mkdtempSync(join(tmpdir(), 'cfg-')) }; return { calls, deps: { env, request: async (m, p, b, opts) => { calls.push({ m, p, b, opts }); return 0; } } }; };

test('cli81: canonical JSON sorts keys at every depth; a changed price is a new version', () => {
  assert.equal(canonical({ b: 1, a: { d: [2, { f: 1, e: 0 }], c: null } }), '{"a":{"c":null,"d":[2,{"e":0,"f":1}]},"b":1}');
  const h = H('alpha');
  assert.equal(digestOf(Object.fromEntries(Object.entries(h).reverse())), digestOf(h));
  assert.match(versionOf(h), /^alpha-[0-9a-f]{16}$/);
  const changed = JSON.parse(JSON.stringify(h)); changed.cost.lines[0].usd_each = 0.11;
  assert.notEqual(versionOf(changed), versionOf(h));
});

test('cli81: the estimate: lines, subtotal, margin from the unrounded subtotal, each provider against its cap', () => {
  const e = estimate(H('alpha'));
  assert.deepEqual(e.lines.map((l) => l.usd), [100, 100, 10]);
  assert.equal(e.subtotal, 210);
  assert.equal(e.total, 252);
  assert.deepEqual(e.by_provider, { p: { subtotal: 110, with_margin: 132 }, q: { subtotal: 100, with_margin: 120 } });
  assert.deepEqual(e.over_caps, [{ provider: 'p', with_margin: 132, cap: 120 }], 'p is over its cap once the margin is added');
  assert.equal(estimate({ cost: { lines: [{ what: 'x', count: 3, usd_each: 0.335 }], margin: 0.5, prices_read: 'd' } }).total, 1.51, '1.005 x 1.5 = 1.5075, not 1.01 x 1.5');
});

test('cli81: a manifest file is checked before anything is shown', () => {
  assert.deepEqual(manifestProblems(fixture), []);
  assert.match(manifestProblems({}).join(), /no harnesses array/);
  const one = (run, extra = {}) => ({ ...extra, harnesses: [{ id: 'x', cost: { lines: [{ what: 'a', count: 1, usd_each: 1 }], margin: 0, prices_read: 'd' }, routes: { status: { method: 'GET', path: '/os/x' }, run } }] });
  assert.match(manifestProblems(one({ method: 'POST', path: 'https://elsewhere.example/y' })).join(), /POSTs under \/os\//);
  assert.match(manifestProblems(one({ method: 'POST', path: '/os/y', body: { round: 1 }, args: [{ flag: 'round', field: 'round' }] })).join(), /would change the frozen body field round/);
  assert.match(manifestProblems(one({ method: 'POST', path: '/os/y' }, { approver_public_key: 'bm90IGEga2V5' })).join(), /not an Ed25519 public key/);
  assert.match(loadManifests(join(dir, 'missing.json')).problem, /could not be read/);
});

test('cli81: an approval starts nothing unless it is signed by the named key, for this version and these arguments, unexpired', () => {
  const h = H('gamma');
  const args = { item_id: 'i1', mode: 'two' };
  const good = makeApproval(h, args, KEY.privatePem);
  assert.equal(approvalProblem(fixture, h, good, args), null);
  assert.match(approvalProblem(fixture, h, makeApproval(h, args, OTHER.privatePem), args), /not signed by the approver key/);
  assert.match(approvalProblem(fixture, h, { ...good, args: { item_id: 'i2', mode: 'two' } }, { item_id: 'i2', mode: 'two' }), /not signed by the approver key/, 'an edited approval');
  assert.match(approvalProblem(fixture, h, good, { item_id: 'i2', mode: 'two' }), /covers the arguments/);
  assert.match(approvalProblem(fixture, H('delta'), good, args), /for gamma, not delta/);
  const changed = JSON.parse(JSON.stringify(h)); changed.cost.lines[0].count = 41;
  assert.match(approvalProblem(fixture, changed, good, args), /needs a new approval/);
  assert.match(approvalProblem(fixture, h, makeApproval(h, args, KEY.privatePem, { hours: 1, now: Date.now() - 7_200_000 }), args), /expired/);
  assert.match(approvalProblem({ ...fixture, approver_public_key: undefined }, h, good, args), /no approver_public_key/);
});

test('cli81: run sends nothing without an approval, with a forged or stale one, or when the route is not built', async () => {
  for (const h of fixture.harnesses.filter((x) => x.routes.run.method === 'POST' && x.routes.run.started_from !== 'dashboard')) {
    const { o, io } = mkio(); const { calls, deps } = stub();
    assert.equal(await harnessMain(['run', h.id, ...M], io, deps), 3, `${h.id}: no approval`);
    assert.match(o.errs.join(), /approval needed: .* Nothing was sent/);
    assert.doesNotMatch(o.errs.join(), /--approval [^F]/, 'the refusal hands out nothing to run with');
    const extra = h.id === 'gamma' ? ['--item', 'i1', '--mode', 'one'] : [];
    const args = h.id === 'gamma' ? { item_id: 'i1', mode: 'one' } : {};
    assert.equal(await harnessMain(['run', h.id, ...M, ...extra, '--approval', approvalFile(h, args, OTHER.privatePem)], io, deps), 3, `${h.id}: another key`);
    assert.equal(calls.length, 0, `${h.id}: nothing was sent`);
  }
  const { o, io } = mkio(); const { calls, deps } = stub();
  assert.equal(await harnessMain(['run', 'alpha', ...M, '--approval', approvalFile(H('alpha'))], io, deps), 2);
  assert.match(o.errs.join(), /is not on the Semanto Worker .* Nothing was sent/);
  assert.equal(await harnessMain(['run', 'kap', ...M], io, deps), 2, 'a LOCAL harness runs on this machine');
  assert.equal(await harnessMain(['run', 'delta', ...M, '--approval=x'], io, deps), 2, 'a flag and its value are two words');
  assert.equal(calls.length, 0);
});

test('cli81: an approval starts one run, with its nonce as the Idempotency-Key; the arguments are the approved ones', async () => {
  const { o, io } = mkio(); const { calls, deps } = stub();
  const a = approvalFile(H('delta'));
  assert.equal(await harnessMain(['run', 'delta', ...M, '--approval', a], io, deps), 0);
  const nonce = JSON.parse(readFileSync(a, 'utf8')).nonce;
  assert.deepEqual(calls.map((c) => [c.m, c.p, c.b, c.opts.idempotencyKey, c.opts.startsRun]), [['POST', '/os/example/delta/run', { company: 'example' }, `harness-${nonce}`, true]]);
  // cli88: the run carries the approval itself, base64 of its JSON, in the header the Worker checks.
  assert.deepEqual(JSON.parse(Buffer.from(calls[0].opts.approvalHeader, 'base64').toString('utf8')), JSON.parse(readFileSync(a, 'utf8')));
  assert.equal(await harnessMain(['run', 'delta', ...M, '--approval', a], io, deps), 3, 'used once');
  assert.match(o.errs.join(), /each approval starts one run/);
  assert.equal(await harnessMain(['run', 'delta', ...M, '--approval', approvalFile(H('delta')), '--company', 'other'], io, deps), 3, 'an argument the approval does not cover');
  assert.equal(await harnessMain(['run', 'delta', ...M, '--approval', approvalFile(H('delta'), { company: 'other' }), '--company', 'other'], io, deps), 0);
  assert.deepEqual(calls[1].b, { company: 'other' });
  const g = stub();
  assert.equal(await harnessMain(['run', 'gamma', ...M, '--approval', approvalFile(H('gamma'), { item_id: 'i1', mode: 'two' })], io, g.deps), 2, 'its required arguments');
  assert.equal(await harnessMain(['run', 'gamma', ...M, '--approval', approvalFile(H('gamma'), { item_id: 'i1', mode: 'two' }), '--item', 'i1', '--mode', 'two'], io, g.deps), 0);
  assert.equal(g.calls[0].opts.personOnly, true, 'a person-only route');
  assert.equal(calls.length + g.calls.length, 3);
});

test('cli81: a frozen body file is sent only when its SHA-256 matches', async () => {
  const { o, io } = mkio(); const { calls, deps } = stub();
  assert.equal(await harnessMain(['run', 'beta', ...M, '--approval', approvalFile(H('beta'))], io, deps), 2, 'the body file is required');
  writeFileSync(join(dir, 'other-body.json'), BODY.replace('support', 'sales'));
  assert.equal(await harnessMain(['run', 'beta', ...M, '--approval', approvalFile(H('beta')), '--body', join(dir, 'other-body.json')], io, deps), 2);
  assert.match(o.errs.join(), /is not the frozen body/);
  assert.equal(await harnessMain(['run', 'beta', ...M, '--approval', approvalFile(H('beta')), '--body', join(dir, 'body.json')], io, deps), 0);
  assert.deepEqual(calls.map((c) => c.b), [JSON.parse(BODY)]);
});

test('cli81: keygen and approve: the approver signs with its private key; another key signs nothing', async () => {
  const { o, io } = mkio(); const { deps } = stub();
  const pk = join(dir, 'new.pem');
  assert.equal(await harnessMain(['keygen', '--out', pk], io, deps), 0);
  assert.match(o.lines.join(), /approver_public_key/);
  assert.equal(await harnessMain(['keygen', '--out', pk], io, deps), 2, 'never overwritten');
  const out = join(dir, 'approve-ok.json');
  assert.equal(await harnessMain(['approve', 'delta', ...M, '--key', join(dir, 'approver.pem'), '--out', out], io, deps), 0);
  assert.equal(approvalProblem(fixture, H('delta'), JSON.parse(readFileSync(out, 'utf8')), {}), null);
  const bad = join(dir, 'approve-bad.json');
  assert.equal(await harnessMain(['approve', 'delta', ...M, '--key', pk, '--out', bad], io, deps), 2);
  assert.equal(existsSync(bad), false);
  assert.equal(await harnessMain(['approve', 'gamma', ...M, '--key', join(dir, 'approver.pem'), '--out', join(dir, 'g.json'), '--item', 'i1', '--mode', 'three'], io, deps), 2, 'one_of');
});

test("cli81: Cohen's kappa: perfect agreement is 1, a textbook pair is 0.4, chance agreement is 0", () => {
  assert.equal(cohenKappa(['a', 'b', 'a'], ['a', 'b', 'a']), 1);
  const a = [...Array(25).fill('y'), ...Array(25).fill('n')];
  const b = [...Array(20).fill('y'), ...Array(5).fill('n'), ...Array(10).fill('y'), ...Array(15).fill('n')];
  assert.ok(Math.abs(cohenKappa(a, b) - 0.4) < 1e-9);
  assert.equal(cohenKappa(['y', 'n', 'y', 'n'], ['y', 'y', 'n', 'n']), 0);
  assert.equal(cohenKappa([], []), null);
});

test('cli81: the label file: quoted fields, short rows refused by line, unrounded kappa against the gate', () => {
  assert.deepEqual(parseCsv('﻿a,b\r\n"x, y","say ""hi"""\n\n').map((r) => r.cells), [['a', 'b'], ['x, y', 'say "hi"']]);
  const rows = ['item,arm,person,judge'];
  const L = ['right', 'wrong', 'not_attempted'];
  for (let i = 0; i < 200; i++) rows.push(`it${i},${i % 2 ? 'web' : 'web_and_tool'},${L[i % 3]},${L[i % 3]}`);
  const r = kappaReport(rows.join('\n'));
  assert.equal(r.overall.kappa_three_labels, 1);
  assert.equal(r.gate_met, true);
  assert.equal(r.bar_met, true);
  assert.equal(kappaReport(rows.slice(0, 51).join('\n')).gate_met, false, 'under 200 answers');
  assert.match(kappaReport('item,arm,person,judge\na,web,right,right\nb,web,wrong\n').problem, /line 3 has 3 fields/);
  assert.match(kappaReport('item,arm,person,judge\na,web,right,right\na,web,wrong,wrong').problem, /appears twice/);
  // kappa on wrong 0.6996 rounds to 0.7 but does not meet 0.7.
  const near = kappaReport('item,arm,person,judge\na,w,wrong,wrong\nb,w,right,right', { min: 1, gate: 1.0000001 });
  assert.equal(near.overall.kappa_wrong, 1);
  assert.equal(near.gate_met, false, 'the comparison is on the unrounded value');
  const off = kappaReport('item,arm,rule,cross\na,web,wrong,right\nb,web,right,right\nc,web,wrong,wrong\nd,web,not_attempted,not_attempted', { min: 1, a: 'rule', b: 'cross' });
  assert.equal(off.overall.b_right_a_wrong, 0.5, 'any two raters, named by column');
  assert.match(kappaReport('item,arm,person,judge\nx,web,right,maybe').problem, /one of right, wrong, not_attempted/);
});

test('cli81: the CLI: list and show make no call; status is one GET; a run is one POST with its Idempotency-Key; a spent approval sends nothing', async () => {
  const s = await recorder();
  try {
    const cfg = mkdtempSync(join(tmpdir(), 'trooth-'));
    const env = { TROOTH_API_BASE: s.url, TROOTH_SITE_BASE: s.url, TROOTH_SEMANTO_MCP: s.url, TROOTH_API_KEY: 'tsk_test', TROOTH_CONFIG_DIR: cfg };
    const none = await run(['harness'], env);
    assert.equal(none.code, 2);
    assert.match(none.err, /pass --manifests FILE/);
    const list = await run(['harness', ...M], env);
    assert.equal(list.code, 0);
    assert.match(list.out, /alpha .*\$252\.00  cannot start yet/);
    assert.match(list.out, /kap .*runs here/);
    const show = await run(['harness', 'show', 'alpha'], { ...env, TROOTH_HARNESS_MANIFESTS: MANIFESTS });
    assert.match(show.out, /over the cap: p with the margin is \$132\.00 against \$120\.00/);
    const nope = await run(['harness', 'run', 'delta', ...M], env);
    assert.equal(nope.code, 3);
    assert.equal(s.hits.length, 0, 'nothing reached the server');
    assert.equal((await run(['harness', 'status', 'delta', ...M], env)).code, 0);
    const a = approvalFile(H('delta'));
    assert.equal((await run(['harness', 'run', 'delta', ...M, '--approval', a], env)).code, 0);
    assert.equal((await run(['harness', 'run', 'delta', ...M, '--approval', a], env)).code, 3, 'spent');
    const nonce = JSON.parse(readFileSync(a, 'utf8')).nonce;
    assert.deepEqual(s.hits.map((h) => [h.method, h.url, h.auth, h.body, h.idem]), [['GET', '/os/example/delta', 'Bearer tsk_test', '', ''], ['POST', '/os/example/delta/run', 'Bearer tsk_test', '{"company":"example"}', `harness-${nonce}`]]);
    // cli88: the POST carries the approval file itself in Trooth-Harness-Approval; the status GET carries none.
    assert.equal(s.hits[0].approval, '');
    assert.deepEqual(JSON.parse(Buffer.from(s.hits[1].approval, 'base64').toString('utf8')), JSON.parse(readFileSync(a, 'utf8')));
    const person = await run(['harness', 'run', 'gamma', ...M, '--approval', approvalFile(H('gamma'), { item_id: 'i1', mode: 'one' }), '--item', 'i1', '--mode', 'one'], env);
    assert.equal(person.code, 2, 'a person-only route does not use TROOTH_API_KEY');
    assert.match(person.err, /this route is for a person/);
    assert.equal(s.hits.length, 2);
    const help = await run(['harness', '--help'], env);
    assert.match(help.out, /only with --approval FILE/);
  } finally { s.close(); }
});

test('cli81: a run that gets no answer says it may have started, and its approval stays spent', async () => {
  const s = http.createServer(() => { /* never answers */ });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${s.address().port}`;
  const timeoutFile = JSON.parse(JSON.stringify(fixture));
  timeoutFile.harnesses.find((h) => h.id === 'delta').routes.run.timeout_ms = 300;
  const tf = join(dir, 'timeout-manifests.json');
  writeFileSync(tf, JSON.stringify(timeoutFile));
  try {
    const env = { TROOTH_API_BASE: url, TROOTH_SITE_BASE: url, TROOTH_SEMANTO_MCP: url, TROOTH_API_KEY: 'tsk_test', TROOTH_CONFIG_DIR: mkdtempSync(join(tmpdir(), 'trooth-')) };
    const a = approvalFile(timeoutFile.harnesses.find((h) => h.id === 'delta'));
    const r = await run(['harness', 'run', 'delta', '--manifests', tf, '--approval', a], env);
    assert.equal(r.code, 4);
    assert.match(r.err, /may have started on the Worker/);
    assert.equal((await run(['harness', 'run', 'delta', '--manifests', tf, '--approval', a], env)).code, 3);
  } finally { s.closeAllConnections(); s.close(); }
});

test('cli83: the approver key lives at ~/.trooth-harness-approver.key: keygen writes it there, approve reads it there, and every printed command names it', async () => {
  const home = mkdtempSync(join(tmpdir(), 'home-'));
  const { o, io } = mkio(); const { deps } = stub(); deps.env.HOME = home;
  assert.equal(APPROVER_KEY_PRINTED, '~/.trooth-harness-approver.key');
  assert.equal(approverKeyPath({ HOME: home }), join(home, '.trooth-harness-approver.key'));
  assert.equal(await harnessMain(['keygen'], io, deps), 0);
  assert.ok(existsSync(join(home, '.trooth-harness-approver.key')), 'written to the default path');
  assert.equal(await harnessMain(['keygen'], io, deps), 2, 'never overwritten');
  // approve with no --key reads the default path: that key is not the fixture's approver, so it signs nothing
  const out = join(dir, 'approve-default.json');
  assert.equal(await harnessMain(['approve', 'delta', ...M, '--out', out], io, deps), 2);
  assert.equal(existsSync(out), false);
  // with the fixture's key copied to the default path, approve needs no --key
  const home2 = mkdtempSync(join(tmpdir(), 'home-'));
  writeFileSync(join(home2, '.trooth-harness-approver.key'), readFileSync(join(dir, 'approver.pem')), { mode: 0o600 });
  const s2 = stub(); s2.deps.env.HOME = home2;
  const out2 = join(dir, 'approve-default-ok.json');
  assert.equal(await harnessMain(['approve', 'delta', ...M, '--out', out2], io, s2.deps), 0);
  assert.equal(approvalProblem(fixture, H('delta'), JSON.parse(readFileSync(out2, 'utf8')), {}), null);
  // the printed commands
  const r = mkio();
  assert.equal(await harnessMain(['run', 'delta', ...M], r.io, stub().deps), 3);
  assert.match(r.o.errs.join('\n'), /trooth harness approve delta --manifests FILE --key ~\/\.trooth-harness-approver\.key --out APPROVAL_FILE/);
  const u = mkio();
  assert.equal(await harnessMain(['approve', 'delta', ...M], u.io, stub().deps), 2);
  assert.match(u.o.errs.join('\n'), /--key ~\/\.trooth-harness-approver\.key/);
  const sh = mkio();
  assert.equal(await harnessMain(['show', 'delta', ...M], sh.io, stub().deps), 0);
  assert.match(sh.o.lines.join('\n'), /--key ~\/\.trooth-harness-approver\.key/);
  assert.doesNotMatch(readFileSync(new URL('../docs/HARNESS.md', import.meta.url), 'utf8'), /\.trooth\/harness-approver/);
});

test('cli83: a harness started from the dashboard only is listed and shown, never approved or started here', async () => {
  assert.equal(dashboardOnly(H('eps')), true);
  assert.equal(dashboardOnly(H('gamma')), false);
  const l = mkio(); const { calls, deps } = stub();
  assert.equal(await harnessMain(['list', ...M], l.io, deps), 0);
  assert.match(l.o.lines.join('\n'), /eps .*dashboard only/);
  const sh = mkio();
  assert.equal(await harnessMain(['show', 'eps', ...M], sh.io, deps), 0);
  assert.match(sh.o.lines.join('\n'), /started from the dashboard only/);
  assert.match(sh.o.lines.join('\n'), /Started from the dashboard, never from this command/);
  const a = mkio();
  assert.equal(await harnessMain(['approve', 'eps', ...M, '--key', join(dir, 'approver.pem'), '--out', join(dir, 'eps.json')], a.io, deps), 2);
  assert.equal(existsSync(join(dir, 'eps.json')), false);
  const forged = makeApproval(H('eps'), { item_id: 'i1', mode: 'one' }, readFileSync(join(dir, 'approver.pem'), 'utf8'));
  const f = join(dir, 'eps-forged.json'); writeFileSync(f, JSON.stringify(forged));
  const r = mkio();
  assert.equal(await harnessMain(['run', 'eps', ...M, '--approval', f, '--item', 'i1', '--mode', 'one'], r.io, deps), 2);
  assert.match(r.o.errs.join('\n'), /dashboard only/);
  assert.equal(calls.length, 0, 'nothing was sent');
  const help = mkio();
  assert.match((await import('../bin/lib/harness.mjs')).HARNESS_HELP, /started only from the dashboard/);
});

test('cli88: approve refuses --hours over 72, which the Worker would refuse after the approval was spent here', async () => {
  const { o, io } = mkio(); const { deps } = stub();
  const out = join(dir, `long-${Date.now()}.json`);
  assert.equal(await harnessMain(['approve', 'delta', ...M, '--key', join(dir, 'approver.pem'), '--out', out, '--hours', '73'], io, deps), 2);
  assert.match(o.errs.join(), /--hours is 1 to 72/);
});

