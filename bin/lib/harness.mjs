// bin/lib/harness.mjs - FROZEN MEASUREMENT HARNESSES, RUN WITH ONE COMMAND AND NEVER WITHOUT A SIGNED YES (cli81).
//
// A harness is a measurement Trooth runs on its own Semanto Worker. Its manifest says what it measures, the
// pre-registration it follows, the routes it drives, its sizes and its cost estimate, line by line. The manifest's
// SHA-256 over canonical JSON is its version. Trooth keeps its manifests with its private records; this package
// ships none, and the file is passed in.
//
// A run starts only with an approval: a small JSON file that names the harness, the manifest version, the exact
// arguments of the run, a one-time nonce and an expiry, signed with an Ed25519 key whose public half the manifest
// file names (approver_public_key). The approver signs it after reading the estimate; whoever holds only the
// manifest file cannot make one. Each approval starts one run: its nonce is recorded on this machine before the
// request is sent, and it is the request's Idempotency-Key, so a retry after a timeout is the same request.
//
//   trooth harness --manifests FILE                    each harness, its estimate and whether it can start yet
//   trooth harness show <id> --manifests FILE [--json] one manifest: digest and estimate line by line
//   trooth harness status <id> --manifests FILE        the harness's own read (one GET; no model is asked)
//   trooth harness keygen [--out FILE]                 an approver key: the private key to FILE (default ~/.trooth-harness-approver.key),
//                                                      the public key printed
//   trooth harness approve <id> --manifests FILE [--key FILE] --out FILE [--<arg> value] [--hours N]
//                                                      the approver's signed yes to this version, these arguments, once
//   trooth harness run <id> --manifests FILE --approval FILE [--body FILE]
//                                                      the one POST that starts paid asks on the Worker
//   trooth harness kappa --labels FILE [--a COL] [--b COL] [--min N] [--gate K] [--bar K]
//                                                      agreement between two raters' labels, on this machine
//
// TROOTH_HARNESS_MANIFESTS can stand for --manifests. Show, list, keygen, approve and kappa make no network call.
// Nothing here asks a model: a started harness asks inside the Worker, under the Worker's own spend caps. This is a
// gate in the client: a route called some other way (trooth api) is not gated here, which is why the Worker should
// check the same approval itself.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';

/** cli83: where the approver's private key is kept, and the path every printed command names. */
export const APPROVER_KEY_PRINTED = '~/.trooth-harness-approver.key';
export const approverKeyPath = (env = process.env) => join(env.HOME || homedir(), '.trooth-harness-approver.key');
/** cli83: a harness whose manifest says started_from "dashboard" is started only there, where the owner confirms it with the signing passkey. */
export const dashboardOnly = (h) => h.routes.run.started_from === 'dashboard';
const approveCommand = (h) => `trooth harness approve ${h.id} --manifests FILE --key ${APPROVER_KEY_PRINTED} --out APPROVAL_FILE`;

/** Canonical JSON: keys sorted at every depth, no whitespace. The digest is over these bytes. */
export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
export const digestOf = (m) => sha256(canonical(m));
/** The manifest version an approval names: the id and the first 16 hex characters of the digest. */
export const versionOf = (m) => `${m.id}-${digestOf(m).slice(0, 16)}`;

/** The problems with a manifest file, or none. Every harness needs an id, cost lines, a status read and a run. */
export function manifestProblems(file) {
  const out = [];
  const hs = file && Array.isArray(file.harnesses) ? file.harnesses : null;
  if (!hs || !hs.length) return ['the file has no harnesses array'];
  if (file.approver_public_key !== undefined) {
    try { publicKeyFrom(file.approver_public_key); } catch { out.push('approver_public_key is not an Ed25519 public key (base64 SPKI)'); }
  }
  const ids = new Set();
  for (const h of hs) {
    const at = h && h.id ? h.id : '(no id)';
    if (!h || !/^[a-z0-9]+$/.test(h.id || '')) out.push(`${at}: id is lowercase letters and digits`);
    if (h && ids.has(h.id)) out.push(`${at}: the id is used twice`);
    if (h) ids.add(h.id);
    if (!h || !h.cost || !Array.isArray(h.cost.lines) || !h.cost.lines.length) out.push(`${at}: cost.lines lists each kind of ask`);
    else for (const l of h.cost.lines) if (!Number.isInteger(l.count) || l.count < 0 || typeof l.usd_each !== 'number' || l.usd_each < 0 || !l.what) out.push(`${at}: each cost line has what, a whole count and usd_each`);
    if (!h || !h.cost || typeof h.cost.margin !== 'number' || !h.cost.prices_read) out.push(`${at}: cost has margin and prices_read`);
    if (!h || !h.routes || !h.routes.status || !h.routes.run) out.push(`${at}: routes.status and routes.run`);
    else {
      if (h.routes.status.method !== 'GET' || !/^\/os\//.test(h.routes.status.path || '')) out.push(`${at}: the status read is a GET under /os/`);
      if (!['POST', 'LOCAL'].includes(h.routes.run.method)) out.push(`${at}: the run is a POST, or LOCAL`);
      if (h.routes.run.method === 'POST' && !/^\/os\//.test(h.routes.run.path || '')) out.push(`${at}: the run POSTs under /os/`);
      const frozen = h.routes.run.body && typeof h.routes.run.body === 'object' ? h.routes.run.body : {};
      for (const a of h.routes.run.args || []) if (a.field in frozen && !a.overridable) out.push(`${at}: --${a.flag} would change the frozen body field ${a.field}; mark it overridable or drop it`);
    }
  }
  return out;
}

export function loadManifests(path) {
  let file;
  try { file = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { return { problem: `${path} could not be read as JSON: ${e.message}` }; }
  const p = manifestProblems(file);
  return p.length ? { problem: p.join('; ') } : { file };
}

const cents = (x) => Math.round(x * 100) / 100;
/** The estimate: each line, the subtotal by provider and in all, the margin and the total, to the cent. */
export function estimate(h) {
  const lines = h.cost.lines.map((l) => ({ ...l, usd: cents(l.count * l.usd_each) }));
  const exact = h.cost.lines.reduce((a, l) => a + l.count * l.usd_each, 0);
  const by = {};
  for (const l of h.cost.lines) if (l.provider) by[l.provider] = (by[l.provider] || 0) + l.count * l.usd_each;
  const by_provider = Object.fromEntries(Object.entries(by).map(([k, v]) => [k, { subtotal: cents(v), with_margin: cents(v * (1 + h.cost.margin)) }]));
  const caps = h.cost.caps_usd || {};
  const over_caps = Object.entries(by_provider).filter(([k, v]) => caps[k] !== undefined && v.with_margin > caps[k]).map(([k, v]) => ({ provider: k, with_margin: v.with_margin, cap: caps[k] }));
  return { lines, subtotal: cents(exact), margin: h.cost.margin, total: cents(exact * (1 + h.cost.margin)), by_provider, caps_usd: caps, over_caps, prices_read: h.cost.prices_read };
}

// ------------------------------------------------------------------ approvals

function publicKeyFrom(b64) { return createPublicKey({ key: Buffer.from(String(b64), 'base64'), format: 'der', type: 'spki' }); }
const signedPart = (a) => ({ v: a.v, harness: a.harness, version: a.version, args: a.args, nonce: a.nonce, expires_at: a.expires_at });

/** A new approver key pair: the private key as PKCS8 PEM, the public key as base64 SPKI for approver_public_key. */
export function newApproverKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }), publicB64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') };
}

/** The approver's signed yes to one harness version, these exact arguments, once, until it expires. */
export function makeApproval(h, args, privatePem, { hours = 72, now = Date.now(), nonce = randomBytes(16).toString('hex') } = {}) {
  const a = { v: 1, harness: h.id, version: versionOf(h), args: args || {}, nonce, expires_at: new Date(now + hours * 3_600_000).toISOString() };
  const signature = sign(null, Buffer.from(canonical(signedPart(a))), createPrivateKey(privatePem)).toString('base64');
  return { ...a, signature };
}

/** Why an approval does not start this harness with these arguments now, or null when it does. */
export function approvalProblem(file, h, approval, args, now = Date.now()) {
  if (!file.approver_public_key) return 'the manifest file names no approver_public_key, so no run can be approved';
  if (!approval || approval.v !== 1 || typeof approval.signature !== 'string') return 'the approval file is not an approval';
  let ok = false;
  try { ok = verify(null, Buffer.from(canonical(signedPart(approval))), publicKeyFrom(file.approver_public_key), Buffer.from(approval.signature, 'base64')); } catch { ok = false; }
  if (!ok) return 'the approval is not signed by the approver key the manifest file names';
  if (approval.harness !== h.id) return `the approval is for ${approval.harness}, not ${h.id}`;
  if (approval.version !== versionOf(h)) return `the approval is for version ${approval.version}; the manifest is now ${versionOf(h)}, so it needs a new approval`;
  if (!(Date.parse(approval.expires_at) > now)) return `the approval expired at ${approval.expires_at}`;
  if (canonical(approval.args || {}) !== canonical(args || {})) return `the approval covers the arguments ${canonical(approval.args || {})}, not ${canonical(args || {})}`;
  return null;
}

function usedFile(env) {
  const base = env.TROOTH_CONFIG_DIR || join(env.XDG_CONFIG_HOME || join(env.HOME || '.', '.config'), 'trooth');
  return join(base, 'harness-approvals-used.json');
}
function usedNonces(env) { try { return JSON.parse(readFileSync(usedFile(env), 'utf8')); } catch { return {}; } }
function markUsed(env, nonce, what) {
  const f = usedFile(env);
  const used = usedNonces(env);
  used[nonce] = what;
  mkdirSync(dirname(f), { recursive: true, mode: 0o700 });
  writeFileSync(f, JSON.stringify(used, null, 2) + '\n', { mode: 0o600 });
}

// ------------------------------------------------------------------ agreement

/** CSV rows: commas, double-quoted fields with "" for a quote, CRLF or LF, a leading byte-order mark. */
export function parseCsv(text) {
  const s = String(text).replace(/^﻿/, '');
  const rows = []; let row = []; let f = ''; let q = false; let line = 1; let start = 1;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '"' && s[i + 1] === '"') { f += '"'; i++; } else if (c === '"') q = false; else { if (c === '\n') line++; f += c; }
      continue;
    }
    if (c === '"' && f === '') { q = true; continue; }
    if (c === ',') { row.push(f.trim()); f = ''; continue; }
    if (c === '\r') continue;
    if (c === '\n') { row.push(f.trim()); rows.push({ line: start, cells: row }); row = []; f = ''; line++; start = line; continue; }
    f += c;
  }
  if (f !== '' || row.length) { row.push(f.trim()); rows.push({ line: start, cells: row }); }
  return rows.filter((r) => !(r.cells.length === 1 && r.cells[0] === ''));
}

/** Cohen's kappa for two raters over the same items: (observed agreement - chance agreement) / (1 - chance). */
export function cohenKappa(a, b) {
  if (a.length !== b.length || !a.length) return null;
  const cats = [...new Set([...a, ...b])];
  const n = a.length;
  let agree = 0;
  for (let i = 0; i < n; i++) if (a[i] === b[i]) agree++;
  const po = agree / n;
  const pe = cats.reduce((s, c) => s + (a.filter((x) => x === c).length / n) * (b.filter((x) => x === c).length / n), 0);
  return pe === 1 ? 1 : (po - pe) / (1 - pe);
}

const r3 = (x) => (x === null ? null : Math.round(x * 1000) / 1000);

/**
 * Agreement from a label file: a header naming item, arm and the two raters' columns (person and judge unless --a
 * and --b name others), each label right, wrong or not_attempted. The gate and the bar compare unrounded kappa.
 */
export function kappaReport(csv, opts = {}) {
  const min = opts.min ?? 200, gate = opts.gate ?? 0.7, bar = opts.bar ?? 0.8, A = opts.a || 'person', B = opts.b || 'judge';
  const rows = parseCsv(csv);
  const head = (rows.shift() || { cells: [] }).cells;
  const col = (k) => head.indexOf(k);
  for (const k of ['item', 'arm', A, B]) if (col(k) < 0) return { problem: `the label file needs a header with item, arm, ${A} and ${B}; ${k} is missing` };
  const short = rows.find((r) => r.cells.length !== head.length);
  if (short) return { problem: `line ${short.line} has ${short.cells.length} fields, the header ${head.length}` };
  const allowed = new Set(['right', 'wrong', 'not_attempted']);
  const data = rows.map((r) => ({ line: r.line, item: r.cells[col('item')], arm: r.cells[col('arm')], a: r.cells[col(A)], b: r.cells[col(B)] }));
  const bad = data.find((r) => !allowed.has(r.a) || !allowed.has(r.b));
  if (bad) return { problem: `line ${bad.line} (item ${bad.item}): a label is one of right, wrong, not_attempted` };
  const dup = data.find((r, i) => data.findIndex((x) => x.item === r.item) !== i);
  if (dup) return { problem: `line ${dup.line}: item ${dup.item} appears twice` };
  const part = (rs) => {
    const k3 = cohenKappa(rs.map((r) => r.a), rs.map((r) => r.b));
    const kw = cohenKappa(rs.map((r) => r.a === 'wrong'), rs.map((r) => r.b === 'wrong'));
    const saidRight = rs.filter((r) => r.b === 'right');
    return { answers: rs.length, k3, kw, kappa_three_labels: r3(k3), kappa_wrong: r3(kw), b_right_a_wrong: saidRight.length ? r3(saidRight.filter((r) => r.a === 'wrong').length / saidRight.length) : null };
  };
  const strip = ({ k3, kw, ...rest }) => rest;
  const o = part(data);
  const arms = [...new Set(data.map((r) => r.arm))].sort().map((arm) => ({ arm, ...part(data.filter((r) => r.arm === arm)) }));
  const gateMet = o.answers >= min && o.kw !== null && o.kw >= gate;
  const barMet = o.k3 !== null && o.k3 >= bar && arms.every((x) => x.k3 !== null && x.k3 >= bar);
  return {
    raters: { a: A, b: B }, overall: strip(o), arms: arms.map(strip), min, gate, bar,
    gate_met: gateMet,
    gate_sentence: gateMet ? null : `${B} did not reach the gate against ${A} (kappa on wrong ${gate} on at least ${min} answers); the human-labeled sample is the primary data and the report says so.`,
    bar_met: barMet,
  };
}

// ------------------------------------------------------------------ the command

const usd = (n) => `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

function showText(h, est) {
  const out = [`${h.id}  ${(h.items || []).join(', ')}  ${h.title || ''}`.trim(), ''];
  if (h.measures) out.push(`Measures: ${h.measures}`);
  if (h.preregistration) out.push(`Pre-registration: ${h.preregistration.file}${h.preregistration.sha256 ? ` (sha256 ${h.preregistration.sha256})` : ''}`);
  out.push('', 'Estimate:');
  for (const l of est.lines) out.push(`  ${l.count.toLocaleString('en-US')} x ${usd(l.usd_each)}  ${usd(l.usd)}  ${l.what}`);
  out.push(`  subtotal ${usd(est.subtotal)}${est.margin ? `, with a ${Math.round(est.margin * 100)}% margin ${usd(est.total)}` : ''} (prices read ${est.prices_read})`);
  for (const [p, v] of Object.entries(est.by_provider)) out.push(`  ${p}: ${usd(v.subtotal)}, with the margin ${usd(v.with_margin)}${est.caps_usd[p] !== undefined ? `, cap ${usd(est.caps_usd[p])}` : ''}`);
  for (const [k, v] of Object.entries(est.caps_usd)) if (!est.by_provider[k]) out.push(`  cap ${k}: ${usd(v)}`);
  for (const o of est.over_caps) out.push(`  over the cap: ${o.provider} with the margin is ${usd(o.with_margin)} against ${usd(o.cap)}; the Worker stops at the cap`);
  if (h.cost.cap_note) out.push(`  ${h.cost.cap_note}`);
  const run = h.routes.run;
  out.push('', `Status: GET ${h.routes.status.path}`, `Run: ${run.method} ${run.path}${run.built === false ? `  (not on the Worker yet: ${run.owner || 'the Worker'})` : ''}`);
  if ((run.args || []).length) out.push(`  arguments: ${run.args.map((a) => `--${a.flag}${a.required ? '' : ' (optional)'}`).join(', ')}`);
  if (run.body_sha256 === null) out.push('  the body file it sends is not frozen in the manifest yet');
  if (dashboardOnly(h)) out.push('  started from the dashboard only: the owner confirms it there with the signing passkey, which this command cannot give');
  if (Array.isArray(h.before) && h.before.length) out.push('', 'Before it runs:', ...h.before.map((b) => `  - ${b}`));
  out.push('', `Version: ${versionOf(h)} (sha256 ${digestOf(h)})`, dashboardOnly(h) ? 'Started from the dashboard, never from this command.' : `A run needs the approver's signed approval of this version: ${approveCommand(h)}`);
  return out.join('\n');
}

export const HARNESS_HELP = "usage: trooth harness [show <id> | status <id> | approve <id> | run <id> | keygen | kappa] --manifests FILE [--json]\n\nThe frozen measurement harnesses Trooth runs on its Semanto Worker, each with its cost estimate. A run sends its one POST only with --approval FILE: the approver's Ed25519-signed yes to that exact manifest version and those arguments, used once. The approver's key is kept at ~/.trooth-harness-approver.key: keygen writes it there and approve reads it there unless --out or --key names another file. A harness whose manifest says started_from \"dashboard\" is started only from the dashboard, where the owner confirms it with the signing passkey; this command shows its estimate and status and never starts it. Show, keygen, approve and kappa make no network call; status is one GET. TROOTH_HARNESS_MANIFESTS can stand for --manifests.\nExit codes: 0 done; 2 refused, with the fix on stderr; 3 a person must approve the estimate first; 4 Trooth could not be reached (for a run: it may have started; read its status before anything else).";

function runArgs(h, flags) {
  const out = {};
  for (const a of h.routes.run.args || []) {
    const v = flags[a.flag];
    if (v === undefined || v === 'true') { if (a.required) return { problem: `${h.id} needs --${a.flag}${a.one_of ? ` (${a.one_of.join('|')})` : ''}` }; continue; }
    if (a.one_of && !a.one_of.includes(v)) return { problem: `--${a.flag} is one of ${a.one_of.join(', ')}` };
    out[a.field] = v;
  }
  return { args: out };
}

/**
 * The command. deps.request(method, path, body, opts) is the signed-in call to api.trooth.co (agent.mjs passes its
 * own); opts carries idempotencyKey, timeoutMs and personOnly. It is called only by status, and by a run whose
 * approval checks. deps.env defaults to process.env; deps.now to Date.now().
 */
export async function harnessMain(args, io, deps) {
  const env = deps.env || process.env;
  const now = deps.now ? deps.now() : Date.now();
  const flags = {}; const pos = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') { flags.json = true; continue; }
    if (a.startsWith('--') && a.includes('=')) { io.errLine(`error write ${a.split('=')[0]} and its value as two words`); return 2; }
    if (a.startsWith('--')) { flags[a.slice(2)] = args[i + 1] !== undefined && !args[i + 1].startsWith('--') ? args[++i] : 'true'; continue; }
    pos.push(a);
  }
  const json = flags.json || io.asJson;
  const sub = pos[0] || 'list';
  const val = (k) => (flags[k] && flags[k] !== 'true' ? flags[k] : null);

  if (sub === 'kappa') {
    if (!val('labels')) { io.errLine('error usage: trooth harness kappa --labels FILE (CSV: item, arm and two raters) [--a COL] [--b COL] [--min N] [--gate K] [--bar K]'); return 2; }
    let text;
    try { text = readFileSync(val('labels'), 'utf8'); } catch (e) { io.errLine(`error ${val('labels')} could not be read: ${e.message}`); return 2; }
    const num = (k) => (val(k) !== null ? Number(val(k)) : undefined);
    const r = kappaReport(text, { min: num('min'), gate: num('gate'), bar: num('bar'), a: val('a'), b: val('b') });
    if (r.problem) { io.errLine(`error ${r.problem}`); return 2; }
    if (json) io.emitJson(r);
    else {
      io.out(`answers ${r.overall.answers}; kappa three labels ${r.overall.kappa_three_labels}; kappa on wrong ${r.overall.kappa_wrong}; ${r.raters.b} right where ${r.raters.a} said wrong ${r.overall.b_right_a_wrong}`);
      for (const a of r.arms) io.out(`  ${a.arm}: answers ${a.answers}; kappa three labels ${a.kappa_three_labels}; kappa on wrong ${a.kappa_wrong}`);
      io.out(`gate ${r.gate_met ? 'met' : 'not met'}; bar ${r.bar_met ? 'met' : 'not met'}`);
      if (r.gate_sentence) io.out(r.gate_sentence);
    }
    return 0;
  }
  if (sub === 'keygen') {
    const out = val('out') || approverKeyPath(env);
    if (existsSync(out)) { io.errLine(`error ${out} exists; an approver key is never overwritten`); return 2; }
    const k = newApproverKey();
    writeFileSync(out, k.privatePem, { mode: 0o600, flag: 'wx' });
    if (json) io.emitJson({ private_key_file: out, approver_public_key: k.publicB64 });
    else io.out(`private key written to ${out} (mode 600). Put this in the manifest file as approver_public_key:\n${k.publicB64}`);
    return 0;
  }

  const path = val('manifests') || env.TROOTH_HARNESS_MANIFESTS;
  if (!path) { io.errLine("error pass --manifests FILE (or set TROOTH_HARNESS_MANIFESTS): the frozen manifests are kept with Trooth's records, not in this package."); return 2; }
  const loaded = loadManifests(path);
  if (loaded.problem) { io.errLine(`error the manifest file: ${loaded.problem}`); return 2; }
  const file = loaded.file;
  const all = file.harnesses;
  if (sub === 'list') {
    const rows = all.map((h) => ({ id: h.id, items: h.items || [], estimate_usd: estimate(h).total, can_start: h.routes.run.method === 'POST' && h.routes.run.built !== false && h.routes.run.body_sha256 !== null && !dashboardOnly(h), dashboard_only: dashboardOnly(h), version: versionOf(h) }));
    if (json) io.emitJson({ harnesses: rows, approver_key: !!file.approver_public_key });
    else {
      for (const r of rows) io.out(`${r.id.padEnd(6)} ${r.items.join(', ').padEnd(12)} ${usd(r.estimate_usd).padStart(10)}  ${r.can_start ? 'can start' : r.dashboard_only ? 'dashboard only' : all.find((h) => h.id === r.id).routes.run.method === 'LOCAL' ? 'runs here' : 'cannot start yet'}`);
      if (!file.approver_public_key) io.out('No approver key is named in the manifest file, so no run can be approved yet.');
    }
    return 0;
  }
  const h = all.find((x) => x.id === pos[1]);
  if (!h) { io.errLine(`error ${pos[1] ? `no harness ${pos[1]}` : 'name a harness'}: ${all.map((x) => x.id).join(', ')}`); return 2; }
  const est = estimate(h);
  if (sub === 'show') {
    if (json) io.emitJson({ ...h, digest: digestOf(h), version: versionOf(h), estimate: est });
    else io.out(showText(h, est));
    return 0;
  }
  if (sub === 'status') return deps.request('GET', h.routes.status.path, null, { personOnly: !!h.routes.run.person_only });
  if (sub === 'approve') {
    if (h.routes.run.method !== 'POST') { io.errLine(`error ${h.id} runs on this machine and needs no approval: ${h.routes.run.path}`); return 2; }
    if (dashboardOnly(h)) { io.errLine(`error ${h.id} is started from the dashboard only, where the owner confirms it with the signing passkey; there is nothing to sign here. Nothing was written.`); return 2; }
    const key = val('key') || approverKeyPath(env); const out = val('out');
    if (!out) { io.errLine(`error usage: ${approveCommand(h)} [--<arg> value] [--hours N]`); return 2; }
    const ra = runArgs(h, flags);
    if (ra.problem) { io.errLine(`error ${ra.problem}`); return 2; }
    // cli88: the Worker refuses an approval that lives longer than 72 hours, so one is never signed.
    if (val('hours') && !(Number(val('hours')) > 0 && Number(val('hours')) <= 72)) { io.errLine('error --hours is 1 to 72: the Worker refuses an approval that lives longer. Nothing was written.'); return 2; }
    let pem;
    try { pem = readFileSync(key, 'utf8'); } catch (e) { io.errLine(`error ${key} could not be read: ${e.message}`); return 2; }
    let approval;
    try { approval = makeApproval(h, ra.args, pem, { hours: val('hours') ? Number(val('hours')) : 72, now }); } catch (e) { io.errLine(`error the key could not sign: ${e.message}`); return 2; }
    if (approvalProblem(file, h, approval, ra.args, now)) { io.errLine('error this key is not the approver key the manifest file names; nothing was written'); return 2; }
    if (existsSync(out)) { io.errLine(`error ${out} exists; write each approval to a new file`); return 2; }
    writeFileSync(out, JSON.stringify(approval, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    io.out(`approved ${versionOf(h)} at ${usd(est.total)}${Object.keys(ra.args).length ? ` with ${canonical(ra.args)}` : ''}, once, until ${approval.expires_at}: ${out}`);
    return 0;
  }
  if (sub === 'run') {
    const run = h.routes.run;
    if (run.method === 'LOCAL') { io.errLine(`error ${h.id} runs on this machine: ${run.path}`); return 2; }
    if (dashboardOnly(h)) { io.errLine(`error ${h.id} is started from the dashboard only, where the owner confirms it with the signing passkey. Nothing was sent.`); return 2; }
    const ra = runArgs(h, flags);
    let approval = null;
    if (val('approval')) { try { approval = JSON.parse(readFileSync(val('approval'), 'utf8')); } catch (e) { io.errLine(`error the approval file could not be read: ${e.message}`); return 2; } }
    if (!approval) { io.errLine(`approval needed: ${h.id} is estimated at ${usd(est.total)} (prices read ${est.prices_read}). Nothing was sent. The approver reads \`trooth harness show ${h.id}\` and, to say yes, signs an approval with \`${approveCommand(h)}\`; then pass that file with --approval FILE.`); return 3; }
    if (ra.problem) { io.errLine(`error ${ra.problem}. Nothing was sent.`); return 2; }
    const why = approvalProblem(file, h, approval, ra.args, now);
    if (why) { io.errLine(`approval needed: ${why}. Nothing was sent.`); return 3; }
    if (usedNonces(env)[approval.nonce]) { io.errLine(`error this approval was used at ${usedNonces(env)[approval.nonce].at}; each approval starts one run. Read the status; a new run needs a new approval. Nothing was sent.`); return 3; }
    if (run.built === false) { io.errLine(`error ${h.id} cannot start yet: POST ${run.path} is not on the Semanto Worker (${run.owner || 'the Worker'}). Nothing was sent.`); return 2; }
    let body = run.body && typeof run.body === 'object' ? { ...run.body } : null;
    if (run.body_sha256 !== undefined) {
      if (run.body_sha256 === null) { io.errLine(`error ${h.id} sends a body file whose SHA-256 is not frozen in the manifest yet. Nothing was sent.`); return 2; }
      if (!val('body')) { io.errLine(`error ${h.id} sends its frozen body file: pass --body FILE. Nothing was sent.`); return 2; }
      let raw;
      try { raw = readFileSync(val('body'), 'utf8'); } catch (e) { io.errLine(`error ${val('body')} could not be read: ${e.message}`); return 2; }
      if (sha256(raw) !== run.body_sha256) { io.errLine(`error ${val('body')} is not the frozen body (its SHA-256 is ${sha256(raw)}, the manifest froze ${run.body_sha256}). Nothing was sent.`); return 2; }
      try { body = JSON.parse(raw); } catch (e) { io.errLine(`error ${val('body')} is not JSON: ${e.message}`); return 2; }
      if (Object.keys(ra.args).some((k) => k in body)) { io.errLine('error an argument would change the frozen body file. Nothing was sent.'); return 2; }
    }
    body = Object.keys(ra.args).length ? { ...(body || {}), ...ra.args } : body;
    // Recorded before the request: a run that times out cannot be started again with the same approval.
    markUsed(env, approval.nonce, { harness: h.id, version: versionOf(h), at: new Date(now).toISOString() });
    // cli88: the Worker checks the same approval on every harness start (Trooth-Harness-Approval, base64 of its JSON;
    // trooth-semanto-worker src/os/harness-approval.ts), so the run carries it; without it every start was refused.
    const approvalHeader = Buffer.from(JSON.stringify(approval), 'utf8').toString('base64');
    return deps.request('POST', run.path, body, { idempotencyKey: `harness-${approval.nonce}`, approvalHeader, timeoutMs: run.timeout_ms || 120_000, personOnly: !!run.person_only, startsRun: true });
  }
  io.errLine(`error unknown: trooth harness ${sub}. ${HARNESS_HELP.split('\n')[0]}`);
  return 2;
}
