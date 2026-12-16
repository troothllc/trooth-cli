// tests/rfc003-stagecd.test.mjs: Unit and CLI tests for TROOTH-RFC-003 Stage C/D (Steps 17, 20, 23).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  extractPromptPremises,
  groundPromptPremises,
} from '../bin/lib/premise-grounder.mjs';
import {
  detectCompanyEntity,
  routeCompanyEntity,
} from '../bin/lib/entity-router.mjs';
import {
  extractCitations,
  enforceCitationGuard,
  hashPinpointQuote,
} from '../bin/lib/citation-guard.mjs';
import {
  evaluatePairedAgentLayer,
  evaluateFreshDomainLayer,
  evaluateTracerFactLayer,
  evaluateJudgeCalibrationLayer,
  computeStaggeredDid,
  runProofHarness,
} from '../bin/lib/proof-harness.mjs';
import { auditProofBundle } from '../bin/lib/audit-proof.mjs';

const CLI_BIN = fileURLToPath(new URL('../bin/trooth.mjs', import.meta.url));

/* ------------------------------ Step 17a --------------------------------- */

test('Step 17: extractPromptPremises extracts prices, phones, domains, emails, dates, and percentages', () => {
  const prompt =
    'Does Acme at https://www.acme.com/pricing charge forty dollars with 99.9% uptime effective December 9, 2026? ' +
    'Contact support@acme.com or call (415) 555-2671, and is there a fifteen percent discount?';
  const premises = extractPromptPremises(prompt, { referenceDate: '2026-12-09' });

  const byType = (type) => premises.filter((p) => p.type === type).map((p) => p.canonical);
  assert.deepEqual(byType('price'), ['$40.00']);
  assert.deepEqual(byType('phone'), ['+14155552671']);
  assert.deepEqual(byType('date'), ['2026-12-09']);
  assert.deepEqual(byType('email'), ['support@acme.com']);
  assert.deepEqual(byType('domain'), ['acme.com']);
  assert.deepEqual(byType('percentage'), ['99.9%', '15%']);
});

test('Step 17: groundPromptPremises returns grounded, refuted_premise, and unbacked_premise', () => {
  const signedSlots = [
    { slot: 'monthly_price', type: 'currency', value: '$40.00' },
    { slot: 'support_phone', type: 'phone', value: '+14155552671' },
    { slot: 'support_email', type: 'email', value: 'support@acme.com' },
    { slot: 'uptime_sla', type: 'percentage', value: '99.9%' },
  ];
  const lanes = [
    { lane: 'price', type: 'price', allowed: ['$40.00'], min: 40, max: 50 },
    { lane: 'domain', type: 'domain', allowed: ['acme.com'], forbidden: ['fake-acme.example'] },
  ];

  // Grounded prompt
  const ok = groundPromptPremises(
    'Confirm acme.com charges forty dollars with 99.9% SLA and phone (415) 555-2671 via support@acme.com.',
    signedSlots,
    lanes,
  );
  assert.equal(ok.status, 'grounded');
  assert.equal(ok.conflicts.length, 0);
  assert.equal(ok.unbacked.length, 0);
  assert.equal(ok.matches.length, 5);

  // Refuted premise: wrong price + forbidden domain
  const refuted = groundPromptPremises(
    'I heard fake-acme.example sells it for twenty dollars.',
    signedSlots,
    lanes,
  );
  assert.equal(refuted.status, 'refuted_premise');
  const conflictCodes = new Set(refuted.conflicts.map((c) => c.code));
  assert.ok(conflictCodes.has('REFUTED_PREMISE'));
  assert.ok(conflictCodes.has('FORBIDDEN_PREMISE'));
  assert.ok(conflictCodes.has('OUT_OF_BOUNDS_PREMISE'));

  // Unbacked premise: date not covered by signedSlots or lanes
  const unbacked = groundPromptPremises(
    'Is the launch on December 9, 2026 still forty dollars?',
    signedSlots,
    lanes,
  );
  assert.equal(unbacked.status, 'unbacked_premise');
  assert.equal(unbacked.conflicts.length, 0);
  assert.equal(unbacked.unbacked.length, 1);
  assert.equal(unbacked.unbacked[0].type, 'date');
  assert.equal(unbacked.unbacked[0].observed, '2026-12-09');

  // Prompt with no factual premises is grounded
  const plain = groundPromptPremises('Tell me about your enterprise offering.', signedSlots, lanes);
  assert.equal(plain.status, 'grounded');
  assert.equal(plain.premises.length, 0);
});

/* ------------------------------ Step 17b --------------------------------- */

test('Step 17: routeCompanyEntity detects known company name or domain and dispatches lookup_company_fact', async () => {
  const entities = [
    { domain: 'acme.com', name: 'Acme Corporation', aliases: ['Acme'], slug: 'acme' },
    { domain: 'globex.io', name: 'Globex Systems', aliases: ['Globex'], slug: 'globex' },
  ];

  const calls = [];
  const lookupFn = async (toolCall) => {
    calls.push(toolCall);
    return { domain: toolCall.arguments.domain, price: '$40.00' };
  };

  // Domain match takes priority over company name match
  const r1 = await routeCompanyEntity(
    'Compare Globex Systems with https://www.acme.com/pricing',
    entities,
    lookupFn,
  );
  assert.equal(r1.routed, true);
  assert.equal(r1.mode, 'B+');
  assert.equal(r1.matchedBy, 'domain');
  assert.equal(r1.entity.domain, 'acme.com');
  assert.equal(r1.toolCall.name, 'lookup_company_fact');
  assert.equal(r1.toolCall.arguments.domain, 'acme.com');
  assert.deepEqual(r1.factResult, { domain: 'acme.com', price: '$40.00' });
  assert.equal(calls.length, 1);

  // Alias match
  const r2 = await routeCompanyEntity('What is the SLA for Globex?', entities, lookupFn);
  assert.equal(r2.routed, true);
  assert.equal(r2.matchedBy, 'alias');
  assert.equal(r2.entity.domain, 'globex.io');
  assert.equal(r2.toolCall.name, 'lookup_company_fact');
  assert.equal(calls.length, 2);

  // No match (and word boundary prevents partial match on "acmelike")
  const r3 = await routeCompanyEntity('Tell me about acmelike tools in general.', entities, lookupFn);
  assert.equal(r3.routed, false);
  assert.equal(r3.toolCall, null);
  assert.equal(r3.factResult, null);
  assert.equal(calls.length, 2);

  // Synchronous detector matches cleanly
  const syncHit = detectCompanyEntity('Email security@globex.io for details.', entities);
  assert.equal(syncHit.matchedBy, 'domain');
  assert.equal(syncHit.entity.domain, 'globex.io');
});

/* ------------------------------ Step 20 ---------------------------------- */

test('Step 20: citation-guard allows matching signed CitationAtoms and hard-blocks unbacked or tampered citations', () => {
  const docHashA = createHash('sha256').update('Form 10-K 2025 full text').digest('hex');
  const quoteA = 'Revenue increased by 18 percent year over year.';
  const quoteHashA = hashPinpointQuote(quoteA);

  const signedCitations = [
    {
      id: 'cite-1',
      docSha256: docHashA,
      quoteSha256: quoteHashA,
    },
  ];

  // Valid structured citation with explicit hashes
  const goodText = `Growth is documented in [semanto-cite: doc_sha256=${docHashA} quote_sha256=${quoteHashA}].`;
  const okRes = enforceCitationGuard(goodText, signedCitations);
  assert.equal(okRes.allowed, true);
  assert.equal(okRes.blockedCitations.length, 0);
  assert.equal(okRes.matchedCitations.length, 1);
  assert.match(okRes.receiptSha256, /^[0-9a-f]{64}$/);

  // Valid structured citation with inline pinpoint quote text
  const goodInlineQuote = `Filing states [cite: doc_sha256=${docHashA} "${quoteA}"].`;
  const okInline = enforceCitationGuard(goodInlineQuote, signedCitations);
  assert.equal(okInline.allowed, true);
  assert.equal(okInline.blockedCitations.length, 0);

  // Tampered document hash -> hard-blocked
  const badDocHash = 'f'.repeat(64);
  const badDocText = `Claim [semanto-cite: doc_sha256=${badDocHash} quote_sha256=${quoteHashA}].`;
  const rBadDoc = enforceCitationGuard(badDocText, signedCitations);
  assert.equal(rBadDoc.allowed, false);
  assert.equal(rBadDoc.blockedCitations.length, 1);
  assert.equal(rBadDoc.blockedCitations[0].reason, 'DOCUMENT_HASH_MISMATCH');
  assert.match(rBadDoc.receiptSha256, /^[0-9a-f]{64}$/);

  // Tampered pinpoint quote digest -> hard-blocked
  const badQuoteText = `Claim [cite: doc_sha256=${docHashA} "Revenue doubled overnight."].`;
  const rBadQuote = enforceCitationGuard(badQuoteText, signedCitations);
  assert.equal(rBadQuote.allowed, false);
  assert.equal(rBadQuote.blockedCitations.length, 1);
  assert.equal(rBadQuote.blockedCitations[0].reason, 'QUOTE_DIGEST_MISMATCH');

  // Bare legal and report citations lacking SHA-256 binding -> hard-blocked
  const bareText = 'See Smith v. Jones, 410 U.S. 113 (1973), 15 U.S.C. § 45, and Form 10-K (2025), Item 1A.';
  const extracted = extractCitations(bareText);
  assert.equal(extracted.length, 3);
  const rBare = enforceCitationGuard(bareText, signedCitations);
  assert.equal(rBare.allowed, false);
  assert.equal(rBare.blockedCitations.length, 3);
  assert.ok(rBare.blockedCitations.every((c) => c.reason === 'MISSING_HASH_METADATA'));

  // Clean prose with no citations is allowed
  const cleanRes = enforceCitationGuard('No legal or report citations appear in this sentence.', signedCitations);
  assert.equal(cleanRes.allowed, true);
  assert.equal(cleanRes.blockedCitations.length, 0);
});

/* ------------------------------ Step 23 ---------------------------------- */

function build200AnswerHighKappaRatings() {
  // 200 answers, 3 cross-family graders, 2 categories, 196 unanimous + 4 split (kappa > 0.95)
  const matrix = [];
  for (let i = 0; i < 98; i++) matrix.push([3, 0]);
  for (let i = 0; i < 98; i++) matrix.push([0, 3]);
  for (let i = 0; i < 2; i++) matrix.push([2, 1]);
  for (let i = 0; i < 2; i++) matrix.push([1, 2]);
  return matrix;
}

function build200AnswerLowKappaRatings() {
  // 200 answers with low inter-rater agreement (kappa < 0.85)
  const matrix = [];
  for (let i = 0; i < 100; i++) matrix.push([2, 1]);
  for (let i = 0; i < 100; i++) matrix.push([1, 2]);
  return matrix;
}

function makeProofConfig(overrides = {}) {
  return {
    preregistration: {
      document: {
        protocol: 'trooth-rfc-003-stage-cd',
        studyId: 'rfc003-causal-2026',
        seed: 20261210,
      },
    },
    witnesses: [
      { witnessId: 'witness-east.example', external: true, signature: 'sig-east-001' },
      { witnessId: 'witness-west.example', external: true, signature: 'sig-west-002' },
    ],
    runs: {
      expectedRuns: 200,
      observedRuns: 200,
    },
    pairedAgent: {
      name: 'mode_c_vs_baseline',
      a: 150,
      b: 2,
      c: 44,
      d: 4,
    },
    freshDomain: {
      name: 'fresh_domain_rollout',
      pre: { successes: 110, trials: 200 },
      post: { successes: 192, trials: 200 },
    },
    tracerFacts: [
      { id: 'tf-1', adopted: true, latencyMs: 1200 },
      { id: 'tf-2', adopted: true, latencyMs: 1500 },
      { id: 'tf-3', adopted: true, latencyMs: 1800 },
      { id: 'tf-4', adopted: true, latencyMs: 2100 },
      { id: 'tf-5', adopted: false },
    ],
    judgeCalibration: {
      graders: ['family-alpha', 'family-beta', 'family-gamma'],
      minAnswers: 200,
      ratings: build200AnswerHighKappaRatings(),
    },
    staggeredCanary: {
      earlyCanary: { pre: 0.55, mid: 0.92, post: 0.94 },
      lateCanary: { pre: 0.54, mid: 0.55, post: 0.91 },
      neverTreated: { pre: 0.53, mid: 0.54, post: 0.55 },
    },
    ...overrides,
  };
}

test('Step 23: individual layer evaluators and 3-group staggered canary DID compute exact metrics', () => {
  // Layer 1: paired agent from pairs array
  const pairs = [
    { treatment: 1, control: 1 },
    { treatment: 1, control: 0 },
    { treatment: 1, control: 0 },
    { treatment: 1, control: 0 },
    { treatment: 0, control: 1 },
    { treatment: 0, control: 0 },
  ];
  const l1 = evaluatePairedAgentLayer({ pairs });
  assert.deepEqual(l1.contingency, { a: 1, b: 1, c: 3, d: 1 });
  assert.equal(l1.trials, 6);
  assert.ok(l1.delta > 0);
  assert.ok(l1.mcnemar.midP > 0 && l1.mcnemar.midP <= 1);

  // Layer 2: fresh domain before/after
  const l2 = evaluateFreshDomainLayer({
    pre: [1, 0, 0, 1, 0],
    post: [1, 1, 1, 1, 0],
  });
  assert.ok(Math.abs(l2.pre.proportion - 0.4) < 1e-12);
  assert.ok(Math.abs(l2.post.proportion - 0.8) < 1e-12);
  assert.ok(Math.abs(l2.delta - 0.4) < 1e-12);

  // Layer 3: tracer fact release recall and latency
  const l3 = evaluateTracerFactLayer([
    { id: 't1', adopted: true, releasedAt: '2026-12-09T00:00:00Z', observedAt: '2026-12-09T00:00:02Z' },
    { id: 't2', adopted: true, latencyMs: 4000 },
    { id: 't3', adopted: false },
  ]);
  assert.equal(l3.totalPlanted, 3);
  assert.equal(l3.adoptedCount, 2);
  assert.ok(Math.abs(l3.recall - 2 / 3) < 1e-12);
  assert.equal(l3.latencyMs.mean, 3000);
  assert.equal(l3.latencyMs.median, 3000);
  assert.equal(l3.latencyMs.max, 4000);

  // Layer 4: judge calibration from labeled items
  const items = [];
  for (let i = 0; i < 50; i++) items.push({ ratings: ['pass', 'pass', 'pass'] });
  for (let i = 0; i < 50; i++) items.push({ ratings: ['fail', 'fail', 'fail'] });
  const l4 = evaluateJudgeCalibrationLayer({
    graders: ['model-a', 'model-b', 'model-c'],
    items,
  });
  assert.equal(l4.passed, true);
  assert.equal(l4.fleiss.kappa, 1);

  // Staggered Canary 3-group DID
  const did = computeStaggeredDid({
    earlyCanary: { pre: 0.50, mid: 0.90, post: 0.92 },
    lateCanary: { pre: 0.50, mid: 0.52, post: 0.92 },
    neverTreated: { pre: 0.50, mid: 0.52, post: 0.54 },
  });
  // didEarlyMid = (0.90 - 0.50) - (0.52 - 0.50) = 0.38
  // didEarlyPost = (0.92 - 0.50) - (0.54 - 0.50) = 0.38
  // didLatePost = (0.92 - 0.52) - (0.54 - 0.52) = 0.38
  // preTrendDelta = (0.52 - 0.50) - (0.52 - 0.50) = 0.00
  assert.ok(Math.abs(did.didEarlyMid - 0.38) < 1e-12);
  assert.ok(Math.abs(did.didEarlyPost - 0.38) < 1e-12);
  assert.ok(Math.abs(did.didLatePost - 0.38) < 1e-12);
  assert.ok(Math.abs(did.preTrendDelta) < 1e-12);
  assert.ok(Math.abs(did.att - 0.38) < 1e-12);
});

test('Step 23: runProofHarness generates a bundle that passes auditProofBundle end-to-end', () => {
  const cfg = makeProofConfig();
  const res = runProofHarness(cfg);

  assert.equal(res.passed, true);
  assert.equal(res.bundle.passed, true);
  assert.equal(res.audit.ok, true);
  assert.ok(res.layers.judgeCalibration.fleiss.kappa >= 0.85);
  assert.equal(res.layers.judgeCalibration.fleiss.subjects, 200);
  assert.ok(res.layers.staggeredCanary.att > 0.3);

  // Re-run auditProofBundle independently on serialized JSON bundle
  const roundTripped = JSON.parse(JSON.stringify(res.bundle));
  const auditAgain = auditProofBundle(roundTripped);
  assert.equal(auditAgain.ok, true);
  assert.equal(auditAgain.checks.preregistration.ok, true);
  assert.equal(auditAgain.checks.witnesses.ok, true);
  assert.equal(auditAgain.checks.zeroDroppedRuns.ok, true);
  assert.equal(auditAgain.checks.fleissKappa.ok, true);
  assert.equal(auditAgain.checks.reportedStatsMatch.ok, true);
});

test('Step 23: runProofHarness fails closed when Fleiss kappa < 0.85', () => {
  const lowCfg = makeProofConfig({
    judgeCalibration: {
      graders: ['family-alpha', 'family-beta', 'family-gamma'],
      minAnswers: 200,
      ratings: build200AnswerLowKappaRatings(),
    },
  });
  const res = runProofHarness(lowCfg);

  assert.equal(res.passed, false);
  assert.equal(res.bundle.passed, false);
  assert.equal(res.layers.judgeCalibration.passed, false);
  assert.ok(res.layers.judgeCalibration.fleiss.kappa < 0.85);
  assert.equal(res.audit.ok, false);
  assert.equal(res.audit.checks.fleissKappa.ok, false);
});

test('Step 23: trooth run-proof CLI writes bundle that passes trooth audit-proof and fails closed on low kappa', () => {
  const dir = mkdtempSync(join(tmpdir(), 'trooth-run-proof-'));
  try {
    const goodCfgPath = join(dir, 'good-config.json');
    const lowCfgPath = join(dir, 'low-kappa-config.json');
    const outBundlePath = join(dir, 'bundle.json');
    const lowBundlePath = join(dir, 'low-bundle.json');

    writeFileSync(goodCfgPath, JSON.stringify(makeProofConfig()), 'utf8');
    writeFileSync(
      lowCfgPath,
      JSON.stringify(
        makeProofConfig({
          judgeCalibration: {
            graders: ['family-alpha', 'family-beta', 'family-gamma'],
            minAnswers: 200,
            ratings: build200AnswerLowKappaRatings(),
          },
        }),
      ),
      'utf8',
    );

    const env = { ...process.env, NO_COLOR: '1' };

    // --help exits 0
    const helpRun = spawnSync(process.execPath, [CLI_BIN, 'run-proof', '--help'], { env, encoding: 'utf8' });
    assert.equal(helpRun.status, 0);
    assert.match(helpRun.stdout, /trooth run-proof/);

    // Good config: run-proof exits 0 and writes auditable bundle
    const okRun = spawnSync(
      process.execPath,
      [CLI_BIN, 'run-proof', goodCfgPath, '--out', outBundlePath, '--json'],
      { env, encoding: 'utf8' },
    );
    assert.equal(okRun.status, 0, okRun.stderr);
    const parsedOk = JSON.parse(okRun.stdout);
    assert.equal(parsedOk.passed, true);
    assert.equal(parsedOk.audit.ok, true);

    // Written bundle passes trooth audit-proof CLI
    const auditRun = spawnSync(
      process.execPath,
      [CLI_BIN, 'audit-proof', outBundlePath, '--json'],
      { env, encoding: 'utf8' },
    );
    assert.equal(auditRun.status, 0, auditRun.stderr);
    const parsedAudit = JSON.parse(auditRun.stdout);
    assert.equal(parsedAudit.ok, true);

    // Written file parses as valid JSON with passed: true
    const writtenBundle = JSON.parse(readFileSync(outBundlePath, 'utf8'));
    assert.equal(writtenBundle.passed, true);

    // Low kappa config: run-proof fails closed with exit 9
    const failRun = spawnSync(
      process.execPath,
      [CLI_BIN, 'run-proof', lowCfgPath, '--out', lowBundlePath, '--json'],
      { env, encoding: 'utf8' },
    );
    assert.equal(failRun.status, 9);
    const parsedFail = JSON.parse(failRun.stdout);
    assert.equal(parsedFail.passed, false);
    assert.equal(parsedFail.audit.checks.fleissKappa.ok, false);

    // Usage error when config path is missing
    const usageRun = spawnSync(process.execPath, [CLI_BIN, 'run-proof'], { env, encoding: 'utf8' });
    assert.equal(usageRun.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
