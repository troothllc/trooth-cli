// tests/rfc003-v3.test.mjs: Unit and CLI tests for TROOTH-RFC-003 v3.2 (Steps 16, 18, 19, 24).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { normalizeSlotText } from '../bin/lib/lexical-normalizer.mjs';
import { checkSlotsAgainstRecord } from '../bin/lib/slot-guard.mjs';
import {
  compileSkeleton,
  createAciController,
  enforceModeC,
  ConformalCalibrationError,
  ModeCFailClosedError,
  SkeletonLockError,
} from '../bin/lib/conformal-guard.mjs';
import {
  auditProofBundle,
  wilsonInterval95,
  mcnemarMidP,
  holmBonferroni,
  fleissKappa,
} from '../bin/lib/audit-proof.mjs';
import { canonicalizeRecord } from '../bin/lib/jcs.mjs';

const CLI_BIN = fileURLToPath(new URL('../bin/trooth.mjs', import.meta.url));

/* ------------------------------ Step 16 ---------------------------------- */

test('Step 16: normalizeSlotText converts spoken English numbers and currencies', () => {
  assert.equal(normalizeSlotText('forty dollars'), '$40.00');
  assert.equal(normalizeSlotText('thirty-five dollars'), '$35.00');
  assert.equal(normalizeSlotText('eight hundred'), '800');
  assert.equal(normalizeSlotText('two thousand five hundred'), '2500');
  assert.equal(normalizeSlotText('twenty-five dollars and fifty cents'), '$25.50');
  assert.equal(normalizeSlotText('fifty cents'), '$0.50');
  assert.equal(normalizeSlotText('Price is $1,200 today', { referenceDate: '2026-12-09' }), 'Price is $1200.00 2026-12-09');
});

test('Step 16: normalizeSlotText normalizes E.164 phone numbers and ISO/relative dates', () => {
  assert.equal(normalizeSlotText('Call (415) 555-2671 now'), 'Call +14155552671 now');
  assert.equal(normalizeSlotText('Support: 1-800-555-0199'), 'Support: +18005550199');
  assert.equal(normalizeSlotText('UK desk +44 20 7946 0958'), 'UK desk +442079460958');
  assert.equal(normalizeSlotText('Effective December 9, 2026'), 'Effective 2026-12-09');
  assert.equal(normalizeSlotText('Date 2026/12/09 and 12/09/2026'), 'Date 2026-12-09 and 2026-12-09');
  assert.equal(
    normalizeSlotText('Due tomorrow, filed yesterday, expires in 5 days', { referenceDate: '2026-12-09' }),
    'Due 2026-12-10, filed 2026-12-08, expires 2026-12-14',
  );
});

test('Step 16: checkSlotsAgainstRecord accepts matching canonicalized slots in <20ms', () => {
  const signedSlots = [
    { slot: 'price', type: 'currency', value: '$40.00', required: true },
    { slot: 'support_phone', type: 'phone', value: '+14155552671', required: true },
    { slot: 'effective_date', type: 'date', value: '2026-12-09', required: true },
    { slot: 'quota', type: 'number', value: '800', required: false },
  ];
  const lanes = [
    { lane: 'price', type: 'currency', allowed: ['$40.00'], min: 40, max: 40 },
    { lane: 'support_phone', type: 'phone', allowed: ['+14155552671'] },
  ];
  const draft = 'The monthly fee is forty dollars effective December 9, 2026. Call (415) 555-2671 for up to eight hundred seats.';
  const res = checkSlotsAgainstRecord(draft, signedSlots, lanes);

  assert.equal(res.ok, true);
  assert.deepEqual(res.violations, []);
  assert.ok(res.elapsedMs < 20, `expected <20ms, got ${res.elapsedMs}ms`);
});

test('Step 16: checkSlotsAgainstRecord catches spoken slot drift, missing required slots, and closed-world violations', () => {
  const signedSlots = [
    { slot: 'price', type: 'currency', value: '$40.00', required: true },
  ];
  const lanes = [
    { lane: 'price', type: 'currency', allowed: ['$40.00'], forbidden: ['$35.00'], min: 40, max: 50 },
    { lane: 'brand', type: 'text', forbidden: ['CompetitorCo'] },
  ];
  const badDraft = 'CompetitorCo offers it for thirty-five dollars.';
  const res = checkSlotsAgainstRecord(badDraft, signedSlots, lanes);

  assert.equal(res.ok, false);
  const codes = new Set(res.violations.map((v) => v.code));
  assert.ok(codes.has('MISSING_REQUIRED_SLOT'));
  assert.ok(codes.has('UNSIGNED_SLOT_VALUE'));
  assert.ok(codes.has('CLOSED_WORLD_VIOLATION'));
  assert.ok(codes.has('FORBIDDEN_LANE_VALUE'));
  assert.ok(codes.has('OUT_OF_BOUNDS'));
  assert.ok(res.elapsedMs < 20, `expected <20ms, got ${res.elapsedMs}ms`);
});

/* ------------------------------ Step 18 ---------------------------------- */

test('Step 18: compileSkeleton locks signed slots and refuses mutation or unsigned placeholders', () => {
  const atoms = [
    { slot: 'price', type: 'currency', value: 'forty dollars' },
    { slot: 'phone', type: 'phone', value: '(415) 555-2671' },
  ];
  const skel = compileSkeleton(atoms, {
    decision: 'allow',
    template: 'Plan costs {{price}}; support is {{phone}}.',
  });

  assert.equal(skel.locked, true);
  assert.match(skel.skeletonDigest, /^[0-9a-f]{64}$/);
  assert.equal(skel.realize(), 'Plan costs $40.00; support is +14155552671.');
  assert.equal(skel.realize({ price: 'forty dollars' }), 'Plan costs $40.00; support is +14155552671.');

  assert.throws(
    () => skel.realize({ price: 'thirty-five dollars' }),
    SkeletonLockError,
  );
  assert.throws(
    () => compileSkeleton(atoms, { template: 'Fee is {{unknown_slot}}.' }),
    SkeletonLockError,
  );

  const denied = compileSkeleton(atoms, { decision: 'deny', template: 'Plan costs {{price}}.' });
  assert.equal(denied.abstainRequired, true);
  assert.throws(() => denied.realize(), SkeletonLockError);
});

/* ------------------------------ Step 19 ---------------------------------- */

test('Step 19: createAciController enforces >=1000 calibration samples in strict mode and updates alpha online', () => {
  const smallSet = Array.from({ length: 999 }, (_, i) => i / 1000);
  assert.throws(
    () => createAciController({ alpha: 0.01, gamma: 0.005, minCalibration: 1000, calibrationSet: smallSet }),
    ConformalCalibrationError,
  );

  const aci = createAciController({ alpha: 0.01, gamma: 0.005, minCalibration: 1000 });
  assert.throws(() => aci.calibrate(smallSet), ConformalCalibrationError);

  const fullSet = Array.from({ length: 1000 }, (_, i) => i / 1000);
  const cal = aci.calibrate(fullSet);
  assert.equal(cal.calibrated, true);
  assert.equal(cal.n, 1000);
  assert.ok(cal.quantile >= 0.98 && cal.quantile <= 1);

  // err_t = 1 -> alpha_{t+1} = 0.01 + 0.005 * (0.01 - 1) = 0.00505
  const u1 = aci.update(1);
  assert.ok(Math.abs(u1.alpha - 0.00505) < 1e-12);
  assert.equal(u1.step, 1);

  // err_t = 0 -> alpha_{t+2} = 0.00505 + 0.005 * (0.01 - 0) = 0.00510
  const u2 = aci.update(0);
  assert.ok(Math.abs(u2.alpha - 0.00510) < 1e-12);
  assert.equal(u2.step, 2);
});

test('Step 19: enforceModeC refuses failMode "allow", enforces <=2 repair retries, and emits PCA receipt', () => {
  const signedSlots = [{ slot: 'price', type: 'currency', value: '$40.00', required: true }];
  const lanes = [{ lane: 'price', type: 'currency', allowed: ['$40.00'] }];

  // Refuses failMode: "allow"
  assert.throws(
    () => enforceModeC({
      draft: 'The price is forty dollars.',
      signedSlots,
      closedWorldLanes: lanes,
      nliConfidence: 0.99,
      aciThreshold: 0.95,
      failMode: 'allow',
    }),
    ModeCFailClosedError,
  );

  // Valid first-pass emit + PCA receipt digests
  const okRes = enforceModeC({
    draft: 'The price is forty dollars.',
    signedSlots,
    closedWorldLanes: lanes,
    nliConfidence: 0.98,
    aciThreshold: 0.95,
    failMode: 'abstain',
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.decision, 'emit');
  assert.equal(okRes.abstained, false);
  assert.equal(okRes.retriesUsed, 0);
  assert.equal(okRes.receipt.schema, 'trooth.pca-receipt.v1');
  assert.match(okRes.receipt.inputDigest, /^[0-9a-f]{64}$/);
  assert.match(okRes.receipt.outputDigest, /^[0-9a-f]{64}$/);
  assert.match(okRes.receipt.receiptDigest, /^[0-9a-f]{64}$/);

  // Succeeds on 2nd repair pass
  const repairedRes = enforceModeC({
    draft: 'The price is thirty-five dollars.',
    signedSlots,
    closedWorldLanes: lanes,
    nliConfidence: 0.98,
    aciThreshold: 0.95,
    failMode: 'abstain',
    retries: [
      'The price is thirty-eight dollars.',
      'The price is forty dollars.',
    ],
  });
  assert.equal(repairedRes.ok, true);
  assert.equal(repairedRes.decision, 'emit');
  assert.equal(repairedRes.retriesUsed, 2);

  // Exceeding 2 repair passes fails closed (3rd candidate must never be accepted)
  const cappedRes = enforceModeC({
    draft: 'The price is thirty-five dollars.',
    signedSlots,
    closedWorldLanes: lanes,
    nliConfidence: 0.98,
    aciThreshold: 0.95,
    failMode: 'abstain',
    retries: [
      'The price is thirty-six dollars.',
      'The price is thirty-seven dollars.',
      'The price is forty dollars.',
    ],
  });
  assert.equal(cappedRes.ok, false);
  assert.equal(cappedRes.decision, 'abstain');
  assert.equal(cappedRes.abstained, true);
  assert.equal(cappedRes.output, null);
  assert.equal(cappedRes.retriesUsed, 2);
  assert.equal(cappedRes.reason, 'MAX_RETRIES_EXCEEDED');

  // Numeric retries > 2 fails closed immediately
  const tooManyRetries = enforceModeC({
    draft: 'The price is forty dollars.',
    signedSlots,
    closedWorldLanes: lanes,
    nliConfidence: 0.99,
    aciThreshold: 0.95,
    failMode: 'abstain',
    retries: 3,
  });
  assert.equal(tooManyRetries.ok, false);
  assert.equal(tooManyRetries.decision, 'abstain');
  assert.equal(tooManyRetries.reason, 'MAX_RETRIES_EXCEEDED');

  // NLI confidence below ACI threshold fails closed
  const lowConf = enforceModeC({
    draft: 'The price is forty dollars.',
    signedSlots,
    closedWorldLanes: lanes,
    nliConfidence: 0.80,
    aciThreshold: 0.95,
    failMode: 'abstain',
  });
  assert.equal(lowConf.ok, false);
  assert.equal(lowConf.decision, 'abstain');
  assert.equal(lowConf.reason, 'CONFORMAL_THRESHOLD_NOT_MET');
});

/* ------------------------------ Step 24 ---------------------------------- */

test('Step 24: statistical helpers compute exact Wilson 95%, McNemar mid-p, Holm-Bonferroni, and Fleiss kappa', () => {
  // Wilson 95% for 95/100
  const w = wilsonInterval95(95, 100);
  assert.ok(Math.abs(w.proportion - 0.95) < 1e-12);
  assert.ok(Math.abs(w.lower - 0.88823) < 1e-4, `got lower=${w.lower}`);
  assert.ok(Math.abs(w.upper - 0.97845) < 1e-4, `got upper=${w.upper}`);

  // McNemar mid-p for b=1, c=19 (n=20, k=1): 2 * P(0) + P(1) = (2 + 20) / 2^20 = 22 / 1048576
  const mc = mcnemarMidP(1, 19);
  assert.ok(Math.abs(mc.midP - 22 / 1048576) < 1e-12);
  assert.equal(mcnemarMidP(5, 5).midP, 1);

  // Holm-Bonferroni: [0.01, 0.04, 0.03, 0.005] -> sorted [0.005, 0.01, 0.03, 0.04]
  // multipliers [4, 3, 2, 1] -> [0.02, 0.03, 0.06, 0.06] -> back to [0.03, 0.06, 0.06, 0.02]
  const hb = holmBonferroni([0.01, 0.04, 0.03, 0.005]);
  assert.ok(Math.abs(hb[0] - 0.03) < 1e-12);
  assert.ok(Math.abs(hb[1] - 0.06) < 1e-12);
  assert.ok(Math.abs(hb[2] - 0.06) < 1e-12);
  assert.ok(Math.abs(hb[3] - 0.02) < 1e-12);

  // Fleiss kappa: near-perfect agreement across 10 subjects, 2 categories, 3 raters
  const highMatrix = [
    [3, 0], [3, 0], [3, 0], [3, 0], [3, 0],
    [0, 3], [0, 3], [0, 3], [0, 3], [1, 2],
  ];
  const fk = fleissKappa(highMatrix);
  assert.ok(fk.kappa >= 0.85, `expected kappa >= 0.85, got ${fk.kappa}`);
});

function makeValidBundle() {
  const preregDoc = { protocol: 'trooth-rfc-003-v3.2', runs: 1000, seed: 42 };
  const preregHash = createHash('sha256').update(canonicalizeRecord(preregDoc), 'utf8').digest('hex');
  return {
    preregistration: {
      hash: preregHash,
      document: preregDoc,
    },
    witnesses: [
      { witnessId: 'witness-alpha.example', external: true, signature: 'sig-alpha-base64' },
      { witnessId: 'witness-beta.example', external: true, signature: 'sig-beta-base64' },
    ],
    runs: {
      expectedRuns: 1000,
      observedRuns: 1000,
    },
    wilson: [
      { name: 'mode_c', successes: 990, trials: 1000 },
      { name: 'baseline', successes: 840, trials: 1000 },
    ],
    mcnemar: [
      { name: 'mode_c_vs_baseline', b: 2, c: 152 },
      { name: 'slot_guard_vs_baseline', b: 1, c: 25 },
    ],
    fleissRatings: [
      [3, 0], [3, 0], [3, 0], [3, 0], [3, 0],
      [0, 3], [0, 3], [0, 3], [0, 3], [0, 3],
    ],
  };
}

test('Step 24: auditProofBundle passes valid bundle and catches each failure gate', () => {
  const good = makeValidBundle();
  const res = auditProofBundle(good);
  assert.equal(res.ok, true);
  assert.equal(res.checks.preregistration.ok, true);
  assert.equal(res.checks.witnesses.ok, true);
  assert.equal(res.checks.zeroDroppedRuns.ok, true);
  assert.equal(res.checks.fleissKappa.ok, true);
  assert.equal(res.stats.wilson.length, 2);
  assert.equal(res.stats.mcnemar.length, 2);
  assert.equal(res.stats.holmBonferroni.length, 2);
  assert.equal(res.stats.fleissKappa.kappa, 1);

  // Tampered pre-registration hash
  const badHash = structuredClone(good);
  badHash.preregistration.hash = '0'.repeat(64);
  const rHash = auditProofBundle(badHash);
  assert.equal(rHash.ok, false);
  assert.equal(rHash.checks.preregistration.ok, false);

  // Duplicate witness IDs (< 2 distinct external witnesses)
  const dupWitness = structuredClone(good);
  dupWitness.witnesses[1].witnessId = dupWitness.witnesses[0].witnessId;
  const rWit = auditProofBundle(dupWitness);
  assert.equal(rWit.ok, false);
  assert.equal(rWit.checks.witnesses.ok, false);

  // Dropped runs
  const dropped = structuredClone(good);
  dropped.runs.observedRuns = 998;
  const rDrop = auditProofBundle(dropped);
  assert.equal(rDrop.ok, false);
  assert.equal(rDrop.checks.zeroDroppedRuns.ok, false);
  assert.equal(rDrop.checks.zeroDroppedRuns.droppedRuns, 2);

  // Low Fleiss kappa (< 0.85)
  const lowKappa = structuredClone(good);
  lowKappa.fleissRatings = [
    [2, 1], [1, 2], [2, 1], [1, 2], [2, 1],
    [1, 2], [2, 1], [1, 2], [2, 1], [1, 2],
  ];
  const rKappa = auditProofBundle(lowKappa);
  assert.equal(rKappa.ok, false);
  assert.equal(rKappa.checks.fleissKappa.ok, false);
});

test('Step 24: trooth audit-proof CLI works offline with --json and --help', () => {
  const dir = mkdtempSync(join(tmpdir(), 'trooth-audit-proof-'));
  try {
    const goodPath = join(dir, 'good.json');
    const badPath = join(dir, 'bad.json');
    const good = makeValidBundle();
    const bad = makeValidBundle();
    bad.runs.observedRuns = 995;
    writeFileSync(goodPath, JSON.stringify(good), 'utf8');
    writeFileSync(badPath, JSON.stringify(bad), 'utf8');

    const env = { ...process.env, NO_COLOR: '1' };

    const helpRun = spawnSync(process.execPath, [CLI_BIN, 'audit-proof', '--help'], { env, encoding: 'utf8' });
    assert.equal(helpRun.status, 0);
    assert.match(helpRun.stdout, /trooth audit-proof/);

    const okRun = spawnSync(process.execPath, [CLI_BIN, 'audit-proof', goodPath, '--json'], { env, encoding: 'utf8' });
    assert.equal(okRun.status, 0, okRun.stderr);
    const parsedOk = JSON.parse(okRun.stdout);
    assert.equal(parsedOk.ok, true);
    assert.equal(parsedOk.checks.zeroDroppedRuns.ok, true);
    assert.equal(parsedOk.stats.fleissKappa.kappa, 1);

    const failRun = spawnSync(process.execPath, [CLI_BIN, 'audit-proof', badPath, '--json'], { env, encoding: 'utf8' });
    assert.equal(failRun.status, 9);
    const parsedFail = JSON.parse(failRun.stdout);
    assert.equal(parsedFail.ok, false);
    assert.equal(parsedFail.checks.zeroDroppedRuns.ok, false);

    const usageRun = spawnSync(process.execPath, [CLI_BIN, 'audit-proof'], { env, encoding: 'utf8' });
    assert.equal(usageRun.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
