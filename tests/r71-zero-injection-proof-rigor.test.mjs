// tests/r71-zero-injection-proof-rigor.test.mjs
// Release 71 scientific rigor tests for zero-injection autonomous proof runs:
//  - summarizeThreeBucketOutcomes: exact vs confident_hallucination vs honest_abstention
//  - buildBlindThreeFamilyKappaMatrix: metadata stripping + kappa >= 0.85 gate
//  - buildAutonomousProofBundle: armType, disclaimer, mechanism separation, and 5/5 strictCrypto audit

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';

import {
  auditProofBundle,
  signWitnessCosignature,
  wilsonInterval95,
  fleissKappa,
} from '../bin/lib/audit-proof.mjs';
import {
  THREE_BUCKET_OUTCOMES,
  AUTONOMOUS_ARM_TYPES,
  KAPPA_THRESHOLD,
  summarizeThreeBucketOutcomes,
  buildBlindThreeFamilyKappaMatrix,
  buildAutonomousProofBundle,
} from '../bin/lib/proof-harness.mjs';
import { canonicalizeRecord } from '../bin/lib/jcs.mjs';

function makeKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  return {
    publicKeyHex: rawPub.toString('hex'),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function makeMechanismSeparation() {
  return {
    accuracyMechanism: 'Structured atomic answer pages, schema markup, and clean open-web crawl indexing.',
    provenanceMechanism: 'Ed25519 cryptographic signatures, _trooth-key DNS TXT records, and independent external witnesses.',
  };
}

function makeAgreeingJudgeRatings() {
  return [
    { itemId: 'q01', model: 'family-a-model', arm: 'treatment', ratings: ['exact', 'exact', 'exact'] },
    { itemId: 'q02', model: 'family-a-model', arm: 'treatment', ratings: ['exact', 'exact', 'exact'] },
    { itemId: 'q03', model: 'family-b-model', arm: 'treatment', ratings: ['exact', 'exact', 'exact'] },
    { itemId: 'q04', model: 'family-b-model', arm: 'control', ratings: ['confident_hallucination', 'confident_hallucination', 'confident_hallucination'] },
    { itemId: 'q05', model: 'family-c-model', arm: 'control', ratings: ['confident_hallucination', 'confident_hallucination', 'confident_hallucination'] },
    { itemId: 'q06', model: 'family-c-model', arm: 'control', ratings: ['confident_hallucination', 'confident_hallucination', 'confident_hallucination'] },
    { itemId: 'q07', model: 'family-a-model', arm: 'control', ratings: ['honest_abstention', 'honest_abstention', 'honest_abstention'] },
    { itemId: 'q08', model: 'family-b-model', arm: 'control', ratings: ['honest_abstention', 'honest_abstention', 'honest_abstention'] },
    { itemId: 'q09', model: 'family-c-model', arm: 'treatment', ratings: ['honest_abstention', 'honest_abstention', 'honest_abstention'] },
    { itemId: 'q10', model: 'family-a-model', arm: 'treatment', ratings: ['exact', 'exact', 'exact'] },
  ];
}

function makeDisagreeingJudgeRatings() {
  return [
    { itemId: 'd01', ratings: ['exact', 'confident_hallucination', 'honest_abstention'] },
    { itemId: 'd02', ratings: ['confident_hallucination', 'honest_abstention', 'exact'] },
    { itemId: 'd03', ratings: ['honest_abstention', 'exact', 'confident_hallucination'] },
    { itemId: 'd04', ratings: ['exact', 'exact', 'confident_hallucination'] },
    { itemId: 'd05', ratings: ['confident_hallucination', 'honest_abstention', 'honest_abstention'] },
    { itemId: 'd06', ratings: ['exact', 'honest_abstention', 'confident_hallucination'] },
    { itemId: 'd07', ratings: ['honest_abstention', 'confident_hallucination', 'exact'] },
    { itemId: 'd08', ratings: ['exact', 'confident_hallucination', 'confident_hallucination'] },
    { itemId: 'd09', ratings: ['honest_abstention', 'exact', 'exact'] },
    { itemId: 'd10', ratings: ['confident_hallucination', 'exact', 'honest_abstention'] },
  ];
}

function makePairedThreeBucketOutcomes() {
  return {
    treatment: [
      { id: 'q01', outcome: 'exact' },
      { id: 'q02', outcome: 'exact' },
      { id: 'q03', outcome: 'exact' },
      { id: 'q04', outcome: 'exact' },
      { id: 'q05', outcome: 'exact' },
      { id: 'q06', outcome: 'exact' },
      { id: 'q07', outcome: 'exact' },
      { id: 'q08', outcome: 'exact' },
      { id: 'q09', outcome: 'honest_abstention' },
      { id: 'q10', outcome: 'confident_hallucination' },
    ],
    control: [
      { id: 'q01', outcome: 'exact' },
      { id: 'q02', outcome: 'exact' },
      { id: 'q03', outcome: 'confident_hallucination' },
      { id: 'q04', outcome: 'confident_hallucination' },
      { id: 'q05', outcome: 'confident_hallucination' },
      { id: 'q06', outcome: 'confident_hallucination' },
      { id: 'q07', outcome: 'honest_abstention' },
      { id: 'q08', outcome: 'honest_abstention' },
      { id: 'q09', outcome: 'honest_abstention' },
      { id: 'q10', outcome: 'confident_hallucination' },
    ],
  };
}

test('1. summarizeThreeBucketOutcomes keeps exact, confident_hallucination, and honest_abstention strictly separate with Wilson 95% CIs', () => {
  assert.deepEqual([...THREE_BUCKET_OUTCOMES], ['exact', 'confident_hallucination', 'honest_abstention']);

  const records = [
    { id: 'r1', outcome: 'exact' },
    { id: 'r2', outcome: 'exact' },
    { id: 'r3', outcome: 'exact' },
    { id: 'r4', outcome: 'exact' },
    { id: 'r5', outcome: 'exact' },
    { id: 'r6', outcome: 'confident_hallucination' },
    { id: 'r7', outcome: 'confident_hallucination' },
    { id: 'r8', outcome: 'honest_abstention' },
    { id: 'r9', outcome: 'honest_abstention' },
    { id: 'r10', outcome: 'honest_abstention' },
  ];

  const summary = summarizeThreeBucketOutcomes(records);

  assert.equal(summary.total, 10);
  assert.equal(summary.counts.exact, 5);
  assert.equal(summary.counts.confident_hallucination, 2);
  assert.equal(summary.counts.honest_abstention, 3);
  assert.equal(
    summary.counts.exact + summary.counts.confident_hallucination + summary.counts.honest_abstention,
    summary.total,
  );

  // Rates are distinct and abstentions are never merged into confident_hallucination
  assert.equal(summary.rates.exact, 0.5);
  assert.equal(summary.rates.confident_hallucination, 0.2);
  assert.equal(summary.rates.honest_abstention, 0.3);

  // Exact match against wilsonInterval95 for each bucket
  assert.deepEqual(summary.wilson.exact, wilsonInterval95(5, 10));
  assert.deepEqual(summary.wilson.confident_hallucination, wilsonInterval95(2, 10));
  assert.deepEqual(summary.wilson.honest_abstention, wilsonInterval95(3, 10));

  // Bucket convenience objects match
  assert.equal(summary.buckets.honest_abstention.count, 3);
  assert.equal(summary.buckets.honest_abstention.rate, 0.3);
  assert.deepEqual(summary.buckets.honest_abstention.wilson, wilsonInterval95(3, 10));

  // Validation checks
  assert.throws(() => summarizeThreeBucketOutcomes([]), RangeError);
  assert.throws(
    () => summarizeThreeBucketOutcomes([{ id: 'dup', outcome: 'exact' }, { id: 'dup', outcome: 'exact' }]),
    RangeError,
  );
  assert.throws(
    () => summarizeThreeBucketOutcomes([{ id: 'bad', outcome: 'wrong' }]),
    RangeError,
  );
});

test('2. buildBlindThreeFamilyKappaMatrix strips model/arm metadata, passes kappa >= 0.85, and fails closed when judges disagree', () => {
  const agreeing = buildBlindThreeFamilyKappaMatrix(makeAgreeingJudgeRatings());

  assert.equal(agreeing.passed, true);
  assert.equal(agreeing.threshold, KAPPA_THRESHOLD);
  assert.ok(agreeing.kappa >= 0.85, `expected kappa >= 0.85, got ${agreeing.kappa}`);
  assert.equal(agreeing.reportedKappa, agreeing.kappa);
  assert.deepEqual(agreeing.failureReasons, []);
  assert.equal(agreeing.matrix.length, 10);
  assert.equal(agreeing.matrix[0].length, 3);

  // Matrix recomputes identically via fleissKappa()
  const recomputed = fleissKappa(agreeing.matrix);
  assert.equal(recomputed.kappa, agreeing.kappa);

  // Blind items have model and arm metadata completely stripped
  for (const item of agreeing.items) {
    assert.deepEqual(Object.keys(item).sort(), ['itemId', 'ratings']);
    assert.equal('model' in item, false);
    assert.equal('arm' in item, false);
  }

  // Disagreeing judges must fail closed (kappa < 0.85)
  const disagreeing = buildBlindThreeFamilyKappaMatrix(makeDisagreeingJudgeRatings());
  assert.equal(disagreeing.passed, false);
  assert.ok(disagreeing.kappa < 0.85, `expected kappa < 0.85, got ${disagreeing.kappa}`);
  assert.ok(disagreeing.failureReasons.some((r) => r.startsWith('KAPPA_BELOW_THRESHOLD')));

  // Fewer than 3 independent judge families must throw
  assert.throws(
    () => buildBlindThreeFamilyKappaMatrix([{ itemId: 'x1', ratings: ['exact', 'exact'] }]),
    RangeError,
  );
});

test('3. buildAutonomousProofBundle fails closed on invalid armType, missing nonCustomerDisclaimer, or missing mechanismSeparation', () => {
  assert.deepEqual([...AUTONOMOUS_ARM_TYPES], [
    'autonomous_open_web_zero_injection',
    'direct_mcp_v3',
    'non_customer_public_baseline',
  ]);

  const baseArgs = {
    preregistrationDoc: { protocol: 'trooth-r71', arm: 'autonomous' },
    witnesses: [],
    armType: 'autonomous_open_web_zero_injection',
    mechanismSeparation: makeMechanismSeparation(),
    pairedOutcomes: makePairedThreeBucketOutcomes(),
    judgeRatings: makeAgreeingJudgeRatings(),
  };

  // Invalid armType
  assert.throws(
    () => buildAutonomousProofBundle({ ...baseArgs, armType: 'injected_context_arm' }),
    RangeError,
  );

  // non_customer_public_baseline without disclaimer
  assert.throws(
    () => buildAutonomousProofBundle({
      ...baseArgs,
      armType: 'non_customer_public_baseline',
      nonCustomerDisclaimer: '',
    }),
    RangeError,
  );
  assert.throws(
    () => buildAutonomousProofBundle({
      ...baseArgs,
      armType: 'non_customer_public_baseline',
      nonCustomerDisclaimer: '   ',
    }),
    RangeError,
  );

  // Missing or incomplete mechanismSeparation
  assert.throws(
    () => buildAutonomousProofBundle({ ...baseArgs, mechanismSeparation: null }),
    RangeError,
  );
  assert.throws(
    () => buildAutonomousProofBundle({
      ...baseArgs,
      mechanismSeparation: { accuracyMechanism: 'Structured atomic pages only.' },
    }),
    RangeError,
  );
  assert.throws(
    () => buildAutonomousProofBundle({
      ...baseArgs,
      mechanismSeparation: { provenanceMechanism: 'Ed25519 + DNS TXT only.' },
    }),
    RangeError,
  );
  assert.throws(
    () => buildAutonomousProofBundle({
      ...baseArgs,
      mechanismSeparation: {
        accuracyMechanism: 'Same text for both',
        provenanceMechanism: 'same text for both',
      },
    }),
    RangeError,
  );
});

test('4. buildAutonomousProofBundle passes ALL 5/5 checks of auditProofBundle(bundle, { strictCrypto: true }) with Ed25519 witnesses', () => {
  const preregistrationDoc = {
    protocol: 'trooth-rfc003-r71-zero-injection',
    arm: 'autonomous_open_web_zero_injection',
    buckets: ['exact', 'confident_hallucination', 'honest_abstention'],
  };
  const preregHash = createHash('sha256')
    .update(canonicalizeRecord(preregistrationDoc), 'utf8')
    .digest('hex');

  const k1 = makeKeypair();
  const k2 = makeKeypair();
  const witnesses = [
    signWitnessCosignature({
      witnessId: 'witness-alpha.example',
      payload: preregHash,
      privateKeyPem: k1.privateKeyPem,
      publicKeyHex: k1.publicKeyHex,
    }),
    signWitnessCosignature({
      witnessId: 'witness-beta.example',
      payload: preregHash,
      privateKeyPem: k2.privateKeyPem,
      publicKeyHex: k2.publicKeyHex,
    }),
  ];

  const bundle = buildAutonomousProofBundle({
    preregistrationDoc,
    witnesses,
    armType: 'autonomous_open_web_zero_injection',
    mechanismSeparation: makeMechanismSeparation(),
    serverCrawlTelemetry: {
      crawlerUserAgents: ['OAI-SearchBot/1.0', 'PerplexityBot/1.0'],
      atomicPageHits: 42,
      wellKnownFeedHits: 14,
    },
    pairedOutcomes: makePairedThreeBucketOutcomes(),
    judgeRatings: makeAgreeingJudgeRatings(),
    expectedRuns: 10,
    observedRuns: 10,
  });

  // Embedded fleiss object has matrix + reportedKappa
  assert.ok(Array.isArray(bundle.fleiss.matrix));
  assert.equal(bundle.fleiss.matrix.length, 10);
  assert.ok(bundle.fleiss.reportedKappa >= 0.85);
  assert.equal(bundle.fleiss.passed, true);
  assert.equal(bundle.passed, true);
  assert.equal(bundle.threeBucketOutcomes.treatment.counts.exact, 8);
  assert.equal(bundle.threeBucketOutcomes.treatment.counts.honest_abstention, 1);
  assert.equal(bundle.threeBucketOutcomes.treatment.counts.confident_hallucination, 1);

  // Full 5 / 5 audit with strictCrypto: true
  const audit = auditProofBundle(bundle, { strictCrypto: true });
  assert.equal(audit.ok, true);
  assert.equal(audit.checks.preregistration.ok, true);
  assert.equal(audit.checks.witnesses.ok, true);
  assert.equal(audit.checks.witnesses.strictCrypto, true);
  assert.equal(audit.checks.witnesses.cryptographicallyCheckedCount, 2);
  assert.equal(audit.checks.zeroDroppedRuns.ok, true);
  assert.equal(audit.checks.fleissKappa.ok, true);
  assert.equal(audit.checks.reportedStatsMatch.ok, true);

  // Also works when auditProofBundle reads only bundle.fleiss (without top-level fleissRatings/reportedKappa)
  const fleissOnlyBundle = { ...bundle };
  delete fleissOnlyBundle.fleissRatings;
  delete fleissOnlyBundle.reportedKappa;
  const auditFleissOnly = auditProofBundle(fleissOnlyBundle, { strictCrypto: true });
  assert.equal(auditFleissOnly.ok, true);
  assert.equal(auditFleissOnly.checks.fleissKappa.ok, true);
});

test('5. non_customer_public_baseline with disclaimer passes 5/5 strictCrypto, and disagreeing judges fail closed in auditProofBundle', () => {
  const preregistrationDoc = {
    protocol: 'trooth-rfc003-r71-public-baseline',
    arm: 'non_customer_public_baseline',
  };
  const preregHash = createHash('sha256')
    .update(canonicalizeRecord(preregistrationDoc), 'utf8')
    .digest('hex');

  const k1 = makeKeypair();
  const k2 = makeKeypair();
  const witnesses = [
    signWitnessCosignature({
      witnessId: 'witness-gamma.example',
      payload: preregHash,
      privateKeyPem: k1.privateKeyPem,
    }),
    signWitnessCosignature({
      witnessId: 'witness-delta.example',
      payload: preregHash,
      privateKeyPem: k2.privateKeyPem,
    }),
  ];

  const validBaseline = buildAutonomousProofBundle({
    preregistrationDoc,
    witnesses,
    armType: 'non_customer_public_baseline',
    nonCustomerDisclaimer: 'Publicly listed company baseline compiled solely from public sources; not a Trooth customer.',
    mechanismSeparation: makeMechanismSeparation(),
    pairedOutcomes: makePairedThreeBucketOutcomes(),
    judgeRatings: makeAgreeingJudgeRatings(),
  });

  const validAudit = auditProofBundle(validBaseline, { strictCrypto: true });
  assert.equal(validAudit.ok, true);
  assert.equal(validAudit.checks.fleissKappa.ok, true);

  // Disagreeing judges produce passed: false and fail auditProofBundle on fleissKappa
  const lowKappaBundle = buildAutonomousProofBundle({
    preregistrationDoc,
    witnesses,
    armType: 'direct_mcp_v3',
    mechanismSeparation: makeMechanismSeparation(),
    pairedOutcomes: makePairedThreeBucketOutcomes(),
    judgeRatings: makeDisagreeingJudgeRatings(),
  });

  assert.equal(lowKappaBundle.passed, false);
  assert.equal(lowKappaBundle.fleiss.passed, false);
  const lowKappaAudit = auditProofBundle(lowKappaBundle, { strictCrypto: true });
  assert.equal(lowKappaAudit.ok, false);
  assert.equal(lowKappaAudit.checks.fleissKappa.ok, false);
  assert.equal(lowKappaAudit.checks.preregistration.ok, true);
  assert.equal(lowKappaAudit.checks.witnesses.ok, true);
  assert.equal(lowKappaAudit.checks.zeroDroppedRuns.ok, true);
  assert.equal(lowKappaAudit.checks.reportedStatsMatch.ok, true);
});
