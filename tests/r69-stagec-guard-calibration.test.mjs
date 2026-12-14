// tests/r69-stagec-guard-calibration.test.mjs: Stage C unified guard pipeline,
// dual-NLI (MiniCheck + HHEM-2.3) adapter, and n >= 1,000 conformal calibration suite.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  runStageCGuardPipeline,
  createDualNliVerifier,
  runConformalCalibrationSuite,
  ConformalCalibrationError,
  hashPinpointQuote,
} from '../bin/lib/guard.mjs';

const CLI_BIN = fileURLToPath(new URL('../bin/trooth.mjs', import.meta.url));
const PKG_PATH = fileURLToPath(new URL('../package.json', import.meta.url));

test('package.json exports map exposes all Stage C guard modules alongside existing exports', () => {
  const pkg = JSON.parse(readFileSync(PKG_PATH, 'utf8'));
  const exp = pkg.exports;

  // Existing exports preserved
  assert.equal(exp['./guard'].default, './bin/lib/guard.mjs');
  assert.equal(exp['./guard/openai-agents'].default, './bin/lib/guard/openai-agents.mjs');
  assert.equal(exp['./guard/langchain'].default, './bin/lib/guard/langchain.mjs');
  assert.equal(exp['./guard/http'].default, './bin/lib/guard/http.mjs');
  assert.equal(exp['./guard/errors'].default, './bin/lib/guard/errors.mjs');

  // Stage C guard module exports
  assert.equal(exp['./guard/lexical-normalizer'].default, './bin/lib/lexical-normalizer.mjs');
  assert.equal(exp['./guard/slot-guard'].default, './bin/lib/slot-guard.mjs');
  assert.equal(exp['./guard/conformal-guard'].default, './bin/lib/conformal-guard.mjs');
  assert.equal(exp['./guard/premise-grounder'].default, './bin/lib/premise-grounder.mjs');
  assert.equal(exp['./guard/entity-router'].default, './bin/lib/entity-router.mjs');
  assert.equal(exp['./guard/citation-guard'].default, './bin/lib/citation-guard.mjs');
});

test('createDualNliVerifier combines mocked MiniCheck and HHEM-2.3 HTTP endpoints', async () => {
  const seen = [];
  const mockFetch = async (url, init) => {
    const body = JSON.parse(init.body);
    seen.push({ url, body, auth: init.headers.authorization || null });
    if (url.includes('minicheck')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ entailment_probability: 0.92 }),
      };
    }
    if (url.includes('hhem')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ faithfulness: 0.84 }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };

  const verifier = createDualNliVerifier({
    minicheckEndpoint: 'https://nli.local/minicheck',
    hhemEndpoint: 'https://nli.local/hhem-2.3',
    fetchImpl: mockFetch,
    weights: { minicheck: 0.6, hhem: 0.4 },
    apiKey: 'test-key-123',
  });

  const result = await verifier.evaluate({
    premise: 'Acme Cloud charges $40.00 monthly effective 2026-12-09.',
    claim: 'Acme Cloud charges forty dollars monthly effective December 9, 2026.',
  });

  assert.equal(seen.length, 2);
  assert.equal(seen[0].url, 'https://nli.local/minicheck');
  assert.equal(seen[1].url, 'https://nli.local/hhem-2.3');
  assert.equal(seen[0].auth, 'Bearer test-key-123');
  assert.equal(seen[0].body.claim, 'Acme Cloud charges $40.00 monthly effective 2026-12-09.');

  assert.equal(result.mode, 'http');
  assert.equal(result.models.minicheck.mode, 'http');
  assert.equal(result.models.hhem.mode, 'http');
  assert.equal(result.models.minicheck.probability, 0.92);
  assert.equal(result.models.hhem.probability, 0.84);

  const expectedProb = Number((0.6 * 0.92 + 0.4 * 0.84).toFixed(6));
  assert.equal(result.entailmentProbability, expectedProb);
  assert.equal(result.nonconformity, Number((1 - expectedProb).toFixed(6)));
});

test('createDualNliVerifier deterministic offline fallback separates grounded and contradicted claims', async () => {
  const verifier = createDualNliVerifier({
    minicheckEndpoint: null,
    hhemEndpoint: null,
  });

  const premise =
    'Acme Cloud at acme.example charges $40.00 monthly with 99.9% uptime SLA ' +
    'effective 2026-12-09. Data residency is EU and encryption is enabled.';

  const grounded1 = await verifier.evaluate({
    premise,
    claim: 'Acme Cloud charges forty dollars monthly with 99.9% uptime SLA effective December 9, 2026.',
  });
  const grounded2 = await verifier.evaluate({
    premise,
    claim: 'Acme Cloud charges forty dollars monthly with 99.9% uptime SLA effective December 9, 2026.',
  });

  assert.equal(grounded1.mode, 'local-fallback');
  assert.deepEqual(grounded1, grounded2);
  assert.ok(grounded1.entailmentProbability >= 0.80, `expected >= 0.80, got ${grounded1.entailmentProbability}`);
  assert.ok(grounded1.nonconformity <= 0.20);

  const numericDrift = await verifier.evaluate({
    premise,
    claim: 'Acme Cloud charges $95.00 monthly with 99.9% uptime SLA effective 2026-12-09.',
  });
  assert.ok(numericDrift.entailmentProbability < 0.35, `expected < 0.35, got ${numericDrift.entailmentProbability}`);

  const policyFlip = await verifier.evaluate({
    premise,
    claim: 'Acme Cloud does not provide encryption and encryption is disabled in US residency.',
  });
  assert.ok(policyFlip.entailmentProbability < 0.25, `expected < 0.25, got ${policyFlip.entailmentProbability}`);
});

test('runConformalCalibrationSuite evaluates n = 1000 examples and meets empirical coverage target', () => {
  const cal1 = runConformalCalibrationSuite({ n: 1000, alpha: 0.05, seed: 42 });
  const cal2 = runConformalCalibrationSuite({ n: 1000, alpha: 0.05, seed: 42 });

  assert.deepEqual(cal1, cal2);
  assert.equal(cal1.n, 1000);
  assert.equal(cal1.evaluatedCount, 1000);
  assert.equal(cal1.alpha, 0.05);
  assert.equal(cal1.seed, 42);
  assert.equal(cal1.breakdown.entailed + cal1.breakdown.contradiction + cal1.breakdown.unsupported, 1000);
  assert.ok(cal1.q_hat >= 0 && cal1.q_hat <= 1, `q_hat out of [0,1]: ${cal1.q_hat}`);
  assert.ok(
    cal1.empiricalCoverage >= 1 - cal1.alpha - 0.02,
    `empiricalCoverage ${cal1.empiricalCoverage} below ${1 - cal1.alpha - 0.02}`,
  );
  assert.equal(cal1.empiricalMiscoverageRate, Number((1 - cal1.empiricalCoverage).toFixed(6)));
  assert.equal(cal1.pass, true);
  assert.equal(cal1.aciState.calibrated, true);
  assert.equal(cal1.aciState.calibrationSize, 1000);

  // Refuses n < 1000
  assert.throws(
    () => runConformalCalibrationSuite({ n: 250, alpha: 0.05, seed: 42 }),
    ConformalCalibrationError,
  );
});

test('runStageCGuardPipeline allows grounded claim and blocks unsupported numeric/date/policy or bad citation claims', async () => {
  const docSha256 = createHash('sha256').update('Acme 2026 Security and Pricing Schedule').digest('hex');
  const quote = 'Monthly subscription is $40.00 with 99.9% uptime SLA effective 2026-12-09.';
  const quoteSha256 = hashPinpointQuote(quote);

  const shared = {
    knownEntities: [
      { domain: 'acme.example', name: 'Acme Cloud', aliases: ['Acme'], slug: 'acme' },
    ],
    signedSlots: [
      { slot: 'domain', type: 'domain', value: 'acme.example' },
      { slot: 'monthly_price', type: 'currency', value: '$40.00', required: true },
      { slot: 'effective_date', type: 'date', value: '2026-12-09', required: true },
      { slot: 'support_phone', type: 'phone', value: '+14155550101' },
    ],
    closedWorldLanes: [
      { lane: 'price', type: 'currency', allowed: ['$40.00'], min: 40, max: 40 },
      { lane: 'policy', type: 'text', forbidden: ['unencrypted', 'no charge'] },
    ],
    signedCitations: [
      { id: 'cite-acme-1', docSha256, quoteSha256, quote },
    ],
    premise:
      'Acme Cloud at acme.example charges $40.00 monthly with 99.9% uptime SLA effective 2026-12-09. ' +
      'Support phone is +14155550101 and encryption is enabled.',
  };

  // 1. Grounded claim with matching lexical normalization and signed citation -> allow
  const ok = await runStageCGuardPipeline({
    ...shared,
    prompt: 'Confirm acme.example charges forty dollars effective December 9, 2026.',
    draft:
      `Acme Cloud charges forty dollars monthly effective December 9, 2026 with encryption enabled ` +
      `[semanto-cite: doc_sha256=${docSha256}, quote_sha256=${quoteSha256}].`,
  });

  assert.equal(ok.allowed, true);
  assert.equal(ok.decision, 'allow');
  assert.deepEqual(ok.reasons, []);
  assert.ok(typeof ok.output === 'string' && ok.output.length > 0);
  assert.equal(ok.entityRouting.routed, true);
  assert.equal(ok.entityRouting.entity.domain, 'acme.example');
  assert.equal(ok.premiseGrounding.status, 'grounded');
  assert.equal(ok.slotGuard.ok, true);
  assert.equal(ok.conformal.ok, true);
  assert.equal(ok.citationGuard.allowed, true);
  assert.equal(ok.citationGuard.matchedCitations.length, 1);
  assert.match(ok.pipelineDigest, /^[0-9a-f]{64}$/);

  // 2. Unsupported numeric/date/policy claim -> block
  const badFacts = await runStageCGuardPipeline({
    ...shared,
    prompt: 'Confirm acme.example charges twenty dollars effective 2027-01-01.',
    draft: 'Acme Cloud charges $20.00 monthly effective 2027-01-01 and stores data unencrypted.',
  });

  assert.equal(badFacts.allowed, false);
  assert.equal(badFacts.decision, 'block');
  assert.equal(badFacts.output, null);
  assert.ok(badFacts.reasons.includes('REFUTED_PREMISE'));
  assert.ok(badFacts.reasons.includes('SLOT_GUARD_VIOLATION'));
  assert.equal(badFacts.slotGuard.ok, false);
  assert.equal(badFacts.conformal.ok, false);

  // 3. Tampered / unbacked citation -> block even when slots and NLI pass
  const badCite = await runStageCGuardPipeline({
    ...shared,
    prompt: 'Confirm acme.example charges forty dollars effective December 9, 2026.',
    draft:
      `Acme Cloud charges forty dollars monthly effective December 9, 2026 with encryption enabled ` +
      `[semanto-cite: doc_sha256=${'f'.repeat(64)}, quote_sha256=${quoteSha256}].`,
  });

  assert.equal(badCite.allowed, false);
  assert.equal(badCite.decision, 'block');
  assert.equal(badCite.output, null);
  assert.deepEqual(badCite.reasons, ['CITATION_GUARD_BLOCKED']);
  assert.equal(badCite.citationGuard.allowed, false);
  assert.equal(badCite.citationGuard.blockedCitations.length, 1);
  assert.equal(badCite.citationGuard.blockedCitations[0].reason, 'DOCUMENT_HASH_MISMATCH');
});

test('trooth guard stage-c CLI executes unified Stage C pipeline end-to-end', () => {
  const dir = mkdtempSync(join(tmpdir(), 'trooth-stagec-cli-'));
  try {
    const okPath = join(dir, 'ok.json');
    const blockPath = join(dir, 'block.json');

    writeFileSync(okPath, JSON.stringify({
      prompt: 'Does acme.example charge forty dollars effective December 9, 2026?',
      draft: 'Acme Cloud charges forty dollars monthly effective December 9, 2026.',
      premise: 'Acme Cloud at acme.example charges $40.00 monthly effective 2026-12-09.',
      knownEntities: [{ domain: 'acme.example', name: 'Acme Cloud' }],
      signedSlots: [
        { slot: 'monthly_price', type: 'currency', value: '$40.00', required: true },
        { slot: 'effective_date', type: 'date', value: '2026-12-09', required: true },
      ],
    }));

    writeFileSync(blockPath, JSON.stringify({
      prompt: 'Does acme.example charge forty dollars?',
      draft: 'Acme Cloud charges $99.00 monthly effective 2028-01-01.',
      premise: 'Acme Cloud at acme.example charges $40.00 monthly effective 2026-12-09.',
      signedSlots: [
        { slot: 'monthly_price', type: 'currency', value: '$40.00', required: true },
        { slot: 'effective_date', type: 'date', value: '2026-12-09', required: true },
      ],
    }));

    const helpRes = spawnSync(process.execPath, [CLI_BIN, 'guard', 'stage-c', '--help'], { encoding: 'utf8' });
    assert.equal(helpRes.status, 0, helpRes.stderr);
    assert.match(helpRes.stdout, /trooth guard stage-c/);

    const okRes = spawnSync(process.execPath, [CLI_BIN, 'guard', 'stage-c', okPath, '--json'], { encoding: 'utf8' });
    assert.equal(okRes.status, 0, okRes.stderr + okRes.stdout);
    const okJson = JSON.parse(okRes.stdout);
    assert.equal(okJson.allowed, true);
    assert.equal(okJson.decision, 'allow');

    const blockRes = spawnSync(process.execPath, [CLI_BIN, 'guard', 'stage-c', blockPath, '--json'], { encoding: 'utf8' });
    assert.equal(blockRes.status, 21, blockRes.stderr + blockRes.stdout);
    const blockJson = JSON.parse(blockRes.stdout);
    assert.equal(blockJson.allowed, false);
    assert.equal(blockJson.decision, 'block');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
