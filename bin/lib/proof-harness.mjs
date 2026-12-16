// bin/lib/proof-harness.mjs: Automated 4-Layer Causal Proof Harness (RFC-003 Step 23).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Evaluates HR1/AP50 (paired agent test), HR2 (fresh-domain before/after),
// HR3 (tracer-fact release), HR4/E9 (200-answer 3-family judge calibration
// with Fleiss kappa >= 0.85 fail-closed gate), and 3-group Staggered Canary
// Difference-in-Differences (DID), emitting a proof bundle compatible with
// auditProofBundle().

import { createHash } from 'node:crypto';
import { canonicalizeRecord } from './jcs.mjs';
import {
  auditProofBundle,
  wilsonInterval95,
  mcnemarMidP,
  holmBonferroni,
  fleissKappa,
} from './audit-proof.mjs';

export const KAPPA_THRESHOLD = 0.85;

function sha256Canonical(value) {
  return createHash('sha256').update(canonicalizeRecord(value), 'utf8').digest('hex');
}

function toBool01(val) {
  if (val === true || val === 1) return 1;
  if (val === false || val === 0) return 0;
  throw new RangeError('Binary outcome must be boolean, 0, or 1.');
}

function quantileSorted(sorted, p) {
  if (sorted.length === 0) return null;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

/**
 * Layer 1 (HR1 / AP50): Paired agent evaluator.
 * Computes discordant counts (b, c), Wilson 95% CIs, and exact McNemar mid-p.
 *
 * Accepts either:
 *   - { pairs: Array<{ treatment: boolean|0|1, control: boolean|0|1 }>, name?: string }
 *   - { a, b, c, d, name?: string } where a=both pass, b=control only, c=treatment only, d=both fail
 */
export function evaluatePairedAgentLayer(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('evaluatePairedAgentLayer requires an input object.');
  }

  let a = 0;
  let b = 0;
  let c = 0;
  let d = 0;

  if (Array.isArray(input.pairs)) {
    if (input.pairs.length === 0) {
      throw new RangeError('pairedAgent.pairs must be a non-empty array.');
    }
    for (const row of input.pairs) {
      const tr = toBool01(row.treatment);
      const ct = toBool01(row.control);
      if (tr === 1 && ct === 1) a++;
      else if (tr === 0 && ct === 1) b++;
      else if (tr === 1 && ct === 0) c++;
      else d++;
    }
  } else if (
    Number.isInteger(input.a) &&
    Number.isInteger(input.b) &&
    Number.isInteger(input.c) &&
    Number.isInteger(input.d)
  ) {
    a = input.a;
    b = input.b;
    c = input.c;
    d = input.d;
  } else {
    throw new TypeError('pairedAgent requires either a pairs array or integer contingency counts a, b, c, d.');
  }

  const trials = a + b + c + d;
  if (trials <= 0) {
    throw new RangeError('pairedAgent total trials must be positive.');
  }

  const treatmentSuccesses = a + c;
  const controlSuccesses = a + b;
  const treatmentWilson = wilsonInterval95(treatmentSuccesses, trials);
  const controlWilson = wilsonInterval95(controlSuccesses, trials);
  const mcnemar = mcnemarMidP(b, c);

  return {
    layer: 'HR1_AP50_paired_agent',
    name: input.name || 'paired_treatment_vs_control',
    trials,
    contingency: { a, b, c, d },
    treatment: treatmentWilson,
    control: controlWilson,
    delta: treatmentWilson.proportion - controlWilson.proportion,
    mcnemar,
  };
}

function summarizeBinaryArm(arm, label) {
  if (Array.isArray(arm)) {
    if (arm.length === 0) throw new RangeError(`${label} array must be non-empty.`);
    let successes = 0;
    for (const v of arm) successes += toBool01(v);
    return wilsonInterval95(successes, arm.length);
  }
  if (arm && typeof arm === 'object' && Number.isInteger(arm.successes) && Number.isInteger(arm.trials)) {
    return wilsonInterval95(arm.successes, arm.trials);
  }
  throw new TypeError(`${label} must be an array of binary outcomes or { successes, trials }.`);
}

/**
 * Layer 2 (HR2): Fresh-domain before/after evaluator.
 * Computes pre and post Wilson 95% CIs and the pre-to-post delta.
 */
export function evaluateFreshDomainLayer(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('evaluateFreshDomainLayer requires an input object with pre and post.');
  }
  const pre = summarizeBinaryArm(input.pre, 'freshDomain.pre');
  const post = summarizeBinaryArm(input.post, 'freshDomain.post');
  return {
    layer: 'HR2_fresh_domain',
    name: input.name || 'fresh_domain_pre_post',
    pre,
    post,
    delta: post.proportion - pre.proportion,
  };
}

/**
 * Layer 3 (HR3): Tracer-fact release evaluator.
 * Measures unique planted fact adoption recall and adoption latency statistics.
 */
export function evaluateTracerFactLayer(events) {
  const list = Array.isArray(events) ? events : (events && Array.isArray(events.facts) ? events.facts : null);
  if (!list || list.length === 0) {
    throw new TypeError('evaluateTracerFactLayer requires a non-empty array of probe marker records.');
  }

  const seenIds = new Set();
  const latencies = [];
  let adoptedCount = 0;

  for (let i = 0; i < list.length; i++) {
    const item = list[i];
    if (!item || typeof item !== 'object') {
      throw new TypeError(`Probe marker at index ${i} must be an object.`);
    }
    const id = String(item.id ?? `tracer_${i}`);
    if (seenIds.has(id)) {
      throw new RangeError(`Duplicate probe marker id "${id}".`);
    }
    seenIds.add(id);

    const adopted = Boolean(item.adopted);
    if (adopted) {
      adoptedCount++;
      let lat = null;
      if (typeof item.latencyMs === 'number' && Number.isFinite(item.latencyMs) && item.latencyMs >= 0) {
        lat = item.latencyMs;
      } else if (item.releasedAt && item.observedAt) {
        const diff = Date.parse(item.observedAt) - Date.parse(item.releasedAt);
        if (Number.isFinite(diff) && diff >= 0) lat = diff;
      }
      if (lat !== null) latencies.push(lat);
    }
  }

  const totalPlanted = list.length;
  const recallWilson = wilsonInterval95(adoptedCount, totalPlanted);
  latencies.sort((a, b) => a - b);

  let meanLatencyMs = null;
  let medianLatencyMs = null;
  let p95LatencyMs = null;
  let maxLatencyMs = null;

  if (latencies.length > 0) {
    const sum = latencies.reduce((acc, v) => acc + v, 0);
    meanLatencyMs = sum / latencies.length;
    const mid = Math.floor(latencies.length / 2);
    medianLatencyMs = latencies.length % 2 === 1
      ? latencies[mid]
      : (latencies[mid - 1] + latencies[mid]) / 2;
    p95LatencyMs = quantileSorted(latencies, 0.95);
    maxLatencyMs = latencies[latencies.length - 1];
  }

  return {
    layer: 'HR3_tracer_fact',
    totalPlanted,
    adoptedCount,
    recall: recallWilson.proportion,
    recallWilson,
    latencyMs: {
      observed: latencies.length,
      mean: meanLatencyMs,
      median: medianLatencyMs,
      p95: p95LatencyMs,
      max: maxLatencyMs,
    },
  };
}

function buildRatingMatrixFromItems(items, categoriesInput) {
  if (!Array.isArray(items) || items.length === 0) {
    throw new RangeError('judgeCalibration.items must be a non-empty array.');
  }
  const categories = Array.isArray(categoriesInput) && categoriesInput.length >= 2
    ? categoriesInput.map(String)
    : [...new Set(items.flatMap((it) => (Array.isArray(it.ratings) ? it.ratings.map(String) : [])))].sort();

  if (categories.length < 2) {
    throw new RangeError('judgeCalibration requires at least 2 rating categories.');
  }
  const catIndex = new Map(categories.map((c, idx) => [c, idx]));

  const matrix = [];
  for (let i = 0; i < items.length; i++) {
    const ratings = items[i]?.ratings;
    if (!Array.isArray(ratings) || ratings.length < 2) {
      throw new RangeError(`judgeCalibration.items[${i}].ratings must contain at least 2 grader ratings.`);
    }
    const row = new Array(categories.length).fill(0);
    for (const label of ratings) {
      const idx = catIndex.get(String(label));
      if (idx === undefined) {
        throw new RangeError(`Unknown category "${label}" at item ${i}.`);
      }
      row[idx] += 1;
    }
    matrix.push(row);
  }
  return { matrix, categories };
}

/**
 * Layer 4 (HR4 / E9): 200-answer 3-family blind judge calibration evaluator.
 * Computes Fleiss kappa directly and fails closed (passed: false) when kappa < 0.85.
 */
export function evaluateJudgeCalibrationLayer(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('evaluateJudgeCalibrationLayer requires an input object.');
  }

  const graders = Array.isArray(input.graders)
    ? [...new Set(input.graders.map((g) => String(g).trim()).filter(Boolean))]
    : [];

  let matrix;
  if (Array.isArray(input.ratings)) {
    matrix = input.ratings;
  } else if (Array.isArray(input.matrix)) {
    matrix = input.matrix;
  } else if (Array.isArray(input.items)) {
    matrix = buildRatingMatrixFromItems(input.items, input.categories).matrix;
  } else {
    throw new TypeError('judgeCalibration requires ratings matrix or items array.');
  }

  const fk = fleissKappa(matrix);
  const graderCountOk = graders.length === 0 ? fk.ratersPerSubject >= 3 : graders.length >= 3;
  const minAnswers = Number.isInteger(input.minAnswers) ? input.minAnswers : null;
  const sampleCountOk = minAnswers === null ? true : fk.subjects >= minAnswers;
  const kappaOk = fk.kappa >= KAPPA_THRESHOLD;
  const passed = kappaOk && graderCountOk && sampleCountOk;

  const failureReasons = [];
  if (!kappaOk) failureReasons.push(`KAPPA_BELOW_THRESHOLD (${fk.kappa.toFixed(4)} < ${KAPPA_THRESHOLD})`);
  if (!graderCountOk) failureReasons.push('INSUFFICIENT_CROSS_FAMILY_GRADERS');
  if (!sampleCountOk) failureReasons.push(`INSUFFICIENT_CALIBRATION_ANSWERS (${fk.subjects} < ${minAnswers})`);

  return {
    layer: 'HR4_E9_judge_calibration',
    graders,
    threshold: KAPPA_THRESHOLD,
    passed,
    failureReasons,
    matrix,
    fleiss: fk,
  };
}

/**
 * 3-group Staggered Canary Difference-in-Differences (DID) estimator.
 *
 * Groups:
 *   - earlyCanary (alias: early): treated at mid and post periods
 *   - lateCanary (alias: late): treated at post period only
 *   - neverTreated (alias: control): never treated reference group
 *
 * Each group provides { pre, mid, post } finite numeric outcomes.
 */
export function computeStaggeredDid(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('computeStaggeredDid requires an object with earlyCanary, lateCanary, and neverTreated.');
  }

  const early = input.earlyCanary || input.early;
  const late = input.lateCanary || input.late;
  const control = input.neverTreated || input.control;

  const checkGroup = (g, name) => {
    if (!g || typeof g !== 'object') throw new TypeError(`Missing staggered canary group "${name}".`);
    for (const period of ['pre', 'mid', 'post']) {
      if (typeof g[period] !== 'number' || !Number.isFinite(g[period])) {
        throw new RangeError(`Group "${name}.${period}" must be a finite number.`);
      }
    }
    return { pre: g.pre, mid: g.mid, post: g.post };
  };

  const e = checkGroup(early, 'earlyCanary');
  const l = checkGroup(late, 'lateCanary');
  const c = checkGroup(control, 'neverTreated');

  const didEarlyMid = (e.mid - e.pre) - (c.mid - c.pre);
  const didEarlyPost = (e.post - e.pre) - (c.post - c.pre);
  const didLatePost = (l.post - l.mid) - (c.post - c.mid);
  const preTrendDelta = (l.mid - l.pre) - (c.mid - c.pre);
  const att = (didEarlyMid + didEarlyPost + didLatePost) / 3;

  return {
    estimator: 'staggered_canary_did_3group',
    att,
    didEarlyMid,
    didEarlyPost,
    didLatePost,
    preTrendDelta,
    groups: {
      earlyCanary: e,
      lateCanary: l,
      neverTreated: c,
    },
  };
}

/**
 * Run the complete 4-layer causal proof harness and emit a proof bundle JSON
 * compatible with auditProofBundle(). Fails closed when kappa < 0.85 or any
 * audit gate fails.
 */
export function runProofHarness(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new TypeError('runProofHarness requires a configuration object.');
  }

  const pairedAgent = evaluatePairedAgentLayer(config.pairedAgent);
  const freshDomain = evaluateFreshDomainLayer(config.freshDomain);
  const tracerFacts = evaluateTracerFactLayer(config.tracerFacts);
  const judgeCalibration = evaluateJudgeCalibrationLayer(config.judgeCalibration);
  const staggeredCanary = config.staggeredCanary ? computeStaggeredDid(config.staggeredCanary) : null;

  const preregDoc = config.preregistration?.document ?? config.preregistration ?? {
    protocol: 'trooth-rfc-003-v3.2',
    layers: ['HR1', 'HR2', 'HR3', 'HR4'],
  };
  const preregHash = typeof config.preregistration?.hash === 'string' && /^[0-9a-f]{64}$/i.test(config.preregistration.hash)
    ? config.preregistration.hash.toLowerCase()
    : sha256Canonical(preregDoc);

  const witnesses = Array.isArray(config.witnesses) ? config.witnesses : [];

  const expectedRuns = Number.isInteger(config.runs?.expectedRuns)
    ? config.runs.expectedRuns
    : pairedAgent.trials;
  const observedRuns = Number.isInteger(config.runs?.observedRuns)
    ? config.runs.observedRuns
    : pairedAgent.trials;

  const runsBlock = {
    expectedRuns,
    observedRuns,
    ...(Array.isArray(config.runs?.records) ? { records: config.runs.records } : {}),
  };

  const wilson = [
    {
      name: `${pairedAgent.name}_treatment`,
      successes: pairedAgent.treatment.successes,
      trials: pairedAgent.treatment.trials,
      reportedLower: pairedAgent.treatment.lower,
      reportedUpper: pairedAgent.treatment.upper,
    },
    {
      name: `${pairedAgent.name}_control`,
      successes: pairedAgent.control.successes,
      trials: pairedAgent.control.trials,
      reportedLower: pairedAgent.control.lower,
      reportedUpper: pairedAgent.control.upper,
    },
    {
      name: `${freshDomain.name}_pre`,
      successes: freshDomain.pre.successes,
      trials: freshDomain.pre.trials,
      reportedLower: freshDomain.pre.lower,
      reportedUpper: freshDomain.pre.upper,
    },
    {
      name: `${freshDomain.name}_post`,
      successes: freshDomain.post.successes,
      trials: freshDomain.post.trials,
      reportedLower: freshDomain.post.lower,
      reportedUpper: freshDomain.post.upper,
    },
    {
      name: 'tracer_fact_recall',
      successes: tracerFacts.recallWilson.successes,
      trials: tracerFacts.recallWilson.trials,
      reportedLower: tracerFacts.recallWilson.lower,
      reportedUpper: tracerFacts.recallWilson.upper,
    },
  ];

  const mcnemar = [
    {
      name: pairedAgent.name,
      b: pairedAgent.contingency.b,
      c: pairedAgent.contingency.c,
      reportedMidP: pairedAgent.mcnemar.midP,
    },
  ];

  if (Array.isArray(config.additionalMcnemar)) {
    for (const extra of config.additionalMcnemar) {
      const mc = mcnemarMidP(extra.b, extra.c);
      mcnemar.push({
        name: extra.name || `pair_${mcnemar.length}`,
        b: mc.b,
        c: mc.c,
        reportedMidP: mc.midP,
      });
    }
  }

  const pValues = mcnemar.map((m) => m.reportedMidP);
  const reportedHolmBonferroni = holmBonferroni(pValues);

  const layers = {
    pairedAgent,
    freshDomain,
    tracerFacts,
    judgeCalibration: {
      layer: judgeCalibration.layer,
      graders: judgeCalibration.graders,
      threshold: judgeCalibration.threshold,
      passed: judgeCalibration.passed,
      failureReasons: judgeCalibration.failureReasons,
      fleiss: judgeCalibration.fleiss,
    },
    staggeredCanary,
  };

  const bundle = {
    schema: 'trooth.rfc003-proof-bundle.v1',
    preregistration: {
      hash: preregHash,
      document: preregDoc,
    },
    witnesses,
    runs: runsBlock,
    wilson,
    mcnemar,
    pValues,
    reportedHolmBonferroni,
    fleissRatings: judgeCalibration.matrix,
    reportedKappa: judgeCalibration.fleiss.kappa,
    layers,
  };

  const audit = auditProofBundle(bundle);
  const passed = Boolean(judgeCalibration.passed && audit.ok);
  bundle.passed = passed;

  return {
    passed,
    bundle,
    audit,
    layers,
  };
}

async function readResponsePayload(res) {
  if (!res) return { json: null, text: '' };
  if (typeof res.text === 'function') {
    const text = await res.text();
    try {
      return { json: JSON.parse(text), text };
    } catch {
      return { json: null, text };
    }
  }
  if (typeof res.json === 'function') {
    try {
      const json = await res.json();
      return { json, text: JSON.stringify(json) };
    } catch {
      return { json: null, text: '' };
    }
  }
  return { json: null, text: '' };
}

function getHeader(res, name) {
  if (!res || !res.headers) return null;
  if (typeof res.headers.get === 'function') {
    return res.headers.get(name);
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(res.headers)) {
    if (k.toLowerCase() === lower) return String(v);
  }
  return null;
}

/**
 * Live Production Mode A + Mode B Probe Runner (RFC-003 Step 26.1).
 * Probes the 4 production surfaces and returns a canonical SHA-256 readiness receipt.
 */
export async function probeLiveProductionSurfaces({
  apiOrigin = 'https://api.trooth.co',
  mcpOrigin = 'https://mcp.trooth.co',
  domain = 'trooth.co',
  atomicTopic = 'refunds',
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new TypeError('probeLiveProductionSurfaces requires a fetchImpl function.');
  }

  // R74 (CodeQL js/polynomial-redos): trailing slashes trimmed without a regular expression.
  const cleanApi = trimTrailingSlashes(String(apiOrigin));
  const cleanMcp = trimTrailingSlashes(String(mcpOrigin));
  const safeDomain = encodeURIComponent(String(domain));
  const safeTopic = encodeURIComponent(String(atomicTopic));

  const atomicUrl = `${cleanApi}/public/semanto/v3/atomic/${safeDomain}/${safeTopic}`;
  const citationsUrl = `${cleanApi}/public/semanto/v3/citations/${safeDomain}`;
  const feedUrl = `${cleanApi}/.well-known/trooth-feed.json`;
  const manifestUrl = `${cleanMcp}/v3/manifest.json`;

  // 1) Mode A atomic answer-page
  let atomicAnswerPage;
  try {
    const res = await fetchImpl(atomicUrl, { headers: { Accept: 'application/json, text/plain' } });
    const { json, text } = await readResponsePayload(res);
    const headerFlag = getHeader(res, 'trooth-semanto-atomic');
    const atomicFlag =
      headerFlag === '1' ||
      json?.['trooth-semanto-atomic'] === 1 ||
      json?.['trooth-semanto-atomic'] === '1' ||
      /trooth-semanto-atomic\s*:\s*1/i.test(text);
    const rawTokens =
      json?.page?.token_count ??
      json?.page?.tokenCount ??
      json?.token_count ??
      json?.tokenCount ??
      (getHeader(res, 'x-trooth-token-count') !== null ? Number(getHeader(res, 'x-trooth-token-count')) : null);
    const tokenCount = typeof rawTokens === 'number' && Number.isFinite(rawTokens) ? rawTokens : null;
    const tokenCountOk = tokenCount !== null && tokenCount <= 350;
    const ok = res.status === 200 && atomicFlag && tokenCountOk;
    atomicAnswerPage = {
      mode: 'A',
      surface: 'atomic_answer_page',
      url: atomicUrl,
      status: res.status,
      atomicHeaderPresent: atomicFlag,
      token_count: tokenCount,
      maxTokens: 350,
      ok,
    };
  } catch (err) {
    atomicAnswerPage = {
      mode: 'A',
      surface: 'atomic_answer_page',
      url: atomicUrl,
      status: null,
      atomicHeaderPresent: false,
      token_count: null,
      maxTokens: 350,
      ok: false,
      error: err?.message || String(err),
    };
  }

  // 2) Mode A durable citation registry
  let citationRegistry;
  try {
    const res = await fetchImpl(citationsUrl, { headers: { Accept: 'application/json' } });
    const { json } = await readResponsePayload(res);
    const count = typeof json?.count === 'number'
      ? json.count
      : (Array.isArray(json?.citations) ? json.citations.length : 0);
    const ok = res.status === 200 && count > 0;
    citationRegistry = {
      mode: 'A',
      surface: 'citation_registry',
      url: citationsUrl,
      status: res.status,
      count,
      ok,
    };
  } catch (err) {
    citationRegistry = {
      mode: 'A',
      surface: 'citation_registry',
      url: citationsUrl,
      status: null,
      count: 0,
      ok: false,
      error: err?.message || String(err),
    };
  }

  // 3) Mode A .well-known feed
  let wellKnownFeed;
  try {
    const res = await fetchImpl(feedUrl, { headers: { Accept: 'application/json' } });
    const { json } = await readResponsePayload(res);
    const claimCount = typeof json?.claim_count === 'number'
      ? json.claim_count
      : (Array.isArray(json?.claims) ? json.claims.length : 0);
    const ok = res.status === 200 && Number.isFinite(claimCount);
    wellKnownFeed = {
      mode: 'A',
      surface: 'well_known_feed',
      url: feedUrl,
      status: res.status,
      claim_count: claimCount,
      ok,
    };
  } catch (err) {
    wellKnownFeed = {
      mode: 'A',
      surface: 'well_known_feed',
      url: feedUrl,
      status: null,
      claim_count: 0,
      ok: false,
      error: err?.message || String(err),
    };
  }

  // 4) Mode B MCP v3 manifest & check_claim
  let mcpManifest;
  try {
    const res = await fetchImpl(manifestUrl, { headers: { Accept: 'application/json' } });
    const { json } = await readResponsePayload(res);
    const sigValue =
      (typeof json?.signature === 'string' && json.signature.trim()) ||
      (typeof json?.signature?.value === 'string' && json.signature.value.trim()) ||
      (typeof json?.ed25519_signature === 'string' && json.ed25519_signature.trim()) ||
      (typeof json?.ed25519_signature?.signature === 'string' && json.ed25519_signature.signature.trim()) ||
      (typeof json?.ed25519_signature?.value === 'string' && json.ed25519_signature.value.trim()) ||
      (typeof json?.signatures?.ed25519 === 'string' && json.signatures.ed25519.trim()) ||
      (getHeader(res, 'x-trooth-signature') || '').trim();
    const signaturePresent = Boolean(sigValue);
    const tools = Array.isArray(json?.tools) ? json.tools : [];
    const hasCheckClaim = tools.some((t) => t && t.name === 'check_claim');
    const ok = res.status === 200 && signaturePresent;
    mcpManifest = {
      mode: 'B',
      surface: 'mcp_v3_manifest',
      url: manifestUrl,
      status: res.status,
      signaturePresent,
      hasCheckClaim,
      toolCount: tools.length,
      ok,
    };
  } catch (err) {
    mcpManifest = {
      mode: 'B',
      surface: 'mcp_v3_manifest',
      url: manifestUrl,
      status: null,
      signaturePresent: false,
      hasCheckClaim: false,
      toolCount: 0,
      ok: false,
      error: err?.message || String(err),
    };
  }

  const surfaces = {
    atomicAnswerPage,
    citationRegistry,
    wellKnownFeed,
    mcpManifest,
  };

  const ok =
    atomicAnswerPage.ok &&
    citationRegistry.ok &&
    wellKnownFeed.ok &&
    mcpManifest.ok;

  const checkedAt = new Date().toISOString();
  const receiptBody = {
    schema: 'trooth.rfc003-live-readiness.v1',
    ok,
    domain,
    atomicTopic,
    apiOrigin: cleanApi,
    mcpOrigin: cleanMcp,
    checkedAt,
    surfaces,
  };
  const receiptSha256 = sha256Canonical(receiptBody);

  return {
    ...receiptBody,
    receiptSha256,
  };
}

export const THREE_BUCKET_OUTCOMES = Object.freeze([
  'exact',
  'confident_hallucination',
  'honest_abstention',
]);

export const AUTONOMOUS_ARM_TYPES = Object.freeze([
  'autonomous_open_web_zero_injection',
  'direct_mcp_v3',
  'non_customer_public_baseline',
]);

const THREE_BUCKET_SET = new Set(THREE_BUCKET_OUTCOMES);

/**
 * Summarize outcomes across three disjoint buckets:
 *   - 'exact'
 *   - 'confident_hallucination'
 *   - 'honest_abstention'
 *
 * Computes separate exact counts, rates, and Wilson 95% confidence intervals
 * for each bucket so abstentions are never merged with wrong answers.
 *
 * @param {Array<{ id?: string, outcome: string }>} records
 */
export function summarizeThreeBucketOutcomes(records) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new RangeError('records must be a non-empty array.');
  }

  const seenIds = new Set();
  const counts = {
    exact: 0,
    confident_hallucination: 0,
    honest_abstention: 0,
  };

  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    if (!rec || typeof rec !== 'object') {
      throw new TypeError(`Record at index ${i} must be an object.`);
    }
    const id = rec.id !== undefined && rec.id !== null ? String(rec.id) : `item_${i}`;
    if (seenIds.has(id)) {
      throw new RangeError(`Duplicate record id "${id}".`);
    }
    seenIds.add(id);

    const outcome = String(rec.outcome ?? '').trim();
    if (!THREE_BUCKET_SET.has(outcome)) {
      throw new RangeError(`Unsupported outcome "${outcome}" at index ${i}.`);
    }
    counts[outcome] += 1;
  }

  const total = records.length;
  const exactWilson = wilsonInterval95(counts.exact, total);
  const wrongWilson = wilsonInterval95(counts.confident_hallucination, total);
  const abstentionWilson = wilsonInterval95(counts.honest_abstention, total);

  return {
    total,
    counts: {
      exact: counts.exact,
      confident_hallucination: counts.confident_hallucination,
      honest_abstention: counts.honest_abstention,
    },
    rates: {
      exact: exactWilson.proportion,
      confident_hallucination: wrongWilson.proportion,
      honest_abstention: abstentionWilson.proportion,
    },
    wilson: {
      exact: exactWilson,
      confident_hallucination: wrongWilson,
      honest_abstention: abstentionWilson,
    },
    buckets: {
      exact: {
        count: counts.exact,
        rate: exactWilson.proportion,
        wilson: exactWilson,
      },
      confident_hallucination: {
        count: counts.confident_hallucination,
        rate: wrongWilson.proportion,
        wilson: wrongWilson,
      },
      honest_abstention: {
        count: counts.honest_abstention,
        rate: abstentionWilson.proportion,
        wilson: abstentionWilson,
      },
    },
  };
}

/**
 * Build a blind N x K rating matrix from 3 independent judge families,
 * stripping all model/arm metadata, computing Fleiss' kappa, and enforcing
 * the kappa >= 0.85 gate.
 *
 * @param {Array<{ itemId?: string, id?: string, ratings: string[] }>} judgeRatings
 * @param {string[]} [categories]
 */
export function buildBlindThreeFamilyKappaMatrix(
  judgeRatings,
  categories = ['exact', 'confident_hallucination', 'honest_abstention'],
) {
  if (!Array.isArray(judgeRatings) || judgeRatings.length === 0) {
    throw new RangeError('judgeRatings must be a non-empty array.');
  }
  if (!Array.isArray(categories) || categories.length < 2) {
    throw new RangeError('categories must contain at least 2 labels.');
  }

  const normalizedCategories = categories.map((c) => String(c).trim());
  const catIndex = new Map();
  for (let i = 0; i < normalizedCategories.length; i++) {
    const label = normalizedCategories[i];
    if (!label || catIndex.has(label)) {
      throw new RangeError(`Invalid or duplicate category "${label}".`);
    }
    catIndex.set(label, i);
  }

  const blindItems = [];
  const matrix = [];
  let expectedRaters = null;

  for (let i = 0; i < judgeRatings.length; i++) {
    const entry = judgeRatings[i];
    if (!entry || typeof entry !== 'object') {
      throw new TypeError(`judgeRatings[${i}] must be an object.`);
    }
    const ratings = entry.ratings;
    if (!Array.isArray(ratings) || ratings.length < 3) {
      throw new RangeError(`judgeRatings[${i}].ratings must contain at least 3 independent family ratings.`);
    }
    if (expectedRaters === null) {
      expectedRaters = ratings.length;
    } else if (ratings.length !== expectedRaters) {
      throw new RangeError(`judgeRatings[${i}].ratings length ${ratings.length} does not match ${expectedRaters}.`);
    }

    const row = new Array(normalizedCategories.length).fill(0);
    const cleanedRatings = [];
    for (const rawLabel of ratings) {
      const label = String(rawLabel).trim();
      const idx = catIndex.get(label);
      if (idx === undefined) {
        throw new RangeError(`Unknown rating label "${label}" at index ${i}.`);
      }
      row[idx] += 1;
      cleanedRatings.push(label);
    }

    const itemId = String(entry.itemId ?? entry.id ?? `item_${i}`);
    // Strip all model, provider, arm, or prompt metadata from blind items
    blindItems.push({ itemId, ratings: cleanedRatings });
    matrix.push(row);
  }

  const fleiss = fleissKappa(matrix);
  const threshold = KAPPA_THRESHOLD;
  const passed = fleiss.kappa >= threshold;
  const failureReasons = passed
    ? []
    : [`KAPPA_BELOW_THRESHOLD (${fleiss.kappa.toFixed(4)} < ${threshold})`];

  return {
    categories: normalizedCategories,
    items: blindItems,
    matrix,
    fleiss,
    kappa: fleiss.kappa,
    reportedKappa: fleiss.kappa,
    threshold,
    passed,
    failureReasons,
  };
}

function normalizePairedOutcomesInput(pairedOutcomes) {
  if (!pairedOutcomes) {
    return {
      threeBucket: null,
      pairedAgent: null,
      wilson: [],
      mcnemar: [],
      inferredCount: 0,
    };
  }

  // Shape A: { treatment: [{ id, outcome }], control: [{ id, outcome }] }
  if (
    typeof pairedOutcomes === 'object' &&
    !Array.isArray(pairedOutcomes) &&
    Array.isArray(pairedOutcomes.treatment) &&
    Array.isArray(pairedOutcomes.control)
  ) {
    if (pairedOutcomes.treatment.length !== pairedOutcomes.control.length) {
      throw new RangeError('pairedOutcomes.treatment and pairedOutcomes.control must have equal length.');
    }
    const treatmentSummary = summarizeThreeBucketOutcomes(pairedOutcomes.treatment);
    const controlSummary = summarizeThreeBucketOutcomes(pairedOutcomes.control);

    const pairs = pairedOutcomes.treatment.map((t, idx) => ({
      treatment: t.outcome === 'exact' ? 1 : 0,
      control: pairedOutcomes.control[idx].outcome === 'exact' ? 1 : 0,
    }));
    const pairedAgent = evaluatePairedAgentLayer({
      name: 'autonomous_paired_exact',
      pairs,
    });

    const wilson = [
      ...THREE_BUCKET_OUTCOMES.map((bucket) => ({
        name: `treatment_${bucket}`,
        successes: treatmentSummary.wilson[bucket].successes,
        trials: treatmentSummary.wilson[bucket].trials,
        reportedLower: treatmentSummary.wilson[bucket].lower,
        reportedUpper: treatmentSummary.wilson[bucket].upper,
      })),
      ...THREE_BUCKET_OUTCOMES.map((bucket) => ({
        name: `control_${bucket}`,
        successes: controlSummary.wilson[bucket].successes,
        trials: controlSummary.wilson[bucket].trials,
        reportedLower: controlSummary.wilson[bucket].lower,
        reportedUpper: controlSummary.wilson[bucket].upper,
      })),
    ];

    const mcnemar = [
      {
        name: pairedAgent.name,
        b: pairedAgent.contingency.b,
        c: pairedAgent.contingency.c,
        reportedMidP: pairedAgent.mcnemar.midP,
      },
    ];

    return {
      threeBucket: {
        treatment: treatmentSummary,
        control: controlSummary,
      },
      pairedAgent,
      wilson,
      mcnemar,
      inferredCount: pairedOutcomes.treatment.length,
    };
  }

  // Shape B or C: Array
  if (Array.isArray(pairedOutcomes) && pairedOutcomes.length > 0) {
    const first = pairedOutcomes[0];
    // Shape B1: Array<{ id, treatment, control }> with 3-bucket strings
    if (
      first &&
      typeof first === 'object' &&
      typeof (first.treatmentOutcome ?? first.treatment) === 'string' &&
      typeof (first.controlOutcome ?? first.control) === 'string'
    ) {
      const treatmentRecords = pairedOutcomes.map((row, i) => ({
        id: row.id ?? `item_${i}`,
        outcome: row.treatmentOutcome ?? row.treatment,
      }));
      const controlRecords = pairedOutcomes.map((row, i) => ({
        id: row.id ?? `item_${i}`,
        outcome: row.controlOutcome ?? row.control,
      }));
      return normalizePairedOutcomesInput({
        treatment: treatmentRecords,
        control: controlRecords,
      });
    }

    // Shape B2: Array<{ id, treatment: bool|0|1, control: bool|0|1 }>
    if (
      first &&
      typeof first === 'object' &&
      ('treatment' in first) &&
      ('control' in first)
    ) {
      const pairedAgent = evaluatePairedAgentLayer({
        name: 'autonomous_paired_exact',
        pairs: pairedOutcomes,
      });
      const wilson = [
        {
          name: 'treatment_exact',
          successes: pairedAgent.treatment.successes,
          trials: pairedAgent.treatment.trials,
          reportedLower: pairedAgent.treatment.lower,
          reportedUpper: pairedAgent.treatment.upper,
        },
        {
          name: 'control_exact',
          successes: pairedAgent.control.successes,
          trials: pairedAgent.control.trials,
          reportedLower: pairedAgent.control.lower,
          reportedUpper: pairedAgent.control.upper,
        },
      ];
      const mcnemar = [
        {
          name: pairedAgent.name,
          b: pairedAgent.contingency.b,
          c: pairedAgent.contingency.c,
          reportedMidP: pairedAgent.mcnemar.midP,
        },
      ];
      return {
        threeBucket: null,
        pairedAgent,
        wilson,
        mcnemar,
        inferredCount: pairedOutcomes.length,
      };
    }

    // Shape C: Single-arm Array<{ id, outcome }>
    if (first && typeof first === 'object' && 'outcome' in first) {
      const summary = summarizeThreeBucketOutcomes(pairedOutcomes);
      const wilson = THREE_BUCKET_OUTCOMES.map((bucket) => ({
        name: `arm_${bucket}`,
        successes: summary.wilson[bucket].successes,
        trials: summary.wilson[bucket].trials,
        reportedLower: summary.wilson[bucket].lower,
        reportedUpper: summary.wilson[bucket].upper,
      }));
      return {
        threeBucket: summary,
        pairedAgent: null,
        wilson,
        mcnemar: [],
        inferredCount: pairedOutcomes.length,
      };
    }
  }

  throw new TypeError('pairedOutcomes must be a non-empty array or { treatment, control } object.');
}

/**
 * Build a zero-injection autonomous proof bundle compatible with
 * auditProofBundle(bundle, { strictCrypto: true }).
 */
export function buildAutonomousProofBundle({
  preregistrationDoc,
  witnesses = [],
  armType,
  nonCustomerDisclaimer,
  mechanismSeparation,
  serverCrawlTelemetry = null,
  pairedOutcomes,
  judgeRatings,
  expectedRuns,
  observedRuns,
} = {}) {
  if (!AUTONOMOUS_ARM_TYPES.includes(armType)) {
    throw new RangeError(
      `armType must be one of: ${AUTONOMOUS_ARM_TYPES.join(', ')}.`,
    );
  }

  const disclaimerText = typeof nonCustomerDisclaimer === 'string'
    ? nonCustomerDisclaimer.trim()
    : '';
  if (armType === 'non_customer_public_baseline' && !disclaimerText) {
    throw new RangeError(
      'nonCustomerDisclaimer is required when armType is non_customer_public_baseline.',
    );
  }

  if (!mechanismSeparation || typeof mechanismSeparation !== 'object' || Array.isArray(mechanismSeparation)) {
    throw new RangeError(
      'mechanismSeparation must explicitly separate accuracyMechanism and provenanceMechanism.',
    );
  }
  const accuracyMechanism = typeof mechanismSeparation.accuracyMechanism === 'string'
    ? mechanismSeparation.accuracyMechanism.trim()
    : '';
  const provenanceMechanism = typeof mechanismSeparation.provenanceMechanism === 'string'
    ? mechanismSeparation.provenanceMechanism.trim()
    : '';
  if (!accuracyMechanism || !provenanceMechanism) {
    throw new RangeError(
      'mechanismSeparation requires non-empty accuracyMechanism and provenanceMechanism strings.',
    );
  }
  if (accuracyMechanism.toLowerCase() === provenanceMechanism.toLowerCase()) {
    throw new RangeError(
      'accuracyMechanism and provenanceMechanism must be distinct.',
    );
  }

  if (!preregistrationDoc || (typeof preregistrationDoc !== 'object' && typeof preregistrationDoc !== 'string')) {
    throw new TypeError('preregistrationDoc is required.');
  }
  const preregHash = typeof preregistrationDoc === 'string'
    ? createHash('sha256').update(preregistrationDoc, 'utf8').digest('hex')
    : sha256Canonical(preregistrationDoc);

  const normalizedOutcomes = normalizePairedOutcomesInput(pairedOutcomes);
  const kappaResult = buildBlindThreeFamilyKappaMatrix(judgeRatings);

  const resolvedExpectedRuns = Number.isInteger(expectedRuns)
    ? expectedRuns
    : (normalizedOutcomes.inferredCount || kappaResult.matrix.length);
  const resolvedObservedRuns = Number.isInteger(observedRuns)
    ? observedRuns
    : resolvedExpectedRuns;

  const pValues = normalizedOutcomes.mcnemar.map((m) => m.reportedMidP);
  const reportedHolmBonferroni = holmBonferroni(pValues);

  return {
    schema: 'trooth.rfc003-autonomous-proof-bundle.v1',
    armType,
    nonCustomerDisclaimer: disclaimerText || null,
    mechanismSeparation: {
      accuracyMechanism,
      provenanceMechanism,
    },
    serverCrawlTelemetry,
    preregistration: {
      hash: preregHash,
      document: preregistrationDoc,
    },
    witnesses: Array.isArray(witnesses) ? witnesses : [],
    runs: {
      expectedRuns: resolvedExpectedRuns,
      observedRuns: resolvedObservedRuns,
    },
    threeBucketOutcomes: normalizedOutcomes.threeBucket,
    pairedAgent: normalizedOutcomes.pairedAgent,
    wilson: normalizedOutcomes.wilson,
    mcnemar: normalizedOutcomes.mcnemar,
    pValues,
    reportedHolmBonferroni,
    fleiss: {
      matrix: kappaResult.matrix,
      reportedKappa: kappaResult.reportedKappa,
      categories: kappaResult.categories,
      threshold: kappaResult.threshold,
      passed: kappaResult.passed,
      failureReasons: kappaResult.failureReasons,
    },
    fleissRatings: kappaResult.matrix,
    reportedKappa: kappaResult.reportedKappa,
    passed: kappaResult.passed,
  };
}

function trimTrailingSlashes(value) {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end -= 1;
  return value.slice(0, end);
}
