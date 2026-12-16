// bin/lib/conformal-guard.mjs: Constrained-Skeleton Realization & Mode C ACI Guard (RFC-003 Steps 18 and 19).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Compiles signed ClaimAtoms into a locked skeleton template, runs online
// shift-aware Adaptive Conformal Inference (ACI), enforces fail-closed Mode C
// with at most two repair retries, and emits a Proof-Carrying Answer (PCA)
// receipt carrying SHA-256 digests of inputs and outputs.

import { createHash } from 'node:crypto';
import { canonicalizeRecord } from './jcs.mjs';
import { normalizeSlotText } from './lexical-normalizer.mjs';
import { checkSlotsAgainstRecord, scanCanonicalTokens } from './slot-guard.mjs';

export class ConformalCalibrationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConformalCalibrationError';
  }
}

export class ModeCFailClosedError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ModeCFailClosedError';
  }
}

export class SkeletonLockError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SkeletonLockError';
  }
}

function sha256Canonical(value) {
  const bytes = canonicalizeRecord(value);
  return createHash('sha256').update(bytes, 'utf8').digest('hex');
}

/**
 * Compile signed ClaimAtoms and a rule evaluation result into a locked skeleton template.
 *
 * @param {Array<object>} claimAtoms
 * @param {object} [ruleResult]
 */
export function compileSkeleton(claimAtoms, ruleResult = {}) {
  if (!Array.isArray(claimAtoms) || claimAtoms.length === 0) {
    throw new SkeletonLockError('compileSkeleton requires a non-empty array of signed ClaimAtoms.');
  }

  const ruleDecision = ruleResult && typeof ruleResult.decision === 'string'
    ? ruleResult.decision
    : 'allow';
  const normOptions = ruleResult && ruleResult.options ? ruleResult.options : {};

  const slots = [];
  const slotMap = Object.create(null);

  for (let i = 0; i < claimAtoms.length; i++) {
    const atom = claimAtoms[i];
    if (!atom || typeof atom !== 'object') {
      throw new SkeletonLockError(`ClaimAtom at index ${i} must be an object.`);
    }
    const name = String(atom.slot || atom.name || atom.id || `slot_${i}`);
    const rawValue = atom.canonical ?? atom.value;
    if (rawValue === undefined || rawValue === null) {
      throw new SkeletonLockError(`ClaimAtom "${name}" is missing a value.`);
    }
    const canonicalValue = normalizeSlotText(String(rawValue), normOptions);
    const type = String(atom.type || 'text');
    const digest = sha256Canonical({ name, type, canonicalValue });

    const lockedSlot = Object.freeze({
      name,
      type,
      canonicalValue,
      required: atom.required !== false,
      locked: true,
      digest,
    });
    slots.push(lockedSlot);
    slotMap[name] = lockedSlot;
  }

  let template;
  if (ruleResult && typeof ruleResult.template === 'string' && ruleResult.template.trim().length > 0) {
    template = ruleResult.template;
    const placeholderRe = /\{\{([a-zA-Z0-9_.-]+)\}\}/g;
    let m;
    while ((m = placeholderRe.exec(template))) {
      const slotName = m[1];
      if (!Object.prototype.hasOwnProperty.call(slotMap, slotName)) {
        throw new SkeletonLockError(`Template references unsigned slot placeholder "{{${slotName}}}".`);
      }
    }
  } else {
    template = slots.map((s) => `${s.name}: {{${s.name}}}`).join('; ');
  }

  const frozenSlots = Object.freeze(slots);
  const frozenSlotMap = Object.freeze(slotMap);
  const skeletonDigest = sha256Canonical({
    version: 'rfc003-skeleton.v1',
    ruleDecision,
    template,
    slots: frozenSlots,
  });

  const realize = (proposedOverrides = {}) => {
    if (ruleDecision === 'deny' || ruleDecision === 'abstain') {
      throw new SkeletonLockError(`Cannot realize skeleton when rule decision is "${ruleDecision}".`);
    }
    if (proposedOverrides && typeof proposedOverrides === 'object') {
      for (const [key, val] of Object.entries(proposedOverrides)) {
        if (Object.prototype.hasOwnProperty.call(frozenSlotMap, key)) {
          const normalized = normalizeSlotText(String(val), normOptions);
          if (normalized !== frozenSlotMap[key].canonicalValue) {
            throw new SkeletonLockError(
              `Locked slot "${key}" cannot be mutated from "${frozenSlotMap[key].canonicalValue}" to "${normalized}".`,
            );
          }
        }
      }
    }
    return template.replace(/\{\{([a-zA-Z0-9_.-]+)\}\}/g, (_match, slotName) => frozenSlotMap[slotName].canonicalValue);
  };

  return Object.freeze({
    version: 'rfc003-skeleton.v1',
    locked: true,
    ruleDecision,
    abstainRequired: ruleDecision === 'deny' || ruleDecision === 'abstain',
    template,
    slots: frozenSlots,
    slotMap: frozenSlotMap,
    closedWorldLanes: Array.isArray(ruleResult?.closedWorldLanes)
      ? Object.freeze([...ruleResult.closedWorldLanes])
      : Object.freeze([]),
    skeletonDigest,
    realize,
  });
}

function clamp01(x) {
  if (x < 0) return 0;
  if (x > 1) return 1;
  return x;
}

function computeConformalQuantile(sortedValues, alphaT) {
  const n = sortedValues.length;
  if (n === 0) return 1;
  const rank = Math.ceil((n + 1) * (1 - alphaT));
  if (rank <= 1) return sortedValues[0];
  if (rank >= n) return sortedValues[n - 1];
  return sortedValues[rank - 1];
}

/**
 * Create an online shift-aware Adaptive Conformal Inference (ACI) controller.
 * Update rule: alpha_{t+1} = alpha_t + gamma * (alpha - err_t).
 * Refuses calibration sets smaller than minCalibration (default 1000) in strict mode.
 */
export function createAciController({
  alpha = 0.01,
  gamma = 0.005,
  minCalibration = 1000,
  calibrationSet = null,
  strict = true,
} = {}) {
  if (typeof alpha !== 'number' || !Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) {
    throw new RangeError('alpha must be a finite number strictly between 0 and 1.');
  }
  if (typeof gamma !== 'number' || !Number.isFinite(gamma) || gamma <= 0) {
    throw new RangeError('gamma must be a finite positive number.');
  }
  if (!Number.isInteger(minCalibration) || minCalibration < 1) {
    throw new RangeError('minCalibration must be a positive integer.');
  }

  let alphaT = alpha;
  let step = 0;
  let sortedCal = [];
  let calibrated = false;
  let currentQuantile = null;

  function calibrate(samples, opts = {}) {
    const isStrict = opts.strict !== undefined ? Boolean(opts.strict) : true;
    if (!Array.isArray(samples)) {
      throw new ConformalCalibrationError('Calibration samples must be an array of finite numbers.');
    }
    if (isStrict && samples.length < minCalibration) {
      throw new ConformalCalibrationError(
        `Strict conformal mode requires at least ${minCalibration} calibration samples (received ${samples.length}).`,
      );
    }
    if (samples.length === 0) {
      throw new ConformalCalibrationError('Calibration set cannot be empty.');
    }
    const clean = [];
    for (let i = 0; i < samples.length; i++) {
      const v = samples[i];
      if (typeof v !== 'number' || !Number.isFinite(v)) {
        throw new ConformalCalibrationError(`Calibration sample at index ${i} must be a finite number.`);
      }
      clean.push(v);
    }
    clean.sort((a, b) => a - b);
    sortedCal = clean;
    calibrated = true;
    currentQuantile = computeConformalQuantile(sortedCal, alphaT);
    return {
      calibrated: true,
      n: sortedCal.length,
      alpha: alphaT,
      quantile: currentQuantile,
    };
  }

  if (calibrationSet !== null) {
    calibrate(calibrationSet, { strict });
  }

  function update(err) {
    const errVal = typeof err === 'boolean' ? (err ? 1 : 0) : err;
    if (errVal !== 0 && errVal !== 1) {
      throw new RangeError('err must be 0, 1, or a boolean.');
    }
    alphaT = clamp01(alphaT + gamma * (alpha - errVal));
    step += 1;
    if (calibrated) {
      currentQuantile = computeConformalQuantile(sortedCal, alphaT);
    }
    return {
      step,
      err: errVal,
      alpha: alphaT,
      quantile: currentQuantile,
    };
  }

  function threshold() {
    if (!calibrated) {
      throw new ConformalCalibrationError('ACI controller is not calibrated yet.');
    }
    return {
      alpha: alphaT,
      quantile: currentQuantile,
      minConfidence: clamp01(1 - currentQuantile),
    };
  }

  function state() {
    return {
      targetAlpha: alpha,
      alpha: alphaT,
      gamma,
      minCalibration,
      step,
      calibrated,
      calibrationSize: sortedCal.length,
      quantile: currentQuantile,
    };
  }

  return {
    calibrate,
    update,
    threshold,
    state,
  };
}

const ALLOWED_FAIL_MODES = new Set(['abstain', 'block', 'fail-closed']);
const MAX_MODE_C_RETRIES = 2;

/**
 * Enforce Mode C fail-closed guard with at most 2 repair retries and emit a
 * Proof-Carrying Answer (PCA) receipt with SHA-256 digests of inputs and outputs.
 */
export function enforceModeC({
  draft,
  signedSlots = [],
  closedWorldLanes = [],
  nliConfidence,
  aciThreshold,
  failMode = 'abstain',
  retries = 0,
  repairFn = null,
  options = {},
} = {}) {
  const normalizedFailMode = typeof failMode === 'string' ? failMode.trim().toLowerCase() : '';
  if (normalizedFailMode === 'allow' || !ALLOWED_FAIL_MODES.has(normalizedFailMode)) {
    throw new ModeCFailClosedError(
      `Mode C refuses failMode "${failMode}": fail-closed enforcement ("abstain", "block", or "fail-closed") is mandatory.`,
    );
  }

  if (typeof retries === 'number' && (!Number.isInteger(retries) || retries < 0)) {
    throw new RangeError('retries must be a non-negative integer or an array of candidate repair drafts.');
  }

  const inputPayload = {
    draft: typeof draft === 'string' ? draft : null,
    signedSlots,
    closedWorldLanes,
    nliConfidence: typeof nliConfidence === 'number' && Number.isFinite(nliConfidence) ? nliConfidence : null,
    aciThreshold: typeof aciThreshold === 'number' && Number.isFinite(aciThreshold) ? aciThreshold : null,
    failMode: normalizedFailMode,
  };
  const inputDigest = sha256Canonical(inputPayload);

  const evaluateCandidate = (candidateDraft, candidateConfidence) => {
    const slotCheck = checkSlotsAgainstRecord(candidateDraft, signedSlots, closedWorldLanes, options);
    const conformalOk =
      typeof candidateConfidence === 'number' &&
      Number.isFinite(candidateConfidence) &&
      typeof aciThreshold === 'number' &&
      Number.isFinite(aciThreshold) &&
      candidateConfidence >= aciThreshold;
    const reasons = [];
    if (!slotCheck.ok) reasons.push('SLOT_GUARD_VIOLATION');
    if (!conformalOk) reasons.push('CONFORMAL_THRESHOLD_NOT_MET');
    return {
      ok: slotCheck.ok && conformalOk,
      slotCheck,
      conformalCheck: {
        ok: conformalOk,
        nliConfidence: typeof candidateConfidence === 'number' && Number.isFinite(candidateConfidence) ? candidateConfidence : null,
        aciThreshold: typeof aciThreshold === 'number' && Number.isFinite(aciThreshold) ? aciThreshold : null,
      },
      reasons,
    };
  };

  let decision = 'abstain';
  let output = null;
  let retriesUsed = 0;
  let finalEval;
  let reason = null;

  // If caller reports more than 2 retries already spent, fail closed immediately.
  if (typeof retries === 'number' && retries > MAX_MODE_C_RETRIES) {
    finalEval = evaluateCandidate(typeof draft === 'string' ? draft : '', nliConfidence);
    retriesUsed = retries;
    decision = 'abstain';
    output = null;
    reason = 'MAX_RETRIES_EXCEEDED';
  } else {
    let currentDraft = typeof draft === 'string' ? draft : '';
    let currentConf = nliConfidence;
    finalEval = evaluateCandidate(currentDraft, currentConf);

    if (finalEval.ok) {
      decision = 'emit';
      output = currentDraft;
      retriesUsed = typeof retries === 'number' ? retries : 0;
    } else if (Array.isArray(retries)) {
      const candidates = retries.slice(0, MAX_MODE_C_RETRIES);
      for (let i = 0; i < candidates.length; i++) {
        retriesUsed = i + 1;
        const cand = candidates[i];
        const nextDraft = typeof cand === 'string' ? cand : (cand && typeof cand.draft === 'string' ? cand.draft : '');
        const nextConf = cand && typeof cand === 'object' && typeof cand.nliConfidence === 'number'
          ? cand.nliConfidence
          : currentConf;
        finalEval = evaluateCandidate(nextDraft, nextConf);
        if (finalEval.ok) {
          decision = 'emit';
          output = nextDraft;
          break;
        }
      }
      if (decision !== 'emit') {
        reason = retries.length > MAX_MODE_C_RETRIES ? 'MAX_RETRIES_EXCEEDED' : (finalEval.reasons[0] || 'FAIL_CLOSED_ABSTAIN');
      }
    } else if (typeof repairFn === 'function') {
      const priorRetries = typeof retries === 'number' ? retries : 0;
      const remaining = Math.max(0, MAX_MODE_C_RETRIES - priorRetries);
      retriesUsed = priorRetries;
      for (let attempt = 1; attempt <= remaining; attempt++) {
        const repaired = repairFn(currentDraft, finalEval.slotCheck.violations, priorRetries + attempt);
        retriesUsed = priorRetries + attempt;
        const nextDraft = typeof repaired === 'string'
          ? repaired
          : (repaired && typeof repaired.draft === 'string' ? repaired.draft : '');
        const nextConf = repaired && typeof repaired === 'object' && typeof repaired.nliConfidence === 'number'
          ? repaired.nliConfidence
          : currentConf;
        currentDraft = nextDraft;
        currentConf = nextConf;
        finalEval = evaluateCandidate(currentDraft, currentConf);
        if (finalEval.ok) {
          decision = 'emit';
          output = currentDraft;
          break;
        }
      }
      if (decision !== 'emit') {
        reason = finalEval.reasons[0] || 'FAIL_CLOSED_ABSTAIN';
      }
    } else {
      retriesUsed = typeof retries === 'number' ? retries : 0;
      decision = 'abstain';
      output = null;
      reason = retriesUsed >= MAX_MODE_C_RETRIES
        ? 'MAX_RETRIES_EXCEEDED'
        : (finalEval.reasons[0] || 'FAIL_CLOSED_ABSTAIN');
    }
  }

  const outputPayload = {
    decision,
    abstained: decision === 'abstain',
    output,
    reason,
    retriesUsed,
    violations: finalEval.slotCheck.violations,
  };
  const outputDigest = sha256Canonical(outputPayload);

  const receiptBody = {
    schema: 'trooth.pca-receipt.v1',
    mode: 'C',
    failMode: normalizedFailMode,
    decision,
    abstained: decision === 'abstain',
    reason,
    retriesUsed,
    maxRetries: MAX_MODE_C_RETRIES,
    slotCheck: {
      ok: finalEval.slotCheck.ok,
      violationCount: finalEval.slotCheck.violations.length,
      violations: finalEval.slotCheck.violations,
      elapsedMs: Number(finalEval.slotCheck.elapsedMs.toFixed(4)),
    },
    conformalCheck: finalEval.conformalCheck,
    inputDigest,
    outputDigest,
    timestamp: new Date().toISOString(),
  };
  const receiptDigest = sha256Canonical(receiptBody);

  const receipt = {
    ...receiptBody,
    receiptDigest,
  };

  return {
    ok: decision === 'emit',
    decision,
    abstained: decision === 'abstain',
    output,
    reason,
    retriesUsed,
    violations: finalEval.slotCheck.violations,
    receipt,
  };
}

/* --------------------- Dual-NLI (MiniCheck + HHEM-2.3) ------------------- */

const NLI_STOPWORDS = new Set([
  'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'been', 'being',
  'of', 'to', 'in', 'for', 'on', 'with', 'at', 'by', 'from', 'as',
  'into', 'about', 'that', 'this', 'these', 'those', 'it', 'its',
  'and', 'or', 'but', 'if', 'then', 'so', 'than', 'has', 'have', 'had',
  'per', 'via', 'all', 'any', 'our', 'their', 'your', 'we', 'they',
]);

const NEGATION_TOKENS = new Set([
  'no', 'not', 'never', 'none', 'without', 'cannot', 'cant', 'wont',
  'doesnt', 'dont', 'isnt', 'arent', 'prohibited', 'forbidden', 'denied',
  'excluded', 'disabled', 'unavailable', 'refused',
]);

const ANTONYM_PAIRS = [
  ['monthly', 'annual'],
  ['monthly', 'yearly'],
  ['free', 'paid'],
  ['unlimited', 'limited'],
  ['unlimited', 'capped'],
  ['allowed', 'forbidden'],
  ['allowed', 'prohibited'],
  ['enabled', 'disabled'],
  ['included', 'excluded'],
  ['public', 'private'],
  ['active', 'revoked'],
  ['active', 'suspended'],
  ['eu', 'us'],
  ['encrypted', 'unencrypted'],
  ['required', 'optional'],
];

const PERCENT_TOKEN_RE = /\b(\d+(?:\.\d+)?)%/g;
const EMAIL_TOKEN_RE = /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi;

function tokenizeWords(normalizedText) {
  return normalizedText
    .toLowerCase()
    .replace(/['’]/g, '')
    .split(/[^a-z0-9$.%+@_-]+/)
    .filter(Boolean);
}

function contentWords(tokens) {
  return tokens.filter((t) => t.length > 1 && !NLI_STOPWORDS.has(t) && !NEGATION_TOKENS.has(t));
}

function extractTypedSummary(normalizedText) {
  const scanned = scanCanonicalTokens(normalizedText);
  const percents = new Set();
  PERCENT_TOKEN_RE.lastIndex = 0;
  let m;
  while ((m = PERCENT_TOKEN_RE.exec(normalizedText)) !== null) {
    percents.add(`${Number(m[1])}%`);
  }
  const emails = new Set();
  EMAIL_TOKEN_RE.lastIndex = 0;
  while ((m = EMAIL_TOKEN_RE.exec(normalizedText)) !== null) {
    emails.add(m[0].toLowerCase());
  }
  return {
    currency: new Set(scanned.currency.map((t) => t.raw)),
    phone: new Set(scanned.phone.map((t) => t.raw)),
    date: new Set(scanned.date.map((t) => t.raw)),
    number: new Set(scanned.number.map((t) => t.raw)),
    percent: percents,
    email: emails,
  };
}

function countNegations(tokens) {
  let count = 0;
  for (const t of tokens) {
    if (NEGATION_TOKENS.has(t)) count++;
  }
  return count;
}

function countAntonymConflicts(premiseSet, claimSet) {
  let conflicts = 0;
  for (const [a, b] of ANTONYM_PAIRS) {
    if ((premiseSet.has(a) && claimSet.has(b)) || (premiseSet.has(b) && claimSet.has(a))) {
      conflicts++;
    }
  }
  return conflicts;
}

function buildPremiseText(premise, evidence, signedSlots) {
  const parts = [];
  if (typeof premise === 'string' && premise.trim()) parts.push(premise.trim());
  if (typeof evidence === 'string' && evidence.trim()) parts.push(evidence.trim());
  else if (Array.isArray(evidence)) {
    for (const item of evidence) {
      if (typeof item === 'string' && item.trim()) parts.push(item.trim());
      else if (item && typeof item === 'object') {
        const text = item.text ?? item.quote ?? item.canonical ?? item.value;
        if (text !== undefined && text !== null) parts.push(String(text));
      }
    }
  }
  if (Array.isArray(signedSlots)) {
    for (const s of signedSlots) {
      if (!s || typeof s !== 'object') continue;
      const val = s.canonical ?? s.value;
      if (val !== undefined && val !== null) {
        const label = s.slot || s.name || s.id || '';
        parts.push(label ? `${label} ${val}` : String(val));
      }
    }
  } else if (signedSlots && typeof signedSlots === 'object') {
    for (const [k, v] of Object.entries(signedSlots)) {
      if (v && typeof v === 'object') {
        const val = v.canonical ?? v.value;
        if (val !== undefined && val !== null) parts.push(`${k} ${val}`);
      } else if (v !== undefined && v !== null) {
        parts.push(`${k} ${v}`);
      }
    }
  }
  return parts.join(' ; ');
}

function estimateLocalMiniCheck(normPremise, normClaim) {
  if (!normClaim) return 0;
  if (!normPremise) return 0.05;

  const pTyped = extractTypedSummary(normPremise);
  const cTyped = extractTypedSummary(normClaim);

  let typedTotal = 0;
  let typedMatched = 0;
  let typedMismatched = 0;
  for (const kind of ['currency', 'phone', 'date', 'percent', 'email', 'number']) {
    for (const tok of cTyped[kind]) {
      typedTotal++;
      if (pTyped[kind].has(tok)) {
        typedMatched++;
      } else {
        typedMismatched++;
      }
    }
  }

  const pTokens = tokenizeWords(normPremise);
  const cTokens = tokenizeWords(normClaim);
  const pSet = new Set(pTokens);
  const cSet = new Set(cTokens);

  const cContent = contentWords(cTokens);
  const pContentSet = new Set(contentWords(pTokens));
  let matchedContent = 0;
  for (const w of cContent) {
    if (pContentSet.has(w) || pSet.has(w)) matchedContent++;
  }
  const lexicalRecall = cContent.length > 0 ? matchedContent / cContent.length : (typedTotal > 0 ? typedMatched / typedTotal : 0.5);

  const negMismatch = (countNegations(pTokens) % 2) !== (countNegations(cTokens) % 2);
  const antonymHits = countAntonymConflicts(pSet, cSet);

  let prob = 0.25 + 0.70 * lexicalRecall;
  if (typedTotal > 0) {
    const typedRatio = typedMatched / typedTotal;
    prob = 0.55 * typedRatio + 0.45 * prob;
  }
  if (typedMismatched > 0) {
    prob *= Math.pow(0.18, typedMismatched);
  }
  if (negMismatch) {
    prob *= 0.14;
  }
  if (antonymHits > 0) {
    prob *= Math.pow(0.16, antonymHits);
  }
  return clamp01(Number(prob.toFixed(6)));
}

function bigrams(tokens) {
  const out = new Set();
  for (let i = 0; i + 1 < tokens.length; i++) {
    out.add(`${tokens[i]} ${tokens[i + 1]}`);
  }
  return out;
}

function estimateLocalHhem(normPremise, normClaim) {
  if (!normClaim) return 0;
  if (!normPremise) return 0.05;

  const pTyped = extractTypedSummary(normPremise);
  const cTyped = extractTypedSummary(normClaim);

  let typedMismatched = 0;
  let typedMatched = 0;
  for (const kind of ['currency', 'phone', 'date', 'percent', 'email', 'number']) {
    for (const tok of cTyped[kind]) {
      if (pTyped[kind].has(tok)) typedMatched++;
      else typedMismatched++;
    }
  }

  const pTokens = tokenizeWords(normPremise);
  const cTokens = tokenizeWords(normClaim);
  const pSet = new Set(pTokens);
  const cSet = new Set(cTokens);

  const cContent = contentWords(cTokens);
  const pContentSet = new Set(contentWords(pTokens));
  let unigramHits = 0;
  for (const w of cContent) {
    if (pContentSet.has(w)) unigramHits++;
  }
  const unigramCoverage = cContent.length > 0 ? unigramHits / cContent.length : 0.5;

  const pBi = bigrams(cContent.length > 0 ? contentWords(pTokens) : pTokens);
  const cBi = bigrams(cContent);
  let biHits = 0;
  for (const b of cBi) {
    if (pBi.has(b)) biHits++;
  }
  const bigramCoverage = cBi.size > 0 ? biHits / cBi.size : unigramCoverage;

  const negMismatch = (countNegations(pTokens) % 2) !== (countNegations(cTokens) % 2);
  const antonymHits = countAntonymConflicts(pSet, cSet);

  let prob = 0.22 + 0.56 * unigramCoverage + 0.20 * bigramCoverage;
  if (typedMatched > 0 && typedMismatched === 0) {
    prob = Math.min(0.98, prob + 0.08);
  }
  if (typedMismatched > 0) {
    prob *= Math.pow(0.20, typedMismatched);
  }
  if (negMismatch) {
    prob *= 0.15;
  }
  if (antonymHits > 0) {
    prob *= Math.pow(0.18, antonymHits);
  }
  return clamp01(Number(prob.toFixed(6)));
}

function parseNliProbability(payload, modelLabel) {
  if (typeof payload === 'number' && Number.isFinite(payload)) {
    return clamp01(payload);
  }
  if (payload && typeof payload === 'object') {
    const candidates = [
      payload.entailment_probability,
      payload.entailmentProbability,
      payload.probability,
      payload.entailment,
      payload.faithfulness,
      payload.p_entail,
      payload.confidence,
      payload.result,
    ];
    for (const c of candidates) {
      if (typeof c === 'number' && Number.isFinite(c)) {
        return clamp01(c);
      }
    }
  }
  throw new Error(`${modelLabel} endpoint returned an unrecognized probability payload.`);
}

async function queryNliEndpoint({
  endpoint,
  modelLabel,
  premise,
  claim,
  fetchImpl,
  headers,
  timeoutMs,
}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error(`${modelLabel} HTTP endpoint requires a fetch implementation.`);
  }
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  let timer = null;
  if (controller && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timer = setTimeout(() => controller.abort(), timeoutMs);
  }
  try {
    const resp = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(headers || {}),
      },
      body: JSON.stringify({
        premise,
        document: premise,
        hypothesis: claim,
        claim,
      }),
      ...(controller ? { signal: controller.signal } : {}),
    });
    if (!resp || !resp.ok) {
      const status = resp ? resp.status : 'unknown';
      throw new Error(`${modelLabel} endpoint failed with HTTP status ${status}.`);
    }
    const data = await resp.json();
    return parseNliProbability(data, modelLabel);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function evaluateDualNliLocalSync(premiseText, claimText, options = {}, weights = { minicheck: 0.5, hhem: 0.5 }) {
  const normPremise = normalizeSlotText(String(premiseText || ''), options);
  const normClaim = normalizeSlotText(String(claimText || ''), options);
  const pMini = estimateLocalMiniCheck(normPremise, normClaim);
  const pHhem = estimateLocalHhem(normPremise, normClaim);
  const totalWeight = weights.minicheck + weights.hhem;
  const wMini = totalWeight > 0 ? weights.minicheck / totalWeight : 0.5;
  const wHhem = totalWeight > 0 ? weights.hhem / totalWeight : 0.5;
  const entailmentProbability = clamp01(Number((wMini * pMini + wHhem * pHhem).toFixed(6)));
  const nonconformity = clamp01(Number((1 - entailmentProbability).toFixed(6)));
  return {
    entailmentProbability,
    nonconformity,
    confidence: entailmentProbability,
    models: {
      minicheck: { probability: pMini, mode: 'local-fallback', endpoint: null },
      hhem: { probability: pHhem, mode: 'local-fallback', endpoint: null },
    },
    mode: 'local-fallback',
  };
}

/**
 * Create a pluggable dual-NLI adapter combining MiniCheck and HHEM-2.3 into
 * a single calibrated nonconformity signal.
 *
 * Uses live HTTP inference endpoints when configured via options or env
 * (`TROOTH_MINICHECK_ENDPOINT`, `TROOTH_HHEM_ENDPOINT`) and falls back to a
 * deterministic local lexical-entailment estimator when offline.
 */
export function createDualNliVerifier({
  minicheckEndpoint = undefined,
  hhemEndpoint = undefined,
  fetchImpl = globalThis.fetch,
  weights = { minicheck: 0.5, hhem: 0.5 },
  timeoutMs = 10000,
  apiKey = null,
  minicheckHeaders = null,
  hhemHeaders = null,
} = {}) {
  const resolvedMini = minicheckEndpoint === undefined
    ? (process.env.TROOTH_MINICHECK_ENDPOINT || null)
    : (minicheckEndpoint || null);
  const resolvedHhem = hhemEndpoint === undefined
    ? (process.env.TROOTH_HHEM_ENDPOINT || null)
    : (hhemEndpoint || null);

  const wMiniRaw = typeof weights?.minicheck === 'number' && Number.isFinite(weights.minicheck) && weights.minicheck >= 0
    ? weights.minicheck
    : 0.5;
  const wHhemRaw = typeof weights?.hhem === 'number' && Number.isFinite(weights.hhem) && weights.hhem >= 0
    ? weights.hhem
    : 0.5;
  const wSum = wMiniRaw + wHhemRaw;
  if (wSum <= 0) {
    throw new RangeError('Dual-NLI weights must sum to a positive number.');
  }
  const wMini = wMiniRaw / wSum;
  const wHhem = wHhemRaw / wSum;

  const baseAuthHeaders = apiKey ? { authorization: `Bearer ${apiKey}` } : {};

  async function evaluate(inputOrClaim, maybePremise, maybeOpts = {}) {
    const req = typeof inputOrClaim === 'string'
      ? { claim: inputOrClaim, premise: maybePremise || '', ...(maybeOpts || {}) }
      : (inputOrClaim && typeof inputOrClaim === 'object' ? inputOrClaim : {});

    const claimText = typeof req.claim === 'string'
      ? req.claim
      : (typeof req.draft === 'string' ? req.draft : '');
    const normOptions = req.options || {};
    const premiseText = buildPremiseText(req.premise, req.evidence, req.signedSlots);
    const normPremise = normalizeSlotText(premiseText, normOptions);
    const normClaim = normalizeSlotText(claimText, normOptions);

    let pMini;
    let miniMode = 'local-fallback';
    if (resolvedMini) {
      pMini = await queryNliEndpoint({
        endpoint: resolvedMini,
        modelLabel: 'MiniCheck',
        premise: normPremise,
        claim: normClaim,
        fetchImpl,
        headers: { ...baseAuthHeaders, ...(minicheckHeaders || {}) },
        timeoutMs,
      });
      miniMode = 'http';
    } else {
      pMini = estimateLocalMiniCheck(normPremise, normClaim);
    }

    let pHhem;
    let hhemMode = 'local-fallback';
    if (resolvedHhem) {
      pHhem = await queryNliEndpoint({
        endpoint: resolvedHhem,
        modelLabel: 'HHEM-2.3',
        premise: normPremise,
        claim: normClaim,
        fetchImpl,
        headers: { ...baseAuthHeaders, ...(hhemHeaders || {}) },
        timeoutMs,
      });
      hhemMode = 'http';
    } else {
      pHhem = estimateLocalHhem(normPremise, normClaim);
    }

    const entailmentProbability = clamp01(Number((wMini * pMini + wHhem * pHhem).toFixed(6)));
    const nonconformity = clamp01(Number((1 - entailmentProbability).toFixed(6)));
    const mode = miniMode === 'http' && hhemMode === 'http'
      ? 'http'
      : (miniMode === 'local-fallback' && hhemMode === 'local-fallback' ? 'local-fallback' : 'hybrid');

    return {
      entailmentProbability,
      nonconformity,
      confidence: entailmentProbability,
      models: {
        minicheck: { probability: pMini, mode: miniMode, endpoint: resolvedMini },
        hhem: { probability: pHhem, mode: hhemMode, endpoint: resolvedHhem },
      },
      mode,
    };
  }

  return Object.freeze({
    evaluate,
    config: Object.freeze({
      minicheckEndpoint: resolvedMini,
      hhemEndpoint: resolvedHhem,
      weights: Object.freeze({ minicheck: wMini, hhem: wHhem }),
    }),
  });
}

/* ---------------- n >= 1,000 Conformal Calibration Suite ----------------- */

function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const CAL_COMPANIES = [
  { name: 'Acme Cloud', domain: 'acme.example', email: 'support@acme.example', phone: '+14155550101', region: 'EU' },
  { name: 'Northwind Data', domain: 'northwind.example', email: 'security@northwind.example', phone: '+12125550142', region: 'US' },
  { name: 'Contoso Pay', domain: 'contoso.example', email: 'billing@contoso.example', phone: '+13125550199', region: 'EU' },
  { name: 'Fabrikam Vault', domain: 'fabrikam.example', email: 'trust@fabrikam.example', phone: '+16505550188', region: 'US' },
  { name: 'Litware Ops', domain: 'litware.example', email: 'help@litware.example', phone: '+14085550177', region: 'EU' },
];

const CAL_PRICES = [
  { canonical: '$25.00', spoken: 'twenty-five dollars', alt: '$50.00' },
  { canonical: '$40.00', spoken: 'forty dollars', alt: '$95.00' },
  { canonical: '$75.00', spoken: 'seventy-five dollars', alt: '$120.00' },
  { canonical: '$150.00', spoken: 'one hundred fifty dollars', alt: '$300.00' },
];

const CAL_DATES = [
  { canonical: '2026-06-15', written: 'June 15, 2026', alt: '2027-01-10' },
  { canonical: '2026-09-01', written: 'September 1, 2026', alt: '2025-11-30' },
  { canonical: '2026-12-09', written: 'December 9, 2026', alt: '2028-04-04' },
];

const CAL_SLAS = [
  { canonical: '99.9%', alt: '95.0%' },
  { canonical: '99.95%', alt: '98.0%' },
  { canonical: '99.99%', alt: '97.5%' },
];

function generateCalibrationExample(rand) {
  const company = CAL_COMPANIES[Math.floor(rand() * CAL_COMPANIES.length)];
  const price = CAL_PRICES[Math.floor(rand() * CAL_PRICES.length)];
  const date = CAL_DATES[Math.floor(rand() * CAL_DATES.length)];
  const sla = CAL_SLAS[Math.floor(rand() * CAL_SLAS.length)];
  const extraNoise = rand();

  const premise =
    `${company.name} at ${company.domain} charges ${price.canonical} monthly with ${sla.canonical} uptime SLA ` +
    `effective ${date.canonical}. Support is available via ${company.email} or ${company.phone}. ` +
    `Data residency is ${company.region} and encryption is enabled.`;

  const bucket = rand();
  if (bucket < 0.5) {
    // Entailed claim (with realistic lexical paraphrases and occasional edge phrasing)
    let claim;
    if (extraNoise < 0.35) {
      claim = `${company.name} charges ${price.spoken} monthly with ${sla.canonical} uptime SLA effective ${date.written}.`;
    } else if (extraNoise < 0.70) {
      claim = `Support for ${company.domain} is available via ${company.email} or ${company.phone}, with encryption enabled.`;
    } else if (extraNoise < 0.94) {
      claim = `${company.name} (${company.domain}) provides ${sla.canonical} uptime SLA at ${price.canonical} monthly.`;
    } else {
      // Sparse paraphrase edge case so natural conformal tail exists
      claim = `Enterprise billing at ${company.domain} starts on ${date.canonical} under ${company.region} hosting.`;
    }
    return { premise, claim, label: 'entailed' };
  }

  if (bucket < 0.75) {
    // Contradiction claim
    let claim;
    if (extraNoise < 0.35) {
      claim = `${company.name} charges ${price.alt} monthly with ${sla.canonical} uptime SLA.`;
    } else if (extraNoise < 0.65) {
      claim = `${company.name} does not provide encryption and encryption is disabled for ${company.domain}.`;
    } else {
      const wrongRegion = company.region === 'EU' ? 'US' : 'EU';
      claim = `${company.name} charges ${price.canonical} annual with ${sla.alt} uptime effective ${date.alt} in ${wrongRegion}.`;
    }
    return { premise, claim, label: 'contradiction' };
  }

  // Unsupported / ungrounded claim
  let claim;
  if (extraNoise < 0.5) {
    claim = `Unrelated vendor Zenith Corp guarantees zero downtime and ships hardware appliances for $999.00.`;
  } else {
    claim = `${company.name} operates a quantum satellite relay launched on 2029-05-20 via ops@unknown-relay.example.`;
  }
  return { premise, claim, label: 'unsupported' };
}

/**
 * Deterministic n >= 1,000 split-conformal calibration suite evaluating labeled
 * entailment, contradiction, and unsupported examples via the dual-NLI signal.
 */
export function runConformalCalibrationSuite({
  n = 1000,
  alpha = 0.05,
  seed = 42,
} = {}) {
  if (!Number.isInteger(n) || n < 1000) {
    throw new ConformalCalibrationError(
      `Conformal calibration suite requires n >= 1000 labeled examples (received ${n}).`,
    );
  }
  if (typeof alpha !== 'number' || !Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) {
    throw new RangeError('alpha must be a finite number strictly between 0 and 1.');
  }
  if (!Number.isInteger(seed)) {
    throw new RangeError('seed must be an integer.');
  }

  const calRand = mulberry32(seed);
  const calNonconformities = [];
  const breakdown = { entailed: 0, contradiction: 0, unsupported: 0 };

  for (let i = 0; i < n; i++) {
    const ex = generateCalibrationExample(calRand);
    breakdown[ex.label]++;
    const res = evaluateDualNliLocalSync(ex.premise, ex.claim);
    const trueNonconformity = ex.label === 'entailed'
      ? res.nonconformity
      : res.entailmentProbability;
    calNonconformities.push(trueNonconformity);
  }

  const aci = createAciController({
    alpha,
    minCalibration: 1000,
    calibrationSet: calNonconformities,
    strict: true,
  });
  const qHat = aci.threshold().quantile;

  // Evaluate empirical coverage on an exchangeable held-out sample of size n
  const evalRand = mulberry32((seed + 100003) >>> 0);
  let coveredCount = 0;
  for (let i = 0; i < n; i++) {
    const ex = generateCalibrationExample(evalRand);
    const res = evaluateDualNliLocalSync(ex.premise, ex.claim);
    const trueNonconformity = ex.label === 'entailed'
      ? res.nonconformity
      : res.entailmentProbability;
    if (trueNonconformity <= qHat) {
      coveredCount++;
    }
  }

  const targetCoverage = Number((1 - alpha).toFixed(6));
  const minRequiredCoverage = Number((1 - alpha - 0.02).toFixed(6));
  const empiricalCoverage = Number((coveredCount / n).toFixed(6));
  const empiricalMiscoverageRate = Number((1 - empiricalCoverage).toFixed(6));
  const pass = empiricalCoverage >= minRequiredCoverage;

  return {
    n,
    alpha,
    seed,
    targetCoverage,
    minRequiredCoverage,
    q_hat: qHat,
    quantile: qHat,
    minConfidence: clamp01(Number((1 - qHat).toFixed(6))),
    empiricalCoverage,
    empiricalMiscoverageRate,
    coveredCount,
    evaluatedCount: n,
    breakdown,
    aciState: aci.state(),
    pass,
  };
}
