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
import { checkSlotsAgainstRecord } from './slot-guard.mjs';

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
