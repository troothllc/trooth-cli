// bin/lib/audit-proof.mjs: Offline Audit-Proof Bundle Checker (RFC-003 Step 24).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Offline checks pre-registration SHA-256 integrity, at least two distinct
// external witness cosignatures, zero dropped runs, and recomputes exact
// Wilson 95% confidence intervals, McNemar mid-p values, Holm-Bonferroni
// adjusted p-values, and Fleiss' kappa (kappa >= 0.85 gate).

import { createHash, createPublicKey, createPrivateKey, verify, sign } from 'node:crypto';
import { canonicalizeRecord } from './jcs.mjs';

const Z_95 = 1.959963984540054;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const ED25519_PUB_HEX_RE = /^[0-9a-f]{64}$/i;
const ED25519_SIG_HEX_RE = /^[0-9a-f]{128}$/i;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const KAPPA_GATE = 0.85;
const MIN_EXTERNAL_WITNESSES = 2;
const STAT_TOLERANCE = 1e-4;

// Lanczos approximation for ln(Gamma(z)), accurate to ~15 decimal digits for z > 0.
const LANCZOS_G = 7;
const LANCZOS_P = [
  0.99999999999980993,
  676.5203681218851,
  -1259.1392167224028,
  771.32342877765313,
  -176.61502916214059,
  12.507343278686905,
  -0.13857109526572012,
  9.9843695780195716e-6,
  1.5056327351493116e-7,
];

function logGamma(z) {
  if (z < 0.5) {
    return Math.log(Math.PI / Math.sin(Math.PI * z)) - logGamma(1 - z);
  }
  const shifted = z - 1;
  let x = LANCZOS_P[0];
  for (let i = 1; i < LANCZOS_P.length; i++) {
    x += LANCZOS_P[i] / (shifted + i);
  }
  const t = shifted + LANCZOS_G + 0.5;
  return 0.5 * Math.log(2 * Math.PI) + (shifted + 0.5) * Math.log(t) - t + Math.log(x);
}

function logBinomHalf(n, k) {
  return logGamma(n + 1) - logGamma(k + 1) - logGamma(n - k + 1) - n * Math.LN2;
}

/**
 * Exact Wilson 95% confidence interval for a binomial proportion k / n.
 */
export function wilsonInterval95(successes, trials) {
  if (!Number.isInteger(trials) || trials <= 0) {
    throw new RangeError('trials must be a positive integer.');
  }
  if (!Number.isInteger(successes) || successes < 0 || successes > trials) {
    throw new RangeError('successes must be an integer between 0 and trials.');
  }
  const p = successes / trials;
  const z2 = Z_95 * Z_95;
  const denom = 1 + z2 / trials;
  const center = (p + z2 / (2 * trials)) / denom;
  const half = (Z_95 * Math.sqrt((p * (1 - p) + z2 / (4 * trials)) / trials)) / denom;
  const lower = Math.max(0, center - half);
  const upper = Math.min(1, center + half);
  return {
    successes,
    trials,
    proportion: p,
    lower,
    upper,
    confidence: 0.95,
  };
}

/**
 * Exact two-sided McNemar mid-p value from discordant pair counts (b, c).
 * Follows Fagerland, Lydersen, Laake (2013):
 *   midP = 2 * sum_{i=0}^{k-1} P(Bin(n, 0.5) = i) + P(Bin(n, 0.5) = k)
 * where n = b + c and k = min(b, c), with midP = 1 when n = 0 or b = c.
 */
export function mcnemarMidP(b, c) {
  if (!Number.isInteger(b) || b < 0 || !Number.isInteger(c) || c < 0) {
    throw new RangeError('Discordant counts b and c must be non-negative integers.');
  }
  const n = b + c;
  if (n === 0 || b === c) {
    return { b, c, n, midP: 1, exactP: 1 };
  }
  const k = Math.min(b, c);
  let tailLower = 0;
  for (let i = 0; i < k; i++) {
    tailLower += Math.exp(logBinomHalf(n, i));
  }
  const atK = Math.exp(logBinomHalf(n, k));
  const exactP = Math.min(1, 2 * (tailLower + atK));
  const midP = Math.min(1, Math.max(0, 2 * tailLower + atK));
  return { b, c, n, midP, exactP };
}

/**
 * Holm-Bonferroni step-down adjusted p-values, preserving original index order.
 */
export function holmBonferroni(pValues) {
  if (!Array.isArray(pValues)) {
    throw new TypeError('pValues must be an array of numbers.');
  }
  const m = pValues.length;
  if (m === 0) return [];
  const indexed = pValues.map((p, index) => {
    if (typeof p !== 'number' || !Number.isFinite(p) || p < 0 || p > 1) {
      throw new RangeError(`p-value at index ${index} must be a finite number in [0, 1].`);
    }
    return { index, p };
  });
  indexed.sort((a, b) => a.p - b.p);

  const adjusted = new Array(m);
  let runningMax = 0;
  for (let rank = 0; rank < m; rank++) {
    const rawAdj = (m - rank) * indexed[rank].p;
    const clamped = Math.min(1, Math.max(runningMax, rawAdj));
    runningMax = clamped;
    adjusted[indexed[rank].index] = clamped;
  }
  return adjusted;
}

/**
 * Fleiss' kappa for N subjects, k categories, and n raters per subject.
 * Each row of matrix contains non-negative integer counts summing to n >= 2.
 */
export function fleissKappa(matrix) {
  if (!Array.isArray(matrix) || matrix.length === 0) {
    throw new RangeError('Fleiss rating matrix must be a non-empty 2D array.');
  }
  const subjects = matrix.length;
  const firstRow = matrix[0];
  if (!Array.isArray(firstRow) || firstRow.length < 2) {
    throw new RangeError('Fleiss rating matrix must have at least 2 categories.');
  }
  const categories = firstRow.length;
  let ratersPerSubject = null;
  const colSums = new Array(categories).fill(0);
  let sumPi = 0;

  for (let i = 0; i < subjects; i++) {
    const row = matrix[i];
    if (!Array.isArray(row) || row.length !== categories) {
      throw new RangeError(`Row ${i} does not match expected category count ${categories}.`);
    }
    let rowSum = 0;
    let rowSqSum = 0;
    for (let j = 0; j < categories; j++) {
      const val = row[j];
      if (!Number.isInteger(val) || val < 0) {
        throw new RangeError(`Matrix entry [${i}][${j}] must be a non-negative integer.`);
      }
      rowSum += val;
      rowSqSum += val * val;
      colSums[j] += val;
    }
    if (rowSum < 2) {
      throw new RangeError(`Row ${i} must have at least 2 raters.`);
    }
    if (ratersPerSubject === null) {
      ratersPerSubject = rowSum;
    } else if (rowSum !== ratersPerSubject) {
      throw new RangeError(`Row ${i} has ${rowSum} raters; expected ${ratersPerSubject}.`);
    }
    sumPi += (rowSqSum - ratersPerSubject) / (ratersPerSubject * (ratersPerSubject - 1));
  }

  const observedAgreement = sumPi / subjects;
  const totalAssignments = subjects * ratersPerSubject;
  let chanceAgreement = 0;
  for (let j = 0; j < categories; j++) {
    const pj = colSums[j] / totalAssignments;
    chanceAgreement += pj * pj;
  }

  let kappa;
  if (Math.abs(1 - chanceAgreement) < 1e-15) {
    kappa = Math.abs(1 - observedAgreement) < 1e-15 ? 1 : 0;
  } else {
    kappa = (observedAgreement - chanceAgreement) / (1 - chanceAgreement);
  }

  return {
    kappa,
    observedAgreement,
    chanceAgreement,
    subjects,
    ratersPerSubject,
    categories,
  };
}

function sha256OfPayload(payload) {
  const data = typeof payload === 'string' ? payload : canonicalizeRecord(payload);
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function checkPreregistration(bundle) {
  const pre = bundle.preregistration || bundle.preRegistration;
  if (!pre || typeof pre !== 'object') {
    return {
      ok: false,
      hash: null,
      computedHash: null,
      detail: 'Missing preregistration block.',
    };
  }
  const declaredHash = typeof pre.hash === 'string'
    ? pre.hash.trim()
    : (typeof pre.sha256 === 'string' ? pre.sha256.trim() : '');
  if (!SHA256_HEX_RE.test(declaredHash)) {
    return {
      ok: false,
      hash: declaredHash || null,
      computedHash: null,
      detail: 'Pre-registration SHA-256 hash is missing or not a 64-character hex digest.',
    };
  }
  const payload = pre.canonicalJson ?? pre.document ?? pre.payload;
  if (payload === undefined || payload === null) {
    return {
      ok: true,
      hash: declaredHash.toLowerCase(),
      computedHash: null,
      detail: 'Pre-registration SHA-256 hash is present (no embedded document supplied for re-hashing).',
    };
  }
  const computedHash = sha256OfPayload(payload);
  const matches = computedHash === declaredHash.toLowerCase();
  return {
    ok: matches,
    hash: declaredHash.toLowerCase(),
    computedHash,
    detail: matches
      ? 'Pre-registration SHA-256 hash matches embedded document.'
      : `Pre-registration SHA-256 mismatch: expected ${declaredHash.toLowerCase()}, computed ${computedHash}.`,
  };
}

function parseEd25519PublicKey(publicKey) {
  if (!publicKey) return null;
  if (typeof publicKey === 'object' && publicKey.asymmetricKeyType === 'ed25519') {
    return publicKey;
  }
  if (typeof publicKey !== 'string') return null;
  const trimmed = publicKey.trim();
  if (!trimmed) return null;

  if (trimmed.includes('BEGIN PUBLIC KEY')) {
    const keyObj = createPublicKey(trimmed);
    return keyObj.asymmetricKeyType === 'ed25519' ? keyObj : null;
  }
  if (ED25519_PUB_HEX_RE.test(trimmed)) {
    const raw = Buffer.from(trimmed, 'hex');
    const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
    return createPublicKey({ key: der, format: 'der', type: 'spki' });
  }
  const b64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const raw = Buffer.from(b64, 'base64');
  if (raw.length === 32) {
    const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
    return createPublicKey({ key: der, format: 'der', type: 'spki' });
  }
  return null;
}

function parseEd25519Signature(signature) {
  if (Buffer.isBuffer(signature)) {
    return signature.length === 64 ? signature : null;
  }
  if (typeof signature !== 'string') return null;
  const trimmed = signature.trim();
  if (!trimmed) return null;
  if (ED25519_SIG_HEX_RE.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  const b64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const buf = Buffer.from(b64, 'base64');
  return buf.length === 64 ? buf : null;
}

/**
 * Cryptographically check an Ed25519 signature over a message.
 * Supports 64-char hex raw 32-byte public keys, base64 raw 32-byte public keys,
 * or PEM public keys, and 128-char hex or base64 64-byte signatures.
 */
export function verifyEd25519Signature(message, signature, publicKey) {
  try {
    if (message === undefined || message === null) return false;
    const msgBuf = Buffer.isBuffer(message)
      ? message
      : Buffer.from(typeof message === 'string' ? message : canonicalizeRecord(message), 'utf8');
    const sigBuf = parseEd25519Signature(signature);
    if (!sigBuf) return false;
    const keyObj = parseEd25519PublicKey(publicKey);
    if (!keyObj) return false;
    return verify(null, msgBuf, keyObj, sigBuf);
  } catch {
    return false;
  }
}

/**
 * Create a genuine Ed25519 external witness cosignature object suitable for
 * proof bundles audited with strict cryptographic checking.
 */
export function signWitnessCosignature({ witnessId, payload, privateKeyPem, publicKeyHex, issuedAt } = {}) {
  const id = String(witnessId || '').trim();
  if (!id) {
    throw new TypeError('signWitnessCosignature requires a non-empty witnessId.');
  }
  if (payload === undefined || payload === null) {
    throw new TypeError('signWitnessCosignature requires a payload.');
  }
  if (!privateKeyPem) {
    throw new TypeError('signWitnessCosignature requires privateKeyPem.');
  }
  const privKey = typeof privateKeyPem === 'object' ? privateKeyPem : createPrivateKey(privateKeyPem);
  const signedPayload = Buffer.isBuffer(payload)
    ? payload.toString('utf8')
    : (typeof payload === 'string' ? payload : canonicalizeRecord(payload));
  const msgBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(signedPayload, 'utf8');
  const sigHex = sign(null, msgBuf, privKey).toString('hex');

  let pubHex = typeof publicKeyHex === 'string' ? publicKeyHex.trim().toLowerCase() : '';
  if (!pubHex) {
    const spkiDer = createPublicKey(privKey).export({ type: 'spki', format: 'der' });
    pubHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');
  }

  return {
    witnessId: id,
    external: true,
    signedPayload,
    publicKeyHex: pubHex,
    signature: sigHex,
    issuedAt: issuedAt || new Date().toISOString(),
  };
}

function checkWitnesses(bundle, { strictCrypto = false } = {}) {
  const raw = bundle.witnesses ?? bundle.cosignatures;
  if (!Array.isArray(raw)) {
    return {
      ok: false,
      count: 0,
      required: MIN_EXTERNAL_WITNESSES,
      strictCrypto: Boolean(strictCrypto),
      cryptographicallyCheckedCount: 0,
      invalidSignatures: [],
      distinctWitnesses: [],
      detail: 'Missing witnesses array.',
    };
  }
  const defaultPayload = bundle.preregistration?.hash ?? bundle.preRegistration?.hash ?? null;
  const seen = new Set();
  const cryptoChecked = new Set();
  const invalidSignatures = [];

  for (const w of raw) {
    if (!w || typeof w !== 'object') continue;
    if (w.external === false || w.internal === true) continue;
    const id = String(w.witnessId || w.id || w.origin || w.keyId || '').trim();
    const sig = typeof w.signature === 'string' ? w.signature.trim() : '';
    if (!id || !sig) continue;

    const pubKey = w.publicKeyHex || w.publicKeyB64 || w.publicKeyPem || null;
    if (pubKey) {
      const msg = w.signedPayload ?? w.checkpoint ?? defaultPayload;
      const valid = Boolean(msg) && verifyEd25519Signature(msg, sig, pubKey);
      if (!valid) {
        invalidSignatures.push({
          witnessId: id,
          reason: msg ? 'INVALID_ED25519_SIGNATURE' : 'MISSING_SIGNED_PAYLOAD',
        });
        continue;
      }
      cryptoChecked.add(id);
    }
    seen.add(id);
  }

  const distinctWitnesses = [...seen];
  const cryptographicallyCheckedCount = cryptoChecked.size;
  const hasEnoughWitnesses = distinctWitnesses.length >= MIN_EXTERNAL_WITNESSES;
  const meetsStrictCrypto = !strictCrypto || cryptographicallyCheckedCount >= MIN_EXTERNAL_WITNESSES;
  const ok = invalidSignatures.length === 0 && hasEnoughWitnesses && meetsStrictCrypto;

  let detail;
  if (invalidSignatures.length > 0) {
    detail = `${invalidSignatures.length} witness Ed25519 signature(s) failed cryptographic check.`;
  } else if (!hasEnoughWitnesses) {
    detail = `Expected at least ${MIN_EXTERNAL_WITNESSES} distinct external witness cosignatures, found ${distinctWitnesses.length}.`;
  } else if (!meetsStrictCrypto) {
    detail = `Strict cryptographic mode requires at least ${MIN_EXTERNAL_WITNESSES} Ed25519-checked external witnesses, found ${cryptographicallyCheckedCount}.`;
  } else if (cryptographicallyCheckedCount > 0) {
    detail = `${distinctWitnesses.length} distinct external witness cosignatures present (${cryptographicallyCheckedCount} Ed25519-checked).`;
  } else {
    detail = `${distinctWitnesses.length} distinct external witness cosignatures present.`;
  }

  return {
    ok,
    count: distinctWitnesses.length,
    required: MIN_EXTERNAL_WITNESSES,
    strictCrypto: Boolean(strictCrypto),
    cryptographicallyCheckedCount,
    invalidSignatures,
    distinctWitnesses,
    detail,
  };
}

function checkZeroDroppedRuns(bundle) {
  const runs = bundle.runs && typeof bundle.runs === 'object' ? bundle.runs : bundle;
  const expectedRuns = runs.expectedRuns;
  const observedRuns = runs.observedRuns;
  if (!Number.isInteger(expectedRuns) || expectedRuns <= 0 || !Number.isInteger(observedRuns) || observedRuns < 0) {
    return {
      ok: false,
      expectedRuns: expectedRuns ?? null,
      observedRuns: observedRuns ?? null,
      droppedRuns: null,
      detail: 'expectedRuns and observedRuns must be integers with expectedRuns > 0.',
    };
  }
  const droppedRuns = expectedRuns - observedRuns;
  let recordsMatch = true;
  if (Array.isArray(runs.records) && runs.records.length !== expectedRuns) {
    recordsMatch = false;
  }
  const ok = droppedRuns === 0 && recordsMatch;
  return {
    ok,
    expectedRuns,
    observedRuns,
    droppedRuns,
    detail: ok
      ? `Zero dropped runs (${observedRuns}/${expectedRuns}).`
      : `Dropped runs detected: expected ${expectedRuns}, observed ${observedRuns}.`,
  };
}

/**
 * Offline audit of a TROOTH-RFC-003 proof bundle.
 *
 * @param {object} bundle
 * @param {{ strictCrypto?: boolean }} [options]
 * @returns {{ ok: boolean, checks: object, stats: object }}
 */
export function auditProofBundle(bundle, options = {}) {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    throw new TypeError('auditProofBundle requires a JSON object bundle.');
  }

  const preregistration = checkPreregistration(bundle);
  const witnesses = checkWitnesses(bundle, options);
  const zeroDroppedRuns = checkZeroDroppedRuns(bundle);
  const mismatches = [];

  // Recompute Wilson 95% confidence intervals
  const wilsonInput = Array.isArray(bundle.wilson)
    ? bundle.wilson
    : (Array.isArray(bundle.arms) ? bundle.arms : []);
  const wilsonStats = [];
  for (const item of wilsonInput) {
    if (!item || typeof item !== 'object') continue;
    const w = wilsonInterval95(item.successes, item.trials);
    const entry = { name: item.name || item.arm || `arm_${wilsonStats.length}`, ...w };
    if (typeof item.reportedLower === 'number' && Math.abs(item.reportedLower - w.lower) > STAT_TOLERANCE) {
      mismatches.push({ stat: 'wilson.lower', name: entry.name, reported: item.reportedLower, recomputed: w.lower });
    }
    if (typeof item.reportedUpper === 'number' && Math.abs(item.reportedUpper - w.upper) > STAT_TOLERANCE) {
      mismatches.push({ stat: 'wilson.upper', name: entry.name, reported: item.reportedUpper, recomputed: w.upper });
    }
    wilsonStats.push(entry);
  }

  // Recompute McNemar mid-p values
  const mcnemarInput = Array.isArray(bundle.mcnemar)
    ? bundle.mcnemar
    : (bundle.mcnemar && typeof bundle.mcnemar === 'object' ? [bundle.mcnemar] : []);
  const mcnemarStats = [];
  for (const item of mcnemarInput) {
    if (!item || typeof item !== 'object') continue;
    const mc = mcnemarMidP(item.b, item.c);
    const entry = { name: item.name || `pair_${mcnemarStats.length}`, ...mc };
    if (typeof item.reportedMidP === 'number' && Math.abs(item.reportedMidP - mc.midP) > STAT_TOLERANCE) {
      mismatches.push({ stat: 'mcnemar.midP', name: entry.name, reported: item.reportedMidP, recomputed: mc.midP });
    }
    mcnemarStats.push(entry);
  }

  // Recompute Holm-Bonferroni adjusted p-values
  const rawPValues = Array.isArray(bundle.pValues)
    ? bundle.pValues
    : mcnemarStats.map((m) => m.midP);
  const adjustedPValues = rawPValues.length > 0 ? holmBonferroni(rawPValues) : [];
  if (Array.isArray(bundle.reportedHolmBonferroni)) {
    for (let i = 0; i < adjustedPValues.length; i++) {
      const rep = bundle.reportedHolmBonferroni[i];
      if (typeof rep === 'number' && Math.abs(rep - adjustedPValues[i]) > STAT_TOLERANCE) {
        mismatches.push({ stat: 'holmBonferroni', index: i, reported: rep, recomputed: adjustedPValues[i] });
      }
    }
  }

  // Recompute Fleiss' kappa and enforce kappa >= 0.85 gate
  const ratings = bundle.fleissRatings ?? bundle.fleiss?.matrix ?? bundle.ratings ?? bundle.interRater?.matrix;
  const reportedKappa = typeof bundle.reportedKappa === 'number'
    ? bundle.reportedKappa
    : (typeof bundle.fleiss?.reportedKappa === 'number' ? bundle.fleiss.reportedKappa : null);
  let fleissStats = null;
  let fleissCheck;
  if (Array.isArray(ratings) && ratings.length > 0) {
    try {
      fleissStats = fleissKappa(ratings);
      const passed = fleissStats.kappa >= KAPPA_GATE;
      if (typeof reportedKappa === 'number' && Math.abs(reportedKappa - fleissStats.kappa) > STAT_TOLERANCE) {
        mismatches.push({ stat: 'fleissKappa', reported: reportedKappa, recomputed: fleissStats.kappa });
      }
      fleissCheck = {
        ok: passed,
        kappa: fleissStats.kappa,
        threshold: KAPPA_GATE,
        detail: passed
          ? `Fleiss kappa ${fleissStats.kappa.toFixed(4)} meets gate (>= ${KAPPA_GATE}).`
          : `Fleiss kappa ${fleissStats.kappa.toFixed(4)} is below gate (>= ${KAPPA_GATE}).`,
      };
    } catch (err) {
      fleissCheck = {
        ok: false,
        kappa: null,
        threshold: KAPPA_GATE,
        detail: err.message,
      };
    }
  } else {
    fleissCheck = {
      ok: false,
      kappa: null,
      threshold: KAPPA_GATE,
      detail: 'Missing Fleiss rating matrix.',
    };
  }

  const reportedStatsMatch = {
    ok: mismatches.length === 0,
    mismatches,
  };

  const checks = {
    preregistration,
    witnesses,
    zeroDroppedRuns,
    fleissKappa: fleissCheck,
    reportedStatsMatch,
  };

  const ok =
    preregistration.ok &&
    witnesses.ok &&
    zeroDroppedRuns.ok &&
    fleissCheck.ok &&
    reportedStatsMatch.ok;

  const stats = {
    wilson: wilsonStats,
    mcnemar: mcnemarStats,
    holmBonferroni: adjustedPValues,
    fleissKappa: fleissStats,
  };

  return { ok, checks, stats };
}
