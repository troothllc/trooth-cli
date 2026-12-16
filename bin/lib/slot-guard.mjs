// bin/lib/slot-guard.mjs: Streaming Finite-State Slot Guard (<20ms, RFC-003 Step 16).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Runs canonical lexical normalization and single-pass finite-state slot
// extraction against signed ClaimAtoms and Closed-World SMT lanes.

import { performance } from 'node:perf_hooks';
import { normalizeSlotText } from './lexical-normalizer.mjs';

function isDigit(ch) {
  return ch >= '0' && ch <= '9';
}

function isWordChar(ch) {
  return (
    (ch >= 'a' && ch <= 'z') ||
    (ch >= 'A' && ch <= 'Z') ||
    (ch >= '0' && ch <= '9') ||
    ch === '_'
  );
}

/**
 * Deterministic finite-state scanner over canonicalized text.
 * Extracts currency, phone (E.164), date (YYYY-MM-DD), and standalone numeric tokens
 * in strictly O(n) time without backtracking.
 */
export function scanCanonicalTokens(normalizedText) {
  const tokens = {
    currency: [],
    phone: [],
    date: [],
    number: [],
  };
  const len = normalizedText.length;
  let i = 0;

  while (i < len) {
    const ch = normalizedText[i];

    // State 1: USD currency ($digits[.digits])
    if (ch === '$' && i + 1 < len && isDigit(normalizedText[i + 1])) {
      let j = i + 1;
      while (j < len && isDigit(normalizedText[j])) j++;
      if (j < len && normalizedText[j] === '.' && j + 1 < len && isDigit(normalizedText[j + 1])) {
        j++;
        while (j < len && isDigit(normalizedText[j])) j++;
      }
      const raw = normalizedText.slice(i, j);
      tokens.currency.push({ raw, numeric: Number(raw.slice(1)), offset: i });
      i = j;
      continue;
    }

    // State 2: EUR / GBP currency prefix
    if (
      (ch === 'E' || ch === 'G') &&
      i + 4 < len &&
      (normalizedText.startsWith('EUR ', i) || normalizedText.startsWith('GBP ', i)) &&
      (i === 0 || !isWordChar(normalizedText[i - 1])) &&
      isDigit(normalizedText[i + 4])
    ) {
      let j = i + 4;
      while (j < len && isDigit(normalizedText[j])) j++;
      if (j < len && normalizedText[j] === '.' && j + 1 < len && isDigit(normalizedText[j + 1])) {
        j++;
        while (j < len && isDigit(normalizedText[j])) j++;
      }
      const raw = normalizedText.slice(i, j);
      tokens.currency.push({ raw, numeric: Number(raw.slice(4)), offset: i });
      i = j;
      continue;
    }

    // State 3: E.164 phone (+8..15 digits)
    if (ch === '+' && i + 1 < len && normalizedText[i + 1] >= '1' && normalizedText[i + 1] <= '9') {
      let j = i + 1;
      while (j < len && isDigit(normalizedText[j])) j++;
      const digitCount = j - (i + 1);
      if (digitCount >= 8 && digitCount <= 15) {
        tokens.phone.push({ raw: normalizedText.slice(i, j), offset: i });
        i = j;
        continue;
      }
    }

    // State 4: ISO date (YYYY-MM-DD) or standalone number
    if (isDigit(ch) && (i === 0 || !isWordChar(normalizedText[i - 1]))) {
      if (
        i + 9 < len &&
        isDigit(normalizedText[i + 1]) &&
        isDigit(normalizedText[i + 2]) &&
        isDigit(normalizedText[i + 3]) &&
        normalizedText[i + 4] === '-' &&
        isDigit(normalizedText[i + 5]) &&
        isDigit(normalizedText[i + 6]) &&
        normalizedText[i + 7] === '-' &&
        isDigit(normalizedText[i + 8]) &&
        isDigit(normalizedText[i + 9]) &&
        (i + 10 >= len || !isDigit(normalizedText[i + 10]))
      ) {
        tokens.date.push({ raw: normalizedText.slice(i, i + 10), offset: i });
        i += 10;
        continue;
      }

      let j = i + 1;
      while (j < len && isDigit(normalizedText[j])) j++;
      if (j < len && normalizedText[j] === '.' && j + 1 < len && isDigit(normalizedText[j + 1])) {
        j++;
        while (j < len && isDigit(normalizedText[j])) j++;
      }
      if (j >= len || !isWordChar(normalizedText[j])) {
        const raw = normalizedText.slice(i, j);
        tokens.number.push({ raw, numeric: Number(raw), offset: i });
      }
      i = j;
      continue;
    }

    i++;
  }

  return tokens;
}

function inferSlotType(canonicalValue, declaredType) {
  if (declaredType) {
    const t = String(declaredType).toLowerCase();
    if (t === 'currency' || t === 'money' || t === 'price' || t === 'usd') return 'currency';
    if (t === 'phone' || t === 'e164' || t === 'tel') return 'phone';
    if (t === 'date' || t === 'iso_date') return 'date';
    if (t === 'number' || t === 'integer' || t === 'decimal' || t === 'count') return 'number';
    return t;
  }
  if (/^\$\d+(?:\.\d{2})?$/.test(canonicalValue) || /^(?:EUR|GBP) \d+(?:\.\d{2})?$/.test(canonicalValue)) return 'currency';
  if (/^\+[1-9]\d{7,14}$/.test(canonicalValue)) return 'phone';
  if (/^\d{4}-\d{2}-\d{2}$/.test(canonicalValue)) return 'date';
  if (/^\d+(?:\.\d+)?$/.test(canonicalValue)) return 'number';
  return 'text';
}

function normalizeSignedSlots(signedSlots, normOptions) {
  const list = [];
  if (!signedSlots) return list;

  if (Array.isArray(signedSlots)) {
    for (const atom of signedSlots) {
      if (!atom || typeof atom !== 'object') continue;
      const rawVal = atom.canonical ?? atom.value ?? '';
      const canonical = normalizeSlotText(String(rawVal), normOptions);
      const type = inferSlotType(canonical, atom.type);
      list.push({
        slot: atom.slot || atom.name || atom.id || type,
        type,
        canonical,
        required: Boolean(atom.required),
      });
    }
    return list;
  }

  if (typeof signedSlots === 'object') {
    for (const [key, val] of Object.entries(signedSlots)) {
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        const rawVal = val.canonical ?? val.value ?? '';
        const canonical = normalizeSlotText(String(rawVal), normOptions);
        const type = inferSlotType(canonical, val.type);
        list.push({ slot: key, type, canonical, required: Boolean(val.required) });
      } else {
        const canonical = normalizeSlotText(String(val), normOptions);
        const type = inferSlotType(canonical, null);
        list.push({ slot: key, type, canonical, required: false });
      }
    }
  }
  return list;
}

function normalizeLanes(closedWorldLanes, normOptions) {
  const list = [];
  if (!closedWorldLanes) return list;

  if (Array.isArray(closedWorldLanes)) {
    for (const lane of closedWorldLanes) {
      if (!lane || typeof lane !== 'object') continue;
      const allowed = Array.isArray(lane.allowed)
        ? lane.allowed.map((v) => normalizeSlotText(String(v), normOptions))
        : null;
      const forbidden = Array.isArray(lane.forbidden)
        ? lane.forbidden.map((v) => normalizeSlotText(String(v), normOptions))
        : null;
      const sample = (allowed && allowed[0]) || (forbidden && forbidden[0]) || '';
      const type = inferSlotType(sample, lane.type);
      list.push({
        lane: lane.lane || lane.name || type,
        type,
        allowed,
        forbidden,
        min: typeof lane.min === 'number' ? lane.min : null,
        max: typeof lane.max === 'number' ? lane.max : null,
      });
    }
    return list;
  }

  if (typeof closedWorldLanes === 'object') {
    for (const [key, spec] of Object.entries(closedWorldLanes)) {
      if (Array.isArray(spec)) {
        const allowed = spec.map((v) => normalizeSlotText(String(v), normOptions));
        const type = inferSlotType(allowed[0] || '', key);
        list.push({ lane: key, type, allowed, forbidden: null, min: null, max: null });
      } else if (spec && typeof spec === 'object') {
        const allowed = Array.isArray(spec.allowed)
          ? spec.allowed.map((v) => normalizeSlotText(String(v), normOptions))
          : null;
        const forbidden = Array.isArray(spec.forbidden)
          ? spec.forbidden.map((v) => normalizeSlotText(String(v), normOptions))
          : null;
        const sample = (allowed && allowed[0]) || (forbidden && forbidden[0]) || '';
        const type = inferSlotType(sample, spec.type || key);
        list.push({
          lane: key,
          type,
          allowed,
          forbidden,
          min: typeof spec.min === 'number' ? spec.min : null,
          max: typeof spec.max === 'number' ? spec.max : null,
        });
      }
    }
  }
  return list;
}

/**
 * Check a draft response against signed ClaimAtoms and Closed-World SMT lanes.
 * Runs canonical lexical normalization + finite-state token scanning in <20ms.
 *
 * @returns {{ ok: boolean, violations: Array<object>, elapsedMs: number, normalizedDraft: string }}
 */
export function checkSlotsAgainstRecord(draftText, signedSlots = [], closedWorldLanes = [], options = {}) {
  const t0 = performance.now();
  if (typeof draftText !== 'string') {
    return {
      ok: false,
      violations: [{ code: 'INVALID_DRAFT', detail: 'Draft text must be a string.' }],
      elapsedMs: performance.now() - t0,
      normalizedDraft: '',
    };
  }

  const normalizedDraft = normalizeSlotText(draftText, options);
  const tokens = scanCanonicalTokens(normalizedDraft);
  const slots = normalizeSignedSlots(signedSlots, options);
  const lanes = normalizeLanes(closedWorldLanes, options);
  const violations = [];

  // Group signed slot canonical values by token type
  const signedByType = {
    currency: new Set(),
    phone: new Set(),
    date: new Set(),
    number: new Set(),
  };

  for (const s of slots) {
    if (signedByType[s.type]) {
      signedByType[s.type].add(s.canonical);
    }
    if (s.required) {
      const present = signedByType[s.type]
        ? tokens[s.type].some((tok) => tok.raw === s.canonical)
        : normalizedDraft.includes(s.canonical);
      if (!present) {
        violations.push({
          code: 'MISSING_REQUIRED_SLOT',
          slot: s.slot,
          type: s.type,
          expected: s.canonical,
          detail: `Required signed slot ${s.slot} (${s.canonical}) is missing from draft.`,
        });
      }
    }
  }

  // Every typed token emitted in the draft must match a signed slot of that type when signed slots of that type exist
  for (const type of ['currency', 'phone', 'date', 'number']) {
    if (signedByType[type].size === 0) continue;
    for (const tok of tokens[type]) {
      if (!signedByType[type].has(tok.raw)) {
        violations.push({
          code: 'UNSIGNED_SLOT_VALUE',
          type,
          observed: tok.raw,
          allowed: [...signedByType[type]],
          offset: tok.offset,
          detail: `Observed ${type} token ${tok.raw} is not present in signed ClaimAtoms.`,
        });
      }
    }
  }

  // Closed-World SMT lanes
  const draftLower = normalizedDraft.toLowerCase();
  for (const lane of lanes) {
    if (lane.forbidden) {
      for (const forb of lane.forbidden) {
        if (!forb) continue;
        const hit = tokens[lane.type]
          ? tokens[lane.type].some((tok) => tok.raw === forb)
          : draftLower.includes(forb.toLowerCase());
        if (hit) {
          violations.push({
            code: 'FORBIDDEN_LANE_VALUE',
            lane: lane.lane,
            type: lane.type,
            observed: forb,
            detail: `Forbidden value ${forb} appeared in closed-world lane ${lane.lane}.`,
          });
        }
      }
    }

    if (lane.allowed && tokens[lane.type]) {
      const allowedSet = new Set(lane.allowed);
      for (const tok of tokens[lane.type]) {
        if (!allowedSet.has(tok.raw)) {
          violations.push({
            code: 'CLOSED_WORLD_VIOLATION',
            lane: lane.lane,
            type: lane.type,
            observed: tok.raw,
            allowed: lane.allowed,
            offset: tok.offset,
            detail: `Value ${tok.raw} violates closed-world lane ${lane.lane}.`,
          });
        }
      }
    }

    if ((lane.min !== null || lane.max !== null) && (lane.type === 'currency' || lane.type === 'number')) {
      for (const tok of tokens[lane.type]) {
        if (lane.min !== null && tok.numeric < lane.min) {
          violations.push({
            code: 'OUT_OF_BOUNDS',
            lane: lane.lane,
            type: lane.type,
            observed: tok.raw,
            min: lane.min,
            max: lane.max,
            detail: `Value ${tok.raw} is below lower bound ${lane.min} for lane ${lane.lane}.`,
          });
        }
        if (lane.max !== null && tok.numeric > lane.max) {
          violations.push({
            code: 'OUT_OF_BOUNDS',
            lane: lane.lane,
            type: lane.type,
            observed: tok.raw,
            min: lane.min,
            max: lane.max,
            detail: `Value ${tok.raw} exceeds upper bound ${lane.max} for lane ${lane.lane}.`,
          });
        }
      }
    }
  }

  const elapsedMs = performance.now() - t0;
  return {
    ok: violations.length === 0,
    violations,
    elapsedMs,
    normalizedDraft,
  };
}
