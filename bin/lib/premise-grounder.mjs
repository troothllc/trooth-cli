// bin/lib/premise-grounder.mjs: Pre-Gen Premise Grounder (RFC-003 Step 17).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Extracts factual premises (prices, phone numbers, domains, emails, dates,
// percentages) from a user prompt BEFORE generation using lexical-normalizer.mjs,
// and grounds them against signed ClaimAtom slots and Closed-World SMT lanes.

import { normalizeSlotText } from './lexical-normalizer.mjs';
import { scanCanonicalTokens } from './slot-guard.mjs';

const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const DOMAIN_RE = /(?:https?:\/\/)?(?:www\.)?([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})(?:\/[^\s),;!?]*)?/g;
const PERCENT_RE = /\b(\d+(?:\.\d+)?)\s*(?:%|percent\b)/gi;

function canonicalType(declaredType, canonicalValue) {
  if (declaredType) {
    const t = String(declaredType).trim().toLowerCase();
    if (t === 'price' || t === 'currency' || t === 'money' || t === 'usd') return 'price';
    if (t === 'phone' || t === 'e164' || t === 'tel') return 'phone';
    if (t === 'email' || t === 'mail') return 'email';
    if (t === 'domain' || t === 'host' || t === 'hostname' || t === 'url') return 'domain';
    if (t === 'date' || t === 'iso_date') return 'date';
    if (t === 'percentage' || t === 'percent' || t === 'pct') return 'percentage';
    return t;
  }
  if (/^\$\d+(?:\.\d{2})?$/.test(canonicalValue) || /^(?:EUR|GBP) \d+(?:\.\d{2})?$/.test(canonicalValue)) return 'price';
  if (/^\+[1-9]\d{7,14}$/.test(canonicalValue)) return 'phone';
  if (/^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,}$/.test(canonicalValue)) return 'email';
  if (/^\d{4}-\d{2}-\d{2}$/.test(canonicalValue)) return 'date';
  if (/^\d+(?:\.\d+)?%$/.test(canonicalValue)) return 'percentage';
  if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,}$/.test(canonicalValue)) return 'domain';
  return 'text';
}

function canonicalizeValueForType(rawVal, declaredType, normOptions) {
  const str = String(rawVal).trim();
  const prelim = normalizeSlotText(str, normOptions);
  const t = declaredType ? canonicalType(declaredType, prelim) : null;

  if (t === 'email' || (!t && /^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,}$/.test(str))) {
    return { type: 'email', canonical: str.toLowerCase(), numeric: null };
  }
  if (t === 'domain') {
    const stripped = str
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/^www\./, '')
      .split('/')[0]
      .replace(/\.$/, '');
    return { type: 'domain', canonical: stripped, numeric: null };
  }
  if (t === 'percentage') {
    const m = prelim.match(/(\d+(?:\.\d+)?)\s*(?:%|percent\b)?/i);
    if (m) {
      const num = Number(m[1]);
      return { type: 'percentage', canonical: `${num}%`, numeric: num };
    }
  }
  const inferred = canonicalType(t, prelim);
  if (inferred === 'price') {
    const numStr = prelim.startsWith('$') ? prelim.slice(1) : prelim.replace(/^(?:EUR|GBP)\s+/, '');
    const num = Number(numStr);
    return { type: 'price', canonical: prelim, numeric: Number.isFinite(num) ? num : null };
  }
  if (inferred === 'percentage') {
    const m = prelim.match(/^(\d+(?:\.\d+)?)%$/);
    return { type: 'percentage', canonical: prelim, numeric: m ? Number(m[1]) : null };
  }
  if (inferred === 'domain') {
    const stripped = prelim
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/^www\./, '')
      .split('/')[0]
      .replace(/\.$/, '');
    return { type: 'domain', canonical: stripped, numeric: null };
  }
  return { type: inferred, canonical: prelim, numeric: null };
}

function spansOverlap(startA, endA, spans) {
  for (const [s, e] of spans) {
    if (startA < e && endA > s) return true;
  }
  return false;
}

/**
 * Extract factual premises (prices, phone numbers, domains, emails, dates,
 * percentages) from a user prompt before generation.
 *
 * @param {string} prompt
 * @param {object} [options]
 * @returns {Array<{ type: string, raw: string, canonical: string, numeric: number|null, offset: number }>}
 */
export function extractPromptPremises(prompt, options = {}) {
  if (typeof prompt !== 'string') {
    throw new TypeError('extractPromptPremises requires a string prompt.');
  }
  const normalized = normalizeSlotText(prompt, options);
  const tokens = scanCanonicalTokens(normalized);
  const premises = [];
  const emailSpans = [];

  // Prices
  for (const tok of tokens.currency) {
    premises.push({
      type: 'price',
      raw: tok.raw,
      canonical: tok.raw,
      numeric: tok.numeric,
      offset: tok.offset,
    });
  }

  // Phone numbers (E.164)
  for (const tok of tokens.phone) {
    premises.push({
      type: 'phone',
      raw: tok.raw,
      canonical: tok.raw,
      numeric: null,
      offset: tok.offset,
    });
  }

  // ISO dates
  for (const tok of tokens.date) {
    premises.push({
      type: 'date',
      raw: tok.raw,
      canonical: tok.raw,
      numeric: null,
      offset: tok.offset,
    });
  }

  // Percentages
  PERCENT_RE.lastIndex = 0;
  let m;
  while ((m = PERCENT_RE.exec(normalized)) !== null) {
    const num = Number(m[1]);
    if (!Number.isFinite(num)) continue;
    premises.push({
      type: 'percentage',
      raw: m[0],
      canonical: `${num}%`,
      numeric: num,
      offset: m.index,
    });
  }

  // Emails
  EMAIL_RE.lastIndex = 0;
  while ((m = EMAIL_RE.exec(normalized)) !== null) {
    emailSpans.push([m.index, m.index + m[0].length]);
    premises.push({
      type: 'email',
      raw: m[0],
      canonical: m[0].toLowerCase(),
      numeric: null,
      offset: m.index,
    });
  }

  // Domains (excluding spans inside emails)
  DOMAIN_RE.lastIndex = 0;
  while ((m = DOMAIN_RE.exec(normalized)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (spansOverlap(start, end, emailSpans)) continue;
    if (start > 0 && normalized[start - 1] === '@') continue;
    const host = m[1].toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
    premises.push({
      type: 'domain',
      raw: m[0],
      canonical: host,
      numeric: null,
      offset: start,
    });
  }

  premises.sort((a, b) => a.offset - b.offset || a.type.localeCompare(b.type));
  return premises;
}

function normalizeSignedSlots(signedSlots, options) {
  const list = [];
  if (!signedSlots) return list;

  if (Array.isArray(signedSlots)) {
    for (const atom of signedSlots) {
      if (!atom || typeof atom !== 'object') continue;
      const rawVal = atom.canonical ?? atom.value ?? '';
      const norm = canonicalizeValueForType(rawVal, atom.type, options);
      list.push({
        slot: atom.slot || atom.name || atom.id || norm.type,
        type: norm.type,
        canonical: norm.canonical,
        numeric: norm.numeric,
      });
    }
    return list;
  }

  if (typeof signedSlots === 'object') {
    for (const [key, val] of Object.entries(signedSlots)) {
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        const rawVal = val.canonical ?? val.value ?? '';
        const norm = canonicalizeValueForType(rawVal, val.type, options);
        list.push({ slot: key, type: norm.type, canonical: norm.canonical, numeric: norm.numeric });
      } else {
        const norm = canonicalizeValueForType(val, null, options);
        list.push({ slot: key, type: norm.type, canonical: norm.canonical, numeric: norm.numeric });
      }
    }
  }
  return list;
}

function normalizeClosedWorldLanes(closedWorldLanes, options) {
  const list = [];
  if (!closedWorldLanes) return list;

  const normalizeEntry = (laneName, spec) => {
    const declaredType = spec.type || null;
    const allowed = Array.isArray(spec.allowed)
      ? spec.allowed.map((v) => canonicalizeValueForType(v, declaredType, options).canonical)
      : null;
    const forbidden = Array.isArray(spec.forbidden)
      ? spec.forbidden.map((v) => canonicalizeValueForType(v, declaredType, options).canonical)
      : null;
    const sample = (allowed && allowed[0]) || (forbidden && forbidden[0]) || '';
    const type = canonicalType(declaredType, sample);
    return {
      lane: laneName || type,
      type,
      allowed,
      forbidden,
      min: typeof spec.min === 'number' ? spec.min : null,
      max: typeof spec.max === 'number' ? spec.max : null,
    };
  };

  if (Array.isArray(closedWorldLanes)) {
    for (const lane of closedWorldLanes) {
      if (!lane || typeof lane !== 'object') continue;
      list.push(normalizeEntry(lane.lane || lane.name, lane));
    }
    return list;
  }

  if (typeof closedWorldLanes === 'object') {
    for (const [key, spec] of Object.entries(closedWorldLanes)) {
      if (Array.isArray(spec)) {
        list.push(normalizeEntry(key, { type: key, allowed: spec }));
      } else if (spec && typeof spec === 'object') {
        list.push(normalizeEntry(key, { type: spec.type || key, ...spec }));
      }
    }
  }
  return list;
}

/**
 * Ground extracted prompt premises against signed ClaimAtom slots and
 * Closed-World SMT lanes before generation.
 *
 * @returns {{ status: "grounded"|"refuted_premise"|"unbacked_premise", matches: Array<object>, conflicts: Array<object>, unbacked: Array<object>, premises: Array<object>, normalizedPrompt: string }}
 */
export function groundPromptPremises(prompt, signedSlots = [], closedWorldLanes = [], options = {}) {
  if (typeof prompt !== 'string') {
    throw new TypeError('groundPromptPremises requires a string prompt.');
  }

  const normalizedPrompt = normalizeSlotText(prompt, options);
  const premises = extractPromptPremises(prompt, options);
  const slots = normalizeSignedSlots(signedSlots, options);
  const lanes = normalizeClosedWorldLanes(closedWorldLanes, options);

  const slotsByType = new Map();
  for (const s of slots) {
    if (!slotsByType.has(s.type)) slotsByType.set(s.type, []);
    slotsByType.get(s.type).push(s);
  }

  const lanesByType = new Map();
  for (const l of lanes) {
    if (!lanesByType.has(l.type)) lanesByType.set(l.type, []);
    lanesByType.get(l.type).push(l);
  }

  const matches = [];
  const conflicts = [];
  const unbacked = [];

  for (const premise of premises) {
    const typeSlots = slotsByType.get(premise.type) || [];
    const typeLanes = lanesByType.get(premise.type) || [];
    let hasConflict = false;
    let laneBacked = false;

    for (const lane of typeLanes) {
      if (lane.forbidden && lane.forbidden.includes(premise.canonical)) {
        conflicts.push({
          code: 'FORBIDDEN_PREMISE',
          type: premise.type,
          lane: lane.lane,
          observed: premise.canonical,
          offset: premise.offset,
          detail: `Prompt premise ${premise.canonical} is forbidden in lane ${lane.lane}.`,
        });
        hasConflict = true;
      }

      if (lane.allowed) {
        if (lane.allowed.includes(premise.canonical)) {
          laneBacked = true;
        } else {
          conflicts.push({
            code: 'CLOSED_WORLD_CONFLICT',
            type: premise.type,
            lane: lane.lane,
            observed: premise.canonical,
            allowed: lane.allowed,
            offset: premise.offset,
            detail: `Prompt premise ${premise.canonical} conflicts with closed-world lane ${lane.lane}.`,
          });
          hasConflict = true;
        }
      }

      if ((lane.min !== null || lane.max !== null) && premise.numeric !== null) {
        if (lane.min !== null && premise.numeric < lane.min) {
          conflicts.push({
            code: 'OUT_OF_BOUNDS_PREMISE',
            type: premise.type,
            lane: lane.lane,
            observed: premise.canonical,
            min: lane.min,
            max: lane.max,
            offset: premise.offset,
            detail: `Prompt premise ${premise.canonical} is below minimum ${lane.min} for lane ${lane.lane}.`,
          });
          hasConflict = true;
        }
        if (lane.max !== null && premise.numeric > lane.max) {
          conflicts.push({
            code: 'OUT_OF_BOUNDS_PREMISE',
            type: premise.type,
            lane: lane.lane,
            observed: premise.canonical,
            min: lane.min,
            max: lane.max,
            offset: premise.offset,
            detail: `Prompt premise ${premise.canonical} exceeds maximum ${lane.max} for lane ${lane.lane}.`,
          });
          hasConflict = true;
        }
      }
    }

    if (typeSlots.length > 0) {
      const matchedSlot = typeSlots.find((s) => s.canonical === premise.canonical);
      if (matchedSlot) {
        if (!hasConflict) {
          matches.push({
            type: premise.type,
            slot: matchedSlot.slot,
            canonical: premise.canonical,
            offset: premise.offset,
          });
        }
      } else {
        conflicts.push({
          code: 'REFUTED_PREMISE',
          type: premise.type,
          observed: premise.canonical,
          expected: typeSlots.map((s) => s.canonical),
          offset: premise.offset,
          detail: `Prompt premise ${premise.canonical} contradicts signed ${premise.type} ClaimAtom.`,
        });
        hasConflict = true;
      }
    } else if (laneBacked && !hasConflict) {
      matches.push({
        type: premise.type,
        slot: null,
        canonical: premise.canonical,
        offset: premise.offset,
      });
    } else if (!hasConflict) {
      unbacked.push({
        code: 'UNBACKED_PREMISE',
        type: premise.type,
        observed: premise.canonical,
        offset: premise.offset,
        detail: `Prompt premise ${premise.canonical} has no backing ClaimAtom or closed-world lane.`,
      });
    }
  }

  let status = 'grounded';
  if (conflicts.length > 0) {
    status = 'refuted_premise';
  } else if (unbacked.length > 0) {
    status = 'unbacked_premise';
  }

  return {
    status,
    matches,
    conflicts,
    unbacked,
    premises,
    normalizedPrompt,
  };
}
