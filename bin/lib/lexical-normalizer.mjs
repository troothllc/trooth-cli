// bin/lib/lexical-normalizer.mjs: Canonical Lexical Slot Normalizer (RFC-003 Step 16).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Converts spoken and written English numbers, E.164 phone numbers, currencies,
// and ISO or relative dates into canonical slot tokens in linear time.

const UNITS = new Map([
  ['zero', 0], ['one', 1], ['two', 2], ['three', 3], ['four', 4],
  ['five', 5], ['six', 6], ['seven', 7], ['eight', 8], ['nine', 9],
  ['ten', 10], ['eleven', 11], ['twelve', 12], ['thirteen', 13],
  ['fourteen', 14], ['fifteen', 15], ['sixteen', 16], ['seventeen', 17],
  ['eighteen', 18], ['nineteen', 19],
]);

const TENS = new Map([
  ['twenty', 20], ['thirty', 30], ['forty', 40], ['fifty', 50],
  ['sixty', 60], ['seventy', 70], ['eighty', 80], ['ninety', 90],
]);

const SCALES = new Map([
  ['hundred', 100],
  ['thousand', 1000],
  ['million', 1000000],
  ['billion', 1000000000],
]);

const MONTHS = new Map([
  ['january', 1], ['jan', 1],
  ['february', 2], ['feb', 2],
  ['march', 3], ['mar', 3],
  ['april', 4], ['apr', 4],
  ['may', 5],
  ['june', 6], ['jun', 6],
  ['july', 7], ['jul', 7],
  ['august', 8], ['aug', 8],
  ['september', 9], ['sep', 9], ['sept', 9],
  ['october', 10], ['oct', 10],
  ['november', 11], ['nov', 11],
  ['december', 12], ['dec', 12],
]);

const NUMBER_WORD_PATTERN =
  '(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|million|billion)';

const NUMBER_PHRASE_RE = new RegExp(
  `\\b(?:a\\s+(?:hundred|thousand|million|billion)|${NUMBER_WORD_PATTERN})(?:(?:[\\s-]+(?:and\\s+)?)${NUMBER_WORD_PATTERN})*\\b`,
  'gi',
);

const CURRENCY_WORD_RE = new RegExp(
  `\\b((?:a\\s+(?:hundred|thousand|million|billion)|${NUMBER_WORD_PATTERN})(?:(?:[\\s-]+(?:and\\s+)?)${NUMBER_WORD_PATTERN})*|\\d+(?:,\\d{3})*(?:\\.\\d+)?)\\s+(dollars?|bucks?|usd)(?:\\s+and\\s+((?:${NUMBER_WORD_PATTERN}(?:[\\s-]+${NUMBER_WORD_PATTERN})*)|\\d+)\\s+cents?)?\\b`,
  'gi',
);

const CENTS_ONLY_RE = new RegExp(
  `\\b((?:${NUMBER_WORD_PATTERN}(?:[\\s-]+${NUMBER_WORD_PATTERN})*)|\\d+)\\s+cents?\\b`,
  'gi',
);

const OTHER_CURRENCY_WORD_RE = new RegExp(
  `\\b((?:a\\s+(?:hundred|thousand|million|billion)|${NUMBER_WORD_PATTERN})(?:(?:[\\s-]+(?:and\\s+)?)${NUMBER_WORD_PATTERN})*|\\d+(?:,\\d{3})*(?:\\.\\d+)?)\\s+(euros?|eur|pounds?|gbp)\\b`,
  'gi',
);

/** Parse a spoken English number phrase or numeric string into a finite number, or null. */
export function parseSpokenNumber(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().toLowerCase().replace(/,/g, '');
  if (!cleaned) return null;
  if (/^\d+(?:\.\d+)?$/.test(cleaned)) return Number(cleaned);

  const tokens = cleaned.split(/[\s-]+/).filter((t) => t && t !== 'and');
  if (tokens.length === 0) return null;

  let total = 0;
  let current = 0;
  let seenNumber = false;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === 'a' && i + 1 < tokens.length && SCALES.has(tokens[i + 1])) {
      current = 1;
      seenNumber = true;
      continue;
    }
    if (UNITS.has(tok)) {
      current += UNITS.get(tok);
      seenNumber = true;
      continue;
    }
    if (TENS.has(tok)) {
      current += TENS.get(tok);
      seenNumber = true;
      continue;
    }
    if (tok === 'hundred') {
      current = (current === 0 ? 1 : current) * 100;
      seenNumber = true;
      continue;
    }
    if (SCALES.has(tok)) {
      const scale = SCALES.get(tok);
      total += (current === 0 ? 1 : current) * scale;
      current = 0;
      seenNumber = true;
      continue;
    }
    return null;
  }

  if (!seenNumber) return null;
  return total + current;
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

function formatUtcDate(date) {
  return `${date.getUTCFullYear()}-${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())}`;
}

function resolveReferenceDate(referenceDate) {
  if (referenceDate instanceof Date && !Number.isNaN(referenceDate.getTime())) {
    return new Date(Date.UTC(referenceDate.getUTCFullYear(), referenceDate.getUTCMonth(), referenceDate.getUTCDate()));
  }
  if (typeof referenceDate === 'string' && /^\d{4}-\d{2}-\d{2}/.test(referenceDate)) {
    const [y, m, d] = referenceDate.slice(0, 10).split('-').map(Number);
    return new Date(Date.UTC(y, m - 1, d));
  }
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
}

function addDays(baseDate, delta) {
  const d = new Date(baseDate.getTime());
  d.setUTCDate(d.getUTCDate() + delta);
  return formatUtcDate(d);
}

function formatUsd(amount) {
  return `$${amount.toFixed(2)}`;
}

/** Normalize phone numbers into canonical E.164 tokens. */
function normalizePhones(text) {
  // International format with explicit leading +
  let out = text.replace(
    /(?<![\w+])\+([1-9]\d{0,2})[\s.-]?(?:\((\d{1,4})\)[\s.-]?)?(\d{2,4})[\s.-](\d{2,4})(?:[\s.-](\d{2,4}))?(?![\d])/g,
    (match, cc, area, g1, g2, g3) => {
      const digits = `${cc}${area || ''}${g1}${g2}${g3 || ''}`;
      if (digits.length < 8 || digits.length > 15) return match;
      return `+${digits}`;
    },
  );

  // NANP 10 or 11 digit formats: (415) 555-2671, 415-555-2671, 1-800-555-0199, 415.555.2671
  out = out.replace(
    /(?<![\w+])(?:1[\s.-])?(?:\(([2-9]\d{2})\)|([2-9]\d{2}))[\s.-]([2-9]\d{2})[\s.-](\d{4})(?![\d])/g,
    (_m, areaParen, areaPlain, exch, line) => `+1${areaParen || areaPlain}${exch}${line}`,
  );

  return out;
}

/** Normalize ISO, written, slash, and relative dates into YYYY-MM-DD tokens. */
function normalizeDates(text, refDate) {
  let out = text;

  // YYYY/MM/DD -> YYYY-MM-DD
  out = out.replace(/\b(\d{4})\/(\d{1,2})\/(\d{1,2})\b/g, (m, y, mo, d) => {
    const month = Number(mo);
    const day = Number(d);
    if (month < 1 || month > 12 || day < 1 || day > 31) return m;
    return `${y}-${pad2(month)}-${pad2(day)}`;
  });

  // Month DD, YYYY or Mon DD YYYY
  out = out.replace(
    /\b(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec)\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:,\s*|\s+)(\d{4})\b/gi,
    (m, mon, dayStr, yearStr) => {
      const month = MONTHS.get(mon.toLowerCase());
      const day = Number(dayStr);
      if (!month || day < 1 || day > 31) return m;
      return `${yearStr}-${pad2(month)}-${pad2(day)}`;
    },
  );

  // DD Month YYYY
  out = out.replace(
    /\b(\d{1,2})(?:st|nd|rd|th)?\s+(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec)\.?,?\s+(\d{4})\b/gi,
    (m, dayStr, mon, yearStr) => {
      const month = MONTHS.get(mon.toLowerCase());
      const day = Number(dayStr);
      if (!month || day < 1 || day > 31) return m;
      return `${yearStr}-${pad2(month)}-${pad2(day)}`;
    },
  );

  // MM/DD/YYYY -> YYYY-MM-DD
  out = out.replace(/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/g, (m, mo, d, y) => {
    const month = Number(mo);
    const day = Number(d);
    if (month < 1 || month > 12 || day < 1 || day > 31) return m;
    return `${y}-${pad2(month)}-${pad2(day)}`;
  });

  // Relative dates: in N days, N days ago, next week, last week, today, tomorrow, yesterday
  out = out.replace(
    new RegExp(`\\bin\\s+(${NUMBER_WORD_PATTERN}|\\d+)\\s+days?\\b`, 'gi'),
    (m, nStr) => {
      const n = parseSpokenNumber(nStr);
      return n === null ? m : addDays(refDate, n);
    },
  );
  out = out.replace(
    new RegExp(`\\b(${NUMBER_WORD_PATTERN}|\\d+)\\s+days?\\s+ago\\b`, 'gi'),
    (m, nStr) => {
      const n = parseSpokenNumber(nStr);
      return n === null ? m : addDays(refDate, -n);
    },
  );
  out = out.replace(/\bnext\s+week\b/gi, () => addDays(refDate, 7));
  out = out.replace(/\blast\s+week\b/gi, () => addDays(refDate, -7));
  out = out.replace(/\btoday\b/gi, () => formatUtcDate(refDate));
  out = out.replace(/\btomorrow\b/gi, () => addDays(refDate, 1));
  out = out.replace(/\byesterday\b/gi, () => addDays(refDate, -1));

  return out;
}

/** Normalize spoken and written currency values into canonical currency tokens. */
function normalizeCurrencies(text) {
  let out = text;

  // Spoken or numeric dollars (+ optional cents) -> $XX.XX
  out = out.replace(CURRENCY_WORD_RE, (m, dollarPart, _unit, centPart) => {
    const dollars = parseSpokenNumber(dollarPart);
    if (dollars === null) return m;
    let total = dollars;
    if (centPart) {
      const cents = parseSpokenNumber(centPart);
      if (cents !== null) total += cents / 100;
    }
    return formatUsd(total);
  });

  // Standalone cents -> $0.XX
  out = out.replace(CENTS_ONLY_RE, (m, centPart) => {
    const cents = parseSpokenNumber(centPart);
    if (cents === null) return m;
    return formatUsd(cents / 100);
  });

  // Prefix USD / EUR / GBP before numeric amount
  out = out.replace(/\bUSD\s+(\d+(?:,\d{3})*(?:\.\d+)?)\b/gi, (_m, amt) => formatUsd(Number(amt.replace(/,/g, ''))));
  out = out.replace(/\b(EUR|GBP)\s+(\d+(?:,\d{3})*(?:\.\d+)?)\b/gi, (_m, code, amt) => `${code.toUpperCase()} ${Number(amt.replace(/,/g, '')).toFixed(2)}`);

  // Spoken/numeric euros or pounds
  out = out.replace(OTHER_CURRENCY_WORD_RE, (m, amtPart, unit) => {
    const amt = parseSpokenNumber(amtPart);
    if (amt === null) return m;
    const code = unit.toLowerCase().startsWith('e') ? 'EUR' : 'GBP';
    return `${code} ${amt.toFixed(2)}`;
  });

  // Existing $ literals: $40, $40.5, $1,200 -> $40.00, $40.50, $1200.00
  out = out.replace(/\$(\d+(?:,\d{3})*(?:\.\d+)?)\b/g, (_m, amt) => formatUsd(Number(amt.replace(/,/g, ''))));

  return out;
}

/** Normalize remaining spoken English numbers into canonical decimal numerals. */
function normalizeSpokenNumbers(text) {
  return text.replace(NUMBER_PHRASE_RE, (match) => {
    const lower = match.trim().toLowerCase();
    // Leave standalone pronoun "one" untouched in general prose unless compound.
    if (lower === 'one') return match;
    const val = parseSpokenNumber(lower);
    if (val === null) return match;
    return String(val);
  });
}

/**
 * Convert spoken/written English numbers, phone numbers, currencies, and
 * ISO or relative dates into canonical slot tokens.
 */
export function normalizeSlotText(text, options = {}) {
  if (typeof text !== 'string') {
    throw new TypeError('normalizeSlotText requires a string input');
  }
  const refDate = resolveReferenceDate(options.referenceDate);
  let out = text.replace(/\u00A0/g, ' ').trim();
  out = normalizePhones(out);
  out = normalizeDates(out, refDate);
  out = normalizeCurrencies(out);
  out = normalizeSpokenNumbers(out);
  return out;
}
