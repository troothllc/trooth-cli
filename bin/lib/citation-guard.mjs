// bin/lib/citation-guard.mjs: semanto-cite Guard Blocker (RFC-003 Step 20).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Extracts structured and inline legal or report citations and hard-blocks any
// citation whose SHA-256 document hash or pinpoint quote digest does not match
// a signed CitationAtom.

import { createHash } from 'node:crypto';
import { canonicalizeRecord } from './jcs.mjs';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

// R74 (CodeQL js/polynomial-redos): no \s* between the colon and the body, whose [^\]]+ already takes the spaces;
// with both, "[cite:" and many spaces with no closing bracket took quadratic time. parseStructuredBody is unanchored.
const CASE_CITE_RE = /\b[A-Z][A-Za-z0-9&'.-]+\s+v\.\s+[A-Z][A-Za-z0-9&'.-]+(?:,\s*\d+\s+[A-Z][A-Za-z0-9.]+\s+\d+(?:\s*\(\d{4}\))?)?/g;
const STATUTE_CITE_RE = /\b(?:\d+\s+(?:U\.S\.C\.|C\.F\.R\.|F\.\d[a-z]{1,2}|U\.S\.)\s*(?:§\s*)?[0-9A-Za-z.-]+(?:\([0-9A-Za-z]+\))*|GDPR\s+Art\.\s*\d+(?:\([0-9A-Za-z]+\))*)/g;
const REPORT_CITE_RE = /\b(?:Form\s+(?:10-K|10-Q|8-K|20-F|S-1)(?:\s*\(\d{4}\))?(?:,\s*(?:Item|Section|Part|p\.)\s*[0-9A-Za-z.-]+)?|SOC\s*2\s+Type\s+(?:I|II)\s+Report(?:,\s*(?:Section|Clause|p\.)\s*[0-9A-Za-z.-]+)?|ISO\s*\d+(?::\d{4})?(?:,\s*(?:Clause|Section)\s*[0-9A-Za-z.-]+)|Annual\s+Report(?:\s+\d{4})?(?:,\s*(?:Section|Item|p\.)\s*[0-9A-Za-z.-]+))/gi;

function sha256Hex(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex');
}

function sha256Canonical(obj) {
  return sha256Hex(canonicalizeRecord(obj));
}

/**
 * Compute canonical SHA-256 digest of a pinpoint quote string.
 */
export function hashPinpointQuote(quote) {
  if (typeof quote !== 'string') {
    throw new TypeError('hashPinpointQuote requires a string.');
  }
  const normalized = quote.replace(/\s+/g, ' ').trim();
  return sha256Hex(normalized);
}

function spansOverlap(start, end, spans) {
  for (const [s, e] of spans) {
    if (start < e && end > s) return true;
  }
  return false;
}

function parseStructuredBody(body) {
  const docMatch = body.match(/(?:doc_sha256|document_hash|doc_hash|doc|sha256)\s*[=:]\s*([0-9a-f]{64})/i);
  const quoteHashMatch = body.match(/(?:quote_sha256|pinpoint_digest|quote_hash|quote_digest)\s*[=:]\s*([0-9a-f]{64})/i);
  const idMatch = body.match(/(?:id|citation_id)\s*[=:]\s*([^\s,\]]+)/i);
  const quoteTextMatch = body.match(/"([^"]+)"/);

  const docSha256 = docMatch ? docMatch[1].toLowerCase() : null;
  const quote = quoteTextMatch ? quoteTextMatch[1] : null;
  let quoteSha256 = quoteHashMatch ? quoteHashMatch[1].toLowerCase() : null;
  if (!quoteSha256 && quote !== null) {
    quoteSha256 = hashPinpointQuote(quote);
  }

  return {
    citationId: idMatch ? idMatch[1] : null,
    docSha256,
    quoteSha256,
    quote,
  };
}

/**
 * Extract structured semanto-cite tags and inline legal or report citations
 * from a text body.
 *
 * @param {string} text
 * @returns {Array<{ raw: string, kind: string, citationId: string|null, docSha256: string|null, quoteSha256: string|null, quote: string|null, offset: number }>}
 */
export function extractCitations(text) {
  if (typeof text !== 'string') {
    throw new TypeError('extractCitations requires a string.');
  }

  const found = [];
  const usedSpans = [];

  const collect = (re, kind, parser) => {
    const matches = typeof re === 'function' ? re(text) : null;
    if (!matches) re.lastIndex = 0;
    let m;
    let i = 0;
    while ((m = matches ? matches[i++] ?? null : re.exec(text)) !== null) {
      const start = m.index;
      const end = start + m[0].length;
      if (spansOverlap(start, end, usedSpans)) continue;
      usedSpans.push([start, end]);
      const extra = parser ? parser(m) : { citationId: null, docSha256: null, quoteSha256: null, quote: null };
      found.push({
        raw: m[0],
        kind,
        citationId: extra.citationId,
        docSha256: extra.docSha256,
        quoteSha256: extra.quoteSha256,
        quote: extra.quote,
        offset: start,
      });
    }
  };

  collect(findStructuredCites, 'structured', (m) => parseStructuredBody(m[1]));
  collect(CASE_CITE_RE, 'case', null);
  collect(STATUTE_CITE_RE, 'statute', null);
  collect(REPORT_CITE_RE, 'report', null);

  found.sort((a, b) => a.offset - b.offset);
  return found;
}

function normalizeSignedCitations(signedCitations) {
  const atoms = [];
  if (!Array.isArray(signedCitations)) return atoms;

  for (const atom of signedCitations) {
    if (!atom || typeof atom !== 'object') continue;
    const rawDoc = atom.docSha256 ?? atom.documentHash ?? atom.doc_sha256 ?? atom.sha256 ?? '';
    const docSha256 = typeof rawDoc === 'string' && SHA256_HEX_RE.test(rawDoc.trim())
      ? rawDoc.trim().toLowerCase()
      : null;

    let rawQuoteHash = atom.quoteSha256 ?? atom.pinpointDigest ?? atom.quote_sha256 ?? atom.quoteHash ?? '';
    let quoteSha256 = typeof rawQuoteHash === 'string' && SHA256_HEX_RE.test(rawQuoteHash.trim())
      ? rawQuoteHash.trim().toLowerCase()
      : null;
    if (!quoteSha256 && typeof atom.quote === 'string' && atom.quote.trim().length > 0) {
      quoteSha256 = hashPinpointQuote(atom.quote);
    }

    if (!docSha256 || !quoteSha256) continue;
    atoms.push({
      id: atom.id ?? atom.citationId ?? null,
      docSha256,
      quoteSha256,
    });
  }
  return atoms;
}

/**
 * Hard-block any legal or report citation whose SHA-256 document hash or
 * pinpoint quote digest does not match a signed CitationAtom.
 *
 * @param {string} text
 * @param {Array<object>} signedCitations
 * @returns {{ allowed: boolean, matchedCitations: Array<object>, blockedCitations: Array<object>, receiptSha256: string }}
 */
export function enforceCitationGuard(text, signedCitations = []) {
  if (typeof text !== 'string') {
    throw new TypeError('enforceCitationGuard requires a string text.');
  }

  const citations = extractCitations(text);
  const atoms = normalizeSignedCitations(signedCitations);
  const byDoc = new Map();
  for (const atom of atoms) {
    if (!byDoc.has(atom.docSha256)) byDoc.set(atom.docSha256, new Set());
    byDoc.get(atom.docSha256).add(atom.quoteSha256);
  }

  const matchedCitations = [];
  const blockedCitations = [];

  for (const cite of citations) {
    if (!cite.docSha256 || !cite.quoteSha256) {
      blockedCitations.push({
        raw: cite.raw,
        kind: cite.kind,
        offset: cite.offset,
        docSha256: cite.docSha256,
        quoteSha256: cite.quoteSha256,
        reason: 'MISSING_HASH_METADATA',
        detail: 'Citation lacks a 64-character SHA-256 document hash or pinpoint quote digest.',
      });
      continue;
    }

    const quoteSet = byDoc.get(cite.docSha256);
    if (!quoteSet) {
      blockedCitations.push({
        raw: cite.raw,
        kind: cite.kind,
        offset: cite.offset,
        docSha256: cite.docSha256,
        quoteSha256: cite.quoteSha256,
        reason: 'DOCUMENT_HASH_MISMATCH',
        detail: `Document hash ${cite.docSha256} does not match any signed CitationAtom.`,
      });
      continue;
    }

    if (!quoteSet.has(cite.quoteSha256)) {
      blockedCitations.push({
        raw: cite.raw,
        kind: cite.kind,
        offset: cite.offset,
        docSha256: cite.docSha256,
        quoteSha256: cite.quoteSha256,
        reason: 'QUOTE_DIGEST_MISMATCH',
        detail: `Pinpoint quote digest ${cite.quoteSha256} does not match any signed CitationAtom for document ${cite.docSha256}.`,
      });
      continue;
    }

    matchedCitations.push({
      raw: cite.raw,
      kind: cite.kind,
      offset: cite.offset,
      docSha256: cite.docSha256,
      quoteSha256: cite.quoteSha256,
    });
  }

  const allowed = blockedCitations.length === 0;
  const receiptBody = {
    schema: 'trooth.citation-guard-receipt.v1',
    allowed,
    textSha256: sha256Hex(text),
    citationCount: citations.length,
    matchedCount: matchedCitations.length,
    blockedCount: blockedCitations.length,
    matchedCitations,
    blockedCitations,
  };
  const receiptSha256 = sha256Canonical(receiptBody);

  return {
    allowed,
    matchedCitations,
    blockedCitations,
    receiptSha256,
  };
}

/**
 * Linear scan with the same matches as the old /\[(?:semanto-cite|cite)\s*:([^\]]+)\]/gi: "[cite:" or
 * "[semanto-cite:" (any case, optional spaces before the colon), then one or
 * more characters up to the next "]". No backtracking: when no "]" is left,
 * the scan stops, so input with many unclosed openers stays linear.
 *
 * @param {string} text
 * @returns {Array<RegExpExecArray>}
 */
function findStructuredCites(text) {
  const out = [];
  let from = 0;
  while (from < text.length) {
    const open = text.indexOf('[', from);
    if (open === -1) break;
    let p = open + 1;
    if (text.slice(p, p + 12).toLowerCase() === 'semanto-cite') p += 12;
    else if (text.slice(p, p + 4).toLowerCase() === 'cite') p += 4;
    else { from = open + 1; continue; }
    while (p < text.length && /\s/.test(text[p])) p++;
    if (text[p] !== ':') { from = open + 1; continue; }
    const close = text.indexOf(']', p + 1);
    if (close === -1) break;
    if (close === p + 1) { from = open + 1; continue; }
    const m = [text.slice(open, close + 1), text.slice(p + 1, close)];
    m.index = open;
    out.push(m);
    from = close + 1;
  }
  return out;
}
