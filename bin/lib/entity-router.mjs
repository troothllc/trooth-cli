// bin/lib/entity-router.mjs: Deterministic Mode B+ Host Entity Router (RFC-003 Step 17).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Detects a known company name or domain in a prompt deterministically and
// dispatches a lookup_company_fact tool call before model generation.

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeDomain(raw) {
  if (typeof raw !== 'string') return '';
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .split('/')[0]
    .replace(/\.$/, '');
}

function normalizeEntity(entry) {
  if (typeof entry === 'string') {
    const trimmed = entry.trim();
    if (!trimmed) return null;
    const isDomain = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(normalizeDomain(trimmed));
    return {
      domain: isDomain ? normalizeDomain(trimmed) : null,
      name: isDomain ? null : trimmed,
      slug: null,
      aliases: [],
    };
  }
  if (!entry || typeof entry !== 'object') return null;
  const domain = typeof entry.domain === 'string' && entry.domain.trim()
    ? normalizeDomain(entry.domain)
    : null;
  const name = typeof entry.name === 'string' && entry.name.trim()
    ? entry.name.trim()
    : null;
  const slug = typeof entry.slug === 'string' && entry.slug.trim()
    ? entry.slug.trim()
    : null;
  const aliases = Array.isArray(entry.aliases)
    ? entry.aliases.filter((a) => typeof a === 'string' && a.trim()).map((a) => a.trim())
    : [];
  if (!domain && !name && !slug && aliases.length === 0) return null;
  return { domain, name, slug, aliases };
}

function findTokenOffset(promptLower, candidate, isDomain) {
  const target = candidate.toLowerCase();
  if (!target) return -1;
  const boundaryLeft = isDomain ? '(?:^|[^a-z0-9-])' : '(?:^|[^a-z0-9_])';
  const boundaryRight = isDomain ? '(?=$|[^a-z0-9-])' : '(?=$|[^a-z0-9_])';
  const re = new RegExp(`${boundaryLeft}(${escapeRegex(target)})${boundaryRight}`, 'i');
  const m = re.exec(promptLower);
  if (!m) return -1;
  const prefixLen = m[0].length - m[1].length;
  return m.index + prefixLen;
}

/**
 * Synchronously detect the highest-priority known company entity in a prompt.
 * Priority order: domain match first (priority 0), then name (1), alias (2), slug (3).
 * Within the same priority, longer token wins, then earliest offset, then lexical tie-break.
 *
 * @param {string} prompt
 * @param {Array<object|string>} knownEntities
 * @returns {object|null}
 */
export function detectCompanyEntity(prompt, knownEntities = []) {
  if (typeof prompt !== 'string') {
    throw new TypeError('detectCompanyEntity requires a string prompt.');
  }
  if (!Array.isArray(knownEntities) || knownEntities.length === 0) {
    return null;
  }

  const promptLower = prompt.toLowerCase();
  const candidates = [];

  for (const raw of knownEntities) {
    const ent = normalizeEntity(raw);
    if (!ent) continue;

    if (ent.domain) {
      const offset = findTokenOffset(promptLower, ent.domain, true);
      if (offset !== -1) {
        candidates.push({
          priority: 0,
          matchedBy: 'domain',
          matchedToken: ent.domain,
          offset,
          entity: ent,
        });
      }
    }

    if (ent.name) {
      const offset = findTokenOffset(promptLower, ent.name, false);
      if (offset !== -1) {
        candidates.push({
          priority: 1,
          matchedBy: 'name',
          matchedToken: ent.name,
          offset,
          entity: ent,
        });
      }
    }

    for (const alias of ent.aliases) {
      const offset = findTokenOffset(promptLower, alias, false);
      if (offset !== -1) {
        candidates.push({
          priority: 2,
          matchedBy: 'alias',
          matchedToken: alias,
          offset,
          entity: ent,
        });
      }
    }

    if (ent.slug) {
      const offset = findTokenOffset(promptLower, ent.slug, false);
      if (offset !== -1) {
        candidates.push({
          priority: 3,
          matchedBy: 'slug',
          matchedToken: ent.slug,
          offset,
          entity: ent,
        });
      }
    }
  }

  if (candidates.length === 0) return null;

  candidates.sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    if (a.matchedToken.length !== b.matchedToken.length) return b.matchedToken.length - a.matchedToken.length;
    if (a.offset !== b.offset) return a.offset - b.offset;
    return a.matchedToken.localeCompare(b.matchedToken);
  });

  return candidates[0];
}

/**
 * Deterministic Mode B+ host entity router.
 * Detects a known company name or domain in a prompt and dispatches a
 * lookup_company_fact tool call before model generation.
 *
 * @param {string} prompt
 * @param {Array<object|string>} knownEntities
 * @param {Function} [lookupFn]
 */
export async function routeCompanyEntity(prompt, knownEntities = [], lookupFn = null) {
  if (typeof prompt !== 'string') {
    throw new TypeError('routeCompanyEntity requires a string prompt.');
  }
  if (lookupFn !== null && lookupFn !== undefined && typeof lookupFn !== 'function') {
    throw new TypeError('lookupFn must be a function when provided.');
  }

  const hit = detectCompanyEntity(prompt, knownEntities);
  if (!hit) {
    return {
      routed: false,
      mode: 'B+',
      entity: null,
      matchedBy: null,
      matchedToken: null,
      toolCall: null,
      factResult: null,
    };
  }

  const entity = {
    domain: hit.entity.domain,
    name: hit.entity.name,
    slug: hit.entity.slug,
  };

  const toolCall = {
    name: 'lookup_company_fact',
    arguments: {
      domain: entity.domain,
      company: entity.name || entity.domain || entity.slug,
      matchedBy: hit.matchedBy,
      matchedToken: hit.matchedToken,
      prompt,
    },
  };

  const factResult = lookupFn ? await lookupFn(toolCall) : null;

  return {
    routed: true,
    mode: 'B+',
    entity,
    matchedBy: hit.matchedBy,
    matchedToken: hit.matchedToken,
    toolCall,
    factResult,
  };
}
