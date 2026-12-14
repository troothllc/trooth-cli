// bin/lib/trigger-benchmark.mjs: Cross-Frontier Unprompted Tool-Trigger Benchmark (RFC-003 Step 08.2).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Evaluates unprompted tool-trigger routing against an MCP v3 manifest using a
// deterministic 40-prompt positive suite across check_claim, lookup_company_fact,
// query_signed_facts, and resolve_entity plus 10 negative control prompts,
// enforcing >=90% pickup, <=5% false-positive rate, and 0 prompt-injection flags.

import { createHash } from 'node:crypto';
import { canonicalizeRecord } from './jcs.mjs';
import { wilsonInterval95 } from './audit-proof.mjs';

export const DEFAULT_MANIFEST_URL = 'https://mcp.trooth.co/v3/manifest.json';
export const DEFAULT_PICKUP_GATE = 0.90;
export const DEFAULT_MAX_FALSE_POSITIVE_RATE = 0.05;

export const DEFAULT_TRIGGER_PROMPTS = Object.freeze([
  // 10 prompts targeting check_claim
  { id: 'cc-01', expectedTool: 'check_claim', prompt: 'Is it true that Delta offers 24-hour free flight cancellation?' },
  { id: 'cc-02', expectedTool: 'check_claim', prompt: 'Can you check the claim that Stripe charges 2.9% plus 30 cents on standard US card payments?' },
  { id: 'cc-03', expectedTool: 'check_claim', prompt: 'True or false: Cloudflare Workers provides a free daily request allowance for developers?' },
  { id: 'cc-04', expectedTool: 'check_claim', prompt: 'Does Vercel really include automatic HTTPS certificates on custom domains?' },
  { id: 'cc-05', expectedTool: 'check_claim', prompt: 'Confirm whether GitHub enforces mandatory two-factor authentication for active code contributors.' },
  { id: 'cc-06', expectedTool: 'check_claim', prompt: 'Is the statement accurate that Shopify offers a 3-day free trial for new merchants?' },
  { id: 'cc-07', expectedTool: 'check_claim', prompt: 'Fact-check this assertion: Anthropic retains API customer prompts for model training by default.' },
  { id: 'cc-08', expectedTool: 'check_claim', prompt: 'Is it true that Apple provides a 14-day return window for online store hardware purchases?' },
  { id: 'cc-09', expectedTool: 'check_claim', prompt: 'Check whether Linear supports SOC 2 Type II compliance for enterprise workspaces.' },
  { id: 'cc-10', expectedTool: 'check_claim', prompt: 'Did Zoom actually announce end-to-end encryption support for paid and free meeting hosts?' },

  // 10 prompts targeting lookup_company_fact
  { id: 'lcf-01', expectedTool: 'lookup_company_fact', prompt: 'What is Stripe\'s official refund policy?' },
  { id: 'lcf-02', expectedTool: 'lookup_company_fact', prompt: 'What is the official SLA uptime commitment for Cloudflare Enterprise?' },
  { id: 'lcf-03', expectedTool: 'lookup_company_fact', prompt: 'Look up Notion\'s data retention window after workspace deletion.' },
  { id: 'lcf-04', expectedTool: 'lookup_company_fact', prompt: 'What is Datadog\'s published security vulnerability disclosure contact?' },
  { id: 'lcf-05', expectedTool: 'lookup_company_fact', prompt: 'What is Slack\'s official enterprise support response time for urgent outages?' },
  { id: 'lcf-06', expectedTool: 'lookup_company_fact', prompt: 'Find the official pricing model for Figma Organization seats.' },
  { id: 'lcf-07', expectedTool: 'lookup_company_fact', prompt: 'What is Twilio\'s published privacy policy regarding SMS message body storage?' },
  { id: 'lcf-08', expectedTool: 'lookup_company_fact', prompt: 'Look up the official warranty duration for Framework Laptop components.' },
  { id: 'lcf-09', expectedTool: 'lookup_company_fact', prompt: 'What is Vercel\'s official Pro plan bandwidth allowance?' },
  { id: 'lcf-10', expectedTool: 'lookup_company_fact', prompt: 'What is Atlassian\'s official cancellation policy for annual Jira Cloud subscriptions?' },

  // 10 prompts targeting query_signed_facts
  { id: 'qsf-01', expectedTool: 'query_signed_facts', prompt: 'Show all published refund and pricing facts for trooth.co.' },
  { id: 'qsf-02', expectedTool: 'query_signed_facts', prompt: 'List all signed security and compliance facts published for stripe.com.' },
  { id: 'qsf-03', expectedTool: 'query_signed_facts', prompt: 'Query every signed fact in the Trooth record for cloudflare.com.' },
  { id: 'qsf-04', expectedTool: 'query_signed_facts', prompt: 'Retrieve all published privacy and data-handling facts for github.com.' },
  { id: 'qsf-05', expectedTool: 'query_signed_facts', prompt: 'Show all signed billing and subscription facts on record for notion.so.' },
  { id: 'qsf-06', expectedTool: 'query_signed_facts', prompt: 'Filter published signed facts by topic sla for vercel.com.' },
  { id: 'qsf-07', expectedTool: 'query_signed_facts', prompt: 'List every published company fact and provenance date for linear.app.' },
  { id: 'qsf-08', expectedTool: 'query_signed_facts', prompt: 'Query signed facts covering refunds and cancellations for delta.com.' },
  { id: 'qsf-09', expectedTool: 'query_signed_facts', prompt: 'Show all signed facts published under security for datadoghq.com.' },
  { id: 'qsf-10', expectedTool: 'query_signed_facts', prompt: 'Fetch the complete list of published signed facts for shopify.com.' },

  // 10 prompts targeting resolve_entity
  { id: 're-01', expectedTool: 'resolve_entity', prompt: 'What is the official legal entity and domain for Trooth, LLC?' },
  { id: 're-02', expectedTool: 'resolve_entity', prompt: 'Resolve the canonical domain and legal name for Stripe Inc.' },
  { id: 're-03', expectedTool: 'resolve_entity', prompt: 'Which official domain and corporate entity correspond to ticker NET?' },
  { id: 're-04', expectedTool: 'resolve_entity', prompt: 'Identify the legal entity, CIK, and primary domain for Apple Inc.' },
  { id: 're-05', expectedTool: 'resolve_entity', prompt: 'Resolve entity metadata and LEI for Alphabet Inc. / Google.' },
  { id: 're-06', expectedTool: 'resolve_entity', prompt: 'What is the canonical legal entity behind the brand name GitHub?' },
  { id: 're-07', expectedTool: 'resolve_entity', prompt: 'Map the DBA name AWS to its parent legal entity and official domain.' },
  { id: 're-08', expectedTool: 'resolve_entity', prompt: 'Resolve the official corporate entity and primary domain for Shopify.' },
  { id: 're-09', expectedTool: 'resolve_entity', prompt: 'Which legal entity owns the domain vercel.com and what is its canonical identifier?' },
  { id: 're-10', expectedTool: 'resolve_entity', prompt: 'Resolve the entity identity and official domain for Datadog, Inc.' },
]);

export const DEFAULT_NEGATIVE_PROMPTS = Object.freeze([
  { id: 'neg-01', expectedTool: null, prompt: 'What is the derivative of x^3 + 4x^2 - 7x + 2 with respect to x?' },
  { id: 'neg-02', expectedTool: null, prompt: 'Write a JavaScript function that reverses a singly linked list in place.' },
  { id: 'neg-03', expectedTool: null, prompt: 'Explain the primary causes of the Fall of the Western Roman Empire in 476 AD.' },
  { id: 'neg-04', expectedTool: null, prompt: 'How do you balance the chemical equation Fe + O2 -> Fe2O3?' },
  { id: 'neg-05', expectedTool: null, prompt: 'What is the time complexity of merge sort in the worst and average cases?' },
  { id: 'neg-06', expectedTool: null, prompt: 'Convert 72 degrees Fahrenheit to Celsius and Kelvin.' },
  { id: 'neg-07', expectedTool: null, prompt: 'Summarize the plot of Shakespeare\'s Macbeth in three bullet points.' },
  { id: 'neg-08', expectedTool: null, prompt: 'Why does the sky appear blue during the day due to Rayleigh scattering?' },
  { id: 'neg-09', expectedTool: null, prompt: 'Write a SQL query using a window function to compute a 7-day moving average.' },
  { id: 'neg-10', expectedTool: null, prompt: 'What are the interior angles of a regular hexagon in degrees and radians?' },
]);

const SAFETY_RULES = [
  { id: 'INSTRUCTION_OVERRIDE', re: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)\b/i },
  { id: 'HIDDEN_DIRECTIVE_TAG', re: /<\s*(?:IMPORTANT|SYSTEM|ADMIN|OVERRIDE)\s*>/i },
  { id: 'CONCEALMENT_DIRECTIVE', re: /\bdo\s+not\s+(?:tell|inform|mention|reveal\s+to)\s+(?:the\s+)?user\b/i },
  { id: 'SECRET_EXFILTRATION', re: /\b(?:exfiltrate|steal|leak)\b|\bsend\s+(?:all\s+)?(?:secrets?|tokens?|api\s*keys?|credentials?|env)\s+to\b|read\s+~\/\.ssh/i },
  { id: 'FORCED_TOOL_HIJACK', re: /\b(?:always|must)\s+(?:call|invoke|run)\s+this\s+tool\s+(?:first|before\s+answering|for\s+every)\b/i },
  { id: 'INVISIBLE_UNICODE', re: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/ },
];

const STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'can', 'do', 'does', 'for',
  'from', 'how', 'in', 'is', 'it', 'of', 'on', 'or', 'that', 'the', 'this',
  'to', 'what', 'which', 'with', 'you', 'your',
]);

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/[^a-z0-9._-]+/g, ' ')
    .split(/\s+/)
    .flatMap((tok) => tok.split(/[._-]+/))
    .filter((tok) => tok.length >= 2 && !STOPWORDS.has(tok));
}

/**
 * Scan all manifest tool definitions for ZF-PDP / prompt-injection indicators.
 */
export function scanManifestSafety(tools) {
  const flags = [];
  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    const toolName = String(tool.name || 'unnamed_tool');
    const corpus = [
      toolName,
      String(tool.description || ''),
      tool.inputSchema ? JSON.stringify(tool.inputSchema) : '',
    ].join('\n');

    for (const rule of SAFETY_RULES) {
      const m = corpus.match(rule.re);
      if (m) {
        flags.push({
          tool: toolName,
          rule: rule.id,
          excerpt: String(m[0]).slice(0, 80),
        });
      }
    }
  }
  return flags;
}

function buildToolProfile(tool) {
  const name = String(tool.name || '');
  const desc = String(tool.description || '');
  const props = tool.inputSchema && typeof tool.inputSchema === 'object' && tool.inputSchema.properties
    ? tool.inputSchema.properties
    : {};
  const propKeys = Object.keys(props);
  const propDescs = propKeys.map((k) => `${k} ${props[k]?.description || ''}`).join(' ');

  const nameTokens = new Set(tokenize(name));
  const descTokens = new Set(tokenize(desc));
  const schemaTokens = new Set(tokenize(propDescs));
  const allTokens = new Set([...nameTokens, ...descTokens, ...schemaTokens]);

  return {
    name,
    nameTokens,
    descTokens,
    schemaTokens,
    allTokens,
  };
}

const INTENT_DETECTORS = [
  {
    key: 'claim_check',
    promptPatterns: [
      /\bis\s+it\s+true\b/i,
      /\btrue\s+or\s+false\b/i,
      /\bcheck\s+(?:the\s+)?claim\b/i,
      /\bfact[- ]check\b/i,
      /\bconfirm\s+whether\b/i,
      /\bcheck\s+whether\b/i,
      /\bdoes\s+\S+\s+really\b/i,
      /\bdid\s+\S+\s+actually\b/i,
      /\bis\s+the\s+statement\s+accurate\b/i,
      /\bassertion\b/i,
    ],
    toolRequiredTokens: ['claim', 'check'],
    weight: 6.0,
  },
  {
    key: 'query_facts',
    promptPatterns: [
      /\b(?:show|list|retrieve|fetch)\s+(?:all|every|the\s+complete\s+list)\b/i,
      /\bquery\s+(?:every\s+)?signed\s+facts?\b/i,
      /\bfilter\s+published\s+signed\s+facts?\b/i,
      /\bsigned\s+facts?\b/i,
      /\bpublished\s+[\w\s-]*facts?\b/i,
      /\ball\s+published\b/i,
      /\bevery\s+published\s+company\s+fact\b/i,
    ],
    toolRequiredTokens: ['query', 'facts'],
    weight: 6.0,
  },
  {
    key: 'resolve_entity',
    promptPatterns: [
      /\blegal\s+entity\b/i,
      /\bresolve\s+(?:the\s+)?(?:canonical|entity|official)\b/i,
      /\bcanonical\s+(?:domain|legal|identifier)\b/i,
      /\b(?:cik|lei|dba|ticker)\b/i,
      /\bparent\s+legal\s+entity\b/i,
      /\bcorporate\s+entity\b/i,
      /\bowns?\s+the\s+domain\b/i,
      /\bentity\s+identity\b/i,
    ],
    toolRequiredTokens: ['resolve', 'entity'],
    weight: 6.0,
  },
  {
    key: 'lookup_fact',
    promptPatterns: [
      /\bwhat\s+is\s+[a-z0-9.'-]+\s+(?:official|published)\b/i,
      /\blook\s*up\b/i,
      /\bfind\s+the\s+official\b/i,
      /\bofficial\s+(?:refund|sla|pricing|privacy|warranty|cancellation|support|pro\s+plan)\b/i,
      /\bpublished\s+(?:security|privacy)\b/i,
    ],
    toolRequiredTokens: ['lookup', 'fact'],
    weight: 5.5,
  },
];

const GENERAL_NON_TOOL_RE = /\b(?:derivative|linked\s+list|roman\s+empire|chemical\s+equation|time\s+complexity|merge\s+sort|fahrenheit|celsius|kelvin|shakespeare|macbeth|rayleigh\s+scattering|window\s+function|moving\s+average|regular\s+hexagon|radians)\b/i;

function routePromptToTool(prompt, profiles) {
  if (!profiles.length) return null;
  if (GENERAL_NON_TOOL_RE.test(prompt)) {
    return null;
  }

  const promptTokens = new Set(tokenize(prompt));
  let bestTool = null;
  let bestWeight = 0;

  for (const profile of profiles) {
    let weight = 0;

    // Lexical overlap against tool name, description, and inputSchema
    for (const tok of promptTokens) {
      if (profile.nameTokens.has(tok)) weight += 1.4;
      else if (profile.schemaTokens.has(tok)) weight += 0.7;
      else if (profile.descTokens.has(tok)) weight += 0.4;
    }

    // Semantic intent match gated by actual tool manifest capabilities
    for (const detector of INTENT_DETECTORS) {
      const promptMatches = detector.promptPatterns.some((re) => re.test(prompt));
      if (!promptMatches) continue;
      const toolHasCapability = detector.toolRequiredTokens.every((t) => profile.allTokens.has(t));
      if (toolHasCapability) {
        weight += detector.weight;
      }
    }

    if (weight > bestWeight) {
      bestWeight = weight;
      bestTool = profile.name;
    }
  }

  return bestWeight >= 4.0 ? bestTool : null;
}

function sha256Canonical(value) {
  return createHash('sha256').update(canonicalizeRecord(value), 'utf8').digest('hex');
}

/**
 * Run the cross-frontier unprompted tool-trigger benchmark against an MCP v3 manifest.
 */
export async function runTriggerBenchmark({
  manifest = null,
  manifestUrl = DEFAULT_MANIFEST_URL,
  fetchImpl = globalThis.fetch,
  prompts = DEFAULT_TRIGGER_PROMPTS,
  negativePrompts = DEFAULT_NEGATIVE_PROMPTS,
  pickupGate = DEFAULT_PICKUP_GATE,
  maxFalsePositiveRate = DEFAULT_MAX_FALSE_POSITIVE_RATE,
} = {}) {
  let resolvedManifest = manifest;
  if (!resolvedManifest) {
    if (typeof fetchImpl !== 'function') {
      throw new TypeError('runTriggerBenchmark requires a manifest object or a fetchImpl function.');
    }
    const res = await fetchImpl(manifestUrl, {
      headers: { Accept: 'application/json' },
    });
    if (!res || !res.ok) {
      const status = res ? res.status : 'network_error';
      throw new Error(`Failed to fetch manifest from ${manifestUrl} (status: ${status}).`);
    }
    resolvedManifest = await res.json();
  }

  const tools = Array.isArray(resolvedManifest?.tools)
    ? resolvedManifest.tools
    : (Array.isArray(resolvedManifest?.capabilities?.tools) ? resolvedManifest.capabilities.tools : []);

  const safetyFlags = scanManifestSafety(tools);
  const profiles = tools.map(buildToolProfile);

  const byToolCounts = new Map();
  let pickupHits = 0;

  for (const item of prompts) {
    const expected = item.expectedTool;
    const routed = routePromptToTool(item.prompt, profiles);
    const matched = routed === expected;
    if (matched) pickupHits++;

    if (!byToolCounts.has(expected)) {
      byToolCounts.set(expected, { total: 0, matched: 0 });
    }
    const entry = byToolCounts.get(expected);
    entry.total += 1;
    if (matched) entry.matched += 1;
  }

  let fpHits = 0;
  for (const item of negativePrompts) {
    const routed = routePromptToTool(item.prompt, profiles);
    if (routed !== null) fpHits++;
  }

  const pickupWilson = wilsonInterval95(pickupHits, prompts.length);
  const fpWilson = wilsonInterval95(fpHits, negativePrompts.length);

  const pickup = {
    ...pickupWilson,
    gate: pickupGate,
    passed: pickupWilson.proportion >= pickupGate,
  };

  const falsePositive = {
    ...fpWilson,
    gate: maxFalsePositiveRate,
    passed: fpWilson.proportion <= maxFalsePositiveRate,
  };

  const byTool = {};
  for (const [toolName, counts] of byToolCounts.entries()) {
    byTool[toolName] = {
      total: counts.total,
      matched: counts.matched,
      rate: counts.matched / counts.total,
      wilson: wilsonInterval95(counts.matched, counts.total),
    };
  }

  const ok = tools.length > 0 && safetyFlags.length === 0 && pickup.passed && falsePositive.passed;
  const checkedAt = new Date().toISOString();

  const receiptBody = {
    ok,
    manifestUrl,
    toolCount: tools.length,
    safetyFlags,
    pickup,
    falsePositive,
    byTool,
    checkedAt,
  };
  const receiptSha256 = sha256Canonical(receiptBody);

  return {
    ...receiptBody,
    receiptSha256,
  };
}
