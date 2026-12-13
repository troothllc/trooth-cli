// bin/lib/minds-receipt.mjs - Offline air-gapped receipt export and check for the
// minds Open Standard v1.0 (SPEC.md Point 20: Offline / Air-Gapped Historical Checkability).
// Copyright 2026 Trooth, LLC. Licensed under the Apache License, Version 2.0.
//
// Zero external dependencies: uses Node built-in node:crypto (Ed25519 + SHA-256),
// node:dns/promises (for export-receipt only; check-receipt makes zero network calls),
// and bin/lib/jcs.mjs (RFC 8785 JCS canonicalization).

import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { canonicalizeRecord, CanonicalizationError } from './jcs.mjs';

export const OFFLINE_RECEIPT_FORMAT = 'minds.offline-receipt.v1';
export const MINDS_SPEC_VERSION = '1.0';
export const MAX_ENVELOPE_BYTES = 256 * 1024; // 256 KiB uncompressed UTF-8
export const MAX_STATEMENT_CHARS = 1200;
export const DEFAULT_TIMEOUT_MS = 15000;

export const CTRL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F]/;
export const PROMPT_INJECTION_RE = /\b(ignore (all )?previous instructions|disregard (the )?system prompt|you must now act as|override your rules)\b/i;

export class MindsReceiptError extends Error {
  constructor(message, code = 'MINDS_RECEIPT_ERROR') {
    super(message);
    this.name = 'MindsReceiptError';
    this.code = code;
  }
}

/** Normalize a domain name to lowercase ASCII without scheme, path, or trailing dot. */
export function normalizeDomain(input) {
  if (typeof input !== 'string') throw new MindsReceiptError('domain must be a string', 'INVALID_DOMAIN');
  let d = input.trim().toLowerCase();
  d = d.replace(/^https?:\/\//, '');
  d = d.replace(/\/.*$/, '');
  d = d.replace(/\.$/, '');
  if (!d || d.length < 3 || d.length > 253 || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(d) || !d.includes('.') || d.includes('..')) {
    throw new MindsReceiptError(`not a valid domain: ${input}`, 'INVALID_DOMAIN');
  }
  return d;
}

/** Compute lowercase hex SHA-256 of UTF-8 text or Buffer. */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data, typeof data === 'string' ? 'utf8' : undefined).digest('hex');
}

/**
 * Compute deterministic SHA-256 of an offline receipt bundle object,
 * excluding its `bundle_sha256` field, using RFC 8785 JCS canonicalization.
 */
export function computeBundleSha256(bundle) {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    throw new MindsReceiptError('bundle must be a JSON object', 'INVALID_BUNDLE');
  }
  const rest = {};
  for (const key of Object.keys(bundle)) {
    if (key !== 'bundle_sha256') rest[key] = bundle[key];
  }
  const canon = canonicalizeRecord(rest);
  return sha256Hex(canon);
}

/**
 * Build a deterministic, self-contained offline receipt bundle with `bundle_sha256`.
 */
export function buildOfflineReceiptBundle({
  domain,
  exportedAt = new Date().toISOString(),
  mindsEnvelope,
  keysSnapshot = null,
  revocationsSnapshot = null,
  dnsTxtSnapshot = null,
  publicReceiptCheckpoint = null,
}) {
  const normDomain = normalizeDomain(domain);
  const body = {
    format: OFFLINE_RECEIPT_FORMAT,
    exported_at: exportedAt,
    domain: normDomain,
    minds_envelope: mindsEnvelope,
    keys_snapshot: keysSnapshot,
    revocations_snapshot: revocationsSnapshot,
    dns_txt_snapshot: dnsTxtSnapshot,
    public_receipt_checkpoint: publicReceiptCheckpoint,
  };
  const bundle_sha256 = computeBundleSha256(body);
  return { ...body, bundle_sha256 };
}

/** Parse a `_minds.<domain>` TXT record (`v=minds1; k=ed25519; p=...; kid=...; rev=...`). */
export function parseMindsTxtRecord(record) {
  if (typeof record !== 'string') return null;
  const parts = record.split(';').map((s) => s.trim()).filter(Boolean);
  const fields = {};
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    if (k && v) fields[k] = v;
  }
  if (fields.v !== 'minds1') return null;
  return fields;
}

/** Create a Node KeyObject from an Ed25519 JWK or base64url raw 32-byte public key. */
function ed25519KeyFromJwk(jwk) {
  if (!jwk || typeof jwk !== 'object') return null;
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || !jwk.x) return null;
  try {
    return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
  } catch {
    return null;
  }
}

function ed25519KeyFromBase64Url(x) {
  if (typeof x !== 'string' || !x) return null;
  const raw = Buffer.from(x, 'base64url');
  if (raw.length !== 32) return null;
  return ed25519KeyFromJwk({ kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') });
}

/** Extract normalized public key raw bytes (base64url) from a KeyObject for equality comparison. */
function rawEd25519X(keyObject) {
  const jwk = keyObject.export({ format: 'jwk' });
  return jwk.x;
}

/** Find matching Ed25519 key in `keys_snapshot` for `kid`. */
function findKeyInSnapshot(keysSnapshot, kid) {
  if (!keysSnapshot || typeof keysSnapshot !== 'object') return null;
  let list = [];
  if (Array.isArray(keysSnapshot)) {
    list = keysSnapshot;
  } else if (Array.isArray(keysSnapshot.keys)) {
    list = keysSnapshot.keys;
  } else if (keysSnapshot.kty === 'OKP' && keysSnapshot.crv === 'Ed25519') {
    list = [keysSnapshot];
  } else if (keysSnapshot.public_key_jwk && typeof keysSnapshot.public_key_jwk === 'object') {
    list = [keysSnapshot.public_key_jwk];
  }
  for (const entry of list) {
    if (!entry || typeof entry !== 'object') continue;
    const jwk = entry.jwk && typeof entry.jwk === 'object' ? { ...entry.jwk, kid: entry.kid ?? entry.jwk.kid } : entry;
    if (jwk.kid && kid && jwk.kid !== kid) continue;
    const keyObj = ed25519KeyFromJwk(jwk);
    if (keyObj) {
      const revoked = entry.status === 'revoked' || entry.revoked === true || Boolean(entry.revoked_at);
      return { keyObj, x: rawEd25519X(keyObj), kid: jwk.kid || kid || null, revoked };
    }
  }
  return null;
}

/** Find matching Ed25519 key in `dns_txt_snapshot` for `kid`. */
function findKeyInDnsSnapshot(dnsTxtSnapshot, kid) {
  if (!dnsTxtSnapshot || typeof dnsTxtSnapshot !== 'object') return null;
  const records = Array.isArray(dnsTxtSnapshot.records)
    ? dnsTxtSnapshot.records
    : Array.isArray(dnsTxtSnapshot)
      ? dnsTxtSnapshot
      : [];
  for (const rec of records) {
    const line = Array.isArray(rec) ? rec.join('') : rec;
    const parsed = parseMindsTxtRecord(line);
    if (!parsed) continue;
    if ((parsed.k || '').toLowerCase() !== 'ed25519' || !parsed.p) continue;
    if (parsed.kid && kid && parsed.kid !== kid) continue;
    const keyObj = ed25519KeyFromBase64Url(parsed.p);
    if (keyObj) {
      return { keyObj, x: rawEd25519X(keyObj), kid: parsed.kid || kid || null, record: parsed };
    }
  }
  return null;
}

/**
 * Extract set of revoked key IDs from `revocations_snapshot`.
 * Supports neutral `minds` `revoked_kids` as well as legacy shapes (`revoked_keys`,
 * `revocations`, `keys` with status === 'revoked').
 */
export function extractRevokedKids(revocationsSnapshot) {
  const revoked = new Set();
  if (!revocationsSnapshot || typeof revocationsSnapshot !== 'object') return revoked;

  const addFromList = (list) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (typeof item === 'string' && item.trim()) {
        revoked.add(item.trim());
      } else if (item && typeof item === 'object') {
        const id = item.kid || item.key_id || item.id;
        if (typeof id === 'string' && id.trim()) revoked.add(id.trim());
      }
    }
  };

  // Neutral minds standard field
  addFromList(revocationsSnapshot.revoked_kids);
  // Legacy revocation list shapes
  addFromList(revocationsSnapshot.revoked_keys);
  addFromList(revocationsSnapshot.revocations);
  if (Array.isArray(revocationsSnapshot.keys)) {
    for (const k of revocationsSnapshot.keys) {
      if (k && typeof k === 'object' && (k.status === 'revoked' || k.revoked === true || Boolean(k.revoked_at))) {
        const id = k.kid || k.key_id || k.id;
        if (typeof id === 'string' && id.trim()) revoked.add(id.trim());
      }
    }
  }
  return revoked;
}

/**
 * Check declarative-only safety, prompt-injection grammar, control characters,
 * statement length (<= 1,200 chars), and envelope size (<= 256 KiB).
 */
export function checkDeclarativeSafety(envelope) {
  const issues = [];
  let envelopeBytes = 0;
  try {
    envelopeBytes = Buffer.byteLength(JSON.stringify(envelope), 'utf8');
  } catch {
    issues.push({ code: 'envelope_not_serializable', detail: 'minds_envelope is not valid JSON' });
    return { ok: false, bytes: 0, issues };
  }

  if (envelopeBytes > MAX_ENVELOPE_BYTES) {
    issues.push({
      code: 'envelope_exceeds_256_kib',
      detail: `minds_envelope size ${envelopeBytes} bytes exceeds ${MAX_ENVELOPE_BYTES} bytes`,
    });
  }

  const statements = Array.isArray(envelope?.payload?.statements) ? envelope.payload.statements : [];
  for (let i = 0; i < statements.length; i++) {
    const s = statements[i];
    const sid = s && typeof s.id === 'string' ? s.id : `index:${i}`;
    if (s && typeof s.text === 'string') {
      if (s.text.length > MAX_STATEMENT_CHARS) {
        issues.push({
          code: 'statement_exceeds_1200_chars',
          statement_id: sid,
          detail: `statement ${sid} length ${s.text.length} exceeds ${MAX_STATEMENT_CHARS} characters`,
        });
      }
      if (CTRL_CHAR_RE.test(s.text)) {
        issues.push({
          code: 'control_char_forbidden',
          statement_id: sid,
          detail: `statement ${sid} contains a forbidden ASCII control character`,
        });
      }
      if (PROMPT_INJECTION_RE.test(s.text)) {
        issues.push({
          code: 'imperative_prompt_injection_forbidden',
          statement_id: sid,
          detail: `statement ${sid} contains an imperative prompt-injection directive`,
        });
      }
    }
    for (const field of ['supersedes', 'regulatory_disclaimer']) {
      if (s && typeof s[field] === 'string') {
        if (CTRL_CHAR_RE.test(s[field])) {
          issues.push({
            code: 'control_char_forbidden',
            statement_id: sid,
            detail: `statement ${sid}.${field} contains a forbidden ASCII control character`,
          });
        }
        if (PROMPT_INJECTION_RE.test(s[field])) {
          issues.push({
            code: 'imperative_prompt_injection_forbidden',
            statement_id: sid,
            detail: `statement ${sid}.${field} contains an imperative prompt-injection directive`,
          });
        }
      }
    }
  }

  return { ok: issues.length === 0, bytes: envelopeBytes, issues };
}

/**
 * Check an offline minds receipt bundle 100% offline (zero network or DNS calls).
 *
 * Checks:
 *  1. `bundle_sha256` integrity & format
 *  2. RFC 8785 JCS canonicalization & `payload_sha256` match
 *  3. Ed25519 signature over raw JCS bytes via `keys_snapshot` and/or `dns_txt_snapshot`
 *  4. Key revocation check against `revocations_snapshot` (neutral + legacy)
 *  5. Declarative-only prompt-injection, control-char, statement length & 256 KiB size checks
 *  6. Public receipt checkpoint presence & hash-only commitment check
 */
export function checkMindsReceipt(bundle) {
  const errors = [];
  const checks = {
    bundle_integrity: { ok: false },
    payload_canonical_hash: { ok: false },
    ed25519_signature: { ok: false },
    key_revocation: { ok: false },
    declarative_safety: { ok: false },
    public_receipt_checkpoint: { ok: false },
  };

  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    errors.push({ code: 'invalid_bundle', detail: 'bundle must be a JSON object' });
    return { ok: false, format: null, domain: null, exported_at: null, bundle_sha256: null, payload_sha256: null, kid: null, key_source: null, checks, errors };
  }

  const format = typeof bundle.format === 'string' ? bundle.format : null;
  const domain = typeof bundle.domain === 'string' ? bundle.domain : null;
  const exportedAt = typeof bundle.exported_at === 'string' ? bundle.exported_at : null;

  // 1. bundle_sha256 integrity
  if (format !== OFFLINE_RECEIPT_FORMAT) {
    const detail = `unsupported bundle format: ${format ?? 'missing'} (expected ${OFFLINE_RECEIPT_FORMAT})`;
    checks.bundle_integrity = { ok: false, reason: 'unsupported_format', detail };
    errors.push({ code: 'unsupported_format', detail });
  } else if (typeof bundle.bundle_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(bundle.bundle_sha256)) {
    const detail = 'bundle_sha256 is missing or not a 64-character lowercase hex digest';
    checks.bundle_integrity = { ok: false, reason: 'missing_bundle_sha256', detail };
    errors.push({ code: 'missing_bundle_sha256', detail });
  } else {
    try {
      const expected = computeBundleSha256(bundle);
      if (expected === bundle.bundle_sha256) {
        checks.bundle_integrity = { ok: true, bundle_sha256: expected };
      } else {
        const detail = `bundle_sha256 mismatch: expected ${expected}, got ${bundle.bundle_sha256}`;
        checks.bundle_integrity = { ok: false, reason: 'bundle_sha256_mismatch', expected, actual: bundle.bundle_sha256, detail };
        errors.push({ code: 'bundle_sha256_mismatch', detail });
      }
    } catch (e) {
      const detail = `bundle canonicalization failed: ${e instanceof Error ? e.message : String(e)}`;
      checks.bundle_integrity = { ok: false, reason: 'bundle_canonicalization_error', detail };
      errors.push({ code: 'bundle_canonicalization_error', detail });
    }
  }

  const envelope = bundle.minds_envelope;
  const sig = envelope?.signature;
  const payload = envelope?.payload;
  const kid = typeof sig?.kid === 'string' ? sig.kid : null;

  // 2. RFC 8785 JCS canonicalization & payload_sha256 match
  let canonicalPayload = null;
  let computedPayloadSha = null;
  if (!envelope || typeof envelope !== 'object') {
    const detail = 'minds_envelope is missing';
    checks.payload_canonical_hash = { ok: false, reason: 'missing_envelope', detail };
    errors.push({ code: 'missing_envelope', detail });
  } else if (envelope.spec_version !== MINDS_SPEC_VERSION) {
    const detail = `unsupported spec_version: ${envelope.spec_version ?? 'missing'} (expected ${MINDS_SPEC_VERSION})`;
    checks.payload_canonical_hash = { ok: false, reason: 'unsupported_spec_version', detail };
    errors.push({ code: 'unsupported_spec_version', detail });
  } else if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    const detail = 'minds_envelope.payload is missing or not an object';
    checks.payload_canonical_hash = { ok: false, reason: 'missing_payload', detail };
    errors.push({ code: 'missing_payload', detail });
  } else if (payload.authority !== 'self_declared_by_domain_owner') {
    const detail = 'payload.authority must be self_declared_by_domain_owner';
    checks.payload_canonical_hash = { ok: false, reason: 'missing_self_declared_authority', detail };
    errors.push({ code: 'missing_self_declared_authority', detail });
  } else if (domain && typeof payload.domain === 'string' && payload.domain.toLowerCase() !== domain.toLowerCase()) {
    const detail = `domain mismatch: bundle is for ${domain}, envelope payload is for ${payload.domain}`;
    checks.payload_canonical_hash = { ok: false, reason: 'domain_mismatch', detail };
    errors.push({ code: 'domain_mismatch', detail });
  } else {
    const canonicalization = envelope?.digest?.canonicalization ?? sig?.canonicalization ?? null;
    const claimedPayloadSha = envelope?.digest?.payload_sha256 ?? sig?.payload_sha256 ?? null;

    if (!sig || typeof sig !== 'object') {
      const detail = 'minds_envelope.signature is missing';
      checks.payload_canonical_hash = { ok: false, reason: 'missing_signature', detail };
      errors.push({ code: 'missing_signature', detail });
    } else if (canonicalization !== 'RFC8785-JCS') {
      const detail = `unsupported canonicalization: ${canonicalization ?? 'missing'} (expected RFC8785-JCS)`;
      checks.payload_canonical_hash = { ok: false, reason: 'unsupported_canonicalization', detail };
      errors.push({ code: 'unsupported_canonicalization', detail });
    } else {
      try {
        canonicalPayload = canonicalizeRecord(payload);
        computedPayloadSha = sha256Hex(canonicalPayload);
        if (computedPayloadSha === claimedPayloadSha) {
          checks.payload_canonical_hash = { ok: true, payload_sha256: computedPayloadSha };
        } else {
          const detail = `payload_sha256 mismatch: computed ${computedPayloadSha}, envelope claims ${claimedPayloadSha}`;
          checks.payload_canonical_hash = { ok: false, reason: 'payload_digest_mismatch', expected: computedPayloadSha, actual: claimedPayloadSha, detail };
          errors.push({ code: 'payload_digest_mismatch', detail });
        }
      } catch (e) {
        const detail = e instanceof CanonicalizationError ? `JCS canonicalization failed: ${e.message}` : `JCS canonicalization failed: ${String(e)}`;
        checks.payload_canonical_hash = { ok: false, reason: 'canonicalization_error', detail };
        errors.push({ code: 'canonicalization_error', detail });
      }
    }
  }

  // 3. Ed25519 signature over raw JCS bytes using keys_snapshot and/or dns_txt_snapshot
  const sigValue = (typeof sig?.sig === 'string' && sig.sig) ? sig.sig : (typeof sig?.value === 'string' && sig.value ? sig.value : null);
  const jwkMatch = findKeyInSnapshot(bundle.keys_snapshot, kid);
  const dnsMatch = findKeyInDnsSnapshot(bundle.dns_txt_snapshot, kid);
  let keySource = null;

  if (!sig || sig.alg !== 'Ed25519' || !sigValue) {
    const detail = 'signature must declare alg Ed25519 with a non-empty sig or value';
    checks.ed25519_signature = { ok: false, reason: 'invalid_signature_header', detail };
    errors.push({ code: 'invalid_signature_header', detail });
  } else if (!canonicalPayload) {
    const detail = 'cannot check Ed25519 signature without canonicalized payload';
    checks.ed25519_signature = { ok: false, reason: 'missing_canonical_payload', detail };
    errors.push({ code: 'missing_canonical_payload', detail });
  } else if (!jwkMatch && !dnsMatch) {
    const detail = `no matching Ed25519 public key found in keys_snapshot or dns_txt_snapshot for kid ${kid ?? '(none)'}`;
    checks.ed25519_signature = { ok: false, reason: 'public_key_not_found', detail };
    errors.push({ code: 'public_key_not_found', detail });
  } else if (jwkMatch && dnsMatch && jwkMatch.x !== dnsMatch.x) {
    const detail = `public key mismatch between keys_snapshot and dns_txt_snapshot for kid ${kid ?? '(none)'}`;
    checks.ed25519_signature = { ok: false, reason: 'dns_key_mismatch', detail };
    errors.push({ code: 'dns_key_mismatch', detail });
  } else {
    const activeKey = jwkMatch ? jwkMatch.keyObj : dnsMatch.keyObj;
    keySource = jwkMatch && dnsMatch ? 'keys_snapshot+dns_txt_snapshot' : jwkMatch ? 'keys_snapshot' : 'dns_txt_snapshot';
    let sigOk = false;
    try {
      const sigBytes = Buffer.from(sigValue, 'base64url');
      sigOk = sigBytes.length === 64 && crypto.verify(null, Buffer.from(canonicalPayload, 'utf8'), activeKey, sigBytes);
    } catch {
      sigOk = false;
    }
    if (sigOk) {
      checks.ed25519_signature = { ok: true, alg: 'Ed25519', kid, key_source: keySource };
    } else {
      const detail = `Ed25519 signature failed for kid ${kid ?? '(none)'}`;
      checks.ed25519_signature = { ok: false, reason: 'invalid_signature', kid, key_source: keySource, detail };
      errors.push({ code: 'invalid_signature', detail });
    }
  }

  // 4. Key revocation check against revocations_snapshot (neutral minds + legacy)
  const revokedKids = extractRevokedKids(bundle.revocations_snapshot);
  const isRevokedByList = Boolean(kid && revokedKids.has(kid));
  const isRevokedByKeySnapshot = Boolean(jwkMatch && jwkMatch.revoked);
  if (isRevokedByList || isRevokedByKeySnapshot) {
    const detail = `signing key ${kid} is revoked`;
    checks.key_revocation = { ok: false, reason: 'key_revoked', kid, detail };
    errors.push({ code: 'key_revoked', detail });
  } else {
    checks.key_revocation = {
      ok: true,
      kid,
      revoked_count: revokedKids.size,
      snapshot_present: Boolean(bundle.revocations_snapshot && typeof bundle.revocations_snapshot === 'object'),
    };
  }

  // 5. Declarative-only prompt-injection & size checks
  if (envelope && typeof envelope === 'object') {
    const safety = checkDeclarativeSafety(envelope);
    if (safety.ok) {
      checks.declarative_safety = { ok: true, bytes: safety.bytes, max_bytes: MAX_ENVELOPE_BYTES };
    } else {
      checks.declarative_safety = { ok: false, bytes: safety.bytes, max_bytes: MAX_ENVELOPE_BYTES, issues: safety.issues };
      for (const issue of safety.issues) errors.push({ code: issue.code, detail: issue.detail });
    }
  } else {
    const detail = 'cannot run declarative safety check without minds_envelope';
    checks.declarative_safety = { ok: false, reason: 'missing_envelope', detail };
    errors.push({ code: 'missing_envelope', detail });
  }

  // 6. Public receipt checkpoint presence & hash-only commitment check
  const receipt = envelope?.public_receipt;
  const checkpoint = bundle.public_receipt_checkpoint;
  if (!receipt || typeof receipt !== 'object') {
    const detail = 'minds_envelope.public_receipt is missing';
    checks.public_receipt_checkpoint = { ok: false, reason: 'missing_public_receipt', detail };
    errors.push({ code: 'missing_public_receipt', detail });
  } else if (receipt.commitment_type !== 'sha256_hash_only') {
    const detail = `public_receipt.commitment_type must be sha256_hash_only (got ${receipt.commitment_type ?? 'missing'})`;
    checks.public_receipt_checkpoint = { ok: false, reason: 'receipt_must_be_hash_only', detail };
    errors.push({ code: 'receipt_must_be_hash_only', detail });
  } else if (computedPayloadSha && receipt.entry_hash && receipt.entry_hash !== computedPayloadSha) {
    const detail = `public_receipt.entry_hash ${receipt.entry_hash} does not match payload_sha256 ${computedPayloadSha}`;
    checks.public_receipt_checkpoint = { ok: false, reason: 'receipt_entry_hash_mismatch', detail };
    errors.push({ code: 'receipt_entry_hash_mismatch', detail });
  } else if (!checkpoint || typeof checkpoint !== 'object') {
    const detail = 'public_receipt_checkpoint snapshot is missing from offline bundle';
    checks.public_receipt_checkpoint = { ok: false, reason: 'missing_public_receipt_checkpoint', detail };
    errors.push({ code: 'missing_public_receipt_checkpoint', detail });
  } else if (checkpoint.status === 'unavailable') {
    const detail = `public_receipt_checkpoint could not be fetched at export time: ${checkpoint.error ?? 'unavailable'}`;
    checks.public_receipt_checkpoint = { ok: false, reason: 'public_receipt_checkpoint_unavailable', detail };
    errors.push({ code: 'public_receipt_checkpoint_unavailable', detail });
  } else {
    checks.public_receipt_checkpoint = {
      ok: true,
      log_id: receipt.log_id ?? checkpoint.log_id ?? null,
      commitment_type: receipt.commitment_type,
      entry_hash: receipt.entry_hash ?? null,
      stamped_at: receipt.stamped_at ?? null,
    };
  }

  const ok = Object.values(checks).every((c) => c.ok === true) && errors.length === 0;
  return {
    ok,
    format,
    domain: domain ?? payload?.domain ?? null,
    exported_at: exportedAt,
    bundle_sha256: bundle.bundle_sha256 ?? null,
    payload_sha256: computedPayloadSha,
    kid,
    key_source: keySource,
    checks,
    errors,
  };
}

/** Internal bounded HTTPS fetch helper for exportMindsReceipt. */
async function fetchBounded(url, { fetchImpl, timeoutMs, maxBytes, userAgent, accept = 'application/json' }) {
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new MindsReceiptError(`invalid URL: ${url}`, 'INVALID_URL');
  }
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new MindsReceiptError(`unsupported URL scheme: ${parsedUrl.protocol}`, 'INVALID_URL');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        'user-agent': userAgent,
        accept,
      },
      signal: controller.signal,
    });
    const text = await res.text();
    const bytes = Buffer.byteLength(text, 'utf8');
    if (bytes > maxBytes) {
      throw new MindsReceiptError(`response from ${url} exceeds ${maxBytes} bytes (${bytes} bytes)`, 'OVERSIZE_RESPONSE');
    }
    return {
      ok: res.ok,
      status: res.status,
      contentType: res.headers?.get ? (res.headers.get('content-type') || '') : '',
      text,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Export an air-gapped offline receipt bundle for `<domain>`.
 *
 * Fetches:
 *  - `https://<domain>/.well-known/minds.json`
 *  - `keys_url` (or `https://<domain>/.well-known/minds-keys.json`)
 *  - `revocations_url` (or `https://<domain>/.well-known/minds-revocations.json`)
 *  - `_minds.<domain>` TXT DNS record (graceful fallback if not published)
 *  - `public_receipt.log_url` checkpoint snapshot (if present)
 */
export async function exportMindsReceipt(domain, options = {}) {
  const normDomain = normalizeDomain(domain);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const resolveTxtImpl = options.resolveTxtImpl ?? ((name) => dns.resolveTxt(name));
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const userAgent = options.userAgent ?? 'trooth-cli';
  const exportedAt = options.exportedAt ?? new Date().toISOString();
  const baseOrigin = (options.baseOrigin || `https://${normDomain}`).replace(/\/+$/, '');

  // 1. Fetch /.well-known/minds.json
  const mindsUrl = `${baseOrigin}/.well-known/minds.json`;
  const mindsRes = await fetchBounded(mindsUrl, {
    fetchImpl,
    timeoutMs,
    maxBytes: MAX_ENVELOPE_BYTES,
    userAgent,
    accept: 'application/minds+json, application/json',
  });
  if (!mindsRes.ok) {
    throw new MindsReceiptError(`failed to fetch ${mindsUrl}: HTTP ${mindsRes.status}`, 'FETCH_FAILED');
  }
  let mindsEnvelope;
  try {
    mindsEnvelope = JSON.parse(mindsRes.text);
  } catch (e) {
    throw new MindsReceiptError(`${mindsUrl} did not return valid JSON: ${e.message}`, 'INVALID_JSON');
  }

  // 2. Resolve _minds.<domain> TXT DNS record (graceful fallback if not yet published)
  const txtName = `_minds.${normDomain}`;
  let dnsTxtSnapshot;
  let dnsRevUrl = null;
  try {
    const rawRecords = await resolveTxtImpl(txtName);
    const records = (Array.isArray(rawRecords) ? rawRecords : []).map((chunks) =>
      Array.isArray(chunks) ? chunks.join('') : String(chunks),
    );
    for (const r of records) {
      const parsed = parseMindsTxtRecord(r);
      if (parsed?.rev) { dnsRevUrl = parsed.rev; break; }
    }
    dnsTxtSnapshot = {
      name: txtName,
      records,
      status: records.length > 0 ? 'resolved' : 'not_found',
      error: null,
    };
  } catch (e) {
    const code = e && typeof e === 'object' && 'code' in e ? String(e.code) : 'DNS_ERROR';
    const notFound = code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NXDOMAIN';
    dnsTxtSnapshot = {
      name: txtName,
      records: [],
      status: notFound ? 'not_found' : 'error',
      error: code,
    };
  }

  // 3. Fetch keys_url (graceful fallback to null if not published)
  const keysUrl =
    mindsEnvelope?.keys_url ||
    mindsEnvelope?.payload?.keys_url ||
    mindsEnvelope?.payload?.key_pinning?.keys_url ||
    `${baseOrigin}/.well-known/minds-keys.json`;
  let keysSnapshot = null;
  try {
    const keysRes = await fetchBounded(keysUrl, {
      fetchImpl,
      timeoutMs,
      maxBytes: MAX_ENVELOPE_BYTES,
      userAgent,
      accept: 'application/jwk-set+json, application/json',
    });
    if (keysRes.ok) keysSnapshot = JSON.parse(keysRes.text);
  } catch {
    keysSnapshot = null;
  }

  // 4. Fetch revocations_url (graceful fallback to null if not published)
  const revocationsUrl =
    mindsEnvelope?.revocations_url ||
    mindsEnvelope?.payload?.revocations_url ||
    mindsEnvelope?.payload?.key_pinning?.revocations_url ||
    dnsRevUrl ||
    `${baseOrigin}/.well-known/minds-revocations.json`;
  let revocationsSnapshot = null;
  try {
    const revRes = await fetchBounded(revocationsUrl, {
      fetchImpl,
      timeoutMs,
      maxBytes: MAX_ENVELOPE_BYTES,
      userAgent,
      accept: 'application/json',
    });
    if (revRes.ok) revocationsSnapshot = JSON.parse(revRes.text);
  } catch {
    revocationsSnapshot = null;
  }

  // 5. Fetch public_receipt.log_url checkpoint snapshot (if present)
  let publicReceiptCheckpoint = null;
  const receipt = mindsEnvelope?.public_receipt;
  if (receipt && typeof receipt === 'object') {
    if (typeof receipt.log_url === 'string' && receipt.log_url) {
      try {
        const cpRes = await fetchBounded(receipt.log_url, {
          fetchImpl,
          timeoutMs,
          maxBytes: MAX_ENVELOPE_BYTES,
          userAgent,
          accept: 'application/json, text/plain',
        });
        if (cpRes.ok) {
          let parsedBody = null;
          try { parsedBody = JSON.parse(cpRes.text); } catch {}
          publicReceiptCheckpoint = parsedBody && typeof parsedBody === 'object'
            ? {
                url: receipt.log_url,
                log_id: receipt.log_id ?? parsedBody.log_id ?? null,
                fetched_at: exportedAt,
                checkpoint: parsedBody,
              }
            : {
                url: receipt.log_url,
                log_id: receipt.log_id ?? null,
                fetched_at: exportedAt,
                checkpoint_text: cpRes.text,
              };
        } else {
          publicReceiptCheckpoint = {
            url: receipt.log_url,
            log_id: receipt.log_id ?? null,
            fetched_at: exportedAt,
            status: 'unavailable',
            error: `HTTP ${cpRes.status}`,
          };
        }
      } catch (e) {
        publicReceiptCheckpoint = {
          url: receipt.log_url,
          log_id: receipt.log_id ?? null,
          fetched_at: exportedAt,
          status: 'unavailable',
          error: e instanceof Error ? e.message : String(e),
        };
      }
    } else {
      publicReceiptCheckpoint = {
        source: 'envelope_inline',
        log_id: receipt.log_id ?? null,
        commitment_type: receipt.commitment_type ?? null,
        entry_hash: receipt.entry_hash ?? null,
        stamped_at: receipt.stamped_at ?? null,
        fetched_at: exportedAt,
      };
    }
  }

  return buildOfflineReceiptBundle({
    domain: normDomain,
    exportedAt,
    mindsEnvelope,
    keysSnapshot,
    revocationsSnapshot,
    dnsTxtSnapshot,
    publicReceiptCheckpoint,
  });
}
