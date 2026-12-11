// Direct RFC 6376 / RFC 8463 DKIM verification using WebCrypto and DNS-over-HTTPS.

import { isValidDnsName } from "./address.ts";
import { errorMessage, TransientError } from "./errors.ts";
import { bytesFromByteString, decodeBase64Strict, type Entity, type Header } from "./message.ts";

export type TxtResolver = (name: string) => Promise<string[]>;

interface VerifiedDkim {
  signedHeaders: Set<string>;
}

interface DkimOptions {
  resolveTxt?: TxtResolver;
  now?: Date;
}

const MAX_SIGNATURES_TO_CHECK = 5;
const MIN_RSA_KEY_BITS = 1024;
const DOH_RETRY_DELAY_MS = 250;

/** Parses semicolon-separated DKIM tag=value pairs, rejecting duplicate tags. */
export function parseDkimTags(value: string): Record<string, string> | null {
  const tags: Record<string, string> = Object.create(null);
  for (const rawPart of value.split(";")) {
    const part = rawPart.trim();
    if (!part) continue;
    const eq = part.indexOf("=");
    if (eq <= 0) return null;
    const name = part.slice(0, eq).trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]*$/.test(name) || Object.hasOwn(tags, name)) return null;
    tags[name] = part.slice(eq + 1).trim();
  }
  return tags;
}

/** Verifies all DKIM-Signature headers matching `domain` and returns those that pass. */
export async function verifyDkim(entity: Entity, domain: string, options: DkimOptions = {}): Promise<VerifiedDkim[]> {
  const targetDomain = domain.toLowerCase();
  if (!isValidDnsName(targetDomain)) return [];

  const { headers, body } = entity;
  const resolveTxt = options.resolveTxt ?? ((name: string) => dohResolveTxt(name));
  const nowSec = Math.floor((options.now ?? new Date()).getTime() / 1000);

  const keyCache = new Map<string, Promise<string[]>>();
  const lookupTxt = (qname: string) => {
    let pending = keyCache.get(qname);
    if (!pending) {
      pending = resolveTxt(qname);
      keyCache.set(qname, pending);
    }
    return pending;
  };

  const bodyHashCache = new Map<"simple" | "relaxed", Promise<Uint8Array>>();
  const bodyHash = (canon: "simple" | "relaxed") => {
    let pending = bodyHashCache.get(canon);
    if (!pending) {
      const canonical = canon === "relaxed" ? canonicalizeBodyRelaxed(body) : canonicalizeBodySimple(body);
      pending = crypto.subtle.digest("SHA-256", canonical).then((buf) => new Uint8Array(buf));
      bodyHashCache.set(canon, pending);
    }
    return pending;
  };

  const verified: VerifiedDkim[] = [];
  let checked = 0;
  let lastTransient: TransientError | null = null;

  for (const hdr of headers) {
    if (hdr.key !== "dkim-signature") continue;

    const colon = hdr.rawOctets.indexOf(":");
    if (colon <= 0) continue;
    const tags = parseDkimTags(hdr.rawOctets.slice(colon + 1));
    if (!tags) continue;
    if ((tags.d ?? "").replace(/\s+/g, "").toLowerCase() !== targetDomain) continue;

    if (++checked > MAX_SIGNATURES_TO_CHECK) break;

    try {
      const result = await verifyOne(headers, hdr, tags, targetDomain, nowSec, bodyHash, lookupTxt);
      if (result) verified.push(result);
    } catch (error) {
      if (error instanceof TransientError) lastTransient = error;
      else throw error;
    }
  }

  if (verified.length === 0 && lastTransient) throw lastTransient;
  return verified;
}

function splitColonList(value: string): string[] {
  return value
    .toLowerCase()
    .split(":")
    .map((item) => item.trim())
    .filter(Boolean);
}

async function verifyOne(
  headers: Header[],
  sigHeader: Header,
  tags: Record<string, string>,
  targetDomain: string,
  nowSec: number,
  bodyHash: (canon: "simple" | "relaxed") => Promise<Uint8Array>,
  lookupTxt: (qname: string) => Promise<string[]>,
): Promise<VerifiedDkim | null> {
  if (tags.v !== "1") return null;

  const algo = (tags.a ?? "").replace(/\s+/g, "").toLowerCase();
  if (algo !== "rsa-sha256" && algo !== "ed25519-sha256") return null;

  // Reject body-length signatures (l=), which permit appending unsigned body data.
  if (Object.hasOwn(tags, "l")) return null;

  if (tags.q && !splitColonList(tags.q).includes("dns/txt")) return null;

  const selector = (tags.s ?? "").replace(/\s+/g, "");
  if (!isValidDnsName(selector)) return null;

  let timestamp: number | undefined;
  if (Object.hasOwn(tags, "t")) {
    if (!/^\d+$/.test(tags.t)) return null;
    timestamp = Number(tags.t);
  }
  if (Object.hasOwn(tags, "x")) {
    if (!/^\d+$/.test(tags.x)) return null;
    const expiration = Number(tags.x);
    if (expiration < nowSec) return null;
    if (timestamp !== undefined && expiration <= timestamp) return null;
  }

  // RFC 6376 §3.5: if i= is present, its domain must equal or be a subdomain of d=.
  let auidDomain: string | null = null;
  if (tags.i) {
    const auid = tags.i.replace(/\s+/g, "");
    const at = auid.lastIndexOf("@");
    if (at === -1) return null;
    auidDomain = auid.slice(at + 1).toLowerCase();
    if (auidDomain !== targetDomain && !auidDomain.endsWith(`.${targetDomain}`)) return null;
  }

  const canon = parseCanonicalization(tags.c);
  if (!canon) return null;

  const hList = splitColonList(tags.h ?? "");
  if (!hList.includes("from")) return null;

  const expectedBh = decodeBase64Strict(tags.bh ?? "");
  const sigBytes = decodeBase64Strict(tags.b ?? "");
  if (expectedBh?.length !== 32 || !sigBytes?.length) return null;

  // Verify body hash before spending a DNS lookup.
  const actualBh = await bodyHash(canon.body);
  if (!equalBytes(actualBh, expectedBh)) return null;

  const records = await lookupTxt(`${selector}._domainkey.${targetDomain}`);
  if (records.length === 0) return null;

  const signingInput = buildSigningInput(headers, sigHeader, hList, canon.header);

  for (const record of records) {
    const keyTags = parseDkimTags(record);
    if (!keyTags) continue;
    if (keyTags.v && keyTags.v !== "DKIM1") continue;
    if (keyTags.h && !splitColonList(keyTags.h).includes("sha256")) continue;
    if (keyTags.s) {
      const services = splitColonList(keyTags.s);
      if (!services.includes("*") && !services.includes("email")) continue;
    }
    const flags = keyTags.t ? splitColonList(keyTags.t) : [];
    // RFC 6376 §3.6.1: testing-mode keys (t=y) must not authenticate messages.
    if (flags.includes("y")) continue;
    if (flags.includes("s") && auidDomain && auidDomain !== targetDomain) {
      continue;
    }

    const keyType = (keyTags.k ?? "rsa").toLowerCase();
    const expectedKeyType = algo === "ed25519-sha256" ? "ed25519" : "rsa";
    if (keyType !== expectedKeyType) continue;

    // Empty p= means the key has been revoked (RFC 6376 §3.6.1).
    const pubBytes = decodeBase64Strict(keyTags.p ?? "");
    if (!pubBytes || pubBytes.length === 0) continue;

    if (await verifySignature(algo, pubBytes, sigBytes, signingInput)) {
      return { signedHeaders: new Set(hList) };
    }
  }

  return null;
}

async function verifySignature(
  algo: "rsa-sha256" | "ed25519-sha256",
  pubBytes: Uint8Array,
  sigBytes: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  try {
    if (algo === "rsa-sha256") {
      const key = await crypto.subtle.importKey(
        "spki",
        pubBytes,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      const rsaAlgo = key.algorithm as { modulusLength?: number };
      if (!rsaAlgo.modulusLength || rsaAlgo.modulusLength < MIN_RSA_KEY_BITS) return false;
      return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBytes, data);
    }

    const format = pubBytes.length === 32 ? "raw" : "spki";
    const key = await crypto.subtle.importKey(format, pubBytes, { name: "Ed25519" }, false, ["verify"]);
    // RFC 8463 §3.3: ed25519-sha256 signs the 32-byte SHA-256 digest of the canonicalized headers.
    const digest = await crypto.subtle.digest("SHA-256", data);
    return await crypto.subtle.verify("Ed25519", key, sigBytes, digest);
  } catch {
    return false;
  }
}

function buildSigningInput(
  headers: Header[],
  sigHeader: Header,
  hList: string[],
  headerCanon: "simple" | "relaxed",
): Uint8Array {
  const used = new Uint8Array(headers.length);
  const parts: string[] = [];

  for (const name of hList) {
    for (let i = headers.length - 1; i >= 0; i--) {
      if (!used[i] && headers[i].key === name) {
        used[i] = 1;
        parts.push(`${canonicalizeHeader(headers[i].rawOctets, headerCanon)}\r\n`);
        break;
      }
    }
  }

  parts.push(canonicalizeHeader(stripDkimB(sigHeader.rawOctets), headerCanon));
  return bytesFromByteString(parts.join(""));
}

function canonicalizeHeader(raw: string, mode: "simple" | "relaxed"): string {
  const crlf = raw.replace(/\r?\n/g, "\r\n");
  if (mode === "simple") return crlf;
  const colon = crlf.indexOf(":");
  const name = crlf
    .slice(0, colon)
    .toLowerCase()
    .replace(/[ \t]+$/g, "");
  const value = crlf
    .slice(colon + 1)
    .replace(/\r\n([ \t])/g, "$1")
    .replace(/[ \t]+/g, " ")
    .replace(/^ +| +$/g, "");
  return `${name}:${value}`;
}

function stripDkimB(rawHeader: string): string {
  const colon = rawHeader.indexOf(":");
  const head = rawHeader.slice(0, colon + 1);
  const parts = rawHeader.slice(colon + 1).split(";");
  for (let i = 0; i < parts.length; i++) {
    const eq = parts[i].indexOf("=");
    if (eq > 0 && parts[i].slice(0, eq).trim().toLowerCase() === "b") {
      parts[i] = parts[i].slice(0, eq + 1);
      break;
    }
  }
  return head + parts.join(";");
}

/** RFC 6376 §3.4.3 simple body canonicalization. */
export function canonicalizeBodySimple(body: Uint8Array): Uint8Array {
  if (body.length === 0) return new Uint8Array([13, 10]);

  let bareLfCount = 0;
  let lastNonEmptyLineEnd = -1;
  let lineStart = 0;

  for (let i = 0; i < body.length; i++) {
    if (body[i] === 0x0a) {
      const hasCr = i > lineStart && body[i - 1] === 0x0d;
      if (!hasCr) bareLfCount++;
      if ((hasCr ? i - 1 : i) > lineStart) lastNonEmptyLineEnd = i + 1;
      lineStart = i + 1;
    }
  }
  const hasTrailingPartial = lineStart < body.length;
  if (hasTrailingPartial) lastNonEmptyLineEnd = body.length;

  if (lastNonEmptyLineEnd === -1) return new Uint8Array([13, 10]);
  if (bareLfCount === 0 && !hasTrailingPartial) return body.subarray(0, lastNonEmptyLineEnd);

  const out = new Uint8Array(lastNonEmptyLineEnd + bareLfCount + (hasTrailingPartial ? 2 : 0));
  let pos = 0;
  for (let i = 0; i < lastNonEmptyLineEnd; i++) {
    const b = body[i];
    if (b === 0x0a && (i === 0 || body[i - 1] !== 0x0d)) out[pos++] = 0x0d;
    out[pos++] = b;
  }
  if (hasTrailingPartial) {
    out[pos++] = 0x0d;
    out[pos++] = 0x0a;
  }
  return out.subarray(0, pos);
}

/** RFC 6376 §3.4.4 relaxed body canonicalization. */
export function canonicalizeBodyRelaxed(body: Uint8Array): Uint8Array {
  if (body.length === 0) return new Uint8Array(0);

  let bareLfCount = 0;
  for (let i = 0; i < body.length; i++) {
    if (body[i] === 0x0a && (i === 0 || body[i - 1] !== 0x0d)) bareLfCount++;
  }

  const out = new Uint8Array(body.length + bareLfCount + 2);
  let pos = 0;
  let lastNonEmptyEnd = 0;
  let lineStart = 0;

  const emitLine = (start: number, end: number) => {
    while (end > start && (body[end - 1] === 0x20 || body[end - 1] === 0x09)) end--;
    const lineOutStart = pos;
    let inWsp = false;
    for (let j = start; j < end; j++) {
      const b = body[j];
      if (b === 0x20 || b === 0x09) {
        if (!inWsp) {
          out[pos++] = 0x20;
          inWsp = true;
        }
      } else {
        out[pos++] = b;
        inWsp = false;
      }
    }
    out[pos++] = 0x0d;
    out[pos++] = 0x0a;
    if (pos - 2 > lineOutStart) lastNonEmptyEnd = pos;
  };

  for (let i = 0; i < body.length; i++) {
    if (body[i] === 0x0a) {
      emitLine(lineStart, i > lineStart && body[i - 1] === 0x0d ? i - 1 : i);
      lineStart = i + 1;
    }
  }
  if (lineStart < body.length) emitLine(lineStart, body.length);

  return out.subarray(0, lastNonEmptyEnd);
}

function parseCanonicalization(
  c: string | undefined,
): { header: "simple" | "relaxed"; body: "simple" | "relaxed" } | null {
  if (!c) return { header: "simple", body: "simple" };
  const parts = c.toLowerCase().split("/");
  if (parts.length > 2) return null;
  const header = parts[0].trim();
  const body = (parts[1] ?? "simple").trim();
  if ((header !== "simple" && header !== "relaxed") || (body !== "simple" && body !== "relaxed")) return null;
  return { header, body };
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/** Resolves TXT records via Cloudflare DoH with one uncached retry on transient errors. */
export async function dohResolveTxt(name: string, retryDelayMs = DOH_RETRY_DELAY_MS): Promise<string[]> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`;
  let lastError: unknown;

  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt > 0 && retryDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
    try {
      // Do not force cacheEverything: SERVFAIL returns HTTP 200 with Status: 2 and
      // must not be cached. Bypass edge cache on retry.
      const response = await fetch(url, {
        headers: { Accept: "application/dns-json" },
        signal: AbortSignal.timeout(5000),
        ...(attempt > 0 ? { cf: { cacheTtl: 0 } } : {}),
      });
      if (response.status === 408 || response.status === 429 || response.status >= 500) {
        lastError = new Error(`DoH returned ${response.status}`);
        continue;
      }
      if (!response.ok) return [];
      const json = (await response.json()) as { Status?: number; Answer?: Array<{ type?: number; data?: string }> };
      if (json.Status === 2) {
        lastError = new Error("DoH SERVFAIL");
        continue;
      }
      if (json.Status !== 0 || !Array.isArray(json.Answer)) return [];
      return json.Answer.filter(
        (a): a is { type: 16; data: string } => a.type === 16 && typeof a.data === "string",
      ).map((a) => parseTxtData(a.data));
    } catch (error) {
      lastError = error;
    }
  }

  throw new TransientError(lastError ? errorMessage(lastError) : "DKIM DNS lookup failed");
}

/**
 * Unquotes and concatenates RFC 1035 quoted character-strings from a DoH TXT answer,
 * supporting both `\X` and decimal `\DDD` escapes.
 */
export function parseTxtData(data: string): string {
  const trimmed = data.trim();
  if (!trimmed.startsWith('"')) return trimmed;
  let out = "";
  let inQuote = false;
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed[i];
    if (!inQuote) {
      if (c === '"') inQuote = true;
      continue;
    }
    if (c === "\\") {
      const oct = trimmed.slice(i + 1, i + 4);
      if (/^\d{3}$/.test(oct)) {
        out += String.fromCharCode(Number(oct) & 0xff);
        i += 3;
      } else if (i + 1 < trimmed.length) {
        out += trimmed[++i];
      }
      continue;
    }
    if (c === '"') {
      inQuote = false;
      continue;
    }
    out += c;
  }
  return out;
}
