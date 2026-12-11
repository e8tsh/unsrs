// Parses Cloudflare Email Routing's top-of-message headers (Authentication-Results,
// X-CF-SpamH-Score) used for SPF fallback, DMARC tagging, and spam scoring.

import { type Header, splitUnquoted, stripComments, unquoteString } from "./message.ts";

const CLOUDFLARE_AUTHSERV_ID = "mx.cloudflare.net";

interface AuthResult {
  method: string;
  result: string;
  props: Record<string, string>;
}

/**
 * Parses an RFC 8601 Authentication-Results header value with proper handling
 * of quoted strings, backslash escapes, and nested comments. Returns null if
 * quotes or comments are unbalanced.
 */
export function parseAuthenticationResults(value: string): { authservId: string; results: AuthResult[] } | null {
  const cleaned = stripComments(value, true);
  if (cleaned === null) return null;
  const segments = splitUnquoted(cleaned, ";");
  if (segments.length === 0) return null;

  const headTokens = tokenizeSegment(segments[0]);
  if (!headTokens || headTokens.length === 0) return null;
  const authservId = headTokens[0].toLowerCase();

  const results: AuthResult[] = [];
  for (let i = 1; i < segments.length; i++) {
    const tokens = tokenizeSegment(segments[i]);
    if (!tokens) return null;
    if (tokens.length === 0) continue;

    const eq0 = tokens[0].indexOf("=");
    if (eq0 <= 0) continue;
    const method = tokens[0].slice(0, eq0).toLowerCase();
    const result = unquoteString(tokens[0].slice(eq0 + 1)).toLowerCase();
    if (!method || !result) continue;

    const props: Record<string, string> = Object.create(null);
    for (let j = 1; j < tokens.length; j++) {
      const token = tokens[j];
      const eq = token.indexOf("=");
      if (eq <= 0) continue;
      const key = token.slice(0, eq).toLowerCase();
      const rawVal = token.slice(eq + 1);
      if (key && !Object.hasOwn(props, key)) props[key] = unquoteString(rawVal);
    }
    results.push({ method, result, props });
  }

  return { authservId, results };
}

function tokenizeSegment(segment: string): string[] | null {
  const tokens: string[] = [];
  let current = "";
  let quoted = false;

  for (let i = 0; i < segment.length; i++) {
    const c = segment[i];
    if (quoted) {
      current += c;
      if (c === "\\") {
        if (++i >= segment.length) return null;
        current += segment[i];
      } else if (c === '"') {
        quoted = false;
      }
      continue;
    }
    if (c === '"') {
      quoted = true;
      current += c;
    } else if (/\s/.test(c)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += c;
    }
  }
  if (quoted) return null;
  if (current) tokens.push(current);
  return tokens;
}

/**
 * Headers added by Cloudflare on top of the message: everything above the
 * second Received line, provided the first Received line is Cloudflare's.
 * Tolerates trace headers (e.g. Return-Path, ARC-*) prepended above Received.
 * When a sender connects straight to Cloudflare without its own Received line,
 * the block spans all headers, so callers must inspect only the topmost header
 * and fail closed.
 */
export function cloudflareBlock(headers: Header[]): Header[] | null {
  const firstReceived = headers.findIndex((h) => h.key === "received");
  if (firstReceived === -1 || !/\bby cloudflare-email\.net\b/i.test(headers[firstReceived].value)) return null;
  const nextReceived = headers.findIndex((h, i) => i > firstReceived && h.key === "received");
  return nextReceived === -1 ? headers : headers.slice(0, nextReceived);
}

/**
 * Cloudflare's authentication results from the topmost Authentication-Results
 * header in Cloudflare's block. Fails closed (returns null) if it is malformed
 * or not from mx.cloudflare.net, never falling through to lower headers.
 */
export function trustedResults(headers: Header[]): AuthResult[] | null {
  const block = cloudflareBlock(headers);
  if (!block) return null;
  const top = block.find((h) => h.key === "authentication-results");
  if (!top) return null;
  const parsed = parseAuthenticationResults(top.value);
  return parsed?.authservId === CLOUDFLARE_AUTHSERV_ID ? parsed.results : null;
}

/**
 * Cloudflare's spam score from the topmost X-CF-SpamH-Score header in
 * Cloudflare's block, or null if absent or non-numeric.
 */
export function trustedSpamScore(headers: Header[]): number | null {
  const block = cloudflareBlock(headers);
  if (!block) return null;
  const raw = block.find((h) => h.key === "x-cf-spamh-score")?.value.trim();
  if (!raw) return null;
  const score = Number(raw);
  return Number.isFinite(score) ? score : null;
}
