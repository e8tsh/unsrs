// Rewrites text, calendar, and embedded RFC 822 parts of a message while leaving
// structure and binary attachments untouched. Changed leaf parts become UTF-8 base64.

import { editCalendar } from "./calendar.ts";
import {
  concat,
  decodeBase64Lenient,
  decodeCharset,
  decodeQuotedPrintable,
  type Entity,
  getLast,
  type Header,
  header,
  parseEntity,
  parseParams,
  splitUnquoted,
  toBase64,
  utf8Encoder,
} from "./message.ts";

/** Top-level MIME headers preserved across both inbound and outbound rewrites. */
export const MIME_HEADERS = [
  "mime-version",
  "content-type",
  "content-transfer-encoding",
  "content-disposition",
  "content-id",
  "content-language",
] as const;

type TextKind = "plain" | "html" | "calendar";
export type TextEdit = (text: string, kind: TextKind) => string;

const MAX_MIME_DEPTH = 16;
const TEXT_KINDS = new Map<string, TextKind>([
  ["text/plain", "plain"],
  ["text/html", "html"],
  ["text/calendar", "calendar"],
  ["application/ics", "calendar"],
]);

/**
 * Edits text, calendar, and embedded RFC 822 parts inside an already-parsed
 * top-level entity without rebuilding or re-parsing top-level headers.
 */
export function editBody(entity: Entity, edit: TextEdit): Entity {
  const edited = editParsed(entity.headers, entity.body, edit, 0, true);
  return edited ?? entity;
}

function editParsed(
  headers: Header[],
  body: Uint8Array,
  edit: TextEdit,
  depth: number,
  topLevel: boolean,
): Entity | null {
  if (depth > MAX_MIME_DEPTH) return null;
  const type = parseParams(getLast(headers, "content-type") ?? "text/plain");

  if (type.value.startsWith("multipart/") && type.params.boundary) {
    const edited = editMultipart(body, type.params.boundary, edit, depth);
    return edited ? { headers, body: edited } : null;
  }

  if (type.value === "message/rfc822") {
    const edited = editNestedEntity(body, edit, depth + 1, true);
    return edited ? { headers, body: edited } : null;
  }

  const kind = TEXT_KINDS.get(type.value);
  if (!kind) return null;
  if (kind !== "calendar" && parseParams(getLast(headers, "content-disposition") ?? "").value === "attachment") {
    return null;
  }

  const encoding = (getLast(headers, "content-transfer-encoding") ?? "7bit").trim().toLowerCase();
  const text = decodeText(body, encoding, type.params.charset);
  const edited = kind === "calendar" ? editCalendar(text, (line) => edit(line, kind)) : edit(text, kind);
  if (edited === text) return null;

  return {
    headers: updatedLeafHeaders(headers, topLevel),
    body: utf8Encoder.encode(wrap(toBase64(utf8Encoder.encode(edited)))),
  };
}

function editNestedEntity(bytes: Uint8Array, edit: TextEdit, depth: number, scrubHeaders = false): Uint8Array | null {
  const parsed = parseEntity(bytes);
  const edited = editParsed(parsed.headers, parsed.body, edit, depth, false);

  let nextHeaders = edited ? edited.headers : parsed.headers;
  let headersChanged = Boolean(edited && edited.headers !== parsed.headers);

  if (scrubHeaders) {
    const scrubbedHeaders = nextHeaders.map((h) => {
      if (h.key === "content-type" || h.key === "content-transfer-encoding" || h.key === "mime-version") return h;
      const scrubbed = edit(h.value, "plain");
      if (scrubbed === h.value) return h;
      headersChanged = true;
      return makeHeader(h.name, scrubbed);
    });
    if (headersChanged) nextHeaders = scrubbedHeaders;
  }

  if (!edited && !headersChanged) return null;
  const nextBody = edited ? edited.body : parsed.body;
  if (!headersChanged) {
    return concat([bytes.subarray(0, bytes.length - parsed.body.length), nextBody]);
  }
  const head = nextHeaders.map((h) => h.raw).join("\r\n");
  return concat([utf8Encoder.encode(`${head}\r\n\r\n`), nextBody]);
}

function makeHeader(name: string, value: string): Header {
  const raw = header(name, value);
  return { name, key: name.toLowerCase(), value, raw, rawOctets: raw };
}

function updatedLeafHeaders(headers: Header[], topLevel: boolean): Header[] {
  const out: Header[] = headers
    .filter((h) => h.key !== "content-transfer-encoding")
    .map((h) => (h.key === "content-type" ? makeHeader("Content-Type", withCharset(h.value)) : h));
  if (topLevel && !getLast(headers, "mime-version")) {
    out.push(makeHeader("MIME-Version", "1.0"));
  }
  if (!getLast(headers, "content-type")) {
    out.push(makeHeader("Content-Type", "text/plain; charset=utf-8"));
  }
  out.push(makeHeader("Content-Transfer-Encoding", "base64"));
  return out;
}

interface BoundaryMatch {
  start: number;
  lineEnd: number; // index of `\n`, or body.length if EOF
  closing: boolean;
}

/** Scans `body` directly as raw bytes for RFC 2046 §5.1.1 `--boundary` lines. */
function findBoundaries(body: Uint8Array, boundary: string): BoundaryMatch[] {
  const delim = utf8Encoder.encode(`--${boundary}`);
  const dLen = delim.length;
  const matches: BoundaryMatch[] = [];

  let lineStart = 0;
  while (lineStart < body.length) {
    const lf = body.indexOf(0x0a, lineStart);
    const lineEnd = lf === -1 ? body.length : lf;
    const contentEnd = lineEnd > lineStart && body[lineEnd - 1] === 0x0d ? lineEnd - 1 : lineEnd;

    if (contentEnd - lineStart >= dLen && matchesAt(body, lineStart, delim)) {
      let after = lineStart + dLen;
      let closing = false;
      if (after + 1 < contentEnd && body[after] === 0x2d && body[after + 1] === 0x2d) {
        closing = true;
        after += 2;
      }
      let valid = true;
      for (let i = after; i < contentEnd; i++) {
        if (body[i] !== 0x20 && body[i] !== 0x09) {
          valid = false;
          break;
        }
      }
      if (valid) matches.push({ start: lineStart, lineEnd, closing });
    }

    if (lf === -1) break;
    lineStart = lf + 1;
  }

  return matches;
}

function matchesAt(haystack: Uint8Array, offset: number, needle: Uint8Array): boolean {
  for (let i = 0; i < needle.length; i++) {
    if (haystack[offset + i] !== needle[i]) return false;
  }
  return true;
}

function editMultipart(body: Uint8Array, boundary: string, edit: TextEdit, depth: number): Uint8Array | null {
  const matches = findBoundaries(body, boundary);
  if (matches.length === 0) return null;

  const out: Uint8Array[] = [body.subarray(0, matches[0].start)];
  let changed = false;

  for (let k = 0; k < matches.length; k++) {
    const { start, lineEnd, closing } = matches[k];
    if (closing || lineEnd >= body.length) {
      out.push(body.subarray(start));
      break;
    }

    const next = matches[k + 1]?.start ?? body.length;
    let end = next;
    if (end > lineEnd + 1 && body[end - 1] === 0x0a) end--;
    if (end > lineEnd + 1 && body[end - 1] === 0x0d) end--;

    const part = body.subarray(lineEnd + 1, end);
    const edited = editNestedEntity(part, edit, depth + 1);
    changed ||= edited !== null;
    out.push(body.subarray(start, lineEnd + 1), edited ?? part, body.subarray(end, next));
  }

  return changed ? concat(out) : null;
}

function withCharset(contentType: string): string {
  const parts = splitUnquoted(contentType, ";")
    .map((p) => p.trim())
    .filter(Boolean);
  return [parts[0], ...parts.slice(1).filter((p) => !/^charset\s*=/i.test(p)), "charset=utf-8"].join("; ");
}

function decodeText(body: Uint8Array, encoding: string, charset?: string): string {
  let bytes: Uint8Array;
  if (encoding === "base64") bytes = decodeBase64Lenient(body);
  else if (encoding === "quoted-printable") bytes = decodeQuotedPrintable(body);
  else bytes = body;
  return decodeCharset(bytes, charset);
}

function wrap(base64: string): string {
  return base64.replace(/.{76}(?=.)/g, "$&\r\n");
}
