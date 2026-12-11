// Parsing and writing RFC 5322 headers, plus shared RFC 2047 / lexical / base64 helpers.
// Bodies stay as raw bytes.

export interface Header {
  name: string;
  key: string;
  value: string;
  raw: string;
  /** Byte-string (1 char = 1 byte) for exact DKIM canonicalization. */
  rawOctets: string;
}

export interface Entity {
  headers: Header[];
  body: Uint8Array;
}

const LF = 10;
const CR = 13;
const MAX_FOLD_COL = 78;
const utf8Decoder = new TextDecoder();
const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
const win1252Decoder = new TextDecoder("windows-1252");

export const utf8Encoder = new TextEncoder();

function splitHeaderBody(bytes: Uint8Array): { headerEnd: number; bodyStart: number } {
  if (bytes[0] === LF) return { headerEnd: 0, bodyStart: 1 };
  if (bytes[0] === CR && bytes[1] === LF) return { headerEnd: 0, bodyStart: 2 };
  for (let i = bytes.indexOf(LF); i !== -1; i = bytes.indexOf(LF, i + 1)) {
    const skip = bytes[i + 1] === LF ? 1 : bytes[i + 1] === CR && bytes[i + 2] === LF ? 2 : 0;
    if (skip) return { headerEnd: i + 1, bodyStart: i + 1 + skip };
  }
  return { headerEnd: bytes.length, bodyStart: bytes.length };
}

/** Parses an RFC 5322 entity in a single pass, preserving raw header octets for DKIM. */
export function parseEntity(bytes: Uint8Array): Entity {
  const { headerEnd, bodyStart } = splitHeaderBody(bytes);
  return {
    headers: parseHeadersFromBytes(bytes.subarray(0, headerEnd)),
    body: bytes.subarray(bodyStart),
  };
}

function parseHeadersFromBytes(headerBytes: Uint8Array): Header[] {
  const headers: Header[] = [];
  let current: Header | null = null;
  let start = 0;

  while (start < headerBytes.length) {
    const lf = headerBytes.indexOf(LF, start);
    const lineEnd = lf === -1 ? headerBytes.length : lf;
    const rawSlice =
      lineEnd > start && headerBytes[lineEnd - 1] === CR
        ? headerBytes.subarray(start, lineEnd - 1)
        : headerBytes.subarray(start, lineEnd);

    const octetLine = byteStringFromBytes(rawSlice);
    const utf8Line = utf8Decoder.decode(rawSlice).replace(/\r/g, "");

    if (utf8Line[0] === " " || utf8Line[0] === "\t") {
      if (current) {
        current.raw += `\r\n${utf8Line}`;
        current.rawOctets += `\r\n${octetLine}`;
        current.value = `${current.value} ${utf8Line.trim()}`.trim();
      }
    } else {
      const colon = utf8Line.indexOf(":");
      const name = colon > 0 ? utf8Line.slice(0, colon).trim() : "";
      if (name) {
        current = {
          name,
          key: name.toLowerCase(),
          value: utf8Line.slice(colon + 1).trim(),
          raw: utf8Line,
          rawOctets: octetLine,
        };
        headers.push(current);
      } else {
        // Reset so continuation lines after a malformed line aren't glued onto an earlier header.
        current = null;
      }
    }

    if (lf === -1) break;
    start = lf + 1;
  }

  return headers;
}

export function getAll(headers: Header[], name: string): Header[] {
  return headers.filter((h) => h.key === name);
}

/** Returns the bottom-most header entry for `name` (matching DKIM header selection). */
export function getLastHeader(headers: Header[], name: string): Header | undefined {
  for (let i = headers.length - 1; i >= 0; i--) {
    if (headers[i].key === name) return headers[i];
  }
  return undefined;
}

/** Returns the bottom-most value for `name`. */
export function getLast(headers: Header[], name: string): string | undefined {
  return getLastHeader(headers, name)?.value;
}

/** Splits `text/plain; charset="utf-8"` into a value and its parameters. */
export function parseParams(headerValue: string): { value: string; params: Record<string, string> } {
  const [value = "", ...rest] = splitUnquoted(headerValue, ";");
  const params: Record<string, string> = Object.create(null);
  for (const part of rest) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    params[part.slice(0, eq).trim().toLowerCase()] = unquoteString(part.slice(eq + 1).trim());
  }
  return { value: value.trim().toLowerCase(), params };
}

/**
 * Strips RFC 5322/8601 `(...)` comments outside `"..."` quoted strings, replacing
 * each comment with a single space so adjacent tokens never merge.
 * Returns null if `strict` is true and quotes, comments, or escapes are unbalanced.
 */
export function stripComments(text: string, strict = false): string | null {
  let out = "";
  let quoted = false;
  let comment = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (comment) {
      if (c === "\\") {
        if (++i >= text.length && strict) return null;
      } else if (c === "(") comment++;
      else if (c === ")") {
        comment--;
        if (!comment) out += " ";
      }
      continue;
    }
    if (quoted) {
      out += c;
      if (c === "\\") {
        if (++i >= text.length) {
          if (strict) return null;
        } else {
          out += text[i];
        }
      } else if (c === '"') {
        quoted = false;
      }
      continue;
    }
    if (c === "(") {
      comment = 1;
      continue;
    }
    if (c === ")" && strict) return null;
    if (c === '"') quoted = true;
    out += c;
  }
  if (strict && (quoted || comment !== 0)) return null;
  return out;
}

/** Splits `text` on `separator` outside quoted strings (respecting `\\` escapes). */
export function splitUnquoted(text: string, separator: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted && c === "\\") {
      current += c + (text[++i] ?? "");
      continue;
    }
    if (c === '"') quoted = !quoted;
    if (c === separator && !quoted) {
      parts.push(current);
      current = "";
    } else current += c;
  }
  parts.push(current);
  return parts;
}

/** Unquotes a `"..."` quoted-string (unescaping `\\(.)`), returning other strings unchanged. */
export function unquoteString(text: string): string {
  return text.length >= 2 && text.startsWith('"') && text.endsWith('"')
    ? text.slice(1, -1).replace(/\\(.)/g, "$1")
    : text;
}

/**
 * Writes `Name: value`, stripping CR/LF and folding comma- or space-separated
 * tokens near 78 columns without breaking inside space-free values like URLs.
 */
export function header(name: string, value: string): string {
  const safeValue = value.replace(/[\r\n]+/g, " ").trim();
  if (!safeValue) return `${name}:`;

  const tokens: string[] = [];
  for (const chunk of safeValue.split(/(?<=,) /)) {
    if (chunk.length > MAX_FOLD_COL - 2 && chunk.includes(" ")) {
      for (const word of chunk.split(/ +/)) {
        if (word) tokens.push(word);
      }
    } else {
      tokens.push(chunk);
    }
  }

  const lines: string[] = [];
  let line = `${name}:`;
  for (const token of tokens) {
    const minLen = lines.length === 0 ? name.length + 1 : 0;
    if (line.length + 1 + token.length > MAX_FOLD_COL && line.length > minLen) {
      lines.push(line);
      line = "";
    }
    line += ` ${token}`;
  }
  lines.push(line);
  return lines.join("\r\n");
}

/**
 * Decodes bytes using `charset`. When no charset is declared, validates UTF-8
 * strictly and falls back to `windows-1252` so undeclared Latin-1 isn't garbled.
 */
export function decodeCharset(bytes: Uint8Array, charset?: string): string {
  try {
    return (charset ? new TextDecoder(charset) : utf8FatalDecoder).decode(bytes);
  } catch {
    return win1252Decoder.decode(bytes);
  }
}

/**
 * Decodes RFC 2045 Quoted-Printable bytes (or RFC 2047 Q-encoding when `qWord`
 * is true, where `_` maps to space and soft line breaks are disabled).
 */
export function decodeQuotedPrintable(input: Uint8Array, qWord = false): Uint8Array {
  const out = new Uint8Array(input.length);
  let n = 0;
  for (let i = 0; i < input.length; i++) {
    const b = input[i];
    if (qWord && b === 0x5f) {
      out[n++] = 0x20;
      continue;
    }
    if (b !== 0x3d) {
      out[n++] = b;
      continue;
    }
    if (!qWord) {
      let j = i + 1;
      while (j < input.length && (input[j] === 0x20 || input[j] === 0x09)) j++;
      if (input[j] === LF) {
        i = j;
        continue;
      }
      if (input[j] === CR && input[j + 1] === LF) {
        i = j + 1;
        continue;
      }
    }
    const hex = String.fromCharCode(input[i + 1] ?? 0, input[i + 2] ?? 0);
    if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
      out[n++] = Number.parseInt(hex, 16);
      i += 2;
    } else {
      out[n++] = b;
    }
  }
  return out.subarray(0, n);
}

/**
 * RFC 2047 UTF-8 Base64 encoded-word(s), chunked so each encoded-word stays
 * within RFC 2047's 75-character limit (<= 45 UTF-8 bytes per word).
 */
export function encodeWord(text: string): string {
  if (!/[^\x20-\x7e]/.test(text)) return text;
  const words: string[] = [];
  let chunk = "";
  let chunkBytes = 0;
  for (const ch of text) {
    const len = utf8Encoder.encode(ch).length;
    if (chunkBytes + len > 45 && chunk) {
      words.push(`=?UTF-8?B?${toBase64(utf8Encoder.encode(chunk))}?=`);
      chunk = ch;
      chunkBytes = len;
    } else {
      chunk += ch;
      chunkBytes += len;
    }
  }
  if (chunk) words.push(`=?UTF-8?B?${toBase64(utf8Encoder.encode(chunk))}?=`);
  return words.join(" ");
}

const ENCODED_WORD_RE = /=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=/g;

/**
 * Decodes RFC 2047 `=?charset?B|Q?text?=` encoded-words into a UTF-8 string.
 * Adjacent words with the same charset have their raw bytes joined before
 * decoding so multi-byte characters split across words aren't garbled.
 */
export function decodeWords(text: string): string {
  if (!text.includes("=?")) return text;

  let out = "";
  let cursor = 0;
  let pendingCharset: string | null = null;
  let pendingChunks: Uint8Array[] = [];

  const flushPending = () => {
    if (pendingCharset !== null) {
      out += decodeCharset(concat(pendingChunks), pendingCharset);
      pendingCharset = null;
      pendingChunks = [];
    }
  };

  for (const match of text.matchAll(ENCODED_WORD_RE)) {
    const idx = match.index;
    const between = text.slice(cursor, idx);
    const charset = match[1].toLowerCase();
    const enc = match[2];
    const data = match[3];

    const bytes =
      enc === "B" || enc === "b" ? decodeBase64Lenient(data) : decodeQuotedPrintable(bytesFromByteString(data), true);

    if (pendingCharset !== null && /^[ \t]*$/.test(between)) {
      if (charset === pendingCharset) {
        pendingChunks.push(bytes);
      } else {
        flushPending();
        pendingCharset = charset;
        pendingChunks = [bytes];
      }
    } else {
      flushPending();
      out += between;
      pendingCharset = charset;
      pendingChunks = [bytes];
    }

    cursor = idx + match[0].length;
  }

  flushPending();
  return out + text.slice(cursor);
}

function byteStringFromBytes(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    out += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return out;
}

export function bytesFromByteString(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  return btoa(byteStringFromBytes(bytes));
}

export function decodeBase64Strict(text: string): Uint8Array | null {
  const clean = text.replace(/\s+/g, "");
  if (!clean || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 !== 0) return null;
  try {
    return bytesFromByteString(atob(clean));
  } catch {
    return null;
  }
}

export function decodeBase64Lenient(input: string | Uint8Array): Uint8Array {
  const raw = typeof input === "string" ? input : byteStringFromBytes(input);
  let clean = raw.replace(/[^A-Za-z0-9+/]/g, "");
  const rem = clean.length % 4;
  if (rem === 1) clean = clean.slice(0, -1);
  else if (rem === 2) clean += "==";
  else if (rem === 3) clean += "=";
  return clean ? bytesFromByteString(atob(clean)) : new Uint8Array(0);
}

export function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function rfc2822Date(date = new Date()): string {
  return date.toUTCString().replace("GMT", "+0000");
}
