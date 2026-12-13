import type { Attachment } from "postal-mime";
import { DeliveryError } from "./errors.ts";
import { decodeBase64Lenient, toBase64, utf8Encoder } from "./message.ts";

export function editCalendar(text: string, edit: (line: string) => string): string {
  // A folded address may straddle physical lines. Leave untouched properties
  // (including their original folding) alone.
  return text.replace(/^[^\r\n]+(?:\r?\n[ \t][^\r\n]*)*/gm, (physical) => {
    const line = physical.replace(/\r?\n[ \t]/g, "");
    const changed = edit(line);
    if (changed === line) return physical;
    if (/^UID[:;]/i.test(line)) {
      // Changing an event identifier would create a different event on updates.
      throw new DeliveryError("private_calendar_uid", "calendar identifier contains a private address");
    }
    return fold(changed);
  });
}

// RFC 5545 section 3.1 counts UTF-8 octets, including continuation whitespace.
function fold(line: string): string {
  const bytes = utf8Encoder.encode(line);
  if (bytes.length <= 75) return line;
  const decoder = new TextDecoder();
  const lines = [];
  let start = 0;
  while (start < bytes.length) {
    let end = Math.min(start + (start ? 74 : 75), bytes.length);
    while (end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
    lines.push(decoder.decode(bytes.subarray(start, end)));
    start = end;
  }
  return lines.join("\r\n ");
}

export function prepareAttachment(part: Attachment) {
  const content = String(part.content);
  const type = part.mimeType;
  if (type !== "text/calendar" && type !== "application/ics") {
    return { name: part.filename ?? "attachment", type, content };
  }
  // PostalMime emits decoded UTF-8 with LF and stores the MIME method separately.
  const text = new TextDecoder().decode(decodeBase64Lenient(content)).replace(/\r?\n/g, "\r\n");
  const method = /^METHOD:([a-z-]+)$/im.exec(text.replace(/\r\n[ \t]/g, ""))?.[1].toUpperCase();
  const parameter = method && method === part.method && method.length <= 32 ? `; method=${method}` : "";
  return {
    name: part.filename || "invite.ics",
    type: `${type}${parameter}; charset=utf-8`,
    content: toBase64(utf8Encoder.encode(text)),
  };
}
