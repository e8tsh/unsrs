import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  decodeBase64Lenient,
  decodeCharset,
  decodeWords,
  encodeWord,
  getLast,
  header,
  parseEntity,
} from "../src/message.ts";
import { dec, enc } from "./helpers.ts";

describe("message codecs and headers", () => {
  test("base64 text decoding never drops trailing 1-2 bytes", () => {
    assert.equal(dec(decodeBase64Lenient("QQ==")), "A");
    assert.equal(dec(decodeBase64Lenient("SGk=")), "Hi");
    assert.equal(dec(decodeBase64Lenient("QUJD")), "ABC");
  });

  test("decodeWords joins adjacent same-charset encoded-words before decoding split UTF-8 characters", () => {
    assert.equal(decodeWords("=?UTF-8?Q?caf=C3?= =?UTF-8?Q?=A9?="), "café");
    assert.equal(decodeWords("=?UTF-8?Q?Caf=C3=A9_du_Monde?="), "Café du Monde");
  });

  test("encodeWord keeps every encoded-word <= 75 chars and round-trips", () => {
    const text = "Éric Müller — ".repeat(6).trim();
    const encoded = encodeWord(text);
    for (const word of encoded.split(" ")) assert.ok(word.length <= 75);
    assert.equal(decodeWords(encoded), text);
  });

  test("decodeCharset falls back to windows-1252 for undeclared Latin-1 and unknown charset labels", () => {
    const latin1Cafe = new Uint8Array([0x63, 0x61, 0x66, 0xe9]); // "café" in ISO-8859-1 / windows-1252
    assert.equal(decodeCharset(latin1Cafe), "café");
    assert.equal(decodeCharset(latin1Cafe, "x-nonexistent-charset"), "café");
  });

  test("parseEntity ignores colonless lines without gluing their continuation lines onto the previous header", () => {
    const parsed = parseEntity(
      enc("Subject: Real\nmalformed line without colon\n  glued continuation\nFrom: a@b.com\n\nBody"),
    );
    assert.equal(getLast(parsed.headers, "subject"), "Real");
    assert.equal(getLast(parsed.headers, "from"), "a@b.com");
  });

  test("header folds long References under 78 chars without splitting unbroken URLs", () => {
    const refs = Array.from({ length: 80 }, (_, i) => `<id-${i}@example.com>`).join(" ");
    for (const line of header("References", refs).split("\r\n")) assert.ok(line.length <= 78);

    const longUrl = `<https://example.com/${"a".repeat(1020)}>`;
    assert.equal(header("List-Unsubscribe", longUrl), `List-Unsubscribe: ${longUrl}`);
  });

  test("header strips CR/LF and omits trailing space on empty values", () => {
    assert.equal(header("Subject", ""), "Subject:");
    assert.equal(header("X-Test", "a\rb\nc"), "X-Test: a b c");
  });
});
