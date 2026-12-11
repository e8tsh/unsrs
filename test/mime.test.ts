import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { decodeBase64Lenient, getLast, parseEntity } from "../src/message.ts";
import { editBody } from "../src/mime.ts";
import { dec, enc } from "./helpers.ts";

describe("MIME body editing", () => {
  test("handles quoted-printable trailing-space soft breaks and adds MIME-Version on non-MIME text", () => {
    const qp = parseEntity(
      enc("Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\nHi a.=   \nb"),
    );
    const edited = editBody(qp, (t) => t.replace("a.b", "ok"));
    assert.equal(getLast(edited.headers, "mime-version"), "1.0");
    assert.equal(dec(decodeBase64Lenient(edited.body)), "Hi ok");
  });

  test("preserves nested multipart boundaries sharing a prefix", () => {
    const nested = parseEntity(
      enc(
        [
          'Content-Type: multipart/mixed; boundary="b"',
          "",
          "--b",
          'Content-Type: multipart/alternative; boundary="b-inner"',
          "",
          "--b-inner",
          "Content-Type: text/plain; charset=utf-8",
          "",
          "replace-me",
          "--b-inner--",
          "--b--",
          "",
        ].join("\n"),
      ),
    );
    const edited = dec(editBody(nested, (t) => t.replace("replace-me", "done")).body);
    assert.match(edited, /--b-inner\r\n/);
    assert.match(edited, /--b-inner--\r\n--b--/);
  });

  test("does not treat Object.prototype keys like Content-Type: constructor as text", () => {
    const weird = parseEntity(enc("Content-Type: constructor\n\nsecret-payload"));
    const edited = editBody(weird, (t) => t.replace("secret", "scrubbed"));
    assert.equal(edited, weird);
    assert.equal(dec(edited.body), "secret-payload");
  });

  test("edits multipart parts even when the closing boundary is missing", () => {
    const unclosed = parseEntity(
      enc(
        [
          'Content-Type: multipart/mixed; boundary="b"',
          "",
          "--b",
          "Content-Type: text/plain; charset=utf-8",
          "",
          "replace-me",
        ].join("\n"),
      ),
    );
    const edited = dec(editBody(unclosed, (t) => t.replace("replace-me", "done")).body);
    assert.match(edited, /Content-Transfer-Encoding: base64/);
    assert.match(edited, /ZG9uZQ==/);
  });

  test("stops recursing past MAX_MIME_DEPTH without throwing", () => {
    let raw = "Content-Type: text/plain; charset=utf-8\n\nsecret";
    for (let i = 0; i < 20; i++) {
      raw = `Content-Type: message/rfc822\n\n${raw}`;
    }
    const entity = parseEntity(enc(raw));
    const edited = editBody(entity, (t) => t.replace("secret", "scrubbed"));
    assert.equal(edited, entity);
  });
});
