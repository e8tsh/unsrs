import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { loadConfig } from "../src/config.ts";
import { decodeBase64Lenient, decodeWords, encodeWord, getLast, parseEntity, toBase64 } from "../src/message.ts";
import { prepareOutbound } from "../src/outbound.ts";
import { config, dec, enc } from "./helpers.ts";

const scrubCfg = loadConfig({ ADDRESS: "me$1@owner.dev", INBOX: "you@gmail.com", NAME: "Owner" });

describe("outbound rewriting and scrubbing", () => {
  test("deduplicates relay recipients and flags exposed direct addresses", () => {
    const raw = enc(
      [
        "From: you@gmail.com",
        "To: x@owner.dev.r.owner.dev, alice@a.com.r.owner.dev, Alice <alice@a.com.r.owner.dev>, direct@ext.test",
        "Cc: alice@a.com.r.owner.dev, bob@b.com.r.owner.dev",
        "Subject: Hi",
        "",
        "Body",
      ].join("\n"),
    );

    const out = prepareOutbound(parseEntity(raw), "alice@a.com.r.owner.dev", scrubCfg);
    assert.ok(out);
    assert.equal(out.first, true);
    assert.equal(out.bcc, false);
    assert.deepEqual(out.exposed, ["direct@ext.test"]);
    assert.deepEqual(
      out.to.map((m) => m.address),
      ["alice@a.com"],
    );
    assert.deepEqual(
      out.cc.map((m) => m.address),
      ["bob@b.com"],
    );
  });

  test("scrubs INBOX in RFC 2047 encoded Subject and plain text without mangling lookalikes or $1", () => {
    const encSubject = encodeWord("Café — write you@gmail.com or foo@.r.owner.dev");
    const raw = enc(
      [
        "From: you@gmail.com",
        "To: alice@a.com.r.owner.dev",
        `Subject: ${encSubject}`,
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Keep acme@gmail.com and you@gmail.com.br, scrub you@gmail.com!",
      ].join("\n"),
    );

    const out = prepareOutbound(parseEntity(raw), "alice@a.com.r.owner.dev", scrubCfg);
    assert.ok(out);
    const outEntity = parseEntity(out.buildMessage());
    assert.equal(
      decodeWords(getLast(outEntity.headers, "subject") ?? ""),
      "Café — write me$1@owner.dev or foo@.r.owner.dev",
    );
    assert.equal(
      dec(decodeBase64Lenient(outEntity.body)),
      "Keep acme@gmail.com and you@gmail.com.br, scrub me$1@owner.dev!",
    );
  });

  test("scrubs HTML entities, calendar invites, and embedded message/rfc822 parts", () => {
    const raw = enc(
      [
        "From: you@gmail.com",
        "To: alice@a.com.r.owner.dev",
        'Content-Type: multipart/mixed; boundary="b"',
        "",
        "--b",
        "Content-Type: text/html; charset=utf-8",
        "Content-Transfer-Encoding: base64",
        "",
        toBase64(new TextEncoder().encode('<a href="mailto:you%40gmail.com">you&#64;gmail.com</a>')),
        "--b",
        "Content-Type: text/calendar; charset=utf-8",
        "Content-Disposition: attachment",
        "",
        "ORGANIZER:mailto:you@gmail.com",
        "--b",
        "Content-Type: message/rfc822",
        "",
        "From: you@gmail.com",
        "Subject: Fwd",
        "",
        "Inner body you@gmail.com",
        "--b--",
        "",
      ].join("\n"),
    );

    const out = prepareOutbound(parseEntity(raw), "alice@a.com.r.owner.dev", scrubCfg);
    assert.ok(out);
    const outStr = dec(out.buildMessage());
    assert.doesNotMatch(outStr, /you@gmail\.com/i);
    assert.doesNotMatch(outStr, /you%40gmail\.com|you&#64;gmail\.com/i);
  });

  test("preserves top-level Content-Disposition, Content-ID, and Content-Language", () => {
    const raw = enc(
      [
        "From: owner@mail.test",
        "To: alice@a.com.r.owner.dev",
        "Content-Type: application/pdf",
        'Content-Disposition: attachment; filename="report.pdf"',
        "Content-ID: <pdf-1@mail.test>",
        "Content-Language: en-US",
        "",
        "PDFDATA",
      ].join("\n"),
    );
    const out = prepareOutbound(parseEntity(raw), "alice@a.com.r.owner.dev", config);
    assert.ok(out);
    const hdrs = parseEntity(out.buildMessage()).headers;
    assert.equal(getLast(hdrs, "content-disposition"), 'attachment; filename="report.pdf"');
    assert.equal(getLast(hdrs, "content-id"), "<pdf-1@mail.test>");
    assert.equal(getLast(hdrs, "content-language"), "en-US");
  });

  test("marks later relay copies as first=false and unlisted recipients as bcc=true", () => {
    const raw = enc("From: owner@mail.test\nTo: alice@a.com.r.owner.dev\nCc: bob@b.com.r.owner.dev\n\nHi");
    const second = prepareOutbound(parseEntity(raw), "bob@b.com.r.owner.dev", config);
    assert.ok(second);
    assert.equal(second.first, false);
    assert.equal(second.bcc, false);

    const bcc = prepareOutbound(parseEntity(raw), "carol@c.com.r.owner.dev", config);
    assert.ok(bcc);
    assert.equal(bcc.first, false);
    assert.equal(bcc.bcc, true);
  });

  test("scrubs HTML with a 200 KB inline base64 data URI and long dotted runs in linear time", () => {
    const bigDataUri = `data:image/png;base64,${"A+/=".repeat(50_000)}`;
    const dottedRun = `a@${"b.".repeat(50_000)}c`;
    const html = `<img src="${bigDataUri}"><p>${dottedRun}</p><p>reply to alice@a.com.r.owner.dev</p>`;
    const raw = enc(
      ["From: owner@mail.test", "To: alice@a.com.r.owner.dev", "Content-Type: text/html; charset=utf-8", "", html].join(
        "\n",
      ),
    );

    const start = performance.now();
    const out = prepareOutbound(parseEntity(raw), "alice@a.com.r.owner.dev", config);
    assert.ok(out);
    const message = out.buildMessage();
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 2000, `expected < 2000ms, took ${elapsedMs.toFixed(1)}ms`);
    const decoded = dec(decodeBase64Lenient(parseEntity(message).body));
    assert.match(decoded, /reply to alice@a\.com<\/p>/);
    assert.doesNotMatch(decoded, /alice@a\.com\.r\.owner\.dev/);
  });

  test("scrubs Outlook-style quoted sender relays and INBOX back to real addresses", () => {
    const html =
      '<p>From: Alice &lt;<a href="mailto:r%2Balice%3Da.com%40owner.dev">r+alice=a.com@owner.dev</a>&gt;</p>' +
      '<p>To: Owner &lt;<a href="mailto:owner@mail.test">owner@mail.test</a>&gt;</p>';
    const raw = enc(
      ["From: owner@mail.test", "To: alice@a.com.r.owner.dev", "Content-Type: text/html; charset=utf-8", "", html].join(
        "\n",
      ),
    );

    const out = prepareOutbound(parseEntity(raw), "alice@a.com.r.owner.dev", config);
    assert.ok(out);
    const decoded = dec(decodeBase64Lenient(parseEntity(out.buildMessage()).body));
    assert.equal(
      decoded,
      '<p>From: Alice &lt;<a href="mailto:alice@a.com">alice@a.com</a>&gt;</p>' +
        '<p>To: Owner &lt;<a href="mailto:me@owner.dev">me@owner.dev</a>&gt;</p>',
    );
  });

  test("strips private INBOX-domain Message-IDs from In-Reply-To and References when emailing outside", () => {
    const raw = enc(
      [
        "From: owner@mail.test",
        "To: alice@a.com.r.owner.dev",
        "In-Reply-To: <own-1@mail.test>",
        "References: <alice-0@a.com> <own-1@mail.test> <gmail-2@mail.gmail.com>",
        "Subject: Follow-up",
        "",
        "Hi",
      ].join("\n"),
    );

    const out = prepareOutbound(parseEntity(raw), "alice@a.com.r.owner.dev", config);
    assert.ok(out);
    const hdrs = parseEntity(out.buildMessage()).headers;
    assert.equal(getLast(hdrs, "in-reply-to"), undefined);
    assert.equal(getLast(hdrs, "references"), "<alice-0@a.com> <gmail-2@mail.gmail.com>");

    const sameDomain = prepareOutbound(
      parseEntity(
        enc(
          [
            "From: owner@mail.test",
            "To: peer@mail.test.r.owner.dev",
            "In-Reply-To: <peer-1@mail.test>",
            "Subject: Hi",
            "",
            "Body",
          ].join("\n"),
        ),
      ),
      "peer@mail.test.r.owner.dev",
      config,
    );
    assert.ok(sameDomain);
    assert.equal(getLast(parseEntity(sameDomain.buildMessage()).headers, "in-reply-to"), "<peer-1@mail.test>");
  });
});
