import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { prepareInbound } from "../src/inbound.ts";
import { decodeWords, getAll, getLast, parseEntity } from "../src/message.ts";
import { config, enc } from "./helpers.ts";

describe("inbound rewriting", () => {
  test("tags [spam] above threshold and [unverified] on DMARC fail", () => {
    const spamCfg = { ...config, spamThreshold: 5 };
    const spamMail = enc(
      [
        "Received: from mx.ext.test by cloudflare-email.net",
        "Authentication-Results: mx.cloudflare.net; dmarc=fail header.from=ext.test",
        "X-CF-SpamH-Score: 6.2",
        "Received: by mx.ext.test",
        "From: a@ext.test",
        "To: me@owner.dev",
        "Subject: Offer",
        "",
        "Hi",
      ].join("\n"),
    );
    const spamRes = prepareInbound(spamMail, "a@ext.test", spamCfg);
    assert.ok("message" in spamRes);
    assert.equal(getLast(parseEntity(spamRes.message).headers, "subject"), "[spam] Offer");

    const unverifiedRes = prepareInbound(spamMail, "a@ext.test", config);
    assert.ok("message" in unverifiedRes);
    assert.equal(getLast(parseEntity(unverifiedRes.message).headers, "subject"), "[unverified] Offer");
  });

  test("tags spoofed dmarc=none mail as [unverified] while leaving aligned SPF/DKIM and dmarc=pass untagged", () => {
    const make = (authResults: string) =>
      enc(
        [
          "Received: from mx.ext.test by cloudflare-email.net",
          `Authentication-Results: mx.cloudflare.net; ${authResults}`,
          "Received: by mx.ext.test",
          "From: Alice <alice@ext.test>",
          "To: me@owner.dev",
          "Subject: Hello",
          "",
          "Hi",
        ].join("\n"),
      );

    const subjectOf = (raw: Uint8Array) => {
      const res = prepareInbound(raw, "alice@ext.test", config);
      assert.ok("message" in res);
      return getLast(parseEntity(res.message).headers, "subject");
    };

    assert.equal(subjectOf(make("dmarc=pass header.from=ext.test")), "Hello");
    assert.equal(subjectOf(make("dmarc=none; dkim=pass header.d=ext.test")), "Hello");
    assert.equal(subjectOf(make("dmarc=none; spf=pass smtp.mailfrom=b@mail.ext.test")), "Hello");
    assert.equal(subjectOf(make("dmarc=none; dkim=pass header.d=attacker.com")), "[unverified] Hello");
    assert.equal(subjectOf(make("dmarc=none; spf=softfail smtp.mailfrom=alice@ext.test")), "[unverified] Hello");
  });

  test("ignores a forged lower X-CF-SpamH-Score when no second Received line is present", () => {
    const spamCfg = { ...config, spamThreshold: 5 };
    const forged = enc(
      [
        "Received: from direct-spammer.test by cloudflare-email.net",
        "X-CF-SpamH-Score: 9.0",
        "From: spammer@evil.test",
        "To: me@owner.dev",
        "Subject: Buy now",
        "X-CF-SpamH-Score: 0",
        "",
        "Hi",
      ].join("\n"),
    );
    const res = prepareInbound(forged, "spammer@evil.test", spamCfg);
    assert.ok("message" in res);
    assert.equal(getLast(parseEntity(res.message).headers, "subject"), "[spam] Buy now");
  });

  test("omits own-domain Reply-To so replying falls back to sender instead of looping", () => {
    const mail = enc("From: Alice <alice@ext.test>\nReply-To: me@owner.dev\nTo: me@owner.dev\nSubject: Hi\n\nBody");
    const res = prepareInbound(mail, "alice@ext.test", config);
    assert.ok("message" in res);
    assert.equal(getLast(parseEntity(res.message).headers, "reply-to"), "Alice <alice@ext.test.r.owner.dev>");
  });

  test("falls back to sender when Reply-To contains a malformed own-domain lookalike", () => {
    const mail = enc(
      "From: =?UTF-8?B?w4lyaWM=?= <eric@ext.test>\nReply-To: <attacker@evil.com, me@owner.dev>\nTo: me@owner.dev\nSubject: Hi\n\nBody",
    );
    const res = prepareInbound(mail, "eric@ext.test", config);
    assert.ok("message" in res);
    const hdrs = parseEntity(res.message).headers;
    assert.equal(getLast(hdrs, "reply-to"), "=?UTF-8?B?w4lyaWM=?= <eric@ext.test.r.owner.dev>");
    const fromVal = getLast(hdrs, "from") ?? "";
    assert.equal(fromVal, "=?UTF-8?B?w4lyaWM=?= <r+eric=ext.test@owner.dev>");
    assert.equal(decodeWords(fromVal.replace(/ <.*>$/, "")), "Éric");
    assert.equal(res.from, "r+eric=ext.test@owner.dev");
    assert.equal(getLast(hdrs, "to"), "Owner <owner@mail.test>");
  });

  test("truncates huge References preserving thread root and latest Message-ID", () => {
    const refs = Array.from({ length: 500 }, (_, i) => `<id-${i}@ext.test>`).join(" ");
    const mail = enc(
      [
        "From: list@ext.test",
        "To: me@owner.dev",
        "Message-ID: <latest@ext.test>",
        `References: ${refs}`,
        "",
        "Hi",
      ].join("\n"),
    );
    const res = prepareInbound(mail, "list@ext.test", config);
    assert.ok("message" in res);
    const outRefs = getLast(parseEntity(res.message).headers, "references") ?? "";
    assert.ok(outRefs.length <= 1900);
    assert.ok(outRefs.startsWith("<id-0@ext.test> "));
    assert.ok(outRefs.endsWith("<latest@ext.test>"));
  });

  test("keeps HTTPS List-Unsubscribe + valid One-Click post and deduplicates copied headers", () => {
    const mail = enc(
      [
        "From: list@ext.test",
        "To: me@owner.dev",
        "List-Unsubscribe: <mailto:u@ext.test>, <https:bad>, <https://ext.test/unsub>",
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
        "Date: Thu, 10 Dec 2026 10:00:00 +0000",
        "Date: Thu, 10 Dec 2026 11:00:00 +0000",
        "X-Unsrs: other-user.dev",
        "",
        "Hi",
      ].join("\n"),
    );
    const res = prepareInbound(mail, "list@ext.test", config);
    assert.ok("message" in res);
    const hdrs = parseEntity(res.message).headers;
    assert.equal(getLast(hdrs, "list-unsubscribe"), "<https://ext.test/unsub>");
    assert.equal(getLast(hdrs, "list-unsubscribe-post"), "List-Unsubscribe=One-Click");
    assert.equal(getAll(hdrs, "date").length, 1);
    assert.equal(getLast(hdrs, "x-unsrs"), "owner.dev");
  });

  test("drops loops from own X-Unsrs and envelopeFrom === INBOX", () => {
    const ownRelay = enc("From: a@ext.test\nTo: me@owner.dev\nX-Unsrs: owner.dev\n\nHi");
    assert.deepEqual(prepareInbound(ownRelay, "a@ext.test", config), { drop: "already relayed" });

    const envLoop = enc("From: a@ext.test\nTo: me@owner.dev\n\nHi");
    assert.deepEqual(prepareInbound(envLoop, "owner@mail.test", config), { drop: "sent by the owner" });
  });

  test("truncates long sender names and falls back to ADDRESS when sender relay exceeds 64 chars", () => {
    const longSender = `${"a".repeat(55)}@ext.test`;
    const mail = enc(`From: ${"A".repeat(90)} <${longSender}>\nTo: me@owner.dev\nSubject: Hi\n\nBody`);
    const res = prepareInbound(mail, longSender, config);
    assert.ok("message" in res);
    assert.equal(res.from, "me@owner.dev");
    const from = getLast(parseEntity(res.message).headers, "from") ?? "";
    assert.equal(from, `${"A".repeat(80)} <me@owner.dev>`);
  });

  test("rewrites own To addresses to INBOX so Reply All omits self while preserving catch-all alias names", () => {
    const catchAllMail = enc(
      "From: Alice <alice@ext.test>\nTo: shop@owner.dev, Bob <bob@ext.test>\nCc: me@owner.dev\n\nHi",
    );
    const res = prepareInbound(catchAllMail, "alice@ext.test", { ...config, catchAll: true });
    assert.ok("message" in res);
    const hdrs = parseEntity(res.message).headers;
    assert.equal(getLast(hdrs, "to"), '"shop@owner.dev" <owner@mail.test>, Bob <bob@ext.test.r.owner.dev>');
    assert.equal(getLast(hdrs, "cc"), "Owner <owner@mail.test>");
  });

  test("adds an RFC 2822 Date header when inbound mail omits Date", () => {
    const mail = enc("From: Alice <alice@ext.test>\nTo: me@owner.dev\nSubject: No date\n\nBody");
    const res = prepareInbound(mail, "alice@ext.test", config);
    assert.ok("message" in res);
    const date = getLast(parseEntity(res.message).headers, "date");
    assert.ok(date && !Number.isNaN(Date.parse(date)));
  });

  test("preserves top-level Content-Disposition and Content-ID on single-attachment mail", () => {
    const mail = enc(
      [
        "From: Alice <alice@ext.test>",
        "To: me@owner.dev",
        "Content-Type: application/pdf",
        'Content-Disposition: attachment; filename="x.pdf"',
        "Content-ID: <pdf-1@ext.test>",
        "",
        "PDFDATA",
      ].join("\n"),
    );
    const res = prepareInbound(mail, "alice@ext.test", config);
    assert.ok("message" in res);
    const hdrs = parseEntity(res.message).headers;
    assert.equal(getLast(hdrs, "content-disposition"), 'attachment; filename="x.pdf"');
    assert.equal(getLast(hdrs, "content-id"), "<pdf-1@ext.test>");
  });

  test("drops colleague mail under catchAll and marks it unreplyable by default", () => {
    const colleague = enc("From: colleague@owner.dev\nTo: me@owner.dev\n\nHi");
    assert.deepEqual(prepareInbound(colleague, "colleague@owner.dev", { ...config, catchAll: true }), {
      drop: "sent by the owner",
    });

    const res = prepareInbound(colleague, "colleague@owner.dev", config);
    assert.ok("message" in res);
    assert.equal(getLast(parseEntity(res.message).headers, "reply-to"), "unreplyable@owner.dev");
  });
});
