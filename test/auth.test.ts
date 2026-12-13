import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type VerifyOptions, verifyOwner } from "../src/auth.ts";
import { parseEntity } from "../src/message.ts";
import { config, dec, enc, NOW, resolveTxt, signedOwnerEmail } from "./helpers.ts";

const checkOwner = (
  raw: Uint8Array,
  to = "alice@example.com.r.owner.dev",
  from = "owner@mail.test",
  extra: Partial<VerifyOptions> = {},
) => verifyOwner(parseEntity(raw), { from, to }, config.inbox, config.relay, { resolveTxt, now: NOW, ...extra });

describe("owner verification", () => {
  test("accepts a Gmail-style reply via signed-recipient when SPF passes for INBOX", async () => {
    const msg = await signedOwnerEmail();
    assert.deepEqual(await checkOwner(msg), { ok: true, via: "signed-recipient" });
  });

  test("rejects a direct recipient resubmitting a signed copy to a listed relay address", async () => {
    // You wrote to a relay address and bob@ext.test directly; bob replays his DKIM-valid copy.
    const replayed = await signedOwnerEmail({
      to: "alice@example.com.r.owner.dev, bob@ext.test",
      spfMailFrom: "bob@ext.test",
    });
    const expected = { ok: false, reason: "spf did not pass for the inbox" };
    assert.deepEqual(await checkOwner(replayed, "alice@example.com.r.owner.dev", "bob@ext.test"), expected);
    assert.deepEqual(
      await checkOwner(replayed, "alice@example.com.r.owner.dev", "bob@ext.test", { requireSignedTo: true }),
      expected,
    );

    const noResults = await signedOwnerEmail({ prefixHeaders: [] });
    assert.deepEqual(await checkOwner(noResults), expected);
    const spfFail = await signedOwnerEmail({ spf: false });
    assert.deepEqual(await checkOwner(spfFail), expected);
    const forgedEnvelope = await signedOwnerEmail();
    assert.deepEqual(await checkOwner(forgedEnvelope, "alice@example.com.r.owner.dev", "bob@ext.test"), expected);
  });

  test("rejects spoofed, multi-mailbox, and group-syntax From headers", async () => {
    for (const badFrom of [
      "<attacker@mail.test> (<owner@mail.test>)",
      "(<owner@mail.test>) attacker@mail.test",
      'owner@mail.test, "a b"@mail.test',
      "attacker@mail.test: owner@mail.test;",
    ]) {
      const verdict = await checkOwner(await signedOwnerEmail({ from: badFrom }));
      assert.equal(verdict.ok, false, badFrom);
    }
  });

  test("rejects SPF fallback when signed To contains an unparseable quoted local part", async () => {
    const quotedExternal = await signedOwnerEmail({ to: '"a b"@evil.com' });
    assert.equal((await checkOwner(quotedExternal, "victim@target.com.r.owner.dev")).ok, false);
  });

  test("rejects SPF fallback when signed To contains a direct external address", async () => {
    const directGmail = await signedOwnerEmail({ to: "attacker@evil.com" });
    assert.equal((await checkOwner(directGmail, "victim@target.com.r.owner.dev")).ok, false);
  });

  test("accepts Gmail Bcc via SPF when signed To holds only relay addresses", async () => {
    const bccWithRelayTo = await signedOwnerEmail({ to: "bob@other.com.r.owner.dev" });
    assert.deepEqual(await checkOwner(bccWithRelayTo, "dave@example.com.r.owner.dev"), { ok: true, via: "spf" });
  });

  test("rejects SPF fallback on mismatched envelope.from or smtp.mailfrom", async () => {
    const bcc = await signedOwnerEmail({ to: null });
    assert.equal((await checkOwner(bcc, "dave@example.com.r.owner.dev", "x@evil.test")).ok, false);

    const wrongMailFrom = await signedOwnerEmail({ to: null, spfMailFrom: "other@mail.test" });
    assert.equal((await checkOwner(wrongMailFrom, "dave@example.com.r.owner.dev")).ok, false);
  });

  test("rejects SPF fallback when Authentication-Results is spoofed or top header fails to parse", async () => {
    const nonCfReceived = await signedOwnerEmail({
      to: null,
      prefixHeaders: [
        "Received: from mx.evil.test by mx.not-cloudflare.test",
        "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=owner@mail.test",
      ],
    });
    assert.equal((await checkOwner(nonCfReceived, "dave@example.com.r.owner.dev")).ok, false);

    // Direct connection to Cloudflare (no second Received line) with unparseable top AR + forged lower AR.
    const forgedLowerAr = await signedOwnerEmail({
      to: null,
      prefixHeaders: [
        "Received: from direct-attacker.test by cloudflare-email.net",
        "Authentication-Results: mx.cloudflare.net; spf=fail (malformed",
        "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=owner@mail.test",
      ],
    });
    assert.equal((await checkOwner(forgedLowerAr, "dave@example.com.r.owner.dev")).ok, false);
  });

  test("enforces 10-minute past and 5-minute future Date windows without an unauthenticated oracle", async () => {
    const expired = await signedOwnerEmail({ date: "Thu, 10 Dec 2026 11:45:00 +0000" });
    const vExpired = await checkOwner(expired);
    assert.equal(vExpired.ok, false);
    if (!vExpired.ok) assert.equal(vExpired.smtpReject, "message too old");

    const future = await signedOwnerEmail({ date: "Thu, 10 Dec 2026 12:10:00 +0000" });
    const vFuture = await checkOwner(future);
    assert.equal(vFuture.ok, false);
    if (!vFuture.ok) assert.equal(vFuture.smtpReject, undefined);

    const unsignedExpired = enc(
      "From: owner@mail.test\nTo: alice@example.com.r.owner.dev\nDate: Thu, 10 Dec 2026 10:00:00 +0000\n\nHi",
    );
    const vUnsigned = await checkOwner(unsignedExpired, "alice@example.com.r.owner.dev", "x@evil.test");
    assert.equal(vUnsigned.ok, false);
    if (!vUnsigned.ok) assert.equal(vUnsigned.smtpReject, undefined);
  });

  test("rejects an unparseable signed Date header", async () => {
    const badDate = await signedOwnerEmail({ date: "not-a-real-date" });
    const verdict = await checkOwner(badDate);
    assert.deepEqual(verdict, { ok: false, reason: "missing or invalid date header" });
  });

  test("rejects unsigned Cc injection on signed-To messages", async () => {
    const noCcSigned = await signedOwnerEmail({ signed: ["from", "to", "date", "subject"], spf: false });
    const injectedCc = enc(dec(noCcSigned).replace("Subject:", "Cc: victim@target.com.r.owner.dev\nSubject:"));
    assert.equal((await checkOwner(injectedCc)).ok, false);
  });

  test("rejects prepended duplicate single-instance headers", async () => {
    const valid = await signedOwnerEmail();
    const dupSubject = enc(dec(valid).replace("From:", "Subject: Forged\nFrom:"));
    assert.equal((await checkOwner(dupSubject)).ok, false);
  });

  test("accepts Outlook unsigned-To via SPF fallback and blocks it under requireSignedTo", async () => {
    const outlook = await signedOwnerEmail({
      signed: ["from", "date", "subject", "message-id"],
      prefixHeaders: [
        "Return-Path: <owner@mail.test>",
        "Received: from mx.outlook.com by cloudflare-email.net",
        "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=owner@mail.test",
        "Received: by mx.outlook.com",
      ],
    });
    assert.deepEqual(await checkOwner(outlook), { ok: true, via: "spf" });
    assert.equal(
      (await checkOwner(outlook, "alice@example.com.r.owner.dev", "owner@mail.test", { requireSignedTo: true })).ok,
      false,
    );
  });
});
