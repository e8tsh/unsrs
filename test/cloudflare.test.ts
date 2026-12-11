import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { cloudflareBlock, parseAuthenticationResults, trustedResults, trustedSpamScore } from "../src/cloudflare.ts";
import { parseEntity } from "../src/message.ts";
import { enc } from "./helpers.ts";

describe("Cloudflare header trust & RFC 8601 parsing", () => {
  test("rejects RFC 8601 quoted-string and escaped-comment injection", () => {
    const injected =
      'mx.cloudflare.net; spf=fail (domain of "x\\); dkim=pass header.d=mail.test; x"@evil.com) ' +
      'smtp.mailfrom="x;dkim=pass header.d=mail.test;x"@evil.com';
    const parsed = parseAuthenticationResults(injected);
    assert.ok(parsed);
    assert.equal(parsed.results.length, 1);
    assert.equal(parsed.results[0].result, "fail");
    assert.equal(parseAuthenticationResults("mx.cloudflare.net; spf=pass ) ; dkim=pass"), null);
    assert.ok(parseAuthenticationResults("mx.cloudflare.net; spf=pass constructor=1") !== null);
  });

  test("tolerates Return-Path prepended above Cloudflare Received", () => {
    const msg = parseEntity(
      enc(
        [
          "Return-Path: <owner@mail.test>",
          "Received: from mx.outlook.com by cloudflare-email.net",
          "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=owner@mail.test",
          "Received: by mx.outlook.com",
          "",
          "Hi",
        ].join("\n"),
      ),
    );
    assert.ok(cloudflareBlock(msg.headers));
    assert.equal(trustedResults(msg.headers)?.[0].result, "pass");
  });

  test("fails closed when topmost Authentication-Results is unparseable even with no second Received line", () => {
    const msg = parseEntity(
      enc(
        [
          "Received: from direct-sender.test by cloudflare-email.net",
          "Authentication-Results: mx.cloudflare.net; spf=fail (unclosed comment",
          "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=owner@mail.test",
          "From: owner@mail.test",
          "",
          "Hi",
        ].join("\n"),
      ),
    );
    assert.equal(trustedResults(msg.headers), null);
  });

  test("uses only the topmost X-CF-SpamH-Score when no second Received line is present", () => {
    const msg = parseEntity(
      enc(
        [
          "Received: from direct-sender.test by cloudflare-email.net",
          "X-CF-SpamH-Score: 9.0",
          "X-CF-SpamH-Score: 0",
          "From: spammer@evil.test",
          "",
          "Hi",
        ].join("\n"),
      ),
    );
    assert.equal(trustedSpamScore(msg.headers), 9);
  });
});
