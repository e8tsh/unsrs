import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  canonicalizeBodyRelaxed,
  canonicalizeBodySimple,
  dohResolveTxt,
  parseDkimTags,
  parseTxtData,
  type TxtResolver,
  verifyDkim,
} from "../src/dkim.ts";
import { TransientError } from "../src/errors.ts";
import { parseEntity } from "../src/message.ts";
import { dec, enc, NOW, resolveTxt, signedOwnerEmail, weakRsaKey, withMockFetch } from "./helpers.ts";

// Official IETF RFC 8463 Appendix A dual-signed message (Ed25519 + RSA-1024).
const RFC8463_TXT: Record<string, string[]> = {
  "brisbane._domainkey.football.example.com": ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="],
  "test._domainkey.football.example.com": [
    "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR" +
      "iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC" +
      "DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3" +
      "Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
  ],
};

const RFC8463_MESSAGE = enc(
  [
    "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;",
    " d=football.example.com; i=@football.example.com;",
    " q=dns/txt; s=brisbane; t=1528637909; h=from : to :",
    " subject : date : message-id : from : subject : date;",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;",
    " b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus",
    " Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;",
    " d=football.example.com; i=@football.example.com;",
    " q=dns/txt; s=test; t=1528637909; h=from : to : subject :",
    " date : message-id : from : subject : date;",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;",
    " b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3",
    " DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz",
    " dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=",
    "From: Joe SixPack <joe@football.example.com>",
    "To: Suzie Q <suzie@shopping.example.net>",
    "Subject: Is dinner ready?",
    "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)",
    "Message-ID: <20030712040037.46341.5F8J@football.example.com>",
    "",
    "Hi.",
    "",
    "We lost the game.  Are you hungry yet?",
    "",
    "Joe.",
    "",
  ].join("\n"),
);

const checkCount = async (raw: Uint8Array, resolver = resolveTxt) =>
  (await verifyDkim(parseEntity(raw), "mail.test", { resolveTxt: resolver, now: NOW })).length;

describe("DKIM verification", () => {
  test("verifies both Ed25519 and RSA-SHA256 signatures from official RFC 8463 Appendix A", async () => {
    const rfcResolver: TxtResolver = async (name) => RFC8463_TXT[name.toLowerCase()] ?? [];
    const verified = await verifyDkim(parseEntity(RFC8463_MESSAGE), "football.example.com", {
      resolveTxt: rfcResolver,
      now: NOW,
    });
    assert.equal(verified.length, 2);
  });

  test("matches RFC 6376 §3.4.3 simple and §3.4.4 relaxed body canonicalization vectors", () => {
    const raw = (s: string) => new TextEncoder().encode(s);
    assert.equal(dec(canonicalizeBodySimple(raw(""))), "\r\n");
    assert.equal(dec(canonicalizeBodySimple(raw("\r\n\r\n"))), "\r\n");
    assert.equal(dec(canonicalizeBodySimple(raw(" C \r\nD \t E\r\n\r\n\r\n"))), " C \r\nD \t E\r\n");
    assert.equal(dec(canonicalizeBodySimple(raw("a\nb"))), "a\r\nb\r\n");

    assert.equal(dec(canonicalizeBodyRelaxed(raw(""))), "");
    assert.equal(dec(canonicalizeBodyRelaxed(raw("  \t \r\n\r\n"))), "");
    assert.equal(dec(canonicalizeBodyRelaxed(raw(" C \r\nD \t E\r\n\r\n\r\n"))), " C\r\nD E\r\n");
    assert.equal(dec(canonicalizeBodyRelaxed(raw("a\n\nb   \t"))), "a\r\n\r\nb\r\n");
  });

  test("verifies RSA-2048 (relaxed and simple) and Ed25519 signatures", async () => {
    assert.equal(await checkCount(await signedOwnerEmail({ canon: "relaxed/relaxed" })), 1);
    assert.equal(await checkCount(await signedOwnerEmail({ canon: "simple/simple" })), 1);
    assert.equal(await checkCount(await signedOwnerEmail({ algo: "ed25519-sha256" })), 1);
  });

  test("rejects tampered body, l= tag, expired x=, weak 512-bit RSA key, and revoked key", async () => {
    const valid = await signedOwnerEmail();
    const cases: Array<[string, Uint8Array]> = [
      ["tampered body", enc(`${dec(valid)}extra`)],
      ["l= body-length tag", await signedOwnerEmail({ extraTags: "l=5" })],
      ["expired x=", await signedOwnerEmail({ extraTags: `x=${Math.floor(NOW.getTime() / 1000) - 1}` })],
      ["weak 512-bit RSA", await signedOwnerEmail({ selector: "weak", key: weakRsaKey.privateKey })],
      ["revoked p=", await signedOwnerEmail({ selector: "revoked" })],
    ];
    for (const [label, msg] of cases) {
      assert.equal(await checkCount(msg), 0, label);
    }
  });

  test("enforces DNS key t=s, t=y (testing mode), h= (hash), s= (service), and rejects malformed public keys", async () => {
    const strictMismatch = await signedOwnerEmail({ selector: "strict", extraTags: "i=user@sub.mail.test" });
    assert.equal(await checkCount(strictMismatch), 0);

    const strictMatch = await signedOwnerEmail({ selector: "strict", extraTags: "i=user@mail.test" });
    assert.equal(await checkCount(strictMatch), 1);

    const testingKey = await signedOwnerEmail({ selector: "testing" });
    assert.equal(await checkCount(testingKey), 0);

    const sha1OnlyKey = await signedOwnerEmail({ selector: "sha1only" });
    assert.equal(await checkCount(sha1OnlyKey), 0);

    const nonEmailKey = await signedOwnerEmail({ selector: "nonemail" });
    assert.equal(await checkCount(nonEmailKey), 0);

    const badPubKey = await signedOwnerEmail({ selector: "badpub" });
    assert.equal(await checkCount(badPubKey), 0);
  });

  test("continues to a second valid signature when the first hits a transient DoH error", async () => {
    const edSigned = await signedOwnerEmail({ algo: "ed25519-sha256" });
    const dual = enc(
      dec(edSigned).replace(
        "DKIM-Signature:",
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.test; s=flaky; h=from:date; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\nDKIM-Signature:",
      ),
    );
    const flaky: TxtResolver = async (name) => {
      if (name.startsWith("flaky.")) throw new TransientError("DoH 429");
      return resolveTxt(name);
    };
    assert.equal(await checkCount(dual, flaky), 1);

    const onlyFlaky = await signedOwnerEmail({ selector: "flaky" });
    await assert.rejects(() => checkCount(onlyFlaky, flaky), TransientError);
  });

  test("rejects duplicate DKIM tags, ignores Object.prototype keys, and decodes RFC 1035 TXT octal escapes", () => {
    assert.equal(parseDkimTags("v=1; v=1"), null);
    assert.ok(parseDkimTags("v=1; constructor=ok; toString=ok") !== null);
    assert.equal(parseTxtData('"v=DKIM1\\059 " "p=ABC"'), "v=DKIM1; p=ABC");
  });

  test("dohResolveTxt parses TXT answers, avoids cacheEverything, and bypasses cache on retry", async () => {
    const seenCf: Array<unknown> = [];
    let calls = 0;
    await withMockFetch(
      async (_url, init) => {
        seenCf.push((init as { cf?: unknown } | undefined)?.cf);
        calls++;
        if (calls === 1) return Response.json({ Status: 2 });
        return Response.json({
          Status: 0,
          Answer: [
            { type: 5, data: "cname.example.com." },
            { type: 16, data: '"v=DKIM1; " "p=ABC"' },
          ],
        });
      },
      async () => {
        assert.deepEqual(await dohResolveTxt("s1._domainkey.mail.test", 0), ["v=DKIM1; p=ABC"]);
        assert.equal(calls, 2);
      },
    );
    assert.equal(seenCf[0], undefined);
    assert.deepEqual(seenCf[1], { cacheTtl: 0 });
  });

  test("dohResolveTxt returns empty array on NXDOMAIN and non-retryable 4xx", async () => {
    await withMockFetch(
      async () => Response.json({ Status: 3 }),
      async () => {
        assert.deepEqual(await dohResolveTxt("missing._domainkey.mail.test", 0), []);
      },
    );

    await withMockFetch(
      async () => new Response("bad request", { status: 400 }),
      async () => {
        assert.deepEqual(await dohResolveTxt("bad._domainkey.mail.test", 0), []);
      },
    );
  });

  test("dohResolveTxt throws TransientError on persistent 429, SERVFAIL, or network errors", async () => {
    await withMockFetch(
      async () => new Response("slow down", { status: 429 }),
      async () => {
        await assert.rejects(() => dohResolveTxt("s1._domainkey.mail.test", 0), TransientError);
      },
    );

    await withMockFetch(
      async () => Response.json({ Status: 2 }),
      async () => {
        await assert.rejects(() => dohResolveTxt("s1._domainkey.mail.test", 0), TransientError);
      },
    );

    await withMockFetch(
      async () => {
        throw new Error("dns timeout");
      },
      async () => {
        await assert.rejects(() => dohResolveTxt("s1._domainkey.mail.test", 0), TransientError);
      },
    );
  });
});
