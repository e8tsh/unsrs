import assert from "node:assert/strict";
import { describe, type TestContext, test } from "node:test";
import type { Env } from "../src/config.ts";
import { TransientError } from "../src/errors.ts";
import { type EmailContext, type IncomingEmail, runEmail } from "../src/worker.ts";
import { dec, enc, NOW, resolveTxt, signedOwnerEmail, withMockFetch } from "./helpers.ts";

function makeMessage(from: string, to: string, bytes: Uint8Array): { message: IncomingEmail; rejected: string[] } {
  const rejected: string[] = [];
  const raw = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
  return {
    rejected,
    message: {
      from,
      to,
      raw,
      setReject(reason) {
        rejected.push(reason);
      },
    },
  };
}

function makeContext(): { ctx: EmailContext; drain: () => Promise<void> } {
  const pending: Promise<unknown>[] = [];
  return {
    ctx: {
      waitUntil(p) {
        pending.push(p);
      },
    },
    async drain() {
      await Promise.all(pending);
    },
  };
}

function captureLogs(t: TestContext): Array<Record<string, string>> {
  const entries: Array<Record<string, string>> = [];
  t.mock.method(console, "log", (entry: Record<string, string>) => {
    entries.push(entry);
  });
  return entries;
}

const baseEnv = (overrides: Partial<Env> = {}): Env =>
  ({
    EMAIL: {} as SendEmail,
    ADDRESS: "me@owner.dev",
    INBOX: "owner@mail.test",
    NAME: "Owner",
    ...overrides,
  }) as Env;

describe("worker orchestration & end-to-end pipeline", () => {
  test("delivers a valid inbound message to INBOX and emits structured log", async (t) => {
    const mail = enc("From: Alice <alice@ext.test>\nTo: me@owner.dev\nSubject: Hello\n\nHi there");
    const { message, rejected } = makeMessage("alice@ext.test", "me@owner.dev", mail);
    const { ctx, drain } = makeContext();
    const entries = captureLogs(t);
    const sentRaw: Array<{ from: string; to: string; body: string }> = [];

    await runEmail(message, baseEnv(), ctx, {
      async sendRaw(from, to, bytes) {
        sentRaw.push({ from, to, body: await new Response(bytes).text() });
        return "cf-receipt";
      },
    });
    await drain();

    assert.deepEqual(rejected, []);
    assert.equal(sentRaw.length, 1);
    assert.equal(sentRaw[0].from, "r+alice=ext.test@owner.dev");
    assert.equal(sentRaw[0].to, "owner@mail.test");
    assert.match(sentRaw[0].body, /From: Alice <r\+alice=ext\.test@owner\.dev>/);
    assert.match(sentRaw[0].body, /To: Owner <owner@mail\.test>/);
    assert.match(sentRaw[0].body, /Reply-To: Alice <alice@ext\.test\.r\.owner\.dev>/);
    assert.equal(entries.length, 1);
    assert.equal(entries[0].result, "accepted_by_provider");
    assert.equal(entries[0].provider, "cloudflare");
    assert.doesNotMatch(sentRaw[0].body, /X-Unsrs-Original-To/);
    assert.equal(entries[0].providerMessageId, "cf-receipt");
    assert.match(entries[0].requestId, /^[0-9a-f-]{36}$/);
    assert.doesNotMatch(JSON.stringify(entries), /@|Hello|Hi there/);
  });

  test("delivers verified outbound mail via default Cloudflare sendRaw provider", async () => {
    const raw = await signedOwnerEmail();
    const { message, rejected } = makeMessage("owner@mail.test", "alice@example.com.r.owner.dev", raw);
    const sentRaw: Array<{ from: string; to: string; body: string }> = [];

    await runEmail(message, baseEnv(), makeContext().ctx, {
      resolveTxt,
      now: NOW,
      async sendRaw(from, to, bytes) {
        sentRaw.push({ from, to, body: await new Response(bytes).text() });
        return "cf-receipt";
      },
    });

    assert.deepEqual(rejected, []);
    assert.equal(sentRaw.length, 1);
    assert.equal(sentRaw[0].from, "me@owner.dev");
    assert.equal(sentRaw[0].to, "alice@example.com");
  });

  test("keeps malformed provider receipts out of the acceptance log", async (t) => {
    const entries = captureLogs(t);
    const mail = makeMessage("a@example.net", "me@owner.dev", enc("From: a@example.net\n\nHi"));
    await runEmail(mail.message, baseEnv(), makeContext().ctx, {
      async sendRaw() {
        return "address@example.net";
      },
    });
    assert.equal(entries[0].result, "accepted_by_provider");
    assert.equal(entries[0].providerMessageId, undefined);
    assert.deepEqual(mail.rejected, []);
  });

  test("rejects unverified outbound mail with setReject('not allowed')", async () => {
    const forged = enc("From: attacker@evil.test\nTo: alice@example.com.r.owner.dev\nSubject: Spoof\n\nHi");
    const { message, rejected } = makeMessage("attacker@evil.test", "alice@example.com.r.owner.dev", forged);

    await runEmail(message, baseEnv(), makeContext().ctx, {
      resolveTxt,
      now: NOW,
      async sendRaw() {
        assert.fail("must not send unverified outbound mail");
      },
    });

    assert.deepEqual(rejected, ["not allowed"]);
  });

  test("end-to-end outbound Resend flow verifies DKIM, scrubs INBOX, sends JSON body, warns on exposure, and logs outcome", async (t) => {
    const raw = await signedOwnerEmail({
      to: "Alice <alice@example.com.r.owner.dev>, direct@ext.test",
    });
    const { message, rejected } = makeMessage("owner@mail.test", "alice@example.com.r.owner.dev", raw);
    const { ctx, drain } = makeContext();
    const entries = captureLogs(t);
    const sentRaw: Array<{ from: string; to: string; body: string }> = [];
    const apiBodies: Array<Record<string, unknown>> = [];

    await withMockFetch(
      async (_url, init) => {
        apiBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return new Response('{"id":"ok"}', { status: 200 });
      },
      async () => {
        await runEmail(message, baseEnv({ PROVIDER: "resend", PROVIDER_KEY: "re_live" }), ctx, {
          resolveTxt,
          now: NOW,
          async sendRaw(from, to, bytes) {
            sentRaw.push({ from, to, body: await new Response(bytes).text() });
            return "cf-receipt";
          },
        });
        await drain();
      },
    );

    assert.deepEqual(rejected, []);
    assert.equal(apiBodies.length, 1);
    assert.equal(apiBodies[0].from, "Owner <me@owner.dev>");
    assert.deepEqual(apiBodies[0].to, ["Alice <alice@example.com>"]);
    assert.equal(sentRaw.length, 1);
    assert.equal(sentRaw[0].to, "owner@mail.test");
    assert.match(sentRaw[0].body, /direct@ext\.test/);
    assert.equal(entries.length, 1);
    assert.equal(entries[0].result, "accepted_by_provider");
    assert.equal(entries[0].providerMessageId, "ok");
    assert.doesNotMatch(JSON.stringify(entries), /@|re_live/);
  });

  test("missing PROVIDER_KEY still allows inbound mail while tempfailing outbound REST sends", async (t) => {
    const entries = captureLogs(t);
    const inboundSent: string[] = [];
    const inboundMsg = makeMessage("a@ext.test", "me@owner.dev", enc("From: a@ext.test\nTo: me@owner.dev\n\nHi"));
    await runEmail(inboundMsg.message, baseEnv({ PROVIDER: "resend" }), makeContext().ctx, {
      async sendRaw(_from, to) {
        inboundSent.push(to);
        return undefined;
      },
    });
    assert.deepEqual(inboundMsg.rejected, []);
    assert.deepEqual(inboundSent, ["owner@mail.test"]);

    const outboundRaw = await signedOwnerEmail();
    const outboundMsg = makeMessage("owner@mail.test", "alice@example.com.r.owner.dev", outboundRaw);
    const { ctx, drain } = makeContext();

    await assert.rejects(
      () =>
        runEmail(outboundMsg.message, baseEnv({ PROVIDER: "resend" }), ctx, {
          resolveTxt,
          now: NOW,
          async sendRaw() {
            return undefined;
          },
        }),
      TransientError,
    );
    await drain();

    assert.deepEqual(outboundMsg.rejected, []);
    assert.equal(entries.at(-1)?.result, "tempfail");
  });

  test("tempfails on invalid config error so Cloudflare retries with 4xx", async (t) => {
    const { message, rejected } = makeMessage("a@ext.test", "me@owner.dev", enc("From: a@ext.test\n\nHi"));
    const { ctx, drain } = makeContext();
    const entries = captureLogs(t);

    await assert.rejects(
      () =>
        runEmail(message, baseEnv({ ADDRESS: "not-an-email" }), ctx, {
          async sendRaw() {
            return undefined;
          },
        }),
      TransientError,
    );
    await drain();

    assert.deepEqual(rejected, []);
    assert.equal(entries[0].result, "tempfail");
    assert.doesNotMatch(JSON.stringify(entries), /not-an-email|@/);
  });

  test("classifies sendRaw permanent errors as setReject and transient errors as thrown TransientError", async () => {
    const mail = enc("From: Alice <alice@ext.test>\nTo: me@owner.dev\nSubject: Hi\n\nBody");

    const permanent = makeMessage("alice@ext.test", "me@owner.dev", mail);
    await runEmail(permanent.message, baseEnv(), makeContext().ctx, {
      async sendRaw() {
        throw new Error("Destination address is not verified");
      },
    });
    assert.deepEqual(permanent.rejected, ["delivery failed"]);

    const transient = makeMessage("alice@ext.test", "me@owner.dev", mail);
    await assert.rejects(
      () =>
        runEmail(transient.message, baseEnv(), makeContext().ctx, {
          async sendRaw() {
            throw new Error("temporary upstream timeout");
          },
        }),
      TransientError,
    );
    assert.deepEqual(transient.rejected, []);
  });

  test("rejects unreplyable and unknown routes and drops inbound loops", async () => {
    const unreply = makeMessage("owner@mail.test", "unreplyable@owner.dev", enc("From: owner@mail.test\n\nHi"));
    await runEmail(unreply.message, baseEnv(), makeContext().ctx, {
      async sendRaw() {
        return undefined;
      },
    });
    assert.deepEqual(unreply.rejected, ["this sender's address can't be replied to"]);

    const unknown = makeMessage("a@ext.test", "nope@owner.dev", enc("From: a@ext.test\n\nHi"));
    await runEmail(unknown.message, baseEnv(), makeContext().ctx, {
      async sendRaw() {
        return undefined;
      },
    });
    assert.deepEqual(unknown.rejected, ["unknown address"]);

    let rawSent = 0;
    const loop = makeMessage("owner@mail.test", "me@owner.dev", enc("From: owner@mail.test\nTo: me@owner.dev\n\nHi"));
    await runEmail(loop.message, baseEnv(), makeContext().ctx, {
      async sendRaw() {
        rawSent++;
        return undefined;
      },
    });
    assert.equal(rawSent, 0);
    assert.deepEqual(loop.rejected, []);
  });

  test("sends identical Resend Idempotency-Key across retries with different Cloudflare trace headers", async () => {
    const signedCore = dec(await signedOwnerEmail({ prefixHeaders: [] }));
    const attempt1 = enc(
      [
        "Received: from mx.mail.test by cloudflare-email.net id AAA111; Thu, 10 Dec 2026 11:55:01 +0000",
        "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=owner@mail.test",
        "X-CF-SpamH-Score: 0.1",
        signedCore,
      ].join("\n"),
    );
    const attempt2 = enc(
      [
        "Received: from mx.mail.test by cloudflare-email.net id BBB222; Thu, 10 Dec 2026 11:57:42 +0000",
        "Authentication-Results: mx.cloudflare.net; dmarc=pass; spf=pass smtp.mailfrom=owner@mail.test",
        "X-CF-SpamH-Score: 0.2",
        signedCore,
      ].join("\n"),
    );
    const keys: string[] = [];
    const bodies: string[] = [];

    await withMockFetch(
      async (_url, init) => {
        const headers = init?.headers as Record<string, string>;
        keys.push(headers["Idempotency-Key"]);
        bodies.push(String(init?.body));
        return new Response('{"id":"ok"}', { status: 200 });
      },
      async () => {
        for (const attempt of [attempt1, attempt2]) {
          const { message } = makeMessage("owner@mail.test", "alice@example.com.r.owner.dev", attempt);
          await runEmail(message, baseEnv({ PROVIDER: "resend", PROVIDER_KEY: "re_live" }), makeContext().ctx, {
            resolveTxt,
            now: NOW,
            async sendRaw() {
              return undefined;
            },
          });
        }
      },
    );

    assert.equal(keys.length, 2);
    assert.match(keys[0], /^[0-9a-f]{64}$/);
    assert.equal(keys[0], keys[1]);
    assert.equal(bodies[0], bodies[1]);
  });

  test("emails INBOX a failure notice listing all recipients when a multi-recipient REST send fails permanently", async () => {
    const raw = await signedOwnerEmail({
      to: "alice@a.com.r.owner.dev, bob@b.com.r.owner.dev",
    });
    const { message, rejected } = makeMessage("owner@mail.test", "alice@a.com.r.owner.dev", raw);
    const { ctx, drain } = makeContext();
    const notices: Array<{ to: string; body: string }> = [];

    await withMockFetch(
      async () => new Response("domain not verified", { status: 403 }),
      async () => {
        await runEmail(message, baseEnv({ PROVIDER: "resend", PROVIDER_KEY: "re_live" }), ctx, {
          resolveTxt,
          now: NOW,
          async sendRaw(_from, to, bytes) {
            notices.push({ to, body: await new Response(bytes).text() });
            return undefined;
          },
        });
        await drain();
      },
    );

    assert.deepEqual(rejected, ["delivery failed"]);
    assert.equal(notices.length, 1);
    assert.equal(notices[0].to, "owner@mail.test");
    assert.match(notices[0].body, /alice@a\.com/);
    assert.match(notices[0].body, /bob@b\.com/);
  });

  test("keeps the original catch-all target in an inbox-only header for Bcc and named aliases", async (t) => {
    captureLogs(t);
    const alias = "orders+Store@owner.dev";
    for (const to of ["Store <orders+Store@owner.dev>", "undisclosed-recipients:;"]) {
      const raw = enc(`From: a@example.com\nTo: ${to}\nX-Unsrs-Original-To: other@owner.dev\n\nHello`);
      const { message, rejected } = makeMessage("a@example.com", alias, raw);
      let forwarded = "";
      await runEmail(message, baseEnv({ CATCH_ALL: "true" }), makeContext().ctx, {
        async sendRaw(_from, _to, bytes) {
          forwarded = await new Response(bytes).text();
          return undefined;
        },
      });
      assert.deepEqual(rejected, []);
      assert.deepEqual(forwarded.match(/^X-Unsrs-Original-To: .+$/gm), [`X-Unsrs-Original-To: ${alias}`]);
    }
    const mail = await signedOwnerEmail({
      prefixHeaders: [
        "Received: by cloudflare-email.net",
        "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=owner@mail.test",
        `X-Unsrs-Original-To: ${alias}`,
      ],
    });
    let outgoing = "";
    await runEmail(
      makeMessage("owner@mail.test", "alice@example.com.r.owner.dev", mail).message,
      baseEnv({ CATCH_ALL: "true" }),
      makeContext().ctx,
      {
        now: NOW,
        resolveTxt,
        async sendRaw(_from, _to, bytes) {
          outgoing = await new Response(bytes).text();
          return undefined;
        },
      },
    );
    assert.match(outgoing, /From: Owner <me@owner.dev>/);
    assert.doesNotMatch(outgoing, /X-Unsrs-Original-To/);
  });

  test("warns about direct recipients even on transient and permanent provider failures", async (t) => {
    const entries = captureLogs(t);
    const to = "alice@example.com.r.owner.dev";
    const raw = await signedOwnerEmail({ to: `${to}, direct@ext.test` });
    for (const status of [422, 429]) {
      const { message, rejected } = makeMessage("owner@mail.test", to, raw);
      const { ctx, drain } = makeContext();
      const notices: string[] = [];
      await withMockFetch(
        async () => new Response("provider private text", { status }),
        async () => {
          const result = runEmail(message, baseEnv({ PROVIDER: "resend", PROVIDER_KEY: "key" }), ctx, {
            now: NOW,
            resolveTxt,
            async sendRaw(_from, _to, bytes) {
              notices.push(await new Response(bytes).text());
              return undefined;
            },
          });
          if (status === 429) await assert.rejects(result, TransientError);
          else await result;
          await drain();
        },
      );
      assert.equal(notices.length, 1);
      assert.match(notices[0], /may have sent a direct copy/);
      assert.match(notices[0], /direct@ext.test/);
      assert.deepEqual(rejected, status === 422 ? ["delivery failed"] : []);
    }
    assert.doesNotMatch(JSON.stringify(entries), /@|private text/);
  });

  test("a failed warning cannot block a raw send or print the original error", async (t) => {
    const entries = captureLogs(t);
    const warnings: unknown[] = [];
    t.mock.method(console, "error", (arg: unknown) => warnings.push(arg));
    const to = "alice@example.com.r.owner.dev";
    const raw = await signedOwnerEmail({ to: `${to}, direct@ext.test` });
    const { ctx, drain } = makeContext();
    const { message, rejected } = makeMessage("owner@mail.test", to, raw);
    await runEmail(message, baseEnv(), ctx, {
      now: NOW,
      resolveTxt,
      async sendRaw(_from, dest) {
        if (dest === "owner@mail.test") throw new Error("not allowed owner@mail.test");
        return "cf-receipt";
      },
    });
    await drain();
    assert.deepEqual(rejected, []);
    assert.equal(entries[0].providerMessageId, "cf-receipt");
    assert.deepEqual(warnings, [
      { requestId: entries[0].requestId, result: "notice_failed", detail: "cloudflare_rejected" },
    ]);
  });

  test("handles Cc-first, To and Bcc copies independently on Scaleway and groups only visible Resend copies", async (t) => {
    const entries = captureLogs(t);
    const to = "alice@example.com.r.owner.dev";
    const cc = "bob@example.net.r.owner.dev";
    const bcc = "carol@example.org.r.owner.dev";
    const raw = await signedOwnerEmail({ to, cc });
    for (const provider of ["scaleway", "resend"]) {
      const requests: Array<{ to: unknown[]; cc?: unknown[] }> = [];
      const keys: Array<string | null> = [];
      const env = baseEnv({ PROVIDER: provider, PROVIDER_KEY: "mock", SCALEWAY_PROJECT_ID: "project" });
      await withMockFetch(
        async (_url, init) => {
          requests.push(JSON.parse(String(init?.body)));
          keys.push(new Headers(init?.headers).get("Idempotency-Key"));
          return Response.json(provider === "resend" ? { id: "re-1" } : { emails: [{ id: "scw-1" }] });
        },
        async () => {
          for (const target of [cc, to, bcc]) {
            const { message, rejected } = makeMessage("owner@mail.test", target, raw);
            await runEmail(message, env, makeContext().ctx, {
              now: NOW,
              resolveTxt,
              async sendRaw() {
                assert.fail();
              },
            });
            assert.deepEqual(rejected, []);
            assert.equal(entries.at(-1)?.providerMessageId, provider === "resend" ? "re-1" : "scw-1");
          }
        },
      );
      assert.equal(requests.length, 3);
      if (provider === "scaleway") {
        assert.deepEqual(
          requests.map((r) => r.to),
          [[{ email: "bob@example.net" }], [{ email: "alice@example.com" }], [{ email: "carol@example.org" }]],
        );
        assert.ok(requests.every((r) => !r.cc));
        assert.deepEqual(keys, [null, null, null]);
      } else {
        assert.deepEqual(requests[0], requests[1]);
        assert.deepEqual(requests[0].to, ["alice@example.com"]);
        assert.deepEqual(requests[0].cc, ["bob@example.net"]);
        assert.deepEqual(requests[2].to, ["carol@example.org"]);
        assert.equal(requests[2].cc, undefined);
        assert.equal(keys[0], keys[1]);
        assert.notEqual(keys[0], keys[2]);
      }
    }
  });

  test("checks reported size before consuming the stream, and uses the inbound transport limit for inbox mail", async (t) => {
    captureLogs(t);
    const env = baseEnv({ PROVIDER: "scaleway", SCALEWAY_PROJECT_ID: "project" });
    const oversized = makeMessage("owner@mail.test", "a@example.com.r.owner.dev", enc("test"));
    oversized.message.rawSize = 2_000_001;
    await runEmail(oversized.message, env, makeContext().ctx, {
      async sendRaw() {
        assert.fail();
      },
    });
    assert.match(oversized.rejected[0], /2 MB/);
    assert.equal(oversized.message.raw.locked, false);
    const incoming = makeMessage("a@example.com", "me@owner.dev", enc("From: a@example.com\n\nHi"));
    incoming.message.rawSize = 2_000_001;
    let sent = false;
    await runEmail(incoming.message, env, makeContext().ctx, {
      async sendRaw() {
        sent = true;
        return undefined;
      },
    });
    assert.ok(sent);
  });
});
