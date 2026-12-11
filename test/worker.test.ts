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
        sentRaw.push({ from, to, body: dec(bytes) });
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
    assert.deepEqual(entries, [{ from: "alice@ext.test", to: "me@owner.dev", result: "sent", detail: "to inbox" }]);
  });

  test("delivers verified outbound mail via default Cloudflare sendRaw provider", async () => {
    const raw = await signedOwnerEmail();
    const { message, rejected } = makeMessage("owner@mail.test", "alice@example.com.r.owner.dev", raw);
    const sentRaw: Array<{ from: string; to: string; body: string }> = [];

    await runEmail(message, baseEnv(), makeContext().ctx, {
      resolveTxt,
      now: NOW,
      async sendRaw(from, to, bytes) {
        sentRaw.push({ from, to, body: dec(bytes) });
      },
    });

    assert.deepEqual(rejected, []);
    assert.equal(sentRaw.length, 1);
    assert.equal(sentRaw[0].from, "me@owner.dev");
    assert.equal(sentRaw[0].to, "alice@example.com");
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
            sentRaw.push({ from, to, body: dec(bytes) });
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
    assert.equal(entries[0].result, "sent");
  });

  test("missing PROVIDER_KEY still allows inbound mail while tempfailing outbound REST sends", async (t) => {
    const entries = captureLogs(t);
    const inboundSent: string[] = [];
    const inboundMsg = makeMessage("a@ext.test", "me@owner.dev", enc("From: a@ext.test\nTo: me@owner.dev\n\nHi"));
    await runEmail(inboundMsg.message, baseEnv({ PROVIDER: "resend" }), makeContext().ctx, {
      async sendRaw(_from, to) {
        inboundSent.push(to);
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
          async sendRaw() {},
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
          async sendRaw() {},
        }),
      TransientError,
    );
    await drain();

    assert.deepEqual(rejected, []);
    assert.equal(entries[0].result, "tempfail");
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
    await runEmail(unreply.message, baseEnv(), makeContext().ctx, { async sendRaw() {} });
    assert.deepEqual(unreply.rejected, ["this sender's address can't be replied to"]);

    const unknown = makeMessage("a@ext.test", "nope@owner.dev", enc("From: a@ext.test\n\nHi"));
    await runEmail(unknown.message, baseEnv(), makeContext().ctx, { async sendRaw() {} });
    assert.deepEqual(unknown.rejected, ["unknown address"]);

    let rawSent = 0;
    const loop = makeMessage("owner@mail.test", "me@owner.dev", enc("From: owner@mail.test\nTo: me@owner.dev\n\nHi"));
    await runEmail(loop.message, baseEnv(), makeContext().ctx, {
      async sendRaw() {
        rawSent++;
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

    await withMockFetch(
      async (_url, init) => {
        const headers = init?.headers as Record<string, string>;
        keys.push(headers["Idempotency-Key"]);
        return new Response('{"id":"ok"}', { status: 200 });
      },
      async () => {
        for (const attempt of [attempt1, attempt2]) {
          const { message } = makeMessage("owner@mail.test", "alice@example.com.r.owner.dev", attempt);
          await runEmail(message, baseEnv({ PROVIDER: "resend", PROVIDER_KEY: "re_live" }), makeContext().ctx, {
            resolveTxt,
            now: NOW,
            async sendRaw() {},
          });
        }
      },
    );

    assert.equal(keys.length, 2);
    assert.match(keys[0], /^[0-9a-f]{64}$/);
    assert.equal(keys[0], keys[1]);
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
            notices.push({ to, body: dec(bytes) });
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
});
