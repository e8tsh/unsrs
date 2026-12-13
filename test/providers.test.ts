import assert from "node:assert/strict";
import { describe, test } from "node:test";
import type { Email } from "postal-mime";
import { loadConfig } from "../src/config.ts";
import { DeliveryError, TransientError } from "../src/errors.ts";
import { parseEntity } from "../src/message.ts";
import { buildApiRequest, checkRawSize, sendApi } from "../src/providers.ts";
import { enc, withMockFetch } from "./helpers.ts";

const resendCfg = loadConfig({
  ADDRESS: "me@owner.dev",
  INBOX: "owner@mail.test",
  NAME: "Doe, Jane",
  PROVIDER: "resend",
  PROVIDER_KEY: "re_test",
});

const scwCfg = loadConfig({
  ADDRESS: "me@owner.dev",
  INBOX: "owner@mail.test",
  NAME: "Jane Doe",
  PROVIDER: "scaleway",
  PROVIDER_KEY: "scw_secret",
  SCALEWAY_PROJECT_ID: "proj-123",
});

const sampleDelivery = {
  to: [{ name: "Alice", address: "alice@example.com" }],
  cc: [],
  message: enc("From: me@owner.dev\nTo: alice@example.com\nSubject: Hi\n\nBody"),
};

function submit(config = resendCfg, message = sampleDelivery.message) {
  return sendApi(config, sampleDelivery, parseEntity(message), () => message);
}

describe("REST outbound providers", () => {
  test("builds Resend request with quoted From, inline content_id, Idempotency-Key, and omitted empty fields", () => {
    const htmlWithCid = {
      subject: "Hi",
      html: '<img src="cid:logo1">',
      attachments: [{ filename: "logo.png", mimeType: "image/png", content: "iVBOR", contentId: "<logo1>" }],
    } as unknown as Email;
    const req = buildApiRequest(
      resendCfg,
      {
        to: [{ name: "Éric", address: "e@example.com" }],
        cc: [],
        idempotencyKey: "abc123",
      },
      htmlWithCid,
    );
    assert.equal(req.url, "https://api.resend.com/emails");
    assert.equal(req.headers.Authorization, "Bearer re_test");
    assert.equal(req.headers["Idempotency-Key"], "abc123");
    assert.equal((req.body as { from: string }).from, '"Doe, Jane" <me@owner.dev>');
    assert.equal("text" in req.body, false);
    assert.equal("cc" in req.body, false);
    assert.deepEqual((req.body as { attachments: unknown[] }).attachments, [
      { filename: "logo.png", content: "iVBOR", content_type: "image/png", content_id: "logo1" },
    ]);
  });

  test("builds Scaleway request with UTF-8 names, threading headers, and attachments", () => {
    const fullEmail = {
      subject: "Hello there!",
      text: "Body",
      inReplyTo: "<a@b>\r\n",
      attachments: [{ filename: "f.txt", mimeType: "text/plain", content: "SGk=" }],
    } as unknown as Email;
    const req = buildApiRequest(
      scwCfg,
      {
        to: [{ name: "Éric", address: "e@example.com" }],
        cc: [{ name: "", address: "cc@example.com" }],
      },
      fullEmail,
    );
    assert.equal(req.url, "https://api.scaleway.com/transactional-email/v1alpha1/regions/fr-par/emails");
    assert.equal(req.headers["X-Auth-Token"], "scw_secret");
    assert.deepEqual(req.body, {
      project_id: "proj-123",
      from: { email: "me@owner.dev", name: "Jane Doe" },
      to: [{ email: "e@example.com", name: "Éric" }],
      cc: [{ email: "cc@example.com" }],
      subject: "Hello there!",
      text: "Body",
      additional_headers: [{ key: "In-Reply-To", value: "<a@b>" }],
      attachments: [{ name: "f.txt", type: "text/plain", content: "SGk=" }],
    });
  });

  test("sendApi throws TransientError when PROVIDER_KEY is missing", async () => {
    const noKey = loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", PROVIDER: "resend" });
    await assert.rejects(() => submit(noKey), TransientError);
  });

  test("sendApi succeeds on HTTP 200", async () => {
    await withMockFetch(
      async () => new Response('{"id":"ok"}', { status: 200 }),
      async () => {
        assert.equal(await submit(), "ok");
      },
    );
  });

  test("sendApi treats HTTP 409, 429, 5xx, and network errors as TransientError", async () => {
    for (const status of [409, 429, 503]) {
      await withMockFetch(
        async () => new Response("retry me", { status }),
        async () => {
          await assert.rejects(() => submit(), TransientError, `status ${status}`);
        },
      );
    }

    await withMockFetch(
      async () => {
        throw new Error("socket closed");
      },
      async () => {
        await assert.rejects(() => submit(), TransientError);
      },
    );
  });

  test("keeps response text private, distinguishes idempotency errors and tracks quotas", async () => {
    for (const [status, name, expected, retry] of [
      [400, "hidden@example.net", "provider_http_400", false],
      [409, "invalid_idempotent_request", "invalid_idempotent_request", false],
      [409, "concurrent_idempotent_requests", "concurrent_idempotent_requests", true],
      [429, "daily_quota_exceeded", "daily_quota_exceeded", true],
      [429, "monthly_quota_exceeded", "monthly_quota_exceeded", true],
    ] as const) {
      await withMockFetch(
        async () => Response.json({ name, message: "private details" }, { status }),
        async () => {
          await assert.rejects(submit(), (error: unknown) => {
            assert.ok(error instanceof (retry ? TransientError : DeliveryError));
            assert.equal(error.message, expected);
            return true;
          });
        },
      );
    }
  });

  test("accepts missing or malformed success receipts without requesting a retry", async () => {
    for (const body of ["", "not JSON", "null", '{"id":42}']) {
      await withMockFetch(
        async () => new Response(body),
        async () => assert.equal(await submit(), undefined),
      );
    }
  });

  test("skips the extra digest on Scaleway and reads its submission ID", async (t) => {
    const digest = t.mock.method(crypto.subtle, "digest");
    await withMockFetch(
      async (_url, init) => {
        assert.equal(new Headers(init?.headers).get("Idempotency-Key"), null);
        return Response.json({ emails: [{ id: "scw-1" }] });
      },
      async () => assert.equal(await submit(scwCfg), "scw-1"),
    );
    assert.equal(digest.mock.callCount(), 0);
  });

  test("checks recipients and credentials before building MIME", async () => {
    const build = (): Uint8Array => assert.fail("must not build MIME");
    const entity = parseEntity(sampleDelivery.message);
    for (const [cfg, max] of [
      [resendCfg, 50],
      [scwCfg, 10],
    ] as const) {
      const cc = Array.from({ length: max }, (_, i) => ({ address: `person${i}@example.com`, name: "" }));
      await assert.rejects(sendApi(cfg, { to: sampleDelivery.to, cc }, entity, build), /recipient_limit/);
      await assert.rejects(sendApi({ ...cfg, providerKey: "" }, sampleDelivery, entity, build), /provider_key_missing/);
      await withMockFetch(
        async () => new Response("{}"),
        async () => {
          await sendApi(cfg, { to: sampleDelivery.to, cc: cc.slice(1) }, entity, () => sampleDelivery.message);
        },
      );
    }
  });

  test("enforces raw message limits at byte boundaries", () => {
    for (const provider of ["cloudflare", "resend", "scaleway"] as const) {
      const max = provider === "scaleway" ? 2_000_000 : 25 * 1024 * 1024;
      checkRawSize(max, provider);
      assert.throws(() => checkRawSize(max + 1, provider), DeliveryError);
    }
  });

  test("rejects excess attachment count and oversized UTF-8 JSON before making a request", async () => {
    const part = "--b\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=a.pdf\n\nHello\n";
    const multipart = (count: number) =>
      enc(`Content-Type: multipart/mixed; boundary=b\n\n${part.repeat(count)}--b--\n`);
    let calls = 0;
    await withMockFetch(
      async () => {
        calls++;
        return new Response("{}");
      },
      async () => {
        await assert.rejects(submit(scwCfg, multipart(11)), /attachment_limit/);
        // A legal raw message expands because quotes need JSON escaping.
        const large = enc(`Content-Type: text/plain; charset=utf-8\n\n${(`${'€"'.repeat(200)}\n`).repeat(2100)}`);
        assert.ok(large.length < 2_000_000);
        await assert.rejects(submit(scwCfg, large), /payload_too_large/);
        assert.equal(calls, 0);
        await submit(scwCfg, multipart(10));
        assert.equal(calls, 1);
      },
    );
  });
});

test("reuses the exact Resend request and key for a single safe retry", async () => {
  for (const status of [0, 408, 409, 503]) {
    const requests: { body: unknown; key: string | null }[] = [];
    await withMockFetch(
      async (_, init) => {
        requests.push({ body: init?.body, key: new Headers(init?.headers).get("Idempotency-Key") });
        if (requests.length > 1) return Response.json({ id: "recovered" });
        if (!status) throw new Error("disconnected");
        return Response.json({ name: "concurrent_idempotent_requests" }, { status });
      },
      async () => assert.equal(await submit(), "recovered"),
    );
    assert.ok(requests[0].key);
    assert.deepEqual(requests, [requests[0], requests[0]]);
  }
});

test("respects long Retry-After, quotas and ambiguous non-idempotent failures", async () => {
  for (const [cfg, status, hint] of [
    [scwCfg, 503, ""],
    [scwCfg, 0, ""],
    [resendCfg, 429, "60"],
    [resendCfg, 429, ""],
    [resendCfg, 503, new Date(Date.now() + 60_000).toUTCString()],
  ] as const) {
    let calls = 0;
    await withMockFetch(
      async () => {
        calls++;
        if (!status) throw new Error("disconnected");
        return Response.json(
          { name: hint ? "rate_limit_exceeded" : "daily_quota_exceeded" },
          { status, headers: hint ? { "Retry-After": hint } : {} },
        );
      },
      async () => await assert.rejects(submit(cfg), TransientError),
    );
    assert.equal(calls, 1);
  }
  let calls = 0;
  await withMockFetch(
    async () => {
      calls++;
      return new Response(null, { status: 429 });
    },
    async () => await assert.rejects(submit(scwCfg), TransientError),
  );
  assert.equal(calls, 2);
});
