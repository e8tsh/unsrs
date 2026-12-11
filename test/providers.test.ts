import assert from "node:assert/strict";
import { describe, test } from "node:test";
import type { Email } from "postal-mime";
import { loadConfig } from "../src/config.ts";
import { TransientError } from "../src/errors.ts";
import { buildApiRequest, sendApi } from "../src/providers.ts";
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
  SCALEWAY_REGION: "nl-ams",
});

const sampleDelivery = {
  to: [{ name: "Alice", address: "alice@example.com" }],
  cc: [],
  message: enc("From: me@owner.dev\nTo: alice@example.com\nSubject: Hi\n\nBody"),
};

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
        message: new Uint8Array(),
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
        message: new Uint8Array(),
      },
      fullEmail,
    );
    assert.equal(req.url, "https://api.scaleway.com/transactional-email/v1alpha1/regions/nl-ams/emails");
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
    await assert.rejects(() => sendApi(noKey, sampleDelivery), TransientError);
  });

  test("sendApi succeeds on HTTP 200", async () => {
    await withMockFetch(
      async () => new Response('{"id":"ok"}', { status: 200 }),
      async () => {
        await sendApi(resendCfg, sampleDelivery);
      },
    );
  });

  test("sendApi treats HTTP 409, 429, 5xx, and network errors as TransientError", async () => {
    for (const status of [409, 429, 503]) {
      await withMockFetch(
        async () => new Response("retry me", { status }),
        async () => {
          await assert.rejects(() => sendApi(resendCfg, sampleDelivery), TransientError, `status ${status}`);
        },
      );
    }

    await withMockFetch(
      async () => {
        throw new Error("socket closed");
      },
      async () => {
        await assert.rejects(() => sendApi(resendCfg, sampleDelivery), TransientError);
      },
    );
  });

  test("sendApi treats other 4xx responses as permanent Error and truncates long bodies", async () => {
    await withMockFetch(
      async () => new Response("x".repeat(800), { status: 400 }),
      async () => {
        await assert.rejects(
          () => sendApi(resendCfg, sampleDelivery),
          (err: unknown) => {
            assert.ok(err instanceof Error);
            assert.equal(err instanceof TransientError, false);
            assert.ok(err.message.endsWith("…"));
            assert.ok(err.message.length < 550);
            return true;
          },
        );
      },
    );
  });
});
