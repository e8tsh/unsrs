import assert from "node:assert/strict";
import { test } from "node:test";
import { TransientError } from "../src/errors.ts";
import { parseEntity } from "../src/message.ts";
import { forwardInbound } from "../src/stream.ts";
import { deliverRaw } from "../src/worker.ts";
import { config, enc } from "./helpers.ts";

function message(raw: ReadableStream<Uint8Array>, rawSize?: number) {
  return { raw, rawSize, from: "alice@example.com", to: config.address, setReject() {} };
}

test("starts delivery before requesting body chunks and passes through binary data", async () => {
  for (const separator of ["\n\n", "\r\n\r\n", "\n\r\n"]) {
    const header = new TextEncoder().encode(`From: alice@example.com${separator}`);
    const chunks = [...header.slice(0, -1)].map((byte) => Uint8Array.of(byte));
    chunks.push(Uint8Array.of(10, 0, 255, 1));
    let started = false;
    const source = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          const next = chunks.shift();
          if (next) return controller.enqueue(next);
          assert.equal(started, true);
          controller.enqueue(Uint8Array.of(0, 128, 255, 10));
          controller.close();
        },
      },
      { highWaterMark: 0 },
    );
    const result = await forwardInbound(message(source), config, async (from, stream) => {
      started = true;
      assert.equal(from, "r+alice=example.com@owner.dev");
      const { body } = parseEntity(new Uint8Array(await new Response(stream).arrayBuffer()));
      assert.deepEqual([...body], [0, 255, 1, 0, 128, 255, 10]);
      return "receipt";
    });
    assert.deepEqual(result, { id: "receipt" });
  }
});

test("drops loops and cancels oversized headers or expanded mail before delivery", async () => {
  for (const [text, size, error] of [
    ["X-Unsrs: owner.dev\n\n", undefined, null],
    ["a".repeat(256 * 1024 + 1), undefined, /headers_too_large/],
    ["From: alice@example.com\n\n", 25 * 1024 * 1024, /message_too_large/],
  ] as const) {
    let cancelled = false;
    const source = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(enc(text));
      },
      cancel() {
        cancelled = true;
      },
    });
    const run = forwardInbound(message(source, size), config, async () => assert.fail("should not send"));
    if (error) await assert.rejects(run, error);
    else assert.deepEqual(await run, { drop: "already relayed" });
    assert.equal(cancelled, true);
  }
});

test("enforces actual bytes without rawSize and treats source failures as transient", async () => {
  const chunk = new Uint8Array(1024 * 1024);
  for (const fail of [true, false]) {
    let count = 0;
    const source = new ReadableStream<Uint8Array>({
      pull(c) {
        if (!count++) return c.enqueue(enc("From: alice@example.com\n\n"));
        if (fail) throw new Error("private");
        c.enqueue(chunk);
      },
    });
    await assert.rejects(
      forwardInbound(message(source), config, async (_, stream) => {
        for await (const _chunk of stream) {
          /* drain without buffering */
        }
        return "unreachable";
      }),
      fail ? /incoming_stream_failed/ : /message_too_large/,
    );
  }
});

test("retries a buffered Cloudflare rate refusal once and never replays a stream or ambiguous send", async () => {
  const bytes = enc("mail");
  for (const [body, code, retry] of [
    [bytes, "E_RATE_LIMIT_EXCEEDED", true],
    [bytes, "E_DELIVERY_FAILED", false],
    [new ReadableStream<Uint8Array>(), "E_RATE_LIMIT_EXCEEDED", false],
  ] as const) {
    let calls = 0;
    const run = deliverRaw(
      {
        async sendRaw(_from, _to, raw) {
          calls++;
          assert.equal(raw, body);
          if (calls === 1) throw { code };
          return "accepted";
        },
      },
      config.address,
      config.inbox,
      body,
    );
    if (retry) assert.equal(await run, "accepted");
    else await assert.rejects(run, TransientError);
    assert.equal(calls, retry ? 2 : 1);
  }
});
