import type { Config } from "./config.ts";
import { DeliveryError, TransientError } from "./errors.ts";
import { prepareInbound } from "./inbound.ts";
import { checkRawSize } from "./providers.ts";
import type { IncomingEmail } from "./worker.ts";

const HEADER_LIMIT = 256 * 1024;

async function readChunk(reader: ReadableStreamDefaultReader<Uint8Array>) {
  try {
    return await reader.read();
  } catch {
    throw new TransientError("incoming_stream_failed");
  }
}

// Stop on the first empty line, including when a CRLF is split between chunks.
async function readHeaders(reader: ReadableStreamDefaultReader<Uint8Array>) {
  let bytes = new Uint8Array(4096);
  let length = 0;
  let start = 0;
  for (;;) {
    const { done, value } = await readChunk(reader);
    if (done) return { head: bytes.subarray(0, length), tail: new Uint8Array() };
    for (let i = 0; i < value.length; i++) {
      if (length === HEADER_LIMIT) throw new DeliveryError("headers_too_large", "headers exceed 256 KiB");
      if (length === bytes.length) {
        const larger = new Uint8Array(length * 2);
        larger.set(bytes);
        bytes = larger;
      }
      bytes[length++] = value[i];
      if (value[i] !== 10) continue;
      if (length === start + 1 || (length === start + 2 && bytes[start] === 13)) {
        return { head: bytes.subarray(0, length), tail: value.subarray(i + 1) };
      }
      start = length;
    }
  }
}

export async function forwardInbound(
  message: IncomingEmail,
  config: Config,
  deliver: (from: string, raw: ReadableStream<Uint8Array>) => Promise<string | undefined>,
) {
  const reader = message.raw.getReader();
  try {
    if (message.rawSize !== undefined) checkRawSize(message.rawSize, "cloudflare");
    const { head, tail } = await readHeaders(reader);
    const inbound = prepareInbound(head, message.from, config, message.to);
    if ("drop" in inbound) return inbound;
    const rewritten = inbound.message;
    const headerSize = Math.max(head.length, rewritten.length);
    let bytes = headerSize + tail.length;
    checkRawSize(Math.max(bytes, (message.rawSize ?? 0) - head.length + headerSize), "cloudflare");
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(rewritten);
        if (tail.length) controller.enqueue(tail);
      },
      async pull(controller) {
        const { done, value } = await readChunk(reader);
        if (done) return controller.close();
        bytes += value.length;
        checkRawSize(bytes, "cloudflare");
        controller.enqueue(value);
      },
      cancel: () => reader.cancel(),
    });
    return { id: await deliver(inbound.from, stream) };
  } finally {
    // Includes loop drops, invalid headers and a transport declining the stream.
    await reader.cancel().catch(() => {});
  }
}
