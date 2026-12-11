import { verifyOwner } from "./auth.ts";
import { type Config, type Env, loadConfig } from "./config.ts";
import { buildExposureWarning, buildGroupFailureWarning, classifyRoute, planDelivery } from "./delivery.ts";
import type { TxtResolver } from "./dkim.ts";
import { errorMessage, isPermanentSendError, TransientError } from "./errors.ts";
import { prepareInbound } from "./inbound.ts";
import { concat, type Entity, getLast, parseEntity, utf8Encoder } from "./message.ts";
import { prepareOutbound } from "./outbound.ts";
import { sendApi } from "./providers.ts";

export interface IncomingEmail {
  from: string;
  to: string;
  raw: ReadableStream<Uint8Array>;
  setReject(reason: string): void;
}

export interface EmailContext {
  waitUntil(promise: Promise<unknown>): void;
}

export interface EmailRuntime {
  sendRaw(from: string, to: string, message: Uint8Array): Promise<void>;
  resolveTxt?: TxtResolver;
  now?: Date;
}

type Outcome =
  | { result: "sent" | "dropped"; detail: string }
  | { result: "rejected"; detail: string; smtpReject: string }
  | { result: "tempfail"; detail: string; error: TransientError };

export async function runEmail(
  message: IncomingEmail,
  env: Env,
  ctx: EmailContext,
  runtime: EmailRuntime,
): Promise<void> {
  const outcome = await handle(message, env, ctx, runtime);
  console.log({ from: message.from, to: message.to, result: outcome.result, detail: outcome.detail });
  if (outcome.result === "tempfail") throw outcome.error;
  if (outcome.result === "rejected") message.setReject(outcome.smtpReject);
}

async function handle(message: IncomingEmail, env: Env, ctx: EmailContext, runtime: EmailRuntime): Promise<Outcome> {
  let config: Config;
  try {
    config = loadConfig(env);
  } catch (error) {
    // Treat config errors as tempfails so mail retries during brief post-deploy
    // misconfiguration rather than bouncing 550.
    const detail = errorMessage(error);
    console.error("unsrs config error:", detail);
    return { result: "tempfail", detail, error: new TransientError(detail, { cause: error }) };
  }

  try {
    return await route(message, ctx, config, runtime);
  } catch (error) {
    const detail = errorMessage(error);
    console.error("unsrs error:", detail);
    if (error instanceof TransientError) return { result: "tempfail", detail, error };
    return { result: "rejected", detail, smtpReject: "delivery failed" };
  }
}

async function readRaw(message: IncomingEmail): Promise<Uint8Array> {
  return new Uint8Array(await new Response(message.raw).arrayBuffer());
}

async function route(
  message: IncomingEmail,
  ctx: EmailContext,
  config: Config,
  runtime: EmailRuntime,
): Promise<Outcome> {
  switch (classifyRoute(message.to, config)) {
    case "send":
      return send(message, ctx, config, runtime);
    case "receive":
      return receive(message, config, runtime);
    case "unreplyable": {
      const reason = "this sender's address can't be replied to";
      return { result: "rejected", detail: reason, smtpReject: reason };
    }
    case "unknown":
      return { result: "rejected", detail: "unknown address", smtpReject: "unknown address" };
  }
}

async function receive(message: IncomingEmail, config: Config, runtime: EmailRuntime): Promise<Outcome> {
  const inbound = prepareInbound(await readRaw(message), message.from, config);
  if ("drop" in inbound) return { result: "dropped", detail: inbound.drop };
  await deliverRaw(runtime, inbound.from, config.inbox, inbound.message);
  return { result: "sent", detail: "to inbox" };
}

async function send(
  message: IncomingEmail,
  ctx: EmailContext,
  config: Config,
  runtime: EmailRuntime,
): Promise<Outcome> {
  const entity = parseEntity(await readRaw(message));
  const verdict = await verifyOwner(entity, message, config.inbox, config.relay, {
    strictRecipient: config.strictRecipient,
    resolveTxt: runtime.resolveTxt,
    now: runtime.now,
  });
  if (!verdict.ok) {
    return { result: "rejected", detail: verdict.reason, smtpReject: verdict.smtpReject ?? "not allowed" };
  }

  const outbound = prepareOutbound(entity, message.to, config);
  if (!outbound) return { result: "rejected", detail: "invalid address", smtpReject: "invalid address" };

  const plan = planDelivery(outbound, verdict.via, config);
  if (plan.action === "reject") return { result: "rejected", detail: plan.detail, smtpReject: plan.smtpReject };
  if (plan.action === "drop") return { result: "dropped", detail: plan.detail };

  if (plan.action === "send-raw") {
    await deliverRaw(runtime, config.address, plan.recipient, outbound.message);
  } else {
    const recipients = [...plan.to, ...plan.cc].map((m) => m.address);
    const idempotencyKey = await computeIdempotencyKey(entity, recipients);
    try {
      await sendApi(config, { to: plan.to, cc: plan.cc, message: outbound.message, idempotencyKey });
    } catch (error) {
      if (outbound.first && !(error instanceof TransientError) && recipients.length > 1) {
        const notice = buildGroupFailureWarning(config, recipients, errorMessage(error));
        ctx.waitUntil(
          deliverRaw(runtime, config.address, config.inbox, notice).catch((e) =>
            console.error("groupFailureWarning failed:", e),
          ),
        );
      }
      throw error;
    }
  }

  if (plan.warnExposed) {
    const warning = buildExposureWarning(config, outbound.exposed);
    ctx.waitUntil(
      deliverRaw(runtime, config.address, config.inbox, warning).catch((e) => console.error("warnExposed failed:", e)),
    );
  }
  return { result: "sent", detail: plan.detail };
}

// Hash only sender-immutable fields (not Cloudflare's per-attempt Received / AR headers)
// plus the delivery recipient list so SMTP retries produce the exact same Idempotency-Key.
async function computeIdempotencyKey(entity: Entity, recipients: string[]): Promise<string> {
  const meta = utf8Encoder.encode(
    `${[
      getLast(entity.headers, "from") ?? "",
      getLast(entity.headers, "date") ?? "",
      getLast(entity.headers, "message-id") ?? "",
      getLast(entity.headers, "subject") ?? "",
      recipients.map((r) => r.toLowerCase()).join(","),
    ].join("\0")}\0`,
  );
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", concat([meta, entity.body])));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function deliverRaw(runtime: EmailRuntime, from: string, to: string, message: Uint8Array): Promise<void> {
  try {
    await runtime.sendRaw(from, to, message);
  } catch (error) {
    const msg = errorMessage(error);
    if (isPermanentSendError(msg)) throw new Error(msg, { cause: error });
    throw new TransientError(msg, { cause: error });
  }
}
