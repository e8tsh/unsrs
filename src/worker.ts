import { verifyOwner } from "./auth.ts";
import { type Config, type Env, loadConfig } from "./config.ts";
import { buildExposureWarning, buildGroupFailureWarning, classifyRoute, planDelivery } from "./delivery.ts";
import type { TxtResolver } from "./dkim.ts";
import { cloudflareError, DeliveryError, failureCode, TransientError } from "./errors.ts";
import { parseEntity } from "./message.ts";
import { prepareOutbound } from "./outbound.ts";
import { checkRawSize, sendApi } from "./providers.ts";
import { forwardInbound } from "./stream.ts";

export interface IncomingEmail {
  from: string;
  to: string;
  raw: ReadableStream<Uint8Array>;
  rawSize?: number;
  setReject(reason: string): void;
}

export interface EmailContext {
  waitUntil(promise: Promise<unknown>): void;
}

export interface EmailRuntime {
  sendRaw(from: string, to: string, message: Uint8Array | ReadableStream<Uint8Array>): Promise<string | undefined>;
  resolveTxt?: TxtResolver;
  now?: Date;
}

type Outcome =
  | { result: "accepted_by_provider"; providerMessageId?: string }
  | { result: "dropped"; detail: string }
  | { result: "rejected"; detail: string; smtpReject: string };

function accepted(id: string | undefined): Outcome {
  // Only provider receipts, never Message-ID from the original email.
  const validId = id && /^[a-zA-Z0-9._:-]{1,256}$/.test(id);
  return { result: "accepted_by_provider", ...(validId ? { providerMessageId: id } : {}) };
}

export async function runEmail(
  message: IncomingEmail,
  env: Env,
  ctx: EmailContext,
  runtime: EmailRuntime,
): Promise<void> {
  const requestId = crypto.randomUUID();
  let config: Config;
  try {
    config = loadConfig(env);
  } catch {
    // Invalid settings can contain addresses. Keep those out of logs and thrown errors.
    console.log({ requestId, result: "tempfail", detail: "invalid_config" });
    throw new TransientError("invalid_config");
  }

  const route = classifyRoute(message.to, config);
  const event = {
    requestId,
    route,
    provider: route === "send" ? config.provider : "cloudflare",
    bytes: message.rawSize,
  };
  let outcome: Outcome;
  try {
    switch (route) {
      case "receive":
        outcome = await receive(message, config, runtime);
        break;
      case "send":
        outcome = await send(message, config, runtime, (notice) => {
          ctx.waitUntil(
            deliverRaw(runtime, config.address, config.inbox, notice).catch((error) =>
              console.error({ requestId, result: "notice_failed", detail: failureCode(error) }),
            ),
          );
        });
        break;
      case "unreplyable":
        throw new DeliveryError("unreplyable", "this sender's address can't be replied to");
      case "unknown":
        throw new DeliveryError("unknown_address", "unknown address");
    }
  } catch (error) {
    const detail = failureCode(error);
    if (error instanceof TransientError) {
      console.log({ ...event, result: "tempfail", detail });
      throw error;
    }
    outcome = {
      result: "rejected",
      detail,
      smtpReject: error instanceof DeliveryError ? error.smtpReject : "delivery failed",
    };
  }

  console.log({ ...event, ...outcome });
  if (outcome.result === "rejected") message.setReject(outcome.smtpReject);
}

async function readRaw(message: IncomingEmail, provider: Config["provider"]): Promise<Uint8Array> {
  if (message.rawSize !== undefined) checkRawSize(message.rawSize, provider);
  const bytes = new Uint8Array(await new Response(message.raw).arrayBuffer());
  checkRawSize(bytes.length, provider);
  return bytes;
}

async function receive(message: IncomingEmail, config: Config, runtime: EmailRuntime): Promise<Outcome> {
  const inbound = await forwardInbound(message, config, (from, raw) => deliverRaw(runtime, from, config.inbox, raw));
  if ("drop" in inbound) return { result: "dropped", detail: inbound.drop };
  return accepted(inbound.id);
}

async function send(
  message: IncomingEmail,
  config: Config,
  runtime: EmailRuntime,
  notify: (notice: Uint8Array) => void,
): Promise<Outcome> {
  const entity = parseEntity(await readRaw(message, config.provider));
  const verdict = await verifyOwner(entity, message, config.inbox, config.relay, {
    requireSignedTo: config.requireSignedTo,
    resolveTxt: runtime.resolveTxt,
    now: runtime.now,
  });
  if (!verdict.ok) {
    return { result: "rejected", detail: verdict.reason, smtpReject: verdict.smtpReject ?? "not allowed" };
  }

  const outbound = prepareOutbound(entity, message.to, config);
  if (!outbound) throw new DeliveryError("invalid_address", "invalid address");
  const plan = planDelivery(outbound, verdict.via, config);
  // A direct copy leaves through the owner's client independently of our submission.
  if (plan.warnExposed) notify(buildExposureWarning(config, outbound.exposed));

  if (plan.action === "send-raw") {
    return accepted(await deliverRaw(runtime, config.address, plan.recipient, outbound.buildMessage()));
  }
  try {
    return accepted(await sendApi(config, plan, entity, outbound.buildMessage));
  } catch (error) {
    if (outbound.first && !(error instanceof TransientError) && plan.to.length + plan.cc.length > 1) {
      const recipients = [...plan.to, ...plan.cc].map((m) => m.address);
      notify(buildGroupFailureWarning(config, recipients, failureCode(error)));
    }
    throw error;
  }
}

export async function deliverRaw(
  runtime: EmailRuntime,
  from: string,
  to: string,
  message: Uint8Array | ReadableStream<Uint8Array>,
) {
  const buffered = message instanceof Uint8Array;
  if (buffered) checkRawSize(message.length, "cloudflare");
  for (let attempt = 0; ; attempt++) {
    try {
      return await runtime.sendRaw(from, to, message);
    } catch (error) {
      if (error instanceof DeliveryError || error instanceof TransientError) throw error;
      const failure = cloudflareError(error);
      if (attempt || !buffered || failure.message !== "E_RATE_LIMIT_EXCEEDED") throw failure;
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
}
