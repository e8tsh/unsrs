// Sending through Resend or Scaleway Transactional Email.

import PostalMime, { type Email } from "postal-mime";
import { formatMailbox, type Mailbox } from "./address.ts";
import { prepareAttachment } from "./calendar.ts";
import type { Config } from "./config.ts";
import { DeliveryError, TransientError } from "./errors.ts";
import { concat, type Entity, getLast, utf8Encoder } from "./message.ts";

interface ApiDelivery {
  to: Mailbox[];
  cc: Mailbox[];
  idempotencyKey?: string;
}

interface ProviderRequest {
  url: string;
  headers: Record<string, string>;
  body: ResendBody | ScalewayBody;
}

interface ResendBody {
  from: string;
  to: string[];
  cc?: string[];
  subject: string;
  text?: string;
  html?: string;
  headers?: Record<string, string>;
  attachments?: Array<{ filename: string; content: string; content_type: string; content_id?: string }>;
}

interface ScalewayAddress {
  email: string;
  name?: string;
}

interface ScalewayBody {
  project_id: string;
  from: ScalewayAddress;
  to: ScalewayAddress[];
  cc?: ScalewayAddress[];
  subject: string;
  text?: string;
  html?: string;
  additional_headers?: Array<{ key: string; value: string }>;
  attachments?: Array<{ name: string; type: string; content: string }>;
}

interface ParsedContent {
  subject: string;
  text: string | undefined;
  html: string | undefined;
  threading: Record<string, string>;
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

const SCALEWAY_BYTES = 2_000_000;
const RESEND_BYTES = 40_000_000;
const MAX_RAW_BYTES = 25 * 1024 * 1024;

export function checkRawSize(bytes: number, provider: Config["provider"]) {
  if (provider === "scaleway" && bytes > SCALEWAY_BYTES) {
    throw new DeliveryError("scaleway_size_limit", "message exceeds 2 MB, send a link instead");
  }
  if (bytes > MAX_RAW_BYTES) throw new DeliveryError("message_too_large", "message exceeds 25 MiB");
}

export async function sendApi(
  config: Config,
  delivery: Pick<ApiDelivery, "to" | "cc">,
  entity: Entity,
  buildMessage: () => Uint8Array,
): Promise<string | undefined> {
  const resend = config.provider === "resend";
  const count = delivery.to.length + delivery.cc.length;
  if (count > (resend ? 50 : 10)) throw new DeliveryError("recipient_limit", "too many recipients");
  if (!config.providerKey) throw new TransientError("provider_key_missing");

  const email = await PostalMime.parse(buildMessage(), { attachmentEncoding: "base64" });
  if (!resend && email.attachments.length > 10) throw new DeliveryError("attachment_limit", "too many attachments");
  const idempotencyKey = resend
    ? await computeIdempotencyKey(
        entity,
        [...delivery.to, ...delivery.cc].map((m) => m.address),
      )
    : undefined;
  const request = buildApiRequest(config, { ...delivery, idempotencyKey }, email);
  const body = JSON.stringify(request.body);
  const limit = resend ? RESEND_BYTES : SCALEWAY_BYTES;
  // UTF-8 needs at most three bytes per UTF-16 code unit. Avoid a second
  // full-size buffer for the common case of small requests.
  if (body.length > limit || (body.length * 3 > limit && utf8Encoder.encode(body).length > limit)) {
    throw new DeliveryError("payload_too_large", "email exceeds provider size limit, send a link instead");
  }

  // Reuse the serialized request, idempotency key and timeout across both attempts.
  const signal = AbortSignal.timeout(15_000);
  const headers = { "Content-Type": "application/json", "User-Agent": "unsrs", ...request.headers };
  for (let attempt = 0; ; attempt++) {
    let response: Response;
    try {
      response = await fetch(request.url, { method: "POST", headers, body, signal });
    } catch {
      if (!attempt && resend && (await waitForRetry(signal, null, 250))) continue;
      throw new TransientError("provider_unavailable");
    }

    // Never retry an accepted submission just because its receipt is absent or unreadable.
    const data = await response.json<{ id?: unknown; emails?: { id?: unknown }[]; name?: string }>().catch(() => null);
    if (response.ok) {
      const id = resend ? data?.id : data?.emails?.[0]?.id;
      return typeof id === "string" ? id : undefined;
    }
    const status = response.status;
    const quota = data?.name === "daily_quota_exceeded" || data?.name === "monthly_quota_exceeded";
    if (resend && status === 429 && quota) throw new TransientError(data.name);
    const concurrent = resend && status === 409 && data?.name === "concurrent_idempotent_requests";
    // Only an explicit rate refusal is safe to replay without provider idempotency.
    const safe = status === 429 || concurrent || (resend && (status === 408 || status >= 500));
    if (
      !attempt &&
      safe &&
      (await waitForRetry(signal, response.headers.get("Retry-After"), status === 429 ? 1000 : 250))
    )
      continue;
    if (resend && response.status === 409) {
      if (data?.name === "invalid_idempotent_request") {
        throw new DeliveryError(
          "invalid_idempotent_request",
          "Resend request changed, check provider activity before resending",
        );
      }
      if (concurrent) throw new TransientError("concurrent_idempotent_requests");
    }
    const code = `provider_http_${status}`;
    if ([408, 409, 429].includes(status) || status >= 500) throw new TransientError(code);
    throw new DeliveryError(code);
  }
}

async function waitForRetry(signal: AbortSignal, hint: string | null, delay: number): Promise<boolean> {
  if (hint !== null) {
    const ms = /^\d+$/.test(hint) ? Number(hint) * 1000 : Date.parse(hint) - Date.now();
    if (!Number.isFinite(ms) || ms > 2000) return false;
    delay = Math.max(delay, ms);
  }
  if (signal.aborted) return false;
  await new Promise((resolve) => setTimeout(resolve, delay));
  return !signal.aborted;
}

export function buildApiRequest(config: Config, delivery: ApiDelivery, email: Email): ProviderRequest {
  let text: string | undefined;
  if (email.text !== undefined) text = email.text;
  else if (email.html === undefined) text = "";
  const content: ParsedContent = {
    subject: email.subject ?? "",
    text,
    html: email.html,
    threading: extractThreading(email),
  };

  return config.provider === "resend"
    ? resendRequest(config, delivery, email, content)
    : scalewayRequest(config, delivery, email, content);
}

function resendRequest(config: Config, delivery: ApiDelivery, email: Email, content: ParsedContent): ProviderRequest {
  const attachments = email.attachments.map((a) => {
    const { name, content, type } = prepareAttachment(a);
    return {
      filename: name,
      content,
      content_type: type,
      ...(a.contentId ? { content_id: a.contentId.replace(/^<|>$/g, "") } : {}),
    };
  });
  const body: ResendBody = {
    from: formatMailbox({ name: config.name, address: config.address }),
    to: delivery.to.map(formatMailbox),
    subject: content.subject,
    ...(delivery.cc.length ? { cc: delivery.cc.map(formatMailbox) } : {}),
    ...(content.text !== undefined ? { text: content.text } : {}),
    ...(content.html !== undefined ? { html: content.html } : {}),
    ...(Object.keys(content.threading).length ? { headers: content.threading } : {}),
    ...(attachments.length ? { attachments } : {}),
  };
  return {
    url: "https://api.resend.com/emails",
    headers: {
      Authorization: `Bearer ${config.providerKey}`,
      ...(delivery.idempotencyKey ? { "Idempotency-Key": delivery.idempotencyKey } : {}),
    },
    body,
  };
}

function scalewayRequest(config: Config, delivery: ApiDelivery, email: Email, content: ParsedContent): ProviderRequest {
  const toScaleway = (m: Mailbox): ScalewayAddress => ({ email: m.address, ...(m.name ? { name: m.name } : {}) });
  const additionalHeaders = Object.entries(content.threading).map(([key, value]) => ({ key, value }));
  const attachments = email.attachments.map(prepareAttachment);
  const body: ScalewayBody = {
    project_id: config.scalewayProjectId,
    from: toScaleway({ name: config.name, address: config.address }),
    to: delivery.to.map(toScaleway),
    subject: content.subject,
    ...(delivery.cc.length ? { cc: delivery.cc.map(toScaleway) } : {}),
    ...(content.text !== undefined ? { text: content.text } : {}),
    ...(content.html !== undefined ? { html: content.html } : {}),
    ...(additionalHeaders.length ? { additional_headers: additionalHeaders } : {}),
    ...(attachments.length ? { attachments } : {}),
  };
  return {
    url: `https://api.scaleway.com/transactional-email/v1alpha1/regions/fr-par/emails`,
    headers: { "X-Auth-Token": config.providerKey },
    body,
  };
}

function extractThreading(email: Email): Record<string, string> {
  const headers: Record<string, string> = {};
  const clean = (s: string) => s.replace(/[\r\n]+/g, " ").trim();
  if (email.inReplyTo) headers["In-Reply-To"] = clean(email.inReplyTo);
  if (email.references) headers.References = clean(email.references);
  return headers;
}
