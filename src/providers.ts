// Sending through Resend or Scaleway Transactional Email.

import PostalMime, { type Email } from "postal-mime";
import { formatMailbox, type Mailbox } from "./address.ts";
import type { Config } from "./config.ts";
import { errorMessage, TransientError } from "./errors.ts";

interface ApiDelivery {
  to: Mailbox[];
  cc: Mailbox[];
  message: Uint8Array;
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

const MAX_ERROR_BODY_LENGTH = 500;

export async function sendApi(config: Config, delivery: ApiDelivery): Promise<void> {
  if (!config.providerKey) {
    // Tempfail outbound delivery until PROVIDER_KEY is configured, without blocking inbound mail.
    throw new TransientError(`PROVIDER_KEY is not set for ${config.provider}`);
  }

  const email = await PostalMime.parse(delivery.message, { attachmentEncoding: "base64" });
  const request = buildApiRequest(config, delivery, email);

  let response: Response;
  try {
    response = await fetch(request.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "unsrs", ...request.headers },
      body: JSON.stringify(request.body),
      signal: AbortSignal.timeout(15_000),
    });
  } catch (error) {
    throw new TransientError(errorMessage(error), { cause: error });
  }

  if (!response.ok) {
    const rawBody = (await response.text()).trim();
    const body = rawBody.length > MAX_ERROR_BODY_LENGTH ? `${rawBody.slice(0, MAX_ERROR_BODY_LENGTH)}…` : rawBody;
    const detail = `${config.provider} returned ${response.status}: ${body}`;
    if (response.status === 409 || response.status === 429 || response.status >= 500) {
      throw new TransientError(detail);
    }
    throw new Error(detail);
  }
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
  const attachments = email.attachments.map((a) => ({
    filename: a.filename ?? "attachment",
    content: String(a.content),
    content_type: a.mimeType,
    ...(a.contentId ? { content_id: a.contentId.replace(/^<|>$/g, "") } : {}),
  }));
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
  const attachments = email.attachments.map((a) => ({
    name: a.filename ?? "attachment",
    type: a.mimeType,
    content: String(a.content),
  }));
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
    url: `https://api.scaleway.com/transactional-email/v1alpha1/regions/${config.scalewayRegion}/emails`,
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
