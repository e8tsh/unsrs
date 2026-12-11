// Pure routing, outbound delivery planning, and inbox notice formatting.

import { domainOf, isRelayAddress, type Mailbox, sameAddress } from "./address.ts";
import type { Config } from "./config.ts";
import { UNREPLYABLE_LOCAL } from "./inbound.ts";
import { header, rfc2822Date, utf8Encoder } from "./message.ts";
import type { Outbound } from "./outbound.ts";

type RouteKind = "send" | "receive" | "unreplyable" | "unknown";

export function classifyRoute(envelopeTo: string, config: Config): RouteKind {
  const to = envelopeTo.toLowerCase();
  if (isRelayAddress(to, config.relay)) return "send";
  if (to === `${UNREPLYABLE_LOCAL}@${config.relay.domain}`) return "unreplyable";
  if (to === config.address || (config.catchAll && domainOf(to) === config.relay.domain)) return "receive";
  return "unknown";
}

export type DeliveryPlan =
  | { action: "reject"; detail: string; smtpReject: string }
  | { action: "drop"; detail: string }
  | { action: "send-raw"; recipient: string; detail: string; warnExposed: boolean }
  | { action: "send-api"; to: Mailbox[]; cc: Mailbox[]; detail: string; warnExposed: boolean };

/**
 * Decides how to deliver a verified outbound message across Cloudflare, Resend,
 * and Scaleway while enforcing ALLOWED_RECIPIENTS and SPF single-recipient bounds.
 */
export function planDelivery(outbound: Outbound, via: "signed-recipient" | "spf", config: Config): DeliveryPlan {
  const isAllowed = (address: string) =>
    config.allowedRecipients.length === 0 || config.allowedRecipients.some((a) => sameAddress(a, address));

  if (!isAllowed(outbound.recipient)) {
    return { action: "reject", detail: "recipient not allowed", smtpReject: "not allowed" };
  }

  const warnExposed = (outbound.first || outbound.bcc) && outbound.exposed.length > 0;

  if (config.provider === "cloudflare") {
    return { action: "send-raw", recipient: outbound.recipient, detail: `to ${outbound.recipient}`, warnExposed };
  }

  // When authorized via SPF fallback (Bcc or a provider that doesn't sign To/Cc),
  // deliver only to the verified envelope recipient rather than fanning out to unsigned headers.
  if (outbound.bcc || via === "spf") {
    return {
      action: "send-api",
      to: [{ name: "", address: outbound.recipient }],
      cc: [],
      detail: outbound.bcc ? `bcc to ${outbound.recipient}` : `to ${outbound.recipient}`,
      warnExposed,
    };
  }

  const apiRecipients = [...outbound.to, ...outbound.cc];
  if (!apiRecipients.every((m) => isAllowed(m.address))) {
    return { action: "reject", detail: "recipient not allowed", smtpReject: "not allowed" };
  }
  // Scaleway has no idempotency key, so only the first relay copy dispatches group mail.
  // Resend deduplicates retries and fan-out copies via Idempotency-Key, giving failover if copy #1 expires.
  if (config.provider === "scaleway" && !outbound.first) {
    return { action: "drop", detail: "sent with the first recipient" };
  }

  // REST APIs reject an empty `to` list; promote Cc-only mail to `to`.
  const to = outbound.to.length > 0 ? outbound.to : outbound.cc;
  const cc = outbound.to.length > 0 ? outbound.cc : [];
  return {
    action: "send-api",
    to,
    cc,
    detail: `to ${apiRecipients.map((m) => m.address).join(", ")}`,
    warnExposed,
  };
}

function buildNotice(config: Config, subject: string, body: string): Uint8Array {
  const lines = [
    header("From", config.address),
    header("To", config.inbox),
    header("Subject", subject),
    header("Date", rfc2822Date()),
    header("Message-ID", `<${crypto.randomUUID()}@${config.relay.domain}>`),
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
  ];
  return utf8Encoder.encode(`${lines.join("\r\n")}\r\n\r\n${body}`);
}

/** Builds an exposure warning email to INBOX when the client bypassed the relay. */
export function buildExposureWarning(config: Config, addresses: string[]): Uint8Array {
  return buildNotice(
    config,
    "Your private address was exposed",
    `Your mail client also sent your last message directly to:\r\n\r\n  ${addresses.join("\r\n  ")}\r\n\r\n` +
      `They received it from your private address. To keep it hidden, write to ` +
      `name@their.domain${config.relay.suffix} instead.\r\n`,
  );
}

/**
 * Builds a notice to INBOX when a multi-recipient REST delivery fails permanently,
 * since the sending MTA only receives a bounce for the first relay copy.
 */
export function buildGroupFailureWarning(config: Config, recipients: string[], detail: string): Uint8Array {
  return buildNotice(
    config,
    "Group email delivery failed",
    `Your last group message could not be delivered to any of these recipients:\r\n\r\n` +
      `  ${recipients.join("\r\n  ")}\r\n\r\n` +
      `Reason: ${detail.replace(/[\r\n]+/g, " ").trim()}\r\n`,
  );
}
