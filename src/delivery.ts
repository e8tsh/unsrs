// Pure routing, outbound delivery planning, and inbox notice formatting.

import { domainOf, isRelayAddress, type Mailbox, UNREPLYABLE_LOCAL } from "./address.ts";
import type { Config } from "./config.ts";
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
  | { action: "send-raw"; recipient: string; warnExposed: boolean }
  | { action: "send-api"; to: Mailbox[]; cc: Mailbox[]; warnExposed: boolean };

/**
 * Decides how to deliver a verified outbound message across Cloudflare, Resend,
 * and Scaleway while enforcing SPF single-recipient bounds.
 */
export function planDelivery(outbound: Outbound, via: "signed-recipient" | "spf", config: Config): DeliveryPlan {
  const warnExposed = (outbound.first || outbound.bcc) && outbound.exposed.length > 0;

  if (config.provider === "cloudflare") {
    return { action: "send-raw", recipient: outbound.recipient, warnExposed };
  }

  // Scaleway has no idempotency key. Each copy must stand alone, even if the
  // first To never arrives. SPF fallback and blind copies are always individual.
  if (config.provider === "scaleway" || outbound.bcc || via === "spf") {
    return {
      action: "send-api",
      to: [{ name: "", address: outbound.recipient }],
      cc: [],
      warnExposed,
    };
  }

  // REST APIs reject an empty `to` list; promote Cc-only mail to `to`.
  const to = outbound.to.length > 0 ? outbound.to : outbound.cc;
  const cc = outbound.to.length > 0 ? outbound.cc : [];
  return {
    action: "send-api",
    to,
    cc,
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
    "Auto-Submitted: auto-generated",
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
  ];
  return utf8Encoder.encode(`${lines.join("\r\n")}\r\n\r\n${body}`);
}

/** Builds an exposure warning email to INBOX when the client bypassed the relay. */
export function buildExposureWarning(config: Config, addresses: string[]): Uint8Array {
  return buildNotice(
    config,
    "Your mail app may have sent a direct copy",
    `Your mail app may have sent a direct copy from your private address to the following recipients.\r\n\r\n  ${addresses.join("\r\n  ")}\r\n\r\n` +
      `To keep it hidden, write to name@their.domain${config.relay.suffix} instead.\r\n`,
  );
}

/** Notify the owner of a permanent failure for the Resend group submission. */
export function buildGroupFailureWarning(config: Config, recipients: string[], detail: string): Uint8Array {
  return buildNotice(
    config,
    "Group email submission failed",
    `Check provider activity before resending to these recipients.\r\n\r\n` +
      `  ${recipients.join("\r\n  ")}\r\n\r\n` +
      `Reason: ${detail.replace(/[\r\n]+/g, " ").trim()}\r\n`,
  );
}
