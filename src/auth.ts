// Verifies that an outbound message comes from the owner's inbox.
// See SECURITY.md for the full threat model and verification rules.

import {
  domainOf,
  isOwnAddress,
  isRelayAddress,
  parseAddressList,
  parseSingleMailbox,
  type Relay,
  sameAddress,
} from "./address.ts";
import { trustedResults } from "./cloudflare.ts";
import { type TxtResolver, verifyDkim } from "./dkim.ts";
import { type Entity, getAll } from "./message.ts";
import { OUTBOUND_COPIED_HEADERS } from "./outbound.ts";

const MAX_AGE_MS = 10 * 60 * 1000;
const MAX_FUTURE_MS = 5 * 60 * 1000;

// Single-instance headers that must not be duplicated (prevents prepending
// unsigned headers above the bottom-most instance that DKIM verifies).
const SINGLE_HEADERS = ["to", "cc", "date", "subject", ...OUTBOUND_COPIED_HEADERS] as const;

interface Envelope {
  from: string;
  to: string;
}

export interface VerifyOptions {
  resolveTxt?: TxtResolver;
  now?: Date;
  requireSignedTo?: boolean;
}

type Verdict = { ok: true; via: "signed-recipient" | "spf" } | { ok: false; reason: string; smtpReject?: string };

export async function verifyOwner(
  entity: Entity,
  envelope: Envelope,
  inbox: string,
  relay: Relay,
  options: VerifyOptions = {},
): Promise<Verdict> {
  const { headers } = entity;

  const fromHeaders = getAll(headers, "from");
  const from = fromHeaders.length === 1 ? parseSingleMailbox(fromHeaders[0].value) : null;
  if (!from || !sameAddress(from.address, inbox)) {
    return { ok: false, reason: "sender is not the inbox" };
  }

  for (const name of SINGLE_HEADERS) {
    if (getAll(headers, name).length > 1) {
      return { ok: false, reason: `duplicate ${name} header` };
    }
  }

  const now = options.now ?? new Date();
  const inboxDomain = domainOf(inbox);
  const verified = (await verifyDkim(entity, inboxDomain, { resolveTxt: options.resolveTxt, now })).filter(
    (s) => s.signedHeaders.has("from") && s.signedHeaders.has("date"),
  );
  if (verified.length === 0) {
    return { ok: false, reason: "no valid signature from the inbox domain" };
  }

  const dateValue = getAll(headers, "date")[0]?.value;
  const dateMs = dateValue ? Date.parse(dateValue) : Number.NaN;
  if (Number.isNaN(dateMs)) {
    return { ok: false, reason: "missing or invalid date header" };
  }
  const ageMs = now.getTime() - dateMs;
  if (ageMs > MAX_AGE_MS) {
    return { ok: false, reason: "message date outside allowed window", smtpReject: "message too old" };
  }
  if (ageMs < -MAX_FUTURE_MS) {
    return { ok: false, reason: "message date outside allowed window" };
  }

  // Every route also requires SPF for INBOX: a direct recipient holding a signed
  // copy cannot resubmit it from their own server, even to signed relay recipients.
  const results = trustedResults(headers);
  const spfPass =
    results?.some(
      (r) => r.method === "spf" && r.result === "pass" && sameAddress(r.props["smtp.mailfrom"] ?? "", inbox),
    ) ?? false;
  if (!spfPass || !sameAddress(envelope.from, inbox)) {
    return { ok: false, reason: "spf did not pass for the inbox" };
  }

  const toHeader = getAll(headers, "to")[0]?.value;
  const ccHeader = getAll(headers, "cc")[0]?.value;
  const toParsed = parseAddressList(toHeader);
  const ccParsed = parseAddressList(ccHeader);

  // Route 1: signed-recipient route. Every present To/Cc header must be
  // covered by the same passing signature, and one of them must list envelope.to.
  for (const sig of verified) {
    const toCovered = toHeader === undefined || sig.signedHeaders.has("to");
    const ccCovered = ccHeader === undefined || sig.signedHeaders.has("cc");
    if (!toCovered || !ccCovered) continue;

    const listedInTo =
      sig.signedHeaders.has("to") && toParsed.mailboxes.some((m) => sameAddress(m.address, envelope.to));
    const listedInCc =
      sig.signedHeaders.has("cc") && ccParsed.mailboxes.some((m) => sameAddress(m.address, envelope.to));
    if (listedInTo || listedInCc) {
      return { ok: true, via: "signed-recipient" };
    }
  }

  // Route 2: Bcc copies and providers (like Outlook) that don't sign To/Cc rely on SPF alone.
  if (options.requireSignedTo) {
    return { ok: false, reason: "recipient not covered by the signature" };
  }

  // If To or Cc IS covered by a verified signature (e.g. Gmail), refuse SPF
  // fallback when signed recipients contain any external or unparseable address
  // (such as a quoted local part `"a b"@evil.com`).
  const allowedInSignedRecipient = (address: string) =>
    isRelayAddress(address, relay) || isOwnAddress(address, relay) || sameAddress(address, inbox);
  const hasExternal = (parsed: ReturnType<typeof parseAddressList>) =>
    parsed.hasInvalid || parsed.mailboxes.some((m) => !allowedInSignedRecipient(m.address));
  for (const sig of verified) {
    if (
      (sig.signedHeaders.has("to") && hasExternal(toParsed)) ||
      (sig.signedHeaders.has("cc") && hasExternal(ccParsed))
    ) {
      return { ok: false, reason: "signed recipients contain external address" };
    }
  }

  return { ok: true, via: "spf" };
}
