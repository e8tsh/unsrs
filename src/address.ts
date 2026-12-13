// Address lists, DNS domain checks, and relay addresses.
//
// A relay address is the correspondent's address with the relay subdomain
// appended:  alice@example.com  <->  alice@example.com.r.yourdomain.tld

import { decodeWords, encodeWord, stripComments, unquoteString } from "./message.ts";

export interface Mailbox {
  name: string; // display name, unquoted & RFC 2047 decoded
  address: string;
}

export const ATEXT = "A-Za-z0-9!#$%&'*+/=?^_`{|}~\\-";

// RFC 5321 path limit minus the enclosing angle brackets. Accepted addresses are ASCII.
export const MAX_ADDRESS_LENGTH = 254;
export const UNREPLYABLE_LOCAL = "unreplyable";

const MAX_DISPLAY_NAME_LENGTH = 80;
const SAFE_ATOM_PHRASE = new RegExp(`^[${ATEXT} ]+$`);
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const dotAtom = new RegExp(`^[${ATEXT}]+(\\.[${ATEXT}]+)*$`);

export function isValidDnsName(name: string): boolean {
  return Boolean(name) && name.length <= 253 && name.split(".").every((l) => DNS_LABEL.test(l));
}

function isValidDomain(domain: string): boolean {
  if (!isValidDnsName(domain)) return false;
  const labels = domain.split(".");
  return labels.length >= 2 && !/^\d+$/.test(labels.at(-1) ?? "");
}

/**
 * Parses an address list, also flagging whether any non-empty item failed to
 * parse (e.g. a quoted local part like `"a b"@evil.com`).
 */
export function parseAddressList(value: string | undefined): { mailboxes: Mailbox[]; hasInvalid: boolean } {
  if (!value) return { mailboxes: [], hasInvalid: false };
  const mailboxes: Mailbox[] = [];
  let hasInvalid = false;
  for (const item of splitList(value)) {
    const parsed = parseMailbox((stripComments(item) ?? "").trim());
    if (parsed) mailboxes.push(parsed);
    else hasInvalid = true;
  }
  return { mailboxes, hasInvalid };
}

/**
 * Strictly parses a single-mailbox header such as From.
 * Rejects multi-mailbox lists, group syntax, unbalanced quotes/comments,
 * trailing tokens after `>`, and syntactically invalid addresses.
 */
export function parseSingleMailbox(value: string | undefined): Mailbox | null {
  if (!value) return null;
  const clean = stripComments(value, true);
  if (clean === null) return null;

  const trimmed = clean.trim();
  const scan = scanAngleAddr(trimmed, true);
  if (!scan) return null;

  const mailbox = extractMailbox(trimmed, scan);
  return mailbox && isValidAddress(mailbox.address) ? mailbox : null;
}

function parseMailbox(clean: string): Mailbox | null {
  if (!clean) return null;
  const scan = scanAngleAddr(clean, false);
  return scan ? extractMailbox(clean, scan) : null;
}

function scanAngleAddr(text: string, rejectListDelims: boolean): { open: number; close: number } | null {
  let quoted = false;
  let open = -1;
  let close = -1;

  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === "\\") i++;
      else if (c === '"') quoted = false;
      continue;
    }
    if (c === '"') {
      quoted = true;
    } else if (c === "<") {
      if (open !== -1) return null;
      open = i;
    } else if (c === ">") {
      if (open === -1 || close !== -1) return null;
      close = i;
    } else if (rejectListDelims && open === -1 && (c === "," || c === ";" || c === ":")) {
      return null;
    }
  }
  if (quoted) return null;
  if (open !== -1 && (close === -1 || text.slice(close + 1).trim() !== "")) return null;
  return { open, close };
}

function extractMailbox(text: string, scan: { open: number; close: number }): Mailbox | null {
  if (scan.open !== -1) {
    const address = text.slice(scan.open + 1, scan.close).trim();
    const rawName = text.slice(0, scan.open).trim();
    if (!address.includes("@") || /[\r\n\s,<>]/.test(address)) return null;
    return { name: decodeWords(unquoteString(rawName)), address };
  }
  if (!text.includes("@") || /[\r\n\s,<>]/.test(text)) return null;
  return { name: "", address: text };
}

// Splits on commas outside quotes, comments and angle brackets. Group syntax
// ("team: a@x, b@y;") is flattened.
function splitList(value: string): string[] {
  const items: string[] = [];
  let current = "";
  let quoted = false;
  let comment = 0;
  let angle = false;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (quoted || comment) {
      current += c;
      if (c === "\\") current += value[++i] ?? "";
      else if (quoted && c === '"') quoted = false;
      else if (comment && c === "(") comment++;
      else if (comment && c === ")") comment--;
      continue;
    }
    if (c === '"') quoted = true;
    else if (c === "(") comment++;
    else if (c === "<") angle = true;
    else if (c === ">") angle = false;
    else if (!angle && (c === "," || c === ";")) {
      items.push(current);
      current = "";
      continue;
    } else if (!angle && c === ":") {
      current = "";
      continue;
    }
    current += c;
  }
  items.push(current);
  return items.map((s) => s.trim()).filter(Boolean);
}

export function sameAddress(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

export function domainOf(address: string): string {
  const at = address.lastIndexOf("@");
  return at === -1 ? "" : address.slice(at + 1).toLowerCase();
}

/** Formats a display-name phrase safe for an RFC 5322 header. */
export function phrase(name: string): string {
  const clean = [
    ...name
      // biome-ignore lint/suspicious/noControlCharactersInRegex: intentionally stripping ASCII control bytes
      .replace(/[\x00-\x1f\x7f<>"\\]/g, "")
      .replace(/\s+/g, " ")
      .trim(),
  ]
    .slice(0, MAX_DISPLAY_NAME_LENGTH)
    .join("")
    .trim();
  if (!clean) return "";
  if (/[^\x20-\x7e]/.test(clean)) return encodeWord(clean);
  return SAFE_ATOM_PHRASE.test(clean) ? clean : `"${clean}"`;
}

/** Formats a mailbox with a safely quoted or RFC 2047-encoded display name. */
export function formatMailbox(mailbox: Mailbox): string {
  const name = phrase(mailbox.name);
  return name ? `${name} <${mailbox.address}>` : mailbox.address;
}

export function formatList(mailboxes: Mailbox[]): string {
  return mailboxes.map(formatMailbox).join(", ");
}

export interface Relay {
  /** The domain owned by the deployment, e.g. "yourdomain.tld". */
  domain: string;
  /** Subdomain label(s) used for relays, e.g. "r". */
  subdomain: string;
  /** Suffix appended to correspondents' domains, e.g. ".r.yourdomain.tld". */
  suffix: string;
}

const SAFE_SENDER_LOCAL = /^[a-z0-9._+-]+$/i;

/** Whether an address has a valid dot-atom local part and valid multi-label DNS domain. */
export function isValidAddress(address: string): boolean {
  const at = address.lastIndexOf("@");
  if (address.length > MAX_ADDRESS_LENGTH || at <= 0 || address.indexOf("@") !== at) return false;
  const local = address.slice(0, at);
  const domain = address.slice(at + 1).toLowerCase();
  return local.length <= 64 && dotAtom.test(local) && isValidDomain(domain);
}

export function isOwnAddress(address: string, relay: Relay): boolean {
  const domain = domainOf(address);
  return domain === relay.domain || domain.endsWith(`.${relay.domain}`);
}

function isSenderRelayAddress(address: string, relay: Relay): boolean {
  if (domainOf(address) !== relay.domain) return false;
  const at = address.lastIndexOf("@");
  const local = address.slice(0, at).toLowerCase();
  return local.startsWith(`${relay.subdomain}+`) && local.includes("=");
}

export function isRelayAddress(address: string, relay: Relay): boolean {
  return domainOf(address).endsWith(relay.suffix) || isSenderRelayAddress(address, relay);
}

function canRelay(address: string, relay: Relay): boolean {
  return (
    isValidAddress(address) &&
    !isOwnAddress(address, relay) &&
    address.length + relay.suffix.length <= MAX_ADDRESS_LENGTH
  );
}

export function toRelayAddress(address: string, relay: Relay): string | null {
  if (!canRelay(address, relay)) return null;
  const at = address.lastIndexOf("@");
  return `${address.slice(0, at)}@${address.slice(at + 1).toLowerCase()}${relay.suffix}`;
}

/**
 * Encodes an external sender into an apex-domain local part (`r+local=domain@yourdomain`)
 * for inbound From headers so Cloudflare Email Sending accepts it and quoted replies scrub cleanly.
 */
export function toSenderRelayAddress(address: string, relay: Relay): string | null {
  if (!canRelay(address, relay)) return null;
  const at = address.lastIndexOf("@");
  const local = address.slice(0, at);
  const domain = address.slice(at + 1).toLowerCase();
  if (!SAFE_SENDER_LOCAL.test(local)) return null;
  const encodedLocal = `${relay.subdomain}+${local}=${domain}`;
  return encodedLocal.length <= 64 ? `${encodedLocal}@${relay.domain}` : null;
}

export function fromRelayAddress(relayAddress: string, relay: Relay): string | null {
  if (!isValidAddress(relayAddress)) return null;
  if (domainOf(relayAddress).endsWith(relay.suffix)) {
    const at = relayAddress.lastIndexOf("@");
    const domain = relayAddress.slice(at + 1, relayAddress.length - relay.suffix.length).toLowerCase();
    const address = `${relayAddress.slice(0, at)}@${domain}`;
    return canRelay(address, relay) ? address : null;
  }
  if (!isSenderRelayAddress(relayAddress, relay)) return null;
  const at = relayAddress.lastIndexOf("@");
  const local = relayAddress.slice(0, at);
  if (local.length > 64) return null;
  const rest = local.slice(relay.subdomain.length + 1);
  const eq = rest.lastIndexOf("=");
  if (eq <= 0) return null;
  const origLocal = rest.slice(0, eq);
  if (!SAFE_SENDER_LOCAL.test(origLocal)) return null;
  const address = `${origLocal}@${rest.slice(eq + 1).toLowerCase()}`;
  return canRelay(address, relay) ? address : null;
}
