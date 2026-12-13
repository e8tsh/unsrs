// Mail from you to the world: you wrote to relay addresses, so turn them back
// into real addresses and scrub best-effort traces of your inbox.

import {
  ATEXT,
  domainOf,
  formatList,
  fromRelayAddress,
  isOwnAddress,
  type Mailbox,
  parseAddressList,
  phrase,
  sameAddress,
} from "./address.ts";
import type { Config } from "./config.ts";
import {
  concat,
  decodeWords,
  type Entity,
  encodeWord,
  getLast,
  getLastHeader,
  type Header,
  header,
  rfc2822Date,
  utf8Encoder,
} from "./message.ts";
import { editBody, MIME_HEADERS, type TextEdit } from "./mime.ts";

/** Headers copied from the owner's message onto the outbound message. */
export const OUTBOUND_COPIED_HEADERS = ["in-reply-to", "references", ...MIME_HEADERS] as const;

export interface Outbound {
  /** The correspondent this copy is for (the decoded envelope recipient). */
  recipient: string;
  /** Deduplicated correspondents you wrote to through relay addresses, as they appear in To and Cc. */
  to: Mailbox[];
  cc: Mailbox[];
  /** The recipient was in Bcc. */
  bcc: boolean;
  /** This copy's relay address is the first valid relay address in To/Cc. */
  first: boolean;
  /** Deduplicated addresses your client mailed directly, bypassing the relay. */
  exposed: string[];
  buildMessage(): Uint8Array;
}

export function prepareOutbound(entity: Entity, envelopeTo: string, config: Config): Outbound | null {
  const recipient = fromRelayAddress(envelopeTo, config.relay);
  if (!recipient) return null;

  const { to, cc, relayTargets, exposed } = extractRecipients(entity.headers, config);

  return {
    recipient,
    to: to.decoded,
    cc: cc.decoded,
    bcc: !relayTargets.some((a) => sameAddress(a, envelopeTo)),
    first: relayTargets.length > 0 && sameAddress(relayTargets[0], envelopeTo),
    exposed,
    buildMessage: () => buildMessage(entity, config, recipient, to.shown, cc.shown),
  };
}

function buildMessage(entity: Entity, config: Config, recipient: string, to: Mailbox[], cc: Mailbox[]): Uint8Array {
  const scrub = scrubber(config);
  const { headers, body } = editBody(entity, scrub);
  const subjectHeader = getLastHeader(headers, "subject");
  let subjectLine: string[] = [];
  if (subjectHeader) {
    const decodedSubject = decodeWords(subjectHeader.value);
    const scrubbedSubject = scrub(decodedSubject, "plain");
    subjectLine = [
      scrubbedSubject !== decodedSubject ? header("Subject", encodeWord(scrubbedSubject)) : subjectHeader.raw,
    ];
  }

  const inboxDomain = domainOf(config.inbox);
  const recipientDomains = [recipient, ...to.map((m) => m.address), ...cc.map((m) => m.address)].map(domainOf);
  const stripInboxIds = !recipientDomains.includes(inboxDomain);

  const copied = OUTBOUND_COPIED_HEADERS.flatMap((name) => {
    const h = getLastHeader(headers, name);
    if (!h) return [];
    if (stripInboxIds && (name === "in-reply-to" || name === "references")) {
      return filterMessageIds(h, inboxDomain);
    }
    return [h.raw];
  });

  const lines = [
    header("From", config.name ? `${phrase(config.name)} <${config.address}>` : config.address),
    header("To", to.length ? formatList(to) : "undisclosed-recipients:;"),
    ...(cc.length ? [header("Cc", formatList(cc))] : []),
    header("Date", rfc2822Date()),
    header("Message-ID", `<${crypto.randomUUID()}@${config.relay.domain}>`),
    ...subjectLine,
    ...copied,
  ];

  return concat([utf8Encoder.encode(`${lines.join("\r\n")}\r\n\r\n`), body]);
}

interface ExtractedGroup {
  decoded: Mailbox[];
  shown: Mailbox[];
}

function extractRecipients(headers: Header[], config: Config) {
  const relayTargets: string[] = [];
  const exposed: string[] = [];
  const seenDecoded = new Set<string>();
  const seenExposed = new Set<string>();

  const parseGroup = (name: "to" | "cc"): ExtractedGroup => {
    const decoded: Mailbox[] = [];
    const shown: Mailbox[] = [];
    for (const m of parseAddressList(getLast(headers, name)).mailboxes) {
      const address = fromRelayAddress(m.address, config.relay);
      if (address) {
        const key = address.toLowerCase();
        if (!seenDecoded.has(key)) {
          seenDecoded.add(key);
          relayTargets.push(m.address);
          const item: Mailbox = { name: m.name, address };
          decoded.push(item);
          shown.push(item);
        }
      } else if (!isOwnAddress(m.address, config.relay) && !sameAddress(m.address, config.inbox)) {
        const key = m.address.toLowerCase();
        if (!seenExposed.has(key)) {
          seenExposed.add(key);
          exposed.push(m.address);
        }
        shown.push(m);
      }
    }
    return { decoded, shown };
  };

  return {
    to: parseGroup("to"),
    cc: parseGroup("cc"),
    relayTargets,
    exposed,
  };
}

function filterMessageIds(h: Header, hiddenDomain: string): string[] {
  const ids = h.value.match(/<[^<>\s]+>/g);
  if (!ids) return [h.raw];
  const kept = ids.filter((id) => domainOf(id.slice(1, -1)) !== hiddenDomain);
  if (kept.length === ids.length) return [h.raw];
  if (kept.length === 0) return [];
  const label = h.key === "in-reply-to" ? "In-Reply-To" : "References";
  return [header(label, kept.join(" "))];
}

// Quoted replies, HTML links, and invites can contain relay addresses or your inbox:
// rewrite them best-effort to correspondents' real addresses and your public one.
function scrubber(config: Config): TextEdit {
  const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const at = config.inbox.lastIndexOf("@");
  const inboxLocal = escapeRegex(config.inbox.slice(0, at));
  const inboxDomain = escapeRegex(config.inbox.slice(at + 1));
  const relaySub = escapeRegex(config.relay.subdomain);
  const relayDomain = escapeRegex(config.relay.domain);

  const relayed = new RegExp(
    `(?<![${ATEXT}.])([${ATEXT}.]{1,64})@([a-z0-9-]+(?:\\.[a-z0-9-]+)+)${escapeRegex(config.relay.suffix)}(?!\\.[a-z0-9]|[a-z0-9-])`,
    "gi",
  );
  const senderRelayed = new RegExp(
    `(?<![${ATEXT}.])${relaySub}\\+([a-z0-9._+-]{1,64})=([a-z0-9-]+(?:\\.[a-z0-9-]+)+)@${relayDomain}(?!\\.[a-z0-9]|[a-z0-9-])`,
    "gi",
  );
  const htmlSenderRelayed = new RegExp(
    `(?<![${ATEXT}.])${relaySub}(?:\\+|%2b)([a-z0-9._+-]{1,64})(?:=|%3d)([a-z0-9-]+(?:\\.[a-z0-9-]+)+)(?:@|%40|&#0*64;|&#x0*40;)${relayDomain}(?!\\.[a-z0-9]|[a-z0-9-])`,
    "gi",
  );
  const inbox = new RegExp(`(?<![${ATEXT}.])${escapeRegex(config.inbox)}(?!\\.[a-z0-9]|[a-z0-9-])`, "gi");
  const htmlEncodedInbox = new RegExp(
    `(?<![${ATEXT}.])${inboxLocal}(?:%40|&#0*64;|&#x0*40;)${inboxDomain}(?!\\.[a-z0-9]|[a-z0-9-])`,
    "gi",
  );

  return (text, kind) => {
    let out = text
      .replace(relayed, "$1@$2")
      .replace(senderRelayed, "$1@$2")
      .replace(inbox, () => config.address);
    if (kind === "html") {
      out = out.replace(htmlSenderRelayed, "$1@$2").replace(htmlEncodedInbox, () => config.address);
    }
    return out;
  };
}
