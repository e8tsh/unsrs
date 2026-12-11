// Mail from the world to you: rewrite it so that replying goes through the
// relay address, then deliver it to the inbox.

import {
  domainOf,
  formatList,
  formatMailbox,
  isOwnAddress,
  isRelayAddress,
  isValidAddress,
  type Mailbox,
  parseAddressList,
  phrase,
  sameAddress,
  toRelayAddress,
  toSenderRelayAddress,
} from "./address.ts";
import { trustedResults, trustedSpamScore } from "./cloudflare.ts";
import type { Config } from "./config.ts";
import {
  concat,
  getAll,
  getLast,
  getLastHeader,
  type Header,
  header,
  parseEntity,
  rfc2822Date,
  utf8Encoder,
} from "./message.ts";
import { MIME_HEADERS } from "./mime.ts";

const RELAY_HEADER = "X-Unsrs";
export const UNREPLYABLE_LOCAL = "unreplyable";

const MAX_REFERENCES_LENGTH = 1900;
const COPIED_HEADERS = [
  ...MIME_HEADERS,
  "in-reply-to",
  "list-id",
  "auto-submitted",
  "thread-topic",
  "thread-index",
] as const;

type Inbound = { drop: string } | { from: string; message: Uint8Array };

export function prepareInbound(raw: Uint8Array, envelopeFrom: string, config: Config): Inbound {
  const { headers, body } = parseEntity(raw);
  const alreadyRelayed = getAll(headers, RELAY_HEADER.toLowerCase()).some(
    (h) => h.value.trim().toLowerCase() === config.relay.domain,
  );
  if (alreadyRelayed) return { drop: "already relayed" };

  const [sender] = parseAddressList(getLast(headers, "from")).mailboxes;
  const senderAddress = sender?.address ?? envelopeFrom;
  const isOwner = (addr: string) =>
    Boolean(addr) &&
    (sameAddress(addr, config.inbox) ||
      sameAddress(addr, config.address) ||
      isRelayAddress(addr, config.relay) ||
      (config.catchAll && isOwnAddress(addr, config.relay)));
  if (isOwner(senderAddress) || isOwner(envelopeFrom)) {
    return { drop: "sent by the owner" };
  }

  const replyTargets = parseAddressList(getLast(headers, "reply-to")).mailboxes;
  // Omit own-domain addresses from Reply-To so replying never loops back into "sent by the owner".
  const replyTo = toRelayList(replyTargets, config, false);
  const effectiveReplyTo = replyTo.length
    ? replyTo
    : toRelayList([sender ?? { name: "", address: envelopeFrom }], config, false);
  const to = toRelayList(parseAddressList(getLast(headers, "to")).mailboxes, config, true);
  const cc = toRelayList(parseAddressList(getLast(headers, "cc")).mailboxes, config, true);

  const tag = subjectTag(headers, senderAddress, config);
  const subjectHeader = getLastHeader(headers, "subject");
  const subjectLine = !tag && subjectHeader ? subjectHeader.raw : header("Subject", tag + (subjectHeader?.value ?? ""));
  const dateLine = getLastHeader(headers, "date")?.raw ?? header("Date", rfc2822Date());

  const copied = COPIED_HEADERS.flatMap((name) => {
    const h = getLastHeader(headers, name);
    return h ? [h.raw] : [];
  });

  const fromAddress = toSenderRelayAddress(senderAddress, config.relay) ?? config.address;
  const lines = [
    header("From", `${phrase(sender?.name || senderAddress)} <${fromAddress}>`),
    header(
      "Reply-To",
      effectiveReplyTo.length ? formatList(effectiveReplyTo) : `${UNREPLYABLE_LOCAL}@${config.relay.domain}`,
    ),
    header("To", to.length ? formatList(to) : formatMailbox({ name: config.name, address: config.inbox })),
    ...(cc.length ? [header("Cc", formatList(cc))] : []),
    dateLine,
    subjectLine,
    header("Message-ID", `<${crypto.randomUUID()}@${config.relay.domain}>`),
    ...references(headers),
    ...listUnsubscribe(headers),
    ...copied,
    header(RELAY_HEADER, config.relay.domain),
  ];
  return { from: fromAddress, message: concat([utf8Encoder.encode(`${lines.join("\r\n")}\r\n\r\n`), body]) };
}

function toRelayList(mailboxes: Mailbox[], config: Config, keepOwn: boolean): Mailbox[] {
  return mailboxes.flatMap((m) => {
    if (sameAddress(m.address, config.inbox)) return [];
    if (isOwnAddress(m.address, config.relay)) {
      if (!keepOwn || !isValidAddress(m.address) || isRelayAddress(m.address, config.relay)) return [];
      if (sameAddress(m.address, config.address)) {
        return [{ name: m.name || config.name, address: config.inbox }];
      }
      if (config.catchAll && domainOf(m.address) === config.relay.domain) {
        return [{ name: m.name || m.address, address: config.inbox }];
      }
      return [m];
    }
    const relayed = toRelayAddress(m.address, config.relay);
    return relayed ? [{ ...m, address: relayed }] : [];
  });
}

function subjectTag(headers: Header[], senderAddress: string, config: Config): string {
  const score = trustedSpamScore(headers);
  if (config.spamThreshold !== null && score !== null && score >= config.spamThreshold) return "[spam] ";
  const results = trustedResults(headers);
  if (!results) return "[unverified] ";
  const dmarc = results.find((r) => r.method === "dmarc");
  if (dmarc?.result === "pass") return "";
  if (dmarc?.result === "fail") return "[unverified] ";
  const senderDomain = domainOf(senderAddress);
  const authenticated = results.some(
    (r) =>
      (r.method === "dkim" && r.result === "pass" && alignedDomain(r.props["header.d"] ?? "", senderDomain)) ||
      (r.method === "spf" &&
        r.result === "pass" &&
        alignedDomain(domainOf(r.props["smtp.mailfrom"] ?? ""), senderDomain)),
  );
  return authenticated ? "" : "[unverified] ";
}

function alignedDomain(authDomain: string, fromDomain: string): boolean {
  const a = authDomain.trim().toLowerCase();
  const b = fromDomain.trim().toLowerCase();
  return Boolean(a && b) && (a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`));
}

// Cloudflare replaces our Message-ID, so the original one rides along in
// References. Keep the thread root plus as many recent IDs as fit under the cap.
function references(headers: Header[]): string[] {
  const ids = [...(getLast(headers, "references")?.match(/<[^<>\s]+>/g) ?? [])];
  const messageId = getLast(headers, "message-id")?.match(/<[^<>\s]+>/)?.[0];
  if (messageId) ids.push(messageId);
  if (ids.length === 0) return [];
  if (ids.length <= 2) return [header("References", ids.join(" "))];

  const first = ids[0];
  const kept: string[] = [];
  let length = first.length;
  for (let i = ids.length - 1; i >= 1; i--) {
    const nextLength = length + 1 + ids[i].length;
    if (nextLength > MAX_REFERENCES_LENGTH && kept.length > 0) break;
    kept.push(ids[i]);
    length = nextLength;
  }
  return [header("References", [first, ...kept.reverse()].join(" "))];
}

// Unsubscribe links are kept, mailto ones are not: clicking those would mail
// the list straight from your inbox.
function listUnsubscribe(headers: Header[]): string[] {
  const links = getLast(headers, "list-unsubscribe")?.match(/<https:\/\/[^<>\s]+>/gi);
  if (!links) return [];
  const post = getLast(headers, "list-unsubscribe-post")?.trim();
  const validPost = post && /^list-unsubscribe=one-click$/i.test(post) ? post : undefined;
  return [
    header("List-Unsubscribe", links.join(", ")),
    ...(validPost ? [header("List-Unsubscribe-Post", validPost)] : []),
  ];
}
