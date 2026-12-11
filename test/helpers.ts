import { loadConfig } from "../src/config.ts";
import type { TxtResolver } from "../src/dkim.ts";
import { toBase64 } from "../src/message.ts";

export const enc = (s: string) => new TextEncoder().encode(s.replace(/\r?\n/g, "\r\n"));
export const dec = (b: Uint8Array) => new TextDecoder().decode(b);

export async function withMockFetch(handler: typeof fetch, fn: () => Promise<void>): Promise<void> {
  const original = globalThis.fetch;
  globalThis.fetch = handler;
  try {
    await fn();
  } finally {
    globalThis.fetch = original;
  }
}

export const config = loadConfig({
  ADDRESS: "me@owner.dev",
  INBOX: "owner@mail.test",
  NAME: "Owner",
});

export const NOW = new Date("2026-12-10T12:00:00Z");
export const FRESH_DATE = "Thu, 10 Dec 2026 11:55:00 +0000";

export const rsaKey = (await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
)) as CryptoKeyPair;
const rsaPub = toBase64(new Uint8Array((await crypto.subtle.exportKey("spki", rsaKey.publicKey)) as ArrayBuffer));

export const edKey = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
const edPub = toBase64(new Uint8Array((await crypto.subtle.exportKey("raw", edKey.publicKey)) as ArrayBuffer));

export const weakRsaKey = (await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 512, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
)) as CryptoKeyPair;
const weakRsaPub = toBase64(
  new Uint8Array((await crypto.subtle.exportKey("spki", weakRsaKey.publicKey)) as ArrayBuffer),
);

const dnsRecords: Record<string, string[]> = {
  "s1._domainkey.mail.test": [`v=DKIM1; k=rsa; p=${rsaPub}`],
  "ed1._domainkey.mail.test": [`v=DKIM1; k=ed25519; p=${edPub}`],
  "weak._domainkey.mail.test": [`v=DKIM1; k=rsa; p=${weakRsaPub}`],
  "revoked._domainkey.mail.test": ["v=DKIM1; k=rsa; p="],
  "strict._domainkey.mail.test": [`v=DKIM1; k=rsa; t=s; p=${rsaPub}`],
  "testing._domainkey.mail.test": [`v=DKIM1; k=rsa; t=y; p=${rsaPub}`],
  "sha1only._domainkey.mail.test": [`v=DKIM1; k=rsa; h=sha1; p=${rsaPub}`],
  "nonemail._domainkey.mail.test": [`v=DKIM1; k=rsa; s=web; p=${rsaPub}`],
  "badpub._domainkey.mail.test": ["v=DKIM1; k=rsa; p=AAAA"],
};

export const resolveTxt: TxtResolver = async (name) => dnsRecords[name.toLowerCase()] ?? [];

export async function signEmail(opts: {
  headers: string[];
  body: string;
  signed: string[];
  prefixHeaders?: string[];
  algo?: "rsa-sha256" | "ed25519-sha256";
  selector?: string;
  key?: CryptoKey;
  canon?: "relaxed/relaxed" | "simple/simple";
  extraTags?: string;
}): Promise<Uint8Array> {
  const algo = opts.algo ?? "rsa-sha256";
  const selector = opts.selector ?? (algo === "ed25519-sha256" ? "ed1" : "s1");
  const key = opts.key ?? (algo === "ed25519-sha256" ? edKey.privateKey : rsaKey.privateKey);
  const canon = opts.canon ?? "relaxed/relaxed";
  const [hMode, bMode] = canon.split("/") as ["relaxed" | "simple", "relaxed" | "simple"];

  const rawLines = opts.body === "" ? [] : opts.body.replace(/\r?\n/g, "\n").split("\n");
  if (rawLines.at(-1) === "") rawLines.pop();
  const canonBodyLines =
    bMode === "relaxed" ? rawLines.map((l) => l.replace(/[ \t]+$/g, "").replace(/[ \t]+/g, " ")) : [...rawLines];
  while (canonBodyLines.length > 0 && canonBodyLines.at(-1) === "") canonBodyLines.pop();
  const canonBodyStr =
    canonBodyLines.length === 0 ? (bMode === "simple" ? "\r\n" : "") : `${canonBodyLines.join("\r\n")}\r\n`;

  const bh = toBase64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonBodyStr))));
  const dkimPrefix =
    `DKIM-Signature: v=1; a=${algo}; c=${canon}; d=mail.test; s=${selector};` +
    (opts.extraTags ? ` ${opts.extraTags};` : "") +
    ` h=${opts.signed.join(":")}; bh=${bh}; b=`;

  const canonHdr = (line: string) => {
    const crlf = line.replace(/\r?\n/g, "\r\n");
    if (hMode === "simple") return crlf;
    const colon = crlf.indexOf(":");
    return `${crlf.slice(0, colon).toLowerCase().trimEnd()}:${crlf
      .slice(colon + 1)
      .replace(/\r\n([ \t])/g, "$1")
      .replace(/[ \t]+/g, " ")
      .replace(/^ +| +$/g, "")}`;
  };

  const used = new Array<boolean>(opts.headers.length).fill(false);
  const parts: string[] = [];
  for (const wanted of opts.signed.map((h) => h.toLowerCase())) {
    for (let i = opts.headers.length - 1; i >= 0; i--) {
      const k = opts.headers[i].slice(0, opts.headers[i].indexOf(":")).trim().toLowerCase();
      if (!used[i] && k === wanted) {
        used[i] = true;
        parts.push(`${canonHdr(opts.headers[i])}\r\n`);
        break;
      }
    }
  }
  parts.push(canonHdr(dkimPrefix));

  const signingInput = new TextEncoder().encode(parts.join(""));
  const sig = await crypto.subtle.sign(
    algo === "ed25519-sha256" ? { name: "Ed25519" } : "RSASSA-PKCS1-v1_5",
    key,
    algo === "ed25519-sha256" ? await crypto.subtle.digest("SHA-256", signingInput) : signingInput,
  );
  const b = toBase64(new Uint8Array(sig));

  return enc(`${[...(opts.prefixHeaders ?? []), `${dkimPrefix}${b}`, ...opts.headers].join("\n")}\n\n${opts.body}`);
}

export async function signedOwnerEmail(
  opts: {
    from?: string;
    to?: string | null;
    cc?: string;
    date?: string;
    signed?: string[];
    spf?: boolean;
    spfMailFrom?: string;
    prefixHeaders?: string[];
    algo?: "rsa-sha256" | "ed25519-sha256";
    selector?: string;
    key?: CryptoKey;
    canon?: "relaxed/relaxed" | "simple/simple";
    extraTags?: string;
  } = {},
): Promise<Uint8Array> {
  const spfMailFrom = opts.spfMailFrom ?? "owner@mail.test";
  const spf = opts.spf === false ? `spf=fail smtp.mailfrom=${spfMailFrom}` : `spf=pass smtp.mailfrom=${spfMailFrom}`;
  return signEmail({
    prefixHeaders: opts.prefixHeaders ?? [
      "Received: from mx.mail.test by cloudflare-email.net",
      `Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=mail.test; ${spf}`,
      "Received: by mx.mail.test",
    ],
    headers: [
      `From: ${opts.from ?? "Owner <owner@mail.test>"}`,
      ...(opts.to === null ? [] : [`To: ${opts.to ?? "Alice <alice@example.com.r.owner.dev>"}`]),
      ...(opts.cc ? [`Cc: ${opts.cc}`] : []),
      `Date: ${opts.date ?? FRESH_DATE}`,
      "Subject: Re: hello",
      "Message-ID: <m1@mail.test>",
      "Content-Type: text/plain; charset=utf-8",
    ],
    body: "Thanks!\n",
    signed: opts.signed ?? ["from", "to", "cc", "date", "subject", "message-id"],
    algo: opts.algo,
    selector: opts.selector,
    key: opts.key,
    canon: opts.canon,
    extraTags: opts.extraTags,
  });
}
