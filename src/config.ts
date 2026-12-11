import { domainOf, isOwnAddress, isRelayAddress, isValidAddress, isValidDnsName, type Relay } from "./address.ts";

export interface Env {
  EMAIL: SendEmail;

  ADDRESS: string;
  INBOX: string;
  NAME?: string;
  RELAY_SUBDOMAIN?: string;
  CATCH_ALL?: string;
  SPAM_THRESHOLD?: string;
  ALLOWED_RECIPIENTS?: string;
  STRICT_RECIPIENT?: string;

  PROVIDER?: string;
  PROVIDER_KEY?: string;
  SCALEWAY_PROJECT_ID?: string;
  SCALEWAY_REGION?: string;
}

const DOTENV_KEY_MAP: Record<Exclude<keyof Env, "EMAIL" | "PROVIDER_KEY"> | "WORKER_NAME", true> = {
  WORKER_NAME: true,
  ADDRESS: true,
  INBOX: true,
  NAME: true,
  RELAY_SUBDOMAIN: true,
  CATCH_ALL: true,
  SPAM_THRESHOLD: true,
  ALLOWED_RECIPIENTS: true,
  STRICT_RECIPIENT: true,
  PROVIDER: true,
  SCALEWAY_PROJECT_ID: true,
  SCALEWAY_REGION: true,
};
const KNOWN_DOTENV_KEYS = new Set<string>(Object.keys(DOTENV_KEY_MAP));

/**
 * Selects deploy-time env values (`.env` only when present, else `shellEnv`)
 * and warns on `PROVIDER_KEY` or unknown keys in `.env`.
 */
export function resolveDeployEnv(
  fileEnv: Record<string, string | undefined> | null,
  shellEnv: Record<string, string | undefined>,
  onWarning?: (message: string) => void,
): Record<string, string | undefined> {
  if (fileEnv === null) return shellEnv;
  for (const key of Object.keys(fileEnv)) {
    if (key === "PROVIDER_KEY") {
      onWarning?.(
        'unsrs: PROVIDER_KEY in .env is ignored — set it with "pnpm exec cf workers secrets update PROVIDER_KEY"',
      );
    } else if (!KNOWN_DOTENV_KEYS.has(key)) {
      onWarning?.(`unsrs: ignoring unknown env key "${key}" in .env`);
    }
  }
  return fileEnv;
}

// DNS max domain length (253) minus the shortest valid external domain (e.g. "a.co" = 4 chars).
const MAX_RELAY_SUFFIX_LENGTH = 253 - 4;

type Provider = "cloudflare" | "resend" | "scaleway";

export interface Config {
  address: string;
  inbox: string;
  name: string;
  /** Relay suffix format: `.${subdomain}.${domain}` (e.g. `.r.yourdomain.tld`). */
  relay: Relay;
  catchAll: boolean;
  spamThreshold: number | null;
  allowedRecipients: string[];
  strictRecipient: boolean;
  provider: Provider;
  providerKey: string;
  scalewayProjectId: string;
  scalewayRegion: string;
}

export function parseBool(name: string, raw: string | undefined, fallback: boolean): boolean {
  const value = raw?.trim().toLowerCase() ?? "";
  if (value === "") return fallback;
  if (value === "true") return true;
  if (value === "false") return false;
  throw new Error(`invalid ${name} "${raw}" (expected "true" or "false")`);
}

export function loadConfig(env: Partial<Env>): Config {
  const address = (env.ADDRESS ?? "").trim().toLowerCase();
  if (!address) throw new Error("ADDRESS is not set");
  if (!isValidAddress(address)) throw new Error(`invalid ADDRESS "${env.ADDRESS}"`);
  const domain = domainOf(address);

  const subdomain = (env.RELAY_SUBDOMAIN?.trim() || "r").toLowerCase();
  if (!isValidDnsName(subdomain)) {
    throw new Error(`invalid RELAY_SUBDOMAIN "${env.RELAY_SUBDOMAIN}"`);
  }
  const suffix = `.${subdomain}.${domain}`;
  if (suffix.length > MAX_RELAY_SUFFIX_LENGTH) {
    throw new Error("RELAY_SUBDOMAIN + domain is too long for relay addresses");
  }
  const relay = { domain, subdomain, suffix };
  if (isRelayAddress(address, relay)) throw new Error(`invalid ADDRESS "${env.ADDRESS}"`);

  const inbox = (env.INBOX ?? "").trim().toLowerCase();
  if (!inbox) throw new Error("INBOX is not set");
  if (!isValidAddress(inbox) || isOwnAddress(inbox, relay)) {
    throw new Error(`invalid INBOX "${env.INBOX}"`);
  }

  const provider = (env.PROVIDER?.trim() || "cloudflare").toLowerCase();
  if (provider !== "cloudflare" && provider !== "resend" && provider !== "scaleway") {
    throw new Error(`unknown PROVIDER "${env.PROVIDER}"`);
  }

  const providerKey = env.PROVIDER_KEY?.trim() ?? "";

  const scalewayProjectId = env.SCALEWAY_PROJECT_ID?.trim() ?? "";
  const scalewayRegion = (env.SCALEWAY_REGION?.trim() || "fr-par").toLowerCase();
  if (provider === "scaleway") {
    if (!scalewayProjectId) throw new Error("SCALEWAY_PROJECT_ID is not set");
    if (!/^[a-z]{2}-[a-z]+$/.test(scalewayRegion)) {
      throw new Error(`invalid SCALEWAY_REGION "${env.SCALEWAY_REGION}"`);
    }
  }

  const rawThreshold = env.SPAM_THRESHOLD?.trim() ?? "";
  let spamThreshold: number | null = null;
  if (rawThreshold !== "") {
    const parsed = Number(rawThreshold);
    if (!Number.isFinite(parsed)) throw new Error(`invalid SPAM_THRESHOLD "${env.SPAM_THRESHOLD}"`);
    spamThreshold = parsed;
  }

  const allowedRecipients = [
    ...new Set(
      (env.ALLOWED_RECIPIENTS ?? "")
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    ),
  ];
  for (const recipient of allowedRecipients) {
    if (!isValidAddress(recipient)) throw new Error(`invalid ALLOWED_RECIPIENTS entry "${recipient}"`);
  }

  return {
    address,
    inbox,
    name: env.NAME?.trim() ?? "",
    relay,
    catchAll: parseBool("CATCH_ALL", env.CATCH_ALL, false),
    spamThreshold,
    allowedRecipients,
    strictRecipient: parseBool("STRICT_RECIPIENT", env.STRICT_RECIPIENT, false),
    provider,
    providerKey,
    scalewayProjectId,
    scalewayRegion,
  };
}

/** Validates deploy-only settings (`WORKER_NAME`) that are not runtime string bindings. */
export function loadDeployOptions(env: Record<string, string | undefined>): {
  workerName: string;
} {
  const workerName = (env.WORKER_NAME?.trim() || "unsrs").toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(workerName)) {
    throw new Error(`invalid WORKER_NAME "${env.WORKER_NAME}"`);
  }
  return { workerName };
}

/**
 * Least-privilege destination list for Cloudflare's `send_email` binding:
 * - REST providers only use EMAIL for inbound delivery and notices to INBOX.
 * - Cloudflare provider with ALLOWED_RECIPIENTS always includes INBOX too.
 * - Empty array means unrestricted destinations.
 */
export function sendEmailDestinations(config: Config): string[] {
  if (config.provider !== "cloudflare") return [config.inbox];
  if (config.allowedRecipients.length > 0) return [...new Set([...config.allowedRecipients, config.inbox])];
  return [];
}
