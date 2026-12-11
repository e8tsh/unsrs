import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";
import { bindings, defineConfig } from "cf/config";
import { loadConfig, loadDeployOptions, resolveDeployEnv, sendEmailDestinations } from "./src/config.ts";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

let fileEnv: Record<string, string | undefined> | null = null;
try {
  fileEnv = parseEnv(readFileSync(".env", "utf8"));
} catch (error) {
  if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
}

const deployEnv = resolveDeployEnv(fileEnv, process.env, (msg) => console.warn(msg));
const { workerName } = loadDeployOptions(deployEnv);
const hasBuildConfig = fileEnv !== null || Boolean(deployEnv.ADDRESS || deployEnv.INBOX);

function buildWorkerEnv() {
  if (!hasBuildConfig) {
    // One-click "Deploy to Cloudflare" supplies ADDRESS and INBOX as runtime Worker secrets.
    return {
      EMAIL: bindings.sendEmail(),
      ADDRESS: bindings.secret(),
      INBOX: bindings.secret(),
    };
  }
  const config = loadConfig(deployEnv);
  const allowedDestinations = sendEmailDestinations(config);
  return {
    EMAIL: bindings.sendEmail(
      allowedDestinations.length > 0
        ? { allowedSenderAddresses: [config.address], allowedDestinationAddresses: allowedDestinations }
        : { allowedSenderAddresses: [config.address] },
    ),
    ADDRESS: bindings.text(config.address),
    INBOX: bindings.text(config.inbox),
    NAME: bindings.text(config.name),
    RELAY_SUBDOMAIN: bindings.text(config.relay.subdomain),
    CATCH_ALL: bindings.text(String(config.catchAll)),
    SPAM_THRESHOLD: bindings.text(config.spamThreshold === null ? "" : String(config.spamThreshold)),
    ALLOWED_RECIPIENTS: bindings.text(config.allowedRecipients.join(",")),
    STRICT_RECIPIENT: bindings.text(String(config.strictRecipient)),
    PROVIDER: bindings.text(config.provider),
    SCALEWAY_PROJECT_ID: bindings.text(config.scalewayProjectId),
    SCALEWAY_REGION: bindings.text(config.scalewayRegion),
    PROVIDER_KEY: config.provider !== "cloudflare" ? bindings.secret() : undefined,
  };
}

export default defineConfig({
  worker: {
    name: workerName,
    entrypoint,
    compatibilityDate: "2026-11-01",
    workersDev: false,
    previewUrls: false,
    observability: { enabled: true },
    env: buildWorkerEnv(),
  },
});
