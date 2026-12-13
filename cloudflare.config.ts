import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";
import { bindings, defineConfig } from "cf/config";
import { loadBuildConfig, loadDeployOptions, resolveDeployEnv, sendEmailDestinations } from "./src/config.ts";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

let fileEnv: Record<string, string | undefined> | null = null;
try {
  fileEnv = parseEnv(readFileSync(".env", "utf8"));
} catch (error) {
  if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
}

const deployEnv = resolveDeployEnv(fileEnv, process.env, (msg) => console.warn(msg));
const { workerName } = loadDeployOptions(deployEnv);
const config = loadBuildConfig(deployEnv, fileEnv !== null);

function buildWorkerEnv() {
  if (!config) {
    // One-click "Deploy to Cloudflare" supplies ADDRESS and INBOX as runtime Worker secrets.
    return {
      EMAIL: bindings.sendEmail(),
      ADDRESS: bindings.secret(),
      INBOX: bindings.secret(),
    };
  }
  const allowedDestinations = sendEmailDestinations(config);
  return {
    EMAIL: bindings.sendEmail(
      allowedDestinations.length > 0 ? { allowedDestinationAddresses: allowedDestinations } : undefined,
    ),
    ADDRESS: bindings.text(config.address),
    INBOX: bindings.text(config.inbox),
    NAME: bindings.text(config.name),
    RELAY_SUBDOMAIN: bindings.text(config.relay.subdomain),
    CATCH_ALL: bindings.text(String(config.catchAll)),
    REQUIRE_SIGNED_TO: bindings.text(String(config.requireSignedTo)),
    PROVIDER: bindings.text(config.provider),
    SCALEWAY_PROJECT_ID: bindings.text(config.scalewayProjectId),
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
