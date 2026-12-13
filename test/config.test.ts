import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { parseEnv } from "node:util";
import {
  loadBuildConfig,
  loadConfig,
  loadDeployOptions,
  resolveDeployEnv,
  sendEmailDestinations,
} from "../src/config.ts";

describe("configuration loading", () => {
  test("rejects the reserved address and a domain too long for it", () => {
    const INBOX = "box@mail.test";
    assert.throws(() => loadConfig({ ADDRESS: "Unreplyable@owner.dev", INBOX }), /reserved/);
    const domain = `${"abc.".repeat(61)}com`;
    assert.throws(() => loadConfig({ ADDRESS: `x@${domain}`, INBOX }), /domain is too long/);
  });

  test("build configuration distinguishes runtime prompts from incomplete settings", () => {
    assert.equal(loadBuildConfig({ NAME: "ambient", WORKER_NAME: "relay" }, false), null);
    assert.throws(() => loadBuildConfig({}, true), /ADDRESS/);
    assert.throws(() => loadBuildConfig({ PROVIDER: "resend" }, false), /ADDRESS/);
    assert.throws(() => loadBuildConfig({ ADDRESS: "me@owner.dev" }, false), /INBOX/);
    const env = { ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", SCALEWAY_PROJECT_ID: "project" };
    assert.throws(() => loadBuildConfig(env, true), /PROVIDER=scaleway/);
    assert.equal(loadBuildConfig({ ...env, PROVIDER: "scaleway" }, true)?.provider, "scaleway");
    assert.equal(resolveDeployEnv(null, { PROVIDER_KEY: "ignored" }).PROVIDER_KEY, undefined);
  });

  test("rejects INBOX on the deployment domain", () => {
    assert.throws(() => loadConfig({ ADDRESS: "me@owner.dev", INBOX: "x@owner.dev" }), /invalid INBOX/);
  });

  test("rejects non-boolean flag values", () => {
    assert.throws(
      () => loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", REQUIRE_SIGNED_TO: "yes" }),
      /invalid REQUIRE_SIGNED_TO/,
    );
  });

  test("rejects unknown PROVIDER and missing Scaleway project ID", () => {
    assert.throws(
      () => loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", PROVIDER: "postmark" }),
      /unknown PROVIDER/,
    );
    assert.throws(
      () => loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", PROVIDER: "scaleway" }),
      /SCALEWAY_PROJECT_ID/,
    );
  });

  test("rejects invalid and over-long RELAY_SUBDOMAIN values", () => {
    assert.throws(
      () => loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", RELAY_SUBDOMAIN: "-bad-" }),
      /invalid RELAY_SUBDOMAIN/,
    );
    const hugeSub = `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}`;
    assert.throws(
      () => loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", RELAY_SUBDOMAIN: hugeSub }),
      /too long/,
    );
  });

  test("loadDeployOptions validates WORKER_NAME", () => {
    assert.deepEqual(loadDeployOptions({}), { workerName: "unsrs" });
    assert.deepEqual(loadDeployOptions({ WORKER_NAME: "my-relay" }), { workerName: "my-relay" });
    assert.throws(() => loadDeployOptions({ WORKER_NAME: "Bad Name!" }), /invalid WORKER_NAME/);
  });

  test("sendEmailDestinations scopes Cloudflare send_email binding with least privilege", () => {
    const cloudflare = loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test" });
    assert.deepEqual(sendEmailDestinations(cloudflare), []);

    const resend = loadConfig({ ADDRESS: "me@owner.dev", INBOX: "owner@mail.test", PROVIDER: "resend" });
    assert.deepEqual(sendEmailDestinations(resend), ["owner@mail.test"]);
  });

  test("resolveDeployEnv ignores shell vars when .env exists and warns on PROVIDER_KEY and unknown keys", () => {
    const ambientShell = { NAME: "wsl-hostname", ADDRESS: "me@owner.dev", INBOX: "owner@mail.test" };
    const fromDotEnv = parseEnv("ADDRESS=me@owner.dev\nINBOX=owner@mail.test\nPROVIDER_KEY=re_123\nDOMAIN=old.dev\n");
    const warnings: string[] = [];
    const envWithFile = resolveDeployEnv(fromDotEnv, ambientShell, (msg) => warnings.push(msg));

    assert.equal(warnings.length, 2);
    assert.equal(envWithFile.PROVIDER_KEY, undefined);
    assert.ok(warnings.some((w) => /PROVIDER_KEY in \.env is ignored/.test(w)));
    assert.ok(warnings.some((w) => /unknown env key "DOMAIN"/.test(w)));
    assert.equal(loadConfig(envWithFile).name, "");
  });

  test("resolveDeployEnv falls back to shell env when .env is absent", () => {
    const ambientShell = { NAME: "wsl-hostname", ADDRESS: "me@owner.dev", INBOX: "owner@mail.test" };
    assert.equal(loadConfig(resolveDeployEnv(null, ambientShell)).name, "wsl-hostname");
  });
});
