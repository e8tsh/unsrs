import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { buildExposureWarning, buildGroupFailureWarning, classifyRoute, planDelivery } from "../src/delivery.ts";
import { isPermanentSendError } from "../src/errors.ts";
import { getLast, parseEntity } from "../src/message.ts";
import type { Outbound } from "../src/outbound.ts";
import { config, dec } from "./helpers.ts";

const baseOutbound = (overrides: Partial<Outbound> = {}): Outbound => ({
  recipient: "alice@a.com",
  to: [{ name: "Alice", address: "alice@a.com" }],
  cc: [],
  bcc: false,
  first: true,
  exposed: [],
  message: new Uint8Array(),
  ...overrides,
});

describe("routing and delivery planning", () => {
  test("classifies relay, own address, catch-all, unreplyable, and unknown routes", () => {
    assert.equal(classifyRoute("alice@a.com.r.owner.dev", config), "send");
    assert.equal(classifyRoute("unreplyable@owner.dev", config), "unreplyable");
    assert.equal(classifyRoute("me@owner.dev", config), "receive");
    assert.equal(classifyRoute("anything@owner.dev", config), "unknown");
    assert.equal(classifyRoute("anything@owner.dev", { ...config, catchAll: true }), "receive");
    assert.equal(classifyRoute("x@other.dev", config), "unknown");
  });

  test("plans raw send and exposure warning for Cloudflare provider", () => {
    const cfPlan = planDelivery(baseOutbound({ exposed: ["direct@ext.test"] }), "signed-recipient", config);
    assert.deepEqual(cfPlan, {
      action: "send-raw",
      recipient: "alice@a.com",
      detail: "to alice@a.com",
      warnExposed: true,
    });
  });

  test("sends later copies on Resend for idempotent failover, drops them on Scaleway, and promotes Cc-only to To", () => {
    const resendCfg = { ...config, provider: "resend" as const };
    const scalewayCfg = { ...config, provider: "scaleway" as const, scalewayProjectId: "proj-1" };

    const resendSecond = planDelivery(
      baseOutbound({ first: false, exposed: ["direct@ext.test"] }),
      "signed-recipient",
      resendCfg,
    );
    assert.deepEqual(resendSecond, {
      action: "send-api",
      to: [{ name: "Alice", address: "alice@a.com" }],
      cc: [],
      detail: "to alice@a.com",
      warnExposed: false,
    });

    assert.deepEqual(planDelivery(baseOutbound({ first: false }), "signed-recipient", scalewayCfg), {
      action: "drop",
      detail: "sent with the first recipient",
    });

    const ccOnly = planDelivery(
      baseOutbound({ recipient: "bob@b.com", to: [], cc: [{ name: "Bob", address: "bob@b.com" }] }),
      "signed-recipient",
      resendCfg,
    );
    assert.deepEqual(ccOnly, {
      action: "send-api",
      to: [{ name: "Bob", address: "bob@b.com" }],
      cc: [],
      detail: "to bob@b.com",
      warnExposed: false,
    });
  });

  test("restricts SPF and Bcc REST deliveries to the envelope recipient and keeps Bcc exposure warnings", () => {
    const resendCfg = { ...config, provider: "resend" as const };
    const spfOutlook = planDelivery(baseOutbound({ cc: [{ name: "Bob", address: "bob@b.com" }] }), "spf", resendCfg);
    assert.deepEqual(spfOutlook, {
      action: "send-api",
      to: [{ name: "", address: "alice@a.com" }],
      cc: [],
      detail: "to alice@a.com",
      warnExposed: false,
    });

    const bccWarn = planDelivery(
      baseOutbound({ bcc: true, first: false, exposed: ["direct@ext.test"] }),
      "spf",
      resendCfg,
    );
    assert.equal(bccWarn.action, "send-api");
    if (bccWarn.action === "send-api") assert.equal(bccWarn.warnExposed, true);
  });

  test("rejects a disallowed envelope recipient before provider dispatch", () => {
    const restricted = { ...config, allowedRecipients: ["bob@b.com"] };
    assert.deepEqual(planDelivery(baseOutbound({ recipient: "alice@a.com" }), "signed-recipient", restricted), {
      action: "reject",
      detail: "recipient not allowed",
      smtpReject: "not allowed",
    });
  });

  test("enforces ALLOWED_RECIPIENTS consistently across both copies on REST fan-out", () => {
    const restricted = { ...config, provider: "resend" as const, allowedRecipients: ["bob@b.com"] };
    const out = baseOutbound({
      recipient: "bob@b.com",
      first: false,
      to: [
        { name: "", address: "disallowed@evil.com" },
        { name: "", address: "bob@b.com" },
      ],
    });
    assert.deepEqual(planDelivery(out, "signed-recipient", restricted), {
      action: "reject",
      detail: "recipient not allowed",
      smtpReject: "not allowed",
    });
  });

  test("classifies permanent vs transient send errors", () => {
    assert.equal(isPermanentSendError("Destination address is not verified"), true);
    assert.equal(isPermanentSendError("invalid recipient address"), true);
    assert.equal(isPermanentSendError("Message exceeds 25 MiB limit"), true);
    assert.equal(isPermanentSendError("550 5.1.1 user unknown"), true);
    assert.equal(isPermanentSendError("invalid upstream gateway response"), false);
    assert.equal(isPermanentSendError("network timeout connecting to upstream"), false);
  });

  test("builds a CRLF-only RFC 5322 exposure warning email", () => {
    const warn = buildExposureWarning(config, ["direct1@ext.test", "direct2@ext.test"]);
    const raw = dec(warn);
    assert.equal(raw.startsWith("\n"), false);
    assert.doesNotMatch(raw, /[^\r]\n/);

    const parsed = parseEntity(warn);
    assert.equal(getLast(parsed.headers, "from"), "me@owner.dev");
    assert.equal(getLast(parsed.headers, "to"), "owner@mail.test");
    assert.match(dec(parsed.body), /direct1@ext\.test\r\n {2}direct2@ext\.test/);
  });

  test("builds a CRLF-only RFC 5322 group delivery failure notice", () => {
    const notice = buildGroupFailureWarning(config, ["alice@a.com", "bob@b.com"], "resend returned 422:\ninvalid");
    const raw = dec(notice);
    assert.equal(raw.startsWith("\n"), false);
    assert.doesNotMatch(raw, /[^\r]\n/);

    const parsed = parseEntity(notice);
    assert.equal(getLast(parsed.headers, "to"), "owner@mail.test");
    assert.match(dec(parsed.body), /alice@a\.com\r\n {2}bob@b\.com/);
    assert.match(dec(parsed.body), /Reason: resend returned 422: invalid/);
  });
});
