import assert from "node:assert/strict";
import { test } from "node:test";
import PostalMime from "postal-mime";
import { decodeBase64Lenient, parseEntity } from "../src/message.ts";
import { prepareOutbound } from "../src/outbound.ts";
import { buildApiRequest } from "../src/providers.ts";
import { config, dec, enc } from "./helpers.ts";

function calendar(method: string, status: string, sequence: number, uid = "original@example.org") {
  const raw = enc(
    [
      "To: alice@example.org.r.owner.dev",
      "Content-Type: multipart/alternative; boundary=example",
      "",
      "--example",
      "Content-Type: text/plain",
      "",
      "Event",
      "--example",
      `Content-Type: text/calendar; method=${method}; charset=UTF-8`,
      "Content-Disposition: inline",
      "",
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      `METHOD:${method}`,
      "BEGIN:VEVENT",
      `UID:${uid}`,
      `SEQUENCE:${sequence}`,
      "DTSTAMP:20261010T010000Z",
      "DTSTART:20270101T120000Z",
      "ORGANIZER:mailto:owner@ma",
      " il.test",
      `ATTENDEE;PARTSTAT=${status}:mailto:alice@example.org.r.owner.dev`,
      `DESCRIPTION:${"🎂".repeat(18)} owner@mail.test`,
      "END:VEVENT",
      "END:VCALENDAR",
      "--example--",
      "",
    ].join("\n"),
  );
  const out = prepareOutbound(parseEntity(raw), "alice@example.org.r.owner.dev", config);
  assert.ok(out);
  return out.buildMessage();
}

test("preserves multipart invitations, updates, RSVP choices and cancellations", async () => {
  for (const [method, status, sequence] of [
    ["REQUEST", "NEEDS-ACTION", 0],
    ["REQUEST", "NEEDS-ACTION", 1],
    ["REPLY", "ACCEPTED", 1],
    ["REPLY", "DECLINED", 1],
    ["CANCEL", "NEEDS-ACTION", 2],
  ] as const) {
    const raw = calendar(method, status, sequence);
    assert.match(dec(raw), /multipart\/alternative; boundary=example/);
    assert.match(dec(raw), /Content-Disposition: inline/);
    const email = await PostalMime.parse(raw, { attachmentEncoding: "base64" });
    assert.equal(email.text?.trim(), "Event");
    assert.equal(email.attachments[0].method, method);
    for (const provider of ["resend", "scaleway"] as const) {
      const { body } = buildApiRequest(
        { ...config, provider },
        { to: [{ address: "alice@example.org", name: "" }], cc: [] },
        email,
      );
      const part = body.attachments?.[0];
      assert.ok(part);
      assert.equal("name" in part ? part.name : part.filename, "invite.ics");
      assert.equal("type" in part ? part.type : part.content_type, `text/calendar; method=${method}; charset=utf-8`);
      const text = dec(decodeBase64Lenient(part.content));
      assert.doesNotMatch(text, /(?<!\r)\n/);
      assert.ok(text.split("\r\n").every((line) => enc(line).length <= 75));
      const lines = text.replace(/\r\n /g, "").split("\r\n");
      for (const field of [
        `METHOD:${method}`,
        "UID:original@example.org",
        `SEQUENCE:${sequence}`,
        "DTSTAMP:20261010T010000Z",
        "DTSTART:20270101T120000Z",
        "ORGANIZER:mailto:me@owner.dev",
        `ATTENDEE;PARTSTAT=${status}:mailto:alice@example.org`,
        `DESCRIPTION:${"🎂".repeat(18)} me@owner.dev`,
      ]) {
        assert.ok(lines.includes(field), field);
      }
    }
  }
});

test("refuses a private UID instead of leaking it or inventing a different event", () => {
  assert.throws(() => calendar("REQUEST", "ACCEPTED", 0, "owner@mail.test"), /private_calendar_uid/);
});
