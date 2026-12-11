import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  domainOf,
  fromRelayAddress,
  isOwnAddress,
  parseAddressList,
  parseSingleMailbox,
  phrase,
  toRelayAddress,
} from "../src/address.ts";
import { decodeWords, unquoteString } from "../src/message.ts";
import { config } from "./helpers.ts";

describe("address parsing and relay encoding", () => {
  test("phrase slices by Unicode code points without splitting emoji surrogate pairs", () => {
    assert.equal([...decodeWords(phrase("😀".repeat(95)))].length, 80);
  });

  test("domainOf returns empty string without @", () => {
    assert.equal(domainOf("owner.dev"), "");
    assert.equal(isOwnAddress("owner.dev", config.relay), false);
  });

  test("relay address helpers round-trip external addresses and reject own-domain loops", () => {
    assert.equal(toRelayAddress("Alice@Example.COM", config.relay), "Alice@example.com.r.owner.dev");
    assert.equal(fromRelayAddress("Alice@example.com.r.owner.dev", config.relay), "Alice@example.com");
    assert.equal(fromRelayAddress("x@owner.dev.r.owner.dev", config.relay), null);
  });

  test("phrase truncates long names before appending a suffix", () => {
    const out = unquoteString(phrase("A".repeat(90), "via owner.dev"));
    assert.ok(out.length <= 80);
    assert.ok(out.endsWith(" via owner.dev"));
  });

  test("parseAddressList decodes RFC 2047 display names and flags unparseable items", () => {
    assert.equal(parseAddressList("=?UTF-8?Q?Caf=C3=A9?= <c@example.com>").mailboxes[0].name, "Café");
    const parsed = parseAddressList('alice@example.com, "a b"@evil.com');
    assert.equal(parsed.mailboxes.length, 1);
    assert.equal(parsed.hasInvalid, true);
  });

  test("parseSingleMailbox rejects comment spoofing, multi-mailbox lists, and group syntax", () => {
    for (const bad of [
      "<attacker@mail.test> (<owner@mail.test>)",
      "(<owner@mail.test>) attacker@mail.test",
      'owner@mail.test, "a b"@mail.test',
      "attacker@mail.test: owner@mail.test;",
    ]) {
      assert.notEqual(parseSingleMailbox(bad)?.address, "owner@mail.test", bad);
    }
  });
});
