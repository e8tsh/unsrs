import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  domainOf,
  fromRelayAddress,
  isOwnAddress,
  isRelayAddress,
  parseAddressList,
  parseSingleMailbox,
  phrase,
  toRelayAddress,
  toSenderRelayAddress,
} from "../src/address.ts";
import { decodeWords } from "../src/message.ts";
import { config } from "./helpers.ts";

describe("address parsing and relay encoding", () => {
  test("phrase slices by Unicode code points without splitting emoji surrogate pairs", () => {
    assert.equal([...decodeWords(phrase("😀".repeat(95)))].length, 80);
  });

  test("domainOf returns empty string without @", () => {
    assert.equal(domainOf("owner.dev"), "");
    assert.equal(isOwnAddress("owner.dev", config.relay), false);
  });

  test("relay address helpers round-trip subdomain and sender-local relays and reject loops", () => {
    assert.equal(toRelayAddress("Alice@Example.COM", config.relay), "Alice@example.com.r.owner.dev");
    assert.equal(fromRelayAddress("Alice@example.com.r.owner.dev", config.relay), "Alice@example.com");
    assert.equal(fromRelayAddress("x@owner.dev.r.owner.dev", config.relay), null);

    assert.equal(toSenderRelayAddress("Alice+tag@Example.COM", config.relay), "r+Alice+tag=example.com@owner.dev");
    assert.equal(fromRelayAddress("r+Alice+tag=example.com@owner.dev", config.relay), "Alice+tag@example.com");
    assert.equal(isRelayAddress("r+Alice+tag=example.com@owner.dev", config.relay), true);
    assert.equal(isRelayAddress("r+newsletter@owner.dev", config.relay), false);
    assert.equal(toSenderRelayAddress("a=b@example.com", config.relay), null);
    assert.equal(toSenderRelayAddress(`${"a".repeat(55)}@example.com`, config.relay), null);
    assert.equal(fromRelayAddress("r+x=owner.dev@owner.dev", config.relay), null);
  });

  test("phrase truncates long display names to 80 characters", () => {
    assert.equal(phrase("A".repeat(90)).length, 80);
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
