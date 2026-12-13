# Security policy

## Supported versions

Security corrections apply only to the latest commit on `main`.

## Report a vulnerability

Do not report a vulnerability in a public issue.

1. Open the **Security** tab of the repository.
2. Click **Report a vulnerability**.
3. Give this data:
   - The trust boundary that the vulnerability breaks.
   - A minimal raw RFC 5322 message or configuration that shows the problem.
   - Your `PROVIDER` value, your `REQUIRE_SIGNED_TO` value and your inbox provider.

## Threat model

unsrs is a stateless email relay. It has no database. It cannot track earlier submissions or guarantee exactly-once delivery.

The primary security rule is:

- Only your private `INBOX` can send email as `ADDRESS` through a relay address.

A relay address has this format: `name@their.domain.r.yourdomain`.

unsrs does a set of checks on each message that it gets on a relay address. If one check fails, unsrs does not accept the message.

### Check 1: sender

- The message must have only one `From` header.
- The address in the `From` header must be the same as `INBOX`.
- unsrs removes comments before it reads the address.
- unsrs does not accept a group or a list of more than one mailbox.

### Check 2: duplicate headers

- The message must have a maximum of one `To`, `Cc`, `Date` and `Subject` header.
- This limit also applies to each header that unsrs copies to outbound email. These headers are `In-Reply-To`, `References` and the top-level MIME headers.
- Thus, an attacker cannot put an unsigned header above a signed header.

### Check 3: DKIM signature

- The Worker examines the signature. It uses DNS over HTTPS and WebCrypto.
- The signing domain (`d=`) must be the same as the `INBOX` domain.
- The algorithm must be `rsa-sha256` or `ed25519-sha256`.
- An RSA key must have a minimum of 1024 bits.
- The signature must include the `From` header and the `Date` header.
- unsrs does not accept a signature with one of these conditions:
  - The signature has an `l=` tag.
  - The `x=` time is in the past.
  - The key record has an empty `p=` tag. This key is revoked.
  - The key record has the `t=y` flag. This key is in test mode.
  - The signature has the same tag two times.

### Check 4: date

- The signed `Date` must be a maximum of 10 minutes in the past.
- The signed `Date` must be a maximum of 5 minutes in the future.
- unsrs sends the error `message too old` only after checks 1 to 3 pass. Thus, an unauthenticated sender cannot use this error to examine the date check.

### Check 5: SPF

- Cloudflare must record `spf=pass` for the message.
- The `smtp.mailfrom` value in this result must be the same as `INBOX`.
- The envelope sender must be the same as `INBOX`.
- This check applies to all messages. The relay depends on the provider to enforce mailbox ownership on its sending infrastructure.

### Check 6: recipient

unsrs accepts the recipient through one of two routes.

**Signed-recipient route:**

- One valid DKIM signature must include each `To` and `Cc` header in the message.
- One of these headers must contain the relay address that got the message.

**SPF-only route:**

- Bcc copies use this route.
- Email from providers that do not sign `To` and `Cc` uses this route.
- On this route, check 5 is the only recipient check.
- If a signature includes `To` or `Cc`, each address in it must be a relay address, `INBOX` or one of your addresses.
- unsrs does not accept an external address or an address that it cannot read. An example is `"a b"@example.com`.
- With `resend` or `scaleway`, unsrs sends the message only to the envelope recipient.
- To stop this route, set `REQUIRE_SIGNED_TO=true`.

## Conditions for safe operation

### Inbox provider

- Your inbox provider must sign `From: INBOX` only for the owner of that mailbox.
- Your inbox provider must send with `MAIL FROM` equal to `INBOX`.
- The sending server must be in the SPF record of the `INBOX` domain.
- unsrs does not accept email from a provider that uses a different bounce address.

Gmail has been used successfully with Cloudflare and Resend. Test the actual mailbox, including any aliases or custom-domain settings. A provider name alone does not establish compatibility.

> **CAUTION:** Do not use an inbox provider that signs all `From` headers for all users. With this provider, other users can possibly send email as `ADDRESS`.

## Known risks

### Replay on shared SPF infrastructure

When the provider omits recipient signatures, only the SPF fallback is available. This can affect Outlook and Microsoft 365.

On a shared email platform, a different tenant can possibly pass SPF as `INBOX`. Forwarding rules without SRS and permissive relays can cause this problem. Custom inbox domains with large SPF includes have the same risk.

This attacker can send one of your messages again, without changes, to a different recipient. These conditions are necessary:

- The attacker has a copy of the message.
- You sent the message less than 10 minutes before.

The attacker gets a copy in these conditions:

- You send email to the attacker directly, not through unsrs.
- You add the attacker as a direct Bcc recipient, and `To` and `Cc` contain only relay addresses.

> **CAUTION:** Set `REQUIRE_SIGNED_TO=true` if your inbox provider signs `To` and `Cc` and you do not use Bcc. This binds delivery to signed visible recipients. The date window limits freshness. Neither feature tracks prior deliveries. SMTP retries can repeat a submission.

> **CAUTION:** Strict mode rejects mail from any configuration that omits the required recipient signatures, including some Microsoft 365 configurations.

### Cloudflare authentication header

- Check 5 and the inbound `[unverified]` tag use only one header.
- This header is the first `Authentication-Results` header in the block that Cloudflare adds at the top of the message.
- unsrs uses this header only if its identifier is `mx.cloudflare.net`.
- If the header is not correct or comes from a different server, unsrs does not use the results.
- Thus, a sender that connects without a `Received` line cannot make a false header lower in the message.
- Check 3 does not use this header.

unsrs adds `[unverified]` to the subject of an inbound message in these conditions:

- DMARC fails.
- The trusted results are not available.
- DMARC has no result, and no DKIM or SPF pass is aligned with the sender domain.

### Outbound scrubbing

Address cleanup is best effort. A recipient entered directly in your mail app can get a copy outside the Worker. Direct Bcc recipients are generally invisible to it. After authentication and planning, the Worker schedules a warning for eligible copies with visible direct recipients, independently of provider success. Rejections before planning, including raw size checks, cannot trigger this warning. Notices can fail or repeat.

With catch-all enabled, the inbox copy includes the original envelope destination in X-Unsrs-Original-To. This header is omitted when rebuilding an outgoing reply. Forwarded attachments or quoted text may still contain the original alias.

- unsrs makes new outbound headers. It copies only `Subject`, `In-Reply-To`, `References` and the top-level MIME headers from the original message.
- unsrs removes `INBOX`, relay addresses and sender relay addresses (`r+local=domain@yourdomain`).
- unsrs removes these addresses from the subject and from text, HTML, calendar and embedded message parts.
- In HTML, unsrs also removes URL-encoded and entity-encoded addresses.
- Ordinary file attachments are outside the scrubber. Calendar parts and embedded messages can be edited. REST providers rebuild MIME and can change attachment presentation.
- unsrs removes Message-IDs from your `INBOX` domain from `In-Reply-To` and `References`. If a recipient uses the same domain, unsrs keeps these Message-IDs.
- unsrs keeps Message-IDs from shared hosts, for example `@mail.gmail.com`. These IDs help with threading, which depends on the mail client.

### Logs

The deployed Worker enables Observability. Its application logs contain a per-invocation `requestId`, route, provider, reported byte count when supplied, outcome, and a diagnostic label or SMTP reason as applicable. Successful calls can include an opaque `providerMessageId` returned by the sending service. Provider acceptance does not prove delivery. If a notice fails, the Worker logs the failure under the same request ID.

- Application logs omit envelope addresses, subject, body, original Message-ID, provider response text and raw exception messages. Treat provider IDs as private operational metadata. The platform may collect its own invocation data.
- To disable Worker logging, turn off **Workers & Pages → Settings → Observability** and update the deployment configuration so a redeploy preserves that choice.
- [Cloudflare Email Activity](https://developers.cloudflare.com/email-service/observability/logs/) is separate. New sending domains can have **Email preview** on by default, retaining raw messages and attachments for about seven days. Check the sending domain's settings and turn preview off if unwanted. Rebuilt mail sent to your verified inbox can pass through this service even when another provider handles replies.
- Review your mailbox and REST provider activity, tracking and retention settings separately. Stateless operation means unsrs maintains no application database. Mail passes through external services that can store it.
