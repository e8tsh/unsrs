# unsrs

Use your own domain from a compatible mailbox. Reply normally or start a conversation with a relay address. One Cloudflare Worker, one public identity, no application database or mail-client SMTP setup.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/e8tsh/unsrs)

## How it works

```text
Receive:  jdoe@example.com ──► me@yourdomain ──► your inbox
                                (Reply-To: jdoe@example.com.r.yourdomain)

Reply:    your inbox ──► jdoe@example.com.r.yourdomain ──► jdoe@example.com
                                                            (From: me@yourdomain)
```

- **Receiving.** The Worker rebuilds mail addressed to `ADDRESS`, rewrites reply targets, and sends the result to your verified `INBOX` through Cloudflare.
- **Sending.** The Worker checks your provider's DKIM signature, SPF result and envelope, rewrites supported content, and submits the message to your chosen provider. See [SECURITY.md](SECURITY.md) for mailbox requirements and privacy limits.
- **Composing.** To contact `alice@example.com` from `me@yourdomain.com`, write to `alice@example.com.r.yourdomain.com`. Check autocomplete, To, Cc and Bcc. Direct recipients can see your private address. The Worker can only warn about visible direct addresses on eligible authenticated copies. Warnings are best effort and may repeat on retry.

## Choose a provider before deploying

Cloudflare handles incoming mail and notices for all configurations. [Sends to verified destinations are free](https://developers.cloudflare.com/email-service/platform/pricing/). Worker usage limits still apply.

| `PROVIDER` | Sending to external recipients | Group behavior |
| --- | --- | --- |
| `cloudflare` (default) | [Workers Paid](https://developers.cloudflare.com/workers/platform/pricing/) and Email Sending enabled on your domain | Raw MIME per envelope recipient. Preserves visible To/Cc. |
| `resend` | [Verified domain](https://resend.com/pricing) and `PROVIDER_KEY` | Signed visible groups share an idempotency key. Bcc and SPF fallback copies go individually. |
| `scaleway` | [Verified TEM domain](https://www.scaleway.com/en/transactional-email-tem/), `PROVIDER_KEY` and `SCALEWAY_PROJECT_ID` | Each copy goes only to its own recipient. Other participants are absent from To/Cc, which limits Reply All. |

Check the sending terms for your traffic, including Cloudflare's handling of rebuilt inbound messages. [Cloudflare](https://www.cloudflare.com/service-specific-terms-developer-platform/) and [Scaleway](https://www.scaleway.com/en/docs/transactional-email/faq/) specify transactional sending. [Resend](https://resend.com/legal/acceptable-use) requires explicit opt-in. Confirm that your intended correspondence is permitted before relying on the relay.

## Setup

### 1. Prepare Cloudflare Email Routing

1. Enable Email Routing on your domain. If it already has a mail provider, [plan the MX migration](https://developers.cloudflare.com/email-service/get-started/route-emails/) and save your existing DNS and routing settings for rollback.
2. Verify your private `INBOX` as a destination address. Use a mailbox outside the public domain and its subdomains.
3. Under **Email Routing → Your domain → Settings → Subdomains**, add `*` for nested relay addresses. Gmail replies have worked this way with Cloudflare and Resend.
4. Configure and verify the sending domain with your outbound provider. Check the provider's SPF, DKIM and DMARC requirements.

**Keep the relay subdomain free.** A wildcard A record at `*.yourdomain.com` can coexist with the wildcard MX records at that same name. To keep using those MX records for replies, leave `r.yourdomain.com` and everything below it free of DNS records. If you changed `RELAY_SUBDOMAIN`, use that name in place of `r`.

For example, an A record at `*.r.yourdomain.com` would [take precedence over the parent wildcard](https://developers.cloudflare.com/dns/manage-dns-records/reference/wildcard-dns-records/#specific-dns-records-take-precedence-over-wildcard-records). A record at `com.r.yourdomain.com` could break replies to `.com` addresses such as `alice@example.com.r.yourdomain.com`.

### 2. Deploy the Worker

**One-click deployment.** Click **Deploy to Cloudflare**, enter `ADDRESS` and `INBOX`, and deploy. For Resend or Scaleway, also set `PROVIDER` in **Workers → Settings → Variables and Secrets**. Add `SCALEWAY_PROJECT_ID` for Scaleway only. Adding an API key alone leaves Cloudflare selected.

**CLI deployment.** Use Node ≥ 22.18 and pnpm ≥ 10. Set `ADDRESS`, `INBOX` and any optional settings in `.env` using the [example file](.env.example). When that file exists it takes precedence over shell settings.

```sh
cp .env.example .env
# Edit .env before deploying.
pnpm install
pnpm exec cf login
pnpm run deploy
```

For Resend or Scaleway, set `PROVIDER_KEY` as a Worker secret in the dashboard or with `pnpm exec cf workers secrets update PROVIDER_KEY`. Build-time values for this key are ignored. Missing keys temporarily block outbound REST submissions while inbound forwarding remains available.

### 3. Connect the route and test

1. Enable **Catch-all address** in Email Routing and send it to the Worker. This routing rule is needed even when `CATCH_ALL=false`.
2. Email `ADDRESS` from a third-party account. Mail from your own `INBOX` is dropped to prevent loops.
3. Check the inbox and spam folder. Hit Reply and confirm the third-party account receives a message from `ADDRESS`. Try a new conversation and a second correspondent domain.
4. If your mailbox signs To and Cc and you can forgo Bcc, try `REQUIRE_SIGNED_TO=true` and repeat the reply test.

## Troubleshooting

Find the invocation by time in Workers logs. A random `requestId` links the attempt with any `notice_failed` event. Logs include the route, provider, reported raw byte count when available and outcome. Review [provider storage and logging](SECURITY.md#logs) separately.

| Outcome | What to check |
| --- | --- |
| No invocation | Verify MX, wildcard routing, the catch-all target and any matching named rules. |
| `accepted_by_provider` | Check provider activity using `providerMessageId` when available. Check bounces, suppressions and spam before resending. Acceptance does not guarantee inbox arrival. |
| `tempfail` | Check setup, DNS, rate limits and quota. The sender's server decides when to retry. |
| `rejected` | Check the reason, address, signature requirements and message size. For `invalid_idempotent_request`, inspect the earlier Resend submission before sending a fresh message. |
| `dropped` | Check for an owner-sent test or a message already relayed through this domain. |

**Retry window.** The Worker makes at most one extra submission on a brief rate limit for buffered mail. Resend also gets one retry for network errors, HTTP 408, 5xx or a concurrent request with the same [idempotency key](https://resend.com/docs/dashboard/emails/idempotency-keys). The two REST attempts share a 15-second timeout. Longer retry requests (over two seconds), exhausted quotas and one-use inbound streams go back to the sender's mail server for retry.

A signed Date older than ten minutes is still rejected. There is no durable outbound queue. A later SMTP attempt can duplicate an accepted Cloudflare or Scaleway message.

<details>
<summary><strong>All configuration options</strong></summary>

| Variable | Default | Purpose |
| --- | --- | --- |
| `ADDRESS` | Required | Public address, e.g. `me@yourdomain.com`. The `unreplyable` mailbox and relay addresses are reserved. |
| `INBOX` | Required | Verified private mailbox, e.g. `you@gmail.com`. |
| `NAME` | Empty | Display name on outbound mail. |
| `WORKER_NAME` | `unsrs` | Worker name at build time. |
| `RELAY_SUBDOMAIN` | `r` | Relay suffix label. |
| `CATCH_ALL` | `false` | Accept other apex addresses, including plus tags. The inbox copy gets `X-Unsrs-Original-To` for filtering. Replies always use `ADDRESS`. |
| `REQUIRE_SIGNED_TO` | `false` | Require signed visible recipients. This blocks blind copies and providers that omit recipient signatures. |
| `PROVIDER` | `cloudflare` | Select `cloudflare`, `resend` or `scaleway`. |
| `PROVIDER_KEY` | Unset | Worker secret required for REST sends. |
| `SCALEWAY_PROJECT_ID` | Unset | Required for Scaleway. Omit for other CLI builds. |

To upgrade from the CLI, run `git pull && pnpm install && pnpm run deploy`.

</details>

<details>
<summary><strong>Limits and compatibility</strong></summary>

- [Cloudflare](https://developers.cloudflare.com/email-service/platform/limits/) accepts up to 25 MiB including headers and encoded attachments. The Worker checks the raw input and checks again after rebuilding Cloudflare mail. The Worker sends one envelope recipient per raw call.
- For [Resend](https://resend.com/docs/api-reference/emails/send-email), unsrs caps a submission at 50 combined To/Cc recipients and 40 MB of serialized JSON. The 25 MiB incoming limit still applies.
- For [Scaleway](https://www.scaleway.com/en/docs/transactional-email/reference-content/tem-capabilities-and-limits/), unsrs conservatively caps both raw outgoing mail and the serialized request at 2 MB, with up to 10 attachments. Inline content IDs are unavailable.
- Inbound delivery buffers up to 256 KiB of headers, then streams the body unchanged. Larger headers are rejected. Outbound authentication and rewriting still buffer mail. Base64 overhead and [Worker CPU or memory limits](https://developers.cloudflare.com/workers/platform/limits/) can reduce the practical size limit.
- Cloudflare keeps the original calendar MIME structure. REST submissions include an `.ics` filename fallback and preserve matching scheduling methods. The provider rebuilds MIME, so native RSVP buttons depend on the provider and mail app. If cleaning a private address would change the event UID, the Worker rejects the message to avoid leaking the address or breaking event updates.
- The inbox provider must sign with the exact inbox domain and send with `MAIL FROM` equal to `INBOX`. Test each mailbox configuration.
- Other same-domain senders are unreplyable by default and dropped with `CATCH_ALL=true`. Plus tags require catch-all mode.
- Supported addresses are ASCII dot-atoms with a maximum of 64 local-part characters and 254 characters overall, including the relay suffix. Long or unsupported sender addresses may have no reply target. Cloudflare assigns a new Message-ID, so threading relies on References.

</details>

<details>
<summary><strong>Development</strong></summary>

```sh
pnpm run dev     # local dev server
pnpm run check   # type check
pnpm run lint    # Biome lint and format check
pnpm test        # local tests with mocked provider calls and coverage
```

</details>

---

Open a GitHub issue for bugs or feature requests. Report security issues as described in [SECURITY.md](SECURITY.md).

Licensed under [MIT](LICENSE).
