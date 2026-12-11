# unsrs

Send and receive email from your own domain using any mailbox — nothing to configure in your mail client, no database, one Cloudflare Worker.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/e8tsh/unsrs)

## How it works

Instead of configuring custom SMTP servers, `unsrs` turns correspondents into stateless relay addresses on your domain:

```text
Receive:  jdoe@example.com ──► me@yourdomain ──► your inbox
                                (Reply-To: jdoe@example.com.r.yourdomain)

Reply:    your inbox ──► jdoe@example.com.r.yourdomain ──► jdoe@example.com
                                                            (From: me@yourdomain)
```

- **Inbound:** Mail to `me@yourdomain` is forwarded to your private `INBOX` with `Reply-To`, `To`, and `Cc` rewritten to relay addresses.
- **Outbound:** Replying (or writing to `someone@domain.r.yourdomain`) is authenticated directly via your provider's DKIM signature, scrubbed of your private address, and sent from `me@yourdomain`. Everything else is rejected.

See [SECURITY.md](SECURITY.md) for the DKIM verification, replay protection, and threat model.

## Setup

### 1. Prepare Cloudflare Email Routing

1. Add your domain to Cloudflare and enable **Email Routing** (add a DMARC record like `v=DMARC1; p=none` if you don't have one).
2. Verify your private `INBOX` as a destination address.
3. In **Email Routing → Your domain → Settings → Subdomains**, add `*` so relay addresses (`*.r.yourdomain`) route through your catch-all rule.

### 2. Deploy the Worker

**One-click:** Click **Deploy to Cloudflare** above, enter `ADDRESS` (e.g. `me@yourdomain.com`) and `INBOX` (e.g. `you@gmail.com`) when prompted, and deploy.

**Or from the CLI** (requires Node ≥ 22.18, pnpm ≥ 10, and `pnpm exec cf login`):

```sh
cp .env.example .env   # fill in ADDRESS and INBOX
pnpm install
pnpm run deploy
```

> Using Resend or Scaleway instead of Cloudflare Email Sending? Add `PROVIDER_KEY` after deploying (via **Workers → Settings → Variables and Secrets** or `pnpm exec cf workers secrets update PROVIDER_KEY`).

### 3. Connect the route & test

1. In **Email Routing → Routing rules**, enable the **Catch-all address** and send it to the `unsrs` Worker.
2. Send a test email to `ADDRESS` from a **third-party account** (mail sent from your own `INBOX` is dropped to prevent loops) and hit Reply.

*(Your first relayed message may land in spam because of the new domain — mark it "Not spam" once.)*

## Outbound providers

Receiving mail to your own `INBOX` is free. Sending outbound mail to other people requires one of:

| `PROVIDER` | What you need |
| --- | --- |
| `cloudflare` *(default)* | [Workers Paid](https://developers.cloudflare.com/workers/platform/pricing/) + Email Sending enabled on your domain |
| `resend` | `PROVIDER_KEY` + verified domain in [Resend](https://resend.com/pricing) |
| `scaleway` | `PROVIDER_KEY` + `SCALEWAY_PROJECT_ID` + verified domain in [Scaleway TEM](https://www.scaleway.com/en/transactional-email-tem/) |

<details>
<summary><strong>All configuration options</strong></summary>

Set these in `.env` (for CLI deploys) or in **Workers → Settings → Variables and Secrets** (for one-click deploys). See [.env.example](.env.example).

| Variable | Default | Purpose |
| --- | --- | --- |
| `ADDRESS` | *(required)* | Your public address (e.g. `me@yourdomain.com`). |
| `INBOX` | *(required)* | Your private mailbox (e.g. `you@gmail.com`). |
| `NAME` | `""` | Display name on outbound mail. |
| `WORKER_NAME` | `unsrs` | Cloudflare Worker name. |
| `RELAY_SUBDOMAIN` | `r` | Subdomain for relay addresses (`.r.<domain>`). |
| `CATCH_ALL` | `false` | Accept mail to any `*@yourdomain` (including `+tags`); replies still send from `ADDRESS`. |
| `SPAM_THRESHOLD` | *(unset)* | Prefix subject with `[spam] ` when `X-CF-SpamH-Score` is at or above this number (typically `5`). |
| `ALLOWED_RECIPIENTS` | *(unset)* | Comma-separated outbound allow-list (`INBOX` is always allowed). |
| `STRICT_RECIPIENT` | `false` | Require DKIM-signed `To`/`Cc` (disables SPF fallback; blocks Bcc and Outlook/M365). |
| `PROVIDER` | `cloudflare` | Outbound transport: `cloudflare`, `resend`, or `scaleway`. |
| `SCALEWAY_PROJECT_ID` | *(unset)* | Scaleway project ID (required for `scaleway`). |
| `SCALEWAY_REGION` | `fr-par` | Scaleway TEM region (`scaleway` only). |

To upgrade later from the CLI: `git pull && pnpm install && pnpm run deploy`.

</details>

<details>
<summary><strong>Limits &amp; caveats</strong></summary>

- **10-minute send window:** Outbound mail whose DKIM-signed `Date` is older than 10 minutes is rejected (`message too old`), including offline outboxes or retries during outages longer than ~10 minutes.
- **Exact DKIM domain match:** Your inbox provider's DKIM `d=` must match your `INBOX` domain exactly (parent-domain signatures like `d=example.com` for `user@mail.example.com` are rejected).
- **Direct recipients alongside relay addresses:** Including a non-relay address exposes your `INBOX` to them; `unsrs` emails you a warning. Bcc'ing a relay address alongside a direct recipient is rejected on `To`-signing providers like Gmail.
- **Same-domain senders:** Built for personal domains. Mail from `other@yourdomain` gets `Reply-To: unreplyable@yourdomain` (`CATCH_ALL=false`) or is dropped (`CATCH_ALL=true`).
- **Plus-addressing (`me+tag@yourdomain`):** Requires `CATCH_ALL=true`.
- **REST providers (`resend` / `scaleway`):** Attachment ceiling is lower than Cloudflare's 25 MiB limit (Worker 128 MiB memory), calendar invites may become regular attachments, and Outlook replies deliver individually (M365 doesn't sign `To`/`Cc`). Resend deduplicates group copies via `Idempotency-Key`; Scaleway has no idempotency key or inline `content_id` and dispatches group sends from the first relay copy only (permanent errors email `INBOX`).
- **Logs:** Cloudflare Workers Observability logs delivery metadata (`from`, `to`, outcome) for 7 days by default; turn it off in **Workers → Settings → Observability** if you want zero logging.
- **Address formats & threading:** Quoted local parts (`"a b"@example.com`) and non-ASCII addresses can't be encoded as relay addresses. Threading relies on `References` because Cloudflare assigns its own `Message-ID`.

</details>

<details>
<summary><strong>Development</strong></summary>

Copy `.env.example` to `.env` first, then:

```sh
pnpm run dev     # local dev server
pnpm run check   # type check
pnpm run lint    # Biome lint & format check
pnpm test        # unit & end-to-end tests with coverage
```

</details>

---

Bug reports and feature requests: open a GitHub issue. Security issues: see [SECURITY.md](SECURITY.md).

Licensed under [MIT](LICENSE).
