# Security Policy

## Supported Versions

Only the latest commit on `main` is supported with security fixes.

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.
Use GitHub's **Private Vulnerability Reporting** (under the repository's **Security** tab) and include:

- the trust boundary violated,
- a minimal raw RFC 5322 message or configuration that reproduces the issue, and
- the affected setup (`PROVIDER`, `STRICT_RECIPIENT`, inbox provider).

## Threat Model & Security Controls

`unsrs` is a stateless email relay. Its core security invariant is that only the owner's private `INBOX` can send mail through relay addresses (`name@their.domain.r.yourdomain`) as `ADDRESS`. To enforce this without a database, every outbound message must carry a fresh (≤ 10-minute-old) DKIM signature from the exact `INBOX` domain that binds the recipient (or passes Cloudflare's SPF check when `STRICT_RECIPIENT=false`).

### Outbound Authentication

1. **Direct DKIM verification:** Outbound mail must carry a cryptographically valid `rsa-sha256` (≥ 1024-bit RSA) or `ed25519-sha256` DKIM signature whose `d=` matches the `INBOX` domain exactly, verified inside the Worker via DNS-over-HTTPS and WebCrypto. Signatures with `l=` (body-length), expired `x=`, revoked keys (`p=`), duplicate tags, or missing `From`/`Date` are rejected.
2. **Strict sender & duplicate-header checks:** Exactly one syntactically valid `From` header matching `INBOX` (comments stripped before extraction; group syntax and multi-mailbox lists rejected). Duplicate `To`, `Cc`, `Date`, `Subject`, and every header copied onto outbound mail (`In-Reply-To`, `References`, and top-level MIME headers) are rejected so unsigned headers cannot be prepended above DKIM-signed ones.
3. **10-minute freshness window:** Signed `Date` must be within 10 minutes in the past (and 5 minutes in the future). Expired messages return `message too old` only *after* `From` and DKIM pass (no unauthenticated date oracle).
4. **Recipient binding:**
   - **Signed-recipient route:** Every present `To`/`Cc` header must be covered by the passing DKIM signature and list the envelope relay address.
   - **SPF fallback (Bcc & providers that don't sign `To`/`Cc`):** Disabled when `STRICT_RECIPIENT=true`. When enabled, requires Cloudflare's `spf=pass` for `INBOX` and `envelope.from === INBOX`, and rejects any signed `To`/`Cc` containing an external or unparseable address (such as quoted local parts `"a b"@example.com`). On REST providers (`resend`/`scaleway`), SPF-authorized deliveries send only to the envelope recipient.

### Residual Risks & Assumptions

- **Inbox provider DKIM enforcement:** `unsrs` assumes your inbox provider only DKIM-signs `From: INBOX` for the authenticated mailbox owner (true for Gmail, Outlook/Microsoft 365, Fastmail, iCloud, and Proton; **not** true for permissive multi-user relays that sign any arbitrary `From` header).
- **Outlook / Microsoft 365 & shared SPF infrastructure:** Microsoft 365 does not DKIM-sign `To` or `Cc`, so all Outlook outbound mail uses the SPF fallback. On shared cloud mail infrastructure (or custom inbox domains with broad SPF includes), passing SPF with another tenant's `MAIL FROM` (e.g., via non-SRS forwarding rules or permissive relays) is a known structural risk: an attacker holding a direct email sent *outside* `unsrs` within the last 10 minutes who can pass SPF as `INBOX` could replay that unmodified message to another recipient. Set `STRICT_RECIPIENT=true` if your inbox provider signs `To`/`Cc` and you do not need Bcc.
- **Cloudflare header block:** SPF fallback, inbound `[unverified]` DMARC tagging, and `[spam]` score tagging read only the topmost `Authentication-Results` (`mx.cloudflare.net`) and `X-CF-SpamH-Score` headers inside Cloudflare's top-of-message block, failing closed if the topmost header is malformed or from another authserv-id so senders connecting without a `Received` line cannot forge lower headers. DKIM verification does **not** rely on these headers.
- **Outbound scrubbing is best-effort:** `unsrs` strips sender/routing headers (`From`, `Return-Path`, `Received`, etc.) and scrubs `INBOX` and relay addresses from `Subject`, `text/plain`, `text/html` (including `%40` / `&#64;` encodings), `text/calendar`, and embedded `message/rfc822` parts. Binary and file attachments pass through untouched, and `In-Reply-To`/`References` are preserved for threading (their Message-IDs may reveal the mail client's or inbox provider's domain, e.g. `@mail.gmail.com` or a private inbox domain when replying to your own sent message).
