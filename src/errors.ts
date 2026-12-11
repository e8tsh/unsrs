/**
 * Signals a transient upstream failure. Letting this throw out of `email()` causes
 * Cloudflare Email Routing to return a temporary 4xx SMTP response so the sending MTA retries.
 * @see https://developers.cloudflare.com/email-routing/email-workers/runtime-api/
 */
export class TransientError extends Error {}

// Best-effort heuristic: Cloudflare's SendEmail binding throws untyped Errors without
// structured SMTP status codes, so match known permanent failure phrases and treat
// everything else as retryable.
const PERMANENT_SEND_ERROR =
  /\b(not verified|not allowed|invalid (?:email|address|recipient|sender|header|message|format|domain)|exceeds|blocked|rejected|55\d)\b/i;

export function isPermanentSendError(message: string): boolean {
  return PERMANENT_SEND_ERROR.test(message);
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
