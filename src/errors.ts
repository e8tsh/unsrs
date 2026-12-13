// Only pass fixed diagnostic labels to these errors. The Worker logs the label
// and can rethrow it to request a temporary SMTP failure.
export class TransientError extends Error {}

export class DeliveryError extends Error {
  smtpReject: string;
  constructor(code: string, smtpReject = "delivery failed") {
    super(code);
    this.smtpReject = smtpReject;
  }
}

// https://developers.cloudflare.com/email-service/api/send-emails/workers-api/#error-codes
const PERMANENT_CODES = new Set([
  "E_VALIDATION_ERROR",
  "E_FIELD_MISSING",
  "E_TOO_MANY_RECIPIENTS",
  "E_TOO_MANY_ATTACHMENTS",
  "E_RECIPIENT_NOT_ALLOWED",
  "E_RECIPIENT_PLAN_RESTRICTED",
  "E_RECIPIENT_SUPPRESSED",
  "E_CONTENT_TOO_LARGE",
  "E_HEADER_NOT_ALLOWED",
  "E_HEADER_USE_API_FIELD",
  "E_HEADER_VALUE_INVALID",
  "E_HEADER_VALUE_TOO_LONG",
  "E_HEADER_NAME_INVALID",
  "E_HEADERS_TOO_LARGE",
  "E_HEADERS_TOO_MANY",
]);
const RETRY_CODES = new Set([
  "E_RATE_LIMIT_EXCEEDED",
  "E_DAILY_LIMIT_EXCEEDED",
  "E_INTERNAL_SERVER_ERROR",
  "E_EMAIL_SENDING_NOT_READY",
  "E_SENDER_DOMAIN_NOT_AVAILABLE",
  "E_SENDER_DOMAIN_NOT_CONFIGURED",
  "E_SENDER_NOT_VERIFIED",
  "E_ACCOUNT_SUSPENDED",
  "E_DELIVERY_FAILED",
]);

// Older bindings sometimes supply only a human-readable error.
const PERMANENT_SEND_ERROR =
  /\b(not verified|not allowed|invalid (?:email|address|recipient|sender|header|message|format|domain)|exceeds|blocked|rejected|55\d)\b/i;

export function cloudflareError(error: unknown): DeliveryError | TransientError {
  const code = error && typeof error === "object" && "code" in error ? error.code : undefined;
  if (typeof code === "string" && code.startsWith("E_")) {
    if (PERMANENT_CODES.has(code)) return new DeliveryError(code);
    // Sender setup, ambiguous delivery failures and new codes may be recoverable.
    return new TransientError(RETRY_CODES.has(code) ? code : "cloudflare_unknown");
  }
  return PERMANENT_SEND_ERROR.test(error instanceof Error ? error.message : String(error))
    ? new DeliveryError("cloudflare_rejected")
    : new TransientError("cloudflare_unavailable");
}

export function failureCode(error: unknown): string {
  return error instanceof DeliveryError || error instanceof TransientError ? error.message : "processing_failed";
}
