import { EmailMessage } from "cloudflare:email";
import type { Env } from "./config.ts";
import { runEmail } from "./worker.ts";

export default {
  email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext) {
    return runEmail(message, env, ctx, {
      async sendRaw(from, to, raw) {
        const stream = raw instanceof Uint8Array ? new Response(raw).body : raw;
        if (!stream) throw new Error("empty message stream");
        return (await env.EMAIL.send(new EmailMessage(from, to, stream)))?.messageId;
      },
    });
  },
};
