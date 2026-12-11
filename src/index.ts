import { EmailMessage } from "cloudflare:email";
import type { Env } from "./config.ts";
import { runEmail } from "./worker.ts";

export default {
  email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext) {
    return runEmail(message, env, ctx, {
      async sendRaw(from, to, raw) {
        const stream = new Response(raw).body;
        if (!stream) throw new Error("empty message stream");
        await env.EMAIL.send(new EmailMessage(from, to, stream));
      },
    });
  },
};
