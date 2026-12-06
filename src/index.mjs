/**
 * Cloudflare Worker entrypoint for Muse Preflight Moderation Gateway.
 */

import { createGuardHandler } from "./proxy.mjs";

const handler = createGuardHandler();

export default {
  async fetch(request, env, ctx) {
    return handler(request, env, ctx);
  },
};
