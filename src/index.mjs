/**
 * Cloudflare Worker entrypoint for Muse Preflight Moderation Gateway.
 */

import { createGuardHandler } from "./proxy.mjs";

const handler = createGuardHandler();

const STRIP_WORKER_INTERNAL_HEADERS = [
  "x-guard-node-runtime",
  "x-guard-socket-ip",
  "x-guard-trusted-proxy",
];

export default {
  async fetch(request, env, ctx) {
    let cleanRequest = request;
    if (STRIP_WORKER_INTERNAL_HEADERS.some((h) => request.headers.has(h))) {
      const headers = new Headers(request.headers);
      for (const h of STRIP_WORKER_INTERNAL_HEADERS) headers.delete(h);
      cleanRequest = new Request(request, { headers });
    }
    return handler(cleanRequest, env, ctx, { runtime: "cf" });
  },
  async scheduled(_event, env, ctx) {
    const task = handler.purgeExpired(env);
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
    else await task;
  },
};
