/**
 * Zero-dependency Node.js HTTP server adapter for running `muse-guard` locally or on a VPS/GCE.
 * Loads `.dev.vars` (if present) without overriding process.env, and binds a persistent WAL-mode
 * SQLite database (`node:sqlite`) via a D1-compatible adapter when `SQLITE_DB_PATH` is set.
 */

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";

import { createGuardHandler } from "./proxy.mjs";
import { createSqliteD1 } from "./sqlite-d1.mjs";

function loadDevVars(rootDir) {
  for (const name of [".dev.vars", ".env"]) {
    const p = path.join(rootDir, name);
    if (!fs.existsSync(p)) continue;
    for (const raw of fs.readFileSync(p, "utf8").split(/\r?\n/)) {
      const s = raw.trim();
      if (!s || s.startsWith("#") || !s.includes("=")) continue;
      const idx = s.indexOf("=");
      const k = s.slice(0, idx).trim();
      const v = s.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
      if (k && !(k in process.env)) process.env[k] = v;
    }
  }
}

function isLoopbackRemoteAddress(addr) {
  const s = String(addr || "").trim().toLowerCase();
  return s === "127.0.0.1" || s === "::1" || s === "::ffff:127.0.0.1";
}

export function createNodeServer(envOverrides = {}) {
  const handle = createGuardHandler();
  const env = { ...process.env, ...envOverrides };
  let ownedDb = null;
  if (!env.AUDIT_DB && String(env.SQLITE_DB_PATH || "").trim()) {
    ownedDb = createSqliteD1(String(env.SQLITE_DB_PATH).trim());
    env.AUDIT_DB = ownedDb;
  }

  // H6: Aggregate in-flight body memory budget to prevent concurrent large uploads OOMing a 4 GB VM
  const maxInflightBytes = Math.max(8 * 1024 * 1024, Number(env.MAX_INFLIGHT_INSPECT_BYTES) || 64 * 1024 * 1024);
  let inflightBodyBytes = 0;

  const server = http.createServer(async (req, res) => {
    let reservedBytes = 0;
    const releaseBytes = () => {
      if (reservedBytes > 0) {
        inflightBodyBytes = Math.max(0, inflightBodyBytes - reservedBytes);
        reservedBytes = 0;
      }
    };
    try {
      const panelOrigin = String(env.FEISHU_PANEL_ORIGIN || "").trim().replace(/\/+$/, "");
      // M5: Under TRUST_PROXY, trust X-Real-IP / X-Forwarded-Proto ONLY when peer socket is local loopback proxy
      const peerIsLoopback = isLoopbackRemoteAddress(req.socket?.remoteAddress);
      const trustProxy = String(env.TRUST_PROXY || "").toLowerCase() === "true" && peerIsLoopback;
      const xfProto = trustProxy ? String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase() : "";
      const proto = panelOrigin.startsWith("https://") || xfProto === "https" ? "https" : "http";
      const origin = `${proto}://${req.headers.host || "127.0.0.1"}`;
      const fullUrl = new URL(req.url || "/", origin).toString();
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        const kl = k.toLowerCase();
        if (!trustProxy && (kl === "x-real-ip" || kl === "x-forwarded-proto")) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }
      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      if (hasBody) {
        const cl = Math.max(0, Number(req.headers["content-length"] || 0) || 0);
        const est = cl > 0 ? Math.min(cl, maxInflightBytes) : 256 * 1024;
        if (inflightBodyBytes + est > maxInflightBytes) {
          res.statusCode = 503;
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          res.setHeader("Retry-After", "2");
          res.end(JSON.stringify({ error: { message: "AI-Guard busy (in-flight inspection budget exceeded)", code: "inspect_memory_busy" } }));
          req.resume();
          return;
        }
        reservedBytes = est;
        inflightBodyBytes += reservedBytes;
      }
      const webReq = new Request(fullUrl, {
        method: req.method,
        headers,
        body: hasBody ? Readable.toWeb(req) : undefined,
        ...(hasBody ? { duplex: "half" } : {}),
      });
      const ctx = {
        waitUntil: (p) => Promise.resolve(p).catch((err) => console.error("muse_guard_waitUntil_error", String(err?.message || err))),
      };
      const webRes = await handle(webReq, env, ctx);
      releaseBytes();

      res.statusCode = webRes.status;
      const setCookies = typeof webRes.headers.getSetCookie === "function" ? webRes.headers.getSetCookie() : [];
      webRes.headers.forEach((v, k) => {
        if (k.toLowerCase() === "set-cookie") return;
        res.setHeader(k, v);
      });
      if (setCookies.length > 0) {
        res.setHeader("set-cookie", setCookies);
      }
      if (!webRes.body) {
        res.end();
        return;
      }
      const nodeStream = Readable.fromWeb(webRes.body);
      nodeStream.on("error", () => {
        if (!res.writableEnded) res.destroy();
      });
      res.on("close", () => {
        if (!res.writableEnded) nodeStream.destroy();
      });
      nodeStream.pipe(res);
    } catch (err) {
      releaseBytes();
      if (!res.headersSent) {
        res.statusCode = 502;
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.end(JSON.stringify({ error: { message: String(err?.message || err), code: "proxy_error" } }));
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  // Support long-running SSE / reasoning streams without premature Node timeout cutoffs
  server.requestTimeout = 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 65_000;

  if (ownedDb) {
    server.on("close", () => {
      try {
        ownedDb.close();
      } catch {
        // Ignore double-close
      }
    });
  }

  return server;
}

const thisFile = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(thisFile)) {
  const rootDir = path.resolve(path.dirname(thisFile), "..");
  loadDevVars(rootDir);
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || "127.0.0.1";
  const server = createNodeServer();
  const shutdown = (sig) => {
    console.log(`[muse-guard] received ${sig}, shutting down...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
  server.listen(port, host, () => {
    const dbLabel = process.env.SQLITE_DB_PATH ? `sqlite:${process.env.SQLITE_DB_PATH}` : "memory";
    console.log(`[muse-guard] listening on http://${host}:${port} (${dbLabel}) -> ${process.env.UPSTREAM_BASE_URL || "https://api.openai.com"}`);
  });
}
