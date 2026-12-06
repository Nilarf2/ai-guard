/**
 * Zero-dependency Node.js HTTP server adapter for running `muse-guard` locally or on a VPS/GCE.
 * Loads `.dev.vars` (if present) without overriding process.env, and binds a persistent WAL-mode
 * SQLite database (`node:sqlite`) via a D1-compatible adapter when `SQLITE_DB_PATH` is set.
 */

import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { Readable, Transform } from "node:stream";
import { fileURLToPath } from "node:url";

import { canonicalizeIp, isStrongAdminSecret } from "./audit-log.mjs";
import { createGuardHandler } from "./proxy.mjs";
import { createSqliteD1 } from "./sqlite-d1.mjs";

export function isWeakOrPlaceholderToken(tok) {
  return !isStrongAdminSecret(tok);
}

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
      if (!k || k in process.env) continue;
      if ((k === "GUARD_ADMIN_TOKEN" || k === "FEISHU_SESSION_SECRET") && isWeakOrPlaceholderToken(v)) continue;
      process.env[k] = v;
    }
  }
}

export function normalizeCanonicalIp(addr) {
  return canonicalizeIp(addr);
}

function isLoopbackRemoteAddress(addr) {
  const ip = normalizeCanonicalIp(addr);
  return ip === "127.0.0.1" || ip === "::1";
}

const STRIP_CLIENT_SPOOFABLE_HEADERS = new Set([
  "cf-connecting-ip",
  "true-client-ip",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-guard-node-runtime",
  "x-guard-socket-ip",
  "x-guard-trusted-proxy",
]);

export function createNodeServer(envOverrides = {}) {
  const handle = createGuardHandler();
  const env = { ...process.env, ...envOverrides };
  let ownedDb = null;
  if (!env.AUDIT_DB && String(env.SQLITE_DB_PATH || "").trim()) {
    ownedDb = createSqliteD1(String(env.SQLITE_DB_PATH).trim());
    env.AUDIT_DB = ownedDb;
  }

  // Deterministic background retention sweep so expired logs/images are physically deleted even on idle servers
  const rawSweepSec = env.RETENTION_SWEEP_INTERVAL_SEC === undefined ? 3600 : Number(env.RETENTION_SWEEP_INTERVAL_SEC);
  const sweepEnabled = Number.isFinite(rawSweepSec) && rawSweepSec > 0;
  env._SCHEDULED_SWEEP_ACTIVE = sweepEnabled ? "true" : "false";
  let sweepTimer = null;
  if (typeof handle.purgeExpired === "function" && sweepEnabled) {
    Promise.resolve(handle.purgeExpired(env)).catch(() => {});
    sweepTimer = setInterval(() => {
      Promise.resolve(handle.purgeExpired(env)).catch(() => {});
    }, Math.max(10, rawSweepSec) * 1000);
    sweepTimer.unref?.();
  }

  // Metered in-flight body memory budget across concurrent uploads
  const maxInflightBytes = Math.max(8 * 1024 * 1024, Number(env.MAX_INFLIGHT_INSPECT_BYTES) || 64 * 1024 * 1024);
  const maxSingleBodyBytes = Math.max(1024, Number(env.MAX_INSPECT_BYTES) || 10 * 1024 * 1024);
  let inflightBodyBytes = 0;

  const server = http.createServer(async (req, res) => {
    let accountedBytes = 0;
    let quotaClosed = false;
    let activeMeter = null;
    let clearActiveBodyTimer = null;
    const adjustBytes = (delta) => {
      if (!delta || quotaClosed) return;
      accountedBytes += delta;
      inflightBodyBytes = Math.max(0, inflightBodyBytes + delta);
    };
    const releaseAllBytes = () => {
      quotaClosed = true;
      if (clearActiveBodyTimer) clearActiveBodyTimer();
      if (activeMeter) {
        try {
          req.unpipe(activeMeter);
          if (!activeMeter.destroyed) activeMeter.destroy();
        } catch {
          // Ignore stream teardown errors
        }
        activeMeter = null;
      }
      if (accountedBytes > 0) {
        inflightBodyBytes = Math.max(0, inflightBodyBytes - accountedBytes);
        accountedBytes = 0;
      }
    };
    const reqAbort = new AbortController();
    req.once("aborted", () => reqAbort.abort());
    res.once("close", () => {
      if (!res.writableEnded) reqAbort.abort();
    });

    try {
      const panelOrigin = String(env.FEISHU_PANEL_ORIGIN || "").trim().replace(/\/+$/, "");
      const socketIp = normalizeCanonicalIp(req.socket?.remoteAddress);
      // M5 / Round-1 #9: On Node, NEVER trust caller-supplied CF-Connecting-IP or X-Forwarded-For.
      // Trust X-Real-IP ONLY when TRUST_PROXY=true AND peer socket is local loopback reverse proxy.
      const peerIsLoopback = isLoopbackRemoteAddress(socketIp);
      const trustProxy = String(env.TRUST_PROXY || "").toLowerCase() === "true" && peerIsLoopback;
      const proxyRealIp = trustProxy ? normalizeCanonicalIp(String(req.headers["x-real-ip"] || "").split(",")[0]) : "";
      const authoritativeIp = trustProxy ? proxyRealIp : socketIp;
      const xfProto = trustProxy ? String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase() : "";
      const proto = panelOrigin.startsWith("https://") || xfProto === "https" ? "https" : "http";
      const rawHost = String(req.headers.host || "127.0.0.1").trim();
      const safeHost = /^[a-zA-Z0-9._:-]{1,255}$/.test(rawHost) ? rawHost : "127.0.0.1";
      const origin = `${proto}://${safeHost}`;
      const rawTarget = String(req.url || "/");
      const parsedTarget = rawTarget.startsWith("/") ? null : new URL(rawTarget, "http://127.0.0.1");
      const safePathAndQuery = parsedTarget ? `${parsedTarget.pathname}${parsedTarget.search}` : rawTarget;
      const fullUrl = new URL(safePathAndQuery, origin).toString();

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        const kl = k.toLowerCase();
        if (STRIP_CLIENT_SPOOFABLE_HEADERS.has(kl)) continue;
        if (!trustProxy && (kl === "x-real-ip" || kl === "x-forwarded-proto")) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }
      if (trustProxy && proxyRealIp) {
        headers.set("x-real-ip", proxyRealIp);
      }

      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      let bodyStream = undefined;
      if (hasBody) {
        const cl = Math.max(0, Number(req.headers["content-length"] || 0) || 0);
        if (cl > maxInflightBytes) {
          res.statusCode = 503;
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          res.setHeader("Retry-After", "2");
          res.end(JSON.stringify({ error: { message: "AI-Guard busy (in-flight inspection budget exceeded)", code: "inspect_memory_busy" } }));
          req.resume();
          return;
        }
        const initialReserve = cl > 0 ? Math.min(cl, maxSingleBodyBytes) : Math.min(64 * 1024, maxInflightBytes);
        if (inflightBodyBytes + initialReserve > maxInflightBytes) {
          res.statusCode = 503;
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          res.setHeader("Retry-After", "2");
          res.end(JSON.stringify({ error: { message: "AI-Guard busy (in-flight inspection budget exceeded)", code: "inspect_memory_busy" } }));
          req.resume();
          return;
        }
        adjustBytes(initialReserve);
        let streamedBytes = 0;
        const bodyTimeoutMs = Math.max(5000, Number(env.BODY_READ_TIMEOUT_MS) || 45_000);
        let bodyTimer = setTimeout(() => {
          meter.destroy(new Error("request_body_timeout"));
          req.destroy();
        }, bodyTimeoutMs);
        bodyTimer.unref?.();
        const clearBodyTimer = () => {
          if (bodyTimer) {
            clearTimeout(bodyTimer);
            bodyTimer = null;
          }
        };
        clearActiveBodyTimer = clearBodyTimer;
        const meter = new Transform({
          transform(chunk, _enc, cb) {
            if (quotaClosed) {
              cb();
              return;
            }
            const len = chunk ? chunk.byteLength : 0;
            streamedBytes += len;
            const extraNeeded = streamedBytes - accountedBytes;
            if (extraNeeded > 0) {
              if (inflightBodyBytes + extraNeeded > maxInflightBytes) {
                clearBodyTimer();
                cb(new Error("inspect_memory_busy"));
                return;
              }
              adjustBytes(extraNeeded);
            }
            cb(null, chunk);
          },
          flush(cb) {
            clearBodyTimer();
            cb();
          },
        });
        activeMeter = meter;
        meter.once("close", clearBodyTimer);
        meter.once("error", () => {
          clearBodyTimer();
        });
        req.on("error", (e) => meter.destroy(e));
        req.pipe(meter);
        bodyStream = Readable.toWeb(meter);
      }

      const webReq = new Request(fullUrl, {
        method: req.method,
        headers,
        body: bodyStream,
        signal: reqAbort.signal,
        ...(hasBody ? { duplex: "half" } : {}),
      });
      const ctx = {
        waitUntil: (p) =>
          Promise.resolve(p).catch(() => {
            console.error("muse_guard_background_task_error");
          }),
      };
      const webRes = await handle(webReq, env, ctx, {
        runtime: "node",
        authoritativeIp,
        socketIp,
        trustedProxy: trustProxy,
      });
      // Request body has been consumed/forwarded before upstream response headers arrive
      releaseAllBytes();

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
      releaseAllBytes();
      const isBusy = String(err?.message || "") === "inspect_memory_busy";
      if (!res.headersSent) {
        res.statusCode = isBusy ? 503 : 502;
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        if (isBusy) res.setHeader("Retry-After", "2");
        res.end(
          JSON.stringify({
            error: {
              message: isBusy ? "AI-Guard busy (in-flight inspection budget exceeded)" : "Bad gateway",
              code: isBusy ? "inspect_memory_busy" : "proxy_error",
            },
          }),
        );
      } else if (!res.writableEnded) {
        res.end();
      }
    } finally {
      releaseAllBytes();
    }
  });

  // Support long-running SSE / reasoning streams without premature Node timeout cutoffs
  server.requestTimeout = 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 65_000;

  server.on("close", () => {
    if (sweepTimer) {
      clearInterval(sweepTimer);
      sweepTimer = null;
    }
    if (ownedDb) {
      try {
        ownedDb.close();
      } catch {
        // Ignore double-close
      }
    }
  });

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
    const dbLabel = process.env.SQLITE_DB_PATH ? "sqlite" : "memory";
    console.log(`[muse-guard] listening on http://${host}:${port} (${dbLabel})`);
  });
}
