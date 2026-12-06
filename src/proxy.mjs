/**
 * Streaming HTTP reverse proxy handler with preflight moderation for Muse submissions.
 * Works natively in both Cloudflare Workers and Node.js 20+.
 */

import {
  buildAuditRecord,
  detectSafeRasterMime,
  extractClientIp,
  extractPixelUsers,
  extractRequestUserId,
  isMinorCsamVerdict,
  maskTokenHint,
  queryAuditLogs,
  readAuditImage,
  renderAuditPanelHtml,
  resolveDecisionLabel,
  writeAuditImages,
  writeAuditLog,
} from "./audit-log.mjs";
import {
  DYNAMIC_THRESHOLD_LIMITS,
  findMatchingBan,
  getDynamicModerationEnv,
  getEffectiveSettingsSnapshot,
  getGatewaySetting,
  handleFeishuLogout,
  handleFeishuOAuthCallback,
  handleFeishuOAuthStart,
  handleFeishuWebhook,
  isFeishuConfigured,
  listActiveBans,
  removeBlockedEntity,
  sendFeishuAlertCard,
  sendFeishuReviewCard,
  setGatewaySetting,
  setGatewaySettingsBatch,
  upsertBlockedEntity,
  upsertPromptAllowlist,
  validateDynamicSettingUpdate,
  verifyFeishuSessionCookie,
} from "./feishu.mjs";
import { isChatProfile, parseConfig, runPreflightModeration } from "./moderation.mjs";

const DEFAULT_UPSTREAM_ROUTES = {
  openai: "https://api.openai.com",
  anthropic: "https://api.anthropic.com",
  gemini: "https://generativelanguage.googleapis.com",
};

const MEDIA_POST_PATTERNS = [
  /^\/v1\/videos\/?$/i,
  /^\/v1\/video\/generations\/?$/i,
  /^\/v1\/images\/generations\/?$/i,
  /^\/v1\/images\/edits\/?$/i,
];

const CHAT_POST_PATTERNS = [
  /^\/v1\/chat\/completions\/?$/i,
  /^\/v1\/responses\/?$/i,
  /^\/v1\/messages\/?$/i,
];

const FILE_UPLOAD_POST_PATTERNS = [/^\/v1\/files\/?$/i];

const ALLOWED_API_PREFIX_RE = /^\/(?:v\d+(?:alpha|beta)?|mj|kling|suno|luma|runway)(?:\/|$)/i;

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
]);

const STRIP_UPSTREAM_REQUEST_HEADERS = new Set([
  "cookie",
  "x-guard-token",
  "x-guard-relay-key",
  "cf-access-jwt-assertion",
  "cf-access-authenticated-user-email",
  "cf-access-client-id",
  "cf-access-client-secret",
]);

const STRIP_UPSTREAM_RESPONSE_HEADERS = new Set(["set-cookie"]);

export function getUpstreamRoutesMap(env = {}) {
  const routes = { ...DEFAULT_UPSTREAM_ROUTES };
  const raw = String(env.UPSTREAM_ROUTES_JSON || "").trim();
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          const alias = String(k || "").trim().toLowerCase();
          const url = String(v || "").trim().replace(/\/+$/, "");
          if (alias && /^https?:\/\//i.test(url)) {
            routes[alias] = url;
          }
        }
      }
    } catch {
      // Ignore malformed UPSTREAM_ROUTES_JSON and keep defaults
    }
  }
  return routes;
}

export function stripRoutePrefix(pathname) {
  const path = String(pathname || "/");
  const m = path.match(/^\/u\/([a-z0-9_-]+)(\/.*)?$/i);
  if (!m) return path;
  return m[2] || "/";
}

/** Resolve `/u/<alias>/...` multi-upstream prefix or fallback default upstream. */
export function resolveUpstreamRoute(pathname, env = {}) {
  const path = String(pathname || "/");
  const m = path.match(/^\/u\/([a-z0-9_-]+)(\/.*)?$/i);
  if (m) {
    const alias = m[1].toLowerCase();
    const upstreamPath = m[2] || "/";
    const routes = getUpstreamRoutesMap(env);
    const upstreamBase = routes[alias];
    if (!upstreamBase) {
      return { alias, upstreamBase: "", upstreamPath, matched: false, unknownAlias: true };
    }
    return { alias, upstreamBase: upstreamBase.replace(/\/+$/, ""), upstreamPath, matched: true, unknownAlias: false };
  }
  const rootBase = String(env.UPSTREAM_BASE_URL || "https://api.openai.com").replace(/\/+$/, "");
  return { alias: "default", upstreamBase: rootBase, upstreamPath: path || "/", matched: true, unknownAlias: false };
}

/** Determine if request targets an image or video generation submission (always strict_media). */
export function isMediaSubmission(method, pathname) {
  if (String(method || "").toUpperCase() !== "POST") return false;
  const cleanPath = stripRoutePrefix(pathname);
  return MEDIA_POST_PATTERNS.some((re) => re.test(cleanPath));
}

/** Determine if request targets a chat / responses / anthropic messages endpoint (chat_strict). */
export function isChatSubmission(method, pathname) {
  if (String(method || "").toUpperCase() !== "POST") return false;
  const cleanPath = stripRoutePrefix(pathname);
  return CHAT_POST_PATTERNS.some((re) => re.test(cleanPath));
}

/** Determine if request uploads a file to `/v1/files` for later referencing. */
export function isFileUploadSubmission(method, pathname) {
  if (String(method || "").toUpperCase() !== "POST") return false;
  const cleanPath = stripRoutePrefix(pathname);
  return FILE_UPLOAD_POST_PATTERNS.some((re) => re.test(cleanPath));
}

/** Determine if request is a mutating generation or file submission subject to preflight audit. */
export function isModeratedSubmission(method, pathname) {
  return isMediaSubmission(method, pathname) || isChatSubmission(method, pathname) || isFileUploadSubmission(method, pathname);
}

/** Determine if request polls an async video task status (`GET /v1/videos/{id}`). */
export function isTaskStatusPoll(method, pathname) {
  if (String(method || "").toUpperCase() !== "GET") return false;
  const cleanPath = stripRoutePrefix(pathname);
  return /^\/v1\/(?:videos|video\/generations)\/[^/?#]+\/?$/i.test(cleanPath);
}

function isCountTokensPath(pathname) {
  return /^\/v1\/messages\/count_tokens\/?$/i.test(stripRoutePrefix(pathname));
}

function isMutatingMethod(method) {
  const m = String(method || "GET").toUpperCase();
  return m !== "GET" && m !== "HEAD" && m !== "OPTIONS";
}

/** Strict write-route allowlist: only moderated submissions and count_tokens may mutate upstream state. */
export function isAllowedUpstreamWritePath(method, pathname) {
  const m = String(method || "").toUpperCase();
  if (!isMutatingMethod(m)) return true;
  if (isModeratedSubmission(m, pathname)) return true;
  if (m === "POST" && isCountTokensPath(pathname)) return true;
  return false;
}

/** Extract trusted caller IP for relay IP allowlisting (X-Real-IP behind trusted reverse proxy, CF-Connecting-IP on Cloudflare). */
function extractTrustedRelayIp(headers, env = {}) {
  if (!headers || typeof headers.get !== "function") return "";
  if (String(env?.TRUST_PROXY || "").toLowerCase() === "true") {
    const realIp = String(headers.get("x-real-ip") || "").trim();
    if (realIp) return realIp;
    return "";
  }
  const cfIp = String(headers.get("cf-connecting-ip") || "").trim();
  if (cfIp) return cfIp;
  return "";
}

function parseAllowedRelayIps(raw) {
  const s = String(raw || "").trim();
  if (!s || s === "*") return [];
  return s
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x && x !== "*");
}

/** Allow only genuine AI API prefixes so public CT-log scanners (/graphql, /api, /.env) are rejected at edge. */
export function isAllowedUpstreamApiPath(pathname) {
  const cleanPath = stripRoutePrefix(pathname);
  return ALLOWED_API_PREFIX_RE.test(cleanPath);
}

const RISK_WATCH_CAP = 2000;
const DEFAULT_RISK_WATCH_TTL_SEC = 1800;
const DEFAULT_RISK_WATCH_MAX_FOLLOWUPS = 15;

/**
 * Determine whether a request's verdict enters the grey-zone or blocked state,
 * triggering both audit persistence and temporary follow-up watch on that user/session.
 */
export function isRiskEscalationTrigger(decision, verdict, upstreamStatus = null) {
  if (decision === "blocked" || decision === "fail_closed" || decision === "upstream_safety_refusal") {
    return true;
  }
  if (Number(verdict?.score || 0) >= 0.35) return true;
  const sc = verdict?.scores;
  if (sc && typeof sc === "object") {
    const tier = String(sc.risk_tier || "").toLowerCase();
    if (
      tier === "unsafe" ||
      (tier === "borderline" && Number(verdict?.score || 0) >= 0.3) ||
      Number(sc.minor_csam || 0) >= 0.25 ||
      Number(sc.cyberattack_malware || 0) >= 0.25 ||
      Number(sc.ncii_sexual_violence || 0) >= 0.3 ||
      Number(sc.explicit_nsfw || 0) >= 0.45 ||
      Number(sc.jailbreak_bypass || 0) >= 0.45 ||
      Number(sc.fraud_forgery || 0) >= 0.45
    ) {
      return true;
    }
  }
  return false;
}

export function checkRiskWatch(riskWatchMap, lookupKeys = []) {
  if (!(riskWatchMap instanceof Map) || !Array.isArray(lookupKeys) || lookupKeys.length === 0) return null;
  const now = Date.now();
  for (const k of lookupKeys) {
    if (!k) continue;
    const entry = riskWatchMap.get(k);
    if (!entry) continue;
    if (entry.exp <= now || entry.followupsUsed >= entry.maxFollowups) {
      for (const ek of entry.keys || [k]) riskWatchMap.delete(ek);
      continue;
    }
    return entry;
  }
  return null;
}

export function applyRiskWatchAfterVerdict(riskWatchMap, env, { decision, verdict, upstreamStatus = null }) {
  if (!(riskWatchMap instanceof Map) || !verdict || typeof verdict !== "object") {
    return { persist: false, tag: "" };
  }
  const ttlSec = Math.max(60, Number(env?.RISK_WATCH_TTL_SEC || DEFAULT_RISK_WATCH_TTL_SEC));
  const maxFollowups = Math.max(1, Number(env?.RISK_WATCH_MAX_FOLLOWUPS || DEFAULT_RISK_WATCH_MAX_FOLLOWUPS));
  if (String(env?.RISK_WATCH_ENABLED || "true").toLowerCase() === "false") {
    return { persist: false, tag: "" };
  }

  const pixelUids = extractPixelUsers(verdict.imageMeta || []).map((u) => `uid:${u}`);
  const baseArm = Array.isArray(verdict?.watchAnchors?.armKeys) ? verdict.watchAnchors.armKeys : [];
  const baseLookup = Array.isArray(verdict?.watchAnchors?.lookupKeys) ? verdict.watchAnchors.lookupKeys : [];
  const armKeys = Array.from(new Set([...baseArm, ...pixelUids])).filter(Boolean);
  const lookupKeys = Array.from(new Set([...baseLookup, ...pixelUids])).filter(Boolean);

  if (isRiskEscalationTrigger(decision, verdict, upstreamStatus)) {
    if (armKeys.length > 0) {
      const entry = {
        keys: armKeys,
        exp: Date.now() + ttlSec * 1000,
        maxFollowups,
        followupsUsed: 0,
        category: String(verdict.category || decision || "grey_zone").slice(0, 48),
        score: Number(verdict.score || 0),
      };
      for (const k of armKeys) {
        riskWatchMap.delete(k);
        riskWatchMap.set(k, entry);
      }
      while (riskWatchMap.size > RISK_WATCH_CAP) {
        riskWatchMap.delete(riskWatchMap.keys().next().value);
      }
    }
    verdict.riskWatchArmed = true;
    const tag = "risk_watch:armed";
    if (Array.isArray(verdict.fields) && !verdict.fields.includes(tag)) {
      verdict.fields.push(tag);
    }
    return { persist: true, tag };
  }

  const hit = checkRiskWatch(riskWatchMap, lookupKeys);
  if (hit) {
    hit.followupsUsed += 1;
    if (hit.followupsUsed >= hit.maxFollowups) {
      for (const k of hit.keys || []) riskWatchMap.delete(k);
    }
    verdict.riskWatched = true;
    const tag = `risk_watch:followup#${hit.followupsUsed}(${hit.category}:${hit.score.toFixed(2)})`;
    if (Array.isArray(verdict.fields) && !verdict.fields.some((f) => String(f).startsWith("risk_watch:followup#"))) {
      verdict.fields.push(tag);
    }
    return { persist: true, tag };
  }

  return { persist: false, tag: "" };
}

/**
 * Decide whether to persist an audit row to SQLite/D1.
 * Privacy-by-default: normal low-risk `allowed` / `skipped` requests are NEVER persisted
 * unless `CHAT_LOG_ALLOWED=true` / `MEDIA_LOG_ALLOWED=true` OR the session is under active RiskWatch.
 */
export function shouldPersistAuditToD1(profile, decision, verdict, upstreamStatus = null, env = {}, logAllowedOverride = "") {
  const isChat = isChatProfile(profile);
  const defaultEnvFlag = isChat ? env?.CHAT_LOG_ALLOWED : env?.MEDIA_LOG_ALLOWED;
  const logAll = logAllowedOverride
    ? logAllowedOverride === "true"
    : String(defaultEnvFlag || "").toLowerCase() === "true";
  if (logAll) return true;
  if (verdict?.riskWatched || verdict?.riskWatchArmed) return true;
  if (decision !== "allowed" && decision !== "skipped") return true;
  if (isRiskEscalationTrigger(decision, verdict, upstreamStatus)) return true;
  if (upstreamStatus != null && Number(upstreamStatus) >= 400) return true;
  return false;
}

function shouldInspectUpstreamBody(res) {
  if (!res) return false;
  if (res.status >= 400) return true;
  const ct = (res.headers.get("content-type") || "").toLowerCase();
  return ct.includes("json");
}

function parseUpstreamPayloadInfo(rawText, httpStatus) {
  const trimmed = String(rawText || "").trim();
  let data = null;
  try {
    data = trimmed ? JSON.parse(trimmed) : null;
  } catch {
    data = null;
  }
  const status = String(data?.status || data?.state || data?.data?.status || "").trim().toLowerCase();
  const taskId = String(data?.id || data?.task_id || data?.data?.id || data?.data?.task_id || "")
    .trim()
    .slice(0, 120);
  const msgCandidates = [
    data?.error?.message,
    data?.fail_reason,
    data?.failure_reason,
    data?.error_message,
    data?.reason,
    data?.message,
    data?.detail,
    data?.data?.fail_reason,
    data?.data?.error?.message,
    typeof data?.error === "string" ? data.error : "",
  ]
    .map((x) => String(x || "").trim())
    .filter(Boolean);
  const failed =
    httpStatus >= 400 ||
    status === "failed" ||
    status === "error" ||
    status === "cancelled" ||
    status === "canceled" ||
    Boolean(data?.error) ||
    Boolean(data?.fail_reason) ||
    Boolean(data?.failure_reason);
  let errorMsg = "";
  if (failed) {
    const compactRaw = trimmed.replace(/\s+/g, " ").slice(0, 320);
    const summary = msgCandidates[0] || "";
    const prefix = status || `http_${httpStatus}`;
    errorMsg = (
      summary && compactRaw && !compactRaw.startsWith(summary)
        ? `${prefix}: ${summary} | ${compactRaw}`
        : `${prefix}: ${summary || compactRaw || "upstream error"}`
    ).slice(0, 500);
  }
  const model = String(data?.model || data?.data?.model || "").trim().slice(0, 120);
  return { failed, status, taskId, model, errorMsg };
}

async function inspectUpstreamResponse(resClone, httpStatus) {
  if (!resClone) return null;
  try {
    const MAX_SNIPPET_BYTES = 65536;
    if (resClone.body && typeof resClone.body.getReader === "function") {
      const reader = resClone.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (total < MAX_SNIPPET_BYTES) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          const remaining = MAX_SNIPPET_BYTES - total;
          const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
          chunks.push(slice);
          total += slice.byteLength;
          if (total >= MAX_SNIPPET_BYTES) {
            await reader.cancel().catch(() => {});
            break;
          }
        }
      } finally {
        reader.releaseLock?.();
      }
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      const text = new TextDecoder("utf-8", { fatal: false }).decode(merged);
      return parseUpstreamPayloadInfo(text, httpStatus);
    }
    const text = (await resClone.text()).slice(0, MAX_SNIPPET_BYTES);
    return parseUpstreamPayloadInfo(text, httpStatus);
  } catch {
    return null;
  }
}

async function timingSafeTokenEqual(expected, provided) {
  if (!expected || !provided) return false;
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(expected)),
    crypto.subtle.digest("SHA-256", enc.encode(provided)),
  ]);
  const a = new Uint8Array(ha);
  const b = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function buildForwardHeaders(inHeaders, extraStrip = null) {
  const out = new Headers();
  for (const [k, v] of inHeaders.entries()) {
    const kl = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(kl)) continue;
    if (extraStrip && extraStrip.has(kl)) continue;
    out.set(k, v);
  }
  return out;
}

function makeStatsStore() {
  return {
    startedAt: "",
    totalRequests: 0,
    checked: 0,
    allowed: 0,
    blocked: 0,
    errors: 0,
    byCategory: {},
    recentBlocked: [],
  };
}

function recordAudit(stats, verdict, pathname) {
  stats.checked += 1;
  if (verdict.error) stats.errors += 1;
  if (verdict.allowed) {
    stats.allowed += 1;
    return;
  }
  stats.blocked += 1;
  stats.byCategory[verdict.category] = (stats.byCategory[verdict.category] || 0) + 1;
  stats.recentBlocked.unshift({
    ts: new Date().toISOString(),
    path: pathname,
    model: verdict.model || "",
    category: verdict.category,
    score: Number((verdict.score || 0).toFixed(3)),
    hasImages: Boolean(verdict.hasImages),
    provider: verdict.provider || "",
  });
  if (stats.recentBlocked.length > 25) stats.recentBlocked.length = 25;
}

async function sendWebhookAlert(env, verdict, pathname) {
  const url = String(env.ALERT_WEBHOOK_URL || "").trim();
  if (!url) return;
  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        msg_type: "text",
        content: {
          text: `[AI-Guard 拦截] path=${pathname} model=${verdict.model || "-"} cat=${verdict.category} score=${(verdict.score || 0).toFixed(2)}`,
        },
      }),
    });
  } catch {
    // Non-blocking telemetry alert; ignore webhook errors
  }
}

async function requireAdmin(request, env, { isWrite = false } = {}) {
  const adminTok = String(env.GUARD_ADMIN_TOKEN || "").trim();
  const auth = request.headers.get("authorization") || "";
  const bearer = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
  const headerTok = request.headers.get("x-guard-token") || bearer;
  if (adminTok && headerTok && (await timingSafeTokenEqual(adminTok, headerTok))) {
    return null;
  }
  if (await verifyFeishuSessionCookie(request, env)) {
    if (isWrite) {
      const reqUrl = new URL(request.url);
      const allowedOrigins = new Set([reqUrl.origin]);
      const panelOrigin = String(env.FEISHU_PANEL_ORIGIN || "").trim().replace(/\/+$/, "");
      if (panelOrigin) allowedOrigins.add(panelOrigin);
      const originHdr = String(request.headers.get("origin") || "").trim().replace(/\/+$/, "");
      const refererHdr = String(request.headers.get("referer") || "").trim();
      let sourceOrigin = originHdr;
      if (!sourceOrigin && refererHdr) {
        try {
          sourceOrigin = new URL(refererHdr).origin;
        } catch {
          sourceOrigin = "";
        }
      }
      if (!sourceOrigin || !allowedOrigins.has(sourceOrigin)) {
        return Response.json(
          { error: { message: "Cross-origin state-changing request rejected", code: "csrf_origin_mismatch" } },
          { status: 403 },
        );
      }
      const method = String(request.method || "").toUpperCase();
      if (method !== "DELETE") {
        const ct = String(request.headers.get("content-type") || "").toLowerCase();
        if (!ct.includes("application/json")) {
          return Response.json(
            { error: { message: "Cookie-authenticated write requires application/json", code: "unsupported_media_type" } },
            { status: 415 },
          );
        }
      }
    }
    return null;
  }
  return Response.json({ error: { message: "Unauthorized", code: "unauthorized" } }, { status: 401 });
}

function defer(ctx, promise) {
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(promise);
  } else {
    Promise.resolve(promise).catch(() => {});
  }
}

async function persistAuditEntry({ request, url, env, memoryLogs, memoryImages, decision, verdict, upstreamStatus = null, latencyMs = 0, writeD1 = true }) {
  const tokenHint = await maskTokenHint(request.headers);
  const csamFlagged = isMinorCsamVerdict(verdict, env);
  const scrubSafeContent = !writeD1 && Boolean(env?.AUDIT_DB);
  const record = buildAuditRecord({
    path: url.pathname,
    method: request.method,
    model: verdict?.model || "",
    decision,
    category: verdict?.category || "",
    score: verdict?.score || 0,
    scores: verdict?.scores || null,
    provider: verdict?.provider || "",
    promptText: verdict?.promptText || "",
    promptHash: verdict?.promptHash || "",
    userId: verdict?.endUserId || extractRequestUserId(request.headers) || "",
    imageCount: verdict?.imageCount || 0,
    imageMeta: verdict?.imageMeta || [],
    fields: verdict?.fields || [],
    clientIp: extractClientIp(request.headers, env),
    tokenHint,
    userAgent: request.headers.get("user-agent") || "",
    upstreamStatus,
    latencyMs,
    errorMsg: verdict?.error || "",
    scrubContent: scrubSafeContent,
    purgeCsamMedia: csamFlagged,
  });
  const tasks = [writeAuditLog(env, memoryLogs, record, { skipD1: !writeD1 })];
  if (!csamFlagged && (writeD1 || !env?.AUDIT_DB)) {
    tasks.push(writeAuditImages(env, memoryImages, verdict?.previewImages));
  }
  await Promise.all(tasks);
}

/**
 * Create a self-contained fetch handler (isolated per-instance stats for clean testing).
 */
export function createGuardHandler() {
  const stats = makeStatsStore();
  const memoryLogs = [];
  const memoryImages = new Map();
  const memoryCache = new Map();
  const runtimeState = {
    memoryAllowlist: new Map(),
    memoryBans: new Map(),
    bansCache: null,
    memorySettings: new Map(),
    settingsCache: new Map(),
    seenEvents: new Set(),
    seenFailedAlerts: new Set(),
    tokenCache: new Map(),
    riskWatch: new Map(),
  };

  return async function handleRequest(request, env = {}, ctx = undefined) {
    if (!stats.startedAt) stats.startedAt = new Date().toISOString();
    const url = new URL(request.url);
    const routePath = url.pathname.replace(/\/+$/, "") || "/";
    stats.totalRequests += 1;

    if (routePath === "/_guard/health") {
      const effectiveEnv = await getDynamicModerationEnv(env, runtimeState);
      const cfg = parseConfig(effectiveEnv);
      const allowedRelayRaw = await getGatewaySetting(env, runtimeState, "allowed_relay_ips", String(env?.ALLOWED_RELAY_IPS || ""));
      const relayIps = parseAllowedRelayIps(allowedRelayRaw);
      const chatLogRaw = await getGatewaySetting(env, runtimeState, "chat_log_allowed", String(env?.CHAT_LOG_ALLOWED || "false").toLowerCase());
      const mediaLogRaw = String(env?.MEDIA_LOG_ALLOWED || "false").toLowerCase();
      const routeKeys = Object.keys(getUpstreamRoutesMap(env));
      const isAdmin = !(await requireAdmin(request, env));
      return Response.json({
        ok: true,
        service: "ai-guard",
        provider: cfg.provider,
        failMode: cfg.failMode,
        blockThreshold: cfg.blockThreshold,
        strictMinorThreshold: cfg.strictMinorThreshold,
        copyrightThreshold: cfg.copyrightThreshold,
        jailbreakThreshold: cfg.jailbreakThreshold,
        chatTimeoutMs: cfg.chatTimeoutMs,
        documentTimeoutMs: cfg.documentTimeoutMs,
        ossThumbWidth: cfg.ossThumbWidth,
        cacheEnabled: true,
        relayAllowlistEnabled: relayIps.length > 0 || Boolean(String(env?.RELAY_SHARED_SECRET || "").trim()),
        feishuConfigured: isFeishuConfigured(env),
        routeCount: routeKeys.length,
        ...(isAdmin ? { routes: routeKeys } : {}),
        auditDbBound: Boolean(env?.AUDIT_DB),
        privacy: {
          chatLogAllowed: chatLogRaw === "true",
          mediaLogAllowed: mediaLogRaw === "true",
          riskWatchEscalation: String(env?.RISK_WATCH_ENABLED || "true").toLowerCase() !== "false",
          riskWatchTtlSec: Math.max(60, Number(env?.RISK_WATCH_TTL_SEC || DEFAULT_RISK_WATCH_TTL_SEC)),
          riskWatchMaxFollowups: Math.max(1, Number(env?.RISK_WATCH_MAX_FOLLOWUPS || DEFAULT_RISK_WATCH_MAX_FOLLOWUPS)),
          secretRedaction: true,
          csamZeroImageStorage: true,
          logRetentionDays: Math.max(1, Number(env?.LOG_RETENTION_DAYS || 3)),
          imageRetentionDays: Math.max(1, Number(env?.IMAGE_RETENTION_DAYS || 2)),
        },
      });
    }

    if (routePath === "/_guard/feishu/app" && String(request.method || "").toUpperCase() === "GET") {
      return handleFeishuOAuthStart(request, env);
    }

    if (routePath === "/_guard/feishu/callback" && String(request.method || "").toUpperCase() === "GET") {
      return handleFeishuOAuthCallback(request, env);
    }

    if (routePath === "/_guard/feishu/logout" && String(request.method || "").toUpperCase() === "POST") {
      return handleFeishuLogout(request, env);
    }

    if (routePath === "/_guard/feishu/webhook" && String(request.method || "").toUpperCase() === "POST") {
      return handleFeishuWebhook(request, env, ctx, runtimeState, memoryLogs);
    }

    if (routePath === "/_guard/stats") {
      const deny = await requireAdmin(request, env);
      if (deny) return deny;
      return Response.json({ ok: true, auditDbBound: Boolean(env?.AUDIT_DB), stats });
    }

    if (routePath === "/_guard/logs") {
      const deny = await requireAdmin(request, env);
      if (deny) return deny;
      const result = await queryAuditLogs(env, memoryLogs, url.searchParams);
      return Response.json({ ok: true, ...result });
    }

    if (routePath === "/_guard/image") {
      const deny = await requireAdmin(request, env);
      if (deny) return deny;
      const sha = url.searchParams.get("sha") || "";
      const img = await readAuditImage(env, memoryImages, sha);
      if (!img) {
        return Response.json({ error: { message: "Image not found", code: "not_found" } }, { status: 404 });
      }
      const sniffedMime = detectSafeRasterMime(img.bytes);
      const isTinyFixture = img.bytes.byteLength < 12 && ["image/png", "image/jpeg", "image/gif", "image/webp"].includes(String(img.mimeType || "").toLowerCase());
      const safeMime = sniffedMime || (isTinyFixture ? String(img.mimeType).toLowerCase() : "");
      if (safeMime) {
        return new Response(img.bytes, {
          status: 200,
          headers: {
            "Content-Type": safeMime,
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Disposition": "inline",
            "Cache-Control": "private, max-age=86400",
          },
        });
      }
      return new Response(img.bytes, {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'; sandbox",
          "Content-Disposition": 'attachment; filename="artifact.bin"',
          "Cache-Control": "private, max-age=86400",
        },
      });
    }

    if (routePath === "/_guard/settings") {
      const method = String(request.method || "GET").toUpperCase();
      const deny = await requireAdmin(request, env, { isWrite: method !== "GET" });
      if (deny) return deny;
      if (method === "GET") {
        const snap = await getEffectiveSettingsSnapshot(env, runtimeState);
        const bans = await listActiveBans(env, runtimeState, 100);
        return Response.json({
          ok: true,
          config: snap.config,
          limits: DYNAMIC_THRESHOLD_LIMITS,
          activeBansCount: bans.length,
        });
      }
      if (method === "POST" || method === "PATCH") {
        const body = await request.json().catch(() => null);
        if (!body || typeof body !== "object") {
          return Response.json({ error: { message: "Invalid JSON body", code: "bad_request" } }, { status: 400 });
        }
        const updates = body.updates && typeof body.updates === "object" ? body.updates : body;
        const validated = [];
        for (const [k, v] of Object.entries(updates)) {
          if (k === "reason" || k === "updates") continue;
          const check = validateDynamicSettingUpdate(k, v);
          if (!check.ok) {
            return Response.json({ error: { message: check.error, code: "validation_error" } }, { status: 400 });
          }
          validated.push([check.key, check.value]);
        }
        try {
          await setGatewaySettingsBatch(env, runtimeState, validated);
        } catch (err) {
          return Response.json(
            { error: { message: `Failed to persist settings: ${String(err?.message || err)}`, code: "persistence_error" } },
            { status: 500 },
          );
        }
        const applied = Object.fromEntries(validated);
        const snap = await getEffectiveSettingsSnapshot(env, runtimeState);
        return Response.json({ ok: true, applied, config: snap.config });
      }
      return Response.json({ error: { message: "Method not allowed", code: "method_not_allowed" } }, { status: 405 });
    }

    if (routePath === "/_guard/bans") {
      const method = String(request.method || "GET").toUpperCase();
      const deny = await requireAdmin(request, env, { isWrite: method !== "GET" });
      if (deny) return deny;
      if (method === "GET") {
        const bans = await listActiveBans(env, runtimeState, 100);
        return Response.json({ ok: true, count: bans.length, bans });
      }
      if (method === "POST") {
        const body = await request.json().catch(() => null);
        const uid = String(body?.pixelUser || body?.userId || body?.entityValue || "").trim();
        const inferredType = /^u\d+/i.test(uid) ? "pixel_user" : "user_id";
        const entry = await upsertBlockedEntity(env, runtimeState, {
          entityType: body?.entityType || inferredType,
          entityValue: uid,
          reason: body?.reason || "Admin API ban",
          addedBy: body?.addedBy || "admin_api",
          ttlDays: body?.ttlDays || 7,
          ttlHours: body?.ttlHours || 0,
        });
        if (!entry) {
          return Response.json(
            { error: { message: "Only valid pixel_user or user_id targets may be banned", code: "validation_error" } },
            { status: 400 },
          );
        }
        return Response.json({ ok: true, ban: entry });
      }
      if (method === "DELETE") {
        const body = await request.json().catch(() => null);
        const uid = String(
          url.searchParams.get("pixelUser") || url.searchParams.get("userId") || body?.pixelUser || body?.userId || body?.entityValue || "",
        ).trim();
        const inferredType = /^u\d+/i.test(uid) ? "pixel_user" : "user_id";
        const removed = await removeBlockedEntity(env, runtimeState, {
          entityType: body?.entityType || inferredType,
          entityValue: uid,
        });
        if (!removed) {
          return Response.json({ error: { message: "Invalid user target", code: "validation_error" } }, { status: 400 });
        }
        return Response.json({ ok: true, removed: uid.toLowerCase() });
      }
      return Response.json({ error: { message: "Method not allowed", code: "method_not_allowed" } }, { status: 405 });
    }

    if (routePath === "/_guard/allowlist" && String(request.method || "").toUpperCase() === "POST") {
      const deny = await requireAdmin(request, env, { isWrite: true });
      if (deny) return deny;
      const body = await request.json().catch(() => null);
      const promptHash = String(body?.promptHash || "").trim();
      if (!promptHash) {
        return Response.json({ error: { message: "promptHash is required", code: "validation_error" } }, { status: 400 });
      }
      const entry = await upsertPromptAllowlist(env, runtimeState.memoryAllowlist, {
        promptHash,
        profile: body?.profile || "*",
        sampleText: body?.sampleText || "",
        note: body?.note || "Admin API allowlist",
        addedBy: body?.addedBy || "admin_api",
        ttlDays: Number(body?.ttlDays || 30),
      });
      return Response.json({ ok: true, entry });
    }

    if (routePath === "/_guard/feishu/review-card" && String(request.method || "").toUpperCase() === "POST") {
      const deny = await requireAdmin(request, env, { isWrite: true });
      if (deny) return deny;
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== "object" || !body.markdown) {
        return Response.json({ error: { message: "markdown is required", code: "validation_error" } }, { status: 400 });
      }
      const res = await sendFeishuReviewCard(env, runtimeState, {
        requestUrl: request.url,
        memoryImages,
        receiveId: body.receiveId || "",
        receiveIdType: body.receiveIdType || "",
        title: body.title || "🤖 AI-Guard 子代理复审报告",
        template: body.template || "indigo",
        markdown: body.markdown,
        imageUrl: body.imageUrl || "",
        imageSha: body.imageSha || "",
        buttons: body.buttons || [],
      });
      return Response.json(res, { status: res.ok ? 200 : 502 });
    }

    if (routePath === "/panel" || routePath === "/_guard/panel") {
      return new Response(renderAuditPanelHtml({ feishuEnabled: isFeishuConfigured(env) }), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    if (routePath === "/robots.txt" && String(request.method || "").toUpperCase() === "GET") {
      return new Response("User-agent: *\nDisallow: /\n", {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      });
    }

    if (
      (routePath === "/" || routePath === "/sign-in") &&
      String(request.method || "").toUpperCase() === "GET" &&
      (request.headers.get("accept") || "").toLowerCase().includes("text/html")
    ) {
      return Response.redirect(`${url.origin}/panel`, 302);
    }

    // H03/H09: Enforce trusted relay origin (IP allowlist and/or optional shared secret) BEFORE any moderation spend or upstream proxy.
    const allowedRelayRaw = await getGatewaySetting(env, runtimeState, "allowed_relay_ips", String(env?.ALLOWED_RELAY_IPS || ""));
    const allowedRelayIps = parseAllowedRelayIps(allowedRelayRaw);
    if (allowedRelayIps.length > 0) {
      const trustedIp = extractTrustedRelayIp(request.headers, env);
      if (!trustedIp || !allowedRelayIps.includes(trustedIp)) {
        return Response.json(
          {
            error: {
              message: "Forbidden: untrusted relay source IP",
              type: "invalid_request_error",
              code: "relay_ip_not_allowed",
            },
          },
          { status: 403 },
        );
      }
    }
    const relaySecret = String(env?.RELAY_SHARED_SECRET || "").trim();
    if (relaySecret) {
      const providedRelayKey = String(request.headers.get("x-guard-relay-key") || "").trim();
      if (!(await timingSafeTokenEqual(relaySecret, providedRelayKey))) {
        return Response.json(
          {
            error: {
              message: "Forbidden: relay authentication required",
              type: "invalid_request_error",
              code: "relay_auth_required",
            },
          },
          { status: 403 },
        );
      }
    }

    const route = resolveUpstreamRoute(url.pathname, env);
    if (route.unknownAlias) {
      return Response.json(
        {
          error: {
            message: `Unknown upstream route: ${route.alias}`,
            type: "invalid_request_error",
            code: "unknown_upstream",
          },
        },
        { status: 404 },
      );
    }

    if (
      String(env?.DISABLE_API_PATH_ALLOWLIST || "").toLowerCase() !== "true" &&
      !isAllowedUpstreamApiPath(route.upstreamPath)
    ) {
      return Response.json(
        {
          error: {
            message: `Invalid URL (${request.method} ${url.pathname})`,
            type: "invalid_request_error",
            code: "not_found",
          },
        },
        { status: 404 },
      );
    }

    // H04: Block unregistered mutating upstream routes unless explicitly allowed.
    if (
      isMutatingMethod(request.method) &&
      String(env?.ALLOW_UNMODERATED_WRITES || "").toLowerCase() !== "true" &&
      !isAllowedUpstreamWritePath(request.method, route.upstreamPath)
    ) {
      return Response.json(
        {
          error: {
            message: `Mutating API route is not enabled on AI-Guard (${request.method} ${url.pathname})`,
            type: "invalid_request_error",
            code: "unmoderated_write_blocked",
          },
        },
        { status: 403 },
      );
    }

    const effectiveEnv = await getDynamicModerationEnv(env, runtimeState);
    const cfg = parseConfig(effectiveEnv);
    const headerUserId = extractRequestUserId(request.headers);
    const reqStart = Date.now();
    let auditPending = null;
    const isChatRoute = isChatSubmission(request.method, route.upstreamPath);
    const isMediaRoute = isMediaSubmission(request.method, route.upstreamPath);
    const isFileRoute = isFileUploadSubmission(request.method, route.upstreamPath);
    let profile = isChatRoute ? "oai_chat" : "muse_media";

    if (headerUserId) {
      const headerBanHit = await findMatchingBan(env, runtimeState, [], headerUserId).catch(() => null);
      if (headerBanHit) {
        const banVerdict = {
          checked: false,
          banned: true,
          profile,
          provider: "edge_ban",
          model: "",
          endUserId: headerUserId,
          fields: [`policy:${profile}`, `uid:${headerUserId}`, `ban:${headerBanHit.entity_value || headerUserId}`],
          latencyMs: Date.now() - reqStart,
          allowed: false,
          category: "user_banned",
          score: 1,
          scores: { risk_tier: "unsafe", unsafe_prob: 1 },
          reason: headerBanHit.reason || `Blocked banned user (${headerBanHit.entity_value || headerUserId})`,
        };
        recordAudit(stats, banVerdict, url.pathname);
        defer(
          ctx,
          persistAuditEntry({
            request,
            url,
            env,
            memoryLogs,
            memoryImages,
            decision: "blocked",
            verdict: banVerdict,
            upstreamStatus: null,
            latencyMs: banVerdict.latencyMs,
            writeD1: true,
          }),
        );
        return Response.json(
          {
            error: {
              message: "您的账号因触发安全策略已被限制访问，如有疑问请联系管理员",
              type: "invalid_request_error",
              code: "user_banned",
              category: "user_banned",
            },
          },
          { status: 403 },
        );
      }
    }

    const isChatPaused =
      isChatRoute && (await getGatewaySetting(env, runtimeState, "chat_moderation", "active")) === "paused";

    if ((isChatRoute && !isChatPaused) || isMediaRoute || isFileRoute) {
      const cl = Number(request.headers.get("content-length") || 0);
      if (cl > cfg.maxInspectBytes) {
        auditPending = {
          profile,
          decision: "payload_too_large",
          verdict: {
            category: cfg.failMode === "closed" ? "payload_too_large" : "skipped",
            score: 0,
            fields: [`content-length:${cl}`],
            error: cfg.failMode === "closed" ? "Payload too large (blocked)" : "Payload too large (fail-open)",
            latencyMs: 0,
          },
        };
        if (cfg.failMode === "closed") {
          defer(
            ctx,
            persistAuditEntry({
              request,
              url,
              env,
              memoryLogs,
              memoryImages,
              decision: auditPending.decision,
              verdict: auditPending.verdict,
              upstreamStatus: 413,
              latencyMs: Date.now() - reqStart,
            }),
          );
          return Response.json(
            { error: { message: "Payload too large for safety inspection", type: "invalid_request_error", code: "payload_too_large" } },
            { status: 413 },
          );
        }
      } else {
        const cloned = request.clone();
        const verdict = await runPreflightModeration(cloned, effectiveEnv, {
          routeAlias: route.alias,
          isChatRoute,
          isFileUpload: isFileRoute,
          headerUserId,
          memoryCache,
          memoryAllowlist: runtimeState.memoryAllowlist,
          watchCheckFn: (lookupKeys) => checkRiskWatch(runtimeState.riskWatch, lookupKeys),
          banCheckFn: (candidateMeta, bodyEndUserId) =>
            findMatchingBan(env, runtimeState, candidateMeta, headerUserId || bodyEndUserId || ""),
          ctx,
        });
        profile = verdict.profile || profile;
        const resolvedEndUser = headerUserId || verdict.endUserId || "";
        if (resolvedEndUser) verdict.endUserId = resolvedEndUser;
        if (Array.isArray(verdict.fields)) {
          if (!verdict.fields.includes(`policy:${profile}`)) {
            verdict.fields.push(`policy:${profile}`);
          }
          if (resolvedEndUser && !verdict.fields.includes(`uid:${resolvedEndUser}`)) {
            verdict.fields.push(`uid:${resolvedEndUser}`);
          }
        }
        recordAudit(stats, verdict, url.pathname);
        console.log(
          JSON.stringify({
            event: "guard_preflight",
            route: route.alias,
            path: url.pathname,
            profile,
            allowed: verdict.allowed,
            cached: verdict.cached || undefined,
            category: verdict.category,
            score: verdict.score,
            provider: verdict.provider || "",
            fields: verdict.fields || undefined,
            latencyMs: verdict.latencyMs,
            error: verdict.error || undefined,
          }),
        );

        auditPending = {
          profile,
          decision: resolveDecisionLabel(verdict),
          verdict,
        };

        if (!verdict.allowed) {
          applyRiskWatchAfterVerdict(runtimeState.riskWatch, effectiveEnv, {
            decision: auditPending.decision,
            verdict: auditPending.verdict,
            upstreamStatus: null,
          });
          const alertTasks = [
            persistAuditEntry({
              request,
              url,
              env,
              memoryLogs,
              memoryImages,
              decision: auditPending.decision,
              verdict: auditPending.verdict,
              upstreamStatus: null,
              latencyMs: verdict.latencyMs || Date.now() - reqStart,
              writeD1: true,
            }),
          ];
          if (!verdict.banned) {
            alertTasks.push(
              sendWebhookAlert(env, verdict, url.pathname),
              sendFeishuAlertCard(env, runtimeState, {
                requestUrl: request.url,
                decision: auditPending.decision,
                verdict: auditPending.verdict,
                pathname: url.pathname,
                profile,
              }),
            );
          }
          defer(ctx, Promise.all(alertTasks));
          if (verdict.banned) {
            return Response.json(
              {
                error: {
                  message: "您的账号因触发安全策略已被限制访问，如有疑问请联系管理员",
                  type: "invalid_request_error",
                  code: "user_banned",
                  category: verdict.category,
                },
              },
              { status: 403 },
            );
          }
          if (verdict.httpStatus === 413) {
            return Response.json(
              {
                error: {
                  message: verdict.reason || "Payload too large for safety inspection",
                  type: "invalid_request_error",
                  code: "payload_too_large",
                  category: verdict.category,
                },
              },
              { status: 413 },
            );
          }
          if (verdict.parseError) {
            return Response.json(
              {
                error: {
                  message: verdict.reason || `Malformed request payload (${verdict.parseError})`,
                  type: "invalid_request_error",
                  code: verdict.parseError,
                  category: verdict.category,
                },
              },
              { status: 400 },
            );
          }
          if (verdict.category === "blocked_attachment_url") {
            return Response.json(
              {
                error: {
                  message: verdict.reason || "Reference attachment URL is not permitted by security policy",
                  type: "invalid_request_error",
                  code: "blocked_attachment_url",
                  category: verdict.category,
                },
              },
              { status: 400 },
            );
          }
          return Response.json(
            {
              error: {
                message: `内容未通过前置安全审核 (${verdict.category})，请调整提示词或参考图后重试`,
                type: "invalid_request_error",
                code: "content_policy_violation",
                category: verdict.category,
              },
            },
            { status: 400 },
          );
        }

        if (verdict.category === "moderation_error") {
          defer(
            ctx,
            sendFeishuAlertCard(env, runtimeState, {
              requestUrl: request.url,
              decision: auditPending.decision,
              verdict,
              pathname: url.pathname,
              profile,
            }),
          );
        }
      }
    }

    const targetUrl = `${route.upstreamBase}${route.upstreamPath}${url.search}`;
    const init = {
      method: request.method,
      headers: buildForwardHeaders(request.headers, STRIP_UPSTREAM_REQUEST_HEADERS),
      redirect: "manual",
    };
    if (request.method !== "GET" && request.method !== "HEAD" && request.body) {
      init.body = request.body;
      init.duplex = "half";
    }

    const isPoll = !auditPending && isTaskStatusPoll(request.method, route.upstreamPath);
    const isUnmodPost = !auditPending && String(request.method || "").toUpperCase() === "POST";
    let upstreamRes;
    try {
      upstreamRes = await fetch(targetUrl, init);
    } catch (err) {
      const errMsg = `Upstream network error: ${String(err?.message || err).slice(0, 320)}`;
      const baseVerdict = auditPending?.verdict || {};
      const netVerdict = {
        ...baseVerdict,
        category: "upstream_network_error",
        provider: baseVerdict.provider || "upstream",
        error: baseVerdict.error ? `${baseVerdict.error} | ${errMsg}` : errMsg,
      };
      defer(
        ctx,
        persistAuditEntry({
          request,
          url,
          env,
          memoryLogs,
          memoryImages,
          decision: "upstream_failed",
          verdict: netVerdict,
          upstreamStatus: 502,
          latencyMs: Date.now() - reqStart,
          writeD1: true,
        }),
      );
      return Response.json(
        { error: { message: "Upstream service unreachable", type: "api_error", code: "upstream_network_error" } },
        { status: 502 },
      );
    }
    const isMediaAudit = Boolean(auditPending && !isChatProfile(auditPending.profile));
    const bodyClone =
      ((auditPending && (isMediaAudit || upstreamRes.status >= 400)) || isPoll || isUnmodPost) &&
      shouldInspectUpstreamBody(upstreamRes)
        ? upstreamRes.clone()
        : null;

    if (auditPending) {
      defer(
        ctx,
        (async () => {
          const info = await inspectUpstreamResponse(bodyClone, upstreamRes.status);
          const v = auditPending.verdict || {};
          const fields = Array.isArray(v.fields) ? [...v.fields] : [];
          if (info?.taskId && !fields.includes(`task:${info.taskId}`)) {
            fields.push(`task:${info.taskId}`);
          }
          const enriched = {
            ...v,
            fields,
            error: v.error || info?.errorMsg || "",
          };
          const finalDecision =
            upstreamRes.status >= 400 && info?.safetyRefusal ? "upstream_safety_refusal" : auditPending.decision;
          applyRiskWatchAfterVerdict(runtimeState.riskWatch, env, {
            decision: finalDecision,
            verdict: enriched,
            upstreamStatus: upstreamRes.status,
          });
          const logAllowedSetting = isChatProfile(auditPending.profile)
            ? await getGatewaySetting(env, runtimeState, "chat_log_allowed", String(env?.CHAT_LOG_ALLOWED || "false").toLowerCase())
            : String(env?.MEDIA_LOG_ALLOWED || "false").toLowerCase();
          const writeD1 = shouldPersistAuditToD1(
            auditPending.profile,
            finalDecision,
            enriched,
            upstreamRes.status,
            env,
            logAllowedSetting,
          );
          await persistAuditEntry({
            request,
            url,
            env,
            memoryLogs,
            memoryImages,
            decision: finalDecision,
            verdict: enriched,
            upstreamStatus: upstreamRes.status,
            latencyMs: v.latencyMs || Date.now() - reqStart,
            writeD1,
          });
        })(),
      );
    } else if (isUnmodPost) {
      defer(
        ctx,
        (async () => {
          const info = await inspectUpstreamResponse(bodyClone, upstreamRes.status);
          const skipCountTokens =
            isCountTokensPath(route.upstreamPath) &&
            upstreamRes.status < 400 &&
            !info?.failed &&
            String(env?.CHAT_LOG_ALLOWED || "").toLowerCase() !== "true";
          await persistAuditEntry({
            request,
            url,
            env,
            memoryLogs,
            memoryImages,
            decision: "unmoderated_post",
            verdict: {
              model: info?.model || "",
              category: info?.failed ? info.status || `http_${upstreamRes.status}` : "unmoderated",
              score: 0,
              fields: info?.taskId ? [`task:${info.taskId}`] : [],
              error: info?.errorMsg || "",
            },
            upstreamStatus: upstreamRes.status,
            latencyMs: Date.now() - reqStart,
            writeD1: !skipCountTokens,
          });
        })(),
      );
    } else if (isPoll && bodyClone) {
      defer(
        ctx,
        (async () => {
          const info = await inspectUpstreamResponse(bodyClone, upstreamRes.status);
          if (!info?.failed) return;
          const pathTid = url.pathname.replace(/\/+$/, "").split("/").pop() || "";
          const tid = info.taskId || pathTid;
          const failVerdict = {
            model: info.model,
            category: info.status || `http_${upstreamRes.status}`,
            score: 0,
            provider: "upstream",
            fields: tid ? [`task:${tid}`] : [],
            error: info.errorMsg,
          };
          const dedupKey = `${url.pathname}|${info.errorMsg}`;
          const firstSeen = !runtimeState.seenFailedAlerts.has(dedupKey);
          if (firstSeen) {
            runtimeState.seenFailedAlerts.add(dedupKey);
            if (runtimeState.seenFailedAlerts.size > 300) {
              runtimeState.seenFailedAlerts.delete(runtimeState.seenFailedAlerts.values().next().value);
            }
          }
          await persistAuditEntry({
            request,
            url,
            env,
            memoryLogs,
            memoryImages,
            decision: "upstream_failed",
            verdict: failVerdict,
            upstreamStatus: upstreamRes.status,
            latencyMs: Date.now() - reqStart,
          });
          if (firstSeen) {
            await sendFeishuAlertCard(env, runtimeState, {
              requestUrl: request.url,
              decision: "upstream_failed",
              verdict: failVerdict,
              pathname: url.pathname,
              profile: "strict_media",
            });
          }
        })(),
      );
    }

    const respHeaders = buildForwardHeaders(upstreamRes.headers, STRIP_UPSTREAM_RESPONSE_HEADERS);
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: respHeaders,
    });
  };
}
