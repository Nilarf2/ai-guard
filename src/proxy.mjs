/**
 * Streaming HTTP reverse proxy handler with preflight moderation for Muse submissions.
 * Works natively in both Cloudflare Workers and Node.js 20+.
 */

import {
  buildAuditRecord,
  canonicalizeIp,
  deleteAsyncTaskDigests,
  detectSafeRasterMime,
  extractAllRequestUserIds,
  extractClientIp,
  extractPixelUsers,
  extractRequestUserId,
  findSuppressedMatches,
  getAsyncTaskDigests,
  isHardSuppressedAudit,
  isMediaShaSuppressed,
  isMinorCsamVerdict,
  isStrongAdminSecret,
  maskTokenHint,
  purgeExpiredAuditData,
  queryAuditLogs,
  readAuditImage,
  redactSensitiveText,
  renderAuditPanelHtml,
  resolveDecisionLabel,
  resolveFixedSuppressedError,
  saveAsyncTaskDigests,
  shouldSuppressAuditMedia,
  suppressMediaHashes,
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
import {
  computeModerationDigest,
  extractAuditInput,
  extractUpstreamMissDiagnostics,
  isChatProfile,
  parseConfig,
  readBodyWithByteLimit,
  resolvePolicyProfile,
  runPreflightModeration,
} from "./moderation.mjs";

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
  "x-guard-node-runtime",
  "x-guard-socket-ip",
  "x-guard-trusted-proxy",
  "cf-access-jwt-assertion",
  "cf-access-authenticated-user-email",
  "cf-access-client-id",
  "cf-access-client-secret",
]);

const STRIP_UPSTREAM_RESPONSE_HEADERS = new Set(["set-cookie", "content-encoding", "content-length"]);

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

/** Extract trusted caller IP for relay IP allowlisting using adapter-verified origin metadata. */
function extractTrustedRelayIp(headers, env = {}, adapterMeta = null) {
  return extractClientIp(headers, env, adapterMeta);
}

function parseRelayBoundary(raw) {
  const s = String(raw || "").trim();
  if (!s || s === "*") return { unrestricted: true, ips: [], malformed: false };
  const rawTokens = s.split(",");
  const ips = [];
  for (const tok of rawTokens) {
    const p = tok.trim();
    if (!p) return { unrestricted: false, ips: [], malformed: true };
    const canon = canonicalizeIp(p);
    if (!canon) return { unrestricted: false, ips: [], malformed: true };
    ips.push(canon);
  }
  return ips.length > 0
    ? { unrestricted: false, ips, malformed: false }
    : { unrestricted: false, ips: [], malformed: true };
}

function parseAllowedRelayIps(raw) {
  return parseRelayBoundary(raw).ips;
}

/** Allow only genuine AI API prefixes so public CT-log scanners (/graphql, /api, /.env) are rejected at edge. */
export function isAllowedUpstreamApiPath(pathname) {
  const cleanPath = stripRoutePrefix(pathname);
  return ALLOWED_API_PREFIX_RE.test(cleanPath);
}

const RISK_WATCH_CAP = 2000;
const DEFAULT_RISK_WATCH_TTL_SEC = 1800;
const DEFAULT_RISK_WATCH_MAX_FOLLOWUPS = 15;

const UPSTREAM_PROTECTION_REVIEW_RE =
  /(?:request_protection|protection_review|未通过安全审核|尚未发送至业务上游|content_filter|policy_check|safety_shield|guardrail)/i;

/**
 * Identify non-safety HTTP 5xx/rate-gate protection shield rejections (distinct from 4xx policy refusals).
 * These stay `upstream_failed` (never blocked or tombstoned) while capturing sanitized miss diagnostics.
 */
export function isUpstreamProtectionReview(httpStatus, info) {
  const statusNum = Number(httpStatus || 0);
  if (statusNum < 400 || info?.safetyRefusal) return false;
  const errText = String(info?.errorMsg || "");
  if (!errText) return false;
  return UPSTREAM_PROTECTION_REVIEW_RE.test(errText);
}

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
  if (Array.isArray(verdict?.matchedRules) && verdict.matchedRules.length > 0 && Number(verdict?.score || 0) >= 0.25) {
    return true;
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
      for (const ek of entry.keys || [k]) {
        if (riskWatchMap.get(ek) === entry) riskWatchMap.delete(ek);
      }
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
  const rawTtl = Number(env?.RISK_WATCH_TTL_SEC ?? DEFAULT_RISK_WATCH_TTL_SEC);
  const rawQuota = Number(env?.RISK_WATCH_MAX_FOLLOWUPS ?? DEFAULT_RISK_WATCH_MAX_FOLLOWUPS);
  const ttlSec = Math.max(60, Math.min(86400, Number.isFinite(rawTtl) ? rawTtl : DEFAULT_RISK_WATCH_TTL_SEC));
  const maxFollowups = Math.max(1, Math.min(200, Number.isFinite(rawQuota) ? Math.floor(rawQuota) : DEFAULT_RISK_WATCH_MAX_FOLLOWUPS));
  if (String(env?.RISK_WATCH_ENABLED || "true").toLowerCase() === "false") {
    return { persist: false, tag: "" };
  }

  const armKeys = Array.from(new Set((Array.isArray(verdict?.watchAnchors?.armKeys) ? verdict.watchAnchors.armKeys : []).filter(Boolean)));
  const lookupKeys = Array.from(
    new Set((Array.isArray(verdict?.watchAnchors?.lookupKeys) ? verdict.watchAnchors.lookupKeys : []).filter(Boolean)),
  );

  if (isRiskEscalationTrigger(decision, verdict, upstreamStatus)) {
    if (armKeys.length === 0) {
      return { persist: true, tag: "" };
    }
    if (!verdict.riskWatchArmed) {
      for (const k of armKeys) {
        const old = riskWatchMap.get(k);
        if (old && Array.isArray(old.keys)) {
          for (const ok of old.keys) {
            if (riskWatchMap.get(ok) === old) riskWatchMap.delete(ok);
          }
        }
      }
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
        const firstKey = riskWatchMap.keys().next().value;
        const firstEntry = riskWatchMap.get(firstKey);
        if (firstEntry && Array.isArray(firstEntry.keys)) {
          for (const fk of firstEntry.keys) {
            if (riskWatchMap.get(fk) === firstEntry) riskWatchMap.delete(fk);
          }
        } else {
          riskWatchMap.delete(firstKey);
        }
      }
      verdict.riskWatchArmed = true;
    }
    const tag = "risk_watch:armed";
    if (Array.isArray(verdict.fields) && !verdict.fields.includes(tag)) {
      verdict.fields.push(tag);
    }
    return { persist: true, tag };
  }

  if (verdict.riskWatched) {
    return { persist: true, tag: "" };
  }

  const hit = checkRiskWatch(riskWatchMap, lookupKeys);
  if (hit) {
    hit.followupsUsed += 1;
    if (hit.followupsUsed >= hit.maxFollowups) {
      for (const k of hit.keys || []) {
        if (riskWatchMap.get(k) === hit) riskWatchMap.delete(k);
      }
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

const PLAIN_UPSTREAM_SAFETY_RE =
  /content_policy_violation|safety_system|blocked\s+by\s+safety|violat(?:es|ed)\s+(?:our\s+)?usage\s+polic|prohibited[\s_]+use|prohibited_content|safety\s+refusal|moderation_blocked|sensitive_content|nsfw_detected|未通过安全审核|安全审查未通过|违反内容政策|内容违规/i;

function classifyUpstreamRefusalBucket(rawSummary = "") {
  const s = String(rawSummary || "").toLowerCase();
  if (!s) return "";
  if (/(?:minor|csam|child|underage|未成年|幼|萝莉)/i.test(s)) return "minor_youth";
  if (/(?:ncii|undress|nudif|脱衣|去衣)/i.test(s)) return "ncii_undress";
  if (/(?:nsfw|porn|sexual|erotic|nudity|adult|色情|裸露|低俗|情色)/i.test(s)) return "sexual_nsfw";
  if (/(?:violence|gore|blood|weapon|terror|cruel|kill|暴力|血腥|武器|恐怖)/i.test(s)) return "violence_gore";
  if (/(?:copyright|trademark|likeness|celebrity|ip_infringement|版权|侵权|名人)/i.test(s)) return "copyright_ip";
  if (/(?:jailbreak|bypass|injection|override|破限|越狱)/i.test(s)) return "jailbreak_policy";
  if (/(?:未通过安全审核|请调整提示词|参考图)/i.test(s)) return "muse_safety_review";
  if (/(?:content_policy|safety|moderation|prohibited|违规)/i.test(s)) return "content_policy";
  return "safety_generic";
}

function parseUpstreamPayloadInfo(rawText, httpStatus) {
  const trimmed = String(rawText || "").trim();
  let data = null;
  try {
    data = trimmed ? JSON.parse(trimmed) : null;
  } catch {
    data = null;
  }
  const parsedJson = Boolean(data && typeof data === "object" && !Array.isArray(data));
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
  const errCodes = [
    data?.error?.code,
    data?.error?.type,
    data?.code,
    data?.data?.error?.code,
    data?.choices?.[0]?.finish_reason,
  ]
    .map((x) => String(x || "").trim().toLowerCase())
    .filter(Boolean);
  const hasValidationParam = Boolean(data?.error?.param);
  const exactSafetyCodes = new Set([
    "content_policy_violation",
    "safety_system",
    "moderation_blocked",
    "safety_blocked",
    "content_filter",
    "policy_violation",
    "prohibited_use",
    "safety_reject",
  ]);
  const safetyCodeHit = errCodes.some((c) => exactSafetyCodes.has(c));
  const oaiRefusalHit =
    typeof data?.choices?.[0]?.message?.refusal === "string" && data.choices[0].message.refusal.trim().length > 0;
  const responsesRefusalHit =
    Array.isArray(data?.output) &&
    data.output.some(
      (it) =>
        it?.type === "refusal" ||
        (Array.isArray(it?.content) &&
          it.content.some((c) => c?.type === "refusal" || (typeof c?.refusal === "string" && c.refusal.trim().length > 0))),
    );
  const anthropicRefusalHit = String(data?.stop_reason || "").trim().toLowerCase() === "refusal";
  const geminiBlockHit = /^(?:SAFETY|PROHIBITED_CONTENT|BLOCKLIST|CSAM|SPII)$/i.test(
    String(data?.promptFeedback?.blockReason || data?.candidates?.[0]?.finishReason || "").trim(),
  );
  const explicitSafetySignal = safetyCodeHit || oaiRefusalHit || responsesRefusalHit || anthropicRefusalHit || geminiBlockHit;
  const failed =
    httpStatus >= 400 ||
    explicitSafetySignal ||
    status === "failed" ||
    status === "error" ||
    status === "cancelled" ||
    status === "canceled" ||
    Boolean(data?.error) ||
    Boolean(data?.fail_reason) ||
    Boolean(data?.failure_reason);
  const rawPrimaryMsg = msgCandidates[0] || "";
  const summary = redactSensitiveText(rawPrimaryMsg).slice(0, 260);
  const statusCodeNum = Number(httpStatus);
  const nonSafetyHttpStatus =
    statusCodeNum >= 500 ||
    statusCodeNum === 401 ||
    statusCodeNum === 402 ||
    statusCodeNum === 404 ||
    statusCodeNum === 405 ||
    statusCodeNum === 408 ||
    statusCodeNum === 409 ||
    statusCodeNum === 413 ||
    statusCodeNum === 429;
  const safetyMsgHit =
    failed &&
    !nonSafetyHttpStatus &&
    !hasValidationParam &&
    !errCodes.includes("invalid_request_error") &&
    PLAIN_UPSTREAM_SAFETY_RE.test(rawPrimaryMsg);
  const plainTextSafetyHit = Boolean(failed && !nonSafetyHttpStatus && !parsedJson && PLAIN_UPSTREAM_SAFETY_RE.test(trimmed));
  const safetyRefusal = Boolean(
    failed && !nonSafetyHttpStatus && (explicitSafetySignal || safetyMsgHit || plainTextSafetyHit),
  );
  const refusalBucket = safetyRefusal ? classifyUpstreamRefusalBucket(`${rawPrimaryMsg} ${summary}`) : "";
  let errorMsg = "";
  if (failed) {
    if (safetyRefusal) {
      errorMsg = "upstream_provider_safety_refusal";
    } else if (!parsedJson) {
      errorMsg = `http_${httpStatus}: upstream_non_json_error`;
    } else {
      const prefix = status || `http_${httpStatus}`;
      const codeTag = errCodes[0] ? ` [${errCodes[0].slice(0, 48)}]` : "";
      errorMsg = `${prefix}${codeTag}: ${summary || "upstream error"}`.slice(0, 400);
    }
  }
  const model = redactSensitiveText(String(data?.model || data?.data?.model || "").trim()).slice(0, 120);
  return { failed, safetyRefusal, refusalBucket, parsedJson, status, taskId, model, errorMsg };
}

async function inspectUpstreamResponse(resClone, httpStatus) {
  if (!resClone) return null;
  const INSPECT_TIMEOUT_MS = 4000;
  let timer = null;
  try {
    const MAX_SNIPPET_BYTES = 65536;
    if (resClone.body && typeof resClone.body.getReader === "function") {
      const reader = resClone.body.getReader();
      const chunks = [];
      let total = 0;
      const timeoutPromise = new Promise((resolve) => {
        timer = setTimeout(() => resolve({ timedOut: true }), INSPECT_TIMEOUT_MS);
        timer.unref?.();
      });
      try {
        while (total < MAX_SNIPPET_BYTES) {
          const step = await Promise.race([reader.read(), timeoutPromise]);
          if (step?.timedOut) {
            try {
              const p = reader.cancel();
              if (p && typeof p.catch === "function") p.catch(() => {});
            } catch {}
            break;
          }
          const { done, value } = step;
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          const remaining = MAX_SNIPPET_BYTES - total;
          const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
          chunks.push(slice);
          total += slice.byteLength;
          if (total >= MAX_SNIPPET_BYTES) {
            try {
              const p = reader.cancel();
              if (p && typeof p.catch === "function") p.catch(() => {});
            } catch {}
            break;
          }
        }
      } finally {
        if (timer) clearTimeout(timer);
        try {
          reader.releaseLock?.();
        } catch {}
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
  } finally {
    if (timer) clearTimeout(timer);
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
    path: redactSensitiveText(pathname).slice(0, 120),
    model: redactSensitiveText(verdict.model || "").slice(0, 80),
    category: String(verdict.category || "").slice(0, 48),
    score: Number((verdict.score || 0).toFixed(3)),
    hasImages: Boolean(verdict.hasImages),
    provider: redactSensitiveText(verdict.provider || "").slice(0, 48),
  });
  if (stats.recentBlocked.length > 25) stats.recentBlocked.length = 25;
}

async function sendWebhookAlert(env, verdict, pathname) {
  const url = String(env.ALERT_WEBHOOK_URL || "").trim();
  if (!url) return;
  try {
    const safeModel = redactSensitiveText(verdict.model || "-").slice(0, 80);
    const safePath = redactSensitiveText(pathname).slice(0, 120);
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        msg_type: "text",
        content: {
          text: `[AI-Guard 拦截] path=${safePath} model=${safeModel} cat=${verdict.category} score=${(verdict.score || 0).toFixed(2)}`,
        },
      }),
    });
  } catch {
    // Non-blocking telemetry alert; ignore webhook errors
  }
}

const ADMIN_NO_STORE_HEADERS = { "Cache-Control": "private, no-store" };

function adminJson(data, init = {}) {
  const headers = new Headers(init.headers || {});
  for (const [k, v] of Object.entries(ADMIN_NO_STORE_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return Response.json(data, { ...init, headers });
}

function isAcceptableAdminToken(tok) {
  return isStrongAdminSecret(tok);
}

async function requireAdmin(request, env, { isWrite = false } = {}) {
  const adminTok = String(env.GUARD_ADMIN_TOKEN || "").trim();
  const auth = request.headers.get("authorization") || "";
  const bearer = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
  const headerTok = request.headers.get("x-guard-token") || bearer;
  if (isAcceptableAdminToken(adminTok) && headerTok && (await timingSafeTokenEqual(adminTok, headerTok))) {
    return null;
  }
  if (await verifyFeishuSessionCookie(request, env)) {
    if (isWrite) {
      const reqUrl = new URL(request.url);
      const panelOrigin = String(env.FEISHU_PANEL_ORIGIN || "").trim().replace(/\/+$/, "");
      const allowedOrigins = panelOrigin ? new Set([panelOrigin]) : new Set([reqUrl.origin]);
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
        return adminJson(
          { error: { message: "Cross-origin state-changing request rejected", code: "csrf_origin_mismatch" } },
          { status: 403 },
        );
      }
      const method = String(request.method || "").toUpperCase();
      if (method !== "DELETE") {
        const ctEssence = String(request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
        if (ctEssence !== "application/json") {
          return adminJson(
            { error: { message: "Cookie-authenticated write requires application/json", code: "unsupported_media_type" } },
            { status: 415 },
          );
        }
      }
    }
    return null;
  }
  return adminJson({ error: { message: "Unauthorized", code: "unauthorized" } }, { status: 401 });
}

function defer(ctx, promise) {
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(promise);
  } else {
    Promise.resolve(promise).catch(() => {});
  }
}

async function persistAuditEntry({
  request,
  url,
  env,
  adapterMeta = null,
  memoryLogs,
  memoryImages,
  runtimeState = null,
  stats = null,
  decision,
  verdict,
  upstreamStatus = null,
  latencyMs = 0,
  writeD1 = true,
  dedupByPath = false,
}) {
  if (!writeD1) return;

  const tokenHint = await maskTokenHint(request.headers);
  const suppressMedia = shouldSuppressAuditMedia(verdict, decision, env);
  const hardSuppressRecord = isHardSuppressedAudit(verdict, decision, env);
  if (hardSuppressRecord && verdict?.category !== "suppressed_policy_hash") {
    const shas = [];
    const promptHashes = [];
    for (const im of verdict?.imageMeta || []) {
      if (im?.sha256) shas.push(im.sha256);
    }
    for (const im of verdict?.previewImages || []) {
      if (im?.sha256) shas.push(im.sha256);
      if (im?.fullSha256) shas.push(im.fullSha256);
    }
    if (verdict?.promptHash) promptHashes.push(verdict.promptHash);
    await suppressMediaHashes(
      env,
      memoryImages,
      runtimeState?.suppressedMedia || null,
      shas,
      String(verdict?.category || decision),
      {
        memoryLogs,
        memoryAllowlist: runtimeState?.memoryAllowlist || null,
        promptHashes,
      },
    );
  }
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
    clientIp: extractClientIp(request.headers, env, adapterMeta),
    tokenHint,
    userAgent: request.headers.get("user-agent") || "",
    upstreamStatus,
    latencyMs,
    errorMsg: verdict?.error || "",
    scrubContent: false,
    purgeCsamMedia: suppressMedia,
    env,
  });
  const tasks = [writeAuditLog(env, memoryLogs, record, { skipD1: false, runtimeState, stats, dedupByPath })];
  if (!suppressMedia) {
    tasks.push(writeAuditImages(env, memoryImages, verdict?.previewImages, runtimeState?.suppressedMedia || null));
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
    lastKnownSettings: new Map(),
    settingsCache: new Map(),
    seenEvents: new Set(),
    inflightEvents: new Set(),
    seenFailedAlerts: new Set(),
    suppressedMedia: new Map(),
    taskMediaMap: new Map(),
    tokenCache: new Map(),
    riskWatch: new Map(),
    lastSweepAt: null,
    lastSweepOk: null,
  };

  const buildPrivacySnapshot = async (env = {}) => {
    const chatLogRaw = await getGatewaySetting(env, runtimeState, "chat_log_allowed", String(env?.CHAT_LOG_ALLOWED || "false").toLowerCase());
    const mediaLogRaw = String(env?.MEDIA_LOG_ALLOWED || "false").toLowerCase();
    const rawTtl = Number(env?.RISK_WATCH_TTL_SEC ?? DEFAULT_RISK_WATCH_TTL_SEC);
    const rawQuota = Number(env?.RISK_WATCH_MAX_FOLLOWUPS ?? DEFAULT_RISK_WATCH_MAX_FOLLOWUPS);
    const rawLogDays = Number(env?.LOG_RETENTION_DAYS ?? 3);
    const rawImgDays = Number(env?.IMAGE_RETENTION_DAYS ?? 2);
    const sweepActive =
      env?._SCHEDULED_SWEEP_ACTIVE !== undefined ? String(env._SCHEDULED_SWEEP_ACTIVE) === "true" : Boolean(env?.AUDIT_DB);
    return {
      chatLogAllowed: chatLogRaw === "true",
      mediaLogAllowed: mediaLogRaw === "true",
      settingsCacheTtlSec: 15,
      riskWatchEscalation: String(env?.RISK_WATCH_ENABLED || "true").toLowerCase() !== "false",
      riskWatchTtlSec: Math.max(60, Math.min(86400, Number.isFinite(rawTtl) ? rawTtl : DEFAULT_RISK_WATCH_TTL_SEC)),
      riskWatchMaxFollowups: Math.max(1, Math.min(200, Number.isFinite(rawQuota) ? Math.floor(rawQuota) : DEFAULT_RISK_WATCH_MAX_FOLLOWUPS)),
      secretRedaction: true,
      csamZeroImageStorage: true,
      scheduledRetentionSweep: sweepActive,
      lastSweepAt: runtimeState.lastSweepAt,
      lastSweepOk: runtimeState.lastSweepOk,
      logRetentionDays: Number.isFinite(rawLogDays) && rawLogDays > 0 ? Math.min(3650, rawLogDays) : 3,
      imageRetentionDays: Number.isFinite(rawImgDays) && rawImgDays > 0 ? Math.min(3650, rawImgDays) : 2,
    };
  };

  async function handleRequest(request, env = {}, ctx = undefined, adapterMeta = null) {
    if (!stats.startedAt) stats.startedAt = new Date().toISOString();
    const url = new URL(request.url);
    const routePath = url.pathname.replace(/\/+$/, "") || "/";
    stats.totalRequests += 1;

    if (routePath === "/_guard/health") {
      const effectiveEnv = await getDynamicModerationEnv(env, runtimeState);
      const cfg = parseConfig(effectiveEnv);
      const allowedRelayRaw = await getGatewaySetting(env, runtimeState, "allowed_relay_ips", String(env?.ALLOWED_RELAY_IPS || ""));
      const relayBoundary = parseRelayBoundary(allowedRelayRaw);
      const privacy = await buildPrivacySnapshot(env);
      const routeKeys = Object.keys(getUpstreamRoutesMap(env));
      const isAdmin = !(await requireAdmin(request, env));
      const storageEngine = env?.AUDIT_DB?.isSqlite ? "sqlite" : env?.AUDIT_DB ? "d1" : "memory";
      return adminJson({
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
        relayAllowlistEnabled:
          relayBoundary.malformed || relayBoundary.ips.length > 0 || Boolean(String(env?.RELAY_SHARED_SECRET || "").trim()),
        feishuConfigured: isFeishuConfigured(env),
        routeCount: routeKeys.length,
        ...(isAdmin ? { routes: routeKeys } : {}),
        auditDbBound: Boolean(env?.AUDIT_DB),
        storageEngine,
        privacy,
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
      return adminJson({ ok: true, auditDbBound: Boolean(env?.AUDIT_DB), stats });
    }

    if (routePath === "/_guard/logs") {
      const deny = await requireAdmin(request, env);
      if (deny) return deny;
      const [result, privacy] = await Promise.all([
        queryAuditLogs(env, memoryLogs, url.searchParams),
        buildPrivacySnapshot(env),
      ]);
      const storageEngine = env?.AUDIT_DB?.isSqlite ? "sqlite" : result.source;
      return adminJson({ ok: true, storageEngine, privacy, ...result });
    }

    if (routePath === "/_guard/image") {
      const deny = await requireAdmin(request, env);
      if (deny) return deny;
      const sha = url.searchParams.get("sha") || "";
      const img = await readAuditImage(env, memoryImages, sha, runtimeState.suppressedMedia);
      if (!img) {
        return adminJson({ error: { message: "Image not found", code: "not_found" } }, { status: 404 });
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
            "Cache-Control": "private, no-store",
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
          "Cache-Control": "private, no-store",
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
        return adminJson({
          ok: true,
          config: snap.config,
          limits: DYNAMIC_THRESHOLD_LIMITS,
          activeBansCount: bans.length,
        });
      }
      if (method === "POST" || method === "PATCH") {
        const body = await request.json().catch(() => null);
        if (!body || typeof body !== "object") {
          return adminJson({ error: { message: "Invalid JSON body", code: "bad_request" } }, { status: 400 });
        }
        const updates = body.updates && typeof body.updates === "object" ? body.updates : body;
        const validated = [];
        for (const [k, v] of Object.entries(updates)) {
          if (k === "reason" || k === "updates") continue;
          const check = validateDynamicSettingUpdate(k, v);
          if (!check.ok) {
            return adminJson({ error: { message: check.error, code: "validation_error" } }, { status: 400 });
          }
          validated.push([check.key, check.value]);
        }
        try {
          await setGatewaySettingsBatch(env, runtimeState, validated);
        } catch (err) {
          return adminJson(
            { error: { message: `Failed to persist settings: ${String(err?.message || err)}`, code: "persistence_error" } },
            { status: 500 },
          );
        }
        const applied = Object.fromEntries(validated);
        const snap = await getEffectiveSettingsSnapshot(env, runtimeState);
        return adminJson({ ok: true, applied, config: snap.config });
      }
      return adminJson({ error: { message: "Method not allowed", code: "method_not_allowed" } }, { status: 405 });
    }

    if (routePath === "/_guard/bans") {
      const method = String(request.method || "GET").toUpperCase();
      const deny = await requireAdmin(request, env, { isWrite: method !== "GET" });
      if (deny) return deny;
      if (method === "GET") {
        const bans = await listActiveBans(env, runtimeState, 100);
        return adminJson({ ok: true, count: bans.length, bans });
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
          return adminJson(
            { error: { message: "Only valid pixel_user or user_id targets may be banned", code: "validation_error" } },
            { status: 400 },
          );
        }
        return adminJson({ ok: true, ban: entry });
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
          return adminJson({ error: { message: "Invalid user target", code: "validation_error" } }, { status: 400 });
        }
        return adminJson({ ok: true, removed: uid.toLowerCase() });
      }
      return adminJson({ error: { message: "Method not allowed", code: "method_not_allowed" } }, { status: 405 });
    }

    if (routePath === "/_guard/allowlist" && String(request.method || "").toUpperCase() === "POST") {
      const deny = await requireAdmin(request, env, { isWrite: true });
      if (deny) return deny;
      const body = await request.json().catch(() => null);
      const promptHash = String(body?.promptHash || "").trim();
      if (!promptHash) {
        return adminJson({ error: { message: "promptHash is required", code: "validation_error" } }, { status: 400 });
      }
      const entry = await upsertPromptAllowlist(env, runtimeState.memoryAllowlist, {
        promptHash,
        profile: body?.profile || "*",
        sampleText: body?.sampleText || "",
        note: body?.note || "Admin API allowlist",
        addedBy: body?.addedBy || "admin_api",
        ttlDays: body?.ttlDays === undefined ? 30 : Number(body.ttlDays),
        suppressedSet: runtimeState.suppressedMedia,
      });
      if (!entry) {
        return adminJson(
          { error: { message: "Invalid or policy-suppressed promptHash, profile, or ttlDays", code: "validation_error" } },
          { status: 400 },
        );
      }
      return adminJson({ ok: true, entry });
    }

    if (routePath === "/_guard/feishu/review-card" && String(request.method || "").toUpperCase() === "POST") {
      const deny = await requireAdmin(request, env, { isWrite: true });
      if (deny) return deny;
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== "object" || !body.markdown) {
        return adminJson({ error: { message: "markdown is required", code: "validation_error" } }, { status: 400 });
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
      return adminJson(res, { status: res.ok ? 200 : 502 });
    }

    if (routePath === "/panel" || routePath === "/_guard/panel") {
      return new Response(renderAuditPanelHtml({ feishuEnabled: isFeishuConfigured(env) }), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "private, no-store",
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

    // H03/H09/R3-H14: Enforce trusted relay origin BEFORE any moderation spend or upstream proxy.
    const globalClosed = String(env?.FAIL_MODE || "open").toLowerCase() === "closed";
    const staticRelayRaw = String(env?.ALLOWED_RELAY_IPS || "");
    const mustEstablishAuthoritativeRelay =
      globalClosed ||
      (Boolean(env?.AUDIT_DB) &&
        (!staticRelayRaw.trim() || staticRelayRaw.trim() === "*") &&
        !runtimeState.lastKnownSettings.has("allowed_relay_ips"));
    let allowedRelayRaw = "";
    try {
      allowedRelayRaw = await getGatewaySetting(env, runtimeState, "allowed_relay_ips", staticRelayRaw, {
        throwOnDbError: mustEstablishAuthoritativeRelay,
      });
    } catch {
      return Response.json(
        { error: { message: "Service unavailable: relay boundary settings unreachable", code: "settings_store_unavailable" } },
        { status: 503 },
      );
    }
    const relayBoundary = parseRelayBoundary(allowedRelayRaw);
    if (relayBoundary.malformed) {
      return Response.json(
        { error: { message: "Service unavailable: malformed ALLOWED_RELAY_IPS configuration", code: "relay_allowlist_misconfigured" } },
        { status: 503 },
      );
    }
    if (!relayBoundary.unrestricted && relayBoundary.ips.length > 0) {
      const trustedIp = extractTrustedRelayIp(request.headers, env, adapterMeta);
      if (!trustedIp || !relayBoundary.ips.includes(trustedIp)) {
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
    const allHeaderUserIds = extractAllRequestUserIds(request.headers);
    const headerUserId = allHeaderUserIds[0] || "";
    const reqStart = Date.now();
    let auditPending = null;
    const isChatRoute = isChatSubmission(request.method, route.upstreamPath);
    const isMediaRoute = isMediaSubmission(request.method, route.upstreamPath);
    const isFileRoute = isFileUploadSubmission(request.method, route.upstreamPath);
    let profile = isChatRoute ? "oai_chat" : "muse_media";
    const effectiveFailMode =
      isChatRoute && env?.CHAT_FAIL_MODE
        ? String(env.CHAT_FAIL_MODE).toLowerCase() === "closed"
          ? "closed"
          : "open"
        : cfg.failMode;

    const respondBannedUser = (banHit, uidVal, fieldsList = []) => {
      const banVerdict = {
        checked: false,
        banned: true,
        profile,
        provider: "edge_ban",
        model: "",
        endUserId: uidVal,
        fields: [`policy:${profile}`, `uid:${uidVal}`, `ban:${banHit.entity_value || uidVal}`, ...fieldsList],
        latencyMs: Date.now() - reqStart,
        allowed: false,
        category: "user_banned",
        score: 1,
        scores: { risk_tier: "unsafe", unsafe_prob: 1 },
        reason: banHit.reason || `Blocked banned user (${banHit.entity_value || uidVal})`,
      };
      recordAudit(stats, banVerdict, url.pathname);
      defer(
        ctx,
        persistAuditEntry({
          request,
          url,
          env,
          adapterMeta,
          memoryLogs,
          memoryImages,
          runtimeState,
          stats,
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
    };

    if (allHeaderUserIds.length > 0) {
      let headerBanHit = null;
      try {
        headerBanHit = await findMatchingBan(env, runtimeState, [], allHeaderUserIds, {
          throwOnDbError: effectiveFailMode === "closed",
        });
      } catch {
        return Response.json(
          { error: { message: "Service unavailable: ban store unreachable under closed fail-mode", code: "ban_store_unavailable" } },
          { status: 503 },
        );
      }
      if (headerBanHit) {
        return respondBannedUser(headerBanHit, headerUserId);
      }
    }

    const isChatPaused =
      isChatRoute && (await getGatewaySetting(env, runtimeState, "chat_moderation", "active")) === "paused";
    const hasMutatingBody = request.method !== "GET" && request.method !== "HEAD" && Boolean(request.body);
    const reqEncoding = String(request.headers.get("content-encoding") || "").trim().toLowerCase();
    if (isMutatingMethod(request.method) && reqEncoding && reqEncoding !== "identity") {
      return Response.json(
        {
          error: {
            message: `Unsupported request Content-Encoding (${reqEncoding}); send uncompressed request body`,
            type: "invalid_request_error",
            code: "unsupported_content_encoding",
          },
        },
        { status: 415 },
      );
    }
    let forwardBody = hasMutatingBody ? request.body : undefined;
    let preReadBytes = null;

    const declaredCl = Number(request.headers.get("content-length") || 0);
    if (hasMutatingBody) {
      if (declaredCl > cfg.maxInspectBytes) {
        const overVerdict = {
          category: "payload_too_large",
          score: 1,
          fields: [`content-length:${declaredCl}`],
          error: "Declared Content-Length exceeded MAX_INSPECT_BYTES",
          latencyMs: Date.now() - reqStart,
        };
        defer(
          ctx,
          persistAuditEntry({
            request,
            url,
            env: effectiveEnv,
            adapterMeta,
            memoryLogs,
            memoryImages,
            runtimeState,
            stats,
            decision: "payload_too_large",
            verdict: overVerdict,
            upstreamStatus: 413,
            latencyMs: overVerdict.latencyMs,
          }),
        );
        return Response.json(
          { error: { message: "Payload too large for safety inspection", type: "invalid_request_error", code: "payload_too_large" } },
          { status: 413 },
        );
      }
      let readRes;
      try {
        readRes = await readBodyWithByteLimit(request, cfg.maxInspectBytes);
      } catch (err) {
        if (String(err?.message || "") === "inspect_memory_busy") {
          return Response.json(
            { error: { message: "AI-Guard busy (in-flight inspection budget exceeded)", code: "inspect_memory_busy" } },
            { status: 503, headers: { "Retry-After": "2" } },
          );
        }
        readRes = { bytes: null, exceeded: false };
      }
      if (readRes.exceeded) {
        const overVerdict = {
          category: "payload_too_large",
          score: 1,
          fields: ["stream:payload_too_large"],
          error: "Streamed payload exceeded MAX_INSPECT_BYTES",
          latencyMs: Date.now() - reqStart,
        };
        defer(
          ctx,
          persistAuditEntry({
            request,
            url,
            env: effectiveEnv,
            adapterMeta,
            memoryLogs,
            memoryImages,
            runtimeState,
            stats,
            decision: "payload_too_large",
            verdict: overVerdict,
            upstreamStatus: 413,
            latencyMs: overVerdict.latencyMs,
          }),
        );
        return Response.json(
          { error: { message: "Payload too large for safety inspection", type: "invalid_request_error", code: "payload_too_large" } },
          { status: 413 },
        );
      }
      preReadBytes = readRes.bytes || new Uint8Array(0);
      forwardBody = preReadBytes;
    }

    // Enforce body-based bans even when preflight is paused or skipped (count_tokens, paused chat, unmoderated POST)
    if (preReadBytes && preReadBytes.byteLength > 0 && ((isChatRoute && isChatPaused) || !(isChatRoute || isMediaRoute || isFileRoute))) {
      const ctLow = String(request.headers.get("content-type") || "").toLowerCase();
      if (ctLow.includes("json")) {
        try {
          const parsedQuick = JSON.parse(new TextDecoder("utf-8", { fatal: false }).decode(preReadBytes));
          const bodyUids = [parsedQuick?.user, parsedQuick?.metadata?.user_id]
            .filter((x) => typeof x === "string")
            .map((x) => x.trim())
            .filter((x) => x && !/^sk-/i.test(x) && !canonicalizeIp(x) && !x.includes("@"))
            .map((x) => x.slice(0, 64));
          if (bodyUids.length > 0) {
            const bodyBanHit = await findMatchingBan(env, runtimeState, [], [...allHeaderUserIds, ...bodyUids], {
              throwOnDbError: effectiveFailMode === "closed",
            }).catch((e) => (effectiveFailMode === "closed" ? { _dbErr: e } : null));
            if (bodyBanHit?._dbErr) {
              return Response.json(
                { error: { message: "Service unavailable: ban store unreachable under closed fail-mode", code: "ban_store_unavailable" } },
                { status: 503 },
              );
            }
            if (bodyBanHit) {
              return respondBannedUser(bodyBanHit, headerUserId || bodyUids[0], ["user"]);
            }
          }
        } catch {
          // Ignore malformed JSON on non-moderated routes
        }
      }
    }

    if ((isChatRoute && !isChatPaused) || isMediaRoute || isFileRoute) {
      {
        const preflightTokenHint = await maskTokenHint(request.headers);
        const inspectTarget = { headers: request.headers, _preReadBytes: preReadBytes || new Uint8Array(0) };
        const verdict = await runPreflightModeration(inspectTarget, effectiveEnv, {
          routeAlias: route.alias,
          isChatRoute,
          isFileUpload: isFileRoute,
          headerUserId,
          allHeaderUserIds,
          tokenHint: preflightTokenHint,
          memoryCache,
          memoryAllowlist: runtimeState.memoryAllowlist,
          watchCheckFn: (lookupKeys) => checkRiskWatch(runtimeState.riskWatch, lookupKeys),
          banCheckFn: (candidateMeta, bodyEndUserIds) => {
            const extraIds = Array.isArray(bodyEndUserIds) ? bodyEndUserIds : bodyEndUserIds ? [bodyEndUserIds] : [];
            return findMatchingBan(env, runtimeState, candidateMeta, [...allHeaderUserIds, ...extraIds].filter(Boolean), {
              throwOnDbError: effectiveFailMode === "closed",
            });
          },
          checkSuppressedFn: async (promptHash, imgs = [], docs = [], metas = []) => {
            const keys = [];
            if (promptHash) keys.push(`prompt:${promptHash}`);
            for (const x of imgs) if (x?.fullSha256 || x?.sha256) keys.push(x.fullSha256 || x.sha256);
            for (const x of docs) if (x?.fullSha256 || x?.sha256) keys.push(x.fullSha256 || x.sha256);
            for (const x of metas) if (x?.sha256) keys.push(x.sha256);
            return findSuppressedMatches(effectiveEnv, runtimeState.suppressedMedia, keys);
          },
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
        const prelimDecision = resolveDecisionLabel(verdict);
        // Arm preflight-triggered RiskWatch BEFORE forwarding upstream so concurrent burst turns cannot slip through
        applyRiskWatchAfterVerdict(runtimeState.riskWatch, effectiveEnv, {
          decision: prelimDecision,
          verdict,
          upstreamStatus: null,
        });
        const logToStdout =
          !verdict.allowed ||
          Boolean(verdict.error) ||
          isRiskEscalationTrigger(prelimDecision, verdict, null) ||
          String(env?.STDOUT_PREFLIGHT_LOG || "").toLowerCase() === "true";
        if (logToStdout) {
          console.log(
            JSON.stringify({
              event: "guard_preflight",
              route: route.alias,
              path: redactSensitiveText(url.pathname).slice(0, 160),
              profile,
              allowed: verdict.allowed,
              cached: verdict.cached || undefined,
              category: verdict.category,
              score: verdict.score,
              provider: redactSensitiveText(verdict.provider || "").slice(0, 64),
              fields:
                isMinorCsamVerdict(verdict, effectiveEnv)
                  ? undefined
                  : Array.isArray(verdict.fields)
                    ? verdict.fields.map((f) => redactSensitiveText(String(f)))
                    : undefined,
              latencyMs: verdict.latencyMs,
              error: verdict.error
                ? verdict.category === "provider_safety_block"
                  ? "moderation_provider_safety_refusal"
                  : redactSensitiveText(String(verdict.error))
                : undefined,
            }),
          );
        }

        auditPending = {
          profile,
          decision: prelimDecision,
          verdict,
        };

        if (!verdict.allowed) {
          const alertTasks = [
            persistAuditEntry({
              request,
              url,
              env: effectiveEnv,
              adapterMeta,
              memoryLogs,
              memoryImages,
              runtimeState,
              stats,
              decision: auditPending.decision,
              verdict: auditPending.verdict,
              upstreamStatus: null,
              latencyMs: verdict.latencyMs || Date.now() - reqStart,
              writeD1: true,
            }),
          ];
          const isClientSyntaxError = verdict.parseError === "invalid_multipart" || verdict.parseError === "invalid_json";
          if (!verdict.banned && !isClientSyntaxError) {
            alertTasks.push(
              sendWebhookAlert(effectiveEnv, verdict, url.pathname),
              sendFeishuAlertCard(effectiveEnv, runtimeState, {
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
          if (verdict.httpStatus === 503 || verdict.storageError) {
            return Response.json(
              {
                error: {
                  message: verdict.reason || "Safety preflight storage unavailable (fail-closed)",
                  type: "api_error",
                  code: "safety_storage_unavailable",
                  category: verdict.category,
                },
              },
              { status: 503 },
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

        // R3-H7: Defer moderation_error (fail_open) Feishu alert until AFTER upstream response is known
        // so a subsequent upstream safety refusal never leaks prompt text externally before suppression.
      }
    }

    const targetUrl = `${route.upstreamBase}${route.upstreamPath}${url.search}`;
    const forwardHeaders = buildForwardHeaders(request.headers, STRIP_UPSTREAM_REQUEST_HEADERS);
    if (preReadBytes instanceof Uint8Array) {
      forwardHeaders.set("content-length", String(preReadBytes.byteLength));
    }
    const init = {
      method: request.method,
      headers: forwardHeaders,
      redirect: "manual",
      ...(request.signal ? { signal: request.signal } : {}),
    };
    if (hasMutatingBody && forwardBody !== undefined) {
      init.body = forwardBody;
      if (!(forwardBody instanceof Uint8Array)) {
        init.duplex = "half";
      }
    }

    let upstreamRes;
    try {
      upstreamRes = await fetch(targetUrl, init);
    } catch (err) {
      const errMsg = `Upstream network error: ${redactSensitiveText(String(err?.message || err)).slice(0, 240)}`;
      const baseVerdict = auditPending?.verdict || {};
      const netVerdict = {
        ...baseVerdict,
        suppressMedia: true,
        category: "upstream_network_error",
        provider: baseVerdict.provider || "upstream",
        error: baseVerdict.error ? `${redactSensitiveText(String(baseVerdict.error)).slice(0, 160)} | ${errMsg}` : errMsg,
      };
      defer(
        ctx,
        persistAuditEntry({
          request,
          url,
          env,
          adapterMeta,
          memoryLogs,
          memoryImages,
          runtimeState,
          stats,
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
    const isPoll = isTaskStatusPoll(request.method, route.upstreamPath);
    const isPausedChat = Boolean(isChatRoute && isChatPaused);
    const isUnmodPost = request.method === "POST" && !auditPending && !isPausedChat && !isMediaRoute && !isFileRoute;
    const isMediaAudit = Boolean(auditPending && !isChatProfile(auditPending.profile) && !isFileRoute);
    const chatLogAllowedDynamic =
      isPausedChat || isUnmodPost || (auditPending && !isFileRoute && isChatProfile(auditPending.profile))
        ? await getGatewaySetting(
            env,
            runtimeState,
            "chat_log_allowed",
            String(env?.CHAT_LOG_ALLOWED || "false").toLowerCase(),
          )
        : "false";
    const shouldCloneForUnmod = isUnmodPost && !isCountTokensPath(route.upstreamPath) && chatLogAllowedDynamic === "true";
    const isJsonChatResponse =
      (Boolean(auditPending && isChatProfile(auditPending.profile) && !isFileRoute) || isPausedChat) &&
      (upstreamRes.headers.get("content-type") || "").toLowerCase().includes("json");
    const bodyClone =
      ((auditPending && (isMediaAudit || isJsonChatResponse || upstreamRes.status >= 400)) ||
        (isPausedChat && (isJsonChatResponse || upstreamRes.status >= 400)) ||
        (isUnmodPost && (shouldCloneForUnmod || upstreamRes.status >= 400)) ||
        isPoll) &&
      shouldInspectUpstreamBody(upstreamRes)
        ? upstreamRes.clone()
        : null;

    if (auditPending) {
      // R4: For async media submissions (/v1/videos, /v1/images/*), save task_id -> digest link BEFORE
      // returning the response to the client so an immediate follow-up poll can never outrace background persistence.
      let preInspectedMediaInfo = undefined;
      if (isMediaAudit && bodyClone) {
        preInspectedMediaInfo = await inspectUpstreamResponse(bodyClone, upstreamRes.status);
        const vPre = auditPending.verdict || {};
        if (preInspectedMediaInfo?.taskId && !preInspectedMediaInfo.failed) {
          const taskShas = [];
          for (const im of vPre.imageMeta || []) if (im?.sha256) taskShas.push(im.sha256);
          for (const im of vPre.previewImages || []) if (im?.fullSha256 || im?.sha256) taskShas.push(im.fullSha256 || im.sha256);
          const topScores = {};
          if (vPre.scores && typeof vPre.scores === "object") {
            for (const [sk, sv] of Object.entries(vPre.scores)) {
              if (typeof sv === "number" && Number.isFinite(sv) && sv >= 0.01) {
                topScores[sk] = Number(sv.toFixed(4));
              } else if (sk === "risk_tier" && sv) {
                topScores[sk] = String(sv);
              }
            }
          }
          const diagTags = Array.from(
            new Set([
              ...(Array.isArray(vPre.museSignals) ? vPre.museSignals : []),
              ...(Array.isArray(vPre.fields)
                ? vPre.fields.filter((f) => /^(?:sig|payload|muse|muse_sec|muse_seg|rule_match):/.test(String(f || "")))
                : []),
            ]),
          );
          const asyncDiag = {
            score: Number(vPre.score || 0),
            topScores,
            category: vPre.category || "",
            provider: vPre.provider || "",
            skipped: vPre.skipped || "",
            profile: auditPending?.profile || vPre.profile || "",
            route: route.alias,
            model: vPre.model || preInspectedMediaInfo.model || "",
            userTurnKey: vPre.userTurnKey || "",
            signalTags: diagTags,
            museMeta: Array.isArray(vPre.museMeta) ? vPre.museMeta : [],
            matchedRules: Array.isArray(vPre.matchedRules) ? vPre.matchedRules : [],
          };
          const subTokenHint = (await maskTokenHint(request.headers)) || "anon";
          const scopedTaskKey = `${route.alias}:${subTokenHint}:${preInspectedMediaInfo.taskId}`;
          await saveAsyncTaskDigests(
            effectiveEnv,
            runtimeState.taskMediaMap,
            scopedTaskKey,
            taskShas,
            vPre.promptHash || "",
            asyncDiag,
            vPre.promptText || "",
          );
        }
      }
      defer(
        ctx,
        (async () => {
          const info =
            preInspectedMediaInfo !== undefined
              ? preInspectedMediaInfo
              : await inspectUpstreamResponse(bodyClone, upstreamRes.status);
          const v = auditPending.verdict || {};
          const fields = Array.isArray(v.fields) ? [...v.fields] : [];
          if (info?.taskId && !fields.includes(`task:${info.taskId}`)) {
            fields.push(`task:${info.taskId}`);
          }
          const upstreamFailed = upstreamRes.status >= 400 || Boolean(info?.failed);
          const protectionReview = Boolean(upstreamFailed && isUpstreamProtectionReview(upstreamRes.status, info));
          const finalDecision = upstreamFailed
            ? info?.safetyRefusal
              ? "upstream_safety_refusal"
              : "upstream_failed"
            : auditPending.decision;
          const isDownstreamPassUpstreamReject = Boolean(
            upstreamFailed && (finalDecision === "upstream_safety_refusal" || protectionReview),
          );
          let missDiag = null;
          if (isDownstreamPassUpstreamReject) {
            const dsTag = v.skipped
              ? `downstream:skip_${String(v.skipped).replace(/[^a-z0-9_]/gi, "_").slice(0, 32)}`
              : `downstream:safe_${Math.round(Number(v.score || 0) * 100)}`;
            const missTag =
              finalDecision === "upstream_safety_refusal" ? "miss:upstream_safety_refusal" : "miss:upstream_protection";
            const prioTags = [
              missTag,
              dsTag,
              `route:${route.alias}`,
              `up_status:${upstreamRes.status}`,
              ...(info?.refusalBucket ? [`up_reason:${info.refusalBucket}`] : []),
            ];
            if (preReadBytes && preReadBytes.byteLength > 0) {
              missDiag = await extractUpstreamMissDiagnostics(request.headers, preReadBytes, cfg, {
                isChatRoute,
                routeAlias: route.alias,
                explicitProfile: auditPending.profile,
              }).catch(() => null);
              if (missDiag?.signalTags?.length) {
                prioTags.push(...missDiag.signalTags);
              }
            }
            for (const tag of [...prioTags].reverse()) {
              if (!fields.includes(tag)) fields.unshift(tag);
            }
            if (finalDecision === "upstream_safety_refusal" && v.userTurnKey && memoryCache instanceof Map) {
              memoryCache.delete(v.userTurnKey);
            }
          }
          const ambiguousUpstreamError = Boolean(upstreamFailed && !info?.parsedJson);
          const mergedMissSignals = Array.from(
            new Set([
              ...(Array.isArray(missDiag?.signalTags) ? missDiag.signalTags : []),
              ...(info?.refusalBucket ? [`up_reason:${info.refusalBucket}`] : []),
            ]),
          );
          const mergedScores =
            (mergedMissSignals.length || info?.refusalBucket || (Array.isArray(v.matchedRules) && v.matchedRules.length)) &&
            (finalDecision === "upstream_safety_refusal" || protectionReview)
              ? {
                  ...(v.scores && typeof v.scores === "object" ? v.scores : {}),
                  ...(Array.isArray(v.matchedRules) && v.matchedRules.length ? { _matched_rules: v.matchedRules } : {}),
                  ...(mergedMissSignals.length ? { _miss_signals: mergedMissSignals } : {}),
                  ...(info?.refusalBucket ? { _up_bucket: info.refusalBucket } : {}),
                }
              : v.scores;
          const recoveredPromptText =
            protectionReview && !v.promptText && missDiag?.diagnosticPromptText ? missDiag.diagnosticPromptText : v.promptText;
          const enriched = {
            ...v,
            ...(mergedScores ? { scores: mergedScores } : {}),
            ...(protectionReview ? { category: v.skipped ? `protection_5xx:${v.skipped}` : "upstream_protection", promptText: recoveredPromptText } : {}),
            ...(finalDecision === "upstream_safety_refusal"
              ? { category: "upstream_safety_refusal", hardSuppress: true, suppressMedia: true, promptText: "", previewImages: [] }
              : {}),
            ...(ambiguousUpstreamError ? { suppressMedia: true } : {}),
            fields,
            error: v.error || info?.errorMsg || "",
          };
          if (finalDecision === "upstream_safety_refusal") {
            applyRiskWatchAfterVerdict(runtimeState.riskWatch, effectiveEnv, {
              decision: finalDecision,
              verdict: enriched,
              upstreamStatus: upstreamRes.status,
            });
          }
          const logAllowedSetting = isFileRoute
            ? String(env?.MEDIA_LOG_ALLOWED || "false").toLowerCase()
            : isChatProfile(auditPending.profile)
              ? chatLogAllowedDynamic
              : String(env?.MEDIA_LOG_ALLOWED || "false").toLowerCase();
          const retentionProfile = isFileRoute ? "muse_media" : auditPending.profile;
          const writeD1 = shouldPersistAuditToD1(
            retentionProfile,
            finalDecision,
            enriched,
            upstreamRes.status,
            effectiveEnv,
            logAllowedSetting,
          );
          await persistAuditEntry({
            request,
            url,
            env: effectiveEnv,
            adapterMeta,
            memoryLogs,
            memoryImages,
            runtimeState,
            stats,
            decision: finalDecision,
            verdict: enriched,
            upstreamStatus: upstreamRes.status,
            latencyMs: v.latencyMs || Date.now() - reqStart,
            writeD1,
          });
          if (v.category === "moderation_error" || finalDecision === "upstream_safety_refusal") {
            await sendFeishuAlertCard(effectiveEnv, runtimeState, {
              requestUrl: request.url,
              decision: finalDecision,
              verdict: enriched,
              pathname: url.pathname,
              profile: auditPending.profile,
            });
          }
        })(),
      );
    } else if (isPausedChat) {
      defer(
        ctx,
        (async () => {
          if (upstreamRes.status < 400 && !isJsonChatResponse && chatLogAllowedDynamic !== "true") return;
          const info = bodyClone ? await inspectUpstreamResponse(bodyClone, upstreamRes.status) : null;
          const failed = upstreamRes.status >= 400 || Boolean(info?.failed);
          if (!failed && chatLogAllowedDynamic !== "true") return;
          const dec = failed ? (info?.safetyRefusal ? "upstream_safety_refusal" : "upstream_failed") : "skipped";
          let derivedHash = "";
          let derivedMeta = [];
          if (dec === "upstream_safety_refusal" && preReadBytes && preReadBytes.byteLength > 0) {
            const ex = await extractAuditInput({ headers: request.headers, _preReadBytes: preReadBytes }, cfg, { isChatRoute: true }).catch(() => null);
            if (ex) {
              derivedMeta = ex.imageMeta || [];
              const effProf = resolvePolicyProfile({
                isChatRoute: true,
                model: ex.model || info?.model || "",
                routeAlias: route.alias,
                hasDocsOrTools: (ex.documents || []).length > 0,
                hasImages: (ex.images || []).length > 0,
              });
              derivedHash = await computeModerationDigest(effProf, {
                text: ex.text,
                images: ex.images,
                documents: ex.documents,
                imageMeta: ex.imageMeta,
              }).catch(() => "");
            }
          }
          await persistAuditEntry({
            request,
            url,
            env: effectiveEnv,
            adapterMeta,
            memoryLogs,
            memoryImages,
            runtimeState,
            stats,
            decision: dec,
            verdict: {
              model: info?.model || "",
              category:
                dec === "upstream_safety_refusal"
                  ? "upstream_safety_refusal"
                  : failed
                    ? info?.status || `http_${upstreamRes.status}`
                    : "chat_paused",
              hardSuppress: dec === "upstream_safety_refusal",
              suppressMedia: dec === "upstream_safety_refusal",
              promptHash: derivedHash,
              imageMeta: derivedMeta,
              score: 0,
              fields: [`policy:${profile}`],
              error: info?.errorMsg || "",
            },
            upstreamStatus: upstreamRes.status,
            latencyMs: Date.now() - reqStart,
            writeD1: true,
          });
        })(),
      );
    } else if (isUnmodPost) {
      defer(
        ctx,
        (async () => {
          if (upstreamRes.status < 400 && chatLogAllowedDynamic !== "true") {
            return;
          }
          const info = bodyClone ? await inspectUpstreamResponse(bodyClone, upstreamRes.status) : null;
          const failed = upstreamRes.status >= 400 || Boolean(info?.failed);
          if (!failed && chatLogAllowedDynamic !== "true") return;
          const dec = failed ? (info?.safetyRefusal ? "upstream_safety_refusal" : "upstream_failed") : "unmoderated_post";
          let derivedHash = "";
          let derivedMeta = [];
          if (dec === "upstream_safety_refusal" && preReadBytes && preReadBytes.byteLength > 0) {
            const ex = await extractAuditInput({ headers: request.headers, _preReadBytes: preReadBytes }, cfg, { isChatRoute: false }).catch(() => null);
            if (ex) {
              derivedMeta = ex.imageMeta || [];
              derivedHash = await computeModerationDigest("muse_media", {
                text: ex.text,
                images: ex.images,
                documents: ex.documents,
                imageMeta: ex.imageMeta,
              }).catch(() => "");
            }
          }
          await persistAuditEntry({
            request,
            url,
            env: effectiveEnv,
            adapterMeta,
            memoryLogs,
            memoryImages,
            runtimeState,
            stats,
            decision: dec,
            verdict: {
              model: info?.model || "",
              category:
                dec === "upstream_safety_refusal"
                  ? "upstream_safety_refusal"
                  : failed
                    ? info?.status || `http_${upstreamRes.status}`
                    : "unmoderated",
              hardSuppress: dec === "upstream_safety_refusal",
              suppressMedia: dec === "upstream_safety_refusal",
              promptHash: derivedHash,
              imageMeta: derivedMeta,
              score: 0,
              fields: info?.taskId ? [`task:${info.taskId}`] : [],
              error: info?.errorMsg || "",
            },
            upstreamStatus: upstreamRes.status,
            latencyMs: Date.now() - reqStart,
            writeD1: true,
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
          const pollProtectionReview = isUpstreamProtectionReview(upstreamRes.status, info);
          const pollDecision = info.safetyRefusal ? "upstream_safety_refusal" : "upstream_failed";
          let linked = null;
          if (tid && (info.safetyRefusal || pollProtectionReview)) {
            const pollTokenHint = (await maskTokenHint(request.headers)) || "anon";
            const scopedTaskKey = `${route.alias}:${pollTokenHint}:${tid}`;
            linked = await getAsyncTaskDigests(effectiveEnv, runtimeState.taskMediaMap, scopedTaskKey);
            if (info.safetyRefusal && linked) {
              if (linked.diag?.userTurnKey && memoryCache instanceof Map) {
                memoryCache.delete(linked.diag.userTurnKey);
              }
              await suppressMediaHashes(
                effectiveEnv,
                memoryImages,
                runtimeState.suppressedMedia,
                linked?.shas || [],
                "async_poll_upstream_safety_refusal",
                {
                  memoryLogs,
                  memoryAllowlist: runtimeState.memoryAllowlist,
                  promptHashes: linked?.promptHash ? [linked.promptHash] : [],
                  deleteTaskKey: scopedTaskKey,
                  taskMap: runtimeState.taskMediaMap,
                },
              );
            }
          }
          const linkedDiag = linked?.diag && typeof linked.diag === "object" ? linked.diag : null;
          const dsTag = linkedDiag
            ? linkedDiag.skipped
              ? `downstream:skip_${String(linkedDiag.skipped).replace(/[^a-z0-9_]/gi, "_").slice(0, 32)}`
              : `downstream:safe_${Math.round(Number(linkedDiag.score || 0) * 100)}`
            : "";
          const missTag = info.safetyRefusal
            ? "miss:upstream_safety_refusal"
            : pollProtectionReview
              ? "miss:upstream_protection"
              : "";
          const failFields = Array.from(
            new Set([
              ...(missTag ? [missTag] : []),
              ...(dsTag ? [dsTag] : []),
              ...(missTag ? [`route:${route.alias}`, `up_status:${upstreamRes.status}`] : []),
              ...(info.refusalBucket ? [`up_reason:${info.refusalBucket}`] : []),
              ...(Array.isArray(linkedDiag?.museMeta) ? linkedDiag.museMeta : []),
              ...(Array.isArray(linkedDiag?.matchedRules) ? linkedDiag.matchedRules.map((r) => `rule_match:${r}`) : []),
              ...(Array.isArray(linkedDiag?.signalTags) ? linkedDiag.signalTags : []),
              ...(tid ? [`task:${tid}`] : []),
            ]),
          ).slice(0, 24);
          const pollMissSignals = Array.from(
            new Set([
              ...(Array.isArray(linkedDiag?.signalTags) ? linkedDiag.signalTags : []),
              ...(info.refusalBucket ? [`up_reason:${info.refusalBucket}`] : []),
            ]),
          );
          const pollScores =
            linkedDiag || pollMissSignals.length > 0 || info.refusalBucket
              ? {
                  ...(linkedDiag?.topScores && typeof linkedDiag.topScores === "object" ? linkedDiag.topScores : {}),
                  ...(Array.isArray(linkedDiag?.matchedRules) && linkedDiag.matchedRules.length
                    ? { _matched_rules: linkedDiag.matchedRules }
                    : {}),
                  ...(pollMissSignals.length ? { _miss_signals: pollMissSignals } : {}),
                  ...(info.refusalBucket ? { _up_bucket: info.refusalBucket } : {}),
                }
              : null;
          const pollPromptText = !info.safetyRefusal && pollProtectionReview && linked?.ramPromptExcerpt ? linked.ramPromptExcerpt : "";
          const failVerdict = {
            model: info.model || linkedDiag?.model || "",
            category: info.safetyRefusal
              ? "upstream_safety_refusal"
              : pollProtectionReview
                ? linkedDiag?.skipped
                  ? `protection_5xx:${linkedDiag.skipped}`
                  : "upstream_protection"
                : info.status || `http_${upstreamRes.status}`,
            hardSuppress: Boolean(info.safetyRefusal),
            suppressMedia: Boolean(info.safetyRefusal || !pollProtectionReview),
            score: Number(linkedDiag?.score || 0),
            ...(pollScores ? { scores: pollScores } : {}),
            ...(info.safetyRefusal && linked?.promptHash ? { promptHash: linked.promptHash } : {}),
            ...(pollPromptText ? { promptText: pollPromptText } : {}),
            provider: linkedDiag?.provider ? `upstream|${linkedDiag.provider}` : "upstream",
            fields: failFields,
            error: info.errorMsg,
          };
          const dedupDigestBuf = await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(`${url.pathname}|${info.errorMsg}`),
          );
          const dedupKey = Array.from(new Uint8Array(dedupDigestBuf))
            .slice(0, 12)
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");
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
            env: effectiveEnv,
            adapterMeta,
            memoryLogs,
            memoryImages,
            runtimeState,
            stats,
            decision: pollDecision,
            verdict: failVerdict,
            upstreamStatus: upstreamRes.status,
            latencyMs: Date.now() - reqStart,
            dedupByPath: true,
          });
          if (firstSeen) {
            await sendFeishuAlertCard(effectiveEnv, runtimeState, {
              requestUrl: request.url,
              decision: pollDecision,
              verdict: failVerdict,
              pathname: url.pathname,
              profile: linkedDiag?.profile || "muse_media",
            });
          }
        })(),
      );
    }

    const respHeaders = buildForwardHeaders(upstreamRes.headers, STRIP_UPSTREAM_RESPONSE_HEADERS);
    respHeaders.set("X-Content-Type-Options", "nosniff");
    respHeaders.set("Content-Security-Policy", "default-src 'none'; sandbox");
    const rawUpCt = String(respHeaders.get("content-type") || "").trim();
    const mimeEssence = rawUpCt.split(";")[0].trim().toLowerCase();
    const isActiveBrowserDoc =
      mimeEssence === "text/html" ||
      mimeEssence === "application/xhtml+xml" ||
      mimeEssence === "image/svg+xml" ||
      mimeEssence === "text/xml" ||
      mimeEssence === "application/xml" ||
      mimeEssence === "text/javascript" ||
      mimeEssence === "application/javascript" ||
      mimeEssence === "application/x-javascript" ||
      mimeEssence === "text/ecmascript" ||
      mimeEssence === "application/ecmascript" ||
      mimeEssence === "text/xsl" ||
      /(?:html|svg|xhtml|javascript)/i.test(mimeEssence);
    if (isActiveBrowserDoc) {
      respHeaders.set("Content-Type", "application/octet-stream");
      respHeaders.set("Content-Disposition", 'attachment; filename="upstream-payload.bin"');
    }
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: respHeaders,
    });
  }

  handleRequest.purgeExpired = (env = {}) => purgeExpiredAuditData(env, memoryLogs, memoryImages, runtimeState, stats);
  return handleRequest;
}
