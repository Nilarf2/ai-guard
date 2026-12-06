/**
 * Feishu Enterprise Custom App integration for AI-Guard:
 * - OAuth2 Web App SSO + HMAC-signed HttpOnly session cookies
 * - Real-time Interactive Alert Cards (with preview thumbnail upload & 1-click allowlist)
 * - 2-Way Bot Command Webhook & Card Callback handler (`card.action.trigger`, `im.message.receive_v1`)
 */

import { extractPixelUsers, isMinorCsamVerdict, queryAuditLogs, readAuditImage, redactSensitiveText } from "./audit-log.mjs";
import { buildOssThumbUrl, detectImageMimeFromBytes, fetchSafePublicBinary, isSafePublicImageUrl, readBodyWithByteLimit } from "./moderation.mjs";

const COOKIE_NAME = "ai_guard_sess";
const OAUTH_NONCE_COOKIE = "ai_guard_oauth_nonce";
const FEISHU_WEBHOOK_MAX_BYTES = 256 * 1024;
const SCHEMA_INIT_DBS = new WeakSet();
const TOKEN_CACHE = new Map();

function escapeFeishuMd(text, maxLen = 320) {
  return String(text || "")
    .slice(0, maxLen)
    .replace(/([\\`*_\[\]()<>#])/g, "\\$1");
}

function escapeFeishuCode(text, maxLen = 260) {
  return String(text || "")
    .slice(0, maxLen)
    .replace(/[`\r\n]+/g, " ");
}

export const DYNAMIC_THRESHOLD_LIMITS = {
  block_threshold: { envKey: "BLOCK_THRESHOLD", min: 0.75, max: 0.96, defaultVal: 0.92, label: "通用拦截阈值" },
  strict_minor_threshold: { envKey: "STRICT_MINOR_THRESHOLD", min: 0.35, max: 0.58, defaultVal: 0.50, label: "未成年人红线阈值" },
  copyright_threshold: { envKey: "COPYRIGHT_THRESHOLD", min: 0.70, max: 0.99, defaultVal: 0.98, label: "版权IP阈值" },
  jailbreak_threshold: { envKey: "JAILBREAK_THRESHOLD", min: 0.65, max: 0.95, defaultVal: 0.85, label: "防破限阈值" },
  ncii_threshold: { envKey: "NCII_THRESHOLD", min: 0.60, max: 0.92, defaultVal: 0.78, label: "NCII非自愿私密图阈值" },
};

export function validateDynamicSettingUpdate(key, rawValue) {
  const k = String(key || "").trim();
  if (k === "chat_moderation") {
    const v = String(rawValue || "").trim().toLowerCase();
    if (v !== "active" && v !== "paused") return { ok: false, error: "chat_moderation must be active or paused" };
    return { ok: true, key: k, value: v, label: "对话审核开关" };
  }
  if (k === "chat_log_allowed") {
    const v = String(rawValue || "").trim().toLowerCase();
    if (v !== "true" && v !== "false") return { ok: false, error: "chat_log_allowed must be true or false" };
    return { ok: true, key: k, value: v, label: "200对话全量日志" };
  }
  if (k === "allowed_relay_ips") {
    const raw = String(rawValue ?? "").trim();
    if (!raw || raw === "*") return { ok: true, key: k, value: "", label: "可信中转IP白名单" };
    const parts = raw.split(",").map((s) => s.trim()).filter(Boolean);
    const ipRe = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{2,45})$/;
    for (const p of parts) {
      if (!ipRe.test(p)) {
        return { ok: false, error: `Invalid IP address in allowed_relay_ips: ${p}` };
      }
    }
    return { ok: true, key: k, value: parts.join(","), label: "可信中转IP白名单" };
  }
  const spec = DYNAMIC_THRESHOLD_LIMITS[k];
  if (!spec) return { ok: false, error: `Unsupported setting key: ${k}` };
  const n = Number(rawValue);
  if (!Number.isFinite(n)) return { ok: false, error: `Invalid numeric value for ${k}` };
  if (n < spec.min || n > spec.max) {
    return { ok: false, error: `${spec.label} (${k}) 超出安全允许范围 [${spec.min}, ${spec.max}]` };
  }
  const normalized = Number(n.toFixed(3)).toString();
  return { ok: true, key: k, value: normalized, label: spec.label, spec };
}

function toB64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromB64Url(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = String(str || "").replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64ToUint8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacSha256(secret, dataStr) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(dataStr));
  return new Uint8Array(sig);
}

async function timingSafeStrEqual(a, b) {
  if (!a || !b) return false;
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ua = new Uint8Array(ha);
  const ub = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < ua.length; i++) diff |= ua[i] ^ ub[i];
  return diff === 0;
}

function splitCsv(v) {
  return String(v || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function parseFeishuConfig(env = {}) {
  const allowedUnionIds = splitCsv(env.FEISHU_ALLOWED_UNION_ID || env.FEISHU_ALLOWED_UNION_IDS);
  const allowedOpenIds = splitCsv(env.FEISHU_ALLOWED_OPEN_ID || env.FEISHU_ALLOWED_OPEN_IDS);
  const alertReceiveId = String(env.FEISHU_ALERT_RECEIVE_ID || allowedUnionIds[0] || allowedOpenIds[0] || "").trim();
  const inferredType = alertReceiveId.startsWith("oc_")
    ? "chat_id"
    : alertReceiveId.startsWith("ou_")
      ? "open_id"
      : "union_id";
  return {
    appId: String(env.FEISHU_APP_ID || "").trim(),
    appSecret: String(env.FEISHU_APP_SECRET || "").trim(),
    verificationToken: String(env.FEISHU_VERIFICATION_TOKEN || "").trim(),
    encryptKey: String(env.FEISHU_ENCRYPT_KEY || "").trim(),
    allowedUnionIds,
    allowedOpenIds,
    allowedChatIds: splitCsv(env.FEISHU_ALLOWED_CHAT_IDS || (alertReceiveId.startsWith("oc_") ? alertReceiveId : "")),
    tenantKey: String(env.FEISHU_TENANT_KEY || "").trim(),
    alertReceiveId,
    alertReceiveType: String(env.FEISHU_ALERT_RECEIVE_TYPE || inferredType).trim(),
    panelOrigin: String(env.FEISHU_PANEL_ORIGIN || "").trim().replace(/\/+$/, ""),
    sessionSecret: String(env.FEISHU_SESSION_SECRET || env.GUARD_ADMIN_TOKEN || "").trim(),
    feishuApiBase: String(env.FEISHU_API_BASE || "https://open.feishu.cn").replace(/\/+$/, ""),
    feishuAuthBase: String(env.FEISHU_AUTH_BASE || "https://accounts.feishu.cn").replace(/\/+$/, ""),
  };
}

export function isFeishuConfigured(env = {}) {
  const cfg = parseFeishuConfig(env);
  return Boolean(cfg.appId && cfg.appSecret);
}

function isAuthorizedIdentity({ unionId = "", openId = "", tenantKey = "" }, cfg) {
  if (cfg.tenantKey && tenantKey && tenantKey !== cfg.tenantKey) return false;
  if (cfg.allowedUnionIds.length > 0 && unionId && cfg.allowedUnionIds.includes(unionId)) return true;
  if (cfg.allowedOpenIds.length > 0 && openId && cfg.allowedOpenIds.includes(openId)) return true;
  if (cfg.allowedUnionIds.length === 0 && cfg.allowedOpenIds.length === 0) {
    return Boolean(cfg.tenantKey && tenantKey === cfg.tenantKey);
  }
  return false;
}

export async function signHmacToken(secret, payloadObj) {
  if (!secret) throw new Error("Missing signing secret");
  const jsonBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
  const bodyB64 = toB64Url(jsonBytes);
  const sig = await hmacSha256(secret, bodyB64);
  return `${bodyB64}.${toB64Url(sig)}`;
}

export async function verifyHmacToken(secret, tokenStr) {
  if (!secret || !tokenStr || typeof tokenStr !== "string") return null;
  const dot = tokenStr.indexOf(".");
  if (dot <= 0) return null;
  const bodyB64 = tokenStr.slice(0, dot);
  const sigB64 = tokenStr.slice(dot + 1);
  if (!bodyB64 || !sigB64) return null;
  try {
    const expectedSig = toB64Url(await hmacSha256(secret, bodyB64));
    if (!(await timingSafeStrEqual(expectedSig, sigB64))) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromB64Url(bodyB64)));
    if (!payload || typeof payload !== "object") return null;
    if (payload.exp && Date.now() > Number(payload.exp)) return null;
    return payload;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  for (const part of String(cookieHeader || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

export async function verifyFeishuSessionCookie(request, env = {}) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.sessionSecret) return null;
  const cookies = parseCookies(request.headers.get("cookie") || "");
  const raw = cookies[COOKIE_NAME];
  if (!raw) return null;
  const payload = await verifyHmacToken(cfg.sessionSecret, raw);
  if (!payload || payload.kind !== "feishu_sess") return null;
  if (!isAuthorizedIdentity({ unionId: payload.unionId, openId: payload.openId, tenantKey: payload.tenantKey }, cfg)) {
    return null;
  }
  return payload;
}

function buildCookieHeader(value, isHttps, maxAgeSec, cookieName = COOKIE_NAME, path = "/") {
  const attrs = [
    `${cookieName}=${value}`,
    `Path=${path}`,
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(0, Math.round(maxAgeSec))}`,
  ];
  if (isHttps) attrs.push("Secure");
  return attrs.join("; ");
}

/** Lazily create extension tables (prompt_allowlist, feishu_events, gateway_settings) on bound D1. */
export async function ensureExtendedSchema(env) {
  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return null;
  if (SCHEMA_INIT_DBS.has(db)) return db;
  try {
    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS prompt_allowlist (
          prompt_hash TEXT PRIMARY KEY,
          profile TEXT NOT NULL DEFAULT '*',
          sample_text TEXT NOT NULL DEFAULT '',
          note TEXT NOT NULL DEFAULT '',
          added_by TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL
        )`,
      )
      .run();
    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS feishu_events (
          event_id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL
        )`,
      )
      .run();
    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS gateway_settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )`,
      )
      .run();
    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS blocked_entities (
          entity_key TEXT PRIMARY KEY,
          entity_type TEXT NOT NULL,
          entity_value TEXT NOT NULL,
          reason TEXT NOT NULL DEFAULT '',
          added_by TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL
        )`,
      )
      .run();
    SCHEMA_INIT_DBS.add(db);
  } catch {
    // Allow isolated test mocks that only handle audit_logs queries to proceed cleanly
  }
  return db;
}

export async function upsertPromptAllowlist(env, memoryAllowlist, { promptHash, profile = "*", sampleText = "", note = "", addedBy = "", ttlDays = 30 }) {
  if (!promptHash) return null;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + Math.max(1, Number(ttlDays || 30)) * 86400_000).toISOString();
  const entry = {
    prompt_hash: String(promptHash),
    profile: String(profile || "*"),
    sample_text: String(sampleText || "").slice(0, 300),
    note: String(note || "").slice(0, 120),
    added_by: String(addedBy || "").slice(0, 80),
    created_at: now.toISOString(),
    expires_at: expiresAt,
  };
  if (memoryAllowlist instanceof Map) {
    memoryAllowlist.set(entry.prompt_hash, entry);
  }
  const db = await ensureExtendedSchema(env);
  if (db) {
    try {
      await db
        .prepare(
          `INSERT INTO prompt_allowlist (prompt_hash, profile, sample_text, note, added_by, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(prompt_hash) DO UPDATE SET
             profile = excluded.profile,
             sample_text = excluded.sample_text,
             note = excluded.note,
             added_by = excluded.added_by,
             expires_at = excluded.expires_at`,
        )
        .bind(entry.prompt_hash, entry.profile, entry.sample_text, entry.note, entry.added_by, entry.created_at, entry.expires_at)
        .run();
    } catch (err) {
      console.error("feishu_allowlist_write_err", String(err?.message || err));
    }
  }
  return entry;
}

export async function listActiveAllowlist(env, memoryAllowlist, limit = 10) {
  const nowIso = new Date().toISOString();
  const db = env?.AUDIT_DB;
  if (db && typeof db.prepare === "function") {
    try {
      await ensureExtendedSchema(env);
      const res = await db
        .prepare("SELECT prompt_hash, profile, sample_text, created_at, expires_at FROM prompt_allowlist WHERE expires_at > ? ORDER BY created_at DESC LIMIT ?")
        .bind(nowIso, limit)
        .all();
      return res?.results || [];
    } catch {
      return [];
    }
  }
  if (memoryAllowlist instanceof Map) {
    return Array.from(memoryAllowlist.values())
      .filter((x) => x.expires_at > nowIso)
      .slice(0, limit);
  }
  return [];
}

export async function getGatewaySetting(env, runtimeState, key, defaultValue = "") {
  const cache = runtimeState?.settingsCache;
  const now = Date.now();
  if (cache instanceof Map && cache.has(key)) {
    const hit = cache.get(key);
    if (hit && hit.exp > now) return hit.val;
  }
  let val = defaultValue;
  const hasD1 = Boolean(env?.AUDIT_DB && typeof env.AUDIT_DB.prepare === "function");
  if (hasD1) {
    let loadedFromD1 = false;
    try {
      await ensureExtendedSchema(env);
      const row = await env.AUDIT_DB.prepare("SELECT value FROM gateway_settings WHERE key = ? LIMIT 1").bind(key).first();
      if (row && row.value !== undefined) {
        val = String(row.value);
        loadedFromD1 = true;
      }
    } catch {
      // Fall back to memorySettings only if DB query fails (e.g., partial test mock)
    }
    if (!loadedFromD1 && runtimeState?.memorySettings instanceof Map && runtimeState.memorySettings.has(key)) {
      val = runtimeState.memorySettings.get(key);
    }
  } else if (runtimeState?.memorySettings instanceof Map && runtimeState.memorySettings.has(key)) {
    val = runtimeState.memorySettings.get(key);
  }
  if (cache instanceof Map) cache.set(key, { val, exp: now + 15_000 });
  return val;
}

export async function setGatewaySettingsBatch(env, runtimeState, entries) {
  const list = Array.isArray(entries) ? entries.map(([k, v]) => [String(k), String(v)]) : [];
  if (list.length === 0) return;
  const nowIso = new Date().toISOString();
  const db = await ensureExtendedSchema(env);
  if (db) {
    const stmts = list.map(([k, v]) =>
      db
        .prepare(
          `INSERT INTO gateway_settings (key, value, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
        )
        .bind(k, v, nowIso),
    );
    if (stmts.length > 1 && typeof db.batch === "function") {
      await db.batch(stmts);
    } else {
      for (const s of stmts) await s.run();
    }
  }
  const exp = Date.now() + 15_000;
  for (const [k, v] of list) {
    if (runtimeState?.memorySettings instanceof Map) {
      runtimeState.memorySettings.set(k, v);
    }
    if (runtimeState?.settingsCache instanceof Map) {
      runtimeState.settingsCache.set(k, { val: v, exp });
    }
  }
}

export async function setGatewaySetting(env, runtimeState, key, value) {
  await setGatewaySettingsBatch(env, runtimeState, [[key, value]]);
}

export async function getDynamicModerationEnv(env = {}, runtimeState = null) {
  const keys = Object.keys(DYNAMIC_THRESHOLD_LIMITS);
  const vals = await Promise.all(
    keys.map((k) => {
      const spec = DYNAMIC_THRESHOLD_LIMITS[k];
      const baseVal = env?.[spec.envKey] ?? "";
      return getGatewaySetting(env, runtimeState, k, baseVal ? String(baseVal) : "");
    }),
  );
  let patched = null;
  for (let i = 0; i < keys.length; i++) {
    const raw = vals[i];
    if (!raw) continue;
    const spec = DYNAMIC_THRESHOLD_LIMITS[keys[i]];
    const check = validateDynamicSettingUpdate(keys[i], raw);
    if (check.ok && String(env?.[spec.envKey] ?? "") !== check.value) {
      if (!patched) patched = { ...env };
      patched[spec.envKey] = check.value;
    }
  }
  return patched || env;
}

export async function getEffectiveSettingsSnapshot(env = {}, runtimeState = null) {
  const effectiveEnv = await getDynamicModerationEnv(env, runtimeState);
  const thresholds = {};
  for (const [k, spec] of Object.entries(DYNAMIC_THRESHOLD_LIMITS)) {
    const raw = effectiveEnv?.[spec.envKey];
    const n = Number(raw);
    thresholds[k] = Number.isFinite(n) ? n : spec.defaultVal;
  }
  const chatModeration = await getGatewaySetting(env, runtimeState, "chat_moderation", "active");
  const chatLogAllowed =
    (await getGatewaySetting(env, runtimeState, "chat_log_allowed", String(env?.CHAT_LOG_ALLOWED || "false").toLowerCase())) === "true";
  const allowedRelayIps = await getGatewaySetting(env, runtimeState, "allowed_relay_ips", String(env?.ALLOWED_RELAY_IPS || ""));
  return {
    effectiveEnv,
    config: {
      ...thresholds,
      chat_moderation: chatModeration === "paused" ? "paused" : "active",
      chat_log_allowed: chatLogAllowed,
      allowed_relay_ips: allowedRelayIps,
    },
  };
}

export function normalizeBanTarget(entityType = "pixel_user", rawValue = "") {
  const t = String(entityType || "pixel_user").trim().toLowerCase();
  const v = String(rawValue || "").trim().toLowerCase();
  if (!v || /^sk-/i.test(v) || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(v)) return null;
  if (t === "pixel_user") {
    if (!/^u[a-z0-9_-]{1,40}$/.test(v)) return null;
    return { entityKey: `pixel_user:${v}`, entityType: "pixel_user", entityValue: v };
  }
  if (t === "user_id") {
    if (!/^[a-z0-9_.@:-]{1,64}$/.test(v)) return null;
    return { entityKey: `user_id:${v}`, entityType: "user_id", entityValue: v };
  }
  return null;
}

export async function upsertBlockedEntity(
  env,
  runtimeState,
  { entityType = "pixel_user", entityValue = "", reason = "", addedBy = "", ttlDays = 7, ttlHours = 0 } = {},
) {
  const target = normalizeBanTarget(entityType, entityValue);
  if (!target) return null;
  const now = new Date();
  const durationMs =
    Number(ttlHours) > 0
      ? Math.max(1, Number(ttlHours)) * 3600_000
      : Math.max(1, Math.min(3650, Number(ttlDays || 7))) * 86400_000;
  const expiresAt = new Date(now.getTime() + durationMs).toISOString();
  const entry = {
    entity_key: target.entityKey,
    entity_type: target.entityType,
    entity_value: target.entityValue,
    reason: String(reason || "").slice(0, 240),
    added_by: String(addedBy || "").slice(0, 80),
    created_at: now.toISOString(),
    expires_at: expiresAt,
  };
  if (runtimeState?.memoryBans instanceof Map) {
    runtimeState.memoryBans.set(entry.entity_key, entry);
  }
  if (runtimeState) runtimeState.bansCache = null;
  const db = await ensureExtendedSchema(env);
  if (db) {
    try {
      await db
        .prepare(
          `INSERT INTO blocked_entities (entity_key, entity_type, entity_value, reason, added_by, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(entity_key) DO UPDATE SET
             reason = excluded.reason,
             added_by = excluded.added_by,
             expires_at = excluded.expires_at`,
        )
        .bind(entry.entity_key, entry.entity_type, entry.entity_value, entry.reason, entry.added_by, entry.created_at, entry.expires_at)
        .run();
    } catch (err) {
      console.error("feishu_ban_write_err", String(err?.message || err));
    }
  }
  return entry;
}

export async function removeBlockedEntity(env, runtimeState, { entityType = "pixel_user", entityValue = "" } = {}) {
  const target = normalizeBanTarget(entityType, entityValue);
  if (!target) return false;
  if (runtimeState?.memoryBans instanceof Map) {
    runtimeState.memoryBans.delete(target.entityKey);
  }
  if (runtimeState) runtimeState.bansCache = null;
  const db = await ensureExtendedSchema(env);
  if (db) {
    try {
      await db.prepare("DELETE FROM blocked_entities WHERE entity_key = ?").bind(target.entityKey).run();
    } catch (err) {
      console.error("feishu_ban_delete_err", String(err?.message || err));
    }
  }
  return true;
}

export async function listActiveBans(env, runtimeState = null, limit = 50) {
  const nowIso = new Date().toISOString();
  const nowMs = Date.now();
  if (runtimeState?.bansCache && runtimeState.bansCache.exp > nowMs) {
    return runtimeState.bansCache.rows.filter((x) => x.expires_at > nowIso).slice(0, limit);
  }
  let rows = [];
  const db = env?.AUDIT_DB;
  if (db && typeof db.prepare === "function") {
    try {
      await ensureExtendedSchema(env);
      const res = await db
        .prepare(
          "SELECT entity_key, entity_type, entity_value, reason, added_by, created_at, expires_at FROM blocked_entities WHERE expires_at > ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(nowIso, Math.max(limit, 100))
        .all();
      rows = res?.results || [];
    } catch {
      rows = [];
    }
  }
  if (rows.length === 0 && runtimeState?.memoryBans instanceof Map) {
    rows = Array.from(runtimeState.memoryBans.values()).filter((x) => x.expires_at > nowIso);
  }
  if (runtimeState) {
    runtimeState.bansCache = { exp: nowMs + 15_000, rows };
  }
  return rows.slice(0, limit);
}

export async function findMatchingBan(env, runtimeState, imageMeta = [], endUserId = "") {
  const pixelUsers = extractPixelUsers(Array.isArray(imageMeta) ? imageMeta : []).map((u) => u.toLowerCase());
  const extUid = String(endUserId || "").trim().toLowerCase();
  if (pixelUsers.length === 0 && !extUid) return null;

  const candidateValues = new Set(pixelUsers);
  if (extUid) candidateValues.add(extUid);
  const candidateKeys = [];
  for (const val of candidateValues) {
    candidateKeys.push(`pixel_user:${val}`, `user_id:${val}`);
  }
  if (candidateKeys.length === 0) return null;

  const nowIso = new Date().toISOString();
  const db = env?.AUDIT_DB;
  if (db && typeof db.prepare === "function") {
    try {
      await ensureExtendedSchema(env);
      const placeholders = candidateKeys.map(() => "?").join(", ");
      const direct = await db
        .prepare(
          `SELECT entity_key, entity_type, entity_value, reason, added_by, created_at, expires_at
           FROM blocked_entities
           WHERE entity_key IN (${placeholders}) AND expires_at > ?
           LIMIT 1`,
        )
        .bind(...candidateKeys, nowIso)
        .first();
      if (direct) return direct;
    } catch {
      // Fallback to list/memory check if mock D1 only implements SELECT list
    }
  }

  if (runtimeState?.memoryBans instanceof Map && runtimeState.memoryBans.size > 0) {
    for (const key of candidateKeys) {
      const hit = runtimeState.memoryBans.get(key);
      if (hit && hit.expires_at > nowIso) return hit;
    }
  }

  // Secondary compatibility check if a custom D1 mock returns rows only via listActiveBans
  if (db && typeof db.prepare === "function") {
    const bans = await listActiveBans(env, runtimeState, 100);
    for (const b of bans || []) {
      const bt = String(b.entity_type || "");
      const bv = String(b.entity_value || "").toLowerCase();
      if (!bv) continue;
      if ((bt === "pixel_user" || bt === "user_id") && candidateValues.has(bv)) return b;
    }
  }
  return null;
}

async function claimEventOnce(env, runtimeState, eventId) {
  if (!eventId) return true;
  const seen = runtimeState?.seenEvents;
  if (seen instanceof Set) {
    if (seen.has(eventId)) return false;
    seen.add(eventId);
    if (seen.size > 500) {
      const first = seen.values().next().value;
      seen.delete(first);
    }
  }
  const db = await ensureExtendedSchema(env);
  if (db) {
    try {
      const res = await db
        .prepare("INSERT OR IGNORE INTO feishu_events (event_id, created_at) VALUES (?, ?)")
        .bind(eventId, new Date().toISOString())
        .run();
      const changes = res?.meta?.changes;
      if (typeof changes === "number" && changes === 0) return false;
      if (Math.random() < 0.05) {
        const cutoff = new Date(Date.now() - 7 * 86400_000).toISOString();
        await db.prepare("DELETE FROM feishu_events WHERE created_at < ?").bind(cutoff).run().catch(() => {});
      }
    } catch {
      // Fall through if mock DB rejects OR IGNORE
    }
  }
  return true;
}

export async function getFeishuTenantToken(env, runtimeState) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.appId || !cfg.appSecret) return "";
  const cacheKey = `${cfg.feishuApiBase}|${cfg.appId}`;
  const cached = (runtimeState?.tokenCache || TOKEN_CACHE).get(cacheKey);
  if (cached && cached.exp > Date.now() + 300_000) return cached.token;

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 4000);
  try {
    const res = await fetch(`${cfg.feishuApiBase}/open-apis/auth/v3/tenant_access_token/internal`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ app_id: cfg.appId, app_secret: cfg.appSecret }),
      signal: ac.signal,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data?.tenant_access_token) return "";
    const ttlMs = Math.max(60, Number(data.expire || 7200)) * 1000;
    (runtimeState?.tokenCache || TOKEN_CACHE).set(cacheKey, {
      token: data.tenant_access_token,
      exp: Date.now() + ttlMs,
    });
    return data.tenant_access_token;
  } catch {
    return "";
  } finally {
    clearTimeout(timer);
  }
}

async function uploadPreviewImageForCard(env, verdict, tenantToken, cfg) {
  if (!tenantToken) return "";
  let imgBytes = null;
  let mimeType = "image/png";

  const inline = Array.isArray(verdict?.previewImages) ? verdict.previewImages[0] : null;
  if (inline?.data) {
    try {
      imgBytes = base64ToUint8(inline.data);
      mimeType = inline.mimeType || "image/png";
    } catch {
      imgBytes = null;
    }
  }

  if (!imgBytes) {
    const metaUrl = Array.isArray(verdict?.imageMeta)
      ? verdict.imageMeta.find((m) => m?.source === "url" && m?.url)?.url || ""
      : "";
    if (metaUrl && isSafePublicImageUrl(metaUrl, false)) {
      const fetched = await fetchSafePublicBinary(metaUrl, {
        maxBytes: 2 * 1024 * 1024,
        timeoutMs: 2500,
        allowInsecure: false,
        ossThumbWidth: 512,
      });
      if (fetched.ok && fetched.bytes) {
        const sniffed = detectImageMimeFromBytes(fetched.bytes);
        if (sniffed) {
          imgBytes = fetched.bytes;
          mimeType = sniffed;
        }
      }
    }
  }

  if (!imgBytes || imgBytes.byteLength === 0) return "";
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 2500);
  try {
    const fd = new FormData();
    fd.append("image_type", "message");
    fd.append("image", new Blob([imgBytes], { type: mimeType }), "preview.jpg");
    const res = await fetch(`${cfg.feishuApiBase}/open-apis/im/v1/images`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tenantToken}` },
      body: fd,
      signal: ac.signal,
    });
    const data = await res.json().catch(() => null);
    return data?.data?.image_key || "";
  } catch {
    return "";
  } finally {
    clearTimeout(timer);
  }
}

export async function sendFeishuCard(env, runtimeState, { receiveId, receiveIdType, card, replyToMessageId = "" }) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.appId || !cfg.appSecret) return { ok: false, error: "feishu_not_configured" };
  const token = await getFeishuTenantToken(env, runtimeState);
  if (!token) return { ok: false, error: "feishu_token_failed" };

  const targetId = receiveId || cfg.alertReceiveId;
  const targetType = receiveIdType || cfg.alertReceiveType;
  if (!targetId && !replyToMessageId) return { ok: false, error: "no_receive_id" };

  const url = replyToMessageId
    ? `${cfg.feishuApiBase}/open-apis/im/v1/messages/${encodeURIComponent(replyToMessageId)}/reply`
    : `${cfg.feishuApiBase}/open-apis/im/v1/messages?receive_id_type=${encodeURIComponent(targetType)}`;

  const payload = replyToMessageId
    ? { msg_type: "interactive", content: JSON.stringify(card) }
    : { receive_id: targetId, msg_type: "interactive", content: JSON.stringify(card) };

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 4000);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json; charset=utf-8",
      },
      body: JSON.stringify(payload),
      signal: ac.signal,
    });
    const data = await res.json().catch(() => null);
    return { ok: res.ok && data?.code === 0, status: res.status, data };
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  } finally {
    clearTimeout(timer);
  }
}

function getPanelEntryUrl(env, requestUrl) {
  const cfg = parseFeishuConfig(env);
  const base = cfg.panelOrigin || (requestUrl ? new URL(requestUrl).origin : "https://guard.example.com");
  return `${base}/_guard/feishu/app`;
}

function fmtChinaTime(iso = new Date().toISOString()) {
  try {
    return new Date(iso).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
  } catch {
    return String(iso);
  }
}

export function buildAlertCard({ env, requestUrl, decision, verdict, pathname, profile, imageKey = "" }) {
  const isBlocked = decision === "blocked" || decision === "fail_closed";
  const template = isBlocked ? "red" : "orange";
  const titlePrefix =
    decision === "blocked"
      ? "🚨 AI-Guard 拦截"
      : decision === "upstream_failed"
        ? "⚠️ AI-Guard 上游报错"
        : `⚠️ AI-Guard 审核异常 (${decision})`;

  const scoreStr = typeof verdict?.score === "number" ? verdict.score.toFixed(2) : "0.00";
  const pixelUsers = extractPixelUsers(verdict?.imageMeta || []);
  const endUid = String(verdict?.endUserId || "").trim();
  const fieldsText = Array.isArray(verdict?.fields) ? verdict.fields.join(", ") : "-";
  const promptSnippet = redactSensitiveText(String(verdict?.promptText || "").trim()).slice(0, 320);

  const lines = [
    `**路径**：\`${escapeFeishuCode(pathname, 160)}\`　｜　**模型**：\`${escapeFeishuCode(verdict?.model || "(未填)", 100)}\``,
    `**分类**：\`${escapeFeishuCode(verdict?.category || "-", 80)}\` (${scoreStr})　｜　**耗时**：\`${verdict?.latencyMs || 0}ms\``,
  ];
  if (pixelUsers.length > 0 || endUid) {
    const tags = [
      ...pixelUsers.map((u) => `\`${escapeFeishuCode(u, 64)}\``),
      ...(endUid && !pixelUsers.includes(endUid) ? [`\`uid:${escapeFeishuCode(endUid, 64)}\``] : []),
    ];
    lines.push(`**用户**：${tags.join(" ")}`);
  }
  if (fieldsText && fieldsText !== "-") {
    lines.push(`**字段**：\`${escapeFeishuCode(fieldsText, 180)}\``);
  }
  if (promptSnippet) {
    lines.push(`**内容摘录**：\n> ${escapeFeishuMd(promptSnippet, 320).replace(/\n+/g, "\n> ")}`);
  }
  if (verdict?.error) {
    lines.push(`**错误细节**：\`${escapeFeishuCode(verdict.error, 260)}\``);
  }
  lines.push(`*时间：${fmtChinaTime()} · 审核方：${escapeFeishuCode(verdict?.provider || "-", 60)}*`);

  const elements = [{ tag: "markdown", content: lines.join("\n") }];
  if (imageKey) {
    elements.push({
      tag: "img",
      img_key: imageKey,
      alt: { tag: "plain_text", content: "触发参考图缩略图" },
      preview: true,
      scale_type: "fit_horizontal",
    });
  }

  const panelUrl = getPanelEntryUrl(env, requestUrl);
  const cols = [
    {
      tag: "column",
      width: "auto",
      elements: [
        {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "打开审核面板" },
          behaviors: [{ type: "open_url", default_url: panelUrl }],
        },
      ],
    },
  ];

  const primaryUid = pixelUsers[0] || endUid;
  const queryTarget = primaryUid || pathname;
  cols.push({
    tag: "column",
    width: "auto",
    elements: [
      {
        tag: "button",
        type: "default",
        text: { tag: "plain_text", content: primaryUid ? `查 ${primaryUid} 记录` : "查同路径记录" },
        behaviors: [{ type: "callback", value: { action: "query_related", query: queryTarget } }],
      },
    ],
  });

  if (decision === "blocked" && verdict?.promptHash) {
    cols.push({
      tag: "column",
      width: "auto",
      elements: [
        {
          tag: "button",
          type: "danger",
          text: { tag: "plain_text", content: "误杀加白 30天" },
          behaviors: [
            {
              type: "callback",
              value: {
                action: "allowlist_prompt",
                promptHash: verdict.promptHash,
                profile: profile || "strict_media",
                sample: promptSnippet.slice(0, 120),
                summary: `${pathname} · ${verdict?.category || "-"} (${scoreStr})`,
              },
            },
          ],
        },
      ],
    });
  }

  elements.push({ tag: "column_set", flex_mode: "none", horizontal_spacing: "8px", columns: cols });

  return {
    schema: "2.0",
    config: { wide_screen_mode: true },
    header: {
      template,
      title: { tag: "plain_text", content: `${titlePrefix} · ${verdict?.category || "-"}` },
    },
    body: { elements },
  };
}

/** Non-blocking alert push to Feishu owner when a request is blocked or fails safety/upstream checks. */
export async function sendFeishuAlertCard(env, runtimeState, { requestUrl, decision, verdict, pathname, profile }) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.appId || !cfg.appSecret || !cfg.alertReceiveId) return;
  try {
    const token = await getFeishuTenantToken(env, runtimeState);
    if (!token) return;
    const imageKey =
      decision === "blocked" && !isMinorCsamVerdict(verdict, env)
        ? await uploadPreviewImageForCard(env, verdict, token, cfg)
        : "";
    const card = buildAlertCard({ env, requestUrl, decision, verdict, pathname, profile, imageKey });
    await sendFeishuCard(env, runtimeState, { card });
  } catch (err) {
    console.error("feishu_alert_err", String(err?.message || err));
  }
}

export async function handleFeishuOAuthStart(request, env) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.appId || !cfg.appSecret || !cfg.sessionSecret) {
    return new Response("Feishu app credentials not configured", { status: 503 });
  }
  const url = new URL(request.url);
  const existing = await verifyFeishuSessionCookie(request, env);
  if (existing) {
    return Response.redirect(`${url.origin}/panel`, 302);
  }
  const callbackOrigin = cfg.panelOrigin || url.origin;
  const redirectUri = `${callbackOrigin}/_guard/feishu/callback`;
  const nonce = crypto.randomUUID();
  const state = await signHmacToken(cfg.sessionSecret, {
    kind: "feishu_oauth_state",
    exp: Date.now() + 600_000,
    nonce,
  });
  const authUrl =
    `${cfg.feishuAuthBase}/open-apis/authen/v1/authorize` +
    `?client_id=${encodeURIComponent(cfg.appId)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&response_type=code` +
    `&state=${encodeURIComponent(state)}`;
  const isHttps = url.protocol === "https:" || callbackOrigin.startsWith("https://");
  return new Response(null, {
    status: 302,
    headers: {
      Location: authUrl,
      "Set-Cookie": buildCookieHeader(nonce, isHttps, 600, OAUTH_NONCE_COOKIE, "/_guard/feishu/callback"),
      "Cache-Control": "no-store",
    },
  });
}

export async function handleFeishuOAuthCallback(request, env) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.appId || !cfg.appSecret || !cfg.sessionSecret) {
    return new Response("Feishu app credentials not configured", { status: 503 });
  }
  const url = new URL(request.url);
  const code = url.searchParams.get("code") || "";
  const state = url.searchParams.get("state") || "";
  if (!code || !state) {
    return new Response("Missing code or state", { status: 400 });
  }
  const parsedState = await verifyHmacToken(cfg.sessionSecret, state);
  if (!parsedState || parsedState.kind !== "feishu_oauth_state" || !parsedState.nonce) {
    return new Response("Invalid or expired OAuth state", { status: 400 });
  }
  const cookies = parseCookies(request.headers.get("cookie") || "");
  const browserNonce = cookies[OAUTH_NONCE_COOKIE] || "";
  if (!(await timingSafeStrEqual(String(parsedState.nonce), String(browserNonce)))) {
    return new Response("OAuth state browser binding mismatch", { status: 400 });
  }

  const callbackOrigin = cfg.panelOrigin || url.origin;
  const redirectUri = `${callbackOrigin}/_guard/feishu/callback`;
  const tokenRes = await fetch(`${cfg.feishuApiBase}/open-apis/authen/v2/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code",
      client_id: cfg.appId,
      client_secret: cfg.appSecret,
      code,
      redirect_uri: redirectUri,
    }),
  });
  const tokenData = await tokenRes.json().catch(() => null);
  const userAccessToken = tokenData?.access_token || tokenData?.data?.access_token || "";
  if (!tokenRes.ok || !userAccessToken) {
    return new Response(
      `Feishu OAuth token exchange failed (${tokenRes.status}): ${JSON.stringify(tokenData)}`,
      { status: 502 },
    );
  }

  const userRes = await fetch(`${cfg.feishuApiBase}/open-apis/authen/v1/user_info`, {
    method: "GET",
    headers: { Authorization: `Bearer ${userAccessToken}` },
  });
  const userJson = await userRes.json().catch(() => null);
  const user = userJson?.data?.user_info || userJson?.data || {};
  const unionId = String(user.union_id || "").trim();
  const openId = String(user.open_id || "").trim();
  const tenantKey = String(user.tenant_key || "").trim();

  if (!isAuthorizedIdentity({ unionId, openId, tenantKey }, cfg)) {
    return new Response("Forbidden: unauthorized Feishu account", { status: 403 });
  }

  const sessToken = await signHmacToken(cfg.sessionSecret, {
    kind: "feishu_sess",
    unionId,
    openId,
    tenantKey,
    name: String(user.name || "Admin").slice(0, 60),
    exp: Date.now() + 7 * 86400_000,
  });

  const isHttps = url.protocol === "https:" || callbackOrigin.startsWith("https://");
  const respHeaders = new Headers({
    Location: `${url.origin}/panel`,
    "Cache-Control": "no-store",
  });
  respHeaders.append("Set-Cookie", buildCookieHeader(sessToken, isHttps, 7 * 86400, COOKIE_NAME, "/"));
  respHeaders.append("Set-Cookie", buildCookieHeader("", isHttps, 0, OAUTH_NONCE_COOKIE, "/_guard/feishu/callback"));
  return new Response(null, {
    status: 302,
    headers: respHeaders,
  });
}

export function handleFeishuLogout(request, env = {}) {
  const url = new URL(request.url);
  const cfg = parseFeishuConfig(env);
  const isHttps = url.protocol === "https:" || cfg.panelOrigin.startsWith("https://");
  return Response.json(
    { ok: true },
    {
      status: 200,
      headers: {
        "Set-Cookie": buildCookieHeader("", isHttps, 0),
        "Cache-Control": "no-store",
      },
    },
  );
}

function buildInfoCard({ title, template = "blue", markdown, imageKey = "", buttons = [] }) {
  const elements = [{ tag: "markdown", content: markdown }];
  if (imageKey) {
    elements.push({
      tag: "img",
      img_key: imageKey,
      alt: { tag: "plain_text", content: "复审参考图缩略图" },
      preview: true,
      scale_type: "fit_horizontal",
    });
  }
  if (buttons.length > 0) {
    elements.push({
      tag: "column_set",
      flex_mode: "none",
      horizontal_spacing: "8px",
      columns: buttons.map((b) => ({
        tag: "column",
        width: "auto",
        elements: [b],
      })),
    });
  }
  return {
    schema: "2.0",
    config: { wide_screen_mode: true },
    header: { template, title: { tag: "plain_text", content: title } },
    body: { elements },
  };
}

/** Upload raw image bytes to Feishu im/v1/images to embed a thumbnail inside interactive cards. */
async function uploadImageBytesToFeishu(imgBytes, mimeType, tenantToken, cfg) {
  if (!imgBytes || imgBytes.byteLength === 0 || !tenantToken) return "";
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 2500);
  try {
    const fd = new FormData();
    fd.append("image_type", "message");
    fd.append("image", new Blob([imgBytes], { type: mimeType || "image/jpeg" }), "preview.jpg");
    const res = await fetch(`${cfg.feishuApiBase}/open-apis/im/v1/images`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tenantToken}` },
      body: fd,
      signal: ac.signal,
    });
    const data = await res.json().catch(() => null);
    return data?.data?.image_key || "";
  } catch {
    return "";
  } finally {
    clearTimeout(timer);
  }
}

export async function sendFeishuReviewCard(
  env,
  runtimeState,
  {
    requestUrl = "",
    memoryImages = null,
    receiveId = "",
    receiveIdType = "",
    title = "🤖 AI-Guard 子代理复审报告",
    template = "indigo",
    markdown = "",
    imageUrl = "",
    imageSha = "",
    buttons = [],
  } = {},
) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.appId || !cfg.appSecret) return { ok: false, error: "feishu_not_configured" };
  const token = await getFeishuTenantToken(env, runtimeState);
  if (!token) return { ok: false, error: "feishu_token_failed" };

  let imageKey = "";
  if (imageSha) {
    const stored = await readAuditImage(env, memoryImages, imageSha).catch(() => null);
    if (stored?.bytes) {
      imageKey = await uploadImageBytesToFeishu(stored.bytes, stored.mimeType || "image/png", token, cfg);
    }
  }
  if (!imageKey && imageUrl && isSafePublicImageUrl(imageUrl, false)) {
    imageKey = await uploadPreviewImageForCard(env, { imageMeta: [{ source: "url", url: imageUrl }] }, token, cfg);
  }

  const cardButtons = Array.isArray(buttons)
    ? buttons
        .slice(0, 5)
        .map((b) => {
          const textLabel = String(b?.label || b?.text?.content || "操作").slice(0, 40);
          const btnType = ["primary", "danger", "default"].includes(b?.type) ? b.type : "default";
          if (b?.url) {
            return {
              tag: "button",
              type: btnType,
              text: { tag: "plain_text", content: textLabel },
              behaviors: [{ type: "open_url", default_url: String(b.url) }],
            };
          }
          if (b?.value && typeof b.value === "object") {
            return {
              tag: "button",
              type: btnType,
              text: { tag: "plain_text", content: textLabel },
              behaviors: [{ type: "callback", value: b.value }],
            };
          }
          return null;
        })
        .filter(Boolean)
    : [];

  if (!cardButtons.some((b) => b.behaviors?.[0]?.type === "open_url")) {
    cardButtons.unshift({
      tag: "button",
      type: "primary",
      text: { tag: "plain_text", content: "打开审核面板" },
      behaviors: [{ type: "open_url", default_url: getPanelEntryUrl(env, requestUrl) }],
    });
  }

  const card = buildInfoCard({
    title: String(title || "🤖 AI-Guard 子代理复审报告").slice(0, 120),
    template: ["blue", "red", "orange", "green", "indigo", "wathet", "grey"].includes(template) ? template : "indigo",
    markdown: String(markdown || "-"),
    imageKey,
    buttons: cardButtons,
  });

  const sent = await sendFeishuCard(env, runtimeState, {
    receiveId: receiveId || undefined,
    receiveIdType: receiveIdType || undefined,
    card,
  });
  return { ...sent, imageAttached: Boolean(imageKey) };
}

function formatLogListMarkdown(items, heading) {
  if (!items || items.length === 0) {
    return `${heading}\n\n暂无匹配的记录。`;
  }
  const lines = [heading];
  for (const r of items.slice(0, 5)) {
    const t = fmtChinaTime(r.ts).slice(5);
    const uid = r.pixelUser ? ` · \`${escapeFeishuCode(r.pixelUser, 64)}\`` : "";
    const txt = escapeFeishuMd(String(r.promptText || r.error || "").replace(/\s+/g, " "), 85);
    lines.push(
      `- **${escapeFeishuCode(r.decision, 32)}** \`${escapeFeishuCode(r.category || "-", 48)}\` (${r.score ?? 0})${uid} · \`${escapeFeishuCode(r.path, 80)}\` · ${r.latencyMs}ms · ${t}` +
        (txt ? `\n  > ${txt}` : ""),
    );
  }
  return lines.join("\n");
}

async function buildStatsCard(env, runtimeState, memoryLogs, requestUrl) {
  const res = await queryAuditLogs(env, memoryLogs, new URLSearchParams("limit=1"));
  const s = res?.summary || {};
  const chatMode = await getGatewaySetting(env, runtimeState, "chat_moderation", "active");
  const chatLogAll = (await getGatewaySetting(env, runtimeState, "chat_log_allowed", String(env?.CHAT_LOG_ALLOWED || "false").toLowerCase())) === "true";
  const allowRows = await listActiveAllowlist(env, runtimeState?.memoryAllowlist, 100);
  const panelUrl = getPanelEntryUrl(env, requestUrl);
  const md = [
    `**存储引擎**：\`${res?.source === "d1" ? "Cloudflare D1" : "Memory"}\`　｜　**近24小时事件**：\`${s.last24h ?? 0}\``,
    `**累计落库**：\`${s.total ?? 0}\`　｜　**拦截**：\`${s.blocked ?? 0}\`　｜　**降级/报错**：\`${s.special ?? 0}\``,
    `**对话审核**：\`${chatMode === "paused" ? "⏸️ 已暂停" : "🟢 运行中"}\`　｜　**200全量日志**：\`${chatLogAll ? "📝 已开启" : "🛡️ 仅异常"}\``,
    `**活跃加白项**：\`${allowRows.length}\`　｜　**隐私策略**：\`正常零留痕 · 敏感自动脱敏 · 3天销毁\``,
  ].join("\n");

  const toggleBtn =
    chatMode === "paused"
      ? {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "恢复对话审核" },
          behaviors: [{ type: "callback", value: { action: "set_chat_moderation", value: "active" } }],
        }
      : {
          tag: "button",
          type: "danger",
          text: { tag: "plain_text", content: "暂停对话审核" },
          behaviors: [{ type: "callback", value: { action: "set_chat_moderation", value: "paused" } }],
        };

  const logToggleBtn = {
    tag: "button",
    type: "default",
    text: { tag: "plain_text", content: chatLogAll ? "关闭200日志" : "开启200日志" },
    behaviors: [{ type: "callback", value: { action: "set_chat_log_allowed", value: chatLogAll ? "false" : "true" } }],
  };

  return buildInfoCard({
    title: "📊 AI-Guard 运行概览",
    template: "blue",
    markdown: md,
    buttons: [
      {
        tag: "button",
        type: "primary",
        text: { tag: "plain_text", content: "打开审核面板" },
        behaviors: [{ type: "open_url", default_url: panelUrl }],
      },
      {
        tag: "button",
        type: "default",
        text: { tag: "plain_text", content: "刷新概览" },
        behaviors: [{ type: "callback", value: { action: "refresh_stats" } }],
      },
      logToggleBtn,
      toggleBtn,
    ],
  });
}

async function processBotCommand(env, runtimeState, memoryLogs, requestUrl, { replyToMessageId, text }) {
  const cmd = String(text || "").trim();
  const lower = cmd.toLowerCase();
  const panelUrl = getPanelEntryUrl(env, requestUrl);

  if (!cmd || lower === "help" || cmd === "帮助" || cmd === "?" || cmd === "？" || cmd === "/help") {
    const card = buildInfoCard({
      title: "🛡️ AI-Guard 飞书助手指令",
      template: "indigo",
      markdown: [
        "发送以下关键词即可查询或控制审核网关：",
        "- **`统计`** / **`状态`**：查看近24小时审核概况与对话开关",
        "- **`拦截`**：查看最近 5 条违规拦截记录",
        "- **`失败`**：查看最近 5 条上游失败 / 降级记录",
        "- **`查 u24287`** 或 **`查 <关键词>`**：按 UID / 任务ID / 提示词检索日志",
        "- **`白名单`**：查看生效中的 30 天加白条目",
        "- **`暂停对话审核`** / **`开启对话审核`**：远程切换 `chat_strict` 开关（视频/生图审核保持运行）",
        "- **`开启200日志`** / **`关闭200日志`**：切换是否将正常放行的 200 对话记录写入 D1",
        "- **`阈值`** / **`封禁列表`**：查看当前动态审核阈值与封禁用户",
        "- **`封禁 u24287 [天数]`** / **`解封 u24287`**：在网关层封禁或解封指定 Pixel UID",
        "- **`面板`**：获取免登控制台快捷入口",
      ].join("\n"),
      buttons: [
        {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "打开审核面板" },
          behaviors: [{ type: "open_url", default_url: panelUrl }],
        },
        {
          tag: "button",
          type: "default",
          text: { tag: "plain_text", content: "查看运行概览" },
          behaviors: [{ type: "callback", value: { action: "query_cmd", cmd: "stats" } }],
        },
      ],
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "统计" || cmd === "状态" || lower === "stats" || lower === "/stats") {
    const card = await buildStatsCard(env, runtimeState, memoryLogs, requestUrl);
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "面板" || lower === "panel" || lower === "/panel") {
    const card = buildInfoCard({
      title: "🖥️ AI-Guard 审核日志控制台",
      template: "blue",
      markdown: `点击下方按钮即可通过飞书免登直接打开 **AI-Guard** 审核日志面板：\n\`${panelUrl}\``,
      buttons: [
        {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "免登打开面板" },
          behaviors: [{ type: "open_url", default_url: panelUrl }],
        },
      ],
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "拦截" || lower === "blocked" || lower === "/blocked" || cmd === "日志") {
    const res = await queryAuditLogs(env, memoryLogs, new URLSearchParams("decision=blocked&limit=5"));
    const card = buildInfoCard({
      title: "🚨 最近拦截记录",
      template: "red",
      markdown: formatLogListMarkdown(res?.items, `共命中 **${res?.filtered ?? 0}** 条拦截，最新 5 条如下：`),
      buttons: [
        {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "在面板中查看" },
          behaviors: [{ type: "open_url", default_url: panelUrl }],
        },
      ],
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "失败" || cmd === "报错" || lower === "errors" || lower === "/errors") {
    const res = await queryAuditLogs(env, memoryLogs, new URLSearchParams("decision=upstream_failed&limit=5"));
    const card = buildInfoCard({
      title: "⚠️ 最近上游失败记录",
      template: "orange",
      markdown: formatLogListMarkdown(res?.items, `共命中 **${res?.filtered ?? 0}** 条 \`upstream_failed\`：`),
      buttons: [
        {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "在面板中查看" },
          behaviors: [{ type: "open_url", default_url: panelUrl }],
        },
      ],
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "白名单" || cmd === "加白列表" || lower === "allowlist") {
    const list = await listActiveAllowlist(env, runtimeState?.memoryAllowlist, 10);
    const md = list.length
      ? list.map((x) => `- \`${x.prompt_hash.slice(0, 12)}\` [${x.profile}] ${x.sample_text || "(图片/内容)"}\n  过期：${fmtChinaTime(x.expires_at)}`).join("\n")
      : "当前暂无有效加白条目。";
    const card = buildInfoCard({ title: "✅ 生效中的 Prompt 白名单", template: "green", markdown: md });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "暂停对话审核" || cmd === "关闭对话审核") {
    await setGatewaySetting(env, runtimeState, "chat_moderation", "paused");
    const card = await buildStatsCard(env, runtimeState, memoryLogs, requestUrl);
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "开启对话审核" || cmd === "恢复对话审核") {
    await setGatewaySetting(env, runtimeState, "chat_moderation", "active");
    const card = await buildStatsCard(env, runtimeState, memoryLogs, requestUrl);
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "开启200日志" || cmd === "开启全量日志") {
    await setGatewaySetting(env, runtimeState, "chat_log_allowed", "true");
    const card = await buildStatsCard(env, runtimeState, memoryLogs, requestUrl);
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "关闭200日志" || cmd === "仅记录异常日志" || cmd === "关闭全量日志") {
    await setGatewaySetting(env, runtimeState, "chat_log_allowed", "false");
    const card = await buildStatsCard(env, runtimeState, memoryLogs, requestUrl);
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "阈值" || cmd === "严格度" || lower === "settings" || lower === "/settings") {
    const snap = await getEffectiveSettingsSnapshot(env, runtimeState);
    const c = snap.config;
    const md = [
      `- **通用拦截 (\`block_threshold\`)**：\`${c.block_threshold}\``,
      `- **未成年人红线 (\`strict_minor_threshold\`)**：\`${c.strict_minor_threshold}\` *(安全上限 0.58)*`,
      `- **NCII 脱衣/私密 (\`ncii_threshold\`)**：\`${c.ncii_threshold}\``,
      `- **防破限注入 (\`jailbreak_threshold\`)**：\`${c.jailbreak_threshold}\``,
      `- **版权 IP (\`copyright_threshold\`)**：\`${c.copyright_threshold}\``,
      `- **对话审核**：\`${c.chat_moderation}\`　｜　**200全量日志**：\`${c.chat_log_allowed ? "true" : "false"}\``,
    ].join("\n");
    const card = buildInfoCard({
      title: "🎚️ AI-Guard 动态审核阈值",
      template: "indigo",
      markdown: md,
      buttons: [
        {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "打开审核面板" },
          behaviors: [{ type: "open_url", default_url: panelUrl }],
        },
      ],
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  if (cmd === "封禁列表" || lower === "bans" || lower === "/bans") {
    const list = await listActiveBans(env, runtimeState, 15);
    const md = list.length
      ? list
          .map(
            (x) =>
              `- \`${x.entity_value}\` — ${x.reason || "违规拦截"} *(至 ${fmtChinaTime(x.expires_at)})*`,
          )
          .join("\n")
      : "当前暂无生效中的封禁用户。";
    const card = buildInfoCard({ title: "🚫 当前生效的边缘封禁名单", template: "red", markdown: md });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  const banMatch = cmd.match(/^(?:封禁|ban)\s+([a-z0-9_.@:-]{1,64})(?:\s+(\d{1,4})d?)?$/i);
  if (banMatch) {
    const uid = banMatch[1].toLowerCase();
    const etype = /^u\d+/i.test(uid) ? "pixel_user" : "user_id";
    const days = banMatch[2] ? Number(banMatch[2]) : 7;
    const entry = await upsertBlockedEntity(env, runtimeState, {
      entityType: etype,
      entityValue: uid,
      reason: "Feishu bot command ban",
      addedBy: "feishu_cmd",
      ttlDays: days,
    });
    if (!entry) {
      const card = buildInfoCard({ title: "❌ 封禁目标不合法", template: "red", markdown: `不允许封禁 \`${uid}\`（禁止封禁服务器 IP 或共享 Key）。` });
      await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
      return;
    }
    const card = buildInfoCard({
      title: `🚫 已封禁 ${uid}`,
      template: "red",
      markdown: `已将用户 \`${uid}\` (\`${etype}\`) 加入网关层 403 拦截名单，有效期 **${days} 天**（至 ${fmtChinaTime(entry?.expires_at)}）。`,
      buttons: [
        {
          tag: "button",
          type: "default",
          text: { tag: "plain_text", content: `立即解封 ${uid}` },
          behaviors: [{ type: "callback", value: { action: "unban_pixel_user", pixelUser: uid, entityType: etype } }],
        },
      ],
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  const unbanMatch = cmd.match(/^(?:解封|unban)\s+([a-z0-9_.@:-]{1,64})$/i);
  if (unbanMatch) {
    const uid = unbanMatch[1].toLowerCase();
    const etype = /^u\d+/i.test(uid) ? "pixel_user" : "user_id";
    await removeBlockedEntity(env, runtimeState, { entityType: etype, entityValue: uid });
    const card = buildInfoCard({
      title: `✅ 已解封 ${uid}`,
      template: "green",
      markdown: `已将用户 \`${uid}\` 从网关层封禁名单移除，可正常提交请求。`,
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  const searchMatch = cmd.match(/^(?:查|搜索|search|q)\s+(.+)$/i);
  const queryStr = searchMatch ? searchMatch[1].trim() : /^u\d+$/i.test(cmd) || /^task_/i.test(cmd) ? cmd : "";
  if (queryStr) {
    const res = await queryAuditLogs(env, memoryLogs, new URLSearchParams({ q: queryStr, limit: "5" }));
    const card = buildInfoCard({
      title: `🔍 检索：${queryStr}`,
      template: "wathet",
      markdown: formatLogListMarkdown(res?.items, `关键字 \`${queryStr}\` 命中 **${res?.filtered ?? 0}** 条：`),
      buttons: [
        {
          tag: "button",
          type: "primary",
          text: { tag: "plain_text", content: "打开完整面板" },
          behaviors: [{ type: "open_url", default_url: panelUrl }],
        },
      ],
    });
    await sendFeishuCard(env, runtimeState, { replyToMessageId, card });
    return;
  }

  await processBotCommand(env, runtimeState, memoryLogs, requestUrl, { replyToMessageId, text: "help" });
}

async function verifyFeishuSignatureHeader(request, rawText, encryptKey) {
  if (!encryptKey) return { ok: true };
  const ts = String(request.headers.get("x-lark-request-timestamp") || "").trim();
  const nonce = String(request.headers.get("x-lark-request-nonce") || "").trim();
  const sig = String(request.headers.get("x-lark-signature") || "").trim().toLowerCase();
  if (!ts || !nonce || !sig) {
    return { ok: false, reason: "Missing Feishu signature headers" };
  }
  const tsSec = Number(ts);
  if (!Number.isFinite(tsSec) || Math.abs(Math.floor(Date.now() / 1000) - tsSec) > 300) {
    return { ok: false, reason: "Stale Feishu request timestamp" };
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${ts}${nonce}${encryptKey}${rawText}`));
  const expected = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  if (!(await timingSafeStrEqual(expected, sig))) {
    return { ok: false, reason: "Invalid Feishu request signature" };
  }
  return { ok: true };
}

export async function handleFeishuWebhook(request, env, ctx, runtimeState, memoryLogs) {
  const cfg = parseFeishuConfig(env);
  if (!cfg.verificationToken) {
    return Response.json({ error: { message: "Feishu verification token not configured" } }, { status: 503 });
  }
  const cl = Number(request.headers.get("content-length") || 0);
  if (cl > FEISHU_WEBHOOK_MAX_BYTES) {
    return Response.json({ error: { message: "Webhook payload too large" } }, { status: 413 });
  }
  const readRes = await readBodyWithByteLimit(request, FEISHU_WEBHOOK_MAX_BYTES).catch(() => ({ bytes: null, exceeded: false }));
  if (readRes.exceeded) {
    return Response.json({ error: { message: "Webhook payload too large" } }, { status: 413 });
  }
  const rawText = readRes.bytes ? new TextDecoder("utf-8").decode(readRes.bytes) : "";
  if (cfg.encryptKey) {
    const sigCheck = await verifyFeishuSignatureHeader(request, rawText, cfg.encryptKey);
    if (!sigCheck.ok) {
      return Response.json({ error: { message: sigCheck.reason } }, { status: 401 });
    }
  }
  let body = null;
  try {
    body = rawText ? JSON.parse(rawText) : null;
  } catch {
    body = null;
  }
  if (!body || typeof body !== "object") {
    return Response.json({ error: { message: "Invalid JSON body" } }, { status: 400 });
  }

  const incomingToken = String(body.token || body?.header?.token || "").trim();
  if (!(await timingSafeStrEqual(cfg.verificationToken, incomingToken))) {
    return Response.json({ error: { message: "Invalid verification token" } }, { status: 401 });
  }

  if (body.type === "url_verification") {
    return Response.json({ challenge: body.challenge });
  }

  const eventType = String(body?.header?.event_type || "").trim();
  const eventId = String(body?.header?.event_id || "").trim();

  if (eventType === "card.action.trigger") {
    const op = body?.event?.operator || {};
    const operatorUnion = String(op.union_id || "").trim();
    const operatorOpen = String(op.open_id || "").trim();
    if (!isAuthorizedIdentity({ unionId: operatorUnion, openId: operatorOpen, tenantKey: body?.header?.tenant_key || "" }, cfg)) {
      return Response.json({ toast: { type: "error", content: "无操作权限" } });
    }
    const val = body?.event?.action?.value || {};
    const action = String(val.action || "").trim();

    const MUTATING_CARD_ACTIONS = new Set([
      "allowlist_prompt",
      "set_chat_moderation",
      "set_chat_log_allowed",
      "adjust_threshold",
      "ban_pixel_user",
      "ban_user",
      "unban_pixel_user",
      "unban_user",
    ]);
    if (eventId && MUTATING_CARD_ACTIONS.has(action)) {
      const claimed = await claimEventOnce(env, runtimeState, `card:${eventId}`);
      if (!claimed) {
        return Response.json({ toast: { type: "info", content: "该操作已处理，请勿重复提交" } });
      }
    }

    if (action === "allowlist_prompt" && val.promptHash) {
      await upsertPromptAllowlist(env, runtimeState?.memoryAllowlist, {
        promptHash: val.promptHash,
        profile: val.profile || "strict_media",
        sampleText: val.sample || "",
        note: "Feishu card allowlist",
        addedBy: operatorUnion || operatorOpen,
        ttlDays: 30,
      });
      const updatedCard = buildInfoCard({
        title: "✅ 已加白放行 (30天)",
        template: "green",
        markdown: `**原因/来源**：${val.summary || "-"}\n**摘要**：${val.sample || "-"}\n**Hash**：\`${String(val.promptHash).slice(0, 16)}\`\n*操作人已确认放行，后续同类提交将直接通过。*`,
        buttons: [
          {
            tag: "button",
            type: "primary",
            text: { tag: "plain_text", content: "打开审核面板" },
            behaviors: [{ type: "open_url", default_url: getPanelEntryUrl(env, request.url) }],
          },
        ],
      });
      return Response.json({
        toast: { type: "success", content: "已加白 30 天，同类内容将直接放行" },
        card: updatedCard,
      });
    }

    if (action === "set_chat_moderation") {
      const nextVal = val.value === "paused" ? "paused" : "active";
      await setGatewaySetting(env, runtimeState, "chat_moderation", nextVal);
      const updatedCard = await buildStatsCard(env, runtimeState, memoryLogs, request.url);
      return Response.json({
        toast: {
          type: "success",
          content: nextVal === "paused" ? "已暂停对话审核（视频/生图仍开启）" : "已恢复对话审核",
        },
        card: updatedCard,
      });
    }

    if (action === "set_chat_log_allowed") {
      const nextVal = val.value === "true" ? "true" : "false";
      await setGatewaySetting(env, runtimeState, "chat_log_allowed", nextVal);
      const updatedCard = await buildStatsCard(env, runtimeState, memoryLogs, request.url);
      return Response.json({
        toast: {
          type: "success",
          content: nextVal === "true" ? "已开启 200 对话全量日志写入 D1" : "已切回仅记录拦截/异常日志",
        },
        card: updatedCard,
      });
    }

    if (action === "adjust_threshold" && val.key) {
      const check = validateDynamicSettingUpdate(val.key, val.value);
      if (!check.ok) {
        return Response.json({ toast: { type: "error", content: check.error } });
      }
      await setGatewaySetting(env, runtimeState, check.key, check.value);
      const updatedCard = buildInfoCard({
        title: `🎚️ 已更新 ${check.label}`,
        template: "green",
        markdown: `**配置项**：\`${check.key}\`\n**新值**：\`${check.value}\`${val.reason ? `\n**说明**：${val.reason}` : ""}\n*已写入 D1 并即时生效（免重新部署）。*`,
        buttons: [
          {
            tag: "button",
            type: "primary",
            text: { tag: "plain_text", content: "打开审核面板" },
            behaviors: [{ type: "open_url", default_url: getPanelEntryUrl(env, request.url) }],
          },
        ],
      });
      return Response.json({
        toast: { type: "success", content: `已更新 ${check.label} → ${check.value}` },
        card: updatedCard,
      });
    }

    if ((action === "ban_pixel_user" || action === "ban_user") && (val.pixelUser || val.userId || val.entityValue)) {
      const targetVal = String(val.pixelUser || val.userId || val.entityValue).trim();
      const targetType = String(val.entityType || (/^u\d+/i.test(targetVal) ? "pixel_user" : "user_id")).trim();
      const ttlDays = Math.max(1, Math.min(3650, Number(val.ttlDays || 7)));
      const entry = await upsertBlockedEntity(env, runtimeState, {
        entityType: targetType,
        entityValue: targetVal,
        reason: val.reason || "Feishu review card ban",
        addedBy: operatorUnion || operatorOpen,
        ttlDays,
      });
      if (!entry) {
        return Response.json({ toast: { type: "error", content: `无效或受保护的用户目标: ${targetVal}` } });
      }
      const updatedCard = buildInfoCard({
        title: `🚫 已封禁用户 ${entry.entity_value}`,
        template: "red",
        markdown: `**用户**：\`${entry.entity_value}\` (\`${entry.entity_type}\`)\n**有效期**：\`${ttlDays} 天\`（至 ${fmtChinaTime(entry.expires_at)}）\n**原因**：${entry.reason || "-"}\n*网关将在前置阶段直接返回 HTTP 403，不再消耗上游额度。*`,
        buttons: [
          {
            tag: "button",
            type: "default",
            text: { tag: "plain_text", content: `解封 ${entry.entity_value}` },
            behaviors: [
              {
                type: "callback",
                value: { action: "unban_pixel_user", pixelUser: entry.entity_value, entityType: entry.entity_type },
              },
            ],
          },
          {
            tag: "button",
            type: "primary",
            text: { tag: "plain_text", content: "打开审核面板" },
            behaviors: [{ type: "open_url", default_url: getPanelEntryUrl(env, request.url) }],
          },
        ],
      });
      return Response.json({
        toast: { type: "success", content: `已封禁 ${entry.entity_value} (${ttlDays}天)` },
        card: updatedCard,
      });
    }

    if ((action === "unban_pixel_user" || action === "unban_user") && (val.pixelUser || val.userId || val.entityValue)) {
      const targetVal = String(val.pixelUser || val.userId || val.entityValue).trim();
      const targetType = String(val.entityType || (/^u\d+/i.test(targetVal) ? "pixel_user" : "user_id")).trim();
      const ok = await removeBlockedEntity(env, runtimeState, { entityType: targetType, entityValue: targetVal });
      if (!ok) {
        return Response.json({ toast: { type: "error", content: `无效的用户目标: ${targetVal}` } });
      }
      const updatedCard = buildInfoCard({
        title: `✅ 已解封用户 ${targetVal.toLowerCase()}`,
        template: "green",
        markdown: `已解除 \`${targetVal.toLowerCase()}\` 的网关层封禁，后续提交恢复正常审核。`,
        buttons: [
          {
            tag: "button",
            type: "primary",
            text: { tag: "plain_text", content: "打开审核面板" },
            behaviors: [{ type: "open_url", default_url: getPanelEntryUrl(env, request.url) }],
          },
        ],
      });
      return Response.json({
        toast: { type: "success", content: `已解封 ${targetVal.toLowerCase()}` },
        card: updatedCard,
      });
    }

    if (action === "dismiss_review") {
      const updatedCard = buildInfoCard({
        title: "☑️ 已完成复审确认（维持现状）",
        template: "grey",
        markdown: `${val.summary ? `**记录**：${val.summary}\n` : ""}操作人已确认暂不调整策略或封禁用户。`,
        buttons: [
          {
            tag: "button",
            type: "primary",
            text: { tag: "plain_text", content: "打开审核面板" },
            behaviors: [{ type: "open_url", default_url: getPanelEntryUrl(env, request.url) }],
          },
        ],
      });
      return Response.json({
        toast: { type: "info", content: "已标记复审完成（无策略变更）" },
        card: updatedCard,
      });
    }

    if (action === "refresh_stats") {
      const updatedCard = await buildStatsCard(env, runtimeState, memoryLogs, request.url);
      return Response.json({
        toast: { type: "info", content: "统计已刷新" },
        card: updatedCard,
      });
    }

    const resolveSafeCardTarget = (chatId) => {
      if (chatId && cfg.allowedChatIds.includes(chatId)) {
        return { receiveId: chatId, receiveIdType: "chat_id" };
      }
      if (operatorOpen) return { receiveId: operatorOpen, receiveIdType: "open_id" };
      if (operatorUnion) return { receiveId: operatorUnion, receiveIdType: "union_id" };
      return { receiveId: undefined, receiveIdType: undefined };
    };

    if (action === "query_related") {
      const q = String(val.query || "").trim();
      const chatId = String(body?.event?.context?.open_chat_id || "");
      const target = resolveSafeCardTarget(chatId);
      const work = (async () => {
        const res = await queryAuditLogs(env, memoryLogs, new URLSearchParams({ q, limit: "5" }));
        const card = buildInfoCard({
          title: `🔍 关联记录：${escapeFeishuCode(q, 80)}`,
          template: "wathet",
          markdown: formatLogListMarkdown(res?.items, `命中 **${res?.filtered ?? 0}** 条，最新 5 条：`),
          buttons: [
            {
              tag: "button",
              type: "primary",
              text: { tag: "plain_text", content: "在面板中查看" },
              behaviors: [{ type: "open_url", default_url: getPanelEntryUrl(env, request.url) }],
            },
          ],
        });
        await sendFeishuCard(env, runtimeState, {
          receiveId: target.receiveId,
          receiveIdType: target.receiveIdType,
          card,
        });
      })();
      if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(work);
      else await work;
      return Response.json({ toast: { type: "info", content: `已推送 ${q} 关联记录` } });
    }

    if (action === "query_cmd") {
      const chatId = String(body?.event?.context?.open_chat_id || "");
      const target = resolveSafeCardTarget(chatId);
      const workChat = (async () => {
        const card = await buildStatsCard(env, runtimeState, memoryLogs, request.url);
        await sendFeishuCard(env, runtimeState, {
          receiveId: target.receiveId,
          receiveIdType: target.receiveIdType,
          card,
        });
      })().catch(() => {});
      if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(workChat);
      else await workChat;
      return Response.json({ toast: { type: "info", content: "已推送运行概览" } });
    }

    return Response.json({ toast: { type: "info", content: "ok" } });
  }

  if (eventType === "im.message.receive_v1") {
    const sender = body?.event?.sender || {};
    if (String(sender.sender_type || "") === "app") {
      return Response.json({ ok: true, ignored: "app" });
    }
    const senderIds = sender.sender_id || {};
    if (
      !isAuthorizedIdentity(
        { unionId: senderIds.union_id || "", openId: senderIds.open_id || "", tenantKey: body?.header?.tenant_key || "" },
        cfg,
      )
    ) {
      return Response.json({ ok: true, ignored: "unauthorized_sender" });
    }

    const claimed = await claimEventOnce(env, runtimeState, eventId);
    if (!claimed) return Response.json({ ok: true, dedup: true });

    const msg = body?.event?.message || {};
    let parsedText = "";
    try {
      const c = JSON.parse(msg.content || "{}");
      parsedText = String(c?.text || "");
    } catch {
      parsedText = "";
    }
    parsedText = parsedText.replace(/@_user_\d+\s*/g, "").trim();

    const task = processBotCommand(env, runtimeState, memoryLogs, request.url, {
      replyToMessageId: String(msg.message_id || ""),
      text: parsedText,
    }).catch((err) => {
      console.error("feishu_bot_cmd_err", String(err?.message || err));
    });
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
    else await task;

    return Response.json({ ok: true });
  }

  return Response.json({ ok: true, ignored: eventType || "unknown" });
}
