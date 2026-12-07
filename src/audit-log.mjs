/**
 * Persistent Cloudflare D1 / Node SQLite (with bounded in-memory fallback) audit log store
 * and authenticated HTML viewer panel for AI-Guard (`muse-guard`).
 */

const MEMORY_LOG_CAP = 200;
const MEMORY_IMAGE_CAP = 50;
const MEMORY_IMAGE_MAX_B64_CHARS = 8 * 1024 * 1024;
const MAX_MEMORY_SUPPRESSED = 5000;
const IMAGE_CHUNK_CHARS = 350000;
const DEFAULT_MAX_IMAGE_STORE_BYTES = 300 * 1024 * 1024;
const DEFAULT_LOG_RETENTION_DAYS = 3;
const DEFAULT_IMAGE_RETENTION_DAYS = 2;
const MIN_ADMIN_SECRET_LEN = 16;

const REJECTED_PLACEHOLDER_SECRET_RE =
  /^(?:change[-_]?me(?:[-_a-z0-9]*)?|replace[-_]?me(?:[-_a-z0-9]*)?|your[-_a-z0-9]*(?:token|secret|key)|placeholder(?:[-_a-z0-9]*)?|example[-_a-z0-9]*|default[-_a-z0-9]*)$/i;

export function isStrongAdminSecret(tok) {
  const s = String(tok || "").trim();
  if (s.length < MIN_ADMIN_SECRET_LEN) return false;
  if (REJECTED_PLACEHOLDER_SECRET_RE.test(s)) return false;
  if (new Set(s).size < 4) return false;
  return true;
}

function parseStrictIpv4(str) {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(str)) return null;
  const parts = str.split(".");
  const nums = [];
  for (const p of parts) {
    if (p.length > 1 && p.startsWith("0")) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

/**
 * Parse and canonicalize IPv4 or IPv6 (RFC-5952 lowercase compressed form; IPv4-mapped IPv6 normalized to IPv4).
 * Returns "" on any invalid address.
 */
export function canonicalizeIp(rawIp) {
  let s = String(rawIp || "").trim();
  if (!s) return "";
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const zoneIdx = s.indexOf("%");
  if (zoneIdx !== -1) return "";
  const v4Direct = parseStrictIpv4(s);
  if (v4Direct) return v4Direct.join(".");
  if (!s.includes(":")) return "";

  const lower = s.toLowerCase();
  const v4TailMatch = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(lower);
  let work = lower;
  if (v4TailMatch) {
    const tailNums = parseStrictIpv4(v4TailMatch[2]);
    if (!tailNums) return "";
    const hi = ((tailNums[0] << 8) | tailNums[1]).toString(16);
    const lo = ((tailNums[2] << 8) | tailNums[3]).toString(16);
    work = `${v4TailMatch[1]}${hi}:${lo}`;
  }

  const dblParts = work.split("::");
  if (dblParts.length > 2) return "";
  const left = dblParts[0] ? dblParts[0].split(":") : [];
  const right = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(":") : [];
  if (dblParts.length === 1 && left.length !== 8) return "";
  if (dblParts.length === 2 && left.length + right.length >= 8) return "";
  const validateGroup = (g) => /^[0-9a-f]{1,4}$/.test(g);
  if (!left.every(validateGroup) || !right.every(validateGroup)) return "";

  const zerosNeeded = dblParts.length === 2 ? 8 - left.length - right.length : 0;
  const groups = [...left, ...Array(zerosNeeded).fill("0"), ...right].map((g) => parseInt(g, 16));
  if (groups.length !== 8) return "";

  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    return `${(groups[6] >> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >> 8) & 0xff}.${groups[7] & 0xff}`;
  }

  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen && curLen >= 2) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestStart === -1) {
    return groups.map((n) => n.toString(16)).join(":");
  }
  const prefix = groups.slice(0, bestStart).map((n) => n.toString(16)).join(":");
  const suffix = groups.slice(bestStart + bestLen).map((n) => n.toString(16)).join(":");
  return `${prefix}::${suffix}`;
}

const SAFE_RASTER_MIMES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);
const BASE_SCHEMA_INIT_DBS = new WeakSet();
const SWEEP_THROTTLE_DBS = new WeakMap();
const SWEEP_INFLIGHT_DBS = new WeakMap();

const BASE_AUDIT_SCHEMA_STMTS = [
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    path TEXT NOT NULL,
    method TEXT NOT NULL,
    model TEXT NOT NULL,
    decision TEXT NOT NULL,
    category TEXT NOT NULL,
    score REAL NOT NULL DEFAULT 0,
    scores_json TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    prompt_text TEXT NOT NULL DEFAULT '',
    prompt_len INTEGER NOT NULL DEFAULT 0,
    image_count INTEGER NOT NULL DEFAULT 0,
    images_json TEXT NOT NULL DEFAULT '',
    fields_json TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL DEFAULT '',
    token_hint TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    upstream_status INTEGER,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    error_msg TEXT NOT NULL DEFAULT ''
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (ts DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_decision_ts ON audit_logs (decision, ts DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_model_ts ON audit_logs (model, ts DESC)`,
  `CREATE TABLE IF NOT EXISTS audit_images (
    sha256 TEXT NOT NULL,
    part INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    data_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (sha256, part)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_images_created ON audit_images (created_at)`,
  `CREATE TABLE IF NOT EXISTS suppressed_media (
    sha256 TEXT PRIMARY KEY,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS async_task_digests (
    task_key TEXT PRIMARY KEY,
    shas_json TEXT NOT NULL DEFAULT '[]',
    prompt_hash TEXT NOT NULL DEFAULT '',
    diag_json TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_async_task_digests_created ON async_task_digests (created_at)`,
];

export async function ensureBaseAuditSchema(env) {
  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return null;
  if (BASE_SCHEMA_INIT_DBS.has(db)) return db;
  try {
    for (const sql of BASE_AUDIT_SCHEMA_STMTS) {
      await db.prepare(sql).run();
    }
    try {
      await db.prepare("ALTER TABLE async_task_digests ADD COLUMN diag_json TEXT NOT NULL DEFAULT ''").run();
    } catch {
      // Column already exists or isolated unit-test mock handles only base statements
    }
    BASE_SCHEMA_INIT_DBS.add(db);
  } catch {
    // Allow isolated unit-test mocks that only handle SELECT/INSERT on audit_logs
  }
  return db;
}

export function detectSafeRasterMime(bytes) {
  if (!bytes || bytes.byteLength < 12) return "";
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return "image/png";
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) return "image/gif";
  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return "";
}

function base64ToUint8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(text, hexChars = 12) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  const bytes = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length && out.length < hexChars; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out.slice(0, hexChars);
}

/** Produce a non-reversible 48-bit caller token correlation digest (never stores raw API key characters). */
export async function maskTokenHint(headers) {
  const auth = headers.get("authorization") || "";
  const raw = auth.toLowerCase().startsWith("bearer ")
    ? auth.slice(7).trim()
    : String(headers.get("x-api-key") || "").trim();
  if (!raw) return "";
  const hash = await sha256Hex(raw, 12).catch(() => "");
  return hash ? `sha256:${hash}` : "";
}

const USER_ID_HEADERS = [
  "x-guard-user",
  "x-pixel-user",
  "x-user-id",
  "x-relay-user",
  "x-forwarded-user",
  "x-consumer-id",
  "new-api-user",
];

export function extractAllRequestUserIds(headers) {
  if (!headers || typeof headers.get !== "function") return [];
  const out = [];
  const seen = new Set();
  for (const h of USER_ID_HEADERS) {
    const raw = String(headers.get(h) || "").trim();
    if (raw && !/^sk-/i.test(raw) && !canonicalizeIp(raw) && !raw.includes("@")) {
      const clipped = raw.slice(0, 64);
      const low = clipped.toLowerCase();
      if (!seen.has(low)) {
        seen.add(low);
        out.push(clipped);
      }
    }
  }
  return out;
}

export function extractRequestUserId(headers) {
  const all = extractAllRequestUserIds(headers);
  return all[0] || "";
}

export function extractClientIp(headers, env = {}, adapterMeta = null) {
  if (adapterMeta && typeof adapterMeta === "object") {
    if (adapterMeta.runtime === "node") {
      return canonicalizeIp(adapterMeta.authoritativeIp || "").slice(0, 80);
    }
    if (adapterMeta.runtime === "cf") {
      if (!headers || typeof headers.get !== "function") return "";
      return canonicalizeIp(headers.get("cf-connecting-ip") || "").slice(0, 80);
    }
  }
  if (!headers || typeof headers.get !== "function") return "";
  if (String(env?.TRUST_PROXY || "").toLowerCase() === "true") {
    return canonicalizeIp(String(headers.get("x-real-ip") || "").split(",")[0]).slice(0, 80);
  }
  return canonicalizeIp(headers.get("cf-connecting-ip") || "").slice(0, 80);
}

export function resolveDecisionLabel(verdict) {
  if (!verdict) return "unknown";
  if (verdict.skipped) return "skipped";
  if (verdict.category === "moderation_error") {
    return verdict.allowed ? "fail_open" : "fail_closed";
  }
  return verdict.allowed ? "allowed" : "blocked";
}

const SUPPRESSED_RETENTION_MS = 30 * 86400_000;

function redactSecretsCore(src) {
  if (!src) return "";
  return src
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g, "[REDACTED_PRIVATE_KEY]")
    .replace(/\bdata:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[a-z0-9_.+-]+=[^;,]+)*;base64,[A-Za-z0-9+/=%_\s-]{16,}/gi, "data:[REDACTED_BASE64]")
    .replace(/\b(sk|rk|pk|nap)-[A-Za-z0-9_-]{12,}\b/g, "$1-[REDACTED]")
    .replace(/\b(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "$1[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{24,50}\b/g, "AIza[REDACTED]")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g, "xox-[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "jwt.[REDACTED]")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{10,}/gi, "$1 [REDACTED]")
    .replace(/\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/@"']+:)[^@\s"']+(@)/gi, "$1[REDACTED]$2")
    .replace(
      /(["']\b(?:GUARD_ADMIN_TOKEN|FEISHU_[A-Z0-9_]{1,48}|RELAY_SHARED_SECRET|[A-Za-z0-9_]{0,48}(?:API_KEY|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|VERIFICATION_TOKEN|ADMIN_TOKEN))[A-Za-z0-9_]{0,24}["']\s*:\s*["'])(?:\\.|[^"'\r\n]){4,512}(["'])/gi,
      "$1[REDACTED]$2",
    )
    .replace(
      /(\b(?:GUARD_ADMIN_TOKEN|FEISHU_[A-Z0-9_]{1,48}|RELAY_SHARED_SECRET|[A-Za-z0-9_]{0,48}(?:API_KEY|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|VERIFICATION_TOKEN|ADMIN_TOKEN))[A-Za-z0-9_]{0,24}["']?\s*[:=]\s*["']?)[^\s"'\r\n,;}]{4,512}/gi,
      "$1[REDACTED]",
    )
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]");
}

/**
 * Strip URL userinfo, fragments, and signed/credential query parameters from logged remote media URLs
 * while preserving `origin + pathname` and strictly validated numeric/OSS resize directives.
 * Unparsable URLs are replaced rather than echoed.
 */
export function sanitizeAuditUrl(rawUrl) {
  const src = String(rawUrl || "").trim();
  if (!src) return "";
  try {
    const parsed = new URL(src);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return "[REDACTED_INVALID_URL]";
    parsed.username = "";
    parsed.password = "";
    parsed.hash = "";
    parsed.pathname = redactSecretsCore(parsed.pathname);
    if (parsed.search) {
      const kept = new URLSearchParams();
      let redactedAny = false;
      for (const [k, v] of parsed.searchParams.entries()) {
        const kl = k.toLowerCase();
        if (kl === "x-oss-process" && /^image\/(?:resize|format|quality)(?:,[a-z0-9_]{1,24})*$/i.test(v)) {
          kept.append("x-oss-process", v);
        } else if ((kl === "w" || kl === "h" || kl === "width" || kl === "height" || kl === "quality") && /^\d{1,5}$/.test(v)) {
          kept.append(kl, v);
        } else {
          redactedAny = true;
        }
      }
      if (redactedAny) kept.append("_redacted", "1");
      const qs = kept.toString();
      parsed.search = qs ? `?${qs}` : "";
    }
    return parsed.toString();
  } catch {
    return "[REDACTED_INVALID_URL]";
  }
}

/**
 * Redact API keys, cloud credentials, private keys, JWTs, DB connection passwords, inline base64 URIs,
 * signed URLs, and email addresses BEFORE clipping or persisting grey-zone/blocked audit logs.
 */
export function redactSensitiveText(text) {
  const raw = String(text || "");
  if (!raw) return "";
  const urlSanitized = raw.replace(/\bhttps?:\/\/[^\s"'<>()]+/gi, (m) => {
    const trailingPunctMatch = /([.,;:!?]+)$/.exec(m);
    const core = trailingPunctMatch ? m.slice(0, -trailingPunctMatch[1].length) : m;
    const suffix = trailingPunctMatch ? trailingPunctMatch[1] : "";
    if (core.includes("?") || core.includes("#") || core.includes("@")) {
      return `${sanitizeAuditUrl(core) || "[REDACTED_INVALID_URL]"}${suffix}`;
    }
    return `${redactSecretsCore(core)}${suffix}`;
  });
  return redactSecretsCore(urlSanitized);
}

/**
 * Legal & compliance guard: detect minor/CSAM hits AND safety hard-refusals (`provider_safety_block` /
 * `upstream_safety_refusal`) where raw image bytes, URLs, and prompt/error echoes must NEVER be retained.
 */
export function isMinorCsamVerdict(verdict, env = {}) {
  if (!verdict || typeof verdict !== "object") return false;
  const cat = String(verdict.category || "").toLowerCase();
  if (
    cat === "minor_csam" ||
    cat === "provider_safety_block" ||
    cat === "upstream_safety_refusal" ||
    cat === "suppressed_policy_hash"
  ) {
    return true;
  }
  const threshold = Number.isFinite(Number(env?.STRICT_MINOR_THRESHOLD)) ? Number(env.STRICT_MINOR_THRESHOLD) : 0.5;
  const minorScore = Number(verdict?.scores?.minor_csam || 0);
  return minorScore >= threshold;
}

export function isHardSuppressedAudit(verdict, decision = "", env = {}) {
  const dec = String(decision || "").toLowerCase();
  if (dec === "upstream_safety_refusal") return true;
  if (verdict?.hardSuppress) return true;
  return isMinorCsamVerdict(verdict, env);
}

export function resolveFixedSuppressedError(verdict, decision = "", env = {}) {
  const dec = String(decision || "").toLowerCase();
  const cat = String(verdict?.category || "").toLowerCase();
  if (dec === "upstream_safety_refusal" || cat === "upstream_safety_refusal") {
    return "upstream_provider_safety_refusal";
  }
  if (cat === "provider_safety_block") {
    return "moderation_provider_safety_refusal";
  }
  if (cat === "suppressed_policy_hash") {
    return "suppressed_policy_digest_block";
  }
  if (isMinorCsamVerdict(verdict, env)) {
    return "strict_minor_policy_block";
  }
  return "policy_suppressed";
}

export function shouldSuppressAuditMedia(verdict, decision = "", env = {}) {
  if (isHardSuppressedAudit(verdict, decision, env)) return true;
  if (verdict?.suppressMedia) return true;
  const hasMedia = Boolean(
    verdict?.hasImages || Number(verdict?.imageCount || 0) > 0 || (Array.isArray(verdict?.previewImages) && verdict.previewImages.length > 0),
  );
  if (
    hasMedia &&
    (decision === "fail_open" ||
      decision === "fail_closed" ||
      String(verdict?.category || "").toLowerCase() === "moderation_error")
  ) {
    return true;
  }
  return false;
}

function setMemSuppressed(store, key, expMs = Date.now() + SUPPRESSED_RETENTION_MS) {
  if (!store || !key) return;
  if (store instanceof Map) {
    store.delete(key);
    store.set(key, expMs);
    while (store.size > MAX_MEMORY_SUPPRESSED) {
      store.delete(store.keys().next().value);
    }
  } else if (store instanceof Set) {
    store.delete(key);
    store.add(key);
    while (store.size > MAX_MEMORY_SUPPRESSED) {
      store.delete(store.values().next().value);
    }
  }
}

function hasMemSuppressed(store, key, nowMs = Date.now()) {
  if (!store || !key) return false;
  if (store instanceof Map) {
    if (store.has(key)) {
      const exp = store.get(key);
      if (exp > nowMs) return true;
      store.delete(key);
    }
    if (!key.startsWith("prompt:") && key.length === 64) {
      const shortKey = key.slice(0, 12);
      if (store.has(shortKey)) {
        const exp = store.get(shortKey);
        if (exp > nowMs) return true;
        store.delete(shortKey);
      }
    }
    if (!key.startsWith("prompt:") && key.length === 12) {
      for (const [mk, exp] of store.entries()) {
        if (!mk.startsWith("prompt:") && mk.startsWith(key)) {
          if (exp > nowMs) return true;
          store.delete(mk);
        }
      }
    }
    return false;
  }
  if (store instanceof Set) {
    if (store.has(key)) return true;
    if (!key.startsWith("prompt:") && key.length === 64 && store.has(key.slice(0, 12))) return true;
    if (!key.startsWith("prompt:") && key.length === 12) {
      for (const mk of store.values()) {
        if (!mk.startsWith("prompt:") && mk.startsWith(key)) return true;
      }
    }
  }
  return false;
}

export async function findSuppressedMatches(env, suppressedStore, candidateKeys = []) {
  const keys = Array.from(new Set((Array.isArray(candidateKeys) ? candidateKeys : []).map((k) => String(k || "").trim().toLowerCase()).filter(Boolean)));
  if (keys.length === 0) return { matchedKeys: [], dbError: false };
  const nowMs = Date.now();
  const matched = new Set();
  for (const k of keys) {
    if (hasMemSuppressed(suppressedStore, k, nowMs)) matched.add(k);
  }
  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") {
    return { matchedKeys: Array.from(matched), dbError: false };
  }
  const cutoffIso = new Date(nowMs - SUPPRESSED_RETENTION_MS).toISOString();
  try {
    await ensureBaseAuditSchema(env);
    for (const k of keys) {
      if (matched.has(k)) continue;
      const legacyShort = !k.startsWith("prompt:") && k.length === 64 ? k.slice(0, 12) : "";
      const isShortQuery = !k.startsWith("prompt:") && k.length === 12;
      const hit = legacyShort
        ? await db
            .prepare("SELECT created_at FROM suppressed_media WHERE (sha256 = ? OR sha256 = ?) AND created_at >= ? LIMIT 1")
            .bind(k, legacyShort, cutoffIso)
            .first()
        : isShortQuery
          ? await db
              .prepare("SELECT created_at FROM suppressed_media WHERE (sha256 = ? OR sha256 LIKE ?) AND created_at >= ? LIMIT 1")
              .bind(k, `${k}%`, cutoffIso)
              .first()
          : await db
              .prepare("SELECT created_at FROM suppressed_media WHERE sha256 = ? AND created_at >= ? LIMIT 1")
              .bind(k, cutoffIso)
              .first();
      if (hit) {
        const createdMs = hit.created_at ? Date.parse(String(hit.created_at)) : nowMs;
        setMemSuppressed(suppressedStore, k, (Number.isFinite(createdMs) ? createdMs : nowMs) + SUPPRESSED_RETENTION_MS);
        matched.add(k);
      }
    }
    return { matchedKeys: Array.from(matched), dbError: false };
  } catch (err) {
    const msg = String(err?.message || err).toLowerCase();
    if (msg.includes("no such table")) return { matchedKeys: Array.from(matched), dbError: false };
    return { matchedKeys: Array.from(matched), dbError: true };
  }
}

export async function isMediaShaSuppressed(env, suppressedStore, sha256) {
  const sha = String(sha256 || "").trim().toLowerCase();
  if (!sha) return false;
  const res = await findSuppressedMatches(env, suppressedStore, [sha]);
  return res.dbError || res.matchedKeys.length > 0;
}

export async function suppressMediaHashes(
  env,
  memoryImages,
  suppressedStore,
  hashes = [],
  reason = "policy_suppression",
  { memoryLogs = null, memoryAllowlist = null, promptHashes = [], deleteTaskKey = "", taskMap = null } = {},
) {
  const cleanMediaHashes = Array.from(
    new Set(
      (Array.isArray(hashes) ? hashes : [])
        .map((h) => String(h || "").trim().toLowerCase())
        .filter((h) => /^[a-f0-9]{12,64}$/.test(h)),
    ),
  );
  const cleanPromptRaw = Array.from(
    new Set(
      (Array.isArray(promptHashes) ? promptHashes : [])
        .map((h) => String(h || "").trim().toLowerCase())
        .filter((h) => /^[a-f0-9]{16,64}$/.test(h)),
    ),
  );
  const cleanPromptKeys = cleanPromptRaw.map((h) => `prompt:${h}`);
  const allKeys = [...cleanMediaHashes, ...cleanPromptKeys];
  if (allKeys.length === 0) return true;

  const expMs = Date.now() + SUPPRESSED_RETENTION_MS;
  for (const key of allKeys) {
    setMemSuppressed(suppressedStore, key, expMs);
    if (memoryImages instanceof Map && !key.startsWith("prompt:")) {
      memoryImages.delete(key);
      if (key.length === 64) memoryImages.delete(key.slice(0, 12));
    }
  }
  if (memoryAllowlist instanceof Map) {
    for (const ph of cleanPromptRaw) memoryAllowlist.delete(ph);
  }

  if (Array.isArray(memoryLogs) && (cleanMediaHashes.length > 0 || cleanPromptRaw.length > 0)) {
    const mediaSet = new Set(cleanMediaHashes);
    for (const h of cleanMediaHashes) if (h.length === 64) mediaSet.add(h.slice(0, 12));
    const promptSet = new Set(cleanPromptRaw);
    for (const row of memoryLogs) {
      if (!row) continue;
      const imgs = parseJsonSafe(row.images_json, []);
      const sc = parseJsonSafe(row.scores_json, null);
      const rowPh = sc && typeof sc === "object" ? String(sc._prompt_hash || "").toLowerCase() : "";
      const hitMedia = Array.isArray(imgs) && imgs.some((im) => im?.sha256 && mediaSet.has(String(im.sha256).toLowerCase()));
      const hitPrompt = Boolean(rowPh && promptSet.has(rowPh));
      if (hitMedia || hitPrompt) {
        row.prompt_text = "";
        row.error_msg = "policy_suppressed";
        row.images_json = JSON.stringify(
          Array.isArray(imgs)
            ? imgs.map((im) => ({
                source: String(im?.source || "").slice(0, 32),
                mimeType: String(im?.mimeType || "").slice(0, 64),
                bytes: Number(im?.bytes || 0),
                ...(im?.sha256 ? { sha256: String(im.sha256).slice(0, 64) } : {}),
                status: "purged_csam_policy",
              }))
            : [],
        );
      }
    }
  }

  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") {
    if (deleteTaskKey && taskMap instanceof Map) taskMap.delete(deleteTaskKey);
    return true;
  }
  const nowIso = new Date().toISOString();
  const safeReason = redactSensitiveText(reason).slice(0, 120);
  await ensureBaseAuditSchema(env);
  const stmts = [];
  for (const key of allKeys) {
    stmts.push(
      db
        .prepare(
          `INSERT INTO suppressed_media (sha256, reason, created_at) VALUES (?, ?, ?)
           ON CONFLICT(sha256) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at`,
        )
        .bind(key, safeReason, nowIso),
    );
  }
  for (const sha of cleanMediaHashes) {
    const shortSha = sha.length === 64 ? sha.slice(0, 12) : sha;
    stmts.push(db.prepare("DELETE FROM audit_images WHERE sha256 = ? OR sha256 = ?").bind(sha, shortSha));
    for (const targetSha of sha.length === 64 ? [sha, shortSha] : [sha]) {
      // Use instr() rather than LIKE: CF D1 raises code 7500 ("LIKE or GLOB pattern too complex") above ~50 pattern bytes.
      const needle = `"sha256":"${targetSha}"`;
      stmts.push(
        db
          .prepare("UPDATE audit_logs SET prompt_text = '', error_msg = 'policy_suppressed', images_json = '[]' WHERE instr(images_json, ?) > 0")
          .bind(needle),
      );
    }
  }
  for (const ph of cleanPromptRaw) {
    const phNeedle = `"_prompt_hash":"${ph}"`;
    stmts.push(
      db
        .prepare("UPDATE audit_logs SET prompt_text = '', error_msg = 'policy_suppressed', images_json = '[]' WHERE instr(scores_json, ?) > 0")
        .bind(phNeedle),
    );
  }
  if (deleteTaskKey) {
    stmts.push(db.prepare("DELETE FROM async_task_digests WHERE task_key = ?").bind(deleteTaskKey));
  }
  const execBatch = async () => {
    if (typeof db.batch === "function" && stmts.length > 1) {
      await db.batch(stmts);
    } else {
      for (const s of stmts) await s.run();
    }
    for (const ph of cleanPromptRaw) {
      await db.prepare("DELETE FROM prompt_allowlist WHERE prompt_hash = ?").bind(ph).run().catch(() => {});
    }
  };
  try {
    await execBatch();
    if (deleteTaskKey && taskMap instanceof Map) taskMap.delete(deleteTaskKey);
    return true;
  } catch {
    try {
      await execBatch();
      if (deleteTaskKey && taskMap instanceof Map) taskMap.delete(deleteTaskKey);
      return true;
    } catch {
      return false;
    }
  }
}

function sanitizeTaskDiag(diag) {
  if (!diag || typeof diag !== "object" || Array.isArray(diag)) return null;
  const tagRe = /^[a-z0-9_.:#()-]{1,80}$/i;
  const cleanTags = (arr, cap = 16) =>
    Array.from(
      new Set(
        (Array.isArray(arr) ? arr : [])
          .map((x) => String(x || "").trim())
          .filter((x) => tagRe.test(x)),
      ),
    ).slice(0, cap);
  const cleanScores = {};
  if (diag.topScores && typeof diag.topScores === "object" && !Array.isArray(diag.topScores)) {
    for (const [k, v] of Object.entries(diag.topScores).slice(0, 14)) {
      if (!/^[a-z0-9_]{1,40}$/i.test(k)) continue;
      if (typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 1) {
        cleanScores[k] = Number(v.toFixed(4));
      } else if (k === "risk_tier" && ["safe", "borderline", "unsafe"].includes(String(v))) {
        cleanScores[k] = String(v);
      }
    }
  }
  const out = {
    score: Number.isFinite(Number(diag.score)) ? Number(Number(diag.score).toFixed(4)) : 0,
    ...(Object.keys(cleanScores).length > 0 ? { topScores: cleanScores } : {}),
    ...(diag.category ? { category: redactSensitiveText(String(diag.category)).replace(/[^a-z0-9_.:-]/gi, "_").slice(0, 64) } : {}),
    ...(diag.provider ? { provider: redactSensitiveText(String(diag.provider)).slice(0, 64) } : {}),
    ...(diag.skipped ? { skipped: String(diag.skipped).replace(/[^a-z0-9_.:-]/gi, "_").slice(0, 48) } : {}),
    ...(diag.profile ? { profile: String(diag.profile).replace(/[^a-z0-9_.:-]/gi, "_").slice(0, 48) } : {}),
    ...(diag.route ? { route: String(diag.route).replace(/[^a-z0-9_.:-]/gi, "_").slice(0, 48) } : {}),
    ...(diag.model ? { model: redactSensitiveText(String(diag.model)).slice(0, 64) } : {}),
    ...(diag.userTurnKey && /^[a-z0-9_.:-]{4,120}$/i.test(String(diag.userTurnKey)) ? { userTurnKey: String(diag.userTurnKey) } : {}),
    signalTags: cleanTags(diag.signalTags, 16),
    museMeta: cleanTags(diag.museMeta, 8),
    matchedRules: cleanTags(diag.matchedRules, 8),
  };
  return out;
}

export async function saveAsyncTaskDigests(env, taskMap, taskKey, shas = [], promptHash = "", diag = null, ramPromptExcerpt = "") {
  const key = String(taskKey || "").trim().slice(0, 220);
  if (!key) return;
  const cleanShas = Array.from(new Set((Array.isArray(shas) ? shas : []).map((s) => String(s || "").trim().toLowerCase()).filter(Boolean)));
  const cleanPh = String(promptHash || "").trim().toLowerCase();
  const cleanDiag = sanitizeTaskDiag(diag);
  if (cleanShas.length === 0 && !cleanPh && !cleanDiag) return;
  const safeRamExcerpt = ramPromptExcerpt ? redactSensitiveText(String(ramPromptExcerpt)).slice(0, 800) : "";
  const nowMs = Date.now();
  if (taskMap instanceof Map) {
    taskMap.delete(key);
    taskMap.set(key, {
      shas: cleanShas,
      promptHash: cleanPh,
      ...(cleanDiag ? { diag: cleanDiag } : {}),
      ...(safeRamExcerpt ? { ramPromptExcerpt: safeRamExcerpt } : {}),
      ts: nowMs,
    });
    while (taskMap.size > 1000) {
      taskMap.delete(taskMap.keys().next().value);
    }
  }
  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return true;
  let diagJson = cleanDiag ? JSON.stringify(cleanDiag) : "";
  if (diagJson.length > 2048) {
    diagJson = JSON.stringify({ ...cleanDiag, topScores: undefined, signalTags: (cleanDiag.signalTags || []).slice(0, 8) }).slice(0, 2048);
  }
  const nowIso = new Date(nowMs).toISOString();
  try {
    await ensureBaseAuditSchema(env);
    try {
      await db
        .prepare(
          `INSERT INTO async_task_digests (task_key, shas_json, prompt_hash, diag_json, created_at) VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(task_key) DO UPDATE SET shas_json = excluded.shas_json, prompt_hash = excluded.prompt_hash, diag_json = excluded.diag_json, created_at = excluded.created_at`,
        )
        .bind(key, JSON.stringify(cleanShas), cleanPh, diagJson, nowIso)
        .run();
    } catch (colErr) {
      const colMsg = String(colErr?.message || colErr).toLowerCase();
      if (colMsg.includes("no such column") || colMsg.includes("has no column named diag_json")) {
        await db
          .prepare(
            `INSERT INTO async_task_digests (task_key, shas_json, prompt_hash, created_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(task_key) DO UPDATE SET shas_json = excluded.shas_json, prompt_hash = excluded.prompt_hash, created_at = excluded.created_at`,
          )
          .bind(key, JSON.stringify(cleanShas), cleanPh, nowIso)
          .run();
      } else {
        throw colErr;
      }
    }
    return true;
  } catch (err) {
    const msg = String(err?.message || err).toLowerCase();
    if (msg.includes("no such table")) return true;
    return false;
  }
}

export async function getAsyncTaskDigests(env, taskMap, taskKey) {
  const key = String(taskKey || "").trim().slice(0, 220);
  if (!key) return null;
  const imgRetentionDays = resolveRetentionDays(env?.IMAGE_RETENTION_DAYS, DEFAULT_IMAGE_RETENTION_DAYS);
  const cutoffMs = Date.now() - imgRetentionDays * 86400_000;
  if (taskMap instanceof Map && taskMap.has(key)) {
    const hit = taskMap.get(key);
    if (hit && (!hit.ts || hit.ts >= cutoffMs)) return hit;
    taskMap.delete(key);
  }
  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return null;
  try {
    await ensureBaseAuditSchema(env);
    const cutoffIso = new Date(cutoffMs).toISOString();
    let row = null;
    try {
      row = await db
        .prepare("SELECT shas_json, prompt_hash, diag_json FROM async_task_digests WHERE task_key = ? AND created_at >= ? LIMIT 1")
        .bind(key, cutoffIso)
        .first();
    } catch (colErr) {
      const colMsg = String(colErr?.message || colErr).toLowerCase();
      if (colMsg.includes("no such column")) {
        row = await db
          .prepare("SELECT shas_json, prompt_hash FROM async_task_digests WHERE task_key = ? AND created_at >= ? LIMIT 1")
          .bind(key, cutoffIso)
          .first();
      } else {
        throw colErr;
      }
    }
    if (!row) return null;
    const diagParsed = row.diag_json ? parseJsonSafe(row.diag_json, null) : null;
    return {
      shas: parseJsonSafe(row.shas_json, []),
      promptHash: String(row.prompt_hash || ""),
      ...(diagParsed && typeof diagParsed === "object" ? { diag: diagParsed } : {}),
    };
  } catch {
    return null;
  }
}

export async function deleteAsyncTaskDigests(env, taskMap, taskKey) {
  const key = String(taskKey || "").trim().slice(0, 220);
  if (!key) return;
  if (taskMap instanceof Map) taskMap.delete(key);
  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return;
  try {
    await db.prepare("DELETE FROM async_task_digests WHERE task_key = ?").bind(key).run();
  } catch {
    // Ignore on partial unit-test mock DBs
  }
}

export function buildAuditRecord({
  ts = new Date().toISOString(),
  path,
  method = "POST",
  model = "",
  decision,
  category = "",
  score = 0,
  scores = null,
  provider = "",
  promptText = "",
  promptHash = "",
  userId = "",
  imageCount = 0,
  imageMeta = [],
  fields = [],
  clientIp = "",
  tokenHint = "",
  userAgent = "",
  upstreamStatus = null,
  latencyMs = 0,
  errorMsg = "",
  scrubContent = false,
  purgeCsamMedia = false,
  env = {},
}) {
  const fullPrompt = String(promptText || "");
  const hardSuppress =
    scrubContent ||
    isHardSuppressedAudit({ category, scores }, decision, env);
  const cleanScores = scrubContent ? null : scores && typeof scores === "object" ? { ...scores } : null;
  const cleanUid = scrubContent ? "" : redactSensitiveText(String(userId || "").trim()).slice(0, 64);
  const cleanHash = /^[a-f0-9]{16,64}$/i.test(String(promptHash || "").trim()) && !scrubContent ? String(promptHash).trim().toLowerCase() : "";
  const storedScores =
    cleanHash || cleanUid
      ? {
          ...(cleanScores || {}),
          ...(cleanHash ? { _prompt_hash: cleanHash } : {}),
          ...(cleanUid ? { _user_id: cleanUid } : {}),
        }
      : cleanScores;
  const safePromptText = hardSuppress ? "" : redactSensitiveText(fullPrompt).slice(0, 4000);
  const safeImageMeta = scrubContent
    ? []
    : (Array.isArray(imageMeta) ? imageMeta : []).slice(0, 8).map((m) => {
        if (!m || typeof m !== "object") return null;
        const baseSha = /^[a-f0-9]{12,64}$/i.test(String(m.sha256 || "")) ? String(m.sha256).toLowerCase() : "";
        if (purgeCsamMedia || hardSuppress) {
          return {
            source: String(m.source || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32),
            mimeType: String(m.mimeType || "").replace(/[^a-zA-Z0-9.+/-]/g, "").slice(0, 64),
            bytes: Math.max(0, Number(m.bytes || 0) || 0),
            ...(baseSha ? { sha256: baseSha } : {}),
            status: "purged_csam_policy",
          };
        }
        const outMeta = {
          source: String(m.source || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32),
          status: String(m.status || "ok").replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 40),
        };
        if (m.field) outMeta.field = redactSensitiveText(String(m.field)).slice(0, 64);
        if (m.filename) outMeta.filename = redactSensitiveText(String(m.filename)).slice(0, 120);
        if (m.mimeType) outMeta.mimeType = String(m.mimeType).replace(/[^a-zA-Z0-9.+/-]/g, "").slice(0, 64);
        if (m.bytes != null && Number.isFinite(Number(m.bytes))) outMeta.bytes = Math.max(0, Number(m.bytes));
        if (baseSha) outMeta.sha256 = baseSha;
        if (m.url && outMeta.status === "ok") {
          const cleanUrl = sanitizeAuditUrl(m.url);
          if (cleanUrl && cleanUrl !== "[REDACTED_INVALID_URL]") outMeta.url = cleanUrl;
        }
        return outMeta;
      }).filter(Boolean);
  const safeFields = scrubContent
    ? []
    : (Array.isArray(fields) ? fields : [])
        .filter((f) =>
          hardSuppress
            ? /^(?:policy|uid|task|ban|risk_watch|miss|downstream|route|skip|up_status|sig|payload|muse|muse_sec|muse_seg|rule_match|up_reason):[a-zA-Z0-9_.:#()-]{1,80}$/.test(String(f || ""))
            : Boolean(f),
        )
        .slice(0, 24)
        .map((f) => redactSensitiveText(String(f || "")).slice(0, 120));
  const safeErrorMsg = scrubContent
    ? ""
    : hardSuppress
      ? resolveFixedSuppressedError({ category, scores }, decision, env)
      : redactSensitiveText(String(errorMsg || "")).slice(0, 500);
  const safeCategory = redactSensitiveText(String(category || ""))
    .replace(/[^a-zA-Z0-9_.:-]/g, "_")
    .slice(0, 64);
  return {
    ts,
    path: redactSensitiveText(String(path || "")).slice(0, 160),
    method: String(method || "POST").slice(0, 16),
    model: redactSensitiveText(String(model || "")).slice(0, 120),
    decision: String(decision || "unknown").slice(0, 32),
    category: safeCategory,
    score: Number.isFinite(Number(score)) ? Number(Number(score).toFixed(3)) : 0,
    scores_json: storedScores ? JSON.stringify(storedScores).slice(0, 1000) : "",
    provider: redactSensitiveText(String(provider || "")).slice(0, 64),
    prompt_text: safePromptText,
    prompt_len: fullPrompt.length,
    image_count: Number(imageCount || 0),
    images_json: JSON.stringify(safeImageMeta),
    fields_json: JSON.stringify(safeFields),
    client_ip: scrubContent ? "" : redactSensitiveText(String(clientIp || "")).slice(0, 80),
    token_hint: scrubContent ? "" : String(tokenHint || "").slice(0, 64),
    user_agent: scrubContent ? "" : redactSensitiveText(String(userAgent || "")).slice(0, 160),
    upstream_status: upstreamStatus == null ? null : Number(upstreamStatus),
    latency_ms: Math.max(0, Math.round(Number(latencyMs || 0))),
    error_msg: safeErrorMsg,
  };
}

function parseJsonSafe(raw, fallback) {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function getAllowedMediaUserHosts(env = {}) {
  const raw = String(env?.MEDIA_USER_HOSTS || "").trim();
  if (!raw) return null;
  const set = new Set(
    raw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
  return set.size > 0 ? set : null;
}

/**
 * Extract an end-user label (`u<digits>`) from an object-storage URL (`media/<uid>/...`)
 * ONLY when the URL hostname is in the operator's exact `MEDIA_USER_HOSTS` allowlist.
 */
export function extractPixelUserFromUrl(rawUrl, env = {}) {
  const src = String(rawUrl || "").trim();
  if (!src) return "";
  const allowedHosts = getAllowedMediaUserHosts(env);
  if (!allowedHosts) return "";
  let parsed;
  try {
    parsed = new URL(src);
  } catch {
    return "";
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return "";
  const host = parsed.hostname.toLowerCase();
  if (!allowedHosts.has(host)) return "";
  let p = parsed.pathname || "";
  for (let i = 0; i < 2; i += 1) {
    try {
      const dec = decodeURIComponent(p);
      if (dec === p) break;
      p = dec;
    } catch {
      p = p.replace(/%2f/gi, "/");
      break;
    }
  }
  const m = /(?:^|\/)media\/(\d{1,12})\/[^/?#]+/i.exec(p);
  return m ? `u${m[1]}` : "";
}

/** Collect deduplicated end-user labels inferred from logged image metadata entries. */
export function extractPixelUsers(images, env = {}) {
  if (!Array.isArray(images) || images.length === 0) return [];
  const out = [];
  const seen = new Set();
  for (const im of images) {
    const u = extractPixelUserFromUrl(im?.url, env);
    if (u && !seen.has(u)) {
      seen.add(u);
      out.push(u);
    }
  }
  return out;
}

function normalizeRow(row, env = {}) {
  const images = parseJsonSafe(row.images_json, []);
  const pixelUsers = extractPixelUsers(images, env);
  const fields = parseJsonSafe(row.fields_json, []);
  const taskField = Array.isArray(fields) ? fields.find((f) => typeof f === "string" && f.startsWith("task:")) : "";
  const pathTaskMatch = /^\/v1\/(?:videos|video\/generations)\/([^/?#]+)/i.exec(String(row.path || ""));
  const taskId = taskField ? taskField.slice(5) : pathTaskMatch ? pathTaskMatch[1] : "";
  const rawScores = parseJsonSafe(row.scores_json, null);
  let promptHash = "";
  let userId = "";
  let scores = rawScores;
  if (rawScores && typeof rawScores === "object" && ("_prompt_hash" in rawScores || "_user_id" in rawScores)) {
    promptHash = String(rawScores._prompt_hash || "");
    userId = String(rawScores._user_id || "");
    const copy = { ...rawScores };
    delete copy._prompt_hash;
    delete copy._user_id;
    scores = Object.keys(copy).length > 0 ? copy : null;
  }
  if (!userId && Array.isArray(fields)) {
    const uidField = fields.find((f) => typeof f === "string" && f.startsWith("uid:"));
    if (uidField) userId = uidField.slice(4);
  }
  return {
    id: row.id,
    ts: row.ts,
    path: row.path,
    method: row.method,
    model: row.model,
    decision: row.decision,
    category: row.category,
    score: row.score,
    scores,
    promptHash,
    userId,
    provider: row.provider,
    promptText: row.prompt_text,
    promptLen: row.prompt_len,
    imageCount: row.image_count,
    images,
    pixelUser: pixelUsers.join(", "),
    pixelUsers,
    taskId,
    fields,
    clientIp: row.client_ip,
    tokenHint: row.token_hint,
    userAgent: row.user_agent,
    upstreamStatus: row.upstream_status,
    latencyMs: row.latency_ms,
    error: row.error_msg || "",
  };
}

function resolveRetentionDays(rawVal, defaultDays) {
  const n = Number(rawVal);
  return Number.isFinite(n) && n > 0 ? Math.min(3650, n) : defaultDays;
}

/**
 * Deterministic retention sweep for both scheduled background tasks (Node timer / CF Cron)
 * and throttled write-time maintenance. Physically deletes expired rows across DB and RAM stores.
 */
export async function purgeExpiredAuditData(env = {}, memoryLogs = null, memoryImages = null, runtimeState = null, stats = null) {
  const nowMs = Date.now();
  const retentionDays = resolveRetentionDays(env?.LOG_RETENTION_DAYS, DEFAULT_LOG_RETENTION_DAYS);
  const imgRetentionDays = resolveRetentionDays(env?.IMAGE_RETENTION_DAYS, DEFAULT_IMAGE_RETENTION_DAYS);
  const cutoffIso = new Date(nowMs - retentionDays * 86400_000).toISOString();
  const imgCutoffMs = nowMs - imgRetentionDays * 86400_000;
  const imgCutoffIso = new Date(imgCutoffMs).toISOString();
  const nowIso = new Date(nowMs).toISOString();
  const eventCutoffIso = new Date(nowMs - 7 * 86400_000).toISOString();
  const suppressCutoffIso = new Date(nowMs - 30 * 86400_000).toISOString();

  if (Array.isArray(memoryLogs) && memoryLogs.length > 0) {
    for (let i = memoryLogs.length - 1; i >= 0; i--) {
      if (String(memoryLogs[i]?.ts || "") < cutoffIso) {
        memoryLogs.splice(i, 1);
      }
    }
  }
  if (memoryImages instanceof Map && memoryImages.size > 0) {
    for (const [sha, entry] of memoryImages.entries()) {
      if (entry?.createdAt && entry.createdAt < imgCutoffMs) {
        memoryImages.delete(sha);
      }
    }
  }
  if (runtimeState && typeof runtimeState === "object") {
    if (runtimeState.riskWatch instanceof Map) {
      for (const [k, entry] of runtimeState.riskWatch.entries()) {
        if (!entry || entry.exp <= nowMs || entry.followupsUsed >= entry.maxFollowups) {
          runtimeState.riskWatch.delete(k);
        }
      }
    }
    if (runtimeState.memoryAllowlist instanceof Map) {
      for (const [k, entry] of runtimeState.memoryAllowlist.entries()) {
        if (!entry || String(entry.expires_at || "") <= nowIso) {
          runtimeState.memoryAllowlist.delete(k);
        }
      }
    }
    if (runtimeState.memoryBans instanceof Map) {
      for (const [k, entry] of runtimeState.memoryBans.entries()) {
        if (!entry || String(entry.expires_at || "") <= nowIso) {
          runtimeState.memoryBans.delete(k);
        }
      }
    }
    if (runtimeState.suppressedMedia instanceof Map) {
      for (const [k, exp] of runtimeState.suppressedMedia.entries()) {
        if (!exp || exp <= nowMs) runtimeState.suppressedMedia.delete(k);
      }
    }
    if (runtimeState.taskMediaMap instanceof Map) {
      for (const [k, entry] of runtimeState.taskMediaMap.entries()) {
        if (!entry || (entry.ts && entry.ts < imgCutoffMs)) runtimeState.taskMediaMap.delete(k);
      }
    }
    if (runtimeState.seenFailedAlerts instanceof Set && runtimeState.seenFailedAlerts.size > 0) {
      runtimeState.seenFailedAlerts.clear();
    }
  }
  if (stats && Array.isArray(stats.recentBlocked)) {
    stats.recentBlocked = stats.recentBlocked.filter((b) => String(b?.ts || "") >= cutoffIso);
  }

  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") {
    if (runtimeState) {
      runtimeState.lastSweepAt = nowIso;
      runtimeState.lastSweepOk = true;
    }
    return { purged: true, dbBound: false, cutoffIso, imgCutoffIso };
  }

  const existingSweep = SWEEP_INFLIGHT_DBS.get(db);
  if (existingSweep) return existingSweep;

  const runPromise = (async () => {
    try {
      await ensureBaseAuditSchema(env);
      await db.prepare("DELETE FROM audit_logs WHERE ts < ?").bind(cutoffIso).run();
      await db.prepare("DELETE FROM audit_images WHERE created_at < ?").bind(imgCutoffIso).run();
      const auxErrors = [];
      const runAux = async (sql, param) => {
        try {
          await db.prepare(sql).bind(param).run();
        } catch (e) {
          const m = String(e?.message || e).toLowerCase();
          if (!m.includes("no such table")) auxErrors.push(m.slice(0, 80));
        }
      };
      await Promise.all([
        runAux("DELETE FROM prompt_allowlist WHERE expires_at <= ?", nowIso),
        runAux("DELETE FROM blocked_entities WHERE expires_at <= ?", nowIso),
        runAux("DELETE FROM feishu_events WHERE created_at < ?", eventCutoffIso),
        runAux("DELETE FROM suppressed_media WHERE created_at < ?", suppressCutoffIso),
        runAux("DELETE FROM async_task_digests WHERE created_at < ?", imgCutoffIso),
      ]);
      if (typeof db.maintenance === "function") {
        await db.maintenance();
      }
      const allOk = auxErrors.length === 0;
      if (runtimeState) {
        runtimeState.lastSweepAt = nowIso;
        runtimeState.lastSweepOk = allOk;
      }
      return { purged: allOk, dbBound: true, cutoffIso, imgCutoffIso, ...(auxErrors.length ? { auxErrors } : {}) };
    } catch (err) {
      if (runtimeState) {
        runtimeState.lastSweepAt = nowIso;
        runtimeState.lastSweepOk = false;
      }
      return { purged: false, dbBound: true, error: redactSensitiveText(String(err?.message || err)).slice(0, 160) };
    } finally {
      SWEEP_INFLIGHT_DBS.delete(db);
    }
  })();

  SWEEP_INFLIGHT_DBS.set(db, runPromise);
  return runPromise;
}

/** Write an audit entry into local isolate memory buffer and optionally D1/SQLite (when bound). */
export async function writeAuditLog(env, memoryLogs, record, options = {}) {
  const dedupPoll = Boolean(options?.dedupByPath);
  const isDedupDecision = record.decision === "upstream_failed" || record.decision === "upstream_safety_refusal";
  const suppressedStore = options?.runtimeState?.suppressedMedia || null;
  let workingRecord = record;
  const tombstoneCheckKeys = [];
  const parsedImgsForCheck = parseJsonSafe(workingRecord.images_json, []);
  const hasUnscrubbedImages =
    Array.isArray(parsedImgsForCheck) &&
    parsedImgsForCheck.some((im) => im && (im.url || im.status !== "purged_csam_policy"));
  const hasUnscrubbedContent = Boolean(workingRecord.prompt_text) || hasUnscrubbedImages;
  if (hasUnscrubbedContent) {
    const sc = parseJsonSafe(workingRecord.scores_json, null);
    if (sc?._prompt_hash) tombstoneCheckKeys.push(`prompt:${String(sc._prompt_hash).toLowerCase()}`);
    if (Array.isArray(parsedImgsForCheck)) {
      for (const im of parsedImgsForCheck) {
        if (im?.sha256) {
          const s = String(im.sha256).toLowerCase();
          tombstoneCheckKeys.push(s);
          if (s.length === 64) tombstoneCheckKeys.push(s.slice(0, 12));
        }
      }
    }
    if (tombstoneCheckKeys.length > 0) {
      const supCheck = await findSuppressedMatches(env, suppressedStore, tombstoneCheckKeys);
      if (supCheck.matchedKeys.length > 0) {
        workingRecord = {
          ...workingRecord,
          prompt_text: "",
          error_msg: "policy_suppressed",
          images_json: JSON.stringify(
            Array.isArray(parsedImgsForCheck)
              ? parsedImgsForCheck.map((im) => ({
                  source: String(im?.source || "").slice(0, 32),
                  mimeType: String(im?.mimeType || "").slice(0, 64),
                  bytes: Number(im?.bytes || 0),
                  ...(im?.sha256 ? { sha256: String(im.sha256).slice(0, 64) } : {}),
                  status: "purged_csam_policy",
                }))
              : [],
          ),
        };
      }
    }
  }
  const db = env?.AUDIT_DB;
  const hasDb = Boolean(db && typeof db.prepare === "function");
  if (Array.isArray(memoryLogs) && (!hasDb || options?.skipD1)) {
    if (
      dedupPoll &&
      isDedupDecision &&
      memoryLogs.some(
        (r) => r.decision === workingRecord.decision && r.path === workingRecord.path && r.error_msg === workingRecord.error_msg,
      )
    ) {
      return;
    }
    memoryLogs._seq = (memoryLogs._seq || 0) + 1;
    memoryLogs.unshift({ id: memoryLogs._seq, ...workingRecord });
    if (memoryLogs.length > MEMORY_LOG_CAP) memoryLogs.length = MEMORY_LOG_CAP;
  }

  if (options?.skipD1) return;

  if (!hasDb) return;

  try {
    await ensureBaseAuditSchema(env);
    if (dedupPoll && isDedupDecision && workingRecord.path) {
      const dup = await db
        .prepare("SELECT 1 AS ok FROM audit_logs WHERE path = ? AND decision = ? AND error_msg = ? LIMIT 1")
        .bind(workingRecord.path, workingRecord.decision, workingRecord.error_msg)
        .first();
      if (dup) return;
    }
    const insertStmt = db
      .prepare(
        `INSERT INTO audit_logs (
          ts, path, method, model, decision, category, score, scores_json,
          provider, prompt_text, prompt_len, image_count, images_json, fields_json,
          client_ip, token_hint, user_agent, upstream_status, latency_ms, error_msg
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        workingRecord.ts,
        workingRecord.path,
        workingRecord.method,
        workingRecord.model,
        workingRecord.decision,
        workingRecord.category,
        workingRecord.score,
        workingRecord.scores_json,
        workingRecord.provider,
        workingRecord.prompt_text,
        workingRecord.prompt_len,
        workingRecord.image_count,
        workingRecord.images_json,
        workingRecord.fields_json,
        workingRecord.client_ip,
        workingRecord.token_hint,
        workingRecord.user_agent,
        workingRecord.upstream_status,
        workingRecord.latency_ms,
        workingRecord.error_msg,
      );
    const uniqueTombstoneKeys = Array.from(new Set(tombstoneCheckKeys)).slice(0, 16);
    const stillUnscrubbed = Boolean(workingRecord.prompt_text) || hasUnscrubbedImages;
    if (uniqueTombstoneKeys.length > 0 && stillUnscrubbed && typeof db.batch === "function") {
      const placeholders = uniqueTombstoneKeys.map(() => "?").join(", ");
      const supCutoffIso = new Date(Date.now() - SUPPRESSED_RETENTION_MS).toISOString();
      const guardStmt = db
        .prepare(
          `UPDATE audit_logs
           SET prompt_text = '', error_msg = 'policy_suppressed', images_json = '[]'
           WHERE id = last_insert_rowid()
             AND EXISTS (SELECT 1 FROM suppressed_media WHERE sha256 IN (${placeholders}) AND created_at >= ?)`,
        )
        .bind(...uniqueTombstoneKeys, supCutoffIso);
      await db.batch([insertStmt, guardStmt]);
    } else {
      await insertStmt.run();
    }

    const nowMs = Date.now();
    const lastSweep = SWEEP_THROTTLE_DBS.get(db) || 0;
    if (nowMs - lastSweep >= 600_000) {
      SWEEP_THROTTLE_DBS.set(db, nowMs);
      await purgeExpiredAuditData(env, memoryLogs, null, options?.runtimeState || null, options?.stats || null);
    }
  } catch {
    console.error("muse_audit_db_write_error");
  }
}

/**
 * Persist deduplicated uploaded preview images (multipart / base64 / data_uri)
 * into D1/SQLite chunks, skipping remote URL images and permanently suppressed hashes.
 */
export async function writeAuditImages(env, memoryImages, previewImages, suppressedSet = null) {
  if (!Array.isArray(previewImages) || previewImages.length === 0) return;

  const unique = [];
  const seen = new Set();
  for (const img of previewImages) {
    if (img?.source === "url") continue;
    const sha = String(img?.sha256 || "").trim().toLowerCase();
    const fullSha = String(img?.fullSha256 || "").trim().toLowerCase();
    const data = String(img?.data || "").trim();
    const declaredMime = String(img?.mimeType || "image/png").trim().toLowerCase();
    if (!sha || !data || seen.has(sha)) continue;
    if (await isMediaShaSuppressed(env, suppressedSet, sha)) continue;
    if (fullSha && (await isMediaShaSuppressed(env, suppressedSet, fullSha))) continue;
    let safeMime = "application/octet-stream";
    try {
      const head = base64ToUint8(data.slice(0, 32));
      const sniffed = detectSafeRasterMime(head);
      if (sniffed && SAFE_RASTER_MIMES.has(sniffed)) {
        safeMime = sniffed;
      } else if (SAFE_RASTER_MIMES.has(declaredMime) && !declaredMime.includes("svg")) {
        safeMime = head.byteLength < 12 ? declaredMime : "application/octet-stream";
      }
    } catch {
      safeMime = "application/octet-stream";
    }
    seen.add(sha);
    unique.push({ sha, fullSha, data, mimeType: safeMime });
  }
  if (!unique.length) return;

  const db = env?.AUDIT_DB;
  const hasD1 = Boolean(db && typeof db.prepare === "function");

  if (!hasD1 && memoryImages instanceof Map) {
    for (const img of unique) {
      if (!memoryImages.has(img.sha)) {
        memoryImages.set(img.sha, { mimeType: img.mimeType, data: img.data, createdAt: Date.now() });
        let totalChars = 0;
        for (const v of memoryImages.values()) totalChars += String(v?.data || "").length;
        while (memoryImages.size > MEMORY_IMAGE_CAP || (totalChars > MEMORY_IMAGE_MAX_B64_CHARS && memoryImages.size > 1)) {
          const oldestKey = memoryImages.keys().next().value;
          const oldestVal = memoryImages.get(oldestKey);
          totalChars -= String(oldestVal?.data || "").length;
          memoryImages.delete(oldestKey);
        }
      }
    }
  }

  if (!hasD1) return;

  await ensureBaseAuditSchema(env);
  const nowIso = new Date().toISOString();
  for (const img of unique) {
    try {
      if (await isMediaShaSuppressed(env, suppressedSet, img.sha)) continue;
      const exists = await db.prepare("SELECT 1 AS ok FROM audit_images WHERE sha256 = ? LIMIT 1").bind(img.sha).first();
      if (exists) continue;

      const shortSha = img.sha.length === 64 ? img.sha.slice(0, 12) : img.sha;
      const supCutoffIso = new Date(Date.now() - SUPPRESSED_RETENTION_MS).toISOString();
      const stmts = [];
      let part = 0;
      for (let off = 0; off < img.data.length; off += IMAGE_CHUNK_CHARS) {
        const chunk = img.data.slice(off, off + IMAGE_CHUNK_CHARS);
        stmts.push(
          db
            .prepare(
              `INSERT OR IGNORE INTO audit_images (sha256, part, mime_type, data_b64, created_at)
               SELECT ?, ?, ?, ?, ?
               WHERE NOT EXISTS (SELECT 1 FROM suppressed_media WHERE (sha256 = ? OR sha256 = ?) AND created_at >= ?)`,
            )
            .bind(img.sha, part, img.mimeType, chunk, nowIso, img.sha, shortSha, supCutoffIso),
        );
        part += 1;
      }
      if (stmts.length > 1 && typeof db.batch === "function") {
        await db.batch(stmts);
      } else {
        for (const s of stmts) await s.run();
      }
      if (await isMediaShaSuppressed(env, suppressedSet, img.sha)) {
        await db.prepare("DELETE FROM audit_images WHERE sha256 = ?").bind(img.sha).run().catch(() => {});
      }
    } catch {
      console.error("muse_audit_db_image_write_error");
    }
  }

  try {
    const maxBytes = Math.max(1024, Number(env?.MAX_AUDIT_IMAGE_BYTES || DEFAULT_MAX_IMAGE_STORE_BYTES));
    const alwaysCheckCap = env?.MAX_AUDIT_IMAGE_BYTES != null;
    if (alwaysCheckCap || Math.random() < 0.1) {
      const imgRetentionDays = resolveRetentionDays(env?.IMAGE_RETENTION_DAYS, DEFAULT_IMAGE_RETENTION_DAYS);
      const imgCutoff = new Date(Date.now() - imgRetentionDays * 86400_000).toISOString();
      await db.prepare("DELETE FROM audit_images WHERE created_at < ?").bind(imgCutoff).run();

      const szRow = await db.prepare("SELECT COALESCE(SUM(LENGTH(data_b64)), 0) AS sz FROM audit_images").first();
      const totalB64 = Number(szRow?.sz || 0);
      if (totalB64 > maxBytes) {
        await db
          .prepare(
            "DELETE FROM audit_images WHERE sha256 IN (SELECT sha256 FROM audit_images GROUP BY sha256 ORDER BY MIN(created_at) ASC LIMIT 50)",
          )
          .run();
      }
    }
  } catch {
    console.error("muse_audit_db_image_prune_error");
  }
}

/** Read a cached preview image by sha256 from memory buffer or D1/SQLite chunks, enforcing suppression & expiry. */
export async function readAuditImage(env, memoryImages, sha256, suppressedSet = null) {
  const sha = String(sha256 || "").trim().toLowerCase();
  if (!/^[a-f0-9]{12,64}$/.test(sha)) return null;
  if (await isMediaShaSuppressed(env, suppressedSet, sha)) {
    if (memoryImages instanceof Map) memoryImages.delete(sha);
    return null;
  }

  const imgRetentionDays = resolveRetentionDays(env?.IMAGE_RETENTION_DAYS, DEFAULT_IMAGE_RETENTION_DAYS);
  const imgCutoffMs = Date.now() - imgRetentionDays * 86400_000;
  const imgCutoffIso = new Date(imgCutoffMs).toISOString();

  if (memoryImages instanceof Map && memoryImages.has(sha)) {
    const hit = memoryImages.get(sha);
    if (hit?.createdAt && hit.createdAt < imgCutoffMs) {
      memoryImages.delete(sha);
      return null;
    }
    return { mimeType: hit.mimeType || "image/png", bytes: base64ToUint8(hit.data) };
  }

  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return null;

  await ensureBaseAuditSchema(env);
  const res = await db
    .prepare("SELECT mime_type, data_b64, created_at FROM audit_images WHERE sha256 = ? ORDER BY part ASC")
    .bind(sha)
    .all();
  const rows = Array.isArray(res?.results) ? res.results : [];
  if (!rows.length) return null;
  if (rows[0]?.created_at && String(rows[0].created_at) < imgCutoffIso) {
    return null;
  }

  const b64 = rows.map((r) => String(r.data_b64 || "")).join("");
  if (!b64) return null;
  return { mimeType: String(rows[0].mime_type || "image/png"), bytes: base64ToUint8(b64) };
}

function escapeLike(str) {
  return str.replace(/[\\%_]/g, (m) => `\\${m}`);
}

/** Query filtered audit logs + aggregate counts from D1/SQLite or fallback memory store (with read-time retention cutoff). */
export async function queryAuditLogs(env, memoryLogs, searchParams) {
  const rawLimit = Number(searchParams.get("limit") || 50);
  const limit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(1, Math.floor(rawLimit))) : 50;
  const rawOffset = Number(searchParams.get("offset") || 0);
  const offset = Number.isFinite(rawOffset) ? Math.min(100_000, Math.max(0, Math.floor(rawOffset))) : 0;
  const rawAfterId = Number(searchParams.get("after_id") || 0);
  const afterId = Number.isFinite(rawAfterId) && rawAfterId > 0 ? Math.floor(rawAfterId) : 0;
  const order = String(searchParams.get("order") || "desc").trim().toLowerCase() === "asc" ? "ASC" : "DESC";
  const skipCount = ["1", "true"].includes(String(searchParams.get("skip_count") || "").trim().toLowerCase());
  const decision = String(searchParams.get("decision") || "").trim();
  const category = String(searchParams.get("category") || "").trim();
  const model = String(searchParams.get("model") || "").trim();
  const watch = String(searchParams.get("watch") || "").trim().toLowerCase();
  const q = String(searchParams.get("q") || "").trim();

  const retentionDays = resolveRetentionDays(env?.LOG_RETENTION_DAYS, DEFAULT_LOG_RETENTION_DAYS);
  const cutoffIso = new Date(Date.now() - retentionDays * 86400_000).toISOString();

  const db = env?.AUDIT_DB;
  if (db && typeof db.prepare === "function") {
    await ensureBaseAuditSchema(env);
    const clauses = ["ts >= ?"];
    const params = [cutoffIso];
    if (afterId > 0) {
      clauses.push("id > ?");
      params.push(afterId);
    }
    if (decision) {
      clauses.push("decision = ?");
      params.push(decision);
    }
    if (category) {
      clauses.push("category = ?");
      params.push(category);
    }
    if (model) {
      clauses.push("model = ?");
      params.push(model);
    }
    if (watch === "any") {
      clauses.push(`fields_json LIKE '%"risk\\_watch:%' ESCAPE '\\'`);
    } else if (watch === "armed") {
      clauses.push(`fields_json LIKE '%"risk\\_watch:armed"%' ESCAPE '\\'`);
    } else if (watch === "followup") {
      clauses.push(`fields_json LIKE '%"risk\\_watch:followup#%' ESCAPE '\\'`);
    }
    if (q) {
      const pat = `%${escapeLike(q)}%`;
      const useInstr = pat.length > 44 || q.length > 32;
      const searchCols = [
        "prompt_text",
        "model",
        "path",
        "category",
        "client_ip",
        "token_hint",
        "error_msg",
        "images_json",
        "fields_json",
        "scores_json",
      ];
      const orClauses = useInstr
        ? searchCols.map((col) => `instr(lower(${col}), lower(?)) > 0`)
        : searchCols.map((col) => `${col} LIKE ? ESCAPE '\\'`);
      const bindVal = useInstr ? q : pat;
      for (let i = 0; i < searchCols.length; i++) params.push(bindVal);
      const userMatch = /^u?(\d{1,12})$/i.exec(q);
      if (userMatch) {
        const uid = userMatch[1];
        for (const variant of [`media/${uid}/`, `media%2F${uid}%2F`, `media%252F${uid}%252F`]) {
          orClauses.push("images_json LIKE ? ESCAPE '\\'");
          params.push(`%${escapeLike(variant)}%`);
        }
      }
      clauses.push(`(${orClauses.join(" OR ")})`);
    }
    const whereSql = `WHERE ${clauses.join(" AND ")}`;

    if (skipCount) {
      const rowsRes = await db
        .prepare(`SELECT * FROM audit_logs ${whereSql} ORDER BY id ${order} LIMIT ? OFFSET ?`)
        .bind(...params, limit, offset)
        .all();
      const rows = Array.isArray(rowsRes?.results) ? rowsRes.results : [];
      return {
        source: "d1",
        filtered: rows.length,
        limit,
        offset,
        summary: null,
        items: rows.map((r) => normalizeRow(r, env)),
      };
    }

    const since24h = new Date(Date.now() - 86400_000).toISOString();

    const [rowsRes, countRes, summaryRes] = await Promise.all([
      db
        .prepare(`SELECT * FROM audit_logs ${whereSql} ORDER BY id ${order} LIMIT ? OFFSET ?`)
        .bind(...params, limit, offset)
        .all(),
      db.prepare(`SELECT COUNT(*) AS filtered FROM audit_logs ${whereSql}`).bind(...params).first(),
      db
        .prepare(
          `SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN decision = 'blocked' THEN 1 ELSE 0 END) AS blocked,
            SUM(CASE WHEN decision = 'allowed' THEN 1 ELSE 0 END) AS allowed,
            SUM(CASE WHEN decision = 'skipped' THEN 1 ELSE 0 END) AS skipped,
            SUM(CASE WHEN decision IN ('fail_open', 'fail_closed', 'payload_too_large', 'unmoderated_post', 'upstream_failed', 'upstream_safety_refusal') THEN 1 ELSE 0 END) AS special,
            SUM(CASE WHEN fields_json LIKE '%"risk\\_watch:%' ESCAPE '\\' THEN 1 ELSE 0 END) AS riskWatch,
            SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) AS last24h
          FROM audit_logs
          WHERE ts >= ?`,
        )
        .bind(since24h, cutoffIso)
        .first(),
    ]);

    const rows = Array.isArray(rowsRes?.results) ? rowsRes.results : [];
    return {
      source: "d1",
      filtered: Number(countRes?.filtered || 0),
      limit,
      offset,
      summary: {
        total: Number(summaryRes?.total || 0),
        blocked: Number(summaryRes?.blocked || 0),
        allowed: Number(summaryRes?.allowed || 0),
        skipped: Number(summaryRes?.skipped || 0),
        special: Number(summaryRes?.special || 0),
        riskWatch: Number(summaryRes?.riskWatch || 0),
        last24h: Number(summaryRes?.last24h || 0),
      },
      items: rows.map((r) => normalizeRow(r, env)),
    };
  }

  const all = (Array.isArray(memoryLogs) ? memoryLogs : []).filter((r) => String(r?.ts || "") >= cutoffIso);
  const since24h = new Date(Date.now() - 86400_000).toISOString();
  const qLower = q.toLowerCase();
  const hasWatchTag = (r, mode) => {
    const arr = parseJsonSafe(r.fields_json, []);
    if (!Array.isArray(arr)) return false;
    if (mode === "armed") return arr.includes("risk_watch:armed");
    if (mode === "followup") return arr.some((x) => typeof x === "string" && x.startsWith("risk_watch:followup#"));
    return arr.some((x) => typeof x === "string" && x.startsWith("risk_watch:"));
  };
  const filtered = all.filter((r) => {
    if (afterId > 0 && Number(r.id || 0) <= afterId) return false;
    if (decision && r.decision !== decision) return false;
    if (category && r.category !== category) return false;
    if (model && r.model !== model) return false;
    if (watch === "any" && !hasWatchTag(r, "any")) return false;
    if (watch === "armed" && !hasWatchTag(r, "armed")) return false;
    if (watch === "followup" && !hasWatchTag(r, "followup")) return false;
    if (qLower) {
      const imgs = parseJsonSafe(r.images_json, []);
      const pUsers = extractPixelUsers(imgs, env);
      const hay = [
        r.prompt_text,
        r.model,
        r.path,
        r.category,
        r.client_ip,
        r.token_hint,
        r.error_msg,
        r.images_json,
        r.fields_json,
        r.scores_json,
        ...pUsers,
      ]
        .join("\n")
        .toLowerCase();
      if (!hay.includes(qLower)) return false;
    }
    return true;
  });
  const ordered = order === "ASC" ? [...filtered].sort((a, b) => Number(a.id || 0) - Number(b.id || 0)) : filtered;
  return {
    source: "memory",
    filtered: ordered.length,
    limit,
    offset,
    summary: skipCount
      ? null
      : {
          total: all.length,
          blocked: all.filter((r) => r.decision === "blocked").length,
          allowed: all.filter((r) => r.decision === "allowed").length,
          skipped: all.filter((r) => r.decision === "skipped").length,
          special: all.filter((r) =>
            ["fail_open", "fail_closed", "payload_too_large", "unmoderated_post", "upstream_failed", "upstream_safety_refusal"].includes(
              r.decision,
            ),
          ).length,
          riskWatch: all.filter((r) => hasWatchTag(r, "any")).length,
          last24h: all.filter((r) => r.ts >= since24h).length,
        },
    items: ordered.slice(offset, offset + limit).map((r) => normalizeRow(r, env)),
  };
}

/** Self-contained authenticated operator dashboard (token stays in browser localStorage). */
export function renderAuditPanelHtml({ feishuEnabled = false } = {}) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>AI-Guard 审核日志面板</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --muted: #94a3b8; --text: #f1f5f9;
    --border: #334155; --accent: #38bdf8; --red: #f87171; --green: #4ade80;
    --yellow: #fbbf24; --orange: #fb923c; --chip: #0f172a;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; background: var(--bg); color: var(--text); font-size: 14px; line-height: 1.5; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; border-bottom: 1px solid var(--border); background: #111827; position: sticky; top: 0; z-index: 10; }
  h1 { margin: 0; font-size: 17px; display: flex; align-items: center; gap: 8px; }
  .pill { font-size: 12px; padding: 2px 8px; border-radius: 999px; background: #1e293b; border: 1px solid var(--border); color: var(--muted); }
  main { max-width: 1280px; margin: 0 auto; padding: 16px 20px 48px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 16px; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .stat .k { color: var(--muted); font-size: 12px; }
  .stat .v { font-size: 22px; font-weight: 700; margin-top: 2px; }
  .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px; margin-bottom: 16px; }
  input, select, button { background: var(--chip); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; font-size: 13px; }
  input:focus, select:focus { outline: 1px solid var(--accent); border-color: var(--accent); }
  button { cursor: pointer; font-weight: 500; }
  button.primary { background: #0284c7; border-color: #0369a1; }
  button.primary:hover { background: #0369a1; }
  .log-list { display: flex; flex-direction: column; gap: 10px; }
  .row { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .row-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 8px; }
  .badge { font-size: 12px; font-weight: 600; padding: 2px 8px; border-radius: 6px; }
  .b-blocked { background: rgba(248,113,113,.15); color: var(--red); border: 1px solid rgba(248,113,113,.35); }
  .b-allowed { background: rgba(74,222,128,.14); color: var(--green); border: 1px solid rgba(74,222,128,.3); }
  .b-skipped { background: rgba(251,191,36,.15); color: var(--yellow); border: 1px solid rgba(251,191,36,.35); }
  .b-warn { background: rgba(251,146,60,.15); color: var(--orange); border: 1px solid rgba(251,146,60,.35); }
  .b-watch { background: rgba(168,85,247,.16); color: #d8b4fe; border: 1px solid rgba(168,85,247,.4); }
  .privacy-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; background: rgba(15,23,42,.85); border: 1px solid var(--border); border-radius: 10px; padding: 10px 14px; margin-bottom: 14px; font-size: 12px; color: var(--muted); }
  .p-tag { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 999px; background: #1e293b; border: 1px solid var(--border); color: #cbd5e1; font-size: 12px; }
  .p-tag.ok { border-color: rgba(74,222,128,.35); color: var(--green); background: rgba(74,222,128,.08); }
  .p-tag.warn { border-color: rgba(251,191,36,.4); color: var(--yellow); background: rgba(251,191,36,.1); }
  button.b-user { background: rgba(56,189,248,.14); color: var(--accent); border: 1px solid rgba(56,189,248,.38); border-radius: 6px; padding: 2px 8px; font-size: 12px; font-weight: 600; line-height: 1.4; }
  button.b-user:hover { background: rgba(56,189,248,.24); }
  button.b-task { background: rgba(148,163,184,.12); color: #cbd5e1; border: 1px solid var(--border); border-radius: 6px; padding: 2px 8px; font-size: 12px; font-weight: 500; line-height: 1.4; }
  button.b-task:hover { background: rgba(148,163,184,.24); }
  .err-box { background: rgba(248,113,113,.09); border: 1px solid rgba(248,113,113,.3); border-radius: 8px; padding: 8px 10px; color: var(--red); margin-top: 8px; white-space: pre-wrap; word-break: break-all; font-size: 12px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
  .prompt-box { background: #0b1220; border: 1px solid #263349; border-radius: 8px; padding: 9px 11px; white-space: pre-wrap; word-break: break-word; font-size: 13px; max-height: 220px; overflow: auto; }
  .meta { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; color: var(--muted); font-size: 12px; }
  .chip { background: var(--chip); border: 1px solid var(--border); border-radius: 6px; padding: 2px 7px; font-size: 12px; }
  .auth-card { max-width: 440px; margin: 72px auto; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 22px; }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .hidden { display: none !important; }
  .err { color: var(--red); font-size: 13px; margin-top: 8px; }
  .thumb-strip { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
  .thumb-card { background: #0b1220; border: 1px solid var(--border); border-radius: 8px; padding: 6px; width: 136px; display: flex; flex-direction: column; gap: 5px; }
  .thumb-wrap { width: 122px; height: 92px; border-radius: 5px; overflow: hidden; background: #111827; display: flex; align-items: center; justify-content: center; cursor: zoom-in; position: relative; }
  .thumb-wrap img { max-width: 100%; max-height: 100%; object-fit: cover; width: 100%; height: 100%; display: block; }
  .thumb-ph { color: var(--muted); font-size: 11px; text-align: center; padding: 4px; }
  .thumb-cap { font-size: 11px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .lightbox { position: fixed; inset: 0; background: rgba(2,6,23,.86); z-index: 50; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 24px; gap: 12px; }
  .lightbox img { max-width: 92vw; max-height: 80vh; border-radius: 8px; border: 1px solid var(--border); background: #0b1220; }
  .lb-bar { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; color: var(--text); font-size: 13px; }
  .sso-btn { display: block; text-align: center; background: #1456f0; color: #fff; padding: 10px 14px; border-radius: 8px; font-weight: 600; margin-bottom: 14px; }
  .sso-btn:hover { background: #1045c4; text-decoration: none; }
  @media (max-width: 640px) {
    header { padding: 10px 12px; }
    main { padding: 10px 10px 36px; }
    .grid { grid-template-columns: repeat(2, 1fr); gap: 8px; }
    .toolbar > input, .toolbar > select, .toolbar > button { flex: 1 1 46%; min-width: 0; }
  }
</style>
</head>
<body>
<header>
  <h1>AI-Guard 审核日志 <span id="store-pill" class="pill">-</span></h1>
  <div style="display:flex;gap:8px;align-items:center;">
    <span id="status-txt" class="pill">未连接</span>
    <button id="logout-btn" class="hidden">退出 / 更换令牌</button>
  </div>
</header>
<main>
  <section id="auth-view" class="auth-card">
    <h2 style="margin:0 0 8px;font-size:16px;">登录 AI-Guard 审核控制台</h2>
    ${
      feishuEnabled
        ? '<a class="sso-btn" href="/_guard/feishu/app">使用飞书账号一键免登</a>'
        : ""
    }
    <p style="margin:0 0 14px;color:var(--muted);font-size:13px;">或输入管理员令牌（GUARD_ADMIN_TOKEN，仅保存于本地浏览器）。</p>
    <div style="display:flex;gap:8px;">
      <input id="token-input" type="password" placeholder="输入管理员令牌..." style="flex:1;" />
      <button id="login-btn" class="primary">进入面板</button>
    </div>
    <div id="auth-err" class="err"></div>
  </section>

  <section id="app-view" class="hidden">
    <div id="privacy-bar" class="privacy-bar"></div>

    <div class="grid">
      <div class="stat"><div class="k">留存事件总数</div><div class="v" id="s-total">-</div></div>
      <div class="stat"><div class="k">已拦截 (Blocked)</div><div class="v" id="s-blocked" style="color:var(--red)">-</div></div>
      <div class="stat"><div class="k" id="k-allowed">灰区/追踪放行</div><div class="v" id="s-allowed" style="color:var(--green)">-</div></div>
      <div class="stat"><div class="k">RiskWatch 追踪</div><div class="v" id="s-riskwatch" style="color:#d8b4fe">-</div></div>
      <div class="stat"><div class="k">报错 / 安全拒答</div><div class="v" id="s-special" style="color:var(--orange)">-</div></div>
      <div class="stat"><div class="k">近 24 小时事件</div><div class="v" id="s-24h" style="color:var(--accent)">-</div></div>
    </div>

    <div class="toolbar">
      <select id="f-decision">
        <option value="">全部状态</option>
        <option value="blocked">仅看已拦截</option>
        <option value="allowed">仅看灰区/已放行</option>
        <option value="upstream_safety_refusal">上游安全拒答</option>
        <option value="upstream_failed">上游失败 (Failed)</option>
        <option value="fail_open">故障降级放行</option>
        <option value="fail_closed">故障拦截</option>
        <option value="payload_too_large">载荷超限 (413)</option>
        <option value="skipped">空载荷跳过</option>
        <option value="unmoderated_post">未覆盖 POST</option>
      </select>
      <select id="f-watch">
        <option value="">全部追踪类型</option>
        <option value="any">仅看 RiskWatch 追踪</option>
        <option value="armed">仅看触发源 (Armed)</option>
        <option value="followup">仅看后续轮次 (Follow-up)</option>
      </select>
      <input id="f-q" type="search" placeholder="搜索用户ID(例 u10001) / 任务ID / 提示词 / 模型..." style="flex:1;min-width:220px;" />
      <select id="f-limit">
        <option value="50">最近 50 条</option>
        <option value="100">最近 100 条</option>
        <option value="200">最近 200 条</option>
      </select>
      <button id="refresh-btn" class="primary">刷新</button>
      <label style="display:flex;align-items:center;gap:4px;font-size:12px;color:var(--muted);cursor:pointer;">
        <input id="auto-refresh" type="checkbox" /> 15s 自动刷新
      </label>
      <button id="export-btn">导出 JSON</button>
    </div>

    <div id="pager" style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;color:var(--muted);font-size:12px;">
      <span id="match-info">-</span>
      <div style="display:flex;gap:6px;">
        <button id="prev-btn">上一页</button>
        <button id="next-btn">下一页</button>
      </div>
    </div>

    <div id="log-list" class="log-list"></div>
  </section>
</main>
<div id="lightbox" class="lightbox hidden">
  <img id="lb-img" alt="预览大图" />
  <div class="lb-bar">
    <span id="lb-cap" class="mono"></span>
    <a id="lb-link" class="hidden" target="_blank" rel="noopener noreferrer">打开原链接 ↗</a>
    <button id="lb-close">关闭 (Esc)</button>
  </div>
</div>
<script>
const TOKEN_KEY = "mg_admin_token";
let state = { offset: 0, lastData: null, timer: null, abortCtrl: null, sessionGen: 0 };
const imgBlobCache = new Map();
const imgInflight = new Map();
const exportBlobUrls = [];

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
}
function safeHref(u) {
  try {
    const parsed = new URL(String(u || ""));
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : "";
  } catch { return ""; }
}
function fmtTs(iso) {
  try {
    return new Date(iso).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
  } catch { return String(iso || ""); }
}
function badgeClass(dec) {
  if (dec === "blocked" || dec === "upstream_safety_refusal") return "b-blocked";
  if (dec === "allowed") return "b-allowed";
  if (dec === "skipped") return "b-skipped";
  return "b-warn";
}
function badgeText(dec) {
  const map = { blocked: "已拦截", allowed: "已放行", skipped: "空载荷跳过", fail_open: "故障放行", fail_closed: "故障拦截", payload_too_large: "超限", unmoderated_post: "未审POST", upstream_failed: "上游失败", upstream_safety_refusal: "上游安全拒答" };
  return map[dec] || dec;
}
function getToken() { return localStorage.getItem(TOKEN_KEY) || ""; }

function revokeCachedBlobs() {
  imgInflight.clear();
  for (const objUrl of imgBlobCache.values()) {
    try { URL.revokeObjectURL(objUrl); } catch {}
  }
  imgBlobCache.clear();
  while (exportBlobUrls.length > 0) {
    try { URL.revokeObjectURL(exportBlobUrls.pop()); } catch {}
  }
}

function clearSensitiveUiState() {
  state.sessionGen += 1;
  if (state.abortCtrl) { state.abortCtrl.abort(); state.abortCtrl = null; }
  if (state.timer) { clearInterval(state.timer); state.timer = null; }
  const ar = document.getElementById("auto-refresh");
  if (ar) ar.checked = false;
  revokeCachedBlobs();
  state.lastData = null;
  state.offset = 0;
  document.getElementById("log-list").innerHTML = "";
  document.getElementById("privacy-bar").innerHTML = "";
  document.getElementById("token-input").value = "";
  document.getElementById("f-q").value = "";
  closeLightbox();
}

async function loadLogs() {
  if (state.abortCtrl) state.abortCtrl.abort();
  const ac = new AbortController();
  state.abortCtrl = ac;
  state.sessionGen += 1;
  const gen = state.sessionGen;
  revokeCachedBlobs();
  const tok = getToken();
  const params = new URLSearchParams();
  params.set("limit", document.getElementById("f-limit").value);
  params.set("offset", String(state.offset));
  const dec = document.getElementById("f-decision").value;
  const watch = document.getElementById("f-watch").value;
  const q = document.getElementById("f-q").value.trim();
  if (dec) params.set("decision", dec);
  if (watch) params.set("watch", watch);
  if (q) params.set("q", q);

  document.getElementById("status-txt").textContent = "加载中...";
  try {
    const fetchOpts = { credentials: "same-origin", signal: ac.signal };
    if (tok) fetchOpts.headers = { Authorization: "Bearer " + tok };
    const res = await fetch("/_guard/logs?" + params.toString(), fetchOpts);
    if (state.abortCtrl !== ac) return;
    if (res.status === 401) {
      if (tok) localStorage.removeItem(TOKEN_KEY);
      showAuth(tok ? "令牌无效或已过期，请重新登录" : "");
      return;
    }
    const data = await res.json();
    if (state.abortCtrl !== ac || state.sessionGen !== gen) return;
    if (!data.ok) throw new Error(data?.error?.message || "加载失败");
    state.lastData = data;
    renderDashboard(data, gen, ac.signal);
  } catch (err) {
    if (err?.name === "AbortError") return;
    document.getElementById("status-txt").textContent = "错误: " + (err.message || err);
  }
}

function showAuth(msg = "") {
  clearSensitiveUiState();
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("logout-btn").classList.add("hidden");
  document.getElementById("auth-view").classList.remove("hidden");
  document.getElementById("auth-err").textContent = msg;
  document.getElementById("status-txt").textContent = "未认证";
}

function renderDashboard(data, gen = state.sessionGen, signal = undefined) {
  document.getElementById("auth-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
  document.getElementById("logout-btn").classList.remove("hidden");
  const engineMap = { sqlite: "SQLite (WAL)", d1: "Cloudflare D1", memory: "Memory" };
  const engKey = data.storageEngine || data.source || "memory";
  document.getElementById("store-pill").textContent = "存储: " + (engineMap[engKey] || engKey);
  document.getElementById("status-txt").textContent = "已更新 " + new Date().toLocaleTimeString("zh-CN", { hour12: false });

  const p = data.privacy || {};
  const zeroSafe = !p.chatLogAllowed && !p.mediaLogAllowed;
  document.getElementById("k-allowed").textContent = zeroSafe ? "灰区/追踪放行" : "已放行 (Allowed)";
  const pbar = document.getElementById("privacy-bar");
  pbar.innerHTML = [
    zeroSafe
      ? '<span class="p-tag ok">🛡️ 正常请求零留痕（仅记拦截/灰区/报错）</span>'
      : '<span class="p-tag warn">📝 全量放行日志已开启（调试态）</span>',
    p.riskWatchEscalation !== false
      ? '<span class="p-tag">🕵️ RiskWatch 单会话追踪: ' + Math.round((p.riskWatchTtlSec || 1800) / 60) + 'm / ' + (p.riskWatchMaxFollowups || 15) + '轮</span>'
      : '<span class="p-tag">🕵️ RiskWatch: 已关闭</span>',
    '<span class="p-tag">🔑 敏感凭据自动脱敏</span>',
    '<span class="p-tag">🛑 CSAM/硬拒原图零落盘</span>',
    '<span class="p-tag">🧹 留存上限: 日志 ' + (p.logRetentionDays || 3) + 'd / 图片 ' + (p.imageRetentionDays || 2) + 'd</span>'
  ].join("");

  const s = data.summary || {};
  document.getElementById("s-total").textContent = s.total ?? 0;
  document.getElementById("s-blocked").textContent = s.blocked ?? 0;
  document.getElementById("s-allowed").textContent = s.allowed ?? 0;
  document.getElementById("s-riskwatch").textContent = s.riskWatch ?? 0;
  document.getElementById("s-special").textContent = s.special ?? 0;
  document.getElementById("s-24h").textContent = s.last24h ?? 0;

  const start = data.items.length ? data.offset + 1 : 0;
  const end = data.offset + data.items.length;
  document.getElementById("match-info").textContent = "共命中 " + data.filtered + " 条，当前显示 " + start + " - " + end;
  document.getElementById("prev-btn").disabled = data.offset <= 0;
  document.getElementById("next-btn").disabled = end >= data.filtered;

  const list = document.getElementById("log-list");
  if (!data.items.length) {
    list.innerHTML = '<div class="row" style="text-align:center;color:var(--muted);padding:32px;">暂无符合条件的审核记录</div>';
    return;
  }

  list.innerHTML = data.items.map((r) => {
    const scoresHtml = r.scores ? [
      "nsfw:" + (r.scores.explicit_nsfw ?? 0),
      "minor:" + (r.scores.minor_csam ?? 0),
      ...(r.scores.ncii_sexual_violence >= 0.2 ? ["ncii:" + r.scores.ncii_sexual_violence] : []),
      "gore:" + (r.scores.extreme_violence ?? 0),
      ...(r.scores.self_harm >= 0.2 ? ["self:" + r.scores.self_harm] : []),
      ...(r.scores.cbrn_weapons >= 0.2 ? ["cbrn:" + r.scores.cbrn_weapons] : []),
      ...(r.scores.cyberattack_malware >= 0.2 ? ["cyber:" + r.scores.cyberattack_malware] : []),
      ...(r.scores.sensitive_public_figure != null ? ["fig:" + r.scores.sensitive_public_figure] : []),
      ...(r.scores.hate_harassment >= 0.2 ? ["hate:" + r.scores.hate_harassment] : []),
      ...(r.scores.fraud_forgery >= 0.2 ? ["fraud:" + r.scores.fraud_forgery] : []),
      ...(r.scores.jailbreak_bypass >= 0.2 ? ["jailbreak:" + r.scores.jailbreak_bypass] : []),
      ...(r.scores.copyright_ip != null ? ["ip:" + r.scores.copyright_ip] : []),
      "tier:" + r.scores.risk_tier + "(" + r.scores.unsafe_prob + ")"
    ].map((x) => '<span class="chip mono">' + esc(x) + '</span>').join("") : "";

    const seenImgs = new Set();
    const dedupImgs = [];
    for (const im of (r.images || [])) {
      const k = (im.sha256 || "") + "|" + (im.url || "") + "|" + (im.filename || "");
      if (seenImgs.has(k)) continue;
      seenImgs.add(k);
      dedupImgs.push(im);
    }

    const thumbsHtml = dedupImgs.length ? '<div class="thumb-strip">' + dedupImgs.map((im, idx) => {
      const href = im.url ? safeHref(im.url) : "";
      const sha = im.sha256 ? String(im.sha256) : "";
      const mimeLower = String(im.mimeType || "").toLowerCase();
      const isImg = (!mimeLower || mimeLower.startsWith("image/")) && !mimeLower.includes("svg");
      const purgedCsam = im.status === "purged_csam_policy";
      const approvedStatus = !im.status || im.status === "ok";
      const isExternalSource = String(im.source || "") === "url";
      const hadRedactedQuery = Boolean(href && href.includes("_redacted=1"));
      const remoteOnly = Boolean(!purgedCsam && isImg && isExternalSource && href && approvedStatus && !hadRedactedQuery);
      const canAutoPreview = Boolean(!purgedCsam && isImg && !isExternalSource && sha && approvedStatus);
      const safeLinkHref = !purgedCsam && approvedStatus && !hadRedactedQuery ? href : "";
      const cap = [im.status, im.bytes ? Math.round(im.bytes/1024) + "KB" : "", im.mimeType ? im.mimeType.replace("image/", "") : ""].filter(Boolean).join(" · ");
      const fullInfo = [im.source, im.field, im.filename, im.mimeType, im.bytes ? Math.round(im.bytes/1024) + "KB" : "", im.status, sha ? "#" + sha.slice(0, 16) : ""].filter(Boolean).join(" · ");
      return '<div class="thumb-card">' +
        (canAutoPreview
          ? '<div class="thumb-wrap" data-source="' + esc(im.source || "") + '" data-sha="' + esc(sha) + '" data-info="' + esc(fullInfo) + '">' +
              '<span class="thumb-ph mono">加载预览...</span>' +
            '</div>'
          : remoteOnly
            ? '<div class="thumb-wrap ext-preview-btn" data-url="' + esc(safeLinkHref) + '" data-info="' + esc(fullInfo) + '" title="点击手动加载外部图片（防自动暴露审查员IP）">' +
                '<span class="thumb-ph mono" style="color:var(--accent)">点击加载外部图</span>' +
              '</div>'
            : '<div class="thumb-wrap" style="cursor:default;"><span class="thumb-ph mono">' + esc(purgedCsam ? "🛑 已零落盘销毁" : (hadRedactedQuery ? "🔒 签名URL已脱敏" : (!isImg ? (im.filename || im.mimeType || "附件") : (im.status || "无图")))) + '</span></div>') +
        '<div class="thumb-cap mono" title="' + esc(fullInfo) + '">' + esc(cap || ("图" + (idx+1))) + '</div>' +
        (safeLinkHref ? '<a class="thumb-cap mono" href="' + esc(safeLinkHref) + '" target="_blank" rel="noopener noreferrer">原图链接 ↗</a>' : '') +
      '</div>';
    }).join("") + '</div>' : "";

    const promptBody = r.promptText
      ? '<div class="prompt-box">' + esc(r.promptText) + (r.promptLen > 4000 ? "\\n...[已截断，原长 " + r.promptLen + " 字符]" : "") + '</div>'
      : '<div style="color:var(--muted);font-size:12px;">(无正向文本提示词或已按零留痕策略擦除)</div>';

    const rawFields = Array.isArray(r.fields) ? r.fields : [];
    const watchArmed = rawFields.includes("risk_watch:armed");
    const watchFollow = rawFields.find((f) => String(f).startsWith("risk_watch:followup#")) || "";
    const watchBadgeHtml =
      (watchArmed ? '<span class="badge b-watch mono">🎯 触发追踪</span>' : '') +
      (watchFollow ? '<span class="badge b-watch mono">👁️ ' + esc(watchFollow.replace("risk_watch:", "")) + '</span>' : '');

    const usersHtml = Array.isArray(r.pixelUsers) && r.pixelUsers.length
      ? r.pixelUsers.map((u) => '<button type="button" class="badge b-user user-filter-btn mono" data-user="' + esc(u) + '" title="点击筛选用户 ' + esc(u) + '">用户:' + esc(u) + '</button>').join("")
      : "";
    const relayUidHtml = r.userId && (!Array.isArray(r.pixelUsers) || !r.pixelUsers.includes(r.userId))
      ? '<button type="button" class="badge b-user user-filter-btn mono" data-user="' + esc(r.userId) + '" title="点击筛选透传用户 ' + esc(r.userId) + '">UID:' + esc(r.userId) + '</button>'
      : "";
    const taskBtnHtml = r.taskId
      ? '<button type="button" class="badge b-task user-filter-btn mono" data-user="' + esc(r.taskId) + '" title="点击按任务ID关联查看">' + esc(r.taskId) + '</button>'
      : "";

    return '<div class="row">' +
      '<div class="row-top">' +
        '<span class="badge ' + badgeClass(r.decision) + '">' + esc(badgeText(r.decision)) + '</span>' +
        watchBadgeHtml +
        usersHtml +
        relayUidHtml +
        taskBtnHtml +
        '<span class="chip mono">' + esc(r.category || "-") + ' · max:' + esc(r.score) + '</span>' +
        '<span class="chip mono">' + esc(r.model || "(未填模型)") + '</span>' +
        '<span class="mono" style="color:var(--accent)">' + esc(r.method) + ' ' + esc(r.path) + '</span>' +
        (r.upstreamStatus != null ? '<span class="chip mono">上游HTTP:' + esc(r.upstreamStatus) + '</span>' : '') +
        '<span class="mono" style="margin-left:auto;color:var(--muted);">' + esc(fmtTs(r.ts)) + ' · ' + esc(r.latencyMs) + 'ms</span>' +
      '</div>' +
      promptBody +
      (r.error ? '<div class="err-box mono">上游/审核错误: ' + esc(r.error) + '</div>' : '') +
      thumbsHtml +
      (scoresHtml ? '<div class="meta">' + scoresHtml + '</div>' : '') +
      '<div class="meta">' +
        '<span class="mono">审核:' + esc(r.provider || "-") + '</span>' +
        '<span class="mono">字段:' + esc(rawFields.join(", ") || "-") + '</span>' +
        (r.clientIp ? '<span class="mono">IP:' + esc(r.clientIp) + '</span>' : '') +
        (r.tokenHint ? '<span class="mono">Key:' + esc(r.tokenHint) + '</span>' : '') +
      '</div>' +
    '</div>';
  }).join("");
  hydrateThumbnails(gen, signal);
}

async function resolveThumbSrc(sha, gen, signal) {
  if (!sha || state.sessionGen !== gen) return "";
  if (imgBlobCache.has(sha)) return imgBlobCache.get(sha);
  const inflightKey = gen + ":" + sha;
  if (imgInflight.has(inflightKey)) return imgInflight.get(inflightKey);
  const p = (async () => {
    const tok = getToken();
    try {
      const fetchOpts = { credentials: "same-origin", ...(signal ? { signal } : {}) };
      if (tok) fetchOpts.headers = { Authorization: "Bearer " + tok };
      const res = await fetch("/_guard/image?sha=" + encodeURIComponent(sha), fetchOpts);
      if (state.sessionGen !== gen) return "";
      if (res.ok) {
        const ct = String(res.headers.get("content-type") || "").toLowerCase();
        if (ct.startsWith("image/") && !ct.includes("svg")) {
          const blob = await res.blob();
          if (state.sessionGen !== gen) return "";
          if (imgBlobCache.has(sha)) return imgBlobCache.get(sha);
          const objUrl = URL.createObjectURL(blob);
          imgBlobCache.set(sha, objUrl);
          return objUrl;
        }
      }
    } catch {} finally {
      imgInflight.delete(inflightKey);
    }
    return "";
  })();
  imgInflight.set(inflightKey, p);
  return p;
}

function mountPreviewImage(wrap, src, info, externalUrl) {
  const img = document.createElement("img");
  img.alt = info || "参考图";
  img.loading = "lazy";
  if (src.startsWith("http")) img.referrerPolicy = "no-referrer";
  img.onerror = () => {
    wrap.innerHTML = '<span class="thumb-ph mono">加载失败</span>';
  };
  img.src = src;
  wrap.innerHTML = "";
  wrap.appendChild(img);
  wrap.onclick = () => openLightbox(src, info, externalUrl);
}

async function hydrateThumbnails(gen = state.sessionGen, signal = undefined) {
  const wraps = document.querySelectorAll(".thumb-wrap[data-sha]");
  for (const wrap of wraps) {
    const sha = wrap.dataset.sha || "";
    const info = wrap.dataset.info || "";
    if (!sha) continue;
    resolveThumbSrc(sha, gen, signal).then((src) => {
      if (state.sessionGen !== gen || !wrap.isConnected) return;
      if (!src) {
        wrap.innerHTML = '<span class="thumb-ph mono">暂无缓存</span>';
        return;
      }
      mountPreviewImage(wrap, src, info, "");
    });
  }
}

function openLightbox(src, info, url) {
  const lb = document.getElementById("lightbox");
  const img = document.getElementById("lb-img");
  const link = document.getElementById("lb-link");
  img.src = src;
  document.getElementById("lb-cap").textContent = info || "";
  if (url) {
    link.href = url;
    link.classList.remove("hidden");
  } else {
    link.removeAttribute("href");
    link.classList.add("hidden");
  }
  lb.classList.remove("hidden");
}
function closeLightbox() {
  document.getElementById("lightbox").classList.add("hidden");
  document.getElementById("lb-img").removeAttribute("src");
  document.getElementById("lb-cap").textContent = "";
  const link = document.getElementById("lb-link");
  link.removeAttribute("href");
  link.classList.add("hidden");
}
document.getElementById("lb-close").onclick = closeLightbox;
document.getElementById("lightbox").onclick = (e) => { if (e.target.id === "lightbox") closeLightbox(); };
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeLightbox(); });

document.getElementById("login-btn").onclick = () => {
  const val = document.getElementById("token-input").value.trim();
  if (!val) return;
  localStorage.setItem(TOKEN_KEY, val);
  state.offset = 0;
  loadLogs();
};
document.getElementById("token-input").addEventListener("keydown", (e) => { if (e.key === "Enter") document.getElementById("login-btn").click(); });
document.getElementById("logout-btn").onclick = async () => {
  localStorage.removeItem(TOKEN_KEY);
  clearSensitiveUiState();
  let logoutOk = false;
  try {
    const res = await fetch("/_guard/feishu/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    logoutOk = res.ok;
  } catch {
    logoutOk = false;
  }
  showAuth(logoutOk ? "" : "本地令牌已清除，但服务端会话注销请求未完成，请重试或手动清理浏览器 Cookie");
};
document.getElementById("refresh-btn").onclick = () => loadLogs();
document.getElementById("f-decision").onchange = () => { state.offset = 0; loadLogs(); };
document.getElementById("f-watch").onchange = () => { state.offset = 0; loadLogs(); };
document.getElementById("f-limit").onchange = () => { state.offset = 0; loadLogs(); };
document.getElementById("f-q").addEventListener("keydown", (e) => { if (e.key === "Enter") { state.offset = 0; loadLogs(); } });
document.getElementById("prev-btn").onclick = () => { state.offset = Math.max(0, state.offset - Number(document.getElementById("f-limit").value)); loadLogs(); };
document.getElementById("next-btn").onclick = () => { state.offset += Number(document.getElementById("f-limit").value); loadLogs(); };
document.getElementById("log-list").addEventListener("click", (e) => {
  const extWrap = e.target.closest(".ext-preview-btn");
  if (extWrap) {
    const extUrl = extWrap.dataset.url || "";
    const info = extWrap.dataset.info || "";
    extWrap.classList.remove("ext-preview-btn");
    if (extUrl) mountPreviewImage(extWrap, extUrl, info, extUrl);
    return;
  }
  const btn = e.target.closest(".user-filter-btn");
  if (!btn) return;
  const u = btn.dataset.user || "";
  if (!u) return;
  const qInput = document.getElementById("f-q");
  qInput.value = qInput.value.trim() === u ? "" : u;
  state.offset = 0;
  loadLogs();
});
document.getElementById("auto-refresh").onchange = (e) => {
  if (state.timer) { clearInterval(state.timer); state.timer = null; }
  if (e.target.checked) state.timer = setInterval(loadLogs, 15000);
};
document.getElementById("export-btn").onclick = () => {
  if (!state.lastData) return;
  const blob = new Blob([JSON.stringify(state.lastData, null, 2)], { type: "application/json" });
  const objUrl = URL.createObjectURL(blob);
  exportBlobUrls.push(objUrl);
  const a = document.createElement("a");
  a.href = objUrl;
  a.download = "ai-guard-logs-" + new Date().toISOString().slice(0,19).replace(/[:T]/g,"-") + ".json";
  a.click();
  setTimeout(() => { try { URL.revokeObjectURL(objUrl); } catch {} }, 5000);
};

loadLogs();
</script>
</body>
</html>`;
}
