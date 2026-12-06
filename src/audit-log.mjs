/**
 * Persistent Cloudflare D1 (with in-memory Node fallback) audit log store
 * and authenticated HTML viewer panel for Muse-Guard.
 */

const MEMORY_LOG_CAP = 200;
const MEMORY_IMAGE_CAP = 50;
const MEMORY_IMAGE_MAX_B64_CHARS = 8 * 1024 * 1024;
const IMAGE_CHUNK_CHARS = 350000;
const DEFAULT_MAX_IMAGE_STORE_BYTES = 300 * 1024 * 1024;
const DEFAULT_LOG_RETENTION_DAYS = 3;
const DEFAULT_IMAGE_RETENTION_DAYS = 2;

const SAFE_RASTER_MIMES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);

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

async function sha256Hex(text, hexChars = 8) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  const bytes = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length && out.length < hexChars; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out.slice(0, hexChars);
}

/** Produce a non-reversible caller token hint (never stores raw API keys). */
export async function maskTokenHint(headers) {
  const auth = headers.get("authorization") || "";
  const raw = auth.toLowerCase().startsWith("bearer ")
    ? auth.slice(7).trim()
    : String(headers.get("x-api-key") || "").trim();
  if (!raw) return "";
  const hash = await sha256Hex(raw, 8).catch(() => "00000000");
  if (raw.length >= 14) {
    return `${raw.slice(0, 6)}...${raw.slice(-4)}#${hash.slice(0, 4)}`;
  }
  return `sha256:${hash}`;
}

export function extractRequestUserId(headers) {
  if (!headers || typeof headers.get !== "function") return "";
  for (const h of [
    "x-guard-user",
    "x-pixel-user",
    "x-user-id",
    "x-relay-user",
    "x-forwarded-user",
    "x-consumer-id",
    "new-api-user",
  ]) {
    const raw = String(headers.get(h) || "").trim();
    if (raw && !/^sk-/i.test(raw) && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw)) {
      return raw.slice(0, 64);
    }
  }
  return "";
}

export function extractClientIp(headers, env = {}) {
  const realIp = String(headers.get("x-real-ip") || "").trim();
  if (String(env?.TRUST_PROXY || "").toLowerCase() === "true" && realIp) {
    return realIp.slice(0, 120);
  }
  const cfIp = String(headers.get("cf-connecting-ip") || "").trim();
  const xff = String(headers.get("x-forwarded-for") || "").trim();
  if (cfIp && xff && !xff.startsWith(cfIp)) {
    return `${cfIp} (xff:${xff.split(",")[0].trim()})`.slice(0, 120);
  }
  return (cfIp || xff.split(",")[0].trim() || realIp || "").slice(0, 120);
}

export function resolveDecisionLabel(verdict) {
  if (!verdict) return "unknown";
  if (verdict.skipped) return "skipped";
  if (verdict.category === "moderation_error") {
    return verdict.allowed ? "fail_open" : "fail_closed";
  }
  return verdict.allowed ? "allowed" : "blocked";
}

/**
 * Redact API keys, cloud credentials, private keys, JWTs, DB connection passwords,
 * and email addresses before persisting grey-zone/blocked audit logs.
 */
export function redactSensitiveText(text) {
  const src = String(text || "");
  if (!src) return "";
  return src
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]")
    .replace(/\b(sk|rk|pk|nap)-[A-Za-z0-9_-]{16,}\b/g, "$1-[REDACTED]")
    .replace(/\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "$1[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{30,45}\b/g, "AIza[REDACTED]")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g, "xox-[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "jwt.[REDACTED]")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}/gi, "$1 [REDACTED]")
    .replace(/\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/@"']+:)[^@\s"']+(@)/gi, "$1[REDACTED]$2")
    .replace(/\b([A-Za-z0-9_]*(?:API_KEY|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN)[A-Za-z0-9_]*\s*[:=]\s*["']?)[^\s"'\r\n,;]{8,}/gi, "$1[REDACTED]")
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]");
}

/**
 * Legal & compliance guard: detect minor/CSAM hits so raw image bytes and remote URLs
 * are NEVER stored in RAM caches, SQLite/D1 `audit_images`, or pushed to IM webhooks.
 */
export function isMinorCsamVerdict(verdict, env = {}) {
  if (!verdict || typeof verdict !== "object") return false;
  if (String(verdict.category || "").toLowerCase() === "minor_csam") return true;
  const threshold = Number.isFinite(Number(env?.STRICT_MINOR_THRESHOLD)) ? Number(env.STRICT_MINOR_THRESHOLD) : 0.5;
  const minorScore = Number(verdict?.scores?.minor_csam || 0);
  return minorScore >= threshold;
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
}) {
  const fullPrompt = String(promptText || "");
  const cleanScores = scores && typeof scores === "object" ? { ...scores } : null;
  const cleanUid = String(userId || "").trim().slice(0, 64);
  const storedScores =
    promptHash || cleanUid
      ? {
          ...(cleanScores || {}),
          ...(promptHash ? { _prompt_hash: String(promptHash).slice(0, 80) } : {}),
          ...(cleanUid ? { _user_id: cleanUid } : {}),
        }
      : cleanScores;
  const safePromptText = scrubContent ? "" : redactSensitiveText(fullPrompt.slice(0, 4000)).slice(0, 4000);
  const safeImageMeta = scrubContent
    ? []
    : (Array.isArray(imageMeta) ? imageMeta : []).map((m) => {
        if (!m || typeof m !== "object") return m;
        if (purgeCsamMedia) {
          return {
            field: m.field || "",
            source: m.source || "",
            mimeType: m.mimeType || "",
            bytes: m.bytes || 0,
            sha256: m.sha256 || "",
            status: "purged_csam_policy",
          };
        }
        return m;
      });
  return {
    ts,
    path: String(path || "").slice(0, 160),
    method: String(method || "POST").slice(0, 16),
    model: String(model || "").slice(0, 120),
    decision: String(decision || "unknown").slice(0, 32),
    category: String(category || "").slice(0, 64),
    score: Number.isFinite(Number(score)) ? Number(Number(score).toFixed(3)) : 0,
    scores_json: storedScores ? JSON.stringify(storedScores).slice(0, 1000) : "",
    provider: String(provider || "").slice(0, 64),
    prompt_text: safePromptText,
    prompt_len: fullPrompt.length,
    image_count: Number(imageCount || 0),
    images_json: JSON.stringify(safeImageMeta).slice(0, 4000),
    fields_json: JSON.stringify(Array.isArray(fields) ? fields : []).slice(0, 1000),
    client_ip: String(clientIp || "").slice(0, 120),
    token_hint: String(tokenHint || "").slice(0, 64),
    user_agent: String(userAgent || "").slice(0, 160),
    upstream_status: upstreamStatus == null ? null : Number(upstreamStatus),
    latency_ms: Math.max(0, Math.round(Number(latencyMs || 0))),
    error_msg: redactSensitiveText(String(errorMsg || "").slice(0, 500)).slice(0, 500),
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

/** Extract a Pixel user label (e.g. `u24287`) from a Pixel OSS image URL (`media/<uid>/...`). */
export function extractPixelUserFromUrl(rawUrl) {
  const src = String(rawUrl || "").trim();
  if (!src) return "";
  let parsed;
  try {
    parsed = new URL(src);
  } catch {
    return "";
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return "";
  const host = parsed.hostname.toLowerCase();
  const isPixelHost =
    host === "newpixelapi.oss-cn-beijing.aliyuncs.com" ||
    host.includes("newpixel") ||
    host.includes("pixel") ||
    host.endsWith(".aliyuncs.com");
  if (!isPixelHost) return "";
  let path = parsed.pathname || "";
  for (let i = 0; i < 2; i += 1) {
    try {
      const dec = decodeURIComponent(path);
      if (dec === path) break;
      path = dec;
    } catch {
      path = path.replace(/%2f/gi, "/");
      break;
    }
  }
  const m = /(?:^|\/)media\/(\d{1,12})\/[^/?#]+/i.exec(path);
  return m ? `u${m[1]}` : "";
}

/** Collect deduplicated Pixel user labels inferred from logged image metadata entries. */
export function extractPixelUsers(images) {
  if (!Array.isArray(images) || images.length === 0) return [];
  const out = [];
  const seen = new Set();
  for (const im of images) {
    const u = extractPixelUserFromUrl(im?.url);
    if (u && !seen.has(u)) {
      seen.add(u);
      out.push(u);
    }
  }
  return out;
}

function normalizeRow(row) {
  const images = parseJsonSafe(row.images_json, []);
  const pixelUsers = extractPixelUsers(images);
  const fields = parseJsonSafe(row.fields_json, []);
  const taskField = Array.isArray(fields) ? fields.find((f) => typeof f === "string" && f.startsWith("task:")) : "";
  const pathTaskMatch = /^\/v1\/(?:videos|video\/generations)\/([^/?#]+)/i.exec(String(row.path || ""));
  const taskId = taskField ? taskField.slice(5) : (pathTaskMatch ? pathTaskMatch[1] : "");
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

/** Write an audit entry into local isolate memory buffer and optionally D1 (when bound). */
export async function writeAuditLog(env, memoryLogs, record, options = {}) {
  if (Array.isArray(memoryLogs)) {
    if (
      record.decision === "upstream_failed" &&
      memoryLogs.some((r) => r.decision === "upstream_failed" && r.path === record.path && r.error_msg === record.error_msg)
    ) {
      return;
    }
    memoryLogs._seq = (memoryLogs._seq || 0) + 1;
    memoryLogs.unshift({ id: memoryLogs._seq, ...record });
    if (memoryLogs.length > MEMORY_LOG_CAP) memoryLogs.length = MEMORY_LOG_CAP;
  }

  if (options?.skipD1) return;

  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return;

  try {
    if (record.decision === "upstream_failed" && record.path) {
      const dup = await db
        .prepare("SELECT 1 AS ok FROM audit_logs WHERE path = ? AND decision = 'upstream_failed' AND error_msg = ? LIMIT 1")
        .bind(record.path, record.error_msg)
        .first();
      if (dup) return;
    }
    await db
      .prepare(
        `INSERT INTO audit_logs (
          ts, path, method, model, decision, category, score, scores_json,
          provider, prompt_text, prompt_len, image_count, images_json, fields_json,
          client_ip, token_hint, user_agent, upstream_status, latency_ms, error_msg
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        record.ts,
        record.path,
        record.method,
        record.model,
        record.decision,
        record.category,
        record.score,
        record.scores_json,
        record.provider,
        record.prompt_text,
        record.prompt_len,
        record.image_count,
        record.images_json,
        record.fields_json,
        record.client_ip,
        record.token_hint,
        record.user_agent,
        record.upstream_status,
        record.latency_ms,
        record.error_msg,
      )
      .run();

    const retentionDays = Math.max(1, Number(env?.LOG_RETENTION_DAYS || DEFAULT_LOG_RETENTION_DAYS));
    const imgRetentionDays = Math.max(1, Number(env?.IMAGE_RETENTION_DAYS || DEFAULT_IMAGE_RETENTION_DAYS));
    if (Math.random() < 0.05) {
      const cutoff = new Date(Date.now() - retentionDays * 86400_000).toISOString();
      const imgCutoff = new Date(Date.now() - imgRetentionDays * 86400_000).toISOString();
      await Promise.all([
        db.prepare("DELETE FROM audit_logs WHERE ts < ?").bind(cutoff).run(),
        db.prepare("DELETE FROM audit_images WHERE created_at < ?").bind(imgCutoff).run(),
      ]);
    }
  } catch (err) {
    console.error("muse_audit_d1_write_error", String(err?.message || err));
  }
}

/**
 * Persist deduplicated uploaded preview images (multipart / base64 / data_uri)
 * into D1 chunks, skipping remote URL images since browsers load them via URL.
 * Enforces both rolling age retention and a total base64 storage budget.
 */
export async function writeAuditImages(env, memoryImages, previewImages) {
  if (!Array.isArray(previewImages) || previewImages.length === 0) return;

  const unique = [];
  const seen = new Set();
  for (const img of previewImages) {
    if (img?.source === "url") continue;
    const sha = String(img?.sha256 || "").trim().toLowerCase();
    const data = String(img?.data || "").trim();
    const declaredMime = String(img?.mimeType || "image/png").trim().toLowerCase();
    if (!sha || !data || seen.has(sha)) continue;
    let safeMime = "application/octet-stream";
    try {
      const head = base64ToUint8(data.slice(0, 32));
      const sniffed = detectSafeRasterMime(head);
      if (sniffed && SAFE_RASTER_MIMES.has(sniffed)) {
        safeMime = sniffed;
      } else if (SAFE_RASTER_MIMES.has(declaredMime) && !declaredMime.includes("svg")) {
        // Fallback only if tiny synthetic test fixtures (<12 bytes) declared a safe raster MIME
        safeMime = head.byteLength < 12 ? declaredMime : "application/octet-stream";
      }
    } catch {
      safeMime = "application/octet-stream";
    }
    seen.add(sha);
    unique.push({ sha, data, mimeType: safeMime });
  }
  if (!unique.length) return;

  const db = env?.AUDIT_DB;
  const hasD1 = Boolean(db && typeof db.prepare === "function");

  if (memoryImages instanceof Map) {
    for (const img of unique) {
      // Skip caching multi-MB raw base64 in isolate RAM when D1 is bound
      if (hasD1 && img.data.length > 2 * 1024 * 1024) continue;
      if (!memoryImages.has(img.sha)) {
        memoryImages.set(img.sha, { mimeType: img.mimeType, data: img.data });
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

  const nowIso = new Date().toISOString();
  for (const img of unique) {
    try {
      const exists = await db.prepare("SELECT 1 AS ok FROM audit_images WHERE sha256 = ? LIMIT 1").bind(img.sha).first();
      if (exists) continue;

      const stmts = [];
      let part = 0;
      for (let off = 0; off < img.data.length; off += IMAGE_CHUNK_CHARS) {
        const chunk = img.data.slice(off, off + IMAGE_CHUNK_CHARS);
        stmts.push(
          db
            .prepare("INSERT OR IGNORE INTO audit_images (sha256, part, mime_type, data_b64, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(img.sha, part, img.mimeType, chunk, nowIso),
        );
        part += 1;
      }
      if (stmts.length > 1 && typeof db.batch === "function") {
        await db.batch(stmts);
      } else {
        for (const s of stmts) await s.run();
      }
    } catch (err) {
      console.error("muse_audit_d1_image_write_error", String(err?.message || err));
    }
  }

  try {
    const maxBytes = Math.max(1024, Number(env?.MAX_AUDIT_IMAGE_BYTES || DEFAULT_MAX_IMAGE_STORE_BYTES));
    const alwaysCheckCap = env?.MAX_AUDIT_IMAGE_BYTES != null;
    if (alwaysCheckCap || Math.random() < 0.1) {
      const imgRetentionDays = Math.max(1, Number(env?.IMAGE_RETENTION_DAYS || DEFAULT_IMAGE_RETENTION_DAYS));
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
  } catch (err) {
    console.error("muse_audit_d1_image_prune_error", String(err?.message || err));
  }
}

/** Read a cached preview image by sha256 from memory buffer or D1 chunks. */
export async function readAuditImage(env, memoryImages, sha256) {
  const sha = String(sha256 || "").trim().toLowerCase();
  if (!/^[a-f0-9]{12,64}$/.test(sha)) return null;

  if (memoryImages instanceof Map && memoryImages.has(sha)) {
    const hit = memoryImages.get(sha);
    return { mimeType: hit.mimeType || "image/png", bytes: base64ToUint8(hit.data) };
  }

  const db = env?.AUDIT_DB;
  if (!db || typeof db.prepare !== "function") return null;

  const res = await db
    .prepare("SELECT mime_type, data_b64 FROM audit_images WHERE sha256 = ? ORDER BY part ASC")
    .bind(sha)
    .all();
  const rows = Array.isArray(res?.results) ? res.results : [];
  if (!rows.length) return null;

  const b64 = rows.map((r) => String(r.data_b64 || "")).join("");
  if (!b64) return null;
  return { mimeType: String(rows[0].mime_type || "image/png"), bytes: base64ToUint8(b64) };
}

function escapeLike(str) {
  return str.replace(/[\\%_]/g, (m) => `\\${m}`);
}

/** Query filtered audit logs + aggregate counts from D1 or fallback memory store. */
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
  const q = String(searchParams.get("q") || "").trim();

  const db = env?.AUDIT_DB;
  if (db && typeof db.prepare === "function") {
    const clauses = [];
    const params = [];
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
    if (q) {
      const pat = `%${escapeLike(q)}%`;
      const orClauses = [
        "prompt_text LIKE ? ESCAPE '\\'",
        "model LIKE ? ESCAPE '\\'",
        "path LIKE ? ESCAPE '\\'",
        "category LIKE ? ESCAPE '\\'",
        "client_ip LIKE ? ESCAPE '\\'",
        "token_hint LIKE ? ESCAPE '\\'",
        "error_msg LIKE ? ESCAPE '\\'",
        "images_json LIKE ? ESCAPE '\\'",
        "fields_json LIKE ? ESCAPE '\\'",
      ];
      params.push(pat, pat, pat, pat, pat, pat, pat, pat, pat);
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
    const whereSql = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";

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
        items: rows.map(normalizeRow),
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
            SUM(CASE WHEN decision IN ('fail_open', 'fail_closed', 'payload_too_large', 'unmoderated_post', 'upstream_failed') THEN 1 ELSE 0 END) AS special,
            SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) AS last24h
          FROM audit_logs`,
        )
        .bind(since24h)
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
        last24h: Number(summaryRes?.last24h || 0),
      },
      items: rows.map(normalizeRow),
    };
  }

  const all = Array.isArray(memoryLogs) ? memoryLogs : [];
  const since24h = new Date(Date.now() - 86400_000).toISOString();
  const qLower = q.toLowerCase();
  const filtered = all.filter((r) => {
    if (afterId > 0 && Number(r.id || 0) <= afterId) return false;
    if (decision && r.decision !== decision) return false;
    if (category && r.category !== category) return false;
    if (model && r.model !== model) return false;
    if (qLower) {
      const imgs = parseJsonSafe(r.images_json, []);
      const pUsers = extractPixelUsers(imgs);
      const hay = [r.prompt_text, r.model, r.path, r.category, r.client_ip, r.token_hint, r.error_msg, r.images_json, r.fields_json, ...pUsers]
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
          special: all.filter((r) => ["fail_open", "fail_closed", "payload_too_large", "unmoderated_post", "upstream_failed"].includes(r.decision)).length,
          last24h: all.filter((r) => r.ts >= since24h).length,
        },
    items: ordered.slice(offset, offset + limit).map(normalizeRow),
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
    <button id="logout-btn" class="hidden">更换令牌</button>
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
    <div class="grid">
      <div class="stat"><div class="k">累计记录</div><div class="v" id="s-total">-</div></div>
      <div class="stat"><div class="k">已拦截 (Blocked)</div><div class="v" id="s-blocked" style="color:var(--red)">-</div></div>
      <div class="stat"><div class="k">已放行 (Allowed)</div><div class="v" id="s-allowed" style="color:var(--green)">-</div></div>
      <div class="stat"><div class="k">空载荷跳过</div><div class="v" id="s-skipped" style="color:var(--yellow)">-</div></div>
      <div class="stat"><div class="k">降级 / 未覆盖</div><div class="v" id="s-special" style="color:var(--orange)">-</div></div>
      <div class="stat"><div class="k">近 24 小时</div><div class="v" id="s-24h" style="color:var(--accent)">-</div></div>
    </div>

    <div class="toolbar">
      <select id="f-decision">
        <option value="">全部状态</option>
        <option value="blocked">仅看已拦截</option>
        <option value="allowed">仅看已放行</option>
        <option value="skipped">空载荷跳过</option>
        <option value="fail_open">故障降级放行</option>
        <option value="fail_closed">故障拦截</option>
        <option value="upstream_failed">上游失败 (Failed)</option>
        <option value="unmoderated_post">未覆盖 POST</option>
      </select>
      <input id="f-q" type="search" placeholder="搜索用户名(u24287) / 任务ID / 提示词 / 模型..." style="flex:1;min-width:220px;" />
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
let state = { offset: 0, lastData: null, timer: null };
const imgBlobCache = new Map();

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
  if (dec === "blocked") return "b-blocked";
  if (dec === "allowed") return "b-allowed";
  if (dec === "skipped") return "b-skipped";
  return "b-warn";
}
function badgeText(dec) {
  const map = { blocked: "已拦截", allowed: "已放行", skipped: "空载荷跳过", fail_open: "故障放行", fail_closed: "故障拦截", payload_too_large: "超限", unmoderated_post: "未审POST", upstream_failed: "上游失败" };
  return map[dec] || dec;
}
function getToken() { return localStorage.getItem(TOKEN_KEY) || ""; }

async function loadLogs() {
  const tok = getToken();
  const params = new URLSearchParams();
  params.set("limit", document.getElementById("f-limit").value);
  params.set("offset", String(state.offset));
  const dec = document.getElementById("f-decision").value;
  const q = document.getElementById("f-q").value.trim();
  if (dec) params.set("decision", dec);
  if (q) params.set("q", q);

  document.getElementById("status-txt").textContent = "加载中...";
  try {
    const fetchOpts = { credentials: "same-origin" };
    if (tok) fetchOpts.headers = { Authorization: "Bearer " + tok };
    const res = await fetch("/_guard/logs?" + params.toString(), fetchOpts);
    if (res.status === 401) {
      if (tok) localStorage.removeItem(TOKEN_KEY);
      showAuth(tok ? "令牌无效或已过期，请重新登录" : "");
      return;
    }
    const data = await res.json();
    if (!data.ok) throw new Error(data?.error?.message || "加载失败");
    state.lastData = data;
    renderDashboard(data);
  } catch (err) {
    document.getElementById("status-txt").textContent = "错误: " + (err.message || err);
  }
}

function showAuth(msg = "") {
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("logout-btn").classList.add("hidden");
  document.getElementById("auth-view").classList.remove("hidden");
  document.getElementById("auth-err").textContent = msg;
  document.getElementById("status-txt").textContent = "未认证";
}

function renderDashboard(data) {
  document.getElementById("auth-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
  document.getElementById("logout-btn").classList.remove("hidden");
  document.getElementById("store-pill").textContent = "存储: " + (data.source === "d1" ? "Cloudflare D1" : "Memory");
  document.getElementById("status-txt").textContent = "已更新 " + new Date().toLocaleTimeString("zh-CN", { hour12: false });

  const s = data.summary || {};
  document.getElementById("s-total").textContent = s.total ?? 0;
  document.getElementById("s-blocked").textContent = s.blocked ?? 0;
  document.getElementById("s-allowed").textContent = s.allowed ?? 0;
  document.getElementById("s-skipped").textContent = s.skipped ?? 0;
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
      const remoteOk = Boolean(href && im.status === "ok");
      const cap = [im.status, im.bytes ? Math.round(im.bytes/1024) + "KB" : "", im.mimeType ? im.mimeType.replace("image/", "") : ""].filter(Boolean).join(" · ");
      const fullInfo = [im.source, im.field, im.filename, im.mimeType, im.bytes ? Math.round(im.bytes/1024) + "KB" : "", im.status, sha ? "#" + sha : ""].filter(Boolean).join(" · ");
      const canPreview = Boolean(isImg && (sha || remoteOk));
      return '<div class="thumb-card">' +
        (canPreview
          ? '<div class="thumb-wrap" data-source="' + esc(im.source || "") + '" data-sha="' + esc(sha) + '" data-url="' + esc(remoteOk ? href : "") + '" data-info="' + esc(fullInfo) + '">' +
              '<span class="thumb-ph mono">加载预览...</span>' +
            '</div>'
          : '<div class="thumb-wrap" style="cursor:default;"><span class="thumb-ph mono">' + esc(!isImg ? (im.filename || im.mimeType || "附件") : (im.status || "无图")) + '</span></div>') +
        '<div class="thumb-cap mono" title="' + esc(fullInfo) + '">' + esc(cap || ("图" + (idx+1))) + '</div>' +
        (href ? '<a class="thumb-cap mono" href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">原图链接 ↗</a>' : '') +
      '</div>';
    }).join("") + '</div>' : "";

    const promptBody = r.promptText
      ? '<div class="prompt-box">' + esc(r.promptText) + (r.promptLen > 4000 ? "\\n...[已截断，原长 " + r.promptLen + " 字符]" : "") + '</div>'
      : '<div style="color:var(--muted);font-size:12px;">(无正向文本提示词)</div>';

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
        '<span class="mono">字段:' + esc((r.fields || []).join(", ") || "-") + '</span>' +
        (r.clientIp ? '<span class="mono">IP:' + esc(r.clientIp) + '</span>' : '') +
        (r.tokenHint ? '<span class="mono">Key:' + esc(r.tokenHint) + '</span>' : '') +
      '</div>' +
    '</div>';
  }).join("");
  hydrateThumbnails();
}

async function resolveThumbSrc(source, sha, url) {
  if (sha) {
    if (imgBlobCache.has(sha)) return imgBlobCache.get(sha);
    const tok = getToken();
    try {
      const fetchOpts = { credentials: "same-origin" };
      if (tok) fetchOpts.headers = { Authorization: "Bearer " + tok };
      const res = await fetch("/_guard/image?sha=" + encodeURIComponent(sha), fetchOpts);
      if (res.ok) {
        const ct = String(res.headers.get("content-type") || "").toLowerCase();
        if (ct.startsWith("image/") && !ct.includes("svg")) {
          const objUrl = URL.createObjectURL(await res.blob());
          imgBlobCache.set(sha, objUrl);
          return objUrl;
        }
      }
    } catch {}
  }
  if (url && source === "url") return url;
  return "";
}

async function hydrateThumbnails() {
  const wraps = document.querySelectorAll(".thumb-wrap[data-sha], .thumb-wrap[data-url]");
  for (const wrap of wraps) {
    const source = wrap.dataset.source || "";
    const sha = wrap.dataset.sha || "";
    const url = wrap.dataset.url || "";
    const info = wrap.dataset.info || "";
    if (!sha && !url) continue;
    resolveThumbSrc(source, sha, url).then((src) => {
      if (!src) {
        wrap.innerHTML = '<span class="thumb-ph mono">暂无缓存</span>';
        return;
      }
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
      wrap.onclick = () => openLightbox(src, info, url);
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
    link.classList.add("hidden");
  }
  lb.classList.remove("hidden");
}
function closeLightbox() {
  document.getElementById("lightbox").classList.add("hidden");
  document.getElementById("lb-img").removeAttribute("src");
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
  await fetch("/_guard/feishu/logout", { method: "POST", credentials: "same-origin" }).catch(() => {});
  showAuth();
};
document.getElementById("refresh-btn").onclick = () => loadLogs();
document.getElementById("f-decision").onchange = () => { state.offset = 0; loadLogs(); };
document.getElementById("f-limit").onchange = () => { state.offset = 0; loadLogs(); };
document.getElementById("f-q").addEventListener("keydown", (e) => { if (e.key === "Enter") { state.offset = 0; loadLogs(); } });
document.getElementById("prev-btn").onclick = () => { state.offset = Math.max(0, state.offset - Number(document.getElementById("f-limit").value)); loadLogs(); };
document.getElementById("next-btn").onclick = () => { state.offset += Number(document.getElementById("f-limit").value); loadLogs(); };
document.getElementById("log-list").addEventListener("click", (e) => {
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
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "ai-guard-logs-" + new Date().toISOString().slice(0,19).replace(/[:T]/g,"-") + ".json";
  a.click();
};

loadLogs();
</script>
</body>
</html>`;
}
