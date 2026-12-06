/**
 * Zero-dependency Cloudflare D1-compatible adapter backed by Node.js built-in `node:sqlite`.
 * Allows `muse-guard` (audit-log.mjs, feishu.mjs, proxy.mjs) to run unmodified on GCE / VPS
 * with persistent WAL-mode SQLite storage and zero daily read/write row limits.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const INIT_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS audit_logs (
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
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_decision_ts ON audit_logs (decision, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_model_ts ON audit_logs (model, ts DESC);

CREATE TABLE IF NOT EXISTS audit_images (
  sha256 TEXT NOT NULL,
  part INTEGER NOT NULL,
  mime_type TEXT NOT NULL,
  data_b64 TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (sha256, part)
);
CREATE INDEX IF NOT EXISTS idx_audit_images_created ON audit_images (created_at);

CREATE TABLE IF NOT EXISTS suppressed_media (
  sha256 TEXT PRIMARY KEY,
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
`;

function normalizeParam(val) {
  if (val === undefined) return null;
  if (typeof val === "boolean") return val ? 1 : 0;
  return val;
}

function toPlainRow(row) {
  if (!row || typeof row !== "object") return null;
  return { ...row };
}

class SqliteD1PreparedStatement {
  constructor(db, sql, params = []) {
    this._db = db;
    this._sql = sql;
    this._params = params;
  }

  bind(...args) {
    return new SqliteD1PreparedStatement(this._db, this._sql, args.map(normalizeParam));
  }

  _execFirstSync(colName) {
    const stmt = this._db.prepare(this._sql);
    const row = stmt.get(...this._params);
    if (!row) return null;
    const plain = toPlainRow(row);
    if (colName !== undefined) {
      return Object.prototype.hasOwnProperty.call(plain, colName) ? plain[colName] : null;
    }
    return plain;
  }

  _execAllSync() {
    const stmt = this._db.prepare(this._sql);
    const rows = stmt.all(...this._params).map(toPlainRow);
    return { success: true, results: rows, meta: {} };
  }

  _execRunSync() {
    const stmt = this._db.prepare(this._sql);
    const info = stmt.run(...this._params);
    return {
      success: true,
      meta: {
        changes: Number(info?.changes ?? 0),
        last_row_id: Number(info?.lastInsertRowid ?? 0),
      },
    };
  }

  async first(colName) {
    return this._execFirstSync(colName);
  }

  async all() {
    return this._execAllSync();
  }

  async run() {
    return this._execRunSync();
  }
}

export function createSqliteD1(dbPath = ":memory:") {
  const target = String(dbPath || ":memory:").trim() || ":memory:";
  if (target !== ":memory:") {
    fs.mkdirSync(path.dirname(path.resolve(target)), { recursive: true });
  }

  const db = new DatabaseSync(target);
  try {
    db.exec("PRAGMA auto_vacuum = INCREMENTAL;");
  } catch {
    // Existing databases keep their configured auto_vacuum mode
  }
  if (target !== ":memory:") {
    db.exec("PRAGMA journal_mode = WAL;");
  }
  db.exec("PRAGMA secure_delete = ON;");
  db.exec("PRAGMA synchronous = NORMAL;");
  db.exec("PRAGMA busy_timeout = 5000;");
  db.exec("PRAGMA temp_store = MEMORY;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(INIT_SCHEMA_SQL);

  let autoVacuumMode = 0;
  try {
    autoVacuumMode = Number(db.prepare("PRAGMA auto_vacuum;").get()?.auto_vacuum ?? 0);
  } catch {
    autoVacuumMode = 0;
  }

  let closed = false;
  return {
    isSqlite: true,
    autoVacuumMode,
    prepare(sql) {
      return new SqliteD1PreparedStatement(db, String(sql || ""));
    },

    async maintenance() {
      if (closed) return;
      try {
        db.exec("PRAGMA incremental_vacuum(200);");
      } catch {
        // Ignore if database was initialized before auto_vacuum = INCREMENTAL
      }
      if (target !== ":memory:") {
        try {
          db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
        } catch {
          try {
            db.exec("PRAGMA wal_checkpoint(PASSIVE);");
          } catch {
            // Ignore busy checkpoint
          }
        }
      }
    },

    async batch(statements) {
      if (!Array.isArray(statements) || statements.length === 0) return [];
      const results = [];
      db.exec("BEGIN");
      try {
        for (const st of statements) {
          if (!(st instanceof SqliteD1PreparedStatement)) {
            throw new TypeError("batch() expects prepared statements");
          }
          const isSelect = /^\s*(?:SELECT|PRAGMA|WITH)\b/i.test(st._sql);
          results.push(isSelect ? st._execAllSync() : st._execRunSync());
        }
        db.exec("COMMIT");
        return results;
      } catch (err) {
        try {
          db.exec("ROLLBACK");
        } catch {
          // Ignore rollback error
        }
        throw err;
      }
    },

    async exec(sql) {
      db.exec(String(sql || ""));
      return { count: 1, duration: 0 };
    },

    close() {
      if (closed) return;
      closed = true;
      db.close();
    },
  };
}
