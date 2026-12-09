-- Core auth tables for the GCNL Project Tracker backend.
-- D1 is SQLite-compatible, so this runs as-is both locally (wrangler d1 execute --local)
-- and on the real remote database (wrangler d1 execute --remote).

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,   -- base64, PBKDF2-SHA256 output
  salt          TEXT NOT NULL,   -- base64, random per user (16 bytes)
  iterations    INTEGER NOT NULL DEFAULT 100000,
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- One row per login attempt, used only to enforce a lockout window.
-- Old rows can be purged periodically; nothing else reads history from this table.
CREATE TABLE IF NOT EXISTS login_attempts (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  username     TEXT NOT NULL,
  success      INTEGER NOT NULL,         -- 0 or 1
  attempted_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_attempts_username_time ON login_attempts(username, attempted_at);

CREATE TABLE IF NOT EXISTS sessions (
  token      TEXT PRIMARY KEY,   -- random 32-byte token, base64url
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- ---------------------------------------------------------------------------
-- Everything below is what later steps (ticking, comments) will build on.
-- Created now so the schema doesn't need another migration for step 3/4.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS activity_state (
  project_id TEXT NOT NULL,
  activity_id TEXT NOT NULL,
  done        INTEGER NOT NULL DEFAULT 0,
  done_by     INTEGER REFERENCES users(id),
  done_at     TEXT,
  PRIMARY KEY (project_id, activity_id)
);

CREATE TABLE IF NOT EXISTS comments (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id  TEXT NOT NULL,
  activity_id TEXT NOT NULL,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  body        TEXT NOT NULL,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_comments_activity ON comments(project_id, activity_id);

CREATE TABLE IF NOT EXISTS user_prefs (
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  palette TEXT,
  theme   TEXT
);
