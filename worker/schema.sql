-- Verdicts from the trusted scanner only. The lookup gives only these.
CREATE TABLE IF NOT EXISTS verdicts (
  integrity TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  verdict TEXT NOT NULL,
  rules INTEGER NOT NULL,
  signature TEXT,
  report TEXT NOT NULL,
  scanned_at TEXT NOT NULL
);

-- Packages that a user saw and the trusted scanner did not scan yet.
CREATE TABLE IF NOT EXISTS queue (
  integrity TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  added_at TEXT NOT NULL
);

-- Checks. A check is deleted after 7 days.
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL,
  packages TEXT NOT NULL,
  progress TEXT NOT NULL DEFAULT '[]',
  error TEXT,
  report TEXT,
  created_at TEXT NOT NULL
);
