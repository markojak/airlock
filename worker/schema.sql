-- Verdicts from the trusted scanner only. The lookup gives only these.
CREATE TABLE IF NOT EXISTS verdicts (
  integrity TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  verdict TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  packages TEXT NOT NULL,
  report TEXT,
  created_at TEXT NOT NULL
);
