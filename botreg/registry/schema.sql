-- botreg registry schema
CREATE TABLE IF NOT EXISTS bots (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
  slug          TEXT NOT NULL UNIQUE,
  operator      TEXT,
  -- company: one operator on its own infrastructure
  -- distributed: many independent operators run the same software (e.g. YaCy peers)
  -- tool: a library or framework anyone can use (curl, Scrapy, python-requests)
  operator_type TEXT NOT NULL DEFAULT 'unknown',
  category      TEXT NOT NULL DEFAULT 'other',
  description   TEXT,
  url           TEXT,
  robots_token  TEXT,
  -- ip_ranges | fcrdns | web_bot_auth | none
  verify_method TEXT NOT NULL DEFAULT 'none',
  verify_ref    TEXT,
  cf_verified   INTEGER NOT NULL DEFAULT 0,
  examples      TEXT,
  origin        TEXT NOT NULL,
  locked        INTEGER NOT NULL DEFAULT 0,
  updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patterns (
  bot_id  INTEGER NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  pattern TEXT NOT NULL,
  kind    TEXT NOT NULL CHECK (kind IN ('regex', 'literal')),
  source  TEXT NOT NULL,
  PRIMARY KEY (bot_id, pattern, kind)
);

CREATE TABLE IF NOT EXISTS verifiers (
  grp           TEXT PRIMARY KEY,
  operator      TEXT,
  operator_type TEXT,
  rdns          TEXT NOT NULL DEFAULT '[]',
  ip_urls       TEXT NOT NULL DEFAULT '[]',
  note          TEXT
);

CREATE TABLE IF NOT EXISTS ip_ranges (
  grp        TEXT NOT NULL,
  cidr       TEXT NOT NULL,
  source_url TEXT NOT NULL,
  fetched_at TEXT NOT NULL,
  PRIMARY KEY (grp, cidr, source_url)
);

CREATE TABLE IF NOT EXISTS sources (
  name       TEXT PRIMARY KEY,
  url        TEXT,
  license    TEXT,
  fetched_at TEXT,
  status     TEXT,
  items      INTEGER,
  etag       TEXT
);

CREATE TABLE IF NOT EXISTS review_queue (
  id           INTEGER PRIMARY KEY,
  ua           TEXT NOT NULL UNIQUE,
  first_seen   TEXT,
  last_seen    TEXT,
  hits         INTEGER NOT NULL DEFAULT 0,
  ip_count     INTEGER NOT NULL DEFAULT 0,
  sample_ips   TEXT NOT NULL DEFAULT '[]',
  sample_paths TEXT NOT NULL DEFAULT '[]',
  rdns         TEXT NOT NULL DEFAULT '{}',
  status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'bot', 'human', 'ignored')),
  bot_id       INTEGER REFERENCES bots(id) ON DELETE SET NULL,
  note         TEXT,
  updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ua_overrides (
  ua         TEXT PRIMARY KEY,
  verdict    TEXT NOT NULL CHECK (verdict IN ('human', 'ignore')),
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic (
  day     TEXT NOT NULL,
  subject TEXT NOT NULL,
  status  TEXT NOT NULL,
  hits    INTEGER NOT NULL DEFAULT 0,
  ips     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, subject, status)
);

CREATE TABLE IF NOT EXISTS ingested (
  key         TEXT PRIMARY KEY,
  path        TEXT NOT NULL,
  lines       INTEGER NOT NULL,
  ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_cache (
  ip         TEXT PRIMARY KEY,
  ptr        TEXT NOT NULL,
  checked_at TEXT NOT NULL
);

-- Addresses left out of analysis entirely (the site's own monitoring, staff networks).
CREATE TABLE IF NOT EXISTS ip_ignores (
  cidr       TEXT PRIMARY KEY,
  note       TEXT,
  updated_at TEXT NOT NULL
);

-- Per address and day counters for browser-UA traffic (botreg/analyze/behaviour.py).
-- Only addresses that showed a signal, or came close, are stored.
CREATE TABLE IF NOT EXISTS ip_behaviour (
  day        TEXT NOT NULL,
  ip         TEXT NOT NULL,
  hits       INTEGER NOT NULL DEFAULT 0,
  probe      INTEGER NOT NULL DEFAULT 0,
  login      INTEGER NOT NULL DEFAULT 0,
  notfound   INTEGER NOT NULL DEFAULT 0,
  uas        INTEGER NOT NULL DEFAULT 0,
  paths      TEXT NOT NULL DEFAULT '[]',
  signals    TEXT NOT NULL DEFAULT '',
  verdicts   TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (day, ip)
);
CREATE INDEX IF NOT EXISTS ip_behaviour_verdicts ON ip_behaviour (verdicts, day);
