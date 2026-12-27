"""The ledger schema, kept in one file so the shape of the record is auditable.

Tables
------
meta         key/value facts about the run
agents       the fleet, one row per isolated worker
targets      the vaults under audit: slot, address, pubkey
assignments  leases that bind a target to an agent, with an expiry
findings     the deduplicated claim table, scored and tiered
observations the evidence rows underneath a finding, one per channel
claims       independent-witness records
gates        the drop log, by letter, so a survivor can be explained
events       the journal used for checkpoint / rollback
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id   TEXT PRIMARY KEY,
    role       TEXT NOT NULL,
    state      TEXT NOT NULL,
    backend    TEXT NOT NULL,
    pid        INTEGER,
    container  TEXT,
    started_at REAL,
    stopped_at REAL,
    heartbeat  REAL,
    calls      INTEGER DEFAULT 0,
    detail     TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS targets (
    slot          TEXT PRIMARY KEY,
    address       TEXT NOT NULL,
    pubkey        TEXT,
    chain         TEXT NOT NULL DEFAULT 'bsc',
    label         TEXT,
    source        TEXT,
    repo_path     TEXT,
    registered_at REAL,
    detail        TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS assignments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    slot        TEXT NOT NULL,
    agent_id    TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'open',
    assigned_at REAL,
    released_at REAL,
    lease_until REAL,
    detail      TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    slot       TEXT NOT NULL,
    title      TEXT NOT NULL,
    category   TEXT,
    severity   TEXT,
    score      INTEGER DEFAULT 0,
    tier       TEXT DEFAULT 'UNPROVEN',
    signature  TEXT NOT NULL,
    channels   TEXT DEFAULT '[]',
    signals    TEXT DEFAULT '{}',
    status     TEXT DEFAULT 'open',
    agent_id   TEXT,
    evidence   TEXT DEFAULT '{}',
    created_at REAL,
    updated_at REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS findings_signature
    ON findings (slot, signature);

CREATE TABLE IF NOT EXISTS observations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    channel    TEXT NOT NULL,
    agent_id   TEXT,
    weight     INTEGER DEFAULT 0,
    detail     TEXT DEFAULT '{}',
    created_at REAL
);

CREATE TABLE IF NOT EXISTS claims (
    claim_id   TEXT PRIMARY KEY,
    finding_id TEXT,
    kind       TEXT NOT NULL,
    status     TEXT NOT NULL,
    agent_id   TEXT,
    payload    TEXT DEFAULT '{}',
    witness    TEXT DEFAULT '{}',
    created_at REAL
);

CREATE TABLE IF NOT EXISTS gates (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    slot       TEXT,
    letter     TEXT,
    stage      TEXT,
    verdict    TEXT,
    reason     TEXT,
    detail     TEXT DEFAULT '{}',
    created_at REAL
);

CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      REAL,
    kind    TEXT NOT NULL,
    actor   TEXT,
    detail  TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS findings_slot ON findings (slot);
CREATE INDEX IF NOT EXISTS observations_finding ON observations (finding_id);
CREATE INDEX IF NOT EXISTS gates_slot ON gates (slot);
CREATE INDEX IF NOT EXISTS assignments_slot ON assignments (slot, state);
"""
