"""Durable ledger.

SQLite in WAL mode behind a re-entrant lock.  Two processes (the MCP
server and an agent worker) may open the same file, so every write goes
through one lock and one short transaction.  Nothing here knows about
MCP, HTTP or agents; it only knows about the record.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Sequence

from .schema import SCHEMA


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def loads(raw: Any, fallback: Any = None) -> Any:
    if raw is None or raw == "":
        return fallback
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return fallback


def now() -> float:
    return time.time()


def new_id(prefix: str) -> str:
    return "%s-%s" % (prefix, uuid.uuid4().hex[:12])


class Ledger:
    """Thread-safe, process-safe access to the audit record."""

    def __init__(self, path: str):
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=30000")
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    # ------------------------------------------------------------------ core
    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur

    def query_all(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            return [dict(r) for r in cur.fetchall()]

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            row = cur.fetchone()
            return dict(row) if row else None

    # ----------------------------------------------------------------- meta
    def set_meta(self, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO meta(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, dumps(value)),
        )

    def get_meta(self, key: str, fallback: Any = None) -> Any:
        row = self.query_one("SELECT value FROM meta WHERE key=?", (key,))
        return loads(row["value"], fallback) if row else fallback

    # ---------------------------------------------------------------- events
    def log_event(self, kind: str, actor: Optional[str] = None, **detail: Any) -> int:
        cur = self.execute(
            "INSERT INTO events(ts, kind, actor, detail) VALUES(?,?,?,?)",
            (now(), kind, actor, dumps(detail)),
        )
        return int(cur.lastrowid or 0)

    def events_since(self, marker: int) -> List[Dict[str, Any]]:
        rows = self.query_all(
            "SELECT * FROM events WHERE id > ? ORDER BY id ASC", (marker,)
        )
        for r in rows:
            r["detail"] = loads(r.get("detail"), {})
        return rows

    def latest_event_id(self) -> int:
        row = self.query_one("SELECT COALESCE(MAX(id), 0) AS m FROM events")
        return int(row["m"]) if row else 0

    # ---------------------------------------------------------------- agents
    def insert_agent(self, agent_id: str, role: str, backend: str,
                     state: str = "starting", detail: Optional[Dict] = None) -> None:
        self.execute(
            "INSERT OR REPLACE INTO agents"
            "(agent_id, role, state, backend, started_at, heartbeat, detail)"
            " VALUES(?,?,?,?,?,?,?)",
            (agent_id, role, state, backend, now(), now(), dumps(detail or {})),
        )

    def update_agent(self, agent_id: str, **fields: Any) -> None:
        allowed = {"role", "state", "backend", "pid", "container", "stopped_at",
                   "heartbeat", "calls", "detail"}
        sets, params = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "detail":
                value = dumps(value)
            sets.append("%s=?" % key)
            params.append(value)
        if not sets:
            return
        params.append(agent_id)
        self.execute("UPDATE agents SET %s WHERE agent_id=?" % ", ".join(sets), params)

    def bump_agent(self, agent_id: str, calls: int = 1) -> None:
        self.execute(
            "UPDATE agents SET calls=COALESCE(calls,0)+?, heartbeat=? WHERE agent_id=?",
            (calls, now(), agent_id),
        )

    def list_agents(self) -> List[Dict[str, Any]]:
        rows = self.query_all("SELECT * FROM agents ORDER BY agent_id")
        for r in rows:
            r["detail"] = loads(r.get("detail"), {})
        return rows

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        row = self.query_one("SELECT * FROM agents WHERE agent_id=?", (agent_id,))
        if row:
            row["detail"] = loads(row.get("detail"), {})
        return row

    def live_agent_count(self) -> int:
        row = self.query_one(
            "SELECT COUNT(*) AS c FROM agents WHERE state IN ('running','starting','leased')"
        )
        return int(row["c"]) if row else 0
    # --------------------------------------------------------------- targets
    def upsert_target(self, slot: str, address: str, pubkey: Optional[str] = None,
                      chain: str = "bsc", label: Optional[str] = None,
                      source: Optional[str] = None,
                      repo_path: Optional[str] = None,
                      detail: Optional[Dict] = None) -> None:
        self.execute(
            "INSERT INTO targets"
            "(slot, address, pubkey, chain, label, source, repo_path, registered_at, detail)"
            " VALUES(?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(slot) DO UPDATE SET address=excluded.address,"
            " pubkey=excluded.pubkey, chain=excluded.chain, label=excluded.label,"
            " source=excluded.source, repo_path=excluded.repo_path,"
            " detail=excluded.detail",
            (slot, address, pubkey, chain, label, source, repo_path, now(),
             dumps(detail or {})),
        )

    def get_target(self, slot: str) -> Optional[Dict[str, Any]]:
        row = self.query_one("SELECT * FROM targets WHERE slot=?", (slot,))
        if row:
            row["detail"] = loads(row.get("detail"), {})
        return row

    def list_targets(self) -> List[Dict[str, Any]]:
        rows = self.query_all("SELECT * FROM targets ORDER BY slot")
        for r in rows:
            r["detail"] = loads(r.get("detail"), {})
        return rows

    # ----------------------------------------------------------- assignments
    def create_assignment(self, slot: str, agent_id: str,
                          lease_seconds: int = 900,
                          detail: Optional[Dict] = None) -> int:
        cur = self.execute(
            "INSERT INTO assignments(slot, agent_id, state, assigned_at, lease_until, detail)"
            " VALUES(?,?,'open',?,?,?)",
            (slot, agent_id, now(), now() + lease_seconds, dumps(detail or {})),
        )
        return int(cur.lastrowid or 0)

    def claim_assignment(self, agent_id: str,
                         lease_seconds: int = 900) -> Optional[Dict[str, Any]]:
        """Atomically take the oldest open assignment for this agent."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM assignments WHERE agent_id=? AND state='open'"
                " ORDER BY id ASC LIMIT 1",
                (agent_id,),
            ).fetchone()
            if not row:
                return None
            self._conn.execute(
                "UPDATE assignments SET state='leased', lease_until=? WHERE id=?",
                (now() + lease_seconds, row["id"]),
            )
            self._conn.commit()
            out = dict(row)
            out["state"] = "leased"
            out["detail"] = loads(out.get("detail"), {})
            return out

    def release_assignment(self, assignment_id: int, state: str = "done") -> None:
        self.execute(
            "UPDATE assignments SET state=?, released_at=? WHERE id=?",
            (state, now(), assignment_id),
        )

    def active_assignments(self, slot: Optional[str] = None) -> List[Dict[str, Any]]:
        if slot:
            rows = self.query_all(
                "SELECT * FROM assignments WHERE slot=? AND state IN ('open','leased')"
                " ORDER BY id ASC", (slot,))
        else:
            rows = self.query_all(
                "SELECT * FROM assignments WHERE state IN ('open','leased') ORDER BY id ASC")
        for r in rows:
            r["detail"] = loads(r.get("detail"), {})
        return rows

    # -------------------------------------------------------------- findings
    @staticmethod
    def signature(slot: str, title: str, category: Optional[str]) -> str:
        raw = "%s|%s|%s" % (slot, (category or "").strip().lower(),
                             title.strip().lower())
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def upsert_finding(self, finding_id: str, slot: str, title: str,
                       signature: str, category: Optional[str] = None,
                       severity: Optional[str] = None, score: int = 0,
                       tier: str = "UNPROVEN", channels: Optional[List[str]] = None,
                       signals: Optional[Dict[str, int]] = None,
                       status: str = "open", agent_id: Optional[str] = None,
                       evidence: Optional[Dict[str, Any]] = None) -> bool:
        """Insert a finding, or merge into the existing one with the same signature.

        Returns True when a new row was created, False when an existing row
        was updated (the duplicate was suppressed).
        """
        existing = self.query_one(
            "SELECT finding_id, evidence, channels FROM findings"
            " WHERE slot=? AND signature=?",
            (slot, signature),
        )
        if existing:
            # Merge, never overwrite.  A second channel that confirms the
            # finding must not erase the evidence the first channel left.
            merged_evidence = loads(existing.get("evidence"), {}) or {}
            for key, value in (evidence or {}).items():
                merged_evidence.setdefault(key, value)
            merged_channels = list(loads(existing.get("channels"), []) or [])
            for channel in channels or []:
                if channel not in merged_channels:
                    merged_channels.append(channel)
            self.execute(
                "UPDATE findings SET score=?, tier=?, channels=?, signals=?,"
                " severity=COALESCE(?, severity), status=?, evidence=?, updated_at=?"
                " WHERE finding_id=?",
                (score, tier, dumps(merged_channels), dumps(signals or {}),
                 severity, status, dumps(merged_evidence), now(),
                 existing["finding_id"]),
            )
            return False
        self.execute(
            "INSERT INTO findings(finding_id, slot, title, category, severity, score,"
            " tier, signature, channels, signals, status, agent_id, evidence,"
            " created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (finding_id, slot, title, category, severity, score, tier, signature,
             dumps(channels or []), dumps(signals or {}), status, agent_id,
             dumps(evidence or {}), now(), now()),
        )
        return True

    def get_finding(self, finding_id: str) -> Optional[Dict[str, Any]]:
        row = self.query_one("SELECT * FROM findings WHERE finding_id=?", (finding_id,))
        if row:
            row["channels"] = loads(row.get("channels"), [])
            row["signals"] = loads(row.get("signals"), {})
            row["evidence"] = loads(row.get("evidence"), {})
        return row

    def list_findings(self, slot: Optional[str] = None,
                      tier: Optional[str] = None,
                      status: Optional[str] = None,
                      limit: int = 100) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM findings WHERE 1=1"
        params: List[Any] = []
        if slot:
            sql += " AND slot=?"
            params.append(slot)
        if tier:
            sql += " AND tier=?"
            params.append(tier)
        if status:
            sql += " AND status=?"
            params.append(status)
        sql += " ORDER BY score DESC, created_at ASC LIMIT ?"
        params.append(int(limit))
        rows = self.query_all(sql, params)
        for r in rows:
            r["channels"] = loads(r.get("channels"), [])
            r["signals"] = loads(r.get("signals"), {})
            r["evidence"] = loads(r.get("evidence"), {})
        return rows

    def add_observation(self, finding_id: str, channel: str, agent_id: Optional[str],
                        weight: int = 0, detail: Optional[Dict[str, Any]] = None) -> None:
        self.execute(
            "INSERT INTO observations(finding_id, channel, agent_id, weight, detail, created_at)"
            " VALUES(?,?,?,?,?,?)",
            (finding_id, channel, agent_id, int(weight), dumps(detail or {}), now()),
        )

    def list_observations(self, finding_id: Optional[str] = None,
                          slot: Optional[str] = None) -> List[Dict[str, Any]]:
        if finding_id:
            rows = self.query_all(
                "SELECT * FROM observations WHERE finding_id=? ORDER BY id ASC",
                (finding_id,))
        elif slot:
            rows = self.query_all(
                "SELECT o.* FROM observations o JOIN findings f ON f.finding_id=o.finding_id"
                " WHERE f.slot=? ORDER BY o.id ASC", (slot,))
        else:
            rows = self.query_all("SELECT * FROM observations ORDER BY id ASC")
        for r in rows:
            r["detail"] = loads(r.get("detail"), {})
        return rows
    # ---------------------------------------------------------------- claims
    def add_claim(self, claim_id: str, kind: str, status: str,
                  payload: Optional[Dict] = None,
                  witness: Optional[Dict] = None,
                  finding_id: Optional[str] = None,
                  agent_id: Optional[str] = None) -> None:
        self.execute(
            "INSERT OR REPLACE INTO claims"
            "(claim_id, finding_id, kind, status, agent_id, payload, witness, created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (claim_id, finding_id, kind, status, agent_id, dumps(payload or {}),
             dumps(witness or {}), now()),
        )

    def list_claims(self, finding_id: Optional[str] = None,
                    kind: Optional[str] = None,
                    limit: int = 200) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM claims WHERE 1=1"
        params: List[Any] = []
        if finding_id:
            sql += " AND finding_id=?"
            params.append(finding_id)
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(int(limit))
        rows = self.query_all(sql, params)
        for r in rows:
            r["payload"] = loads(r.get("payload"), {})
            r["witness"] = loads(r.get("witness"), {})
        return rows

    # ----------------------------------------------------------------- gates
    def add_gate(self, slot: Optional[str], letter: Optional[str],
                 stage: Optional[str], verdict: str, reason: str,
                 detail: Optional[Dict[str, Any]] = None) -> int:
        cur = self.execute(
            "INSERT INTO gates(slot, letter, stage, verdict, reason, detail, created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (slot, letter, stage, verdict, reason, dumps(detail or {}), now()),
        )
        return int(cur.lastrowid or 0)

    def list_gates(self, slot: Optional[str] = None,
                   limit: int = 200) -> List[Dict[str, Any]]:
        if slot:
            rows = self.query_all(
                "SELECT * FROM gates WHERE slot=? ORDER BY id ASC LIMIT ?",
                (slot, int(limit)))
        else:
            rows = self.query_all("SELECT * FROM gates ORDER BY id ASC LIMIT ?",
                                  (int(limit),))
        for r in rows:
            r["detail"] = loads(r.get("detail"), {})
        return rows

    # ---------------------------------------------------------------- stats
    def count(self, sql: str, params: Sequence[Any] = ()) -> int:
        row = self.query_one(sql, params)
        return int(list(row.values())[0]) if row else 0

    def stats(self) -> Dict[str, Any]:
        count = self.count
        by_tier = {r["tier"]: r["c"] for r in self.query_all(
            "SELECT tier, COUNT(*) AS c FROM findings GROUP BY tier")}
        by_channel: Dict[str, int] = {}
        for row in self.query_all("SELECT channels FROM findings"):
            for ch in loads(row["channels"], []) or []:
                by_channel[ch] = by_channel.get(ch, 0) + 1
        return {
            "agents": count("SELECT COUNT(*) FROM agents"),
            "live_agents": self.live_agent_count(),
            "targets": count("SELECT COUNT(*) FROM targets"),
            "assignments_open": count(
                "SELECT COUNT(*) FROM assignments WHERE state IN ('open','leased')"),
            "findings": count("SELECT COUNT(*) FROM findings"),
            "observations": count("SELECT COUNT(*) FROM observations"),
            "claims": count("SELECT COUNT(*) FROM claims"),
            "gates": count("SELECT COUNT(*) FROM gates"),
            "events": count("SELECT COUNT(*) FROM events"),
            "findings_by_tier": by_tier,
            "findings_by_channel": by_channel,
            "db_path": self.path,
            "db_bytes": os.path.getsize(self.path) if os.path.exists(self.path) else 0,
        }

    # -------------------------------------------------------------- rollback
    def delete_finding(self, finding_id: str) -> None:
        self.execute("DELETE FROM observations WHERE finding_id=?", (finding_id,))
        self.execute("DELETE FROM findings WHERE finding_id=?", (finding_id,))

    def reset(self) -> Dict[str, int]:
        count = self.count
        counts = {
            "findings": count("SELECT COUNT(*) FROM findings"),
            "observations": count("SELECT COUNT(*) FROM observations"),
            "claims": count("SELECT COUNT(*) FROM claims"),
            "gates": count("SELECT COUNT(*) FROM gates"),
            "assignments": count("SELECT COUNT(*) FROM assignments"),
            "agents": count("SELECT COUNT(*) FROM agents"),
            "targets": count("SELECT COUNT(*) FROM targets"),
        }
        for table in ("observations", "claims", "gates", "assignments",
                      "findings", "agents", "targets", "events"):
            self.execute("DELETE FROM %s" % table)
        return counts