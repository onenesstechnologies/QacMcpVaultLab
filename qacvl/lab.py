"""The service layer.

Everything the laboratory can do lives here, and none of it knows about
MCP.  The transport in server.py is a shell; this is the machine.  That
split is what makes a run reproducible: the same call that a tool makes
can be made by a test, a script or an agent.
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Dict, List, Optional

from . import signals
from .audit import pipeline, static, toolchain, vaults
from .config import Config
from .ledger import Ledger, dumps, loads, new_id, now
from .witness import RpcWitness, verify_attestation
from .witness import digest as witness_digest
from .witness.etherscan import EtherscanClient, EtherscanError, EtherscanRpcProvider


class VaultLab:
    """The laboratory."""

    def __init__(self, cfg: Optional[Config] = None,
                 ledger: Optional[Ledger] = None):
        self.cfg = cfg or Config.from_env()
        self.ledger = ledger or Ledger(self.cfg.db_path)
        self._rpc: Optional[RpcWitness] = None
        self._etherscan: Optional[EtherscanClient] = None
        self._workers: List[threading.Thread] = []
        self._worker_stop = threading.Event()
        self._lock = threading.RLock()

    # ------------------------------------------------------------- plumbing
    @property
    def rpc(self) -> RpcWitness:
        with self._lock:
            if self._rpc is None:
                providers: List[Any] = []
                if self.cfg.etherscan_as_provider and self.etherscan.configured:
                    providers.append(EtherscanRpcProvider(self.etherscan))
                self._rpc = RpcWitness(
                    self.cfg.rpc_urls, quorum=self.cfg.quorum,
                    timeout=self.cfg.rpc_timeout,
                    pinned_block=self.cfg.pinned_block,
                    providers=providers)
            return self._rpc

    @property
    def etherscan(self) -> EtherscanClient:
        """The explorer client.  Read-only, and rate limited to the plan."""
        with self._lock:
            if self._etherscan is None:
                self._etherscan = EtherscanClient(
                    self.cfg.etherscan_api_key,
                    chain=self.cfg.chain,
                    base_url=self.cfg.etherscan_base_url,
                    timeout=self.cfg.etherscan_timeout,
                    max_calls_per_second=self.cfg.etherscan_calls_per_second)
            return self._etherscan

    def close(self) -> None:
        self._worker_stop.set()
        for thread in self._workers:
            thread.join(timeout=2.0)
        self.ledger.close()

    def _target(self, slot: str) -> Optional[Dict[str, Any]]:
        return self.ledger.get_target(slot)

    def _agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        return self.ledger.get_agent(agent_id)

    def _next_agent_id(self) -> str:
        existing = self.ledger.list_agents()
        index = len(existing) + 1
        return "ag-%02d" % index

    def _score_finding(self, finding_id: str) -> Dict[str, Any]:
        """Recompute a finding's score and tier from its observations."""
        row = self.ledger.get_finding(finding_id)
        if row is None:
            return {"ok": False, "error": "finding not found", "finding_id": finding_id}
        observations = self.ledger.list_observations(finding_id=finding_id)
        merged: Dict[str, int] = {}
        channels: List[str] = []
        for obs in observations:
            for name in (obs.get("detail") or {}).get("signals", []) or []:
                key = signals.normalise_signal(name)
                if key in signals.SIGNAL_WEIGHTS:
                    merged[key] = signals.SIGNAL_WEIGHTS[key]
            channel = obs.get("channel")
            if channel and channel not in channels:
                channels.append(channel)
        if not observations:
            for name in (row.get("signals") or {}):
                merged[name] = signals.SIGNAL_WEIGHTS.get(name, 0)
            channels = list(row.get("channels") or [])

        total = min(sum(merged.values()), signals.SIGNAL_CAP)
        refuted = row.get("status") == "refuted"
        tier = signals.verdict(total, channels, refuted=refuted)
        self.ledger.execute(
            "UPDATE findings SET score=?, tier=?, channels=?, signals=?, updated_at=?"
            " WHERE finding_id=?",
            (total, tier, dumps(channels), dumps(merged), now(), finding_id))
        return {
            "ok": True,
            "finding_id": finding_id,
            "score": total,
            "tier": tier,
            "signals": merged,
            "channels": channels,
            "observations": len(observations),
            "refuted": refuted,
        }

    # ---------------------------------------------------------------- fleet
    def spawn_agent(self, role: Optional[str] = None, count: int = 1) -> Dict[str, Any]:
        """Start isolated audit agents from the role pool."""
        count = max(1, int(count or 1))
        pool = list(self.cfg.agent_role_pool or signals.role_pool())
        if role and role not in pool:
            return {"ok": False, "error": "unknown role %r; known roles: %s"
                                         % (role, ", ".join(pool))}
        live = self.ledger.live_agent_count()
        if live + count > self.cfg.max_agents:
            return {"ok": False, "error": "fleet ceiling is %d agents, %d live"
                                         % (self.cfg.max_agents, live)}
        spawned: List[Dict[str, Any]] = []
        for index in range(count):
            agent_role = role or pool[(live + index) % len(pool)]
            agent_id = self._next_agent_id()
            self.ledger.insert_agent(agent_id, agent_role, self.cfg.execution_mode,
                                     state="starting",
                                     detail={"role": agent_role,
                                             "spawned_at": now()})
            self.ledger.log_event("agent_spawn", agent=agent_id,
                                  role=agent_role, mode=self.cfg.execution_mode)
            worker = self._start_worker(agent_id, agent_role)
            self.ledger.update_agent(agent_id, state="running" if worker else "idle")
            spawned.append({"agent_id": agent_id, "role": agent_role,
                            "state": "running" if worker else "idle",
                            "worker": bool(worker)})
        return {"ok": True, "spawned": spawned,
                "live_agents": self.ledger.live_agent_count(),
                "max_agents": self.cfg.max_agents,
                "roles": pool}

    def _start_worker(self, agent_id: str, role: str) -> bool:
        """Run the agent worker in-process, in its own thread."""
        if self.cfg.execution_mode == "external":
            return False
        thread = threading.Thread(target=self._worker_loop,
                                  args=(agent_id, role), daemon=True,
                                  name="qacvl-%s" % agent_id)
        thread.start()
        with self._lock:
            self._workers.append(thread)
        return True

    def _worker_loop(self, agent_id: str, role: str) -> None:
        """The agent body: claim work, audit it, submit the result."""
        from .agent.worker import run_agent
        try:
            run_agent(self, agent_id, role, stop_event=self._worker_stop)
        except Exception as exc:                      # pragma: no cover - defensive
            self.ledger.update_agent(agent_id, state="error",
                                     detail={"error": "%s: %s" % (type(exc).__name__, exc)})

    def list_agents(self) -> Dict[str, Any]:
        agents = self.ledger.list_agents()
        for agent in agents:
            age = None
            if agent.get("heartbeat"):
                age = round(now() - agent["heartbeat"], 1)
            agent["heartbeat_age_s"] = age
        return {"ok": True, "count": len(agents),
                "live": self.ledger.live_agent_count(),
                "max_agents": self.cfg.max_agents, "agents": agents}

    def stop_agent(self, agent_id: str) -> Dict[str, Any]:
        agent = self._agent(agent_id)
        if agent is None:
            return {"ok": False, "error": "unknown agent %r" % agent_id}
        self.ledger.execute(
            "UPDATE assignments SET state='released', released_at=? "
            "WHERE agent_id=? AND state IN ('open','leased')", (now(), agent_id))
        self.ledger.update_agent(agent_id, state="stopped", stopped_at=now())
        self.ledger.log_event("agent_stop", agent=agent_id)
        return {"ok": True, "agent_id": agent_id, "state": "stopped"}

    def agent_heartbeat(self, agent_id: str, status: str = "ok",
                        detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        agent = self._agent(agent_id)
        if agent is None:
            return {"ok": False, "error": "unknown agent %r" % agent_id}
        self.ledger.bump_agent(agent_id, 0)
        self.ledger.update_agent(agent_id, state=status,
                                 detail={**(agent.get("detail") or {}),
                                         **(detail or {})})
        return {"ok": True, "agent_id": agent_id, "status": status}
    # -------------------------------------------------------------- targets
    def register_target(self, slot: str, address: str,
                        pubkey: Optional[str] = None, chain: str = "bsc",
                        label: Optional[str] = None,
                        repo_path: Optional[str] = None,
                        source: Optional[str] = None) -> Dict[str, Any]:
        if not slot or not address:
            return {"ok": False, "error": "slot and address are required"}
        if not address.startswith("0x") or len(address) != 42:
            return {"ok": False, "error": "address must be a 0x-prefixed 20-byte hex string"}
        self.ledger.upsert_target(slot, address, pubkey, chain, label, source,
                                   repo_path)
        self.ledger.log_event("target_register", actor="operator", slot=slot,
                              address=address)
        return {"ok": True, "slot": slot, "address": address, "chain": chain,
                "pubkey": pubkey}

    def list_targets(self, slot: Optional[str] = None) -> Dict[str, Any]:
        targets = self.ledger.list_targets()
        if slot:
            targets = [t for t in targets if t["slot"] == slot]
        for target in targets:
            findings = self.ledger.list_findings(slot=target["slot"], limit=500)
            target["findings"] = len(findings)
            target["tiers"] = {t: sum(1 for f in findings if f["tier"] == t)
                               for t in signals.TIERS}
            target["assigned"] = bool(self.ledger.active_assignments(target["slot"]))
        return {"ok": True, "count": len(targets), "targets": targets}

    def assign_target(self, slot: str, agent_id: Optional[str] = None,
                      lease_seconds: Optional[int] = None) -> Dict[str, Any]:
        target = self._target(slot)
        if target is None:
            return {"ok": False, "error": "unknown target %r" % slot}
        lease = int(lease_seconds or self.cfg.agent_lease_seconds)
        if not agent_id:
            live = [a for a in self.ledger.list_agents()
                    if a["state"] in ("running", "starting", "leased")]
            if not live:
                return {"ok": False, "error": "no live agent to assign to"}
            busy = {a["agent_id"] for a in self.ledger.active_assignments()}
            free = [a for a in live if a["agent_id"] not in busy]
            agent_id = (free or live)[0]["agent_id"]
        agent = self._agent(agent_id)
        if agent is None:
            return {"ok": False, "error": "unknown agent %r" % agent_id}
        assignment_id = self.ledger.create_assignment(slot, agent_id, lease,
                                                      {"role": agent["role"]})
        self.ledger.log_event("target_assign", actor=agent_id, slot=slot,
                              assignment_id=assignment_id)
        return {"ok": True, "slot": slot, "agent_id": agent_id,
                "assignment_id": assignment_id, "lease_seconds": lease}

    def claim_work(self, agent_id: str, role: Optional[str] = None,
                   max_items: int = 1) -> Dict[str, Any]:
        """An agent asks for work; it gets targets nobody else holds."""
        agent = self._agent(agent_id)
        if agent is None:
            return {"ok": False, "error": "unknown agent %r" % agent_id}
        if role:
            self.ledger.update_agent(agent_id, role=role)
        held = {a["slot"] for a in self.ledger.active_assignments(agent_id=agent_id)}
        claimed: List[Dict[str, Any]] = []
        candidates = [t for t in self.ledger.list_targets() if t["slot"] not in held]
        for target in candidates[:max(1, int(max_items or 1))]:
            busy = {a["slot"] for a in self.ledger.active_assignments()}
            if target["slot"] in busy:
                continue
            assignment_id = self.ledger.create_assignment(
                target["slot"], agent_id, self.cfg.agent_lease_seconds,
                {"role": agent.get("role")})
            target["assignment_id"] = assignment_id
            claimed.append(target)
        self.ledger.bump_agent(agent_id, len(claimed))
        return {"ok": True, "agent_id": agent_id, "claimed": claimed,
                "count": len(claimed)}

    # -------------------------------------------------------------- findings
    def find_vaults(self, limit: int = 10, from_block: Optional[int] = None,
                    to_block: Optional[int] = None, include_source: bool = True,
                    chain: Optional[str] = None) -> Dict[str, Any]:
        """Find vault contracts on the chain.

        The census comes from the log stream: a contract that emits
        ERC-4626 Deposit or Withdraw events is a vault that has been
        used.  Each candidate is then read for its verified source, so
        the answer carries both what the chain did and what the code
        says.  Two channels, and only if both agree.
        """
        client = self.etherscan
        if not client.configured:
            return {"ok": False,
                    "error": "no etherscan api key configured; set "
                             "QACVL_ETHERSCAN_API_KEY",
                    "chain": chain or self.cfg.chain}
        if chain and chain.lower() != client.chain:
            return {"ok": False,
                    "error": "the explorer client is bound to chain %r; "
                             "restart with QACVL_CHAIN=%s to use another"
                             % (client.chain, chain)}
        limit = max(1, min(int(limit or 10), 100))
        try:
            head = client.block_number()
            if head is None:
                head = self.rpc.block_number()
        except EtherscanError as exc:
            return {"ok": False, "error": str(exc), "chain": client.chain}
        if head is None:
            return {"ok": False, "error": "no chain head available",
                    "chain": client.chain}
        upper = to_block if to_block is not None else head
        lower = from_block if from_block is not None else max(0, upper - 200000)

        entries: List[Dict[str, Any]] = []
        topics = list(vaults.DEPOSIT_TOPICS) + list(vaults.WITHDRAW_TOPICS)
        try:
            for topic in topics:
                entries.extend(client.logs(topic0=topic, from_block=lower,
                                           to_block=upper, offset=1000))
        except EtherscanError as exc:
            return {"ok": False, "error": str(exc), "chain": client.chain,
                    "from_block": lower, "to_block": upper}

        census = vaults.classify_logs(entries)
        candidates = census["candidates"][:limit]
        results: List[Dict[str, Any]] = []
        for candidate in candidates:
            record = dict(candidate)
            record["chain"] = client.chain
            if include_source:
                try:
                    source = client.source_code(candidate["address"])
                    text = "\n".join(f["content"] for f in source["files"])
                    classification = vaults.classify_source(text)
                    record["source"] = {
                        "verified": source["is_verified"],
                        "contract_name": source["contract_name"],
                        "compiler": source["compiler"],
                        "is_proxy": source["is_proxy"],
                        "files": [f["path"] for f in source["files"]],
                        "classification": classification,
                    }
                    record["score"] = vaults.score_candidate(candidate,
                                                            classification)
                except EtherscanError as exc:
                    record["source"] = {"error": str(exc)}
                    record["score"] = vaults.score_candidate(candidate)
            else:
                record["score"] = vaults.score_candidate(candidate)
            results.append(record)

        self.ledger.log_event("vaults_found", actor="operator",
                               chain=client.chain, from_block=lower,
                               to_block=upper, candidates=len(results))
        return {
            "ok": True,
            "chain": client.chain,
            "from_block": lower,
            "to_block": upper,
            "head": head,
            "logs_scanned": len(entries),
            "contracts_seen": census["contracts"],
            "count": len(results),
            "candidates": results,
        }

    def fetch_source(self, slot: str, address: Optional[str] = None,
                     chain: Optional[str] = None) -> Dict[str, Any]:
        """Fetch the verified source of a target and store it on disk.

        The source is written under the data directory so that the
        static rules and the toolchain can read it like any other
        source tree.  Unverified contracts are reported as such; they
        are not a finding, just a missing fact.
        """
        client = self.etherscan
        if not client.configured:
            return {"ok": False, "error": "no etherscan api key configured"}
        target = self._target(slot)
        if target is None and not address:
            return {"ok": False, "error": "unknown target %r" % slot}
        target_address = address or target.get("address")
        try:
            source = client.source_code(target_address)
        except EtherscanError as exc:
            return {"ok": False, "error": str(exc), "address": target_address}
        if not source["is_verified"] or not source["files"]:
            return {"ok": False,
                    "error": "no verified source for %s" % target_address,
                    "address": target_address,
                    "verified": False}

        root = os.path.join(self.cfg.data_dir, "sources", slot or "adhoc")
        written: List[str] = []
        for entry in source["files"]:
            relative = entry["path"].replace("\\", "/").lstrip("/")
            if ".." in relative.split("/"):
                continue
            destination = os.path.join(root, relative)
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with open(destination, "w", encoding="utf-8") as handle:
                handle.write(entry["content"])
            written.append(destination)

        text = "\n".join(f["content"] for f in source["files"])
        classification = vaults.classify_source(text)
        static_findings = static.scan_tree(root)
        if target is not None:
            self.ledger.upsert_target(
                slot, target.get("address"), target.get("pubkey"),
                target.get("chain") or client.chain, target.get("label"),
                source=target.get("source"), repo_path=root)
            self.ledger.log_event("source_fetched", actor="operator", slot=slot,
                                  address=target_address,
                                  files=len(written))
        return {
            "ok": True,
            "slot": slot,
            "address": target_address,
            "chain": client.chain,
            "root": root,
            "files": written,
            "verified": True,
            "contract_name": source["contract_name"],
            "compiler": source["compiler"],
            "is_proxy": source["is_proxy"],
            "implementation": source["implementation"],
            "classification": classification,
            "static_findings": len(static_findings),
            "findings": static_findings,
        }

    def submit_audit(self, agent_id: str, slot: str,
                     findings: Optional[List[Dict[str, Any]]] = None,
                     drops: Optional[List[Dict[str, Any]]] = None
                     ) -> Dict[str, Any]:
        """Accept an agent's findings and drops, merging duplicates."""
        target = self._target(slot)
        if target is None:
            return {"ok": False, "error": "unknown target %r" % slot}
        created, merged = [], []
        for item in findings or []:
            title = str(item.get("title") or "").strip()
            if not title:
                continue
            category = item.get("category")
            channel = str(item.get("channel") or "manual").lower()
            sig_list = [signals.normalise_signal(s) for s in item.get("signals") or []]
            sig_list = [s for s in sig_list if s in signals.SIGNAL_WEIGHTS]
            evidence = item.get("evidence") or {}
            signature = Ledger.signature(slot, title, category)
            existing = self.ledger.query_one(
                "SELECT finding_id FROM findings WHERE slot=? AND signature=?",
                (slot, signature))
            finding_id = existing["finding_id"] if existing else new_id("fnd")
            is_new = self.ledger.upsert_finding(
                finding_id, slot, title, signature, category,
                item.get("severity"), 0, signals.TIER_UNPROVEN, [channel],
                {}, "open", agent_id, evidence)
            self.ledger.add_observation(
                finding_id, channel, agent_id,
                weight=sum(signals.SIGNAL_WEIGHTS.get(s, 0) for s in sig_list),
                detail={"signals": sig_list, "evidence": evidence,
                        "severity": item.get("severity"),
                        "letter": item.get("letter")})
            scored = self._score_finding(finding_id)
            record = {"finding_id": finding_id, "title": title,
                      "score": scored.get("score"), "tier": scored.get("tier"),
                      "channels": scored.get("channels"),
                      "signals": scored.get("signals")}
            (created if is_new else merged).append(record)

        recorded_drops = []
        for item in drops or []:
            letter = str(item.get("letter") or "").upper() or None
            if letter and letter not in signals.GATE_LETTERS:
                letter = None
            gate_id = self.ledger.add_gate(
                slot, letter, item.get("stage"), "WALL", item.get("reason") or "",
                item.get("detail") or {})
            recorded_drops.append({"gate_id": gate_id, "letter": letter,
                                   "stage": item.get("stage"),
                                   "reason": item.get("reason")})
            for refuted_id in item.get("refutes") or []:
                self.ledger.execute(
                    "UPDATE findings SET status='refuted', updated_at=? WHERE finding_id=?",
                    (now(), refuted_id))
                self._score_finding(refuted_id)

        self.ledger.bump_agent(agent_id, len(created) + len(merged))
        self.ledger.log_event("audit_submitted", actor=agent_id, slot=slot,
                              created=len(created), merged=len(merged),
                              drops=len(recorded_drops))
        return {"ok": True, "slot": slot, "agent_id": agent_id,
                "created": created, "merged": merged,
                "duplicates_suppressed": len(merged), "drops": recorded_drops}

    def list_findings(self, slot: Optional[str] = None, tier: Optional[str] = None,
                      status: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        rows = self.ledger.list_findings(slot, tier, status, limit)
        return {"ok": True, "count": len(rows), "findings": rows}

    def adjudicate_finding(self, finding_id: str) -> Dict[str, Any]:
        result = self._score_finding(finding_id)
        if not result.get("ok"):
            return result
        row = self.ledger.get_finding(finding_id)
        claim = {"slot": row["slot"], "finding_id": finding_id, "title": row["title"],
                 "signals": result["signals"], "channels": result["channels"],
                 "score": result["score"], "tier": result["tier"],
                 "evidence": row.get("evidence") or {}}
        claim_digest = witness_digest(claim)
        self.ledger.add_claim(new_id("clm"), "attestation", "pending",
                              payload=claim, witness={"digest": claim_digest,
                                                      "algorithm": "keccak256"},
                              finding_id=finding_id)
        result["claim_digest"] = claim_digest
        result["evidence_digest"] = witness_digest(row.get("evidence") or {})
        result["observations"] = self.ledger.list_observations(finding_id=finding_id)
        return result

    def why_survived(self, slot: Optional[str] = None,
                     finding_id: Optional[str] = None) -> Dict[str, Any]:
        """Explain a survivor: the gates it passed and the drops that killed the rest."""
        scope = slot
        if finding_id and not scope:
            row = self.ledger.get_finding(finding_id)
            if row is None:
                return {"ok": False, "error": "unknown finding %r" % finding_id}
            scope = row["slot"]
        gates = self.ledger.list_gates(slot=scope)
        findings = self.ledger.list_findings(slot=scope, limit=500)
        if finding_id:
            findings = [f for f in findings if f["finding_id"] == finding_id]
        return {
            "ok": True,
            "slot": scope,
            "survivors": [{
                "finding_id": f["finding_id"],
                "title": f["title"],
                "tier": f["tier"],
                "score": f["score"],
                "channels": f["channels"],
                "signals": list((f.get("signals") or {}).keys()),
                "why": self._survivor_reason(f),
            } for f in findings],
            "dropped": [{
                "gate_id": g["id"],
                "letter": g["letter"],
                "stage": g["stage"],
                "reason": g["reason"],
                "meaning": signals.GATE_LETTERS.get(g["letter"] or "", "unclassified"),
            } for g in gates if g["verdict"] == "WALL"],
            "gates": gates,
            "letters": signals.GATE_LETTERS,
        }

    def _survivor_reason(self, finding: Dict[str, Any]) -> str:
        observations = self.ledger.list_observations(finding_id=finding["finding_id"])
        channels = sorted({o["channel"] for o in observations if o.get("channel")})
        if len(channels) >= 2:
            return ("confirmed by %d independent channels (%s); score %d of %d"
                    % (len(channels), ", ".join(channels),
                       finding["score"], signals.SIGNAL_CAP))
        if channels:
            return ("one channel only (%s); score %d of %d, so it stays %s"
                    % (channels[0], finding["score"], signals.SIGNAL_CAP,
                       finding["tier"]))
        return "no observations recorded; score %d" % finding["score"]
    # -------------------------------------------------------------- analysis
    def run_static_analysis(self, slot: str,
                            repo_path: Optional[str] = None,
                            files: Optional[List[str]] = None,
                            submit: bool = True) -> Dict[str, Any]:
        """Run the source checks for a target and record what they support."""
        target = self._target(slot)
        if target is None:
            return {"ok": False, "error": "unknown target %r" % slot}
        root = repo_path or target.get("repo_path") or self.cfg.repo_root
        if not root or not os.path.isdir(root):
            return {"ok": False, "error": "no source tree for this target",
                    "slot": slot, "repo_path": root}
        results: List[Dict[str, Any]] = []
        if files:
            for name in files:
                path = name if os.path.isabs(name) else os.path.join(root, name)
                if not os.path.realpath(path).startswith(os.path.realpath(root)):
                    return {"ok": False, "error": "path escapes the repo root: %s" % name}
                results.extend(static.scan_file(path))
        else:
            results = static.scan_tree(root)
        findings = [{
            "title": item["title"],
            "category": item["category"],
            "severity": item["severity"],
            "signals": item["signals"],
            "channel": "static",
            "evidence": item["evidence"],
        } for item in results]
        payload = {"ok": True, "slot": slot, "repo_path": root,
                   "scanned": len(results), "findings": findings,
                   "toolchain": toolchain.toolchain_report(root)}
        if submit and findings:
            submitted = self.submit_audit("toolchain", slot, findings=findings)
            payload["submitted"] = {"created": len(submitted.get("created", [])),
                                    "merged": len(submitted.get("merged", [])),
                                    "duplicates_suppressed":
                                        submitted.get("duplicates_suppressed", 0)}
        return payload

    # --------------------------------------------------------------- witness
    def witness_claim(self, kind: str, finding_id: Optional[str] = None,
                      slot: Optional[str] = None, address: Optional[str] = None,
                      message: Optional[str] = None, digest: Optional[str] = None,
                      payload: Optional[Dict[str, Any]] = None,
                      signature: Optional[str] = None,
                      public_key: Optional[str] = None,
                      expected: Optional[str] = None) -> Dict[str, Any]:
        """Check a claim with the independent witness."""
        kind = (kind or "").lower()
        if kind not in ("keccak", "secp256k1", "onchain", "supply", "balance"):
            return {"ok": False, "error": "unknown witness kind %r" % kind}
        claim_id = new_id("clm")
        result: Dict[str, Any] = {"ok": False, "claim_id": claim_id, "kind": kind}

        if kind == "keccak":
            from .witness.keccak import keccak256_hex
            computed = keccak256_hex((message or "").encode("utf-8"))
            matches = digest is None or computed == digest
            result.update({"ok": bool(matches), "computed": computed,
                           "expected": digest,
                           "status": "VERIFIED" if matches else "REFUTED",
                           "method": "keccak256"})

        elif kind == "secp256k1":
            if not (signature and public_key and payload is not None):
                return {"ok": False, "error": "secp256k1 needs signature, public_key and payload"}
            from .witness.attestation import canonical_bytes
            from .witness.keccak import keccak256
            from .witness.secp256k1 import bytes_to_public, verify
            message_hash = keccak256(canonical_bytes(payload))
            try:
                public = bytes_to_public(bytes.fromhex(
                    public_key[2:] if public_key.startswith("0x") else public_key))
            except ValueError as exc:
                return {"ok": False, "error": "malformed public key: %s" % exc}
            raw = signature[2:] if signature.startswith("0x") else signature
            if len(raw) != 130:
                return {"ok": False, "error": "malformed signature"}
            r, s = int(raw[0:64], 16), int(raw[64:128], 16)
            valid = verify(message_hash, r, s, public)
            result.update({"ok": valid,
                           "status": "VERIFIED" if valid else "REFUTED",
                           "method": "secp256k1-ecdsa",
                           "message_digest": "0x" + message_hash.hex()})

        else:
            target_address = address
            if not target_address and slot:
                target = self._target(slot)
                target_address = target.get("address") if target else None
            if not target_address:
                return {"ok": False, "error": "address or slot is required"}
            if not self.rpc.configured:
                return {"ok": False, "error": "no rpc quorum configured",
                        "status": "UNPROVEN",
                        "required": self.cfg.quorum,
                        "providers": 0}
            if kind == "balance":
                observation = self.rpc.balance(target_address)
                value = observation.get("result")
            else:
                observation = self.rpc.total_supply(target_address)
                value = observation.get("result")
            agrees = observation.get("ok", False)
            numeric = None
            if isinstance(value, str):
                try:
                    numeric = int(value, 16)
                except ValueError:
                    numeric = None
            matches = True
            if expected is not None:
                matches = str(value) == str(expected) or str(numeric) == str(expected)
            result.update({
                "ok": bool(agrees and matches),
                "status": "VERIFIED" if (agrees and matches) else
                          ("REFUTED" if agrees else "UNPROVEN"),
                "method": "eth_%s" % ("getBalance" if kind == "balance" else "call:totalSupply"),
                "address": target_address,
                "value": value,
                "numeric": numeric,
                "quorum": observation.get("quorum"),
                "required": observation.get("required"),
                "providers": observation.get("providers", []),
                "identical": observation.get("identical"),
                "block": observation.get("block"),
            })

        self.ledger.add_claim(claim_id, kind, result.get("status", "UNPROVEN"),
                              payload={"slot": slot, "address": address,
                                       "message": message, "payload": payload,
                                       "expected": expected},
                              witness={k: v for k, v in result.items()
                                       if k not in ("ok",)},
                              finding_id=finding_id)
        self.ledger.log_event("witness_claim", actor="witness",
                              witness_kind=kind, status=result.get("status"))
        return result

    def verify_attestation(self, claim: Dict[str, Any],
                           attestation: Dict[str, Any]) -> Dict[str, Any]:
        return verify_attestation(claim, attestation)

    # --------------------------------------------------------------- verdicts
    def get_verdict(self, slot: Optional[str] = None) -> Dict[str, Any]:
        if slot:
            findings = self.ledger.list_findings(slot=slot, limit=500)
            gates = self.ledger.list_gates(slot=slot)
            if not findings:
                return {"ok": True, "slot": slot, "verdict": signals.TIER_UNPROVEN,
                        "reason": "no findings recorded for this target",
                        "findings": 0, "gates": len(gates)}
            best = max(findings, key=lambda f: (f["score"], f["created_at"]))
            tiers = {f["tier"] for f in findings}
            if signals.TIER_DOUBLE in tiers:
                verdict = signals.TIER_DOUBLE
            elif signals.TIER_SINGLE in tiers:
                verdict = signals.TIER_SINGLE
            elif signals.TIER_WALL in tiers:
                verdict = signals.TIER_WALL
            else:
                verdict = signals.TIER_UNPROVEN
            return {"ok": True, "slot": slot, "verdict": verdict,
                    "reason": self._verdict_reason(verdict, findings, gates),
                    "score": best["score"], "signals": best.get("signals"),
                    "channels": best.get("channels"),
                    "best_finding": best["finding_id"],
                    "findings": len(findings), "gates": len(gates),
                    "tiers": {t: sum(1 for f in findings if f["tier"] == t)
                              for t in signals.TIERS}}
        findings = self.ledger.list_findings(limit=1000)
        tiers = {t: sum(1 for f in findings if f["tier"] == t) for t in signals.TIERS}
        if tiers[signals.TIER_DOUBLE]:
            campaign = signals.TIER_DOUBLE
        elif tiers[signals.TIER_SINGLE]:
            campaign = signals.TIER_SINGLE
        elif tiers[signals.TIER_WALL]:
            campaign = signals.TIER_WALL
        else:
            campaign = signals.TIER_UNPROVEN
        return {"ok": True, "verdict": campaign, "scope": "campaign",
                "targets": len(self.ledger.list_targets()),
                "findings": len(findings), "tiers": tiers,
                "reason": self._verdict_reason(campaign, findings, [])}

    def _verdict_reason(self, verdict: str, findings: List[Dict[str, Any]],
                        gates: List[Dict[str, Any]]) -> str:
        if verdict == signals.TIER_DOUBLE:
            confirmed = [f for f in findings if f["tier"] == signals.TIER_DOUBLE]
            return ("%d finding(s) carry two independent channels and at least %d points"
                    % (len(confirmed), signals.DOUBLE_CONFIRMED_SCORE))
        if verdict == signals.TIER_SINGLE:
            return ("%d finding(s) carry one channel and at least %d points"
                    % (sum(1 for f in findings if f["tier"] == signals.TIER_SINGLE),
                       signals.SINGLE_CHANNEL_SCORE))
        if verdict == signals.TIER_WALL:
            return "%d structural drop(s) closed the funnel" % len(
                [g for g in gates if g["verdict"] == "WALL"])
        return "no finding reached the threshold of %d points" % signals.SINGLE_CHANNEL_SCORE

    def campaign_status(self) -> Dict[str, Any]:
        stats = self.ledger.stats()
        targets = self.ledger.list_targets()
        covered = {f["slot"] for f in self.ledger.list_findings(limit=5000)}
        agents = self.ledger.list_agents()
        return {
            "ok": True,
            "service": self.cfg.service_name,
            "version": self.cfg.version,
            "agents": {"total": len(agents),
                       "live": self.ledger.live_agent_count(),
                       "ceiling": self.cfg.max_agents,
                       "roles": sorted({a["role"] for a in agents})},
            "targets": {"total": len(targets), "covered": len(covered),
                        "uncovered": len(targets) - len(covered)},
            "findings": stats["findings"],
            "tiers": stats["findings_by_tier"],
            "channels": stats["findings_by_channel"],
            "open_assignments": stats["assignments_open"],
            "gates": stats["gates"],
            "claims": stats["claims"],
            "rpc": {"providers": len(self.cfg.rpc_urls),
                    "quorum": self.cfg.quorum,
                    "pinned_block": self.cfg.pinned_block,
                    "configured": self.rpc.configured},
            "verdict": self.get_verdict().get("verdict"),
        }

    def board(self, slot: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
        findings = self.ledger.list_findings(slot=slot, limit=limit)
        for finding in findings:
            finding["observations"] = self.ledger.list_observations(
                finding_id=finding["finding_id"])
            finding["claims"] = self.ledger.list_claims(
                finding_id=finding["finding_id"], limit=10)
        return {"ok": True, "slot": slot,
                "findings": findings,
                "drops": self.ledger.list_gates(slot=slot, limit=limit),
                "stats": self.ledger.stats()}

    def ledger_stats(self) -> Dict[str, Any]:
        stats = self.ledger.stats()
        stats["ok"] = True
        return stats

    # ------------------------------------------------------ journal & report
    def checkpoint(self) -> Dict[str, Any]:
        marker = self.ledger.latest_event_id()
        self.ledger.log_event("checkpoint", actor="operator", marker=marker)
        return {"ok": True, "marker": marker, "events": marker}

    def rollback(self, marker: int) -> Dict[str, Any]:
        """Undo the operations recorded after a checkpoint."""
        events = self.ledger.events_since(int(marker))
        undone: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []
        for event in reversed(events):
            kind = event["kind"]
            detail = event.get("detail") or {}
            try:
                if kind == "target_register":
                    self.ledger.execute("DELETE FROM targets WHERE slot=?", (detail.get("slot"),))
                elif kind == "audit_submitted":
                    for finding in detail.get("created", []) or []:
                        self.ledger.delete_finding(finding.get("finding_id"))
                elif kind == "agent_spawn":
                    self.ledger.update_agent(event.get("actor"), state="stopped")
                elif kind == "agent_stop":
                    self.ledger.update_agent(event.get("actor"), state="running")
                elif kind == "checkpoint":
                    continue
                else:
                    skipped.append({"event_id": event["id"], "kind": kind,
                                    "reason": "no inverse recorded"})
                    continue
                undone.append({"event_id": event["id"], "kind": kind})
            except Exception as exc:                   # pragma: no cover - defensive
                skipped.append({"event_id": event["id"], "kind": kind,
                                "reason": "%s: %s" % (type(exc).__name__, exc)})
        self.ledger.log_event("rollback", actor="operator", marker=marker,
                              undone=len(undone), skipped=len(skipped))
        return {"ok": True, "marker": marker, "undone": undone, "skipped": skipped,
                "undone_count": len(undone)}

    def export_report(self, slot: str, path: Optional[str] = None) -> Dict[str, Any]:
        """Write a bounty-ready report for one target."""
        target = self._target(slot)
        if target is None:
            return {"ok": False, "error": "unknown target %r" % slot}
        verdict = self.get_verdict(slot)
        findings = self.ledger.list_findings(slot=slot, limit=500)
        gates = self.ledger.list_gates(slot=slot)
        lines = ["# %s" % (target.get("label") or slot), "",
                 "- address: `%s`" % target["address"],
                 "- chain: %s" % target.get("chain", "bsc"),
                 "- verdict: **%s**" % verdict.get("verdict"),
                 "- reason: %s" % verdict.get("reason"), "",
                 "## Findings", ""]
        if not findings:
            lines.append("No finding was recorded for this target.")
        for finding in findings:
            lines.append("### %s" % finding["title"])
            lines.append("")
            lines.append("- id: `%s`" % finding["finding_id"])
            lines.append("- tier: %s" % finding["tier"])
            lines.append("- score: %d / %d" % (finding["score"], signals.SIGNAL_CAP))
            lines.append("- channels: %s" % (", ".join(finding.get("channels") or []) or "none"))
            lines.append("- signals: %s" % (", ".join(sorted((finding.get("signals") or {}).keys())) or "none"))
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(finding.get("evidence") or {}, indent=2, default=str))
            lines.append("```")
            lines.append("")
        lines.extend(["## Gate drops", ""])
        if not gates:
            lines.append("No gate drop was recorded.")
        for gate in gates:
            lines.append("- `%s` (%s) at %s: %s" % (
                gate.get("letter") or "-", signals.GATE_LETTERS.get(gate.get("letter") or "", "-"),
                gate.get("stage") or "-", gate.get("reason") or ""))
        lines.extend(["", "## Protocol", "",
                      "- signals: %s" % json.dumps(signals.SIGNAL_WEIGHTS),
                      "- cap: %d" % signals.SIGNAL_CAP,
                      "- double-confirmed needs two channels and %d points"
                      % signals.DOUBLE_CONFIRMED_SCORE, ""])
        body = "\n".join(lines)
        directory = self.cfg.report_dir
        os.makedirs(directory, exist_ok=True)
        destination = path or os.path.join(directory, "%s.md" % slot)
        if not os.path.isabs(destination):
            destination = os.path.join(directory, destination)
        with open(destination, "w", encoding="utf-8") as handle:
            handle.write(body)
        self.ledger.log_event("report_exported", actor="operator", slot=slot,
                              path=destination)
        return {"ok": True, "slot": slot, "path": destination,
                "bytes": len(body.encode("utf-8")), "verdict": verdict.get("verdict"),
                "findings": len(findings)}

    def reset_workspace(self, confirm: bool = False) -> Dict[str, Any]:
        if not confirm:
            return {"ok": False, "error": "confirm=true is required to clear the ledger"}
        counts = self.ledger.reset()
        self.ledger.log_event("workspace_reset", actor="operator")
        return {"ok": True, "cleared": counts}