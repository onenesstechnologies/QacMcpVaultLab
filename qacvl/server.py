"""The transport shell.

Everything here is plumbing: a FastMCP server, a set of thin tools that
forward to the service, a health probe and an optional bearer gate.  The
behaviour lives in lab.py, so it can be tested without a socket.
"""

from __future__ import annotations

import functools
import inspect
import os
import sys
import traceback
from typing import Any, Callable, Dict, Optional

from .config import Config
from .lab import VaultLab

INSTRUCTIONS = """QAC Vault Lab audits Solidity and Rust vault contracts for
security bounties.

A finding is scored by eight fixed signals (S1..S8) that sum to a cap of
100, and it is labelled with one of four tiers:

  DOUBLE-CONFIRMED  two or more independent channels, and at least 70
                    points: the full drain story, corroborated
  SINGLE-CHANNEL    at least 45 points, but not corroborated to the
                    double-confirmation bar
  UNPROVEN          below 45 points
  WALL              a structural proof closed the funnel

Channels are the independent ways a claim can be carried: static
analysis, the witness recomputation, a read-only chain observation, a
live reproduction, manual review and source reading.  The witness is a
separate implementation from the audit engine, so agreement between them
is evidence rather than a tautology.

Work in this order: spawn_agent, register_target, assign_target, then
read the board and adjudicate.  Always read why_survived before
reporting anything; it names the gate that killed the alternatives.

Two rules govern the record.  First, drop a candidate by the cheapest
killing fact and log it by its letter: A1 authority, A2 price, A3 entry,
A4 freshness.  Second, a finding is identified by its slot, title and
category, so a second agent that reaches the same conclusion strengthens
it instead of duplicating it.

Nothing here can send a transaction.  Chain access is read-only, and a
chain observation counts only when two providers return identical bytes
at a pinned block.
"""


def safe(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Never raise out of a tool.  Return the error, with a short trace."""
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        try:
            result = fn(*args, **kwargs)
            if isinstance(result, dict) and "ok" not in result:
                result = dict(result)
                result["ok"] = True
            return result
        except Exception as exc:
            return {
                "ok": False,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "trace": "".join(traceback.format_exc().splitlines(True)[-3:]),
            }
    return wrapper


def _annotation(fn: Callable[..., Any]) -> Dict[str, Any]:
    try:
        hints = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    out: Dict[str, Any] = {}
    for name, param in hints.items():
        if name in ("self", "args", "kwargs"):
            continue
        out[name] = param.annotation
    return out


def build_server(cfg: Optional[Config] = None, lab: Optional[VaultLab] = None):
    """Create the FastMCP server and register every tool."""
    from mcp.server.fastmcp import FastMCP

    cfg = cfg or Config.from_env()
    lab = lab or VaultLab(cfg)

    # FastMCP turns DNS-rebinding protection on by itself when the host
    # looks like localhost, and then only localhost may connect.  On a
    # public deployment the host is a platform hostname, so the guard is
    # configured here: on when the operator names the hosts they serve,
    # off otherwise.  Either way the endpoint is reachable by the URL.
    transport_security = None
    if cfg.allowed_hosts or cfg.allowed_origins:
        from mcp.server.transport_security import TransportSecuritySettings

        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(cfg.allowed_hosts),
            allowed_origins=list(cfg.allowed_origins))

    server = FastMCP(name=cfg.service_name, instructions=INSTRUCTIONS,
                     streamable_http_path=cfg.mcp_path,
                     host=cfg.host, port=cfg.port,
                     transport_security=transport_security)

    def tool(fn: Callable[..., Any]) -> Callable[..., Any]:
        fn.__doc__ = (fn.__doc__ or "").strip()
        return server.tool()(fn)

    # ------------------------------------------------------------------ fleet
    @tool
    @safe
    def spawn_agent(role: Optional[str] = None, count: int = 1) -> Dict[str, Any]:
        """Start isolated audit agents from the role pool."""
        return lab.spawn_agent(role=role, count=count)

    @tool
    @safe
    def list_agents() -> Dict[str, Any]:
        """List the fleet: role, state, heartbeat and call count."""
        return lab.list_agents()

    @tool
    @safe
    def stop_agent(agent_id: str) -> Dict[str, Any]:
        """Stop one agent and release whatever it held."""
        return lab.stop_agent(agent_id)

    @tool
    @safe
    def agent_heartbeat(agent_id: str, status: str = "ok",
                        detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Report agent liveness and the work it is holding."""
        return lab.agent_heartbeat(agent_id, status, detail)

    @tool
    @safe
    def claim_work(agent_id: str, role: Optional[str] = None,
                   max_items: int = 1) -> Dict[str, Any]:
        """Claim an audit assignment and return the target plus its brief."""
        return lab.claim_work(agent_id, role=role, max_items=max_items)

    # ---------------------------------------------------------------- targets
    @tool
    @safe
    def register_target(slot: str, address: str, pubkey: Optional[str] = None,
                        chain: str = "bsc", label: Optional[str] = None,
                        repo_path: Optional[str] = None,
                        source: Optional[str] = None) -> Dict[str, Any]:
        """Register a vault target as slot, address and optional pubkey."""
        return lab.register_target(slot, address, pubkey, chain, label,
                                    repo_path, source)

    @tool
    @safe
    def list_targets(slot: Optional[str] = None) -> Dict[str, Any]:
        """List registered targets with their audit state."""
        return lab.list_targets(slot)

    @tool
    @safe
    def assign_target(slot: str, agent_id: Optional[str] = None,
                      lease_seconds: Optional[int] = None) -> Dict[str, Any]:
        """Lease a target to an agent."""
        return lab.assign_target(slot, agent_id, lease_seconds)

    # --------------------------------------------------------------- findings
    @tool
    @safe
    def find_vaults(limit: int = 10, from_block: Optional[int] = None,
                    to_block: Optional[int] = None,
                    include_source: bool = True,
                    chain: Optional[str] = None) -> Dict[str, Any]:
        """Find vault contracts on the chain from their own events."""
        return lab.find_vaults(limit=limit, from_block=from_block,
                               to_block=to_block,
                               include_source=include_source, chain=chain)

    @tool
    @safe
    def fetch_source(slot: str, address: Optional[str] = None,
                     chain: Optional[str] = None) -> Dict[str, Any]:
        """Fetch a target's verified source and store it for analysis."""
        return lab.fetch_source(slot, address, chain)

    @tool
    @safe
    def submit_audit(agent_id: str, slot: str,
                     findings: Optional[list] = None,
                     drops: Optional[list] = None) -> Dict[str, Any]:
        """Submit findings and drop records for a target; duplicates merge."""
        return lab.submit_audit(agent_id, slot, findings or [], drops or [])

    @tool
    @safe
    def list_findings(slot: Optional[str] = None, tier: Optional[str] = None,
                      status: Optional[str] = None,
                      limit: int = 100) -> Dict[str, Any]:
        """List findings, filtered by slot, tier or status."""
        return lab.list_findings(slot, tier, status, limit)

    @tool
    @safe
    def adjudicate_finding(finding_id: str) -> Dict[str, Any]:
        """Re-score a finding from its observations and state its tier."""
        return lab.adjudicate_finding(finding_id)

    @tool
    @safe
    def why_survived(slot: Optional[str] = None,
                     finding_id: Optional[str] = None) -> Dict[str, Any]:
        """Explain a survivor: the gates passed and the drops that killed the rest."""
        return lab.why_survived(slot, finding_id)

    # --------------------------------------------------------------- analysis
    @tool
    @safe
    def run_static_analysis(slot: str, repo_path: Optional[str] = None,
                            files: Optional[list] = None,
                            submit: bool = True) -> Dict[str, Any]:
        """Run the source checks for a target and record what they support."""
        return lab.run_static_analysis(slot, repo_path, files, submit)

    @tool
    @safe
    def witness_claim(kind: str, finding_id: Optional[str] = None,
                      slot: Optional[str] = None, address: Optional[str] = None,
                      message: Optional[str] = None,
                      digest: Optional[str] = None,
                      payload: Optional[Dict[str, Any]] = None,
                      signature: Optional[str] = None,
                      public_key: Optional[str] = None,
                      expected: Optional[str] = None) -> Dict[str, Any]:
        """Check a claim with the independent witness."""
        return lab.witness_claim(kind, finding_id, slot, address, message,
                                  digest, payload, signature, public_key, expected)

    # ---------------------------------------------------------------- verdicts
    @tool
    @safe
    def get_verdict(slot: Optional[str] = None) -> Dict[str, Any]:
        """Return the verdict for a target, or for the whole campaign."""
        return lab.get_verdict(slot)

    @tool
    @safe
    def campaign_status() -> Dict[str, Any]:
        """Fleet, coverage, tier counts and the open work."""
        return lab.campaign_status()

    @tool
    @safe
    def board(slot: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
        """The persistent board: findings, observations, claims and gate drops."""
        return lab.board(slot, limit)

    @tool
    @safe
    def ledger_stats() -> Dict[str, Any]:
        """Row counts and disk footprint of the ledger."""
        return lab.ledger_stats()

    # ---------------------------------------------------------------- journal
    @tool
    @safe
    def checkpoint() -> Dict[str, Any]:
        """Take a checkpoint and return its marker."""
        return lab.checkpoint()

    @tool
    @safe
    def rollback(marker: int) -> Dict[str, Any]:
        """Undo every operation recorded after a checkpoint."""
        return lab.rollback(marker)

    @tool
    @safe
    def export_report(slot: str, path: Optional[str] = None) -> Dict[str, Any]:
        """Write a bounty-ready report for a target and return its path."""
        return lab.export_report(slot, path)

    @tool
    @safe
    def reset_workspace(confirm: bool = False) -> Dict[str, Any]:
        """Clear the ledger. Requires confirm=true."""
        return lab.reset_workspace(confirm)

    server._qacvl_lab = lab          # type: ignore[attr-defined]
    server._qacvl_cfg = cfg          # type: ignore[attr-defined]
    return server


def create_app(cfg: Optional[Config] = None):
    """Build the ASGI app, with the health probe and the optional bearer gate.

    The MCP session manager owns the lifespan, so the probes are added to
    the same Starlette application rather than mounted beside it.  A
    separate mount would strip the path prefix and put the endpoint at
    the wrong URL.
    """
    from starlette.responses import JSONResponse

    cfg = cfg or Config.from_env()
    server = build_server(cfg)
    lab = getattr(server, "_qacvl_lab")

    @server.custom_route("/health", methods=["GET"])
    async def health(request):
        return JSONResponse({
            "status": "ok",
            "service": cfg.service_name,
            "version": cfg.version,
            "agents": lab.ledger.live_agent_count(),
            "targets": len(lab.ledger.list_targets()),
            "findings": lab.ledger.stats()["findings"],
        })

    @server.custom_route("/", methods=["GET"])
    async def root(request):
        return JSONResponse({
            "service": cfg.service_name,
            "version": cfg.version,
            "protocol": "qac-vault-lab/1",
            "mcp": cfg.mcp_path,
            "tools": len(server._tool_manager._tools),
        })

    app = server.streamable_http_app()

    if cfg.auth_token:
        from starlette.middleware.base import BaseHTTPMiddleware

        class BearerGate(BaseHTTPMiddleware):
            async def dispatch(self, request, call_next):
                if request.url.path in ("/health", "/"):
                    return await call_next(request)
                header = request.headers.get("authorization", "")
                if header != "Bearer %s" % cfg.auth_token:
                    return JSONResponse({"error": "unauthorized"}, status_code=401)
                return await call_next(request)

        app.add_middleware(BearerGate)

    return app


def main() -> int:
    import uvicorn

    cfg = Config.from_env()
    os.makedirs(cfg.data_dir, exist_ok=True)
    app = create_app(cfg)
    print("QAC Vault Lab listening on %s:%d%s" % (cfg.host, cfg.port, cfg.mcp_path),
          file=sys.stderr, flush=True)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level=cfg.log_level)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())