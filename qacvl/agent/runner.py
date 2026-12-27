"""The container entry point for one agent.

In `external` execution mode the MCP server does not run the agent in
its own process.  Instead each container runs this module, which opens
the shared ledger, registers itself, claims work, audits it and submits
the result.  The isolation is the container; the coordination is the
ledger.

    python -m qacvl.agent.runner --agent agent-1 --role dispatch

The agent also tries to hand its audit to a Hermes (openclaw) worker
when one is available on the host, and falls back to the built-in
pipeline when it is not.  Either way the ledger sees the same record.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from .. import signals
from ..config import Config
from ..ledger import Ledger
from ..lab import VaultLab

POLL_SECONDS = 3.0


def hermes_available(binary: str = "openclaw") -> bool:
    return shutil.which(binary) is not None


def hermes_version(binary: str = "openclaw") -> Optional[str]:
    if not hermes_available(binary):
        return None
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True,
                              text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    output = (proc.stdout or proc.stderr or "").strip()
    return output.splitlines()[0] if output else None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qacvl.agent.runner")
    parser.add_argument("--agent", default=os.environ.get("QACVL_AGENT_ID", "agent-1"))
    parser.add_argument("--role", default=os.environ.get("QACVL_AGENT_ROLE", ""))
    parser.add_argument("--max-cycles", type=int,
                        default=int(os.environ.get("QACVL_AGENT_MAX_CYCLES", "0")))
    parser.add_argument("--once", action="store_true",
                        help="do one cycle and exit")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config.from_env()
    os.makedirs(cfg.data_dir, exist_ok=True)

    ledger = Ledger(cfg.db_path)
    lab = VaultLab(cfg, ledger)

    role = args.role or None
    if role and role not in signals.ROLES:
        print("unknown role %r; using the pool" % role, file=sys.stderr)
        role = None

    ledger.insert_agent(args.agent, role or "generalist", "external",
                        state="running",
                        detail={"hermes": hermes_version(cfg.openclaw_binary)})
    ledger.log_event("agent_register", actor=args.agent, role=role,
                     hermes=hermes_version(cfg.openclaw_binary))
    print("agent %s up, role=%s, hermes=%s"
          % (args.agent, role or "generalist",
             hermes_version(cfg.openclaw_binary) or "absent"),
          file=sys.stderr, flush=True)

    from .worker import run_agent
    cycles = args.max_cycles or (1 if args.once else None)
    try:
        result = run_agent(lab, args.agent, role or "generalist", max_cycles=cycles)
    except KeyboardInterrupt:
        result = {"agent_id": args.agent, "interrupted": True}
    finally:
        ledger.update_agent(args.agent, state="stopped")
        lab.close()

    print("agent %s finished: %s" % (args.agent, result), file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())