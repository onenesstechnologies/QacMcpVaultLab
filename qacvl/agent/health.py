"""The agent health check.

An agent serves no HTTP, so the container health check asks the ledger
instead: is this agent's own row carrying a recent heartbeat?  A
container that has started but never reached the ledger fails, and so
does one whose worker has stalled.
"""

from __future__ import annotations

import os
import sys
import time

from ..config import Config
from ..ledger import Ledger

MAX_AGE_SECONDS = 90.0


def main() -> int:
    agent_id = os.environ.get("QACVL_AGENT_ID", "")
    if not agent_id:
        print("QACVL_AGENT_ID is not set", file=sys.stderr)
        return 1
    cfg = Config.from_env()
    if not os.path.exists(cfg.db_path):
        print("no ledger at %s" % cfg.db_path, file=sys.stderr)
        return 1
    ledger = Ledger(cfg.db_path)
    try:
        row = ledger.get_agent(agent_id)
        if row is None:
            print("agent %s has not registered" % agent_id, file=sys.stderr)
            return 1
        heartbeat = row.get("heartbeat")
        if heartbeat is None:
            print("agent %s has never reported a heartbeat" % agent_id,
                  file=sys.stderr)
            return 1
        age = time.time() - heartbeat
        if age > MAX_AGE_SECONDS:
            print("agent %s heartbeat is %.0fs old" % (agent_id, age),
                  file=sys.stderr)
            return 1
        print("agent %s alive, heartbeat %.0fs old" % (agent_id, age))
        return 0
    finally:
        ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())