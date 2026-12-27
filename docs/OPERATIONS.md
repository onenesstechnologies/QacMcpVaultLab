# Operations

## Local

    pip install -r requirements.txt
    python -m qacvl.server

Environment:

    $env:QACVL_DATA_DIR = "C:\vaultlab"
    $env:QACVL_PORT = 8000
    $env:QACVL_EXECUTION_MODE = "local"
    python -m qacvl.server

Then:

    Invoke-WebRequest http://127.0.0.1:8000/health
    Invoke-WebRequest http://127.0.0.1:8000/

## Compose

    docker compose up --build

One server and eight agent containers.  The agents share a named volume
with the server; the ledger is the only thing they share.

Each agent container runs:

    python -m qacvl.agent.runner --agent agent-3 --role authority

The runner registers itself, claims assignments, audits them and
submits the result.  It reports the Hermes (`openclaw`) version it
found on the host, and falls back to the built-in pipeline when there is
none.

## A single agent, by hand

    python -m qacvl.agent.runner --agent solo --role entry --once

## Scaling

The fleet ceiling is `QACVL_MAX_AGENTS`, default 8.  The ceiling is
enforced by `spawn_agent`, which refuses to exceed it.

Memory: each agent in `external` mode is a Python process, roughly 40
MB plus whatever the toolchain needs.  `forge build` on a large project
is the expensive part.  Give the volume room for build artefacts and
run `cargo` with a shared target directory if the agents overlap.

To raise the ceiling, raise `QACVL_MAX_AGENTS` in every service in
`docker-compose.yml` and in the server environment.

## The workflow

    spawn_agent       start the fleet
    register_target   name a vault: slot, address, optional pubkey
    assign_target     lease it to an agent
    claim_work        an agent asking for work on its own
    submit_audit      findings and drops
    list_findings     read them back
    adjudicate_finding  re-score from the observations
    why_survived      what passed, what was dropped and why
    export_report     a bounty-ready markdown report
    get_verdict       the tier for a target or the campaign

## Rollback

    checkpoint   returns a marker
    rollback     undoes everything recorded after it

The journal records target registration, audit submissions, agent
spawns and stops.  A rollback deletes the targets and findings created
after the marker and restores the agent states.  Events with no
recorded inverse are listed in `skipped` rather than silently ignored.

## Troubleshooting

**No findings after an audit.**  Read `why_survived`.  A funnel wall
with no source tree produces drops and no findings, because there was
nothing to read.  Set `repo_path` on the target.

**The witness says UNPROVEN for a chain read.**  There are fewer than
`QACVL_QUORUM` providers configured, or they disagreed.  The response
lists the providers that agreed and the ones that did not.

**Duplicate findings.**  They should not happen: the unique index on
`(slot, signature)` prevents them.  If you see two, the titles differ.
Titles are part of the identity, so the same defect under two names is
two findings.  Use `adjudicate_finding` and compare the evidence.

**The server will not start.**  Check `/health` for the port and the
data directory.  `QACVL_DATA_DIR` must be writable; the container
declares `/var/data` as a volume.

**A tool returned an error object.**  That is the error envelope
working.  `error` carries the exception type and message, `trace` the
last three lines.  No tool raises out of the session.

## Deploying to Render

The blueprint in `render.yaml` creates a Python web service with a 1 GB
disk at `/var/data` and a health check on `/health`.

Set these as secrets:

    QACVL_RPC_URLS      two comma separated providers
    QACVL_AUTH_TOKEN    bearer token for the endpoint

`QACVL_EXECUTION_MODE` defaults to `local` on Render, because a managed
service cannot start sibling containers.  Raise `QACVL_MAX_AGENTS`
carefully there: each agent is a thread in the same process, and each
one may start a toolchain build.