# QAC Vault Lab

An MCP server that orchestrates a fleet of isolated audit agents against
Solidity and Rust vault contracts, keeps a durable evidence ledger, and
publishes verdicts that name the channel that carried them.

The point of the laboratory is not to find bugs.  It is to make a claim
auditable: when it says a vault can be drained, the ledger says which
signals support it, which independent channels carried it, and which
structural fact killed every alternative.

## The two halves

The code is split so that agreement between the halves is evidence
rather than a tautology.

    qacvl/audit/     the engine that produces numbers
    qacvl/witness/   an independent implementation that checks them

`qacvl/witness/` never imports `qacvl/audit/`.  That boundary is
enforced by `tests/test_independence.py`, which parses the imports of
both packages and fails if they touch.  The witness carries its own
Keccak-256, its own secp256k1, its own quorum JSON-RPC client and its
own Etherscan V2 client, all written from the standard library alone.

## Finding vaults

The laboratory does not take a list of vaults from anybody.  It finds
them.

A vault is a contract that emits ERC-4626 `Deposit` and `Withdraw`
events, so the log stream is the census.  `find_vaults` reads the logs,
counts the events per contract, and then reads each candidate's verified
source.  A candidate earns a signal from what the chain did and a
different signal from what the code says, and only carries two channels
when both agree.

    find_vaults      find the vaults on a chain
    fetch_source     pull a target's verified source for analysis

`fetch_source` writes the source under the data directory, so the static
rules and the toolchain read it like any other source tree.  A contract
that is not verified is reported as unverified, which is a fact rather
than a finding.

## Scoring

Eight signals, fixed weights, summing to a cap of 100:

    S1_DISPATCH             12  the deployed code really is the vault
    S2_VALUE_SINK           18  a readable value sink exists
    S3_CONTROLLER           10  the controller is identified
    S4_VAULTS_VALUE         15  the vault actually holds value
    S5_PERMISSIONLESS_ENTRY 12  anyone can enter
    S6_STATIC_DEFECT        15  a defect is located in source
    S7_REPRODUCTION         12  the drain was reproduced
    S8_FUNDS_AT_RISK         6  a number is attached

Four tiers:

    DOUBLE-CONFIRMED  two or more channels, and at least 70 points
    SINGLE-CHANNEL    at least 45 points, not corroborated to the bar
    UNPROVEN          below 45 points
    WALL              closed off by a structural proof

A finding is identified by its slot, title and category.  A second agent
that reaches the same conclusion strengthens that finding instead of
duplicating it, which is how eight agents can work one vault without
eight copies of the same claim.

## Gates

Candidates are dropped by the cheapest killing fact, and every drop is
logged by its letter:

    A1 authority   who can call the sink
    A2 price       what the shares are worth
    A3 entry       who can enter at all
    A4 freshness   is the state current

The funnel is `gate0` -> `gate0b` -> `gate_v2` -> `census`.  `why_survived`
reads the drop log back, so a survivor can always be explained.

## Running it

    pip install -r requirements.txt
    python -m qacvl.server

    GET /health   liveness
    GET /         service identity and tool count
    POST /mcp     the MCP endpoint, streamable HTTP

The tool surface is declared once, in `qacvl/toolspec.py`, and published
to `protocol/vault_tools.json`:

    python -m qacvl.toolspec protocol/vault_tools.json

`tests/test_manifest.py` fails if the two drift apart.

## The fleet

Eight roles, one per signal, so the agents never repeat work:

    dispatch      S1          valueflow    S2
    authority     S3          capacity     S4
    entry         S5          toolchain    S6
    reproduction  S7          quantify     S8

Execution modes:

    local     the server runs the agents in its own threads
    external  each agent is its own container, sharing the ledger volume
    docker   the server starts one container per agent

Compose brings up one server and eight agents:

    docker compose up --build

The host port is configurable, because 8000 is often already taken:

    $env:QACVL_HOST_PORT = 8099
    docker compose up --build

Each agent container has its own health check: an agent serves no HTTP,
so it is alive when its own row in the shared ledger carries a recent
heartbeat.

## Tests

    python -m pytest tests -q

122 tests, including the smoke test that runs two real agents over one
vault and checks that no finding is duplicated.

## Configuration

Every setting is read from the environment; see `.env.example`.  The
ones that matter:

    QACVL_DATA_DIR      where the ledger lives
    QACVL_MCP_PATH      the endpoint path, default /mcp
    QACVL_MAX_AGENTS    the fleet ceiling, default 8
    QACVL_EXECUTION_MODE  local | external | docker
    QACVL_CHAIN         the chain, for both the quorum and the explorer
    QACVL_RPC_URLS      comma separated providers, two are needed
    QACVL_QUORUM        how many must agree, default 2
    QACVL_ETHERSCAN_API_KEY  the explorer key
    QACVL_ETHERSCAN_AS_PROVIDER  count Etherscan in the quorum
    QACVL_AUTH_TOKEN    bearer token for the endpoint, optional

A chain observation counts only when two providers return byte-identical
bytes at a pinned block.  Nothing in this server can send a transaction.

Etherscan V2 takes a chain id, not a host per chain, and the free plan
covers Ethereum mainnet and Polygon only.  A chain the key cannot reach
is reported as such rather than silently returning nothing.

## Deploying

`render.yaml` is a Render blueprint: Python runtime, a 1 GB disk at
`/var/data`, health check on `/health`.  Set `QACVL_RPC_URLS` and
`QACVL_ETHERSCAN_API_KEY` as secrets.

The endpoint is public unless `QACVL_AUTH_TOKEN` is set, in which case a
bearer gate is put in front of it.  `PORT` is honoured, so the service
listens where the platform routes to it.

## Documentation

    docs/ARCHITECTURE.md   the layering and why it is split this way
    docs/PROTOCOL.md       signals, tiers, gates and channels
    docs/OPERATIONS.md     running, scaling and troubleshooting