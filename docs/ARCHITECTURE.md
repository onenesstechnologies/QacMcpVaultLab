# Architecture

## The layering

    server.py    transport: FastMCP, routes, auth, error envelope
    lab.py       the service: every behaviour the laboratory has
    ledger.py    the durable record
    audit/       the engine that produces numbers
    witness/     an independent implementation that checks them
    agent/       the workers

The transport is a shell.  Everything it can do lives in `lab.py`, and
`lab.py` imports nothing from `server.py`.  That is what lets a test
drive the whole machine without opening a socket, and what lets the
same run be replayed from a script.

## Why the two halves are separate

A finding that says "this vault can be drained" is a number with a story
attached.  If the thing that checks the number is the thing that
produced it, agreement proves nothing.

So the laboratory has two implementations:

    qacvl/audit/     Keccak-free (it uses SHA-256), no witness imports
    qacvl/witness/   its own Keccak-256, its own secp256k1, its own RPC

`tests/test_independence.py` walks the AST of both packages and fails
if either imports the other.  This is the one architectural rule that
must not be relaxed, because it is the one that makes a
DOUBLE-CONFIRMED verdict worth anything.

## The ledger

SQLite in WAL mode behind a re-entrant lock.  Two processes may open the
same file: the MCP server and an agent worker.  Every write is one
short transaction under the lock.

Tables:

    meta          key/value facts about the run
    agents        the fleet
    targets       slot, address, pubkey, chain, repo path
    assignments   leases that bind a target to an agent, with an expiry
    findings      the deduplicated claim table, scored and tiered
    observations  the evidence rows under a finding, one per channel
    claims        independent-witness records
    gates         the drop log, by letter
    events        the journal used for checkpoint and rollback

Findings carry a `signature`: the SHA-256 of slot, title and category.
The unique index on `(slot, signature)` is what makes duplicates
impossible rather than merely unlikely.  When a second agent submits the
same finding, the rows merge: channels union, evidence merges key by
key, and the score is recomputed from the observations.

## Scoring

The score is recomputed from the observations every time a finding is
touched, never stored and trusted.  `adjudicate_finding` is the tool
that does it, and it returns the breakdown so a reader can check the
arithmetic.

Signals are a set, not a sum of contributions: two channels that
confirm the same finding contribute the same signals, not double the
weight.  The channel count is what corroboration adds, and it is
tracked separately from the score.

## The gates

    gate0     is there contract code at all
    gate0b    does the dispatch table look like a Vault V2
    gate_v2   the sink-role gate: S1 through S5
    census    enumerate the selectors actually present

The selectors in `audit/gate.py` are the real first four bytes of the
Keccak-256 of each function signature.  `tests/test_gate.py` recomputes
every one of them, so a typo fails the build rather than quietly
narrowing the funnel.

A wall in the funnel kills the on-chain claim, not the audit.  The
source is still read: a defect in the code is a defect whether or not
the chain can be reached today.

## Error handling

Every tool is wrapped in `safe()`, which converts an exception into
`{"ok": false, "error": "<Type>: <msg>", "trace": <3 lines>}` rather
than a broken session.  A tool that fails is a result, not a crash.