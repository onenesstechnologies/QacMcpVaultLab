# Protocol

## Signals

Eight signals with fixed weights.  They sum to the cap of 100.

| Signal | Weight | Means |
|---|---|---|
| S1_DISPATCH | 12 | the deployed code really is the vault |
| S2_VALUE_SINK | 18 | a readable value sink exists |
| S3_CONTROLLER | 10 | the controller is identified |
| S4_VAULTS_VALUE | 15 | the vault actually holds value |
| S5_PERMISSIONLESS_ENTRY | 12 | anyone can enter |
| S6_STATIC_DEFECT | 15 | a defect is located in source |
| S7_REPRODUCTION | 12 | the drain was reproduced |
| S8_FUNDS_AT_RISK | 6 | a number is attached |

## Tiers

| Tier | Rule |
|---|---|
| DOUBLE-CONFIRMED | two or more channels, and at least 70 points |
| SINGLE-CHANNEL | at least 45 points, not corroborated to the bar |
| UNPROVEN | below 45 points |
| WALL | closed off by a structural proof |

WALL is for a claim a proof has closed off.  It is never used to mean
"we did not find anything", which is UNPROVEN.

## Channels

    static         source analysis
    witness        independent recomputation
    onchain        read-only chain observation
    reproduction   live reproduction
    manual         human review
    code           source reading

A channel is an independent way of carrying a claim.  Two channels
carrying the same claim is corroboration.  One channel is an assertion.

## Gates and letters

    A1 authority   who can call the sink
    A2 price       what the shares are worth
    A3 entry       who can enter at all
    A4 freshness   is the state current

Drop a candidate by the cheapest fact that kills it, and log the letter.
A drop with a letter is an explanation; a drop without one is a shrug.

## Quorum

A chain observation counts only when two independent providers return
byte-identical bytes at a pinned block.  One provider is an opinion.
Two agreeing providers are a witness.  The `witness_claim` tool returns
the providers that agreed and the ones that did not, so a disagreement
is visible rather than averaged away.

## Identities

    slot        the name of a target, chosen by the operator
    signature   SHA-256 of slot, title and category
    finding_id  fnd-<12 hex>, minted once and stable
    claim_id    clm-<12 hex>, one per witness check
    agent_id    ag-NN

Two agents that reach the same conclusion about the same slot, title and
category produce one finding with two channels.  They do not produce two
findings.