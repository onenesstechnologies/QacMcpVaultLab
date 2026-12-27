"""Signal weights, verdict tiers and the shared vocabulary.

The eight signals S1..S8 are the only way a finding earns score, and
their weights are fixed and sum to the cap.  Two auditors scoring the
same finding therefore land on the same number, which is what makes the
ledger a ledger rather than a diary.

    S1_DISPATCH           12  the deployed code really is the vault
    S2_VALUE_SINK         18  a readable value sink exists
    S3_CONTROLLER         10  the controller is identified
    S4_VAULTS_VALUE       15  the vault actually holds value
    S5_PERMISSIONLESS_ENTRY 12  anyone can enter
    S6_STATIC_DEFECT      15  a defect is located in source
    S7_REPRODUCTION       12  the drain was reproduced
    S8_FUNDS_AT_RISK       6  a number is attached
                         ---
                          100 = cap
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Sequence, Tuple

SIGNAL_WEIGHTS: Dict[str, int] = {
    "S1_DISPATCH": 12,
    "S2_VALUE_SINK": 18,
    "S3_CONTROLLER": 10,
    "S4_VAULTS_VALUE": 15,
    "S5_PERMISSIONLESS_ENTRY": 12,
    "S6_STATIC_DEFECT": 15,
    "S7_REPRODUCTION": 12,
    "S8_FUNDS_AT_RISK": 6,
}
SIGNAL_CAP = 100

DOUBLE_CONFIRMED_SCORE = 70
SINGLE_CHANNEL_SCORE = 45

TIER_DOUBLE = "DOUBLE-CONFIRMED"
TIER_SINGLE = "SINGLE-CHANNEL"
TIER_UNPROVEN = "UNPROVEN"
TIER_WALL = "WALL"
TIERS: Tuple[str, ...] = (TIER_DOUBLE, TIER_SINGLE, TIER_UNPROVEN, TIER_WALL)

# Cheapest killing structural facts.  Every drop is logged by its letter.
GATE_LETTERS: Dict[str, str] = {
    "A1": "authority",
    "A2": "price",
    "A3": "entry",
    "A4": "freshness",
}

# Eight roles, one per signal, so eight agents never repeat work.
ROLES: Dict[str, Tuple[str, ...]] = {
    "dispatch": ("S1_DISPATCH",),
    "valueflow": ("S2_VALUE_SINK",),
    "authority": ("S3_CONTROLLER",),
    "capacity": ("S4_VAULTS_VALUE",),
    "entry": ("S5_PERMISSIONLESS_ENTRY",),
    "toolchain": ("S6_STATIC_DEFECT",),
    "reproduction": ("S7_REPRODUCTION",),
    "quantify": ("S8_FUNDS_AT_RISK",),
}

CHANNELS: Tuple[str, ...] = (
    "static", "witness", "onchain", "reproduction", "manual", "code",
)

CHANNEL_LABEL: Dict[str, str] = {
    "static": "static analysis of source",
    "witness": "independent witness recomputation",
    "onchain": "read-only chain observation",
    "reproduction": "live reproduction",
    "manual": "human review",
    "code": "source reading",
}


def normalise_signal(name: str) -> str:
    return str(name or "").strip().upper().replace("-", "_").replace(" ", "_")


def score_signals(signals: Iterable[str]) -> Tuple[int, Dict[str, int]]:
    """Return (capped total, per-signal breakdown)."""
    breakdown: Dict[str, int] = {}
    for raw in signals or []:
        key = normalise_signal(raw)
        if key in SIGNAL_WEIGHTS:
            breakdown[key] = SIGNAL_WEIGHTS[key]
    total = min(sum(breakdown.values()), SIGNAL_CAP)
    return total, breakdown


def verdict(total: int, channels: Iterable[str], refuted: bool = False) -> str:
    """Map (score, channels) onto one of the four tiers.

    The score says how much of the drain story is covered; the channel
    count says how many independent ways it was carried.  A finding
    needs both: a full story that only one channel saw is not double
    confirmed, and two channels that only half-cover the story are not
    double confirmed either.

    WALL is reserved for a claim that a structural proof has closed off,
    not for a claim that merely scored low.
    """
    if refuted:
        return TIER_WALL
    seen = {str(c).strip().lower() for c in channels or [] if str(c).strip()}
    if len(seen) >= 2 and total >= DOUBLE_CONFIRMED_SCORE:
        return TIER_DOUBLE
    if total >= SINGLE_CHANNEL_SCORE:
        return TIER_SINGLE
    return TIER_UNPROVEN


def role_pool() -> List[str]:
    return list(ROLES.keys())


def signals_for_role(role: str) -> Tuple[str, ...]:
    return ROLES.get(str(role or "").strip().lower(), ())


def describe() -> Dict[str, object]:
    """The protocol description embedded in the machine-readable manifest."""
    return {
        "signal_weights": dict(SIGNAL_WEIGHTS),
        "signal_cap": SIGNAL_CAP,
        "thresholds": {
            "double_confirmed_score": DOUBLE_CONFIRMED_SCORE,
            "single_channel_score": SINGLE_CHANNEL_SCORE,
        },
        "tier_rules": {
            "DOUBLE-CONFIRMED": "two or more independent channels, and at least %d points"
                                % DOUBLE_CONFIRMED_SCORE,
            "SINGLE-CHANNEL": "at least %d points, but not corroborated to the "
                              "double-confirmation bar" % SINGLE_CHANNEL_SCORE,
            "UNPROVEN": "below %d points" % SINGLE_CHANNEL_SCORE,
            "WALL": "closed off by a structural proof",
        },
        "tiers": list(TIERS),
        "gate_letters": dict(GATE_LETTERS),
        "roles": {k: list(v) for k, v in ROLES.items()},
        "channels": list(CHANNELS),
        "channel_labels": dict(CHANNEL_LABEL),
    }
