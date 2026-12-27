"""The scoring rules must be stable, because the ledger is the record."""

from __future__ import annotations

from qacvl import signals


def test_weights_sum_to_the_cap():
    assert sum(signals.SIGNAL_WEIGHTS.values()) == signals.SIGNAL_CAP
    assert len(signals.SIGNAL_WEIGHTS) == 8


def test_score_is_capped():
    total, _ = signals.score_signals(signals.SIGNAL_WEIGHTS.keys())
    assert total == signals.SIGNAL_CAP


def test_unknown_signals_score_nothing():
    total, breakdown = signals.score_signals(["S9_MADE_UP", "S1_DISPATCH"])
    assert "S9_MADE_UP" not in breakdown
    assert total == signals.SIGNAL_WEIGHTS["S1_DISPATCH"]


def test_a_full_finding_scores_the_whole_cap():
    total, _ = signals.score_signals(
        ["S1_DISPATCH", "S2_VALUE_SINK", "S3_CONTROLLER", "S4_VAULTS_VALUE",
         "S5_PERMISSIONLESS_ENTRY", "S6_STATIC_DEFECT", "S7_REPRODUCTION",
         "S8_FUNDS_AT_RISK"])
    assert total == 100


def test_two_channels_and_a_strong_score_are_double_confirmed():
    assert signals.verdict(75, ["static", "witness"]) == signals.TIER_DOUBLE


def test_one_channel_never_reaches_double_confirmed():
    assert signals.verdict(100, ["static"]) == signals.TIER_SINGLE


def test_corroboration_below_the_double_bar_is_still_single_channel():
    assert signals.verdict(50, ["static", "witness"]) == signals.TIER_SINGLE


def test_a_score_below_the_reportable_floor_is_unproven():
    assert signals.verdict(40, ["static"]) == signals.TIER_UNPROVEN
    assert signals.verdict(40, ["static", "witness"]) == signals.TIER_UNPROVEN


def test_wall_is_for_refutation_not_for_a_low_score():
    assert signals.verdict(0, [], refuted=True) == signals.TIER_WALL
    assert signals.verdict(0, []) == signals.TIER_UNPROVEN


def test_every_role_has_its_own_signals():
    seen = set()
    for role, role_signals in signals.ROLES.items():
        assert role_signals
        for name in role_signals:
            assert name not in seen, "role overlap on %s" % name
            seen.add(name)
    assert seen == set(signals.SIGNAL_WEIGHTS)