"""The service is the machine.  These tests drive it without a socket."""

from __future__ import annotations

import os

from qacvl import signals

ADDRESS = "0x" + "ab" * 20


# A finding that covers most of the drain story: 82 of the 100 points,
# so it clears the double-confirmation bar once a second channel carries it.
FULL_STORY = ["S1_DISPATCH", "S2_VALUE_SINK", "S3_CONTROLLER",
              "S4_VAULTS_VALUE", "S5_PERMISSIONLESS_ENTRY", "S6_STATIC_DEFECT"]


def _finding(title="Drain", signals_=None, channel="static", category="drain"):
    return {
        "title": title,
        "category": category,
        "severity": "P2",
        "signals": signals_ if signals_ is not None else list(FULL_STORY),
        "channel": channel,
        "evidence": {"note": "test"},
    }


def test_registering_a_target(lab):
    result = lab.register_target("slot-1", ADDRESS)
    assert result["ok"] is True
    assert lab._target("slot-1")["address"] == ADDRESS


def test_a_bad_address_is_refused(lab):
    assert lab.register_target("slot-1", "not-an-address")["ok"] is False


def test_a_duplicate_finding_is_merged_not_counted_twice(lab):
    lab.register_target("slot-1", ADDRESS)
    lab.submit_audit("ag-01", "slot-1", findings=[_finding()])
    second = lab.submit_audit("ag-02", "slot-1", findings=[_finding()])
    assert second["duplicates_suppressed"] == 1
    assert len(lab.ledger.list_findings(slot="slot-1")) == 1


def test_two_channels_promote_a_finding_to_double_confirmed(lab):
    lab.register_target("slot-1", ADDRESS)
    lab.submit_audit("ag-01", "slot-1", findings=[_finding(channel="static")])
    lab.submit_audit("ag-02", "slot-1", findings=[_finding(channel="witness")])
    finding = lab.ledger.list_findings(slot="slot-1")[0]
    assert set(finding["channels"]) == {"static", "witness"}
    assert finding["tier"] == signals.TIER_DOUBLE


def test_one_channel_stays_single_channel(lab):
    lab.register_target("slot-1", ADDRESS)
    lab.submit_audit("ag-01", "slot-1", findings=[_finding(channel="static")])
    finding = lab.ledger.list_findings(slot="slot-1")[0]
    assert finding["tier"] == signals.TIER_SINGLE


def test_a_low_scoring_finding_stays_unproven(lab):
    lab.register_target("slot-1", ADDRESS)
    lab.submit_audit("ag-01", "slot-1",
                     findings=[_finding(signals_=["S3_CONTROLLER"])])
    finding = lab.ledger.list_findings(slot="slot-1")[0]
    assert finding["tier"] == signals.TIER_UNPROVEN


def test_a_drop_is_recorded_with_its_letter(lab):
    lab.register_target("slot-1", ADDRESS)
    lab.submit_audit("ag-01", "slot-1", drops=[
        {"letter": "A1", "stage": "gate_v2", "reason": "no controller"}])
    gates = lab.ledger.list_gates(slot="slot-1")
    assert gates[0]["letter"] == "A1"
    assert gates[0]["verdict"] == "WALL"


def test_why_survived_names_the_gates_and_the_drops(lab):
    lab.register_target("slot-1", ADDRESS)
    lab.submit_audit("ag-01", "slot-1", findings=[_finding()])
    lab.submit_audit("ag-01", "slot-1", drops=[
        {"letter": "A3", "stage": "entry", "reason": "no permissionless entry"}])
    report = lab.why_survived(slot="slot-1")
    assert report["ok"] is True
    assert report["survivors"]
    assert report["dropped"][0]["letter"] == "A3"
    assert "confirmed" in report["survivors"][0]["why"] or \
           "channel" in report["survivors"][0]["why"]


def test_a_refutation_moves_a_finding_to_wall(lab):
    lab.register_target("slot-1", ADDRESS)
    submitted = lab.submit_audit("ag-01", "slot-1", findings=[_finding()])
    finding_id = submitted["created"][0]["finding_id"]
    lab.submit_audit("ag-01", "slot-1", drops=[
        {"letter": "A1", "stage": "gate_v2", "reason": "controller is the owner",
         "refutes": [finding_id]}])
    finding = lab.ledger.get_finding(finding_id)
    assert finding["tier"] == signals.TIER_WALL


def test_the_fleet_ceiling_is_enforced(lab):
    result = lab.spawn_agent(count=9)
    assert result["ok"] is False
    assert "ceiling" in result["error"]


def test_spawning_an_agent_registers_it(lab):
    result = lab.spawn_agent(role="entry", count=1)
    assert result["ok"] is True
    assert len(result["spawned"]) == 1
    assert result["spawned"][0]["role"] == "entry"


def test_an_unknown_role_is_refused(lab):
    assert lab.spawn_agent(role="wizard")["ok"] is False


def test_assigning_to_an_unknown_target_is_refused(lab):
    assert lab.assign_target("nope")["ok"] is False


def test_a_checkpoint_and_a_rollback(lab):
    lab.register_target("slot-1", ADDRESS)
    marker = lab.checkpoint()["marker"]
    lab.register_target("slot-2", ADDRESS)
    assert lab._target("slot-2") is not None
    result = lab.rollback(marker)
    assert result["ok"] is True
    assert lab._target("slot-2") is None
    assert lab._target("slot-1") is not None


def test_the_verdict_for_a_whole_campaign(lab):
    lab.register_target("slot-1", ADDRESS)
    lab.submit_audit("ag-01", "slot-1", findings=[_finding(channel="static")])
    lab.submit_audit("ag-02", "slot-1", findings=[_finding(channel="witness")])
    verdict = lab.get_verdict()
    assert verdict["verdict"] == signals.TIER_DOUBLE
    assert verdict["scope"] == "campaign"


def test_campaign_status_reports_the_fleet(lab):
    status = lab.campaign_status()
    assert status["ok"] is True
    assert status["agents"]["ceiling"] == lab.cfg.max_agents
    assert status["rpc"]["configured"] is False


def test_a_report_is_written(lab, tmp_path):
    lab.register_target("slot-1", ADDRESS, label="Test vault")
    lab.submit_audit("ag-01", "slot-1", findings=[_finding()])
    result = lab.export_report("slot-1")
    assert result["ok"] is True
    assert os.path.exists(result["path"])
    body = open(result["path"], encoding="utf-8").read()
    assert "Test vault" in body
    assert ADDRESS in body


def test_reset_requires_confirmation(lab):
    lab.register_target("slot-1", ADDRESS)
    assert lab.reset_workspace(confirm=False)["ok"] is False
    assert lab.reset_workspace(confirm=True)["ok"] is True
    assert lab.ledger.list_targets() == []


def test_the_witness_refuses_to_claim_a_chain_read_without_providers(lab):
    result = lab.witness_claim(kind="supply", address=ADDRESS)
    assert result["ok"] is False
    assert result["status"] == "UNPROVEN"


def test_the_witness_verifies_a_keccak_digest(lab):
    from qacvl.witness.keccak import keccak256_hex
    good = keccak256_hex(b"payload")
    assert lab.witness_claim(kind="keccak", message="payload",
                              digest=good)["status"] == "VERIFIED"
    assert lab.witness_claim(kind="keccak", message="payload",
                              digest="0x" + "00" * 32)["status"] == "REFUTED"


def test_static_analysis_never_escapes_the_repo_root(lab, tmp_path):
    lab.register_target("slot-1", ADDRESS)
    result = lab.run_static_analysis("slot-1", repo_path=str(tmp_path),
                                      files=["../escape.sol"])
    assert result["ok"] is False