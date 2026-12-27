"""The ledger is the record.  It must not lose, double or drift."""

from __future__ import annotations

from qacvl.ledger import Ledger


def test_a_target_round_trips(ledger):
    ledger.upsert_target("slot-1", "0x" + "11" * 20, chain="bsc")
    row = ledger.get_target("slot-1")
    assert row["address"] == "0x" + "11" * 20
    assert row["chain"] == "bsc"


def test_upserting_a_target_updates_it(ledger):
    ledger.upsert_target("slot-1", "0x" + "11" * 20)
    ledger.upsert_target("slot-1", "0x" + "22" * 20, label="renamed")
    row = ledger.get_target("slot-1")
    assert row["address"] == "0x" + "22" * 20
    assert row["label"] == "renamed"


def test_the_same_finding_is_merged_not_duplicated(ledger):
    ledger.upsert_target("slot-1", "0x" + "11" * 20)
    signature = Ledger.signature("slot-1", "Drain", "drain")
    first = ledger.upsert_finding("f1", "slot-1", "Drain", signature,
                                  category="drain")
    second = ledger.upsert_finding("f2", "slot-1", "Drain", signature,
                                   category="drain")
    assert first is True
    assert second is False
    assert len(ledger.list_findings(slot="slot-1")) == 1


def test_the_same_title_in_another_slot_is_a_different_finding(ledger):
    ledger.upsert_target("slot-1", "0x" + "11" * 20)
    ledger.upsert_target("slot-2", "0x" + "22" * 20)
    signature = Ledger.signature("slot-1", "Drain", "drain")
    ledger.upsert_finding("f1", "slot-1", "Drain", signature, category="drain")
    ledger.upsert_finding("f2", "slot-2", "Drain", signature, category="drain")
    assert len(ledger.list_findings()) == 2


def test_an_assignment_is_claimed_by_exactly_one_agent(ledger):
    ledger.insert_agent("ag-01", "entry", "test")
    ledger.insert_agent("ag-02", "entry", "test")
    ledger.create_assignment("slot-1", "ag-01")
    first = ledger.claim_assignment("ag-01")
    second = ledger.claim_assignment("ag-02")
    assert first is not None
    assert second is None


def test_the_ledger_survives_a_reopen(ledger, cfg):
    ledger.upsert_target("slot-1", "0x" + "11" * 20)
    ledger.close()
    reopened = Ledger(cfg.db_path)
    try:
        assert reopened.get_target("slot-1")["address"] == "0x" + "11" * 20
    finally:
        reopened.close()


def test_the_event_journal_is_monotonic(ledger):
    first = ledger.log_event("one", actor="test")
    second = ledger.log_event("two", actor="test")
    assert second > first
    assert ledger.latest_event_id() == second
    assert len(ledger.events_since(first)) == 1


def test_stats_count_what_is_there(ledger):
    ledger.upsert_target("slot-1", "0x" + "11" * 20)
    ledger.insert_agent("ag-01", "entry", "test")
    stats = ledger.stats()
    assert stats["targets"] == 1
    assert stats["agents"] == 1
    assert stats["live_agents"] == 1