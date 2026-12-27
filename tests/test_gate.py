"""The gate funnel must refuse the wrong thing for the right reason."""

from __future__ import annotations

from qacvl.audit import gate
from qacvl.witness.keccak import keccak256

VAULT = ("deposit(uint256,address)", "withdraw(uint256,address,address)",
         "totalAssets()", "asset()", "totalSupply()", "curator()", "owner()")


def _bytecode_with(*selectors):
    body = "0x6080604052"
    for selector in selectors:
        body += "63" + selector.replace("0x", "")
    return body


def _vault_bytecode():
    return _bytecode_with(*[gate.VAULT_V2_SELECTORS[name] for name in VAULT])


def test_the_selector_table_is_not_typed_by_hand():
    """Every selector must be the real Keccak-256 of its signature."""
    for table in (gate.VAULT_V2_SELECTORS, gate.SINK_SELECTORS,
                  gate.PERMISSIONLESS_SELECTORS):
        for name, selector in table.items():
            real = "0x" + keccak256(name.encode())[:4].hex()
            assert selector == real, "%s: table has %s, real is %s" % (
                name, selector, real)


def test_an_empty_address_is_walled_at_gate0():
    result = gate.gate0(None)
    assert result["verdict"] == "WALL"
    assert result["letter"] == "A1"


def test_a_real_vault_passes_gate0():
    assert gate.gate0(_bytecode_with("0x18160ddd"))["verdict"] == "PASS"


def test_a_contract_that_is_not_a_vault_is_walled_at_gate0b():
    result = gate.gate0b(_bytecode_with("0x18160ddd"))
    assert result["verdict"] == "WALL"


def test_a_vault_dispatch_passes_gate0b():
    assert gate.gate0b(_vault_bytecode())["verdict"] == "PASS"


def test_the_sink_gate_passes_a_complete_vault():
    result = gate.gate_v2(_vault_bytecode(), total_assets=10 ** 18,
                          permissionless=True)
    assert result["verdict"] == "PASS"
    passed = {c["signal"] for c in result["detail"]["checks"] if c["pass"]}
    assert passed == {"S1_DISPATCH", "S2_VALUE_SINK", "S3_CONTROLLER",
                      "S4_VAULTS_VALUE", "S5_PERMISSIONLESS_ENTRY"}


def test_a_vault_with_no_value_is_walled_with_a_price_letter():
    result = gate.gate_v2(_vault_bytecode(), total_assets=0, permissionless=True)
    assert result["verdict"] == "WALL"
    assert result["letter"] == "A2"


def test_a_vault_with_no_identified_controller_is_walled_with_an_authority_letter():
    bytecode = _bytecode_with(*[gate.VAULT_V2_SELECTORS[name]
                                for name in VAULT if name not in ("curator()", "owner()")])
    result = gate.gate_v2(bytecode, total_assets=10 ** 18, permissionless=True)
    assert result["verdict"] == "WALL"
    assert result["letter"] == "A1"


def test_the_census_enumerates_the_selectors():
    result = gate.census(_vault_bytecode())
    assert result["verdict"] == "PASS"
    assert "deposit(uint256,address)" in result["detail"]["selectors"]


def test_the_fingerprint_is_stable():
    selectors = {"a": "0x1", "b": "0x2"}
    assert gate.selector_fingerprint(selectors) == gate.selector_fingerprint(dict(selectors))
    assert gate.selector_fingerprint(selectors).startswith("sha256:")