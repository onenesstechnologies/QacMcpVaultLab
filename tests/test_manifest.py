"""The published manifest must match the code that serves the tools."""

from __future__ import annotations

import json
import os
import pathlib

from qacvl import toolspec

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "protocol" / "vault_tools.json"


def test_the_manifest_exists():
    assert MANIFEST.exists(), "run: python -m qacvl.toolspec"


def test_the_manifest_matches_the_declared_tools():
    if not MANIFEST.exists():
        return
    published = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert published["tool_count"] == len(toolspec.TOOLS)
    assert [t["name"] for t in published["tools"]] == \
           [t["name"] for t in toolspec.TOOLS]


def test_the_manifest_carries_the_signal_weights():
    if not MANIFEST.exists():
        return
    published = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert published["signals"]["signal_cap"] == 100
    assert sum(published["signals"]["signal_weights"].values()) == 100
    assert published["signals"]["tiers"] == [
        "DOUBLE-CONFIRMED", "SINGLE-CHANNEL", "UNPROVEN", "WALL"]


def test_tool_names_are_unique():
    names = [tool["name"] for tool in toolspec.TOOLS]
    assert len(names) == len(set(names))


def test_the_tool_surface_is_the_declared_size():
    assert len(toolspec.TOOLS) == 24


def test_every_tool_declares_its_parameters():
    for tool in toolspec.TOOLS:
        assert tool["summary"]
        assert isinstance(tool["params"], dict)