"""Shared fixtures."""

from __future__ import annotations

import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qacvl.config import Config
from qacvl.lab import VaultLab
from qacvl.ledger import Ledger


@pytest.fixture()
def cfg(tmp_path):
    return Config(
        service_name="qac-vault-lab-test",
        data_dir=str(tmp_path),
        execution_mode="external",
        max_agents=8,
        quorum=2,
        rpc_urls=(),
    )


@pytest.fixture()
def ledger(cfg):
    store = Ledger(cfg.db_path)
    yield store
    store.close()


@pytest.fixture()
def lab(cfg, ledger):
    instance = VaultLab(cfg, ledger)
    yield instance
    instance.close()