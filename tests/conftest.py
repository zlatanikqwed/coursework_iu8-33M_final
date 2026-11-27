from __future__ import annotations

import os
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def clean_env(monkeypatch):
    """Isolate Settings from the developer's shell and .env."""
    for key in list(os.environ):
        if key.startswith(("BLUESEC_AGENT_", "LLM_", "KB_", "BLUESEC1_")):
            monkeypatch.delenv(key, raising=False)
    return monkeypatch


@pytest.fixture
def worlds():
    from fakes import load_worlds

    return load_worlds(FIXTURES / "worlds.json")
