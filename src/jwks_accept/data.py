"""Fixture data access for the example repository and built zipapp."""
from __future__ import annotations

import json
from importlib import resources
from typing import Any


def _load(name: str) -> dict:
    text = resources.files("jwks_accept").joinpath("data", name).read_text(encoding="utf-8")
    return json.loads(text)


def load_keys_data() -> dict:
    return _load("keys.json")


def load_negotiation_vectors() -> dict:
    return _load("negotiation.json")


def load_processing_vectors() -> dict:
    return _load("processing.json")


def fixture_key(name: str) -> Any:
    value = load_keys_data()["keys"][name]
    return dict(value) if isinstance(value, dict) else value


def classical_keys() -> list[dict]:
    data = load_keys_data()
    return [dict(data["keys"][name]) for name in data["classical_order"]]


def modern_keys() -> list[dict]:
    data = load_keys_data()
    return [dict(data["keys"][name]) for name in data["modern_order"]]
