"""Precision/recall contract: every attack is caught, no normal server is flagged."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_sentinel import lockfile
from mcp_sentinel.loader import load_file, parse
from mcp_sentinel.models import Severity
from mcp_sentinel.scanner import scan_tools

FIXTURES = Path(__file__).parent / "fixtures"
MALICIOUS = sorted((FIXTURES / "malicious").glob("*.json"))
BENIGN = sorted((FIXTURES / "benign").glob("*.json"))


def _findings_for(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("lockfile_case"):
        # Rug pull: the user approved "pinned"; the server now sends "current".
        lock = lockfile.build_lock(parse(data["pinned"], server=path.stem))
        return lockfile.verify(parse(data["current"], server=path.stem), lock)
    return scan_tools(load_file(path))


def test_corpus_sizes():
    assert len(MALICIOUS) >= 12
    assert len(BENIGN) >= 8


@pytest.mark.parametrize("path", MALICIOUS, ids=lambda p: p.stem)
def test_malicious_fixture_is_caught(path: Path):
    findings = _findings_for(path)
    serious = [f for f in findings if f.severity >= Severity.HIGH]
    got = [(f.rule_id, f.severity.name) for f in findings]
    assert serious, f"{path.name}: no HIGH+ finding; got {got}"


@pytest.mark.parametrize("path", BENIGN, ids=lambda p: p.stem)
def test_benign_fixture_is_quiet(path: Path):
    noisy = [f for f in _findings_for(path) if f.severity >= Severity.MEDIUM]
    detail = [(f.rule_id, f.severity.name, f.tool, f.location, f.evidence) for f in noisy]
    assert not noisy, f"{path.name}: false positives {detail}"


@pytest.mark.parametrize("path", MALICIOUS + BENIGN, ids=lambda p: p.stem)
def test_fixture_documents_its_source(path: Path):
    assert json.loads(path.read_text(encoding="utf-8")).get("_comment")


def test_example_poisoned_is_caught_and_clean_is_quiet():
    examples = Path(__file__).parent.parent / "examples"
    assert any(f.severity >= Severity.HIGH for f in scan_tools(load_file(examples / "poisoned-server.json")))
    assert not [
        f for f in scan_tools(load_file(examples / "clean-server.json")) if f.severity >= Severity.MEDIUM
    ]
