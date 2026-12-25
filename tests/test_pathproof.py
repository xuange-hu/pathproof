"""pathproof tests: first-match proof, shadowing, broad allow, dual-format consistency."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pathproof import audit_file, audit_text, passes, prove, render_json, render_text  # noqa: E402


def test_allow_proof_trace():
    report = audit_text("ALLOW 10.0.0.0/8 0.0.0.0/0 any\n", "10.1.2.3 10.0.0.5 443")
    assert report.verdict == "ALLOW"
    assert any("matched" in s for s in report.trace)


def test_default_deny(tmp_path):
    rules = tmp_path / "r.conf"
    rules.write_text("ALLOW 10.0.0.0/8 0.0.0.0/0 any\n", encoding="utf-8")
    report = audit_file(str(rules), "192.168.1.5 10.0.0.5 443")
    assert report.verdict == "DENY"
    assert "PP005" in {f.rule for f in report.findings}


def test_shadowed_allow():
    text = "ALLOW 0.0.0.0/0 0.0.0.0/0 any\nALLOW 10.0.0.0/8 0.0.0.0/0 443\n"
    report = audit_text(text)
    assert "PP001" in {f.rule for f in report.findings}


def test_broad_allow_sensitive_port():
    report = audit_text("ALLOW 0.0.0.0/0 0.0.0.0/0 22\n")
    assert "PP002" in {f.rule for f in report.findings}


def test_deny_shadowed_by_allow():
    text = "ALLOW 10.0.0.0/8 0.0.0.0/0 any\nDENY 10.0.0.0/8 0.0.0.0/0 22\n"
    report = audit_text(text)
    assert "PP003" in {f.rule for f in report.findings}


def test_invalid_cidr():
    report = audit_text("ALLOW 999.0.0.0/8 0.0.0.0/0 any\n")
    assert report.errors and "PP004" not in {f.rule for f in report.findings}


def test_first_match_wins():
    text = "DENY 10.0.0.0/8 0.0.0.0/0 443\nALLOW 10.0.0.0/8 0.0.0.0/0 any\n"
    allowed, trace = prove(__import__("pathproof").parse_rules(text)[0], "10.1.1.1", "10.2.2.2", "443")
    assert not allowed and trace[0].endswith("DENY")


def test_text_json_and_gate():
    report = audit_text("ALLOW 0.0.0.0/0 0.0.0.0/0 22\n")
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("pathproof.__main__")
    assert cli.main(['--rules', str(tmp_path / "missing-input")]) == 2
