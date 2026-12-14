from __future__ import annotations

import csv
import io
import json
from datetime import datetime

import pytest
from conftest import NOW

import entra_expiry_audit.audit as audit_module
from entra_expiry_audit.cli import EXIT_OK, EXIT_THRESHOLD, EXIT_USAGE, main


@pytest.fixture(autouse=True)
def frozen_now(monkeypatch):
    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(audit_module, "datetime", FrozenDatetime)


def run(fake_graph, *args):
    return main(list(args), client_factory=lambda _: fake_graph)


def test_default_table_hides_ok(fake_graph, capsys):
    assert run(fake_graph) == EXIT_OK
    out, err = capsys.readouterr()
    assert "Payroll API" in out and "Salesforce SSO" in out
    assert "c-ok" not in out and "CN=payroll" not in out
    assert "Summary: expired=2 critical=2 warning=1 ok=1" in err


def test_json_output_with_all(fake_graph, capsys):
    run(fake_graph, "--format", "json", "--all")
    rows = json.loads(capsys.readouterr().out)
    assert {r["key_id"] for r in rows} == {"s-expired", "s-soon", "s-warn", "c-ok", "k1", "k3"}
    assert all(isinstance(r["status"], str) for r in rows)


def test_csv_output_to_file(fake_graph, tmp_path):
    target = tmp_path / "report.csv"
    run(fake_graph, "--format", "csv", "--status", "expired", "-o", str(target))
    rows = list(csv.DictReader(io.StringIO(target.read_text())))
    assert {r["key_id"] for r in rows} == {"s-expired", "k3"}
    assert rows[0]["status"] == "expired"


@pytest.mark.parametrize(
    ("fail_on", "expected"), [("never", EXIT_OK), ("warning", EXIT_THRESHOLD), ("expired", EXIT_THRESHOLD)]
)
def test_fail_on_exit_codes(fake_graph, fail_on, expected):
    assert run(fake_graph, "--fail-on", fail_on) == expected


def test_fail_on_considers_only_shown_statuses(fake_graph):
    assert run(fake_graph, "--status", "warning", "--fail-on", "critical") == EXIT_OK


def test_bad_status_is_usage_error(fake_graph, capsys):
    assert run(fake_graph, "--status", "soon") == EXIT_USAGE
    assert "unknown status" in capsys.readouterr().err


def test_bad_thresholds_is_usage_error(fake_graph):
    assert run(fake_graph, "--warning-days", "3", "--critical-days", "10") == EXIT_USAGE


def test_empty_result_message(fake_graph, capsys):
    fake_graph.data = {"/applications": [], "/servicePrincipals": []}
    assert run(fake_graph) == EXIT_OK
    assert "No credentials matched" in capsys.readouterr().out
