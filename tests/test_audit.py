from __future__ import annotations

from datetime import timezone

import pytest
from conftest import NOW

from entra_expiry_audit.audit import (
    Status,
    Thresholds,
    collect,
    parse_graph_datetime,
    thumbprint_hex,
    worst_status,
)


def by_key(findings):
    return {f.key_id: f for f in findings}


def test_parse_graph_datetime_handles_seven_fraction_digits():
    parsed = parse_graph_datetime("2027-01-02T03:04:05.1234567Z")
    assert parsed.tzinfo == timezone.utc
    assert parsed.microsecond == 123456


def test_parse_graph_datetime_without_fraction_or_zone():
    parsed = parse_graph_datetime("2027-01-02T03:04:05")
    assert parsed.tzinfo == timezone.utc


def test_thumbprint_hex_decodes_base64_and_rejects_garbage():
    assert thumbprint_hex("q6urq6urq6urq6urq6urq6urq6s=") == "AB" * 20
    assert thumbprint_hex("not base64!!") is None
    assert thumbprint_hex(None) is None


@pytest.mark.parametrize(
    ("days", "expired", "expected"),
    [
        (0, True, Status.EXPIRED),
        (0, False, Status.CRITICAL),
        (7, False, Status.CRITICAL),
        (8, False, Status.WARNING),
        (30, False, Status.WARNING),
        (31, False, Status.OK),
    ],
)
def test_threshold_boundaries(days, expired, expected):
    assert Thresholds(30, 7).classify(days, expired) is expected


def test_invalid_thresholds_rejected():
    with pytest.raises(ValueError):
        Thresholds(warning_days=5, critical_days=10)


def test_collect_classifies_application_credentials(fake_graph):
    found = by_key(collect(fake_graph, Thresholds(), now=NOW))
    assert found["s-expired"].status is Status.EXPIRED
    assert found["s-soon"].status is Status.CRITICAL
    assert found["s-warn"].status is Status.WARNING
    assert found["c-ok"].status is Status.OK
    assert found["s-soon"].credential_type == "secret"
    assert found["c-ok"].credential_type == "certificate"


def test_saml_sign_verify_pairs_reported_once(fake_graph):
    found = by_key(collect(fake_graph, Thresholds(), now=NOW))
    assert "k1" in found and "k3" in found
    assert "k2" not in found and "k4" not in found


def test_saml_active_signing_certificate_flagged(fake_graph):
    found = by_key(collect(fake_graph, Thresholds(), now=NOW))
    assert found["k1"].saml is True
    assert found["k1"].active_signing is True
    assert found["k3"].active_signing is False


def test_managed_identities_skipped_by_default_and_included_on_request(fake_graph):
    assert "mi" not in by_key(collect(fake_graph, Thresholds(), now=NOW))
    assert "mi" in by_key(collect(fake_graph, Thresholds(), now=NOW, include_managed_identities=True))


def test_scope_flags_limit_queries(fake_graph):
    collect(fake_graph, Thresholds(), now=NOW, include_service_principals=False)
    assert [path for path, _ in fake_graph.calls] == ["/applications"]


def test_findings_sorted_most_urgent_first(fake_graph):
    days = [f.days_remaining for f in collect(fake_graph, Thresholds(), now=NOW)]
    assert days == sorted(days)


def test_credentials_without_end_date_are_ignored(fake_graph):
    fake_graph.data["/applications"][0]["passwordCredentials"].append({"keyId": "no-end"})
    assert "no-end" not in by_key(collect(fake_graph, Thresholds(), now=NOW))


def test_worst_status():
    assert worst_status([]) is Status.OK
