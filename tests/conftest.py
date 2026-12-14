from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def iso(days: float) -> str:
    """Graph-style timestamp `days` from NOW, with 7 fractional digits like real responses."""
    return (NOW + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")


THUMB_ACTIVE = bytes.fromhex("AB" * 20)
THUMB_OLD = bytes.fromhex("CD" * 20)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


@pytest.fixture
def applications() -> list[dict[str, Any]]:
    return [
        {
            "id": "obj-app-1",
            "appId": "app-1",
            "displayName": "Payroll API",
            "passwordCredentials": [
                {"keyId": "s-expired", "displayName": "old", "startDateTime": iso(-400), "endDateTime": iso(-3)},
                {"keyId": "s-soon", "displayName": "ci", "startDateTime": iso(-300), "endDateTime": iso(5)},
            ],
            "keyCredentials": [
                {"keyId": "c-ok", "displayName": "CN=payroll", "usage": "Verify", "endDateTime": iso(200)},
            ],
        },
        {
            "id": "obj-app-2",
            "appId": "app-2",
            "displayName": "Reporting",
            "passwordCredentials": [
                {"keyId": "s-warn", "displayName": "nightly", "endDateTime": iso(20)},
            ],
            "keyCredentials": [],
        },
    ]


@pytest.fixture
def service_principals() -> list[dict[str, Any]]:
    return [
        {
            "id": "obj-sp-saml",
            "appId": "app-saml",
            "displayName": "Salesforce SSO",
            "servicePrincipalType": "Application",
            "preferredSingleSignOnMode": "saml",
            "preferredTokenSigningKeyThumbprint": "AB" * 20,
            "passwordCredentials": [],
            "keyCredentials": [
                {"keyId": "k1", "customKeyIdentifier": b64(THUMB_ACTIVE), "usage": "Sign", "endDateTime": iso(6)},
                {"keyId": "k2", "customKeyIdentifier": b64(THUMB_ACTIVE), "usage": "Verify", "endDateTime": iso(6)},
                {"keyId": "k3", "customKeyIdentifier": b64(THUMB_OLD), "usage": "Sign", "endDateTime": iso(-30)},
                {"keyId": "k4", "customKeyIdentifier": b64(THUMB_OLD), "usage": "Verify", "endDateTime": iso(-30)},
            ],
        },
        {
            "id": "obj-mi",
            "appId": "app-mi",
            "displayName": "vm-identity",
            "servicePrincipalType": "ManagedIdentity",
            "passwordCredentials": [],
            "keyCredentials": [{"keyId": "mi", "usage": "Verify", "endDateTime": iso(1)}],
        },
    ]


class FakeGraph:
    """Stands in for GraphClient.get_all, returning canned collections."""

    def __init__(self, applications: list[dict[str, Any]], service_principals: list[dict[str, Any]]):
        self.data = {"/applications": applications, "/servicePrincipals": service_principals}
        self.calls: list[tuple[str, dict[str, str] | None]] = []

    def get_all(self, path: str, params: dict[str, str] | None = None):
        self.calls.append((path, params))
        yield from self.data[path]


@pytest.fixture
def fake_graph(applications, service_principals) -> FakeGraph:
    return FakeGraph(applications, service_principals)
