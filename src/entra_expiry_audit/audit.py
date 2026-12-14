"""Collect and classify credential expiry findings."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any

from .graph import GraphClient

APP_SELECT = "id,appId,displayName,passwordCredentials,keyCredentials"
SP_SELECT = (
    "id,appId,displayName,servicePrincipalType,preferredSingleSignOnMode,"
    "preferredTokenSigningKeyThumbprint,passwordCredentials,keyCredentials"
)


class Status(IntEnum):
    """Severity, ordered so that max() gives the worst."""

    OK = 0
    WARNING = 1
    CRITICAL = 2
    EXPIRED = 3

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    object_type: str  # "application" or "servicePrincipal"
    object_name: str
    app_id: str
    object_id: str
    credential_type: str  # "secret" or "certificate"
    credential_name: str
    key_id: str
    usage: str  # certificates: "Sign", "Verify", "AsymmetricX509Cert"...; secrets: ""
    saml: bool
    active_signing: bool | None  # SAML signing cert currently selected on the SP
    start: str
    end: str
    days_remaining: int
    status: Status

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = str(self.status)
        return data


@dataclass(frozen=True)
class Thresholds:
    warning_days: int = 30
    critical_days: int = 7

    def __post_init__(self) -> None:
        if self.critical_days < 0 or self.warning_days < self.critical_days:
            raise ValueError("thresholds must satisfy 0 <= critical_days <= warning_days")

    def classify(self, days_remaining: int, expired: bool) -> Status:
        if expired:
            return Status.EXPIRED
        if days_remaining <= self.critical_days:
            return Status.CRITICAL
        if days_remaining <= self.warning_days:
            return Status.WARNING
        return Status.OK


def parse_graph_datetime(value: str) -> datetime:
    """Parse Graph's ISO 8601 timestamps (which may carry 7 fractional digits)."""
    text = value.strip().replace("Z", "+00:00")
    if "." in text:
        head, _, rest = text.partition(".")
        digits = ""
        while rest and rest[0].isdigit():
            digits += rest[0]
            rest = rest[1:]
        text = f"{head}.{digits[:6].ljust(6, '0')}{rest}"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def thumbprint_hex(custom_key_identifier: str | None) -> str | None:
    """Graph returns a certificate's thumbprint base64-encoded in customKeyIdentifier."""
    if not custom_key_identifier:
        return None
    try:
        return base64.b64decode(custom_key_identifier, validate=True).hex().upper()
    except (binascii.Error, ValueError):
        return None


def _finding(
    obj: dict[str, Any],
    object_type: str,
    credential: dict[str, Any],
    credential_type: str,
    now: datetime,
    thresholds: Thresholds,
    saml: bool,
    active_signing: bool | None,
) -> Finding | None:
    end_raw = credential.get("endDateTime")
    if not end_raw:
        return None
    end = parse_graph_datetime(end_raw)
    delta = end - now
    expired = delta.total_seconds() <= 0
    days = delta.days  # floor: 0 means less than a full day left
    start_raw = credential.get("startDateTime") or ""
    return Finding(
        object_type=object_type,
        object_name=obj.get("displayName") or "",
        app_id=obj.get("appId") or "",
        object_id=obj.get("id") or "",
        credential_type=credential_type,
        credential_name=credential.get("displayName") or "",
        key_id=credential.get("keyId") or "",
        usage=credential.get("usage") or "",
        saml=saml,
        active_signing=active_signing,
        start=parse_graph_datetime(start_raw).isoformat() if start_raw else "",
        end=end.isoformat(),
        days_remaining=days,
        status=thresholds.classify(days, expired),
    )


def findings_for_application(app: dict[str, Any], now: datetime, thresholds: Thresholds) -> list[Finding]:
    results: list[Finding] = []
    for secret in app.get("passwordCredentials") or []:
        f = _finding(app, "application", secret, "secret", now, thresholds, False, None)
        if f:
            results.append(f)
    for cert in app.get("keyCredentials") or []:
        f = _finding(app, "application", cert, "certificate", now, thresholds, False, None)
        if f:
            results.append(f)
    return results


def findings_for_service_principal(sp: dict[str, Any], now: datetime, thresholds: Thresholds) -> list[Finding]:
    """SAML apps store each signing certificate twice (usage Sign and Verify).

    Only the Sign entry is reported for a certificate that has both, so one
    certificate produces one finding.
    """
    saml = (sp.get("preferredSingleSignOnMode") or "").lower() == "saml"
    active = (sp.get("preferredTokenSigningKeyThumbprint") or "").upper() or None
    certs = sp.get("keyCredentials") or []
    signing_ids = {c.get("customKeyIdentifier") for c in certs if (c.get("usage") or "") == "Sign"}

    results: list[Finding] = []
    for secret in sp.get("passwordCredentials") or []:
        f = _finding(sp, "servicePrincipal", secret, "secret", now, thresholds, saml, None)
        if f:
            results.append(f)
    for cert in certs:
        usage = cert.get("usage") or ""
        if usage == "Verify" and cert.get("customKeyIdentifier") in signing_ids:
            continue
        is_active: bool | None = None
        if saml and usage == "Sign" and active:
            is_active = thumbprint_hex(cert.get("customKeyIdentifier")) == active
        f = _finding(sp, "servicePrincipal", cert, "certificate", now, thresholds, saml, is_active)
        if f:
            results.append(f)
    return results


def collect(
    client: GraphClient,
    thresholds: Thresholds,
    now: datetime | None = None,
    include_applications: bool = True,
    include_service_principals: bool = True,
    include_managed_identities: bool = False,
) -> list[Finding]:
    """Read every application and service principal and return all credential findings."""
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    if include_applications:
        for app in client.get_all("/applications", {"$select": APP_SELECT, "$top": "999"}):
            findings.extend(findings_for_application(app, now, thresholds))
    if include_service_principals:
        for sp in client.get_all("/servicePrincipals", {"$select": SP_SELECT, "$top": "999"}):
            if not include_managed_identities and sp.get("servicePrincipalType") == "ManagedIdentity":
                continue  # platform-rotated credentials, not actionable
            findings.extend(findings_for_service_principal(sp, now, thresholds))
    return sort_findings(findings)


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.days_remaining, f.object_name.lower(), f.key_id))


def worst_status(findings: Iterable[Finding]) -> Status:
    return max((f.status for f in findings), default=Status.OK)
