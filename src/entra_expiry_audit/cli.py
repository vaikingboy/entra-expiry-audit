"""Command-line entry point."""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable, Sequence

from . import __version__
from .audit import Status, Thresholds, collect, worst_status
from .graph import DEFAULT_ENDPOINT, GraphClient, GraphError
from .report import RENDERERS, render_summary

TOKEN_ENV = "ENTRA_EXPIRY_AUDIT_TOKEN"

EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_USAGE = 2
EXIT_ERROR = 3

STATUS_NAMES = {str(s): s for s in Status}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="entra-expiry-audit",
        description=(
            "Report Microsoft Entra ID app registration secrets and certificates, and "
            "service principal (including SAML signing) certificates, that are expired "
            "or close to expiry. Read-only: needs Application.Read.All."
        ),
    )
    parser.add_argument("--warning-days", type=int, default=30, help="warn at or below this many days (default 30)")
    parser.add_argument("--critical-days", type=int, default=7, help="critical at or below this many days (default 7)")
    parser.add_argument(
        "--status",
        default="expired,critical,warning",
        help="comma-separated statuses to show: expired,critical,warning,ok (default: all but ok)",
    )
    parser.add_argument("--all", action="store_true", help="show every credential, including ok ones")
    parser.add_argument("--format", choices=sorted(RENDERERS), default="table", help="output format (default table)")
    parser.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    parser.add_argument(
        "--fail-on",
        choices=["never", "warning", "critical", "expired"],
        default="never",
        help="exit with code 1 if any shown credential is at or above this status (for CI and schedulers)",
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--applications-only", action="store_true", help="only check app registrations")
    scope.add_argument("--service-principals-only", action="store_true", help="only check service principals")
    parser.add_argument(
        "--include-managed-identities",
        action="store_true",
        help="also list managed identity credentials (platform-rotated; skipped by default)",
    )
    parser.add_argument("--tenant-id", help="tenant to authenticate against (passed to azure-identity)")
    parser.add_argument(
        "--graph-endpoint",
        default=DEFAULT_ENDPOINT,
        help=f"Graph endpoint for national clouds (default {DEFAULT_ENDPOINT})",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def parse_statuses(text: str) -> set[Status]:
    names = {part.strip().lower() for part in text.split(",") if part.strip()}
    unknown = names - STATUS_NAMES.keys()
    if unknown or not names:
        raise ValueError(f"unknown status value(s): {', '.join(sorted(unknown)) or '(empty)'}")
    return {STATUS_NAMES[n] for n in names}


def azure_identity_token_provider(endpoint: str, tenant_id: str | None) -> Callable[[], str]:
    """Token provider backed by azure-identity's DefaultAzureCredential.

    Works with `az login`, environment variables (AZURE_CLIENT_ID / AZURE_TENANT_ID /
    AZURE_CLIENT_SECRET or certificate), workload identity and managed identity.
    """
    from azure.identity import DefaultAzureCredential

    kwargs = {"exclude_interactive_browser_credential": True}
    if tenant_id:
        kwargs["additionally_allowed_tenants"] = [tenant_id]
    credential = DefaultAzureCredential(**kwargs)
    scope = endpoint.rstrip("/") + "/.default"
    cache: dict[str, object] = {}

    def provider() -> str:
        token = cache.get("token")
        if token is None or token.expires_on - 300 < time.time():  # type: ignore[attr-defined]
            token = credential.get_token(scope, tenant_id=tenant_id) if tenant_id else credential.get_token(scope)
            cache["token"] = token
        return token.token  # type: ignore[attr-defined]

    return provider


def main(
    argv: Sequence[str] | None = None,
    client_factory: Callable[[argparse.Namespace], GraphClient] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        thresholds = Thresholds(warning_days=args.warning_days, critical_days=args.critical_days)
        shown = set(Status) if args.all else parse_statuses(args.status)
    except ValueError as exc:
        parser.print_usage(sys.stderr)
        print(f"entra-expiry-audit: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        if client_factory is not None:
            client = client_factory(args)
        else:
            static_token = os.environ.get(TOKEN_ENV)
            provider = (
                (lambda: static_token)
                if static_token
                else azure_identity_token_provider(args.graph_endpoint, args.tenant_id)
            )
            client = GraphClient(provider, endpoint=args.graph_endpoint)

        findings = collect(
            client,
            thresholds,
            include_applications=not args.service_principals_only,
            include_service_principals=not args.applications_only,
            include_managed_identities=args.include_managed_identities,
        )
    except GraphError as exc:
        print(f"entra-expiry-audit: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # authentication failures surface as many types
        print(f"entra-expiry-audit: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    visible = [f for f in findings if f.status in shown]
    report = RENDERERS[args.format](visible)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as handle:
            handle.write(report if report.endswith("\n") else report + "\n")
    else:
        print(report.rstrip("\n"))
    print(render_summary(findings), file=sys.stderr)

    if args.fail_on != "never" and worst_status(visible) >= STATUS_NAMES[args.fail_on]:
        return EXIT_THRESHOLD
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
