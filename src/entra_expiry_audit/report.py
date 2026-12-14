"""Render findings as a table, CSV or JSON."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence

from .audit import Finding

CSV_FIELDS = [
    "status",
    "days_remaining",
    "end",
    "object_type",
    "object_name",
    "app_id",
    "object_id",
    "credential_type",
    "credential_name",
    "key_id",
    "usage",
    "saml",
    "active_signing",
    "start",
]

TABLE_COLUMNS = [
    ("STATUS", "status"),
    ("DAYS", "days_remaining"),
    ("EXPIRES (UTC)", "end"),
    ("TYPE", "object_type"),
    ("NAME", "object_name"),
    ("CREDENTIAL", "credential_type"),
    ("CRED NAME", "credential_name"),
    ("SAML", "saml"),
    ("APP ID", "app_id"),
]


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def render_table(findings: Sequence[Finding], max_width: int = 40) -> str:
    if not findings:
        return "No credentials matched the selected statuses."
    rows = []
    for f in findings:
        data = f.as_dict()
        data["end"] = data["end"][:16].replace("T", " ")
        row = []
        for _, key in TABLE_COLUMNS:
            text = _cell(data[key])
            if len(text) > max_width:
                text = text[: max_width - 1] + "…"
            row.append(text)
        rows.append(row)
    headers = [title for title, _ in TABLE_COLUMNS]
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True)).rstrip()]
    lines.append("  ".join("-" * w for w in widths))
    lines.extend("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in rows)
    return "\n".join(lines)


def render_csv(findings: Sequence[Finding]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for f in findings:
        data = f.as_dict()
        writer.writerow({k: _cell(data[k]) for k in CSV_FIELDS})
    return buffer.getvalue()


def render_json(findings: Sequence[Finding]) -> str:
    return json.dumps([f.as_dict() for f in findings], indent=2)


def render_summary(findings: Sequence[Finding]) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        counts[str(f.status)] = counts.get(str(f.status), 0) + 1
    parts = [f"{name}={counts.get(name, 0)}" for name in ("expired", "critical", "warning", "ok")]
    return "Summary: " + " ".join(parts)


RENDERERS = {"table": render_table, "csv": render_csv, "json": render_json}
