# entra-expiry-audit

Find expired and expiring credentials in Microsoft Entra ID before they cause an outage:

- **App registration client secrets** (`passwordCredentials`)
- **App registration certificates** (`keyCredentials`)
- **Service principal certificates and secrets**, including **SAML token-signing certificates** for enterprise apps, with the currently active signing certificate flagged

It is read-only. It calls Microsoft Graph `GET /applications` and `GET /servicePrincipals` and changes nothing.

```text
$ entra-expiry-audit --warning-days 30 --critical-days 7   # example output, sample data
STATUS    DAYS  EXPIRES (UTC)     TYPE              NAME            CREDENTIAL   CRED NAME  SAML  APP ID
--------  ----  ----------------  ----------------  --------------  -----------  ---------  ----  --------
expired   -30   2026-11-14 12:00  servicePrincipal  Salesforce SSO  certificate             yes   app-saml
expired   -3    2026-12-11 12:00  application       Payroll API     secret       old        no    app-1
critical  5     2026-12-19 12:00  application       Payroll API     secret       ci         no    app-1
critical  6     2026-12-20 12:00  servicePrincipal  Salesforce SSO  certificate             yes   app-saml
warning   20    2027-01-03 12:00  application       Reporting       secret       nightly    no    app-2
Summary: expired=2 critical=2 warning=1 ok=1
```

## Install

```bash
pip install entra-expiry-audit        # once published to PyPI
# or from source
pip install git+https://github.com/vaikingboy/entra-expiry-audit
```

Python 3.10 or later.

## Authentication

The tool uses [`azure-identity`'s `DefaultAzureCredential`](https://learn.microsoft.com/python/api/azure-identity/azure.identity.defaultazurecredential), so any of these work without extra flags:

| Where you run it | How it authenticates |
| --- | --- |
| Your workstation | `az login`, then run the tool |
| CI / automation with an app registration | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET` or `AZURE_CLIENT_CERTIFICATE_PATH` |
| GitHub Actions / AKS workload identity | Federated credentials via `AZURE_FEDERATED_TOKEN_FILE` |
| Azure VM, Function or Automation | Managed identity |

Advanced: if `ENTRA_EXPIRY_AUDIT_TOKEN` is set, it is used as the bearer token as-is, for example
`ENTRA_EXPIRY_AUDIT_TOKEN=$(az account get-access-token --resource-type ms-graph --query accessToken -o tsv)`.

## Permissions

Least privilege for unattended runs is the **`Application.Read.All` application permission** on Microsoft Graph, with admin consent. Nothing that writes is needed.

For interactive runs via `az login`, your account must be able to read app registrations and enterprise applications in the tenant. Directory roles such as Global Reader or Application Administrator can, and many tenants also let ordinary members read them.

## Usage

```bash
# Default: show expired, critical (<= 7 days) and warning (<= 30 days) credentials
entra-expiry-audit

# Custom thresholds, CSV for a spreadsheet
entra-expiry-audit --warning-days 60 --critical-days 14 --format csv -o expiring.csv

# Everything, as JSON for another tool
entra-expiry-audit --all --format json

# Only SAML / enterprise app side
entra-expiry-audit --service-principals-only

# CI or a scheduled job: exit code 1 if anything is critical or expired
entra-expiry-audit --fail-on critical
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--warning-days N` | 30 | Status `warning` at or below N days |
| `--critical-days N` | 7 | Status `critical` at or below N days |
| `--status LIST` | `expired,critical,warning` | Which statuses to show |
| `--all` | off | Show every credential, including `ok` |
| `--format` | `table` | `table`, `csv` or `json` |
| `-o, --output FILE` | stdout | Write the report to a file |
| `--fail-on` | `never` | `warning`, `critical` or `expired`: exit 1 if a shown credential reaches it |
| `--applications-only` / `--service-principals-only` | both | Limit the scope |
| `--include-managed-identities` | off | Managed identity credentials are platform-rotated, so they're skipped by default |
| `--tenant-id ID` | from credential | Tenant to authenticate against |
| `--graph-endpoint URL` | `https://graph.microsoft.com` | National clouds, e.g. `https://graph.microsoft.us` |

The summary line goes to stderr, so CSV and JSON on stdout stay clean for piping.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Completed; threshold not reached, or `--fail-on never` |
| 1 | A shown credential reached the `--fail-on` status |
| 2 | Invalid arguments |
| 3 | Graph or authentication error |

## How SAML certificates are reported

Entra ID stores each SAML signing certificate on the service principal twice, once with usage `Sign` and once with `Verify`. The tool reports the `Sign` entry only, so each certificate appears once. `active_signing` (in CSV and JSON) is `true` for the certificate whose thumbprint matches the app's `preferredTokenSigningKeyThumbprint`. An expired certificate that is *not* active is usually an old one left behind after rotation. An active one that is about to expire will break sign-in.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

Tests use canned Graph responses. No tenant is needed.

## Status

v0.1, early. The Graph queries and parsing are covered by unit tests against recorded response shapes. Please open an issue if your tenant returns something the tool misreads.

## License

[MIT](LICENSE)
