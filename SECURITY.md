# Security policy

## Reporting a vulnerability

Please report security issues privately via GitHub's **Report a vulnerability** button on the Security tab of this repository, not in a public issue. Expect an acknowledgement within 7 days.

## Design notes

- The tool is read-only. It issues only `GET` requests to Microsoft Graph and needs only `Application.Read.All`.
- It never prints or stores secret values. Graph does not return them, and the tool reads only metadata: names, key IDs and dates.
- Reports contain app names, app IDs and credential expiry dates. Treat them as internal information.
- Tokens come from `azure-identity` or the `ENTRA_EXPIRY_AUDIT_TOKEN` environment variable. They are never accepted as command-line arguments, which could leak into shell history or process listings.
