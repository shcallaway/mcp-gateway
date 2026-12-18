# Security policy

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/shcallaway/mcp-gateway/security/advisories/new). If private reporting is disabled, ask the
maintainer for a private channel without posting details in a public issue.
Include the affected version, likely impact, and enough context to reproduce
against a disposable installation. Do not include credentials or user data.

## Operating a gateway

- Limit access to the dashboard at your OIDC provider and use HTTPS.
- Grant each MCP client only the upstreams and scopes it needs; rotate and
  revoke tokens when a client is retired. Use read-only access where possible.
- Treat upstream tool descriptions and results as untrusted input. Review the
  policy for each upstream before enabling writes or approval shortcuts.
- Protect the database and store your credential encryption key separately
  from database backups. Back up before applying migrations. Do not replace
  the encryption key without a plan to preserve access to encrypted data.
- Keep tailnet access, approval credentials and external notification
  endpoints restricted to the necessary services and operators.
