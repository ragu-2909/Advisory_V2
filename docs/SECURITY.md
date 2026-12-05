# Security model

Production access requires corporate OIDC through the approved internal reverse proxy, secure/httpOnly/SameSite cookies, CSRF protection for state changes, authorization on every sensitive route, and short session lifetime. Demo credentials are prohibited in production.

Run under a dedicated non-administrator Windows service identity. Grant read/execute on the release, read on protected configuration, and modify only on logs/temp. Bind Node to loopback when IIS/reverse proxy is local. Permit inbound HTTPS only from approved internal ranges. Do not expose port 8080 publicly.

Logs use correlation IDs and redact authentication, cookies, secrets, tokens, prompts containing credentials, and raw sensitive payloads. Approval and configuration changes are immutable audit events. Apply dependency and secret scanning in CI. Review `npm audit` findings; never auto-apply breaking fixes in production.
