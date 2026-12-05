# Windows operations runbook

The steps below apply to a production release with live persistence and authentication. The current application build refuses live startup. Test it on loopback using the README and validate connection diagnostics with sandbox credentials.

Docker is not required. Install Node.js 22 or later on Windows, use the existing PostgreSQL installation, and run the compiled Node application directly under WinSW when the production release is available. The live CVE panel needs HTTPS egress to `raw.githubusercontent.com` from the process running Aegis. If your network policy blocks GitHub, the panel displays a source error and retains any last good snapshot in memory.

The NVD triage source also needs HTTPS egress to `services.nvd.nist.gov`. Check the source status on **Triage** after a firewall or proxy change.

## Initial deployment

1. Run `scripts/Inspect-Host.ps1` in an approved administrative PowerShell session and review the generated report.
2. Confirm the approved internal DNS name, reverse proxy/IIS arrangement, service identity, port, firewall source ranges, PostgreSQL connection, and vendor scopes.
3. Create the database/role with `scripts/Initialize-Database.ps1` using a securely entered password. Review every target before confirmation.
4. Place production `.env` in `C:\ProgramData\Aegis\config` and grant read access only to Administrators and the service identity.
5. Deploy a signed/tagged release using `scripts/Deploy-Aegis.ps1 -ReleaseTag <tag> -RepositoryUrl <url>`.
6. Run migrations, install the WinSW service, configure IIS/approved reverse proxy HTTPS, and add a source-restricted Windows Firewall rule.
7. Run `scripts/Test-Health.ps1`; verify login, SSE reconnect, pending-work recovery, and audit output.

## Upgrade and rollback

Take and verify a database backup, deploy into a versioned release directory, run forward-compatible migrations, switch the `current` junction, restart, and test health. On failure, switch the junction to the previous release and restart. Database rollback requires an explicitly tested down/restore procedure; never blindly reverse a data migration.

## Backup/restore

Use `scripts/Backup-Database.ps1` with PostgreSQL's `pg_dump` custom format. Pass the target with `-DatabaseName`, `-DatabaseHost`, `-Port`, and `-DatabaseUser`. Enter the password at the PostgreSQL prompt or use an ACL-protected PostgreSQL password file pointed to by `PGPASSFILE`. The scripts no longer accept credential-bearing URLs.

Encrypt dumps with the company-approved mechanism, apply the retention policy, and test restores regularly. Restore with `scripts/Restore-Database.ps1` into an approved empty database. The script shows the target for confirmation and restores in one transaction. Verify the target and test the restored application before switching traffic.

## Incident controls

Disable integrations independently, preserve audit/application logs, revoke affected credentials, and reconcile unfinished investigations/workflows before resuming. Never delete evidence or approval history during incident response.
