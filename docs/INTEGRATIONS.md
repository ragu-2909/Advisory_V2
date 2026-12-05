# Integration guide

## Test a connection from the dashboard

1. Use a local test account and a dedicated development database. Copy `.env.example` to `.env` if you have not already done so.
2. In `.env`, set `ENABLE_CONNECTOR_DIAGNOSTICS=true` and the settings for the provider below. Keep `DEMO_MODE=true` and the default loopback bind when testing locally.
3. Restart with `npm run demo`, sign in as Administrator, open **Integrations**, and select **Test connection**. A recent result may be reused for 15 seconds.

| Provider | Server settings | What a passing check establishes |
| --- | --- | --- |
| CrowdStrike Falcon | `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET`, region in `CROWDSTRIKE_BASE_URL` | OAuth token issuance and permission for one read-only Hosts request |
| Tenable Vulnerability Management | `TENABLE_ACCESS_KEY`, `TENABLE_SECRET_KEY` | Tenable Cloud reports a ready server through its status API |
| OpenAI | `OPENAI_API_KEY` | Access to the model catalog |
| Anthropic | `ANTHROPIC_API_KEY` | Access to the model catalog |
| PostgreSQL | `DATABASE_URL` | Connection succeeds and the Aegis migration table is visible |

A successful connection check has limited scope. The dashboard still uses synthetic records. These checks send no investigation evidence or prompts, start no scans, import no records, execute no Falcon workflows, and send no email.

## Credential storage and rotation

Local sandbox credentials are read at startup from the ignored `.env` file or inherited process environment. The Windows service startup script reads `C:\ProgramData\Aegis\config\.env` when a production runtime is available. Give only approved administrators and the dedicated service identity read access. Prefer an organization-approved secret store that injects values into the service process where available. An environment file stores plaintext and depends on Windows ACLs and encrypted storage. Add values only on the machine that runs the service. Use scoped sandbox keys on the personal development PC and keep company production keys on the company server.

The dashboard shows variable names, readiness, latency and a sanitized result. It never accepts or displays key values. The PostgreSQL schema is not a key store. Rotate a value at its source, replace the protected setting, restart Aegis, and retest. Avoid pasting keys into chat, browser forms, source code, command arguments, tickets, or support logs.

For HTTP 401, verify the credential pair and Falcon region. For HTTP 403, verify the API scopes or account role. For HTTP 429, wait for the provider rate limit to clear. For a network failure, check DNS, TLS trust, and the service account’s egress. Use the protected environment file rather than passing a secret-bearing database URL on the command line.

Provider references include [Falcon OAuth](https://developer.crowdstrike.com/api-reference/collections/oauth2/), [Falcon Hosts](https://developer.crowdstrike.com/api-reference/collections/hosts/), [Tenable authorization](https://developer.tenable.com/docs/authorization), [Tenable server status](https://developer.tenable.com/reference/server-status), [OpenAI models](https://developers.openai.com/api/reference/resources/models/methods/list), and [Anthropic models](https://platform.claude.com/docs/en/api/models/list).

## CrowdStrike Falcon

### Build the approval and email workflow in Falcon

For this application, the unit of review and delivery is **one CVE**, with the affected assets deduplicated in a single report. Use one trigger payload carrying the CVE, distinct affected-system count, report version, and access-controlled report URL. Keep the notification outside any loop over assets and use a stable CVE-scoped execution key to guard duplicate sends. The report can supply a downloadable CSV. Use a report link in the email until your Falcon tenant's notification action is verified to accept CSV attachments. The demo has one review item and a downloadable CSV per case. It does not call Falcon to send email.

The local Administrator can open **Operations** to see the current CISA and NVD intake, the computed triage queue, and the Falcon connector stages. With sandbox credentials configured and diagnostics enabled, choose a host sample size from 1 to 50. Add the optional workflow preview to read up to ten definitions and ten execution records. The host read requires **Hosts: READ** and the workflow preview also requires **Workflow: READ**. A run displays OAuth, provider reads, outcome, and aggregate results. Credentials and raw Falcon records stay on the server. The most recent run is held in memory and may be reused for 15 seconds. [Falcon Hosts API](https://developer.crowdstrike.com/api-reference/collections/hosts/) · [Falcon Workflows API](https://developer.crowdstrike.com/api-reference/collections/workflows/)

1. In an approved test tenant, open **Fusion SOAR → Workflows** in the Falcon console and create a workflow with an **On demand** trigger. Use the visual builder. Configure a test recipient before enabling delivery. [CrowdStrike workflow builder](https://developer.crowdstrike.com/ngsiem/fusion-soar/)
2. Define the trigger inputs. A suggested initial set is `investigation_id`, `cve_id`, `report_url`, `summary`, and `dashboard_approver`, with all values typed as strings. Choose the actual field names and types with your Falcon owner. Before any future Aegis integration, export the definition and match its `trigger.parameters` JSON Schema exactly. Use an internal report URL and a fixed recipient configured in Falcon. [Definition and input schema](https://developer.crowdstrike.com/falcon-mcp/modules/fusion/)
3. Add **Request Human Input**. Display the CVE, summary, report link and dashboard approver. Assign the request to an authorized independent approver. Provide **Approve** and **Decline** and set an escalation or timeout policy. Explicitly route decline, timeout, and unresolved escalation to a path with no remediation email. [Human review actions](https://www.crowdstrike.com/en-us/blog/new-falcon-fusion-features-refine-workflow-automation/)
4. Add **Send notification** with email delivery to the **Approve** branch only. Use the workflow inputs to populate the body and send to the fixed test recipient. The human-input request can have its own review notification. Keep that distinct from the final remediation email. [Notification action](https://developer.crowdstrike.com/foundry/logic-capabilities/workflow-templates/)
5. Execute from the Falcon console using synthetic input. Confirm the execution is waiting for human input before a decision. Run separate approval, decline, timeout, escalation, and delivery-failure tests. Inspect the execution log and confirm that the final action ran successfully only after approval. Validate the independent approver assignment under your tenant’s role model.
6. Record the enabled definition ID and version, trigger schema, Falcon cloud region, test execution IDs, and final notification action name. For a future API integration, provision **Workflow: READ** for definition and execution reads and **Workflow: WRITE** for `POST /workflows/entities/execute/v1`. Use a stable execution key and verify both the human decision and the final action result. Aegis currently records its local demonstration decision and does not invoke this workflow. [Workflow API reference](https://developer.crowdstrike.com/api-reference/collections/workflows/)

Provision an OAuth2 API client with only the tenant-confirmed endpoint inventory, vulnerability, telemetry, Workflow READ, and Workflow WRITE scopes. Discover workflow definitions, inspect the chosen definition and exact trigger input schema, then store its ID in protected server configuration. Do not infer definition IDs, names, or parameters. Execution acceptance is not human approval. Poll with bounded exponential backoff and persist `Action required`, `Completed`, and `Failed` states. Never submit the Falcon human decision from this application.

The production connector must call the documented on-demand workflow execution endpoint `POST /workflows/entities/execute/v1`, save the execution ID, reconcile it after restart, obtain the human-input status using tenant-supported documented APIs, and verify that the downstream notification action completed. Validate all capabilities against the actual subscription before enabling.

## Tenable

Use a dedicated least-privilege API account. Page through findings and assets, respect rate-limit headers, retry transient responses with jitter, preserve source IDs and raw evidence, and correlate only on reliable identifiers. Never merge assets on hostname alone when stronger IDs disagree.

## AI providers

Providers implement one structured invocation interface. Keep keys in protected machine-level configuration. Set request timeout, retry ceiling, call count, token budget, and estimated-cost ceiling. Store token/cost metadata without prompts containing secrets. Provider fallback must not silently cross a configured budget.

## Feeds

The **Live CVEs** tab fetches the public CISA KEV catalog from the [CISA-maintained GitHub mirror](https://github.com/cisagov/kev-data) at startup and every two minutes thereafter. The application uses conditional ETag requests when the mirror provides one. It sends status and results to the browser over Server-Sent Events, with no browser refresh. Each check records whether the catalog loaded, stayed unchanged, or could not be reached. If a check fails after a successful fetch, the browser shows the last good snapshot as cached. This in-memory cache is cleared on restart. The mirror may update later than CISA’s primary catalog.

The tab displays the newest 100 KEV records with source remediation guidance. **Triage** also requests the last 24 hours of modified records from the public [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) at startup and every two hours. It joins NVD records against the full KEV catalog by CVE ID. The queue covers recent NVD records and the latest 100 standalone KEV entries. It is not a historical full-NVD mirror. An incomplete or failed NVD window retains the last successful result and is marked unavailable.

### Set the CVSS cutoff

Open **Triage** as Administrator and set the exclusive cutoff. A value of 9 admits CVSS 9.1 and higher. CVSS 9.0 and scores below it stay out unless the CVE is in CISA KEV. CISA KEV entries qualify even when a CVSS score is missing. If NVD supplies multiple scores, Aegis uses the highest base score from the newest available supported CVSS version (4.0, 3.1, then 3.0). Dashboard policy changes apply immediately for the demo process. Set `TRIAGE_CVSS_CUTOFF` in `.env` to change the default after a restart.

The queue starts with source classification and leaves asset applicability pending. The tested dismissal rule requires verified non-applicability evidence no older than 24 hours, evidence references, at least 95% confidence, and no ambiguous or conflicting records. Missing evidence does not qualify. The demo does not ingest verified enterprise evidence or submit queued records to Falcon, so it does not auto-dismiss live entries or send them for human review.

### Work without AI keys

Leave `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` blank. Open **Live CVEs**, search for a CVE or vendor, and compare the affected product to your asset inventory. Verify the installed version against vendor guidance and record the evidence and response in your incident or change system. In the Aegis demo, select **Approver**, open a sample investigation, and record a manual decision with comments. Aegis does not automatically create investigations from CISA entries in this build, and the demo approval state resets on restart.
