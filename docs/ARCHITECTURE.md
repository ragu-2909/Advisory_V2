# Architecture

The current runtime exposes the demo repository and an independent, opt-in diagnostics module. Live mode exits at startup until production authentication and a PostgreSQL repository are available. The sections below describe the intended production architecture.

The migrations serialize concurrent deploys with a PostgreSQL transaction advisory lock. The second migration adds indexes for pending approvals, investigation-scoped event cursors, and vulnerability-to-asset lookups. These indexes prepare the schema for bounded queries. The demo serves in-memory records, so query-plan and load measurements still require the production repository and representative synthetic data. Use keyset pagination with stable ID tie-breakers and inspect representative plans on staging before sizing the database or connection pool.

The application is a single Node.js process with a React static frontend, Fastify API, PostgreSQL persistence, background schedulers, agent harness, and replaceable adapters. Logical modules communicate through TypeScript interfaces and share no hidden in-memory production state.

The ingestion path normalizes feeds, retains raw attribution, deduplicates by source identifier/content hash, and runs deterministic eligibility before an investigation is queued. The orchestrator persists every transition, planned step, decision, model invocation, tool call, evidence record, and budget debit. Recovery leases unfinished work from PostgreSQL after restart.

Risk is policy code, not model output. AI may summarize evidence and identify missing facts, but `calculateRisk` records its exact inputs, evidence references, policy version, and timestamp. Evidence confidence and conflicts remain explicit.

The approval state machine is:

`awaiting_dashboard_approval → awaiting_crowdstrike_approval → completed`

The first transition requires application RBAC, an immutable decision record, and matching investigation/report versions. The second requires a verified Falcon human-input result from the selected workflow execution. Notification is complete only when the workflow's notification action reports success. Idempotency keys prevent duplicate workflow execution and notification records. Separation of duties compares the two approver identities when enabled.

Demo and live datasets must use different databases/schemas and credentials. Production startup forbids demo mode.
