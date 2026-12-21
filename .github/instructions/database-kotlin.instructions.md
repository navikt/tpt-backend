---
applyTo: "src/main/**/*.kt"
---

# Database & Sync Jobs (Kotlin)

## Repository Pattern

```kotlin
interface GcveRepository {
    suspend fun getCveData(cveId: String): GcveCveData?
    suspend fun upsertCves(cves: List<GcveCveData>)
    suspend fun getLastModifiedDate(): LocalDateTime?
}
```

## Database Transaction Pattern

```kotlin
suspend fun <T> dbQuery(block: suspend () -> T): T =
    newSuspendedTransaction(Dispatchers.IO) { block() }

// Batch operations with chunking
suspend fun upsertCves(cves: List<GcveCveData>) {
    cves.chunked(500).forEach { batch ->
        dbQuery {
            batch.forEach { cve ->
                // Upsert logic
            }
        }
    }
}
```

## NVD Sync Strategy

- **Initial Sync**: Year-by-year from 2002 to present (~1-2 hours, leader-only)
- **Incremental Sync**: Every 2 hours using `lastModifiedDate` tracking (leader-only)
- **Leader Election**: Kubernetes native leader election prevents duplicate syncs
- **Date Format**: ISO 8601 with UTC timezone (`2024-01-01T00:00:00.000Z`)
- **Error Handling**: HTTP status checking before response deserialization

## Vulnrichment Sync Strategy

- **Initial Sync**: Fetches from 2023-01-01 on empty database (leader-only), triggered 30s after startup
- **Incremental Sync**: Every 24 hours using `lastUpdated` tracking (leader-only)
- Same leader-election pattern as NVD sync (see `patterns.instructions.md`)

## Vulnerability Team Sync

- Per-team sync (`VulnerabilityTeamSyncService`) upserts vulnerabilities, then sets `resolved_at` on rows that vanished. Rows are never hard-deleted by the sync; resolved rows are purged after the history retention (history months + trend window).
- All "current" queries must filter `resolved_at IS NULL`.
- A Team sync only writes data from a complete fetch: any failed required Nais page (including per-workload vulnerability and activity pages, invalid legacy or activity timestamps, activity cursors/identities, and unhandled GraphQL errors) fails before anything is upserted, resolved or purged. The writes commit in separate transactions, so a failure during the write phase can leave some of them applied. `team_sync_metadata.last_sync_complete` records whether the last sync succeeded and is false while a sync is in progress; steps that rely on complete data (e.g. notifications) must check it.
- Initial application/job pages and workload finding continuation pages tolerate only the Nais `"identifier" names several vulnerabilities (...): invalid argument` advisory lookup error when its exact GraphQL path identifies a returned finding with null advisory metadata and a matching identifier, on a page whose team and workload match the request. Retain the finding unchanged with null description/references and log at ERROR with team, workload, identifier and upstream error. Mixed or unrecognized errors still fail the team sync; never drop a finding to bypass a metadata error, as that could falsely resolve it.
- Workloads whose Nais scan coverage is not `SCANNED` (also checked on finding continuation pages) are skipped: their findings are neither upserted nor resolved, so stored findings are kept until a complete scan is available. Other workloads in the team still sync.
- The same sync records metadata for all workloads, including unscanned ones, and their latest deployment (`workloads`, `workload_deployments`). Environment comes directly from `teamEnvironment`; successful finding upserts also repair existing environments. Deployment timestamps use the newer of the latest legacy deployment and activity creation/image-reference update (`changedFields` containing exactly `spec.image`); configuration-only activity does not advance maintenance freshness. Repository delivery evidence is resolved independently, including GitHub-driven configuration changes, with legacy winning timestamp ties. Required activity pages are scanned until both candidates are settled or history is exhausted. These sources do not prove a new build, successful rollout/execution, or source-code ownership.
- `GET /security-status` is computed on the fly from these tables with `SecurityStatusEvaluator`; there is no snapshot table or extra job. Existing deployment records are retained, and newly resolved historical timestamps can change calculated monthly maintenance history. Workloads without a deployment timestamp keep the evaluator's `firstSeenAt` fallback.
- Reappearing vulnerabilities record a gap in `vulnerability_resolution_gaps`, and reappearing workloads record an absence in `workload_absences`, so the evaluator does not count the missing period as overdue or present.
- Suppression (from Nais) is tracked in `workload_vulnerabilities.suppressed_at`. Suppressed rows are excluded from all "current" queries, and the lifecycle query treats `suppressed_at` as resolution. Lifting a suppression records a gap with `suppressed = true`, and the SLA deadline restarts from that gap's `reappeared_at`.
- Rows suppressed before the switch to Nais v0s have `legacy_suppressed = true` and stay suppressed until v0s reports a suppression for them, because v13s assessments are not migrated automatically. After that, v0s is authoritative.

## Slack Notification Digests

- `notification_subscriptions` holds per-team digest settings (threshold band, workload/environment filters, weekdays + hour in Europe/Oslo) and `next_due_at`. Destination status becomes `BROKEN` when the notifier returns 422 and is reset by saving the subscription.
- `notification_ledger` records what each subscription has been told, keyed by `(subscription_id, app_nais_id, cve_id, package_name)` with `''` for a missing package. An item is notified when it is new, has a newer active period (`max(discovered_at, latest gap reappeared_at)`), or escalates from PRIORITIZE to IMMEDIATELY within the same period. The band in the ledger is never lowered within a period.
- Saving settings baselines the ledger with vulnerabilities that start qualifying only because of the change, so they are not notified. If the team sync is incomplete, `baseline_pending` defers it to the digest job. Changing the channel, threshold, filters or enabled flag deletes any `PENDING` digest so stale payloads are not sent. Creating a subscription takes a per-team `pg_advisory_xact_lock` to enforce the subscription limit.
- `notification_digests` is an outbox with at most one `PENDING` digest per subscription. `NotificationDigestJob` (leader-only, every 60s) claims one due digest at a time with `FOR UPDATE SKIP LOCKED` and a lease longer than the notifier call timeout, sends it with a stable `deliveryId`, and writes the ledger only after a successful send. Scheduling is a compare-and-set on `next_due_at` and `changed_at`, so a concurrent settings change wins. Ledger writers lock the subscription row first. Transient failures retry with backoff (or `Retry-After`) for up to 24h after creation, and a digest past that window is never sent; it becomes `FAILED` and its items roll into the next digest. 400 and 422 fail immediately. Completed digests are purged after 90 days.
- Digests and baselines are only built for teams where `last_sync_complete` is true, from vulnerabilities that are active and not suppressed. The sync flag and vulnerabilities are read in one `REPEATABLE READ` snapshot.

## Performance

- **Database Indexes**: Proper indexes on frequently queried fields
- **Connection Pooling**: HikariCP for efficient database connection management
- **Batch Processing**: Chunked operations for large datasets (e.g., 500 CVEs per batch)
- **Rate Limiting**: Respect external API rate limits (NVD: 6 seconds between requests)
