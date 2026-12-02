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
- A Team sync only writes data from a complete fetch: any failed Nais page (including per-workload vulnerability pages and pages with GraphQL errors) throws `NaisApiException` before anything is upserted, resolved or purged. The writes commit in separate transactions, so a failure during the write phase can leave some of them applied. `team_sync_metadata.last_sync_complete` records whether the last sync succeeded and is false while a sync is in progress; steps that rely on complete data (e.g. notifications) must check it.
- Workloads whose Nais scan coverage is not `SCANNED` (also checked on finding continuation pages) are skipped: their findings are neither upserted nor resolved, so stored findings are kept until a complete scan is available. Other workloads in the team still sync.
- The same sync records workloads and their latest deployment (`workloads`, `workload_deployments`). `GET /security-status` is computed on the fly from these tables with `SecurityStatusEvaluator`; there is no snapshot table or extra job.
- Reappearing vulnerabilities record a gap in `vulnerability_resolution_gaps`, and reappearing workloads record an absence in `workload_absences`, so the evaluator does not count the missing period as overdue or present.
- Suppression (from Nais) is tracked in `workload_vulnerabilities.suppressed_at`. Suppressed rows are excluded from all "current" queries, and the lifecycle query treats `suppressed_at` as resolution. Lifting a suppression records a gap with `suppressed = true`, and the SLA deadline restarts from that gap's `reappeared_at`.
- Rows suppressed before the switch to Nais v0s have `legacy_suppressed = true` and stay suppressed until v0s reports a suppression for them, because v13s assessments are not migrated automatically. After that, v0s is authoritative.

## Performance

- **Database Indexes**: Proper indexes on frequently queried fields
- **Connection Pooling**: HikariCP for efficient database connection management
- **Batch Processing**: Chunked operations for large datasets (e.g., 500 CVEs per batch)
- **Rate Limiting**: Respect external API rate limits (NVD: 6 seconds between requests)
