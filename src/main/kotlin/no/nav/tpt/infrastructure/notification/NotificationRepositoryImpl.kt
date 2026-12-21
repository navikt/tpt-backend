package no.nav.tpt.infrastructure.notification

import no.nav.tpt.domain.notification.DestinationStatus
import no.nav.tpt.domain.notification.DigestDelivery
import no.nav.tpt.domain.notification.DigestStatus
import no.nav.tpt.domain.notification.LedgerEntry
import no.nav.tpt.domain.notification.LedgerKey
import no.nav.tpt.domain.notification.NotificationSubscription
import no.nav.tpt.domain.notification.RiskBand
import no.nav.tpt.domain.notification.SubscriptionSettings
import no.nav.tpt.infrastructure.vulnerability.Cves
import no.nav.tpt.infrastructure.vulnerability.TeamSyncMetadata
import no.nav.tpt.infrastructure.vulnerability.VulnerabilityResolutionGaps
import no.nav.tpt.infrastructure.vulnerability.WorkloadVulnerabilities
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.TextColumnType
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.core.isNull
import org.jetbrains.exposed.v1.core.less
import org.jetbrains.exposed.v1.core.lessEq
import org.jetbrains.exposed.v1.core.max
import org.jetbrains.exposed.v1.core.neq
import org.jetbrains.exposed.v1.core.or
import org.jetbrains.exposed.v1.core.vendors.ForUpdateOption
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.JdbcTransaction
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.select
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.suspendTransaction
import org.jetbrains.exposed.v1.jdbc.update
import org.jetbrains.exposed.v1.jdbc.upsert
import java.sql.Connection
import java.time.DayOfWeek
import java.time.Instant
import java.util.UUID

class NotificationRepositoryImpl(private val database: Database) : NotificationRepository {

    private suspend fun <T> dbQuery(block: suspend JdbcTransaction.() -> T): T =
        suspendTransaction(database) { block() }

    override suspend fun listSubscriptions(teamSlug: String): List<NotificationSubscription> = dbQuery {
        NotificationSubscriptionsTable.selectAll()
            .where { NotificationSubscriptionsTable.teamSlug eq teamSlug }
            .orderBy(NotificationSubscriptionsTable.createdAt to SortOrder.ASC)
            .map { it.toSubscription() }
    }

    override suspend fun getSubscription(teamSlug: String, id: UUID): NotificationSubscription? = dbQuery {
        NotificationSubscriptionsTable.selectAll()
            .where { (NotificationSubscriptionsTable.id eq id) and (NotificationSubscriptionsTable.teamSlug eq teamSlug) }
            .singleOrNull()
            ?.toSubscription()
    }

    override suspend fun countSubscriptions(teamSlug: String): Long = dbQuery {
        NotificationSubscriptionsTable.selectAll()
            .where { NotificationSubscriptionsTable.teamSlug eq teamSlug }
            .count()
    }

    override suspend fun saveSubscription(
        subscription: NotificationSubscription,
        baseline: List<LedgerEntry>,
        maxPerTeam: Int?,
        discardPendingDigests: Boolean,
    ): Boolean = dbQuery {
        if (maxPerTeam != null) {
            exec(
                "SELECT pg_advisory_xact_lock(hashtext(?))",
                listOf(TextColumnType() to "notification_subscriptions:${subscription.teamSlug}"),
            )
            val others = NotificationSubscriptionsTable.selectAll()
                .where {
                    (NotificationSubscriptionsTable.teamSlug eq subscription.teamSlug) and
                        (NotificationSubscriptionsTable.id neq subscription.id)
                }
                .count()
            if (others >= maxPerTeam) return@dbQuery false
        }
        val settings = subscription.settings
        NotificationSubscriptionsTable.upsert(
            NotificationSubscriptionsTable.id,
            onUpdateExclude = listOf(NotificationSubscriptionsTable.createdAt),
        ) {
            it[id] = subscription.id
            it[teamSlug] = subscription.teamSlug
            it[name] = settings.name
            it[enabled] = settings.enabled
            it[threshold] = settings.threshold.name
            it[channelId] = settings.channelId
            it[channelName] = subscription.channelName
            it[workloads] = settings.workloads.sorted()
            it[environments] = settings.environments.sorted()
            it[weekdays] = settings.weekdays.sorted().map(DayOfWeek::name)
            it[hour] = settings.hour.toShort()
            it[destinationStatus] = subscription.destinationStatus.name
            it[destinationError] = subscription.destinationError
            it[baselinePending] = subscription.baselinePending
            it[nextDueAt] = subscription.nextDueAt
            it[lastDigestAt] = subscription.lastDigestAt
            it[changedBy] = subscription.changedBy
            it[changedAt] = subscription.changedAt
            it[updatedAt] = Instant.now()
        }
        if (discardPendingDigests) {
            NotificationDigestsTable.deleteWhere {
                (NotificationDigestsTable.subscriptionId eq subscription.id) and
                    (NotificationDigestsTable.status eq DigestStatus.PENDING.name)
            }
        }
        mergeLedger(subscription.id, baseline, digestId = null)
        true
    }

    override suspend fun deleteSubscription(teamSlug: String, id: UUID): Boolean = dbQuery {
        NotificationSubscriptionsTable.deleteWhere {
            (NotificationSubscriptionsTable.id eq id) and (NotificationSubscriptionsTable.teamSlug eq teamSlug)
        } == 1
    }

    override suspend fun setDestinationStatus(id: UUID, status: DestinationStatus, error: String?) {
        dbQuery {
            NotificationSubscriptionsTable.update({ NotificationSubscriptionsTable.id eq id }) {
                it[destinationStatus] = status.name
                it[destinationError] = error
                it[updatedAt] = Instant.now()
            }
        }
    }

    override suspend fun findBaselinePending(): List<NotificationSubscription> = dbQuery {
        NotificationSubscriptionsTable.selectAll()
            .where { NotificationSubscriptionsTable.baselinePending eq true }
            .map { it.toSubscription() }
    }

    override suspend fun completeBaseline(id: UUID, baseline: List<LedgerEntry>) = dbQuery {
        val updated = NotificationSubscriptionsTable.update({
            (NotificationSubscriptionsTable.id eq id) and (NotificationSubscriptionsTable.baselinePending eq true)
        }) {
            it[baselinePending] = false
            it[updatedAt] = Instant.now()
        }
        if (updated == 1) mergeLedger(id, baseline, digestId = null)
    }

    override suspend fun findDueSubscriptions(now: Instant): List<NotificationSubscription> = dbQuery {
        NotificationSubscriptionsTable.selectAll()
            .where {
                (NotificationSubscriptionsTable.enabled eq true) and
                    (NotificationSubscriptionsTable.destinationStatus eq DestinationStatus.OK.name) and
                    (NotificationSubscriptionsTable.baselinePending eq false) and
                    (NotificationSubscriptionsTable.nextDueAt lessEq now)
            }
            .map { it.toSubscription() }
    }

    override suspend fun latestDeliveries(subscriptionIds: Collection<UUID>): Map<UUID, DigestDelivery> {
        if (subscriptionIds.isEmpty()) return emptyMap()
        return dbQuery {
            NotificationDigestsTable
                .select(
                    NotificationDigestsTable.subscriptionId,
                    NotificationDigestsTable.status,
                    NotificationDigestsTable.lastError,
                    NotificationDigestsTable.completedAt,
                    NotificationDigestsTable.createdAt,
                )
                .where { NotificationDigestsTable.subscriptionId inList subscriptionIds }
                .orderBy(NotificationDigestsTable.createdAt to SortOrder.DESC)
                .groupBy({ it[NotificationDigestsTable.subscriptionId] }) {
                    DigestDelivery(
                        status = DigestStatus.valueOf(it[NotificationDigestsTable.status]),
                        at = it[NotificationDigestsTable.completedAt] ?: it[NotificationDigestsTable.createdAt],
                        error = it[NotificationDigestsTable.lastError],
                    )
                }
                .mapValues { (_, deliveries) -> deliveries.first() }
        }
    }

    override suspend fun findActiveCandidatesIfSyncComplete(teamSlug: String): List<CandidateVulnerability>? =
        suspendTransaction(database, Connection.TRANSACTION_REPEATABLE_READ, readOnly = true) {
            val syncComplete = TeamSyncMetadata.select(TeamSyncMetadata.lastSyncComplete)
                .where { TeamSyncMetadata.teamSlug eq teamSlug }
                .singleOrNull()
                ?.get(TeamSyncMetadata.lastSyncComplete) ?: false
            if (syncComplete) findActiveCandidates(teamSlug) else null
        }

    private fun findActiveCandidates(teamSlug: String): List<CandidateVulnerability> {
        val activeRow = (WorkloadVulnerabilities.teamSlug eq teamSlug) and
            WorkloadVulnerabilities.resolvedAt.isNull() and
            (WorkloadVulnerabilities.suppressed eq false)

        val latestReappeared = VulnerabilityResolutionGaps.reappearedAt.max()
        val reappearedById = (VulnerabilityResolutionGaps innerJoin WorkloadVulnerabilities)
            .select(VulnerabilityResolutionGaps.vulnerabilityId, latestReappeared)
            .where { activeRow }
            .groupBy(VulnerabilityResolutionGaps.vulnerabilityId)
            .associate { it[VulnerabilityResolutionGaps.vulnerabilityId] to it[latestReappeared] }

        return (WorkloadVulnerabilities innerJoin Cves)
            .select(
                WorkloadVulnerabilities.id,
                WorkloadVulnerabilities.appNaisId,
                WorkloadVulnerabilities.appName,
                WorkloadVulnerabilities.appEnvironment,
                WorkloadVulnerabilities.appIngressTypes,
                WorkloadVulnerabilities.appImageTag,
                WorkloadVulnerabilities.cveId,
                WorkloadVulnerabilities.packageName,
                WorkloadVulnerabilities.discoveredAt,
                Cves.severity,
            )
            .where { activeRow }
            .map { row ->
                val discoveredAt = row[WorkloadVulnerabilities.discoveredAt]
                val reappearedAt = reappearedById[row[WorkloadVulnerabilities.id]]
                val packageName = row[WorkloadVulnerabilities.packageName]
                CandidateVulnerability(
                    key = LedgerKey(
                        appNaisId = row[WorkloadVulnerabilities.appNaisId],
                        cveId = row[WorkloadVulnerabilities.cveId],
                        packageName = packageName ?: "",
                    ),
                    appName = row[WorkloadVulnerabilities.appName],
                    environment = row[WorkloadVulnerabilities.appEnvironment],
                    ingressTypes = row[WorkloadVulnerabilities.appIngressTypes] ?: emptyList(),
                    imageTag = row[WorkloadVulnerabilities.appImageTag],
                    severity = row[Cves.severity],
                    packageName = packageName,
                    activePeriodStart = if (reappearedAt != null && reappearedAt.isAfter(discoveredAt)) reappearedAt else discoveredAt,
                )
            }
    }

    override suspend fun getLedger(subscriptionId: UUID): Map<LedgerKey, LedgerEntry> = dbQuery {
        readLedger(subscriptionId)
    }

    override suspend fun hasPendingDigest(subscriptionId: UUID): Boolean = dbQuery {
        NotificationDigestsTable.select(NotificationDigestsTable.id)
            .where {
                (NotificationDigestsTable.subscriptionId eq subscriptionId) and
                    (NotificationDigestsTable.status eq DigestStatus.PENDING.name)
            }
            .any()
    }

    override suspend fun scheduleDigest(
        subscriptionId: UUID,
        expectedChangedAt: Instant,
        expectedNextDueAt: Instant,
        nextDueAt: Instant,
        periodEnd: Instant,
        digest: NewDigest?,
    ): Boolean = dbQuery {
        val claimed = NotificationSubscriptionsTable.update({
            (NotificationSubscriptionsTable.id eq subscriptionId) and
                (NotificationSubscriptionsTable.changedAt eq expectedChangedAt) and
                (NotificationSubscriptionsTable.nextDueAt eq expectedNextDueAt)
        }) {
            it[NotificationSubscriptionsTable.nextDueAt] = nextDueAt
            it[lastDigestAt] = periodEnd
            it[updatedAt] = periodEnd
        } == 1
        if (claimed && digest != null) {
            NotificationDigestsTable.insert {
                it[id] = digest.id
                it[NotificationDigestsTable.subscriptionId] = subscriptionId
                it[teamSlug] = digest.request.team
                it[status] = DigestStatus.PENDING.name
                it[request] = digest.request
                it[items] = digest.entries.map { entry -> entry.toStored() }
                it[attempts] = 0
                it[nextAttemptAt] = periodEnd
                it[createdAt] = periodEnd
                it[updatedAt] = periodEnd
            }
        }
        claimed
    }

    override suspend fun claimDueDigest(now: Instant, leaseUntil: Instant): DueDigest? = dbQuery {
        val digest = NotificationDigestsTable.selectAll()
            .where {
                (NotificationDigestsTable.status eq DigestStatus.PENDING.name) and
                    (NotificationDigestsTable.nextAttemptAt lessEq now) and
                    (NotificationDigestsTable.lockedUntil.isNull() or (NotificationDigestsTable.lockedUntil less now))
            }
            .orderBy(NotificationDigestsTable.nextAttemptAt to SortOrder.ASC)
            .limit(1)
            .forUpdate(ForUpdateOption.PostgreSQL.ForUpdate(ForUpdateOption.PostgreSQL.MODE.SKIP_LOCKED))
            .singleOrNull()
            ?.let {
                DueDigest(
                    id = it[NotificationDigestsTable.id],
                    subscriptionId = it[NotificationDigestsTable.subscriptionId],
                    request = it[NotificationDigestsTable.request],
                    attempts = it[NotificationDigestsTable.attempts] + 1,
                    createdAt = it[NotificationDigestsTable.createdAt],
                )
            } ?: return@dbQuery null
        NotificationDigestsTable.update({ NotificationDigestsTable.id eq digest.id }) {
            it[lockedUntil] = leaseUntil
            it[attempts] = digest.attempts
            it[updatedAt] = now
        }
        digest
    }

    override suspend fun markDigestSent(id: UUID, channelId: String, ts: String, now: Instant): Boolean = dbQuery {
        val subscriptionId = digestSubscriptionId(id) ?: return@dbQuery false
        lockSubscription(subscriptionId)
        val digest = NotificationDigestsTable
            .select(NotificationDigestsTable.subscriptionId, NotificationDigestsTable.items)
            .where { (NotificationDigestsTable.id eq id) and (NotificationDigestsTable.status eq DigestStatus.PENDING.name) }
            .forUpdate()
            .singleOrNull() ?: return@dbQuery false

        NotificationDigestsTable.update({ NotificationDigestsTable.id eq id }) {
            it[status] = DigestStatus.SENT.name
            it[messageChannelId] = channelId
            it[messageTs] = ts
            it[lastError] = null
            it[lockedUntil] = null
            it[completedAt] = now
            it[updatedAt] = now
        }
        mergeLedger(
            digest[NotificationDigestsTable.subscriptionId],
            digest[NotificationDigestsTable.items].map { it.toEntry() },
            digestId = id,
        )
        true
    }

    override suspend fun markDigestRetry(id: UUID, nextAttemptAt: Instant, error: String) {
        dbQuery {
            NotificationDigestsTable.update({
                (NotificationDigestsTable.id eq id) and (NotificationDigestsTable.status eq DigestStatus.PENDING.name)
            }) {
                it[NotificationDigestsTable.nextAttemptAt] = nextAttemptAt
                it[lockedUntil] = null
                it[lastError] = error.take(255)
                it[updatedAt] = Instant.now()
            }
        }
    }

    override suspend fun markDigestFailed(id: UUID, error: String, now: Instant, destinationRejected: Boolean) {
        dbQuery {
            val subscriptionId = digestSubscriptionId(id) ?: return@dbQuery
            lockSubscription(subscriptionId)
            val failed = NotificationDigestsTable.update({
                (NotificationDigestsTable.id eq id) and (NotificationDigestsTable.status eq DigestStatus.PENDING.name)
            }) {
                it[status] = DigestStatus.FAILED.name
                it[lockedUntil] = null
                it[lastError] = error.take(255)
                it[completedAt] = now
                it[updatedAt] = now
            } == 1
            if (failed && destinationRejected) {
                NotificationSubscriptionsTable.update({ NotificationSubscriptionsTable.id eq subscriptionId }) {
                    it[destinationStatus] = DestinationStatus.BROKEN.name
                    it[destinationError] = error.take(100)
                    it[updatedAt] = now
                }
            }
        }
    }

    override suspend fun purgeCompletedDigestsBefore(cutoff: Instant): Int = dbQuery {
        NotificationDigestsTable.deleteWhere {
            (NotificationDigestsTable.status inList listOf(DigestStatus.SENT.name, DigestStatus.FAILED.name)) and
                (NotificationDigestsTable.createdAt less cutoff)
        }
    }

    private fun readLedger(subscriptionId: UUID): Map<LedgerKey, LedgerEntry> =
        NotificationLedgerTable.selectAll()
            .where { NotificationLedgerTable.subscriptionId eq subscriptionId }
            .associate { row ->
                val key = LedgerKey(
                    appNaisId = row[NotificationLedgerTable.appNaisId],
                    cveId = row[NotificationLedgerTable.cveId],
                    packageName = row[NotificationLedgerTable.packageName],
                )
                key to LedgerEntry(
                    key = key,
                    band = RiskBand.valueOf(row[NotificationLedgerTable.band]),
                    activePeriodStart = row[NotificationLedgerTable.activePeriodStart],
                )
            }

    private fun digestSubscriptionId(id: UUID): UUID? =
        NotificationDigestsTable.select(NotificationDigestsTable.subscriptionId)
            .where { NotificationDigestsTable.id eq id }
            .singleOrNull()
            ?.get(NotificationDigestsTable.subscriptionId)

    // Ledger writers lock the subscription row first so reads see the latest committed ledger (READ COMMITTED).
    private fun lockSubscription(subscriptionId: UUID) {
        NotificationSubscriptionsTable.select(NotificationSubscriptionsTable.id)
            .where { NotificationSubscriptionsTable.id eq subscriptionId }
            .forUpdate()
            .toList()
    }

    private fun mergeLedger(subscriptionId: UUID, entries: List<LedgerEntry>, digestId: UUID?) {
        if (entries.isEmpty()) return
        lockSubscription(subscriptionId)
        val existing = readLedger(subscriptionId)
        val now = Instant.now()
        entries.mapNotNull { mergeLedgerEntry(existing[it.key], it) }.forEach { entry ->
            NotificationLedgerTable.upsert(
                NotificationLedgerTable.subscriptionId,
                NotificationLedgerTable.appNaisId,
                NotificationLedgerTable.cveId,
                NotificationLedgerTable.packageName,
                onUpdateExclude = listOf(NotificationLedgerTable.createdAt),
            ) {
                it[NotificationLedgerTable.subscriptionId] = subscriptionId
                it[appNaisId] = entry.key.appNaisId
                it[cveId] = entry.key.cveId
                it[packageName] = entry.key.packageName
                it[band] = entry.band.name
                it[activePeriodStart] = entry.activePeriodStart
                it[NotificationLedgerTable.digestId] = digestId
                it[updatedAt] = now
            }
        }
    }

    private fun ResultRow.toSubscription() = NotificationSubscription(
        id = this[NotificationSubscriptionsTable.id],
        teamSlug = this[NotificationSubscriptionsTable.teamSlug],
        settings = SubscriptionSettings(
            name = this[NotificationSubscriptionsTable.name],
            enabled = this[NotificationSubscriptionsTable.enabled],
            threshold = RiskBand.valueOf(this[NotificationSubscriptionsTable.threshold]),
            channelId = this[NotificationSubscriptionsTable.channelId],
            workloads = this[NotificationSubscriptionsTable.workloads].toSet(),
            environments = this[NotificationSubscriptionsTable.environments].toSet(),
            weekdays = this[NotificationSubscriptionsTable.weekdays].map(DayOfWeek::valueOf).toSet(),
            hour = this[NotificationSubscriptionsTable.hour].toInt(),
        ),
        channelName = this[NotificationSubscriptionsTable.channelName],
        destinationStatus = DestinationStatus.valueOf(this[NotificationSubscriptionsTable.destinationStatus]),
        destinationError = this[NotificationSubscriptionsTable.destinationError],
        baselinePending = this[NotificationSubscriptionsTable.baselinePending],
        nextDueAt = this[NotificationSubscriptionsTable.nextDueAt],
        lastDigestAt = this[NotificationSubscriptionsTable.lastDigestAt],
        changedBy = this[NotificationSubscriptionsTable.changedBy],
        changedAt = this[NotificationSubscriptionsTable.changedAt],
    )

    private fun LedgerEntry.toStored() = StoredLedgerEntry(
        appNaisId = key.appNaisId,
        cveId = key.cveId,
        packageName = key.packageName,
        band = band.name,
        activePeriodStart = activePeriodStart.toString(),
    )

    private fun StoredLedgerEntry.toEntry() = LedgerEntry(
        key = LedgerKey(appNaisId, cveId, packageName),
        band = RiskBand.valueOf(band),
        activePeriodStart = Instant.parse(activePeriodStart),
    )
}
