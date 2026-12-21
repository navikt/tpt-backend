package no.nav.tpt.infrastructure.notification

import no.nav.tpt.domain.notification.DigestDelivery
import no.nav.tpt.domain.notification.DestinationStatus
import no.nav.tpt.domain.notification.LedgerEntry
import no.nav.tpt.domain.notification.LedgerKey
import no.nav.tpt.domain.notification.NotificationSubscription
import java.time.Instant
import java.util.UUID

data class CandidateVulnerability(
    val key: LedgerKey,
    val appName: String,
    val environment: String?,
    val ingressTypes: List<String>,
    val imageTag: String?,
    val severity: String?,
    val packageName: String?,
    val activePeriodStart: Instant,
)

data class NewDigest(
    val id: UUID,
    val request: NotifierDigestRequest,
    val entries: List<LedgerEntry>,
)

data class DueDigest(
    val id: UUID,
    val subscriptionId: UUID,
    val request: NotifierDigestRequest,
    val attempts: Int,
    val createdAt: Instant,
)

interface NotificationRepository {
    suspend fun listSubscriptions(teamSlug: String): List<NotificationSubscription>
    suspend fun getSubscription(teamSlug: String, id: UUID): NotificationSubscription?
    suspend fun countSubscriptions(teamSlug: String): Long
    suspend fun saveSubscription(
        subscription: NotificationSubscription,
        baseline: List<LedgerEntry>,
        maxPerTeam: Int? = null,
        discardPendingDigests: Boolean = false,
    ): Boolean
    suspend fun deleteSubscription(teamSlug: String, id: UUID): Boolean
    suspend fun setDestinationStatus(id: UUID, status: DestinationStatus, error: String?)
    suspend fun findBaselinePending(): List<NotificationSubscription>
    suspend fun completeBaseline(id: UUID, baseline: List<LedgerEntry>)
    suspend fun findDueSubscriptions(now: Instant): List<NotificationSubscription>
    suspend fun latestDeliveries(subscriptionIds: Collection<UUID>): Map<UUID, DigestDelivery>

    suspend fun findActiveCandidatesIfSyncComplete(teamSlug: String): List<CandidateVulnerability>?
    suspend fun getLedger(subscriptionId: UUID): Map<LedgerKey, LedgerEntry>

    suspend fun hasPendingDigest(subscriptionId: UUID): Boolean
    suspend fun scheduleDigest(
        subscriptionId: UUID,
        expectedChangedAt: Instant,
        expectedNextDueAt: Instant,
        nextDueAt: Instant,
        periodEnd: Instant,
        digest: NewDigest?,
    ): Boolean
    suspend fun claimDueDigest(now: Instant, leaseUntil: Instant): DueDigest?
    suspend fun markDigestSent(id: UUID, channelId: String, ts: String, now: Instant): Boolean
    suspend fun markDigestRetry(id: UUID, nextAttemptAt: Instant, error: String)
    suspend fun markDigestFailed(id: UUID, error: String, now: Instant, destinationRejected: Boolean)
    suspend fun purgeCompletedDigestsBefore(cutoff: Instant): Int
}

fun mergeLedgerEntry(existing: LedgerEntry?, incoming: LedgerEntry): LedgerEntry? = when {
    existing == null -> incoming
    incoming.activePeriodStart.isAfter(existing.activePeriodStart) -> incoming
    incoming.activePeriodStart == existing.activePeriodStart && incoming.band.ordinal < existing.band.ordinal -> incoming
    else -> null
}
