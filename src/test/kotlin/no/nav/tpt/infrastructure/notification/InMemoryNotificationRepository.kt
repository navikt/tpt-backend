package no.nav.tpt.infrastructure.notification

import no.nav.tpt.domain.notification.DestinationStatus
import no.nav.tpt.domain.notification.DigestDelivery
import no.nav.tpt.domain.notification.LedgerEntry
import no.nav.tpt.domain.notification.LedgerKey
import no.nav.tpt.domain.notification.NotificationSubscription
import java.time.Instant
import java.util.UUID

class InMemoryNotificationRepository(
    var teamSyncComplete: Boolean = true,
    var candidates: List<CandidateVulnerability> = emptyList(),
) : NotificationRepository {
    val subscriptions = linkedMapOf<UUID, NotificationSubscription>()
    val ledgers = mutableMapOf<UUID, MutableMap<LedgerKey, LedgerEntry>>()

    override suspend fun listSubscriptions(teamSlug: String) = subscriptions.values.filter { it.teamSlug == teamSlug }

    override suspend fun getSubscription(teamSlug: String, id: UUID) = subscriptions[id]?.takeIf { it.teamSlug == teamSlug }

    override suspend fun countSubscriptions(teamSlug: String) = listSubscriptions(teamSlug).size.toLong()

    override suspend fun saveSubscription(
        subscription: NotificationSubscription,
        baseline: List<LedgerEntry>,
        maxPerTeam: Int?,
        discardPendingDigests: Boolean,
    ): Boolean {
        val others = subscriptions.values.count { it.teamSlug == subscription.teamSlug && it.id != subscription.id }
        if (maxPerTeam != null && others >= maxPerTeam) return false
        subscriptions[subscription.id] = subscription
        merge(subscription.id, baseline)
        return true
    }

    override suspend fun deleteSubscription(teamSlug: String, id: UUID): Boolean {
        if (getSubscription(teamSlug, id) == null) return false
        subscriptions.remove(id)
        ledgers.remove(id)
        return true
    }

    override suspend fun setDestinationStatus(id: UUID, status: DestinationStatus, error: String?) {
        subscriptions.computeIfPresent(id) { _, it -> it.copy(destinationStatus = status, destinationError = error) }
    }

    override suspend fun findBaselinePending() = subscriptions.values.filter { it.baselinePending }

    override suspend fun completeBaseline(id: UUID, baseline: List<LedgerEntry>) {
        subscriptions.computeIfPresent(id) { _, it -> it.copy(baselinePending = false) }
        merge(id, baseline)
    }

    override suspend fun findDueSubscriptions(now: Instant) = subscriptions.values.filter {
        it.settings.enabled && it.destinationStatus == DestinationStatus.OK && !it.baselinePending &&
            it.nextDueAt?.let { due -> !due.isAfter(now) } == true
    }

    override suspend fun latestDeliveries(subscriptionIds: Collection<UUID>): Map<UUID, DigestDelivery> = emptyMap()

    override suspend fun findActiveCandidatesIfSyncComplete(teamSlug: String) = candidates.takeIf { teamSyncComplete }

    override suspend fun getLedger(subscriptionId: UUID): Map<LedgerKey, LedgerEntry> = ledgers[subscriptionId].orEmpty()

    override suspend fun hasPendingDigest(subscriptionId: UUID) = false

    override suspend fun scheduleDigest(
        subscriptionId: UUID,
        expectedChangedAt: Instant,
        expectedNextDueAt: Instant,
        nextDueAt: Instant,
        periodEnd: Instant,
        digest: NewDigest?,
    ) = error("Not supported in memory")

    override suspend fun claimDueDigest(now: Instant, leaseUntil: Instant): DueDigest? = null

    override suspend fun markDigestSent(id: UUID, channelId: String, ts: String, now: Instant) = false

    override suspend fun markDigestRetry(id: UUID, nextAttemptAt: Instant, error: String) = Unit

    override suspend fun markDigestFailed(id: UUID, error: String, now: Instant, destinationRejected: Boolean) = Unit

    override suspend fun purgeCompletedDigestsBefore(cutoff: Instant) = 0

    private fun merge(id: UUID, entries: List<LedgerEntry>) {
        val ledger = ledgers.getOrPut(id) { mutableMapOf() }
        entries.forEach { entry -> mergeLedgerEntry(ledger[entry.key], entry)?.let { ledger[entry.key] = it } }
    }
}
