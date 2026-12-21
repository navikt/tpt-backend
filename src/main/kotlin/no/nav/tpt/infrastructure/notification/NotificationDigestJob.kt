package no.nav.tpt.infrastructure.notification

import io.ktor.http.encodeURLPathPart
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull
import no.nav.tpt.domain.notification.NotificationSubscription
import org.slf4j.LoggerFactory
import java.time.Duration
import java.time.Instant
import java.util.UUID

class NotificationDigestJob(
    private val repository: NotificationRepository,
    private val evaluator: NotificationEvaluator,
    private val notifierClient: NotifierClient,
    private val tptUrl: String,
    private val clock: () -> Instant = Instant::now,
) {
    private val logger = LoggerFactory.getLogger(NotificationDigestJob::class.java)
    private var lastPurgeAt: Instant = Instant.EPOCH

    companion object {
        const val MAX_DIGEST_ITEMS = 50
        private const val SEND_BATCH_SIZE = 10
        val LEASE: Duration = Duration.ofMinutes(2)
        val SEND_TIMEOUT: Duration = Duration.ofMinutes(1)
        val MAX_DELIVERY_WINDOW: Duration = Duration.ofHours(24)
        val MAX_BACKOFF: Duration = Duration.ofHours(1)
        val DIGEST_RETENTION: Duration = Duration.ofDays(90)

        fun backoff(attempts: Int): Duration =
            Duration.ofMinutes(1L shl (attempts - 1).coerceIn(0, 6)).coerceAtMost(MAX_BACKOFF)
    }

    suspend fun runOnce() {
        resolvePendingBaselines()
        scheduleDueDigests()
        sendDueDigests()
        purgeIfDue()
    }

    suspend fun resolvePendingBaselines() {
        repository.findBaselinePending().groupBy { it.teamSlug }.forEach { (teamSlug, subscriptions) ->
            guarded("resolve baselines for $teamSlug") {
                val assessed = evaluator.assess(teamSlug) ?: return@guarded
                subscriptions.forEach { subscription ->
                    val baseline = NotificationEvaluator.qualifying(assessed, subscription.settings).mapNotNull { it.ledgerEntry }
                    repository.completeBaseline(subscription.id, baseline)
                }
            }
        }
    }

    suspend fun scheduleDueDigests() {
        val now = clock()
        repository.findDueSubscriptions(now).groupBy { it.teamSlug }.forEach { (teamSlug, subscriptions) ->
            guarded("schedule digests for $teamSlug") {
                val assessed = evaluator.assess(teamSlug) ?: return@guarded
                subscriptions.forEach { subscription ->
                    guarded("schedule digest for subscription ${subscription.id}") {
                        scheduleDigest(subscription, assessed, now)
                    }
                }
            }
        }
    }

    private suspend fun scheduleDigest(subscription: NotificationSubscription, assessed: List<AssessedVulnerability>, now: Instant) {
        if (repository.hasPendingDigest(subscription.id)) return
        val candidates = NotificationEvaluator.digestCandidates(
            NotificationEvaluator.qualifying(assessed, subscription.settings),
            repository.getLedger(subscription.id),
        )
        val digest = candidates.takeIf { it.isNotEmpty() }?.let { buildDigest(subscription, it, now) }
        val nextDueAt = NotificationSchedule.nextDueAt(subscription.settings.weekdays, subscription.settings.hour, now)
        val scheduled = repository.scheduleDigest(
            subscriptionId = subscription.id,
            expectedChangedAt = subscription.changedAt,
            expectedNextDueAt = subscription.nextDueAt!!,
            nextDueAt = nextDueAt,
            periodEnd = now,
            digest = digest,
        )
        if (scheduled && digest != null) {
            logger.info("Scheduled digest ${digest.id} with ${candidates.size} items for subscription ${subscription.id}")
        }
    }

    suspend fun sendDueDigests() {
        repeat(SEND_BATCH_SIZE) {
            val now = clock()
            val digest = repository.claimDueDigest(now, now.plus(LEASE)) ?: return
            guarded("send digest ${digest.id}") { sendDigest(digest, now) }
        }
    }

    private suspend fun sendDigest(digest: DueDigest, now: Instant) {
        if (now.isAfter(digest.createdAt.plus(MAX_DELIVERY_WINDOW))) {
            logger.warn("Digest ${digest.id} expired before it could be delivered")
            repository.markDigestFailed(digest.id, "Delivery window expired", now, destinationRejected = false)
            return
        }
        val result = withTimeoutOrNull(SEND_TIMEOUT.toMillis()) { notifierClient.sendDigest(digest.request) }
            ?: NotifierResult.Failure(status = null, type = "timeout", detail = "Notifier call timed out")
        when (result) {
            is NotifierResult.Success -> {
                val ref = result.value.messageRef
                repository.markDigestSent(digest.id, ref.channelId, ref.ts, clock())
                logger.info("Delivered digest ${digest.id} (alreadyDelivered=${result.value.alreadyDelivered})")
            }
            is NotifierResult.Failure -> handleFailure(digest, result)
        }
    }

    private suspend fun handleFailure(digest: DueDigest, failure: NotifierResult.Failure) {
        val now = clock()
        if (failure.destinationRejected || failure.invalidRequest) {
            logger.warn("Digest ${digest.id} rejected permanently: ${failure.summary}")
            repository.markDigestFailed(digest.id, failure.summary, now, failure.destinationRejected)
            return
        }
        val delay = failure.retryAfter?.takeIf { failure.rateLimited } ?: backoff(digest.attempts)
        val nextAttemptAt = now.plus(delay)
        if (nextAttemptAt.isAfter(digest.createdAt.plus(MAX_DELIVERY_WINDOW))) {
            logger.warn("Digest ${digest.id} gave up after ${digest.attempts} attempts: ${failure.summary}")
            repository.markDigestFailed(digest.id, failure.summary, now, destinationRejected = false)
        } else {
            logger.info("Digest ${digest.id} attempt ${digest.attempts} failed (${failure.summary}), retrying at $nextAttemptAt")
            repository.markDigestRetry(digest.id, nextAttemptAt, failure.summary)
        }
    }

    private suspend fun purgeIfDue() {
        val now = clock()
        if (Duration.between(lastPurgeAt, now) < Duration.ofHours(1)) return
        lastPurgeAt = now
        guarded("purge digests") {
            val purged = repository.purgeCompletedDigestsBefore(now.minus(DIGEST_RETENTION))
            if (purged > 0) logger.info("Purged $purged old notification digests")
        }
    }

    private fun buildDigest(subscription: NotificationSubscription, candidates: List<DigestCandidate>, now: Instant): NewDigest {
        val id = UUID.randomUUID()
        val sorted = candidates.sortedWith(
            compareBy<DigestCandidate> { it.vulnerability.band!!.ordinal }.thenByDescending { it.vulnerability.riskScore }
        )
        val baseUrl = tptUrl.trimEnd('/')
        val request = NotifierDigestRequest(
            deliveryId = id.toString(),
            destination = NotifierDestination(channelId = subscription.settings.channelId),
            team = subscription.teamSlug,
            period = NotifierPeriod(
                from = (subscription.lastDigestAt ?: subscription.changedAt).toString(),
                to = now.toString(),
            ),
            tptUrl = baseUrl,
            items = sorted.take(MAX_DIGEST_ITEMS).map { (vuln, reason) ->
                val candidate = vuln.candidate
                NotifierDigestItem(
                    workload = candidate.appName,
                    environment = candidate.environment ?: "unknown",
                    cveId = candidate.key.cveId,
                    packageName = candidate.packageName,
                    riskScore = vuln.riskScore,
                    band = vuln.band!!.name,
                    reason = reason.name,
                    url = "$baseUrl/${candidate.key.appNaisId.encodeURLPathPart()}/${candidate.key.cveId.encodeURLPathPart()}",
                )
            },
            totalCount = sorted.size,
        )
        return NewDigest(id, request, sorted.mapNotNull { it.vulnerability.ledgerEntry })
    }

    private suspend fun guarded(operation: String, block: suspend () -> Unit) {
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.error("Failed to $operation", e)
        }
    }
}
