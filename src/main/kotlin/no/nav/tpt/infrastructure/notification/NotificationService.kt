package no.nav.tpt.infrastructure.notification

import no.nav.tpt.domain.notification.DestinationStatus
import no.nav.tpt.domain.notification.DigestDelivery
import no.nav.tpt.domain.notification.NotificationDeliveryDto
import no.nav.tpt.domain.notification.NotificationSubscription
import no.nav.tpt.domain.notification.NotificationSubscriptionDto
import no.nav.tpt.domain.notification.NotificationSubscriptionRequest
import no.nav.tpt.domain.notification.NotificationSubscriptionsResponse
import no.nav.tpt.domain.notification.SubscriptionSettings
import no.nav.tpt.domain.notification.Weekday
import no.nav.tpt.domain.user.AdminAuthorizationService
import no.nav.tpt.domain.user.UserContextService
import no.nav.tpt.infrastructure.nais.NaisApiService
import no.nav.tpt.plugins.BadRequestException
import no.nav.tpt.plugins.ConflictException
import no.nav.tpt.plugins.ForbiddenException
import no.nav.tpt.plugins.NotFoundException
import no.nav.tpt.plugins.ServiceUnavailableException
import no.nav.tpt.plugins.UnprocessableEntityException
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

class NotificationService(
    private val repository: NotificationRepository,
    private val evaluator: NotificationEvaluator,
    private val notifierClient: NotifierClient,
    private val naisApiService: NaisApiService,
    private val userContextService: UserContextService,
    private val adminAuthorizationService: AdminAuthorizationService,
    private val clock: () -> Instant = Instant::now,
) {
    private val logger = LoggerFactory.getLogger(NotificationService::class.java)

    companion object {
        const val MAX_SUBSCRIPTIONS_PER_TEAM = 10
        private const val MAX_WORKLOADS = 100
        private const val MAX_ENVIRONMENTS = 20
        private val TEAM_SLUG = Regex("^[a-z0-9][a-z0-9-]{0,99}$")
        private val SLACK_CHANNEL_ID = Regex("^[CG][A-Z0-9]{8,20}$")
    }

    suspend fun list(email: String, groups: List<String>, teamSlug: String): NotificationSubscriptionsResponse {
        validateTeamSlug(teamSlug)
        val canEdit = canEdit(email, groups, teamSlug)
        if (!canEdit && teamSlug !in userContextService.getUserContext(email, groups).teams) {
            throw ForbiddenException("No access to team $teamSlug")
        }
        val subscriptions = repository.listSubscriptions(teamSlug)
        val deliveries = repository.latestDeliveries(subscriptions.map { it.id })
        return NotificationSubscriptionsResponse(
            teamSlug = teamSlug,
            canEdit = canEdit,
            subscriptions = subscriptions.map { it.toDto(deliveries[it.id]) },
        )
    }

    suspend fun create(
        email: String,
        groups: List<String>,
        teamSlug: String,
        request: NotificationSubscriptionRequest,
    ): NotificationSubscriptionDto {
        requireEdit(email, groups, teamSlug)
        if (repository.countSubscriptions(teamSlug) >= MAX_SUBSCRIPTIONS_PER_TEAM) {
            throw subscriptionLimitReached(teamSlug)
        }
        return save(existing = null, id = UUID.randomUUID(), teamSlug = teamSlug, email = email, request = request)
    }

    suspend fun update(
        email: String,
        groups: List<String>,
        teamSlug: String,
        id: UUID,
        request: NotificationSubscriptionRequest,
    ): NotificationSubscriptionDto {
        requireEdit(email, groups, teamSlug)
        val existing = repository.getSubscription(teamSlug, id) ?: throw NotFoundException("Subscription not found")
        return save(existing = existing, id = id, teamSlug = teamSlug, email = email, request = request)
    }

    suspend fun delete(email: String, groups: List<String>, teamSlug: String, id: UUID) {
        requireEdit(email, groups, teamSlug)
        if (!repository.deleteSubscription(teamSlug, id)) throw NotFoundException("Subscription not found")
    }

    suspend fun sendTestMessage(email: String, groups: List<String>, teamSlug: String, id: UUID) {
        requireEdit(email, groups, teamSlug)
        val subscription = repository.getSubscription(teamSlug, id) ?: throw NotFoundException("Subscription not found")
        when (val result = notifierClient.sendTestMessage(subscription.settings.channelId, teamSlug)) {
            is NotifierResult.Success -> if (subscription.destinationStatus != DestinationStatus.OK) {
                repository.setDestinationStatus(id, DestinationStatus.OK, null)
            }
            is NotifierResult.Failure -> {
                if (result.destinationRejected) {
                    repository.setDestinationStatus(id, DestinationStatus.BROKEN, result.summary)
                }
                throw result.toApiException()
            }
        }
    }

    private suspend fun save(
        existing: NotificationSubscription?,
        id: UUID,
        teamSlug: String,
        email: String,
        request: NotificationSubscriptionRequest,
    ): NotificationSubscriptionDto {
        val settings = validate(request)
        val channel = when (val result = notifierClient.validateSlackChannel(settings.channelId)) {
            is NotifierResult.Success -> result.value
            is NotifierResult.Failure -> throw result.toApiException()
        }

        val now = clock()
        val wasEnabled = existing?.settings?.enabled == true
        val scheduleChanged = !wasEnabled || existing.nextDueAt == null ||
            existing.settings.weekdays != settings.weekdays || existing.settings.hour != settings.hour
        val nextDueAt = when {
            !settings.enabled -> null
            scheduleChanged -> NotificationSchedule.nextDueAt(settings.weekdays, settings.hour, now)
            else -> existing.nextDueAt
        }

        val previous = existing?.takeUnless { it.baselinePending }?.settings
        val needsBaseline = settings.enabled && (previous == null || previous.qualificationKey() != settings.qualificationKey())
        val assessed = if (needsBaseline) evaluator.assess(teamSlug) else null
        val syncComplete = assessed != null
        val baseline = assessed?.let { NotificationEvaluator.baseline(it, previous, settings) } ?: emptyList()
        val baselinePending = settings.enabled &&
            ((needsBaseline && !syncComplete) || (!needsBaseline && existing?.baselinePending == true))

        val subscription = NotificationSubscription(
            id = id,
            teamSlug = teamSlug,
            settings = settings,
            channelName = channel.channelName,
            destinationStatus = DestinationStatus.OK,
            destinationError = null,
            baselinePending = baselinePending,
            nextDueAt = nextDueAt,
            lastDigestAt = if (settings.enabled && !wasEnabled) now else existing?.lastDigestAt,
            changedBy = email,
            changedAt = now,
        )
        val saved = repository.saveSubscription(
            subscription = subscription,
            baseline = baseline,
            maxPerTeam = if (existing == null) MAX_SUBSCRIPTIONS_PER_TEAM else null,
            discardPendingDigests = existing != null && existing.settings.deliveryKey() != settings.deliveryKey(),
        )
        if (!saved) throw subscriptionLimitReached(teamSlug)
        logger.info("Saved notification subscription $id for team $teamSlug (baseline ${baseline.size}, pending $baselinePending)")
        return subscription.toDto(repository.latestDeliveries(listOf(id))[id])
    }

    private fun subscriptionLimitReached(teamSlug: String) =
        ConflictException("Team $teamSlug already has $MAX_SUBSCRIPTIONS_PER_TEAM notification subscriptions")

    private suspend fun canEdit(email: String, groups: List<String>, teamSlug: String): Boolean =
        adminAuthorizationService.isAdmin(groups) || teamSlug in naisApiService.getTeamMembershipsForUser(email)

    private suspend fun requireEdit(email: String, groups: List<String>, teamSlug: String) {
        validateTeamSlug(teamSlug)
        if (!canEdit(email, groups, teamSlug)) {
            throw ForbiddenException("Only members of team $teamSlug can change its notifications")
        }
    }

    private fun validateTeamSlug(teamSlug: String) {
        if (!TEAM_SLUG.matches(teamSlug)) throw BadRequestException("Invalid team slug")
    }

    private fun validate(request: NotificationSubscriptionRequest): SubscriptionSettings {
        val name = request.name.trim()
        if (name.isEmpty() || name.length > 100) throw BadRequestException("name must be 1-100 characters")
        val channelId = request.channelId.trim()
        if (!SLACK_CHANNEL_ID.matches(channelId)) throw BadRequestException("channelId must be a Slack channel ID")
        if (request.weekdays.isEmpty()) throw BadRequestException("weekdays must contain at least one day")
        if (request.hour !in 0..23) throw BadRequestException("hour must be between 0 and 23")
        val workloads = normalize(request.workloads, "workloads", MAX_WORKLOADS, 255)
        val environments = normalize(request.environments, "environments", MAX_ENVIRONMENTS, 100)
        return SubscriptionSettings(
            name = name,
            enabled = request.enabled,
            threshold = request.threshold,
            channelId = channelId,
            workloads = workloads,
            environments = environments,
            weekdays = request.weekdays.map(Weekday::toDayOfWeek).toSet(),
            hour = request.hour,
        )
    }

    private fun normalize(values: List<String>, field: String, maxCount: Int, maxLength: Int): Set<String> {
        val normalized = values.map(String::trim).toSet()
        if (normalized.size > maxCount) throw BadRequestException("$field can contain at most $maxCount values")
        if (normalized.any { it.isEmpty() || it.length > maxLength }) {
            throw BadRequestException("$field values must be 1-$maxLength characters")
        }
        return normalized
    }

    private fun SubscriptionSettings.qualificationKey() = listOf(enabled, threshold, workloads, environments)

    private fun SubscriptionSettings.deliveryKey() = qualificationKey() + channelId

    private fun NotifierResult.Failure.toApiException(): Exception = when {
        destinationRejected -> UnprocessableEntityException(
            type = type ?: "destination-rejected",
            message = detail ?: "The Slack channel cannot receive notifications",
        )
        invalidRequest -> BadRequestException(detail ?: "The notifier rejected the request")
        else -> ServiceUnavailableException("The Slack notifier is unavailable, try again later")
    }

    private fun NotificationSubscription.toDto(delivery: DigestDelivery?) = NotificationSubscriptionDto(
        id = id.toString(),
        name = settings.name,
        enabled = settings.enabled,
        threshold = settings.threshold,
        channelId = settings.channelId,
        channelName = channelName,
        workloads = settings.workloads.sorted(),
        environments = settings.environments.sorted(),
        weekdays = settings.weekdays.sorted().map(Weekday::from),
        hour = settings.hour,
        timezone = NotificationSchedule.ZONE.id,
        destinationStatus = destinationStatus,
        destinationError = destinationError,
        nextDueAt = nextDueAt?.toString(),
        lastDelivery = delivery?.let { NotificationDeliveryDto(it.status, it.at.toString(), it.error) },
        changedBy = changedBy,
        changedAt = changedAt.toString(),
    )
}
