package no.nav.tpt.domain.notification

import kotlinx.serialization.Serializable
import java.time.DayOfWeek
import java.time.Instant
import java.util.UUID

enum class RiskBand {
    IMMEDIATELY, PRIORITIZE;

    fun atLeast(threshold: RiskBand): Boolean = ordinal <= threshold.ordinal
}

enum class Weekday {
    MONDAY, TUESDAY, WEDNESDAY, THURSDAY, FRIDAY, SATURDAY, SUNDAY;

    fun toDayOfWeek(): DayOfWeek = DayOfWeek.valueOf(name)

    companion object {
        fun from(day: DayOfWeek): Weekday = valueOf(day.name)
    }
}

enum class NotificationReason { NEW, REAPPEARED, ESCALATED }

enum class DestinationStatus { OK, BROKEN }

enum class DigestStatus { PENDING, SENT, FAILED }

data class SubscriptionSettings(
    val name: String,
    val enabled: Boolean,
    val threshold: RiskBand,
    val channelId: String,
    val workloads: Set<String>,
    val environments: Set<String>,
    val weekdays: Set<DayOfWeek>,
    val hour: Int,
)

data class NotificationSubscription(
    val id: UUID,
    val teamSlug: String,
    val settings: SubscriptionSettings,
    val channelName: String?,
    val destinationStatus: DestinationStatus,
    val destinationError: String?,
    val baselinePending: Boolean,
    val nextDueAt: Instant?,
    val lastDigestAt: Instant?,
    val changedBy: String,
    val changedAt: Instant,
)

data class LedgerKey(val appNaisId: String, val cveId: String, val packageName: String)

data class LedgerEntry(val key: LedgerKey, val band: RiskBand, val activePeriodStart: Instant)

data class DigestDelivery(
    val status: DigestStatus,
    val at: Instant,
    val error: String?,
)

@Serializable
data class NotificationSubscriptionRequest(
    val name: String,
    val enabled: Boolean = true,
    val threshold: RiskBand,
    val channelId: String,
    val workloads: List<String> = emptyList(),
    val environments: List<String> = emptyList(),
    val weekdays: List<Weekday>,
    val hour: Int,
)

@Serializable
data class NotificationSubscriptionsResponse(
    val teamSlug: String,
    val canEdit: Boolean,
    val subscriptions: List<NotificationSubscriptionDto>,
)

@Serializable
data class NotificationSubscriptionDto(
    val id: String,
    val name: String,
    val enabled: Boolean,
    val threshold: RiskBand,
    val channelId: String,
    val channelName: String?,
    val workloads: List<String>,
    val environments: List<String>,
    val weekdays: List<Weekday>,
    val hour: Int,
    val timezone: String,
    val destinationStatus: DestinationStatus,
    val destinationError: String?,
    val nextDueAt: String?,
    val lastDelivery: NotificationDeliveryDto?,
    val changedBy: String,
    val changedAt: String,
)

@Serializable
data class NotificationDeliveryDto(
    val status: DigestStatus,
    val at: String,
    val error: String?,
)
