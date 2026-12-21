package no.nav.tpt.infrastructure.notification

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.jetbrains.exposed.v1.core.Table
import org.jetbrains.exposed.v1.core.java.javaUUID
import org.jetbrains.exposed.v1.javatime.CurrentTimestamp
import org.jetbrains.exposed.v1.javatime.timestamp
import org.jetbrains.exposed.v1.json.jsonb

object NotificationSubscriptionsTable : Table("notification_subscriptions") {
    val id = javaUUID("id")
    val teamSlug = varchar("team_slug", 100)
    val name = varchar("name", 100)
    val enabled = bool("enabled")
    val threshold = varchar("threshold", 20)
    val channelId = varchar("channel_id", 50)
    val channelName = varchar("channel_name", 255).nullable()
    val workloads = jsonb<List<String>>("workloads", Json.Default)
    val environments = jsonb<List<String>>("environments", Json.Default)
    val weekdays = jsonb<List<String>>("weekdays", Json.Default)
    val hour = short("hour")
    val destinationStatus = varchar("destination_status", 20)
    val destinationError = varchar("destination_error", 100).nullable()
    val baselinePending = bool("baseline_pending")
    val nextDueAt = timestamp("next_due_at").nullable()
    val lastDigestAt = timestamp("last_digest_at").nullable()
    val changedBy = varchar("changed_by", 255)
    val changedAt = timestamp("changed_at")
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
    val updatedAt = timestamp("updated_at").defaultExpression(CurrentTimestamp)

    override val primaryKey = PrimaryKey(id)
}

object NotificationLedgerTable : Table("notification_ledger") {
    val subscriptionId = javaUUID("subscription_id").references(NotificationSubscriptionsTable.id)
    val appNaisId = varchar("app_nais_id", 255)
    val cveId = varchar("cve_id", 50)
    val packageName = varchar("package_name", 255)
    val band = varchar("band", 20)
    val activePeriodStart = timestamp("active_period_start")
    val digestId = javaUUID("digest_id").nullable()
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
    val updatedAt = timestamp("updated_at").defaultExpression(CurrentTimestamp)

    override val primaryKey = PrimaryKey(subscriptionId, appNaisId, cveId, packageName)
}

object NotificationDigestsTable : Table("notification_digests") {
    val id = javaUUID("id")
    val subscriptionId = javaUUID("subscription_id").references(NotificationSubscriptionsTable.id)
    val teamSlug = varchar("team_slug", 100)
    val status = varchar("status", 20)
    val request = jsonb<NotifierDigestRequest>("request", Json.Default)
    val items = jsonb<List<StoredLedgerEntry>>("items", Json.Default)
    val attempts = integer("attempts")
    val nextAttemptAt = timestamp("next_attempt_at")
    val lockedUntil = timestamp("locked_until").nullable()
    val lastError = varchar("last_error", 255).nullable()
    val messageChannelId = varchar("message_channel_id", 50).nullable()
    val messageTs = varchar("message_ts", 50).nullable()
    val completedAt = timestamp("completed_at").nullable()
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
    val updatedAt = timestamp("updated_at").defaultExpression(CurrentTimestamp)

    override val primaryKey = PrimaryKey(id)
}

@Serializable
data class StoredLedgerEntry(
    val appNaisId: String,
    val cveId: String,
    val packageName: String,
    val band: String,
    val activePeriodStart: String,
)
