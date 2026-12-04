package no.nav.tpt.infrastructure.nais

import no.nav.tpt.plugins.NaisApiException
import java.time.Instant
import java.time.format.DateTimeParseException

internal class WorkloadMetadataResolver(
    private val workload: GraphQLTypes.WorkloadNode,
    private val workloadType: String,
) {
    private val legacy = workload.deployments.nodes.firstOrNull()
    private val legacyTimestamp = legacy?.createdAt?.let { parseTimestamp(it) }
    private var deploymentAt = legacy?.createdAt
    private var repository = legacy?.repository?.takeIf { it.isNotBlank() }
    private var deploymentSettled = false
    private var repositorySettled = false
    private var previousTimestamp: Instant? = null
    private val updateType = if (workloadType == "app") {
        "ApplicationUpdatedActivityLogEntry"
    } else {
        "JobUpdatedActivityLogEntry"
    }
    private val creationType = if (workloadType == "app") {
        "ApplicationCreatedActivityLogEntry"
    } else {
        "JobCreatedActivityLogEntry"
    }

    val settled: Boolean get() = deploymentSettled && repositorySettled

    fun consume(page: GraphQLTypes.ActivityLog) {
        for (entry in page.nodes) {
            val timestamp = parseTimestamp(entry.createdAt)
            if (previousTimestamp?.let { timestamp.isAfter(it) } == true) {
                throw NaisApiException("Activity history out of order for workload ${workload.id}")
            }
            previousTimestamp = timestamp

            if (legacyTimestamp != null && !timestamp.isAfter(legacyTimestamp)) {
                deploymentSettled = true
                if (repository != null) repositorySettled = true
            }
            if (entry.type == updateType && entry.changedFields == null) {
                throw NaisApiException("Missing changed fields for workload ${workload.id}")
            }
            val imageUpdate = entry.type == updateType && entry.changedFields.orEmpty().any { it.field == "spec.image" }
            if (!deploymentSettled && (imageUpdate || entry.type == creationType)) {
                deploymentAt = entry.createdAt
                deploymentSettled = true
            }
            val activityRepository = entry.gitHubActorClaims?.repository?.takeIf { it.isNotBlank() }
            if (!repositorySettled && activityRepository != null) {
                repository = activityRepository
                repositorySettled = true
            }
            if (settled) break
        }
        if (!page.pageInfo.hasNextPage) {
            deploymentSettled = true
            repositorySettled = true
        }
    }

    fun metadata() = Metadata(deploymentAt, repository)

    private fun parseTimestamp(value: String): Instant =
        try {
            Instant.parse(value)
        } catch (e: DateTimeParseException) {
            throw NaisApiException("Malformed metadata timestamp for workload ${workload.id}", e)
        }

    data class Metadata(val createdAt: String?, val repository: String?)
}
