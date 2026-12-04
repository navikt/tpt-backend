package no.nav.tpt.infrastructure.nais

import no.nav.tpt.plugins.NaisApiException
import kotlin.test.*

class WorkloadMetadataResolverTest {
    private val older = "2026-11-19T13:04:15Z"
    private val newer = "2026-11-20T05:53:49.325507Z"

    private fun activity(
        type: String = "JobUpdatedActivityLogEntry",
        at: String = newer,
        repository: String? = null,
        fields: List<String> = listOf("spec.image"),
    ) = GraphQLTypes.Activity(
        type, at, repository?.let { GraphQLTypes.GitHubActorClaims(it) },
        applicationUpdate = if (type == "ApplicationUpdatedActivityLogEntry") {
            GraphQLTypes.ActivityUpdate(fields.map { GraphQLTypes.ChangedField(it) })
        } else null,
        jobUpdate = if (type == "JobUpdatedActivityLogEntry") {
            GraphQLTypes.ActivityUpdate(fields.map { GraphQLTypes.ChangedField(it) })
        } else null,
    )

    private fun page(vararg activities: GraphQLTypes.Activity, hasNext: Boolean = false) =
        GraphQLTypes.ActivityLog(GraphQLTypes.PageInfo(hasNext, "cursor"), activities.toList())

    private fun workload(
        legacy: GraphQLTypes.Deployment? = null,
        page: GraphQLTypes.ActivityLog = page(),
    ) = GraphQLTypes.WorkloadNode(
        id = "job-1", name = "cartography-link",
        deployments = GraphQLTypes.Deployments(listOfNotNull(legacy)),
        teamEnvironment = GraphQLTypes.TeamEnvironment(GraphQLTypes.Environment("prod-gcp")),
        activityLog = page,
        image = null,
        vulnerabilityCoverage = GraphQLTypes.VulnerabilityCoverage("SCANNED"),
        vulnerabilities = GraphQLTypes.Vulnerabilities(GraphQLTypes.PageInfo(false, null), emptyList()),
    )

    private fun mapFirstPage(node: GraphQLTypes.WorkloadNode, type: String): WorkloadData =
        mapWorkloadNode(
            node, type,
            WorkloadMetadataResolver(node, type).apply { consume(node.activityLog) }.metadata(),
        )

    private fun resolve(
        legacy: GraphQLTypes.Deployment? = null,
        page: GraphQLTypes.ActivityLog = page(),
        type: String = "job",
    ): WorkloadData = mapFirstPage(workload(legacy, page), type)

    @Test
    fun `should preserve legacy metadata and resolve environment without history`() {
        val legacy = resolve(GraphQLTypes.Deployment("navikt/legacy", older))
        assertEquals(older, legacy.createdAt)
        assertEquals("navikt/legacy", legacy.repository)
        val empty = resolve()
        assertNull(empty.createdAt)
        assertNull(empty.repository)
        assertEquals("prod-gcp", empty.environment)
    }

    @Test
    fun `should only consider repository evidence from the latest legacy deployment`() {
        val node = workload().copy(deployments = GraphQLTypes.Deployments(listOf(
            GraphQLTypes.Deployment(null, newer),
            GraphQLTypes.Deployment("navikt/older-legacy", older),
        )))
        val result = mapFirstPage(node, "job")
        assertEquals(newer, result.createdAt)
        assertNull(result.repository)
    }

    @Test
    fun `should resolve activity-only image updates including the cartography evidence`() {
        val result = resolve(page = page(activity(
            repository = "navikt/appsec-cartography",
            fields = listOf("metadata.finalizers[0]", "spec.image"),
        ), hasNext = true))
        assertEquals(newer, result.createdAt)
        assertEquals("navikt/appsec-cartography", result.repository)
    }

    @Test
    fun `should count application and job creation as initial deployment`() {
        listOf("app" to "ApplicationCreatedActivityLogEntry", "job" to "JobCreatedActivityLogEntry")
            .forEach { (type, eventType) ->
                val result = resolve(page = page(activity(eventType, repository = "navikt/created")), type = type)
                assertEquals(newer, result.createdAt)
                assertEquals("navikt/created", result.repository)
            }
    }

    @Test
    fun `should select newer candidates independently and retain legacy on timestamp ties`() {
        listOf(older to newer, newer to older, newer to newer).forEach { (legacyAt, activityAt) ->
            val result = resolve(
                GraphQLTypes.Deployment("navikt/legacy", legacyAt),
                page(activity(at = activityAt, repository = "navikt/activity")),
            )
            assertEquals(maxOf(legacyAt, activityAt), result.createdAt)
            assertEquals(if (activityAt > legacyAt) "navikt/activity" else "navikt/legacy", result.repository)
        }
        val tied = resolve(
            GraphQLTypes.Deployment("navikt/legacy", "2026-11-20T06:53:49.325507+01:00"),
            page(activity(repository = "navikt/activity"), hasNext = true),
        )
        assertEquals("navikt/legacy", tied.repository)
        assertEquals("2026-11-20T06:53:49.325507+01:00", tied.createdAt)
    }

    @Test
    fun `should use configuration changes for repository but not deployment freshness`() {
        listOf("spec.env", "spec.image.tag", "spec.images[0]", "metadata.finalizers[0]").forEach { field ->
            val result = resolve(
                GraphQLTypes.Deployment("navikt/legacy", older),
                page(activity(repository = "navikt/delivery", fields = listOf(field))),
            )
            assertEquals(older, result.createdAt)
            assertEquals("navikt/delivery", result.repository)
        }
        assertNull(resolve(page = page(activity(fields = listOf("spec.env")))).createdAt)
    }

    @Test
    fun `should keep repository evidence across manual image updates and blank claims`() {
        val result = resolve(page = page(
            activity(repository = " "),
            activity(at = older, repository = "navikt/delivery", fields = listOf("spec.schedule")),
        ))
        assertEquals(newer, result.createdAt)
        assertEquals("navikt/delivery", result.repository)
        val legacy = resolve(GraphQLTypes.Deployment("navikt/legacy", older), page(activity()))
        assertEquals(newer, legacy.createdAt)
        assertEquals("navikt/legacy", legacy.repository)
    }

    @Test
    fun `should use deployment activity only as repository evidence`() {
        val result = resolve(page = page(activity("DeploymentActivityLogEntry", repository = "navikt/delivery")))
        assertNull(result.createdAt)
        assertEquals("navikt/delivery", result.repository)
    }

    @Test
    fun `should continue until both candidates are settled including equal-time page boundaries`() {
        val resolver = WorkloadMetadataResolver(workload(), "job")
        resolver.consume(page(activity(), hasNext = true))
        assertFalse(resolver.settled)
        resolver.consume(page(activity(repository = "navikt/same-time", fields = listOf("spec.env")), hasNext = true))
        assertTrue(resolver.settled)
        assertEquals(newer, resolver.metadata().createdAt)
        assertEquals("navikt/same-time", resolver.metadata().repository)

        val timestampLookup = WorkloadMetadataResolver(workload(), "job")
        timestampLookup.consume(page(activity(repository = "navikt/repo", fields = listOf("spec.env")), hasNext = true))
        assertFalse(timestampLookup.settled)
        timestampLookup.consume(page(activity(at = older), hasNext = true))
        assertTrue(timestampLookup.settled)
        assertEquals(older, timestampLookup.metadata().createdAt)
    }

    @Test
    fun `should stop at usable legacy boundaries but continue if legacy repository is blank`() {
        val legacy = GraphQLTypes.Deployment("navikt/legacy", newer)
        val resolver = WorkloadMetadataResolver(workload(legacy), "job")
        resolver.consume(page(activity(at = newer, fields = listOf("spec.env")), hasNext = true))
        assertTrue(resolver.settled)

        val missingRepository = WorkloadMetadataResolver(workload(legacy.copy(repository = " ")), "job")
        missingRepository.consume(page(activity(at = older), hasNext = true))
        assertFalse(missingRepository.settled)
        missingRepository.consume(page())
        assertTrue(missingRepository.settled)
        assertNull(missingRepository.metadata().repository)
        assertEquals(newer, missingRepository.metadata().createdAt)
    }

    @Test
    fun `should reject malformed metadata timestamps and unordered required history`() {
        assertFailsWith<NaisApiException> { resolve(GraphQLTypes.Deployment("navikt/legacy", "bad")) }
        assertFailsWith<NaisApiException> { resolve(page = page(activity(at = "bad"))) }
        assertFailsWith<NaisApiException> {
            resolve(page = page(activity(at = older, fields = listOf("spec.env")), activity()))
        }
    }

    @Test
    fun `should resolve metadata for unscanned workloads without exposing findings`() {
        val node = workload(page = page(activity(repository = "navikt/repo")))
            .copy(vulnerabilityCoverage = GraphQLTypes.VulnerabilityCoverage("NO_SBOM"))
        val result = mapFirstPage(node, "job")
        assertEquals(newer, result.createdAt)
        assertEquals("navikt/repo", result.repository)
        assertFalse(result.vulnerabilityScanComplete)
        assertTrue(result.vulnerabilities.isEmpty())
    }
}
