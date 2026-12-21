package no.nav.tpt.infrastructure.nais

import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.client.request.HttpRequestData
import io.ktor.http.*
import io.ktor.http.content.TextContent
import io.ktor.serialization.kotlinx.json.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import no.nav.tpt.domain.securitystatus.WorkloadFact
import no.nav.tpt.domain.securitystatus.WorkloadRepository
import no.nav.tpt.domain.securitystatus.WorkloadSnapshot
import no.nav.tpt.domain.vulnerability.VulnerabilityTrackingData
import no.nav.tpt.infrastructure.vulnerability.MockVulnerabilityRepository
import no.nav.tpt.infrastructure.vulnerability.VulnerabilityTeamSyncService
import no.nav.tpt.plugins.NaisApiException
import java.io.File
import java.io.IOException
import java.time.Instant
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.test.*

class NaisApiClientActivityPaginationTest {
    private val json = Json { explicitNulls = false; ignoreUnknownKeys = true }
    private val newer = "2026-11-20T05:53:49.325507Z"
    private val older = "2026-11-19T13:04:15Z"

    companion object {
        private val tokenFile = File.createTempFile("nais-activity-token", null).apply {
            writeText("test-token")
            deleteOnExit()
        }
    }

    private fun activity(
        type: String,
        at: String = newer,
        repository: String? = null,
        image: Boolean = false,
    ) = GraphQLTypes.Activity(
        type, at, repository?.let { GraphQLTypes.GitHubActorClaims(it) },
        applicationUpdate = if (type == "ApplicationUpdatedActivityLogEntry") {
            GraphQLTypes.ActivityUpdate(listOf(GraphQLTypes.ChangedField(if (image) "spec.image" else "spec.env")))
        } else null,
        jobUpdate = if (type == "JobUpdatedActivityLogEntry") {
            GraphQLTypes.ActivityUpdate(listOf(GraphQLTypes.ChangedField(if (image) "spec.image" else "spec.schedule")))
        } else null,
    )

    private fun page(
        nodes: List<GraphQLTypes.Activity> = emptyList(),
        cursor: String? = null,
        hasNext: Boolean = false,
    ) = GraphQLTypes.ActivityLog(GraphQLTypes.PageInfo(hasNext, cursor), nodes)

    private fun workload(
        id: String = "app-1",
        environment: String = "prod-gcp",
        activity: GraphQLTypes.ActivityLog = page(cursor = "a1", hasNext = true),
        legacy: GraphQLTypes.Deployment? = null,
        scanned: Boolean = true,
    ) = GraphQLTypes.WorkloadNode(
        id, "same-name",
        deployments = GraphQLTypes.Deployments(listOfNotNull(legacy)),
        teamEnvironment = GraphQLTypes.TeamEnvironment(GraphQLTypes.Environment(environment)),
        activityLog = activity,
        image = null,
        vulnerabilityCoverage = GraphQLTypes.VulnerabilityCoverage(if (scanned) "SCANNED" else "NO_SBOM"),
        vulnerabilities = GraphQLTypes.Vulnerabilities(GraphQLTypes.PageInfo(false, null), emptyList()),
    )

    private fun initial(connection: String, nodes: List<GraphQLTypes.WorkloadNode>) =
        """{"data":{"team":{"slug":"team","$connection":{
          "pageInfo":{"hasNextPage":false,"endCursor":null},"nodes":${json.encodeToString(nodes)}
        }}}}"""

    private fun continuation(node: GraphQLTypes.WorkloadNode, page: GraphQLTypes.ActivityLog) =
        WorkloadActivityResponse.Workload(node.id, page)

    private fun response(node: WorkloadActivityResponse.Workload?) =
        json.encodeToString(WorkloadActivityResponse(WorkloadActivityResponse.Data(node)))

    private fun client(engine: MockEngine) = HttpClient(engine) {
        install(ContentNegotiation) { json(json) }
    }

    private fun MockRequestHandleScope.ok(content: String) =
        respond(content, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))

    private fun requestBody(request: HttpRequestData) =
        json.parseToJsonElement((request.body as TextContent).text).jsonObject

    @Test
    fun `should independently paginate metadata for same-name workloads across environments and types`() = runTest {
        listOf("applications" to "Application", "jobs" to "Job").forEach { (connection, type) ->
            val eventType = "${type}UpdatedActivityLogEntry"
            val nodes = listOf(
                workload("$type-prod", activity = page(listOf(activity(eventType, image = true)), "a1", true)),
                workload("$type-dev", "dev-gcp", scanned = false,
                    activity = page(listOf(activity(eventType, repository = "navikt/dev")), "a1", true)),
            )
            val requests = ConcurrentLinkedQueue<Pair<String, String>>()
            val engine = MockEngine { request ->
                val body = requestBody(request)
                val query = body.getValue("query").jsonPrimitive.content
                val variables = body.getValue("variables").jsonObject
                when (query) {
                    APP_VULNERABILITIES_FOR_TEAM_QUERY, JOB_VULNERABILITIES_FOR_TEAM_QUERY -> {
                        assertTrue("teamEnvironment { environment { name } }" in query)
                        assertTrue(Regex("activityLog\\(\\s+first: 50").containsMatchIn(query))
                        assertTrue("deployments(first: 1)" in query)
                        val requestedConnection = if (query == APP_VULNERABILITIES_FOR_TEAM_QUERY) {
                            "applications"
                        } else {
                            "jobs"
                        }
                        ok(initial(requestedConnection, if (requestedConnection == connection) nodes else emptyList()))
                    }
                    WORKLOAD_ACTIVITY_QUERY -> {
                        val id = variables.getValue("workloadId").jsonPrimitive.content
                        val cursor = variables.getValue("activityAfter").jsonPrimitive.content
                        assertEquals("a1", cursor)
                        assertEquals(
                            listOf("DEPLOYMENT", if (type == "Application") "APPLICATION_UPDATED" else "JOB_UPDATED",
                                "GENERIC_KUBERNETES_RESOURCE_CREATED"),
                            variables.getValue("activityTypes").jsonArray.map { it.jsonPrimitive.content },
                        )
                        assertTrue("first: 50" in query)
                        assertFalse(Regex("\\b(actor|runID|oldValue|newValue|triggerURL)\\b").containsMatchIn(query))
                        requests.add(id to cursor)
                        val node = nodes.single { it.id == id }
                        val entry = if (id.endsWith("prod")) {
                            activity(eventType, older, "navikt/prod")
                        } else {
                            activity("${type}CreatedActivityLogEntry", older)
                        }
                        ok(response(continuation(node, page(listOf(entry), "unused", true))))
                    }
                    else -> error("Unexpected query")
                }
            }
            client(engine).use { http ->
                val result = NaisApiClient(http, "https://api.nais.io", tokenFile.absolutePath)
                    .getVulnerabilitiesForTeam("team").teams.single().workloads.associateBy { it.id }
                assertEquals(nodes.map { it.id to "a1" }.toSet(), requests.toSet())
                assertEquals(newer, result.getValue("$type-prod").createdAt)
                assertEquals("navikt/prod", result.getValue("$type-prod").repository)
                assertEquals("prod-gcp", result.getValue("$type-prod").environment)
                assertEquals(older, result.getValue("$type-dev").createdAt)
                assertEquals("navikt/dev", result.getValue("$type-dev").repository)
                assertEquals("dev-gcp", result.getValue("$type-dev").environment)
                assertFalse(result.getValue("$type-dev").vulnerabilityScanComplete)
            }
        }
    }

    @Test
    fun `should avoid continuation when both candidates or usable legacy boundaries settle the lookup`() = runTest {
        val nodes = listOf(
            workload("both", activity = page(listOf(
                activity("ApplicationUpdatedActivityLogEntry", repository = "navikt/both", image = true)
            ), hasNext = true)),
            workload("legacy", legacy = GraphQLTypes.Deployment("navikt/legacy", newer),
                activity = page(listOf(activity("ApplicationUpdatedActivityLogEntry", at = newer)), hasNext = true)),
        )
        val engine = MockEngine { request ->
            when (requestBody(request).getValue("query").jsonPrimitive.content) {
                APP_VULNERABILITIES_FOR_TEAM_QUERY -> ok(initial("applications", nodes))
                JOB_VULNERABILITIES_FOR_TEAM_QUERY -> ok(initial("jobs", emptyList()))
                else -> error("Continuation is unnecessary even with hasNextPage true and no cursor")
            }
        }
        client(engine).use { http ->
            val result = NaisApiClient(http, "https://api.nais.io", tokenFile.absolutePath)
                .getVulnerabilitiesForTeam("team").teams.single().workloads
            assertEquals(listOf("navikt/both", "navikt/legacy"), result.map { it.repository })
        }
    }

    @Test
    fun `should paginate until exhaustion without imposing a history cap`() = runTest {
        val node = workload()
        val cursors = mutableListOf<String>()
        val engine = MockEngine { request ->
            val body = requestBody(request)
            when (body.getValue("query").jsonPrimitive.content) {
                APP_VULNERABILITIES_FOR_TEAM_QUERY -> ok(initial("applications", listOf(node)))
                JOB_VULNERABILITIES_FOR_TEAM_QUERY -> ok(initial("jobs", emptyList()))
                else -> {
                    val cursor = body.getValue("variables").jsonObject.getValue("activityAfter").jsonPrimitive.content
                    cursors.add(cursor)
                    val index = cursor.removePrefix("a").toInt()
                    val entries = List(50) { activity("ApplicationUpdatedActivityLogEntry") }
                    ok(response(continuation(node,
                        page(entries, "a${index + 1}", hasNext = index < 12))))
                }
            }
        }
        client(engine).use { http ->
            val result = NaisApiClient(http, "https://api.nais.io", tokenFile.absolutePath)
                .getVulnerabilitiesForTeam("team").teams.single().workloads.single()
            assertNull(result.createdAt)
            assertNull(result.repository)
            assertEquals((1..12).map { "a$it" }, cursors)
        }
    }

    @Test
    fun `should reject invalid initial metadata and missing required initial cursors`() = runTest {
        val cases = listOf(
            workload(activity = page(hasNext = true)),
            workload(activity = page(cursor = " ", hasNext = true)),
            workload(legacy = GraphQLTypes.Deployment("navikt/legacy", "invalid")),
            workload(activity = page(listOf(
                activity("ApplicationUpdatedActivityLogEntry", at = "invalid", image = true)))),
        )
        cases.forEach { node ->
            var requests = 0
            val engine = MockEngine {
                requests++
                ok(initial("applications", listOf(node)))
            }
            client(engine).use { http ->
                assertFailsWith<NaisApiException> {
                    NaisApiClient(http, "https://api.nais.io", tokenFile.absolutePath)
                        .getVulnerabilitiesForTeam("team")
                }
                assertEquals(1, requests)
            }
        }
    }

    @Test
    fun `should fail required activity pages before any sync data writes`() = runTest {
        val node = workload(legacy = GraphQLTypes.Deployment("navikt/legacy", older))
        val valid = continuation(node, page())
        val failures = listOf(
            "HTTP" to null,
            "transport" to null,
            "GraphQL" to """{"errors":[{"message":"failed"}],"data":null}""",
            "missing data" to """{}""",
            "missing node" to response(null),
            "wrong id" to response(valid.copy(id = "other")),
            "missing activity" to response(valid.copy(activityLog = null)),
            "missing cursor" to response(valid.copy(activityLog = page(hasNext = true))),
            "blank cursor" to response(valid.copy(activityLog = page(cursor = " ", hasNext = true))),
            "repeated cursor" to response(valid.copy(activityLog = page(cursor = "a1", hasNext = true))),
            "missing changed fields" to response(valid.copy(activityLog = page(listOf(
                activity("ApplicationUpdatedActivityLogEntry").copy(applicationUpdate = null))))),
            "malformed timestamp" to response(valid.copy(activityLog = page(listOf(
                activity("ApplicationUpdatedActivityLogEntry", at = "invalid", image = true))))),
        )
        failures.forEach { (failure, content) ->
            val engine = MockEngine { request ->
                when (requestBody(request).getValue("query").jsonPrimitive.content) {
                    APP_VULNERABILITIES_FOR_TEAM_QUERY -> ok(initial("applications", listOf(node)))
                    WORKLOAD_ACTIVITY_QUERY -> when (failure) {
                        "HTTP" -> respond("", HttpStatusCode.InternalServerError)
                        "transport" -> throw IOException("connection failed")
                        else -> ok(requireNotNull(content))
                    }
                    else -> error("Fetch should fail before reaching jobs")
                }
            }
            client(engine).use { http ->
                val writes = mutableListOf<String>()
                val repository = object : no.nav.tpt.domain.vulnerability.VulnerabilityRepository
                    by MockVulnerabilityRepository() {
                    override suspend fun batchUpsertVulnerabilities(
                        vulnerabilities: List<VulnerabilityTrackingData>,
                    ): Int {
                        writes.add("upsert")
                        return 0
                    }
                    override suspend fun resolveStaleDataForTeam(
                        teamSlug: String, syncTime: Instant, preservedAppNaisIds: Collection<String>,
                    ): Int { writes.add("resolve"); return 0 }
                    override suspend fun purgeResolvedBefore(teamSlug: String, resolvedBefore: Instant): Int {
                        writes.add("purge")
                        return 0
                    }
                }
                val workloads = object : WorkloadRepository {
                    override suspend fun syncTeamWorkloads(
                        teamSlug: String, workloads: List<WorkloadSnapshot>, syncTime: Instant,
                    ) { writes.add("workloads") }
                    override suspend fun getWorkloadFactsForTeams(teamSlugs: List<String>): List<WorkloadFact> =
                        emptyList()
                }
                val service = VulnerabilityTeamSyncService(
                    NaisApiClient(http, "https://api.nais.io", tokenFile.absolutePath), repository,
                    workloadRepository = workloads,
                )
                assertFailsWith<NaisApiException>(failure) { service.syncTeams(listOf("team")) }
                assertEquals(emptyList(), writes, failure)
            }
        }
    }

    @Test
    fun `should use the four-workload concurrency limit for activity pagination`() = runTest {
        var active = 0
        var peak = 0
        val nodes = (1..8).map { workload("app-$it", scanned = false) }
        val engine = MockEngine(MockEngineConfig().apply {
            dispatcher = StandardTestDispatcher(testScheduler)
            addHandler { request ->
                val body = requestBody(request)
                when (body.getValue("query").jsonPrimitive.content) {
                    APP_VULNERABILITIES_FOR_TEAM_QUERY -> ok(initial("applications", nodes))
                    JOB_VULNERABILITIES_FOR_TEAM_QUERY -> ok(initial("jobs", emptyList()))
                    else -> {
                        val id = body.getValue("variables").jsonObject.getValue("workloadId").jsonPrimitive.content
                        active++
                        peak = maxOf(peak, active)
                        delay(100)
                        active--
                        ok(response(continuation(nodes.single { it.id == id }, page())))
                    }
                }
            }
        })
        client(engine).use { http ->
            assertEquals(8, NaisApiClient(http, "https://api.nais.io", tokenFile.absolutePath)
                .getVulnerabilitiesForTeam("team").teams.single().workloads.size)
            assertEquals(4, peak)
        }
    }
}
