package no.nav.tpt.infrastructure.nais

import io.ktor.client.*
import io.ktor.client.call.*
import io.ktor.client.request.*
import io.ktor.http.*
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import no.nav.tpt.plugins.NaisApiException
import org.slf4j.LoggerFactory
import java.io.File
import java.io.IOException

class NaisApiClient(
    private val httpClient: HttpClient,
    private val apiUrl: String,
    private val tokenFilePath: String,
) : NaisApiService {
    private val logger = LoggerFactory.getLogger(NaisApiClient::class.java)
    private val paginationSemaphore = Semaphore(4)

    private data class PaginatedPage<T>(val items: List<T>, val hasNext: Boolean, val endCursor: String?)

    private fun readToken(): String =
        try {
            File(tokenFilePath).readText(Charsets.UTF_8)
        } catch (e: IOException) {
            logger.error("Failed to read NAIS service account token from $tokenFilePath", e)
            throw e
        }

    private suspend inline fun <reified Req, reified Res, Item> paginate(
        crossinline buildRequest: (cursor: String?) -> Req,
        crossinline extractPage: (Res) -> PaginatedPage<Item>?,
    ): List<Item> {
        val allItems = mutableListOf<Item>()
        var cursor: String? = null
        var hasNext = true

        while (hasNext) {
            val request = buildRequest(cursor)
            val httpResponse = try {
                httpClient.post(apiUrl) {
                    contentType(ContentType.Application.Json)
                    bearerAuth(readToken())
                    setBody(request)
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                throw NaisApiException("HTTP transport error calling Nais API", e)
            }

            if (!httpResponse.status.isSuccess()) {
                throw NaisApiException("HTTP ${httpResponse.status.value}: ${httpResponse.status.description}")
            }

            val response: Res = httpResponse.body()
            val page = extractPage(response)
                ?: throw NaisApiException("No data returned from Nais API")

            allItems.addAll(page.items)
            hasNext = page.hasNext
            cursor = page.endCursor
        }

        return allItems
    }

    override suspend fun getAllTeams(): List<TeamInfo> {
        val nodes = paginate<TeamInformationRequest, TeamInformationResponse, TeamInformationResponse.TeamNode>(
            buildRequest = { cursor ->
                TeamInformationRequest(
                    query = TEAM_INFORMATION_QUERY,
                    variables = TeamInformationRequest.Variables(teamFirst = 200, teamAfter = cursor)
                )
            },
            extractPage = { response ->
                if (!response.errors.isNullOrEmpty()) {
                    throw NaisApiException(
                        "GraphQL errors fetching teams: ${response.errors.joinToString { "${it.message} at ${it.path}" }}"
                    )
                }
                val teams = response.data?.teams ?: return@paginate null
                PaginatedPage(
                    items = teams.nodes,
                    hasNext = teams.pageInfo.hasNextPage,
                    endCursor = teams.pageInfo.endCursor
                )
            }
        )
        return nodes.map { TeamInfo(it.slug, it.slackChannel) }
    }

    override suspend fun getVulnerabilitiesForTeam(teamSlug: String): UserVulnerabilitiesData {
        val appWorkloads = fetchTeamWorkloads(teamSlug, APP_VULNERABILITIES_FOR_TEAM_QUERY, "applications")
        val jobWorkloads = fetchTeamWorkloads(teamSlug, JOB_VULNERABILITIES_FOR_TEAM_QUERY, "jobs")
        return UserVulnerabilitiesData(listOf(TeamVulnerabilitiesData(teamSlug, appWorkloads + jobWorkloads)))
    }

    private suspend fun fetchTeamWorkloads(
        teamSlug: String,
        query: String,
        workloadType: String,
    ): List<WorkloadData> {
        val workloads = paginate<TeamWorkloadVulnerabilitiesRequest, TeamWorkloadVulnerabilitiesResponse, GraphQLTypes.WorkloadNode>(
            buildRequest = { cursor ->
                TeamWorkloadVulnerabilitiesRequest(
                    query = query,
                    variables = TeamWorkloadVulnerabilitiesRequest.Variables(
                        team = teamSlug,
                        workloadFirst = 50,
                        workloadAfter = cursor,
                        vulnFirst = 50
                    )
                )
            },
            extractPage = { response ->
                if (!response.errors.isNullOrEmpty()) {
                    throw NaisApiException(
                        "GraphQL errors for team $teamSlug $workloadType: ${response.errors.joinToString { "${it.message} at ${it.path}" }}"
                    )
                }
                val team = response.data?.team
                    ?: throw NaisApiException("Team $teamSlug not found or no data returned")
                val connection = when (workloadType) {
                    "applications" -> team.applications
                    "jobs" -> team.jobs
                    else -> null
                } ?: return@paginate PaginatedPage(emptyList(), false, null)
                PaginatedPage(
                    items = connection.nodes,
                    hasNext = connection.pageInfo.hasNextPage,
                    endCursor = connection.pageInfo.endCursor
                )
            }
        )

        return coroutineScope {
            workloads.map { workload ->
                async {
                    paginationSemaphore.withPermit {
                        val type = if (workloadType == "applications") "app" else "job"
                        val metadata = resolveMetadata(workload, type)
                        mapWorkloadNode(paginateVulnerabilities(workload), type, metadata)
                    }
                }
            }.awaitAll()
        }
    }

    private suspend fun resolveMetadata(
        workload: GraphQLTypes.WorkloadNode,
        workloadType: String,
    ): WorkloadMetadataResolver.Metadata {
        val resolver = WorkloadMetadataResolver(workload, workloadType)
        var page = workload.activityLog
        val seenCursors = mutableSetOf<String>()
        while (true) {
            resolver.consume(page)
            if (resolver.settled) return resolver.metadata()
            val cursor = page.pageInfo.endCursor?.takeIf { it.isNotBlank() }
                ?: throw NaisApiException("Missing activity cursor for workload ${workload.id}")
            if (!seenCursors.add(cursor)) {
                throw NaisApiException("Repeated activity cursor for workload ${workload.id}")
            }
            val httpResponse = try {
                httpClient.post(apiUrl) {
                    contentType(ContentType.Application.Json)
                    bearerAuth(readToken())
                    setBody(
                        WorkloadActivityRequest(
                            WORKLOAD_ACTIVITY_QUERY,
                            WorkloadActivityRequest.Variables(
                                workload.id,
                                cursor,
                                listOf(
                                    "DEPLOYMENT",
                                    if (workloadType == "app") "APPLICATION_UPDATED" else "JOB_UPDATED",
                                    "GENERIC_KUBERNETES_RESOURCE_CREATED",
                                ),
                            ),
                        )
                    )
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: IOException) {
                throw NaisApiException("HTTP transport error fetching activity for workload ${workload.id}", e)
            }
            if (!httpResponse.status.isSuccess()) {
                throw NaisApiException("HTTP ${httpResponse.status.value} fetching activity for workload ${workload.id}")
            }
            val response: WorkloadActivityResponse = httpResponse.body()
            if (!response.errors.isNullOrEmpty()) {
                throw NaisApiException(
                    "GraphQL errors fetching activity for workload ${workload.id}: " +
                        response.errors.joinToString { "${it.message} at ${it.path}" }
                )
            }
            val node = response.data?.node?.takeIf { it.id == workload.id }
                ?: throw NaisApiException("Workload ${workload.id} missing from activity page response")
            page = node.activityLog
                ?: throw NaisApiException("Missing activity history for workload ${workload.id}")
        }
    }

    private suspend fun paginateVulnerabilities(
        workload: GraphQLTypes.WorkloadNode,
    ): GraphQLTypes.WorkloadNode {
        if (!isScanned(workload.id, workload.vulnerabilityCoverage)) {
            return workload.withoutFindings(workload.vulnerabilityCoverage)
        }
        val allVulns = workload.vulnerabilities.nodes.toMutableList()
        var vulnCursor = workload.vulnerabilities.pageInfo.endCursor
        var hasMoreVulns = workload.vulnerabilities.pageInfo.hasNextPage

        while (hasMoreVulns) {
            val cursor = vulnCursor
                ?: throw NaisApiException("Missing vulnerability cursor for workload ${workload.id}")
            val httpResponse = try {
                httpClient.post(apiUrl) {
                    contentType(ContentType.Application.Json)
                    bearerAuth(readToken())
                    setBody(
                        WorkloadVulnerabilitiesRequest(
                            query = WORKLOAD_VULNERABILITIES_QUERY,
                            variables = WorkloadVulnerabilitiesRequest.Variables(
                                workloadId = workload.id,
                                vulnAfter = cursor
                            )
                        )
                    )
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                throw NaisApiException("HTTP transport error fetching vulnerabilities for workload ${workload.id}", e)
            }

            if (!httpResponse.status.isSuccess()) {
                throw NaisApiException(
                    "HTTP ${httpResponse.status.value} fetching vulnerabilities for workload ${workload.id}"
                )
            }

            val response: WorkloadVulnerabilitiesResponse = httpResponse.body()
            if (!response.errors.isNullOrEmpty()) {
                throw NaisApiException(
                    "GraphQL errors fetching vulnerabilities for workload ${workload.id}: " +
                        response.errors.joinToString { "${it.message} at ${it.path}" }
                )
            }
            val paginatedWorkload = response.data?.node?.takeIf { it.id == workload.id }
                ?: throw NaisApiException("Workload ${workload.id} missing from vulnerability page response")
            if (!isScanned(workload.id, paginatedWorkload.vulnerabilityCoverage)) {
                return workload.withoutFindings(paginatedWorkload.vulnerabilityCoverage)
            }
            allVulns.addAll(paginatedWorkload.vulnerabilities.nodes)
            hasMoreVulns = paginatedWorkload.vulnerabilities.pageInfo.hasNextPage
            vulnCursor = paginatedWorkload.vulnerabilities.pageInfo.endCursor
        }

        return workload.copy(
            vulnerabilities = GraphQLTypes.Vulnerabilities(
                pageInfo = GraphQLTypes.PageInfo(false, null),
                nodes = allVulns
            )
        )
    }

    private fun isScanned(workloadId: String, coverage: GraphQLTypes.VulnerabilityCoverage): Boolean {
        if (coverage.isScanned) return true
        logger.info("Skipping findings for workload $workloadId with incomplete vulnerability scan: ${coverage.status}")
        return false
    }

    private fun GraphQLTypes.WorkloadNode.withoutFindings(coverage: GraphQLTypes.VulnerabilityCoverage) =
        copy(
            vulnerabilityCoverage = coverage,
            vulnerabilities = GraphQLTypes.Vulnerabilities(GraphQLTypes.PageInfo(false, null), emptyList())
        )

    override suspend fun getTeamMembershipsForUser(email: String): List<String> {
        val response = getTeamMembershipsRaw(email)

        if (!response.errors.isNullOrEmpty()) {
            logger.warn("GraphQL errors for team memberships $email: ${response.errors.joinToString { "${it.message} at ${it.path}" }}")
            return emptyList()
        }

        return response.data
            ?.user
            ?.teams
            ?.nodes
            ?.map { it.team.slug } ?: emptyList()
    }

    private suspend fun getTeamMembershipsRaw(email: String): TeamMembershipsForUserResponse {
        val request = TeamMembershipsForUserRequest(
            query = TEAM_MEMBERSHIPS_FOR_USER_QUERY,
            variables = TeamMembershipsForUserRequest.Variables(email = email)
        )

        return try {
            val response = httpClient.post(apiUrl) {
                contentType(ContentType.Application.Json)
                bearerAuth(readToken())
                setBody(request)
            }

            if (!response.status.isSuccess()) {
                logger.error("Failed to fetch team memberships for user $email: ${response.status}")
                return TeamMembershipsForUserResponse(
                    errors = listOf(
                        TeamMembershipsForUserResponse.GraphQLError(
                            message = "HTTP ${response.status.value}: ${response.status.description}",
                            path = listOf("user", "teams")
                        )
                    )
                )
            }

            response.body<TeamMembershipsForUserResponse>()
        } catch (e: Exception) {
            logger.error("Error fetching team memberships for user $email", e)
            TeamMembershipsForUserResponse(
                errors = listOf(
                    TeamMembershipsForUserResponse.GraphQLError(
                        message = "Failed to fetch team memberships: ${e.message}",
                        path = listOf("user", "teams")
                    )
                )
            )
        }
    }
}
