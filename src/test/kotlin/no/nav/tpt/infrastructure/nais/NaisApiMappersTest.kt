package no.nav.tpt.infrastructure.nais

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NaisApiMappersTest {

    private fun workloadNode(
        id: String = "app-1",
        name: String = "test-app",
        ingresses: List<GraphQLTypes.Ingress> = emptyList(),
        environmentName: String? = "prod-gcp",
        vulnerabilities: GraphQLTypes.Vulnerabilities = GraphQLTypes.Vulnerabilities(
            pageInfo = GraphQLTypes.PageInfo(false, null),
            nodes = emptyList()
        ),
    ) = GraphQLTypes.WorkloadNode(
        id = id,
        name = name,
        ingresses = ingresses,
        deployments = GraphQLTypes.Deployments(
            nodes = listOf(
                GraphQLTypes.Deployment(
                    repository = "navikt/test-app",
                    createdAt = null
                )
            )
        ),
        teamEnvironment = GraphQLTypes.TeamEnvironment(GraphQLTypes.Environment(environmentName ?: "prod-gcp")),
        activityLog = GraphQLTypes.ActivityLog(GraphQLTypes.PageInfo(false, null), emptyList()),
        image = null,
        vulnerabilityCoverage = GraphQLTypes.VulnerabilityCoverage("SCANNED"),
        vulnerabilities = vulnerabilities
    )

    private fun vulnerabilitiesWithSuppression(suppression: GraphQLTypes.Suppression?) =
        GraphQLTypes.Vulnerabilities(
            pageInfo = GraphQLTypes.PageInfo(hasNextPage = false, endCursor = null),
            nodes = listOf(
                GraphQLTypes.Vulnerability(
                    identifier = "CVE-2024-1234",
                    severity = "HIGH",
                    packageName = "pkg:maven/org.example/lib@1.0.0",
                    vulnerability = null,
                    suppression = suppression
                )
            )
        )

    private fun mapWorkloads(vararg nodes: GraphQLTypes.WorkloadNode) = UserVulnerabilitiesData(
        listOf(
            TeamVulnerabilitiesData(
                "test-team",
                nodes.map { node ->
                    mapWorkloadNode(
                        node, "app",
                        WorkloadMetadataResolver(node, "app").apply { consume(node.activityLog) }.metadata(),
                    )
                },
            )
        )
    )

    @Test
    fun `should map EXTERNAL ingress type correctly`() {
        val result = mapWorkloads(
            workloadNode(ingresses = listOf(GraphQLTypes.Ingress(type = "EXTERNAL")))
        )

        assertEquals(listOf("EXTERNAL"), result.teams.first().workloads.first().ingressTypes)
    }

    @Test
    fun `should map INTERNAL ingress type correctly`() {
        val result = mapWorkloads(
            workloadNode(ingresses = listOf(GraphQLTypes.Ingress(type = "INTERNAL")))
        )

        assertEquals(listOf("INTERNAL"), result.teams.first().workloads.first().ingressTypes)
    }

    @Test
    fun `should map AUTHENTICATED ingress type correctly`() {
        val result = mapWorkloads(
            workloadNode(ingresses = listOf(GraphQLTypes.Ingress(type = "AUTHENTICATED")))
        )

        assertEquals(listOf("AUTHENTICATED"), result.teams.first().workloads.first().ingressTypes)
    }

    @Test
    fun `should map empty ingress list when no ingresses`() {
        val result = mapWorkloads(workloadNode(ingresses = emptyList()))

        assertTrue(result.teams.first().workloads.first().ingressTypes.isEmpty())
    }

    @Test
    fun `should map all ingress types when multiple ingresses are present`() {
        val result = mapWorkloads(
            workloadNode(
                ingresses = listOf(
                    GraphQLTypes.Ingress(type = "INTERNAL"),
                    GraphQLTypes.Ingress(type = "EXTERNAL"),
                )
            )
        )

        val ingressTypes = result.teams.first().workloads.first().ingressTypes
        assertEquals(2, ingressTypes.size)
        assertTrue(ingressTypes.contains("INTERNAL"))
        assertTrue(ingressTypes.contains("EXTERNAL"))
    }

    @Test
    fun `should map environment name directly from team environment`() {
        val result = mapWorkloads(workloadNode(environmentName = "prod-gcp"))

        assertEquals("prod-gcp", result.teams.first().workloads.first().environment)
    }

    @Test
    fun `should mark vulnerability as suppressed for each Nais assessment state`() {
        listOf("NOT_AFFECTED", "FALSE_POSITIVE", "ACCEPTED_RISK").forEach { state ->
            val result = mapWorkloads(
                workloadNode(vulnerabilities = vulnerabilitiesWithSuppression(GraphQLTypes.Suppression(state)))
            )

            assertTrue(result.teams.first().workloads.first().vulnerabilities.first().suppressed, state)
        }
    }

    @Test
    fun `should not mark vulnerability as suppressed when Nais suppression is null`() {
        val result = mapWorkloads(workloadNode(vulnerabilities = vulnerabilitiesWithSuppression(null)))

        assertFalse(result.teams.first().workloads.first().vulnerabilities.first().suppressed)
    }
}
