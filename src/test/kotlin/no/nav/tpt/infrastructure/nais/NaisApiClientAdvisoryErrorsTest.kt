package no.nav.tpt.infrastructure.nais

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.http.*
import io.ktor.http.content.TextContent
import io.ktor.serialization.JsonConvertException
import io.ktor.serialization.kotlinx.json.json
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import no.nav.tpt.plugins.NaisApiException
import org.apache.logging.log4j.Level
import org.apache.logging.log4j.LogManager
import org.apache.logging.log4j.core.LogEvent
import org.apache.logging.log4j.core.appender.AbstractAppender
import org.apache.logging.log4j.core.config.Property
import java.io.File
import kotlin.test.*

class NaisApiClientAdvisoryErrorsTest {
    private val identifier = "GHSA-58mf-c3jj-277p"
    private val ambiguity =
        "\"$identifier\" names several vulnerabilities (CVE-2026-142592, $identifier): invalid argument"

    @Test
    fun `should retain findings without advisory metadata on initial and subsequent app and job pages`() = runTest {
        for (type in listOf("applications", "jobs")) {
            for (continuation in listOf(false, true)) {
                val workloads = fetch(type, continuation).teams.single().workloads
                val findings = workloads.single().vulnerabilities
                assertEquals(listOf("CVE-2024-0001", identifier), findings.map { it.identifier })
                val affected = findings.last()
                assertEquals("HIGH", affected.severity)
                assertEquals("pkg:gem/rack@3.2.8", affected.packageName)
                assertTrue(affected.suppressed)
                assertNull(affected.description)
                assertNull(affected.vulnerabilityDetailsLink)
                assertEquals("Healthy advisory", findings.first().description)
                assertEquals("https://example.com/advisory", findings.first().vulnerabilityDetailsLink)
                assertTrue(workloads.single().vulnerabilityScanComplete)
            }
        }
    }

    @Test
    fun `should continue pagination after a page with an ambiguous advisory`() = runTest {
        for (type in listOf("applications", "jobs")) {
            for (continuation in listOf(false, true)) {
                val result = fetch(type, continuation, hasNextPage = true, endCursor = "tail")

                assertEquals(
                    listOf("CVE-2024-0001", identifier, "CVE-2024-0002"),
                    result.teams.single().workloads.single().vulnerabilities.map { it.identifier },
                )
            }
        }
    }

    @Test
    fun `should accept multiple advisory lookup errors on the same page`() = runTest {
        for (continuation in listOf(false, true)) {
            val secondId = "GHSA-second"
            val secondFinding = affectedFinding.replace(identifier, secondId)
            val secondError = buildJsonObject {
                put("message", ambiguity.replace(identifier, secondId))
                put(
                    "path",
                    JsonArray(errorPath("applications", continuation).dropLast(2) +
                        listOf(JsonPrimitive(2), JsonPrimitive("vulnerability"))),
                )
            }

            val result = fetch(
                continuation = continuation,
                findings = "[$healthyFinding,$affectedFinding,$secondFinding]",
                extraErrors = ",$secondError",
            )

            assertEquals(
                listOf("CVE-2024-0001", identifier, secondId),
                result.teams.single().workloads.single().vulnerabilities.map { it.identifier },
            )
        }
    }

    @Test
    fun `should retain other advisory identifiers with the same lookup error`() = runTest {
        val otherId = "GO-2026-1234"
        val finding = affectedFinding.replace(identifier, otherId)
        val message = "\"$otherId\" names several vulnerabilities (CVE-2026-1234, $otherId): invalid argument"

        val result = fetch(findings = "[$healthyFinding,$finding]", message = message)

        assertEquals(otherId, result.teams.single().workloads.single().vulnerabilities.last().identifier)
    }

    @Test
    fun `should retain affected finding with null package`() = runTest {
        val nullPackage = JsonObject(Json.parseToJsonElement(affectedFinding).jsonObject + ("package" to JsonNull))
        for (continuation in listOf(false, true)) {
            val result = fetch(continuation = continuation, findings = "[$healthyFinding,$nullPackage]")

            assertEquals(
                listOf("CVE-2024-0001", identifier),
                result.teams.single().workloads.single().vulnerabilities.map { it.identifier },
            )
        }
    }

    @Test
    fun `should log advisory failures at error level with sync context`() = runTest {
        val events = mutableListOf<LogEvent>()
        val appender = object : AbstractAppender("advisory-test", null, null, false, Property.EMPTY_ARRAY) {
            override fun append(event: LogEvent) {
                events.add(event.toImmutable())
            }
        }
        val logger = assertIs<org.apache.logging.log4j.core.Logger>(
            LogManager.getLogger(NaisApiClient::class.java)
        )
        appender.start()
        logger.addAppender(appender)
        try {
            fetch()

            val event = events.single { it.level == Level.ERROR }
            val message = event.message.formattedMessage
            listOf("test-team", "workload-1", identifier, ambiguity, "without advisory metadata").forEach {
                assertTrue(it in message, message)
            }
        } finally {
            logger.removeAppender(appender)
            appender.stop()
        }
    }

    @Test
    fun `should reject changed lookup messages and errors for a different identifier`() = runTest {
        for (continuation in listOf(false, true)) {
            for (message in listOf(
                "upstream lookup failed",
                ambiguity.replace(identifier, "GHSA-other"),
                ambiguity.replace("invalid argument", "internal error"),
                "$ambiguity (additional error)",
            )) {
                assertFailsWith<NaisApiException> {
                    fetch(continuation = continuation, message = message)
                }
            }
        }
    }

    @Test
    fun `should reject missing unrelated and invalid advisory error paths`() = runTest {
        for (type in listOf("applications", "jobs")) {
            for (continuation in listOf(false, true)) {
                val validPath = errorPath(type, continuation)
                val invalidPaths = listOf(
                    JsonNull,
                    JsonArray(emptyList()),
                    JsonArray(validPath.dropLast(1) + JsonPrimitive("severity")),
                    JsonArray(validPath + JsonPrimitive("description")),
                    JsonArray(validPath.dropLast(2) + listOf(JsonPrimitive(99), JsonPrimitive("vulnerability"))),
                    JsonArray(validPath.dropLast(2) + listOf(JsonPrimitive(-1), JsonPrimitive("vulnerability"))),
                    JsonArray(validPath.dropLast(2) + listOf(JsonPrimitive("bad"), JsonPrimitive("vulnerability"))),
                    JsonArray(listOf(JsonPrimitive("unrelated")) + validPath.drop(1)),
                )
                for (path in invalidPaths) {
                    assertFailsWith<NaisApiException> {
                        fetch(type, continuation, path = path)
                    }
                }
            }
        }
    }

    @Test
    fun `should reject mixed advisory and unrelated GraphQL errors`() = runTest {
        for (continuation in listOf(false, true)) {
            assertFailsWith<NaisApiException> {
                fetch(
                    continuation = continuation,
                    extraErrors = """,{"message":"permission denied","path":["node"]}""",
                )
            }
        }
    }

    @Test
    fun `should reject advisory errors when response data or finding is incomplete`() = runTest {
        for (continuation in listOf(false, true)) {
            assertFailsWith<NaisApiException> {
                fetch(continuation = continuation, missingData = true)
            }
            assertFailsWith<NaisApiException> {
                fetch(continuation = continuation, findings = "[]")
            }
            assertFailsWith<NaisApiException> {
                fetch(continuation = continuation, hasNextPage = true, endCursor = null)
            }
            val unexpectedAdvisory = JsonObject(
                Json.parseToJsonElement(affectedFinding).jsonObject +
                    ("vulnerability" to Json.parseToJsonElement("""{"description":"Unexpected","references":[]}"""))
            )
            assertFailsWith<NaisApiException> {
                fetch(continuation = continuation, findings = "[$healthyFinding,$unexpectedAdvisory]")
            }
        }
    }

    @Test
    fun `should reject advisory errors on invalid team workload pages`() = runTest {
        for (type in listOf("applications", "jobs")) {
            assertFailsWith<NaisApiException> {
                fetch(type, returnedTeamSlug = "different-team")
            }
        }
    }

    @Test
    fun `should reject missing required response fields instead of accepting advisory errors`() = runTest {
        for (continuation in listOf(false, true)) {
            val missingSeverity = JsonObject(
                Json.parseToJsonElement(affectedFinding).jsonObject - "severity"
            )
            assertFailsWith<JsonConvertException> {
                fetch(continuation = continuation, findings = "[$healthyFinding,$missingSeverity]")
            }
        }
    }

    @Test
    fun `should reject advisory errors when continuation workload identity does not match`() = runTest {
        assertFailsWith<NaisApiException> {
            fetch(continuation = true, returnedWorkloadId = "different-workload")
        }
    }

    private val healthyFinding = """
        {"identifier":"CVE-2024-0001","severity":"MEDIUM","package":"pkg:gem/other@1",
         "vulnerability":{"description":"Healthy advisory","references":["https://example.com/advisory"]},
         "suppression":null}
    """.trimIndent()

    private val affectedFinding = """
        {"identifier":"$identifier","severity":"HIGH","package":"pkg:gem/rack@3.2.8",
         "vulnerability":null,"suppression":{"state":"ACCEPTED_RISK"}}
    """.trimIndent()

    private fun errorPath(type: String, continuation: Boolean): JsonArray =
        Json.parseToJsonElement(
            if (continuation) """["node","vulnerabilities","nodes",1,"vulnerability"]"""
            else """["team","$type","nodes",0,"vulnerabilities","nodes",1,"vulnerability"]"""
        ).jsonArray

    private suspend fun fetch(
        type: String = "applications",
        continuation: Boolean = false,
        message: String = ambiguity,
        path: JsonElement = errorPath(type, continuation),
        extraErrors: String = "",
        findings: String = "[$healthyFinding,$affectedFinding]",
        missingData: Boolean = false,
        hasNextPage: Boolean = false,
        endCursor: String? = null,
        returnedWorkloadId: String = "workload-1",
        returnedTeamSlug: String = "test-team",
    ): UserVulnerabilitiesData {
        val error = buildJsonObject {
            put("message", message)
            put("path", path)
        }
        val vulnerabilities = """{"pageInfo":{"hasNextPage":$hasNextPage,
          "endCursor":${endCursor?.let { JsonPrimitive(it) } ?: JsonNull}},"nodes":$findings}"""
        fun workload(vulns: String) = """
            {"id":"workload-1","name":"workload","deployments":{"nodes":[]},
             "teamEnvironment":{"environment":{"name":"prod"}},
             "activityLog":{"pageInfo":{"hasNextPage":false,"endCursor":null},"nodes":[]},
             "image":null,"vulnerabilityCoverage":{"status":"SCANNED"},"vulnerabilities":$vulns}
        """.trimIndent()
        var requestCount = 0
        val engine = MockEngine { request ->
            assertTrue(++requestCount <= 5, "Unexpected repeated pagination request")
            val body = Json.parseToJsonElement((request.body as TextContent).text).jsonObject
            val query = body.getValue("query").jsonPrimitive.content
            val isContinuation = "WorkloadVulnerabilities(" in query
            val isTail = body.getValue("variables").jsonObject["vulnAfter"]?.jsonPrimitive?.contentOrNull == "tail"
            val connection = if ("ApplicationVulnerabilitiesForTeam" in query) "applications" else "jobs"
            val failedPage = !isTail && (isContinuation || (connection == type && !continuation))
            val data = when {
                failedPage && missingData -> "null"
                isTail -> """{"node":{"id":"workload-1","vulnerabilityCoverage":{"status":"SCANNED"},
                  "vulnerabilities":{"pageInfo":{"hasNextPage":false,"endCursor":null},
                  "nodes":[${healthyFinding.replace("CVE-2024-0001", "CVE-2024-0002")}]}}}"""
                isContinuation -> """{"node":{"id":"$returnedWorkloadId",
                  "vulnerabilityCoverage":{"status":"SCANNED"},"vulnerabilities":$vulnerabilities}}"""
                else -> {
                    val nodes = when {
                        connection != type -> "[]"
                        continuation -> "[${workload(
                            """{"pageInfo":{"hasNextPage":true,"endCursor":"next"},"nodes":[]}"""
                        )}]"
                        else -> "[${workload(vulnerabilities)}]"
                    }
                    """{"team":{"slug":"$returnedTeamSlug","$connection":{
                      "pageInfo":{"hasNextPage":false,
                      "endCursor":null},"nodes":$nodes}}}"""
                }
            }
            val errors = if (failedPage) "[$error$extraErrors]" else "[]"
            respond(
                """{"data":$data,"errors":$errors}""",
                HttpStatusCode.OK,
                headersOf(HttpHeaders.ContentType, "application/json"),
            )
        }
        val tokenFile = File.createTempFile("nais-advisory-token", null)
        try {
            tokenFile.writeText("test-token")
            HttpClient(engine) {
                install(ContentNegotiation) {
                    json(Json {
                        isLenient = true
                        ignoreUnknownKeys = true
                        explicitNulls = false
                        coerceInputValues = true
                    })
                }
            }.use { client ->
                return NaisApiClient(client, "https://api.nais.io", tokenFile.absolutePath)
                    .getVulnerabilitiesForTeam("test-team")
            }
        } finally {
            tokenFile.delete()
        }
    }
}
