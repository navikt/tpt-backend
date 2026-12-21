package no.nav.tpt.routes

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import no.nav.tpt.domain.notification.NotificationSubscriptionDto
import no.nav.tpt.domain.notification.NotificationSubscriptionsResponse
import no.nav.tpt.domain.user.AdminAuthorizationService
import no.nav.tpt.infrastructure.auth.MockTokenIntrospectionService
import no.nav.tpt.infrastructure.nais.MockNaisApiService
import no.nav.tpt.infrastructure.notification.FakeNotifierClient
import no.nav.tpt.infrastructure.notification.InMemoryNotificationRepository
import no.nav.tpt.infrastructure.notification.NotifierResult
import no.nav.tpt.plugins.testModule
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NotificationRoutesTest {
    private val json = Json { ignoreUnknownKeys = true }
    private val repository = InMemoryNotificationRepository()
    private val notifier = FakeNotifierClient()

    private val body = """
        {"name":"Critical","threshold":"IMMEDIATELY","channelId":"C0123456789","weekdays":["MONDAY"],"hour":9}
    """.trimIndent()

    private fun ApplicationTestBuilder.setup(memberships: List<String> = listOf("team-a"), admin: Boolean = false) {
        application {
            testModule(
                tokenIntrospectionService = MockTokenIntrospectionService(preferredUsername = "member@nav.no"),
                naisApiService = MockNaisApiService(mockTeamMemberships = memberships),
                adminAuthorizationService = object : AdminAuthorizationService {
                    override fun isAdmin(userGroups: List<String>) = admin
                    override fun getAdminGroups() = emptyList<String>()
                },
                notificationRepository = repository,
                notifierClient = notifier,
            )
        }
    }

    private suspend fun ApplicationTestBuilder.create(payload: String = body, team: String = "team-a") =
        client.post("/teams/$team/notifications") {
            header(HttpHeaders.Authorization, "Bearer token")
            contentType(ContentType.Application.Json)
            setBody(payload)
        }

    @Test
    fun `should create subscription and validate channel when user is team member`() = testApplication {
        setup()

        val response = create()

        assertEquals(HttpStatusCode.Created, response.status)
        val dto = json.decodeFromString<NotificationSubscriptionDto>(response.bodyAsText())
        assertEquals("team-channel", dto.channelName)
        assertEquals(listOf("C0123456789"), notifier.validatedChannels)

        val list = client.get("/teams/team-a/notifications") { header(HttpHeaders.Authorization, "Bearer token") }
        val listed = json.decodeFromString<NotificationSubscriptionsResponse>(list.bodyAsText())
        assertTrue(listed.canEdit)
        assertEquals(listOf(dto.id), listed.subscriptions.map { it.id })
    }

    @Test
    fun `should forbid changes when user is not a team member`() = testApplication {
        setup(memberships = listOf("team-b"))

        assertEquals(HttpStatusCode.Forbidden, create().status)
        assertTrue(notifier.validatedChannels.isEmpty())
    }

    @Test
    fun `should allow admin to create subscription for any team`() = testApplication {
        setup(memberships = emptyList(), admin = true)

        assertEquals(HttpStatusCode.Created, create().status)
    }

    @Test
    fun `should return bad request when channel id is invalid`() = testApplication {
        setup()

        val response = create(body.replace("C0123456789", "#general"))

        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertTrue(notifier.validatedChannels.isEmpty())
    }

    @Test
    fun `should pass through notifier problem type when channel is rejected`() = testApplication {
        notifier.validateResult = NotifierResult.Failure(422, "bot-not-in-channel", "Invite the bot")
        setup()

        val response = create()

        assertEquals(HttpStatusCode.UnprocessableEntity, response.status)
        val problemType = json.parseToJsonElement(response.bodyAsText()).jsonObject["type"]!!.jsonPrimitive.content
        assertEquals("bot-not-in-channel", problemType)
        assertTrue(repository.subscriptions.isEmpty())
    }

    @Test
    fun `should send test message and delete subscription`() = testApplication {
        setup()
        val id = json.decodeFromString<NotificationSubscriptionDto>(create().bodyAsText()).id

        val test = client.post("/teams/team-a/notifications/$id/test") { header(HttpHeaders.Authorization, "Bearer token") }
        val delete = client.delete("/teams/team-a/notifications/$id") { header(HttpHeaders.Authorization, "Bearer token") }

        assertEquals(HttpStatusCode.NoContent, test.status)
        assertEquals(1, notifier.testMessages.size)
        assertEquals(HttpStatusCode.NoContent, delete.status)
        assertFalse(repository.subscriptions.isNotEmpty())
    }
}
