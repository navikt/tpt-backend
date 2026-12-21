package no.nav.tpt.routes

import io.ktor.http.HttpStatusCode
import io.ktor.server.auth.authenticate
import io.ktor.server.auth.principal
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.RoutingCall
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import io.ktor.server.routing.route
import no.nav.tpt.domain.notification.NotificationSubscriptionRequest
import no.nav.tpt.plugins.BadRequestException
import no.nav.tpt.plugins.TokenPrincipal
import no.nav.tpt.plugins.dependencies
import java.util.UUID

fun Route.notificationRoutes() {
    authenticate("auth-bearer") {
        route("/teams/{teamSlug}/notifications") {
            get {
                val (email, groups) = call.caller()
                val response = call.dependencies.notificationService.list(email, groups, call.teamSlug())
                call.respond(HttpStatusCode.OK, response)
            }

            post {
                val (email, groups) = call.caller()
                val request = call.receive<NotificationSubscriptionRequest>()
                val response = call.dependencies.notificationService.create(email, groups, call.teamSlug(), request)
                call.respond(HttpStatusCode.Created, response)
            }

            put("/{id}") {
                val (email, groups) = call.caller()
                val request = call.receive<NotificationSubscriptionRequest>()
                val response = call.dependencies.notificationService.update(
                    email, groups, call.teamSlug(), call.subscriptionId(), request,
                )
                call.respond(HttpStatusCode.OK, response)
            }

            delete("/{id}") {
                val (email, groups) = call.caller()
                call.dependencies.notificationService.delete(email, groups, call.teamSlug(), call.subscriptionId())
                call.respond(HttpStatusCode.NoContent)
            }

            post("/{id}/test") {
                val (email, groups) = call.caller()
                call.dependencies.notificationService.sendTestMessage(email, groups, call.teamSlug(), call.subscriptionId())
                call.respond(HttpStatusCode.NoContent)
            }
        }
    }
}

private fun RoutingCall.caller(): Pair<String, List<String>> {
    val principal = principal<TokenPrincipal>()!!
    val email = principal.preferredUsername
        ?: throw BadRequestException("preferred_username claim not found in token")
    return email to principal.groups
}

private fun RoutingCall.teamSlug(): String =
    parameters["teamSlug"] ?: throw BadRequestException("teamSlug is required")

private fun RoutingCall.subscriptionId(): UUID =
    parameters["id"]?.let { runCatching { UUID.fromString(it) }.getOrNull() }
        ?: throw BadRequestException("id must be a UUID")
