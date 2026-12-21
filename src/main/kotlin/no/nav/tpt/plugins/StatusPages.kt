package no.nav.tpt.plugins

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.plugins.statuspages.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.util.cio.ChannelWriteException
import io.ktor.utils.io.ClosedWriteChannelException
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import no.nav.tpt.domain.ProblemDetail
import org.slf4j.LoggerFactory
import java.nio.channels.ClosedChannelException

private val logger = LoggerFactory.getLogger("no.nav.tpt.plugins.StatusPages")
private const val INTERNAL_SERVER_ERROR_DETAIL = "An unexpected error occurred while processing the request."

class BadRequestException(message: String) : Exception(message)
class UnauthorizedException(message: String) : Exception(message)
class ForbiddenException(message: String) : Exception(message)
class NotFoundException(message: String) : Exception(message)
class ConflictException(message: String) : Exception(message)
class ServiceUnavailableException(message: String) : Exception(message)
class UnprocessableEntityException(val type: String, message: String) : Exception(message)
class InternalServerException(val context: String, cause: Throwable) : Exception("$context: ${cause.message}", cause)
class NaisApiException(message: String, cause: Throwable? = null) : Exception(message, cause)

fun Application.configureStatusPages() {
    install(StatusPages) {
        status(HttpStatusCode.Unauthorized) { call, status ->
            call.respondProblem(
                status,
                ProblemDetail(
                    type = "about:blank",
                    title = "Unauthorized",
                    status = status.value,
                    detail = "Authentication required. Please provide a valid bearer token.",
                    instance = call.request.uri
                )
            )
        }

        status(HttpStatusCode.Forbidden) { call, status ->
            call.respondProblem(
                status,
                ProblemDetail(
                    type = "about:blank",
                    title = "Forbidden",
                    status = status.value,
                    detail = "Insufficient permissions to access this resource.",
                    instance = call.request.uri
                )
            )
        }

        exception<BadRequestException> { call, cause ->
            call.respondProblem(
                HttpStatusCode.BadRequest,
                ProblemDetail(
                    type = "about:blank",
                    title = "Bad Request",
                    status = HttpStatusCode.BadRequest.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<UnauthorizedException> { call, cause ->
            call.respondProblem(
                HttpStatusCode.Unauthorized,
                ProblemDetail(
                    type = "about:blank",
                    title = "Unauthorized",
                    status = HttpStatusCode.Unauthorized.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<ForbiddenException> { call, cause ->
            call.respondProblem(
                HttpStatusCode.Forbidden,
                ProblemDetail(
                    type = "about:blank",
                    title = "Forbidden",
                    status = HttpStatusCode.Forbidden.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<NotFoundException> { call, cause ->
            call.respondProblem(
                HttpStatusCode.NotFound,
                ProblemDetail(
                    type = "about:blank",
                    title = "Not Found",
                    status = HttpStatusCode.NotFound.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<ConflictException> { call, cause ->
            call.respondProblem(
                HttpStatusCode.Conflict,
                ProblemDetail(
                    type = "about:blank",
                    title = "Conflict",
                    status = HttpStatusCode.Conflict.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<UnprocessableEntityException> { call, cause ->
            call.respondProblem(
                HttpStatusCode.UnprocessableEntity,
                ProblemDetail(
                    type = cause.type,
                    title = "Unprocessable Entity",
                    status = HttpStatusCode.UnprocessableEntity.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<ServiceUnavailableException> { call, cause ->
            call.respondProblem(
                HttpStatusCode.ServiceUnavailable,
                ProblemDetail(
                    type = "about:blank",
                    title = "Service Unavailable",
                    status = HttpStatusCode.ServiceUnavailable.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<NaisApiException> { call, cause ->
            logger.error("Nais API error for request ${call.request.httpMethod.value} ${call.request.uri}", cause)
            call.respondProblem(
                HttpStatusCode.ServiceUnavailable,
                ProblemDetail(
                    type = "about:blank",
                    title = "Service Unavailable",
                    status = HttpStatusCode.ServiceUnavailable.value,
                    detail = cause.message,
                    instance = call.request.uri
                )
            )
        }

        exception<InternalServerException> { call, cause ->
            logger.error("${cause.context} for request ${call.request.httpMethod.value} ${call.request.uri}", cause.cause)
            call.respondProblem(
                HttpStatusCode.InternalServerError,
                ProblemDetail(
                    type = "about:blank",
                    title = "Internal Server Error",
                    status = HttpStatusCode.InternalServerError.value,
                    detail = INTERNAL_SERVER_ERROR_DETAIL,
                    instance = call.request.uri
                )
            )
        }

        exception<SerializationException> { call, cause ->
            logger.warn("Serialization error for request ${call.request.httpMethod.value} ${call.request.uri}", cause)
            call.respondProblem(
                HttpStatusCode.BadRequest,
                ProblemDetail(
                    type = "about:blank",
                    title = "Bad Request",
                    status = HttpStatusCode.BadRequest.value,
                    detail = "Invalid request format: ${cause.message}",
                    instance = call.request.uri
                )
            )
        }

        exception<ContentTransformationException> { call, cause ->
            logger.warn("Deserialization error for request ${call.request.httpMethod.value} ${call.request.uri}", cause)
            call.respondProblem(
                HttpStatusCode.BadRequest,
                ProblemDetail(
                    type = "about:blank",
                    title = "Bad Request",
                    status = HttpStatusCode.BadRequest.value,
                    detail = "Invalid request format: ${cause.message}",
                    instance = call.request.uri
                )
            )
        }

        exception<Exception> { call, cause ->
            if (cause is CancellationException) throw cause
            if (cause.isClosedConnection()) {
                logger.debug("Client disconnected for request ${call.request.httpMethod.value} ${call.request.uri}", cause)
                return@exception
            }
            logger.error("Unhandled exception for request ${call.request.httpMethod.value} ${call.request.uri}", cause)
            call.respondProblem(
                HttpStatusCode.InternalServerError,
                ProblemDetail(
                    type = "about:blank",
                    title = "Internal Server Error",
                    status = HttpStatusCode.InternalServerError.value,
                    detail = INTERNAL_SERVER_ERROR_DETAIL,
                    instance = call.request.uri
                )
            )
        }
    }
}

private const val MAX_CAUSE_DEPTH = 10

private fun Throwable.isWriteWrapper() = this is ChannelWriteException || this is ClosedWriteChannelException

internal fun Throwable.isClosedConnection(): Boolean {
    if (!isWriteWrapper()) return false
    val chain = generateSequence(this) { it.cause }.take(MAX_CAUSE_DEPTH).toList()
    if (!chain.dropLast(1).all { it.isWriteWrapper() }) return false
    return chain.last() is ClosedWriteChannelException || chain.last() is ClosedChannelException
}

private suspend fun ApplicationCall.respondProblem(status: HttpStatusCode, problem: ProblemDetail) {
    respondText(
        text = Json.encodeToString(problem),
        contentType = ContentType("application", "problem+json"),
        status = status
    )
}
