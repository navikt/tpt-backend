package no.nav.tpt.infrastructure.notification

import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import java.time.Duration

@Serializable
data class NotifierDigestRequest(
    val deliveryId: String,
    val destination: NotifierDestination,
    val team: String,
    val period: NotifierPeriod,
    val tptUrl: String,
    val items: List<NotifierDigestItem>,
    val totalCount: Int,
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class NotifierDestination(
    @EncodeDefault val type: String = "slack",
    val channelId: String,
)

@Serializable
data class NotifierPeriod(val from: String, val to: String)

@Serializable
data class NotifierDigestItem(
    val workload: String,
    val environment: String,
    val cveId: String,
    val packageName: String?,
    val riskScore: Double,
    val band: String,
    val reason: String,
    val url: String,
)

@Serializable
data class NotifierMessageRef(val channelId: String, val ts: String)

@Serializable
data class NotifierDeliveryResult(
    val deliveryId: String,
    val alreadyDelivered: Boolean = false,
    val messageRef: NotifierMessageRef,
)

@Serializable
data class NotifierSlackChannel(val channelId: String, val channelName: String)

@Serializable
private data class NotifierTestResult(val messageRef: NotifierMessageRef)

@Serializable
private data class NotifierChannelRequest(val channelId: String)

@Serializable
private data class NotifierTestRequest(val channelId: String, val team: String)

@Serializable
private data class NotifierProblem(val type: String? = null, val detail: String? = null)

@Serializable
private data class NotifierTokenRequest(
    @SerialName("identity_provider") val identityProvider: String,
    val target: String,
)

@Serializable
private data class NotifierTokenResponse(@SerialName("access_token") val accessToken: String)

sealed interface NotifierResult<out T> {
    data class Success<T>(val value: T) : NotifierResult<T>

    data class Failure(
        val status: Int?,
        val type: String?,
        val detail: String?,
        val retryAfter: Duration? = null,
    ) : NotifierResult<Nothing> {
        val destinationRejected: Boolean get() = status == 422
        val invalidRequest: Boolean get() = status == 400
        val rateLimited: Boolean get() = status == 429
        val summary: String get() = (type ?: status?.let { "http-$it" } ?: "unreachable").take(100)
    }
}

interface NotifierClient {
    suspend fun validateSlackChannel(channelId: String): NotifierResult<NotifierSlackChannel>
    suspend fun sendTestMessage(channelId: String, team: String): NotifierResult<NotifierMessageRef>
    suspend fun sendDigest(request: NotifierDigestRequest): NotifierResult<NotifierDeliveryResult>
}

class HttpNotifierClient(
    private val httpClient: HttpClient,
    private val baseUrl: String,
    private val naisTokenEndpoint: String,
    private val tokenTarget: String,
) : NotifierClient {
    private val logger = LoggerFactory.getLogger(HttpNotifierClient::class.java)
    private val json = Json { ignoreUnknownKeys = true }

    override suspend fun validateSlackChannel(channelId: String): NotifierResult<NotifierSlackChannel> =
        post("/api/v1/destinations/slack/validate", NotifierChannelRequest(channelId)) { it.body() }

    override suspend fun sendTestMessage(channelId: String, team: String): NotifierResult<NotifierMessageRef> =
        post("/api/v1/destinations/slack/test", NotifierTestRequest(channelId, team)) {
            it.body<NotifierTestResult>().messageRef
        }

    override suspend fun sendDigest(request: NotifierDigestRequest): NotifierResult<NotifierDeliveryResult> =
        post("/api/v1/digests", request) { it.body() }

    private suspend inline fun <reified B : Any, T> post(
        path: String,
        body: B,
        crossinline parse: suspend (HttpResponse) -> T,
    ): NotifierResult<T> =
        try {
            val token = retrieveAccessToken()
            val response = httpClient.post("${baseUrl.trimEnd('/')}$path") {
                bearerAuth(token)
                header(HttpHeaders.Accept, "application/json")
                contentType(ContentType.Application.Json)
                setBody(body)
            }
            if (response.status.isSuccess()) {
                NotifierResult.Success(parse(response))
            } else {
                toFailure(response)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.warn("Request to appsec-notifiers $path failed: ${e.message}")
            NotifierResult.Failure(status = null, type = null, detail = e.message)
        }

    private suspend fun toFailure(response: HttpResponse): NotifierResult.Failure {
        val problem = runCatching { json.decodeFromString<NotifierProblem>(response.bodyAsText()) }.getOrNull()
        val retryAfter = response.headers[HttpHeaders.RetryAfter]?.toLongOrNull()?.let { Duration.ofSeconds(it) }
        return NotifierResult.Failure(
            status = response.status.value,
            type = problem?.type,
            detail = problem?.detail,
            retryAfter = retryAfter,
        )
    }

    private suspend fun retrieveAccessToken(): String =
        httpClient.post(naisTokenEndpoint) {
            contentType(ContentType.Application.Json)
            setBody(NotifierTokenRequest("entra_id", tokenTarget))
        }.body<NotifierTokenResponse>().accessToken
}
