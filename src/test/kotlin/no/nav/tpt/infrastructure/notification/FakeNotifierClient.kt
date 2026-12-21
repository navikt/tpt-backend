package no.nav.tpt.infrastructure.notification

class FakeNotifierClient(
    var validateResult: NotifierResult<NotifierSlackChannel>? = null,
    var testResult: NotifierResult<NotifierMessageRef>? = null,
    val digestResults: ArrayDeque<NotifierResult<NotifierDeliveryResult>> = ArrayDeque(),
) : NotifierClient {
    val validatedChannels = mutableListOf<String>()
    val testMessages = mutableListOf<Pair<String, String>>()
    val sentDigests = mutableListOf<NotifierDigestRequest>()

    override suspend fun validateSlackChannel(channelId: String): NotifierResult<NotifierSlackChannel> {
        validatedChannels += channelId
        return validateResult ?: NotifierResult.Success(NotifierSlackChannel(channelId, "team-channel"))
    }

    override suspend fun sendTestMessage(channelId: String, team: String): NotifierResult<NotifierMessageRef> {
        testMessages += channelId to team
        return testResult ?: NotifierResult.Success(NotifierMessageRef(channelId, "1.0"))
    }

    override suspend fun sendDigest(request: NotifierDigestRequest): NotifierResult<NotifierDeliveryResult> {
        sentDigests += request
        return digestResults.removeFirstOrNull()
            ?: NotifierResult.Success(NotifierDeliveryResult(request.deliveryId, false, NotifierMessageRef("C1", "1.0")))
    }
}
