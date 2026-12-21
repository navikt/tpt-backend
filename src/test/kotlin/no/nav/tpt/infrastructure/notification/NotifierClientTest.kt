package no.nav.tpt.infrastructure.notification

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals

class NotifierClientTest {
    @Test
    fun `should encode destination type even when defaults are not encoded`() {
        val encoded = Json { encodeDefaults = false }.encodeToString(NotifierDestination(channelId = "C1"))

        assertEquals("""{"type":"slack","channelId":"C1"}""", encoded)
    }
}
