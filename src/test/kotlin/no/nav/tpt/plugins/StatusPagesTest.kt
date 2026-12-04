package no.nav.tpt.plugins

import io.ktor.util.cio.ChannelWriteException
import io.ktor.utils.io.ClosedWriteChannelException
import java.io.IOException
import java.nio.channels.ClosedChannelException
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class StatusPagesTest {

    @Test
    fun `should classify SSE heartbeat write to closed Netty channel as closed connection`() {
        val failure = ChannelWriteException(
            "Cannot write to channel",
            ClosedWriteChannelException(
                ChannelWriteException("Cannot write to channel", ClosedChannelException())
            )
        )

        assertTrue(failure.isClosedConnection())
    }

    @Test
    fun `should classify bare ClosedWriteChannelException as closed connection`() {
        assertTrue(ClosedWriteChannelException().isClosedConnection())
    }

    @Test
    fun `should not classify unrelated failures as closed connection`() {
        assertFalse(IllegalStateException("boom").isClosedConnection())
        assertFalse(ClosedChannelException().isClosedConnection())
        assertFalse(ChannelWriteException("write failure", IOException("disk full")).isClosedConnection())
        assertFalse(ChannelWriteException("write failure", IllegalStateException(ClosedChannelException())).isClosedConnection())
    }
}
