package no.nav.tpt.plugins

import io.ktor.server.application.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.slf4j.LoggerFactory
import kotlin.time.Duration.Companion.seconds

fun Application.configureNotificationDigests() {
    val logger = LoggerFactory.getLogger("NotificationDigests")
    val notificationDigestJob = dependencies.notificationDigestJob
    val leaderElection = dependencies.leaderElection

    leaderElection.startLeaderElectionChecks(this)

    launch {
        delay(60.seconds)

        while (true) {
            try {
                if (leaderElection.isLeader()) {
                    notificationDigestJob.runOnce()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                logger.error("Notification digest run failed", e)
            }

            delay(60.seconds)
        }
    }

    logger.info("Notification digest scheduler configured")
}
