package no.nav.tpt.infrastructure.notification

import java.time.DayOfWeek
import java.time.Instant
import java.time.LocalTime
import java.time.ZoneId
import java.time.ZonedDateTime

object NotificationSchedule {
    val ZONE: ZoneId = ZoneId.of("Europe/Oslo")

    fun nextDueAt(weekdays: Set<DayOfWeek>, hour: Int, after: Instant): Instant {
        require(weekdays.isNotEmpty()) { "weekdays must not be empty" }
        val startDate = after.atZone(ZONE).toLocalDate()
        return (0L..7L).asSequence()
            .map { startDate.plusDays(it) }
            .filter { it.dayOfWeek in weekdays }
            .map { ZonedDateTime.of(it, LocalTime.of(hour, 0), ZONE).toInstant() }
            .first { it.isAfter(after) }
    }
}
