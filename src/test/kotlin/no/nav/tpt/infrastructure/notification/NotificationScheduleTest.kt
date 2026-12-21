package no.nav.tpt.infrastructure.notification

import java.time.DayOfWeek
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals

class NotificationScheduleTest {
    @Test
    fun `should pick a later hour on the same day`() {
        val monday = Instant.parse("2026-03-02T06:00:00Z")

        assertEquals(
            Instant.parse("2026-03-02T08:00:00Z"),
            NotificationSchedule.nextDueAt(setOf(DayOfWeek.MONDAY), 9, monday),
        )
    }

    @Test
    fun `should move to the next matching weekday when the slot has passed`() {
        val mondayAtNine = Instant.parse("2026-03-02T08:00:00Z")

        assertEquals(
            Instant.parse("2026-03-04T08:00:00Z"),
            NotificationSchedule.nextDueAt(setOf(DayOfWeek.MONDAY, DayOfWeek.WEDNESDAY), 9, mondayAtNine),
        )
        assertEquals(
            Instant.parse("2026-03-09T08:00:00Z"),
            NotificationSchedule.nextDueAt(setOf(DayOfWeek.MONDAY), 9, mondayAtNine),
        )
    }

    @Test
    fun `should follow Oslo local time across daylight saving change`() {
        val beforeDst = Instant.parse("2026-03-23T08:00:00Z")

        assertEquals(
            Instant.parse("2026-03-30T07:00:00Z"),
            NotificationSchedule.nextDueAt(setOf(DayOfWeek.MONDAY), 9, beforeDst),
        )
    }
}
