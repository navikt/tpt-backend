package no.nav.tpt.infrastructure.notification

import no.nav.tpt.domain.notification.LedgerEntry
import no.nav.tpt.domain.notification.LedgerKey
import no.nav.tpt.domain.notification.NotificationReason
import no.nav.tpt.domain.notification.RiskBand
import no.nav.tpt.domain.notification.SubscriptionSettings
import java.time.DayOfWeek
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class NotificationEvaluatorTest {
    private val periodStart = Instant.parse("2026-03-01T00:00:00Z")

    private val settings = SubscriptionSettings(
        name = "Digest",
        enabled = true,
        threshold = RiskBand.PRIORITIZE,
        channelId = "C0123456789",
        workloads = emptySet(),
        environments = emptySet(),
        weekdays = setOf(DayOfWeek.MONDAY),
        hour = 9,
    )

    private fun vuln(
        cve: String,
        band: RiskBand?,
        app: String = "app-a",
        environment: String = "prod-gcp",
        start: Instant = periodStart,
    ) = AssessedVulnerability(
        candidate = CandidateVulnerability(
            key = LedgerKey("$app-id", cve, ""),
            appName = app,
            environment = environment,
            ingressTypes = emptyList(),
            imageTag = null,
            severity = "HIGH",
            packageName = null,
            activePeriodStart = start,
        ),
        riskScore = 0.0,
        band = band,
    )

    @Test
    fun `should filter by threshold workloads and environments`() {
        val assessed = listOf(
            vuln("CVE-1", RiskBand.IMMEDIATELY),
            vuln("CVE-2", RiskBand.PRIORITIZE),
            vuln("CVE-3", null),
            vuln("CVE-4", RiskBand.IMMEDIATELY, app = "app-b"),
            vuln("CVE-5", RiskBand.IMMEDIATELY, environment = "dev-gcp"),
        )

        assertEquals(
            listOf("CVE-1", "CVE-2", "CVE-4", "CVE-5"),
            NotificationEvaluator.qualifying(assessed, settings).map { it.candidate.key.cveId },
        )
        assertEquals(
            listOf("CVE-1", "CVE-4", "CVE-5"),
            NotificationEvaluator.qualifying(assessed, settings.copy(threshold = RiskBand.IMMEDIATELY))
                .map { it.candidate.key.cveId },
        )
        assertEquals(
            listOf("CVE-1", "CVE-2"),
            NotificationEvaluator.qualifying(assessed, settings.copy(workloads = setOf("app-a"), environments = setOf("prod-gcp")))
                .map { it.candidate.key.cveId },
        )
        assertTrue(NotificationEvaluator.qualifying(assessed, settings.copy(enabled = false)).isEmpty())
    }

    @Test
    fun `should baseline only vulnerabilities that start qualifying with the new settings`() {
        val assessed = listOf(vuln("CVE-1", RiskBand.IMMEDIATELY), vuln("CVE-2", RiskBand.PRIORITIZE))

        val entries = NotificationEvaluator.baseline(
            assessed,
            previous = settings.copy(threshold = RiskBand.IMMEDIATELY),
            current = settings,
        )

        assertEquals(listOf("CVE-2"), entries.map { it.key.cveId })
    }

    @Test
    fun `should classify digest candidates against the ledger`() {
        val later = periodStart.plusSeconds(3600)
        val assessed = listOf(
            vuln("CVE-NEW", RiskBand.PRIORITIZE),
            vuln("CVE-SAME", RiskBand.IMMEDIATELY),
            vuln("CVE-REAPPEARED", RiskBand.PRIORITIZE, start = later),
            vuln("CVE-ESCALATED", RiskBand.IMMEDIATELY),
            vuln("CVE-DIPPED", RiskBand.PRIORITIZE),
        )
        val ledger = listOf("CVE-SAME", "CVE-DIPPED").associate { cve ->
            LedgerKey("app-a-id", cve, "") to LedgerEntry(LedgerKey("app-a-id", cve, ""), RiskBand.IMMEDIATELY, periodStart)
        } + listOf("CVE-REAPPEARED", "CVE-ESCALATED").associate { cve ->
            LedgerKey("app-a-id", cve, "") to LedgerEntry(LedgerKey("app-a-id", cve, ""), RiskBand.PRIORITIZE, periodStart)
        }

        val result = NotificationEvaluator.digestCandidates(assessed, ledger)
            .associate { it.vulnerability.candidate.key.cveId to it.reason }

        assertEquals(
            mapOf(
                "CVE-NEW" to NotificationReason.NEW,
                "CVE-REAPPEARED" to NotificationReason.REAPPEARED,
                "CVE-ESCALATED" to NotificationReason.ESCALATED,
            ),
            result,
        )
    }
}
