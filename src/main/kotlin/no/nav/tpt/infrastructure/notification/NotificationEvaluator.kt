package no.nav.tpt.infrastructure.notification

import no.nav.tpt.domain.notification.LedgerEntry
import no.nav.tpt.domain.notification.LedgerKey
import no.nav.tpt.domain.notification.NotificationReason
import no.nav.tpt.domain.notification.RiskBand
import no.nav.tpt.domain.notification.SubscriptionSettings
import no.nav.tpt.infrastructure.enrichment.RiskAssessmentInput
import no.nav.tpt.infrastructure.enrichment.VulnerabilityRiskAssessor
import no.nav.tpt.infrastructure.enrichment.WorkloadExposure
import no.nav.tpt.infrastructure.nais.ImageTagParser

data class AssessedVulnerability(
    val candidate: CandidateVulnerability,
    val riskScore: Double,
    val band: RiskBand?,
) {
    val ledgerEntry: LedgerEntry?
        get() = band?.let { LedgerEntry(candidate.key, it, candidate.activePeriodStart) }
}

data class DigestCandidate(val vulnerability: AssessedVulnerability, val reason: NotificationReason)

class NotificationEvaluator(
    private val repository: NotificationRepository,
    private val riskAssessor: VulnerabilityRiskAssessor,
    private val immediatelyThreshold: Double,
    private val prioritizeThreshold: Double,
) {
    suspend fun assess(teamSlug: String): List<AssessedVulnerability>? {
        val candidates = repository.findActiveCandidatesIfSyncComplete(teamSlug) ?: return null
        val assessments = riskAssessor.assess(candidates.map { it.toRiskInput() })
        return candidates.zip(assessments) { candidate, assessment ->
            val score = assessment.risk.score
            AssessedVulnerability(candidate, score, bandFor(score))
        }
    }

    private fun bandFor(score: Double): RiskBand? = when {
        score >= immediatelyThreshold -> RiskBand.IMMEDIATELY
        score >= prioritizeThreshold -> RiskBand.PRIORITIZE
        else -> null
    }

    private fun CandidateVulnerability.toRiskInput() = RiskAssessmentInput(
        identifier = key.cveId,
        severity = severity ?: "UNKNOWN",
        packageName = packageName,
        exposure = WorkloadExposure(
            ingressTypes = ingressTypes,
            environment = environment,
            buildDate = imageTag?.let { ImageTagParser.extractBuildDate(it) },
        ),
    )

    companion object {
        fun qualifying(assessed: List<AssessedVulnerability>, settings: SubscriptionSettings?): List<AssessedVulnerability> {
            if (settings == null || !settings.enabled) return emptyList()
            return assessed.filter { vuln ->
                val band = vuln.band ?: return@filter false
                band.atLeast(settings.threshold) &&
                    (settings.workloads.isEmpty() || vuln.candidate.appName in settings.workloads) &&
                    (settings.environments.isEmpty() || vuln.candidate.environment in settings.environments)
            }
        }

        fun baseline(
            assessed: List<AssessedVulnerability>,
            previous: SubscriptionSettings?,
            current: SubscriptionSettings,
        ): List<LedgerEntry> {
            val alreadyQualifying = qualifying(assessed, previous).map { it.candidate.key }.toSet()
            return qualifying(assessed, current)
                .filter { it.candidate.key !in alreadyQualifying }
                .mapNotNull { it.ledgerEntry }
        }

        fun digestCandidates(
            qualifying: List<AssessedVulnerability>,
            ledger: Map<LedgerKey, LedgerEntry>,
        ): List<DigestCandidate> = qualifying.mapNotNull { vuln ->
            val band = vuln.band ?: return@mapNotNull null
            val notified = ledger[vuln.candidate.key]
            val reason = when {
                notified == null -> NotificationReason.NEW
                vuln.candidate.activePeriodStart.isAfter(notified.activePeriodStart) -> NotificationReason.REAPPEARED
                vuln.candidate.activePeriodStart == notified.activePeriodStart &&
                    band == RiskBand.IMMEDIATELY && notified.band == RiskBand.PRIORITIZE -> NotificationReason.ESCALATED
                else -> null
            }
            reason?.let { DigestCandidate(vuln, it) }
        }
    }
}
