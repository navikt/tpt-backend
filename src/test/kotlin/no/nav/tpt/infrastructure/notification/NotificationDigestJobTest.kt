package no.nav.tpt.infrastructure.notification

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kotlinx.coroutines.test.runTest
import no.nav.tpt.domain.notification.DestinationStatus
import no.nav.tpt.domain.notification.NotificationSubscription
import no.nav.tpt.domain.notification.NotificationSubscriptionRequest
import no.nav.tpt.domain.notification.RiskBand
import no.nav.tpt.domain.notification.SubscriptionSettings
import no.nav.tpt.domain.notification.Weekday
import no.nav.tpt.domain.risk.RiskScoreResult
import no.nav.tpt.domain.risk.RiskScorer
import no.nav.tpt.infrastructure.enrichment.VulnerabilityRiskAssessor
import no.nav.tpt.infrastructure.gcve.InMemoryGcveRepository
import no.nav.tpt.infrastructure.nais.MockNaisApiService
import no.nav.tpt.infrastructure.teamkatalogen.MockTeamkatalogenService
import no.nav.tpt.infrastructure.user.AdminAuthorizationServiceImpl
import no.nav.tpt.infrastructure.user.UserContextServiceImpl
import no.nav.tpt.infrastructure.vulnerability.Cves
import no.nav.tpt.infrastructure.vulnerability.TeamSyncMetadata
import no.nav.tpt.infrastructure.vulnerability.VulnerabilityResolutionGaps
import no.nav.tpt.infrastructure.vulnerability.WorkloadVulnerabilities
import org.flywaydb.core.Flyway
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.insertIgnore
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.jdbc.update
import org.jetbrains.exposed.v1.jdbc.upsert
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.testcontainers.containers.PostgreSQLContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import java.time.DayOfWeek
import java.time.Duration
import java.time.Instant
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

@Testcontainers
class NotificationDigestJobTest {
    private val team = "team-a"
    private var now = Instant.parse("2026-03-02T08:30:00Z")
    private lateinit var notifier: FakeNotifierClient
    private lateinit var job: NotificationDigestJob
    private lateinit var service: NotificationService

    companion object {
        @Container
        private val postgresContainer = PostgreSQLContainer<Nothing>("postgres:17-alpine").apply {
            withDatabaseName("notification_test")
            withUsername("test")
            withPassword("test")
        }

        private lateinit var database: Database
        private lateinit var repository: NotificationRepositoryImpl

        @JvmStatic
        @BeforeAll
        fun setUp() {
            postgresContainer.start()
            val dataSource = HikariDataSource(HikariConfig().apply {
                jdbcUrl = postgresContainer.jdbcUrl
                username = postgresContainer.username
                password = postgresContainer.password
                driverClassName = "org.postgresql.Driver"
            })
            Flyway.configure().dataSource(dataSource).load().migrate()
            database = Database.connect(dataSource)
            repository = NotificationRepositoryImpl(database)
        }

        @JvmStatic
        @AfterAll
        fun tearDown() {
            postgresContainer.stop()
        }
    }

    private val severityScorer = object : RiskScorer {
        override fun calculateRiskScore(context: no.nav.tpt.domain.risk.VulnerabilityRiskContext) =
            RiskScoreResult(
                when (context.severity) {
                    "CRITICAL" -> 90.0
                    "HIGH" -> 60.0
                    else -> 10.0
                }
            )
    }

    @BeforeEach
    fun reset() {
        transaction(database) {
            exec(
                "TRUNCATE notification_ledger, notification_digests, notification_subscriptions, " +
                    "vulnerability_resolution_gaps, workload_vulnerabilities, cves, team_sync_metadata CASCADE"
            )
        }
        notifier = FakeNotifierClient()
        val evaluator = NotificationEvaluator(
            repository = repository,
            riskAssessor = VulnerabilityRiskAssessor(InMemoryGcveRepository(), severityScorer),
            immediatelyThreshold = 75.0,
            prioritizeThreshold = 50.0,
        )
        job = NotificationDigestJob(repository, evaluator, notifier, "https://tpt.example", clock = { now })
        val naisApi = MockNaisApiService(mockTeamMemberships = listOf(team))
        val admin = AdminAuthorizationServiceImpl("")
        service = NotificationService(
            repository = repository,
            evaluator = evaluator,
            notifierClient = notifier,
            naisApiService = naisApi,
            userContextService = UserContextServiceImpl(naisApi, MockTeamkatalogenService(), admin),
            adminAuthorizationService = admin,
            clock = { now },
        )
        setSyncComplete(true)
    }

    @Test
    fun `should deliver qualifying vulnerabilities once and record them in the ledger`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "HIGH")
        insertVulnerability("app-a", "CVE-2026-0002", "CRITICAL")
        insertVulnerability("app-a", "CVE-2026-0003", "LOW")
        val subscription = saveSubscription(threshold = RiskBand.PRIORITIZE)

        job.runOnce()

        val digest = notifier.sentDigests.single()
        assertEquals(listOf("CVE-2026-0002", "CVE-2026-0001"), digest.items.map { it.cveId })
        assertEquals(listOf("IMMEDIATELY", "PRIORITIZE"), digest.items.map { it.band })
        assertEquals(setOf("NEW"), digest.items.map { it.reason }.toSet())
        assertEquals("https://tpt.example/app-a-id/CVE-2026-0002", digest.items.first().url)
        assertEquals(2, repository.getLedger(subscription.id).size)

        now = now.plus(Duration.ofDays(7))
        job.runOnce()

        assertEquals(1, notifier.sentDigests.size)
    }

    @Test
    fun `should only notify vulnerabilities matching workload and environment filters`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        insertVulnerability("app-b", "CVE-2026-0002", "CRITICAL")
        insertVulnerability("app-a", "CVE-2026-0003", "CRITICAL", environment = "dev-gcp")
        saveSubscription(workloads = setOf("app-a"), environments = setOf("prod-gcp"))

        job.runOnce()

        assertEquals(listOf("CVE-2026-0001"), notifier.sentDigests.single().items.map { it.cveId })
    }

    @Test
    fun `should notify reappeared vulnerability with a new active period`() = runTest {
        val id = insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        val subscription = saveSubscription()
        job.runOnce()

        insertGap(id, resolvedAt = now.plus(Duration.ofDays(1)), reappearedAt = now.plus(Duration.ofDays(2)))
        now = now.plus(Duration.ofDays(7))
        job.runOnce()

        assertEquals(listOf("NEW", "REAPPEARED"), notifier.sentDigests.map { it.items.single().reason })
        assertEquals(Instant.parse("2026-03-04T08:30:00Z"), repository.getLedger(subscription.id).values.single().activePeriodStart)
    }

    @Test
    fun `should not schedule digests while the team sync is incomplete`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        val subscription = saveSubscription()
        setSyncComplete(false)

        job.runOnce()

        assertTrue(notifier.sentDigests.isEmpty())
        assertEquals(subscription.nextDueAt, repository.getSubscription(team, subscription.id)!!.nextDueAt)
    }

    @Test
    fun `should mark destination broken and keep items unnotified when channel is rejected`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        val subscription = saveSubscription()
        notifier.digestResults += NotifierResult.Failure(422, "bot-not-in-channel", null)

        job.runOnce()

        val stored = repository.getSubscription(team, subscription.id)!!
        assertEquals(DestinationStatus.BROKEN, stored.destinationStatus)
        assertEquals("bot-not-in-channel", stored.destinationError)
        assertTrue(repository.getLedger(subscription.id).isEmpty())
        assertEquals("FAILED", repository.latestDeliveries(listOf(subscription.id))[subscription.id]!!.status.name)
    }

    @Test
    fun `should retry transient failures and roll items into a new digest after giving up`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        val subscription = saveSubscription(weekdays = DayOfWeek.entries.toSet())
        notifier.digestResults += NotifierResult.Failure(502, "upstream-error", null)

        job.runOnce()
        now = now.plusSeconds(30)
        job.runOnce()

        assertEquals(1, notifier.sentDigests.size)
        assertTrue(repository.hasPendingDigest(subscription.id))

        notifier.digestResults += NotifierResult.Failure(504, "upstream-timeout", null)
        now = now.plus(Duration.ofMinutes(2))
        job.runOnce()

        assertEquals(2, notifier.sentDigests.size)
        assertTrue(repository.hasPendingDigest(subscription.id))

        now = now.plus(Duration.ofHours(25))
        job.runOnce()

        assertEquals(2, notifier.sentDigests.size)
        assertFalse(repository.hasPendingDigest(subscription.id))

        job.runOnce()

        assertEquals(3, notifier.sentDigests.size)
        val (first, retry, rolledOver) = notifier.sentDigests
        assertEquals(first.deliveryId, retry.deliveryId)
        assertNotEquals(first.deliveryId, rolledOver.deliveryId)
        assertEquals(listOf("CVE-2026-0001"), rolledOver.items.map { it.cveId })
        assertEquals(1, repository.getLedger(subscription.id).size)
    }

    @Test
    fun `should discard pending digest when the destination changes`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        val subscription = saveSubscription()
        notifier.digestResults += NotifierResult.Failure(502, "upstream-error", null)
        job.runOnce()
        assertTrue(repository.hasPendingDigest(subscription.id))

        service.update("member@nav.no", emptyList(), team, subscription.id, request().copy(channelId = "C9999999999"))
        now = now.plus(Duration.ofMinutes(5))
        job.runOnce()

        assertFalse(repository.hasPendingDigest(subscription.id))
        assertEquals(listOf("C0123456789"), notifier.sentDigests.map { it.destination.channelId })
        assertTrue(repository.getLedger(subscription.id).isEmpty())
    }

    @Test
    fun `should not schedule a digest when settings changed after they were read`() = runTest {
        val subscription = saveSubscription()

        val stale = repository.scheduleDigest(
            subscriptionId = subscription.id,
            expectedChangedAt = subscription.changedAt.minusSeconds(1),
            expectedNextDueAt = subscription.nextDueAt!!,
            nextDueAt = now.plus(Duration.ofDays(7)),
            periodEnd = now,
            digest = null,
        )

        assertFalse(stale)
        assertEquals(subscription.nextDueAt, repository.getSubscription(team, subscription.id)!!.nextDueAt)
    }

    @Test
    fun `should reject new subscription when the team limit is reached`() = runTest {
        val existing = saveSubscription()
        val another = existing.copy(id = UUID.randomUUID())

        assertFalse(repository.saveSubscription(another, emptyList(), maxPerTeam = 1))
        assertTrue(repository.saveSubscription(existing, emptyList(), maxPerTeam = 1))
        assertEquals(1, repository.countSubscriptions(team))
    }

    @Test
    fun `should baseline existing vulnerabilities when a subscription is created`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        val created = service.create("member@nav.no", emptyList(), team, request())
        val id = UUID.fromString(created.id)

        now = Instant.parse(created.nextDueAt!!).plusSeconds(60)
        job.runOnce()
        assertTrue(notifier.sentDigests.isEmpty())

        insertVulnerability("app-a", "CVE-2026-0002", "CRITICAL")
        now = now.plus(Duration.ofDays(7))
        job.runOnce()

        assertEquals(listOf("CVE-2026-0002"), notifier.sentDigests.single().items.map { it.cveId })
        assertEquals(2, repository.getLedger(id).size)
    }

    @Test
    fun `should defer baseline until the team sync completes`() = runTest {
        insertVulnerability("app-a", "CVE-2026-0001", "CRITICAL")
        setSyncComplete(false)
        val id = UUID.fromString(service.create("member@nav.no", emptyList(), team, request()).id)
        assertTrue(repository.getSubscription(team, id)!!.baselinePending)

        setSyncComplete(true)
        now = now.plus(Duration.ofDays(7))
        job.runOnce()

        assertTrue(notifier.sentDigests.isEmpty())
        assertEquals(1, repository.getLedger(id).size)
    }

    private fun request() = NotificationSubscriptionRequest(
        name = "Critical",
        threshold = RiskBand.IMMEDIATELY,
        channelId = "C0123456789",
        weekdays = listOf(Weekday.MONDAY),
        hour = 9,
    )

    private suspend fun saveSubscription(
        threshold: RiskBand = RiskBand.IMMEDIATELY,
        workloads: Set<String> = emptySet(),
        environments: Set<String> = emptySet(),
        weekdays: Set<DayOfWeek> = setOf(DayOfWeek.MONDAY),
    ): NotificationSubscription {
        val subscription = NotificationSubscription(
            id = UUID.randomUUID(),
            teamSlug = team,
            settings = SubscriptionSettings(
                name = "Digest",
                enabled = true,
                threshold = threshold,
                channelId = "C0123456789",
                workloads = workloads,
                environments = environments,
                weekdays = weekdays,
                hour = 9,
            ),
            channelName = "team-a",
            destinationStatus = DestinationStatus.OK,
            destinationError = null,
            baselinePending = false,
            nextDueAt = now.minusSeconds(60),
            lastDigestAt = now.minus(Duration.ofDays(7)),
            changedBy = "member@nav.no",
            changedAt = now.minus(Duration.ofDays(7)),
        )
        repository.saveSubscription(subscription, emptyList())
        return subscription
    }

    private fun setSyncComplete(complete: Boolean) = transaction(database) {
        TeamSyncMetadata.upsert(TeamSyncMetadata.teamSlug) {
            it[teamSlug] = team
            it[lastSyncedAt] = now
            it[lastSyncComplete] = complete
            it[createdAt] = now
            it[updatedAt] = now
        }
    }

    private fun insertVulnerability(app: String, cve: String, severity: String, environment: String = "prod-gcp"): Int =
        transaction(database) {
            Cves.insertIgnore {
                it[id] = cve
                it[Cves.severity] = severity
                it[createdAt] = now
                it[updatedAt] = now
            }
            WorkloadVulnerabilities.insert {
                it[teamSlug] = team
                it[appNaisId] = "$app-id"
                it[appName] = app
                it[appWorkloadType] = "app"
                it[appEnvironment] = environment
                it[appHasExternalIngress] = false
                it[appIngressTypes] = emptyList()
                it[cveId] = cve
                it[packageName] = "pkg:maven/lib@1.0.0"
                it[suppressed] = false
                it[discoveredAt] = now.minus(Duration.ofDays(1))
                it[lastSeenAt] = now
                it[syncTimestamp] = now
                it[createdAt] = now
                it[updatedAt] = now
            }[WorkloadVulnerabilities.id]
        }

    private fun insertGap(vulnerabilityId: Int, resolvedAt: Instant, reappearedAt: Instant) = transaction(database) {
        VulnerabilityResolutionGaps.insert {
            it[VulnerabilityResolutionGaps.vulnerabilityId] = vulnerabilityId
            it[VulnerabilityResolutionGaps.resolvedAt] = resolvedAt
            it[VulnerabilityResolutionGaps.reappearedAt] = reappearedAt
        }
    }
}
