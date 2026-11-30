package no.nav.tpt.infrastructure.datacollector

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kotlin.test.Test
import kotlin.time.Instant
import kotlinx.coroutines.test.runTest
import no.nav.tpt.infrastructure.datacollector.PreservationMode.OVERWRITE_SUPPRESSION
import no.nav.tpt.infrastructure.datacollector.Severity.HIGH
import no.nav.tpt.infrastructure.datacollector.Severity.LOW
import org.flywaydb.core.Flyway
import org.jetbrains.exposed.v1.jdbc.Database
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.testcontainers.containers.PostgreSQLContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers

@Testcontainers
class DataCollectorRepositoryTest {
    private val now = Instant.parse("2026-10-20T12:00:00Z")

    companion object {
        @Container
        private val postgresContainer = PostgreSQLContainer<Nothing>("postgres:17-alpine").apply {
            withDatabaseName("dcrepo_test")
            withUsername("test")
            withPassword("test")
        }

        private lateinit var repository: DataCollectorRepositoryImpl

        @JvmStatic
        @BeforeAll
        fun setUp() {
            postgresContainer.start()

            val hikariConfig = HikariConfig().apply {
                jdbcUrl = postgresContainer.jdbcUrl
                username = postgresContainer.username
                password = postgresContainer.password
                driverClassName = "org.postgresql.Driver"
            }
            val dataSource = HikariDataSource(hikariConfig)

            Flyway.configure()
                .dataSource(dataSource)
                .load()
                .migrate()

            val database = Database.connect(dataSource)
            repository = DataCollectorRepositoryImpl(database)
        }

        @JvmStatic
        @AfterAll
        fun tearDown() {
            postgresContainer.stop()
        }
    }

    @Test
    fun `store checks with good results and read them back`() = runTest {
        val checkResult = CheckResult.AllGood(name = "TheGoodCheck", whenChecked = now, suppressed = false)
        val crr = CheckResultsForRepo("navikt/firstRepo", listOf("firstTeam"),
            listOf(checkResult))
        repository.insert(crr)
        val expected = listOf(crr)
        val actual = repository.allForOwner(listOf("firstTeam"))
        assertEquals(expected, actual)
    }

    @Test
    fun `store checks with failures and read them back`() = runTest {
        val checkResult = CheckResult.NeedsWork(name = "TheFailingCheck", whenChecked = now, reasons = listOf("jau", "dill", "dall"), suppressed = false)
        val crr = CheckResultsForRepo("navikt/secondRepo", listOf("secondTeam"), listOf(checkResult))
        repository.insert(crr)
        val expected = listOf(crr)
        val actual = repository.allForOwner(listOf("secondTeam"))

        assertEquals(expected, actual)
    }

    @Test
    fun `all results for owner with multiple repos`() = runTest{
        val repoWithTeam4 = CheckResultsForRepo("navikt/thirdRepo", listOf("thirdTeam", "fourthTeam"), listOf(
            CheckResult.NeedsWork(name = "AnotherFailingCheck", whenChecked = now, reasons = listOf("yolo", "whats", "up"), suppressed = false),
            CheckResult.AllGood(name = "AnotherGoodCheck", whenChecked = now, suppressed = false)
        ))
        val repoWithoutTeam4 = CheckResultsForRepo("navikt/fourthRepo", listOf("thirdTeam"), listOf(
            CheckResult.NeedsWork(name = "AnotherFailingCheck", whenChecked = now, reasons = listOf("jau", "dill", "dall"), suppressed = false),
            CheckResult.AllGood(name = "AnotherGoodCheck", whenChecked = now, suppressed = false)
        ))
        repository.insert(repoWithTeam4)
        repository.insert(repoWithoutTeam4)

        val expected = listOf(repoWithTeam4)
        val actual = repository.allForOwner(listOf("fourthTeam"))
        assertEquals(expected, actual)
    }

    @Test
    fun `existing checks with same name and repo should be replaced`() = runTest {
        val checkResult1 = CheckResult.NeedsWork(name = "TheFailingCheck", whenChecked = now, reasons = listOf("jau", "dill", "dall"), suppressed = false)
        val checkResult2 = CheckResult.NeedsWork(name = "TheFailingCheck", desc = "a description", severity = LOW, whenChecked = now, reasons = listOf("jau", "dill", "replaced"), suppressed = false)
        val crr1 = CheckResultsForRepo("navikt/fifthRepo", listOf("anotherTeam"), listOf(checkResult1))
        val crr2 = CheckResultsForRepo("navikt/fifthRepo", listOf("anotherTeam"), listOf(checkResult2))
        repository.insert(crr1)
        repository.insert(crr2)
        val expected = listOf(crr2)
        val actual = repository.allForOwner(listOf("anotherTeam"))
        assertEquals(expected, actual)
    }

    @Test
    fun `added columns desc and severity are mapped correctly`() = runTest {
        val checkResult = CheckResult.AllGood(name = "TheGoodCheck", desc = "A thing", severity = HIGH, whenChecked = now, suppressed = false)
        val crr = CheckResultsForRepo("navikt/bogusRepo", listOf("bogusTeam"),
            listOf(checkResult))
        repository.insert(crr)
        val expected = listOf(crr)
        val actual = repository.allForOwner(listOf("bogusTeam"))
        assertEquals(expected, actual)
    }

    @Test
    fun `should replace checks across bare and owner-qualified repository names`() = runTest {
        val initial = CheckResultsForRepo(
            "transition-repo", listOf("transition-team"),
            listOf(CheckResult.NeedsWork("check", whenChecked = now, reasons = listOf("missing"), suppressed = false))
        )
        val updated = initial.copy(
            repoName = "navikt/transition-repo",
            results = listOf(CheckResult.AllGood("check", whenChecked = now, suppressed = false))
        )

        repository.insert(initial)
        assertEquals(listOf(initial.copy(repoName = updated.repoName)), repository.allForOwner(initial.repoOwners))

        repository.insert(updated)
        assertEquals(listOf(updated), repository.allForOwner(initial.repoOwners))

        repository.insert(initial)
        assertEquals(listOf(initial.copy(repoName = updated.repoName)), repository.allForOwner(initial.repoOwners))
    }

    @Test
    fun `should keep repositories with different owners separate`() = runTest {
        val navikt = CheckResultsForRepo(
            "shared-name", listOf("distinct-owner-team"),
            listOf(CheckResult.AllGood("check", whenChecked = now, suppressed = false))
        )
        val other = navikt.copy(repoName = "other/shared-name")

        repository.insert(navikt)
        repository.insert(other)

        assertEquals(
            setOf(navikt.copy(repoName = "navikt/shared-name"), other),
            repository.allForOwner(navikt.repoOwners).toSet()
        )
    }

    @Test
    fun `suppression status is preserved when updating`() = runTest {
        val crrOrig = CheckResultsForRepo(
            "navikt/reponame", listOf("yolo-team"),
            listOf(CheckResult.AllGood("check", whenChecked = now, suppressed = false))
        )
        val crrUpdated = CheckResultsForRepo(
            "navikt/reponame", listOf("yolo-team"),
            listOf(CheckResult.AllGood("check", whenChecked = now, suppressed = true))
        )
        repository.insert(crrOrig)
        val origReadBack = repository.allForOwner(listOf("yolo-team"))
        assertEquals(listOf(crrOrig), origReadBack)

        repository.insert(crrUpdated)
        val preservedReadBack = repository.allForOwner(listOf("yolo-team"))
        assertEquals(listOf(crrOrig), preservedReadBack)

        repository.insert(crrUpdated, OVERWRITE_SUPPRESSION)
        val overwrittenReadBack = repository.allForOwner(listOf("yolo-team"))
        assertEquals(listOf(crrUpdated), overwrittenReadBack)
    }

    @Test
    fun `explicitly update suppression status`() = runTest{
        val crr = CheckResultsForRepo(
            "navikt/reponame", listOf("some-team"),
            listOf(CheckResult.AllGood("check", whenChecked = now, suppressed = false))
        )
        repository.insert(crr)
        repository.setSuppression(crr.repoName, crr.results.first().name, true)
        val readBack = repository.allForOwner(listOf("some-team"))
        assertTrue(readBack.first().results.first().suppressed)
    }

    @Test
    fun `delete all checks for a repo`() = runTest{
        val team = "deletion-team"
        val crr = CheckResultsForRepo(
            "navikt/reponame", listOf(team),
            listOf(CheckResult.AllGood("check", whenChecked = now, suppressed = false),
                CheckResult.NeedsWork("othercheck", whenChecked = now, suppressed = false, reasons = listOf("thing")))
        )
        repository.insert(crr)
        repository.deleteChecksFor("navikt/reponame")
        val readBack = repository.allForOwner(listOf(team))
        assertTrue(readBack.isEmpty())
    }

}
