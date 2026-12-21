package no.nav.tpt.plugins

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import io.ktor.client.*
import io.ktor.client.engine.cio.*
import io.ktor.client.plugins.UserAgent
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import kotlinx.serialization.json.Json
import no.nav.tpt.domain.user.UserContextService
import no.nav.tpt.infrastructure.auth.MockTokenIntrospectionService
import no.nav.tpt.infrastructure.auth.TokenIntrospectionService
import no.nav.tpt.infrastructure.config.AppConfig
import no.nav.tpt.infrastructure.datacollector.FakeDataCollector
import no.nav.tpt.infrastructure.datacollector.FakeDatacollectorRepository
import no.nav.tpt.infrastructure.datacollector.FakeGitHubDataCollector
import no.nav.tpt.infrastructure.github.GitHubRepository
import no.nav.tpt.infrastructure.github.MockGitHubRepositoryWithData
import no.nav.tpt.infrastructure.github.MockGitHubVulnerabilityService
import no.nav.tpt.infrastructure.nais.MockNaisApiService
import no.nav.tpt.infrastructure.nais.NaisApiService
import no.nav.tpt.infrastructure.sse.SseEventBus
import no.nav.tpt.infrastructure.sse.SseEventLogListener
import no.nav.tpt.infrastructure.sse.SseEventLogRepository
import no.nav.tpt.infrastructure.teamkatalogen.MockTeamkatalogenService
import no.nav.tpt.infrastructure.teamkatalogen.TeamkatalogenService
import no.nav.tpt.infrastructure.user.UserContextServiceImpl
import no.nav.tpt.infrastructure.enrichment.MockVulnerabilityEnrichmentService
import no.nav.tpt.infrastructure.github.GitHubVulnerabilityServiceImpl
import org.flywaydb.core.Flyway
import org.jetbrains.exposed.v1.jdbc.Database
import org.testcontainers.containers.PostgreSQLContainer
import org.testcontainers.utility.DockerImageName

private var postgresContainer: PostgreSQLContainer<*>? = null

fun getOrCreatePostgresContainer(): PostgreSQLContainer<*> {
    if (postgresContainer == null) {
        postgresContainer = PostgreSQLContainer(DockerImageName.parse("postgres:17"))
            .withDatabaseName("tpt")
            .withUsername("tpt")
            .withPassword("tpt")
        postgresContainer!!.start()
    }
    return postgresContainer!!
}

val LocalDevDependenciesPlugin = createApplicationPlugin(name = "LocalDevDependencies") {
    val postgres = getOrCreatePostgresContainer()

    val httpClient = HttpClient(CIO) {
        install(UserAgent) {
            agent = "tpt-backend (+https://github.com/navikt/tpt-backend)"
        }
        install(ContentNegotiation) {
            json(Json {
                prettyPrint = true
                isLenient = true
                ignoreUnknownKeys = true
                explicitNulls = false
                coerceInputValues = true
            })
        }
    }

    val tokenIntrospectionService: TokenIntrospectionService = MockTokenIntrospectionService()
    val naisApiService: NaisApiService = MockNaisApiService(
        mockTeamMemberships = listOf("team-lokal-utvikler", "team-b", "team-c")
    )
    val teamkatalogenService: TeamkatalogenService = MockTeamkatalogenService()
    val adminAuthorizationService = no.nav.tpt.infrastructure.user.AdminAuthorizationServiceImpl()
    val userContextService: UserContextService = UserContextServiceImpl(naisApiService, teamkatalogenService, adminAuthorizationService)

    val hikariConfig = HikariConfig().apply {
        jdbcUrl = postgres.jdbcUrl
        username = postgres.username
        password = postgres.password
        driverClassName = "org.postgresql.Driver"
        maximumPoolSize = 10
        minimumIdle = 2
        connectionTimeout = 30000
        isAutoCommit = false
        transactionIsolation = "TRANSACTION_REPEATABLE_READ"
    }
    val dataSource = HikariDataSource(hikariConfig)

    val flyway = Flyway.configure()
        .dataSource(dataSource)
        .locations("classpath:db/migration")
        .load()
    flyway.migrate()

    val database = Database.connect(dataSource)
    val sseEventBus = SseEventBus()
    val sseEventLogRepository = SseEventLogRepository(database)
    val sseEventLogListener = SseEventLogListener(
        connectionFactory = {
            java.sql.DriverManager.getConnection(postgres.jdbcUrl, postgres.username, postgres.password)
        },
        eventLog = sseEventLogRepository,
        eventBus = sseEventBus,
    )

    val leaderElection = LeaderElection(httpClient)

    val gitHubRepository: GitHubRepository = MockGitHubRepositoryWithData()

    val localGcveRepository = no.nav.tpt.infrastructure.gcve.InMemoryGcveRepository()

    val vulnService = MockVulnerabilityEnrichmentService()

    val fallbackGitHubVulnerabilityService = GitHubVulnerabilityServiceImpl(
        gitHubRepository = gitHubRepository,
        userContextService = userContextService,
        riskAssessor = no.nav.tpt.infrastructure.enrichment.VulnerabilityRiskAssessor(
            localGcveRepository,
            no.nav.tpt.domain.risk.DefaultRiskScorer(),
        ),
    )
    val gitHubVulnerabilityService = MockGitHubVulnerabilityService(fallbackGitHubVulnerabilityService)

    val mockVulnerabilityRepository = no.nav.tpt.infrastructure.vulnerability.MockVulnerabilityRepository.withSampleData()
    
    val mockVulnerabilityTeamSyncService = no.nav.tpt.infrastructure.vulnerability.VulnerabilityTeamSyncService(
        naisApiService = naisApiService,
        vulnerabilityRepository = mockVulnerabilityRepository,
        sseEventPublisher = sseEventLogRepository,
    )
    
    val mockAdminReportRepository = no.nav.tpt.infrastructure.admin.InMemoryAdminReportRepository()

    val mockVulnerabilityDataSyncJob = no.nav.tpt.infrastructure.vulnerability.VulnerabilityDataSyncJob(
        naisApiService = naisApiService,
        vulnerabilityTeamSyncService = mockVulnerabilityTeamSyncService,
        vulnerabilityRepository = mockVulnerabilityRepository,
        adminReportRepository = mockAdminReportRepository,
        teamDelayMs = 1000
    )
    
    val mockVulnerabilitySearchService = no.nav.tpt.infrastructure.vulnerability.VulnerabilitySearchService(
        vulnerabilityRepository = mockVulnerabilityRepository,
    )
    
    val mockSecurityStatusService = no.nav.tpt.infrastructure.securitystatus.SecurityStatusService(
        vulnerabilityRepository = mockVulnerabilityRepository,
        workloadRepository = no.nav.tpt.infrastructure.securitystatus.InMemoryWorkloadRepository(),
        evaluator = no.nav.tpt.domain.securitystatus.SecurityStatusEvaluator(
            no.nav.tpt.domain.vulnerability.SlaPolicy(),
            no.nav.tpt.domain.securitystatus.SecurityStatusConfig(),
        ),
        staleTeamSyncTrigger = no.nav.tpt.infrastructure.vulnerability.StaleTeamSyncTrigger(
            mockVulnerabilityRepository,
            mockVulnerabilityTeamSyncService,
            kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO),
        ),
        config = no.nav.tpt.domain.securitystatus.SecurityStatusConfig(),
    )

    val mockAdminService = no.nav.tpt.infrastructure.admin.AdminServiceImpl(
        adminReportRepository = mockAdminReportRepository,
    )

    val config = AppConfig(
        naisTokenIntrospectionEndpoint = "http://localhost:8080/mock-introspection",
        naisApiUrl = "http://localhost:8080/mock-nais-api",
        naisTokenFilePath = "mock-token",
        dbJdbcUrl = postgres.jdbcUrl,
        teamkatalogenUrl = "http://localhost:8080/mock-teamkatalogen",
        adminGroups = null,
        naisTokenRetrievalEndpoint = "http://localhost:8080/token",
        copilotRemediation = no.nav.tpt.infrastructure.config.CopilotRemediationConfig.fromEnvironment(),
    )

    val localGcveClient = no.nav.tpt.infrastructure.gcve.GcveClient(httpClient, "https://db.gcve.eu/api")
    val dataCollector = FakeDataCollector()
    val datacollectorRepository = FakeDatacollectorRepository()

    val notificationRepository = no.nav.tpt.infrastructure.notification.NotificationRepositoryImpl(database)
    val notifierClient = no.nav.tpt.infrastructure.notification.FakeNotifierClient()
    val notificationEvaluator = no.nav.tpt.infrastructure.notification.NotificationEvaluator(
        repository = notificationRepository,
        riskAssessor = no.nav.tpt.infrastructure.enrichment.VulnerabilityRiskAssessor(
            localGcveRepository,
            no.nav.tpt.domain.risk.DefaultRiskScorer(),
        ),
        immediatelyThreshold = config.riskThresholdCritical,
        prioritizeThreshold = config.riskThresholdHigh,
    )

    val dependencies = Dependencies(
        appConfig = config,
        tokenIntrospectionService = tokenIntrospectionService,
        naisApiService = naisApiService,
        database = database,
        leaderElection = leaderElection,
        httpClient = httpClient,
        vulnerabilityEnrichmentService = vulnService,
        teamkatalogenService = teamkatalogenService,
        userContextService = userContextService,
        adminAuthorizationService = adminAuthorizationService,
        adminService = mockAdminService,
        gitHubRepository = gitHubRepository,
        dataCollectorRepository = datacollectorRepository,
        gitHubVulnerabilityService = gitHubVulnerabilityService,
        vulnerabilityDataSyncJob = mockVulnerabilityDataSyncJob,
        vulnerabilitySearchService = mockVulnerabilitySearchService,
        securityStatusService = mockSecurityStatusService,
        vulnerabilityTeamSyncService = mockVulnerabilityTeamSyncService,
        gcveRepository = localGcveRepository,
        gcveSyncService = no.nav.tpt.infrastructure.gcve.GcveSyncService(
            localGcveClient,
            localGcveRepository,
            sseEventLogRepository,
        ),
        sseEventBus = sseEventBus,
        sseEventLogRepository = sseEventLogRepository,
        sseEventLogListener = sseEventLogListener,
        dataCollector = dataCollector,
        gitHubDataCollector = FakeGitHubDataCollector(),
        copilotRemediationService = no.nav.tpt.infrastructure.github.copilot.CopilotRemediationService(
            authClient = config.copilotRemediation?.let {
                no.nav.tpt.infrastructure.github.copilot.GitHubUserAuthClientImpl(httpClient, it)
            },
            tasksClient = no.nav.tpt.infrastructure.github.copilot.CopilotAgentTasksClientImpl(
                httpClient,
                "https://api.github.com",
            ),
            remediationRepository = no.nav.tpt.infrastructure.github.copilot.CopilotRemediationRepositoryImpl(database),
            userContextService = userContextService,
            gitHubRepository = gitHubRepository,
            vulnerabilityRepository = mockVulnerabilityRepository,
            gitHubVulnerabilityService = gitHubVulnerabilityService,
            vulnerabilityEnrichmentService = vulnService,
        ),
        notificationService = no.nav.tpt.infrastructure.notification.NotificationService(
            repository = notificationRepository,
            evaluator = notificationEvaluator,
            notifierClient = notifierClient,
            naisApiService = naisApiService,
            userContextService = userContextService,
            adminAuthorizationService = adminAuthorizationService,
        ),
        notificationDigestJob = no.nav.tpt.infrastructure.notification.NotificationDigestJob(
            repository = notificationRepository,
            evaluator = notificationEvaluator,
            notifierClient = notifierClient,
            tptUrl = config.tptUrl,
        ),
    )

    application.attributes.put(DependenciesKey, dependencies)

}
