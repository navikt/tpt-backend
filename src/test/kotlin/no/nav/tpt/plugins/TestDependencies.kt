package no.nav.tpt.plugins

import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.auth.principal
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation as ServerContentNegotiation
import io.ktor.server.routing.*
import io.ktor.server.sse.SSE
import kotlinx.serialization.json.Json
import no.nav.tpt.infrastructure.auth.MockTokenIntrospectionService
import no.nav.tpt.infrastructure.auth.TokenIntrospectionService
import no.nav.tpt.infrastructure.config.AppConfig
import no.nav.tpt.infrastructure.enrichment.VulnerabilityEnrichmentServiceImpl
import no.nav.tpt.infrastructure.github.GitHubRepository
import no.nav.tpt.infrastructure.github.GitHubVulnerabilityServiceImpl
import no.nav.tpt.infrastructure.nais.NaisApiService
import no.nav.tpt.infrastructure.sse.SseEventBus
import no.nav.tpt.infrastructure.sse.SseEventLogRepository
import no.nav.tpt.infrastructure.teamkatalogen.MockTeamkatalogenService
import no.nav.tpt.infrastructure.teamkatalogen.TeamkatalogenService
import no.nav.tpt.infrastructure.user.UserContextServiceImpl
import no.nav.tpt.infrastructure.nais.MockNaisApiService
import no.nav.tpt.domain.user.UserContextService
import no.nav.tpt.routes.adminRoutes
import no.nav.tpt.routes.configRoutes
import no.nav.tpt.routes.naisRoutes
import no.nav.tpt.routes.sseRoutes
import no.nav.tpt.routes.gitHubVulnerabilityRoutes
import no.nav.tpt.routes.securityStatusRoutes
import no.nav.tpt.routes.vulnerabilityRoutes
import no.nav.tpt.routes.vulnerabilitySearchRoutes
import kotlin.time.Duration.Companion.seconds
import no.nav.tpt.infrastructure.datacollector.DatacollectorRepository
import no.nav.tpt.infrastructure.datacollector.FakeDataCollector
import no.nav.tpt.infrastructure.datacollector.FakeDatacollectorRepository
import no.nav.tpt.infrastructure.datacollector.FakeGitHubDataCollector
import no.nav.tpt.routes.dataCollectorCallbackRoutes
import no.nav.tpt.routes.dataCollectorRoutes
import no.nav.tpt.routes.copilotRemediationRoutes
import no.nav.tpt.infrastructure.github.copilot.CopilotAgentTasksClient
import no.nav.tpt.infrastructure.github.copilot.CopilotRemediationRepository
import no.nav.tpt.infrastructure.github.copilot.CopilotRemediationService
import no.nav.tpt.infrastructure.github.copilot.FakeCopilotAgentTasksClient
import no.nav.tpt.infrastructure.github.copilot.GitHubUserAuthClient
import no.nav.tpt.infrastructure.github.copilot.InMemoryCopilotRemediationRepository
import no.nav.tpt.infrastructure.notification.FakeNotifierClient
import no.nav.tpt.infrastructure.notification.InMemoryNotificationRepository
import no.nav.tpt.infrastructure.notification.NotificationDigestJob
import no.nav.tpt.infrastructure.notification.NotificationEvaluator
import no.nav.tpt.infrastructure.notification.NotificationRepository
import no.nav.tpt.infrastructure.notification.NotificationService
import no.nav.tpt.infrastructure.notification.NotifierClient
import no.nav.tpt.routes.notificationRoutes

fun Application.installTestDependencies(
    tokenIntrospectionService: TokenIntrospectionService = MockTokenIntrospectionService(),
    naisApiService: NaisApiService = MockNaisApiService(),
    teamkatalogenService: TeamkatalogenService = MockTeamkatalogenService(),
    userContextService: UserContextService? = null,
    adminAuthorizationService: no.nav.tpt.domain.user.AdminAuthorizationService? = null,
    httpClient: HttpClient? = null,
    vulnerabilityRepository: no.nav.tpt.infrastructure.vulnerability.MockVulnerabilityRepository? = null,
    gitHubDataCollector: no.nav.tpt.infrastructure.datacollector.GitHubDataCollector = FakeGitHubDataCollector(),
    gitHubRepository: GitHubRepository? = null,
    dataCollectorRepository: DatacollectorRepository? = null,
    sseEventLogRepository: SseEventLogRepository? = null,
    copilotAuthClient: GitHubUserAuthClient? = null,
    copilotTasksClient: CopilotAgentTasksClient = FakeCopilotAgentTasksClient(),
    copilotRemediationRepository: CopilotRemediationRepository = InMemoryCopilotRemediationRepository(),
    notificationRepository: NotificationRepository = InMemoryNotificationRepository(),
    notifierClient: NotifierClient = FakeNotifierClient(),
) {
    val client = httpClient ?: HttpClient(MockEngine) {
        engine {
            addHandler { request ->
                error("Unexpected HTTP request in test: ${request.url}")
            }
        }
        install(ContentNegotiation) {
            json(Json {
                prettyPrint = true
                isLenient = true
                ignoreUnknownKeys = true
            })
        }
    }

    val testConfig = AppConfig(
        naisTokenIntrospectionEndpoint = "http://test-introspection",
        naisApiUrl = "http://test-nais-api",
        naisTokenFilePath = "test-token",
        dbJdbcUrl = "jdbc:postgresql://localhost:5432/test_db?user=test&password=test",
        teamkatalogenUrl = "http://localhost:8080/mock-teamkatalogen",
        adminGroups = null,
        naisTokenRetrievalEndpoint = "http://localhost:8080/token"
    )

    val riskScorer = no.nav.tpt.domain.risk.DefaultRiskScorer()

    val actualAdminAuthorizationService = adminAuthorizationService ?: no.nav.tpt.infrastructure.user.AdminAuthorizationServiceImpl()
    val actualUserContextService = userContextService ?: UserContextServiceImpl(naisApiService, teamkatalogenService, actualAdminAuthorizationService)

    val mockVulnerabilityRepository = vulnerabilityRepository ?: no.nav.tpt.infrastructure.vulnerability.MockVulnerabilityRepository()

    val stubDatabase = org.jetbrains.exposed.v1.jdbc.Database.connect(
        url = "jdbc:postgresql://stub:5432/stub",
        driver = "org.postgresql.Driver",
        user = "stub",
        password = "stub"
    )

    val sseEventBus = SseEventBus()
    val resolvedSseEventLogRepository = sseEventLogRepository ?: SseEventLogRepository(stubDatabase)

    val mockVulnerabilityTeamSyncService = no.nav.tpt.infrastructure.vulnerability.VulnerabilityTeamSyncService(
        naisApiService = naisApiService,
        vulnerabilityRepository = mockVulnerabilityRepository,
    )

    val staleTeamSyncTrigger = no.nav.tpt.infrastructure.vulnerability.StaleTeamSyncTrigger(
        vulnerabilityRepository = mockVulnerabilityRepository,
        vulnerabilityTeamSyncService = mockVulnerabilityTeamSyncService,
        backgroundScope = this,
    )

    val mockGcveRepository = no.nav.tpt.infrastructure.gcve.InMemoryGcveRepository()
    val mockGcveClient = no.nav.tpt.infrastructure.gcve.GcveClient(client, "http://localhost:8080/mock-gcve-api")
    val mockGcveSyncService = no.nav.tpt.infrastructure.gcve.GcveSyncService(
        mockGcveClient,
        mockGcveRepository,
        resolvedSseEventLogRepository,
    )

    val riskAssessor = no.nav.tpt.infrastructure.enrichment.VulnerabilityRiskAssessor(mockGcveRepository, riskScorer)

    val vulnService = VulnerabilityEnrichmentServiceImpl(
        vulnerabilityRepository = mockVulnerabilityRepository,
        userContextService = actualUserContextService,
        riskAssessor = riskAssessor,
        staleTeamSyncTrigger = staleTeamSyncTrigger,
    )

    val mockLeaderElection = LeaderElection(client)

    val resolvedGitHubRepository: GitHubRepository = gitHubRepository ?: no.nav.tpt.infrastructure.github.MockGitHubRepository()

    val gitHubVulnerabilityService = GitHubVulnerabilityServiceImpl(
        gitHubRepository = resolvedGitHubRepository,
        userContextService = actualUserContextService,
        riskAssessor = riskAssessor,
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
        staleTeamSyncTrigger = staleTeamSyncTrigger,
        config = no.nav.tpt.domain.securitystatus.SecurityStatusConfig(),
    )

    val mockAdminService = no.nav.tpt.infrastructure.admin.AdminServiceImpl(
        adminReportRepository = mockAdminReportRepository,
    )

    val dataCollector = FakeDataCollector()

    val datacollectorRepository = dataCollectorRepository ?: FakeDatacollectorRepository()

    val notificationEvaluator = NotificationEvaluator(
        repository = notificationRepository,
        riskAssessor = riskAssessor,
        immediatelyThreshold = testConfig.riskThresholdCritical,
        prioritizeThreshold = testConfig.riskThresholdHigh,
    )

    val dependencies = Dependencies(
        appConfig = testConfig,
        tokenIntrospectionService = tokenIntrospectionService,
        naisApiService = naisApiService,
        database = stubDatabase,
        leaderElection = mockLeaderElection,
        httpClient = client,
        vulnerabilityEnrichmentService = vulnService,
        teamkatalogenService = teamkatalogenService,
        userContextService = actualUserContextService,
        adminAuthorizationService = actualAdminAuthorizationService,
        adminService = mockAdminService,
        gitHubRepository = resolvedGitHubRepository,
        dataCollectorRepository = datacollectorRepository,
        gitHubVulnerabilityService = gitHubVulnerabilityService,
        vulnerabilityDataSyncJob = mockVulnerabilityDataSyncJob,
        vulnerabilitySearchService = mockVulnerabilitySearchService,
        securityStatusService = mockSecurityStatusService,
        vulnerabilityTeamSyncService = mockVulnerabilityTeamSyncService,
        gcveRepository = mockGcveRepository,
        gcveSyncService = mockGcveSyncService,
        sseEventBus = sseEventBus,
        sseEventLogRepository = resolvedSseEventLogRepository,
        sseEventLogListener = null,
        dataCollector = dataCollector,
        gitHubDataCollector = gitHubDataCollector,
        copilotRemediationService = CopilotRemediationService(
            authClient = copilotAuthClient,
            tasksClient = copilotTasksClient,
            remediationRepository = copilotRemediationRepository,
            userContextService = actualUserContextService,
            gitHubRepository = resolvedGitHubRepository,
            vulnerabilityRepository = mockVulnerabilityRepository,
            gitHubVulnerabilityService = gitHubVulnerabilityService,
            vulnerabilityEnrichmentService = vulnService,
        ),
        notificationService = NotificationService(
            repository = notificationRepository,
            evaluator = notificationEvaluator,
            notifierClient = notifierClient,
            naisApiService = naisApiService,
            userContextService = actualUserContextService,
            adminAuthorizationService = actualAdminAuthorizationService,
        ),
        notificationDigestJob = NotificationDigestJob(
            repository = notificationRepository,
            evaluator = notificationEvaluator,
            notifierClient = notifierClient,
            tptUrl = testConfig.tptUrl,
        ),
    )

    attributes.put(DependenciesKey, dependencies)
}

fun Application.testModule(
    tokenIntrospectionService: TokenIntrospectionService = MockTokenIntrospectionService(),
    naisApiService: NaisApiService = MockNaisApiService(),
    teamkatalogenService: TeamkatalogenService = MockTeamkatalogenService(),
    adminAuthorizationService: no.nav.tpt.domain.user.AdminAuthorizationService? = null,
    vulnerabilityRepository: no.nav.tpt.infrastructure.vulnerability.MockVulnerabilityRepository? = null,
    gitHubDataCollector: no.nav.tpt.infrastructure.datacollector.GitHubDataCollector = no.nav.tpt.infrastructure.datacollector.FakeGitHubDataCollector(),
    gitHubRepository: GitHubRepository? = null,
    userContextService: UserContextService? = null,
    dataCollectorRepository: DatacollectorRepository? = null,
    sseEventLogRepository: SseEventLogRepository? = null,
    copilotAuthClient: GitHubUserAuthClient? = null,
    copilotTasksClient: CopilotAgentTasksClient = FakeCopilotAgentTasksClient(),
    copilotRemediationRepository: CopilotRemediationRepository = InMemoryCopilotRemediationRepository(),
    notificationRepository: NotificationRepository = InMemoryNotificationRepository(),
    notifierClient: NotifierClient = FakeNotifierClient(),
) {
    installTestDependencies(
        tokenIntrospectionService,
        naisApiService,
        teamkatalogenService,
        adminAuthorizationService = adminAuthorizationService,
        vulnerabilityRepository = vulnerabilityRepository,
        gitHubDataCollector = gitHubDataCollector,
        gitHubRepository = gitHubRepository,
        userContextService = userContextService,
        dataCollectorRepository = dataCollectorRepository,
        sseEventLogRepository = sseEventLogRepository,
        copilotAuthClient = copilotAuthClient,
        copilotTasksClient = copilotTasksClient,
        copilotRemediationRepository = copilotRemediationRepository,
        notificationRepository = notificationRepository,
        notifierClient = notifierClient,
    )

    install(SSE)
    install(ServerContentNegotiation) {
        json(Json {
            prettyPrint = true
            isLenient = true
        })
    }

    configureAuthentication(dependencies.tokenIntrospectionService)
    configureStatusPages()

    routing {
        naisRoutes()
        configRoutes()
        vulnerabilityRoutes()
        gitHubVulnerabilityRoutes()
        vulnerabilitySearchRoutes()
        securityStatusRoutes()
        adminRoutes()
        sseRoutes(dependencies.sseEventBus)
        dataCollectorRoutes()
        dataCollectorCallbackRoutes()
        copilotRemediationRoutes()
        notificationRoutes()
    }
}
