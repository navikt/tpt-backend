package no.nav.tpt.plugins

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.UserAgent
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.util.AttributeKey
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.serialization.json.Json
import no.nav.tpt.domain.admin.AdminService
import no.nav.tpt.domain.securitystatus.SecurityStatusEvaluator
import no.nav.tpt.domain.user.AdminAuthorizationService
import no.nav.tpt.domain.user.UserContextService
import no.nav.tpt.domain.vulnerability.SlaConfig
import no.nav.tpt.domain.vulnerability.SlaPolicy
import no.nav.tpt.domain.vulnerability.VulnerabilityRepository
import no.nav.tpt.infrastructure.securitystatus.SecurityStatusService
import no.nav.tpt.infrastructure.securitystatus.WorkloadRepositoryImpl
import no.nav.tpt.infrastructure.admin.AdminReportRepository
import no.nav.tpt.infrastructure.admin.AdminReportRepositoryImpl
import no.nav.tpt.infrastructure.admin.AdminServiceImpl
import no.nav.tpt.infrastructure.auth.NaisTokenIntrospectionService
import no.nav.tpt.infrastructure.auth.TokenIntrospectionService
import no.nav.tpt.infrastructure.common.InMemoryCircuitBreaker
import no.nav.tpt.infrastructure.config.AppConfig
import no.nav.tpt.infrastructure.database.DatabaseFactory
import no.nav.tpt.infrastructure.datacollector.DataCollector
import no.nav.tpt.infrastructure.datacollector.DataCollectorRepositoryImpl
import no.nav.tpt.infrastructure.datacollector.DatacollectorRepository
import no.nav.tpt.infrastructure.datacollector.GitHubDataCollector
import no.nav.tpt.infrastructure.datacollector.RealDataCollector
import no.nav.tpt.infrastructure.datacollector.RealGitHubDataCollector
import no.nav.tpt.infrastructure.gcve.GcveClient
import no.nav.tpt.infrastructure.gcve.GcveRepository
import no.nav.tpt.infrastructure.gcve.GcveRepositoryImpl
import no.nav.tpt.infrastructure.gcve.GcveSyncService
import no.nav.tpt.infrastructure.enrichment.VulnerabilityEnrichmentService
import no.nav.tpt.infrastructure.enrichment.VulnerabilityEnrichmentServiceImpl
import no.nav.tpt.infrastructure.enrichment.VulnerabilityRiskAssessor
import no.nav.tpt.infrastructure.github.GitHubRepository
import no.nav.tpt.infrastructure.github.GitHubRepositoryImpl
import no.nav.tpt.infrastructure.github.GitHubVulnerabilityService
import no.nav.tpt.infrastructure.github.GitHubVulnerabilityServiceImpl
import no.nav.tpt.infrastructure.github.copilot.CopilotAgentTasksClientImpl
import no.nav.tpt.infrastructure.github.copilot.CopilotRemediationRepositoryImpl
import no.nav.tpt.infrastructure.github.copilot.CopilotRemediationService
import no.nav.tpt.infrastructure.github.copilot.GitHubUserAuthClientImpl
import no.nav.tpt.infrastructure.nais.NaisApiClient
import no.nav.tpt.infrastructure.nais.NaisApiService
import no.nav.tpt.infrastructure.notification.HttpNotifierClient
import no.nav.tpt.infrastructure.notification.NotificationDigestJob
import no.nav.tpt.infrastructure.notification.NotificationEvaluator
import no.nav.tpt.infrastructure.notification.NotificationRepositoryImpl
import no.nav.tpt.infrastructure.notification.NotificationService
import no.nav.tpt.infrastructure.sse.SseEventBus
import no.nav.tpt.infrastructure.sse.SseEventLogListener
import no.nav.tpt.infrastructure.sse.SseEventLogRepository
import no.nav.tpt.infrastructure.teamkatalogen.TeamkatalogenClient
import no.nav.tpt.infrastructure.teamkatalogen.TeamkatalogenService
import no.nav.tpt.infrastructure.teamkatalogen.TeamkatalogenServiceImpl
import no.nav.tpt.infrastructure.user.AdminAuthorizationServiceImpl
import no.nav.tpt.infrastructure.user.UserContextServiceImpl
import no.nav.tpt.infrastructure.vulnerability.VulnerabilityDataSyncJob
import no.nav.tpt.infrastructure.vulnerability.VulnerabilityRepositoryImpl
import no.nav.tpt.infrastructure.vulnerability.VulnerabilitySearchService
import no.nav.tpt.infrastructure.vulnerability.StaleTeamSyncTrigger
import no.nav.tpt.infrastructure.vulnerability.VulnerabilityTeamSyncService

@Suppress("unused")
class Dependencies(
    val appConfig: AppConfig,
    val tokenIntrospectionService: TokenIntrospectionService,
    val naisApiService: NaisApiService,
    val database: org.jetbrains.exposed.v1.jdbc.Database,
    val leaderElection: LeaderElection,
    val httpClient: HttpClient,
    val vulnerabilityEnrichmentService: VulnerabilityEnrichmentService,
    val teamkatalogenService: TeamkatalogenService,
    val userContextService: UserContextService,
    val adminAuthorizationService: AdminAuthorizationService,
    val adminService: AdminService,
    val gitHubRepository: GitHubRepository,
    val dataCollectorRepository: DatacollectorRepository,
    val gitHubVulnerabilityService: GitHubVulnerabilityService,
    val vulnerabilityDataSyncJob: VulnerabilityDataSyncJob,
    val vulnerabilitySearchService: VulnerabilitySearchService,
    val securityStatusService: SecurityStatusService,
    val vulnerabilityTeamSyncService: VulnerabilityTeamSyncService,
    val gcveRepository: GcveRepository,
    val gcveSyncService: GcveSyncService,
    val sseEventBus: SseEventBus,
    val sseEventLogRepository: SseEventLogRepository,
    val sseEventLogListener: SseEventLogListener?,
    val dataCollector: DataCollector,
    val gitHubDataCollector: GitHubDataCollector,
    val copilotRemediationService: CopilotRemediationService,
    val notificationService: NotificationService,
    val notificationDigestJob: NotificationDigestJob,
)

val DependenciesKey = AttributeKey<Dependencies>("Dependencies")

val DependenciesPlugin = createApplicationPlugin(name = "Dependencies") {
    val config = AppConfig.fromEnvironment()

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

    val tokenIntrospectionService = NaisTokenIntrospectionService(
        httpClient,
        config.naisTokenIntrospectionEndpoint
    )

    val naisApiClient = NaisApiClient(
        httpClient = httpClient,
        apiUrl = config.naisApiUrl,
        tokenFilePath = config.naisTokenFilePath
    )

    val database = DatabaseFactory.init(config)

    val leaderElection = LeaderElection(httpClient)

    val riskScorer = no.nav.tpt.domain.risk.DefaultRiskScorer()

    val teamkatalogenClient = TeamkatalogenClient(httpClient, config.teamkatalogenUrl)
    val teamkatalogenService = TeamkatalogenServiceImpl(teamkatalogenClient)

    val adminAuthorizationService = AdminAuthorizationServiceImpl(config.adminGroups)

    val userContextService = UserContextServiceImpl(naisApiClient, teamkatalogenService, adminAuthorizationService)

    val gitHubRepository = GitHubRepositoryImpl(database)

    val dataCollectorRepository = DataCollectorRepositoryImpl(database)

    val slaPolicy = SlaPolicy(SlaConfig(
        criticalDays = config.slaCriticalDays,
        nonCriticalDays = config.slaNonCriticalDays,
    ))

    val vulnerabilityRepository: VulnerabilityRepository = VulnerabilityRepositoryImpl(slaPolicy)

    val workloadRepository = WorkloadRepositoryImpl()

    val sseEventBus = SseEventBus()
    val sseEventLogRepository = SseEventLogRepository(database)
    val sseEventLogListener = SseEventLogListener(
        connectionFactory = { java.sql.DriverManager.getConnection(config.dbJdbcUrl) },
        eventLog = sseEventLogRepository,
        eventBus = sseEventBus,
    )

    val vulnerabilityTeamSyncService = VulnerabilityTeamSyncService(
        naisApiService = naisApiClient,
        vulnerabilityRepository = vulnerabilityRepository,
        sseEventPublisher = sseEventLogRepository,
        workloadRepository = workloadRepository,
        resolvedRetention = java.time.Duration.ofDays(
            config.securityStatus.historyMonths * 31 + config.securityStatus.trendWindowDays
        ),
    )

    val staleTeamSyncTrigger = StaleTeamSyncTrigger(
        vulnerabilityRepository = vulnerabilityRepository,
        vulnerabilityTeamSyncService = vulnerabilityTeamSyncService,
        backgroundScope = CoroutineScope(application.coroutineContext + Dispatchers.IO),
    )

    val adminReportRepository: AdminReportRepository = AdminReportRepositoryImpl(database)

    val gcveCircuitBreaker = InMemoryCircuitBreaker(failureThreshold = 3, openDurationSeconds = 300)
    val gcveClient = GcveClient(httpClient, config.gcveApiUrl, config.gcveApiKey, gcveCircuitBreaker)
    val gcveRepository = GcveRepositoryImpl(database)
    val gcveSyncService = GcveSyncService(gcveClient, gcveRepository, sseEventLogRepository)

    val riskAssessor = VulnerabilityRiskAssessor(gcveRepository, riskScorer)

    val vulnService = VulnerabilityEnrichmentServiceImpl(
        vulnerabilityRepository = vulnerabilityRepository,
        userContextService = userContextService,
        riskAssessor = riskAssessor,
        staleTeamSyncTrigger = staleTeamSyncTrigger,
    )

    val gitHubVulnerabilityService = GitHubVulnerabilityServiceImpl(
        gitHubRepository = gitHubRepository,
        userContextService = userContextService,
        riskAssessor = riskAssessor,
    )

    val vulnerabilityDataSyncJob = VulnerabilityDataSyncJob(
        naisApiService = naisApiClient,
        vulnerabilityTeamSyncService = vulnerabilityTeamSyncService,
        vulnerabilityRepository = vulnerabilityRepository,
        adminReportRepository = adminReportRepository,
    )

    val vulnerabilitySearchService = VulnerabilitySearchService(vulnerabilityRepository)

    val securityStatusService = SecurityStatusService(
        vulnerabilityRepository = vulnerabilityRepository,
        workloadRepository = workloadRepository,
        evaluator = SecurityStatusEvaluator(slaPolicy, config.securityStatus),
        staleTeamSyncTrigger = staleTeamSyncTrigger,
        config = config.securityStatus,
    )

    val adminService = AdminServiceImpl(
        adminReportRepository = adminReportRepository,
    )

    val dataCollector =
        RealDataCollector(httpClient = httpClient, naisTokenEndpoint = config.naisTokenRetrievalEndpoint, storage = dataCollectorRepository)

    val gitHubDataCollector =
        RealGitHubDataCollector(httpClient = httpClient, naisTokenEndpoint = config.naisTokenRetrievalEndpoint)

    val copilotRemediationService = CopilotRemediationService(
        authClient = config.copilotRemediation?.let { GitHubUserAuthClientImpl(httpClient, it) },
        tasksClient = CopilotAgentTasksClientImpl(
            httpClient,
            config.copilotRemediation?.gitHubApiUrl ?: "https://api.github.com",
        ),
        remediationRepository = CopilotRemediationRepositoryImpl(database),
        userContextService = userContextService,
        gitHubRepository = gitHubRepository,
        vulnerabilityRepository = vulnerabilityRepository,
        gitHubVulnerabilityService = gitHubVulnerabilityService,
        vulnerabilityEnrichmentService = vulnService,
    )

    val notificationRepository = NotificationRepositoryImpl(database)
    val notificationEvaluator = NotificationEvaluator(
        repository = notificationRepository,
        riskAssessor = riskAssessor,
        immediatelyThreshold = config.riskThresholdCritical,
        prioritizeThreshold = config.riskThresholdHigh,
    )
    val notifierClient = HttpNotifierClient(
        httpClient = httpClient,
        baseUrl = config.notifierUrl,
        naisTokenEndpoint = config.naisTokenRetrievalEndpoint,
        tokenTarget = config.notifierTokenTarget,
    )
    val notificationService = NotificationService(
        repository = notificationRepository,
        evaluator = notificationEvaluator,
        notifierClient = notifierClient,
        naisApiService = naisApiClient,
        userContextService = userContextService,
        adminAuthorizationService = adminAuthorizationService,
    )
    val notificationDigestJob = NotificationDigestJob(
        repository = notificationRepository,
        evaluator = notificationEvaluator,
        notifierClient = notifierClient,
        tptUrl = config.tptUrl,
    )

    val dependencies = Dependencies(
        appConfig = config,
        tokenIntrospectionService = tokenIntrospectionService,
        naisApiService = naisApiClient,
        database = database,
        leaderElection = leaderElection,
        httpClient = httpClient,
        vulnerabilityEnrichmentService = vulnService,
        teamkatalogenService = teamkatalogenService,
        userContextService = userContextService,
        adminAuthorizationService = adminAuthorizationService,
        adminService = adminService,
        gitHubRepository = gitHubRepository,
        dataCollectorRepository = dataCollectorRepository,
        gitHubVulnerabilityService = gitHubVulnerabilityService,
        vulnerabilityDataSyncJob = vulnerabilityDataSyncJob,
        vulnerabilitySearchService = vulnerabilitySearchService,
        securityStatusService = securityStatusService,
        vulnerabilityTeamSyncService = vulnerabilityTeamSyncService,
        gcveRepository = gcveRepository,
        gcveSyncService = gcveSyncService,
        sseEventBus = sseEventBus,
        sseEventLogRepository = sseEventLogRepository,
        sseEventLogListener = sseEventLogListener,
        dataCollector = dataCollector,
        gitHubDataCollector = gitHubDataCollector,
        copilotRemediationService = copilotRemediationService,
        notificationService = notificationService,
        notificationDigestJob = notificationDigestJob,
    )

    application.attributes.put(DependenciesKey, dependencies)
}

val Application.dependencies: Dependencies
    get() = attributes[DependenciesKey]

val ApplicationCall.dependencies: Dependencies
    get() = application.dependencies
