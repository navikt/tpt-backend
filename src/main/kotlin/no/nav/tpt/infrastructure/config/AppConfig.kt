package no.nav.tpt.infrastructure.config

import no.nav.tpt.domain.securitystatus.SecurityStatusConfig

data class AppConfig(
    val naisTokenIntrospectionEndpoint: String,
    val naisTokenRetrievalEndpoint: String,
    val naisApiUrl: String,
    val naisTokenFilePath: String,
    val dbJdbcUrl: String,
    val teamkatalogenUrl: String,
    val adminGroups: String?,
    val gcveApiUrl: String = "https://db.gcve.eu/api",
    val gcveApiKey: String? = null,
    val riskThresholdCritical: Double = DEFAULT_RISK_THRESHOLD_CRITICAL,
    val riskThresholdHigh: Double = DEFAULT_RISK_THRESHOLD_HIGH,
    val riskThresholdMedium: Double = DEFAULT_RISK_THRESHOLD_MEDIUM,
    val slaCriticalDays: Int = DEFAULT_SLA_CRITICAL_DAYS,
    val slaNonCriticalDays: Long = DEFAULT_SLA_NON_CRITICAL_DAYS,
    val securityStatus: SecurityStatusConfig = SecurityStatusConfig(),
    val copilotRemediation: CopilotRemediationConfig? = null,
    val notifierUrl: String = DEFAULT_NOTIFIER_URL,
    val notifierTokenTarget: String = "api://dev-gcp.appsec.appsec-notifiers/.default",
    val tptUrl: String = DEFAULT_TPT_URL,
) {
    companion object {
        const val DEFAULT_RISK_THRESHOLD_CRITICAL = 75.0
        const val DEFAULT_RISK_THRESHOLD_HIGH = 50.0
        const val DEFAULT_RISK_THRESHOLD_MEDIUM = 30.0
        const val DEFAULT_SLA_CRITICAL_DAYS = 7
        const val DEFAULT_SLA_NON_CRITICAL_DAYS = 60L
        const val DEFAULT_NOTIFIER_URL = "http://appsec-notifiers"
        const val DEFAULT_TPT_URL = "https://tpt.ansatt.nav.no"

        fun fromEnvironment(): AppConfig {
            val introspectionEndpoint = System.getenv("NAIS_TOKEN_INTROSPECTION_ENDPOINT")
                ?: error("NAIS_TOKEN_INTROSPECTION_ENDPOINT not configured")

            val tokenRetrievalEndpoint = System.getenv("NAIS_TOKEN_ENDPOINT")
                ?: "DoesNotMatterOutsideOfCluster"

            val naisApiUrl = System.getenv("NAIS_API_URL")
                ?: error("NAIS_API_URL not configured")

            val naisTokenFilePath = System.getenv("NAIS_SERVICE_ACCOUNT_TOKEN_PATH")
                ?: error("NAIS_SERVICE_ACCOUNT_TOKEN_PATH not configured")

            val dbJdbcUrl = System.getenv("NAIS_DATABASE_TPT_BACKEND_TPT_JDBC_URL")
                ?: error("NAIS_DATABASE_TPT_BACKEND_TPT_JDBC_URL not configured")

            val teamkatalogenUrl = System.getenv("TEAMKATALOGEN_URL") ?: error("TEAMKATALOGEN_URL not configured")

            val adminGroups = System.getenv("ADMIN_GROUPS")

            val gcveApiUrl = System.getenv("GCVE_API_URL") ?: "https://db.gcve.eu/api"
            val gcveApiKey = System.getenv("GCVE_API_KEY")

            val cluster = System.getenv("NAIS_CLUSTER_NAME") ?: "dev-gcp"

            return AppConfig(
                naisTokenIntrospectionEndpoint = introspectionEndpoint,
                naisTokenRetrievalEndpoint = tokenRetrievalEndpoint,
                naisApiUrl = naisApiUrl,
                naisTokenFilePath = naisTokenFilePath,
                dbJdbcUrl = dbJdbcUrl,
                teamkatalogenUrl = teamkatalogenUrl,
                adminGroups = adminGroups,
                gcveApiUrl = gcveApiUrl,
                gcveApiKey = gcveApiKey,
                slaCriticalDays = System.getenv("SLA_CRITICAL_DAYS")?.toIntOrNull() ?: DEFAULT_SLA_CRITICAL_DAYS,
                slaNonCriticalDays = System.getenv("SLA_NON_CRITICAL_DAYS")?.toLongOrNull() ?: DEFAULT_SLA_NON_CRITICAL_DAYS,
                securityStatus = securityStatusFromEnvironment(),
                copilotRemediation = CopilotRemediationConfig.fromEnvironment(),
                notifierUrl = System.getenv("NOTIFIER_URL") ?: DEFAULT_NOTIFIER_URL,
                notifierTokenTarget = "api://$cluster.appsec.appsec-notifiers/.default",
                tptUrl = System.getenv("TPT_URL") ?: DEFAULT_TPT_URL,
            )
        }

        private fun securityStatusFromEnvironment(): SecurityStatusConfig {
            val defaults = SecurityStatusConfig()
            return SecurityStatusConfig(
                deployMaxAgeDays = System.getenv("DEPLOY_MAX_AGE_DAYS")?.toLongOrNull() ?: defaults.deployMaxAgeDays,
                exposedRedDays = System.getenv("SECURITY_STATUS_RED_DAYS")?.toIntOrNull() ?: defaults.exposedRedDays,
                maintenanceYellowRatio = System.getenv("SECURITY_STATUS_MAINTENANCE_YELLOW_RATIO")?.toDoubleOrNull() ?: defaults.maintenanceYellowRatio,
                trendWindowDays = System.getenv("SECURITY_STATUS_TREND_WINDOW_DAYS")?.toLongOrNull() ?: defaults.trendWindowDays,
                trendStableRatio = System.getenv("SECURITY_STATUS_TREND_STABLE_RATIO")?.toDoubleOrNull() ?: defaults.trendStableRatio,
                historyMonths = System.getenv("SECURITY_STATUS_HISTORY_MONTHS")?.toLongOrNull() ?: defaults.historyMonths,
                levelNewWorkdays = System.getenv("SECURITY_STATUS_LEVEL_NEW_WORKDAYS")?.toIntOrNull() ?: defaults.levelNewWorkdays,
                levelChronicMonths = System.getenv("SECURITY_STATUS_LEVEL_CHRONIC_MONTHS")?.toLongOrNull() ?: defaults.levelChronicMonths,
            )
        }
    }
}
