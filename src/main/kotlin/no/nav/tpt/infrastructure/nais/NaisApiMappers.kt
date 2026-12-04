package no.nav.tpt.infrastructure.nais

import no.nav.tpt.infrastructure.common.PurlParser

internal fun mapWorkloadNode(
    workloadNode: GraphQLTypes.WorkloadNode,
    workloadType: String,
    metadata: WorkloadMetadataResolver.Metadata,
): WorkloadData {
    val scanComplete = workloadNode.vulnerabilityCoverage.isScanned
    val vulnerabilities = workloadNode.vulnerabilities.nodes.takeIf { scanComplete }.orEmpty().map { vuln ->
        VulnerabilityData(
            identifier = vuln.identifier,
            severity = vuln.severity,
            packageName = vuln.packageName,
            packageType = PurlParser.extractPackageType(vuln.packageName),
            description = vuln.vulnerability?.description,
            vulnerabilityDetailsLink = vuln.vulnerability?.references?.firstOrNull(),
            suppressed = vuln.suppression != null
        )
    }.distinct()

    return WorkloadData(
        id = workloadNode.id,
        name = workloadNode.name,
        workloadType = workloadType,
        imageTag = workloadNode.image?.tag,
        repository = metadata.repository,
        environment = workloadNode.teamEnvironment.environment.name,
        ingressTypes = workloadNode.ingresses.map { it.type },
        createdAt = metadata.createdAt,
        vulnerabilities = vulnerabilities,
        vulnerabilityScanComplete = scanComplete
    )
}
