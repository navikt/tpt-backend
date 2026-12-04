package no.nav.tpt.infrastructure.nais

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

const val APP_VULNERABILITIES_FOR_TEAM_QUERY = $$"""
query ApplicationVulnerabilitiesForTeam($team: Slug!, $workloadFirst: Int = 50, $workloadAfter: Cursor, $vulnFirst: Int = 50) {
  team(slug: $team) {
    slug
    applications(first: $workloadFirst, after: $workloadAfter) {
      pageInfo {
        hasNextPage
        endCursor
      }
      nodes {
        id
        name
        teamEnvironment { environment { name } }
        activityLog(
          first: 50
          filter: {activityTypes: [DEPLOYMENT, APPLICATION_UPDATED, GENERIC_KUBERNETES_RESOURCE_CREATED]}
        ) {
          pageInfo { hasNextPage endCursor }
          nodes {
            __typename
            createdAt
            gitHubActorClaims { repository }
            ... on ApplicationUpdatedActivityLogEntry {
              applicationUpdate: data { changedFields { field } }
            }
          }
        }
        ingresses {
          type
        }
        deployments(first: 1) {
          nodes {
            repository
            createdAt
          }
        }
        image {
          name
          tag
        }
        vulnerabilityCoverage {
          status
        }
        vulnerabilities: vulnerabilityFindings(first: $vulnFirst, filter: {suppressed: INCLUDE}) {
          pageInfo {
            hasNextPage
            endCursor
          }
          nodes {
            identifier: vulnerabilityIdentifier
            vulnerability {
              description
              references
            }
            severity
            package: purl
            suppression {
              state
            }
          }
        }
      }
    }
  }
}
"""

const val JOB_VULNERABILITIES_FOR_TEAM_QUERY = $$"""
query JobVulnerabilitiesForTeam($team: Slug!, $workloadFirst: Int = 50, $workloadAfter: Cursor, $vulnFirst: Int = 50) {
  team(slug: $team) {
    slug
    jobs(first: $workloadFirst, after: $workloadAfter) {
      pageInfo {
        hasNextPage
        endCursor
      }
      nodes {
        id
        name
        teamEnvironment { environment { name } }
        activityLog(
          first: 50
          filter: {activityTypes: [DEPLOYMENT, JOB_UPDATED, GENERIC_KUBERNETES_RESOURCE_CREATED]}
        ) {
          pageInfo { hasNextPage endCursor }
          nodes {
            __typename
            createdAt
            gitHubActorClaims { repository }
            ... on JobUpdatedActivityLogEntry {
              jobUpdate: data { changedFields { field } }
            }
          }
        }
        deployments(first: 1) {
          nodes {
            repository
            createdAt
          }
        }
        image {
          name
          tag
        }
        vulnerabilityCoverage {
          status
        }
        vulnerabilities: vulnerabilityFindings(first: $vulnFirst, filter: {suppressed: INCLUDE}) {
          pageInfo {
            hasNextPage
            endCursor
          }
          nodes {
            identifier: vulnerabilityIdentifier
            vulnerability {
              description
              references
            }
            severity
            package: purl
            suppression {
              state
            }
          }
        }
      }
    }
  }
}
"""

const val WORKLOAD_ACTIVITY_QUERY = $$"""
query WorkloadActivity($workloadId: ID!, $activityAfter: Cursor!, $activityTypes: [ActivityLogActivityType!]!) {
  node(id: $workloadId) {
    id
    ... on Workload {
      activityLog(first: 50, after: $activityAfter, filter: {activityTypes: $activityTypes}) {
        pageInfo { hasNextPage endCursor }
        nodes {
          __typename
          createdAt
          gitHubActorClaims { repository }
          ... on ApplicationUpdatedActivityLogEntry {
            applicationUpdate: data { changedFields { field } }
          }
          ... on JobUpdatedActivityLogEntry {
            jobUpdate: data { changedFields { field } }
          }
        }
      }
    }
  }
}
"""

const val WORKLOAD_VULNERABILITIES_QUERY = $$"""
query WorkloadVulnerabilities($workloadId: ID!, $vulnFirst: Int = 50, $vulnAfter: Cursor!) {
  node(id: $workloadId) {
    id
    ... on Workload {
      vulnerabilityCoverage {
        status
      }
      vulnerabilities: vulnerabilityFindings(first: $vulnFirst, after: $vulnAfter, filter: {suppressed: INCLUDE}) {
        pageInfo {
          hasNextPage
          endCursor
        }
        nodes {
          identifier: vulnerabilityIdentifier
          vulnerability {
            description
            references
          }
          severity
          package: purl
          suppression {
            state
          }
        }
      }
    }
  }
}
"""

const val TEAM_MEMBERSHIPS_FOR_USER_QUERY = $$"""
query TeamMembershipsForUser($email: String!) {
  user(email: $email) {
    teams {
      nodes {
        team {
          slug
        }
      }
    }
  }
}
"""

const val TEAM_INFORMATION_QUERY = $$"""
query TeamInformation($teamFirst: Int = 200, $teamAfter: Cursor) {
  teams(
    first: $teamFirst,
    after: $teamAfter,
    filter: {hasWorkloads: true}
  ) {
    pageInfo {
      hasNextPage
      endCursor
    }
    nodes {
      slug
      slackChannel
    }
  }
}
"""

interface GraphQLErrorInterface {
    val message: String
    val path: List<String>?
}

// Shared GraphQL response types used by multiple queries
object GraphQLTypes {
    @Serializable
    data class PageInfo(
        val hasNextPage: Boolean,
        val endCursor: String?
    )

    @Serializable
    data class WorkloadNode(
        val id: String,
        val name: String,
        val ingresses: List<Ingress> = emptyList(),
        val deployments: Deployments,
        val teamEnvironment: TeamEnvironment,
        val activityLog: ActivityLog,
        val image: Image?,
        val vulnerabilityCoverage: VulnerabilityCoverage,
        val vulnerabilities: Vulnerabilities
    )

    @Serializable
    data class TeamEnvironment(val environment: Environment)

    @Serializable
    data class Environment(val name: String)

    @Serializable
    data class ActivityLog(val pageInfo: PageInfo, val nodes: List<Activity>)

    @Serializable
    data class Activity(
        @SerialName("__typename") val type: String,
        val createdAt: String,
        val gitHubActorClaims: GitHubActorClaims?,
        val applicationUpdate: ActivityUpdate?,
        val jobUpdate: ActivityUpdate?,
    ) {
        val changedFields: List<ChangedField>?
            get() = (applicationUpdate ?: jobUpdate)?.changedFields
    }

    @Serializable
    data class GitHubActorClaims(val repository: String?)

    @Serializable
    data class ActivityUpdate(val changedFields: List<ChangedField>)

    @Serializable
    data class ChangedField(val field: String)

    @Serializable
    data class VulnerabilityCoverage(
        val status: String
    ) {
        val isScanned: Boolean get() = status == "SCANNED"
    }

    @Serializable
    data class Ingress(
        val type: String
    )

    @Serializable
    data class Deployments(
        val nodes: List<Deployment>
    )

    @Serializable
    data class Deployment(
        val repository: String?,
        val createdAt: String?
    )

    @Serializable
    data class Image(
        val name: String,
        val tag: String
    )

    @Serializable
    data class Vulnerabilities(
        val pageInfo: PageInfo,
        val nodes: List<Vulnerability>
    )

    @Serializable
    data class Vulnerability(
        val identifier: String,
        val severity: String,
        @SerialName("package")
        val packageName: String?,
        val vulnerability: Advisory?,
        val suppression: Suppression?
    )

    @Serializable
    data class Advisory(
        val description: String,
        val references: List<String>
    )

    @Serializable
    data class Suppression(
        val state: String
    )

    @Serializable
    data class WorkloadConnection(
        val pageInfo: PageInfo,
        val nodes: List<WorkloadNode>
    )

    @Serializable
    data class Team(
        val slug: String,
        val applications: WorkloadConnection? = null,
        val jobs: WorkloadConnection? = null
    )

    @Serializable
    data class GraphQLError(
        override val message: String,
        override val path: List<String>? = null
    ) : GraphQLErrorInterface
}

@Serializable
data class WorkloadActivityRequest(val query: String, val variables: Variables) {
    @Serializable
    data class Variables(
        val workloadId: String,
        val activityAfter: String,
        val activityTypes: List<String>,
    )
}

@Serializable
data class WorkloadActivityResponse(
    val data: Data? = null,
    val errors: List<GraphQLTypes.GraphQLError>? = null,
) {
    @Serializable
    data class Data(val node: Workload?)

    @Serializable
    data class Workload(
        val id: String,
        val activityLog: GraphQLTypes.ActivityLog?,
    )
}

@Serializable
data class TeamWorkloadVulnerabilitiesRequest(
    val query: String,
    val variables: Variables
) {
    @Serializable
    data class Variables(
        val team: String,
        val workloadFirst: Int = 50,
        val workloadAfter: String? = null,
        val vulnFirst: Int = 50
    )
}

@Serializable
data class WorkloadVulnerabilitiesRequest(
    val query: String,
    val variables: Variables
) {
    @Serializable
    data class Variables(
        val workloadId: String,
        val vulnAfter: String,
        val vulnFirst: Int = 50
    )
}

@Serializable
data class WorkloadVulnerabilitiesResponse(
    val data: Data? = null,
    val errors: List<GraphQLTypes.GraphQLError>? = null
) {
    @Serializable
    data class Data(val node: Workload?)

    @Serializable
    data class Workload(
        val id: String,
        val vulnerabilityCoverage: GraphQLTypes.VulnerabilityCoverage,
        val vulnerabilities: GraphQLTypes.Vulnerabilities
    )
}

@Serializable
data class TeamWorkloadVulnerabilitiesResponse(
    val data: Data? = null,
    val errors: List<GraphQLTypes.GraphQLError>? = null
) {
    @Serializable
    data class Data(
        val team: GraphQLTypes.Team?
    )
}

@Serializable
data class TeamMembershipsForUserRequest(
    val query: String,
    val variables: Variables
) {
    @Serializable
    data class Variables(
        val email: String
    )
}

@Serializable
data class TeamMembershipsForUserResponse(
    val data: Data? = null,
    val errors: List<GraphQLError>? = null
) {
    @Serializable
    data class Data(
        val user: User?
    )

    @Serializable
    data class User(
        val teams: Teams
    )

    @Serializable
    data class Teams(
        val nodes: List<TeamNode>
    )

    @Serializable
    data class TeamNode(
        val team: Team
    )

    @Serializable
    data class Team(
        val slug: String
    )

    @Serializable
    data class GraphQLError(
        override val message: String,
        override val path: List<String>? = null
    ) : GraphQLErrorInterface
}

@Serializable
data class TeamInformationRequest(
    val query: String,
    val variables: Variables = Variables()
) {
    @Serializable
    data class Variables(
        val teamFirst: Int = 200,
        val teamAfter: String? = null
    )
}

@Serializable
data class TeamInformationResponse(
    val data: Data? = null,
    val errors: List<GraphQLError>? = null
) {
    @Serializable
    data class Data(
        val teams: Teams
    )

    @Serializable
    data class Teams(
        val pageInfo: PageInfo,
        val nodes: List<TeamNode>
    )

    @Serializable
    data class PageInfo(
        val hasNextPage: Boolean,
        val endCursor: String?
    )

    @Serializable
    data class TeamNode(
        val slug: String,
        val slackChannel: String?
    )

    @Serializable
    data class GraphQLError(
        override val message: String,
        override val path: List<String>? = null
    ) : GraphQLErrorInterface
}
