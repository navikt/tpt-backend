CREATE TABLE notification_subscriptions (
    id UUID PRIMARY KEY,
    team_slug VARCHAR(100) NOT NULL,
    name VARCHAR(100) NOT NULL,
    enabled BOOLEAN NOT NULL,
    threshold VARCHAR(20) NOT NULL,
    channel_id VARCHAR(50) NOT NULL,
    channel_name VARCHAR(255),
    workloads JSONB NOT NULL DEFAULT '[]',
    environments JSONB NOT NULL DEFAULT '[]',
    weekdays JSONB NOT NULL,
    hour SMALLINT NOT NULL,
    destination_status VARCHAR(20) NOT NULL DEFAULT 'OK',
    destination_error VARCHAR(100),
    baseline_pending BOOLEAN NOT NULL DEFAULT FALSE,
    next_due_at TIMESTAMP,
    last_digest_at TIMESTAMP,
    changed_by VARCHAR(255) NOT NULL,
    changed_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT check_notification_threshold CHECK (threshold IN ('IMMEDIATELY', 'PRIORITIZE')),
    CONSTRAINT check_notification_hour CHECK (hour BETWEEN 0 AND 23),
    CONSTRAINT check_notification_destination_status CHECK (destination_status IN ('OK', 'BROKEN'))
);

CREATE INDEX idx_notification_subscriptions_team_slug ON notification_subscriptions(team_slug);
CREATE INDEX idx_notification_subscriptions_next_due_at ON notification_subscriptions(next_due_at)
    WHERE enabled AND destination_status = 'OK';

-- Keyed by the natural key, not the workload_vulnerabilities id, because resolved rows are purged.
CREATE TABLE notification_ledger (
    subscription_id UUID NOT NULL REFERENCES notification_subscriptions(id) ON DELETE CASCADE,
    app_nais_id VARCHAR(255) NOT NULL,
    cve_id VARCHAR(50) NOT NULL,
    package_name VARCHAR(255) NOT NULL DEFAULT '',
    band VARCHAR(20) NOT NULL,
    active_period_start TIMESTAMP NOT NULL,
    digest_id UUID,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (subscription_id, app_nais_id, cve_id, package_name),
    CONSTRAINT check_notification_ledger_band CHECK (band IN ('IMMEDIATELY', 'PRIORITIZE'))
);

CREATE TABLE notification_digests (
    id UUID PRIMARY KEY,
    subscription_id UUID NOT NULL REFERENCES notification_subscriptions(id) ON DELETE CASCADE,
    team_slug VARCHAR(100) NOT NULL,
    status VARCHAR(20) NOT NULL,
    request JSONB NOT NULL,
    items JSONB NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMP NOT NULL,
    locked_until TIMESTAMP,
    last_error VARCHAR(255),
    message_channel_id VARCHAR(50),
    message_ts VARCHAR(50),
    completed_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT check_notification_digest_status CHECK (status IN ('PENDING', 'SENT', 'FAILED'))
);

CREATE INDEX idx_notification_digests_subscription ON notification_digests(subscription_id, created_at DESC);
CREATE INDEX idx_notification_digests_pending ON notification_digests(next_attempt_at)
    WHERE status = 'PENDING';
CREATE UNIQUE INDEX uq_notification_digests_one_pending ON notification_digests(subscription_id)
    WHERE status = 'PENDING';
