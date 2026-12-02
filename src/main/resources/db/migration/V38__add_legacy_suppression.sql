-- Nais v0s does not migrate v13s assessments, so suppressions stored before the switch are kept
-- until v0s reports a suppression for the same finding.
ALTER TABLE workload_vulnerabilities
    ADD COLUMN legacy_suppressed BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE workload_vulnerabilities
SET legacy_suppressed = TRUE
WHERE suppressed;
