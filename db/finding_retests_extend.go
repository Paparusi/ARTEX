package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Remediation tracks one claim-fix cycle
type Remediation struct {
	ID         int64      `json:"id"`
	FindingID  int64      `json:"finding_id"`
	ClaimantID int64      `json:"claimant_id"`
	ClaimTime  time.Time  `json:"claim_time"`
	FixVersion *string    `json:"fix_version,omitempty"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	AttemptCount int      `json:"attempt_count"`
	Outcome    *string    `json:"outcome,omitempty"` // verified-fixed | still-vulnerable | needs-review
	OutcomeAt  *time.Time `json:"outcome_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// ClaimFixed records operator's claim that finding is fixed
func (d *DB) ClaimFixed(ctx context.Context, findingID int64, claimantID int64, fixVersion *string) (*Remediation, error) {
	var r Remediation
	err := d.QueryRowContext(ctx, `
INSERT INTO finding_remediations (finding_id, claimant_id, fix_version, attempt_count, claim_time)
VALUES ($1, $2, $3, 1, now())
RETURNING id, finding_id, claimant_id, claim_time, fix_version, next_attempt, attempt_count, outcome, outcome_at, created_at, updated_at`,
		findingID, claimantID, fixVersion).Scan(
		&r.ID, &r.FindingID, &r.ClaimantID, &r.ClaimTime, &r.FixVersion,
		&r.NextAttempt, &r.AttemptCount, &r.Outcome, &r.OutcomeAt, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}

	// Record status change in audit log
	d.recordFindingStatusChange(ctx, findingID, "claimed-fixed", claimantID, "operator claimed finding is fixed")
	return &r, nil
}

// ScheduleRetest queues automatic retest
func (d *DB) ScheduleRetest(ctx context.Context, remediationID int64, retestTime time.Time) error {
	_, err := d.ExecContext(ctx, `
UPDATE finding_remediations
SET next_attempt = $2, attempt_count = attempt_count + 1
WHERE id = $1`,
		remediationID, retestTime)
	return err
}

// RecordRetestResult updates remediation with retest outcome
func (d *DB) RecordRetestResult(ctx context.Context, remediationID int64, outcome string, evidence json.RawMessage) error {
	_, err := d.ExecContext(ctx, `
UPDATE finding_remediations
SET outcome = $2, outcome_at = now(), updated_at = now()
WHERE id = $1`,
		remediationID, outcome)
	if err != nil {
		return err
	}

	// Record in audit log
	r := &Remediation{}
	d.QueryRowContext(ctx, "SELECT finding_id FROM finding_remediations WHERE id = $1", remediationID).Scan(&r.FindingID)

	// Map outcome to finding status
	var newStatus string
	switch outcome {
	case "verified-fixed":
		newStatus = "fixed"
	case "still-vulnerable":
		newStatus = "confirmed"
	case "needs-review":
		newStatus = "open"
	default:
		newStatus = "confirmed"
	}

	d.recordFindingStatusChange(ctx, r.FindingID, newStatus, 0, "retest outcome: "+outcome, evidence)
	return nil
}

// GetRemediationHistory fetches all remediation attempts for finding
func (d *DB) GetRemediationHistory(ctx context.Context, findingID int64) ([]Remediation, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, finding_id, claimant_id, claim_time, fix_version, next_attempt, attempt_count,
       outcome, outcome_at, created_at, updated_at
FROM finding_remediations
WHERE finding_id = $1
ORDER BY claim_time DESC`,
		findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var remediations []Remediation
	for rows.Next() {
		var r Remediation
		if err := rows.Scan(&r.ID, &r.FindingID, &r.ClaimantID, &r.ClaimTime, &r.FixVersion,
			&r.NextAttempt, &r.AttemptCount, &r.Outcome, &r.OutcomeAt, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		remediations = append(remediations, r)
	}
	return remediations, rows.Err()
}

// RemediationStats for compliance reporting
type RemediationStats struct {
	TotalFindings    int64   `json:"total_findings"`
	ConfirmedFindings int64  `json:"confirmed_findings"`
	VerifiedFixed    int64   `json:"verified_fixed"`
	StillVulnerable  int64   `json:"still_vulnerable"`
	NeedsReview      int64   `json:"needs_review"`
	AvgRemediationDays float64 `json:"avg_remediation_days"`
	RemediationRate  float64 `json:"remediation_rate"` // verified_fixed / confirmed
}

// GetRemediationStats calculates compliance metrics for task
func (d *DB) GetRemediationStats(ctx context.Context, taskID int64) (*RemediationStats, error) {
	var stats RemediationStats
	err := d.QueryRowContext(ctx, `
SELECT
  COUNT(DISTINCT f.id) as total_findings,
  COUNT(DISTINCT CASE WHEN f.status IN ('confirmed', 'fixed', 'duplicate') THEN f.id END) as confirmed_findings,
  COUNT(DISTINCT CASE WHEN f.status = 'fixed' AND EXISTS (
    SELECT 1 FROM finding_remediations r
    WHERE r.finding_id = f.id AND r.outcome = 'verified-fixed'
  ) THEN f.id END) as verified_fixed,
  COUNT(DISTINCT CASE WHEN f.status = 'confirmed' AND EXISTS (
    SELECT 1 FROM finding_remediations r
    WHERE r.finding_id = f.id AND r.outcome = 'still-vulnerable'
  ) THEN f.id END) as still_vulnerable,
  COUNT(DISTINCT CASE WHEN EXISTS (
    SELECT 1 FROM finding_remediations r
    WHERE r.finding_id = f.id AND r.outcome = 'needs-review'
  ) THEN f.id END) as needs_review,
  COALESCE(AVG(EXTRACT(EPOCH FROM (r.outcome_at - r.claim_time)) / 86400), 0) as avg_remediation_days
FROM findings f
LEFT JOIN finding_remediations r ON f.id = r.finding_id
WHERE f.task_id = $1`,
		taskID).Scan(
		&stats.TotalFindings, &stats.ConfirmedFindings, &stats.VerifiedFixed,
		&stats.StillVulnerable, &stats.NeedsReview, &stats.AvgRemediationDays)

	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	// Calculate remediation rate
	if stats.ConfirmedFindings > 0 {
		stats.RemediationRate = float64(stats.VerifiedFixed) / float64(stats.ConfirmedFindings)
	}

	return &stats, nil
}

// recordFindingStatusChange helper (private)
func (d *DB) recordFindingStatusChange(ctx context.Context, findingID int64, newStatus string, actorID int64, reason string, evidence ...json.RawMessage) error {
	var evidenceJSON *json.RawMessage
	if len(evidence) > 0 {
		evidenceJSON = &evidence[0]
	}

	_, err := d.ExecContext(ctx, `
INSERT INTO finding_status_events (finding_id, old_status, new_status, actor_id, reason, evidence_snapshot)
SELECT $1, f.status, $2, $3, $4, $5
FROM findings f
WHERE f.id = $1`,
		findingID, newStatus, actorID, reason, evidenceJSON)
	return err
}
