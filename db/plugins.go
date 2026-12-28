package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Artifact is a plugin binary/script file (immutable, write-once)
type Artifact struct {
	SHA256    string    `json:"sha256"`
	SizeBytes int64     `json:"size_bytes"`
	MediaType string    `json:"media_type"` // "application/octet-stream", "text/x-python", etc
	Arch      *string   `json:"arch,omitempty"`
	StorageURI string   `json:"storage_uri"`
	ScanStatus string   `json:"scan_status"` // pending|clean|rejected
	ScanReason *string  `json:"scan_reason,omitempty"`
	UploadedBy int64    `json:"uploaded_by"`
	UploadedAt time.Time `json:"uploaded_at"`
}

// Plugin is a tool that can be executed by the platform
type Plugin struct {
	ID              string    `json:"id"`
	Slug            string    `json:"slug"`
	Name            string    `json:"name"`
	Description     *string   `json:"description,omitempty"`
	OwnerID         int64     `json:"owner_id"`
	Enabled         bool      `json:"enabled"`
	ActiveVersionID *string   `json:"active_version_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// PluginVersion is an immutable version snapshot
type PluginVersion struct {
	ID            string          `json:"id"`
	PluginID      string          `json:"plugin_id"`
	Version       string          `json:"version"` // semver: 1.0.0
	ArtifactSHA256 string         `json:"artifact_sha256"`
	Runtime       string          `json:"runtime"` // python3.12, node22, static-linux-amd64
	Entrypoint    []string        `json:"entrypoint"` // ["python3", "/plugin/main.py"]
	InputSchema   json.RawMessage `json:"input_schema"`
	OutputSchema  json.RawMessage `json:"output_schema"`
	OutputFormat  string          `json:"output_format"` // json, ndjson, csv
	Limits        json.RawMessage `json:"limits"` // {cpu, memory_mb, timeout_s, output_mb, pids}
	Permissions   json.RawMessage `json:"permissions"` // {network: [domains]}
	State         string          `json:"state"` // draft|approved|deprecated|revoked
	CreatedBy     int64           `json:"created_by"`
	ApprovedBy    *int64          `json:"approved_by,omitempty"`
	ApprovedAt    *time.Time      `json:"approved_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// PluginRun is one execution of a plugin version
type PluginRun struct {
	ID              string    `json:"id"`
	VersionID       string    `json:"version_id"`
	TaskID          *int64    `json:"task_id,omitempty"`
	RequestedBy     int64     `json:"requested_by"`
	Params          json.RawMessage `json:"params"`
	Status          string    `json:"status"` // queued|running|ok|failed|timeout|oom|exec_error|parse_error|cancelled
	Attempt         int       `json:"attempt"`
	MaxAttempts     int       `json:"max_attempts"`
	LeaseOwner      *string   `json:"lease_owner,omitempty"`
	LeaseUntil      *time.Time `json:"lease_until,omitempty"`
	ExitCode        *int      `json:"exit_code,omitempty"`
	ErrorCode       *string   `json:"error_code,omitempty"`
	StderrKey       *string   `json:"stderr_key,omitempty"`
	RawOutputKey    *string   `json:"raw_output_key,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
	RowVersion      int       `json:"row_version"`
}

// InsertArtifact writes a new artifact (after scan_status check)
func (d *DB) InsertArtifact(ctx context.Context, art *Artifact) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO artifacts (sha256, size_bytes, media_type, arch, storage_uri, scan_status, uploaded_by)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (sha256, arch) DO NOTHING`,
		art.SHA256, art.SizeBytes, art.MediaType, art.Arch, art.StorageURI, art.ScanStatus, art.UploadedBy)
	return err
}

// InsertPlugin creates a new plugin
func (d *DB) InsertPlugin(ctx context.Context, slug, name string, ownerID int64) (*Plugin, error) {
	p := &Plugin{
		ID:        uuid.NewString(),
		Slug:      slug,
		Name:      name,
		OwnerID:   ownerID,
		Enabled:   false,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO plugins (id, slug, name, owner_id, enabled, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		p.ID, p.Slug, p.Name, p.OwnerID, p.Enabled, p.CreatedAt, p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// InsertPluginVersion creates a new version (immutable)
func (d *DB) InsertPluginVersion(ctx context.Context, pv *PluginVersion) error {
	pv.ID = uuid.NewString()
	pv.CreatedAt = time.Now()
	_, err := d.ExecContext(ctx, `
INSERT INTO plugin_versions
  (id, plugin_id, version, artifact_sha256, runtime, entrypoint,
   input_schema, output_schema, output_format, limits, permissions, state, created_by, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		pv.ID, pv.PluginID, pv.Version, pv.ArtifactSHA256, pv.Runtime,
		pv.Entrypoint, pv.InputSchema, pv.OutputSchema, pv.OutputFormat,
		pv.Limits, pv.Permissions, pv.State, pv.CreatedBy, pv.CreatedAt)
	return err
}

// ApproveVersion marks a version approved (idempotent)
func (d *DB) ApproveVersion(ctx context.Context, versionID string, approvedBy int64) error {
	_, err := d.ExecContext(ctx, `
UPDATE plugin_versions
SET state = 'approved', approved_by = $2, approved_at = now()
WHERE id = $1 AND state = 'draft'`,
		versionID, approvedBy)
	return err
}

// InsertRun queues a plugin execution
func (d *DB) InsertRun(ctx context.Context, run *PluginRun) error {
	run.ID = uuid.NewString()
	run.CreatedAt = time.Now()
	run.RowVersion = 1
	_, err := d.ExecContext(ctx, `
INSERT INTO plugin_runs
  (id, version_id, task_id, requested_by, params, status, attempt, max_attempts, created_at, row_version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		run.ID, run.VersionID, run.TaskID, run.RequestedBy, run.Params,
		run.Status, run.Attempt, run.MaxAttempts, run.CreatedAt, run.RowVersion)
	return err
}

// GetRunByID fetches a run with optimistic lock check
func (d *DB) GetRunByID(ctx context.Context, runID string) (*PluginRun, error) {
	var run PluginRun
	err := d.QueryRowContext(ctx, `
SELECT id, version_id, task_id, requested_by, params, status, attempt, max_attempts,
       lease_owner, lease_until, exit_code, error_code, stderr_key, raw_output_key,
       created_at, started_at, finished_at, row_version
FROM plugin_runs WHERE id = $1`,
		runID).Scan(
		&run.ID, &run.VersionID, &run.TaskID, &run.RequestedBy, &run.Params,
		&run.Status, &run.Attempt, &run.MaxAttempts, &run.LeaseOwner, &run.LeaseUntil,
		&run.ExitCode, &run.ErrorCode, &run.StderrKey, &run.RawOutputKey,
		&run.CreatedAt, &run.StartedAt, &run.FinishedAt, &run.RowVersion)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return &run, err
}

// UpdateRunStatus with optimistic locking
func (d *DB) UpdateRunStatus(ctx context.Context, runID string, newStatus string, expectedVersion int) error {
	_, err := d.ExecContext(ctx, `
UPDATE plugin_runs
SET status = $2, row_version = row_version + 1
WHERE id = $1 AND row_version = $3`,
		runID, newStatus, expectedVersion)
	return err
}

// AuditLog appends immutable audit entry (append-only, never deleted)
func (d *DB) AuditLog(ctx context.Context, actorID int64, action string, detail interface{}) error {
	detailJSON, _ := json.Marshal(detail)
	_, err := d.ExecContext(ctx, `
INSERT INTO plugin_audit_log (actor_id, action, detail)
VALUES ($1, $2, $3)`,
		actorID, action, detailJSON)
	return err
}
