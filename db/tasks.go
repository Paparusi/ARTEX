package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Task model
type Task struct {
	ID           string
	TargetURL    string
	ScanType     string
	Status       string
	Results      []string
	ErrorMessage string
	StartedAt    time.Time
	CompletedAt  *time.Time
	CreatedBy    int64
	FindingCount int
	CreatedAt    time.Time
}

// CreateTask inserts new scan task
func (db *Database) CreateTask(ctx context.Context, targetURL, scanType string, userID int64) (string, error) {
	taskID := uuid.New().String()

	query := `
		INSERT INTO tasks (id, target_url, scan_type, status, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`

	_, err := db.conn.ExecContext(ctx, query, taskID, targetURL, scanType, "pending", userID, time.Now())
	if err != nil {
		return "", err
	}

	return taskID, nil
}

// GetTask retrieves task by ID
func (db *Database) GetTask(ctx context.Context, taskID string) (*Task, error) {
	task := &Task{}

	query := `
		SELECT id, target_url, scan_type, status, results, error_message, started_at, completed_at, created_by, finding_count, created_at
		FROM tasks WHERE id = $1 AND deleted_at IS NULL
	`

	var results, errorMsg sql.NullString
	var startedAt, completedAt sql.NullTime

	err := db.conn.QueryRowContext(ctx, query, taskID).Scan(
		&task.ID, &task.TargetURL, &task.ScanType, &task.Status,
		&results, &errorMsg, &startedAt, &completedAt,
		&task.CreatedBy, &task.FindingCount, &task.CreatedAt,
	)

	if err != nil {
		return nil, err
	}

	if results.Valid {
		json.Unmarshal([]byte(results.String), &task.Results)
	}
	if errorMsg.Valid {
		task.ErrorMessage = errorMsg.String
	}
	if startedAt.Valid {
		task.StartedAt = startedAt.Time
	}
	if completedAt.Valid {
		task.CompletedAt = &completedAt.Time
	}

	return task, nil
}

// UpdateTaskStatus updates task status
func (db *Database) UpdateTaskStatus(ctx context.Context, taskID, status string) error {
	query := `UPDATE tasks SET status = $1, updated_at = $2 WHERE id = $3`
	_, err := db.conn.ExecContext(ctx, query, status, time.Now(), taskID)
	return err
}

// UpdateTaskResults saves scan results
func (db *Database) UpdateTaskResults(ctx context.Context, taskID string, results []string, findingCount int) error {
	resultsJSON, _ := json.Marshal(results)
	
	query := `
		UPDATE tasks 
		SET status = $1, results = $2, finding_count = $3, completed_at = $4, updated_at = $5
		WHERE id = $6
	`

	_, err := db.conn.ExecContext(ctx, query, "completed", string(resultsJSON), findingCount, time.Now(), time.Now(), taskID)
	return err
}

// UpdateTaskError saves error message
func (db *Database) UpdateTaskError(ctx context.Context, taskID, errorMsg string) error {
	query := `
		UPDATE tasks 
		SET status = $1, error_message = $2, completed_at = $3, updated_at = $4
		WHERE id = $5
	`

	_, err := db.conn.ExecContext(ctx, query, "failed", errorMsg, time.Now(), time.Now(), taskID)
	return err
}

// ListTasks retrieves all tasks with pagination
func (db *Database) ListTasks(ctx context.Context, limit, offset int) ([]*Task, error) {
	query := `
		SELECT id, target_url, scan_type, status, results, error_message, started_at, completed_at, created_by, finding_count, created_at
		FROM tasks
		WHERE deleted_at IS NULL
		ORDER BY created_at DESC
		LIMIT $1 OFFSET $2
	`

	rows, err := db.conn.QueryContext(ctx, query, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tasks []*Task

	for rows.Next() {
		task := &Task{}
		var results, errorMsg sql.NullString
		var startedAt, completedAt sql.NullTime

		err := rows.Scan(
			&task.ID, &task.TargetURL, &task.ScanType, &task.Status,
			&results, &errorMsg, &startedAt, &completedAt,
			&task.CreatedBy, &task.FindingCount, &task.CreatedAt,
		)

		if err != nil {
			continue
		}

		if results.Valid {
			json.Unmarshal([]byte(results.String), &task.Results)
		}
		if errorMsg.Valid {
			task.ErrorMessage = errorMsg.String
		}
		if startedAt.Valid {
			task.StartedAt = startedAt.Time
		}
		if completedAt.Valid {
			task.CompletedAt = &completedAt.Time
		}

		tasks = append(tasks, task)
	}

	return tasks, rows.Err()
}
