package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Task represents a security scan job
type Task struct {
	ID            string    `json:"id"`
	TargetURL     string    `json:"target_url"`
	ScanType      string    `json:"scan_type"` // nuclei, ffuf, sqlmap, all
	Status        string    `json:"status"`    // pending, running, completed, failed
	Results       []string  `json:"results"`
	ErrorMessage  string    `json:"error"`
	StartedAt     time.Time `json:"started_at"`
	CompletedAt   *time.Time `json:"completed_at"`
	CreatedBy     int64     `json:"created_by"`
	WorkerID      string    `json:"worker_id"`
	FindingCount  int       `json:"finding_count"`
	FindingIDs    []string  `json:"finding_ids"`
	CreatedAt     time.Time `json:"created_at"`
}

type TaskManager struct {
	db      *sql.DB
	mu      sync.Mutex
	workers map[string]*Worker
	queues  map[string]chan *Task
}

func NewTaskManager(db *sql.DB) *TaskManager {
	return &TaskManager{
		db:      db,
		workers: make(map[string]*Worker),
		queues:  make(map[string]chan *Task),
	}
}

// CreateTask creates and queues a new scan task
func (tm *TaskManager) CreateTask(ctx context.Context, targetURL, scanType string, userID int64) (*Task, error) {
	task := &Task{
		ID:        uuid.New().String(),
		TargetURL: targetURL,
		ScanType:  scanType,
		Status:    "pending",
		CreatedBy: userID,
		CreatedAt: time.Now(),
	}

	// Insert into database
	query := `
		INSERT INTO tasks (id, target_url, scan_type, status, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := tm.db.ExecContext(ctx, query, task.ID, task.TargetURL, task.ScanType, task.Status, task.CreatedBy, task.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create task: %w", err)
	}

	// Queue for execution
	tm.queueTask(task)

	return task, nil
}

// ExecuteTask runs the actual scanner
func (tm *TaskManager) ExecuteTask(ctx context.Context, task *Task) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	// Update status to running
	task.Status = "running"
	task.StartedAt = time.Now()
	tm.updateTaskStatus(ctx, task.ID, "running")

	var findings []string
	var err error

	switch task.ScanType {
	case "nuclei":
		findings, err = tm.runNuclei(ctx, task.TargetURL)
	case "ffuf":
		findings, err = tm.runFFuf(ctx, task.TargetURL)
	case "sqlmap":
		findings, err = tm.runSQLMap(ctx, task.TargetURL)
	case "all":
		findings, err = tm.runAllScanners(ctx, task.TargetURL)
	default:
		return fmt.Errorf("unknown scan type: %s", task.ScanType)
	}

	if err != nil {
		task.Status = "failed"
		task.ErrorMessage = err.Error()
		tm.updateTaskStatus(ctx, task.ID, "failed")
		return err
	}

	now := time.Now()
	task.Status = "completed"
	task.CompletedAt = &now
	task.Results = findings
	task.FindingCount = len(findings)

	// Save findings to database and create Finding records
	findingIDs, err := tm.saveFindings(ctx, task, findings)
	if err != nil {
		return fmt.Errorf("failed to save findings: %w", err)
	}
	task.FindingIDs = findingIDs

	tm.updateTaskStatus(ctx, task.ID, "completed")

	return nil
}

// runNuclei executes Nuclei template scanner
func (tm *TaskManager) runNuclei(ctx context.Context, targetURL string) ([]string, error) {
	// Nuclei command: nuclei -u [url] -json -o output.json
	outputFile := filepath.Join(os.TempDir(), fmt.Sprintf("nuclei-%s.json", uuid.New().String()))
	defer os.Remove(outputFile)

	cmd := exec.CommandContext(ctx, "nuclei",
		"-u", targetURL,
		"-json",
		"-o", outputFile,
		"-timeout", "30",
	)

	output, err := cmd.CombinedOutput()
	if err != nil && ctx.Err() == nil {
		// Nuclei might exit with error even with findings
		log.Printf("Nuclei command output: %s", string(output))
	}

	// Parse JSON results
	findings, err := tm.parseNucleiResults(outputFile)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Nuclei results: %w", err)
	}

	return findings, nil
}

// runFFuf executes ffuf fuzzer
func (tm *TaskManager) runFFuf(ctx context.Context, targetURL string) ([]string, error) {
	// ffuf -u [url]/FUZZ -w [wordlist] -json -o output.json
	outputFile := filepath.Join(os.TempDir(), fmt.Sprintf("ffuf-%s.json", uuid.New().String()))
	defer os.Remove(outputFile)

	// Use default wordlist or custom
	wordlist := "/usr/share/wordlists/dirb/common.txt"

	cmd := exec.CommandContext(ctx, "ffuf",
		"-u", targetURL+"/FUZZ",
		"-w", wordlist,
		"-json",
		"-o", outputFile,
		"-timeout", "30",
	)

	output, err := cmd.CombinedOutput()
	if err != nil && ctx.Err() == nil {
		log.Printf("ffuf command output: %s", string(output))
	}

	findings, err := tm.parseFFufResults(outputFile)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ffuf results: %w", err)
	}

	return findings, nil
}

// runSQLMap executes SQLMap for SQL injection testing
func (tm *TaskManager) runSQLMap(ctx context.Context, targetURL string) ([]string, error) {
	// sqlmap -u [url] -json-file output.json
	outputFile := filepath.Join(os.TempDir(), fmt.Sprintf("sqlmap-%s.json", uuid.New().String()))
	defer os.Remove(outputFile)

	cmd := exec.CommandContext(ctx, "sqlmap",
		"-u", targetURL,
		"--json-file", outputFile,
		"--batch",
		"--timeout=30",
	)

	output, err := cmd.CombinedOutput()
	if err != nil && ctx.Err() == nil {
		log.Printf("SQLMap command output: %s", string(output))
	}

	findings, err := tm.parseSQLMapResults(outputFile)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SQLMap results: %w", err)
	}

	return findings, nil
}

// runAllScanners runs all scanners sequentially
func (tm *TaskManager) runAllScanners(ctx context.Context, targetURL string) ([]string, error) {
	var allFindings []string

	nucleiFindings, err := tm.runNuclei(ctx, targetURL)
	if err == nil {
		allFindings = append(allFindings, nucleiFindings...)
	}

	ffufFindings, err := tm.runFFuf(ctx, targetURL)
	if err == nil {
		allFindings = append(allFindings, ffufFindings...)
	}

	sqlmapFindings, err := tm.runSQLMap(ctx, targetURL)
	if err == nil {
		allFindings = append(allFindings, sqlmapFindings...)
	}

	return allFindings, nil
}

// Parse Nuclei JSON output
func (tm *TaskManager) parseNucleiResults(filepath string) ([]string, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}

	var findings []string
	lines := string(data)
	for _, line := range []byte(lines) {
		var result map[string]interface{}
		if err := json.Unmarshal([]byte(line), &result); err == nil {
			if templateID, ok := result["template_id"]; ok {
				if host, ok := result["host"]; ok {
					findings = append(findings, fmt.Sprintf("Nuclei: %v on %v", templateID, host))
				}
			}
		}
	}

	return findings, nil
}

// Parse ffuf JSON output
func (tm *TaskManager) parseFFufResults(filepath string) ([]string, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}

	var result struct {
		Results []struct {
			URL        string `json:"url"`
			Status     int    `json:"status"`
			Length     int    `json:"length"`
			ContentLen int    `json:"content-length"`
		} `json:"results"`
	}

	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}

	var findings []string
	for _, r := range result.Results {
		findings = append(findings, fmt.Sprintf("ffuf: %s (Status: %d)", r.URL, r.Status))
	}

	return findings, nil
}

// Parse SQLMap JSON output
func (tm *TaskManager) parseSQLMapResults(filepath string) ([]string, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}

	var findings []string
	if vulnerable, ok := result["vulnerable"]; ok {
		if vulnerable == true {
			findings = append(findings, "SQLMap: SQL Injection vulnerability detected")
			if dbms, ok := result["dbms"]; ok {
				findings = append(findings, fmt.Sprintf("SQLMap: Database: %v", dbms))
			}
		}
	}

	return findings, nil
}

// saveFindings creates Finding records in database
func (tm *TaskManager) saveFindings(ctx context.Context, task *Task, findings []string) ([]string, error) {
	var findingIDs []string

	for _, finding := range findings {
		findingID := uuid.New().String()

		query := `
			INSERT INTO findings (id, task_id, type, severity, description, evidence, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`

		severity := "medium" // Default severity
		if _, err := tm.db.ExecContext(ctx, query, findingID, task.ID, "web_vulnerability", severity, finding, finding, task.CreatedBy); err != nil {
			log.Printf("failed to save finding: %w", err)
			continue
		}

		findingIDs = append(findingIDs, findingID)
	}

	return findingIDs, nil
}

// updateTaskStatus updates task status in database
func (tm *TaskManager) updateTaskStatus(ctx context.Context, taskID, status string) error {
	query := `UPDATE tasks SET status = $1 WHERE id = $2`
	_, err := tm.db.ExecContext(ctx, query, status, taskID)
	return err
}

// GetTask retrieves task by ID
func (tm *TaskManager) GetTask(ctx context.Context, taskID string) (*Task, error) {
	task := &Task{}
	query := `
		SELECT id, target_url, scan_type, status, results, error_message, started_at, completed_at, created_by, finding_count
		FROM tasks WHERE id = $1
	`

	var results, errorMsg sql.NullString
	var startedAt, completedAt sql.NullTime

	err := tm.db.QueryRowContext(ctx, query, taskID).Scan(
		&task.ID, &task.TargetURL, &task.ScanType, &task.Status,
		&results, &errorMsg, &startedAt, &completedAt, &task.CreatedBy, &task.FindingCount,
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

// queueTask adds task to execution queue
func (tm *TaskManager) queueTask(task *Task) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		tm.ExecuteTask(ctx, task)
	}()
}

// API Handler: POST /api/tasks
func HandleCreateTask(tm *TaskManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			TargetURL string `json:"target_url"`
			ScanType  string `json:"scan_type"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		userID := int64(1) // TODO: extract from auth
		task, err := tm.CreateTask(r.Context(), req.TargetURL, req.ScanType, userID)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to create task: %v", err), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(task)
	}
}

// API Handler: GET /api/tasks/{id}
func HandleGetTask(tm *TaskManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		taskID := r.URL.Query().Get("id")
		if taskID == "" {
			http.Error(w, "Missing task ID", http.StatusBadRequest)
			return
		}

		task, err := tm.GetTask(r.Context(), taskID)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to get task: %v", err), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(task)
	}
}
