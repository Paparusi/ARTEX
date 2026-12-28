package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// POST /api/findings/{id}/claim-fixed - operator claims finding is fixed
func (s *Server) claimFindingFixed(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*db.User)
	if user == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	findingIDStr := r.PathValue("id")
	findingID, err := strconv.ParseInt(findingIDStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid finding_id", http.StatusBadRequest)
		return
	}

	var req struct {
		FixVersion string `json:"fix_version,omitempty"`
		Reason     string `json:"reason,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	remediation, err := s.m.pg.ClaimFixed(r.Context(), findingID, user.ID, &req.FixVersion)
	if err != nil {
		http.Error(w, "failed to claim", http.StatusInternalServerError)
		return
	}

	// Audit
	s.m.pg.AuditLog(r.Context(), user.ID, "finding_claim_fixed", map[string]interface{}{
		"finding_id":   findingID,
		"remediation_id": remediation.ID,
		"fix_version":  req.FixVersion,
		"reason":       req.Reason,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(remediation)
}

// POST /api/findings/{id}/schedule-retest - queue automatic retest
func (s *Server) scheduleRetest(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*db.User)
	if user == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	findingIDStr := r.PathValue("id")
	findingID, err := strconv.ParseInt(findingIDStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid finding_id", http.StatusBadRequest)
		return
	}

	var req struct {
		RetestAt string `json:"retest_at,omitempty"` // RFC3339 timestamp or "now"
		Delay    int    `json:"delay_minutes,omitempty"` // minutes to wait
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	// Parse retest time
	retestTime := time.Now()
	if req.RetestAt != "" {
		t, err := time.Parse(time.RFC3339, req.RetestAt)
		if err == nil {
			retestTime = t
		}
	} else if req.Delay > 0 {
		retestTime = time.Now().Add(time.Duration(req.Delay) * time.Minute)
	}

	// Get latest remediation for finding
	remediations, err := s.m.pg.GetRemediationHistory(r.Context(), findingID)
	if err != nil || len(remediations) == 0 {
		http.Error(w, "no remediation found", http.StatusNotFound)
		return
	}

	if err := s.m.pg.ScheduleRetest(r.Context(), remediations[0].ID, retestTime); err != nil {
		http.Error(w, "failed to schedule", http.StatusInternalServerError)
		return
	}

	s.m.pg.AuditLog(r.Context(), user.ID, "retest_schedule", map[string]interface{}{
		"finding_id":    findingID,
		"remediation_id": remediations[0].ID,
		"retest_at":     retestTime,
	})

	w.WriteHeader(http.StatusNoContent)
}

// GET /api/findings/{id}/retest-status - get remediation history + current status
func (s *Server) getRetestStatus(w http.ResponseWriter, r *http.Request) {
	findingIDStr := r.PathValue("id")
	findingID, err := strconv.ParseInt(findingIDStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid finding_id", http.StatusBadRequest)
		return
	}

	remediations, err := s.m.pg.GetRemediationHistory(r.Context(), findingID)
	if err != nil {
		http.Error(w, "failed to fetch", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"finding_id":     findingID,
		"remediations":   remediations,
		"total_attempts": len(remediations),
	})
}

// GET /api/tasks/{id}/remediation-stats - compliance report for task
func (s *Server) getRemediationStats(w http.ResponseWriter, r *http.Request) {
	taskIDStr := r.PathValue("id")
	taskID, err := strconv.ParseInt(taskIDStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid task_id", http.StatusBadRequest)
		return
	}

	stats, err := s.m.pg.GetRemediationStats(r.Context(), taskID)
	if err != nil {
		http.Error(w, "failed to calculate", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

// RegisterRetestHandlers mounts retest API routes
func (s *Server) registerRetestHandlers() {
	// TODO: use proper router
	// s.mux.Post("/api/findings/{id}/claim-fixed", s.claimFindingFixed)
	// s.mux.Post("/api/findings/{id}/schedule-retest", s.scheduleRetest)
	// s.mux.Get("/api/findings/{id}/retest-status", s.getRetestStatus)
	// s.mux.Get("/api/tasks/{id}/remediation-stats", s.getRemediationStats)
}
