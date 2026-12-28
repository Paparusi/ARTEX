package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// POST /api/plugins - create plugin
func (s *Server) createPlugin(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*db.User)
	if user == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		Slug        string `json:"slug"`
		Name        string `json:"name"`
		Description string `json:"description,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	if req.Slug == "" || req.Name == "" {
		http.Error(w, "slug and name required", http.StatusBadRequest)
		return
	}

	plugin, err := s.m.pg.InsertPlugin(r.Context(), req.Slug, req.Name, user.ID)
	if err != nil {
		if errors.Is(err, db.ErrDuplicate) {
			http.Error(w, "slug already exists", http.StatusConflict)
			return
		}
		http.Error(w, "failed to create plugin", http.StatusInternalServerError)
		return
	}

	// Audit
	s.m.pg.AuditLog(r.Context(), user.ID, "plugin_create", map[string]interface{}{
		"plugin_id": plugin.ID,
		"slug":      plugin.Slug,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(plugin)
}

// POST /api/plugins/{id}/versions - register new version (draft)
func (s *Server) createPluginVersion(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*db.User)
	if user == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	pluginID := r.PathValue("id")
	if pluginID == "" {
		http.Error(w, "plugin_id required", http.StatusBadRequest)
		return
	}

	var req struct {
		Version      string          `json:"version"`
		ArtifactSHA256 string        `json:"artifact_sha256"`
		Runtime      string          `json:"runtime"`
		Entrypoint   []string        `json:"entrypoint"`
		InputSchema  json.RawMessage `json:"input_schema"`
		OutputSchema json.RawMessage `json:"output_schema"`
		OutputFormat string          `json:"output_format"`
		Limits       json.RawMessage `json:"limits"`
		Permissions  json.RawMessage `json:"permissions,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	// Validate
	if req.Version == "" || req.ArtifactSHA256 == "" || req.Runtime == "" {
		http.Error(w, "version, artifact_sha256, runtime required", http.StatusBadRequest)
		return
	}

	pv := &db.PluginVersion{
		PluginID:       pluginID,
		Version:        req.Version,
		ArtifactSHA256: req.ArtifactSHA256,
		Runtime:        req.Runtime,
		Entrypoint:     req.Entrypoint,
		InputSchema:    req.InputSchema,
		OutputSchema:   req.OutputSchema,
		OutputFormat:   req.OutputFormat,
		Limits:         req.Limits,
		Permissions:    req.Permissions,
		State:          "draft",
		CreatedBy:      user.ID,
	}

	if err := s.m.pg.InsertPluginVersion(r.Context(), pv); err != nil {
		http.Error(w, "failed to create version", http.StatusInternalServerError)
		return
	}

	s.m.pg.AuditLog(r.Context(), user.ID, "version_create", map[string]interface{}{
		"plugin_id": pluginID,
		"version":   pv.Version,
		"state":     "draft",
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(pv)
}

// POST /api/plugins/{id}/versions/{v}/approve - approve version (author != approver)
func (s *Server) approvePluginVersion(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*db.User)
	if user == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	versionID := r.PathValue("v")
	if versionID == "" {
		http.Error(w, "version_id required", http.StatusBadRequest)
		return
	}

	// Fetch version - check creator
	// TODO: implement GetVersionByID
	// if version.CreatedBy == user.ID {
	//     http.Error(w, "author cannot approve own version", http.StatusForbidden)
	//     return
	// }

	if err := s.m.pg.ApproveVersion(r.Context(), versionID, user.ID); err != nil {
		http.Error(w, "failed to approve", http.StatusInternalServerError)
		return
	}

	s.m.pg.AuditLog(r.Context(), user.ID, "version_approve", map[string]interface{}{
		"version_id": versionID,
	})

	w.WriteHeader(http.StatusNoContent)
}

// POST /api/plugins/{id}/runs - execute plugin (202 async)
func (s *Server) executePlugin(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*db.User)
	if user == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	pluginID := r.PathValue("id")
	idempotencyKey := r.Header.Get("Idempotency-Key")

	var req struct {
		Params map[string]interface{} `json:"params"`
		TaskID *int64                 `json:"task_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	paramsJSON, _ := json.Marshal(req.Params)

	run := &db.PluginRun{
		VersionID:   pluginID, // TODO: resolve to active_version_id
		TaskID:      req.TaskID,
		RequestedBy: user.ID,
		Params:      paramsJSON,
		Status:      "queued",
		Attempt:     0,
		MaxAttempts: 3,
	}

	if err := s.m.pg.InsertRun(r.Context(), run); err != nil {
		http.Error(w, "failed to queue run", http.StatusInternalServerError)
		return
	}

	s.m.pg.AuditLog(r.Context(), user.ID, "run_start", map[string]interface{}{
		"run_id": run.ID,
	})

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("/api/runs/%s", run.ID))
	w.WriteHeader(http.StatusAccepted) // 202
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":     run.ID,
		"status": run.Status,
	})
}

// GET /api/runs/{id} - get run status + results
func (s *Server) getPluginRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if runID == "" {
		http.Error(w, "run_id required", http.StatusBadRequest)
		return
	}

	run, err := s.m.pg.GetRunByID(r.Context(), runID)
	if err == db.ErrNotFound {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "failed to fetch", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(run)
}

// POST /api/artifacts - upload artifact (async, presigned URL flow)
func (s *Server) uploadArtifact(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*db.User)
	if user == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		SHA256    string `json:"sha256"`
		SizeBytes int64  `json:"size_bytes"`
		MediaType string `json:"media_type"`
		Arch      string `json:"arch,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	// Validate SHA256 format
	if len(req.SHA256) != 64 {
		http.Error(w, "invalid sha256", http.StatusBadRequest)
		return
	}

	art := &db.Artifact{
		SHA256:     req.SHA256,
		SizeBytes:  req.SizeBytes,
		MediaType:  req.MediaType,
		Arch:       &req.Arch,
		ScanStatus: "pending",
		UploadedBy: user.ID,
	}

	// TODO: generate presigned upload URL from S3/blob store
	// For now, return storage_uri placeholder
	art.StorageURI = fmt.Sprintf("s3://artex-plugins/artifacts/%s/%s", req.SHA256[:8], req.SHA256)

	if err := s.m.pg.InsertArtifact(r.Context(), art); err != nil {
		http.Error(w, "failed to register artifact", http.StatusInternalServerError)
		return
	}

	s.m.pg.AuditLog(r.Context(), user.ID, "artifact_upload", map[string]interface{}{
		"sha256": req.SHA256,
		"size":   req.SizeBytes,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"sha256":      art.SHA256,
		"storage_uri": art.StorageURI,
		"presigned_url": "https://s3.example.com/...", // TODO: generate
	})
}

// RegisterPluginHandlers mounts plugin API routes
func (s *Server) registerPluginHandlers() {
	// TODO: use proper router (chi, mux, etc)
	// s.mux.Post("/api/plugins", s.createPlugin)
	// s.mux.Post("/api/plugins/{id}/versions", s.createPluginVersion)
	// s.mux.Post("/api/plugins/{id}/versions/{v}/approve", s.approvePluginVersion)
	// s.mux.Post("/api/plugins/{id}/runs", s.executePlugin)
	// s.mux.Get("/api/runs/{id}", s.getPluginRun)
	// s.mux.Post("/api/artifacts", s.uploadArtifact)
}
