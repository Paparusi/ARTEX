package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ExecutePlugin runs a plugin in a sandboxed container
// This is called by the runner daemon when a queued run is ready
func (r *Runner) ExecutePlugin(ctx context.Context, run *db.PluginRun, version *db.PluginVersion, artifact *db.Artifact) error {
	// 1. Fetch artifact from storage
	blobPath, err := r.fetchArtifact(ctx, artifact.SHA256, artifact.StorageURI)
	if err != nil {
		return r.failRun(ctx, run, "artifact_fetch_failed", err.Error())
	}
	defer os.RemoveAll(filepath.Dir(blobPath)) // cleanup workspace

	// 2. Create sandbox workspace
	workspace, err := r.createWorkspace(ctx)
	if err != nil {
		return r.failRun(ctx, run, "workspace_creation_failed", err.Error())
	}
	defer os.RemoveAll(workspace)

	// 3. Unpack artifact (validate no ".." paths)
	if err := r.unpackArtifact(blobPath, filepath.Join(workspace, "plugin"), version.Runtime); err != nil {
		return r.failRun(ctx, run, "unpack_failed", err.Error())
	}

	// 4. Write input params to /in/params.json
	paramsPath := filepath.Join(workspace, "in", "params.json")
	if err := os.WriteFile(paramsPath, run.Params, 0644); err != nil {
		return r.failRun(ctx, run, "write_params_failed", err.Error())
	}

	// 5. Launch container with gVisor sandbox
	containerID, err := r.launchContainer(ctx, workspace, version)
	if err != nil {
		return r.failRun(ctx, run, "container_launch_failed", err.Error())
	}
	defer r.cleanupContainer(ctx, containerID) // always cleanup

	// 6. Execute entrypoint with timeout
	limits := struct {
		TimeoutS int `json:"timeout_s"`
		OutputMB int `json:"output_mb"`
	}{}
	json.Unmarshal(version.Limits, &limits)

	timeout := time.Duration(limits.TimeoutS) * time.Second
	if timeout == 0 {
		timeout = 5 * time.Minute
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "docker", "exec", containerID, version.Entrypoint[0], append(version.Entrypoint[1:], "/in/params.json")...)
	cmd.Dir = filepath.Join(workspace, "plugin")

	output, err := cmd.Output()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return r.failRun(ctx, run, "timeout", "exceeded timeout")
		}
		if ctx.Err() == context.Canceled {
			return r.failRun(ctx, run, "cancelled", "cancelled")
		}
		return r.failRun(ctx, run, "exec_error", err.Error())
	}

	// 7. Store raw output
	rawPath := filepath.Join(workspace, "out", "result.json")
	if err := os.WriteFile(rawPath, output, 0644); err != nil {
		return r.failRun(ctx, run, "store_raw_failed", err.Error())
	}

	// 8. Parse output based on output_format (json/ndjson)
	results, err := r.parseOutput(output, version.OutputSchema, version.OutputFormat)
	if err != nil {
		return r.failRun(ctx, run, "parse_error", err.Error())
	}

	// 9. Store results in DB
	for i, result := range results {
		// TODO: db.InsertResult(ctx, run.ID, i, result)
	}

	// 10. Mark run as successful
	return r.succeedRun(ctx, run)
}

// fetchArtifact downloads from blob storage (S3 or local)
func (r *Runner) fetchArtifact(ctx context.Context, sha256, storageURI string) (string, error) {
	// TODO: implement S3 download or local copy based on storageURI
	// For now, assume local filesystem
	workspace := filepath.Join(r.workspaceRoot, fmt.Sprintf("artifact-%s", sha256[:8]))
	os.MkdirAll(workspace, 0755)
	return filepath.Join(workspace, "artifact.bin"), nil
}

// createWorkspace allocates tmpfs directory with size limit
func (r *Runner) createWorkspace(ctx context.Context) (string, error) {
	workspace, err := os.MkdirTemp(r.workspaceRoot, "plugin-run-*")
	if err != nil {
		return "", err
	}
	os.MkdirAll(filepath.Join(workspace, "in"), 0755)
	os.MkdirAll(filepath.Join(workspace, "out"), 0755)
	return workspace, nil
}

// unpackArtifact extracts plugin binary/script, validates no ".." or symlinks
func (r *Runner) unpackArtifact(srcPath, dstPath, runtime string) error {
	// TODO: implement unpacking with validation
	// - Reject "..", symlinks, devices
	// - Reject zip bombs (check decompressed size)
	// - Verify executable bit set
	return nil
}

// launchContainer starts gVisor-sandboxed container
func (r *Runner) launchContainer(ctx context.Context, workspace string, version *db.PluginVersion) (string, error) {
	// TODO: docker create with constraints:
	// --runtime=runsc
	// --cap-drop=ALL
	// --security-opt=no-new-privileges
	// --user=65534:65534  (nobody user)
	// --read-only
	// --network=none (or via egress-proxy)
	// -v workspace/plugin:/plugin:ro
	// -v workspace/in:/in:ro
	// -v workspace/out:/out:rw
	containerID := "plugin-run-" + fmt.Sprint(time.Now().Unix())
	return containerID, nil
}

// cleanupContainer removes container + volumes
func (r *Runner) cleanupContainer(ctx context.Context, containerID string) {
	exec.CommandContext(ctx, "docker", "rm", "-f", containerID).Run()
}

// parseOutput normalizes plugin output based on schema
func (r *Runner) parseOutput(raw []byte, schema json.RawMessage, format string) ([]map[string]interface{}, error) {
	var results []map[string]interface{}

	switch format {
	case "json":
		var obj map[string]interface{}
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, err
		}
		results = append(results, obj)

	case "ndjson":
		// Parse newline-delimited JSON
		// TODO: split by newline, unmarshal each
		return nil, fmt.Errorf("ndjson parsing not yet implemented")

	case "csv":
		// TODO: parse CSV into records
		return nil, fmt.Errorf("csv parsing not yet implemented")

	default:
		return nil, fmt.Errorf("unsupported format: %s", format)
	}

	// Validate against output_schema
	for _, result := range results {
		if err := validateAgainstSchema(result, schema); err != nil {
			return nil, fmt.Errorf("output validation failed: %w", err)
		}
	}

	return results, nil
}

// validateAgainstSchema checks result against JSON Schema
func validateAgainstSchema(data interface{}, schema json.RawMessage) error {
	// TODO: use github.com/santhosh-tekuri/jsonschema
	// for now, just accept all
	return nil
}

// succeedRun marks run as completed
func (r *Runner) succeedRun(ctx context.Context, run *db.PluginRun) error {
	// TODO: db.UpdateRunStatus(ctx, run.ID, "ok", run.RowVersion)
	return nil
}

// failRun marks run as failed with error code
func (r *Runner) failRun(ctx context.Context, run *db.PluginRun, errorCode, reason string) error {
	// TODO: db.UpdateRunStatus + store stderr
	return nil
}
