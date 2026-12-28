-- Phase 2B: Custom Plugin/Tool Framework
-- Immutable versioning, audit trail, sandbox execution

-- Artifact storage: binary/script files referenced by plugins
CREATE TABLE artifacts (
  sha256 CHAR(64) PRIMARY KEY,
  size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
  media_type TEXT NOT NULL,
  arch TEXT,  -- 'linux-x86_64', 'python3.12', 'node22', etc
  storage_uri TEXT NOT NULL,  -- S3 path or local path
  scan_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (scan_status IN ('pending', 'clean', 'rejected')),
  scan_reason TEXT,
  uploaded_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (sha256, arch)
);
CREATE INDEX artifacts_scan ON artifacts(scan_status) WHERE scan_status != 'clean';

-- Plugin registry: metadata about tools
CREATE TABLE plugins (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT,
  owner_id BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  enabled BOOLEAN NOT NULL DEFAULT false,
  active_version_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX plugins_owner ON plugins(owner_id);
CREATE INDEX plugins_enabled ON plugins(enabled);

-- Plugin versions: immutable version history
CREATE TABLE plugin_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  plugin_id UUID NOT NULL REFERENCES plugins(id) ON DELETE CASCADE,
  version TEXT NOT NULL,
  artifact_sha256 CHAR(64) NOT NULL REFERENCES artifacts(sha256) ON DELETE RESTRICT,
  runtime TEXT NOT NULL,  -- 'python3.12', 'node22', 'static-linux-amd64'
  entrypoint TEXT[] NOT NULL,  -- argv array: ["python3", "/plugin/main.py"]
  input_schema JSONB NOT NULL,  -- JSON Schema 2020-12 for input params
  output_schema JSONB NOT NULL,  -- JSON Schema 2020-12 for output
  output_format TEXT NOT NULL DEFAULT 'json'
    CHECK (output_format IN ('json', 'ndjson', 'csv')),
  limits JSONB NOT NULL,  -- {cpu: 1.0, memory_mb: 1024, timeout_s: 300, output_mb: 50, pids: 100}
  permissions JSONB NOT NULL DEFAULT '{"network": []}'::jsonb,  -- {network: ["example.com", "10.0.0.0/8"]}
  state TEXT NOT NULL DEFAULT 'draft'
    CHECK (state IN ('draft', 'approved', 'deprecated', 'revoked')),
  created_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  approved_by BIGINT REFERENCES public_users(id) ON DELETE SET NULL,
  approved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (plugin_id, version),
  UNIQUE (plugin_id, id),
  CHECK (approved_by IS NULL OR approved_by != created_by),
  CHECK (state != 'approved' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL))
);
CREATE INDEX plugin_versions_state ON plugin_versions(state);
CREATE INDEX plugin_versions_plugin ON plugin_versions(plugin_id);

-- Link active version to plugin (foreign key constraint)
ALTER TABLE plugins ADD CONSTRAINT fk_plugins_active_version
  FOREIGN KEY (id, active_version_id) REFERENCES plugin_versions(plugin_id, id);

-- Plugin execution runs: job queue and history
CREATE TABLE plugin_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  version_id UUID NOT NULL REFERENCES plugin_versions(id) ON DELETE RESTRICT,
  task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
  requested_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  idempotency_key TEXT,  -- for dedup; unique per (requested_by, idempotency_key)
  params JSONB NOT NULL,  -- validated input params; secrets stored as references only
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued', 'running', 'ok', 'failed', 'timeout', 'oom', 'exec_error', 'parse_error', 'cancelled')),
  attempt INT NOT NULL DEFAULT 0 CHECK (attempt >= 0),
  max_attempts INT NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
  lease_owner TEXT,  -- worker hostname
  lease_until TIMESTAMPTZ,  -- heartbeat deadline
  exit_code INT,
  error_code TEXT,  -- error classification
  stderr_key TEXT,  -- reference to raw stderr in object storage
  raw_output_key TEXT,  -- reference to raw output before parsing
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ,
  row_version INT NOT NULL DEFAULT 1,  -- for optimistic locking
  UNIQUE (requested_by, idempotency_key) WHERE idempotency_key IS NOT NULL
);
CREATE INDEX plugin_runs_status ON plugin_runs(status) WHERE status IN ('queued', 'running');
CREATE INDEX plugin_runs_version ON plugin_runs(version_id);
CREATE INDEX plugin_runs_task ON plugin_runs(task_id);
CREATE INDEX plugin_runs_lease ON plugin_runs(lease_until) WHERE status = 'running';

-- Parsed plugin results: normalized output from run
CREATE TABLE plugin_results (
  run_id UUID NOT NULL REFERENCES plugin_runs(id) ON DELETE CASCADE,
  seq INT NOT NULL,
  record_type TEXT,  -- domain, ip, endpoint, finding, etc
  dedupe_key TEXT,  -- to dedup results
  data JSONB NOT NULL,  -- parsed record
  PRIMARY KEY (run_id, seq)
);
CREATE INDEX plugin_results_dedupe ON plugin_results(run_id, dedupe_key);

-- Immutable audit log
CREATE TABLE plugin_audit_log (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor_id BIGINT REFERENCES public_users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,  -- 'upload', 'approve', 'activate', 'rollback', 'revoke', 'run'
  plugin_id UUID REFERENCES plugins(id) ON DELETE SET NULL,
  version_id UUID REFERENCES plugin_versions(id) ON DELETE SET NULL,
  run_id UUID REFERENCES plugin_runs(id) ON DELETE SET NULL,
  detail JSONB NOT NULL DEFAULT '{}'::jsonb,
  -- Audit log is append-only, never updated or deleted
  CHECK (actor_id IS NULL OR actor_id > 0)
);
CREATE INDEX plugin_audit_log_actor ON plugin_audit_log(actor_id);
CREATE INDEX plugin_audit_log_plugin ON plugin_audit_log(plugin_id);
CREATE INDEX plugin_audit_log_at ON plugin_audit_log(at DESC);

-- Revoke UPDATE and DELETE from app role; only INSERT and SELECT allowed
-- This ensures audit integrity (do this in Postgres role setup, not in schema)

-- Grant permissions (application role should have INSERT/SELECT only on audit_log)
-- GRANT INSERT, SELECT ON plugin_audit_log TO artex_app;
-- REVOKE UPDATE, DELETE ON plugin_audit_log FROM artex_app;
