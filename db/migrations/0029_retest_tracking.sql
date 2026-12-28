-- Phase 2C: Automated retest & remediation tracking
-- Lifecycle: found → claimed-fixed → retest-scheduled → verified-fixed OR still-vulnerable
-- Government-grade: audit trail, evidence links, immutable status log

-- **Prerequisite fixes (from agent audit):**
-- 1. Turn sandbox ON (ARTEX_SANDBOX=required)
-- 2. Add user accounts + roles (not just Public/Authenticated)
-- 3. Extend finding_retests table (add remediation tracking)
-- 4. Create immutable status event log
-- 5. Fix dedup to treat "fixed" as terminal (don't re-report regression as dup)

-- Remediation cycles: one per claim-fix attempt
CREATE TABLE finding_remediations (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  claimant_id BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  claim_time TIMESTAMPTZ NOT NULL DEFAULT now(),
  fix_version TEXT,  -- e.g., "v1.2.3" or vendor-supplied
  next_attempt TIMESTAMPTZ,  -- when to retry if retest needed
  attempt_count INT NOT NULL DEFAULT 0,
  outcome TEXT,  -- verified-fixed | still-vulnerable | needs-review | inconclusive
  outcome_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX remediation_finding ON finding_remediations(finding_id);
CREATE INDEX remediation_outcome ON finding_remediations(outcome) WHERE outcome IS NULL;

-- Extend finding_retests: link to remediation + retest method
-- ALTER TABLE finding_retests ADD COLUMN remediation_id BIGINT REFERENCES finding_remediations(id) ON DELETE CASCADE;
-- ALTER TABLE finding_retests ADD COLUMN trigger TEXT CHECK (trigger IN ('manual', 'auto', 'schedule'));
-- ALTER TABLE finding_retests ADD COLUMN method TEXT CHECK (method IN ('replay', 'agent', 'manual'));
-- ALTER TABLE finding_retests ADD COLUMN failure_class TEXT; -- network|timeout|auth_expired|waf|other

-- Link retest to captured evidence (request/response)
CREATE TABLE finding_retest_traffic (
  retest_id BIGINT NOT NULL REFERENCES finding_retests(id) ON DELETE CASCADE,
  traffic_id TEXT NOT NULL,  -- reference to captured request/response
  is_proof BOOLEAN DEFAULT false,  -- true if this is the original evidence quote
  PRIMARY KEY (retest_id, traffic_id)
);
CREATE INDEX retest_traffic_traffic ON finding_retest_traffic(traffic_id);

-- Immutable status event log: every status change recorded
-- Used for audit trail + remediation timeline
CREATE TABLE finding_status_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  old_status TEXT,
  new_status TEXT NOT NULL,
  actor_id BIGINT REFERENCES public_users(id) ON DELETE SET NULL,
  actor_role TEXT,  -- 'operator', 'vendor', 'system'
  reason TEXT,  -- why status changed
  evidence_snapshot JSONB,  -- proof quote or retest result
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  -- Append-only: no UPDATE or DELETE allowed
);
CREATE INDEX status_events_finding ON finding_status_events(finding_id);
CREATE INDEX status_events_new_status ON finding_status_events(new_status);
CREATE INDEX status_events_created ON finding_status_events(created_at DESC);

-- Grant permissions: app role INSERT/SELECT only on status_events
-- GRANT INSERT, SELECT ON finding_status_events TO artex_app;
-- REVOKE UPDATE, DELETE ON finding_status_events FROM artex_app;

-- View: remediation summary per finding
CREATE VIEW remediation_summary AS
SELECT
  f.id,
  f.title,
  f.severity,
  f.status,
  COUNT(r.id) as remediation_attempts,
  MAX(r.outcome_at) as last_remediation_at,
  MAX(CASE WHEN r.outcome = 'verified-fixed' THEN r.outcome_at END) as verified_fixed_at,
  MAX(CASE WHEN r.outcome = 'still-vulnerable' THEN r.outcome_at END) as still_vulnerable_at
FROM findings f
LEFT JOIN finding_remediations r ON f.id = r.finding_id
GROUP BY f.id, f.title, f.severity, f.status;

-- Metrics table: daily compliance snapshots
CREATE TABLE remediation_metrics (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  snapshot_date DATE NOT NULL,
  total_findings INT,
  confirmed_findings INT,
  verified_fixed INT,
  still_vulnerable INT,
  needs_review INT,
  pending_retest INT,
  avg_remediation_days NUMERIC(5, 2),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (task_id, snapshot_date)
);
CREATE INDEX metrics_task ON remediation_metrics(task_id);
CREATE INDEX metrics_date ON remediation_metrics(snapshot_date DESC);

-- Helper function: record status change with audit trail
CREATE OR REPLACE FUNCTION record_finding_status_change(
  p_finding_id BIGINT,
  p_new_status TEXT,
  p_actor_id BIGINT,
  p_reason TEXT DEFAULT NULL,
  p_evidence JSONB DEFAULT NULL
) RETURNS VOID AS $$
DECLARE
  v_old_status TEXT;
BEGIN
  SELECT status INTO v_old_status FROM findings WHERE id = p_finding_id;

  INSERT INTO finding_status_events (finding_id, old_status, new_status, actor_id, reason, evidence_snapshot)
  VALUES (p_finding_id, v_old_status, p_new_status, p_actor_id, p_reason, p_evidence);

  -- Update findings.status
  UPDATE findings SET status = p_new_status, updated_at = now() WHERE id = p_finding_id;
END;
$$ LANGUAGE plpgsql;

-- Helper: calculate remediation metrics for task
CREATE OR REPLACE FUNCTION refresh_remediation_metrics(p_task_id BIGINT)
RETURNS TABLE (
  total BIGINT,
  confirmed BIGINT,
  verified_fixed BIGINT,
  still_vulnerable BIGINT,
  needs_review BIGINT,
  avg_days NUMERIC
) AS $$
SELECT
  COUNT(*),
  COUNT(*) FILTER (WHERE status IN ('confirmed', 'fixed', 'duplicate')),
  COUNT(*) FILTER (WHERE status = 'fixed' AND EXISTS (
    SELECT 1 FROM finding_remediations r
    WHERE r.finding_id = f.id AND r.outcome = 'verified-fixed'
  )),
  COUNT(*) FILTER (WHERE status = 'confirmed' AND EXISTS (
    SELECT 1 FROM finding_remediations r
    WHERE r.finding_id = f.id AND r.outcome = 'still-vulnerable'
  )),
  COUNT(*) FILTER (WHERE EXISTS (
    SELECT 1 FROM finding_remediations r
    WHERE r.finding_id = f.id AND r.outcome = 'needs-review'
  )),
  COALESCE(AVG(EXTRACT(EPOCH FROM (r.outcome_at - r.claim_time)) / 86400), 0)
FROM findings f
LEFT JOIN finding_remediations r ON f.id = r.finding_id
WHERE f.task_id = p_task_id
$$ LANGUAGE sql;
