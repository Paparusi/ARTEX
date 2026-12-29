-- Phase 1: Task & Scanner Management

CREATE TABLE tasks (
  id UUID PRIMARY KEY,
  target_url TEXT NOT NULL,
  scan_type TEXT NOT NULL,  -- nuclei, ffuf, sqlmap, all
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'running', 'completed', 'failed')),
  results TEXT,  -- JSON array of findings
  error_message TEXT,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  finding_count INT DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now(),
  deleted_at TIMESTAMPTZ
);

CREATE INDEX tasks_status ON tasks(status) WHERE deleted_at IS NULL;
CREATE INDEX tasks_created_at ON tasks(created_at DESC);
CREATE INDEX tasks_created_by ON tasks(created_by);

-- Findings from scans
CREATE TABLE findings (
  id UUID PRIMARY KEY,
  task_id UUID NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  type TEXT NOT NULL,  -- sql_injection, xss, auth_bypass, file_inclusion, etc
  severity TEXT NOT NULL  -- critical, high, medium, low
    CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  description TEXT NOT NULL,
  evidence TEXT,  -- PoC payload, vulnerable code, etc
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open', 'remediated', 'wontfix', 'falsepositive')),
  created_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now(),
  deleted_at TIMESTAMPTZ
);

CREATE INDEX findings_task ON findings(task_id);
CREATE INDEX findings_severity ON findings(severity);
CREATE INDEX findings_status ON findings(status) WHERE deleted_at IS NULL;

-- Scanner execution tracking
CREATE TABLE scanner_executions (
  id UUID PRIMARY KEY,
  task_id UUID NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  scanner_name TEXT NOT NULL,  -- nuclei, ffuf, sqlmap
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'running', 'completed', 'failed')),
  start_time TIMESTAMPTZ,
  end_time TIMESTAMPTZ,
  output TEXT,  -- Raw scanner output
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX scanner_exec_task ON scanner_executions(task_id);
