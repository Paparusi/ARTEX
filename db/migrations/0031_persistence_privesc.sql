-- Phase 4: Persistence + Privilege Escalation Automation
-- LLM-driven post-exploitation strategies

-- Persistence mechanisms: auto-generated based on target OS
CREATE TABLE persistence_mechanisms (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  mechanism_type TEXT NOT NULL, -- service|registry|cron|launchd|webshell|scheduled_task
  os_target TEXT NOT NULL,      -- windows|linux|macos
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'deployed', 'verified', 'failed')),
  payload TEXT,                 -- command or script to execute
  verification_command TEXT,    -- how to verify persistence works
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX persist_session ON persistence_mechanisms(c2_session_id);
CREATE INDEX persist_status ON persistence_mechanisms(status) WHERE status = 'pending';

-- Privilege escalation attempts
CREATE TABLE privesc_attempts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  technique TEXT NOT NULL,  -- kernel_exploit|token_abuse|dll_hijacking|setuid|sudo
  target_privilege TEXT,    -- SYSTEM|root|admin
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'attempted', 'success', 'failed', 'detected')),
  attempt_command TEXT,
  evidence JSONB,           -- proof of escalation
  attempted_at TIMESTAMPTZ,
  success_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX privesc_session ON privesc_attempts(c2_session_id);
CREATE INDEX privesc_success ON privesc_attempts(status) WHERE status = 'success';

-- Lateral movement tracking
CREATE TABLE lateral_movement_targets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  source_host TEXT NOT NULL,
  target_host TEXT NOT NULL,
  technique TEXT NOT NULL,  -- psexec|wmi|ssh|pass_the_hash|kerberoasting
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'attempted', 'success', 'failed', 'detected')),
  target_user TEXT,
  target_credential TEXT,   -- hash, ticket, or key
  attempted_at TIMESTAMPTZ,
  success_at TIMESTAMPTZ,
  new_session_id UUID REFERENCES c2_sessions(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX lateral_source ON lateral_movement_targets(source_host);
CREATE INDEX lateral_target ON lateral_movement_targets(target_host);
CREATE INDEX lateral_success ON lateral_movement_targets(status) WHERE status = 'success';

-- Post-exploitation automation playbooks
CREATE TABLE playbooks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  os_target TEXT NOT NULL,  -- windows|linux|macos
  steps JSONB NOT NULL,     -- [{"step": "disable_antivirus", "command": "..."}]
  approval_required BOOLEAN DEFAULT true,
  created_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX playbook_os ON playbooks(os_target);

-- Playbook executions: track which playbooks ran on which sessions
CREATE TABLE playbook_executions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  playbook_id UUID NOT NULL REFERENCES playbooks(id) ON DELETE CASCADE,
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'running', 'success', 'failed', 'stopped')),
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX playbook_exec_session ON playbook_executions(c2_session_id);
CREATE INDEX playbook_exec_status ON playbook_executions(status) WHERE status = 'running';

-- Immutable audit: post-ex actions
CREATE TABLE postex_audit_log (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  c2_session_id UUID REFERENCES c2_sessions(id) ON DELETE SET NULL,
  action TEXT NOT NULL,  -- persist|privesc|lateral|data_exfil|cleanup
  detail JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX postex_audit_session ON postex_audit_log(c2_session_id);
CREATE INDEX postex_audit_at ON postex_audit_log(at DESC);
