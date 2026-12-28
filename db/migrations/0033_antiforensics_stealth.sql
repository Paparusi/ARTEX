-- Phase 6: Anti-Forensics & Stealth
-- Memory injection, rootkits, log deletion, detection evasion

-- Stealth techniques tracking
CREATE TABLE stealth_techniques (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  technique_type TEXT NOT NULL, -- memory_injection|dll_injection|code_cave|hooking|rootkit
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'deployed', 'active', 'detected', 'failed')),
  payload_location TEXT,  -- memory address, DLL path, kernel space
  evasion_target TEXT,    -- AVG|Windows Defender|EDR X|Crowdstrike
  signature_hash TEXT,    -- to detect if binary changed
  detected_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX stealth_session ON stealth_techniques(c2_session_id);
CREATE INDEX stealth_active ON stealth_techniques(status) WHERE status = 'active';

-- Log manipulation actions
CREATE TABLE log_manipulation (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  log_source TEXT NOT NULL, -- Windows Event Log|syslog|audit.log|bash_history
  action TEXT NOT NULL,     -- delete|overwrite|filter|timestamp_spoof
  target_entries TEXT,      -- specific event IDs or patterns
  executed_at TIMESTAMPTZ,
  success BOOLEAN,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX logmanip_session ON log_manipulation(c2_session_id);

-- Detection evasion attempts (AV/EDR bypass)
CREATE TABLE detection_evasion (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  target_product TEXT NOT NULL, -- Windows Defender|McAfee|Symantec|Crowdstrike|SentinelOne
  evasion_method TEXT NOT NULL, -- amsi_bypass|etw_disable|api_unhooking|direct_syscall
  status TEXT NOT NULL DEFAULT 'attempted'
    CHECK (status IN ('attempted', 'success', 'failed', 'detected')),
  success_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX evasion_product ON detection_evasion(target_product);

-- Indicator of Compromise (IoC) removal
CREATE TABLE ioc_removal (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  ioc_type TEXT NOT NULL,  -- file_hash|network_connection|registry_key|scheduled_task
  value TEXT NOT NULL,     -- hash, IP, registry path, etc
  removal_method TEXT,     -- delete|rename|encrypt|permissions_reset
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'removed', 'failed')),
    removed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ioc_session ON ioc_removal(c2_session_id);

-- Rootkit deployment tracking
CREATE TABLE rootkit_deployments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  rootkit_type TEXT NOT NULL, -- kernel_rootkit|hypervisor|firmware|bootkit
  os_target TEXT NOT NULL,    -- windows|linux|macos
  persistence_mechanism TEXT, -- system driver|loadable kernel module|UEFI
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'deployed', 'active', 'detected')),
  deployed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX rootkit_session ON rootkit_deployments(c2_session_id);

-- Process hollowing & memory injection
CREATE TABLE process_injection (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  injection_type TEXT NOT NULL, -- process_hollowing|dll_injection|apc_injection|setthreadcontext
  target_process TEXT NOT NULL, -- explorer.exe, svchost.exe, etc
  payload_size INT,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'injected', 'running', 'detected', 'failed')),
  injected_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX injection_session ON process_injection(c2_session_id);

-- Immutable anti-forensics audit
CREATE TABLE antiforensics_audit (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  c2_session_id UUID REFERENCES c2_sessions(id) ON DELETE SET NULL,
  action TEXT NOT NULL, -- memory_inject|rootkit_deploy|log_delete|evasion_deploy
  detail JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX antiforensics_audit_session ON antiforensics_audit(c2_session_id);
CREATE INDEX antiforensics_audit_at ON antiforensics_audit(at DESC);
