-- Phase 3: AI Agent + C2 Framework
-- LLM-driven exploit generation, post-exploitation, C2 payload management

-- AI Agent sessions: conversational exploit generation
CREATE TABLE ai_agent_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  operator_id BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'completed', 'failed', 'paused')),
  model_version TEXT NOT NULL, -- claude-opus-5-6, etc
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX agent_sessions_finding ON ai_agent_sessions(finding_id);
CREATE INDEX agent_sessions_operator ON ai_agent_sessions(operator_id);

-- Exploit variants: LLM-generated attack attempts
CREATE TABLE exploit_variants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
  variant_type TEXT NOT NULL, -- encoding|parameter_mutation|timing_attack|blind_sql|unicode
  payload TEXT NOT NULL,
  success BOOLEAN,
  evidence JSONB,  -- response, timing, stderr
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX variants_session ON exploit_variants(session_id);
CREATE INDEX variants_success ON exploit_variants(success) WHERE success = true;

-- C2 Profiles: Command & Control framework configs
CREATE TABLE c2_profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL UNIQUE,
  framework TEXT NOT NULL, -- metasploit|cobalt_strike|sliver|merlin
  config JSONB NOT NULL,  -- {listener_host, listener_port, protocol, encoding}
  created_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX c2_profiles_framework ON c2_profiles(framework);

-- Payload generation: artifacts for post-exploitation
CREATE TABLE payloads (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_profile_id UUID NOT NULL REFERENCES c2_profiles(id) ON DELETE CASCADE,
  payload_type TEXT NOT NULL, -- meterpreter|beacon|agent|shell
  format TEXT NOT NULL, -- exe|dll|elf|macho|ps1|vb
  encoded BOOLEAN DEFAULT false,
  obfuscated BOOLEAN DEFAULT false,
  artifact_sha256 CHAR(64) UNIQUE,
  storage_uri TEXT,
  created_by BIGINT NOT NULL REFERENCES public_users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX payloads_c2 ON payloads(c2_profile_id);
CREATE INDEX payloads_type ON payloads(payload_type);

-- Post-exploitation sessions: active C2 connections
CREATE TABLE c2_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  payload_id UUID REFERENCES payloads(id) ON DELETE SET NULL,
  c2_profile_id UUID NOT NULL REFERENCES c2_profiles(id) ON DELETE CASCADE,
  target_host TEXT NOT NULL,
  target_user TEXT,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'lost', 'terminated')),
  connected_at TIMESTAMPTZ,
  last_seen TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX c2_sessions_active ON c2_sessions(status) WHERE status = 'active';
CREATE INDEX c2_sessions_target ON c2_sessions(target_host);

-- Agent execution logs: LLM-driven automation steps
CREATE TABLE agent_execution_logs (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
  step INT NOT NULL,
  action TEXT NOT NULL,  -- generate_payload|test_exploit|execute_command|analyze_response
  input JSONB,
  output JSONB,
  status TEXT NOT NULL DEFAULT 'success'
    CHECK (status IN ('success', 'failed', 'pending')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX exec_logs_session ON agent_execution_logs(session_id);
CREATE INDEX exec_logs_created ON agent_execution_logs(created_at DESC);

-- Immutable audit: AI decisions tracked
CREATE TABLE ai_audit_log (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  session_id UUID REFERENCES ai_agent_sessions(id) ON DELETE SET NULL,
  action TEXT NOT NULL,  -- generate|deploy|detonate|recover
  detail JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX ai_audit_session ON ai_audit_log(session_id);
CREATE INDEX ai_audit_at ON ai_audit_log(at DESC);
