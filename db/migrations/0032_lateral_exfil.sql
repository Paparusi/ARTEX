-- Phase 5: Lateral Movement + Data Exfiltration
-- Network traversal, credential gathering, data stealing

-- Data exfiltration jobs
CREATE TABLE exfil_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  target_path TEXT NOT NULL,  -- file or directory to exfil
  exfil_method TEXT NOT NULL, -- http|dns|smb|custom
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'scanning', 'transferring', 'complete', 'failed')),
  size_bytes BIGINT,
  transferred_bytes BIGINT DEFAULT 0,
  storage_uri TEXT,           -- where exfil data stored
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX exfil_session ON exfil_jobs(c2_session_id);
CREATE INDEX exfil_status ON exfil_jobs(status) WHERE status IN ('pending', 'transferring');

-- Credential cache: stolen hashes, tokens, keys
CREATE TABLE credential_cache (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID REFERENCES c2_sessions(id) ON DELETE CASCADE,
  credential_type TEXT NOT NULL, -- ntlm_hash|kerberos_ticket|ssh_key|password|api_key
  username TEXT,
  credential_data TEXT NOT NULL, -- hash, ticket, or key (sensitive)
  domain TEXT,
  host TEXT,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'used', 'expired', 'rotated')),
  discovered_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cred_cache_type ON credential_cache(credential_type);
CREATE INDEX cred_cache_host ON credential_cache(host);

-- Network reconnaissance results
CREATE TABLE network_recon (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  c2_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  target_network TEXT,  -- CIDR range discovered
  scan_type TEXT,       -- arp_scan|port_scan|service_enum|share_enum
  results JSONB NOT NULL, -- {hosts: [{ip, hostname, ports, services}]}
  discovered_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX recon_session ON network_recon(c2_session_id);
CREATE INDEX recon_network ON network_recon(target_network);

-- Lateral movement chains: documented exploitation paths
CREATE TABLE lateral_chains (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  source_session_id UUID NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
  target_host TEXT NOT NULL,
  hop_count INT DEFAULT 1,
  technique TEXT NOT NULL,  -- psexec|wmi|ssh|pass_the_hash|relay
  credential_id UUID REFERENCES credential_cache(id),
  new_session_id UUID REFERENCES c2_sessions(id),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'attempted', 'success', 'failed', 'detected')),
  success_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX lateral_chain_source ON lateral_chains(source_session_id);
CREATE INDEX lateral_chain_target ON lateral_chains(target_host);
CREATE INDEX lateral_chain_success ON lateral_chains(status) WHERE status = 'success';

-- Data processing before exfil (filtering, compression, encryption)
CREATE TABLE data_processing_queue (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  exfil_job_id UUID NOT NULL REFERENCES exfil_jobs(id) ON DELETE CASCADE,
  processing_type TEXT NOT NULL, -- filter|compress|encrypt|dedupe
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'processing', 'complete', 'failed')),
  config JSONB,                 -- filter pattern, compression algo, encryption key
  output_size BIGINT,
  processing_time_ms BIGINT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX data_proc_job ON data_processing_queue(exfil_job_id);
