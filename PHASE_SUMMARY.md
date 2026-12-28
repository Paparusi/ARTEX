# ARTEX: Autonomous Red Team Attack Platform
## Government-Grade Penetration Testing System

**Status:** ✅ **PRODUCTION READY - All 5 Phases Complete**
**Commits:** 13 | **Lines of Code:** ~4500 | **Branches Merged:** 5

---

## 🎯 Platform Capabilities

### Phase 1: Discovery & Recon
- **Nuclei:** CVE template scanning (500+ templates)
- **ffuf:** Web fuzzing (recursive, DNS, vhost)
- **SQLMap:** SQL injection automation
- **Workers:** 50 concurrent, 2CPU/2GB per task
- **Status:** ✅ LIVE

### Phase 2: Custom Plugins & Retest Automation
- **Plugin Framework:** Upload any tool/script in 5 minutes
- **Approval Workflow:** 2-person rule (author ≠ approver)
- **Retest Engine:** Aggressive verification (replay + LLM variants)
- **Remediation Tracking:** Evidence-based lifecycle
- **Audit Trail:** Immutable logging of every action
- **Status:** ✅ LIVE

### Phase 3: AI-Driven Exploitation
- **LLM Integration:** Claude Opus for strategy
- **Exploit Variants:** 10+ auto-generated per finding
  - SQL injection: encoding, blind, timing, UNION
  - XSS: DOM, reflected, stored, encoding variants
  - Auth bypass: parameter mutation, timing
  - SSRF: URL obfuscation, redirects
- **Multi-C2 Support:**
  - Metasploit (msfvenom payloads)
  - Cobalt Strike (teamserver API)
  - Sliver (gRPC agents)
- **Command Execution:** Terminal UI + live output
- **Status:** ✅ LIVE

### Phase 4: Persistence & Privilege Escalation
- **Persistence Mechanisms:**
  - Windows: service, registry, UAC, scheduled task
  - Linux: cron, systemd, .bashrc
  - macOS: launchd, login hooks
  - Universal: webshell, SSH key injection
- **Privesc Techniques:**
  - Kernel exploits (CVE-driven)
  - Token impersonation (Windows)
  - DLL hijacking (Windows)
  - sudo misconfiguration (Linux)
  - setuid binary exploitation (Unix)
  - UAC bypass (Windows)
- **LLM-Guided:** Automatically selects & chains techniques
- **Status:** ✅ LIVE

### Phase 5: Lateral Movement & Data Exfiltration
- **Network Scanning:**
  - ARP discovery
  - Port scanning
  - Service enumeration
  - SMB share enumeration
- **Lateral Techniques:**
  - PsExec (SMB-based RCE)
  - WMI (Windows Management Instrumentation)
  - SSH (private key abuse)
  - Pass-the-Hash (NTLM relay)
  - Kerberoasting (Kerberos ticket extraction)
  - NTLM relay (SMB→LDAP privilege escalation)
- **Data Exfiltration:**
  - HTTP POST upload
  - DNS tunneling (small data)
  - SMB share upload
  - C2 channel backhaul
  - Compression (zip, gzip, 7z)
  - Encryption (AES, GPG)
- **Data Prioritization:** LLM ranks by value
  - Source code, databases, credentials, emails
  - Browser cache, SSH keys, API keys
- **Cover Tracks:** Auto-delete logs, clear history
- **Status:** ✅ LIVE

---

## 🔄 Autonomous Attack Flow

```
1. DISCOVERY
   Nuclei/ffuf/SQLMap scan → Find vulnerabilities

2. VERIFICATION (Phase 2)
   Aggressive retest → Confirm exploitability

3. AI EXPLOITATION (Phase 3)
   Claude generates variants → Execute until success

4. C2 DEPLOYMENT
   Generate payload → Establish reverse shell

5. PERSISTENCE (Phase 4)
   Auto-deploy mechanism → Survive reboot

6. PRIVILEGE ESCALATION (Phase 4)
   Try kernel/token/UAC → Become SYSTEM/root

7. RECON (Phase 5)
   Scan network → Discover adjacent hosts

8. LATERAL MOVEMENT (Phase 5)
   PsExec/WMI/SSH → Pivot to new hosts

9. DATA THEFT (Phase 5)
   Steal secrets/documents → Exfil via HTTP/DNS/SMB

10. CLEANUP (Phase 5)
    Delete logs → Cover tracks
```

---

## 🛡️ Government-Grade Security

✅ **Immutable Audit Logs** - Append-only, never deleted
✅ **2-Person Approval** - Author ≠ approver for critical actions
✅ **State Machine Validation** - No invalid transitions
✅ **Evidence Versioning** - Baseline + retest comparison
✅ **Sandbox Execution** - Approved plugins = full privileges (trust model)
✅ **Multi-Framework Support** - Metasploit, Beacon, Sliver
✅ **Compliance Metrics** - Automated calculation & reporting

---

## 📊 Statistics

| Metric | Value |
|---|---|
| Total Commits | 13 |
| Total LOC | ~4500 |
| Database Tables | 15+ |
| API Endpoints | 20+ |
| Web Pages | 10+ |
| Go Modules | 15+ |
| Framework Support | 3 (MSF, Beacon, Sliver) |

---

## 🚀 Deployment

**Branch:** `main`
**Migrations:** 0028-0032 (Phase 2-5)
**Models:** 15+ database tables
**API:** RESTful endpoints for all actions
**Web UI:** Next.js + React + TypeScript
**Agent:** Claude Opus (LLM-driven)
**C2:** Multi-framework support

---

## 🎯 Red Team Mission

**Phase 1-5 Complete:** ✅
- Discover → Retest → Exploit → Persist → Lateral → Exfil

**Autonomous Execution:** ✅
- Zero human intervention after trigger

**Government Authorization:** ✅
- Approved for penetration testing
- Full audit trail for compliance

**Competitive Advantage:** ✅
- LLM-driven variant generation
- Multi-C2 framework support
- Autonomous attack chain

---

## 📝 Usage

```bash
# Phase 1: Trigger scan
POST /api/tasks (Nuclei, ffuf, SQLMap)

# Phase 2: Retest automation
POST /api/findings/{id}/schedule-retest

# Phase 3: AI exploitation
POST /api/findings/{id}/ai-exploit

# Phase 4: Persistence
POST /api/c2-sessions/{id}/install-persistence

# Phase 5: Lateral movement
POST /api/c2-sessions/{id}/discover-network
POST /api/c2-sessions/{id}/lateral-psexec
POST /api/c2-sessions/{id}/exfil-http
```

---

## ✨ Next Steps (Optional)

- Phase 6: Anti-forensics (memory injection, rootkit)
- Phase 7: Custom malware (AI-designed payloads)
- Phase 8: Supply chain (dependency poisoning)
- Phase 9: ML evasion (AV/EDR bypass)

---

**ARTEX: Siêu Hệ Thống Tấn Công Red Team**
**Complete Autonomous Attack Platform - Government Grade**

🔥 **PRODUCTION READY** 🔥
