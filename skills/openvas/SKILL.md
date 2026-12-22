---
name: openvas
description: "Invoke this skill when a full CVE-based vulnerability scan is needed. OpenVAS/Greenbone scans for known CVEs on services, OS, and applications — complementary to nuclei (pattern-based). Use for comprehensive vuln assessment of authorized targets."
---

# openvas: CVE-based vulnerability scanner

OpenVAS is running at **https://localhost:9392** (login: admin / artex_admin123!)
Container: `artex-openvas-1`

## API scan via CLI (from artex container)

```bash
# Scan a target via OpenVAS API (requires gvm-tools)
pip install gvm-tools 2>/dev/null

# Start scan via gvm-script
gvm-script --gmp-username admin --gmp-password 'artex_admin123!' \
  socket --sockpath /run/gvmd/gvmd.sock scan <target-ip>

# Or use omp CLI
omp -u admin -w 'artex_admin123!' -h artex-openvas-1 -p 9390 \
  --create-task --name "scan-$(date +%s)" --target <target-ip> \
  --scanner "OpenVAS Default" --config "Full and fast"
```

## Workflow via Web UI

1. Open https://localhost:9392 (self-signed cert — accept warning)
2. Login: admin / artex_admin123!
3. **Scans → Tasks → New Task**
4. Set target IP/range, scan config (Full and fast = standard)
5. Start scan → wait for completion
6. **Reports** → view CVEs, CVSS scores, remediation

## Scan configs (fastest → most thorough)
- `Discovery` — host/port discovery only
- `Host Discovery` — just ping sweep
- `System Discovery` — OS + services
- `Full and fast` — standard pentest scan ⭐
- `Full and very deep` — slow but thorough

## Notes
- First start takes ~15-20 min to sync NVT feeds
- OpenVAS complements nuclei: CVE-based vs template-based
- Always run only on authorized targets
