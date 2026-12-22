---
name: full-recon
description: "Invoke this skill at the START of any pentest task to run a full automated recon pipeline: DNS → OSINT → subdomain enum → port scan → vuln scan → summary with next steps."
---

# full-recon: automated recon pipeline

One command runs the full recon chain and outputs structured results.

## Usage

```bash
# Basic — domain target
full-recon example.com

# IP target
full-recon 192.168.1.100

# Custom output directory
full-recon example.com --out /workspace/client-recon
```

## Pipeline steps

1. **DNS enum** — host, dig ANY
2. **theHarvester** — emails, subdomains from Google/Bing/crtsh
3. **amass** — passive subdomain enumeration
4. **nmap** — top 1000 ports, service version detection
5. **nuclei** — critical/high/medium vuln scan
6. **Summary** — `summary.json` + next steps with `cve-exploit` commands

## Output structure

```
/workspace/recon-<target>-<date>/
├── dns.txt           # DNS records
├── theharvester.txt  # OSINT findings
├── amass.txt         # Subdomains
├── nmap.txt          # Port scan
├── nuclei.txt        # Vulnerabilities
├── summary.json      # Structured summary
└── recon.log         # Full log
```

## Recommended workflow

```bash
# Step 1: full recon
full-recon <target>

# Step 2: for each CVE/service found
cve-exploit "service version"
cve-exploit CVE-XXXX-XXXXX

# Step 3: exploit & post-exploitation
msf-exec "use <module>; set RHOSTS <target>; run"

# Step 4: generate report
# auto-report skill with findings from /workspace/recon-*/
```

## Trigger

**Always run full-recon at the start of a new pentest task** unless a specific scope already has recon data in /workspace/.
