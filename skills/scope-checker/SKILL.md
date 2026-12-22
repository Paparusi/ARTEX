---
name: scope-checker
description: "Invoke this skill before testing any target in a bug bounty context. Verifies the target is within program scope, checks for existing reports (avoid duplicates), and sets safe rate limits. Prevents scope violations and account bans."
---

# scope-checker: bug bounty scope validation

## ALWAYS run before testing a bounty target

```bash
# 1. Load scope file (create from program's scope page)
SCOPE_FILE="/workspace/scope.txt"
TARGET="<target>"

# 2. Check if target is in scope
check_scope() {
  local t="$1"
  while IFS= read -r pattern; do
    [[ "$pattern" =~ ^#.* ]] && continue  # skip comments
    [[ -z "$pattern" ]] && continue
    # Wildcard match (*.example.com)
    if [[ "$pattern" == \*.* ]]; then
      domain="${pattern#*.}"
      [[ "$t" == *".$domain" || "$t" == "$domain" ]] && echo "IN_SCOPE" && return
    elif [[ "$t" == "$pattern" ]]; then
      echo "IN_SCOPE" && return
    fi
  done < "$SCOPE_FILE"
  echo "OUT_OF_SCOPE"
}

result=$(check_scope "$TARGET")
if [[ "$result" != "IN_SCOPE" ]]; then
  echo "[-] $TARGET is OUT OF SCOPE — aborting"
  exit 1
fi
echo "[+] $TARGET confirmed in scope"
```

## Scope file format (/workspace/scope.txt)

```
# Bug Bounty Scope — ProgramName
# In-scope domains/IPs
*.example.com
app.example.com
api.example.com
198.51.100.0/24

# Out-of-scope (comment these for exclusion list)
# staging.example.com  — test env, excluded
# payment.example.com  — PCI DSS, excluded
```

## Rate limiting — safe scan settings

```bash
# Conservative (bounty-safe) nmap
nmap -sV -sC -T2 --max-rate 50 -p- <TARGET>

# Aggressive nuclei (only on approved scope)
nuclei -t /opt/nuclei-templates -u <TARGET> \
  -rl 10 -bs 5 -c 5 \
  -silent -severity critical,high,medium

# Directory brute (slow, polite)
gobuster dir -u http://<TARGET> \
  -w /usr/share/wordlists/seclists/Discovery/Web-Content/common.txt \
  -t 5 --delay 100ms
```

## Duplicate check (manual)

Before reporting a finding:
```bash
# Check if finding type already reported for this target
# (requires HackerOne/Bugcrowd API or manual search)

# Key questions:
# 1. Is this CVE/vuln type known for this software version?
# 2. Has this exact endpoint been tested before? (check program activity)
# 3. Is remediation timeline still open?

echo "TODO: manually verify on program's disclosed reports"
echo "HackerOne: https://hackerone.com/programs/<program>/hacktivity"
echo "Bugcrowd: https://bugcrowd.com/<program>/hall-of-fame"
```

## Severity classification (bounty-accurate)

```bash
# CVSS is a guide, program may pay differently:
# CRITICAL (9.0-10.0): RCE, auth bypass on main product, mass data exposure
# HIGH (7.0-8.9):      SQLi with data access, stored XSS, SSRF internal
# MEDIUM (4.0-6.9):    Reflected XSS, IDOR, info disclosure (non-sensitive)
# LOW (0.1-3.9):       Open redirect, missing headers, rate limit
# INFORMATIONAL:       Best practice issues, non-exploitable misconfig

# Terrapin CVE-2023-48795 on scanme.nmap.org: LOW (requires MITM position, test server)
# Directory listing on internal paths: LOW-MEDIUM
# Apache 2.4.7 (EOL): MEDIUM (depends on exploitability in context)
```

## Safe testing checklist

```
[ ] Target confirmed IN SCOPE
[ ] No automated scanning of out-of-scope assets
[ ] Rate limiting applied (< 50 req/s for HTTP, < 10 for login endpoints)
[ ] No destructive tests (SQLi writes, file deletes, mass account creation)
[ ] No social engineering of company employees
[ ] No accessing production data beyond proof of vulnerability
[ ] PoC demonstrates impact without data exfiltration
[ ] Report drafted before submitting (title, severity, steps, impact, remediation)
```

## Report template (bounty-ready)

```markdown
## Summary
[One-sentence description of vulnerability]

## Severity
[Critical/High/Medium/Low] — CVSS: [score]

## Steps to Reproduce
1. Navigate to [URL]
2. [Action]
3. [Observe impact]

## Impact
[What an attacker could do with this vulnerability]

## Proof of Concept
[Screenshot / curl command / video]

## Remediation
[Specific fix recommendation]
```
