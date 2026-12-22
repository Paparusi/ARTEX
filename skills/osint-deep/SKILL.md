---
name: osint-deep
description: "Invoke this skill at the START of a pentest for deep intelligence gathering: GitHub dorking for secrets, Shodan for exposed services, breach data lookup, LinkedIn for employee enumeration, certificate transparency for subdomains, and Google dorks. Run before active scanning to build target profile."
---

# osint-deep: intelligence gathering before active testing

## Why this matters

OSINT often reveals:
- Hardcoded credentials in GitHub (90% of orgs have them)
- Exposed admin panels via Shodan
- Employee emails for password spray
- Internal subdomains from certificate logs
- Tech stack from job postings

## A. GitHub secret scanning

```bash
TARGET_ORG="target-org"       # GitHub username or org
TARGET_DOMAIN="target.com"

# 1. Search GitHub for hardcoded secrets
for query in \
  "\"$TARGET_DOMAIN\" password" \
  "\"$TARGET_DOMAIN\" api_key" \
  "\"$TARGET_DOMAIN\" secret" \
  "\"$TARGET_DOMAIN\" token" \
  "\"$TARGET_ORG\" DB_PASSWORD" \
  "\"$TARGET_ORG\" aws_secret" \
  "\"$TARGET_ORG\" private_key"; do
  echo "[*] Searching: $query"
  curl -s "https://api.github.com/search/code?q=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$query'))")&per_page=10" \
    -H "Accept: application/vnd.github.v3+json" 2>/dev/null | \
    python3 -c "
import sys,json
d=json.load(sys.stdin)
items=d.get('items',[])
for it in items:
    print(f\"  {it['repository']['full_name']}: {it['html_url']}\")
" 2>/dev/null
  sleep 2  # GitHub rate limit
done

# 2. truffleHog on public repos (if installed)
if command -v trufflehog &>/dev/null; then
  trufflehog github --org=$TARGET_ORG --only-verified \
    --json 2>/dev/null | head -50
  # OR scan specific repo:
  # trufflehog git https://github.com/ORG/REPO --only-verified --json
fi

# 3. gitleaks on cloned repo
# git clone https://github.com/ORG/REPO /tmp/target-repo
# gitleaks detect --source /tmp/target-repo --report-format json \
#   --report-path /workspace/osint/gitleaks.json 2>/dev/null

# 4. Manual regex patterns in source
# Download and search:
GH_PATTERNS=(
  "password\s*=\s*['\"][^'\"]{6,}"
  "api[_-]?key\s*[=:]\s*['\"][A-Za-z0-9]{16,}"
  "secret\s*[=:]\s*['\"][A-Za-z0-9]{8,}"
  "aws_access_key_id\s*=\s*AKIA"
  "-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----"
)
# Save findings to /workspace/osint/github-secrets.txt
```

## B. Shodan intelligence

```bash
# Shodan via CLI (requires API key in SHODAN_API_KEY)
SHODAN_KEY="${SHODAN_API_KEY:-}"
TARGET_DOMAIN="target.com"

if [[ -n "$SHODAN_KEY" ]]; then
  # Search by domain/org
  curl -s "https://api.shodan.io/shodan/host/search?key=$SHODAN_KEY&query=hostname:$TARGET_DOMAIN" | \
    python3 -c "
import sys, json
d = json.load(sys.stdin)
for m in d.get('matches', []):
    print(f\"{m['ip_str']}:{m.get('port','')} {m.get('transport','')} | {m.get('product','')} {m.get('version','')}\")
    for hostname in m.get('hostnames', []):
        print(f'  hostname: {hostname}')
    if 'ssl' in m:
        print(f\"  CN: {m['ssl'].get('cert',{}).get('subject',{}).get('CN','')}\")
" | tee /workspace/osint/shodan.txt

else
  # Shodan without API: use web search patterns manually
  echo "[*] No SHODAN_API_KEY — searching via web patterns"
  # nuclei with exposed-panels templates often catches same as Shodan
  nuclei -l /workspace/recon/subdomains.txt \
    -t /opt/nuclei-templates/http/exposed-panels/ \
    -t /opt/nuclei-templates/http/exposed-apis/ \
    -severity medium,high,critical \
    -silent -o /workspace/osint/exposed-panels.txt 2>/dev/null
fi
```

## C. Certificate transparency (subdomain discovery)

```bash
TARGET_DOMAIN="target.com"

# crt.sh (passive, free, no API key)
curl -s "https://crt.sh/?q=%25.$TARGET_DOMAIN&output=json" 2>/dev/null | \
  python3 -c "
import sys, json
try:
    certs = json.load(sys.stdin)
    domains = set()
    for c in certs:
        for d in c.get('name_value','').split('\n'):
            d = d.strip().lstrip('*.')
            if d and not d.startswith('@'): domains.add(d)
    for d in sorted(domains): print(d)
except: pass
" | sort -u | tee /workspace/osint/crt-subdomains.txt

echo "[*] Found $(wc -l < /workspace/osint/crt-subdomains.txt) subdomains from crt.sh"

# Combine with subfinder results
cat /workspace/osint/crt-subdomains.txt \
  <(subfinder -d $TARGET_DOMAIN -silent 2>/dev/null) | sort -u > /workspace/osint/all-subdomains.txt

# Resolve live ones
httpx -l /workspace/osint/all-subdomains.txt -silent -mc 200,301,302,403 \
  -o /workspace/osint/live-subdomains.txt 2>/dev/null
echo "[*] Live: $(wc -l < /workspace/osint/live-subdomains.txt) subdomains"
```

## D. Google dorks

```bash
TARGET="target.com"

# Manual dorks to run in browser (can't automate without API):
cat << 'DORKS'
site:target.com filetype:env
site:target.com filetype:sql
site:target.com filetype:config
site:target.com inurl:admin
site:target.com inurl:login inurl:admin
site:target.com intitle:"index of"
site:target.com ext:log password
site:target.com "DB_PASSWORD" OR "API_KEY" OR "SECRET_KEY"
site:pastebin.com "target.com" password
site:github.com "target.com" password
"@target.com" filetype:xls OR filetype:xlsx
inurl:target.com inurl:swagger OR inurl:api-docs
DORKS

# Run via katana + dalfox for forms found
katana -u "https://$TARGET" -d 3 -silent -jc 2>/dev/null | \
  grep -E "\.(php|asp|aspx|jsp)\?" | head -20 | tee /workspace/osint/katana-forms.txt
```

## E. Employee enumeration (LinkedIn / email pattern)

```bash
TARGET_DOMAIN="target.com"
COMPANY_NAME="Target Company"

# 1. Find email pattern from known sources
# theHarvester
theHarvester -d "$TARGET_DOMAIN" -b google,bing,yahoo,linkedin -l 200 \
  2>/dev/null | grep -E "@$TARGET_DOMAIN" | sort -u | tee /workspace/osint/emails.txt

# 2. OSINT framework — common email patterns
# firstname.lastname@ | f.lastname@ | firstnamelastname@ | flastname@
python3 - << 'EOF'
names = [  # fill from LinkedIn
    ("John", "Smith"),
    ("Jane", "Doe"),
    # add employees found
]
domain = "target.com"
for first, last in names:
    for pattern in [
        f"{first.lower()}.{last.lower()}@{domain}",
        f"{first[0].lower()}{last.lower()}@{domain}",
        f"{first.lower()}{last.lower()}@{domain}",
        f"{first.lower()}@{domain}",
    ]:
        print(pattern)
EOF

# 3. Verify emails (SMTP RCPT TO check — no actual email sent)
python3 - << 'PYEOF'
import socket, smtplib

def verify_email(email):
    domain = email.split('@')[1]
    try:
        mx = socket.getaddrinfo(domain, 25)[0][4][0]
        s = smtplib.SMTP(timeout=5)
        s.connect(mx, 25)
        s.helo('verify.local')
        s.mail('verify@verify.local')
        code, msg = s.rcpt(email)
        s.quit()
        return code == 250
    except: return None

emails = open('/workspace/osint/emails.txt').read().splitlines()
for email in emails[:10]:  # test first 10
    result = verify_email(email)
    print(f"{'[+]' if result else '[-]'} {email}: {'valid' if result else 'invalid/unknown'}")
PYEOF
```

## F. Breach data lookup

```bash
TARGET_EMAIL="found@target.com"

# HaveIBeenPwned API (requires API key)
HIBP_KEY="${HIBP_API_KEY:-}"
if [[ -n "$HIBP_KEY" ]]; then
  curl -s -H "hibp-api-key: $HIBP_KEY" \
    "https://haveibeenpwned.com/api/v3/breachedaccount/$TARGET_EMAIL" | \
    python3 -c "
import sys, json
breaches = json.load(sys.stdin)
for b in breaches:
    print(f\"Breach: {b['Name']} ({b['BreachDate']}) — {b['DataClasses']}\")
"
fi

# DeHashed (if available)
# scylla.so / leak-lookup — check manually

# Common password spray candidates from breach data:
# CompanyName123, CompanyName2024, Autumn2024!, Spring2024!
cat > /workspace/osint/spray-candidates.txt << EOF
Company2024!
Company2024
Autumn2024!
Spring2024!
Welcome1
Password123
Company123!
Passw0rd!
Qwerty123!
EOF
```

## G. Technology fingerprint (pre-recon)

```bash
TARGET="https://target.com"

# Wappalyzer-style fingerprint
curl -sI "$TARGET" | grep -iE "server:|x-powered-by:|x-generator:|x-cms:|via:" | head -10

# JS library versions from HTML
curl -s "$TARGET" | grep -oE "/(jquery|react|vue|angular|bootstrap)[/-][0-9]+\.[0-9.]+" | sort -u

# Job postings for tech stack hints (search manually)
echo "[*] Search: site:linkedin.com/jobs \"$COMPANY\" to find tech stack from job descriptions"

# Shodan CVE search by tech
# shodan search "product:nginx version:1.14" country:VN
```

## Save OSINT summary

```bash
mkdir -p /workspace/osint/
cat > /workspace/osint/summary.txt << EOF
OSINT Summary — $(date)
Target: $TARGET_DOMAIN

Subdomains found: $(wc -l < /workspace/osint/all-subdomains.txt 2>/dev/null || echo 0)
Live subdomains: $(wc -l < /workspace/osint/live-subdomains.txt 2>/dev/null || echo 0)
Emails found: $(wc -l < /workspace/osint/emails.txt 2>/dev/null || echo 0)
GitHub secrets: $(wc -l < /workspace/osint/github-secrets.txt 2>/dev/null || echo 0)
Exposed panels: $(wc -l < /workspace/osint/exposed-panels.txt 2>/dev/null || echo 0)

Top findings:
[fill manually from above outputs]
EOF
```
