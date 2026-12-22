---
name: nuclei-custom
description: "Invoke this skill to write custom nuclei templates for target-specific behaviors found during assessment. Converts any observed vulnerability pattern into a reusable, shareable nuclei template. Use when standard templates don't cover the finding."
---

# nuclei-custom: write custom nuclei templates

## When to use

- Found an endpoint with unusual behavior not covered by existing templates
- Want to verify a finding consistently across all subdomains
- Need to scan for target-specific misconfiguration
- Retest after remediation

## Template anatomy

```yaml
id: custom-TARGET-FINDING-NAME          # unique, lowercase, kebab-case
info:
  name: "Brief finding description"
  author: artex-ai
  severity: critical                    # critical/high/medium/low/info
  description: |
    What the template detects and why it matters.
  tags: custom,target,category          # helps filtering
  metadata:
    max-request: 3

# Variables reused across matchers
variables:
  base_url: "{{BaseURL}}"

# Main request block
http:
  - method: GET
    path:
      - "{{BaseURL}}/target/endpoint"

    headers:
      User-Agent: "Mozilla/5.0 (compatible; ARTEX/1.0)"
      Origin: "null"                    # for CORS/WS origin bypass tests

    matchers-condition: and             # all matchers must match
    matchers:
      - type: status
        status:
          - 200

      - type: word
        words:
          - "sensitive_string"
          - "another_indicator"
        condition: or
        part: body

      - type: regex
        regex:
          - '(?i)(password|api.?key|secret)\s*[=:]\s*[a-zA-Z0-9+/]{8,}'
        part: body

    extractors:
      - type: regex
        name: extracted_value
        regex:
          - '"token"\s*:\s*"([^"]+)"'
        group: 1
```

## Template: WebSocket Origin bypass

```yaml
id: custom-websocket-origin-bypass
info:
  name: "WebSocket Origin Validation Bypass on Direct IP"
  author: artex-ai
  severity: medium
  description: |
    WebSocket server accepts connections from any Origin including null/evil.com,
    bypassing Cloudflare Origin/Host validation layer.
  tags: custom,websocket,misconfig,bypass

http:
  - method: GET
    path:
      - "https://{{Hostname}}:8443/ws"

    headers:
      Connection: "Upgrade"
      Upgrade: "websocket"
      Sec-WebSocket-Version: "13"
      Sec-WebSocket-Key: "dGhlIHNhbXBsZSBub25jZQ=="
      Origin: "https://evil.com"
      Host: "{{Hostname}}"

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 101

      - type: word
        words:
          - "Upgrade: websocket"
          - "Connection: Upgrade"
        part: header
        condition: or
```

## Template: exposed debug endpoint

```yaml
id: custom-debug-endpoint-exposed
info:
  name: "Debug/Admin Endpoint Exposed"
  author: artex-ai
  severity: high
  tags: custom,debug,exposure

http:
  - method: GET
    path:
      - "{{BaseURL}}/debug"
      - "{{BaseURL}}/debug/info"
      - "{{BaseURL}}/_debug"
      - "{{BaseURL}}/console"
      - "{{BaseURL}}/__debug__"
      - "{{BaseURL}}/actuator"
      - "{{BaseURL}}/actuator/env"
      - "{{BaseURL}}/actuator/heapdump"

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200

      - type: word
        words:
          - "password"
          - "secret"
          - "database"
          - "java.class"
          - "DEBUG"
          - "stacktrace"
        condition: or
        part: body
```

## Template: JWT none-algorithm acceptance

```yaml
id: custom-jwt-none-alg
info:
  name: "JWT None Algorithm Accepted"
  author: artex-ai
  severity: critical
  description: Server accepts JWT with alg:none, allowing forged tokens.
  tags: custom,jwt,auth,bypass

http:
  - method: GET
    path:
      - "{{BaseURL}}/api/admin/users"
      - "{{BaseURL}}/api/profile"
      - "{{BaseURL}}/api/me"

    headers:
      # JWT: {"alg":"none","typ":"JWT"}.{"sub":"admin","role":"admin"}.
      Authorization: "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTcwMDAwMDAwMH0."

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200

      - type: word
        words:
          - "admin"
          - "users"
          - "email"
          - "role"
        condition: or
        part: body

      - type: word
        words:
          - "invalid token"
          - "unauthorized"
          - "401"
        negative: true
        part: body
```

## Template: missing security headers

```yaml
id: custom-missing-security-headers
info:
  name: "Critical Security Headers Missing"
  author: artex-ai
  severity: low
  tags: custom,headers,misconfig

http:
  - method: GET
    path:
      - "{{BaseURL}}/"

    matchers-condition: or
    matchers:
      - type: word
        words:
          - "Strict-Transport-Security"
        negative: true
        part: header
        name: "Missing HSTS"

      - type: word
        words:
          - "Content-Security-Policy"
        negative: true
        part: header
        name: "Missing CSP"

      - type: word
        words:
          - "X-Frame-Options"
        negative: true
        part: header
        name: "Missing X-Frame-Options"
```

## Template: SSRF via URL parameter

```yaml
id: custom-ssrf-url-param
info:
  name: "SSRF via URL/Redirect Parameter"
  author: artex-ai
  severity: high
  tags: custom,ssrf,oast

http:
  - raw:
      - |
        GET /api/fetch?url=http://{{interactsh-url}} HTTP/1.1
        Host: {{Hostname}}
        
      - |
        GET /proxy?target=http://{{interactsh-url}} HTTP/1.1
        Host: {{Hostname}}
        
      - |
        POST /api/webhook HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json
        
        {"url": "http://{{interactsh-url}}", "callback": "http://{{interactsh-url}}"}

    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "http"
          - "dns"
        condition: or
```

## Run custom templates

```bash
CUSTOM_DIR="/workspace/nuclei-custom/"
mkdir -p $CUSTOM_DIR

# Save template
cat > $CUSTOM_DIR/ws-origin-bypass.yaml << 'EOF'
# ... template content ...
EOF

# Validate template syntax
nuclei -t $CUSTOM_DIR/ws-origin-bypass.yaml -validate 2>&1

# Run against target
nuclei -t $CUSTOM_DIR/ -u "https://TARGET" -silent -v 2>&1 | \
  tee /workspace/nuclei-custom-results.txt

# Run all custom templates across all subdomains
nuclei -t $CUSTOM_DIR/ \
  -l /workspace/osint/live-subdomains.txt \
  -silent -c 5 -rl 10 \
  -o /workspace/nuclei-custom-findings.txt 2>/dev/null
```

## Convert finding → template workflow

```
1. Observe: "endpoint /api/admin returns 200 with no auth"
2. Craft template: status=200 + word match from response
3. Validate: nuclei -validate
4. Test on known-vulnerable target
5. Run on all subdomains: nuclei -l /workspace/osint/live-subdomains.txt
6. Each new hit = new instance of same vulnerability
```
