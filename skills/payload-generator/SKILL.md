---
name: payload-generator
description: Generate comprehensive penetration testing payload files for pgx.com.vn assessment covering SSTI, XSS, SQLi/NoSQLi, SSRF, email injection, open redirect, IDOR, and user enumeration vectors
---
# Payload Generator Skill

## Usage
Run this skill to generate payload files for penetration testing of pgx.com.vn

## Payload Categories

### SSTI (Server-Side Template Injection)
- File: `payloads/ssti.txt`
- Target: /api/yeu-cau, /api/dang-ky-goi
- Fields: ten, ghi_chu, mat_hang
- Bypass: leave website2 EMPTY, send realistic t0=Date.now() with human-like delay

### XSS (Stored)
- File: `payloads/xss.txt`
- Target: Dashboard fields shown in /xuong
- Note: Client-side esc() may mitigate - verify server-side escaping

### SQLi
- File: `payloads/sqli.txt`
- Target: /api/radar mat_khau parameter
- Rate: <=1 req/sec, STOP on 403 challenge

### NoSQLi
- File: `payloads/nosqli.txt`
- Target: /api/radar mat_khau (JSON body)
- Format: {"mat_khau": {"$ne": null}}

### SSRF
- File: `payloads/ssrf.txt`
- Target: website/website2 URL fields

### Email Injection
- File: `payloads/email_injection.txt`
- Target: email field
- Method: CRLF %0d%0a Bcc/To/CC injection

### Open Redirect
- File: `payloads/open_redirect.txt`
- Target: /y/, /z/ shortlink prefixes
- Check: Location header

### IDOR
- File: `payloads/idor.txt`
- Target: /api/xuong-du-lieu
- Test: cross-tenant workshop-A reading workshop-B data

### User Enumeration
- File: `payloads/user_enum.txt`
- Target: /api/xuong-dang-nhap {email}
- Method: Compare response body/length/timing

### Weak Credentials
- File: `payloads/weak_creds.json`
- Format: JSON array of username/password pairs

### Brute Force Dictionary
- File: `payloads/brute_force.txt`
- Common passwords for pgx.com.vn

## Vercel Challenge Warning
- Site has Vercel Security Checkpoint active
- Automated requests get HTTP 403 x-vercel-mitigated: challenge
- Do NOT bypass WASM challenge
- Probe at <=1 req/sec, single requests only
- STOP immediately on 403 challenge response