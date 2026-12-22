---
name: gophish
description: "Invoke this skill for phishing simulations and social engineering campaigns: creating fake login pages, sending phishing emails, tracking clicks and credential submissions. Use only on authorized targets as part of a social engineering assessment."
---

# gophish: phishing campaign framework

GoPhish is running at **https://localhost:3333**
Login: `admin` / (check container logs: `docker logs artex-gophish-1 | grep password`)
Phishing listener: port 8880 (HTTP)

## Campaign setup workflow

### Step 1 — Create Sending Profile (SMTP)
- Settings → Sending Profiles → New
- Set SMTP host, port, credentials
- Test: send a test email to verify delivery

### Step 2 — Create Email Template
- Email Templates → New
- Import from URL (target site) or write HTML manually
- Use `{{.URL}}` placeholder for phishing link
- Add `{{.Tracker}}` for open tracking

### Step 3 — Create Landing Page
- Landing Pages → New
- Import from URL: paste target's login page URL → GoPhish imports it
- Enable "Capture Submitted Data"
- Enable "Capture Passwords" (for assessment)
- Set redirect URL (after credential capture)

### Step 4 — Create Users & Groups
- Users & Groups → New Group
- Import CSV: `First Name,Last Name,Email,Position`

### Step 5 — Launch Campaign
- Campaigns → New Campaign
- Select: template, landing page, sending profile, group
- Set launch date/time
- Monitor: Dashboard shows opens, clicks, submitted data

## API automation

```bash
# GoPhish REST API (useful for scripting)
API_KEY=$(curl -sk https://localhost:3333/api/users/ \
  -u admin:<password> | python3 -c "import json,sys; print(json.load(sys.stdin)[0].get('api_key',''))")

# List campaigns
curl -sk "https://localhost:3333/api/campaigns/" -H "Authorization: Bearer $API_KEY"

# Get campaign results
curl -sk "https://localhost:3333/api/campaigns/<id>/results" -H "Authorization: Bearer $API_KEY"
```

## Gates
- Only run against explicitly authorized email addresses/domains
- Obtain written authorization before any phishing campaign
- Credentials captured belong to the organization — handle securely
