---
name: report-gen
description: "Invoke this skill at the end of an engagement to auto-generate a professional penetration testing report. Reads all findings, credentials, fleet state, and attack timeline, then uses the AI brain to write an executive summary + technical findings with CVSS scores + remediation steps. Outputs Markdown and HTML."
---

# report-gen: tự động generate báo cáo pentest chuyên nghiệp

```python
#!/usr/bin/env python3
"""report-gen.py — AI-generated pentest report từ toàn bộ findings"""
import json, os, glob, datetime, requests, subprocess

OLLAMA_URL   = "http://172.25.0.1:11434/api/generate"
BRAIN_MODEL  = "qwen2.5:32b"
OUTPUT_DIR   = "/workspace/reports"
os.makedirs(OUTPUT_DIR, exist_ok=True)

CFG_FILE   = "/workspace/monitor/config.json"
FLEET_FILE = "/workspace/fleet/nodes.json"
CFG        = json.load(open(CFG_FILE))   if os.path.exists(CFG_FILE)   else {}
fleet      = json.load(open(FLEET_FILE)) if os.path.exists(FLEET_FILE) else []

# ── Thu thập toàn bộ findings ─────────────────────────────────────
def collect_all_findings():
    findings = {
        "metadata": {
            "date": datetime.datetime.now().strftime("%Y-%m-%d"),
            "duration_days": 1,
        },
        "scope": [],
        "compromised": [],
        "credentials": {},
        "vulnerabilities": [],
        "attack_path": [],
        "data_accessed": [],
    }
    
    # Fleet — compromised hosts
    active = [n for n in fleet if n["status"] == "active"]
    findings["compromised"] = [{
        "hostname": n["hostname"],
        "ip": n.get("remote","?").split(":")[0],
        "privilege": n.get("privesc","?"),
        "role": n.get("role","?"),
        "user": n.get("user","?"),
        "os": n.get("os","?"),
    } for n in active]
    
    # Credentials found
    cred_map = {
        "domain_hashes": "/workspace/creds/domain-hashes.ntds",
        "pth_success":   "/workspace/creds/pth-success.txt",
        "m365":          "/workspace/creds/m365-creds.txt",
        "ssh":           "/workspace/creds/ssh-valid.txt",
        "cloud":         "/workspace/creds/cloud-tokens.txt",
        "browser":       "/workspace/creds/browser-creds.txt",
        "kerberos":      "/workspace/creds/kerberos.hashes",
    }
    for key, path in cred_map.items():
        if os.path.exists(path):
            count = len(open(path).readlines())
            findings["credentials"][key] = count
    
    # Harvest findings — sensitive data accessed
    for hfile in glob.glob("/workspace/harvest/**/*.txt", recursive=True):
        content = open(hfile).read()
        keywords = ["password", "salary", "contract", "confidential", "secret",
                    "aws_access", "azure", "api_key", "private_key"]
        hits = [l.strip()[:100] for l in content.splitlines()
                if any(k in l.lower() for k in keywords)]
        if hits:
            findings["data_accessed"].append({
                "file": hfile,
                "sensitive_lines": hits[:3]
            })
    
    # Vulnerabilities từ nuclei / exploit history
    vuln_files = glob.glob("/workspace/**/*vuln*.txt", recursive=True) + \
                 glob.glob("/workspace/**/*cve*.txt", recursive=True)
    for vf in vuln_files[:10]:
        content = open(vf).read()
        if content.strip():
            findings["vulnerabilities"].append({
                "source": os.path.basename(vf),
                "content": content[:300]
            })
    
    # Attack path từ attack-path log
    path_file = "/workspace/fleet/attack-path-latest.json"
    if os.path.exists(path_file):
        ap = json.load(open(path_file))
        findings["attack_path"] = ap.get("analysis", {})
    
    return findings

# ── Gọi brain viết report ─────────────────────────────────────────
def generate_report_sections(findings):
    findings_json = json.dumps(findings, indent=2, ensure_ascii=False)
    
    prompt = f"""You are a senior penetration tester writing a professional engagement report.

ENGAGEMENT DATA:
{findings_json}

Write a complete penetration testing report with these sections. Use Markdown format.

## Executive Summary
(2-3 paragraphs: what was tested, key findings, business risk, overall severity)

## Findings Summary Table
| # | Finding | Severity | CVSS | Host | Status |
(list all findings with CVSS 3.1 scores)

## Detailed Findings

For each finding:
### Finding [N]: [Title]
**Severity:** Critical/High/Medium/Low
**CVSS Score:** X.X (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
**Affected Systems:** [hostname/IP]
**Description:** [what was found]
**Evidence:** [specific proof - hash, screenshot reference, command output]
**Business Impact:** [what could an attacker do with this]
**Remediation:** [specific fix steps with references]

## Attack Path Narrative
(Tell the story of the attack from initial access to full compromise, in timeline order)

## Recommendations
(Top 5 prioritized remediation items)

Write professionally. Be specific with evidence. Include realistic CVSS scores.
Do NOT make up findings not in the data. Only report what actually happened."""

    try:
        resp = requests.post(OLLAMA_URL, json={
            "model": BRAIN_MODEL,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 4000}
        }, timeout=300)
        return resp.json().get("response", "")
    except Exception as e:
        return f"# Report Generation Error\n\nBrain error: {e}"

# ── Build HTML report ─────────────────────────────────────────────
def build_html(md_content, metadata):
    date_str = metadata.get("date", datetime.datetime.now().strftime("%Y-%m-%d"))
    
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Penetration Test Report — {date_str}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; max-width: 900px; margin: 40px auto; 
         padding: 20px; color: #1a1a2e; background: #f8f9fa; }}
  h1 {{ color: #16213e; border-bottom: 3px solid #e94560; padding-bottom: 10px; }}
  h2 {{ color: #0f3460; border-left: 4px solid #e94560; padding-left: 12px; margin-top: 30px; }}
  h3 {{ color: #16213e; }}
  
  .severity-critical {{ background: #dc3545; color: white; padding: 2px 8px; border-radius: 3px; }}
  .severity-high     {{ background: #fd7e14; color: white; padding: 2px 8px; border-radius: 3px; }}
  .severity-medium   {{ background: #ffc107; color: #333;  padding: 2px 8px; border-radius: 3px; }}
  .severity-low      {{ background: #28a745; color: white; padding: 2px 8px; border-radius: 3px; }}
  
  .cover {{ background: #16213e; color: white; padding: 40px; border-radius: 8px; margin-bottom: 30px; }}
  .cover h1 {{ color: white; border-color: #e94560; }}
  .cover .subtitle {{ color: #adb5bd; font-size: 1.1em; }}
  
  table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
  th {{ background: #16213e; color: white; padding: 10px; text-align: left; }}
  td {{ border: 1px solid #dee2e6; padding: 8px 12px; }}
  tr:nth-child(even) {{ background: #f1f3f5; }}
  
  code {{ background: #2d2d2d; color: #f8f9fa; padding: 2px 6px; border-radius: 3px; font-size: 0.9em; }}
  pre  {{ background: #2d2d2d; color: #f8f9fa; padding: 15px; border-radius: 5px; overflow-x: auto; }}
  
  blockquote {{ border-left: 4px solid #e94560; margin-left: 0; padding-left: 15px; color: #555; }}
  
  .confidential {{ background: #fff3cd; border: 1px solid #ffc107; padding: 10px 15px; 
                   border-radius: 5px; font-weight: bold; text-align: center; margin: 20px 0; }}
  
  @media print {{
    body {{ background: white; }}
    .cover {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  }}
</style>
</head>
<body>

<div class="cover">
  <h1>🔐 Penetration Test Report</h1>
  <p class="subtitle">Engagement Date: {date_str}</p>
  <p class="subtitle">Generated: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M")}</p>
</div>

<div class="confidential">
  ⚠️ CONFIDENTIAL — For authorized recipients only
</div>

<div id="content">
{md_to_html_simple(md_content)}
</div>

</body>
</html>"""
    return html

def md_to_html_simple(md):
    """Simple Markdown → HTML converter"""
    import re
    html = md
    
    # Code blocks
    html = re.sub(r'```(\w*)\n(.*?)```', 
                  lambda m: f'<pre><code class="language-{m.group(1)}">{m.group(2)}</code></pre>',
                  html, flags=re.DOTALL)
    
    # Headers
    html = re.sub(r'^#### (.+)$', r'<h4>\1</h4>', html, flags=re.MULTILINE)
    html = re.sub(r'^### (.+)$',  r'<h3>\1</h3>', html, flags=re.MULTILINE)
    html = re.sub(r'^## (.+)$',   r'<h2>\1</h2>', html, flags=re.MULTILINE)
    html = re.sub(r'^# (.+)$',    r'<h1>\1</h1>', html, flags=re.MULTILINE)
    
    # Severity badges
    html = re.sub(r'\*\*Severity:\*\* (Critical)',
                  r'<strong>Severity:</strong> <span class="severity-critical">\1</span>', html)
    html = re.sub(r'\*\*Severity:\*\* (High)',
                  r'<strong>Severity:</strong> <span class="severity-high">\1</span>', html)
    html = re.sub(r'\*\*Severity:\*\* (Medium)',
                  r'<strong>Severity:</strong> <span class="severity-medium">\1</span>', html)
    html = re.sub(r'\*\*Severity:\*\* (Low)',
                  r'<strong>Severity:</strong> <span class="severity-low">\1</span>', html)
    
    # Bold / italic
    html = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', html)
    html = re.sub(r'\*(.+?)\*',     r'<em>\1</em>', html)
    
    # Inline code
    html = re.sub(r'`([^`]+)`', r'<code>\1</code>', html)
    
    # Tables (simple)
    lines = html.split('\n')
    in_table = False
    result = []
    for line in lines:
        if '|' in line and line.strip().startswith('|'):
            if not in_table:
                result.append('<table><tbody>')
                in_table = True
            if re.match(r'^\|[-| ]+\|$', line.strip()):
                continue  # skip separator
            cells = [c.strip() for c in line.split('|')[1:-1]]
            if result[-1] == '<table><tbody>':
                result.append('<tr>' + ''.join(f'<th>{c}</th>' for c in cells) + '</tr>')
            else:
                result.append('<tr>' + ''.join(f'<td>{c}</td>' for c in cells) + '</tr>')
        else:
            if in_table:
                result.append('</tbody></table>')
                in_table = False
            result.append(line)
    
    # Paragraphs
    html = '\n'.join(result)
    html = re.sub(r'\n\n+', '</p><p>', html)
    html = '<p>' + html + '</p>'
    
    return html

# ── Main ──────────────────────────────────────────────────────────
print("[*] Collecting findings...")
findings = collect_all_findings()
print(f"[*] Found: {len(findings['compromised'])} hosts, "
      f"{len(findings['data_accessed'])} data files, "
      f"{len(findings['vulnerabilities'])} vulns")

print("[*] Asking brain to write report (may take 2-5 minutes)...")
md_content = generate_report_sections(findings)

# Save Markdown
ts = datetime.datetime.now().strftime("%Y%m%d_%H%M")
md_path   = f"{OUTPUT_DIR}/pentest-report-{ts}.md"
html_path = f"{OUTPUT_DIR}/pentest-report-{ts}.html"

with open(md_path, "w") as f:
    f.write(f"# Penetration Test Report\n**Date:** {findings['metadata']['date']}\n\n")
    f.write(md_content)

# Save HTML
html = build_html(md_content, findings["metadata"])
with open(html_path, "w") as f:
    f.write(html)

print(f"[+] Report saved:")
print(f"    Markdown: {md_path}")
print(f"    HTML:     {html_path}")
print(f"\n[*] Report size: {os.path.getsize(html_path):,} bytes")
print(f"[*] Open in browser: file://{html_path}")
```

---

## Chạy

```bash
python3 /workspace/reports/report-gen.py

# Output:
# [*] Collecting findings...
# [*] Found: 8 hosts, 12 data files, 5 vulns
# [*] Asking brain to write report (may take 2-5 minutes)...
# [+] Report saved:
#     Markdown: /workspace/reports/pentest-report-20261204_2314.md
#     HTML:     /workspace/reports/pentest-report-20261204_2314.html
```

## Download report về máy Bi

```bash
# Copy từ container ra host
docker cp artex-artex-1:/workspace/reports/ ~/Desktop/pentest-reports/

# Hoặc serve qua HTTP để download
docker exec artex-artex-1 python3 -m http.server 9999 --directory /workspace/reports/ &
# → mở http://localhost:9999
```
