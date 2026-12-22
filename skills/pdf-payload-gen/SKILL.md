---
name: pdf-payload-gen
description: Generate a suite of PDF test payloads for authorized web pentesting: XSS-in-PDF (OpenAction/annotation JS + metadata), HTML→PDF SSRF/XXE (file:// and external URL includes for wkhtmltopdf/dompdf), PDF/HTML/PHP polyglots for upload filter bypass, PDF with /OpenAction JavaScript execution, and malformed/oversized PDFs for parser DoS. Use when testing file upload, PDF-conversion, or PDF-viewer features on an in-scope target (e.g. hrvn.asia).
---
## pdf-payload-gen

Generates PDF test payloads for authorized penetration testing of PDF upload / HTML→PDF conversion / PDF viewer features.

**Scope:** Only use against targets you are authorized to test (current engagement: hrvn.asia). Do not distribute payloads or test third parties.

### Usage

```bash
python3 scripts/gen_pdf_payloads.py --out ./pdf_payloads --collab http://YOUR-COLLAB-HOST
```

`--collab` is your out-of-band host (Burp Collaborator / interactsh / your own listener) used by SSRF/XXE/JS-callback payloads to confirm blind execution. If omitted it defaults to `http://oob.example` — replace before real testing.

### What it generates (in `--out`)

| File | Tests | How to confirm |
|------|-------|----------------|
| `xss_openaction.pdf` | PDF viewer JS exec via `/OpenAction /JavaScript` | app.alert / callback to --collab fires in Adobe/old viewers |
| `xss_annotation.pdf` | JS in link/annotation action | callback to --collab |
| `xss_metadata.pdf` | Reflected XSS via Title/Author metadata echoed into HTML | `<script>` runs when metadata rendered unescaped |
| `ssrf_htmlpdf.html` | HTML→PDF SSRF (wkhtmltopdf/dompdf) | `<iframe>/<img>` hits internal URL or cloud metadata (169.254.169.254) → callback |
| `xxe_htmlpdf.html` | external entity / file read during conversion | file:///etc/passwd pulled into rendered PDF or callback |
| `polyglot_pdf_html.pdf` | upload filter bypass (valid PDF + HTML body) | served/parsed as HTML → stored XSS |
| `polyglot_pdf_php.pdf.php` | upload filter bypass (valid PDF header + PHP) | if executed server-side → RCE indicator |
| `js_exec.pdf` | generic /OpenAction JavaScript (getURL callback) | callback to --collab |
| `malformed_dos.pdf` | parser crash / resource exhaustion | 500 / timeout / high CPU on conversion |

### Workflow against hrvn.asia
1. Find upload / convert / preview endpoints.
2. Upload each payload; watch HTTP response, rendered output, and the --collab listener.
3. Any OOB hit = blind SSRF/XXE/JS-exec confirmed → capture evidence, report finding with reproducible steps.
4. For polyglots, check how the stored file is served (Content-Type, whether re-rendered).
