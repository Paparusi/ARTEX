# ARTEX Upgrade Roadmap

## ✅ Đã làm
- AD tools: kerbrute, bloodhound-python, ldapdomaindump, Kerberoast/AS-REP via impacket
- OSINT: amass, theHarvester
- Web deep scan: nikto, wpscan, dalfox
- Wordlists: rockyou, SecLists
- C2: Sliver server + client
- Post-exploitation: Metasploit msfrpc, evil-winrm, netexec, chisel, impacket
- Pentest agent prompt v4 (AD + OSINT + Web + Wordlist workflow)

## ✅ Đã làm (batch 2 — 04/12)
- BloodHound CE: container specterops/bloodhound + neo4j + postgres riêng → http://localhost:8080 (admin/artex_admin123!)
- Wireless: aircrack-ng, hcxpcapngtool (hcxtools), wifite
- Ligolo-ng v0.7.5: proxy + agent binaries
- OSINT social: sherlock, holehe
- CeWL (custom wordlist builder từ web)
- Pentest agent prompt v5 (BloodHound workflow + Wireless WPA2 + Ligolo-ng + CeWL/Sherlock/Holehe)

## ✅ Đã làm (batch 5 — 04/12)
- Responder (LLMNR/NBT-NS poisoning) — /opt/responder + skill
- Certipy v5.1.0 (ADCS ESC1-ESC8 attacks) — pip certipy-ad + skill
- Tổng: 30 skills
- Dockerfile baked: pymetasploit3, Responder, Certipy

## ✅ Đã làm (batch 4 — 04/12)
- Donut v1.1 — PE/.NET/.DLL → shellcode (AV bypass), skill donut
- Havoc C2 binary — build từ Go 1.22, running wss://0.0.0.0:40056, user: artex/artex_admin123!
- Havoc skill cập nhật với thông tin chính xác
- Tổng: 28 skills

## ✅ Đã làm (batch 3 — 04/12)
- searchsploit / ExploitDB (47K exploits) — `/opt/exploitdb`
- cve-exploit script: CVE/service → ExploitDB + nuclei template + MSF module
- full-recon script: DNS → theHarvester → amass → nmap → nuclei → summary.json
- Skill: cve-exploit, full-recon (tổng 27 skills)
- Pentest agent prompt v6 (254K chars) — tích hợp CVE pipeline + full-recon workflow
- msf-exec fix: chuyển sang pymetasploit3 MSGPACK (trước dùng sai JSON REST)
- MSF permission fix: mkdir trước khi msfrpcd start

## 🔲 TODO (theo thứ tự)

### ✅ OpenVAS (immauss/openvas) — http://localhost:9392 (admin/artex_admin123!)

### ✅ Container / K8s pentest — trivy, kube-hunter, kubectl, kubectl-who-can, cdk

### ✅ GoPhish — https://localhost:3333 (admin / xem logs)

### ✅ msfvenom-gen — wrapper script qua msfrpc (windows/linux/android payloads)

### ✅ Havoc C2 — build từ source Go 1.22, binary lưu vào volume, running wss://0.0.0.0:40056

### ✅ MITRE ATT&CK mapping — reporter agent prompt v2

### ✅ Auto reporting — skill auto-report + reporter prompt v2 với HTML template
