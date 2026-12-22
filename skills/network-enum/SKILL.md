---
name: network-enum
description: "Invoke this skill at the start of an internal network pentest. Performs comprehensive host discovery, service fingerprinting, SNMP enumeration, NetBIOS/SMB enumeration, and builds a full asset map of the target network."
---

# network-enum: internal network enumeration

## Phase 1 — Host discovery (find live hosts fast)

```bash
SUBNET="10.0.0.0/24"   # adjust to target

# ARP scan (fastest, L2 — only if on same subnet)
nmap -sn --send-ip $SUBNET -oG /workspace/net/hosts-arp.txt 2>/dev/null
# OR via Python ARP
python3 - $SUBNET << 'EOF'
import sys, subprocess
subnet = sys.argv[1]
result = subprocess.run(["nmap","-sn","--send-ip","-T4",subnet,
                         "-oG","-"], capture_output=True, text=True)
hosts = [l.split()[1] for l in result.stdout.splitlines() if "Up" in l]
print(f"[*] {len(hosts)} live hosts:")
for h in hosts: print(f"  {h}")
open("/workspace/net/live-hosts.txt","w").write("\n".join(hosts))
EOF

# Ping sweep (works without root, slower)
nmap -sn -PE -PP -PS21,22,23,25,80,443,3389 $SUBNET \
  -oG /workspace/net/hosts-ping.txt 2>/dev/null

# Combined live hosts list
grep "Up" /workspace/net/hosts-*.txt 2>/dev/null | awk '{print $2}' | sort -u \
  > /workspace/net/live-hosts.txt
echo "[*] $(wc -l < /workspace/net/live-hosts.txt) live hosts"
```

## Phase 2 — Port scan + service fingerprint

```bash
HOSTS="/workspace/net/live-hosts.txt"

# Fast scan: top 1000 ports
nmap -sV -sC -T4 --open \
  -iL $HOSTS \
  -oA /workspace/net/scan-top1000 2>/dev/null

# Full port scan on interesting hosts (slower)
# nmap -sV -sC -T3 -p- --open <HOST> -oA /workspace/net/scan-full-<HOST>

# UDP scan: SNMP(161), DNS(53), DHCP(67/68), TFTP(69), NTP(123)
nmap -sU -T3 --open \
  -p 53,67,68,69,123,161,162,500,1900,5353 \
  -iL $HOSTS \
  -oG /workspace/net/scan-udp.txt 2>/dev/null

# Parse results: build service map
grep "open" /workspace/net/scan-top1000.gnmap 2>/dev/null | \
  awk '{print $2, $5}' | sort | tee /workspace/net/service-map.txt
```

## Phase 3 — SNMP enumeration

```bash
# Brute force SNMP community strings
nmap -sU -p 161 --script snmp-brute \
  --script-args snmp-brute.communitiesdb=/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt \
  -iL /workspace/net/live-hosts.txt \
  -oG /workspace/net/snmp-brute.txt 2>/dev/null

# Full SNMP walk on hosts with SNMP open
grep "161/open" /workspace/net/scan-udp.txt | awk '{print $2}' | while read host; do
  for community in public private community manager; do
    echo "[*] SNMP walk $host community=$community"
    snmpwalk -v2c -c $community $host 2>/dev/null | head -30 \
      > /workspace/net/snmp-$host-$community.txt
    [[ -s /workspace/net/snmp-$host-$community.txt ]] && \
      echo "[+] SNMP $host community=$community WORKS" && break
  done
done

# SNMP via nmap scripts
nmap -sU -p 161 --script snmp-info,snmp-interfaces,snmp-processes,snmp-win32-services \
  -iL /workspace/net/live-hosts.txt 2>/dev/null | \
  tee /workspace/net/snmp-enum.txt
```

## Phase 4 — NetBIOS / SMB enumeration

```bash
# NetBIOS name scan
nmap -sU -p 137 --script nbstat \
  -iL /workspace/net/live-hosts.txt 2>/dev/null | \
  tee /workspace/net/netbios.txt

# SMB enumeration (nmap scripts)
nmap -p 445 --script \
  smb-os-discovery,smb-enum-shares,smb-enum-users,smb-enum-domains,\
smb-security-mode,smb-protocols,smb-vuln-ms17-010,smb-vuln-ms08-067 \
  -iL /workspace/net/live-hosts.txt \
  -oN /workspace/net/smb-enum.txt 2>/dev/null

# SMB shares with null session
for host in $(grep "445/open" /workspace/net/scan-top1000.gnmap | awk '{print $2}'); do
  echo "=== $host ==="
  python3 - $host << 'EOF'
import sys
from impacket.smbconnection import SMBConnection
host = sys.argv[1]
try:
    smb = SMBConnection(host, host, timeout=5)
    smb.login('', '')  # null session
    shares = smb.listShares()
    for s in shares:
        name = s['shi1_netname'][:-1]
        remark = s['shi1_remark'][:-1]
        print(f"  SHARE: {name} ({remark})")
        # Try to list contents
        try:
            files = smb.listPath(name, '*')
            for f in files[:5]:
                print(f"    - {f.get_longname()}")
        except: pass
    smb.logoff()
except Exception as e:
    print(f"  Error: {e}")
EOF
done | tee /workspace/net/smb-shares.txt
```

## Phase 5 — Service-specific enum

```bash
# FTP anonymous login
nmap -p 21 --script ftp-anon,ftp-bounce,ftp-syst \
  -iL /workspace/net/live-hosts.txt 2>/dev/null | grep -A5 "ftp-anon"

# SMTP user enumeration (VRFY/EXPN)
nmap -p 25 --script smtp-enum-users,smtp-open-relay \
  --script-args smtp-enum-users.userdb=/usr/share/seclists/Usernames/top-usernames-shortlist.txt \
  -iL /workspace/net/live-hosts.txt 2>/dev/null

# RDP fingerprint
nmap -p 3389 --script rdp-enum-encryption,rdp-vuln-ms12-020 \
  -iL /workspace/net/live-hosts.txt 2>/dev/null

# MySQL / MSSQL / PostgreSQL default creds
nmap -p 3306,1433,5432 --script \
  mysql-empty-password,ms-sql-empty-password,pgsql-brute \
  -iL /workspace/net/live-hosts.txt 2>/dev/null

# Redis unauthenticated
nmap -p 6379 --script redis-info \
  -iL /workspace/net/live-hosts.txt 2>/dev/null | grep -B2 "redis_version"

# Elasticsearch unauthenticated
for host in $(grep "9200/open" /workspace/net/scan-top1000.gnmap | awk '{print $2}'); do
  curl -s "http://$host:9200/_cat/indices?v" 2>/dev/null | head -10
done
```

## Phase 6 — Build asset summary

```bash
mkdir -p /workspace/net/
cat > /workspace/net/summary.txt << EOF
Network Enumeration Summary — $(date)
======================================
Subnet: $SUBNET
Live hosts: $(wc -l < /workspace/net/live-hosts.txt 2>/dev/null || echo 0)

Services found:
$(grep "open" /workspace/net/service-map.txt 2>/dev/null | sort | uniq -c | sort -rn | head -20)

SMB hosts: $(grep "445/open" /workspace/net/scan-top1000.gnmap 2>/dev/null | wc -l)
SNMP hosts: $(grep "161/open" /workspace/net/scan-udp.txt 2>/dev/null | wc -l)
RDP hosts:  $(grep "3389/open" /workspace/net/scan-top1000.gnmap 2>/dev/null | wc -l)

High-value targets:
$(grep -E "445|3389|1433|5985" /workspace/net/service-map.txt 2>/dev/null | head -10)
EOF
cat /workspace/net/summary.txt
```
