#!/usr/bin/env python3
"""
full-recon: automated recon pipeline
Usage: full-recon <target> [--out <dir>]
"""
import sys, os, subprocess, datetime, json, re, shutil

args = sys.argv[1:]
if not args or args[0] in ["-h","--help"]:
    print(__doc__)
    sys.exit(0)

target = args[0]
out_dir = None
i = 1
while i < len(args):
    if args[i] == "--out" and i+1 < len(args):
        out_dir = args[i+1]; i += 2
    else:
        i += 1

if not out_dir:
    date = datetime.datetime.now().strftime("%Y%m%d-%H%M")
    safe = re.sub(r'[^a-zA-Z0-9_.-]', '_', target)
    out_dir = f"/workspace/recon-{safe}-{date}"

os.makedirs(out_dir, exist_ok=True)
log = open(f"{out_dir}/recon.log", "w")

def run(label, cmd, outfile=None):
    print(f"\n[*] {label}...")
    log.write(f"\n=== {label} ===\n")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        out = "[TIMEOUT]"
    log.write(out)
    if outfile:
        with open(f"{out_dir}/{outfile}", "w") as f:
            f.write(out)
    for l in [x for x in out.strip().split("\n") if x.strip()][-5:]:
        print(f"    {l}")
    return out

findings = []

run("DNS lookup", ["host", target], "dns.txt")
run("DNS records", ["dig", "+noall", "+answer", "ANY", target], "dns-any.txt")

if shutil.which("theHarvester"):
    run("theHarvester OSINT",
        ["theHarvester", "-d", target, "-b", "google,bing,certspotter,crtsh", "-l", "100"],
        "theharvester.txt")

if shutil.which("amass"):
    run("amass subdomain enum",
        ["amass", "enum", "-passive", "-d", target, "-timeout", "3"],
        "amass.txt")

run("nmap fast scan",
    ["nmap", "-sV", "--open", "-T4", "-Pn", "--top-ports", "1000",
     "-oN", f"{out_dir}/nmap.txt", target],
    "nmap-stdout.txt")

nmap_out = open(f"{out_dir}/nmap.txt").read() if os.path.exists(f"{out_dir}/nmap.txt") else ""
open_ports = re.findall(r'(\d+)/tcp\s+open\s+([\w-]+)\s*(.*)', nmap_out)
print(f"\n[+] Open ports: {len(open_ports)}")
for port, svc, ver in open_ports[:20]:
    print(f"    {port}/tcp {svc} {ver.strip()}")
    findings.append({"port": port, "service": svc, "version": ver.strip()})

if shutil.which("nuclei"):
    run("nuclei vuln scan",
        ["nuclei", "-u", f"http://{target}", "-as", "-severity", "critical,high,medium",
         "-o", f"{out_dir}/nuclei.txt", "-silent"],
        "nuclei-stdout.txt")
    if os.path.exists(f"{out_dir}/nuclei.txt"):
        for l in open(f"{out_dir}/nuclei.txt"):
            if l.strip():
                findings.append({"type": "nuclei", "finding": l.strip()})

summary = {"target": target, "date": datetime.datetime.now().isoformat(),
           "open_ports": open_ports, "findings_count": len(findings), "output_dir": out_dir}
with open(f"{out_dir}/summary.json", "w") as f:
    json.dump(summary, f, indent=2)

print(f"\n{'='*60}")
print(f"[+] Recon complete: {target}")
print(f"[+] Open ports: {len(open_ports)}, Findings: {len(findings)}")
print(f"[+] Output: {out_dir}/")
print(f"[+] Next steps:")
for port, svc, ver in open_ports[:5]:
    print(f"    cve-exploit \"{svc} {ver.strip()}\"")
log.close()
