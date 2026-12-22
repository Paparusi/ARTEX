---
name: osint-social
description: "Invoke this skill for social OSINT: finding a person's online presence by username or email, building target-specific wordlists from websites, or enumerating subdomains and email addresses from public sources. Tools: sherlock, holehe, cewl, amass, theHarvester."
---

# osint-social: Social OSINT + custom wordlist generation

## Username OSINT

```bash
# Find username across 400+ platforms
sherlock <username> --output /tmp/sherlock-results.txt --print-found

# Multiple usernames
sherlock user1 user2 user3 --output /tmp/sherlock-multi.txt
```

## Email OSINT

```bash
# Check which services an email is registered on
holehe <email@example.com> --only-used

# Batch check
for email in $(cat /tmp/emails.txt); do
  holehe $email --only-used >> /tmp/holehe-results.txt
done
```

## Subdomain + email harvesting

```bash
# theHarvester — emails, subdomains, IPs from public sources
theHarvester -d <domain.com> -b all -l 500 -f /tmp/harvester-out

# amass — deep subdomain enumeration
amass enum -d <domain.com> -o /tmp/amass-subdomains.txt
amass enum -d <domain.com> -passive -o /tmp/amass-passive.txt    # passive only

# Find IP ranges owned by org
amass intel -org "<Company Name>" -o /tmp/amass-intel.txt
```

## Custom wordlist with CeWL

```bash
# Build wordlist from target website (depth 3, min length 5)
cewl https://target.com -d 3 -m 5 -w /tmp/target-wordlist.txt

# Include numbers
cewl https://target.com -d 3 -m 5 --with-numbers -w /tmp/target-words-num.txt

# Count-sorted (most common first)
cewl https://target.com -d 2 -m 6 -c -w /tmp/target-counted.txt

# Use CeWL wordlist for password spray
kerbrute passwordspray --dc <dc-ip> -d <domain> users.txt \
  --passwords /tmp/target-wordlist.txt

# Or crack hashes
hashcat -m 1000 /tmp/ntlm-hashes.txt /tmp/target-wordlist.txt
hashcat -m 1000 /tmp/ntlm-hashes.txt /tmp/target-wordlist.txt \
  -r /usr/share/hashcat/rules/best64.rule
```

## Workflow: external recon before engagement

1. `theHarvester -d target.com -b all` → emails, subdomains
2. `amass enum -d target.com` → full subdomain map
3. `sherlock <found-usernames>` → social footprint
4. `holehe <found-emails>` → service registration
5. `cewl https://target.com` → custom wordlist
6. Combine all wordlists for password attacks
