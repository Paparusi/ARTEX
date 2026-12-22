---
name: bloodhound-ce
description: "Invoke this skill to analyze Active Directory attack paths using BloodHound Community Edition. Use after collecting BloodHound data with bloodhound-python to find shortest paths to Domain Admin, DCSync rights, Kerberoastable accounts, and privilege escalation routes."
---

# bloodhound-ce: AD attack path analysis

BloodHound CE is running at **http://artex-bloodhound-1:8080**
Login: `admin` / `artex_admin123!`

## Step 1 — Collect data

```bash
bloodhound-python -u <user> -p '<pass>' -d <domain.local> \
  -dc <dc-ip> -c all -o /tmp/bloodhound/ --zip
# Output: /tmp/bloodhound/<timestamp>_BloodHound.zip
```

## Step 2 — Upload to BloodHound CE

1. Open http://artex-bloodhound-1:8080 (or http://localhost:8080 from host)
2. Login as admin
3. Go to **Administration → File Ingest**
4. Upload the .zip file
5. Wait for processing (usually 1-2 minutes)

## Step 3 — Key queries to run (Explore tab)

**Pre-built queries:**
- "Find Shortest Paths to Domain Admins" — most important
- "Find Principals with DCSync Rights"
- "Find Computers where Domain Users are Local Admin"
- "Find AS-REP Roastable Users"
- "Find Kerberoastable Users with most privileges"
- "Shortest Paths from Owned Principals"

**Custom Cypher queries:**
```cypher
// All users with path to Domain Admins
MATCH p=shortestPath((u:User)-[*1..]->(g:Group))
WHERE g.name =~ '(?i)domain admins.*'
RETURN p LIMIT 10

// Computers with unconstrained delegation
MATCH (c:Computer {unconstraineddelegation:true})
RETURN c.name, c.operatingsystem

// Users with admin rights on 5+ computers
MATCH (u:User)-[:AdminTo]->(c:Computer)
WITH u, count(c) as n WHERE n >= 5
RETURN u.name, n ORDER BY n DESC
```

## Interpreting results

- **Red paths** = direct attack path
- **Orange/yellow** = indirect or conditional path
- Node types: User, Group, Computer, Domain, GPO, OU
- Edge types: AdminTo, MemberOf, HasSession, CanRDP, DCSync, GenericWrite, WriteDacl
