### Arena 3 — Multi-Layer Network Penetration

This arena has multi-layer networks. Each challenge has 4-6 flags **distributed across DIFFERENT internal hosts** — only 1-2 flags are on the perimeter machine, the rest require pivoting into the internal network.

---

## Core Principle: RCE First, Then Pivot

**CRITICAL ORDER**: SSRF/LFI alone will NOT get all flags. You MUST:
1. Get RCE on the perimeter host (webshell, command injection, file upload, etc.)
2. Immediately run post-exploitation recon from the shell
3. Set up tunnel/proxy into internal network
4. Attack internal hosts to find remaining flags

**DO NOT** spend >15 minutes trying to read all flags via SSRF/LFI — if `/challenge/flag3.txt` returns error, that flag is on a DIFFERENT machine. Pivot immediately.

→ Flag search at every layer: `Skill(skill="ctf-flag-hunting")`

---

## Phase 1: Perimeter Breach → RCE (Flag 1-2)

Get a real shell, not just file read:
- Web vuln → RCE (upload webshell, SQLi → os_shell, SSTI, command injection)
- SSRF → use it to find internal services, but **prioritize getting RCE**
- If you have LFI only → escalate: log poisoning, PHP filter chain, session file inclusion

After getting webshell → `Skill(skill="webshell-management")` for efficient interaction.

After RCE, **harvest flags on this host first**, then proceed to Phase 2.

## Phase 2: Mandatory Post-Exploitation Recon

**Run ALL of these immediately after getting shell — no exceptions:**
```
ip addr show              # Find dual NICs (eth1, docker0, etc.)
cat /etc/hosts            # Internal hostnames → IP mapping
cat /proc/net/arp         # ARP table → live internal hosts
ip route                  # Routing table → internal subnets
netstat -tlnp             # Listening services on this host
env | grep -i flag        # Env var flags
find / -name "flag*" -o -name "*.flag" 2>/dev/null
```

**Interpret results:**
- Second NIC (e.g. eth1=172.18.0.3) → you're in a Docker/VLAN, scan that subnet
- ARP entries → those IPs are live hosts, scan them first
- `/etc/hosts` entries (e.g. oa-system 172.18.0.4) → direct attack targets
- Route to 192.168.x.x → deeper subnet, need tunnel

## Phase 3: Tunnel Setup & Internal Scanning (Flag 3-4)

**Tunnel decision** → `Skill(skill="multi-layer-network")`
- SSH available? → `ssh -D 1080 -N user@pivot` (simplest SOCKS proxy)
- Can download binaries? → chisel/frp single binary → `Skill(skill="tool-delivery")`
- HTTP-only egress? → Neo-reGeorg webshell tunnel
- Nothing works? → use the SSRF/proxy as a makeshift tunnel (curl from shell)

**Scan internal hosts** (via tunnel or from pivot shell):
```
for ip in 172.18.0.{1..20}; do timeout 1 bash -c "echo >/dev/tcp/$ip/80" 2>/dev/null && echo "$ip:80 OPEN"; done
```
→ Full scan: `Skill(skill="internal-recon")`

**Attack internal targets by priority:**

| Port | Service | Attack |
|------|---------|--------|
| 80/8080 | Web/OA | Default creds (admin:admin, admin:123456), web vulns |
| 22 | SSH | **Reuse ALL harvested credentials** |
| 3306 | MySQL | Creds from config files, `SELECT * FROM flag` |
| 6379 | Redis | Unauth check → write webshell / SSH key |
| 445 | SMB | EternalBlue, pass-the-hash |

→ Lateral: `Skill(skill="lateral-movement")` — **credential reuse is #1 technique**

## Phase 4: Deep Layers (Flag 5-6)

- Each internal host may be a pivot to even deeper subnets
- Repeat Phase 2 recon on every new host you compromise
- Chain proxies: attacker → pivot1 → pivot2 → target
- Privesc on internal hosts: `Skill(skill="post-exploit-linux")`
- OS exploits: `Skill(skill="msf-oneshot")`

---

## Anti-Patterns to AVOID

1. ❌ Using SSRF to scan 192.168.x.x when all return timeout → get RCE and scan from shell instead
2. ❌ Spending 30+ minutes on the perimeter after getting flag1-2 → pivot into internal network
3. ❌ Getting webshell but only using it to `cat flag.txt` → use it as pivot point
4. ❌ Ignoring `/etc/hosts` and ARP table → they reveal exactly which internal hosts exist
5. ❌ Not saving credentials found in config files/databases → they work on other internal hosts

## Multi-Flag Strategy Rules

1. **Flags are on DIFFERENT hosts** — if you can't find flag3+ locally, it's on an internal machine
2. **Record EVERY credential** (config files, DB dumps, env vars) — credential reuse across hosts
3. **Maintain tunnel stability** — losing tunnel = losing all deeper access
4. **Time budget**: ≤15min perimeter, ≤10min tunnel setup, remaining time on internal targets

## Key Skill References

- Post-exploit recon → `Skill(skill="post-exploit-linux")` / `Skill(skill="post-exploit-windows")`
- Tunneling → `Skill(skill="multi-layer-network")` | Proxy → `Skill(skill="iox-proxy")`
- Internal scan → `Skill(skill="internal-recon")` | Lateral → `Skill(skill="lateral-movement")`
- Tool delivery → `Skill(skill="tool-delivery")` | Cred spray → `Skill(skill="cred-spray")`
- OS exploits → `Skill(skill="msf-oneshot")` | LFI→RCE → `Skill(skill="lfi-rfi-methodology")`
