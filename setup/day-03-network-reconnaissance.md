# Day 03 — Network Reconnaissance & Detection Visibility

**Project:** Cybersecurity Home Lab — Offensive Security & Incident Response  
**Date:** November 30, 2026 (Wazuh review completed December 15, 2026)  
**Status:** Completed  
**Environment:** Oracle VirtualBox | Kali Linux | Ubuntu Server | Wazuh SIEM

---

## 1. Objective

Perform controlled network reconnaissance from Kali Linux against Ubuntu Server, validate the results from the target side, and determine what a defender could see in Wazuh SIEM.

Questions answered:

1. Which services does Ubuntu expose on the lab network?
2. Do the scan results match what is actually running on the target?
3. Can the scan traffic be observed at the packet level?
4. Did Wazuh generate any alert for the scans?

## 2. Lab Environment

| Component | Role | IP Address |
|---|---|---|
| Kali Linux | Scanning host | 192.168.56.10 |
| Ubuntu Server 24.04.5 LTS (`jab-server`) | Target / monitored endpoint (agent `ubuntu-victim`) | 192.168.56.20 |
| Wazuh 4.14.10 | SIEM | 192.168.56.30 |

**Tools:** Nmap 7.99, ss, dpkg-query, journalctl, tcpdump 4.99.4, Wazuh Threat Hunting.

**Scope:** All scanning was limited to the lab's private Host-only network (192.168.56.0/24).

### Time zones

The three systems log time in different zones. All times in this report are converted to **Philippine Time (PHT, UTC+8)**.

| Source | Clock | Example raw value | PHT |
|---|---|---|---|
| Kali (Nmap output) | UTC−5 | `01:53 -0500` | 14:53 |
| Ubuntu (tcpdump, sudo, audit) | UTC | `07:46:48` | 15:46:48 |
| Wazuh dashboard | Browser (PHT) | `15:44:14` | 15:44:14 |

## 3. Reconnaissance

### 3.1 TCP Connect Scan

```bash
nmap -sT -p 22,80,443 192.168.56.20
```

- `-sT` — TCP connect scan: completes the full TCP handshake on each port.
- `-p 22,80,443` — limits the scan to SSH, HTTP, and HTTPS.

**Result (14:53 PHT):**

| Port | State | Service |
|---|---|---|
| 22/tcp | open | ssh |
| 80/tcp | closed | http |
| 443/tcp | closed | https |

Only SSH was reachable. HTTP and HTTPS were closed (no service listening).

![Nmap TCP connect scan](../evidence/day-03/nmap-port-scan.png)

### 3.2 Target-Side Validation of Listening Ports

```bash
sudo ss -lntp
```

| Local Address | Process | Exposure |
|---|---|---|
| `0.0.0.0:22` | sshd (with systemd) | All IPv4 interfaces |
| `[::]:22` | sshd (with systemd) | All IPv6 interfaces |
| `127.0.0.54:53` | systemd-resolved | Loopback only |
| `127.0.0.53%lo:53` | systemd-resolved | Loopback only |

**Finding:** SSH is the only remotely reachable TCP service, which matches the Nmap result. The DNS resolver sockets are bound to loopback and are not reachable from the network. No listener exists on port 80 or 443.

![Ubuntu listening sockets](../evidence/day-03/ss-listening-sockets.png)

### 3.3 SSH Service Version Detection

```bash
nmap -sV -p 22 192.168.56.20
```

**Result (15:29 PHT):**

```text
22/tcp open ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (Ubuntu Linux; protocol 2.0)
```

Verified against Ubuntu's installed package database:

```bash
dpkg-query -W -f='${Package} ${Version}\n' openssh-server
```

```text
openssh-server 1:9.6p1-3ubuntu13.20
```

**Finding:** The remotely fingerprinted version matches the installed package exactly. Nmap infers the version from the service's network responses; `dpkg-query` reads the target's local package records.

![Nmap SSH version detection](../evidence/day-03/nmap-ssh-versions.png)

![Installed OpenSSH package version](../evidence/day-03/openssh-package-versions.png)

## 4. Packet-Level Observation

The scan was repeated while capturing traffic on Ubuntu's Host-only interface.

```bash
sudo tcpdump -i enp0s8 -nn 'host 192.168.56.10 and tcp and (port 22 or port 80 or port 443)'
```

- `-i enp0s8` — capture on the Host-only interface.
- `-nn` — do not resolve hostnames or port names.
- Filter — only TCP traffic to or from Kali on ports 22, 80, and 443.

**Result (scan at 15:46:48.791 PHT; whole exchange ≈1.4 ms):**

| Port | Packets observed | Meaning |
|---|---|---|
| 22 | Kali `[S]` → Ubuntu `[S.]` → Kali `[.]` → Kali `[R.]` | Handshake completed, then Kali immediately reset the connection |
| 443 | Kali `[S]` → Ubuntu `[R.]` | Port closed |
| 80 | Kali `[S]` → Ubuntu `[R.]` | Port closed |

8 packets captured, 8 received by filter, 0 dropped by kernel.

**Finding:** The capture independently confirms the Nmap results. On port 22, the connection was reset immediately after the handshake and no SSH data was exchanged.

![tcpdump capture of the scan](../evidence/day-03/tcpdump-scan-capture.png)

## 5. Wazuh Visibility Analysis

### 5.1 Local SSH Log Check

```bash
sudo journalctl -u ssh --since "15 minutes ago" --no-pager
```

Result: `-- No entries --`. Port and version scanning did not produce an SSH authentication event or SSH service log entry in the checked period.

### 5.2 Ubuntu Alerts During the Scan Period

Wazuh Threat Hunting was filtered with `agent.name:ubuntu-victim` for **14:30–16:00 PHT**, covering all three scans (14:53, 15:29, 15:46).

| Time (PHT) | Alerts | Explanation |
|---|---|---|
| 14:49:32–14:49:33 | Wazuh agent started (503); PAM misconfiguration (5553) | Agent start-up, before any scan. Rule 5553 was not investigated as part of this exercise. |
| 15:23:51, 15:38:28, 15:39:42 | sudo to ROOT (5402), PAM session opened/closed (5501/5502) | Short administrative sudo commands |
| 15:44:14 | Rule 80710, sudo to ROOT, session opened | tcpdump started (Section 5.3) |
| 15:47:02 | Rule 80710, session closed | tcpdump stopped (Section 5.3) |
| 15:49:40 | SELinux permission check (80730) | Low severity; after the capture ended |

**No alert referenced Kali (192.168.56.10), sshd, scanning, or service probing.**

![Ubuntu alerts during the scan period](../evidence/day-03/wazuh-ubuntu-alert-timeline.png)

### 5.3 Rule 80710 Investigation — "Auditd: Device enables promiscuous mode"

Two level-10 alerts appeared during the capture. Each alert document was inspected rather than relying on the rule description.

![Rule 80710 alerts](../evidence/day-03/wazuh-80710-events.png)

| Field | Alert 1 (15:44:14) | Alert 2 (15:47:02) |
|---|---|---|
| Audit time (PHT) | 15:44:13.078 | 15:47:01.309 |
| `dev` | enp0s8 | enp0s8 |
| `prom` / `old_prom` | 256 / 0 (**enabled**) | 0 / 256 (**disabled**) |
| Program (`exe`) | /usr/bin/tcpdump | /usr/bin/tcpdump |
| `pid` | 2402 | 2402 |
| System call | 54 (`setsockopt`) | 3 (`close`) |
| `uid` | 0 (root) | 105 (tcpdump) |
| `auid` (original login user) | 1000 (jabb) | 1000 (jabb) |
| Log source | /var/log/audit/audit.log | /var/log/audit/audit.log |

**Alert 1 — promiscuous mode enabled**

![Rule 80710 promiscuous mode enabled, part 1](../evidence/day-03/wazuh-80710-promisc-on-1.png)

![Rule 80710 promiscuous mode enabled, part 2](../evidence/day-03/wazuh-80710-promisc-on-2.png)

**Alert 2 — promiscuous mode disabled**

![Rule 80710 promiscuous mode disabled, part 1](../evidence/day-03/wazuh-80710-promisc-off-1.png)

![Rule 80710 promiscuous mode disabled, part 2](../evidence/day-03/wazuh-80710-promisc-off-2.png)

The sudo alert (Rule 5402) at the same time recorded the exact command (Ubuntu log time 15:44:12 PHT):

```text
jabb : TTY=tty1 ; PWD=/home/jabb ; USER=root ; COMMAND=/usr/bin/tcpdump -i enp0s8 -nn 'host 192.168.56.10 and tcp and (port 22 or port 80 or port 443)'
```

![sudo alert showing the tcpdump command, part 1](../evidence/day-03/wazuh-sudo-tcpdump-1.png)

![sudo alert showing the tcpdump command, part 2](../evidence/day-03/wazuh-sudo-tcpdump-2.png)

**Findings:**

- Both alerts belong to **one tcpdump session** (same PID 2402), started with sudo by user `jabb`. The audit records show promiscuous mode being enabled at start and disabled at exit.
- Two independent log sources agree: the sudo log (journald) and the kernel audit log.
- tcpdump started as root and then switched to the unprivileged `tcpdump` user (uid 105). This is privilege dropping, which limits the impact of a bug in packet parsing.
- `auid` stayed `1000 (jabb)` across sudo and the privilege drop, which is how audit records keep actions attributable to the original user.
- The second alert recorded the interface being **disabled**, despite the rule's "enables" description. The most likely cause is that the rule uses a plain text match for `prom=256`, which also matches `old_prom=256`. This will be verified and tuned in Day 6 (Detection Engineering).

The rule definition shows the match pattern `prom=256`:

![Rule 80710 definition](../evidence/day-03/wazuh-80710-rule-definition.png)

**Classification:** Benign, authorized activity. The alerts were caused by the packet-capture tool used for monitoring, **not by the Nmap scan**. A level-10 severity reflects the risk of the behavior in general (attackers use sniffers to capture credentials), not evidence of compromise.

## 6. Timeline (PHT, November 30, 2026)

| Time | Source | Event |
|---|---|---|
| 14:49:32 | Wazuh | Ubuntu Wazuh agent started |
| 14:53 | Kali / Nmap | TCP connect scan of ports 22, 80, 443 |
| 15:29 | Kali / Nmap | SSH version detection scan |
| 15:44:12 | Ubuntu sudo log | `jabb` runs `sudo tcpdump ...` |
| 15:44:13.078 | Ubuntu audit log | tcpdump enables promiscuous mode on enp0s8 |
| 15:46:48.791 | tcpdump | Repeated TCP connect scan captured (8 packets) |
| 15:47:01.309 | Ubuntu audit log | tcpdump exits; promiscuous mode disabled |
| 15:47:02 | Wazuh | sudo session closed |

No Wazuh alert corresponds to the scans at 14:53, 15:29, or 15:46.

## 7. Detection Gap

**Wazuh generated no alert for any of the three scans. The scans were visible only through packet capture.**

Why:

- Wazuh, as configured here, is host-based and analyzes logs. It can only alert on events the endpoint writes to a monitored log.
- Ports 80 and 443 were closed. The kernel answered with a reset and no application was involved, so nothing was logged.
- On port 22, the connect scan reset the connection immediately after the handshake, and the version scan did not produce an SSH log entry in the checked period. Neither attempted authentication.
- No firewall or connection-level logging was confirmed on Ubuntu.

Note: Wazuh's alert view shows only events that matched a rule. "No alert" means Wazuh did not flag the scans; it does not prove that no related data existed anywhere.

Closing this gap would typically require network-level telemetry, such as a network IDS (Suricata or Zeek) or firewall connection logging.

## 8. Lessons Learned

- Validated remote scan results from the target side (`ss`, `dpkg-query`) instead of trusting the scanner alone.
- Read TCP flags in a packet capture to distinguish open ports (SYN-ACK) from closed ports (RST).
- Learned that reconnaissance can be invisible to a host-based SIEM when it creates no log entry.
- Investigated an alert by inspecting the actual event record rather than its rule description, which revealed that two "enable" alerts were really the start and end of one session.
- Correlated events across sources with different time zones by converting everything to one reference time.
- Used `auid`, process IDs, and system calls in audit records to attribute an action to a user and a program.
- Distinguished rule severity and MITRE metadata from evidence of malicious activity.

## 9. Outcome

Confirmed that Ubuntu exposes only SSH (OpenSSH 9.6p1) on the lab network, verified this from both attacker and target perspectives, and documented that the scans were not detected by Wazuh in the current configuration. Explained the only high-severity alerts in the period as authorized packet capture.

## 10. Next Steps

- Day 04: Controlled, bounded SSH authentication failures and alert triage.
- Day 06: Verify and tune Rule 80710's matching logic; evaluate options for detecting network reconnaissance.
