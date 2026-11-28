# SSH Brute-Force Attack Detection with Splunk SIEM

A hands-on blue-team lab. I simulated an SSH brute-force attack against my own lab host, shipped the authentication logs into **Splunk Cloud**, and built a detection query, a dashboard, and an alert — the same workflow a SOC analyst uses to catch this attack in production.

> ⚠️ **Authorized lab only.** The attack was run from a Kali Linux VM against its own SSH service on the loopback address `127.0.0.1`. Nothing left the machine. Never run brute-force tools against systems you do not own or have written permission to test.

---

## 🧰 Lab Setup

| Item | Details |
|---|---|
| Host / target | Kali Linux (ARM64) VM, SSH service on `127.0.0.1:22` |
| Attack tool | Hydra 9.5 |
| Test account | `victim` with the weak password `password123` (created only for this lab) |
| SIEM | Splunk Cloud Platform (free trial) |
| Date | 28 November 2026 |

---

## 🔴 Part 1: Simulating the Attack (Red Team)

### 1. Enable the SSH service
```bash
sudo systemctl start ssh
sudo systemctl status ssh      # confirm "active (running)", listening on port 22
```

### 2. Create a deliberately weak test account
```bash
sudo useradd -m victim
echo 'victim:password123' | sudo chpasswd
```

### 3. Build a small password list
```bash
printf '123456\nadmin\nletmein\nqwerty\ntest123\npassword123\n' > passwords.txt
```
The correct password is placed last, so Hydra fails several times before succeeding — exactly what a real brute-force looks like in the logs.

### 4. Run the brute-force with Hydra
```bash
hydra -l victim -P passwords.txt ssh://127.0.0.1
```
- `-l victim` — target username
- `-P passwords.txt` — password list to try one by one
- `ssh://127.0.0.1` — SSH on the local host

**Result:** `[22][ssh] host: 127.0.0.1  login: victim  password: password123` — the weak password was cracked in seconds. This is why weak passwords are dangerous.

---

## 🔵 Part 2: Detection (Blue Team / SOC)

### 5. Collect the authentication logs
Modern Kali keeps auth logs in the systemd journal, not `/var/log/auth.log`:
```bash
mkdir -p ~/projects/ssh-bruteforce
sudo journalctl -u ssh --no-pager > ~/projects/ssh-bruteforce/auth_log.txt
```

### 6. Onboard the logs into Splunk
Uploaded `auth_log.txt` into Splunk Cloud via **Settings → Add Data → Upload**, with source type **`linux_secure`**.

### 7. Find the failed logins (SPL)
```spl
source="auth_log.txt" "Failed password"
```
Returned every failed SSH login event, each from `127.0.0.1` against user `victim`, all within ~3 seconds — the signature of an automated attack.

### 8. Detection query — count failures by source IP and user
```spl
source="auth_log.txt" "Failed password"
| rex "for (?<user>\w+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip, user
```
- `rex` — extracts the username and source IP out of each log line into fields
- `stats count by src_ip, user` — counts failed attempts per IP + user

**Result:**

| src_ip | user | count |
|---|---|---|
| 127.0.0.1 | victim | 5 |

Five failed logins from one IP against one user in seconds = brute-force confirmed.

![Detection query result](screenshots/splunk_stats.png)

### 9. Dashboard
Saved the query as a column-chart panel on a new dashboard, **"SSH Brute-Force Detection"**, so failed logins by source IP can be seen at a glance.

![Splunk dashboard](screenshots/splunk_dashboard.png)

### 10. Alert
Added a threshold to the query and saved it as a scheduled alert:
```spl
source="auth_log.txt" "Failed password"
| rex "for (?<user>\w+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip, user
| where count > 3
```
- **Schedule:** runs every hour
- **Trigger:** when the number of results is greater than 0 (the `where count > 3` already filters to only attacking IPs)
- **Action:** add to Splunk's Triggered Alerts list

So any source IP with more than 3 failed logins in the window automatically raises an alert — no analyst has to watch the screen.

![Splunk alert](screenshots/splunk_alert.png)

---

## 🚨 SOC Detection Logic (summary)

**Indicator:** one source IP produces many failed SSH logins against the same account in a short time, usually followed by a successful login if the password is weak.

**Detection (pseudocode):**
```
count failed_ssh_logins
  by source_ip, user
  over a time window
alert if count > 3
```

**Analyst response:** confirm whether the source IP is expected, check for a following *Accepted password* (successful compromise), lock or rate-limit the account, block the IP, and escalate per policy.

---

## 🛡️ Remediation Recommendations
1. **Enforce strong passwords** and account lockout after N failed attempts.
2. **Use SSH keys** and disable password authentication where possible.
3. **Rate-limit / ban** repeat offenders with `fail2ban`.
4. **Restrict SSH** to known source IPs with a firewall.
5. **Monitor** auth logs in a SIEM with an alert like the one above.

---

## 🎓 Skills Demonstrated
Linux services & user management · SSH · brute-force attack simulation (Hydra) · log collection (journalctl) · SIEM data onboarding (Splunk Cloud) · SPL (rex field extraction, stats, where) · security dashboards · alerting & detection engineering · SOC analysis

## 📁 Repository Contents
| File | Description |
|---|---|
| `README.md` | This report |
| `auth_log.txt` | SSH authentication logs captured during the attack |
| `screenshots/` | Splunk detection, dashboard, and alert evidence |
