# 🐝 HiveWatch
 
> A tiny SSH honeypot with a live web dashboard that shows what attackers try. 🐍
> It pretends to be a vulnerable server, lets "attackers" in, and **logs everything they try**. 🕵️
 
![python](https://img.shields.io/badge/python-3.8+-blue?logo=python&logoColor=white)
![status](https://img.shields.io/badge/status-learning%20project-orange)
![license](https://img.shields.io/badge/license-MIT-green)
 
**📊 [Read the full 10-day report](https://github.com/akash98-ss/HiveWatch/blob/main/report-2026-11.md)** · [HTML version](https://github.com/akash98-ss/HiveWatch/blob/main/report-2026-11.html)
 
---
 
## 🤔 What is a honeypot?
 
A **honeypot** is a fake system built to be attacked. Real bots scan the whole internet for SSH
servers and try common passwords. This tool catches those attempts so you can **see what attackers
actually do**: which usernames and passwords they guess, and which commands they run. 🎣
 
## 🧲 What HiveWatch gathers
 
| Data | Collected for | Example |
|------|---------------|---------|
| ⏰ Timestamp | every attempt and command | `2026-11-24 09:12 UTC` |
| 🌍 Source IP | every attempt | masked in public reports (`1.2.x.x`) |
| 👤 Username | every login attempt | `root`, `ubuntu`, `Tronlong` |
| 🔑 Password | every login attempt | `123456`, `admin` |
| 🖥️ SSH client software | every connection | `SSH-2.0-Go` |
| ✅ Login result | every attempt | denied, or let into the fake shell |
| ⌨️ Commands typed | sessions in the fake shell | `uname -a` |
| 🧠 MITRE ATT&CK technique | each command (auto-tagged) | `T1082 System Information Discovery` |
| 🗺️ Country | each source IP (GeoIP) | `France` |
 
Everything is stored in one SQLite file. **Nothing the attacker types is ever executed.**
 
---
 
## 🔬 Results: 10 days on the real internet
 
I ran HiveWatch on a small AWS server (Sydney region) with port 22 redirected to the honeypot.
Real bots found it within hours. Numbers below are from the generated report
(source IPs masked, my own test traffic excluded).
 
### 📌 Snapshot
 
| Metric | Result |
|--------|--------|
| Period | 18 Nov to 28 Nov 2026 (9.9 days) |
| Login attempts | **809** (about 82 per day) |
| Unique source IPs | **31** |
| Logins let into the fake shell | 19 (2.3%) |
| Commands typed in the fake shell | 47 |
| Malware download attempts | **0** |
 
### 🧠 Key findings
 
- 🎯 **`root` was the target of 51% of all attempts**, followed by `ubuntu`, `Tronlong`, `user` and `admin`.
- 🔑 **Passwords were the usual suspects**: `123456`, `123`, `admin`, `password`. Short ones like `1` and
  hosting-style words (`host`, `www`, `web`, `vps`) suggest tools aimed at web and VPS servers.
- 🕸️ **It looks like one campaign, not 31 attackers.** The 7 busiest IPs all sit in the same network range
  (`77.239.x.x`) and made about **83% of all attempts**. **99% of attempts (804 of 809) used the same Go-based SSH client.**
- 🕵️ **The bot tested my fake shell.** Instead of downloading malware, it ran `uname -s -v -n -r -m`
  and `sh -c` snippets with random `check_...` tokens that test positional parameters (`$1`), the process ID (`$$`)
  and arithmetic (`$((935*69+44))`). It looks like it was checking whether the shell behaves like a real one.
  My shell only prints canned output, so it probably failed, which would explain why no second-stage payload showed up.
- 🌊 **Traffic came in waves**, not a steady stream: about 400 attempts on 18-19 Nov, a quiet week, then spikes on 24 and 27 Nov.
  Busiest hours were 09:00, 16:00 and 05:00 UTC.
- 🐛 **Persistence was low**: only 2 IPs came back on more than one day.
### 👤 Top usernames
 
| Username | Attempts |
|----------|---------:|
| root | 415 |
| ubuntu | 28 |
| Tronlong | 18 |
| user | 13 |
| admin | 12 |
| test | 7 |
| deploy | 7 |
 
> `Tronlong` is the name of an embedded-board vendor, a sign that some scanners hunt for default IoT/board logins.
 
### 🔑 Top passwords (seen 2+ times)
 
| Password | Attempts |
|----------|---------:|
| 123456 | 35 |
| 123 | 21 |
| admin | 17 |
| password | 14 |
| 1 | 12 |
| 1234 | 9 |
 
### 🌍 Top source countries (GeoIP)
 
| Country | Attempts |
|---------|---------:|
| France | 671 |
| China | 64 |
| Vietnam | 32 |
| Tunisia | 15 |
| Andorra | 11 |
 
> ⚠️ GeoIP shows where an IP address is **registered**, usually a hosting provider. It does **not** mean the attacker is in that country.
 
### 🧠 MITRE ATT&CK techniques observed
 
| ID | Technique | Tactic | Count |
|----|-----------|--------|------:|
| T1110.001 | Password Guessing | Credential Access | 809 |
| T1082 | System Information Discovery | Discovery | 6 |
 
### 📉 Attempts per day
 
| Date | Attempts | | Date | Attempts |
|------|---------:|-|------|---------:|
| 18 Nov | 211 | | 24 Nov | 171 |
| 19 Nov | 189 | | 25 Nov | 1 |
| 20 Nov | 17 | | 26 Nov | 3 |
| 21 Nov | 48 | | 27 Nov | 112 |
| 22 Nov | 43 | | 28 Nov | 2 |
| 23 Nov | 12 | | | |
 
### 💡 What I learned from the data
 
- Attackers **don't just guess passwords**. They probe the shell to see if it is real, so a honeypot has to *behave* convincingly, not just log.
- A handful of IPs in **one network range** can account for most of the traffic, so "31 IPs" overstates how many real actors there were.
- Weak passwords really are the main target: the top ones are exactly the lists you see in every security course.
- Publishing results safely takes care: **mask IPs, defang URLs, hide one-off passwords, escape all text**.
### ⚠️ Honest caveats
 
- Small sample: 809 attempts over about 10 days from 31 IPs. Treat these as observations, not statistics.
- "Single campaign" is my interpretation (same network range + same SSH client). I can't prove it is one operator.
- MITRE tags come from simple regex rules, so they are a guide, not a verdict.
- My own test IPs were excluded from every number above.
---
 
## ✨ Features
 
- 🔐 Fake SSH server (using `paramiko`) that logs username, password, client software and IP
- 🐚 Fake shell for weak logins (like `root:123456`). It **only prints fake output**
- 📝 Logs every command typed (great for spotting malware download attempts like `wget http://...`)
- 📊 Live web dashboard: top usernames, passwords, IPs, attempts per hour, recent commands
- 🎮 `simulate.py` lets you play the attacker against your own honeypot to test it
- 🗺️ **GeoIP**: shows which countries attacks come from (cached locally)
- 🧠 **MITRE ATT&CK tagging**: commands are mapped to techniques like `T1105 Ingress Tool Transfer`
- 🔔 **Alerts**: optional Discord / Telegram message when someone tries to download malware
- 📄 **`report.py`**: generates a ready-to-publish Markdown and HTML report with auto-written key findings
- 🗄️ Everything stored in a simple SQLite file
## 🛡️ Safety (please read!)
 
- ✅ **Nothing the attacker types is ever executed.** Commands are matched against a small fake list.
- ✅ The dashboard shows attacker input with `textContent` (not `innerHTML`) so a malicious
  username can't inject code into your page.
- ⚠️ Run it inside a **VM** or on a throwaway cloud server, never on a machine with important data.
- ⚠️ If you expose it to the internet, move your *real* SSH to another port first.
- ⚠️ Keep the dashboard on `127.0.0.1` (default).
- ⚖️ Only run it on networks and machines you own or are allowed to use.
## 🛠️ Install
 
```bash
git clone https://github.com/akash98-ss/HiveWatch.git
cd HiveWatch
pip install -r requirements.txt
```
 
## 🎮 How to use it
 
Open **3 terminals**:
 
```bash
# 1) start the honeypot (port 2222, no admin rights needed)
python honeypot.py --port 2222
 
# 2) start the dashboard, then open http://127.0.0.1:8765
python dashboard.py --port 8765
 
# 3) be the attacker! 😈
python simulate.py --rounds 20
# or by hand:  ssh root@127.0.0.1 -p 2222   (password: 123456)
```
 
### ⚙️ Options
 
| Option | Meaning |
|--------|---------|
| `--port` | Port the honeypot listens on (default 2222) |
| `--accept weak` | Let in only common weak logins (default) |
| `--accept all` | Let everyone into the fake shell |
| `--accept none` | Deny everything, just collect passwords |
| `--db` | Database file (default `honeypot.db`) |
 
## 🔔 Alerts (optional)
 
Set these environment variables before starting `honeypot.py` (PowerShell example):
 
```powershell
$env:DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/..."
# or Telegram:
$env:TELEGRAM_BOT_TOKEN = "123456:ABC..."
$env:TELEGRAM_CHAT_ID = "your_chat_id"
python honeypot.py --port 2222
```
 
You get a message when an attacker types `wget`, `curl` or a URL. Alerts are rate-limited (1 per 5 seconds).
 
## 📄 Make your own report
 
```bash
python report.py --list-ips                    # find YOUR test IPs first
python report.py --exclude-ip 1.2.3.4 --html report.html
```
 
You get a **Markdown** and an optional **self-contained HTML** report with:
- 🧾 auto-written **key findings** (attacks per day, root share, how concentrated the attackers are...)
- 📊 top usernames, passwords, countries and SSH clients, attempts per day and per hour
- 🧠 MITRE ATT&CK techniques and defanged malware URLs
Reports are **safe to publish by default**: IPs are masked (`1.2.x.x`), passwords seen only once are hidden,
URLs are defanged (`hxxp://evil[.]com`) and all text is HTML-escaped. Use `--raw` for private analysis only.
 
## 🗺️ GeoIP privacy note
 
The dashboard looks up attacker IPs on the free `ip-api.com` service (cached, ~45 lookups/min).
Local/private IPs are never sent. Turn it off with `python dashboard.py --no-geo`.
 
## 🌐 Public dashboard (safe mode)
 
The normal dashboard shows full IPs and passwords, so keep it private (SSH tunnel).
To share a live view, run the **public mode**:
 
```bash
python dashboard.py --public --no-geo --port 8080
```
 
Public mode:
- 🙈 masks source IPs (`1.2.x.x`) and hides passwords
- 🔗 defangs URLs in commands (`hxxp://evil[.]com`)
- 🚦 rate-limits visitors (60 requests/min per IP) and caches results for 5s
- 🛡️ sends strict security headers (CSP, no framing)
- Read-only: there is no way to change anything from the page
Run the private one (`127.0.0.1:8765`) and public one (`0.0.0.0:8080`) side by side.
 
## 🌍 Want real attackers?
 
Run it on a cheap VPS and forward public port **22 → 2222** (after moving your real SSH to another port).
Bots usually show up within hours. 📈
 
## 🧠 Beginner cheat sheet
 
- **Port 22** is the normal SSH port. Bots scan it constantly.
- **Brute force** = trying lots of passwords automatically.
- **Honeypot** = a trap system. Anything that touches it is suspicious by definition.
- **SQLite** = a database stored in a single file, no server needed.
- **MITRE ATT&CK** = a public catalogue of attacker techniques, each with an ID like `T1110`.
## 📖 What I learned building this
 
- How the SSH protocol handshake and auth flow work (via `paramiko`) 🔬
- Handling many connections with threads 🧵
- Logging to SQLite safely from multiple threads 🗄️
- Why you must never trust attacker-controlled text (XSS!) ⚠️
- Deploying on AWS: security groups, systemd services, iptables port redirection ☁️
- Reading real attacker behaviour and turning it into a safe, publishable report 📝
## ⚠️ Limitations (v0.1)
 
- The fake shell only knows a handful of commands, and **real bots noticed**: it failed their shell self-tests
- GeoIP is country-level only (no map yet)
- MITRE tags are simple regex heuristics
- Only password auth is logged (no key auth)
- The report lists very similar commands separately (e.g. the random `check_...` probes)
## 🗺️ Roadmap
 
- [x] GeoIP country stats 🗺️ (world map still to do)
- [x] MITRE ATT&CK tagging
- [x] Discord / Telegram alerts
- [x] Markdown + HTML report generator
- [x] First real-world deployment and report (10 days on AWS)
- [ ] **Make the fake shell convincing**: handle `sh -c`, `printf`, `$$` and `$((...))` so bots continue and reveal their next stage
- [ ] Group near-identical commands in reports and flag when top IPs share a network range
- [ ] Log SSH public keys that bots try
- [ ] Save files attackers try to download (in a safe sandbox)
- [ ] Export reports to CSV/JSON
- [ ] Docker image 🐳
## 📄 License
 
MIT
 
