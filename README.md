<div align="center">

<img src="docs/logo.svg" width="150" alt="BugStrike logo">

# BugStrike

### Multi-Agent AI Security Testing for Kali Linux

**Coordinator plans. Specialized agents hunt. Findings get verified. Nothing outside scope runs.**

[![Tests](https://github.com/huzaifa818/BugStrike/actions/workflows/tests.yml/badge.svg)](https://github.com/huzaifa818/BugStrike/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2dd4bf.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-38bdf8.svg)](#requirements)
[![Kali](https://img.shields.io/badge/platform-Kali%20Linux-0ea5e9.svg)](#requirements)
[![Agents](https://img.shields.io/badge/agents-7-2dd4bf.svg)](#agents-and-skills)
[![Tools](https://img.shields.io/badge/tools-383-38bdf8.svg)](#tool-categories)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25270195.svg)](https://doi.org/10.5281/zenodo.25270195)

[Install](#install) &middot; [OmniRoute Setup](#omniroute-setup-the-ai-brain) &middot; [Usage](#usage) &middot; [Agents](#agents-and-skills) &middot; [Tools](#tool-categories) &middot; [Roadmap](#roadmap) &middot; [Safety](#safety)

</div>

> **Authorized security testing only.** BugStrike requires a confirmed scope (domain + subdomains) before any tool runs. Outside-scope targets stay blocked.

![BugStrike Dashboard](docs/dashboard.png)

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Install](#install)
- [OmniRoute Setup (the AI brain)](#omniroute-setup-the-ai-brain)
- [Configuration](#configuration)
- [Usage](#usage)
- [Commands](#commands)
- [Agents and Skills](#agents-and-skills)
- [Tool Categories](#tool-categories)
- [Allowed / Not Allowed](#allowed--not-allowed)
- [Roadmap](#roadmap)
- [Reports and Memory](#reports-and-memory)
- [MCP Server](#mcp-server)
- [Troubleshooting](#troubleshooting)
- [Project Structure](#project-structure)
- [Tests](#tests)
- [Contributing and Security](#contributing-and-security)
- [License](#license)
- [Author](#author)

## Features

- **7 agents:** Coordinator + Deep Recon, Web Vuln Hunting, API Security, WordPress Deep, Subdomain Takeover + Origin, Server / Infra
- **Agent discussion:** shared blackboard, coordinator checks work and reassigns incomplete tasks
- **False-positive verification:** findings are re-verified with a second method before severity is confirmed; unverified findings are marked potential
- **Per-domain memory:** `reports/<domain>/memory.json` + `notes.md`, resume unfinished work
- **Coverage:** website vulnerabilities, server/infrastructure (ports, services, TLS, DNS, SPF/DKIM/DMARC), OWASP Top 10 (A01-A10) mapping in reports
- **383-tool registry** with auto-install (Go, pipx, gem, GitHub releases) when a tool is missing. How many are already installed depends on your Kali setup; run `bugstrike check` to see your count.
- **Technology-first:** fingerprint (whatweb + httpx + headers + wafw00f) before choosing tools, no blind scanning
- **Parallel tools:** up to 3 independent tools at once by default, live in terminal and browser
- **Animated dashboard** at `http://127.0.0.1:8765` with agent cards, discussion panel and live log
- **MCP server** (`server.py`) for Claude Code / Cline and other MCP clients
- **FlareTracer origin engine:** DOES echo scoring, PaaS-aware classification (Render/Heroku/Fly.io), serverless detection, ASN-unknown retention, free sources (ThreatMiner, urlscan IPs), `bugstrike origin <domain> --active` TLS/Host/HTML verification. CONFIRMED is a heuristic label, not proof.
- **Self-update:** `bugstrike setup
bugstrike update` syncs latest main (local changes stashed/backed up first); `bugstrike --version` shows the version.
- **18 skills:** original 6 + 12 cybersecurity skills (white-box pentest, scope/RoE, attack surface, IDOR/BOLA/BFLA, takeover, JWT/OAuth, SSRF, Nmap, Nuclei triage, DMARC audit, CTF mentor, report writer).
- **Zero refusal inside confirmed scope:** try, install, alternative tool, adapt. Outside scope stays blocked.
- **Root-aware:** `sudo bugstrike up` for privileged tools (nmap SYN scan, masscan, responder); without root it uses fallbacks and shows the exact sudo command instead of stopping

## Architecture

![BugStrike Architecture](docs/architecture.png)

```mermaid
flowchart LR
    U["User: Terminal / Browser"] --> D["Dashboard + CLI<br/>127.0.0.1:8765"]
    D --> C["Coordinator Agent<br/>plan / assign / check / reassign"]
    C <--> O["OmniRoute Brain<br/>localhost:20128/v1"]
    C --> A["Specialized Agents<br/>Recon, Web, API, WordPress<br/>Takeover, Server"]
    A <--> B["Shared Blackboard<br/>discussion + FP verify"]
    A --> S["Skills - 18<br/>OWASP Top 10"]
    A --> T["383 Tools Registry<br/>auto-install, parallel x3"]
    G["Scope Guard<br/>confirm once + subdomains"] --> T
    B --> R["Reports + Memory<br/>reports/domain/ resume"]
    R -. resume .-> C
```

## Requirements

| Requirement | Why |
|---|---|
| Kali Linux (or Debian-based Linux) | Security tools, apt packages, wordlists |
| Python 3.10+ (CI tests 3.10, 3.11, 3.12) | BugStrike itself; dependencies are only `mcp` and `aiohttp` |
| Node.js + npm | OmniRoute (the AI gateway) |
| Go (recommended) | Auto-installs ProjectDiscovery and other Go tools into `~/go/bin` |
| pipx, Ruby/gem (optional) | Auto-install recipes for Python/Ruby tools, for example wpscan |
| git | Clone this repo and GitHub-based tool installs |

Check what you have:

```bash
python3 --version && node --version && npm --version && go version
```

## Install

Easy install (existing `.env` aur credentials preserve rehte hain):

```bash
git clone https://github.com/huzaifa818/BugStrike.git
cd BugStrike
bash install.sh
bugstrike setup
bugstrike doctor
bugstrike up
```

For full permission mode (root tools like nmap SYN scan, masscan, responder), install the command system-wide once:

```bash
sudo bash install-cli.sh    # installs /usr/bin/bugstrike
sudo bugstrike up
```

> The system-wide install goes to `/usr/bin`, not `/usr/local/bin`, because Kali's sudo `secure_path` does not search `/usr/local/bin`. If `sudo bugstrike up` says `command not found`, re-run `sudo bash install-cli.sh` from the project folder.

Make sure user-level tool folders are on your PATH (the installer adds this to `.bashrc`/`.zshrc` when needed; open a new terminal afterwards):

```bash
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.npm-global/bin:$PATH"
```

## OmniRoute Setup (the AI brain)

BugStrike uses [OmniRoute](https://github.com/diegosouzapw/OmniRoute) as a local OpenAI-compatible AI gateway, so free-tier models from multiple providers work through one API.

> **Pehle ye samjho, do alag keys hain. Yahi sab se common confusion hai:**
>
> 1. **Provider key** (Kimi, Gemini, Groq, OpenRouter, AgentRouter waghera): ye OmniRoute dashboard ke **andar** lagti hai. Is se models aate hain.
> 2. **OmniRoute API key**: ye OmniRoute dashboard se **banti** hai aur BugStrike ki `.env` file mein lagti hai.
>
> Dono keys aik dusre ki jagah nahi lag sakti. Galat key lagao ge to `401` error ya `models: 0` ayega. Koi bhi key chat, GitHub ya screenshot mein mat bhejo. Agar koi key galti se share ho jaye, usay delete/revoke karke nayi banao.

### Step 1: OmniRoute install karo

```bash
npm config set prefix "$HOME/.npm-global"
npm install -g omniroute
```

### Step 2: OmniRoute start karo, aur us terminal ko chalta rehne do

```bash
omniroute serve --port 20128 --no-open
```

- Dashboard: `http://localhost:20128`
- API base URL: `http://localhost:20128/v1`

**Is terminal mein Ctrl+C mat dabao.** Ctrl+C dabane se OmniRoute band ho jayega aur BugStrike connect nahi hoga. Baaki saari commands **dusri terminal** mein chalao. Mobile NetHunter par bhi yehi tareeqa hai: aik terminal OmniRoute ke liye, dusri BugStrike commands ke liye.

Note: `bugstrike up` bhi OmniRoute start kar deta hai agar wo down ho, lekin pehli dafa setup ke liye upar wala manual tareeqa zyada saaf hai, kyunke tumhein dashboard khol kar provider connect karna hai.

### Step 3: Provider connect karo (is se models aate hain)

1. Browser mein `http://localhost:20128` kholo.
2. Agar dashboard password set karne ko kahe, pehle password set karo. Password ke baghair provider add nahi hota.
3. Left menu mein **Providers** tab par click karo.
4. Upar **Search Providers** wale box mein apna provider likho, masalan `Kimi`, `Gemini`, `Groq` ya `AgentRouter`.
5. Provider ke card par click karke usay kholo.
6. **Add API Key** par click karo.
7. Apni **provider wali key** paste karo aur **Save** dabao.
8. **Test** button dabao. Card par **Connected** / green ana chahiye.

Provider connect kiye baghair models nahi ayenge, chahe OmniRoute chal raha ho. Agar provider ke credits/quota khatam hon to models list mein aa sakte hain lekin asal AI request fail hogi (masalan HTTP 402, 429 ya 503). Us surat mein koi dusra free provider connect karo jis ka quota baaki ho.

### Step 4: OmniRoute ki apni API key banao

1. Dashboard ke menu mein **API Keys** tab kholo.
2. **Create API Key** par click karke nayi key banao aur copy kar lo.
3. Yehi key BugStrike mein lagegi. Provider wali key yahan nahi lagani.

**Set an admin password / require an API key.** OmniRoute ko apne network par khula mat chhoro.

### Step 5: OmniRoute key BugStrike ki `.env` mein lagao

Dusri terminal mein, BugStrike folder ke andar:

```bash
cd ~/BugStrike
nano .env
```

Ye lines is tarah rakho (purani ya placeholder value hata kar Step 4 wali nayi key lagao):

```ini
OMNIROUTER_API_KEY=<OmniRoute-dashboard-se-bani-key>
OMNIROUTER_BASE_URL=http://localhost:20128/v1
OMNIROUTER_DEFAULT_MODEL=auto/best-free
ALLOWED_SCOPE=
AUTO_INSTALL=1
```

Save karke bahir ao (nano mein `Ctrl+O`, phir Enter, phir `Ctrl+X`).

`.env` kabhi GitHub par commit mat karo. Ye pehle se `.gitignore` mein hai.

### Step 6: Check karo ke sab connect ho gaya

```bash
bugstrike setup
bugstrike models
bugstrike ask "Say BugStrike OK"
```

Sahi result aisa hoga:

- `reachable: True`
- `authenticated: True`
- models `0` se zyada (masalan 335)

Agar `bugstrike ask` fail ho lekin models aa rahe hon, to masla aksar provider credits/quota ka hota hai, connection ka nahi. Step 3 mein koi dusra free provider connect karke dobara try karo.

### Step 7: Dashboard chalao

```bash
sudo bugstrike up
```

Browser mein `http://127.0.0.1:8765` kholo. Upar **OmniRoute UP** aur AI models ki tadaad `0` se zyada ani chahiye.

### Aam maslay (troubleshooting)

| Masla | Wajah aur hal |
|---|---|
| `reachable: False` / connection refused | OmniRoute band hai, aksar Ctrl+C dabane se. Pehli terminal mein dobara `omniroute serve --port 20128 --no-open` chalao aur usay chalta rehne do. |
| `models HTTP 401` | BugStrike `.env` mein galat, purani ya placeholder key hai. Step 4 se nayi OmniRoute key bana kar Step 5 dobara karo. Provider key yahan nahi lagegi. |
| `models: 0` | Koi provider connect nahi hua. Step 3 mein provider ka **Test** connected ana chahiye. |
| Models aa rahe hain lekin `bugstrike ask` fail (402 / 429 / 503) | Provider ke credits/quota khatam hain. Koi dusra free provider connect karo. |
| Setup mein models aa rahe hain lekin dashboard **OmniRoute DOWN / 0 models** dikha raha hai | Dashboard purana process hai jo key fix hone se pehle start hua tha, us ke paas purani key hai. Sirf dashboard restart karo: `sudo bugstrike down` phir `sudo bugstrike up`. Yahan `--all` **mat** lagao, wo chalte hue OmniRoute ko bhi band kar dega. Phir browser page refresh karo. |
| `sudo bugstrike up` par `command not found` | System-wide command install nahi hua. BugStrike folder se `sudo bash install-cli.sh` chalao. |

## Configuration

Settings come from `.env` in the project folder or from environment variables (environment wins).

| Variable | Default | Meaning |
|---|---|---|
| `OMNIROUTER_API_KEY` | (empty) | API key for your OmniRoute instance |
| `OMNIROUTER_BASE_URL` | `http://localhost:20128/v1` | OmniRoute OpenAI-compatible API |
| `OMNIROUTER_DEFAULT_MODEL` | `auto/best-free` | Model used by agents and `bugstrike ask` |
| `ALLOWED_SCOPE` | (empty) | Comma-separated confirmed domains, subdomains included |
| `AUTO_INSTALL` | `1` | `0` disables auto-installing missing tools |
| `TOOL_TIMEOUT` | `300` | Per-tool timeout in seconds |
| `INSTALL_TIMEOUT` | `900` | Tool auto-install timeout in seconds |
| `RATE_LIMIT_RPS` | `10` | Request rate limit |
| `MAX_OUTPUT_BYTES` | `1048576` | Cap on captured tool output |
| `SCOPE_FILE` | `scope.txt` | File where confirmed scope is stored |
| `BUGSTRIKE_HOST` | `127.0.0.1` | Dashboard bind address (keep it local) |
| `BUGSTRIKE_PORT` | `8765` | Dashboard port |
| `NO_COLOR` | (unset) | Set to disable terminal colours |

Scope can also be confirmed interactively: the first time you run a goal for a domain, BugStrike asks once, saves it to `scope.txt`, and then works automatically inside that scope.

## Usage

```bash
sudo bugstrike up            # start OmniRoute + dashboard, open browser, tail live log
sudo bugstrike down          # stop dashboard and agent jobs (OmniRoute keeps running)
sudo bugstrike down --all    # stop everything, including OmniRoute
bugstrike status
bugstrike check
```

Natural language goals, the agents choose the tools:

```bash
bugstrike agent "example.com ki security check karo, kamzoriyan dhundo"
bugstrike agent "example.com ka origin IP dhundo" --max-steps 8
bugstrike agent "example.com full recon" --dry-run   # plan only, no tool runs
bugstrike agent "203.0.113.10 ki security check karo"  # IP target bhi chalta hai, domain nahi mangega
bugstrike chat                                       # interactive goals
bugstrike recon example.com
bugstrike origin example.com
bugstrike origin 203.0.113.10 --active   # IP input: direct classify (CDN/PaaS/origin-like)
bugstrike history
```

Or open the dashboard at `http://127.0.0.1:8765`, confirm scope, type a goal and press Run. Quick chips: Full Recon, OWASP Top 10, Server Check, Origin + Takeover.

## Commands

| Command | What it does |
|---|---|
| `bugstrike up [--no-browser] [--no-tail]` | Start OmniRoute + dashboard, open browser, tail the live log (Ctrl+C stops only the tail) |
| `bugstrike down [--all]` | Stop dashboard and agent jobs; `--all` also stops OmniRoute |
| `bugstrike status` | Dashboard / OmniRoute / scope / tools / privilege state |
| `bugstrike check` | Setup check: tools, scope, OmniRoute, root/sudo |
| `bugstrike doctor` | Root/sudo check: privileged tools, fallbacks, install state |
| `bugstrike scope` | Show confirmed scope |
| `bugstrike agents` | List the coordinator and specialized agents |
| `bugstrike models` | List models available through OmniRoute |
| `bugstrike tools [--category web]` | List registry tools, optionally by category |
| `bugstrike history [--limit 20]` | Recent scan history |
| `bugstrike ask "question" [--model NAME]` | Ask the OmniRoute model a question |
| `bugstrike recon example.com` | Full recon: subdomains, live hosts, URLs, nuclei |
| `bugstrike origin example.com` | Cloudflare origin IP candidates (passive-first) |
| `bugstrike agent "goal" [--max-steps 12] [--parallel 3] [--model NAME] [--dry-run] [--no-tech-first]` | Natural-language goal; agents choose tools, independent tools run in parallel |
| `bugstrike chat [--max-steps 12] [--parallel 3]` | Interactive agent session |

Run `bugstrike --help` or `bugstrike <command> --help` for exact flags.

## Agents and Skills

The coordinator routes work by goal and detected technology: WordPress goes to the WordPress agent, GraphQL/API to the API agent, Cloudflare origin work to the Takeover agent, server checks to the Server agent, and so on. Agents share findings on the blackboard; the coordinator checks results and reassigns incomplete tasks.

| Skill | File |
|---|---|
| Deep Recon | `skills/01-deep-recon.md` |
| Web Vuln Hunting | `skills/02-web-vuln-hunting.md` |
| API Security | `skills/03-api-security.md` |
| WordPress Deep | `skills/04-wordpress-deep.md` |
| Subdomain Takeover + Origin | `skills/05-subdomain-takeover-origin.md` |
| Server / Infra | `skills/06-server-infra.md` |

Drop a new `.md` skill into `skills/` and it is loaded into the agent prompt automatically. See `skills/SKILL-WRITER-PROMPT.md` for the format and `skills/README.md` for details.

## Tool Categories

383 built-in tools in the registry (count registry.py se generated hai; `bugstrike check` asal count dikhata hai) (plus author's own tools when present on Desktop), auto-installed when missing. Click a category to expand:

<details>
<summary><b>Web</b> — 54 tools</summary>

`anew`, `aquatone`, `arjun`, `burpsuite`, `cdncheck`, `chaos`, `clairvoyance`, `commix`, `corsy`, `dalfox`, `dirb`, `dirsearch`, `eyewitness`, `feroxbuster`, `ffuf`, `gau`, `gf`, `git-dumper`, `gobuster`, `gospider`, `gowitness`, `graphql-cop`, `hakrawler`, `httpx`, `interactsh-client`, `jaeles`, `jwt-tool`, `katana`, `mitmproxy`, `nikto`, `nosqlmap`, `notify`, `nuclei`, `paramspider`, `qsreplace`, `smuggler`, `sqlmap`, `sslscan`, `sslyze`, `testssl` … and 14 more

</details>

<details>
<summary><b>Network</b> — 39 tools</summary>

`alterx`, `amass`, `arp-scan`, `asnmap`, `assetfinder`, `autorecon`, `bettercap`, `bloodhound`, `certipy`, `dnsenum`, `dnsx`, `enum4linux`, `enum4linux-ng`, `fierce`, `findomain`, `httprobe`, `impacket`, `kerbrute`, `ldapsearch`, `masscan`, `massdns`, `naabu`, `nbtscan`, `netexec`, `nmap`, `nslookup`, `onesixtyone`, `puredns`, `responder`, `rpcclient`, `rustscan`, `shuffledns`, `smbmap`, `snmpwalk`, `subfinder`, `tcpdump`, `theharvester`, `tlsx`, `tshark`

</details>

<details>
<summary><b>CTF / Forensics</b> — 34 tools</summary>

`autopsy`, `bulk-extractor`, `chkrootkit`, `cyberchef`, `dcfldd`, `ddrescue`, `exiftool`, `extundelete`, `factordb`, `foremost`, `guymager`, `hashdeep`, `magicrescue`, `metagoofil`, `outguess`, `pdf-parser`, `pdfid`, `peepdf`, `photorec`, `recoverjpeg`, `regripper`, `rifiuti`, `rsactftool`, `safecopy`, `scalpel`, `scrounge-ntfs`, `sleuthkit`, `steghide`, `stegsolve`, `tcpflow`, `testdisk`, `xplico`, `yara`, `zsteg`

</details>

<details>
<summary><b>Auth / Password</b> — 27 tools</summary>

`brutespray`, `cewl`, `chntpw`, `crackmapexec`, `creddump`, `crowbar`, `crunch`, `evil-winrm`, `hash-identifier`, `hashcat`, `hashid`, `hydra`, `john`, `legba`, `maskprocessor`, `medusa`, `mimikatz`, `ncrack`, `ophcrack`, `pack`, `patator`, `pdfcrack`, `rainbowcrack`, `rsmangler`, `samdump2`, `seclists`, `wordlists`

</details>

<details>
<summary><b>Information Gathering</b> — 25 tools</summary>

`dmitry`, `dnsmap`, `dnsrecon`, `dnswalk`, `enumiax`, `fping`, `hping3`, `ike-scan`, `intrace`, `lbd`, `miranda`, `ncat`, `netdiscover`, `p0f`, `proxychains`, `smtp-user-enum`, `snmp-check`, `socat`, `ssldump`, `thc-ipv6`, `tor`, `unicornscan`, `urlcrazy`, `xprobe2`, `zenmap`

</details>

<details>
<summary><b>Wireless</b> — 24 tools</summary>

`aircrack-ng`, `airgeddon`, `asleap`, `bluelog`, `blueranger`, `bully`, `cowpatty`, `crackle`, `eapmd5pass`, `fern-wifi-cracker`, `hostapd-wpe`, `killerbee`, `kismet`, `mdk4`, `mfoc`, `mfterm`, `multimon-ng`, `pixiewps`, `pyrit`, `reaver`, `rfkill`, `spooftooph`, `wifiphisher`, `wifite`

</details>

<details>
<summary><b>Binary / Reverse</b> — 23 tools</summary>

`angr`, `binwalk`, `checksec`, `cutter`, `gdb`, `ghidra`, `ltrace`, `msfconsole`, `msfvenom`, `objdump`, `one-gadget`, `pwninit`, `pwntools`, `radare2`, `readelf`, `rizin`, `ropgadget`, `ropper`, `strace`, `strings`, `upx`, `volatility3`, `xxd`

</details>

<details>
<summary><b>Red Team</b> — 22 tools</summary>

`chisel`, `dnscat2`, `donut`, `frp`, `havoc`, `hoaxshell`, `iodine`, `ligolo-ng`, `mythic`, `ngrok`, `penelope`, `powershell-empire`, `pwncat`, `rubeus`, `sharphound`, `shellter`, `sliver`, `sshuttle`, `starkiller`, `unicorn`, `veil`, `villain`

</details>

<details>
<summary><b>WAPT</b> — 21 tools</summary>

`arachni`, `bypass-url-parser`, `cadaver`, `cmsmap`, `davtest`, `droopescan`, `feroxbuster-wapt`, `ffuf-postdata`, `grabber`, `graphw00f`, `inql`, `joomscan`, `kiterunner`, `nomore403`, `plecost`, `skipfish`, `uniscan`, `wafninja`, `webshells`, `weevely`, `xsser`

</details>

<details>
<summary><b>Cloud / Container</b> — 20 tools</summary>

`awscli`, `azure-cli`, `checkov`, `clair`, `cloudmapper`, `cloudsploit`, `docker`, `gcloud`, `hadolint`, `helm`, `kube-bench`, `kube-hunter`, `kubectl`, `opa`, `pacu`, `prowler`, `scoutsuite`, `snyk`, `terrascan`, `trivy`

</details>

<details>
<summary><b>OSINT</b> — 20 tools</summary>

`censys`, `curl`, `dig`, `git`, `gitleaks`, `gitrob`, `hakcheckurl`, `jq`, `maltego`, `recon-ng`, `sherlock`, `shodan`, `social-analyzer`, `spiderfoot`, `subjack`, `sublist3r`, `subzy`, `trufflehog`, `wget`, `whois`

</details>

<details>
<summary><b>Sniffing</b> — 15 tools</summary>

`driftnet`, `dsniff`, `ettercap`, `ferret-sidejack`, `hamster-sidejack`, `hexinject`, `macchanger`, `mitm6`, `netsniff-ng`, `scapy`, `sniffjoke`, `sslsplit`, `tcpreplay`, `wireshark`, `yersinia`

</details>

<details>
<summary><b>Post-Exploit</b> — 13 tools</summary>

`cryptcat`, `dbd`, `dns2tcp`, `laudanum`, `miredo`, `nishang`, `powersploit`, `proxytunnel`, `ptunnel`, `pwnat`, `sslh`, `stunnel`, `webacoo`

</details>

<details>
<summary><b>Database</b> — 11 tools</summary>

`bbqsql`, `dbpwaudit`, `hexorbase`, `jsql`, `mdb-sql`, `oscanner`, `sidguesser`, `sqldict`, `sqlninja`, `sqlsus`, `tnscmd10g`

</details>

<details>
<summary><b>Vulnerability</b> — 9 tools</summary>

`exploitdb`, `gvm`, `legion`, `lynis`, `openvas`, `routersploit`, `searchsploit`, `unix-privesc-check`, `vulscan`

</details>

<details>
<summary><b>Exploitation</b> — 9 tools</summary>

`beef-xss`, `cisco-auditing-tool`, `cisco-torch`, `jboss-autopwn`, `linux-exploit-suggester`, `shellnoob`, `termineter`, `websploit`, `winexe`

</details>

<details>
<summary><b>Reporting</b> — 8 tools</summary>

`cherrytree`, `cutycapt`, `dradis`, `keepnote`, `magictree`, `pandoc`, `pipal`, `recordmydesktop`

</details>

<details>
<summary><b>Metasploit</b> — 5 tools</summary>

`armitage`, `metasploit-framework`, `msfdb`, `msfpc`, `msfrpcd`

</details>

<details>
<summary><b>Social</b> — 4 tools</summary>

`evilginx`, `gophish`, `king-phisher`, `setoolkit`

</details>

## Allowed / Not Allowed

| ✅ Allowed | ❌ Not allowed |
|---|---|
| Testing systems you own | Testing third-party systems without written authorization |
| Bug bounty programs inside their published scope | Targets outside the confirmed scope |
| Lab / CTF / training environments | Destructive actions against production data |
| Client work with a signed scope | Hiding findings, or using them for extortion |

## Roadmap

- [x] Coordinator + 6 specialized agents with blackboard discussion
- [x] Per-domain memory and resume
- [x] OWASP Top 10 mapping and false-positive verification
- [x] Animated dashboard with agent discussion panel
- [x] Zenodo DOI for citable releases
- [ ] More skills: cloud, mobile, Active Directory
- [ ] Report export to PDF
- [ ] Multi-target campaign mode


## Reports and Memory

Each domain gets its own folder. Reports, history and memory stay together, and unfinished work resumes from the saved checkpoint:

```text
reports/
  example.com/
    agent-example-com-20261214-120000.html   <- default report, open in browser
    agent-example-com-20261214-120000.md
    memory.json
    notes.md
    history.jsonl
```

The default report is a single HTML file (severity cards, findings/vulnerabilities table, OK/FAIL steps, OWASP coverage, agent discussion; raw data collapsed at the bottom) with a Markdown copy alongside. No JSON report file is written; `memory.json`/`history.jsonl` remain internal state only. Reports include findings with evidence, false-positive verification status, OWASP Top 10 (A01-A10) mapping and coverage, and the agent discussion. `reports/`, `logs/` and `scope.txt` are gitignored; never commit real target data.

## MCP Server

Run the MCP server directly:

```bash
./venv/bin/python server.py
```

Example client config is in `mcp-config.example.json`. Replace the paths with your real BugStrike location and set your own key and scope:

```json
{
  "mcpServers": {
    "bugstrike": {
      "command": "/path/to/BugStrike/venv/bin/python",
      "args": ["/path/to/BugStrike/server.py"],
      "env": {
        "ALLOWED_SCOPE": "example.com",
        "AUTO_INSTALL": "1",
        "OMNIROUTER_API_KEY": "your-omniroute-api-key",
        "OMNIROUTER_BASE_URL": "http://localhost:20128/v1",
        "OMNIROUTER_DEFAULT_MODEL": "auto/best-free"
      }
    }
  }
}
```

MCP tools include scope confirmation, tool listing/install/running, recon and scan wrappers (nmap, nuclei, httpx, subfinder, amass, ffuf, sqlmap, dalfox, katana, and more), Cloudflare origin discovery, workflows, history, model listing/asking, setup check, Metasploit search/module helpers, and the privilege doctor. Every tool call is scope-checked.

## Troubleshooting

**Dashboard shows OmniRoute DOWN / 0 AI models / fallback mode**
Pehle `bugstrike setup` chalao. Agar wahan `reachable: False` hai to OmniRoute band hai: `omniroute serve --port 20128 --no-open` chalao aur us terminal ko chalta rehne do. Agar setup mein models aa rahe hain lekin dashboard phir bhi DOWN dikha raha hai, to dashboard purana process hai jis ke paas purani key hai: sirf `sudo bugstrike down` phir `sudo bugstrike up` karo (`--all` mat lagao, wo OmniRoute bhi band kar dega), phir page refresh karo. Poori tafseel [OmniRoute Setup](#omniroute-setup-the-ai-brain) mein hai.

**`sudo bugstrike up` says `command not found`**
Kali's sudo does not search `/usr/local/bin`. Re-run the system-wide install, which places the command in `/usr/bin`:

```bash
sudo bash install-cli.sh
sudo bugstrike up
```

**httpx fails with `No such option: -silent`**
You have the Python `httpx` package, not ProjectDiscovery httpx. BugStrike prefers `~/go/bin/httpx`; install the right one:

```bash
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
which -a httpx
```

**`bugstrike` command not found in a normal terminal**
`~/.local/bin` is not on your PATH. Add it and open a new terminal:

```bash
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.npm-global/bin:$PATH"
```

**Wrapper error about `venv/bin/python`**
The virtual environment is missing. Recreate it from the project folder:

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

**A tool is missing and auto-install could not finish**
User-level installs (Go, pipx, gem, GitHub releases) happen automatically. System packages need sudo; BugStrike shows the exact command, for example `sudo apt install -y <package>`, and continues with alternative tools meanwhile. Run `bugstrike doctor` to see privileged tools and their fallbacks.

**Scope prompt keeps appearing / target blocked**
Confirm the domain once when asked, or set `ALLOWED_SCOPE=example.com` in `.env`. Subdomains of a confirmed domain are included; look-alike domains are not.

**Dashboard port already in use**
Something else is on 8765, or an old dashboard is still running. Run `bugstrike down`, or use another port: `BUGSTRIKE_PORT=8766 bugstrike up`.

## Project Structure

```text
BugStrike/
  agent.py              natural-language agent, parallel tools, tech-first
  orchestrator.py       coordinator, blackboard, memory, OWASP mapping
  cli.py                terminal commands
  service.py            up / down / status
  web.py                dashboard server and API (stdlib only)
  web/                  dashboard UI (HTML/CSS/JS separate)
    dashboard.html
    dashboard.css
    dashboard.js
  registry.py           383 tools, auto-install recipes
  custom_tools.py       author's own tools registered into the registry
  kali_tools.py         tool wrappers, scope-checked execution
  workflows.py          multi-step recon / vuln workflows
  omnirouter.py         OmniRoute client
  scope.py              scope confirmation guard
  privileges.py         root detection, fallbacks, doctor
  flare.py              Cloudflare origin discovery
  reports.py            per-domain reports and history
  livelog.py            shared live log (terminal + browser)
  skills_loader.py      loads skills/*.md into the agent prompt
  config.py             .env / environment configuration, PATH setup
  server.py             MCP server
  bugstrike-wrapper.sh  command wrapper installed by install-cli.sh
  install-cli.sh        installs ~/.local/bin or /usr/bin command
  mcp-config.example.json
  AGENT_INSTRUCTIONS.md
  skills/               18 skills + README + SKILL-WRITER-PROMPT.md
  tests/                test suite
  docs/                 dashboard screenshot, architecture diagram
  .github/workflows/    CI (Python 3.10 / 3.11 / 3.12)
```

## Tests

```bash
./venv/bin/pip install pytest
./venv/bin/python -m pytest tests/ -q
```

## Contributing and Security

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Keep the confirmed-scope guard intact, add tests, and never commit `.env`, API keys, reports, logs or real target data.
- Security policy: see [SECURITY.md](SECURITY.md).
- Citation: see [CITATION.cff](CITATION.cff). Archived on Zenodo, DOI: [10.5281/zenodo.25270195](https://doi.org/10.5281/zenodo.25270195).

## Safety

- Only test systems you own or have written authorization to test.
- Scope must be confirmed once; subdomains are included, outside-scope targets are blocked.
- API keys live only in `.env`, never in code or reports.
- Keep the dashboard on `127.0.0.1` and set an OmniRoute admin password / API key.

## License

MIT. See [LICENSE](LICENSE).

## Author

Muhammad Huzaifa Khan ([@huzaifa818](https://github.com/huzaifa818)), cybersecurity researcher, CEH, VAPT / penetration tester.
