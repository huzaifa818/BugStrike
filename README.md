# BugStrike

[![Tests](https://github.com/huzaifa818/BugStrike/actions/workflows/tests.yml/badge.svg)](https://github.com/huzaifa818/BugStrike/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10-3.12](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](#requirements)
[![Kali Linux](https://img.shields.io/badge/platform-Kali%20Linux-557C94.svg)](#requirements)

Multi-agent AI security testing framework for Kali Linux. A coordinator agent plans the work, assigns specialized agents, they discuss findings on a shared blackboard, verify false positives, and remember each domain so unfinished work resumes where it stopped.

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
- **386-tool registry** with auto-install (Go, pipx, gem, GitHub releases) when a tool is missing. How many are already installed depends on your Kali setup; run `bugstrike check` to see your count.
- **Technology-first:** fingerprint (whatweb + httpx + headers + wafw00f) before choosing tools, no blind scanning
- **Parallel tools:** up to 3 independent tools at once by default, live in terminal and browser
- **Animated dashboard** at `http://127.0.0.1:8765` with agent cards, discussion panel and live log
- **MCP server** (`server.py`) for Claude Code / Cline and other MCP clients
- **Zero refusal inside confirmed scope:** try, install, alternative tool, adapt. Outside scope stays blocked.
- **Root-aware:** `sudo bugstrike up` for privileged tools (nmap SYN scan, masscan, responder); without root it uses fallbacks and shows the exact sudo command instead of stopping

## Architecture

![BugStrike Architecture](docs/architecture.png)

```mermaid
flowchart LR
    U[User: Terminal / Browser] --> D[Dashboard + CLI<br/>127.0.0.1:8765]
    D --> C[Coordinator Agent<br/>plan / assign / check / reassign]
    C <--> O[OmniRoute Brain<br/>localhost:20128/v1]
    C --> A[Specialized Agents<br/>Recon | Web | API | WordPress<br/>Takeover | Server]
    A <--> B[Shared Blackboard<br/>discussion + FP verify]
    A --> S[Skills - 6<br/>OWASP Top 10]
    A --> T[386 Tools Registry<br/>auto-install, parallel x3]
    G[Scope Guard<br/>confirm once + subdomains] --> T
    B --> R[Reports + Memory<br/>reports/&lt;domain&gt;/ resume]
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

BugStrike runs from a project virtual environment. The `bugstrike` command wrapper calls `venv/bin/python`, so create the venv **before** running `install-cli.sh`.

```bash
git clone https://github.com/huzaifa818/BugStrike.git
cd BugStrike
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
cp .env.example .env        # then edit .env, see Configuration
bash install-cli.sh         # installs ~/.local/bin/bugstrike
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

### 1. Install OmniRoute

```bash
npm config set prefix "$HOME/.npm-global"
npm install -g omniroute
```

### 2. Start OmniRoute

```bash
omniroute serve --port 20128 --no-open
```

Dashboard: `http://localhost:20128`
API base URL: `http://localhost:20128/v1`

`bugstrike up` also starts OmniRoute for you if it is down.

### 3. Add providers and set a password

Open the OmniRoute dashboard, add your provider API keys (for example Gemini, Groq, OpenRouter, NVIDIA free tiers), and **set an admin password / require an API key**. Do not leave it open on your network.

### 4. Connect BugStrike to OmniRoute

Edit `.env` in the BugStrike folder:

```ini
OMNIROUTER_API_KEY=your-omniroute-api-key
OMNIROUTER_BASE_URL=http://localhost:20128/v1
OMNIROUTER_DEFAULT_MODEL=auto/best-free
ALLOWED_SCOPE=
AUTO_INSTALL=1
```

Never commit `.env`. It is already in `.gitignore`.

### 5. Verify the connection

```bash
bugstrike check
bugstrike models
bugstrike ask "Say BugStrike OK"
```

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
bugstrike chat                                       # interactive goals
bugstrike recon example.com
bugstrike origin example.com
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

## Reports and Memory

Each domain gets its own folder. Reports, history and memory stay together, and unfinished work resumes from the saved checkpoint:

```text
reports/
  example.com/
    agent-example-com-20261214-120000.md
    agent-example-com-20261214-120000.json
    memory.json
    notes.md
    history.jsonl
```

Reports include findings with evidence, false-positive verification status, OWASP Top 10 (A01-A10) mapping and coverage, and the agent discussion. `reports/`, `logs/` and `scope.txt` are gitignored; never commit real target data.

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
OmniRoute is not running or has no providers. Start it with `omniroute serve --port 20128 --no-open`, or restart everything: `sudo bugstrike down --all` then `sudo bugstrike up`. Then check `bugstrike models`.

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
  registry.py           386 tools, auto-install recipes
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
  skills/               6 skills + README + SKILL-WRITER-PROMPT.md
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
- Citation: see [CITATION.cff](CITATION.cff).

## Safety

- Only test systems you own or have written authorization to test.
- Scope must be confirmed once; subdomains are included, outside-scope targets are blocked.
- API keys live only in `.env`, never in code or reports.
- Keep the dashboard on `127.0.0.1` and set an OmniRoute admin password / API key.

## License

MIT. See [LICENSE](LICENSE).

## Author

Muhammad Huzaifa Khan ([@huzaifa818](https://github.com/huzaifa818)), cybersecurity researcher, CEH, VAPT / penetration tester.
