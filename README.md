# BugStrike

Multi-agent AI security testing framework for Kali Linux. A coordinator agent plans the work, assigns specialized agents, they discuss findings on a shared blackboard, verify false positives, and remember each domain so unfinished work resumes where it stopped.

> Authorized security testing only. BugStrike requires a confirmed scope (domain + subdomains) before any tool runs.

![BugStrike Dashboard](docs/dashboard.png)

## Features

- **7 agents:** Coordinator + Deep Recon, Web Vuln Hunting, API Security, WordPress Deep, Subdomain Takeover + Origin, Server / Infra
- **Agent discussion:** shared blackboard, coordinator checks work and reassigns incomplete tasks
- **False-positive verification:** findings are re-verified with a second method before severity is confirmed; unverified findings are marked potential
- **Per-domain memory:** `reports/<domain>/memory.json` + `notes.md`, resume unfinished work
- **Coverage:** website vulnerabilities, server/infrastructure (ports, services, TLS, DNS, SPF/DKIM/DMARC), OWASP Top 10 (A01-A10) mapping in reports
- **385-tool registry** with auto-install (Go, pipx, gem, GitHub releases) when a tool is missing
- **Technology-first:** fingerprint (whatweb + httpx + headers + wafw00f) before choosing tools, no blind scanning
- **Parallel tools:** up to 3 independent tools at once, live in terminal and browser
- **Animated dashboard** at `http://127.0.0.1:8765` with agent cards, discussion panel and live log
- **MCP server** for Claude Code / Cline and other MCP clients
- **Zero refusal inside confirmed scope:** try, install, alternative tool, adapt. Outside scope stays blocked.

## Architecture

![BugStrike Architecture](docs/architecture.png)

```mermaid
flowchart LR
    U[User: Terminal / Browser] --> D[Dashboard + CLI<br/>127.0.0.1:8765]
    D --> C[Coordinator Agent<br/>plan / check / reassign]
    C <--> O[OmniRoute Brain<br/>localhost:20128/v1]
    C --> A[Specialized Agents<br/>Recon | Web | API | WordPress<br/>Takeover | Server]
    A <--> B[Shared Blackboard<br/>discussion + FP verify]
    A --> S[Skills<br/>OWASP Top 10]
    A --> T[385 Tools Registry<br/>auto-install, parallel x3]
    T --> G[Scope Guard<br/>confirm once + subdomains]
    A --> R[Reports + Memory<br/>reports/&lt;domain&gt;/ resume]
```

## OmniRoute Setup (the AI brain)

BugStrike uses [OmniRoute](https://github.com/diegosouzapw/OmniRoute) as a local OpenAI-compatible AI gateway, so free-tier models from multiple providers work through one API.

### 1. Install OmniRoute

```bash
npm install -g omniroute
```

If npm global bin is not on your PATH:

```bash
export PATH="$HOME/.npm-global/bin:$HOME/go/bin:$HOME/.local/bin:$PATH"
```

### 2. Start OmniRoute

```bash
omniroute serve --port 20128 --no-open
```

Dashboard: `http://localhost:20128`  
API base URL: `http://localhost:20128/v1`

### 3. Add providers and set a password

Open the OmniRoute dashboard, add your provider API keys (for example Gemini, Groq, OpenRouter, NVIDIA free tiers), and **set an admin password / require an API key**. Do not leave it open on your network.

### 4. Connect BugStrike to OmniRoute

```bash
cp .env.example .env
```

Edit `.env`:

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

## Install BugStrike

```bash
git clone https://github.com/huzaifa818/BugStrike.git
cd BugStrike
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
cp .env.example .env   # then edit .env as above
bash install-cli.sh
```

For full permission mode (root tools like nmap SYN scan, masscan, responder):

```bash
sudo bash install-cli.sh
sudo bugstrike up
```

## Usage

```bash
sudo bugstrike up          # start OmniRoute + dashboard, open browser
sudo bugstrike down        # stop dashboard and agent jobs
sudo bugstrike down --all  # stop everything, including OmniRoute
bugstrike status
bugstrike agents
bugstrike tools
bugstrike check
```

Natural language goals, the agents choose the tools:

```bash
bugstrike agent "example.com ki security check karo, kamzoriyan dhundo"
bugstrike agent "example.com ka origin IP dhundo" --max-steps 8
bugstrike chat
bugstrike recon example.com
bugstrike origin example.com
bugstrike history
```

Or open the dashboard at `http://127.0.0.1:8765`, confirm scope, type a goal and press Run. Quick chips: Full Recon, OWASP Top 10, Server Check, Origin + Takeover.

## Skills

| Skill | File |
|---|---|
| Deep Recon | `skills/01-deep-recon.md` |
| Web Vuln Hunting | `skills/02-web-vuln-hunting.md` |
| API Security | `skills/03-api-security.md` |
| WordPress Deep | `skills/04-wordpress-deep.md` |
| Subdomain Takeover + Origin | `skills/05-subdomain-takeover-origin.md` |
| Server / Infra | `skills/06-server-infra.md` |

Drop a new `.md` skill into `skills/` and it is loaded into the agent prompt automatically. See `skills/SKILL-WRITER-PROMPT.md`.

## Reports and Memory

```text
reports/
  example.com/
    agent-example-com-20261214-120000.md
    agent-example-com-20261214-120000.json
    memory.json
    notes.md
    history.jsonl
```

## MCP Server

```bash
./venv/bin/python server.py
```

Example client config: `mcp-config.example.json`.

## Project Structure

```text
BugStrike/
  agent.py            natural-language agent, parallel tools, tech-first
  orchestrator.py     coordinator, blackboard, memory, OWASP mapping
  cli.py              terminal commands
  service.py          up / down / status
  web.py + web/       dashboard server and UI (HTML/CSS/JS separate)
  registry.py         385 tools, auto-install recipes
  kali_tools.py       tool wrappers
  omnirouter.py       OmniRoute client
  scope.py            scope confirmation guard
  privileges.py       root detection and fallbacks
  flare.py            Cloudflare origin discovery
  reports.py          per-domain reports
  server.py           MCP server
  skills/             6 savage skills
  tests/              test suite
  docs/               dashboard screenshot, architecture diagram
```

## Tests

```bash
./venv/bin/python -m pytest tests/ -q
```

## Safety

- Only test systems you own or have written authorization to test.
- Scope must be confirmed once; subdomains are included, outside-scope targets are blocked.
- API keys live only in `.env`, never in code or reports.

## License

MIT. See [LICENSE](LICENSE).

## Author

Muhammad Huzaifa Khan ([@huzaifa818](https://github.com/huzaifa818)), cybersecurity researcher, CEH, VAPT / penetration tester.
