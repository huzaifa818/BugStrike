"""Report saving + scan history. Har domain ki reports reports/<domain>/ mein."""
import json
import re
import time
from pathlib import Path
from urllib.parse import urlparse

import config


def domain_of(name="", data=None):
    """Report kis domain ki hai: data target/url/host, warna naam se."""
    cand = ""
    if isinstance(data, dict):
        for k in ("target", "domain", "host", "url"):
            if data.get(k):
                cand = str(data[k]); break
    if not cand and name:
        m = re.search(r"([a-z0-9-]+\.[a-z]{2,})", str(name).lower())
        cand = m.group(1) if m else str(name)
    if "://" in cand:
        cand = urlparse(cand).hostname or cand
    cand = cand.split("/")[0].split(":")[0].strip().lower()
    cand = re.sub(r"[^a-z0-9.-]", "-", cand).strip("-.")
    return cand or "misc"


def report_dir(domain):
    d = config.REPORT_DIR / domain
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_report(name: str, data) -> dict:
    ts = time.strftime("%Y%m%d-%H%M%S")
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in name)[:60]
    folder = report_dir(domain_of(name, data))
    json_path = folder / f"{safe}-{ts}.json"
    md_path = folder / f"{safe}-{ts}.md"
    json_path.write_text(json.dumps(data, indent=2, default=str))
    md = [f"# BugStrike report: {name}", "", f"Generated: {ts}", ""]
    if isinstance(data, dict) and data.get("summary"):
        md += ["## Summary", str(data["summary"]), ""]
    if isinstance(data, dict) and data.get("findings"):
        md.append("## Findings (OWASP Top 10 mapped)")
        for f in data["findings"]:
            ow = ", ".join(f"{o['id']} {o['name']}" for o in f.get("owasp", [])) or "-"
            md.append(f"- [{'verified' if f.get('verified') else 'unverified/potential'}]"
                      f"[{f.get('severity')}] {f.get('title')}  | OWASP: {ow}"
                      f"  | sources: {', '.join(f.get('sources', []))}")
        md.append("")
    if isinstance(data, dict) and data.get("owasp_coverage"):
        md.append("## OWASP Top 10 coverage")
        for c in data["owasp_coverage"]:
            md.append(f"- {c['id']} {c['name']}: {c['status']}")
        md.append("")
    if isinstance(data, dict) and data.get("steps"):
        # har step OK/FAIL saaf dikhe: fail hua ports scan report mein
        # chhupna nahi chahiye, warna report jhooti complete lagti hai
        md.append("## Steps (OK / FAIL)")
        for s in data["steps"]:
            state = "FAIL" if s.get("ok") is False else "OK"
            md.append(f"- [{state}] step {s.get('step')}: {s.get('action')} "
                      f"{s.get('target', '')} - {str(s.get('result', ''))[:200]}")
        failed = [s for s in data["steps"] if s.get("ok") is False]
        if failed:
            md.append(f"- WARNING: {len(failed)} step(s) fail hue, "
                      "un ka kaam complete nahi samjho.")
        md.append("")
    orch = data.get("orchestrator") if isinstance(data, dict) else None
    if isinstance(orch, dict) and orch.get("pending_tasks"):
        md.append("## Pending tasks (adhoora kaam)")
        md += [f"- {t}" for t in orch["pending_tasks"]] + [""]
    if isinstance(data, dict) and data.get("discussion"):
        md.append("## Agent discussion (coordinator + specialized agents)")
        for m in data["discussion"]:
            md.append(f"- [{m.get('agent')}] {m.get('text')}")
        md.append("")
    md += ["## Raw data", "```json",
           json.dumps(data, indent=2, default=str)[:20000], "```", ""]
    md_path.write_text("\n".join(md))
    return {"json": str(json_path), "markdown": str(md_path)}


def log_history(entry: dict) -> None:
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), **entry}
    with open(config.LOG_DIR / "history.jsonl", "a") as f:
        f.write(json.dumps(entry, default=str) + "\n")
    # Domain-wise history bhi: reports/<domain>/history.jsonl
    try:
        dom = domain_of("", entry)
        if "." in dom:
            with open(report_dir(dom) / "history.jsonl", "a") as f:
                f.write(json.dumps(entry, default=str) + "\n")
    except Exception:
        pass


def read_history(limit: int = 20) -> list:
    path = config.LOG_DIR / "history.jsonl"
    if not path.exists():
        return []
    lines = path.read_text(errors="ignore").splitlines()[-limit:]
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out
