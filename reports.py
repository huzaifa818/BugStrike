"""Report saving + scan history. Har domain ki reports reports/<domain>/ mein."""
import html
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


_SEV_COLORS = {"critical": "#dc2626", "high": "#ea580c", "medium": "#d97706",
               "low": "#2563eb", "info": "#64748b", "informational": "#64748b"}


def _e(v):
    return html.escape(str(v if v is not None else ""))


def render_html(name, data, ts):
    """Default report: ek hi HTML file, browser mein khulti hai.
    Bugs/vulns severity rang ke saath upar, phir steps/discussion/raw."""
    d = data if isinstance(data, dict) else {"result": data}
    findings = d.get("findings") or []
    counts = {}
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
    cards = "".join(
        f'<div class="card"><b style="color:{_SEV_COLORS.get(k, "#64748b")}">'
        f'{v}</b><span>{_e(k.upper())}</span></div>'
        for k, v in sorted(counts.items(),
                           key=lambda kv: list(_SEV_COLORS).index(kv[0])
                           if kv[0] in _SEV_COLORS else 99))
    if not findings:
        cards = '<div class="card"><b>0</b><span>NO FINDINGS</span></div>'
    rows = ""
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        ow = ", ".join(f"{o.get('id','')} {o.get('name','')}"
                       for o in f.get("owasp", [])) or "-"
        rows += (f'<tr><td><span class="sev" style="background:'
                 f'{_SEV_COLORS.get(sev, "#64748b")}">{_e(sev.upper())}</span></td>'
                 f"<td>{_e(f.get('title'))}</td>"
                 f"<td>{'verified' if f.get('verified') else 'unverified/potential'}</td>"
                 f"<td>{_e(ow)}</td><td>{_e(', '.join(f.get('sources', [])))}</td></tr>")
    steps = ""
    for st in d.get("steps") or []:
        ok = st.get("ok") is not False
        steps += (f'<tr><td class="{"ok" if ok else "fail"}">'
                  f'{"OK" if ok else "FAIL"}</td><td>{_e(st.get("step"))}</td>'
                  f"<td>{_e(st.get('action'))}</td><td>{_e(st.get('target',''))}</td>"
                  f"<td>{_e(str(st.get('result',''))[:300])}</td></tr>")
    failed = [st for st in d.get("steps") or [] if st.get("ok") is False]
    owasp = "".join(f"<li>{_e(c.get('id'))} {_e(c.get('name'))}: "
                    f"<b>{_e(c.get('status'))}</b></li>"
                    for c in d.get("owasp_coverage") or [])
    orch = d.get("orchestrator") if isinstance(d.get("orchestrator"), dict) else {}
    pending = "".join(f"<li>{_e(t)}</li>" for t in orch.get("pending_tasks") or [])
    disc = "".join(f"<li><b>[{_e(m.get('agent'))}]</b> {_e(m.get('text'))}</li>"
                   for m in d.get("discussion") or [])
    target = d.get("target") or d.get("domain") or d.get("host") or ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>BugStrike report: {_e(name)}</title><style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}}
h1{{color:#22d3ee}}h2{{color:#67e8f9;margin-top:28px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #334155;padding:8px;text-align:left;vertical-align:top}}
.sev{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:700}}
.cards{{display:flex;gap:12px;flex-wrap:wrap}}.card{{background:#1e293b;border:1px solid #334155;
border-radius:12px;padding:14px 20px;text-align:center}}.card b{{display:block;font-size:28px}}
.card span{{font-size:11px;letter-spacing:1px;color:#94a3b8}}.ok{{color:#4ade80;font-weight:700}}
.fail{{color:#f87171;font-weight:700}}.warn{{background:#7f1d1d;padding:10px;border-radius:8px}}
pre{{background:#020617;padding:12px;overflow:auto;border-radius:8px}}a{{color:#22d3ee}}
</style></head><body>
<h1>BugStrike report: {_e(name)}</h1>
<p>Target: <b>{_e(target)}</b> &middot; Generated: {_e(ts)} &middot;
Authorized testing only, confirmed scope. Findings manual verify karo,
unverified/potential proof nahi hai.</p>
<div class="cards">{cards}</div>
{f'<h2>Summary</h2><p>{_e(d.get("summary"))}</p>' if d.get("summary") else ""}
<h2>Findings / Vulnerabilities</h2>
{f'<table><tr><th>Severity</th><th>Title</th><th>Status</th><th>OWASP</th><th>Sources</th></tr>{rows}</table>' if rows else "<p>Koi finding nahi mili.</p>"}
{f'<h2>OWASP Top 10 coverage</h2><ul>{owasp}</ul>' if owasp else ""}
{f'<h2>Steps (OK / FAIL)</h2><table><tr><th>State</th><th>#</th><th>Action</th><th>Target</th><th>Result</th></tr>{steps}</table>' if steps else ""}
{f'<p class="warn">WARNING: {len(failed)} step(s) fail hue, un ka kaam complete nahi samjho.</p>' if failed else ""}
{f'<h2>Pending tasks (adhoora kaam)</h2><ul>{pending}</ul>' if pending else ""}
{f'<h2>Agent discussion</h2><ul>{disc}</ul>' if disc else ""}
<h2>Raw data</h2><details><summary>Show raw</summary>
<pre>{_e(json.dumps(d, indent=2, default=str)[:20000])}</pre></details>
</body></html>"""


def save_report(name: str, data) -> dict:
    ts = time.strftime("%Y%m%d-%H%M%S")
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in name)[:60]
    folder = report_dir(domain_of(name, data))
    # Default report HTML hai (browser mein khulta hai); JSON report file
    # nahi banti. Markdown saath rehta hai terminal/GitHub ke liye.
    html_path = folder / f"{safe}-{ts}.html"
    md_path = folder / f"{safe}-{ts}.md"
    html_path.write_text(render_html(name, data, ts))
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
    return {"html": str(html_path), "markdown": str(md_path)}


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
