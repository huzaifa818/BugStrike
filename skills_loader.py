"""BugStrike skills loader: skills/ folder mein apni skills dalo, agent parh lega.

Har skill ek .md file hai skills/ mein (ya skills/<name>/SKILL.md).
Agent system prompt mein saari skills jud jati hain. Skill likhwane ka
prompt template: skills/SKILL-WRITER-PROMPT.md
"""
import re
from pathlib import Path

import config

SKILLS_DIR = config.BASE_DIR / "skills"
_MAX_CHARS = 60000


def list_skills():
    if not SKILLS_DIR.exists():
        return []
    out = []
    for p in sorted(SKILLS_DIR.rglob("*.md")):
        if p.name in ("README.md", "SKILL-WRITER-PROMPT.md"):
            continue
        title = p.stem
        try:
            for line in p.read_text(errors="ignore").splitlines():
                if line.startswith("# "):
                    title = line[2:].strip()
                    break
        except OSError:
            pass
        out.append({"name": p.stem, "title": title,
                    "path": str(p.relative_to(config.BASE_DIR))})
    return out


def load_relevant_skills_text(goal="", tech="", limit=4):
    """Sirf goal/tech se relevant skills prompt mein (sab 18 nahi)."""
    words={w for w in re.findall(r"[a-z]{3,}", (goal+" "+str(tech)).lower())}
    scored=[]
    for s in list_skills():
        text=(config.BASE_DIR/s["path"]).read_text(errors="ignore")
        score=sum(1 for w in words if w in (s["name"]+" "+s["title"]+" "+text[:2000]).lower())
        scored.append((score,s,text))
    scored.sort(key=lambda x:-x[0])
    chosen=[x for x in scored if x[0]>0][:limit] or scored[:2]
    return "".join(f"\n\n## Skill: {s['title']}\n{t.strip()[:6000]}" for _,s,t in chosen)

def load_skills_text():
    """Saari skills ka text ek saath (agent prompt ke liye)."""
    parts, total = [], 0
    for s in list_skills():
        p = config.BASE_DIR / s["path"]
        try:
            text = p.read_text(errors="ignore").strip()
        except OSError:
            continue
        if not text:
            continue
        chunk = f"\n\n## Skill: {s['title']}\n{text}"
        if total + len(chunk) > _MAX_CHARS:
            chunk = chunk[: _MAX_CHARS - total]
        parts.append(chunk)
        total += len(chunk)
        if total >= _MAX_CHARS:
            break
    return "".join(parts)
