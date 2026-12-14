"""BugStrike shared live log: terminal aur browser dono ek hi log dekhte hain.

Har agent/service line logs/live.log mein append hoti hai (ANSI codes saaf
karke browser ke liye, terminal par rang ke saath). Browser SSE/poll se
yehi file parhta hai, terminal `bugstrike up` ke baad yehi tail karta hai.
"""
import re
import threading
import time
from pathlib import Path

import config

LIVE_LOG = config.LOG_DIR / "live.log"
_ANSI = re.compile(r"\033\[[0-9;]*m")
_lock = threading.Lock()
_seq = [0]


def clean(text):
    return _ANSI.sub("", str(text))


def log_line(text):
    """Ek line shared log mein likho, sequence number ke saath return karo."""
    line = clean(text).rstrip("\n")
    with _lock:
        seq = max(_seq[0], last_seq()) + 1
        _seq[0] = seq
        try:
            with open(LIVE_LOG, "a", encoding="utf-8", errors="ignore") as f:
                f.write(f"{seq}\t{time.strftime('%H:%M:%S')}\t{line}\n")
        except OSError:
            pass
    return seq


def read_since(since=0, limit=500):
    """since sequence ke baad ki lines: [{seq, time, text}]"""
    if not LIVE_LOG.exists():
        return []
    out = []
    try:
        lines = LIVE_LOG.read_text(errors="ignore").splitlines()
    except OSError:
        return []
    for raw in lines:
        parts = raw.split("\t", 2)
        if len(parts) != 3:
            continue
        try:
            seq = int(parts[0])
        except ValueError:
            continue
        if seq > since:
            out.append({"seq": seq, "time": parts[1], "text": parts[2]})
    return out[-limit:]


def last_seq():
    rows = read_since(0, limit=1)
    # read_since limit tail deta hai; asal last seq file ki aakhri line se
    if not LIVE_LOG.exists():
        return 0
    try:
        lines = LIVE_LOG.read_text(errors="ignore").splitlines()
    except OSError:
        return 0
    for raw in reversed(lines):
        parts = raw.split("\t", 2)
        if len(parts) == 3 and parts[0].isdigit():
            return int(parts[0])
    return 0


def init_seq():
    _seq[0] = last_seq()
    return _seq[0]


class Tee:
    """File-like: terminal par bhi likho, shared log mein bhi (line by line)."""

    def __init__(self, stream=None):
        self.stream = stream
        self._buf = ""

    def write(self, text):
        if self.stream is not None:
            self.stream.write(text)
            self.stream.flush()
        self._buf += clean(text)
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line.strip():
                log_line(line)
        return len(text)

    def flush(self):
        if self.stream is not None:
            self.stream.flush()
        if self._buf.strip():
            log_line(self._buf)
            self._buf = ""

    def isatty(self):
        return bool(self.stream and getattr(self.stream, "isatty", lambda: False)())
