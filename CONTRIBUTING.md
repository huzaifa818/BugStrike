# Contributing

Thanks for helping improve BugStrike.

1. Fork the repo and create a branch.
2. Keep changes focused. Add or update tests in `tests/`.
3. Run `./venv/bin/python -m pytest tests/ -q`.
4. Never commit `.env`, API keys, reports, logs, or real target data.
5. New skills go in `skills/` as Markdown, following `skills/SKILL-WRITER-PROMPT.md`.
6. New tools go in `registry.py` with a working user-level auto-install recipe where possible.

Authorized testing only: contributions must keep the confirmed-scope guard intact.
