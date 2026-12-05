"""Self-contained frosted-glass HTML report (no external URLs, light and dark)."""

from __future__ import annotations

import json
from dataclasses import asdict
from importlib.resources import files

from .core import Result
from .report import to_json
from .rules import RULES


def to_html(results: list[Result]) -> str:
    data = json.loads(to_json(results))
    data["rules"] = [asdict(r) for r in RULES.values()]
    blob = json.dumps(data).replace("</", "<\\/").replace("<!--", "<\\!--")
    template = files("nginx_lint").joinpath("templates/report.html").read_text(encoding="utf-8")
    return template.replace("__DATA__", blob)
