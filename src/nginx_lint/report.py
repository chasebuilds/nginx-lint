"""Text, JSON and SARIF 2.1.0 output."""

from __future__ import annotations

import json

from . import __version__
from .core import Result
from .rules import RULES, SEVERITIES

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def counts(results: list[Result]) -> dict[str, int]:
    c = dict.fromkeys(SEVERITIES, 0)
    for r in results:
        for f in r.findings:
            c[f.severity] += 1
    return c


def to_text(results: list[Result]) -> str:
    lines = []
    for r in results:
        if r.error:
            lines.append(f"error: {r.error}")
            continue
        for f in r.findings:
            lines.append(f"{f.file}:{f.line}:{f.col}: {f.severity.upper()} {f.rule} {RULES[f.rule].slug}: {f.message}")
            lines.append(f"    fix: {RULES[f.rule].fix}")
    c = counts(results)
    total = sum(c.values())
    lines.append(f"{total} finding{'s' if total != 1 else ''} "
                 f"({', '.join(f'{c[s]} {s}' for s in reversed(SEVERITIES))}) in {sum(len(r.files) for r in results)} file(s)")
    return "\n".join(lines) + "\n"


def to_json(results: list[Result]) -> str:
    out = {
        "tool": "nginx-lint", "version": __version__, "summary": counts(results),
        "configs": [{
            "entry": r.entry, "files": r.files,
            "error": None if r.error is None else {"file": r.error.file, "line": r.error.line, "col": r.error.col, "message": r.error.msg},
            "servers": [{"label": s.label(), "names": s.names,
                         "listen": [{"addr": lst.addr, "port": lst.port, "ssl": lst.ssl, "default": lst.default} for lst in s.listens],
                         "file": s.directive.file, "line": s.directive.line,
                         "locations": [loc.label() for loc in s.all_locations()]} for s in (r.model.servers if r.model else [])],
            "findings": [f.to_dict() for f in r.findings],
        } for r in results],
    }
    return json.dumps(out, indent=2) + "\n"


def to_sarif(results: list[Result]) -> str:
    rule_ids = list(RULES)
    rules = [{
        "id": r.id, "name": r.slug,
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.explanation},
        "help": {"text": f"Fix: {r.fix}"},
        "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {"severity": r.severity, **({"reference": r.reference} if r.reference else {})},
    } for r in RULES.values()]
    sarif_results = []
    notifications = []
    for res in results:
        if res.error:
            notifications.append({"level": "error", "message": {"text": res.error.msg},
                                  "locations": [_loc(res.error.file, res.error.line, res.error.col)]})
        for f in res.findings:
            sarif_results.append({
                "ruleId": f.rule, "ruleIndex": rule_ids.index(f.rule), "level": SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [_loc(f.file, f.line, f.col)],
                "properties": {"severity": f.severity, "server": f.server},
            })
    run = {
        "tool": {"driver": {"name": "nginx-lint", "version": __version__, "rules": rules}},
        "results": sarif_results,
        "invocations": [{"executionSuccessful": not notifications, "toolExecutionNotifications": notifications}],
    }
    return json.dumps({"version": "2.1.0", "runs": [run]}, indent=2) + "\n"


def _loc(file: str, line: int, col: int) -> dict:
    region = {"startLine": max(line, 1), "startColumn": max(col, 1)}
    return {"physicalLocation": {"artifactLocation": {"uri": file}, "region": region}}
