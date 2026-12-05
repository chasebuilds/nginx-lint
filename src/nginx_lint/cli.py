"""Command line: check, explain, rules, eval."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .core import analyze
from .model import HANDLERS, match_location, select_server
from .rules import RULES, SEVERITIES

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _write(text: str, out: str | None) -> None:
    if out:
        p = Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def _ids(s: str | None) -> set[str] | None:
    if not s:
        return None
    ids = {x.strip().upper() for x in s.split(",") if x.strip()}
    unknown = ids - set(RULES)
    if unknown:
        raise SystemExit(f"nginx-lint: unknown rule id(s): {', '.join(sorted(unknown))}")
    return ids


def cmd_check(a: argparse.Namespace) -> int:
    from .html_report import to_html
    from .report import to_json, to_sarif, to_text

    results = [analyze(p, a.root, _ids(a.only), _ids(a.disable)) for p in a.configs]
    render = {"text": to_text, "json": to_json, "sarif": to_sarif, "html": to_html}[a.format]
    _write(render(results), a.output)
    if any(r.error for r in results):
        if a.format != "text" or a.output:
            for r in results:
                if r.error:
                    print(f"nginx-lint: {r.error}", file=sys.stderr)
        return EXIT_ERROR
    if a.fail_on == "none":
        return EXIT_OK
    threshold = SEVERITIES.index(a.fail_on)
    worst = max((SEVERITIES.index(f.severity) for r in results for f in r.findings), default=-1)
    return EXIT_FINDINGS if worst >= threshold else EXIT_OK


def cmd_explain(a: argparse.Namespace) -> int:
    res = analyze(a.config, a.root)
    if res.error:
        print(f"nginx-lint: {res.error}", file=sys.stderr)
        return EXIT_ERROR
    assert res.model is not None
    host, port = a.host, a.port
    if ":" in host and not host.startswith("["):
        host, p = host.rsplit(":", 1)
        port = int(p)
    uri = a.uri.split("?", 1)[0]
    if not uri.startswith("/"):
        uri = "/" + uri
    choice = select_server(res.model, host, port)
    out = {"host": host, "port": port, "uri": uri, "server": None, "server_reason": choice.reason, "location": None, "steps": [],
           "effective": {}}
    if choice.server:
        s = choice.server
        out["server"] = {"label": s.label(), "where": s.directive.where()}
        loc = match_location(s, uri)
        out["steps"] = loc.steps
        ctx = loc.location.ctx if loc.location else s.ctx
        if loc.location:
            out["location"] = {"label": " > ".join(x.label() for x in loc.chain), "where": loc.location.directive.where()}
        eff = {}
        for name in ("root", "alias", *HANDLERS, "return", "rewrite", "try_files", "autoindex", "client_max_body_size", "server_tokens", "deny"):
            ds = ctx.effective(name)
            if ds:
                eff[name] = [" ".join(d.args) + f"   ({d.where()})" for d in ds]
        eff["add_header"] = [" ".join(d.args) + f"   ({d.where()})" for d in ctx.effective_headers()]
        out["effective"] = eff
    if a.format == "json":
        print(json.dumps(out, indent=2))
        return EXIT_OK
    print(f"request  {host}:{port} {uri}")
    print(f"server   {out['server']['label'] + '  ' + out['server']['where'] if out['server'] else '(none)'}")
    print(f"         {choice.reason}")
    if out["server"]:
        print(f"location {out['location']['label'] + '  ' + out['location']['where'] if out['location'] else '(server level)'}")
        for st in out["steps"]:
            print(f"         - {st}")
        print("effective directives:")
        for name, vals in out["effective"].items():
            for v in vals or ["(none)"]:
                print(f"  {name:<22}{v}")
    return EXIT_OK


def cmd_rules(a: argparse.Namespace) -> int:
    if a.format == "json":
        print(json.dumps([asdict(r) for r in RULES.values()], indent=2))
        return EXIT_OK
    for r in RULES.values():
        print(f"{r.id}  {r.severity:<7} {r.slug:<30} {r.title}")
        if a.verbose:
            print(f"        {r.explanation}\n        fix: {r.fix}")
    return EXIT_OK


def cmd_eval(a: argparse.Namespace) -> int:
    from .corpus import eval_markdown, evaluate, write_corpus

    def run(root: Path) -> dict:
        if a.corpus is None:
            write_corpus(root, a.seed, a.per_rule, a.clean)
        return evaluate(root)

    if a.corpus:
        result = run(Path(a.corpus))
    elif a.keep:
        result = run(Path(a.keep))
    else:
        with tempfile.TemporaryDirectory(prefix="nginx-lint-corpus-") as t:
            result = run(Path(t))
    if a.format == "json":
        _write(json.dumps(result, indent=2) + "\n", a.output)
    else:
        text = eval_markdown(result)
        misses = [s for s in result["samples"] if s["missed"] or s["extra"]]
        if misses:
            text += "\nSamples with misses or extra findings:\n" + "".join(
                f"- {s['sample']} ({s['kind']}): missed {s['missed'] or '-'}, extra {s['extra'] or '-'}\n" for s in misses)
        _write(text, a.output)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nginx-lint", description="Offline nginx configuration auditor.")
    p.add_argument("--version", action="version", version=f"nginx-lint {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="audit one or more entry configs")
    c.add_argument("configs", nargs="+", help="entry config file(s), e.g. nginx.conf")
    c.add_argument("--root", help="directory that absolute include paths map into and that no include may leave (default: entry file's directory)")
    c.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    c.add_argument("-o", "--output", help="write the report to a file")
    c.add_argument("--fail-on", choices=[*SEVERITIES, "none"], default="medium", help="exit 1 when a finding at or above this severity exists (default: medium)")
    c.add_argument("--only", help="comma-separated rule ids to run")
    c.add_argument("--disable", help="comma-separated rule ids to skip")
    c.set_defaults(func=cmd_check)

    e = sub.add_parser("explain", help="show which server and location would handle a request")
    e.add_argument("config")
    e.add_argument("host", help="Host header value, optionally host:port")
    e.add_argument("uri", help="request path, e.g. /static/app.js")
    e.add_argument("--port", type=int, default=80)
    e.add_argument("--root")
    e.add_argument("--format", choices=["text", "json"], default="text")
    e.set_defaults(func=cmd_explain)

    r = sub.add_parser("rules", help="list the rule catalog")
    r.add_argument("--format", choices=["text", "json"], default="text")
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(func=cmd_rules)

    v = sub.add_parser("eval", help="generate the synthetic corpus and score precision/recall per rule")
    v.add_argument("--corpus", help="score an existing corpus directory instead of generating one")
    v.add_argument("--keep", help="write the generated corpus here instead of a temp directory")
    v.add_argument("--seed", type=int, default=7)
    v.add_argument("--per-rule", type=int, default=6)
    v.add_argument("--clean", type=int, default=24)
    v.add_argument("--format", choices=["markdown", "json"], default="markdown")
    v.add_argument("-o", "--output")
    v.set_defaults(func=cmd_eval)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
