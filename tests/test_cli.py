from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from nginx_lint.cli import main

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "etc" / "nginx" / "nginx.conf"
EXAMPLES = ROOT / "examples"


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_check_text_and_exit_codes(capsys):
    code, out, _ = run(capsys, "check", str(EXAMPLE), "--root", str(EXAMPLES))
    assert code == 1
    assert "NGX011 alias-traversal" in out and "etc/nginx/conf.d/shop.conf:24:9" in out
    assert re.search(r"\d+ findings \(\d+ high", out)
    assert run(capsys, "check", str(EXAMPLE), "--root", str(EXAMPLES), "--fail-on", "none")[0] == 0
    assert run(capsys, "check", str(EXAMPLE), "--root", str(EXAMPLES), "--only", "NGX021", "--fail-on", "low")[0] == 0
    assert run(capsys, "check", str(EXAMPLE), "--root", str(EXAMPLES), "--only", "NGX021", "--fail-on", "info")[0] == 1


def test_check_parse_error_exit_2(capsys, tmp_path):
    p = tmp_path / "nginx.conf"
    p.write_text("http {\n", encoding="utf-8")
    code, out, _ = run(capsys, "check", str(p))
    assert code == 2 and "nginx.conf:1:1" in out


def test_unknown_rule_id(capsys):
    with pytest.raises(SystemExit):
        main(["check", str(EXAMPLE), "--root", str(EXAMPLES), "--only", "NGX999"])


def test_json_output(capsys):
    code, out, _ = run(capsys, "check", str(EXAMPLE), "--root", str(EXAMPLES), "--format", "json")
    data = json.loads(out)
    cfg = data["configs"][0]
    assert cfg["entry"] == "etc/nginx/nginx.conf"
    assert len(cfg["files"]) == 4 and len(cfg["servers"]) == 4
    assert sum(data["summary"].values()) == len(cfg["findings"])
    assert {"rule", "severity", "file", "line", "col", "fix"} <= set(cfg["findings"][0])


def test_sarif_output(capsys):
    _, out, _ = run(capsys, "check", str(EXAMPLE), "--root", str(EXAMPLES), "--format", "sarif")
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    rules = run0["tool"]["driver"]["rules"]
    for res in run0["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        region = res["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1 and region["startColumn"] >= 1
        assert not res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("/")


def test_html_output_self_contained(capsys, tmp_path):
    out_file = tmp_path / "r.html"
    run(capsys, "check", str(EXAMPLE), "--root", str(EXAMPLES), "--format", "html", "-o", str(out_file))
    html = out_file.read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>")
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html), "external resource in report"
    assert "url(http" not in html
    assert "<link" not in html and "@import" not in html
    assert "prefers-color-scheme: dark" in html and "prefers-reduced-motion" in html
    assert "NGX011" in html and "</script>" in html
    assert chr(0x2014) not in html


def test_html_escapes_script_close(tmp_path, capsys):
    p = tmp_path / "nginx.conf"
    p.write_text('http { server { listen 80; server_name "</script><b>x"; } }\n', encoding="utf-8")
    out_file = tmp_path / "r.html"
    run(capsys, "check", str(p), "--format", "html", "-o", str(out_file))
    html = out_file.read_text(encoding="utf-8")
    assert "</script><b>x" not in html


def test_explain(capsys):
    code, out, _ = run(capsys, "explain", str(EXAMPLE), "shop.example.com", "/downloads/report.php", "--port", "443", "--root", str(EXAMPLES))
    assert code == 0
    assert "exact name match on server_name shop.example.com" in out
    assert "location ~ \\.php$" in out and "longest prefix location /downloads/ remembered" in out
    code, out, _ = run(capsys, "explain", str(EXAMPLE), "unknown.example.test:443", "/x?y=1", "--root", str(EXAMPLES), "--format", "json")
    data = json.loads(out)
    assert data["port"] == 443 and data["uri"] == "/x" and "first server" in data["server_reason"]


def test_rules_command(capsys):
    code, out, _ = run(capsys, "rules")
    assert code == 0 and out.count("NGX0") == 20
    _, out, _ = run(capsys, "rules", "--format", "json")
    assert len(json.loads(out)) == 20


def test_eval_command_small(capsys, tmp_path):
    code, out, _ = run(capsys, "eval", "--per-rule", "1", "--clean", "2", "--keep", str(tmp_path / "c"))
    assert code == 0 and "| NGX001 |" in out and "**all**" in out
    assert (tmp_path / "c").is_dir()
    code, out, _ = run(capsys, "eval", "--corpus", str(tmp_path / "c"), "--format", "json")
    assert json.loads(out)["total"]["tp"] > 0
