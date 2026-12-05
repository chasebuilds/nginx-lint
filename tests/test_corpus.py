from __future__ import annotations

from pathlib import Path

from nginx_lint.corpus import evaluate, generate, write_corpus
from nginx_lint.rules import RULES

REPO = Path(__file__).resolve().parents[1]


def test_generation_is_deterministic():
    a = [(s.name, sorted(s.expected), s.note) for s in generate(seed=3)]
    b = [(s.name, sorted(s.expected), s.note) for s in generate(seed=3)]
    assert a == b


def test_corpus_uses_only_reserved_domains(tmp_path):
    write_corpus(tmp_path, seed=7, per_rule=2, clean=4)
    import re
    for f in tmp_path.rglob("*.conf"):
        for host in re.findall(r"server_name ([^;]+);", f.read_text(encoding="utf-8")):
            for h in host.split():
                assert h == "_" or h.endswith((".example.com", ".example.test")), h


def test_eval_scores(tmp_path):
    write_corpus(tmp_path)
    r = evaluate(tmp_path)
    by_kind = {}
    for s in r["samples"]:
        by_kind.setdefault(s["kind"], []).append(s)
    # planted and clean samples are scored exactly (same author wrote both; see README)
    for s in by_kind["planted"] + by_kind["clean"]:
        assert not s["missed"] and not s["extra"], s
    # the known-hard cases stay hard: if one starts passing, update the README limits
    hard = {s["sample"].split("-hard-")[1]: s for s in by_kind["hard"]}
    assert hard["map-redirect"]["missed"] == ["NGX018"]
    assert hard["map-ssrf"]["missed"] == ["NGX016"]
    assert hard["more-headers"]["extra"] == ["NGX001", "NGX002", "NGX003", "NGX004"]
    assert hard["alias-dotfiles"]["missed"] == ["NGX023"]
    assert hard["header-in-if"]["missed"] == ["NGX005"]
    assert hard["acme-only"]["extra"] == ["NGX002", "NGX003", "NGX004"]
    assert not hard["control-alias"]["missed"] and not hard["control-alias"]["extra"]
    assert r["total"]["tp"] == 6 * len(RULES) + 2


def test_no_em_dash_anywhere():
    bad = []
    for p in REPO.rglob("*"):
        skip = {".git", "__pycache__", ".pytest_cache", ".ruff_cache", "out", ".venv", "venv", "build", "dist"}
        if p.is_dir() or any(part in skip or part.endswith(".egg-info") for part in p.relative_to(REPO).parts):
            continue
        if p.suffix.lower() in {".png", ".jpg"}:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if chr(0x2014) in text:
            bad.append(str(p))
    assert not bad, bad
