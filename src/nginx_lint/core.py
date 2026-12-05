"""Glue: parse an entry config, build the model, run the checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .model import Model, build
from .parser import ParseError, parse
from .rules import Finding, run_checks


@dataclass
class Result:
    entry: str
    files: list[str] = field(default_factory=list)
    model: Model | None = None
    findings: list[Finding] = field(default_factory=list)
    error: ParseError | None = None


def analyze(path: str | Path, root: str | Path | None = None, only: set[str] | None = None,
            disable: set[str] | None = None) -> Result:
    try:
        cfg = parse(path, root)
    except ParseError as e:
        return Result(Path(path).as_posix(), error=e)
    model = build(cfg.directives, cfg)
    return Result(cfg.entry, cfg.files, model, run_checks(model, only, disable))
