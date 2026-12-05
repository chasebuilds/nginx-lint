"""Parser for the nginx configuration grammar.

Grammar handled: `name arg* ;` directives, `name arg* { ... }` blocks, `#` comments,
single and double quoted strings with backslash escapes, `$var` and `${var}` variables,
and `include` with globs (spliced in place, cycle-safe, contained under a root).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .paths import PathEscapeError, expand_on_disk

VAR_RE = re.compile(r"\$(?:\{([A-Za-z0-9_]+)\}|([A-Za-z0-9_]+))")
ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}


class ParseError(Exception):
    def __init__(self, file: str, line: int, col: int, msg: str):
        super().__init__(f"{file}:{line}:{col}: {msg}")
        self.file, self.line, self.col, self.msg = file, line, col, msg


@dataclass
class Token:
    kind: str  # word | string | lbrace | rbrace | semi
    value: str
    line: int
    col: int
    quoted: bool = False


@dataclass
class Directive:
    name: str
    args: list[str]
    file: str
    line: int
    col: int
    block: list[Directive] | None = None
    quoted: list[bool] = field(default_factory=list)
    include_from: Directive | None = None

    def variables(self) -> set[str]:
        return {a or b for arg in self.args for a, b in VAR_RE.findall(arg)}

    def where(self) -> str:
        return f"{self.file}:{self.line}:{self.col}"

    def __repr__(self) -> str:  # short, for test failures
        return f"Directive({self.name} {' '.join(self.args)} @{self.line})"


def _unescape(nxt: str) -> str:
    r"""nginx unescapes \" \' \\ and \t \r \n; any other backslash pair is kept verbatim (regexes rely on it)."""
    if nxt in "\"'\\":
        return nxt
    return ESCAPES.get(nxt, "\\" + nxt)


def tokenize(text: str, file: str) -> list[Token]:
    tokens: list[Token] = []
    i, line, col, n = 0, 1, 1, len(text)

    def advance(ch: str) -> None:
        nonlocal line, col
        if ch == "\n":
            line, col = line + 1, 1
        else:
            col += 1

    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            advance(ch)
            i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
                col += 1
            continue
        start_line, start_col = line, col
        if ch in "{};":
            tokens.append(Token({"{": "lbrace", "}": "rbrace", ";": "semi"}[ch], ch, line, col))
            advance(ch)
            i += 1
            continue
        if ch in "\"'":
            quote, buf = ch, []
            advance(ch)
            i += 1
            while True:
                if i >= n:
                    raise ParseError(file, start_line, start_col, "unterminated quoted string")
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    buf.append(_unescape(nxt))
                    advance(c)
                    advance(nxt)
                    i += 2
                    continue
                if c == quote:
                    advance(c)
                    i += 1
                    break
                buf.append(c)
                advance(c)
                i += 1
            if i < n and text[i] not in " \t\r\n;{}":
                raise ParseError(file, line, col, f"unexpected {text[i]!r} after quoted string")
            tokens.append(Token("string", "".join(buf), start_line, start_col, quoted=True))
            continue
        buf = []
        in_var_brace = False
        while i < n:
            c = text[i]
            if c == "\\" and i + 1 < n:
                buf.append(_unescape(text[i + 1]))
                advance(c)
                advance(text[i + 1])
                i += 2
                continue
            if c == "{" and buf and buf[-1] == "$":
                in_var_brace = True
            elif c == "}" and in_var_brace:
                in_var_brace = False
            elif c in " \t\r\n;{}" or (c == "#" and not buf):
                break
            buf.append(c)
            advance(c)
            i += 1
        tokens.append(Token("word", "".join(buf), start_line, start_col))
    return tokens


class _Parser:
    def __init__(self, root: Path, base: Path):
        self.root = root
        self.base = base
        self.stack: list[Path] = []
        self.files: list[str] = []

    def display(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()

    def parse_file(self, path: Path, via: Directive | None = None) -> list[Directive]:
        real = path.resolve()
        name = self.display(path)
        if real in self.stack:
            chain = " -> ".join(self.display(p) for p in [*self.stack, real])
            assert via is not None
            raise ParseError(via.file, via.line, via.col, f"include cycle: {chain}")
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            if via:
                raise ParseError(via.file, via.line, via.col, f"included file not found: {name}") from None
            raise ParseError(name, 1, 1, "file not found") from None
        except UnicodeDecodeError as e:
            raise ParseError(name, 1, 1, f"not UTF-8: {e.reason}") from None
        self.stack.append(real)
        self.files.append(name)
        try:
            tokens = tokenize(text, name)
            pos, out = self.parse_block(tokens, 0, name, top=True)
            return out
        finally:
            self.stack.pop()

    def parse_block(self, tokens: list[Token], pos: int, file: str, top: bool, opener: Token | None = None) -> tuple[int, list[Directive]]:
        out: list[Directive] = []
        n = len(tokens)
        while pos < n:
            t = tokens[pos]
            if t.kind == "rbrace":
                if top:
                    raise ParseError(file, t.line, t.col, "unexpected '}'")
                return pos + 1, out
            if t.kind in ("lbrace", "semi"):
                raise ParseError(file, t.line, t.col, f"unexpected '{t.value}'")
            name_tok = t
            args: list[Token] = []
            pos += 1
            while pos < n and tokens[pos].kind in ("word", "string"):
                args.append(tokens[pos])
                pos += 1
            if pos >= n:
                raise ParseError(file, name_tok.line, name_tok.col, f"unexpected end of file, expecting ';' or '{{' after '{name_tok.value}'")
            end = tokens[pos]
            d = Directive(name_tok.value, [a.value for a in args], file, name_tok.line, name_tok.col, quoted=[a.quoted for a in args])
            if end.kind == "semi":
                pos += 1
                if d.name == "include":
                    out.extend(self.expand_include(d))
                else:
                    out.append(d)
            elif end.kind == "lbrace":
                pos, d.block = self.parse_block(tokens, pos + 1, file, top=False, opener=name_tok)
                out.append(d)
            else:
                raise ParseError(file, end.line, end.col, f"unexpected '}}', directive '{d.name}' is not terminated by ';'")
        if not top:
            assert opener is not None
            raise ParseError(file, opener.line, opener.col, f"unexpected end of file, block '{opener.value}' is not closed")
        return pos, out

    def expand_include(self, d: Directive) -> list[Directive]:
        if len(d.args) != 1:
            raise ParseError(d.file, d.line, d.col, "include takes exactly one argument")
        try:
            paths = expand_on_disk(d.args[0], self.root, self.base)
        except PathEscapeError as e:
            raise ParseError(d.file, d.line, d.col, str(e)) from None
        out: list[Directive] = []
        for p in paths:
            for child in self.parse_file(p, via=d):
                _mark(child, d)
                out.append(child)
        return out


def _mark(d: Directive, via: Directive) -> None:
    if d.include_from is None:
        d.include_from = via


@dataclass
class Config:
    directives: list[Directive]
    files: list[str]
    root: Path
    entry: str


def parse(path: str | Path, root: str | Path | None = None) -> Config:
    """Parse an entry config. `root` bounds every include (default: the entry file's directory)."""
    p = Path(path)
    base = p.parent if p.parent != Path("") else Path(".")
    r = Path(root) if root is not None else base
    parser = _Parser(r, base)
    if not p.resolve().is_relative_to(r.resolve()):
        raise ParseError(p.as_posix(), 1, 1, f"entry config is outside root {r}")
    directives = parser.parse_file(p)
    return Config(directives, parser.files, r, parser.display(p))


def parse_string(text: str, file: str = "<string>") -> list[Directive]:
    """Parse text without include resolution (include directives are kept as-is)."""
    parser = _Parser(Path("."), Path("."))
    parser.expand_include = lambda d: [d]  # type: ignore[method-assign]
    _, out = parser.parse_block(tokenize(text, file), 0, file, top=True)
    return out
