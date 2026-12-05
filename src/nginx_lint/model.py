"""Effective configuration: contexts, inheritance, server selection and location matching.

What is modelled (see README "Inheritance model"):
- A directive set at a level replaces every directive of the same name inherited from the
  level above (http > server > location > nested location > if). That is nginx's rule for
  array directives such as add_header and proxy_set_header, and the plain override rule
  for single-value ones such as root or server_tokens.
- Directives in NOT_INHERITED never flow down (handlers, rewrite-phase directives, alias).
- add_header_inherit (nginx 1.29.3+): `on` (default) as above, `off` drops parent headers
  even when the level has none, `merge` appends parent headers to the level's own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .parser import Config, Directive

NOT_INHERITED = {
    "location", "server", "http", "if", "include", "listen", "server_name", "return", "rewrite", "set", "break",
    "alias", "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass",
    "try_files", "internal", "limit_except", "add_header_inherit",
}
HANDLERS = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass")


@dataclass
class Context:
    kind: str  # main | http | server | location | if
    directive: Directive | None
    parent: Context | None
    own: list[Directive] = field(default_factory=list)
    children: list[Context] = field(default_factory=list)

    def own_named(self, name: str) -> list[Directive]:
        return [d for d in self.own if d.name == name]

    def effective(self, name: str) -> list[Directive]:
        own = self.own_named(name)
        if own or name in NOT_INHERITED:
            return own
        return self.parent.effective(name) if self.parent else []

    def value(self, name: str, default: str | None = None) -> str | None:
        """First argument of the effective directive, or `default`."""
        eff = self.effective(name)
        return eff[-1].args[0] if eff and eff[-1].args else default

    def effective_headers(self) -> list[Directive]:
        own = self.own_named("add_header")
        mode = self.own_named("add_header_inherit")
        mode = mode[-1].args[0] if mode and mode[-1].args else "on"
        parent = self.parent.effective_headers() if self.parent else []
        if mode == "off":
            return own
        if mode == "merge":
            return own + parent
        return own if own else parent

    def ancestors(self):
        c = self.parent
        while c:
            yield c
            c = c.parent

    def server(self) -> Context | None:
        c: Context | None = self
        while c and c.kind != "server":
            c = c.parent
        return c


@dataclass
class Listen:
    addr: str
    port: int
    ssl: bool
    default: bool
    directive: Directive | None


@dataclass
class Location:
    ctx: Context
    modifier: str  # "=", "^~", "~", "~*", "" (prefix), "@" (named)
    path: str
    regex: re.Pattern | None = None
    regex_error: str | None = None
    children: list[Location] = field(default_factory=list)

    @property
    def directive(self) -> Directive:
        assert self.ctx.directive is not None
        return self.ctx.directive

    def label(self) -> str:
        return f"location {self.modifier + ' ' if self.modifier else ''}{self.path}"

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()


@dataclass
class Server:
    ctx: Context
    index: int
    listens: list[Listen]
    names: list[str]
    locations: list[Location]

    @property
    def directive(self) -> Directive:
        assert self.ctx.directive is not None
        return self.ctx.directive

    @property
    def tls(self) -> bool:
        return any(lst.ssl for lst in self.listens) or (self.ctx.value("ssl") == "on")

    @property
    def plain(self) -> bool:
        return any(not lst.ssl for lst in self.listens)

    def label(self) -> str:
        name = self.names[0] if self.names else '""'
        ports = ",".join(f"{lst.port}{'/ssl' if lst.ssl else ''}" for lst in self.listens)
        return f"server {name} ({ports})"

    def all_locations(self):
        for loc in self.locations:
            yield from loc.walk()

    def catch_all(self) -> bool:
        return any(lst.default for lst in self.listens) or not self.names or any(
            n in ("_", "") or n.startswith("~") or "*" in n or n.startswith(".") for n in self.names)

    def server_return(self) -> Directive | None:
        r = self.ctx.own_named("return")
        return r[0] if r else None


@dataclass
class Model:
    config: Config | None
    main: Context
    servers: list[Server]


def _build(directives: list[Directive], ctx: Context) -> None:
    for d in directives:
        if d.block is None:
            ctx.own.append(d)
            continue
        kind = d.name if d.name in ("http", "server", "location", "if") else "block"
        child = Context(kind, d, ctx)
        ctx.children.append(child)
        if kind == "block":
            # unknown blocks (events, map, upstream, types, limit_except...) are kept but not walked for http logic
            ctx.own.append(d)
        _build(d.block, child)


def parse_listen(d: Directive) -> Listen:
    raw = d.args[0] if d.args else "80"
    flags = set(d.args[1:])
    addr, port = "*", 80
    if raw.startswith("unix:"):
        return Listen(raw, -1, "ssl" in flags, "default_server" in flags or "default" in flags, d)
    m = re.fullmatch(r"\[(.*)\](?::(\d+))?", raw)
    if m:
        addr, port = f"[{m.group(1)}]", int(m.group(2) or 80)
    elif raw.isdigit():
        port = int(raw)
    elif ":" in raw:
        addr, p = raw.rsplit(":", 1)
        port = int(p) if p.isdigit() else 80
    else:
        addr = raw
    return Listen(addr, port, "ssl" in flags or "quic" in flags, "default_server" in flags or "default" in flags, d)


def _compile(loc: Location) -> None:
    if loc.modifier in ("~", "~*"):
        pat = re.sub(r"\(\?<([A-Za-z_][A-Za-z0-9_]*)>", r"(?P<\1>", loc.path)  # PCRE named group
        try:
            loc.regex = re.compile(pat, re.IGNORECASE if loc.modifier == "~*" else 0)
        except re.error as e:
            loc.regex_error = str(e)


def _locations(ctx: Context) -> list[Location]:
    out = []
    for c in ctx.children:
        if c.kind != "location":
            continue
        args = c.directive.args if c.directive else []
        if len(args) >= 2 and args[0] in ("=", "^~", "~", "~*"):
            mod, path = args[0], args[1]
        elif args and args[0].startswith("@"):
            mod, path = "@", args[0]
        elif args and args[0][:1] == "=" and len(args[0]) > 1:
            mod, path = "=", args[0][1:]
        elif args and args[0][:1] == "~" and len(args[0]) > 1:
            mod, path = ("~*", args[0][2:]) if args[0].startswith("~*") else ("~", args[0][1:])
        else:
            mod, path = "", args[0] if args else ""
        loc = Location(c, mod, path)
        _compile(loc)
        loc.children = _locations(c)
        out.append(loc)
    return out


def build(directives: list[Directive], config: Config | None = None) -> Model:
    main = Context("main", None, None)
    _build(directives, main)
    servers: list[Server] = []

    def visit(ctx: Context) -> None:
        for c in ctx.children:
            if c.kind == "server" and ctx.kind == "http":
                listens = [parse_listen(d) for d in c.own_named("listen")] or [Listen("*", 80, False, False, None)]
                names = [n.lower() for d in c.own_named("server_name") for n in d.args]
                servers.append(Server(c, len(servers), listens, names, _locations(c)))
            elif c.kind in ("http", "main"):
                visit(c)

    visit(main)
    return Model(config, main, servers)


# ---------- request routing ----------

def _name_matches(pattern: str, host: str) -> tuple[int, int] | None:
    """Return (rank, specificity) when the server_name pattern matches. Lower rank wins."""
    if pattern.startswith("~"):
        try:
            return (3, 0) if re.search(pattern[1:], host, re.IGNORECASE) else None
        except re.error:
            return None
    if pattern.startswith("."):
        if host == pattern[1:] or host.endswith(pattern):
            return (1, len(pattern))
        return None
    if pattern.startswith("*."):
        return (1, len(pattern)) if host.endswith(pattern[1:]) else None
    if pattern.endswith(".*"):
        return (2, len(pattern)) if host.startswith(pattern[:-1]) else None
    return (0, 0) if host == pattern else None


@dataclass
class ServerChoice:
    server: Server | None
    reason: str


def select_server(model: Model, host: str, port: int) -> ServerChoice:
    host = host.lower().rstrip(".")
    candidates = [s for s in model.servers if any(lst.port == port for lst in s.listens)]
    if not candidates:
        return ServerChoice(None, f"no server listens on port {port}")
    best: tuple | None = None
    for s in candidates:
        for i, pat in enumerate(s.names):
            m = _name_matches(pat, host)
            if m is None:
                continue
            # exact, then longest leading wildcard, then longest trailing wildcard, then first regex
            key = (m[0], -m[1], s.index if m[0] == 3 else 0, s.index, i)
            if best is None or key < best[0]:
                best = (key, s, pat)
    if best:
        kinds = {0: "exact name", 1: "leading wildcard", 2: "trailing wildcard", 3: "regex"}
        return ServerChoice(best[1], f"{kinds[best[0][0]]} match on server_name {best[2]}")
    for s in candidates:
        if any(lst.port == port and lst.default for lst in s.listens):
            return ServerChoice(s, f"no server_name matched; default_server for port {port}")
    return ServerChoice(candidates[0], f"no server_name matched and no default_server; first server on port {port} is the default")


@dataclass
class LocationChoice:
    chain: list[Location]
    steps: list[str]

    @property
    def location(self) -> Location | None:
        return self.chain[-1] if self.chain else None


def _find(locs: list[Location], uri: str, steps: list[str], depth: int) -> tuple[str, list[Location]]:
    pad = "  " * depth
    for loc in locs:
        if loc.modifier == "=" and loc.path == uri:
            steps.append(f"{pad}exact match {loc.label()}: stop")
            return "final", [loc]
    prefixes = [loc for loc in locs if loc.modifier in ("", "^~") and uri.startswith(loc.path)]
    chain: list[Location] = []
    status = "none"
    if prefixes:
        best = max(prefixes, key=lambda loc: len(loc.path))
        chain, status = [best], "prefix"
        steps.append(f"{pad}longest prefix {best.label()} remembered")
        if best.children:
            s, sub = _find(best.children, uri, steps, depth + 1)
            if sub:
                chain = [best, *sub]
            if s == "final":
                return "final", chain
        if best.modifier == "^~":
            steps.append(f"{pad}prefix has ^~: regex locations skipped")
            return "final", chain
    for loc in locs:
        if loc.modifier not in ("~", "~*"):
            continue
        if loc.regex is None:
            steps.append(f"{pad}{loc.label()}: regex not supported by Python re ({loc.regex_error}); skipped")
            continue
        if loc.regex.search(uri):
            steps.append(f"{pad}regex {loc.label()} matches (first regex in file order wins)")
            result = [loc]
            if loc.children:
                _, sub = _find(loc.children, uri, steps, depth + 1)
                result += sub
            return "final", result
    if chain:
        steps.append(f"{pad}no regex matched: using {chain[-1].label()}")
    return status, chain


def match_location(server: Server, uri: str) -> LocationChoice:
    steps: list[str] = []
    _, chain = _find(server.locations, uri, steps, 0)
    if not chain:
        steps.append("no location matched: server-level configuration handles the request")
    return LocationChoice(chain, steps)


def handler_ctx(server: Server, uri: str) -> Context:
    choice = match_location(server, uri)
    return choice.location.ctx if choice.location else server.ctx
