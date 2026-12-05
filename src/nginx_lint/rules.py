"""Rule catalog and checks. Each check takes the Model and yields Findings."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .model import HANDLERS, Context, Location, Model, Server, match_location
from .parser import VAR_RE, Directive

SEVERITIES = ["info", "low", "medium", "high"]

DOC_HEADERS = "https://nginx.org/en/docs/http/ngx_http_headers_module.html"
DOC_CORE = "https://nginx.org/en/docs/http/ngx_http_core_module.html"
DOC_SSL = "https://nginx.org/en/docs/http/ngx_http_ssl_module.html"
DOC_AUTOINDEX = "https://nginx.org/en/docs/http/ngx_http_autoindex_module.html"
DOC_REWRITE = "https://nginx.org/en/docs/http/ngx_http_rewrite_module.html"
DOC_REQUEST = "https://nginx.org/en/docs/http/request_processing.html"


@dataclass(frozen=True)
class Rule:
    id: str
    slug: str
    severity: str
    title: str
    explanation: str
    fix: str
    reference: str | None = None


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("NGX001", "missing-hsts", "medium", "TLS server without Strict-Transport-Security",
         "A server that listens with TLS does not send an HSTS header, so browsers will still try plain HTTP first and a network attacker can strip TLS.",
         'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', DOC_HEADERS),
    Rule("NGX002", "missing-x-content-type-options", "low", "No X-Content-Type-Options: nosniff",
         "Without nosniff, browsers may guess a response's content type and run uploaded text as script or style.",
         "add_header X-Content-Type-Options nosniff always;", DOC_HEADERS),
    Rule("NGX003", "missing-frame-protection", "medium", "No clickjacking protection",
         "Neither X-Frame-Options nor a Content-Security-Policy with frame-ancestors is sent, so any site can frame these pages.",
         "add_header X-Frame-Options DENY always; or a CSP with frame-ancestors 'none'.", DOC_HEADERS),
    Rule("NGX004", "missing-referrer-policy", "low", "No Referrer-Policy",
         "Without a Referrer-Policy, full URLs (including tokens in query strings) can leak to third parties in the Referer header.",
         "add_header Referrer-Policy strict-origin-when-cross-origin always;", DOC_HEADERS),
    Rule("NGX005", "add-header-inheritance-drop", "medium", "add_header in a child block drops the parent's security headers",
         "add_header directives are inherited only when the current level defines none. One add_header in a location silently "
         "removes every security header set at server or http level for requests that location handles.",
         "Repeat the security headers in the block (an include file helps), or use add_header_inherit merge (nginx 1.29.3+).", DOC_HEADERS),
    Rule("NGX010", "autoindex-on", "medium", "Directory listing enabled",
         "autoindex on lists every file in a directory that has no index file, which exposes backups, dumps and source files.",
         "Remove autoindex on, or limit it to a location that only holds public files.", DOC_AUTOINDEX),
    Rule("NGX011", "alias-traversal", "high", "alias path traversal (off-by-slash)",
         "A prefix location without a trailing slash combined with an alias that ends in a slash lets /static../x map to the alias's "
         "parent directory, reading files outside the intended folder.",
         "Make both end in a slash (location /static/ { alias /srv/static/; }) or neither.", DOC_CORE),
    Rule("NGX012", "server-tokens-on", "low", "server_tokens on (version disclosure)",
         "The nginx version is sent in the Server header and on error pages (server_tokens defaults to on), which helps attackers pick exploits.",
         "server_tokens off; at http level.", DOC_CORE),
    Rule("NGX013", "weak-ssl-protocols", "high", "Obsolete TLS/SSL protocol enabled",
         "SSLv2, SSLv3, TLSv1 and TLSv1.1 are deprecated and have known attacks.",
         "ssl_protocols TLSv1.2 TLSv1.3;", DOC_SSL),
    Rule("NGX014", "weak-ssl-ciphers", "high", "Weak cipher suites allowed",
         "The cipher string enables suites with broken or missing encryption or authentication (RC4, DES/3DES, MD5, NULL, EXPORT, anonymous).",
         "Use the default (HIGH:!aNULL:!MD5) or a current Mozilla-style list.", DOC_SSL),
    Rule("NGX015", "missing-https-redirect", "medium", "Plain-HTTP server does not redirect to HTTPS",
         "A name is served over TLS by another server (or the same one), but the port 80 server answers with content instead of redirecting.",
         "return 301 https://$host$request_uri; in the plain-HTTP server.", DOC_REWRITE),
    Rule("NGX016", "proxy-pass-ssrf", "high", "proxy_pass upstream built from request data",
         "The host part of a proxy_pass URL contains a client-controlled variable, so a client can make nginx connect to any host (SSRF).",
         "Proxy to a fixed upstream, or map the value through a whitelist (map with a default).", DOC_CORE),
    Rule("NGX017", "proxy-untrusted-host-header", "medium", "Client-controlled Host forwarded upstream",
         "proxy_set_header passes the raw Host header ($http_host) or, on a catch-all server, $host, as Host or X-Forwarded-Host. "
         "Backends that build links or password-reset URLs from it are open to host header injection.",
         "Set an explicit name (proxy_set_header Host app.example.com;) or only use $host on servers with exact server_name values.", DOC_CORE),
    Rule("NGX018", "open-redirect", "high", "Redirect target controlled by the client",
         "A return or rewrite redirect puts a client-controlled value ($arg_*, $http_*, $request_uri, a regex capture...) in the "
         "scheme or host part of the target, so the redirect can send users to any site.",
         "Redirect to a fixed host and keep client data in the path only, or validate it with a map.", DOC_REWRITE),
    Rule("NGX019", "if-in-location", "low", "if inside location with non-rewrite directives",
         "Inside an if block only return, rewrite, set and break behave predictably. Other directives apply to a separate "
         "configuration that the if creates, which often surprises (headers, proxy_pass, try_files).",
         "Move the logic to map, or keep only return/rewrite inside the if.", DOC_REWRITE),
    Rule("NGX020", "unbounded-client-body", "medium", "client_max_body_size 0 (no request body limit)",
         "A value of 0 disables the request body size check, so any client can stream unbounded uploads at the server.",
         "Set a limit that fits the app, for example client_max_body_size 10m;", DOC_CORE),
    Rule("NGX021", "root-in-location", "info", "root repeated inside location blocks",
         "root set in a location that repeats the inherited value, or the same root copied into several locations with none at "
         "server level. Requests that match no location then fall back to the default root.",
         "Set root once at server level and remove the copies.", DOC_CORE),
    Rule("NGX022", "merge-slashes-off", "medium", "merge_slashes off",
         "With merge_slashes off, //admin and /admin are different URIs for location matching, which can bypass prefix-based "
         "access rules. The nginx docs advise against turning it off.",
         "Remove merge_slashes off unless the app needs it.", DOC_CORE),
    Rule("NGX023", "dotfiles-not-denied", "high", "/.git and /.env are served",
         "A request for /.git/config or /.env would be served from the document root, because the location that handles it has "
         "no deny or return. Leaked repositories and env files often hold credentials.",
         "location ~ /\\.(?!well-known/) { deny all; }", DOC_CORE),
    Rule("NGX024", "no-default-server", "low", "No explicit default server",
         "No server on this port is marked default_server, so the first server in file order answers requests for unknown host "
         "names. Include order then decides which app gets scanner and IP-based traffic.",
         'server { listen 80 default_server; server_name ""; return 444; }', DOC_REQUEST),
]}


@dataclass
class Finding:
    rule: str
    message: str
    file: str
    line: int
    col: int
    server: str = ""
    severity: str = ""
    extra: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.severity:
            self.severity = RULES[self.rule].severity

    def to_dict(self) -> dict:
        r = RULES[self.rule]
        return {"rule": self.rule, "slug": r.slug, "severity": self.severity, "title": r.title, "message": self.message,
                "file": self.file, "line": self.line, "col": self.col, "server": self.server, "fix": r.fix, **self.extra}


def _at(rule: str, d: Directive | None, server: Server | None, msg: str, **extra) -> Finding:
    if d is None and server is not None:
        d = server.directive
    return Finding(rule, msg, d.file if d else "?", d.line if d else 0, d.col if d else 0, server.label() if server else "", extra=extra)


# ---------- helpers ----------

USER_VARS = re.compile(r"^(arg_.+|http_.+|cookie_.+|args|query_string|request_uri|uri|document_uri|request|request_body|host|[1-9])$")
REDIRECT_CODES = {"301", "302", "303", "307", "308"}


def _vars(s: str) -> list[str]:
    return [a or b for a, b in VAR_RE.findall(s)]


def _tainted_vars(server: Server) -> set[str]:
    """User-controlled variable names, plus those assigned from them with set (one hop)."""
    tainted = set()
    for loc_ctx in [server.ctx, *(loc.ctx for loc in server.all_locations())]:
        for d in loc_ctx.own_named("set"):
            if len(d.args) >= 2 and any(USER_VARS.match(v) for v in _vars(d.args[1])):
                tainted.update(_vars(d.args[0]))
    return tainted


def _is_user(var: str, tainted: set[str]) -> bool:
    return bool(USER_VARS.match(var)) or var in tainted


def _authority(url: str) -> str | None:
    """Scheme plus host part of a URL-ish string, or the whole leading variable run when it starts with one."""
    m = re.match(r"^([A-Za-z$][^:/]*:)?//([^/]*)", url)
    if m:
        host = m.group(2)
        # $request_uri, $uri and $document_uri always start with "/": after a literal host they are path, not host
        cut = re.search(r"(?<=.)\$\{?(request_uri|uri|document_uri)\b", host)
        return (m.group(1) or "") + (host[:cut.start()] if cut else host)
    m = re.match(r"^(\$\{?[A-Za-z0-9_]+\}?)", url)
    return m.group(1) if m else None


def _header_names(ds: list[Directive]) -> dict[str, Directive]:
    return {d.args[0].lower(): d for d in ds if d.args}


def _has_frame(hs: dict[str, Directive]) -> bool:
    csp = hs.get("content-security-policy")
    return "x-frame-options" in hs or bool(csp and len(csp.args) > 1 and "frame-ancestors" in csp.args[1].lower())


SECURITY = {"strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy", "content-security-policy"}


def serves_content(server: Server) -> bool:
    r = server.server_return()
    return r is None


def _walk_ctx(ctx: Context):
    yield ctx
    for c in ctx.children:
        yield from _walk_ctx(c)


def _all_directives(model: Model, name: str):
    for ctx in _walk_ctx(model.main):
        for d in ctx.own_named(name):
            yield ctx, d


# ---------- checks ----------

def check_headers(model: Model):
    for s in model.servers:
        if not serves_content(s):
            continue
        hs = _header_names(s.ctx.effective_headers())
        if s.tls and "strict-transport-security" not in hs:
            yield _at("NGX001", None, s, f"{s.label()} uses TLS but sends no Strict-Transport-Security header")
        if "x-content-type-options" not in hs:
            yield _at("NGX002", None, s, f"{s.label()} sends no X-Content-Type-Options header")
        if not _has_frame(hs):
            yield _at("NGX003", None, s, f"{s.label()} sends neither X-Frame-Options nor CSP frame-ancestors")
        if "referrer-policy" not in hs:
            yield _at("NGX004", None, s, f"{s.label()} sends no Referrer-Policy header")
        for loc in s.all_locations():
            yield from _inheritance_drop(s, loc)


def _inheritance_drop(s: Server, loc: Location):
    own = loc.ctx.own_named("add_header")
    mode = loc.ctx.own_named("add_header_inherit")
    mode = mode[-1].args[0] if mode and mode[-1].args else "on"
    if loc.ctx.own_named("return") or mode == "merge" or (not own and mode != "off"):
        return
    parent = _header_names(loc.ctx.parent.effective_headers()) if loc.ctx.parent else {}
    kept = _header_names(loc.ctx.effective_headers())
    dropped = sorted(h for h in parent if h in SECURITY and h not in kept)
    if dropped:
        d = own[0] if own else loc.ctx.own_named("add_header_inherit")[-1]
        yield _at("NGX005", d, s, f"{loc.label()} defines its own add_header, so these parent headers are not sent: {', '.join(dropped)}",
                  dropped=dropped)


def check_simple(model: Model):
    for _, d in _all_directives(model, "autoindex"):
        if d.args and d.args[0] == "on":
            yield _at("NGX010", d, None, "autoindex on enables directory listing")
    for _, d in _all_directives(model, "client_max_body_size"):
        if d.args and d.args[0] == "0":
            yield _at("NGX020", d, None, "client_max_body_size 0 disables the request body limit")
    for _, d in _all_directives(model, "merge_slashes"):
        if d.args and d.args[0] == "off":
            yield _at("NGX022", d, None, "merge_slashes off: //path and /path match locations differently")
    for s in model.servers:
        for d in s.ctx.effective("server_tokens"):
            if d.args and d.args[0] in ("on", "build"):
                yield _at("NGX012", d, s, f"server_tokens {d.args[0]} discloses the nginx version")
        if not s.ctx.effective("server_tokens"):
            yield _at("NGX012", None, s, f"{s.label()}: server_tokens is not set and defaults to on")


def check_alias(model: Model):
    for s in model.servers:
        for loc in s.all_locations():
            if loc.modifier != "" or loc.path.endswith("/"):
                continue
            for d in loc.ctx.own_named("alias"):
                if d.args and d.args[0].endswith("/"):
                    yield _at("NGX011", d, s, f"{loc.label()} has no trailing slash but alias {d.args[0]} does: "
                              f"{loc.path}../ reaches the alias's parent directory")


WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER = re.compile(r"(RC4|(^|[-+])3?DES|DES-CBC|MD5|NULL|EXPORT|EXP-|aNULL|eNULL|ADH|AECDH|^LOW$|^MEDIUM$|^ALL$)", re.IGNORECASE)


def check_tls(model: Model):
    seen_p: set[int] = set()
    seen_c: set[int] = set()
    for s in model.servers:
        if not s.tls:
            continue
        for d in s.ctx.effective("ssl_protocols"):
            weak = sorted(set(d.args) & WEAK_PROTOCOLS)
            if weak and id(d) not in seen_p:
                seen_p.add(id(d))
                yield _at("NGX013", d, s, f"ssl_protocols enables {', '.join(weak)}", weak=weak)
        for d in s.ctx.effective("ssl_ciphers"):
            if not d.args or id(d) in seen_c:
                continue
            bad = [t for t in re.split(r"[:\s,]+", d.args[0]) if t and t[0] not in "!-" and WEAK_CIPHER.search(t.lstrip("+"))]
            if bad:
                seen_c.add(id(d))
                yield _at("NGX014", d, s, f"ssl_ciphers allows weak suites: {', '.join(bad)}", weak=bad)


def _redirects_to_https(ctx: Context) -> bool:
    for d in ctx.own_named("return"):
        if len(d.args) >= 2 and d.args[0] in REDIRECT_CODES and d.args[1].startswith("https://"):
            return True
    for d in ctx.own_named("rewrite"):
        if len(d.args) >= 2 and d.args[1].startswith("https://"):
            return True
    return any(c.kind == "if" and _redirects_to_https(c) for c in ctx.children)


def check_https_redirect(model: Model):
    tls_names: set[str] = set()
    for s in model.servers:
        if s.tls:
            tls_names.update(n for n in s.names if n not in ("_", ""))
    for s in model.servers:
        if not s.plain:
            continue
        overlap = sorted(set(s.names) & tls_names)
        if not overlap:
            continue
        if s.server_return() is not None or _redirects_to_https(s.ctx):
            continue
        root_loc = next((loc for loc in s.locations if loc.modifier in ("", "^~") and loc.path == "/"), None)
        if root_loc and _redirects_to_https(root_loc.ctx):
            continue
        lst = next(lst for lst in s.listens if not lst.ssl)
        yield _at("NGX015", lst.directive, s, f"{s.label()} serves {', '.join(overlap)} over plain HTTP without redirecting to HTTPS")


HOST_HEADERS = {"host", "x-forwarded-host", "x-forwarded-server", "x-host", "x-original-host"}


def check_proxy(model: Model):
    for s in model.servers:
        tainted = _tainted_vars(s)
        for loc in s.all_locations():
            for ctx in [loc.ctx, *(c for c in loc.ctx.children if c.kind == "if")]:
                for d in ctx.own_named("proxy_pass"):
                    auth = _authority(d.args[0]) if d.args else None
                    bad = [v for v in _vars(auth or "") if _is_user(v, tainted)]
                    if bad:
                        yield _at("NGX016", d, s, f"proxy_pass host comes from ${', $'.join(bad)}")
            if not loc.ctx.own_named("proxy_pass"):
                continue
            for d in loc.ctx.effective("proxy_set_header"):
                if len(d.args) < 2 or d.args[0].lower() not in HOST_HEADERS:
                    continue
                vs = _vars(d.args[1])
                if "http_host" in vs or "http_x_forwarded_host" in vs:
                    yield _at("NGX017", d, s, f"proxy_set_header {d.args[0]} {d.args[1]} forwards the raw client Host header")
                elif "host" in vs and s.catch_all():
                    yield _at("NGX017", d, s, f"proxy_set_header {d.args[0]} {d.args[1]} on a catch-all server forwards any Host the client sends")


def check_redirects(model: Model):
    for s in model.servers:
        tainted = _tainted_vars(s)
        for ctx in _walk_ctx(s.ctx):
            for d in ctx.own_named("return"):
                if not d.args:
                    continue
                target = d.args[1] if d.args[0] in REDIRECT_CODES and len(d.args) > 1 else (
                    d.args[0] if len(d.args) == 1 and not d.args[0].isdigit() else None)
                if target:
                    yield from _redirect_target(d, s, target, tainted)
            for d in ctx.own_named("rewrite"):
                if len(d.args) < 2:
                    continue
                flag = d.args[2] if len(d.args) > 2 else ""
                if flag in ("redirect", "permanent") or re.match(r"^(https?://|\$scheme)", d.args[1]):
                    yield from _redirect_target(d, s, d.args[1], tainted)


def _redirect_target(d: Directive, s: Server, target: str, tainted: set[str]):
    auth = _authority(target)
    if auth is None:
        return
    bad = [v for v in _vars(auth) if _is_user(v, tainted) and v != "host"]
    if bad:
        yield _at("NGX018", d, s, f"redirect target {target} takes its scheme/host from ${', $'.join(bad)}")


IF_OK = {"return", "rewrite", "set", "break"}


def check_if(model: Model):
    for s in model.servers:
        for loc in s.all_locations():
            for c in loc.ctx.children:
                if c.kind != "if":
                    continue
                other = sorted({d.name for d in c.own} - IF_OK)
                if other:
                    yield _at("NGX019", c.directive, s, f"if inside {loc.label()} contains {', '.join(other)}")


def check_root(model: Model):
    for s in model.servers:
        by_value: dict[str, list[Directive]] = defaultdict(list)
        for loc in s.all_locations():
            for d in loc.ctx.own_named("root"):
                if not d.args:
                    continue
                inherited = loc.ctx.parent.value("root") if loc.ctx.parent else None
                if inherited == d.args[0]:
                    yield _at("NGX021", d, s, f"{loc.label()} repeats root {d.args[0]} that it already inherits")
                elif loc.ctx.parent is s.ctx:
                    by_value[d.args[0]].append(d)
        if s.ctx.value("root") is None:
            for value, ds in by_value.items():
                if len(ds) >= 2:
                    yield _at("NGX021", ds[0], s, f"root {value} is set in {len(ds)} locations and not at server level")


PROBES = ("/.git/config", "/.env")


def check_dotfiles(model: Model):
    for s in model.servers:
        if not serves_content(s):
            continue
        exposed = []
        where = ""
        for uri in PROBES:
            choice = match_location(s, uri)
            ctx = choice.location.ctx if choice.location else s.ctx
            if any(ctx.own_named(h) for h in HANDLERS) or ctx.own_named("return"):
                continue
            if any(d.args and d.args[0] == "all" for d in ctx.effective("deny")):
                continue
            if choice.location and choice.location.ctx.own_named("alias"):
                exposed.append(uri)
                where = choice.location.label()
                continue
            if ctx.value("root") is None:
                continue
            exposed.append(uri)
            where = choice.location.label() if choice.location else "server level"
        if exposed:
            d = match_location(s, exposed[0]).location
            yield _at("NGX023", d.directive if d else None, s,
                      f"{' and '.join(exposed)} would be served by {where} in {s.label()}", probes=exposed)


def check_default_server(model: Model):
    ports: dict[int, list[Server]] = defaultdict(list)
    for s in model.servers:
        for p in {lst.port for lst in s.listens if lst.port > 0}:
            ports[p].append(s)
    for port, servers in sorted(ports.items()):
        if any(lst.default for s in servers for lst in s.listens if lst.port == port):
            continue
        first = servers[0]
        d = next((lst.directive for lst in first.listens if lst.port == port), None)
        yield _at("NGX024", d, first, f"port {port}: no default_server; {first.label()} answers unknown host names by file order")


CHECKS = [check_headers, check_simple, check_alias, check_tls, check_https_redirect, check_proxy, check_redirects,
          check_if, check_root, check_dotfiles, check_default_server]


def run_checks(model: Model, only: set[str] | None = None, disable: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for check in CHECKS:
        for f in check(model):
            if (only and f.rule not in only) or (disable and f.rule in disable):
                continue
            out.append(f)
    out.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line, f.col, f.rule))
    return out
