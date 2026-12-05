"""Synthetic corpus: hardened base configs with planted issues, clean decoys and known-hard cases.

Every sample is written as nginx.conf + conf.d/*.conf so includes are exercised. Labels are
the set of rule ids that a correct auditor should report for the sample. One author wrote
both the generator and the rules, so scores here measure consistency, not real-world recall.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path

from .core import analyze
from .rules import RULES

HOSTS = ["app", "shop", "api", "docs", "blog", "portal", "status", "media"]
TLDS = ["example.com", "example.test"]
HEADERS = {
    "hsts": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    "xcto": "add_header X-Content-Type-Options nosniff always;",
    "xfo": "add_header X-Frame-Options DENY always;",
    "ref": "add_header Referrer-Policy strict-origin-when-cross-origin always;",
}
DOTFILE_DENY = ["location ~ /\\.(?!well-known/) {", "    deny all;", "}"]


@dataclass
class Srv:
    listens: list[str]
    names: list[str]
    body: list[str] = field(default_factory=list)
    locs: list[list[str]] = field(default_factory=list)

    def render(self) -> str:
        lines = ["server {"]
        lines += [f"    listen {lst};" for lst in self.listens]
        if self.names:
            lines.append(f"    server_name {' '.join(self.names)};")
        lines += [f"    {b}" for b in self.body]
        for loc in self.locs:
            lines.append("")
            lines += [f"    {x}" for x in loc]
        lines.append("}")
        return "\n".join(lines) + "\n"


@dataclass
class Sample:
    name: str
    kind: str  # planted | clean | hard
    expected: set[str]
    http: list[str]
    files: dict[str, list[Srv]]
    note: str = ""
    upstream: bool = False

    def write(self, root: Path) -> Path:
        d = root / self.name
        (d / "conf.d").mkdir(parents=True, exist_ok=True)
        http = ["events {}", "", "http {"]
        if self.upstream:
            http += ["    upstream backend {", "        server 127.0.0.1:8080;", "    }"]
        http += [f"    {x}" for x in self.http] + ["    include conf.d/*.conf;", "}"]
        (d / "nginx.conf").write_text("\n".join(http) + "\n", encoding="utf-8", newline="\n")
        for fname, servers in self.files.items():
            (d / "conf.d" / fname).write_text("\n".join(s.render() for s in servers), encoding="utf-8", newline="\n")
        (d / "labels.json").write_text(json.dumps({"expected": sorted(self.expected), "kind": self.kind, "note": self.note}, indent=2),
                                       encoding="utf-8", newline="\n")
        return d / "nginx.conf"


class Base:
    """A hardened two-file site: catch-all default server, HTTP->HTTPS redirect, TLS app server."""

    def __init__(self, rng: random.Random, name: str):
        self.rng = rng
        self.name = name
        self.host = f"{rng.choice(HOSTS)}.{rng.choice(TLDS)}"
        self.headers_at = rng.choice(["http", "server"])
        self.headers = dict(HEADERS)
        self.http = ["server_tokens off;", "ssl_protocols TLSv1.2 TLSv1.3;"]
        if rng.random() < 0.5:
            self.http.append("ssl_ciphers HIGH:!aNULL:!MD5;")
        self.default = Srv(["80 default_server", "443 ssl default_server"], ["_"],
                           ["ssl_certificate /etc/nginx/tls/default.crt;", "ssl_certificate_key /etc/nginx/tls/default.key;", "return 444;"])
        self.redirect = Srv(["80"], [self.host], ["return 301 https://$host$request_uri;"])
        webroot = f"/srv/{self.host.split('.')[0]}/public"
        self.app = Srv(["443 ssl"], [self.host], [f"ssl_certificate /etc/nginx/tls/{self.host}.crt;",
                                                  f"ssl_certificate_key /etc/nginx/tls/{self.host}.key;", f"root {webroot};"])
        self.app.locs.append(["location / {", "    try_files $uri $uri/ =404;", "}"])
        self.app.locs.append(list(DOTFILE_DENY))
        self.upstream = False
        if rng.random() < 0.5:
            self.add_api()
        if rng.random() < 0.4:
            self.app.locs.append(["location /static/ {", f"    alias /srv/{self.host.split('.')[0]}/static/;", "    expires 7d;", "}"])
        if rng.random() < 0.4:
            self.app.body.append(f"client_max_body_size {rng.choice(['1m', '10m', '25m'])};")

    def add_api(self) -> None:
        if self.upstream:
            return
        self.upstream = True
        self.app.locs.append(["location /api/ {", "    proxy_pass http://backend;", "    proxy_set_header Host $host;",
                              "    proxy_set_header X-Real-IP $remote_addr;", "}"])

    def sample(self, kind: str, expected: set[str], note: str = "", default_file: str = "00-default.conf",
               default: Srv | None | bool = True) -> Sample:
        hdr = [v for v in self.headers.values()]
        http = list(self.http) + (hdr if self.headers_at == "http" else [])
        if self.headers_at == "server":
            self.app.body = [*self.app.body, *hdr]
        files: dict[str, list[Srv]] = {}
        if default is True:
            files[default_file] = [self.default]
        elif isinstance(default, Srv):
            files[default_file] = [default]
        files["10-site.conf"] = [self.redirect, self.app]
        return Sample(self.name, kind, expected, http, files, note, self.upstream)


# ---------- planted issues ----------

def plant(rule: str, b: Base, rng: random.Random) -> str:
    """Mutate the base so that exactly `rule` should fire. Returns a short note."""
    if rule in ("NGX001", "NGX002", "NGX003", "NGX004"):
        key = {"NGX001": "hsts", "NGX002": "xcto", "NGX003": "xfo", "NGX004": "ref"}[rule]
        del b.headers[key]
        if rule == "NGX003" and rng.random() < 0.5:
            b.headers["csp"] = "add_header Content-Security-Policy \"default-src 'self'\" always;"
            return "CSP present but without frame-ancestors"
        return f"{key} header removed ({b.headers_at} level)"
    if rule == "NGX005":
        b.headers_at = rng.choice(["http", "server"])
        path = rng.choice(["/download/", "/reports/", "/export/"])
        if rng.random() < 0.3:
            b.app.locs.append([f"location {path} {{", "    add_header_inherit off;", "}"])
            return "add_header_inherit off in a location"
        b.app.locs.append([f"location {path} {{", '    add_header Cache-Control "no-store";', "}"])
        return "one add_header in a location"
    if rule == "NGX010":
        if rng.random() < 0.5:
            b.app.locs.append(["location /files/ {", "    autoindex on;", "}"])
        else:
            b.app.body.append("autoindex on;")
        return "autoindex on"
    if rule == "NGX011":
        p = rng.choice(["static", "media", "assets", "img"])
        b.app.locs.append([f"location /{p} {{", f"    alias /srv/site/{p}/;", "}"])
        return f"location /{p} + alias with slash"
    if rule == "NGX012":
        if rng.random() < 0.5:
            b.http.remove("server_tokens off;")
            return "server_tokens unset (defaults to on)"
        b.app.body.append("server_tokens on;")
        return "server_tokens on in server"
    if rule == "NGX013":
        weak = rng.choice(["TLSv1 TLSv1.1 TLSv1.2", "SSLv3 TLSv1.2 TLSv1.3", "TLSv1.1 TLSv1.2"])
        if rng.random() < 0.5:
            b.http[1] = f"ssl_protocols {weak};"
        else:
            b.app.body.append(f"ssl_protocols {weak};")
        return weak
    if rule == "NGX014":
        c = rng.choice(["ALL:!aNULL", "RC4-SHA:HIGH:!aNULL", "DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256", "HIGH:MEDIUM:!aNULL", "EXPORT:HIGH"])
        b.app.body.append(f"ssl_ciphers {c};")
        return c
    if rule == "NGX015":
        b.headers_at = "http"
        if rng.random() < 0.5:
            b.redirect.body = [x for x in b.app.body if x.startswith("root ")]
            b.redirect.locs = [list(x) for x in b.app.locs if x[0].startswith(("location / ", "location ~"))]
            return "port 80 server serves the site"
        b.app.listens.insert(0, "80")
        b.redirect.names = [f"old-{b.host}"]
        return "one server on 80 and 443 with no redirect"
    if rule == "NGX016":
        v = rng.choice([("proxy_pass http://$arg_host;",), ("proxy_pass $scheme://$http_x_target$request_uri;",),
                        ("set $target $arg_u;", "proxy_pass http://$target;")])
        b.app.locs.append(["location /fetch/ {", *(f"    {x}" for x in v), "}"])
        return v[-1]
    if rule == "NGX017":
        b.add_api()
        hdr = rng.choice(["Host", "X-Forwarded-Host"])
        api = next(i for i, x in enumerate(b.app.locs) if x[0] == "location /api/ {")
        b.app.locs[api] = [x if "proxy_set_header Host" not in x else f"    proxy_set_header {hdr} $http_host;" for x in b.app.locs[api]]
        return f"{hdr} $http_host"
    if rule == "NGX018":
        v = rng.choice(["return 302 $arg_next;", "return 301 https://$arg_domain/;", "rewrite ^/go/(.*)$ https://$1 redirect;",
                        "return 302 //$http_x_return_to;"])
        b.app.locs.append(["location /go/ {", f"    {v}", "}"])
        return v
    if rule == "NGX019":
        v = rng.choice([["    if ($http_user_agent ~* bot) {", "        limit_rate 10k;", "    }"],
                        ["    if ($request_method = POST) {", "        proxy_pass http://backend;", "    }"],
                        ["    if (-f $request_filename) {", "        expires 1d;", "    }"]])
        if "proxy_pass" in v[1]:
            b.upstream = True
        b.app.locs.append(["location /legacy/ {", *v, "}"])
        return v[1].strip()
    if rule == "NGX020":
        if rng.random() < 0.5:
            b.app.locs.append(["location /upload/ {", "    client_max_body_size 0;", "}"])
        else:
            b.app.body = [x for x in b.app.body if not x.startswith("client_max_body_size")] + ["client_max_body_size 0;"]
        return "client_max_body_size 0"
    if rule == "NGX021":
        webroot = next(x for x in b.app.body if x.startswith("root "))
        if rng.random() < 0.5:
            b.app.locs[0] = ["location / {", f"    {webroot}", "    try_files $uri $uri/ =404;", "}"]
            return "location / repeats server root"
        b.app.body.remove(webroot)
        b.app.locs[0] = ["location / {", f"    {webroot}", "    try_files $uri $uri/ =404;", "}"]
        b.app.locs.append(["location /help/ {", f"    {webroot}", "}"])
        return "same root in two locations, none at server"
    if rule == "NGX022":
        if rng.random() < 0.5:
            b.http.append("merge_slashes off;")
        else:
            b.app.body.append("merge_slashes off;")
        return "merge_slashes off"
    if rule == "NGX023":
        b.app.locs = [x for x in b.app.locs if x != DOTFILE_DENY]
        if rng.random() < 0.4:
            b.app.locs.append(["location ^~ /.git/ {", "    deny all;", "}"])
            return "only /.git/ denied; /.env served"
        return "no dotfile deny"
    if rule == "NGX024":
        return "default server removed"
    raise KeyError(rule)


def clean_variant(b: Base, rng: random.Random) -> str:
    """Near-miss patterns that should not fire."""
    choice = rng.randrange(9)
    if choice == 0:
        b.headers_at = "server"
        b.app.locs.append(["location /download/ {", '    add_header Cache-Control "no-store";',
                           *(f"    {h}" for h in HEADERS.values()), "}"])
        return "location repeats every security header"
    if choice == 1:
        b.app.locs.append(["location /download/ {", "    add_header_inherit merge;", '    add_header Cache-Control "no-store";', "}"])
        return "add_header_inherit merge"
    if choice == 2:
        b.app.locs.append(["location /img {", "    alias /srv/site/img;", "}"])
        return "alias without trailing slash on either side"
    if choice == 3:
        b.app.locs.append(["location /admin/ {", "    if ($request_method !~ ^(GET|POST)$) {", "        return 405;", "    }", "}"])
        return "if with return only"
    if choice == 4:
        b.app.locs.append(["location /old/ {", "    rewrite ^/old/(.*)$ /new/$1 permanent;", "}"])
        b.app.locs.append(["location = /home {", f"    return 301 https://{b.host}$request_uri;", "}"])
        return "path-only rewrite and fixed-host redirect"
    if choice == 5:
        del b.headers["xfo"]
        b.headers["csp"] = "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\" always;"
        return "CSP frame-ancestors instead of X-Frame-Options"
    if choice == 6:
        b.http[0:1] = []
        b.app.body.append("server_tokens off;")
        b.redirect.body.insert(0, "server_tokens off;")
        b.default.body.insert(0, "server_tokens off;")
        return "server_tokens off per server"
    if choice == 7:
        b.http = [x for x in b.http if not x.startswith("ssl_ciphers")] + ["ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:!3DES:!RC4;"]
        return "explicit modern cipher list with negations"
    b.add_api()
    return "proxy with Host $host on an exact-name server"


def hard_cases(rng: random.Random, start: int) -> list[Sample]:
    """Cases the linter is expected to get wrong. Kept in the corpus so scores are not 100% by construction."""
    out = []

    b = Base(rng, f"s{start:03d}-hard-map-redirect")
    b.http.append('map $arg_next $dest { default "/"; "~.+" $arg_next; }')
    b.app.locs.append(["location /go/ {", "    return 302 $dest;", "}"])
    out.append(b.sample("hard", {"NGX018"}, "open redirect through map (map not modelled)"))

    b = Base(rng, f"s{start + 1:03d}-hard-map-ssrf")
    b.http.append('map $http_x_backend $be { default "127.0.0.1:8080"; "~.+" $http_x_backend; }')
    b.app.locs.append(["location /svc/ {", "    proxy_pass http://$be;", "}"])
    out.append(b.sample("hard", {"NGX016"}, "SSRF through map (map not modelled)"))

    b = Base(rng, f"s{start + 2:03d}-hard-more-headers")
    b.headers = {}
    b.headers_at = "http"
    b.http.append('more_set_headers "Strict-Transport-Security: max-age=31536000" "X-Content-Type-Options: nosniff" '
                  '"X-Frame-Options: DENY" "Referrer-Policy: no-referrer";')
    out.append(b.sample("hard", set(), "headers set by the headers-more module (not core)"))

    b = Base(rng, f"s{start + 3:03d}-hard-alias-dotfiles")
    b.app.locs = [x for x in b.app.locs if x != DOTFILE_DENY]
    b.app.locs.append(["location ^~ /.git/ {", "    deny all;", "}"])
    b.app.locs.append(["location = /.env {", "    return 404;", "}"])
    b.app.locs.append(["location /assets/ {", "    alias /srv/repo/;", "}"])
    out.append(b.sample("hard", {"NGX023"}, "/assets/.git/config served through alias (only root probes are tried)"))

    b = Base(rng, f"s{start + 4:03d}-hard-header-in-if")
    b.app.locs.append(["location /beta/ {", "    if ($arg_preview) {", '        add_header X-Preview "1";', "    }", "}"])
    out.append(b.sample("hard", {"NGX005", "NGX019"}, "add_header inside if drops parent headers (if blocks not modelled for headers)"))

    b = Base(rng, f"s{start + 5:03d}-hard-acme-only")
    b.headers_at = "server"
    b.redirect.body = []
    b.redirect.locs = [["location /.well-known/acme-challenge/ {", "    root /var/www/acme;", "}"],
                       ["location / {", "    return 301 https://$host$request_uri;", "}"]]
    out.append(b.sample("hard", set(), "port 80 server only serves ACME files and redirects"))

    b = Base(rng, f"s{start + 6:03d}-hard-control-alias")
    b.app.body.append("ssl_session_tickets off;")
    b.app.locs.append(["location /docs {", "    alias /srv/docs/;", "}"])
    out.append(b.sample("hard", {"NGX011"}, "control: a planted issue in an otherwise unusual site"))
    return out


def generate(seed: int = 7, per_rule: int = 6, clean: int = 24) -> list[Sample]:
    rng = random.Random(seed)
    samples: list[Sample] = []
    i = 0
    for rule in RULES:
        for _ in range(per_rule):
            b = Base(rng, f"s{i:03d}-{RULES[rule].slug}")
            note = plant(rule, b, rng)
            if rule == "NGX024":
                if rng.random() < 0.5:
                    samples.append(b.sample("planted", {rule}, note, default=False))
                else:
                    loose = Srv(["80", "443 ssl"], ["_"], list(b.default.body))
                    samples.append(b.sample("planted", {rule}, "catch-all without default_server, sorted last", "zz-default.conf", loose))
            else:
                samples.append(b.sample("planted", {rule}, note))
            i += 1
    for _ in range(clean):
        b = Base(rng, f"s{i:03d}-clean")
        samples.append(b.sample("clean", set(), clean_variant(b, rng)))
        i += 1
    samples += hard_cases(rng, i)
    return samples


def write_corpus(out: Path, seed: int = 7, per_rule: int = 6, clean: int = 24) -> list[Path]:
    return [s.write(out) for s in generate(seed, per_rule, clean)]


def evaluate(corpus: Path) -> dict:
    """Score every sample directory under `corpus`. Unit: (sample, rule) pairs."""
    stats = {r: {"tp": 0, "fp": 0, "fn": 0} for r in RULES}
    samples = []
    for d in sorted(p for p in corpus.iterdir() if (p / "labels.json").is_file()):
        labels = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        expected = set(labels["expected"])
        res = analyze(d / "nginx.conf", d)
        if res.error:
            raise RuntimeError(f"corpus sample {d.name} failed to parse: {res.error}")
        got = {f.rule for f in res.findings}
        for r in RULES:
            if r in got and r in expected:
                stats[r]["tp"] += 1
            elif r in got:
                stats[r]["fp"] += 1
            elif r in expected:
                stats[r]["fn"] += 1
        samples.append({"sample": d.name, "kind": labels["kind"], "expected": sorted(expected), "got": sorted(got),
                        "missed": sorted(expected - got), "extra": sorted(got - expected)})
    for s in stats.values():
        s["precision"] = s["tp"] / (s["tp"] + s["fp"]) if s["tp"] + s["fp"] else None
        s["recall"] = s["tp"] / (s["tp"] + s["fn"]) if s["tp"] + s["fn"] else None
    tot = {k: sum(s[k] for s in stats.values()) for k in ("tp", "fp", "fn")}
    tot["precision"] = tot["tp"] / (tot["tp"] + tot["fp"]) if tot["tp"] + tot["fp"] else None
    tot["recall"] = tot["tp"] / (tot["tp"] + tot["fn"]) if tot["tp"] + tot["fn"] else None
    return {"rules": stats, "total": tot, "samples": samples}


def eval_markdown(result: dict) -> str:
    def pct(x):
        return "n/a" if x is None else f"{x:.2f}"
    lines = ["| Rule | Slug | TP | FP | FN | Precision | Recall |", "|---|---|---:|---:|---:|---:|---:|"]
    for rid, s in result["rules"].items():
        lines.append(f"| {rid} | {RULES[rid].slug} | {s['tp']} | {s['fp']} | {s['fn']} | {pct(s['precision'])} | {pct(s['recall'])} |")
    t = result["total"]
    lines.append(f"| **all** | | {t['tp']} | {t['fp']} | {t['fn']} | {pct(t['precision'])} | {pct(t['recall'])} |")
    return "\n".join(lines) + "\n"
