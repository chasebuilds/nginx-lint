from __future__ import annotations

import pytest
from conftest import model_of

from nginx_lint.model import match_location, parse_listen, select_server
from nginx_lint.parser import parse_string

DOC_EXAMPLE = r"""
http { server {
    listen 80;
    server_name example.com;
    location = / { return 200 A; }
    location / { return 200 B; }
    location /documents/ { return 200 C; }
    location ^~ /images/ { return 200 D; }
    location ~* \.(gif|jpg|jpeg)$ { return 200 E; }
} }
"""


@pytest.mark.parametrize("uri,body", [
    ("/", "A"), ("/index.html", "B"), ("/documents/document.html", "C"), ("/images/1.gif", "D"), ("/documents/1.jpg", "E"),
    ("/DOCUMENTS/1.JPG", "E"),
])
def test_location_order_matches_nginx_docs_example(uri, body):
    s = model_of(DOC_EXAMPLE).servers[0]
    loc = match_location(s, uri).location
    assert loc.ctx.own_named("return")[0].args[1] == body


def test_regex_first_in_file_order_wins():
    s = model_of(r"http { server { location ~ \.php$ { return 200 one; } location ~ index { return 200 two; } } }").servers[0]
    assert match_location(s, "/index.php").location.path == r"\.php$"


def test_nested_location_regex_checked_before_outer_regex():
    s = model_of(r"""http { server {
        location /app/ { location ~ \.js$ { return 200 inner; } }
        location ~ \.js$ { return 200 outer; }
    } }""").servers[0]
    chain = match_location(s, "/app/x.js").chain
    assert [c.path for c in chain] == ["/app/", r"\.js$"]
    assert chain[-1].ctx.own_named("return")[0].args[1] == "inner"
    assert match_location(s, "/other/x.js").location.ctx.own_named("return")[0].args[1] == "outer"


def test_no_location_falls_back_to_server():
    s = model_of("http { server { location /a/ { } } }").servers[0]
    c = match_location(s, "/b")
    assert c.location is None and "server-level" in c.steps[-1]


def test_unsupported_regex_is_skipped_with_note():
    s = model_of(r"http { server { location ~ \Qa.b\E { } location / { } } }").servers[0]
    c = match_location(s, "/a.b")
    assert c.location.path == "/"
    assert any("not supported" in st for st in c.steps)


SERVERS = r"""
http {
    server { listen 80; server_name first.example.com; }
    server { listen 80; server_name ~^www\d+\.example\.org$; }
    server { listen 80; server_name *.example.com; }
    server { listen 80; server_name *.api.example.com; }
    server { listen 80; server_name mail.*; }
    server { listen 80; server_name exact.example.com; }
    server { listen 8080 default_server; server_name other.example.test; }
    server { listen 8080; server_name second.example.test; }
}
"""


@pytest.mark.parametrize("host,port,expect_index,reason", [
    ("exact.example.com", 80, 5, "exact"),
    ("EXACT.example.com.", 80, 5, "exact"),
    ("v1.api.example.com", 80, 3, "leading wildcard"),
    ("www1.example.com", 80, 2, "leading wildcard"),
    ("mail.example.test", 80, 4, "trailing wildcard"),
    ("www7.example.org", 80, 1, "regex"),
    ("nobody.example.org", 80, 0, "first server"),
    ("nobody.example.org", 8080, 6, "default_server"),
])
def test_server_selection(host, port, expect_index, reason):
    choice = select_server(model_of(SERVERS), host, port)
    assert choice.server.index == expect_index
    assert reason in choice.reason


def test_no_server_on_port():
    assert select_server(model_of(SERVERS), "a.example.com", 9999).server is None


@pytest.mark.parametrize("arg,addr,port,ssl,default", [
    ("listen 80;", "*", 80, False, False),
    ("listen 443 ssl default_server;", "*", 443, True, True),
    ("listen 127.0.0.1:8080;", "127.0.0.1", 8080, False, False),
    ("listen [::]:443 ssl;", "[::]", 443, True, False),
    ("listen [::1];", "[::1]", 80, False, False),
    ("listen localhost;", "localhost", 80, False, False),
    ("listen 443 quic;", "*", 443, True, False),
])
def test_parse_listen(arg, addr, port, ssl, default):
    lst = parse_listen(parse_string(arg)[0])
    assert (lst.addr, lst.port, lst.ssl, lst.default) == (addr, port, ssl, default)


HEADERS = """
http {
    add_header X-Frame-Options DENY;
    add_header X-Content-Type-Options nosniff;
    server {
        location /inherit/ { }
        location /replace/ { add_header Cache-Control no-store; }
        location /off/ { add_header_inherit off; }
        location /merge/ { add_header_inherit merge; add_header Cache-Control no-store; }
        location /outer/ { add_header A 1; location /outer/inner/ { } }
    }
}
"""


@pytest.mark.parametrize("uri,names", [
    ("/inherit/", ["X-Frame-Options", "X-Content-Type-Options"]),
    ("/replace/", ["Cache-Control"]),
    ("/off/", []),
    ("/merge/", ["Cache-Control", "X-Frame-Options", "X-Content-Type-Options"]),
    ("/outer/inner/x", ["A"]),
])
def test_add_header_inheritance(uri, names):
    s = model_of(HEADERS).servers[0]
    ctx = match_location(s, uri).location.ctx
    assert [d.args[0] for d in ctx.effective_headers()] == names


def test_plain_inheritance_and_not_inherited():
    m = model_of("http { root /a; server { return 301 /x; location / { } location /b/ { root /b; } } }")
    s = m.servers[0]
    assert match_location(s, "/").location.ctx.value("root") == "/a"
    assert match_location(s, "/b/").location.ctx.value("root") == "/b"
    assert match_location(s, "/").location.ctx.effective("return") == []
