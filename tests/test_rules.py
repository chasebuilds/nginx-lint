from __future__ import annotations

import pytest
from conftest import model_of, rules_of, site

from nginx_lint.rules import RULES, run_checks


def test_hardened_site_is_clean():
    assert rules_of(site()) == []


def test_every_rule_has_metadata():
    for r in RULES.values():
        assert r.id.startswith("NGX") and r.severity in ("info", "low", "medium", "high")
        assert r.title and r.explanation and r.fix


POSITIVE = [
    ("NGX001", site().replace('add_header Strict-Transport-Security "max-age=31536000" always;', "")),
    ("NGX002", site().replace("add_header X-Content-Type-Options nosniff always;", "")),
    ("NGX003", site().replace("add_header X-Frame-Options DENY always;", "")),
    ("NGX004", site().replace("add_header Referrer-Policy no-referrer always;", "")),
    ("NGX005", site('location /dl/ { add_header Cache-Control "no-store"; }')),
    ("NGX005", site("location /dl/ { add_header_inherit off; }")),
    ("NGX010", site("location /files/ { autoindex on; }")),
    ("NGX011", site("location /static { alias /srv/static/; }")),
    ("NGX012", site().replace("server_tokens off;", "")),
    ("NGX012", site("server_tokens build;")),
    ("NGX013", site(http_extra="ssl_protocols TLSv1 TLSv1.2;")),
    ("NGX013", site("ssl_protocols SSLv3 TLSv1.2;")),
    ("NGX014", site("ssl_ciphers RC4-SHA:HIGH;")),
    ("NGX014", site("ssl_ciphers ALL:!aNULL;")),
    ("NGX014", site("ssl_ciphers DES-CBC3-SHA:HIGH;")),
    ("NGX015", site().replace("server { listen 80; server_name app.example.com; return 301 https://$host$request_uri; }",
                              "server { listen 80; server_name app.example.com; root /srv/app; location ~ /\\. { deny all; } }")),
    ("NGX015", site().replace("listen 443 ssl;\n", "listen 443 ssl;\n        listen 80;\n")),
    ("NGX016", site("location /f/ { proxy_pass http://$arg_host; }")),
    ("NGX016", site("location /f/ { proxy_pass $scheme://$http_x_target$request_uri; }")),
    ("NGX016", site("location /f/ { set $t $arg_u; proxy_pass http://$t; }")),
    ("NGX016", site(r"location ~ ^/p/(.*)$ { proxy_pass http://$1; }")),
    ("NGX017", site("location /api/ { proxy_pass http://127.0.0.1:8080; proxy_set_header Host $http_host; }")),
    ("NGX017", site("location /api/ { proxy_pass http://127.0.0.1:8080; proxy_set_header X-Forwarded-Host $http_host; }")),
    ("NGX018", site("location /go { return 302 $arg_next; }")),
    ("NGX018", site("location /go { return 301 https://$arg_domain/; }")),
    ("NGX018", site("location /go { return 302 //$http_x_to; }")),
    ("NGX018", site("location /go { return 302 https://$request_uri; }")),
    ("NGX018", site("rewrite ^/go/(.*)$ https://$1 redirect;")),
    ("NGX018", site("location /go { return $arg_next; }")),
    ("NGX019", site("location /l/ { if ($http_user_agent ~ bot) { limit_rate 10k; } }")),
    ("NGX020", site("client_max_body_size 0;")),
    ("NGX021", site("location /a/ { root /srv/app; }")),
    ("NGX022", site(http_extra="merge_slashes off;")),
    ("NGX023", site().replace("location ~ /\\.(?!well-known/) { deny all; }", "")),
    ("NGX023", site().replace("location ~ /\\.(?!well-known/) { deny all; }", "location ^~ /.git/ { deny all; }")),
    ("NGX024", site().replace("listen 80 default_server; listen 443 ssl default_server;", "listen 80; listen 443 ssl;")),
]


@pytest.mark.parametrize("rule,text", POSITIVE)
def test_positive(rule, text):
    got = rules_of(text)
    assert rule in got, got
    assert set(got) == {rule}, f"unexpected extra findings: {got}"


NEGATIVE = [
    site('location /dl/ { add_header Cache-Control x; add_header Strict-Transport-Security "max-age=1" always; '
         "add_header X-Content-Type-Options nosniff; add_header X-Frame-Options DENY; add_header Referrer-Policy no-referrer; }"),
    site('location /dl/ { add_header_inherit merge; add_header Cache-Control "no-store"; }'),
    site("location /dl/ { add_header Cache-Control x; return 404; }"),
    site("location /img { alias /srv/img; }"),
    site("location /img/ { alias /srv/img/; }"),
    site(r"location ~ ^/u/(.+)$ { alias /srv/u/$1; }"),
    site("location /a/ { if ($request_method != GET) { return 405; } }"),
    site("location /a/ { if ($arg_x) { set $y 1; rewrite ^ /b break; } }"),
    site("location /old/ { rewrite ^/old/(.*)$ /new/$1 permanent; }"),
    site("location /h { return 301 https://app.example.com$request_uri; }"),
    site("location /h { return 302 /login?next=$arg_next; }"),
    site("location /api/ { proxy_pass http://127.0.0.1:8080/$arg_x; proxy_set_header Host $host; }"),
    site("client_max_body_size 50m;"),
    site("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!3DES:!RC4:!aNULL;"),
    site().replace("add_header X-Frame-Options DENY always;", "add_header Content-Security-Policy \"frame-ancestors 'none'\" always;"),
    site("location / { root /srv/other; }").replace("location / { try_files $uri =404; }", ""),
    site("location /api/ { proxy_pass http://127.0.0.1:8080; }").replace("location ~ /\\.(?!well-known/) { deny all; }",
                                                                       "location ~ /\\. { return 404; }"),
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_negative(text):
    assert rules_of(text) == []


def test_hsts_only_for_tls_servers():
    text = """http { server_tokens off;
        add_header X-Content-Type-Options nosniff; add_header X-Frame-Options DENY; add_header Referrer-Policy no-referrer;
        server { listen 80 default_server; server_name plain.example.test; root /srv/p; location ~ /\\. { deny all; } } }"""
    assert rules_of(text) == []


def test_host_on_catch_all_server_flags_host_header():
    text = site().replace("listen 443 ssl;\n        server_name app.example.com;", "listen 443 ssl;\n        server_name *.example.com;")
    text = text.replace("%EXTRA%", "")
    text = text.replace("location / { try_files $uri =404; }",
                        "location / { try_files $uri =404; }\n location /api/ { proxy_pass http://127.0.0.1:1; proxy_set_header Host $host; }")
    assert "NGX017" in rules_of(text)


def test_inheritance_drop_lists_dropped_headers():
    fs = run_checks(model_of(site('location /dl/ { add_header Cache-Control "no-store"; }')))
    f = next(f for f in fs if f.rule == "NGX005")
    assert f.extra["dropped"] == ["referrer-policy", "strict-transport-security", "x-content-type-options", "x-frame-options"]
    assert f.line > 0


def test_only_and_disable():
    m = model_of(site("autoindex on; client_max_body_size 0;"))
    assert {f.rule for f in run_checks(m, only={"NGX010"})} == {"NGX010"}
    assert {f.rule for f in run_checks(m, disable={"NGX010"})} == {"NGX020"}


def test_findings_sorted_by_severity():
    fs = run_checks(model_of(site("autoindex on; location /static { alias /s/; }")))
    assert [f.rule for f in fs] == ["NGX011", "NGX010"]
