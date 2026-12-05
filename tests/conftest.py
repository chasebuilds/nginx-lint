from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from nginx_lint.model import build
from nginx_lint.parser import parse_string
from nginx_lint.rules import run_checks


def model_of(text: str):
    return build(parse_string(textwrap.dedent(text)))


def rules_of(text: str) -> list[str]:
    return [f.rule for f in run_checks(model_of(text))]


@pytest.fixture
def write(tmp_path: Path):
    def _write(rel: str, text: str) -> Path:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
        return p
    return _write


# A hardened site; tests mutate it to plant one issue at a time.
HARDENED = """
http {
    server_tokens off;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy no-referrer always;
    server { listen 80 default_server; listen 443 ssl default_server; server_name _; return 444; }
    server { listen 80; server_name app.example.com; return 301 https://$host$request_uri; }
    server {
        listen 443 ssl;
        server_name app.example.com;
        root /srv/app;
        location / { try_files $uri =404; }
        location ~ /\\.(?!well-known/) { deny all; }
        %EXTRA%
    }
}
"""


def site(extra: str = "", http_extra: str = "") -> str:
    return HARDENED.replace("%EXTRA%", extra).replace("http {", "http {\n" + http_extra, 1)
