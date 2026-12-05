from __future__ import annotations

import os

import pytest

from nginx_lint.parser import ParseError, parse, parse_string, tokenize


def test_directives_blocks_and_positions():
    ds = parse_string("http {\n  server {\n    listen 80;\n  }\n}\n")
    http = ds[0]
    assert http.name == "http" and http.block is not None
    listen = http.block[0].block[0]
    assert (listen.name, listen.args, listen.line, listen.col) == ("listen", ["80"], 3, 5)


def test_quotes_and_escapes():
    ds = parse_string(r"""add_header X "a \"b\" c";  add_header Y 'it\'s';  set $v "t\tx";""")
    assert ds[0].args == ["X", 'a "b" c'] and ds[0].quoted == [False, True]
    assert ds[1].args == ["Y", "it's"]
    assert ds[2].args == ["$v", "t\tx"]


def test_regex_backslashes_kept():
    ds = parse_string(r"location ~ \.php$ { }")
    assert ds[0].args == ["~", r"\.php$"]


def test_comments_and_hash_inside_word():
    ds = parse_string("# top\nreturn 200 a#b; # tail\n")
    assert ds[0].args == ["200", "a#b"]


def test_variables():
    ds = parse_string("set $x ${host}_$arg_q;")
    assert ds[0].variables() == {"x", "host", "arg_q"}


def test_braced_variable_does_not_open_block():
    ds = parse_string("return 302 https://${host}/x;")
    assert ds[0].args == ["302", "https://${host}/x"]


@pytest.mark.parametrize("text,line,col,msg", [
    ('add_header X "open;\n', 1, 14, "unterminated"),
    ("server {\n listen 80\n}\n", 3, 1, "not terminated"),
    ("listen 80;\n}\n", 2, 1, "unexpected '}'"),
    ("http {\n server {\n", 2, 2, "block 'server' is not closed"),
    ("listen 80", 1, 1, "unexpected end of file"),
    ("{ }", 1, 1, "unexpected '{'"),
])
def test_errors_have_file_line_col(text, line, col, msg):
    with pytest.raises(ParseError) as e:
        parse_string(text, "t.conf")
    assert (e.value.file, e.value.line, e.value.col) == ("t.conf", line, col)
    assert msg in e.value.msg
    assert str(e.value).startswith(f"t.conf:{line}:{col}:")


def test_tokenize_quote_followed_by_junk():
    with pytest.raises(ParseError):
        tokenize('"a"b;', "x")


def test_include_glob_relative_and_absolute(write, tmp_path):
    write("etc/nginx/nginx.conf", "http {\n include conf.d/*.conf;\n include /etc/nginx/extra/one.conf;\n}\n")
    write("etc/nginx/conf.d/b.conf", "server { listen 81; }\n")
    write("etc/nginx/conf.d/a.conf", "server { listen 80; }\n")
    write("etc/nginx/conf.d/skip.txt", "garbage {\n")
    write("etc/nginx/extra/one.conf", "server_tokens off;\n")
    cfg = parse(tmp_path / "etc/nginx/nginx.conf", root=tmp_path)
    body = cfg.directives[0].block
    assert [(d.name, d.args) for d in body] == [("server", []), ("server", []), ("server_tokens", ["off"])]
    assert body[0].file == "etc/nginx/conf.d/a.conf" and body[1].file == "etc/nginx/conf.d/b.conf"
    assert body[0].include_from is not None and body[0].include_from.line == 2
    assert cfg.files == ["etc/nginx/nginx.conf", "etc/nginx/conf.d/a.conf", "etc/nginx/conf.d/b.conf", "etc/nginx/extra/one.conf"]


def test_include_glob_without_matches_is_fine(write, tmp_path):
    p = write("nginx.conf", "include sites/*.conf;\n")
    assert parse(p).directives == []


def test_missing_include_reports_including_line(write):
    p = write("nginx.conf", "http {\n  include nope.conf;\n}\n")
    with pytest.raises(ParseError) as e:
        parse(p)
    assert (e.value.file, e.value.line, e.value.col) == ("nginx.conf", 2, 3)


def test_include_cycle(write):
    p = write("nginx.conf", "include a.conf;\n")
    write("a.conf", "include b.conf;\n")
    write("b.conf", "include a.conf;\n")
    with pytest.raises(ParseError) as e:
        parse(p)
    assert "include cycle" in e.value.msg and e.value.file == "b.conf"


def test_same_file_twice_is_not_a_cycle(write):
    p = write("nginx.conf", "include a.conf;\ninclude a.conf;\n")
    write("a.conf", "server_tokens off;\n")
    assert len(parse(p).directives) == 2


@pytest.mark.parametrize("arg", ["../secret.conf", "conf.d/../../secret.conf", "/../secret.conf", "../*.conf"])
def test_include_escape_refused(write, tmp_path, arg):
    write("secret.conf", "server_tokens on;\n")
    p = write("site/nginx.conf", f"include {arg};\n")
    with pytest.raises(ParseError) as e:
        parse(p, root=tmp_path / "site")
    assert "escapes root" in e.value.msg or "climbs" in e.value.msg


def test_include_backslash_and_drive_refused(write):
    p = write("nginx.conf", "include conf.d\\\\x.conf;\ninclude C:/x.conf;\n")
    with pytest.raises(ParseError) as e:
        parse(p)
    assert "POSIX" in e.value.msg


def test_symlink_escape_refused(write, tmp_path):
    write("outside/evil.conf", "server_tokens on;\n")
    site = tmp_path / "site"
    site.mkdir()
    try:
        os.symlink(tmp_path / "outside" / "evil.conf", site / "evil.conf")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    p = write("site/nginx.conf", "include evil.conf;\n")
    with pytest.raises(ParseError) as e:
        parse(p, root=site)
    assert "outside root" in e.value.msg


def test_entry_outside_root(write, tmp_path):
    p = write("a/nginx.conf", "")
    (tmp_path / "b").mkdir()
    with pytest.raises(ParseError):
        parse(p, root=tmp_path / "b")


def test_non_utf8_file(tmp_path):
    p = tmp_path / "nginx.conf"
    p.write_bytes(b"server_name \xff;\n")
    with pytest.raises(ParseError) as e:
        parse(p)
    assert "UTF-8" in e.value.msg
