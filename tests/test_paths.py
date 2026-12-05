from __future__ import annotations

from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from nginx_lint.paths import PathEscapeError, expand_on_disk, is_within, map_include, normalize


@pytest.mark.parametrize("flavour,root,target,ok", [
    (PurePosixPath, "/srv/cfg", "/srv/cfg/conf.d/a.conf", True),
    (PurePosixPath, "/srv/cfg", "/srv/cfg", True),
    (PurePosixPath, "/srv/cfg", "/srv/cfg/../x", False),
    (PurePosixPath, "/srv/cfg", "/srv/cfgx/a", False),
    (PurePosixPath, "/srv/cfg", "/srv/cfg/a/../../cfg/b", True),
    (PureWindowsPath, r"C:\cfg", r"C:\cfg\conf.d\a.conf", True),
    (PureWindowsPath, r"C:\cfg", r"c:\CFG\a.conf", True),
    (PureWindowsPath, r"C:\cfg", r"C:\cfg\..\Windows\x", False),
    (PureWindowsPath, r"C:\cfg", r"D:\cfg\a.conf", False),
    (PureWindowsPath, r"C:\cfg", r"C:\cfgx\a.conf", False),
])
def test_is_within(flavour, root, target, ok):
    assert is_within(flavour(root), flavour(target)) is ok


def test_normalize_above_anchor():
    with pytest.raises(PathEscapeError):
        normalize(PurePosixPath("/../etc"))
    assert normalize(PurePosixPath("/a/./b/../c")) == PurePosixPath("/a/c")


@pytest.mark.parametrize("flavour,root,base", [
    (PurePosixPath, "/work/root", "/work/root/etc/nginx"),
    (PureWindowsPath, r"C:\work\root", r"C:\work\root\etc\nginx"),
])
def test_map_include_both_flavours(flavour, root, base):
    r, b = flavour(root), flavour(base)
    assert map_include("/etc/nginx/conf.d/x.conf", r, b) == flavour(r, "etc", "nginx", "conf.d", "x.conf")
    assert map_include("conf.d/x.conf", r, b) == flavour(b, "conf.d", "x.conf")
    assert map_include("../nginx/x.conf", r, b) == flavour(b, "x.conf")
    for bad in ("../../../x.conf", "/../x.conf", "/etc/../../x.conf"):
        with pytest.raises(PathEscapeError):
            map_include(bad, r, b)


@pytest.mark.parametrize("arg", ["conf.d\\x.conf", "..\\..\\x.conf", "C:/x.conf", "c:x.conf", "a\x00b"])
def test_map_include_rejects_non_posix(arg):
    with pytest.raises(PathEscapeError):
        map_include(arg, PureWindowsPath(r"C:\r"), PureWindowsPath(r"C:\r"))


def test_windows_flavour_absolute_posix_path_stays_on_root_drive():
    out = map_include("/etc/nginx/nginx.conf", PureWindowsPath(r"D:\cfgroot"), PureWindowsPath(r"D:\cfgroot"))
    assert out == PureWindowsPath(r"D:\cfgroot\etc\nginx\nginx.conf")


def test_on_disk_dotdot_escape(tmp_path: Path):
    (tmp_path / "root").mkdir()
    (tmp_path / "x.conf").write_text("", encoding="utf-8")
    with pytest.raises(PathEscapeError):
        expand_on_disk("../x.conf", tmp_path / "root", tmp_path / "root")
    with pytest.raises(PathEscapeError):
        expand_on_disk("../*.conf", tmp_path / "root", tmp_path / "root")


def test_on_disk_glob_sorted(tmp_path: Path):
    d = tmp_path / "conf.d"
    d.mkdir()
    for n in ("b.conf", "a.conf", "c.txt"):
        (d / n).write_text("", encoding="utf-8")
    out = expand_on_disk("conf.d/*.conf", tmp_path, tmp_path)
    assert [p.name for p in out] == ["a.conf", "b.conf"]
