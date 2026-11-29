import io
import stat
import zipfile

import pytest

from app.workspace import WorkspaceError, extract_zip


def _zip(tmp_path, entries, name="a.zip"):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w") as z:
        for n, data in entries:
            if isinstance(data, zipfile.ZipInfo):
                z.writestr(data, n)
            else:
                z.writestr(n, data)
    return p


def test_extracts_and_flattens_single_root(tmp_path):
    p = _zip(tmp_path, [("proj/app.py", "print(1)"), ("proj/sub/x.txt", "x")])
    stats = extract_zip(p, tmp_path / "out")
    assert (tmp_path / "out" / "app.py").read_text() == "print(1)"
    assert stats["files"] == 2


@pytest.mark.parametrize("bad", ["../evil.py", "a/../../evil.py", "/etc/passwd", "C:/Windows/evil.dll", "..\\evil.py"])
def test_rejects_path_traversal(tmp_path, bad):
    with pytest.raises(WorkspaceError):
        extract_zip(_zip(tmp_path, [(bad, "x")]), tmp_path / "out")
    assert not (tmp_path / "evil.py").exists()


def test_skips_symlinks(tmp_path):
    info = zipfile.ZipInfo("link")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    p = tmp_path / "s.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(info, "/etc/passwd")
        z.writestr("ok.txt", "ok")
    stats = extract_zip(p, tmp_path / "out")
    assert stats["symlinks_skipped"] == 1 and not (tmp_path / "out" / "link").exists()


def test_rejects_oversized_archive(tmp_path, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "max_extracted_mb", 1)
    p = tmp_path / "bomb.zip"
    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.txt", "0" * (2 * 1024 * 1024))
    with pytest.raises(WorkspaceError, match="expands beyond"):
        extract_zip(p, tmp_path / "out")


def test_rejects_non_zip(tmp_path):
    p = tmp_path / "x.zip"
    p.write_bytes(b"not a zip")
    with pytest.raises(WorkspaceError):
        extract_zip(p, tmp_path / "out")
