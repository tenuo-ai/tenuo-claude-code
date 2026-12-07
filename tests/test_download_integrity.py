"""Downloaded code must be authenticated before extraction or replacement."""
import hashlib
import io
import re
import tarfile
import zipfile
from unittest.mock import Mock

import pytest

from tenuo_claude_code import authorizer_runtime as art


@pytest.fixture(params=["tar.gz", "zip"])
def download(monkeypatch, tmp_path, request):
    triple = "x86_64-pc-windows-msvc" if request.param == "zip" else "x86_64-unknown-linux-gnu"
    name = f"tenuo-authorizer-v0.3.10-{triple}.{request.param}"
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz") as archive:
        member = tarfile.TarInfo("tenuo-authorizer")
        member.size = len(b"verified binary")
        archive.addfile(member, io.BytesIO(b"verified binary"))
    if request.param == "zip":
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("tenuo-authorizer.exe", b"verified binary")
    data = payload.getvalue()
    dest = tmp_path / "bin" / "tenuo-authorizer"
    dest.parent.mkdir()
    dest.write_bytes(b"existing binary")
    monkeypatch.setattr(art, "managed_binary_path", lambda: dest)
    monkeypatch.setattr(art, "platform_triple", lambda: triple)
    monkeypatch.setattr(art, "AUTHORIZER_SHA256", {"v0.3.10": {name: hashlib.sha256(data).hexdigest()}})
    downloader = Mock(side_effect=lambda url, path: path.write_bytes(data))
    monkeypatch.setattr(art, "_download_url", downloader)
    fallback = Mock(side_effect=AssertionError("must not fall back"))
    monkeypatch.setattr(art, "install_via_cargo", fallback)
    return dest, downloader, fallback, name


def test_verified_archive_replaces_binary(download):
    dest, downloader, _, name = download
    assert art.download_release_binary() == dest
    assert dest.read_bytes() == b"verified binary"
    assert dest.stat().st_mode & 0o111 == 0o111
    assert downloader.call_args.args[0] == f"https://github.com/tenuo-ai/tenuo/releases/download/v0.3.10/{name}"
    assert list(dest.parent.iterdir()) == [dest]


def test_mismatch_never_extracts_or_falls_back(download, monkeypatch):
    dest, downloader, fallback, _ = download
    downloader.side_effect = lambda url, path: path.write_bytes(b"tampered archive")
    extractor = Mock(side_effect=AssertionError("must not extract"))
    monkeypatch.setattr(art, "_extract_executable", extractor)
    with pytest.raises(SystemExit, match="SHA-256 mismatch"):
        art.install_authorizer(force=True)
    assert dest.read_bytes() == b"existing binary"
    extractor.assert_not_called()
    fallback.assert_not_called()


@pytest.mark.parametrize("pins", [{}, {"v0.3.10": {}}, {"v0.3.10": {"other": "0" * 64}}])
def test_missing_pin_fails_before_download(download, monkeypatch, pins):
    dest, downloader, fallback, _ = download
    monkeypatch.setattr(art, "AUTHORIZER_SHA256", pins)
    with pytest.raises(SystemExit, match="checksum|SHA-256"):
        art.install_authorizer(force=True)
    downloader.assert_not_called()
    fallback.assert_not_called()
    assert dest.read_bytes() == b"existing binary"


@pytest.mark.parametrize("stage", ["extract", "chmod", "replace"])
@pytest.mark.parametrize("error", [OSError, FileNotFoundError, RuntimeError])
def test_install_failure_preserves_binary(download, monkeypatch, stage, error):
    dest, _, _, _ = download
    def fail(*args, **kw):
        raise error("simulated failure")
    if stage == "extract":
        monkeypatch.setattr(art, "_extract_executable", fail)
    elif stage == "chmod":
        monkeypatch.setattr(art.Path, "chmod", fail)
    else:
        monkeypatch.setattr(art.os, "replace", fail)
    with pytest.raises(error, match="simulated"):
        art.install_authorizer(force=True)
    assert dest.read_bytes() == b"existing binary"
    assert list(dest.parent.iterdir()) == [dest]


def test_default_release_has_pins_for_all_supported_archives():
    from tenuo_claude_code.authorizer_checksums import AUTHORIZER_SHA256
    pins = AUTHORIZER_SHA256[art.release_tag()]
    for triple in ("aarch64-apple-darwin", "x86_64-apple-darwin",
                   "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu",
                   "x86_64-pc-windows-msvc"):
        suffix = "zip" if "windows" in triple else "tar.gz"
        assert re.fullmatch(r"[0-9a-f]{64}", pins[f"tenuo-authorizer-{art.release_tag()}-{triple}.{suffix}"])



def test_interrupted_download_preserves_binary(download, monkeypatch):
    dest, downloader, _, _ = download
    def interrupt(url, path):
        path.write_bytes(b"partial")
        raise OSError("interrupted")
    downloader.side_effect = interrupt
    with pytest.raises(OSError, match="interrupted"):
        art.download_release_binary()
    assert dest.read_bytes() == b"existing binary"


def test_only_sidecar_pin_is_rejected(download, monkeypatch):
    dest, downloader, fallback, name = download
    monkeypatch.setattr(art, "AUTHORIZER_SHA256", {"v0.3.10": {name + ".sha256": "0" * 64}})
    with pytest.raises(SystemExit, match="No valid bundled SHA-256"):
        art.install_authorizer(force=True)
    downloader.assert_not_called()
    fallback.assert_not_called()
    assert dest.read_bytes() == b"existing binary"


@pytest.mark.parametrize("reason", ["unsupported", "network"])
def test_unavailable_prebuilt_can_use_cargo(download, monkeypatch, reason):
    import urllib.error
    dest, downloader, fallback, _ = download
    fallback.side_effect = None
    fallback.return_value = dest
    if reason == "unsupported":
        monkeypatch.setattr(art, "platform_triple", lambda: "riscv64-unknown-linux-gnu")
    else:
        downloader.side_effect = urllib.error.URLError("offline")
    assert art.install_authorizer(force=True) == dest
    fallback.assert_called_once()


def test_verified_archive_without_executable_does_not_fall_back(download, monkeypatch):
    dest, downloader, fallback, name = download
    stream = io.BytesIO()
    if name.endswith(".zip"):
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("README", "no executable")
    else:
        with tarfile.open(fileobj=stream, mode="w:gz"):
            pass
    data = stream.getvalue()
    monkeypatch.setattr(art, "AUTHORIZER_SHA256", {"v0.3.10": {name: hashlib.sha256(data).hexdigest()}})
    downloader.side_effect = lambda url, path: path.write_bytes(data)
    with pytest.raises(RuntimeError, match="no tenuo-authorizer"):
        art.install_authorizer(force=True)
    fallback.assert_not_called()
    assert dest.read_bytes() == b"existing binary"


@pytest.mark.parametrize("digest", ["g" * 64, "A" * 64, "0" * 63, "0" * 65])
def test_malformed_pin_stops_before_download(download, monkeypatch, digest):
    dest, downloader, fallback, name = download
    monkeypatch.setattr(art, "AUTHORIZER_SHA256", {"v0.3.10": {name: digest}})
    with pytest.raises(SystemExit, match="No valid bundled SHA-256"):
        art.install_authorizer(force=True)
    downloader.assert_not_called()
    fallback.assert_not_called()
    assert dest.read_bytes() == b"existing binary"
