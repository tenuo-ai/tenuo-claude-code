"""Exercise real imports/help in fresh interpreters before any package is loaded."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "tenuo_claude_code"
MODULES = ["tenuo_claude_code"] + [
    f"tenuo_claude_code.{p.stem}" for p in sorted(PACKAGE.glob("*.py")) if p.stem != "__init__"
]
GUARD = r'''
import importlib, os, sys
sys.dont_write_bytecode = True
violations = []
home = os.path.realpath(os.environ["HOME"])
def deny(message):
    violations.append(message)
    raise RuntimeError(message)
def audit(event, args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn")) or event in (
        "os.system", "os.mkdir", "os.remove", "os.rename", "os.chmod", "os.rmdir", "os.link", "os.symlink"
    ):
        deny(event)
    if event == "open":
        path, mode, flags = args
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            deny("filesystem write")
        if isinstance(path, (str, bytes)) and os.path.realpath(os.fsdecode(path)).startswith(home + os.sep):
            deny("credential/config file read")
original_getitem = os._Environ.__getitem__
def getitem(self, key):
    if key in ("GH_TOKEN", "GITHUB_TOKEN", "TENUO_API_KEY", "TENUO_ADMIN_KEY", "TENUO_ADMIN_API_KEY"):
        deny("credential environment read")
    return original_getitem(self, key)
os._Environ.__getitem__ = getitem
sys.addaudithook(audit)
try:
    module = importlib.import_module(sys.argv[1])
except SystemExit as exc:
    raise AssertionError("SystemExit during import") from exc
try:
    if len(sys.argv) > 2:
        sys.argv = ["tenuo", *sys.argv[2:]]
        module.main()
except SystemExit as exc:
    assert exc.code in (None, 0), exc.code
assert not violations, violations
'''


@pytest.mark.parametrize("module", MODULES)
def test_import_is_inert(module, tmp_path):
    run_guard(module, [], tmp_path)


@pytest.mark.parametrize("module,args", [
    ("cli", ["--help"]), ("admin", ["--help"]),
    ("cli", ["accept", "--help"]), ("cli", ["shared", "--help"]),
])
def test_help_is_inert(module, args, tmp_path):
    run_guard(f"tenuo_claude_code.{module}", args, tmp_path)


def run_guard(module, args, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    for relative in (".tenuo/admin.env", ".tenuo/shared/example/key", "project/.state/cloud.env"):
        credential = home / relative
        credential.parent.mkdir(parents=True, exist_ok=True)
        credential.write_text("test-only-credential")
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home),
           "TENUO_PROJECT_DIR": str(home / "project"),
           "TENUO_SHARED_HOME": str(home / ".tenuo/shared"),
           "GH_TOKEN": "test-only-token", "TENUO_API_KEY": "test-only-key",
           "PYTHONPATH": str(PACKAGE.parent), "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run([sys.executable, "-B", "-c", GUARD, module, *args],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr


def test_shared_storage_is_resolved_at_use(monkeypatch, tmp_path):
    from tenuo_claude_code import shared
    monkeypatch.setenv("TENUO_SHARED_HOME", str(tmp_path / "first"))
    assert shared.store_root() == tmp_path / "first"
    monkeypatch.setenv("TENUO_SHARED_HOME", str(tmp_path / "second"))
    assert shared.store_root() == tmp_path / "second"
    assert not (tmp_path / "first").exists()
    assert not (tmp_path / "second").exists()


@pytest.mark.parametrize("args", [[], ["--help"]])
def test_guard_rejects_exit_during_import(monkeypatch, tmp_path, args):
    (tmp_path / "exits_on_import.py").write_text("import sys\nsys.exit(0)\n")
    monkeypatch.setattr(sys.modules[__name__], "PACKAGE", tmp_path / "unused")
    with pytest.raises(AssertionError, match="SystemExit during import"):
        run_guard("exits_on_import", args, tmp_path)
