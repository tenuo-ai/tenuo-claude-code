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
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "os.posix_spawn", "os.fork")) or event in (
        "os.truncate", "os.utime", "os.chown", "os.setxattr", "os.removexattr",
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
    if key in ("GH_TOKEN", "GITHUB_TOKEN", "TENUO_API_KEY", "TENUO_ADMIN_KEY", "TENUO_ADMIN_API_KEY", "TENUO_CONNECT_TOKEN"):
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


def run_guard(module, args, tmp_path, *, module_dir=None):
    home = tmp_path / "home"
    home.mkdir()
    for relative in (".tenuo/admin.env", ".tenuo/shared/example/key", "project/.state/cloud.env"):
        credential = home / relative
        credential.parent.mkdir(parents=True, exist_ok=True)
        credential.write_text("test-only-credential")
    (home / "project/tenuo.yaml").write_text("name: startup-test\nmode: enforce\ndefault: deny\n")
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home),
           "TENUO_PROJECT_DIR": str(home / "project"),
           "TENUO_STATE_DIR": str(home / "project/.state"),
           "TENUO_SHARED_HOME": str(home / ".tenuo/shared"),
           "TENUO_CONNECT_TOKEN": "test-only-connect-token",
           "GH_TOKEN": "test-only-token", "TENUO_API_KEY": "test-only-key",
           "PYTHONPATH": os.pathsep.join([str(PACKAGE.parent), *([str(module_dir)] if module_dir else [])]), "PYTHONDONTWRITEBYTECODE": "1"}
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
def test_guard_rejects_exit_during_import(tmp_path, args):
    (tmp_path / "exits_on_import.py").write_text("import sys\nsys.exit(0)\n")
    with pytest.raises(AssertionError, match="SystemExit during import"):
        run_guard("exits_on_import", args, tmp_path, module_dir=tmp_path)


@pytest.mark.parametrize("phase", ["import", "help"])
@pytest.mark.parametrize("action,event", [
    ("pid = os.posix_spawn(sys.executable, [sys.executable, '-c', 'pass'], {}); os.waitpid(pid, 0)", "os.posix_spawn"),
    ("pid = os.fork(); os._exit(0) if pid == 0 else os.waitpid(pid, 0)", "os.fork"),
    ("os.truncate('existing', 0)", "os.truncate"),
    ("Path('existing').touch()", "os.utime"),
    ("os.environ.get('TENUO_CONNECT_TOKEN')", "credential environment read"),
    ("from tenuo_claude_code.paths import find_project_root, project_state_dir; "
     "root = find_project_root(); (project_state_dir(root) / 'cloud.env').read_text()",
     "credential/config file read"),
])
def test_guard_detects_prohibited_actions(tmp_path, phase, action, event):
    if event in ("os.fork", "os.posix_spawn") and not hasattr(os, event[3:]):
        pytest.skip(f"{event} unavailable on this platform")
    target = tmp_path / "existing"
    target.write_text("unchanged")
    before = target.stat().st_mtime_ns
    source = "import os, sys\nfrom pathlib import Path\n"
    source += action + "\n" if phase == "import" else "def main():\n    " + action + "\n"
    (tmp_path / "prohibited.py").write_text(source)
    with pytest.raises(AssertionError, match=event):
        run_guard("prohibited", [] if phase == "import" else ["--help"], tmp_path, module_dir=tmp_path)
    assert target.read_text() == "unchanged"
    assert target.stat().st_mtime_ns == before
