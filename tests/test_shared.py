"""`tenuo-claude accept` and `shared`: using an MCP server someone shared with you.

No network: the owner's server is a fake answering the two pairing routes.
"""
from __future__ import annotations

import argparse
import base64
import stat

import pytest
from tenuo import SigningKey, Warrant, Wildcard

from tenuo_claude_code import shared

LINK = "https://owner.example:8765/#HG-AAAA-BBBB"


class FakeOwner:
    """The owner's side of pairing: an invitation, an approval, an ending."""

    def __init__(self):
        self.issuer = SigningKey.generate()
        self.holder = None
        self.status = "pending"
        self.code_used = False
        self.approve_on_pair = False

    def approve(self, tools=("list_events",)):
        builder = Warrant.mint_builder().holder(_public(self.holder)).ttl(3600)
        for tool in tools:
            builder = builder.capability(tool, day=Wildcard())
        self.warrant = builder.mint(self.issuer)
        self.status = "approved"

    def __call__(self, method, url, **kw):
        if url.endswith("/tenuo/pair"):
            if self.code_used:
                return _Response(404, {"error": "This invitation isn't valid. Ask for a new one."})
            self.code_used = True
            self.holder = kw["json"]["public_key"]
            if self.approve_on_pair:
                self.approve()
            return _Response(202, {"status": "pending"})
        body = {"status": self.status}
        if self.status == "approved":
            body.update(warrant=self.warrant.to_base64(), name="Calendar",
                        issuer=base64.b64encode(bytes(self.issuer.public_key_bytes())).decode())
        return _Response({"approved": 200, "pending": 202, "declined": 410, "ended": 410, "unknown": 404}[self.status], body)


class _Response:
    def __init__(self, status_code, body):
        self.status_code, self._body = status_code, body

    def json(self):
        return self._body


def _public(holder_b64):
    from tenuo import PublicKey

    return PublicKey.from_bytes(base64.b64decode(holder_b64))


def _args(**over):
    base = {"link": LINK, "person": "Alex", "agent": "Claude Code", "scope": "user", "wait": 0,
            "yes": False, "no_claude": True}
    base.update(over)
    return argparse.Namespace(**base)


@pytest.fixture
def owner(tmp_path, monkeypatch):
    fake = FakeOwner()
    monkeypatch.setenv("TENUO_SHARED_HOME", str(tmp_path / "shared"))
    monkeypatch.setattr(shared, "_http", fake)
    monkeypatch.setattr(shared.time, "sleep", lambda _s: None)
    return fake


def test_link_must_be_whole():
    with pytest.raises(shared.SharedError, match="whole invitation link"):
        shared.parse_link("https://owner.example:8765/")
    with pytest.raises(shared.SharedError):
        shared.parse_link("HG-AAAA-BBBB")
    assert shared.parse_link(f"'{LINK}'") == ("https://owner.example:8765", "HG-AAAA-BBBB")


def test_accept_pins_the_owner_key_and_keeps_the_key_private(owner, capsys):
    owner.approve_on_pair = True
    assert shared.cmd_accept(_args()) == 0
    out = capsys.readouterr().out
    assert "Approved: list_events until" in out
    assert "shared add calendar --scope user" in out
    state = shared.load("calendar")
    assert state["issuer"] == base64.b64encode(bytes(owner.issuer.public_key_bytes())).decode()
    folder = shared.store_root() / "calendar"
    for path in (shared.store_root(), folder, folder / "key", folder / "server.json"):
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0, path


def test_waiting_resumes_without_reusing_the_code(owner, capsys):
    assert shared.cmd_accept(_args()) == 1
    assert "Still waiting" in capsys.readouterr().out
    owner.approve()
    assert shared.cmd_accept(_args()) == 0  # same command again: no second pairing
    assert "Approved" in capsys.readouterr().out


def test_declined_and_reused_codes_say_so(owner, capsys):
    owner.status = "declined"
    assert shared.cmd_accept(_args()) == 2
    assert "declined" in capsys.readouterr().out
    shared.store_root().joinpath(".pending").rename(shared.store_root() / "old")
    assert shared.cmd_accept(_args()) == 2
    assert "isn't valid" in capsys.readouterr().out


def test_accept_changes_nothing_else(owner, tmp_path, monkeypatch):
    """Installing and accepting must not touch Claude settings, hooks or the project."""
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir(), project.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(project)
    owner.status = "pending"
    shared.cmd_accept(_args())
    assert list(home.iterdir()) == [] and list(project.iterdir()) == []


def test_claude_command_names_server_before_env(monkeypatch):
    monkeypatch.setenv("TENUO_SHARED_HOME", "/tmp/x")
    command = shared.claude_add_command("calendar", "project")
    assert command[:6] == ["claude", "mcp", "add", "--scope", "project", "calendar"]
    assert command[6:8] == ["-e", f"TENUO_SHARED_HOME={shared.store_root()}"]
    assert command[command.index("--") + 1:][-3:] == ["shared", "run", "calendar"]


def test_names_are_unique_and_safe(owner, tmp_path):
    (shared.store_root() / "calendar").mkdir(parents=True)
    (shared.store_root() / "calendar" / "server.json").write_text("{}")
    assert shared.suggest_name("http://h:1", "Calendar") == "calendar-2"
    assert shared.suggest_name("http://my.host:1", None) == "my-host"


def test_list_and_remove(owner, capsys):
    owner.approve_on_pair = True
    shared.cmd_accept(_args(wait=1))
    capsys.readouterr()
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="list")) == 0
    assert "calendar" in capsys.readouterr().out
    owner.status = "ended"
    shared.cmd_shared(argparse.Namespace(shared_cmd="list"))
    assert "ended" in capsys.readouterr().out
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 0
    assert not (shared.store_root() / "calendar").exists()
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 2


@pytest.mark.parametrize("link", ["http://public.example/#code", "https://user:pass@host/#code",
                                  "https://host/base/#code", "https://host/?secret=x#code"])
def test_unsafe_links_rejected(link):
    with pytest.raises(shared.SharedError):
        shared.parse_link(link)


def test_http_requires_explicit_opt_in():
    assert shared.parse_link("http://localhost:8000/#code", True) == ("http://localhost:8000", "code")


def test_interrupt_after_pairing_resumes(owner, monkeypatch):
    original = shared.wait_for_approval
    def interrupt(*_):
        raise KeyboardInterrupt
    monkeypatch.setattr(shared, "wait_for_approval", interrupt)
    with pytest.raises(KeyboardInterrupt):
        shared.cmd_accept(_args())
    assert owner.code_used
    owner.approve()
    monkeypatch.setattr(shared, "wait_for_approval", original)
    assert shared.cmd_accept(_args()) == 0


def test_lost_post_response_resumes(owner, monkeypatch):
    def lost(method, url, **kw):
        response = owner(method, url, **kw)
        if method == "POST":
            raise shared.SharedError("connection lost after submission")
        return response
    monkeypatch.setattr(shared, "_http", lost)
    assert shared.cmd_accept(_args()) == 2
    owner.approve()
    monkeypatch.setattr(shared, "_http", owner)
    assert shared.cmd_accept(_args()) == 0


def test_pending_identity_includes_origin():
    assert shared.pending_id("https://one", "same") != shared.pending_id("https://two", "same")


@pytest.mark.parametrize("name", ["../calendar", "/tmp/calendar", ".pending", ""])
def test_names_cannot_escape_store(name):
    with pytest.raises(shared.SharedError):
        shared.load(name)


@pytest.mark.parametrize("status,body", [(500, {"status": "approved"}), (200, []),
                                         (200, {"status": "approved"}), (302, {"status": "pending"})])
def test_invalid_server_responses_fail_closed(monkeypatch, status, body):
    monkeypatch.setattr(shared, "_http", lambda *a, **kw: _Response(status, body))
    with pytest.raises(shared.SharedError):
        shared.fetch("https://owner", "holder")


def test_removal_only_owns_recorded_scope(owner, tmp_path, monkeypatch):
    import json
    import subprocess
    owner.approve_on_pair = True
    shared.cmd_accept(_args())
    project = tmp_path / "original"
    project.mkdir()
    config = tmp_path / ".claude.json"
    unrelated = {"command": "unrelated", "args": []}
    config.write_text(json.dumps({"mcpServers": {"calendar": unrelated}}))
    entry = {"type": "stdio", "command": "/bin/ours", "args": ["shared", "run", "calendar"], "env": {}}
    project_config = project / ".mcp.json"
    project_config.write_text(json.dumps({"mcpServers": {"calendar": entry}}))
    state = shared.load("calendar")
    state["registration"] = {"scope": "project", "cwd": str(project), "config": str(config), "entry": entry}
    shared.save("calendar", state)
    calls = []
    def run(command, **kw):
        calls.append((command, kw))
        project_config.write_text('{"mcpServers": {}}')
        return subprocess.CompletedProcess(command, 0)
    monkeypatch.setattr(shared.shutil, "which", lambda _: "/mock/claude")
    monkeypatch.setattr(shared.subprocess, "run", run)
    monkeypatch.chdir(tmp_path)
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 0
    assert len(calls) == 1 and calls[0][0] == ["claude", "mcp", "remove", "--scope", "project", "calendar"]
    assert calls[0][1]["cwd"] == str(project)
    assert json.loads(config.read_text())["mcpServers"]["calendar"] == unrelated


def test_changed_entry_retains_key(owner, tmp_path, monkeypatch):
    import json
    owner.approve_on_pair = True
    shared.cmd_accept(_args())
    config = tmp_path / ".claude.json"
    config.write_text(json.dumps({"mcpServers": {"calendar": {"command": "replacement"}}}))
    state = shared.load("calendar")
    state["registration"] = {"scope": "user", "cwd": str(tmp_path), "config": str(config), "entry": {"command": "original"}}
    shared.save("calendar", state)
    monkeypatch.setattr(shared.subprocess, "run", lambda *a, **kw: pytest.fail("must not remove changed entry"))
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 2
    assert (shared.store_root() / "calendar" / "key").exists()


def test_concurrent_pairing_is_rejected_without_replacing_key(owner):
    server, code = shared.parse_link(LINK)
    with shared.mutation_lock(shared.pending_id(server, code)):
        assert shared.cmd_accept(_args()) == 2
    assert not owner.code_used


def test_invalid_signature_not_pinned(owner):
    owner.approve_on_pair = True
    original = owner.__call__
    def forged(method, url, **kw):
        response = original(method, url, **kw)
        if method == "GET":
            response._body["issuer"] = shared._b64(SigningKey.generate().public_key_bytes())
        return response
    shared._http = forged
    try:
        assert shared.cmd_accept(_args()) == 2
        assert shared.names() == []
    finally:
        shared._http = owner


def test_expired_grant_is_rejected(owner, monkeypatch):
    owner.approve_on_pair = True
    assert shared.cmd_accept(_args()) == 0
    state = shared.load("calendar")
    body = owner("GET", "https://owner/tenuo/warrant").json()
    # Use a genuinely expired signed grant; the pairing fixture stubs time.sleep.
    import threading
    holder = _public(state["holder"])
    expired = Warrant.mint_builder().holder(holder).capability("read", day=Wildcard()).ttl(1).mint(owner.issuer)
    body["warrant"] = expired.to_base64()
    threading.Event().wait(2)
    with pytest.raises(shared.SharedError, match="expired"):
        shared.validated_warrant(state, body)


def test_remove_failure_retains_key(owner, tmp_path, monkeypatch):
    import json
    import subprocess
    owner.approve_on_pair = True
    shared.cmd_accept(_args())
    config = tmp_path / ".claude.json"
    entry = {"command": "ours"}
    config.write_text(json.dumps({"mcpServers": {"calendar": entry}}))
    state = shared.load("calendar")
    state["registration"] = {"scope": "user", "cwd": str(tmp_path), "config": str(config), "entry": entry}
    shared.save("calendar", state)
    monkeypatch.setattr(shared.shutil, "which", lambda _: "/mock/claude")
    monkeypatch.setattr(shared.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 1))
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 2
    assert (shared.store_root() / "calendar" / "key").exists()


def test_accept_registration_blocks_concurrent_removal(owner, monkeypatch):
    import subprocess

    owner.approve_on_pair = True
    monkeypatch.setattr(shared.shutil, "which", lambda _: "/mock/claude")

    def run(command, **kwargs):
        assert command[1:3] == ["mcp", "add"]
        assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 2
        assert (shared.store_root() / "calendar" / "key").exists()
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(shared.subprocess, "run", run)
    assert shared.cmd_accept(_args(yes=True, no_claude=False)) == 0


@pytest.mark.parametrize("scope", ["user", "local"])
def test_add_does_not_report_success_in_different_config(owner, tmp_path, monkeypatch, scope):
    import json

    owner.approve_on_pair = True
    assert shared.cmd_accept(_args()) == 0
    entry = {"command": "ours"}
    config = tmp_path / ".claude.json"
    cwd = str(shared.Path.cwd().resolve())
    scoped = {"mcpServers": {"calendar": entry}}
    config.write_text(json.dumps(scoped if scope == "user" else {"projects": {cwd: scoped}}))
    state = shared.load("calendar")
    state["registration"] = {"scope": scope, "cwd": cwd, "config": str(config), "entry": entry}
    shared.save("calendar", state)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "other"))
    monkeypatch.setattr(shared.shutil, "which", lambda _: "/mock/claude")
    monkeypatch.setattr(shared.subprocess, "run", lambda *a, **kw: pytest.fail("must not move the registration"))

    assert shared.cmd_shared(argparse.Namespace(shared_cmd="add", name="calendar", scope=scope)) == 2
    assert shared.load("calendar")["registration"] == state["registration"]


def test_user_remove_works_after_original_directory_is_deleted(owner, tmp_path, monkeypatch):
    import json
    import subprocess

    owner.approve_on_pair = True
    assert shared.cmd_accept(_args()) == 0
    config = tmp_path / ".claude.json"
    entry = {"command": "ours"}
    config.write_text(json.dumps({"mcpServers": {"calendar": entry}}))
    state = shared.load("calendar")
    state["registration"] = {
        "scope": "user", "cwd": str(tmp_path / "deleted"), "config": str(config), "entry": entry,
    }
    shared.save("calendar", state)
    monkeypatch.setattr(shared.shutil, "which", lambda _: "/mock/claude")

    def run(command, **kwargs):
        assert kwargs["cwd"] is None
        config.write_text("{}")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(shared.subprocess, "run", run)
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 0
    assert not (shared.store_root() / "calendar" / "key").exists()


def test_remove_keeps_locked_store_when_symlink_changes(monkeypatch, tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    for root in (first, second):
        (root / "calendar").mkdir(parents=True)
        (root / "calendar" / "key").write_text("test key")
        (root / "calendar" / "server.json").write_text("{}")
    link = tmp_path / "current"
    link.symlink_to(first, target_is_directory=True)
    monkeypatch.setenv("TENUO_SHARED_HOME", str(link))
    def remove(name):
        assert (first / ".locks").is_dir()
        link.unlink()
        link.symlink_to(second, target_is_directory=True)
    monkeypatch.setattr(shared, "remove_from_claude", remove)
    assert shared.cmd_shared(argparse.Namespace(shared_cmd="remove", name="calendar")) == 0
    assert not (first / "calendar").exists()
    assert (second / "calendar" / "key").read_text() == "test key"
    assert shared.store_root() == second


def test_nested_operations_keep_root_and_reset_on_error(monkeypatch, tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    monkeypatch.setenv("TENUO_SHARED_HOME", str(first))
    with pytest.raises(RuntimeError, match="stop"):
        with shared.store_operation():
            monkeypatch.setenv("TENUO_SHARED_HOME", str(second))
            with shared.store_operation():
                assert shared.store_root() == first
            assert shared.store_root() == first
            raise RuntimeError("stop")
    assert shared.store_root() == second
