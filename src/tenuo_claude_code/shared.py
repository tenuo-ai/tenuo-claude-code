"""Use MCP servers that someone shared with you, from Claude Code.

    tenuo-claude accept 'https://host:8765/#HG-XXXX-XXXX'

Pairs this machine with the owner's server, waits for the owner to approve, and
adds one MCP server to Claude Code. Calls from Claude go through
``tenuo-claude shared run NAME``, which signs each one with this machine's key
and the owner's latest warrant.

Nothing else changes: no hooks, no policy, no authorizer. Claude Code's other
tools and projects work as before.

Each shared server keeps its own folder under ``~/.tenuo/shared/NAME``: a key that
never leaves this machine (0600) and ``server.json`` (address, this key's public half,
and the owner's public key pinned at approval).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from urllib.parse import urlsplit


_OPERATION_ROOT: ContextVar[Path | None] = ContextVar("shared_operation_root", default=None)


def store_root() -> Path:
    """Resolve storage only when a shared-server operation needs it."""
    root = _OPERATION_ROOT.get()
    if root is not None:
        return root
    return Path(os.environ.get("TENUO_SHARED_HOME", Path.home() / ".tenuo" / "shared")).expanduser().resolve()


@contextmanager
def store_operation():
    """Freeze the resolved root for this operation, including nested helpers."""
    token = _OPERATION_ROOT.set(store_root())
    try:
        yield
    finally:
        _OPERATION_ROOT.reset(token)


class SharedError(Exception):
    """A problem to show the user as is."""


@contextmanager
def mutation_lock(identity: str):
    """Serialize CLI mutations without ever overwriting a live holder key."""
    import fcntl

    path = store_root() / ".locks" / hashlib.sha256(identity.encode()).hexdigest()
    _private_dirs(path)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SharedError("Another command is updating this access. Wait for it to finish and retry.") from None
        yield
    finally:
        os.close(fd)


# --- storage ------------------------------------------------------------------------
def _b64(data: bytes) -> str:
    return base64.b64encode(bytes(data)).decode()


def fingerprint(public_key_bytes: bytes) -> str:
    digest = hashlib.sha256(bytes(public_key_bytes)).hexdigest()[:8]
    return f"{digest[:4]}-{digest[4:]}"


def _private_dirs(path: Path) -> None:
    """Create path's folders, keeping the store and everything under it to this user."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    root = store_root()
    for folder in (root, *[p for p in path.parents if root in p.parents]):
        if folder.is_dir():
            os.chmod(folder, 0o700)


def _write_private(path: Path, data: bytes) -> None:
    _private_dirs(path)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _load_key(folder: Path, create: bool = False):
    from tenuo import SigningKey

    path = folder / "key"
    if path.exists():
        return SigningKey.from_bytes(base64.b64decode(path.read_text().strip(), validate=True))
    if not create:
        raise SharedError(f"This machine's key for {folder.name} is missing. Ask the owner for a new invitation.")
    key = SigningKey.generate()
    _write_private(path, _b64(key.secret_key_bytes()).encode())
    return key


def load(name: str) -> dict:
    validate_name(name)
    try:
        return json.loads((store_root() / name / "server.json").read_text())
    except FileNotFoundError:
        raise SharedError(f"Nothing called {name!r} has been shared with you here. "
                          "Run `tenuo-claude shared list` to see what has.") from None


def save(name: str, state: dict) -> None:
    validate_name(name)
    _write_private(store_root() / name / "server.json", json.dumps(state, indent=2).encode())


def validate_name(name: str) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}", name):
        raise SharedError("Invalid shared server name. Use a name from `shared list`.")


def names() -> list[str]:
    if not store_root().is_dir():
        return []
    return sorted(p.name for p in store_root().iterdir() if (p / "server.json").exists())


# --- talking to the owner's server ----------------------------------------------------
def parse_link(link: str, allow_insecure_http: bool = False) -> tuple[str, str]:
    parts = urlsplit(link.strip().strip("'\""))
    if (parts.scheme not in ("http", "https") or not parts.hostname or not parts.fragment
            or parts.username or parts.password or parts.path not in ("", "/") or parts.query):
        raise SharedError("That doesn't look like a whole invitation link. It starts with http "
                          "and ends with #HG-…; paste all of it, in quotes.")
    if parts.scheme == "http" and not allow_insecure_http:
        raise SharedError("Pairing requires HTTPS. For a trusted private network or local development only, "
                          "pass --allow-insecure-http; it cannot authenticate the owner or protect tool data.")
    return f"{parts.scheme}://{parts.netloc}", parts.fragment


def _http(method: str, url: str, **kw):
    import httpx

    try:
        return httpx.request(method, url, timeout=10, **kw)
    except httpx.HTTPError:
        host = urlsplit(url).netloc
        raise SharedError(f"Couldn't reach {host}. Check you're on a network that can reach it and "
                          "that the owner's server is running.") from None


def fetch(server: str, holder: str) -> dict:
    r = _http("GET", f"{server}/tenuo/warrant", params={"holder": holder})
    try:
        body = r.json()
    except ValueError:
        raise SharedError(f"{urlsplit(server).netloc} didn't answer like a shared server.") from None
    statuses = {200: {"approved"}, 202: {"pending"}, 404: {"unknown"}, 410: {"ended", "declined"}}
    if not isinstance(body, dict) or body.get("status") not in statuses.get(r.status_code, set()):
        raise SharedError("The shared server returned an invalid response. Access is unavailable.")
    if body["status"] == "approved" and not all(isinstance(body.get(k), str) and body[k]
                                               for k in ("issuer", "warrant")):
        raise SharedError("The shared server returned an incomplete grant.")
    return body


def suggest_name(server: str, offered: str | None) -> str:
    base = offered if isinstance(offered, str) and offered else urlsplit(server).hostname or "shared"
    name = re.sub(r"[^a-z0-9-]+", "-", base.lower()).strip("-")[:100] or "shared"
    taken = {p.name for p in store_root().iterdir()} if store_root().exists() else set()
    candidate, n = name, 2
    while candidate in taken:
        candidate, n = f"{name}-{n}", n + 1
    return candidate


def pending_id(server: str, code: str) -> str:
    return hashlib.sha256(f"{server}\n{code}".encode()).hexdigest()


def pair(link: str, person: str, agent: str, out=print, *, allow_insecure_http=False) -> tuple[str, dict]:
    """Send this machine's new public key with the invitation code. Returns (folder name, state)."""
    server, code = parse_link(link, allow_insecure_http)
    pending = store_root() / ".pending" / pending_id(server, code)
    key = _load_key(pending, create=True)
    holder = _b64(key.public_key_bytes())
    state = {"server": server, "holder": holder, "pending": pending.name,
             "allow_insecure_http": allow_insecure_http}
    # Persist before the request: a lost response may still have consumed the code.
    _write_private(pending / "state.json", json.dumps(state).encode())
    out(f"✓ Created a key for this computer (fingerprint {fingerprint(key.public_key_bytes())})")
    r = _http("POST", f"{server}/tenuo/pair",
              json={"code": code, "public_key": holder, "person": person, "agent": agent})
    if r.status_code != 202:
        try:
            message = r.json().get("error")
        except ValueError:
            message = None
        raise SharedError(message or f"The server refused the invitation ({r.status_code}).")
    out(f"✓ Sent it to {urlsplit(server).netloc}")
    return pending.name, state


def wait_for_approval(state: dict, seconds: float, out=print) -> dict | None:
    deadline = time.monotonic() + seconds
    while True:
        body = fetch(state["server"], state["holder"])
        status = body.get("status")
        if status == "approved":
            return body
        if status in ("declined", "ended"):
            raise SharedError("The owner declined this request.")
        if status == "unknown":
            raise SharedError("The server has no pairing for this key. Ask the owner for a new invitation.")
        if time.monotonic() >= deadline:
            return None
        time.sleep(1)


def describe(warrant) -> str:
    from datetime import datetime

    value = warrant.expires_at()
    when = (datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str)
            else datetime.fromtimestamp(value))
    return f"{', '.join(sorted(warrant.tools))} until {when.astimezone().strftime('%a %H:%M %Z')}"


def finish(state: dict, body: dict) -> tuple[str, dict]:
    """Pin the owner's key and move the pending folder to its final name."""
    validated_warrant(state, body)
    while True:
        name = suggest_name(state["server"], body.get("name"))
        try:
            (store_root() / name).mkdir(mode=0o700)
            break
        except FileExistsError:
            continue
    pending = store_root() / ".pending" / state["pending"]
    (store_root() / name).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    state = {**state, "issuer": body["issuer"], "name": name}
    # Complete metadata before publishing the directory.
    _write_private(pending / "server.json", json.dumps(state).encode())
    os.rename(pending, store_root() / name)
    return name, state


def validated_warrant(state: dict, body: dict):
    """This pairing contract accepts a single root-issued grant, not a delegated chain."""
    from tenuo import PublicKey, Warrant

    try:
        issuer = body["issuer"]
        if state.get("issuer", issuer) != issuer:
            raise SharedError("This server's owner key changed since you paired. Ask for a new invitation.")
        warrant = Warrant.from_base64(body["warrant"])
        public = PublicKey.from_bytes(base64.b64decode(issuer, validate=True))
        if not warrant.verify(bytes(public.to_bytes())):
            raise SharedError("The grant's signature is invalid.")
        if bytes(warrant.holder_key.to_bytes()) != base64.b64decode(state["holder"], validate=True):
            raise SharedError("The grant belongs to a different holder.")
        if warrant.is_expired():
            raise SharedError("This access has expired. Ask the owner to renew it.")
        return warrant
    except SharedError:
        raise
    except Exception as exc:
        raise SharedError("The shared server returned an invalid signed grant.") from exc


# --- Claude Code registration ---------------------------------------------------------
def runner_command(name: str) -> list[str]:
    """The command Claude Code runs: this install's tenuo-claude, by absolute path."""
    me = Path(sys.argv[0])
    if me.name in ("tenuo-claude", "tenuo-claude-code") and me.exists():
        exe = [str(me.resolve())]
    elif shutil.which("tenuo-claude"):
        exe = [shutil.which("tenuo-claude")]
    else:
        exe = [sys.executable, "-m", "tenuo_claude_code.cli"]
    return [*exe, "shared", "run", name]


def claude_add_command(name: str, scope: str) -> list[str]:
    env = ["-e", f"TENUO_SHARED_HOME={store_root()}"] if "TENUO_SHARED_HOME" in os.environ else []
    return ["claude", "mcp", "add", "--scope", scope, name, *env, "--", *runner_command(name)]


@store_operation()
def add_to_claude(name: str, scope: str) -> bool:
    with mutation_lock(name):
        return _add_to_claude(name, scope)


def _add_to_claude(name: str, scope: str) -> bool:
    if not shutil.which("claude"):
        return False
    state = load(name)
    cwd = str(Path.cwd().resolve())
    config = str(Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home())).resolve() / ".claude.json")
    previous = state.get("registration")
    existing = registered_entry(name, previous) if previous else None
    if existing is not None:
        if (previous["scope"] == scope and (scope == "user" or previous["cwd"] == cwd)
                and (scope == "project" or previous["config"] == config)
                and existing == previous["entry"]):
            return True
        raise SharedError("This access already has a registration. Remove that entry manually before moving it.")
    command = claude_add_command(name, scope)
    runner = command[command.index("--") + 1:]
    registration = {"scope": scope, "cwd": cwd, "config": config,
                    "entry": {"type": "stdio", "command": runner[0], "args": runner[1:],
                              "env": {"TENUO_SHARED_HOME": str(store_root())} if "TENUO_SHARED_HOME" in os.environ else {}}}
    if registered_entry(name, registration) is not None:
        raise SharedError(f"Claude already has a server named {name!r} in this scope; it was not changed.")
    # Save before invoking Claude so an interruption cannot orphan an entry.
    state["registration"] = registration
    save(name, state)
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)
    if result.returncode != 0:
        raise SharedError("Claude Code could not add the server. Its key was retained; retry with `shared add`.")
    return True


def registered_entry(name: str, registration: dict):
    scope = registration["scope"]
    path = Path(registration["cwd"]) / ".mcp.json" if scope == "project" else Path(registration["config"])
    try:
        config = json.loads(path.read_text())
        if scope == "local":
            config = config.get("projects", {}).get(registration["cwd"], {})
        return config.get("mcpServers", {}).get(name)
    except FileNotFoundError:
        return None
    except (ValueError, AttributeError) as exc:
        raise SharedError("Claude's configuration could not be read safely; no entry was changed.") from exc


def remove_from_claude(name: str) -> None:
    registration = load(name).get("registration")
    if not registration:
        return  # Never guess ownership of manually installed or legacy entries.
    entry = registered_entry(name, registration)
    if entry is None:
        return
    if entry != registration["entry"]:
        raise SharedError("Claude's entry has changed since installation; remove it manually. The key was retained.")
    if not shutil.which("claude"):
        raise SharedError("Claude is not on PATH. The registration and key were retained.")
    env = dict(os.environ, CLAUDE_CONFIG_DIR=str(Path(registration["config"]).parent))
    result = subprocess.run(["claude", "mcp", "remove", "--scope", registration["scope"], name],
                            cwd=None if registration["scope"] == "user" else registration["cwd"],
                            env=env, capture_output=True, check=False, timeout=30)
    if result.returncode != 0 or registered_entry(name, registration) is not None:
        raise SharedError("Claude could not remove the recorded entry. The key was retained.")


# --- the stdio MCP server Claude Code runs ---------------------------------------------
def refusal(text: str):
    from mcp.types import CallToolResult, TextContent

    return CallToolResult(content=[TextContent(type="text", text=text)], isError=True)


def create_proxy(state: dict, key, upstream):
    """Build the MCP handlers; the transport and SDK remain independently testable."""
    import asyncio

    from mcp.server import Server
    from mcp.types import CallToolResult
    from tenuo import PublicKey, configure, key_scope, warrant_scope

    parse_link(state["server"] + "/#stored", state.get("allow_insecure_http", False))
    if _b64(key.public_key_bytes()) != state["holder"]:
        raise SharedError("The saved holder does not match this machine's key.")
    configure(issuer_key=key, trusted_roots=[PublicKey.from_bytes(base64.b64decode(state["issuer"]))])
    proxy = Server(f"tenuo-shared-{state['name']}")

    def current():
        # Fetch on every operation. Never use a stale cached grant on failure.
        body = fetch(state["server"], state["holder"])
        if body["status"] == "ended":
            raise SharedError("The owner ended this access.")
        if body["status"] != "approved":
            raise SharedError(f"This access isn't active ({body['status']}).")
        return validated_warrant(state, body)

    @proxy.list_tools()
    async def list_tools():
        try:
            warrant = await asyncio.to_thread(current)
        except SharedError:
            return []
        allowed = set(warrant.tools)
        return [t.model_copy(update={"outputSchema": None})
                for t in await upstream.get_tools() if t.name in allowed]

    @proxy.call_tool()
    async def call_tool(tool: str, arguments: dict):
        try:
            warrant = await asyncio.to_thread(current)
            if tool not in warrant.tools:
                return refusal(f"Your access doesn't include {tool}. You can use "
                               f"{', '.join(sorted(warrant.tools))}. Ask the owner if you need more.")
            with warrant_scope(warrant), key_scope(key):
                content = await upstream.call_tool(tool, dict(arguments or {}))
            return CallToolResult(content=list(content or []), isError=False)
        except SharedError as exc:
            return refusal(str(exc))
        except Exception:  # noqa: BLE001 - fail closed without leaking upstream errors
            # Do not echo upstream exceptions: they may contain private arguments or URLs.
            return refusal("The call failed or was not authorized. Check the server and your access before retrying.")

    return proxy


@store_operation()
def serve(name: str) -> None:
    """Serve the owner's tools over stdio with real SDK authorization and signing."""
    import asyncio

    from mcp.server.stdio import stdio_server
    from tenuo.mcp import SecureMCPClient

    state = load(name)
    key = _load_key(store_root() / name)
    parse_link(state["server"] + "/#stored", state.get("allow_insecure_http", False))

    async def run():
        async with SecureMCPClient(url=f"{state['server']}/mcp", transport="http", inject_warrant=True) as upstream:
            proxy = create_proxy(state, key, upstream)
            async with stdio_server() as (read, write):
                await proxy.run(read, write, proxy.create_initialization_options())

    asyncio.run(run())


# --- commands --------------------------------------------------------------------------
@store_operation()
def cmd_accept(args) -> int:
    try:
        server, code = parse_link(args.link, getattr(args, "allow_insecure_http", False))
        with mutation_lock(pending_id(server, code)):
            return _cmd_accept(args)
    except (SharedError, OSError, ValueError) as exc:
        print(f"✗ {exc}")
        return 2


def _cmd_accept(args) -> int:
    try:
        insecure = getattr(args, "allow_insecure_http", False)
        server, code = parse_link(args.link, insecure)
        if not math.isfinite(args.wait) or args.wait < 0:
            raise SharedError("--wait must be a finite, non-negative number.")
        if insecure:
            print("Warning: HTTP does not authenticate the owner or protect tool data.", file=sys.stderr)
        folder = pending_id(server, code)
        saved = store_root() / ".pending" / folder / "state.json"
        if saved.exists():  # running the same command again resumes the wait
            state = json.loads(saved.read_text())
            if fetch(server, state["holder"])["status"] == "unknown":
                folder, state = pair(args.link, args.person, args.agent, allow_insecure_http=insecure)
        else:
            folder, state = pair(args.link, args.person, args.agent, allow_insecure_http=insecure)
        print(f"… Waiting for the owner to approve. Tell them your key is "
              f"{fingerprint(base64.b64decode(state['holder']))}.")
        body = wait_for_approval(state, args.wait)
        if body is None:
            _write_private(store_root() / ".pending" / folder / "state.json", json.dumps(state).encode())
            print("Still waiting. Run the same command again later to check.")
            return 1
        name, state = finish(state, body)
        from tenuo import Warrant

        print(f"✓ Approved: {describe(Warrant.from_base64(body['warrant']))}")
    except SharedError as exc:
        print(f"✗ {exc}")
        return 2

    command = shlex.join([*runner_command(name)[:-2], "add", name, "--scope", args.scope])
    if args.no_claude:
        print(f"\nTo use it in Claude Code, run:\n  {command}")
        return 0
    if not shutil.which("claude"):
        print(f"\nClaude Code's `claude` command isn't on your PATH. When it is, run:\n  {command}")
        return 0
    where = "all your projects" if args.scope == "user" else "this project"
    if not args.yes:
        answer = input(f"\nAdd {name!r} to Claude Code for {where}? Nothing else in Claude changes. [Y/n] ")
        if answer.strip().lower() in ("n", "no"):
            print(f"Not added. To add it later:\n  {command}")
            return 0
    try:
        added = add_to_claude(name, args.scope)
    except (SharedError, OSError, subprocess.SubprocessError) as exc:
        print(f"✗ Registration failed: {exc}. The key was retained.")
        return 2
    if added:
        print(f"✓ Added {name!r} to Claude Code. Start a new Claude Code session and ask it to use {name}.")
    else:
        print(f"✗ Claude Code didn't accept the change. Run it yourself:\n  {command}")
    return 0


@store_operation()
def cmd_shared(args) -> int:
    try:
        if args.shared_cmd == "remove":
            with mutation_lock(args.name):
                return _cmd_shared(args)
        return _cmd_shared(args)
    except (SharedError, OSError, ValueError) as exc:
        print(f"✗ {exc}", file=sys.stderr if args.shared_cmd == "run" else sys.stdout)
        return 2


def _cmd_shared(args) -> int:
    try:
        if args.shared_cmd == "run":
            serve(args.name)
            return 0
        if args.shared_cmd == "add":
            if not add_to_claude(args.name, args.scope):
                raise SharedError("Claude is not on PATH. Install it and retry.")
            print(f"✓ Added {args.name!r} to Claude Code.")
            return 0
        if args.shared_cmd == "remove":
            load(args.name)
            remove_from_claude(args.name)
            shutil.rmtree(store_root() / args.name)
            print(f"✓ Deleted the key for {args.name!r} and removed its recorded registration, if any. "
                  "Manually installed entries must be removed manually.")
            return 0
        # list
        shown = names()
        if not shown:
            print("Nothing has been shared with you on this machine yet.")
            return 0
        for name in shown:
            state = load(name)
            try:
                body = fetch(state["server"], state["holder"])
                status = body.get("status")
                detail = describe(validated_warrant(state, body)) if status == "approved" else status
            except SharedError as exc:
                detail = str(exc)
            print(f"{name:<16} {urlsplit(state['server']).netloc:<24} {detail}")
        return 0
    except (SharedError, OSError, subprocess.SubprocessError) as exc:
        print(f"✗ {exc}", file=sys.stderr if args.shared_cmd == "run" else sys.stdout)
        return 2


def add_parsers(sub) -> None:
    pa = sub.add_parser("accept", help="use an MCP server someone shared with you (one invitation link)")
    pa.add_argument("link", help="the invitation link you were sent")
    pa.add_argument("--allow-insecure-http", action="store_true",
                    help="allow unauthenticated HTTP only on a trusted private network or for local development")
    pa.add_argument("--as", dest="person", default=os.environ.get("USER", "guest"),
                    help="your name, shown to the owner")
    pa.add_argument("--agent", default="Claude Code", help="shown to the owner")
    pa.add_argument("--scope", choices=("user", "local", "project"), default="user",
                    help="where Claude Code adds the server (default: all your projects)")
    pa.add_argument("--wait", type=float, default=600, help="seconds to wait for approval")
    pa.add_argument("--yes", action="store_true", help="add to Claude Code without asking")
    pa.add_argument("--no-claude", action="store_true", help="don't change Claude Code; print the command")
    ps = sub.add_parser("shared", help="list or remove what has been shared with you")
    pss = ps.add_subparsers(dest="shared_cmd", required=True)
    pss.add_parser("list", help="what has been shared with you, and until when")
    padd = pss.add_parser("add", help="register previously accepted access in Claude Code")
    padd.add_argument("name")
    padd.add_argument("--scope", choices=("user", "local", "project"), default="user")
    pr = pss.add_parser("remove", help="remove a shared server and this machine's key for it")
    pr.add_argument("name")
    prun = pss.add_parser("run", help=argparse_suppress())
    prun.add_argument("name")


def argparse_suppress():
    import argparse

    return argparse.SUPPRESS
