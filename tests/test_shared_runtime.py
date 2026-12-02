"""Real MCP framing and real SDK authorization; only the remote session is faked."""
import asyncio
import base64

from mcp.shared.memory import create_connected_server_and_client_session
from mcp.types import CallToolResult, TextContent, Tool
from tenuo import Authorizer, Exact, SigningKey, Warrant
from tenuo.mcp import MCPVerifier, SecureMCPClient

from tenuo_claude_code import shared


def test_proxy_authorizes_signs_refreshes_and_fails_closed(monkeypatch):
    issuer, holder = SigningKey.generate(), SigningKey.generate()
    state = {"name": "calendar", "server": "https://owner.example", "holder": shared._b64(holder.public_key_bytes()),
                 "issuer": shared._b64(issuer.public_key_bytes())}
    body = {}

    def grant(tools=("read",), key=issuer, recipient=holder):
        builder = Warrant.mint_builder().holder(recipient.public_key).ttl(60)
        for tool in tools:
            builder = builder.capability(tool, day=Exact("today"))
        warrant = builder.mint(key)
        body.clear()
        body.update(status="approved", issuer=shared._b64(key.public_key_bytes()), warrant=warrant.to_base64())
        return warrant

    grant()
    monkeypatch.setattr(shared, "fetch", lambda *_: dict(body))
    sent = []
    verifier = MCPVerifier(authorizer=Authorizer(trusted_roots=[issuer.public_key]), require_warrant=True)

    class Remote:
        async def call_tool(self, name, args, meta):
            assert verifier.verify(name, args, meta).allowed
            sent.append((name, args, meta))
            if args.get("day") == "today" and name == "error":
                return CallToolResult(content=[TextContent(type="text", text="private-upstream-detail")], isError=True)
            return CallToolResult(content=[TextContent(type="text", text="ok")])

    async def exercise():
        upstream = SecureMCPClient(url=state["server"] + "/mcp", transport="http", inject_warrant=True)
        upstream.session = Remote()
        upstream._tools = [Tool(name=n, inputSchema={"type": "object", "properties": {"day": {"type": "string"}}})
                           for n in ("read", "write", "error")]
        proxy = shared.create_proxy(state, holder, upstream)
        async with create_connected_server_and_client_session(proxy) as client:
            assert [t.name for t in (await client.list_tools()).tools] == ["read"]
            assert not (await client.call_tool("read", {"day": "today"})).isError
            name, args, meta = sent[-1]
            assert name == "read" and args == {"day": "today"}
            assert meta["tenuo"]["warrant"]
            assert base64.b64decode(meta["tenuo"]["signature"])
            before = len(sent)
            assert (await client.call_tool("read", {"day": "tomorrow"})).isError
            assert (await client.call_tool("write", {"day": "today"})).isError
            assert len(sent) == before
            grant(("read", "write", "error"))
            assert not (await client.call_tool("write", {"day": "today"})).isError
            failed = await client.call_tool("error", {"day": "today"})
            assert failed.isError and "private-upstream-detail" not in str(failed)
            grant(("read",))
            before = len(sent)
            assert (await client.call_tool("write", {"day": "today"})).isError
            body["status"] = "ended"
            assert "ended" in str(await client.call_tool("read", {"day": "today"}))
            assert not (await client.list_tools()).tools
            grant(key=SigningKey.generate())
            assert "owner key changed" in str(await client.call_tool("read", {"day": "today"}))
            grant(recipient=SigningKey.generate())
            assert "different holder" in str(await client.call_tool("read", {"day": "today"}))
            grant()
            body["warrant"] = "malformed"
            assert (await client.call_tool("read", {"day": "today"})).isError
            def offline(*_):
                raise shared.SharedError("offline")
            monkeypatch.setattr(shared, "fetch", offline)
            assert (await client.call_tool("read", {"day": "today"})).isError
            assert len(sent) == before

    asyncio.run(exercise())


def test_stdio_entrypoint_keeps_stdout_protocol_clean(tmp_path):
    """Launch the same serve() entrypoint Claude uses, with only remote I/O replaced."""
    import json
    import os
    import sys

    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    issuer, holder = SigningKey.generate(), SigningKey.generate()
    folder = tmp_path / "shared" / "calendar"
    folder.mkdir(parents=True)
    warrant = Warrant.mint_builder().holder(holder.public_key).capability("read", day=Exact("today")).ttl(60).mint(issuer)
    state = {"name": "calendar", "server": "https://owner.example", "holder": shared._b64(holder.public_key_bytes()),
             "issuer": shared._b64(issuer.public_key_bytes())}
    (folder / "server.json").write_text(json.dumps(state))
    (folder / "key").write_text(shared._b64(holder.secret_key_bytes()))
    body = {"status": "approved", "issuer": state["issuer"], "warrant": warrant.to_base64()}
    (tmp_path / "grant.json").write_text(json.dumps(body))
    launcher = '''import json, os
from pathlib import Path
from mcp.types import CallToolResult, TextContent, Tool
from tenuo_claude_code import shared
import tenuo.mcp
class Remote:
    async def call_tool(self, name, args, meta):
        assert meta['tenuo']['signature']
        return CallToolResult(content=[TextContent(type='text', text='stdio-ok')])
class Client(tenuo.mcp.SecureMCPClient):
    async def __aenter__(self):
        self.session = Remote()
        self._tools = [Tool(name='read', inputSchema={'type':'object'})]
        return self
    async def __aexit__(self, *args):
        pass
tenuo.mcp.SecureMCPClient = Client
shared.fetch = lambda *_: json.loads(Path(os.environ['GRANT_FILE']).read_text())
shared.serve('calendar')
'''

    async def exercise():
        params = StdioServerParameters(command=sys.executable, args=["-c", launcher],
            env={**os.environ, "TENUO_SHARED_HOME": str(folder.parent), "GRANT_FILE": str(tmp_path / "grant.json")})
        async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
            await client.initialize()
            assert [t.name for t in (await client.list_tools()).tools] == ["read"]
            result = await client.call_tool("read", {"day": "today"})
            assert not result.isError and result.content[0].text == "stdio-ok"
            (tmp_path / "grant.json").write_text('{"status":"ended"}')
            assert (await client.call_tool("read", {"day": "today"})).isError
    asyncio.run(exercise())
