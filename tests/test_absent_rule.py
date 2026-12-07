"""`absent`: an MCP argument the call must leave out.

The motivating case is GitHub's `pull_request_review_write`: `method: create`
with an `event` submits the review in the same call, so "pending reviews only"
needs `event` to be absent, not merely constrained.
"""
from __future__ import annotations

import time

import pytest
import yaml

from tenuo_claude_code import admin, cli
from tenuo_claude_code.constraints import is_absent

tenuo = pytest.importorskip("tenuo")

TOOL = "mcp__github__pull_request_review_write"


def review_cfg(make_cfg, **over):
    return make_cfg(mcp={"server": "github", "enforce": {"pull_request_review_write": {
        "args": {"owner": "exact:acme", "method": "exact:create", "event": "absent"}}}}, **over)


@pytest.mark.parametrize("spec,expected", [
    ("absent", True), (" absent ", True), ("absent:x", False), ("exact:absent", False), (None, False)])
def test_is_absent(spec, expected):
    assert is_absent(spec) is expected


def test_capability_declares_absent_args_optional(make_cfg):
    from tenuo_core import Not
    caps = cli.enforced_capabilities(review_cfg(make_cfg))[TOOL]
    assert caps["_optional"] == ["event"]
    assert isinstance(caps["event"], Not)


def test_router_leaves_out_an_omitted_absent_arg(make_cfg):
    cfg = review_cfg(make_cfg)
    args = cli.resolve_tool(cfg, TOOL, {"owner": "acme", "method": "create", "pullNumber": 1})[2]
    assert "event" not in args
    sent = cli.resolve_tool(cfg, TOOL, {"owner": "acme", "method": "create", "event": None})[2]
    assert "event" in sent and sent["event"] is None   # a sent value, even null, is checked


@pytest.mark.parametrize("granted", [False, True])
def test_gateway_does_not_require_absent_arg(make_cfg, bound, monkeypatch, granted):
    # `up` passes the enforced capabilities; both route builders must agree.
    cfg = review_cfg(make_cfg)
    monkeypatch.setattr(cli, "sync_authorizer_mount", lambda: None)
    cli.STATE.mkdir()
    cli.write_gateway(cfg, cli.enforced_capabilities(cfg) if granted else {})
    route = next(r for r in yaml.safe_load(cli.GATEWAY.read_text())["routes"]
                 if r["pattern"] == f"/verify/{TOOL}")
    assert "_optional" not in route["constraints"]
    assert route["constraints"]["event"]["required"] is False
    assert route["constraints"]["method"]["required"] is True
    assert route["constraints"][cli.REQUEST_FIELD]["required"] is True


@pytest.mark.parametrize("tin,allowed", [
    ({"owner": "acme", "method": "create", "pullNumber": 1}, True),
    ({"owner": "acme", "method": "create", "pullNumber": 1, "body": "notes"}, True),
    ({"owner": "acme", "method": "create", "pullNumber": 1, "event": "APPROVE"}, False),
    ({"owner": "acme", "method": "create", "pullNumber": 1, "event": "COMMENT"}, False),
    ({"owner": "acme", "method": "create", "pullNumber": 1, "event": ""}, False),
    ({"owner": "acme", "method": "create", "pullNumber": 1, "event": None}, False),
    ({"owner": "acme", "method": "create", "pullNumber": 1, "event": []}, False),
    ({"owner": "acme", "method": "submit_pending", "pullNumber": 1}, False),
    ({"owner": "other", "method": "create", "pullNumber": 1}, False),
])
def test_signed_warrant_enforces_absent(make_cfg, tin, allowed):
    """Route a call the way the hook does, then check it against a real warrant."""
    from tenuo import Authorizer, SigningKey, Warrant
    cfg = review_cfg(make_cfg)
    key = SigningKey.generate()
    builder = Warrant.mint_builder()
    for cap, cons in cli.enforced_capabilities(cfg).items():
        builder = builder.capability(cap, cons)
    warrant = builder.holder(key.public_key).ttl(600).mint(key)
    cap, _, args, _, _ = cli.resolve_tool(cfg, TOOL, tin)
    sig = warrant.sign(key, cap, args, int(time.time()))
    authorizer = Authorizer(trusted_roots=[key.public_key])
    if allowed:
        authorizer.authorize_one(warrant, cap, args, signature=bytes(sig))
    else:
        with pytest.raises(Exception):
            authorizer.authorize_one(warrant, cap, args, signature=bytes(sig))


def test_renewal_keeps_absent_args_optional(make_cfg):
    from tenuo import SigningKey, Warrant
    cfg = review_cfg(make_cfg)
    key = SigningKey.generate()
    builder = Warrant.mint_builder()
    for cap, cons in cli.enforced_capabilities(cfg).items():
        builder = builder.capability(cap, cons)
    old = builder.holder(key.public_key).ttl(600).mint(key)
    renewed = Warrant.mint_builder()
    for cap, cons in cli._granted_capabilities(old).items():
        renewed = renewed.capability(cap, cons)
    new = renewed.holder(key.public_key).ttl(600).mint(key)
    assert list(new.optional_fields(TOOL)) == ["event"]
    assert cli._capability_signature(new) == cli._capability_signature(old)
    # Dropping the marker would change what the warrant grants; the check must see it.
    stripped = Warrant.mint_builder()
    for cap, cons in (old.capabilities or {}).items():
        stripped = stripped.capability(cap, cons)
    assert cli._capability_signature(stripped.holder(key.public_key).ttl(600).mint(key)) \
        != cli._capability_signature(old)


def load_policy(policy, bound, monkeypatch):
    import json
    policy.setdefault("allow_bundled", False)
    path = bound / "tenuo.yaml"
    path.write_text(json.dumps(policy))
    monkeypatch.setattr(cli, "CONFIG_FILE", path, raising=False)
    monkeypatch.setattr(cli, "CLOUD_PROFILE", bound / "no-cloud", raising=False)
    monkeypatch.setattr(cli, "ADVANCED_PROFILE", bound / "no-advanced", raising=False)
    return cli.load_config()


@pytest.mark.parametrize("policy,message", [
    ({"enforce": {"Read": "absent"}}, "MCP tool arguments only"),
    ({"mcp": {"server": "github", "enforce": {"merge_pull_request": {
        "args": {"merge_method": "absent"}, "approval": {"threshold": 1}}}}}, "approval gate"),
    ({"mcp": {"server": "github", "enforce": {"merge_pull_request": {
        "approval": {"threshold": 1, "exempt": {"merge_method": "absent"}}}}}}, "approval exemption"),
])
def test_absent_rejected_where_it_cannot_hold(policy, message, bound, monkeypatch):
    with pytest.raises(SystemExit, match=message):
        load_policy(policy, bound, monkeypatch)


def test_absent_loads_in_mcp_args(bound, monkeypatch):
    cfg = load_policy({"mcp": {"server": "github", "enforce": {"pull_request_review_write": {
        "args": {"method": "exact:create", "event": "absent"}}}}}, bound, monkeypatch)
    assert cli.enforced_capabilities(cfg)[TOOL]["_optional"] == ["event"]


def test_cloud_refuses_absent(make_cfg):
    with pytest.raises(SystemExit, match="not supported with Tenuo Cloud"):
        admin.build_warrant_config(review_cfg(make_cfg), None)
