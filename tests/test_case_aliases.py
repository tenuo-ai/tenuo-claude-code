"""A governed MCP argument can't be sent under a different letter case.

Servers that decode arguments case-insensitively would act on the alias while
the policy checked the literal key.
"""
from __future__ import annotations

import pytest

from tenuo_claude_code import cli

TOOL = "mcp__github__pull_request_review_write"


def review_cfg(make_cfg):
    return make_cfg(mcp={"server": "github", "enforce": {"pull_request_review_write": {
        "args": {"method": "exact:create", "event": "absent"}}}})


@pytest.mark.parametrize("extra", [
    {"Method": "submit_pending"},
    {"METHOD": "submit_pending"},
    {"Event": "APPROVE"},
    {"evEnt": "APPROVE"},
])
def test_case_alias_of_governed_arg_is_refused(make_cfg, extra):
    tin = {"method": "create", "owner": "acme", "repo": "api", "pullNumber": 1, **extra}
    with pytest.raises(ValueError, match="only in letter case"):
        cli.resolve_tool(review_cfg(make_cfg), TOOL, tin)


@pytest.mark.parametrize("governed,alias", [
    ("key", "Key"),     # KELVIN SIGN folds to "k"
    ("status", "ſtatus"),  # LATIN SMALL LETTER LONG S folds to "s"
    ("repo", "Repo"),
])
def test_unicode_case_folds_are_refused(make_cfg, governed, alias):
    cfg = make_cfg(mcp={"server": "github", "enforce": {"lookup": {
        "args": {governed: "exact:a"}}}})
    with pytest.raises(ValueError, match="only in letter case"):
        cli.resolve_tool(cfg, "mcp__github__lookup", {governed: "a", alias: "b"})


def test_alias_of_approval_exempt_arg_is_refused(make_cfg):
    cfg = make_cfg(mcp={"server": "github", "enforce": {"merge_pull_request": {
        "approval": {"threshold": 1, "exempt": {"repo": "exact:sandbox"}}}}})
    with pytest.raises(ValueError, match="only in letter case"):
        cli.resolve_tool(cfg, "mcp__github__merge_pull_request",
                         {"repo": "sandbox", "Repo": "production"})


def test_ungoverned_and_exact_keys_pass(make_cfg):
    tin = {"method": "create", "owner": "acme", "Owner": "x", "body": "notes", "Body": "y"}
    cap, _, args, _, governed = cli.resolve_tool(review_cfg(make_cfg), TOOL, tin)
    assert cap == TOOL and governed
    assert args["method"] == "create" and "event" not in args


def test_authorize_call_denies_case_alias(make_cfg, monkeypatch):
    monkeypatch.setattr(cli, "authorize", lambda *a, **k: (True, "ok"))
    allowed, reason, governed, _ = cli.authorize_call(
        review_cfg(make_cfg), TOOL, {"method": "create", "Event": "APPROVE"}, None, {})
    assert allowed is False and governed is True
    assert "letter case" in reason


@pytest.mark.parametrize("args", [
    {"event": "absent", "Event": "exact:APPROVE"},
    {"Event": "exact:APPROVE", "event": "absent"},
    {"key": "exact:a", "\u212aey": "exact:b"},
])
def test_policy_with_case_colliding_args_is_rejected(args):
    from tenuo_claude_code.policy import parse_mcp_enforce_spec
    with pytest.raises(SystemExit, match="differ only in letter case"):
        parse_mcp_enforce_spec({"args": args})


def test_policy_collision_between_constraint_and_exemption_is_rejected():
    from tenuo_claude_code.policy import parse_mcp_enforce_spec
    with pytest.raises(SystemExit, match="differ only in letter case"):
        parse_mcp_enforce_spec({"args": {"repo": "exact:a"},
                                "approval": {"threshold": 1, "exempt": {"Repo": "exact:a"}}})


@pytest.mark.parametrize("order", [("event", "Event"), ("Event", "event")])
@pytest.mark.parametrize("key", ["event", "Event", "EVENT"])
def test_runtime_refuses_every_member_of_a_colliding_group(order, key):
    from tenuo_claude_code.routing import reject_case_aliases
    with pytest.raises(ValueError, match="letter case"):
        reject_case_aliases({key: "APPROVE"}, list(order))
