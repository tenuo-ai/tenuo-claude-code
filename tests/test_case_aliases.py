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
