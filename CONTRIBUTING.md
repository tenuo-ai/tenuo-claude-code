# Contributing

Apache-2.0. See [LICENSE](LICENSE). Bug reports and PRs welcome.

## Getting started

```bash
git clone https://github.com/tenuo-ai/tenuo-claude-code.git
cd tenuo-claude-code
uv venv && uv sync && chmod +x bin/tenuo-claude
cd demo && uv run tenuo-claude verify   # reference project with sample tenuo.yaml
```

Project discovery: `tenuo.yaml` in cwd or any parent, or set `TENUO_PROJECT_DIR`.
Re-run `init` or `refresh` after switching Python venvs (hooks pin `sys.executable`).

## Pull requests

1. Fork and branch from `main`.
2. Keep changes focused; match existing style in `src/tenuo_claude_code/`.
3. Run `uv run --with pytest pytest` (fast unit tests, no Docker). If you touch enforcement
   or policy wiring, also run `cd demo && tenuo-claude verify` (live authorizer).
4. Do not commit the state directory, real API keys, or home-directory paths.

Security issues: see [SECURITY.md](SECURITY.md). No public issues for vulnerabilities.

## Never commit secrets

| Path | Contains |
|------|----------|
| state directory (`tenuo-claude state-dir`) | Holder/issuer keys, warrant, receipts, `cloud.env` |
| `.claude/settings.json` | Generated hook wiring |
| `~/.tenuo/admin.env` | Admin key for `tenuo-admin setup` only |

Safe to commit: source, `demo/` (sample policy and `fake-secrets.env` decoys),
examples, and templates (`*.example`).

Before pushing, scan staged diffs for bearer tokens (`tc_…`, `tenuo_ct_…`) and paths
under `/Users/` or `C:\`.

## Code layout

| Module | Role |
|--------|------|
| `src/tenuo_claude_code/cli.py` | Project state, hooks, and lifecycle orchestration |
| `src/tenuo_claude_code/policy.py`, `constraints.py`, `routing.py`, `action_identity.py` | Policy parsing, constraints, routing, and complete request identity without CLI state |
| `src/tenuo_claude_code/cloud_policy.py` | Cloud warrant configuration compiler |
| `src/tenuo_claude_code/mcp_proxy.py` | MCP transport adapter with explicit runtime callbacks |
| `src/tenuo_claude_code/managed_runtime.py` | Administrator-owned Python runtime validation |
| `src/tenuo_claude_code/admin.py` | One-time Cloud setup (`tenuo-admin`) |
| `src/tenuo_claude_code/verify.py` | Policy-driven authorizer self-test |
| `src/tenuo_claude_code/data/harness_tools.yaml` | Bundled audit-allow tool list |
| `plugins/tenuo/` | Claude Code plugin (hooks, launcher, `/tenuo:*` skills); decision table tested in `tests/test_plugin_launcher.py` |
| `.claude-plugin/marketplace.json` | Marketplace entry so `/plugin marketplace add` works on this repo |

Root `scripts/tenuo_claude.py` / `scripts/tenuo_admin.py` are thin shims; prefer `tenuo-claude` on PATH.

When Claude Code adds new inert harness tools, append them to
`src/tenuo_claude_code/data/harness_tools.yaml` and run `verify`.

## Releases (maintainers)

PyPI package: **`tenuo-claude-code`**. Tag `v*` triggers
[`.github/workflows/release.yml`](.github/workflows/release.yml) (trusted publishing
or `PYPI_TOKEN` secret).

Release steps:

1. Bump `version` in `pyproject.toml`, `src/tenuo_claude_code/__init__.py`, and `uv.lock`.
   Keep both plugin manifest versions aligned with the package version:
   `plugins/tenuo/.claude-plugin/plugin.json` and
   `directory/tenuo/.claude-plugin/plugin.json`. Installed plugins only update
   when their manifest version changes. Review the CLI minimum version in both
   setup skills when release requirements change. Run
   `claude plugin validate . --strict`,
   `claude plugin validate plugins/tenuo --strict`, and
   `claude plugin validate directory/tenuo --strict`.
2. Commit (`Release X.Y.Z`) and push the `vX.Y.Z` tag (this triggers the PyPI publish).
3. Always publish brief release notes:
   `gh release create vX.Y.Z --verify-tag --title vX.Y.Z --notes "<one short paragraph or a few bullets>"`.

### Native authorizer checksum pins

When changing `authorizer_runtime.DEFAULT_IMAGE`, update
`src/tenuo_claude_code/authorizer_checksums.py` in the same PR. Record the release
URL and the SHA-256 digest of every supported archive. Cross-check the release's
`SHA256SUMS`, GitHub asset digests, and locally downloaded archive bytes; review
release provenance before accepting new pins. Never populate pins automatically
from runtime download metadata. Build the wheel and sdist and verify the checksum
module is included in both.

The native downloader verifies archive bytes before extraction and stages the
binary on the destination filesystem before atomic replacement. Missing pins or
a digest mismatch stop installation without a Cargo fallback. The exact platform
archive pin is checked locally before any network request. Extraction and staging
errors also stop installation without a Cargo fallback. Version overrides
therefore need bundled pins too; there is no checksum bypass. Unsupported targets and remote download
unavailability retain the existing Cargo source-build fallback, which is a
separate crates.io trust path and is not covered by these archive pins. Existing
binaries and explicitly supplied `TENUO_AUTHORIZER_BIN` paths are not retroactively
verified; use `install-authorizer --force` to replace a managed binary.

`tests/test_startup.py` checks each package module and CLI help in fresh Python
processes, blocking network access, subprocesses, credential reads and filesystem
mutations. Keep credential access and installation in explicit command paths.

## Policy templates

Illustrative `tenuo.yaml` patterns for tool users live in
[examples/policies/](examples/policies/). PRs welcome for new **use-case** templates
(generic names, no org hostnames or secrets). See that README for contribution rules.

Users install `tenuo-claude-code`, save an adapted template as `tenuo.yaml` in their
project directory, and run `tenuo-claude init` from there.

## Reference demo

Sample policy, sandbox, and scripted tour: [demo/](demo/).
