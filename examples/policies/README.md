# Policy templates

Illustrative `tenuo.yaml` patterns for common setups. **Not audited for your
environment.** Pick a template, save it as `tenuo.yaml` in your **project
directory** (the folder where you run `tenuo-claude init` and open Claude Code),
then tune sandbox paths, domains, and tool lists.

| Template | Use case |
|----------|----------|
| [read-only-research.yaml](read-only-research.yaml) | Read/search only; read-only subagent |
| [enforce-with-mcp.yaml](enforce-with-mcp.yaml) | Sandbox + inert Bash + scoped MCP tools |
| [dry-run-rollout.yaml](dry-run-rollout.yaml) | Observe-only rollout (`mode: dry-run`) before enforce |
| [github-mcp-repos.yaml](github-mcp-repos.yaml) | GitHub MCP limited to chosen repositories (proxy only) |
| [github-mcp-pending-reviews.yaml](github-mcp-pending-reviews.yaml) | GitHub MCP may open pending reviews, never submit or delete (proxy only) |

The GitHub templates need tenuo-claude-code 0.8.3 or newer.

Minimal starter (no subagents/MCP): [tenuo.yaml.example](../../templates/tenuo.yaml.example).

Full reference project with tour fixtures: [demo/](../../demo/).

## Use a template

```bash
mkdir my-project && cd my-project
curl -fsSL https://raw.githubusercontent.com/tenuo-ai/tenuo-claude-code/main/examples/policies/read-only-research.yaml -o tenuo.yaml
# edit name, sandbox, domains, MCP downstream, etc.
tenuo-claude init && tenuo-claude up && tenuo-claude verify
```

Open Claude Code in `my-project/` (same directory as `tenuo.yaml`).

## Proxy only

The GitHub templates govern one MCP server and nothing else, so keep them in a
folder of their own, not in a code project. In a project folder, `default: deny`
would also refuse the tools Claude Code uses there, such as Read and Bash.

```bash
uv tool install tenuo-claude-code
mkdir ~/tenuo-github && cd ~/tenuo-github
curl -fsSL https://raw.githubusercontent.com/tenuo-ai/tenuo-claude-code/main/examples/policies/github-mcp-repos.yaml -o tenuo.yaml
# edit owner and repo names
tenuo-claude init && tenuo-claude up
```

Then point your client's `github` server at the proxy (Claude Code, Cursor,
Claude Desktop or any other MCP client):

```json
"github": {
  "command": "tenuo-claude",
  "args": ["mcp-proxy"],
  "env": {"TENUO_PROJECT_DIR": "/home/you/tenuo-github", "GITHUB_TOKEN": "<token>"}
}
```

`tenuo-claude up` starts the local authorizer; run it again after a restart.
A refused call returns an error naming the rule, and `tenuo-claude audit` lists
every decision.

## Contribute a template

PRs welcome for **use-case** templates (not production exports):

- Generic names (`ci-agent.yaml`, not `acme-corp-prod.yaml`)
- No real hostnames, approver identities, or org-specific paths
- Short comment header: what it allows, what it denies, local vs Cloud notes
- Run `tenuo-claude verify` against the template if you can (optional but helpful)

We review templates like code. End users deploy by saving an adapted file as
`tenuo.yaml` in each governed project directory (teams often store that file in
version control alongside their codebase).
