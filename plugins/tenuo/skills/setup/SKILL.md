---
name: setup
description: Set up Tenuo for the current project, or check and repair an existing setup. Use when the user wants to limit what Claude or an MCP server can do (specific repos, folders, shell commands, web domains), wants a signed record of Claude's tool calls, or asks to install or set up Tenuo. Starts in observe-only mode, so nothing is blocked until the user turns enforcement on.
allowed-tools: Bash("${CLAUDE_PLUGIN_ROOT}/scripts/tenuo-hook" run *)
---

Current state, from the plugin launcher (`tenuo-claude status` when a policy exists):

```
!`"${CLAUDE_PLUGIN_ROOT}/scripts/tenuo-hook" run status`
```

If the user did not type `/tenuo:setup` themselves, first say in two or three
lines what setup will do here (install the `tenuo-claude` CLI and an authorizer
binary, write `tenuo.yaml` and hook settings in this project, start in
observe-only mode) and wait for a yes before installing or writing anything.

Set up Tenuo in the user's project, never in the plugin installation directory.
Installing this plugin alone does not activate governance. Keep the existing
plugin hooks and launcher intact: they defer to CLI-wired project hooks to avoid
duplicate decisions. Do not write hook settings by hand.

## How to run commands here

A fresh setup needs approval for installation, a direct version check before a
policy exists, and bootstrap. An upgrade requires its own approval.

- Read-only checks go through the plugin's launcher script, except the direct
  version and installer checks listed below. It is pre-approved,
  finds the CLI even when it is not on `PATH`, and runs it in the project root.
  Copy it exactly, quotes included, and change only the last word:

  ```sh
  "${CLAUDE_PLUGIN_ROOT}/scripts/tenuo-hook" run status
  ```

  It accepts `status`, `state-dir`, `audit` and `--version`, and refuses
  everything else.
- One plain command per call: no `&&`, `;`, pipes, redirects, shell variables
  or subshells. Each of those is refused or adds an approval.
- Do not probe the environment, the home directory or the state directory with
  shell commands, apart from the installer checks in the upgrade section.
  The launcher output above already says whether a policy
  exists and where, whether the CLI is installed and where, and whether Cloud
  credentials exist. Never display private keys or credential files.
- Commands that change something (`uv tool install`, `uv tool upgrade`, `pipx upgrade`,
  `bootstrap`, `init`,
  `refresh`, `up`) run as ordinary commands. So do `verify`, whose self-test
  writes probe files into the project, and `check`, which runs the project's
  launcher script when one exists. They all run with the CLI path the launcher
  printed, so the user sees and approves each one. Tie every `tenuo-claude`
  command that changes something to the project on the launcher's `Project:`
  line, so it cannot act on whatever directory the shell happens to be in:

  ```sh
  TENUO_PROJECT_DIR='<Project path>' <cli-path> refresh
  ```

  That sets the variable for the one command only. Do not export it into the
  session.

## Steps

1. Read the launcher output above and pick the case.
   - **`No tenuo.yaml … Tenuo is not set up here`**: a fresh project. Go to
     step 2. If it also says it found Cloud credentials or a Cloud overlay
     (`tenuo.cloud.yaml`, `tenuo.advanced.yaml`), stop: report the unfinished
     Cloud setup and ask for the intended policy. A local bootstrap would move
     those files aside.
   - **A `Plugin:` line that names a project root**: an existing setup. Go to
     step 4 after applying the version check below. If that root is not the
     directory the user means, ask before
     changing anything.
   - **`tool calls will be denied until this is fixed`**: say calls are being
     denied and give the fix the line names (for example a `TENUO_PROJECT_DIR`
     that points at a directory without a policy). When the cause is a missing
     CLI, you cannot install it from here, because the install would be denied
     too: give the user `uv tool install tenuo-claude-code` to run in their own
     terminal and ask them to run `/tenuo:setup` again afterwards. Stop there.
   - **A `Plugin:` line and `tenuo-claude not found`**, without the denial
     above: the project has a policy but this machine has no CLI yet. Do step 2
     to install it, apply the version check below, then continue at step 4.
   - **`The only tenuo-claude found is inside this project`**: the plugin will
     not run that copy before setup. Ask the user to check its version in their
     terminal and identify its owner. Do not install a second copy or replace
     a development installation; pause until the user supplies a suitable CLI.
2. Install the CLI when the output says `not installed`:
   `uv tool install tenuo-claude-code` (or `pipx install tenuo-claude-code`
   when pipx is what the machine has). If neither installer exists, say that uv
   or pipx must be installed first; do not claim setup succeeded. Use a
   persistent install, not `uvx`: the hooks need the executable after this
   session. Do not replace an existing development install. After installation,
   rerun the launcher to discover the installed CLI path:

   ```sh
   "${CLAUDE_PLUGIN_ROOT}/scripts/tenuo-hook" run --version
   ```

   Use the CLI path from this new output, not the earlier `not installed`
   output. If no path is reported, stop and report that the installed CLI
   could not be located; do not guess a path or bootstrap. Before a policy
   exists, this call reports the path but does not execute `--version`.
   Apply the version check below before bootstrap or repair, reusing the
   version if the launcher already printed it. If the path is not on `PATH`,
   tell the user once that `uv tool update-shell` adds it.
3. Apply the version check below to an existing CLI too, then bootstrap a fresh
   local project. Say first that this installs a native
   authorizer, creates `tenuo.yaml`, keeps private state outside the project
   under `~/.tenuo`, and merges hook and MCP settings into the project. Then
   run, with the CLI path from step 2 and the path on the `Project:` line:

   ```sh
   TENUO_PROJECT_DIR='<Project path>' <cli-path> bootstrap --native --pack filesystem-dev
   ```

   The filesystem-dev pack limits file access to the project directory,
   WebFetch to api.github.com, and the shell to `ls` and `pwd`. Describe the
   rendered policy as it is; do not promise broad shell access. Other packs
   need their parameters reviewed first. Continue at step 5.
4. Existing setup: preserve the policy and its mode. `status` does not look at
   hook or MCP wiring, so run the preflight as well, as an ordinary command the
   user approves:

   ```sh
   TENUO_PROJECT_DIR='<Project path>' <cli-path> check
   ```

   Then repair only the problem `check` or `status` reports:
   - no state directory yet (a policy that was never initialized on this
     machine): `init`, then `up`;
   - an initialized project with missing hook wiring, or a changed policy:
     `refresh`. It rewrites the wiring and keeps the issuer key. Do not use
     `init` here: it mints a new issuer key and warrant, which a running
     authorizer does not trust. If the `Plugin:` line says the project is
     governed via the Tenuo plugin, unwired hooks are expected; change nothing;
   - a stopped local authorizer, or an expired warrant that did not renew: `up`.

   Never use `--local`, overwrite the policy, or bootstrap an existing Cloud
   setup. Managed deployments require their administrator's
   service/configuration; do not replace them with a user-owned authorizer.
5. Verify with the launcher: `status`. After a bootstrap, its own output already
   includes the preflight and ends with the policy self-test (`VERIFY OK`); do
   not run `check` or `verify` again. For an existing setup, run `verify` only
   when a repair was made, as an ordinary command the user approves. These
   describe on-disk state and the authorizer, not whether this session loaded
   the hooks.
   Stop on errors and report the failed step; do not disable governance or
   broaden permissions to get a green result. In a project that is already
   enforcing, the policy may deny these commands (the starter policy allows
   only `ls` and `pwd` in the shell). Do not retry or route around a denial:
   give the user the exact command to run in their own terminal.
6. Report in five lines or fewer: the project, the posture, authorizer and
   warrant status, and the verification outcome. Take the posture from
   `status`, not from `mode:` in `tenuo.yaml`: a managed project is enforced
   even when the file says dry-run (`posture : enforce (pinned by org)`). Say
   **Observing — actions are logged, not blocked** only when status shows
   `DRY-RUN — observe-only`. Say **Enforcing — out-of-policy governed calls are
   blocked** only when checks pass and status does not show dry-run. Then give
   the next two steps: open a new Claude Code session in the project so the
   project hooks load, and after some normal work ask "what did Claude do?"
   (or run `/tenuo:audit`) to see what the policy would have stopped.

## CLI version check and upgrades

This plugin is version **0.8.3** and expects CLI **0.8.3 or newer**. Plugin
updates do not upgrade an already installed Python CLI.

For an existing governed project, run the plugin launcher with `--version`.
Before a policy exists, the launcher only reports a CLI path: run
`<cli-path> --version` as an ordinary command the user approves. If the launcher
refuses to run a project-local copy, ask the user to run that version check in
their own terminal; do not execute or replace it automatically.

Compare semantic versions numerically (for example, 0.10.0 is newer than
0.8.3). Keep stable 0.8.3 or newer installations; never downgrade them. Treat
prerelease, development, editable or unparseable versions as requiring the user's
review, not permission to replace their installation.

For an older stable CLI, explain that 0.8.3 checks MCP argument names more
strictly and 0.8.1 added verified native downloads and startup safeguards,
and offer an upgrade before continuing setup. Ask which
installer owns that CLI if it is not already known. If needed, the user can
approve `uv tool list` and `uv tool dir --bin`, or `pipx list`, to identify the
installation. Do not upgrade a different copy merely because it has the same
package name. If ownership or the executable path is unclear, give the user the
upgrade command to run in the owning environment and stop. Development installs
and administrator-managed deployments stay with their owner or administrator.

With approval, run `uv tool upgrade tenuo-claude-code` for a uv tool installation,
or `pipx upgrade tenuo-claude-code` for a pipx installation. Do not switch
installers or install a second copy. Then repeat `--version` using the same CLI
path. Continue only after confirming a stable version of at least 0.8.3. If the
user declines, the upgrade fails, or the old version remains, report that setup
has paused without changing the project's policy or wiring. Do not bypass an
enforcement denial; give the command to the user for their own terminal.

Upgrading the CLI does not replace an existing native authorizer. Before offering
reinstallation, confirm that the active binary is the CLI-managed copy, using
existing status/check output or confirmation from its owner. If its location or
ownership is unclear, ask the owner and pause this optional step. An external
`TENUO_AUTHORIZER_BIN` override or another externally managed binary stays with
its owner; `install-authorizer --force` only replaces the CLI-managed copy and
does not verify or replace that external binary.

For a confirmed CLI-managed binary, offer `<cli> install-authorizer --force`
separately, using the project binding from the steps above. Restart it only
through the project's normal workflow and with the user's approval; managed
deployments require their administrator.

Switch to `mode: enforce` only when the user requests it, after reviewing the
policy. Apply with `refresh`, then `verify` and `status`. Never demonstrate a
block using a destructive command or a real secret. Local governance is removable
by the machine owner; tamper-resistant organizational deployment needs managed
settings and protected authorizer infrastructure.
