---
name: setup
description: Set up Tenuo for the current project, or check and repair an existing setup. Use when the user wants to limit what Claude or an MCP server can do (specific repos, folders, shell commands, web domains), wants a signed record of Claude's tool calls, or asks to install or set up Tenuo. Starts in observe-only mode, so nothing is blocked until the user turns enforcement on.
---

Tenuo checks each tool call against a policy the user owns, before the call runs, and keeps a signed record of what was allowed and denied. It is a command-line tool, `tenuo-claude`, plus hook entries it writes into the project's Claude Code settings. This skill sets it up. Every command below is an ordinary shell command the user sees and approves.

If the user did not type `/tenuo:setup` themselves, first say in two or three lines what setup will do here (install the `tenuo-claude` CLI and an authorizer program, write `tenuo.yaml` and hook entries in this project, start in observe-only mode) and wait for a yes before installing or writing anything.

## How to run commands here

- One plain command per call: no `&&`, `;`, pipes, redirects, shell variables or subshells.
- Each command costs the user an approval, so run only the ones listed in the steps. The version check adds a command when the CLI needs installing; upgrades need separate approval. Do not probe for other tools or guess at other install locations.
- Set up the user's project, never any other directory. Use the session's working directory as the project directory, as an absolute path; you already know it.
- Never display private keys or credential files, and do not write hook settings by hand.

## Steps

1. Find out what is already here.
   - Look for `tenuo.yaml`, `tenuo.cloud.yaml` and `tenuo.advanced.yaml` in the project directory with a file search. Do not open `tenuo.yaml`.
   - Run `tenuo-claude --version`. If it answers, record the CLI version and use `tenuo-claude` from here on. Apply the version check below before continuing; skip installation in step 2 only when the CLI is already present.
   - If there is a Cloud overlay (`tenuo.cloud.yaml` or `tenuo.advanced.yaml`) but no `tenuo.yaml`, stop: report the unfinished Cloud setup and ask for the intended policy. A local bootstrap would move those files aside.
2. If the command was not found, run `uv tool install tenuo-claude-code`. It is safe to run when the package is already installed. Then run `uv tool dir --bin`; the CLI is the `tenuo-claude` in the directory it prints, and you use that full path from here on. Tell the user once that `uv tool update-shell` puts it on `PATH`. Only if `uv` itself is missing, try `pipx install tenuo-claude-code`; if neither exists, say that uv or pipx must be installed first and stop, without claiming setup succeeded. Use a persistent install, not `uvx`: the hooks need the program after this session.
   After installation, run `<cli> --version` and apply the version check below.
3. Fresh project (no `tenuo.yaml`): say first that this downloads a native authorizer program, creates `tenuo.yaml`, keeps private state outside the project under `~/.tenuo`, and adds hook entries to the project's `.claude/settings.json`. Then run, with the project directory and the CLI from step 1:

   ```sh
   TENUO_PROJECT_DIR='<project directory>' <cli> bootstrap --native --pack filesystem-dev
   ```

   The filesystem-dev pack limits file access to the project directory, WebFetch to api.github.com, and the shell to `ls` and `pwd`. Describe the policy as it is; do not promise broad shell access. Other packs need their parameters reviewed first. Its output ends with the policy self-test (`VERIFY OK`). Continue at step 5.
4. Existing setup (`tenuo.yaml` is present): preserve the policy and its mode. Run `<cli> status`, then `<cli> check`, and repair only the problem they report, each as its own command tied to the project as in step 3:
   - no state yet (a policy that was never initialized on this machine): `init`, then `up`;
   - missing hook wiring, or a changed policy: `refresh`. Do not use `init` on an initialized project;
   - a stopped local authorizer, or an expired warrant that did not renew: `up`.

   Never use `--local`, overwrite the policy, or bootstrap an existing Cloud setup. Managed deployments belong to their administrator; do not replace them with a user-owned authorizer.
5. Confirm with `<cli> status`. Stop on errors and report the failed step; do not disable governance or broaden permissions to get a clean result. In a project that is already enforcing, the policy may deny these commands (the starter policy allows only `ls` and `pwd` in the shell). Do not retry or route around a denial: give the user the exact command to run in their own terminal.
6. Report in five lines or fewer: the project, the posture, authorizer and warrant status, and the outcome. Take the posture from `status`: say **Observing — actions are logged, not blocked** only when it shows `DRY-RUN — observe-only`, and **Enforcing — out-of-policy calls are blocked** only when it does not. Then give the next two steps: open a new Claude Code session in the project so the hooks load, and after some normal work ask "what did Claude do?" (or run `/tenuo:audit`) to see what the policy would have stopped.

## CLI version check and upgrades

This plugin is version **0.8.3** and expects CLI **0.8.3 or newer**. Plugin
updates do not upgrade an already installed Python CLI.

Use the version reported by `<cli> --version` in the steps above. A version check that fails for a reason other than command-not-found
is not proof the CLI is absent: report the error and stop instead
of installing another copy.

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

Switch to `mode: enforce` only when the user asks for it, after they have reviewed the policy. They apply it with `tenuo-claude refresh`. Never demonstrate a block with a destructive command or a real secret. Local governance can be removed by the person who owns the machine; an organization that needs it to hold against that uses managed settings.
