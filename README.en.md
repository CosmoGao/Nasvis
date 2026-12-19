# Nasvis

[简体中文](README.md) · [Governance skill](skills/nasvis-ops/SKILL.md) · [Handbook in Chinese](https://github.com/CosmoGao/Nasvis/tree/main/methodology) · [Apache-2.0](LICENSE)

Nasvis (NAS + Jarvis) helps AI agents operate personal servers, NAS devices, media libraries and cloud drives. Agents locate an asset, check live evidence through the service, assess the risk of a change and verify the outcome.

**Start with `nasvis-ops`.** This standalone documentation skill includes a [safety checklist](skills/nasvis-ops/references/safety-gates.md) and [worked examples](skills/nasvis-ops/references/workflow-playbooks.md) in Simplified Chinese. Reading or manually installing it requires no credentials or Python. The shared CLI framework is in the repository. The six service adapters below are planned. Check the actual directories under `skills/` in your copy.

## Try a read-only request

After installation, start a new session and ask “A media job ran out of space. Use nasvis-ops to identify which assets and evidence to check. Investigate only. Do not clean up anything.”

The agent should consult Rollbook or confirm an alternative source of truth. If a tool is missing, expect the prerequisites, access requirements and manual checks. Live findings require an authorized read-only interface. The governance package alone cannot connect to devices.

## Install

- **Directory** — Copy the complete `skills/nasvis-ops/` directory. Keep `references/` alongside the entry at `<skills root>/nasvis-ops/SKILL.md`.
- **Single ZIP** — Upload `nasvis-ops-v0.1.0.zip` where supported or extract it and copy the enclosed `nasvis-ops/`.
- **Suite** — Extract `nasvis-suite-v0.1.0.zip` in full for local batch installation. Run the installer from its root. Do not upload the suite as a single skill.

Use your administrator's configured locations and allowlists where applicable. Check that the client discovers the skill and both references.

| Agent | Single import or directory target | Local installer preset |
|---|---|---|
| Multica | Use the CLI subcommand `skill import --url https://github.com/CosmoGao/Nasvis/tree/main/skills/nasvis-ops` or `skill import --file nasvis-ops-v0.1.0.zip`. Bind the imported skill to the intended agent as needed | Import one skill at a time into the workspace |
| WorkBuddy | Upload one ZIP from the Skills page or copy to `~/.workbuddy/skills/` | `--agent workbuddy` |
| Claude Code | `~/.claude/skills/` or project `.claude/skills/` | `--agent claude` |
| Codex | `~/.agents/skills/` or project `.agents/skills/` | `--agent codex` |
| Cursor | `~/.cursor/skills/` or project `.cursor/skills/` | `--agent cursor` |
| OpenClaw | Extract the single ZIP and copy the directory into workspace `skills/` or shared `~/.openclaw/skills/` | `--agent openclaw` |

Both installers use the bundled `installers/install.py` and Python 3.9+ with only the standard library. Run any one example from the repository or extracted suite. Choose a user preset or pass a skills root with `--dest`. The batch option installs only skills present in your copy.

```sh
sh installers/install.sh --agent codex --skill nasvis-ops
sh installers/install.sh --dest "./demo project/.claude/skills" --all
```

```powershell
.\installers\install.ps1 -Agent codex -Skill nasvis-ops
.\installers\install.ps1 -Dest ".\demo project\.claude\skills" -All
```

The installer creates missing destination directories and skips identical copies. It stops on missing sources, file conflicts, local edits or symbolic links. Review differences and back up the old copy outside the skills directory before upgrading. Installation is offline and leaves credentials and shell startup files alone.

## Planned adapters and prerequisites

Once an adapter is available, read its `SKILL.md` and check `version` and `doctor` before use. Service CLIs target the Python 3.9+ standard library.

| Planned skill | Required service and interface |
|---|---|
| `moviepilot-mcp` | MoviePilot v3 with MCP enabled and an API key |
| `qnap-mcp` | QNAP NAS with an MCP service and API key |
| `pve` | Proxmox VE REST API and a scoped API token |
| `portainer` | Portainer 2.x REST API, an accessible endpoint and API key |
| `rollbook` | Separately deployed [Rollbook](https://github.com/CosmoGao/rollbook), preferably v0.15.0+, initially with read access |
| `115deck` | Separately deployed [115Deck](https://github.com/CosmoGao/115deck) v0.3.0+ with MCP and a scoped key. No administrator session fallback |

Desktop agents may miss shell variables. Use the [default](examples/env.example) or [profile](examples/profiles.env.example) template in a protected local copy. Credentials come from the process environment first, then explicit `--env-file`, profile file, service file and global `env`. Unix defaults to `~/.config/nasvis/` with user-owned files of mode `0600`. Windows prefers `%APPDATA%\nasvis` with restricted ACLs. Missing configuration for an explicit `--profile` exits with code 2 without falling back to the default site. Keep secrets out of arguments, chats, projects and skills.

## Changes

L0 is read-only. For L1, preview the exact change, explain its impact and recovery plan, and verify specific authorization. For L2, also identify each target, backup status and irreversible risks. Obtain a second confirmation in the current conversation turn and recheck the target. Leave sensitive administration to a human. Never manipulate underlying files to bypass a service. Check both the task and actual state, then propose redacted persistent changes to Rollbook with authorization.

## Validate and package from source

Use Python 3.10+ in the repository with empty output directories. Package names above describe local builds. They do not imply a published release. Check the archives against `SHA256SUMS` before importing.

```sh
python3 tools/build_skills.py --check
python3 tools/validate.py
python3 -m unittest discover -s tests
python3 tools/package_release.py --skill nasvis-ops --output dist/one
python3 tools/package_release.py --output dist/all
```
