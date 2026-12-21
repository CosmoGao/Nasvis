# Nasvis · Ask your AI assistant about your NAS

[简体中文](README.md) · [Download Nasvis](https://github.com/CosmoGao/Nasvis/releases) · [What’s new](CHANGELOG.md) · [Apache-2.0](LICENSE)

**“My movie finished downloading. Why can’t I see it on the TV?”**

You could open your download history, look through the media library, then sign in to your NAS to check free space. With Nasvis, you can ask your usual AI assistant to follow the trail for you.

Nasvis is a collection of skills for AI assistants. Start with the basic skill for a guided checklist. Connect the services you already use and your assistant can look up records, pinpoint where a task stopped and explain what still needs checking.

> **Try asking**
>
> Last night’s movie is missing from my library. Check the download and import history, then look at free space on the destination drive. Just investigate. Leave my files where they are.
>
> **A sample reply with MoviePilot and QNAP connected**
>
> The download finished. At 10:14 pm, MoviePilot reported that it ran out of space while adding the movie to your library. The destination volume has 3 GB free and the movie is 12 GB. I’d check whether the library points to the right volume first. I left your files untouched.

This is an illustration. What your assistant can verify depends on the services you connect and the permissions you grant.

## Start with one question

1. **Download the basic skill.** Open **Assets** under v0.1.0 on the [downloads page](https://github.com/CosmoGao/Nasvis/releases). Choose `nasvis-ops-v0.1.0.zip` and `SHA256SUMS`. Check your download as shown below. You can install the basic skill by hand without Python, a device account or a key.
2. **Add it to your assistant.** If your app supports skill uploads, choose the individual ZIP. To install by hand, extract it and copy the whole `nasvis-ops` folder to the location for your app. You can also copy the [basic skill folder](https://github.com/CosmoGao/Nasvis/tree/main/skills/nasvis-ops) from the repository.
3. **Start a new chat and paste this question.**

> Use nasvis-ops to help me figure out why a downloaded movie is missing from my library. Stay offline. Give me three things to check, where to look and when I can stop.

The basic skill gives you a checklist. When you want answers from your own devices, add the relevant service skills below.

<details>
<summary>How do I check a download?</summary>

Run the command for your system and compare the result with the line for that ZIP in the same release’s `SHA256SUMS`. Substitute the filename if you chose another package. If the values differ, stop and download the file again.

```sh
# Linux
sha256sum nasvis-ops-v0.1.0.zip
# macOS
shasum -a 256 nasvis-ops-v0.1.0.zip
```

```powershell
Get-FileHash -Algorithm SHA256 .\nasvis-ops-v0.1.0.zip
```

</details>

<details>
<summary>Where do I install it in Multica, WorkBuddy, Claude Code, Codex, Cursor or OpenClaw?</summary>

| Assistant | Add one skill |
|---|---|
| Multica | Import one ZIP or one skill directory URL into your workspace, then bind the skill to your assistant |
| WorkBuddy | Choose Skills → Add skill → Upload skill and select one ZIP, or copy the folder to `~/.workbuddy/skills/` |
| Claude Code | Copy to `~/.claude/skills/` or your project’s `.claude/skills/` |
| Codex | Copy to `~/.agents/skills/` or your project’s `.agents/skills/` |
| Cursor | Copy to `~/.cursor/skills/` or your project’s `.cursor/skills/` |
| OpenClaw | Copy to your workspace’s `skills/` or the shared `~/.openclaw/skills/` directory |

Open the copied skill folder. You should see `SKILL.md` immediately. Keep the accompanying references and scripts. On a managed system, follow your administrator’s guidance on locations and permissions.

If you use the Multica command line, choose **one** of these commands. Both write to your current workspace. The first imports the ZIP you checked. The second follows the main branch.

```sh
multica skill import --file nasvis-ops-v0.1.0.zip
multica skill import --url https://github.com/CosmoGao/Nasvis/tree/main/skills/nasvis-ops
```

</details>

## What would you like help with?

Choose the packages you need from the same release and install them like the basic skill. Follow the service links for setup and permissions. The individual skill guides are in Chinese.

| Try asking | Service you use | Download |
|---|---|---|
| Where did this movie end up? Did the import fail? | [MoviePilot v3](skills/moviepilot-mcp/SKILL.md) | `nasvis-moviepilot-mcp-v0.1.0.zip` |
| Which volume is almost full? How did last night’s backup go? | [QNAP](skills/qnap-mcp/SKILL.md) | `nasvis-qnap-mcp-v0.1.0.zip` |
| Which snapshots does this virtual machine have before I upgrade? | [Proxmox VE](skills/pve/SKILL.md) | `nasvis-pve-v0.1.0.zip` |
| My app went offline again. Check the container and recent errors. | [Portainer 2.x](skills/portainer/SKILL.md) | `nasvis-portainer-v0.1.0.zip` |
| Which machine runs this service? What else does it depend on? | [Rollbook](skills/rollbook/SKILL.md) | `nasvis-rollbook-v0.1.0.zip` |
| List recent sync conflicts. Leave retries to me. | [115Deck](skills/115deck/SKILL.md) | `nasvis-115deck-v0.1.0.zip` |

### Look up a real record with MoviePilot

1. Add the MoviePilot skill. The computer or server running your assistant needs Python 3.9 or later. The service skills use only the standard library.
2. Enable MCP in MoviePilot v3 so your assistant can query it. Create a read-only key and save the address and key locally as described below.
3. Start a new chat and ask **“Check my five most recent MoviePilot imports. Which ones failed and why? Read only.”** If access is limited, ask what permission is missing. Keep the key out of chat.

<details>
<summary>Where do I put service addresses and keys?</summary>

Create a file named `env` under the account running the assistant. On macOS and Linux, use `~/.config/nasvis/env`. Your account must own the file with permissions set to `0600`. On Windows, use `%APPDATA%\nasvis\env` and restrict access to your account. Keep it outside project and skill folders.

Copy just the lines you need from the [settings template](examples/env.example). Replace the placeholders with your own values in that private file. For MoviePilot, use these two lines.

```dotenv
MP_URL=https://media.example.invalid
MP_API_KEY=REPLACE_ME
```

QNAP also needs MCP. Proxmox VE and Portainer need an access token or API key with the right permissions. Run [Rollbook](https://github.com/CosmoGao/rollbook) v0.15.0+ or [115Deck](https://github.com/CosmoGao/115deck) v0.3.0+ separately if you use them. For 115Deck, use a scoped key. Administrator sessions are unsupported.

For multiple sites, see the [profile examples](examples/profiles.env.example). Settings come from the assistant’s environment first, followed by an explicitly selected file, site file, service file and global `env`. A missing profile stops the request to avoid connecting to the default site by mistake.

</details>

## You decide what changes

- **Just looking?** Ask for a read-only check. Your assistant should tell you which records it saw, when it checked and where the gaps are, then stop.
- **Planning a change?** Try “Preview who would be affected if we restarted this container. Wait for me before doing anything.” Review the target, impact and recovery plan before authorizing the action. Afterwards, check that the service has actually recovered.
- **Deleting something or taking another high-risk action?** Check each target, its backups and what could be lost permanently. Confirm again in the current exchange. Leave account and permission changes to an administrator.

See the [worked examples](skills/nasvis-ops/references/workflow-playbooks.md) and [checklist](skills/nasvis-ops/references/safety-gates.md) for more detail.

## Common questions

**My assistant can’t find the skill.** Check for an extra folder around the extracted skill. Make sure your assistant has it enabled, then start a new chat. In Multica, check the workspace binding too.

**I get advice but no device data.** Check that you installed the service skill, that the assistant can reach the service and that it has read access. Ask it to run the skill’s `doctor` check. This may contact a configured service. MoviePilot checks locally by default and needs `doctor --remote` for remote diagnostics.

**Can I install everything together?** Choose `nasvis-suite-v0.1.0.zip` for all seven skills, examples and installers. Extract it in full for local installation. For an app’s single-skill upload, choose an individual package.

<details>
<summary>Install the full suite, upgrade or verify from source</summary>

The local installers need Python 3.9+. Run the appropriate command from the extracted suite or repository root. Replace `codex` with `claude`, `cursor`, `openclaw` or `workbuddy` as needed.

```sh
sh installers/install.sh --agent codex --all
```

```powershell
.\installers\install.ps1 -Agent codex -All
```

For just the basic skill, replace `--all` with `--skill nasvis-ops` or use `-Skill nasvis-ops` in PowerShell. For a custom skills directory, replace the agent option with `--dest` or `-Dest` and the directory path.

The installer checks the selected files before writing. Missing or blank instructions, scripts or references and conflicts with an existing copy stop installation. Identical copies are skipped. Before upgrading, compare changes and back up the old copy outside the skills directory.

To verify from source, use Python 3.10+ in the repository with an empty output directory. The `--tag` option only checks the version. It leaves Git tags untouched.

```sh
python3 tools/build_skills.py --check
python3 tools/validate.py
python3 -m unittest discover -s tests
python3 tools/package_release.py --tag v0.1.0 --output dist/all
(cd dist/all && sha256sum -c SHA256SUMS)
```

</details>

[Basic skill guide](skills/nasvis-ops/SKILL.md) · [Operations handbook](https://github.com/CosmoGao/Nasvis/tree/main/methodology) · [Report an issue](https://github.com/CosmoGao/Nasvis/issues)
