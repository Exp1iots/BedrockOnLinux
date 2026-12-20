# Master orchestrator handoff (dungeons2, post-migration)

Written 2026-12-19 by the "master" session that orchestrates worker vibe
sessions. This doc is for the orchestrator, NOT for the dungeons2 worker
sessions — those read the newest `dungeons2-sessionNN-handoff.md`.

## Current state in one paragraph

The VM was migrated and has no Desktop Environment. The dungeons2 work needs
an X server (wine's x11 driver + runbook `wmctrl`/screenshot usage on
DISPLAY=:0); this is DONE and verified: Xvfb :0 (1920x1080x24) + openbox run
under systemd units `xvfb.service` and `openbox-xvfb.service`
(/etc/systemd/system/, enabled, `wmctrl -m` answers on :0). No DE needed.
The orchestration flow itself is captured in the global skill
`~/.vibe/skills/herdr-orchestrator/SKILL.md` (created this session, verified
loading path only).

## Environment facts (verified this session)

- Post-migration the canonical repo is `/home/marley/Projects/BedrockOnLinux`
  (branch `fix/dungeons2-shipping-exe`, HEAD `49fe895`, clean tree). A byte-
  identical duplicate exists at `/home/marley/Nextcloud/Code/BedrockOnLinux`
  — a leftover from the old VM layout. Use the `~/Projects` path for worker
  panes; do not work in the Nextcloud copy.
- `DISPLAY` is unset; no DE, no Xvfb/gamescope at session end. Only a virtual
  VGA (no GPU render node): fine for console/stdio work, but the later
  "rendered game frame" milestone will need software Vulkan (lavapipe) —
  unsized.
- Worker sessions run `vibe-pool` in a herdr pane; vibe is not a herdr
  agent kind, so control is pane-level (`pane read/send-text/send-keys/
  wait-output`). Worker approval policy (updated 2026-12-19): `auto` approve
  — no permission dialogs surface, so the master watches pane tails for
  risky commands and interrupts if needed.
- Other live vibe sessions exist in other herdr workspaces (w6–w9). NEVER
  kill vibe/wine processes globally — match only the worker's own pane/
  processes.

## Next steps for the orchestrator session

1. Ask the user for the first worker session prompt.
2. Follow `herdr-orchestrator` skill startup: split pane right from the
   master pane with `--cwd /home/marley/Projects/BedrockOnLinux --no-focus`,
   rename it `worker`, run `vibe-pool --approval-policy smart-approve`,
   submit the prompt via send-text + enter, verify the turn started.

## How much is left

- Xvfb/X server setup — DONE (see Current state).
- First worker round — blocked on the user's session prompt.
- Ongoing orchestration loop — process defined in the skill; no unknowns.

## Runbook

- Read worker pane: `herdr pane read <pane_id> --lines 60` (tail only).
- Wait for an event: `herdr pane wait-output <pane_id> --regex '<pat>' --timeout <ms>`.
- Submit text: `herdr pane send-text` then `herdr pane send-keys <pane_id> enter`.
- Worker launch: `herdr pane run <pane_id> "vibe-pool --approval-policy smart-approve"`.
- Hard rules: never ptrace the game; worker's own runbook rules in
  `dungeons2-session35-handoff.md` still bind the WORKER session (grep logs,
  bracketed pgrep patterns, harness-only launches). The master must not
  touch worker project processes.
