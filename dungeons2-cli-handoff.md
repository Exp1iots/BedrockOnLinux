# CLI Agent Handoff: Minecraft Dungeons II on BedrockOnLinux

## Objective

Continue debugging Minecraft Dungeons II on Linux Mint through BedrockOnLinux. The first launch failure is fixed by a local patch. The game now starts its real executable, then crashes during early startup. Identify the cause and propose a safe, testable fix suitable for an upstream pull request.

Work in the existing repository checkout. Inspect the current Git state before changing files. Preserve the user's work.

## Environment

- OS: Linux Mint 22.3, Cinnamon
- Kernel: `6.17.0-42-generic`
- CPU: AMD Ryzen 5 3600
- GPU: AMD Radeon RX 570
- BedrockOnLinux: version `3.0.2`, installed from `.deb`
- Repository: https://github.com/Wyze3306/BedrockOnLinux
- Local checkout: `~/Nextcloud/Code/BedrockOnLinux`
- Game: Minecraft Dungeons II (`dungeons2`), build `1.2.2.0`
- Engine: `wow64-archs-native32`, WineGDK (`winegdk`)
- Game executable: `Dungeons/Binaries/WinGDK/Dungeons-WinGDK-Shipping.exe`

## Current state

Two local patches have been applied:

1. `dungeons2-shipping-exe.patch`
   - Changes the launcher to start `Dungeons-WinGDK-Shipping.exe` directly instead of the root `Dungeons.exe` bootstrap.
   - This fixes the original `CreateProcess() returned c1`, exit code `45` failure.
   - The original cause was that the bootstrap attempted to start an encrypted child executable. Wine's decrypted-image mapping applied to the initial process image, not that child process.

2. `dungeons2-dump-decrypted.patch`
   - Adds the opt-in `BOL_DUMP_DECRYPTED=1` diagnostic.
   - It copies decrypted executables to `~/.local/share/bedrock-on-linux/logs/decrypted/`.
   - It is off by default.

Both patches were applied with `git apply`. Confirm the current checkout and patch state before proceeding.

## Current failure

With the patches applied, the launcher starts the shipping executable. It exits after about eleven seconds with:

- Exception: `0xc0000005` (access violation)
- Faulting module: `Dungeons-WinGDK-Shipping.exe`
- Faulting RVA: `0x080d82da`
- Faulting address: `0x1480d82da`
- Read address: `0x0`
- Thread: `0x24`
- Launcher reports exit status `5`

The crash report is at:

`~/.local/share/bedrock-on-linux/logs/crash.txt`

The decrypted executable is at:

`~/.local/share/bedrock-on-linux/logs/decrypted/Dungeons-WinGDK-Shipping.exe`

Its size is `194677248` bytes (185.7 MiB). PE image base is `0x140000000`; `SizeOfImage` is `0xbdeb000`. These values match the crash report.

## Evidence already collected

### Disassembly of the fault

`d2_disas.py` was run against the decrypted executable. The aligned disassembly shows:

```asm
+080d82d3  mov r10, QWORD PTR [rip+0x2d9ed06]  # 0x14ae76fe0
+080d82da  mov r10, QWORD PTR [r10]            # access violation
```

The pointer stored at global address `0x14ae76fe0` is null at the time of the crash.

Related addresses:

- `0xae76fe0`: null global pointer dereferenced at the fault.
- `0xae76fe8`: adjacent global pointer. Earlier disassembly showed writes through this pointer while building a table.
- `0xb319ad8`: lazy-initialization state checked by code at RVA `0x080b1724`.
- `0xb319ac8`, `0xb319acc`, `0xb319b10`: related state and lock globals.

### Relevant call chain inferred from stack and disassembly

```text
worker thread
  -> +080aef30
  -> +080d83e4 (obfuscated code region)
  -> +080b1724 (lazy-init check)
  -> +080adeec (initialization routine)
  -> +080cb5b4
  -> +080caee4
  -> +080ca6a4
  -> +080d82da (null dereference)
```

The initializer uses `ReleaseSRWLockExclusive`. Code at `+080ae526` contains the byte sequence:

`0f 05 4c 87 3c 24 c3 90`

This resembles a syscall stub. The previous analysis found this exact sequence once in the executable's `.text` section.

The faulting blocks use self-checks and indirect jumps. They appear obfuscated. A commercial anti-tamper or syscall-discovery mechanism is a hypothesis, not a confirmed identification.

### Other diagnostics

- `BOL_DIAG=1` enabled `+gdkc` and `+xgameruntime` Wine channels. The log contained only the WINEDEBUG configuration lines, with no useful trace output.
- `proton.log` was initially absent until diagnostics were enabled.
- The module list at crash time included standard Windows compatibility modules. It did not show separate Xbox or GDK runtime DLLs. GDK may be statically linked, but this is unconfirmed.
- The decrypted image appears usable. `.text` had about 1.9% zero bytes and `.pdata` about 1.2%. Higher zero percentages in `.rdata` and `.data` may be normal padding or uninitialized data. Verify before drawing conclusions.
- `MicrosoftGame.config` contains valid `TitleId` (`6B9DE498`) and `MSAAppId` (`00000000497C1B94`). The WineGDK parser inspected in the earlier investigation reads these fields and ignores unknown elements. A config parser failure appears less likely.

## Immediate next step

A helper named `d2_xref.py` was created in the previous GLM session. Check whether it exists in the repository. If it does, inspect its code before running it. If it is absent, locate the original artifact or recreate a reliable cross-reference scan.

The intended command was:

```bash
cd ~/Nextcloud/Code/BedrockOnLinux

python3 ./d2_xref.py \
  ~/.local/share/bedrock-on-linux/logs/decrypted/Dungeons-WinGDK-Shipping.exe \
  0xae76fe0 0xae76fe8 0xb319ad8 0xb319ac8 0xb319acc 0xb319b10 \
  > /tmp/d2-xref.txt 2>&1

cat /tmp/d2-xref.txt
```

The scan should identify:
- References that write to `0xae76fe0`.
- References that write to or read from `0xae76fe8`.
- References to the lazy-init state and lock globals.
- Initial bytes and current data for these globals in the PE file.
- Calls near any writer, including imported Windows APIs.

If the scan finds no writer for `0xae76fe0`, consider dynamic debugging. Set a breakpoint or watchpoint on the global during startup and capture the code path that should initialize it.

## Required approach

1. Inspect `git status`, current branch, recent commits, and both applied patches.
2. Inspect `d2_xref.py` and the existing analysis scripts before trusting their output.
3. Reproduce or validate the cross-reference results independently where practical.
4. Trace the writer of `0xae76fe0` and determine why the value remains null.
5. Separate confirmed facts from hypotheses. In particular, do not claim an anti-tamper vendor or mechanism without evidence.
6. Check the relevant WineGDK source and patches before proposing an engine change.
7. Prefer a minimal, reversible diagnostic or compatibility fix. Avoid binary patching or disabling protection until the cause is established.
8. Add focused tests for any launcher-side change. Run the relevant existing tests and report unrelated environment failures separately.
9. Do not commit, push, or alter upstream state without the user's approval.

## User's system paths

```text
Repository:
~/Nextcloud/Code/BedrockOnLinux

Game data:
~/.local/share/bedrock-on-linux/games/dungeons2/current

Logs:
~/.local/share/bedrock-on-linux/logs/

Crash report:
~/.local/share/bedrock-on-linux/logs/crash.txt

Decrypted executables:
~/.local/share/bedrock-on-linux/logs/decrypted/
```

## Expected output from this session

Give the user:
- The confirmed cause of the null pointer.
- The exact function or code path that should initialize it.
- Evidence for the failure under WineGDK.
- A minimal patch or a precise next diagnostic step.
- Test commands for Linux Mint.
- A clear statement of whether the proposed fix is launcher-side, WineGDK-side, or blocked by the game's protection layer.

Do not repeat the already-solved bootstrap issue unless it is relevant to a regression.
