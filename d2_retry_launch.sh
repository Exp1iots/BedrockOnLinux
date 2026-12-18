#!/bin/bash
# Launch Dungeons II repeatedly until the patch lands in the ptr=0 state
# (which reliably reaches the protection's SIP/ACP phase), with the
# D2_NT_ACP byte-patch installed at patch time. Leaves the winning launch
# running and reports its pid.
# Usage: D2_NT_ACP=C0000008 bash d2_retry_launch.sh [logfile-prefix]
cd ~/Nextcloud/Code/BedrockOnLinux || exit 1
PREFIX="${1:-/tmp/d2_ntacp_run}"
for i in $(seq 1 "${D2_ATTEMPTS:-6}"); do
  echo "=== attempt $i ==="
  pkill -9 -f 'd2_comb[o]' 2>/dev/null
  pkill -9 -f 'bedrock-on-linu[x] play' 2>/dev/null
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null)
    cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
    case "$cmd" in
      *lass.exe*) continue ;;   # keep the fake helper alive across attempts
    esac
    case "$exe" in
      *wine*|*umu*|*bwrap*) kill -9 "${p#/proc/}" 2>/dev/null ;;
    esac
    case "$cmd" in
      *bedrock-on-linux\ play*) kill -9 "${p#/proc/}" 2>/dev/null ;;
    esac
  done
  rm -f /dev/shm/wine-*-fsync /dev/shm/wine-*-esync \
        ~/.local/share/bedrock-on-linux/logs/minecraft.log* 2>/dev/null
  sleep 3
  D2_VC=1 D2_IMM_CALL=1 D2_FIX_TEB=1 D2_NODIAG=1 D2_NOWATCH=1 \
  D2_LPCEMU=1 D2_LPCEMU_LOG=/tmp/lpcemu.log LD_PRELOAD="$HOME/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so" WINEDEBUG="${D2_WINEDEBUG:-fixme+err}" \
    python3 d2_combo.py > >(tee "$PREFIX$i.log") 2>&1 &
  LAUNCHER=$!
  # wait for the patch to land, up to 75s; ptr=0 can arrive late
  state=""
  for t in $(seq 1 15); do
    sleep 5
    state=$(grep -m1 'gate state at patch' "$PREFIX$i.log" 2>/dev/null)
    # accept ptr=0 always; with D2_ACCEPT_ANY accept the first non-empty
    # state (ptr may be non-zero when the init's alloc ran post-resume)
    if [ -n "$state" ]; then
      if echo "$state" | grep -q 'ptr=0000000000000000' || [ -n "$D2_ACCEPT_ANY" ]; then
        break
      fi
      state=""
    fi
    [ $t -eq 15 ] && [ -n "$D2_ACCEPT_ANY" ] && state=$(grep -m1 'gate state at patch' "$PREFIX$i.log" 2>/dev/null)
  done
  echo "$state"
  if echo "$state" | grep -q 'ptr=0000000000000000' || \
     { [ -n "$state" ] && [ -n "$D2_ACCEPT_ANY" ]; }; then
    sleep 10
    alive=$(for p in /proc/[0-9]*; do
      exe=$(readlink "$p/exe" 2>/dev/null)
      case "$exe" in *wine-preloader*) echo "${p#/proc/}";; esac
    done | head -1)
    echo "GOOD STATE at attempt $i, game pid=$alive, launcher pid=$LAUNCHER"
    # spawn the fake helper inside the same prefix so the game's process
    # scan can find it (must come after launch: BOL refuses a launch while
    # the prefix already has live processes)
    nohup env WINEPREFIX="$HOME/.local/share/bedrock-on-linux/compatdata/pfx" \
      WINEDEBUG=-all \
      "$HOME/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/bin/wine64" \
      "$HOME/.local/share/bedrock-on-linux/compatdata/pfx/drive_c/lpctest/lsass.exe" \
      /c ping -n 100000 127.0.0.1 >/dev/null 2>&1 &
    echo "lass spawned (pid $!)"
    wait $LAUNCHER
    exit 0
  fi
  kill -9 $LAUNCHER 2>/dev/null
done
echo "no ptr=0 run in 6 attempts"
exit 1
