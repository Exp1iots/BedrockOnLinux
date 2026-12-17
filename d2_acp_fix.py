"""Kill the Dungeons II AcceptConnectPort spin.

Sequence observed under WINEDEBUG=trace+virtual,trace+sync,trace+process:

  NtAllocateVirtualMemory(-1, nil, 0x1000, 0x3000, 4)  -> SUCCESS (dispatch page)
  fixme:process:NtSetInformationProcess (0x8,0x00000000,0x7fff00003000,4) stub
  fixme:sync:NtAcceptConnectPort ((nil),0,0x7ffffe0ff590,7,0x7fff00003000,4),stub!
  fixme:sync:NtAcceptConnectPort (0x1,0,0x7ffffe0ff650,0,0x7fff00003000,4),stub!
  ...second form repeats ~2.3M/sec forever (the "AcceptConnectPort spin")

Wine's NtAcceptConnectPort is a stub returning STATUS_NOT_IMPLEMENTED.
The protection's second loop builds a synthetic LPC accept-request
message on its own stack (0x7ffffe0ff650, buffer is 0x60 bytes) and
passes 0x7fff00003000 as the ListenParams/accept-id block (len 4).
Under Windows the accept succeeds, so init proceeds; under Wine it
never does and the protection retries forever.

This tool (env-gated, run by d2_combo after launch) finds the spin by
watching the wine log for repeated NtAcceptConnectPort fixmes, reads
the live message buffer from the game's stack, and:

  dump mode (default):  print the synthetic message bytes and, if the
                        buffer starts with an E9 jmp, the jump target
                        and the bytes there (the loop's check code).
  patch mode (D2_ACP_PATCH=1): overwrite the jump target with
                        `xor eax,eax; ret` so the embedded check sees
                        STATUS_SUCCESS and the loop exits.

The game is frozen (ptrace attach all threads) for every access.
"""

import os
import struct
import sys
import time

import d2_syscall_gate as gate

MSG_ADDR = 0x7FFFFE0FF650   # second-loop synthetic message buffer
MSG_LEN = 0x60


def read_stack_msg(fh):
    try:
        fh.seek(MSG_ADDR)
        return fh.read(MSG_LEN)
    except OSError as exc:
        print("acp_fix: cannot read message buffer: %s" % exc)
        return None


def describe(data, fh=None):
    if data is None:
        return
    print("acp_fix: message buffer @0x%x (0x%x bytes):" % (MSG_ADDR, MSG_LEN))
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        print("  +0x%02x  %s  %s"
              % (off, chunk.hex(" "),
                 "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)))
    if data[0] == 0xE9:
        rel = struct.unpack_from("<i", data, 1)[0]
        target = MSG_ADDR + 5 + rel
        print("acp_fix: entry = jmp 0x%x" % target)
        if fh is not None:
            try:
                fh.seek(target)
                code = fh.read(48)
                for off in range(0, len(code), 16):
                    print("  code+0x%02x  %s"
                          % (off, code[off:off + 16].hex(" ")))
            except Exception as exc:
                print("acp_fix: cannot read jmp target: %s" % exc)


def find_log_spin():
    """Best-effort: confirm the ACP fixme loop is live by checking that
    the wine log is growing fast (caller passes the log path)."""
    path = os.environ.get("D2_LOG", "")
    if not path or not os.path.exists(path):
        return True
    s1 = os.path.getsize(path)
    time.sleep(1.0)
    s2 = os.path.getsize(path)
    rate = (s2 - s1) / 1e6
    print("acp_fix: log growth %.1f MB/s (spin confirmed if high)" % rate)
    return rate > 0.5


def patch_entry(fh):
    data = read_stack_msg(fh)
    if data is None:
        return False
    describe(data, fh)
    if data[0] != 0xE9:
        print("acp_fix: entry is not an E9 jmp; not patching")
        return False
    rel = struct.unpack_from("<i", data, 1)[0]
    target = MSG_ADDR + 5 + rel
    stub = b"\x31\xC0\xC3"  # xor eax,eax; ret
    fh.seek(target)
    old = fh.read(3)
    fh.seek(target)
    fh.write(stub)
    fh.seek(target)
    if fh.read(3) != stub:
        print("acp_fix: patch at 0x%x did not stick" % target)
        return False
    print("acp_fix: patched 0x%x: %s -> xor eax,eax; ret"
          % (target, old.hex()))
    return True


def main():
    pid = int(sys.argv[1]) if len(sys.argv) > 1 else None
    if pid is None:
        print("usage: d2_acp_fix.py <game pid>")
        return 1
    find_log_spin()
    try:
        detached = gate.stop_process(pid)
    except Exception as exc:
        print("acp_fix: stop failed: %s" % exc)
        return 1
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            if os.environ.get("D2_ACP_PATCH"):
                patch_entry(fh)
            else:
                data = read_stack_msg(fh)
                describe(data, fh)
    finally:
        gate.resume(detached)
    return 0


if __name__ == "__main__":
    sys.exit(main())
