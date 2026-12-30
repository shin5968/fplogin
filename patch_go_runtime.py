#!/usr/bin/env python3
"""Remove CNTFRQ_EL0/CNTVCT_EL0 reads from Go's runtime procyieldAsm.

The XCover 5 iOS 16.5 guest may trap EL0 reads of the generic timer registers
with SIGILL (tools/xc5_cpu_check.py treats them as unavailable). Go's arm64
runtime procyield() reads both inside spin locks, so replace the body of
runtime.procyieldAsm with an ISB hint and return.

usage: patch_go_runtime.py GOROOT/src/runtime/asm_arm64.s
"""
import re
import sys
from pathlib import Path

NOTE = "xcover5: procyieldAsm without CNTFRQ_EL0/CNTVCT_EL0"


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    path = Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    if NOTE in text:
        print(f"patch_go_runtime: already patched: {path}")
        return 0
    pattern = re.compile(
        r"TEXT runtime[^\n]*procyieldAsm\(SB\),NOSPLIT,\$0-0.*?\n\tRET\n", re.S
    )
    match = pattern.search(text)
    if not match:
        raise SystemExit(f"patch_go_runtime: procyieldAsm body not found in {path}")
    replacement = (
        "TEXT runtime\u00b7procyieldAsm(SB),NOSPLIT,$0-0\n"
        f"\t// {NOTE}\n"
        "\tISB\t$15\n"
        "\tRET\n"
    )
    path.write_text(
        text[: match.start()] + replacement + text[match.end() :], encoding="utf-8"
    )
    print(f"patch_go_runtime: patched {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
