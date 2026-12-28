#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise stylus discovery through the H4 receive path on the host."""
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
out = root / "out/ble-adv-test"
out.mkdir(parents=True, exist_ok=True)
exe = out / "ble-adv"
subprocess.run([
    "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
    "-Iinclude", "-Isrc", "tests/ble_adv_fixup_test.c", "src/qbt_core.c",
    "-o", str(exe),
], cwd=root, check=True)
subprocess.run([exe], check=True)
