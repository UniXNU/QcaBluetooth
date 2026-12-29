#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host ASan/UBSan test for the opt-in LE Remote Connection Parameter Request (0x3E/0x06) interval floor."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
out = root / "out/le-conn-param-test"
out.mkdir(parents=True, exist_ok=True)
sources = ["src/qbt_core.c", "tests/le_conn_param_test.c"]
cmd = [
    "clang", "-std=c11", "-O1", "-g",
    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare",
    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
    *["-I" + str(root / d) for d in ["include", "src"]],
    *[str(root / s) for s in sources],
    "-o", str(out / "le-conn-param"),
]
subprocess.run(cmd, check=True)
res = subprocess.run(
    [str(out / "le-conn-param")],
    text=True, capture_output=True,
    env={**os.environ, "UBSAN_OPTIONS": "halt_on_error=1", "ASAN_OPTIONS": "detect_leaks=0"},
)
if res.returncode != 0 or res.stderr:
    sys.stderr.write(res.stdout + res.stderr)
    raise SystemExit(f"FAIL: le_conn_param_test exited with {res.returncode}")
print(res.stdout, end="")
(out / "report.json").write_text(json.dumps({
    "passed": True,
    "hardware_verified": False,
    "sanitizers": ["address", "undefined"],
    "output": res.stdout.strip(),
    "inputs": {s: hashlib.sha256((root / s).read_bytes()).hexdigest() for s in sources},
}, indent=2) + "\n")
