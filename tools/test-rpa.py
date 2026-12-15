#!/usr/bin/env python3
"""Host ASan/UBSan test for freestanding BLE Continuity RPA synthesis and 6-slot extended advertising."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
subprocess.run([sys.executable, root / "tools/prepare-linux.py"], check=True)
out = root / "out/rpa-test"
out.mkdir(parents=True, exist_ok=True)
sources = ["src/qbt_core.c", "tests/rpa_test.c"]
cmd = [
    "clang", "-std=c11", "-O1", "-g",
    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare",
    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
    *["-I" + str(root / d) for d in ["include", "src", "shim", "out/linux"]],
    *[str(root / s) for s in sources],
    "-o", str(out / "rpa"),
]
subprocess.run(cmd, check=True)
res = subprocess.run(
    [str(out / "rpa")],
    text=True, capture_output=True,
    env={**os.environ, "UBSAN_OPTIONS": "halt_on_error=1", "ASAN_OPTIONS": "detect_leaks=0"},
)
if res.returncode != 0:
    sys.stderr.write(res.stdout + res.stderr)
    raise SystemExit(f"FAIL: rpa_test exited with {res.returncode}")
print(res.stdout, end="")
(out / "report.json").write_text(json.dumps({
    "passed": True,
    "hardware_verified": False,
    "sanitizers": ["address", "undefined"],
    "output": res.stdout.strip(),
    "inputs": {s: hashlib.sha256((root / s).read_bytes()).hexdigest() for s in sources},
}, indent=2) + "\n")
