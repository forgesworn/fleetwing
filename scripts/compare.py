"""Run six serial native trials and report median quantiles, in nanoseconds."""
import csv
import itertools
import platform
from datetime import datetime, timezone
from inputs import fingerprint
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess as sp
import sys

os.chdir(Path(__file__).resolve().parents[1])
inputs = fingerprint()
sp.check_call([sys.executable, "scripts/cisco.py", "--bench"])
sp.check_call(["cargo", "build", "--manifest-path", "benches/ring/Cargo.toml", "--locked",
               "--target-dir", "target", "--release"])
artifacts = sp.check_output(["cargo", "bench", "--locked", "--features", "signed", "--bench", "frames",
                             "--no-run", "--message-format=json"], text=True)
native, = [item["executable"] for item in map(json.loads, artifacts.splitlines())
           if item.get("executable") and item["target"]["name"] == "frames"]
commands = {
    "main": native,
    "ring": "target/release/sframe-ring-comparison",
    "openssl": "target/cisco-bench",
}
env = os.environ.copy()
env.pop("REFERENCE_ONLY", None)
rows = {}
for trial, order in enumerate(itertools.permutations(commands)):
    for key in order:
        print(f"Trial {trial+1} of 6, {key}", flush=True)
        run_env = dict(env, REFERENCE_ONLY="1") if key == "ring" else env
        data = sp.check_output([commands[key]], env=run_env, text=True)
        for row in csv.reader(data.splitlines()):
            if row[0] == "profile":
                header = row
                continue
            if row[0] == "sframe-rs":
                row[0] += "-ring" if key == "ring" else "-rustcrypto"
            rows.setdefault((row[0], int(row[1]), int(row[2])), []).append(list(map(int, row[3:])))
expected = set(itertools.product(
    ["cisco", "copy", "rfc", "rtci", "sframe-rs-ring", "sframe-rs-rustcrypto", "signed"],
    [4, 5], [80, 1200, 16384, 131072]))
if rows.keys() != expected or any(len(v) != 6 for v in rows.values()):
    raise ValueError("Incomplete benchmark")
with open("target/native.csv", "w", newline="") as summary, open("target/trials.csv", "w", newline="") as details:
    out = csv.writer(summary, lineterminator="\n")
    raw = csv.writer(details, lineterminator="\n")
    out.writerow(header)
    raw.writerow(["run", *header])
    for key in sorted(rows, key=lambda k: (k[1], k[2], k[0])):
        out.writerow([*key, *map(median, zip(*rows[key]))])
        for i, trial in enumerate(rows[key], 1):
            raw.writerow([i, *key, *trial])
if inputs != fingerprint():
    raise ValueError("Benchmark inputs changed during measurement")

def first(*cmd):
    return sp.check_output(cmd, text=True).splitlines()[0]

darwin = platform.system() == "Darwin"
sysctl = shutil.which("sysctl") or "/usr/sbin/sysctl"
cpu = (first(sysctl, "-n", "machdep.cpu.brand_string") if darwin else
       next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
             if s.startswith("model name")), platform.machine()))
info = {
    "utc": datetime.now(timezone.utc).isoformat(), "os": platform.platform(),
    "cpu": cpu, "rust": first("rustc", "-V"), "cxx": first(os.getenv("CXX", "c++"), "--version"),
    "openssl": first("openssl", "version"), "inputs_sha256": inputs,
    "warmups": 500, "pairs": 5000, "trials": 6,
}
Path("target/environment.json").write_text(json.dumps(info, indent=2) + "\n")
print(Path("target/native.csv").read_text())
