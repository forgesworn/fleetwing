"""Run three serial native trials and report median quantiles, in nanoseconds."""
import csv
import json
import os
from pathlib import Path
from statistics import median
import subprocess as sp
import sys

os.chdir(Path(__file__).resolve().parents[1])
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
for trial in range(3):
    keys = list(commands)
    for key in keys[trial:] + keys[:trial]:
        print(f"Trial {trial+1} of 3, {key}", flush=True)
        run_env = dict(env, REFERENCE_ONLY="1") if key == "ring" else env
        data = sp.check_output([commands[key]], env=run_env, text=True)
        for row in csv.reader(data.splitlines()):
            if row[0] == "profile":
                header = row
                continue
            if row[0] == "sframe-rs":
                row[0] += "-ring" if key == "ring" else "-rustcrypto"
            rows.setdefault((row[0], int(row[1]), int(row[2])), []).append(list(map(int, row[3:])))
if len(rows) != 48 or any(len(v) != 3 for v in rows.values()):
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
print(Path("target/native.csv").read_text())
