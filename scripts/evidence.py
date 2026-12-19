"""Verify recorded or freshly produced measurements without a Rust toolchain."""
import argparse
import csv
import itertools
import json
import os
from pathlib import Path
from statistics import median
from inputs import fingerprint

PEERS = ["cisco", "rtci", "sframe-rs-ring", "sframe-rs-rustcrypto"]
PROFILES = ["rfc", "copy", *PEERS, "signed"]
SIZES = [80, 1200, 16384, 131072]
SUITES = [4, 5]
COLUMNS = ["profile", "suite", "bytes"] + [
    f"{leg}_p{p}_ns" for leg in ("seal", "open") for p in (50, 95, 99)]
EXPECTED = set(itertools.product(PROFILES, SUITES, SIZES))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(path, detailed):
    data = {}
    with path.open(newline="") as stream:
        rows = csv.reader(stream)
        require(next(rows) == (["run"] if detailed else []) + COLUMNS, "column names")
        for row in rows:
            run = int(row.pop(0)) if detailed else 0
            label, suite, size, *values = row
            case = (label, int(suite), int(size))
            require(case in EXPECTED and (case, run) not in data, f"unexpected or duplicate {case}")
            ns = list(map(int if detailed else float, values))
            require(len(ns) == 6 and 0 < ns[0] <= ns[1] <= ns[2] < 1e12
                    and 0 < ns[3] <= ns[4] <= ns[5] < 1e12, f"invalid timing {case}")
            data[case, run] = ns
    runs = range(1, 7) if detailed else [0]
    require(data.keys() == set(itertools.product(EXPECTED, runs)), "missing or extra trial")
    return data


def verify(folder, check_source=True):
    env = json.loads((folder / "environment.json").read_text())
    if check_source:
        require(env["inputs_sha256"] == fingerprint(), "source does not match measurements")
    else:
        hashes = env.get("inputs_sha256")
        require(
            isinstance(hashes, dict)
            and hashes.keys() == fingerprint().keys()
            and all(isinstance(v, str) and len(v) == 64 for v in hashes.values()),
            "invalid archived source hashes",
        )
    require((env["trials"], env["pairs"], env["warmups"]) == (6, 5000, 500), "sampling")
    trials = read(folder / "trials.csv", True)
    summary = read(folder / "native.csv", False)
    data = {}
    for case in EXPECTED:
        values = [median(samples) for samples in zip(*(trials[case, i] for i in range(1, 7)))]
        require(values == summary[case, 0], f"summary differs for {case}")
        data[case] = values
    return data


def ranking(data):
    lines = ["| Fleetwing path | Percentile | Faster | Tied | Slower |",
             "|---|---|---:|---:|---:|"]
    for profile in ("rfc", "copy"):
        for col, percentile in enumerate((50, 95, 99)):
            diff = [data[profile, suite, n][i] - min(data[p, suite, n][i] for p in PEERS)
                    for suite, n, i in itertools.product(SUITES, SIZES, (col, col+3))]
            lines.append(f"| {profile} | p{percentile} | {sum(d < 0 for d in diff)} | "
                         f"{diff.count(0)} | {sum(d > 0 for d in diff)} |")
    return "\n".join(lines)


def render(data):
    lines = [ranking(data)]
    for suite in SUITES:
        lines.extend(["", f"### AES-{128 if suite == 4 else 256}-GCM", "",
                      "| Median µs, seal / open | 80 B | 1,200 B | 16 KiB | 128 KiB |",
                      "|---|---:|---:|---:|---:|"])
        for p in PROFILES:
            pairs = [data[p, suite, n] for n in SIZES]
            cells = [f"{v[0]/1000:.4f} / {v[3]/1000:.4f}" for v in pairs]
            lines.append(f"| {p} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def browser(folder, legacy=False):
    report = json.loads((folder / "browser.json").read_text())
    require(report["crossOriginIsolated"] and report["quantiles"] == [50, 95, 99, 100],
            "unexpected browser measurement")
    rows = report["results"]
    backends = ["wasm", "webcrypto"] if legacy else ["wasm", "hybrid", "webcrypto"]
    expected = list(itertools.product(backends, [False, True]))
    require([(r["backend"], r["signed"]) for r in rows] == expected, "missing browser case")
    labels = {
        "wasm": "Wasm",
        "hybrid": "Wasm + Web Crypto",
        "webcrypto": "Web Crypto fixture",
    }
    lines = [f'Chromium {report["chromium"]}', "",
             "| Mode | Seal p95 | One open p95 | All ten p95 | All ten p99 | Maximum | Late / 600 |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for row in rows:
        require((row["frames"], row["viewers"], row["receipts"]) == (600, 10, 6000), "delivery")
        for key in ["seal_ms", "open_ms", "all_receipts_ms"]:
            times = row[key]
            require(len(times) == 4 and times == sorted(times) and min(times) >= 0, "quantiles")
        late = row["missed_schedule_deadline"]
        require(0 <= late <= 600, "late frames")
        name = labels[row["backend"]]
        mode = "signed" if row["signed"] else "standard"
        values = [row["seal_ms"][1], row["open_ms"][1], *row["all_receipts_ms"][1:]]
        lines.append(f"| {name} {mode} | " + " | ".join(f"{v:.3f}" for v in values) + f" | {late} |")
    return "\n".join(lines)


if __name__ == "__main__":
    os.chdir(Path(__file__).resolve().parents[1])
    parser = argparse.ArgumentParser()
    parser.add_argument("--fresh", action="store_true", help="read target/ and print fresh results")
    parser.add_argument("--write", action="store_true", help="update tables from the committed CSVs")
    args = parser.parse_args()
    table = render(verify(Path("target" if args.fresh else "docs/results")))
    print(table)
    if not args.fresh:
        path = Path("docs/performance.md")
        linux = ranking(verify(Path("docs/results/linux"), check_source=False))
        verify(Path("docs/results/m1"))
        browser(Path("docs/results/m1"), legacy=True)
        for marker, body in [("results", table), ("linux", linux),
                             ("browser", browser(Path("docs/results")))]:
            start, end = f"<!-- {marker} -->", f"<!-- /{marker} -->"
            before, rest = path.read_text().split(start)
            current, after = rest.split(end)
            if args.write:
                path.write_text(before + start + "\n" + body + "\n" + end + after)
            else:
                require(current == "\n" + body + "\n", "outdated performance table")
