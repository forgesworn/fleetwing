"""Fingerprint only the implementation and native comparison inputs."""
from hashlib import sha256
from pathlib import Path


def fingerprint():
    paths = [*Path("src").glob("*.rs"), *map(Path, (
        "Cargo.toml", "Cargo.lock", "benches/frames.rs",
        "benches/ring/Cargo.toml", "benches/ring/Cargo.lock",
        "scripts/cisco-bench.cpp", "scripts/cisco.cpp", "scripts/cisco.py",
        "examples/interop.rs", "scripts/compare.py", "scripts/inputs.py"))]
    return {str(p): sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}
