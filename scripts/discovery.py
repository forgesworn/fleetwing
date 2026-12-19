"""Keep machine-facing navigation, corpus and relative documentation links current."""
import json
import os
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[1]
os.chdir(root)
base = "https://raw.githubusercontent.com/forgesworn/fleetwing/main/"
pages = {
    "README.md": "Rust quick start, Wasm workers, dependencies and limits",
    "SPEC.md": "RFC 9605 wire format, key and replay state, negotiation",
    "docs/signed-v1.md": "Fleetwing Signed Frames draft 1 and threat model",
    "SECURITY.md": "Trust assumptions and private vulnerability reporting",
    "docs/testing.md": "Conformance, interoperability and independent reproduction",
    "vectors/README.md": "RFC and independent signed test data",
    "docs/performance.md": "M4 Max timing, Linux comparison and browser trial",
    "AGENTS.md": "Contribution and automation guidance",
}
intro = """# Fleetwing by ForgeSworn

> MIT-licensed Rust and WebAssembly media frame encryption by TheCryptoDonkey.
> Standard RFC 9605 SFrame supports AES-GCM suites 4 and 5. Fleetwing Signed Frames
> adds per-frame Ed25519 origin checks under an authenticated grant.

Experimental. Import forgesworn_sframe from a reviewed source checkout.
Keep a single sender per fresh key, preserve receiver state and never downgrade.
Key exchange, call admission, codecs and transport belong to the application.
No independent security audit or global speed ranking is claimed.

## Documentation

"""
index = intro
full = ""
for name, description in pages.items():
    path = Path(name)
    text = path.read_text()
    title = text.splitlines()[0].removeprefix("# ")
    index += f"- [{title}]({base}{name}) — {description}\n"

    def expand(match):
        href = match[1]
        if href.startswith(("https://", "#")):
            return match[0]
        local = (path.parent / href.split("#")[0]).resolve()
        if not local.is_file() or not local.is_relative_to(root):
            raise ValueError(f"{path}: missing {href}")
        return "](" + base + str(local.relative_to(root)) + ")"

    full += "\n---\n\n" + re.sub(r"\]\(([^)]+)\)", expand, text)
index += f"\n## Complete documentation\n\n- [Single text file]({base}llms-full.txt)\n"
meta = json.loads(Path("context7.json").read_text())
if meta["projectTitle"] != "Fleetwing by ForgeSworn" or not meta["rules"]:
    raise ValueError("missing Context7 guidance")
for name, output in [("llms.txt", index), ("llms-full.txt", index + full)]:
    if sys.argv[1:] == ["--write"]:
        Path(name).write_text(output)
    if Path(name).read_text() != output:
        raise SystemExit(f"Stale {name}. Run python3 scripts/discovery.py --write")
print("Checked documentation links and generated AI guides")
