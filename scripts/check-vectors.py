"""Compare our offline corpus with the precise JSON referenced by RFC 9605."""
import hashlib
import json
from pathlib import Path
import sys
from urllib.request import urlopen

REV = "025d568a506937c901af8e7f0a663f39aeaf67ad"
URL = f"https://raw.githubusercontent.com/sframe-wg/sframe/{REV}/test-vectors/test-vectors.json"
SHA256 = "b8d35efd41749567427cb9ae52d9a7362904154978ff6a5fb20c0258a8ffdec1"
ROOT = Path(__file__).resolve().parents[1] / "vectors"

with urlopen(URL, timeout=20) as response:
    data = response.read()
if hashlib.sha256(data).hexdigest() != SHA256:
    sys.exit("Source hash mismatch")
source = json.loads(data)
# Preserve u64 exactly when also reading these fixtures in JavaScript.
headers = "".join(f'{v["kid"]} {v["ctr"]} {v["encoded"]}\n' for v in source["header"])
gcm = [v for v in source["sframe"] if v["cipher_suite"] in (4, 5)]
for name, body in [("headers.txt", headers), ("gcm.json", json.dumps(gcm, indent=2) + "\n")]:
    path = ROOT / name
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(body.encode())
    if path.read_bytes() != body.encode():
        sys.exit(f"{name} differs from the RFC corpus")
print(f"Verified {len(source['header'])} header vectors and {len(gcm)} GCM vectors at {REV}")
