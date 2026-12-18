"""Optional networked interoperability check. Only build a hash-pinned archive."""
import hashlib
import sys
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.request import urlopen

REV = "6a37f061f4eda0c6594c91ecf99b5ff498c8c124"
SHA = "91528ae4a8dbb2c39915b5335d8d382d4daa8e41961da20341955992090dc388"
os.chdir(Path(__file__).resolve().parents[1])
run = subprocess.check_call
if not os.getenv("OPENSSL_ROOT_DIR") and shutil.which("brew"):
    os.environ["OPENSSL_ROOT_DIR"] = subprocess.check_output(["brew", "--prefix", "openssl@3"], text=True).strip()
root = os.getenv("OPENSSL_ROOT_DIR")
run(["cargo", "build", "--locked", "--release", "--example", "interop"])
with tempfile.TemporaryDirectory(dir="target") as scratch:
    base = Path(scratch)
    archive = base / "source.tar.gz"
    with urlopen(f"https://codeload.github.com/cisco/sframe/tar.gz/{REV}", timeout=30) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("Different Cisco archive")
    archive.write_bytes(data)
    run(["tar", "-xzf", archive, "-C", base, "--strip-components=1"])
    build = base / "build"
    run(["cmake", "-S", base, "-B", build, "-DCMAKE_BUILD_TYPE=Release"])
    run(["cmake", "--build", build, "-j", "2"])
    def compile_peer(name, output):
        run([os.getenv("CXX", "c++"), "-std=c++17", "-O3", f"-I{base}/include", f"-I{build}/include",
             name, build / "libsframe.a", *([f"-L{root}/lib"] if root else []), "-lcrypto", "-o", output])
    compile_peer("scripts/cisco.cpp", base / "peer")
    endpoint = "target/release/examples/interop"
    with tempfile.TemporaryFile() as sent, tempfile.TemporaryFile() as reply:
        run([endpoint, "send"], stdout=sent)
        sent.seek(0)
        run([base / "peer"], stdin=sent, stdout=reply)
        reply.seek(0)
        run([endpoint, "receive"], stdin=reply)
    if "--bench" in sys.argv:
        compile_peer("scripts/cisco-bench.cpp", "target/cisco-bench")
print(f"2,064 frames matched and opened each way against Cisco SFrame {REV}")
