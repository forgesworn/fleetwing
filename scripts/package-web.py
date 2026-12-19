"""Build and test the web module, then pack its files and dependency notices."""
from gzip import GzipFile
from io import BytesIO
import json
import os
from pathlib import Path
from subprocess import check_output, run
import tarfile
import tomllib

os.chdir(Path(__file__).resolve().parents[1])
target = "wasm32-unknown-unknown"
version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
name = f"fleetwing-web-{version}"
env = dict(os.environ)
env["RUSTFLAGS"] = (f"--remap-path-prefix={Path.cwd()}=/fleetwing "
                    f"--remap-path-prefix={Path.home()}=/build")
run(["scripts/web.sh"], env=env, check=True)

flags = ["--locked", "--features", "signed"]
metadata = json.loads(check_output(["cargo", "metadata", "--format-version", "1",
                                    "--filter-platform", target, *flags]))
tree = check_output(["cargo", "tree", "--target", target, *flags, "-e", "normal,build",
                     "--prefix", "none", "--no-dedupe", "--format", "{p}"], text=True)
names = {(line.split()[0], line.split()[1][1:]) for line in tree.splitlines()}
names.remove(("forgesworn-sframe", version))
files = {path: Path(path).read_bytes() for path in
         ("LICENSE", "README.md", "SECURITY.md", "SPEC.md", "docs/signed-v1.md")}
for suffix in (".js", ".d.ts", "_bg.wasm", "_bg.wasm.d.ts"):
    path = Path("target/web/forgesworn_sframe" + suffix)
    files[path.name] = path.read_bytes()
for name_extra in ("subtle.js", "subtle.d.ts"):
    path = Path("target/web") / name_extra
    files[path.name] = path.read_bytes()
notices = []
for pkg in metadata["packages"]:
    item = (pkg["name"], pkg["version"])
    if item not in names:
        continue
    names.remove(item)
    directory = Path(pkg["manifest_path"]).parent
    title = "-".join(item)
    texts = [p for p in directory.iterdir()
             if p.is_file() and p.name.startswith(("LICENSE", "COPYING", "NOTICE"))]
    if not texts:
        raise ValueError(f"Missing licence for {title}")
    notices.append(f"{title}  {pkg['license']}  https://crates.io/crates/{item[0]}/{item[1]}")
    for path in texts:
        files[f"licences/{title}/{path.name}"] = path.read_bytes()
if names:
    raise ValueError(f"Incomplete licence inventory {names}")
files["THIRD_PARTY_NOTICES.txt"] = ("Build and runtime dependencies\n\n" +
                                    "\n".join(sorted(notices)) + "\n").encode()
output = Path(f"target/{name}.tar.gz")
with output.open("wb") as raw, GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
    with tarfile.open(fileobj=gz, mode="w") as archive:
        for path, data in sorted(files.items()):
            if bytes(Path.home()) in data or bytes(Path.cwd()) in data:
                raise ValueError(f"Local path in {path}")
            info = tarfile.TarInfo(f"{name}/{path}")
            info.size = len(data)
            archive.addfile(info, BytesIO(data))
print(output, len(notices), "dependency notices")
