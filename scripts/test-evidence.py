"""Damage independent copies to make sure the evidence checks fail closed."""
from pathlib import Path
from shutil import copy
from tempfile import TemporaryDirectory
from evidence import verify

source = Path("docs/results")
with TemporaryDirectory() as temp:
    base = Path(temp)
    for name in ["native.csv", "trials.csv", "environment.json"]:
        copy(source / name, base)
    verify(base)
    for name, change in [
        ("trials.csv", lambda s: s[:s.rindex("\n", 0, -1) + 1]),
        ("trials.csv", lambda s: s + s.splitlines()[1] + "\n"),
        ("native.csv", lambda s: s.replace("cisco,4,80,", "cisco,4,80,1", 1)),
        ("environment.json", lambda s: s.replace("src/lib.rs", "different.rs")),
    ]:
        (base / name).write_text(change((source / name).read_text()))
        try:
            verify(base)
        except ValueError:
            pass
        else:
            raise RuntimeError(f"accepted altered {name}")
        copy(source / name, base)
print("Rejected missing and duplicate trials, changed timing and mismatched source")
