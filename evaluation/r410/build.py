"""Build pinned measurement inputs in target/r410 using Python 3.12+ and GCC."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tarfile

ROOT = Path("target/r410").resolve()
PACKAGES = {
    "lua-5.4.7": "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30",
    "zlib-1.3.1": "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(package, digest):
    archive = ROOT / (package + ".tar.gz")
    if sha(archive) != digest:
        raise ValueError(archive)
    with tempfile.TemporaryDirectory(prefix="revium-r410-") as temp:
        return compile_image(package, digest, archive, Path(temp))


def compile_image(package, digest, archive, dest):
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")
    lua = package.startswith("lua")
    name = "lua" if lua else "minigzip"
    src = dest / package / ("src" if lua else ".")
    files = sorted(p.name for p in src.glob("*.c") if p.name != "luac.c")
    flags = [] if lua else ["-I.", "-DHAVE_UNISTD_H", "test/minigzip.c"]
    args = ["gcc", "-O2", "-g", "-fasynchronous-unwind-tables", "-fno-pie",
            "-no-pie", "-fno-ident", f"-ffile-prefix-map={src}=.", *flags,
            *files, "-lm", "-o", name]
    subprocess.run(args, cwd=src, check=True)
    full = ROOT / (name + ".debug")
    (src / name).rename(full)
    subprocess.run(["strip", "--strip-all", "-o", ROOT / name, full], check=True)
    return dict(package=package, source=digest, flags=[s.replace(str(src), "$SRC") for s in args],
                debug=sha(full), stripped=sha(ROOT / name))


if __name__ == "__main__":
    print(json.dumps(dict(tools=[subprocess.check_output([t, "--version"], text=True)
                                 .splitlines()[0] for t in ("gcc", "ld", "strip", "nm")],
                          builds=[build(k, v) for k, v in PACKAGES.items()]), indent=2))
