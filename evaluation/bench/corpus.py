"""Shared development-corpus manifest, scoring, and timing helpers for evaluation/bench."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
R410_DIR = ROOT / "target" / "r410"
CONTROLS_DIR = R410_DIR / "controls"
BASELINES_DIR = HERE / "baselines"
HISTORY_DIR = HERE / "history"
REPORT_PATH = HERE / "report.html"

MAC_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size", re.MULTILINE)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_nm_bsd(path: Path) -> dict[int, tuple[int, str]]:
    """Parse GNU `nm -nS --defined-only` output into {va: (size, name)} for text functions."""
    symbols: dict[int, tuple[int, str]] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) == 4 and fields[2] in ("t", "T"):
            size = int(fields[1], 16)
            if size > 0:
                symbols[int(fields[0], 16)] = (size, fields[3])
    return symbols


def parse_nm_posix(path: Path) -> dict[str, tuple[int, int]]:
    """Parse POSIX `nm -P` output (`name T hex_va hex_size`) into {name: (va, size)}."""
    symbols: dict[str, tuple[int, int]] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[1] == "T":
            symbols[fields[0]] = (int(fields[2], 16), int(fields[3], 16))
    return symbols


def select_r410(symbols: dict[int, tuple[int, str]]) -> list[int]:
    """Deterministic 32-function selection matching evaluation/r410/measure.py."""
    first = sorted(symbols, key=lambda x: (symbols[x][0], x))[:16]
    rest = sorted(
        symbols.keys() - set(first),
        key=lambda x: (hashlib.sha256(str(x).encode()).digest(), x),
    )
    return first + rest[:16]


def score_discovery(found_vas: set[int], ref_symbols: dict[int, tuple[int, str]]) -> dict:
    """Compute exact recall, precision, misses, spurious in-body starts, and extra stubs."""
    ref_keys = set(ref_symbols.keys())
    matches = found_vas & ref_keys
    misses = ref_keys - found_vas
    extras = found_vas - ref_keys
    spurious = sorted(
        x for x in extras if any(a < x < a + size for a, (size, _) in ref_symbols.items())
    )
    unknown = sorted(extras - set(spurious))
    ref_count = len(ref_keys)
    found_count = len(found_vas)
    match_count = len(matches)
    non_stub_denom = match_count + len(spurious)
    return {
        "reference": ref_count,
        "found": found_count,
        "matches": match_count,
        "misses": len(misses),
        "spurious": len(spurious),
        "unknown_stubs": len(unknown),
        "recall_pct": round(100.0 * match_count / ref_count, 2) if ref_count else 0.0,
        "precision_non_stub_pct": (
            round(100.0 * match_count / non_stub_denom, 2) if non_stub_denom else 0.0
        ),
        "precision_all_pct": (
            round(100.0 * match_count / found_count, 2) if found_count else 0.0
        ),
        "missed_sample": [
            {"va": hex(va), "name": ref_symbols[va][1], "size": ref_symbols[va][0]}
            for va in sorted(misses)[:20]
        ],
        "spurious_sample": [hex(va) for va in spurious[:20]],
    }


def load_real_targets() -> dict[str, dict]:
    """Load lua and minigzip binaries, reference symbol tables, and 32 selected targets each."""
    paired_path = R410_DIR / "paired_r417_r418.json"
    paired = json.loads(paired_path.read_text(encoding="utf-8")) if paired_path.exists() else None
    result: dict[str, dict] = {}
    for name in ("lua", "minigzip"):
        binary = R410_DIR / name
        nm_path = R410_DIR / f"{name}.nm"
        if not binary.exists() or not nm_path.exists():
            raise FileNotFoundError(
                f"Missing cached development corpus file: {binary} or {nm_path}. "
                "Build target/r410 first."
            )
        refs = parse_nm_bsd(nm_path)
        if paired is not None and name in paired.get("r418", {}):
            selected = [
                {
                    "id": f"{name}:{row['start']}",
                    "corpus": name,
                    "va": int(row["start"], 16),
                    "va_hex": row["start"],
                    "name": row["name"],
                    "size": row.get("size", refs.get(int(row["start"], 16), (0, ""))[0]),
                }
                for row in paired["r418"][name]["rows"]
            ]
        else:
            selected = [
                {
                    "id": f"{name}:{hex(va)}",
                    "corpus": name,
                    "va": va,
                    "va_hex": hex(va),
                    "name": refs[va][1],
                    "size": refs[va][0],
                }
                for va in select_r410(refs)
            ]
        result[name] = {
            "name": name,
            "binary": binary,
            "sha256": sha256_file(binary),
            "size_bytes": binary.stat().st_size,
            "is_et_dyn": False,
            "references": refs,
            "selected": selected,
        }
    return result


def load_control_oracles() -> dict[str, tuple[dict, tuple]]:
    """Load R4.8 and R4.9 ground-truth oracles and vectors without executing binaries."""
    r48_spec = importlib.util.spec_from_file_location(
        "bench_r48_oracle", ROOT / "evaluation" / "r48" / "oracle.py"
    )
    r48_mod = importlib.util.module_from_spec(r48_spec)
    assert r48_spec and r48_spec.loader
    r48_spec.loader.exec_module(r48_mod)

    r49_dir = str(ROOT / "evaluation" / "r49")
    if r49_dir not in sys.path:
        sys.path.insert(0, r49_dir)
    import oracle as r49_oracle  # type: ignore
    import vectors as r49_vectors  # type: ignore

    return {
        "r48": (r48_mod.CASES, r48_mod.VECTORS),
        "r49": (r49_oracle.CASES, r49_vectors.VECTORS),
    }


def load_control_targets() -> list[dict]:
    """Load the 8 cached Linux x86-64 GCC/G++ shared-object control artifacts (32 functions)."""
    specs = [
        ("r48", "C", 1, "r48_C_O1.so"),
        ("r48", "C", 2, "r48_C_O2.so"),
        ("r48", "C++", 1, "r48_Cpp_O1.so"),
        ("r48", "C++", 2, "r48_Cpp_O2.so"),
        ("r49", "C", 1, "r49_C_O1.so"),
        ("r49", "C", 2, "r49_C_O2.so"),
        ("r49", "C++", 1, "r49_Cpp_O1.so"),
        ("r49", "C++", 2, "r49_Cpp_O2.so"),
    ]
    artifacts = []
    for suite, family, opt, filename in specs:
        so_path = CONTROLS_DIR / filename
        nm_path = CONTROLS_DIR / f"{filename}.nm"
        if not so_path.exists() or not nm_path.exists():
            raise FileNotFoundError(f"Missing cached control artifact: {so_path}")
        syms = parse_nm_posix(nm_path)
        functions = []
        for fn_name, (va, size) in sorted(syms.items(), key=lambda kv: kv[1][0]):
            functions.append(
                {
                    "id": f"ctrl:{suite}_{family}_O{opt}:{fn_name}",
                    "corpus": "controls",
                    "suite": suite,
                    "family": family,
                    "opt": f"O{opt}",
                    "artifact_name": filename,
                    "va": va,
                    "va_hex": hex(va),
                    "name": fn_name,
                    "display_name": f"{fn_name} ({suite.upper()} {family} -O{opt})",
                    "size": size,
                }
            )
        artifacts.append(
            {
                "suite": suite,
                "family": family,
                "opt": opt,
                "artifact_name": filename,
                "binary": so_path,
                "sha256": sha256_file(so_path),
                "size_bytes": so_path.stat().st_size,
                "is_et_dyn": True,
                "functions": functions,
            }
        )
    return artifacts


def run_timed(
    cmd: list[str],
    *,
    timeout: int = 120,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> dict:
    """Run a subprocess measuring wall-clock ms and peak RSS in MiB (macOS & Linux)."""
    is_mac = platform.system() == "Darwin"
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    start = time.perf_counter()
    if is_mac:
        wrapped = ["/usr/bin/time", "-l", *cmd]
        try:
            proc = subprocess.run(
                wrapped,
                cwd=cwd or ROOT,
                env=full_env,
                capture_output=True,
                timeout=timeout,
                text=True,
            )
        except subprocess.TimeoutExpired:
            return {
                "stdout": "",
                "stderr": "timeout",
                "returncode": -1,
                "wall_ms": round((time.perf_counter() - start) * 1000.0, 2),
                "peak_rss_mib": None,
                "timeout": True,
            }
        wall_ms = round((time.perf_counter() - start) * 1000.0, 2)
        m = MAC_RSS_RE.search(proc.stderr)
        rss_mib = round(int(m.group(1)) / (1024.0 * 1024.0), 2) if m else None
        return {
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "returncode": proc.returncode,
            "wall_ms": wall_ms,
            "peak_rss_mib": rss_mib,
            "timeout": False,
        }
    else:
        with tempfile.NamedTemporaryFile() as rss_file:
            wrapped = ["/usr/bin/time", "-o", rss_file.name, "-f", "%M", *cmd]
            try:
                proc = subprocess.run(
                    wrapped,
                    cwd=cwd or ROOT,
                    env=full_env,
                    capture_output=True,
                    timeout=timeout,
                    text=True,
                )
            except subprocess.TimeoutExpired:
                return {
                    "stdout": "",
                    "stderr": "timeout",
                    "returncode": -1,
                    "wall_ms": round((time.perf_counter() - start) * 1000.0, 2),
                    "peak_rss_mib": None,
                    "timeout": True,
                }
            wall_ms = round((time.perf_counter() - start) * 1000.0, 2)
            rss_text = Path(rss_file.name).read_text(encoding="utf-8", errors="replace").strip()
            rss_kib = int(rss_text.splitlines()[-1]) if rss_text else 0
            rss_mib = round(rss_kib / 1024.0, 2) if rss_kib else None
            return {
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "returncode": proc.returncode,
                "wall_ms": wall_ms,
                "peak_rss_mib": rss_mib,
                "timeout": False,
            }


def host_metadata() -> dict:
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "arch": platform.machine(),
        "python": platform.python_version(),
    }


def git_short_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except Exception:
        return "unknown"
