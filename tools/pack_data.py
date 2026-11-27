"""Pack run trajectories and run-page PDFs into the data archive.

    python tools/pack_data.py --runs runs_* ab_runs/* --pages labels/*.pdf --out bluesec-agent-data.zip

Layout of the archive (``download_data.py`` unpacks it into ``data/``)::

    runs/<run name>/<task id>.json   one folder per agent run (zips are unpacked)
    run_pages/<name>.pdf             closed-arena run pages printed to PDF (quality per task)
"""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

from tool_args import expand


def _add_run(zf: zipfile.ZipFile, src: Path, name: str) -> int:
    count = 0
    if src.is_dir():
        for file in sorted(src.rglob("*.json")):
            if "in_progress" in file.parts:
                continue
            zf.write(file, f"runs/{name}/{file.relative_to(src).as_posix()}")
            count += 1
    elif src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src) as inner:
            for item in inner.namelist():
                norm = item.replace("\\", "/")
                if norm.endswith(".json") and "/in_progress/" not in norm:
                    zf.writestr(f"runs/{name}/{norm.lstrip('/')}", inner.read(item))
                    count += 1
    return count


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", nargs="+", default=[], help="run folders or run zips (globs allowed)")
    ap.add_argument("--pages", nargs="*", default=[], help="run-page PDFs")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with zipfile.ZipFile(args.out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        total = 0
        for raw in expand(args.runs):
            src = Path(raw)
            name = src.stem if src.is_file() else "_".join(src.parts[-2:]) if src.parent.name == "ab_runs" else src.name
            total += _add_run(zf, src, name)
        for raw in expand(args.pages):
            zf.write(raw, f"run_pages/{Path(raw).name}")
    print(f"{args.out}: {total} trajectories, {len(expand(args.pages))} run pages")


if __name__ == "__main__":
    main()
