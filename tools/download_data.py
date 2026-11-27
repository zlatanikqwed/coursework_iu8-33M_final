"""Download and unpack the run archive into ``data/`` (trajectories and run pages).

The archive is only needed to rebuild the memory and the report policy, to run the
offline tools and to regenerate the analysis figures. The agent itself needs only
``data/kb/``, which is part of the repository.

    python tools/download_data.py --url <link to bluesec-agent-data.zip>
    python tools/download_data.py --file path/to/bluesec-agent-data.zip
    BLUESEC_DATA_URL=<link> python tools/download_data.py
"""

from __future__ import annotations

import argparse
import os
import shutil
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOP_LEVEL = {"runs", "run_pages"}


def _download(url: str, dest: Path) -> None:
    print(f"downloading {url}")
    with urllib.request.urlopen(url) as resp, dest.open("wb") as out:  # noqa: S310 - user-provided URL
        shutil.copyfileobj(resp, out)


def _extract(archive: Path, target: Path) -> int:
    target = target.resolve()
    count = 0
    with zipfile.ZipFile(archive) as zf:
        for member in zf.infolist():
            name = member.filename.replace("\\", "/")
            if member.is_dir() or name.split("/", 1)[0] not in TOP_LEVEL:
                continue
            dest = (target / name).resolve()
            if target not in dest.parents:
                raise SystemExit(f"unsafe path in archive: {name}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, dest.open("wb") as out:
                shutil.copyfileobj(src, out)
            count += 1
    return count


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--url", default=os.environ.get("BLUESEC_DATA_URL"), help="archive URL (or BLUESEC_DATA_URL)")
    src.add_argument("--file", type=Path, help="an already downloaded archive")
    ap.add_argument("--target", type=Path, default=ROOT / "data")
    args = ap.parse_args()

    if args.file is None and not args.url:
        raise SystemExit("give --url, --file or set BLUESEC_DATA_URL (see README, section 'Данные')")
    with tempfile.TemporaryDirectory() as tmp:
        archive = args.file
        if archive is None:
            archive = Path(tmp) / "data.zip"
            _download(args.url, archive)
        count = _extract(archive, args.target)
    runs = len([p for p in (args.target / "runs").iterdir() if p.is_dir()]) if (args.target / "runs").exists() else 0
    print(f"unpacked {count} files into {args.target} ({runs} runs)")


if __name__ == "__main__":
    main()
