"""dac {validate,build,coverage}"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .build import coverage_markdown, savedsearches
from .model import load_detections

log = logging.getLogger("dac")


def _load(folder):
    dets = load_detections(folder)
    if not dets:
        print(f"no detections found in {folder}", file=sys.stderr)
    return dets


def cmd_validate(a) -> int:
    dets = _load(a.folder)
    bad = 0
    for d in dets:
        for e in d.errors:
            print(f"ERROR   {d.path.name}: {e}")
        for w in d.warnings:
            print(f"WARNING {d.path.name}: {w}")
        bad += bool(d.errors)
    print(f"{len(dets)} detection(s), {bad} with errors")
    return 1 if bad or not dets else 0


def cmd_build(a) -> int:
    dets = _load(a.folder)
    if not dets or any(d.errors for d in dets):
        print("fix validation errors first (run: dac validate)", file=sys.stderr)
        return 1
    out = Path(a.out) / "default"
    out.mkdir(parents=True, exist_ok=True)
    (out / "savedsearches.conf").write_text(savedsearches(dets), encoding="utf-8")
    print(f"wrote {out / 'savedsearches.conf'} ({len(dets)} detections)")
    return 0


def cmd_coverage(a) -> int:
    dets = [d for d in _load(a.folder) if not d.errors]
    md = coverage_markdown(dets)
    if a.out:
        Path(a.out).write_text(md, encoding="utf-8")
        print(f"wrote {a.out}")
    else:
        print(md)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="dac")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate"); v.add_argument("folder", nargs="?", default="detections"); v.set_defaults(f=cmd_validate)
    b = sub.add_parser("build"); b.add_argument("folder", nargs="?", default="detections")
    b.add_argument("--out", default="build/DA-ess-portfolio-detections"); b.set_defaults(f=cmd_build)
    c = sub.add_parser("coverage"); c.add_argument("folder", nargs="?", default="detections")
    c.add_argument("--out"); c.set_defaults(f=cmd_coverage)
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
