#!/usr/bin/env python3
"""Writes the licence notices of every crate built into the `castomatrix` binary.

    scripts/third-party-licenses.py <target triple> > THIRD-PARTY-LICENSES.txt

A static binary contains its dependencies, and their licences (MIT, Apache-2.0, BSD, ...) ask
for their notices to travel with it. Walks `cargo metadata` from `cmx-cli` over normal (not dev
or build) dependencies for the target, and copies each crate's LICENSE*/COPYING*/NOTICE* files.
Fails if a crate ships none, so a release can't go out with a notice missing. Our own crates
are covered by LICENSE-MIT and LICENSE-APACHE next to this file in the package.
"""

import json
import pathlib
import subprocess
import sys

NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")
# Crates published without their licence files, and the crate with the files of the same project.
# Used only while both name the same authors and repository.
SAME_PROJECT = {"asn1-rs-impl": "asn1-rs"}
# Other such crates: their files, copied from the project's repository, by crate and version.
COPIED = pathlib.Path(__file__).resolve().parent.parent / "packaging" / "licenses"
CODE = (".rs", ".c", ".h", ".py", ".go", ".sh")


def notices(package: dict) -> list:
    """The licence files of a crate, as (path, text)."""
    return notices_in(pathlib.Path(package["manifest_path"]).parent)


def notices_in(folder: pathlib.Path) -> list:
    # Subfolders too: a -sys crate's bundled C code can have parts with notices of their own.
    # The same text is written once.
    files, texts = [], set()
    for f in sorted(folder.rglob("*"), key=lambda f: (len(f.parts), f)):
        if f.is_file() and f.suffix not in CODE and f.name.upper().startswith(NAMES):
            text = f.read_text(encoding="utf-8", errors="replace").rstrip()
            if text not in texts:
                texts.add(text)
                files.append((f.relative_to(folder), text))
    return files


def main() -> int:
    target = sys.argv[1]
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = next(p["id"] for p in meta["packages"] if p["name"] == "cmx-cli")
    seen, todo = set(), [root]
    while todo:
        pid = todo.pop()
        if pid in seen:
            continue
        seen.add(pid)
        for dep in nodes[pid]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    own = {p["id"] for p in meta["packages"] if p["source"] is None}
    missing = []
    out = [
        "Third-party software in the castomatrix binary",
        "",
        "Castomatrix itself is licensed under MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE).",
        "The binary also contains the Rust standard library (MIT OR Apache-2.0) and, in the",
        "static builds, the musl C library (MIT, https://musl.libc.org/).",
        "Below: every other crate used to build it (some only at build time), with its notices.",
        "",
    ]
    for pid in sorted(seen - own, key=lambda i: (packages[i]["name"], packages[i]["version"])):
        p = packages[pid]
        files = notices(p)
        if not files:
            files = [
                (f"{name} (from {o['name']} {o['version']}, the same project)", text)
                for o in packages.values()
                if o["id"] in seen
                and o["name"] == SAME_PROJECT.get(p["name"])
                and (o["authors"], o["repository"]) == (p["authors"], p["repository"])
                for name, text in notices(o)
            ]
        if not files:
            files = notices_in(COPIED / f"{p['name']}-{p['version']}")
        out.append("=" * 78)
        out.append(f"{p['name']} {p['version']}  ({p.get('license') or 'see below'})")
        if p.get("repository"):
            out.append(p["repository"])
        out.append("=" * 78)
        if not files:
            missing.append(f"{p['name']} {p['version']}")
            continue
        for name, text in files:
            out.append(f"--- {name}")
            out.append(text)
            out.append("")
    if missing:
        print("no licence file in: " + ", ".join(missing), file=sys.stderr)
        return 1
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
