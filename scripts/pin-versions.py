#!/usr/bin/env python3
"""Pin every [workspace.dependencies] requirement to the exact version in Cargo.lock.

    scripts/pin-versions.py            rewrite Cargo.toml (run after a deliberate `cargo update`)
    scripts/pin-versions.py --check    exit 1 if any third-party requirement is not an exact `=x.y.z`

Exact pins make every version bump a visible diff that a human reviews (Dependabot/Renovate PR),
instead of a silent `cargo update`. Path dependencies (the blindvault crates) are skipped.
"""
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"


def parse(v):
    return tuple(int(x) for x in v.split("-")[0].split("+")[0].split("."))


def caret_matches(req, ver):
    """Cargo's default (caret) semantics, including partial requirements like "0.13"."""
    r = parse(req)
    v = parse(ver)
    # Index of the first non-zero component bounds what must stay equal.
    pivot = next((i for i, x in enumerate(r) if x != 0), len(r) - 1)
    if v[: pivot + 1] != r[: pivot + 1]:
        return False
    return v[: len(r)] >= r


def main():
    check = "--check" in sys.argv[1:]
    lock = tomllib.loads(LOCK.read_text())
    versions = {}
    for p in lock["package"]:
        versions.setdefault(p["name"], []).append(p["version"])

    lines = MANIFEST.read_text().splitlines(keepends=True)
    in_deps = False
    out, unpinned = [], []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("["):
            in_deps = stripped == "[workspace.dependencies]"
        m = re.match(r'^(\s*)([A-Za-z0-9_\-]+)(\s*=\s*)(.*)$', line.rstrip("\n"))
        if in_deps and m and "path =" not in m.group(4):
            indent, name, eq, rest = m.groups()
            vm = re.search(r'(version\s*=\s*)?"([^"]+)"', rest)
            if vm and not vm.group(2).startswith("="):
                req = vm.group(2)
                cands = [v for v in versions.get(name, []) if caret_matches(req, v)]
                if not cands:
                    sys.exit(f"{name}: no locked version satisfies {req!r}")
                exact = max(cands, key=parse).split("+")[0]  # cargo ignores build metadata
                unpinned.append(name)
                rest = rest[: vm.start(2)] + "=" + exact + rest[vm.end(2):]
                line = f"{indent}{name}{eq}{rest}\n"
        out.append(line)

    if check:
        if unpinned:
            sys.exit("not exactly pinned: " + ", ".join(unpinned) + "\nrun scripts/pin-versions.py")
        print("all workspace dependencies are exactly pinned")
        return
    MANIFEST.write_text("".join(out))
    print(f"pinned {len(unpinned)} requirement(s)" if unpinned else "already pinned")


if __name__ == "__main__":
    main()
