#!/usr/bin/env python3
"""Write the layer manifest of a plain directory tree (the `tree` command of push-data-image).

Usage: python3 -I tree-manifest.py <root> <out-file> [--depth N] [--split PATH]... [--exclude GLOB]...

Every directory <depth> levels below <root> (default 1) becomes one layer; files and directories above that
level share the layer `rest`. `--split PATH` (relative to <root>, repeatable) makes each child of PATH a layer of its own: use it
for a single folder that is too big for one layer. `--exclude GLOB` drops any path segment that matches (the
cache markers `.ready`, `.lock` and `.blobs` are always dropped). The file list is the content of <root> at run time:
the manifest names no file, so nothing in it is a snapshot.
"""
import os
import re
import sys

ALWAYS_EXCLUDED = (".ready", ".lock", ".blobs", ".key", ".progress")


def layer_name(rel):
    return re.sub(r"[^a-z0-9]+", "-", rel.lower()).strip("-") or "rest"


def files(root, rel=""):
    """Relative paths of the files and symlinks below root/rel, without the excluded names (symlinks to folders count as files)."""
    base = os.path.join(root, rel) if rel else root
    for dp, dns, fns in os.walk(base):
        dns[:] = [d for d in dns if d not in ALWAYS_EXCLUDED]
        for d in list(dns):
            if os.path.islink(os.path.join(dp, d)):
                dns.remove(d)
                yield os.path.relpath(os.path.join(dp, d), root)
        for fn in fns:
            if fn not in ALWAYS_EXCLUDED:
                yield os.path.relpath(os.path.join(dp, fn), root)


def prefixes(root, depth, splits):
    """Relative directory paths that each become a layer."""
    out = []

    def walk(rel, level):
        for entry in sorted(os.listdir(os.path.join(root, rel) if rel else root)):
            child = f"{rel}/{entry}" if rel else entry
            full = os.path.join(root, child)
            if entry in ALWAYS_EXCLUDED or os.path.islink(full) or not os.path.isdir(full):
                continue
            if level < depth:
                walk(child, level + 1)
            else:
                out.append(child)

    walk("", 1)
    for split in splits:
        split = split.strip("/")
        if split in out:
            out.remove(split)
        elif not os.path.isdir(os.path.join(root, split)):
            raise SystemExit(f"tree-manifest: --split {split}: not a directory under {root}")
        for entry in sorted(os.listdir(os.path.join(root, split))):
            child = f"{split}/{entry}"
            full = os.path.join(root, child)
            if os.path.isdir(full) and not os.path.islink(full):
                out.append(child)
    return sorted(p for p in set(out) if next(files(root, p), None) is not None)  # an empty layer is refused


def manifest(root, depth=1, splits=(), excludes=()):
    lines = [f"exclude {g}" for g in (*ALWAYS_EXCLUDED, *excludes)]
    names = set()
    for rel in prefixes(root, depth, splits):
        name = layer_name(rel)
        if name in names:
            raise SystemExit(f"tree-manifest: two layers are called {name}")
        names.add(name)
        lines += [f"layer {name}", rel]
    covered = tuple(p + "/" for p in prefixes(root, depth, splits))
    if any(not f.startswith(covered) for f in files(root)):
        lines += ["layer rest", "."]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    root, out, rest = argv[0], argv[1], argv[2:]
    depth, splits, excludes = 1, [], []
    while rest:
        flag, value, rest = rest[0], (rest[1] if len(rest) > 1 else ""), rest[2:]
        if flag == "--depth":
            depth = int(value)
        elif flag == "--split":
            splits.append(value)
        elif flag == "--exclude":
            excludes.append(value)
        else:
            raise SystemExit(f"tree-manifest: unknown flag {flag}")
    if not os.path.isdir(root):
        raise SystemExit(f"tree-manifest: {root} is not a directory")
    with open(out, "w") as f:
        f.write(manifest(root, depth, splits, excludes))


if __name__ == "__main__":
    main(sys.argv[1:])
