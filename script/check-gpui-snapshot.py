#!/usr/bin/env python3
"""Checks that the gpui-pre crates kv locks are what they claim to be:
snapshots of a Zed commit, changed only where a person has reviewed it.

gpui-kit publishes Zed's GPUI crates to crates.io as `gpui-pre-*`
(script/bump-gpui.ts in longbridge/gpui-kit). Each crate records the Zed
commit it was cut from in `[package.metadata.gpui-pre] zed-rev`; the
hand-published reqwest fork names zed-industries/reqwest@<sha> in its
description. For every such crate in Cargo.lock this:

1. downloads the published .crate and checks it against Cargo.lock's
   checksum;
2. downloads that commit's source from GitHub and finds the crate's
   directory (by `zed-crate`, the original package name);
3. compares every file the published crate ships. A file passes when it
   is byte-identical to Zed's, when it is a copy bump-gpui.ts is known to
   make (LICENSE-APACHE and NOTICE from Zed's root, gpui sources vendored
   into gpui_apple), or when its sha256 is in script/gpui-snapshot-reviewed.txt.
   Manifests and packaging files are skipped: bump-gpui.ts renames every
   package, and what they pull in is pinned by Cargo.lock and checked by
   cargo deny.

Anything else fails, naming the file. When a gpui-pre bump legitimately
changes a file, review the diff (`--diff` prints it) and add the line the
failure suggests to the reviewed list in the same commit as the bump.

Usage: check-gpui-snapshot.py [--lock Cargo.lock] [--reviewed FILE]
                              [--crate-dir DIR]... [--source-dir DIR] [--diff]
`--crate-dir` checks unpacked crates instead of downloading them, and
`--source-dir` uses a local checkout of the commit (both for the tests)."""

import argparse
import difflib
import glob
import hashlib
import io
import os
import re
import sys
import tarfile
import tempfile
import tomllib
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
UA = {"User-Agent": "kv-gpui-snapshot-check"}
# Files a published crate has that are not the crate's own source.
PACKAGING = {"Cargo.toml", "Cargo.toml.orig", "Cargo.lock", ".cargo_vcs_info.json"}
SHA = re.compile(r"^[0-9a-f]{40}$")


def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=600) as r:
        return r.read()


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def locked(lock_path):
    lock = tomllib.load(open(lock_path, "rb"))
    return [
        (p["name"], p["version"], p.get("checksum"))
        for p in lock.get("package", [])
        if p["name"].startswith("gpui-pre")
    ]


def unpack_crate(name, version, checksum, into):
    data = fetch(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
    if not checksum or hashlib.sha256(data).hexdigest() != checksum:
        raise SystemExit(f"{name} {version}: the download does not match Cargo.lock's checksum")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(into, filter="data")
    return os.path.join(into, f"{name}-{version}")


def reviewed_list(path):
    """{(crate, file): sha256} from lines `<sha256>  <crate>/<file>`."""
    out = {}
    if not os.path.exists(path):
        return out
    for n, line in enumerate(open(path), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, _, where = line.partition("  ")
        crate, _, rel = where.partition("/")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or not rel:
            raise SystemExit(f"{path}:{n}: expected `<sha256>  <crate>/<file>`")
        out[(crate, rel)] = digest
    return out


class Origin:
    def __init__(self, crate_dir):
        manifest = tomllib.load(open(os.path.join(crate_dir, "Cargo.toml"), "rb"))
        package = manifest["package"]
        self.published = package["name"]
        desc = package.get("description", "")
        meta = package.get("metadata", {}).get("gpui-pre", {})
        if meta:
            self.repo = "zed-industries/zed"
            self.rev = meta.get("zed-rev", "")
            self.zed_crate = meta.get("zed-crate")
            if not SHA.match(self.rev) or not self.zed_crate:
                raise SystemExit(f"{self.published}: [package.metadata.gpui-pre] lacks zed-rev or zed-crate")
            named = re.search(r"snapshot of zed@([0-9a-f]{7,40})", desc)
            if not named or not self.rev.startswith(named.group(1)):
                raise SystemExit(f"{self.published}: the description and the metadata name different commits")
        elif self.published == "gpui-pre-reqwest":
            named = re.search(r"zed-industries/(?:reqwest|request)@([0-9a-f]{7,40})", desc)
            if not named:
                raise SystemExit(f"{self.published}: the description names no zed-industries/reqwest commit")
            self.repo, self.rev, self.zed_crate = "zed-industries/reqwest", named.group(1), None
        else:
            raise SystemExit(f"{self.published}: no record of the commit it was cut from")


_trees = {}


def source_tree(repo, rev, work, local):
    if local:
        return local
    if (repo, rev) not in _trees:
        dest = os.path.join(work, "src", repo.replace("/", "_") + "-" + rev)
        os.makedirs(dest)
        data = fetch(f"https://codeload.github.com/{repo}/tar.gz/{rev}")
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(dest, filter="data")
        (top,) = os.listdir(dest)
        _trees[(repo, rev)] = os.path.join(dest, top)
    return _trees[(repo, rev)]


def crate_dirs(tree):
    """{package name: directory} for the members of a source tree's
    workspace (Zed also has test fixtures named like its crates)."""
    root = tomllib.load(open(os.path.join(tree, "Cargo.toml"), "rb"))
    members = root.get("workspace", {}).get("members", [])
    out = {}
    for pattern in members:
        for d in sorted(glob.glob(os.path.join(tree, pattern))):
            path = os.path.join(d, "Cargo.toml")
            if not os.path.isfile(path):
                continue
            name = tomllib.load(open(path, "rb")).get("package", {}).get("name")
            if name in out and out[name] != d:
                raise SystemExit(f"two workspace members are named {name}")
            if name:
                out[name] = d
    return out


def same(a, b):
    return os.path.isfile(b) and open(a, "rb").read() == open(b, "rb").read()


def known_copy(rel, ours, tree, crates):
    """A file bump-gpui.ts copies in from elsewhere in the same commit."""
    if rel == "LICENSE-APACHE" or rel.startswith("NOTICE"):
        return same(ours, os.path.join(tree, rel))
    if rel.startswith("vendor/gpui/") and "gpui" in crates:
        return same(ours, os.path.join(crates["gpui"], rel.removeprefix("vendor/gpui/")))
    return False


def check(crate_dir, origin, tree, reviewed, show_diff):
    if origin.zed_crate:
        crates = crate_dirs(tree)
        upstream = crates.get(origin.zed_crate)
        if not upstream:
            return [f"{origin.repo}@{origin.rev} has no crate {origin.zed_crate}"]
    else:
        crates, upstream = {}, tree
    problems = []
    for root, dirs, files in os.walk(crate_dir):
        dirs.sort()
        for f in sorted(files):
            ours = os.path.join(root, f)
            rel = os.path.relpath(ours, crate_dir).replace(os.sep, "/")
            if rel in PACKAGING:
                continue
            theirs = os.path.join(upstream, rel)
            if same(ours, theirs) or known_copy(rel, ours, tree, crates):
                continue
            digest = sha256(ours)
            if reviewed.get((origin.published, rel)) == digest:
                continue
            why = "differs from" if os.path.isfile(theirs) else "is not in"
            problems.append(
                f"{rel} {why} {origin.repo}@{origin.rev[:12]} and is not reviewed;"
                f" once reviewed, add:\n      {digest}  {origin.published}/{rel}"
            )
            if show_diff:
                old = open(theirs, errors="replace").readlines() if os.path.isfile(theirs) else []
                new = open(ours, errors="replace").readlines()
                sys.stdout.writelines(difflib.unified_diff(old, new, f"zed/{rel}", f"published/{rel}"))
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--reviewed", default=os.path.join(HERE, "gpui-snapshot-reviewed.txt"))
    ap.add_argument("--crate-dir", action="append", default=[])
    ap.add_argument("--source-dir")
    ap.add_argument("--diff", action="store_true")
    args = ap.parse_args()
    reviewed = reviewed_list(args.reviewed)
    failed = False
    with tempfile.TemporaryDirectory() as work:
        dirs = list(args.crate_dir)
        if not dirs:
            for name, version, checksum in locked(args.lock):
                dirs.append(unpack_crate(name, version, checksum, os.path.join(work, "crates")))
            if not dirs:
                raise SystemExit("no gpui-pre crates in the lockfile")
        origins = [(d, Origin(d)) for d in dirs]
        zed_revs = {o.rev for _, o in origins if o.repo == "zed-industries/zed"}
        if len(zed_revs) > 1:
            raise SystemExit(f"the gpui-pre crates come from more than one Zed commit: {sorted(zed_revs)}")
        for d, origin in origins:
            tree = source_tree(origin.repo, origin.rev, work, args.source_dir)
            problems = check(d, origin, tree, reviewed, args.diff)
            label = os.path.basename(d.rstrip("/"))
            if problems:
                failed = True
                print(f"FAIL {label}")
                for p in problems:
                    print(f"  {p}")
            else:
                print(f"ok   {label}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
