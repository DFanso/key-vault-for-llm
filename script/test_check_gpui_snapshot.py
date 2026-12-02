#!/usr/bin/env python3
"""Tests for check-gpui-snapshot.py, offline: a fake Zed tree and fake
published crates. Run: python3 -I script/test_check_gpui_snapshot.py"""

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check-gpui-snapshot.py")
REV = "a36d4850f3c087bfef8a3552e2e15d72d97efdf4"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Snapshot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.zed = os.path.join(t, "zed")
        write(f"{self.zed}/Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n')
        write(f"{self.zed}/LICENSE-APACHE", "apache\n")
        write(f"{self.zed}/crates/gpui/Cargo.toml", '[package]\nname = "gpui"\n')
        write(f"{self.zed}/crates/gpui/src/lib.rs", "pub fn a() {}\n")
        write(f"{self.zed}/crates/gpui/src/color.rs", "pub struct Rgb;\n")
        # A fixture elsewhere with the same name must not be picked.
        write(f"{self.zed}/tooling/fixture/gpui/Cargo.toml", '[package]\nname = "gpui"\n')
        self.crate = os.path.join(t, "crates", "gpui-pre-0.3.15")
        self.publish("gpui-pre", "gpui", REV[:7])
        write(f"{self.crate}/src/lib.rs", "pub fn a() {}\n")
        write(f"{self.crate}/LICENSE-APACHE", "apache\n")
        self.reviewed = os.path.join(t, "reviewed.txt")
        write(self.reviewed, "# none yet\n")

    def tearDown(self):
        self.tmp.cleanup()

    def publish(self, name, zed_crate, short, rev=REV, crate=None):
        write(
            f"{crate or self.crate}/Cargo.toml",
            f'[package]\nname = "{name}"\nversion = "0.3.15"\n'
            f"description = \"Zed's `{zed_crate}` crate (gpui-pre snapshot of zed@{short})\"\n"
            f'[package.metadata.gpui-pre]\nzed-crate = "{zed_crate}"\nzed-rev = "{rev}"\n',
        )

    def run_check(self, *crates):
        args = [sys.executable, "-I", SCRIPT, "--reviewed", self.reviewed, "--source-dir", self.zed]
        for c in crates or (self.crate,):
            args += ["--crate-dir", c]
        return subprocess.run(args, capture_output=True, text=True)

    def test_an_unchanged_snapshot_passes(self):
        r = self.run_check()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ok   gpui-pre-0.3.15", r.stdout)

    def test_a_changed_file_fails_until_its_hash_is_reviewed(self):
        write(f"{self.crate}/src/lib.rs", "pub fn a() { evil() }\n")
        r = self.run_check()
        self.assertEqual(r.returncode, 1)
        self.assertIn("src/lib.rs differs from", r.stdout)
        digest = hashlib.sha256(b"pub fn a() { evil() }\n").hexdigest()
        self.assertIn(f"{digest}  gpui-pre/src/lib.rs", r.stdout)

        write(self.reviewed, f"{digest}  gpui-pre/src/lib.rs\n")
        self.assertEqual(self.run_check().returncode, 0)

        # Reviewed content changing again fails again.
        write(f"{self.crate}/src/lib.rs", "pub fn a() { worse() }\n")
        self.assertEqual(self.run_check().returncode, 1)

    def test_a_file_zed_does_not_have_fails(self):
        write(f"{self.crate}/build.rs", "fn main() {}\n")
        r = self.run_check()
        self.assertEqual(r.returncode, 1)
        self.assertIn("build.rs is not in", r.stdout)

    def test_known_copies_must_match_their_source(self):
        write(f"{self.crate}/vendor/gpui/src/color.rs", "pub struct Rgb;\n")
        self.assertEqual(self.run_check().returncode, 0)
        write(f"{self.crate}/vendor/gpui/src/color.rs", "pub struct Bgr;\n")
        self.assertEqual(self.run_check().returncode, 1)
        write(f"{self.crate}/vendor/gpui/src/color.rs", "pub struct Rgb;\n")
        write(f"{self.crate}/LICENSE-APACHE", "something else\n")
        self.assertEqual(self.run_check().returncode, 1)

    def test_manifests_are_left_to_cargo_lock_and_cargo_deny(self):
        write(f"{self.crate}/Cargo.toml.orig", "anything\n")
        self.assertEqual(self.run_check().returncode, 0)

    def test_description_and_metadata_must_name_the_same_commit(self):
        self.publish("gpui-pre", "gpui", "0000000")
        r = self.run_check()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("different commits", r.stderr)

    def test_crates_from_two_zed_commits_fail(self):
        other = os.path.join(self.tmp.name, "crates", "gpui-pre-x-0.3.15")
        other_rev = "b" * 40
        self.publish("gpui-pre-x", "gpui", "bbbbbbb", rev=other_rev, crate=other)
        r = self.run_check(self.crate, other)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("more than one Zed commit", r.stderr)

    def test_a_crate_without_a_recorded_commit_fails(self):
        write(f"{self.crate}/Cargo.toml", '[package]\nname = "gpui-pre"\nversion = "0.3.15"\n')
        r = self.run_check()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no record of the commit", r.stderr)

    def test_a_malformed_reviewed_line_is_an_error(self):
        write(self.reviewed, "nothex  gpui-pre/src/lib.rs\n")
        r = self.run_check()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("expected `<sha256>  <crate>/<file>`", r.stderr)


if __name__ == "__main__":
    unittest.main()
