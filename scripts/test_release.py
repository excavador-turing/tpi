#!/usr/bin/env python3
"""release.py against small repositories made for each case.

    python3 scripts/test_release.py

Like release.py, the same file lives in bmcd, tpi and BMC-UI.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().with_name("release.py")

LOCK = """version = 4

[[package]]
name = "serde"
version = "{serde}"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "thing"
version = "{own}"
dependencies = [
 "serde",
]
"""

CHANGELOG = """# Changelog

Text at the top.
{unreleased}
## [{v}1.2.3] \u2014 2026-01-02

### Fixed

- An old one.
"""


class Case(unittest.TestCase):
    manifest = "Cargo.toml"
    v = ""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        self.git("init", "-q", "-b", "hive")
        self.program()
        self.changelog("")
        self.commit("release")
        self.git("tag", "-a", "v1.2.3", "-m", "v1.2.3")

    # A repository of one kind; the npm cases below replace these two.
    def program(self):
        self.write("Cargo.toml", '[package]\nname = "thing"\nversion = "1.2.3"\nedition = "2021"\n'
                   '\n[dependencies]\nserde = { version = "1.0" }\n')
        self.lock("1.0.1")
        self.write("src/main.rs", "fn main() {}\n")

    def lock(self, serde):
        self.write("Cargo.lock", LOCK.format(serde=serde, own="1.2.3"))

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def read(self, name):
        return (self.root / name).read_text()

    def changelog(self, unreleased):
        self.write("CHANGELOG.md", CHANGELOG.format(unreleased=unreleased, v=self.v))

    def git(self, *args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.org",
             "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
            cwd=self.root, check=True, capture_output=True,
        )

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def run_script(self, *args):
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_OUTPUT"}
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args], cwd=self.root, env=env,
            capture_output=True, text=True,
        )

    def plans(self, start, *args):
        done = self.run_script("plan", *args)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(done.stdout.startswith(start), done.stdout)
        return done.stdout

    def refuses(self, text, *args):
        done = self.run_script(*args)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn(text, done.stderr)


class Decisions(Case):
    def test_already_tagged(self):
        self.plans("none: - (this commit is v1.2.3")

    def test_nothing_that_ships(self):
        self.write(".github/workflows/ci.yml", "on: push\n")
        self.write("README.md", "hello\n")
        self.commit("ci")
        self.plans("none: - (nothing since v1.2.3 reaches a user")
        self.refuses("nothing since", "apply", "--bump", "minor")

    def test_a_fix_is_a_patch(self):
        self.write("src/main.rs", "fn main() { fixed() }\n")
        self.changelog("\n## [Unreleased]\n\n### Fixed\n\n- A fix.\n")
        self.commit("fix")
        self.plans("release: v1.2.4 (patch")

    def test_a_feature_waits_for_a_person(self):
        self.write("src/main.rs", "fn main() { more() }\n")
        self.changelog("\n## [Unreleased]\n\n### Added\n\n- More.\n\n### Fixed\n\n- A fix.\n")
        self.commit("feature")
        self.assertIn("Added", self.plans("wait"))
        self.plans("release: v1.3.0", "--bump", "minor")
        self.plans("release: v2.0.0", "--bump", "major")

    def test_an_empty_heading_is_not_an_entry(self):
        self.changelog("\n## [Unreleased]\n\n### Added\n\n### Fixed\n\n- A fix.\n")
        self.write("src/main.rs", "fn main() { fixed() }\n")
        self.commit("fix")
        self.plans("release: v1.2.4")

    def test_text_without_a_heading_waits(self):
        self.changelog("\n## [Unreleased]\n\nSomething happened.\n")
        self.commit("words")
        self.assertIn("without a heading", self.plans("wait"))

    def test_a_change_without_an_entry_waits(self):
        self.write("src/main.rs", "fn main() { silent() }\n")
        self.commit("silent")
        self.assertIn("src/main.rs", self.plans("wait"))

    def test_an_unknown_path_counts_as_the_program(self):
        self.write("something/new", "x\n")
        self.commit("new")
        self.plans("wait")

    def test_a_dependency_is_a_patch(self):
        self.lock("1.0.2")
        self.commit("deps")
        self.plans("release: v1.2.4 (patch: only dependencies")

    def test_a_dependency_does_not_hide_a_silent_change(self):
        self.lock("1.0.2")
        self.write("src/main.rs", "fn main() { silent() }\n")
        self.commit("both")
        self.assertIn("beside the dependencies", self.plans("wait"))

    def test_a_release_prepared_by_hand_is_left_alone(self):
        self.write("Cargo.toml", self.read("Cargo.toml").replace("1.2.3", "1.3.0"))
        self.commit("v1.3.0")
        self.assertIn("by hand", self.plans("wait"))

    def test_a_newer_tag_elsewhere_stops(self):
        self.write("src/main.rs", "fn main() { fixed() }\n")
        self.changelog("\n## [Unreleased]\n\n### Fixed\n\n- A fix.\n")
        self.commit("fix")
        self.git("tag", "v1.2.4")
        self.refuses("v1.2.4 is tagged", "plan")

    def test_a_candidate_tag_is_not_a_release(self):
        self.changelog("\n## [Unreleased]\n\n### Fixed\n\n- A fix.\n")
        self.commit("fix")
        self.git("tag", "v9.0.0-rc.1")
        self.plans("release: v1.2.4")


class Writing(Case):
    def test_a_fix(self):
        self.lock("1.0.2")
        self.write("src/main.rs", "fn main() { fixed() }\n")
        self.changelog("\n## [Unreleased]\n\n### Fixed\n\n- A fix.\n")
        self.commit("fix")
        done = self.run_script("apply", "--date", "2026-02-03")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.read("CHANGELOG.md"), CHANGELOG.format(v="", unreleased=(
            "\n## [Unreleased]\n\n## [1.2.4] \u2014 2026-02-03\n\n### Fixed\n\n- A fix.\n\n"
            "### Dependencies\n\n- `serde` 1.0.1 to 1.0.2\n")))
        self.assertIn('name = "thing"\nversion = "1.2.4"', self.read("Cargo.toml"))
        self.assertIn('serde = { version = "1.0" }', self.read("Cargo.toml"))
        self.assertEqual(self.read("Cargo.lock"), LOCK.format(serde="1.0.2", own="1.2.4"))
        # And after the tag there is nothing left to do.
        self.commit("v1.2.4")
        self.git("tag", "v1.2.4")
        self.plans("none")

    def test_dependencies_with_no_unreleased_section(self):
        self.lock("1.0.2")
        self.commit("deps")
        self.assertEqual(self.run_script("apply", "--date", "2026-02-03").returncode, 0)
        self.assertIn(
            "Text at the top.\n\n## [Unreleased]\n\n## [1.2.4] \u2014 2026-02-03\n\n"
            "### Dependencies\n\n- `serde` 1.0.1 to 1.0.2\n\n## [1.2.3]",
            self.read("CHANGELOG.md"))

    def test_a_feature_is_not_written_without_a_person(self):
        self.changelog("\n## [Unreleased]\n\n### Added\n\n- More.\n")
        self.commit("feature")
        before = self.read("CHANGELOG.md")
        self.refuses("a person chooses", "apply")
        self.assertEqual(self.read("CHANGELOG.md"), before)


class NpmWriting(Case):
    v = "v"

    def program(self):
        self.write("package.json", json.dumps({"name": "ui", "version": "1.2.3"}, indent=2) + "\n")
        self.lock("1.0.1")
        self.write("src/main.ts", "\n")

    def lock(self, lib, tool="5.0.0"):
        self.write("package-lock.json", json.dumps({
            "name": "ui", "version": "1.2.3", "lockfileVersion": 3, "packages": {
                "": {"name": "ui", "version": "1.2.3", "dependencies": {"lib": "^1.0.0"}},
                "node_modules/@a/lib": {"version": lib},
                "node_modules/tool": {"version": tool, "dev": True},
            }}, indent=2) + "\n")

    def test_a_dependency(self):
        self.lock("1.0.2", tool="6.0.0")
        self.commit("deps")
        self.assertEqual(self.run_script("apply", "--date", "2026-02-03").returncode, 0)
        text = self.read("CHANGELOG.md")
        self.assertIn("## [v1.2.4] \u2014 2026-02-03\n\n### Dependencies\n\n"
                      "- `@a/lib` 1.0.1 to 1.0.2\n\n## [v1.2.3]", text)
        self.assertEqual(json.loads(self.read("package.json"))["version"], "1.2.4")
        lock = json.loads(self.read("package-lock.json"))
        self.assertEqual([lock["version"], lock["packages"][""]["version"]], ["1.2.4", "1.2.4"])

    def test_a_development_tool_is_not_a_release(self):
        self.lock("1.0.1", tool="6.0.0")
        self.commit("tool")
        self.plans("none")


if __name__ == "__main__":
    unittest.main()
