#!/usr/bin/env python3
"""Decide what the next release of this repository is, and write it down.

    scripts/release.py plan                 # what would happen tonight
    scripts/release.py plan --bump minor    # what a person's decision gives
    scripts/release.py apply --bump auto    # write the version and the heading

THE SAME FILE LIVES IN bmcd, tpi AND BMC-UI. Change it in all three.

CHANGELOG.md decides, because it is where a person already says what a change
is. `plan` reads the headings under `## [Unreleased]`:

    only Fixed, Security, Dependencies    a patch release, automatic
    anything else (Added, Changed, ...)   waits for a person to choose
                                          minor or major
    nothing, but the lock file moved      a patch release; the list of moved
                                          dependencies is written for you
    nothing, but the program changed      waits: an entry is missing
    nothing                               nothing to release

A fix that shares the section with a feature waits with the feature: a patch
release that carries an unannounced feature is worse than a fix a day late.

`plan` changes nothing. `apply` edits CHANGELOG.md and the files that carry the
version, and does not commit. The workflow .github/workflows/cut-release.yaml
commits, tags and starts the release workflow.
"""

import argparse
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys

# Headings that a patch release may carry without a person deciding.
PATCH_SECTIONS = {"fixed", "security", "dependencies"}

# Paths that are not part of the program. Everything else is, so a path nobody
# thought of makes the plan wait and say so; it is not skipped in silence.
NOT_SHIPPED = re.compile(
    r"""^(
        \.github/.* | docs/.* | tests/.* | scripts/(?!ci/).* | .*\.md
      | .*\.test\.mjs | [Jj]ustfile | devbox\.(json|lock) | \.envrc
      | \.gitignore | \.gitattributes | \.nvmrc | deny\.toml
      | eslint\.config\.js | prettier\.config\.js
    )$""",
    re.X,
)

VERSION = re.compile(r"^\d+\.\d+\.\d+$")
SAFE = re.compile(r"^[A-Za-z0-9@/_.+-]+$")
UNRELEASED = re.compile(r"^## \[Unreleased\][^\n]*\n(.*?)(?=^## |\Z)", re.M | re.S)
HEADING = re.compile(r"^## \[(v?)(\d+\.\d+\.\d+)\]", re.M)


class Stop(Exception):
    """A state that a person has to look at."""


def git(*args):
    done = subprocess.run(["git", *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise Stop(f"git {' '.join(args)}: {done.stderr.strip()}")
    return done.stdout


def git_ok(*args):
    return subprocess.run(["git", *args], capture_output=True).returncode == 0


def key(version):
    return tuple(int(part) for part in version.split("."))


# --- the files that carry the version ---------------------------------------


class Cargo:
    lock = "Cargo.lock"

    def __init__(self):
        # bmcd is a workspace and its package is one level down; tpi is not.
        nested = pathlib.Path("bmcd/Cargo.toml")
        self.manifest = str(nested) if nested.exists() else "Cargo.toml"
        text = pathlib.Path(self.manifest).read_text()
        package = re.search(r"^\[package\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
        if not package:
            raise Stop(f"{self.manifest} has no [package]")
        self.name = re.search(r'^name = "([^"]+)"', package.group(1), re.M).group(1)
        self.version = re.search(r'^version = "([^"]+)"', package.group(1), re.M).group(1)

    @staticmethod
    def locked(text):
        """name -> versions, for crates that come from outside this tree."""
        found = {}
        for block in text.split("[[package]]")[1:]:
            fields = dict(re.findall(r'^(name|version|source) = "([^"]*)"', block, re.M))
            if "source" in fields:
                found.setdefault(fields["name"], set()).add(fields["version"])
        return found

    def write(self, new):
        path = pathlib.Path(self.manifest)
        replace_once(path, r'(^\[package\]\n(?:(?!\[).*\n)*?version = ")[^"]+(")', new)
        replace_once(
            pathlib.Path(self.lock),
            r'(^\[\[package\]\]\nname = "' + re.escape(self.name) + r'"\nversion = ")[^"]+(")',
            new,
        )


class Npm:
    lock = "package-lock.json"
    manifest = "package.json"

    def __init__(self):
        self.version = json.loads(pathlib.Path(self.manifest).read_text())["version"]

    @staticmethod
    def locked(text):
        """name -> versions, without development tools: they do not ship."""
        found = {}
        for path, entry in json.loads(text)["packages"].items():
            if not path or entry.get("dev") or entry.get("devOptional") or entry.get("link"):
                continue
            name = path.rpartition("node_modules/")[2]
            found.setdefault(name, set()).add(entry.get("version", ""))
        return found

    def write(self, new):
        replace_once(pathlib.Path(self.manifest), r'(\A\{\n(?:.*\n)*?  "version": ")[^"]+(")', new)
        lock = pathlib.Path(self.lock)
        replace_once(lock, r'(\A\{\n(?:.*\n)*?  "version": ")[^"]+(")', new)
        replace_once(lock, r'(^    "": \{\n(?:      .*\n)*?      "version": ")[^"]+(")', new)


def replace_once(path, pattern, new):
    text, count = re.subn(
        pattern, lambda m: m.group(1) + new + m.group(2), path.read_text(), count=1, flags=re.M
    )
    if count != 1:
        raise Stop(f"{path}: the version was not found where it is expected")
    path.write_text(text)


def project():
    if pathlib.Path("package.json").exists():
        return Npm()
    return Cargo()


# --- what is unreleased -----------------------------------------------------


def unreleased(changelog):
    """The text under [Unreleased], and the headings in it that have an entry."""
    found = UNRELEASED.search(changelog)
    if not found:
        return "", []
    body = found.group(1).strip()
    parts = re.split(r"^### +(.+?) *$", body, flags=re.M)
    names = [name for name, text in zip(parts[1::2], parts[2::2]) if text.strip()]
    names = list(dict.fromkeys(names))
    if parts[0].strip() and not names:
        names = ["text without a heading"]
    if not names:
        return "", []
    return body, names


def moved_dependencies(files, tag):
    if not git_ok("cat-file", "-e", f"{tag}:{files.lock}"):
        raise Stop(f"{files.lock} does not exist at {tag}")
    old = files.locked(git("show", f"{tag}:{files.lock}"))
    new = files.locked(pathlib.Path(files.lock).read_text())
    lines = []
    for name in sorted(old.keys() | new.keys()):
        before = sorted(old.get(name, set()) - new.get(name, set()))
        after = sorted(new.get(name, set()) - old.get(name, set()))
        if not before and not after:
            continue
        if not all(SAFE.match(word) for word in [name, *before, *after]):
            raise Stop(f"{files.lock} has a name or a version with strange characters")
        if before and after:
            lines.append(f"- `{name}` {', '.join(before)} to {', '.join(after)}")
        elif after:
            lines.append(f"- `{name}` {', '.join(after)}, new")
        else:
            lines.append(f"- `{name}` {', '.join(before)}, removed")
    return lines


def plan(bump):
    """What to do: action (release, wait or none), version, reason."""
    files = project()
    current, tag = files.version, f"v{files.version}"
    if not VERSION.match(current):
        raise Stop(f"{files.manifest} says {current!r}, which is not X.Y.Z")
    if not git_ok("rev-parse", "-q", "--verify", f"refs/tags/{tag}"):
        return dict(
            action="wait",
            reason=f"{files.manifest} says {current} and there is no tag {tag}: a person "
            "prepared this release by hand and has to tag it",
        )
    if not git_ok("merge-base", "--is-ancestor", tag, "HEAD"):
        raise Stop(f"{tag} is not in the history of this branch")
    tags = [t[1:] for t in git("tag", "--list", "v*").split() if VERSION.match(t[1:])]
    newest = max(tags, key=key)
    if key(newest) > key(current):
        raise Stop(f"v{newest} is tagged, but {files.manifest} here says {current}")

    if git("rev-list", "--count", f"{tag}..HEAD").strip() == "0":
        return dict(action="none", reason=f"this commit is {tag}; nothing to release")

    _, names = unreleased(pathlib.Path("CHANGELOG.md").read_text())
    moved = moved_dependencies(files, tag)
    changed = git("diff", "--name-only", f"{tag}..HEAD").splitlines()
    program = [p for p in changed if not NOT_SHIPPED.match(p) and p != files.lock]
    if moved:
        # The manifest moves with the lock file; that is one change, not two.
        program = [p for p in program if not re.search(r"(^|/)(Cargo\.toml|package\.json)$", p)]

    if not names and not moved:
        if program:
            return dict(
                action="wait",
                reason=f"the program changed since {tag} ({program[0]}"
                + (f" and {len(program) - 1} more" if len(program) > 1 else "")
                + ") and CHANGELOG.md has no entry under [Unreleased]",
            )
        return dict(action="none", reason=f"nothing since {tag} reaches a user")

    if bump == "auto":
        blocking = [name for name in names if name.lower() not in PATCH_SECTIONS]
        if blocking:
            return dict(
                action="wait",
                reason=f"[Unreleased] has {', '.join(blocking)}: a person chooses minor or major",
            )
        if not names and program:
            return dict(
                action="wait",
                reason=f"the program changed since {tag} ({program[0]}) beside the "
                "dependencies, and CHANGELOG.md has no entry under [Unreleased]",
            )
        bump, why = "patch", "only fixes" if names else "only dependencies"
    else:
        why = "chosen by a person"

    major, minor, patch = key(current)
    version = {
        "patch": f"{major}.{minor}.{patch + 1}",
        "minor": f"{major}.{minor + 1}.0",
        "major": f"{major + 1}.0.0",
    }[bump]
    return dict(action="release", version=version, tag=f"v{version}", reason=f"{bump}: {why}")


def apply(decision, date):
    files = project()
    path = pathlib.Path("CHANGELOG.md")
    text = path.read_text()
    version = decision["version"]
    headings = HEADING.findall(text)
    if not headings:
        raise Stop("CHANGELOG.md has no release heading to follow")
    if version in [number for _, number in headings]:
        raise Stop(f"CHANGELOG.md already has a heading for {version}")

    body, names = unreleased(text)
    moved = moved_dependencies(files, files_tag(files))
    if moved and "dependencies" not in [name.lower() for name in names]:
        body = (body + "\n\n### Dependencies\n\n" + "\n".join(moved)).strip()

    # `v` or no `v` in the heading: as the newest one here has it.
    heading = f"## [{headings[0][0]}{version}] \u2014 {date}"
    released = f"## [Unreleased]\n\n{heading}\n\n{body}\n\n"
    if UNRELEASED.search(text):
        text = UNRELEASED.sub(lambda _: released, text, count=1)
    else:
        first = HEADING.search(text).start()
        text = text[:first] + released + text[first:]
    path.write_text(text)
    files.write(version)


def files_tag(files):
    return f"v{files.version}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("command", choices=["plan", "apply"])
    parser.add_argument("--bump", choices=["auto", "patch", "minor", "major"], default="auto")
    parser.add_argument("--date", help="YYYY-MM-DD, today in UTC by default")
    args = parser.parse_args()
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    try:
        decision = plan(args.bump)
        if args.command == "apply":
            if decision["action"] != "release":
                raise Stop(decision["reason"])
            apply(decision, args.date or today)
    except Stop as stop:
        print(f"release.py: {stop}", file=sys.stderr)
        return 1

    print(f"{decision['action']}: {decision.get('tag', '-')} ({decision['reason']})")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            for name in ("action", "version", "tag", "reason"):
                out.write(f"{name}={decision.get(name, '')}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
