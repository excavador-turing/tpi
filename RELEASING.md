# Releasing

Write a changelog entry with your change, under `## [Unreleased]` in
`CHANGELOG.md`. The heading you choose decides what happens after the merge.

| Entry under | What happens | Who decides |
|---|---|---|
| `Fixed`, `Security` | a patch release the next night | the person who merges the fix |
| `Added`, `Changed`, `Removed`, anything else | nothing, until a person starts the release | the person who starts it, and picks minor or major |
| no entry, only the lock file moved | a patch release the next night; the list of dependencies is written for you | the person who merges the update |
| no entry, but the program changed | nothing; the nightly run says an entry is missing | |

**Merging a fix is the decision to release it.** There is no second question and
no "release" pull request. If a fix has to wait, do not merge it yet, or pause
the nightly run (below). A fix that can break somebody's script belongs under
`Changed`.

A fix waits when a feature is under `[Unreleased]` too. Release them together.

## A minor or a major release

    gh workflow run cut-release.yaml --repo excavador-turing/tpi -f bump=minor

Add `-f dry_run=true` to see the answer without writing anything. Locally,
`scripts/release.py plan` gives the same answer.

## What the workflow does

1. `scripts/release.py` reads `CHANGELOG.md` and decides.
2. It stops if CI on that commit is not green.
3. It writes the version and the heading, commits to `hive` and tags, in one
   push. If `hive` moved in between, nothing is pushed.
4. It starts `release.yml` on the tag, which builds and publishes.

`BMC-Firmware` looks for new releases by itself and opens a pull request there.
Nothing reaches a board before a firmware release.

## Pause, and by hand

- Pause: set the repository variable `AUTO_RELEASE` to anything but `true`.
  Without it the nightly run does nothing. Starting it by hand still works.
- By hand: bump the version and the heading in a pull request, merge, and push
  the tag, as before. The nightly run sees a version without a tag and leaves
  it alone.
- The tag is there and the release did not start:
  `gh workflow run release.yml --repo excavador-turing/tpi --ref vX.Y.Z`
- The release workflow at that tag is itself broken: fix it on `hive`, then
  `gh workflow run release.yml --repo excavador-turing/tpi -f tag=vX.Y.Z`
- A bad release: do not move or delete the tag. Fix it and release the next
  patch.

`scripts/release.py`, its test, `cut-release.yaml` and this file are the same in
`bmcd`, `tpi` and `BMC-UI`, except for names. Change them together.
