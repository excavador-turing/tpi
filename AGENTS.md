# AGENTS.md

Short rules for AI agents. People follow the same rules. If this page and the documents disagree, the
documents win; then correct this page.

## What this is

tpi is the command line tool for the Turing Pi 2 board. The same program runs on your computer and on the board.

The full rules are in [BMC-Firmware](https://github.com/excavador-turing/BMC-Firmware/blob/hive/AGENTS.md).
They hold here too. Problems and ideas go to its issues and discussions.

## Check

`devbox run -- just check` runs formatting, lints and all tests. The build for the board has fewer features:
check it with `just build-onboard`.

## How a change lands

- A pull request against `hive`, the branch that is built and released. `master` follows upstream.
- The heading of the changelog entry decides what happens. **A merged `Fixed` or `Security` entry is released the next
  night by itself.** `Added`, `Changed` and `Removed` wait until the maintainer starts a release. See [RELEASING.md](RELEASING.md).
- No force push. Nothing is merged while a firmware test version waits for its final release.
