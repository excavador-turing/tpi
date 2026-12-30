# Changelog

`tpi`, the command line for a Turing Pi 2 BMC, as built by this fork.
Upstream's history is in the git log; this file starts where the fork
diverges, at 1.0.7.

The tool ships twice from one source: as release binaries for five targets, and
as a Buildroot package inside the firmware (`--features localhost,native-tls`),
where it talks to `127.0.0.1` without credentials. The two float
independently, so being a release behind the board it points at is normal and
every fork command says so rather than failing with the daemon's parameter
error.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [v3.7.0] — 2026-12-30

### Added

- **`tpi syslog show` and `tpi syslog set`** read and change the collector
  that receives the BMC's system log. `set --enable` takes `--collector`,
  and optionally `--collector-port` (514 if omitted) and `--protocol udp|tcp`
  (`udp` if omitted). `--host` and `--port` already name the board tpi talks
  to. `set --disable` stops sending and keeps the last host, port and
  protocol. Traffic to the collector is plaintext. A name typed at a failed
  login is logged. With UDP, boot lines can be lost. A board whose daemon
  has no `/api/bmc/syslog` is told that, rather than a raw 404. An IPv6
  collector is written in brackets, as `[IPv6]`.

## [v3.6.0] — 2026-12-29

### Added

- **`tpi otlp show`, `set`, `off` and `test`** let the board send its log
  records to an OpenTelemetry collector or another OTLP/HTTP receiver. The
  export is off until you turn it on with `set`. `set` takes the URL, a CA certificate from a file and headers. A header value is a
  secret: `tpi` asks for it without showing it, or reads it from a file or
  stdin, never from an argument. `off` keeps the settings. `test` sends one
  record and exits 1 if the server did not take it. They need bmcd v2.60.0 or
  newer on the board. For the idea
  [#22](https://github.com/excavador-turing/BMC-Firmware/discussions/22).

## [v3.5.0] — 2026-12-28

### Added

- **`tpi password`** changes the password of the board's account. It asks for
  the new password, or reads it from a file or a pipe, never from an argument.
  It logs in with the current password first and sends the new one a single
  time. If the answer is not clear, it says that the password may have been
  changed. It needs bmcd v2.36.0 or newer on the board. The README shows how to
  change the password, or add an SSH key, on several boards in a loop. For the
  idea [#29](https://github.com/excavador-turing/BMC-Firmware/discussions/29);
  thank you to danste22 ([@danste22](https://github.com/danste22)), who made it
  a part of the plan for hardening
  ([#173](https://github.com/excavador-turing/BMC-Firmware/discussions/173)).

### Changed

- After too many failed logins, every command says when to try again.

### Fixed

- In a prompt, Ctrl or Alt together with a letter no longer types that letter.
  In a hidden password it went unseen.
- **A failed login prints the board's reason when bmcd answers 400 or 401.**
  Until now only 403 did that. A newer bmcd answers a refused login with 401,
  so an older `tpi` talking to that board shows `Unexpected status code 401`
  instead of the reason. This `tpi` still prints the reason when a board
  answers 403.
  By danste22 ([@danste22](https://github.com/danste22),
  [#58](https://github.com/excavador-turing/tpi/pull/58)). Thank you.

## [v3.4.0] — 2026-12-26

### Added

- **`tpi tls acme show`, `set`, `renew` and `off`** let the board get its
  certificate from your own certificate authority with ACME and renew it by
  itself. `set` takes the CA's directory address, its root certificate from a
  file and the names to ask for; an EAB key is read from a file or from stdin,
  never from an argument. With `--wait`, `set` and `renew` print the new
  certificate's end date, or the CA's error and exit 1. They need bmcd
  v2.57.0 or newer on the board.

## [v3.3.0] — 2026-12-25

### Added

- **`tpi ssh-key list`, `add` and `remove`** manage the SSH keys that may log
  in as `root` on the BMC. `add` takes a public key from a file, or from stdin
  with `-`. `remove` takes the fingerprint and asks first; `--yes` skips the
  question. They need bmcd v2.56.0 or newer on the board.

## [v3.2.0] — 2026-12-25

### Added

- **`tpi firmware slots`** shows both firmware slots: what runs, what a
  rollback lands on, what is staged for the next boot, and what the last
  update check said. `--json` prints the board's answer. It needs bmcd 2.4.0
  or newer.
- **`tpi nodes`** shows each node's name, module name and how long it has been
  powered on. `--json` prints the board's answer. It needs bmcd 2.3.5 or newer.
- **`tpi eth status`** shows link, speed and duplex of every switch port.
  `--json` adds the byte and error counters. It needs bmcd 2.4.0 or newer.
- **`tpi firmware install --allow-downgrade`** lets the board install a version
  that is not newer than the running one. It still asks before it installs.

### Fixed

- **`tpi reboot --help` is up to date for a v2.4 board.** It said a reboot
  always power-cycles the compute modules there. With firmware v2.65.0 or
  newer they keep their power when the reboot is a kexec, which is the normal
  case. A reboot through U-Boot still power-cycles them.
- **`tpi firmware list` no longer says "reboot to take it" for an update that
  will not boot**, when only a note about it is left on the board.

### Changed

- **A release no longer waits for a Mac.** GitHub sometimes has no free Mac
  machine for hours. The Linux and Windows files are published without it, and
  the two Mac files are added when there is one, usually within a day. This is
  also how v3.1.1 gets its missing file for Intel Macs.

## [v3.1.1] — 2026-12-24

### Fixed

- **`tpi ... | head -1` no longer panics.** When the reader of its output goes
  away, `tpi` stops without a message and exits 141, as a program that
  `SIGPIPE` ended does.

## [v3.1.0] — 2026-12-24

### Changed

- **A legacy call, the y/N prompt, a cache path and `--json` each exist once.**
  `fork::get` and `fork::set` are `fork::call` with `opt`. Tokens and pins
  share `cache::cache_path`. `--json` prints through `printed_json`. The
  address command still checks the daemon version first; the switch does not,
  and its path calls still rely on the board's answer.
  ([#45](https://github.com/excavador-turing/tpi/pull/45), thanks
  [@danste22](https://github.com/danste22))

### Fixed

- **`TPI_OUTPUT_JSON=1` works.** Only `true` and `false` were accepted, and any
  other value stopped every command, as `TPI_INSECURE=1` did before 3.0.0.

## [v3.0.0] — 2026-12-24

Safer logins, and failures that exit non-zero. This release is
[@danste22](https://github.com/danste22)'s (Daniel Steinhauf) work, carried in
with every commit kept under Daniel's authorship, and small review fixes on
top. Thank you, Daniel.

It is 3.0.0 because, like 2.0.0, it can break a script.

### Before you upgrade

On the board itself `tpi` still needs no login and prints no new warning; only
the exit code and the export file below apply there. Check your scripts for
these:

- **`-a v1` with a login** now stops with an error, because it sends the
  password over plain HTTP. Drop `-a v1` if the board has HTTPS. Otherwise add
  `--allow-cleartext-auth`, or set `TPI_ALLOW_CLEARTEXT_AUTH=1`.
- **A refused command exits 1.** `power`, `usb`, `uart`, `cooling`, `eth`,
  `advanced`, `info` and `reboot`, and an upload over `-a v1`, used to exit 0
  when the board refused. The reason is now on stderr, and with `--json`
  nothing is printed on stdout. Handle the exit code, above all under `set -e`.
- **`--insecure` (or `TPI_INSECURE`) no longer uses the saved login.** A
  script that relied on it is asked for a password. Pin the certificate once
  with `--pin` and drop `--insecure`, or give `--user` and `--password-file`.
- **New warnings on stderr** for `--insecure`, and for `--password` and
  `TPI_PASSWORD`. They matter if a script mixes stderr into the output or
  treats it as a failure. `--password-file` and `--password-stdin` do not warn.
- **`config export --file` writes a file only its owner can read.** If another
  user reads it, a backup job for example, run `chmod` after the export.

### Added

- **`--password-file` and `--password-stdin`.** A script can pass the password
  without putting it in the process list or the shell history. The file is
  refused when the group or anyone else can read or write it. An exported
  `TPI_PASSWORD` is ignored when one of them is given. `--password` and an
  inline `TPI_PASSWORD` still work, and each prints a warning on stderr.
  ([#39](https://github.com/excavador-turing/tpi/pull/39))

### Changed

- **`config export --file` writes the file as mode 0600.** The export names
  the board, its time sources and its node settings. It was created with
  `std::fs::write`, which is world-readable under a normal umask. It now goes
  through the same private-file helper as the token cache, including when it
  replaces a file that already exists. A link, a pipe or `/dev/stdout` is
  written through, not replaced. ([#41](https://github.com/excavador-turing/tpi/pull/41))
- **Breaking: `-a v1` does not send a password unless `--allow-cleartext-auth` is set.**
  The v1 API is plain HTTP, so a login posts the username and password where
  anyone on the path can read them. Without the flag, tpi exits before it
  prompts or posts, and the error names the flag. With the flag, tpi warns on
  stderr first. v1.1 over HTTPS is unchanged. ([#38](https://github.com/excavador-turing/tpi/pull/38))
- **Breaking: `--insecure` warns, and does not touch the token cache.** The flag and
  `TPI_INSECURE` turn verification off for every host. tpi now says so on
  stderr, once per run, and it neither reads nor writes the saved login token
  while verification is off. A failure to write the cache, on a verified run,
  is reported on stderr so `--json` stays valid. ([#40](https://github.com/excavador-turing/tpi/pull/40))

### Fixed

- **Breaking: a refused legacy command exits non-zero.** `tpi power` and the other
  legacy commands used to print bmcd's refusal and exit 0, because only a
  JSON `response` key was checked. The HTTP status is now an error, read the
  same way as the newer commands. A problem+json `detail` is that message
  when the body has no `response` key, which is what a factory-password board
  sends. A malformed envelope is an error rather than a success.
  ([#43](https://github.com/excavador-turing/tpi/pull/43))
- **Unexpected legacy payloads are errors instead of panics.** A missing key,
  a value of the wrong type, or an empty array used to abort with a backtrace.
  `tpi uart get` does that when a node's serial port failed to open. ([#43](https://github.com/excavador-turing/tpi/pull/43))
- **Login, upload and other posts send the tpi User-Agent.** `Request::new`
  set it, and `to_post` built a fresh request without copying it. The v1
  upload and the login post went out with the client directly and sent none.
  One constructor now copies the header, and the client carries it as its
  default. ([#44](https://github.com/excavador-turing/tpi/pull/44))
- **Breaking: a refused v1 upload exits non-zero.** The response status was discarded
  and the command returned success. ([#44](https://github.com/excavador-turing/tpi/pull/44))
- **`TPI_INSECURE=1` works.** The README has always said so, but only `true`
  and `false` were accepted, and any other value stopped every command.

### Security

- **Server text is stripped of terminal control characters before it is
  printed.** A BMC can put an escape sequence in a file name, a reason, a
  power value or an error body. tpi now drops C0 controls other than tab and
  line endings, and drops DEL, C1, a carriage return in the middle of a line
  and the Unicode direction controls, on the way to the terminal. The UART byte
  stream is unchanged. ([#42](https://github.com/excavador-turing/tpi/pull/42))
- **`serde_json` 1.0.157, from 1.0.154.** Three advisories against the
  older version: deserializing a `RawValue` from a `Map` skipped JSON
  validation
  ([RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649)),
  parsing a `Value` from untrusted input could overflow the stack
  ([RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650)),
  and a `bool` map key could produce an error message that is not UTF-8
  ([RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659)).
  tpi parses the JSON bodies of BMC responses with it. Only `Cargo.lock`
  changes. ([#46](https://github.com/excavador-turing/tpi/pull/46))

## [v2.1.0] — 2026-11-25

Update safety. `tpi firmware unstage` is new, and `--force` on `install` now
says what it does. Thank you to Daniel Steinhauf
([@danste22](https://github.com/danste22)), who asked for the cancel in
BMC-Firmware#124, and to Adrian Berger
([@adberger](https://github.com/adberger)), whose simulation found that
`install --force` was refused by the board it was offered by (#128).

Thank you, [@danste22](https://github.com/danste22), for
[BMC-Firmware#123](https://github.com/excavador-turing/BMC-Firmware/issues/123),
which found the AUR workflow that never ran and the install instructions that
pointed at upstream.

### Added

- **`tpi firmware unstage` cancels a staged update**
  (BMC-Firmware#124, Daniel Steinhauf). The next boot starts the firmware that
  is running. It names what it cancelled, says so when nothing was staged (that
  is not an error), and says when it removed the note of an update that was
  never armed, which is what a power cut during the first boot of an update
  leaves behind (BMC-Firmware#131). The board refuses with its own reason, and
  nothing changes, while an install is still writing or while the new firmware
  is being checked on its first boot. `--json` prints the slots after the
  cancel. Needs bmcd 2.51.0 or newer on the board; an older one is told so
  instead of answering "Invalid `type` parameter".

### Removed

- **The AUR workflow, and the files only it used.** `aur_upload.yml` was meant
  to publish each release to the AUR packages `tpi`, `tpi-bin` and `tpi-git`.
  It never ran (the release is created with the default `GITHUB_TOKEN`, and
  GitHub does not start other workflows from events that token causes, so
  `release: created` never fired), it could not have published (those packages
  belong to upstream's maintainer, and the deploy key is theirs), and it would
  have built the wrong thing (its sources point at `turing-machines/tpi`, where
  this fork's tags do not exist; a local replay also showed the `tpi-git` job
  failing on an empty `pkgver` and `entry_point.sh` writing `sha256sums`
  twice). Gone with it: `scripts/ci/PKGBUILD`, `scripts/ci/PKGBUILD.bin` and
  `scripts/ci/entry_point.sh`. `scripts/ci/install` stays, `release.yml` uses
  it. This supersedes BMC-Firmware#111, which pinned the actions of the
  workflow that is now removed. (BMC-Firmware#123)

### Changed

- **`install --force` cancels what is staged, then installs**
  (BMC-Firmware#128, Adrian Berger). The flag is unchanged; the board now does
  the same on `firmware_install` as it already did for an uploaded image. If the
  install fails nothing is staged, and `unstage` cancels without installing.
- **The install instructions point at this fork.** The README's Installation
  section listed channels that all install upstream `tpi` 1.0.x: the binaries
  and apt repository at `firmware.turingpi.com`, `cargo install tpi`
  (crates.io) and the AUR. It now names this fork's GitHub releases (archives,
  `.deb` and `SHA256SUMS`), `cargo install --git
  https://github.com/excavador-turing/tpi` and a build from source, and says in
  one paragraph that the packages elsewhere are upstream's and cannot change
  state on a board running bmcd 2.49.0 or later. (BMC-Firmware#123)

## [v2.0.1] — 2026-11-24

A refactor, with no change in behaviour. Thank you,
[@danste22](https://github.com/danste22).

### Changed

- **The token and certificate-pin file helpers exist once.** `private_dir`,
  `write_private` and the endpoint key lived twice, in `request.rs` and in
  `tls_verify.rs`; they are now in `src/cache.rs` and both modules use them
  from there. Token and pin files keep their names, paths and modes (0600
  files, 0700 directories) and are still written through a rename. Authored by
  [@danste22](https://github.com/danste22) in
  [#33](https://github.com/excavador-turing/tpi/pull/33), for BMC-Firmware
  [#115](https://github.com/excavador-turing/BMC-Firmware/issues/115).

## [v2.0.0] — 2026-11-24

A security release. Every fix here comes from
[@danste22](https://github.com/danste22)'s review of the client
(BMC-Firmware [#90](https://github.com/excavador-turing/BMC-Firmware/issues/90),
[#92](https://github.com/excavador-turing/BMC-Firmware/issues/92),
[#94](https://github.com/excavador-turing/BMC-Firmware/issues/94),
[#98](https://github.com/excavador-turing/BMC-Firmware/issues/98),
[#99](https://github.com/excavador-turing/BMC-Firmware/issues/99),
[#101](https://github.com/excavador-turing/BMC-Firmware/issues/101)), carried
in as pull requests here with his commits kept under his authorship. Thank
you, Daniel.

It is 2.0.0 because certificate verification breaks scripts: see
"Upgrading: certificate verification" in the README.

### Changed

- **Breaking: `tpi` verifies the board's certificate.** The client used to
  accept any certificate, so a peer answering to the board's name received the
  password and the token. A self-signed board is now accepted once its SHA-256
  fingerprint is given with `--pin` (or `TPI_PIN`), after you compared it with
  BMC-UI (Security, Certificates) or the board's console. tpi then remembers
  the board's public key per scheme, host and port, so a renewal that keeps
  the key keeps the pin. `--insecure` (or `TPI_INSECURE`) skips the check.
  Every existing script needs one pin per board. The localhost build skips only
  for `127.0.0.1` and `::1`. ([#21](https://github.com/excavador-turing/tpi/pull/21),
  carried on as [#27](https://github.com/excavador-turing/tpi/pull/27))
- A refused certificate prints the endpoint, the fingerprint it presented,
  where to compare it, the command to pin it and the pin file. A changed key
  shows both fingerprints. Every error prints its whole cause chain.
- A stored pin is strict and wins over a CA-signed chain. Deleting its file,
  whose path the refusals print, forgets it.
- **Breaking: the login token is cached per board.** One file per
  `scheme://host:port`, mode 0600, in a directory mode 0700, and sent only
  back to the host that issued it. After the update you log in once again, per
  board. Over plain `http` no token is kept or sent, so the password is asked
  on every call. The old shared `tpi_token` is removed.
  ([#22](https://github.com/excavador-turing/tpi/pull/22), carried on as
  [#29](https://github.com/excavador-turing/tpi/pull/29))
- State changes go as POST. A board that answers 405, an older bmcd, gets the
  identical request once more as GET. The localhost build (the one on the
  board) sends the board's own token, `/run/bmcd/local-token`, to `127.0.0.1`
  or `::1` when no credentials are given; a name such as `localhost` is not
  enough. ([#26](https://github.com/excavador-turing/tpi/pull/26), carried on
  as [#31](https://github.com/excavador-turing/tpi/pull/31))
- tpi is built on reqwest 0.13 with the ring crypto provider, as before; unused
  crates are gone, `cargo deny` also checks advisories, and the release
  binaries are size-optimised.
  ([#25](https://github.com/excavador-turing/tpi/pull/25), carried on as
  [#28](https://github.com/excavador-turing/tpi/pull/28))

### Fixed

- **A failed `tpi flash` exits 1.** It exited 0 when the flash did not finish.
  ([#24](https://github.com/excavador-turing/tpi/pull/24), carried on as
  [#30](https://github.com/excavador-turing/tpi/pull/30))
- Editing a non-ASCII character at the password prompt no longer panics, and
  Ctrl+C at the prompt aborts instead of returning what was typed. A 401 is
  retried once, and not after an upload body was sent.
- The lockfile is refreshed inside the current requirements.
  ([#23](https://github.com/excavador-turing/tpi/pull/23))

### Added

- The release carries a `SHA256SUMS` file beside the archives and packages;
  check a download with `sha256sum -c SHA256SUMS --ignore-missing`. The
  release workflow no longer uses the archived `actions-rs` actions, and every
  action is pinned by commit.

## [v1.11.1] — 2026-11-21

`tpi reboot --help` says what is true of both board revisions.

### Fixed

- **`tpi reboot --help` now says what happens on both board revisions.** It
  claimed the compute modules keep running throughout. That is true on a v2.5
  board, where the daemon adopts the live power state; on a v2.4 board a BMC
  reboot power-cycles all four modules. Help text only.

## [v1.11.0] — 2026-11-20

`tpi network switch` can set up an LACP uplink. It is
[@danste22](https://github.com/danste22)'s work
([#16](https://github.com/excavador-turing/tpi/pull/16)), carried on as
[#17](https://github.com/excavador-turing/tpi/pull/17) with his commit kept
under his authorship, and review fixes on top. Thank you, Daniel.

### Added

- **`tpi network switch` LACP uplink.** `--preset flat-lag` / `trunk-lag`, or
  `--second-uplink lag` on `flat` / `trunk`, send the board
  `{"preset":"flat|trunk","second_uplink":"lag"}` so ge0+ge1 become LACP
  `bond0`. `show` and `presets` now print the port table under flat+lag too,
  so `bond0` is visible, and say that ge0 and ge1 are the bond's members
  (their empty rows are not a fault). Needs a bmcd that accepts
  `second_uplink: lag` (and ifupdown-ng's bond executor to confirm), and LACP
  on both ports of the switch at the other end. (thanks [@danste22](https://github.com/danste22), [#16](https://github.com/excavador-turing/tpi/pull/16)/[#17](https://github.com/excavador-turing/tpi/pull/17))

- **`tpi network switch apply --replace-hand-written`.** LACP needs `bond0`
  declared in `/etc/network/interfaces`, so over a hand-written file the board
  refuses it with a 409. With the flag the request carries
  `replace_hand_written: true`, and a confirmed change replaces the file
  (the board keeps a copy beside it). Without it, that 409 now says so in
  `tpi`'s words and names the flag; the 409 for a `bond0` the board did not
  make says how to remove it. Every other change needs neither. (review of [#16](https://github.com/excavador-turing/tpi/pull/16))

### Changed

- **`--preset flat --second-uplink redundant|off` is refused.** It used to be
  ignored without a word; flat takes only `--second-uplink lag` (or
  `--preset flat-lag`). `--preset split` refuses `--second-uplink` as well.
  (thanks [@danste22](https://github.com/danste22), [#16](https://github.com/excavador-turing/tpi/pull/16)/[#17](https://github.com/excavador-turing/tpi/pull/17))

## [v1.10.0] — 2026-09-21

### Added

- **`tpi network address show | apply | confirm | revert`.** The BMC's own
  address from the command line: `apply --dhcp`, or `apply --static
  192.168.1.20/24 --gateway 192.168.1.1 --dns 192.168.1.1`, applied and NOT
  kept until `confirm` reaches the board at the new address -- run it as a
  new invocation with `--host <new address>`. A confirmation from a shell on
  the board is refused, as the switch's is. Needs bmcd 2.38.0.
- **`tpi ntp` prints what chrony thinks of each source**: state (`selected`,
  `combined`, `excluded`, `unreachable`, `falseticker`), stratum, how many of
  the last eight polls answered, the offset -- and, when nothing is selected,
  one sentence on what `unreachable` and `falseticker` mean. "NOT
  synchronised" on its own sent a user to Discord with nothing to act on.

## [v1.9.0] — 2026-09-20

### Changed

- **A refusal in `application/problem+json` prints its sentence**, not the
  whole object. Every path on the fork's own endpoints refuses in that shape
  and puts the message in `detail`; this read only the legacy wrapper, so a
  perfectly clear refusal came out as escaped JSON and read like a parser
  error.

- **A board still on its factory password says so in its own words.** It
  refuses almost every call, and the bare refusal read as a permissions
  problem with whatever was asked for. It is not — it is a board that has not
  been set up — so it gets its own message, with the one thing that fixes it.

  Recognised by the problem document's title, never by the status: 403 is also
  what a wrong password and a refused switch confirmation answer, and matching
  on the status would have told somebody confirming a switch change from the
  board's console to go and change their password.

### Added

- **`tpi network switch show --table`** — the running document alone, as JSON,
  and nothing else. The other half of `apply --table`, so that editing a
  layout by hand is a round trip rather than a transcription:

  ```
  tpi network switch show --table > mine.json
  $EDITOR mine.json
  tpi network switch apply --table mine.json
  ```

  Starting from what the board is running, rather than from a blank file,
  means the ports you did not mean to change keep what they already had.

  A board whose answer carries no document is an error here rather than an
  empty file: an older daemon answers an unrouted path with 200 and
  `index.html`, and writing that into the file somebody is about to apply
  would be worse than saying so.

- **VLAN names are shown where VLAN numbers are.** `20 (nodes)` rather than
  `20`, wherever the document the board sent carries a name for it. The number
  comes first and is never replaced — it is what `bridge vlan show` prints and
  what the router is configured with, so output that hid it could not be
  checked against anything.

### Changed

- **`apply` and `show` now say where a confirmation has to come from.** One
  line under the confirm command:

  > Confirm from this machine, or from the board's interface. A confirmation
  > sent from a shell on the board itself is refused: it crossed no switch
  > port, so it would prove nothing.

  The daemon refuses it outright; this is the version somebody reads before
  they try. Both say the same thing, in the same words, on purpose.

### Added

- **`tpi network switch`** — `show`, `presets`, `apply`, `confirm`, `revert`.
  The command line for the on-board switch.

  `apply` takes `--preset flat|split|trunk` or `--table file.json`, with
  `--mgmt-vid`, `--node-vid` and `--second-uplink` for trunk, and `--window`
  for the confirm window.

  It prints what it has done in the terms that matter: the change is on the
  switch and **not kept**, the board will put the previous configuration back
  unless you confirm, and the countdown starts when the uplink forwards rather
  than now. The confirm command is printed ready to paste, because the moment
  you need it is the moment the page you were reading may have gone.

  `confirm` is a separate invocation on purpose. That is the proof: if it can
  reach the board, the new configuration works.

  Trunk's two VLAN identifiers are refused here rather than at the board when
  they are missing or equal. They are the operator's — the router on the other
  end has to agree, and this tool cannot know what is free there.

  `presets` never expands anything itself. A client that expanded a preset
  would eventually disagree with the board about what it means, and that
  disagreement is a board nobody can reach.


### Added

- **`tpi tls show`, `tpi tls install --cert --key` and `tpi tls reset`.** The
  certificate the board serves over HTTPS, readable and replaceable from the
  command line. For anyone running their own CA who wants a board a browser
  opens without a warning — and a serial console that works, since a
  click-through exception does not cover the console's WebSocket.

  `show` prints the subject, issuer, validity, key type, the names the
  certificate asserts and its fingerprint. It says in words whether the board
  issued the certificate, and therefore renews it, or whether somebody
  installed one and renewal is now their job.

  `install` reads both files and checks their shape before contacting the
  board: `--cert` and `--key` swapped, or one file holding both halves. The
  board validates properly and refuses before writing anything; this is about
  the message. A combined file is refused outright, because sending it would
  put the private key in the field the board treats as public.

  `reset` removes an installed certificate and has the board issue its own.

  These are the only commands that do not go through the legacy dispatcher.
  That is the daemon's decision: it writes every mutating legacy query to the
  audit log in full, so a private key sent that way would be recorded in clear
  on the board.

  A board whose daemon is too old is reported as an old daemon rather than
  with whatever it happened to answer. There is no version gate, because the
  board's own answer costs nothing and cannot be wrong about the board.

  Two answers mean the same thing, and both are handled. A later daemon may
  route these paths and reply `404`; today's does not — bmcd serves the web
  interface from the same listener and falls back to `index.html` for anything
  it does not route, so an older board replies **200 with a page of HTML** and
  the only symptom is JSON that will not parse. Reading the status alone would
  quote a page of markup at you instead of one sentence.

## [1.8.0] — 2026-09-11

### Fixed

- **`tpi reboot --help` said the compute modules lose power. They do not.**
  The daemon's own summary says the opposite, and every firmware flash this
  estate has done measured it: all four modules stayed powered and their
  Kubernetes nodes never restarted. A warning that overstates the blast radius
  talks people out of a reboot they should do.

- **`tpi power status` broke on a rail the board could not read.** The daemon
  answers `"Unknown"` as a third value — its own schema says so — and the
  printer parsed straight to a number, so such a board produced
  `invalid digit found in string` and a raw JSON dump. That is exactly the
  board you would be running this against.

### Added

- **`tpi health`** — uptime, load across the three windows, memory including
  the daemon's own resident set, NAND eraseblocks available and bad, and
  whether the clock is *actually* disciplined rather than merely configured,
  with its offset.

- **`tpi sdcard [path]`** — what is on the microSD card and what can be
  written to a module. The companion to `tpi flash --local`, which until now
  required the operator to know a path and type it correctly for the most
  destructive thing this board does. A non-candidate is listed **with its
  reason** rather than hidden: a `.tpu` says it is BMC firmware and belongs on
  the firmware page.

  Every field was read off a board rather than assumed — the first draft used
  `load1` and `free_eraseblocks`, neither of which the daemon sends, and an
  absent key prints nothing, so the mistake would have been silent.


## [1.7.0] — 2026-09-11

### Fixed

- **Renaming a board does not move its metrics history, and the tool stops
  saying it does**. `tpi hostname <name>` told the operator, on
  success and in `--help`, that the metrics `instance` label changed with the
  rename and that a Prometheus history would not follow the board across it.

  Measured on a board rather than reasoned about: the daemon's exposition is
  190 lines with **zero** occurrences of `instance` or `hostname`, and the
  board's own name appears nowhere in it. The labels it emits are `device`,
  `kind`, `name`, `node`, `port`, `result`, `sensor`, `slot`, `state`,
  `version` and `volume`. `instance` is assigned by whatever scrapes the
  board.

  So renaming moves nothing, and editing the scrape label moves everything.
  The warning was written from a worry rather than from what the daemon emits,
  and it survived a real rename of two boards without anyone checking.


## [1.6.0] — 2026-09-10

### Changed

- **`firmware install` no longer resolves the version before posting it.** The
  cached listing now informs the confirmation line; it cannot refuse.

  The refusal existed because of a comment claiming the board "would accept a
  source/version pair that offers nothing and fail later, in the middle of a
  download". Measured on a board: the daemon answers **400 in 0.48 s** with
  `tpi-selfupdate: cannot fetch SHA256SUMS for v9.9.9`, before any download,
  staging nothing. The refusal protected against nothing.

  It cost something real, though. The listing is a cache that lags a release by
  up to half an hour, and `firmware check` reads a different cache with its own
  timing, so `check` printed `install it with: tpi firmware install <v>` and
  the next command rejected it. That is now impossible, because install has no
  opinion to disagree with.

  1.5.0 and 1.5.1 both tried to fix this by making the stale listing fresh —
  1.5.0 inertly, 1.5.1 by waiting up to three minutes. Both were the wrong
  shape. **The board is the authority on what the board can fetch.**

  When the listing does not carry the version, the source is chosen in order:
  `--source`; the source the running firmware came from; the only remote
  source. A local source is never guessed — a version absent from the listing
  cannot be the file on the SD card. Ambiguity asks.

### Fixed

- **`firmware list --refresh` could tell you a stale listing was current.** It
  waited 30 attempts of 2 s, then gave up and printed the previous listing with
  nothing said, indistinguishable from a fresh one. Polls timed on a board took
  74 s, 78 s and 140 s, so a minute was short of even the ordinary case.

  The bound is four minutes, it says so when it gives up, and it names the
  timestamp of what it is showing.

- **`firmware list` never showed how old the listing was.** It does now, on
  every run, refreshed or not. The daemon had always sent the age; the client
  discarded it.

## [1.5.1] — 2026-09-09

### Fixed

- **1.5.0's fix did not work; this one does**. 1.5.0 asked the board
  to re-poll its sources and resolved against the answer. But
  `firmware_available&refresh=1` **does not fetch** — the daemon spawns the
  poll and returns the cached list immediately, with `refreshing` set. So the
  second resolution ran against exactly the same stale list as the first, and
  the change was inert.

  Confirmed on the board: a forced request came back in one second carrying the
  same `checked_at` it had before the call.

  `install` now waits for the poll to land before re-resolving. The predicate
  is `checked_at`, which advances exactly once a poll completes, so it can
  actually be false while the poll runs — which is what 1.5.0 never checked.
  The wait is bounded at 180 s; a refusal that hits that bound says so rather
  than claiming no source has the version.

  Measured on the board, same command, same question, a version that exists
  nowhere:

  | build | elapsed | `checked_at` |
  |---|---|---|
  | 1.5.0 | 1 s | unchanged |
  | 1.5.1 | 58 s | 20:50:57 → 20:52:11 |

  The deadline is a measurement too: a poll over four sources took 78 s, where
  the daemon's own comment says 16. There is a test asserting the bound clears
  it, so shrinking it cannot silently bring the wrong refusal back.

## [1.5.0] — 2026-09-09

> **This release does not do what the entry below says.** The retry it added is
> inert, for the reason in 1.5.1. Kept as written, because the mistake is more
> useful on the record than tidied away.



### Fixed

- **`firmware install` no longer refuses the command `firmware check` just
  printed**. The two read different caches with independent timing:
  `check` asks the board's update checker, which reaches GitHub, while
  `install` resolved the requested version against the firmware catalogue,
  whose entries are fresh for half an hour. For up to that long after a
  release, one could see it and the other could not.

  Reproduced on a board at 18:57:03 UTC, twenty-seven seconds after v2.16.0
  published: `check` printed `install it with: tpi firmware install v2.16.0`
  and exited 10; the very next command answered `no source offers v2.16.0`
  and exited 1.

  `install` now re-resolves against a forced poll before believing that no
  source has the version. The successful path is unchanged and pays nothing;
  only the request that was about to be refused waits for the fan-out, which
  is nothing against a firmware download. Aligning the two cache lifetimes was
  considered and rejected: the checker saw the release immediately despite a
  nominally longer cache, so their states are independent and no ordering
  between them can be assumed.

  The refusal itself stays. Posting an unresolved version to the board would
  fail in the middle of a download instead of before it starts.

## [1.4.0] — 2026-09-09

### Removed

- **`tpi metrics show | rotate`**. The metrics token is gone from
  the daemon: `/metrics` moved to its own listener on port 9110 that takes no
  credential, so there is nothing left to show or rotate. A script that calls
  this now gets a clear "unrecognized subcommand" from clap rather than a
  request that quietly does nothing.

- **`tpi config export --with-secrets`**, and the warnings that went with it.
  The export carried exactly one secret, the metrics token, so with that gone
  the document is no longer a credential and the flag had nothing to include.

## [1.3.0] — 2026-09-09

### Added

- **`tpi cooling set <device> <speed> --hold`** holds the fan at a step by
  pausing the zone's governor, and **`--auto`** hands it back.
  Without `--hold` the command means what it always did: write the step and let
  the governor take it back a few seconds later. `--override` is accepted as an
  alias for `--hold`.

- **`tpi cooling status` has a Governor column**, reading the `overridden`
  field bmcd 2.21 added. A daemon that does not send it prints `-` rather than
  `running`, because "the governor is running" is the one fact the column
  exists to report and an older daemon has not reported it.

## [1.2.3] — 2026-09-09

### Fixed

- **Releases were green and empty.** The release job was upstream's, written
  for a push to master: read the version from `Cargo.toml`, and if a tag for it
  already exists, abort. This fork changed the trigger to the tag itself, so
  the job ran *because* the tag was pushed, found it, and skipped every step
  that publishes anything — while reporting success.

  The result is that **1.1.0, 1.1.1, 1.2.0, 1.2.1 and 1.2.2 have no release
  page and no binaries**, on a tool the documentation tells people to install.
  This is the first release of this fork that actually ships something.

  The job now publishes from the tag it was triggered by, and two guards stop
  the failure recurring quietly: the tag must agree with `Cargo.toml`, and
  there must be at least one artifact to attach. Both were checked in each
  direction before this was tagged. The actions it calls are pinned by commit,
  matching the other repositories here.


## [1.2.2] — 2026-09-09

### Fixed

- **`firmware install <version>` had never worked in any release.** The
  positional was named `version`, and the `--version` flag clap generates for
  every subcommand has the same id. clap's debug assertion reports the
  collision by panicking; a release build skips the assertion and gets
  undefined argument handling instead. Every install this fork ever performed
  went through the web interface, `curl`, or the on-board updater. Found by
  using the command as the flash tool for v2.9.2 — which is what it exists for
  — and verified by doing exactly that: the install went through the transfer
  endpoint, the board staged it, `firmware list` said so, and the reboot
  promoted it.
- **`firmware list --refresh` printed the previous list.** The daemon answers
  a refresh at once and re-polls the sources behind itself (bmcd 2.11.0). That
  is right for a page, which draws a spinner, and wrong for a shell command
  that asked for a fresh answer. It now waits for the daemon to finish,
  bounded at a minute, and says *polling the sources…* on stderr so the wait is
  not mistaken for a hang.

## [1.2.1] — 2026-09-09

Five bugs, all found by running the tool against a board for the first time.
Every fork command was broken; none of them had ever been executed against
real hardware, and the examples in the documentation had never been produced.

### Fixed

- **Every fork command failed with "invalid type: map, expected a string."**
  `unwrap_response` returned `body["response"]` — the *array* — instead of the
  `result` inside it. Serde will deserialise a struct from a sequence, taking
  the elements as fields in order, so `About` read the single `{"result": …}`
  map as its first `String` field. Every command begins with the version gate,
  which reads `about`, so **every one of them failed**. The unwrapping now digs
  through the wrapper and passes a bare body through unchanged, because the
  transfer endpoint answers `{"handle": N}` with no wrapper at all.
- **`firmware check` printed " is current"** with no version. The daemon
  answers per channel — `{checked_at, error, stable: {…}, edge: {…}}` — and
  this deserialised the *outer* object into a struct whose every field is
  `#[serde(default)]`. So it "succeeded" with everything empty. `default` on
  every field is what turned a shape mismatch into silence; it now reads the
  stable channel and fails loudly if no channel is there.
- **`thermal` printed raw JSON.** Its formatter expected an array of
  `{name, temp}` in millidegrees — a shape the daemon has never sent. It now
  renders the sensors with the trip that is governing the fan, and the fan's
  step with the duty that step commands.
- **Every refusal printed as raw JSON.** A refusal arrives in the same wrapper
  as a success, and the error path read `response` as a string, so the message
  came out buried and escaped inside `{"response":[{"result":"…"}]}`.
- **`firmware list --all` panicked.** `-a` was claimed by both `--all` and the
  global `--api-version`, which clap's own debug assertion catches by
  panicking. `--all` is long-only now.

### Changed

- The rename warning prints **after** the board accepts. Printed first, it
  announced a rename that the next line then refused, and a warning about a
  consequence that did not happen is worse than no warning.

## [1.2.0] — 2026-09-09

### Added

- **`tpi hostname [<name>]`**. Prints the live name, and the one that
  takes effect at the next boot when the two disagree — which happens when
  somebody has run `hostname` by hand. Setting it says, *before* it happens,
  that the metrics `instance` label moves with the name and a Prometheus
  history will not follow the board across the rename. That is the part nobody
  expects, and renaming back does not undo it.
- **`tpi ntp show | set <servers…>`**. The first server is the
  preferred one. `set` with no servers goes back to the pool the image ships
  with. `show` prints the clock's state underneath, and says outright when the
  board's firmware has no `sourcedir` line — a saved list that is silently
  never read is the one failure printing the servers cannot reveal.
- **`tpi config export [--file] [--with-secrets]` and `tpi config import <file>`**.
  `--with-secrets` includes the metrics token and warns **on
  stderr** that the file is now a credential; when the export goes to stdout it
  says nothing, because stdout is being piped somewhere and a stray sentence
  would land in the file.

  Import parses the file before posting it, so something that is not an export
  fails before anything on the board changes, and prints the daemon's per-field
  report. **It exits 1 if any field failed**: the import is not transactional,
  and a script that moved on from a half-configured board would be worse than
  one that stopped.
- **`tpi firmware list` says what is staged and how the last boot went.**
  Without it a shell user had no way to learn a rollback had happened at all —
  the gate rejects an image, the board reboots onto the old one, and the list
  would report the old version as running with nothing to say an install had
  been attempted and refused.

## [1.1.1] — 2026-09-09

### Fixed

- **`firmware install` could not install anything the `local` source listed**.
  It posted `firmware_install&source=local`, which the daemon
  refuses by design — *"a local image is installed through
  `opt=set&type=firmware` with `local=1`"* — so an image parked on the SD card
  resolved correctly and then failed with a 400. Found while flashing the
  promotion-gate test image, which had to be installed by hand.

  A local candidate now goes through the transfer endpoint with the path the
  catalogue reported, and the flash is followed to completion. That last part
  matters: the endpoint answers with a handle and writes in the background, so
  printing "staged" on the response would invite a reboot onto a half-written
  image.
- **The default host failed with an error that named the URL and not the
  problem.** `tpi about` with no `--host` died inside reqwest with *error
  sending request for url (…)*. The default is `turingpi.local`, which the
  board advertises over mDNS — and firmware v2.8.0 and earlier of this fork
  ship without an mDNS responder, so the name is silent on a board that is
  otherwise working. The name is now resolved before the request, and only
  when it is the default: an address someone typed deserves the real error,
  not a guess about DNS.

### Added

- `SourceCatalog` carries the source's `kind`, which is what decides the two
  paths above.
- `devbox.json`, `.envrc` and a `Justfile`, so `just check` runs exactly what
  CI runs. The repository had no way to build it locally at all — the
  toolchain came from whatever happened to be on the machine, and
  `--features native-tls` needs pkg-config and OpenSSL that CI's runner image
  happens to carry.

## [1.1.0] — 2026-09-08

### Added

- `firmware list`, `firmware install`, `firmware check`, `firmware sources`,
  `about`, `thermal` and `metrics token show|rotate` — every endpoint this
  fork's daemon added, which until now were reachable only from the browser.
- `firmware check` exits **10** when an upgrade exists, so
  `tpi firmware check || notify-me` works from cron without parsing output. It
  is deliberately not `1`, which stays "the command failed".
- Each command asks the board its version first and refuses with *"this board
  runs bmcd X; `…` needs Y"* rather than the daemon's *"Invalid `type`
  parameter"*, which names the query parameter and tells you nothing.

### Fixed

- The version comparison is numeric. As text `"2.10.0" < "2.9.0"`, so a string
  compare would tell a board on 2.9.0 that it satisfied a 2.10.0 requirement.
- A cursor could move right past the end of the prompt buffer.

### Changed

- The toolchain is pinned by `rust-toolchain.toml` to 1.98.1, the version the
  firmware's Buildroot builds the on-board copy with. CI used `stable`, so a
  Rust release could change what CI validated without anyone touching the repo.
- CI off the archived `actions-rs/*`. `clippy-check` posted findings as a
  GitHub Check the token could not create, so the job failed with "Resource not
  accessible by integration" while clippy itself reported no warnings.
- Releases are cut by a version tag rather than a push to the default branch.

[Unreleased]: https://github.com/excavador-turing/tpi/compare/v1.2.2...hive
[1.2.2]: https://github.com/excavador-turing/tpi/releases/tag/v1.2.2
[1.2.1]: https://github.com/excavador-turing/tpi/releases/tag/v1.2.1
[1.2.0]: https://github.com/excavador-turing/tpi/releases/tag/v1.2.0
[1.1.1]: https://github.com/excavador-turing/tpi/releases/tag/v1.1.1
[1.1.0]: https://github.com/excavador-turing/tpi/releases/tag/v1.1.0
