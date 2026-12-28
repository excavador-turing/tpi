# `tpi` command-line tool

This is a tool to control your Turing Pi board. It can be used from within the
BMC (for example, via SSH) or outside, like your personal computer. In the
latter case, it will try to connect to your board at the default hostname of
`turingpi.local` unless `--host` is specified. For more information and usage,
see `--help`.

## Upgrading: certificate verification

From tpi 2.0.0, `tpi` checks the board's certificate. Before, it accepted any
certificate, so anything that answered to the board's name was given the
password and the login token. A Turing Pi board serves a self-signed
certificate, so **after the upgrade every call to a board fails once, until
you tell tpi which certificate is yours.** It is one step per board, per
computer:

1. Run any command. tpi refuses and prints the certificate it was shown,
   with its SHA-256 fingerprint.
2. Compare that fingerprint with the board's own. It is in BMC-UI under
   Security, Certificates, and on the board's serial console it is
   `openssl x509 -in /etc/ssl/certs/bmcd_cert.pem -noout -fingerprint -sha256`.
   Do not take it from the refusal alone: the point is to compare it with a
   second source.
3. If they are the same, run the command again with the fingerprint:

   ```shell
   tpi --host turingpi.local --pin 74:41:FC:E8:... info
   ```

   or `TPI_PIN=74:41:FC:E8:... tpi info`. tpi accepts the certificate only if
   it has exactly that fingerprint, and then remembers the board's public key
   for this host and port. A wrong or mistyped fingerprint is refused and
   nothing is remembered.

Later calls need no `--pin`. Firmware that keeps its key when it renews its
own certificate keeps the pin valid; older firmware makes a new key at each
renewal, and then you pin again. Scripts need the one pin per board
before they run; a script that pins as its first step can use `TPI_PIN`.

Things to know:

- **The pin is strict.** A stored pin wins over a certificate signed by a
  certification authority. After `tpi tls install`, or after a firmware that
  makes a new key when it renews, tpi says the certificate "no longer matches
  its pin" and prints the pin file. Check the new fingerprint on the board and
  pass `--pin` again, which replaces the pin.
- **To forget a pin**, delete its file. Every refusal prints the path; it is
  in `tpi/pins` under the cache directory (`~/.cache` on Linux,
  `~/Library/Caches` on macOS, `%LOCALAPPDATA%` on Windows), one file per
  scheme, host and port. A board with a CA-signed certificate and no pin file
  is checked against the usual CA roots.
- **`--insecure`** (or `TPI_INSECURE=1`) skips the check as before. It is
  there for a lab, and not meant to stay in scripts: with it, the password
  goes to whoever answers. tpi warns on stderr every time it is set, and it
  does not reuse or store a login token while verification is off.
- Over plain `http` (an old board, `-a v1`) there is no certificate, so
  `--pin` does nothing and nothing is remembered. Logging in sends the
  password in clear. tpi refuses to prompt or post it unless
  `--allow-cleartext-auth` is set, and then it warns on stderr first.

## Passing a password

`--password` and `TPI_PASSWORD=… tpi …` still work, and tpi warns on stderr
when either is used: the flag is visible to `ps`, and an inline assignment is
kept in the shell history. A script should use one of these instead:

```shell
tpi --user root --password-file ~/.config/tpi-password info
printf '%s\n' "$PASSWORD" | tpi --user root --password-stdin info
```

The file must be private to its owner (`chmod 600`). A file that the group or
anyone else can read or write is refused. `--password`, `--password-file` and
`--password-stdin` cannot be combined. An exported `TPI_PASSWORD` is ignored
when one of the other two is given. Without `--user`, tpi asks for the user
name.

## Certificates from your own CA (ACME)

The board can get its HTTPS certificate from a certificate authority of your
own that speaks ACME (step-ca and OpenBao do, for example) and renew it by
itself. These commands need bmcd v2.57.0 or newer on the board.

```shell
tpi tls acme show
tpi tls acme set --directory https://ca.example/acme/acme/directory \
  --ca root_ca.pem --name bmc.example --wait
tpi tls acme renew --wait
tpi tls acme off                       # the certificate in use stays
```

- The CA checks the names over port 80, so it must reach the board there.
- `set` replaces the settings as a whole: give `--directory`, `--ca` and every
  `--name` again to change one of them. With no `--name` the board asks for its
  host name.
- If your CA wants External Account Binding, add `--eab-key-id ID` and
  `--eab-key-file FILE` (`chmod 600`, or `-` for stdin). No option takes the key
  itself. Without these options a stored key is kept for the same directory;
  `--no-eab` removes it.
- A certificate you installed is replaced only with `--replace-installed`.
- `--wait` exits 0 with the new certificate's end date, or 1 with the reason,
  after at most `--timeout` seconds (300). ACME stays on either way.
- The board keeps its key, so a pin that tpi remembered stays valid. `--pin`
  and `TPI_PIN` name one certificate, so after a renewal leave them out.
- tpi does not read your CA's root. It accepts the new certificate through the
  pin: the one it remembered, or `--pin` the first time, as for any board.

## Log export (OpenTelemetry)

The board can send its log records, and the kernel's messages, to an
OpenTelemetry collector or another receiver that speaks OTLP/HTTP. These
commands need bmcd v2.60.0 or newer on the board.

```shell
tpi otlp show
tpi otlp set http://192.0.2.10:4318/v1/logs
tpi otlp set https://logs.example.com/v1/logs --ca root_ca.pem \
  --header Authorization                        # asks, and hides what you type
tpi otlp set https://logs.example.com/v1/logs \
  --header-file "Authorization=$HOME/.config/otlp-token"   # or Authorization=- for stdin
tpi otlp test                                   # exit 1 if it failed
tpi otlp off                                    # the settings stay
```

- `set` turns the export on. Give the full URL, with its path.
- What you do not mention stays. `--no-ca` and `--no-headers` remove.
  `--no-kernel` leaves the kernel's messages out; `--kernel` sends them again.
- No option takes a header value. A file with a value must be private to you
  (`chmod 600`).
- Any `--header` or `--header-file` replaces all stored headers.
- The board drops the stored headers when the scheme, host, port or CA changes.
  Give them again then. tpi says so.
- A stored CA certificate stays when the address changes, and the board trusts
  no other. `--no-ca` removes it. tpi warns when the host changes.
- With `http://`, headers are not encrypted. tpi warns.
- Do not put a secret in the URL. The board shows it.

## SSH keys

These commands manage who may log in as `root` on the BMC over SSH. They need
bmcd v2.56.0 or newer on the board.

```shell
tpi ssh-key list
tpi ssh-key add ~/.ssh/id_ed25519.pub   # or `-` to read from stdin
tpi ssh-key remove SHA256:...           # asks first; --yes does not
```

`add` takes one public key. A private key is refused before anything is sent.
With `--json`, `remove` needs `--yes`.

## Password

`tpi password` changes the password of the board's account: `root`, or the one
named with `--user`. It needs firmware v2.28.0 or later.

```shell
tpi password                                     # asks, and hides what you type
tpi --password-file ~/.config/tpi-password password \
  --new-password-file ~/.config/tpi-password.new
# the new one from a pipe, the current one from a file
printf '%s\n' "$NEW" | tpi --password-file ~/.config/tpi-password password \
  --new-password-stdin
```

The new password has at least 12 characters and no newline, carriage return,
colon or NUL. No option or variable takes it: type it, or give a file that is
private to you (`chmod 600`), or pipe it in. `--new-password-stdin` does not
read from a terminal and cannot be combined with `--password-stdin`. With
`--json`, or when stdin is not a terminal, nothing is asked: the current
password is then given as for a login, and the new one with a file or a pipe.

tpi always logs in with the current password, not with a saved token, so a
wrong one is noticed before the new one is sent. After the change the board
signs out every session, tpi deletes its saved token, and the next command has
to log in again. If there is no answer to the change, or an answer such as a
server error or a redirect, the password may have been changed; tpi does not
send it again.

Both commands work over several boards in a loop. Each board gives its own
result, so read every one: a failure on one says nothing about the others.

```shell
for host in board-a board-b; do
  tpi --host "$host" ssh-key add ~/.ssh/id_ed25519.pub
done

for host in board-a board-b; do
  echo "$host"
  tpi --host "$host" --password-file ~/.config/tpi-password password \
    --new-password-file ~/.config/tpi-password.new
done
```

## Installation

`tpi` is built and released by this fork. Its releases are at
<https://github.com/excavador-turing/tpi/releases>.

### Prebuilt binaries

Each release carries an archive per platform and a `SHA256SUMS` file:

- Linux: `tpi-x86_64-unknown-linux-gnu.tar.gz` and
  `tpi-aarch64-unknown-linux-gnu.tar.gz`. Unpack with
  `sudo tar -xzf <archive> -C /` to install under `/usr`, or take
  `usr/bin/tpi` out of it.
- macOS: `tpi-aarch64-apple-darwin.tar.gz` (Apple silicon) and
  `tpi-x86_64-apple-darwin.tar.gz` (Intel). A new release can lack them for some
  hours, when GitHub has no free Mac to build them; take the release before it.
- Windows: `tpi.exe`.

Check what you downloaded against `SHA256SUMS` before you run it.

### Debian and Ubuntu

Each release has a `.deb` for `amd64` (`tpi-<version>-x86_64-linux.deb`) and
for `arm64` (`tpi-<version>-aarch64-linux.deb`):

```shell
sudo apt install ./tpi-<version>-x86_64-linux.deb
```

There is no apt repository for this fork.

### Cargo

Rust users can build and install from source:

```shell
cargo install --git https://github.com/excavador-turing/tpi
```

### Packages that are not this fork's

The `tpi` packages on the AUR, on crates.io (`cargo install tpi`), in
Nixpkgs and at `firmware.turingpi.com` (the prebuilt binaries and the apt
repository) are upstream's. They install upstream's `tpi`, not this fork's (the
AUR and crates.io are at 1.0.7). It lacks this fork's changes, such as
certificate checking and POST state changes, and it cannot change anything on a
board running bmcd 2.49.0 or later: that daemon refuses a state change over
GET.

### Building from source

```shell
git clone https://github.com/excavador-turing/tpi
cd tpi
cargo build --release
```

The binary is `target/release/tpi`.

