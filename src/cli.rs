// Copyright 2023 Turing Machines
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use anyhow::{bail, Context, Result};
use clap::{
    builder::{NonEmptyStringValueParser, Resettable},
    error::ErrorKind,
    Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};
use std::io::Read;
use std::path::{Path, PathBuf};

/// The board answers to this over mDNS, which is what upstream's
/// documentation tells people to use. It is `pub(crate)` because `main` needs
/// to tell "the user gave us an address that is down" from "we guessed a name
/// and it does not resolve" -- two very different things to print.
#[cfg(not(feature = "localhost"))]
pub(crate) const DEFAULT_HOST_NAME: &str = "turingpi.local";
#[cfg(feature = "localhost")]
pub(crate) const DEFAULT_HOST_NAME: &str = "127.0.0.1";

/// Commandline interface that controls turing-pi's BMC. The BMC must be connected to a network
/// that is reachable over TCP/IP in order for this tool to function. All commands are persisted by
/// the BMC. Please be aware that if no hostname is specified, it will try to resolve the hostname
/// by testing a predefined sequence of options.
#[derive(Parser)]
#[command(author, version, about, long_about = None)]
#[command(propagate_version = true, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Specify the Turing-pi host to connect to. Note: IPv6 addresses must be wrapped in square
    /// brackets e.g. `[::1]`
    #[arg(default_value = DEFAULT_HOST_NAME, value_parser = NonEmptyStringValueParser::new(), long, global = true, env = "TPI_HOSTNAME")]
    pub host: Option<String>,

    /// Specify a custom port to connect to.
    #[arg(long, global = true, env = "TPI_PORT")]
    pub port: Option<u16>,

    /// Specify a user name to log in as. If unused, an interactive prompt will ask for credentials
    /// unless a cached token file is present.
    #[arg(long, global = true, env = "TPI_USERNAME")]
    pub user: Option<String>,

    /// Password. `ps` shows it, and the shell history keeps it. A script should
    /// use `--password-file` or `--password-stdin` instead. Using this flag, or
    /// an inline `TPI_PASSWORD`, prints a warning on stderr.
    #[arg(
        long,
        name = "PASS",
        global = true,
        env = "TPI_PASSWORD",
        hide_env_values = true,
        conflicts_with_all = ["password_file", "password_stdin"]
    )]
    pub password: Option<String>,

    /// Read the password from this file. The file must not be readable or
    /// writable by the group or by anyone else. This is how a script should
    /// pass a password. It is used instead of an exported `TPI_PASSWORD`.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        conflicts_with_all = ["PASS", "password_stdin"]
    )]
    pub password_file: Option<PathBuf>,

    /// Read the password from stdin. One trailing newline is not part of the
    /// password. This is the other way for a script to pass a password.
    #[arg(
        long,
        global = true,
        conflicts_with_all = ["PASS", "password_file"]
    )]
    pub password_stdin: bool,

    /// Print results formatted as JSON
    #[arg(long, global = true, env = "TPI_OUTPUT_JSON", value_parser = clap::builder::BoolishValueParser::new())]
    pub json: bool,

    /// Do not check the server certificate. Without this, verification is on,
    /// and a self-signed board is accepted once its fingerprint is given with
    /// `--pin`.
    #[arg(long, global = true, env = "TPI_INSECURE", value_parser = clap::builder::BoolishValueParser::new())]
    pub insecure: bool,

    /// SHA-256 fingerprint of the board's certificate. Compare it first with
    /// BMC-UI (Security, Certificates) or, on the board's serial console,
    /// `openssl x509 -in /etc/ssl/certs/bmcd_cert.pem -noout -fingerprint
    /// -sha256`. It is accepted only if the certificate presented now has
    /// this fingerprint; then its public key is remembered for this host, and
    /// that pin wins over a CA-signed chain until its file is deleted.
    #[arg(long, global = true, value_name = "FINGERPRINT", env = "TPI_PIN")]
    pub pin: Option<String>,

    /// Force which version of the BMC API to use. Try lower the version if you are running
    /// older BMC firmware.
    #[arg(default_value = "v1-1", short, global = true)]
    pub api_version: Option<ApiVersion>,

    /// Send the username and password over plain HTTP. `-a v1` refuses to log
    /// in without this, because that API has no TLS. When it is set, tpi warns
    /// on stderr before it prompts or posts. v1.1 over HTTPS does not need it.
    #[arg(long, global = true, env = "TPI_ALLOW_CLEARTEXT_AUTH", value_parser = clap::builder::BoolishValueParser::new())]
    pub allow_cleartext_auth: bool,

    #[arg(short, name = "gen completion", exclusive = true)]
    pub gencompletion: Option<clap_complete::shells::Shell>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Power on/off or reset specific nodes.
    #[command(arg_required_else_help = true)]
    Power(PowerArgs),

    /// Change the USB device/host configuration. The USB-bus can only be routed to one
    /// node simultaneously.
    #[command(arg_required_else_help = true)]
    Usb(UsbArgs),

    /// Upgrade the firmware of the BMC
    #[command(arg_required_else_help = true)]
    Firmware(FirmwareArgs),

    /// Flash a given node
    #[command(arg_required_else_help = true)]
    Flash(FlashArgs),

    /// The on-board Ethernet switch: link state of its ports, and reset
    #[command(arg_required_else_help = true)]
    Eth(EthArgs),

    /// Read or write over UART
    #[command(arg_required_else_help = true)]
    Uart(UartArgs),

    /// Advanced node modes
    #[command(arg_required_else_help = true)]
    Advanced(AdvancedArgs),

    /// Configure the cooling devices
    #[command(arg_required_else_help = true)]
    Cooling(CoolingArgs),

    #[cfg(feature = "localhost")]
    #[command(arg_required_else_help = true, hide = true)]
    Eeprom(EepromArgs),

    /// Firmware, bmcd, kernel and board identity
    About,

    /// Board temperatures
    Thermal,

    /// Uptime, load, memory, NAND wear and the state of the clock
    Health,

    /// What is on the microSD card, and which of it can be flashed to a node
    Sdcard(SdcardArgs),

    /// The board's name, as `about` reports it and mDNS advertises it
    Hostname(HostnameArgs),

    /// The time sources the board uses, and how its clock is doing on them
    Ntp(NtpArgs),

    /// Everything configured on this board, as one file
    #[command(arg_required_else_help = true)]
    Config(ConfigArgs),

    /// Export of the board's log records over OpenTelemetry (OTLP/HTTP)
    Otlp(OtlpArgs),

    /// The certificate this board serves over HTTPS
    #[command(arg_required_else_help = true)]
    Tls(TlsArgs),

    /// The SSH keys that may log in as root on the BMC
    #[command(arg_required_else_help = true)]
    SshKey(SshKeyArgs),

    /// The collector that receives the BMC's system log
    Syslog(SyslogArgs),

    /// Change the password of the board's account: `--user`, else root.
    ///
    /// The new password is asked for twice, or read with
    /// `--new-password-file` or `--new-password-stdin`. The current one is the
    /// password given for the login, else it is asked for. The board signs out
    /// every session, so the next command asks to log in.
    Password(PasswordArgs),

    /// The on-board Ethernet switch: which ports can talk to which
    #[command(arg_required_else_help = true)]
    Network(NetworkArgs),

    /// Print turing-pi info
    Info,

    /// Node names, module names and how long each node has been powered on
    Nodes,

    /// Reboot the BMC. On a v2.5 board the compute modules keep running; a v2.4 board can power-cycle them.
    ///
    /// The web interface, the API and the consoles go away while the BMC
    /// restarts.
    ///
    /// On a v2.5 board the compute modules keep their power.
    ///
    /// On a v2.4 board with firmware v2.65.0 or newer, they keep their power
    /// when the reboot is a kexec, which is the normal case. If the board
    /// restarts through U-Boot instead, or runs older firmware, expect all
    /// modules to be power-cycled. Shut them down first unless you have seen
    /// them stay up on your board. On the board, `kexec-reboot check` says
    /// whether a reboot now would be a kexec.
    Reboot,
}

#[derive(ValueEnum, Clone, PartialEq, Eq)]
pub enum GetSet {
    Get,
    Set,
}

#[derive(ValueEnum, Clone, PartialEq, Eq)]
pub enum ModeCmd {
    /// Clear any advanced mode
    Normal,
    /// reboots supported compute modules and expose its eMMC storage as a mass
    /// storage device
    Msd,
}

#[derive(ValueEnum, Clone, PartialEq, Eq)]
pub enum UsbCmd {
    /// Configure the specified node as USB device. The `BMC` itself or USB-A
    /// port is USB host
    Device,
    /// Configure the specified node as USB Host. USB devices can be attached to
    /// the USB-A port on the board.
    Host,
    /// Turns the module into flashing mode and sets the USB_OTG into device
    /// mode - use to flash the module using USB_OTG port
    Flash,
    Status,
}

#[derive(ValueEnum, Clone, PartialEq, Eq)]
pub enum PowerCmd {
    On,
    Off,
    Reset,
    Status,
}

#[derive(ValueEnum, Clone, PartialEq, Eq)]
pub enum EthCmd {
    /// Reset the switch
    Reset,
    /// Link, speed and duplex of every port. `--json` adds the counters
    Status,
}

#[derive(ValueEnum, Clone, Copy, PartialEq, Eq)]
pub enum ApiVersion {
    V1,
    V1_1,
}

impl ApiVersion {
    pub fn scheme(&self) -> &str {
        match self {
            ApiVersion::V1 => "http",
            ApiVersion::V1_1 => "https",
        }
    }
}

#[cfg(feature = "localhost")]
#[derive(Args, Clone)]
pub struct EepromArgs {
    /// Specify command
    pub cmd: GetSet,
    pub attribute: Option<board_info::BoardInfoAttribute>,
}

#[derive(Args, Clone)]
pub struct EthArgs {
    /// Specify command
    pub cmd: EthCmd,
}

#[derive(Args)]
pub struct AdvancedArgs {
    pub mode: ModeCmd,
    /// [possible values: 1-4]
    #[arg(short, long)]
    #[arg(value_parser = clap::value_parser!(u8).range(1..5))]
    pub node: u8,
}

#[derive(Args)]
pub struct UartArgs {
    pub action: GetSet,
    /// [possible values: 1-4], Not specifying a node selects all nodes.
    #[arg(short, long)]
    #[arg(value_parser = clap::value_parser!(u8).range(1..5))]
    pub node: u8,
    #[arg(short, long)]
    pub cmd: Option<String>,
}

#[derive(Args)]
pub struct UsbArgs {
    /// specify which mode to set the given node in.
    pub mode: UsbCmd,
    /// instead of USB-A, route the USB-bus to the BMC chip.
    #[arg(short, long)]
    pub bmc: bool,
    /// [possible values: 1-4]
    #[arg(short, long)]
    #[arg(value_parser = clap::value_parser!(u8).range(1..5))]
    pub node: Option<u8>,
}

#[derive(Args, Clone)]
pub struct FirmwareArgs {
    #[command(subcommand)]
    pub cmd: Option<FirmwareCmd>,

    /// Deprecated: `tpi firmware --file X` still works and means
    /// `tpi firmware upload --file X`. Kept because it is the documented
    /// upstream spelling and is already in people's scripts.
    #[arg(short, long)]
    pub file: Option<PathBuf>,
    /// A sha256 checksum will be used by the BMC to verify the integrity
    /// of the input, in this case, the received OS image.
    #[arg(long)]
    pub sha256: Option<String>,
}

#[derive(Subcommand, Clone)]
pub enum FirmwareCmd {
    /// Upload an image from this machine and stage it
    Upload(UploadArgs),

    /// List the versions this board could install, across every source
    List(ListArgs),

    /// Install a version from the listing
    #[command(arg_required_else_help = true)]
    Install(InstallArgs),

    /// Cancel a staged update: the next boot starts the firmware that is
    /// running.
    ///
    /// Takes back an image that `upload` or `install` staged and that has not
    /// been rebooted into. Refused while an install is still writing, and while
    /// the new firmware is being checked on its first boot; nothing is changed
    /// then, and trying again later is the whole remedy. With nothing staged it
    /// says so and succeeds.
    Unstage,

    /// Show both firmware slots: what runs, what a rollback lands on, what is
    /// staged for the next boot, and what the last update check said.
    Slots,

    /// Ask whether a newer release exists.
    ///
    /// Exits 10 when one does, so `tpi firmware check || notify` works in
    /// cron without parsing output.
    Check,

    /// Where this board looks for firmware
    Sources(SourcesArgs),
}

#[derive(Args, Clone)]
pub struct UploadArgs {
    #[arg(short, long)]
    pub file: PathBuf,
    #[arg(long)]
    pub sha256: Option<String>,
    /// Put the image on the board's SD card instead of installing it.
    ///
    /// It then appears in `tpi firmware list` under the `local` source, and
    /// installing is a separate step. This is the loop for a build you are
    /// iterating on: park once, install, reboot, park the next one -- without
    /// each upload arming the board the moment it lands.
    #[arg(long)]
    pub park: bool,
}

#[derive(Args, Clone)]
pub struct ListArgs {
    /// Re-poll the sources instead of using the board's cached answer.
    #[arg(long)]
    pub refresh: bool,
    /// Include versions that are older than, or unrelated to, the running
    /// one. The default listing is what you could move TO.
    ///
    /// Long-only: `-a` is already the global `--api-version`, and clap's own
    /// debug assertion catches the clash by panicking -- which is how this
    /// was found, because `firmware list --all` had never been run.
    #[arg(long)]
    pub all: bool,
}

#[derive(Args, Clone)]
pub struct InstallArgs {
    /// The version to install, as `tpi firmware list` shows it, e.g. v2.67.0
    // Named `target` because `version` collides with the `--version` flag clap
    // generates for every subcommand: a debug build panics on it, a release
    // build handles the arguments in an undefined way.
    #[arg(value_name = "VERSION")]
    pub target: String,
    /// Which source to take it from. Only needed when more than one offers
    /// the same version.
    #[arg(short, long)]
    pub source: Option<String>,
    /// Cancel an update that is already staged for the next boot, then install
    /// this one. If the install fails nothing is staged: use
    /// `tpi firmware unstage` to cancel without installing.
    #[arg(long)]
    pub force: bool,
    /// Let the board install a version that is not newer than the running one:
    /// an older one, or the same one again. It does not skip the question.
    /// An image from a `local` source does not need it.
    #[arg(long)]
    pub allow_downgrade: bool,
    /// Do not ask for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Clone)]
pub struct SourcesArgs {
    #[command(subcommand)]
    pub cmd: SourcesCmd,
}

#[derive(Subcommand, Clone)]
pub enum SourcesCmd {
    /// Show the configured sources
    List,
    /// Add a source
    #[command(arg_required_else_help = true)]
    Add(SourceAddArgs),
    /// Remove a source by id
    #[command(arg_required_else_help = true)]
    Remove { id: String },
    /// Start consulting a source again
    #[command(arg_required_else_help = true)]
    Enable { id: String },
    /// Stop consulting a source without deleting it
    #[command(arg_required_else_help = true)]
    Disable { id: String },
}

#[derive(Args, Clone)]
pub struct SourceAddArgs {
    /// Stable identifier. The install call refers to this, not the label,
    /// so renaming a source later cannot change what an install means.
    pub id: String,
    /// `owner/repo` for github, a URL prefix for http, a path for local
    pub location: String,
    #[arg(short, long, value_enum, default_value_t = SourceKindArg::Github)]
    pub kind: SourceKindArg,
    /// What to call it in listings. Defaults to the id.
    #[arg(short, long)]
    pub label: Option<String>,
}

#[derive(ValueEnum, Clone, Copy, PartialEq, Eq)]
pub enum SourceKindArg {
    Github,
    Http,
    Local,
}

#[derive(Args, Clone)]
pub struct HostnameArgs {
    /// The new name. Omit to print the current one.
    ///
    /// One DNS label: letters, digits and hyphens, and no dots.
    ///
    /// The board's name does not appear in its metrics, so renaming it moves
    /// no history. If your scraper labels targets by hostname, that is where
    /// to change it.
    pub name: Option<String>,
}

#[derive(Args, Clone)]
pub struct NetworkArgs {
    #[command(subcommand)]
    pub cmd: NetworkCmd,
}

#[derive(Subcommand, Clone)]
pub enum NetworkCmd {
    /// The on-board switch
    #[command(arg_required_else_help = true)]
    Switch(SwitchArgs),

    /// The BMC's own address: DHCP or static, applied then confirmed
    #[command(arg_required_else_help = true)]
    Address(AddressArgs),
}

#[derive(Args, Clone)]
pub struct AddressArgs {
    #[command(subcommand)]
    pub cmd: AddressCmd,
}

#[derive(Subcommand, Clone)]
pub enum AddressCmd {
    /// What the board is on, what a reboot comes back to, what the bridge
    /// actually has, and anything waiting to be confirmed.
    Show,

    /// Apply an address, to be confirmed AT that address.
    ///
    /// The address goes on the bridge and is NOT kept. Confirm within the
    /// window -- from a machine that reaches the board at the new address --
    /// or the board puts the previous one back by itself. The bridge and the
    /// modules' ports are never brought down; only the address changes.
    Apply(AddressApplyArgs),

    /// Keep an address that was applied.
    ///
    /// Run this as a NEW invocation, against the NEW address. That is the
    /// proof: if this command reaches the board, the address works.
    Confirm(AddressConfirmArgs),

    /// Put a pending address back now, rather than waiting out its window.
    Revert,
}

#[derive(Args, Clone)]
pub struct AddressApplyArgs {
    /// Ask the network for an address (the image's default).
    #[arg(long, conflicts_with_all = ["static_addr", "gateway", "dns", "search"])]
    pub dhcp: bool,

    /// A fixed address with its prefix, e.g. 192.168.1.20/24.
    #[arg(
        long = "static",
        value_name = "ADDRESS/PREFIX",
        conflicts_with = "dhcp"
    )]
    pub static_addr: Option<String>,

    /// The gateway, on the same subnet. Optional; without one the board
    /// reaches its own subnet and nothing beyond.
    #[arg(long, value_name = "ADDRESS")]
    pub gateway: Option<std::net::Ipv4Addr>,

    /// A resolver; repeat for more, in order. Without one names do not
    /// resolve on the board, `pool.ntp.org` included.
    #[arg(long, value_name = "ADDRESS")]
    pub dns: Vec<std::net::Ipv4Addr>,

    /// A search domain for the resolver.
    #[arg(long, value_name = "DOMAIN")]
    pub search: Option<String>,

    /// Seconds to confirm within. The board's default is 30.
    #[arg(long, value_name = "SECONDS")]
    pub window: Option<u64>,
}

#[derive(Args, Clone)]
pub struct AddressConfirmArgs {
    /// The token the apply printed.
    pub token: String,
}

#[derive(Args, Clone)]
pub struct SwitchArgs {
    #[command(subcommand)]
    pub cmd: SwitchCmd,
}

#[derive(Subcommand, Clone)]
pub enum SwitchCmd {
    /// What the switch is running, what was last confirmed, and anything
    /// waiting to be confirmed.
    Show(SwitchShowArgs),

    /// The presets the board offers, expanded by the board itself.
    ///
    /// The board expands them, never this tool: a client that expanded a
    /// preset itself would eventually disagree with the board about what it
    /// means, and that disagreement is a board nobody can reach.
    Presets,

    /// Apply a configuration, to be confirmed.
    ///
    /// The change goes on the switch and is NOT kept. Confirm it within the
    /// window or the board puts the previous configuration back by itself.
    ///
    /// The window does not start counting until the uplink carrying the BMC's
    /// VLAN forwards, because spanning tree holds a port for its own
    /// forwarding delay first.
    Apply(SwitchApplyArgs),

    /// Keep a change that was applied.
    ///
    /// Run this as a NEW invocation after the apply. That is the proof: if
    /// this command can reach the board, the new configuration works.
    Confirm(SwitchConfirmArgs),

    /// Put a pending change back now, rather than waiting out its window.
    Revert,
}

#[derive(Args, Clone)]
pub struct SwitchShowArgs {
    /// Print the running document alone, as JSON, and nothing else.
    ///
    /// This is the other half of `apply --table`, and the two are meant to be
    /// used together:
    ///
    ///     tpi network switch show --table > mine.json
    ///     $EDITOR mine.json
    ///     tpi network switch apply --table mine.json
    ///
    /// Starting from what the board is actually running, rather than from a
    /// blank file, means the ports you did not mean to change keep the
    /// configuration they already had.
    #[arg(long)]
    pub table: bool,
}

#[derive(Args, Clone)]
pub struct SwitchApplyArgs {
    /// flat, flat-lag, split, trunk or trunk-lag. Mutually exclusive with
    /// --table. The `-lag` names are the board's preset labels; what is sent
    /// is still `preset=flat|trunk` with `second_uplink=lag`.
    #[arg(long, value_name = "NAME", conflicts_with = "table")]
    pub preset: Option<SwitchPresetArg>,

    /// A whole document as JSON, for anything the presets do not cover.
    #[arg(long, value_name = "FILE", conflicts_with = "preset")]
    pub table: Option<PathBuf>,

    /// Trunk / trunk-lag only: the VLAN the BMC is on. Yours, because your
    /// router has to match it.
    #[arg(long, value_name = "VID")]
    pub mgmt_vid: Option<u16>,

    /// Trunk / trunk-lag only: the VLAN the modules are on.
    #[arg(long, value_name = "VID")]
    pub node_vid: Option<u16>,

    /// How ge1 relates to ge0. Trunk defaults to `redundant` (same VLANs under
    /// spanning tree); `off` leaves ge1 empty; `lag` bonds ge0+ge1 as LACP
    /// `bond0`: both ports must be cabled, and the switch at the other end
    /// needs LACP (802.3ad) on both of them, or the board is off the network
    /// until the change reverts. Flat accepts only `lag` (or use `--preset
    /// flat-lag`). Split refuses this flag.
    #[arg(long, value_name = "MODE")]
    pub second_uplink: Option<SecondUplinkArg>,

    /// LACP only: replace an `interfaces` file somebody wrote by hand. LACP
    /// needs `bond0` declared in that file, so the board refuses it
    /// otherwise. A confirmed change replaces the whole file and keeps a copy
    /// beside it. Every other change leaves a hand-written file alone and
    /// does not need this.
    #[arg(long)]
    pub replace_hand_written: bool,

    /// Seconds to confirm within. The board's default is 30.
    #[arg(long, value_name = "SECONDS")]
    pub window: Option<u64>,
}

#[derive(ValueEnum, Clone, Copy, PartialEq, Eq)]
pub enum SwitchPresetArg {
    /// One network: every module, the BMC and both uplinks share it.
    Flat,
    /// Flat with ge0 and ge1 bonded as `bond0` (802.3ad LACP).
    #[value(name = "flat-lag")]
    FlatLag,
    /// Two networks that never meet: the BMC out of ge0, the modules out of
    /// ge1, nothing tagged.
    Split,
    /// One cable carrying both, tagged, for a router that knows the VLANs.
    Trunk,
    /// Trunk with the uplink on `bond0` (ge0+ge1 LACP) instead of independent
    /// cables.
    #[value(name = "trunk-lag")]
    TrunkLag,
}

#[derive(ValueEnum, Clone, Copy, PartialEq, Eq)]
pub enum SecondUplinkArg {
    /// ge1 carries what ge0 carries, and spanning tree picks one.
    Redundant,
    /// ge1 carries nothing.
    Off,
    /// ge0 and ge1 are LACP slaves of `bond0`. Needs LACP on both ports of
    /// the switch at the other end, and ifupdown-ng's bond executor on the
    /// board.
    Lag,
}

#[derive(Args, Clone)]
pub struct SwitchConfirmArgs {
    /// The token the apply printed.
    pub token: String,
}

#[derive(Args, Clone)]
pub struct TlsArgs {
    #[command(subcommand)]
    pub cmd: TlsCmd,
}

#[derive(Subcommand, Clone)]
pub enum TlsCmd {
    /// What the board serves now: subject, issuer, expiry, key and the names
    /// it asserts.
    Show,

    /// Install a certificate and its key.
    ///
    /// For a board that should serve a certificate from your own CA, so a
    /// browser that trusts that CA opens it without a warning -- and the
    /// serial console works, which a click-through exception does not cover.
    ///
    /// Takes effect on the next connection. The board is not restarted and
    /// existing sessions are not dropped.
    Install(TlsInstallArgs),

    /// Remove an installed certificate and let the board issue its own.
    ///
    /// The board is never left without a certificate. Refused when it is
    /// already serving its own.
    Reset,

    /// Let the board get its certificate from your own CA and renew it by
    /// itself (ACME).
    #[command(arg_required_else_help = true)]
    Acme(AcmeArgs),
}

#[derive(Args, Clone)]
pub struct AcmeArgs {
    #[command(subcommand)]
    pub cmd: AcmeCmd,
}

#[derive(Subcommand, Clone)]
pub enum AcmeCmd {
    /// On or off, the settings, and how the last attempt went
    Show,

    /// Turn ACME on, or change its settings.
    ///
    /// The settings are replaced as a whole, so give `--directory`, `--ca` and
    /// every `--name` again when you change one of them. Only the EAB key is
    /// kept when it is not mentioned, as long as the directory is the same.
    ///
    /// The CA checks the names over port 80, so it must reach the board there.
    #[command(arg_required_else_help = true)]
    Set(AcmeSetArgs),

    /// Ask the CA for a new certificate now
    Renew(AcmeWaitArgs),

    /// Turn ACME off. The certificate in use stays.
    Off,
}

#[derive(Args, Clone)]
pub struct AcmeSetArgs {
    /// The https address of the CA's ACME directory
    #[arg(long, value_name = "URL")]
    pub directory: String,

    /// The CA's root certificate, PEM. Nothing else is trusted when the board
    /// talks to the CA.
    #[arg(long, value_name = "FILE")]
    pub ca: PathBuf,

    /// A DNS name or an IP address for the certificate; repeat for more. With
    /// none, the board asks for its host name.
    #[arg(long = "name", value_name = "NAME")]
    pub names: Vec<String>,

    /// The key id of an External Account Binding, if your CA asks for one
    #[arg(long, value_name = "ID", requires = "eab_key_file")]
    pub eab_key_id: Option<String>,

    /// A file that holds the EAB key, as the CA prints it, or `-` for stdin.
    /// The file must be private to you (chmod 600). There is no option that
    /// takes the key itself.
    #[arg(long, value_name = "FILE", requires = "eab_key_id")]
    pub eab_key_file: Option<PathBuf>,

    /// Remove the EAB key that the board has stored
    #[arg(long, conflicts_with_all = ["eab_key_id", "eab_key_file"])]
    pub no_eab: bool,

    /// Let ACME replace a certificate that you installed
    #[arg(long)]
    pub replace_installed: bool,

    #[command(flatten)]
    pub wait: AcmeWaitArgs,
}

#[derive(Args, Clone)]
pub struct AcmeWaitArgs {
    /// Wait for the CA's answer. Prints the new certificate's end date, or why
    /// there is none, and then exits 1.
    #[arg(long)]
    pub wait: bool,

    /// How long `--wait` waits
    #[arg(long, value_name = "SECONDS", requires = "wait", default_value_t = 300,
        value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub timeout: u64,
}

#[derive(Args, Clone)]
pub struct TlsInstallArgs {
    /// The certificate, PEM. Intermediates may follow the leaf in the same
    /// file, leaf first, which is the order every tool writes them.
    #[arg(long, value_name = "FILE")]
    pub cert: PathBuf,

    /// Its private key, PEM.
    ///
    /// Read and sent; never printed, and never written to the board's log.
    #[arg(long, value_name = "FILE")]
    pub key: PathBuf,
}

#[derive(Args, Clone)]
pub struct OtlpArgs {
    #[command(subcommand)]
    pub cmd: Option<OtlpCmd>,
}

#[derive(Subcommand, Clone)]
pub enum OtlpCmd {
    /// On or off, the settings, and what was sent
    Show,

    /// Send the log records to a server, and turn the export on
    ///
    /// The records go over OTLP/HTTP to an OpenTelemetry collector or another
    /// receiver. What is not mentioned stays as the board has it, except that
    /// the board drops the stored headers when the scheme, host, port or CA
    /// changes. Giving any header replaces all of them.
    ///
    /// Header values are secrets. No option takes one: `--header` asks for it,
    /// `--header-file` reads it.
    #[command(arg_required_else_help = true)]
    Set(OtlpSetArgs),

    /// Turn the export off. The settings stay.
    Off,

    /// Send one test record now, with the stored settings
    ///
    /// Works while the export is off. Exits 1 when the server did not take
    /// the record.
    Test,
}

#[derive(Args, Clone)]
pub struct OtlpSetArgs {
    /// The full http or https URL for log records, with its path, as in
    /// `http://collector.example.com:4318/v1/logs`. Not for secrets: the
    /// board shows it and keeps it in its settings backup.
    #[arg(value_name = "URL")]
    pub url: String,

    /// The CA certificate, PEM, that the server's certificate is checked
    /// against, and nothing else. Without one, the board's own roots.
    #[arg(long, value_name = "FILE", conflicts_with = "no_ca")]
    pub ca: Option<PathBuf>,

    /// Remove the stored CA certificate
    #[arg(long)]
    pub no_ca: bool,

    /// Send this header with every request; its value is asked for and not
    /// shown. Repeat for more.
    #[arg(long, value_name = "NAME")]
    pub header: Vec<String>,

    /// Send header NAME with the value in the file PATH, or on stdin for `-`.
    /// The file must be private to you (chmod 600). One trailing newline is
    /// not part of the value. Repeat for more.
    #[arg(long, value_name = "NAME=PATH")]
    pub header_file: Vec<String>,

    /// Remove the stored headers
    #[arg(long, conflicts_with_all = ["header", "header_file"])]
    pub no_headers: bool,

    /// Send the kernel's messages too (so at first)
    #[arg(long, conflicts_with = "no_kernel")]
    pub kernel: bool,

    /// Do not send the kernel's messages
    #[arg(long)]
    pub no_kernel: bool,

    /// Only here so that a header value typed by mistake is refused without
    /// clap repeating it.
    #[arg(hide = true)]
    pub extra: Vec<String>,
}

#[derive(Args, Clone)]
pub struct PasswordArgs {
    /// Read the new password from this file. The file must not be readable or
    /// writable by the group or by anyone else. One trailing newline is not
    /// part of the password.
    #[arg(long, value_name = "FILE", conflicts_with = "new_password_stdin")]
    pub new_password_file: Option<PathBuf>,

    /// Read the new password from stdin. One trailing newline is not part of
    /// the password. Not from a terminal, which would show it, and not
    /// together with `--password-stdin`.
    #[arg(long)]
    pub new_password_stdin: bool,
}

#[derive(Args, Clone)]
pub struct SshKeyArgs {
    #[command(subcommand)]
    pub cmd: SshKeyCmd,
}

#[derive(Subcommand, Clone)]
pub enum SshKeyCmd {
    /// The keys in root's `authorized_keys` on the board
    List,

    /// Let one more key log in as root
    #[command(arg_required_else_help = true)]
    Add {
        /// A file with one public key, as in `~/.ssh/id_ed25519.pub`. `-`
        /// reads it from stdin. No key is picked for you.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },

    /// Stop a key from logging in. Asks first.
    #[command(arg_required_else_help = true)]
    Remove {
        /// As `tpi ssh-key list` shows it: SHA256:...
        #[arg(value_name = "FINGERPRINT")]
        fingerprint: String,
        /// Do not ask for confirmation. Needed with `--json`.
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Args, Clone)]
pub struct SyslogArgs {
    #[command(subcommand)]
    pub cmd: Option<SyslogCmd>,
}

#[derive(Subcommand, Clone)]
pub enum SyslogCmd {
    /// Whether the board sends its system log to a collector, and where
    ///
    /// Traffic to the collector is plaintext, for UDP and TCP. A name typed
    /// at a failed login is logged. With UDP, boot lines can be lost.
    Show,
    /// Turn the collector on or off
    ///
    /// `--enable` needs `--collector`. An omitted `--collector-port` is 514;
    /// an omitted `--protocol` is `udp`. `--disable` stops sending and keeps
    /// the last host, port and protocol.
    ///
    /// `--host` and `--port` already name the board tpi talks to, so the
    /// collector uses `--collector` and `--collector-port`.
    ///
    /// Traffic to the collector is plaintext, for UDP and TCP. A name typed
    /// at a failed login is logged. With UDP, boot lines can be lost.
    Set(SyslogSetArgs),
}

#[derive(Args, Clone)]
pub struct SyslogSetArgs {
    /// Send the system log to the collector
    #[arg(long, required_unless_present = "disable", conflicts_with = "disable")]
    pub enable: bool,
    /// Stop sending. The last host, port and protocol stay.
    #[arg(long, required_unless_present = "enable", conflicts_with = "enable")]
    pub disable: bool,
    /// Hostname, IPv4 address, or IPv6 address in brackets of the collector
    ///
    /// Named `--collector` because `--host` is already the board tpi talks to.
    #[arg(
        long,
        value_name = "HOST",
        required_if_eq("enable", "true"),
        conflicts_with = "disable"
    )]
    pub collector: Option<String>,
    /// Port on the collector. Defaults to 514.
    ///
    /// Named `--collector-port` because `--port` is already the board's port.
    #[arg(
        long,
        value_name = "PORT",
        value_parser = clap::value_parser!(u16).range(1..),
        conflicts_with = "disable"
    )]
    pub collector_port: Option<u16>,
    /// udp or tcp. Defaults to udp.
    #[arg(long, value_enum, value_name = "PROTOCOL", conflicts_with = "disable")]
    pub protocol: Option<SyslogProtocol>,
}

#[derive(ValueEnum, Clone, Copy, PartialEq, Eq, Debug)]
pub enum SyslogProtocol {
    Udp,
    Tcp,
}

impl SyslogProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            SyslogProtocol::Udp => "udp",
            SyslogProtocol::Tcp => "tcp",
        }
    }
}

#[derive(Args, Clone)]
pub struct NtpArgs {
    #[command(subcommand)]
    pub cmd: Option<NtpCmd>,
}

#[derive(Subcommand, Clone)]
pub enum NtpCmd {
    /// Print the configured servers and the state of the clock
    Show,
    /// Replace the servers, in preference order
    ///
    /// The first is written with chrony's `prefer`, so a LAN source wins over
    /// a pool that happens to answer faster. Pass none to go back to the
    /// image's own pool.
    Set {
        #[arg(value_name = "SERVER")]
        servers: Vec<String>,
    },
}

#[derive(Args, Clone)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub cmd: ConfigCmd,
}

#[derive(Subcommand, Clone)]
pub enum ConfigCmd {
    /// Write this board's settings to a file, or to stdout
    Export {
        /// Where to write it. Omit for stdout.
        #[arg(short, long)]
        file: Option<PathBuf>,
    },
    /// Apply a previously exported file to this board
    Import {
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Apply without asking.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args, Clone)]
#[group(required = true)]
pub struct FlashArgs {
    /// Update a node with an image accessible from the local filesystem,
    /// typically a BMC-visible microSD card.
    #[arg(short, long)]
    pub local: bool,
    /// Update a node with the given image.
    #[arg(short, long)]
    pub image_path: PathBuf,
    /// [possible values: 1-4]
    #[arg(short, long)]
    #[arg(value_parser = clap::value_parser!(u8).range(1..5))]
    pub node: u8,
    /// A sha256 checksum will be used by the BMC to verify the integrity
    /// of the input, in this case, the received OS image.
    #[arg(long)]
    pub sha256: Option<String>,
    /// Opt out of the crc integrity check. This is check is not responsible for
    /// the sha256 validation. But validates the written areas on the node with
    /// a crc digest. Skipping this step will reduce the overall time
    /// but permits corrupted written data.
    #[arg(long)]
    pub skip_crc: bool,
}

#[derive(Args)]
pub struct PowerArgs {
    /// Specify command
    pub cmd: PowerCmd,
    /// [possible values: 1-4], Not specifying a node selects all nodes.
    #[arg(short, long)]
    #[arg(value_parser = clap::value_parser!(u8).range(1..5))]
    pub node: Option<u8>,
}

#[derive(Args, Clone)]
pub struct CoolingArgs {
    /// Specify command
    pub cmd: CoolingCmd,
    /// Specify the cooling device (required for set command)
    pub device: Option<String>,
    /// Specify the cooling device speed (required for set command)
    pub speed: Option<u32>,
    /// Hold the speed: pause the zone's governor so the step stays put
    ///
    /// Without this the kernel takes the fan back at its next poll, a few
    /// seconds later, because the governor is what decides the step.
    #[arg(long, visible_alias = "override")]
    pub hold: bool,
    /// Hand the fan back to the kernel's governor
    ///
    /// Clears a hold. No speed is needed, because the governor is about to
    /// choose one.
    #[arg(long, conflicts_with = "hold")]
    pub auto: bool,
}

#[derive(ValueEnum, Clone, PartialEq, Eq)]
pub enum CoolingCmd {
    Set,
    Status,
}

/// `tpi sdcard` — what is on the card.
#[derive(Args, Debug)]
pub struct SdcardArgs {
    /// A directory on the card, relative to its root. Defaults to the root.
    ///
    /// Always relative and always confined to the card: the daemon refuses
    /// anything that resolves outside it, symlinks included.
    pub path: Option<String>,
}

/// The command line, with an exported `TPI_PASSWORD` giving way to
/// `--password-file` and `--password-stdin`.
///
/// clap counts a value from the environment as if the flag had been typed, so
/// a user who only exported the variable was told that `--password-file` and
/// `--password` cannot be combined. What is typed wins over the environment.
/// Two password flags on the command line are still an error.
pub fn parse_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let error = match Cli::try_parse_from(&args) {
        Err(error) if error.kind() == ErrorKind::ArgumentConflict => error,
        parsed => return parsed,
    };
    let without_variable = Cli::command().mut_arg("PASS", |arg| arg.env(Resettable::Reset));
    match without_variable.try_get_matches_from(&args) {
        Ok(matches) => Cli::from_arg_matches(&matches),
        Err(_) => Err(error),
    }
}

/// The password the rest of the program should use.
///
/// `--password` and `TPI_PASSWORD` still work. They warn, because one is in
/// the process list and an inline assignment of the other is in the shell
/// history. `--password-file` and `--password-stdin` do not warn.
pub fn resolve_password(args: &Cli) -> Result<Option<String>> {
    if args.password_stdin {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .context("reading the password from stdin")?;
        return Ok(Some(one_trailing_newline(text)));
    }
    if let Some(path) = &args.password_file {
        return Ok(Some(read_secret_file(path, "password file")?));
    }
    if args.password.is_some() {
        eprintln!(
            "warning: --password and TPI_PASSWORD leave the password in the process list or the \
             shell history; use --password-file or --password-stdin"
        );
    }
    Ok(args.password.clone())
}

/// Why `--new-password-stdin` cannot be used here. Checked before anything is
/// read or asked.
pub(crate) fn check_new_password_stdin(
    args: &PasswordArgs,
    password_stdin: bool,
    stdin_is_terminal: bool,
) -> Result<()> {
    if !args.new_password_stdin {
        return Ok(());
    }
    if password_stdin {
        bail!(
            "--password-stdin and --new-password-stdin both read stdin, which holds one \
             password; give one of them in a file (--password-file or --new-password-file)"
        );
    }
    if stdin_is_terminal {
        bail!(
            "--new-password-stdin reads a pipe or a file, and stdin is a terminal, which would \
             show the password. Leave the option out to be asked for it."
        );
    }
    Ok(())
}

/// The new password of `tpi password` from a file or stdin, `None` when it is
/// to be asked for. There is no argument or variable that holds it.
pub(crate) fn read_new_password(args: &PasswordArgs) -> Result<Option<String>> {
    if args.new_password_stdin {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .context("reading the new password from stdin")?;
        return Ok(Some(one_trailing_newline(text)));
    }
    args.new_password_file
        .as_deref()
        .map(|path| read_secret_file(path, "new password file"))
        .transpose()
}

/// A file written by `printf '%s\n'` carries a newline that is not part of
/// the password. Only that one trailing line ending is removed.
fn one_trailing_newline(mut text: String) -> String {
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    text
}

/// A file that holds one secret, private to its owner. `what` names it in a
/// refusal.
pub(crate) fn read_secret_file(path: &Path, what: &str) -> Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("cannot read the mode of {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    // Group- or world-readable is the leak this flag exists to avoid, and
    // whoever can write the file chooses the password that is sent.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o066 != 0 {
            bail!(
                "{} is readable or writable by the group or by other users (mode {:o}); a \
                 {what} must be private to its owner: chmod 600",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(not(unix))]
    {
        // The mode check is Unix because the board is Linux.
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(one_trailing_newline(text))
}

#[cfg(test)]
mod password_source {
    use super::{read_secret_file, Cli};

    fn read_password_file(path: &std::path::Path) -> anyhow::Result<String> {
        read_secret_file(path, "password file")
    }
    use clap::{CommandFactory, Parser};

    fn scratch() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tpi-password-{}-{n}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn the_help_names_the_script_alternatives() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("--password-file"), "{help}");
        assert!(help.contains("--password-stdin"), "{help}");
        let flat = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains("One trailing newline is not part of the password"),
            "{help}"
        );
    }

    #[test]
    fn syslog_help_states_the_accepted_limits() {
        let mut command = Cli::command();
        let syslog = command.find_subcommand_mut("syslog").unwrap();
        let show = syslog
            .find_subcommand_mut("show")
            .unwrap()
            .render_long_help()
            .to_string();
        let set = syslog
            .find_subcommand_mut("set")
            .unwrap()
            .render_long_help()
            .to_string();
        for help in [&show, &set] {
            let flat = help.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(flat.contains("plaintext"), "{help}");
            assert!(flat.contains("typed"), "{help}");
            assert!(flat.contains("boot lines"), "{help}");
            assert!(flat.contains("UDP"), "{help}");
        }
    }

    #[test]
    fn syslog_set_enable_needs_a_host() {
        match Cli::try_parse_from(["tpi", "syslog", "set", "--enable"]) {
            Err(error) => assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            ),
            Ok(_) => panic!("--enable without --collector must be refused"),
        }
        Cli::try_parse_from([
            "tpi",
            "syslog",
            "set",
            "--enable",
            "--collector",
            "logs.example",
            "--collector-port",
            "1514",
            "--protocol",
            "tcp",
        ])
        .unwrap();
        Cli::try_parse_from(["tpi", "syslog", "set", "--disable"]).unwrap();
    }

    #[test]
    fn reboot_help_does_not_promise_a_power_cycle_or_power_kept_on_v2_4() {
        let mut command = Cli::command();
        let help = command
            .find_subcommand_mut("reboot")
            .unwrap()
            .render_long_help()
            .to_string();
        let flat = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("when the reboot is a kexec"), "{help}");
        assert!(flat.contains("v2.65.0 or newer"), "{help}");
        assert!(flat.contains("through U-Boot"), "{help}");
        assert!(flat.contains("Shut them down first"), "{help}");
    }

    #[test]
    fn only_one_password_source_is_accepted() {
        let both = Cli::try_parse_from(["tpi", "--password", "secret", "--password-stdin", "info"]);
        assert!(both.is_err(), "flag and stdin together must be refused");
        let file = Cli::try_parse_from([
            "tpi",
            "--password",
            "secret",
            "--password-file",
            "secret.txt",
            "info",
        ]);
        assert!(file.is_err(), "flag and file together must be refused");
        let file_and_stdin = Cli::try_parse_from([
            "tpi",
            "--password-file",
            "secret.txt",
            "--password-stdin",
            "info",
        ]);
        assert!(
            file_and_stdin.is_err(),
            "file and stdin together must be refused"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_password_file_must_not_be_group_or_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let path = dir.join("secret");
        std::fs::write(&path, "s3cret\n").unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let world = read_password_file(&path).unwrap_err().to_string();
        assert!(world.contains("readable"), "{world}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_password_file(&path).is_err());

        for mode in [0o620, 0o602] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let writable = read_password_file(&path).unwrap_err().to_string();
            assert!(writable.contains("writable"), "{writable}");
        }

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_password_file(&path).unwrap(), "s3cret");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_password_is_not_read_from_a_terminal() {
        use super::{check_new_password_stdin, PasswordArgs};
        let args = |new_password_stdin| PasswordArgs {
            new_password_file: None,
            new_password_stdin,
        };
        let error = check_new_password_stdin(&args(true), false, true).unwrap_err();
        assert!(error.to_string().contains("terminal"), "{error}");
        assert!(check_new_password_stdin(&args(true), false, false).is_ok());
        // Without the option a terminal is where the questions are asked.
        assert!(check_new_password_stdin(&args(false), false, true).is_ok());
        assert!(check_new_password_stdin(&args(false), true, true).is_ok());
    }

    #[test]
    fn one_trailing_newline_is_not_part_of_the_password() {
        assert_eq!(super::one_trailing_newline("s3cret\n".into()), "s3cret");
        assert_eq!(super::one_trailing_newline("s3cret\r\n".into()), "s3cret");
        assert_eq!(
            super::one_trailing_newline("s3cret\nmore".into()),
            "s3cret\nmore"
        );
    }
}
