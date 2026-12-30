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

use crate::cli::{
    AdvancedArgs, ApiVersion, Cli, Commands, CoolingArgs, CoolingCmd, EthArgs, EthCmd, FirmwareCmd,
    GetSet, PowerArgs, PowerCmd, UartArgs, UsbArgs,
};
use crate::cli::{FlashArgs, UsbCmd};
use crate::fork_cmd;
use crate::request::Request;
use crate::sanitize::strip_controls;
use crate::tls_verify;
use anyhow::{bail, ensure, Context};
use indicatif::{HumanBytes, ProgressBar, ProgressState, ProgressStyle};
use platform_info::{PlatformInfo, PlatformInfoAPI, UNameAPI};
use reqwest::multipart::Part;
use reqwest::{Body, Client, ClientBuilder};
use std::fmt::Write;
use std::io::IsTerminal;
use std::path::Path;
use std::str::from_utf8;
use std::sync::Arc;
use std::time::Duration;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::time::sleep;
use tokio::{spawn, task::JoinHandle};
use tokio_util::io::ReaderStream;

type ResponsePrinter = fn(&serde_json::Value) -> anyhow::Result<()>;
/// specifies the size of the reader buffer. Increasing the size will also
/// increase the frame size of files streamed over HTTP (up to its max fame
/// size)
const MULTIPART_BUFFER_SIZE: usize = 1024 * 32;

pub struct LegacyHandler {
    request: Request,
    client: Client,
    response_printer: Option<ResponsePrinter>,
    /// `uart get` is the node's own bytes. `--json` keeps those bytes too.
    passthrough: bool,
    json: bool,
    skip_request: bool,
    version: ApiVersion,
    tls_report: Option<Arc<tls_verify::Report>>,
}

impl LegacyHandler {
    fn create_client(
        version: ApiVersion,
        host: &str,
        args: &Cli,
        user_agent: &str,
    ) -> anyhow::Result<(Client, Option<Arc<tls_verify::Report>>)> {
        // reqwest 0.13 no longer selects a rustls crypto provider. Ring is
        // the provider the 0.12 rustls backend used, and it cross-compiles
        // for the board. aws-lc does not. The certificate check installs it
        // again; the V1 client is built before that.
        let _ = rustls::crypto::ring::default_provider().install_default();
        // `tpi password` sends passwords in bodies, which a 307 or 308 would
        // post again to another address. The client serves this one command.
        let redirects = if matches!(args.command, Some(Commands::Password(_))) {
            reqwest::redirect::Policy::none()
        } else {
            reqwest::redirect::Policy::default()
        };
        if version == ApiVersion::V1 {
            if args.pin.is_some() {
                eprintln!("Warning: --pin (or TPI_PIN) has no effect over http, and nothing is remembered");
            }
            // The default header covers login and the v1 upload, which post
            // with the client directly and never see `Request::new`.
            let client = Client::builder()
                .user_agent(user_agent)
                .redirect(redirects)
                .build()?;
            return Ok((client, None));
        }

        let builder = ClientBuilder::new()
            .user_agent(user_agent)
            .redirect(redirects)
            .gzip(true)
            .http1_only()
            .https_only(true);
        let given = args
            .pin
            .as_deref()
            // An empty TPI_PIN is "not set", not a fingerprint of no digits.
            .filter(|text| !text.trim().is_empty())
            .map(tls_verify::parse_fingerprint)
            .transpose()?;
        let typed_host = args.host.as_deref().unwrap_or(host);
        let target = tls_verify::Target::new(host, version.scheme(), typed_host, args.port);
        // The localhost build talks to the daemon on this machine. Skipping
        // is limited to those two addresses; a name still has to verify.
        let localhost_build = cfg!(feature = "localhost");
        match tls_verify::mode(&target, host, args.insecure, localhost_build, given)? {
            tls_verify::Mode::Skip => {
                Ok((builder.danger_accept_invalid_certs(true).build()?, None))
            }
            tls_verify::Mode::Verify(expected) => {
                let (config, report) = tls_verify::client_config(target, expected)?;
                Ok((builder.use_preconfigured_tls(config).build()?, Some(report)))
            }
        }
    }

    pub fn new(host: String, args: &Cli) -> anyhow::Result<Self> {
        let json = args.json;
        let version = args.api_version.expect("Missing API version");
        // Before `resolve_password` reads stdin.
        if let Some(Commands::Password(password)) = &args.command {
            crate::cli::check_new_password_stdin(
                password,
                args.password_stdin,
                std::io::stdin().is_terminal(),
            )?;
        }
        let creds = (args.user.clone(), crate::cli::resolve_password(args)?);
        let user_agent = PlatformInfo::new()
            .map(|nfo| {
                format!(
                    "TPI ({};{};{})",
                    nfo.sysname().to_string_lossy(),
                    nfo.machine().to_string_lossy(),
                    nfo.osname().to_string_lossy()
                )
            })
            .unwrap_or("TPI".to_string());
        let mut request = Request::new(host.clone(), version, creds, &user_agent)?;
        if args.allow_cleartext_auth {
            request.allow_cleartext_auth();
        }
        // `--insecure`, and the localhost build's loopback exception. Either
        // way the peer is not authenticated, so a cached token stays put.
        if tls_verify::skip_verification(&host, args.insecure, cfg!(feature = "localhost")) {
            request.skip_token_cache();
        }
        let (client, tls_report) = Self::create_client(version, &host, args, &user_agent)?;

        Ok(Self {
            request,
            client,
            response_printer: None,
            passthrough: false,
            json,
            skip_request: false,
            version,
            tls_report,
        })
    }

    /// What the certificate check refused, for the command's error message.
    pub fn tls_report(&self) -> Option<Arc<tls_verify::Report>> {
        self.tls_report.clone()
    }

    /// Handler for CLI commands. Responses are printed to stdout and need to be formatted
    /// using the JSON format with a key `response`.
    pub async fn handle_cmd(mut self, command: &Commands) -> anyhow::Result<u8> {
        // The fork's commands do not fit the build-one-request shape below:
        // each opens with the version gate, and several make a second call
        // or assemble a table. They return their own exit code.
        match command {
            Commands::About => {
                return fork_cmd::about(&self.request, &self.client, self.json).await
            }
            Commands::Nodes => {
                return fork_cmd::nodes(&self.request, &self.client, self.json).await
            }
            Commands::Eth(args) if args.cmd == EthCmd::Status => {
                return fork_cmd::eth_status(&self.request, &self.client, self.json).await
            }
            Commands::Thermal => {
                return fork_cmd::thermal(&self.request, &self.client, self.json).await
            }
            Commands::Health => {
                return fork_cmd::health(&self.request, &self.client, self.json).await
            }
            Commands::Sdcard(args) => {
                return fork_cmd::sdcard(
                    &self.request,
                    &self.client,
                    args.path.as_deref(),
                    self.json,
                )
                .await
            }
            Commands::Hostname(args) => {
                return fork_cmd::hostname_cmd(&self.request, &self.client, args, self.json).await
            }
            Commands::Otlp(args) => {
                return crate::otlp_cmd::otlp_cmd(
                    &self.request,
                    &self.client,
                    args.cmd.as_ref(),
                    self.json,
                )
                .await
            }
            Commands::Network(args) => {
                return match &args.cmd {
                    crate::cli::NetworkCmd::Switch(switch) => {
                        fork_cmd::switch_cmd(&self.request, &self.client, &switch.cmd, self.json)
                            .await
                    }
                    crate::cli::NetworkCmd::Address(address) => {
                        fork_cmd::address_cmd(&self.request, &self.client, &address.cmd, self.json)
                            .await
                    }
                };
            }
            Commands::Tls(args) => {
                return fork_cmd::tls_cmd(
                    &self.request,
                    &self.client,
                    &args.cmd,
                    self.json,
                    self.tls_report.as_deref(),
                )
                .await
            }
            Commands::SshKey(args) => {
                return fork_cmd::ssh_key_cmd(&self.request, &self.client, &args.cmd, self.json)
                    .await
            }
            Commands::Syslog(args) => {
                return fork_cmd::syslog_cmd(
                    &self.request,
                    &self.client,
                    args.cmd.as_ref(),
                    self.json,
                )
                .await
            }
            Commands::Password(args) => {
                return fork_cmd::password_cmd(&self.request, &self.client, args, self.json).await
            }
            Commands::Ntp(args) => {
                return fork_cmd::ntp_cmd(&self.request, &self.client, args.cmd.as_ref(), self.json)
                    .await
            }
            Commands::Config(args) => {
                return fork_cmd::config_cmd(&self.request, &self.client, &args.cmd, self.json)
                    .await
            }
            Commands::Firmware(args) => match &args.cmd {
                Some(FirmwareCmd::List(a)) => {
                    return fork_cmd::list(&self.request, &self.client, a, self.json).await
                }
                Some(FirmwareCmd::Check) => {
                    return fork_cmd::check(&self.request, &self.client, self.json).await
                }
                Some(FirmwareCmd::Unstage) => {
                    return fork_cmd::unstage(&self.request, &self.client, self.json).await
                }
                Some(FirmwareCmd::Slots) => {
                    return fork_cmd::slots(&self.request, &self.client, self.json).await
                }
                Some(FirmwareCmd::Install(a)) => {
                    return fork_cmd::install(&self.request, &self.client, a, self.json).await
                }
                Some(FirmwareCmd::Sources(a)) => {
                    return fork_cmd::sources(&self.request, &self.client, &a.cmd, self.json).await
                }
                Some(FirmwareCmd::Upload(_)) | None => {}
            },
            _ => {}
        }

        match command {
            Commands::Power(args) => self.handle_power_nodes(args)?,
            Commands::Usb(args) => self.handle_usb(args)?,
            Commands::Firmware(args) => match (&args.cmd, &args.file) {
                (Some(FirmwareCmd::Upload(u)), _) => {
                    self.handle_firmware(&u.file, u.sha256.as_deref(), u.park)
                        .await?
                }
                // `tpi firmware --file X` predates the subcommands and is in
                // people's scripts; it keeps working and means `upload`.
                (None, Some(file)) => {
                    self.handle_firmware(file, args.sha256.as_deref(), false)
                        .await?
                }
                (None, None) => bail!(
                    "`tpi firmware` needs a subcommand: list, check, install, unstage, sources or upload"
                ),
                _ => unreachable!("handled above"),
            },
            Commands::Flash(args) => self.handle_flash(args).await?,
            Commands::Eth(args) => self.handle_eth(args)?,
            Commands::Uart(args) => self.handle_uart(args)?,
            Commands::Cooling(args) => self.handle_cooling(args).await?,
            Commands::Advanced(args) => self.handle_advanced(args).await?,
            // Returned above; the compiler cannot see that through the
            // first match, so they are named rather than caught by a `_`
            // arm that would also swallow a genuinely new command.
            Commands::About
            | Commands::Health
            | Commands::Nodes
            | Commands::Otlp(_)
            | Commands::Sdcard(_)
            | Commands::Thermal
            | Commands::Hostname(_)
            | Commands::Ntp(_)
            | Commands::Config(_)
            | Commands::Tls(_)
            | Commands::SshKey(_)
            | Commands::Syslog(_)
            | Commands::Password(_)
            | Commands::Network(_) => {
                unreachable!("handled by the fork dispatch above")
            }
            Commands::Info => self.handle_info(),
            Commands::Reboot => self.handle_reboot(),
            #[cfg(feature = "localhost")]
            Commands::Eeprom(args) => self.handle_eeporm(args).await?,
        }

        if self.skip_request {
            return Ok(0);
        }

        // The same reading as `fork::unwrap`. A non-success status used to
        // be printed and then exited 0, so a script believed the node changed.
        // Read the query before `send` takes the request.
        let what = self
            .request
            .url()
            .query_pairs()
            .find(|(key, _)| key == "type")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_else(|| "request".to_string());

        let response = self.request.send(self.client).await?;
        let status = response.status();
        let bytes = response.bytes().await?;

        let body: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(b) => b,
            Err(_) => bail!(
                "{}:\n{}",
                status.canonical_reason().unwrap_or("unknown reason"),
                from_utf8(&bytes).unwrap_or("error parsing server response")
            ),
        };

        if let Some(error) = crate::fork::refusal(status, &body, &what) {
            return Err(error);
        }

        if self.json {
            // `uart get --json` is still the byte stream, escaped only as JSON
            // requires. Every other command's text is stripped first.
            let body = if self.passthrough {
                body
            } else {
                crate::sanitize::json(body)
            };
            println!("{body}");
            return Ok(0);
        }

        let extracted = crate::fork::response_entry(&body)?;
        if let Some(printer) = self.response_printer {
            printer(extracted)?;
        } else {
            // No printer was set. Print the entry as text.
            println!("{}", strip_controls(&extracted.to_string()));
        }
        Ok(0)
    }

    fn handle_info(&mut self) {
        self.request
            .url_mut()
            .query_pairs_mut()
            .append_pair("opt", "get")
            .append_pair("type", "other");

        self.response_printer = Some(info_printer);
    }

    fn handle_uart(&mut self, args: &UartArgs) -> anyhow::Result<()> {
        let mut serializer = self.request.url_mut().query_pairs_mut();
        if args.action == GetSet::Get {
            serializer
                .append_pair("opt", "get")
                .append_pair("type", "uart")
                .append_pair("node", &(args.node - 1).to_string());
            self.response_printer = Some(uart_printer);
            self.passthrough = true;
        } else {
            ensure!(
                args.cmd.is_some(),
                "uart set command requires `--cmd` argument."
            );
            serializer
                .append_pair("opt", "set")
                .append_pair("type", "uart")
                .append_pair("node", &(args.node - 1).to_string())
                .append_pair("cmd", args.cmd.as_ref().unwrap());
            self.response_printer = Some(result_printer);
        }
        Ok(())
    }

    fn handle_reboot(&mut self) {
        self.request
            .url_mut()
            .query_pairs_mut()
            .append_pair("opt", "set")
            .append_pair("type", "reboot");
        self.response_printer = Some(result_printer);
    }

    fn handle_eth(&mut self, args: &EthArgs) -> anyhow::Result<()> {
        match args.cmd {
            EthCmd::Reset => {
                self.request
                    .url_mut()
                    .query_pairs_mut()
                    .append_pair("opt", "set")
                    .append_pair("type", "network")
                    .append_pair("cmd", "reset");
            }
            // A read with its own table and version gate, returned from the
            // first match above.
            EthCmd::Status => unreachable!("handled by the fork dispatch"),
        }

        self.response_printer = Some(result_printer);
        Ok(())
    }

    /// `opt=set`, `type=firmware` and `file`. Both uploads send these; v1.1
    /// adds `length` on the same query, then `park` and `sha256` when asked.
    fn firmware_set_pairs(file: &str) -> [(&str, &str); 3] {
        [("opt", "set"), ("type", "firmware"), ("file", file)]
    }

    async fn handle_firmware(
        &mut self,
        path: &Path,
        sha256: Option<&str>,
        park: bool,
    ) -> anyhow::Result<()> {
        // Silently ignoring --park here would install an image the operator
        // asked to merely put on the card, and the first they would know is a
        // board rebooting into it.
        if park && self.version == ApiVersion::V1 {
            bail!(
                "--park needs the v1-1 API; this run forced `-a v1`, where the board has no \
                 park mode and would install the image instead"
            );
        }

        let (mut file, file_name, size) = Self::open_file(path).await?;
        if self.version == ApiVersion::V1 {
            // Opt out of the global request/response handler as we implement an
            // alternative flow here.
            self.skip_request = true;
            {
                let mut query = self.request.url_mut().query_pairs_mut();
                for (key, value) in Self::firmware_set_pairs(&file_name) {
                    query.append_pair(key, value);
                }
            }
            self.handle_file_upload_v1(&mut file, file_name).await
        } else {
            self.skip_request = true;
            {
                let mut query = self.request.url_mut().query_pairs_mut();
                for (key, value) in Self::firmware_set_pairs(&file_name) {
                    query.append_pair(key, value);
                }
                query.append_pair("length", &size.to_string());
            }
            if park {
                // The daemon writes the image to the card and stops. Nothing
                // is staged, so nothing is armed and no reboot is implied.
                self.request
                    .url_mut()
                    .query_pairs_mut()
                    .append_pair("park", "1");
            }
            if let Some(sha256) = sha256 {
                self.request
                    .url_mut()
                    .query_pairs_mut()
                    .append_pair("sha256", sha256);
            }
            self.handle_file_upload_v1_1(file, size).await
        }
    }

    async fn open_file(path: &Path) -> anyhow::Result<(File, String, u64)> {
        let mut file = OpenOptions::new()
            .read(true)
            .open(path)
            .await
            .with_context(|| format!("cannot open file {}", path.to_string_lossy()))?;

        let file_size = file.seek(std::io::SeekFrom::End(0)).await?;
        file.seek(std::io::SeekFrom::Start(0)).await?;

        let file_name = path
            .file_name()
            .ok_or(anyhow::anyhow!("file_name could not be extracted"))?
            .to_string_lossy()
            .to_string();
        Ok((file, file_name, file_size))
    }

    async fn handle_flash(&mut self, args: &FlashArgs) -> anyhow::Result<()> {
        // Opt out of the global request/response handler as we implement an alternative flow here.
        self.skip_request = true;

        if args.local {
            return self.handle_local_file_upload(args).await;
        }

        let (mut file, file_name, file_size) = Self::open_file(&args.image_path).await?;
        println!("request flashing of {file_name} to node {}", args.node);

        self.request
            .url_mut()
            .query_pairs_mut()
            .append_pair("opt", "set")
            .append_pair("type", "flash")
            .append_pair("file", &file_name)
            .append_pair("length", &file_size.to_string())
            .append_pair("node", &(args.node - 1).to_string());

        if let Some(sha256) = &args.sha256 {
            self.request
                .url_mut()
                .query_pairs_mut()
                .append_pair("sha256", sha256);
        }

        if args.skip_crc {
            self.request
                .url_mut()
                .query_pairs_mut()
                .append_key_only("skip_crc");
        }

        if self.version == ApiVersion::V1 {
            self.handle_file_upload_v1(&mut file, file_name).await
        } else {
            self.handle_file_upload_v1_1(file, file_size).await
        }
    }

    async fn handle_local_file_upload(&mut self, args: &FlashArgs) -> anyhow::Result<()> {
        self.request
            .url_mut()
            .query_pairs_mut()
            .append_pair("opt", "set")
            .append_pair("type", "flash")
            .append_key_only("local")
            .append_pair("file", &args.image_path.to_string_lossy())
            .append_pair("node", &(args.node - 1).to_string());

        let response = self.request.clone().send(self.client.clone()).await?;
        let status = response.status();
        let json_res = response.json::<serde_json::Value>().await;

        if !status.is_success() {
            if let Ok(json) = &json_res {
                if let Some(err) = json.get("response") {
                    println!("Error: {}", strip_controls(&err.to_string()));
                }
            }
            bail!("Failed to begin flashing: {}", status);
        }

        let handle_id = get_json_num(&json_res?, "handle")?;

        println!("Flashing from image file {}...", args.image_path.display());

        let progress_watcher = self.create_progress_watching_thread(handle_id);

        progress_watcher
            .await
            .context("failed to wait for thread")??;

        Ok(())
    }

    fn create_progress_watching_thread(&self, handle_id: u64) -> JoinHandle<anyhow::Result<()>> {
        Self::watch_flash_progress(&self.request, &self.client, handle_id)
    }

    /// Follows a flash to completion, drawing the daemon's progress.
    ///
    /// An associated function rather than a method because `tpi firmware
    /// install` of an image already on the board goes through the transfer
    /// endpoint with no upload, and needs exactly this and nothing else the
    /// handler owns.
    pub(crate) fn watch_flash_progress(
        request: &Request,
        client: &Client,
        handle_id: u64,
    ) -> JoinHandle<anyhow::Result<()>> {
        let initial_delay = Duration::from_secs(3);
        let update_period = Duration::from_millis(500);

        let client = client.clone();
        let mut req = request.clone();

        req.url_mut()
            .query_pairs_mut()
            .clear()
            .append_pair("opt", "get")
            .append_pair("type", "flash");

        spawn(async move {
            let mut bar: Option<ProgressBar> = None;
            let mut verifying = false;

            sleep(initial_delay).await;

            loop {
                let response = req
                    .clone()
                    .send(client.clone())
                    .await
                    .context("Failed to send progress status request")?;

                let status = response.status();
                let json = response
                    .json::<serde_json::Value>()
                    .await
                    .context("Failed to parse response as JSON")?;

                match read_flash_status(status, &json)? {
                    FlashProgress::Transferring {
                        id,
                        file_size,
                        bytes_written,
                    } => {
                        if id != handle_id {
                            bail!("Invalid flashing handle");
                        }

                        if let Some(bar) = &mut bar {
                            let Some(bytes_written) = bytes_written else {
                                bail!("API error: expected `bytes_written` key");
                            };
                            if bytes_written >= file_size {
                                if !verifying {
                                    bar.finish_and_clear();
                                    *bar = build_spinner();
                                    bar.set_message("Verifying checksum...");
                                    verifying = true;
                                }
                            } else {
                                bar.set_position(bytes_written);
                            }
                        } else {
                            bar = Some(build_progress_bar(file_size));
                        }

                        sleep(update_period).await;
                    }
                    FlashProgress::Done => {
                        println!("Done");
                        break;
                    }
                }
            }

            Ok(())
        })
    }

    async fn handle_file_upload_v1(
        &self,
        file: &mut File,
        file_name: String,
    ) -> anyhow::Result<()> {
        println!("Warning: large files will very likely to fail to be uploaded in version 1");

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).await?;
        let part = Part::bytes(bytes)
            .mime_str("application/octet-stream")?
            .file_name(file_name);
        let form = reqwest::multipart::Form::new().part("file", part);
        let response = self
            .client
            .post(self.request.url().clone())
            .multipart(form)
            .send()
            .await?;
        // The response used to be dropped, so a refused upload exited 0.
        require_upload_success(
            response.status(),
            &response.text().await.unwrap_or_default(),
        )
    }

    async fn handle_file_upload_v1_1(&self, file: File, file_size: u64) -> anyhow::Result<()> {
        let req = self.request.clone();
        let response = req
            .send(self.client.clone())
            .await
            .context("flash request")?;

        if !response.status().is_success() {
            bail!("could not execute flashing: {}", response.text().await?);
        }

        let json: serde_json::Value = response.json().await?;
        let handle = json["handle"].as_u64().unwrap_or_default();

        println!("started transfer of {}..", HumanBytes(file_size));
        let pb = build_progress_bar(file_size);
        let stream = ReaderStream::with_capacity(pb.wrap_async_write(file), MULTIPART_BUFFER_SIZE);
        let stream_part =
            reqwest::multipart::Part::stream_with_length(Body::wrap_stream(stream), file_size)
                .mime_str("application/octet-stream")?;

        let mut multipart_request = self.request.to_post()?;
        multipart_request
            .url_mut()
            .path_segments_mut()
            .unwrap()
            .push("upload")
            .push(&handle.to_string());

        let form = reqwest::multipart::Form::new().part("file", stream_part);
        multipart_request.set_multipart(form);
        multipart_request.send(self.client.clone()).await?;

        let progress_watcher = self.create_progress_watching_thread(handle);
        progress_watcher
            .await
            .context("failed to wait for thread")??;

        Ok(())
    }

    fn handle_usb(&mut self, args: &UsbArgs) -> anyhow::Result<()> {
        let mut serializer = self.request.url_mut().query_pairs_mut();
        if args.mode == UsbCmd::Status {
            serializer
                .append_pair("opt", "get")
                .append_pair("type", "usb");
            self.response_printer = Some(print_usb_status);
            return Ok(());
        }

        let Some(node) = args.node else {
            bail!("`--node` argument missing")
        };

        serializer
            .append_pair("opt", "set")
            .append_pair("type", "usb")
            .append_pair("node", &(node - 1).to_string());

        let mut mode = match args.mode {
            UsbCmd::Host => 0,
            UsbCmd::Device => 1,
            UsbCmd::Flash => 2,
            UsbCmd::Status => panic!("cannot reach here"),
        };

        mode |= u8::from(args.bmc) << 2;
        serializer.append_pair("mode", &mode.to_string());

        self.response_printer = Some(result_printer);
        Ok(())
    }

    fn handle_power_nodes(&mut self, args: &PowerArgs) -> anyhow::Result<()> {
        let mut serializer = self.request.url_mut().query_pairs_mut();
        if args.cmd == PowerCmd::Status {
            serializer
                .append_pair("opt", "get")
                .append_pair("type", "power");
            self.response_printer = Some(print_power_status_nodes);
            return Ok(());
        } else if args.cmd == PowerCmd::Reset {
            ensure!(args.node.is_some(), "`--node` argument must be set.");
            serializer
                .append_pair("opt", "set")
                .append_pair("type", "reset")
                .append_pair("node", &(args.node.unwrap() - 1).to_string());
            self.response_printer = Some(result_printer);
            return Ok(());
        }

        serializer
            .append_pair("opt", "set")
            .append_pair("type", "power");

        let on_bit = if args.cmd == PowerCmd::On { "1" } else { "0" };

        if let Some(node) = args.node {
            serializer.append_pair(&format!("node{}", node), on_bit);
        } else {
            serializer.append_pair("node1", on_bit);
            serializer.append_pair("node2", on_bit);
            serializer.append_pair("node3", on_bit);
            serializer.append_pair("node4", on_bit);
        }
        self.response_printer = Some(result_printer);
        Ok(())
    }

    async fn handle_cooling(&mut self, args: &CoolingArgs) -> anyhow::Result<()> {
        let mut serializer = self.request.url_mut().query_pairs_mut();
        match args.cmd {
            CoolingCmd::Status => {
                serializer
                    .append_pair("opt", "get")
                    .append_pair("type", "cooling");
            }
            CoolingCmd::Set => {
                let Some(device) = args.device.as_ref() else {
                    return Err(anyhow::anyhow!(
                        "A device argument is required for the set command"
                    ));
                };

                serializer
                    .append_pair("opt", "set")
                    .append_pair("type", "cooling")
                    .append_pair("device", device);

                if args.auto {
                    // No speed: the daemon resumes the governor and lets it
                    // pick the step, so a number sent here would only be
                    // overwritten a poll later.
                    serializer.append_pair("mode", "auto");
                } else {
                    let Some(speed) = args.speed else {
                        return Err(anyhow::anyhow!(
                            "A speed argument is required for the set command, \
                             unless --auto is given"
                        ));
                    };
                    serializer.append_pair("speed", &speed.to_string());
                    if args.hold {
                        serializer.append_pair("mode", "manual");
                    }
                }
            }
        }

        self.response_printer = Some(cooling_printer);

        Ok(())
    }

    async fn handle_advanced(&mut self, args: &AdvancedArgs) -> anyhow::Result<()> {
        match args.mode {
            crate::cli::ModeCmd::Normal => {
                self.request
                    .url_mut()
                    .query_pairs_mut()
                    .append_pair("opt", "set")
                    .append_pair("type", "clear_usb_boot")
                    .append_pair("node", &(args.node - 1).to_string());
                let response = self.request.clone().send(self.client.clone()).await?;

                if !response.status().is_success() {
                    bail!("could not execute Normal mode: {}", response.text().await?);
                }

                return self.handle_power_nodes(&PowerArgs {
                    cmd: PowerCmd::Reset,
                    node: Some(args.node),
                });
            }
            crate::cli::ModeCmd::Msd => {
                self.request
                    .url_mut()
                    .query_pairs_mut()
                    .append_pair("opt", "set")
                    .append_pair("type", "node_to_msd")
                    .append_pair("node", &(args.node - 1).to_string());
            }
        }
        self.response_printer = Some(result_printer);

        Ok(())
    }

    #[cfg(feature = "localhost")]
    async fn handle_eeporm(&mut self, args: &crate::cli::EepromArgs) -> anyhow::Result<()> {
        use board_info::BoardInfo;

        self.skip_request = true;
        let mut board_info = BoardInfo::load()?;
        match args.cmd {
            GetSet::Get => {
                if let Some(attribute) = &args.attribute {
                    println!("{}", board_info.value_of(attribute))
                } else {
                    println!("{:#?}", board_info)
                }
            }
            GetSet::Set => {
                if let Ok(ver) = std::env::var("tpi_hw_version") {
                    let val = if ver.to_lowercase().starts_with("0x") {
                        u16::from_str_radix(&ver[2..], 16)?
                    } else {
                        ver.parse::<u16>()?
                    };
                    board_info.hw_version(val);
                }
                if let Ok(dt) = std::env::var("tpi_factory_date") {
                    board_info.factory_date(dt.parse::<u16>()?);
                }
                if let Ok(ser) = std::env::var("tpi_factory_serial") {
                    board_info.factory_serial(ser);
                }
                if let Ok(name) = std::env::var("tpi_product_name") {
                    board_info.product_name(name);
                }
                if let Ok(mac) = std::env::var("tpi_mac") {
                    board_info.mac(mac).context("parsing mac")?;
                }

                board_info.write_back()?;
            }
        }
        board_info.verify_eeprom()
    }
}

fn print_power_status_nodes(map: &serde_json::Value) -> anyhow::Result<()> {
    for line in power_status_lines(map)? {
        println!("{line}");
    }
    Ok(())
}

fn power_status_lines(map: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let results = map
        .get("result")
        .context("API error")?
        .as_array()
        .context("API error")?
        .first()
        .context("API error: `result` is empty")?
        .as_object()
        .context("response parse error")?;

    let mut lines = Vec::new();
    for (key, value) in results {
        // The daemon answers "1", "0", or "Unknown" for a rail it could not
        // read -- its own schema says so. Parsing straight to a number turned
        // that third case into `invalid digit found in string` and a raw JSON
        // dump, on exactly the board you would be running this against.
        let raw = value.as_str().context("API error")?;
        let status = match raw {
            "1" => "On",
            "0" => "off",
            other => other,
        };
        lines.push(format!(
            "{}: {}",
            strip_controls(key),
            strip_controls(status)
        ));
    }

    Ok(lines)
}

fn result_printer(result: &serde_json::Value) -> anyhow::Result<()> {
    let res = get_json_str(result, "result")?;
    println!("{}", strip_controls(res));
    Ok(())
}

fn info_printer(map: &serde_json::Value) -> anyhow::Result<()> {
    let results = map
        .get("result")
        .context("API error")?
        .as_array()
        .context("API error")?
        .first()
        .context("API error: `result` is empty")?
        .as_object()
        .context("response parse error")?;

    println!("|{:-^15}|{:-^28}|", "key", "value");
    for (key, value) in results {
        let text = value.as_str().context("API error")?;
        println!(" {:<15}: {}", strip_controls(key), strip_controls(text));
    }
    println!("|{:-^15}|{:-^28}|", "", "");
    Ok(())
}

fn print_usb_status(map: &serde_json::Value) -> anyhow::Result<()> {
    let results = map
        .get("result")
        .context("API error")?
        .as_array()
        .context("API error")?
        .first()
        .context("API error: `result` is empty")?;

    let node = strip_controls(&get_json_str(results, "node")?.to_lowercase()).into_owned();
    let mode = strip_controls(&get_json_str(results, "mode")?.to_lowercase()).into_owned();
    let route = strip_controls(&get_json_str(results, "route")?.to_lowercase()).into_owned();

    println!("{:^12}-->{:^12}", "USB Host", "USB Device");

    let (host, device) = if mode == "host" {
        (node, route)
    } else {
        (route, node)
    };

    println!("{:^12}-->{:^12}", host, device);

    Ok(())
}

fn uart_printer(map: &serde_json::Value) -> anyhow::Result<()> {
    // Not `strip_controls`. This is the node's byte stream, and a control
    // byte here is data, not a label the BMC invented.
    let data = get_json_str(map, "uart")?;

    print!("{data}");

    Ok(())
}

fn cooling_printer(map: &serde_json::Value) -> anyhow::Result<()> {
    if map.get("result").and_then(|r| r.as_str()).is_some() {
        println!("{}", strip_controls(get_json_str(map, "result")?));
        return Ok(());
    }

    let results = map
        .get("result")
        .context("API error")?
        .as_array()
        .context("API error")?;

    if results.is_empty() {
        println!("No cooling devices found");
    } else {
        println!(
            "|{:-^15}|{:-^7}|{:-^11}|{:-^10}|",
            "Device", "Speed", "Max Speed", "Governor"
        );
        for device in results {
            let name = get_json_str(device, "device")?;
            let speed = get_json_num(device, "speed")?;
            let max_speed = get_json_num(device, "max_speed")?;
            // A daemon older than 2.21 sends no `overridden`, and the honest
            // word for that is not "running" -- it is that this daemon does
            // not say. Printing "running" there would be inventing the one
            // fact this column exists to report.
            let governor = match device.get("overridden").and_then(|o| o.as_bool()) {
                Some(true) => "paused",
                Some(false) => "running",
                None => "-",
            };
            println!(
                "|{:<15}|{:>7}|{:>11}|{:>10}|",
                strip_controls(name),
                speed,
                max_speed,
                governor
            );
        }
    }

    Ok(())
}

fn build_progress_bar(size: u64) -> ProgressBar {
    let pb = ProgressBar::new(size);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.blue/blue}] {bytes}/{total_bytes} ({eta})",
        )
        .unwrap()
        .with_key("eta", |state: &ProgressState, w: &mut dyn Write| {
            write!(w, "{:.1}s", state.eta().as_secs_f64()).unwrap();
        })
        .progress_chars("#>-"),
    );
    pb
}

fn build_spinner() -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.enable_steady_tick(Duration::from_millis(120));
    pb.set_style(ProgressStyle::with_template("{spinner:.green} {msg}").unwrap());
    pb
}

/// A v1 upload that the board refused is a failed command, not a success
/// that happens to have printed nothing.
fn require_upload_success(status: reqwest::StatusCode, body: &str) -> anyhow::Result<()> {
    if status.is_success() {
        return Ok(());
    }
    bail!("could not upload the file: {status}: {body}")
}

fn get_json_str<'m>(map: &'m serde_json::Value, key: &str) -> anyhow::Result<&'m str> {
    map.get(key)
        .with_context(|| format!("API error: expected `{key}` key"))?
        .as_str()
        .with_context(|| format!("API error: `{key}` is not a string"))
}

#[derive(Debug)]
enum FlashProgress {
    Transferring {
        id: u64,
        file_size: u64,
        bytes_written: Option<u64>,
    },
    Done,
}

/// Turns one progress response into the next step. A reported flash error is
/// a failure, so the process can exit non-zero instead of returning success.
fn read_flash_status(
    status: reqwest::StatusCode,
    json: &serde_json::Value,
) -> anyhow::Result<FlashProgress> {
    if !status.is_success() {
        if let Some(err) = json.get("response") {
            println!("Error: {}", strip_controls(&err.to_string()));
        }
        bail!("Failed to get flashing progress: {status}");
    }

    if let Some(map) = json.get("Transferring") {
        return Ok(FlashProgress::Transferring {
            id: get_json_num(map, "id")?,
            file_size: get_json_num(map, "size")?,
            bytes_written: map.get("bytes_written").and_then(|v| v.as_u64()),
        });
    }

    if json.get("Done").is_some() {
        return Ok(FlashProgress::Done);
    }

    if let Some(map) = json.get("Error") {
        bail!("Error occured during flashing: {map}");
    }

    bail!("Unexpected response: {json:#?}");
}

fn get_json_num(map: &serde_json::Value, key: &str) -> anyhow::Result<u64> {
    map.get(key)
        .with_context(|| format!("API error: expected `{key}` key"))?
        .as_u64()
        .with_context(|| format!("API error: `{key}` is not a number"))
}

#[cfg(test)]
mod flash_status_tests {
    use super::{read_flash_status, require_upload_success, FlashProgress, LegacyHandler};
    use crate::cli::{ApiVersion, Cli};
    use clap::Parser;
    use reqwest::StatusCode;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    #[test]
    fn a_refused_v1_upload_is_an_error() {
        assert!(require_upload_success(StatusCode::OK, "").is_ok());
        let err = require_upload_success(StatusCode::FORBIDDEN, "no").unwrap_err();
        let text = err.to_string();
        assert!(text.contains("403"), "{text}");
        assert!(text.contains("no"), "{text}");
    }

    #[tokio::test]
    async fn the_client_sends_the_user_agent_it_was_given() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(String::new()));
        let recorded = seen.clone();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            *recorded.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = stream.write_all(
                b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
        });

        let args = Cli::try_parse_from(["tpi", "-a", "v1", "info"]).unwrap();
        let (client, _) =
            LegacyHandler::create_client(ApiVersion::V1, "127.0.0.1", &args, "TPI (test)").unwrap();
        client
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap();
        let text = seen.lock().unwrap().clone();
        assert!(
            text.to_ascii_lowercase().contains("user-agent: tpi (test)"),
            "{text}"
        );
    }

    #[test]
    fn a_reported_flash_error_is_a_failure() {
        let json = serde_json::json!({"Error": "disk"});
        let err = read_flash_status(StatusCode::OK, &json).unwrap_err();
        assert!(err.to_string().contains("Error occured during flashing"));
    }

    #[test]
    fn an_http_error_is_a_failure() {
        let json = serde_json::json!({"response": "nope"});
        let err = read_flash_status(StatusCode::INTERNAL_SERVER_ERROR, &json).unwrap_err();
        assert!(err.to_string().contains("Failed to get flashing progress"));
    }

    #[test]
    fn done_is_success() {
        let json = serde_json::json!({"Done": true});
        assert!(matches!(
            read_flash_status(StatusCode::OK, &json).unwrap(),
            FlashProgress::Done
        ));
    }
}

#[cfg(test)]
mod printer_tests {
    use super::{info_printer, power_status_lines, print_power_status_nodes, uart_printer};

    #[test]
    fn an_empty_power_array_is_an_error() {
        let err = print_power_status_nodes(&serde_json::json!({"result": []})).unwrap_err();
        assert!(err.to_string().contains("empty"), "{err}");
    }

    #[test]
    fn info_rejects_a_value_that_is_not_a_string() {
        let err = info_printer(&serde_json::json!({"result": [{"node": 1}]})).unwrap_err();
        assert!(err.to_string().contains("API error"), "{err}");
    }

    /// bmcd 2.52.0 answers `uart get` with a 500 body and no `uart` key when
    /// the node's port failed to open. That used to panic.
    #[test]
    fn a_missing_uart_key_is_an_error() {
        let err = uart_printer(&serde_json::json!({"result": "serial port failed"})).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("uart"), "{text}");
    }

    /// bmcd answers "Unknown" for a rail it could not read. Reading every
    /// value as a number failed the whole command with "invalid digit".
    #[test]
    fn an_unknown_power_rail_is_printed_not_refused() {
        let answer = serde_json::json!({"result": [{
            "node1": "1", "node2": "0", "node3": "Unknown", "node4": "1"
        }]});
        assert_eq!(
            power_status_lines(&answer).unwrap(),
            ["node1: On", "node2: off", "node3: Unknown", "node4: On"]
        );
    }

    #[test]
    fn a_uart_value_of_the_wrong_type_is_an_error() {
        let err = uart_printer(&serde_json::json!({"uart": 1})).unwrap_err();
        assert!(err.to_string().contains("not a string"), "{err}");
    }
}
