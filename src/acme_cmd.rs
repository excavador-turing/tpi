// Copyright 2026 excavador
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

//! `tpi tls acme show | set | renew | off` -- the board gets its certificate
//! from a private CA and renews it by itself.
//!
//! Like `tls install`, these send a JSON body to a path of the fork's own,
//! because the EAB key is a secret and the board writes every mutating legacy
//! query to its audit log.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use tokio::time::{sleep, timeout, Instant};

use crate::cli::{read_secret_file, AcmeCmd, AcmeSetArgs};
use crate::fork;
use crate::request::Request;
use crate::tls_verify::Report;

/// The daemon's path for the ACME settings and state.
const PATH: &str = "tls/acme";
const RENEW_PATH: &str = "tls/acme/renew";
const CERTIFICATE_PATH: &str = "tls/certificate";

/// Between two looks while `--wait` waits.
const POLL: Duration = Duration::from_secs(2);

/// Far more than any CA prints as an EAB key.
const MAX_EAB_KEY_BYTES: usize = 16 * 1024;

/// The CA's root, read and looked at before anything is sent.
pub(crate) fn read_ca(file: &Path) -> Result<String> {
    let name = file.display();
    let text = std::fs::read_to_string(file).with_context(|| format!("reading {name}"))?;
    if text.contains("PRIVATE KEY") {
        bail!("{name} holds a private key. Nothing was sent: --ca takes the CA's certificate.");
    }
    if !text.contains("BEGIN CERTIFICATE") {
        bail!("{name} does not look like a PEM certificate. Nothing was sent.");
    }
    Ok(text)
}

/// The EAB key from a private file, or from `input` for `-`. No message
/// repeats what was read.
fn read_eab_key(file: &Path, input: impl Read) -> Result<String> {
    let (name, text) = if file.as_os_str() == "-" {
        let mut text = String::new();
        input
            .take(MAX_EAB_KEY_BYTES as u64 + 1)
            .read_to_string(&mut text)
            .context("reading the EAB key from stdin")?;
        ("stdin".to_string(), text)
    } else {
        // The name is not printed here: somebody may have put the key itself
        // where the file goes.
        if !file.exists() {
            bail!("--eab-key-file takes a file that holds the key, and there is no such file");
        }
        (
            file.display().to_string(),
            read_secret_file(file, "file with the EAB key")?,
        )
    };
    if text.len() > MAX_EAB_KEY_BYTES {
        bail!("{name} is larger than 16 KiB, so it is not an EAB key. Nothing was sent.");
    }
    let key = text.trim();
    if key.is_empty() {
        bail!(
            "{name} holds no EAB key. Nothing was sent. (With --password-stdin, stdin is taken by \
             the password: give one of the two in a file.)"
        );
    }
    if key.contains(char::is_whitespace) {
        bail!("{name} holds more than the EAB key. Nothing was sent.");
    }
    Ok(key.to_string())
}

/// The body of the PUT. `eab` is left out to keep the stored key and is
/// `null` to remove it.
fn settings_body(args: &AcmeSetArgs, ca: String, eab_key: Option<String>) -> Value {
    let mut body = json!({
        "directory_url": args.directory,
        "ca_bundle": ca,
        "names": args.names,
        "replace_installed": args.replace_installed,
    });
    if let (Some(key_id), Some(hmac_key)) = (&args.eab_key_id, eab_key) {
        body["eab"] = json!({ "key_id": key_id, "hmac_key": hmac_key });
    } else if args.no_eab {
        body["eab"] = Value::Null;
    }
    body
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn flag(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool) == Some(true)
}

/// What `show` prints.
fn state_lines(view: &Value) -> Result<Vec<String>> {
    let enabled = view
        .get("enabled")
        .and_then(Value::as_bool)
        .context("tls acme show: the board's answer does not say whether ACME is on")?;
    let line = |name: &str, value: &str| format!("{name:<13} {value}");
    let mut out = vec![line("acme", if enabled { "on" } else { "off" })];
    if !enabled {
        // Settings the board could not read leave a reason behind.
        if let Some(error) = text(view, "last_error") {
            out.push(line("last error", error));
        }
        return Ok(out);
    }

    let names: Vec<&str> = view
        .get("names")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let names = if names.is_empty() {
        "the board's host name".to_string()
    } else {
        names.join(", ")
    };
    let next = if flag(view, "running") {
        "an attempt is under way"
    } else {
        match text(view, "next_attempt") {
            Some(time) => time,
            None if flag(view, "waiting_for_clock") => {
                "waiting for the board's clock to be synchronised"
            }
            None => "-",
        }
    };

    out.push(line(
        "directory",
        text(view, "directory_url").unwrap_or("?"),
    ));
    out.push(line("names", &names));
    out.push(line(
        "eab key id",
        text(view, "eab_key_id").unwrap_or("none"),
    ));
    out.push(line(
        "last success",
        text(view, "last_success").unwrap_or("none yet"),
    ));
    out.push(line(
        "last attempt",
        text(view, "last_attempt").unwrap_or("none yet"),
    ));
    out.push(line(
        "last error",
        text(view, "last_error").unwrap_or("none"),
    ));
    out.push(line("next attempt", next));
    Ok(out)
}

/// The number the board gave to a PUT or a renew, to wait for.
fn requested(answer: &Value, what: &str) -> Result<u64> {
    answer
        .get("requested")
        .and_then(Value::as_u64)
        .with_context(|| format!("{what}: the board's answer does not say what to wait for"))
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Issued,
    Failed(String),
    Pending,
}

/// What became of request `number`, as the state tells it.
fn outcome(number: u64, view: &Value) -> Outcome {
    let count = |key: &str| view.get(key).and_then(Value::as_u64).unwrap_or(0);
    if !flag(view, "enabled") {
        Outcome::Failed("ACME was switched off while waiting".to_string())
    } else if count("requested") < number {
        // The counts start again with the daemon, which forgets the request.
        Outcome::Failed(
            "the board's daemon restarted while tpi waited; `tpi tls acme renew --wait` asks again"
                .to_string(),
        )
    } else if count("finished") < number {
        Outcome::Pending
    } else {
        match text(view, "last_error") {
            Some(error) => Outcome::Failed(error.to_string()),
            None => Outcome::Issued,
        }
    }
}

/// Why `--wait` gave up.
fn gave_up(seconds: u64, view: &Value, unreached: Option<&str>) -> String {
    let why = if let Some(error) = unreached {
        format!("The board could not be reached: {error}")
    } else if flag(view, "waiting_for_clock") {
        "The board is waiting for its clock to be synchronised.".to_string()
    } else {
        "The attempt has not finished.".to_string()
    };
    format!(
        "no result within {seconds} s. {why}\nACME stays on; `tpi tls acme show` tells how it goes."
    )
}

async fn call(
    request: &Request,
    client: &Client,
    method: Method,
    path: &str,
    body: Option<&Value>,
    what: &str,
) -> Result<Value> {
    fork::call_path(request, client, method, path, body, what).await
}

/// The board's refusals name what to send to its API. This adds the word for
/// it here.
fn add_hint(error: anyhow::Error, option: &str) -> anyhow::Error {
    anyhow!("{error}\nWith tpi: `{option}`.")
}

fn is_conflict(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<fork::Refusal>()
        .is_some_and(|refusal| refusal.status == StatusCode::CONFLICT)
}

/// For a refused `tls install` or `tls reset`. The board's state, not its
/// words, says whether ACME is why.
pub async fn hint_acme_off(
    request: &Request,
    client: &Client,
    error: anyhow::Error,
) -> anyhow::Error {
    if !is_conflict(&error) {
        return error;
    }
    match call(request, client, Method::GET, PATH, None, "tls").await {
        Ok(view) if flag(&view, "enabled") => add_hint(error, "tpi tls acme off"),
        _ => error,
    }
}

/// For a refused `set` without `--replace-installed`.
async fn hint_replace(request: &Request, client: &Client, error: anyhow::Error) -> anyhow::Error {
    if !is_conflict(&error) {
        return error;
    }
    match call(request, client, Method::GET, CERTIFICATE_PATH, None, "tls").await {
        Ok(certificate) if text(&certificate, "source") == Some("installed") => {
            add_hint(error, "--replace-installed")
        }
        _ => error,
    }
}

/// The state once request `number` has succeeded, with the certificate the
/// board serves then. `None` while it has not finished.
async fn look(
    request: &Request,
    client: &Client,
    number: u64,
    seen: &mut Value,
    what: &str,
) -> Result<Option<(Value, Value)>> {
    let view = call(request, client, Method::GET, PATH, None, what).await?;
    match outcome(number, &view) {
        Outcome::Issued => {
            let certificate =
                call(request, client, Method::GET, CERTIFICATE_PATH, None, what).await?;
            Ok(Some((view, certificate)))
        }
        Outcome::Failed(error) => bail!(
            "{what}: the board could not get a certificate: {error}\n\
             `tpi tls acme show` tells the state."
        ),
        Outcome::Pending => {
            *seen = view;
            Ok(None)
        }
    }
}

/// A request that got no answer, as opposed to one the board refused. The
/// connection may fail for a moment while the board changes its certificate.
fn unanswered(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<reqwest::Error>().is_some())
}

/// Look until the request that `answer` accepted has a result. Returns the
/// state and the new certificate.
async fn wait_for_certificate(
    request: &Request,
    client: &Client,
    report: Option<&Report>,
    answer: Value,
    seconds: u64,
    what: &str,
) -> Result<(Value, Value)> {
    let number = requested(&answer, what)?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut seen = answer;
    let mut unreached = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match timeout(left, look(request, client, number, &mut seen, what)).await {
            Err(_) => break,
            Ok(Ok(Some(result))) => return Ok(result),
            Ok(Ok(None)) => unreached = None,
            // A certificate this run does not accept is not a passing fault,
            // and no check is relaxed to get past it.
            Ok(Err(error)) if report.is_some_and(Report::refused) => {
                eprintln!(
                    "{what}: the board took the request, and then showed a certificate that \
                     this run does not accept. After checking it, `tpi tls acme show` tells how \
                     it went."
                );
                return Err(error);
            }
            Ok(Err(error)) if unanswered(&error) => unreached = Some(format!("{error:#}")),
            Ok(Err(error)) => return Err(error),
        }
        sleep(POLL.min(deadline.saturating_duration_since(Instant::now()))).await;
    }
    bail!("{what}: {}", gave_up(seconds, &seen, unreached.as_deref()))
}

/// Print the result of a `--wait`.
fn issued(mut view: Value, certificate: Value, json: bool) -> Result<u8> {
    if json {
        view["certificate"] = certificate;
        println!("{}", serde_json::to_string_pretty(&view)?);
    } else {
        println!(
            "certificate issued, valid until {}",
            text(&certificate, "not_after").unwrap_or("?")
        );
    }
    Ok(0)
}

/// Print what `set`, `renew` or `off` did without waiting.
fn done(answer: &Value, words: &str, json: bool) -> Result<u8> {
    if json {
        println!("{}", serde_json::to_string_pretty(answer)?);
    } else {
        println!("{words}");
    }
    Ok(0)
}

pub async fn acme_cmd(
    request: &Request,
    client: &Client,
    cmd: &AcmeCmd,
    json: bool,
    report: Option<&Report>,
) -> Result<u8> {
    match cmd {
        AcmeCmd::Show => {
            let what = "tls acme show";
            let view = call(request, client, Method::GET, PATH, None, what).await?;
            if json {
                return done(&view, "", true);
            }
            for line in state_lines(&view)? {
                println!("{line}");
            }
            Ok(0)
        }

        AcmeCmd::Set(args) => {
            let what = "tls acme set";
            let ca = read_ca(&args.ca)?;
            let eab_key = args
                .eab_key_file
                .as_deref()
                .map(|file| read_eab_key(file, std::io::stdin().lock()))
                .transpose()?;
            let body = settings_body(args, ca, eab_key);
            // A read first: a board without ACME is found before the EAB key
            // is sent to it.
            call(request, client, Method::GET, PATH, None, what).await?;
            let answer = match call(request, client, Method::PUT, PATH, Some(&body), what).await {
                Ok(answer) => answer,
                Err(error) if !args.replace_installed => {
                    return Err(hint_replace(request, client, error).await)
                }
                Err(error) => return Err(error),
            };
            if !args.wait.wait {
                return done(
                    &answer,
                    "ACME is on; the board was asked to get a certificate.\n\
                     `tpi tls acme show` tells how it went.",
                    json,
                );
            }
            let (view, certificate) =
                wait_for_certificate(request, client, report, answer, args.wait.timeout, what)
                    .await?;
            issued(view, certificate, json)
        }

        AcmeCmd::Renew(args) => {
            let what = "tls acme renew";
            let answer = call(request, client, Method::POST, RENEW_PATH, None, what).await?;
            if !args.wait {
                return done(
                    &answer,
                    "the board was asked for a new certificate.\n\
                     `tpi tls acme show` tells how it went.",
                    json,
                );
            }
            let (view, certificate) =
                wait_for_certificate(request, client, report, answer, args.timeout, what).await?;
            issued(view, certificate, json)
        }

        AcmeCmd::Off => {
            let what = "tls acme off";
            let answer = call(request, client, Method::DELETE, PATH, None, what).await?;
            done(
                &answer,
                "ACME is off. The certificate in use stays; `tpi tls reset` removes it.",
                json,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(requested: u64, finished: u64, last_error: Value) -> Value {
        json!({
            "enabled": true,
            "directory_url": "https://ca.example/acme/directory",
            "ca_bundle": "PEM",
            "names": ["bmc.example"],
            "eab_key_id": null,
            "last_success": null,
            "last_attempt": "2026-01-01T10:00:00Z",
            "last_error": last_error,
            "next_attempt": null,
            "waiting_for_clock": false,
            "requested": requested,
            "finished": finished,
            "running": false,
        })
    }

    #[test]
    fn a_request_is_over_when_finished_reaches_its_number() {
        // The error of an earlier attempt is not the result of this one.
        assert_eq!(outcome(2, &view(2, 1, json!("old"))), Outcome::Pending);
        assert_eq!(outcome(2, &view(2, 2, Value::Null)), Outcome::Issued);
        assert_eq!(outcome(2, &view(3, 3, Value::Null)), Outcome::Issued);
        assert_eq!(
            outcome(2, &view(2, 2, json!("refused"))),
            Outcome::Failed("refused".to_string())
        );
    }

    #[test]
    fn a_restart_or_off_ends_the_wait() {
        assert!(matches!(
            outcome(2, &view(0, 0, Value::Null)),
            Outcome::Failed(why) if why.contains("restarted")
        ));
        let mut off = view(3, 3, Value::Null);
        off["enabled"] = json!(false);
        assert!(matches!(
            outcome(2, &off),
            Outcome::Failed(why) if why.contains("switched off")
        ));
    }

    #[test]
    fn giving_up_names_the_reason() {
        let mut state = view(1, 0, Value::Null);
        assert!(gave_up(5, &state, None).contains("has not finished"));
        state["waiting_for_clock"] = json!(true);
        assert!(gave_up(5, &state, None).contains("waiting for its clock"));
        assert!(gave_up(5, &state, Some("refused")).contains("reached: refused"));
    }

    #[test]
    fn show_says_off_on_and_what_is_going_on() {
        let off = json!({ "enabled": false, "last_error": null });
        assert_eq!(state_lines(&off).unwrap(), ["acme          off"]);

        let mut waiting = view(1, 0, Value::Null);
        waiting["waiting_for_clock"] = json!(true);
        waiting["names"] = json!([]);
        let lines = state_lines(&waiting).unwrap().join("\n");
        for expected in [
            "acme          on",
            "names         the board's host name",
            "last success  none yet",
            "next attempt  waiting for the board's clock",
        ] {
            assert!(lines.contains(expected), "{lines}");
        }
        waiting["running"] = json!(true);
        let lines = state_lines(&waiting).unwrap().join("\n");
        assert!(
            lines.contains("next attempt  an attempt is under way"),
            "{lines}"
        );
        assert!(state_lines(&json!({})).is_err());
    }

    #[test]
    fn the_eab_key_is_one_word_and_never_repeated() {
        let dash = Path::new("-");
        assert_eq!(read_eab_key(dash, &b" abc-_9 \n"[..]).unwrap(), "abc-_9");
        for input in ["", "  \n", "secretvalue another\n"] {
            let error = read_eab_key(dash, input.as_bytes()).unwrap_err();
            assert!(!error.to_string().contains("secretvalue"), "{error}");
        }
        let large = "a".repeat(MAX_EAB_KEY_BYTES + 1);
        assert!(read_eab_key(dash, large.as_bytes()).is_err());

        let error = read_eab_key(Path::new("secretvalue"), &b""[..]).unwrap_err();
        assert!(!error.to_string().contains("secretvalue"), "{error}");
    }
}
