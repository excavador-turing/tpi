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

use anyhow::{bail, Context, Result};
use reqwest::{Client, Method};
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
fn read_ca(file: &Path) -> Result<String> {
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
    let waiting = view.get("waiting_for_clock").and_then(Value::as_bool) == Some(true);
    let next = match text(view, "next_attempt") {
        Some(time) => time,
        None if waiting => "waiting for the board's clock to be synchronised",
        None => "-",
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

/// What the board was like before the change, to tell the result of this
/// attempt from an older one.
struct Baseline {
    /// For `set`, the answer to the PUT, which has no error left from before.
    /// For `renew`, the state before it was asked.
    view: Value,
    fingerprint: Value,
    renewal: bool,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Issued,
    Failed(String),
    Pending,
}

/// Whether the board has planned what comes next, which it does when an
/// attempt is over.
fn planned(view: &Value) -> bool {
    text(view, "next_attempt").is_some()
}

fn outcome(base: &Baseline, view: &Value, certificate: Option<&Value>) -> Outcome {
    if view.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Outcome::Failed("ACME was switched off while waiting".to_string());
    }
    let changed = |key: &str| view.get(key) != base.view.get(key);
    if let Some(error) = text(view, "last_error") {
        // `renew` leaves the error of an earlier attempt in place until this
        // one is over, and this one may fail with the same words.
        let new =
            !base.renewal || changed("last_error") || (planned(view) && changed("last_attempt"));
        return if new {
            Outcome::Failed(error.to_string())
        } else {
            Outcome::Pending
        };
    }
    let Some(certificate) = certificate else {
        return Outcome::Pending;
    };
    if !planned(view) {
        return Outcome::Pending;
    }
    // The times have whole seconds, so the certificate is looked at too.
    let new_certificate = certificate.get("fingerprint") != Some(&base.fingerprint);
    if changed("last_success") || new_certificate {
        Outcome::Issued
    } else if text(&base.view, "last_attempt").is_some() && text(view, "last_attempt").is_none() {
        // The daemon keeps the last attempt until it restarts, and it does
        // not keep a request for one over a restart.
        Outcome::Failed(
            "the board's daemon restarted and has not tried since; `tpi tls acme renew --wait` \
             asks again"
                .to_string(),
        )
    } else {
        Outcome::Pending
    }
}

/// Why `--wait` gave up.
fn gave_up(seconds: u64, view: &Value, unreached: Option<&str>) -> String {
    let why = if let Some(error) = unreached {
        format!("The board could not be reached: {error}")
    } else if view.get("waiting_for_clock").and_then(Value::as_bool) == Some(true) {
        "The board is waiting for its clock to be synchronised.".to_string()
    } else if let Some(error) = text(view, "last_error") {
        format!("The last error: {error}")
    } else {
        "The attempt has not finished.".to_string()
    };
    format!(
        "no result within {seconds} s. {why}\nACME stays on; `tpi tls acme show` tells how it goes."
    )
}

/// The board's refusals name what to send to its API. Say what that is here.
pub fn in_tpi_words(error: anyhow::Error) -> anyhow::Error {
    let Some(refusal) = error.downcast_ref::<fork::Refusal>() else {
        return error;
    };
    if refusal.status != reqwest::StatusCode::CONFLICT {
        return error;
    }
    let message = refusal.message();
    let words = if message.contains("replace_installed") {
        "`--replace-installed`"
    } else if message.contains("switch it off first") {
        "`tpi tls acme off`"
    } else {
        return error;
    };
    anyhow::anyhow!("{message}\nWith tpi: {words}.")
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

async fn fingerprint(request: &Request, client: &Client, what: &str) -> Result<Value> {
    let certificate = call(request, client, Method::GET, CERTIFICATE_PATH, None, what).await?;
    Ok(certificate
        .get("fingerprint")
        .cloned()
        .unwrap_or(Value::Null))
}

/// The state, and the certificate when the state may be that of a success.
async fn look(request: &Request, client: &Client, what: &str) -> Result<(Value, Option<Value>)> {
    let view = call(request, client, Method::GET, PATH, None, what).await?;
    let certificate = if planned(&view) && text(&view, "last_error").is_none() {
        Some(call(request, client, Method::GET, CERTIFICATE_PATH, None, what).await?)
    } else {
        None
    };
    Ok((view, certificate))
}

/// A request that got no answer, as opposed to one the board refused. The
/// connection may fail for a moment while the board changes its certificate.
fn unanswered(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<reqwest::Error>().is_some())
}

/// Look until the attempt has a result. Returns the state and the new
/// certificate.
async fn wait_for_certificate(
    request: &Request,
    client: &Client,
    report: Option<&Report>,
    base: &Baseline,
    seconds: u64,
    what: &str,
) -> Result<(Value, Value)> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut seen = base.view.clone();
    let mut unreached = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match timeout(left, look(request, client, what)).await {
            Err(_) => break,
            Ok(Ok((view, certificate))) => {
                unreached = None;
                match outcome(base, &view, certificate.as_ref()) {
                    Outcome::Issued => {
                        return Ok((view, certificate.unwrap_or(Value::Null)));
                    }
                    Outcome::Failed(error) => bail!(
                        "{what}: the board could not get a certificate: {error}\n\
                         `tpi tls acme show` tells the state."
                    ),
                    Outcome::Pending => seen = view,
                }
            }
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
            let before = if args.wait.wait {
                fingerprint(request, client, what).await?
            } else {
                Value::Null
            };
            let answer = call(request, client, Method::PUT, PATH, Some(&body), what)
                .await
                .map_err(in_tpi_words)?;
            if !args.wait.wait {
                return done(
                    &answer,
                    "ACME is on; the board was asked to get a certificate.\n\
                     `tpi tls acme show` tells how it went.",
                    json,
                );
            }
            let base = Baseline {
                view: answer,
                fingerprint: before,
                renewal: false,
            };
            let (view, certificate) =
                wait_for_certificate(request, client, report, &base, args.wait.timeout, what)
                    .await?;
            issued(view, certificate, json)
        }

        AcmeCmd::Renew(args) => {
            let what = "tls acme renew";
            let base = if args.wait {
                Some(Baseline {
                    view: call(request, client, Method::GET, PATH, None, what).await?,
                    fingerprint: fingerprint(request, client, what).await?,
                    renewal: true,
                })
            } else {
                None
            };
            let answer = call(request, client, Method::POST, RENEW_PATH, None, what).await?;
            let Some(base) = base else {
                return done(
                    &answer,
                    "the board was asked for a new certificate.\n\
                     `tpi tls acme show` tells how it went.",
                    json,
                );
            };
            let (view, certificate) =
                wait_for_certificate(request, client, report, &base, args.timeout, what).await?;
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

    fn view(last_success: Value, last_error: Value, next_attempt: Value) -> Value {
        json!({
            "enabled": true,
            "directory_url": "https://ca.example/acme/directory",
            "ca_bundle": "PEM",
            "names": ["bmc.example"],
            "eab_key_id": null,
            "last_success": last_success,
            "last_attempt": "2026-01-01T10:00:00Z",
            "last_error": last_error,
            "next_attempt": next_attempt,
            "waiting_for_clock": false,
        })
    }

    fn base(view: Value, renewal: bool) -> Baseline {
        Baseline {
            view,
            fingerprint: json!("AA"),
            renewal,
        }
    }

    const NEXT: &str = "2026-02-01T00:00:00Z";

    #[test]
    fn a_success_needs_a_finished_attempt_and_something_new() {
        let set = base(view(Value::Null, Value::Null, Value::Null), false);
        let new = json!({ "fingerprint": "BB" });
        let old = json!({ "fingerprint": "AA" });
        let success = view(json!("2026-01-01T10:00:01Z"), Value::Null, json!(NEXT));
        assert_eq!(outcome(&set, &success, Some(&new)), Outcome::Issued);

        let running = view(Value::Null, Value::Null, Value::Null);
        assert_eq!(outcome(&set, &running, Some(&new)), Outcome::Pending);
        // A next attempt left over from before the change.
        let stale = view(Value::Null, Value::Null, json!(NEXT));
        assert_eq!(outcome(&set, &stale, Some(&old)), Outcome::Pending);
        // Two successes within one second.
        assert_eq!(outcome(&set, &stale, Some(&new)), Outcome::Issued);
    }

    #[test]
    fn an_old_error_is_not_the_result_of_a_renewal() {
        let before = view(Value::Null, json!("no route"), json!(NEXT));
        let renew = base(before.clone(), true);
        assert_eq!(outcome(&renew, &before, None), Outcome::Pending);

        let mut again = before.clone();
        again["last_attempt"] = json!("2026-01-01T10:05:00Z");
        assert_eq!(
            outcome(&renew, &again, None),
            Outcome::Failed("no route".to_string())
        );
        let mut running = again.clone();
        running["next_attempt"] = Value::Null;
        assert_eq!(outcome(&renew, &running, None), Outcome::Pending);

        let other = view(Value::Null, json!("refused"), Value::Null);
        assert_eq!(
            outcome(&renew, &other, None),
            Outcome::Failed("refused".to_string())
        );
        // After `set` the board has no old error, so any one is the result.
        let set = base(view(Value::Null, Value::Null, Value::Null), false);
        assert_eq!(
            outcome(&set, &before, None),
            Outcome::Failed("no route".to_string())
        );
    }

    #[test]
    fn a_restart_that_forgot_the_request_ends_the_wait() {
        let renew = base(view(Value::Null, Value::Null, json!(NEXT)), true);
        let mut restarted = view(Value::Null, Value::Null, json!(NEXT));
        restarted["last_attempt"] = Value::Null;
        let old = json!({ "fingerprint": "AA" });
        assert!(matches!(
            outcome(&renew, &restarted, Some(&old)),
            Outcome::Failed(why) if why.contains("restarted")
        ));
        // It got the certificate before it went away.
        let new = json!({ "fingerprint": "BB" });
        assert_eq!(outcome(&renew, &restarted, Some(&new)), Outcome::Issued);
    }

    #[test]
    fn switched_off_meanwhile_is_a_failure() {
        let set = base(view(Value::Null, Value::Null, Value::Null), false);
        let off = json!({ "enabled": false });
        assert!(matches!(outcome(&set, &off, None), Outcome::Failed(_)));
    }

    #[test]
    fn giving_up_names_the_reason() {
        let mut state = view(Value::Null, Value::Null, Value::Null);
        assert!(gave_up(5, &state, None).contains("has not finished"));
        state["waiting_for_clock"] = json!(true);
        assert!(gave_up(5, &state, None).contains("waiting for its clock"));
        assert!(gave_up(5, &state, Some("refused")).contains("reached: refused"));
    }

    #[test]
    fn show_says_off_on_and_why_nothing_happens() {
        let off = json!({ "enabled": false, "last_error": null });
        assert_eq!(state_lines(&off).unwrap(), ["acme          off"]);

        let mut waiting = view(Value::Null, Value::Null, Value::Null);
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
