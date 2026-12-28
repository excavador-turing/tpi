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

//! `tpi otlp show | set | off | test` -- the board sends its log records to an
//! OpenTelemetry collector over OTLP/HTTP.
//!
//! Header values are secrets. No option takes one, and no message here repeats
//! one, or an argument that may be one.

use std::io::{IsTerminal, Read};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Client, Method, Url};
use serde_json::{json, Map, Value};

use crate::cli::{read_secret_file, OtlpCmd, OtlpSetArgs};
use crate::fork::{self, SINCE_OTLP};
use crate::request::Request;

/// The daemon's path for the settings and state of the export.
const PATH: &str = "otlp";
const TEST_PATH: &str = "otlp/test";

/// The daemon's limit for one value.
const MAX_HEADER_VALUE: usize = 4096;

/// Where the value of one header comes from. `None` is the prompt.
struct Header<'a> {
    name: &'a str,
    file: Option<&'a Path>,
}

/// A header name as HTTP allows it. What was typed is never repeated: it may
/// be `Name: value`.
fn check_name(name: &str) -> Result<()> {
    if HeaderName::from_bytes(name.as_bytes()).is_err() {
        bail!(
            "otlp set: a header name is not valid. Give the name alone, as in \
             `--header Authorization`: the value is asked for, or read with \
             `--header-file NAME=PATH`. Nothing was sent."
        );
    }
    Ok(())
}

/// The headers that `--header` and `--header-file` name, each once. A name
/// given to both takes its value from the file.
fn named_headers(args: &OtlpSetArgs) -> Result<Vec<Header<'_>>> {
    let twice = || anyhow!("otlp set: a header is named twice. Nothing was sent.");
    let mut headers: Vec<Header> = Vec::new();
    for given in &args.header_file {
        let Some((name, file)) = given.split_once('=').filter(|(_, file)| !file.is_empty()) else {
            bail!(
                "otlp set: --header-file takes NAME=PATH, or NAME=- for stdin. Nothing was sent."
            );
        };
        check_name(name)?;
        if headers.iter().any(|h| h.name.eq_ignore_ascii_case(name)) {
            return Err(twice());
        }
        headers.push(Header {
            name,
            file: Some(Path::new(file)),
        });
    }
    let from_files = headers.len();
    for (i, name) in args.header.iter().enumerate() {
        check_name(name)?;
        if args.header[..i]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
        {
            return Err(twice());
        }
        if !headers[..from_files]
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case(name))
        {
            headers.push(Header { name, file: None });
        }
    }
    if headers
        .iter()
        .filter(|h| h.file.is_some_and(|f| f.as_os_str() == "-"))
        .count()
        > 1
    {
        bail!("otlp set: stdin holds one value; give the others in files. Nothing was sent.");
    }
    Ok(headers)
}

/// A value the board would take. The message does not repeat it.
fn check_value(name: &str, value: String) -> Result<String> {
    if value.is_empty() {
        bail!(
            "otlp set: the value of {name} is empty. Nothing was sent. (With --password-stdin, \
             stdin is taken by the password: give one of the two in a file.)"
        );
    }
    if value.len() > MAX_HEADER_VALUE || HeaderValue::from_str(&value).is_err() {
        bail!(
            "otlp set: the value of {name} is too long, or has a line break or another \
             character that HTTP does not allow. Nothing was sent."
        );
    }
    Ok(value)
}

/// The value from a private file, or from `input` for `-`.
fn read_value(name: &str, file: &Path, input: impl Read, terminal: bool) -> Result<String> {
    let text = if file.as_os_str() == "-" {
        if terminal {
            bail!(
                "otlp set: stdin is a terminal, which would show the value. Use \
                 `--header {name}` to be asked for it. Nothing was sent."
            );
        }
        let mut text = String::new();
        input
            .take(MAX_HEADER_VALUE as u64 + 3)
            .read_to_string(&mut text)
            .with_context(|| format!("reading the value of {name} from stdin"))?;
        if text.ends_with('\n') {
            text.pop();
            if text.ends_with('\r') {
                text.pop();
            }
        }
        text
    } else {
        // The path is not printed here: somebody may have put the value
        // itself where the file goes.
        if !file.exists() {
            bail!(
                "otlp set: --header-file takes a file that holds the value of {name}, and \
                 there is no such file. Nothing was sent."
            );
        }
        read_secret_file(file, "file with a header value")?
    };
    check_value(name, text)
}

/// The endpoint as it will be stored. The message does not repeat it: a
/// misplaced secret would be in it.
fn parse_endpoint(url: &str) -> Result<Url> {
    let parsed = Url::parse(url)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .context(
            "otlp set: the endpoint is the full http:// or https:// URL for log records, for \
             example http://collector.example.com:4318/v1/logs. Nothing was sent.",
        )?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!(
            "otlp set: the URL must not hold a user name or a password; send a header. Nothing \
             was sent."
        );
    }
    Ok(parsed)
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn header_names(view: &Value) -> Vec<&str> {
    view.get("header_names")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// What to say about one change: before it is sent, and once the board has
/// taken it. A board that refuses a change keeps everything, so what the
/// change costs is only said afterwards.
#[derive(Default)]
struct Warnings {
    before: Vec<String>,
    after: Vec<String>,
}

/// Headers that are lost or sent unencrypted, and a CA that stays for another
/// host. `ca` is `None` when the CA is not changed.
fn warnings(
    view: &Value,
    url: &Url,
    ca: Option<Option<&str>>,
    new_names: &[&str],
    no_headers: bool,
) -> Warnings {
    let stored = header_names(view);
    let origin = |u: &Url| u.origin().ascii_serialization();
    let old = text(view, "endpoint").and_then(|u| Url::parse(u).ok());
    let same_server = old.as_ref().map(origin) == Some(origin(url));
    let old_ca = text(view, "ca_certificate");
    let same_ca = ca.is_none_or(|ca| ca == old_ca);
    let kept = new_names.is_empty() && !no_headers && same_server && same_ca;

    let mut out = Warnings::default();
    if !new_names.is_empty() {
        let removed: Vec<&str> = stored
            .iter()
            .copied()
            .filter(|old| !new_names.iter().any(|new| new.eq_ignore_ascii_case(old)))
            .collect();
        if !removed.is_empty() {
            out.after.push(format!(
                "warning: the headers you gave replaced all the stored ones. The board dropped: {}",
                removed.join(", ")
            ));
        }
    } else if !no_headers && !kept && !stored.is_empty() {
        let why = if same_server {
            "the CA certificate changed"
        } else {
            "the scheme, host or port changed"
        };
        out.after.push(format!(
            "warning: the board dropped the stored headers ({}) because {why}. Give them again \
             with --header or --header-file.",
            stored.join(", ")
        ));
    }
    if url.scheme() == "http" && (!new_names.is_empty() || (kept && !stored.is_empty())) {
        out.before.push(
            "warning: the endpoint is http://, so the headers are sent without encryption"
                .to_string(),
        );
    }
    // A stored CA is the only one the board trusts.
    let moved = old.is_some_and(|old| old.host_str() != url.host_str());
    if ca.is_none() && old_ca.is_some() && url.scheme() == "https" && moved {
        out.after.push(
            "warning: the stored CA certificate stays, and the board trusts no other. If the new \
             server does not use it, remove it: run this command again with --no-ca."
                .to_string(),
        );
    }
    out
}

/// The body of the PUT. A field that is left out keeps what the board stores.
fn settings_body(
    args: &OtlpSetArgs,
    ca: Option<String>,
    headers: Option<Map<String, Value>>,
) -> Value {
    let mut body = json!({ "enabled": true, "endpoint": args.url });
    if let Some(ca) = ca {
        body["ca_certificate"] = Value::String(ca);
    } else if args.no_ca {
        body["ca_certificate"] = Value::Null;
    }
    if let Some(headers) = headers {
        body["headers"] = Value::Object(headers);
    }
    if args.kernel || args.no_kernel {
        body["include_kernel"] = Value::Bool(args.kernel);
    }
    body
}

/// What `show` prints.
fn state_lines(view: &Value) -> Result<Vec<String>> {
    let enabled = view
        .get("enabled")
        .and_then(Value::as_bool)
        .context("otlp show: the board's answer does not say whether the export is on")?;
    let status = view
        .get("status")
        .context("otlp show: the board's answer has no status")?;
    let count = |key: &str| {
        status
            .get(key)
            .and_then(Value::as_u64)
            .map_or_else(|| "?".to_string(), |n| n.to_string())
    };
    let line = |name: &str, value: &str| format!("{name:<13} {value}");
    let names = header_names(view);
    let names = if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    };
    let yes = |on: bool| if on { "yes" } else { "no" };

    Ok(vec![
        line("export", if enabled { "on" } else { "off" }),
        line("endpoint", text(view, "endpoint").unwrap_or("not set")),
        line("headers", &names),
        line("ca", yes(text(view, "ca_certificate").is_some())),
        line(
            "kernel",
            yes(view.get("include_kernel").and_then(Value::as_bool) == Some(true)),
        ),
        line("queued", &count("queued")),
        line("sent", &count("sent")),
        line("dropped", &count("dropped")),
        line(
            "last success",
            text(status, "last_success").unwrap_or("none yet"),
        ),
        line("last error", text(status, "last_error").unwrap_or("none")),
    ])
}

/// An error that repeats a header value is replaced. The board repeats
/// nothing that was sent; this is for anything else that answers in its place.
fn without_values(error: anyhow::Error, headers: &Map<String, Value>) -> anyhow::Error {
    let said = format!("{error:#}");
    let repeats = headers.values().filter_map(Value::as_str).any(|value| {
        let escaped = Value::String(value.to_string()).to_string();
        said.contains(value) || said.contains(&escaped[1..escaped.len() - 1])
    });
    if repeats {
        anyhow!(
            "otlp set: the request failed. The answer is not shown, because it repeats a header \
             value."
        )
    } else {
        error
    }
}

/// Refuses a board that is too old, before anything else is sent to it.
async fn gate(request: &Request, client: &Client, command: &str) -> Result<()> {
    let about = fork::about(request, client).await?;
    fork::require(&about, command, SINCE_OTLP)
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

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

async fn set(request: &Request, client: &Client, args: &OtlpSetArgs, json: bool) -> Result<u8> {
    let what = "otlp set";
    // First: a value typed after the name lands here.
    if !args.extra.is_empty() {
        bail!(
            "otlp set: too many arguments. A header value is never given on the command line: \
             `--header NAME` asks for it. Nothing was sent."
        );
    }
    let url = parse_endpoint(&args.url)?;
    let named = named_headers(args)?;
    let terminal = std::io::stdin().is_terminal();
    if named.iter().any(|h| h.file.is_none()) {
        let source = "give each value with --header-file NAME=PATH";
        if json {
            bail!("{what}: with --json nothing is asked; {source}");
        }
        if !terminal {
            bail!("{what}: stdin is not a terminal, so nothing can be asked; {source}");
        }
    }
    if !named.is_empty() {
        request.check_cleartext()?;
    }
    let ca = args
        .ca
        .as_deref()
        .map(crate::acme_cmd::read_ca)
        .transpose()?;
    let mut values = Map::new();
    for header in &named {
        if let Some(file) = header.file {
            let value = read_value(header.name, file, std::io::stdin().lock(), terminal)?;
            values.insert(header.name.to_string(), Value::String(value));
        }
    }

    gate(request, client, what).await?;
    let before = call(request, client, Method::GET, PATH, None, what).await?;
    let ca_change = match &ca {
        Some(pem) => Some(Some(pem.as_str())),
        None => args.no_ca.then_some(None),
    };
    let names: Vec<&str> = named.iter().map(|h| h.name).collect();
    let said = warnings(&before, &url, ca_change, &names, args.no_headers);
    for warning in &said.before {
        eprintln!("{warning}");
    }

    for header in named.iter().filter(|h| h.file.is_none()) {
        println!("The value of the header {} (not shown):", header.name);
        let value = check_value(header.name, crate::prompt::password("Value")?)?;
        values.insert(header.name.to_string(), Value::String(value));
    }
    let headers = if !named.is_empty() {
        Some(values.clone())
    } else {
        args.no_headers.then(Map::new)
    };
    let body = settings_body(args, ca, headers);
    let answer = call(request, client, Method::PUT, PATH, Some(&body), what)
        .await
        .map_err(|error| without_values(error, &values))?;
    for warning in &said.after {
        eprintln!("{warning}");
    }
    if answer.get("enabled").and_then(Value::as_bool) != Some(true) {
        bail!(
            "{what}: the board stored the settings, but the export is not on. See `tpi otlp show`."
        );
    }
    if json {
        print_json(&answer)?;
    } else {
        println!(
            "log export is on, to {}\n`tpi otlp test` sends one record now.",
            text(&answer, "endpoint").unwrap_or("?")
        );
    }
    Ok(0)
}

pub async fn otlp_cmd(
    request: &Request,
    client: &Client,
    cmd: Option<&OtlpCmd>,
    json: bool,
) -> Result<u8> {
    match cmd {
        None | Some(OtlpCmd::Show) => {
            let what = "otlp show";
            gate(request, client, what).await?;
            let view = call(request, client, Method::GET, PATH, None, what).await?;
            if json {
                print_json(&view)?;
            } else {
                for line in state_lines(&view)? {
                    println!("{line}");
                }
            }
            Ok(0)
        }

        Some(OtlpCmd::Set(args)) => set(request, client, args, json).await,

        Some(OtlpCmd::Off) => {
            let what = "otlp off";
            gate(request, client, what).await?;
            let body = json!({ "enabled": false });
            let answer = call(request, client, Method::PUT, PATH, Some(&body), what).await?;
            if json {
                print_json(&answer)?;
            } else {
                println!("log export is off. The settings stay.");
            }
            Ok(0)
        }

        Some(OtlpCmd::Test) => {
            let what = "otlp test";
            gate(request, client, what).await?;
            let answer = call(request, client, Method::POST, TEST_PATH, None, what).await?;
            let ok = answer
                .get("ok")
                .and_then(Value::as_bool)
                .context("otlp test: the board's answer does not say how the test went")?;
            if json {
                print_json(&answer)?;
            } else {
                let status = answer
                    .get("status")
                    .and_then(Value::as_u64)
                    .map(|code| format!(" (HTTP {code})"))
                    .unwrap_or_default();
                if ok {
                    println!("test passed: the server took the record{status}");
                } else {
                    println!(
                        "test failed: {}{status}",
                        text(&answer, "error").unwrap_or("no reason given")
                    );
                }
            }
            Ok(u8::from(!ok))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(endpoint: &str, ca: Option<&str>) -> Value {
        json!({
            "enabled": true, "endpoint": endpoint, "ca_certificate": ca,
            "header_names": ["authorization"], "include_kernel": true,
            "status": { "queued": 0, "sent": 0, "dropped": 0,
                        "last_success": null, "last_error": null }
        })
    }

    fn said(view: &Value, url: &str, ca: Option<Option<&str>>) -> String {
        let said = warnings(view, &Url::parse(url).unwrap(), ca, &[], false);
        [said.before, said.after].concat().join("\n")
    }

    #[test]
    fn headers_are_dropped_with_another_server_or_ca_only() {
        let old = view("https://logs.example.com/v1/logs", Some("A"));
        // Another host keeps the CA, which is said; the same host is not.
        let moved = said(&old, "https://other.example.com/v1/logs", None);
        assert!(moved.contains("--no-ca"), "{moved}");
        for url in [
            "https://logs.example.com:4318/v1/logs",
            "http://other.example.com/v1/logs",
        ] {
            assert!(!said(&old, url, None).contains("--no-ca"), "{url}");
        }
        // The port that the scheme implies is the same port.
        assert_eq!(
            said(&old, "https://logs.example.com:443/other?x=1", None),
            ""
        );
        assert_eq!(
            said(&old, "https://logs.example.com/v1/logs", Some(Some("A"))),
            ""
        );
        for url in [
            "http://logs.example.com/v1/logs",
            "https://other.example.com/v1/logs",
            "https://logs.example.com:4318/v1/logs",
        ] {
            let said = said(&old, url, None);
            assert!(said.contains("dropped the stored headers"), "{url}: {said}");
            // Dropped headers are not sent, so nothing is unencrypted.
            assert!(!said.contains("encryption"), "{said}");
        }
        for ca in [Some("B"), None] {
            let said = said(&old, "https://logs.example.com/", Some(ca));
            assert!(said.contains("CA certificate changed"), "{said}");
        }
    }

    #[test]
    fn kept_headers_over_http_are_warned_about() {
        let old = view("http://192.0.2.1:4318/v1/logs", None);
        let said = said(&old, "http://192.0.2.1:4318/v1/logs", Some(None));
        assert!(said.contains("without encryption"), "{said}");
    }

    #[test]
    fn a_value_from_stdin_loses_one_newline_and_is_not_repeated() {
        let dash = Path::new("-");
        let read = |input: &str| read_value("x", dash, input.as_bytes(), false);
        assert_eq!(read("Bearer abc\r\n").unwrap(), "Bearer abc");
        for input in ["", "\n", "secretvalue\nmore\n", "secretvalue\n\n"] {
            let error = read(input).unwrap_err().to_string();
            assert!(!error.contains("secretvalue"), "{error}");
        }
        assert!(read(&"a".repeat(MAX_HEADER_VALUE + 1)).is_err());
        assert!(read_value("x", dash, &b"v"[..], true).is_err());
        let error = read_value("x", Path::new("secretvalue"), &b""[..], false).unwrap_err();
        assert!(!error.to_string().contains("secretvalue"), "{error}");
    }
}
