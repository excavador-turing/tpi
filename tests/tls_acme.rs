//! `tpi tls acme` against a board that records what it is sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

/// Method, path and body of every call but the login.
type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

/// What the board answers. `None` closes the connection without an answer.
type Answer = Option<(&'static str, String)>;

fn board(answer: impl Fn(&str, &str, usize) -> Answer + Send + 'static) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let (mut length, mut authorized) = (0usize, false);
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap_or(0);
                    } else if name.eq_ignore_ascii_case("authorization") {
                        authorized = true;
                    }
                }
            }
            let mut sent = vec![0u8; length];
            if reader.read_exact(&mut sent).is_err() {
                continue;
            }
            // The localhost build asks without a token first; the 401 is what
            // makes it log in.
            let answered = if line.contains("/authenticate") {
                Some(("200 OK", r#"{"id":"token"}"#.to_string()))
            } else if !authorized {
                Some(("401 Unauthorized", "login required".to_string()))
            } else {
                let mut words = line.split(' ');
                let method = words.next().unwrap().to_string();
                let path = words
                    .next()
                    .unwrap()
                    .trim_start_matches("/api/bmc/")
                    .to_string();
                let n = {
                    let mut log = log.lock().unwrap();
                    log.push((
                        method.clone(),
                        path.clone(),
                        String::from_utf8(sent).unwrap(),
                    ));
                    log.iter().filter(|c| c.0 == method && c.1 == path).count()
                };
                answer(&method, &path, n)
            };
            let Some((status, body)) = answered else {
                continue;
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (port, seen)
}

fn scratch() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tpi-acme-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn file(dir: &Path, name: &str, text: &str, mode: u32) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path.to_str().unwrap().to_string()
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run `tpi tls acme ...` with `input` on a stdin that is not a terminal.
/// Home and cache are `dir`, so nothing of this machine's user is read.
fn tpi(dir: &Path, port: u16, args: &[&str], input: &str) -> Run {
    let password = file(dir, "password", "secret\n", 0o600);
    let mut command = Command::new(env!("CARGO_BIN_EXE_tpi"));
    command
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CACHE_HOME", dir)
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .args(["-a", "v1", "--allow-cleartext-auth", "--user", "root"])
        .args(["--password-file", &password, "tls", "acme"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("run tpi");
    // A run that reads no stdin may be gone already.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let output = child.wait_with_output().expect("wait for tpi");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

const CA: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
const URL: &str = "https://ca.example/acme/directory";
const SECRET: &str = "c2VjcmV0LWVhYi1rZXk";

fn state(last_success: Value, last_error: Value, next_attempt: Value) -> String {
    json!({
        "enabled": true, "directory_url": URL, "ca_bundle": CA, "names": ["bmc.example"],
        "eab_key_id": "key-1", "last_success": last_success,
        "last_attempt": "2026-01-01T10:00:00Z", "last_error": last_error,
        "next_attempt": next_attempt, "waiting_for_clock": false,
    })
    .to_string()
}

fn pending() -> String {
    state(Value::Null, Value::Null, Value::Null)
}

fn succeeded() -> String {
    state(
        json!("2026-01-01T10:00:01Z"),
        Value::Null,
        json!("2026-02-01T00:00:00Z"),
    )
}

fn failed(error: &str) -> String {
    state(Value::Null, json!(error), json!("2026-01-01T10:01:00Z"))
}

fn certificate(fingerprint: &str) -> String {
    json!({ "fingerprint": fingerprint, "not_after": "Mar  1 00:00:00 2026 GMT" }).to_string()
}

/// A board whose attempt ends after one look, with `end`. The certificate is
/// new from then on.
fn attempting(end: String) -> impl Fn(&str, &str, usize) -> Answer + Send + 'static {
    move |method, path, n| match (method, path) {
        ("GET", "tls/certificate") => {
            Some(("200 OK", certificate(if n == 1 { "AA" } else { "BB" })))
        }
        ("GET", "tls/acme") if n <= 2 => Some(("200 OK", pending())),
        ("GET", "tls/acme") => Some(("200 OK", end.clone())),
        ("PUT", "tls/acme") => Some(("202 Accepted", pending())),
        ("POST", "tls/acme/renew") => Some(("202 Accepted", pending())),
        _ => Some(("404 Not Found", String::new())),
    }
}

fn set_args<'a>(ca: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["set", "--directory", URL, "--ca", ca];
    args.extend_from_slice(more);
    args
}

fn puts(seen: &Seen) -> Vec<Value> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|c| c.0 == "PUT")
        .map(|c| serde_json::from_str(&c.2).unwrap())
        .collect()
}

#[test]
fn set_sends_the_settings_and_the_eab_key_from_a_file_or_stdin() {
    let dir = scratch();
    let ca = file(&dir, "ca.pem", CA, 0o644);
    let key = file(&dir, "eab", &format!("{SECRET}\n"), 0o600);
    let (port, seen) = board(attempting(succeeded()));

    let with_file = ["--eab-key-id", "key-1", "--eab-key-file", &key];
    let with_stdin = ["--eab-key-id", "key-1", "--eab-key-file", "-"];
    let named = ["--name", "a.example", "--name", "192.0.2.7", "--no-eab"];
    for (more, input) in [
        (&with_file[..], ""),
        (&with_stdin[..], SECRET),
        (&named[..], ""),
        (&["--replace-installed"][..], ""),
    ] {
        let run = tpi(&dir, port, &set_args(&ca, more), input);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert!(run.stdout.contains("ACME is on"), "{}", run.stdout);
        assert!(!format!("{}{}", run.stdout, run.stderr).contains(SECRET));
    }

    let sent = puts(&seen);
    let eab = json!({ "key_id": "key-1", "hmac_key": SECRET });
    assert_eq!(sent[0]["eab"], eab);
    assert_eq!(sent[0]["directory_url"], URL);
    assert_eq!(sent[0]["ca_bundle"], CA);
    assert_eq!(sent[0]["names"], json!([]));
    assert_eq!(sent[0]["replace_installed"], false);
    assert_eq!(sent[1]["eab"], eab);
    assert_eq!(sent[2]["eab"], Value::Null);
    assert!(sent[2].as_object().unwrap().contains_key("eab"));
    assert_eq!(sent[2]["names"], json!(["a.example", "192.0.2.7"]));
    assert!(!sent[3].as_object().unwrap().contains_key("eab"));
    assert_eq!(sent[3]["replace_installed"], true);
}

#[test]
fn the_eab_key_is_not_an_argument_and_nothing_wrong_is_sent() {
    let dir = scratch();
    let ca = file(&dir, "ca.pem", CA, 0o644);
    let open = file(&dir, "eab", SECRET, 0o644);
    let private = file(&dir, "ca-key.pem", "-----BEGIN PRIVATE KEY-----\n", 0o600);
    let (port, seen) = board(attempting(succeeded()));

    let attached = format!("--eab-key={SECRET}");
    for more in [
        &["--eab-key-id", "k", "--eab-key", SECRET][..],
        &["--eab-key-id", "k", &attached][..],
    ] {
        let run = tpi(&dir, port, &set_args(&ca, more), "");
        assert_eq!(run.code, Some(2), "{}", run.stderr);
        assert!(!run.stderr.contains(SECRET), "{}", run.stderr);
    }
    for more in [
        &["--eab-key-id", "k"][..],
        &["--eab-key-file", "-"][..],
        &["--no-eab", "--eab-key-id", "k", "--eab-key-file", "-"][..],
        &["--timeout", "5"][..],
    ] {
        let run = tpi(&dir, port, &set_args(&ca, more), SECRET);
        assert_eq!(run.code, Some(2), "{more:?} {}", run.stderr);
    }
    for (args, expected) in [
        (
            set_args(&ca, &["--eab-key-id", "k", "--eab-key-file", &open]),
            "chmod 600",
        ),
        (
            set_args(&ca, &["--eab-key-id", "k", "--eab-key-file", SECRET]),
            "no such file",
        ),
        (set_args(&private, &[]), "holds a private key"),
    ] {
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{}", run.stderr);
        assert!(!run.stderr.contains(SECRET), "{}", run.stderr);
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn an_older_daemon_is_named_before_the_eab_key_is_sent() {
    let dir = scratch();
    let ca = file(&dir, "ca.pem", CA, 0o644);
    for (status, body) in [("200 OK", "<!doctype html>"), ("404 Not Found", "")] {
        let (port, seen) = board(move |_, _, _| Some((status, body.to_string())));
        let eab = ["--eab-key-id", "k", "--eab-key-file", "-"];
        for args in [
            vec!["show"],
            set_args(&ca, &eab),
            vec!["renew"],
            vec!["off"],
        ] {
            let run = tpi(&dir, port, &args, SECRET);
            assert_eq!(run.code, Some(1), "{args:?}");
            assert!(run.stderr.contains("later release"), "{}", run.stderr);
        }
        assert!(puts(&seen).is_empty());
    }
}

#[test]
fn show_prints_the_state_and_json_is_the_boards_answer() {
    let dir = scratch();
    let (port, _) = board(|_, _, _| Some(("200 OK", failed("no\u{1b}[2J route"))));
    let run = tpi(&dir, port, &["show"], "");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    for expected in [
        "acme          on",
        "names         bmc.example",
        "eab key id    key-1",
        "last success  none yet",
        "next attempt  2026-01-01T10:01:00Z",
        "route",
    ] {
        assert!(run.stdout.contains(expected), "{}", run.stdout);
    }
    assert!(!run.stdout.contains('\u{1b}'), "{}", run.stdout);

    let run = tpi(&dir, port, &["show", "--json"], "");
    let value: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(value["enabled"], true);
}

#[test]
fn waiting_prints_the_end_date_or_the_error() {
    let dir = scratch();
    let ca = file(&dir, "ca.pem", CA, 0o644);
    for args in [set_args(&ca, &["--wait"]), vec!["renew", "--wait"]] {
        let (port, _) = board(attempting(succeeded()));
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(
            run.stdout,
            "certificate issued, valid until Mar  1 00:00:00 2026 GMT\n"
        );

        let (port, _) = board(attempting(failed("the CA said no")));
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(1), "{}", run.stdout);
        assert!(run.stderr.contains("the CA said no"), "{}", run.stderr);
        assert_eq!(run.stdout, "");
    }

    let (port, _) = board(attempting(succeeded()));
    let run = tpi(&dir, port, &set_args(&ca, &["--wait", "--json"]), "");
    let value: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(value["certificate"]["fingerprint"], "BB");
    assert_eq!(value["last_error"], Value::Null);
}

#[test]
fn waiting_goes_on_over_a_lost_connection_and_ends_at_the_limit() {
    let dir = scratch();
    let ca = file(&dir, "ca.pem", CA, 0o644);
    let good = attempting(succeeded());
    let (port, _) = board(move |method, path, n| {
        // The second and third looks get no answer.
        if method == "GET" && path == "tls/acme" && (n == 2 || n == 3) {
            return None;
        }
        good(method, path, n)
    });
    let run = tpi(&dir, port, &set_args(&ca, &["--wait"]), "");
    assert_eq!(run.code, Some(0), "{}", run.stderr);

    let (port, _) = board(attempting(pending()));
    let run = tpi(
        &dir,
        port,
        &set_args(&ca, &["--wait", "--timeout", "1"]),
        "",
    );
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr.contains("no result within 1 s"),
        "{}",
        run.stderr
    );
}

#[test]
fn renew_and_off_without_waiting_and_a_refusal() {
    let dir = scratch();
    let (port, seen) = board(attempting(succeeded()));
    let run = tpi(&dir, port, &["renew"], "");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.contains("asked"), "{}", run.stdout);
    assert_eq!(seen.lock().unwrap().len(), 1);

    let (port, _) = board(|_, _, _| Some(("200 OK", r#"{"enabled":false}"#.to_string())));
    let run = tpi(&dir, port, &["off"], "");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.starts_with("ACME is off."), "{}", run.stdout);

    let (port, _) = board(|_, _, _| {
        let body = r#"{"response":[{"result":"ACME is off"}]}"#;
        Some(("409 Conflict", body.to_string()))
    });
    let run = tpi(&dir, port, &["renew"], "");
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr.contains("tls acme renew: ACME is off"),
        "{}",
        run.stderr
    );
}
