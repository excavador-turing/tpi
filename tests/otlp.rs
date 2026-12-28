//! `tpi otlp` against a board that records what it is sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

/// In every header value of these tests. No run may print it.
const SECRET: &str = "s3cretvalue";
const URL: &str = "https://logs.example.com/v1/logs";
const CA: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

/// Method, path and body of every call but the login and `about`.
type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

/// The status line and body for a method and path.
type Answer = (&'static str, String);

fn board(
    version: &'static str,
    answer: impl Fn(&str, &str) -> Answer + Send + 'static,
) -> (u16, Seen) {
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
            let (status, body) = if line.contains("/authenticate") {
                ("200 OK", r#"{"id":"token"}"#.to_string())
            } else if !authorized {
                ("401 Unauthorized", "login required".to_string())
            } else if line.contains("type=about") {
                let about = json!({ "response": [{ "result": { "bmcd_version": version } }] });
                ("200 OK", about.to_string())
            } else {
                let mut words = line.split(' ');
                let method = words.next().unwrap().to_string();
                let path = words
                    .next()
                    .unwrap()
                    .trim_start_matches("/api/bmc/")
                    .to_string();
                log.lock().unwrap().push((
                    method.clone(),
                    path.clone(),
                    String::from_utf8(sent).unwrap(),
                ));
                answer(&method, &path)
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

fn view(endpoint: Option<&str>, names: &[&str]) -> Value {
    json!({
        "enabled": endpoint.is_some(), "endpoint": endpoint, "ca_certificate": null,
        "header_names": names, "include_kernel": true,
        "status": { "queued": 3, "sent": 41, "dropped": 2,
                    "last_success": "2026-01-01T10:00:00Z", "last_error": null }
    })
}

/// A board that has `stored`, and takes every change.
fn storing(stored: Value) -> (u16, Seen) {
    let mut after = stored.clone();
    after["enabled"] = json!(true);
    after["endpoint"] = json!(URL);
    board("2.60.0", move |method, _| match method {
        "GET" => ("200 OK", stored.to_string()),
        _ => ("200 OK", after.to_string()),
    })
}

fn scratch() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tpi-otlp-{}-{n}", std::process::id()));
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

/// Run `tpi otlp ...` with `input` on a stdin that is not a terminal. Home and
/// cache are `dir`, so nothing of this machine's user is read. No run may
/// print a header value.
fn tpi(dir: &Path, port: u16, args: &[&str], input: &str) -> Run {
    let password = file(dir, "password", "secret\n", 0o600);
    let mut command = Command::new(env!("CARGO_BIN_EXE_tpi"));
    command
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CACHE_HOME", dir)
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .args(["-a", "v1", "--allow-cleartext-auth", "--user", "root"])
        .args(["--password-file", &password, "otlp"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("run tpi");
    // A run that reads no stdin may be gone already.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let output = child.wait_with_output().expect("wait for tpi");
    let run = Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    };
    for text in [&run.stdout, &run.stderr] {
        assert!(!text.contains(SECRET), "{args:?}: {text}");
    }
    run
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
fn show_prints_the_state_and_json_is_the_boards_answer() {
    let dir = scratch();
    let mut on = view(Some(URL), &["authorization", "x-scope"]);
    on["status"]["last_error"] = json!("the server\u{1b}[2J refused");
    let (port, seen) = board("2.60.0", move |_, _| ("200 OK", on.to_string()));
    for args in [&["show"][..], &[]] {
        let run = tpi(&dir, port, args, "");
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(
            run.stdout,
            "export        on\n\
             endpoint      https://logs.example.com/v1/logs\n\
             headers       authorization, x-scope\n\
             ca            no\n\
             kernel        yes\n\
             queued        3\n\
             sent          41\n\
             dropped       2\n\
             last success  2026-01-01T10:00:00Z\n\
             last error    the server[2J refused\n"
        );
    }
    assert_eq!(seen.lock().unwrap()[0].1, "otlp");

    let run = tpi(&dir, port, &["show", "--json"], "");
    let value: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(value["status"]["sent"], 41);

    let (port, _) = board("2.60.0", |_, _| ("200 OK", view(None, &[]).to_string()));
    let run = tpi(&dir, port, &["show"], "");
    for expected in [
        "export        off",
        "endpoint      not set",
        "headers       none",
        "last error    none",
    ] {
        assert!(run.stdout.contains(expected), "{}", run.stdout);
    }
}

#[test]
fn set_sends_only_what_was_said() {
    let dir = scratch();
    let ca = file(&dir, "ca.pem", CA, 0o644);
    let token = file(&dir, "token", &format!("Bearer {SECRET}\n"), 0o600);
    let from_file = format!("Authorization={token}");
    let (port, seen) = storing(view(None, &[]));

    let cases: [(&[&str], &str); 5] = [
        (&[], ""),
        (
            &[
                "--ca",
                &ca,
                "--no-kernel",
                "--header-file",
                &from_file,
                "--header-file",
                "X-Scope=-",
            ],
            SECRET,
        ),
        // A name given to both options takes the value of the file.
        (
            &["--header", "authorization", "--header-file", &from_file],
            "",
        ),
        (&["--no-ca", "--no-headers", "--kernel"], ""),
        (&["--json"], ""),
    ];
    for (more, input) in cases {
        let mut args = vec!["set", URL];
        args.extend_from_slice(more);
        let run = tpi(&dir, port, &args, input);
        assert_eq!(run.code, Some(0), "{more:?} {}", run.stderr);
        if more == ["--json"] {
            let value: Value = serde_json::from_str(&run.stdout).unwrap();
            assert_eq!(value["enabled"], true);
        } else {
            assert!(
                run.stdout.starts_with("log export is on, to https://"),
                "{}",
                run.stdout
            );
        }
    }

    let bearer = format!("Bearer {SECRET}");
    let sent = puts(&seen);
    assert_eq!(sent[0], json!({ "enabled": true, "endpoint": URL }));
    assert_eq!(
        sent[1],
        json!({
            "enabled": true, "endpoint": URL, "ca_certificate": CA, "include_kernel": false,
            "headers": { "Authorization": bearer, "X-Scope": SECRET }
        })
    );
    assert_eq!(sent[2]["headers"], json!({ "Authorization": bearer }));
    assert_eq!(
        sent[3],
        json!({
            "enabled": true, "endpoint": URL, "ca_certificate": null, "include_kernel": true,
            "headers": {}
        })
    );
    assert_eq!(sent[4], json!({ "enabled": true, "endpoint": URL }));
}

#[test]
fn dropped_and_unencrypted_headers_are_said() {
    let dir = scratch();
    let token = file(&dir, "token", SECRET, 0o600);
    let ca = file(&dir, "ca.pem", CA, 0o644);
    let x = format!("x-key={token}");
    let (port, _) = storing(view(Some(URL), &["authorization"]));

    for (args, expected) in [
        (
            vec!["set", "https://other.example.com/v1/logs"],
            "because the scheme, host or port changed",
        ),
        (
            vec!["set", URL, "--ca", &ca],
            "because the CA certificate changed",
        ),
        (
            vec!["set", URL, "--header-file", &x],
            "replaced all the stored ones. The board dropped: authorization",
        ),
        (
            vec!["set", "http://192.0.2.1/v1/logs", "--header-file", &x],
            "without encryption",
        ),
    ] {
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{args:?}: {}", run.stderr);
    }
    // The headers stay, or are removed on request: nothing to say.
    for args in [
        vec!["set", "https://logs.example.com/other", "--no-ca"],
        vec!["set", "https://other.example.com/", "--no-headers"],
    ] {
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert!(!run.stderr.contains("the board dropped"), "{}", run.stderr);
        assert!(!run.stderr.contains("without encryption"), "{}", run.stderr);
    }
}

/// A board that has a header and a CA, and refuses every change.
#[test]
fn a_refused_change_drops_nothing_and_says_so_of_nothing() {
    let dir = scratch();
    let token = file(&dir, "token", SECRET, 0o600);
    let host = format!("Host={token}");
    let mut stored = view(Some(URL), &["authorization"]);
    stored["ca_certificate"] = json!(CA);
    let (port, seen) = board("2.60.0", move |method, _| match method {
        "GET" => ("200 OK", stored.to_string()),
        _ => (
            "400 Bad Request",
            json!({ "response": [{ "result": "that header cannot be set" }] }).to_string(),
        ),
    });
    for args in [
        vec!["set", URL, "--header-file", &host],
        vec!["set", "https://other.example.com/v1/logs"],
    ] {
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains("cannot be set"), "{}", run.stderr);
        for said in ["dropped", "replaced", "stored CA"] {
            assert!(!run.stderr.contains(said), "{args:?}: {}", run.stderr);
        }
    }
    assert_eq!(puts(&seen).len(), 2);
}

#[test]
fn a_ca_that_stays_for_another_host_is_said() {
    let dir = scratch();
    let ca = file(&dir, "ca.pem", CA, 0o644);
    let mut stored = view(Some(URL), &[]);
    stored["ca_certificate"] = json!(CA);
    let (port, _) = storing(stored);
    let other = "https://other.example.com/v1/logs";

    for more in [&[][..], &["--json"]] {
        let mut args = vec!["set", other];
        args.extend_from_slice(more);
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert!(
            run.stderr
                .contains("the stored CA certificate stays, and the board trusts no other"),
            "{}",
            run.stderr
        );
        assert!(
            run.stderr.contains("run this command again with --no-ca"),
            "{}",
            run.stderr
        );
    }
    for args in [
        vec!["set", "https://logs.example.com:4318/v1/logs"],
        vec!["set", other, "--no-ca"],
        vec!["set", other, "--ca", &ca],
    ] {
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert!(
            !run.stderr.contains("stored CA"),
            "{args:?}: {}",
            run.stderr
        );
    }
}

#[test]
fn a_value_is_not_an_argument_and_nothing_wrong_is_sent() {
    let dir = scratch();
    let open = file(&dir, "open", SECRET, 0o644);
    let private = file(&dir, "private", SECRET, 0o600);
    let two_lines = file(&dir, "two", &format!("{SECRET}\nmore\n"), 0o600);
    let key = file(&dir, "key.pem", "-----BEGIN PRIVATE KEY-----\n", 0o600);
    let (port, seen) = storing(view(None, &[]));

    let attached = format!("--header=Authorization: {SECRET}");
    let assigned = format!("Authorization={SECRET}");
    let bare = format!("Bearer {SECRET}");
    let open = format!("a={open}");
    let two_lines = format!("a={two_lines}");
    let same = format!("A={private}");
    let other = format!("a={private}");
    let userinfo = format!("https://ada:{SECRET}@logs.example.com/");
    let cases: Vec<(Vec<&str>, &str)> = vec![
        // A value after the name.
        (
            vec!["set", URL, "--header", "Authorization", SECRET],
            "never given on the command line",
        ),
        // The same without a URL: the value stands where the URL goes.
        (
            vec!["set", "--header", "Authorization", SECRET, URL],
            "never given on the command line",
        ),
        (vec!["set", SECRET], "the full http:// or https:// URL"),
        (vec!["set", &userinfo], "must not hold a user name"),
        (vec!["set", URL, &attached], "a header name is not valid"),
        (
            vec!["set", URL, "--header", &assigned],
            "a header name is not valid",
        ),
        (
            vec!["set", URL, "--header", &bare],
            "a header name is not valid",
        ),
        (vec!["set", URL, "--header-file", SECRET], "takes NAME=PATH"),
        (vec!["set", URL, "--header-file", &assigned], "no such file"),
        (vec!["set", URL, "--header-file", &open], "chmod 600"),
        (vec!["set", URL, "--header-file", &two_lines], "line break"),
        (
            vec!["set", URL, "--header-file", &same, "--header-file", &other],
            "named twice",
        ),
        (
            vec!["set", URL, "--header-file", "a=-", "--header-file", "b=-"],
            "stdin holds one value",
        ),
        (vec!["set", URL, "--header", "a"], "stdin is not a terminal"),
        (
            vec!["set", URL, "--header", "a", "--json"],
            "with --json nothing is asked",
        ),
        (vec!["set", URL, "--ca", &key], "holds a private key"),
    ];
    for (args, expected) in cases {
        let run = tpi(&dir, port, &args, SECRET);
        assert_eq!(run.code, Some(1), "{args:?}: {}", run.stderr);
        assert!(run.stderr.contains(expected), "{args:?}: {}", run.stderr);
    }
    // What clap itself refuses.
    let unknown = format!("--header-value={SECRET}");
    for args in [
        vec!["set", URL, &unknown],
        vec!["set", URL, "--no-headers", "--header-file", &assigned],
        vec!["set", URL, "--kernel", "--no-kernel"],
        vec!["set", URL, "--ca", &key, "--no-ca"],
    ] {
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(2), "{args:?}: {}", run.stderr);
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn off_keeps_the_settings() {
    let dir = scratch();
    let (port, seen) = storing(view(Some(URL), &[]));
    let run = tpi(&dir, port, &["off"], "");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, "log export is off. The settings stay.\n");
    assert_eq!(puts(&seen), [json!({ "enabled": false })]);
}

#[test]
fn test_prints_the_outcome_and_exits_by_it() {
    let dir = scratch();
    for (outcome, code, words) in [
        (
            r#"{"ok":true,"status":200,"error":null}"#,
            0,
            "test passed: the server took the record (HTTP 200)\n",
        ),
        (
            r#"{"ok":false,"status":401,"error":"the server refused"}"#,
            1,
            "test failed: the server refused (HTTP 401)\n",
        ),
        (
            r#"{"ok":false,"status":null,"error":"no answer"}"#,
            1,
            "test failed: no answer\n",
        ),
    ] {
        let (port, seen) = board("2.60.0", move |_, _| ("200 OK", outcome.to_string()));
        let run = tpi(&dir, port, &["test"], "");
        assert_eq!(run.code, Some(code), "{}", run.stderr);
        assert_eq!(run.stdout, words);
        let run = tpi(&dir, port, &["test", "--json"], "");
        assert_eq!(run.code, Some(code), "{}", run.stderr);
        let value: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(value["ok"], code == 0);
        let seen = seen.lock().unwrap();
        assert_eq!(
            (seen[0].0.as_str(), seen[0].1.as_str()),
            ("POST", "otlp/test")
        );
    }
}

#[test]
fn an_older_board_is_named_and_sent_nothing() {
    let dir = scratch();
    let token = file(&dir, "token", SECRET, 0o600);
    let x = format!("a={token}");
    let (port, seen) = board("2.59.0", |_, _| ("200 OK", "{}".to_string()));
    for args in [
        vec!["show"],
        vec!["set", URL, "--header-file", &x],
        vec!["off"],
        vec!["test"],
    ] {
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(1), "{args:?}");
        assert!(
            run.stderr.contains("needs 2.60.0 or newer"),
            "{}",
            run.stderr
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn refusals_are_the_boards_sentence_and_repeat_no_value() {
    let dir = scratch();
    let token = file(&dir, "token", &format!("{SECRET} \"q\""), 0o600);
    let x = format!("a={token}");
    let envelope = |text: &str| json!({ "response": [{ "result": text }] }).to_string();
    for (status, sentence) in [
        ("400 Bad Request", "a header value is too long"),
        ("409 Conflict", "a test is already running"),
        ("500 Internal Server Error", "cannot write the settings"),
    ] {
        let body = envelope(sentence);
        let (port, _) = board("2.60.0", move |method, _| match method {
            "GET" => ("200 OK", view(None, &[]).to_string()),
            _ => (status, body.clone()),
        });
        for args in [
            vec!["set", URL, "--header-file", &x],
            vec!["off"],
            vec!["test"],
        ] {
            let run = tpi(&dir, port, &args, "");
            assert_eq!(run.code, Some(1), "{args:?}");
            assert!(
                run.stderr
                    .contains(&format!("otlp {}: {sentence}", args[0])),
                "{}",
                run.stderr
            );
        }

        // An answer that echoes what it was sent, in words and as JSON.
        for echo in [
            envelope(&format!("got {SECRET} \"q\"")),
            json!({ "sent": { "a": format!("{SECRET} \"q\"") } }).to_string(),
        ] {
            let (port, _) = board("2.60.0", move |method, _| match method {
                "GET" => ("200 OK", view(None, &[]).to_string()),
                _ => (status, echo.clone()),
            });
            let run = tpi(&dir, port, &["set", URL, "--header-file", &x], "");
            assert_eq!(run.code, Some(1));
            assert!(run.stderr.contains("is not shown"), "{}", run.stderr);
        }
    }
}
