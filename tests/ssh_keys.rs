//! `tpi ssh-key` against a board that records what it is sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 ada@laptop";

/// Method and body of every call to the keys path.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Answers the keys path with `status` and `body`, whatever the method.
fn board(status: &'static str, body: &'static str) -> (u16, Seen) {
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
            let (status, answer) = if line.contains("/authenticate") {
                ("200 OK", r#"{"id":"token"}"#)
            } else if !authorized {
                ("401 Unauthorized", "login required")
            } else {
                assert!(line.contains(" /api/bmc/access/ssh-keys "), "{line}");
                let method = line.split(' ').next().unwrap().to_string();
                log.lock()
                    .unwrap()
                    .push((method, String::from_utf8(sent).unwrap()));
                (status, body)
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    (port, seen)
}

fn scratch() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tpi-ssh-key-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run `tpi ssh-key ...` with `input` on a stdin that is not a terminal.
/// Home and cache are `dir`, so nothing of this machine's user is read.
fn tpi(dir: &Path, port: u16, args: &[&str], input: &str) -> Run {
    let password = dir.join("password");
    std::fs::write(&password, "secret\n").unwrap();
    std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_tpi"));
    command
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CACHE_HOME", dir)
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .args(["-a", "v1", "--allow-cleartext-auth", "--user", "root"])
        .arg("--password-file")
        .arg(&password)
        .arg("ssh-key")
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

const LISTING: &str = r#"{"keys":[{"fingerprint":"SHA256:aaa","type":"ssh-ed25519","comment":"ada\u001b[2J","bits":256,"options":false,"cert_authority":false}],"unreadable_lines":[4]}"#;

#[test]
fn list_prints_a_table_with_the_comment_escaped() {
    let dir = scratch();
    let (port, _) = board("200 OK", LISTING);
    let run = tpi(&dir, port, &["list"], "");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.contains("SHA256:aaa"), "{}", run.stdout);
    assert!(run.stdout.contains("ada\\u001b[2J"), "{}", run.stdout);
    assert!(!run.stdout.contains('\u{1b}'), "{}", run.stdout);
    assert!(run.stdout.contains("as they are: 4"), "{}", run.stdout);

    let run = tpi(&dir, port, &["list", "--json"], "");
    let value: serde_json::Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(value["keys"][0]["fingerprint"], "SHA256:aaa");
    assert_eq!(value["unreadable_lines"][0], 4);
}

#[test]
fn add_sends_the_line_from_a_file_or_stdin() {
    let dir = scratch();
    let file = dir.join("id.pub");
    std::fs::write(&file, format!("{KEY}\n")).unwrap();
    let (port, seen) = board(
        "201 Created",
        r#"{"added":true,"key":{"fingerprint":"SHA256:aaa"},"keys":1}"#,
    );
    for (argument, input) in [(file.to_str().unwrap(), ""), ("-", KEY)] {
        let run = tpi(&dir, port, &["add", argument], input);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(run.stdout, "added SHA256:aaa\n");
    }
    let body = format!(r#"{{"key":"{KEY}"}}"#);
    let sent = ("POST".to_string(), body);
    assert_eq!(*seen.lock().unwrap(), [sent.clone(), sent]);

    let (port, _) = board(
        "200 OK",
        r#"{"added":false,"key":{"fingerprint":"SHA256:aaa"},"keys":1}"#,
    );
    let run = tpi(&dir, port, &["add", "-"], KEY);
    assert_eq!(
        run.stdout,
        "SHA256:aaa was there already; nothing changed\n"
    );
}

#[test]
fn add_refuses_before_anything_is_sent() {
    let dir = scratch();
    let (port, seen) = board("200 OK", "{}");
    let large = "a".repeat(16 * 1024 + 1);
    let two = format!("{KEY}\n{KEY}\n");
    for (input, expected) in [
        ("-----BEGIN OPENSSH PRIVATE KEY-----\n", ".pub"),
        (two.as_str(), "more than one"),
        ("", "holds no key"),
        (large.as_str(), "larger than 16 KiB"),
    ] {
        let run = tpi(&dir, port, &["add", "-"], input);
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{}", run.stderr);
    }
    let run = tpi(&dir, port, &["add"], "");
    assert_eq!(run.code, Some(2), "no key is picked by itself");
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn remove_without_a_terminal_needs_yes() {
    let dir = scratch();
    let (port, seen) = board("200 OK", LISTING);
    let run = tpi(&dir, port, &["remove", "SHA256:aaa"], "y\n");
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.contains("--yes"), "{}", run.stderr);
    assert!(run.stdout.contains("ada\\u001b[2J"), "{}", run.stdout);
    assert!(run.stdout.contains("the last key"), "{}", run.stdout);

    let run = tpi(&dir, port, &["remove", "SHA256:aaa", "--json"], "");
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.contains("--yes"), "{}", run.stderr);

    let methods: Vec<String> = seen.lock().unwrap().iter().map(|c| c.0.clone()).collect();
    assert_eq!(methods, ["GET"], "nothing was removed");
}

#[test]
fn remove_with_yes_deletes_and_says_when_no_key_is_left() {
    let dir = scratch();
    let (port, seen) = board("200 OK", r#"{"removed":1,"keys":0}"#);
    let run = tpi(&dir, port, &["remove", "SHA256:aaa", "--yes"], "");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(
        run.stdout,
        "removed SHA256:aaa\nno keys left: SSH login now needs the password\n"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        [(
            "DELETE".to_string(),
            r#"{"fingerprint":"SHA256:aaa"}"#.to_string()
        )]
    );
}

#[test]
fn a_refusal_is_the_boards_sentence_also_for_404() {
    let dir = scratch();
    let (port, _) = board(
        "404 Not Found",
        r#"{"response":[{"result":"no key with that fingerprint"}]}"#,
    );
    let run = tpi(&dir, port, &["remove", "SHA256:aaa", "--yes"], "");
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("ssh-key remove: no key with that fingerprint"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("later release"), "{}", run.stderr);
}

#[test]
fn an_older_daemon_is_named_as_such() {
    let dir = scratch();
    for (status, body) in [("200 OK", "<!doctype html>"), ("404 Not Found", "")] {
        let (port, _) = board(status, body);
        let run = tpi(&dir, port, &["list"], "");
        assert_eq!(run.code, Some(1));
        assert!(run.stderr.contains("later release"), "{}", run.stderr);
    }
}
