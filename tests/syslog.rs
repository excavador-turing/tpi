//! `tpi syslog` against a board that records what it is sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Method and body of every call to the syslog path.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Answers GET with `get_body` and PUT with `put_status` / `put_body`.
fn board(
    get_status: &'static str,
    get_body: &'static str,
    put_status: &'static str,
    put_body: &'static str,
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
            let (status, answer) = if line.contains("/authenticate") {
                ("200 OK", r#"{"id":"token"}"#)
            } else if !authorized {
                ("401 Unauthorized", "login required")
            } else {
                assert!(line.contains(" /api/bmc/syslog "), "{line}");
                let method = line.split(' ').next().unwrap().to_string();
                log.lock()
                    .unwrap()
                    .push((method.clone(), String::from_utf8(sent).unwrap()));
                if method == "PUT" {
                    (put_status, put_body)
                } else {
                    (get_status, get_body)
                }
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
    let dir = std::env::temp_dir().join(format!("tpi-syslog-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run `tpi syslog ...` with a stdin that is not a terminal.
/// Home and cache are `dir`, so nothing of this machine's user is read.
fn tpi(dir: &Path, port: u16, args: &[&str]) -> Run {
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
        .arg("syslog")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = command.output().expect("run tpi");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

const ENABLED: &str = r#"{"enable":true,"host":"logs.example","port":1514,"protocol":"tcp"}"#;
const DISABLED: &str = r#"{"enable":false,"host":"logs.example","port":1514,"protocol":"tcp"}"#;

#[test]
fn show_prints_the_collector_and_the_limits() {
    let dir = scratch();
    let (port, seen) = board("200 OK", ENABLED, "200 OK", ENABLED);
    let run = tpi(&dir, port, &["show"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.contains("enabled"), "{}", run.stdout);
    assert!(run.stdout.contains("host logs.example"), "{}", run.stdout);
    assert!(run.stdout.contains("port 1514"), "{}", run.stdout);
    assert!(run.stdout.contains("protocol tcp"), "{}", run.stdout);
    assert!(run.stdout.contains("plaintext"), "{}", run.stdout);
    assert!(run.stdout.contains("typed"), "{}", run.stdout);
    assert!(run.stdout.contains("boot lines"), "{}", run.stdout);
    assert_eq!(*seen.lock().unwrap(), [("GET".to_string(), String::new())]);

    let run = tpi(&dir, port, &["show", "--json"]);
    let value: serde_json::Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(value["enable"], true);
    assert_eq!(value["host"], "logs.example");
    assert_eq!(value["port"], 1514);
    assert_eq!(value["protocol"], "tcp");
}

#[test]
fn syslog_without_a_subcommand_shows() {
    let dir = scratch();
    let (port, seen) = board("200 OK", ENABLED, "200 OK", ENABLED);
    let run = tpi(&dir, port, &[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.contains("enabled"), "{}", run.stdout);
    assert_eq!(seen.lock().unwrap()[0].0, "GET");
}

#[test]
fn set_enable_puts_the_whole_document() {
    let dir = scratch();
    let (port, seen) = board("200 OK", DISABLED, "200 OK", ENABLED);
    let run = tpi(
        &dir,
        port,
        &[
            "set",
            "--enable",
            "--collector",
            "logs.example",
            "--collector-port",
            "1514",
            "--protocol",
            "tcp",
        ],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stdout
            .contains("sending the system log to logs.example port 1514 over tcp"),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains("plaintext"), "{}", run.stdout);
    assert_eq!(
        *seen.lock().unwrap(),
        [(
            "PUT".to_string(),
            r#"{"enable":true,"host":"logs.example","port":1514,"protocol":"tcp"}"#.to_string()
        )]
    );
}

#[test]
fn set_enable_defaults_port_and_protocol() {
    let dir = scratch();
    let answer = r#"{"enable":true,"host":"logs.example","port":514,"protocol":"udp"}"#;
    let (port, seen) = board("200 OK", DISABLED, "200 OK", answer);
    let run = tpi(
        &dir,
        port,
        &["set", "--enable", "--collector", "logs.example"],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(
        *seen.lock().unwrap(),
        [(
            "PUT".to_string(),
            r#"{"enable":true,"host":"logs.example","port":514,"protocol":"udp"}"#.to_string()
        )]
    );
}

#[test]
fn set_disable_puts_enable_off_and_keeps_the_rest() {
    let dir = scratch();
    let (port, seen) = board("200 OK", ENABLED, "200 OK", DISABLED);
    let run = tpi(&dir, port, &["set", "--disable"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stdout
            .contains("the collector is off; the last host, port and protocol stay"),
        "{}",
        run.stdout
    );
    assert_eq!(
        *seen.lock().unwrap(),
        [
            ("GET".to_string(), String::new()),
            (
                "PUT".to_string(),
                r#"{"enable":false,"host":"logs.example","port":1514,"protocol":"tcp"}"#
                    .to_string()
            )
        ]
    );
}

#[test]
fn an_older_daemon_is_named_as_such() {
    let dir = scratch();
    for (status, body) in [("200 OK", "<!doctype html>"), ("404 Not Found", "")] {
        let (port, _) = board(status, body, status, body);
        let run = tpi(&dir, port, &["show"]);
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains("later release"), "{}", run.stderr);
        assert!(!run.stderr.contains("404 Not Found"), "{}", run.stderr);

        let run = tpi(
            &dir,
            port,
            &["set", "--enable", "--collector", "logs.example"],
        );
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains("later release"), "{}", run.stderr);
        assert!(!run.stderr.contains("404 Not Found"), "{}", run.stderr);
    }
}
