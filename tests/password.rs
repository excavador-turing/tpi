//! `tpi password` against a board that records what it is sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const OLD: &str = "old secret";
const NEW: &str = "a much newer secret";

/// Path, then body, of every request.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// How the board answers the password path: the status line with any extra
/// headers, and the body. `None` closes the connection without an answer.
type Answer = Option<(&'static str, &'static str)>;

const CHANGED: Answer = Some(("204 No Content", ""));

fn board(login: &'static str, card: &'static str, answer: Answer) -> (u16, Seen) {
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
            let path = line.split(' ').nth(1).unwrap().to_string();
            let login_path = path.ends_with("/authenticate");
            // Both builds log in first; a request without a token is refused.
            let (status, body) = if !login_path && !authorized {
                ("401 Unauthorized", "login required")
            } else {
                log.lock()
                    .unwrap()
                    .push((path.clone(), String::from_utf8(sent).unwrap()));
                if login_path {
                    (login, r#"{"id":"token"}"#)
                } else if path == "/api/bmc/access" {
                    ("200 OK", card)
                } else {
                    assert_eq!(path, "/api/bmc/access/password");
                    assert!(line.starts_with("POST "), "{line}");
                    match answer {
                        Some(answer) => answer,
                        None => continue,
                    }
                }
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

/// A board that accepts the login.
fn accepting(answer: Answer) -> (u16, Seen) {
    board("200 OK", "{}", answer)
}

fn scratch() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tpi-passwd-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn secret(dir: &Path, name: &str, text: &str, mode: u32) -> String {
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

/// Run `tpi ... ` with `input` on a stdin that is not a terminal. Home and
/// cache are `dir`, so nothing of this machine's user is read.
fn tpi(dir: &Path, port: u16, args: &[&str], input: &str) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tpi"));
    command
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CACHE_HOME", dir)
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .args(["-a", "v1", "--allow-cleartext-auth"])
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
        assert!(!text.contains(OLD) && !text.contains(NEW), "{text}");
    }
    run
}

/// Both passwords from files.
fn change(dir: &Path, port: u16, extra: &[&str]) -> Run {
    let old = secret(dir, "old", &format!("{OLD}\n"), 0o600);
    let new = secret(dir, "new", &format!("{NEW}\n"), 0o600);
    let mut args = vec!["--password-file", &old, "password"];
    args.extend(["--new-password-file", &new]);
    args.extend(extra);
    tpi(dir, port, &args, "")
}

fn paths(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().iter().map(|c| c.0.clone()).collect()
}

#[test]
fn it_logs_in_once_and_sends_the_three_fields() {
    let dir = scratch();
    let (port, seen) = accepting(CHANGED);
    let run = change(&dir, port, &[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stdout.starts_with("changed the password of root\n"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("signed out every session"),
        "{}",
        run.stdout
    );
    assert_eq!(
        paths(&seen),
        [
            "/api/bmc/authenticate",
            "/api/bmc/access",
            "/api/bmc/access/password"
        ]
    );
    let sent: serde_json::Value = serde_json::from_str(&seen.lock().unwrap()[2].1).unwrap();
    assert_eq!(
        sent,
        serde_json::json!({
            "username": "root", "current_password": OLD, "new_password": NEW
        })
    );
}

#[test]
fn json_is_one_value_and_the_account_is_the_user() {
    let dir = scratch();
    let (port, seen) = accepting(CHANGED);
    let old = secret(&dir, "old", OLD, 0o600);
    let args = ["--user", "ada", "--password-file", &old, "--json"];
    let mut args = args.to_vec();
    args.extend(["password", "--new-password-stdin"]);
    let run = tpi(&dir, port, &args, &format!("{NEW}\n"));
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let value: serde_json::Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"username": "ada", "changed": true})
    );
    let body = seen.lock().unwrap().last().unwrap().1.clone();
    assert!(body.contains(r#""username":"ada""#));
}

/// Put a saved login token for the board on `port` under `dir`.
fn saved_token(dir: &Path, port: u16) -> PathBuf {
    // The cache is keyed by the endpoint; `-a v1` is http.
    let key: String = format!("http://127.0.0.1:{port}")
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    // `dirs::cache_dir` on Linux, then on macOS.
    let root = if cfg!(target_os = "macos") {
        dir.join("Library/Caches")
    } else {
        dir.to_path_buf()
    };
    let tokens = root.join("tpi/tokens");
    std::fs::create_dir_all(&tokens).unwrap();
    std::fs::write(tokens.join(&key), "saved").unwrap();
    tokens.join(&key)
}

#[test]
fn the_saved_token_is_removed_only_when_changed() {
    for (answer, kept) in [(CHANGED, false), (Some(("403 Forbidden", "{}")), true)] {
        let dir = scratch();
        let (port, _) = accepting(answer);
        let token = saved_token(&dir, port);
        change(&dir, port, &[]);
        assert_eq!(token.exists(), kept);
    }
}

#[test]
fn a_saved_token_does_not_replace_the_login() {
    for refused in ["401 Unauthorized", "403 Forbidden"] {
        let dir = scratch();
        let (port, seen) = board(refused, "{}", CHANGED);
        saved_token(&dir, port);
        let run = change(&dir, port, &[]);
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert_eq!(paths(&seen), ["/api/bmc/authenticate"]);
    }
}

#[test]
fn a_redirect_is_not_followed() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let status: &'static str = Box::leak(
        format!(
            "307 Temporary Redirect\r\nlocation: http://{}/elsewhere",
            target.local_addr().unwrap()
        )
        .into_boxed_str(),
    );
    let dir = scratch();
    // The change.
    let (port, _) = accepting(Some((status, "")));
    let run = change(&dir, port, &[]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(
        run.stderr.contains("MAY have been changed"),
        "{}",
        run.stderr
    );
    // The login.
    let (port, seen) = board(status, "{}", CHANGED);
    let run = change(&dir, port, &[]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.contains("nothing was changed"), "{}", run.stderr);
    assert_eq!(paths(&seen), ["/api/bmc/authenticate"]);
    // Nothing ever connected to where the redirects point.
    let error = target.accept().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
}

#[test]
fn a_new_password_that_cannot_be_used_is_not_sent() {
    let dir = scratch();
    let (port, seen) = accepting(CHANGED);
    let old = secret(&dir, "old", OLD, 0o600);
    for (text, mode, expected) in [
        ("short\n", 0o600, "at least 12"),
        ("long enough: but\n", 0o600, "colon"),
        ("two lines of text\nhere\n", 0o600, "newline"),
        ("long enough password\n\n", 0o600, "newline"),
        ("long enough password\n", 0o644, "chmod 600"),
    ] {
        let new = secret(&dir, "new", text, mode);
        let args = ["--password-file", &old, "password"];
        let mut args = args.to_vec();
        args.extend(["--new-password-file", &new]);
        let run = tpi(&dir, port, &args, "");
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{}", run.stderr);
    }
    let same = secret(&dir, "same", "one long password", 0o600);
    let args = ["--password-file", &same, "password"];
    let mut args = args.to_vec();
    args.extend(["--new-password-file", &same]);
    let run = tpi(&dir, port, &args, "");
    assert!(run.stderr.contains("same as"), "{}", run.stderr);
    assert!(paths(&seen).is_empty());
}

#[test]
fn without_a_terminal_or_a_source_it_says_so() {
    let dir = scratch();
    let (port, seen) = accepting(CHANGED);
    let old = secret(&dir, "old", OLD, 0o600);
    let new = secret(&dir, "new", NEW, 0o600);
    for (args, input, expected) in [
        (vec!["password"], "", "--password-file"),
        (
            vec!["password", "--new-password-file", &new],
            "",
            "not a terminal",
        ),
        (
            vec!["--password-file", &old, "password"],
            "typed\n",
            "--new-password-file",
        ),
        (
            vec!["--json", "password", "--new-password-file", &new],
            "",
            "with --json",
        ),
        (
            vec!["--password-stdin", "password", "--new-password-stdin"],
            "x\n",
            "both read stdin",
        ),
    ] {
        let run = tpi(&dir, port, &args, input);
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{}", run.stderr);
    }
    assert!(paths(&seen).is_empty());
}

#[test]
fn no_argument_or_variable_takes_the_new_password() {
    let dir = scratch();
    let run = tpi(&dir, 1, &["password", "--new-password", "x"], "");
    assert_eq!(run.code, Some(2), "{}", run.stderr);
    let run = tpi(&dir, 1, &["password", "something"], "");
    assert_eq!(run.code, Some(2), "{}", run.stderr);
}

#[test]
fn each_refusal_says_what_happened() {
    let dir = scratch();
    for (answer, expected) in [
        (
            Some((
                "403 Forbidden",
                r#"{"response":[{"result":"the current password is wrong"}]}"#,
            )),
            "password: the current password is wrong. Nothing was changed.",
        ),
        (
            Some(("429 Too Many Requests\r\nretry-after: 37", "{}")),
            "try again in 37 seconds. Nothing was changed.",
        ),
        (Some(("404 Not Found", "")), "too old"),
        (Some(("200 OK", "<!doctype html>")), "too old"),
        (Some(("200 OK", "{}")), "MAY have been"),
        (Some(("500 Internal Server Error", "{}")), "MAY have been"),
        (
            Some(("502 Bad Gateway", "<html>bad gateway</html>")),
            "MAY have been",
        ),
        (
            Some(("504 Gateway Timeout", "<html>timeout</html>")),
            "MAY have been",
        ),
        (
            Some(("403 Forbidden", "<html>no</html>")),
            "403 Forbidden. Nothing was changed.",
        ),
        (
            Some(("401 Unauthorized", "login required")),
            "401 Unauthorized. Nothing was changed.",
        ),
        (None, "MAY have been changed"),
    ] {
        let (port, seen) = accepting(answer);
        let run = change(&dir, port, &[]);
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{}", run.stderr);
        if answer
            .is_some_and(|(status, _)| !status.starts_with("200") && !status.starts_with("404"))
        {
            assert!(!run.stderr.contains("too old"), "{}", run.stderr);
        }
        let posts = paths(&seen)
            .iter()
            .filter(|p| p.ends_with("/password"))
            .count();
        assert_eq!(posts, 1, "never sent again");
    }
}

#[test]
fn a_failure_before_the_change_sends_no_new_password() {
    let dir = scratch();
    for (login, card, expected) in [
        ("403 Forbidden", "{}", "nothing was changed"),
        // bmcd after 2.58.0 answers a wrong password with 401, not 403.
        ("401 Unauthorized", "{}", "nothing was changed"),
        (
            "429 Too Many Requests\r\nretry-after: 5",
            "{}",
            "in 5 seconds",
        ),
        ("200 OK", "<!doctype html>", "later release"),
    ] {
        let (port, seen) = board(login, card, CHANGED);
        let run = change(&dir, port, &[]);
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{}", run.stderr);
        assert!(!paths(&seen).iter().any(|p| p.ends_with("/password")));
    }
}
