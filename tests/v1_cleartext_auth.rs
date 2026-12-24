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

//! `-a v1` warns on stderr only after the operator sets `--allow-cleartext-auth`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CLEARTEXT_WARNING: &str = "warning: -a v1 sends the username and password over plain HTTP";

struct Board {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

struct Run {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

fn board() -> Board {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { break };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            if handle_one(&mut stream, &log).is_err() {
                continue;
            }
        }
    });
    Board { port, seen }
}

fn handle_one(stream: &mut std::net::TcpStream, log: &Mutex<Vec<String>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut length = 0usize;
    let mut authorized = false;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            return Ok(());
        }
        if header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("authorization") && !value.trim().is_empty() {
                authorized = true;
            }
        }
    }
    let mut body = vec![0u8; length];
    if length > 0 {
        reader.read_exact(&mut body)?;
    }
    let line = line.trim().to_owned();
    // The localhost build sends the first request with no bearer. A 401 is
    // what makes that build attempt the login this test is about.
    let (status, resp) = if line.contains("/authenticate") {
        ("200 OK", r#"{"id":"token"}"#)
    } else if !authorized {
        ("401 Unauthorized", "login required")
    } else {
        ("200 OK", r#"{"response":[{"result":"ok"}]}"#)
    };
    log.lock().unwrap().push(line);
    write!(
        stream,
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp}",
        resp.len()
    )?;
    stream.flush()?;
    Ok(())
}

fn run_tpi(port: u16, allow_cleartext: bool) -> Run {
    let port = port.to_string();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tpi"));
    cmd.arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(&port)
        .arg("-a")
        .arg("v1")
        .arg("--user")
        .arg("root")
        .arg("--password-stdin")
        .arg("--json");
    if allow_cleartext {
        cmd.arg("--allow-cleartext-auth");
    }
    cmd.arg("info");
    // The flag under test is the argv, not whatever the developer exported.
    for key in [
        "TPI_ALLOW_CLEARTEXT_AUTH",
        "TPI_HOSTNAME",
        "TPI_PORT",
        "TPI_USERNAME",
        "TPI_PASSWORD",
        "TPI_PIN",
        "TPI_INSECURE",
        "TPI_OUTPUT_JSON",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("NO_PROXY", "*");
    cmd.env("no_proxy", "*");
    finish(cmd)
}

fn finish(mut cmd: Command) -> Run {
    // The password goes through stdin: `--password` and TPI_PASSWORD print a
    // warning of their own, and stderr is what this test compares.
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn tpi");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(b"secret\n").expect("write the password");
    drop(stdin);
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stdout.read_to_end(&mut buf).expect("read stdout");
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stderr.read_to_end(&mut buf).expect("read stderr");
        buf
    });
    let limit = Duration::from_secs(15);
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                let stdout = stdout_handle.join().unwrap_or_else(|_| Vec::new());
                let stderr = stderr_handle.join().unwrap_or_else(|_| Vec::new());
                panic!(
                    "tpi did not exit within {limit:?}\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(err) => panic!("wait for tpi: {err}"),
        }
    };
    let stdout =
        String::from_utf8(stdout_handle.join().expect("stdout thread")).expect("stdout is utf-8");
    let stderr =
        String::from_utf8(stderr_handle.join().expect("stderr thread")).expect("stderr is utf-8");
    Run {
        status,
        stdout,
        stderr,
    }
}

#[test]
fn the_cleartext_warning_is_printed_only_when_the_operator_opts_in() {
    let refused_board = board();
    let refused = run_tpi(refused_board.port, false);
    assert!(
        !refused.status.success(),
        "a v1 login without the flag must fail\nstdout: {}\nstderr: {}",
        refused.stdout,
        refused.stderr
    );
    assert!(
        refused.stderr.contains("--allow-cleartext-auth"),
        "the refusal has to name the flag:\n{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("plain HTTP"),
        "the refusal has to say why:\n{}",
        refused.stderr
    );
    assert!(
        !refused.stderr.contains(CLEARTEXT_WARNING),
        "no cleartext warning without the flag:\n{}",
        refused.stderr
    );
    let refused_calls = refused_board.seen.lock().unwrap().clone();
    assert!(
        refused_calls
            .iter()
            .all(|line| !line.contains("/authenticate")),
        "refusing must return before POST /authenticate, saw {refused_calls:?}\nstderr: {}",
        refused.stderr
    );

    let allowed_board = board();
    let allowed = run_tpi(allowed_board.port, true);
    assert!(
        allowed.status.success(),
        "an opted-in v1 login should complete\nstdout: {}\nstderr: {}",
        allowed.stdout,
        allowed.stderr
    );
    assert_eq!(
        allowed.stderr.trim_end(),
        CLEARTEXT_WARNING,
        "stderr must be the cleartext warning and nothing else"
    );
    let allowed_calls = allowed_board.seen.lock().unwrap().clone();
    assert!(
        allowed_calls
            .iter()
            .any(|line| line.contains("/authenticate")),
        "the warning is printed on a login that does post, saw {allowed_calls:?}"
    );
}
