//! An exported `TPI_PASSWORD` next to `--password-file` or `--password-stdin`.

use std::io::Write;
use std::process::{Command, Output, Stdio};

/// Nothing listens on port 1: a run that gets past the arguments fails there.
fn tpi(args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tpi"))
        .args(["--host", "127.0.0.1", "--port", "1", "--user", "root"])
        .args(args)
        .arg("info")
        .env("NO_PROXY", "*")
        .env("TPI_PASSWORD", "from-the-variable")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run tpi");
    // Refused arguments end the process before it reads this.
    let _ = child.stdin.take().unwrap().write_all(b"secret\n");
    child.wait_with_output().expect("wait for tpi")
}

#[test]
fn what_is_typed_wins_over_the_variable() {
    let output = tpi(&["--password-stdin"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("error sending request"), "{stderr}");
    assert!(
        !stderr.contains("TPI_PASSWORD"),
        "the variable is not used, so it does not warn: {stderr}"
    );

    let missing = tpi(&["--password-file", "/nonexistent/tpi-password"]);
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("cannot open /nonexistent/tpi-password"),
        "the file is the source: {stderr}"
    );
}

#[test]
fn two_typed_sources_are_still_refused() {
    for args in [
        &["--password", "a", "--password-stdin"][..],
        &["--password", "a", "--password-file", "b"][..],
        &["--password-stdin", "--password-file", "b"][..],
    ] {
        let output = tpi(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains("cannot be used with"), "{stderr}");
    }
}

#[test]
fn the_variable_alone_still_works_and_warns() {
    let output = tpi(&[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning: --password and TPI_PASSWORD"),
        "{stderr}"
    );
    assert!(stderr.contains("error sending request"), "{stderr}");
}
