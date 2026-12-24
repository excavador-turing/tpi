//! `tpi ... | head -1`: the reader of stdout can go before `tpi` is done.

use std::process::{Command, Stdio};

#[test]
fn a_closed_stdout_is_not_a_panic() {
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_tpi"))
        .args(["-g", "bash"])
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .expect("run tpi");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(output.status.code(), Some(141));
}
