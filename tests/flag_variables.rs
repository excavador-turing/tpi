//! The README and the upgrade notes say `TPI_INSECURE=1` and
//! `TPI_ALLOW_CLEARTEXT_AUTH=1`, and `TPI_OUTPUT_JSON=1` is what a user would
//! try. clap's default for a flag takes only `true` and `false`, and then
//! refuses every command while `1` is exported.

use std::process::{Command, Stdio};

fn stderr_with(variable: &str, value: &str) -> String {
    // Nothing listens on port 1: a run that gets past the arguments fails
    // there. The credentials keep it from asking for any.
    let output = Command::new(env!("CARGO_BIN_EXE_tpi"))
        .args(["--host", "127.0.0.1", "--port", "1"])
        .args(["--user", "root", "--password", "secret", "info"])
        .env_remove("TPI_INSECURE")
        .env_remove("TPI_ALLOW_CLEARTEXT_AUTH")
        .env_remove("TPI_OUTPUT_JSON")
        .env("NO_PROXY", "*")
        .env(variable, value)
        .stdin(Stdio::null())
        .output()
        .expect("run tpi");
    assert!(!output.status.success());
    String::from_utf8(output.stderr).expect("stderr is utf-8")
}

#[test]
fn a_flag_variable_accepts_one() {
    for variable in [
        "TPI_INSECURE",
        "TPI_ALLOW_CLEARTEXT_AUTH",
        "TPI_OUTPUT_JSON",
    ] {
        for value in ["1", "0", "true", "false"] {
            let stderr = stderr_with(variable, value);
            assert!(
                stderr.contains("error sending request"),
                "{variable}={value} has to reach the connection:\n{stderr}"
            );
        }
        let stderr = stderr_with(variable, "maybe");
        assert!(
            stderr.contains("invalid value"),
            "{variable}=maybe is neither yes nor no:\n{stderr}"
        );
    }
}

#[test]
fn insecure_set_to_zero_is_off() {
    let warning = "--insecure skips certificate verification";
    assert!(stderr_with("TPI_INSECURE", "1").contains(warning));
    assert!(!stderr_with("TPI_INSECURE", "0").contains(warning));
}
