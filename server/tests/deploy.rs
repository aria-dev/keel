//! The part of deploy.sh that runs on the host, with its commands stood in for.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

#[test]
fn redeploying_replaces_only_the_listen_line() {
    let script = include_str!("../deploy.sh");
    let remote = script.split_once("<<'REMOTE'\n").unwrap().1;
    let remote = remote.split_once("\nREMOTE").unwrap().0;

    let dir = std::env::temp_dir().join(format!("keel-deploy-{}", std::process::id()));
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    // `sudo` runs only what touches the settings file, which is redirected here.
    for (name, body) in [
        ("sudo", r#"case $1 in test | sed | tee) exec "$@" ;; esac"#),
        ("tailscale", "echo 100.64.0.1"),
        ("id", ""),
        ("sleep", ""),
        ("systemctl", ""),
    ] {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let env_file = dir.join("keel-server.env");
    let deploy = || {
        let stage = dir.join("stage");
        fs::create_dir_all(&stage).unwrap();
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let mut shell = Command::new("/bin/sh")
            .env("PATH", path)
            .env("STAGE", stage)
            .env("KEEL_ENV_FILE", &env_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        shell.stdin.take().unwrap().write_all(remote.as_bytes()).unwrap();
        assert!(shell.wait().unwrap().success());
        fs::read_to_string(&env_file).unwrap()
    };

    assert_eq!(deploy(), "LISTEN=100.64.0.1:8787\n");
    fs::write(
        &env_file,
        "LISTEN=old:1\nKEEL_OIDC_ISSUER=https://id.example\nKEEL_OIDC_CLIENT_ID=keel\n",
    )
    .unwrap();
    assert_eq!(
        deploy(),
        "LISTEN=100.64.0.1:8787\nKEEL_OIDC_ISSUER=https://id.example\nKEEL_OIDC_CLIENT_ID=keel\n"
    );
    fs::remove_dir_all(dir).unwrap();
}
