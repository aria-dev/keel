//! The real program stops when asked to.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn sigterm_stops_it() {
    let mut server = Command::new(env!("CARGO_BIN_EXE_tosh-site"))
        .env("TOSH_SITE_LISTEN", "127.0.0.1:0")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(server.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert!(line.starts_with("listening on "), "{line}");

    let kill = Command::new("kill").args(["-TERM", &server.id().to_string()]).status();
    assert!(kill.unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = server.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            server.kill().unwrap();
            panic!("still running after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // Stopped by itself, not by the signal's default action.
    assert!(status.success(), "{status}");
}
