//! Mosh, using the installed `mosh-client`. Keel logs in over SSH itself, so
//! vault keys, host key checks and group settings apply, then starts
//! `mosh-server` and hands the UDP session to the client in a local terminal.

use std::io::{Read, Write};
use std::path::PathBuf;

use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use russh::ChannelMsg;
use russh::client::Handle;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::{Error, Event, Input, Session, Verifier};

const INSTALL_DIRS: [&str; 3] = ["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"];

/// An app started from Finder has a minimal `PATH`, so look in the usual places.
fn client_path() -> Result<PathBuf, Error> {
    let from_path = std::env::var_os("PATH");
    let from_path = from_path.iter().flat_map(std::env::split_paths);
    INSTALL_DIRS
        .iter()
        .map(PathBuf::from)
        .chain(from_path)
        .map(|dir| dir.join("mosh-client"))
        .find(|path| path.is_file())
        .ok_or_else(|| Error::Mosh("mosh is not installed on this Mac (brew install mosh)".into()))
}

/// Reads the port and session key that `mosh-server` prints.
fn parse_connect(output: &str) -> Option<(u16, Zeroizing<String>)> {
    let line = output.lines().find_map(|l| l.trim().strip_prefix("MOSH CONNECT "))?;
    let (port, key) = line.split_once(' ')?;
    Some((port.parse().ok()?, Zeroizing::new(key.trim().to_string())))
}

async fn start_server(handle: &mut Handle<Verifier>, command: Option<&str>) -> Result<(u16, Zeroizing<String>), Error> {
    let mut remote = String::from("mosh-server new -s -c 256 -l LANG=C.UTF-8");
    if let Some(command) = command {
        remote.push_str(" -- ");
        remote.push_str(command);
    }
    let mut channel = handle.channel_open_session().await?;
    channel.exec(true, remote).await?;
    // Holds the session key.
    let mut output = Zeroizing::new(Vec::new());
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => output.extend_from_slice(&data),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let output = String::from_utf8_lossy(&output);
    parse_connect(&output).ok_or_else(|| {
        // mosh-server explains a locale problem in several lines; the last is not useful.
        let lines = || output.lines().map(str::trim).filter(|l| !l.is_empty());
        let reason = lines().find(|l| l.contains("UTF-8")).or_else(|| lines().next_back());
        Error::Mosh(format!(
            "could not start mosh-server on the host: {}",
            reason.unwrap_or("no output")
        ))
    })
}

pub(crate) async fn open(
    handle: &mut Handle<Verifier>,
    address: (&str, u16),
    command: Option<&str>,
    cols: u32,
    rows: u32,
) -> Result<(Session, mpsc::Receiver<Event>), Error> {
    let client = client_path()?;
    let (port, key) = start_server(handle, command).await?;
    // mosh-client takes a numeric address only.
    let mut found: Vec<_> = tokio::net::lookup_host(address)
        .await
        .map_err(|e| Error::Mosh(e.to_string()))?
        .collect();
    found.sort_by_key(|a| a.is_ipv6());
    let ip = found
        .first()
        .ok_or_else(|| Error::Mosh("the host name did not resolve".into()))?
        .ip();

    let mut builder = CommandBuilder::new(client);
    builder.args([ip.to_string(), port.to_string()]);
    builder.env("MOSH_KEY", key.as_str());
    builder.env("TERM", "xterm-256color");
    builder.env("LC_ALL", "en_US.UTF-8");
    run(builder, cols, rows)
}

fn size(cols: u32, rows: u32) -> PtySize {
    let clamp = |n: u32| u16::try_from(n).unwrap_or(u16::MAX).max(1);
    PtySize {
        rows: clamp(rows),
        cols: clamp(cols),
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// Runs a program in a local pseudo-terminal behind the same interface as an SSH shell.
fn run(command: CommandBuilder, cols: u32, rows: u32) -> Result<(Session, mpsc::Receiver<Event>), Error> {
    let failed = |e: &dyn std::fmt::Display| Error::Mosh(e.to_string());
    let pair = native_pty_system().openpty(size(cols, rows)).map_err(|e| failed(&e))?;
    let mut child = pair.slave.spawn_command(command).map_err(|e| failed(&e))?;
    // Keeping our copy of the slave open would stop the reader from seeing the end.
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().map_err(|e| failed(&e))?;
    let mut writer = pair.master.take_writer().map_err(|e| failed(&e))?;
    let mut killer = child.clone_killer();
    let master = pair.master;

    let (input_tx, mut input_rx) = mpsc::channel::<Input>(256);
    let (event_tx, event_rx) = mpsc::channel::<Event>(256);

    std::thread::spawn(move || {
        while let Some(input) = input_rx.blocking_recv() {
            let sent = match input {
                Input::Data(data) => writer.write_all(&data).is_ok(),
                Input::Resize { cols, rows } => master.resize(size(cols, rows)).is_ok(),
                Input::Close => false,
            };
            if !sent {
                break;
            }
        }
        // Fails harmlessly if the client has already exited.
        let _ = killer.kill();
    });

    std::thread::spawn(move || {
        let mut buffer = [0u8; 8192];
        while let Ok(read @ 1..) = reader.read(&mut buffer) {
            if event_tx.blocking_send(Event::Output(buffer[..read].to_vec())).is_err() {
                break;
            }
        }
        let exit_code = child.wait().ok().map(|status| status.exit_code());
        let _ = event_tx.blocking_send(Event::Closed { exit_code });
    });

    Ok((Session { input: input_tx }, event_rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_server_greeting() {
        let output = "\r\n\r\nMOSH CONNECT 60001 4NeCCgvZFe2RnPgrcU1PQw\n\nmosh-server (mosh 1.4.0)\n";
        assert_eq!(
            parse_connect(output),
            Some((60001, Zeroizing::new("4NeCCgvZFe2RnPgrcU1PQw".into())))
        );
        assert_eq!(parse_connect("sh: mosh-server: not found"), None);
    }

    /// Unread output must hold up the program, and all of it still arrive.
    #[tokio::test]
    async fn unread_output_stops_the_program() {
        const BYTES: usize = 16 * 1024 * 1024;
        let done = std::env::temp_dir().join(format!("keel-pty-{}", std::process::id()));
        let mut command = CommandBuilder::new("/bin/sh");
        command.args([
            "-c",
            "stty raw; head -c \"$1\" /dev/zero; touch \"$2\"",
            "sh",
            &BYTES.to_string(),
        ]);
        command.arg(&done);
        let (_session, mut events) = run(command, 80, 24).unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(!done.exists(), "the program ran ahead of the reader");
        let mut received = 0;
        while let Some(event) = events.recv().await {
            match event {
                Event::Output(data) => received += data.len(),
                Event::Closed { .. } => break,
            }
        }
        assert_eq!(received, BYTES);
        std::fs::remove_file(done).unwrap();
    }
}
