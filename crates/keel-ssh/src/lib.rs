//! Interactive SSH sessions, independent of any UI.

pub mod authorized_keys;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod config;
#[cfg(target_os = "macos")]
mod mosh;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::mpsc;
pub use zeroize::Zeroizing;

/// Attaches to the same tmux session every time, creating it if needed.
const TMUX: &str = "tmux -u new-session -A -s keel";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// The largest piece of output in one event.
const EVENT_LIMIT: usize = 32 * 1024;

pub struct Target {
    pub address: String,
    pub port: u16,
    pub username: String,
    pub credential: Credential,
    /// The host key fingerprint seen before, if any.
    pub known_fingerprint: Option<String>,
    /// Keep the shell in tmux, so it survives a dropped connection.
    pub tmux: bool,
    /// Carry the session over mosh. macOS only.
    pub mosh: bool,
}

pub enum Credential {
    /// Do what `ssh` does: keyless login (Tailscale SSH), key files, then the agent.
    Auto {
        /// A private key held in the vault, tried before any file.
        own_key: Option<Zeroizing<String>>,
        identity_files: Vec<PathBuf>,
        use_agent: bool,
    },
    Password(Zeroizing<String>),
    Key {
        private_key: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unknown host key")]
    UnknownHost { fingerprint: String },
    #[error("the host key has changed")]
    HostKeyChanged { expected: String, actual: String },
    #[error("the server rejected the login")]
    AuthFailed,
    #[error("could not read the private key (check the passphrase)")]
    BadKey,
    #[error("the connection timed out")]
    Timeout,
    #[error("tmux is not installed on this host; install it or turn off \"Keep in tmux\"")]
    NoTmux,
    #[error("{0}")]
    Mosh(String),
    #[error("{0}")]
    Ssh(#[from] russh::Error),
}

#[derive(Debug)]
pub enum Event {
    Output(Vec<u8>),
    Closed { exit_code: Option<u32> },
}

enum Input {
    Data(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

/// Handle to a running shell. Dropping it closes the connection.
#[derive(Clone)]
pub struct Session {
    input: mpsc::Sender<Input>,
}

impl Session {
    /// Returns false once the session has ended.
    pub async fn write(&self, data: Vec<u8>) -> bool {
        self.input.send(Input::Data(data)).await.is_ok()
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> bool {
        self.input.send(Input::Resize { cols, rows }).await.is_ok()
    }

    pub async fn close(&self) {
        let _ = self.input.send(Input::Close).await;
    }
}

struct Verifier {
    known: Option<String>,
    rejected: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Verifier {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // Host certificates are not supported yet, so they are refused.
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        let actual = key.fingerprint(HashAlg::Sha256).to_string();
        if self.known.as_deref() == Some(actual.as_str()) {
            return Ok(true);
        }
        if let Ok(mut slot) = self.rejected.lock() {
            *slot = Some(actual);
        }
        Ok(false)
    }
}

/// Connects, logs in and starts a shell with a terminal of the given size.
pub async fn connect(target: Target, cols: u32, rows: u32) -> Result<(Session, mpsc::Receiver<Event>), Error> {
    tokio::time::timeout(CONNECT_TIMEOUT, open_shell(target, cols, rows))
        .await
        .map_err(|_| Error::Timeout)?
}

async fn open_shell(target: Target, cols: u32, rows: u32) -> Result<(Session, mpsc::Receiver<Event>), Error> {
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    let mosh_at = (target.address.clone(), target.port);
    let (tmux, mosh) = (target.tmux, target.mosh);
    let mut handle = log_in(target).await?;

    // Checked up front: otherwise the session just closes, with mosh saying nothing useful.
    if tmux && !succeeds(&mut handle, "command -v tmux").await? {
        return Err(Error::NoTmux);
    }
    let startup = tmux.then_some(TMUX);
    if mosh {
        #[cfg(target_os = "macos")]
        return mosh::open(&mut handle, (&mosh_at.0, mosh_at.1), startup, cols, rows).await;
        #[cfg(not(target_os = "macos"))]
        return Err(Error::Mosh("mosh is only supported on macOS".into()));
    }

    let channel = handle.channel_open_session().await?;
    channel
        .request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
        .await?;
    match startup {
        Some(command) => channel.exec(false, command).await?,
        None => channel.request_shell(false).await?,
    }
    let (mut reader, writer) = channel.split();

    let (input_tx, mut input_rx) = mpsc::channel::<Input>(256);
    // Unread events stop the reading below, which leaves russh's receive window
    // unreturned and so stops the server. Kept short to bound what is held.
    let (event_tx, event_rx) = mpsc::channel::<Event>(32);

    // Reading and writing run separately so a large paste cannot stall output.
    let writing = tokio::spawn(async move {
        while let Some(input) = input_rx.recv().await {
            let sent = match input {
                Input::Data(data) => writer.data_bytes(data).await,
                Input::Resize { cols, rows } => writer.window_change(cols, rows, 0, 0).await,
                Input::Close => break,
            };
            if sent.is_err() {
                break;
            }
        }
        let _ = writer.close().await;
    });

    tokio::spawn(async move {
        let mut exit_code = None;
        'reading: while let Some(message) = reader.wait().await {
            match message {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    // russh joins output that waited, up to its whole window.
                    for piece in data.chunks(EVENT_LIMIT) {
                        if event_tx.send(Event::Output(piece.to_vec())).await.is_err() {
                            break 'reading;
                        }
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        writing.abort();
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        let _ = event_tx.send(Event::Closed { exit_code }).await;
    });

    Ok((Session { input: input_tx }, event_rx))
}

/// Connects, checks the server's key and logs in.
async fn log_in(target: Target) -> Result<client::Handle<Verifier>, Error> {
    let mut config = client::Config::default();
    config.keepalive_interval = Some(Duration::from_secs(30));
    config.nodelay = true;
    let config = Arc::new(config);
    let rejected = Arc::new(Mutex::new(None));
    let verifier = Verifier {
        known: target.known_fingerprint.clone(),
        rejected: rejected.clone(),
    };

    let connected = client::connect(config, (target.address.as_str(), target.port), verifier).await;
    let mut handle = match connected {
        Ok(handle) => handle,
        Err(error) => {
            let seen = rejected.lock().ok().and_then(|mut slot| slot.take());
            return Err(match (seen, target.known_fingerprint) {
                (Some(actual), Some(expected)) => Error::HostKeyChanged { expected, actual },
                (Some(fingerprint), None) => Error::UnknownHost { fingerprint },
                (None, _) => error.into(),
            });
        }
    };

    if !authenticate(&mut handle, target.username, target.credential).await? {
        return Err(Error::AuthFailed);
    }

    Ok(handle)
}

/// A signed-in connection for one command, without a terminal.
pub struct Login(client::Handle<Verifier>);

pub async fn login(target: Target) -> Result<Login, Error> {
    let handle = tokio::time::timeout(CONNECT_TIMEOUT, log_in(target))
        .await
        .map_err(|_| Error::Timeout)??;
    Ok(Login(handle))
}

impl Login {
    /// Runs `command` and returns its exit status.
    pub async fn run(mut self, command: &str) -> Result<u32, Error> {
        tokio::time::timeout(CONNECT_TIMEOUT, exit_status(&mut self.0, command))
            .await
            .map_err(|_| Error::Timeout)?
    }
}

/// Runs a command without a terminal and reports whether it exited with zero.
async fn succeeds(handle: &mut client::Handle<Verifier>, command: &str) -> Result<bool, Error> {
    Ok(exit_status(handle, command).await? == 0)
}

async fn exit_status(handle: &mut client::Handle<Verifier>, command: &str) -> Result<u32, Error> {
    let mut channel = handle.channel_open_session().await?;
    channel.exec(true, command).await?;
    // A command killed before reporting has not succeeded.
    let mut status = u32::MAX;
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::ExitStatus { exit_status } => status = exit_status,
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok(status)
}

async fn authenticate(
    handle: &mut client::Handle<Verifier>,
    user: String,
    credential: Credential,
) -> Result<bool, Error> {
    let result = match credential {
        Credential::Password(password) => handle.authenticate_password(user, password.as_str()).await?,
        Credential::Key {
            private_key,
            passphrase,
        } => {
            let passphrase = passphrase.as_ref().map(|p| p.as_str());
            let key = decode_secret_key(&private_key, passphrase).map_err(|_| Error::BadKey)?;
            return with_key(handle, &user, key).await;
        }
        Credential::Auto {
            own_key,
            identity_files,
            use_agent,
        } => {
            if handle.authenticate_none(user.clone()).await?.success() {
                return Ok(true);
            }
            for file in identity_files {
                // Missing and passphrase-protected files are skipped; the agent may hold them.
                let Ok(text) = std::fs::read_to_string(file).map(Zeroizing::new) else {
                    continue;
                };
                let Ok(key) = decode_secret_key(&text, None) else {
                    continue;
                };
                if with_key(handle, &user, key).await? {
                    return Ok(true);
                }
            }
            // After the files, so as not to use up a try a working one needed,
            // and before the agent, which may hold more keys than a server allows.
            if let Some(key) = own_key.and_then(|text| decode_secret_key(&text, None).ok())
                && with_key(handle, &user, key).await?
            {
                return Ok(true);
            }
            return Ok(use_agent && with_agent(handle, &user).await?);
        }
    };
    Ok(result.success())
}

async fn with_key(handle: &mut client::Handle<Verifier>, user: &str, key: PrivateKey) -> Result<bool, Error> {
    let hash = handle.best_supported_rsa_hash().await?.flatten();
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
    Ok(handle.authenticate_publickey(user, key).await?.success())
}

type Agent = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

async fn agent() -> Option<Agent> {
    #[cfg(unix)]
    return AgentClient::connect_env().await.ok().map(AgentClient::dynamic);
    #[cfg(windows)]
    return AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
        .await
        .ok()
        .map(AgentClient::dynamic);
}

/// Tries the keys held by the SSH agent. Agent trouble just means no login this way.
async fn with_agent(handle: &mut client::Handle<Verifier>, user: &str) -> Result<bool, Error> {
    let Some(mut agent) = agent().await else {
        return Ok(false);
    };
    let Ok(identities) = agent.request_identities().await else {
        return Ok(false);
    };
    for identity in identities {
        let AgentIdentity::PublicKey { key, .. } = identity else {
            continue;
        };
        let hash = if key.algorithm().is_rsa() {
            handle.best_supported_rsa_hash().await?.flatten()
        } else {
            None
        };
        match handle.authenticate_publickey_with(user, key, hash, &mut agent).await {
            Ok(result) if result.success() => return Ok(true),
            Ok(_) => {}
            Err(_) => return Ok(false),
        }
    }
    Ok(false)
}

pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

pub fn generate_key(comment: &str) -> Result<KeyPair, Error> {
    let mut key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).map_err(|_| Error::BadKey)?;
    key.set_comment(comment);
    Ok(KeyPair {
        private_key: key.to_openssh(LineEnding::LF).map_err(|_| Error::BadKey)?.to_string(),
        public_key: key.public_key().to_openssh().map_err(|_| Error::BadKey)?,
    })
}

/// The fingerprint of an OpenSSH public key line, as servers report it.
pub fn fingerprint_of(public_key: &str) -> Option<String> {
    let body = public_key.split_whitespace().nth(1)?;
    let key = russh::keys::parse_public_key_base64(body).ok()?;
    Some(key.fingerprint(HashAlg::Sha256).to_string())
}

/// Checks that a pasted private key can be used and returns its public half.
pub fn public_key_of(private_key: &str, passphrase: Option<&str>) -> Result<String, Error> {
    decode_secret_key(private_key, passphrase)
        .map_err(|_| Error::BadKey)?
        .public_key()
        .to_openssh()
        .map_err(|_| Error::BadKey)
}
