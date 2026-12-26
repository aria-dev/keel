use std::sync::Arc;

use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::net::TcpListener;
use tosh_ssh::{Credential, Error, Event, Target, connect, generate_key, public_key_of};

/// A server that accepts one password and echoes whatever it receives.
struct Echo;

impl server::Handler for Echo {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "right" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())?;
        Ok(())
    }
}

async fn serve() -> u16 {
    let host_key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let mut config = server::Config::default();
    config.keys.push(host_key);
    config.auth_rejection_time = std::time::Duration::from_millis(10);
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(config, stream, Echo).await {
                    let _ = running.await;
                }
            });
        }
    });
    port
}

fn target(port: u16, password: &str, fingerprint: Option<String>) -> Target {
    Target {
        address: "127.0.0.1".into(),
        port,
        username: "me".into(),
        credential: Credential::Password(password.to_string().into()),
        known_fingerprint: fingerprint,
        tmux: false,
        mosh: false,
    }
}

#[tokio::test]
async fn host_keys_are_verified_and_the_shell_streams_data() {
    let port = serve().await;

    let fingerprint = match connect(target(port, "right", None), 80, 24).await {
        Err(Error::UnknownHost { fingerprint }) => fingerprint,
        _ => panic!("an unseen host must not be trusted silently"),
    };
    assert!(matches!(
        connect(target(port, "right", Some("SHA256:other".into())), 80, 24).await,
        Err(Error::HostKeyChanged { .. })
    ));
    assert!(matches!(
        connect(target(port, "wrong", Some(fingerprint.clone())), 80, 24).await,
        Err(Error::AuthFailed)
    ));

    let (session, mut events) = connect(target(port, "right", Some(fingerprint)), 80, 24).await.unwrap();
    assert!(session.write(b"hello".to_vec()).await);
    match events.recv().await {
        Some(Event::Output(data)) => assert_eq!(data, b"hello"),
        other => panic!("unexpected event: {other:?}"),
    }
    session.close().await;
}

#[test]
fn generated_keys_can_be_read_back() {
    let pair = generate_key("test").unwrap();
    assert_eq!(public_key_of(&pair.private_key, None).unwrap(), pair.public_key);
    assert!(public_key_of("not a key", None).is_err());
}
