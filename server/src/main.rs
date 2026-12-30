use std::net::SocketAddr;
use std::process::ExitCode;

use keel_server::{Oidc, Store, router, serve};

const USAGE: &str = "usage:
  keel-server serve <address:port>   run the server (bind to a private address)
  keel-server add-user <name>        create an account and print its token once
  keel-server remove-user <name>     end an account's access, keeping its data
  keel-server activity <name>        print an account's connection log
  keel-server accounts               list accounts that signed in through OIDC

The data directory is $KEEL_SERVER_DATA, or /var/lib/keel-server.
To allow sign-in through an OIDC provider, set KEEL_OIDC_ISSUER and
KEEL_OIDC_CLIENT_ID; KEEL_OIDC_GROUP limits it to one group.
KEEL_OIDC_REQUIRE_VERIFIED_EMAIL=true allows sharing only with a verified email.";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::var_os("KEEL_SERVER_DATA").unwrap_or_else(|| "/var/lib/keel-server".into());
    match args {
        ["serve", listen] => {
            let listen: SocketAddr = listen.parse()?;
            let oidc = oidc()?;
            let app = router(Store::new(dir)?, oidc);
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let stop = stop_signal()?;
            println!("listening on {}", listener.local_addr()?);
            serve(listener, app, stop).await;
        }
        ["add-user", name] => {
            let token = Store::new(dir)?.add_user(name)?;
            println!("Token for {name} (shown once):\n{token}");
        }
        ["remove-user", name] => Store::new(dir)?.remove_user(name)?,
        ["activity", name] => print!("{}", Store::new(dir)?.activity(name)?),
        ["accounts"] => {
            for (id, name) in Store::new(dir)?.accounts()? {
                println!("{id}  {name}");
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// Resolves on ctrl-c, or on SIGTERM as sent by Docker and systemd. Listening
/// starts now, not when first awaited.
fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    })
}

fn oidc() -> Result<Option<Oidc>, String> {
    let set = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
    // A mistyped value must not quietly leave the check off.
    let verified = match set("KEEL_OIDC_REQUIRE_VERIFIED_EMAIL").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err("KEEL_OIDC_REQUIRE_VERIFIED_EMAIL must be true or false".into()),
    };
    match (set("KEEL_OIDC_ISSUER"), set("KEEL_OIDC_CLIENT_ID")) {
        (Some(issuer), Some(client_id)) => {
            let oidc = Oidc::new(issuer, client_id, set("KEEL_OIDC_GROUP"))?;
            Ok(Some(oidc.require_verified_email(verified)))
        }
        (None, None) => Ok(None),
        _ => Err("set both KEEL_OIDC_ISSUER and KEEL_OIDC_CLIENT_ID, or neither".into()),
    }
}
