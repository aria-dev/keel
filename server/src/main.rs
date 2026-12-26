use std::net::SocketAddr;
use std::process::ExitCode;

use tosh_server::{Oidc, Store, router};

const USAGE: &str = "usage:
  tosh-server serve <address:port>   run the server (bind to a private address)
  tosh-server add-user <name>        create an account and print its token once
  tosh-server remove-user <name>     end an account's access, keeping its data
  tosh-server activity <name>        print an account's connection log
  tosh-server accounts               list accounts that signed in through OIDC

The data directory is $TOSH_SERVER_DATA, or /var/lib/tosh-server.
To allow sign-in through an OIDC provider, set TOSH_OIDC_ISSUER and
TOSH_OIDC_CLIENT_ID; TOSH_OIDC_GROUP limits it to one group.";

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
    let dir = std::env::var_os("TOSH_SERVER_DATA").unwrap_or_else(|| "/var/lib/tosh-server".into());
    match args {
        ["serve", listen] => {
            let listen: SocketAddr = listen.parse()?;
            let oidc = oidc()?;
            let app = router(Store::new(dir)?, oidc);
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let stop = stop_signal()?;
            println!("listening on {}", listener.local_addr()?);
            axum::serve(listener, app).with_graceful_shutdown(stop).await?;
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
    match (set("TOSH_OIDC_ISSUER"), set("TOSH_OIDC_CLIENT_ID")) {
        (Some(issuer), Some(client_id)) => Oidc::new(issuer, client_id, set("TOSH_OIDC_GROUP")).map(Some),
        (None, None) => Ok(None),
        _ => Err("set both TOSH_OIDC_ISSUER and TOSH_OIDC_CLIENT_ID, or neither".into()),
    }
}
