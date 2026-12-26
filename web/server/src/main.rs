use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let var = |key: &str, default: &str| std::env::var(key).unwrap_or_else(|_| default.into());
    let listen: SocketAddr = var("TOSH_SITE_LISTEN", "127.0.0.1:8080").parse()?;
    let site = PathBuf::from(var("TOSH_SITE_DIR", "web/site"));
    let releases = PathBuf::from(var("TOSH_RELEASE_DIR", "web/releases"));
    let app = tosh_site::router(&site, &releases);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let stop = stop_signal()?;
    println!("listening on {}", listener.local_addr()?);
    axum::serve(listener, app).with_graceful_shutdown(stop).await?;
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
