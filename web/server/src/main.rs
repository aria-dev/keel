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
    println!("listening on {listen}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            // Without a handler the default action still stops the process.
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
