//! The running server: what its answers carry, who waits for whom, and how it stops.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use keel_server::{Oidc, Store, router};

#[test]
fn answers_are_private_small_requests_stay_small_and_sigterm_stops_it() {
    let dir = std::env::temp_dir().join(format!("keel-serve-{}", std::process::id()));
    let token = Store::new(&dir).unwrap().add_user("device").unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_keel-server"))
        .args(["serve", "127.0.0.1:0"])
        .env("KEEL_SERVER_DATA", &dir)
        .env_remove("KEEL_OIDC_ISSUER")
        .env_remove("KEEL_OIDC_CLIENT_ID")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = format!("http://{}", line.trim().strip_prefix("listening on ").unwrap());

    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let health = agent.get(format!("{url}/v1/health")).call().unwrap();
    assert_eq!(health.headers()["cache-control"], "no-store");
    assert_eq!(health.headers()["x-content-type-options"], "nosniff");

    let bearer = format!("Bearer {token}");
    let post = |method: &str, body: String| {
        let request = ureq::http::Request::builder()
            .method(method)
            .uri(format!(
                "{url}/v1/{}",
                if method == "PUT" { "vault" } else { "activity" }
            ))
            .header("authorization", &bearer)
            .header("content-type", "application/json")
            .body(body)
            .unwrap();
        agent.run(request).unwrap().status().as_u16()
    };
    // Vaults may be large; other requests may not.
    let large = "x".repeat(20_000);
    assert_eq!(post("PUT", format!(r#"{{"base":0,"vault":"{large}"}}"#)), 200);
    let activity = format!(r#"{{"at":0,"host":"{large}","address":"","username":"","device":""}}"#);
    assert_eq!(post("POST", activity), 413);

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
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sign_ins_stuck_on_the_provider_do_not_hold_up_others() {
    // Accepts connections and never answers.
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", provider.local_addr().unwrap());
    let (asked, was_asked) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for connection in provider.incoming() {
            let _ = asked.send(connection);
        }
    });

    let dir = std::env::temp_dir().join(format!("keel-stuck-{}", std::process::id()));
    let store = Store::new(&dir).unwrap();
    let token = store.add_user("device").unwrap();
    let oidc = Oidc::new(issuer, "keel".into(), None).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let url = format!("http://{}/v1/vault", listener.local_addr().unwrap());
    runtime.spawn(async move { axum::serve(listener, router(store, Some(oidc))).await.unwrap() });

    let get = |token: String, patience: u64| {
        let url = url.clone();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(patience)))
            .build()
            .into();
        move || agent.get(url).header("authorization", format!("Bearer {token}")).call()
    };
    // A sign-in token naming a key the server does not have: {"alg":"RS256","kid":"x"}.
    let unknown = "eyJhbGciOiJSUzI1NiIsImtpZCI6IngifQ.e30.AA";
    // More of them than there are turns. They must not give up before the
    // request below does, or their leaving would free the turns.
    for _ in 0..8 {
        std::thread::spawn(get(unknown.into(), 30));
    }
    let stuck = was_asked.recv_timeout(Duration::from_secs(5)).unwrap();
    // Let the rest arrive and queue.
    std::thread::sleep(Duration::from_millis(500));

    assert_eq!(get(token, 3)().unwrap().status().as_u16(), 200);
    drop(stuck);
    std::fs::remove_dir_all(dir).unwrap();
}
