use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

async fn call(app: &axum::Router, method: &str, uri: &str) -> (StatusCode, String) {
    let request = Request::builder().method(method).uri(uri).body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn only_an_unaltered_link_downloads_the_published_file() {
    let dir = std::env::temp_dir().join(format!("tosh-site-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("site")).unwrap();
    std::fs::write(dir.join("site/index.html"), "home").unwrap();
    std::fs::write(dir.join("other.dmg"), "private").unwrap();
    let app = tosh_site::router(&dir.join("site"), &dir.join("releases"));

    assert_eq!(call(&app, "GET", "/").await, (StatusCode::OK, "home".into()));
    assert!(call(&app, "GET", "/api/release").await.1.contains("\"available\":false"));
    assert_eq!(call(&app, "POST", "/api/download-link").await.0, StatusCode::NOT_FOUND);

    std::fs::create_dir_all(dir.join("releases")).unwrap();
    std::fs::write(dir.join("releases/Tosh.dmg"), "the app").unwrap();
    std::fs::write(dir.join("releases/release.json"), r#"{"version":"1.0","file":"Tosh.dmg"}"#).unwrap();
    let info = call(&app, "GET", "/api/release").await.1;
    assert!(info.contains("\"size\":7") && info.contains("\"available\":true"));

    let body = call(&app, "POST", "/api/download-link").await.1;
    let url = body.split("\"url\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    assert_eq!(call(&app, "GET", &url).await, (StatusCode::OK, "the app".into()));

    // Neither the expiry nor the file name can be changed.
    let later = url.replace("expires=", "expires=9");
    assert_eq!(call(&app, "GET", &later).await.0, StatusCode::FORBIDDEN);
    let other = url.replace("Tosh.dmg", "release.json");
    assert_eq!(call(&app, "GET", &other).await.0, StatusCode::FORBIDDEN);
    // Windows has a manifest of its own, and does not disturb the Mac's.
    let windows = "/api/release?platform=windows";
    assert!(call(&app, "GET", windows).await.1.contains("\"available\":false"));
    std::fs::write(dir.join("releases/setup.exe"), "windows app").unwrap();
    let manifest = r#"{"version":"1.0","file":"setup.exe"}"#;
    std::fs::write(dir.join("releases/release-windows.json"), manifest).unwrap();
    assert!(call(&app, "GET", windows).await.1.contains("\"size\":11"));
    let body = call(&app, "POST", "/api/download-link?platform=windows").await.1;
    let url = body.split("\"url\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    assert_eq!(call(&app, "GET", &url).await, (StatusCode::OK, "windows app".into()));
    assert!(call(&app, "GET", "/api/release").await.1.contains("\"size\":7"));
    assert_eq!(call(&app, "GET", "/api/release?platform=linux").await.0, StatusCode::BAD_REQUEST);

    // Nothing outside the site folder is served as a page.
    assert_ne!(call(&app, "GET", "/%2e%2e/other.dmg").await.1, "private");

    std::fs::remove_dir_all(dir).unwrap();
}
