// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in, same-origin admin UI. All static bytes are compiled into the
//! daemon. No filesystem paths, server-side templates, sessions or proxying.

use axum::{body::Body, response::Response, routing::get, Router};

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const INDEX: &[u8] = include_bytes!("../../web/index.html");
const STYLE: &[u8] = include_bytes!("../../web/style.css");
const APP: &[u8] = include_bytes!("../../web/app.js");
const WORKLOADS: &[u8] = include_bytes!("../../web/workloads.js");
const SETTINGS: &[u8] = include_bytes!("../../web/settings.js");
const STORE: &[u8] = include_bytes!("../../web/store.js");
const PROJECTS: &[u8] = include_bytes!("../../web/projects.js");
const BACKUPS: &[u8] = include_bytes!("../../web/backups.js");
const STACKS: &[u8] = include_bytes!("../../web/stacks.js");
const UPDATER: &[u8] = include_bytes!("../../web/updater.js");

fn static_response(content_type: &'static str, bytes: &'static [u8]) -> Response {
    Response::builder()
        .header("content-type", content_type)
        .header("content-security-policy", CSP)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-frame-options", "DENY")
        .header("cross-origin-resource-policy", "same-origin")
        .body(Body::from(bytes))
        .expect("static response headers are valid")
}

async fn index() -> Response {
    static_response("text/html; charset=utf-8", INDEX)
}
async fn style() -> Response {
    static_response("text/css; charset=utf-8", STYLE)
}
async fn app() -> Response {
    static_response("text/javascript; charset=utf-8", APP)
}
async fn workloads() -> Response {
    static_response("text/javascript; charset=utf-8", WORKLOADS)
}
async fn settings() -> Response {
    static_response("text/javascript; charset=utf-8", SETTINGS)
}
async fn store() -> Response {
    static_response("text/javascript; charset=utf-8", STORE)
}
async fn projects() -> Response {
    static_response("text/javascript; charset=utf-8", PROJECTS)
}
async fn backups() -> Response {
    static_response("text/javascript; charset=utf-8", BACKUPS)
}
async fn stacks() -> Response {
    static_response("text/javascript; charset=utf-8", STACKS)
}

async fn updater() -> Response {
    static_response("text/javascript; charset=utf-8", UPDATER)
}

/// Explicit route allowlist: there is intentionally no directory server,
/// wildcard, fallback to HTML, or user-supplied path.
pub(super) fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/admin", get(index))
        .route("/admin/", get(index))
        .route("/admin/style.css", get(style))
        .route("/admin/app.js", get(app))
        .route("/admin/workloads.js", get(workloads))
        .route("/admin/settings.js", get(settings))
        .route("/admin/store.js", get(store))
        .route("/admin/stacks.js", get(stacks))
        .route("/admin/projects.js", get(projects))
        .route("/admin/backups.js", get(backups))
        .route("/admin/updater.js", get(updater))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api::{build_router, AppState},
        audit::AuditLog,
    };
    use axum::http::{header, Request, StatusCode};
    use ironcell_core::{auth::hash_token, ApiConfig, Config};
    use std::{path::PathBuf, sync::Arc, time::Instant};
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("ironcell-web-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn state(dir: &TestDir, listen_tcp: bool, web_ui_enabled: bool) -> AppState {
        let cfg = Config {
            api: ApiConfig {
                listen_tcp,
                web_ui_enabled,
                ..Default::default()
            },
            state_dir: dir.0.join("state"),
            audit_log_path: dir.0.join("audit.jsonl"),
            ..Default::default()
        };
        AppState {
            audit: Arc::new(AuditLog::new(cfg.audit_log_path.clone())),
            cfg: Arc::new(cfg),
            started_at: Instant::now(),
            tls_fingerprint: Default::default(),
            token_hash: Arc::new(RwLock::new(hash_token("admin-test"))),
            credentials: Default::default(),
            maintenance: Default::default(),
            store: Default::default(),
            rate_limiter: Default::default(),
            request_metrics: Default::default(),
            mutation_lock: Default::default(),
            persistence_failed: Default::default(),
        }
    }

    async fn call(
        app: Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::ORIGIN, "https://other.invalid")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        app.oneshot(builder.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
    }

    const ASSETS: [(&str, &str, &[u8]); 11] = [
        ("/admin", "text/html; charset=utf-8", INDEX),
        ("/admin/", "text/html; charset=utf-8", INDEX),
        ("/admin/style.css", "text/css; charset=utf-8", STYLE),
        ("/admin/app.js", "text/javascript; charset=utf-8", APP),
        (
            "/admin/workloads.js",
            "text/javascript; charset=utf-8",
            WORKLOADS,
        ),
        (
            "/admin/settings.js",
            "text/javascript; charset=utf-8",
            SETTINGS,
        ),
        ("/admin/store.js", "text/javascript; charset=utf-8", STORE),
        ("/admin/stacks.js", "text/javascript; charset=utf-8", STACKS),
        ("/admin/projects.js", "text/javascript; charset=utf-8", PROJECTS),
        ("/admin/backups.js", "text/javascript; charset=utf-8", BACKUPS),
        ("/admin/updater.js", "text/javascript; charset=utf-8", UPDATER),
    ];

    #[tokio::test]
    async fn disabled_routes_absent_and_never_serve_admin_on_unix() {
        let dir = TestDir::new();
        // listen_tcp, web_ui_enabled, is_unix: only true,true,false
        // is the commissioned HTTPS UI. An opt-in never opens a listener.
        for (listen, web, unix) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let app = build_router(state(&dir, listen, web), unix);
            for (path, _, _) in ASSETS {
                assert_eq!(
                    call(app.clone(), "GET", path, None, "").await.status(),
                    StatusCode::NOT_FOUND,
                    "{path} with listen={listen}, web={web}, unix={unix}"
                );
            }
        }
        assert!(!dir.0.join("state").exists());
    }

    #[tokio::test]
    async fn enabled_allowlist_serves_exact_compiled_bytes_with_hardening_headers() {
        let dir = TestDir::new();
        let app = build_router(state(&dir, true, true), false);
        for (path, content_type, bytes) in ASSETS {
            for method in ["GET", "HEAD"] {
                let response = call(app.clone(), method, path, None, "").await;
                assert_eq!(response.status(), StatusCode::OK, "{method} {path}");
                let headers = response.headers();
                assert_eq!(headers[header::CONTENT_TYPE], content_type);
                assert_eq!(headers["content-security-policy"], CSP);
                assert_eq!(headers[header::CACHE_CONTROL], "no-store");
                assert_eq!(headers["x-content-type-options"], "nosniff");
                assert_eq!(headers["referrer-policy"], "no-referrer");
                assert_eq!(headers["x-frame-options"], "DENY");
                assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
                assert!(!headers.contains_key(header::SET_COOKIE));
                assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
                assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
                let body = axum::body::to_bytes(response.into_body(), 2 * 1024 * 1024)
                    .await
                    .unwrap();
                assert_eq!(&body[..], if method == "HEAD" { &[][..] } else { bytes });
            }
        }
        for path in [
            "/admin/index.html",
            "/admin/not-a-file",
            "/admin/app.js.map",
            "/admin/../state.json",
            "/admin/%2e%2e/config.toml",
            "/admin/subfolder/app.js",
        ] {
            assert_eq!(
                call(app.clone(), "GET", path, None, "").await.status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        assert_eq!(
            call(app.clone(), "POST", "/admin", None, "").await.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert!(!dir.0.join("state").exists());
    }

    #[tokio::test]
    async fn commissioned_web_shell_never_bypasses_api_bearer_or_roles() {
        let dir = TestDir::new();
        let app = build_router(state(&dir, true, true), false);
        assert_eq!(
            call(app.clone(), "GET", "/admin", None, "").await.status(),
            StatusCode::OK
        );
        let denied = call(app.clone(), "GET", "/v1/cells", None, "").await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert!(!denied
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert_eq!(
            call(app.clone(), "GET", "/v1/cells", Some("wrong-token"), "")
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(app.clone(), "GET", "/v1/cells", Some("admin-test"), "")
                .await
                .status(),
            StatusCode::OK
        );

        let issued = call(
            app.clone(),
            "POST",
            "/v1/auth/credentials",
            Some("admin-test"),
            r#"{"label":"browser-viewer-test","role":"viewer","ttl_seconds":3600}"#,
        )
        .await;
        assert_eq!(issued.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(issued.into_body(), 64 * 1024)
            .await
            .unwrap();
        let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let viewer = data["token"].as_str().unwrap();
        assert_eq!(
            call(app.clone(), "GET", "/v1/cells", Some(viewer), "")
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            call(app.clone(), "POST", "/v1/cells", Some(viewer), "{}")
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                app.clone(),
                "POST",
                "/v1/maintenance",
                Some(viewer),
                r#"{"enabled":true}"#
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        let options = call(app, "OPTIONS", "/v1/cells", None, "").await;
        assert!(!options.status().is_success());
        assert!(!options
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }
}
