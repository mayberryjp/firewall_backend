#[cfg(test)]
fn test_revision(index: u32) -> netcontrol_core::Version {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}.{:02}.{:02}.{}",
        now.year(),
        now.month() as u8,
        now.day(),
        index + 1
    )
    .parse()
    .unwrap()
}

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use netcontrol_core::{Engine, Simulator};
use netcontrold::{
    http::{App, Authentication, router},
    identity::{Store, secret},
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tower::ServiceExt;

struct Fixture {
    path: PathBuf,
    router: axum::Router,
}
impl Fixture {
    fn new(tls: bool) -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".test-data")
            .join(secret("").unwrap());
        fs::create_dir_all(&path).unwrap();
        let store = Store::open(&path.join("identity.json")).unwrap();
        let engine = Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap();
        let router = router(App::new(
            Arc::new(Mutex::new(engine)),
            Authentication::Device(Mutex::new(store)),
            tls,
        ));
        Self { path, router }
    }
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: &str,
        cookie: &str,
        bearer: &str,
        origin: &str,
    ) -> (u16, axum::http::HeaderMap, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "device.test")
            .header("origin", origin)
            .header("content-type", "application/json");
        if !cookie.is_empty() {
            builder = builder.header("cookie", cookie);
        }
        if !bearer.is_empty() {
            builder = builder.header("authorization", format!("Bearer {bearer}"));
        }
        let response = self
            .router
            .clone()
            .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, json)
    }
    async fn setup(&self, origin: &str) -> String {
        let (status, headers, _) = self
            .request(
                "POST",
                "/auth/setup",
                r#"{"username":"admin","password":"a unique test password"}"#,
                "",
                "",
                origin,
            )
            .await;
        assert_eq!(status, 200);
        headers["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.router = axum::Router::new();
        fs::remove_dir_all(&self.path).unwrap();
    }
}

#[tokio::test]
async fn compact_transaction_reads_compress_validate_and_authenticate_conditional_requests() {
    use netcontrold::http::Credential;
    use std::io::Read;
    let mut fixture = Fixture::new(false);
    let engine = Arc::new(Mutex::new(
        Engine::open(
            &fixture.path.join("summary-state.json"),
            Box::new(Simulator::new()),
        )
        .unwrap(),
    ));
    let permissions: Vec<String> = netcontrol_core::PERMISSIONS
        .iter()
        .map(|value| value.to_string())
        .collect();
    let submitted = {
        let mut engine = engine.lock().unwrap();
        let config = engine.saved_configuration().clone();
        let revision = engine.committed_revision();
        engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "operator",
            &permissions,
            &serde_json::to_vec(&json!({"config":config,"base_revision":revision,
                "confirm_timeout_seconds":300,"description":"x".repeat(1024)}))
            .unwrap(),
        )
    };
    assert_eq!(submitted.status, 202, "{}", submitted.body);
    let id = submitted.body["id"].as_str().unwrap().to_owned();
    fixture.router = router(App::new(
        engine.clone(),
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "no-read".into(),
                token_sha256: netcontrold::identity::digest("no-read"),
                permissions: vec![],
            },
        ]),
        false,
    ));
    async fn get(
        router: &axum::Router,
        path: &str,
        token: &str,
        encoding: &str,
        etag: &str,
    ) -> (u16, axum::http::HeaderMap, Vec<u8>) {
        let request = Request::builder()
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("accept-encoding", encoding)
            .header("if-none-match", etag)
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }
    let path = "/api/v1/transactions";
    let plain = get(&fixture.router, path, "reader", "", "").await;
    assert_eq!(plain.0, 200);
    assert!(plain.1.get("content-encoding").is_none());
    assert_eq!(plain.1["cache-control"], "private, no-cache");
    let etag = plain.1["etag"].to_str().unwrap();
    let compressed = get(&fixture.router, path, "reader", "gzip", "").await;
    assert_eq!(compressed.0, 200);
    assert_eq!(compressed.1["content-encoding"], "gzip");
    assert_eq!(compressed.1["vary"], "Accept-Encoding");
    assert_eq!(compressed.1["etag"], etag);
    assert!(compressed.2.len() < plain.2.len() / 2);
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(compressed.2.as_slice())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, plain.2);
    let json: Value = serde_json::from_slice(&decoded).unwrap();
    assert!(json["transactions"][0].get("candidate").is_none());
    for encoding in ["gzip;q=0, *;q=1", "gzip;q=bad", "br", "gzip;q=0.0"] {
        let response = get(&fixture.router, path, "reader", encoding, "").await;
        assert_eq!(response.0, 200);
        assert!(response.1.get("content-encoding").is_none(), "{encoding}");
    }
    for validator in [
        etag.to_owned(),
        etag.strip_prefix("W/").unwrap().to_owned(),
        format!("\"other\", {etag}"),
        "*".into(),
    ] {
        let unchanged = get(&fixture.router, path, "reader", "gzip", &validator).await;
        assert_eq!(unchanged.0, 304, "{validator}");
        assert!(unchanged.2.is_empty());
        assert_eq!(unchanged.1["etag"], etag);
    }
    assert_eq!(
        get(&fixture.router, path, "invalid", "gzip", etag).await.0,
        401
    );
    assert_eq!(
        get(&fixture.router, path, "no-read", "gzip", etag).await.0,
        403
    );
    assert_eq!(
        get(
            &fixture.router,
            "/api/v1/transactions?limit=0",
            "reader",
            "",
            "*"
        )
        .await
        .0,
        400
    );
    assert_eq!(
        get(
            &fixture.router,
            "/api/v1/transactions?limit=1",
            "reader",
            "",
            etag
        )
        .await
        .0,
        200
    );
    assert_eq!(
        get(
            &fixture.router,
            "/api/v1/transactions/unknown/status",
            "reader",
            "",
            "*"
        )
        .await
        .0,
        404
    );
    let confirmed = engine.lock().unwrap().request(
        "POST",
        &format!("/api/v1/transactions/{id}/confirm"),
        "",
        "operator",
        &permissions,
        &[],
    );
    assert_eq!(confirmed.status, 200);
    let changed = get(&fixture.router, path, "reader", "", etag).await;
    assert_eq!(changed.0, 200);
    assert_ne!(changed.1["etag"], etag);
    let known = get(
        &fixture.router,
        &format!("/api/v1/transactions/{id}/status"),
        "reader",
        "",
        "",
    )
    .await;
    let known: Value = serde_json::from_slice(&known.2).unwrap();
    assert_eq!(known["status"], "committed");
    assert!(known.get("previous").is_none());
    let response = fixture
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri(path)
                .header("origin", "https://frontend.example")
                .header("access-control-request-method", "GET")
                .header(
                    "access-control-request-headers",
                    "authorization,if-none-match",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        response.headers()["access-control-allow-headers"]
            .to_str()
            .unwrap()
            .contains("If-None-Match")
    );
    assert!(
        response.headers()["access-control-expose-headers"]
            .to_str()
            .unwrap()
            .contains("ETag")
    );
}

#[tokio::test]
async fn routine_http_requests_do_not_emit_completion_events() {
    use tracing::instrument::WithSubscriber;
    let fixture = Fixture::new(false);
    let path = fixture.path.join("request-tracing.jsonl");
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_writer(Arc::new(fs::File::create(&path).unwrap()))
        .finish();
    async {
        for _ in 0..3 {
            assert_eq!(
                fixture
                    .request("GET", "/auth/status", "", "", "", "")
                    .await
                    .0,
                200
            );
        }
        tracing::info!("synthetic log capture marker");
    }
    .with_subscriber(subscriber)
    .await;
    let logged = fs::read_to_string(path).unwrap();
    assert!(logged.contains("synthetic log capture marker"));
    assert!(!logged.contains("HTTP request completed"));
}

#[tokio::test]
async fn configuration_transactions_remain_available_during_service_failures() {
    use netcontrold::http::Credential;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".test-data")
        .join(secret("").unwrap());
    fs::create_dir_all(&path).unwrap();
    let engine = Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap();
    let app = App::new(
        Arc::new(Mutex::new(engine)),
        Authentication::Scoped(vec![
            Credential {
                name: "operator".into(),
                token_sha256: netcontrold::identity::digest("operator"),
                permissions: vec![
                    "state.read".into(),
                    "transactions.write".into(),
                    "sando.write".into(),
                ],
            },
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
        ]),
        false,
    );
    app.health.observe(
        Some(&json!({"appliance_services":[{"name":"ntp","state":"error","retrying":true}]})),
        &[(
            "discord",
            json!({"state":"ready","error":"delivery failed"}),
        )],
        false,
    );
    assert_eq!(
        app.health.snapshot()["process_health"]["status"],
        "degraded"
    );
    let fixture = Fixture {
        path,
        router: router(app.clone()),
    };
    let latest = fixture
        .request("GET", "/api/v1/revisions/latest", "", "", "operator", "")
        .await;
    assert_eq!(latest.0, 200);
    let mut config = latest.2["config"].clone();
    config["sando"]["api_url"] = json!("http://sando.example.invalid:8044");
    let body =
        json!({"base_revision":latest.2["revision"],"confirm_timeout_seconds":30,"config":config})
            .to_string();
    assert_eq!(
        fixture
            .request("POST", "/api/v1/transactions", &body, "", "reader", "")
            .await
            .0,
        403
    );
    let pending = fixture
        .request("POST", "/api/v1/transactions", &body, "", "operator", "")
        .await;
    assert_eq!(pending.0, 202, "{}", pending.2);
    app.health.observe(
        Some(&json!({})),
        &[("system", json!({"state":"error"}))],
        false,
    );
    assert_eq!(
        app.health.snapshot()["process_health"]["status"],
        "unhealthy"
    );
    let confirm = format!(
        "/api/v1/transactions/{}/confirm",
        pending.2["id"].as_str().unwrap()
    );
    let confirmed = fixture
        .request("POST", &confirm, "", "", "operator", "")
        .await;
    assert_eq!(confirmed.0, 200, "{}", confirmed.2);
    let saved = fixture
        .request("GET", "/api/v1/revisions/latest", "", "", "operator", "")
        .await;
    assert_eq!(
        saved.2["config"]["sando"]["api_url"],
        "http://sando.example.invalid:8044"
    );
    let mut config = saved.2["config"].clone();
    config["sando"]["api_url"] = json!("http://other.example.invalid:8044");
    let body =
        json!({"base_revision":saved.2["revision"],"confirm_timeout_seconds":30,"config":config})
            .to_string();
    let pending = fixture
        .request("POST", "/api/v1/transactions", &body, "", "operator", "")
        .await;
    assert_eq!(pending.0, 202, "{}", pending.2);
    let rollback = format!(
        "/api/v1/transactions/{}/rollback",
        pending.2["id"].as_str().unwrap()
    );
    let rolled_back = fixture
        .request("POST", &rollback, "", "", "operator", "")
        .await;
    assert_eq!(rolled_back.0, 200, "{}", rolled_back.2);
    let saved = fixture
        .request("GET", "/api/v1/revisions/latest", "", "", "operator", "")
        .await;
    assert_eq!(
        saved.2["config"]["sando"]["api_url"],
        "http://sando.example.invalid:8044"
    );
}

#[tokio::test]
async fn capabilities_http_refresh_and_persisted_read_contract() {
    use netcontrold::http::Credential;
    let directory = tempfile::tempdir().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::open(
            &directory.path().join("state.json"),
            Box::new(Simulator::new()),
        )
        .unwrap(),
    ));
    let service = router(App::new(
        engine.clone(),
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "operator".into(),
                token_sha256: netcontrold::identity::digest("operator"),
                permissions: vec!["state.read".into(), "interfaces.write".into()],
            },
        ]),
        false,
    ));
    let mut snapshot = Value::Null;
    for (method, path, body, token, expected) in [
        ("GET", "/api/v1/interface-capabilities", "", "invalid", 401),
        ("GET", "/api/v1/interface-capabilities", "", "reader", 200),
        (
            "GET",
            "/api/v1/interface-capabilities/refresh",
            "",
            "reader",
            403,
        ),
        (
            "GET",
            "/api/v1/interface-capabilities/refresh?unexpected=1",
            "",
            "operator",
            400,
        ),
        (
            "GET",
            "/api/v1/interface-capabilities/refresh",
            "{}",
            "operator",
            400,
        ),
        (
            "POST",
            "/api/v1/interface-capabilities/refresh",
            "",
            "operator",
            405,
        ),
        (
            "GET",
            "/api/v1/interface-capabilities/refresh",
            "",
            "operator",
            200,
        ),
        ("GET", "/api/v1/interface-capabilities", "", "reader", 200),
    ] {
        let response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        if expected == 200 && path.ends_with("/refresh") {
            assert_eq!(value["inventory"]["source"], "simulator");
            assert_eq!(value["inventory"]["status"], "simulated");
            assert!(value["collected_at"].as_str().is_some());
            snapshot = value;
        } else if expected == 200 {
            assert_eq!(value, snapshot);
        }
    }
}

#[tokio::test]
async fn deny_log_http_auth_permission_validation_and_no_store() {
    use netcontrold::http::Credential;
    let directory = tempfile::tempdir().unwrap();
    let engine = Engine::open(
        &directory.path().join("state.json"),
        Box::new(Simulator::new()),
    )
    .unwrap();
    let service = router(App::new(
        Arc::new(Mutex::new(engine)),
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "logger".into(),
                token_sha256: netcontrold::identity::digest("logger"),
                permissions: vec!["firewall.logs.read".into()],
            },
        ]),
        false,
    ));
    for (method, path, body, token, expected) in [
        ("GET", "/api/v1/firewall/deny-log", "", "invalid", 401),
        ("GET", "/api/v1/firewall/deny-log", "", "reader", 403),
        ("POST", "/api/v1/firewall/deny-log", "", "logger", 405),
        (
            "GET",
            "/api/v1/firewall/deny-log?unknown=1",
            "",
            "logger",
            400,
        ),
        ("GET", "/api/v1/firewall/deny-log", "{}", "logger", 400),
        (
            "GET",
            "/api/v1/firewall/deny-log?limit=500&address=192.0.2.1",
            "",
            "logger",
            503,
        ),
    ] {
        let response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected, "{method} {path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
}

#[tokio::test]
async fn platform_status_is_authenticated_nonblocking_and_included_with_configuration() {
    use netcontrold::http::Credential;
    let directory = tempfile::tempdir().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::open(
            &directory.path().join("state.json"),
            Box::new(Simulator::new()),
        )
        .unwrap(),
    ));
    let app = App::new(
        engine.clone(),
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "writer".into(),
                token_sha256: netcontrold::identity::digest("writer"),
                permissions: vec!["transactions.write".into()],
            },
        ]),
        false,
    );
    app.health.observe(
        Some(&json!({"appliance_services":[{"name":"ntp","state":"error","retrying":true}]})),
        &[],
        false,
    );
    let snapshot = app.health.snapshot();
    let service = router(app);
    for (method, path, body, token, expected) in [
        ("GET", "/api/v1/platform/status", "", "bad", 401),
        ("GET", "/api/v1/platform/status", "", "writer", 403),
        ("POST", "/api/v1/platform/status", "", "reader", 405),
        ("GET", "/api/v1/platform/status?extra=1", "", "reader", 400),
        ("GET", "/api/v1/platform/status", "{}", "reader", 400),
        ("GET", "/api/v1/platform/status", "", "reader", 200),
        ("GET", "/api/v1/state", "", "reader", 200),
        ("GET", "/api/v1/runtime", "", "reader", 200),
    ] {
        let response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected, "{method} {path}");
        if expected == 200 {
            assert_eq!(response.headers()["cache-control"], "no-store");
            let value: Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(value["process_health"], snapshot["process_health"]);
            assert_eq!(value["active_alerts"], snapshot["active_alerts"]);
            if path == "/api/v1/state" {
                assert!(value["desired"].get("active_alerts").is_none());
                assert_eq!(value["revision"], serde_json::json!(test_revision(0)));
            }
        }
    }
    let (held_sender, held_receiver) = std::sync::mpsc::channel();
    let (release_sender, release_receiver) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _guard = engine.lock().unwrap();
        held_sender.send(()).unwrap();
        release_receiver.recv().unwrap();
    });
    held_receiver.recv().unwrap();
    let request = service.oneshot(
        Request::builder()
            .uri("/api/v1/platform/status")
            .header("authorization", "Bearer reader")
            .body(Body::empty())
            .unwrap(),
    );
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), request).await;
    release_sender.send(()).unwrap();
    holder.join().unwrap();
    assert_eq!(response.unwrap().unwrap().status(), StatusCode::OK);
}

#[test]
fn process_health_uses_cached_workers_without_live_runtime_diagnostics() {
    use netcontrol_core::{Backend, Config};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    struct CachedHealth(Simulator, Arc<AtomicBool>);
    impl Backend for CachedHealth {
        fn scope(&self) -> anyhow::Result<String> {
            self.0.scope()
        }
        fn observe(&mut self, config: &Config) -> anyhow::Result<Config> {
            self.0.observe(config)
        }
        fn apply(&mut self, before: &Config, after: &Config) -> anyhow::Result<()> {
            self.0.apply(before, after)
        }
        fn repair(&mut self, config: &Config) -> anyhow::Result<Value> {
            self.0.repair(config)
        }
        fn runtime(&mut self, _: &Config) -> anyhow::Result<Value> {
            panic!("process health must not collect live runtime diagnostics");
        }
        fn statistics(
            &mut self,
            config: &Config,
            path: &str,
            query: &str,
        ) -> anyhow::Result<Value> {
            self.0.statistics(config, path, query)
        }
        fn process_health(&mut self, _: &Config) -> anyhow::Result<Value> {
            anyhow::ensure!(
                !self.1.load(Ordering::SeqCst),
                "synthetic collector failure"
            );
            Ok(
                json!({"appliance_services":[{"name":"cached-worker","state":"error","retrying":true}]}),
            )
        }
    }
    let directory = tempfile::tempdir().unwrap();
    let failed = Arc::new(AtomicBool::new(false));
    let engine = Arc::new(Mutex::new(
        Engine::open(
            &directory.path().join("state.json"),
            Box::new(CachedHealth(Simulator::new(), failed.clone())),
        )
        .unwrap(),
    ));
    let app = App::new(engine.clone(), Authentication::Scoped(vec![]), false);
    fn start_collection(
        app: Arc<App>,
    ) -> (std::thread::JoinHandle<()>, std::sync::mpsc::Receiver<()>) {
        let (started, starting) = std::sync::mpsc::channel();
        let (finished, completion) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            started.send(()).unwrap();
            app.refresh_health(false, &[]);
            finished.send(()).unwrap();
        });
        starting.recv_timeout(Duration::from_secs(2)).unwrap();
        (thread, completion)
    }
    let guard = engine.lock().unwrap();
    let (collection, completion) = start_collection(app.clone());
    let waiting = completion.recv_timeout(Duration::from_millis(100));
    let initial = app.health.snapshot();
    drop(guard);
    collection.join().unwrap();
    assert!(matches!(
        waiting,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    assert_eq!(initial["process_health"]["status"], "unknown");
    assert!(initial["process_health"]["collected_at"].is_null());
    let health = app.health.snapshot();
    assert_eq!(health["process_health"]["status"], "degraded");
    assert!(
        health["process_health"]["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["resource"] == "cached-worker")
    );
    let guard = engine.lock().unwrap();
    let (collection, completion) = start_collection(app.clone());
    let waiting = completion.recv_timeout(Duration::from_millis(100));
    let retained = app.health.snapshot();
    drop(guard);
    collection.join().unwrap();
    assert!(matches!(
        waiting,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    assert_eq!(retained, health);
    assert_eq!(
        app.health.snapshot()["process_health"]["status"],
        "degraded"
    );
    engine.lock().unwrap().tick().unwrap();
    app.refresh_health(false, &[]);
    assert_eq!(
        app.health.snapshot()["process_health"]["status"],
        "degraded"
    );
    failed.store(true, Ordering::SeqCst);
    app.refresh_health(false, &[]);
    let unavailable = app.health.snapshot();
    assert_eq!(unavailable["process_health"]["status"], "unknown");
    assert_eq!(unavailable["process_health"]["runtime_available"], false);
    assert!(
        unavailable["active_alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|alert| alert["code"] == "runtime_unavailable")
    );
    failed.store(false, Ordering::SeqCst);
    app.refresh_health(false, &[]);
    let recovered = app.health.snapshot();
    assert_eq!(recovered["process_health"]["status"], "degraded");
    assert_eq!(recovered["active_alerts"].as_array().unwrap().len(), 1);
    assert_eq!(recovered["active_alerts"][0]["code"], "worker_unavailable");
}

#[tokio::test]
async fn mdns_http_contract_authentication_permissions_queries_and_repair() {
    use netcontrold::http::Credential;
    let directory = tempfile::tempdir().unwrap();
    let engine = Engine::open(
        &directory.path().join("state.json"),
        Box::new(Simulator::new()),
    )
    .unwrap();
    let app = router(App::new(
        Arc::new(Mutex::new(engine)),
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "operator".into(),
                token_sha256: netcontrold::identity::digest("operator"),
                permissions: netcontrol_core::PERMISSIONS
                    .iter()
                    .map(|permission| (*permission).into())
                    .collect(),
            },
            Credential {
                name: "writer".into(),
                token_sha256: netcontrold::identity::digest("writer"),
                permissions: vec!["mdns.write".into()],
            },
        ]),
        false,
    ));
    for (method, path, token, body, expected) in [
        ("GET", "/api/v1/services/mdns", "", "", 401),
        ("GET", "/api/v1/services/mdns/status", "writer", "", 403),
        ("GET", "/api/v1/services/mdns?unused=1", "reader", "", 400),
        (
            "GET",
            "/api/v1/services/mdns/status?unused=1",
            "reader",
            "",
            400,
        ),
        ("POST", "/api/v1/services/mdns/reconcile", "reader", "", 403),
        (
            "POST",
            "/api/v1/services/mdns/reconcile?unused=1",
            "operator",
            "",
            400,
        ),
        (
            "POST",
            "/api/v1/services/mdns/reconcile",
            "operator",
            "{}",
            400,
        ),
        ("GET", "/api/v1/services/mdns", "reader", "", 200),
        ("GET", "/api/v1/services/mdns/status", "reader", "", 200),
        (
            "POST",
            "/api/v1/services/mdns/reconcile",
            "operator",
            "",
            200,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .header("origin", "http://dashboard.test")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected, "{method} {path}");
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        if expected != 200 {
            assert!(value["error"].is_string(), "{value}");
        } else if method == "GET" && path.ends_with("/status") {
            let rows = value["instances"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["name"], "mdns");
            assert_eq!(rows[0]["state"], "disabled");
            assert_eq!(rows[0]["received_packets"], "0");
            assert!(rows[0]["receive_drops"].is_null());
            assert_eq!(rows[0]["statistics_complete"], false);
            assert_eq!(value["error"], "");
        } else if method == "GET" {
            let config: netcontrol_core::MDNSConfig = serde_json::from_value(value).unwrap();
            assert_eq!(config, netcontrol_core::MDNSConfig::default());
        } else {
            assert!(
                value["appliance_services"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["name"] == "mdns")
            );
        }
    }
}

#[tokio::test]
async fn host_firewall_and_performance_statistics_http_authentication_permissions_and_cors() {
    use netcontrold::http::Credential;
    let directory = tempfile::tempdir().unwrap();
    let engine = Engine::open(
        &directory.path().join("state.json"),
        Box::new(Simulator::new()),
    )
    .unwrap();
    let app = router(App::new(
        Arc::new(Mutex::new(engine)),
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "writer".into(),
                token_sha256: netcontrold::identity::digest("writer"),
                permissions: vec!["interfaces.write".into()],
            },
        ]),
        false,
    ));
    for (method, path, token, expected) in [
        ("GET", "/api/v1/statistics/host", "", 401),
        ("GET", "/api/v1/statistics/host", "writer", 403),
        ("GET", "/api/v1/statistics/host?unused=1", "reader", 400),
        ("POST", "/api/v1/statistics/host", "reader", 405),
        ("GET", "/api/v1/statistics/host", "reader", 200),
        ("GET", "/api/v1/statistics/firewall", "", 401),
        ("GET", "/api/v1/statistics/firewall", "writer", 403),
        ("GET", "/api/v1/statistics/firewall?unused=1", "reader", 400),
        ("POST", "/api/v1/statistics/firewall", "reader", 405),
        ("GET", "/api/v1/statistics/firewall", "reader", 200),
        ("GET", "/api/v1/statistics/performance", "", 401),
        ("GET", "/api/v1/statistics/performance", "writer", 403),
        (
            "GET",
            "/api/v1/statistics/performance?unused=1",
            "reader",
            400,
        ),
        ("POST", "/api/v1/statistics/performance", "reader", 405),
        ("GET", "/api/v1/statistics/performance", "reader", 200),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .header("origin", "http://dashboard.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        if expected == 200 {
            assert_eq!(
                body["schema"],
                if path.ends_with("firewall") {
                    "netcontrol-firewall-counters/v1"
                } else if path.ends_with("performance") {
                    "netcontrol-performance/v1"
                } else {
                    "netcontrol-host-health/v1"
                }
            );
            if path.ends_with("performance") {
                assert_eq!(body["sample"]["status"], "simulated");
                assert!(body["sections"]["cpu"]["data"].is_null());
                assert_eq!(body["recommendations"], json!([]));
            } else {
                assert_eq!(body["sample"]["status"], "simulated");
            }
        } else {
            assert!(body["error"].is_string());
        }
    }
}

#[tokio::test]
async fn host_system_endpoints_authentication_permissions_and_simulated_catalog() {
    use netcontrold::{
        host_system::{Manager, Mode},
        http::Credential,
    };
    let directory = tempfile::tempdir().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::open(
            &directory.path().join("state.json"),
            Box::new(Simulator::new()),
        )
        .unwrap(),
    ));
    let credentials = || {
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "writer".into(),
                token_sha256: netcontrold::identity::digest("writer"),
                permissions: vec!["system.write".into()],
            },
        ])
    };
    let detached = router(App::new(engine.clone(), credentials(), false));
    let mut app = App::new(engine.clone(), credentials(), false);
    App::attach_system(&mut app, Manager::open(engine, Mode::Simulated).unwrap()).unwrap();
    let attached = router(app);
    let call = |router: axum::Router,
                method: &'static str,
                path: &'static str,
                token: &'static str| async move {
        let response = router
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    for path in ["/api/v1/system/status", "/api/v1/system/timezones"] {
        assert_eq!(call(attached.clone(), "GET", path, "").await.0, 401);
        assert_eq!(call(attached.clone(), "GET", path, "writer").await.0, 403);
        assert_eq!(call(attached.clone(), "POST", path, "reader").await.0, 405);
        assert_eq!(call(detached.clone(), "GET", path, "reader").await.0, 503);
    }
    assert_eq!(
        call(
            attached.clone(),
            "GET",
            "/api/v1/system/status?unused=1",
            "reader"
        )
        .await
        .0,
        400
    );
    let before = time::OffsetDateTime::now_utc();
    let (status, body) = call(attached.clone(), "GET", "/api/v1/system/status", "reader").await;
    assert_eq!(status, 200);
    let current = time::OffsetDateTime::parse(
        body["current_time"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!((before..=time::OffsetDateTime::now_utc()).contains(&current));
    assert_eq!(body["hostname"]["state"], "unmanaged");
    assert_eq!(body["timezone"]["configured"], "");
    assert!(body["last_applied_at_unix"].is_null());
    let (status, body) = call(attached, "GET", "/api/v1/system/timezones", "reader").await;
    assert_eq!(status, 200);
    assert!(
        body["timezones"]
            .as_array()
            .unwrap()
            .contains(&json!("UTC"))
    );
}

#[tokio::test]
async fn firewall_bulk_clear_is_authenticated_and_returns_a_confirmable_transaction() {
    use netcontrold::http::Credential;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".test-data")
        .join(secret("").unwrap());
    fs::create_dir_all(&path).unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap(),
    ));
    let base = engine.lock().unwrap().committed_revision();
    let fixture = Fixture {
        path,
        router: router(App::new(
            engine.clone(),
            Authentication::Scoped(
                [
                    ("reader", vec!["state.read"]),
                    ("firewall-only", vec!["firewall.write"]),
                    ("transactions-only", vec!["transactions.write"]),
                    ("operator", vec!["transactions.write", "firewall.write"]),
                ]
                .into_iter()
                .map(|(name, permissions)| Credential {
                    name: name.into(),
                    token_sha256: netcontrold::identity::digest(name),
                    permissions: permissions.into_iter().map(str::to_string).collect(),
                })
                .collect(),
            ),
            false,
        )),
    };
    let path = "/api/v1/firewall/hosts-and-rules";
    let body =
        json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":true}).to_string();
    for (method, url, token, expected) in [
        ("DELETE", path, "", 401),
        ("DELETE", path, "reader", 403),
        ("DELETE", path, "firewall-only", 403),
        ("DELETE", path, "transactions-only", 403),
        ("POST", path, "operator", 405),
        ("GET", path, "operator", 405),
        (
            "DELETE",
            "/api/v1/firewall/hosts-and-rules?extra=1",
            "operator",
            400,
        ),
    ] {
        let response = fixture.request(method, url, &body, "", token, "").await;
        assert_eq!(response.0, expected, "{}", response.2);
        assert!(!engine.lock().unwrap().configuration_busy());
    }
    let pending = fixture
        .request("DELETE", path, &body, "", "operator", "")
        .await;
    assert_eq!(pending.0, 202, "{}", pending.2);
    assert_eq!(pending.1["cache-control"], "no-store");
    let id = pending.2["id"].as_str().unwrap();
    assert_eq!(pending.1["location"], format!("/api/v1/transactions/{id}"));
    assert_eq!(pending.2["status"], "pending_confirmation");
    assert_eq!(engine.lock().unwrap().committed_revision(), base);
    let confirmed = fixture
        .request(
            "POST",
            &format!("/api/v1/transactions/{id}/confirm"),
            "",
            "",
            "operator",
            "",
        )
        .await;
    assert_eq!(confirmed.0, 200, "{}", confirmed.2);
    assert_eq!(confirmed.2["status"], "committed");
    assert_ne!(engine.lock().unwrap().committed_revision(), base);
    drop(engine);
}

#[tokio::test]
async fn sando_settings_and_import_reports_use_authenticated_confirmed_config_transactions() {
    use netcontrold::http::Credential;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".test-data")
        .join(secret("").unwrap());
    fs::create_dir_all(&path).unwrap();
    let engine = Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap();
    let fixture = Fixture {
        path,
        router: router(App::new(
            Arc::new(Mutex::new(engine)),
            Authentication::Scoped(vec![
                Credential {
                    name: "sando-operator".into(),
                    token_sha256: netcontrold::identity::digest("sando-operator"),
                    permissions: vec![
                        "state.read".into(),
                        "transactions.write".into(),
                        "sando.write".into(),
                        "firewall.write".into(),
                    ],
                },
                Credential {
                    name: "sando-only".into(),
                    token_sha256: netcontrold::identity::digest("sando-only"),
                    permissions: vec![
                        "state.read".into(),
                        "transactions.write".into(),
                        "sando.write".into(),
                    ],
                },
                Credential {
                    name: "reader".into(),
                    token_sha256: netcontrold::identity::digest("reader"),
                    permissions: vec!["state.read".into()],
                },
            ]),
            false,
        )),
    };
    let latest = fixture
        .request("GET", "/api/v1/revisions/latest", "", "", "reader", "")
        .await;
    assert_eq!(latest.0, 200);
    assert_eq!(
        latest.2["config"]["sando"],
        json!({"api_url":"","sync_enabled":false,"policy_sync_enabled":false,"hosts_import":null,"rules_import":null})
    );
    let mut config = latest.2["config"].clone();
    config["sando"] = json!({
        "api_url":"http://sando.example.invalid:8044",
        "sync_enabled":true,
        "hosts_import":{
            "source_url":"http://sando.example.invalid:8044",
            "import_count":1,"last_import_at":"2026-10-30T00:00:00Z",
            "status":"succeeded","imported_count":2,"skipped_count":0
        }
    });
    let body =
        json!({"base_revision":latest.2["revision"],"confirm_timeout_seconds":30,"config":config})
            .to_string();
    assert_eq!(
        fixture
            .request("POST", "/api/v1/transactions", &body, "", "", "")
            .await
            .0,
        401
    );
    assert_eq!(
        fixture
            .request("POST", "/api/v1/transactions", &body, "", "reader", "")
            .await
            .0,
        403
    );
    assert_eq!(
        fixture
            .request("POST", "/api/v1/transactions", &body, "", "sando-only", "")
            .await
            .0,
        403
    );
    let pending = fixture
        .request(
            "POST",
            "/api/v1/transactions",
            &body,
            "",
            "sando-operator",
            "",
        )
        .await;
    assert_eq!(pending.0, 202, "{}", pending.2);
    let before = fixture
        .request("GET", "/api/v1/revisions/latest", "", "", "reader", "")
        .await;
    assert!(before.2["config"]["sando"]["hosts_import"].is_null());
    let confirmed = fixture
        .request(
            "POST",
            &format!(
                "/api/v1/transactions/{}/confirm",
                pending.2["id"].as_str().unwrap()
            ),
            "",
            "",
            "sando-operator",
            "",
        )
        .await;
    assert_eq!(confirmed.0, 200, "{}", confirmed.2);
    let saved = fixture
        .request("GET", "/api/v1/revisions/latest", "", "", "reader", "")
        .await;
    assert_eq!(saved.0, 200);
    assert_eq!(
        saved.2["config"]["sando"]["hosts_import"]["import_count"],
        1
    );
    assert_eq!(
        saved.2["config"]["sando"]["hosts_import"]["status"],
        "succeeded"
    );
    assert!(saved.2["config"]["sando"]["rules_import"].is_null());
}

#[tokio::test]
async fn sando_sync_status_requires_read_permission_and_rejects_input() {
    use netcontrold::http::Credential;
    let directory = tempfile::tempdir().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::open(
            &directory.path().join("state.json"),
            Box::new(Simulator::new()),
        )
        .unwrap(),
    ));
    let mut app = App::new(
        engine.clone(),
        Authentication::Scoped(vec![
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
            Credential {
                name: "writer".into(),
                token_sha256: netcontrold::identity::digest("writer"),
                permissions: vec!["sando.write".into()],
            },
        ]),
        false,
    );
    let manager =
        netcontrold::sando::Manager::open(&directory.path().join("sando.json"), engine).unwrap();
    App::attach_sando(&mut app, manager).unwrap();
    let service = router(app);
    for (method, path, body, token, expected) in [
        ("GET", "/api/v1/sando", "", "invalid", 401),
        ("GET", "/api/v1/sando", "", "writer", 403),
        ("POST", "/api/v1/sando", "", "reader", 405),
        ("GET", "/api/v1/sando?extra=1", "", "reader", 400),
        ("GET", "/api/v1/sando", "{}", "reader", 400),
        ("GET", "/api/v1/sando", "", "reader", 200),
    ] {
        let response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected, "{method} {path}");
        if expected == 200 {
            assert_eq!(response.headers()["cache-control"], "no-store");
            let value: Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(value["enabled"], false);
            assert_eq!(value["state"], "disabled");
            assert_eq!(value["sync_interval_seconds"], 3600);
            assert_eq!(value["hosts"], json!([]));
            for field in [
                "last_attempt_at",
                "last_success_at",
                "next_sync_at",
                "error",
            ] {
                assert!(value[field].is_null(), "{field}");
            }
        }
    }
}

#[tokio::test]
async fn sando_force_sync_applies_disabled_workers_and_enforces_authority() {
    use axum::{Router, http::HeaderMap, routing::get};
    use netcontrold::http::Credential;

    let fail_hosts = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let upstream = Router::new()
        .route("/api/localhosts", get({
            let fail = fail_hosts.clone();
            move |headers: HeaderMap| {
                let fail = fail.clone();
                async move {
                    assert!(!headers.contains_key("if-none-match"));
                    if fail.load(std::sync::atomic::Ordering::SeqCst) {
                        (StatusCode::SERVICE_UNAVAILABLE, [("etag", "\"hosts\"")], "[]")
                    } else {
                        (StatusCode::OK, [("etag", "\"hosts\"")], r#"[{"ip_address":"192.0.2.10","dhcp_hostname":"Camera"}]"#)
                    }
                }
            }
        }))
        .route("/api/ignorelist", get(|headers: HeaderMap| async move {
            assert!(!headers.contains_key("if-none-match"));
            ([("etag", "\"same\"")], r#"[{"src_ip":"192.0.2.10","dst_ip":"198.51.100.4","protocol":6,"dst_port":443}]"#)
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".test-data")
        .join(secret("").unwrap());
    fs::create_dir_all(&path).unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap(),
    ));
    let permissions: Vec<String> = netcontrol_core::PERMISSIONS
        .iter()
        .map(|p| p.to_string())
        .collect();
    let mut credentials = vec![Credential {
        name: "operator".into(),
        token_sha256: netcontrold::identity::digest("operator"),
        permissions: permissions.clone(),
    }];
    for missing in [
        "state.read",
        "sando.write",
        "firewall.write",
        "transactions.write",
    ] {
        credentials.push(Credential {
            name: missing.into(),
            token_sha256: netcontrold::identity::digest(missing),
            permissions: permissions
                .iter()
                .filter(|p| p.as_str() != missing)
                .cloned()
                .collect(),
        });
    }
    let mut app = App::new(engine.clone(), Authentication::Scoped(credentials), false);
    let manager =
        netcontrold::sando::Manager::open(&path.join("sando.json"), engine.clone()).unwrap();
    App::attach_sando(&mut app, manager.clone()).unwrap();
    let fixture = Fixture {
        path,
        router: router(app),
    };
    for endpoint in ["/api/v1/sando/hosts/sync", "/api/v1/sando/policies/sync"] {
        assert_eq!(
            fixture
                .request("POST", endpoint, "", "", "invalid", "")
                .await
                .0,
            401
        );
        for missing in [
            "state.read",
            "sando.write",
            "firewall.write",
            "transactions.write",
        ] {
            assert_eq!(
                fixture
                    .request("POST", endpoint, "", "", missing, "")
                    .await
                    .0,
                403
            );
        }
        for (method, route, body, expected) in [
            ("GET", endpoint.to_owned(), "", 405),
            ("POST", format!("{endpoint}?extra=1"), "", 400),
            ("POST", endpoint.to_owned(), "{}", 400),
            ("POST", endpoint.to_owned(), "", 422),
        ] {
            assert_eq!(
                fixture
                    .request(method, &route, body, "", "operator", "")
                    .await
                    .0,
                expected
            );
        }
    }
    let commit = |config: netcontrol_core::Config| {
        let mut engine = engine.lock().unwrap();
        let revision = engine.committed_revision();
        let submitted = engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "test",
            &permissions,
            &serde_json::to_vec(
                &json!({"base_revision":revision,"confirm_timeout_seconds":30,"config":config}),
            )
            .unwrap(),
        );
        assert_eq!(submitted.status, 202, "{}", submitted.body);
        let confirmed = engine.request(
            "POST",
            &format!(
                "/api/v1/transactions/{}/confirm",
                submitted.body["id"].as_str().unwrap()
            ),
            "",
            "test",
            &permissions,
            &[],
        );
        assert_eq!(confirmed.status, 200, "{}", confirmed.body);
    };
    let mut config = engine.lock().unwrap().saved_configuration().clone();
    config.sando.api_url = source;
    config.interfaces = serde_json::from_value(json!([{
        "name":"lan0","kind":"dummy","role":"lan","mtu":1500,"up":true,"addresses":["192.0.2.1/24"]
    }]))
    .unwrap();
    commit(config);
    let revision = engine.lock().unwrap().committed_revision();
    let host_result = fixture
        .request("POST", "/api/v1/sando/hosts/sync", "", "", "operator", "")
        .await;
    assert_eq!(host_result.0, 200, "{}", host_result.2);
    assert_eq!(host_result.1["cache-control"], "no-store");
    assert_eq!(host_result.2["enabled"], false);
    assert_eq!(host_result.2["policies"]["enabled"], false);
    assert_eq!(host_result.2["added_hosts"], 1);
    assert!(host_result.2["last_success_at"].is_string());
    assert_ne!(engine.lock().unwrap().committed_revision(), revision);
    let policy_result = fixture
        .request(
            "POST",
            "/api/v1/sando/policies/sync",
            "",
            "",
            "operator",
            "",
        )
        .await;
    assert_eq!(policy_result.0, 200, "{}", policy_result.2);
    assert!(policy_result.2["policies"]["last_success_at"].is_string());
    assert_eq!(policy_result.2["policies"]["imported_count"], 1);
    let mut config = engine.lock().unwrap().saved_configuration().clone();
    assert!(!config.sando.sync_enabled && !config.sando.policy_sync_enabled);
    assert!(config.sando.hosts_import.is_none() && config.sando.rules_import.is_none());
    let host = &mut config.firewall.policies.as_mut().unwrap().hosts[0];
    assert_eq!(host.rules.len(), 1);
    host.rules.clear();
    commit(config);
    // The same ETag must not prevent reapplication after a local rule edit.
    assert_eq!(
        fixture
            .request(
                "POST",
                "/api/v1/sando/policies/sync",
                "",
                "",
                "operator",
                ""
            )
            .await
            .0,
        200
    );
    let saved = engine.lock().unwrap().saved_configuration().clone();
    assert_eq!(
        saved.firewall.policies.as_ref().unwrap().hosts[0]
            .rules
            .len(),
        1
    );
    let revision = engine.lock().unwrap().committed_revision();
    fail_hosts.store(true, std::sync::atomic::Ordering::SeqCst);
    let failure = fixture
        .request("POST", "/api/v1/sando/hosts/sync", "", "", "operator", "")
        .await;
    assert_eq!(failure.0, 503);
    assert!(failure.2["error"].as_str().unwrap().contains("503"));
    assert_eq!(engine.lock().unwrap().committed_revision(), revision);
    let status = manager.status().unwrap();
    assert_eq!(status["last_success_at"], host_result.2["last_success_at"]);
    assert!(status["error"].is_string());
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn sando_policy_preview_stages_without_writes_and_rejects_stale_or_failed_fetches() {
    use axum::{Router, http::HeaderMap, routing::get};
    use netcontrold::http::Credential;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    let upstream = Arc::new(Mutex::new((
        StatusCode::OK,
        Some("\"preview\"".to_string()),
        json!([
            {"src_ip":"192.0.2.10","dst_ip":"198.51.100.4","protocol":6,"dst_port":443},
            {"src_ip":"*","dst_ip":"198.51.100.4","protocol":6,"dst_port":443}
        ]),
    )));
    let gated = Arc::new(AtomicBool::new(false));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let upstream_app = Router::new().route(
        "/prefix/api/ignorelist",
        get({
            let upstream = upstream.clone();
            let gated = gated.clone();
            let started = started.clone();
            let release = release.clone();
            move |headers: HeaderMap| {
                let upstream = upstream.clone();
                let gated = gated.clone();
                let started = started.clone();
                let release = release.clone();
                async move {
                    assert!(!headers.contains_key("if-none-match"));
                    if gated.load(Ordering::SeqCst) {
                        started.notify_one();
                        release.notified().await;
                    }
                    let state = upstream.lock().unwrap();
                    let mut headers = HeaderMap::new();
                    if let Some(etag) = &state.1 {
                        headers.insert("etag", etag.parse().unwrap());
                    }
                    (state.0, headers, state.2.to_string())
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = format!("http://{}/prefix", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, upstream_app).await.unwrap() });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".test-data")
        .join(secret("").unwrap());
    fs::create_dir_all(&path).unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap(),
    ));
    let mut app = App::new(
        engine.clone(),
        Authentication::Scoped(vec![
            Credential {
                name: "previewer".into(),
                token_sha256: netcontrold::identity::digest("previewer"),
                permissions: vec![
                    "state.read".into(),
                    "sando.write".into(),
                    "firewall.write".into(),
                ],
            },
            Credential {
                name: "sando-reader".into(),
                token_sha256: netcontrold::identity::digest("sando-reader"),
                permissions: vec!["state.read".into(), "sando.write".into()],
            },
            Credential {
                name: "reader".into(),
                token_sha256: netcontrold::identity::digest("reader"),
                permissions: vec!["state.read".into()],
            },
        ]),
        false,
    );
    let manager =
        netcontrold::sando::Manager::open(&path.join("sando.json"), engine.clone()).unwrap();
    App::attach_sando(&mut app, manager.clone()).unwrap();
    let fixture = Arc::new(Fixture {
        path,
        router: router(app),
    });
    let endpoint = "/api/v1/sando/policies/preview";
    for (method, route, body, token, expected) in [
        ("POST", endpoint, "", "invalid", 401),
        ("POST", endpoint, "", "reader", 403),
        ("POST", endpoint, "", "sando-reader", 403),
        ("GET", endpoint, "", "previewer", 405),
        (
            "POST",
            "/api/v1/sando/policies/preview?extra=1",
            "",
            "previewer",
            400,
        ),
        ("POST", endpoint, "{}", "previewer", 400),
        ("POST", endpoint, "", "previewer", 422),
    ] {
        assert_eq!(
            fixture.request(method, route, body, "", token, "").await.0,
            expected
        );
    }
    let permissions = netcontrol_core::PERMISSIONS
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>();
    let commit = |config: netcontrol_core::Config| {
        let mut engine = engine.lock().unwrap();
        let revision = engine.committed_revision();
        let submitted = engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "test",
            &permissions,
            &serde_json::to_vec(
                &json!({"base_revision":revision,"confirm_timeout_seconds":30,"config":config}),
            )
            .unwrap(),
        );
        assert_eq!(submitted.status, 202, "{}", submitted.body);
        let confirmed = engine.request(
            "POST",
            &format!(
                "/api/v1/transactions/{}/confirm",
                submitted.body["id"].as_str().unwrap()
            ),
            "",
            "test",
            &permissions,
            &[],
        );
        assert_eq!(confirmed.status, 200, "{}", confirmed.body);
    };
    let mut config = engine.lock().unwrap().saved_configuration().clone();
    config.sando.api_url = source.clone();
    config.firewall.policies = Some(serde_json::from_value(json!({
                    "hosts":[{"id":"camera","name":"Camera","addresses":["192.0.2.10"],"policy":"drop","rules":[
                        {"destination":"198.51.100.1/32","action":"drop"},
                        {"destination":"198.51.100.2/32","action":"accept","origin":"import","import_source":"other"},
                        {"destination":"198.51.100.3/32","action":"accept","origin":"import","import_source":"sando"}
                    ]}],
                    "interfaces":[]
                })).unwrap());
    commit(config.clone());
    let revision = engine.lock().unwrap().committed_revision();
    let transactions = engine
        .lock()
        .unwrap()
        .request("GET", "/api/v1/transactions", "", "test", &permissions, &[])
        .body;
    let status = manager.status().unwrap();
    let initial_entries = upstream.lock().unwrap().2.clone();
    for (entries, imported, skipped) in [
        (initial_entries.clone(), 1, 1),
        (json!([]), 0, 0),
        (
            json!([{"src_ip":"192.0.2.10","dst_ip":"*","protocol":1,"dst_port":"*"}]),
            1,
            0,
        ),
    ] {
        upstream.lock().unwrap().2 = entries;
        let reply = fixture
            .request("POST", endpoint, "", "", "previewer", "")
            .await;
        assert_eq!(reply.0, 200, "{}", reply.2);
        assert_eq!(reply.1["cache-control"], "no-store");
        assert!(reply.1.get("location").is_none());
        assert_eq!(reply.2["base_revision"], json!(revision));
        assert_eq!(reply.2["source_url"], source);
        assert_eq!(reply.2["etag"], "\"preview\"");
        assert_eq!(reply.2["imported_count"], imported);
        assert_eq!(reply.2["skipped_count"], skipped);
        assert_eq!(reply.2["changed"], true);
        let preview: netcontrol_core::Config =
            serde_json::from_value(reply.2["config"].clone()).unwrap();
        let rules = &preview.firewall.policies.as_ref().unwrap().hosts[0].rules;
        assert_eq!(rules.len(), 2 + imported as usize);
        assert_eq!(
            &rules[..2],
            &config.firewall.policies.as_ref().unwrap().hosts[0].rules[..2]
        );
        let mut expected = config.clone();
        expected.firewall.policies.as_mut().unwrap().hosts[0].rules = rules.clone();
        assert_eq!(preview, expected);
        assert_eq!(engine.lock().unwrap().saved_configuration(), &config);
        assert_eq!(engine.lock().unwrap().committed_revision(), revision);
        assert_eq!(manager.status().unwrap(), status);
        assert_eq!(
            engine
                .lock()
                .unwrap()
                .request("GET", "/api/v1/transactions", "", "test", &permissions, &[])
                .body,
            transactions
        );
        assert!(!fixture.path.join("sando.json").exists());
    }
    for (http_status, etag, body) in [
        (StatusCode::OK, None, json!([])),
        (StatusCode::OK, Some("\"preview\"".into()), json!({})),
        (
            StatusCode::NOT_MODIFIED,
            Some("\"preview\"".into()),
            json!([]),
        ),
        (StatusCode::INTERNAL_SERVER_ERROR, None, json!([])),
    ] {
        *upstream.lock().unwrap() = (http_status, etag, body);
        assert_eq!(
            fixture
                .request("POST", endpoint, "", "", "previewer", "")
                .await
                .0,
            503
        );
        assert_eq!(engine.lock().unwrap().saved_configuration(), &config);
        assert_eq!(manager.status().unwrap(), status);
    }
    *upstream.lock().unwrap() = (
        StatusCode::OK,
        Some("\"preview\"".into()),
        json!([{"src_ip":"*"}]),
    );
    let invalid = fixture
        .request("POST", endpoint, "", "", "previewer", "")
        .await;
    assert_eq!(invalid.0, 422);
    assert_eq!(engine.lock().unwrap().saved_configuration(), &config);
    assert_eq!(engine.lock().unwrap().committed_revision(), revision);
    assert_eq!(manager.status().unwrap(), status);
    *upstream.lock().unwrap() = (StatusCode::OK, Some("\"preview\"".into()), initial_entries);
    let staged = fixture
        .request("POST", endpoint, "", "", "previewer", "")
        .await;
    assert_eq!(staged.0, 200);
    config = serde_json::from_value(staged.2["config"].clone()).unwrap();
    commit(config.clone());
    let committed = engine.lock().unwrap().committed_revision();
    let unchanged = fixture
        .request("POST", endpoint, "", "", "previewer", "")
        .await;
    assert_eq!(unchanged.0, 200);
    assert_eq!(unchanged.2["changed"], false);
    assert_eq!(unchanged.2["config"], json!(config));
    assert_eq!(engine.lock().unwrap().committed_revision(), committed);
    assert!(!config.sando.sync_enabled);
    assert!(!config.sando.policy_sync_enabled);
    assert_eq!(manager.status().unwrap(), status);

    let pending_id = {
        let mut locked = engine.lock().unwrap();
        let pending = locked.request(
            "POST",
            "/api/v1/transactions",
            "",
            "test",
            &permissions,
            &serde_json::to_vec(
                &json!({"base_revision":committed,"confirm_timeout_seconds":30,"config":config}),
            )
            .unwrap(),
        );
        assert_eq!(pending.status, 202);
        pending.body["id"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        fixture
            .request("POST", endpoint, "", "", "previewer", "")
            .await
            .0,
        409
    );
    let rolled_back = engine.lock().unwrap().request(
        "POST",
        &format!("/api/v1/transactions/{pending_id}/rollback"),
        "",
        "test",
        &permissions,
        &[],
    );
    assert_eq!(rolled_back.status, 200);
    *upstream.lock().unwrap() = (StatusCode::OK, Some("\"preview\"".into()), json!([]));
    gated.store(true, Ordering::SeqCst);
    let pending = tokio::spawn({
        let fixture = fixture.clone();
        async move {
            fixture
                .request("POST", endpoint, "", "", "previewer", "")
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    assert_eq!(
        fixture
            .request("POST", endpoint, "", "", "previewer", "")
            .await
            .0,
        429
    );
    config.firewall.policies.as_mut().unwrap().hosts[0].name = "Updated camera".into();
    commit(config.clone());
    release.notify_one();
    assert_eq!(pending.await.unwrap().0, 409);
    assert_eq!(engine.lock().unwrap().saved_configuration(), &config);
    assert_eq!(manager.status().unwrap(), status);
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn software_upgrade_requires_permission_and_validates_versions_when_disabled() {
    use netcontrold::http::Credential;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".test-data")
        .join(secret("").unwrap());
    fs::create_dir_all(&path).unwrap();
    let engine = Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap();
    let fixture = Fixture {
        path,
        router: router(App::new(
            Arc::new(Mutex::new(engine)),
            Authentication::Scoped(vec![
                Credential {
                    name: "reader".into(),
                    token_sha256: netcontrold::identity::digest("reader"),
                    permissions: vec!["state.read".into()],
                },
                Credential {
                    name: "upgrader".into(),
                    token_sha256: netcontrold::identity::digest("upgrader"),
                    permissions: vec!["system.upgrade".into()],
                },
            ]),
            false,
        )),
    };
    let endpoint = "/api/v1/system/upgrade";
    assert_eq!(
        fixture
            .request("GET", endpoint, "", "", "", "allowed")
            .await
            .0,
        401
    );
    let response = fixture.request("GET", endpoint, "", "", "reader", "").await;
    assert_eq!(response.0, 200);
    assert_eq!(response.2["enabled"], false);
    assert!(response.2["last_successful_version"].is_null());
    let latest = fixture
        .request("GET", "/api/v1/revisions/latest", "", "", "reader", "")
        .await;
    assert_eq!(latest.0, 200);
    assert_eq!(latest.2["revision"], serde_json::json!(test_revision(0)));
    assert_eq!(
        latest.2["config"]["software"],
        serde_json::json!(netcontrol_core::SoftwareMetadata::default())
    );
    assert_eq!(
        fixture
            .request(
                "POST",
                endpoint,
                r#"{"version":"2026.10.29.2"}"#,
                "",
                "reader",
                ""
            )
            .await
            .0,
        403
    );
    assert_eq!(
        fixture
            .request("GET", endpoint, "", "", "upgrader", "")
            .await
            .0,
        403
    );
    assert_eq!(
        fixture
            .request("PUT", endpoint, "", "", "reader", "")
            .await
            .0,
        405
    );
    for body in [
        "",
        "{}",
        r#"{"version":"latest"}"#,
        r#"{"version":"1.2.3"}"#,
        r#"{"version":"2026.02.29.1"}"#,
        r#"{"version":"2026.10.29.0"}"#,
        r#"{"version":"../1.2.3"}"#,
        r#"{"version":"v1.2.3"}"#,
        r#"{"version":"1.2.3","url":"https://example.invalid"}"#,
        r#"{"version":"1.2.3","version":"1.2.4"}"#,
    ] {
        assert_eq!(
            fixture
                .request("POST", endpoint, body, "", "upgrader", "")
                .await
                .0,
            400
        );
    }
    assert_eq!(
        fixture
            .request(
                "POST",
                endpoint,
                r#"{"version":"2026.10.29.2"}"#,
                "",
                "upgrader",
                ""
            )
            .await
            .0,
        503
    );
    assert_eq!(
        fixture
            .request(
                "GET",
                "/api/v1/system/upgrade?limit=1",
                "",
                "",
                "reader",
                ""
            )
            .await
            .0,
        400
    );
}

#[tokio::test]
async fn software_release_check_requires_permission_and_rejects_duplicate_or_unavailable_workers() {
    use netcontrold::{http::Credential, updates::release_check_channel};
    for enabled in [false, true] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".test-data")
            .join(secret("").unwrap());
        fs::create_dir_all(&path).unwrap();
        let engine = Engine::open(&path.join("state.json"), Box::new(Simulator::new())).unwrap();
        let mut app = App::new(
            Arc::new(Mutex::new(engine)),
            Authentication::Scoped(vec![
                Credential {
                    name: "reader".into(),
                    token_sha256: netcontrold::identity::digest("reader"),
                    permissions: vec!["state.read".into()],
                },
                Credential {
                    name: "upgrader".into(),
                    token_sha256: netcontrold::identity::digest("upgrader"),
                    permissions: vec!["system.upgrade".into()],
                },
            ]),
            false,
        );
        let (control, requests) = release_check_channel();
        if enabled {
            App::attach_release_checks(&mut app, control).unwrap();
        }
        let fixture = Fixture {
            path,
            router: router(app),
        };
        let endpoint = "/api/v1/system/upgrade/check";
        assert_eq!(
            fixture.request("POST", endpoint, "", "", "", "").await.0,
            401
        );
        assert_eq!(
            fixture
                .request("POST", endpoint, "", "", "reader", "")
                .await
                .0,
            403
        );
        assert_eq!(
            fixture
                .request("GET", endpoint, "", "", "upgrader", "")
                .await
                .0,
            405
        );
        assert_eq!(
            fixture
                .request(
                    "POST",
                    &format!("{endpoint}?force=true"),
                    "",
                    "",
                    "upgrader",
                    ""
                )
                .await
                .0,
            400
        );
        for body in ["{}", "null", r#"{"repository":"example/other"}"#] {
            assert_eq!(
                fixture
                    .request("POST", endpoint, body, "", "upgrader", "")
                    .await
                    .0,
                400
            );
        }
        let before = fixture
            .request("GET", "/api/v1/revisions/latest", "", "", "reader", "")
            .await;
        let reply = fixture
            .request("POST", endpoint, "", "", "upgrader", "")
            .await;
        if enabled {
            assert_eq!(reply.0, 202, "{}", reply.2);
            assert_eq!(reply.2, json!({"status":"check_requested"}));
            assert_eq!(reply.1["location"], "/api/v1/revisions/latest");
            assert_eq!(
                fixture
                    .request("POST", endpoint, "", "", "upgrader", "")
                    .await
                    .0,
                409
            );
        } else {
            assert_eq!(reply.0, 503);
        }
        let after = fixture
            .request("GET", "/api/v1/revisions/latest", "", "", "reader", "")
            .await;
        assert_eq!(after.2, before.2);
        drop(requests);
        assert_eq!(
            fixture
                .request("POST", endpoint, "", "", "upgrader", "")
                .await
                .0,
            503
        );
    }
}

#[tokio::test]
async fn complete_onboarding_revocation_logout_and_login() {
    let f = Fixture::new(false);
    let origin = "http://device.test";
    let (_, _, status) = f.request("GET", "/auth/status", "", "", "", origin).await;
    assert_eq!(
        status,
        json!({"stage":"account","authenticated":false,"configured":false,"username":""})
    );
    let cookie = f.setup(origin).await;
    assert_eq!(
        f.request(
            "POST",
            "/auth/setup",
            r#"{"username":"other","password":"another long password"}"#,
            "",
            "",
            origin
        )
        .await
        .0,
        409
    );
    assert_eq!(
        f.request(
            "POST",
            "/auth/complete",
            r#"{"saved":true}"#,
            &cookie,
            "",
            origin
        )
        .await
        .0,
        409
    );
    let (status, _, key) = f
        .request(
            "POST",
            "/auth/keys",
            r#"{"name":"dashboard"}"#,
            &cookie,
            "",
            origin,
        )
        .await;
    assert_eq!(status, 201);
    let token = key["token"].as_str().unwrap();
    assert_eq!(token.len(), 67);
    assert_eq!(
        f.request("GET", "/api/v1/state", "", "", token, origin)
            .await
            .0,
        401
    );
    assert_eq!(
        f.request(
            "POST",
            "/auth/complete",
            r#"{"saved":false}"#,
            &cookie,
            "",
            origin
        )
        .await
        .0,
        400
    );
    assert_eq!(
        f.request(
            "POST",
            "/auth/complete",
            r#"{"saved":true}"#,
            &cookie,
            "",
            origin
        )
        .await
        .0,
        200
    );
    let (status, headers, _) = f
        .request("GET", "/api/v1/state", "", "", token, origin)
        .await;
    assert_eq!(status, 200);
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert_eq!(
        f.request("GET", "/api/v1/state", "", &cookie, "", origin)
            .await
            .0,
        401
    );
    assert_eq!(
        f.request("GET", "/auth/keys", "", "", token, origin)
            .await
            .0,
        401
    );
    let (_, headers, list) = f
        .request("GET", "/auth/keys", "", &cookie, "", origin)
        .await;
    assert!(!headers.contains_key("access-control-allow-origin"));
    assert!(!list.to_string().contains(token));
    assert!(!list.to_string().contains("hash"));
    assert_eq!(list["keys"][0]["masked"].as_str().unwrap().len(), 10);
    assert_eq!(
        f.request(
            "POST",
            "/auth/keys",
            r#"{"name":"dashboard"}"#,
            &cookie,
            "",
            origin
        )
        .await
        .0,
        400
    );
    let path = format!("/auth/keys/{}", key["key"]["id"].as_str().unwrap());
    assert_eq!(
        f.request("DELETE", &path, "", &cookie, "", origin).await.0,
        200
    );
    assert_eq!(
        f.request("GET", "/api/v1/state", "", "", token, origin)
            .await
            .0,
        401
    );
    assert_eq!(
        f.request("DELETE", &path, "", &cookie, "", origin).await.0,
        404
    );
    assert_eq!(
        f.request("POST", "/auth/logout", "{}", &cookie, "", origin)
            .await
            .0,
        200
    );
    assert_eq!(
        f.request("GET", "/auth/keys", "", &cookie, "", origin)
            .await
            .0,
        401
    );
    assert_eq!(
        f.request(
            "POST",
            "/auth/login",
            r#"{"username":"admin","password":"wrong"}"#,
            "",
            "",
            origin
        )
        .await
        .0,
        401
    );
    assert_eq!(
        f.request(
            "POST",
            "/auth/login",
            r#"{"username":"admin","password":"a unique test password"}"#,
            "",
            "",
            origin
        )
        .await
        .0,
        200
    );
    let disk = fs::read_to_string(f.path.join("identity.json")).unwrap();
    assert!(!disk.contains(token));
    assert!(!disk.contains("a unique test password"));
    assert!(!disk.contains(cookie.split('=').nth(1).unwrap()));
    assert!(disk.contains("$argon2id$"));
}

#[tokio::test]
async fn same_origin_json_cookies_limits_and_security_headers() {
    for tls in [false, true] {
        let f = Fixture::new(tls);
        let origin = if tls {
            "https://device.test"
        } else {
            "http://device.test"
        };
        for bad in [
            "",
            "https://evil.test",
            "http://device.test.evil.test",
            if tls {
                "http://device.test"
            } else {
                "https://device.test"
            },
        ] {
            assert_eq!(
                f.request("POST", "/auth/setup", "{}", "", "", bad).await.0,
                403
            );
        }
        for body in [
            r#"{"unexpected":true}"#.to_owned(),
            "{} {}".to_owned(),
            "x".repeat(4097),
        ] {
            let (status, _, error) = f
                .request("POST", "/auth/setup", &body, "", "", origin)
                .await;
            assert_eq!(status, 400);
            assert!(error.get("error").unwrap().is_string());
            assert!(error.get("transaction").is_none());
        }
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/setup")
                    .header("host", "device.test")
                    .header("origin", origin)
                    .header("content-type", "text/plain")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let payload = r#"{"username":"admin","password":"a unique test password"}"#;
        let boundary_body = format!("{payload}{}", " ".repeat(4096 - payload.len()));
        let (status, headers, _) = f
            .request("POST", "/auth/setup", &boundary_body, "", "", origin)
            .await;
        assert_eq!(status, 200);
        let cookie = headers["set-cookie"].to_str().unwrap();
        for expected in ["HttpOnly", "SameSite=Strict", "Path=/auth/", "Max-Age=1800"] {
            assert!(cookie.contains(expected));
        }
        assert_eq!(cookie.contains("; Secure"), tls);
        assert_eq!(headers.contains_key("strict-transport-security"), tls);
        for asset in ["/", "/app.js", "/style.css"] {
            let (status, headers, _) = f.request("GET", asset, "", "", "", origin).await;
            assert_eq!(status, 200);
            assert!(headers.contains_key("content-security-policy"));
            assert_eq!(headers["cache-control"], "no-store");
        }
        assert_eq!(f.request("POST", "/", "", "", "", origin).await.0, 405);
    }
}

#[tokio::test]
async fn login_rate_limit_and_api_error_shape() {
    let f = Fixture::new(false);
    for _ in 0..10 {
        assert_eq!(
            f.request(
                "POST",
                "/auth/login",
                r#"{"username":"unknown","password":"incorrect"}"#,
                "",
                "",
                "http://device.test"
            )
            .await
            .0,
            401
        );
    }
    let (status, headers, _) = f
        .request("POST", "/auth/login", "{}", "", "", "http://device.test")
        .await;
    assert_eq!(status, 429);
    assert_eq!(headers["retry-after"], "60");
    let (status, headers, body) = f
        .request("GET", "/api/v1/state", "", "", "", "https://foreign.test")
        .await;
    assert_eq!(status, 401);
    assert_eq!(headers["www-authenticate"], "Bearer");
    assert_eq!(
        headers["access-control-expose-headers"],
        "Location, WWW-Authenticate, Retry-After, ETag, Content-Encoding"
    );
    assert_eq!(
        body,
        json!({"error":"valid API key required","transaction":null})
    );
}

#[tokio::test]
async fn cors_preflight_is_unauthenticated_and_strictly_scoped() {
    let f = Fixture::new(false);
    for (method, requested_headers, status) in [
        ("GET", "Authorization, Content-Type", 204),
        ("POST", "authorization,content-type", 204),
        ("DELETE", "Authorization", 204),
        ("PUT", "Authorization", 405),
        ("POST", "X-Other", 400),
    ] {
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/state")
                    .header("origin", "https://other.test")
                    .header("access-control-request-method", method)
                    .header("access-control-request-headers", requested_headers)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        assert_eq!(
            response.headers()["access-control-allow-methods"],
            "GET, POST, DELETE"
        );
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-credentials")
        );
    }

    for path in ["/auth/status", "/", "/api/other"] {
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri(path)
                    .header("origin", "https://other.test")
                    .header("access-control-request-method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-origin")
        );
    }
}

#[tokio::test]
async fn scoped_credentials_permissions_and_api_body_limit() {
    use netcontrold::{http::load_credentials, identity::digest};
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".test-data")
        .join(secret("").unwrap());
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("auth.json");
    let token = secret("nc_").unwrap();
    let input = json!({"schema":1,"credentials":[{"name":"read-only","token_sha256":digest(&token),"permissions":["state.read"]}]});
    fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let credentials = load_credentials(&path).unwrap();
    let engine = Engine::open(&dir.join("state.json"), Box::new(Simulator::new())).unwrap();
    let app = router(App::new(
        Arc::new(Mutex::new(engine)),
        Authentication::Scoped(credentials),
        false,
    ));
    for (method, path, body, status) in [
        ("GET", "/api/v1/state", String::new(), 200),
        ("GET", "/api/v1/interfaces/discovered", String::new(), 200),
        ("GET", "/api/v1/statistics/performance", String::new(), 200),
        (
            "GET",
            "/api/v1/statistics/performance",
            "{}".to_owned(),
            400,
        ),
        ("GET", "/api/v1/interface-capabilities", String::new(), 200),
        (
            "GET",
            "/api/v1/interface-capabilities?unexpected=1",
            String::new(),
            400,
        ),
        (
            "GET",
            "/api/v1/interface-capabilities",
            "{}".to_owned(),
            400,
        ),
        ("POST", "/api/v1/interface-capabilities", String::new(), 405),
        (
            "GET",
            "/api/v1/interface-capabilities/refresh",
            String::new(),
            403,
        ),
        (
            "GET",
            "/api/v1/interfaces/discovered?unexpected=1",
            String::new(),
            400,
        ),
        (
            "POST",
            "/api/v1/interfaces/discovered",
            "{}".to_owned(),
            405,
        ),
        ("GET", "/api/v1/state", "x".repeat(1 << 20), 200),
        ("GET", "/api/v1/state", "x".repeat((1 << 20) + 1), 400),
        ("POST", "/api/v1/transactions", "{}".to_owned(), 403),
        (
            "POST",
            "/api/v1/transactions",
            "x".repeat((1 << 20) + 1),
            400,
        ),
        ("GET", "/auth/status", String::new(), 404),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
    }
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/api/v1/state")
                .header("origin", "https://other.test")
                .header("access-control-request-method", "GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    drop(app);
    let invalid: Vec<Value> = vec![
        json!([]),
        json!({"schema":2,"credentials":input["credentials"]}),
        json!({"schema":1,"credentials":[]}),
        json!({"schema":1,"credentials":[input["credentials"][0],input["credentials"][0]]}),
        json!({"schema":1,"credentials":[{"name":"invalid","token_sha256":digest(&token),"permissions":["unknown"]}]}),
        json!({"schema":1,"credentials":[{"name":"invalid","token_sha256":digest(&token),"permissions":["state.read","state.read"]}]}),
    ];
    for value in invalid {
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(load_credentials(&path).is_err());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn native_tls_listener_handshake_and_secure_cookie() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let certificate = rcgen::generate_simple_self_signed(vec!["device.test".to_owned()]).unwrap();
    let config = axum_server::tls_rustls::RustlsConfig::from_pem(
        certificate.cert.pem().into_bytes(),
        certificate.key_pair.serialize_pem().into_bytes(),
    )
    .await
    .unwrap();
    let f = Fixture::new(true);
    let service = f.router.clone().into_make_service();
    let handle = axum_server::Handle::<std::net::SocketAddr>::new();
    let server_handle = handle.clone();
    let server = tokio::spawn(async move {
        axum_server::bind_rustls("127.0.0.1:0".parse().unwrap(), config)
            .handle(server_handle)
            .serve(service)
            .await
            .unwrap();
    });
    let address = tokio::time::timeout(std::time::Duration::from_secs(5), handle.listening())
        .await
        .unwrap()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut stream = connector
        .connect(
            rustls::pki_types::ServerName::try_from("device.test").unwrap(),
            stream,
        )
        .await
        .unwrap();
    let body = r#"{"username":"admin","password":"a unique test password"}"#;
    stream.write_all(format!("POST /auth/setup HTTP/1.1\r\nHost: device.test\r\nOrigin: https://device.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_end(&mut bytes),
    )
    .await
    .unwrap()
    .unwrap();
    handle.graceful_shutdown(Some(std::time::Duration::from_secs(1)));
    server.await.unwrap();
    let response = String::from_utf8(bytes).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("HttpOnly; SameSite=Strict; Secure"));
}

#[tokio::test]
async fn concurrent_account_claims_have_one_winner() {
    let f = Fixture::new(false);
    let body = r#"{"username":"admin","password":"a unique test password"}"#;
    let (first, second) = tokio::join!(
        f.request("POST", "/auth/setup", body, "", "", "http://device.test"),
        f.request("POST", "/auth/setup", body, "", "", "http://device.test"),
    );
    let mut codes = [first.0, second.0];
    codes.sort();
    assert_eq!(codes, [200, 409]);
}

#[tokio::test]
async fn persistence_failures_are_sanitized_and_fail_closed() {
    let f = Fixture::new(false);
    let origin = "http://device.test";
    let cookie = f.setup(origin).await;
    let (_, _, created) = f
        .request(
            "POST",
            "/auth/keys",
            r#"{"name":"saved"}"#,
            &cookie,
            "",
            origin,
        )
        .await;
    let key = created["token"].as_str().unwrap();
    assert_eq!(
        f.request(
            "POST",
            "/auth/complete",
            r#"{"saved":true}"#,
            &cookie,
            "",
            origin
        )
        .await
        .0,
        200
    );
    let path = f.path.join("identity.json");
    let saved = f.path.join("saved-identity.json");
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    let (status, _, error) = f
        .request(
            "POST",
            "/auth/keys",
            r#"{"name":"unsaved"}"#,
            &cookie,
            "",
            origin,
        )
        .await;
    assert_eq!(status, 500);
    assert_eq!(error, json!({"error":"credential service unavailable"}));
    assert_eq!(
        f.request("GET", "/auth/status", "", &cookie, "", origin)
            .await
            .0,
        500
    );
    let (status, headers, error) = f.request("GET", "/api/v1/state", "", "", key, origin).await;
    assert_eq!(status, 503);
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert_eq!(
        error,
        json!({"error":"credential store unavailable","transaction":null})
    );
    fs::remove_dir(&path).unwrap();
    fs::rename(saved, path).unwrap();
}
