#[cfg(test)]
fn test_revision(index: u32) -> crate::Version {
    format!("{}.{}", chrono::Utc::now().format("%Y.%m.%d"), index + 1)
        .parse()
        .unwrap()
}

use super::*;
use crate::{Simulator, SystemConfig};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

struct Fixture {
    dir: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let dir = PathBuf::from("target").join("core-tests").join(format!(
            "{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
    fn path(&self) -> PathBuf {
        self.dir.join("state.json")
    }
    fn engine(&self) -> Engine {
        Engine::open(&self.path(), Box::new(Simulator::new())).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn all() -> Vec<String> {
    PERMISSIONS.iter().map(|s| s.to_string()).collect()
}

#[test]
fn separate_log_apis_require_logs_permission_and_preserve_state() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let expected = json!({"entries":[{"sequence":"1","timestamp":"2026-11-11T00:00:00Z","message":"synthetic"}],"next_cursor":"0123456789abcdef0123456789abcdef:1","gap":false,"reset":false,"has_more":false});
    faults.lock().unwrap().log_response = Some(expected.clone());
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let saved = fs::read(fixture.path()).unwrap();
    for source in ["syslog", "netcontrol", "performance"] {
        let path = format!("/api/v1/logs/{source}");
        for (actor, permissions, method, query, body, status) in [
            ("", vec!["logs.read".into()], "GET", "", "", 401),
            ("reader", vec!["state.read".into()], "GET", "", "", 403),
            (
                "reader",
                vec!["firewall.logs.read".into()],
                "GET",
                "",
                "",
                403,
            ),
            ("reader", vec!["logs.read".into()], "POST", "", "", 405),
            ("reader", vec!["logs.read".into()], "GET", "", "{}", 400),
            (
                "reader",
                vec!["logs.read".into()],
                "GET",
                "unknown=1",
                "",
                400,
            ),
            (
                "reader",
                vec!["logs.read".into()],
                "GET",
                "limit=501",
                "",
                400,
            ),
            (
                "reader",
                vec!["logs.read".into()],
                "GET",
                "cursor=0123456789abcdef0123456789abcdef:999",
                "",
                400,
            ),
            (
                "reader",
                vec!["logs.read".into()],
                "GET",
                "limit=1",
                "",
                200,
            ),
        ] {
            let reply = engine.request(method, &path, query, actor, &permissions, body.as_bytes());
            assert_eq!(reply.status, status, "{source}: {}", reply.body);
            if status == 200 {
                assert_eq!(reply.body, expected);
            }
        }
    }
    assert_eq!(
        faults.lock().unwrap().log_sources,
        [
            "syslog",
            "syslog",
            "netcontrol",
            "netcontrol",
            "performance",
            "performance"
        ]
    );
    faults.lock().unwrap().log_response = None;
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/logs/performance",
                "",
                "reader",
                &["logs.read".into()],
                &[]
            )
            .status,
        503
    );
    let simulator_fixture = Fixture::new();
    assert_eq!(
        simulator_fixture
            .engine()
            .request(
                "GET",
                "/api/v1/logs/performance",
                "",
                "reader",
                &["logs.read".into()],
                &[]
            )
            .status,
        503
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), saved);
}

#[test]
fn performance_log_purge_requires_delete_permission_and_preserves_configuration() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let saved = fs::read(fixture.path()).unwrap();
    let path = "/api/v1/logs/performance";
    for (actor, permissions, query, body, status) in [
        ("", vec!["logs.delete".into()], "", "", 401),
        ("reader", vec!["logs.read".into()], "", "", 403),
        ("reader", vec!["state.read".into()], "", "", 403),
        ("operator", vec!["logs.delete".into()], "limit=100", "", 400),
        ("operator", vec!["logs.delete".into()], "cursor=x", "", 400),
        ("operator", vec!["logs.delete".into()], "", "{}", 400),
        ("operator", vec!["logs.delete".into()], "", "", 200),
        ("operator", vec!["logs.delete".into()], "", "", 200),
    ] {
        let reply = engine.request("DELETE", path, query, actor, &permissions, body.as_bytes());
        assert_eq!(reply.status, status, "{}", reply.body);
        if status == 200 {
            assert_eq!(reply.body, json!({"source":"performance","purged":true}));
        }
    }
    assert_eq!(faults.lock().unwrap().performance_purges, 2);
    for source in ["syslog", "netcontrol"] {
        assert_eq!(
            engine
                .request(
                    "DELETE",
                    &format!("/api/v1/logs/{source}"),
                    "",
                    "operator",
                    &all(),
                    &[]
                )
                .status,
            405
        );
    }
    faults.lock().unwrap().fail_performance_purge = true;
    assert_eq!(
        engine
            .request("DELETE", path, "", "operator", &all(), &[])
            .status,
        503
    );
    let simulator_fixture = Fixture::new();
    assert_eq!(
        simulator_fixture
            .engine()
            .request("DELETE", path, "", "operator", &all(), &[])
            .status,
        503
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), saved);
}

#[test]
fn dhcp_relay_diagnostics_api_is_authorized_validated_and_read_only() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let expected = json!({"events":[],"next_cursor":"0123456789abcdef0123456789abcdef:0","gap":false,"reset":false});
    faults.lock().unwrap().dhcp_relay_log_response = Some(expected.clone());
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let saved = fs::read(fixture.path()).unwrap();
    let path = "/api/v1/services/dhcp-relay/log";
    for (actor, permissions, method, query, body, status) in [
        ("", vec!["state.read".into()], "GET", "", "", 401),
        ("reader", vec![], "GET", "", "", 403),
        ("reader", vec!["state.read".into()], "POST", "", "", 405),
        (
            "reader",
            vec!["state.read".into()],
            "GET",
            "limit=501",
            "",
            400,
        ),
        (
            "reader",
            vec!["state.read".into()],
            "GET",
            "unknown=1",
            "",
            400,
        ),
        ("reader", vec!["state.read".into()], "GET", "", "{}", 400),
        (
            "reader",
            vec!["state.read".into()],
            "GET",
            "interface=lan&limit=1",
            "",
            200,
        ),
        (
            "reader",
            vec!["state.read".into()],
            "GET",
            "cursor=0123456789abcdef0123456789abcdef:999",
            "",
            400,
        ),
    ] {
        let reply = engine.request(method, path, query, actor, &permissions, body.as_bytes());
        assert_eq!(reply.status, status, "{}", reply.body);
        if status == 200 {
            assert_eq!(reply.body, expected);
        }
    }
    assert_eq!(faults.lock().unwrap().dhcp_relay_log_calls, 2);
    faults.lock().unwrap().dhcp_relay_log_response = None;
    assert_eq!(
        engine
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .status,
        503
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), saved);

    let simulator_fixture = Fixture::new();
    let mut simulator = simulator_fixture.engine();
    let statistics = "/api/v1/statistics/dhcp-relay";
    let reply = simulator.request("GET", statistics, "", "reader", &["state.read".into()], &[]);
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.body["totals"], Value::Null);
    assert_eq!(reply.body["worker"]["state"], "simulated");
    for (method, query, body, status) in [
        ("GET", "unknown=1", "", 400),
        ("GET", "", "{}", 400),
        ("POST", "", "", 405),
    ] {
        assert_eq!(
            simulator
                .request(
                    method,
                    statistics,
                    query,
                    "reader",
                    &["state.read".into()],
                    body.as_bytes()
                )
                .status,
            status
        );
    }
    assert_eq!(
        simulator
            .request("GET", statistics, "", "reader", &[], &[])
            .status,
        403
    );
    assert_eq!(
        simulator
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .status,
        503
    );
}

#[test]
fn deny_log_retrieval_is_separate_authorized_validated_and_read_only() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let expected = json!({"records":[],"capture":{"status":"capturing","error":null}});
    faults.lock().unwrap().deny_log_response = Some(expected.clone());
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let bytes = fs::read(fixture.path()).unwrap();
    for (actor, permissions, method, query, body, status) in [
        ("", vec!["firewall.logs.read".into()], "GET", "", "", 401),
        ("reader", vec!["state.read".into()], "GET", "", "", 403),
        ("writer", vec!["firewall.write".into()], "GET", "", "", 403),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "DELETE",
            "",
            "",
            405,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "limit=501",
            "",
            400,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "",
            "{}",
            400,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "limit=1&chain=input",
            "",
            200,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "include_broadcast=true&include_tcp_closures=true",
            "",
            200,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "include_broadcast=false&include_tcp_closures=false",
            "",
            200,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "include_tcp_closures=1",
            "",
            400,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "tag=ipv4_broadcast&exclude_tags=tcp_finish,tcp_reset",
            "",
            400,
        ),
        (
            "logger",
            vec!["firewall.logs.read".into()],
            "GET",
            "exclude_tags=tcp_finish,unknown",
            "",
            400,
        ),
    ] {
        let reply = engine.request(
            method,
            "/api/v1/firewall/deny-log",
            query,
            actor,
            &permissions,
            body.as_bytes(),
        );
        assert_eq!(reply.status, status);
        if status == 200 {
            assert_eq!(reply.body, expected);
        }
    }
    assert_eq!(faults.lock().unwrap().deny_log_calls, 3);
    assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    faults.lock().unwrap().deny_log_response = None;
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/firewall/deny-log",
                "",
                "logger",
                &["firewall.logs.read".into()],
                &[]
            )
            .status,
        503
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    let simulator_fixture = Fixture::new();
    let mut simulator = simulator_fixture.engine();
    let reply = simulator.request(
        "GET",
        "/api/v1/firewall/deny-log",
        "",
        "logger",
        &["firewall.logs.read".into()],
        &[],
    );
    assert_eq!(reply.status, 503);
    assert!(
        reply.body["error"]
            .as_str()
            .unwrap()
            .contains("native Linux")
    );
}

fn config() -> Config {
    serde_json::from_value(json!({"interfaces":[{"name":"lan0","kind":"dummy","role":"lan","mtu":1500,"up":true,"addresses":["192.0.2.1/24"]}]})).unwrap()
}
fn request(e: &mut Engine, method: &str, path: &str, body: Value) -> Reply {
    e.request(
        method,
        path,
        "",
        "operator",
        &all(),
        &if method == "GET" && body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        },
    )
}
#[test]
fn transaction_summary_pages_stay_small_with_large_snapshots_and_stable_cursors() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let submitted = submit(&mut engine, config());
    let id = submitted.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut engine, id).status, 200);
    let mut template = engine.state.transactions[id].clone();
    let mut large = config();
    large.firewall.rules = (0..256)
        .map(|_| {
            serde_json::from_value(json!({
                "action":"accept", "metadata":{"description":"x".repeat(2048)}
            }))
            .unwrap()
        })
        .collect();
    large.validate().unwrap();
    template.previous = large.clone();
    template.candidate = large;
    template.description = "Camera ".to_owned() + &"x".repeat(1017);
    engine.state.transactions.clear();
    for index in 0..24 {
        let mut transaction = template.clone();
        transaction.id = format!("{index:032x}");
        engine
            .state
            .transactions
            .insert(transaction.id.clone(), transaction);
    }
    let archive_size = serde_json::to_vec(&engine.state.transactions)
        .unwrap()
        .len();
    assert!(archive_size > 19 * 1024 * 1024, "{archive_size}");
    let first = request(&mut engine, "GET", "/api/v1/transactions", Value::Null);
    assert_eq!(first.status, 200);
    let page_size = serde_json::to_vec(&first.body).unwrap().len();
    assert!(page_size < 48 * 1024, "{page_size}");
    assert_eq!(first.body["transactions"].as_array().unwrap().len(), 20);
    assert_eq!(first.body["transactions"][0]["id"], format!("{:032x}", 23));
    for summary in first.body["transactions"].as_array().unwrap() {
        assert!(summary.get("candidate").is_none());
        assert!(summary.get("previous").is_none());
        assert!(summary.get("error").is_none());
        assert!(summary["has_error"].is_boolean());
    }
    let cursor = first.body["next_cursor"].as_str().unwrap();
    let mut newer = template;
    newer.id = format!("{:032x}", 24);
    engine.state.transactions.insert(newer.id.clone(), newer);
    let second = engine.request(
        "GET",
        "/api/v1/transactions",
        &format!("cursor={cursor}"),
        "reader",
        &all(),
        &[],
    );
    assert_eq!(second.status, 200);
    let rows = second.body["transactions"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["id"], format!("{:032x}", 3));
    assert!(second.body["next_cursor"].is_null());
    let filtered = engine.request(
        "GET",
        "/api/v1/transactions",
        "q=cAmErA&status=committed&limit=1",
        "reader",
        &all(),
        &[],
    );
    assert_eq!(filtered.status, 200);
    assert_eq!(filtered.body["transactions"].as_array().unwrap().len(), 1);
    let empty = engine.request(
        "GET",
        "/api/v1/transactions",
        "q=not-present",
        "reader",
        &all(),
        &[],
    );
    assert_eq!(empty.body, json!({"transactions":[],"next_cursor":null}));
    let detail = request(
        &mut engine,
        "GET",
        &format!("/api/v1/transactions/{:032x}", 0),
        Value::Null,
    );
    assert_eq!(detail.status, 200);
    assert_eq!(
        detail.body["candidate"]["firewall"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        256
    );
    eprintln!("transaction archive {archive_size} bytes; 20-row summary {page_size} bytes");
}

#[test]
fn transaction_summary_polling_preserves_recovery_and_terminal_outcomes() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let initial_generation = engine.transaction_read_generation();
    let submitted = submit(&mut engine, config());
    let id = submitted.body["id"].as_str().unwrap().to_owned();
    assert_ne!(initial_generation, engine.transaction_read_generation());
    let generation = engine.transaction_read_generation();
    for status in [
        "applying",
        "applying_local",
        "rolling_back",
        "recovery_failed",
        "pending_confirmation",
    ] {
        let transaction = engine.state.transactions.get_mut(&id).unwrap();
        transaction.status = status.into();
        transaction.error = if status == "recovery_failed" {
            "rollback unavailable".into()
        } else {
            String::new()
        };
        let active = request(
            &mut engine,
            "GET",
            "/api/v1/transactions/active",
            Value::Null,
        );
        assert_eq!(active.status, 200);
        assert_eq!(active.body["transactions"][0]["status"], status);
        assert_eq!(
            active.body["transactions"][0]["has_error"],
            status == "recovery_failed"
        );
        assert!(active.body["transactions"][0].get("candidate").is_none());
        let known = request(
            &mut engine,
            "GET",
            &format!("/api/v1/transactions/{id}/status"),
            Value::Null,
        );
        assert_eq!(known.status, 200);
        assert_eq!(known.body, active.body["transactions"][0]);
    }
    assert_eq!(generation, engine.transaction_read_generation());
    assert_eq!(confirm(&mut engine, &id).status, 200);
    assert_ne!(generation, engine.transaction_read_generation());
    let active = request(
        &mut engine,
        "GET",
        "/api/v1/transactions/active",
        Value::Null,
    );
    assert_eq!(active.body["transactions"], json!([]));
    let known = request(
        &mut engine,
        "GET",
        &format!("/api/v1/transactions/{id}/status"),
        Value::Null,
    );
    assert_eq!(known.body["status"], "committed");
    assert!(known.body["committed_revision"].is_string());
    let generation = engine.transaction_read_generation();
    drop(engine);
    let engine = fixture.engine();
    assert_ne!(generation, engine.transaction_read_generation());
}

#[test]
fn transaction_summary_reads_reject_invalid_queries_bodies_and_permissions() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    for query in [
        "limit=0",
        "limit=101",
        "limit=bad",
        "limit=1&limit=2",
        "cursor=bad",
        "q=",
        "q=%00",
        "q=%",
        "status=failed",
        "view=summary",
        "unused=1",
    ] {
        assert_eq!(
            engine
                .request("GET", "/api/v1/transactions", query, "reader", &all(), &[])
                .status,
            400,
            "{query}"
        );
    }
    for path in [
        "/api/v1/transactions",
        "/api/v1/transactions/active",
        "/api/v1/transactions/unknown/status",
    ] {
        assert_eq!(engine.request("GET", path, "", "", &all(), &[]).status, 401);
        assert_eq!(
            engine.request("GET", path, "", "reader", &[], &[]).status,
            403
        );
        assert_eq!(
            engine
                .request("GET", path, "", "reader", &all(), b"{}")
                .status,
            400
        );
    }
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/transactions/active",
                "limit=1",
                "reader",
                &all(),
                &[]
            )
            .status,
        400
    );
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/transactions/unknown/status",
                "",
                "reader",
                &all(),
                &[]
            )
            .status,
        404
    );
}
fn submit(e: &mut Engine, c: Config) -> Reply {
    request(
        e,
        "POST",
        "/api/v1/transactions",
        json!({"base_revision":e.state.revision,"confirm_timeout_seconds":30,"description":" Update network ","config":c}),
    )
}

#[test]
fn route_health_tracking_validates_persists_and_rolls_back() {
    let value: Value =
        serde_json::from_str(include_str!("../../../examples/gateway-monitoring.json")).unwrap();
    let mut desired: Config = serde_json::from_value(value["config"].clone()).unwrap();
    desired.interfaces[0].kind = "ethernet".into();
    desired.interfaces[0].vlan = None;
    desired.normalize();
    desired.routes[0].health_monitor = Some("wan1-v4".into());
    desired.validate().unwrap();
    for (name, status) in [
        (Value::Null, 400),
        (json!(17), 400),
        (json!(""), 422),
        (json!("missing"), 422),
        (json!("wan1-v6"), 422),
        (json!("wan2-dhcp"), 422),
    ] {
        let fixture = Fixture::new();
        let mut engine = fixture.engine();
        let mut invalid = serde_json::to_value(&desired).unwrap();
        invalid["routes"][0]["health_monitor"] = name;
        let reply = request(
            &mut engine,
            "POST",
            "/api/v1/transactions",
            json!({"base_revision":test_revision(0),"confirm_timeout_seconds":30,"config":invalid}),
        );
        assert_eq!(reply.status, status, "{}", reply.body);
    }
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let reply = submit(&mut engine, desired.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    let id = reply.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut engine, id).status, 200);
    let runtime = request(&mut engine, "GET", "/api/v1/runtime", Value::Null);
    assert_eq!(runtime.body["capabilities"]["route_health_tracking"], true);
    assert_eq!(runtime.body["route_health"][0]["state"], "simulated");
    assert_eq!(runtime.body["route_health"][0]["monitor"], "wan1-v4");
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(desired.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.saved_configuration(), &desired);
    let mut changed = desired.clone();
    changed.routes[0].health_monitor = None;
    let denied = engine.request(
        "POST",
        "/api/v1/transactions",
        "",
        "operator",
        &all()
            .into_iter()
            .filter(|permission| permission != "routes.write")
            .collect::<Vec<_>>(),
        &serde_json::to_vec(&json!({"base_revision":engine.state.revision,
            "confirm_timeout_seconds":30,"config":changed}))
        .unwrap(),
    );
    assert_eq!(denied.status, 403);
    let reply = submit(&mut engine, changed);
    assert_eq!(reply.status, 202, "{}", reply.body);
    let id = reply.body["id"].as_str().unwrap();
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.saved_configuration(), &desired);
    let mut invalid = desired.clone();
    invalid.gateway_monitors[0].enabled = false;
    assert!(invalid.validate().is_err());
    invalid.routes[0].enabled = false;
    assert!(invalid.validate().is_ok());
    invalid.gateway_monitors.remove(0);
    assert!(invalid.validate().is_err());
}
fn confirm(e: &mut Engine, id: &str) -> Reply {
    request(
        e,
        "POST",
        &format!("/api/v1/transactions/{id}/confirm"),
        Value::Null,
    )
}

#[test]
fn configuration_notifications_cover_confirm_rollback_and_operational_pauses() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut changes = engine.subscribe_configuration();
    let saved = engine.saved_configuration().clone();
    let pending = submit(&mut engine, config());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert!(engine.configuration_busy());
    assert_eq!(*engine.saved_configuration(), saved);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert!(!engine.configuration_busy());

    let committed = engine.saved_configuration().clone();
    let mut candidate = committed.clone();
    candidate.interfaces[0].mtu = 1400;
    let pending = submit(&mut engine, candidate);
    assert_eq!(pending.status, 202);
    changes.borrow_and_update();
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                pending.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert_eq!(*engine.saved_configuration(), committed);

    engine.set_upgrade_maintenance(true).unwrap();
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    engine.set_upgrade_maintenance(true).unwrap();
    assert!(!changes.has_changed().unwrap());
    engine.set_upgrade_maintenance(false).unwrap();
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    engine.begin_restart().unwrap();
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    engine.cancel_restart();
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/runtime", Value::Null).status,
        200
    );
    assert!(!changes.has_changed().unwrap());
}

fn firewall_clear_config(host_policies: bool) -> Config {
    let mut candidate = config();
    candidate.interfaces.push(
        serde_json::from_value(json!({
            "name":"wan0","kind":"dummy","role":"wan","up":true,"mtu":1500,
            "addresses":["198.51.100.1/24"]
        }))
        .unwrap(),
    );
    candidate.firewall = serde_json::from_value(json!({
        "policy":"drop","allow_all_icmp":false,
        "nat":{
            "masquerade":[{"family":"ipv4","out_interface":"wan0","source":"192.0.2.0/24"}],
            "destination_rewrite":[{
                "out_interface":"wan0","protocol":"udp","destination_port":53,
                "target_interface":"lan0","target_address":"192.0.2.53"
            }]
        },
        "input":{"policy":"drop","interfaces":[{
            "interface":"lan0","rules":[{
                "protocol":"tcp","destination_ports":[443],"action":"accept"
            }]
        }]}
    }))
    .unwrap();
    if host_policies {
        candidate.firewall.policies = Some(serde_json::from_value(json!({
            "hosts":[{
                "id":"camera","name":"Camera","addresses":["192.0.2.10"],"policy":"drop",
                "rules":[{"protocol":"tcp","destination_ports":[443],"action":"accept"}]
            }],
            "interfaces":[{
                "interface":"lan0",
                "metadata":{"display_name":"LAN override","description":"Preserved interface metadata"},
                "rules":[{"destination_host":"camera","action":"drop"}]
            }]
        })).unwrap());
    } else {
        candidate.firewall.rules = serde_json::from_value(json!([
            {"source":"192.0.2.0/24","destination":"198.51.100.0/24","action":"accept"}
        ]))
        .unwrap();
    }

    candidate.sando.api_url = "http://sando.example.test".into();
    candidate.sando.sync_enabled = true;
    candidate.validate().unwrap();
    candidate
}

#[test]
fn wireguard_dns_names_persist_and_rollback_through_authorized_transactions() {
    use base64::Engine as _;
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = config();
    candidate.interfaces[0].kind = "wireguard".into();
    candidate.interfaces[0].wireguard = Some(
        serde_json::from_value(json!({
            "key_ref":"wg","listen_port":51820,"peers":[{
                "public_key":base64::engine::general_purpose::STANDARD.encode([1;32]),
                "endpoint":"vpn.example.test:51820","allowed_ips":["192.0.2.2/32"]
            }]
        }))
        .unwrap(),
    );
    let revision = engine.committed_revision();
    let permissions: Vec<_> = all()
        .into_iter()
        .filter(|permission| permission != "wireguard.write")
        .collect();
    let denied = engine.request(
        "POST",
        "/api/v1/transactions",
        "",
        "operator",
        &permissions,
        &serde_json::to_vec(
            &json!({"base_revision":revision,"confirm_timeout_seconds":30,"config":candidate}),
        )
        .unwrap(),
    );
    assert_eq!(denied.status, 403);
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    let endpoint = |config: &Config| {
        config.interfaces[0].wireguard.as_ref().unwrap().peers[0]
            .endpoint
            .clone()
    };
    assert_eq!(
        endpoint(engine.saved_configuration()),
        "vpn.example.test:51820"
    );
    candidate.interfaces[0].wireguard.as_mut().unwrap().peers[0].endpoint =
        "other.example.test:51820".into();
    let changed = submit(&mut engine, candidate.clone());
    assert_eq!(changed.status, 202, "{}", changed.body);
    let id = changed.body["id"].as_str().unwrap().to_string();
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(
        endpoint(engine.saved_configuration()),
        "vpn.example.test:51820"
    );
    candidate.interfaces[0].wireguard.as_mut().unwrap().peers[0].endpoint =
        "https://vpn.example.test:51820".into();
    assert_eq!(submit(&mut engine, candidate).status, 422);
}

#[test]
fn wireguard_uplink_binding_validates_authorizes_persists_and_rolls_back() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = config();
    let mut uplink = candidate.interfaces[0].clone();
    uplink.name = "wan1".into();
    uplink.kind = "ethernet".into();
    uplink.role = "wan".into();
    uplink.addresses = vec!["198.51.100.2/24".into()];
    candidate.interfaces.push(uplink);
    candidate.interfaces[0].kind = "wireguard".into();
    candidate.interfaces[0].wireguard = Some(
        serde_json::from_value(json!({
            "key_ref":"wg","listen_port":51820,"uplink_interface":"wan1","peers":[]
        }))
        .unwrap(),
    );
    for (value, status) in [
        (Value::Null, 400),
        (json!(true), 400),
        (json!(""), 422),
        (json!("missing"), 422),
        (json!(candidate.interfaces[0].name), 422),
    ] {
        let mut invalid = serde_json::to_value(&candidate).unwrap();
        invalid["interfaces"][0]["wireguard"]["uplink_interface"] = value;
        let revision = engine.committed_revision();
        let result = request(
            &mut engine,
            "POST",
            "/api/v1/transactions",
            json!({"base_revision":revision,"confirm_timeout_seconds":30,"config":invalid}),
        );
        assert_eq!(result.status, status, "{}", result.body);
    }
    let mut down = candidate.clone();
    down.interfaces[1].up = false;
    assert_eq!(submit(&mut engine, down).status, 422);
    let permissions: Vec<_> = all()
        .into_iter()
        .filter(|permission| permission != "wireguard.write")
        .collect();
    let revision = engine.committed_revision();
    assert_eq!(engine.request("POST", "/api/v1/transactions", "", "operator", &permissions,
        &serde_json::to_vec(&json!({"base_revision":revision,"confirm_timeout_seconds":30,"config":candidate})).unwrap()).status, 403);
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    let runtime = request(&mut engine, "GET", "/api/v1/runtime", Value::Null);
    assert_eq!(
        runtime.body["capabilities"]["wireguard_uplink_pinning"],
        true
    );
    assert_eq!(runtime.body["wireguard_uplinks"][0]["state"], "simulated");
    candidate.interfaces[0]
        .wireguard
        .as_mut()
        .unwrap()
        .uplink_interface = None;
    let pending = submit(&mut engine, candidate);
    assert_eq!(pending.status, 202, "{}", pending.body);
    let id = pending.body["id"].as_str().unwrap().to_owned();
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(
        engine.saved_configuration().interfaces[0]
            .wireguard
            .as_ref()
            .unwrap()
            .uplink_interface
            .as_deref(),
        Some("wan1")
    );
}

#[test]
fn filter_protocol_api_validation_persistence_and_restart_rollback() {
    for host_policies in [false, true] {
        let fixture = Fixture::new();
        let mut engine = fixture.engine();
        let mut candidate = firewall_clear_config(host_policies);
        candidate.ipv6_enabled = true;
        candidate.firewall.input.as_mut().unwrap().interfaces[0].rules =
            serde_json::from_value(json!([{"protocol":"icmpv6","action":"drop"}])).unwrap();
        if let Some(policies) = &mut candidate.firewall.policies {
            policies.hosts[0].rules =
                serde_json::from_value(json!([{"protocol":"icmp","action":"accept"}])).unwrap();
            policies.interfaces[0].rules =
                serde_json::from_value(json!([{"protocol":"icmpv6","action":"drop"}])).unwrap();
        } else {
            candidate.firewall.rules = serde_json::from_value(json!([
                {"protocol":"icmp","action":"accept"},{"protocol":"icmpv6","action":"drop"},
                {"protocol":"udp","destination_ports":[53,123],"action":"accept"}
            ]))
            .unwrap();
        }
        let pending = submit(&mut engine, candidate.clone());
        assert_eq!(pending.status, 202, "{}", pending.body);
        assert_eq!(
            confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
            200
        );
        let saved = engine.saved_configuration().clone();
        assert_eq!(saved.firewall, candidate.normalized().firewall);
        let mut changed = saved.clone();
        changed.firewall.input.as_mut().unwrap().interfaces[0].rules[0].protocol = "icmp".into();
        let pending = submit(&mut engine, changed);
        assert_eq!(pending.status, 202, "{}", pending.body);
        let id = pending.body["id"].as_str().unwrap().to_string();
        drop(engine);
        let mut engine = fixture.engine();
        assert_eq!(
            request(
                &mut engine,
                "POST",
                &format!("/api/v1/transactions/{id}/rollback"),
                Value::Null
            )
            .status,
            200
        );
        assert_eq!(engine.saved_configuration().firewall, saved.firewall);
        let firewall = request(&mut engine, "GET", "/api/v1/firewall/rules", Value::Null).body;
        assert_eq!(firewall, json!(saved.firewall));
        for (protocol, ports, status) in [
            (json!("icmp"), json!([80]), 422),
            (json!("icmp6"), json!([]), 422),
            (json!(58), json!([]), 400),
            (Value::Null, json!([]), 400),
            (json!("icmpv6"), Value::Null, 400),
        ] {
            let mut config = json!(saved);
            config["firewall"]["input"]["interfaces"][0]["rules"][0]["protocol"] = protocol;
            config["firewall"]["input"]["interfaces"][0]["rules"][0]["destination_ports"] = ports;
            let revision = engine.committed_revision();
            let reply = request(
                &mut engine,
                "POST",
                "/api/v1/transactions",
                json!({"base_revision":revision,"confirm_timeout_seconds":30,"config":config}),
            );
            assert_eq!(reply.status, status, "{}", reply.body);
        }
        let mut ipv4_only = saved;
        ipv4_only.ipv6_enabled = false;
        assert_eq!(submit(&mut engine, ipv4_only).status, 422);
    }
}
#[test]
fn firewall_bulk_clear_confirms_only_hosts_and_forward_rules_and_survives_restart() {
    for host_policies in [false, true] {
        let fixture = Fixture::new();
        let mut engine = fixture.engine();
        let original = firewall_clear_config(host_policies);
        let initial = submit(&mut engine, original.clone());
        assert_eq!(initial.status, 202, "{}", initial.body);
        assert_eq!(
            confirm(&mut engine, initial.body["id"].as_str().unwrap()).status,
            200
        );
        let base = engine.committed_revision();
        let response = engine.request(
            "DELETE",
            "/api/v1/firewall/hosts-and-rules",
            "",
            "operator",
            &["transactions.write".into(), "firewall.write".into()],
            &serde_json::to_vec(&json!({
                "base_revision":base,"confirm_timeout_seconds":30,"confirm":true
            }))
            .unwrap(),
        );
        assert_eq!(response.status, 202, "{}", response.body);
        assert_eq!(response.body["status"], "pending_confirmation");
        assert_eq!(
            response.body["description"],
            "Clear firewall hosts and forwarding rules"
        );
        let id = response.body["id"].as_str().unwrap().to_owned();
        assert_eq!(
            response.location,
            Some(format!("/api/v1/transactions/{id}"))
        );
        assert_eq!(engine.saved_configuration(), &original.normalized());
        assert_eq!(engine.committed_revision(), base);
        let mut expected = original.clone();
        expected.firewall.rules = vec![];
        if let Some(policies) = &mut expected.firewall.policies {
            policies.hosts = vec![];
            policies.interfaces[0].rules = vec![];
        }
        assert_eq!(response.body["candidate"], json!(expected.normalized()));
        assert_eq!(engine.expected(), expected.normalized());
        drop(engine);
        let mut engine = fixture.engine();
        assert_eq!(engine.active().unwrap().id, id);
        assert_eq!(engine.saved_configuration(), &original.normalized());
        assert_eq!(confirm(&mut engine, &id).status, 200);
        assert_eq!(engine.saved_configuration(), &expected.normalized());
        assert_ne!(engine.committed_revision(), base);
        drop(engine);
        let mut engine = fixture.engine();
        assert_eq!(engine.saved_configuration(), &expected.normalized());
        let old = request(
            &mut engine,
            "GET",
            &format!("/api/v1/revisions/{base}"),
            Value::Null,
        );
        assert_eq!(old.body["config"], json!(original.normalized()));
    }
}

#[test]
fn larger_firewall_policies_confirm_persist_and_rollback_with_explicit_limit_errors() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut config = Config::empty();
    config.firewall.policies = Some(
        serde_json::from_value(json!({
            "hosts":[{"id":"client","name":"Client","addresses":["192.0.2.2"],"policy":"drop",
                "rules":vec![json!({"action":"accept"}); crate::FIREWALL_POLICY_RULE_LIMIT]}]
        }))
        .unwrap(),
    );
    let initial = submit(&mut engine, config.clone());
    assert_eq!(initial.status, 202, "{}", initial.body);
    assert_eq!(
        confirm(&mut engine, initial.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(engine.saved_configuration(), &config.clone().normalized());
    config.firewall.policies.as_mut().unwrap().hosts[0].rules[0].action = "drop".into();
    let changed = submit(&mut engine, config.clone());
    assert_eq!(changed.status, 202, "{}", changed.body);
    let rollback = request(
        &mut engine,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            changed.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200, "{}", rollback.body);
    assert_eq!(
        engine
            .saved_configuration()
            .firewall
            .policies
            .as_ref()
            .unwrap()
            .hosts[0]
            .rules[0]
            .action,
        "accept"
    );
    let rules = &mut config.firewall.policies.as_mut().unwrap().hosts[0].rules;
    rules.push(rules[0].clone());
    let invalid = submit(&mut engine, config);
    assert_eq!(invalid.status, 422, "{}", invalid.body);
    assert!(invalid.body["error"].as_str().unwrap().contains("320"));
    assert!(engine.active().is_none());
}

#[test]
fn firewall_bulk_clear_requires_explicit_scoped_input_and_normal_transaction_guards() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let base = engine.committed_revision();
    let valid = json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":true});
    let path = "/api/v1/firewall/hosts-and-rules";
    for missing in ["transactions.write", "firewall.write"] {
        let permissions: Vec<_> = all().into_iter().filter(|p| p != missing).collect();
        assert_eq!(
            engine
                .request(
                    "DELETE",
                    path,
                    "",
                    "operator",
                    &permissions,
                    &serde_json::to_vec(&valid).unwrap()
                )
                .status,
            403
        );
    }
    for method in ["GET", "POST", "PUT"] {
        assert_eq!(
            request(&mut engine, method, path, valid.clone()).status,
            405
        );
    }
    assert_eq!(
        engine
            .request(
                "DELETE",
                path,
                "unexpected=1",
                "operator",
                &all(),
                &serde_json::to_vec(&valid).unwrap()
            )
            .status,
        400
    );
    assert_eq!(
        engine
            .request(
                "DELETE",
                path,
                "",
                "",
                &all(),
                &serde_json::to_vec(&valid).unwrap()
            )
            .status,
        401
    );
    for body in [
        json!({}),
        json!({"base_revision":base,"confirm_timeout_seconds":30}),
        json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":false}),
        json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":"true"}),
        json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":true,"config":{}}),
        json!({"base_revision":1,"confirm_timeout_seconds":30,"confirm":true}),
    ] {
        let result = request(&mut engine, "DELETE", path, body);
        assert_eq!(result.status, 400, "{}", result.body);
        assert!(engine.active().is_none());
    }
    for timeout in [9, 301] {
        assert_eq!(
            request(
                &mut engine,
                "DELETE",
                path,
                json!({"base_revision":base,"confirm_timeout_seconds":timeout,"confirm":true})
            )
            .status,
            422
        );
    }
    assert_eq!(request(&mut engine, "DELETE", path,
        json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":true,"description":"x".repeat(1025)})).status, 422);
    assert_eq!(
        request(
            &mut engine,
            "DELETE",
            path,
            json!({"base_revision":"2000.01.01.1","confirm_timeout_seconds":30,"confirm":true})
        )
        .status,
        409
    );
    engine.set_upgrade_maintenance(true).unwrap();
    assert_eq!(
        request(&mut engine, "DELETE", path, valid.clone()).status,
        409
    );
    engine.set_upgrade_maintenance(false).unwrap();
    engine.begin_restart().unwrap();
    assert_eq!(
        request(&mut engine, "DELETE", path, valid.clone()).status,
        409
    );
    engine.cancel_restart();
    let active = submit(&mut engine, config());
    assert_eq!(active.status, 202);
    assert_eq!(request(&mut engine, "DELETE", path, valid).status, 409);
}

#[test]
fn firewall_bulk_clear_rolls_back_explicitly_or_at_deadline_after_restart() {
    for expire in [false, true] {
        let fixture = Fixture::new();
        let mut engine = fixture.engine();
        let original = firewall_clear_config(true);
        let initial = submit(&mut engine, original.clone());
        assert_eq!(initial.status, 202);
        assert_eq!(
            confirm(&mut engine, initial.body["id"].as_str().unwrap()).status,
            200
        );
        let base = engine.committed_revision();
        let response = request(
            &mut engine,
            "DELETE",
            "/api/v1/firewall/hosts-and-rules",
            json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":true,"description":" Reviewed bulk clear "}),
        );
        assert_eq!(response.status, 202, "{}", response.body);
        assert_eq!(response.body["description"], "Reviewed bulk clear");
        let id = response.body["id"].as_str().unwrap().to_owned();
        drop(engine);
        let mut engine = fixture.engine();
        if expire {
            engine.now = engine.active().unwrap().confirmation_deadline;
            engine.tick().unwrap();
        } else {
            let rolled_back = request(
                &mut engine,
                "POST",
                &format!("/api/v1/transactions/{id}/rollback"),
                Value::Null,
            );
            assert_eq!(rolled_back.status, 200);
        }
        assert_eq!(engine.state.transactions[&id].status, "rolled_back");
        assert!(engine.active().is_none());
        assert_eq!(engine.saved_configuration(), &original.normalized());
        assert_eq!(engine.expected(), original.normalized());
        assert_eq!(engine.committed_revision(), base);
    }
}

#[test]
fn firewall_bulk_clear_rejects_drift_and_preserves_state_on_apply_or_persistence_failure() {
    for failure in ["drift", "observation", "persistence", "apply"] {
        let fixture = Fixture::new();
        let (mut engine, faults) = faulty(&fixture);
        let original = firewall_clear_config(true);
        let initial = submit(&mut engine, original.clone());
        assert_eq!(initial.status, 202, "{}", initial.body);
        assert_eq!(
            confirm(&mut engine, initial.body["id"].as_str().unwrap()).status,
            200
        );
        let base = engine.committed_revision();
        let applies = faults.lock().unwrap().apply_count;
        match failure {
            "drift" => faults.lock().unwrap().state.firewall.allow_all_icmp = true,
            "observation" => faults.lock().unwrap().fail_observe = true,
            "persistence" => engine.store.fail_after.set(Some(0)),
            "apply" => faults.lock().unwrap().fail_applies = 1,
            _ => unreachable!(),
        }
        let response = request(
            &mut engine,
            "DELETE",
            "/api/v1/firewall/hosts-and-rules",
            json!({"base_revision":base,"confirm_timeout_seconds":30,"confirm":true}),
        );
        assert_eq!(
            response.status,
            if failure == "drift" { 409 } else { 500 },
            "{}",
            response.body
        );
        assert_eq!(engine.saved_configuration(), &original.normalized());
        assert_eq!(engine.committed_revision(), base);
        assert!(engine.active().is_none());
        let faults = faults.lock().unwrap();
        assert_eq!(faults.connection_flushes, 0);
        if failure == "apply" {
            assert_eq!(response.body["transaction"]["status"], "rolled_back");
            assert_eq!(faults.state, original.normalized());
        } else {
            assert_eq!(faults.apply_count, applies);
        }
    }
}

#[test]
fn udp_relay_api_authorization_persistence_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = config();
    candidate.interfaces[0].kind = "ethernet".into();
    let mut second = candidate.interfaces[0].clone();
    second.name = "iot0".into();
    second.addresses = vec!["198.51.100.1/24".into()];
    candidate.interfaces.push(second);
    candidate.udp_broadcast_relay = serde_json::from_value(json!({"enabled":true,"instances":[{"id":1,"enabled":true,"port":4001,"interfaces":["lan0","iot0"],"multicast_address":"239.255.255.250"}]})).unwrap();
    let mut permissions = all();
    permissions.retain(|permission| permission != "udp_broadcast_relay.write");
    let forbidden = engine.request(
        "POST",
        "/api/v1/transactions",
        "",
        "operator",
        &permissions,
        &serde_json::to_vec(
            &json!({"base_revision":test_revision(0),"confirm_timeout_seconds":30,"config":candidate}),
        )
        .unwrap(),
    );
    assert_eq!(forbidden.status, 403);
    let transaction = submit(&mut engine, candidate.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    let id = transaction.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut engine, id).status, 200);
    let status = request(
        &mut engine,
        "GET",
        "/api/v1/services/udp-broadcast-relay/status",
        Value::Null,
    );
    assert_eq!(status.status, 200);
    assert_eq!(status.body["instances"][0]["state"], "simulated");
    assert_eq!(status.body["instances"][0]["port"], 4001);
    assert_eq!(
        request(
            &mut engine,
            "GET",
            "/api/v1/services/udp-broadcast-relay",
            Value::Null
        )
        .body["enabled"],
        true
    );
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/services/udp-broadcast-relay/status",
                "extra=1",
                "operator",
                &all(),
                &[]
            )
            .status,
        400
    );
    let mut disabled = candidate.clone();
    disabled.udp_broadcast_relay.enabled = false;
    let transaction = submit(&mut engine, disabled);
    assert_eq!(transaction.status, 202);
    let id = transaction.body["id"].as_str().unwrap();
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert!(engine.saved_configuration().udp_broadcast_relay.enabled);
    drop(engine);
    let mut reopened = fixture.engine();
    assert!(reopened.saved_configuration().udp_broadcast_relay.enabled);
    assert_eq!(
        request(
            &mut reopened,
            "GET",
            "/api/v1/services/udp-broadcast-relay",
            Value::Null
        )
        .body["instances"][0]["id"],
        1
    );
}

#[test]
fn bgp_advertised_api_returns_the_session_inventory_not_received_routes() {
    let fixture = Fixture::new();
    let advertised = json!([{"prefix":"203.0.113.0/24","neighbor":"edge","interface":"wan0","next_hop":"192.0.2.1","source":"bgp"}]);
    let received = json!([{"prefix":"198.51.100.0/24","neighbor":"edge"}]);
    let faults = Arc::new(Mutex::new(Faults {
        bgp_response: Some(json!({"scope":"fault-test","state":"running","error":null,
            "routes":received,"advertised_routes":advertised,"connected_prefixes":["203.0.113.0/24","192.0.2.0/24"]})),
        ..Default::default()
    }));
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults))).unwrap();
    let response = request(
        &mut engine,
        "GET",
        "/api/v1/routes/bgp/advertised",
        Value::Null,
    );
    assert_eq!(response.status, 200);
    assert_eq!(
        response.body,
        json!({"source":"bgp","scope":"fault-test","state":"running","error":null,"routes":advertised})
    );
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/routes/bgp", Value::Null).body["routes"],
        received
    );
    let summary = request(
        &mut engine,
        "GET",
        "/api/v1/services/bgp/status",
        Value::Null,
    );
    assert!(summary.body.get("routes").is_none());
    assert!(summary.body.get("advertised_routes").is_none());
}

#[test]
fn bgp_api_permissions_transactions_restart_and_route_visibility() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = config();
    candidate.bgp=serde_json::from_value(json!({"enabled":true,"local_asn":65001,"router_id":"192.0.2.1",
        "neighbors":[{"name":"edge","interface":"lan0","local_address":"192.0.2.1","address":"192.0.2.2","remote_asn":65002}]})).unwrap();
    let transaction = submit(&mut engine, candidate.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    for path in [
        "/api/v1/services/bgp",
        "/api/v1/services/bgp/status",
        "/api/v1/routes/bgp",
        "/api/v1/routes/bgp/advertised",
    ] {
        let response = engine.request("GET", path, "", "reader", &["state.read".into()], &[]);
        assert_eq!(response.status, 200, "{}", response.body);
        assert_eq!(
            engine
                .request("GET", path, "x=1", "reader", &["state.read".into()], &[])
                .status,
            400
        );
        assert_eq!(
            engine.request("GET", path, "", "reader", &[], &[]).status,
            403
        );
        assert_eq!(
            engine
                .request("POST", path, "", "reader", &["state.read".into()], b"{}")
                .status,
            405
        );
    }
    let routes = request(&mut engine, "GET", "/api/v1/routes/bgp", Value::Null);
    assert_eq!(routes.body["source"], "bgp");
    assert_eq!(routes.body["state"], "simulated");
    assert_eq!(routes.body["routes"], json!([]));
    let advertised = request(
        &mut engine,
        "GET",
        "/api/v1/routes/bgp/advertised",
        Value::Null,
    );
    assert_eq!(advertised.body["source"], "bgp");
    assert_eq!(advertised.body["state"], "simulated");
    assert_eq!(advertised.body["routes"], json!([]));
    let summary = request(
        &mut engine,
        "GET",
        "/api/v1/services/bgp/status",
        Value::Null,
    );
    assert!(summary.body.get("routes").is_none());
    assert!(summary.body.get("advertised_routes").is_none());
    assert_eq!(engine.restart_process("bgp").body["status"], "simulated");
    assert_eq!(engine.committed_revision(), test_revision(1));
    let stats = request(&mut engine, "GET", "/api/v1/statistics", Value::Null);
    assert_eq!(stats.body["bgp"]["state"], "simulated");
    let mut no_bgp = all();
    no_bgp.retain(|p| p != "bgp.write");
    candidate.bgp.keepalive_seconds = 20;
    let response=engine.request("POST","/api/v1/transactions","","operator",&no_bgp,
        &serde_json::to_vec(&json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30,"description":"BGP timers","config":candidate})).unwrap());
    assert_eq!(response.status, 403, "{}", response.body);
    candidate.bgp.neighbors[0].address = "198.51.100.22".into();
    candidate.bgp.neighbors[0].multihop_ttl = 8;
    candidate.bgp.neighbors[0].allowed_next_hops = vec!["192.0.2.2".into()];
    let transaction = submit(&mut engine, candidate.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = fixture.engine();
    let saved = request(&mut engine, "GET", "/api/v1/services/bgp", Value::Null);
    assert_eq!(saved.body, serde_json::to_value(&candidate.bgp).unwrap());
    let mut changed = candidate.clone();
    changed.bgp.neighbors[0].allowed_next_hops = vec!["192.0.2.3".into()];
    let transaction = submit(&mut engine, changed);
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    let id = transaction.body["id"].as_str().unwrap();
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/services/bgp", Value::Null).body,
        serde_json::to_value(&candidate.bgp).unwrap()
    );
}

#[test]
fn bgp_neighbor_toggle_is_authorized_persisted_and_reversible() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut enabled = config();
    enabled.bgp = serde_json::from_value(json!({
        "enabled":true,"local_asn":65001,"router_id":"192.0.2.1",
        "neighbors":[{"name":"edge","interface":"lan0","local_address":"192.0.2.1",
            "address":"192.0.2.2","remote_asn":65002}]
    }))
    .unwrap();
    let transaction = submit(&mut engine, enabled.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    let mut disabled = enabled.clone();
    disabled.bgp.neighbors[0].enabled = false;
    let permissions: Vec<_> = all().into_iter().filter(|p| p != "bgp.write").collect();
    let response = engine.request(
        "POST",
        "/api/v1/transactions",
        "",
        "operator",
        &permissions,
        &serde_json::to_vec(&json!({"base_revision":engine.committed_revision(),
            "confirm_timeout_seconds":30,"config":disabled}))
        .unwrap(),
    );
    assert_eq!(response.status, 403, "{}", response.body);
    let transaction = submit(&mut engine, disabled.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/services/bgp", Value::Null).body,
        serde_json::to_value(&disabled.bgp).unwrap()
    );
    let status = request(
        &mut engine,
        "GET",
        "/api/v1/services/bgp/status",
        Value::Null,
    );
    assert_eq!(status.body["state"], "simulated");
    assert_eq!(status.body["neighbors"][0]["enabled"], false);
    assert_eq!(status.body["neighbors"][0]["state"], "disabled");
    let transaction = submit(&mut engine, enabled.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                transaction.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/services/bgp", Value::Null).body,
        serde_json::to_value(&disabled.bgp).unwrap()
    );
    let transaction = submit(&mut engine, enabled);
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    let status = request(
        &mut engine,
        "GET",
        "/api/v1/services/bgp/status",
        Value::Null,
    );
    assert_eq!(status.body["neighbors"][0]["enabled"], true);
    assert_eq!(status.body["neighbors"][0]["state"], "simulated");
}

#[test]
fn destination_rewrite_permissions_persistence_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut initial = config();
    initial.interfaces.push(
        serde_json::from_value(json!({
            "name":"wan0","kind":"dummy","role":"wan","up":true,"mtu":1500,
            "addresses":["198.51.100.1/24"]
        }))
        .unwrap(),
    );
    let transaction = submit(&mut engine, initial.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    let mut rewritten = initial.clone();
    rewritten.firewall.nat.destination_rewrite.push(
        serde_json::from_value(json!({
            "out_interface":"wan0","protocol":"udp","destination_port":53,
            "target_interface":"lan0","target_address":"192.0.2.53",
            "metadata":{"display_name":"Local DNS","description":"Forwarded UDP DNS"}
        }))
        .unwrap(),
    );
    let limited: Vec<_> = all().into_iter().filter(|p| p != "nat.write").collect();
    let body = serde_json::to_vec(
        &json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30,"config":rewritten}),
    )
    .unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "limited",
                &limited,
                &body
            )
            .status,
        403
    );
    let mut invalid = rewritten.clone();
    invalid.firewall.nat.destination_rewrite[0].target_address = "203.0.113.53".into();
    assert_eq!(submit(&mut engine, invalid).status, 422);
    let transaction = submit(&mut engine, rewritten.clone());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    let id = transaction.body["id"].as_str().unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                &format!("/api/v1/transactions/{id}/confirm"),
                "",
                "limited",
                &limited,
                &[]
            )
            .status,
        403
    );
    assert_eq!(confirm(&mut engine, id).status, 200);
    let nat = request(&mut engine, "GET", "/api/v1/firewall/nat", Value::Null);
    assert_eq!(nat.status, 200);
    assert_eq!(
        nat.body["destination_rewrite"][0]["target_address"],
        "192.0.2.53"
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(rewritten.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.saved_configuration(), &rewritten);
    let transaction = submit(&mut engine, initial);
    assert_eq!(transaction.status, 202);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                transaction.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.saved_configuration(), &rewritten);
    let mut metadata = rewritten.clone();
    metadata.firewall.nat.destination_rewrite[0]
        .metadata
        .description = "Updated description".into();
    assert_eq!(
        metadata.operational_value().unwrap(),
        rewritten.operational_value().unwrap()
    );
    let body = serde_json::to_vec(
        &json!({"base_revision":test_revision(2),"confirm_timeout_seconds":30,"config":metadata}),
    )
    .unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "limited",
                &limited,
                &body
            )
            .status,
        403
    );
}

#[test]
fn operational_restarts_do_not_change_revision_and_reject_pending_transactions() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let reply = engine.restart_process("link-diagnostics");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["status"], "simulated");
    assert_eq!(engine.committed_revision(), test_revision(0));
    assert_eq!(engine.restart_process("ntp").status, 409);
    assert_eq!(engine.restart_process("flow:missing").status, 404);
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert!(engine.begin_restart().is_err());
    assert_eq!(engine.restart_process("link-diagnostics").status, 409);
    let request: crate::DNSLookupRequest =
        serde_json::from_value(json!({"interface":"lan0","hostname":"example.test"})).unwrap();
    assert!(engine.prepare_dns_lookup(&request).is_err());
}

#[test]
fn link_diagnostics_are_read_only_scoped_and_never_fabricated_in_simulator() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let path = "/api/v1/statistics/link-diagnostics";
    let reply = engine.request("GET", path, "", "reader", &["state.read".into()], &[]);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["schema"], "netcontrol-link-diagnostics/v1");
    assert_eq!(reply.body["status"], "simulated");
    assert!(reply.body["local_tcp"].is_null());
    assert!(reply.body["packet_headers"].is_null());
    let aggregate = request(&mut engine, "GET", "/api/v1/statistics", Value::Null);
    assert_eq!(aggregate.body["link_diagnostics"], reply.body);
    assert_eq!(
        engine.request("GET", path, "", "reader", &[], &[]).status,
        403
    );
    assert_eq!(
        engine
            .request(
                "GET",
                path,
                "limit=1",
                "reader",
                &["state.read".into()],
                &[]
            )
            .status,
        400
    );
    assert_eq!(request(&mut engine, "POST", path, Value::Null).status, 405);
}

#[test]
fn dynamic_dns_permissions_references_confirmation_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let entry = crate::dynamic_dns::tests::entry();
    let mut candidate = config();
    let mut entry = entry;
    entry.source_interface = "lan0".into();
    candidate.dynamic_dns.push(entry.clone());
    assert_eq!(submit(&mut engine, candidate.clone()).status, 422);
    engine.configure_dynamic_dns(Some(BTreeSet::new()));
    assert_eq!(submit(&mut engine, candidate.clone()).status, 422);
    engine.configure_dynamic_dns(Some(BTreeSet::from([entry.secret_ref.clone()])));
    let mut before = candidate.clone();
    before.dynamic_dns.clear();
    let permissions: Vec<_> = all()
        .into_iter()
        .filter(|p| p != "dynamic_dns.write")
        .collect();
    assert_eq!(
        authorize(&permissions, &before, &candidate)
            .unwrap_err()
            .status,
        403
    );
    assert!(authorize(&all(), &before, &candidate).is_ok());
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert!(engine.saved_configuration().dynamic_dns.is_empty());
    let id = pending.body["id"].as_str().unwrap();
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert!(engine.saved_configuration().dynamic_dns.is_empty());
    let pending = submit(&mut engine, candidate.clone());
    let id = pending.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut engine, id).status, 200);
    assert_eq!(
        engine.saved_configuration().dynamic_dns,
        candidate.dynamic_dns
    );
    let saved = serde_json::to_string(&engine.state).unwrap();
    assert!(!saved.contains("client_secret"));
    drop(engine);
    let engine = fixture.engine();
    assert_eq!(
        engine.saved_configuration().dynamic_dns,
        candidate.dynamic_dns
    );
}

#[test]
fn offline_conversion_validation_checks_history_and_refuses_active_transactions() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    validate_offline_state(&serde_json::to_vec(&engine.state).unwrap()).unwrap();
    let pending = submit(&mut engine, config());
    let id = pending.body["id"].as_str().unwrap();
    assert!(validate_offline_state(&serde_json::to_vec(&engine.state).unwrap()).is_err());
    confirm(&mut engine, id);
    validate_offline_state(&serde_json::to_vec(&engine.state).unwrap()).unwrap();
    engine.state.transactions.clear();
    assert!(validate_offline_state(&serde_json::to_vec(&engine.state).unwrap()).is_err());
}

#[test]
fn dhcp_gateway_monitor_saves_without_static_address_route_or_lease() {
    let value = json!({"interfaces":[{"name":"wan0","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]}],
        "dhcp_clients":{"wan0":{}},"gateway_monitors":[{"name":"wan","enabled":true,"mode":"dhcp","interface":"wan0","target":"1.1.1.1"}]});
    let config: Config = serde_json::from_value(value.clone()).unwrap();
    config.validate().unwrap();
    let normalized = config.normalized();
    let serialized = serde_json::to_value(&normalized).unwrap();
    assert!(
        serialized["gateway_monitors"][0]
            .get("source_address")
            .is_none()
    );
    assert!(serialized["gateway_monitors"][0].get("gateway").is_none());
    assert!(
        serialized["gateway_monitors"][0]
            .get("routing_table")
            .is_none()
    );
    let mut ipv4_only = normalized.clone();
    ipv4_only.ipv6_enabled = false;
    ipv4_only.validate().unwrap();
    for (field, invalid) in [
        ("source_address", json!("192.0.2.2")),
        ("gateway", json!("192.0.2.1")),
        ("routing_table", json!(254)),
        ("target", json!("2001:db8::1")),
        ("mode", json!("automatic")),
    ] {
        let mut bad = value.clone();
        bad["gateway_monitors"][0][field] = invalid;
        assert!(
            serde_json::from_value::<Config>(bad).map_or(true, |config| config.validate().is_err())
        );
    }
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let reply = submit(&mut engine, normalized.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    let id = reply.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut engine, id).status, 200);
    let runtime = request(&mut engine, "GET", "/api/v1/runtime", Value::Null);
    assert_eq!(runtime.status, 200);
    assert_eq!(
        runtime.body["capabilities"]["gateway_monitor_modes"],
        json!(["explicit", "dhcp"])
    );
    assert_eq!(runtime.body["gateway_monitors"][0]["mode"], "dhcp");
    assert_eq!(runtime.body["gateway_monitors"][0]["health"], "unknown");
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(normalized.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.saved_configuration(), &normalized);
    let mut deleted = normalized.clone();
    deleted.gateway_monitors.clear();
    let reply = submit(&mut engine, deleted);
    assert_eq!(reply.status, 202);
    let id = reply.body["id"].as_str().unwrap();
    let rollback = request(
        &mut engine,
        "POST",
        &format!("/api/v1/transactions/{id}/rollback"),
        Value::Null,
    );
    assert_eq!(rollback.status, 200);
    assert_eq!(engine.saved_configuration(), &normalized);
}

#[test]
fn dhcp_default_route_policy_requires_interface_permission_and_survives_restart_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut desired = config();
    desired.interfaces[0].kind = "ethernet".into();
    desired.interfaces[0].addresses.clear();
    desired.dhcp_clients.insert(
        "lan0".into(),
        crate::DHCPClientConfig {
            use_default_route: false,
            ..Default::default()
        },
    );
    let permissions: Vec<_> = all()
        .into_iter()
        .filter(|p| p != "interfaces.write")
        .collect();
    let body = serde_json::to_vec(&json!({
        "base_revision":engine.committed_revision(),"confirm_timeout_seconds":30,"config":desired
    }))
    .unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "limited",
                &permissions,
                &body
            )
            .status,
        403
    );
    let reply = submit(&mut engine, desired.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(desired.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.saved_configuration(), &desired);
    let mut enabled = desired.clone();
    enabled
        .dhcp_clients
        .get_mut("lan0")
        .unwrap()
        .use_default_route = true;
    let reply = submit(&mut engine, enabled);
    assert_eq!(reply.status, 202, "{}", reply.body);
    let rollback = request(
        &mut engine,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            reply.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200);
    assert_eq!(engine.saved_configuration(), &desired);
}

#[test]
fn dhcp_route_gateway_permission_persistence_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut desired = config();
    desired.interfaces[0].kind = "ethernet".into();
    desired.interfaces[0].addresses.clear();
    desired
        .dhcp_clients
        .insert("lan0".into(), Default::default());
    desired.routes = serde_json::from_value(json!([{
        "destination":"203.0.113.10/32","gateway":"dhcp","interface":"lan0",
        "table":254,"metric":10
    }]))
    .unwrap();
    let reply = submit(&mut engine, desired.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/routes", Value::Null).body[0]["gateway"],
        "dhcp"
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(desired.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.saved_configuration(), &desired);
    let mut pinned = desired.clone();
    pinned.routes[0].gateway = "192.0.2.1".into();
    let permissions: Vec<_> = all().into_iter().filter(|p| p != "routes.write").collect();
    let body = serde_json::to_vec(&json!({
        "base_revision":engine.committed_revision(),"confirm_timeout_seconds":30,"config":pinned
    }))
    .unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "limited",
                &permissions,
                &body
            )
            .status,
        403
    );
    let reply = submit(&mut engine, pinned);
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                reply.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.saved_configuration(), &desired);
    let mut invalid = desired.clone();
    invalid.dhcp_clients.clear();
    let reply = submit(&mut engine, invalid);
    assert_eq!(reply.status, 422, "{}", reply.body);
}

#[test]
fn static_route_enabled_permission_restart_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut initial = serde_json::to_value(config()).unwrap();
    initial["routes"] =
        json!([{"destination":"203.0.113.0/24","interface":"lan0","table":10000,"metric":10}]);
    let reply = request(
        &mut engine,
        "POST",
        "/api/v1/transactions",
        json!({"base_revision":test_revision(0),"confirm_timeout_seconds":30,"config":initial.clone()}),
    );
    let initial: Config = serde_json::from_value(initial).unwrap();
    assert!(initial.routes[0].enabled);
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let mut disabled = initial.clone();
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/routes", Value::Null).body[0]["enabled"],
        true
    );
    disabled.routes[0].enabled = false;
    let permissions: Vec<_> = all().into_iter().filter(|p| p != "routes.write").collect();
    let body = serde_json::to_vec(
        &json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30,"config":disabled}),
    )
    .unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "limited",
                &permissions,
                &body
            )
            .status,
        403
    );
    let mut invalid = serde_json::to_value(&disabled).unwrap();
    invalid["routes"][0]["enabled"] = Value::Null;
    assert_eq!(
        request(
            &mut engine,
            "POST",
            "/api/v1/transactions",
            json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30,"config":invalid})
        )
        .status,
        400
    );
    let reply = submit(&mut engine, disabled.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/routes", Value::Null).body[0]["enabled"],
        false
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(disabled.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.saved_configuration(), &disabled);
    let reply = submit(&mut engine, initial);
    assert_eq!(reply.status, 202);
    let rollback = request(
        &mut engine,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            reply.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200);
    assert_eq!(engine.saved_configuration(), &disabled);
}

#[test]
fn global_ipv6_permission_commit_restart_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut enabled = Config::empty();
    enabled.ipv6_enabled = true;
    let reply = engine.request(
        "POST",
        "/api/v1/transactions",
        "",
        "limited",
        &["transactions.write".into()],
        &serde_json::to_vec(
            &json!({"base_revision":test_revision(0),"confirm_timeout_seconds":30,"config":enabled}),
        )
        .unwrap(),
    );
    assert_eq!(reply.status, 403);
    assert!(
        reply.body["error"]
            .as_str()
            .unwrap()
            .contains("kernel.namespace.write")
    );
    let reply = submit(&mut engine, enabled.clone());
    assert_eq!(reply.status, 202);
    let id = reply.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut engine, id).status, 200);
    assert!(engine.saved_configuration().ipv6_enabled);
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(enabled).unwrap()),
    )
    .unwrap();
    assert!(engine.saved_configuration().ipv6_enabled);
    let reply = submit(&mut engine, Config::empty());
    assert_eq!(reply.status, 202);
    let id = reply.body["id"].as_str().unwrap();
    let rollback = request(
        &mut engine,
        "POST",
        &format!("/api/v1/transactions/{id}/rollback"),
        Value::Null,
    );
    assert_eq!(rollback.status, 200);
    assert!(engine.saved_configuration().ipv6_enabled);
    let runtime = request(&mut engine, "GET", "/api/v1/runtime", Value::Null);
    assert_eq!(runtime.body["ipv6"]["enabled"], true);
    assert_eq!(runtime.body["ipv6"]["status"], "simulated");
}

#[test]
fn descriptive_metadata_requires_resource_permission_and_survives_reopen() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let initial = submit(&mut engine, config());
    assert_eq!(
        confirm(&mut engine, initial.body["id"].as_str().unwrap()).status,
        200
    );
    let mut described = engine.saved_configuration().clone();
    described.interfaces[0].metadata.display_name = "Office LAN".into();
    described.interfaces[0].metadata.description = "Operator notes".into();
    let body = serde_json::to_vec(
        &json!({"base_revision": test_revision(1), "confirm_timeout_seconds": 30, "config": described}),
    )
    .unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "restricted",
                &["transactions.write".into()],
                &body
            )
            .status,
        403
    );
    let transaction = submit(&mut engine, described.clone());
    assert_eq!(transaction.status, 202);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    engine.shutdown().unwrap();
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(engine.saved_configuration(), &described.normalized());
    let state = request(&mut engine, "GET", "/api/v1/state", Value::Null);
    assert_eq!(state.status, 200);
    assert_eq!(
        state.body["desired"]["interfaces"][0]["metadata"]["display_name"],
        "Office LAN"
    );
    assert_eq!(
        state.body["observed"]["interfaces"][0]["metadata"]["display_name"],
        "Office LAN"
    );
}

#[test]
fn every_example_json_is_a_valid_current_transaction_request() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|crates| crates.parent())
        .expect("workspace root")
        .to_path_buf();
    let mut files: Vec<_> = fs::read_dir(root.join("examples"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "example fixtures must exist");
    for path in files {
        let bytes = fs::read(&path).unwrap();
        let mut request: SubmitRequest =
            parse(&bytes).unwrap_or_else(|error| panic!("{}: {}", path.display(), error.error));
        request.config.normalize();
        request
            .config
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(
            (10..=300).contains(&request.confirm_timeout_seconds),
            "{}: invalid confirmation timeout",
            path.display()
        );
        assert!(
            request.description.trim().len() <= 1024,
            "{}: description exceeds limit",
            path.display()
        );
        assert_eq!(
            request.base_revision.to_string(),
            "2026.10.29.1",
            "{}: fresh-state fixture",
            path.display()
        );
    }
}

#[cfg(windows)]
#[test]
fn long_windows_state_paths_support_atomic_publication_and_restart() {
    let fixture = Fixture::new();
    let path = fixture
        .dir
        .join("a".repeat(80))
        .join("b".repeat(80))
        .join("state.json");
    assert!(
        std::env::current_dir()
            .unwrap()
            .join(&path)
            .as_os_str()
            .len()
            > 260
    );
    let mut engine = Engine::open(&path, Box::new(Simulator::new())).unwrap();
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    let committed = confirm(&mut engine, transaction.body["id"].as_str().unwrap());
    assert_eq!(committed.status, 200, "{}", committed.body);
    drop(engine);
    let engine = Engine::open(&path, Box::new(Simulator::new())).unwrap();
    assert_eq!(engine.state.revision, test_revision(1));
    assert_eq!(engine.state.desired, config().normalized());
}

#[test]
fn persistent_envelope_shape_is_explicit_and_rust_only() {
    let fixture = Fixture::new();
    let _engine = fixture.engine();
    let envelope: Value = serde_json::from_slice(&fs::read(fixture.path()).unwrap()).unwrap();
    let keys: BTreeSet<_> = envelope
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, BTreeSet::from(["schema", "sha256", "state"]));
    assert_eq!(envelope["schema"], "netcontrol-rust-state-v2");
    assert_eq!(envelope["sha256"].as_str().unwrap().len(), 64);
    let keys: BTreeSet<_> = envelope["state"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "scope",
            "revision",
            "initial_revision",
            "desired",
            "active_transaction",
            "initialized_at",
            "interface_capabilities",
            "transactions"
        ])
    );
    assert!(envelope["state"]["active_transaction"].is_null());
    assert!(envelope["state"]["interface_capabilities"].is_null());
    assert!(envelope["state"]["initialized_at"].is_string());
    assert_eq!(envelope["state"]["transactions"], json!({}));
}

#[test]
fn transaction_confirmation_history_restore_and_locations() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = submit(&mut e, config());
    assert_eq!(r.status, 202, "{}", r.body);
    let id = r.body["id"].as_str().unwrap().to_string();
    assert_eq!(r.location, Some(format!("/api/v1/transactions/{id}")));
    assert_eq!(r.body["status"], "pending_confirmation");
    assert_eq!(r.body["description"], "Update network");
    let state = request(&mut e, "GET", "/api/v1/state", Value::Null);
    assert_eq!(state.body["revision"], serde_json::json!(test_revision(0)));
    assert_eq!(state.body["desired"]["interfaces"], json!([]));
    assert_eq!(state.body["observed"]["interfaces"][0]["name"], "lan0");
    assert_eq!(state.body["drift"], false);
    assert_eq!(confirm(&mut e, &id).status, 200);
    assert_eq!(e.state.revision, test_revision(1));
    assert_eq!(confirm(&mut e, &id).status, 200);
    assert_eq!(e.state.revision, test_revision(1));
    let list = request(&mut e, "GET", "/api/v1/revisions", Value::Null);
    assert_eq!(list.body["revisions"].as_array().unwrap().len(), 2);
    assert_eq!(list.body["revisions"][0]["current"], true);
    let revision = request(
        &mut e,
        "GET",
        &format!("/api/v1/revisions/{}", test_revision(1)),
        Value::Null,
    );
    assert_eq!(revision.body["config"], json!(config().normalized()));
    let restore = request(
        &mut e,
        "POST",
        &format!("/api/v1/revisions/{}/restore", test_revision(0)),
        json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30}),
    );
    assert_eq!(restore.status, 202, "{}", restore.body);
    assert_eq!(
        restore.body["restored_from_revision"],
        serde_json::json!(test_revision(0))
    );
    let restored_id = restore.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut e, restored_id).status, 200);
    assert_eq!(e.state.revision, test_revision(2));
    assert_eq!(e.state.desired, Config::empty());
    drop(e);
    let e = f.engine();
    assert_eq!(e.state.revision, test_revision(2));
}
#[test]
fn pending_confirmation_survives_restart_and_expiry_rolls_back() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = submit(&mut e, config());
    let id = r.body["id"].as_str().unwrap().to_string();
    drop(e);
    let mut e = f.engine();
    assert_eq!(e.active().unwrap().id, id);
    assert_eq!(e.expected(), config().normalized());
    e.now = e.active().unwrap().confirmation_deadline;
    e.tick().unwrap();
    assert!(e.active().is_none());
    assert_eq!(e.state.transactions[&id].status, "rolled_back");
    assert_eq!(
        e.backend.observe(&Config::empty()).unwrap(),
        Config::empty()
    );
    drop(e);
    assert!(f.engine().active().is_none());
}
#[test]
fn startup_recovers_applying_rolling_back_and_recovery_failed() {
    for status in ["applying", "rolling_back", "recovery_failed"] {
        let f = Fixture::new();
        let mut e = f.engine();
        let r = submit(&mut e, config());
        let id = r.body["id"].as_str().unwrap().to_string();
        e.state.transactions.get_mut(&id).unwrap().status = status.into();
        e.store.save(&e.state).unwrap();
        drop(e);
        let e = f.engine();
        assert_eq!(e.state.transactions[&id].status, "rolled_back");
        assert!(e.active().is_none());
    }
}
#[test]
fn console_provisioning_commits_without_confirmation_and_cannot_recapture() {
    let f = Fixture::new();
    let mut e = f.engine();
    let candidate = config().normalized();
    let transaction = e.commit_initial_configuration(candidate.clone()).unwrap();
    assert_eq!(transaction.status, "committed");
    assert!(transaction.confirmation_deadline.is_none());
    assert!(e.active().is_none());
    assert!(e.commit_initial_configuration(Config::empty()).is_err());
    drop(e);
    let e = f.engine();
    assert!(e.state.desired.same_settings(&candidate));
    assert!(!e.is_initial_configuration());
}

#[test]
fn console_provisioning_interruption_resumes_candidate_after_an_expired_normal_deadline() {
    let f = Fixture::new();
    let mut e = f.engine();
    e.state.initialized_at = Utc::now() - Duration::hours(26);
    e.state.initial_revision = Version::first(e.state.initialized_at.date_naive()).unwrap();
    e.state.revision = e.state.initial_revision;
    e.now = Some(e.state.initialized_at + Duration::hours(1));
    let reply = submit(&mut e, config());
    let id = reply.body["id"].as_str().unwrap().to_string();
    let transaction = e.state.transactions.get_mut(&id).unwrap();
    transaction.actor = "local-host-takeover".into();
    transaction.status = "applying_local".into();
    transaction.confirmation_deadline = None;
    e.store.save(&e.state).unwrap();
    drop(e);
    let e = f.engine();
    assert_eq!(e.state.transactions[&id].status, "committed");
    assert!(e.state.transactions[&id].confirmation_deadline.is_none());
    assert!(e.state.desired.same_settings(&config().normalized()));
    assert!(e.active().is_none());
}
#[test]
fn startup_recovers_expired_pending_confirmation() {
    let f = Fixture::new();
    let mut e = f.engine();
    // Keep the empty archive consistent when backdating across a UTC day boundary.
    e.state.initialized_at = Utc::now() - Duration::hours(26);
    e.state.initial_revision = Version::first(e.state.initialized_at.date_naive()).unwrap();
    e.state.revision = e.state.initial_revision;
    e.store.save(&e.state).unwrap();
    e.now = Some(e.state.initialized_at + Duration::hours(1));
    let r = submit(&mut e, config());
    let id = r.body["id"].as_str().unwrap().to_string();
    drop(e);
    let e = f.engine();
    assert_eq!(e.state.transactions[&id].status, "rolled_back");
}
#[test]
fn rollback_is_idempotent_and_does_not_advance_revision() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = submit(&mut e, config());
    let id = r.body["id"].as_str().unwrap();
    let path = format!("/api/v1/transactions/{id}/rollback");
    assert_eq!(request(&mut e, "POST", &path, Value::Null).status, 200);
    assert_eq!(request(&mut e, "POST", &path, Value::Null).status, 200);
    assert_eq!(e.state.revision, test_revision(0));
    assert_eq!(confirm(&mut e, id).status, 409);
}
#[test]
fn confirmation_at_deadline_is_rejected_and_reverted() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = submit(&mut e, config());
    let id = r.body["id"].as_str().unwrap();
    e.now = e.active().unwrap().confirmation_deadline;
    let r = confirm(&mut e, id);
    assert_eq!(r.status, 409);
    assert_eq!(r.body["transaction"]["status"], "rolled_back");
}
#[derive(Default)]
struct Faults {
    route_table_response: Option<Value>,
    route_table_calls: usize,
    log_response: Option<Value>,
    log_sources: Vec<String>,
    performance_purges: usize,
    fail_performance_purge: bool,
    dhcp_relay_log_response: Option<Value>,
    dhcp_relay_log_calls: usize,
    conntrack_capture: Option<KernelConfig>,
    conntrack_capture_calls: usize,
    vlan_prepares: usize,
    vlan_finishes: usize,
    fail_vlan_finish: bool,
    partial_vlan_finish: bool,
    invalid_vlan_capture: bool,
    path_active: bool,
    path_starts: usize,
    path_cleanup_failure: bool,
    path_shutdowns: usize,
    experience_shutdown_failure: bool,
    bgp_response: Option<Value>,
    connection_flushes: usize,
    connection_targets: Vec<Option<(u32, crate::ConnectionTarget)>>,
    missing_connection: bool,
    fail_connection_flush: bool,
    dhcp_retries: Vec<String>,
    fail_dhcp_retry: bool,
    state: Config,
    initial_count: usize,
    fail_applies: usize,
    contextual_apply_error: bool,
    apply_count: usize,
    fail_observe: bool,
    typed_network_drift: bool,
    worker_failed: bool,
    repair_count: usize,
    post_apply_drift: bool,
    traffic_response: Option<Value>,
    traffic_error: Option<String>,
    statistics_calls: Vec<(String, String)>,
    deny_log_response: Option<Value>,
    deny_log_calls: usize,
    discovery_error: bool,
    discovery_calls: usize,
    capability_calls: usize,
    reporting_identities: Vec<SystemConfig>,
}
struct FaultBackend(Arc<Mutex<Faults>>);
impl Backend for FaultBackend {
    fn purge_performance_log(&mut self) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.performance_purges += 1;
        ensure!(!faults.fail_performance_purge, "injected purge failure");
        Ok(json!({"source":"performance","purged":true}))
    }
    fn route_table(&mut self) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.route_table_calls += 1;
        faults
            .route_table_response
            .clone()
            .context("injected route table failure")
    }
    fn logs(&mut self, source: crate::LogSource, query: &crate::LogQuery) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.log_sources.push(source.as_str().to_owned());
        if query.cursor.as_ref().is_some_and(|(_, seq)| *seq == 999) {
            return Err(crate::LogCursorAhead.into());
        }
        faults
            .log_response
            .clone()
            .ok_or_else(|| anyhow::anyhow!("injected log unavailable"))
    }
    fn capture_conntrack_tunables(&mut self, _: &KernelConfig) -> Result<KernelConfig> {
        let mut faults = self.0.lock().unwrap();
        faults.conntrack_capture_calls += 1;
        faults
            .conntrack_capture
            .clone()
            .context("injected conntrack capture unavailable")
    }
    fn prepare_vlan_adoption(
        &mut self,
        before: &Config,
        request: &crate::AdoptVlanRequest,
    ) -> Result<crate::VlanAdoption> {
        let mut faults = self.0.lock().unwrap();
        faults.vlan_prepares += 1;
        let mut config = before.clone();
        config.interfaces.push(serde_json::from_value(json!({
            "name":request.name,"kind":"vlan","role":"unassigned","mtu":1496,"up":true,
            "addresses":["198.51.100.1/24"],"vlan":{"parent":request.parent,"id":request.id}
        }))?);
        if faults.invalid_vlan_capture {
            config.firewall.allow_all_icmp = !config.firewall.allow_all_icmp;
        }
        Ok(crate::VlanAdoption {
            config: config.normalized(),
            receipt: json!({"snapshot":"captured"}),
        })
    }
    fn finish_vlan_adoption(
        &mut self,
        before: &Config,
        adoption: &crate::VlanAdoption,
    ) -> Result<()> {
        let mut faults = self.0.lock().unwrap();
        faults.vlan_finishes += 1;
        ensure!(
            faults.state == *before || faults.state == adoption.config,
            "adoption identity drift"
        );
        if faults.partial_vlan_finish {
            faults.state = adoption.config.clone();
        }
        ensure!(!faults.fail_vlan_finish, "injected VLAN handover failure");
        faults.state = adoption.config.clone();
        Ok(())
    }
    fn path_test_active(&self) -> bool {
        self.0.lock().unwrap().path_active
    }
    fn start_path_test(&mut self, _: &Config, _: crate::PathTestRequest) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        ensure!(!faults.path_active, "path test already active");
        faults.path_active = true;
        faults.path_starts += 1;
        Ok(json!({"id":"11111111111111111111111111111111","state":"armed","active":true}))
    }
    fn path_test_status(&mut self) -> Result<Value> {
        let faults = self.0.lock().unwrap();
        Ok(json!({"id":"11111111111111111111111111111111",
            "state":if faults.path_active {"armed"} else {"idle"}, "active":faults.path_active}))
    }
    fn cancel_path_test(&mut self, _: &str) -> Result<Value> {
        {
            let mut faults = self.0.lock().unwrap();
            ensure!(!faults.path_cleanup_failure, "injected restoration failure");
            faults.path_active = false;
        }
        self.path_test_status()
    }
    fn shutdown_path_test(&mut self) -> Result<()> {
        let mut faults = self.0.lock().unwrap();
        faults.path_shutdowns += 1;
        ensure!(
            !faults.path_cleanup_failure,
            "injected shutdown restoration failure"
        );
        faults.path_active = false;
        Ok(())
    }
    fn shutdown_host_experience(&mut self) -> Result<()> {
        ensure!(
            !self.0.lock().unwrap().experience_shutdown_failure,
            "injected experience shutdown failure"
        );
        Ok(())
    }
    fn configure_reporting_identity(&mut self, system: &SystemConfig) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .reporting_identities
            .push(system.clone());
        Ok(())
    }
    fn dhcp_relay_log(&mut self, query: &crate::DHCPRelayLogQuery) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.dhcp_relay_log_calls += 1;
        if query
            .cursor
            .as_ref()
            .is_some_and(|(_, sequence)| *sequence == 999)
        {
            anyhow::bail!("DHCP relay cursor is ahead of the log");
        }
        faults
            .dhcp_relay_log_response
            .clone()
            .ok_or_else(|| anyhow::anyhow!("injected relay log unavailable"))
    }
    fn deny_log(&mut self, _: &crate::DenyLogQuery) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.deny_log_calls += 1;
        faults
            .deny_log_response
            .clone()
            .ok_or_else(|| anyhow::anyhow!("injected deny-log unavailable"))
    }
    fn bgp_status(&mut self, _: &Config) -> Result<Value> {
        self.0
            .lock()
            .unwrap()
            .bgp_response
            .clone()
            .ok_or_else(|| anyhow::anyhow!("BGP test snapshot unavailable"))
    }
    fn delete_connections(
        &mut self,
        target: Option<(u32, &crate::ConnectionTarget)>,
    ) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.connection_flushes += 1;
        faults
            .connection_targets
            .push(target.map(|(id, target)| (id, target.clone())));
        if faults.missing_connection {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        }
        ensure!(
            !faults.fail_connection_flush,
            "injected connection flush failure; outcome may be partial"
        );
        Ok(json!({"status":"flushed","scope":"fault-test"}))
    }
    fn retry_dhcp(&mut self, _: &Config, interface: &str) -> Result<()> {
        let mut faults = self.0.lock().unwrap();
        faults.dhcp_retries.push(interface.into());
        if faults.typed_network_drift {
            return Err(crate::BackendDrift("injected DHCP ownership drift".into()).into());
        }
        ensure!(!faults.fail_dhcp_retry, "injected DHCP retry failure");
        Ok(())
    }
    fn scope(&self) -> Result<String> {
        Ok("fault-test".into())
    }
    fn initial_configuration(&mut self) -> Result<Config> {
        self.0.lock().unwrap().initial_count += 1;
        Ok(Config::empty())
    }
    fn observe(&mut self, _: &Config) -> Result<Config> {
        let f = self.0.lock().unwrap();
        ensure!(!f.fail_observe, "injected observation error");
        ensure!(!f.worker_failed, "injected worker health error");
        Ok(f.state.clone())
    }
    fn discover_interfaces(&mut self) -> Result<Value> {
        let mut f = self.0.lock().unwrap();
        f.discovery_calls += 1;
        ensure!(!f.discovery_error, "injected discovery read failure");
        Ok(json!([{
            "name":"eth0","kind":"ethernet","index":2,"mac":"02:00:00:00:00:01",
            "mtu":1500,"up":true,"addresses":["192.0.2.10/24","fe80::1/64"],"ownership":"unmanaged",
            "role":null,"addressing_type":null
        }, {
            "name":"lo","kind":"loopback","index":1,"mac":"00:00:00:00:00:00",
            "mtu":65536,"up":true,"addresses":["127.0.0.1/8","::1/128"],"ownership":"loopback",
            "role":"loopback","addressing_type":"static"
        }]))
    }
    fn discover_interface_capabilities(&mut self) -> Result<crate::InterfaceInventory> {
        let mut f = self.0.lock().unwrap();
        f.capability_calls += 1;
        ensure!(!f.discovery_error, "injected capabilities read failure");
        Ok(crate::InterfaceInventory {
            source: crate::InventorySource::Native,
            status: crate::InventoryStatus::Partial,
            kernel_release: Some("synthetic-kernel".into()),
            boot_id: Some("synthetic-boot".into()),
            errors: vec![],
            interfaces: vec![crate::InterfaceCapabilities {
                name: "eth0".into(),
                index: Some(2),
                kind: "ethernet".into(),
                capabilities: vec![crate::PerformanceCapability::unknown(
                    "dpdk",
                    "PMD validation not performed",
                )],
                errors: vec!["synthetic partial source".into()],
                ..Default::default()
            }],
        })
    }
    fn observe_for_repair(&mut self, _: &Config) -> Result<Config> {
        let f = self.0.lock().unwrap();
        if f.typed_network_drift {
            return Err(
                anyhow::Error::new(crate::BackendDrift("injected network drift".into()))
                    .context("verify repair ownership"),
            );
        }

        if f.fail_observe {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected observation error",
            )
            .into());
        }
        Ok(f.state.clone())
    }
    fn apply(&mut self, _: &Config, after: &Config) -> Result<()> {
        let mut f = self.0.lock().unwrap();
        f.apply_count += 1;
        f.state = after.clone();
        if f.fail_applies > 0 {
            f.fail_applies -= 1;
            if f.contextual_apply_error {
                return Err(anyhow::anyhow!("injected partial apply error")
                    .context("native apply failed; previous configuration restored"));
            }
            bail!("injected partial apply error");
        }
        if f.post_apply_drift {
            f.state.firewall.allow_all_icmp = !after.firewall.allow_all_icmp;
        }
        Ok(())
    }
    fn factory_reset(&mut self, before: &Config, after: &Config) -> Result<()> {
        self.apply(before, after)
    }
    fn runtime(&mut self, _: &Config) -> Result<Value> {
        Ok(json!({}))
    }
    fn statistics(&mut self, _: &Config, path: &str, query: &str) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.statistics_calls.push((path.into(), query.into()));
        if let Some(error) = &faults.traffic_error {
            bail!("{error}");
        }
        if let Some(response) = &faults.traffic_response {
            return Ok(response.clone());
        }
        bail!("unsupported test statistics")
    }
    fn repair(&mut self, c: &Config) -> Result<Value> {
        let mut faults = self.0.lock().unwrap();
        faults.state = c.clone();
        faults.worker_failed = false;
        faults.repair_count += 1;
        Ok(json!({}))
    }
}
#[test]
fn dhcp_retry_is_authorized_scoped_and_does_not_change_configuration() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    let mut desired = config();
    desired.interfaces[0].kind = "ethernet".into();
    desired.interfaces[0].addresses.clear();
    desired
        .dhcp_clients
        .insert("lan0".into(), Default::default());
    let pending = submit(&mut engine, desired.clone());
    let path = "/api/v1/interfaces/lan0/dhcp/retry";
    assert_eq!(request(&mut engine, "POST", path, json!({})).status, 409);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    let before = fs::read(fixture.path()).unwrap();
    let permission = vec!["interfaces.write".into()];
    assert_eq!(
        engine
            .request("POST", path, "", "operator", &["state.read".into()], &[])
            .status,
        403
    );
    assert_eq!(
        engine
            .request("POST", path, "", "", &permission, &[])
            .status,
        401
    );
    assert_eq!(
        engine
            .request("GET", path, "", "operator", &permission, &[])
            .status,
        405
    );
    assert_eq!(
        engine
            .request("POST", path, "unexpected=1", "operator", &permission, &[])
            .status,
        400
    );
    for body in [b"null".as_slice(), b"[]", b"{\"unknown\":true}"] {
        assert_eq!(
            engine
                .request("POST", path, "", "operator", &permission, body)
                .status,
            400
        );
    }
    assert_eq!(
        request(
            &mut engine,
            "POST",
            "/api/v1/interfaces/missing0/dhcp/retry",
            json!({})
        )
        .status,
        404
    );
    assert!(faults.lock().unwrap().dhcp_retries.is_empty());
    faults.lock().unwrap().fail_observe = true;
    let reply = engine.request("POST", path, "", "operator", &permission, &[]);
    assert_eq!(reply.status, 202);
    assert_eq!(
        reply.body,
        json!({"interface": "lan0", "status": "retrying"})
    );
    assert_eq!(faults.lock().unwrap().dhcp_retries, ["lan0"]);
    faults.lock().unwrap().fail_dhcp_retry = true;
    assert_eq!(
        engine
            .request("POST", path, "", "operator", &permission, b"{}")
            .status,
        503
    );
    faults.lock().unwrap().fail_dhcp_retry = false;
    faults.lock().unwrap().typed_network_drift = true;
    assert_eq!(
        engine
            .request("POST", path, "", "operator", &permission, &[])
            .status,
        409
    );
    assert_eq!(
        request(
            &mut engine,
            "POST",
            "/api/v1/interfaces/../dhcp/retry",
            json!({})
        )
        .status,
        400
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
    assert_eq!(engine.saved_configuration(), &desired.normalized());
}

#[test]
fn connection_flush_requires_explicit_authorization_and_confirmation() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let before = fs::read(fixture.path()).unwrap();
    let path = "/api/v1/connections";
    let permissions = ["connections.delete".into()];
    let body = br#"{"confirm":true}"#;
    assert_eq!(
        engine
            .request("DELETE", path, "", "", &permissions, body)
            .status,
        401
    );
    for permission in ["state.read", "firewall.write", "transactions.write"] {
        assert_eq!(
            engine
                .request("DELETE", path, "", "operator", &[permission.into()], body)
                .status,
            403
        );
    }
    for method in ["GET", "PUT", "POST"] {
        assert_eq!(
            engine
                .request(method, path, "", "operator", &permissions, body)
                .status,
            405
        );
    }
    for invalid in [
        b"".as_slice(),
        b"{}",
        b"null",
        b"[]",
        br#"{"confirm":false}"#,
        br#"{"confirm":"true"}"#,
        br#"{"confirm":true,"family":"ipv4"}"#,
        br#"{"confirm":true,"confirm":true}"#,
    ] {
        assert_eq!(
            engine
                .request("DELETE", path, "", "operator", &permissions, invalid)
                .status,
            400
        );
    }
    assert_eq!(
        engine
            .request("DELETE", path, "limit=1", "operator", &permissions, body)
            .status,
        400
    );
    engine.set_upgrade_maintenance(true).unwrap();
    assert_eq!(
        engine
            .request("DELETE", path, "", "operator", &permissions, body)
            .status,
        409
    );
    engine.set_upgrade_maintenance(false).unwrap();
    assert_eq!(backend.lock().unwrap().connection_flushes, 0);
    backend.lock().unwrap().fail_observe = true;
    let reply = engine.request("DELETE", path, "", "operator", &permissions, body);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, json!({"status":"flushed","scope":"fault-test"}));
    backend.lock().unwrap().fail_connection_flush = true;
    let reply = engine.request("DELETE", path, "", "operator", &permissions, body);
    assert_eq!(reply.status, 503);
    assert!(reply.body["transaction"].is_null());
    assert_eq!(backend.lock().unwrap().connection_flushes, 2);
    assert_eq!(backend.lock().unwrap().apply_count, 0);
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
    backend.lock().unwrap().fail_observe = false;
    assert_eq!(submit(&mut engine, config()).status, 202);
    assert_eq!(
        engine
            .request("DELETE", path, "", "operator", &permissions, body)
            .status,
        409
    );
    assert_eq!(backend.lock().unwrap().connection_flushes, 2);
}

#[test]
fn simulator_connection_flush_is_explicitly_unsupported() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let reply = engine.request(
        "DELETE",
        "/api/v1/connections",
        "",
        "operator",
        &["connections.delete".into()],
        br#"{"confirm":true}"#,
    );
    assert_eq!(reply.status, 503);
    assert!(
        reply.body["error"]
            .as_str()
            .unwrap()
            .contains("not supported")
    );
}

#[test]
fn connection_delete_targets_id_tuple_and_zone_and_never_falls_back_to_flush() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let before = fs::read(fixture.path()).unwrap();
    let permissions = ["connections.delete".into()];
    let body = br#"{"family":"ipv4","protocol":6,"zone":7,"original":{"source":"192.0.2.2","destination":"198.51.100.2","source_port":50000,"destination_port":443}}"#;
    for path in [
        "/api/v1/connections/",
        "/api/v1/connections/01",
        "/api/v1/connections/-1",
        "/api/v1/connections/4294967296",
        "/api/v1/connections/1/extra",
        "/api/v1/connections/flush",
    ] {
        assert_eq!(
            engine
                .request("DELETE", path, "", "operator", &permissions, body)
                .status,
            400
        );
    }
    let path = "/api/v1/connections/123";
    for invalid in [b"".as_slice(),b"{}",br#"{"confirm":true}"#,br#"{"family":"ipv4","protocol":6,"zone":0,"original":{"source":"192.0.2.2","destination":"198.51.100.2"}}"#] {
        assert_eq!(engine.request("DELETE",path,"","operator",&permissions,invalid).status,400);
    }
    assert_eq!(
        engine
            .request("DELETE", path, "", "operator", &["state.read".into()], body)
            .status,
        403
    );
    assert_eq!(backend.lock().unwrap().connection_flushes, 0);
    let result = engine.request("DELETE", path, "", "operator", &permissions, body);
    assert_eq!(result.status, 200);
    let expected: crate::ConnectionTarget = serde_json::from_slice(body).unwrap();
    assert_eq!(
        backend.lock().unwrap().connection_targets,
        vec![Some((123, expected))]
    );
    backend.lock().unwrap().missing_connection = true;
    assert_eq!(
        engine
            .request("DELETE", path, "", "operator", &permissions, body)
            .status,
        404
    );
    assert!(
        backend
            .lock()
            .unwrap()
            .connection_targets
            .iter()
            .all(Option::is_some)
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
}

#[test]
fn dhcp_retry_rejects_down_or_unconfigured_interfaces() {
    for configured in [false, true] {
        let fixture = Fixture::new();
        let (mut engine, faults) = faulty(&fixture);
        let mut desired = config();
        desired.interfaces[0].kind = "ethernet".into();
        if configured {
            desired.interfaces[0].addresses.clear();
            desired.interfaces[0].up = false;
            desired
                .dhcp_clients
                .insert("lan0".into(), Default::default());
        }
        let pending = submit(&mut engine, desired);
        assert_eq!(
            confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
            200
        );
        assert_eq!(
            request(
                &mut engine,
                "POST",
                "/api/v1/interfaces/lan0/dhcp/retry",
                json!({})
            )
            .status,
            409
        );
        assert!(faults.lock().unwrap().dhcp_retries.is_empty());
    }
}

#[test]
fn saved_startup_never_initializes_or_recaptures_an_empty_journal() {
    let fixture = Fixture::new();
    assert!(Engine::open_saved(&fixture.path(), Box::new(Simulator::new())).is_err());
    assert!(!fixture.path().exists());
    let (engine, faults) = faulty(&fixture);
    let initial_count = faults.lock().unwrap().initial_count;
    drop(engine);
    let engine =
        Engine::open_saved(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    assert_eq!(faults.lock().unwrap().initial_count, initial_count);
    assert_eq!(engine.state.desired, Config::empty());
}

#[test]
fn explicit_factory_reset_replaces_saved_configuration_without_pre_reset_repair() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    let transaction = submit(&mut engine, config());
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let repairs = faults.lock().unwrap().repair_count;
    faults.lock().unwrap().state = Config::empty();
    let mut engine =
        Engine::open_for_factory_reset(&fixture.path(), Box::new(FaultBackend(faults.clone())))
            .unwrap();
    assert_eq!(faults.lock().unwrap().repair_count, repairs);
    faults.lock().unwrap().fail_observe = true;
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/state", Value::Null).status,
        503
    );
    assert_eq!(engine.saved_configuration(), &config().normalized());
    faults.lock().unwrap().fail_observe = false;
    let reset = engine.factory_reset(Config::empty()).unwrap();
    assert_eq!(reset.status, "committed");
    assert_eq!(reset.actor, "local-factory-reset");
    assert_eq!(engine.state.desired, Config::empty());
    assert_eq!(engine.state.revision, test_revision(2));
    assert!(engine.state.active_transaction.is_none());
    assert_eq!(engine.state.transactions.len(), 2);
    engine.shutdown().unwrap();
    assert!(engine.factory_reset(Config::empty()).is_err());
}

#[test]
fn failed_factory_reset_rolls_back_and_active_transactions_block_reset() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    let transaction = submit(&mut engine, config());
    assert!(engine.factory_reset(Config::empty()).is_err());
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    faults.lock().unwrap().fail_applies = 1;
    assert!(engine.factory_reset(Config::empty()).is_err());
    assert_eq!(engine.state.desired, config().normalized());
    assert_eq!(engine.state.revision, test_revision(1));
    assert!(engine.state.active_transaction.is_none());
    assert_eq!(faults.lock().unwrap().state, config().normalized());
}

#[test]
fn loopback_inventory_metadata_cannot_be_submitted_or_enabled_for_dhcp() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let baseline = fs::read(fixture.path()).unwrap();
    let candidate = || serde_json::to_value(config()).unwrap();
    let mut cases = Vec::new();
    let mut reserved_role = candidate();
    reserved_role["interfaces"][0]["role"] = json!("loopback");
    cases.push((reserved_role, 422, "loopback is reserved"));
    for role in ["loopback", "lan", "wan", "unassigned"] {
        let mut loopback = candidate();
        loopback["interfaces"][0]["kind"] = json!("loopback");
        loopback["interfaces"][0]["role"] = json!(role);
        cases.push((loopback, 422, "loopback interfaces are read-only"));
    }
    let mut dhcp = candidate();
    dhcp["dhcp_clients"] = json!({"lo":{}});
    cases.push((dhcp, 422, "DHCP client interface lo is not configured"));
    for addressing_type in ["static", "dhcp", "slaac", "none"] {
        let mut copied_discovery_field = candidate();
        copied_discovery_field["interfaces"][0]["kind"] = json!("loopback");
        copied_discovery_field["interfaces"][0]["role"] = json!("loopback");
        copied_discovery_field["interfaces"][0]["addressing_type"] = json!(addressing_type);
        cases.push((
            copied_discovery_field,
            422,
            "loopback interfaces are read-only",
        ));
    }
    for (config, status, message) in cases {
        let reply = request(
            &mut engine,
            "POST",
            "/api/v1/transactions",
            json!({
                "base_revision":test_revision(0),"confirm_timeout_seconds":30,"config":config
            }),
        );
        assert_eq!(reply.status, status, "{}", reply.body);
        assert!(
            reply.body["error"].as_str().unwrap().contains(message),
            "{}",
            reply.body
        );
        assert_eq!(fs::read(fixture.path()).unwrap(), baseline);
    }
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    let reply = request(
        &mut engine,
        "GET",
        "/api/v1/interfaces/discovered",
        Value::Null,
    );
    assert_eq!(reply.status, 200);
    assert!(!reply.body.as_array().unwrap().is_empty());
    for row in reply.body.as_array().unwrap() {
        assert!(row.as_object().unwrap().contains_key("role"));
        assert!(row["role"].is_null());
        assert!(row.as_object().unwrap().contains_key("addressing_type"));
        assert!(row["addressing_type"].is_null());
    }
}

#[test]
fn interface_discovery_is_readonly_authorized_and_independent_of_observation() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    faults.lock().unwrap().fail_observe = true;
    let reply = request(
        &mut engine,
        "GET",
        "/api/v1/interfaces/discovered",
        Value::Null,
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.body.as_array().unwrap().len(), 2);
    assert_eq!(reply.body[0]["name"], "eth0");
    assert_eq!(reply.body[0]["ownership"], "unmanaged");
    assert!(reply.body[0].as_object().unwrap().contains_key("role"));
    assert!(reply.body[0]["role"].is_null());
    assert!(
        reply.body[0]
            .as_object()
            .unwrap()
            .contains_key("addressing_type")
    );
    assert!(reply.body[0]["addressing_type"].is_null());
    assert_eq!(
        reply.body[0]["addresses"],
        json!(["192.0.2.10/24", "fe80::1/64"])
    );
    assert_eq!(reply.body[1]["name"], "lo");
    assert_eq!(reply.body[1]["kind"], "loopback");
    assert_eq!(reply.body[1]["ownership"], "loopback");
    assert_eq!(reply.body[1]["role"], "loopback");
    assert_eq!(reply.body[1]["addressing_type"], "static");
    assert_eq!(
        reply.body[1]["addresses"],
        json!(["127.0.0.1/8", "::1/128"])
    );
    assert_eq!(faults.lock().unwrap().apply_count, 0);
    assert_eq!(engine.state.revision, test_revision(0));
    assert!(engine.state.desired.interfaces.is_empty());
    let calls = faults.lock().unwrap().discovery_calls;
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/interfaces/discovered",
                "",
                "readonly",
                &[],
                &[]
            )
            .status,
        403
    );
    assert_eq!(
        engine
            .request("GET", "/api/v1/interfaces/discovered", "", "", &all(), &[])
            .status,
        401
    );
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/interfaces/discovered",
                "unexpected=1",
                "operator",
                &all(),
                &[]
            )
            .status,
        400
    );
    assert_eq!(
        request(
            &mut engine,
            "POST",
            "/api/v1/interfaces/discovered",
            Value::Null
        )
        .status,
        405
    );
    assert_eq!(faults.lock().unwrap().discovery_calls, calls);
    faults.lock().unwrap().discovery_error = true;
    let reply = request(
        &mut engine,
        "GET",
        "/api/v1/interfaces/discovered",
        Value::Null,
    );
    assert_eq!(reply.status, 503);
    assert!(
        reply.body["error"]
            .as_str()
            .unwrap()
            .contains("injected discovery read failure")
    );
}

#[test]
fn capabilities_refresh_is_explicit_authorized_persisted_and_separate_from_config() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    let path = "/api/v1/interface-capabilities";
    let refresh = "/api/v1/interface-capabilities/refresh";
    let before = fs::read(fixture.path()).unwrap();
    let desired = engine.state.desired.clone();
    let revision = engine.state.revision;
    assert!(
        engine
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .body
            .is_null()
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
    assert_eq!(faults.lock().unwrap().capability_calls, 0);
    for (method, target, query, actor, permissions, body, status) in [
        ("GET", path, "", "", all(), "", 401),
        ("GET", path, "", "reader", vec![], "", 403),
        (
            "GET",
            refresh,
            "",
            "reader",
            vec!["state.read".into()],
            "",
            403,
        ),
        ("GET", refresh, "", "", all(), "", 401),
        (
            "GET",
            refresh,
            "",
            "operator",
            vec!["interfaces.write".into()],
            "",
            403,
        ),
        ("POST", path, "", "operator", all(), "", 405),
        ("POST", refresh, "", "operator", all(), "", 405),
        ("HEAD", refresh, "", "operator", all(), "", 405),
        ("DELETE", path, "", "operator", all(), "", 405),
        ("GET", path, "unexpected=1", "operator", all(), "", 400),
        ("GET", path, "", "operator", all(), "{}", 400),
        ("GET", refresh, "unexpected=1", "operator", all(), "", 400),
        ("GET", refresh, "", "operator", all(), "{}", 400),
    ] {
        assert_eq!(
            engine
                .request(method, target, query, actor, &permissions, body.as_bytes())
                .status,
            status
        );
    }
    assert_eq!(faults.lock().unwrap().capability_calls, 0);
    faults.lock().unwrap().fail_observe = true;
    let reply = engine.request("GET", refresh, "", "operator", &all(), &[]);
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.body["inventory"]["status"], "partial");
    assert_eq!(
        reply.body["inventory"]["interfaces"][0]["capabilities"][0]["support"],
        "unknown"
    );
    assert_eq!(engine.state.desired, desired);
    assert_eq!(engine.state.revision, revision);
    assert_eq!(faults.lock().unwrap().apply_count, 0);
    assert_eq!(faults.lock().unwrap().capability_calls, 1);
    let reply = engine.request("GET", refresh, "", "operator", &all(), &[]);
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(faults.lock().unwrap().capability_calls, 2);
    assert_eq!(engine.state.desired, desired);
    assert_eq!(engine.state.revision, revision);
    let saved = reply.body;
    assert_eq!(
        engine
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .body,
        saved
    );
    faults.lock().unwrap().discovery_error = true;
    let failed = engine.request("GET", refresh, "", "operator", &all(), &[]);
    assert_eq!(failed.status, 503);
    assert!(
        failed.body["error"]
            .as_str()
            .unwrap()
            .contains("injected capabilities read failure")
    );
    assert_eq!(
        engine
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .body,
        saved
    );
    faults.lock().unwrap().discovery_error = false;
    engine.store.fail_after.set(Some(0));
    assert_eq!(
        engine
            .request("GET", refresh, "", "operator", &all(), &[])
            .status,
        500
    );
    assert_eq!(
        engine
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .body,
        saved
    );
    drop(engine);
    faults.lock().unwrap().fail_observe = false;
    let calls = faults.lock().unwrap().capability_calls;
    let mut reopened =
        Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    assert_eq!(
        reopened
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .body,
        saved
    );
    assert_eq!(faults.lock().unwrap().capability_calls, calls);
    assert_eq!(reopened.state.revision, revision);
    assert_eq!(reopened.state.desired, desired);
}

#[test]
fn capabilities_survive_transaction_rollback_and_respect_maintenance() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let refresh = "/api/v1/interface-capabilities/refresh";
    let mut candidate = config();
    candidate.interfaces[0].name = "capabilities".into();
    let tx = request(
        &mut engine,
        "POST",
        "/api/v1/transactions",
        json!({
            "base_revision":test_revision(0), "confirm_timeout_seconds":30, "config":candidate
        }),
    );
    assert_eq!(tx.status, 202, "{}", tx.body);
    let refreshed = engine.request("GET", refresh, "", "operator", &all(), &[]);
    assert_eq!(refreshed.status, 200);
    assert_eq!(refreshed.body["inventory"]["source"], "simulator");
    let resource = engine.request(
        "GET",
        "/api/v1/interfaces/capabilities",
        "",
        "reader",
        &all(),
        &[],
    );
    assert_eq!(resource.status, 200);
    assert_eq!(resource.body["name"], "capabilities");
    assert!(refreshed.body["inventory"]["kernel_release"].is_null());
    assert!(refreshed.body["inventory"]["interfaces"][0]["index"].is_null());
    let id = tx.body["id"].as_str().unwrap();
    engine.rollback(id, "test rollback").unwrap();
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/interface-capabilities",
                "",
                "reader",
                &all(),
                &[]
            )
            .body,
        refreshed.body
    );
    engine.set_upgrade_maintenance(true).unwrap();
    assert_eq!(
        engine
            .request("GET", refresh, "", "operator", &all(), &[])
            .status,
        409
    );
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/interface-capabilities",
                "",
                "reader",
                &all(),
                &[]
            )
            .status,
        200
    );
    engine.set_upgrade_maintenance(false).unwrap();
    engine.begin_restart().unwrap();
    assert_eq!(
        engine
            .request("GET", refresh, "", "operator", &all(), &[])
            .status,
        409
    );
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/interface-capabilities",
                "",
                "reader",
                &all(),
                &[]
            )
            .status,
        200
    );
}

fn faulty(f: &Fixture) -> (Engine, Arc<Mutex<Faults>>) {
    let state = Arc::new(Mutex::new(Faults::default()));
    let e = Engine::open(&f.path(), Box::new(FaultBackend(state.clone()))).unwrap();
    (e, state)
}

fn vlan_fixture() -> (Fixture, Engine, Arc<Mutex<Faults>>) {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    let mut baseline = config();
    baseline.interfaces[0].kind = "ethernet".into();
    baseline.system.domain = "example.invalid".into();
    let pending = submit(&mut engine, baseline);
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    (fixture, engine, faults)
}

fn adopt_vlan(engine: &mut Engine) -> Reply {
    request(
        engine,
        "POST",
        "/api/v1/interfaces/adopt-vlan",
        json!({"name":"vlan50","parent":"lan0","id":50}),
    )
}

#[test]
fn vlan_adoption_is_strict_authorized_explicit_and_preserves_saved_configuration() {
    let (fixture, mut engine, faults) = vlan_fixture();
    let original = engine.state.desired.clone();
    let revision = engine.state.revision;
    let bytes = fs::read(fixture.path()).unwrap();
    for (method, query, permissions, body, status) in [
        (
            "GET",
            "",
            all(),
            r#"{"name":"vlan50","parent":"lan0","id":50}"#,
            405,
        ),
        (
            "POST",
            "force=true",
            all(),
            r#"{"name":"vlan50","parent":"lan0","id":50}"#,
            400,
        ),
        (
            "POST",
            "",
            vec!["interfaces.write".into()],
            r#"{"name":"vlan50","parent":"lan0","id":50}"#,
            403,
        ),
        (
            "POST",
            "",
            vec!["transactions.write".into()],
            r#"{"name":"vlan50","parent":"lan0","id":50}"#,
            403,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"vlan50","parent":"lan0","id":50,"force":true}"#,
            400,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"vlan50","parent":"lan0","id":50.1}"#,
            400,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"vlan50","parent":"lan0","id":"50"}"#,
            400,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"vlan50","parent":"lan0"}"#,
            400,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"../vlan50","parent":"lan0","id":50}"#,
            422,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"vlan50","parent":"lan0","id":4095}"#,
            422,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"vlan50","parent":"absent","id":50}"#,
            422,
        ),
        (
            "POST",
            "",
            all(),
            r#"{"name":"lan0","parent":"other","id":50}"#,
            409,
        ),
    ] {
        let reply = engine.request(
            method,
            "/api/v1/interfaces/adopt-vlan",
            query,
            "operator",
            &permissions,
            body.as_bytes(),
        );
        assert_eq!(reply.status, status, "{}", reply.body);
    }
    assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    assert_eq!(faults.lock().unwrap().vlan_prepares, 0);
    faults.lock().unwrap().invalid_vlan_capture = true;
    assert_eq!(adopt_vlan(&mut engine).status, 503);
    assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    assert_eq!(faults.lock().unwrap().vlan_finishes, 0);
    faults.lock().unwrap().invalid_vlan_capture = false;
    let response = engine.request(
        "POST",
        "/api/v1/interfaces/adopt-vlan",
        "",
        "operator",
        &["interfaces.write".into(), "transactions.write".into()],
        br#"{"name":"vlan50","parent":"lan0","id":50}"#,
    );
    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(response.body["interface"]["role"], "unassigned");
    assert_eq!(response.body["interface"]["mtu"], 1496);
    assert_eq!(
        response.body["interface"]["addresses"],
        json!(["198.51.100.1/24"])
    );
    assert_eq!(
        engine.state.revision,
        revision.next(engine.now().date_naive()).unwrap()
    );
    let mut imported = engine.state.desired.clone();
    imported.interfaces.retain(|link| link.name != "vlan50");
    assert_eq!(imported, original);
    assert_eq!(adopt_vlan(&mut engine).status, 409);
    validate_state(&engine.state).unwrap();
}

#[test]
fn vlan_adoption_baseline_survives_transaction_timeout_and_reopen() {
    let (fixture, mut engine, faults) = vlan_fixture();
    assert_eq!(adopt_vlan(&mut engine).status, 200);
    let imported = engine.state.desired.clone();
    let mut candidate = imported.clone();
    candidate.interfaces[0].role = "unassigned".into();
    candidate
        .interfaces
        .iter_mut()
        .find(|link| link.name == "vlan50")
        .unwrap()
        .role = "lan".into();
    let transaction = submit(&mut engine, candidate);
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    engine.now = Some(engine.now() + Duration::seconds(31));
    engine.tick().unwrap();
    assert_eq!(faults.lock().unwrap().state, imported);
    drop(engine);
    let reopened = Engine::open_saved(&fixture.path(), Box::new(FaultBackend(faults))).unwrap();
    assert_eq!(reopened.state.desired, imported);
    assert!(
        reopened
            .state
            .desired
            .interfaces
            .iter()
            .any(|link| link.name == "vlan50")
    );
}

#[test]
fn vlan_adoption_intent_precedes_handover_and_recovers_partial_native_and_core_commit_failures() {
    for failure in ["intent", "handover", "partial", "commit"] {
        let (fixture, mut engine, faults) = vlan_fixture();
        let saved = engine.state.desired.clone();
        let revision = engine.state.revision;
        if failure == "intent" {
            engine.store.fail_after.set(Some(0));
        }
        if failure == "commit" {
            engine.store.fail_after.set(Some(1));
        }
        if failure == "handover" || failure == "partial" {
            let mut faults = faults.lock().unwrap();
            faults.fail_vlan_finish = true;
            faults.partial_vlan_finish = failure == "partial";
        }
        assert_ne!(adopt_vlan(&mut engine).status, 200);
        assert_eq!(engine.state.desired, saved);
        assert_eq!(engine.state.revision, revision);
        if failure == "intent" {
            assert_eq!(faults.lock().unwrap().vlan_finishes, 0);
            assert!(engine.state.vlan_adoption.is_none());
            assert_eq!(faults.lock().unwrap().state, saved);
            continue;
        }
        assert!(engine.configuration_busy());
        let blocked = submit(&mut engine, saved.clone());
        assert_eq!(blocked.status, 409);
        assert_eq!(
            request(
                &mut engine,
                "POST",
                "/api/v1/interfaces/adopt-vlan",
                json!({"name":"vlan60","parent":"lan0","id":60})
            )
            .status,
            409
        );
        assert!(engine.factory_reset(saved.clone()).is_err());
        assert!(engine.set_upgrade_maintenance(true).is_err());
        let pending: State = engine.store.load().unwrap().unwrap();
        assert!(pending.vlan_adoption.is_some());
        drop(engine);
        faults.lock().unwrap().fail_vlan_finish = false;
        let mut reopened =
            Engine::open_saved(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
        assert!(!reopened.configuration_busy());
        assert_eq!(
            reopened.state.revision,
            revision.next(reopened.now().date_naive()).unwrap()
        );
        assert_eq!(
            reopened.state.desired.interfaces.len(),
            saved.interfaces.len() + 1
        );
        assert_eq!(faults.lock().unwrap().state, reopened.state.desired);
        assert_eq!(faults.lock().unwrap().vlan_prepares, 1);
        assert_eq!(adopt_vlan(&mut reopened).status, 409);
        validate_state(&reopened.state).unwrap();
    }
}
#[test]
fn apply_failure_rolls_back_and_returns_transaction() {
    let f = Fixture::new();
    let (mut e, faults) = faulty(&f);
    faults.lock().unwrap().fail_applies = 1;
    let r = submit(&mut e, config());
    assert_eq!(r.status, 500);
    assert_eq!(r.body["transaction"]["status"], "rolled_back");
    assert_eq!(faults.lock().unwrap().state, Config::empty());
    assert!(e.active().is_none());
}
#[test]
fn contextual_apply_failure_preserves_cause_in_response_and_durable_transaction() {
    for fail_applies in [1, 2] {
        let f = Fixture::new();
        let (mut e, faults) = faulty(&f);
        {
            let mut faults = faults.lock().unwrap();
            faults.fail_applies = fail_applies;
            faults.contextual_apply_error = true;
        }
        let r = submit(&mut e, config());
        assert_eq!(r.status, 500);
        let status = if fail_applies == 1 {
            "rolled_back"
        } else {
            "recovery_failed"
        };
        assert_eq!(r.body["transaction"]["status"], status);
        let cause =
            "native apply failed; previous configuration restored: injected partial apply error";
        for error in [&r.body["error"], &r.body["transaction"]["error"]] {
            assert!(error.as_str().unwrap().contains(cause), "{error}");
            if fail_applies == 2 {
                assert_eq!(error.as_str().unwrap().matches(cause).count(), 2);
            }
        }
        let saved: State = e.store.load().unwrap().unwrap();
        let id = r.body["transaction"]["id"].as_str().unwrap();
        assert_eq!(saved.transactions[id].error, r.body["transaction"]["error"]);
        assert_eq!(saved.transactions[id].status, status);
    }
}
#[test]
fn failed_recovery_blocks_writes_and_manual_retry_succeeds() {
    let f = Fixture::new();
    let (mut e, faults) = faulty(&f);
    faults.lock().unwrap().fail_applies = 2;
    let r = submit(&mut e, config());
    assert_eq!(r.status, 500);
    assert_eq!(r.body["transaction"]["status"], "recovery_failed");
    let id = r.body["transaction"]["id"].as_str().unwrap();
    assert_eq!(submit(&mut e, config()).status, 409);
    let r = request(
        &mut e,
        "POST",
        &format!("/api/v1/transactions/{id}/rollback"),
        Value::Null,
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(e.active().is_none());
}
#[test]
fn intent_is_durable_before_backend_changes() {
    let f = Fixture::new();
    let (mut e, faults) = faulty(&f);
    e.store.fail_after.set(Some(0));
    let r = submit(&mut e, config());
    assert_eq!(r.status, 500);
    assert_eq!(faults.lock().unwrap().apply_count, 0);
    assert!(e.state.transactions.is_empty());
    assert!(
        e.store
            .load::<State>()
            .unwrap()
            .unwrap()
            .transactions
            .is_empty()
    );
}
#[test]
fn pending_save_failure_triggers_rollback() {
    let f = Fixture::new();
    let mut e = f.engine();
    e.store.fail_after.set(Some(1));
    let r = submit(&mut e, config());
    assert_eq!(r.status, 500);
    assert_eq!(r.body["transaction"]["status"], "rolled_back");
    assert!(e.active().is_none());
    assert_eq!(e.state.revision, test_revision(0));
}
#[test]
fn failed_confirmation_save_preserves_pending_and_is_retryable() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = submit(&mut e, config());
    let id = r.body["id"].as_str().unwrap();
    e.store.fail_after.set(Some(0));
    assert_eq!(confirm(&mut e, id).status, 500);
    assert_eq!(e.state.revision, test_revision(0));
    assert_eq!(e.active().unwrap().status, "pending_confirmation");
    assert_eq!(confirm(&mut e, id).status, 200);
    assert_eq!(e.state.revision, test_revision(1));
}
#[test]
fn failed_rollback_result_save_keeps_durable_recovery_intent() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = submit(&mut e, config());
    let id = r.body["id"].as_str().unwrap().to_string();
    e.store.fail_after.set(Some(1));
    assert!(e.rollback(&id, "test").is_err());
    assert_eq!(e.active().unwrap().status, "recovery_failed");
    let durable = e.store.load::<State>().unwrap().unwrap();
    assert_eq!(durable.transactions[&id].status, "rolling_back");
    drop(e);
    let e = f.engine();
    assert_eq!(e.state.transactions[&id].status, "rolled_back");
}
#[test]
fn drift_blocks_submit_and_confirmation() {
    let f = Fixture::new();
    let (mut e, faults) = faulty(&f);
    faults.lock().unwrap().state.firewall.allow_all_icmp = false;
    let r = request(&mut e, "GET", "/api/v1/state", Value::Null);
    assert_eq!(r.body["drift"], true);
    assert_eq!(submit(&mut e, config()).status, 409);
    faults.lock().unwrap().state = Config::empty();
    let r = submit(&mut e, config());
    assert_eq!(r.status, 202, "{}", r.body);
    let id = r.body["id"].as_str().unwrap();
    faults.lock().unwrap().state.firewall.allow_all_icmp = false;
    assert_eq!(confirm(&mut e, id).status, 409);
    assert_eq!(e.state.revision, test_revision(0));
    assert!(e.active().is_some());
}
#[test]
fn post_apply_verification_mismatch_never_becomes_pending() {
    let f = Fixture::new();
    let (mut e, faults) = faulty(&f);
    faults.lock().unwrap().post_apply_drift = true;
    let r = submit(&mut e, config());
    assert_eq!(r.status, 500);
    assert_ne!(r.body["transaction"]["status"], "pending_confirmation");
}
#[test]
fn state_lock_contention_and_release() {
    let f = Fixture::new();
    let e = f.engine();
    assert!(Engine::open(&f.path(), Box::new(Simulator::new())).is_err());
    drop(e);
    f.engine();
}
#[test]
fn corrupt_and_incompatible_journals_are_never_reset() {
    for bytes in [
        b"".as_slice(),
        b"{bad",
        b"{}",
        br#"{"scope":"simulator","revision":0,"desired":{},"transactions":{}}"#,
        br#"{"schema":"foreign","sha256":"","state":{}}"#,
    ] {
        let f = Fixture::new();
        fs::write(f.path(), bytes).unwrap();
        assert!(Engine::open(&f.path(), Box::new(Simulator::new())).is_err());
        assert_eq!(fs::read(f.path()).unwrap(), bytes);
    }
    let f = Fixture::new();
    let e = f.engine();
    drop(e);
    let mut bytes = fs::read(f.path()).unwrap();
    let offset = bytes.iter().position(|b| *b == b'0').unwrap();
    bytes[offset] = b'1';
    fs::write(f.path(), &bytes).unwrap();
    assert!(Engine::open(&f.path(), Box::new(Simulator::new())).is_err());
    assert_eq!(fs::read(f.path()).unwrap(), bytes);
}
#[test]
fn typed_history_and_active_pointer_integrity_are_checked() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = submit(&mut e, config());
    let id = r.body["id"].as_str().unwrap();
    confirm(&mut e, id);
    let original = e.state.clone();
    e.state.transactions.clear();
    e.store.save(&e.state).unwrap();
    drop(e);
    assert!(Engine::open(&f.path(), Box::new(Simulator::new())).is_err());
    let store = Store::open(&f.path()).unwrap();
    let mut state = original;
    state.active_transaction = Some("missing".into());
    store.save(&state).unwrap();
    drop(store);
    assert!(Engine::open(&f.path(), Box::new(Simulator::new())).is_err());
}
#[test]
fn stale_base_active_conflicts_and_invalid_timeout_have_exact_statuses() {
    let f = Fixture::new();
    let mut e = f.engine();
    let r = request(
        &mut e,
        "POST",
        "/api/v1/transactions",
        json!({"base_revision":test_revision(9),"confirm_timeout_seconds":30,"config":{}}),
    );
    assert_eq!(r.status, 409);
    for timeout in [0, 9, 301] {
        let r = request(
            &mut e,
            "POST",
            "/api/v1/transactions",
            json!({"base_revision":test_revision(0),"confirm_timeout_seconds":timeout,"config":{}}),
        );
        assert_eq!(r.status, 422);
    }
    let r = submit(&mut e, config());
    assert_eq!(r.status, 202);
    assert_eq!(submit(&mut e, config()).status, 409);
}
#[test]
fn strict_json_validation_and_body_limits() {
    let f = Fixture::new();
    let mut e = f.engine();
    for body in [
        br#"{"config":{},"confirm_timeout_seconds":30,"unknown":1}"#.as_slice(),
        br#"{"config":{},"confirm_timeout_seconds":30}{}"#,
        b"null",
        b"[]",
        b"",
    ] {
        assert_eq!(
            e.request("POST", "/api/v1/transactions", "", "operator", &all(), body)
                .status,
            400
        );
    }
    assert_eq!(
        e.request(
            "POST",
            "/api/v1/transactions",
            "",
            "operator",
            &all(),
            &vec![b' '; (1 << 20) + 1]
        )
        .status,
        400
    );
}
#[test]
fn fine_grained_permissions_cover_confirmation_and_restore() {
    let f = Fixture::new();
    let mut e = f.engine();
    let c = config();
    let body = serde_json::to_vec(
        &json!({"base_revision":test_revision(0),"confirm_timeout_seconds":30,"config":c}),
    )
    .unwrap();
    let writer = vec!["transactions.write".into()];
    assert_eq!(
        e.request("POST", "/api/v1/transactions", "", "writer", &writer, &body)
            .status,
        403
    );
    let iface = vec!["transactions.write".into(), "interfaces.write".into()];
    let r = e.request("POST", "/api/v1/transactions", "", "writer", &iface, &body);
    assert_eq!(r.status, 202);
    let id = r.body["id"].as_str().unwrap();
    assert_eq!(
        e.request(
            "POST",
            &format!("/api/v1/transactions/{id}/confirm"),
            "",
            "writer",
            &writer,
            &[]
        )
        .status,
        403
    );
    assert_eq!(confirm(&mut e, id).status, 200);
    let r = e.request(
        "POST",
        &format!("/api/v1/revisions/{}/restore", test_revision(0)),
        "",
        "writer",
        &iface,
        &serde_json::to_vec(
            &json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30}),
        )
        .unwrap(),
    );
    assert_eq!(r.status, 403);
    assert_eq!(
        e.request("GET", "/api/v1/state", "", "writer", &writer, &[])
            .status,
        403
    );
    assert_eq!(
        e.request("GET", "/api/v1/state", "", "", &all(), &[])
            .status,
        401
    );
}
#[test]
fn sando_import_state_and_firewall_changes_confirm_rollback_and_reopen_together() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let initial = engine.committed_revision();
    let mut candidate = config();
    candidate.sando = serde_json::from_value(json!({
        "api_url":"http://sando.example.invalid:8044",
        "sync_enabled":true,
        "hosts_import":{
            "source_url":"http://sando.example.invalid:8044",
            "import_count":1,"last_import_at":"2026-10-30T00:00:00Z",
            "status":"succeeded","imported_count":1,"skipped_count":0
        },
        "rules_import":{
            "source_url":"http://sando.example.invalid:8044",
            "import_count":2,"last_import_at":"2026-10-30T00:01:00Z",
            "status":"partial","imported_count":1,"skipped_count":2
        }
    }))
    .unwrap();
    candidate.firewall.policies = Some(serde_json::from_value(json!({
        "hosts":[{
            "id":"sando-device-1","name":"Camera","addresses":["192.0.2.20"],
            "policy":"drop","rules":[{
                "destination":"203.0.113.53/32","protocol":"udp","destination_ports":[53],"action":"accept"
            }]
        }]
    })).unwrap());
    for denied in ["sando.write", "firewall.write"] {
        let permissions: Vec<_> = all()
            .into_iter()
            .filter(|permission| permission != denied)
            .collect();
        let response = engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "operator",
            &permissions,
            &serde_json::to_vec(
                &json!({"base_revision":initial,"confirm_timeout_seconds":30,"config":candidate}),
            )
            .unwrap(),
        );
        assert_eq!(response.status, 403, "{}", response.body);
        assert!(response.body["error"].as_str().unwrap().contains(denied));
    }
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    let id = pending.body["id"].as_str().unwrap();
    assert_eq!(
        engine.saved_configuration().sando,
        crate::SandoConfig::default()
    );
    assert_eq!(engine.committed_revision(), initial);
    let reader = request(&mut engine, "GET", "/api/v1/revisions/latest", Value::Null);
    assert!(reader.body["config"]["sando"]["hosts_import"].is_null());
    let without_sando: Vec<_> = all()
        .into_iter()
        .filter(|permission| permission != "sando.write")
        .collect();
    for action in ["confirm", "rollback"] {
        assert_eq!(
            engine
                .request(
                    "POST",
                    &format!("/api/v1/transactions/{id}/{action}"),
                    "",
                    "operator",
                    &without_sando,
                    &[]
                )
                .status,
            403
        );
    }
    assert_eq!(confirm(&mut engine, id).status, 200);
    assert_eq!(engine.saved_configuration().sando, candidate.sando);
    assert_eq!(
        engine.saved_configuration().firewall.policies,
        candidate.firewall.policies
    );
    let mut changed = candidate.clone();
    changed.sando.rules_import.as_mut().unwrap().import_count = 3;
    changed.firewall.policies.as_mut().unwrap().hosts[0].rules[0].action = "drop".into();
    let pending = submit(&mut engine, changed);
    assert_eq!(pending.status, 202);
    let pending_id = pending.body["id"].as_str().unwrap().to_owned();
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(engine.saved_configuration().sando, candidate.sando);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{pending_id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.saved_configuration().sando, candidate.sando);
    assert_eq!(
        engine.saved_configuration().firewall.policies,
        candidate.firewall.policies
    );
    let base = engine.committed_revision();
    let restored = request(
        &mut engine,
        "POST",
        &format!("/api/v1/revisions/{initial}/restore"),
        json!({"base_revision":base,"confirm_timeout_seconds":30}),
    );
    assert_eq!(restored.status, 202, "{}", restored.body);
    assert_eq!(
        confirm(&mut engine, restored.body["id"].as_str().unwrap()).status,
        200
    );
    assert_eq!(
        engine.saved_configuration().sando,
        crate::SandoConfig::default()
    );
    assert!(engine.saved_configuration().firewall.policies.is_none());
    drop(engine);
    let mut engine = fixture.engine();
    let historical = request(
        &mut engine,
        "GET",
        &format!("/api/v1/revisions/{base}"),
        Value::Null,
    );
    assert_eq!(historical.body["config"]["sando"], json!(candidate.sando));
}

#[test]
fn automatic_sando_policies_commit_only_real_changes_and_recover_apply_failures() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let mut candidate = config();
    candidate.sando.api_url = "http://sando.example.test".into();
    candidate.sando.policy_sync_enabled = true;
    candidate.firewall.policies = Some(serde_json::from_value(json!({
        "hosts":[{
            "id":"camera","name":"Camera","addresses":["192.0.2.10"],"policy":"drop","rules":[
                {"destination":"198.51.100.1/32","action":"drop"},
                {"destination":"198.51.100.2/32","action":"accept","origin":"import","import_source":"other"},
                {"destination":"198.51.100.3/32","action":"accept","origin":"import","import_source":"sando"}
            ]
        }],
        "interfaces":[{"interface":"lan0","rules":[{"action":"drop","origin":"import","import_source":"sando"}]}]
    })).unwrap());
    let submitted = submit(&mut engine, candidate.clone());
    assert_eq!(submitted.status, 202, "{}", submitted.body);
    assert_eq!(
        confirm(&mut engine, submitted.body["id"].as_str().unwrap()).status,
        200
    );
    let before = engine.committed_revision();
    let entries = [
        json!({"src_ip":"192.0.2.10","dst_ip":"198.51.100.4","protocol":6,"dst_port":443}),
        json!({"src_ip":"192.0.2.10","dst_ip":"*","protocol":1,"dst_port":"*"}),
    ];
    let transactions = request(&mut engine, "GET", "/api/v1/transactions", Value::Null).body;
    let (preview, preview_outcome) = engine.preview_sando_policies(&entries).unwrap();
    assert!(preview_outcome.changed);
    assert_eq!(engine.saved_configuration(), &candidate);
    assert_eq!(engine.committed_revision(), before);
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/transactions", Value::Null).body,
        transactions
    );
    let outcome = engine
        .sync_sando_policies(&candidate.sando.api_url, &entries)
        .unwrap();
    assert!(outcome.changed);
    assert_eq!(
        engine.committed_revision(),
        before.next(engine.now().date_naive()).unwrap()
    );
    assert!(!engine.configuration_busy());
    let saved = engine.saved_configuration().clone();
    assert_eq!(saved, preview);
    assert_eq!(outcome, preview_outcome);
    let policies = saved.firewall.policies.as_ref().unwrap();
    assert_eq!(
        &policies.hosts[0].rules[..2],
        &candidate.firewall.policies.as_ref().unwrap().hosts[0].rules[..2]
    );
    assert_eq!(policies.hosts[0].rules[2].destination, "198.51.100.4/32");
    let mut expected = candidate.clone();
    expected.firewall.policies.as_mut().unwrap().hosts[0].rules = policies.hosts[0].rules.clone();
    assert_eq!(saved, expected);
    let committed = engine.committed_revision();
    assert!(
        !engine
            .sync_sando_policies(&candidate.sando.api_url, &entries)
            .unwrap()
            .changed
    );
    assert_eq!(engine.committed_revision(), committed);
    let reversed: Vec<_> = entries.iter().cloned().rev().collect();
    assert!(
        !engine
            .sync_sando_policies(&candidate.sando.api_url, &reversed)
            .unwrap()
            .changed
    );
    assert_eq!(engine.committed_revision(), committed);
    assert!(
        engine
            .sync_sando_policies(&candidate.sando.api_url, &[json!({"src_ip":"*"})])
            .is_err()
    );
    assert_eq!(engine.saved_configuration(), &saved);
    assert_eq!(engine.committed_revision(), committed);
    faults.lock().unwrap().fail_applies = 1;
    assert!(
        engine
            .sync_sando_policies(&candidate.sando.api_url, &[])
            .is_err()
    );
    assert_eq!(engine.saved_configuration(), &saved);
    assert_eq!(engine.committed_revision(), committed);
    assert!(!engine.configuration_busy());
    let mut provisional = saved.clone();
    provisional.interfaces[0].mtu = 1400;
    let pending = submit(&mut engine, provisional);
    assert_eq!(pending.status, 202);
    assert!(
        engine
            .sync_sando_policies(&candidate.sando.api_url, &[])
            .is_err()
    );
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                pending.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert!(
        engine
            .sync_sando_policies(&candidate.sando.api_url, &[])
            .unwrap()
            .changed
    );
    assert_eq!(
        engine
            .saved_configuration()
            .firewall
            .policies
            .as_ref()
            .unwrap()
            .hosts[0]
            .rules
            .len(),
        2
    );
    let final_config = engine.saved_configuration().clone();
    drop(engine);
    let reopened = Engine::open(&fixture.path(), Box::new(FaultBackend(faults))).unwrap();
    assert_eq!(reopened.saved_configuration(), &final_config);
}

#[test]
fn automatic_sando_enablement_and_source_changes_require_firewall_permission() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = config();
    candidate.sando.api_url = "http://sando.example.test".into();
    let initial = submit(&mut engine, candidate.clone());
    assert_eq!(initial.status, 202);
    assert_eq!(
        confirm(&mut engine, initial.body["id"].as_str().unwrap()).status,
        200
    );
    let permissions: Vec<_> = all()
        .into_iter()
        .filter(|permission| permission != "firewall.write")
        .collect();
    candidate.sando.policy_sync_enabled = true;
    let body = |engine: &Engine, config: &Config| {
        serde_json::to_vec(&json!({
            "base_revision":engine.committed_revision(),"confirm_timeout_seconds":30,"config":config
        }))
        .unwrap()
    };
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "operator",
                &permissions,
                &body(&engine, &candidate)
            )
            .status,
        403
    );
    let enabled = submit(&mut engine, candidate.clone());
    assert_eq!(enabled.status, 202);
    assert_eq!(
        confirm(&mut engine, enabled.body["id"].as_str().unwrap()).status,
        200
    );
    candidate.sando.api_url = "http://other.example.test".into();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "operator",
                &permissions,
                &body(&engine, &candidate)
            )
            .status,
        403
    );
}

#[test]
fn automatic_sando_hosts_require_authority_commit_once_and_preserve_failed_or_busy_state() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let mut candidate = config();
    candidate.sando.api_url = "http://sando.example.test".into();
    candidate.sando.sync_enabled = true;
    let permissions: Vec<_> = all()
        .into_iter()
        .filter(|p| p != "firewall.write")
        .collect();
    let body = serde_json::to_vec(&json!({"base_revision":engine.committed_revision(),"confirm_timeout_seconds":30,"config":candidate})).unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "operator",
                &permissions,
                &body
            )
            .status,
        403
    );
    let initial = submit(&mut engine, candidate.clone());
    assert_eq!(initial.status, 202);
    let id = initial.body["id"].as_str().unwrap();
    for action in ["confirm", "rollback"] {
        assert_eq!(
            engine
                .request(
                    "POST",
                    &format!("/api/v1/transactions/{id}/{action}"),
                    "",
                    "operator",
                    &permissions,
                    &[]
                )
                .status,
            403
        );
    }
    assert_eq!(confirm(&mut engine, id).status, 200);
    let revision = engine.committed_revision();
    let host = crate::SandoHost {
        addresses: vec!["192.0.2.20".parse().unwrap()],
        host_name: Some("Camera".into()),
    };
    let outcome = engine
        .sync_sando_hosts(&candidate.sando.api_url, std::slice::from_ref(&host))
        .unwrap();
    assert_eq!(outcome.added_count, 1);
    assert!(outcome.changed);
    assert_eq!(
        engine.committed_revision(),
        revision.next(engine.now().date_naive()).unwrap()
    );
    assert!(!engine.configuration_busy());
    let saved = engine.saved_configuration().clone();
    let committed = engine.committed_revision();
    assert!(
        !engine
            .sync_sando_hosts(&candidate.sando.api_url, &[host])
            .unwrap()
            .changed
    );
    assert!(
        engine
            .sync_sando_hosts(&candidate.sando.api_url, &[])
            .is_err()
    );
    assert_eq!(engine.committed_revision(), committed);
    assert!(
        engine
            .sync_sando_hosts("http://other.example.test", &[])
            .is_err()
    );
    let new = crate::SandoHost {
        addresses: vec!["192.0.2.30".parse().unwrap()],
        host_name: None,
    };
    faults.lock().unwrap().fail_applies = 1;
    assert!(
        engine
            .sync_sando_hosts(&candidate.sando.api_url, std::slice::from_ref(&new))
            .is_err()
    );
    assert_eq!(engine.saved_configuration(), &saved);
    assert_eq!(engine.committed_revision(), committed);
    let mut provisional = saved.clone();
    provisional.interfaces[0].mtu = 1400;
    let pending = submit(&mut engine, provisional);
    assert_eq!(pending.status, 202);
    assert!(
        engine
            .sync_sando_hosts(&candidate.sando.api_url, &[new])
            .is_err()
    );
    let pending_id = pending.body["id"].as_str().unwrap().to_owned();
    drop(engine);
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults))).unwrap();
    assert_eq!(engine.saved_configuration(), &saved);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{pending_id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    let mut changed = saved.clone();
    changed.sando.api_url = "http://other.example.test".into();
    let body = serde_json::to_vec(&json!({"base_revision":engine.committed_revision(),"confirm_timeout_seconds":30,"config":changed})).unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "operator",
                &permissions,
                &body
            )
            .status,
        403
    );
}

#[test]
fn automatic_sando_host_deletion_is_owned_atomic_and_durable() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let source = "http://sando.example.test";
    let mut candidate = config();
    candidate.sando.api_url = source.into();
    candidate.sando.sync_enabled = true;
    let reply = submit(&mut engine, candidate);
    assert_eq!(reply.status, 202);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let hosts: Vec<_> = ["192.0.2.20", "192.0.2.30"]
        .iter()
        .map(|address| crate::SandoHost {
            addresses: vec![address.parse().unwrap()],
            host_name: None,
        })
        .collect();
    engine.sync_sando_hosts(source, &hosts).unwrap();
    let mut candidate = engine.saved_configuration().clone();
    candidate.firewall.policies.as_mut().unwrap().hosts[0].rules = serde_json::from_value(
        json!([{"action":"accept"},{"origin":"import","import_source":"sando","action":"drop"}]),
    )
    .unwrap();
    let reply = submit(&mut engine, candidate.clone());
    assert_eq!(reply.status, 202);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let saved = engine.saved_configuration().clone();
    let revision = engine.committed_revision();
    for forged in [None, Some("http://other.example.test".into())] {
        let mut candidate = saved.clone();
        candidate.firewall.policies.as_mut().unwrap().hosts[0].sando_source = forged;
        let reply = submit(&mut engine, candidate);
        assert_eq!(reply.status, 422, "{}", reply.body);
        assert!(
            reply.body["error"]
                .as_str()
                .unwrap()
                .contains("daemon-managed")
        );
    }
    faults.lock().unwrap().fail_applies = 1;
    assert!(engine.sync_sando_hosts(source, &hosts[1..]).is_err());
    assert_eq!(engine.saved_configuration(), &saved);
    assert_eq!(engine.committed_revision(), revision);
    assert!(engine.sync_sando_hosts(source, &[]).is_err());
    drop(engine);
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    assert_eq!(engine.saved_configuration(), &saved);
    let outcome = engine.sync_sando_hosts(source, &hosts[1..]).unwrap();
    assert_eq!((outcome.added_count, outcome.removed_count), (0, 1));
    assert!(!engine.configuration_busy());
    assert_eq!(
        engine.committed_revision(),
        revision.next(engine.now().date_naive()).unwrap()
    );
    assert_eq!(
        engine
            .saved_configuration()
            .firewall
            .policies
            .as_ref()
            .unwrap()
            .hosts
            .len(),
        1
    );
    assert_eq!(
        engine
            .saved_configuration()
            .firewall
            .policies
            .as_ref()
            .unwrap()
            .hosts[0]
            .id,
        "sando_192_0_2_30"
    );
    let committed = engine.committed_revision();
    drop(engine);
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults))).unwrap();
    assert_eq!(engine.committed_revision(), committed);
    assert!(
        !engine
            .sync_sando_hosts(source, &hosts[1..])
            .unwrap()
            .changed
    );
    assert_eq!(engine.committed_revision(), committed);
}

#[test]
fn sando_api_validates_known_fields_instead_of_dropping_invalid_import_state() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    for (sando, status) in [
        (json!({"api_url":"javascript:alert(1)"}), 422),
        (
            json!({"api_url":"http://sando.example.test?token=synthetic"}),
            422,
        ),
        (json!({"api_url":42}), 400),
        (json!({"sync_enabled":true}), 422),
        (json!({"sync_enabled":"true"}), 400),
        (json!({"hosts_import":{"status":"succeeded"}}), 400),
        (
            json!({"hosts_import":{"source_url":"http://sando.example.test","import_count":0,
            "last_import_at":"2026-10-30T00:00:00Z","status":"succeeded","imported_count":0,"skipped_count":0}}),
            422,
        ),
    ] {
        let base = engine.committed_revision();
        let response = request(
            &mut engine,
            "POST",
            "/api/v1/transactions",
            json!({"base_revision":base,"confirm_timeout_seconds":30,"config":{"sando":sando}}),
        );
        assert_eq!(response.status, status, "{}", response.body);
        assert!(response.body["error"].is_string());
        assert_eq!(
            engine.saved_configuration().sando,
            crate::SandoConfig::default()
        );
    }
}

#[test]
fn reporting_identity_tracks_only_committed_system_settings_including_pending_restart() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    assert_eq!(
        backend.lock().unwrap().reporting_identities.last(),
        Some(&SystemConfig::default())
    );
    engine.configure_system(Some(Arc::new(|_| true)));
    let mut candidate = config();
    candidate.system.hostname = "firewall".into();
    candidate.system.domain = "example.test".into();
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    engine.tick().unwrap();
    assert_eq!(
        backend.lock().unwrap().reporting_identities.last(),
        Some(&SystemConfig::default())
    );
    let id = pending.body["id"].as_str().unwrap();
    drop(engine);
    let mut engine =
        Engine::open(&fixture.path(), Box::new(FaultBackend(backend.clone()))).unwrap();
    assert_eq!(
        backend.lock().unwrap().reporting_identities.last(),
        Some(&SystemConfig::default())
    );
    assert_eq!(confirm(&mut engine, id).status, 200);
    engine.tick().unwrap();
    assert_eq!(
        backend.lock().unwrap().reporting_identities.last(),
        Some(&candidate.system)
    );
    let committed = candidate.system.clone();
    candidate.system.domain = "changed.test".into();
    let pending = submit(&mut engine, candidate);
    assert_eq!(pending.status, 202, "{}", pending.body);
    engine.tick().unwrap();
    assert_eq!(
        backend.lock().unwrap().reporting_identities.last(),
        Some(&committed)
    );
    let rollback = request(
        &mut engine,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            pending.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200, "{}", rollback.body);
    engine.tick().unwrap();
    assert_eq!(
        backend.lock().unwrap().reporting_identities.last(),
        Some(&committed)
    );
    drop(engine);
    let _engine = Engine::open(&fixture.path(), Box::new(FaultBackend(backend.clone()))).unwrap();
    assert_eq!(
        backend.lock().unwrap().reporting_identities.last(),
        Some(&committed)
    );
}

#[test]
fn host_system_settings_need_backend_support_and_only_changed_values_are_checked() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = config();
    candidate.system.hostname = "fw-1".into();
    assert_eq!(submit(&mut engine, candidate.clone()).status, 422);
    engine.configure_system(Some(Arc::new(|zone| zone == "UTC")));
    candidate.system.timezone = "Mars/Base".into();
    assert_eq!(submit(&mut engine, candidate.clone()).status, 422);
    candidate.system.timezone = "UTC".into();
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(engine.saved_configuration().system, SystemConfig::default());
    let id = pending.body["id"].as_str().unwrap().to_owned();
    assert_eq!(confirm(&mut engine, &id).status, 200);
    assert_eq!(engine.saved_configuration().system.hostname, "fw-1");
    assert_eq!(engine.saved_configuration().system.timezone, "UTC");

    // A zone that disappears from the host only blocks changing the zone itself.
    engine.configure_system(Some(Arc::new(|_| false)));
    candidate.interfaces[0].mtu = 1400;
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    let id = pending.body["id"].as_str().unwrap().to_owned();
    assert_eq!(confirm(&mut engine, &id).status, 200);
    candidate.system.timezone = "America/Chicago".into();
    assert_eq!(submit(&mut engine, candidate.clone()).status, 422);

    // Clearing is always allowed, and unchanged values survive a backend without support.
    engine.configure_system(None);
    candidate.system.timezone = "UTC".into();
    candidate.interfaces[0].mtu = 1300;
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    let id = pending.body["id"].as_str().unwrap().to_owned();
    assert_eq!(confirm(&mut engine, &id).status, 200);
    // The cosmetic domain needs no host support, even beside managed host settings.
    candidate.system.domain = "home.example.test".into();
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    let id = pending.body["id"].as_str().unwrap().to_owned();
    assert_eq!(confirm(&mut engine, &id).status, 200);
    assert_eq!(
        engine.saved_configuration().system.domain,
        "home.example.test"
    );
    candidate.system = SystemConfig::default();
    assert_eq!(submit(&mut engine, candidate).status, 202);
}

#[test]
fn all_domain_permissions_are_independently_required() {
    let before = Config::empty();
    let cases = [
        (
            "ntp.write",
            json!({"ntp":{"enabled":false,"servers":["ntp.invalid"]}}),
        ),
        (
            "syslog.write",
            json!({"syslog":{"servers":[{"host":"log.invalid","port":514,"transport":"udp"}]}}),
        ),
        ("vnstat.write", json!({"vnstat":{"enabled":true}})),
        ("mqtt.write", json!({"mqtt":{"interval_seconds":120}})),
        ("system.write", json!({"system":{"hostname":"fw-1"}})),
        ("system.write", json!({"system":{"timezone":"UTC"}})),
        (
            "sando.write",
            json!({"sando":{"api_url":"http://192.0.2.10:8044"}}),
        ),
        (
            "system.write",
            json!({"system":{"domain":"home.example.test"}}),
        ),
        (
            "firewall.write",
            json!({"firewall":{"allow_all_icmp":false}}),
        ),
        (
            "nat.write",
            json!({"firewall":{"nat":{"masquerade":[{"family":"ipv4","out_interface":"lan0"}]}}}),
        ),
        (
            "kernel.namespace.write",
            json!({"kernel":{"namespace":{"net.core.somaxconn":"8192"}}}),
        ),
        (
            "kernel.host.write",
            json!({"kernel":{"host":{"net.core.rmem_max":"4194304"}}}),
        ),
        (
            "routes.write",
            json!({"routes":[{"enabled":true,"destination":"0.0.0.0/0","interface":"lan0","table":10000,"metric":1}]}),
        ),
        (
            "routes.write",
            json!({"blackhole":{"name":"blackhole0","action":"unreachable"}}),
        ),
    ];
    for (permission, v) in cases {
        let after: Config = serde_json::from_value(v).unwrap();
        let allowed: Vec<_> = all().into_iter().filter(|p| p != permission).collect();
        let err = authorize(&allowed, &before, &after).expect_err("must deny");
        assert_eq!(err.status, 403);
        assert!(err.error.contains(permission));
        assert!(authorize(&all(), &before, &after).is_ok());
    }
}
#[test]
fn toggling_a_wireguard_peer_requires_wireguard_write_and_commits_through_a_transaction() {
    use base64::Engine as _;
    let fixture = Fixture::new();
    let mut e = fixture.engine();
    let mut config = config();
    config.interfaces[0].kind = "wireguard".into();
    config.interfaces[0].wireguard = Some(crate::WireGuard {
        uplink_interface: None,
        key_ref: "lab-key".into(),
        listen_port: 51820,
        peers: vec![crate::Peer {
            metadata: Default::default(),
            enabled: true,
            public_key: base64::engine::general_purpose::STANDARD.encode([3u8; 32]),
            endpoint: String::new(),
            allowed_ips: vec!["198.51.100.0/24".into()],
            persistent_keepalive_seconds: 25,
        }],
    });
    let reply = submit(&mut e, config.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut e, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let mut disabled = config.clone();
    disabled.interfaces[0].wireguard.as_mut().unwrap().peers[0].enabled = false;
    let without: Vec<_> = all()
        .into_iter()
        .filter(|permission| permission != "wireguard.write")
        .collect();
    let denied = authorize(&without, &config, &disabled).unwrap_err();
    assert_eq!(denied.status, 403);
    assert!(denied.error.contains("wireguard.write"));
    assert!(authorize(&all(), &config, &disabled).is_ok());
    let reply = submit(&mut e, disabled.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        reply.body["candidate"]["interfaces"][0]["wireguard"]["peers"][0]["enabled"],
        false
    );
    assert_eq!(
        confirm(&mut e, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let state = request(&mut e, "GET", "/api/v1/state", Value::Null);
    assert_eq!(
        state.body["desired"]["interfaces"][0]["wireguard"]["peers"][0]["enabled"],
        false
    );
}

#[test]
fn reconcile_repairs_failed_workers_without_weakening_normal_observation() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    for service in [
        "ntp",
        "syslog",
        "vnstat",
        "softflowd",
        "dhcp-relay",
        "gateway-monitoring",
    ] {
        backend.lock().unwrap().worker_failed = true;
        assert_eq!(
            request(&mut engine, "GET", "/api/v1/state", Value::Null).status,
            503
        );
        let before_repairs = backend.lock().unwrap().repair_count;
        let reply = request(
            &mut engine,
            "POST",
            &format!("/api/v1/services/{service}/reconcile"),
            Value::Null,
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(backend.lock().unwrap().repair_count, before_repairs + 1);
        assert!(!backend.lock().unwrap().worker_failed);
        assert_eq!(
            request(&mut engine, "GET", "/api/v1/state", Value::Null).status,
            200
        );
        assert_eq!(engine.state.revision, test_revision(0));
        assert_eq!(engine.state.desired, Config::empty());
    }
}

#[test]
fn reconcile_still_rejects_network_drift_and_observation_errors() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let before_repairs = backend.lock().unwrap().repair_count;
    {
        let mut faults = backend.lock().unwrap();
        faults.worker_failed = true;
        faults.state.firewall.allow_all_icmp = false;
    }
    let reply = request(
        &mut engine,
        "POST",
        "/api/v1/services/softflowd/reconcile",
        Value::Null,
    );
    assert_eq!(reply.status, 409, "{}", reply.body);
    assert_eq!(backend.lock().unwrap().repair_count, before_repairs);
    assert!(backend.lock().unwrap().worker_failed);
    {
        let mut faults = backend.lock().unwrap();
        faults.state = Config::empty();
        faults.typed_network_drift = true;
    }
    let reply = request(
        &mut engine,
        "POST",
        "/api/v1/services/softflowd/reconcile",
        Value::Null,
    );
    assert_eq!(reply.status, 409, "{}", reply.body);
    assert_eq!(backend.lock().unwrap().repair_count, before_repairs);
    assert!(backend.lock().unwrap().worker_failed);
    {
        let mut faults = backend.lock().unwrap();
        faults.state = Config::empty();
        faults.typed_network_drift = false;
        faults.fail_observe = true;
    }
    let reply = request(
        &mut engine,
        "POST",
        "/api/v1/services/softflowd/reconcile",
        Value::Null,
    );
    assert_eq!(reply.status, 503, "{}", reply.body);
    assert_eq!(backend.lock().unwrap().repair_count, before_repairs);
    assert!(backend.lock().unwrap().worker_failed);
}

#[test]
fn unsupported_flow_filters_and_sampling_fail_validation_before_backend_apply() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut config = config();
    config.ipv6_enabled = true;
    config.softflowd = vec![
        serde_json::from_value(json!({
            "name":"flow0","enabled":true,"interface":"lan0","collector":"192.0.2.10:9995",
            "export_version":10,"sampling_rate":1,"max_flows":1024,"snaplen":128,
            "promiscuous":false,"capture_filter":""
        }))
        .unwrap(),
    ];
    for filter in ["", "ip", "ip6", "tcp", "udp", "icmp", "icmp6"] {
        config.softflowd[0].capture_filter = filter.into();
        config.normalize();
        config.validate().unwrap();
    }
    for filter in [
        "ip or ip6",
        "tcp port 443",
        "TCP",
        " tcp",
        "tcp ",
        "icmp\n",
        "\0",
    ] {
        config.softflowd[0].capture_filter = filter.into();
        let reply = submit(&mut engine, config.clone());
        assert_eq!(reply.status, 422, "{filter:?}: {}", reply.body);
        assert!(engine.state.transactions.is_empty());
    }
    config.softflowd[0].capture_filter.clear();
    assert_eq!(config.softflowd[0].max_message_size, 1200);
    for version in [5, 10] {
        config.softflowd[0].export_version = version;
        for enabled in [false, true] {
            config.softflowd[0].enabled = enabled;
            let limit = if version == 5 { 16383 } else { 1000000 };
            for rate in [1, 2, 4, 100, limit] {
                config.softflowd[0].sampling_rate = rate;
                config.validate().unwrap();
            }
            for rate in [-1, 0, limit + 1] {
                config.softflowd[0].sampling_rate = rate;
                let reply = submit(&mut engine, config.clone());
                assert_eq!(reply.status, 422, "{}", reply.body);
                assert!(
                    reply.body.to_string().contains("sampling_rate")
                        || reply.body.to_string().contains("sampling interval"),
                    "{}",
                    reply.body
                );
                assert!(engine.state.transactions.is_empty());
            }
        }
    }
    config.softflowd[0].sampling_rate = 1;
    for enabled in [false, true] {
        config.softflowd[0].enabled = enabled;
        for version in [1, 9] {
            config.softflowd[0].export_version = version;
            let reply = submit(&mut engine, config.clone());
            assert_eq!(reply.status, 422, "{}", reply.body);
            assert!(engine.state.transactions.is_empty());
        }
        config.softflowd[0].export_version = 10;
        for size in [132, 1200, 65507] {
            config.softflowd[0].max_message_size = size;
            config.validate().unwrap();
        }
        for size in [-1, 0, 131, 65508] {
            config.softflowd[0].max_message_size = size;
            let reply = submit(&mut engine, config.clone());
            assert_eq!(reply.status, 422, "{}", reply.body);
            assert!(reply.body.to_string().contains("max_message_size"));
            assert!(engine.state.transactions.is_empty());
        }
        config.softflowd[0].max_message_size = 1200;
    }
}

#[test]
fn source_policy_api_removed_and_configuration_field_ignored_without_mutation() {
    let f = Fixture::new();
    let mut e = f.engine();
    assert!(!PERMISSIONS.contains(&"policy.write"));
    for (method, status) in [("GET", 404), ("POST", 404), ("DELETE", 405)] {
        let reply = request(&mut e, method, "/api/v1/policy-rules", Value::Null);
        assert_eq!(reply.status, status, "{}", reply.body);
    }
    for rules in [
        json!([]),
        json!(null),
        json!([{
            "source":"192.0.2.0/24","table":10000,"priority":10000
        }]),
    ] {
        let reply = request(
            &mut e,
            "POST",
            "/api/v1/transactions",
            json!({"base_revision":test_revision(0),"confirm_timeout_seconds":30,
                "config":{"policy_rules":rules}}),
        );
        assert_eq!(reply.status, 202, "{}", reply.body);
        assert_eq!(
            reply.body["ignored_fields"],
            json!(["/config/policy_rules"])
        );
        assert!(reply.body["candidate"].get("policy_rules").is_none());
        let id = reply.body["id"].as_str().unwrap().to_owned();
        let rolled_back = request(
            &mut e,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null,
        );
        assert_eq!(rolled_back.status, 200, "{}", rolled_back.body);
        assert_eq!(e.state.revision, test_revision(0));
    }
    let state = request(&mut e, "GET", "/api/v1/state", Value::Null);
    for field in ["desired", "observed"] {
        assert!(state.body[field].get("policy_rules").is_none());
    }
}

#[test]
fn unknown_configuration_fields_are_dropped_and_reported_but_known_fields_stay_strict() {
    let f = Fixture::new();
    let mut e = f.engine();
    let body = json!({"base_revision":test_revision(0),"confirm_timeout_seconds":30,"config":{
        "future_top_level":{"a":1},
        "mqtt":{"enabled":false,"mqtt":"same-name-as-parent","extra/slash":1},
        "interfaces":[{"name":"lan0","kind":"dummy","role":"lan","mtu":1500,"up":true,
            "addresses":["192.0.2.1/24"],"preferred_new_option":true}]}});
    let reply = request(&mut e, "POST", "/api/v1/transactions", body);
    assert_eq!(reply.status, 202, "{}", reply.body);
    let mut ignored: Vec<_> = reply.body["ignored_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field.as_str().unwrap().to_owned())
        .collect();
    ignored.sort();
    assert_eq!(
        ignored,
        [
            "/config/future_top_level",
            "/config/interfaces/0/preferred_new_option",
            "/config/mqtt/extra~1slash",
            "/config/mqtt/mqtt",
        ]
    );
    assert_eq!(reply.body["candidate"]["interfaces"][0]["name"], "lan0");
    let id = reply.body["id"].as_str().unwrap().to_owned();
    assert_eq!(confirm(&mut e, &id).status, 200);
    let state = request(&mut e, "GET", "/api/v1/state", Value::Null);
    assert!(state.body["desired"].get("future_top_level").is_none());
    assert!(
        state.body["desired"]["interfaces"][0]
            .get("preferred_new_option")
            .is_none()
    );
    let clean = request(
        &mut e,
        "POST",
        "/api/v1/transactions",
        json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30,"config":state.body["desired"]}),
    );
    assert_eq!(clean.status, 202, "{}", clean.body);
    assert_eq!(clean.body["ignored_fields"], json!([]));
    assert_eq!(
        request(
            &mut e,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                clean.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );

    for config in [
        json!({"mqtt":{"interval_seconds":"sixty"}}),
        json!({"interfaces":[{"name":"lan0","unknown":1}]}),
        json!({"ipv6_enabled":null}),
        json!(null),
    ] {
        let reply = request(
            &mut e,
            "POST",
            "/api/v1/transactions",
            json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30,"config":config}),
        );
        assert_eq!(reply.status, 400, "{config}: {}", reply.body);
    }
    for body in [
        json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30,"config":{},"envelope_extra":1}),
        json!({"base_revision":test_revision(1),"config":{}}),
    ] {
        assert_eq!(
            request(&mut e, "POST", "/api/v1/transactions", body).status,
            400
        );
    }
}

#[test]
fn gateway_monitors_without_public_rules_commit_restart_and_rollback() {
    let f = Fixture::new();
    let mut e = f.engine();
    let example: Value =
        serde_json::from_str(include_str!("../../../examples/gateway-monitoring.json")).unwrap();
    let mut config: Config = serde_json::from_value(example["config"].clone()).unwrap();
    config.interfaces[0].kind = "dummy".into();
    config.interfaces[0].vlan = None;
    let allowed: Vec<_> = all()
        .into_iter()
        .filter(|p| p != "gateway_monitors.write")
        .collect();
    assert_eq!(
        authorize(&allowed, &Config::empty(), &config)
            .unwrap_err()
            .status,
        403
    );
    let reply = submit(&mut e, config.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut e, reply.body["id"].as_str().unwrap()).status,
        200
    );
    drop(e);
    let mut e = Engine::open(
        &f.path(),
        Box::new(Simulator::with_config(config.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(e.saved_configuration(), &config.normalized());
    let reply = submit(&mut e, Config::empty());
    assert_eq!(reply.status, 202, "{}", reply.body);
    let rollback = request(
        &mut e,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            reply.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200, "{}", rollback.body);
    assert_eq!(e.saved_configuration(), &config.normalized());
}

#[test]
fn live_route_table_authorizes_validates_and_preserves_configuration() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let expected = json!({"source":"kernel","scope":"linux:test","byte_order":"little","collected_at_unix_ms":1,"routes":[{"table":255,"type":2}]});
    faults.lock().unwrap().route_table_response = Some(expected.clone());
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let saved = fs::read(fixture.path()).unwrap();
    for (actor, permission, method, query, body, status) in [
        ("", "state.read", "GET", "", "", 401),
        ("reader", "routes.write", "GET", "", "", 403),
        ("reader", "state.read", "POST", "", "", 405),
        ("reader", "state.read", "DELETE", "", "", 405),
        ("reader", "state.read", "GET", "table=254", "", 400),
        ("reader", "state.read", "GET", "", "{}", 400),
    ] {
        let reply = engine.request(
            method,
            "/api/v1/routes/table",
            query,
            actor,
            &[permission.into()],
            body.as_bytes(),
        );
        assert_eq!(reply.status, status, "{}", reply.body);
    }
    assert_eq!(faults.lock().unwrap().route_table_calls, 0);
    let reply = engine.request(
        "GET",
        "/api/v1/routes/table",
        "",
        "reader",
        &["state.read".into()],
        &[],
    );
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, expected);
    assert_eq!(fs::read(fixture.path()).unwrap(), saved);
    faults.lock().unwrap().route_table_response = None;
    let reply = engine.request(
        "GET",
        "/api/v1/routes/table",
        "",
        "reader",
        &["state.read".into()],
        &[],
    );
    assert_eq!(reply.status, 503);
    assert!(
        reply.body["error"]
            .as_str()
            .unwrap()
            .contains("injected route table failure")
    );
    let mut simulator = Fixture::new().engine();
    assert_eq!(
        simulator
            .request(
                "GET",
                "/api/v1/routes/table",
                "",
                "reader",
                &["state.read".into()],
                &[]
            )
            .status,
        503
    );
    assert_eq!(
        request(&mut simulator, "GET", "/api/v1/routes", Value::Null).status,
        200
    );
}

#[test]
fn read_routes_runtime_statistics_and_reconcile_contract() {
    let f = Fixture::new();
    let mut e = f.engine();
    let paths = [
        "state",
        "interfaces",
        "vlans",
        "gateway-monitors",
        "services/softflowd",
        "services/ntp",
        "services/syslog",
        "services/vnstat",
        "routes",
        "firewall/rules",
        "firewall/hosts",
        "firewall/interface-policies",
        "firewall/nat",
        "wireguard",
        "runtime",
        "parent-interfaces",
        "services/softflowd/status",
        "services/dhcp-relay/status",
        "services/gateway-monitoring/status",
        "services/ntp/status",
        "services/syslog/status",
        "services/vnstat/status",
        "kernel/tunables/catalog",
        "kernel/tunables",
        "statistics",
        "statistics/interfaces",
        "statistics/protocols",
        "statistics/link-diagnostics",
        "statistics/gateways",
    ];
    for path in paths {
        let r = request(&mut e, "GET", &format!("/api/v1/{path}"), Value::Null);
        assert_eq!(r.status, 200, "{path}: {}", r.body);
    }
    for service in [
        "softflowd",
        "dhcp-relay",
        "gateway-monitoring",
        "ntp",
        "syslog",
        "vnstat",
    ] {
        let r = request(
            &mut e,
            "POST",
            &format!("/api/v1/services/{service}/reconcile"),
            Value::Null,
        );
        assert_eq!(r.status, 200, "{}", r.body);
    }
    assert_eq!(
        request(
            &mut e,
            "GET",
            "/api/v1/statistics/interfaces/missing",
            Value::Null
        )
        .status,
        404
    );
    assert_eq!(
        request(
            &mut e,
            "GET",
            "/api/v1/statistics/gateways/missing",
            Value::Null
        )
        .status,
        404
    );
    assert_eq!(
        e.request("GET", "/api/v1/statistics", "x=1", "operator", &all(), &[])
            .status,
        400
    );
    assert_eq!(
        request(&mut e, "POST", "/api/v1/statistics", Value::Null).status,
        405
    );
    assert_eq!(
        request(&mut e, "PUT", "/api/v1/state", Value::Null).status,
        405
    );
    assert_eq!(
        request(&mut e, "GET", "/api/v1/unknown", Value::Null).status,
        404
    );
    assert_eq!(
        request(
            &mut e,
            "GET",
            "/api/v1/services/unknown/status",
            Value::Null
        )
        .status,
        404
    );
    assert_eq!(
        request(&mut e, "GET", "/api/v1/interfaces/missing", Value::Null).status,
        404
    );
}
#[test]
fn calendar_revisions_preserve_history_and_recover_after_clock_correction() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let initial = engine.committed_revision();
    let corrected = Utc::now();
    let future = corrected + Duration::days(3);
    engine.now = Some(future);
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    let committed = confirm(&mut engine, transaction.body["id"].as_str().unwrap());
    assert_eq!(committed.status, 200, "{}", committed.body);
    let next_day = Version::first(future.date_naive()).unwrap();
    assert_eq!(engine.committed_revision(), next_day);
    assert_eq!(committed.body["committed_revision"], json!(next_day));
    let first_id = transaction.body["id"].as_str().unwrap().to_owned();
    assert_eq!(
        engine.state.transactions[&first_id].committed_at,
        Some(future)
    );
    drop(engine);
    let mut engine = fixture.engine();
    engine.now = Some(corrected);
    assert_eq!(
        engine.state.transactions[&first_id].committed_at,
        Some(future)
    );
    let restored = request(
        &mut engine,
        "POST",
        &format!("/api/v1/revisions/{initial}/restore"),
        json!({"base_revision":next_day,"confirm_timeout_seconds":30}),
    );
    assert_eq!(restored.status, 202, "{}", restored.body);
    assert_eq!(
        confirm(&mut engine, restored.body["id"].as_str().unwrap()).status,
        200
    );
    assert_eq!(
        engine.committed_revision(),
        next_day.next(corrected.date_naive()).unwrap()
    );
    let restored_id = restored.body["id"].as_str().unwrap();
    assert_eq!(
        engine.state.transactions[restored_id].committed_at,
        Some(corrected)
    );
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    let high_water = next_day
        .next(corrected.date_naive())
        .unwrap()
        .next(corrected.date_naive())
        .unwrap();
    assert_eq!(engine.committed_revision(), high_water);
    let pending = submit(&mut engine, config());
    assert_eq!(pending.status, 202);
    engine
        .rollback(pending.body["id"].as_str().unwrap(), "operator rollback")
        .unwrap();
    assert_eq!(engine.committed_revision(), high_water);
    assert!(engine.active().is_none());
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(engine.committed_revision(), high_water);
    assert_eq!(
        engine.state.transactions[&first_id].committed_at,
        Some(future)
    );
    engine.now = Some(future + Duration::days(1));
    let pending = submit(&mut engine, config());
    assert_eq!(pending.status, 202);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    let next_date = Version::first((future + Duration::days(1)).date_naive()).unwrap();
    assert_eq!(engine.committed_revision(), next_date);
    drop(engine);
    assert_eq!(fixture.engine().committed_revision(), next_date);
}

#[test]
fn archived_rollback_before_initialization_preserves_observed_timestamps_and_reopens() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202);
    let id = transaction.body["id"].as_str().unwrap().to_owned();
    engine.rollback(&id, "operator rollback").unwrap();
    let mut next = engine.state.clone();
    let archived = next.transactions.get_mut(&id).unwrap();
    archived.submitted_at -= Duration::days(120);
    archived.confirmation_deadline = archived
        .confirmation_deadline
        .map(|at| at - Duration::days(120));
    let observed_submission = archived.submitted_at;
    let observed_deadline = archived.confirmation_deadline;
    engine.persist(next).unwrap();
    drop(engine);
    let reopened = fixture.engine();
    assert_eq!(
        reopened.state.transactions[&id].submitted_at,
        observed_submission
    );
    assert_eq!(
        reopened.state.transactions[&id].confirmation_deadline,
        observed_deadline
    );
    assert!(reopened.active().is_none());
}

#[test]
fn clock_step_preserves_commit_history_and_monotonic_confirmation_limit() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let noon = engine
        .state
        .initialized_at
        .date_naive()
        .and_hms_opt(12, 0, 0)
        .unwrap()
        .and_utc();
    engine.now = Some(noon);
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202);
    engine.now = Some(noon - Duration::days(3));
    let committed = confirm(&mut engine, transaction.body["id"].as_str().unwrap());
    assert_eq!(committed.status, 200, "{}", committed.body);
    drop(engine);
    let mut engine = fixture.engine();
    engine.now = Some(noon);
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202);
    engine.now = Some(noon - Duration::days(3));
    engine.confirmation_timer = Some(Instant::now() - std::time::Duration::from_secs(1));
    let expired = confirm(&mut engine, transaction.body["id"].as_str().unwrap());
    assert_eq!(expired.status, 409);
    assert_eq!(expired.body["transaction"]["status"], "rolled_back");
    assert!(engine.active().is_none());
}

#[test]
fn reopening_pending_confirmation_caps_backward_clock_extension_and_tick_rolls_back() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    engine.now = Some(Utc::now() + Duration::days(1));
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202);
    drop(engine);
    let mut reopened = fixture.engine();
    let timer = reopened.confirmation_timer.unwrap();
    assert!(timer.saturating_duration_since(Instant::now()) <= std::time::Duration::from_secs(30));
    reopened.confirmation_timer = Some(Instant::now() - std::time::Duration::from_secs(1));
    reopened.tick().unwrap();
    assert!(reopened.active().is_none());
    assert_eq!(
        reopened.state.transactions[transaction.body["id"].as_str().unwrap()].status,
        "rolled_back"
    );
}

#[test]
fn saved_software_metadata_does_not_change_revisions_or_rollback_to_old_software() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let initial = engine.committed_revision();
    let pending = submit(&mut engine, config());
    assert_eq!(pending.status, 202);
    let metadata = SoftwareMetadata {
        repository: Some("example/netcontrol".into()),
        latest_version: Some("9999.12.31.10".parse().unwrap()),
        update_available: Some(true),
        last_checked_at: Some(Utc::now()),
        ..Default::default()
    };
    engine.update_software_metadata(metadata.clone()).unwrap();
    assert_eq!(engine.committed_revision(), initial);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    assert_eq!(engine.saved_configuration().software, metadata);
    let current = engine.committed_revision();
    let latest = request(&mut engine, "GET", "/api/v1/revisions/latest", Value::Null);
    assert_eq!(latest.body["config"]["software"], json!(metadata));
    let restore = request(
        &mut engine,
        "POST",
        &format!("/api/v1/revisions/{initial}/restore"),
        json!({"base_revision":current,"confirm_timeout_seconds":30}),
    );
    assert_eq!(restore.status, 202, "{}", restore.body);
    assert_eq!(
        confirm(&mut engine, restore.body["id"].as_str().unwrap()).status,
        200
    );
    assert_eq!(engine.saved_configuration().software, metadata);
    let mut forged = engine.saved_configuration().clone();
    forged.software.update_available = Some(false);
    assert_eq!(submit(&mut engine, forged).status, 422);
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(engine.saved_configuration().software, metadata);
    let saved = fs::read(fixture.path()).unwrap();
    engine.store.fail_after.set(Some(0));
    assert!(
        engine
            .update_software_metadata(SoftwareMetadata::default())
            .is_err()
    );
    assert_eq!(engine.saved_configuration().software, metadata);
    assert_eq!(fs::read(fixture.path()).unwrap(), saved);
}

#[test]
fn old_numeric_revision_state_is_rejected_without_overwriting_data() {
    let fixture = Fixture::new();
    let engine = fixture.engine();
    let mut state = serde_json::to_value(&engine.state).unwrap();
    state["revision"] = json!(0);
    engine.store.save(&state).unwrap();
    let saved = fs::read(fixture.path()).unwrap();
    drop(engine);
    assert!(Engine::open(&fixture.path(), Box::new(Simulator::new())).is_err());
    assert_eq!(fs::read(fixture.path()).unwrap(), saved);
}

#[test]
fn latest_revision_tracks_commits_not_provisional_changes_and_survives_restart() {
    let f = Fixture::new();
    let mut e = f.engine();
    let path = "/api/v1/revisions/latest";
    let initial = request(&mut e, "GET", path, Value::Null);
    assert_eq!(initial.status, 200, "{}", initial.body);
    assert_eq!(
        initial.body,
        request(
            &mut e,
            "GET",
            &format!("/api/v1/revisions/{}", test_revision(0)),
            Value::Null
        )
        .body
    );
    assert_eq!(
        initial.body["revision"],
        serde_json::json!(test_revision(0))
    );
    assert_eq!(initial.body["current"], true);
    assert_eq!(initial.body["config"], json!(Config::empty()));

    let applied = submit(&mut e, config());
    assert_eq!(applied.status, 202, "{}", applied.body);
    let id = applied.body["id"].as_str().unwrap();
    assert_eq!(request(&mut e, "GET", path, Value::Null).body, initial.body);
    assert_eq!(confirm(&mut e, id).status, 200);
    let committed = request(&mut e, "GET", path, Value::Null);
    assert_eq!(committed.status, 200, "{}", committed.body);
    assert_eq!(
        committed.body,
        request(
            &mut e,
            "GET",
            &format!("/api/v1/revisions/{}", test_revision(1)),
            Value::Null
        )
        .body
    );
    assert_eq!(
        committed.body["revision"],
        serde_json::json!(test_revision(1))
    );
    assert_eq!(committed.body["current"], true);
    assert_eq!(committed.body["config"], json!(config().normalized()));

    let pending = submit(&mut e, Config::empty());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(
        request(&mut e, "GET", path, Value::Null).body,
        committed.body
    );
    let rollback = request(
        &mut e,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            pending.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200, "{}", rollback.body);
    assert_eq!(
        request(&mut e, "GET", path, Value::Null).body,
        committed.body
    );

    let restored = request(
        &mut e,
        "POST",
        &format!("/api/v1/revisions/{}/restore", test_revision(0)),
        json!({"base_revision":test_revision(1),"confirm_timeout_seconds":30}),
    );
    assert_eq!(restored.status, 202, "{}", restored.body);
    assert_eq!(
        request(&mut e, "GET", path, Value::Null).body,
        committed.body
    );
    assert_eq!(
        confirm(&mut e, restored.body["id"].as_str().unwrap()).status,
        200
    );
    let latest = request(&mut e, "GET", path, Value::Null);
    assert_eq!(latest.status, 200, "{}", latest.body);
    assert_eq!(latest.body["revision"], serde_json::json!(test_revision(2)));
    assert_eq!(
        latest.body["restored_from_revision"],
        serde_json::json!(test_revision(0))
    );
    assert_eq!(latest.body["config"], initial.body["config"]);
    drop(e);
    let mut e = f.engine();
    assert_eq!(request(&mut e, "GET", path, Value::Null).body, latest.body);
}

#[test]
fn latest_revision_is_authorized_readonly_and_independent_of_observation() {
    let f = Fixture::new();
    let (mut e, faults) = faulty(&f);
    let applied = submit(&mut e, config());
    assert_eq!(applied.status, 202, "{}", applied.body);
    assert_eq!(
        confirm(&mut e, applied.body["id"].as_str().unwrap()).status,
        200
    );
    let expected = request(
        &mut e,
        "GET",
        &format!("/api/v1/revisions/{}", test_revision(1)),
        Value::Null,
    )
    .body;
    let saved = fs::read(f.path()).unwrap();
    faults.lock().unwrap().fail_observe = true;
    let path = "/api/v1/revisions/latest";
    let reader = vec!["state.read".into()];
    assert_eq!(e.request("GET", path, "", "", &reader, &[]).status, 401);
    assert_eq!(e.request("GET", path, "", "reader", &[], &[]).status, 403);
    for query in ["limit=1", "before_revision=1", "unknown=1", "limit="] {
        let reply = e.request("GET", path, query, "reader", &reader, &[]);
        assert_eq!(reply.status, 400, "{query}: {}", reply.body);
        assert!(reply.body["error"].is_string());
    }
    let latest = e.request("GET", path, "", "reader", &reader, &[]);
    assert_eq!(latest.status, 200, "{}", latest.body);
    assert_eq!(latest.body, expected);
    assert_eq!(
        request(&mut e, "GET", "/api/v1/state", Value::Null).status,
        503
    );
    assert_eq!(fs::read(f.path()).unwrap(), saved);
    assert_eq!(faults.lock().unwrap().apply_count, 1);
    assert_eq!(
        request(&mut e, "GET", "/api/v1/revisions/latest/extra", Value::Null).status,
        404
    );
}

#[test]
fn revision_pagination_and_strict_queries() {
    let f = Fixture::new();
    let mut e = f.engine();
    for _ in 0..3 {
        let r = submit(&mut e, Config::empty());
        assert_eq!(r.status, 202, "{}", r.body);
        let committed = confirm(&mut e, r.body["id"].as_str().unwrap());
        assert_eq!(committed.status, 200, "{}", committed.body);
    }
    let r = e.request("GET", "/api/v1/revisions", "limit=2", "reader", &all(), &[]);
    assert_eq!(
        r.body["revisions"][0]["revision"],
        serde_json::json!(test_revision(3))
    );
    assert_eq!(
        r.body["next_before_revision"],
        serde_json::json!(test_revision(2))
    );
    let r = e.request(
        "GET",
        "/api/v1/revisions",
        &format!("limit=2&before_revision={}", test_revision(2)),
        "reader",
        &all(),
        &[],
    );
    assert_eq!(
        r.body["revisions"][0]["revision"],
        serde_json::json!(test_revision(1))
    );
    assert!(r.body.get("next_before_revision").is_none());
    for query in [
        "limit=0",
        "limit=101",
        "limit=",
        "limit=1&limit=2",
        "unknown=1",
        "before_revision=-1",
        "before_revision=18446744073709551616",
    ] {
        assert_eq!(
            e.request("GET", "/api/v1/revisions", query, "reader", &all(), &[])
                .status,
            400,
            "{query}"
        );
    }
}
#[test]
fn discord_enable_reference_permissions_confirmation_restart_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut config = Config::empty();
    config.discord.enabled = true;
    config.discord.notify_broadcast = true;
    config.discord.notify_tcp_closures = true;
    config.discord.webhook_ref = "a".repeat(32);
    assert_eq!(submit(&mut engine, config.clone()).status, 422);
    engine.configure_discord(Some([config.discord.webhook_ref.clone()].into()));
    let limited: Vec<_> = all()
        .into_iter()
        .filter(|permission| permission != "discord.write")
        .collect();
    let body = serde_json::to_vec(&json!({
        "base_revision":engine.state.revision,"confirm_timeout_seconds":30,"config":config
    }))
    .unwrap();
    assert_eq!(
        engine
            .request(
                "POST",
                "/api/v1/transactions",
                "",
                "limited",
                &limited,
                &body
            )
            .status,
        403
    );
    let reply = submit(&mut engine, config.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    assert_eq!(engine.saved_configuration().discord, config.discord);
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(config.clone()).unwrap()),
    )
    .unwrap();
    engine.configure_discord(Some([config.discord.webhook_ref.clone()].into()));
    assert_eq!(engine.saved_configuration().discord, config.discord);
    for field in ["notify_broadcast", "notify_tcp_closures"] {
        let mut value = serde_json::to_value(&config).unwrap();
        value["discord"][field] = json!(false);
        let body = serde_json::to_vec(&json!({
            "base_revision":engine.state.revision,"confirm_timeout_seconds":30,"config":value
        }))
        .unwrap();
        assert_eq!(
            engine
                .request(
                    "POST",
                    "/api/v1/transactions",
                    "",
                    "limited",
                    &limited,
                    &body
                )
                .status,
            403
        );
        assert_eq!(engine.saved_configuration().discord, config.discord);
    }
    let disabled = submit(&mut engine, Config::empty());
    assert_eq!(disabled.status, 202);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                disabled.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.saved_configuration().discord, config.discord);
    let disabled = submit(&mut engine, Config::empty());
    assert_eq!(
        confirm(&mut engine, disabled.body["id"].as_str().unwrap()).status,
        200
    );
    assert!(!engine.saved_configuration().discord.enabled);
    assert!(!engine.saved_configuration().discord.notify_broadcast);
    assert!(!engine.saved_configuration().discord.notify_tcp_closures);
}

#[test]
fn drop_logging_permissions_confirmation_persistence_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    assert!(engine.saved_configuration().firewall.drop_logging_enabled);
    let mut disabled = engine.saved_configuration().clone();
    disabled.firewall.drop_logging_enabled = false;
    for missing in ["transactions.write", "firewall.write"] {
        let permissions: Vec<_> = all().into_iter().filter(|p| p != missing).collect();
        let body = serde_json::to_vec(&json!({
            "base_revision":engine.state.revision,"confirm_timeout_seconds":30,"config":disabled
        }))
        .unwrap();
        assert_eq!(
            engine
                .request(
                    "POST",
                    "/api/v1/transactions",
                    "",
                    "limited",
                    &permissions,
                    &body
                )
                .status,
            403
        );
    }

    let reply = submit(&mut engine, disabled.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    assert!(!engine.saved_configuration().firewall.drop_logging_enabled);
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(disabled.clone()).unwrap()),
    )
    .unwrap();
    assert!(!engine.saved_configuration().firewall.drop_logging_enabled);
    let mut enabled = disabled;
    enabled.firewall.drop_logging_enabled = true;
    let reply = submit(&mut engine, enabled.clone());
    assert_eq!(reply.status, 202);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                reply.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert!(!engine.saved_configuration().firewall.drop_logging_enabled);
    let reply = submit(&mut engine, enabled);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    assert!(engine.saved_configuration().firewall.drop_logging_enabled);
}

#[test]
fn drop_export_authorization_private_reference_persistence_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = engine.saved_configuration().clone();
    let export = crate::DropExportConfig {
        url: "https://collector.example/v1/firewall/drops".into(),
        token_ref: "b".repeat(32),
        source_interface: None,
    };
    candidate.firewall.drop_export = Some(export.clone());
    assert_eq!(submit(&mut engine, candidate.clone()).status, 422);
    engine.configure_drop_export(Some([export.token_ref.clone()].into()));
    for missing in ["transactions.write", "firewall.write"] {
        let permissions: Vec<_> = all().into_iter().filter(|p| p != missing).collect();
        let body = serde_json::to_vec(&json!({"base_revision":engine.state.revision,"confirm_timeout_seconds":30,"config":candidate})).unwrap();
        assert_eq!(
            engine
                .request(
                    "POST",
                    "/api/v1/transactions",
                    "",
                    "limited",
                    &permissions,
                    &body
                )
                .status,
            403
        );
    }
    let mut invalid = candidate.clone();
    invalid.firewall.drop_logging_enabled = false;
    assert_eq!(submit(&mut engine, invalid).status, 422);
    let pending = submit(&mut engine, candidate.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(candidate.clone()).unwrap()),
    )
    .unwrap();
    engine.configure_drop_export(Some([export.token_ref.clone()].into()));
    assert_eq!(
        engine.saved_configuration().firewall.drop_export.as_ref(),
        Some(&export)
    );
    candidate.firewall.drop_export = None;
    let pending = submit(&mut engine, candidate);
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                pending.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(
        engine.saved_configuration().firewall.drop_export.as_ref(),
        Some(&export)
    );
}

#[test]
fn rpf_mode_api_authorization_candidate_and_rollback_without_generated_policies() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let initial = config();
    let pending = submit(&mut engine, initial.clone());
    assert_eq!(pending.status, 202, "{}", pending.body);
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    let persisted = fs::read(fixture.path()).unwrap();
    let revision = engine.committed_revision();
    for (actor, permissions, status) in [
        ("", vec!["state.read".into()], 401),
        ("writer", vec!["firewall.write".into()], 403),
        ("reader", vec!["state.read".into()], 200),
    ] {
        let reply = engine.request(
            "GET",
            "/api/v1/firewall/rules",
            "",
            actor,
            &permissions,
            &[],
        );
        assert_eq!(reply.status, status, "{}", reply.body);
        if status == 200 {
            assert_eq!(reply.body["rpf_mode"], "disabled");
            assert!(reply.body.get("system_policies").is_none());
            assert!(reply.body.get("spoof_block").is_none());
        }
    }
    assert_eq!(fs::read(fixture.path()).unwrap(), persisted);
    assert_eq!(engine.committed_revision(), revision);
    let original = request(&mut engine, "GET", "/api/v1/firewall/rules", Value::Null).body;
    let mut changed = initial.clone();
    changed.firewall.rpf_mode = crate::RpfMode::Loose;
    let pending = submit(&mut engine, changed);
    assert_eq!(pending.status, 202, "{}", pending.body);
    let applied = request(&mut engine, "GET", "/api/v1/firewall/rules", Value::Null);
    assert_eq!(applied.status, 200);
    assert_eq!(applied.body["rpf_mode"], "loose");
    assert_eq!(engine.saved_configuration().interfaces, initial.interfaces);
    let rollback = request(
        &mut engine,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            pending.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200, "{}", rollback.body);
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/firewall/rules", Value::Null).body,
        original
    );
    let mut strict = initial;
    strict.firewall.rpf_mode = crate::RpfMode::Strict;
    let pending = submit(&mut engine, strict);
    assert_eq!(pending.status, 202, "{}", pending.body);
    let applied = request(&mut engine, "GET", "/api/v1/firewall/rules", Value::Null);
    assert_eq!(applied.body["rpf_mode"], "strict");
    assert!(applied.body.get("system_policies").is_none());
    assert_eq!(
        confirm(&mut engine, pending.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = fixture.engine();
    let reopened = request(&mut engine, "GET", "/api/v1/firewall/rules", Value::Null);
    assert_eq!(reopened.status, 200, "{}", reopened.body);
    assert_eq!(reopened.body["rpf_mode"], applied.body["rpf_mode"]);
    assert!(
        serde_json::to_value(engine.saved_configuration()).unwrap()["firewall"]
            .get("system_policies")
            .is_none()
    );
    let runtime = request(&mut engine, "GET", "/api/v1/runtime", Value::Null);
    assert_eq!(runtime.status, 200);
    assert_eq!(
        runtime.body["rpf"],
        json!({
            "mode":"strict","family":"ipv4","status":"simulated","rp_filter":null,"drift":null
        })
    );
    let revision = engine.committed_revision();
    for fields in [
        json!({"rpf_mode":null}),
        json!({"rpf_mode":"invalid"}),
        json!({"rpf_mode":1}),
        json!({"spoof_block":true}),
        json!({"system_policies":[]}),
    ] {
        let mut candidate = serde_json::to_value(engine.saved_configuration()).unwrap();
        candidate["firewall"] = fields;
        let reply = request(
            &mut engine,
            "POST",
            "/api/v1/transactions",
            json!({
                "base_revision":revision,"confirm_timeout_seconds":30,"config":candidate
            }),
        );
        assert_eq!(reply.status, 400, "{}", reply.body);
        assert_eq!(engine.committed_revision(), revision);
    }
}

#[test]
fn rpf_mode_permissions_confirmation_persistence_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let original = engine.saved_configuration().clone();
    assert_eq!(original.firewall.rpf_mode, crate::RpfMode::Disabled);
    let mut strict = original.clone();
    strict.firewall.rpf_mode = crate::RpfMode::Strict;
    for missing in ["transactions.write", "firewall.write"] {
        let permissions: Vec<_> = all()
            .into_iter()
            .filter(|permission| permission != missing)
            .collect();
        let body = serde_json::to_vec(&json!({
            "base_revision":engine.state.revision,"confirm_timeout_seconds":30,"config":strict
        }))
        .unwrap();
        assert_eq!(
            engine
                .request(
                    "POST",
                    "/api/v1/transactions",
                    "",
                    "limited",
                    &permissions,
                    &body
                )
                .status,
            403
        );
    }
    let reply = submit(&mut engine, strict.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(strict.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(
        engine.saved_configuration().firewall.rpf_mode,
        crate::RpfMode::Strict
    );
    let reply = submit(&mut engine, original);
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!(
                "/api/v1/transactions/{}/rollback",
                reply.body["id"].as_str().unwrap()
            ),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.saved_configuration(), &strict);
}

fn captured_conntrack() -> KernelConfig {
    let mut captured = crate::missing_conntrack_tunables(&KernelConfig::default());
    captured
        .host
        .values_mut()
        .for_each(|value| *value = "65536".into());
    captured
        .namespace
        .values_mut()
        .for_each(|value| *value = "120".into());
    captured
}

#[test]
fn conntrack_ownership_captures_missing_preserves_saved_credentials_and_is_idempotent() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    let mut before = Config::empty();
    before
        .kernel
        .host
        .insert("net.netfilter.nf_conntrack_max".into(), "131072".into());
    before
        .kernel
        .namespace
        .insert("net.core.somaxconn".into(), "2048".into());
    before.discord.enabled = true;
    before.discord.webhook_ref = "a".repeat(32);
    let mut state = engine.state.clone();
    state.desired = before.clone();
    engine.persist(state).unwrap();
    let mut captured = captured_conntrack();
    captured.host.clear();
    {
        let mut faults = faults.lock().unwrap();
        faults.state = before.clone();
        faults.conntrack_capture = Some(captured.clone());
    }
    let transaction = engine.claim_conntrack_tunables().unwrap().unwrap();
    assert_eq!(transaction.status, "committed");
    assert_eq!(transaction.actor, "system-conntrack-ownership");
    assert!(transaction.confirmation_deadline.is_none());
    assert_eq!(transaction.previous, before);
    let mut expected = before;
    expected.kernel.namespace.extend(captured.namespace);
    assert_eq!(engine.saved_configuration(), &expected);
    assert_eq!(
        expected.kernel.host["net.netfilter.nf_conntrack_max"],
        "131072"
    );
    assert_eq!(faults.lock().unwrap().apply_count, 1);
    let bytes = fs::read(fixture.path()).unwrap();
    assert!(engine.claim_conntrack_tunables().unwrap().is_none());
    assert_eq!(faults.lock().unwrap().conntrack_capture_calls, 1);
    assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    drop(engine);
    let mut engine =
        Engine::open_saved(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    assert_eq!(engine.saved_configuration(), &expected);
    assert!(engine.claim_conntrack_tunables().unwrap().is_none());
}

#[test]
fn conntrack_ownership_capture_errors_and_partial_or_unrelated_results_do_not_write() {
    for captured in [
        None,
        Some(KernelConfig::default()),
        Some({
            let mut value = captured_conntrack();
            value
                .host
                .insert("net.core.rmem_max".into(), "1048576".into());
            value
        }),
        Some({
            let mut value = captured_conntrack();
            value
                .namespace
                .insert("net.netfilter.nf_conntrack_udp_timeout".into(), "0".into());
            value
        }),
    ] {
        let fixture = Fixture::new();
        let (mut engine, faults) = faulty(&fixture);
        faults.lock().unwrap().conntrack_capture = captured;
        let bytes = fs::read(fixture.path()).unwrap();
        assert!(engine.claim_conntrack_tunables().is_err());
        assert_eq!(faults.lock().unwrap().apply_count, 0);
        assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    }
}

#[test]
fn conntrack_ownership_apply_failure_rolls_back_and_retries() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    {
        let mut faults = faults.lock().unwrap();
        faults.conntrack_capture = Some(captured_conntrack());
        faults.fail_applies = 1;
    }
    let before = engine.saved_configuration().clone();
    assert!(engine.claim_conntrack_tunables().is_err());
    assert_eq!(engine.saved_configuration(), &before);
    assert_eq!(faults.lock().unwrap().state, before);
    assert!(engine.active().is_none());
    assert_eq!(
        engine.state.transactions.values().next().unwrap().status,
        "rolled_back"
    );
    assert_eq!(
        engine.claim_conntrack_tunables().unwrap().unwrap().status,
        "committed"
    );
}

#[test]
fn conntrack_ownership_interrupted_local_apply_recovers_before_new_capture() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    faults.lock().unwrap().conntrack_capture = Some(captured_conntrack());
    let transaction = engine.claim_conntrack_tunables().unwrap().unwrap();
    let expected = transaction.candidate.clone();
    let mut state = engine.state.clone();
    state.desired = transaction.previous;
    state.revision = transaction.base_revision;
    state.active_transaction = Some(transaction.id.clone());
    let active = state.transactions.get_mut(&transaction.id).unwrap();
    active.status = "applying_local".into();
    active.committed_revision = None;
    active.committed_at = None;
    active.committed_by.clear();
    engine.persist(state).unwrap();
    drop(engine);
    let mut engine =
        Engine::open_saved(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    assert_eq!(engine.saved_configuration(), &expected);
    assert_eq!(
        engine.state.transactions[&transaction.id].status,
        "committed"
    );
    assert!(engine.active().is_none());
    assert!(engine.claim_conntrack_tunables().unwrap().is_none());
    assert_eq!(faults.lock().unwrap().conntrack_capture_calls, 1);
}

#[test]
fn conntrack_ownership_does_not_interrupt_pending_confirmation() {
    let fixture = Fixture::new();
    let (mut engine, faults) = faulty(&fixture);
    let transaction = submit(&mut engine, config());
    assert_eq!(transaction.status, 202);
    let bytes = fs::read(fixture.path()).unwrap();
    assert!(engine.claim_conntrack_tunables().is_err());
    assert_eq!(faults.lock().unwrap().conntrack_capture_calls, 0);
    assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    assert_eq!(engine.active().unwrap().status, "pending_confirmation");
}

#[test]
fn conntrack_controls_use_existing_permissions_persistence_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut config = Config::empty();
    config
        .kernel
        .host
        .insert("net.netfilter.nf_conntrack_max".into(), "131072".into());
    for parameter in kernel_catalog().into_iter().filter(|parameter| {
        parameter.name.starts_with("net.netfilter.") && parameter.scope == "namespace"
    }) {
        config
            .kernel
            .namespace
            .insert(parameter.name.into(), "300".into());
    }
    let body = serde_json::to_vec(&json!({
        "base_revision":engine.state.revision,
        "confirm_timeout_seconds":30,
        "config":config
    }))
    .unwrap();
    for missing in ["kernel.host.write", "kernel.namespace.write"] {
        let permissions: Vec<_> = all()
            .into_iter()
            .filter(|permission| permission != missing)
            .collect();
        let response = engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "limited",
            &permissions,
            &body,
        );
        assert_eq!(response.status, 403, "{}", response.body);
        assert!(response.body["error"].as_str().unwrap().contains(missing));
        assert_eq!(engine.saved_configuration().kernel, KernelConfig::default());
    }
    let catalog = engine.request(
        "GET",
        "/api/v1/kernel/tunables/catalog",
        "",
        "reader",
        &["state.read".into()],
        &[],
    );
    assert_eq!(catalog.status, 200);
    assert_eq!(
        catalog
            .body
            .as_array()
            .unwrap()
            .iter()
            .filter(|parameter| {
                parameter["name"]
                    .as_str()
                    .unwrap()
                    .starts_with("net.netfilter.")
            })
            .count(),
        9
    );
    let provisional = submit(&mut engine, config.clone());
    assert_eq!(provisional.status, 202, "{}", provisional.body);
    let kernel = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(kernel.body["configured"], json!(config.kernel));
    assert_eq!(kernel.body["observed"], json!(config.kernel));
    let original = kernel.body["captured_original"].clone();
    assert_eq!(original["host"]["net.netfilter.nf_conntrack_max"], "65536");
    assert_eq!(
        original["namespace"]["net.netfilter.nf_conntrack_tcp_timeout_established"],
        "432000"
    );
    assert_eq!(
        confirm(&mut engine, provisional.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(config.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.saved_configuration().kernel, config.kernel);
    let removal = submit(&mut engine, Config::empty());
    assert_eq!(removal.status, 202);
    let kernel = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(kernel.body["effective"], original);
    let rollback = request(
        &mut engine,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            removal.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200);
    assert_eq!(engine.saved_configuration().kernel, config.kernel);
    let kernel = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(kernel.body["effective"], json!(config.kernel));
    let removal = submit(&mut engine, Config::empty());
    assert_eq!(
        confirm(&mut engine, removal.body["id"].as_str().unwrap()).status,
        200
    );
    let kernel = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(kernel.body["effective"], original);
}

#[test]
fn simulator_kernel_removal_and_rollback_restore_original_values() {
    let f = Fixture::new();
    let mut e = f.engine();
    let mut config = Config::empty();
    config
        .kernel
        .namespace
        .insert("net.core.somaxconn".into(), "8192".into());
    let r = submit(&mut e, config);
    let kernel = request(&mut e, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(kernel.body["desired"], json!(KernelConfig::default()));
    assert_eq!(
        kernel.body["configured"]["namespace"]["net.core.somaxconn"],
        "8192"
    );
    assert_eq!(
        kernel.body["captured_original"]["namespace"]["net.core.somaxconn"],
        "4096"
    );
    assert_eq!(confirm(&mut e, r.body["id"].as_str().unwrap()).status, 200);
    let r = submit(&mut e, Config::empty());
    let kernel = request(&mut e, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(
        kernel.body["effective"]["namespace"]["net.core.somaxconn"],
        "4096"
    );
    let rollback = request(
        &mut e,
        "POST",
        &format!(
            "/api/v1/transactions/{}/rollback",
            r.body["id"].as_str().unwrap()
        ),
        Value::Null,
    );
    assert_eq!(rollback.status, 200);
    let kernel = request(&mut e, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(
        kernel.body["effective"]["namespace"]["net.core.somaxconn"],
        "8192"
    );
}

#[test]
fn firewall_counters_are_authorized_readonly_and_identify_provisional_configuration() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let path = "/api/v1/statistics/firewall";
    let get = |engine: &mut Engine| {
        engine.request("GET", path, "", "reader", &["state.read".into()], &[])
    };
    let before = fs::read(fixture.path()).unwrap();
    for (actor, permissions, method, query, body, status) in [
        ("", vec!["state.read".into()], "GET", "", "", 401),
        ("writer", vec!["firewall.write".into()], "GET", "", "", 403),
        ("reader", vec!["state.read".into()], "POST", "", "", 405),
        ("reader", vec!["state.read".into()], "GET", "x=1", "", 400),
        ("reader", vec!["state.read".into()], "GET", "", "{}", 400),
        ("reader", vec!["state.read".into()], "GET", "", "", 200),
    ] {
        let response = engine.request(method, path, query, actor, &permissions, body.as_bytes());
        assert_eq!(response.status, status, "{}", response.body);
        if status == 200 {
            assert_eq!(response.body["schema"], "netcontrol-firewall-counters/v1");
            assert_eq!(response.body["sample"]["status"], "simulated");
            assert!(response.body["generation"].is_null());
            assert!(response.body["ruleset_id"].is_null());
            assert_eq!(response.body["rules"], json!([]));
            assert_eq!(
                response.body["config_revision"],
                json!(engine.committed_revision())
            );
            assert!(response.body["transaction_id"].is_null());
        }
    }
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
    let revision = engine.committed_revision();
    let mut candidate = engine.saved_configuration().clone();
    candidate.firewall.policy = "drop".into();
    let transaction = submit(&mut engine, candidate);
    assert_eq!(transaction.status, 202, "{}", transaction.body);
    let bytes = fs::read(fixture.path()).unwrap();
    let response = get(&mut engine);
    assert_eq!(response.status, 200);
    assert_eq!(response.body["transaction_id"], transaction.body["id"]);
    assert_eq!(response.body["config_revision"], json!(revision));
    assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    assert_eq!(
        confirm(&mut engine, transaction.body["id"].as_str().unwrap()).status,
        200
    );
    let response = get(&mut engine);
    assert_ne!(response.body["config_revision"], json!(revision));
    assert!(response.body["transaction_id"].is_null());
}

#[test]
fn rule_origins_are_persisted_authorized_and_rolled_back_without_backend_imports() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut candidate = config();
    candidate.firewall.allow_all_icmp = false;
    candidate.firewall.rules = serde_json::from_value(json!([
        {"action":"accept","source":"192.0.2.2/32","origin":"manual"},
        {"action":"drop","source":"192.0.2.3/32","origin":"import","import_source":"sando"},
        {"action":"drop","source":"192.0.2.4/32","origin":"import","import_source":"other"}
    ]))
    .unwrap();
    let response = submit(&mut engine, candidate.clone());
    assert_eq!(response.status, 202, "{}", response.body);
    assert_eq!(response.body["ignored_fields"], json!([]));
    let id = response.body["id"].as_str().unwrap();
    assert_eq!(confirm(&mut engine, id).status, 200);
    let original = engine.saved_configuration().clone();
    let mut relabeled = original.clone();
    relabeled.firewall.rules[1].origin = crate::RuleOrigin::Manual;
    relabeled.firewall.rules[1].import_source = None;
    assert_eq!(
        relabeled.operational_value().unwrap(),
        original.operational_value().unwrap()
    );
    let mut permissions = all();
    permissions.retain(|p| p != "firewall.write");
    let denied = engine.request("POST", "/api/v1/transactions", "", "operator", &permissions,
                &serde_json::to_vec(&json!({"base_revision":engine.committed_revision(),"confirm_timeout_seconds":30,"config":relabeled})).unwrap());
    assert_eq!(denied.status, 403);
    let pending = submit(&mut engine, relabeled);
    assert_eq!(pending.status, 202);
    let id = pending.body["id"].as_str().unwrap().to_owned();
    drop(engine);
    let mut engine = fixture.engine();
    assert_eq!(engine.saved_configuration(), &original);
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.saved_configuration(), &original);
    let latest = request(&mut engine, "GET", "/api/v1/revisions/latest", Value::Null);
    assert_eq!(
        latest.body["config"]["firewall"]["rules"][0]["origin"],
        "manual"
    );
    assert_eq!(
        latest.body["config"]["firewall"]["rules"][1]["import_source"],
        "sando"
    );
    assert_eq!(
        latest.body["config"]["firewall"]["rules"][2]["import_source"],
        "other"
    );
}

#[test]
fn rule_origins_tag_generated_counter_rows_and_keep_configured_ownership() {
    let mut config = config();
    config.firewall.rules = serde_json::from_value(json!([
        {"action":"drop","origin":"import","import_source":"sando"}
    ]))
    .unwrap();
    config.firewall.input = Some(
        serde_json::from_value(json!({
            "policy":"drop",
            "interfaces":[{"interface":"lan0","rules":[{"action":"drop","origin":"manual"}]}]
        }))
        .unwrap(),
    );
    config.validate().unwrap();
    let mut response = json!({"rules":[
        {"config_path":"/firewall/rules/0"},
        {"config_path":"/firewall/input/interfaces/0/rules/0"},
        {"config_path":"/firewall/policy"},
        {"config_path":"/firewall/allow_all_icmp"},
        {"config_path":null}
    ]});
    annotate_rule_origins(&mut response, &config).unwrap();
    assert_eq!(response["rules"][0]["origin"], "import");
    assert_eq!(response["rules"][0]["import_source"], "sando");
    assert_eq!(response["rules"][1]["origin"], "manual");
    for index in 2..5 {
        assert_eq!(response["rules"][index]["origin"], "system");
        assert!(response["rules"][index]["import_source"].is_null());
    }
    for bad in [
        json!({"rules":[{}]}),
        json!({"rules":[{"config_path":"/firewall/missing"}]}),
        json!({"rules":[0]}),
    ] {
        assert!(annotate_rule_origins(&mut bad.clone(), &config).is_err());
    }
}
#[test]
fn firewall_counter_backend_errors_are_unavailable_not_successful_zeroes() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let path = "/api/v1/statistics/firewall";
    let get = |engine: &mut Engine| {
        engine.request("GET", path, "", "reader", &["state.read".into()], &[])
    };
    assert_eq!(get(&mut engine).status, 503);
    backend.lock().unwrap().traffic_response = Some(json!(0));
    assert_eq!(get(&mut engine).status, 503);
    backend.lock().unwrap().traffic_response = Some(json!({
        "schema":"netcontrol-firewall-counters/v1","rules":[{"config_path":null,"packets":"18446744073709551615","bytes":"36893488147419103230"}]
    }));
    let response = get(&mut engine);
    assert_eq!(response.status, 200);
    assert_eq!(response.body["rules"][0]["packets"], "18446744073709551615");
    assert_eq!(response.body["rules"][0]["bytes"], "36893488147419103230");
    assert_eq!(
        request(
            &mut engine,
            "GET",
            "/api/v1/statistics/firewall/extra",
            Value::Null
        )
        .status,
        404
    );
}

#[test]
fn host_health_is_authorized_readonly_and_independent_of_configuration_observation() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let path = "/api/v1/statistics/host";
    let expected = json!({"schema":"netcontrol-host-health/v1","sample":{"scope":"host","status":"partial"},"sections":{}});
    backend.lock().unwrap().traffic_response = Some(expected.clone());
    backend.lock().unwrap().fail_observe = true;
    assert_eq!(
        engine.request("GET", path, "", "reader", &[], &[]).status,
        403
    );
    assert_eq!(
        engine
            .request("GET", path, "x=1", "reader", &all(), &[])
            .status,
        400
    );
    assert_eq!(request(&mut engine, "POST", path, Value::Null).status, 405);
    assert_eq!(
        request(
            &mut engine,
            "GET",
            "/api/v1/statistics/host/extra",
            Value::Null
        )
        .status,
        404
    );
    assert!(backend.lock().unwrap().statistics_calls.is_empty());
    let reply = engine.request("GET", path, "", "reader", &["state.read".into()], &[]);
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.body, expected);
    backend.lock().unwrap().traffic_error = Some("host metrics unavailable".into());
    assert_eq!(request(&mut engine, "GET", path, Value::Null).status, 503);
}

#[test]
fn host_health_simulator_never_measures_the_development_host() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let before = request(&mut engine, "GET", "/api/v1/state", Value::Null);
    let reply = request(&mut engine, "GET", "/api/v1/statistics/host", Value::Null);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["sample"]["scope"], "simulator");
    assert_eq!(reply.body["sample"]["status"], "simulated");
    assert!(reply.body["sample"]["boot_id"].is_null());
    let sections = reply.body["sections"].as_object().unwrap();
    assert_eq!(sections.len(), 12);
    for value in sections.values() {
        assert_eq!(value["status"], "simulated");
        assert!(value["data"].is_null());
        assert!(value["error"].is_string());
    }
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/state", Value::Null).body,
        before.body
    );
}

#[test]
fn traffic_history_routes_reach_backend_and_preserve_canonical_history() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let path = "/api/v1/statistics/vnstat";
    {
        let expected = json!({
            "schema":"netcontrol-services/counters/v2",
            "scope":"host",
            "interfaces":{},
            "history":[{
                "collected_at":"2026-10-19T06:30:00Z",
                "interface":"lan0",
                "delta":{"rx_bytes":"1000","tx_bytes":"2000","rx_packets":"10","tx_packets":"20"},
                "reset":false
            }]
        });
        backend.lock().unwrap().traffic_response = Some(expected.clone());
        let reply = request(&mut engine, "GET", path, Value::Null);
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(reply.body, expected);
        assert_eq!(
            backend.lock().unwrap().statistics_calls.last(),
            Some(&(path.to_owned(), String::new()))
        );
    }
}

#[test]
fn traffic_reporting_is_authorized_validated_and_explicitly_unavailable() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let path = "/api/v1/statistics/vnstat/reporting";
    let expected = json!({"scope":"host","last_report_date":null,"last_report_error":null,
        "sent_datagrams":"9007199254740993","failed_datagrams":"0"});
    backend.lock().unwrap().traffic_response = Some(expected.clone());
    assert_eq!(
        request(&mut engine, "GET", path, Value::Null).body,
        expected
    );
    assert_eq!(
        engine.request("GET", path, "", "reader", &[], &[]).status,
        403
    );
    assert_eq!(
        engine
            .request("GET", path, "limit=1", "reader", &all(), &[])
            .status,
        400
    );
    assert_eq!(
        engine
            .request("GET", path, "", "reader", &all(), b"{}")
            .status,
        400
    );
    assert_eq!(request(&mut engine, "POST", path, Value::Null).status, 405);
    backend.lock().unwrap().traffic_error = Some("traffic worker unavailable".into());
    assert_eq!(request(&mut engine, "GET", path, Value::Null).status, 503);
    let simulator_fixture = Fixture::new();
    let mut simulator = simulator_fixture.engine();
    assert_eq!(
        request(&mut simulator, "GET", path, Value::Null).status,
        503
    );
    let mut enabled = Config::empty();
    enabled.vnstat.enabled = true;
    assert_eq!(submit(&mut simulator, enabled).status, 202);
    let unavailable = request(&mut simulator, "GET", path, Value::Null);
    assert_eq!(unavailable.status, 503);
    assert!(
        unavailable.body["error"]
            .as_str()
            .unwrap()
            .contains("simulator does not collect")
    );
}

#[test]
fn traffic_history_auth_query_scope_and_backend_errors_are_not_hidden() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let path = "/api/v1/statistics/vnstat";
    assert_eq!(
        engine.request("GET", path, "", "reader", &[], &[]).status,
        403
    );
    for query in ["limit=10", "scope=host", "unused="] {
        assert_eq!(
            engine
                .request("GET", path, query, "reader", &all(), &[])
                .status,
            400
        );
    }
    for invalid in [
        "/api/v1/statistics/vnstat/host",
        "/api/v1/statistics/vnstat/managed",
        "/api/v1/statistics/vnstat/",
        "/api/v1/statistics/vnstat/unknown",
        "/api/v1/statistics/vnstat/host/extra",
    ] {
        assert_eq!(
            request(&mut engine, "GET", invalid, Value::Null).status,
            404
        );
    }
    assert!(backend.lock().unwrap().statistics_calls.is_empty());
    for error in [
        "vnstat is disabled",
        "traffic worker unavailable",
        "traffic history unavailable: worker stopped",
    ] {
        backend.lock().unwrap().traffic_error = Some(error.into());
        let reply = request(&mut engine, "GET", path, Value::Null);
        assert_eq!(reply.status, 503, "{}", reply.body);
        assert_eq!(reply.body["error"], error);
        assert!(reply.body["transaction"].is_null());
    }
    assert_eq!(request(&mut engine, "POST", path, Value::Null).status, 405);
}

#[test]
fn simulator_traffic_history_never_fabricates_measured_counters() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let status = request(
        &mut engine,
        "GET",
        "/api/v1/services/vnstat/status",
        Value::Null,
    );
    assert_eq!(status.status, 200);
    assert_eq!(
        status.body["instances"],
        json!([{"name":"vnstat","scope":"host","state":"disabled"}])
    );
    {
        let path = "/api/v1/statistics/vnstat";
        let disabled = request(&mut engine, "GET", path, Value::Null);
        assert_eq!(disabled.status, 503);
        assert_eq!(disabled.body["error"], "vnstat is disabled");
    }
    let mut config = Config::empty();
    config.vnstat.enabled = true;
    assert_eq!(submit(&mut engine, config).status, 202);
    {
        let path = "/api/v1/statistics/vnstat";
        let unavailable = request(&mut engine, "GET", path, Value::Null);
        assert_eq!(unavailable.status, 503);
        assert!(
            unavailable.body["error"]
                .as_str()
                .unwrap()
                .contains("simulator does not collect")
        );
        assert!(unavailable.body.get("scopes").is_none());
    }
}

#[test]
fn connection_statistics_are_authorized_filtered_and_readonly() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let expected = json!({"schema":"netcontrol-connections/v1","sample":{"status":"partial"},"connections":[],"summary":{"total":0}});
    backend.lock().unwrap().traffic_response = Some(expected.clone());
    backend.lock().unwrap().fail_observe = true;
    let before = fs::read(fixture.path()).unwrap();
    let path = "/api/v1/statistics/connections";
    let query = "family=ipv4&protocol=tcp&port=443&limit=20&offset=0";
    assert_eq!(
        engine
            .request("GET", path, query, "reader", &[], &[])
            .status,
        403
    );
    assert_eq!(
        engine.request("GET", path, query, "", &all(), &[]).status,
        401
    );
    for query in [
        "unknown=1",
        "limit=0",
        "limit=1001",
        "port=65536",
        "offset=-1",
        "protocol=tcp&protocol=udp",
    ] {
        assert_eq!(
            engine
                .request("GET", path, query, "reader", &["state.read".into()], &[])
                .status,
            400
        );
    }
    assert_eq!(request(&mut engine, "POST", path, Value::Null).status, 405);
    assert!(backend.lock().unwrap().statistics_calls.is_empty());
    let reply = engine.request("GET", path, query, "reader", &["state.read".into()], &[]);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, expected);
    assert_eq!(
        backend.lock().unwrap().statistics_calls,
        [(path.into(), query.into())]
    );
    backend.lock().unwrap().traffic_error = Some("conntrack unavailable".into());
    assert_eq!(
        engine
            .request("GET", path, "", "reader", &["state.read".into()], &[])
            .status,
        503
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
    assert_eq!(backend.lock().unwrap().apply_count, 0);
}

#[test]
fn upgrade_maintenance_blocks_configuration_writes_without_changing_saved_state() {
    let fixture = Fixture::new();
    let (mut engine, backend) = faulty(&fixture);
    let before = fs::read(fixture.path()).unwrap();
    engine.set_upgrade_maintenance(true).unwrap();
    assert_eq!(
        engine
            .request("POST", "/api/v1/transactions", "", "admin", &all(), b"{}")
            .status,
        409
    );
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/state",
                "",
                "reader",
                &["state.read".into()],
                b""
            )
            .status,
        200
    );
    engine.set_upgrade_maintenance(false).unwrap();
    assert_eq!(backend.lock().unwrap().apply_count, 0);
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
    assert_eq!(submit(&mut engine, config()).status, 202);
    assert!(engine.set_upgrade_maintenance(true).is_err());
}

#[test]
fn simulator_connection_statistics_do_not_fabricate_live_sessions_or_totals() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let reply = engine.request(
        "GET",
        "/api/v1/statistics/connections",
        "limit=10",
        "reader",
        &["state.read".into()],
        &[],
    );
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["sample"]["status"], "simulated");
    assert!(reply.body["summary"]["total"].is_null());
    assert_eq!(reply.body["connections"], json!([]));
    assert_eq!(reply.body["limit"], 10);
}

#[test]
fn simulator_statistics_are_explicitly_unmeasured() {
    let f = Fixture::new();
    let mut e = f.engine();
    let transaction = submit(&mut e, config());
    assert_eq!(transaction.status, 202);
    let r = request(
        &mut e,
        "GET",
        "/api/v1/statistics/interfaces/lan0",
        Value::Null,
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body["sample"]["status"], "simulated");
    assert_eq!(r.body["interface"]["status"], "simulated");
    assert!(r.body["interface"]["counters"].is_null());
    assert!(r.body["interface"].get("pid").is_none());
    assert!(r.body.get("uptime").is_none());
    let before = request(&mut e, "GET", "/api/v1/state", Value::Null).body;
    let aggregate = e.request(
        "GET",
        "/api/v1/statistics",
        "",
        "reader",
        &["state.read".into()],
        &[],
    );
    assert_eq!(aggregate.status, 200);
    assert_eq!(aggregate.body["sample"]["status"], "simulated");
    assert_eq!(
        aggregate.body["uptime"],
        json!({
            "scope":"simulator","status":"simulated","data":null,
            "error":"simulator does not measure host uptime","collected_at":null
        })
    );
    assert_eq!(
        request(&mut e, "GET", "/api/v1/state", Value::Null).body,
        before
    );
    assert_eq!(
        e.request("GET", "/api/v1/statistics", "", "reader", &[], &[])
            .status,
        403
    );
    let runtime = request(&mut e, "GET", "/api/v1/runtime", Value::Null);
    assert!(
        runtime.body["appliance_services"]
            .as_array()
            .unwrap()
            .iter()
            .all(|service| service.get("pid").is_none())
    );
}

#[test]
fn shutdown_is_idempotent_and_stops_requests() {
    let f = Fixture::new();
    let mut e = f.engine();
    e.shutdown().unwrap();
    e.shutdown().unwrap();
    assert_eq!(
        request(&mut e, "GET", "/api/v1/state", Value::Null).status,
        503
    );
}

#[test]
fn experience_shutdown_failure_still_saves_state_and_closes_engine() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults {
        experience_shutdown_failure: true,
        ..Faults::default()
    }));
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults))).unwrap();
    engine.state.revision = test_revision(100);
    let revision = serde_json::to_value(engine.state.revision).unwrap();
    assert!(
        engine
            .shutdown()
            .unwrap_err()
            .to_string()
            .contains("experience shutdown")
    );
    let saved: Value = serde_json::from_slice(&fs::read(fixture.path()).unwrap()).unwrap();
    assert_eq!(saved["state"]["revision"], revision);
    engine.shutdown().unwrap();
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/state", Value::Null).status,
        503
    );
}

#[test]
fn path_tests_authorize_block_mutations_and_preserve_secret_free_configuration() {
    let fixture = Fixture::new();
    let faults = Arc::new(Mutex::new(Faults::default()));
    let mut engine = Engine::open(&fixture.path(), Box::new(FaultBackend(faults.clone()))).unwrap();
    let before = fs::read(fixture.path()).unwrap();
    let path = "/api/v1/diagnostics/path-tests";
    let body = json!({"interface":"lan0","source_address":"192.0.2.1","peer_address":"192.0.2.2",
        "maximum_mtu":9000,"pairing_secret":"synthetic-pairing-secret-1234567890"});
    let bytes = serde_json::to_vec(&body).unwrap();
    for denied in ["diagnostics.run", "interfaces.write", "firewall.write"] {
        let permissions: Vec<_> = all().into_iter().filter(|value| value != denied).collect();
        let reply = engine.request("POST", path, "", "operator", &permissions, &bytes);
        assert_eq!(reply.status, 403, "{}", reply.body);
    }
    assert_eq!(
        engine.request("POST", path, "", "", &all(), &bytes).status,
        401
    );
    assert_eq!(
        engine
            .request("POST", path, "x=1", "operator", &all(), &bytes)
            .status,
        400
    );
    assert_eq!(
        engine
            .request("PUT", path, "", "operator", &all(), &bytes)
            .status,
        405
    );
    let mut invalid = body.clone();
    invalid["maximum_mtu"] = json!(65536);
    assert_eq!(request(&mut engine, "POST", path, invalid).status, 422);
    let mut invalid = body.clone();
    invalid["unknown"] = json!(true);
    assert_eq!(request(&mut engine, "POST", path, invalid).status, 400);
    assert_eq!(faults.lock().unwrap().path_starts, 0);
    let started = request(&mut engine, "POST", path, body);
    assert_eq!(started.status, 202, "{}", started.body);
    assert!(engine.configuration_busy());
    assert!(engine.set_upgrade_maintenance(true).is_err());
    assert!(engine.begin_restart().is_err());
    assert_eq!(submit(&mut engine, Config::empty()).status, 409);
    assert_eq!(engine.restart_process("link-diagnostics").status, 409);
    assert_eq!(
        engine
            .request(
                "GET",
                "/api/v1/interface-capabilities/refresh",
                "",
                "operator",
                &all(),
                &[]
            )
            .status,
        409
    );
    let status = engine.request("GET", path, "", "reader", &["state.read".into()], &[]);
    assert_eq!(status.status, 200);
    assert_eq!(status.body["active"], true);
    assert!(!status.body.to_string().contains("pairing"));
    let cancel = "/api/v1/diagnostics/path-tests/11111111111111111111111111111111/cancel";
    assert_eq!(
        engine
            .request("POST", cancel, "", "reader", &["state.read".into()], &[])
            .status,
        403
    );
    assert_eq!(
        engine
            .request("POST", cancel, "", "operator", &all(), b"{}")
            .status,
        400
    );
    let missing = cancel.replace(
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
    );
    assert_eq!(
        engine
            .request("POST", &missing, "", "operator", &all(), &[])
            .status,
        404
    );
    faults.lock().unwrap().path_cleanup_failure = true;
    assert_eq!(
        engine
            .request("POST", cancel, "", "operator", &all(), &[])
            .status,
        503
    );
    assert!(engine.configuration_busy());
    assert!(engine.shutdown().is_err());
    assert!(engine.configuration_busy());
    faults.lock().unwrap().path_cleanup_failure = false;
    assert_eq!(
        engine
            .request("POST", cancel, "", "operator", &all(), &[])
            .status,
        200
    );
    assert!(!engine.configuration_busy());
    assert_eq!(fs::read(fixture.path()).unwrap(), before);
    engine.shutdown().unwrap();
    assert_eq!(faults.lock().unwrap().path_shutdowns, 2);
}
#[test]
fn performance_rps_permissions_persistence_confirmation_and_rollback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut config = Config::empty();
    config.interfaces.push(
        serde_json::from_value(json!({
            "name":"eno1","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]
        }))
        .unwrap(),
    );
    let reply = submit(&mut engine, config.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    config.kernel.rps.insert("eno1/rx-0".into(), "c".into());
    for denied in ["interfaces.write", "kernel.host.write"] {
        let permissions: Vec<_> = all()
            .into_iter()
            .filter(|permission| permission != denied)
            .collect();
        let reply = engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "operator",
            &permissions,
            &serde_json::to_vec(&json!({"base_revision":engine.state.revision,
                "confirm_timeout_seconds":30,"config":config}))
            .unwrap(),
        );
        assert_eq!(reply.status, 403, "{}", reply.body);
        assert!(reply.body["error"].as_str().unwrap().contains(denied));
    }

    let revision = engine.state.revision;
    let reply = submit(&mut engine, config.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    let id = reply.body["id"].as_str().unwrap();
    let observed = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(observed.body["observed"]["rps"]["eno1/rx-0"], "c");
    assert_eq!(observed.body["captured_original"]["rps"]["eno1/rx-0"], "0");
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.state.revision, revision);
    assert!(engine.state.desired.kernel.rps.is_empty());
    let observed = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(observed.body["observed"]["rps"]["eno1/rx-0"], "0");
    let reply = submit(&mut engine, config.clone());
    assert_eq!(reply.status, 202);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let backend = Simulator::with_config(config.clone()).unwrap();
    let mut engine = Engine::open(&fixture.path(), Box::new(backend)).unwrap();
    assert_eq!(engine.state.desired.kernel.rps, config.kernel.rps);
    let state_before = fs::read(fixture.path()).unwrap();
    for (method, query, body, permissions, status) in [
        ("GET", "", "", vec!["state.read".into()], 200),
        ("GET", "extra=1", "", vec!["state.read".into()], 400),
        ("GET", "", "{}", vec!["state.read".into()], 400),
        ("GET", "", "", vec![], 403),
        ("POST", "", "", all(), 405),
    ] {
        let reply = engine.request(
            method,
            "/api/v1/statistics/performance",
            query,
            "operator",
            &permissions,
            body.as_bytes(),
        );
        assert_eq!(reply.status, status, "{}", reply.body);
        if status == 200 {
            assert_eq!(reply.body["sample"]["status"], "simulated");
            assert!(reply.body["sections"]["cpu"]["data"].is_null());
            assert_eq!(reply.body["recommendations"], json!([]));
        }
    }
    assert_eq!(fs::read(fixture.path()).unwrap(), state_before);
}

#[test]
fn wireguard_rps_transactions_authorize_persist_and_restore_deleted_interfaces() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let desired: Config = serde_json::from_value(json!({
        "interfaces":[{"name":"wg0","kind":"wireguard","role":"wan","mtu":1420,"up":true,
            "addresses":[],"wireguard":{"key_ref":"wg-key","listen_port":51820,"peers":[]}}],
        "kernel":{"rps":{"wg0/rx-0":"2"}}
    }))
    .unwrap();
    for denied in ["interfaces.write", "kernel.host.write"] {
        let permissions: Vec<_> = all()
            .into_iter()
            .filter(|permission| permission != denied)
            .collect();
        let reply = engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "operator",
            &permissions,
            &serde_json::to_vec(&json!({"base_revision":engine.state.revision,
                "confirm_timeout_seconds":30,"config":desired}))
            .unwrap(),
        );
        assert_eq!(reply.status, 403, "{}", reply.body);
        assert!(reply.body["error"].as_str().unwrap().contains(denied));
    }
    let reply = submit(&mut engine, desired.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let deleted = submit(&mut engine, Config::empty());
    assert_eq!(deleted.status, 202, "{}", deleted.body);
    let id = deleted.body["id"].as_str().unwrap();
    let rolled_back = request(
        &mut engine,
        "POST",
        &format!("/api/v1/transactions/{id}/rollback"),
        Value::Null,
    );
    assert_eq!(rolled_back.status, 200, "{}", rolled_back.body);
    assert_eq!(engine.state.desired.kernel.rps, desired.kernel.rps);
    assert_eq!(
        request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null).body["observed"]["rps"]
            ["wg0/rx-0"],
        "2"
    );
    drop(engine);
    let backend = Simulator::with_config(desired.clone()).unwrap();
    let engine = Engine::open(&fixture.path(), Box::new(backend)).unwrap();
    assert_eq!(engine.state.desired.kernel.rps, desired.kernel.rps);
}

#[test]
fn performance_rps_pending_restart_timeout_restores_committed_masks() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut initial: Config = serde_json::from_value(json!({
        "interfaces":[{"name":"eno1","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]}],
        "kernel":{"rps":{"eno1/rx-0":"2"}}
    })).unwrap();
    let reply = submit(&mut engine, initial.clone());
    assert_eq!(reply.status, 202);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let revision = engine.state.revision;
    initial.kernel.rps.insert("eno1/rx-0".into(), "c".into());
    let reply = submit(&mut engine, initial.clone());
    assert_eq!(reply.status, 202);
    let id = reply.body["id"].as_str().unwrap().to_owned();
    let sample = engine.request(
        "GET",
        "/api/v1/statistics/performance",
        "",
        "operator",
        &all(),
        &[],
    );
    assert_eq!(sample.status, 200, "{}", sample.body);
    assert_eq!(sample.body["transaction_id"], id);
    assert_eq!(sample.body["config_revision"], json!(revision));
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(initial).unwrap()),
    )
    .unwrap();
    engine.now = engine.active().unwrap().confirmation_deadline;
    engine.tick().unwrap();
    assert_eq!(engine.state.desired.kernel.rps["eno1/rx-0"], "2");
    assert_eq!(engine.state.revision, revision);
    let observed = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(observed.body["observed"]["rps"]["eno1/rx-0"], "2");
    assert!(engine.active().is_none());
}

#[test]
fn nic_offload_and_rfs_transactions_are_permission_checked_saved_and_reversible() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let baseline: Config = serde_json::from_value(json!({
        "interfaces":[{"name":"eno1","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]}],
        "kernel":{"rps":{"eno1/rx-0":"2"}}
    })).unwrap();
    let reply = submit(&mut engine, baseline.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    let mut rfs_only = baseline.clone();
    rfs_only.kernel.rfs = Some(crate::RfsConfig {
        sock_flow_entries: 4096,
        queues: [("eno1/rx-0".into(), 1024)].into(),
    });
    let mut offloads_only = baseline.clone();
    offloads_only
        .kernel
        .offloads
        .insert("eno1".into(), [("rx-checksum".into(), true)].into());
    for candidate in [&rfs_only, &offloads_only] {
        for denied in ["interfaces.write", "kernel.host.write"] {
            let permissions: Vec<_> = all()
                .into_iter()
                .filter(|permission| permission != denied)
                .collect();
            let reply = engine.request(
                "POST",
                "/api/v1/transactions",
                "",
                "operator",
                &permissions,
                &serde_json::to_vec(&json!({"base_revision":engine.state.revision,
                    "confirm_timeout_seconds":30,"config":candidate}))
                .unwrap(),
            );
            assert_eq!(reply.status, 403, "{}", reply.body);
            assert!(reply.body["error"].as_str().unwrap().contains(denied));
        }
    }
    let mut candidate = rfs_only;
    candidate.kernel.offloads = offloads_only.kernel.offloads;
    let revision = engine.state.revision;
    let reply = submit(&mut engine, candidate.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    let id = reply.body["id"].as_str().unwrap();
    let observed = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(observed.body["observed"]["rfs"]["sock_flow_entries"], 4096);
    assert_eq!(
        observed.body["observed"]["offloads"]["eno1"]["rx-checksum"],
        true
    );
    assert_eq!(
        observed.body["captured_original"]["rfs"]["sock_flow_entries"],
        0
    );
    assert_eq!(
        observed.body["captured_original"]["offloads"]["eno1"]["rx-checksum"],
        false
    );
    assert_eq!(
        request(
            &mut engine,
            "POST",
            &format!("/api/v1/transactions/{id}/rollback"),
            Value::Null
        )
        .status,
        200
    );
    assert_eq!(engine.state.revision, revision);
    assert_eq!(engine.state.desired.kernel, baseline.kernel);
    let observed = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(observed.body["observed"]["rfs"]["sock_flow_entries"], 0);
    assert_eq!(
        observed.body["observed"]["offloads"]["eno1"]["rx-checksum"],
        false
    );
    let reply = submit(&mut engine, candidate.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    assert_eq!(
        confirm(&mut engine, reply.body["id"].as_str().unwrap()).status,
        200
    );
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(candidate.clone()).unwrap()),
    )
    .unwrap();
    assert_eq!(engine.state.desired.kernel, candidate.kernel);
    let mut provisional = candidate;
    provisional.kernel.rfs.as_mut().unwrap().sock_flow_entries = 8192;
    provisional
        .kernel
        .offloads
        .get_mut("eno1")
        .unwrap()
        .insert("rx-checksum".into(), false);
    let reply = submit(&mut engine, provisional.clone());
    assert_eq!(reply.status, 202, "{}", reply.body);
    let committed = engine.state.desired.clone();
    let revision = engine.state.revision;
    drop(engine);
    let mut engine = Engine::open(
        &fixture.path(),
        Box::new(Simulator::with_config(provisional).unwrap()),
    )
    .unwrap();
    engine.now = engine.active().unwrap().confirmation_deadline;
    engine.tick().unwrap();
    assert_eq!(engine.state.desired, committed);
    assert_eq!(engine.state.revision, revision);
    let observed = request(&mut engine, "GET", "/api/v1/kernel/tunables", Value::Null);
    assert_eq!(observed.body["observed"]["rfs"]["sock_flow_entries"], 4096);
    assert_eq!(
        observed.body["observed"]["offloads"]["eno1"]["rx-checksum"],
        true
    );
    assert!(engine.active().is_none());
}
