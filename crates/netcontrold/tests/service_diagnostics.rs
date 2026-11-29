use netcontrol_core::LogQuery;
use serde_json::{Value, json};

// Global tracing matches the daemon and avoids parallel thread-local callsite registration.
#[test]
fn service_health_transitions_reach_persistent_logs_without_raw_errors() {
    let directory = tempfile::tempdir().unwrap();
    let log = netcontrold::logs::configure(Some(directory.path()))
        .unwrap()
        .unwrap();
    let monitor = netcontrold::health::Monitor::default();
    let runtime = json!({"appliance_services":[
        {"name":"ntp","state":"error","retrying":true,"error":"synthetic-private-provider-message"}
    ]});
    monitor.observe(Some(&runtime), &[], false);
    let first = monitor.snapshot()["active_alerts"][0]["first_seen_at"].clone();
    monitor.observe(Some(&runtime), &[], false);
    assert_eq!(
        monitor.snapshot()["active_alerts"][0]["first_seen_at"],
        first
    );
    monitor.observe(None, &[], false);
    assert!(
        monitor.snapshot()["active_alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|alert| alert["component"] == "appliance_services")
    );
    monitor.observe(Some(&json!({})), &[], false);
    log.sync().unwrap();
    let page = log.read(&LogQuery::parse("").unwrap()).unwrap();
    let events: Vec<Value> = page
        .entries
        .iter()
        .map(|entry| serde_json::from_str(&entry.message).unwrap())
        .collect();
    assert_eq!(events.len(), 4);
    assert_eq!(events[0]["level"], "ERROR");
    assert_eq!(events[1]["level"], "WARN");
    assert!(
        events[2..]
            .iter()
            .all(|event| event["fields"]["message"] == "Service health alert cleared")
    );
    assert!(
        page.entries
            .iter()
            .all(|entry| !entry.message.contains("synthetic-private-provider-message"))
    );
}
