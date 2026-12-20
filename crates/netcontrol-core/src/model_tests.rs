use super::*;
use serde_json::{Value, json};

fn candidate() -> Config {
    serde_json::from_value(json!({
        "interfaces":[{"name":"lan0","kind":"dummy","role":"lan","mtu":1500,"up":true,"addresses":["192.0.2.1/24"]}],
        "routes":[{"enabled":true,"destination":"192.0.2.0/24","interface":"lan0","table":10000,"metric":100}],
        "firewall":{"policy":"drop","rules":[{"source":"192.0.2.0/24","action":"accept"}]}
    })).expect("valid fixture")
}

#[test]
fn discord_configuration_is_disabled_by_default_and_accepts_only_private_references() {
    let empty = Config::empty();
    assert_eq!(empty.discord, DiscordConfig::default());
    for value in [
        json!({"enabled":true}),
        json!({"enabled":true,"webhook_ref":"https://discord.com/api/webhooks/123/not-a-reference"}),
        json!({"enabled":false,"webhook_ref":"A".repeat(32)}),
    ] {
        let config: DiscordConfig = serde_json::from_value(value).unwrap();
        assert!(config.validate().is_err());
    }
    for value in [
        json!({"enabled":null}),
        json!({"enabled":"true"}),
        json!({"webhook_ref":null}),
        json!({"webhook_url":"not-exportable"}),
    ] {
        assert!(serde_json::from_value::<DiscordConfig>(value).is_err());
    }
    let config: DiscordConfig =
        serde_json::from_value(json!({"enabled":true,"webhook_ref":"a".repeat(32)})).unwrap();
    config.validate().unwrap();
}

#[test]
fn loopback_role_and_addressing_are_readonly_inventory_only() {
    for kind in ["ethernet", "dummy", "wireguard", "vlan"] {
        let mut config = candidate();
        config.interfaces[0].kind = kind.into();
        if kind == "wireguard" {
            config.interfaces[0].wireguard = Some(
                serde_json::from_value(json!({
                    "key_ref":"fixture-key","listen_port":51820,"peers":[]
                }))
                .unwrap(),
            );
        } else if kind == "vlan" {
            let mut parent = config.interfaces[0].clone();
            parent.name = "trunk0".into();
            parent.kind = "ethernet".into();
            parent.addresses.clear();
            config.interfaces.push(parent);
            config.interfaces[0].vlan = Some(VLAN {
                parent: "trunk0".into(),
                id: 100,
            });
        }
        config.validate().unwrap();
        config.interfaces[0].role = "loopback".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("loopback is reserved"), "{kind}: {error}");
    }
    for role in ["loopback", "wan", "lan", "unassigned"] {
        let mut config = candidate();
        config.interfaces[0].kind = "loopback".into();
        config.interfaces[0].role = role.into();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("loopback interfaces are read-only")
        );
    }
    let mut config = Config::empty();
    config
        .dhcp_clients
        .insert("lo".into(), DHCPClientConfig::default());
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("DHCP client interface lo is not configured")
    );
    for addressing_type in ["static", "dhcp", "slaac", "none"] {
        let mut value = serde_json::to_value(candidate()).unwrap();
        value["interfaces"][0]["addressing_type"] = json!(addressing_type);
        assert!(serde_json::from_value::<Config>(value).is_err());
    }
}

#[test]
fn dhcp_default_route_policy_round_trips_and_rejects_non_booleans() {
    let mut config = candidate();
    config.interfaces[0].kind = "ethernet".into();
    config.interfaces[0].addresses.clear();
    config
        .dhcp_clients
        .insert("lan0".into(), Default::default());
    for enabled in [true, false] {
        config
            .dhcp_clients
            .get_mut("lan0")
            .unwrap()
            .use_default_route = enabled;
        config.validate().unwrap();
        let saved = serde_json::to_value(&config).unwrap();
        assert_eq!(saved["dhcp_clients"]["lan0"]["use_default_route"], enabled);
        assert_eq!(
            serde_json::from_value::<Config>(saved.clone()).unwrap(),
            config
        );
        for invalid in [json!(null), json!("false"), json!(0)] {
            let mut value = saved.clone();
            value["dhcp_clients"]["lan0"]["use_default_route"] = invalid;
            assert!(serde_json::from_value::<Config>(value).is_err());
        }
        let mut omitted = saved;
        omitted["dhcp_clients"]["lan0"]
            .as_object_mut()
            .unwrap()
            .remove("use_default_route");
        let defaulted: Config = serde_json::from_value(omitted).unwrap();
        assert!(defaulted.dhcp_clients["lan0"].use_default_route);
    }
}

#[test]
fn vlan_dhcp_clients_allow_tagged_addressing_but_not_static_ipv4_or_relay() {
    let mut config: Config = serde_json::from_value(json!({
        "interfaces":[
            {"name":"eth0","kind":"ethernet","role":"unassigned","mtu":1500,"up":true},
            {"name":"eth0.20","kind":"vlan","role":"wan","mtu":1500,"up":true,
             "vlan":{"parent":"eth0","id":20}}
        ],
        "dhcp_clients":{"eth0.20":{}}
    }))
    .unwrap();
    config.validate().unwrap();
    config.interfaces[1].addresses.push("192.0.2.2/24".into());
    assert!(config.validate().is_err());
    config.interfaces[1].dhcp_relay.enabled = true;
    config.interfaces[1]
        .dhcp_relay
        .servers
        .push("198.51.100.1".into());
    assert!(config.validate().is_err());
    config.interfaces[1].dhcp_relay = Default::default();
    config.interfaces[1].addresses.clear();
    config.interfaces[1].kind = "dummy".into();
    config.interfaces[1].vlan = None;
    assert!(config.validate().is_err());
}

#[test]
fn vnstat_collector_requires_explicit_valid_socket_address() {
    let mut config = candidate();
    config.ipv6_enabled = true;
    config.vnstat.enabled = true;
    for address in ["192.0.2.10:9999", "127.0.0.1:9999", "[2001:db8::10]:9999"] {
        config.vnstat.collector = Some(address.into());
        config.validate().unwrap();
    }

    for address in [
        "",
        "collector.example:9999",
        "192.0.2.10:0",
        "0.0.0.0:9999",
        "239.1.1.1:9999",
        "255.255.255.255:9999",
    ] {
        config.vnstat.collector = Some(address.into());
        assert!(config.validate().is_err(), "accepted {address}");
    }
    config.vnstat.collector = Some("[2001:db8::10]:9999".into());
    config.ipv6_enabled = false;
    assert!(config.validate().is_err());
    config.vnstat.collector = None;
    config.validate().unwrap();
    let value = serde_json::to_value(&config).unwrap();
    assert!(value["vnstat"]["collector"].is_null());
}

#[test]
fn rule_origins_cover_filter_input_and_nat_without_changing_operational_identity() {
    let mut baseline = serde_json::to_value(candidate()).unwrap();
    baseline["interfaces"].as_array_mut().unwrap().push(json!({
        "name":"wan0","kind":"dummy","role":"wan","up":true,"mtu":1500,
        "addresses":["198.51.100.1/24"]
    }));
    baseline["firewall"]["nat"] = json!({
        "masquerade":[{"family":"ipv4","out_interface":"wan0"}],
        "destination_rewrite":[{"out_interface":"wan0","protocol":"udp","destination_port":53,
            "target_interface":"lan0","target_address":"192.0.2.53"}]
    });
    baseline["firewall"]["input"] = json!({"policy":"drop","interfaces":[
        {"interface":"lan0","rules":[{"action":"accept"}]}
    ]});
    for policy_mode in [false, true] {
        let mut value = baseline.clone();
        let mut paths = vec![
            "/firewall/nat/masquerade/0",
            "/firewall/nat/destination_rewrite/0",
            "/firewall/input/interfaces/0/rules/0",
        ];
        if policy_mode {
            value["firewall"]["rules"] = json!([]);
            value["firewall"]["policies"] = json!({
                "hosts":[{"id":"client","name":"Client","addresses":["192.0.2.2"],"policy":"drop","rules":[{"action":"accept"}]}],
                "interfaces":[{"interface":"lan0","rules":[{"action":"drop"}]}]
            });
            paths.extend([
                "/firewall/policies/hosts/0/rules/0",
                "/firewall/policies/interfaces/0/rules/0",
            ]);
        } else {
            paths.push("/firewall/rules/0");
        }
        let original: Config = serde_json::from_value(value.clone()).unwrap();
        original.validate().unwrap();
        let serialized = serde_json::to_value(&original).unwrap();
        for path in &paths {
            assert_eq!(serialized.pointer(path).unwrap()["origin"], "manual");
            assert!(serialized.pointer(path).unwrap()["import_source"].is_null());
            value.pointer_mut(path).unwrap()["origin"] = json!("import");
            value.pointer_mut(path).unwrap()["import_source"] = json!("sando");
        }
        let imported: Config = serde_json::from_value(value.clone()).unwrap();
        imported.validate().unwrap();
        assert_ne!(original, imported);
        assert_eq!(
            original.operational_value().unwrap(),
            imported.operational_value().unwrap()
        );
        assert_eq!(
            serde_json::from_value::<Config>(serde_json::to_value(&imported).unwrap()).unwrap(),
            imported
        );
        assert_eq!(imported.clone().normalized(), imported);
        for path in paths {
            for source in [
                "a".to_owned(),
                "a".repeat(64),
                "source_2-provider".to_owned(),
            ] {
                let mut changed = value.clone();
                changed.pointer_mut(path).unwrap()["import_source"] = json!(source);
                serde_json::from_value::<Config>(changed)
                    .unwrap()
                    .validate()
                    .unwrap();
            }
            for origin in ["manual", "system", "inherited"] {
                let mut changed = value.clone();
                changed.pointer_mut(path).unwrap()["origin"] = json!(origin);
                changed.pointer_mut(path).unwrap()["import_source"] = Value::Null;
                let changed: Config = serde_json::from_value(changed).unwrap();
                changed.validate().unwrap();
                assert_eq!(
                    changed.operational_value().unwrap(),
                    original.operational_value().unwrap()
                );
            }
            for source in [
                Value::Null,
                json!(""),
                json!("Sando"),
                json!("http://example.test"),
                json!("a b"),
                json!("1sando"),
                json!("_sando"),
                json!("s\u{00e1}nd\u{00f3}"),
                json!("a".repeat(65)),
            ] {
                let mut bad = value.clone();
                bad.pointer_mut(path).unwrap()["import_source"] = source;
                assert!(
                    serde_json::from_value::<Config>(bad)
                        .unwrap()
                        .validate()
                        .is_err(),
                    "{path}"
                );
            }
            let mut bad = value.clone();
            bad.pointer_mut(path).unwrap()["origin"] = json!("manual");
            assert!(
                serde_json::from_value::<Config>(bad)
                    .unwrap()
                    .validate()
                    .is_err()
            );
            for origin in [Value::Null, json!("imported"), json!(1)] {
                let mut bad = value.clone();
                bad.pointer_mut(path).unwrap()["origin"] = origin;
                assert!(serde_json::from_value::<Config>(bad).is_err());
            }
        }
    }
}
#[test]
fn destination_rewrite_exact_ports_local_targets_and_strict_schema() {
    let mut value = serde_json::to_value(candidate()).unwrap();
    value["ipv6_enabled"] = json!(true);
    value["interfaces"].as_array_mut().unwrap().push(json!({
        "name":"wan0","kind":"dummy","role":"wan","up":true,"mtu":1500,
        "addresses":["198.51.100.1/24","2001:db8:1::1/64"]
    }));
    value["interfaces"][0]["addresses"] = json!(["192.0.2.1/24", "2001:db8:2::1/64"]);
    let rule = json!({"out_interface":"wan0","protocol":"udp","destination_port":53,
        "target_interface":"lan0","target_address":"192.0.2.53"});
    value["firewall"]["nat"]["destination_rewrite"] = json!([rule.clone()]);
    let decode = |value: Value| serde_json::from_value::<Config>(value).unwrap();
    let valid = decode(value.clone());
    valid.validate().unwrap();
    assert_eq!(decode(serde_json::to_value(&valid).unwrap()), valid);
    assert_eq!(
        valid.operational_value().unwrap()["firewall"]["nat"]["destination_rewrite"][0],
        rule
    );
    for (field, invalid) in [
        ("out_interface", json!("missing")),
        ("out_interface", json!("lan0")),
        ("target_interface", json!("wan0")),
        ("target_interface", json!("missing")),
        ("protocol", json!("tcp_udp")),
        ("destination_port", json!(0)),
        ("target_address", json!("192.0.2.1")),
        ("target_address", json!("192.0.2.0")),
        ("target_address", json!("192.0.2.255")),
        ("target_address", json!("203.0.113.53")),
        ("target_address", json!("127.0.0.1")),
        ("target_address", json!("224.0.0.53")),
        ("target_address", json!("fe80::53")),
    ] {
        let mut bad = value.clone();
        bad["firewall"]["nat"]["destination_rewrite"][0][field] = invalid;
        assert!(decode(bad).validate().is_err(), "{field}");
    }
    for (field, invalid) in [
        ("destination_port", json!(65536)),
        ("destination_port", json!("53")),
        ("destination_port", json!([53, 54])),
        ("target_address", Value::Null),
        ("source", json!("192.0.2.0/24")),
    ] {
        let mut bad = value.clone();
        bad["firewall"]["nat"]["destination_rewrite"][0][field] = invalid;
        assert!(serde_json::from_value::<Config>(bad).is_err(), "{field}");
    }
    for index in [0, 1] {
        let mut bad = value.clone();
        bad["interfaces"][index]["up"] = json!(false);
        assert!(decode(bad).validate().is_err());
    }
    let mut dynamic = value.clone();
    dynamic["interfaces"][1]["addresses"] = json!([]);
    assert!(decode(dynamic.clone()).validate().is_err());
    dynamic["dhcp_clients"]["wan0"] = json!({});
    dynamic["interfaces"][1]["kind"] = json!("ethernet");
    decode(dynamic).validate().unwrap();
    let mut dual = value.clone();
    let mut tcp = rule.clone();
    tcp["protocol"] = json!("tcp");
    dual["firewall"]["nat"]["destination_rewrite"]
        .as_array_mut()
        .unwrap()
        .push(tcp);
    let mut ipv6 = rule.clone();
    ipv6["target_address"] = json!("2001:db8:2::53");
    dual["firewall"]["nat"]["destination_rewrite"]
        .as_array_mut()
        .unwrap()
        .push(ipv6);
    decode(dual.clone()).validate().unwrap();
    dual["ipv6_enabled"] = json!(false);
    assert!(decode(dual).validate().is_err());
    let mut duplicate = value.clone();
    duplicate["firewall"]["nat"]["destination_rewrite"]
        .as_array_mut()
        .unwrap()
        .push(rule.clone());
    assert!(decode(duplicate).validate().is_err());
    let mut maximum = value.clone();
    maximum["firewall"]["nat"]["destination_rewrite"] = json!(
        (1..=256)
            .map(|port| {
                let mut item = rule.clone();
                item["destination_port"] = json!(port);
                item
            })
            .collect::<Vec<_>>()
    );
    decode(maximum).validate().unwrap();
    let mut too_many = value;
    too_many["firewall"]["nat"]["destination_rewrite"] = json!(vec![rule; 257]);
    assert!(decode(too_many).validate().is_err());
}

#[test]
fn blackhole_section_is_named_once_and_many_routes_may_target_it() {
    let mut config = candidate();
    config.ipv6_enabled = true;
    let default_json = serde_json::to_value(&config).unwrap();
    assert!(default_json.get("blackhole").is_none());
    assert!(default_json.get("dynamic_dns").is_none());
    assert_eq!(
        serde_json::from_value::<Config>(default_json).unwrap(),
        config
    );
    assert!(!config.blackhole.configured());
    assert_eq!(config.blackhole.action, "blackhole");
    let route = |destination: &str, metric: i64| {
        let mut route = config.routes[0].clone();
        route.destination = destination.into();
        route.interface = "bh0".into();
        route.table = 254;
        route.metric = metric;
        route
    };
    let first = route("198.51.100.0/24", 50);
    let second = route("2001:db8:dead::/48", 60);
    let mut unconfigured = config.clone();
    unconfigured.routes.push(first.clone());
    assert!(unconfigured.validate().is_err());
    config.blackhole.name = "bh0".into();
    config.routes.extend([first, second]);
    config.validate().unwrap();
    for action in ["unreachable", "prohibit"] {
        let mut valid = config.clone();
        valid.blackhole.action = action.into();
        valid.validate().unwrap();
    }
    let mut invalid = config.clone();
    invalid.blackhole.action = "drop".into();
    assert!(invalid.validate().is_err());
    let mut invalid = config.clone();
    invalid.routes[1].gateway = "192.0.2.254".into();
    assert!(invalid.validate().is_err());
    let mut invalid = config.clone();
    invalid.blackhole.name = "lan0".into();
    assert!(invalid.validate().is_err());
    let mut invalid = config.clone();
    invalid.blackhole.name = "bad name".into();
    assert!(invalid.validate().is_err());
    let mut invalid = config.clone();
    invalid.ipv6_enabled = false;
    assert!(invalid.validate().is_err());
    let operational = config.operational_value().unwrap();
    assert_eq!(operational["blackhole"]["name"], "bh0");
    assert_eq!(operational["routes"].as_array().unwrap().len(), 3);
    config.routes[1].enabled = false;
    assert_eq!(
        config.operational_value().unwrap()["routes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let roundtrip: Config = serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
    assert_eq!(roundtrip, config);
    let mut unknown = serde_json::to_value(&config).unwrap();
    unknown["blackhole"]["device"] = json!("dummy0");
    assert!(serde_json::from_value::<Config>(unknown).is_err());
}

#[test]
fn mqtt_settings_do_not_change_native_operational_configuration() {
    let before = candidate();
    let mut after = before.clone();
    after.mqtt.enabled = true;
    after.mqtt.endpoint = "mqtts://broker.example.test".into();
    after.mqtt.username = "synthetic-user".into();
    after.mqtt.source_interface = "lan0".into();
    after.mqtt.interval_seconds = 120;
    after.validate().unwrap();
    assert_ne!(before, after);
    assert!(serde_json::to_value(&after).unwrap().get("mqtt").is_some());
    assert!(after.operational_value().unwrap().get("mqtt").is_none());
    assert_eq!(
        before.operational_value().unwrap(),
        after.operational_value().unwrap()
    );
    after.interfaces[0].mtu = 1400;
    assert_ne!(
        before.operational_value().unwrap(),
        after.operational_value().unwrap()
    );
}

#[test]
fn software_metadata_is_saved_but_never_changes_native_operational_configuration() {
    let before = candidate();
    let operational = before.operational_value().unwrap();
    let states = [
        json!({
            "version":"2026.11.04.1","repository":null,"latest_version":null,
            "update_available":null,"last_checked_at":null,"error":null
        }),
        json!({
            "version":"2026.11.04.1","repository":"example/netcontrol",
            "latest_version":"2026.11.04.2","update_available":true,
            "last_checked_at":"2026-11-04T00:00:00Z","error":null
        }),
        json!({
            "version":"2026.11.04.1","repository":"example/netcontrol",
            "latest_version":null,"update_available":null,
            "last_checked_at":"2026-11-04T00:01:00Z","error":"release check failed"
        }),
    ];
    for metadata in states {
        let mut after = before.clone();
        after.software = serde_json::from_value(metadata.clone()).unwrap();
        after.validate().unwrap();
        let saved = serde_json::to_value(&after).unwrap();
        assert_eq!(saved["software"], metadata);
        assert_eq!(serde_json::from_value::<Config>(saved).unwrap(), after);
        assert!(after.operational_value().unwrap().get("software").is_none());
        assert_eq!(after.operational_value().unwrap(), operational);

        let recorded: Config = serde_json::from_value(operational.clone()).unwrap();
        assert_eq!(
            recorded.operational_value().unwrap(),
            after.operational_value().unwrap()
        );
        after.interfaces[0].mtu = 1400;
        assert_ne!(after.operational_value().unwrap(), operational);
    }
}

#[test]
fn sando_state_is_saved_but_never_changes_native_operational_configuration() {
    let before = candidate();
    assert_eq!(
        serde_json::to_value(&before).unwrap()["sando"],
        json!({"api_url":"","sync_enabled":false,"policy_sync_enabled":false,"hosts_import":null,"rules_import":null})
    );
    let mut after = before.clone();
    after.sando = serde_json::from_value(json!({
        "api_url":"http://192.0.2.10:8044",
        "sync_enabled":true,
        "policy_sync_enabled":true,
        "hosts_import":{
            "source_url":"http://192.0.2.10:8044",
            "import_count":1,
            "last_import_at":"2026-10-30T00:00:00Z",
            "status":"succeeded",
            "imported_count":2,
            "skipped_count":0
        }
    }))
    .unwrap();
    after.validate().unwrap();
    assert_ne!(before, after);
    assert_eq!(
        before.operational_value().unwrap(),
        after.operational_value().unwrap()
    );
    assert!(after.operational_value().unwrap().get("sando").is_none());
    assert_eq!(
        serde_json::from_value::<Config>(serde_json::to_value(&after).unwrap()).unwrap(),
        after
    );
}

#[test]
fn system_settings_default_unmanaged_validate_and_stay_out_of_native_configuration() {
    let before = candidate();
    assert_eq!(before.system, SystemConfig::default());
    assert_eq!(
        serde_json::to_value(&before).unwrap()["system"],
        json!({"hostname":"","domain":"","timezone":""})
    );
    let mut after = before.clone();
    after.system.hostname = "fw-1".into();
    after.system.domain = "home.example.test".into();
    after.system.timezone = "America/Argentina/Buenos_Aires".into();
    after.validate().unwrap();
    assert!(after.operational_value().unwrap().get("system").is_none());
    assert_eq!(
        before.operational_value().unwrap(),
        after.operational_value().unwrap()
    );
    let (long_name, too_long_name) = ("a".repeat(63), "a".repeat(64));
    for hostname in ["a", "0", "fw-1", long_name.as_str()] {
        assert!(valid_hostname(hostname), "{hostname}");
    }
    for hostname in [
        "",
        "-fw",
        "fw-",
        "FW",
        "fw_1",
        "fw.example",
        "fw 1",
        "ünï",
        too_long_name.as_str(),
    ] {
        assert!(!valid_hostname(hostname), "{hostname:?}");
        if !hostname.is_empty() {
            let mut invalid = before.clone();
            invalid.system.hostname = hostname.into();
            assert!(invalid.validate().is_err(), "{hostname:?}");
        }
    }
    for zone in [
        "UTC",
        "America/New_York",
        "Etc/GMT+5",
        "America/Indiana/Indianapolis",
    ] {
        assert!(valid_timezone_name(zone), "{zone}");
    }
    let too_long_zone = "A".repeat(65);
    for zone in [
        "/UTC",
        "UTC/",
        "../etc/passwd",
        "America//New_York",
        "a/b/c/d",
        "UTC\0",
        "New York",
        "zone.tab",
        too_long_zone.as_str(),
    ] {
        assert!(!valid_timezone_name(zone), "{zone:?}");
        let mut invalid = before.clone();
        invalid.system.timezone = zone.into();
        assert!(invalid.validate().is_err(), "{zone:?}");
    }
    let mut unknown = serde_json::to_value(&after).unwrap();
    unknown["system"]["location"] = json!("rack 4");
    assert!(serde_json::from_value::<Config>(unknown).is_err());
}

#[test]
fn dns_override_of_dhcp_servers_defaults_on_and_round_trips() {
    let mut config = candidate();
    config.dns.insert(
        "lan0".into(),
        serde_json::from_value(json!({"servers":["192.0.2.53"]})).unwrap(),
    );
    assert!(config.dns["lan0"].override_dhcp_dns);
    assert_eq!(DNSConfig::default().servers, Vec::<String>::new());
    assert!(DNSConfig::default().override_dhcp_dns);
    config.validate().unwrap();
    let value = serde_json::to_value(&config).unwrap();
    assert_eq!(value["dns"]["lan0"]["override_dhcp_dns"], true);
    config.dns.get_mut("lan0").unwrap().override_dhcp_dns = false;
    let value = serde_json::to_value(&config).unwrap();
    assert_eq!(value["dns"]["lan0"]["override_dhcp_dns"], false);
    let restored: Config = serde_json::from_value(value).unwrap();
    assert_eq!(restored, config);
    assert_eq!(
        restored.operational_value().unwrap()["dns"]["lan0"]["override_dhcp_dns"],
        false
    );
    for invalid in [json!(null), json!("no"), json!(0)] {
        assert!(serde_json::from_value::<DNSConfig>(json!({"override_dhcp_dns":invalid})).is_err());
    }
}

#[test]
fn system_domain_is_a_cosmetic_dns_name_that_never_reaches_the_host_configuration() {
    let mut config = candidate();
    let long_label = "a".repeat(63);
    let long_domain = format!("{long_label}.{long_label}.{long_label}");
    for domain in [
        "lan",
        "home.arpa",
        "corp.example.test",
        "a-b.c1",
        long_domain.as_str(),
    ] {
        config.system.domain = domain.into();
        config.validate().unwrap();
        assert!(valid_domain_name(domain), "{domain}");
    }
    let too_long = format!("{long_domain}.{long_label}");
    for domain in [
        "Example.com",
        "example.com.",
        ".example.com",
        "a..b",
        "-a.com",
        "a_b.com",
        "192.0.2.1",
        "12345",
        "exa mple.com",
        too_long.as_str(),
    ] {
        config.system.domain = domain.into();
        assert!(config.validate().is_err(), "{domain:?}");
    }
    // The combined name must stay within the DNS limit.
    config.system.hostname = "h".repeat(63);
    config.system.domain = format!("{long_label}.{long_label}.{long_label}.b");
    assert!(config.validate().is_err());
    config.system.domain = "example.test".into();
    config.validate().unwrap();
    // Stored in the configuration, but invisible to networking, DNS and search domains.
    let operational = config.operational_value().unwrap();
    assert!(operational.get("system").is_none());
    assert!(
        !serde_json::to_string(&operational)
            .unwrap()
            .contains("example.test")
    );
    assert!(config.dns.is_empty());
}

#[test]
fn mqtt_configuration_defaults_validation_and_no_inline_password() {
    let mut config = candidate();
    assert!(!config.mqtt.enabled);
    assert_eq!(config.mqtt.interval_seconds, 60);
    config.mqtt.enabled = true;
    assert!(config.validate().is_err());
    config.mqtt.endpoint = "mqtts://broker.example.test:8883".into();
    config.mqtt.source_interface = "lan0".into();
    config.validate().unwrap();
    assert_eq!(
        config.mqtt.broker().unwrap(),
        ("broker.example.test".into(), 8883, true)
    );
    let mut ipv6 = config.clone();
    ipv6.ipv6_enabled = true;
    ipv6.mqtt.endpoint = "mqtt://[2001:db8::1]".into();
    assert_eq!(
        ipv6.mqtt.broker().unwrap(),
        ("2001:db8::1".into(), 1883, false)
    );
    ipv6.validate().unwrap();
    ipv6.ipv6_enabled = false;
    assert!(ipv6.validate().is_err());
    for endpoint in [
        "http://broker.example.test",
        "mqtt://user:secret@broker.example.test",
        "mqtt://broker.example.test/path",
        "mqtt://broker.example.test?option=1",
        "mqtt://broker.example.test:0",
    ] {
        let mut invalid = config.clone();
        invalid.mqtt.endpoint = endpoint.into();
        assert!(invalid.validate().is_err());
    }
    let mut value = serde_json::to_value(&config).unwrap();
    value["mqtt"]["password"] = json!("synthetic-test-only");
    assert!(serde_json::from_value::<Config>(value).is_err());
    config.mqtt.interval_seconds = 0;
    assert!(config.validate().is_err());
}

#[test]
fn dhcp_route_gateway_requires_ipv4_and_matching_client_even_when_disabled() {
    let mut config = candidate();
    config.interfaces[0].kind = "ethernet".into();
    config.interfaces[0].addresses.clear();
    config
        .dhcp_clients
        .insert("lan0".into(), Default::default());
    config.routes[0].gateway = "dhcp".into();
    for enabled in [true, false] {
        config.routes[0].enabled = enabled;
        config.validate().unwrap();
        let saved = serde_json::to_value(&config).unwrap();
        assert_eq!(saved["routes"][0]["gateway"], "dhcp");
        assert_eq!(serde_json::from_value::<Config>(saved).unwrap(), config);
        config.ipv6_enabled = false;
        config.validate().unwrap();
        config.ipv6_enabled = true;

        let mut invalid = config.clone();
        invalid.dhcp_clients.clear();
        assert!(
            invalid
                .validate()
                .unwrap_err()
                .to_string()
                .contains("DHCP route gateway")
        );
        let mut invalid = config.clone();
        invalid.routes[0].destination = "2001:db8::/64".into();
        assert!(
            invalid
                .validate()
                .unwrap_err()
                .to_string()
                .contains("DHCP route gateway")
        );
        let mut invalid = config.clone();
        invalid.blackhole.name = "drop0".into();
        invalid.routes[0].interface = "drop0".into();
        assert!(
            invalid
                .validate()
                .unwrap_err()
                .to_string()
                .contains("blackhole")
        );
        for gateway in ["DHCP", "auto", "dhcp4", " dhcp", "dhcp "] {
            let mut invalid = config.clone();
            invalid.routes[0].gateway = gateway.into();
            assert!(invalid.validate().is_err(), "{gateway}");
        }
    }
}

#[test]
fn static_route_enabled_controls_operational_projection() {
    let mut config = candidate();
    config.validate().unwrap();
    assert_eq!(
        config.operational_value().unwrap()["routes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    config.routes[0].enabled = false;
    config.validate().unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["routes"][0]["enabled"], false);
    assert_eq!(
        serde_json::from_value::<Config>(saved.clone()).unwrap(),
        config
    );
    assert!(
        config.operational_value().unwrap()["routes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for invalid in [json!(null), json!("false"), json!(0)] {
        let mut value = saved.clone();
        value["routes"][0]["enabled"] = invalid;
        assert!(serde_json::from_value::<Config>(value).is_err());
    }
    let mut missing = saved;
    missing["routes"][0]
        .as_object_mut()
        .unwrap()
        .remove("enabled");
    let defaulted: Config = serde_json::from_value(missing).unwrap();
    assert!(defaulted.routes[0].enabled);
    assert_eq!(
        serde_json::to_value(&defaulted).unwrap()["routes"][0]["enabled"],
        true
    );
    assert_eq!(
        defaulted.operational_value().unwrap()["routes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    config.routes[0].metric = 0;
    config.validate().unwrap();
    config.routes[0].metric = -1;
    assert!(config.validate().is_err());
}

#[test]
fn static_route_disabled_cannot_support_enabled_gateway_monitor() {
    let example: Value =
        serde_json::from_str(include_str!("../../../examples/gateway-monitoring.json")).unwrap();
    let mut config: Config = serde_json::from_value(example["config"].clone()).unwrap();
    config.normalize();
    config.validate().unwrap();
    config.routes[0].enabled = false;
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("enabled explicit matching route")
    );
    let table = config.routes[0].table;
    for monitor in &mut config.gateway_monitors {
        if monitor.routing_table == table {
            monitor.enabled = false;
        }
    }
    config.validate().unwrap();
    config.routes.push(config.routes[0].clone());
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("duplicate route")
    );
}

#[test]
fn global_ipv6_defaults_and_conflicting_configuration() {
    assert!(!Config::empty().ipv6_enabled);
    assert!(
        !serde_json::from_value::<Config>(json!({}))
            .unwrap()
            .ipv6_enabled
    );
    assert_eq!(
        serde_json::to_value(Config::empty()).unwrap()["ipv6_enabled"],
        false
    );
    for invalid in [json!(null), json!("false"), json!(0)] {
        assert!(serde_json::from_value::<Config>(json!({"ipv6_enabled":invalid})).is_err());
    }
    let mut ipv4 = candidate();
    ipv4.ipv6_enabled = false;
    ipv4.validate().unwrap();
    let mut cases = Vec::new();
    let mut value = serde_json::to_value(&ipv4).unwrap();
    value["interfaces"][0]["addresses"] = json!(["2001:db8::1/64"]);
    cases.push(value);
    let mut value = serde_json::to_value(&ipv4).unwrap();
    value["routes"][0]["destination"] = json!("2001:db8:1::/64");
    cases.push(value);
    let mut value = serde_json::to_value(&ipv4).unwrap();
    value["dns"] = json!({"lan0":{"servers":["::1"],"domains":[]}});
    cases.push(value);
    let mut value = serde_json::to_value(&ipv4).unwrap();
    value["ntp"]["servers"] = json!(["2001:db8::123"]);
    cases.push(value);
    let mut value = serde_json::to_value(&ipv4).unwrap();
    value["syslog"]["servers"] = json!([{"host":"2001:db8::514","port":514,"transport":"udp"}]);
    cases.push(value);
    let mut value = serde_json::to_value(&ipv4).unwrap();
    value["firewall"]["rules"][0]["source"] = json!("2001:db8::/64");
    cases.push(value);
    for mut value in cases {
        let config: Config = serde_json::from_value(value.clone()).unwrap();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("ipv6_enabled"),
            "{value}"
        );
        value["ipv6_enabled"] = json!(true);
        serde_json::from_value::<Config>(value)
            .unwrap()
            .validate()
            .unwrap();
    }
    // Hostnames and descriptive strings are not IP literals.
    ipv4.ntp.servers.push("time.example.test".into());
    ipv4.interfaces[0].metadata.description = "IPv6 example: 2001:db8::1".into();
    ipv4.validate().unwrap();
}

#[test]
fn interface_metadata_is_descriptive_not_an_identity() {
    let mut config = candidate();
    config.interfaces[0].metadata = ObjectMetadata {
        display_name: "Office LAN".into(),
        description: "Staff network".into(),
    };
    config.validate().unwrap();
    let decoded: Config = serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
    assert_eq!(decoded, config);
    assert_eq!(decoded.interfaces[0].name, "lan0");
    config.interfaces[0].metadata.display_name = "x".repeat(129);
    assert!(config.validate().is_err());
}

#[test]
fn metadata_defaults_types_limits_and_operational_projection() {
    let mut config = candidate();
    assert!(config.interfaces[0].metadata.is_empty());
    let baseline = config.operational_value().unwrap();
    for display_name in [" ".into(), "bad\nname".into(), "x".repeat(129)] {
        config.interfaces[0].metadata.display_name = display_name;
        assert!(config.validate().is_err());
    }
    config.interfaces[0].metadata.display_name = "\u{00e9}".repeat(128);
    config.interfaces[0].metadata.description = "Details\nwith\ttabs".into();
    config.validate().unwrap();
    assert_eq!(config.operational_value().unwrap(), baseline);
    config.interfaces[0].metadata.description = "x".repeat(2049);
    assert!(config.validate().is_err());
    config.interfaces[0].metadata.description = "bad\u{0000}text".into();
    assert!(config.validate().is_err());
    for invalid in [
        json!(null),
        json!("name"),
        json!({"unknown": "value"}),
        json!({"display_name": null}),
    ] {
        let mut value = baseline.clone();
        value["interfaces"][0]["metadata"] = invalid;
        assert!(serde_json::from_value::<Config>(value).is_err());
    }
    let mut config = Config::empty();
    config
        .dhcp_clients
        .insert("metadata".into(), Default::default());
    config.dns.insert("metadata".into(), Default::default());
    let value = config.operational_value().unwrap();
    assert!(value["dhcp_clients"].get("metadata").is_some());
    assert!(value["dns"].get("metadata").is_some());
}

#[test]
fn host_ethernet_and_main_table_routes_validate_without_relaxing_reserved_values() {
    let mut config = candidate();
    config.interfaces[0].kind = "ethernet".into();
    config.interfaces[0].dhcp_relay = DHCPRelayConfig {
        metadata: Default::default(),
        enabled: true,
        servers: vec!["192.0.2.2".into()],
    };
    config.routes[0].table = 254;
    config.validate().unwrap();
    for table in [0, 1, 253, 255, 9999, 20000] {
        let mut invalid = config.clone();
        invalid.routes[0].table = table;
        assert!(invalid.validate().is_err(), "route table {table}");
    }

    let mut invalid = config.clone();
    invalid.interfaces[0].kind = "bridge".into();
    assert!(invalid.validate().is_err());
    let mut invalid = config;
    invalid.interfaces[0].vlan = Some(VLAN {
        parent: "eth1".into(),
        id: 10,
    });
    assert!(invalid.validate().is_err());
}

#[test]
fn dhcp_relay_address_selection_is_shared_lexical_and_unique() {
    let addresses = vec![
        "10.4.30.2/24".into(),
        "2001:db8::1/64".into(),
        "10.4.30.10/24".into(),
    ];
    assert_eq!(
        dhcp_relay_address(&addresses).unwrap().to_string(),
        "10.4.30.10"
    );
    for addresses in [
        vec!["2001:db8::1/64".into()],
        vec!["0.1.2.3/24".into()],
        vec!["127.0.0.1/8".into()],
        vec!["10.4.30.1/33".into()],
    ] {
        assert!(dhcp_relay_address(&addresses).is_err());
    }
    let config: Config = serde_json::from_value(json!({"interfaces":[
        {"name":"relay0","kind":"dummy","role":"lan","up":true,"mtu":1500,
         "addresses":addresses,
         "dhcp_relay":{"enabled":true,"servers":["10.4.40.40"]}},
        {"name":"relay1","kind":"dummy","role":"lan","up":true,"mtu":1500,
         "addresses":["10.4.30.10/24"],
         "dhcp_relay":{"enabled":true,"servers":["10.4.40.40"]}}
    ]}))
    .unwrap();
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("distinct relay addresses")
    );
}
#[test]
fn empty_and_icmp_defaults_are_explicit() {
    let empty = Config::empty();
    assert!(empty.firewall.allow_all_icmp);
    empty.validate().unwrap();
    let c: Config = serde_json::from_str(r#"{"firewall":{"policy":"drop"}}"#).unwrap();
    assert!(c.firewall.allow_all_icmp);
    for v in [json!(null), json!("true"), json!(1), json!({})] {
        assert!(
            serde_json::from_value::<Config>(json!({"firewall":{"allow_all_icmp":v}})).is_err()
        );
    }
    let mut other = empty.clone();
    other.firewall.allow_all_icmp = false;
    assert_ne!(empty, other);
}
#[test]
fn masquerade_supports_dynamic_wan_but_not_missing_family_or_interface() {
    let mut config = candidate();
    let mut wan = config.interfaces[0].clone();
    wan.name = "wan0".into();
    wan.kind = "ethernet".into();
    wan.role = "wan".into();
    wan.addresses.clear();
    config.interfaces.push(wan);
    config
        .dhcp_clients
        .insert("wan0".into(), DHCPClientConfig::default());
    config.firewall.nat.masquerade.push(MasqueradeRule {
        origin: Default::default(),
        import_source: None,
        metadata: Default::default(),
        family: "ipv4".into(),
        source: "192.0.2.0/24".into(),
        out_interface: "wan0".into(),
    });
    config.validate().unwrap();
    config.firewall.nat.masquerade[0].family = "ipv6".into();
    assert!(config.validate().is_err());
    config.firewall.nat.masquerade[0].family = "ipv4".into();
    config.dhcp_clients.clear();
    assert!(config.validate().is_err());
}
#[test]
fn unknown_fields_rejected_at_every_feature_boundary() {
    let c = serde_json::to_value(candidate()).unwrap();
    for path in [
        "/",
        "/ntp",
        "/syslog",
        "/vnstat",
        "/firewall",
        "/firewall/nat",
        "/kernel",
        "/interfaces/0",
        "/interfaces/0/dhcp_relay",
        "/routes/0",
    ] {
        let mut changed = c.clone();
        let target = if path == "/" {
            &mut changed
        } else {
            changed.pointer_mut(path).unwrap()
        };
        target["surprise"] = json!(true);
        assert!(serde_json::from_value::<Config>(changed).is_err(), "{path}");
    }
    let mut c = c;
    c["interfaces"][0].as_object_mut().unwrap().remove("role");
    assert!(serde_json::from_value::<Config>(c).is_err());
}
#[test]
fn policy_egress_requires_a_managed_interface() {
    let mut config = candidate();
    config.firewall.rules.clear();
    config.firewall.policies = Some(serde_json::from_value(json!({
        "hosts": [],
        "interfaces": [{"interface": "lan0", "rules": [{"out_interface": "lan0", "action": "accept"}]}]
    })).unwrap());
    config.validate().unwrap();
    config.firewall.policies.as_mut().unwrap().interfaces[0].rules[0].out_interface =
        "missing0".into();
    assert!(config.validate().is_err());
}
#[test]
fn input_policy_requires_managed_ingress_and_input_appropriate_rules() {
    let mut config = candidate();
    config.firewall.input = Some(
        serde_json::from_value(json!({
            "policy": "drop", "interfaces": [{"interface": "lan0", "rules": [{"action": "accept"}]}]
        }))
        .unwrap(),
    );
    config.validate().unwrap();
    let baseline = config.clone();
    config.firewall.input.as_mut().unwrap().interfaces[0].interface = "missing0".into();
    assert!(config.validate().is_err());
    for invalid in [
        json!({"out_interface": "lan0", "action": "accept"}),
        json!({"destination_host": "client", "action": "accept"}),
        json!({"destination_ports": [68], "action": "accept"}),
    ] {
        let mut config = baseline.clone();
        config.firewall.input.as_mut().unwrap().interfaces[0].rules[0] =
            serde_json::from_value(invalid).unwrap();
        assert!(config.validate().is_err());
    }
    assert!(
        serde_json::from_value::<InputFirewall>(json!({"policy": "drop", "surprise": true}))
            .is_err()
    );
}
#[test]
fn normalization_preserves_ordered_policy_semantics() {
    let mut c = candidate();
    c.interfaces[0].addresses.push("198.51.100.1/24".into());
    c.normalize();
    let mut other = c.clone();
    other.interfaces[0].addresses.reverse();
    assert_eq!(c, other.normalized());
    c.firewall.rules.push(FirewallRule {
        origin: Default::default(),
        import_source: None,
        metadata: Default::default(),
        source: String::new(),
        destination: String::new(),
        protocol: String::new(),
        destination_ports: vec![],
        action: "drop".into(),
    });
    other = c.clone();
    other.firewall.rules.reverse();
    assert_ne!(c.normalized(), other.normalized());
}
#[test]
fn interface_route_rule_and_nat_validation_edges() {
    candidate().validate().unwrap();
    let base = serde_json::to_value(candidate()).unwrap();
    let cases = [
        ("/interfaces/0/name", json!("lo")),
        ("/interfaces/0/name", json!("..")),
        ("/interfaces/0/role", json!("")),
        ("/interfaces/0/role", json!("LAN")),
        ("/interfaces/0/kind", json!("bridge")),
        ("/interfaces/0/mtu", json!(1279)),
        ("/interfaces/0/mtu", json!(65536)),
        ("/interfaces/0/addresses", json!(["fe80::1/64"])),
        (
            "/interfaces/0/addresses",
            json!(["192.0.2.1/24", "192.0.2.1/24"]),
        ),
        ("/routes/0/destination", json!("192.0.2.1/24")),
        ("/routes/0/table", json!(253)),
        ("/routes/0/interface", json!("unknown")),
        ("/routes/0/metric", json!(2147483648i64)),
        ("/routes/0/gateway", json!("2001:db8::1")),
        ("/firewall/policy", json!("reject")),
        ("/firewall/rules/0/action", json!("reject")),
        ("/firewall/rules/0/destination", json!("2001:db8::/32")),
    ];
    for (path, v) in cases {
        let mut c = base.clone();
        if path.ends_with("/gateway") {
            c["routes"][0]["gateway"] = v;
        } else if path.ends_with("/destination") && path.starts_with("/firewall") {
            c["firewall"]["rules"][0]["destination"] = v;
        } else {
            *c.pointer_mut(path).unwrap() = v;
        }
        let c: Config = serde_json::from_value(c).unwrap();
        assert!(c.validate().is_err(), "{path}");
    }
    let mut c = candidate();
    c.routes.push(c.routes[0].clone());
    assert!(c.validate().is_err());
    let mut c = candidate();
    c.interfaces.push(c.interfaces[0].clone());
    assert!(c.validate().is_err());
    let mut c = candidate();
    c.firewall.nat.masquerade.push(MasqueradeRule {
        origin: Default::default(),
        import_source: None,
        metadata: Default::default(),
        family: "ipv6".into(),
        source: "".into(),
        out_interface: "lan0".into(),
    });
    assert!(c.validate().is_err());
    c.firewall.nat.masquerade[0].family = "ipv4".into();
    c.validate().unwrap();
}
#[test]
fn canonical_addresses_reject_ambiguous_inputs() {
    for s in [
        "::ffff:192.0.2.1",
        "2001:0db8::1",
        "192.0.002.1",
        "fe80::1%eth0",
        " 192.0.2.1",
    ] {
        assert!(canonical_ip(s).is_err(), "{s}");
    }
    for s in [
        "192.0.2.0/024",
        "192.0.2.1/24",
        "2001:db8::1/32",
        "0.0.0.0/33",
        "::/129",
    ] {
        assert!(canonical_prefix(s, true).is_err(), "{s}");
    }
    canonical_prefix("192.0.2.1/24", false).unwrap();
    canonical_prefix("::/0", true).unwrap();
}
#[test]
fn appliance_hostname_and_destination_validation() {
    for host in [
        "EXAMPLE.com",
        "a..com",
        "-a.com",
        "a-.com",
        "999.1.2.3",
        "",
        "0.0.0.0",
        "224.0.0.1",
        "fe80::1",
    ] {
        let mut c = Config::empty();
        c.ntp.servers = vec![host.into()];
        assert!(c.validate().is_err(), "{host}");
    }
    let mut c = Config::empty();
    c.ntp.enabled = true;
    assert!(c.validate().is_err());
    c.ntp.servers = vec!["ntp.example.invalid".into(), "127.0.0.1".into()];
    c.validate().unwrap();
    c.ntp.servers.push("127.0.0.1".into());
    assert!(c.validate().is_err());
    let mut c = Config::empty();
    c.syslog.servers.push(SyslogServer {
        metadata: Default::default(),
        host: "logs.example.invalid".into(),
        port: 6514,
        transport: "tls".into(),
    });
    c.validate().unwrap();
    c.syslog.servers[0].transport = "https".into();
    assert!(c.validate().is_err());
}
#[test]
fn vlan_cycles_identity_and_mtu_are_rejected() {
    let mut c = candidate();
    let child = Interface {
        metadata: Default::default(),
        name: "vlan0".into(),
        kind: "vlan".into(),
        role: "lan".into(),
        mtu: 1500,
        up: true,
        addresses: vec![],
        dhcp_relay: Default::default(),
        wireguard: None,
        vlan: Some(VLAN {
            parent: "lan0".into(),
            id: 1,
        }),
    };
    c.interfaces.push(child);
    c.validate().unwrap();
    c.interfaces[1].mtu = 1501;
    assert!(c.validate().is_err());
    c.interfaces[1].mtu = 1500;
    c.interfaces[0].kind = "vlan".into();
    c.interfaces[0].vlan = Some(VLAN {
        parent: "vlan0".into(),
        id: 2,
    });
    assert!(c.validate().is_err());
    c.interfaces[0].vlan = None;
    c.interfaces[0].kind = "dummy".into();
    let mut duplicate = c.interfaces[1].clone();
    duplicate.name = "vlan1".into();
    c.interfaces.push(duplicate);
    assert!(c.validate().is_err());
}
#[test]
fn wireguard_keys_endpoints_and_allowed_ips() {
    use base64::Engine as _;
    let mut c = candidate();
    c.ipv6_enabled = true;
    let l = &mut c.interfaces[0];
    l.kind = "wireguard".into();
    l.wireguard = Some(WireGuard {
        uplink_interface: None,
        key_ref: "lab-key".into(),
        listen_port: 51820,
        peers: vec![Peer {
            metadata: Default::default(),
            enabled: true,
            public_key: base64::engine::general_purpose::STANDARD.encode([1u8; 32]),
            endpoint: "[2001:db8::1]:51820".into(),
            allowed_ips: vec!["198.51.100.0/24".into()],
            persistent_keepalive_seconds: 25,
        }],
    });
    c.validate().unwrap();
    let mut bad = c.clone();
    bad.interfaces[0].wireguard.as_mut().unwrap().listen_port = 0;
    assert!(bad.validate().is_err());
    for key in [
        "bad".into(),
        base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
    ] {
        let mut bad = c.clone();
        bad.interfaces[0].wireguard.as_mut().unwrap().peers[0].public_key = key;
        assert!(bad.validate().is_err());
    }
    let mut bad = c.clone();
    let w = bad.interfaces[0].wireguard.as_mut().unwrap();
    w.peers.push(w.peers[0].clone());
    assert!(bad.validate().is_err());
    let mut bad = c;
    bad.interfaces[0].wireguard.as_mut().unwrap().peers[0].endpoint = "host.invalid:1".into();
    bad.validate().unwrap();
}
#[test]
fn wireguard_dns_endpoint_syntax_and_ipv6_policy() {
    for endpoint in [
        "",
        "vpn.example.test:51820",
        "localhost:1",
        "wg-peer:65535",
        "192.0.2.1:51820",
        "[2001:db8::1]:51820",
    ] {
        WireGuardEndpoint::parse(endpoint).unwrap();
    }
    for endpoint in [
        "vpn.example.test",
        "vpn.example.test:0",
        "vpn.example.test:65536",
        "vpn.example.test:051820",
        "VPN.example.test:51820",
        "vpn.example.test.:51820",
        "https://vpn.example.test:51820",
        "bad_name:51820",
        "-bad.test:51820",
        "bad-.test:51820",
        "bad..test:51820",
        "999.1.1.1:51820",
        "192.0.2.1:051820",
        "[::ffff:192.0.2.1]:51820",
        "[fe80::1%eth0]:51820",
        "0.0.0.0:51820",
        "224.0.0.1:51820",
    ] {
        assert!(WireGuardEndpoint::parse(endpoint).is_err(), "{endpoint}");
    }
    assert!(WireGuardEndpoint::parse(&format!("{}.test:51820", "a".repeat(64))).is_err());
    use base64::Engine as _;
    let mut c = candidate();
    c.interfaces[0].kind = "wireguard".into();
    c.interfaces[0].wireguard = Some(
        serde_json::from_value(json!({
            "key_ref":"wg","listen_port":51820,"peers":[{
                "public_key":base64::engine::general_purpose::STANDARD.encode([1;32]),
                "endpoint":"vpn.example.test:51820","allowed_ips":["192.0.2.2/32"]
            }]
        }))
        .unwrap(),
    );
    c.ipv6_enabled = false;
    c.validate().unwrap();
    c.interfaces[0].wireguard.as_mut().unwrap().peers[0].endpoint = "[2001:db8::1]:51820".into();
    assert!(c.validate().is_err());
    c.ipv6_enabled = true;
    c.validate().unwrap();
}

#[test]
fn wireguard_peer_enabled_defaults_true_and_disabled_peers_are_saved_but_not_installed() {
    use base64::Engine as _;
    let key = |byte: u8| base64::engine::general_purpose::STANDARD.encode([byte; 32]);
    let mut config = candidate();
    config.interfaces[0].kind = "wireguard".into();
    let peer = |byte: u8, ip: &str| Peer {
        metadata: Default::default(),
        enabled: true,
        public_key: key(byte),
        endpoint: String::new(),
        allowed_ips: vec![ip.into()],
        persistent_keepalive_seconds: 25,
    };
    config.interfaces[0].wireguard = Some(WireGuard {
        uplink_interface: None,
        key_ref: "lab-key".into(),
        listen_port: 51820,
        peers: vec![peer(1, "198.51.100.0/24"), peer(2, "203.0.113.0/24")],
    });
    config.validate().unwrap();
    let installed = |config: &Config| -> Vec<String> {
        config.operational_value().unwrap()["interfaces"][0]["wireguard"]["peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|peer| peer["public_key"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(installed(&config), [key(1), key(2)]);
    let mut value = serde_json::to_value(&config).unwrap();
    let saved = &mut value["interfaces"][0]["wireguard"]["peers"][0];
    assert_eq!(saved["enabled"], true);
    saved.as_object_mut().unwrap().remove("enabled");
    let defaulted: Config = serde_json::from_value(value).unwrap();
    assert!(defaulted.interfaces[0].wireguard.as_ref().unwrap().peers[0].enabled);
    for invalid in [json!(null), json!("false"), json!(0)] {
        let mut value = serde_json::to_value(&config).unwrap();
        value["interfaces"][0]["wireguard"]["peers"][0]["enabled"] = invalid;
        assert!(serde_json::from_value::<Config>(value).is_err());
    }
    config.interfaces[0].wireguard.as_mut().unwrap().peers[0].enabled = false;
    config.validate().unwrap();
    assert_eq!(installed(&config), [key(2)]);
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(
        saved["interfaces"][0]["wireguard"]["peers"][0]["enabled"],
        false
    );
    assert_eq!(serde_json::from_value::<Config>(saved).unwrap(), config);
    // Disabled peers are still validated and keep a unique identity.
    let mut bad = config.clone();
    bad.interfaces[0].wireguard.as_mut().unwrap().peers[0].public_key = "bad".into();
    assert!(bad.validate().is_err());
    let mut bad = config.clone();
    bad.interfaces[0].wireguard.as_mut().unwrap().peers[0].public_key = key(2);
    assert!(bad.validate().is_err());
    let mut bad = config.clone();
    bad.interfaces[0].wireguard.as_mut().unwrap().peers[0].allowed_ips =
        vec!["198.51.100.0/24".into(), "198.51.100.0/24".into()];
    assert!(bad.validate().is_err());
    // A disabled spare may reuse a prefix, but two installed peers may not.
    let mut spare = config.clone();
    spare.interfaces[0].wireguard.as_mut().unwrap().peers[0].allowed_ips =
        vec!["203.0.113.0/24".into()];
    spare.validate().unwrap();
    assert_eq!(installed(&spare), [key(2)]);
    spare.interfaces[0].wireguard.as_mut().unwrap().peers[0].enabled = true;
    assert!(spare.validate().is_err());
    // No other interface gains a wireguard object in the projection.
    let mut other = candidate();
    other.interfaces.push(other.interfaces[0].clone());
    other.interfaces[1].name = "lan1".into();
    other.interfaces[1].addresses = vec!["192.0.2.9/24".into()];
    assert!(
        other.operational_value().unwrap()["interfaces"][1]
            .get("wireguard")
            .is_none()
    );
}

#[test]
fn relay_requires_servers_and_unique_bound_address() {
    let mut c = candidate();
    c.interfaces[0].dhcp_relay.enabled = true;
    assert!(c.validate().is_err());
    c.interfaces[0].dhcp_relay.servers = vec!["198.51.100.2".into()];
    c.validate().unwrap();
    let mut second = c.interfaces[0].clone();
    second.name = "lan1".into();
    c.interfaces.push(second);
    assert!(c.validate().is_err());
    c.interfaces.pop();
    c.interfaces[0].up = false;
    assert!(c.validate().is_err());
}
#[test]
fn kernel_catalog_and_canonical_values() {
    assert_eq!(kernel_catalog().len(), 31);
    for (k, v) in [
        ("net.ipv4.tcp_sack", "2"),
        ("net.ipv4.tcp_rmem", "1 3 2"),
        ("net.ipv4.tcp_rmem", "1  2 3"),
        ("net.ipv4.ip_local_port_range", "1000 1000"),
        ("net.core.somaxconn", "01"),
        ("net.core.somaxconn", "+1"),
        ("net.core.somaxconn", "2147483648"),
        ("net.ipv4.tcp_congestion_control", "bad/name"),
        ("unknown", "1"),
    ] {
        let mut c = Config::empty();
        c.kernel.namespace.insert(k.into(), v.into());
        assert!(c.validate().is_err(), "{k}={v}");
    }
    let mut c = Config::empty();
    c.kernel
        .namespace
        .insert("net.ipv4.tcp_rmem".into(), "4096 131072 6291456".into());
    c.validate().unwrap();
    c.kernel.host.insert("net.ipv4.tcp_sack".into(), "1".into());
    assert!(c.validate().is_err());
}

#[test]
fn conntrack_catalog_controls_are_canonical_bounded_and_scope_specific() {
    let parameters: Vec<_> = kernel_catalog()
        .into_iter()
        .filter(|parameter| parameter.name.starts_with("net.netfilter."))
        .collect();
    assert_eq!(parameters.len(), 9);
    for parameter in parameters {
        assert_eq!(parameter.kind, "integer");
        assert_eq!(parameter.count, 1);
        let host = parameter.name == "net.netfilter.nf_conntrack_max";
        assert_eq!(parameter.scope, if host { "host" } else { "namespace" });
        assert_eq!(
            (parameter.min, parameter.max),
            if host {
                (1024, 16_777_216)
            } else {
                (1, 604_800)
            }
        );
        for value in [parameter.min, parameter.max] {
            let mut config = KernelConfig::default();
            let map = if host {
                &mut config.host
            } else {
                &mut config.namespace
            };
            map.insert(parameter.name.into(), value.to_string());
            config.validate().unwrap();
            let serialized = serde_json::to_vec(&config).unwrap();
            assert_eq!(
                serde_json::from_slice::<KernelConfig>(&serialized).unwrap(),
                config
            );
        }
        for value in [
            (parameter.min - 1).to_string(),
            (parameter.max + 1).to_string(),
            "01".into(),
            "+1".into(),
            "1 ".into(),
            " 1".into(),
            "1 2".into(),
        ] {
            let mut config = KernelConfig::default();
            let map = if host {
                &mut config.host
            } else {
                &mut config.namespace
            };
            map.insert(parameter.name.into(), value);
            assert!(config.validate().is_err(), "{}", parameter.name);
        }
        let mut config = KernelConfig::default();
        let wrong_map = if host {
            &mut config.namespace
        } else {
            &mut config.host
        };
        wrong_map.insert(parameter.name.into(), parameter.min.to_string());
        assert!(config.validate().is_err());
    }
    for name in [
        "net.netfilter.nf_conntrack_count",
        "net.netfilter.nf_conntrack_buckets",
        "net.netfilter.nf_conntrack_tcp_be_liberal",
        "net.netfilter.nf_conntrack_tcp_loose",
    ] {
        for host in [false, true] {
            let mut config = KernelConfig::default();
            let map = if host {
                &mut config.host
            } else {
                &mut config.namespace
            };
            map.insert(name.into(), "1".into());
            assert!(config.validate().is_err());
        }
    }
}
#[test]
fn filter_protocols_and_ports_validate_in_every_filter_scope() {
    for scope in ["legacy", "host", "interface", "input"] {
        let build = |rule: Value| {
            let mut c = candidate();
            c.ipv6_enabled = true;
            let mut firewall = json!({"policy":"drop","allow_all_icmp":false});
            match scope {
                "legacy" => firewall["rules"] = json!([rule]),
                "host" => {
                    firewall["policies"] = json!({"hosts":[{
                    "id":"client","name":"Client","addresses":["192.0.2.2","2001:db8::2"],
                    "policy":"drop","rules":[rule]}]})
                }
                "interface" => {
                    firewall["policies"] =
                        json!({"interfaces":[{"interface":"lan0","rules":[rule]}]})
                }
                "input" => {
                    firewall["input"] =
                        json!({"policy":"drop","interfaces":[{"interface":"lan0","rules":[rule]}]})
                }
                _ => unreachable!(),
            }
            c.firewall = serde_json::from_value(firewall).unwrap();
            c
        };
        for protocol in ["", "tcp", "udp", "icmp", "icmpv6"] {
            let mut rule = json!({"protocol":protocol,"action":"accept"});
            build(rule.clone()).validate().unwrap();
            rule["destination_ports"] = json!([1, 65535]);
            assert_eq!(
                build(rule.clone()).validate().is_ok(),
                matches!(protocol, "tcp" | "udp"),
                "{scope}: {rule}"
            );
            for ports in [
                json!([0]),
                json!([65536]),
                json!([-1]),
                json!([80, 80]),
                json!((1..=33).collect::<Vec<_>>()),
            ] {
                rule["destination_ports"] = ports;
                assert!(build(rule.clone()).validate().is_err(), "{scope}: {rule}");
            }
        }
        for protocol in ["any", "icmp6", "ICMP", "sctp", "gre", "58"] {
            assert!(
                build(json!({"protocol":protocol,"action":"accept"}))
                    .validate()
                    .is_err(),
                "{scope}: {protocol}"
            );
        }
        for (protocol, destination) in [("icmp", "2001:db8:1::/64"), ("icmpv6", "198.51.100.0/24")]
        {
            assert!(
                build(json!({"protocol":protocol,"destination":destination,"action":"accept"}))
                    .validate()
                    .is_err(),
                "{scope}: {protocol}"
            );
        }
        let mut ipv4_only = build(json!({"protocol":"icmpv6","action":"accept"}));
        ipv4_only.ipv6_enabled = false;
        assert!(
            ipv4_only
                .validate()
                .unwrap_err()
                .to_string()
                .contains("ICMPv6"),
            "{scope}"
        );
        let mut c = build(json!({"protocol":"tcp","destination_ports":[443,80],"action":"accept"}));
        let encoded = serde_json::to_value(c.normalized()).unwrap();
        let rules = match scope {
            "legacy" => &encoded["firewall"]["rules"],
            "host" => &encoded["firewall"]["policies"]["hosts"][0]["rules"],
            "interface" => &encoded["firewall"]["policies"]["interfaces"][0]["rules"],
            "input" => &encoded["firewall"]["input"]["interfaces"][0]["rules"],
            _ => unreachable!(),
        };
        assert_eq!(rules[0]["destination_ports"], json!([80, 443]));
        c.interfaces.push(
            serde_json::from_value(json!({
                "name":"wan0","kind":"dummy","role":"wan","up":true,"mtu":1500,
                "addresses":["198.51.100.1/24"]
            }))
            .unwrap(),
        );
        c.firewall.nat.destination_rewrite = serde_json::from_value(json!([{
            "out_interface":"wan0","protocol":"udp","destination_port":80,
            "target_interface":"lan0","target_address":"192.0.2.2"
        }]))
        .unwrap();
        c.validate().unwrap();
        c.firewall.nat.destination_rewrite[0].protocol = "icmp".into();
        assert!(c.validate().is_err());
    }
}

#[test]
fn icmp_destination_hosts_and_legacy_expansion_limits() {
    let mut c = candidate();
    c.firewall.rules.clear();
    c.firewall.policies = Some(serde_json::from_value(json!({"hosts":[
        {"id":"client","name":"Client","addresses":["192.0.2.2","2001:db8::2"],"policy":"drop",
            "rules":[{"protocol":"icmp","destination_host":"server","action":"accept"},
                {"protocol":"icmpv6","destination_host":"server","action":"accept"}]},
        {"id":"server","name":"Server","addresses":["198.51.100.2","2001:db8:1::2"],"policy":"drop"}
    ]})).unwrap());
    c.ipv6_enabled = true;
    c.validate().unwrap();
    c.firewall.policies.as_mut().unwrap().hosts[1].addresses = vec!["198.51.100.2".into()];
    assert!(c.validate().is_err());
    c.firewall.policies = None;
    let rule: FirewallRule = serde_json::from_value(json!({"protocol":"tcp",
        "destination_ports":(1..=32).collect::<Vec<_>>(),"action":"accept"}))
    .unwrap();
    c.firewall.rules = vec![rule; FIREWALL_EXPANSION_LIMIT / 32];
    c.validate().unwrap();
    c.firewall
        .rules
        .push(serde_json::from_value(json!({"action":"drop"})).unwrap());
    assert!(c.validate().unwrap_err().to_string().contains("20480"));
}

#[test]
fn policy_references_ports_expansion_and_family() {
    let mut c = candidate();
    c.firewall.rules.clear();
    c.firewall.policies = Some(FirewallPolicies {
        hosts: vec![
            FirewallHost {
                metadata: Default::default(),
                sando_source: None,
                origin: RuleOrigin::Manual,
                id: "client".into(),
                name: "Client".into(),
                addresses: vec!["192.0.2.10".into()],
                policy: "drop".into(),
                rules: vec![HostPolicyRule {
                    origin: Default::default(),
                    import_source: None,
                    metadata: Default::default(),
                    out_interface: "".into(),
                    destination_host: "server".into(),
                    destination: "".into(),
                    protocol: "tcp".into(),
                    destination_ports: vec![443],
                    action: "accept".into(),
                }],
            },
            FirewallHost {
                metadata: Default::default(),
                sando_source: None,
                origin: RuleOrigin::Manual,
                id: "server".into(),
                name: "Server".into(),
                addresses: vec!["198.51.100.10".into()],
                policy: "accept".into(),
                rules: vec![],
            },
        ],
        interfaces: vec![],
    });
    c.validate().unwrap();
    let mut bad = c.clone();
    bad.firewall.policies.as_mut().unwrap().hosts[1].addresses = vec!["2001:db8::10".into()];
    assert!(bad.validate().is_err());
    let mut bad = c.clone();
    bad.firewall.policies.as_mut().unwrap().hosts[0].rules[0].destination_ports = vec![443, 443];
    assert!(bad.validate().is_err());
    let mut bad = c.clone();
    bad.firewall.policies.as_mut().unwrap().hosts[0].rules[0].destination_host = "missing".into();
    assert!(bad.validate().is_err());
    let mut bad = c.clone();
    bad.firewall.policies.as_mut().unwrap().hosts[0].name = " Client".into();
    assert!(bad.validate().is_err());
    let mut bad = c;
    bad.firewall.rules.push(FirewallRule {
        origin: Default::default(),
        import_source: None,
        metadata: Default::default(),
        source: "".into(),
        destination: "".into(),
        protocol: "".into(),
        destination_ports: vec![],
        action: "drop".into(),
    });
    assert!(bad.validate().is_err());
}
#[test]
fn all_current_example_feature_schemas_validate() {
    fn annotate(value: &mut Value, path: &str, paths: &mut Vec<String>) {
        if matches!(
            path,
            "/mqtt" | "/discord" | "/system" | "/mdns/reflection" | "/mdns/publishing"
        ) {
            return;
        }
        match value {
            Value::Object(object) => {
                for (key, child) in object.iter_mut() {
                    annotate(child, &format!("{path}/{key}"), paths);
                }
                if [
                    "kind",
                    "action",
                    "enabled",
                    "public_key",
                    "priority",
                    "family",
                    "interface",
                    "name",
                    "hostname",
                    "domains",
                ]
                .iter()
                .any(|key| object.contains_key(*key))
                    || object.get("host").is_some_and(Value::is_string)
                {
                    object.insert("metadata".into(), json!({"display_name": "Descriptive name", "description": "Operator notes"}));
                    paths.push(format!("{path}/metadata"));
                }
            }
            Value::Array(array) => {
                for (index, child) in array.iter_mut().enumerate() {
                    annotate(child, &format!("{path}/{index}"), paths);
                }
            }
            _ => {}
        }
    }
    for raw in [
        include_str!("../../../examples/appliance-services.json"),
        include_str!("../../../examples/bgp.json"),
        include_str!("../../../examples/bgp-routed.json"),
        include_str!("../../../examples/dhcp-relay.json"),
        include_str!("../../../examples/destination-rewrite.json"),
        include_str!("../../../examples/gateway-monitoring.json"),
        include_str!("../../../examples/host-policies.json"),
        include_str!("../../../examples/kernel-mixed-conservative.json"),
        include_str!("../../../examples/migration.json"),
        include_str!("../../../examples/mdns.json"),
        include_str!("../../../examples/udp-broadcast-relay.json"),
        include_str!("../../../examples/vlan-softflowd.json"),
    ] {
        let v: Value = serde_json::from_str(raw).unwrap();
        let mut c: Config = serde_json::from_value(v["config"].clone()).unwrap();
        c.normalize();
        c.validate().unwrap();
        let roundtrip: Config = serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        assert_eq!(c, roundtrip);
        let mut annotated = serde_json::to_value(&c).unwrap();
        let mut paths = vec![];
        annotate(&mut annotated, "", &mut paths);
        assert!(!paths.is_empty());
        assert!(annotated["kernel"].get("metadata").is_none());
        assert!(annotated["mqtt"].get("metadata").is_none());
        assert!(annotated["discord"].get("metadata").is_none());
        assert!(annotated["system"].get("metadata").is_none());
        let described: Config = serde_json::from_value(annotated.clone()).unwrap();
        described.validate().unwrap();
        assert_eq!(
            described.operational_value().unwrap(),
            c.operational_value().unwrap()
        );
        let roundtrip: Config =
            serde_json::from_value(serde_json::to_value(&described).unwrap()).unwrap();
        assert_eq!(described, roundtrip);
        for path in paths {
            let mut invalid = annotated.clone();
            invalid.pointer_mut(&path).unwrap()["display_name"] = json!("x".repeat(129));
            assert!(
                serde_json::from_value::<Config>(invalid)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{path}"
            );
        }
    }
}
#[test]
fn policy_expansion_accepts_exact_limit_and_rejects_one_extra() {
    let mut p = FirewallPolicies::default();
    for i in 0..2 {
        let mut h = FirewallHost {
            metadata: Default::default(),
            sando_source: None,
            origin: RuleOrigin::Manual,
            id: format!("host{i}"),
            name: format!("Host {i}"),
            addresses: vec![format!("192.0.2.{}", i + 1)],
            policy: "drop".into(),
            rules: vec![],
        };
        for j in 0..FIREWALL_POLICY_RULE_LIMIT {
            let count = if i == 1 && j == FIREWALL_POLICY_RULE_LIMIT - 1 {
                29
            } else {
                32
            };
            h.rules.push(HostPolicyRule {
                origin: Default::default(),
                import_source: None,
                metadata: Default::default(),
                out_interface: "".into(),
                destination_host: "".into(),
                destination: "".into(),
                protocol: "tcp".into(),
                destination_ports: (1..=count).collect(),
                action: "accept".into(),
            });
        }
        p.hosts.push(h);
    }
    p.validate().unwrap();
    p.hosts[1]
        .rules
        .last_mut()
        .unwrap()
        .destination_ports
        .push(30);
    assert!(p.validate().unwrap_err().to_string().contains("20480"));
}

#[test]
fn policy_rule_limits_apply_to_hosts_forwarding_interfaces_and_input() {
    let rule: HostPolicyRule = serde_json::from_value(json!({"action":"accept"})).unwrap();
    for scope in 0..3 {
        let mut config = candidate();
        config.firewall.rules.clear();
        let rules = vec![rule.clone(); FIREWALL_POLICY_RULE_LIMIT];
        match scope {
            0 => {
                config.firewall.policies = Some(
                    serde_json::from_value(json!({
                        "hosts":[{"id":"client","name":"Client","addresses":["192.0.2.2"],
                            "policy":"drop","rules":rules}]
                    }))
                    .unwrap(),
                )
            }
            1 => {
                config.firewall.policies = Some(
                    serde_json::from_value(json!({
                        "interfaces":[{"interface":"lan0","rules":rules}]
                    }))
                    .unwrap(),
                )
            }
            _ => {
                config.firewall.input = Some(
                    serde_json::from_value(json!({
                        "policy":"drop","interfaces":[{"interface":"lan0","rules":rules}]
                    }))
                    .unwrap(),
                )
            }
        }
        config.validate().unwrap();
        let mut roundtrip: Config =
            serde_json::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
        roundtrip.normalize();
        roundtrip.validate().unwrap();
        let rules = match scope {
            0 => &mut config.firewall.policies.as_mut().unwrap().hosts[0].rules,
            1 => &mut config.firewall.policies.as_mut().unwrap().interfaces[0].rules,
            _ => &mut config.firewall.input.as_mut().unwrap().interfaces[0].rules,
        };
        rules.push(rule.clone());
        assert!(config.validate().unwrap_err().to_string().contains("320"));
    }
}

#[test]
fn policy_metadata_accepts_exact_byte_limit_and_rejects_one_extra() {
    let rule: HostPolicyRule = serde_json::from_value(json!({
        "action":"accept","metadata":{"description":"x"}
    }))
    .unwrap();
    let mut config = candidate();
    config.firewall.rules.clear();
    config.firewall.policies = Some(FirewallPolicies {
        hosts: vec![],
        interfaces: vec![InterfacePolicy {
            metadata: Default::default(),
            interface: "lan0".into(),
            rules: vec![rule; 160],
        }],
    });
    let policies = config.firewall.policies.as_mut().unwrap();
    let mut remaining =
        FIREWALL_POLICY_METADATA_LIMIT - serde_json::to_vec(policies).unwrap().len();
    for rule in &mut policies.interfaces[0].rules {
        let count = remaining.min(2047);
        rule.metadata.description.push_str(&"x".repeat(count));
        remaining -= count;
    }
    assert_eq!(remaining, 0);
    assert_eq!(serde_json::to_vec(policies).unwrap().len(), 327_680);
    config.validate().unwrap();
    let policies = config.firewall.policies.as_mut().unwrap();
    policies.interfaces[0]
        .rules
        .last_mut()
        .unwrap()
        .metadata
        .description
        .push('x');
    assert_eq!(serde_json::to_vec(policies).unwrap().len(), 327_681);
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("327680")
    );
}
#[test]
fn monitor_defaults_normalize_and_enabled_cross_references_are_required() {
    let v: Value =
        serde_json::from_str(include_str!("../../../examples/gateway-monitoring.json")).unwrap();
    let mut c: Config = serde_json::from_value(v["config"].clone()).unwrap();
    c.normalize();
    c.validate().unwrap();
    for change in 0..7 {
        let mut bad = c.clone();
        match change {
            0 => bad.gateway_monitors[0].routing_table = 254,
            1 => bad.gateway_monitors[0].target = bad.gateway_monitors[0].source_address.clone(),
            2 => bad.gateway_monitors[0].probe_interval_ms = 99,
            3 => bad.gateway_monitors[0].window_ms = 999,
            4 => bad.gateway_monitors[0].loss_timeout_ms = 60000,
            5 => bad.interfaces[0].up = false,
            _ => bad.routes.clear(),
        }
        assert!(bad.validate().is_err(), "case {change}");
    }
    for monitor in &mut c.gateway_monitors {
        monitor.enabled = false;
    }
    c.routes.clear();
    c.validate().unwrap();
    c.gateway_monitors[0].probe_interval_ms = 0;
    c.normalize();
    assert_eq!(c.gateway_monitors[0].probe_interval_ms, 1000);
}
#[test]
fn source_policy_configuration_is_rejected_even_when_empty() {
    for rules in [
        json!([]),
        json!(null),
        json!([{
            "source":"192.0.2.0/24","priority":10000,"table":10000
        }]),
    ] {
        let error = serde_json::from_value::<Config>(json!({"policy_rules":rules}))
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown field `policy_rules`"), "{error}");
    }
    assert!(
        serde_json::to_value(Config::empty())
            .unwrap()
            .get("policy_rules")
            .is_none()
    );
    assert!(serde_json::from_value::<Config>(json!({"_monitor_policy_rules":[]})).is_err());
}

#[test]
fn current_examples_without_source_policy_validate() {
    for raw in [
        include_str!("../../../examples/appliance-services.json"),
        include_str!("../../../examples/dhcp-relay.json"),
        include_str!("../../../examples/gateway-monitoring.json"),
        include_str!("../../../examples/host-policies.json"),
        include_str!("../../../examples/kernel-mixed-conservative.json"),
        include_str!("../../../examples/migration.json"),
        include_str!("../../../examples/vlan-softflowd.json"),
    ] {
        let example: Value = serde_json::from_str(raw).unwrap();
        assert!(example["config"].get("policy_rules").is_none());
        let mut config: Config = serde_json::from_value(example["config"].clone()).unwrap();
        config.normalize();
        config.validate().unwrap();
        assert_eq!(
            serde_json::from_value::<Config>(serde_json::to_value(&config).unwrap()).unwrap(),
            config
        );
    }
}

#[test]
fn enabled_monitors_sharing_a_source_require_the_same_table() {
    let v: Value =
        serde_json::from_str(include_str!("../../../examples/gateway-monitoring.json")).unwrap();
    let mut c: Config = serde_json::from_value(v["config"].clone()).unwrap();
    c.normalize();
    let mut duplicate = c.gateway_monitors[0].clone();
    duplicate.name = "second-probe".into();
    c.gateway_monitors.push(duplicate);
    c.validate().unwrap();
    let mut route = c.routes[0].clone();
    route.table = 10002;
    c.routes.push(route);
    c.gateway_monitors.last_mut().unwrap().routing_table = 10002;
    assert!(
        c.validate()
            .unwrap_err()
            .to_string()
            .contains("same routing table")
    );
    c.gateway_monitors.last_mut().unwrap().enabled = false;
    c.validate().unwrap();
}
#[test]
fn softflowd_all_fields_and_timeout_limits_are_validated() {
    let v: Value =
        serde_json::from_str(include_str!("../../../examples/vlan-softflowd.json")).unwrap();
    let c: Config = serde_json::from_value(v["config"].clone()).unwrap();
    c.validate().unwrap();
    assert_eq!(c.softflowd[0].max_message_size, 1200);
    assert_eq!(
        serde_json::to_value(&c).unwrap()["softflowd"][0]["max_message_size"],
        1200
    );
    let mut omitted = v["config"].clone();
    omitted["softflowd"][0]
        .as_object_mut()
        .unwrap()
        .remove("max_message_size");
    assert_eq!(
        serde_json::from_value::<Config>(omitted).unwrap().softflowd[0].max_message_size,
        1200
    );
    for value in [Value::Null, json!("1200"), json!(1200.5)] {
        let mut bad = v["config"].clone();
        bad["softflowd"][0]["max_message_size"] = value;
        assert!(serde_json::from_value::<Config>(bad).is_err());
    }
    for change in 0..13 {
        let mut bad = c.clone();
        let s = &mut bad.softflowd[0];
        match change {
            0 => s.export_version = 8,
            1 => s.sampling_rate = 0,
            2 => s.max_flows = 1000001,
            3 => s.snaplen = 127,
            4 => s.capture_filter = "tcp\nudp".into(),
            5 => s.collector = "host.invalid:9995".into(),
            6 => {
                s.timeouts.insert("unknown".into(), 10);
            }
            7 => {
                s.timeouts.insert("general".into(), 0);
            }
            9 => s.export_version = 1,
            10 => s.export_version = 9,
            11 => s.max_message_size = 131,
            12 => s.max_message_size = 65508,
            _ => {
                s.timeouts.insert("udp".into(), 604801);
            }
        }
        assert!(bad.validate().is_err(), "case {change}");
    }
    let mut boundary = c.clone();
    boundary.softflowd[0].snaplen = 128;
    boundary.validate().unwrap();
}
#[test]
fn flow_exporters_reject_managed_wireguard_interfaces() {
    let mut config: Config = serde_json::from_value(json!({
        "interfaces":[{"name":"wg0","kind":"wireguard","role":"wan","mtu":1420,"up":true,
            "addresses":[],"wireguard":{"key_ref":"wg-key","listen_port":51820,"peers":[]}}],
        "softflowd":[{"name":"tunnel","enabled":true,"interface":"wg0","collector":"192.0.2.100:2055",
            "export_version":10,"sampling_rate":1,"max_flows":100,"snaplen":128,
            "promiscuous":false,"timeouts":{}}]
    }))
    .unwrap();
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("Ethernet-framed"), "{error}");
    config.softflowd[0].interface = "eno1".into();
    config.validate().unwrap();
}

#[test]
fn rps_requires_canonical_masks_and_managed_ethernet_parents() {
    let mut config: Config = serde_json::from_value(serde_json::json!({
        "interfaces":[{"name":"eno1","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]}],
        "kernel":{"rps":{"eno1/rx-0":"e"}}
    })).unwrap();
    config.validate().unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["kernel"]["rps"]["eno1/rx-0"], "e");
    assert_eq!(
        config.operational_value().unwrap()["kernel"]["rps"]["eno1/rx-0"],
        "e"
    );
    for (key, mask) in [
        ("eno1/rx-0", "00"),
        ("eno1/rx-0", "0x1"),
        ("eno1/rx-00", "1"),
        ("eno1/tx-0", "1"),
        ("absent/rx-0", "1"),
        ("../rx-0", "1"),
    ] {
        config.kernel.rps = [(key.into(), mask.into())].into();
        assert!(config.validate().is_err(), "{key}={mask}");
    }
    config.kernel.rps = [("eno1/rx-0".into(), "0".into())].into();
    config.interfaces[0].kind = "dummy".into();
    assert!(config.validate().is_err());
    config.interfaces[0].kind = "ethernet".into();
    config.validate().unwrap();
    config.kernel.rps.clear();
    assert!(
        serde_json::to_value(&config).unwrap()["kernel"]
            .get("rps")
            .is_none()
    );
}

#[test]
fn wireguard_supports_rps_but_not_rfs_or_nic_offloads() {
    let mut config: Config = serde_json::from_value(json!({
        "interfaces":[{"name":"wg0","kind":"wireguard","role":"wan","mtu":1420,"up":true,
            "addresses":[],"wireguard":{"key_ref":"wg-key","listen_port":51820,"peers":[]}}],
        "kernel":{"rps":{"wg0/rx-0":"2"}}
    }))
    .unwrap();
    config.validate().unwrap();
    config.kernel.rfs = Some(crate::RfsConfig {
        sock_flow_entries: 1024,
        queues: [("wg0/rx-0".into(), 1024)].into(),
    });
    assert!(config.validate().unwrap_err().to_string().contains("RFS"));
    config.kernel.rfs = None;
    config.kernel.offloads = [("wg0".into(), [("rx-checksum".into(), true)].into())].into();
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("offload")
    );
}

#[test]
fn rfs_and_offloads_require_explicit_physical_targets_and_valid_dependencies() {
    let value = serde_json::json!({
        "interfaces":[{"name":"eno1","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]}],
        "kernel":{
            "rps":{"eno1/rx-0":"2"},
            "rfs":{"sock_flow_entries":4096,"queues":{"eno1/rx-0":1024}},
            "offloads":{"eno1":{"rx-checksum":true,"rx-lro":false}}
        }
    });
    let config: Config = serde_json::from_value(value.clone()).unwrap();
    config.validate().unwrap();
    assert_eq!(
        config.operational_value().unwrap()["kernel"],
        serde_json::to_value(&config.kernel).unwrap()
    );
    assert_eq!(
        serde_json::from_value::<Config>(serde_json::to_value(&config).unwrap()).unwrap(),
        config
    );
    for (pointer, replacement) in [
        ("/kernel/rps/eno1~1rx-0", serde_json::json!("0")),
        ("/kernel/rps", serde_json::json!({})),
        ("/interfaces/0/kind", serde_json::json!("dummy")),
        ("/kernel/rfs/sock_flow_entries", serde_json::json!(512)),
        (
            "/kernel/rfs/queues",
            serde_json::json!({"missing/rx-0":1024}),
        ),
        (
            "/kernel/offloads",
            serde_json::json!({"missing":{"rx-checksum":true}}),
        ),
        ("/kernel/offloads/eno1/rx-lro", serde_json::json!(true)),
    ] {
        let mut invalid = value.clone();
        *invalid.pointer_mut(pointer).unwrap() = replacement;
        assert!(
            serde_json::from_value::<Config>(invalid)
                .unwrap()
                .validate()
                .is_err(),
            "{pointer}"
        );
    }
    for (pointer, replacement) in [
        ("/kernel/rfs/queues/eno1~1rx-0", serde_json::json!("1024")),
        ("/kernel/rfs/sock_flow_entries", serde_json::json!(-1)),
        ("/kernel/offloads/eno1/rx-checksum", serde_json::json!("on")),
        ("/kernel/offloads", serde_json::Value::Null),
    ] {
        let mut invalid = value.clone();
        *invalid.pointer_mut(pointer).unwrap() = replacement;
        assert!(
            serde_json::from_value::<Config>(invalid).is_err(),
            "{pointer}"
        );
    }
    let mut disabled = config;
    disabled.kernel.rps.clear();
    disabled.kernel.rfs = Some(crate::RfsConfig {
        sock_flow_entries: 0,
        queues: [("eno1/rx-0".into(), 0)].into(),
    });
    disabled.validate().unwrap();
    disabled.kernel.rfs = None;
    disabled.kernel.offloads.clear();
    let kernel = serde_json::to_value(disabled.kernel).unwrap();
    assert!(kernel.get("rfs").is_none() && kernel.get("offloads").is_none());
}
#[test]
fn drop_logging_defaults_enabled_and_requires_boolean() {
    assert!(Config::empty().firewall.drop_logging_enabled);
    for value in [serde_json::json!({}), serde_json::json!({"firewall":{}})] {
        let config: Config = serde_json::from_value(value).unwrap();
        assert!(config.firewall.drop_logging_enabled);
        assert_eq!(
            config.operational_value().unwrap()["firewall"]["drop_logging_enabled"],
            true
        );
    }
    let config: Config = serde_json::from_value(serde_json::json!({
        "firewall":{"drop_logging_enabled":false}
    }))
    .unwrap();
    assert!(!config.firewall.drop_logging_enabled);
    assert_eq!(
        config.operational_value().unwrap()["firewall"]["drop_logging_enabled"],
        false
    );
    for invalid in [
        serde_json::Value::Null,
        serde_json::json!("false"),
        serde_json::json!(0),
    ] {
        assert!(
            serde_json::from_value::<Config>(serde_json::json!({
                "firewall":{"drop_logging_enabled":invalid}
            }))
            .is_err()
        );
    }
}
#[test]
fn drop_export_requires_capture_and_valid_destination_and_reference() {
    let mut config = Config::empty();
    assert!(config.firewall.drop_export.is_none());
    config.firewall.drop_export = Some(crate::DropExportConfig {
        url: "https://collector.example/v1/firewall/drops".into(),
        token_ref: "a".repeat(32),
        source_interface: None,
    });
    config.validate().unwrap();
    let encoded = config.operational_value().unwrap();
    assert_eq!(serde_json::from_value::<Config>(encoded).unwrap(), config);
    config.firewall.drop_logging_enabled = false;
    assert!(config.validate().is_err());
    config.firewall.drop_logging_enabled = true;
    for url in [
        "ftp://collector.example/v1/firewall/drops",
        "https://user:token@collector.example/v1/firewall/drops",
        "https://collector.example/other",
        "https://collector.example/v1/firewall/drops?token=hidden",
        "https://collector.example/v1/firewall/drops#fragment",
        "http://[::1]/v1/firewall/drops",
    ] {
        config.firewall.drop_export.as_mut().unwrap().url = url.into();
        assert!(config.validate().is_err(), "{url}");
    }
    config.ipv6_enabled = true;
    config.validate().unwrap();
    config.firewall.drop_export.as_mut().unwrap().token_ref = "not-a-reference".into();
    assert!(config.validate().is_err());
    for invalid in [
        json!({"url":"http://127.0.0.1/v1/firewall/drops"}),
        json!({"url":"http://127.0.0.1/v1/firewall/drops","token_ref":"a".repeat(32),"token":"synthetic"}),
    ] {
        assert!(serde_json::from_value::<crate::DropExportConfig>(invalid).is_err());
    }
}

#[test]
fn drop_export_source_interface_requires_valid_up_managed_interface() {
    let mut config = candidate();
    config.firewall.drop_export = Some(crate::DropExportConfig {
        url: "https://collector.example/v1/firewall/drops".into(),
        token_ref: "a".repeat(32),
        source_interface: Some("lan0".into()),
    });
    config.validate().unwrap();
    let encoded = config.operational_value().unwrap();
    assert_eq!(serde_json::from_value::<Config>(encoded).unwrap(), config);
    config.interfaces[0].up = false;
    assert!(config.validate().is_err());
    config.interfaces[0].up = true;
    for source in ["", "missing0", "lo", "../lan0", "interface-too-long"] {
        config
            .firewall
            .drop_export
            .as_mut()
            .unwrap()
            .source_interface = Some(source.into());
        assert!(config.validate().is_err(), "{source}");
    }
    config
        .firewall
        .drop_export
        .as_mut()
        .unwrap()
        .source_interface = None;
    config.validate().unwrap();
    let export: crate::DropExportConfig = serde_json::from_value(json!({
        "url":"https://collector.example/v1/firewall/drops",
        "token_ref":"a".repeat(32),
        "source_interface":null
    }))
    .unwrap();
    assert_eq!(export.source_interface, None);
    assert!(
        serde_json::from_value::<crate::DropExportConfig>(json!({
            "url":"https://collector.example/v1/firewall/drops",
            "token_ref":"a".repeat(32),
            "source_interface":42
        }))
        .is_err()
    );
}

#[test]
fn rpf_mode_defaults_disabled_and_rejects_obsolete_or_invalid_fields() {
    assert_eq!(RpfMode::default(), RpfMode::Disabled);
    assert_eq!(Config::empty().firewall.rpf_mode, RpfMode::Disabled);
    for value in [json!({}), json!({"firewall":{}})] {
        let config: Config = serde_json::from_value(value).unwrap();
        assert_eq!(config.firewall.rpf_mode, RpfMode::Disabled);
        assert_eq!(
            config.operational_value().unwrap()["firewall"]["rpf_mode"],
            "disabled"
        );
    }
    for (mode, expected) in [("strict", "1"), ("loose", "2"), ("disabled", "0")] {
        let config: Config = serde_json::from_value(json!({"firewall":{"rpf_mode":mode}})).unwrap();
        assert_eq!(config.firewall.rpf_mode.kernel_value(), expected);
        assert_eq!(
            config.operational_value().unwrap()["firewall"]["rpf_mode"],
            mode
        );
    }
    for invalid in [
        Value::Null,
        json!("true"),
        json!(1),
        json!(false),
        json!("Strict"),
    ] {
        assert!(
            serde_json::from_value::<Config>(json!({"firewall":{"rpf_mode":invalid}})).is_err()
        );
    }
    for obsolete in [json!({"spoof_block":true}), json!({"system_policies":[]})] {
        assert!(serde_json::from_value::<Config>(json!({"firewall":obsolete})).is_err());
    }
}

#[test]
fn conntrack_ownership_missing_keys_have_exact_scopes_and_do_not_supply_defaults() {
    let mut configured = crate::KernelConfig::default();
    let missing = crate::missing_conntrack_tunables(&configured);
    assert_eq!(
        missing.host.keys().map(String::as_str).collect::<Vec<_>>(),
        ["net.netfilter.nf_conntrack_max"]
    );
    assert_eq!(missing.namespace.len(), 8);
    missing.validate().unwrap();
    configured
        .host
        .insert("net.netfilter.nf_conntrack_max".into(), "262144".into());
    configured.namespace.insert(
        "net.netfilter.nf_conntrack_tcp_timeout_established".into(),
        "432000".into(),
    );
    let missing = crate::missing_conntrack_tunables(&configured);
    assert!(missing.host.is_empty());
    assert_eq!(missing.namespace.len(), 7);
    assert!(
        !missing
            .namespace
            .contains_key("net.netfilter.nf_conntrack_tcp_timeout_established")
    );
    assert_eq!(configured.host["net.netfilter.nf_conntrack_max"], "262144");
    configured.namespace.extend(missing.namespace);
    assert_eq!(
        crate::missing_conntrack_tunables(&configured),
        crate::KernelConfig::default()
    );
}
#[test]
fn discord_notification_flags_default_off_and_require_booleans() {
    let default = Config::empty().discord;
    assert!(!default.notify_broadcast && !default.notify_tcp_closures);
    let value: Config =
        serde_json::from_value(serde_json::json!({"discord":{"enabled":false}})).unwrap();
    assert_eq!(value.discord, default);
    for field in ["notify_broadcast", "notify_tcp_closures"] {
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!("false"),
            serde_json::json!(0),
        ] {
            let mut value = serde_json::json!({"discord":{}});
            value["discord"][field] = invalid;
            assert!(serde_json::from_value::<Config>(value).is_err(), "{field}");
        }
    }
}

#[test]
fn discord_notification_flags_are_independent_and_include_fin_rst_empty_ack() {
    let base: crate::DenyRecord = serde_json::from_value(serde_json::json!({
        "id":"1","timestamp_ms":1,"chain":"forward","reason":"rule","compiled_rule_index":0,
        "ruleset_id":"a".repeat(64),"source":"192.0.2.1","destination":"198.51.100.1",
        "protocol":6,"source_port":1234,"destination_port":443,
        "ingress_index":null,"egress_index":null,"ingress":null,"egress":null,"packet_length":40,
        "tcp_flags":16,"tcp_payload_length":0,"tags":["tcp_ack_only"]
    }))
    .unwrap();
    for notify_broadcast in [false, true] {
        for notify_tcp_closures in [false, true] {
            let mut config = crate::DiscordConfig {
                enabled: true,
                notify_broadcast,
                notify_tcp_closures,
                ..Default::default()
            };
            for flags in [0x11, 0x14, 0x10, 0x02, 0x18] {
                for broadcast in [false, true] {
                    let mut record = base.clone();
                    record.tcp_flags = Some(flags);
                    record.tags = crate::DenyTrafficTag::tcp(Some(flags), Some(0));
                    if broadcast {
                        record.destination = "255.255.255.255".parse().unwrap();
                        record.tags.push(crate::DenyTrafficTag::Ipv4Broadcast);
                    }
                    record.validate_traffic().unwrap();
                    assert_eq!(
                        config.should_notify_drop(&record),
                        (!broadcast || notify_broadcast)
                            && (!matches!(flags, 0x11 | 0x14 | 0x10) || notify_tcp_closures)
                    );
                }
            }
            let mut unknown_payload = base.clone();
            unknown_payload.tcp_payload_length = None;
            unknown_payload.tags.clear();
            assert!(config.should_notify_drop(&unknown_payload));
            config.enabled = false;
            assert!(!config.should_notify_drop(&unknown_payload));
        }
    }
}
