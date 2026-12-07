use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const PROTOCOL: u8 = 242;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EthernetSnapshot {
    pub name: String,
    pub kind: String,
    pub index: u32,
    pub mac: String,
    pub mtu: u32,
    pub up: bool,
    pub boot: String,
    pub captured_unix: u64,
    pub addresses: Vec<Vec<u8>>,
}

pub fn ethernet_kind(kind: &str) -> bool {
    matches!(kind, "device" | "veth")
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    pub kind: String,
    pub role: String,
    pub mtu: u32,
    pub up: bool,
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<Vlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<Value>,
    #[serde(default)]
    pub dhcp_relay: netcontrol_core::DHCPRelayConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Vlan {
    pub parent: String,
    pub id: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub destination: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    pub interface: String,
    pub table: u32,
    pub metric: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedRoute {
    pub route: Route,
    pub monitor: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rule {
    pub source: String,
    pub priority: u32,
    pub table: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Kernel {
    #[serde(default)]
    pub namespace: BTreeMap<String, String>,
    #[serde(default)]
    pub host: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rps: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rps_identity: BTreeMap<String, RpsIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfs: Option<netcontrol_core::RfsConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rfs_identity: BTreeMap<String, RpsIdentity>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offloads: netcontrol_core::NicOffloads,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offload_requested: netcontrol_core::NicOffloads,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offload_identity: BTreeMap<String, RpsIdentity>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RpsIdentity {
    pub index: u32,
    pub mac: String,
    pub boot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard_public_key: Option<String>,
}

impl Kernel {
    pub fn overlay(&mut self, values: &Self) {
        self.namespace.extend(values.namespace.clone());
        self.host.extend(values.host.clone());
        self.rps.extend(values.rps.clone());
        self.rps_identity.extend(values.rps_identity.clone());
        if let Some(values) = &values.rfs {
            let rfs = self.rfs.get_or_insert_with(|| values.clone());
            rfs.sock_flow_entries = values.sock_flow_entries;
            rfs.queues.extend(values.queues.clone());
        }
        self.rfs_identity.extend(values.rfs_identity.clone());
        for (name, features) in &values.offloads {
            self.offloads
                .entry(name.clone())
                .or_default()
                .extend(features.clone());
            self.offload_requested
                .entry(name.clone())
                .or_default()
                .extend(features.clone());
        }
        for (name, features) in &values.offload_requested {
            self.offload_requested
                .entry(name.clone())
                .or_default()
                .extend(features.clone());
        }
        self.offload_identity
            .extend(values.offload_identity.clone());
    }

    pub fn capture_originals(&mut self, values: &Self) {
        for (original, observed) in [
            (&mut self.namespace, &values.namespace),
            (&mut self.host, &values.host),
            (&mut self.rps, &values.rps),
        ] {
            for (name, value) in observed {
                original
                    .entry(name.clone())
                    .or_insert_with(|| value.clone());
            }
        }
        for (name, identity) in &values.rps_identity {
            self.rps_identity.insert(name.clone(), identity.clone());
        }
        if let Some(values) = &values.rfs {
            let rfs = self.rfs.get_or_insert_with(|| values.clone());
            for (name, value) in &values.queues {
                rfs.queues.entry(name.clone()).or_insert(*value);
            }
        }
        self.rfs_identity.extend(values.rfs_identity.clone());
        for (name, features) in &values.offloads {
            let original = self.offloads.entry(name.clone()).or_default();
            for (feature, value) in features {
                original.entry(feature.clone()).or_insert(*value);
            }
            for (name, features) in &values.offload_requested {
                let original = self.offload_requested.entry(name.clone()).or_default();
                for (feature, value) in features {
                    original.entry(feature.clone()).or_insert(*value);
                }
            }
        }
        self.offload_identity
            .extend(values.offload_identity.clone());
    }

    pub fn same_values(&self, other: &Self) -> bool {
        self.namespace == other.namespace
            && self.host == other.host
            && self.rps == other.rps
            && self.rfs == other.rfs
            && self.offloads == other.offloads
            && self.offload_requested == other.offload_requested
    }

    pub fn release_tuning(&mut self, desired: &Self) {
        self.rps.retain(|key, _| desired.rps.contains_key(key));
        self.rps_identity.retain(|name, _| {
            self.rps.keys().any(|key| {
                netcontrol_core::rps_target(key).is_ok_and(|(interface, _)| interface == name)
            })
        });
        if let (Some(original), Some(desired)) = (&mut self.rfs, &desired.rfs) {
            original
                .queues
                .retain(|key, _| desired.queues.contains_key(key));
        } else if desired.rfs.is_none() {
            self.rfs = None;
        }
        self.rfs_identity.retain(|name, _| {
            self.rfs.as_ref().is_some_and(|rfs| {
                rfs.queues.keys().any(|key| {
                    netcontrol_core::rps_target(key).is_ok_and(|(interface, _)| interface == name)
                })
            })
        });
        self.offloads
            .retain(|name, _| desired.offloads.contains_key(name));
        self.offload_requested
            .retain(|name, _| desired.offloads.contains_key(name));
        self.offload_identity
            .retain(|name, _| self.offloads.contains_key(name));
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Network {
    #[serde(default)]
    pub ipv6_enabled: bool,
    pub interfaces: Vec<Link>,
    #[serde(default)]
    pub dhcp_clients: BTreeMap<String, netcontrol_core::DHCPClientConfig>,
    #[serde(default)]
    pub dns: BTreeMap<String, netcontrol_core::DNSConfig>,
    pub routes: Vec<Route>,
    #[serde(skip)]
    pub tracked_routes: Vec<TrackedRoute>,
    #[serde(default)]
    pub blackhole: netcontrol_core::BlackholeConfig,
    #[serde(default, rename = "_monitor_policy_rules")]
    pub policy_rules: Vec<Rule>,
    #[serde(default)]
    pub gateway_monitors: Vec<netcontrol_core::GatewayMonitor>,
    pub firewall: Value,
    #[serde(default)]
    pub kernel: Kernel,
}

impl Network {
    pub fn parse(value: &Value) -> Result<Self> {
        ensure!(
            value.get("policy_rules").is_none(),
            "user-configurable source-policy rules are not supported"
        );
        let mut n: Self =
            serde_json::from_value(value.clone()).context("native network configuration")?;
        if let Some(routes) = value.get("routes").and_then(Value::as_array) {
            for value in routes {
                if let Some(monitor) = value.get("health_monitor").and_then(Value::as_str) {
                    let route: Route = serde_json::from_value(value.clone())?;
                    n.routes.retain(|candidate| candidate != &route);
                    n.tracked_routes.push(TrackedRoute {
                        route,
                        monitor: monitor.into(),
                    });
                }
            }
        }
        // Only private reboot snapshots supply observed rules instead of deriving them.
        if value.get("_monitor_policy_rules").is_none() {
            let mut sources = BTreeMap::new();
            for monitor in n.gateway_monitors.iter().filter(|monitor| {
                monitor.enabled && monitor.mode == netcontrol_core::GatewayMode::Explicit
            }) {
                let source: IpAddr = monitor
                    .source_address
                    .parse()
                    .context("invalid gateway monitor source address")?;
                let table = u32::try_from(monitor.routing_table)
                    .context("invalid gateway monitor routing table")?;
                ensure!(
                    sources
                        .insert(source, table)
                        .is_none_or(|previous| previous == table),
                    "enabled gateway monitors sharing a source address must use the same routing table"
                );
            }
            ensure!(sources.len() <= 64, "at most 64 gateway monitor sources");
            for (index, (source, table)) in sources.into_iter().enumerate() {
                n.policy_rules.push(Rule {
                    source: format!("{source}/{}", if source.is_ipv4() { 32 } else { 128 }),
                    priority: 10000 + u32::try_from(index)?,
                    table,
                });
            }
        }
        n.interfaces.sort_by(|a, b| a.name.cmp(&b.name));
        for link in &mut n.interfaces {
            link.addresses.sort();
        }
        n.routes.sort();
        n.policy_rules.sort();
        Ok(n)
    }

    pub fn validate(&self, parents: &BTreeSet<String>) -> Result<()> {
        netcontrol_core::validate_rps(&self.kernel.rps)?;
        netcontrol_core::validate_nic_offloads(&self.kernel.offloads)?;
        if let Some(rfs) = &self.kernel.rfs {
            rfs.validate()?;
            for (key, count) in &rfs.queues {
                let (name, _) = netcontrol_core::rps_target(key)?;
                ensure!(
                    self.interfaces
                        .iter()
                        .any(|link| link.name == name && link.kind == "ethernet"),
                    "RFS requires a managed physical Ethernet interface"
                );
                ensure!(
                    *count == 0 || self.kernel.rps.get(key).is_some_and(|mask| mask != "0"),
                    "positive RFS counts require explicit nonzero RPS on the same queue"
                );
            }
        }
        for name in self.kernel.offloads.keys() {
            ensure!(
                self.interfaces
                    .iter()
                    .any(|link| link.name == *name && link.kind == "ethernet"),
                "NIC offloads require a managed physical Ethernet interface"
            );
        }
        for key in self.kernel.rps.keys() {
            let (name, _) = netcontrol_core::rps_target(key)?;
            ensure!(
                self.interfaces.iter().any(|link| link.name == name
                    && matches!(link.kind.as_str(), "ethernet" | "wireguard")),
                "RPS requires a managed physical Ethernet or WireGuard interface"
            );
        }
        let mut names = BTreeSet::new();
        for link in &self.interfaces {
            ensure!(
                link.kind != "loopback",
                "loopback interfaces are read-only and cannot appear in managed configuration"
            );
            ensure!(
                crate::safe_name(&link.name, 15) && link.name != "lo",
                "invalid managed interface name"
            );
            ensure!(
                names.insert(link.name.clone()),
                "duplicate managed interface"
            );
            ensure!(
                !parents.contains(&link.name),
                "adopted parent {} is read-only",
                link.name
            );
            ensure!(
                matches!(link.role.as_str(), "wan" | "lan" | "unassigned"),
                "interface role must be wan, lan or unassigned; loopback is reserved for read-only loopback interfaces"
            );
            ensure!((576..=65535).contains(&link.mtu), "invalid interface MTU");
            match link.kind.as_str() {
                "dummy" | "ethernet" => ensure!(
                    link.vlan.is_none() && link.wireguard.is_none(),
                    "Ethernet/dummy cannot have VLAN/WireGuard settings"
                ),
                "vlan" => {
                    let vlan = link.vlan.as_ref().context("VLAN requires parent and ID")?;
                    ensure!((1..=4094).contains(&vlan.id), "invalid VLAN ID");
                    ensure!(
                        link.wireguard.is_none(),
                        "VLAN cannot have WireGuard settings"
                    );
                }
                "wireguard" => {
                    ensure!(link.vlan.is_none(), "WireGuard cannot have VLAN settings");
                    let wg = link
                        .wireguard
                        .as_ref()
                        .context("WireGuard settings required")?;
                    ensure!(
                        crate::safe_name(
                            wg["key_ref"]
                                .as_str()
                                .context("WireGuard key_ref required")?,
                            64
                        ),
                        "invalid key reference"
                    );
                    ensure!(
                        wg["listen_port"].as_u64().is_some_and(|v| v <= 65535),
                        "invalid WireGuard listen port"
                    );
                    ensure!(wg["peers"].is_array(), "WireGuard peers required");
                }
                kind => bail!("unsupported native interface kind {kind}"),
            }
            let mut addresses = BTreeSet::new();
            for prefix in &link.addresses {
                let (ip, _) = parse_prefix(prefix, false)?;
                ensure!(
                    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback(),
                    "managed address must be unicast"
                );
                ensure!(addresses.insert(prefix), "duplicate interface address");
            }
        }
        for link in &self.interfaces {
            if let Some(vlan) = &link.vlan {
                ensure!(
                    parents.contains(&vlan.parent) || names.contains(&vlan.parent),
                    "VLAN parent must be managed or explicitly adopted"
                );
            }
        }
        self.ordered_links()?;
        let mut routes = BTreeSet::new();
        ensure!(
            matches!(
                self.blackhole.action.as_str(),
                "blackhole" | "unreachable" | "prohibit"
            ),
            "blackhole action must be blackhole, unreachable or prohibit"
        );
        ensure!(
            !self.blackhole.configured()
                || (crate::safe_name(&self.blackhole.name, 15)
                    && self.blackhole.name != "lo"
                    && !names.contains(&self.blackhole.name)
                    && !parents.contains(&self.blackhole.name)),
            "blackhole name must not match a managed or adopted interface"
        );
        for route in self
            .routes
            .iter()
            .chain(self.tracked_routes.iter().map(|tracked| &tracked.route))
        {
            let (destination, _) = parse_prefix(&route.destination, true)?;
            ensure!(
                route.table == 254 || (10000..=19999).contains(&route.table),
                "route table must be main (254) or in owned range 10000..19999"
            );
            ensure!(
                names.contains(&route.interface)
                    || parents.contains(&route.interface)
                    || self.blackhole.targets(&route.interface),
                "route interface must be managed, adopted or the configured blackhole"
            );
            ensure!(
                !self.blackhole.targets(&route.interface) || route.gateway.is_empty(),
                "blackhole routes cannot have a gateway"
            );
            ensure!(
                routes.insert((&route.destination, route.table, route.metric)),
                "duplicate route key"
            );
            if route.gateway == "dhcp" {
                ensure!(
                    destination.is_ipv4() && self.dhcp_clients.contains_key(&route.interface),
                    "DHCP route gateway requires an IPv4 destination and DHCPv4 on its managed interface"
                );
            } else if !route.gateway.is_empty() {
                let gateway: IpAddr = route
                    .gateway
                    .parse()
                    .context("invalid numeric route gateway")?;
                ensure!(
                    gateway.is_ipv4() == destination.is_ipv4()
                        && !gateway.is_unspecified()
                        && !gateway.is_multicast(),
                    "invalid gateway family/address"
                );
                ensure!(
                    gateway.to_string() == route.gateway,
                    "gateway must be canonical"
                );
            }
        }
        let mut priorities = BTreeSet::new();
        for rule in &self.policy_rules {
            let (source, _) = parse_prefix(&rule.source, true)?;
            ensure!(
                (rule.table == 254 || (10000..=19999).contains(&rule.table))
                    && (10000..=19999).contains(&rule.priority),
                "policy rule table/priority outside owned range"
            );
            ensure!(
                priorities.insert((source.is_ipv4(), rule.priority)),
                "duplicate policy rule priority"
            );
        }
        for (name, value) in &self.kernel.namespace {
            crate::tunables::validate(name, "namespace", value)?;
        }
        for (name, value) in &self.kernel.host {
            crate::tunables::validate(name, "host", value)?;
        }
        Ok(())
    }

    pub fn ordered_links(&self) -> Result<Vec<&Link>> {
        let mut remaining: Vec<_> = self.interfaces.iter().collect();
        let managed: BTreeSet<_> = self.interfaces.iter().map(|v| &v.name).collect();
        let mut done = BTreeSet::new();
        let mut result = Vec::new();
        while !remaining.is_empty() {
            let position = remaining.iter().position(|v| {
                v.vlan
                    .as_ref()
                    .is_none_or(|p| !managed.contains(&p.parent) || done.contains(&p.parent))
            });
            let Some(position) = position else {
                bail!("cyclic VLAN dependency");
            };
            let link = remaining.remove(position);
            done.insert(link.name.clone());
            result.push(link);
        }
        Ok(result)
    }
}

pub fn parse_prefix(value: &str, network: bool) -> Result<(IpAddr, u8)> {
    let net: IpNet = value.parse().context("invalid IP prefix")?;
    let (address, length) = value.split_once('/').context("missing prefix length")?;
    let ip: IpAddr = address.parse()?;
    let length: u8 = length.parse()?;
    ensure!(
        format!("{ip}/{length}") == value,
        "prefix must be canonical"
    );
    ensure!(
        !matches!(ip, IpAddr::V6(a) if a.to_ipv4_mapped().is_some()),
        "IPv4-mapped IPv6 is not supported"
    );
    if network {
        ensure!(net.network() == ip, "prefix must contain network address");
    }
    Ok((ip, length))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rps_originals_overlay_release_and_reboot_identity_are_durable() {
        let first = RpsIdentity {
            index: 2,
            mac: "02:00:00:00:00:01".into(),
            boot: "boot-a".into(),
            wireguard_public_key: None,
        };
        let mut baseline = Kernel {
            rps: [("eno1/rx-0".into(), "0".into())].into(),
            rps_identity: [("eno1".into(), first.clone())].into(),
            ..Default::default()
        };
        let desired = Kernel {
            rps: [("eno1/rx-0".into(), "c".into())].into(),
            ..Default::default()
        };
        let mut effective = baseline.clone();
        effective.overlay(&desired);
        assert_eq!(effective.rps["eno1/rx-0"], "c");
        let captured = Kernel {
            rps: [("eno1/rx-0".into(), "c".into())].into(),
            rps_identity: [(
                "eno1".into(),
                RpsIdentity {
                    index: 5,
                    boot: "boot-b".into(),
                    ..first
                },
            )]
            .into(),
            ..Default::default()
        };
        baseline.capture_originals(&captured);
        assert_eq!(baseline.rps["eno1/rx-0"], "0");
        assert_eq!(baseline.rps_identity["eno1"].index, 5);
        let restored: Kernel =
            serde_json::from_slice(&serde_json::to_vec(&baseline).unwrap()).unwrap();
        assert_eq!(restored, baseline);
        baseline.release_tuning(&Kernel::default());
        assert!(baseline.rps.is_empty());
        assert!(baseline.rps_identity.is_empty());
    }

    #[test]
    fn tuning_baselines_preserve_full_feature_wishes_and_shared_rfs_originals() {
        let mut baseline = Kernel {
            rfs: Some(netcontrol_core::RfsConfig {
                sock_flow_entries: 0,
                queues: [("eno1/rx-0".into(), 1024)].into(),
            }),
            offloads: [(
                "eno1".into(),
                [
                    ("rx-gro".into(), false),
                    ("tx-tcp-segmentation".into(), false),
                ]
                .into(),
            )]
            .into(),
            offload_requested: [(
                "eno1".into(),
                [
                    ("rx-gro".into(), false),
                    ("tx-tcp-segmentation".into(), true),
                ]
                .into(),
            )]
            .into(),
            ..Default::default()
        };
        let desired = Kernel {
            rfs: Some(netcontrol_core::RfsConfig {
                sock_flow_entries: 4096,
                queues: [("eno1/rx-0".into(), 2048)].into(),
            }),
            offloads: [("eno1".into(), [("rx-gro".into(), true)].into())].into(),
            ..Default::default()
        };
        let mut target = baseline.clone();
        target.overlay(&desired);
        assert_eq!(target.rfs.as_ref().unwrap().sock_flow_entries, 4096);
        assert_eq!(target.rfs.as_ref().unwrap().queues["eno1/rx-0"], 2048);
        assert!(target.offloads["eno1"]["rx-gro"]);
        assert!(target.offload_requested["eno1"]["rx-gro"]);
        assert!(!target.offloads["eno1"]["tx-tcp-segmentation"]);
        assert!(target.offload_requested["eno1"]["tx-tcp-segmentation"]);
        let mut captured = target.clone();
        captured
            .rfs
            .as_mut()
            .unwrap()
            .queues
            .insert("eno1/rx-1".into(), 512);
        baseline.capture_originals(&captured);
        assert_eq!(baseline.rfs.as_ref().unwrap().sock_flow_entries, 0);
        assert_eq!(baseline.rfs.as_ref().unwrap().queues["eno1/rx-0"], 1024);
        assert_eq!(baseline.rfs.as_ref().unwrap().queues["eno1/rx-1"], 512);
        assert!(!baseline.offloads["eno1"]["rx-gro"]);
        assert!(baseline.offload_requested["eno1"]["tx-tcp-segmentation"]);
        let persisted = serde_json::to_value(&baseline).unwrap();
        let restored: Kernel = serde_json::from_value(persisted).unwrap();
        assert!(restored.same_values(&baseline));
        let mut drift = baseline.clone();
        drift
            .offload_requested
            .get_mut("eno1")
            .unwrap()
            .insert("tx-tcp-segmentation".into(), false);
        assert!(!drift.same_values(&baseline));
        baseline.release_tuning(&desired);
        assert!(
            !baseline
                .rfs
                .as_ref()
                .unwrap()
                .queues
                .contains_key("eno1/rx-1")
        );
        assert_eq!(baseline.offloads["eno1"].len(), 2);
        baseline.release_tuning(&Kernel::default());
        assert!(
            baseline.rfs.is_none()
                && baseline.offloads.is_empty()
                && baseline.offload_requested.is_empty()
        );
    }

    #[test]
    fn loopback_role_is_not_a_managed_role_and_loopback_kind_is_readonly() {
        let value = serde_json::json!({
            "interfaces":[{"name":"nic0","kind":"ethernet","role":"lan","mtu":1500,"up":true,"addresses":[]}],
            "routes":[],"firewall":{}
        });
        let mut network = Network::parse(&value).unwrap();
        network.validate(&BTreeSet::new()).unwrap();
        for kind in ["ethernet", "dummy", "wireguard", "vlan"] {
            network.interfaces[0].kind = kind.into();
            network.interfaces[0].role = "loopback".into();
            assert!(
                network
                    .validate(&BTreeSet::new())
                    .unwrap_err()
                    .to_string()
                    .contains("loopback is reserved")
            );
        }
        for role in ["loopback", "wan", "lan", "unassigned"] {
            network.interfaces[0].kind = "loopback".into();
            network.interfaces[0].role = role.into();
            assert!(
                network
                    .validate(&BTreeSet::new())
                    .unwrap_err()
                    .to_string()
                    .contains("loopback interfaces are read-only")
            );
        }
    }

    #[test]
    fn ethernet_vlan_and_main_routes_are_explicitly_supported() {
        let mut value = serde_json::json!({
            "interfaces":[
                {"name":"nic0","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":["192.0.2.2/24","2001:db8::2/64"]},
                {"name":"lan100","kind":"vlan","role":"lan","mtu":1400,"up":false,"addresses":[],"vlan":{"parent":"nic0","id":100}}
            ],
            "routes":[{"destination":"0.0.0.0/0","gateway":"192.0.2.1","interface":"nic0","table":254,"metric":100}],
            "firewall":{}
        });
        Network::parse(&value)
            .unwrap()
            .validate(&BTreeSet::new())
            .unwrap();
        assert_eq!(
            Network::parse(&value).unwrap().ordered_links().unwrap()[0].name,
            "nic0"
        );
        value["routes"][0]["table"] = serde_json::json!(253);
        assert!(
            Network::parse(&value)
                .unwrap()
                .validate(&BTreeSet::new())
                .is_err()
        );
        value["routes"][0]["table"] = serde_json::json!(254);
        value["interfaces"][0]["vlan"] = serde_json::json!({"parent":"other0","id":1});
        assert!(
            Network::parse(&value)
                .unwrap()
                .validate(&BTreeSet::new())
                .is_err()
        );
    }

    #[test]
    fn ethernet_kind_and_durable_snapshot_are_lossless() {
        assert!(ethernet_kind("device") && ethernet_kind("veth"));
        for kind in ["dummy", "vlan", "wireguard", "bridge", "loopback"] {
            assert!(!ethernet_kind(kind));
        }
        let snapshot = EthernetSnapshot {
            name: "nic0".into(),
            kind: "veth".into(),
            index: 42,
            mac: "02:00:00:00:00:42".into(),
            mtu: 1500,
            up: false,
            boot: "synthetic-boot".into(),
            captured_unix: 1234,
            addresses: vec![vec![0, 1, 127, 128, 255]],
        };
        let decoded: EthernetSnapshot =
            serde_json::from_value(serde_json::to_value(&snapshot).unwrap()).unwrap();
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn prefix_host_bits_and_families() {
        assert!(parse_prefix("192.0.2.4/24", false).is_ok());
        assert!(parse_prefix("192.0.2.4/24", true).is_err());
        assert!(parse_prefix("2001:db8::/64", true).is_ok());
        for value in [
            "192.0.2.0/033",
            "::ffff:192.0.2.1/128",
            "192.0.2.1",
            "../x",
            "2001:0db8::/64",
        ] {
            assert!(parse_prefix(value, false).is_err(), "{value}");
        }
    }
    #[test]
    fn no_unsupported_kind_succeeds() {
        let value = serde_json::json!({"interfaces":[{"name":"wg0","kind":"bridge","role":"lan","mtu":1420,"up":true,"addresses":[]}],"routes":[],"firewall":{}});
        assert!(
            Network::parse(&value)
                .unwrap()
                .validate(&BTreeSet::new())
                .unwrap_err()
                .to_string()
                .contains("unsupported")
        );
    }
    #[test]
    fn read_only_parent_is_not_managed() {
        let value = serde_json::json!({"interfaces":[{"name":"eth0","kind":"dummy","role":"wan","mtu":1500,"up":true,"addresses":[]}],"routes":[],"firewall":{}});
        assert!(
            Network::parse(&value)
                .unwrap()
                .validate(&BTreeSet::from(["eth0".into()]))
                .is_err()
        );
    }
    #[test]
    fn network_fields_round_trip_without_losing_metadata() {
        let value = serde_json::json!({
            "interfaces":[
                {"name":"trunk0","kind":"dummy","role":"wan","mtu":1500,"up":true,"addresses":["192.0.2.2/24"],"dhcp_relay":{"enabled":false,"servers":[]}},
                {"name":"lan100","kind":"vlan","role":"lan","mtu":1400,"up":false,"addresses":[],"vlan":{"parent":"trunk0","id":100},"dhcp_relay":{"enabled":false,"servers":["198.51.100.10"]}}
            ],
            "routes":[{"destination":"203.0.113.0/24","gateway":"192.0.2.1","interface":"trunk0","table":10000,"metric":10}],
            "firewall":{"policy":"accept","allow_all_icmp":true,"rules":[],"nat":{"masquerade":[]}},
            "kernel":{"namespace":{"net.ipv4.tcp_syncookies":"1"},"host":{}}
        });
        let network = Network::parse(&value).unwrap();
        network.validate(&BTreeSet::new()).unwrap();
        let link = &network.interfaces[0];
        let round_trip: Link = serde_json::from_value(serde_json::to_value(link).unwrap()).unwrap();
        assert_eq!(round_trip, *link);
        assert_eq!(round_trip.role, "lan");
        assert_eq!(round_trip.dhcp_relay.servers[0], "198.51.100.10");
        assert_eq!(network.ordered_links().unwrap()[0].name, "trunk0");
        let route: Route =
            serde_json::from_value(serde_json::to_value(&network.routes[0]).unwrap()).unwrap();
        assert_eq!(route, network.routes[0]);
    }

    #[test]
    fn monitor_rules_are_internal_deterministic_host_routes() {
        let example: Value =
            serde_json::from_str(include_str!("../../../examples/gateway-monitoring.json"))
                .unwrap();
        let mut value = example["config"].clone();
        let network = Network::parse(&value).unwrap();
        assert_eq!(
            network.policy_rules,
            vec![
                Rule {
                    source: "192.0.2.2/32".into(),
                    priority: 10000,
                    table: 10000
                },
                Rule {
                    source: "2001:db8::2/128".into(),
                    priority: 10001,
                    table: 10001
                },
            ]
        );
        value["gateway_monitors"].as_array_mut().unwrap().reverse();
        assert_eq!(
            Network::parse(&value).unwrap().policy_rules,
            network.policy_rules
        );
        let mut duplicate = value["gateway_monitors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|monitor| monitor["mode"] != "dhcp")
            .unwrap()
            .clone();
        duplicate["name"] = serde_json::json!("duplicate");
        value["gateway_monitors"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert_eq!(
            Network::parse(&value).unwrap().policy_rules,
            network.policy_rules
        );
        let duplicate_index = value["gateway_monitors"].as_array().unwrap().len() - 1;
        value["gateway_monitors"][duplicate_index]["routing_table"] = serde_json::json!(10002);
        assert!(Network::parse(&value).is_err());
        value["gateway_monitors"][duplicate_index]["enabled"] = serde_json::json!(false);
        assert_eq!(
            Network::parse(&value).unwrap().policy_rules,
            network.policy_rules
        );
        for monitor in value["gateway_monitors"].as_array_mut().unwrap() {
            monitor["enabled"] = serde_json::json!(false);
        }
        assert!(Network::parse(&value).unwrap().policy_rules.is_empty());
        value["policy_rules"] = serde_json::json!([]);
        assert!(Network::parse(&value).is_err());
    }

    #[test]
    fn private_boot_snapshot_keeps_observed_rule_subset() {
        let value = serde_json::json!({
            "interfaces":[], "routes":[], "firewall":{},
            "_monitor_policy_rules":[{"source":"192.0.2.2/32","priority":10000,"table":10000}]
        });
        let network = Network::parse(&value).unwrap();
        assert_eq!(network.policy_rules.len(), 1);
        assert_eq!(network.policy_rules[0].source, "192.0.2.2/32");
        assert!(serde_json::from_value::<netcontrol_core::Config>(value).is_err());
    }
}
