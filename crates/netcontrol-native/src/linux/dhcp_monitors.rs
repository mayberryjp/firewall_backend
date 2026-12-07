use super::{dhcp_client, session};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use netcontrol_core::{Config, GatewayMode, GatewayMonitor};
use netcontrol_services::{GatewayHealth, GatewayProbe, GatewaySample};
use netlink_packet_route::{
    route::{RouteAttribute, RouteProtocol, RouteScope, RouteType},
    rule::{RuleAction, RuleAttribute},
};
use rtnetlink::{Handle, IpVersion};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

const FIRST_TABLE: u32 = 20000;
const LAST_TABLE: u32 = 20063;
const PROTOCOL: u8 = 244;
const FIRST_PRIORITY: u32 = 9000;
const FIRST_GUARD: u32 = 9100;

fn sample_reason(sample: Option<GatewaySample>) -> &'static str {
    match sample {
        Some(sample)
            if sample.available && sample.observed_at.elapsed() <= Duration::from_secs(5) =>
        {
            match sample.health {
                GatewayHealth::Up | GatewayHealth::Degraded => "healthy",
                GatewayHealth::Down => "monitor_down",
                GatewayHealth::Unknown => "monitor_unavailable",
            }
        }
        _ => "monitor_unavailable",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Path {
    interface: String,
    source: IpAddr,
    prefix: String,
    gateway: String,
    direct: bool,
    destination: String,
    table: u32,
}

fn resolve(
    monitor: &GatewayMonitor,
    table: u32,
    leases: &dhcp_client::State,
    config: &Config,
) -> Result<Option<Path>> {
    if monitor.mode == GatewayMode::Explicit {
        let link = config
            .interfaces
            .iter()
            .find(|link| link.name == monitor.interface)
            .context("monitor interface missing")?;
        let source: IpAddr = monitor.source_address.parse()?;
        let prefix = link
            .addresses
            .iter()
            .find_map(|prefix| {
                prefix
                    .parse::<ipnet::IpNet>()
                    .ok()
                    .filter(|prefix| prefix.addr() == source)
            })
            .context("monitor source prefix missing")?;
        let gateway: IpAddr = monitor.gateway.parse()?;
        ensure!(
            prefix.contains(&gateway)
                || matches!(gateway, IpAddr::V6(ip) if ip.is_unicast_link_local())
                || link.kind == "wireguard",
            "tracked explicit monitor requires a directly reachable next hop"
        );
        return Ok(Some(Path {
            interface: monitor.interface.clone(),
            source,
            prefix: prefix.trunc().to_string(),
            gateway: monitor.gateway.clone(),
            direct: monitor.gateway == monitor.target,
            destination: format!(
                "{}/{}",
                monitor.target,
                if source.is_ipv4() { 32 } else { 128 }
            ),
            table,
        }));
    }
    let Some(lease) = leases.leases.get(&monitor.interface).filter(|lease| {
        lease.valid() && config.dhcp_clients.get(&monitor.interface) == Some(&lease.client)
    }) else {
        return Ok(None);
    };
    let address: ipnet::Ipv4Net = lease.address.parse()?;
    let target: Ipv4Addr = monitor.target.parse()?;
    let mut candidates: Vec<_> = lease
        .routes
        .iter()
        .filter_map(|route| {
            let network: ipnet::Ipv4Net = route.destination.parse().ok()?;
            (route.interface == monitor.interface
                && route.table == 254
                && network.contains(&target))
            .then_some((network.prefix_len(), route.metric, route))
        })
        .collect();
    candidates.sort_by_key(|(prefix, metric, _)| (std::cmp::Reverse(*prefix), *metric));
    let (_, _, selected) = candidates
        .first()
        .context("active DHCP lease has no route to probe target")?;
    ensure!(
        candidates
            .iter()
            .take_while(
                |(prefix, metric, _)| *prefix == candidates[0].0 && *metric == candidates[0].1
            )
            .all(|(_, _, route)| route.gateway == selected.gateway),
        "ambiguous DHCP routes to probe target"
    );
    let gateway = if selected.gateway.is_empty() {
        monitor.target.clone()
    } else {
        selected.gateway.clone()
    };
    let gateway_ip: Ipv4Addr = gateway.parse()?;
    ensure!(
        selected.gateway.is_empty() || address.contains(&gateway_ip),
        "DHCP monitor gateway is not on the leased subnet"
    );
    ensure!(
        netcontrol_core::global_unicast(address.addr().into())
            && netcontrol_core::global_unicast(gateway_ip.into())
            && address.addr() != target
            && address.addr() != gateway_ip,
        "invalid DHCP probe source/gateway"
    );
    Ok(Some(Path {
        interface: monitor.interface.clone(),
        source: address.addr().into(),
        prefix: address.trunc().to_string(),
        gateway,
        direct: selected.gateway.is_empty(),
        destination: format!("{target}/32"),
        table,
    }))
}

fn route_table(message: &netlink_packet_route::route::RouteMessage) -> u32 {
    message
        .attributes
        .iter()
        .find_map(|attribute| {
            if let RouteAttribute::Table(table) = attribute {
                Some(*table)
            } else {
                None
            }
        })
        .unwrap_or(u32::from(message.header.table))
}

async fn clear(handle: &Handle, table: Option<u32>) -> Result<()> {
    for version in [IpVersion::V4, IpVersion::V6] {
        for rule in handle
            .rule()
            .get(version.clone())
            .execute()
            .try_collect::<Vec<_>>()
            .await?
        {
            let tagged = rule
                .attributes
                .contains(&RuleAttribute::Protocol(RouteProtocol::Other(PROTOCOL)));
            let owned = rule.attributes.iter().any(|attribute| matches!(attribute, RuleAttribute::Priority(value) if [FIRST_PRIORITY, FIRST_GUARD].iter().any(|first| (*first..*first + 64).contains(value) && table.is_none_or(|table| table - FIRST_TABLE + first == *value))));
            if tagged && owned {
                handle.rule().del(rule).execute().await?;
            }
        }
        for route in handle
            .route()
            .get(crate::linux::networking::route_query(version))
            .execute()
            .try_collect::<Vec<_>>()
            .await?
        {
            let actual = route_table(&route);
            if route.header.protocol == RouteProtocol::Other(PROTOCOL)
                && (FIRST_TABLE..=LAST_TABLE).contains(&actual)
                && table.is_none_or(|table| actual == table)
            {
                handle.route().del(route).execute().await?;
            }
        }
    }
    Ok(())
}

async fn install(handle: &Handle, path: &Path) -> Result<()> {
    clear(handle, Some(path.table)).await?;
    let version = if path.source.is_ipv4() {
        IpVersion::V4
    } else {
        IpVersion::V6
    };
    let rules = handle
        .rule()
        .get(version.clone())
        .execute()
        .try_collect::<Vec<_>>()
        .await?;
    let priority = path.table - FIRST_TABLE + FIRST_PRIORITY;
    ensure!(
        !rules.iter().any(
            |rule| rule.attributes.contains(&RuleAttribute::Priority(priority))
                || rule.attributes.contains(&RuleAttribute::Priority(
                    path.table - FIRST_TABLE + FIRST_GUARD
                ))
        ),
        "private DHCP monitor priority conflicts with an existing rule"
    );
    let routes = handle
        .route()
        .get(crate::linux::networking::route_query(version))
        .execute()
        .try_collect::<Vec<_>>()
        .await?;
    ensure!(
        !routes.iter().any(|route| route_table(route) == path.table),
        "private DHCP monitor table contains foreign routes"
    );
    let links = super::networking::links(handle).await?;
    let index = links
        .iter()
        .find(|link| super::networking::name(link) == path.interface)
        .context("DHCP monitor interface disappeared")?
        .header
        .index;
    let connected: ipnet::IpNet = path.prefix.parse()?;
    handle
        .route()
        .add(
            rtnetlink::RouteMessageBuilder::<IpAddr>::new()
                .destination_prefix(connected.network(), connected.prefix_len())?
                .output_interface(index)
                .table_id(path.table)
                .protocol(RouteProtocol::Other(PROTOCOL))
                .scope(RouteScope::Link)
                .build(),
        )
        .execute()
        .await?;
    if path.destination != path.prefix {
        let destination: ipnet::IpNet = path.destination.parse()?;
        let message = rtnetlink::RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(destination.network(), destination.prefix_len())?
            .output_interface(index)
            .table_id(path.table)
            .protocol(RouteProtocol::Other(PROTOCOL));
        let message = if path.direct {
            message.scope(RouteScope::Link)
        } else {
            let gateway: IpAddr = path.gateway.parse()?;
            if !connected.contains(&gateway) {
                handle
                    .route()
                    .add(
                        rtnetlink::RouteMessageBuilder::<IpAddr>::new()
                            .destination_prefix(gateway, if gateway.is_ipv4() { 32 } else { 128 })?
                            .output_interface(index)
                            .table_id(path.table)
                            .protocol(RouteProtocol::Other(PROTOCOL))
                            .scope(RouteScope::Link)
                            .build(),
                    )
                    .execute()
                    .await?;
            }
            message.gateway(gateway)?.scope(RouteScope::Universe)
        };
        handle.route().add(message.build()).execute().await?;
    }
    handle
        .route()
        .add(
            rtnetlink::RouteMessageBuilder::<IpAddr>::new()
                .destination_prefix(
                    if path.source.is_ipv4() {
                        Ipv4Addr::UNSPECIFIED.into()
                    } else {
                        std::net::Ipv6Addr::UNSPECIFIED.into()
                    },
                    0,
                )?
                .table_id(path.table)
                .protocol(RouteProtocol::Other(PROTOCOL))
                .priority(u32::MAX)
                .kind(RouteType::Unreachable)
                .build(),
        )
        .execute()
        .await?;
    // Bound Linux sockets can transmit despite terminal lookup errors.
    // gateway::path must also validate the marked FIB before every probe.
    for guard in [true, false] {
        let mut rule = handle
            .rule()
            .add()
            .table_id(if guard { 0 } else { path.table })
            .priority(if guard {
                path.table - FIRST_TABLE + FIRST_GUARD
            } else {
                priority
            })
            .action(if guard {
                RuleAction::Unreachable
            } else {
                RuleAction::ToTable
            });
        if !guard {
            rule = rule.output_interface(path.interface.clone());
        }
        rule.message_mut().header.family = if path.source.is_ipv4() {
            netlink_packet_route::AddressFamily::Inet
        } else {
            netlink_packet_route::AddressFamily::Inet6
        };
        if !guard {
            rule.message_mut().header.src_len = if path.source.is_ipv4() { 32 } else { 128 };
            rule.message_mut()
                .attributes
                .push(RuleAttribute::Source(path.source));
        }
        rule.message_mut()
            .attributes
            .push(RuleAttribute::Protocol(RouteProtocol::Other(PROTOCOL)));
        rule.message_mut().attributes.extend([
            RuleAttribute::FwMark(path.table),
            RuleAttribute::FwMask(u32::MAX),
        ]);
        rule.execute().await?;
    }
    Ok(())
}

fn kernel(namespace: Arc<File>, path: Option<Path>, table: Option<u32>) -> Result<()> {
    session(namespace, move |runtime, handle| {
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                if let Some(path) = path {
                    install(handle, &path).await
                } else {
                    clear(handle, table).await
                }
            })
            .await
            .context("DHCP monitor kernel operation timed out")?
        })
    })
}

struct Entry {
    config: GatewayMonitor,
    table: u32,
    path: Option<Path>,
    probe: Option<GatewayProbe>,
    reason: Option<String>,
    index: Option<u32>,
    require_carrier: bool,
}

impl Entry {
    fn stop(&mut self, namespace: Arc<File>) -> Result<()> {
        if let Some(probe) = &mut self.probe {
            probe.shutdown()?;
        }
        self.probe = None;
        if self.path.is_some() {
            kernel(namespace, None, Some(self.table))?;
            self.path = None;
        }
        Ok(())
    }

    fn reconcile(
        &mut self,
        wanted: Option<Path>,
        namespace: Arc<File>,
        performance_log: netcontrol_core::PerformanceLog,
    ) -> Result<()> {
        let index = if let Some(path) = &wanted {
            let path = path.clone();
            let require_carrier = self.require_carrier;
            Some(session(namespace.clone(), move |runtime, handle| {
                runtime.block_on(async {
                    tokio::time::timeout(Duration::from_secs(5), async {
                        let links = super::networking::links(handle).await?;
                        let link = links
                            .iter()
                            .find(|link| super::networking::name(link) == path.interface)
                            .context("monitor interface disappeared")?;
                        ensure!(
                            link.header
                                .flags
                                .contains(netlink_packet_route::link::LinkFlags::Up),
                            "monitor interface is administratively down"
                        );
                        ensure!(
                            !require_carrier
                                || link
                                    .header
                                    .flags
                                    .contains(netlink_packet_route::link::LinkFlags::LowerUp),
                            "monitor interface has no carrier"
                        );
                        let addresses =
                            super::networking::addresses(handle, link.header.index).await?;
                        ensure!(
                            addresses
                                .iter()
                                .any(|address| super::networking::address_string(address)
                                    .ok()
                                    .flatten()
                                    .and_then(|prefix| prefix.parse::<ipnet::IpNet>().ok())
                                    .is_some_and(|prefix| prefix.addr() == path.source)),
                            "monitor source address missing"
                        );
                        Ok(link.header.index)
                    })
                    .await
                    .context("monitor interface observation timed out")?
                })
            })?)
        } else {
            None
        };
        if self.path == wanted
            && self.index == index
            && (wanted.is_none()
                || self
                    .probe
                    .as_ref()
                    .is_some_and(|probe| probe.snapshot()["state"] == "running"))
        {
            return Ok(());
        }
        self.stop(namespace.clone())?;
        self.index = index;
        self.path = wanted;
        if let Some(path) = &self.path {
            kernel(namespace.clone(), Some(path.clone()), None)?;
            let mut config = serde_json::to_value(&self.config)?;
            config.as_object_mut().unwrap().remove("metadata");
            config["source_address"] = json!(path.source.to_string());
            config["gateway"] = json!(path.gateway);
            config["routing_table"] = json!(path.table);
            self.probe = Some(GatewayProbe::start(&config, namespace, performance_log)?);
        }
        Ok(())
    }

    fn status(&self) -> Value {
        let snapshot = self.probe.as_ref().map(GatewayProbe::snapshot);
        let mut row = snapshot
            .as_ref()
            .and_then(|value| value.get("statistics"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let running = snapshot
            .as_ref()
            .is_some_and(|value| value["state"] == "running");
        row["name"] = json!(self.config.name);
        row["mode"] = json!(self.config.mode);
        row["interface"] = json!(self.config.interface);
        row["resolved_source_address"] = self
            .path
            .as_ref()
            .map(|path| json!(path.source.to_string()))
            .unwrap_or(Value::Null);
        row["resolved_gateway"] = self
            .path
            .as_ref()
            .filter(|path| !path.direct)
            .map(|path| json!(path.gateway))
            .unwrap_or(Value::Null);
        row["resolved_routing_table"] = self
            .path
            .as_ref()
            .map(|path| json!(path.table))
            .unwrap_or(Value::Null);
        row["process_state"] = json!(if running {
            "running"
        } else if self.reason.is_some() {
            "error"
        } else {
            "waiting"
        });
        row["reason"] = self
            .reason
            .as_ref()
            .map(|reason| json!(reason))
            .unwrap_or_else(|| {
                if running {
                    Value::Null
                } else {
                    json!("waiting for DHCP lease")
                }
            });
        if !running || self.reason.is_some() {
            row["health"] = json!("unknown");
            row["sample_status"] = json!(if self.reason.is_some() {
                "unavailable"
            } else {
                "waiting_for_dhcp"
            });
        }
        row
    }
}

pub struct Manager {
    performance_log: netcontrol_core::PerformanceLog,
    namespace: Arc<File>,
    leases: Arc<Mutex<dhcp_client::State>>,
    rows: Arc<Mutex<BTreeMap<String, Value>>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<Result<()>>>,
    ledger: PathBuf,
    route_rows: Arc<Mutex<Vec<Value>>>,
    uplink_rows: Arc<Mutex<Value>>,
}

impl Manager {
    pub fn new(
        namespace: Arc<File>,
        leases: Arc<Mutex<dhcp_client::State>>,
        performance_log: netcontrol_core::PerformanceLog,
        ledger: PathBuf,
    ) -> Self {
        Self {
            performance_log,
            namespace,
            leases,
            rows: Arc::new(Mutex::new(BTreeMap::new())),
            stop: Arc::new(AtomicBool::new(false)),
            join: None,
            ledger,
            route_rows: Arc::new(Mutex::new(Vec::new())),
            uplink_rows: Arc::new(Mutex::new(json!([]))),
        }
    }

    pub fn recover(&self) -> Result<()> {
        super::route_health::recover(self.namespace.clone(), &self.ledger)
    }

    pub fn uplink_status(&self) -> Result<Value> {
        let mut rows = self
            .uplink_rows
            .lock()
            .map_err(|_| anyhow::anyhow!("uplink status poisoned"))?
            .clone();
        if self.join.as_ref().is_some_and(|join| join.is_finished()) {
            for row in rows.as_array_mut().context("uplink rows missing")? {
                row["state"] = json!("error");
                row["error"] = json!("routing coordinator exited");
            }
        }
        Ok(rows)
    }

    pub fn route_status(&self, config: &Config) -> Result<Value> {
        let mut rows = self
            .route_rows
            .lock()
            .map_err(|_| anyhow::anyhow!("route health status poisoned"))?
            .clone();
        let stopped = self.join.as_ref().is_some_and(|join| join.is_finished());
        for route in config
            .routes
            .iter()
            .filter(|route| route.health_monitor.is_some())
        {
            if !route.enabled
                || !rows.iter().any(|row| {
                    row["destination"] == route.destination
                        && row["table"] == route.table
                        && row["metric"] == route.metric
                })
            {
                rows.push(json!({"family":if route.destination.contains(':') {"ipv6"} else {"ipv4"},
                    "destination":route.destination,"table":route.table,"metric":route.metric,
                    "interface":route.interface,"monitor":route.health_monitor,"state":if route.enabled {"suspended"} else {"disabled"},
                    "reason":if route.enabled {"monitor_unavailable"} else {"disabled"},
                    "error":null,"installed_gateway":null,"changed_at":null}));
            }
        }
        if stopped {
            for row in &mut rows {
                if row["state"] != "disabled" {
                    row["state"] = json!("error");
                    row["reason"] = json!("coordinator_unavailable");
                    row["error"] =
                        json!("gateway route coordinator exited; repair gateway monitoring");
                    row["installed_gateway"] = Value::Null;
                }
            }
        }
        Ok(json!(rows))
    }

    pub fn configure(&mut self, value: &Value) -> Result<()> {
        self.shutdown()?;
        kernel(self.namespace.clone(), None, None)?;
        let config: Config = serde_json::from_value(value.clone())?;
        let monitors: Vec<_> = config
            .gateway_monitors
            .iter()
            .filter(|monitor| {
                monitor.enabled
                    && (monitor.mode == GatewayMode::Dhcp
                        || config.routes.iter().any(|route| {
                            route.health_monitor.as_deref() == Some(monitor.name.as_str())
                        }))
            })
            .cloned()
            .collect();
        ensure!(
            monitors.len() <= 64,
            "at most 64 private gateway monitor paths"
        );
        if monitors.is_empty()
            && !config.interfaces.iter().any(|link| {
                link.wireguard
                    .as_ref()
                    .is_some_and(|wg| wg.uplink_interface.is_some())
            })
        {
            return Ok(());
        }
        self.stop = Arc::new(AtomicBool::new(false));
        let stop = self.stop.clone();
        let rows = self.rows.clone();
        let leases = self.leases.clone();
        let namespace = self.namespace.clone();
        let performance_log = self.performance_log.clone();
        let ledger = self.ledger.clone();
        let route_rows = self.route_rows.clone();
        let uplink_rows = self.uplink_rows.clone();
        self.join = Some(
            std::thread::Builder::new()
                .name("nc-dhcp-monitors".into())
                .spawn(move || {
                    let mut entries: Vec<_> = monitors
                        .into_iter()
                        .enumerate()
                        .map(|(index, monitor)| Entry {
                            require_carrier: config.interfaces.iter().any(|link| link.name == monitor.interface
                                && matches!(link.kind.as_str(), "ethernet" | "vlan")),
                            config: monitor,
                            table: FIRST_TABLE + index as u32,
                            path: None,
                            probe: None,
                            reason: None,
                            index: None,
                        })
                        .collect();
                    let network = crate::model::Network::parse(&config.operational_value()?)?;
                    let result = (|| -> Result<()> {
                    let mut reconciliation_error = None;
                    let mut uplink_error = None;
                    while !stop.load(Ordering::Acquire) {
                        let mut state = leases
                            .lock()
                            .map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?;
                        let result = if network.interfaces.iter().any(|link| super::wireguard_uplink::uplink(link).is_some()) {
                        let mut desired = network.clone();
                        dhcp_client::effective(&mut desired, &state)?;
                        session(namespace.clone(), move |runtime, handle| {
                            runtime.block_on(async {
                                tokio::time::timeout(Duration::from_secs(5), super::wireguard_uplink::reconcile(handle, &desired))
                                    .await.context("WireGuard uplink reconciliation timed out")?
                            })
                        })
                        } else { Ok(json!([])) };
                        let status = match result {
                            Ok(rows) => {
                                if uplink_error.take().is_some() { tracing::info!("WireGuard uplink reconciliation recovered"); }
                                rows
                            },
                            Err(error) => {
                                let error = format!("{error:#}");
                                if uplink_error.as_ref() != Some(&error) {
                                    tracing::error!(%error, "WireGuard uplink reconciliation failed");
                                }
                                uplink_error = Some(error.clone());
                                super::wireguard_uplink::unavailable(&network, &error)
                            }
                        };
                        *uplink_rows.lock().map_err(|_| anyhow::anyhow!("uplink status poisoned"))? = status;
                        for entry in &mut entries {
                            let result = resolve(&entry.config, entry.table, &state, &config)
                                .and_then(|path| {
                                    entry.reconcile(
                                        path,
                                        namespace.clone(),
                                        performance_log.clone(),
                                    )
                                });
                            entry.reason = if let Err(error) = result {
                                let cleanup = entry.stop(namespace.clone());
                                Some(format!(
                                    "{error:#}{}",
                                    cleanup
                                        .err()
                                        .map(|error| format!("; cleanup: {error:#}"))
                                        .unwrap_or_default()
                                ))
                            } else {
                                None
                            };
                            rows.lock()
                                .map_err(|_| anyhow::anyhow!("monitor status poisoned"))?
                                .insert(entry.config.name.clone(), entry.status());
                        }
                        let candidates = network.tracked_routes.iter().map(|tracked| {
                            let monitor = config.gateway_monitors.iter().find(|monitor| monitor.name == tracked.monitor)
                                .context("tracked monitor missing")?.clone();
                            let entry = entries.iter().find(|entry| entry.config.name == tracked.monitor);
                            let mut candidate = super::route_health::Candidate {
                                tracked: tracked.clone(), monitor, route: None, reason: "monitor_unavailable", error: None,
                            };
                            let Some(entry) = entry else { return Ok(candidate); };
                            if let Some(error) = &entry.reason {
                                candidate.error = Some(error.clone());
                                return Ok(candidate);
                            }
                            let Some(path) = &entry.path else {
                                candidate.reason = "waiting_for_dhcp";
                                return Ok(candidate);
                            };
                            let sample = entry.probe.as_ref().map(GatewayProbe::sample).transpose()?.flatten();
                            candidate.reason = sample_reason(sample);
                            if candidate.reason == "healthy" {
                                        let route = if config.dhcp_clients.contains_key(&tracked.route.interface)
                                            && path.source.is_ipv4() {
                                            match dhcp_client::lease_routes(&tracked.route.interface, std::slice::from_ref(&tracked.route),
                                                state.leases.get(&tracked.route.interface).filter(|lease| lease.valid())) {
                                                Ok(routes) => routes.into_iter().next(),
                                                Err(error) => {
                                                    candidate.reason = "monitor_unavailable";
                                                    candidate.error = Some(format!("{error:#}"));
                                                    return Ok(candidate);
                                                }
                                            }
                                        } else {Some(tracked.route.clone())};
                                        if let Some(route) = route {
                                            if (!route.gateway.is_empty() && route.gateway != path.gateway)
                                                || (route.gateway.is_empty() && !path.direct) {
                                                candidate.error = Some("resolved route and monitor next hops differ".into());
                                                candidate.reason = "monitor_unavailable";
                                            } else {
                                                candidate.reason = "healthy";
                                                candidate.route = Some(route);
                                            }
                                        } else {candidate.reason = "waiting_for_dhcp";}
                            }
                            Ok(candidate)
                        }).collect::<Result<Vec<_>>>()?;
                        let mut output = route_rows.lock().map_err(|_| anyhow::anyhow!("route health status poisoned"))?;
                        if let Err(error) = super::route_health::update(namespace.clone(), &ledger,
                            &mut state.health_routes, candidates, &mut output) {
                            let error = format!("{error:#}");
                            if reconciliation_error.as_ref() != Some(&error) {
                                tracing::error!(%error, "tracked route reconciliation failed; retrying");
                            }
                            reconciliation_error = Some(error);
                        } else if reconciliation_error.take().is_some() {
                            tracing::info!("tracked route reconciliation recovered");
                        }
                        drop(output);
                        drop(state);
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Ok(())
                    })();
                    let mut errors = result.err().map(|error| format!("{error:#}")).into_iter().collect::<Vec<_>>();
                    for entry in &mut entries {
                        if let Err(error) = entry.stop(namespace.clone()) {
                            errors.push(format!("stop monitor {}: {error:#}", entry.config.name));
                        }
                    }
                    let mut state = leases.lock().map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?;
                    if let Err(error) = super::route_health::clear(namespace, &ledger, &mut state.health_routes) {
                        errors.push(format!("clear tracked routes: {error:#}"));
                    }
                    ensure!(errors.is_empty(), "gateway route coordinator: {}", errors.join("; "));
                    Ok(())
                })?,
        );
        Ok(())
    }

    pub fn merge(&self, value: &mut Value) -> Result<()> {
        let rows = self
            .rows
            .lock()
            .map_err(|_| anyhow::anyhow!("monitor status poisoned"))?;
        for row in value.as_array_mut().context("monitor rows missing")? {
            if let Some(dynamic) = row["name"].as_str().and_then(|name| rows.get(name)) {
                for (key, value) in dynamic.as_object().unwrap() {
                    row[key] = value.clone();
                }
            }
        }
        Ok(())
    }

    pub fn try_merge(&self, value: &mut Value) -> Result<()> {
        let output = value.as_array_mut().context("monitor rows missing")?;
        match self.rows.try_lock() {
            Ok(rows) => {
                for row in output {
                    if let Some(dynamic) = row["name"].as_str().and_then(|name| rows.get(name)) {
                        for (key, value) in dynamic.as_object().unwrap() {
                            row[key] = value.clone();
                        }
                    }
                }
            }
            Err(error) => {
                for row in output {
                    if row["mode"] == "dhcp" && row["process_state"] != "disabled" {
                        row["process_state"] = json!("unavailable");
                        row["sample_status"] = json!("unavailable");
                        row["health"] = json!("unknown");
                        row["retrying"] = json!(true);
                        row["error"] = json!(format!(
                            "cached DHCP gateway monitor status unavailable: {error}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn shutdown(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = &self.join {
            let deadline = Instant::now() + Duration::from_secs(80);
            while !join.is_finished() {
                ensure!(
                    Instant::now() < deadline,
                    "DHCP monitor shutdown timed out; ownership retained"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            self.join
                .take()
                .unwrap()
                .join()
                .map_err(|_| anyhow::anyhow!("DHCP monitor supervisor panicked"))??;
        }
        self.rows
            .lock()
            .map_err(|_| anyhow::anyhow!("monitor status poisoned"))?
            .clear();
        self.route_rows
            .lock()
            .map_err(|_| anyhow::anyhow!("route health status poisoned"))?
            .clear();
        *self
            .uplink_rows
            .lock()
            .map_err(|_| anyhow::anyhow!("uplink status poisoned"))? = json!([]);
        Ok(())
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        let _ = self.shutdown();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_health_requires_fresh_available_held_health() {
        let now = Instant::now();
        let sample = |health, available, age| {
            Some(GatewaySample {
                health,
                available,
                observed_at: now - age,
            })
        };
        assert_eq!(sample_reason(None), "monitor_unavailable");
        for health in [GatewayHealth::Up, GatewayHealth::Degraded] {
            assert_eq!(
                sample_reason(sample(health, true, Duration::ZERO)),
                "healthy"
            );
            assert_eq!(
                sample_reason(sample(health, false, Duration::ZERO)),
                "monitor_unavailable"
            );
            assert_eq!(
                sample_reason(sample(health, true, Duration::from_secs(6))),
                "monitor_unavailable"
            );
        }

        assert_eq!(
            sample_reason(sample(GatewayHealth::Down, true, Duration::ZERO)),
            "monitor_down"
        );
        assert_eq!(
            sample_reason(sample(GatewayHealth::Unknown, true, Duration::ZERO)),
            "monitor_unavailable"
        );
    }

    #[test]
    #[ignore = "requires NETCONTROL_INTEGRATION=1 and isolated Linux namespace/net_admin/raw privileges"]
    fn route_health_withdraws_and_fails_back_without_losing_recovery_probes() -> Result<()> {
        use std::{net::UdpSocket, os::fd::AsRawFd};
        ensure!(
            std::env::var("NETCONTROL_INTEGRATION").as_deref() == Ok("1"),
            "integration opt-in required"
        );
        fn namespace() -> Result<Arc<File>> {
            std::thread::spawn(|| {
                ensure!(
                    unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0,
                    "unshare: {}",
                    std::io::Error::last_os_error()
                );
                Ok(Arc::new(File::open("/proc/thread-self/ns/net")?))
            })
            .join()
            .unwrap()
        }
        let local = namespace()?;
        let remote = namespace()?;
        let target = remote.clone();
        session(local.clone(), move |runtime, handle| {
            runtime.block_on(async {
                for (inside, outside, address) in [
                    ("primary", "peer0", "192.0.2.2"),
                    ("backup", "peer1", "198.51.100.2"),
                ] {
                    handle
                        .link()
                        .add(rtnetlink::LinkVeth::new(inside, outside).build())
                        .execute()
                        .await?;
                    let links = super::super::networking::links(handle).await?;
                    let peer = links
                        .iter()
                        .find(|link| super::super::networking::name(link) == outside)
                        .unwrap();
                    handle
                        .link()
                        .set(
                            rtnetlink::LinkUnspec::new_with_index(peer.header.index)
                                .setns_by_fd(target.as_raw_fd())
                                .build(),
                        )
                        .execute()
                        .await?;
                    let interface = links
                        .iter()
                        .find(|link| super::super::networking::name(link) == inside)
                        .unwrap();
                    handle
                        .link()
                        .set(
                            rtnetlink::LinkUnspec::new_with_index(interface.header.index)
                                .up()
                                .build(),
                        )
                        .execute()
                        .await?;
                    handle
                        .address()
                        .add(interface.header.index, address.parse()?, 24)
                        .execute()
                        .await?;
                    if inside == "primary" {
                        handle
                            .address()
                            .add(interface.header.index, "2001:db8::2".parse()?, 64)
                            .execute()
                            .await?;
                    }
                }
                let backup = super::super::networking::links(handle)
                    .await?
                    .into_iter()
                    .find(|link| super::super::networking::name(link) == "backup")
                    .unwrap()
                    .header
                    .index;
                handle
                    .route()
                    .add(
                        rtnetlink::RouteMessageBuilder::<Ipv4Addr>::new()
                            .destination_prefix("203.0.113.1".parse()?, 32)
                            .gateway("198.51.100.1".parse()?)
                            .output_interface(backup)
                            .priority(100)
                            .build(),
                    )
                    .execute()
                    .await?;
                Ok(())
            })
        })?;
        session(remote.clone(), |runtime, handle| {
            runtime.block_on(async {
                handle
                    .link()
                    .add(rtnetlink::LinkDummy::new("service0").build())
                    .execute()
                    .await?;
                for (name, address, prefix) in [
                    ("peer0", "192.0.2.1", 24),
                    ("peer1", "198.51.100.1", 24),
                    ("service0", "203.0.113.1", 32),
                ] {
                    let link = super::super::networking::links(handle)
                        .await?
                        .into_iter()
                        .find(|link| super::super::networking::name(link) == name)
                        .unwrap();
                    handle
                        .link()
                        .set(
                            rtnetlink::LinkUnspec::new_with_index(link.header.index)
                                .up()
                                .build(),
                        )
                        .execute()
                        .await?;
                    handle
                        .address()
                        .add(link.header.index, address.parse()?, prefix)
                        .execute()
                        .await?;
                    if name != "peer1" {
                        handle
                            .address()
                            .add(
                                link.header.index,
                                if name == "peer0" {
                                    "2001:db8::1"
                                } else {
                                    "2001:db8:3::1"
                                }
                                .parse()?,
                                if name == "peer0" { 64 } else { 128 },
                            )
                            .execute()
                            .await?;
                    }
                }
                Ok(())
            })
        })?;
        let socket = session(remote.clone(), |_, _| Ok(UdpSocket::bind("203.0.113.1:0")?))?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let destination = socket.local_addr()?;
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let echo = std::thread::spawn(move || -> Result<()> {
            let mut buffer = [0; 128];
            while !stop.load(Ordering::Acquire) {
                match socket.recv_from(&mut buffer) {
                    Ok((_, from)) => {
                        socket.send_to(from.ip().to_string().as_bytes(), from)?;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        });
        let mut config: Config = serde_json::from_value(json!({
            "ipv6_enabled":true,
            "interfaces":[
                {"name":"primary","kind":"ethernet","role":"wan","up":true,"mtu":1500,"addresses":["192.0.2.2/24","2001:db8::2/64"]},
                {"name":"backup","kind":"ethernet","role":"wan","up":true,"mtu":1500,"addresses":["198.51.100.2/24"]}],
            "routes":[{"destination":"203.0.113.1/32","gateway":"192.0.2.1","interface":"primary","table":254,"metric":10,"health_monitor":"primary-health"},
                {"destination":"2001:db8:3::1/128","gateway":"2001:db8::1","interface":"primary","table":254,"metric":10,"health_monitor":"primary-health-v6"}],
            "gateway_monitors":[{"name":"primary-health","enabled":true,"interface":"primary",
                "source_address":"192.0.2.2","gateway":"192.0.2.1","target":"203.0.113.1","routing_table":254,
                "probe_interval_ms":100,"loss_timeout_ms":100,"window_ms":1000,"failure_hold_ms":100,"recovery_hold_ms":100},
                {"name":"primary-health-v6","enabled":true,"interface":"primary",
                "source_address":"2001:db8::2","gateway":"2001:db8::1","target":"2001:db8:3::1","routing_table":254,
                "probe_interval_ms":100,"loss_timeout_ms":100,"window_ms":1000,"failure_hold_ms":100,"recovery_hold_ms":100}]
        }))?;
        config.normalize();
        config.validate()?;
        let directory = tempfile::tempdir()?;
        let shared = Arc::new(Mutex::new(dhcp_client::State::default()));
        let mut manager = Manager::new(
            local.clone(),
            shared.clone(),
            netcontrol_core::PerformanceLog::open(&directory.path().join("performance"))?,
            directory.path().join("route-health.json"),
        );
        let outcome = (|| -> Result<()> {
            manager.configure(&config.operational_value()?)?;
            let wait = |expected: &str| -> Result<()> {
                let until = Instant::now() + Duration::from_secs(20);
                loop {
                    let rows = manager.route_status(&config)?;
                    if rows
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|row| row["state"] == expected)
                    {
                        return Ok(());
                    }
                    ensure!(Instant::now() < until, "expected {expected}: {rows}");
                    std::thread::sleep(Duration::from_millis(25));
                }
            };
            let data_path = || -> Result<String> {
                session(local.clone(), move |_, _| {
                    let client = UdpSocket::bind("0.0.0.0:0")?;
                    client.set_read_timeout(Some(Duration::from_secs(2)))?;
                    client.send_to(b"route-health", destination)?;
                    let mut data = [0; 128];
                    let (size, _) = client.recv_from(&mut data)?;
                    Ok(std::str::from_utf8(&data[..size])?.into())
                })
            };
            wait("installed")?;
            assert_eq!(data_path()?, "192.0.2.2");
            let mut network = crate::model::Network::parse(&config.operational_value()?)?;
            assert!(network.routes.is_empty());
            dhcp_client::effective(&mut network, &shared.lock().unwrap())?;
            assert_eq!(network.routes.len(), 2);
            session(remote.clone(), |runtime, handle| {
                runtime.block_on(async {
                    let peer = super::super::networking::links(handle)
                        .await?
                        .into_iter()
                        .find(|link| super::super::networking::name(link) == "peer0")
                        .unwrap();
                    for address in
                        super::super::networking::addresses(handle, peer.header.index).await?
                    {
                        handle.address().del(address).execute().await?;
                    }
                    Ok(())
                })
            })?;
            wait("suspended")?;
            assert_eq!(data_path()?, "198.51.100.2");
            let mut network = crate::model::Network::parse(&config.operational_value()?)?;
            dhcp_client::effective(&mut network, &shared.lock().unwrap())?;
            assert!(network.routes.is_empty());
            session(remote.clone(), |runtime, handle| {
                runtime.block_on(async {
                    let peer = super::super::networking::links(handle)
                        .await?
                        .into_iter()
                        .find(|link| super::super::networking::name(link) == "peer0")
                        .unwrap();
                    handle
                        .address()
                        .add(peer.header.index, "192.0.2.1".parse()?, 24)
                        .execute()
                        .await?;
                    handle
                        .address()
                        .add(peer.header.index, "2001:db8::1".parse()?, 64)
                        .execute()
                        .await?;
                    Ok(())
                })
            })?;
            wait("installed")?;
            assert_eq!(data_path()?, "192.0.2.2");
            // The pre-send FIB check must reject an empty private table.
            let guard = shared.lock().unwrap();
            session(local.clone(), move |runtime, handle| {
                runtime.block_on(async {
                    for version in [IpVersion::V4, IpVersion::V6] {
                        let routes = handle
                            .route()
                            .get(super::super::networking::route_query(version))
                            .execute()
                            .try_collect::<Vec<_>>()
                            .await?;
                        for route in routes {
                            if (FIRST_TABLE..=LAST_TABLE).contains(&route_table(&route)) {
                                handle.route().del(route).execute().await?;
                            }
                        }
                    }
                    let remaining = handle
                        .route()
                        .get(super::super::networking::route_query(IpVersion::V4))
                        .execute()
                        .try_collect::<Vec<_>>()
                        .await?;
                    ensure!(
                        !remaining
                            .iter()
                            .any(|route| route_table(route) == FIRST_TABLE),
                        "private table was not emptied: {remaining:?}"
                    );
                    let mut lookup = super::super::networking::route_query(IpVersion::V4);
                    lookup.header.destination_prefix_length = 32;
                    lookup.header.source_prefix_length = 32;
                    lookup.header.flags =
                        netlink_packet_route::route::RouteFlags::from_bits_retain(0x3000);
                    let primary = super::super::networking::links(handle)
                        .await?
                        .into_iter()
                        .find(|link| super::super::networking::name(link) == "primary")
                        .context("primary link missing")?;
                    lookup.attributes.extend([
                        RouteAttribute::Destination(
                            netlink_packet_route::route::RouteAddress::Inet("203.0.113.1".parse()?),
                        ),
                        RouteAttribute::Source(netlink_packet_route::route::RouteAddress::Inet(
                            "192.0.2.2".parse()?,
                        )),
                        RouteAttribute::Mark(FIRST_TABLE),
                        RouteAttribute::Oif(primary.header.index),
                    ]);
                    let lookup = handle
                        .route()
                        .get(lookup)
                        .execute()
                        .try_collect::<Vec<_>>()
                        .await;
                    ensure!(
                        lookup.is_err(),
                        "marked lookup escaped terminal rule: {lookup:?}"
                    );
                    Ok(())
                })
            })?;
            drop(guard);
            wait("suspended")?;
            assert_eq!(data_path()?, "198.51.100.2");
            wait("installed")?;
            assert_eq!(data_path()?, "192.0.2.2");
            Ok(())
        })();
        let shutdown = manager.shutdown();
        stopping.store(true, Ordering::Release);
        let echoed = echo.join().unwrap();
        outcome?;
        shutdown?;
        echoed?;
        assert!(shared.lock().unwrap().health_routes.is_empty());
        assert!(!directory.path().join("route-health.json").exists());
        Ok(())
    }
    #[test]
    fn cached_snapshot_merge_reports_contention_and_recovers() -> Result<()> {
        let log_directory = tempfile::tempdir()?;
        let manager = Manager::new(
            Arc::new(File::open(".")?),
            Arc::new(Mutex::new(dhcp_client::State::default())),
            netcontrol_core::PerformanceLog::open(&log_directory.path().join("performance"))?,
            log_directory.path().join("route-health.json"),
        );
        let baseline = json!([
            {"name":"first","mode":"dhcp","process_state":"waiting"},
            {"name":"static","mode":"explicit","process_state":"running","health":"up"},
            {"name":"disabled","mode":"dhcp","process_state":"disabled"}
        ]);
        let mut rows = manager.rows.lock().unwrap();
        rows.insert(
            "first".into(),
            json!({"name":"first","process_state":"error","sample_status":"unavailable",
                "health":"unknown","reason":"synthetic gateway failure"}),
        );
        let _leases = manager.leases.lock().unwrap();
        let mut unavailable = baseline.clone();
        manager.try_merge(&mut unavailable)?;
        assert_eq!(unavailable[0]["process_state"], "unavailable");
        assert_eq!(unavailable[0]["retrying"], true);
        assert!(
            unavailable[0]["error"]
                .as_str()
                .unwrap()
                .contains("cached DHCP gateway monitor status unavailable")
        );
        assert_eq!(unavailable[1], baseline[1]);
        assert_eq!(unavailable[2], baseline[2]);
        drop(rows);

        let mut failed = baseline.clone();
        manager.try_merge(&mut failed)?;
        assert_eq!(failed[0]["process_state"], "error");
        assert_eq!(failed[0]["reason"], "synthetic gateway failure");
        assert_eq!(failed[1], baseline[1]);
        assert_eq!(failed[2], baseline[2]);

        manager.rows.lock().unwrap().insert(
            "first".into(),
            json!({"name":"first","process_state":"running","sample_status":"current",
                "health":"up","reason":null}),
        );
        let mut recovered = baseline;
        manager.try_merge(&mut recovered)?;
        assert_eq!(recovered[0]["process_state"], "running");
        assert_eq!(recovered[0]["health"], "up");
        assert!(recovered[0].get("error").is_none());
        Ok(())
    }

    fn configuration() -> Config {
        let mut config: Config = serde_json::from_value(json!({"interfaces":[
            {"name":"wan0","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]},
            {"name":"wan1","kind":"ethernet","role":"wan","mtu":1500,"up":true,"addresses":[]}],
            "dhcp_clients":{"wan0":{},"wan1":{}},
            "gateway_monitors":[{"name":"first","enabled":true,"mode":"dhcp","interface":"wan0","target":"1.1.1.1"},
                {"name":"second","enabled":true,"mode":"dhcp","interface":"wan1","target":"1.1.1.1"},
                {"name":"third","enabled":true,"mode":"dhcp","interface":"wan0","target":"1.0.0.1"},
                {"name":"fourth","enabled":true,"mode":"dhcp","interface":"wan0","target":"1.1.1.1"}]})).unwrap();
        config.normalize();
        config
    }

    fn lease(config: &Config, interface: &str, address: &str, gateway: &str) -> dhcp_client::Lease {
        let prefix: ipnet::Ipv4Net = address.parse().unwrap();
        dhcp_client::Lease {
            client: config.dhcp_clients[interface].clone(),
            address: address.into(),
            server: gateway.parse().unwrap(),
            acquired_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            lifetime: 3600,
            renewal: 1800,
            rebinding: 3150,
            routes: vec![
                crate::model::Route {
                    destination: prefix.trunc().to_string(),
                    gateway: String::new(),
                    interface: interface.into(),
                    table: 254,
                    metric: 100,
                },
                crate::model::Route {
                    destination: "0.0.0.0/0".into(),
                    gateway: gateway.into(),
                    interface: interface.into(),
                    table: 254,
                    metric: 100,
                },
            ],
            dns: vec![],
            domain: String::new(),
            mtu: None,
        }
    }

    #[test]
    fn tracked_dhcp_routes_require_coordinator_installation() -> Result<()> {
        let mut value = serde_json::to_value(configuration())?;
        value["routes"] = json!([{"destination":"203.0.113.0/24","gateway":"dhcp",
            "interface":"wan0","table":254,"metric":10,"health_monitor":"first"}]);
        let mut config: Config = serde_json::from_value(value)?;
        config.normalize();
        config.validate()?;
        let network = crate::model::Network::parse(&config.operational_value()?)?;
        assert!(network.routes.is_empty());
        let mut state = dhcp_client::State::default();
        state.leases.insert(
            "wan0".into(),
            lease(&config, "wan0", "198.51.100.2/24", "198.51.100.1"),
        );
        let mut suspended = network.clone();
        dhcp_client::effective(&mut suspended, &state)?;
        assert!(suspended.routes.is_empty());
        let tracked = network.tracked_routes[0].clone();
        let route = dhcp_client::lease_routes(
            "wan0",
            std::slice::from_ref(&tracked.route),
            state.leases.get("wan0"),
        )?
        .remove(0);
        state
            .health_routes
            .push(super::super::route_health::Installed {
                tracked,
                monitor: config.gateway_monitors[0].clone(),
                route,
            });
        let mut installed = network;
        dhcp_client::effective(&mut installed, &state)?;
        assert_eq!(installed.routes.len(), 1);
        assert_eq!(installed.routes[0].gateway, "198.51.100.1");
        Ok(())
    }

    #[test]
    fn dhcp_gateway_resolution_is_selected_lease_only_and_renewal_stable() {
        let config = configuration();
        config.validate().unwrap();
        let mut state = dhcp_client::State::default();
        let monitor = &config.gateway_monitors[0];
        state.leases.insert(
            "wan1".into(),
            lease(&config, "wan1", "192.0.2.2/24", "192.0.2.1"),
        );
        assert_eq!(
            resolve(monitor, FIRST_TABLE, &state, &config).unwrap(),
            None
        );
        state.leases.insert(
            "wan0".into(),
            lease(&config, "wan0", "198.51.100.2/24", "198.51.100.1"),
        );
        let first = resolve(monitor, FIRST_TABLE, &state, &config)
            .unwrap()
            .unwrap();
        let current = state.leases.get_mut("wan0").unwrap();
        current.acquired_at += 1;
        current.lifetime *= 2;
        current.dns.push("9.9.9.9".parse().unwrap());
        assert_eq!(
            resolve(monitor, FIRST_TABLE, &state, &config).unwrap(),
            Some(first.clone())
        );
        state.leases.get_mut("wan0").unwrap().routes[1].gateway = "198.51.100.3".into();
        assert_ne!(
            resolve(monitor, FIRST_TABLE, &state, &config).unwrap(),
            Some(first)
        );
        state
            .leases
            .get_mut("wan0")
            .unwrap()
            .routes
            .retain(|route| route.gateway.is_empty());
        assert!(resolve(monitor, FIRST_TABLE, &state, &config).is_err());
        state.leases.get_mut("wan0").unwrap().acquired_at = 0;
        assert_eq!(
            resolve(monitor, FIRST_TABLE, &state, &config).unwrap(),
            None
        );
    }

    #[test]
    fn dhcp_gateway_resolution_prefers_specific_routes_and_rejects_conflicts() {
        let config = configuration();
        let mut state = dhcp_client::State::default();
        let mut current = lease(&config, "wan0", "198.51.100.2/24", "198.51.100.1");
        current.routes.push(crate::model::Route {
            destination: "1.1.1.0/24".into(),
            gateway: "198.51.100.3".into(),
            interface: "wan0".into(),
            table: 254,
            metric: 200,
        });
        state.leases.insert("wan0".into(), current);
        assert_eq!(
            resolve(&config.gateway_monitors[0], FIRST_TABLE, &state, &config)
                .unwrap()
                .unwrap()
                .gateway,
            "198.51.100.3"
        );
        let mut conflicting = state.leases["wan0"].routes[2].clone();
        conflicting.gateway = "198.51.100.4".into();
        state
            .leases
            .get_mut("wan0")
            .unwrap()
            .routes
            .push(conflicting);
        assert!(resolve(&config.gateway_monitors[0], FIRST_TABLE, &state, &config).is_err());
    }

    #[test]
    fn dhcp_gateway_monitor_uses_learned_default_when_installation_is_disabled() {
        let mut config = configuration();
        config
            .dhcp_clients
            .get_mut("wan0")
            .unwrap()
            .use_default_route = false;
        let current = lease(&config, "wan0", "198.51.100.2/24", "198.51.100.1");
        assert!(
            !current
                .installed_routes()
                .any(|route| route.destination == "0.0.0.0/0")
        );
        let mut state = dhcp_client::State::default();
        state.leases.insert("wan0".into(), current);
        let path = resolve(&config.gateway_monitors[0], FIRST_TABLE, &state, &config)
            .unwrap()
            .unwrap();
        assert_eq!(path.gateway, "198.51.100.1");
        assert_eq!(path.table, FIRST_TABLE);
    }

    #[test]
    #[ignore = "requires NETCONTROL_INTEGRATION=1 and isolated Linux namespace/net_admin/raw privileges"]
    fn dhcp_gateway_workers_follow_leases_without_cross_wan_fallback() -> Result<()> {
        ensure!(
            std::env::var("NETCONTROL_INTEGRATION").as_deref() == Ok("1"),
            "integration opt-in required"
        );
        let namespace = std::thread::spawn(|| -> Result<Arc<File>> {
            ensure!(
                unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0,
                "unshare: {}",
                std::io::Error::last_os_error()
            );
            Ok(Arc::new(File::open("/proc/thread-self/ns/net")?))
        })
        .join()
        .unwrap()?;
        session(namespace.clone(), |runtime, handle| {
            runtime.block_on(async {
                for (interface, address) in [("wan0", "198.51.100.2"), ("wan1", "192.0.2.2")] {
                    handle
                        .link()
                        .add(rtnetlink::LinkDummy::new(interface).build())
                        .execute()
                        .await?;
                    let link = super::super::networking::links(handle)
                        .await?
                        .into_iter()
                        .find(|link| super::super::networking::name(link) == interface)
                        .unwrap();
                    handle
                        .link()
                        .set(
                            rtnetlink::LinkUnspec::new_with_index(link.header.index)
                                .up()
                                .build(),
                        )
                        .execute()
                        .await?;
                    handle
                        .address()
                        .add(link.header.index, address.parse()?, 24)
                        .execute()
                        .await?;
                }
                let other = super::super::networking::links(handle)
                    .await?
                    .into_iter()
                    .find(|link| super::super::networking::name(link) == "wan1")
                    .unwrap()
                    .header
                    .index;
                handle
                    .route()
                    .add(
                        rtnetlink::RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                            .gateway("192.0.2.1".parse()?)
                            .output_interface(other)
                            .table_id(254)
                            .build(),
                    )
                    .execute()
                    .await?;
                Ok(())
            })
        })?;
        let config = configuration();
        let leases = Arc::new(Mutex::new(dhcp_client::State::default()));
        let log_directory = tempfile::tempdir()?;
        let performance_log =
            netcontrol_core::PerformanceLog::open(&log_directory.path().join("performance"))?;
        let mut manager = Manager::new(
            namespace.clone(),
            leases.clone(),
            performance_log.clone(),
            log_directory.path().join("route-health.json"),
        );
        manager.configure(&config.operational_value()?)?;
        fn wait(manager: &Manager, name: &str, state: &str) -> Value {
            let until = Instant::now() + Duration::from_secs(15);
            loop {
                let rows = manager.rows.lock().unwrap();
                let row = rows.get(name).cloned().unwrap_or(Value::Null);
                drop(rows);
                if row["process_state"] == state
                    && (state != "running" || row["started_at"].is_string())
                {
                    return row;
                }
                assert!(Instant::now() < until, "expected {name} {state}: {row}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        assert_eq!(wait(&manager, "first", "waiting")["health"], "unknown");
        leases.lock().unwrap().leases.insert(
            "wan1".into(),
            lease(&config, "wan1", "192.0.2.2/24", "192.0.2.1"),
        );
        wait(&manager, "second", "running");
        assert_eq!(
            wait(&manager, "first", "waiting")["resolved_source_address"],
            Value::Null
        );
        leases.lock().unwrap().leases.insert(
            "wan0".into(),
            lease(&config, "wan0", "198.51.100.2/24", "198.51.100.1"),
        );
        let running = wait(&manager, "first", "running");
        wait(&manager, "third", "running");
        wait(&manager, "fourth", "running");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let page = performance_log.read(&netcontrol_core::LogQuery::parse("")?)?;
            let found = page["entries"].as_array().unwrap().iter().any(|entry| {
                let message: Value =
                    serde_json::from_str(entry["message"].as_str().unwrap()).unwrap();
                message["event"] == "gateway_probe_loss"
                    && message["details"]["name"] == "first"
                    && message["details"]["newly_lost"]
                        .as_u64()
                        .is_some_and(|count| count > 0)
                    && message["details"]["mode"] == "dhcp"
            });
            if found {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "live DHCP gateway probe loss was not durably logged"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        leases
            .lock()
            .unwrap()
            .leases
            .get_mut("wan0")
            .unwrap()
            .acquired_at += 1;
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            wait(&manager, "first", "running")["started_at"],
            running["started_at"]
        );
        leases
            .lock()
            .unwrap()
            .leases
            .get_mut("wan0")
            .unwrap()
            .routes[1]
            .gateway = "198.51.100.3".into();
        let until = Instant::now() + Duration::from_secs(15);
        while wait(&manager, "first", "running")["resolved_gateway"] != "198.51.100.3" {
            ensure!(Instant::now() < until, "gateway change not followed");
            std::thread::sleep(Duration::from_millis(20));
        }
        leases
            .lock()
            .unwrap()
            .leases
            .get_mut("wan0")
            .unwrap()
            .routes
            .retain(|route| route.gateway.is_empty());
        assert_eq!(wait(&manager, "first", "error")["health"], "unknown");
        assert_eq!(
            wait(&manager, "second", "running")["resolved_source_address"],
            "192.0.2.2"
        );
        leases
            .lock()
            .unwrap()
            .leases
            .get_mut("wan0")
            .unwrap()
            .acquired_at = 0;
        assert_eq!(wait(&manager, "first", "waiting")["health"], "unknown");
        session(namespace.clone(), |runtime, handle| {
            runtime.block_on(async {
                let index = super::super::networking::links(handle)
                    .await?
                    .into_iter()
                    .find(|link| super::super::networking::name(link) == "wan0")
                    .unwrap()
                    .header
                    .index;
                handle
                    .address()
                    .add(index, "198.51.100.4".parse()?, 24)
                    .execute()
                    .await?;
                Ok(())
            })
        })?;
        leases.lock().unwrap().leases.insert(
            "wan0".into(),
            lease(&config, "wan0", "198.51.100.4/24", "198.51.100.1"),
        );
        assert_eq!(
            wait(&manager, "first", "running")["resolved_source_address"],
            "198.51.100.4"
        );
        manager.shutdown()?;
        let stale = resolve(
            &config.gateway_monitors[0],
            LAST_TABLE,
            &leases.lock().unwrap(),
            &config,
        )?
        .unwrap();
        kernel(namespace.clone(), Some(stale), None)?;
        manager.configure(&config.operational_value()?)?;
        wait(&manager, "first", "running");
        manager.configure(&Config::empty().operational_value()?)?;
        session(namespace, |runtime, handle| {
            runtime.block_on(async {
                assert!(
                    handle
                        .rule()
                        .get(IpVersion::V4)
                        .execute()
                        .try_collect::<Vec<_>>()
                        .await?
                        .iter()
                        .all(|rule| !rule
                            .attributes
                            .contains(&RuleAttribute::Protocol(RouteProtocol::Other(PROTOCOL))))
                );
                assert!(
                    handle
                        .route()
                        .get(crate::linux::networking::route_query(IpVersion::V4))
                        .execute()
                        .try_collect::<Vec<_>>()
                        .await?
                        .iter()
                        .all(|route| route.header.protocol != RouteProtocol::Other(PROTOCOL))
                );
                Ok(())
            })
        })
    }
}
