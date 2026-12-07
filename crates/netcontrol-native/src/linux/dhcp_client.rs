use super::{networking, read_json, session, write_json};
use crate::model::{Network, Route};
use anyhow::{Context, Result, ensure};
use mozim::{DhcpV4Client, DhcpV4Config, DhcpV4Lease, DhcpV4State};
use netcontrol_core::{Config, DHCPClientConfig, DNSConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PROTOCOL: u8 = 243;

pub fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub client: DHCPClientConfig,
    pub address: String,
    pub server: Ipv4Addr,
    pub acquired_at: u64,
    pub lifetime: u32,
    pub renewal: u32,
    pub rebinding: u32,
    pub routes: Vec<Route>,
    pub dns: Vec<Ipv4Addr>,
    pub domain: String,
    pub mtu: Option<u32>,
}

impl Lease {
    pub fn valid(&self) -> bool {
        now().is_ok_and(|time| time < self.acquired_at.saturating_add(u64::from(self.lifetime)))
    }

    pub fn installed_routes(&self) -> impl Iterator<Item = &Route> {
        self.routes
            .iter()
            .filter(|route| self.client.use_default_route || route.destination != "0.0.0.0/0")
    }

    fn route(&self, configured: &Route) -> Result<Route> {
        let mut resolved = configured.clone();
        if configured.gateway != "dhcp" {
            return Ok(resolved);
        }
        let defaults: Vec<_> = self
            .routes
            .iter()
            .filter(|route| {
                route.interface == configured.interface
                    && route.table == 254
                    && route.destination == "0.0.0.0/0"
            })
            .collect();
        let selected = defaults
            .iter()
            .min_by_key(|route| route.metric)
            .with_context(|| {
                format!(
                    "DHCP gateway for {} requires a leased IPv4 default route",
                    configured.interface
                )
            })?;
        ensure!(
            defaults
                .iter()
                .filter(|route| route.metric == selected.metric)
                .all(|route| route.gateway == selected.gateway),
            "ambiguous DHCP default gateways on {}",
            configured.interface
        );
        let gateway: Ipv4Addr = selected.gateway.parse().with_context(|| {
            format!(
                "DHCP default route on {} has no numeric IPv4 gateway",
                configured.interface
            )
        })?;
        ensure!(
            !gateway.is_unspecified() && !gateway.is_multicast() && !gateway.is_broadcast(),
            "invalid DHCP default gateway on {}",
            configured.interface
        );
        resolved.gateway = gateway.to_string();
        Ok(resolved)
    }

    fn wire(&self) -> Result<DhcpV4Lease> {
        let (address, prefix) = self
            .address
            .split_once('/')
            .context("DHCP address prefix missing")?;
        let prefix: u32 = prefix.parse()?;
        ensure!(prefix <= 32, "invalid DHCP prefix");
        let mut lease = DhcpV4Lease::default();
        lease.yiaddr = address.parse()?;
        lease.srv_id = self.server;
        lease.subnet_mask = Ipv4Addr::from(if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        });
        lease.lease_time_sec = self.lifetime;
        lease.t1_sec = self.renewal;
        lease.t2_sec = self.rebinding;
        Ok(lease)
    }

    fn received(interface: &str, client: DHCPClientConfig, wire: &DhcpV4Lease) -> Result<Self> {
        let prefix = wire.prefix_length();
        let mask = u32::from(wire.subnet_mask);
        ensure!(
            mask == if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            },
            "DHCP supplied a noncontiguous subnet mask"
        );
        ensure!(
            !wire.yiaddr.is_unspecified()
                && !wire.yiaddr.is_multicast()
                && !wire.yiaddr.is_broadcast(),
            "DHCP supplied an invalid address"
        );
        let mut routes = Vec::new();
        routes.push(Route {
            destination: format!("{}/{prefix}", Ipv4Addr::from(u32::from(wire.yiaddr) & mask)),
            gateway: String::new(),
            interface: interface.into(),
            table: 254,
            metric: client.route_metric,
        });
        if let Some(classless) = &wire.classless_routes {
            for route in classless {
                routes.push(Route {
                    destination: format!("{}/{}", route.destination, route.prefix_length),
                    gateway: if route.router.is_unspecified() {
                        String::new()
                    } else {
                        route.router.to_string()
                    },
                    interface: interface.into(),
                    table: 254,
                    metric: client.route_metric,
                });
            }
        } else if let Some(gateways) = &wire.gateways {
            for gateway in gateways {
                routes.push(Route {
                    destination: "0.0.0.0/0".into(),
                    gateway: gateway.to_string(),
                    interface: interface.into(),
                    table: 254,
                    metric: client.route_metric,
                });
            }
        }
        routes.sort();
        routes.dedup();
        let mtu = if client.use_mtu {
            wire.mtu.map(u32::from)
        } else {
            None
        };
        ensure!(
            mtu.is_none_or(|mtu| (1280..=65535).contains(&mtu)),
            "DHCP MTU is outside 1280..65535"
        );
        Ok(Self {
            client,
            address: format!("{}/{prefix}", wire.yiaddr),
            server: wire.srv_id,
            acquired_at: now()?,
            lifetime: wire.lease_time_sec,
            renewal: wire.t1_sec,
            rebinding: wire.t2_sec,
            routes,
            dns: wire.dns_srvs.clone().unwrap_or_default(),
            domain: wire.domain_name.clone().unwrap_or_default(),
            mtu,
        })
    }
}

#[derive(Clone, Default)]
pub struct State {
    pub leases: BTreeMap<String, Lease>,
    pub errors: BTreeMap<String, String>,
    pub addressing: BTreeMap<String, Addressing>,
    pub health_routes: Vec<super::route_health::Installed>,
}

#[derive(Clone, Default)]
pub struct Addressing {
    pub dns: DNSConfig,
    pub mtu: u32,
    pub routes: Vec<Route>,
}

fn read_valid_lease(path: &Path, client: &DHCPClientConfig) -> Result<Option<Lease>> {
    let lease = if path.try_exists()? {
        Some(
            read_json::<Lease>(path)
                .with_context(|| format!("read saved DHCP lease {}", path.display()))?,
        )
    } else {
        None
    };
    Ok(lease.filter(|lease| &lease.client == client && lease.valid()))
}

pub fn lease_routes(
    interface: &str,
    configured: &[Route],
    lease: Option<&Lease>,
) -> Result<Vec<Route>> {
    let Some(lease) = lease else {
        return Ok(Vec::new());
    };
    let mut resolved = Vec::new();
    for route in configured {
        let (destination, _) = crate::model::parse_prefix(&route.destination, true)?;
        if destination.is_ipv4() {
            ensure!(
                route.interface == interface,
                "DHCP static route interface mismatch"
            );
            resolved.push(lease.route(route)?);
        }
    }
    Ok(resolved)
}

pub fn effective(network: &mut Network, state: &State) -> Result<()> {
    let mut routes = Vec::new();
    for route in &network.routes {
        let (destination, _) = crate::model::parse_prefix(&route.destination, true)?;
        if !destination.is_ipv4() || !network.dhcp_clients.contains_key(&route.interface) {
            routes.push(route.clone());
        } else if let Some(lease) = state.leases.get(&route.interface).filter(|lease| {
            lease.valid() && network.dhcp_clients.get(&route.interface) == Some(&lease.client)
        }) {
            routes.push(lease.route(route)?);
        }
    }
    network.routes = routes;
    for installed in &state.health_routes {
        if network.tracked_routes.contains(&installed.tracked)
            && network
                .gateway_monitors
                .iter()
                .any(|monitor| monitor == &installed.monitor)
        {
            network.routes.push(installed.route.clone());
        }
    }
    network.routes.sort();
    network.routes.dedup();
    for link in &mut network.interfaces {
        if network.dhcp_clients.contains_key(&link.name) {
            if let Some(lease) = state.leases.get(&link.name).filter(|lease| {
                lease.valid() && network.dhcp_clients.get(&link.name) == Some(&lease.client)
            }) {
                link.addresses.push(lease.address.clone());
                link.addresses.sort();
                link.addresses.dedup();
                if let Some(mtu) = lease.mtu {
                    link.mtu = mtu;
                }
            }
        }
    }
    Ok(())
}

struct Worker {
    client: DHCPClientConfig,
    stop: Arc<AtomicBool>,
    join: JoinHandle<()>,
}

impl Worker {
    fn wait(&self, deadline: Instant) -> Result<()> {
        while !self.join.is_finished() {
            ensure!(
                Instant::now() < deadline,
                "DHCP worker did not stop; ownership retained until it exits"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

pub struct Manager {
    pub state: Arc<Mutex<State>>,
    workers: BTreeMap<String, Worker>,
    namespace: Arc<File>,
    directory: PathBuf,
    publish_dns: bool,
}

impl Manager {
    pub fn new(namespace: Arc<File>, directory: PathBuf, publish_dns: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            workers: BTreeMap::new(),
            namespace,
            directory,
            publish_dns,
        }
    }

    pub fn configure(&mut self, value: &Value) -> Result<()> {
        self.configure_selected(value, None)
    }

    pub(super) fn reconciliation_state(
        &self,
        network: &Network,
        current: &State,
    ) -> Result<(State, Vec<Route>)> {
        let mut snapshot = current.clone();
        let mut pending_routes = Vec::new();
        for (name, client) in &network.dhcp_clients {
            let enabled = network
                .interfaces
                .iter()
                .any(|link| link.name == *name && link.up);
            let running = self.workers.get(name).is_some_and(|worker| {
                worker.client == *client
                    && !worker.join.is_finished()
                    && !current.errors.contains_key(name)
            });
            if enabled && running {
                continue;
            }
            snapshot.leases.remove(name);
            if enabled {
                let path = self.directory.join(format!("dhcp-{name}.json"));
                let intent_path = path.with_extension("intent");
                if intent_path.try_exists()? {
                    let intent: LeaseIntent = read_json(&intent_path)
                        .with_context(|| format!("read pending DHCP lease update for {name}"))?;
                    let configured = network
                        .routes
                        .iter()
                        .filter(|route| route.interface == *name)
                        .cloned()
                        .collect::<Vec<_>>();
                    pending_routes.extend(lease_routes(name, &configured, Some(&intent.after))?);
                }
                if let Some(lease) = read_valid_lease(&path, client)? {
                    snapshot.leases.insert(name.clone(), lease);
                }
            }
        }
        Ok((snapshot, pending_routes))
    }

    fn stop_worker(&mut self, name: &str, deadline: Instant) -> Result<()> {
        if let Some(worker) = self.workers.get(name) {
            worker.stop.store(true, Ordering::Release);
            worker.wait(deadline)?;
            let worker = self.workers.remove(name).context("DHCP worker missing")?;
            worker
                .join
                .join()
                .map_err(|_| anyhow::anyhow!("DHCP worker panicked"))?;
        }
        Ok(())
    }

    pub fn retry(&mut self, value: &Value, name: &str) -> Result<()> {
        let config: Config = serde_json::from_value(value.clone())?;
        ensure!(
            config.dhcp_clients.contains_key(name)
                && config
                    .interfaces
                    .iter()
                    .any(|interface| interface.name == name && interface.up),
            "DHCP retry requires an up interface with DHCP configured"
        );
        self.stop_worker(name, Instant::now() + Duration::from_secs(15))?;
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?
            .errors
            .remove(name);
        self.configure_selected(value, Some(name))
    }

    fn configure_selected(&mut self, value: &Value, only: Option<&str>) -> Result<()> {
        let config: Config = serde_json::from_value(value.clone())?;
        let network = Network::parse(&config.operational_value()?)?;
        let addressing: BTreeMap<_, _> = config
            .interfaces
            .iter()
            .map(|link| {
                (
                    link.name.clone(),
                    Addressing {
                        dns: config.dns.get(&link.name).cloned().unwrap_or_default(),
                        mtu: link.mtu as u32,
                        routes: network
                            .routes
                            .iter()
                            .filter(|route| route.interface == link.name)
                            .cloned()
                            .collect(),
                    },
                )
            })
            .collect();
        let wanted: BTreeMap<_, _> = config
            .dhcp_clients
            .into_iter()
            .filter(|(name, _)| {
                config
                    .interfaces
                    .iter()
                    .any(|link| &link.name == name && link.up)
            })
            .collect();
        let failed: std::collections::BTreeSet<_> = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?
            .errors
            .keys()
            .cloned()
            .collect();
        let removed: Vec<_> = self
            .workers
            .iter()
            .filter(|(name, worker)| {
                only.is_none_or(|selected| selected == name.as_str())
                    && (wanted.get(*name) != Some(&worker.client)
                        || worker.join.is_finished()
                        || failed.contains(*name))
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in removed {
            self.stop_worker(&name, Instant::now() + Duration::from_secs(15))?;
            let mut state = self
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?;
            if let Some(lease) = state.leases.get(&name).cloned() {
                let settings = state.addressing.get(&name).cloned().unwrap_or_default();
                change_lease(
                    self.namespace.clone(),
                    self.publish_dns,
                    name.clone(),
                    Some(lease),
                    None,
                    settings,
                )?;
                state.leases.remove(&name);
            }
            state.errors.remove(&name);
        }
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?
            .addressing = addressing.clone();
        for (name, client) in wanted {
            if only.is_some_and(|selected| selected != name.as_str()) {
                continue;
            }
            if self.workers.contains_key(&name) {
                continue;
            }
            let path = self.directory.join(format!("dhcp-{name}.json"));
            let intent_path = path.with_extension("intent");
            let seed = if only.is_none() || intent_path.try_exists()? {
                if intent_path.try_exists()? {
                    let intent: LeaseIntent = read_json(&intent_path)?;
                    let target = read_valid_lease(&path, &client)?;
                    change_lease(
                        self.namespace.clone(),
                        self.publish_dns,
                        name.clone(),
                        Some(intent.after),
                        target,
                        addressing
                            .get(&name)
                            .cloned()
                            .context("DHCP addressing missing")?,
                    )?;
                    super::remove_durable(&intent_path)?;
                }
                let seed = read_valid_lease(&path, &client)?;
                if let Some(lease) = &seed {
                    change_lease(
                        self.namespace.clone(),
                        self.publish_dns,
                        name.clone(),
                        None,
                        Some(lease.clone()),
                        addressing
                            .get(&name)
                            .cloned()
                            .context("DHCP interface addressing missing")?,
                    )?;
                    self.state
                        .lock()
                        .map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?
                        .leases
                        .insert(name.clone(), lease.clone());
                }
                seed
            } else {
                None
            };
            let seed = if only.is_some() { None } else { seed };
            let namespace = self.namespace.clone();
            let shared = self.state.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let stopping = stop.clone();
            let interface = name.clone();
            let settings = client.clone();
            let publish_dns = self.publish_dns;
            let (ready, started) = mpsc::sync_channel(1);
            let failure = ready.clone();
            let join = std::thread::Builder::new()
                .name(format!("nc-dhcp-{name}"))
                .spawn(move || {
                    let recovery_namespace = namespace.clone();
                    let recovery_stop = stopping.clone();
                    let recovery_path = path.clone();
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run(ClientTask {
                            namespace,
                            name: interface.clone(),
                            settings,
                            seed,
                            path,
                            stop: stopping,
                            shared: shared.clone(),
                            ready,
                            publish_dns,
                        })
                    }))
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("DHCP worker panicked")));
                    if let Err(error) = result {
                        let _ = failure.try_send(Err(format!("{error:#}")));
                        if let Ok(mut state) = shared.lock() {
                            state.errors.insert(interface.clone(), format!("{error:#}"));
                        }
                        while !recovery_stop.load(Ordering::Acquire) {
                            if let Ok(mut state) = shared.lock() {
                                if let Some(lease) = state
                                    .leases
                                    .get(&interface)
                                    .filter(|lease| !lease.valid())
                                    .cloned()
                                {
                                    let addressing = state
                                        .addressing
                                        .get(&interface)
                                        .cloned()
                                        .unwrap_or_default();
                                    if change_lease(
                                        recovery_namespace.clone(),
                                        publish_dns,
                                        interface.clone(),
                                        Some(lease),
                                        None,
                                        addressing,
                                    )
                                    .is_ok()
                                    {
                                        state.leases.remove(&interface);
                                        let _ = super::remove_durable(&recovery_path);
                                    }
                                }
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                })?;
            self.workers
                .insert(name.clone(), Worker { client, stop, join });
            started
                .recv_timeout(Duration::from_secs(10))
                .context("DHCP startup did not complete")?
                .map_err(|error| anyhow::anyhow!("DHCP startup failed for {name}: {error}"))?;
        }
        Ok(())
    }

    pub fn status(&self) -> Result<Value> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?;
        Ok(json!({"leases": state.leases, "errors": state.errors}))
    }

    pub fn try_status(&self) -> Result<Value> {
        let state = self
            .state
            .try_lock()
            .map_err(|error| anyhow::anyhow!("cached DHCP status unavailable: {error}"))?;
        Ok(json!({"leases": state.leases, "errors": state.errors}))
    }

    pub fn shutdown(&mut self) -> Result<()> {
        for worker in self.workers.values() {
            worker.stop.store(true, Ordering::Release);
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        for worker in self.workers.values() {
            worker.wait(deadline)?;
        }
        for (_, worker) in std::mem::take(&mut self.workers) {
            worker
                .join
                .join()
                .map_err(|_| anyhow::anyhow!("DHCP worker panicked"))?;
        }
        Ok(())
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn change_lease(
    namespace: Arc<File>,
    publish_dns: bool,
    name: String,
    previous: Option<Lease>,
    next: Option<Lease>,
    addressing: Addressing,
) -> Result<()> {
    session(namespace, move |rt, handle| {
        rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                networking::dhcp_lease(
                    handle,
                    &name,
                    previous.as_ref(),
                    next.as_ref(),
                    &addressing,
                    publish_dns,
                ),
            )
            .await
            .with_context(|| format!("DHCP kernel/DNS update on {name} timed out"))?
            .with_context(|| format!("reconcile DHCP kernel/DNS state on {name}"))
        })
    })
}

struct ClientTask {
    namespace: Arc<File>,
    name: String,
    settings: DHCPClientConfig,
    seed: Option<Lease>,
    path: PathBuf,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<State>>,
    ready: mpsc::SyncSender<std::result::Result<(), String>>,
    publish_dns: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseIntent {
    after: Lease,
}

fn run(task: ClientTask) -> Result<()> {
    let ClientTask {
        namespace,
        name,
        settings,
        seed,
        path,
        stop,
        shared,
        ready,
        publish_dns,
    } = task;
    use std::os::fd::AsRawFd;
    let current = File::open("/proc/thread-self/ns/net")?;
    ensure!(
        super::same_file(&namespace, &current)?
            || unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } == 0,
        "enter DHCP network namespace: {}",
        std::io::Error::last_os_error()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let interface = name.clone();
    let parent = session(namespace.clone(), move |rt, handle| {
        rt.block_on(async {
            networking::links(handle)
                .await?
                .iter()
                .find(|link| networking::name(link) == interface)
                .map(networking::parent)
                .context("DHCP interface disappeared")
        })
    })?;
    runtime.block_on(async {
        let mut config = DhcpV4Config::new(&name);
        config.set_iface_index(parent.index);
        config.set_iface_mac(&parent.mac)?;
        if !settings.hostname.is_empty() { config.set_host_name(&settings.hostname); }
        if !settings.client_id.is_empty() {
            let identifier = hex::decode(&settings.client_id)?;
            ensure!(identifier.len() >= 2, "invalid DHCP client identifier");
            config.set_client_id(identifier[0], &identifier[1..]);
        } else { config.use_mac_as_client_id(); }
        let mut client = tokio::time::timeout(Duration::from_secs(5), DhcpV4Client::init(config, seed.as_ref().map(Lease::wire).transpose()?)).await??;
        ready.send(Ok(())).map_err(|_| anyhow::anyhow!("DHCP startup caller disappeared"))?;
        loop {
            if stop.load(Ordering::Acquire) { return Ok::<(), anyhow::Error>(()); }
            let result = {
                let running = client.run();
                tokio::pin!(running);
                loop {
                    tokio::select! {
                        result = &mut running => break Some(result),
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {
                            if stop.load(Ordering::Acquire) { return Ok(()); }
                            let mut state = shared.lock().map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?;
                            if state.leases.get(&name).is_some_and(|lease| !lease.valid()) {
                                let previous = state.leases.get(&name).cloned();
                                change_lease(namespace.clone(), publish_dns, name.clone(), previous, None,
                                    state.addressing.get(&name).cloned().context("DHCP addressing missing")?)?;
                                state.leases.remove(&name);
                                super::remove_durable(&path)?;
                                break None;
                            }
                        }
                    }
                }
            };
            if let Some(result) = result {
                    match result {
                        Ok(DhcpV4State::Done(wire)) => {
                            let next = Lease::received(&name, settings.clone(), &wire)?;
                            client.done(*wire)?;
                            {
                                let mut state = shared.lock().map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?;
                                let previous = state.leases.get(&name).cloned();
                                let addressing = state.addressing.get(&name).cloned().context("DHCP addressing missing")?;
                                lease_routes(&name, &addressing.routes, Some(&next))?;
                                let intent_path = path.with_extension("intent");
                                write_json(&intent_path, &LeaseIntent { after: next.clone() })?;
                                let operation = change_lease(namespace.clone(), publish_dns, name.clone(), previous.clone(), Some(next.clone()), addressing.clone())
                                    .and_then(|()| write_json(&path, &next));
                                if let Err(error) = operation {
                                    change_lease(namespace.clone(), publish_dns, name.clone(), Some(next), previous, addressing)
                                        .context("DHCP rollback failed; lease intent retained")?;
                                    super::remove_durable(&intent_path)?;
                                    return Err(error.context("DHCP lease update failed; previous lease restored"));
                                }
                                state.leases.insert(name.clone(), next);
                                state.errors.remove(&name);
                                super::remove_durable(&intent_path)?;
                            }
                        }
                        Ok(_) => {}
                        Err(error) => {
                            {
                                let mut state = shared.lock().map_err(|_| anyhow::anyhow!("DHCP state poisoned"))?;
                                if matches!(error.kind(), mozim::ErrorKind::LeaseExpired | mozim::ErrorKind::NoLease) {
                                    let previous = state.leases.get(&name).cloned();
                                    change_lease(namespace.clone(), publish_dns, name.clone(), previous, None,
                                        state.addressing.get(&name).cloned().context("DHCP addressing missing")?)?;
                                    state.leases.remove(&name);
                                    super::remove_durable(&path)?;
                                }
                                state.errors.insert(name.clone(), error.to_string());
                            }
                            client.clean_up();
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                    }
            } else { client.clean_up(); }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_default_route_policy_preserves_learned_gateways_and_specific_routes() -> Result<()> {
        let mut wire = DhcpV4Lease::default();
        wire.yiaddr = "192.0.2.10".parse()?;
        wire.subnet_mask = "255.255.255.0".parse()?;
        wire.srv_id = "192.0.2.1".parse()?;
        wire.lease_time_sec = 3600;
        wire.gateways = Some(vec!["192.0.2.1".parse()?]);
        let configured = Route {
            destination: "0.0.0.0/0".into(),
            gateway: "dhcp".into(),
            interface: "wan0".into(),
            table: 254,
            metric: 10,
        };
        for classless in [false, true] {
            if classless {
                wire.classless_routes = Some(vec![
                    mozim::DhcpV4ClasslessRoute {
                        destination: Ipv4Addr::UNSPECIFIED,
                        prefix_length: 0,
                        router: "192.0.2.2".parse()?,
                    },
                    mozim::DhcpV4ClasslessRoute {
                        destination: "203.0.113.0".parse()?,
                        prefix_length: 24,
                        router: "192.0.2.3".parse()?,
                    },
                ]);
            }
            for enabled in [true, false] {
                let client = DHCPClientConfig {
                    use_default_route: enabled,
                    ..Default::default()
                };
                let lease = Lease::received("wan0", client.clone(), &wire)?;
                assert_eq!(
                    lease.installed_routes().count(),
                    1 + usize::from(classless) + usize::from(enabled)
                );
                assert_eq!(
                    lease
                        .installed_routes()
                        .any(|route| route.destination == "0.0.0.0/0"),
                    enabled
                );
                assert_eq!(
                    lease.route(&configured)?.gateway,
                    if classless { "192.0.2.2" } else { "192.0.2.1" }
                );
                let directory = tempfile::tempdir()?;
                let path = directory.path().join("lease.json");
                write_json(&path, &lease)?;
                let saved = read_valid_lease(&path, &client)?.context("saved lease missing")?;
                assert_eq!(saved.routes, lease.routes);
                assert_eq!(
                    saved.installed_routes().count(),
                    lease.installed_routes().count()
                );
                let mut changed = client;
                changed.use_default_route = !enabled;
                assert!(read_valid_lease(&path, &changed)?.is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn dhcp_gateway_routes_resolve_only_from_matching_valid_leases() -> Result<()> {
        let config: Config = serde_json::from_value(json!({
            "interfaces":[{"name":"wan0","kind":"ethernet","role":"wan","mtu":1500,"up":true}],
            "dhcp_clients":{"wan0":{}},
            "routes":[
                {"destination":"203.0.113.10/32","gateway":"dhcp","interface":"wan0","table":10001,"metric":10},
                {"enabled":false,"destination":"203.0.113.11/32","gateway":"dhcp","interface":"wan0","table":254,"metric":10}
            ]
        }))?;
        config.validate()?;
        let network = Network::parse(&config.operational_value()?)?;
        network.validate(&Default::default())?;
        let mut state = State::default();
        let check = |state: &State| -> Result<Network> {
            let mut actual = network.clone();
            effective(&mut actual, state)?;
            Ok(actual)
        };
        assert!(check(&state)?.routes.is_empty());
        let lease: Lease = serde_json::from_value(json!({
            "client":{}, "address":"192.0.2.10/24", "server":"192.0.2.1",
            "acquired_at":now()?, "lifetime":3600, "renewal":1800, "rebinding":3150,
            "routes":[
                {"destination":"192.0.2.0/24","interface":"wan0","table":254,"metric":0},
                {"destination":"0.0.0.0/0","gateway":"192.0.2.1","interface":"wan0","table":254,"metric":100}
            ], "dns":[], "domain":"", "mtu":null
        }))?;
        state.leases.insert("wan0".into(), lease.clone());
        let resolved = check(&state)?;
        assert_eq!(resolved.routes.len(), 1);
        assert_eq!(resolved.routes[0].gateway, "192.0.2.1");
        assert_eq!(resolved.routes[0].table, 10001);
        assert_eq!(resolved.routes[0].metric, 10);
        let current = state.leases.get_mut("wan0").unwrap();
        current.routes[1].gateway = "192.0.2.2".into();
        assert_eq!(check(&state)?.routes[0].gateway, "192.0.2.2");
        state.leases.get_mut("wan0").unwrap().lifetime = 0;
        assert!(check(&state)?.routes.is_empty());
        state.leases.insert("wan0".into(), lease.clone());
        state.leases.get_mut("wan0").unwrap().client.route_metric = 500;
        assert!(check(&state)?.routes.is_empty());
        for gateway in ["", "0.0.0.0", "224.0.0.1", "255.255.255.255", "2001:db8::1"] {
            state.leases.insert("wan0".into(), lease.clone());
            state.leases.get_mut("wan0").unwrap().routes[1].gateway = gateway.into();
            assert!(check(&state).is_err(), "{gateway}");
        }
        state.leases.insert("wan0".into(), lease.clone());
        state.leases.get_mut("wan0").unwrap().routes.pop();
        assert!(
            check(&state)
                .unwrap_err()
                .to_string()
                .contains("requires a leased")
        );
        state.leases.insert("wan0".into(), lease);
        let mut alternative = state.leases["wan0"].routes[1].clone();
        alternative.gateway = "192.0.2.2".into();
        state
            .leases
            .get_mut("wan0")
            .unwrap()
            .routes
            .push(alternative);
        assert!(check(&state).unwrap_err().to_string().contains("ambiguous"));
        state.leases.get_mut("wan0").unwrap().routes[2].metric = 200;
        assert_eq!(check(&state)?.routes[0].gateway, "192.0.2.1");
        let mut wrong_family = network.clone();
        wrong_family.routes[0].destination = "2001:db8::/64".into();
        assert!(wrong_family.validate(&Default::default()).is_err());
        Ok(())
    }

    #[test]
    fn dhcp_static_routes_follow_valid_matching_leases() -> Result<()> {
        let config: Config = serde_json::from_value(json!({
            "interfaces": [
                {"name":"wan0","kind":"dummy","role":"wan","mtu":1500,"up":true},
                {"name":"lan0","kind":"dummy","role":"lan","mtu":1500,"up":true}
            ],
            "dhcp_clients":{"wan0":{}},
            "routes":[
                {"destination":"198.51.100.0/24","gateway":"192.0.2.1","interface":"wan0","table":254,"metric":10},
                {"destination":"203.0.113.0/24","interface":"wan0","table":10001,"metric":10},
                {"destination":"2001:db8:1::/64","interface":"wan0","table":254,"metric":10},
                {"destination":"198.18.0.0/16","interface":"lan0","table":254,"metric":10},
                {"enabled":false,"destination":"198.19.0.0/16","interface":"wan0","table":254,"metric":10}
            ]
        }))?;
        let network = Network::parse(&config.operational_value()?)?;
        let mut state = State::default();
        let check = |state: &State, count: usize| -> Result<()> {
            let mut actual = network.clone();
            effective(&mut actual, state)?;
            assert_eq!(actual.routes.len(), count);
            assert!(actual.routes.iter().any(|route| route.interface == "lan0"));
            assert!(
                actual
                    .routes
                    .iter()
                    .any(|route| route.destination == "2001:db8:1::/64")
            );
            Ok(())
        };
        check(&state, 2)?;
        let lease: Lease = serde_json::from_value(json!({
            "client":{}, "address":"192.0.2.10/24", "server":"192.0.2.1",
            "acquired_at":now()?, "lifetime":3600, "renewal":1800, "rebinding":3150,
            "routes":[], "dns":[], "domain":"", "mtu":null
        }))?;
        state.leases.insert("wan0".into(), lease.clone());
        check(&state, 4)?;
        state.leases.get_mut("wan0").unwrap().lifetime = 0;
        check(&state, 2)?;
        state.leases.insert("wan0".into(), lease);
        state.leases.get_mut("wan0").unwrap().client.route_metric = 500;
        check(&state, 2)?;
        state.leases.clear();
        check(&state, 2)?;
        Ok(())
    }

    #[test]
    fn dhcp_worker_route_plan_tracks_enabled_configuration() -> Result<()> {
        let mut manager = manager();
        // No up interfaces: exercise plan publication without starting network workers.
        manager.configure(&json!({
            "interfaces":[{"name":"wan0","kind":"dummy","role":"wan","mtu":1500,"up":false}],
            "dhcp_clients":{"wan0":{}},
            "routes":[
                {"destination":"198.51.100.0/24","interface":"wan0","table":254,"metric":10},
                {"enabled":false,"destination":"203.0.113.0/24","interface":"wan0","table":254,"metric":10}
            ]
        }))?;
        assert_eq!(
            manager.state.lock().unwrap().addressing["wan0"]
                .routes
                .len(),
            1
        );
        manager.configure(&serde_json::to_value(Config::empty())?)?;
        assert!(manager.state.lock().unwrap().addressing.is_empty());
        Ok(())
    }

    fn blocked_worker() -> (Worker, mpsc::Sender<()>) {
        let (release, waiting) = mpsc::channel();
        let join = std::thread::spawn(move || {
            let _ = waiting.recv();
        });
        (
            Worker {
                client: DHCPClientConfig::default(),
                stop: Arc::new(AtomicBool::new(false)),
                join,
            },
            release,
        )
    }

    fn manager() -> Manager {
        Manager::new(
            Arc::new(File::open("/proc/thread-self/ns/net").unwrap()),
            PathBuf::new(),
            false,
        )
    }

    #[test]
    fn cached_snapshot_reports_contention_and_recovers() -> Result<()> {
        let manager = manager();
        let mut state = manager.state.lock().unwrap();
        state
            .errors
            .insert("wan0".into(), "synthetic DHCP failure".into());
        assert!(manager.try_status().is_err());
        drop(state);
        assert_eq!(
            manager.try_status()?["errors"]["wan0"],
            "synthetic DHCP failure"
        );
        Ok(())
    }

    #[test]
    fn reconciliation_preview_reads_only_valid_matching_saved_leases() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;

        struct TestDirectory(PathBuf);
        impl Drop for TestDirectory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let directory = TestDirectory(std::env::temp_dir().join(format!(
            "netcontrol-dhcp-preview-{}-{stamp}",
            std::process::id()
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory.0)?;
        let manager = Manager::new(
            Arc::new(File::open("/proc/thread-self/ns/net")?),
            directory.0.clone(),
            false,
        );
        let config: Config = serde_json::from_value(json!({
            "interfaces":[{"name":"wan0","kind":"ethernet","role":"wan","mtu":1500,"up":true}],
            "dhcp_clients":{"wan0":{}},
            "routes":[{"destination":"203.0.113.0/24","gateway":"dhcp",
                "interface":"wan0","table":10001,"metric":10}]
        }))?;
        let network = Network::parse(&config.operational_value()?)?;
        let lease = Lease {
            client: DHCPClientConfig::default(),
            address: "192.0.2.10/24".into(),
            server: "192.0.2.1".parse()?,
            acquired_at: now()?,
            lifetime: 3600,
            renewal: 1800,
            rebinding: 3150,
            routes: vec![Route {
                destination: "0.0.0.0/0".into(),
                gateway: "192.0.2.1".into(),
                interface: "wan0".into(),
                table: 254,
                metric: 100,
            }],
            dns: Vec::new(),
            domain: String::new(),
            mtu: None,
        };
        let path = directory.0.join("dhcp-wan0.json");
        let intent_path = directory.0.join("dhcp-wan0.intent");
        write_json(&path, &lease)?;
        let mut pending = lease.clone();
        pending.routes[0].gateway = "192.0.2.2".into();
        write_json(&intent_path, &json!({"after":pending}))?;
        let intent_before = std::fs::read(&intent_path)?;
        let current = State::default();
        let (preview, pending_routes) = manager.reconciliation_state(&network, &current)?;
        assert_eq!(preview.leases["wan0"].address, "192.0.2.10/24");
        assert_eq!(pending_routes.len(), 1);
        assert_eq!(pending_routes[0].gateway, "192.0.2.2");
        let mut expected = network.clone();
        effective(&mut expected, &preview)?;
        assert_eq!(expected.routes[0].gateway, "192.0.2.1");
        assert!(current.leases.is_empty());
        assert!(manager.state.lock().unwrap().leases.is_empty());
        assert_eq!(std::fs::read(&intent_path)?, intent_before);

        let mut disabled = network.clone();
        disabled.interfaces[0].up = false;
        assert!(
            manager
                .reconciliation_state(&disabled, &current)?
                .0
                .leases
                .is_empty()
        );
        let mut expired = lease.clone();
        expired.lifetime = 0;
        write_json(&path, &expired)?;
        assert!(
            manager
                .reconciliation_state(&network, &current)?
                .0
                .leases
                .is_empty()
        );
        let mut mismatched = lease.clone();
        mismatched.client.route_metric += 1;
        write_json(&path, &mismatched)?;
        assert!(
            manager
                .reconciliation_state(&network, &current)?
                .0
                .leases
                .is_empty()
        );
        std::fs::write(&path, b"not JSON")?;
        assert!(manager.reconciliation_state(&network, &current).is_err());

        let mut manager = manager;
        let (worker, release) = blocked_worker();
        manager.workers.insert("wan0".into(), worker);
        let mut active = State::default();
        active.leases.insert("wan0".into(), lease);
        let (preview, pending_routes) = manager.reconciliation_state(&network, &active)?;
        assert_eq!(preview.leases["wan0"].address, "192.0.2.10/24");
        assert!(pending_routes.is_empty());
        active.errors.insert("wan0".into(), "worker failed".into());
        assert!(manager.reconciliation_state(&network, &active).is_err());
        release.send(())?;
        manager.shutdown()?;
        Ok(())
    }

    #[test]
    fn dhcp_retry_stop_timeout_retains_ownership_and_other_workers() {
        let mut manager = manager();
        let (selected, selected_release) = blocked_worker();
        let (other, other_release) = blocked_worker();
        let other_stop = other.stop.clone();
        manager.workers.insert("wan0".into(), selected);
        manager.workers.insert("other0".into(), other);
        manager.state.lock().unwrap().leases.insert(
            "wan0".into(),
            Lease {
                client: DHCPClientConfig::default(),
                address: "192.0.2.10/24".into(),
                server: "192.0.2.1".parse().unwrap(),
                acquired_at: now().unwrap(),
                lifetime: 3600,
                renewal: 1800,
                rebinding: 3150,
                routes: vec![],
                dns: vec![],
                domain: String::new(),
                mtu: None,
            },
        );
        let before = manager.status().unwrap();
        let error = manager.stop_worker("wan0", Instant::now()).unwrap_err();
        let retained = manager.workers.contains_key("wan0");
        let isolated = !other_stop.load(Ordering::Acquire);
        selected_release.send(()).unwrap();
        other_release.send(()).unwrap();
        manager.shutdown().unwrap();
        assert_eq!(manager.status().unwrap(), before);
        assert!(error.to_string().contains("ownership retained"));
        assert!(retained);
        assert!(isolated);
    }

    #[test]
    fn dhcp_retry_selection_leaves_unrelated_failed_clients_alone() {
        let mut manager = manager();
        let (worker, release) = blocked_worker();
        let stop = worker.stop.clone();
        manager.workers.insert("other0".into(), worker);
        manager
            .state
            .lock()
            .unwrap()
            .errors
            .insert("other0".into(), "injected failure".into());
        let result = manager.configure_selected(&json!({
            "interfaces": [{"name": "other0", "kind": "dummy", "role": "wan", "mtu": 1500, "up": true}],
            "dhcp_clients": {"other0": {}}
        }), Some("wan0"));
        let isolated = !stop.load(Ordering::Acquire)
            && manager.workers.contains_key("other0")
            && manager.state.lock().unwrap().errors.contains_key("other0");
        release.send(()).unwrap();
        manager.shutdown().unwrap();
        result.unwrap();
        assert!(isolated);
    }
}
