use crate::private_store::{identifier, private_file, read_private, valid_id, write_new_private};
use anyhow::{Context, Result, ensure};
use netcontrol_core::{DROP_EXPORT_QUEUE_LIMIT, DenyRecord, DropExportConfig, Engine};
use rand::RngCore;
use reqwest::{
    Client,
    dns::{Addrs, Name, Resolve, Resolving},
    header::HeaderValue,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashSet, VecDeque},
    fs::{self, File},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};
use zeroize::Zeroizing;

const DNS_CACHE_LIFETIME: Duration = Duration::from_secs(60 * 60);
const DROP_BUFFER_WINDOW: Duration = Duration::from_secs(60 * 60);
const DELIVERY_QUEUE_LIMIT: usize = 360_000;
const REQUEST_BYTES_LIMIT: usize = 2 * 1024 * 1024;
const PAYLOAD_PREFIX: &[u8] = b"{\"schema_version\":1,\"events\":[";
const PAYLOAD_SUFFIX: &[u8] = b"]}";

struct PendingEvent {
    body: Vec<u8>,
    window: Option<u64>,
}

struct DropQueue {
    known: HashSet<String>,
    ready: VecDeque<PendingEvent>,
    buffered: VecDeque<PendingEvent>,
    started: Instant,
}

impl DropQueue {
    fn new() -> Self {
        Self {
            known: HashSet::new(),
            ready: VecDeque::new(),
            buffered: VecDeque::new(),
            started: Instant::now(),
        }
    }

    fn len(&self) -> usize {
        self.ready.len() + self.buffered.len()
    }

    fn window(&self) -> u64 {
        self.started.elapsed().as_secs() / DROP_BUFFER_WINDOW.as_secs()
    }

    fn release_completed(&mut self) {
        let window = self.window();
        while self
            .buffered
            .front()
            .is_some_and(|event| event.window.is_some_and(|previous| previous < window))
        {
            self.ready.push_back(self.buffered.pop_front().unwrap());
        }
    }

    fn push(&mut self, event: Value) -> Result<bool> {
        if self.len() == DELIVERY_QUEUE_LIMIT {
            return Ok(false);
        }
        let body = serde_json::to_vec(&event)?;
        ensure!(
            body.len() + PAYLOAD_PREFIX.len() + PAYLOAD_SUFFIX.len() <= REQUEST_BYTES_LIMIT,
            "firewall drop event exceeds the 2 MiB request limit"
        );
        let mut pattern = event;
        let object = pattern
            .as_object_mut()
            .context("drop event is not an object")?;
        object.remove("event_id");
        object.remove("timestamp");
        object.remove("packet_bytes");
        pattern["source"]
            .as_object_mut()
            .context("drop event source is not an object")?
            .remove("port");
        let key = serde_json::to_string(&pattern)?;
        let first = self.known.insert(key);
        let event = PendingEvent {
            body,
            window: (!first).then(|| self.window()),
        };
        if first {
            self.ready.push_back(event);
        } else {
            self.buffered.push_back(event);
        }
        Ok(true)
    }

    fn payload(&self, limit: usize) -> (usize, Vec<u8>) {
        let mut payload = PAYLOAD_PREFIX.to_vec();
        let mut count = 0;
        let window = self.ready.front().and_then(|event| event.window);
        for event in self.ready.iter().take(limit) {
            let separator = usize::from(count > 0);
            if event.window != window
                || payload.len() + separator + event.body.len() + PAYLOAD_SUFFIX.len()
                    > REQUEST_BYTES_LIMIT
            {
                break;
            }
            if count > 0 {
                payload.push(b',');
            }
            payload.extend_from_slice(&event.body);
            count += 1;
        }
        payload.extend_from_slice(PAYLOAD_SUFFIX);
        (count, payload)
    }
}

struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(Box::new(addresses.collect::<Vec<_>>().into_iter()) as Addrs)
        })
    }
}

struct DnsEntry {
    host: String,
    expires: Instant,
    addresses: std::result::Result<Vec<SocketAddr>, String>,
}

struct CollectorResolver {
    upstream: Arc<dyn Resolve>,
    entry: Arc<tokio::sync::Mutex<Option<DnsEntry>>>,
}

impl CollectorResolver {
    fn new(upstream: Arc<dyn Resolve>) -> Self {
        Self {
            upstream,
            entry: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }
}

impl Resolve for CollectorResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let upstream = self.upstream.clone();
        let entry = self.entry.clone();
        Box::pin(async move {
            // Serialize refreshes, including failed lookups, independently of HTTP connections.
            let mut entry = entry.lock().await;
            if !entry
                .as_ref()
                .is_some_and(|entry| entry.host == name.as_str() && Instant::now() < entry.expires)
            {
                let host = name.as_str().to_owned();
                let addresses = match upstream.resolve(name).await {
                    Ok(addresses) => {
                        let addresses: Vec<_> = addresses.collect();
                        if addresses.is_empty() {
                            Err("drop export destination DNS returned no addresses".to_owned())
                        } else {
                            Ok(addresses)
                        }
                    }
                    Err(_) => Err("drop export destination DNS lookup failed".to_owned()),
                };
                *entry = Some(DnsEntry {
                    host,
                    expires: Instant::now() + DNS_CACHE_LIFETIME,
                    addresses,
                });
            }
            match &entry.as_ref().expect("DNS entry populated").addresses {
                Ok(addresses) => Ok(Box::new(addresses.clone().into_iter()) as Addrs),
                Err(error) => Err(std::io::Error::other(error.clone()).into()),
            }
        })
    }
}

struct Tokens {
    root: PathBuf,
    _lock: File,
}

pub(crate) fn validate_token(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 4096
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b)),
        "bearer token must be 1..4096 ASCII token characters"
    );
    Ok(())
}

impl Tokens {
    fn open(root: &Path) -> Result<Self> {
        crate::identity::secure_parent(root)?;
        if !root.try_exists()? {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(root)?;
        }
        let path = root.join("lock");
        crate::identity::secure_parent(&path)?;
        let lock = private_file(&path, !path.try_exists()?)?;
        fs2::FileExt::try_lock_exclusive(&lock)
            .context("drop export token store is already open")?;
        Ok(Self {
            root: root.into(),
            _lock: lock,
        })
    }

    fn get(&self, reference: &str) -> Result<Zeroizing<String>> {
        ensure!(valid_id(reference), "invalid drop export token reference");
        let bytes = Zeroizing::new(read_private(&self.root.join(format!("token-{reference}")))?);
        let value = Zeroizing::new(std::str::from_utf8(&bytes)?.to_owned());
        validate_token(&value)?;
        Ok(value)
    }

    fn references(&self) -> Result<BTreeSet<String>> {
        let mut references = BTreeSet::new();
        for entry in fs::read_dir(&self.root)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if let Some(reference) = name.strip_prefix("token-") {
                self.get(reference)?;
                references.insert(reference.to_owned());
            }
        }
        ensure!(
            references.len() <= 256,
            "drop export token store exceeds 256 entries"
        );
        Ok(references)
    }

    fn create(&self, token: &str) -> Result<String> {
        validate_token(token)?;
        ensure!(
            self.references()?.len() < 256,
            "drop export token store limit reached (256)"
        );
        let reference = identifier();
        write_new_private(
            &self.root.join(format!("token-{reference}")),
            token.as_bytes(),
        )?;
        Ok(reference)
    }
}

#[derive(Default, Serialize)]
struct Status {
    state: &'static str,
    queued: usize,
    buffered: usize,
    known_patterns: usize,
    delivered: u64,
    failed_attempts: u64,
    discarded: u64,
    capture_discarded: u64,
    capture_error: Option<String>,
    error: Option<String>,
}

pub struct Manager {
    engine: Arc<Mutex<Engine>>,
    tokens: Mutex<Tokens>,
    status: Mutex<Status>,
    native: bool,
}

impl Manager {
    pub fn open(root: &Path, engine: Arc<Mutex<Engine>>, native: bool) -> Result<Arc<Self>> {
        let tokens = Tokens::open(root)?;
        let references = tokens.references()?;
        {
            let mut engine = engine
                .lock()
                .map_err(|_| anyhow::anyhow!("engine unavailable"))?;
            if let Some(config) = &engine.saved_configuration().firewall.drop_export {
                ensure!(
                    native && references.contains(&config.token_ref),
                    "drop export requires native host mode and an available token"
                );
                tokens.get(&config.token_ref)?;
            }
            engine.configure_drop_export(native.then_some(references));
        }
        Ok(Arc::new(Self {
            engine,
            tokens: Mutex::new(tokens),
            status: Mutex::new(Status {
                state: "disabled",
                ..Default::default()
            }),
            native,
        }))
    }

    pub fn create_token(&self, engine: &mut Engine, token: &str) -> Result<String> {
        ensure!(self.native, "drop export requires native Linux host mode");
        let tokens = self
            .tokens
            .lock()
            .map_err(|_| anyhow::anyhow!("drop export token store unavailable"))?;
        let reference = tokens.create(token)?;
        engine.configure_drop_export(Some(tokens.references()?));
        Ok(reference)
    }

    pub fn status(&self) -> Result<Value> {
        let status = self
            .status
            .lock()
            .map_err(|_| anyhow::anyhow!("drop export status unavailable"))?;
        let mut value = serde_json::to_value(&*status)?;
        value["counters_scope"] = json!("daemon_session");
        value["queue_limit"] = json!(DELIVERY_QUEUE_LIMIT);
        value["capture_queue_limit"] = json!(DROP_EXPORT_QUEUE_LIMIT);
        value["buffer_window_seconds"] = json!(DROP_BUFFER_WINDOW.as_secs());
        value["durable"] = json!(false);
        value["process_state"] = json!(match status.state {
            "disabled" | "stopped" | "error" => status.state,
            _ => "running",
        });
        value["retrying"] = json!(status.state == "backoff");
        if status.error.is_none() {
            value["error"] = json!(status.capture_error);
        }
        Ok(value)
    }

    fn update(&self, update: impl FnOnce(&mut Status)) -> Result<()> {
        let mut status = self
            .status
            .lock()
            .map_err(|_| anyhow::anyhow!("drop export status unavailable"))?;
        update(&mut status);
        Ok(())
    }

    pub async fn run(self: Arc<Self>, stop: watch::Receiver<bool>) -> Result<()> {
        let result = self.worker(stop).await;
        if let Err(error) = &result {
            tracing::error!(%error, "firewall drop exporter stopped");
            self.update(|status| {
                status.state = "error";
                status.error = Some(error.to_string());
            })?;
        } else {
            self.update(|status| {
                status.state = "stopped";
                status.queued = 0;
                status.buffered = 0;
                status.known_patterns = 0;
            })?;
        }
        result
    }

    async fn worker(&self, mut stop: watch::Receiver<bool>) -> Result<()> {
        let mut client = None;
        let mut changes = self
            .engine
            .lock()
            .map_err(|_| anyhow::anyhow!("engine unavailable"))?
            .subscribe_configuration();
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut current: Option<DropExportConfig> = None;
        let mut capture_generation = None;
        let mut authorization = None;
        let mut queue = DropQueue::new();
        let mut generations = Generations::default();
        let mut limit = 500;
        let mut blocked = false;
        let mut retry_at = Instant::now();
        let mut backoff = 1u64;
        loop {
            if *stop.borrow() {
                break;
            }
            tokio::select! {
                _ = stop.changed() => break,
                result = changes.changed() => { result.context("configuration notifications closed")?; }
                _ = timer.tick() => {}
            }
            let config = self
                .engine
                .lock()
                .map_err(|_| anyhow::anyhow!("engine unavailable"))?
                .saved_configuration()
                .firewall
                .drop_export
                .clone();
            if config != current {
                self.update(|status| {
                    status.discarded = status.discarded.saturating_add(queue.len() as u64);
                    status.queued = 0;
                    status.buffered = 0;
                    status.known_patterns = 0;
                    status.state = if config.is_some() {
                        "ready"
                    } else {
                        "disabled"
                    };
                    status.error = None;
                    status.capture_error = None;
                })?;
                queue = DropQueue::new();
                client = config.as_ref().map(bound_client).transpose()?;
                authorization = if let Some(config) = &config {
                    let token = self
                        .tokens
                        .lock()
                        .map_err(|_| anyhow::anyhow!("drop export token store unavailable"))?
                        .get(&config.token_ref)?;
                    let mut header = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))?;
                    header.set_sensitive(true);
                    Some(header)
                } else {
                    None
                };
                current = config;
                capture_generation = None;
                blocked = false;
                limit = 500;
                backoff = 1;
                retry_at = Instant::now();
            }
            let Some(config) = &current else { continue };
            {
                let (batch, system) = {
                    let mut engine = self
                        .engine
                        .lock()
                        .map_err(|_| anyhow::anyhow!("engine unavailable"))?;
                    (
                        engine.take_drop_exports(config, 500),
                        engine.saved_configuration().system.clone(),
                    )
                };
                match batch {
                    Ok(batch) => {
                        if capture_generation
                            .is_some_and(|generation| generation != batch.generation)
                        {
                            self.update(|status| {
                                status.discarded =
                                    status.discarded.saturating_add(queue.len() as u64);
                                status.error = None;
                                status.state = "ready";
                            })?;
                            queue = DropQueue::new();
                            blocked = false;
                            limit = 500;
                            backoff = 1;
                            retry_at = Instant::now();
                        }
                        capture_generation = Some(batch.generation);
                        let hostname = exporting_hostname(&system)?;
                        let mut discarded = 0u64;
                        for record in batch.records {
                            if !queue.push(generations.event(&record, &hostname)?)? {
                                discarded += 1;
                            }
                        }
                        self.update(|status| {
                            if discarded > 0 {
                                if status.queued < DELIVERY_QUEUE_LIMIT {
                                    tracing::warn!("firewall drop export memory queue full; discarding new events");
                                }
                                status.discarded = status.discarded.saturating_add(discarded);
                            }
                            status.capture_discarded = batch.discarded_records;
                            status.capture_error = None;
                            if status.state == "capture_unavailable" {
                                status.state = if blocked {
                                    "blocked"
                                } else if Instant::now() < retry_at {
                                    "backoff"
                                } else {
                                    "ready"
                                };
                            }
                        })?;
                    }
                    Err(error) => {
                        self.update(|status| {
                            let error = error.to_string();
                            if status.capture_error.as_ref() != Some(&error) {
                                tracing::warn!(%error, "firewall drop export capture unavailable");
                            }
                            status.state = "capture_unavailable";
                            status.capture_error = Some(error);
                        })?;
                    }
                }
            }
            queue.release_completed();
            self.update(|status| {
                status.queued = queue.len();
                status.buffered = queue.buffered.len();
                status.known_patterns = queue.known.len();
            })?;
            if blocked || queue.ready.is_empty() || Instant::now() < retry_at {
                continue;
            }
            let (count, payload) = queue.payload(limit);
            let header = authorization
                .as_ref()
                .context("drop export token unavailable")?
                .clone();
            let client = client
                .as_ref()
                .context("drop export HTTP client unavailable")?;
            let outcome = tokio::select! {
                _ = stop.changed() => break,
                result = changes.changed() => {
                    result.context("configuration notifications closed")?;
                    continue;
                }
                outcome = deliver(client, config, header, &payload) => outcome?,
            };
            match outcome {
                Outcome::Accepted => {
                    queue.ready.drain(..count);
                    backoff = 1;
                    self.update(|status| {
                        if status.error.is_some() {
                            tracing::info!("firewall drop export recovered");
                        }
                        status.delivered = status.delivered.saturating_add(count as u64);
                        status.state = "ready";
                        status.error = None;
                    })?;
                }
                Outcome::Split if count > 1 => {
                    limit = (count / 2).max(1);
                    self.update(|status| {
                        status.failed_attempts = status.failed_attempts.saturating_add(1);
                    })?;
                }
                Outcome::Split => {
                    queue.ready.pop_front();
                    self.update(|status| {
                        status.discarded = status.discarded.saturating_add(1);
                        status.failed_attempts = status.failed_attempts.saturating_add(1);
                        status.state = "rejected";
                        status.error =
                            Some("receiver rejected a single event with HTTP 413".into());
                    })?;
                }
                Outcome::Blocked(code) => {
                    blocked = true;
                    self.update(|status| {
                        status.failed_attempts = status.failed_attempts.saturating_add(1);
                        status.state = "blocked";
                        status.error = Some(format!(
                            "receiver returned HTTP {code}; change export configuration to resume"
                        ));
                    })?;
                    tracing::error!(status = code, "firewall drop export blocked by receiver");
                }
                Outcome::Retry(delay, error) => {
                    let delay = delay.unwrap_or_else(|| Duration::from_secs(backoff));
                    retry_at = Instant::now()
                        .checked_add(delay)
                        .context("drop export retry deadline overflow")?;
                    backoff = (backoff * 2).min(60);
                    self.update(|status| {
                        if status.error.as_ref() != Some(&error) {
                            tracing::warn!(%error, "firewall drop export delivery failed");
                        }
                        status.failed_attempts = status.failed_attempts.saturating_add(1);
                        status.state = "backoff";
                        status.error = Some(error);
                    })?;
                }
            }
            self.update(|status| {
                status.queued = queue.len();
            })?;
        }
        self.update(|status| {
            status.discarded = status.discarded.saturating_add(queue.len() as u64);
        })?;
        Ok(())
    }
}

fn bound_client(config: &DropExportConfig) -> Result<Client> {
    let builder = Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(CollectorResolver::new(Arc::new(SystemResolver))))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10));
    let builder = if let Some(interface) = &config.source_interface {
        #[cfg(target_os = "linux")]
        {
            builder.interface(interface)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = interface;
            anyhow::bail!("firewall drop export source interface requires Linux host mode");
        }
    } else {
        builder
    };
    builder
        .build()
        .context("initialize firewall drop export HTTP client")
}

fn exporting_hostname(system: &netcontrol_core::SystemConfig) -> Result<String> {
    let hostname = if system.hostname.is_empty() {
        fs::read_to_string("/proc/sys/kernel/hostname")
            .context("read exporting hostname")?
            .trim()
            .to_owned()
    } else {
        system.hostname.clone()
    };
    ensure!(!hostname.is_empty(), "exporting hostname is empty");
    if system.domain.is_empty() {
        return Ok(hostname);
    }
    let label = hostname
        .split_once('.')
        .map_or(hostname.as_str(), |(label, _)| label);
    ensure!(!label.is_empty(), "exporting hostname label is empty");
    let hostname = format!("{label}.{}", system.domain);
    ensure!(
        hostname.len() <= 253,
        "exporting hostname and domain exceed 253 characters"
    );
    Ok(hostname)
}

#[derive(Default)]
struct Generations {
    ruleset: String,
    number: u64,
}

impl Generations {
    fn event(&mut self, record: &DenyRecord, hostname: &str) -> Result<Value> {
        if self.ruleset != record.ruleset_id {
            self.number = self
                .number
                .checked_add(1)
                .context("drop export policy generations exhausted")?;
            self.ruleset.clone_from(&record.ruleset_id);
        }
        let timestamp = chrono::DateTime::from_timestamp_millis(record.timestamp_ms.try_into()?)
            .context("invalid drop timestamp")?;
        let mut uuid = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut uuid);
        uuid[6] = (uuid[6] & 15) | 0x40;
        uuid[8] = (uuid[8] & 63) | 0x80;
        let id = hex::encode(uuid);
        let rule_id = record.compiled_rule_index.map_or_else(
            || "default".to_owned(),
            |index| format!("generation:{}/rule:{index}", self.number),
        );
        let reason = match record.reason.as_str() {
            "policy" => "default-deny",
            "rule" | "spoof_block" => "rule-deny",
            _ => anyhow::bail!("unsupported captured drop reason"),
        };
        let mut event = json!({
            "event_id":format!("{}-{}-{}-{}-{}", &id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]),
            "timestamp":timestamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            "hostname":hostname,
            "interface":record.ingress.clone().unwrap_or_else(|| record.ingress_index.map_or_else(|| "unknown".into(), |index| format!("ifindex:{index}"))),
            "action":"DROP", "direction":"ingress",
            "ip_version":if record.source.is_ipv4() { 4 } else { 6 },
            "source":{"ip":record.source,"port":record.source_port},
            "destination":{"ip":record.destination,"port":record.destination_port},
            "protocol":record.protocol,"packet_bytes":record.packet_length,
            "rule_id":rule_id,"policy_generation":self.number,"reason":reason
        });
        if record.protocol == 6 {
            event["tcp_flags"] = json!(
                ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
                    .into_iter()
                    .enumerate()
                    .filter_map(|(bit, name)| {
                        record
                            .tcp_flags
                            .filter(|flags| flags & (1 << bit) != 0)
                            .map(|_| name)
                    })
                    .collect::<Vec<_>>()
            );
        }
        Ok(event)
    }
}

enum Outcome {
    Accepted,
    Split,
    Blocked(u16),
    Retry(Option<Duration>, String),
}

fn retry_after(value: &str) -> Option<Duration> {
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let deadline = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some(
        (deadline.with_timezone(&chrono::Utc) - chrono::Utc::now())
            .to_std()
            .unwrap_or(Duration::ZERO),
    )
}

async fn deliver(
    client: &Client,
    config: &DropExportConfig,
    authorization: HeaderValue,
    payload: &[u8],
) -> Result<Outcome> {
    let response = match client
        .post(&config.url)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload.to_vec())
        .send()
        .await
    {
        Ok(response) => response,
        // Reqwest errors can include the configured URL; never log arbitrary remote text.
        Err(_) => {
            let error = config.source_interface.as_ref().map_or_else(
                || "drop export transport failed".into(),
                |interface| format!("drop export transport failed on source interface {interface}"),
            );
            return Ok(Outcome::Retry(None, error));
        }
    };
    let code = response.status().as_u16();
    Ok(match code {
        204 => Outcome::Accepted,
        413 => Outcome::Split,
        429 => Outcome::Retry(
            response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(retry_after),
            "receiver returned HTTP 429".into(),
        ),
        500..=599 => Outcome::Retry(None, format!("receiver returned HTTP {code}")),
        _ => Outcome::Blocked(code),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcontrol_core::{Backend, Config, DropExportBatch, Simulator};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ScriptedResolver {
        calls: AtomicUsize,
        answers: Mutex<VecDeque<std::io::Result<Vec<SocketAddr>>>>,
    }

    impl ScriptedResolver {
        fn new(answers: Vec<std::io::Result<Vec<SocketAddr>>>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                answers: Mutex::new(answers.into()),
            })
        }
    }

    impl Resolve for ScriptedResolver {
        fn resolve(&self, _: Name) -> Resolving {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = self.answers.lock().unwrap().pop_front().unwrap();
            Box::pin(async move {
                tokio::task::yield_now().await;
                Ok(Box::new(answer?.into_iter()) as Addrs)
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn drop_export_dns_caches_address_sets_and_errors_for_one_hour() {
        let dual_stack = vec![
            "192.0.2.1:0".parse().unwrap(),
            "[2001:db8::1]:0".parse().unwrap(),
        ];
        let updated = vec!["192.0.2.2:0".parse().unwrap()];
        let upstream = ScriptedResolver::new(vec![
            Ok(dual_stack.clone()),
            Err(std::io::Error::other("synthetic DNS failure")),
            Ok(Vec::new()),
            Ok(updated.clone()),
            Ok(updated.clone()),
        ]);
        let resolver = Arc::new(CollectorResolver::new(upstream.clone()));
        for expected in [Some(dual_stack), None, None, Some(updated.clone())] {
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..32 {
                let resolver = resolver.clone();
                tasks.spawn(async move {
                    resolver
                        .resolve("collector.example".parse().unwrap())
                        .await
                        .map(|addresses| addresses.collect::<Vec<_>>())
                });
            }
            while let Some(answer) = tasks.join_next().await {
                let answer = answer.unwrap();
                match &expected {
                    Some(expected) => assert_eq!(&answer.unwrap(), expected),
                    None => assert!(answer.is_err()),
                }
            }
            let calls = upstream.calls.load(Ordering::SeqCst);
            if calls == 4 {
                break;
            }
            tokio::time::advance(Duration::from_secs(3600) - Duration::from_millis(1)).await;
            let _ = resolver.resolve("collector.example".parse().unwrap()).await;
            assert_eq!(upstream.calls.load(Ordering::SeqCst), calls);
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 4);
        let addresses = resolver
            .resolve("other-collector.example".parse().unwrap())
            .await
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(addresses, updated);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 5);
    }

    fn record() -> DenyRecord {
        serde_json::from_value(json!({
            "id":"","timestamp_ms":1796202000123u64,"chain":"forward","reason":"rule",
            "compiled_rule_index":2,"ruleset_id":"a".repeat(64),
            "source":"192.0.2.2","destination":"198.51.100.9","protocol":6,
            "source_port":42000,"destination_port":443,"ingress_index":2,
            "egress_index":3,"ingress":"lan0","egress":"wan0","packet_length":60,
            "tcp_flags":255,"tcp_payload_length":0,
            "tags":["tcp_finish","tcp_reset","ipv4_broadcast"]
        }))
        .unwrap()
    }

    #[test]
    fn drop_export_hostname_uses_configured_name_and_domain() {
        let mut system = netcontrol_core::SystemConfig {
            hostname: "firewall".into(),
            domain: "lab.example.test".into(),
            ..Default::default()
        };
        assert_eq!(
            exporting_hostname(&system).unwrap(),
            "firewall.lab.example.test"
        );
        system.domain.clear();
        assert_eq!(exporting_hostname(&system).unwrap(), "firewall");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drop_export_unmanaged_hostname_uses_kernel_name_and_configured_domain() {
        let kernel = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let mut system = netcontrol_core::SystemConfig::default();
        assert_eq!(exporting_hostname(&system).unwrap(), kernel.trim());
        system.domain = "lab.example.test".into();
        assert_eq!(
            exporting_hostname(&system).unwrap(),
            format!(
                "{}.lab.example.test",
                kernel.trim().split('.').next().unwrap()
            )
        );
    }

    #[test]
    fn drop_export_event_mapping_uuid_timestamp_flags_and_generations() {
        let mut generations = Generations::default();
        let mut record = record();
        let event = generations.event(&record, "synthetic-host").unwrap();
        assert_eq!(event["timestamp"], "2026-12-02T09:00:00.123000000Z");
        assert_eq!(
            event["tcp_flags"],
            json!(["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"])
        );
        assert_eq!(event["interface"], "lan0");
        assert_eq!(event["direction"], "ingress");
        assert_eq!(event["rule_id"], "generation:1/rule:2");
        assert_eq!(event["reason"], "rule-deny");
        let id = event["event_id"].as_str().unwrap();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
        let next = generations.event(&record, "synthetic-host").unwrap();
        assert_ne!(event["event_id"], next["event_id"]);
        assert_eq!(next["policy_generation"], 1);
        record.ruleset_id = "b".repeat(64);
        record.compiled_rule_index = None;
        record.reason = "policy".into();
        record.protocol = 17;
        record.source = "2001:db8::1".parse().unwrap();
        record.destination = "2001:db8::2".parse().unwrap();
        record.source_port = None;
        record.ingress = None;
        let next = generations.event(&record, "synthetic-host").unwrap();
        assert_eq!(next["policy_generation"], 2);
        assert_eq!(next["rule_id"], "default");
        assert_eq!(next["reason"], "default-deny");
        assert_eq!(next["ip_version"], 6);
        assert_eq!(next["source"]["port"], Value::Null);
        assert_eq!(next["interface"], "ifindex:2");
        assert!(next.get("tcp_flags").is_none());
        assert_eq!(retry_after("123"), Some(Duration::from_secs(123)));
        assert_eq!(
            retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO)
        );
        assert!(retry_after("invalid").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn drop_export_hour_windows_preserve_occurrences_and_relearn_on_restart() {
        let mut queue = DropQueue::new();
        let mut generations = Generations::default();
        let mut record = record();
        let first = generations.event(&record, "host").unwrap();
        queue.push(first.clone()).unwrap();
        record.source_port = Some(42001);
        record.packet_length = 100;
        record.timestamp_ms += 1000;
        let repeat = generations.event(&record, "host").unwrap();
        queue.push(repeat.clone()).unwrap();
        let (count, body) = queue.payload(500);
        assert_eq!(count, 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["events"],
            json!([first])
        );
        queue.ready.drain(..count);
        assert_eq!(queue.known.len(), 1);
        assert_eq!(queue.buffered.len(), 1);
        tokio::time::advance(Duration::from_secs(3599)).await;
        queue.release_completed();
        assert!(queue.ready.is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        queue.release_completed();
        let (_, first_hour) = queue.payload(500);
        assert_eq!(
            serde_json::from_slice::<Value>(&first_hour).unwrap()["events"],
            json!([repeat])
        );
        record.timestamp_ms += 3600000;
        let next_hour = generations.event(&record, "host").unwrap();
        queue.push(next_hour.clone()).unwrap();
        assert_eq!(queue.known.len(), 1);
        assert_eq!(queue.buffered.len(), 1);
        // A failed previous-hour batch keeps its original bytes/IDs while the next hour collects.
        assert_eq!(queue.payload(500).1, first_hour);
        tokio::time::advance(Duration::from_secs(3600)).await;
        queue.release_completed();
        assert_eq!(queue.payload(500), (1, first_hour));
        queue.ready.pop_front();
        assert_eq!(
            serde_json::from_slice::<Value>(&queue.payload(500).1).unwrap()["events"],
            json!([next_hour])
        );
        queue.ready.pop_front();
        assert!(queue.buffered.is_empty());
        assert_eq!(queue.known.len(), 1);

        record.tcp_flags = Some(2);
        queue
            .push(generations.event(&record, "host").unwrap())
            .unwrap();
        assert_eq!(queue.ready.len(), 1);
        assert_eq!(queue.known.len(), 2);
        let mut restarted = DropQueue::new();
        restarted
            .push(generations.event(&record, "host").unwrap())
            .unwrap();
        assert_eq!(restarted.ready.len(), 1);
        assert!(restarted.buffered.is_empty());
    }

    #[test]
    fn drop_export_exact_request_limits_and_memory_capacity() {
        let mut queue = DropQueue::new();
        let event = Generations::default().event(&record(), "host").unwrap();
        let mut maximum = event.clone();
        let available = REQUEST_BYTES_LIMIT - PAYLOAD_PREFIX.len() - PAYLOAD_SUFFIX.len();
        let base = serde_json::to_vec(&maximum).unwrap().len();
        maximum["padding"] = json!("");
        let overhead = serde_json::to_vec(&maximum).unwrap().len() - base;
        maximum["padding"] = json!("x".repeat(available - base - overhead));
        queue.push(maximum.clone()).unwrap();
        queue.push(event.clone()).unwrap();
        let (count, body) = queue.payload(500);
        assert_eq!(count, 1);
        assert_eq!(body.len(), 2 * 1024 * 1024);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["events"][0],
            maximum
        );
        maximum["padding"] = json!(format!("{}x", maximum["padding"].as_str().unwrap()));
        assert!(
            queue
                .push(maximum)
                .unwrap_err()
                .to_string()
                .contains("2 MiB")
        );

        let mut queue = DropQueue::new();
        let mut pair = Vec::new();
        for (port, size) in [(443, available / 2), (444, available - available / 2 - 1)] {
            let mut next = event.clone();
            next["destination"]["port"] = json!(port);
            next["padding"] = json!("");
            let base = serde_json::to_vec(&next).unwrap().len();
            next["padding"] = json!("x".repeat(size - base));
            pair.push(next.clone());
            queue.push(next).unwrap();
        }
        queue.push(event.clone()).unwrap();
        let (count, body) = queue.payload(500);
        assert_eq!(count, 2);
        assert_eq!(body.len(), 2 * 1024 * 1024);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["events"],
            json!(pair)
        );

        let mut queue = DropQueue::new();
        for port in 0..501u16 {
            let mut next = event.clone();
            next["destination"]["port"] = json!(port);
            queue.push(next).unwrap();
        }
        let (count, body) = queue.payload(500);
        assert_eq!(count, 500);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["events"]
                .as_array()
                .unwrap()
                .len(),
            500
        );
        queue.ready.drain(..count);
        assert_eq!(queue.payload(500).0, 1);
        queue.ready.clear();
        let encoded = serde_json::to_vec(&event).unwrap();
        for _ in 0..360_000 {
            queue.buffered.push_back(PendingEvent {
                body: encoded.clone(),
                window: Some(0),
            });
        }
        assert!(!queue.push(event).unwrap());
        assert_eq!(queue.len(), 360_000);
    }

    struct Fake {
        simulator: Simulator,
        drops: Arc<Mutex<VecDeque<DenyRecord>>>,
        generation: u64,
    }

    impl Backend for Fake {
        fn scope(&self) -> Result<String> {
            self.simulator.scope()
        }
        fn observe(&mut self, config: &Config) -> Result<Config> {
            self.simulator.observe(config)
        }
        fn apply(&mut self, before: &Config, after: &Config) -> Result<()> {
            if before.firewall.drop_export != after.firewall.drop_export {
                self.generation += 1;
            }
            self.simulator.apply(before, after)
        }
        fn runtime(&mut self, config: &Config) -> Result<Value> {
            self.simulator.runtime(config)
        }
        fn statistics(&mut self, config: &Config, path: &str, query: &str) -> Result<Value> {
            self.simulator.statistics(config, path, query)
        }
        fn repair(&mut self, config: &Config) -> Result<Value> {
            self.simulator.repair(config)
        }
        fn take_drop_exports(
            &mut self,
            _: &DropExportConfig,
            limit: usize,
        ) -> Result<DropExportBatch> {
            let mut queue = self.drops.lock().unwrap();
            let count = queue.len().min(limit);
            Ok(DropExportBatch {
                generation: self.generation,
                records: queue.drain(..count).collect(),
                discarded_records: 7,
            })
        }
    }

    fn configure(engine: &mut Engine, config: Option<DropExportConfig>) {
        let mut candidate = engine.saved_configuration().clone();
        candidate.firewall.drop_export = config;
        configure_candidate(engine, candidate);
    }

    fn configure_candidate(engine: &mut Engine, candidate: Config) {
        let body = serde_json::to_vec(&json!({"config":candidate,"base_revision":engine.committed_revision(),"confirm_timeout_seconds":30})).unwrap();
        let permissions = netcontrol_core::PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect::<Vec<_>>();
        let reply = engine.request(
            "POST",
            "/api/v1/transactions",
            "",
            "operator",
            &permissions,
            &body,
        );
        assert_eq!(reply.status, 202, "{}", reply.body);
        let id = reply.body["id"].as_str().unwrap();
        let reply = engine.request(
            "POST",
            &format!("/api/v1/transactions/{id}/confirm"),
            "",
            "operator",
            &permissions,
            b"",
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
    }

    async fn receiver(
        codes: Vec<u16>,
    ) -> (
        String,
        tokio::sync::mpsc::Receiver<(axum::http::HeaderMap, Value)>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            routing::post,
        };
        type Requests = tokio::sync::mpsc::Sender<(HeaderMap, Value)>;
        async fn receive(
            State((codes, requests)): State<(Arc<Mutex<VecDeque<u16>>>, Requests)>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> (StatusCode, HeaderMap) {
            requests.send((headers, body)).await.unwrap();
            let code = codes.lock().unwrap().pop_front().unwrap_or(204);
            if code == 0 {
                std::future::pending::<()>().await;
            }
            let mut headers = HeaderMap::new();
            if code == 429 {
                headers.insert("retry-after", HeaderValue::from_static("1"));
            }
            if code == 302 {
                headers.insert(
                    "location",
                    HeaderValue::from_static("http://127.0.0.1/forbidden"),
                );
            }
            (StatusCode::from_u16(code).unwrap(), headers)
        }
        let (sender, received) = tokio::sync::mpsc::channel(32);
        let app = Router::new()
            .route("/v1/firewall/drops", post(receive))
            .with_state((Arc::new(Mutex::new(VecDeque::from(codes))), sender));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/v1/firewall/drops",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (url, received, server)
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn drop_export_interface_binding_delivers_and_never_falls_back() {
        let (url, mut requests, server) = receiver(vec![]).await;
        let mut config = DropExportConfig {
            url,
            token_ref: "a".repeat(32),
            source_interface: Some("lo".into()),
        };
        let payload = br#"{"schema_version":1,"events":[]}"#;
        let header = HeaderValue::from_static("Bearer synthetic-token");
        assert!(matches!(
            deliver(
                &bound_client(&config).unwrap(),
                &config,
                header.clone(),
                payload
            )
            .await
            .unwrap(),
            Outcome::Accepted
        ));
        requests.recv().await.unwrap();
        config.source_interface = Some("drop-missing0".into());
        assert!(matches!(
            deliver(&bound_client(&config).unwrap(), &config, header, payload)
                .await
                .unwrap(),
            Outcome::Retry(_, _)
        ));
        assert!(requests.try_recv().is_err());
        server.abort();
        let _ = server.await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn drop_export_source_change_rebuilds_client_and_clears_pending() {
        let directory = tempfile::tempdir().unwrap();
        let drops = Arc::new(Mutex::new(VecDeque::from(vec![record()])));
        let engine = Arc::new(Mutex::new(
            Engine::open(
                &directory.path().join("state"),
                Box::new(Fake {
                    simulator: Simulator::new(),
                    drops: drops.clone(),
                    generation: 0,
                }),
            )
            .unwrap(),
        ));
        let manager =
            Manager::open(&directory.path().join("tokens"), engine.clone(), true).unwrap();
        let reference = manager
            .create_token(&mut engine.lock().unwrap(), "synthetic-source-token")
            .unwrap();
        let (url, mut requests, server) = receiver(vec![]).await;
        let mut config = DropExportConfig {
            url,
            token_ref: reference,
            source_interface: None,
        };
        {
            let mut engine = engine.lock().unwrap();
            let mut candidate = engine.saved_configuration().clone();
            candidate.interfaces = serde_json::from_value(json!([{
                "name":"drop-missing0","kind":"dummy","role":"lan",
                "mtu":1500,"up":true,"addresses":["192.0.2.1/24"]
            }]))
            .unwrap();
            candidate.firewall.drop_export = Some(config.clone());
            configure_candidate(&mut engine, candidate);
        }
        let (stop, receiver) = watch::channel(false);
        let worker = tokio::spawn(manager.clone().run(receiver));
        tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        config.source_interface = Some("drop-missing0".into());
        configure(&mut engine.lock().unwrap(), Some(config.clone()));
        drops.lock().unwrap().push_back(record());
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.status().unwrap()["failed_attempts"] == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(manager.status().unwrap()["state"], "backoff");
        assert!(requests.try_recv().is_err());
        config.source_interface = None;
        configure(&mut engine.lock().unwrap(), Some(config));
        drops.lock().unwrap().push_back(record());
        tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(manager.status().unwrap()["discarded"].as_u64().unwrap() >= 1);
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(manager.status().unwrap()["state"], "stopped");
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn drop_export_dns_is_bounded_when_every_batch_needs_a_new_connection() {
        let (url, mut requests, server) = receiver(vec![]).await;
        let mut url = reqwest::Url::parse(&url).unwrap();
        url.set_host(Some("collector.example")).unwrap();
        let host = format!("collector.example:{}", url.port().unwrap());
        let upstream = ScriptedResolver::new(vec![Ok(vec!["127.0.0.1:0".parse().unwrap()])]);
        let client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(CollectorResolver::new(upstream.clone())))
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let config = DropExportConfig {
            url: url.into(),
            token_ref: "a".repeat(32),
            source_interface: None,
        };
        for _ in 0..64 {
            let outcome = tokio::time::timeout(
                Duration::from_secs(2),
                deliver(
                    &client,
                    &config,
                    HeaderValue::from_static("Bearer synthetic-token"),
                    &serde_json::to_vec(&json!({"schema_version":1,"events":[]})).unwrap(),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(matches!(outcome, Outcome::Accepted));
            let (headers, _) = requests.recv().await.unwrap();
            assert_eq!(headers["host"], host);
        }
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn drop_export_http_response_contract_and_no_redirects() {
        let (url, mut requests, server) =
            receiver(vec![204, 400, 401, 403, 413, 429, 500, 200, 302]).await;
        let config = DropExportConfig {
            url,
            token_ref: "a".repeat(32),
            source_interface: None,
        };
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let payload = json!({"schema_version":1,"events":[Generations::default().event(&record(), "host").unwrap()]});
        for expected in [204, 400, 401, 403, 413, 429, 500, 200, 302] {
            let outcome = deliver(
                &client,
                &config,
                HeaderValue::from_static("Bearer synthetic-token"),
                &serde_json::to_vec(&payload).unwrap(),
            )
            .await
            .unwrap();
            match expected {
                204 => assert!(matches!(outcome, Outcome::Accepted)),
                413 => assert!(matches!(outcome, Outcome::Split)),
                429 => assert!(
                    matches!(outcome, Outcome::Retry(Some(delay), _) if delay == Duration::from_secs(1))
                ),
                500 => assert!(matches!(outcome, Outcome::Retry(None, _))),
                code => assert!(matches!(outcome, Outcome::Blocked(actual) if actual == code)),
            }
            let (headers, body) = requests.recv().await.unwrap();
            assert_eq!(headers["authorization"], "Bearer synthetic-token");
            assert_eq!(headers["content-type"], "application/json");
            assert_eq!(body, payload);
        }
        server.abort();
        let _ = server.await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn drop_export_worker_sends_first_now_and_repeats_after_one_hour() {
        let directory = tempfile::tempdir().unwrap();
        let drops = Arc::new(Mutex::new(VecDeque::from(vec![record()])));
        let engine = Arc::new(Mutex::new(
            Engine::open(
                &directory.path().join("state"),
                Box::new(Fake {
                    simulator: Simulator::new(),
                    drops: drops.clone(),
                    generation: 0,
                }),
            )
            .unwrap(),
        ));
        let manager =
            Manager::open(&directory.path().join("tokens"), engine.clone(), true).unwrap();
        let reference = manager
            .create_token(&mut engine.lock().unwrap(), "synthetic-token")
            .unwrap();
        let (url, mut requests, server) = receiver(vec![]).await;
        {
            let mut engine = engine.lock().unwrap();
            let mut candidate = engine.saved_configuration().clone();
            candidate.system.domain = "lab.example.test".into();
            candidate.firewall.drop_export = Some(DropExportConfig {
                url,
                token_ref: reference,
                source_interface: None,
            });
            configure_candidate(&mut engine, candidate);
        }
        let (stop, receiver) = watch::channel(false);
        let worker = tokio::spawn(manager.clone().run(receiver));
        let first = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap()
            .1;
        let expected_hostname =
            exporting_hostname(&engine.lock().unwrap().saved_configuration().system).unwrap();
        assert_eq!(first["events"][0]["hostname"], expected_hostname);
        let mut repeat = record();
        repeat.timestamp_ms += 1234;
        repeat.source_port = Some(42001);
        drops.lock().unwrap().push_back(repeat);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.status().unwrap()["buffered"] != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(manager.status().unwrap()["delivered"], 1);
        assert!(requests.try_recv().is_err());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(3598)).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(requests.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(2)).await;
        let hourly = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap()
            .1;
        assert_eq!(hourly["events"].as_array().unwrap().len(), 1);
        assert_ne!(
            hourly["events"][0]["event_id"],
            first["events"][0]["event_id"]
        );
        assert_eq!(
            hourly["events"][0]["timestamp"],
            "2026-12-02T09:00:01.357000000Z"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.status().unwrap()["queued"] != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(manager.status().unwrap()["known_patterns"], 1);
        {
            let mut engine = engine.lock().unwrap();
            let mut candidate = engine.saved_configuration().clone();
            candidate.system.domain = "other.example.test".into();
            configure_candidate(&mut engine, candidate);
        }
        drops.lock().unwrap().push_back(record());
        let renamed = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap()
            .1;
        let expected_hostname =
            exporting_hostname(&engine.lock().unwrap().saved_configuration().system).unwrap();
        assert_eq!(renamed["events"][0]["hostname"], expected_hostname);
        assert_eq!(
            hourly["events"][0]["hostname"],
            first["events"][0]["hostname"]
        );
        stop.send(true).unwrap();
        worker.await.unwrap().unwrap();
        server.abort();
        let _ = server.await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn drop_export_worker_retries_same_ids_splits_batches_and_stops() {
        let directory = tempfile::tempdir().unwrap();
        let drops = Arc::new(Mutex::new(VecDeque::from(
            (0..3)
                .map(|index| {
                    let mut record = record();
                    record.destination_port = Some(443 + index);
                    record
                })
                .collect::<Vec<_>>(),
        )));
        let engine = Arc::new(Mutex::new(
            Engine::open(
                &directory.path().join("state"),
                Box::new(Fake {
                    simulator: Simulator::new(),
                    drops,
                    generation: 0,
                }),
            )
            .unwrap(),
        ));
        let manager =
            Manager::open(&directory.path().join("tokens"), engine.clone(), true).unwrap();
        let reference = manager
            .create_token(&mut engine.lock().unwrap(), "synthetic-token")
            .unwrap();
        let (url, mut requests, server) = receiver(vec![429, 500, 413, 204, 204, 204]).await;
        configure(
            &mut engine.lock().unwrap(),
            Some(DropExportConfig {
                url,
                token_ref: reference,
                source_interface: None,
            }),
        );
        let (stop, receiver) = watch::channel(false);
        let worker = tokio::spawn(manager.clone().run(receiver));
        let mut batches = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), async {
            while manager.status().unwrap()["delivered"] != 3 {
                if let Ok(request) = requests.try_recv() {
                    batches.push(request.1);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        while let Ok(request) = requests.try_recv() {
            batches.push(request.1);
        }
        assert_eq!(batches.len(), 6);
        assert_eq!(batches[0], batches[1]);
        assert_eq!(batches[1], batches[2]);
        for index in 0..3 {
            assert_eq!(batches[3 + index]["events"][0], batches[0]["events"][index]);
        }
        assert_eq!(manager.status().unwrap()["capture_discarded"], 7);
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(manager.status().unwrap()["state"], "stopped");
        server.abort();
        let _ = server.await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn drop_export_reconfiguration_and_shutdown_cancel_inflight_without_retargeting() {
        let directory = tempfile::tempdir().unwrap();
        let drops = Arc::new(Mutex::new(VecDeque::from(vec![record()])));
        let engine = Arc::new(Mutex::new(
            Engine::open(
                &directory.path().join("state"),
                Box::new(Fake {
                    simulator: Simulator::new(),
                    drops: drops.clone(),
                    generation: 0,
                }),
            )
            .unwrap(),
        ));
        let manager =
            Manager::open(&directory.path().join("tokens"), engine.clone(), true).unwrap();
        let first = manager
            .create_token(&mut engine.lock().unwrap(), "first-synthetic-token")
            .unwrap();
        let second = manager
            .create_token(&mut engine.lock().unwrap(), "second-synthetic-token")
            .unwrap();
        let (url, mut requests, server) = receiver(vec![0, 204, 0, 204, 0]).await;
        configure(
            &mut engine.lock().unwrap(),
            Some(DropExportConfig {
                url: url.clone(),
                token_ref: first,
                source_interface: None,
            }),
        );
        let (stop, receiver) = watch::channel(false);
        let worker = tokio::spawn(manager.clone().run(receiver));
        let old = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        configure(&mut engine.lock().unwrap(), None);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.status().unwrap()["state"] != "disabled" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drops.lock().unwrap().push_back(record());
        let second_config = DropExportConfig {
            url,
            token_ref: second,
            source_interface: None,
        };
        configure(&mut engine.lock().unwrap(), Some(second_config.clone()));
        let new = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(new.0["authorization"], "Bearer second-synthetic-token");
        assert_ne!(
            old.1["events"][0]["event_id"],
            new.1["events"][0]["event_id"]
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.status().unwrap()["delivered"] != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut different = record();
        different.destination_port = Some(444);
        drops.lock().unwrap().push_back(different.clone());
        let interrupted = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        {
            let mut engine = engine.lock().unwrap();
            configure(&mut engine, None);
            configure(&mut engine, Some(second_config));
            different.destination_port = Some(445);
            drops.lock().unwrap().push_back(different);
        }
        let resumed = tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            interrupted.1["events"][0]["event_id"],
            resumed.1["events"][0]["event_id"]
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.status().unwrap()["delivered"] != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drops.lock().unwrap().push_back(record());
        tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(manager.status().unwrap()["discarded"], 3);
        assert_eq!(manager.status().unwrap()["queued"], 0);
        server.abort();
        let _ = server.await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn drop_export_auth_failure_blocks_retries_and_bounds_pending_queue() {
        let directory = tempfile::tempdir().unwrap();
        let drops = Arc::new(Mutex::new(VecDeque::from(vec![record()])));
        let engine = Arc::new(Mutex::new(
            Engine::open(
                &directory.path().join("state"),
                Box::new(Fake {
                    simulator: Simulator::new(),
                    drops: drops.clone(),
                    generation: 0,
                }),
            )
            .unwrap(),
        ));
        let manager =
            Manager::open(&directory.path().join("tokens"), engine.clone(), true).unwrap();
        let reference = manager
            .create_token(&mut engine.lock().unwrap(), "synthetic-token")
            .unwrap();
        let (url, mut requests, server) = receiver(vec![401]).await;
        configure(
            &mut engine.lock().unwrap(),
            Some(DropExportConfig {
                url,
                token_ref: reference,
                source_interface: None,
            }),
        );
        let (stop, receiver) = watch::channel(false);
        let worker = tokio::spawn(manager.clone().run(receiver));
        tokio::time::timeout(Duration::from_secs(2), requests.recv())
            .await
            .unwrap()
            .unwrap();
        drops.lock().unwrap().extend(vec![record(); 4500]);
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.status().unwrap()["queued"].as_u64().unwrap() < 3500 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let status = manager.status().unwrap();
        assert_eq!(status["state"], "blocked");
        assert_eq!(status["queued"], 4501);
        assert_eq!(status["buffered"], 4500);
        assert_eq!(status["known_patterns"], 1);
        assert_eq!(status["queue_limit"], 360_000);
        assert!(drops.lock().unwrap().is_empty());
        assert!(requests.try_recv().is_err());
        stop.send(true).unwrap();
        worker.await.unwrap().unwrap();
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn drop_export_token_api_permissions_validation_and_redaction() {
        use crate::http::{App, Authentication, Credential, router};
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let directory = tempfile::tempdir().unwrap();
        let engine = Arc::new(Mutex::new(
            Engine::open(&directory.path().join("state"), Box::new(Simulator::new())).unwrap(),
        ));
        let manager =
            Manager::open(&directory.path().join("tokens"), engine.clone(), true).unwrap();
        let mut app = App::new(
            engine.clone(),
            Authentication::Scoped(vec![
                Credential {
                    name: "reader".into(),
                    token_sha256: crate::identity::digest("reader"),
                    permissions: vec!["state.read".into()],
                },
                Credential {
                    name: "writer".into(),
                    token_sha256: crate::identity::digest("writer"),
                    permissions: vec!["firewall.write".into()],
                },
            ]),
            false,
        );
        crate::http::App::attach_drop_export(&mut app, manager.clone()).unwrap();
        let app = router(app);
        for (method, path, token, body, expected) in [
            (
                "POST",
                "/api/v1/services/drop-export/tokens",
                "",
                json!({"token":"synthetic-token"}),
                401,
            ),
            (
                "POST",
                "/api/v1/services/drop-export/tokens",
                "reader",
                json!({"token":"synthetic-token"}),
                403,
            ),
            (
                "GET",
                "/api/v1/services/drop-export/tokens",
                "writer",
                Value::Null,
                405,
            ),
            (
                "POST",
                "/api/v1/services/drop-export/tokens",
                "writer",
                json!({"token":"bad\nvalue"}),
                400,
            ),
            (
                "POST",
                "/api/v1/services/drop-export/tokens",
                "writer",
                json!({"token":"synthetic-token","extra":true}),
                400,
            ),
            (
                "POST",
                "/api/v1/services/drop-export/tokens",
                "writer",
                json!({"token":"synthetic-token"}),
                201,
            ),
            (
                "GET",
                "/api/v1/services/drop-export/status",
                "reader",
                Value::Null,
                200,
            ),
        ] {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(if body.is_null() {
                    Vec::new()
                } else {
                    serde_json::to_vec(&body).unwrap()
                }))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status().as_u16(), expected);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert!(!value.to_string().contains("synthetic-token"));
            if expected == 201 {
                assert!(valid_id(value["token_ref"].as_str().unwrap()));
            }
        }
        assert!(
            !fs::read_to_string(directory.path().join("state"))
                .unwrap()
                .contains("synthetic-token")
        );
        drop(manager);
        drop(app);
        let tokens = Tokens::open(&directory.path().join("tokens")).unwrap();
        let references = tokens.references().unwrap();
        assert_eq!(references.len(), 1);
        assert_eq!(
            &*tokens.get(references.first().unwrap()).unwrap(),
            "synthetic-token"
        );
    }
}
