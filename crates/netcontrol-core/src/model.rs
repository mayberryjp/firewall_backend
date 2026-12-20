use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

fn yes() -> bool {
    true
}
fn accept() -> String {
    "accept".into()
}

pub const FIREWALL_POLICY_RULE_LIMIT: usize = 320;
pub const FIREWALL_EXPANSION_LIMIT: usize = 20_480;
pub const FIREWALL_POLICY_METADATA_LIMIT: usize = 327_680;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub software: crate::SoftwareMetadata,
    pub ipv6_enabled: bool,
    pub ntp: NTPConfig,
    pub syslog: SyslogConfig,
    pub vnstat: VNStatConfig,
    pub mdns: crate::MDNSConfig,
    pub udp_broadcast_relay: crate::UDPBroadcastRelayConfig,
    pub bgp: crate::BGPConfig,
    pub mqtt: MQTTConfig,
    pub discord: DiscordConfig,
    pub system: SystemConfig,
    pub sando: crate::SandoConfig,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dynamic_dns: Vec<crate::DynamicDNSConfig>,
    pub gateway_monitors: Vec<GatewayMonitor>,
    pub interfaces: Vec<Interface>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub dhcp_clients: BTreeMap<String, DHCPClientConfig>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub dns: BTreeMap<String, DNSConfig>,
    pub routes: Vec<Route>,
    #[serde(skip_serializing_if = "BlackholeConfig::is_default")]
    pub blackhole: BlackholeConfig,
    pub firewall: Firewall,
    pub softflowd: Vec<SoftflowdConfig>,
    pub kernel: KernelConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlackholeConfig {
    #[serde(skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub name: String,
    pub action: String,
}

impl Default for BlackholeConfig {
    fn default() -> Self {
        Self {
            metadata: Default::default(),
            name: String::new(),
            action: "blackhole".into(),
        }
    }
}

impl BlackholeConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub fn configured(&self) -> bool {
        !self.name.is_empty()
    }
    pub fn targets(&self, interface: &str) -> bool {
        self.configured() && self.name == interface
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SystemConfig {
    pub hostname: String,
    /// Display/reporting domain: never applied to the host, resolver or search domains.
    pub domain: String,
    pub timezone: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscordConfig {
    pub enabled: bool,
    pub notify_broadcast: bool,
    pub notify_tcp_closures: bool,
    pub webhook_ref: String,
}

impl DiscordConfig {
    pub fn should_notify_drop(&self, record: &crate::DenyRecord) -> bool {
        self.enabled
            && record.matches_traffic_categories(self.notify_broadcast, self.notify_tcp_closures)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.webhook_ref.is_empty()
                || (self.webhook_ref.len() == 32
                    && self
                        .webhook_ref
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))),
            "Discord webhook_ref must be empty or a 32-character lowercase hexadecimal reference"
        );
        ensure!(
            !self.enabled || !self.webhook_ref.is_empty(),
            "enabled Discord alerts require webhook_ref"
        );
        Ok(())
    }
}

impl SystemConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.hostname.is_empty() || valid_hostname(&self.hostname),
            "hostname must be empty (unmanaged) or a lowercase RFC 1123 label of 1..63 letters, digits and hyphens that neither starts nor ends with a hyphen"
        );
        ensure!(
            self.domain.is_empty() || valid_domain_name(&self.domain),
            "domain must be empty or a lowercase DNS name of dot-separated labels (letters, digits, hyphens) without a trailing dot, at most 253 characters"
        );
        ensure!(
            self.hostname.is_empty()
                || self.domain.is_empty()
                || self.hostname.len() + 1 + self.domain.len() <= 253,
            "hostname and domain together must not exceed 253 characters"
        );
        ensure!(
            self.timezone.is_empty() || valid_timezone_name(&self.timezone),
            "timezone must be empty (unmanaged) or an IANA zone name such as UTC or America/New_York"
        );
        Ok(())
    }
}

pub fn valid_hostname(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Dot-separated lowercase hostname labels; a bare IP address is not a domain.
pub fn valid_domain_name(name: &str) -> bool {
    name.len() <= 253
        && !name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && name.split('.').all(valid_hostname)
}

/// Shape only: whether the zone exists on the host is checked by the host system manager.
pub fn valid_timezone_name(name: &str) -> bool {
    name.len() <= 64
        && name.split('/').count() <= 3
        && name.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'))
        })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MQTTConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub username: String,
    pub password_ref: String,
    pub source_interface: String,
    pub interval_seconds: u64,
}

impl Default for MQTTConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            username: String::new(),
            password_ref: String::new(),
            source_interface: String::new(),
            interval_seconds: 60,
        }
    }
}

impl MQTTConfig {
    pub fn broker(&self) -> Result<(String, u16, bool)> {
        let endpoint = url::Url::parse(&self.endpoint)?;
        ensure!(
            matches!(endpoint.scheme(), "mqtt" | "mqtts")
                && endpoint.host_str().is_some()
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && matches!(endpoint.path(), "" | "/")
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "MQTT endpoint must be mqtt://host[:port] or mqtts://host[:port], without credentials, path or query"
        );
        let tls = endpoint.scheme() == "mqtts";
        let port = endpoint.port().unwrap_or(if tls { 8883 } else { 1883 });
        ensure!(port != 0, "MQTT broker port must be nonzero");
        let host = match endpoint
            .host()
            .ok_or_else(|| anyhow::anyhow!("MQTT broker host is missing"))?
        {
            url::Host::Ipv6(address) => address.to_string(),
            host => host.to_string(),
        };
        Ok((host, port, tls))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectMetadata {
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
}

impl ObjectMetadata {
    pub fn is_empty(&self) -> bool {
        self.display_name.is_empty() && self.description.is_empty()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.display_name.chars().count() <= 128
                && !self.display_name.chars().any(char::is_control)
                && (self.display_name.is_empty() || !self.display_name.trim().is_empty()),
            "display_name must be empty or 1..128 characters without control characters or only whitespace"
        );
        ensure!(
            self.description.chars().count() <= 2048
                && !self.description.chars().any(|character| {
                    character.is_control() && !matches!(character, '\n' | '\t')
                }),
            "description must be at most 2048 characters without control characters other than newline/tab"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub name: String,
    pub kind: String,
    pub role: String,
    pub mtu: i64,
    pub up: bool,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dhcp_relay: DHCPRelayConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<WireGuard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<VLAN>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuard {
    pub key_ref: String,
    pub listen_port: i64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub uplink_interface: Option<String>,
    #[serde(default)]
    pub peers: Vec<Peer>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive_seconds: i64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VLAN {
    pub parent: String,
    pub id: i64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DHCPRelayConfig {
    #[serde(skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub enabled: bool,
    pub servers: Vec<String>,
}

pub fn dhcp_relay_address(addresses: &[String]) -> Result<std::net::Ipv4Addr> {
    let mut addresses: Vec<_> = addresses.iter().collect();
    addresses.sort();
    for prefix in addresses {
        let (ip, _) = canonical_prefix(prefix, false)?;
        if let IpAddr::V4(address) = ip
            && global_unicast(ip)
            && address.octets()[0] != 0
        {
            return Ok(address);
        }
    }
    bail!("DHCP relay requires a unicast IPv4 address")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DHCPClientConfig {
    #[serde(skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub client_id: String,
    pub hostname: String,
    pub route_metric: u32,
    pub use_default_route: bool,
    pub use_mtu: bool,
    pub use_domains: String,
}
impl Default for DHCPClientConfig {
    fn default() -> Self {
        Self {
            metadata: ObjectMetadata::default(),
            client_id: String::new(),
            hostname: String::new(),
            route_metric: 0,
            use_default_route: true,
            use_mtu: false,
            use_domains: "no".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DNSConfig {
    #[serde(skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub servers: Vec<String>,
    pub domains: Vec<DNSDomain>,
    /// Drop DNS servers learned from DHCP while at least one server is configured here.
    pub override_dhcp_dns: bool,
}

impl Default for DNSConfig {
    fn default() -> Self {
        Self {
            metadata: Default::default(),
            servers: Vec::new(),
            domains: Vec::new(),
            override_dhcp_dns: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DNSDomain {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub name: String,
    pub route_only: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub health_monitor: Option<String>,
    pub destination: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    pub interface: String,
    pub table: i64,
    pub metric: i64,
}

fn present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Firewall {
    pub rpf_mode: RpfMode,
    #[serde(default = "yes")]
    pub drop_logging_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drop_export: Option<crate::DropExportConfig>,
    #[serde(default = "yes")]
    pub allow_all_icmp: bool,
    #[serde(default = "accept")]
    pub policy: String,
    pub rules: Vec<FirewallRule>,
    pub nat: NAT,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policies: Option<FirewallPolicies>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<InputFirewall>,
}
impl Default for Firewall {
    fn default() -> Self {
        Self {
            rpf_mode: RpfMode::default(),
            drop_logging_enabled: true,
            drop_export: None,
            allow_all_icmp: true,
            policy: accept(),
            rules: vec![],
            nat: NAT::default(),
            policies: None,
            input: None,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpfMode {
    #[default]
    Disabled,
    Loose,
    Strict,
}

impl RpfMode {
    pub fn kernel_value(self) -> &'static str {
        match self {
            Self::Disabled => "0",
            Self::Strict => "1",
            Self::Loose => "2",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct NAT {
    pub masquerade: Vec<MasqueradeRule>,
    pub destination_rewrite: Vec<DestinationRewriteRule>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationRewriteRule {
    #[serde(default)]
    pub origin: RuleOrigin,
    #[serde(default)]
    pub import_source: Option<String>,
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub out_interface: String,
    pub protocol: String,
    pub destination_port: u16,
    pub target_interface: String,
    pub target_address: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueradeRule {
    #[serde(default)]
    pub origin: RuleOrigin,
    #[serde(default)]
    pub import_source: Option<String>,
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub family: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    pub out_interface: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    #[serde(default)]
    pub origin: RuleOrigin,
    #[serde(default)]
    pub import_source: Option<String>,
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub destination: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_ports: Vec<i64>,
    pub action: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterProtocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

impl FilterProtocol {
    pub fn parse(value: &str) -> Result<Self> {
        Ok(match value {
            "" => Self::Any,
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "icmp" => Self::Icmp,
            "icmpv6" => Self::Icmpv6,
            _ => anyhow::bail!("filter protocol must be empty, tcp, udp, icmp or icmpv6"),
        })
    }

    pub fn number(self) -> Option<u8> {
        match self {
            Self::Any => None,
            Self::Tcp => Some(6),
            Self::Udp => Some(17),
            Self::Icmp => Some(1),
            Self::Icmpv6 => Some(58),
        }
    }

    pub fn matches_family(self, address: IpAddr) -> bool {
        match self {
            Self::Icmp => address.is_ipv4(),
            Self::Icmpv6 => address.is_ipv6(),
            _ => true,
        }
    }

    pub fn validate_ports(self, ports: &[i64]) -> Result<()> {
        ensure!(ports.len() <= 32, "at most 32 destination ports");
        ensure!(
            ports.is_empty() || matches!(self, Self::Tcp | Self::Udp),
            "destination ports require tcp/udp"
        );
        let mut unique = BTreeSet::new();
        for port in ports {
            ensure!(
                (1..=65535).contains(port) && unique.insert(port),
                "invalid or duplicate destination port"
            );
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallPolicies {
    pub hosts: Vec<FirewallHost>,
    pub interfaces: Vec<InterfacePolicy>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallHost {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    #[serde(default)]
    pub origin: RuleOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sando_source: Option<String>,
    pub id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub policy: String,
    #[serde(default)]
    pub rules: Vec<HostPolicyRule>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfacePolicy {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub interface: String,
    #[serde(default)]
    pub rules: Vec<HostPolicyRule>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputFirewall {
    pub policy: String,
    #[serde(default)]
    pub interfaces: Vec<InterfacePolicy>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicyRule {
    #[serde(default)]
    pub origin: RuleOrigin,
    #[serde(default)]
    pub import_source: Option<String>,
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub out_interface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub destination_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub destination: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_ports: Vec<i64>,
    pub action: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOrigin {
    #[default]
    Manual,
    Import,
    System,
    Inherited,
}

impl RuleOrigin {
    fn validate_source(self, source: Option<&str>) -> Result<()> {
        if self == Self::Import {
            ensure!(
                source.is_some_and(|source| !source.is_empty()
                    && source.len() <= 64
                    && source.as_bytes()[0].is_ascii_lowercase()
                    && source.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'_' | b'-'))),
                "import rules require import_source matching [a-z][a-z0-9_-]{{0,63}}"
            );
        } else {
            ensure!(
                source.is_none(),
                "import_source is only valid for origin import"
            );
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct NTPConfig {
    #[serde(skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub enabled: bool,
    pub servers: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SyslogConfig {
    #[serde(skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub enabled: bool,
    pub servers: Vec<SyslogServer>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogServer {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub host: String,
    pub port: i64,
    pub transport: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct VNStatConfig {
    #[serde(skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub enabled: bool,
    pub collector: Option<String>,
}
impl VNStatConfig {
    pub fn validate(&self, ipv6_enabled: bool) -> Result<()> {
        if let Some(collector) = &self.collector {
            let address: std::net::SocketAddr = collector.parse().map_err(|_| {
                anyhow::anyhow!("vnstat collector must be an IP:port socket address")
            })?;
            ensure!(
                address.port() != 0
                    && !address.ip().is_unspecified()
                    && !address.ip().is_multicast()
                    && address.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                    && (ipv6_enabled || address.is_ipv4()),
                "vnstat collector requires a unicast destination, nonzero port and enabled address family"
            );
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftflowdConfig {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub name: String,
    pub enabled: bool,
    pub interface: String,
    pub collector: String,
    pub export_version: i64,
    pub sampling_rate: i64,
    #[serde(default = "default_flow_message_size")]
    pub max_message_size: i64,
    pub max_flows: i64,
    pub snaplen: i64,
    pub promiscuous: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub capture_filter: String,
    #[serde(default)]
    pub timeouts: BTreeMap<String, i64>,
}
fn default_flow_message_size() -> i64 {
    1200
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct KernelConfig {
    pub namespace: BTreeMap<String, String>,
    pub host: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rps: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rfs: Option<crate::RfsConfig>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub offloads: crate::NicOffloads,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayMode {
    #[default]
    Explicit,
    Dhcp,
}

impl GatewayMode {
    fn is_explicit(&self) -> bool {
        *self == Self::Explicit
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayMonitor {
    #[serde(default, skip_serializing_if = "ObjectMetadata::is_empty")]
    pub metadata: ObjectMetadata,
    pub name: String,
    pub enabled: bool,
    pub interface: String,
    #[serde(default, skip_serializing_if = "GatewayMode::is_explicit")]
    pub mode: GatewayMode,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub routing_table: i64,
    #[serde(default)]
    pub probe_interval_ms: i64,
    #[serde(default)]
    pub loss_timeout_ms: i64,
    #[serde(default)]
    pub window_ms: i64,
    #[serde(default)]
    pub latency_threshold_ms: i64,
    #[serde(default)]
    pub loss_threshold_percent: i64,
    #[serde(default)]
    pub rtt_variation_threshold_ms: i64,
    #[serde(default)]
    pub failure_hold_ms: i64,
    #[serde(default)]
    pub recovery_hold_ms: i64,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

pub fn valid_interface_name(s: &str) -> bool {
    !["lo", ".", ".."].contains(&s) && valid_name(s, 15, true)
}
fn valid_name(s: &str, max: usize, dots: bool) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || (dots && c == b'.'))
}
pub fn canonical_ip(s: &str) -> Result<IpAddr> {
    let ip: IpAddr = s.parse()?;
    ensure!(
        ip.to_string() == s && !matches!(ip,IpAddr::V6(a) if a.to_ipv4_mapped().is_some()),
        "non-canonical IP address {s:?}"
    );
    Ok(ip)
}
pub fn global_unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(a) => !a.is_link_local() && a.octets() != [255, 255, 255, 255],
            IpAddr::V6(a) => a.segments()[0] & 0xffc0 != 0xfe80,
        }
}
pub fn canonical_prefix(s: &str, network: bool) -> Result<(IpAddr, u8)> {
    let (text, bits) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid IP prefix {s:?}"))?;
    let ip = canonical_ip(text)?;
    let bits: u8 = bits.parse()?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    ensure!(
        bits <= width && format!("{ip}/{bits}") == s,
        "non-canonical IP prefix {s:?}"
    );
    if network {
        ensure!(masked(ip, bits) == ip, "non-canonical network prefix {s:?}");
    }
    Ok((ip, bits))
}
fn masked(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => IpAddr::V4(
            (u32::from(a)
                & if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                })
            .into(),
        ),
        IpAddr::V6(a) => IpAddr::V6(
            (u128::from(a)
                & if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                })
            .into(),
        ),
    }
}
fn contains(prefix: &str, ip: IpAddr) -> bool {
    canonical_prefix(prefix, true)
        .is_ok_and(|(a, b)| a.is_ipv4() == ip.is_ipv4() && masked(ip, b) == a)
}
fn valid_host(host: &str) -> bool {
    if let Ok(a) = canonical_ip(host) {
        return global_unicast(a) || a.is_loopback();
    }
    !host.is_empty()
        && host.len() <= 253
        && !host.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
fn socket(s: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = s.parse()?;
    canonical_ip(&addr.ip().to_string())?;
    ensure!(
        addr.port() != 0 && addr.to_string() == s && !s.contains('%'),
        "endpoint must be canonical numeric IP:port"
    );
    Ok(addr)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireGuardEndpoint {
    Numeric(SocketAddr),
    Dns { host: String, port: u16 },
}

impl WireGuardEndpoint {
    pub fn parse(value: &str) -> Result<Option<Self>> {
        if value.is_empty() {
            return Ok(None);
        }
        if let Ok(address) = socket(value) {
            ensure!(
                !address.ip().is_unspecified() && !address.ip().is_multicast(),
                "invalid WireGuard endpoint address"
            );
            return Ok(Some(Self::Numeric(address)));
        }
        let (host, port) = value
            .rsplit_once(':')
            .context("WireGuard endpoint requires host:port")?;
        let number: u16 = port.parse().context("invalid WireGuard endpoint port")?;
        ensure!(
            valid_host(host)
                && host.parse::<IpAddr>().is_err()
                && number != 0
                && number.to_string() == port,
            "WireGuard endpoint requires a canonical IP:port or lowercase DNS name:port"
        );
        Ok(Some(Self::Dns {
            host: host.into(),
            port: number,
        }))
    }
}
fn action(s: &str) -> bool {
    matches!(s, "accept" | "drop")
}

impl Config {
    fn metadata_values(&self) -> Vec<&ObjectMetadata> {
        let mut values = vec![
            &self.bgp.metadata,
            &self.ntp.metadata,
            &self.syslog.metadata,
            &self.vnstat.metadata,
        ];
        values.extend(self.bgp.neighbors.iter().map(|n| &n.metadata));
        for server in &self.syslog.servers {
            values.push(&server.metadata);
        }
        for interface in &self.interfaces {
            values.extend([&interface.metadata, &interface.dhcp_relay.metadata]);
            if let Some(wireguard) = &interface.wireguard {
                values.extend(wireguard.peers.iter().map(|peer| &peer.metadata));
            }
        }
        values.extend(self.dhcp_clients.values().map(|client| &client.metadata));
        for dns in self.dns.values() {
            values.push(&dns.metadata);
            values.extend(dns.domains.iter().map(|domain| &domain.metadata));
        }
        values.extend(self.routes.iter().map(|route| &route.metadata));
        values.push(&self.blackhole.metadata);
        values.extend(self.firewall.rules.iter().map(|rule| &rule.metadata));
        values.extend(
            self.firewall
                .nat
                .masquerade
                .iter()
                .map(|rule| &rule.metadata),
        );
        values.extend(
            self.firewall
                .nat
                .destination_rewrite
                .iter()
                .map(|rule| &rule.metadata),
        );
        if let Some(policies) = &self.firewall.policies {
            for host in &policies.hosts {
                values.push(&host.metadata);
                values.extend(host.rules.iter().map(|rule| &rule.metadata));
            }
            for interface in &policies.interfaces {
                values.push(&interface.metadata);
                values.extend(interface.rules.iter().map(|rule| &rule.metadata));
            }
        }
        if let Some(input) = &self.firewall.input {
            for interface in &input.interfaces {
                values.push(&interface.metadata);
                values.extend(interface.rules.iter().map(|rule| &rule.metadata));
            }
        }
        values.extend(self.softflowd.iter().map(|exporter| &exporter.metadata));
        values.extend(self.dynamic_dns.iter().map(|entry| &entry.metadata));
        values.push(&self.mdns.metadata);
        values.push(&self.udp_broadcast_relay.metadata);
        values.extend(
            self.udp_broadcast_relay
                .instances
                .iter()
                .map(|instance| &instance.metadata),
        );
        values.extend(
            self.gateway_monitors
                .iter()
                .map(|monitor| &monitor.metadata),
        );
        values
    }

    pub fn operational_value(&self) -> Result<serde_json::Value> {
        fn strip(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(object) => {
                    if object.contains_key("origin") && object.contains_key("import_source") {
                        object.remove("origin");
                        object.remove("import_source");
                    }
                    if object.get("metadata").is_some_and(|metadata| {
                        metadata.get("display_name").is_some()
                            && metadata.get("description").is_some()
                    }) {
                        object.remove("metadata");
                    }
                    for child in object.values_mut() {
                        strip(child);
                    }
                }
                serde_json::Value::Array(array) => {
                    for child in array {
                        strip(child);
                    }
                }
                _ => {}
            }
        }
        let mut value = serde_json::to_value(self)?;
        if self.mdns.publishing.enabled && self.mdns.publishing.hostname.is_empty() {
            value["mdns"]["publishing"]["hostname"] = serde_json::json!(self.system.hostname);
        }
        value.as_object_mut().unwrap().remove("mqtt");
        value.as_object_mut().unwrap().remove("discord");
        value.as_object_mut().unwrap().remove("software");
        value.as_object_mut().unwrap().remove("system");
        value.as_object_mut().unwrap().remove("dynamic_dns");
        value.as_object_mut().unwrap().remove("sando");
        if let Some(hosts) = value
            .get_mut("firewall")
            .and_then(|firewall| firewall.get_mut("policies"))
            .and_then(|policies| policies.get_mut("hosts"))
            .and_then(serde_json::Value::as_array_mut)
        {
            for host in hosts {
                if let Some(object) = host.as_object_mut() {
                    object.remove("sando_source");
                    object.remove("origin");
                }
            }
        }
        strip(&mut value);
        if let Some(routes) = value["routes"].as_array_mut() {
            routes.retain(|route| route["enabled"] == true);
        }
        if let Some(interfaces) = value["interfaces"].as_array_mut() {
            for interface in interfaces {
                if let Some(peers) = interface
                    .get_mut("wireguard")
                    .and_then(|wireguard| wireguard.get_mut("peers"))
                    .and_then(serde_json::Value::as_array_mut)
                {
                    peers.retain(|peer| peer["enabled"] == true);
                }
            }
        }
        Ok(value)
    }

    pub fn empty() -> Self {
        Self::default()
    }
    pub fn same_settings(&self, other: &Self) -> bool {
        let mut left = self.normalized();
        let mut right = other.normalized();
        left.software = Default::default();
        right.software = Default::default();
        left == right
    }
    pub fn normalize(&mut self) {
        self.bgp.neighbors.sort_by(|a, b| a.name.cmp(&b.name));
        self.mdns.normalize();
        self.udp_broadcast_relay.normalize();
        self.dynamic_dns.sort_by(|a, b| a.name.cmp(&b.name));
        self.ntp.servers.sort();
        self.syslog
            .servers
            .sort_by_key(|s| format!("{}:{}:{}", s.transport, s.host, s.port));
        self.gateway_monitors.sort_by(|a, b| a.name.cmp(&b.name));
        for m in &mut self.gateway_monitors {
            m.normalize();
        }
        self.softflowd.sort_by(|a, b| a.name.cmp(&b.name));
        for l in &mut self.interfaces {
            l.addresses.sort();
            l.dhcp_relay.servers.sort();
            if let Some(w) = &mut l.wireguard {
                for p in &mut w.peers {
                    p.allowed_ips.sort();
                }
                w.peers.sort_by(|a, b| a.public_key.cmp(&b.public_key));
            }
        }
        for dns in self.dns.values_mut() {
            dns.domains
                .sort_by(|a, b| a.name.cmp(&b.name).then(a.route_only.cmp(&b.route_only)));
        }
        self.interfaces.sort_by(|a, b| a.name.cmp(&b.name));
        self.routes
            .sort_by_key(|r| format!("{}/{}/{}", r.table, r.destination, r.metric));
        for rule in &mut self.firewall.rules {
            rule.destination_ports.sort();
        }
        if let Some(p) = &mut self.firewall.policies {
            p.hosts.sort_by(|a, b| a.id.cmp(&b.id));
            p.interfaces.sort_by(|a, b| a.interface.cmp(&b.interface));
            for h in &mut p.hosts {
                h.addresses.sort();
                for r in &mut h.rules {
                    r.destination_ports.sort();
                }
            }
            for i in &mut p.interfaces {
                for r in &mut i.rules {
                    r.destination_ports.sort();
                }
            }
        }
        if let Some(input) = &mut self.firewall.input {
            input
                .interfaces
                .sort_by(|first, second| first.interface.cmp(&second.interface));
            for interface in &mut input.interfaces {
                for rule in &mut interface.rules {
                    rule.destination_ports.sort();
                }
            }
        }
    }
    pub fn normalized(&self) -> Self {
        let mut c = self.clone();
        c.normalize();
        c
    }
    pub fn validate(&self) -> Result<()> {
        self.software.validate()?;
        if let Some(export) = &self.firewall.drop_export {
            ensure!(
                self.firewall.drop_logging_enabled,
                "firewall drop export requires drop_logging_enabled"
            );
            export.validate(self.ipv6_enabled)?;
            if let Some(source) = &export.source_interface {
                ensure!(
                    self.interfaces
                        .iter()
                        .any(|interface| interface.name == *source && interface.up),
                    "firewall drop export requires an up managed source interface"
                );
            }
        }
        self.sando.validate()?;
        self.bgp.validate(self)?;
        self.mdns.validate(self)?;
        self.udp_broadcast_relay.validate(self)?;
        crate::dynamic_dns::validate(self)?;
        self.discord.validate()?;
        self.system.validate()?;
        let mqtt = &self.mqtt;
        ensure!(
            (10..=3600).contains(&mqtt.interval_seconds)
                && mqtt.endpoint.len() <= 1024
                && mqtt.username.len() <= 256
                && !mqtt.username.chars().any(char::is_control)
                && (mqtt.password_ref.is_empty()
                    || (mqtt.password_ref.len() == 32
                        && mqtt
                            .password_ref
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())))
                && (mqtt.source_interface.is_empty()
                    || crate::valid_interface_name(&mqtt.source_interface)),
            "invalid MQTT interval (10..3600 seconds), endpoint, username, password reference or source interface"
        );
        if !mqtt.endpoint.is_empty() {
            mqtt.broker()?;
            ensure!(
                self.ipv6_enabled || !mqtt.endpoint.contains('['),
                "IPv6 MQTT endpoint requires ipv6_enabled"
            );
        }
        ensure!(
            mqtt.password_ref.is_empty() || !mqtt.username.is_empty(),
            "MQTT password requires a username"
        );
        if mqtt.enabled {
            ensure!(
                !mqtt.endpoint.is_empty(),
                "enabled MQTT streaming requires endpoint"
            );
            ensure!(
                self.interfaces
                    .iter()
                    .any(|interface| interface.name == mqtt.source_interface && interface.up),
                "enabled MQTT streaming requires an up managed source interface"
            );
        }
        for metadata in self.metadata_values() {
            metadata.validate()?;
        }
        ensure!(
            self.ntp.servers.len() <= 8 && (!self.ntp.enabled || !self.ntp.servers.is_empty()),
            "NTP requires 1..8 servers when enabled"
        );
        let mut seen = BTreeSet::new();
        for h in &self.ntp.servers {
            ensure!(
                valid_host(h) && seen.insert(h),
                "invalid or duplicate NTP server {h:?}"
            );
        }
        ensure!(
            self.syslog.servers.len() <= 8
                && (!self.syslog.enabled || !self.syslog.servers.is_empty()),
            "syslog requires 1..8 servers when enabled"
        );
        let mut destinations = BTreeSet::new();
        for s in &self.syslog.servers {
            ensure!(
                valid_host(&s.host)
                    && (1..=65535).contains(&s.port)
                    && ["udp", "tcp", "tls"].contains(&s.transport.as_str())
                    && destinations.insert((&s.host, s.port, &s.transport)),
                "invalid or duplicate syslog destination"
            );
        }
        self.vnstat.validate(self.ipv6_enabled)?;
        self.kernel.validate()?;
        for key in self.kernel.rps.keys() {
            let (name, _) = crate::rps_target(key)?;
            ensure!(
                self.interfaces.iter().any(|link| link.name == name
                    && matches!(link.kind.as_str(), "ethernet" | "wireguard")),
                "RPS requires a managed physical Ethernet or WireGuard interface; VLAN and other virtual links are unsupported"
            );
        }
        let rfs_queues = self.kernel.rfs.iter().flat_map(|rfs| rfs.queues.iter());
        for (key, count) in rfs_queues {
            let (name, _) = crate::rps_target(key)?;
            ensure!(
                self.interfaces
                    .iter()
                    .any(|link| link.name == name && link.kind == "ethernet"),
                "RFS requires a managed physical Ethernet interface"
            );
            ensure!(
                *count == 0 || self.kernel.rps.get(key).is_some_and(|mask| mask != "0"),
                "positive RFS queue counts require an explicit nonzero RPS mask on the same queue"
            );
        }
        for name in self.kernel.offloads.keys() {
            ensure!(
                self.interfaces
                    .iter()
                    .any(|link| link.name == *name && link.kind == "ethernet"),
                "NIC offloads require a managed physical Ethernet interface"
            );
        }
        let mut names = BTreeSet::new();
        let mut vlan_ids = BTreeSet::new();
        let mut relay_addresses = BTreeSet::new();
        for l in &self.interfaces {
            ensure!(
                l.kind != "loopback",
                "loopback interfaces are read-only and cannot appear in managed configuration"
            );
            ensure!(
                valid_interface_name(&l.name) && names.insert(&l.name),
                "invalid or duplicate interface name {:?}",
                l.name
            );
            ensure!(
                ["wan", "lan", "unassigned"].contains(&l.role.as_str()),
                "interface {}: role must be wan, lan or unassigned; loopback is reserved for read-only loopback interfaces",
                l.name
            );
            ensure!(
                ["ethernet", "dummy", "wireguard", "vlan"].contains(&l.kind.as_str()),
                "supported kinds are ethernet, dummy, wireguard, and vlan"
            );
            ensure!((1280..=65535).contains(&l.mtu), "MTU must be 1280..65535");
            let mut addresses = BTreeSet::new();
            for a in &l.addresses {
                let (ip, _) = canonical_prefix(a, false)?;
                ensure!(
                    global_unicast(ip) && addresses.insert(a),
                    "invalid or duplicate interface address"
                );
            }
            match (&l.wireguard, l.kind.as_str()) {
                (Some(w), "wireguard") => {
                    if let Some(uplink) = &w.uplink_interface {
                        ensure!(
                            valid_interface_name(uplink)
                                && self.interfaces.iter().any(|candidate| {
                                    candidate.name == *uplink
                                        && matches!(candidate.kind.as_str(), "ethernet" | "vlan")
                                        && (!l.up || candidate.up)
                                }),
                            "WireGuard uplink_interface requires a managed Ethernet/VLAN interface, up when the tunnel is up"
                        );
                    }
                    ensure!(
                        valid_name(&w.key_ref, 64, false) && (1..=65535).contains(&w.listen_port),
                        "invalid WireGuard key reference or listen port"
                    );
                    let mut keys = BTreeSet::new();
                    let mut allowed = BTreeSet::new();
                    for p in &w.peers {
                        let key = STANDARD.decode(&p.public_key)?;
                        ensure!(
                            key.len() == 32
                                && key.iter().any(|b| *b != 0)
                                && STANDARD.encode(&key) == p.public_key
                                && keys.insert(&p.public_key),
                            "invalid or duplicate WireGuard public key"
                        );
                        WireGuardEndpoint::parse(&p.endpoint)?;
                        ensure!(
                            (0..=65535).contains(&p.persistent_keepalive_seconds),
                            "invalid keepalive"
                        );
                        let mut own = BTreeSet::new();
                        for a in &p.allowed_ips {
                            canonical_prefix(a, true)?;
                            ensure!(own.insert(a), "duplicate WireGuard allowed IP");
                            // A disabled spare may reuse a prefix; only installed peers must not overlap.
                            ensure!(
                                !p.enabled || allowed.insert(a),
                                "duplicate WireGuard allowed IP"
                            );
                        }
                    }
                }
                (None, "wireguard") => bail!("WireGuard configuration required"),
                (Some(_), _) => bail!("WireGuard settings require wireguard kind"),
                _ => {}
            }
            match (&l.vlan, l.kind.as_str()) {
                (Some(v), "vlan") => {
                    ensure!(
                        valid_interface_name(&v.parent)
                            && (1..=4094).contains(&v.id)
                            && vlan_ids.insert((&v.parent, v.id)),
                        "invalid or duplicate VLAN parent/ID"
                    );
                    let mut visited = BTreeSet::new();
                    let mut current = l;
                    while let Some(v) = &current.vlan {
                        ensure!(visited.insert(&current.name), "VLAN parent cycle");
                        if let Some(parent) = self.interfaces.iter().find(|i| i.name == v.parent) {
                            ensure!(
                                parent.kind != "wireguard" && current.mtu <= parent.mtu,
                                "invalid VLAN parent kind or MTU"
                            );
                            current = parent;
                        } else {
                            break;
                        }
                    }
                }
                (None, "vlan") => bail!("VLAN configuration required"),
                (Some(_), _) => bail!("VLAN settings require vlan kind"),
                _ => {}
            }
            let mut servers = BTreeSet::new();
            for s in &l.dhcp_relay.servers {
                let a = canonical_ip(s)?;
                ensure!(
                    a.is_ipv4() && global_unicast(a) && servers.insert(s),
                    "invalid or duplicate DHCP relay server"
                );
            }
            if l.dhcp_relay.enabled {
                ensure!(
                    l.up && ["ethernet", "dummy", "vlan"].contains(&l.kind.as_str())
                        && !l.dhcp_relay.servers.is_empty(),
                    "enabled DHCP relay requires up Ethernet/dummy/VLAN and servers"
                );
                let addr = dhcp_relay_address(&l.addresses)?;
                ensure!(
                    relay_addresses.insert(addr),
                    "DHCP relays require distinct relay addresses"
                );
            }
        }
        let mut routes = BTreeSet::new();
        for (name, client) in &self.dhcp_clients {
            ensure!(
                matches!(client.use_domains.as_str(), "no" | "route" | "yes"),
                "invalid DHCP use_domains"
            );
            let interface = self
                .interfaces
                .iter()
                .find(|link| &link.name == name)
                .ok_or_else(|| anyhow::anyhow!("DHCP client interface {name} is not configured"))?;
            ensure!(
                matches!(interface.kind.as_str(), "ethernet" | "vlan")
                    && !interface.dhcp_relay.enabled,
                "DHCP clients require Ethernet or VLAN without a DHCP relay"
            );
            ensure!(
                client.hostname.len() <= 253
                    && (client.hostname.is_empty() || valid_host(&client.hostname)),
                "invalid DHCP hostname"
            );
            if !client.client_id.is_empty() {
                let identifier = hex::decode(&client.client_id)?;
                ensure!(
                    (2..=255).contains(&identifier.len()),
                    "DHCP client_id must encode 2..255 bytes including its type"
                );
            }
            ensure!(
                !interface.addresses.iter().any(|prefix| prefix
                    .split('/')
                    .next()
                    .is_some_and(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())),
                "DHCP interfaces cannot also have static IPv4 addresses"
            );
        }
        for (name, dns) in &self.dns {
            ensure!(
                self.interfaces.iter().any(|link| &link.name == name),
                "DNS interface {name:?} is not configured"
            );
            ensure!(
                dns.servers.len() <= 8 && dns.domains.len() <= 32,
                "DNS supports at most 8 servers and 32 domains per interface"
            );
            let mut servers = BTreeSet::new();
            for server in &dns.servers {
                let ip = canonical_ip(server)?;
                ensure!(
                    (global_unicast(ip) || ip.is_loopback()) && servers.insert(server),
                    "invalid or duplicate DNS server"
                );
            }
            let mut domains = BTreeSet::new();
            for domain in &dns.domains {
                ensure!(
                    ((domain.name == "." && domain.route_only)
                        || (valid_host(&domain.name) && domain.name.parse::<IpAddr>().is_err()))
                        && domains.insert(&domain.name),
                    "invalid or duplicate DNS domain"
                );
            }
        }
        let blackhole = &self.blackhole;
        ensure!(
            matches!(
                blackhole.action.as_str(),
                "blackhole" | "unreachable" | "prohibit"
            ),
            "blackhole action must be blackhole, unreachable or prohibit"
        );
        ensure!(
            !blackhole.configured()
                || (valid_interface_name(&blackhole.name) && !names.contains(&blackhole.name)),
            "blackhole name must be a valid interface name not used by a managed interface"
        );
        for r in &self.routes {
            let (a, _) = canonical_prefix(&r.destination, true)?;
            if let Some(name) = &r.health_monitor {
                let monitor = self
                    .gateway_monitors
                    .iter()
                    .find(|monitor| &monitor.name == name)
                    .context("route health_monitor must reference an existing gateway monitor")?;
                ensure!(
                    !name.is_empty() && !blackhole.targets(&r.interface),
                    "route health_monitor cannot be empty or track a blackhole route"
                );
                ensure!(
                    monitor.interface == r.interface
                        && canonical_ip(&monitor.target)?.is_ipv4() == a.is_ipv4(),
                    "route health monitor must use the same interface and address family"
                );
                ensure!(
                    !r.enabled
                        || (monitor.enabled
                            && self
                                .interfaces
                                .iter()
                                .any(|link| link.name == r.interface && link.up)),
                    "enabled tracked route requires an enabled monitor and up configured interface"
                );
                ensure!(
                    if monitor.mode == GatewayMode::Dhcp {
                        r.gateway == "dhcp" || r.gateway.is_empty()
                    } else {
                        r.gateway == monitor.gateway
                            || (r.gateway.is_empty() && monitor.gateway == monitor.target)
                    },
                    "route health monitor next hop must match the route"
                );
                if r.enabled && monitor.mode == GatewayMode::Explicit {
                    let link = self
                        .interfaces
                        .iter()
                        .find(|link| link.name == r.interface)
                        .context("tracked interface missing")?;
                    let source = canonical_ip(&monitor.source_address)?;
                    let gateway = canonical_ip(&monitor.gateway)?;
                    let on_link = link.addresses.iter().any(|prefix| {
                        canonical_prefix(prefix, false).is_ok_and(|(address, bits)| {
                            address == source
                                && address.is_ipv4() == gateway.is_ipv4()
                                && masked(address, bits) == masked(gateway, bits)
                        })
                    });
                    ensure!(
                        on_link
                            || matches!(gateway, IpAddr::V6(ip) if ip.is_unicast_link_local())
                            || link.kind == "wireguard",
                        "tracked explicit monitor requires a directly reachable next hop"
                    );
                    if let Some(wireguard) = &link.wireguard {
                        let target = canonical_ip(&monitor.target)?;
                        ensure!(
                            wireguard.peers.iter().any(|peer| peer.enabled
                                && peer
                                    .allowed_ips
                                    .iter()
                                    .any(|prefix| contains(prefix, target))),
                            "tracked WireGuard monitor target requires an enabled peer AllowedIPs match"
                        );
                    }
                }
            }
            ensure!(
                (names.contains(&r.interface) || blackhole.targets(&r.interface))
                    && (r.table == 254 || (10000..=19999).contains(&r.table))
                    && (0..=2147483647).contains(&r.metric),
                "route requires managed interface or the configured blackhole, table 254 or 10000..19999, metric 0..2147483647"
            );
            ensure!(
                !blackhole.targets(&r.interface) || r.gateway.is_empty(),
                "routes to the blackhole cannot have a gateway"
            );
            if r.gateway == "dhcp" {
                ensure!(
                    a.is_ipv4() && self.dhcp_clients.contains_key(&r.interface),
                    "DHCP route gateway requires an IPv4 destination and DHCPv4 on its managed interface"
                );
            } else if !r.gateway.is_empty() {
                ensure!(
                    canonical_ip(&r.gateway)?.is_ipv4() == a.is_ipv4(),
                    "route gateway family mismatch"
                );
            }
            ensure!(
                routes.insert((r.table, &r.destination, r.metric)),
                "duplicate route table/destination/metric"
            );
        }
        ensure!(
            action(&self.firewall.policy),
            "firewall policy must be accept or drop"
        );
        let mut legacy_expansions = 0usize;
        for r in &self.firewall.rules {
            r.origin.validate_source(r.import_source.as_deref())?;
            ensure!(action(&r.action), "invalid firewall action");
            let protocol = FilterProtocol::parse(&r.protocol)?;
            protocol.validate_ports(&r.destination_ports)?;
            legacy_expansions += r.destination_ports.len().max(1);
            let a = if r.source.is_empty() {
                None
            } else {
                Some(canonical_prefix(&r.source, true)?.0)
            };
            let b = if r.destination.is_empty() {
                None
            } else {
                Some(canonical_prefix(&r.destination, true)?.0)
            };
            ensure!(
                !matches!((a,b),(Some(a),Some(b)) if a.is_ipv4()!=b.is_ipv4()),
                "firewall address family mismatch"
            );
            ensure!(
                a.into_iter()
                    .chain(b)
                    .all(|address| protocol.matches_family(address)),
                "firewall protocol and address family disagree"
            );
        }
        ensure!(
            legacy_expansions <= FIREWALL_EXPANSION_LIMIT,
            "firewall expands beyond {FIREWALL_EXPANSION_LIMIT} rules"
        );
        if let Some(p) = &self.firewall.policies {
            ensure!(
                self.firewall.rules.is_empty(),
                "firewall rules cannot be mixed with host/interface policies"
            );
            p.validate()?;
            for rule in p
                .interfaces
                .iter()
                .flat_map(|policy| &policy.rules)
                .chain(p.hosts.iter().flat_map(|host| &host.rules))
            {
                ensure!(
                    rule.out_interface.is_empty() || names.contains(&rule.out_interface),
                    "policy outgoing interface must be managed"
                );
            }
        }
        if let Some(input) = &self.firewall.input {
            ensure!(action(&input.policy), "input policy must be accept or drop");
            FirewallPolicies {
                hosts: vec![],
                interfaces: input.interfaces.clone(),
            }
            .validate()?;
            for interface in &input.interfaces {
                ensure!(
                    names.contains(&interface.interface),
                    "input policy interface must be managed"
                );
                ensure!(
                    interface
                        .rules
                        .iter()
                        .all(|rule| rule.out_interface.is_empty()
                            && rule.destination_host.is_empty()),
                    "input rules cannot match egress interfaces or destination hosts"
                );
            }
        }
        for r in &self.firewall.nat.masquerade {
            r.origin.validate_source(r.import_source.as_deref())?;
            ensure!(
                ["ipv4", "ipv6"].contains(&r.family.as_str()) && names.contains(&r.out_interface),
                "masquerade requires family and managed egress interface"
            );
            if !r.source.is_empty() {
                ensure!(
                    canonical_prefix(&r.source, true)?.0.is_ipv4() == (r.family == "ipv4"),
                    "masquerade source family mismatch"
                );
            }
            ensure!(
                (r.family == "ipv4" && self.dhcp_clients.contains_key(&r.out_interface))
                    || self.interfaces.iter().any(|l| l.name == r.out_interface
                        && l.addresses.iter().any(|a| canonical_prefix(a, false)
                            .is_ok_and(|p| p.0.is_ipv4() == (r.family == "ipv4")))),
                "masquerade egress requires an address of its family or an IPv4 DHCP client"
            );
        }
        self.validate_destination_rewrite()?;
        self.validate_softflowd()?;
        self.validate_monitors()?;
        if !self.ipv6_enabled {
            self.validate_ipv4_only()?;
        }
        Ok(())
    }
    fn validate_destination_rewrite(&self) -> Result<()> {
        let rules = &self.firewall.nat.destination_rewrite;
        ensure!(rules.len() <= 256, "at most 256 destination rewrite rules");
        let mut matches = BTreeSet::new();
        for rule in rules {
            rule.origin.validate_source(rule.import_source.as_deref())?;
            let target = canonical_ip(&rule.target_address)?;
            ensure!(
                global_unicast(target) && (self.ipv6_enabled || target.is_ipv4()),
                "destination rewrite target must be unicast and use an enabled IP family"
            );
            ensure!(
                ["tcp", "udp"].contains(&rule.protocol.as_str()) && rule.destination_port != 0,
                "destination rewrite requires tcp/udp and an exact port in 1..65535"
            );
            ensure!(
                self.interfaces
                    .iter()
                    .any(|link| link.name == rule.out_interface
                        && link.role == "wan"
                        && link.up
                        && (link
                            .addresses
                            .iter()
                            .any(|address| canonical_prefix(address, false)
                                .is_ok_and(|(ip, _)| ip.is_ipv4() == target.is_ipv4()))
                            || (target.is_ipv4() && self.dhcp_clients.contains_key(&link.name)))),
                "destination rewrite requires an up managed WAN with the target IP family"
            );
            let local = self
                .interfaces
                .iter()
                .find(|link| link.name == rule.target_interface && link.role == "lan" && link.up)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "destination rewrite requires an up managed LAN target interface"
                    )
                })?;
            ensure!(
                local.addresses.iter().any(|address| {
                    canonical_prefix(address, false).is_ok_and(|(ip, bits)| {
                        if ip.is_ipv4() != target.is_ipv4()
                            || masked(ip, bits) != masked(target, bits)
                        {
                            return false;
                        }
                        match target {
                            IpAddr::V4(ip) if bits < 31 => {
                                let network = u32::from(match masked(target, bits) {
                                    IpAddr::V4(network) => network,
                                    _ => unreachable!(),
                                });
                                let broadcast = network | (u32::MAX >> bits);
                                u32::from(ip) != network && u32::from(ip) != broadcast
                            }
                            _ => true,
                        }
                    })
                }),
                "destination rewrite target must be a usable address on its LAN subnet"
            );
            ensure!(
                !self
                    .interfaces
                    .iter()
                    .flat_map(|link| &link.addresses)
                    .any(|address| canonical_prefix(address, false)
                        .is_ok_and(|(ip, _)| ip == target)),
                "destination rewrite target must be another device, not the firewall"
            );
            ensure!(
                matches.insert((
                    &rule.out_interface,
                    &rule.protocol,
                    rule.destination_port,
                    target.is_ipv4()
                )),
                "duplicate destination rewrite WAN/protocol/port/IP-family match"
            );
        }
        Ok(())
    }
    fn validate_ipv4_only(&self) -> Result<()> {
        let mut literals: Vec<&str> = self.ntp.servers.iter().map(String::as_str).collect();
        literals.extend(self.syslog.servers.iter().map(|s| s.host.as_str()));
        let mut prefixes: Vec<&str> = Vec::new();
        for link in &self.interfaces {
            prefixes.extend(link.addresses.iter().map(String::as_str));
            if let Some(wg) = &link.wireguard {
                for peer in &wg.peers {
                    prefixes.extend(peer.allowed_ips.iter().map(String::as_str));
                    ensure!(
                        !matches!(WireGuardEndpoint::parse(&peer.endpoint)?,
                        Some(WireGuardEndpoint::Numeric(address)) if address.is_ipv6()),
                        "IPv6 WireGuard endpoint requires ipv6_enabled"
                    );
                }
            }
        }
        for dns in self.dns.values() {
            literals.extend(dns.servers.iter().map(String::as_str));
        }
        for route in &self.routes {
            prefixes.push(&route.destination);
            if route.gateway != "dhcp" {
                literals.push(&route.gateway);
            }
        }
        for rule in &self.firewall.rules {
            ensure!(
                rule.protocol != "icmpv6",
                "ICMPv6 rules require ipv6_enabled"
            );
            prefixes.extend([rule.source.as_str(), rule.destination.as_str()]);
        }
        let mut policy_rules = Vec::new();
        if let Some(policies) = &self.firewall.policies {
            for host in &policies.hosts {
                literals.extend(host.addresses.iter().map(String::as_str));
                policy_rules.extend(&host.rules);
            }
            for interface in &policies.interfaces {
                policy_rules.extend(&interface.rules);
            }
        }
        if let Some(input) = &self.firewall.input {
            for interface in &input.interfaces {
                policy_rules.extend(&interface.rules);
            }
        }
        prefixes.extend(
            policy_rules
                .iter()
                .map(|r: &&HostPolicyRule| r.destination.as_str()),
        );
        ensure!(
            policy_rules.iter().all(|rule| rule.protocol != "icmpv6"),
            "ICMPv6 rules require ipv6_enabled"
        );
        for nat in &self.firewall.nat.masquerade {
            ensure!(
                nat.family == "ipv4",
                "IPv6 masquerade requires ipv6_enabled"
            );
            prefixes.push(&nat.source);
        }
        for monitor in &self.gateway_monitors {
            literals.extend([
                monitor.source_address.as_str(),
                monitor.gateway.as_str(),
                monitor.target.as_str(),
            ]);
        }
        for flow in &self.softflowd {
            ensure!(
                socket(&flow.collector)?.is_ipv4(),
                "IPv6 collector requires ipv6_enabled"
            );
            ensure!(
                !matches!(flow.capture_filter.as_str(), "ip6" | "icmp6"),
                "IPv6 capture filter requires ipv6_enabled"
            );
        }
        for prefix in prefixes.into_iter().filter(|value| !value.is_empty()) {
            ensure!(
                canonical_prefix(prefix, false)?.0.is_ipv4(),
                "IPv6 prefix {prefix} requires ipv6_enabled"
            );
        }
        for literal in literals {
            ensure!(
                !literal.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()),
                "IPv6 address {literal} requires ipv6_enabled"
            );
        }
        Ok(())
    }
    fn validate_softflowd(&self) -> Result<()> {
        ensure!(self.softflowd.len() <= 16, "at most 16 softflowd instances");
        let mut names = BTreeSet::new();
        for s in &self.softflowd {
            ensure!(
                valid_name(&s.name, 32, false)
                    && names.insert(&s.name)
                    && valid_interface_name(&s.interface),
                "invalid softflowd name/interface"
            );
            let a = socket(&s.collector)?.ip();
            ensure!(
                global_unicast(a) || a.is_loopback(),
                "invalid collector address"
            );
            ensure!(
                [5, 10].contains(&s.export_version),
                "export version must be 5 or 10"
            );
            ensure!(
                (1..=1000000).contains(&s.sampling_rate),
                "sampling_rate must be between 1 and 1000000"
            );
            ensure!(
                s.export_version != 5 || s.sampling_rate <= 16383,
                "NetFlow v5 sampling interval is limited to 16383"
            );
            ensure!(
                (132..=65507).contains(&s.max_message_size),
                "max_message_size must be between 132 and 65507 UDP payload bytes"
            );
            ensure!(
                (1..=1000000).contains(&s.max_flows) && (128..=65535).contains(&s.snaplen),
                "invalid max_flows (1..=1000000) or snaplen (128..=65535)"
            );
            ensure!(
                !self
                    .interfaces
                    .iter()
                    .any(|link| link.name == s.interface && link.kind == "wireguard"),
                "flow exporters need an Ethernet-framed interface; WireGuard interfaces carry raw IP"
            );
            ensure!(
                ["", "ip", "ip6", "tcp", "udp", "icmp", "icmp6"]
                    .contains(&s.capture_filter.as_str()),
                "capture_filter must be empty, ip, ip6, tcp, udp, icmp, or icmp6"
            );
            for (k, v) in &s.timeouts {
                ensure!(
                    [
                        "general", "tcp", "tcp.rst", "tcp.fin", "udp", "icmp", "maxlife", "expint"
                    ]
                    .contains(&k.as_str())
                        && (0..=604800).contains(v)
                        && !(*v == 0 && k == "general"),
                    "invalid softflowd timeout"
                );
            }
        }
        Ok(())
    }
    fn validate_monitors(&self) -> Result<()> {
        ensure!(
            self.gateway_monitors.len() <= 64,
            "at most 64 gateway monitors"
        );
        let mut names = BTreeSet::new();
        let mut source_tables = BTreeMap::new();
        for original in &self.gateway_monitors {
            let mut m = original.clone();
            m.normalize();
            ensure!(
                valid_name(&m.name, 32, false)
                    && names.insert(&original.name)
                    && valid_interface_name(&m.interface),
                "invalid or duplicate gateway monitor name/interface"
            );
            let t = canonical_ip(&m.target)?;
            if m.mode == GatewayMode::Dhcp {
                ensure!(
                    m.source_address.is_empty() && m.gateway.is_empty() && m.routing_table == 0,
                    "DHCP monitors require automatic source/gateway/table; omit explicit fields"
                );
                ensure!(
                    t.is_ipv4() && global_unicast(t),
                    "DHCP monitors require an IPv4 unicast target"
                );
                ensure!(
                    self.dhcp_clients.contains_key(&m.interface)
                        && self
                            .interfaces
                            .iter()
                            .any(|link| link.name == m.interface && (!m.enabled || link.up)),
                    "DHCP monitor requires a DHCP-configured managed interface (up when enabled)"
                );
            } else {
                let s = canonical_ip(&m.source_address)?;
                let g = canonical_ip(&m.gateway)?;
                let remote = |a: IpAddr| {
                    global_unicast(a) || matches!(a,IpAddr::V6(v) if v.segments()[0]&0xffc0==0xfe80)
                };
                ensure!(
                    global_unicast(s)
                        && remote(g)
                        && remote(t)
                        && s.is_ipv4() == g.is_ipv4()
                        && s.is_ipv4() == t.is_ipv4()
                        && s != g
                        && s != t
                        && (m.routing_table == 254 || (10000..=19999).contains(&m.routing_table)),
                    "invalid gateway monitor addresses/table"
                );
            }
            ensure!(
                (100..=60000).contains(&m.probe_interval_ms)
                    && (100..=60000).contains(&m.loss_timeout_ms)
                    && m.loss_timeout_ms <= 10 * m.probe_interval_ms
                    && (1000..=300000).contains(&m.window_ms)
                    && m.window_ms >= 2 * m.loss_timeout_ms
                    && m.window_ms >= 3 * m.probe_interval_ms
                    && m.window_ms <= 1024 * m.probe_interval_ms,
                "invalid monitor interval/timeout/window"
            );
            ensure!(
                (1..=60000).contains(&m.latency_threshold_ms)
                    && (1..=100).contains(&m.loss_threshold_percent)
                    && (0..=60000).contains(&m.rtt_variation_threshold_ms)
                    && (100..=60000).contains(&m.failure_hold_ms)
                    && (100..=60000).contains(&m.recovery_hold_ms),
                "invalid monitor thresholds/holds"
            );
            if m.enabled && m.mode == GatewayMode::Explicit {
                let s = canonical_ip(&m.source_address)?;
                let g = canonical_ip(&m.gateway)?;
                ensure!(
                    source_tables
                        .insert(s, m.routing_table)
                        .is_none_or(|table| table == m.routing_table),
                    "enabled gateway monitors sharing a source address must use the same routing table"
                );
                ensure!(
                    self.interfaces.iter().any(|l| l.name == m.interface
                        && l.up
                        && l.addresses
                            .iter()
                            .any(|a| canonical_prefix(a, false).is_ok_and(|p| p.0 == s))),
                    "monitor source must belong to up managed interface"
                );
                ensure!(
                    self.routes.iter().any(|r| r.enabled
                        && r.interface == m.interface
                        && r.table == m.routing_table
                        && contains(&r.destination, t)
                        && (r.gateway == m.gateway || (g == t && r.gateway.is_empty()))),
                    "monitor requires enabled explicit matching route"
                );
            }
        }
        Ok(())
    }
}
impl GatewayMonitor {
    fn normalize(&mut self) {
        for (v, d) in [
            (&mut self.probe_interval_ms, 1000),
            (&mut self.loss_timeout_ms, 2000),
            (&mut self.window_ms, 30000),
            (&mut self.latency_threshold_ms, 150),
            (&mut self.loss_threshold_percent, 20),
            (&mut self.failure_hold_ms, 3000),
            (&mut self.recovery_hold_ms, 5000),
        ] {
            if *v == 0 {
                *v = d;
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct KernelParameter {
    pub name: &'static str,
    pub scope: &'static str,
    pub kind: &'static str,
    pub min: i64,
    pub max: i64,
    pub count: usize,
    pub description: &'static str,
}
pub fn kernel_catalog() -> Vec<KernelParameter> {
    let mut items = vec![];
    for (name, min, max, count) in [
        ("net.core.somaxconn", 0, 2147483647, 1),
        ("net.ipv4.tcp_max_syn_backlog", 0, 2147483647, 1),
        ("net.ipv4.tcp_syncookies", 0, 2, 1),
        ("net.ipv4.tcp_sack", 0, 1, 1),
        ("net.ipv4.tcp_window_scaling", 0, 1, 1),
        ("net.ipv4.tcp_timestamps", 0, 2, 1),
        ("net.ipv4.tcp_moderate_rcvbuf", 0, 1, 1),
        ("net.ipv4.tcp_mtu_probing", 0, 2, 1),
        ("net.ipv4.tcp_slow_start_after_idle", 0, 1, 1),
        ("net.ipv4.tcp_autocorking", 0, 1, 1),
        ("net.ipv4.tcp_no_metrics_save", 0, 1, 1),
        ("net.ipv4.tcp_rmem", 1, 2147483647, 3),
        ("net.ipv4.tcp_wmem", 1, 2147483647, 3),
        ("net.ipv4.ip_local_port_range", 1, 65535, 2),
    ] {
        items.push(KernelParameter {
            name,
            scope: "namespace",
            kind: if count == 1 { "integer" } else { "vector" },
            min,
            max,
            count,
            description: "Explicitly owned namespace kernel parameter.",
        });
    }
    items.push(KernelParameter {
        name: "net.ipv4.tcp_congestion_control",
        scope: "namespace",
        kind: "algorithm",
        min: 0,
        max: 0,
        count: 0,
        description: "Default congestion algorithm for new connections; must already be available.",
    });
    for (name, min) in [
        ("net.core.rmem_max", 1),
        ("net.core.wmem_max", 1),
        ("net.core.rmem_default", 1),
        ("net.core.wmem_default", 1),
        ("net.core.netdev_max_backlog", 0),
        ("net.core.netdev_budget", 1),
        ("net.core.netdev_budget_usecs", 0),
    ] {
        items.push(KernelParameter {
            name,
            scope: "host",
            kind: "integer",
            min,
            max: 2147483647,
            count: 1,
            description: "Host-global setting; affects other applications and namespaces.",
        });
    }
    items.push(KernelParameter {
        name: "net.netfilter.nf_conntrack_max",
        scope: "host",
        kind: "integer",
        min: 1024,
        max: 16_777_216,
        count: 1,
        description: "Host-global conntrack entry limit; increasing it permits higher memory use, lowering it can block new connections. Does not resize hash buckets or flush entries.",
    });
    for (name, description) in [
        (
            "net.netfilter.nf_conntrack_tcp_timeout_established",
            "TCP established idle timeout in seconds; short values can interrupt idle connections.",
        ),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_close",
            "TCP closed-state timeout in seconds; short values can leave late packets untracked.",
        ),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_close_wait",
            "TCP CLOSE_WAIT timeout in seconds; short values can leave late packets untracked.",
        ),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_fin_wait",
            "TCP FIN_WAIT timeout in seconds; short values can leave late packets untracked.",
        ),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_last_ack",
            "TCP LAST_ACK timeout in seconds; short values can leave late packets untracked.",
        ),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_time_wait",
            "TCP TIME_WAIT timeout in seconds; short values can leave late packets untracked.",
        ),
        (
            "net.netfilter.nf_conntrack_udp_timeout",
            "UDP unreplied-flow timeout in seconds; short values can expire idle mappings.",
        ),
        (
            "net.netfilter.nf_conntrack_udp_timeout_stream",
            "UDP detected-stream timeout in seconds; short values can expire idle mappings.",
        ),
    ] {
        items.push(KernelParameter {
            name,
            scope: "namespace",
            kind: "integer",
            min: 1,
            max: 604_800,
            count: 1,
            description,
        });
    }
    items.sort_by_key(|p| (p.scope, p.name));
    items
}
/// Missing keys with valid read-validation hints, not defaults to apply.
pub fn missing_conntrack_tunables(configured: &KernelConfig) -> KernelConfig {
    let mut missing = KernelConfig::default();
    for parameter in kernel_catalog()
        .into_iter()
        .filter(|parameter| parameter.name.starts_with("net.netfilter.nf_conntrack_"))
    {
        let (existing, target) = if parameter.scope == "host" {
            (&configured.host, &mut missing.host)
        } else {
            (&configured.namespace, &mut missing.namespace)
        };
        if !existing.contains_key(parameter.name) {
            target.insert(parameter.name.into(), parameter.min.to_string());
        }
    }
    missing
}

impl KernelConfig {
    pub fn validate(&self) -> Result<()> {
        crate::validate_rps(&self.rps)?;
        if let Some(rfs) = &self.rfs {
            rfs.validate()?;
        }
        crate::validate_nic_offloads(&self.offloads)?;
        for (scope, map) in [("namespace", &self.namespace), ("host", &self.host)] {
            for (name, value) in map {
                let p = kernel_catalog()
                    .into_iter()
                    .find(|p| p.scope == scope && p.name == name)
                    .ok_or_else(|| anyhow::anyhow!("unsupported kernel tunable {scope}/{name}"))?;
                if p.kind == "algorithm" {
                    ensure!(valid_name(value, 15, false), "invalid congestion algorithm");
                    continue;
                }
                let fields: Vec<_> = value.split(' ').collect();
                ensure!(
                    fields.len() == p.count,
                    "expected {} canonical integers for {name}",
                    p.count
                );
                let mut prior = None;
                for f in fields {
                    let n: i64 = f.parse()?;
                    ensure!(
                        n.to_string() == f && n >= p.min && n <= p.max,
                        "non-canonical or out-of-range kernel value for {name}"
                    );
                    ensure!(
                        p.kind != "vector" || prior.is_none_or(|v| n >= v),
                        "kernel vector must be nondecreasing"
                    );
                    if p.count == 2 {
                        ensure!(prior != Some(n), "port range requires at least two ports");
                    }
                    prior = Some(n);
                }
            }
        }
        Ok(())
    }
}
impl FirewallPolicies {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.hosts.len() <= 128 && self.interfaces.len() <= 32,
            "at most 128 hosts and 32 ingress policies"
        );
        let mut hosts = BTreeMap::new();
        let mut addresses = BTreeSet::new();
        let mut names = BTreeSet::new();
        for h in &self.hosts {
            ensure!(
                (h.origin == RuleOrigin::Import) == h.sando_source.is_some(),
                "imported firewall hosts require sando_source; manually defined hosts must not have it"
            );
            if let Some(source) = &h.sando_source {
                crate::sando::validate_url(source)?;
            }
            ensure!(
                valid_name(&h.id, 64, false) && hosts.insert(&h.id, h).is_none(),
                "invalid or duplicate firewall host ID"
            );
            ensure!(
                !h.name.is_empty()
                    && h.name.len() <= 80
                    && h.name.trim() == h.name
                    && !h.name.chars().any(char::is_control)
                    && names.insert(&h.name),
                "invalid or duplicate firewall host name"
            );
            ensure!(
                action(&h.policy) && !h.addresses.is_empty() && h.addresses.len() <= 16,
                "host requires accept/drop and 1..16 addresses"
            );
            for s in &h.addresses {
                ensure!(
                    global_unicast(canonical_ip(s)?) && addresses.insert(s),
                    "host addresses must be unique canonical unicast IPs"
                );
            }
        }
        let validate_rules = |rules: &[HostPolicyRule],
                              source: Option<&FirewallHost>|
         -> Result<usize> {
            ensure!(
                rules.len() <= FIREWALL_POLICY_RULE_LIMIT,
                "at most {FIREWALL_POLICY_RULE_LIMIT} rules per host/interface"
            );
            let mut count = 0usize;
            for r in rules {
                r.origin.validate_source(r.import_source.as_deref())?;
                ensure!(
                    r.out_interface.is_empty() || valid_interface_name(&r.out_interface),
                    "invalid policy outgoing interface"
                );
                ensure!(action(&r.action), "invalid policy action");
                let protocol = FilterProtocol::parse(&r.protocol)?;
                protocol.validate_ports(&r.destination_ports)?;
                ensure!(
                    r.destination_host.is_empty()
                        || (r.destination.is_empty() && hosts.contains_key(&r.destination_host)),
                    "destination_host must exist and excludes destination"
                );
                let destinations: Vec<IpAddr> = if !r.destination_host.is_empty() {
                    hosts[&r.destination_host]
                        .addresses
                        .iter()
                        .map(|a| canonical_ip(a))
                        .collect::<Result<_>>()?
                } else if !r.destination.is_empty() {
                    vec![canonical_prefix(&r.destination, true)?.0]
                } else {
                    vec![]
                };
                let mut pairs = 0;
                if let Some(h) = source {
                    for a in &h.addresses {
                        let ip = canonical_ip(a)?;
                        if !protocol.matches_family(ip) {
                            continue;
                        }
                        pairs += if destinations.is_empty() {
                            1
                        } else {
                            destinations
                                .iter()
                                .filter(|d| {
                                    d.is_ipv4() == ip.is_ipv4() && protocol.matches_family(**d)
                                })
                                .count()
                        };
                    }
                } else {
                    pairs = if destinations.is_empty() {
                        1
                    } else {
                        destinations
                            .iter()
                            .filter(|address| protocol.matches_family(**address))
                            .count()
                    };
                }
                ensure!(
                    pairs > 0,
                    "policy protocol/source/destination have no compatible address family"
                );
                count += pairs * r.destination_ports.len().max(1);
            }
            Ok(count)
        };
        let mut count = 1;
        let mut interfaces = BTreeSet::new();
        for i in &self.interfaces {
            ensure!(
                valid_interface_name(&i.interface) && interfaces.insert(&i.interface),
                "invalid or duplicate ingress policy interface"
            );
            count += validate_rules(&i.rules, None)?;
        }
        for h in &self.hosts {
            count += validate_rules(&h.rules, Some(h))? + h.addresses.len();
        }
        ensure!(
            count <= FIREWALL_EXPANSION_LIMIT,
            "firewall policies expand beyond {FIREWALL_EXPANSION_LIMIT} rules"
        );
        ensure!(
            serde_json::to_vec(self)?.len() <= FIREWALL_POLICY_METADATA_LIMIT,
            "firewall policy metadata exceeds {FIREWALL_POLICY_METADATA_LIMIT} bytes"
        );
        Ok(())
    }
}
