use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
use wireguard_control::{Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

fn open_root(root: &Path) -> Result<File> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)?;
    let root_metadata = root.metadata()?;
    ensure!(
        root_metadata.is_dir()
            && root_metadata.uid() == unsafe { libc::geteuid() }
            && root_metadata.mode() & 0o022 == 0,
        "untrusted WireGuard key directory"
    );
    Ok(root)
}

/// Creates a new private key file that never overwrites; returns its public key.
pub fn create_key(root: &Path, reference: &str) -> Result<String> {
    use std::{
        io::Write, os::fd::FromRawFd, os::unix::fs::DirBuilderExt, os::unix::fs::PermissionsExt,
    };
    // Core validation forbids dots in key references; this also keeps temporary names unique.
    ensure!(
        crate::safe_name(reference, 64) && !reference.contains('.'),
        "invalid private key reference: use letters, digits, _ and -, at most 64 characters"
    );
    if let Err(error) = std::fs::DirBuilder::new().mode(0o700).create(root) {
        ensure!(
            error.kind() == std::io::ErrorKind::AlreadyExists,
            "create WireGuard key directory: {error}"
        );
    }
    let root = open_root(root)?;
    let name = std::ffi::CString::new(reference)?;
    let temporary = std::ffi::CString::new(format!(".{reference}.{}.tmp", std::process::id()))?;
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            temporary.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    ensure!(
        fd >= 0,
        "create WireGuard key: {}",
        std::io::Error::last_os_error()
    );
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut key = Key::generate_private();
    let public = key.get_public().to_base64();
    let mut text = format!("{}\n", key.to_base64()).into_bytes();
    key.0.fill(0);
    let written = (|| -> Result<()> {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(&text)?;
        file.sync_all()?;
        Ok(())
    })();
    text.fill(0);
    // A hard link publishes the finished file and fails if the name already exists.
    let published = written.and_then(|()| {
        let linked = unsafe {
            libc::linkat(
                root.as_raw_fd(),
                temporary.as_ptr(),
                root.as_raw_fd(),
                name.as_ptr(),
                0,
            )
        };
        ensure!(
            linked == 0,
            "WireGuard key {reference} was not created (it may already exist): {}",
            std::io::Error::last_os_error()
        );
        Ok(())
    });
    unsafe { libc::unlinkat(root.as_raw_fd(), temporary.as_ptr(), 0) };
    published?;
    root.sync_all()?;
    Ok(public)
}

pub fn public_key(root: &Path, reference: &str) -> Result<String> {
    Ok(private_key(root, reference)?.get_public().to_base64())
}

pub(super) fn device_public_key(name: &str) -> Result<String> {
    Device::get(&name.parse()?, Backend::Kernel)?
        .public_key
        .map(|key| key.to_base64())
        .context("RPS requires a configured kernel WireGuard device public key")
}

fn private_key(root: &Path, reference: &str) -> Result<Key> {
    ensure!(
        crate::safe_name(reference, 64),
        "invalid private key reference"
    );
    let root = open_root(root)?;
    let filename = std::ffi::CString::new(reference)?;
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            filename.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    ensure!(
        fd >= 0,
        "open WireGuard key reference: {}",
        std::io::Error::last_os_error()
    );
    use std::os::fd::FromRawFd;
    let mut file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.mode() & 0o077 == 0
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.len() <= 128,
        "WireGuard key must be a private regular file owned by the daemon user, at most 128 bytes"
    );
    let mut bytes = Vec::new();
    (&mut file).take(129).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 128, "oversized private key");
    let text = std::str::from_utf8(&bytes).context("private key encoding")?;
    let result = Key::from_base64(text.trim()).context("invalid private key encoding");
    // Avoid retaining key-file contents after the parsed fixed-size key is obtained.
    bytes.fill(0);
    let key = result?;
    ensure!(key != Key::zero(), "zero WireGuard private key rejected");
    Ok(key)
}

#[derive(Clone)]
pub(super) struct Control {
    pub keys: std::path::PathBuf,
    pub dns: super::wireguard_dns::Cache,
}

fn settings(
    root: &Path,
    value: &Value,
    dns: &super::wireguard_dns::Cache,
    ipv6: bool,
    cached_dns: bool,
) -> Result<(Key, u16, Vec<PeerConfigBuilder>)> {
    let reference = value["key_ref"]
        .as_str()
        .context("missing WireGuard key_ref")?;
    let key = private_key(root, reference)?;
    let port = u16::try_from(
        value["listen_port"]
            .as_u64()
            .context("missing WireGuard listen_port")?,
    )?;
    // The contract requires a stable port for synchronous drift checks.
    ensure!(
        port != 0,
        "WireGuard listen_port=0 is not supported: a random effective port cannot satisfy the committed contract"
    );
    let mut peers = Vec::new();
    let mut keys = std::collections::BTreeSet::new();
    for peer in value["peers"]
        .as_array()
        .context("missing WireGuard peers")?
    {
        let public = Key::from_base64(
            peer["public_key"]
                .as_str()
                .context("missing peer public_key")?,
        )
        .context("invalid peer public key")?;
        ensure!(
            public != Key::zero() && keys.insert(public.to_base64()),
            "zero or duplicate WireGuard public key"
        );
        let mut builder = PeerConfigBuilder::new(&public)
            .replace_allowed_ips()
            .unset_preshared_key();
        let keepalive = u16::try_from(
            peer["persistent_keepalive_seconds"]
                .as_u64()
                .context("missing keepalive seconds")?,
        )?;
        builder = builder.set_persistent_keepalive_interval(keepalive);
        if let Some(endpoint) = peer
            .get("endpoint")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
        {
            match netcontrol_core::WireGuardEndpoint::parse(endpoint)? {
                Some(netcontrol_core::WireGuardEndpoint::Numeric(address)) => {
                    ensure!(
                        ipv6 || address.is_ipv4(),
                        "IPv6 WireGuard endpoint requires ipv6_enabled"
                    );
                    builder = builder.set_endpoint(address);
                }
                Some(netcontrol_core::WireGuardEndpoint::Dns { .. }) if cached_dns => {
                    if let Some(address) = dns.cached(endpoint, ipv6)? {
                        builder = builder.set_endpoint(address);
                    }
                }
                _ => {}
            }
        }
        for prefix in peer["allowed_ips"]
            .as_array()
            .context("missing allowed_ips")?
        {
            let (ip, len) = crate::model::parse_prefix(
                prefix
                    .as_str()
                    .context("allowed_ips must contain strings")?,
                true,
            )?;
            builder = builder.add_allowed_ip(ip, len);
        }
        peers.push(builder);
    }
    Ok((key, port, peers))
}

impl Control {
    pub fn validate(&self, value: &Value, ipv6: bool) -> Result<()> {
        ensure!(
            value.get("uplink_interface").is_none() || cfg!(feature = "nftables"),
            "WireGuard uplink pinning requires the native nftables feature"
        );
        settings(&self.keys, value, &self.dns, ipv6, false)?;
        Ok(())
    }

    pub fn apply(&self, name: &str, value: &Value, ipv6: bool) -> Result<()> {
        let (key, port, peers) = settings(&self.keys, value, &self.dns, ipv6, true)?;
        let mark = value
            .get("uplink_interface")
            .map(|_| super::wireguard_uplink::mark(name))
            .transpose()?;
        let name: InterfaceName = name.parse()?;
        let update = DeviceUpdate::new()
            .set_private_key(key)
            .set_listen_port(port);
        let update = if let Some(mark) = mark {
            update.set_fwmark(mark)
        } else {
            update.unset_fwmark()
        };
        update
            .replace_peers()
            .add_peers(&peers)
            .apply(&name, Backend::Kernel)?;
        Ok(())
    }

    pub fn verify(&self, name: &str, value: &Value) -> Result<()> {
        let (key, port, peers) = settings(&self.keys, value, &self.dns, true, false)?;
        let device = Device::get(&name.parse()?, Backend::Kernel)?;
        let mark = if value.get("uplink_interface").is_some() {
            super::wireguard_uplink::mark(name)?
        } else {
            0
        };
        crate::ensure_unchanged(
            device.public_key == Some(key.get_public())
                && device.listen_port == Some(port)
                && device.fwmark.unwrap_or_default() == mark,
            "WireGuard device configuration drift",
        )?;
        let expected: BTreeMap<_, _> = peers
            .into_iter()
            .map(|v| {
                let config = v.into_peer_config();
                (config.public_key.to_base64(), config)
            })
            .collect();
        crate::ensure_unchanged(
            device.peers.len() == expected.len(),
            "WireGuard peer count drift",
        )?;
        for peer in device.peers {
            let expected = expected
                .get(&peer.config.public_key.to_base64())
                .ok_or_else(|| netcontrol_core::BackendDrift("unexpected WireGuard peer".into()))?;
            let mut actual_ips: Vec<_> = peer
                .config
                .allowed_ips
                .iter()
                .map(|p| format!("{}/{}", p.address, p.cidr))
                .collect();
            let mut expected_ips: Vec<_> = expected
                .allowed_ips
                .iter()
                .map(|p| format!("{}/{}", p.address, p.cidr))
                .collect();
            actual_ips.sort();
            expected_ips.sort();
            crate::ensure_unchanged(
                actual_ips == expected_ips
                    && peer
                        .config
                        .preshared_key
                        .as_ref()
                        .is_none_or(|v| v == &Key::zero())
                    && peer
                        .config
                        .persistent_keepalive_interval
                        .unwrap_or_default()
                        == expected.persistent_keepalive_interval.unwrap_or_default(),
                "WireGuard peer allowed IP/keepalive/PSK drift",
            )?;
            // DNS-selected and omitted endpoints are dynamic kernel state; numeric endpoints are owned.
            if expected.endpoint.is_some() {
                crate::ensure_unchanged(
                    peer.config.endpoint == expected.endpoint,
                    "WireGuard endpoint drift",
                )?;
            }
        }
        Ok(())
    }
}

pub fn runtime(name: &str) -> Result<Value> {
    let device = Device::get(&name.parse()?, Backend::Kernel)?;
    Ok(
        json!({"interface":name,"public_key":device.public_key.map(|v| v.to_base64()),"listen_port":device.listen_port,"peers":device.peers.iter().map(|p| json!({"public_key":p.config.public_key.to_base64(),"endpoint":p.config.endpoint.map(|v|v.to_string()),"rx_bytes":p.stats.rx_bytes.to_string(),"tx_bytes":p.stats.tx_bytes.to_string(),"last_handshake_unix_seconds":p.stats.last_handshake_time.and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|v|v.as_secs())})).collect::<Vec<_>>()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    struct Keys(std::path::PathBuf);
    impl Keys {
        fn new() -> Self {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::current_dir()
                .unwrap()
                .join(format!(".native-keys-{}-{stamp}", std::process::id()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .unwrap();
            Self(root)
        }
        fn write(&self, contents: &str, mode: u32) {
            std::fs::write(self.0.join("key"), contents).unwrap();
            std::fs::set_permissions(self.0.join("key"), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
    }
    impl Drop for Keys {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn key_reader_rejects_paths_symlinks_and_public_permissions() {
        let fixture = Keys::new();
        let key = Key([7u8; 32]);
        fixture.write(&key.to_base64(), 0o600);
        assert!(private_key(&fixture.0, "key").unwrap() == key);
        assert!(private_key(&fixture.0, "../key").is_err());
        std::os::unix::fs::symlink(fixture.0.join("key"), fixture.0.join("alias")).unwrap();
        assert!(private_key(&fixture.0, "alias").is_err());
        fixture.write(&key.to_base64(), 0o644);
        assert!(private_key(&fixture.0, "key").is_err());
    }

    #[test]
    fn created_keys_are_private_unique_never_overwritten_and_readable_by_the_daemon() {
        let fixture = Keys::new();
        let public = create_key(&fixture.0, "wg-wan").unwrap();
        let path = fixture.0.join("wg-wan");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let key = private_key(&fixture.0, "wg-wan").unwrap();
        assert_eq!(key.get_public().to_base64(), public);
        assert_eq!(public_key(&fixture.0, "wg-wan").unwrap(), public);
        assert!(key != Key::zero());
        let before = std::fs::read(&path).unwrap();
        assert!(create_key(&fixture.0, "wg-wan").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_ne!(create_key(&fixture.0, "wg-lan").unwrap(), public);
        std::os::unix::fs::symlink("missing", fixture.0.join("link")).unwrap();
        assert!(create_key(&fixture.0, "link").is_err());
        for name in ["", "../x", "a b", ".hidden", &"a".repeat(65)] {
            assert!(create_key(&fixture.0, name).is_err(), "{name:?}");
        }
        let mut names: Vec<_> = std::fs::read_dir(&fixture.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["link", "wg-lan", "wg-wan"]);
        assert!(public_key(&fixture.0, "missing").is_err());
    }

    #[test]
    fn key_creation_refuses_untrusted_directories_and_creates_a_missing_private_one() {
        let fixture = Keys::new();
        std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(create_key(&fixture.0, "wg").is_err());
        assert!(std::fs::read_dir(&fixture.0).unwrap().next().is_none());
        std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let nested = fixture.0.join("new");
        create_key(&nested, "wg").unwrap();
        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn structural_validation_does_not_require_dns_and_cold_apply_keeps_static_peer_settings() {
        let fixture = Keys::new();
        fixture.write(&Key([7u8; 32]).to_base64(), 0o600);
        let mut dns = super::super::wireguard_dns::Cache::new(fixture.0.join("dns.json")).unwrap();
        dns.set_resolver(std::sync::Arc::new(|_, _, _| {
            panic!("DNS must only run in the refresh worker")
        }));
        let control = Control {
            keys: fixture.0.clone(),
            dns,
        };
        let value = json!({
            "key_ref":"key", "listen_port":51820,
            "peers":[{"public_key":Key([8u8; 32]).to_base64(),
                "endpoint":"vpn.example.test:51820",
                "persistent_keepalive_seconds":25,
                "allowed_ips":["192.0.2.0/24"]}]
        });
        control.validate(&value, false).unwrap();
        assert!(
            !fixture.0.join("dns.json").exists(),
            "preflight must not perform DNS"
        );
        let (_, _, peers) = settings(&fixture.0, &value, &control.dns, false, true).unwrap();
        let peer = peers.into_iter().next().unwrap().into_peer_config();
        assert!(peer.endpoint.is_none());
        assert_eq!(peer.persistent_keepalive_interval, Some(25));
        assert_eq!(peer.allowed_ips.len(), 1);
        assert_eq!(peer.public_key, Key([8u8; 32]));
        let mut invalid = value;
        invalid["peers"][0]["endpoint"] = json!("invalid hostname:51820");
        assert!(control.validate(&invalid, false).is_err());
    }

    #[test]
    fn key_reader_rejects_zero_invalid_and_oversized_files() {
        let fixture = Keys::new();
        for contents in [
            Key::zero().to_base64(),
            "not-a-wireguard-key".into(),
            "x".repeat(129),
        ] {
            fixture.write(&contents, 0o600);
            assert!(private_key(&fixture.0, "key").is_err());
        }
    }
}
