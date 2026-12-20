//! Explicit privileged Linux checks; all mutations occur on fresh namespace threads.
#![cfg(all(test, target_os = "linux"))]
use super::*;
use std::{
    net::{SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

fn isolated(test: impl FnOnce() -> Result<()> + Send + 'static) {
    assert_eq!(
        std::env::var("NETCONTROL_INTEGRATION").as_deref(),
        Ok("1"),
        "set NETCONTROL_INTEGRATION=1 to authorize privileged native tests"
    );
    std::thread::spawn(move || {
        ensure!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0,
            "integration requires CAP_SYS_ADMIN/new network namespace: {}",
            std::io::Error::last_os_error()
        );
        let fd = linux::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        request.ifr_name[0] = b'l' as _;
        request.ifr_name[1] = b'o' as _;
        linux::check(unsafe {
            libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request)
        })?;
        unsafe {
            request.ifr_ifru.ifru_flags |= libc::IFF_UP as i16;
        }
        linux::check(unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request) })?;
        test()
    })
    .join()
    .expect("native test thread panic")
    .expect("native integration failed");
}
fn receive_flow(collector: &UdpSocket, buffer: &mut [u8], version: u16) -> Result<usize> {
    loop {
        let n = collector.recv(buffer)?;
        ensure!(
            n >= 24 && buffer[..2] == version.to_be_bytes(),
            "invalid flow message"
        );
        if version == 10 && buffer[16..18] == 2u16.to_be_bytes() {
            ensure!(
                n == 132 && buffer[18..20] == 116u16.to_be_bytes(),
                "invalid template refresh"
            );
            continue;
        }
        return Ok(n);
    }
}
#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_icmp_v4_v6_echo_no_children() {
    isolated(|| {
        for v6 in [false, true] {
            let ip = if v6 { "::1" } else { "127.0.0.1" }.parse::<std::net::IpAddr>()?;
            let fd = linux::socket(
                if v6 { libc::AF_INET6 } else { libc::AF_INET },
                libc::SOCK_RAW,
                if v6 {
                    libc::IPPROTO_ICMPV6
                } else {
                    libc::IPPROTO_ICMP
                },
            )?;
            linux::bind(fd.as_raw_fd(), SocketAddr::new(ip, 0), 1)?;
            let nonce = rand::random::<[u8; 16]>();
            let wire = gateway::echo(45, 27, &nonce, v6);
            linux::send(fd.as_raw_fd(), &wire, SocketAddr::new(ip, 0), 1)?;
            let start = Instant::now();
            let mut buffer = [0; 2048];
            let mut received = false;
            while start.elapsed() < Duration::from_secs(2) {
                if let Some((n, from)) = linux::recv(fd.as_raw_fd(), &mut buffer)? {
                    if from.ip() == ip && gateway::reply(&buffer[..n], 27, &nonce, v6) == Some(45) {
                        received = true;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            ensure!(received, "native ICMP echo reply missing for {ip}");
        }
        Ok(())
    });
}
#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace privileges"]
fn native_counter_worker_persists_history_and_joins() {
    isolated(|| {
        let directory =
            std::env::temp_dir().join(format!("native-counters-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory)?;
        let mut worker = worker::Worker::start(
            "counter-test".into(),
            None,
            json!({"name":"counter-test"}),
            {
                let directory = directory.clone();
                move || {
                    counters::prepare(
                        directory.clone(),
                        netcontrol_core::VNStatConfig::default(),
                        Default::default(),
                        Default::default(),
                    )
                }
            },
        )?;
        let path = directory.join(counters::FILE_NAME);
        let start = Instant::now();
        while !path.exists() && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let server = UdpSocket::bind("127.0.0.1:0")?;
        server.set_read_timeout(Some(Duration::from_secs(1)))?;
        let client = UdpSocket::bind("127.0.0.1:0")?;
        client.send_to(b"native traffic", server.local_addr()?)?;
        let mut buffer = [0; 64];
        server.recv(&mut buffer)?;
        let sampled = Instant::now();
        while sampled.elapsed() < Duration::from_secs(8) {
            if worker.snapshot()["interfaces"]["lo"]["total"]["rx_packets"]
                .as_u64()
                .is_some_and(|packets| packets > 0)
            {
                break;
            }
            ensure!(
                counters::Database::load(&path, "host")?.interfaces["lo"]
                    .total
                    .rx_packets
                    == 0,
                "counter snapshot changed before its checkpoint interval"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        worker.shutdown()?;
        ensure!(
            worker.snapshot()["state"] == "stopped",
            "counter worker failed: {}",
            worker.snapshot()
        );
        let db = counters::Database::load(&path, "host")?;
        ensure!(
            db.interfaces["lo"].total.rx_bytes >= 14 && db.interfaces["lo"].total.rx_packets > 0,
            "counter worker did not record loopback traffic"
        );
        ensure!(db.history.len() >= 2, "counter history not persisted");
        let persisted = std::fs::read(&path)?;
        let loaded = counters::Database::load(&path, "host")?;
        ensure!(
            loaded.interfaces["lo"].total.rx_bytes == db.interfaces["lo"].total.rx_bytes,
            "counter reload changed history"
        );
        ensure!(
            std::fs::read(&path)? == persisted,
            "counter read modified file"
        );
        client.send_to(b"restart traffic", server.local_addr()?)?;
        server.recv(&mut buffer)?;
        let mut resumed = worker::Worker::start(
            "counter-test".into(),
            None,
            json!({"name":"counter-test"}),
            {
                let directory = directory.clone();
                move || {
                    counters::prepare(
                        directory.clone(),
                        netcontrol_core::VNStatConfig::default(),
                        Default::default(),
                        Default::default(),
                    )
                }
            },
        )?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let current = counters::Database::load(&path, "host")?;
            if current.interfaces["lo"].total.rx_bytes > db.interfaces["lo"].total.rx_bytes {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "counter restart did not preserve/advance history"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        resumed.shutdown()?;
        ensure!(
            resumed.snapshot()["state"] == "stopped",
            "restarted worker did not join"
        );
        std::fs::remove_dir_all(directory)?;
        Ok(())
    });
}
#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace privileges"]
fn native_ntp_udp_fixture_validates_origin_without_changing_clock() {
    isolated(|| {
        let server = UdpSocket::bind("127.0.0.1:123")?;
        server.set_read_timeout(Some(Duration::from_secs(1)))?;
        let client = UdpSocket::bind("127.0.0.1:0")?;
        client.connect("127.0.0.1:123")?;
        client.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut request = [0; 48];
        request[0] = 0x23;
        let t = 1_800_000_000.;
        let origin = ntp::stamp(t);
        request[40..48].copy_from_slice(&origin);
        client.send(&request)?;
        let mut wire = [0; 48];
        let (n, from) = server.recv_from(&mut wire)?;
        ensure!(n == 48, "NTP request length");
        let mut response = [0; 48];
        response[0] = 0x24;
        response[1] = 2;
        response[24..32].copy_from_slice(&wire[40..48]);
        response[32..40].copy_from_slice(&ntp::stamp(t + 0.01));
        response[40..48].copy_from_slice(&ntp::stamp(t + 0.02));
        server.send_to(&response, from)?;
        let n = client.recv(&mut wire)?;
        let (offset, delay, _) = ntp::sample(&wire[..n], origin, t, t + 0.03)?;
        ensure!(
            offset.abs() < 0.001 && delay < 0.021,
            "invalid native NTP sample"
        );
        response[24] ^= 1;
        ensure!(
            ntp::sample(&response, origin, t, t + 0.03).is_err(),
            "spoofed origin accepted"
        );
        Ok(())
    });
}
#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_af_packet_drops_report_incomplete_statistics_and_keep_exporting() {
    isolated(|| {
        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_secs(5)))?;
        let target = UdpSocket::bind("127.0.0.1:25001")?;
        let sender = UdpSocket::bind("127.0.0.1:25002")?;
        let config = config::Flow {
            name: "loss-test".into(),
            enabled: true,
            interface: "lo".into(),
            collector: "127.0.0.1:2055".into(),
            export_version: 5,
            sampling_rate: 1,
            max_message_size: 1200,
            max_flows: 100,
            snaplen: 128,
            promiscuous: false,
            capture_filter: String::new(),
            timeouts: std::collections::BTreeMap::from([("general".into(), 1)]),
        };
        let mut worker = worker::Worker::start(
            "flow-loss-test".into(),
            None,
            json!({"name":"loss-test"}),
            move || {
                let run = flow::prepare(config.clone(), true)?;
                // Fill the capture socket before its receive loop starts.
                for _ in 0..16_384 {
                    sender.send_to(&[0; 1024], target.local_addr()?)?;
                }
                Ok(run)
            },
        )?;
        let mut buffer = [0; 2048];
        let n = collector.recv(&mut buffer)?;
        ensure!(
            n >= 72 && buffer[..2] == 5u16.to_be_bytes(),
            "missing export after capture loss"
        );
        let start = Instant::now();
        while worker.snapshot()["statistics_complete"] != false
            && start.elapsed() < Duration::from_secs(3)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let first = worker.snapshot();
        let dropped: u64 = first["dropped_packets"]
            .as_str()
            .context("missing exact capture-drop counter")?
            .parse()?;
        ensure!(
            dropped > 0,
            "capture-drop fixture did not overflow the socket"
        );
        ensure!(
            first["state"] == "running" && first["statistics_complete"] == false,
            "capture loss stopped the worker or was hidden: {first}"
        );
        let target = UdpSocket::bind("127.0.0.1:25003")?;
        let sender = UdpSocket::bind("127.0.0.1:25004")?;
        sender.send_to(b"after-loss", target.local_addr()?)?;
        let n = collector.recv(&mut buffer)?;
        ensure!(
            n >= 72 && buffer[..2] == 5u16.to_be_bytes(),
            "export did not continue"
        );
        worker.shutdown()?;
        let final_status = worker.snapshot();
        ensure!(
            final_status["state"] == "stopped"
                && final_status["statistics_complete"] == false
                && final_status["dropped_packets"]
                    .as_str()
                    .context("missing drops")?
                    .parse::<u64>()?
                    >= dropped
                && final_status["exported_flows"]
                    .as_u64()
                    .context("missing final exports")?
                    > first["exported_flows"]
                        .as_u64()
                        .context("missing initial exports")?
                && final_status.get("error").is_none(),
            "loss accounting, continued export or shutdown failed: {final_status}"
        );
        Ok(())
    });
}
#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_flow_expiry_backlog_drains_without_waiting_another_export_interval() {
    isolated(|| {
        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_secs(5)))?;
        let target = UdpSocket::bind("127.0.0.1:25001")?;
        let destination = target.local_addr()?;
        let senders: Vec<_> = (0..130)
            .map(|_| UdpSocket::bind("127.0.0.1:0"))
            .collect::<std::io::Result<_>>()?;
        let ports = senders
            .iter()
            .map(|sender| sender.local_addr().map(|address| address.port()))
            .collect::<std::io::Result<std::collections::BTreeSet<_>>>()?;
        let config = config::Flow {
            name: "expiry-test".into(),
            enabled: true,
            interface: "lo".into(),
            collector: "127.0.0.1:2055".into(),
            export_version: 5,
            sampling_rate: 1,
            max_message_size: 1200,
            max_flows: 512,
            snaplen: 128,
            promiscuous: false,
            capture_filter: String::new(),
            timeouts: std::collections::BTreeMap::from([
                ("general".into(), 1),
                ("expint".into(), 2),
            ]),
        };
        let mut worker =
            worker::Worker::start("flow-expiry-test".into(), None, json!({}), move || {
                let run = flow::prepare(config.clone(), true)?;
                for sender in &senders {
                    sender.send_to(&[0; 16], destination)?;
                }
                Ok(run)
            })?;
        let mut seen = std::collections::BTreeSet::new();
        let mut first_export = None::<Instant>;
        let mut buffer = [0; 2048];
        while seen.len() < ports.len() {
            let count = collector.recv(&mut buffer)?;
            let start = *first_export.get_or_insert_with(Instant::now);
            collector.set_read_timeout(Some(Duration::from_millis(750)))?;
            ensure!(
                start.elapsed() < Duration::from_secs(1),
                "expiry backlog waited another two-second scan interval"
            );
            let records = usize::from(u16::from_be_bytes(buffer[2..4].try_into()?));
            ensure!(
                count == 24 + records * 48 && count <= 1200,
                "invalid export size"
            );
            ensure!(
                u32::from_be_bytes(buffer[16..20].try_into()?) as usize == seen.len(),
                "expiry sequence skipped records"
            );
            for record in buffer[24..count].chunks_exact(48) {
                let port = u16::from_be_bytes(record[32..34].try_into()?);
                ensure!(
                    ports.contains(&port) && seen.insert(port),
                    "lost or duplicate expiry record"
                );
                ensure!(
                    u32::from_be_bytes(record[16..20].try_into()?) == 2,
                    "expiry lost captured packets"
                );
            }
        }
        worker.shutdown()?;
        ensure!(
            worker.snapshot()["dropped_packets"] == "0",
            "expiry fixture lost capture packets"
        );
        Ok(())
    });
}

#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_flow_capacity_exports_are_batched_and_lossless() {
    isolated(|| {
        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_secs(5)))?;
        let target = UdpSocket::bind("127.0.0.1:25001")?;
        let destination = target.local_addr()?;
        let senders: Vec<_> = (0..128)
            .map(|_| UdpSocket::bind("127.0.0.1:0"))
            .collect::<std::io::Result<_>>()?;
        let ports: std::collections::BTreeSet<_> = senders
            .iter()
            .map(|sender| sender.local_addr().map(|address| address.port()))
            .collect::<std::io::Result<_>>()?;
        let config = config::Flow {
            name: "capacity-test".into(),
            enabled: true,
            interface: "lo".into(),
            collector: "127.0.0.1:2055".into(),
            export_version: 5,
            sampling_rate: 1,
            max_message_size: 1200,
            max_flows: 8,
            snaplen: 128,
            promiscuous: false,
            capture_filter: String::new(),
            timeouts: std::collections::BTreeMap::from([("general".into(), 1)]),
        };
        let mut worker = worker::Worker::start(
            "flow-capacity-test".into(),
            None,
            json!({"name":"capacity-test"}),
            move || {
                let run = flow::prepare(config.clone(), true)?;
                // Queue a bounded burst so each receive batch contains multiple flows.
                for sender in &senders {
                    sender.send_to(&[0; 16], destination)?;
                }
                Ok(run)
            },
        )?;
        let mut seen = std::collections::BTreeSet::new();
        let mut datagrams = 0;
        let mut buffer = [0; 2048];
        while seen.len() < ports.len() {
            let n = collector.recv(&mut buffer)?;
            ensure!(
                n >= 72 && buffer[..2] == 5u16.to_be_bytes(),
                "invalid capacity-driven v5 export"
            );
            let records = usize::from(u16::from_be_bytes(buffer[2..4].try_into()?));
            ensure!(
                n <= 1200 && n == 24 + records * 48,
                "invalid v5 record count"
            );
            ensure!(
                u32::from_be_bytes(buffer[16..20].try_into()?) as usize == seen.len(),
                "batched v5 sequence skipped or repeated records"
            );
            for record in buffer[24..n].chunks_exact(48) {
                let port = u16::from_be_bytes(record[32..34].try_into()?);
                ensure!(
                    ports.contains(&port) && seen.insert(port),
                    "unknown or duplicated flow {port}"
                );
                ensure!(
                    u32::from_be_bytes(record[16..20].try_into()?) == 2
                        && u32::from_be_bytes(record[20..24].try_into()?) == 88,
                    "capacity eviction lost captured packets or bytes"
                );
            }
            datagrams += 1;
        }
        worker.shutdown()?;
        ensure!(
            seen == ports && datagrams < ports.len() / 2,
            "capacity exports were not batched"
        );
        let status = worker.snapshot();
        ensure!(
            status["state"] == "stopped"
                && status["dropped_packets"] == "0"
                && status["statistics_complete"] == true
                && status.get("error").is_none(),
            "capacity-driven export or shutdown failed: {status}"
        );
        Ok(())
    });
}

#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_flow_sustained_capture_above_old_receive_ceiling() {
    isolated(|| {
        for version in [5, 10] {
            for sampling_rate in [1, 3, 4] {
                let collector = UdpSocket::bind("127.0.0.1:2055")?;
                collector.set_read_timeout(Some(Duration::from_secs(5)))?;
                let target = UdpSocket::bind("127.0.0.1:25001")?;
                let sender = UdpSocket::bind("127.0.0.1:25002")?;
                let config = config::Flow {
                    name: "throughput-test".into(),
                    enabled: true,
                    interface: "lo".into(),
                    collector: "127.0.0.1:2055".into(),
                    export_version: version,
                    sampling_rate,
                    max_message_size: 1200,
                    max_flows: 100,
                    snaplen: 128,
                    promiscuous: false,
                    capture_filter: String::new(),
                    timeouts: std::collections::BTreeMap::from([("general".into(), 1)]),
                };
                let mut worker = worker::Worker::start(
                    "flow-throughput-test".into(),
                    None,
                    json!({"name":"throughput-test"}),
                    move || flow::prepare(config.clone(), true),
                )?;
                if version == 10 {
                    let mut initial = [0; 132];
                    for _ in 0..2 {
                        ensure!(
                            collector.recv(&mut initial)? == 132
                                && initial[16..18] == 2u16.to_be_bytes(),
                            "missing initial IPFIX template copy"
                        );
                    }
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while worker.snapshot()["active_flows"] != 0 && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    ensure!(
                        worker.snapshot()["active_flows"] == 0,
                        "initial template capture did not drain before measured traffic"
                    );
                }
                let started = Instant::now();
                const DATAGRAMS: u32 = 32_768;
                for _ in 0..DATAGRAMS / 64 {
                    for _ in 0..64 {
                        sender.send_to(&[0; 16], target.local_addr()?)?;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                let elapsed = started.elapsed();
                // Loopback delivers both outgoing and incoming copies to AF_PACKET.
                let captured = DATAGRAMS * 2;
                ensure!(
                    f64::from(captured) / elapsed.as_secs_f64() > 25_600.0,
                    "fixture did not exceed the old 256 packets/10ms ceiling: {elapsed:?}"
                );
                let mut buffer = [0; 2048];
                let n = receive_flow(&collector, &mut buffer, version)?;
                let (packets, bytes) = if version == 5 {
                    ensure!(
                        n == 72 && buffer[..2] == version.to_be_bytes(),
                        "expected one fixed-format flow, received {n} bytes"
                    );
                    let record = 24;
                    (
                        u64::from(u32::from_be_bytes(
                            buffer[record + 16..record + 20].try_into()?,
                        )),
                        u64::from(u32::from_be_bytes(
                            buffer[record + 20..record + 24].try_into()?,
                        )),
                    )
                } else {
                    let record = 20;
                    ensure!(
                        n == record + 52 && buffer[..2] == version.to_be_bytes(),
                        "expected one template-based flow, received {n} bytes"
                    );
                    (
                        u64::from_be_bytes(buffer[record + 15..record + 23].try_into()?),
                        u64::from_be_bytes(buffer[record + 23..record + 31].try_into()?),
                    )
                };
                ensure!(
                    packets == u64::from(captured / sampling_rate) && bytes == packets * 44,
                    "capture/sampling lost or duplicated packets: {packets}, {bytes} bytes, version {version}, sampling {sampling_rate}"
                );
                let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let sending = stop.clone();
                let destination = target.local_addr()?;
                let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
                sender.set_write_timeout(Some(Duration::from_millis(250)))?;
                let traffic = std::thread::spawn(move || -> Result<()> {
                    sender.send_to(&[0; 16], destination)?;
                    ready_tx.send(())?;
                    while !sending.load(std::sync::atomic::Ordering::Acquire) {
                        for _ in 0..64 {
                            sender.send_to(&[0; 16], destination)?;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Ok(())
                });
                let ready = ready_rx.recv_timeout(Duration::from_secs(1));
                let start = Instant::now();
                let shutdown = worker.shutdown();
                stop.store(true, std::sync::atomic::Ordering::Release);
                traffic.join().expect("traffic thread panic")?;
                ready?;
                shutdown?;
                ensure!(
                    start.elapsed() < Duration::from_secs(1),
                    "capture shutdown exceeded 1s"
                );
                let status = worker.snapshot();
                ensure!(
                    status["state"] == "stopped"
                        && status["dropped_packets"] == "0"
                        && status["statistics_complete"] == true
                        && status.get("error").is_none(),
                    "sustained capture lost packets or failed: {status}"
                );
            }
        }
        Ok(())
    });
}

#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_flow_shutdown_publishes_final_export_counters() {
    isolated(|| {
        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_secs(3)))?;
        let target = UdpSocket::bind("127.0.0.1:25001")?;
        let sender = UdpSocket::bind("127.0.0.1:25002")?;
        let config = config::Flow {
            name: "shutdown-counters".into(),
            enabled: true,
            interface: "lo".into(),
            collector: "127.0.0.1:2055".into(),
            export_version: 5,
            sampling_rate: 1,
            max_message_size: 1200,
            max_flows: 100,
            snaplen: 128,
            promiscuous: false,
            capture_filter: "udp".into(),
            timeouts: std::collections::BTreeMap::from([
                ("general".into(), 60),
                ("expint".into(), 0),
            ]),
        };
        let mut worker = worker::Worker::start(
            "flow-shutdown-counters".into(),
            None,
            json!({"name":"shutdown-counters"}),
            move || flow::prepare(config.clone(), true),
        )?;
        sender.send_to(&[0; 16], target.local_addr()?)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while worker.snapshot()["active_flows"] != 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let before = worker.snapshot();
        ensure!(
            before["active_flows"] == 1
                && before["exported_flows"] == 0
                && before["exported_packets"] == "0",
            "expected one unexported active flow: {before}"
        );
        worker.shutdown()?;
        let mut buffer = [0; 2048];
        let n = collector.recv(&mut buffer)?;
        ensure!(n == 72, "expected one shutdown v5 record, got {n} bytes");
        let packets = u32::from_be_bytes(buffer[40..44].try_into()?);
        let bytes = u32::from_be_bytes(buffer[44..48].try_into()?);
        let expected_bytes = n.to_string();
        let expected_flow_packets = packets.to_string();
        let expected_flow_bytes = bytes.to_string();
        let after = worker.snapshot();
        ensure!(
            after["state"] == "stopped"
                && after["exported_flows"] == 1
                && after["exported_packets"] == "1"
                && after["exported_bytes"].as_str() == Some(expected_bytes.as_str())
                && after["exported_flow_packets"].as_str() == Some(expected_flow_packets.as_str())
                && after["exported_flow_bytes"].as_str() == Some(expected_flow_bytes.as_str())
                && after["export_errors"] == "0",
            "shutdown export totals do not match collector datagram: {after}"
        );
        Ok(())
    });
}

#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_af_packet_capture_exports_v5_ipfix_and_ipv6() {
    isolated(|| {
        let directory =
            std::env::current_dir()?.join(format!("native-flow-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory)?;
        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_secs(3)))?;
        for version in [5u16, 10] {
            let config = config::Flow {
                name: "test".into(),
                enabled: true,
                interface: "lo".into(),
                collector: "127.0.0.1:2055".into(),
                export_version: version,
                sampling_rate: 1,
                max_message_size: 1200,
                max_flows: 100,
                snaplen: 128,
                promiscuous: false,
                capture_filter: String::new(),
                timeouts: std::collections::BTreeMap::from([("general".into(), 1)]),
            };
            let mut worker = worker::Worker::start(
                "flow-test".into(),
                None,
                json!({"name":"flow-test"}),
                move || flow::prepare(config.clone(), true),
            )?;
            let target = UdpSocket::bind(if version == 5 {
                "127.0.0.1:25001"
            } else {
                "[::1]:25001"
            })?;
            let sender = UdpSocket::bind(if version == 5 {
                "127.0.0.1:25002"
            } else {
                "[::1]:25002"
            })?;
            sender.send_to(b"flow-test-native", target.local_addr()?)?;
            let mut buffer = [0; 2048];
            let n = receive_flow(&collector, &mut buffer, version)?;
            ensure!(
                (72..=1200).contains(&n) && buffer[..2] == version.to_be_bytes(),
                "invalid native NetFlow export"
            );
            ensure!(buffer[2..4] != [0, 0], "empty native flow export");
            let status = worker.snapshot();
            ensure!(
                status["dropped_packets"] == "0" && status["statistics_complete"] == true,
                "fresh loss-free exporter did not reset capture statistics: {status}"
            );
            worker.shutdown()?;
            let status = worker.snapshot();
            ensure!(
                status["state"] == "stopped",
                "flow worker shutdown failed: {}",
                status
            );
            for field in [
                "exported_packets",
                "exported_bytes",
                "exported_flow_packets",
                "exported_flow_bytes",
            ] {
                ensure!(
                    status[field]
                        .as_str()
                        .and_then(|value| value.parse::<u64>().ok())
                        .is_some_and(|value| value > 0),
                    "missing final export counter {field}: {status}"
                );
            }
            ensure!(
                status["exported_flows"]
                    .as_u64()
                    .is_some_and(|value| value > 0)
                    && status["export_errors"] == "0",
                "incorrect final export totals: {status}"
            );
            let flow_bytes = if version == 5 { "88" } else { "128" };
            ensure!(
                status["exported_flow_packets"] == "2"
                    && status["exported_flow_bytes"] == flow_bytes,
                "unsampled exporter did not account both loopback copies exactly: {status}"
            );
            if version == 5 {
                ensure!(buffer[22..24] == [0, 0], "v5 advertised sampling");
            }
            if version == 10 {
                ensure!(
                    buffer[16..18] == 257u16.to_be_bytes(),
                    "IPv6 export did not use template257"
                );
                let record = 20;
                let interval = record + 71;
                ensure!(
                    buffer[interval..interval + 4] == 1u32.to_be_bytes()
                        && buffer[interval + 4] == 1,
                    "IPFIX advertised sampled records"
                );
            }
        }
        std::fs::remove_dir_all(directory)?;
        Ok(())
    });
}

fn ipv4_syn_with_options(source_port: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 60];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&60u16.to_be_bytes());
    packet[6] = 0x40;
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[10, 4, 40, 40]);
    packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&443u16.to_be_bytes());
    packet[24..28].copy_from_slice(&531_400_672u32.to_be_bytes());
    packet[32] = 10 << 4;
    packet[33] = 0x02;
    packet[34..36].copy_from_slice(&64240u16.to_be_bytes());
    // MSS, SACK permitted, timestamps, NOP and window scale: a 40-byte TCP header.
    packet[40..60].copy_from_slice(&[
        2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 10,
    ]);
    packet
}

fn ipfix_ipv4_records(message: &[u8]) -> Vec<(u16, u8, u64, u64)> {
    let mut records = Vec::new();
    let mut offset = 16;
    while offset + 4 <= message.len() {
        let id = u16::from_be_bytes([message[offset], message[offset + 1]]);
        let length = u16::from_be_bytes([message[offset + 2], message[offset + 3]]) as usize;
        if length < 4 || offset + length > message.len() {
            break;
        }
        if id == 256 {
            for record in message[offset + 4..offset + length].chunks_exact(52) {
                records.push((
                    u16::from_be_bytes([record[8], record[9]]),
                    record[14],
                    u64::from_be_bytes(record[15..23].try_into().unwrap()),
                    u64::from_be_bytes(record[23..31].try_into().unwrap()),
                ));
            }
        }
        offset += length;
    }
    records
}

#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_syn_retransmissions_aggregate_and_every_flow_exports_with_default_timeouts() {
    isolated(|| {
        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_secs(5)))?;
        let config = config::Flow {
            name: "syn-retransmit".into(),
            enabled: true,
            interface: "lo".into(),
            collector: "127.0.0.1:2055".into(),
            export_version: 10,
            sampling_rate: 1,
            max_message_size: 1200,
            max_flows: 4096,
            snaplen: 256,
            promiscuous: false,
            capture_filter: String::new(),
            timeouts: std::collections::BTreeMap::new(),
        };
        let mut worker = worker::Worker::start(
            "flow-syn-retransmit".into(),
            None,
            json!({"name":"syn-retransmit"}),
            move || flow::prepare(config.clone(), true),
        )?;
        let ports = [52216u16, 34696, 45366, 56606];
        let retransmissions_ms = [0u64, 1000, 2000, 3000, 4000, 5000, 7000];
        let mut schedule: Vec<(u64, u16)> = ports
            .iter()
            .enumerate()
            .flat_map(|(index, port)| {
                retransmissions_ms
                    .iter()
                    .map(move |offset| (index as u64 * 2000 + offset, *port))
            })
            .collect();
        schedule.sort_unstable();
        let raw = linux::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW)?;
        let start = Instant::now();
        for (offset, port) in schedule {
            std::thread::sleep(
                (start + Duration::from_millis(offset)).saturating_duration_since(Instant::now()),
            );
            linux::send(
                raw.as_raw_fd(),
                &ipv4_syn_with_options(port),
                "127.0.0.1:0".parse()?,
                0,
            )?;
        }
        let mut received: std::collections::BTreeMap<u16, Vec<(u8, u64, u64)>> = Default::default();
        let deadline = Instant::now() + Duration::from_secs(100);
        let mut buffer = [0; 2048];
        while received.len() < ports.len() && Instant::now() < deadline {
            let n = match collector.recv(&mut buffer) {
                Ok(n) => n,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            for (port, flags, packets, bytes) in ipfix_ipv4_records(&buffer[..n]) {
                if ports.contains(&port) {
                    received
                        .entry(port)
                        .or_default()
                        .push((flags, packets, bytes));
                }
            }
        }
        let status = worker.snapshot();
        worker.shutdown()?;
        // Loopback delivers both the outgoing and incoming copy of every raw packet.
        let expected = (2, 14, 840);
        ensure!(
            ports
                .iter()
                .all(|port| received.get(port).map(Vec::as_slice) == Some(&[expected][..])),
            "retransmitted SYNs were not aggregated into one complete record per flow: {received:?}; status {status}"
        );
        ensure!(
            status["malformed_packets"] == 0 && status["dropped_packets"] == "0",
            "SYN capture reported malformed or dropped packets: {status}"
        );
        ensure!(
            status["capture_buffer_bytes"]
                .as_u64()
                .is_some_and(|bytes| bytes >= 8 * 1024 * 1024),
            "capture receive buffer was not published or is smaller than 2x4 MiB: {status}"
        );
        Ok(())
    });
}

#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_capture_buffer_request_is_not_capped_by_rmem_max() {
    isolated(|| {
        let limit: i32 = std::fs::read_to_string("/proc/sys/net/core/rmem_max")?
            .trim()
            .parse()?;
        // Ask for more than the sysctl cap so a plain SO_RCVBUF would be clamped to it.
        let requested = limit.saturating_mul(4);
        let fd = linux::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        )?;
        let granted = flow::set_capture_buffer(fd.as_raw_fd(), requested)?;
        ensure!(
            granted >= 2 * requested as usize,
            "granted {granted} bytes for a {requested}-byte request above rmem_max {limit}"
        );
        // Contrast: the previous plain SO_RCVBUF request is silently capped by the sysctl.
        let capped = linux::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        )?;
        linux::option(
            capped.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &requested,
        )?;
        let mut plain = 0i32;
        let mut size = std::mem::size_of_val(&plain) as libc::socklen_t;
        linux::check(unsafe {
            libc::getsockopt(
                capped.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &mut plain as *mut _ as *mut libc::c_void,
                &mut size,
            )
        })?;
        ensure!(
            plain as usize <= 2 * limit as usize && (plain as usize) < granted,
            "plain SO_RCVBUF was expected to be capped at 2x rmem_max {limit}, got {plain}"
        );
        Ok(())
    });
}

type StressKey = (std::net::IpAddr, std::net::IpAddr, u16, u16, u8);

#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges"]
fn native_collector_refusal_does_not_restart_the_exporter_and_flows_arrive_after_recovery() {
    isolated(|| {
        let config = config::Flow {
            name: "refused".into(),
            enabled: true,
            interface: "lo".into(),
            collector: "127.0.0.1:2055".into(),
            export_version: 10,
            sampling_rate: 1,
            max_message_size: 1200,
            max_flows: 1000,
            snaplen: 128,
            promiscuous: false,
            capture_filter: "udp".into(),
            timeouts: std::collections::BTreeMap::from([
                ("general".into(), 1),
                ("expint".into(), 0),
            ]),
        };
        // No collector is listening yet: every export draws ICMP port-unreachable, which a
        // connected UDP socket reports as ECONNREFUSED on a later send.
        let mut worker = worker::Worker::start(
            "flow-refused".into(),
            None,
            json!({"name":"refused"}),
            move || flow::prepare(config.clone(), true),
        )?;
        let target = UdpSocket::bind("127.0.0.1:25001")?;
        let mut senders = Vec::new();
        for _ in 0..20 {
            let sender = UdpSocket::bind("127.0.0.1:0")?;
            sender.send_to(b"during-outage", target.local_addr()?)?;
            senders.push(sender);
            std::thread::sleep(Duration::from_millis(300));
        }
        std::thread::sleep(Duration::from_secs(2));
        let outage = worker.snapshot();
        let errors: u64 = outage["export_errors"]
            .as_str()
            .context("missing export error counter")?
            .parse()?;
        ensure!(
            errors >= 1
                && outage["state"] == "running"
                && outage["restart_count"] == 0
                && outage["last_export_error"]
                    .as_str()
                    .is_some_and(|error| error.contains("Connection refused")),
            "a refusing collector must be counted without restarting the exporter: {outage}"
        );
        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_millis(500)))?;
        let mut recovery_ports = std::collections::BTreeSet::new();
        for _ in 0..5 {
            let sender = UdpSocket::bind("127.0.0.1:0")?;
            sender.send_to(b"after-recovery", target.local_addr()?)?;
            recovery_ports.insert(sender.local_addr()?.port());
            senders.push(sender);
            std::thread::sleep(Duration::from_millis(300));
        }
        let (mut templates, mut seen) = (0u32, std::collections::BTreeSet::new());
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut buffer = [0u8; 2048];
        while Instant::now() < deadline && !recovery_ports.is_subset(&seen) {
            let Ok(n) = collector.recv(&mut buffer) else {
                continue;
            };
            if n >= 18 && buffer[16..18] == 2u16.to_be_bytes() {
                templates += 1;
            }
            for ((_, _, sport, _, _), _, _, _) in ipfix_flow_records(&buffer[..n]) {
                seen.insert(sport);
            }
        }
        let status = worker.snapshot();
        worker.shutdown()?;
        ensure!(
            recovery_ports.is_subset(&seen) && templates >= 2,
            "flows or templates did not arrive after the collector recovered: templates {templates}, seen {seen:?}, status {status}"
        );
        ensure!(
            status["state"] == "running" && status["restart_count"] == 0,
            "exporter restarted: {status}"
        );
        Ok(())
    });
}

#[derive(Clone, Copy)]
struct StressFlow {
    source: std::net::Ipv4Addr,
    destination: std::net::Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    protocol: u8,
}

// kind 0: IPv4 packet, 1: non-first IPv4 fragment (must be excluded), 2: IPv6 UDP datagram,
// 3: IPv4 first fragment (exported with its ports).
#[derive(Clone, Copy)]
struct StressPacket {
    flow: u32,
    length: u16,
    flags: u8,
    kind: u8,
}

#[derive(Default)]
struct StressPlan {
    flows: Vec<StressFlow>,
    packets: Vec<StressPacket>,
    // Each raw packet is captured twice on loopback: outgoing and incoming.
    expected: std::collections::HashMap<StressKey, (u64, u64, u8)>,
    fragments: u64,
}

impl StressPlan {
    fn flow(&mut self, rng: &mut impl rand::Rng, protocol: u8, source_port: u16, port: u16) -> u32 {
        let index = self.flows.len() as u32;
        let n = index + 1;
        self.flows.push(StressFlow {
            source: std::net::Ipv4Addr::new(10, (n >> 16) as u8, (n >> 8) as u8, n as u8),
            destination: std::net::Ipv4Addr::new(
                127,
                rng.gen_range(0..=255),
                rng.gen_range(0..=255),
                rng.gen_range(1..=254),
            ),
            source_port,
            destination_port: if port == 2055 { 2056 } else { port },
            protocol,
        });
        index
    }

    fn packet(&mut self, flow: u32, length: u16, flags: u8) {
        self.packet_kind(flow, length, flags, 0);
    }

    fn packet_kind(&mut self, flow: u32, length: u16, flags: u8, kind: u8) {
        let f = self.flows[flow as usize];
        let entry = self
            .expected
            .entry((
                f.source.into(),
                f.destination.into(),
                f.source_port,
                f.destination_port,
                f.protocol,
            ))
            .or_default();
        entry.0 += 2;
        entry.1 += 2 * u64::from(length);
        entry.2 |= flags;
        self.packets.push(StressPacket {
            flow,
            length,
            flags,
            kind,
        });
    }
}

fn stress_ipv4_packet(flow: &StressFlow, packet: &StressPacket) -> Vec<u8> {
    let mut bytes = vec![0u8; usize::from(packet.length)];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&packet.length.to_be_bytes());
    let fragment_field: u16 = match packet.kind {
        1 => 0x2000 | 185,
        3 => 0x2000,
        _ => 0x4000,
    };
    bytes[6..8].copy_from_slice(&fragment_field.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = flow.protocol;
    bytes[12..16].copy_from_slice(&flow.source.octets());
    bytes[16..20].copy_from_slice(&flow.destination.octets());
    match flow.protocol {
        6 => {
            bytes[20..22].copy_from_slice(&flow.source_port.to_be_bytes());
            bytes[22..24].copy_from_slice(&flow.destination_port.to_be_bytes());
            bytes[24..28].copy_from_slice(&531_400_672u32.to_be_bytes());
            bytes[33] = packet.flags;
            bytes[34..36].copy_from_slice(&64240u16.to_be_bytes());
            if packet.length == 60 && packet.flags == 0x02 {
                bytes[32] = 10 << 4;
                bytes[40..60].copy_from_slice(&[
                    2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 10,
                ]);
            } else {
                bytes[32] = 5 << 4;
            }
        }
        17 => {
            bytes[20..22].copy_from_slice(&flow.source_port.to_be_bytes());
            bytes[22..24].copy_from_slice(&flow.destination_port.to_be_bytes());
            // The UDP length of a first fragment spans the following fragments.
            let udp_length = if packet.kind == 3 {
                4000
            } else {
                packet.length - 20
            };
            bytes[24..26].copy_from_slice(&udp_length.to_be_bytes());
        }
        1 => bytes[20] = 8,
        _ => {}
    }
    bytes
}

fn ipfix_flow_records(message: &[u8]) -> Vec<(StressKey, u8, u64, u64)> {
    use std::net::IpAddr;
    let mut records = Vec::new();
    let mut offset = 16;
    while offset + 4 <= message.len() {
        let id = u16::from_be_bytes([message[offset], message[offset + 1]]);
        let length = u16::from_be_bytes([message[offset + 2], message[offset + 3]]) as usize;
        if length < 4 || offset + length > message.len() {
            break;
        }
        let body = &message[offset + 4..offset + length];
        let u16_at = |r: &[u8], at: usize| u16::from_be_bytes([r[at], r[at + 1]]);
        let u64_at = |r: &[u8], at: usize| u64::from_be_bytes(r[at..at + 8].try_into().unwrap());
        match id {
            256 => records.extend(body.chunks_exact(52).map(|r| {
                (
                    (
                        IpAddr::from([r[0], r[1], r[2], r[3]]),
                        IpAddr::from([r[4], r[5], r[6], r[7]]),
                        u16_at(r, 8),
                        u16_at(r, 10),
                        r[12],
                    ),
                    r[14],
                    u64_at(r, 15),
                    u64_at(r, 23),
                )
            })),
            257 => records.extend(body.chunks_exact(76).map(|r| {
                (
                    (
                        IpAddr::from(<[u8; 16]>::try_from(&r[0..16]).unwrap()),
                        IpAddr::from(<[u8; 16]>::try_from(&r[16..32]).unwrap()),
                        u16_at(r, 32),
                        u16_at(r, 34),
                        r[36],
                    ),
                    r[38],
                    u64_at(r, 39),
                    u64_at(r, 47),
                )
            })),
            _ => {}
        }
        offset += length;
    }
    records
}

#[derive(Default)]
struct StressCollected {
    flows: std::collections::HashMap<StressKey, (u64, u64, u8, u32)>,
    datagrams: u64,
    records: u64,
    sequence_gaps: u64,
    next_sequence: std::collections::HashMap<u32, u32>,
    packets: u64,
}

fn stress_env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

// Tunables: NETCONTROL_FLOW_STRESS_PPS (sent packets/s, default 20000),
// NETCONTROL_FLOW_STRESS_SCALE (flow-count multiplier, default 1) and
// NETCONTROL_FLOW_STRESS_MAX_FLOWS (exporter table size, default 65536).
#[test]
#[ignore = "requires NETCONTROL_INTEGRATION=1 and Linux namespace/raw-socket privileges; takes minutes"]
fn native_mixed_traffic_volume_accounts_every_packet_or_reports_capture_loss() {
    isolated(|| {
        use rand::{Rng, seq::SliceRandom};
        use std::sync::{Arc, Mutex, atomic::AtomicBool};
        let pps = stress_env("NETCONTROL_FLOW_STRESS_PPS", 20_000).max(100);
        let scale = stress_env("NETCONTROL_FLOW_STRESS_SCALE", 1).max(1);
        let max_flows = stress_env("NETCONTROL_FLOW_STRESS_MAX_FLOWS", 65_536) as usize;
        let mut rng = rand::thread_rng();
        let mut plan = StressPlan::default();
        for _ in 0..2000 * scale {
            let source_port: u16 = rng.gen_range(1024..=65000);
            let flow = plan.flow(&mut rng, 6, source_port, 443);
            for _ in 0..7 {
                plan.packet(flow, 60, 0x02);
            }
        }
        for _ in 0..2000 * scale {
            let port: u16 = [80, 443, 22, 8080][rng.gen_range(0..4)];
            let source_port: u16 = rng.gen_range(1024..=65000);
            let flow = plan.flow(&mut rng, 6, source_port, port);
            let count = rng.gen_range(5..=150);
            for index in 0..count {
                let length = match rng.gen_range(0..10) {
                    0..=4 => 40,
                    5..=7 => 1500,
                    _ => rng.gen_range(40..=1500),
                };
                let flags = if index + 1 == count {
                    [0x11, 0x14, 0x10][rng.gen_range(0..3)]
                } else if index == 0 {
                    0x18
                } else {
                    0x10
                };
                plan.packet(flow, length, flags);
            }
        }
        for _ in 0..2000 * scale {
            let (source_port, port): (u16, u16) =
                (rng.gen_range(1024..=65000), rng.gen_range(1024..=65000));
            let flow = plan.flow(&mut rng, 17, source_port, port);
            for _ in 0..rng.gen_range(1..=40) {
                plan.packet(flow, rng.gen_range(28..=1400), 0);
            }
        }
        for _ in 0..500 * scale {
            let flow = plan.flow(&mut rng, 1, 0, 0x0800);
            for _ in 0..rng.gen_range(1..=8) {
                plan.packet(flow, rng.gen_range(28..=84), 0);
            }
        }
        for _ in 0..200 * scale {
            let flow = plan.flow(&mut rng, 47, 0, 0);
            for _ in 0..rng.gen_range(1..=10) {
                plan.packet(flow, 44, 0);
            }
        }
        for _ in 0..500 * scale {
            let flow = plan.flow(&mut rng, 17, 5000, 5001);
            plan.packets.push(StressPacket {
                flow,
                length: 1500,
                flags: 0,
                kind: 1,
            });
            plan.fragments += 1;
        }
        for _ in 0..300 * scale {
            let flow = plan.flow(&mut rng, 17, 5002, 5003);
            for _ in 0..rng.gen_range(1..=3) {
                plan.packet_kind(flow, 1500, 0, 3);
            }
        }
        let v6_target = UdpSocket::bind("[::1]:0")?;
        let v6_port = v6_target.local_addr()?.port();
        let mut v6_senders = Vec::new();
        for _ in 0..100 * scale {
            let sender = UdpSocket::bind("[::1]:0")?;
            let source_port = sender.local_addr()?.port();
            let index = v6_senders.len() as u32;
            let entry = plan
                .expected
                .entry((
                    std::net::Ipv6Addr::LOCALHOST.into(),
                    std::net::Ipv6Addr::LOCALHOST.into(),
                    source_port,
                    v6_port,
                    17,
                ))
                .or_default();
            for _ in 0..rng.gen_range(1..=20) {
                let length = rng.gen_range(0..=1200u16);
                entry.0 += 2;
                entry.1 += 2 * (48 + u64::from(length));
                plan.packets.push(StressPacket {
                    flow: index,
                    length,
                    flags: 0,
                    kind: 2,
                });
            }
            v6_senders.push(sender);
        }
        plan.packets.shuffle(&mut rng);
        let sent_packets = plan.packets.len() as u64;
        let expected_packets: u64 = plan.expected.values().map(|value| value.0).sum();
        let expected_bytes: u64 = plan.expected.values().map(|value| value.1).sum();

        let collector = UdpSocket::bind("127.0.0.1:2055")?;
        collector.set_read_timeout(Some(Duration::from_millis(100)))?;
        // The collector must not be the lossy part of the measurement.
        let _ = linux::option(
            collector.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &(256 * 1024 * 1024i32),
        );
        let collected = Arc::new(Mutex::new(StressCollected::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let (collected, stop) = (collected.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut buffer = vec![0u8; 65536];
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    let Ok(n) = collector.recv(&mut buffer) else {
                        continue;
                    };
                    let message = &buffer[..n];
                    if n < 16 || message[..2] != 10u16.to_be_bytes() {
                        continue;
                    }
                    let sequence = u32::from_be_bytes(message[8..12].try_into().unwrap());
                    let domain = u32::from_be_bytes(message[12..16].try_into().unwrap());
                    let records = ipfix_flow_records(message);
                    let mut state = collected.lock().unwrap();
                    state.datagrams += 1;
                    if state
                        .next_sequence
                        .get(&domain)
                        .is_some_and(|next| *next != sequence)
                    {
                        state.sequence_gaps += 1;
                    }
                    state
                        .next_sequence
                        .insert(domain, sequence.wrapping_add(records.len() as u32));
                    for (key, flags, packets, bytes) in records {
                        state.records += 1;
                        state.packets += packets;
                        let entry = state.flows.entry(key).or_default();
                        entry.0 += packets;
                        entry.1 += bytes;
                        entry.2 |= flags;
                        entry.3 += 1;
                    }
                }
            })
        };

        let config = config::Flow {
            name: "mixed-volume".into(),
            enabled: true,
            interface: "lo".into(),
            collector: "127.0.0.1:2055".into(),
            export_version: 10,
            sampling_rate: 1,
            max_message_size: 1200,
            max_flows,
            snaplen: 256,
            promiscuous: false,
            capture_filter: String::new(),
            timeouts: std::collections::BTreeMap::new(),
        };
        let mut worker = worker::Worker::start(
            "flow-mixed-volume".into(),
            None,
            json!({"name":"mixed-volume"}),
            move || flow::prepare(config.clone(), true),
        )?;

        let raw = linux::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW)?;
        let v6_destination = v6_target.local_addr()?;
        let started = Instant::now();
        let tick = Duration::from_millis(10);
        let per_tick = ((pps / 100).max(1)) as usize;
        for (index, chunk) in plan.packets.chunks(per_tick).enumerate() {
            for packet in chunk {
                if packet.kind == 2 {
                    let payload = vec![0u8; usize::from(packet.length)];
                    v6_senders[packet.flow as usize].send_to(&payload, v6_destination)?;
                    continue;
                }
                let flow = &plan.flows[packet.flow as usize];
                let bytes = stress_ipv4_packet(flow, packet);
                let (address, length) = linux::sockaddr(
                    SocketAddr::new(std::net::IpAddr::V4(flow.destination), 0),
                    0,
                );
                loop {
                    let n = unsafe {
                        libc::sendto(
                            raw.as_raw_fd(),
                            bytes.as_ptr().cast(),
                            bytes.len(),
                            libc::MSG_NOSIGNAL,
                            &address as *const _ as *const libc::sockaddr,
                            length,
                        )
                    };
                    if n >= 0 {
                        ensure!(n as usize == bytes.len(), "short raw send");
                        break;
                    }
                    let error = std::io::Error::last_os_error();
                    ensure!(
                        error.kind() == std::io::ErrorKind::WouldBlock,
                        "raw send: {error}"
                    );
                    std::thread::yield_now();
                }
            }
            std::thread::sleep(
                (started + tick * (index as u32 + 1)).saturating_duration_since(Instant::now()),
            );
        }
        let send_seconds = started.elapsed().as_secs_f64();

        // Wait out the default 60 s idle timeout, then until exports stop arriving.
        std::thread::sleep(Duration::from_secs(65));
        let mut last_total = u64::MAX;
        let mut stable_since = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let total = collected.lock().unwrap().packets;
            if total != last_total {
                last_total = total;
                stable_since = Instant::now();
            }
            if (total >= expected_packets && stable_since.elapsed() > Duration::from_secs(3))
                || stable_since.elapsed() > Duration::from_secs(20)
                || Instant::now() > deadline
            {
                break;
            }
        }
        let status = worker.snapshot();
        worker.shutdown()?;
        std::thread::sleep(Duration::from_secs(1));
        stop.store(true, std::sync::atomic::Ordering::Release);
        reader.join().expect("collector thread panic");
        let collected = collected.lock().unwrap();

        let (mut exact, mut short, mut split, mut missing_flows, mut excess) = (0u64, 0, 0, 0, 0);
        let mut got_packets = 0u64;
        let mut got_bytes = 0u64;
        let mut flag_mismatch = 0u64;
        for (key, (packets, bytes, flags)) in &plan.expected {
            match collected.flows.get(key) {
                None => missing_flows += 1,
                Some((p, b, f, records)) => {
                    got_packets += p;
                    got_bytes += b;
                    flag_mismatch += u64::from(f != flags);
                    split += u64::from(*records > 1);
                    if p == packets && b == bytes {
                        exact += 1;
                    } else if p < packets {
                        short += 1;
                    } else {
                        excess += 1;
                    }
                }
            }
        }
        let unexpected = collected
            .flows
            .keys()
            .filter(|key| !plan.expected.contains_key(*key))
            .count();
        let dropped: u64 = status["dropped_packets"]
            .as_str()
            .unwrap_or("?")
            .parse()
            .unwrap_or(u64::MAX);
        println!(
            "STRESS sent={sent_packets} ({:.0} pps over {send_seconds:.1}s) expected_captured={expected_packets} \
             flows={} exported_packets={got_packets}/{expected_packets} exported_bytes={got_bytes}/{expected_bytes} \
             exact={exact} short={short} excess={excess} missing={missing_flows} split={split} flag_mismatch={flag_mismatch} \
             unexpected_keys={unexpected} datagrams={} records={} sequence_gaps={} kernel_drops={dropped} status={status}",
            sent_packets as f64 / send_seconds,
            plan.expected.len(),
            collected.datagrams,
            collected.records,
            collected.sequence_gaps,
        );
        ensure!(
            collected.sequence_gaps == 0,
            "collector-side sequence gaps confound the measurement"
        );
        ensure!(
            status["malformed_packets"] == 0 && status["filtered_packets"] == 0,
            "valid traffic was reported malformed or filtered: {status}"
        );
        ensure!(
            status["export_errors"] == "0"
                && status["state"] == "running"
                && status["restart_count"] == 0,
            "exporter failed or restarted during the run: {status}"
        );
        let excluded: u64 = status["excluded_packets"].as_u64().unwrap_or(u64::MAX);
        if dropped == 0 {
            ensure!(
                excluded == 2 * plan.fragments,
                "fragment exclusions were not counted exactly: {status}"
            );
            let counter = |name: &str| -> u64 {
                status[name]
                    .as_str()
                    .map_or_else(|| status[name].as_u64(), |text| text.parse().ok())
                    .unwrap_or(u64::MAX)
            };
            ensure!(
                counter("captured_packets")
                    == counter("accounted_packets")
                        + counter("collector_excluded_packets")
                        + excluded
                        + counter("filtered_packets")
                        + counter("malformed_packets")
                    && counter("accounted_packets") >= expected_packets,
                "packets-seen counters do not reconcile: {status}"
            );
            ensure!(
                got_packets == expected_packets
                    && got_bytes == expected_bytes
                    && exact as usize == plan.expected.len()
                    && flag_mismatch == 0
                    && excess == 0,
                "no kernel drops were reported but accounting is not exact (see STRESS line)"
            );
        } else {
            // Dropped copies are never seen, so exclusions can only undercount.
            ensure!(
                excluded <= 2 * plan.fragments
                    && status["statistics_complete"] == false
                    && expected_packets.saturating_sub(got_packets) <= dropped
                    && excess == 0,
                "capture loss was larger than, or inconsistent with, the reported drops (see STRESS line)"
            );
        }
        Ok(())
    });
}
