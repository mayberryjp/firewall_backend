use super::{networking, read_json, remove_durable, session, write_json};
use crate::model::{Route, TrackedRoute};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use netcontrol_core::GatewayMonitor;
use netlink_packet_route::route::RouteProtocol;
use rtnetlink::IpVersion;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs::File, path::Path, sync::Arc};

#[derive(Clone, Debug)]
pub struct Installed {
    pub tracked: TrackedRoute,
    pub monitor: GatewayMonitor,
    pub route: Route,
}

pub struct Candidate {
    pub tracked: TrackedRoute,
    pub monitor: GatewayMonitor,
    pub route: Option<Route>,
    pub reason: &'static str,
    pub error: Option<String>,
}

fn key(route: &Route) -> (u32, u32, String) {
    (route.table, route.metric, route.destination.clone())
}

// The durable union covers both sides of an interrupted kernel update.
fn sync(namespace: Arc<File>, ledger: &Path, previous: &[Route], next: &[Route]) -> Result<()> {
    let recorded: Vec<Route> = if ledger.try_exists()? {
        read_json(ledger)?
    } else {
        Vec::new()
    };
    let mut owned = recorded.clone();
    owned.extend_from_slice(previous);
    owned.extend_from_slice(next);
    owned.sort();
    owned.dedup();
    if owned.is_empty() {
        return Ok(());
    }
    if recorded != owned {
        write_json(ledger, &owned)?;
    }
    let complete = owned == next;
    let wanted = next.to_vec();
    session(namespace, move |runtime, handle| {
        runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let links = networking::links(handle).await?;
                let names: BTreeMap<_, _> = links
                    .iter()
                    .map(|link| (link.header.index, networking::name(link)))
                    .collect();
                let mut present = Vec::new();
                let mut remove = Vec::new();
                for version in [IpVersion::V4, IpVersion::V6] {
                    for message in handle
                        .route()
                        .get(networking::route_query(version))
                        .execute()
                        .try_collect::<Vec<_>>()
                        .await?
                    {
                        if !owned.iter().any(|route| {
                            networking::route_key(&message)
                                .is_ok_and(|observed| observed == key(route))
                        }) {
                            continue;
                        }
                        ensure!(
                            message.header.protocol == RouteProtocol::Other(crate::model::PROTOCOL),
                            "tracked route conflicts with a foreign route"
                        );
                        let route = networking::decode_owned_route(&message, &names, None)?;
                        ensure!(owned.contains(&route), "tracked route ownership/path drift");
                        if wanted.contains(&route) {
                            present.push(route);
                        } else {
                            remove.push(message);
                        }
                    }
                }
                for message in remove {
                    handle.route().del(message).execute().await?;
                }
                for route in &wanted {
                    if !present.contains(route) {
                        networking::install_route(handle, route, &links, &Default::default())
                            .await?;
                    }
                }
                let mut observed = Vec::new();
                for version in [IpVersion::V4, IpVersion::V6] {
                    for message in handle
                        .route()
                        .get(networking::route_query(version))
                        .execute()
                        .try_collect::<Vec<_>>()
                        .await?
                    {
                        if owned.iter().any(|route| {
                            networking::route_key(&message)
                                .is_ok_and(|observed| observed == key(route))
                        }) {
                            ensure!(
                                message.header.protocol
                                    == RouteProtocol::Other(crate::model::PROTOCOL),
                                "tracked route readback has foreign ownership"
                            );
                            observed.push(networking::decode_owned_route(&message, &names, None)?);
                        }
                    }
                }
                observed.sort();
                let mut expected = wanted.clone();
                expected.sort();
                ensure!(
                    observed == expected,
                    "tracked route update did not converge"
                );
                Ok(())
            })
            .await
            .context("tracked route kernel update timed out")?
        })
    })?;
    if next.is_empty() {
        remove_durable(ledger)
    } else if complete {
        Ok(())
    } else {
        write_json(ledger, &next)
    }
}

pub fn recover(namespace: Arc<File>, ledger: &Path) -> Result<()> {
    sync(namespace, ledger, &[], &[])
}

pub fn clear(namespace: Arc<File>, ledger: &Path, installed: &mut Vec<Installed>) -> Result<()> {
    let previous: Vec<_> = installed.iter().map(|value| value.route.clone()).collect();
    sync(namespace, ledger, &previous, &[])?;
    installed.clear();
    Ok(())
}

pub fn update(
    namespace: Arc<File>,
    ledger: &Path,
    installed: &mut Vec<Installed>,
    candidates: Vec<Candidate>,
    rows: &mut Vec<Value>,
) -> Result<()> {
    let previous: Vec<_> = installed.iter().map(|value| value.route.clone()).collect();
    let next: Vec<_> = candidates
        .iter()
        .filter_map(|value| value.route.clone())
        .collect();
    let result = sync(namespace, ledger, &previous, &next);
    let failure = result.as_ref().err().map(|error| format!("{error:#}"));
    let changed_at =
        time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?;
    let mut output = Vec::new();
    for candidate in &candidates {
        let route = &candidate.tracked.route;
        let state = if failure.is_some() {
            "error"
        } else if candidate.route.is_some() {
            "installed"
        } else {
            "suspended"
        };
        let error = failure.clone().or_else(|| candidate.error.clone());
        let mut row = json!({
            "family":if route.destination.contains(':') {"ipv6"} else {"ipv4"},
            "destination":route.destination,"table":route.table,"metric":route.metric,
            "interface":route.interface,"monitor":candidate.tracked.monitor,
            "state":state,"reason":if failure.is_some() {"kernel_error"} else {candidate.reason},
            "error":error,"installed_gateway":if failure.is_none() {
                candidate.route.as_ref().filter(|route| !route.gateway.is_empty()).map(|route| route.gateway.as_str())
            } else {None},
            "changed_at":changed_at
        });
        if let Some(old) = rows.iter().find(|old| {
            old["destination"] == row["destination"]
                && old["table"] == row["table"]
                && old["metric"] == row["metric"]
        }) {
            if old["state"] == row["state"]
                && old["reason"] == row["reason"]
                && old["error"] == row["error"]
                && old["installed_gateway"] == row["installed_gateway"]
            {
                row["changed_at"] = old["changed_at"].clone();
            } else {
                tracing::info!(destination = %route.destination, state, reason = %row["reason"], "tracked route state changed");
            }
        }
        output.push(row);
    }
    *rows = output;
    result?;
    *installed = candidates
        .into_iter()
        .filter_map(|candidate| {
            candidate.route.map(|route| Installed {
                tracked: candidate.tracked,
                monitor: candidate.monitor,
                route,
            })
        })
        .collect();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires NETCONTROL_INTEGRATION=1 and isolated Linux namespace/net_admin privileges"]
    fn route_health_ledger_recovers_and_preserves_foreign_conflicts() -> Result<()> {
        ensure!(
            std::env::var("NETCONTROL_INTEGRATION").as_deref() == Ok("1"),
            "integration opt-in required"
        );
        let namespace = std::thread::spawn(|| -> Result<_> {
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
                handle
                    .link()
                    .add(rtnetlink::LinkDummy::new("tracked0").build())
                    .execute()
                    .await?;
                let link = networking::links(handle)
                    .await?
                    .into_iter()
                    .find(|link| networking::name(link) == "tracked0")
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
                Ok(())
            })
        })?;
        let route = Route {
            destination: "198.51.100.0/24".into(),
            gateway: String::new(),
            interface: "tracked0".into(),
            table: 10000,
            metric: 10,
        };
        let directory = tempfile::tempdir()?;
        let ledger = directory.path().join("route-health.json");
        sync(
            namespace.clone(),
            &ledger,
            &[],
            std::slice::from_ref(&route),
        )?;
        assert_eq!(
            read_json::<Vec<Route>>(&ledger)?,
            std::slice::from_ref(&route)
        );
        // A restart discards cached health but retains exact runtime ownership.
        recover(namespace.clone(), &ledger)?;
        assert!(!ledger.exists());
        sync(
            namespace.clone(),
            &ledger,
            &[],
            std::slice::from_ref(&route),
        )?;
        sync(
            namespace.clone(),
            &ledger,
            std::slice::from_ref(&route),
            &[],
        )?;
        assert!(!ledger.exists());
        session(namespace.clone(), |runtime, handle| {
            runtime.block_on(async {
                let link = networking::links(handle)
                    .await?
                    .into_iter()
                    .find(|link| networking::name(link) == "tracked0")
                    .unwrap();
                handle
                    .route()
                    .add(
                        rtnetlink::RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                            .destination_prefix("198.51.100.0".parse()?, 24)
                            .output_interface(link.header.index)
                            .table_id(10000)
                            .priority(10)
                            .protocol(RouteProtocol::Other(99))
                            .build(),
                    )
                    .execute()
                    .await?;
                Ok(())
            })
        })?;
        assert!(
            sync(
                namespace.clone(),
                &ledger,
                &[],
                std::slice::from_ref(&route)
            )
            .is_err()
        );
        assert!(recover(namespace.clone(), &ledger).is_err());
        assert!(ledger.exists());
        session(namespace, |runtime, handle| {
            runtime.block_on(async {
                let routes = handle
                    .route()
                    .get(networking::route_query(IpVersion::V4))
                    .execute()
                    .try_collect::<Vec<_>>()
                    .await?;
                assert!(
                    routes
                        .iter()
                        .any(|route| route.header.protocol == RouteProtocol::Other(99))
                );
                Ok(())
            })
        })?;
        Ok(())
    }
}
