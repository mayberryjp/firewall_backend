use super::networking;
use crate::model::{Link, Network};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use netlink_packet_route::{
    AddressFamily,
    link::LinkFlags,
    route::{RouteAttribute, RouteFlags, RouteMessage, RouteProtocol, RouteType},
    rule::{RuleAction, RuleAttribute, RuleMessage},
};
use rtnetlink::{Handle, IpVersion};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
};

pub const PREFIX: u32 = 0x4e00_0000;
pub const MASK: u32 = 0xff00_0000;
const PROTOCOL: u8 = 246;
const LOOKUP: u32 = 8000;
const GUARD: u32 = 8001;

pub fn uplink(link: &Link) -> Option<&str> {
    link.wireguard.as_ref()?.get("uplink_interface")?.as_str()
}

pub fn mark(name: &str) -> Result<u32> {
    let name = CString::new(name)?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(
        index > 0 && index & MASK == 0,
        "WireGuard index unavailable or outside reserved mark range"
    );
    Ok(PREFIX | index)
}

fn reserved(mark: u32) -> bool {
    mark & MASK == PREFIX
}

pub fn owned_rule(message: &RuleMessage) -> bool {
    message
        .attributes
        .contains(&RuleAttribute::Protocol(RouteProtocol::Other(PROTOCOL)))
        && message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, RuleAttribute::FwMark(mark) if reserved(*mark)))
        && message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, RuleAttribute::Priority(LOOKUP | GUARD)))
}

fn comparable_rule(message: &RuleMessage) -> RuleMessage {
    let mut output = message.clone();
    if output
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, RuleAttribute::Table(_)))
    {
        output.header.table = 0;
    }
    output.attributes.retain(|attribute| {
        !matches!(
            attribute,
            RuleAttribute::SuppressPrefixLen(u32::MAX)
                | RuleAttribute::SuppressIfGroup(u32::MAX)
                | RuleAttribute::Table(0)
        )
    });
    output
        .attributes
        .sort_by_key(|attribute| format!("{attribute:?}"));
    output
}

fn normalized(message: &RouteMessage, table: u32) -> Result<RouteMessage> {
    let mut output = message.clone();
    output.header.table = 0;
    output.header.protocol = RouteProtocol::Other(PROTOCOL);
    output.header.flags = RouteFlags::empty();
    ensure!(
        output.header.source_prefix_length == 0 && output.header.tos == 0,
        "unsupported source-specific uplink route"
    );
    output.attributes.retain(|attribute| {
        !matches!(
            attribute,
            RouteAttribute::Table(_) | RouteAttribute::CacheInfo(_) | RouteAttribute::Preference(_)
        )
    });
    if output.header.destination_prefix_length == 0 {
        output
            .attributes
            .retain(|attribute| !matches!(attribute, RouteAttribute::Destination(_)));
    }
    if output.header.kind != RouteType::Unicast {
        output
            .attributes
            .retain(|attribute| !matches!(attribute, RouteAttribute::Oif(_)));
    }
    for attribute in &output.attributes {
        ensure!(
            matches!(
                attribute,
                RouteAttribute::Destination(_)
                    | RouteAttribute::Gateway(_)
                    | RouteAttribute::Oif(_)
                    | RouteAttribute::Priority(_)
                    | RouteAttribute::PrefSource(_)
            ),
            "unsupported uplink route attribute: {attribute:?}"
        );
    }
    output.attributes.push(RouteAttribute::Table(table));
    output.attributes.sort_by_key(|attribute| match attribute {
        RouteAttribute::Destination(_) => 1,
        RouteAttribute::Oif(_) => 4,
        RouteAttribute::Gateway(_) => 5,
        RouteAttribute::Priority(_) => 6,
        RouteAttribute::PrefSource(_) => 7,
        _ => 15,
    });
    Ok(output)
}

fn rule(version: IpVersion, mark: u32, guard: bool) -> RuleMessage {
    let mut output = RuleMessage::default();
    output.header.family = if version == IpVersion::V4 {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    output.header.action = if guard {
        RuleAction::Prohibit
    } else {
        RuleAction::ToTable
    };
    output.attributes = vec![
        RuleAttribute::Priority(if guard { GUARD } else { LOOKUP }),
        RuleAttribute::FwMark(mark),
        RuleAttribute::FwMask(u32::MAX),
        RuleAttribute::Protocol(RouteProtocol::Other(PROTOCOL)),
    ];
    if !guard {
        output.attributes.push(RuleAttribute::Table(mark));
    }
    comparable_rule(&output)
}

// Keep this state when workers stop: kernel WireGuard sockets also remain alive.
pub async fn reconcile(handle: &Handle, network: &Network) -> Result<Value> {
    let links = networking::links(handle).await?;
    let mut bindings = BTreeMap::new();
    for tunnel in &network.interfaces {
        if let Some(uplink) = uplink(tunnel) {
            let mark = mark(&tunnel.name)?;
            let link = links.iter().find(|link| networking::name(link) == uplink);
            let available = link.is_some_and(|link| {
                link.header.flags.contains(LinkFlags::Up)
                    && link.header.flags.contains(LinkFlags::LowerUp)
            });
            bindings.insert(
                mark,
                (
                    tunnel.name.clone(),
                    uplink.to_owned(),
                    link.map(|link| link.header.index),
                    available,
                ),
            );
        }
    }
    let mut all_routes = Vec::new();
    let mut all_rules = Vec::new();
    for version in [IpVersion::V4, IpVersion::V6] {
        all_routes.extend(
            handle
                .route()
                .get(networking::route_query(version.clone()))
                .execute()
                .try_collect::<Vec<_>>()
                .await?,
        );
        all_rules.extend(
            handle
                .rule()
                .get(version)
                .execute()
                .try_collect::<Vec<_>>()
                .await?
                .iter()
                .map(comparable_rule),
        );
    }
    let mut wanted = Vec::new();
    let mut changed = BTreeSet::new();
    let mut wanted_rules = Vec::new();
    let mut rows = Vec::new();
    for (&mark, (name, uplink, index, available)) in &bindings {
        let mut count = 0;
        if *available {
            for route in &all_routes {
                if route.header.kind == RouteType::Unicast
                    && matches!(route.header.protocol, RouteProtocol::Kernel | RouteProtocol::Other(243))
                    && networking::route_key(route)?.0 == 254
                    && route.attributes.iter().any(|attribute| matches!(attribute, RouteAttribute::Oif(value) if Some(*value) == *index))
                {
                    let route = normalized(route, mark)?;
                    if !wanted.contains(&route) {
                        wanted.push(route);
                        count += 1;
                    }
                }
            }
        }
        if *available {
            for route in network
                .routes
                .iter()
                .filter(|route| route.interface == *uplink && route.table == 254)
            {
                let (destination, length) = crate::model::parse_prefix(&route.destination, true)?;
                let gateway = if route.gateway.is_empty() {
                    None
                } else {
                    Some(route.gateway.parse::<std::net::IpAddr>()?)
                };
                if let Some(gateway) = gateway {
                    let supported = all_routes.iter().any(|message| {
                        message.header.protocol == RouteProtocol::Kernel
                            && message.header.kind == RouteType::Unicast
                            && message.attributes.iter().any(|attribute| matches!(attribute, RouteAttribute::Oif(value) if Some(*value) == *index))
                            && networking::route_key(message).is_ok_and(|(table, _, prefix)| {
                                table == 254 && prefix.parse::<ipnet::IpNet>().is_ok_and(|prefix| prefix.contains(&gateway))
                            })
                    });
                    if !supported {
                        continue;
                    }
                }
                let mut message = rtnetlink::RouteMessageBuilder::<std::net::IpAddr>::new()
                    .destination_prefix(destination, length)?
                    .table_id(mark)
                    .protocol(RouteProtocol::Other(PROTOCOL))
                    .priority(route.metric)
                    .scope(if destination.is_ipv4() && gateway.is_none() {
                        netlink_packet_route::route::RouteScope::Link
                    } else {
                        netlink_packet_route::route::RouteScope::Universe
                    })
                    .output_interface(index.context("uplink index missing")?);
                if let Some(gateway) = gateway {
                    message = message.gateway(gateway)?;
                }
                let message = normalized(&message.build(), mark)?;
                if !wanted.contains(&message) {
                    wanted.push(message);
                    count += 1;
                }
            }
        }
        for version in [IpVersion::V4, IpVersion::V6] {
            if version == IpVersion::V6 && !network.ipv6_enabled {
                continue;
            }
            let destination: std::net::IpAddr = if version == IpVersion::V4 {
                "0.0.0.0".parse()?
            } else {
                "::".parse()?
            };
            wanted.push(normalized(
                &rtnetlink::RouteMessageBuilder::<std::net::IpAddr>::new()
                    .destination_prefix(destination, 0)?
                    .table_id(mark)
                    .protocol(RouteProtocol::Other(PROTOCOL))
                    .priority(u32::MAX)
                    .kind(RouteType::Unreachable)
                    .build(),
                mark,
            )?);
            wanted_rules.push(rule(version.clone(), mark, true));
            wanted_rules.push(rule(version, mark, false));
        }
        rows.push(
            json!({"interface":name,"uplink_interface":uplink,"state":"pinned",
            "uplink_up":available,"mark":mark,"table":mark,"routes":count,"error":null}),
        );
    }
    for observed in &all_rules {
        let owned = observed
            .attributes
            .contains(&RuleAttribute::Protocol(RouteProtocol::Other(PROTOCOL)));
        let priority = observed
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RuleAttribute::Priority(value) => Some(*value),
                _ => None,
            });
        if matches!(priority, Some(LOOKUP | GUARD)) && (owned || !bindings.is_empty()) {
            ensure!(owned, "WireGuard uplink priority contains foreign rules");
            let mark = observed
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RuleAttribute::FwMark(value) => Some(*value),
                    _ => None,
                })
                .context("uplink rule missing mark")?;
            ensure!(reserved(mark), "uplink rule mark outside owned range");
            if !wanted_rules.contains(observed) {
                changed.insert(mark);
                handle.rule().del(observed.clone()).execute().await?;
            }
        }
    }
    for expected in &wanted_rules {
        if !all_rules.contains(expected) {
            if let Some(mark) = expected
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RuleAttribute::FwMark(mark) => Some(*mark),
                    _ => None,
                })
            {
                changed.insert(mark);
            }
            let mut request = handle.rule().add();
            *request.message_mut() = expected.clone();
            request.execute().await?;
        }
    }
    let mut present = Vec::new();
    for observed in all_routes {
        let table = networking::route_key(&observed)?.0;
        if !reserved(table) {
            continue;
        }
        if !bindings.contains_key(&table)
            && observed.header.protocol != RouteProtocol::Other(PROTOCOL)
        {
            continue;
        }
        ensure!(
            observed.header.protocol == RouteProtocol::Other(PROTOCOL),
            "WireGuard uplink table contains foreign routes"
        );
        let comparable = normalized(&observed, table)?;
        if wanted.contains(&comparable) {
            present.push(comparable);
        } else {
            changed.insert(table);
            handle.route().del(observed).execute().await?;
        }
    }
    // Connected support precedes gateways; terminal routes prevent lookup fall-through.
    wanted.sort_by_key(|route| {
        route
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, RouteAttribute::Gateway(_)))
    });
    for route in &wanted {
        if !present.contains(route) {
            changed.insert(networking::route_key(route)?.0);
            handle.route().add(route.clone()).execute().await?;
        }
    }
    // WireGuard caches its endpoint source/route across uplink address changes.
    for mark in changed {
        if let Some((name, _, _, _)) = bindings.get(&mark) {
            wireguard_control::DeviceUpdate::new()
                .set_fwmark(mark)
                .apply(&name.parse()?, wireguard_control::Backend::Kernel)?;
        }
    }
    let mut observed_routes = Vec::new();
    let mut observed_rules = Vec::new();
    for version in [IpVersion::V4, IpVersion::V6] {
        for observed in handle
            .route()
            .get(networking::route_query(version.clone()))
            .execute()
            .try_collect::<Vec<_>>()
            .await?
        {
            let table = networking::route_key(&observed)?.0;
            if bindings.contains_key(&table) {
                ensure!(
                    observed.header.protocol == RouteProtocol::Other(PROTOCOL),
                    "WireGuard uplink route readback has foreign ownership"
                );
                observed_routes.push(normalized(&observed, table)?);
            }
        }
        observed_rules.extend(
            handle
                .rule()
                .get(version)
                .execute()
                .try_collect::<Vec<_>>()
                .await?
                .iter()
                .map(comparable_rule),
        );
    }
    ensure!(
        wanted.len() == observed_routes.len()
            && wanted.iter().all(|route| observed_routes.contains(route)),
        "WireGuard uplink route readback did not converge: missing {:?}; unexpected {:?}",
        wanted.iter().find(|route| !observed_routes.contains(route)),
        observed_routes.iter().find(|route| !wanted.contains(route))
    );
    ensure!(
        wanted_rules
            .iter()
            .all(|rule| observed_rules.contains(rule))
            && (bindings.is_empty()
                || observed_rules
                    .iter()
                    .filter(|rule| rule.attributes.iter().any(|attribute| matches!(
                        attribute,
                        RuleAttribute::Priority(LOOKUP | GUARD)
                    )))
                    .count()
                    == wanted_rules.len()),
        "WireGuard uplink rule readback did not converge: missing {:?}; observed {:?}",
        wanted_rules
            .iter()
            .find(|rule| !observed_rules.contains(rule)),
        observed_rules
            .iter()
            .filter(|rule| owned_rule(rule))
            .collect::<Vec<_>>()
    );
    Ok(json!(rows))
}

pub fn unavailable(network: &Network, error: &str) -> Value {
    json!(
        network
            .interfaces
            .iter()
            .filter_map(|link| uplink(link).map(|uplink| json!({
                "interface":link.name,"uplink_interface":uplink,"state":"error","uplink_up":null,
                "mark":null,"table":null,"routes":null,"error":error
            })))
            .collect::<Vec<_>>()
    )
}
