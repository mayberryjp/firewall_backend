# Proposal: health-tracked routes with independent recovery probes

Status: historical design, written 2026-12-07; implementation added 2026-12-08
(unreleased). The [canonical contract](../FRONTEND_SPEC.md#health-tracked-routes)
and [required frontend handoff](frontend-handoffs/2026-12-08.md) supersede the
proposal below. Statements about "current" behavior below describe the
pre-implementation investigation, not the implemented backend.

Implementation differences/limits: reconciliation uses a 100 ms poll; interface
failures report `monitor_unavailable` plus error; probe generations are separate
worker instances rather than a public generation counter. Terminal mark-only
guards occupy 9100..9163; exact pre-send FIB validation remains essential because
Linux bound sockets can transmit despite terminal lookup errors. Guards
alone are not packet ACLs. Numeric tunnel-endpoint recursion is not automatically
validated; independent underlay reachability remains an operator prerequisite.
The full acceptance list is a design checklist, not a claim that every appliance/
WireGuard/boot scenario was executed; see the
[implementation journal](journal/2026-12-08.md) for actual checks and limitations.

## Problem and verified current behavior

Routes already specify a Linux output interface. Pinning the interface does not
establish that the peer, upstream network or tunnel is reachable:

- [Route installation](../crates/netcontrol-native/src/linux/networking.rs)
  supplies `output_interface(index)` and the configured next hop.
- The same module's `decode_owned_route` accepts the kernel `Linkdown` flag;
  its presence does not suspend an enabled configured route. Reconciliation
  compares configured routes, not gateway health. Whether a particular failed
  route remains selectable also depends on Linux state and routing policy.
- [Gateway workers](../crates/netcontrol-services/src/gateway.rs) validate the
  selected table/interface/next hop before probing, and report held health.
  They do not withdraw or restore application routes.
- [Worker supervision](../crates/netcontrol-services/src/worker.rs) retries
  failures with a backoff capped at 30 seconds; it does not change routing.
- [DHCP monitoring](../crates/netcontrol-native/src/linux/dhcp_monitors.rs)
  already has isolated marked probe tables and terminal unreachable routes.
  Explicit monitors currently depend on an installed matching configured route.
- [DHCP route planning](../crates/netcontrol-native/src/linux/dhcp_client.rs)
  already suspends DHCP-dependent configured routes without rewriting desired
  configuration. This is prior art for desired versus effective route state,
  not general health-based failover.

A tunnel may remain administratively up with normal/unknown operational state
while its remote peer is unreachable. Watching the interface flag alone cannot
solve that case. Conversely, an idle WireGuard handshake timestamp alone is not
a reliable reachability test.

## Recommendation

Add **opt-in route health tracking**, reusing named gateway monitors. A tracked
route is installed only while its selected path is usable. Withdraw it on
failure; continue probing the same path; restore the original route on recovery.
Never toggle saved `enabled`, rewrite metrics or create configuration revisions
for health changes. Routes without tracking retain their existing semantics.

This is availability routing, not strict no-leak pinning. Withdrawing a route
allows the kernel to select another route, possibly the ordinary WAN default.
Operators must deliberately permit that fallback. VPN-only destinations need
an explicit firewall egress restriction or an independently configured terminal
drop route; tracking must not silently invent one. Existing sessions/NAT state
are not migrated and uninterrupted connectivity is not promised.

### Proposed configuration

Add `routes[].health_monitor`: an optional nonempty gateway-monitor name.
Omission means no health tracking. Reject null/non-string values with `400`;
reject empty, unknown or incompatible references with `422`. This is a new,
explicit feature choice, not a compatibility alias.

Synthetic proposed route fragment, assuming a separately configured `wg0` and
matching explicit monitor named `branch-health`:

```json
{"enabled":true,"destination":"10.80.0.0/16","gateway":"10.255.0.2","interface":"wg0","table":254,"metric":10,"health_monitor":"branch-health"}
```

The monitor's target must be an address reachable through the branch path, not
merely the local WAN gateway or the public tunnel endpoint. It must answer ICMP.
An underlay monitor can track an underlay route, but cannot prove overlay
reachability.

Validation:

- A referenced monitor must exist, even on a disabled route. Enabling the route
  requires the monitor enabled and its configured interface up.
- Route and monitor must have the same interface and address family. Explicit
  next hops must agree, allowing the existing direct-to-target monitor case.
  A DHCP-following route must use a DHCP monitor resolving the same next hop;
  a different selected DHCP path is an explicit unavailable reason, not success.
- Reject tracking on deviceless blackhole targets. One monitor may track many
  compatible routes; keep the existing maximum of 64 monitors.
- Retain desired-route validation for explicit monitors. An enabled tracked
  route may satisfy that desired-path declaration even while runtime-suspended;
  recovery must not depend on that route being installed.
- Reject unsupported recursive probe paths rather than borrowing a route from
  another interface or forcing an off-link gateway with an implicit onlink flag.
  Initial support should cover directly reachable next hops and direct tunnel
  targets, with source-address and WireGuard AllowedIPs checks.

Use the existing complete-transaction workflow and confirmation timer. Editing
the route reference needs `routes.write` plus `transactions.write`; editing
monitor settings still needs `gateway_monitors.write`. Do not add a per-route
enable/disable endpoint or a new permission.

## Essential recovery invariant

**The route being controlled must never be the route required to test recovery.**

Simply adding `if monitor.down { delete(route) }` is unsafe. Today's explicit
worker can then fail its FIB check, stop sending probes, and never observe the
recovery that would reinstall the route.

Before enabling route gating, generalize the existing private DHCP probe-path
manager for both DHCP monitors and tracked explicit IPv4/IPv6 monitors:

1. Allocate one slot per monitor, jointly across modes, using the existing
   private tables/marks 20000..20063 and priorities 9000..9063, protocol 244.
   Do not create a second allocator that can collide with DHCP workers.
2. Install only the required connected/next-hop support and exact target
   `/32` or `/128` route through that monitor's interface and next hop.
3. Keep a terminal unreachable default and a terminal policy guard for the
   marked source/output-interface selector if its table cannot supply a route.
   This also protects against an accidentally emptied table. Guard priority
   allocation must be disjoint from all existing rule ranges.
4. Bind the probe socket to source and interface, set its private mark and
   verify that exact marked path before sending. Private paths are not
   health-gated. Unmarked application traffic must not use these probe rules.
5. On path replacement, stop/join the old probe, retain the terminal guard,
   replace the owned path, then start a new measurement generation. Do not
   carry healthy state across source, gateway, interface-index or target changes.
6. Never overwrite foreign routes/rules. Conflicts report unavailable and keep
   dependent routes suspended. Clean only verified tagged runtime ownership.

Do not silently remove existing explicit-monitor source-policy rules as part
of this feature: they also affect non-probe traffic today. Account for them in
fallback tests and document their continuing effect. Removing that independent
behavior would require a separately specified contract change.

The tunnel's outer packets are a second routing decision. Keep its remote
endpoint reachable through a separate underlay route, outside the tracked
overlay prefix. Do not automatically create endpoint routes or edit AllowedIPs.
Detect demonstrable recursion during validation; require operator review of
remaining underlay policy. DNS/roaming endpoints need separate underlay
acceptance and must not be advertised as solved by inner probe pinning.

## Effective route state and failback

Use existing held monitor health; do not stack another full failure/recovery
hold on top. Initial policy: withdraw for held `down`, but retain `degraded`
routes. Latency/partial loss alone must not unexpectedly remove a route.
Changing this policy later should be explicit, not inferred from thresholds.

| Condition | Effective tracked route |
| --- | --- |
| Saved `enabled:false` | Absent, `disabled` |
| Interface missing/admin-down, or known Ethernet/VLAN carrier loss | Absent, `interface_unavailable` |
| Required DHCP lease missing/expired | Absent, `waiting_for_dhcp` |
| Probe starting, warming up, unknown, stale, failed or path-conflicted | Absent, `monitor_unavailable` |
| Fresh available sample, held `down` | Absent, `monitor_down` |
| Fresh available sample, held `up` or `degraded`, valid path | Present with original destination/interface/gateway/table/metric |

Do not treat WireGuard operational `UNKNOWN` as down. Physical carrier evidence
must be interpreted by link kind; a valid tunnel probe is the remote-path test.
Publish unavailability immediately on local failure. On source/path generation
change or loss of trustworthy measurements, require a newly established healthy
sample and the existing recovery hold before reinstalling.

Consume typed internal samples with a monotonic observation instant and
generation, not public JSON or wall-clock timestamp arithmetic. Treat a sample
older than five seconds as unavailable; the current statistics cycle is
approximately 100 ms independently of probe interval. Bound reconciliation I/O
and report deadline failures. A proposed 250 ms reconciliation cadence adds
processing delay, not a strict end-to-end guarantee.

Withdrawal exposes existing fallback routes under normal longest-prefix/metric
selection. Prefer lower metrics only among routes for the same prefix: a more
specific fallback continues to beat a recovered less-specific route. Recovery
restores the original preferred route automatically, but cannot override normal
FIB/policy selection or guarantee that established flows move.

## Integration, ownership and recovery

- Implement one in-process native route-health coordinator. Reuse typed gateway
  health and the probe manager; do not run scripts, external pingers, or have
  HTTP polling mutate routing.
- Share the effective route planner between observation, verification, apply,
  DHCP renewal/loss and health reconciliation. Today's exact desired/owned-route
  comparison would otherwise report every intentional withdrawal as drift.
  Unrelated missing/foreign routes remain errors, not accepted drift.
- Coordinate with existing BGP state, DHCP state and native transaction
  lifecycle. Specify one lock order before coding; no joins or callback paths
  may wait on locks held by the thread being joined. Stop/join or quiesce the
  coordinator before transaction/rollback networking changes, then publish the
  new configuration generation and resume it.
- Prevent DHCP static-route restoration and normal reconciliation from
  reinstalling a health-suspended route. Retain the existing durable native and
  DHCP intents; use exact owned identities, not broad destination-only deletes.
- On deletion failure report `error`, not `suspended`; the failed route may
  still be installed. On insertion failure do not report `installed`. Retry
  bounded kernel work with readback, retaining both desired and observed state.
- On restart/recovery, discard cached health and initially suspend tracked
  routes until probes establish health again. Recover saved configuration and
  intents normally; never reset state or delete user data.
- Health transitions do not edit persistent configuration, create transactions,
  or renew confirmation timers. Transaction success verifies intentional
  suspension too; it does not assert remote reachability. Normal management
  rollback protection remains in force.

## Proposed frontend contract, not yet available

Keep existing desired route reads unchanged apart from the optional reference.
Add `route_health` to authenticated `GET /api/v1/runtime` (`state.read`), with
identity `(family, table, destination, metric)`, monitor name, effective state,
explicit reason/error, nullable observed installed gateway, and change time.
Report simulator values as unmeasured, not healthy.

The editor needs an optional compatible-monitor selector, and separate labels
for configured Enabled versus Installed / Suspended / Error. Warn that
withdrawal can bypass a tunnel through another route. Preserve the reference
through drafts, exports, revision diffs and rollback. Feature-gate controls on
backend capability, not a presumed version.

An implementation must update the canonical spec and add a required frontend
handoff with exact response types, nullability, capabilities and error codes.
No new frontend control should ship from this proposal alone.

## Required implementation acceptance

1. Model/API: valid references; disabled routes; cross-interface/family/next-hop
   mismatch; missing/disabled monitor; removal of referenced monitors;
   permissions, persistence, transaction confirmation and rollback.
2. Unit state-machine tests: warmup, stale/unavailable samples, held down,
   degraded retention, recovery hold, path generations, administrative down
   and carrier interpretation; inject kernel failures and verify honest status.
3. Privileged Linux: two paths to one prefix with distinct metrics. Blackhole
   the primary remote path without lowering its interface. Verify withdrawal,
   actual packet delivery over fallback, probes still only on primary, repair
   the primary and verify delivery switches back without an API/config edit.
4. Repeat with WireGuard held administratively up, a competing default,
   overlapping targets on different monitors, IPv4/IPv6 and DHCP renewal,
   expiry, changed next hop and reacquisition.
5. Prove no probe escapes through the fallback with the primary data route
   withdrawn, its private target route removed, or its private table emptied.
   Check terminal guards, source rules, packet captures and probe counters.
6. Apply/rollback while down; unrelated edits; failed apply; daemon crash/reopen;
   stale-path cleanup; foreign ownership conflicts; interface recreation;
   coordinator shutdown and lock-order stress. Verify no temporary successful
   health is copied across configuration generations.
7. Workspace locked tests, Clippy, formatting and build, then console-supervised
   appliance acceptance. Portable tests cannot prove native failover/failback.

No runtime tests were run for this documentation-only proposal. No feature,
deployment, publication or frontend delivery is claimed.
