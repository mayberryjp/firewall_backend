# Changelog

## Unreleased

### Fixed

- Stop silently capping the NetFlow/IPFIX capture socket receive buffer at
  `net.core.rmem_max`. Request the intended 4 MiB with `SO_RCVBUFFORCE` (falling
  back to the capped request with a warning when CAP_NET_ADMIN is missing), read
  back the granted size and publish it as optional `capture_buffer_bytes` on
  exporter status rows (8388608 is a full grant). On stock hosts this raises the
  effective buffer from about 416 KiB to 8 MiB and reduces burst drops; each
  exporter may hold up to that much kernel socket memory. Additive optional
  field; next automatic calendar version.
  [Optional frontend display 2026-12-20-02](docs/frontend-handoffs/2026-12-20.md#2026-12-20-02-ipfix-capture-buffer-size).

- Keep the NetFlow/IPFIX exporter running through collector and route send
  errors. `ECONNREFUSED` (a refusing collector answering ICMP port-unreachable),
  `EAGAIN`, `ENOBUFS`, `ENETUNREACH`, `EHOSTUNREACH` and similar errors previously
  failed the worker, discarding its flow table and the batch being sent and
  closing capture for the 1-30 s restart backoff. They are now counted, recorded
  and retried: unsent records stay in a bounded 65,536-record backlog (oldest
  dropped and counted beyond that), templates are re-sent, and capture and flow
  state continue. A failed route-MTU query keeps the current budget, and reaching
  the two-second send deadline defers the remainder instead of failing. A
  privileged regression reproduces the old restart loop and now passes.
  Additive status fields and a behavior fix; next automatic calendar version.
  [Optional frontend display 2026-12-20-03](docs/frontend-handoffs/2026-12-20.md#2026-12-20-03-ipfix-exporter-resilience-diagnostics-and-validation).

- Accept TCP and UDP packets whose options and payload are not captured: only the
  headers up to the TCP flags (and the UDP length) are read, so ordinary SYNs
  with options are no longer counted as malformed at small `snaplen`.
  Export the first IPv4/IPv6 fragment (offset 0) with its ports and its own IP
  length instead of excluding it; later fragments remain excluded. Fix; next
  automatic calendar version.

- Restart native DHCPv4 discovery on carrier restoration instead of waiting for
  lease-renewal timers or accumulated retry backoff. Pause acquisition without
  carrier, retain valid leased addressing, and continue expiry/shutdown handling.
  Log carrier transitions; preserve durable lease rollback and manual retry.
  Recovery behavior fix; no API/schema change; next automatic calendar version.
  [Optional frontend help update](docs/frontend-handoffs/2026-12-16.md#2026-12-16-01-automatic-dhcpv4-carrier-recovery).

- Reuse a verified latest-release installer binary across console setup retries
  using a private, locked, single-release cache. Revalidate against fresh release
  metadata/manifest; replace invalid or outdated binaries and retain existing
  appliance-state protection. Additive installer retry behavior; no API/schema
  change; next automatic calendar version.

- Show live installer release-download progress, filenames and attempt numbers
  instead of hiding transfers in a stage log. Preserve bounded retries, binary
  resume and release verification. Operator-output fix; no API/schema change;
  next automatic calendar version.

- Include committed system hostname and domain in HTTP firewall-drop events,
  retaining the kernel-name fallback for unmanaged hostnames and original
  identities on queued events/retries. Changed receiver identity semantics
  (breaking for short-name grouping); next automatic calendar version.
  [Receiver/frontend review 2026-12-08-03](docs/frontend-handoffs/2026-12-08.md#2026-12-08-03-qualified-firewall-drop-hostnames).

- Support multiple installer WANs with distinct static/DHCP default-route metrics
  in plan order and LAN forwarding/masquerade on every WAN. Disable LAN DHCP
  default routes so they cannot override WAN preference. Retain wizard answers
  after invalid combinations and allow targeted interface/management correction
  instead of restarting setup. Additive WAN support and installer policy fix;
  no health-based failover or load balancing. Next automatic calendar version.
  [Optional frontend guidance 2026-12-07-01](docs/frontend-handoffs/2026-12-07.md#2026-12-07-01-multiple-installer-wans-and-targeted-corrections).

### Changed

- Use `ETag`/`If-None-Match` for automatic Sando host inventory polling.
  `304` reuses the successful cached inventory but still reconciles current
  firewall hosts; force host sync and startup fetch the full list. Host
  validators advance only after successful reconciliation and cache persistence.
  Breaking upstream requirement: `GET /api/localhosts` must provide a valid
  ETag on `200`; next automatic calendar version. No frontend API shape change.

- **Breaking validation and contract changes for flow exporters.** `snaplen` is
  now 128..65535 (64-127 return `422`); a managed WireGuard interface is rejected
  with `422` and any other non-Ethernet capture device fails worker start with an
  explicit error, because their raw-IP frames would be misparsed; the runtime
  `fragments` value is `"non_first_excluded"` (was `"excluded"`); and IPFIX
  templates refresh every 60 seconds or 20 data datagrams (was 600 seconds), so a
  restarted collector recovers sooner. Receivers must accept the more frequent
  identical refreshes. Next automatic calendar version.
  [Required frontend review 2026-12-20-03](docs/frontend-handoffs/2026-12-20.md#2026-12-20-03-ipfix-exporter-resilience-diagnostics-and-validation).

- Record full-code validation of all 122 open audit issues: 121 labeled
  `validated`, with simple explanations and suggested fixes, and one disproven
  monitor-restart claim labeled `false_positive`. Preserve original issue text
  and open state; document qualified impact claims and unrun native checks in
  the [updated summary](SECURITY-REVIEW.md#full-code-issue-validation-follow-up).
  Documentation/issue-triage only; no runtime fixes or API/frontend changes.

- Document the sequential review of 201 source/build files and all 122 filed
  recommendations in the [source audit summary](SECURITY-REVIEW.md), including
  security highlights, source locations and validation limits. Documentation
  only; no runtime fixes or API/schema/frontend changes.

- Send each firewall-drop pattern's first occurrence immediately and buffer
  subsequent individual UUID/timestamp events in exporter-relative 60-minute
  windows. Exclude source port/packet size from pattern identity; retain known
  patterns until restart/reconfiguration. Limit complete JSON requests to 500
  events/2 MiB without mixing hourly windows; retain failed windows for stable-ID
  retry and remove acknowledged occurrences only. Raise pending delivery capacity
  to 360,000 events, count/log newest overflow, and expose buffered/known-pattern
  status. Changed delivery contract, additive status fields; next automatic
  calendar version.
  [Required frontend guidance 2026-12-06-01](docs/frontend-handoffs/2026-12-06.md#2026-12-06-01-immediate-first-and-hourly-repeat-drops).

- Replace the unbounded transaction-list archive with cursor-paginated metadata
  summaries and server-side status/metadata search. Add active/known-ID status
  reads and a five-field vnStat reporting projection without serializing traffic
  history. Add authenticated private ETag/304 reads and negotiated gzip on
  successful transaction/vnStat GETs. Keep full configuration diffs on demand;
  no persisted-state changes or history deletion. Breaking list/read-input
  contract, additive endpoints/transport; next automatic calendar version.
  [Required frontend/proxy coordination 2026-12-04-01](docs/frontend-handoffs/2026-12-04.md#2026-12-04-01-small-vnstat-and-transaction-reads).

- Make nonempty automatic Sando inventory authoritative for missing hosts tagged
  as backend imports from that source: delete those hosts and all their policies/
  rules in the same durable confirmed transaction as additions. Persist protected
  manual/import host provenance; never infer/adopt ownership from old IDs/history.
  Reject empty/addressless inventories and preserve prior configuration/cache.
  Retain manual/other-source hosts and fail dangling surviving-host references.
  Add `removed_hosts` status. Breaking ownership/deletion contract; next automatic
  calendar version.
  [Required frontend coordination 2026-11-26-01](docs/frontend-handoffs/2026-11-26.md#2026-11-26-01-authoritative-sando-host-deletion).

### Added

- Add exact-string `captured_packets`, `accounted_packets` and
  `collector_excluded_packets` to exporter status, so frames read from the capture
  socket reconcile with accounted, excluded, filtered, malformed and
  collector-bound packets and can be compared with interface counters, plus
  `export_backlog_flows`, `export_dropped_flows`, `last_export_error` and
  `last_export_error_at` for the new retry behavior. Additive optional fields;
  next automatic calendar version.
  [Optional frontend display 2026-12-20-03](docs/frontend-handoffs/2026-12-20.md#2026-12-20-03-ipfix-exporter-resilience-diagnostics-and-validation).

- Add `last_error_at` (RFC 3339 UTC) to native service worker status rows, set
  and retained with `last_error`, so operators can tell a recovered historical
  failure (for example an exporter's `Connection refused`) from a current one.
  Additive optional field on `GET /api/v1/runtime`, `/services/softflowd/status`
  and other native worker rows; next automatic calendar version.
  [Optional frontend display 2026-12-20-01](docs/frontend-handoffs/2026-12-20.md#2026-12-20-01-worker-last-error-timestamp).

- Add optional WireGuard `uplink_interface` for fail-closed outer transport
  pinning to a managed Ethernet/VLAN uplink. Use independent private routing,
  DHCP/connected-route synchronization, WireGuard source-cache refresh and
  preinstalled nftables egress enforcement; block alternate WAN egress through
  outages and preserve binding across endpoint updates, restart and rollback.
  Add runtime capability/status. Inner traffic and BGP routing are unchanged.
  Additive contract; next automatic calendar version.
  [Required frontend guidance 2026-12-08-02](docs/frontend-handoffs/2026-12-08.md#2026-12-08-02-wireguard-uplink-pinning).

- Add opt-in `routes[].health_monitor`, independent marked IPv4/IPv6 recovery
  probes, health-based route withdrawal and automatic restoration. Retain
  degraded routes; suspend during warmup, stale/unavailable measurements and
  held down health. Coordinate effective routes with DHCP and recover exact
  ownership from a durable runtime ledger. Expose runtime capability and
  per-route effective status without changing saved enablement or revisions.
  Additive contract; next automatic calendar version. Withdrawal permits normal
  WAN fallback, not VPN leak prevention.
  [Required frontend guidance 2026-12-08-01](docs/frontend-handoffs/2026-12-08.md#2026-12-08-01-health-tracked-routes).

- Document a proposed opt-in route-to-monitor association, independent pinned
  recovery probes, failure withdrawal and automatic restoration. Initial
  documentation-only investigation; superseded by the implementation above.
  Interface pinning alone does not establish tunnel reachability.
  [Design](docs/ROUTE_HEALTH_TRACKING_PROPOSAL.md).

- Add optional `firewall.drop_export.source_interface` to bind HTTP(S) drop
  uploads to an up managed Linux interface without routing fallback. Validate
  names/references, expose selected-interface transport failures, and rebuild
  the client/clear pending memory on source changes. System DNS remains unbound.
  Additive configuration contract; next automatic calendar version.
  [Required frontend selector 2026-12-06-02](docs/frontend-handoffs/2026-12-06.md#2026-12-06-02-firewall-drop-export-source-interface).

- Add optional, dedicated HTTP JSON firewall-drop export with private bearer
  token references, UUID-stable retries, bounded memory queues, batch splitting,
  Retry-After/backoff, capture-enable validation and observable delivery/loss
  status. General syslog is unchanged. Additive configuration/API contract with
  an enabled-capture requirement; next automatic calendar version.
  [Required frontend coordination 2026-12-02-01](docs/frontend-handoffs/2026-12-02.md#2026-12-02-01-http-firewall-drop-export).

- Add per-interface `dhcp_clients[interface].use_default_route` (boolean, default
  true) to suppress automatic DHCPv4 defaults while retaining addressing,
  connected/non-default routes, explicit DHCP-gateway routes and gateway monitors.
  Additive configuration contract; next automatic calendar version.
  [Required frontend checkbox 2026-12-01-01](docs/frontend-handoffs/2026-12-01.md#2026-12-01-01-accept-dhcp-default-route).

- Add separate server-side host/policy force sync endpoints and frontend actions.
  One-time sync works with automatic sync disabled, preserving both flags and
  browser import reports. Require full read/Sando/firewall/transaction authority,
  reject overlapping or stale acquisitions, and share the durable automatic
  reconciliation path. Additive API contract; next automatic calendar version.
  [Frontend coordination 2026-11-26-02](docs/frontend-handoffs/2026-11-26.md#2026-11-26-02-manual-server-side-force-sync).

- Extend backend Sando hosts/scores sync to add new firewall hosts automatically
  with stable browser-pattern IDs, bounded names and default `drop` policy.
  Preserve existing inventory/settings; apply additions through durable
  verification/immediate confirmation and one revision, then trigger independent
  policy reconciliation. Add host-add/skip/revision status; both sync flags now
  require firewall delegation. Remove browser acquisition requirements from the
  frontend contract. Breaking delegation/activation behavior, additive status;
  next automatic calendar version.
  [Required frontend coordination 2026-11-25-02](docs/frontend-handoffs/2026-11-25.md#2026-11-25-02-automatic-firewall-hosts-and-server-only-sando).

- Add server-side Sando **Test sync** via bodyless
  `POST /api/v1/sando/policies/preview`: fetch once using the committed URL and
  automatic policy mapper, return a validated full candidate/base revision and
  imported/skipped counts for explicit frontend Save / Commit review. No apply,
  revision, sync enablement, import-report or worker-cache/status changes.
  Reject busy/stale previews and bound concurrent retrieval. Additive contract;
  next automatic calendar version.
  [Required frontend handoff 2026-11-24-01](docs/frontend-handoffs/2026-11-24.md#2026-11-24-01-test-sync-staged-policy-preview).

- Add independent opt-in Sando policy synchronization every five minutes using
  conditional `GET /api/ignorelist` and ETags. Automatically replace only
  Sando-owned existing-host outbound permits, count skipped unsupported entries,
  preserve other rules/settings, and durably apply/confirm effective changes with
  one configuration revision increment. Unchanged checks do not create revisions;
  failed/busy applies retain the validator for retry and normal rollback/recovery.
  Add `sando.policy_sync_enabled`, require firewall authority for its delegation,
  and expose separate policy status. Additive opt-in contract; next automatic
  calendar version. [Required frontend handoff 2026-11-23-01](docs/frontend-handoffs/2026-11-23.md#2026-11-23-01-independent-automatic-sando-policies).

- Add collector-facing IPFIX receiver requirements covering UDP/IP families,
  exact templates/record offsets, session and sequence handling, configurable sampled
  counters, directional 5-tuple-plus-TOS aggregation, missing context and
  interoperability acceptance checks. Documentation only; no receiver or
  backend behavior added, no frontend action.

### Fixed

- Bound HTTP firewall-drop collector DNS resolution independently of connection
  churn: cache complete address sets and failed/empty lookups for 60 minutes,
  coalesce concurrent refreshes and retain dual-stack/TLS/retry behavior.
  Prevent repeated A/AAAA lookups for every short-lived upload connection.
  Existing-contract operational fix; no API/schema or frontend changes; next
  automatic calendar version.

- Close service observability gaps: persist Dynamic DNS attempt/result/failure/
  cancellation diagnostics in the existing Netcontrol log and local journal;
  distinguish safe transport and recognized Azure authentication/provider codes.
  Add MQTT connection, Discord/Sando/release-check recovery, persisted upgrade
  state and deduplicated health-alert transition events; report manager status
  collection failures explicitly. Keep credentials, URLs and arbitrary provider
  messages out of outbound HTTP diagnostics. Existing-contract diagnostic fix;
  no API schema, retry, authorization or rollback changes; next automatic
  calendar version.
  [Optional frontend help 2026-11-29-01](docs/frontend-handoffs/2026-11-29.md#2026-11-29-01-service-diagnostics).

- Remove the startup integration tests' bind/drop/rebind port race: use
  daemon-owned ephemeral HTTP/SSH ports and bounded listener-readiness events,
  while preserving HTTP, SSH identity, watchdog and failed-startup assertions.
  Report the actual bound HTTP address in startup diagnostics. No HTTP,
  authentication or configuration contract changes.

- Align server-side Sando rule mapping with browser explicit wildcard
  destinations/ports and portless ICMP handling. Deduplicate against retained
  rules, keep manual rules first and preserve unchanged permit order to avoid
  query-order-only diffs/revisions. Reject nonempty all-invalid replacements
  instead of deleting saved permits. Existing-host scope remains; no inventory
  creation. Mapping/error contract fix; next automatic calendar version.
  [Required frontend review 2026-11-25-01](docs/frontend-handoffs/2026-11-25.md#2026-11-25-01-browser-compatible-sando-policy-mapping).

- Synchronize the Sando policy scheduler test with completion of next-poll
  scheduling before advancing its virtual clock. Remove a CI-only race with
  blocking transaction completion; no production timing or contract changes.

- Run the dense hourly Network Experience deadline regression in a separate
  required CI step and optimize the native test build at level 2, rather than
  measuring a partially optimized decoder alongside parallel workspace tests.
  Preserve the 3.6-second read deadline and full data/response-size assertions;
  no runtime or frontend contract changes. CI-only fix; no release impact.

- Fix hourly Network Experience summary timeouts for dense 256-host pages:
  stream samples/reasons in bucket order, reuse bounded validated decoding,
  and allow 900 ms per started 64-host batch, capped at 3.6 seconds. Preserve
  small-page/latest/history deadlines, pinned pagination, precise counters,
  retained timing evidence and explicit failures. Normalize summary SQLite
  interruptions to a descriptive deadline error. Read-timing contract fix;
  next automatic calendar version.
  [Required proxy/client timeout review 2026-11-19-05](docs/frontend-handoffs/2026-11-19.md#2026-11-19-05-large-experience-summary-read-budget).

- Make fresh-installer release downloads resilient to slow/interrupted links:
  retry transient failures up to five total attempts, allow one hour per
  attempt, detect transfers below 1 byte/s for five minutes and resume the
  version-pinned binary without rejecting merely slow links below 1 KiB/s.
  Restart partial metadata and unsupported range transfers safely; preserve
  HTTPS, size, manifest and binary verification. Installer reliability fix;
  no frontend action, next automatic calendar version.

- Fix musl compilation of gateway receive timestamps by respecting libc-specific
  ancillary-message length types. Preserve receive validation and timing behavior.
  Build portability fix; no frontend action, next automatic calendar version.

- Harden shared explicit/DHCP gateway probing: use kernel receive timestamps
  rather than worker processing time, isolate each monitor's replies before
  queueing and drain receptions before finalizing deadlines. Report detected
  local receive drops/backlog, invalid metadata and receive-clock steps as
  unavailable with supervised retry, not remote loss. Preserve genuine
  unanswered/late-probe evidence and configured health thresholds.
  Measurement-contract fix; no frontend action, next automatic calendar version.

- Preserve the owned protected-host experience nftables table during host
  takeover, preventing Netcontrol from deleting its own telemetry and leaving
  the Network Experience page at HTTP 503 with misleading cleanup/drift errors.
  Keep exact table-family/name/owner checks and foreign-table cleanup; preserve
  live counters across repeated takeover. Existing-contract fix; no frontend
  action, next automatic calendar version.

- Resolve service aliases to unique canonical units and stop them before
  disabling them, preventing Chrony's removed `chronyd.service` alias from
  aborting installation or full source upgrades. Preserve persistent masks,
  state verification and explicit failures. Deployment-contract fix; no
  frontend action, next automatic calendar version.

- Accept dots in firewall counter identifiers so DHCP relay can be applied on
  valid dotted interface names such as `eth0.30`, and its counters can be read
  without rejecting the generated identity. Preserve delimiter and size checks.
  Existing-contract fix; no frontend action, next automatic calendar version.

- Allow fresh installation and full source upgrades to finish while AppArmor
  remains active. Show a visible recommendation to reboot afterward; reboot
  may be deferred and no installer rerun is needed. Keep verified GRUB settings,
  persistent service masks, preserved packages/profiles and genuine setup errors.
  Successful installer steps now surface warnings without dumping routine logs.
  Deployment-contract fix; next automatic calendar version.
  [Required operator-help handoff 2026-11-19-01](docs/frontend-handoffs/2026-11-19.md#2026-11-19-01-deferred-apparmor-reboot).

- Fix process-health sampling starvation under networking-engine lock
  contention: queue the cached read on the existing blocking health task
  rather than repeatedly skipping samples. Preserve timestamps and existing
  failures while waiting, the 15-second stale/unknown timeout, and immediate
  reporting of collector failures or a poisoned engine lock.
  Status-observation contract fix; next automatic calendar version.
  [Optional frontend handoff 2026-11-17-03](docs/frontend-handoffs/2026-11-17.md#2026-11-17-03-health-sampling-under-engine-contention).

### Security

- Restore terminal packet drops after protected-host drop accounting. The shared
  accounting chain must drop both attributed and unattributed packets rather
  than return into later rules or an accepting input policy. Real Linux ICMP/
  ICMPv6 regression reproduced the bypass before this fix. No HTTP, configuration
  or frontend schema change; next automatic calendar version.

### Changed

- Breaking flow-export contract: support only NetFlow v5 and IPFIX v10;
  reject v1/v9. Add per-instance `max_message_size`, default 1200 UDP payload
  bytes (132..65,507). Fit complete records by bytes and kernel route PMTU,
  disable fragmentation, and recover `EMSGSIZE` by re-batching only unsent
  records. Send IPFIX templates separately at startup and every 600 seconds
  or 20 data datagrams, including idle refreshes. Preserve configurable
  sampling/raw counters; template sends count UDP totals, not flow totals.
  Next automatic calendar version; required frontend and receiver coordination.
  [Handoff 2026-11-22-03](docs/frontend-handoffs/2026-11-22.md#2026-11-22-03-mtu-safe-byte-based-flow-export).

- Support configurable deterministic sampling for NetFlow v5 and
  IPFIX exporters: 1..1,000,000, with v5 limited to 16,383; 1 is unsampled.
  Validate disabled entries, preserve sampling phase across capture batches,
  emit configured wire metadata and retain raw counts without scaling.
  Supersedes the unreleased unsampled-only restriction. Accepted-rate expansion;
  next automatic calendar version.
  [Required frontend handoff 2026-11-22-02](docs/frontend-handoffs/2026-11-22.md#2026-11-22-02-configurable-flow-sampling).

- Clarify the existing IPFIX implementation specification: IPv4/IPv6 traffic
  records and collector transports are independent, export is UDP-only without
  TCP/SCTP or TLS/DTLS, and SCTP traffic lacks port decoding. Document exact
  message/template fields, batching/path-MTU limitations and supervised retry.
  Documentation only; no runtime or API change, no frontend action.

- Replace combined interface error/drop totals and deltas in link diagnostics
  and new performance evidence with separate RX/TX errors/drops and RX
  frame/length error subcategories. Preserve exact counters, per-counter reset
  baselines and positive-delta-only logging; do not infer confirmed WireGuard
  AllowedIPs mismatches or packet endpoints. Breaking response/log-detail
  contract; next automatic calendar version.
  [Required frontend handoff 2026-11-19-06](docs/frontend-handoffs/2026-11-19.md#2026-11-19-06-directional-interface-error-and-drop-counters).

- Change NTP polling from fifteen minutes to 24 hours after each completed
  round, preserving immediate startup and full forward/backward clock steps.
  Reuse the targeted NTP restart API for manual Force sync; no gradual
  correction, new endpoint or configuration field.
  Changed scheduling contract; next automatic calendar version.
  [Required Force sync frontend handoff 2026-11-19-04](docs/frontend-handoffs/2026-11-19.md#2026-11-19-04-daily-ntp-and-force-sync).

- Replace LAN-only fresh-install prompts and implicit imported WAN settings with
  an explicitly confirmed IPv4 interface/VLAN wizard: per-port roles and
  DHCP/static addressing, static WAN gateway/DNS, multiple LANs, new/nested
  VLANs and single-port WAN/LAN trunks. Apply an explicit LAN-to-WAN starter
  firewall/NAT policy instead of imported rules. Unattended setup now requires
  `--network-plan FILE --yes`; IPv6 and DHCP/DNS servers remain outside setup.
  Permit DHCPv4 clients on managed VLANs as well as Ethernet.
  Breaking installer/deployment contract and additive DHCP eligibility;
  next automatic calendar version.
  [Required frontend/operator handoff 2026-11-19-03](docs/frontend-handoffs/2026-11-19.md#2026-11-19-03-interface-and-vlan-installation-wizard).

- Omit the initial healthy gateway `unknown` to `up` performance-log event
  on each probe-worker start. Preserve initial degraded/down events, probe
  timeouts, later coverage failures and recovery, and runtime health/timestamps.
  Fix to event selection only; no API/schema/frontend change, next automatic
  calendar version.

- Apply/verify panic reboot policy once at native startup instead of supervising
  it continuously; remove `runtime.kernel_panic` and its process-health row.
  Apply hostname/timezone at manager startup and confirmed value changes, with
  timed retries only for failures. Replace integration configuration polling
  with change notifications and work/retry timers; isolate cached process-health
  collection from transaction deadlines/watchdog progress. Service waits now
  block until their deadline or an explicit stop signal. Leave always-on packet
  diagnostics unchanged. Breaking runtime/host-policy/status-observation contract;
  next automatic calendar version.
  [Required frontend handoff 2026-11-17-01](docs/frontend-handoffs/2026-11-17.md#2026-11-17-01-startup-policy-and-event-driven-managers).

- Allow configuration submissions, confirmations, restores and restart recovery
  after a backward UTC correction by advancing the saved revision date's
  iteration until UTC exceeds its high-water mark. Keep actual commit timestamps,
  history, authorization, rollback and numeric revision ordering intact.
  Resume daily traffic export on the corrected local date rather than waiting
  behind a future-dated report marker. Re-entered dates can repeat exports.
  Release impact: fix to revision/error and reporting contracts; next automatic
  calendar version. Software Git-history checks remain strict.
  [Required frontend handoff 2026-11-15-06](docs/frontend-handoffs/2026-11-15.md#2026-11-15-06-operation-after-backward-clock-correction).

- NTP now immediately steps the whole appliance clock to each selected valid
  server sample, forward or backward without a correction-size cap, on startup
  and every fifteen minutes. Replace bounded-slew/residual status and MQTT
  metrics with `requested_step_ms` and `discipline: "step"`; pre-step offset
  remains a measurement, not residual error. Packet validation and explicit
  failure/recovery remain. Breaking runtime/operational contract; next automatic
  calendar version, no manual bump.
  [Required frontend handoff 2026-11-15-05](docs/frontend-handoffs/2026-11-15.md#2026-11-15-05-immediate-full-ntp-clock-correction).

- Parallelize GNU release/installation checks and the native, protocol-worker
  and root-CLI CI suites; preserve Cargo's incremental setting under `sudo`
  to avoid rebuilding precompiled tests. Keep all existing tests, manual sizing/
  throughput checks and publication gates. Correct the unsupported-schema test
  to use a future version instead of the now-supported telemetry schema v2.
  Release/API/frontend impact: none; CI/test-only change.

- Minimally optimize core/native test builds so timing-sensitive bounded-read
  regressions are not benchmarks of wholly unoptimized debug execution.
  Preserve debug assertions, the 900 ms deadline and all test coverage.
  Development/release profiles and runtime/API/storage behavior are unchanged;
  no contract impact.

- Make WireGuard DNS transport readiness asynchronous: validation/network
  restoration do not query DNS; cold failures retain an unresolved peer and
  retry with explicit runtime errors. Selected endpoint and attempt/success
  timestamps are nullable until available. Full Ubuntu install/source upgrade
  establishes bounded persistent journald retention and verifies boot flushing;
  binary-only updates do not establish that policy.
  Release impact: breaking runtime nullability and deployment policy, plus
  startup durability fixes; next automatic calendar version.
  [Frontend handoff 2026-11-14-02](docs/frontend-handoffs/2026-11-14.md#2026-11-14-02-startup-durability-and-dns-readiness).

- Reduce continuous monitoring overhead: kernel-filter direct non-TCP,
  IPv4-fragment and outgoing diagnostic packet copies while retaining forwarded
  TCP/IPv6-extension coverage; replace NetFlow full-table expiry/high-water
  hash storage with ordered indexes and 64-record expiry batches, nonblocking
  export and a two-second best-effort shutdown flush. Keep traffic sampling/API
  freshness at five seconds while batching durable saves to 60 seconds, plus
  initial/report-date/final saves; retain all historical interface totals.
  Abrupt-stop durability and shutdown export timing change; HTTP/wire/storage
  schemas do not. Release impact: breaking operational timing/durability
  contract plus efficiency fixes; next automatic calendar version.
  These are not a confirmed diagnosis/fix for reported voice interruptions.
  Optional frontend help:
  [handoff 2026-11-12-04](docs/frontend-handoffs/2026-11-12.md#2026-11-12-04-monitoring-overhead-and-traffic-checkpoints).

- Fresh installation stops/disables and persistently masks the sysstat
  collection timer and service, including when not installed yet. Preserve
  existing statistics and packages; fail explicitly if stopped/persistent-mask
  verification fails. Upgrade paths, fwupd and cron are unchanged.
  Release impact: breaking installer host policy; next automatic calendar
  version. Optional installation-help disclosure:
  [handoff 2026-11-12-02](docs/frontend-handoffs/2026-11-12.md#2026-11-12-02-installer-disables-sysstat-collection).

### Added

- Add required `current_time` to `GET /api/v1/system/status`: a fresh RFC3339
  UTC daemon-clock timestamp on every status read, separate from cached host
  settings and historical NTP samples. Preserve daily NTP scheduling and
  existing permissions/errors. Additive API contract; next automatic calendar
  version.
  [Required live-clock frontend handoff 2026-11-19-07](docs/frontend-handoffs/2026-11-19.md#2026-11-19-07-live-firewall-clock).

- Add bodyless `DELETE /api/v1/logs/performance` with separate `logs.delete`
  authority to durably purge retained performance evidence while collectors
  continue. Reset cursor identity, recover interrupted purges on startup and
  preserve other logs/configuration. Additive API/permission contract; next
  automatic calendar version.
  [Required frontend/proxy handoff 2026-11-19-02](docs/frontend-handoffs/2026-11-19.md#2026-11-19-02-performance-log-purge).

- Add a separate durable performance log at `GET /api/v1/logs/performance`
  (`logs.read`): observed qdisc/interface drops/errors, router-local TCP
  retransmissions, diagnostic capture loss, explicit/DHCP gateway probe
  timeouts and held health transitions/recovery, plus collector failures.
  Reuse existing collectors, preserve counter-reset semantics and never sum
  hierarchical queues. Retain four synchronized 2 MiB segments across restart;
  observation timestamps are not exact packet-drop times or proof of voice
  loss. Additive API/operational contract; next automatic calendar version.
  [Required frontend handoff 2026-11-17-02](docs/frontend-handoffs/2026-11-17.md#2026-11-17-02-durable-performance-evidence-log).

- Add a standalone, read-only Linux `traffic-watch.sh` troubleshooting script
  with timestamped WAN/LAN counter deltas, explicit drop/error highlights and
  per-qdisc drop/backlog evidence. Ignore lifetime totals, rebaseline resets/
  replacements and never sum hierarchical qdisc drops. No daemon/API/frontend
  changes; additive operator tooling, next automatic calendar version.

- Add per-BGP-neighbor `enabled` (default true), persisted through normal
  configuration transactions and rollback. Disabled peers retain validated
  settings but stop sessions/listeners and contribute no learned/exported
  routes; remove only owned runtime forwarding additions. Expose `enabled`
  and `disabled` neighbor status without degrading health. Applying a toggle
  retains the existing whole-worker restart, so other enabled peers may
  briefly reconnect. Additive configuration/status contract; next automatic
  calendar version.
  [Required frontend handoff 2026-11-16-03](docs/frontend-handoffs/2026-11-16.md#2026-11-16-03-per-neighbor-bgp-enable-toggle).

- Support routed IPv4 BGP speakers with per-neighbor `multihop_ttl` and explicit
  `allowed_next_hops`, separating session endpoints from forwarding
  gateways. Expose the latest import rejection in neighbor status. Preserve
  route ownership and withdrawal/recovery. WireGuard also authorizes distinct
  speaker/next-hop addresses covered by the referenced peer's static AllowedIPs,
  without crossing another enabled peer's next-hop ownership.
  Additive configuration/status contract; transmit TTL now explicitly defaults
  to 1 instead of the OS default. Next automatic calendar version; no manual bump.
  [Required frontend handoff 2026-11-16-01](docs/frontend-handoffs/2026-11-16.md#2026-11-16-01-routed-bgp-speakers-and-authorized-next-hops).
  Correct the initial WireGuard exclusion with
  [required frontend correction 2026-11-16-02](docs/frontend-handoffs/2026-11-16.md#2026-11-16-02-wireguard-separate-speaker-and-next-hop-correction).

- NTP runtime objects expose optional `server_time` from the selected server's
  accepted reply-transmission timestamp, separate from firewall-clock sample
  publication time. Retain it explicitly as stale when sampling is unavailable;
  clock adjustment, polling and server-selection behavior are unchanged.
  Release impact: additive runtime field; next automatic calendar version.
  [Frontend handoff 2026-11-15-04](docs/frontend-handoffs/2026-11-15.md#2026-11-15-04-ntp-server-reported-time).

- Hourly host-experience DNS and both passive RTT p50/p95 now pool retained
  bounded timing histograms, with timing sample/slot coverage and weighted DNS
  variation. Percentiles are estimates, not averaged bucket percentiles.
  An explicitly authorized atomic telemetry schema v1-to-v2 addition preserves
  old history without inventing/backfilling missing distributions.
  Release impact: additive summary fields/populated nullable timings and storage
  change; next automatic calendar version.
  [Required frontend handoff 2026-11-15-03](docs/frontend-handoffs/2026-11-15.md#2026-11-15-03-pooled-dns-and-passive-rtt-percentiles).

- Hourly host-experience summaries expose `connections.current` with exact
  counts, acquisition timestamp and stale/unavailable status, plus
  `connections.average` over valid ten-second snapshots with observation
  coverage. Missing counts are not zero; no active probe or persistence change.
  Release impact: additive API; next automatic calendar version.
  [Required frontend handoff 2026-11-15-02](docs/frontend-handoffs/2026-11-15.md#2026-11-15-02-current-and-hour-average-connection-counts).

- `GET /api/v1/statistics/host-experience/summary` adds bounded, paginated
  rolling-hour observed summaries with exact traffic/TCP/DNS totals, source
  coverage, pooled ratios, RTT extrema/weighted variation and historical
  experience-state durations/last rating. Missing evidence remains null;
  unavailable hourly distributions are explicit, not averaged percentiles.
  Existing live scoring/history and storage schema are unchanged.
  Summary page limits are 1..256 (default 25), increased from the initial 64-host
  cap; other read/output bounds remain unchanged.
  Release impact: additive API; next automatic calendar version.
  Required frontend review: [handoff 2026-11-14-07](docs/frontend-handoffs/2026-11-14.md#2026-11-14-07-one-hour-experience-summaries).

- `GET /api/v1/routes/table` (`state.read`, no query/body) exposes live IPv4/IPv6
  kernel routes across all tables in the managed namespace, with multipath,
  source/gateway/interface metadata, numeric Linux identifiers, metrics/cache
  data and raw netlink attributes. Bounded, read-only collection fails explicitly
  rather than returning partial/simulator data; existing configured/BGP APIs
  are unchanged. Release impact: additive API; next automatic calendar version.
  Required frontend review: [handoff 2026-11-14-05](docs/frontend-handoffs/2026-11-14.md#2026-11-14-05-live-kernel-route-table).

- Implement [protected-host network experience](docs/PROTECTED_HOST_EXPERIENCE_SPEC.md):
  configured LAN IPs, ten-second packet/byte/drop/connection measurements,
  passive TCP/window/ACK and UDP/TCP DNS analysis, last seen, explainable scores,
  and one-hour private typed SQLite history. Add authenticated `state.read`
  latest/history APIs, coherent paging, cached Sando metadata and explicit
  missing/stale/capacity/error states. Collection/writing are independent of
  polling, with bounded admission, queues and joined pause/shutdown.
  Finalized storage budget: 2 GiB main plus 32 MiB WAL, not the original
  unimplemented 512 MiB proposal. Native nftables/NFLOG capabilities and private
  storage are deployment prerequisites; appliance performance remains to be
  accepted. Release impact: additive API, new persisted telemetry and native
  deployment requirements; next automatic calendar version.
  Required frontend work:
  [item 2026-11-14-04](docs/frontend-handoffs/2026-11-14.md#2026-11-14-04-protected-host-experience-implementation).

- `POST /api/v1/services/discord/test` (`discord.write`, no query/body) sends
  the firewall name, backend software version and committed configuration
  revision through the saved webhook, even with automatic alerts disabled.
  Successful Discord acceptance clears delivery failures/warnings without
  changing alert counters, deduplication or settings; failed tests retain counts.
  Serialize test/alert delivery to preserve subsequent failures. Native host
  mode and an available worker are required. Release impact: additive API and
  explicit counter-reset contract; next automatic calendar version.
  [Frontend handoff 2026-11-14-01](docs/frontend-handoffs/2026-11-14.md#2026-11-14-01-discord-version-test).

- Read-only RSS default-context table/hash/transform details and physical-device
  IRQ effective CPU affinities/exact cumulative per-CPU counts in interface
  capability snapshots. Map queue IRQs only from unique exact driver actions;
  preserve unknown fields and diagnostics. RSS activation now distinguishes
  observed multi-queue hashing from support alone. No tuning or packet-path
  changes. Release impact: additive metadata and reporting fix; next automatic
  calendar version. Required frontend review:
  [handoff 2026-11-11-06](docs/frontend-handoffs/2026-11-11.md#2026-11-11-06-rss-and-queue-irq-observations).

- Separate `logs.read` APIs at `GET /api/v1/logs/syslog` and
  `GET /api/v1/logs/netcontrol`, with bounded cursor paging, retention-gap/reset
  markers and private rotating disk history (four 2 MiB segments per stream).
  Capture socket logs independently of remote forwarding when host-services
  opt-in/systemd activation are available; expose `forwarding_enabled` in
  runtime/status/MQTT and permit restart of active local capture. Capture
  daemon/native/worker diagnostics in the direct stream. Preserve old text
  files without importing/deleting them. Release impact: additive read APIs
  and breaking logging-path/worker-state deployment contract; next automatic
  calendar version. Required frontend/operator update:
  [handoff 2026-11-11-05](docs/frontend-handoffs/2026-11-11.md#2026-11-11-05-persistent-socket-and-netcontrol-log-apis).

- Interface capability `inherited_from` source metadata. VLAN RPS reports the
  observed physical parent's enabled/disabled/unknown state, including stacked
  VLANs, while preserving raw VLAN queue masks. Unresolved or ambiguous ancestry
  is explicitly unknown; no per-VLAN tuning or packet-path changes.
  Release impact: breaking VLAN reporting semantics with additive metadata;
  next automatic calendar version. Required frontend labeling:
  [handoff 2026-11-11-04](docs/frontend-handoffs/2026-11-11.md#2026-11-11-04-vlan-rps-parent-reporting).

- DHCPv4 relay diagnostics: `state.read` APIs for cursor-based polling of a
  bounded 2048-event in-memory log and decimal-string counters per relay
  interface plus shared-worker totals. Report forwarding/rejections/send errors,
  pending tracking/expiry, worker attempt identity and log gaps/restarts without
  packet payloads or disk persistence. Idle tracking now expires on schedule.
  Release impact: additive API and tracking-expiry fix; next automatic calendar
  version. Required diagnostics UI review:
  [handoff 2026-11-11-02](docs/frontend-handoffs/2026-11-11.md#2026-11-11-02-dhcp-relay-diagnostics).

- Per-instance NetFlow/IPFIX export counters for successful UDP datagrams and
  payload bytes, sampled packets/bytes represented by sent flow records, and
  failed export batches, alongside existing exported-flow totals. Publish exact
  decimal strings in runtime/status and MQTT, account for partial success and
  shutdown flushing, and reset per execution attempt. UDP success does not prove
  collector receipt. Release impact: additive observability; next automatic
  calendar version. Required frontend statistics:
  [handoff 2026-11-11-03](docs/frontend-handoffs/2026-11-11.md#2026-11-11-03-per-instance-netflow-export-counters).

- Syslog `received_records` (journald datagrams read) and `forwarded_deliveries`
  (successful per-destination sends, including partial fan-out) in runtime/status
  and MQTT service statistics. Preserve observed counters on processing errors
  and reset all syslog counters explicitly per execution attempt. No remote
  receipt guarantee or durable queue. Release impact: additive observability
  and counter-reset fix; next automatic calendar version.
  [Frontend handoff 2026-11-11-01](docs/frontend-handoffs/2026-11-11.md#2026-11-11-01-syslog-read-and-relay-counters).

- Mandatory native-host `kernel.panic=10` ownership: attempt reboot ten seconds
  after a kernel panic, overwrite conflicts at startup, durably persist the boot
  setting and verify readback. Startup-only application supersedes the earlier
  continuous enforcement/runtime metadata in handoff 2026-11-10-01; leave panic
  triggers, simulator and native lab namespaces unchanged. Initial takeover
  errors abort startup. Release impact: breaking host deployment policy with
  no runtime worker metadata; next automatic calendar version.
  Required operator-help review:
  [handoff 2026-11-10-01](docs/frontend-handoffs/2026-11-10.md#2026-11-10-01-mandatory-panic-reboot).

- Kernel IPv4 reverse-path filtering through `firewall.rpf_mode`:
  default `disabled`, `loose` or `strict`. Aggressively own all/default and
  every interface control, including WAN and unmanaged links, without refusing
  preexisting conflicting settings. Apply on install/startup/upgrade and
  confirmed changes/recovery; preserve explicit saved modes on upgrade.
  Runtime exposes measured values/drift. Replace the generated IPv4/IPv6
  subnet guards: remove their rules, exceptions, policy API output and
  counter/MQTT contributions; RPF drops are not NFLOG/Discord events.
  Retained historical deny records are preserved. Release impact: breaking
  configuration, read API and default enforcement; next automatic calendar
  version. Required frontend/operator review:
  [handoff 2026-11-09-10](docs/frontend-handoffs/2026-11-09.md#2026-11-09-10-kernel-ipv4-reverse-path-filtering).
  The disabled default supersedes the earlier strict-default decision;
  explicit saved modes remain authoritative. Required default-selection update:
  [handoff 2026-11-09-11](docs/frontend-handoffs/2026-11-09.md#2026-11-09-11-rpf-default-disabled).

- Independent default-off `discord.notify_broadcast` and
  `discord.notify_tcp_closures` configuration/status flags for newly seen drops.
  The TCP bucket covers FIN, RST and known empty ACK-only packets; overlapping
  broadcast/TCP records require both flags. Filter at enqueue and current-policy
  delivery without changing logging, permanent identities or backfilling
  suppressed tuples; confirmed flag changes cancel delivery/retries.
  Release impact: additive fields, breaking default notification-policy change
  for enabled Discord alerts; next automatic calendar version.
  Required frontend controls/help:
  [handoff 2026-11-08-08](docs/frontend-handoffs/2026-11-08.md#2026-11-08-08-discord-notification-category-flags).

- Firewall deny records expose nullable TCP flags/payload byte counts and
  independent FIN, RST, ACK-only, connection-attempt and IPv4 broadcast tags.
  Recognize limited and live kernel-reported directed broadcasts rather than
  guessing `.255`. Retrieval now uses the server-side category flags documented
  below, superseding the earlier frontend-only filtering decision.
  Discord embeds include flags/tags without changing permanent tuple identity,
  collection or firewall verdicts; separate Discord category switches govern
  notification eligibility.
  Release impact: additive HTTP metadata, breaking private deny-log
  segment schema 2 requirement; next automatic calendar version.
  Required frontend badges/filter controls and deployment review:
  [handoff 2026-11-08-04](docs/frontend-handoffs/2026-11-08.md#2026-11-08-04-firewall-drop-traffic-tags)
  and [server-side filtering 2026-11-09-04](docs/frontend-handoffs/2026-11-09.md#2026-11-09-04-server-side-drop-category-filtering).

- Configurable global `firewall.drop_logging_enabled`, enabled by default for
  new installations and factory reset. Confirmed HTTP/SSH changes stop/restart
  drop capture and remove/restore NFLOG expressions without changing verdicts,
  counters or retained history/first-seen identities. Disabled capture pauses
  Discord alerts and exposes `capture.status:"disabled"`.
  Release impact: additive configuration/status contract; next automatic
  calendar version. Required frontend toggle/status work:
  [handoff 2026-11-08-03](docs/frontend-handoffs/2026-11-08.md#2026-11-08-03-configurable-firewall-drop-logging).

- Optional Discord first-seen firewall-drop alerts with a global enable flag
  and privately uploaded webhook URL. Deduplicate exactly source/destination IP,
  destination port and IP protocol in a durable lifetime index independent of
  rotating history; suppress repeated/source-port-only changes and disabled
  history backfill. Add scoped credential/configuration permissions, status,
  supervised shutdown/restart, bounded message batches and Discord rate-limit
  handling. No packet payload/secret export or automatic firewall permits.
  Delivery is best-effort, not guaranteed exactly once.
  Release impact: additive contract and private-state deployment requirement;
  next automatic calendar version.
  [Handoff 2026-11-08-02](docs/frontend-handoffs/2026-11-08.md#2026-11-08-02-discord-first-seen-drop-alerts).

- Advanced conntrack controls through existing kernel HTTP/SSH configuration:
  host-global entry limits, namespace TCP established/closing-state and UDP
  unreplied/stream timeouts. Publish scope, bounded canonical-string values and
  warnings in the catalog; retain permissions, confirmed transactions,
  persistence, drift checks, rollback and original-value restoration.
  No automatic default changes, connection flush, hash resizing or relaxed TCP
  validation. Release impact: additive contract; next automatic calendar version.
  Required frontend controls/validation/help:
  [handoff 2026-11-08-01](docs/frontend-handoffs/2026-11-08.md#2026-11-08-01-conntrack-controls).

### Changed

- Separate newly captured system syslog from Netcontrol diagnostics: exclude
  journald's exact `netcontrold` source before local storage and remote forwarding,
  pin the packaged/installer syslog identifier, and remove routine HTTP
  completion events at their source. Keep historical records/cursors intact.
  Add named process/worker lifecycle, worker retry-delay/count and syslog
  destination failure/recovery diagnostics without per-request/packet success
  spam or repeated identical destination errors. Fix/log-content contract change;
  no HTTP schema, permission or configuration changes. Next automatic calendar
  version; optional frontend explanatory copy:
  [handoff 2026-11-11-07](docs/frontend-handoffs/2026-11-11.md#2026-11-11-07-system-and-netcontrol-log-separation).

- Repository agent instructions now require scoped Docker/WSL test-resource
  cleanup and verification after testing, prohibit persistent test caches by
  default, and require verified Windows host-space reclamation after builds:
  TRIM, authorized idle-Docker offline compaction and restoration, not merely
  volume deletion. Preserve shared resources and application data, and stop
  further builds on storage/engine failures.
  Documentation-only workflow policy; no runtime/API contract or release impact.

- Remove the packaged daemon's `network-online.target` dependency and mask
  `systemd-networkd-wait-online.service` during fresh installation/full source
  upgrades, with explicit stopped/persistent-mask verification. Avoid the
  standard networkd boot wait without disabling networking itself; other
  online-target consumers may start before connectivity is ready.
  Release impact: boot fix and breaking host readiness policy; next automatic
  calendar version. Required operator-help review:
  [handoff 2026-11-10-05](docs/frontend-handoffs/2026-11-10.md#2026-11-10-05-network-online-boot-wait).

- Fresh installation and full source upgrades prepare kernel AppArmor disablement
  via verified GRUB boot settings, continuing with a deferred-reboot warning when active.
  Persistently mask its service while preserving all packages (including Ubuntu
  metapackages), profiles, caches and APT preferences. No AppArmor purge,
  autoremove or pin writing; supersedes the earlier removal policy and avoids
  `ubuntu-server-minimal` dependency-removal failures. Source upgrades stop before
  old-daemon shutdown/binary replacement on configuration failure, not a pending reboot.
  Build-only, HTTP/automatic binary upgrades, signed packages, reset and
  standalone hardening do not establish this policy. Release impact: breaking
  installation/security policy; next automatic calendar version.
  Required operator/reboot-help review:
  [disable-only handoff 2026-11-10-04](docs/frontend-handoffs/2026-11-10.md#2026-11-10-04-apparmor-disable-only).

- Repository Copilot instructions now require copyable, single-physical-line
  shell commands without prompts or history numbers, using semicolons where
  valid while preserving failure handling. Documentation-only; release and
  frontend contract impact: none.

- Retrying component failures now report aggregate `degraded` rather than
  `unhealthy`; component errors and alerts remain visible. Discord delivery
  failures remain warnings while the worker is running, including malformed
  rate-limit responses. Health observations never gate configuration writes,
  confirmation or rollback; structural recovery and authorization guards remain.
  Release impact: additive status value and fix; next automatic calendar version.
  Required frontend status and editing handling:
  [handoff 2026-11-09-07](docs/frontend-handoffs/2026-11-09.md#2026-11-09-07-transient-service-failures-and-configuration-access).

- Fresh installation and full source upgrades stop/disable and persistently mask
  standard OS NTP clients and one-shot services/timers, including absent units.
  Verify stopped/persistent masks and reject remaining known competing clients;
  takeover failures abort deployment. Preserve Netcontrol NTP settings, with no
  automatic enablement or public-server fallback. Binary-only self-upgrades retain
  but do not establish the masks; custom launchers require operator removal.
  Release impact: fix with breaking deployment policy; next automatic calendar
  version. Required NTP/operator-help review:
  [handoff 2026-11-09-06](docs/frontend-handoffs/2026-11-09.md#2026-11-09-06-exclusive-os-ntp-ownership).

- Uppercase source/destination device descriptions in Discord drop messages,
  including Unicode case expansion. Keep stored/API descriptions and firewall
  identity unchanged; enforce message budgets after formatting.
  Release impact: notification presentation change; next automatic calendar
  version. Optional frontend help:
  [handoff 2026-11-09-05](docs/frontend-handoffs/2026-11-09.md#2026-11-09-05-uppercase-discord-device-descriptions).

- Firewall deny retrieval accepts independent `include_broadcast` and
  `include_tcp_closures` boolean query flags, both default false. Exclude IPv4
  broadcast and TCP FIN/RST/known empty ACK-only drops unless requested; apply
  saved-tag selection before pagination, requiring both flags for overlapping
  records. Capture, retention and Discord notification policy remain unchanged.
  Release impact: breaking retrieval-default change with additive queries;
  next automatic calendar version. Required frontend query controls and
  selection/cursor reset:
  [handoff 2026-11-09-04](docs/frontend-handoffs/2026-11-09.md#2026-11-09-04-server-side-drop-category-filtering).

- Discord drop alerts append only current-source Sando `local_description`
  labels to exact-IP matching source/destination endpoints. Missing descriptions
  leave IP/port only, without DNS/DHCP/lease or configured-host-name fallback.
  Show the firewall's configured `hostname.domain` (hostname alone
  without a domain; `Firewall` without a hostname) as the embed author.
  Split long named entries within Discord's limits without losing entries.
  No live lookups, API/schema or deduplication changes.
  Release impact: additive notification metadata; next automatic calendar
  version. Optional frontend export/help wording:
  [handoff 2026-11-09-02](docs/frontend-handoffs/2026-11-09.md#2026-11-09-02-discord-device-names-and-full-firewall-name)
  and [label-policy correction 2026-11-09-03](docs/frontend-handoffs/2026-11-09.md#2026-11-09-03-discord-local-description-only-labels).

- Ubuntu fresh installation and full source upgrades remove standard MOTD
  files/generators/cache, disable PAM MOTD output and stop/persistently mask
  standard MOTD services/timers. Delete targeted custom MOTD content; fail
  deployment explicitly on cleanup errors. Build-only and HTTP/automatic HTTPS
  self-upgrades are unchanged; no package purge or saved-firewall/API changes.
  Release impact: breaking deployment policy; next automatic calendar version.
  Required operator-help review:
  [handoff 2026-11-09-01](docs/frontend-handoffs/2026-11-09.md#2026-11-09-01-install-and-source-upgrade-motd-cleanup).

- Native host install/startup, including source and HTTPS upgrades, forcibly
  owns all nine supported conntrack tuning settings. Durably capture current
  values for missing keys, preserve/reapply saved values, retain native
  originals/recovery and commit verified startup additions as a system revision.
  Unsupported/missing/unwritable keys fail explicitly; no tuning defaults,
  connection flush, simulator/lab auto-ownership or state reset.
  Release impact: breaking host ownership/startup contract; next automatic
  calendar version. Required frontend revision/default/ownership messaging:
  [handoff 2026-11-08-07](docs/frontend-handoffs/2026-11-08.md#2026-11-08-07-mandatory-conntrack-tuning-ownership).

- Ubuntu installation/full upgrade binds embedded configuration SSH to
  `127.0.0.1:2222` instead of all IPv4 interfaces. Direct LAN/WAN SSH access
  stops for the managed default after restart; explicit operator overrides
  remain effective and build-only upgrades change no service settings.
  Release impact: breaking deployment-default change; next automatic calendar
  version. Required operator-help update:
  [handoff 2026-11-08-06](docs/frontend-handoffs/2026-11-08.md#2026-11-08-06-localhost-only-configuration-ssh-default).

- Increase firewall policy limits fivefold: 320 ordered rules per host/interface,
  20480 expanded forwarding/input rules and 320 KiB serialized policy metadata.
  Legacy forwarding uses the same expanded-rule limit; counter snapshots allow
  81920 physical rules so larger accepted policies remain observable.
  Release impact: additive validation-capacity change, Unreleased; next automatic
  calendar version. Required frontend validation/help update:
  [handoff 2026-11-07-06](docs/frontend-handoffs/2026-11-07.md#2026-11-07-06-fivefold-firewall-policy-limits).

- Installer and source-upgrade output uses concise, terminal-aware colored
  stages and completion summaries. Hide routine successful command output,
  show failed-step diagnostics and preserve actionable safety warnings.
  Support `NO_COLOR` and plain redirected logs; shorten help and LAN prompts.
  Release impact: presentation-only CLI improvement; next automatic calendar
  version. Installation policy, upgrade recovery and frontend/API contracts
  are unchanged.

- Aggressive console-only initial host takeover imports supported interfaces,
  IPv4/routes/DHCP/DNS and nftables policy as owned configuration. Disable
  unsupported topology/routing/firewall/traffic control/XDP/TCX and known
  competing managers/processes; persist private capture and explicit runtime
  decisions/failure status. Provisioning preserves the import instead of
  replacing it with factory policy, with durable interruption recovery and no
  WAN-connectivity timer. Local transaction deadlines are nullable; normal
  HTTP/SSH confirmation remains required. Static-route metric zero is supported.
  Release impact: breaking takeover/provisioning/runtime contract, Unreleased;
  next automatic calendar version.
  [Handoff 2026-11-07-04](docs/frontend-handoffs/2026-11-07.md#2026-11-07-04-aggressive-console-host-takeover).

- IPv6 is disabled by default for omitted configuration, fresh installation and
  factory reset across core/native/workers. Initial physical takeover keeps
  DHCPv4 from dual-stack networkd modes and excludes IPv6 addresses/routes/DNS
  instead of refusing DHCPv6/SLAAC. Preserve original rollback capture without
  resurrecting IPv6 in the managed release baseline. Empty-host startup repair
  now enforces the policy and bootstraps its owned firewall through a durable
  intent. Explicit saved IPv6 enablement is preserved. The subsequent aggressive
  takeover entry above supersedes this task's original remaining-gap inventory.
  Release impact: breaking default/startup/takeover contract, Unreleased; next
  automatic calendar version.
  [Handoff 2026-11-07-03](docs/frontend-handoffs/2026-11-07.md#2026-11-07-03-ipv6-disabled-by-default-and-initial-takeover).

- Fresh Ubuntu installation and explicit hardening apply disable automatic APT
  checks, downloads and installations, including security updates. Persistently
  mask present daily timers/services without interrupting active APT jobs; write
  and verify periodic/shutdown settings, preserve manual APT access, and retain
  prior hardening unit/configuration records. Operators must schedule OS patching;
  Netcontrol release checks and ordinary daemon upgrades are unchanged.
  Release impact: breaking install/hardening deployment-policy change, Unreleased;
  next automatic calendar version.
  [Deployment handoff 2026-11-07-02](docs/frontend-handoffs/2026-11-07.md#2026-11-07-02-disable-automatic-ubuntu-apt-updates).

- Fresh Ubuntu installation and explicit hardening apply stop/disable and
  persistently mask installed Snap service/socket units, verify stopped/masked
  state, handle absent/already-masked units and fail explicitly on systemd errors.
  Hardening preview remains read-only and records present Snap units before apply.
  Snap packages/data are retained; separate Snap application units are not
  explicitly stopped. Snap management/refreshes are blocked; the separate APT
  policy above also applies. Ordinary upgrades do not apply these host policies.
  Release impact: breaking install/hardening deployment-policy change, Unreleased;
  next automatic calendar version.
  [Deployment handoff 2026-11-07-01](docs/frontend-handoffs/2026-11-07.md#2026-11-07-01-snap-service-disablement-during-install-and-hardening).

- MQTT telemetry consolidates back to one retained Home Assistant device-discovery
  message and one complete state message, replacing split sensor/metric/section
  publications. Raise each payload cap from 1 MiB to the selected 32 MiB, with
  outbound packet headroom; retain 4096 entities, exact values, partial-source
  expiry, QoS acknowledgment and durable component removal. Oversized aggregate
  payloads fail explicitly without partial enqueue. This supersedes the earlier
  split-topic change; no live Home Assistant recovery is claimed.
  Release impact: breaking MQTT topic/deployment contract, Unreleased; next
  automatic calendar version. Required broker size/ACL, retained-topic cleanup
  and consumer work:
  [handoff 2026-11-06-07](docs/frontend-handoffs/2026-11-06.md#2026-11-06-07-consolidated-mqtt-with-32-mib-payloads).

- CI restores separate Rust dependency/build caches for checks, privileged
  integration and musl packaging, and builds packages alongside validation.
  Stable publication still requires all three jobs to succeed; no checks are
  removed and privileged tests remain serialized.
  Release impact: CI-only optimization; no runtime/API contract or frontend action.

- Fresh Ubuntu installs prompt for the LAN interface and IPv4 address, including
  eligible existing VLANs. Unattended installs require `--lan` and
  `--lan-address`; unsafe or ambiguous VLAN topology fails explicitly.
  Release impact: breaking unattended-install contract, Unreleased; next
  automatic calendar version.

- Interface capability refresh now uses
  `GET /api/v1/interface-capabilities/refresh`; POST is rejected with 405.
  Permissions, explicit passive scanning, durable save, no-body/query validation
  and upgrade/restart guards are unchanged. This scan-and-save GET must not be
  cached, prefetched, automatically retried or polled.
  Release impact: breaking method change, Unreleased; next automatic calendar
  version. Required frontend client/API Explorer registrations for both cached
  read and refresh:
  [handoff 2026-11-04-02](docs/frontend-handoffs/2026-11-04.md#2026-11-04-02-get-capability-refresh-and-api-explorer-registration).

### Fixed

- Assign isolated IPv6 path-test addresses with per-address `IFA_F_NODAD`.
  Namespace-wide DAD can override the fixture's interface-only setting and
  cause immediate socket binds to fail in CI. Exercise that policy combination
  without changing production networking or reducing coverage. Test-only fix;
  no API/frontend contract impact.

- Align offline numeric-state conversion tests and operator documentation with
  the existing revision date high-water rule. Preserve backdated commit
  timestamps, configuration, restore/rollback history and increasing revision
  IDs; continue rejecting invalid timestamps and incomplete/active histories.
  Test/documentation-only CI correction; no new runtime or frontend contract.

- Correct the older traffic-report formatting test to expect an export on a
  different corrected local date, matching the existing clock-recovery policy.
  Same-date suppression and reporting-window assertions remain. Test-only CI
  repair; no runtime/API/frontend contract change or manual version bump.

- Make the isolated IPv6 path-test fixture disable Duplicate Address Detection
  before assigning synthetic addresses, preventing immediate socket binds from
  racing tentative address state. Apply required MQTT metric formatting.
  CI/test-only repair; no runtime/API/frontend contract change or manual bump.

- Stop rejecting valid hourly experience summaries with `last_seen_at is after
  sample`: counter acquisition can observe traffic after the nominal bucket
  boundary. Preserve the actual last-seen timestamp instead of rejecting or
  clamping it. Release impact: fix; no API/schema or frontend action.

- Reduce dense hourly-summary read overhead after CI exceeded the unchanged
  900 ms deadline: construct typed timestamps directly, validate canonical
  counters without formatting, batch bounded coverage-reason reads per address,
  and order by the existing address/bucket index. Preserve all summaries,
  corruption checks, pinned windows and output limits. Release impact: fix;
  next automatic calendar version, no frontend or persisted-schema change.

- Repair protected-host experience collection: schedule conntrack before every
  ten-second bucket, and replace untimestamped postrouting NFLOG observations
  with kernel-timestamped logical-LAN egress packet-ring capture. Bound and order
  the two capture sources without treating a busy drain round as packet loss;
  keep next-bucket DNS evidence out of the closing bucket. Legitimate missing
  evidence remains null. Fix with AF_PACKET/TPACKET_V2 deployment prerequisite;
  HTTP schemas/permissions are unchanged. Next automatic calendar version.
  Optional frontend/operator notes:
  [handoff 2026-11-14-06](docs/frontend-handoffs/2026-11-14.md#2026-11-14-06-protected-host-collector-repair).

- Keep protected-host `dns.excluded_observations` DNS-specific instead of
  including TCP-only analysis exclusions. Preserve aggregate diagnostics,
  capture/completeness and scoring behavior; apply corrected counts to new
  samples without rewriting retained history. No frontend or schema change.
  Release impact: counter-reporting fix; next automatic calendar version.

- Preserve factual wall-clock timestamps without rejecting otherwise valid
  archived rollback/commit history on restart. Validate journal updates before
  saving, reject regressed UTC revision dates before native application, and
  bound confirmation with monotonic time as well as the saved UTC deadline.
  Detect conflicting VLAN parent/tag names before networking removes managed
  routes/rules, with specific creation errors and no implicit foreign-link
  adoption/deletion. These are not a proven diagnosis/fix for reported overnight
  hangs or voice interruptions. Release impact: durability fixes; next automatic
  calendar version.

- Fix relayed DHCPNAK correlation/broadcast delivery, isolate transactions by
  relay address plus transaction ID/MAC across VLANs, and keep healthy
  destinations and pending requests running after per-packet send failures.
  Classify asynchronous UDP transport errors separately from broken sockets.
  Add fixed-header/expiry identity and bounded error detail to relay API events,
  plus rate-limited Netcontrol send warnings without success-packet tracing.
  Release impact: fixes and additive diagnostic fields; next automatic calendar
  version. Required frontend client/diagnostics update:
  [handoff 2026-11-12-03](docs/frontend-handoffs/2026-11-12.md#2026-11-12-03-dhcp-relay-reliability-and-diagnostic-detail).

- Accept zero-source DHCP requests carrying an existing on-link client address
  (`ciaddr`) instead of unconditionally rejecting them as
  `invalid_client_address`. Preserve `ciaddr`, server/reply validation and
  off-link/network/broadcast/relay-address and nonzero-source mismatch checks.
  Add portable admission tests and a raw-packet namespace regression covering
  forwarding, ACK delivery, negative cases and relay restart/rollback.
  Release impact: fix; next automatic calendar version. No API/schema change;
  optional frontend diagnostics guidance:
  [handoff 2026-11-12-01](docs/frontend-handoffs/2026-11-12.md#2026-11-12-01-zero-source-dhcp-requests-with-existing-client-addresses).

- Remove 68 redundant borrows from native netlink integration fixtures so
  all-targets Clippy passes without suppressing warnings. Test-only CI fix;
  no runtime or frontend contract change. Release impact: fix; next automatic
  calendar version.

- Update the native routing-netlink stack to decode all 240 bytes of Linux
  `IFLA_INET6_CONF`, including `force_forwarding`, instead of repeatedly warning
  that only 236 bytes are understood. Adapt link/route requests and typed flags;
  preserve IPv6 policy, ownership validation and rollback. No log filtering or
  API/configuration change. Release impact: fix; next automatic calendar version.

- Complete combined-worktree validation for the unreleased diagnostics work:
  synchronize Cargo lockfile dependency edges without changing versions,
  initialize RSS test fixtures with their required capability entry, and keep
  NetFlow decimal-string assertions exact while removing lint warnings.
  Build/test corrections only; no additional API or runtime contract change.

- Stage configured-up managed Ethernet links, including static and DHCP
  interfaces, before restoring leases during host startup reconciliation and
  native apply/recovery. Validate identity and durably capture rollback state
  first; leave configured-down and unmanaged links unchanged. Preserve saved
  DHCP-route validation, recognize the kernel's transient route `linkdown`
  state, restore prefix-route flags on down links and reject unsafe up-link
  restoration, restore boot snapshots without passing private route metadata to
  service configuration, and add interface/operation context to network failures.
  The reported `Network is down` log did not identify its original operation.
  The earlier pending VLAN-adoption finisher remains a separate startup path.
  Release impact: startup/recovery fix; next automatic calendar version.

- AppArmor installer regression fixtures now mock root ownership locally so the
  shell suite runs as CI's unprivileged user. Preserve real file/mode operations
  and cover directory, GRUB drop-in and APT pin persistence failures. Test-only
  fix; no runtime, deployment or frontend contract change.

- Make the privileged LAN spoof-block fixture's IPv6 addresses usable before
  socket binding by disabling DAD on its isolated veth endpoints, matching other
  native packet fixtures instead of relying on a post-bind sleep. Fixes the
  Ubuntu CI `Cannot assign requested address` failure without changing production
  networking, firewall policy or frontend contracts.
  Release impact: none (test-only fix); normal commit-derived version progression.

- Classify Discord's operational `ready` state as healthy in platform health
  instead of making an otherwise healthy appliance report `unknown` with no
  alerts. Preserve actual worker failures, service warnings and unknown states
  for other components. Release impact: health-classification fix; next automatic
  calendar version. No frontend changes or HTTP/schema changes required.

- Repair CI fixtures after the APT policy and IPv6-default changes: validate
  root-owned APT directory-install arguments without requiring fixture chown,
  and explicitly enable global IPv6 for the mDNS AAAA-over-IPv4 positive case
  before verifying global disablement suppresses AAAA. Installer tests remain
  non-root-capable; production ownership and IPv6 policy are unchanged.
  Release impact: none (test-only); no API, runtime or deployment contract change.

- MQTT Home Assistant discovery renders missing/null numeric measurements as
  `None`, rather than the rejected literal `unknown`. Preserve JSON null/absent
  measurements, real zeroes, fractional/negative readings, exact counter strings
  and text-sensor fallback; no topic splitting, broker mutation or old-discovery
  cleanup. Release impact: MQTT discovery contract fix, Unreleased; next automatic
  calendar version. Deploy/reannounce corrected discovery and verify HA ingestion:
  [handoff 2026-11-07-05](docs/frontend-handoffs/2026-11-07.md#2026-11-07-05-home-assistant-unknown-numeric-measurements).

- Enabling DHCPv4 relay derives narrowly scoped client/server input permissions
  in the native atomic firewall transaction, avoiding silent default-input drops
  despite an enabled worker. Disable/removal, address/server edits, restart and
  rollback regenerate permissions without appending manual rules or opening
  forwarding/NAT/management access. Core validation, worker and rules share the
  same relay-address selection; rule counters and ruleset identity include the
  generated input exceptions. Release impact: runtime fix with additive generated
  counter contract and intentional DHCP input-policy behavior change; Unreleased,
  next automatic calendar version.
  Required frontend/operator guidance:
  [handoff 2026-11-06-08](docs/frontend-handoffs/2026-11-06.md#2026-11-06-08-automatic-dhcp-relay-input-permits).

- Size the native netfilter socket for complete atomic firewall updates instead
  of sending large Sando/imported rulesets through the default-size buffer and
  failing with `EMSGSIZE`. Share the checked sender across ordinary firewall,
  destination-rewrite and rollback removal paths; request only the final success
  acknowledgement while preserving kernel error checks. No global buffer sysctl,
  partial rule application, API/schema or validation-limit changes.
  Release impact: runtime fix, Unreleased; next automatic calendar version.
  No frontend action.

- DHCPv4 relay accepts server Offers, ACKs and NAKs with zero BOOTP hops instead
  of requiring the forwarded request's hop count to be echoed. Reply hops are
  not a routing/authentication check; retain transaction/client, trusted-server,
  relay-address and on-link checks, and reject downstream relay chaining.
  Release impact: protocol fix, Unreleased; next automatic calendar version.
  Optional troubleshooting update:
  [handoff 2026-11-06-05](docs/frontend-handoffs/2026-11-06.md#2026-11-06-05-dhcp-relay-server-reply-hops).

- Restore committed DHCP runtime before verifying a pending VLAN adoption on
  daemon startup. A valid saved WAN lease no longer appears as an unexpected
  static address merely because in-memory lease state starts empty. Preserve
  strict address/route checks and durable adoption recovery.
  Release impact: runtime fix, Unreleased; next automatic calendar version.
  Optional operator-help update:
  [handoff 2026-11-06-04](docs/frontend-handoffs/2026-11-06.md#dhcp-backed-startup-recovery-correction).

- Physical-interface inheritance and explicit VLAN ownership recovery now share
  active takeover: relinquish networkd management and reapply captured settings
  instead of requiring mutable live settings
  to remain frozen. Compare address configuration without kernel timestamps or
  dump ordering, avoiding false drift after reconfiguration/rollback. Retain
  identity checks, finite lease expiry, durable recovery and unrelated appliance
  configuration. Restart reasserts exclusions for all still-owned physical
  interfaces, not only those with an initial-inheritance receipt.
  Release impact: runtime fix, Unreleased; next automatic calendar version.
  Optional recovery-help update:
  [handoff 2026-11-06-04](docs/frontend-handoffs/2026-11-06.md#2026-11-06-04-active-vlan-ownership-recovery).

- Stage unprivileged local-control test executables outside private CI build
  paths so UID-drop probes reach the CLI/root-peer authorization checks instead
  of failing at process launch. Add a private-build-directory regression.
  Production filesystem/socket permissions and authorization are unchanged.
  Release impact: test-only fix; no runtime/API contract or frontend action.

- Allow fresh-install retries after initial network capture fails before saving
  a journal. Retain and reuse only a verified inactive, private, empty state lock
  when both saved state and appliance environment are absent; active/unsafe
  locks and existing appliance state still fail explicitly. No lock/state
  deletion or production-lock bypass.
  Release impact: installer fix, Unreleased; next automatic calendar version.
  Optional operator-help clarification in
  [handoff 2026-11-06-02](docs/frontend-handoffs/2026-11-06.md#2026-11-06-02-stable-release-installation-without-ci-run-ids).

- Ubuntu fresh installation now downloads and verifies the latest stable GitHub
  Release instead of requiring a CI run ID, temporary Actions artifacts,
  GitHub login or a manually dispatched build. Binary manifest, size, SHA-256,
  architecture and compiled version are checked; the service unit is pinned to
  the same release tag. Invalid/missing downloads fail explicitly.
  Release impact: installer fix with breaking removal of `--run-id`, Unreleased;
  next automatic calendar version. Optional frontend installation-help update:
  [handoff 2026-11-06-02](docs/frontend-handoffs/2026-11-06.md#2026-11-06-02-stable-release-installation-without-ci-run-ids).

- Accept bounded module-qualified kernel symbol text in path-test nftables
  lease metadata, preventing false firewall-cleanup failures on modular kernels
  such as Ubuntu CI. Keep lease identity, policy, timeout, element and
  unknown-attribute drift checks strict.
  Release impact: runtime fix, Unreleased; next automatic calendar version.
  No frontend contract or client changes.

- Serialize privileged CI integration tests so isolated Ethernet and WireGuard
  host-mode fixtures do not contend for the shared host-tunables lock. Keep all
  test coverage, production locking and release validation gates unchanged.
  Release impact: CI-only fix; no runtime/API contract or frontend action.

- Native host mode now enables configured host tuning and acquires its exclusive
  lock automatically, without `--allow-host-tunables`. RPS and other supported
  tuning retain authorization, hardware validation, confirmed transactions and
  rollback; no settings are enabled automatically. The flag remains applicable
  to host-global sysctls from an explicit lab namespace.
  Release impact: fix, Unreleased; next automatic calendar version.
  Required frontend prerequisite-message correction:
  [handoff 2026-11-04-05](docs/frontend-handoffs/2026-11-04.md#2026-11-04-05-host-tuning-without-startup-opt-in).

- Exclude daemon-managed software version and release-check metadata from native
  ownership plans. Saved update results and binary-version changes no longer
  cause false startup/reboot ownership mismatches or native network mutation.
  Software metadata remains saved and readable; actual network mismatches,
  strict decoding and recovery safeguards remain enforced.
  Release impact: fix, next automatic calendar version; no frontend action.

### Added

- Explicit existing-VLAN ownership adoption through
  `POST /api/v1/interfaces/adopt-vlan`, tagged-LAN fresh provisioning and root
  `--configure-lan` correction of unchanged factory networking. Corrections use
  ordinary confirmed transactions, not state resets; adoption preserves the
  imported VLAN baseline on subsequent rollback.
  Release impact: additive API/CLI support, Unreleased; next automatic calendar
  version. Required API registration and optional operator-help work:
  [handoff 2026-11-06-03](docs/frontend-handoffs/2026-11-06.md#2026-11-06-03-interactive-and-tagged-lan-setup).

- Paired, short-lived path MTU/MSS diagnostics with explicit interface/source/
  peer selection, one-time-secret authentication and bounded bidirectional
  measurements. Temporary selected/approved-parent MTU changes and scoped
  firewall leases use original-state restoration and interrupted recovery;
  conflicting mutations are blocked until cleanup succeeds. New API start/
  status/cancel actions and read-only SSH status do not save tuning or exchange
  management API keys. Results are evidence, not an absolute ideal MTU or proof
  of no outer tunnel fragmentation.
  Release impact: additive, Unreleased; next automatic calendar version.
  Required frontend two-firewall controls and restoration/error UX:
  [handoff 2026-11-05-01](docs/frontend-handoffs/2026-11-05.md#2026-11-05-01-paired-path-mtumss-diagnostics).

- Managed WireGuard RX queues now support explicit `kernel.rps` through the
  existing confirmed API/CLI workflow. Verified creation, rekey, deletion,
  rollback/reboot recreation and public-key/index ownership guards protect
  original masks and reject external replacement. Performance diagnostics expose
  WireGuard RPS masks without physical IRQ/RFS evidence or automatic trials;
  RFS and NIC offloads remain physical-only. Nothing is enabled automatically.
  Release impact: additive, Unreleased; next automatic calendar version.
  Required frontend eligibility/diagnostic updates:
  [handoff 2026-11-04-07](docs/frontend-handoffs/2026-11-04.md#2026-11-04-07-wireguard-rps).

- Transactional physical-NIC checksum, scatter/gather, TSO/GSO, GRO and VLAN
  offload controls plus explicit RFS global/per-queue budgets. Exact active and
  requested feature snapshots preserve latent wishes, detect driver side effects
  and support original restoration/rollback/recovery. Unsupported/fixed settings,
  unsafe LRO enabling and oversized recovery state fail explicitly. API, CLI,
  simulator and diagnostics share the contract; no automatic enable-all profile,
  new permissions, external ethtool process or traffic shaping is added.
  Release impact: additive, Unreleased; next automatic calendar version.
  Required frontend types, controls and confirmation/error handling:
  [handoff 2026-11-04-06](docs/frontend-handoffs/2026-11-04.md#2026-11-04-06-nic-offload-controls-and-rfs).

- Descriptive Linux aliases for configured physical Ethernet interfaces:
  `DISPLAY_NAME [WAN|LAN|UNASSIGNED]`, or the role alone without a display name.
  Real names and unmanaged/virtual links remain unchanged. Label-only edits
  avoid network/worker restarts; original aliases, failed updates and restart
  recovery are durably protected. Long UTF-8 display prefixes are shortened
  only in the kernel alias, retaining the complete role and saved metadata.
  Release impact: additive, Unreleased; next automatic calendar version.
  Optional frontend explanation:
  [handoff 2026-11-04-04](docs/frontend-handoffs/2026-11-04.md#2026-11-04-04-physical-interface-descriptive-aliases).

- Saved a resumable [performance roadmap](docs/PERFORMANCE_ROADMAP.md) covering
  remaining RPS acceptance, planned transactional NIC offload management and
  later WAN smart queue management. Documentation only; no runtime/API change.

- Passive host CPU/IRQ/softnet and physical RX-queue performance diagnostics at
  `GET /api/v1/statistics/performance`, with evidence-based RPS trial candidates.
  Explicit `kernel.rps` CPU masks use complete confirmed transactions, automatic
  host-mode ownership, permission checks, exact kernel readback and durable original-mask
  recovery. No automatic tuning, IRQ changes or datapath acceleration.
  SSH supports performance inspection and candidate RPS edits.
  Release impact: additive, Unreleased; next automatic calendar version.
  Required frontend types/editor/confirmation work:
  [handoff 2026-11-04-03](docs/frontend-handoffs/2026-11-04.md#2026-11-04-03-performance-diagnostics-and-transactional-rps).

- Explicit DHCP-following route gateways with `"gateway":"dhcp"` for IPv4 routes
  on DHCP-managed Ethernet interfaces. Current lease default gateways drive
  owned route installation, site/gateway changes, expiry and recovery without
  rewriting saved destinations, tables, metrics or literal gateways.
  Missing/ambiguous next hops and foreign-route conflicts fail explicitly;
  no automatic WireGuard routing policy is added.
  Release impact: additive, Unreleased; next automatic calendar version.
  Required frontend gateway selection/types and lifecycle messaging:
  [handoff 2026-11-04-01](docs/frontend-handoffs/2026-11-04.md#2026-11-04-01-dhcp-following-route-gateways).

- Per-reflection-filter mDNS usage counters in existing service/runtime status:
  exact decimal-string matched and successfully forwarded packet counts plus
  nullable last-match/last-send timestamps, with dependency/overlap attribution,
  per-fragment accounting and worker-run resets. Publishing remains separate.
  No new configuration, endpoints, permissions or persisted history.
  Release impact: additive, Unreleased; next automatic calendar version.
  Required frontend counter display/types; existing UDP relay counter shape is
  documented alongside it:
  [handoff 2026-11-01-01](docs/frontend-handoffs/2026-11-01.md#2026-11-01-01-mdns-and-udp-relay-entry-usage-counters).

- Explicit passive NIC capability inventory:
  `GET /api/v1/interface-capabilities/refresh` reads all namespace-local links
  once and atomically persists daemon-owned observations;
  `GET /api/v1/interface-capabilities` retrieves them without rescanning.
  Driver/firmware/PCI identity, supported/advertised speed-duplex modes, queues,
  steering, XDP and offload evidence distinguish unknown support from disabled
  features. No tuning, rebinding, automatic scans or configuration revision
  changes; DPDK and accelerated-RFS readiness require future validation.
  Release impact: additive, next automatic calendar version, no manual bump.
  [Design](docs/INTERFACE_CAPABILITIES.md); required frontend contract review and
  optional inspector UI:
  [handoff 2026-10-31-01](docs/frontend-handoffs/2026-10-31.md#2026-10-31-01-interface-capability-inventory).

- Host uptime in the aggregate `GET /api/v1/statistics` response: a top-level
  `uptime` object with host seconds since boot, summed CPU idle seconds,
  independent host scope, collection time and explicit source errors. Failed
  reads mark the aggregate partial; simulator data remains unmeasured. Full
  host-health collection and narrower statistics responses are unchanged.
  Release impact: additive, next automatic calendar version, no manual bump.
  Required frontend types/display work:
  [handoff 2026-10-30-10](docs/frontend-handoffs/2026-10-30.md#2026-10-30-10-aggregate-host-uptime).

- Fixed read-only loopback classification in interface discovery:
  `role: "loopback"` and `addressing_type: "static"`, including down/unaddressed
  links. Other discovery rows have null values without inferring managed roles
  or address origin. Kernel loopback flags determine kind, not interface names.
  Managed roles remain WAN/LAN/Unassigned; loopbacks remain nonconfigurable,
  with no DHCP/SLAAC or alternate role support. Recommended bump: minor for
  additive discovery fields, baseline unknown, Unreleased; next automatic
  calendar version, no manual bump. Required frontend work:
  [handoff 2026-10-30-09](docs/frontend-handoffs/2026-10-30.md#2026-10-30-09-fixed-loopback-role-and-static-addressing).

- Credential-safe MQTT reconnect diagnostics in status and daemon
  warnings: specific failure categories/reasons, attempt/retry counters, last
  broker-connection time and failure history retained across retries/recovery.
  No new configuration, topics, permissions or dependencies.
  Recommended bump: minor for additive status diagnostics,
  baseline unknown, Unreleased; next automatic calendar version, no manual bump.
  Required frontend status display work:
  [handoff 2026-10-30-08](docs/frontend-handoffs/2026-10-30.md#2026-10-30-08-mqtt-reconnect-diagnostics).

- WireGuard DNS peer endpoints with immediate/60-second automatic refresh,
  IPv4-only resolution when IPv6 is disabled, persisted last-good selections,
  explicit refresh diagnostics in native state and joined worker shutdown.
  Endpoint-only updates preserve keys, AllowedIPs/BGP routes and keepalives;
  numeric endpoint drift checks remain strict. Initial uncached resolution must
  succeed; later DNS failures retain working selections and report errors.
  Recommended bump: minor (additive endpoint/runtime contract), baseline unknown,
  Unreleased; next automatic calendar version, no manual bump.
  Required frontend work:
  [handoff 2026-10-30-07](docs/frontend-handoffs/2026-10-30.md#2026-10-30-07-wireguard-dns-peer-endpoints).

- ICMP and ICMPv6 protocol choices for host, interface, management-input and
  legacy ordered firewall filters, with strict family/port validation and
  extension-header-aware ICMPv6 matching. Legacy rules now also support the
  existing TCP/UDP individual-port contract, aggregating expansions into the
  original rule counter. Global IPv4 ICMP precedence and TCP/UDP-only NAT are
  unchanged. Recommended bump: minor (additive feature), baseline unknown,
  Unreleased; next automatic calendar version, no manual bump.
  Required frontend work:
  [handoff 2026-10-30-06](docs/frontend-handoffs/2026-10-30.md#2026-10-30-06-icmp-and-icmpv6-firewall-filters).

- Expanded MQTT monitoring to all exposed link counters, kernel protocol counters,
  host disk/VM/scheduler/PSI and filesystem-inode statistics, native service and
  DHCP/WireGuard/BGP metrics, vnStat period/reporting summaries, software release
  checks and Sando sync summaries. Overall managed-firewall dropped packets/bytes
  use exact kernel rule/default DROP counters with reset identity; no per-rule
  sensors, packet logs or bulk inventory/history feeds. Added source-readability
  flags and bounded partial-source handling. No new HTTP/configuration schema or
  MQTT control topics. Recommended bump: minor (additive telemetry), baseline
  unknown, Unreleased; next automatic calendar version, no manual bump.
  Optional frontend/dashboard work:
  [handoff 2026-10-30-05](docs/frontend-handoffs/2026-10-30.md#2026-10-30-05-mqtt-statistics-coverage-and-overall-firewall-drops).

- Descriptive `origin` and nullable `import_source` labels on saved filter,
  host/interface/input and NAT rules, preserved through normal configuration
  history and rollback without changing matching/counter identity. Rule-counter
  rows expose saved labels; generated setting/default/bypass rows are tagged
  `system`. Sando replacement remains frontend-owned: replace only Sando imports,
  preserve manual rules/other import sources, and review manual-first ordering.
  No backend import/merge/acquisition operation. Recommended SemVer bump: minor
  (additive contract), baseline unknown, Unreleased. Required frontend work:
  [handoff 2026-10-30-01](docs/frontend-handoffs/2026-10-30.md#2026-10-30-01-rule-origins-and-frontend-sando-replacement).

- Live native firewall rule packet/byte accounting at
  `GET /api/v1/statistics/firewall` (`state.read`), aggregating kernel expansions
  for host/interface/legacy/input/NAT rules and exposing separate defaults and
  bypasses. Exact decimal strings, applied-ruleset/provisional identity and reset
  generations prevent misleading attribution; moving counters do not trigger
  firewall drift. Ubuntu install/full upgrade provisions the `nf_tables`
  counter-expression provider.
  No historical persistence, automatic policy changes or manual reset API.
  Recommended SemVer bump: minor (additive), baseline unknown; next automatic
  calendar version, no manual bump. Required client-contract/deployment review;
  optional UI: [handoff 2026-10-29-10](docs/frontend-handoffs/2026-10-29.md#2026-10-29-10-firewall-rule-match-counters).

- Persistent, bounded native firewall deny history, separate from configuration,
  revisions and syslog. In-process NFLOG captures input/forwarding rule and
  default-policy drops, with ruleset attribution, metadata-only records, rotation,
  rate/loss reporting and authenticated filtered/cursor retrieval at
  `GET /api/v1/firewall/deny-log` (`firewall.logs.read`). Ubuntu install/full
  upgrade provisions the required kernel modules. Recommended SemVer bump:
  minor (additive API/functionality); baseline unknown, Unreleased.
  Required frontend permission/error/loss handling; optional viewer:
  [handoff 2026-10-29-09](docs/frontend-handoffs/2026-10-29.md#2026-10-29-09-firewall-deny-history).

- `DELETE /api/v1/firewall/hosts-and-rules` clears configured firewall hosts and
  all forwarding rules through an explicitly acknowledged, revision-checked,
  confirmable transaction. Preserves NAT, management input, global policies,
  ICMP settings, unrelated configuration and conntrack; supports normal rollback/
  restart recovery without new permissions. Additive endpoint, next automatic
  calendar version. Optional frontend destructive-action/confirmation workflow:
  [handoff 2026-10-29-08](docs/frontend-handoffs/2026-10-29.md#2026-10-29-08-bulk-firewall-host-and-forward-rule-deletion).

- Optional `sando.sync_enabled` for daemon-side host metadata sync immediately
  on startup/enablement/source change and hourly thereafter. Authenticated
  `GET /api/v1/sando` exposes host names, icons, classification descriptions,
  threat scores and durable last attempt/success/error state. Bounded requests,
  cancellation and atomic private snapshots preserve prior results on failures;
  sync never edits firewall policies, revisions or one-time import reports.
  Additive feature; next automatic calendar version, no manual bump.
  Required frontend toggle/status/enrichment:
  [handoff 2026-10-29-07](docs/frontend-handoffs/2026-10-29.md#2026-10-29-07-hourly-sando-host-metadata-sync).

- Automatic stable GitHub Releases and immutable version tags for each validated
  default-branch first-parent commit, including docs-only and multi-commit pushes.
  Publishes both Ubuntu update assets only after native/Rust/static-package
  checks, draft upload and GitHub digest verification. Reruns reuse tags/releases;
  serialized latest promotion prevents completion-order downgrades.
  PR/other-branch validation never publishes. Signed development-package uploads
  remain manual. Required deployment coordination:
  [handoff 2026-10-29-06](docs/frontend-handoffs/2026-10-29.md#2026-10-29-06-per-commit-stable-releases).

- Automatic private GitHub update configuration on standard Ubuntu installation
  and source upgrades, preserving valid operator settings and existing service
  arguments. Release checks now run by default independently of installation;
  `--disable-release-checks` is the explicit offline opt-out. No automatic
  installation or publication. Unreleased build `2026.10.30.4`; required frontend
  wording/gating and deployment work:
  [handoff 2026-10-29-05](docs/frontend-handoffs/2026-10-29.md#2026-10-29-05-automatic-github-https-upgrades).

- Explicit offline `netcontrol-state-convert --date-revisions` recovery for
  numeric-v1 journals, preserving configuration/history and native metadata
  with private originals, mapping manifest, source validation and locking.
  Normal startup still rejects incompatible state; no reset or automatic
  migration. Fixes the reported deployment blocker with an authorized operator
  conversion; unreleased build `2026.10.30.3`. Required deployment coordination:
  [handoff 2026-10-29-04](docs/frontend-handoffs/2026-10-29.md#2026-10-29-04-offline-date-revision-recovery).

- Authenticated `POST /api/v1/system/upgrade/check` to request immediate release
  discovery without restarting or installing. Reuses `system.upgrade` and the
  single-flight startup/daily worker; returns `202`, with results in saved
  `software` metadata, `409` while busy and `503` when disabled/unavailable.
  Additive contract; unreleased build `2026.10.30.2`. Required frontend action:
  [handoff 2026-10-29-03](docs/frontend-handoffs/2026-10-29.md#2026-10-29-03-software-check-now).

- Frontend-only Sando integration settings in saved `config.sando`: API base URL
  and independent confirmed host/rule import reports with source URL, operation/
  item counts, latest timestamp and succeeded/partial status. `sando.write`
  protects configuration and report edits; imported firewall changes still need
  `firewall.write` and normal confirmed transactions. No backend acquisition,
  raw device persistence, import proxy or periodic sync is included. Additive
  contract, unreleased build `2026.10.30.1` (UTC date; local journal 2026-10-29).
  Required frontend page/import review:
  [handoff 2026-10-29-02](docs/frontend-handoffs/2026-10-29.md#2026-10-29-02-sando-one-time-import-settings-and-state).

- Embedded public software identity and saved daemon-managed master-config
  `software` metadata, including running/latest versions, nullable update
  availability, last check time and errors. Configured GitHub release discovery
  runs at startup and daily without automatic installation. Disabled/pending/
  failed checks remain explicitly unknown. Initial unreleased build label:
  `2026.10.29.1`. Required frontend work:
  [handoff 2026-10-29-01](docs/frontend-handoffs/2026-10-29.md#2026-10-29-01-date-versions-and-daily-release-checks).

- mDNS filters now accept exact service-instance names, including
  `_udp._govee-lan._udp.local.`, with scoped PTR browsing, discovery replies
  and required host records. Unrelated instances remain excluded; canonical
  local names and duplicate/size limits still apply. Recommended bump: minor;
  baseline unknown, Unreleased. Required frontend validator update:
  [handoff 2026-10-28-09](docs/frontend-handoffs/2026-10-28.md#2026-10-28-09-mdns-exact-instance-filters).

- `GET /api/v1/routes/bgp/advertised` exposes exact per-neighbor prefix inventory
  tracked by established BGP sessions (`state.read`), with local next hop and
  empty lists after session loss/restart. Distinct from received routes and
  connected-prefix candidates; tracks queued UPDATEs, not peer acceptance.
  Bulk lists remain outside status/telemetry. Recommended bump: minor; baseline
  unknown, Unreleased. Required frontend work:
  [handoff 2026-10-28-07](docs/frontend-handoffs/2026-10-28.md#2026-10-28-07-bgp-advertised-route-inventory).

- In-process IPv4 UDP broadcast/multicast relay with pfSense-style global and
  per-instance controls, selected Ethernet/VLAN interfaces, original/interface
  source modes and instance-ID DSCP echo suppression. Adds transactional
  `udp_broadcast_relay`, `udp_broadcast_relay.write`, config/status/reconcile
  APIs, instance restart, CLI editing and independent supervised recovery/
  health. Includes Govee and ECHONET Lite examples and routing/firewall setup;
  does not add implicit permits, a unicast proxy, IPv6 or CARP integration.
  Recommended bump: minor; baseline unknown, Unreleased. Required frontend work:
  [handoff 2026-10-28-06](docs/frontend-handoffs/2026-10-28.md#2026-10-28-06-native-udp-broadcast-relay).

- DNS diagnostics accept an optional `server` IPv4/IPv6 literal at
  `POST /api/v1/diagnostics/dns-lookup` to query only that resolver on port 53,
  even without configured DNS. Retains optional explicit interface selection, global
  IPv6 policy, permissions, deadlines and measured results; no fallback or
  saved configuration change. Recommended bump: minor; baseline unknown,
  Unreleased. Required frontend work:
  [handoff 2026-10-28-04](docs/frontend-handoffs/2026-10-28.md#2026-10-28-04-explicit-dns-diagnostic-server).

- Basic in-process Rust IPv4 BGP with local/remote ASNs (including four-octet
  capability), router ID, interface/local-address-bound neighbors, keepalive/
  hold timers and bounded prefix capacity. Advertises connected networks from
  configured up interfaces; installs selected learned Linux routes and
  explicitly mapped WireGuard AllowedIPs, with withdrawal/session-loss cleanup
  and scoped durable ownership recovery. Default-route import requires opt-in.
  Adds transactional `bgp` configuration/`bgp.write`, BGP status and dedicated
  route APIs, candidate/show CLI commands, `bgp` worker restart, process health
  and MQTT summaries. No external routing daemon/integration or installer
  dependency. IPv4 connected export only, not a full/transit BGP implementation.
  Recommended bump: minor; baseline unknown, Unreleased. Required frontend work:
  [handoff 2026-10-28-02](docs/frontend-handoffs/2026-10-28.md#2026-10-28-02-basic-native-ipv4-bgp).

- Destination rewrite: exact TCP/UDP-port DNAT for forwarded traffic whose
  original route uses a selected managed WAN, targeting another device on a
  managed LAN. Preserves client IP and destination port, excludes local output,
  retains normal filtering and confirmed transaction/recovery semantics.
  Adds `firewall.nat.destination_rewrite`, existing `nat.write` authorization,
  CLI commands and IPv4/IPv6 validation. Replies must route through the firewall;
  no automatic hairpin SNAT or conntrack flush. Recommended bump: minor;
  baseline unknown, Unreleased. Required frontend work:
  [handoff 2026-10-28-03](docs/frontend-handoffs/2026-10-28.md#2026-10-28-03-destination-rewrite).

- Authorized native operational APIs: `POST /api/v1/processes/restart`
  (`system.restart`) selectively restarts managed workers, async managers or
  the supervised native daemon without arbitrary process control; failed async
  attempts remain observable and explicitly restartable.
  `POST /api/v1/diagnostics/dns-lookup` (`diagnostics.run`) queries the selected
  interface's configured/DHCP servers directly with measured DNS RTT, bounded
  deadlines/concurrency, explicit attempt errors and TCP truncation fallback.
  Neither action changes configuration revisions; transaction/upgrade/restart
  guards remain. Recommended bump: minor; baseline unknown, Unreleased.
  Required frontend work:
  [handoff 2026-10-28-01](docs/frontend-handoffs/2026-10-28.md#2026-10-28-01-managed-restart-and-timed-dns-actions).

- Continuous native Rust link diagnostics using routing/socket netlink and
  bounded kernel-filtered packet-header capture, without eBPF tools, subprocesses
  or third-party collectors. Measures qdisc backlog/drops, interface errors,
  local established TCP RTT/RTO/retransmissions/cwnd/socket queues, and plaintext
  ingress TCP advertised-window pressure including forwarded traffic. Adds
  `GET /api/v1/statistics/link-diagnostics`, aggregate `link_diagnostics`, CLI
  inspection, existing MQTT payload/discovery sensors, explicit freshness/loss/
  coverage limits and cumulative observed-event counters. Ubuntu install/full
  source upgrade loads/persists packet/TCP diagnostics modules; missing support
  aborts deployment or produces explicit runtime unavailability. Signals do not
  identify an exact upstream hop or gate configuration. Recommended bump:
  minor; baseline unknown, Unreleased. Required frontend work:
  [handoff 2026-10-27-04](docs/frontend-handoffs/2026-10-27.md#2026-10-27-04-native-link-diagnostics).

### Changed

- vnStat collector datagrams identify the appliance as `hostname.domain`
  using committed `system` fields instead of always using the raw kernel name.
  Empty domains send hostname only; unmanaged hostnames use the kernel name,
  replacing its existing suffix when adding a configured domain. Identity
  updates do not restart collection, reset history or publish pending settings.
  Collector device/deduplication keys may change; recommended SemVer bump:
  major for changed reporting identity, baseline unknown, Unreleased.
  Required frontend help/collector coordination:
  [handoff 2026-10-30-04](docs/frontend-handoffs/2026-10-30.md#2026-10-30-04-vnstat-qualified-reporting-name).

- First-install WAN/LAN provisioning and explicit factory reset now enable
  `firewall.allow_all_icmp` instead of disabling it. All IPv4 ICMP is accepted
  to/from/through the appliance, including WAN, before managed drops; ICMPv6
  and other policies are unchanged. Existing saved configurations are not
  rewritten on ordinary startup or upgrade. Recommended SemVer bump: major
  (changed deployment firewall default), baseline unknown. Required frontend
  default/reachability messaging:
  [handoff 2026-10-30-02](docs/frontend-handoffs/2026-10-30.md#2026-10-30-02-provisioning-enables-global-ipv4-icmp).

- Software versions now derive at compile time from full Git first-parent
  history and an immutable `2026.10.30.6` seed, advancing for every commit and
  resetting iteration on a new UTC commit day. No per-task manual bump or
  version-bump commit. Git/full history are now source-build requirements;
  archive/shallow builds, changed seed, clock regression and overflow fail
  explicitly. Cargo versions/configuration revision allocation remain unchanged.
  Breaking build/deployment requirement; no HTTP field/permission changes.
  Seed is an unreleased development label until its first commit is validated
  and actually published.

- Ubuntu API self-upgrades now trust the operator-configured GitHub repository
  over HTTPS without publisher signatures, as explicitly approved. The current
  config accepts only `repository` and optional `token_file`; former `public_key`
  fields are rejected. `build-update` emits binary/JSON assets without a signing
  argument or `.sig`; the staged binary must match its declared version.
  SHA-256 is integrity checking, not independent publisher authentication.
  Separate signed `.ncpkg` packaging is unchanged. Breaking config/asset/builder
  contract (major-equivalent impact under the approved calendar-version policy);
  unreleased build `2026.10.30.4`, no release baseline established.

- Software releases, signed-update versions and independent firewall
  configuration revisions now use UTC `yyyy.mm.dd.iteration`, replacing public
  SemVer releases and numeric revision counters. Revision fields/cursors are
  JSON strings; transactions expose nullable `committed_revision`. History,
  optimistic concurrency, provisional rollback and confirmed restore remain
  enforced. Current network journal schema is `netcontrol-rust-state-v2`;
  incompatible prior journals are preserved and refused without automatic
  conversion/reset. Upgrades must exceed the running and last-successful
  versions. Agent instructions now advance the embedded software build label
  on substantive code changes; publication still requires approval.
  Breaking contract/state impact, unreleased `2026.10.29.1`; Cargo package
  SemVer remains internal. See
  [handoff 2026-10-29-01](docs/frontend-handoffs/2026-10-29.md#2026-10-29-01-date-versions-and-daily-release-checks).

- vnStat accounting now uses one host-wide Rust worker covering every interface,
  persisted day/month/lifetime totals and optional nonblocking UDP reports at
  23:59 local time. Each datagram matches `hostname|vnstat --oneline` version-1
  human-readable framing with a trailing newline; no fabricated-zero fallback
  or delivery guarantee. Adds nullable `vnstat.collector` IP:port. Replaces
  dual-scope worker names, scope-specific statistics paths and response/state
  schema with a flat host-only v2 database. Prior files are retained, never
  automatically migrated/reset. Recommended bump: major for public API/state
  changes; baseline unknown, Unreleased. Required frontend work:
  [handoff 2026-10-28-10](docs/frontend-handoffs/2026-10-28.md#2026-10-28-10-host-wide-daily-traffic-reporting).

- DNS diagnostics no longer require `interface` when an explicit `server` is
  supplied. Omitted/null interface uses normal kernel routing for UDP/TCP;
  response `interface` is null rather than an invented egress device. At least
  one of server/interface is required. Supplied interfaces still validate as
  configured/up; configured/DHCP selection and saved settings are unchanged.
  Recommended bump: major for nullable public response interface; baseline
  unknown, Unreleased. Required frontend work:
  [handoff 2026-10-28-05](docs/frontend-handoffs/2026-10-28.md#2026-10-28-05-optional-dns-diagnostic-interface).

### Fixed

- Fixed static musl package compilation of interface capability discovery by
  converting the ethtool ioctl request to libc's target-specific argument type,
  matching the existing Linux socket helpers. No API, configuration or runtime
  behavior changes. Release impact: fix, next automatic calendar version,
  no manual bump; frontend impact: none.

- MQTT discovery manifest validation no longer rejects generated mixed-case
  protocol counter IDs after saving them, which could break subsequent samples
  or daemon startup. Shared read/write ID validation and bounded writes preserve
  valid IDs without deleting private state. Recommended bump: patch for this fix;
  included with the minor diagnostics addition above.

- MQTT now masks cached NetFlow counters/completeness when a worker is no longer
  running, rather than presenting stale readings as current. Final discovery
  limits include health/source additions and retained entities; oversized removal
  payloads fail before publication/manifest changes. Collection uses one engine
  lock for consistent committed configuration and firewall-drop classification.

- Ubuntu install/full source upgrade no longer requires a nonexistent standalone
  `nft_counter` module on current kernels. Load/persist `nf_tables`, which includes
  counter expressions, alongside the existing NFLOG modules. Genuine provider
  failures still abort before service stop/binary replacement; prerequisite failure
  preserves existing managed module settings. Recommended bump: patch,
  Unreleased; no API/schema change. Deployment correction:
  [handoff 2026-10-30-03](docs/frontend-handoffs/2026-10-30.md#2026-10-30-03-firewall-counter-kernel-provider-correction).

- Startup no longer rejects large installed source/debug executables with
  `update file exceeds size limit` after update configuration is enabled.
  Local readiness, helper, backup and rollback paths now stream hashing/copying
  with bounded memory; download/manifest limits, ownership and digest checks
  remain. File-size errors identify the path and byte limit. Patch-level fix,
  unreleased build `2026.10.30.5`; no frontend contract/action change.

- Daemon startup no longer decodes retained v1 traffic-accounting files with
  the v2 schema, avoiding the fatal `missing field day` error. Accounting
  validation remains strict in its supervised worker; invalid state is retained
  untouched and reported without blocking unrelated configuration. No automatic
  migration or reset. Recommended bump: patch; baseline unknown, Unreleased.
  No frontend action.

- mDNS allow-interface validation errors now include the candidate's actual
  `up` and `role` values to distinguish submitted configuration from live
  link state or VLAN parent settings. Eligibility rules are unchanged.
  Recommended bump: patch; baseline unknown, Unreleased. No frontend action.

- Fixed static musl package compilation of the UDP relay by handling libc's
  platform-specific ancillary-data length types. Forwarding behavior and API
  contracts are unchanged. Recommended bump: patch; baseline unknown,
  Unreleased. No frontend action.

- UDP relay health no longer raises a service warning solely because kernel
  receive-loss accounting is unavailable. Actual worker failures and explicit
  service warnings remain visible. Corrected the documented runtime status
  union and added an explicit UDP relay status type for frontend validators.
  Recommended bump: patch; baseline unknown, Unreleased. Required frontend work:
  [handoff 2026-10-28-08](docs/frontend-handoffs/2026-10-28.md#2026-10-28-08-udp-relay-health-and-runtime-validation).

- MQTT publishing now reconnects when outstanding QoS-1 publications receive
  no acknowledgement progress for 30 seconds, preventing an otherwise live
  connection from stalling telemetry indefinitely. Existing persistent TCP,
  five-second retries, fresh discovery/state and confirmed-disable behavior remain.
  Recommended bump: patch; baseline unknown, Unreleased. No frontend action.

- Disabled/simulated mDNS no longer emits a receive-loss-accounting warning.
  Unmeasured capture statistics remain explicitly incomplete, but no longer
  generate platform/MQTT active alerts for inactive services. Running-service
  warnings and explicit errors remain visible. Recommended bump: patch;
  baseline unknown, Unreleased. Required frontend rendering clarification:
  [handoff 2026-10-27-03](docs/frontend-handoffs/2026-10-27.md#2026-10-27-03-inactive-mdns-is-not-unhealthy).

- Stabilized the privileged mDNS interface-recycling CI fixture by disabling
  automatic IPv6 address generation through netlink before bringing test links
  up and restoring an explicit IPv6 address after the link-flap fixture. Explicit
  fixture addresses and strict identity/recovery assertions remain; production
  behavior is unchanged. No API or frontend change. Recommended bump: none
  (test-only fix for unreleased code).

- Native service failures no longer become global configuration-health gates.
  Owned Rust supervisors retry startup/runtime failures, unexpected exits and
  unwind panics with cancellable 1..30-second exponential backoff. Verification
  checks applied configuration and active supervisors rather than connectivity
  or sample availability. Adds recovery metadata to worker status; mDNS reopens
  sockets automatically after link/port recovery without using stale sockets.
  Syslog reconnects destinations independently, preserves local capture and
  reachable collectors, and reports missed deliveries without promising replay.
  Authorization, configuration validation, ownership, network drift and durable
  recovery guards remain. Recommended bump: minor for additive status fields
  and availability behavior; baseline unknown, Unreleased. Required frontend
  warning/status handling: [handoff 2026-10-27-01](docs/frontend-handoffs/2026-10-27.md#2026-10-27-01-resilient-service-supervision).

- A DNS server added to an interface that already used a DHCP-provided server was listed
  first in systemd-resolved but never used: resolved keeps its previously selected server
  while that server stays in the list. Publishing per-interface DNS now reads the link's
  current list and selected server from resolved and, when they do not match the wanted
  order, clears the link's servers once before setting the list so the first configured
  server is selected. An unreadable resolved state falls back to the previous plain update.
  Lease DNS servers are still appended after configured ones. The D-Bus read path is
  unverified against a real systemd-resolved; the decision logic is unit tested. No API,
  schema or frontend change; recommended bump: patch; baseline unknown.

- Saving a networking-only change (for example adding a DNS server or changing an MTU)
  while an appliance service such as NTP, syslog or vnStat is enabled no longer fails
  with `native service ntp is not healthy ... "state":"stopped"`, followed by a failed
  rollback and blocked writes. The native apply stops all service workers before changing
  interfaces, but the services layer treated an empty worker set as already current when
  the services configuration was unchanged, so nothing restarted them. Workers are now
  restarted unless exactly the expected set is running. NTP also no longer fails to start
  when a server name cannot be resolved (for example DNS or the WAN is down): resolution
  is retried every poll and the row shows `sample_status: "unavailable"` with the error.
  No API or schema change; recommended bump: patch; baseline unknown. Frontend action: none.

- `upgrade.sh`/`install.sh` journald-forwarding setup no longer aborts (and rolls the
  upgrade back) on a second run: once `rsyslog.service` is masked, its `syslog.service`
  alias reports load state `error`. A logger in that state is now accepted only when
  `systemctl is-enabled` reports it `masked`; any other `error` still fails the
  deployment. No API or frontend change; recommended bump: none (unreleased scripts).

- Missing/invalid NTP samples no longer stop the worker after three polling
  rounds and consequently fail unrelated configuration reads and transaction
  observation/confirmation. NTP keeps polling with `sample_status: "unavailable"`
  and a visible row-local warning; the next accepted sample clears it. Startup,
  socket I/O, clock-adjustment errors and transaction recovery guards are
  unchanged. Recommended bump: patch; baseline unknown, Unreleased.
  Required frontend warning/list handling:
  [handoff 2026-10-25-11](docs/frontend-handoffs/2026-10-25.md#2026-10-25-11-non-blocking-ntp-sample-warnings).

- Fixed the signed-package CI build for the static musl target: the NetFlow
  capture `recvmmsg` call passed `MSG_DONTWAIT` as `i32`, but musl's libc binding
  takes `u32` (glibc takes `i32`). The flag is now converted by inference, so both
  libc variants compile. No behavior, API or frontend change. Recommended bump:
  none (build fix for unreleased code).

- Further reduced native NetFlow/IPFIX processing overhead with hash-based flow
  lookups, cached timeout classes, one monotonic timestamp per packet update
  and expiry scan, and bounded batching of capacity/counter-rollover exports
  instead of one UDP send per early-expired flow. Preserves flow limits,
  least-recently-updated eviction, counter rollover, timeout precedence,
  sampling, drop reporting and wire formats. Recommended bump: patch;
  baseline unknown, Unreleased. No API/schema, frontend or deployment change.

- Reduced native NetFlow/IPFIX capture loss by replacing the unconditional
  10 ms receive-loop sleep with readiness polling, batching up to 64 frames per
  receive syscall, and requesting a bounded 4 MiB receive buffer per exporter
  (subject to the host's `net.core.rmem_max`). Queued traffic no longer waits
  between 256-packet processing rounds. Sampling, flow/export formats, sticky
  capture-loss reporting and fatal I/O errors remain unchanged. No API/schema,
  host sysctl or frontend change. Recommended bump: patch; baseline unknown,
  Unreleased. See [capture details](docs/NETFLOW_IPFIX_SPEC.md#packet-drops).

### Changed

- Ubuntu `install.sh` and full `upgrade.sh` now enable the existing in-process
  configuration SSH listener by default on `0.0.0.0:2222` through
  `NETCONTROL_SSH_LISTEN`. Explicit `--ssh-listen` wins; operator environment
  files/drop-ins can override or disable the default. Build-only and bare
  daemon defaults are unchanged. No separate sshd, OS shell, credential change
  or automatic firewall exception. Review saved host-input policy before
  upgrading. Recommended bump: minor; baseline unknown, Unreleased.
  [Operator-help handoff 2026-10-25-16](docs/frontend-handoffs/2026-10-25.md#2026-10-25-16-default-embedded-ssh-for-ubuntu-deployment).

- Documentation only: added the [native mDNS / DNS-SD build specification](docs/MDNS_SPEC.md)
  for an in-process Rust pfSense-Avahi-like discovery service, including reflection,
  filters, optional publishing, protocol/lifecycle gates and frontend/deployment
  coordination. The original proposal alone had no runtime/API effect and
  recommended no bump; it is now superseded by the implementation entry below.

- Native syslog now requires systemd/journald forwarding through the inherited
  `netcontrol-syslog` datagram socket at `/run/systemd/journal/syslog`. Journald
  retains `/dev/log` and kernel/daemon capture; direct `/dev/log`, `/dev/kmsg` and
  backend-file capture are removed to avoid duplicate forwarding. Ubuntu scripts
  configure socket activation/journald and mask competing receivers, never the
  journald dev-log input. Worker repair/rollback reuses systemd's socket; managed
  service stop/restart also stops/restarts the socket. Status adds
  `source: "journald"`, changes `host_source`, removes `backend_source` and
  `kernel_source`. OpenRC/direct native syslog is unsupported; no fallback.
  This supersedes the earlier unreleased takeover design. Recommended bump:
  **major** for breaking deployment/source/status contracts; baseline unknown.
  Required frontend help/status coordination:
  [handoff 2026-10-25-09](docs/frontend-handoffs/2026-10-25.md#2026-10-25-09-journald-only-native-syslog).

- Documentation only: [FRONTEND_SPEC.md](FRONTEND_SPEC.md) section 6.9 now specifies an
  inline per-row enable/disable toggle for NetFlow/IPFIX exports and the **Add export**
  create-action label. No API, schema or runtime change; recommended bump: none.

- Native NetFlow/IPFIX capture continues exporting after AF_PACKET packet drops
  instead of stopping the worker and rejecting confirmation solely for capture
  loss. Runtime/status rows report exact cumulative `dropped_packets` and a sticky
  `statistics_complete: false`; real socket/export failures remain errors.
  Recommended bump: minor for the explicit runtime contract and behavior change;
  baseline unknown, Unreleased. Frontend warning required; see
  [handoff 2026-10-25-05](docs/frontend-handoffs/2026-10-25.md#2026-10-25-05-native-flow-capture-loss-reporting).

- `POST /api/v1/transactions` now drops unknown keys anywhere inside `config`
  instead of returning `400`, and lists each dropped key as an RFC 6901 pointer in
  a new `ignored_fields` array on the `202` response (always present, possibly
  empty). Known fields keep full type/value/semantic validation; the request
  envelope, revision restore, saved journal/history, native ownership, credentials
  and packages still reject unknown fields. Dropped keys never reach the saved
  configuration, transaction record or native backend. This relaxes the
  greenfield strict-contract policy by explicit user request for compatibility
  with newer/older clients; a mistyped security-relevant key is now ignored rather
  than refused, so callers must inspect `ignored_fields`. Inline secrets such as
  `mqtt.password` are dropped like any other unknown key. Recommended bump: minor;
  baseline unknown. Frontend action required; see
  [handoff 2026-10-24-19](docs/frontend-handoffs/2026-10-24.md#2026-10-24-19-unknown-configuration-fields-are-dropped-and-reported).

### Added

- Shared runtime `process_health` and deduplicated `active_alerts` on HTTP state
  and runtime reads, plus authenticated engine-independent
  `GET /api/v1/platform/status`. Health is observational healthy/unhealthy/unknown,
  not a configuration gate; stale/unavailable monitoring does not claim success
  or clear known failures. MQTT publishes the same objects and Home Assistant
  health/alert-count sensors, including partial samples when statistics fail.
  Packaged systemd service and install/full-upgrade drop-in add readiness and a
  progress-driven watchdog: restart failed/wedged daemon, not offline services.
  No persisted config or permission change. Recommended bump: minor; baseline
  unknown, Unreleased. [Frontend handoff 2026-10-27-02](docs/frontend-handoffs/2026-10-27.md#2026-10-27-02-watchdog-process-health-and-active-alerts).

- Native in-process Rust mDNS/DNS-SD reflection, service/provider/subtype
  filtering, optional appliance publishing, allow/deny managed-LAN selection
  and IPv4/IPv6 controls through new always-serialized `config.mdns` (disabled
  by default). Adds `mdns.write`, committed config/status/repair endpoints and
  CLI commands, with existing confirmation/rollback/recovery and all-service
  repair authorization. No Avahi/Go process, D-Bus, general multicast/SSDP/media
  forwarding, automatic firewall exception or SSH/SFTP advertisement.
  Exact-string counters and bounded parsing/rate/memory behavior report
  discovery loss explicitly. Route-netlink gates I/O and latches required-link
  replacement or notification-loss errors until repair. Common RR types only;
  real VLAN/nftables/MLD, device interoperability, load and reboot qualification limits
  are documented in the [implementation spec](docs/MDNS_SPEC.md).
  Recommended bump: minor; baseline unknown, Unreleased.
  [Required frontend handoff 2026-10-25-17](docs/frontend-handoffs/2026-10-25.md#2026-10-25-17-native-mdns-implementation).

- `GET /api/v1/revisions/latest` returns the latest committed revision metadata
  and complete `config` in one request with `state.read`, without requiring
  healthy live observation. Includes revision 0; excludes unconfirmed candidates.
  Query parameters return `400`. Existing numbered revision responses are
  unchanged. Recommended bump: minor (additive endpoint); baseline unknown.
  Optional frontend download integration:
  [handoff 2026-10-25-14](docs/frontend-handoffs/2026-10-25.md#2026-10-25-14-single-request-committed-configuration-download).

- `system.domain`: a cosmetic domain name beside `hostname` and `timezone` (CLI `domain NAME` /
  `no domain`). It is stored and returned only; it is never applied to the host or resolver and
  never becomes a DNS search domain, and it needs no host support or timezone database. Lowercase
  DNS name, at most 253 characters (with the host name); empty by default. Recommended bump:
  minor; baseline unknown. Optional frontend work; see
  [handoff 2026-10-25-13](docs/frontend-handoffs/2026-10-25.md#2026-10-25-13-cosmetic-system-domain).

- `dns[interface].override_dhcp_dns` (boolean, default **true**): when true and the
  interface has at least one configured DNS server, DNS servers learned from its DHCP lease
  are discarded and only the configured servers are published to systemd-resolved. False
  keeps the earlier behavior (configured servers first, then lease servers). Without
  configured servers the lease servers are kept. DHCP search domains are unchanged.
  Interfaces adopted from an existing host configuration are imported with false. The
  default changes behavior for existing entries that have servers. Recommended bump:
  minor; baseline unknown. Frontend action required; see
  [handoff 2026-10-25-12](docs/frontend-handoffs/2026-10-25.md#2026-10-25-12-override-dhcp-dns-servers).

- Host name and time zone settings: `config.system` (`hostname`, `timezone`; empty =
  unmanaged, the default and always present in configuration responses), a new
  `system.write` permission, `GET /api/v1/system/status` and
  `GET /api/v1/system/timezones` (`state.read`), and the CLI commands `hostname`,
  `timezone` and their `no` forms. After confirmation the daemon sets the kernel hostname
  and `/etc/hostname` and links `/etc/localtime` to the zone (Linux host mode, requires
  the host timezone database); values are enforced with retry/backoff, a rolled-back
  transaction never touches the host, and clearing a value does not revert it. The
  section is excluded from the native networking configuration. Native syslog
  forwarding now re-reads the kernel hostname every second so a hostname change takes
  effect without a restart. Changing the Config shape is a breaking addition for
  clients that validate responses strictly. Recommended bump: minor; baseline unknown.
  Frontend action required for the UI; see
  [handoff 2026-10-25-10](docs/frontend-handoffs/2026-10-25.md#2026-10-25-10-host-name-and-time-zone).

- Home Assistant MQTT streaming now also publishes NetFlow/IPFIX (`softflowd`)
  statistics per configured instance: export state, `statistics_complete`, kernel
  capture **`dropped_packets`** (exact decimal string), active flows, exported flows
  and excluded/filtered/malformed packet counters, read from the existing
  `GET /api/v1/services/softflowd/status` rows. Counters are unknown (never zero)
  without a running worker, reset on worker restart, and are absent when no exporter
  is configured; a failed status read keeps the existing entities. No configuration,
  API or permission change. Recommended bump: minor; baseline unknown. Frontend
  action: none required, optional documentation; see
  [handoff 2026-10-25-07](docs/frontend-handoffs/2026-10-25.md#2026-10-25-07-mqtt-netflowipfix-sensors).

- Added the standalone [NetFlow/IPFIX implementation reference](docs/NETFLOW_IPFIX_SPEC.md)
  for the `softflowd` configuration and runtime (written from the code), and completed
  the `SoftflowdStatus` type in the frontend contract with the counters the daemon
  already returns. Documentation only; no behavior, API or schema change.
  Recommended bump: none. Optional frontend action; see
  [handoff 2026-10-25-06](docs/frontend-handoffs/2026-10-25.md#2026-10-25-06-netflowipfix-implementation-reference).

- WireGuard peer `enabled` boolean (default true when omitted in requests and saved
  configuration; null/non-boolean rejected). A disabled peer keeps all settings in
  configuration, history and exports but is not installed on the interface, so its
  traffic and handshake stop; re-enabling installs it again. Toggles use ordinary
  confirmed transactions with `wireguard.write`, rollback and restart recovery.
  Disabled peers are still validated, but may reuse an allowed network that an
  enabled peer uses. Runtime lists installed peers only. Recommended bump: minor;
  baseline unknown. Frontend action required; see
  [handoff 2026-10-25-04](docs/frontend-handoffs/2026-10-25.md#2026-10-25-04-wireguard-peer-enabled-toggle).

- `netcontrold --create-wireguard-key NAME` and `--wireguard-public-key NAME` create
  a WireGuard private key file in `--keys` (default `/etc/netcontrol/keys`) and print
  its public key, with no extra packages. Keys are generated by the daemon's WireGuard
  library, published atomically with mode `0600`, never overwrite an existing file,
  and use the contract's name rule (letters, digits, `_`, `-`, at most 64). The flags
  exit without starting the daemon or touching networking or saved state. See the
  [install guide](docs/BUILD_AND_INSTALL.md#creating-a-wireguard-private-key).
  Recommended bump: minor; baseline unknown. No API, schema or frontend change.

- Home Assistant MQTT streaming now also publishes host health from the existing
  host snapshot: memory/swap, load, host uptime, OOM kills, PSI averages, per-core
  CPU busy percent (computed from tick deltas; unknown on the first sample or
  after a reset), per thermal zone and hwmon temperature/fan sensor, and local
  filesystem total/used/available bytes. Failed readings are unknown, never zero;
  sections that cannot be enumerated keep their existing entities. Entity counts
  are capped per kind. No configuration, API or permission change. Recommended
  bump: minor; baseline unknown. Frontend action: none required, optional
  documentation; see
  [handoff 2026-10-25-03](docs/frontend-handoffs/2026-10-25.md#2026-10-25-03-mqtt-host-health-sensors).

- Azure public DNS IPv4 Dynamic DNS with per-entry WAN interface monitoring or
  NAT-aware HTTPS public-IP detection, service-principal authentication,
  write-only private secret references and authenticated upload/status APIs.
  Confirmed transactional settings only; verified TLS/source binding, conditional
  A-record updates, metadata preservation, explicit errors and no alias/multi-address
  replacement. Simulator performs no network I/O. Recommended bump: minor;
  baseline unknown. Frontend action required; see
  [handoff 2026-10-25-01](docs/frontend-handoffs/2026-10-25.md#2026-10-25-01-azure-dynamic-dns).

- Optional top-level `blackhole` section (`name`, `action` of `blackhole`,
  `unreachable` or `prohibit`, optional metadata) defining one named drop target
  that any number of static routes may use as their `interface`. Native hosts
  install those routes as deviceless kernel blackhole/unreachable/prohibit routes
  (protocol 242, no gateway), verify and reconcile them like other owned routes,
  and keep renames with an unchanged action drift-free. The name must be a valid
  interface name not used by a managed or adopted interface; blackhole routes
  cannot have a gateway; changes require `routes.write`. Absent section means
  not configured; no per-route drop counters. Recommended bump: minor; baseline
  unknown. Frontend action required; see
  [handoff 2026-10-24-20](docs/frontend-handoffs/2026-10-24.md#2026-10-24-20-blackhole-route-target).

- API-managed Home Assistant MQTT discovery/statistics streaming, default disabled,
  with broker, username, write-only password reference, source interface and
  configurable 60-second interval (10..3600 seconds). Persistent Linux host-bound
  MQTT, verified TLS when selected, QoS 1, reconnect, availability/LWT and discovery
  reconciliation; confirmed settings only, simulator makes no connection. Gateway
  summaries, interface counters, revision, uptime and version (unknown for placeholder
  0.0.0). Private credentials/device identity in `<state>.mqtt`; new `mqtt.write`
  and password/status APIs. Recommended bump: minor; baseline unknown. Frontend
  action required; see [handoff 2026-10-24-18](docs/frontend-handoffs/2026-10-24.md#2026-10-24-18-home-assistant-mqtt-statistics).

- Read-only Linux host-health snapshots at `GET /api/v1/statistics/host`
  (`state.read`) and `show statistics host`: CPU ticks/scheduler, memory/swap,
  load/uptime, VM/OOM counters, PSI, disk I/O, local filesystem bytes/inodes,
  thermal-zone and hwmon temperatures/fans. Exact decimal counter strings,
  independent source/sensor errors and explicit simulated/unmeasured responses;
  daemon-visible host scope, no kernel writes, external workers or saved history.
  Recommended bump: minor; baseline unknown. Frontend action required; see
  [handoff 2026-10-24-17](docs/frontend-handoffs/2026-10-24.md#2026-10-24-17-kernel-host-health-sensors).

- Static-route `enabled` boolean, defaulting to true when omitted in requests or
  saved configuration. Explicit false remains disabled; null/nonboolean values
  are rejected. Disabled routes remain validated and
  saved in configuration/history but are excluded from native route plans;
  enabling/disabling uses ordinary confirmed transactions and owned-route
  reconciliation. Explicit gateway monitors require enabled matching routes.
  Initial host adoption and CLI route creation explicitly enable static routes;
  CLI deletion also handles disabled records. Canonical responses include enabled.
  Recommended bump: minor for route enable/disable functionality; baseline unknown.
  Frontend action required; see [handoff 2026-10-24-15](docs/frontend-handoffs/2026-10-24.md#2026-10-24-15-static-route-enabled-state)
  and its [default-enabled correction](docs/frontend-handoffs/2026-10-24.md#2026-10-24-16-static-route-defaults-to-enabled).

- DHCPv4 gateway monitors with explicit `mode: "dhcp"`, selected managed interface
  and target, without pinned lease source/gateway/table or static route prerequisites.
  Enabled monitors save before acquisition and report waiting/Unknown; native
  probes follow selected-interface lease paths, retain windows on identical
  renewals, rebind on changes and stop on expiry without cross-WAN fallback.
  Tagged private routes/rules reconcile on disable/delete/rollback/recovery/restart.
  Adds runtime capability discovery, resolved path/reason fields and IPv4-only
  DHCP mode; existing explicit IPv4/IPv6 monitors remain unchanged. Recommended
  bump: minor; baseline unknown. Frontend action required; see
  [handoff 2026-10-24-12](docs/frontend-handoffs/2026-10-24.md#2026-10-24-12-dhcp-interface-gateway-monitors).

- Explicitly authorized offline `netcontrol-state-convert` for empty retired
  `policy_rules` fields in saved journals/history and native ownership/adoption
  snapshots. Preview by default; locked/current-model/history validation,
  confirmation, durable private originals/staged replacements and manifest before
  per-file atomic publication. Refuses non-empty rules, corruption and active
  recovery; no implicit loader/API migration, reset or live networking change.
  Interrupted multi-file publication requires offline restoration of all originals.
  Recommended bump: minor for the new operator tool; baseline unknown. The
  underlying public source-policy removal remains a major contract change.

- Global persisted `ipv6_enabled` policy (default true on installation/factory
  configuration), using confirmed configuration transactions and
  `kernel.namespace.write`. Native enforcement sets/verifies all/default/
  per-interface Linux IPv6 disable controls, including loopback and future
  links; adds drift/runtime reporting and same-boot address/route recovery.
  Disabled configurations reject IPv6 references; service resolution/export
  becomes IPv4-only. CLI adds `ipv6 enable|disable`. Policy is reapplied on
  daemon startup, not before it; no bootloader/module/sysctl.d changes.
  Recommended bump: minor; baseline unknown. Frontend changes required; see
  [handoff 2026-10-24-09](docs/frontend-handoffs/2026-10-24.md#2026-10-24-09-global-ipv6-policy).

- Explicit `DELETE /api/v1/connections` (confirmed namespace-wide flush) and
  `DELETE /api/v1/connections/{id}` (original tuple/family/protocol/zone plus ID)
  require new `connections.delete`. Malformed/stale targets never become a flush;
  active transactions/upgrades block deletion. Native netfilter ACK validation,
  typed stale-target `404`, DELETE CORS and synthetic isolated-kernel regression;
  no configuration/rule changes, TCP RST or guaranteed new handshake. Simulator
  refuses destructive success. Recommended bump: minor; baseline unknown.
  See [handoff 2026-10-24-08](docs/frontend-handoffs/2026-10-24.md#2026-10-24-08-connection-state-deletion).

- Optional signed Ubuntu amd64 self-upgrade: version-only
  `POST /api/v1/system/upgrade` (`system.upgrade`), read-only latest-job polling,
  pinned operator GitHub repository/Ed25519 key, bounded authenticated HTTPS
  release downloads, independent systemd helper, configuration-write maintenance
  gate, verified previous-binary restoration and required boot recovery.
  Offline `netcontrol-package build-update` creates version-bound release assets;
  nothing is tagged/uploaded/published automatically. Conntrack prerequisites
  are retained; no state reset, arbitrary URLs, downgrade override or implied
  state rollback. Recommended bump: minor; release baseline unknown. Linux
  build/lint/unit/filesystem checks passed, but the full test gate has an existing
  metadata-fixture failure and real systemd/reboot/release acceptance is pending.
  See [handoff 2026-10-24-07](docs/frontend-handoffs/2026-10-24.md#2026-10-24-07-signed-ubuntu-self-upgrade).

- Read-only `GET /api/v1/statistics/connections` conntrack snapshots using
  `state.read`: original/reply NAT tuples, protocol state/status, zone/mark,
  nullable remaining timeout/ID and exact nullable per-direction packet/byte
  counters. Strict family/protocol/address/port/zone filters and bounded live
  paging; no per-rule attribution, writes/flush, history or silent accounting
  enablement. Simulator explicitly reports unmeasured data. Raw netfilter reads
  validate kernel origin and use bounded collection; existing nftables ownership
  checks remain. Recommended bump: minor; baseline unknown. Linux acceptance is
  unverified; see [handoff 2026-10-24-05](docs/frontend-handoffs/2026-10-24.md#2026-10-24-05-read-only-conntrack-connection-statistics).

- Authenticated `POST /api/v1/interfaces/{name}/dhcp/retry` runtime action using
  `interfaces.write`, without changing configuration/revisions or restarting
  other clients. Native retry joins the selected worker before fresh discovery,
  retaining a valid lease until replacement, expiry or rejection; `202` confirms
  worker startup, not lease acquisition. Conflicts block active transactions,
  down/unconfigured interfaces and native ownership/recovery mismatches.
  Recommended bump: minor; baseline unknown. Linux validation remains pending;
  see [handoff 2026-10-24-03](docs/frontend-handoffs/2026-10-24.md#2026-10-24-03-per-interface-dhcpv4-retry).

- Optional descriptive `metadata.display_name`/`metadata.description` on interfaces
  (including VLAN/WireGuard), peers, routes/policies, firewall/NAT records,
  DHCP/DNS settings and service/monitor/exporter records. Bounded Unicode text is
  persisted and authorized through existing transactions/revisions without
  changing identifiers. Native metadata-only edits avoid network mutation and
  worker restarts. Recommended bump: minor; baseline unknown. Frontend types,
  forms and draft preservation are required; see
  [handoff 2026-10-24-02](docs/frontend-handoffs/2026-10-24.md#2026-10-24-02-descriptive-object-metadata).

- Preview-first Ubuntu `hardening.sh` footprint profile for explicit printing,
  mDNS discovery and crash-reporting service/package removal. `--apply` is
  required; dependency removal outside the allowlist and package installations
  are refused, with no autoremove. Optional `--disable-apparmor` schedules a
  GRUB-based protection opt-out on a manual reboot; default preserves AppArmor.
  Includes private pre-change state records and mocked regression coverage.
  Recommended bump: minor for new operator functionality; baseline unknown.
  Live Ubuntu/APT/GRUB/reboot acceptance remains unverified. See
  [handoff 2026-10-24-01](docs/frontend-handoffs/2026-10-24.md#2026-10-24-01-optional-ubuntu-footprint-reduction).

- Explicit Ubuntu `reset.sh` for factory network configuration, with
  optional port/LAN-prefix selection and a reset-capable binary override. Private
  backup precedes a journaled local reset; credentials, keys and revision history
  are retained. Factory LAN is committed without waiting for WAN DHCP. No HTTP
  reset endpoint. Initial installation shares the same clean factory builder.
  See [handoff 2026-10-23-04](docs/frontend-handoffs/2026-10-23.md#2026-10-23-04-saved-configuration-upgrades-and-explicit-factory-reset).

- Fresh Ubuntu appliance provisioning: first/second naturally ordered physical
  Ethernet ports default to DHCPv4 WAN/LAN, with optional paired overrides and
  static LAN `192.168.0.1/24`. LAN allows all input/forwarding; unsolicited WAN
  input and other new forwarded traffic are denied, with loopback/stateful/DHCP
  input exceptions. WAN lease/default-route acquisition is bounded to 30 seconds
  before confirmation, with transaction rollback on failure. LAN-subnet WAN IPv4
  masquerade committed through the transaction engine, LAN-address management
  binding and automatic service start/boot enablement. `--appliance` enables
  host IPv4 forwarding after native policy reconciliation on every startup.
  Host/interface policy rules support optional managed `out_interface` matches;
  IPv4 masquerade accepts DHCP-client WANs without static address copies.
  Recommended bump: major for the changed installer/service deployment contract;
  baseline unknown, no release assigned. Linux build/packet-path acceptance is
  outstanding; no LAN DHCP/DNS server or IPv6 forwarding is provisioned. See
  [handoff 2026-10-23-03](docs/frontend-handoffs/2026-10-23.md#2026-10-23-03-automatic-ports-dhcp-wan-and-input-filtering).
- Optional persisted `firewall.input` default and managed-ingress policies,
  validated with existing host-rule limits and `firewall.write` authorization.
  Input filtering is installed atomically with forwarding/NAT in the owned
  nftables table; removing it explicitly removes that input protection.
- Automatic first-start inheritance of physical NICs for an unused native host
  journal, with `unassigned` roles, networkd per-NIC ownership handover,
  original snapshot/route recovery and explicit unsupported-host errors.
- In-process DHCPv4 clients with durable leases/update intents, dynamic routes,
  resolver publication and runtime lease/error inspection. A vendored Apache-2.0
  mozim correction propagates DHCP NAKs; the existing netlink stack is reused.
  Top-level `dhcp_clients` and `dns` configuration maps use `interfaces.write`,
  including shared repair authorization. No first-party test code added per
  user direction. Linux compilation and runtime acceptance remain outstanding.

### Changed

- Ubuntu fresh installation and full development upgrades now load/persist
  `nf_conntrack`, enable packet/byte accounting and checksum validation, and
  verify live settings before provisioning or replacing the daemon. Installer
  adds `kmod`; existing upgrade hosts need `kmod`/`procps`. Build-only and HTTP
  reads remain non-mutating. Existing flows can retain null counters; no flush,
  reset or arbitrary capacity/timeout tuning. Recommended bump: patch for
  missing appliance accounting prerequisites; baseline unknown. Linux reboot
  acceptance remains pending. See [handoff 2026-10-24-06](docs/frontend-handoffs/2026-10-24.md#2026-10-24-06-conntrack-installation-prerequisites).

- Frontend contract clarification: the interface overview must use live inventory
  for active addresses, show DHCP-assigned IPv4 even when configured static
  addresses are empty, and include loopback/unmanaged/unsupported links by
  default. Backend API/runtime behavior is unchanged; rendering remains pending
  in the separate frontend. Release impact: none for this backend documentation/
  regression change; recommend a frontend patch when implemented. See
  [handoff 2026-10-24-04](docs/frontend-handoffs/2026-10-24.md#2026-10-24-04-live-interface-addresses-and-loopback-visibility).

- Factory reset now prompts for confirmation with `sudo bash reset.sh`; `--yes`
  is optional for unattended use. Blank, declined/invalid input and EOF cancel
  before host checks or changes. Recommended bump: patch for CLI usability;
  baseline unknown, no release assigned.

- Native daemon startup and `upgrade.sh` now require saved configuration and do
  not initialize desired state from live NIC settings. Missing installed services
  are upgrade errors instead of implicit installations. Owned host interfaces are
  reconciled to the saved plan on startup drift; live snapshots remain rollback
  data only. Explicit first-install provisioning remains separate. Recommended
  bump: major for the changed startup/deployment contract; baseline unknown.

- Interface roles accept `unassigned` in addition to `wan`/`lan`. First native
  host startup now takes supported physical NIC IP/DHCP ownership instead of
  always starting empty. Target hosts require networkd/resolved; NetworkManager,
  dynamic global IPv6, bridged/bonded ports, custom policy rules and unsupported
  networkd options are rejected. Recommended bump: major for initial ownership,
  persisted configuration and frontend/deployment contract changes; no approved
  release baseline or release assigned. See the 2026-10-23 journal/handoff.

- Renamed the operator script from `in-place-upgrade.sh` to `upgrade.sh`; use
  `bash upgrade.sh [--build-only]`. Behavior and build-cache location are unchanged.
  Recommended bump: major for the breaking script entry-point rename; no approved
  release baseline.

### Fixed

- DHCP-managed interfaces now reconcile their enabled IPv4 static routes after
  lease acquisition, renewal and address replacement, restoring protocol-242
  routes lost by the kernel. Lease loss suspends those routes without changing
  saved settings; valid acquisition restores them after connected DHCP routes.
  Scoped ownership/conflict checks, readback, lease intents and rollback remain
  enforced. Normal configuration reconciliation also rereads routes after address
  changes instead of trusting a stale presence cache. Recommended bump: patch;
  baseline unknown. Frontend action required for lease-dependent status wording;
  see [handoff 2026-10-25-02](docs/frontend-handoffs/2026-10-25.md#2026-10-25-02-dhcp-dependent-static-route-lifecycle).

- Native startup/reboot ownership comparison now projects recorded configurations
  through the same strict typed operational representation as current candidates.
  Daemon-owned MQTT settings are excluded from native networking/service plans,
  avoiding false durable-ownership mismatches from irrelevant serialized fields
  and native mutations/restarts for MQTT-only edits. Network mismatch/unknown-field
  guards remain; no state reset, adoption bypass or migration. Recommended bump:
  patch; baseline unknown. No API/schema/frontend change.

- Gateway-monitor apply failures now preserve the underlying apply and rollback
  error chains in HTTP errors and durable transaction records. Native service
  configuration/opt-ins are validated before stopping workers or changing
  networking. Host monitoring requires host-service and gateway-probe opt-ins. Added
  [operator setup](docs/BUILD_AND_INSTALL.md#enabling-gateway-monitoring-on-an-installed-appliance).
  Recommended bump: patch; baseline unknown. Optional frontend troubleshooting
  guidance: [handoff 2026-10-24-13](docs/frontend-handoffs/2026-10-24.md#2026-10-24-13-gateway-monitor-prerequisites-and-apply-errors).

- Appliance install/full upgrade now automatically persist host-service and
  gateway-monitoring permissions in a managed systemd environment drop-in,
  preserving custom units/startup arguments. Daemon accepts strict boolean
  `NETCONTROL_ALLOW_HOST_SERVICES` and `NETCONTROL_GATEWAY_MONITORING` equivalents
  of its existing flags; direct-run defaults remain disabled. Setup/reload
  failures abort deployment; build-only remains mutation-free. Installer requires
  current artifacts exposing those settings. Recommended bump: patch for making
  appliance monitoring usable; baseline unknown. Optional deployment guidance:
  [handoff 2026-10-24-14](docs/frontend-handoffs/2026-10-24.md#2026-10-24-14-automatic-appliance-monitoring-permissions).

- CI metadata fixtures distinguish string-valued host records from the kernel
  `host` map, avoiding unsupported metadata injection without relaxing schemas.
  Empty native host startup checks its no-firewall guard before bootstrap,
  preserving verification-only startup and failed-first-transaction rollback.
  DHCP cleanup removes obsolete owned routes before deleting the leased address,
  avoiding stale route deletions after kernel address cleanup (`ESRCH`). Full
  workspace tests and all 17 privileged native/service regressions now pass
  locally. No API/schema/frontend change. Recommended bump: patch; baseline unknown.

- State checksum verification hashes the saved JSON payload before current-model
  decoding, instead of reserializing typed state. Model field ordering/defaults
  (including `ipv6_enabled`) no longer falsely report valid journals as corrupt.
  Writes hash/publish a single serialization; corruption, unknown fields and
  incompatible state still fail without reset, migration or checksum repair.
  Added field-order/default/tamper regressions. No HTTP/frontend contract change.
  Recommended bump: patch; baseline unknown.

- Native DHCP lease application installs direct/connected routes before routes
  through a gateway. Previously canonical route sorting put the default route
  first while the leased address used `NOPREFIXROUTE`, so a fresh lease could
  fail with an unreachable gateway and roll its address back despite a DHCP ACK.
  Added isolated Linux lease application/renewal/removal regression coverage;
  privileged execution now passes, including the cleanup correction above.
  No API/schema change. Recommended
  bump: patch; baseline unknown.

- Local factory reset reads saved desired configuration directly rather than
  calling observation-backed state retrieval, so pre-existing address drift no
  longer blocks reset preparation with a provisioning 503. Post-apply verification,
  rollback, identity/ownership checks and normal API behavior remain unchanged.
  Recommended bump: patch; baseline unknown.

- Factory reset moves the temporary networkd Wi-Fi recovery override into its
  private backup before native handover, so it no longer takes precedence over
  the managed-interface exclusion. Unrelated networkd configuration and normal
  startup checks remain unchanged. Recommended bump: patch; baseline unknown.

- Inherited host startup reasserts networkd ownership exclusions for still-managed
  physical NICs before retained-intent recovery, DHCP startup and resolver writes.
  Prevents resolved `LinkBusy` failures when networkd reclaimed a NIC after reboot
  or console recovery. Identity and conflicting-file checks remain enforced;
  lab/non-inherited configurations and released interfaces are not taken over.
  No state reset, address-drift bypass or API/schema change. Recommended bump:
  patch; aggregate Unreleased remains major. Linux compilation/runtime validation
  remains outstanding.

- Physical-NIC handover publishes non-secret networkd exclusion files as `0644`
  so the unprivileged networkd service can read them; matching prepared-receipt
  files receive the same mode on retry. Failures now report the observed
  administrative state and selected network file. Captured DHCP connected-subnet
  routes retain DHCP protocol 243 and expire with their lease instead of being
  misclassified as static routes. Recommended fix bump: patch; aggregate
  Unreleased remains major. Linux rebuild/runtime verification pending.

- Initial physical-NIC inheritance now accepts Linux's disabled rule-suppression
  sentinel on otherwise standard local/main/default policy rules. Previously it
  misclassified that default netlink metadata as custom routing and aborted
  startup. Active suppression, selectors and custom rules remain rejected; the
  startup error now identifies the offending rule. Recommended fix bump: patch;
  aggregate Unreleased remains major. Linux rebuild/runtime validation pending.

- Incremental deployment failures now print the failed phase/exit code, systemd
  process result and bounded service journal before binary recovery. Diagnostic
  failures do not block restoration. No health-check, state rollback or frontend
  contract change. Recommended fix bump: patch; aggregate Unreleased stays major.

- Fixed native inheritance compilation: imported the missing `bail!` macro,
  exposed route-key decoding only to sibling Linux modules, and compared DHCP
  preferred sources using netlink's IPv4 `RouteAddress` type. Vendored DHCP timer
  and raw-socket registration now use Tokio's `AsyncFd::register` with owned
  descriptors and explicit I/O-error conversion, removing deprecated constructor
  usage. Recommended fix bump: patch; aggregate Unreleased remains major.
  Linux build/runtime verification is still pending.

- Incremental upgrades discover the active service's direct executable from
  systemd rather than requiring `/usr/local/sbin/netcontrold`. Replacement and
  backup now use that installed path; wrappers/ambiguous commands are rejected
  with diagnostic output. Recommended fix bump: patch; no release assigned.

- Native direct IPv6 route creation/observation now uses Linux universe scope
  instead of expecting IPv4 link scope. Fixes apply/rollback failures and the
  privileged integration gate that blocked CI packaging. Unexpected route
  scopes remain rejected. Recommended fix bump: patch; aggregate Unreleased
  remains major, with no approved baseline.

- Documented an Ubuntu amd64 source-install command that installs stable Rust
  through rustup as well as native build dependencies, checks the checkout
  directory, and selects the GNU target explicitly. Documentation only;
  no runtime, signed-package or service-startup changes. Recommended bump: none.

### Added

- Incremental upgrader now installs a missing systemd unit/private directories
  and starts the built daemon, including when no binary exists or the service
  is inactive. Existing units are preserved, unmanaged daemons rejected, and
  failed deployment recovers the previous binary/running state where possible.
  Boot enablement remains operator-controlled. Recommended bump: minor;
  aggregate Unreleased remains major, with no approved baseline.

- Ubuntu amd64 incremental development upgrade script using a persistent Cargo
  cache and debug builds, with build-only mode, staged replacement of the active
  systemd daemon and best-effort previous-binary recovery. No Docker, Git fetch,
  automatic prerequisite installation or state rollback. Recommended bump: minor;
  aggregate Unreleased remains major, with no approved baseline.

- Ubuntu systemd service installed by the source bootstrap, with private state
  directories, native host-mode arguments, journald logging and explicit
  operator-controlled start/boot enablement. Differing existing unit files are
  not overwritten. Recommended feature bump: minor; no release assigned.

- Ubuntu amd64 `install.sh` source bootstrap: installs native build dependencies
  and stable Rust, fetches a selectable GitHub ref and installs the daemon.
  Does not configure networking, start services or change signed packaging.
  Recommended feature bump: minor; no release baseline assigned.

- Read-only `GET /api/v1/interfaces/discovered` and `show interfaces discovered`
  for interface inventory, independent of configured state/worker health.
  Ethernet configuration accepts existing host Ethernet/veth NICs; main routing
  table `254` is supported alongside reserved tables.

- Cisco-inspired configuration CLI over an optional in-process Rust SSH server,
  using existing API keys/permissions, private session candidates, complete-schema
  typed editing and the same confirmed-apply/rollback/revision engine as HTTP.
  Persistent Ed25519 host keys; no system sshd, shell, forwarding or file transfer.
  Recommended feature bump: minor; aggregate Unreleased remains major.

- Rust-only workspace with typed configuration, complete-package transactions,
  durable confirmation/rollback/recovery, committed revisions, a simulator,
  direct Linux networking, embedded onboarding, API keys and optional native TLS.
- In-process Rust DHCPv4 relay, slew-only NTP client, RFC5424 remote syslog,
  persistent host/managed traffic counters and history, NetFlow v5/IPFIX
  export, and ICMPv4/v6 gateway monitoring. Workers use sockets/kernel APIs,
  not supervised protocol daemons.
- Native `netcontrol-package` tooling for Ed25519-signed `.ncpkg` construction,
  verification, ownership-aware installation, durable rollback and interrupted
  install recovery; static musl x86-64/ARM64 package targets and OpenRC assets.
- Rust Linux/Windows CI checks, opt-in privileged Linux integration fixtures,
  and custom-package build jobs. Binary artifact upload requires explicit
  manual opt-in after distribution licensing review; the native backend links
  GPL-3.0-or-later `rustables`, and no project distribution license is assigned.
- `state.read` traffic-history GETs at `/api/v1/statistics/vnstat`,
  `/api/v1/statistics/vnstat/host`, and `/api/v1/statistics/vnstat/managed`,
  with decimal-string counters and explicit unavailable errors.

- Allow-all-origin CORS for bearer-authenticated `/api/v1/` in both authentication
  modes, with unauthenticated GET/POST preflights and browser-visible API errors
  and transaction Location headers. Account/key management remains same-origin;
  cross-origin cookie credentials are not enabled. Recommended feature bump:
  minor; aggregate Unreleased recommendation below remains unchanged.

- Persistent NTP, remote syslog, and traffic-accounting settings with scoped
  permissions, simulated/native status and shared repair APIs. Host-wide
  effects require explicit operator ownership and host-service opt-in.

- Native IPv4/IPv6 ICMP gateway monitors with explicit source/interface/table/
  next-hop checks, rolling loss/RTT/percentiles/consecutive RTT variation,
  configurable warmup/health holds, cached JSON statistics and service repair,
  scoped `gateway_monitors.write` permission, and operator opt-in.
  No dpinger dependency, automatic failover, or Prometheus endpoint.

- Per-interface DHCPv4 relay settings (`dhcp_relay.enabled` and `servers`),
  native relay lifecycle on Linux, operator CLI settings, runtime
  status/repair APIs, simulation, and transaction/revision persistence.
- Required `role` (`wan` or `lan`) on every managed interface, preserved through
  configuration reads, durable state, transaction/revision workflows, and Linux
  observation. Descriptive metadata only; no automatic network policy changes.
- `config.firewall.allow_all_icmp`: default-enabled IPv4 protocol 1 acceptance on
  every interface in the managed namespace, for input, output, and forwarding.
  Supports explicit disabling, existing firewall permissions, transaction
  confirmation/rollback, durable state, and revision restoration.
- Daily change memory and frontend handoff workflow in repository Copilot
  instructions.

### Changed

- CI now runs only on Ubuntu x86-64: removed Windows checks and ARM64 package
  jobs while retaining native integration, systemd/installer validation and
  gated x86-64 package artifacts. CI-only change; recommended bump: none.

- Ubuntu installer now requires `--run-id` and downloads checksum-verified
  prebuilt daemon/unit artifacts from successful manually dispatched GitHub
  Actions builds; source compilation and `--ref` are removed. GitHub Actions
  authentication and an opt-in uploaded artifact are required. Existing CI
  release/publication gates remain unchanged. Recommended bump: major for the
  installer CLI/deployment contract; no approved release baseline assigned.

- Native Linux networking now defaults to the daemon's host network namespace;
  an explicit namespace is optional for isolated labs. Alpine package arguments
  select native host mode; the bare daemon still defaults to the simulator.
  Host-NIC onboarding is explicit rather than automatic takeover. Recommended
  bump: major for native scope, deployment and physical-interface semantics;
  no release baseline or version is assigned.

- Replaced the Go implementation with Rust; there is no wrapper, dual runtime,
  compatibility endpoint or persisted-data importer. Incompatible/corrupt state
  is rejected without deletion or reset. Network state requires the checksummed
  `netcontrol-rust-state-v1` envelope; identity and scoped-auth JSON require
  `schema: 1`. Scoped credentials are an object containing `credentials`, not
  a bare array.
- Configuration JSON rejects unknown fields and explicit nulls for nonoptional
  fields; missing structural fields return 400, semantic errors 422. Transaction
  responses omit `kernel_before`/`kernel_after`. Observation failures return 503;
  service repair rejects networking drift with 409; startup reconciliation
  failures fail startup. Device session-limit conflicts now return 409.
- Native runtime states describe workers (`disabled`, `running`, `error`,
  `stopped`), not child processes; no PIDs are exposed. Flow capture filters
  support only empty/ip/ip6/tcp/udp/icmp/icmp6; fragments are excluded. NTP requests
  only bounded +/-500 ms slews and reports accepted sample/correction metrics,
  never synchronization merely because a worker is running.
- CLI options use conventional `--long-options`. Backend logging uses
  `<services-state-dir>/backend.log`; syslog TLS uses system trust.

- Daemon and Alpine package default to unencrypted HTTP on `0.0.0.0:8080` for
  direct browser onboarding without an SSH tunnel. Non-loopback HTTP is allowed;
  TLS remains optional with a certificate/key pair. Startup warns about plaintext
  credentials. This includes WAN-facing IPv4 interfaces unless externally
  restricted; authentication is unchanged. Recommended bump: major for the
  changed default management exposure.

- All service repair endpoints require `ntp.write`, `syslog.write`, and
  `vnstat.write` respectively when those services are enabled. Host-wide
  service effects require explicit operator ownership and host-service opt-in;
  no automatic takeover of existing clock/logging services is performed.

- Service repair checks permissions for every enabled managed service under the
  engine lock; softflowd-only credentials cannot repair enabled DHCP relays,
  and interface-only credentials cannot repair enabled softflowd instances.
  All repair endpoints also require `gateway_monitors.write` when any gateway
  monitor is enabled.
- Interface configurations and saved snapshots without an explicit valid role
  are rejected. No default role or older-format migration is provided.
- Repository development policy is explicitly greenfield: no backward
  compatibility requirements or compatibility-only migrations/fallbacks unless
  specifically requested. Keep the current backend/frontend contract coordinated.
- Omitted `allow_all_icmp` defaults to enabled in valid current configuration;
  explicit `false` retains rule/default-controlled behavior, and explicit null
  is rejected. This is not an old-state migration.

### Removed

- User-configurable source-policy routing: configuration `policy_rules`
  (including empty/null values), `/api/v1/policy-rules`, `policy.write`, and CLI
  policy-rule/show commands. Normal destination routes remain supported;
  gateway monitors derive internal host-source rules with deterministic priorities,
  rejecting conflicting tables for a shared source. Native apply/drift/rollback/
  restart and private reboot snapshots retain monitor routing. Probe FIB checks
  now request the actual policy-selected table. Recommended bump: major for the
  breaking API/configuration/permission/CLI contract; baseline unknown.
  No migration or state reset. Frontend action required; see
  [handoff 2026-10-24-10](docs/frontend-handoffs/2026-10-24.md#2026-10-24-10-remove-user-configurable-source-policy-routing).

- All Go sources/tests and module manifests, the old Alpine APK/abuild packaging,
  and external dnsmasq/chronyd/syslog-ng/vnstatd/softflowd supervision.
- External executable, child UID/GID and runtime-directory options,
  `--backend-log-file`, and `--syslog-ca-file`. No legacy aliases are provided.

### Fixed

- Standardized firewall access terminology as "API key" in current operator and
  frontend documentation and authentication errors. HTTP Bearer authentication
  and existing JSON/configuration field names are unchanged. Recommended bump:
  patch; aggregate Unreleased recommendation remains unchanged.

- Rust publication handles transient Windows file-sharing conflicts using
  bounded retries and supports extended-length paths. OpenRC package payloads
  retain LF line endings even when built from a CRLF checkout.
- Service-repair prechecks separate networking ownership/drift from worker
  health, so a failed worker can be restarted without bypassing network safety.
- Central flow validation rejects unsupported filters and v5 sampling above
  16383 with 422, including simulator submissions. Package ELF validation rejects
  shared dependencies without interpreters and invalid executable/load segments.

Release recommendation: **major**, for the Rust-only persisted-state, CLI,
service-runtime and packaging contracts as well as changed management exposure.
No release baseline is assigned; Cargo `0.0.0` is development metadata, not an
approved release. Privileged Linux and physical Alpine acceptance remain pending;
cross-compilation does not establish native correctness.
- Root-only live Linux CLI API-key creation via a protected local Unix socket:
  `netcontrold --create-api-key NAME`. Fresh devices prompt for an account
  username and hidden password, then atomically finish onboarding and save a
  full-permission key displayed once. Existing accounts/passwords are preserved;
  pending onboarding is completed. Normal HTTP/SSH authorization, revocation and
  the identity schema remain unchanged; no shared default password is added.
  Release impact: additive, Unreleased; next automatic calendar version.
  Optional frontend operator-help update:
  [handoff 2026-11-06-01](docs/frontend-handoffs/2026-11-06.md#2026-11-06-01-browser-free-local-api-key-setup).
