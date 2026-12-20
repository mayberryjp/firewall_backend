# Native service workers

`netcontrol-services` owns Rust threads and sockets, not child processes. Its
public API accepts complete operational configuration JSON and reuses the core
mDNS types and validation.
Unknown service fields, invalid values, unsupported modes, missing privileges,
conflicting ownership, and incompatible stored records are errors.

## Scope and lifecycle

Construct `Services` on the host-network thread with an absolute, private
`state_directory`. The constructor locks `services-v1.lock` and pins both the
original host namespace and, when configured, the namespace file handle. Each
worker explicitly enters its pinned network namespace; the caller is not moved.
Here "host" means the daemon's original namespace, not PID 1's namespace. With
native host mode, both host and managed workers use that same pinned namespace.
Workers skip `setns` when already there; no `CAP_SYS_ADMIN` is required solely
for same-namespace execution. Other-namespace entry and service-specific
capabilities remain necessary where applicable.
Host clock/logging/traffic collection requires `allow_host_services`; running
managed workers without an isolated namespace requires that same opt-in. ICMP
probing additionally requires `allow_gateway_monitoring`. Namespace switching
requires the applicable Linux namespace capability.

`apply` validates before stopping the current workers and restores the previous
service configuration on a failed start where possible. `repair` deliberately
restarts the requested service set. Workers have bounded socket I/O, cooperative
stops, ten-second stop notifications, and owned joins. They never invent PIDs.
Startup can take up to sixty seconds for bounded DNS/TLS connection attempts.
Each owned worker supervises repeated preparation/execution attempts. Startup
errors, runtime errors, unexpected exits and unwind panics retain an error and
retry after 1, 2, 4, 8, 16, then at most 30 seconds; an attempt lasting at least
60 seconds resets the delay. Stops interrupt backoff and prevent further retries.
Failed attempts release their resources before reopening them. Linux-native
operations are unavailable on other platforms.

Runtime status keeps `appliance_services`, `dhcp_relay`, `softflowd`, and
`gateway_monitors` collections. Rows use `state: disabled|running|error|stopped`,
with real `started_at` and `error` information where applicable. Gateway rows
use the existing `process_state`, `sample_status`, and health/statistics fields.
These are worker states, not external daemon states; there is no `pid` field.
`state: error` with `retrying: true` means the supervisor is alive and recovering,
not that the requested service was disabled. `restart_count` counts failed or
unexpectedly completed attempts since supervisor creation; `last_error` retains
the latest failure after recovery, with `last_error_at` (RFC 3339 UTC) recording
when it was observed, while the current `error` clears on readiness.
Configuration verification checks applied settings and owned active supervisors,
not connectivity, delivery, samples or service health. Runtime unavailability
does not block unrelated reads, apply, confirmation or rollback. Configuration
validation, explicit opt-ins, missing syslog activation, authorization, network
drift and durable transaction recovery safeguards remain enforced.

## Implemented services and boundaries

* **IPv4 UDP broadcast relay:** one supervised managed worker per enabled
  `udp_broadcast_relay.instances[]`, with an exclusive UDP listener, per-link
  multicast memberships and device-bound raw IPv4 egress. Relays broadcasts
  and the optional exact multicast group to selected links except ingress;
  offers original-source and two interface-source modes. Instance IDs mark
  DSCP to suppress echoes; ECN, TTL and UDP payload are preserved. CAP_NET_RAW
  and the normal host-service opt-in apply. No external process, automatic
  firewall/NAT rule, arbitrary-unicast proxy, IPv6 or CARP tracking. Failed
  bindings, missing DHCP addresses and link changes report errors and retry
  independently. Eight string counters report observed payload traffic/drops
  and send errors; kernel receive loss remains unmeasured. Raw IPv4 packets
  must fit the outgoing MTU; send errors retain their latest reason. See
  [contract and device setup](../../docs/UDP_BROADCAST_RELAY_SPEC.md).

* **mDNS/DNS-SD:** one managed singleton, disabled by default, with same-family
  reflection between 2..32 explicitly eligible, up managed Ethernet/VLAN LANs.
  Allow/deny selection never discovers unmanaged links or includes WAN. IPv4
  `224.0.0.251` and IPv6 `ff02::fb` use per-interface, device-bound UDP/5353
  sockets, packet-info/hop-limit admission, local-source egress and hop limit
  255. IPv4 disables `IP_MULTICAST_ALL`; IPv6 sockets are IPv6-only. Host mode
  needs `allow_host_services`; no external daemon, systemd socket activation,
  firewall accepts, forward permits, NAT or family translation is installed.
  Operators must allow local input UDP/5353 on participating links and service
  connectivity separately. Use one reflector per connected reflection domain.
  A namespace-scoped abstract socket locks cooperative ownership and procfs
  inspection rejects existing UDP/5353 receivers, including reusable sockets;
  operators resolve competing receivers themselves.
  A bounded Rust DNS codec decodes compression and reconstructs all sections.
  Supported RRs are A, NS, CNAME, PTR, HINFO, TXT, AAAA, SRV, DNAME and NSEC.
  Other types reject the complete datagram and increment
  `unsupported_record_drops`, never pass through unsafe opaque compression.
  Filtered service/subtype/provider discovery tracks only admitted instance and
  provider dependencies per ingress/family, rebuilds mixed packets, supports
  enumeration, and expires associations within 120 seconds. Filtering is
  unauthenticated discovery policy, not service authorization; provider
  addresses needed by allowed services are necessarily disclosed.
  Reflection clears QU, preserves record TTL/cache-flush/known answers and
  handles TTL-zero goodbyes. Outstanding queries bound direct-unicast admission;
  five-second legacy request mappings reconstruct the original ID/questions,
  clear cache-flush and cap answer TTL to ten seconds.
  Optional publishing probes configured identities before readiness, fails
  visibly on hostname conflict instead of renaming, announces/refreshes and
  responds to queries with known-answer suppression, QU/legacy handling and
  goodbye records. TC known-answer continuations collect for 450 ms.
  Address, opt-in Linux/CPU HINFO, `_workstation._tcp` (conventional port 9)
  and browse-domain records are real publications; SSH/SFTP and arbitrary
  services are not advertised. Explicit hostname or configured system hostname
  is used, never ambient hostname; the system display/reporting domain is
  irrelevant to mDNS publishing.
  Global IPv6 disable suppresses IPv6 transport and AAAA publication, preserving
  saved preferences. Cross-family flags only select published record types.
  Link/address snapshots are checked every second, not by netlink subscription.
  Address replacement prepares replacement sockets and reprobes publications;
  missing/down/replaced required links stop use of stale sockets rather than
  silently shrinking membership. The supervisor reports the failure and
  automatically reopens resources when the configured links become available.
  Readiness is not proof of network delivery.
  Runtime `appliance_services` includes the singleton `mdns` row. Its counters
  are decimal strings, reset at worker start. Linux `SO_RXQ_OVFL` accounts
  socket receive loss; unavailable accounting, descriptor replacement or
  truncated ancillary data makes `receive_drops: null`. Statistics are
  incomplete after known receive/queue/rate/oversize loss or unavailable
  accounting. Disabled/simulator samples do not claim measured completeness.
  Fixed limits are 9,000 input bytes, 512 questions/RRs, 8,192 transmission
  fingerprints plus a separate bounded ingress-loop guard, 8,192 aggregate
  dependency associations, 1,024 aggregate outstanding requesters, and per
  interface/family ingress/egress buckets of 200 packets/s with burst 400.
  Work is synchronous and batched (maximum 256 datagrams/2 MiB); pending
  publication continuations are also bounded to 2 MiB. Output uses at most
  1,232 bytes, reduced for actual interface MTU. RR-boundary splitting and TC
  query known-answer continuations are supported; a single RR or question
  section that cannot fit is dropped/counted rather than byte-truncated.
  A publisher probe RRset that cannot fit one egress datagram rejects startup
  explicitly, rather than claiming successful partial identity probing.
  Polling waits 10 ms and normal shutdown is tested below one second.
  See [synthetic configuration](../../examples/mdns.json). Isolated privileged
  veth/namespace tests cover actual IPv4/IPv6 source/port/hop/fanout, filtering,
  legacy replies, publishing, ownership, rollback/restart/repair and shutdown:
  `NETCONTROL_INTEGRATION=1 cargo test -p netcontrol-services --locked native_mdns -- --ignored`.
  VLAN-tag/nftables/MLD acceptance, 10,000-packet/s reference-host load,
  device/browser/Avahi interoperability and boot/appliance qualification remain
  separate, unverified acceptance gates. Do not infer them from these fixtures.

* **DHCPv4:** one exclusive UDP/67 socket with receive/send `IP_PKTINFO`,
  supported on explicitly managed up Ethernet, dummy or VLAN interfaces;
  per-interface giaddr, up to 64 upstreams per interface, no downstream relay chaining,
  Ethernet/DHCP header/options and request-hops validation, transaction ID plus client-MAC
  correlation, trusted upstream/source-port checks, and bounded transaction
  tracking (65,536 entries; 120 seconds). Configured client addresses must be
  on-link unicast, not subnet broadcast/network/relay addresses. Zero-source
  requests may carry an existing on-link `ciaddr`; the relay
  preserves it for upstream processing, transaction matching and ACK delivery.
  A nonzero IP source must still equal `ciaddr`; a zero `ciaddr` requires a zero
  source. Accepting `0.0.0.0` as the IP source does not bypass the on-link check
  for a nonzero `ciaddr` (see [RFC 1542 section 4.1](https://www.rfc-editor.org/rfc/rfc1542#section-4.1)).
  Broadcast replies and renewals use source/interface-controlled UDP; initial unicast replies use
  AF_PACKET with the client's Ethernet address and valid IPv4/UDP checksums.
  Requests require UDP/68, replies UDP/67. Requires privileged bind and raw
  packet permission. DHCPv6, chained relays, and option-82 insertion are absent.
  Server reply hops are ignored: RFC 2131 table 3 specifies zero for Offers,
  ACKs and NAKs, not an echo of the relay's incremented request hop count.
  Reply identity, upstream and giaddr checks still apply.
  Valid NAKs with zero ciaddr/yiaddr are broadcast regardless of the tracked
  request's ciaddr/broadcast flag; ACK/Offer matching stays strict. Transactions
  include the unique relay address as well as transaction ID/MAC, isolating VLANs.
  Individual upstream or client-send failures retain tracking and continue other
  packets/destinations. Classified asynchronous UDP transport errors are logged
  without restarting; broken sockets/receive/interface failures still recover.
  The native backend derives narrow client/server input permits from enabled
  relay settings in its atomic firewall transaction; this worker does not mutate
  firewall configuration. Core validation, native rules and the worker share
  the same lexicographically selected relay-address helper.
  `Services::dhcp_relay_log` exposes an always-on 2048-event in-memory ring for
  cursor-based polling; `statistics("/statistics/dhcp-relay", "")` returns
  decimal-string per-interface counters and shared-worker totals/status.
  Epoch/generation identify daemon and attempt resets. Logs survive worker
  retries/reconfiguration but not daemon restart; counters reset per preparation
  attempt. Reception, forwarding, rejections, send errors, pending entries and
  120-second tracking expiry are observations, not proof of leases or remote
  receipt. Pruning runs on idle loops too; expiry events retain tracked request
  identity. Events include validated ciaddr/yiaddr/giaddr, broadcast/hops and
  bounded diagnostic detail, without payloads, hostnames or arbitrary options.
  The packet ring remains RAM-only. Send warnings also enter normal Netcontrol
  tracing, rate-limited to one per interface/direction every 30 seconds per
  worker attempt; API events/counters are not throttled. No child processes.
  See the [API contract](../../FRONTEND_SPEC.md#dhcp-relay-diagnostics)
  for cursor gaps, filtering, nullability and counter semantics.
* **NTP:** host UDP poll client, one resolved endpoint per configured server,
  immediate startup polling, then 24-hour polling and three-second
  response deadlines. Validates
  server mode, v3/v4, leap, stratum, originate/receive/transmit timestamps,
  round-trip bounds and root distance, including NTP era rollover. Chooses the
  lowest-delay valid sample and immediately sets Linux `CLOCK_REALTIME` with
  `clock_settime`, applying the full correction forward or backward without
  an offset-size cap. The target includes estimated network delay and monotonic
  elapsed time since receipt, including time spent querying other servers.
  Only finite, representable kernel clock targets can be applied; failures are
  explicit. Large jumps affect wall-clock timestamps, expiry and schedules;
  rollback restores configuration, not time. Requires CAP_SYS_TIME
  and explicit operator ownership of clock discipline; no automatic takeover
  of another clock manager. Missing/invalid samples remain visibly unavailable
  with a row-local error while the worker keeps running and polling, even after
  three failed rounds. A valid sample clears the warning automatically.
  The 24-hour monotonic wait begins after each completed polling round, not at
  a fixed time of day. Manual **Force sync** uses
  `POST /api/v1/processes/restart` with `{"target":"ntp"}` and the existing
  `system.restart` permission: join only the NTP worker and start an immediate
  fresh poll, resetting its daily wait without changing saved configuration.
  Disabled NTP cannot be force-enabled this way. The restart response is not a
  synchronization acknowledgment; follow the fresh runtime sample/error.
  Scheduled and manual corrections both immediately step the whole host clock
  regardless of offset size; neither slews. Gateway measurements may restart
  when the clock jumps.
  This condition does not fail configuration observation or confirmation;
  startup, socket I/O and clock-adjustment failures are reported while the
  supervisor automatically retries resource preparation and polling.
  No NTP serving, NTS, drift
  estimator, server consensus/falseticker algorithm, or chrony command API.
* **Syslog:** RFC5424 output over UDP and RFC6587 octet-counted TCP/TLS.
  TLS verifies server identity/IP against system CA roots. The default-enabled
  `tls` Cargo feature uses rustls/ring and needs a C compiler when building its
  cryptographic dependency; builds without this feature reject TLS forwarding
  explicitly, never downgrade it. **Requires systemd/journald** with
  `ForwardToSyslog=yes` and a single inherited datagram descriptor named
  `netcontrol-syslog`, bound to `/run/systemd/journal/syslog`. Validates the
  activation PID/count/name, socket type/address and socket-path identity.
  Missing activation rejects enabled syslog before worker shutdown/apply.
  OpenRC/direct launches cannot enable native syslog; no direct-capture fallback.
  Ubuntu install/full source-upgrade scripts configure the socket/journald and
  stop/mask competing receivers, not journald's `/dev/log` input; see
  [host logging ownership](../../docs/BUILD_AND_INSTALL.md#host-logging-ownership).
  Journald captures host/kernel messages and daemon stdout/stderr. Netcontrol
  only receives forwarded datagrams; it never binds/unlinks `/dev/log`, opens
  `/dev/kmsg`, or tails `backend.log`, avoiding duplicate kernel/backend capture.
  Journald's forwarded message text is wrapped in bounded RFC5424 output with
  APP-NAME `journald`; this is not a journal cursor reader or metadata-preserving
  journal export. Before local storage or forwarding, exclude the native
  journald source tag `netcontrold`, optionally followed by a numeric `[PID]`.
  The packaged service and installer drop-in pin `SyslogIdentifier=netcontrold`.
  This is header-based source separation, not a message-body substring filter
  or authenticated identity check. System/kernel messages merely mentioning
  Netcontrol are retained. Daemon diagnostics remain in the direct Netcontrol
  stream and host journal; preexisting duplicate history expires normally, with
  no deletion or cursor reset. A local copy of each included record is
  synchronously appended to private rotating
  `logs/syslog` history (four segments, at most 2 MiB each). Valid activation
  plus host-services opt-in starts local capture regardless of the remote
  forwarding setting. `syslog.enabled` controls destination connections/sends
  only; disabled forwarding sends nothing and does not replay captured history
  after enable. `forwarding_enabled` in runtime/MQTT distinguishes that setting
  from the worker's running/error state.
  Messages are bounded to 65,000 bytes. Each remote destination reconnects
  independently with a 1..30-second capped exponential backoff; successful writes
  reset its delay. Connection/write failures retain a row-local warning while
  local capture and other destinations continue. A changed/first failure and
  subsequent successful reconnection emit daemon diagnostics; identical ongoing
  errors do not log on every retry. `destination_errors` lists
  current destination failures; `received_records` counts journald datagrams
  read, including excluded Netcontrol records and subsequent
  validation/local-write failures;
  `captured_records` counts records whose local append and `sync_data` succeeded,
  `forwarded_records` counts records written successfully to every destination,
  `forwarded_deliveries` counts successful per-destination writes, including
  partial fan-out, and `failed_deliveries` counts missed per-destination sends.
  Excluded records increment only `received_records`, not capture/delivery totals.
  These five numeric saturating u64 counters initialize/reset to zero on every
  execution attempt, including automatic recovery; counts observed before a
  processing error remain visible until the next attempt. Successful sends do
  not prove receipt. HTTP status/runtime exposes the numeric counters; MQTT
  service sensors export lossless decimal strings with records/deliveries units.
  Missed deliveries are not queued or replayed. Socket-path/local I/O failure
  invokes shared worker recovery. Systemd owns socket lifetime; worker repair/rollback
  reuses the inherited receiver and never unlinks it. During worker stop/restart,
  the bounded socket queue may retain messages until capture resumes or overflow;
  daemon stop/restart closes the managed socket and its queue. Journald capture,
  rate limits and forwarding settings determine coverage. No complete delivery,
  acknowledgment or durable forwarding queue/replay is claimed. Local retained
  history is distinct from a forwarding queue. `GET /api/v1/logs/syslog`
  requires `logs.read`, pages this history and reports capture availability.
  History/cursor identity persists across service and daemon restart, with
  explicit retention gaps. Missing activation can yield readable older history
  with capture unavailable; missing host opt-in yields 503 for this API.
  Incompatible/corrupt retained history fails explicitly without deletion/reset.
  Failed/partial storage writes make this sink unavailable until restart and
  operator repair where necessary. See
  [storage and API contract](../../FRONTEND_SPEC.md#persistent-log-viewing-apis).
* **Traffic counters:** one host-namespace Rust worker samples all `/proc/thread-self/net/dev`
  interfaces, including loopback, every five seconds. Captures byte/packet
  baselines, accumulates observed deltas, and records boot/namespace/interface/reset
  boundaries. The first observation is a baseline, not invented earlier
  traffic. A reset adds the new counter value rather than subtracting/wrapping.
  Removed interfaces remain in history. The latest 10,000 per-interface sample
  records are retained; cumulative totals and current local day/month buckets
  are independent of history pruning. The single `traffic-host-v2.json` uses
  `netcontrol-services/counters/v2`. Prior host/managed v1 files are retained;
  if a host v1 file exists without v2, explicit operator archival is required
  before starting a new accounting baseline. No conversion/reset is performed.
  Snapshots use exclusive `.pending`
  creation, fsync, atomic rename and directory fsync; an unresolved `.pending`
  file causes an explicit error and requires operator review. Invalid/incompatible
  records are never deleted, reset, migrated, or interpreted as Go/vnStat data.
  Keep the live database in shared memory for five-second API/runtime freshness.
  Save the initial sample, then checkpoint at least 60 seconds apart, plus an
  immediate checkpoint when the daily report-attempt date changes and a final
  clean-shutdown save. Save failures are explicit, including at shutdown.
  Abrupt termination can lose recent uncheckpointed observations (normally
  roughly a minute, subject to sampling, scheduling and storage delays).
  Preserve every historical interface total; no automatic deletion is added.
  `vnstat.collector` defaults to null (collection only). A configured literal
  unicast UDP IP:port enables reporting at the first sample during local 23:59.
  One datagram per present interface contains `hostname.domain|ONELINE\n`; ONELINE
  matches the 15-field version-1 human-readable `vnstat --oneline` layout.
  Byte quantities use B/KiB/MiB/GiB/etc.; rates use bit/s and decimal prefixes.
  The name uses committed `system.hostname` and `system.domain`; an empty
  domain sends hostname only. An unmanaged hostname uses the kernel hostname,
  taking its first label when appending the configured domain. No DNS/NIS
  domain discovery or hardcoded appliance name is used. The engine publishes
  committed identity at startup and on ticks through a shared lock; the worker
  snapshots it once per report, without restarting collection or resetting
  persisted counts/report dates. Unconfirmed/rolled-back identity edits do not
  reach reports. The effective name must fit 253 characters; errors remain
  explicit reporting warnings while collection continues. No subprocess,
  `vnstatd`, netcat, cron job or vnStat database is involved.
  Reporting uses nonblocking UDP, with no acknowledgment/backfill/durable queue.
  A successful send means local acceptance only. Per-interface failures do not
  stop other reports or collection; setup failures retry on the next sample
  within the reporting minute. The persisted report date suppresses another
  completed daily attempt across normal restart; send-before-persist crashes
  can duplicate datagrams. After a backward clock correction, a future-dated
  marker does not block the different corrected day's 23:59 attempt. Re-entering
  a prior date after another correction can repeat an export; unchanged-date
  polling/restart does not. Historical timestamps/totals are not rewritten.
  Collector deduplication should use hostname/interface/date.
  Missing the whole minute misses that day's export. There is no invented-zero
  fallback on unavailable data; observed zero usage is valid. Removed interfaces
  are not exported. Unsafe report delimiters in interface names skip only their
  export with an explicit error, not accounting of other interfaces.
  The last minute after sampling is omitted from the export; accounting continues.
  Initial samples are baselines, so initial/partially observed periods are not
  full historical totals. Deltas crossing a date/reset boundary belong to the
  observation's period. Average rates use nominal calendar elapsed seconds;
  polling, DST, outages and reset boundaries are approximate by design. Uses
  host local time; restart the daemon after timezone changes to refresh libc's
  timezone cache. This is output-format compatibility, not vnStat DB compatibility.
* **NetFlow:** AF_PACKET Ethernet/VLAN capture and NetFlow v5/IPFIX v10 UDP export,
  bounded flow capacity, configurable deterministic sampling (`sampling_rate`
  1..1,000,000; v5 maximum 16,383; 1 is unsampled; disabled entries also validate),
  idle/protocol/flag/maxlife/export
  timeouts, and best-effort shutdown flushing. Excludes its collector traffic to avoid
  export feedback. Capture uses nonblocking batches of up to 64 packets per
  `recvmmsg`, with at most 256 packets between maintenance checks. A readiness
  poll waits up to 10 ms only when no capture is ready; queued traffic is drained
  without the former unconditional 10 ms sleep. Each exporter requests a 4 MiB
  socket receive buffer with `SO_RCVBUFFORCE` (not capped by `net.core.rmem_max`;
  falls back to the capped `SO_RCVBUF` with a warning if CAP_NET_ADMIN is
  missing), reads back the granted size (the kernel doubles it, so 8 MiB when
  fully granted), publishes it as `capture_buffer_bytes`, and uses at most 64
  times `snaplen`
  bytes of userspace packet storage. Flow accounting uses ordered key, LRU and
  deadline trees, releasing nodes as flows leave instead of retaining peak
  hash-bucket capacity; the configured `max_flows` limit is unchanged.
  Timeout classes are resolved once at startup, with one monotonic timestamp
  per packet update and per expiry check. Each maintenance iteration expires
  at most 64 flows; a due backlog continues without waiting another `expint`.
  Capacity/counter-rollover exports are coalesced at the end of each receive
  batch, with at most 64 pending records, rather than sending each early-expired
  flow separately. No host sysctl is changed. Capture and
  UDP sends are nonblocking with a two-second normal batch deadline. Shutdown
  drains batches of at most 64 flows within a two-second total deadline, logging
  incomplete flush/send failure rather than guaranteeing every flow exports.
  Export still shares a worker with capture; CPU overload or export work can
  still cause loss. AF_PACKET capture drops do not stop the worker or export.
  Runtime reports cumulative `dropped_packets` as an exact decimal string and
  `statistics_complete: false` after any observed drop; flow totals may undercount
  traffic. Both reset on worker restart (initially `"0"` and `true`); loss remains
  recorded across later loss-free polls and shutdown. Counters cover socket drops
  before application sampling/parsing/filtering and are read at the configured export-scan
  interval. Capture/statistics socket errors and non-transient export errors remain
  fatal; collector/route send errors (`ECONNREFUSED`, `ENETUNREACH`, `EAGAIN`,
  `ENOBUFS` and similar) keep the worker, flow table and capture socket, retain
  unsent records in a bounded 65,536-record backlog, re-send templates and are
  reported as `export_errors`, `last_export_error`/`last_export_error_at`,
  `export_backlog_flows` and `export_dropped_flows`. `captured_packets`,
  `accounted_packets` and `collector_excluded_packets` (exact strings) count
  frames read, packets added to flows and collector-bound UDP skipped, so they
  reconcile with excluded/filtered/malformed counts and the interface counters.
  Running does not verify collector delivery or loss-free capture.
  Per-instance export totals count successful UDP datagrams/payload bytes,
  flow records and the sampled observed packet/layer-3 byte totals they represent.
  `export_errors` counts failed encode/send batches. Publish partial
  successes and shutdown exports, reset on each execution attempt, and retain
  observations on failure/stop. New counters are exact decimal strings;
  `exported_flows` retains its numeric type. See the
  [counter contract](../../docs/NETFLOW_IPFIX_SPEC.md#5-runtime-and-status-api).
  V5 represents IPv4; IPFIX represents IPv4 and IPv6,
  with template IDs 256/257 sent separately at startup and periodically, 64-bit counters,
  protocol/ports/flags/TOS/timestamps, and sampling interval/algorithm elements.
  IPFIX sequence counts data records, and
  IPFIX timestamps are epoch milliseconds. Unsupported families, non-first fragments,
  and IPv6 jumbograms are excluded/flagged in status rather than misparsed; first
  fragments are exported with their own length. Capture requires an
  Ethernet-framed interface (WireGuard/tunnel/PPP devices are rejected) and
  `snaplen` of at least 128.
  V1/v9 are rejected. V5 uses a 24-byte header, 48-byte records and TCP flags
  at record offset 37. Byte fitting uses `max_message_size` (default 1200,
  range 132..65,507 UDP payload bytes) and the connected route PMTU less IP/UDP
  headers, with a logged 512-byte total-packet fallback for unknown MTU.
  Linux disables fragmentation. `EMSGSIZE` reduces the budget and re-batches
  unsent records without replaying successes, within the two-second deadline;
  unfit records/templates and other non-transient failures are explicit errors.
  IPFIX sends two separate 132-byte initial template messages, then one every
  60 seconds or 20 successful data messages, including idle refreshes.
  Ordinary data messages contain no templates. Template sends count UDP totals
  but not flows/sequence. V5's sampling header is zero at rate 1,
  otherwise packet-interval mode and the rate. IPFIX advertises the configured
  interval/algorithm 1. Every Nth received frame is selected before parsing or
  filtering, with phase preserved across batches and reset on worker execution.
  Raw counts are not multiplied; any collector scaling is an estimate.
  Next-hop/interface-index fields remain zero where not measured. `capture_filter`
  accepts exactly empty, `ip`, `ip6`, `tcp`, `udp`, `icmp`, or `icmp6`; other
  expressions are rejected, not silently ignored. Filters run natively after
  bounded protocol parsing; they are not arbitrary BPF programs. No BPF compiler, softflowd control
  socket, or external exporter is used. General idle defaults to 60 seconds,
  maximum life 3,600 seconds, scan/export interval one second; protocol-specific
  idle values fall back to general. Explicit protocol idle/maxlife zero disables
  that timeout; explicit `expint: 0` scans each bounded capture poll.
  For an isolated accounting microbenchmark (not a NIC throughput test), run
  `cargo test -p netcontrol-services --release --locked flow_accounting_throughput
  -- --ignored --nocapture`; it exercises repeated flows and capacity churn,
  verifies packet conservation, and prints elapsed time for one million updates.
* **Gateway monitoring:** native raw ICMPv4/v6, bound source and interface,
  with explicit routing table 254 (main) or 10000–19999;
  the native backend derives internal host-source rules before starting workers.
  Enabled monitors sharing a source must share a table. The service layer
  validates explicit routes without requiring a public policy-rule collection;
  callers remain responsible for operational routing. Route lookups request
  the actual policy-selected table as well as the matching FIB route, with
  effective rtnetlink table/interface/next-hop validation before each probe,
  nonce/id/sequence checks, rolling loss/RTT/stddev/percentiles/consecutive RTT
  variation, warmup, and failure/recovery holds. Missing/late/duplicate replies
  are not successes. No configured-route mutation or automatic failover.
  Kernel socket filters isolate each identifier/nonce before queueing.
  Kernel receive timestamps exclude worker scheduling, route-check and log-write
  delays from RTT/deadline decisions; finalization follows a bounded receive
  drain. Local receive drops/backlog, invalid metadata and receive-clock steps
  fail explicitly as unavailable/Unknown and enter normal supervised retry,
  restarting warmup instead of inventing remote loss. Timing/health settings
  and genuine unanswered/late-probe reporting are unchanged.
  `mode: "explicit"` is the default. DHCPv4 mode omits pinned source/gateway/table;
  this manager reports waiting/Unknown until the native lease coordinator supplies
  a binding. The coordinator uses public `GatewayProbe` to reuse the same ICMP
  engine and shutdown/snapshot lifecycle without restarting unrelated services.
  DHCP FIB checks include the bound output interface and private per-probe socket
  mark, matching native private rules without collisions between same-WAN monitors.
  Runtime rows expose mode/interface, nullable resolved
  source/gateway/table and waiting/error reason; no lease is copied into settings.

DNS is resolved natively through `/etc/hosts` and bounded UDP A/AAAA requests to
at most two `/etc/resolv.conf` nameservers. It deliberately rejects truncated or
unsuccessful replies and has no TCP-DNS/search-domain/resolver-daemon fallback.
Only the first resolved endpoint is connected; failed endpoints are errors,
not silently substituted configurations.

## Statistics

`statistics(path, query)` accepts no query parameters:

* `/api/v1/statistics/gateways[/<name>]`: existing gateway sample/monitor shape.
* `/api/v1/statistics/vnstat`: returns a single flat
  `{ "schema": "netcontrol-services/counters/v2", "scope": "host", "interfaces": { ... }, "history": [ ... ], ... }`.
  There is no scopes wrapper or native-scope decoration. `/host` and `/managed`
  suffixes are removed. Interface records include raw/cumulative/calendar counters
  and reset identity; history contains timestamp/interface/delta/reset. All byte/packet
  counter values are decimal strings, never precision-losing JavaScript numbers.

The `/api/v1` prefix may be omitted for the native adapter's internal dispatch.
The query string must be exactly empty: any nonempty string, including
`scope=host`, `limit=1`, unknown keys, and whitespace, is rejected. Only the base
path and exact `/host` or `/managed` suffix are valid; trailing slashes, extra
segments, and unknown scopes are errors. The HTTP/core adapter maps these
paths/scopes before dispatch; disabled/unready/failed collectors are unavailable
errors, not measured empty databases. Both canonical and internal path forms
are covered by exact-body tests.
Interface/protocol kernel statistics belong to the native network adapter, not
this crate. Syslog forward counts indicate writes, not confirmed remote receipt.
NTP offset/delay metrics describe accepted samples, not a synchronization promise.

### JSON field reference

All timestamps below are RFC3339 UTC strings. Optional properties are omitted
until observed; gateway metrics/time properties instead use explicit `null`.
Service status does not contain authentication/identity records. API
authentication and permissions must be enforced by the caller; operator opt-ins
are not substitutes for user authorization.

Common enabled appliance row:

```json
{
  "name": "ntp",
  "scope": "host",
  "state": "running",
  "started_at": "2026-10-19T05:00:00Z",
  "sample_status": "available",
  "server": "time.example.test",
  "offset_ms": 0.125,
  "delay_ms": 1.5,
  "requested_step_ms": 0.125,
  "discipline": "step",
  "collected_at": "2026-10-19T05:00:01Z"
}
```

* NTP `sample_status`: `warming_up|available|unavailable`; `server` string;
  `offset_ms` signed number, `delay_ms` nonnegative number; optional `error`
  string. `requested_step_ms` is the full signed measured correction in
  milliseconds, published only after Linux accepts the immediate clock step.
  `discipline` is `step`; `requested_slew_ms` and `uncorrected_offset_ms` are removed.
  `offset_ms` is the pre-step measurement, not residual error after correction.
  A running worker/available sample does not prove ongoing synchronization or
  the configured server's accuracy. A previous successful sample remains labeled with its original
  `collected_at` when a later polling round fails; `sample_status: unavailable`
  and `error` indicate staleness, not a current successful correction.
* Syslog adds `source: "journald"` and
  `host_source: "/run/systemd/journal/syslog"`; the former `backend_source` and
  `kernel_source` fields are removed. `forwarded_records` is a nonnegative
  integer, reset per worker start. It counts complete
  records written to every configured destination, not acknowledgments.
* The single `vnstat` row has `scope:"host"` and adds
  `schema: "netcontrol-services/counters/v2"`, `database_directory` path,
  `collected_at`, an `interfaces` map described below, nullable `collector`,
  `last_report_date` and `last_report_error`, and decimal-string `sent_datagrams`
  and `failed_datagrams`. Reporting warnings never impose a configuration lock.
* DHCP row: `interface`, `name: "dhcp-relay"`, `scope: "managed"`, `state`,
  `started_at`, optional `error`. All enabled relay interfaces share the
  exclusive socket worker; a worker error affects every enabled relay row.
  Disabled rows contain only `interface` and `state: "disabled"`.
* Exporter row: `name` instance identity, `scope: "managed"`, `state`,
  `started_at`, `export_version: 5|10`, `address_family: "ipv4"|"dual"`,
  `fragments: "non_first_excluded"`, `capture_filter`, `sampling_rate` integer,
  `sampling_metadata: true`, configured `max_message_size` and current
  `message_size_limit` in UDP payload bytes; after collection, nonnegative integer
  `active_flows`, `exported_flows`, `excluded_packets`, `filtered_packets`,
  `malformed_packets`; optional `error`. Export counters initialize at worker
  entry: numeric `exported_flows` and decimal-string `exported_packets`,
  `exported_bytes`, `exported_flow_packets`, `exported_flow_bytes`, `export_errors`.
* Disabled appliance rows have only `name`, `scope`, `state`; disabled exporter
  rows only `name`, `state`. Enabled-but-stopped rows have the same identity
  properties with `state: "stopped"`.

Gateway row:

```json
{
  "name": "uplink",
  "process_state": "running",
  "sample_status": "warming_up",
  "health": "unknown",
  "started_at": "2026-10-19T05:00:00Z",
  "collected_at": "2026-10-19T05:00:00Z",
  "health_changed_at": null,
  "last_success_at": null,
  "sent": 1,
  "received": 0,
  "lost": 0,
  "pending": 1,
  "variation_pairs": 0,
  "loss_percent": null,
  "rtt_min_ms": null,
  "rtt_max_ms": null,
  "rtt_avg_ms": null,
  "rtt_stddev_ms": null,
  "rtt_p50_ms": null,
  "rtt_p95_ms": null,
  "rtt_variation_ms": null
}
```

`process_state` uses worker states; `sample_status` is
`disabled|stopped|warming_up|available|unavailable`; `health` is
`unknown|up|degraded|down`. Probe counts are integers; loss is a nullable number
in percent; all RTT fields are nullable numbers in milliseconds. Worker errors
force `sample_status: unavailable`, `health: unknown`, and add `error`.

Gateway collection response: `{ "sample": SAMPLE, "gateways": [ROW] }`.
Individual response: `{ "sample": SAMPLE, "monitor": ROW }`.
`SAMPLE` has `scope: "managed"`, `started_at: null`, current `collected_at`,
and `status: "available"|"partial"`; it is partial unless every requested
monitor is available or disabled.

Native traffic HTTP response example (synthetic, `/api/v1/statistics/vnstat`):

```json
{
  "schema": "netcontrol-services/counters/v2",
  "scope": "host",
  "interfaces": {
    "lan0": {
      "ifindex": 3,
      "boot_id": "synthetic-boot-id",
      "namespace_id": "4:4026533000",
      "last": {"rx_bytes":"120","tx_bytes":"100","rx_packets":"2","tx_packets":"1"},
      "total": {"rx_bytes":"20","tx_bytes":"0","rx_packets":"1","tx_packets":"0"},
      "day": {"date":"2026-10-28","counts":{"rx_bytes":"20","tx_bytes":"0","rx_packets":"1","tx_packets":"0"}},
      "month": {"date":"2026-10","counts":{"rx_bytes":"20","tx_bytes":"0","rx_packets":"1","tx_packets":"0"}},
      "resets": 0,
      "last_seen": "2026-10-28T05:00:00Z",
      "present": true
    }
  },
  "history": [{"collected_at":"2026-10-28T05:00:00Z","interface":"lan0","delta":{"rx_bytes":"20","tx_bytes":"0","rx_packets":"1","tx_packets":"0"},"reset":false}],
  "last_report_date": null,
  "last_report_error": null,
  "sent_datagrams": "0",
  "failed_datagrams": "0"
}
```

All three byte/packet counter groups (`last`, `total`, history `delta`) and
both calendar `counts` objects use decimal strings. Datagram counters do too.
The host-wide response is identical through the native adapter, with no additional
namespace wrapper. Runtime report fields can be absent until the first sample.
The simulator truthfully returns an unavailable error instead of this measured
native database. The HTTP/core layer requires `state.read`; it returns 400 for
nonempty queries, 404 for invalid scopes/path suffixes, and 503 for disabled,
unready, or failed collectors. No write route or query-based scope selector exists.

Persisted traffic records use **JSON unsigned integer numbers** for the four
counter fields; only public runtime/statistics output converts these to decimal
strings. `ifindex`, `resets`, and probe/record counts remain JSON integers.
File format and public encoding are intentionally distinct. `scope` is exactly
`host|managed`; additional/unknown persisted fields and incompatible schemas
are rejected. Disabled/unready/failed traffic workers produce errors instead of
returning fabricated zero histories. Pending frontend action: replace child
process/PID displays with worker states; optionally expose the new traffic
history route, counter encoding, and reset markers. This is an unreleased
breaking-contract change; recommended release bump is **major**, with no
approved baseline or release assigned.

## Validation

Portable tests: `cargo test -p netcontrol-services`.

On Windows, all 33 portable protocol/lifecycle/persistence tests passed, as did
`cargo clippy -p netcontrol-services --all-targets -- -D warnings`. Linux musl source and ignored-test compilation passed with the default TLS
feature using
`cargo check -p netcontrol-services --target x86_64-unknown-linux-musl --tests`.
The matching strict all-target Clippy check and
`cargo test -p netcontrol-services --target x86_64-unknown-linux-musl --no-run`
also passed, including the rustls/ring provider and linked Linux test executable.
These are cross-compilation/link checks, **not Linux execution**. No-default-
feature source/strict-Clippy/link checks also passed.

Linux privileged checks:
`NETCONTROL_INTEGRATION=1 cargo test -p netcontrol-services -- --ignored`.
These explicitly require namespace/raw-socket privileges and run on isolated
network-namespace threads. They exercise actual IPv4/IPv6 echo sockets,
AF_PACKET/v5/IPFIX UDP export including IPv6, counter persistence/joins, and an NTP UDP fixture
without changing the host clock. They do not establish full production
interoperability, TLS PKI end-to-end behavior, real DHCP client topology,
privileged clock mutation, or whole-host log ownership safety on a target
appliance; those require dedicated Linux deployment checks.

The paired IPv6 path-test fixture assigns synthetic addresses with per-address
`IFA_F_NODAD`, so immediate socket binds cannot race tentative address state.
It explicitly enables namespace-wide DAD while disabling interface DAD to cover
the case where the namespace-wide policy overrides the interface setting.
All settings are confined to its fresh network namespace; production IPv6
settings and host interfaces are unchanged.
