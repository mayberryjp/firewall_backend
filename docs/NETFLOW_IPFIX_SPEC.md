# NetFlow / IPFIX Export - Implementation Specification

Audience: the frontend developer (and collector operators). Status: **implemented**
in the native Linux backend, **Unreleased**, no release baseline. This document
describes the code as it behaves today; `FRONTEND_SPEC.md` section 6.9 stays the
canonical UI contract and links here for detail. Where the two differ, report it
rather than guessing.

The configuration key is still called `softflowd` for historical reasons, but there
is **no softflowd program**. Capture and export run in-process in Rust
(`netcontrol-services`, `flow.rs`). Nothing external is started, controlled or
parsed.

Collector developers: see the [IPFIX receiver requirements](IPFIX_RECEIVER_SPEC.md)
for the required decoder schema, session/template handling, aggregation semantics
and receiver acceptance checklist.

## IPFIX support at a glance

This is an **IPFIX exporter**, not an IPFIX collector. Select
`export_version: 10`. The following describes implemented behavior, not every
transport or feature permitted by the IPFIX standards.

| Capability | Implemented behavior |
| --- | --- |
| IPv4 traffic records | Yes; template 256 |
| IPv6 traffic records | Yes; template 257, when `ipv6_enabled: true` |
| Export over IPv4 | Yes; UDP to a numeric IPv4 collector |
| Export over IPv6 | Yes; UDP to a numeric IPv6 collector, when IPv6 is enabled |
| UDP export transport | **Yes; the only export transport** |
| TCP export transport | **No** |
| SCTP export transport | **No** |
| TLS / DTLS, export encryption or collector authentication | **No** |
| Receiving/storing IPFIX from other exporters | **No** |

**Sampling is configurable for all versions.** Required `sampling_rate` accepts
1..1,000,000, except v5 is limited to 16,383; disabled entries use the same
validation. `1` is unsampled; N selects every Nth received frame. IPFIX
advertise the configured interval and algorithm 1, v5 advertises the interval
in its header. Only v5 and IPFIX v10 are accepted. Raw counters are never scaled;
collector full-traffic estimates must account for sampling. Even unsampled
capture does not guarantee complete capture or delivery.

**Traffic family and export transport family are independent.** For example,
IPv4 and IPv6 flow records can both travel over UDP/IPv4 to
`198.51.100.50:4739`, or over UDP/IPv6 to `[2001:db8::50]:4739`.
The collector address selects the outer IP family; it does not select which
traffic is captured. Runtime `address_family: "dual"` describes capture/export
record capability, not the collector socket family.

Port **4739 is an example**, not an implicit default: the configuration must
provide a nonzero destination port. The exporter binds a wildcard local address
and an ephemeral UDP source port (`0.0.0.0:0` or `[::]:0`), then connects that
UDP socket to the collector. UDP `connect` performs no collector handshake.
The kernel chooses the export route and source IP; `interface` selects the
capture interface, not a forced export egress interface. There is no
configurable export source IP/port, transport selector or collector DNS lookup.

**Captured transport protocols are a separate question.** TCP and UDP traffic
have source/destination ports decoded. ICMP/ICMPv6 use the type/code encoding
described below. Other IP protocols, including SCTP (protocol 132), can contribute
flow records with their protocol number, but both ports remain zero: there is
no SCTP header, association or stream decoding. `capture_filter: "udp"` filters
the observed traffic; it does not configure the export transport.

Export is best-effort and unencrypted. Successful local UDP sends do not prove
collector receipt. Use a trusted network or an operator-managed secure tunnel
when confidentiality is required; neither is provided by this exporter.

## 1. What it does

One **exporter instance** captures packets on one interface, groups them into
unidirectional flows, and sends expired flows as NetFlow v5 or IPFIX v10 records
over UDP to one collector. Up to 16 instances can be configured (including disabled
ones). Each enabled instance is one worker thread with its own packet socket.

```mermaid
flowchart LR
  A[Interface frames<br/>AF_PACKET, both directions] --> B[Select every Nth frame<br/>1 = unsampled]
  B --> C[Parse Ethernet/VLAN/IPv4/IPv6]
  C --> D[Capture filter]
  D --> E[Flow table<br/>max_flows]
  E -->|idle / max life / capacity / shutdown| F[Export packets<br/>UDP to collector]
```

## 2. Configuration

Path: `config.softflowd[]` inside the complete configuration of
`POST /api/v1/transactions`. Changes need `transactions.write` **and**
`softflowd.write`. Reads of the configured and observed value need `state.read`.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `name` | string | yes | `^[A-Za-z0-9_-]{1,32}$`, unique among instances |
| `enabled` | boolean | yes | Disabled entries are saved and fully validated but run nothing |
| `interface` | string | yes | Valid interface name; a managed interface or an operator-adopted parent. The server preflight is authoritative |
| `collector` | string | yes | Canonical numeric `IP:port`, nonzero port, IPv6 bracketed (`[2001:db8::1]:4739`); unicast or loopback; no DNS name, zone or mapped IPv6 |
| `export_version` | integer | yes | `5` or `10`; **10 is IPFIX**. Versions 1 and 9 are rejected, including disabled entries |
| `sampling_rate` | integer | yes | 1..1,000,000; v5 maximum 16,383. `1` = unsampled. Limits also apply to disabled entries; invalid integers return `422` |
| `max_message_size` | integer | no | Default **1200**; 132..65,507 UDP payload bytes, including protocol headers/sets/padding. Actual budget is also constrained by route PMTU; disabled entries validate too |
| `max_flows` | integer | yes | 1..1,000,000 concurrent flows held in memory |
| `snaplen` | integer | yes | 128..65,535 bytes captured per packet. At least the headers up to the TCP flags (Ethernet, two VLAN tags, IPv4 options or IPv6 headers) must fit; TCP options and payload need not |
| `promiscuous` | boolean | yes | Adds packet-socket promiscuous membership on the interface |
| `capture_filter` | string | no | Exactly `""`, `ip`, `ip6`, `tcp`, `udp`, `icmp` or `icmp6`; anything else is rejected (this is not BPF). Omitted from responses when empty |
| `timeouts` | object | no | Keys `general`, `tcp`, `tcp.rst`, `tcp.fin`, `udp`, `icmp`, `maxlife`, `expint`; integer seconds 0..604,800; `general` must be >= 1. Defaults to `{}` |
| `metadata` | object | no | `display_name` (128) and `description` (2048); omitted when empty |

There are **no server defaults** for the required numeric fields. A form may offer a
preset, but it must be visibly a frontend preset and must never be applied silently
to an existing record.

Other rules:

- `ipv6_enabled: false` rejects an IPv6 collector and the `ip6`/`icmp6` filters.
- Missing required fields or wrong types return `400`; semantic failures
  (limits, names, collector address, interface) return `422`.
- Keys the server does not know inside `config` are **dropped and reported** in the
  submit response's `ignored_fields`, so a misspelled optional key is a silent
  no-op. Show that list. A misspelled *required* key still fails as a missing field.
- Authorization follows the normal transaction flow: submit applies and the change
  stays pending until `POST /api/v1/transactions/{id}/confirm`; an unconfirmed or
  failed change is rolled back.

```json
{
  "name": "office",
  "enabled": true,
  "interface": "lan0",
  "collector": "198.51.100.50:4739",
  "export_version": 10,
  "sampling_rate": 1,
  "max_message_size": 1200,
  "max_flows": 65536,
  "snaplen": 256,
  "promiscuous": false,
  "capture_filter": "",
  "timeouts": {"general": 60, "tcp": 300, "tcp.fin": 10, "tcp.rst": 5,
               "udp": 30, "icmp": 30, "maxlife": 3600, "expint": 10},
  "metadata": {"display_name": "Office traffic export", "description": "Unsampled IPFIX"}
}
```

A complete request is in `examples/vlan-softflowd.json`.

```ts
interface SoftflowdConfig {
  name: string;
  enabled: boolean;
  interface: string;
  collector: string;
  export_version: 5 | 10;
  sampling_rate: number;
  max_message_size?: number; // omission defaults to 1200; returned configuration includes it
  max_flows: number;
  snaplen: number;
  promiscuous: boolean;
  capture_filter?: "" | "ip" | "ip6" | "tcp" | "udp" | "icmp" | "icmp6";
  timeouts: Partial<Record<"general" | "tcp" | "tcp.rst" | "tcp.fin" |
                           "udp" | "icmp" | "maxlife" | "expint", number>>;
  metadata?: { display_name: string; description: string };
}
```

## 3. Capture and flow semantics

- **Capture point.** One packet socket bound to the interface, receiving frames in
  both directions (ingress and egress). The interface identity is not written into
  the records (see section 7), so use one instance per interface and distinguish
  them by collector port. Exporting the same traffic from two interfaces counts it
  twice.
- **Layers.** Ethernet with up to two VLAN tags (802.1Q/802.1ad), IPv4, IPv6
  (extension headers walked, at most 8), TCP, UDP, ICMP, ICMPv6. Other protocols are
  recorded with zero ports.
- **Excluded packets.** Non-first IPv4 and IPv6 fragments (offset above 0), IPv6
  jumbograms, non-IP frames and, for versions 1 and 5, all IPv6. They are counted,
  not guessed (section 5). A **first** fragment (offset 0) carries the transport
  header and is exported like any packet, with ports and the fragment's own IP
  length; the following fragments are excluded, so bytes and packets of a
  fragmented datagram are undercounted. The interface must be Ethernet-framed
  (ARP hardware type Ethernet or loopback); WireGuard, tunnel and PPP devices carry
  raw IP and are rejected (a managed WireGuard interface at validation, any other
  non-Ethernet device when the worker starts).
- **Sampling.** Deterministic selection of every Nth received frame before
  parsing and filtering; N=1 is unsampled. The selection phase persists across
  receive batches and resets on worker execution. Counters describe only
  selected accepted packets, without multiplication. Preserve raw counts and
  label any collector-side scaling as estimates. Drops and exclusions remain
  separate omissions that sampling cannot recover.
- **Flow key.** Source IP, destination IP, source port, destination port, protocol
  and IP type of service (TOS / traffic class). Flows are **unidirectional**: each
  direction is its own flow. For ICMP and ICMPv6, the destination-port field carries
  `type << 8 | code`.
- **Bytes.** The IP total length of each selected accepted packet (layer 3,
  excluding the Ethernet header). Packet count includes each selected packet once.
- **TCP flags.** OR of all flags seen in the flow.
- **Collector traffic is excluded.** UDP packets destined to the configured
  collector IP and port are skipped to avoid export feedback loops.
- **Capture filter.** Applied after parsing: `ip` IPv4 only, `ip6` IPv6 only,
  `tcp`, `udp`, `icmp` (IPv4 ICMP only), `icmp6` (ICMPv6 only).

### Expiry and export

A flow is exported when any of these happens, then removed from the table:

| Trigger | Rule |
| --- | --- |
| Idle | No packet for the idle timeout of its class: `tcp.rst` if a RST was seen, else `tcp.fin` if a FIN was seen, else `tcp`; `udp`; `icmp` (ICMP and ICMPv6); anything else uses `general`. Any class not set falls back to `general`, and `general` defaults to 60 s |
| Maximum life | Older than `maxlife` seconds (default 3600) since the first packet |
| Capacity | The table is full and a new flow arrives: the least recently updated flow is exported early |
| Counter overflow | Version 5 only: a flow nearing the 32-bit packet/byte limit is exported early |
| Shutdown | Best-effort flush in batches of at most 64 flows, with a two-second total deadline; incomplete flush/send failure is explicitly logged |

A timeout of `0` disables that timeout (except `general`, which must be >= 1).
`expint` controls scheduled expiry checks, default 1 second; `expint: 0` checks on
every capture poll. Each maintenance iteration removes at most 64 due flows from
an ordered deadline index, rather than scanning the whole table. A due backlog
continues on subsequent capture iterations without waiting another `expint`.
Status counters refresh during these checks. Export delay includes the initial
check interval, backlog draining and scheduling/export cost; it is not bounded
by `expint` alone.

Export packets are fitted by serialized bytes, not a fixed record count. Due
records export immediately, splitting into complete records within the effective
message budget; no batch-fill timer is added. UDP writes are
nonblocking, without the former per-write 250 ms wait. A normal batch has a
two-second local-send deadline; reaching it defers the rest of the batch to the
next pass without counting an error. Local send success does not prove collector
delivery.

Collector and route problems do not stop the worker. A send that fails with a
transient error (`ECONNREFUSED`, which a connected UDP socket reports after the
collector answered ICMP port-unreachable, `EAGAIN`, `ENOBUFS`, `ENOMEM`,
`ENETUNREACH`, `EHOSTUNREACH`, `EHOSTDOWN`, `ENETDOWN`, `ENOTCONN`, `ECONNRESET`,
`EPERM` or `EINTR`) is counted once in `export_errors`, recorded in
`last_export_error`/`last_export_error_at`, and the unsent records are kept in a
bounded retry backlog (65,536 records; the oldest are discarded and counted in
`export_dropped_flows` beyond that). Capture, the flow table and the observation
domain continue. New records join the backlog while retries are paused, and the
backlog is retried one second after a failure. IPFIX templates are sent again
(two copies) before the next data after a failure, because the collector may have
restarted. Other errors (encoding errors, an unfit record or template, short writes,
`EMSGSIZE` that cannot be recovered) remain fatal and put the worker in `error`
(section 5). Datagrams that leave the host but are lost afterwards are not
detected.

Capacity and counter-overflow expirations are coalesced at the end of the current
receive batch (up to 64 frames), with at most 64 pending records, then split into
the same byte budget. They do not require one UDP datagram per
expired flow. Flows use ordered trees for keys, least-recently-updated entries
and expiry deadlines. Removal releases tree nodes instead of retaining a
high-water hash-bucket allocation; this does not promise immediate OS/RSS
reclamation by the allocator. Every update/removal synchronizes both indexes.
Timeout classes are cached at worker preparation; packet updates and expiry
checks each use one monotonic timestamp.
Flow limits, timeout precedence, counters and protocol schemas are
unchanged; record ordering is not a collector contract.

## 4. Wire formats

| | v5 | IPFIX (10) |
| --- | --- | --- |
| Header | 24 bytes | 16 bytes |
| Address families | IPv4 | IPv4 + IPv6 |
| Record | 48-byte fixed | 52-byte IPv4 / 76-byte IPv6 |
| Sequence | records exported | **data records** exported |
| Counters | 32-bit | 64-bit |
| Timestamps | uptime ms | **absolute epoch ms** |
| Sampling information | header field | per-record fields |

- **v5:** integers are network byte order; TCP flags at record offset
  37. Interface indexes, next hop and masks are zero. v5's sampling header
  is zero for rate 1; otherwise its high two bits are `01` (packet interval)
  and its low 14 bits carry the configured rate.
- **IPFIX** uses template IDs **256 (IPv4)** and **257 (IPv6)**, sent separately
  at startup and periodically. Fields per record, in order: source address (IE 8 or 27),
  destination address (12 or 28), source port (7), destination port (11), protocol
  (4), type of service (5), TCP control bits (6, one byte), packets (2, 8 bytes),
  octets (1, 8 bytes), start and end time
  (flowStartMilliseconds/flowEndMilliseconds 152/153, 8 bytes),
  sampling interval (34, 4 bytes, configured rate) and sampling algorithm (35,
  value `1` = deterministic; interval 1 means unsampled).
- **Observation domain (IPFIX)** is random and chosen each time the
  worker starts, so it changes after a restart or service reconcile. Do not use it
  as a stable exporter identity.
- Transport is UDP only, with no acknowledgement, retransmission or delivery
  confirmation.

### IPFIX message and template layout

All multibyte integers use network byte order. Each UDP payload contains one
IPFIX message, with the following 16-byte header:

| Offset | Width | Field | Value/meaning |
| --- | --- | --- | --- |
| 0 | 2 | Version | 10 |
| 2 | 2 | Length | Entire IPFIX message in bytes, including header and sets |
| 4 | 4 | Export time | Unix epoch seconds at encoding time |
| 8 | 4 | Sequence number | Number of data records in preceding successfully sent messages; starts at zero, wraps at 32 bits |
| 12 | 4 | Observation domain ID | Random 32-bit value per worker execution attempt |

Template-only messages include Template Set **2**, containing both template 256 and
template 257, even if captured traffic uses only one address family. Each template
defines these 13 fields in this exact order; no enterprise-specific fields,
Options Templates or Options Data Sets are emitted.

| Information element | IE ID (IPv4 / IPv6 where different) | Width in bytes | Meaning |
| --- | --- | --- | --- |
| sourceIPv4Address / sourceIPv6Address | 8 / 27 | 4 / 16 | Observed source address |
| destinationIPv4Address / destinationIPv6Address | 12 / 28 | 4 / 16 | Observed destination address |
| sourceTransportPort | 7 | 2 | Source port, or zero when not decoded |
| destinationTransportPort | 11 | 2 | Destination port, or ICMP type/code encoding, or zero |
| protocolIdentifier | 4 | 1 | IP protocol / terminal IPv6 next-header value |
| ipClassOfService | 5 | 1 | IPv4 TOS / IPv6 traffic class |
| tcpControlBits | 6 | 1 | OR of observed TCP flag bytes; zero for other protocols |
| packetDeltaCount | 2 | 8 | Sampled observed packet count, not scaled |
| octetDeltaCount | 1 | 8 | Sampled observed layer-3 byte count, not scaled |
| flowStartMilliseconds | 152 | 8 | Unix epoch milliseconds, reconstructed at export |
| flowEndMilliseconds | 153 | 8 | Unix epoch milliseconds, reconstructed at export |
| samplingInterval | 34 | 4 | Configured rate 1..1,000,000; 1 is unsampled |
| samplingAlgorithm | 35 | 1 | Always 1, deterministic |

IPv4 records are **52 bytes**; IPv6 records are **76 bytes**. Data Set IDs
256/257 refer to the corresponding templates. Only nonempty Data Sets are
included, IPv4 before IPv6. Set lengths include their four-byte header and
zero padding to a four-byte boundary. Data-only messages contain no Template Set.
Their size is `16 + (IPv4 present ? 4 : 0) + 52 * IPv4_count +
(IPv6 present ? 4 : 0) + 76 * IPv6_count`; all current record sizes are
four-byte multiples. V5 size is `24 + 48 * count`. At a 1200-byte budget,
single-family maxima are 24 v5, 22 IPFIX IPv4 or 15 IPFIX IPv6 records.
The 64-record maintenance bound is not a protocol record-count ceiling.

IPFIX sends **two separate initial template-only datagrams**, each 132 bytes.
It then sends one refresh after **60 seconds or 20 successfully sent data
datagrams**, whichever comes first, including idle periods independently of
`expint`, so a collector that restarts or missed a template recovers within a
minute. Both limits are fixed implementation policy, not configurable fields.
Templates are also re-sent after a transient send failure (see above).
No template withdrawals are sent. Template datagrams do not advance sequence
or flow totals, but do count successful UDP packets/payload bytes. UDP can lose
or reorder templates relative to data; receivers must cache definitions and
handle missing templates explicitly. Export timestamps use the current system
clock and elapsed worker milliseconds; they are not hardware packet timestamps
or a guarantee of a synchronized wall clock.

### MTU and EMSGSIZE policy

The effective payload budget is the lesser of configured `max_message_size`
and the connected socket's kernel route PMTU minus 28 bytes for IPv4/UDP or
48 for IPv6/UDP. The kernel route value is an upper bound, not evidence of
end-to-end delivery. A reported unknown MTU uses a logged **512-byte total IP
packet** fallback (484 IPv4 / 464 IPv6 payload bytes). A failed route-MTU query
is logged once and keeps the current budget; a missing route then surfaces as a
transient send error. Linux IPv4 uses `IP_PMTUDISC_DO`; IPv6 uses
`IPV6_PMTUDISC_DO` plus `IPV6_DONTFRAG`. The exporter does not fragment datagrams.

Before each send the budget is rechecked and can only decrease during an
execution. On `EMSGSIZE`, refresh the route bound and constrain the budget
strictly below the failed payload length, then re-encode/re-batch **only unsent
records** within the existing two-second deadline. Already-sent records and
sequence/counters are not replayed. Recovered errors are logged but do not count
as failed batches. An unfit single record/template, an unrecoverable `EMSGSIZE`
or another non-transient send error fails explicitly and increments
`export_errors` once. Transient send errors and deadline expiry are retried as
described under Expiry and export and do not stop the worker.
Retry supervision after a fatal failure recreates the session; it does not replay failed flow records.
The configuration minimum 132 fits both templates and one data record; an
actual learned budget below that may make IPFIX operation impossible.

This follows the MTU guidance of RFC 7011 section 10.3.3, but is not a claim of
full RFC compliance: section 8.4 requires configurable template refresh
intervals, while this implementation deliberately uses the fixed policy above.
PMTU discovery/ICMP filtering, encapsulation and external collector
interoperability still require deployment acceptance tests.

## 5. Runtime and status API

All `GET` requests need `state.read`. Base path `/api/v1`.

| Path | Result |
| --- | --- |
| `GET /services/softflowd` | Observed `SoftflowdConfig[]` |
| `GET /services/softflowd/status` | `{ "instances": SoftflowdStatus[], "error": string }` |
| `GET /runtime` | `RuntimeState`; its `softflowd` array is the same rows |
| `POST /services/softflowd/reconcile` | Bodyless; repairs **all** managed services; returns `RuntimeState` |

Reconcile needs `state.read`, `softflowd.write`, and the write permission of every
other enabled managed service (it restarts them collectively, may lose flow
caches, replays no networking and creates no revision). Block it while a transaction
is applying or rolling back.

One row per **configured** instance, enabled or not:

```ts
interface SoftflowdStatus {
  name: string;
  state: string;               // see below; unknown future values must be shown raw
  scope?: "managed";
  export_version?: 5 | 10;
  address_family?: "ipv4" | "dual";   // ipv4 when IPv6 is off or version is 5
  fragments?: "non_first_excluded";
  capture_filter?: string;
  sampling_rate?: number;
  sampling_metadata?: boolean;        // true for supported exporters
  max_message_size?: number;          // configured UDP payload cap
  message_size_limit?: number;        // current effective UDP payload budget
  capture_buffer_bytes?: number;      // kernel-granted capture socket receive buffer (8388608 = full grant)
  started_at?: string;                // RFC 3339, when the worker became running
  error?: string;
  last_error?: string;               // latest worker failure, retained after recovery
  last_error_at?: string;            // RFC 3339 UTC time last_error was observed
  retrying?: boolean;
  restart_count?: number;            // failed attempts since supervisor creation
  dropped_packets?: string;           // exact decimal string
  statistics_complete?: boolean;
  active_flows?: number;              // flows currently in the table
  exported_flows?: number;            // cumulative since worker start
  exported_packets?: string;          // successful UDP datagrams
  exported_bytes?: string;            // successful UDP payload bytes
  exported_flow_packets?: string;     // sampled observed packets in successfully sent records
  exported_flow_bytes?: string;       // sampled observed layer-3 bytes in successfully sent records
  export_errors?: string;             // failed export batches (encode/send); transient ones do not stop the worker
  export_backlog_flows?: number;      // records retained for retry after transient send failures
  export_dropped_flows?: string;      // records discarded because the retry backlog overflowed
  last_export_error?: string;         // latest export send failure, retained after recovery
  last_export_error_at?: string;      // RFC 3339 UTC time of last_export_error
  captured_packets?: string;          // frames read from the capture socket (before sampling)
  accounted_packets?: string;         // sampled packets added to flows
  collector_excluded_packets?: string; // UDP to the collector, skipped to avoid a feedback loop
  excluded_packets?: number;          // selected packets excluded (see section 3)
  filtered_packets?: number;          // selected packets rejected by the filter
  malformed_packets?: number;         // selected packets that failed parsing
}
```

Packets-seen reconciliation: with `sampling_rate` 1 and no kernel drops,
`captured_packets = accounted_packets + collector_excluded_packets +
excluded_packets + filtered_packets + malformed_packets`. With sampling N, the
right side covers about one frame in N, so compare `captured_packets / N`.
`captured_packets` can be compared with the interface's own packet counters to
tell capture loss from export or collector loss. These counters refresh at the
scan interval (`expint`).

Only a row whose worker exists (running, or failed with `error`) carries the static
fields; an enabled instance with no worker is just `{name, state: "stopped"}` and a
disabled one is `{name, state: "disabled"}`. `dropped_packets` and the five new
export counters are exact unsigned decimal strings; the remaining counters are
JSON numbers, not suitable for exact arithmetic past 2^53. Do not convert string
counters through JavaScript `Number`. All counters and `started_at` reset on each
worker execution attempt, including supervised retry, reconcile and daemon restart.
Counters are not persisted.

Export totals initialize to zero at worker entry and update after every export
batch, including capacity/overflow expiry, partial success before an error, and
shutdown flushing. Count only complete successful local UDP sends.
`exported_flows` counts unidirectional records, not unique lifetime connections.
`exported_packets` counts export UDP datagrams, not captured traffic.
`exported_bytes` includes NetFlow/IPFIX headers, templates and padding but excludes
UDP/IP/link headers. `exported_flow_packets` and `exported_flow_bytes` sum the
sampled observed packet/layer-3 byte values in successfully sent records without scaling;
active unexported flows are not included. `export_errors`
increments once for a failed export batch (not once per unsent record). Transient
send errors are retried without stopping the worker; only non-transient errors
still propagate to the worker supervisor. Totals saturate at u64 maximum.
Each instance has independent counters. A successful send is local socket
acceptance, **not collector acknowledgement or receipt**. Error/stopped rows
retain their last export totals until the next execution resets them; unavailable,
disabled and simulated fields mean unknown, not zero.

| `state` | Meaning |
| --- | --- |
| `running` | Worker is up. Local responsiveness only; collector delivery is **not** verified |
| `disabled` | Configured `enabled: false` |
| `stopped` | Enabled but no worker is running |
| `error` | Worker failed; `error` holds the text |
| `simulated` | Simulator backend; nothing is captured and no counters exist |
| anything else | Unknown future value: show it raw |

Missing runtime data means **Unknown**, not Disabled. A top-level `error` stays
visible even if rows look healthy. `dropped_packets` and `statistics_complete` are set
when the worker starts, as do export totals; `active_flows` and the capture packet counters
appear after the first table scan, so a freshly started worker can show `running`
without them.

### Packet drops

Capture uses nonblocking `recvmmsg` batches of up to 64 frames and processes at
most 256 frames before checking maintenance and shutdown. The worker polls for
readability with a 10 ms maximum wait instead of sleeping between batches;
already-queued traffic wakes it immediately. Userspace packet storage is bounded
at 64 times `snaplen` bytes per exporter.

Each exporter requests a 4 MiB socket receive buffer with `SO_RCVBUFFORCE`, which
is not capped by `net.core.rmem_max` (212992 by default); the daemon needs
CAP_NET_ADMIN, which it already holds for native networking. If the forced
request is refused, the plain `SO_RCVBUF` request is used, which Linux caps at
`rmem_max`, and a warning is logged. The kernel doubles the accepted value for
socket memory accounting, so a full grant reads back as 8,388,608 bytes. The
size actually granted is read back and published as `capture_buffer_bytes`; a
value below 8,388,608 means the buffer was capped. Each exporter can therefore
hold up to that much kernel socket memory (at most 16 exporters). The daemon does
not modify host sysctls. Buffering absorbs bursts, not sustained
overload: capture and export still share a thread, so CPU contention and export
work can still produce drops despite bounded expiry/nonblocking writes.
Application sampling reduces parsing/accounting work but does not reduce
frames initially queued by the kernel; it cannot guarantee loss-free capture.

`dropped_packets` is the cumulative number of packets the kernel dropped from the
capture socket before the application saw them (before sampling, parsing and filtering). It
starts at `"0"` with `statistics_complete: true`. Any observed drop makes
`statistics_complete` **false until the worker restarts**, even if later polls are
loss-free. Drops do not stop export. This is not a count of lost flow records.

Show an inline warning naming the instance and the exact `dropped_packets` string
when `statistics_complete === false`, explaining that flow totals may undercount
traffic. Never convert it through JavaScript `Number`. Absent fields mean unknown,
not zero or complete. Never label a running worker loss-free or delivery-verified.
Do not retry or reconcile automatically because of a warning.
`statistics_complete: true` does not mean unsampled capture; check the
configured/runtime `sampling_rate` separately.

### Home Assistant MQTT stream

When MQTT streaming is enabled and at least one exporter is configured, each sample
also publishes, per instance, `state`, `statistics_complete`, `dropped_packets`
(exact decimal string), `active_flows`, `exported_flows`, `exported_packets`,
`exported_bytes`, `exported_flow_packets`, `exported_flow_bytes`, `export_errors`, `excluded_packets`,
`filtered_packets` and `malformed_packets`, read from the same status rows. Values
without a running worker are unknown (not zero). See
[FRONTEND_SPEC.md](../FRONTEND_SPEC.md#614-home-assistant-mqtt-streaming).

## 6. Prerequisites and failure behavior

- **Native Linux backend only.** The simulator validates and echoes configuration but
  never captures. Other platforms cannot enable exporters.
- **Privilege.** The daemon needs raw packet capture (root/CAP_NET_RAW).
- **Host-service opt-in.** Outside an isolated lab namespace, any enabled exporter
  requires the daemon's host-services opt-in (`NETCONTROL_ALLOW_HOST_SERVICES=true`,
  set by the current install and upgrade scripts). Without it, enabling an exporter
  fails the transaction.
- **Collector reachability is the operator's job.** The collector needs a route from
  the appliance, and any firewall in front of it must allow the UDP port. The
  appliance does not check that anything is listening.
- **Worker failures** (interface missing or not Ethernet-framed, bind/socket,
  capture error, or a non-transient export error)
  are explicitly reported by the service supervisor, which retries worker
  preparation/execution with bounded backoff. Collector and route send errors are
  not worker failures; see Expiry and export. A failed worker can fail
  verification and block confirmation; a running/recovered worker still does not
  prove collector delivery. Retrying recreates sockets and starts a fresh flow
  cache, counters and observation domain; it does **not** replay failed exports.
  Reconcile is an explicit repair action, not required to trigger automatic retry.
- A transaction whose configuration, **as the services layer sees it**, is unchanged
  leaves workers running. That view is the IPv6 policy, NTP, syslog, vnStat, each
  interface's name, kind, up state, addresses and DHCP relay, all flow exporters, all
  gateway monitors and the routes. A change to **any** of these (including an unrelated
  address or route edit) stops and restarts **all** native service workers, not only
  the exporter you edited. Each stopped exporter flushes its remaining flows, then
  starts with an empty table, new counters, a new `started_at` and (IPFIX) a new
  observation domain. Edits outside that view (for example firewall rules or MTU)
  leave workers running. If the restart fails, the previous services configuration is
  restored and the error is reported.

## 7. Not provided

- Interface indexes (input/output), next hop, AS numbers and masks: always zero.
- Flow direction other than the unidirectional 5-tuple plus TOS; no bidirectional
  merge.
- Arbitrary BPF expressions, per-flow filtering by address or port, and VLAN or MAC
  fields.
- Delivery acknowledgement, retransmission, TCP/SCTP export, or more than one
  collector per instance.
- Persistent counters or flow caches across restarts; historical or aggregated flow
  data; a flow-query API. The appliance exports flows, it does not store them.
- Later (non-first) fragments and jumbograms (counted as excluded).

## 8. UI guidance

- Table: name, desired vs observed enabled, interface, collector, version label
  (`10` shown as IPFIX), runtime state, started time, error, staged state, and the
  drop warning when present.
- Editor: all fields in section 2, configurable sampling rate (1 labelled
  Unsampled; v5 maximum 16,383), an interface list of managed draft interfaces plus available adopted
  parents (mark adopted parents protected), and optional named timeout rows (absence
  means worker default, not zero).
- Validate locally as section 2 states, but let the server be authoritative; show
  its `error` text verbatim and never parse it for meaning.
- Explain that counts are sampled observations when the rate exceeds 1; preserve
  raw totals and label scaled values as estimates. Capture drops and UDP loss
  can still make totals incomplete.
- Show the `ignored_fields` list after every submit.

## 9. Acceptance checks

1. Create an enabled instance, confirm it, and see `state: running`, `started_at`,
   and `active_flows` rising under traffic on that interface.
2. A collector on the configured port receives packets of the chosen version; for
   IPFIX it caches templates 256/257 from separate startup/periodic datagrams.
3. Rates 1, 4 and 100 succeed for every version, enabled or disabled. Rates
   0 or 1,000,001 fail with `422`; v5 also rejects 16,384 and accepts 16,383.
4. Point at an interface that does not exist: the transaction fails and rolls back.
5. Disable the instance: its row shows `disabled` and the worker stops (remaining
   flows are exported).
6. Under heavy load, `dropped_packets` and `statistics_complete: false` render the
   warning and stay false until reconcile or restart.
7. Simulator: `simulated`, no counters, no fabricated totals.
8. On a disposable Linux namespace, sustain more than 25,600 capture frames/s
   (the old receive-loop ceiling), verify exact exported packet/byte counts with
   every export version at rates 1 and 4, no capture drops, and shutdown within one second
   while traffic is still arriving. This is a regression fixture, not an
   appliance throughput guarantee.
9. Queue a bounded burst of 128 distinct UDP flows into an exporter with
   `max_flows: 8`. Verify every flow is exported exactly once with both loopback
   capture copies, exact bytes, contiguous v5 record sequence numbers, zero
   capture drops, and fewer than 64 export datagrams. This exercises capacity
   eviction, bounded early-export batching and the final idle flush together.
10. Validate cap omission/default, 132/65,507 bounds, wrong types and v1/v9
    rejection, including disabled entries. Verify exact byte sizes and
    mixed-family Set overhead without splitting a record.
11. Observe two startup template copies, data without templates, and refreshes
    at 60 seconds or 20 data datagrams. Count templates as UDP totals only,
    including idle refresh; recover missing templates in the receiver cache.
    With the collector refusing connections, verify the worker stays running
    with `export_errors`/`last_export_error`, and that templates and retained
    flows arrive once the collector listens again.
12. Reduce a disposable route MTU between budgeting and send; verify actual
    IPv4/IPv6 `EMSGSIZE`, re-batching, exact delivered records/sequence/counters,
    IPv4 DF and no fragments in captured wire packets. Also verify minimum-size,
    unrecoverable send errors and bounded recovery failure.

Backend validation for this feature (protocol encoders, IPv6 parsing, filters,
timeouts, sampling, drops, real capture and export in a disposable namespace) is in
`crates/netcontrol-services/src/flow.rs` and `integration.rs`. Browser behavior and
physical appliance capture are not verified here.

## References

- [Canonical UI contract](../FRONTEND_SPEC.md#69-softflowd)
- [Service implementation notes](../crates/netcontrol-services/README.md)
- [Collector example request](../examples/vlan-softflowd.json)
- [Worker implementation](../crates/netcontrol-services/src/flow.rs)
