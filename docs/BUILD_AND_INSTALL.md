# Native Rust build and installation

## Packaging contract

Netcontrol uses its own signed `.ncpkg` format and the Rust
`netcontrol-package` executable. The signed-package installer does not use APK,
abuild, tar extraction, shell-driven installation, or an external package-manager
subprocess. The Ubuntu prebuilt installer below is a separate deployment path.
Alpine Linux remains a deployment target, using static musl executables and
OpenRC to start the single Rust daemon. No dnsmasq, chronyd, softflowd,
syslog-ng, or vnstatd service is installed or supervised.
Native syslog is the exception to OpenRC support: it requires systemd/journald
socket activation. Keep `syslog.enabled=false` on non-systemd deployments.

Supported package targets:

- `x86_64-unknown-linux-musl`
- `aarch64-unknown-linux-musl`

Windows is a development/test target, not a native firewall or installation
target. Linux kernel tests require Linux and the appropriate privileges;
portable tests do not establish native networking readiness.

Public software versions are commit-derived canonical `yyyy.mm.dd.iteration`
versions. Cargo's `0.0.0` workspace value is internal package metadata, not the
firewall software version. Stable GitHub Releases provide the Ubuntu binary
and JSON manifest used by fresh installation and self-upgrade; signed `.ncpkg`
packages remain a separate distribution format.

## Build

Install stable Rust and the native compiler/linker for the selected target.
Git and a full checkout are required for commit-derived versions; source archives
and shallow clones are rejected. Use `git fetch --unshallow` for a shallow clone.
The native nftables binding dependency also requires libclang and Linux UAPI
headers at build time; Debian/Ubuntu provide `libclang-dev` and `linux-libc-dev`.
These are build dependencies, not supervised protocol programs.
For a native x86-64 Linux build with the musl development tools installed:

```sh
rustup target add x86_64-unknown-linux-musl
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked --target x86_64-unknown-linux-musl \
  -p netcontrold -p netcontrol-package
```

Use an aarch64 Linux host and the aarch64 target for ARM64 builds unless an
appropriate cross-linker is explicitly configured. Merely adding a Rust target
does not install a cross-architecture linker.

## Kernel panic reboot ownership

Native **host mode** always takes over host-global `kernel.panic=10`, causing
Linux to attempt reboot ten seconds after a kernel panic. There is no editable
configuration, permission opt-in or original-value restoration. Startup
overwrites zero (disabled), negative (immediate reboot) and other delays, checks
exact readback and writes root-owned mode-0644
`/etc/sysctl.d/99-netcontrol-panic.conf`. This is a startup operation, not a
persistent worker. Later live/file changes are not monitored or overwritten.
Conflicting foreign sysctl files are not deleted or edited. Their boot
ordering can override this file until daemon startup reapplies the live value;
kernel command-line panic policy before sysctl/daemon startup is unchanged.

This applies when the native host daemon starts during installation, upgrades
(including binary-only self-upgrades), restart and boot. It requires writable
procfs and a trusted root-owned `/etc/sysctl.d`. Missing/unwritable controls,
unsafe file targets or failed readback abort initial takeover. There is no
runtime `kernel_panic` object or platform health/alert component.
Do not run competing writers: an external change remains until another daemon
startup or the applicable boot sysctl configuration changes it.

Only the reboot delay is changed: panic-on-oops, panic-on-warning, lockup/NMI
panic triggers and hardware watchdog policy remain untouched. Existing external
panic triggers are not disabled. No panic is deliberately induced for validation;
some catastrophic failures cannot execute the kernel reboot path.
Stopping Netcontrol leaves the live setting and boot file in place.
Configuration rollback does not undo this appliance policy.
Simulator, build-only and native lab namespace mode (even with host-tunable
opt-in) do not take control of this setting. Deployment needs console access and
explicit operator acceptance of automatic reboots after genuine kernel panics.

## Kernel IPv4 reverse-path filtering

The daemon takes over Linux `net.ipv4.conf.all.rp_filter`,
`net.ipv4.conf.default.rp_filter` and every existing interface's `rp_filter`
in its managed namespace. `firewall.rpf_mode` defaults to `"disabled"` (kernel 0);
`"loose"` uses 2 and `"strict"` uses 1. Takeover includes WAN, LAN,
unassigned/unmanaged/down links and loopback; new interfaces inherit the default.
Conflicting existing values are overwritten, not ownership conflicts.
Missing/unwritable procfs controls or failed readback are explicit failures.

Fresh installation, daemon startup/restart, upgrades and explicit reconciliation
apply the selected mode. Explicit saved selections, including loose/strict,
are retained on upgrade; they are not reset to disabled. Build-only does not change host RPF settings.
External changes are visible as runtime drift and reclaimed on apply/reconcile/
restart, not used to block unrelated valid configuration transactions.

Strict mode can disrupt asymmetric multi-WAN/VPN routing; review routing and
keep independent console access before deploying. This is **IPv4 only** and
uses kernel reverse routes, not a local-subnet allowlist. It does not create
nftables rules, exemption/override policies or IPv6 source guards.
RPF drops do not appear in firewall-rule counters, NFLOG deny history,
MQTT firewall-drop totals or Discord first-seen notifications.

Use the current configuration schema: `firewall.rpf_mode`, not the removed
`spoof_block` or `system_policies` fields. Removed fields are rejected, not
silently converted or discarded; no saved state is reset/deleted. See the
[frontend contract](../FRONTEND_SPEC.md#kernel-reverse-path-filtering) and
[handoff](frontend-handoffs/2026-11-09.md#2026-11-09-10-kernel-ipv4-reverse-path-filtering).

## Firewall deny logging

Native firewall operation requires Linux `CONFIG_NF_TABLES`; enabled deny
logging additionally requires `CONFIG_NETFILTER_NETLINK_LOG`
and `CONFIG_NFT_LOG` (modules `nf_tables`, `nfnetlink_log`, `nft_log`,
or built-in equivalents). Current kernels compile counter expressions into
`nf_tables`; no separate `nft_counter` module or `CONFIG_NFT_COUNTER` is required.
Standard Ubuntu installation and full source upgrades
load all three and persist
`/etc/modules-load.d/netcontrol-deny-log.conf`; build-only does not modify the host.
Other deployments must provision them before enabling logging. Missing kernel
support, privileges or an already-owned NFLOG group 100 in the managed namespace
causes explicit apply/startup failure when logging is enabled. Disabled logging
does not bind group 100 or install log expressions; nftables/counter support and
trusted writable retained-state storage remain required. No external logging daemon or
systemd/journald dependency is introduced; this works independently of syslog.

`firewall.drop_logging_enabled` defaults to true for new installations and
omitted input. Disable it through the usual confirmed configuration transaction
with `transactions.write` and `firewall.write`; SSH supports
`firewall drop-logging enable|disable`. Disabling flushes pending records and
joins the receiver, retaining history/IDs/first-seen identities and all drop
verdicts/counters. Re-enable requires available logging kernel support and
exclusive group 100; it cannot recover missed traffic or Discord alerts.

Dedicated HTTP export uses `firewall.drop_export` and the existing in-process
capture, not journald/syslog or an external forwarder. A configured destination
prevents disabling capture (`422`); remove the destination first or in the same
transaction. The receiver must accept authenticated JSON batches at
`POST /v1/firewall/drops`, return `204`, and deduplicate `event_id` UUIDs.
Provision the bearer token through `POST /api/v1/services/drop-export/tokens`
with `firewall.write`; only the returned reference belongs in configuration.
Keep `<state>.drop-export` with owner-only permissions in configuration backups.
Startup rejects unavailable referenced credentials; no credential reset/fallback.
Outbound HTTP(S) uses host networking, no ambient proxy or redirects; ensure DNS,
routing and the collector's TLS certificate work from the daemon host. HTTPS
is strongly recommended; explicitly choosing HTTP sends tokens/metadata unencrypted.
Simulator and lab-namespace-only deployments cannot enable this host exporter.
Both capture/export queues are bounded at 4096 records each, with no export disk
spool, history replay or restart guarantee. Monitor the
[export status and retry contract](../FRONTEND_SPEC.md#http-firewall-drop-export);
existing NFLOG capture loss/rate limits still apply.

The enabled in-process receiver runs in the managed network namespace and
requires the existing `CAP_NET_ADMIN` and namespace-entry privileges. Do not bind
another collector to group 100 there. Only Netcontrol's owned input/forwarding
drops are included, not other tables, route blackholes, qdisc/checksum drops or
accepted packets. Rules are refreshed through the ordinary scoped native intent
on startup/service repair, preserving drift guards, rollback and config revisions.
This refresh resets live per-rule counters and changes their generation.
Rule accounting is read-only at `GET /api/v1/statistics/firewall` (`state.read`),
separate from persistent deny records and per-connection accounting. Neither
counter reads nor counting require enabling syslog or `nf_conntrack_acct`.
NAT still uses conntrack normally. Rule counts have no historical persistence;
see the [counter semantics](../FRONTEND_SPEC.md#firewall-rule-match-counters).

Logs are private metadata at
`<services-state-dir>/native/deny-log/deny-{0..7}.json`, not desired configuration,
revision exports, the backend audit file or remote syslog. Eight atomic segments
hold at most 512 records each, each at most 512 KiB (4 MiB total plus one temporary
segment during replacement). Rotation overwrites the oldest segment; this is a
record-count bound, not a retention-time guarantee. Provision a writable durable
filesystem with space for atomic staging; files are 0600 under a 0700 directory.
No packet payload is persisted. Source/destination metadata is still sensitive:
restrict backups, filesystem access and `firewall.logs.read` credentials.

Current deny segments require **schema 2** for saved TCP flags/payload-length
metadata and traffic tags. Schema-1 or incomplete segments fail native startup
unchanged, even with collection disabled; no compatibility reader, conversion or
automatic reset is provided. Before deployment, preserve a private backup and
explicitly archive incompatible rotating segment files outside the active
deny-log directory if starting a new current-schema history is authorized.
Archiving is operator work, not performed by the backend or this change, and
retained segments are not served by this API once archived. Preserve the
`first-seen.sqlite` identity database and all configuration/journals; do not
remove them to resolve telemetry schema errors. Incompatible queued alert JSON
is rejected without claim when enabled delivery reads it; operator review is
required before deployment if such pending records exist. The database tuple
schema and deduplication behavior are unchanged.

Broadcast classification reads live interface IPv4 addresses/prefixes and
explicit broadcast attributes through
in-process rtnetlink in the collector's namespace, initially and once per worker
window. Prefixes /31 and /32 do not produce directed-broadcast tags.
Read-only snapshots have a two-second timeout; snapshot failure stops capture
and exposes an error, requiring operator repair/restart. No additional external
program or permission is introduced. Retrieval filters saved traffic tags
server-side: broadcast and TCP FIN/RST/known empty ACK-only drops are excluded
unless requested with `include_broadcast=true` and/or
`include_tcp_closures=true`. This changes neither stored history nor collection.

At most 100 records per one-second worker window are persisted. Socket pressure,
rate discards and malformed records are visible in the retrieval response; lost
packet totals are not exact and an empty log never proves no drops occurred.
IDs/history survive normal restart; counters reset per daemon session. Normal
shutdown flushes the pending batch; crashes/power loss may lose that batch and
kernel-buffered records. Read requests do not start collection or change settings.
Fatal socket/storage errors stop capture, expose an error with retained history,
and require operator repair plus daemon restart. Corrupt, linked or nonprivate
saved segments fail startup unchanged. Investigate and explicitly archive affected
logs before starting a new history; do not delete/reset configuration or journals
to resolve telemetry failures. There is no HTTP clear or settings endpoint.

See the [filtered retrieval contract](../FRONTEND_SPEC.md#firewall-deny-log).

## Installer and upgrade output

[install.sh](../install.sh) and [upgrade.sh](../upgrade.sh) show short stage
labels instead of routine package, build and service-command output. Cyan
`[..]` labels mark work, green `[OK]` marks completion, yellow `[WARN]` marks
operator warnings and red `[FAIL]` marks failed steps. Status labels go to
stderr; final setup URLs and binary/log locations remain on stdout.

ANSI colors are enabled only when stderr is a terminal and `TERM` is not
`dumb`. Set `NO_COLOR=1` to disable color; redirected logs contain plain text.
Except for release downloads, each step captures command output in a private temporary file, displays it on
failure with the exit status, and removes it afterward. Successful command
chatter is not retained. A long build can remain on one stage until it finishes.
Release downloads stream curl's progress meter and errors directly to stderr,
rather than hiding them in the stage log. Each attempt identifies its filename
and attempt number; the meter shows transferred bytes, speed and time estimates,
with percentage and remaining time when the server supplies the total size.
Redirected stderr retains the meter output, which can include carriage returns.
Console/connectivity, disabled automatic security updates, SSH exposure and
LAN setup warnings remain visible. `--help` lists the options and key safety
requirements; this guide contains the full deployment details.

## Incremental Ubuntu development upgrades

[upgrade.sh](../upgrade.sh) builds the current checkout on an
Ubuntu amd64 firewall and replaces/restarts an installed `netcontrold.service`.
A missing service is an explicit error; use the fresh installer for provisioning.
Loaded services retain their unit and executable path. The script discovers that path from systemd's
effective `ExecStart` instead of assuming a fixed installation directory.
Full installation/upgrade also enables native host services and gateway probes
through the managed systemd environment drop-in described
[below](#enabling-gateway-monitoring-on-an-installed-appliance), without rewriting
the base unit or custom startup arguments. Build-only runs do not change it.
They also [configure journald forwarding](#host-logging-ownership) for native syslog.
Fresh installation and full source upgrades also perform
[MOTD cleanup](#motd-cleanup); build-only runs leave the host unchanged.
Full source upgrades first apply the shared
[AppArmor disablement policy](#apparmor-disablement).
If enabled, prepare GRUB boot disablement and stop for manual reboot/rerun
before stopping the old daemon or replacing its binary. Once disabled, purge
policy/tooling and custom profiles, enforce service masks and APT pins.
GRUB and existing package/tool prerequisites are required; upgrades do not
install missing prerequisites. HTTP/automatic binary self-upgrades are excluded.
Full install/upgrade enables the embedded configuration SSH listener on
`127.0.0.1:2222` (localhost only) through `NETCONTROL_SSH_LISTEN`; no second
process or OpenSSH package is started. Explicit `--ssh-listen` arguments take
precedence. Full upgrades replace the managed wildcard default with loopback;
review explicit overrides for host-input reachability. The script does not
open ports or change saved input policy. See
[SSH overrides](#optional-configuration-ssh-server) for custom binding or disable.
Exactly one direct, absolute executable named `netcontrold` is required;
wrappers, missing/ambiguous commands and symlink executables are rejected.
The destination may be absent on first installation. Masked/broken services,
conflicting unit files and unmanaged running daemons cause explicit errors.
The detected destination is printed before deployment. It does not use
Docker, wait for CI, fetch code, install prerequisites, overwrite an existing unit,
or explicitly modify credentials/configuration. The daemon loads and applies
its saved desired configuration, not the live NIC configuration. Missing native
journals are errors, not permission to inherit the host during upgrade. Live
snapshots are rollback evidence only; temporary recovery addresses may be removed
when saved configuration is applied. This is a development path,
not a signed-package installation or a substitute for full CI validation.

Install build prerequisites once:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends -y \
  build-essential pkg-config libclang-dev linux-libc-dev util-linux \
  git curl ca-certificates sudo procps kmod
```

If rustup is not installed, download and review the official installer, then
install Rust as the account that will build the code:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh
# Review /tmp/rustup-init.sh before executing it.
sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain stable
. "$HOME/.cargo/env"
rustup toolchain install stable --profile minimal
rustup target add --toolchain stable x86_64-unknown-linux-gnu
```

Keep a persistent repository checkout on the firewall. Clone it once if needed
(private repositories require separately configured Git authentication):

```sh
git clone https://github.com/mayberryjp/firewall_backend.git
cd firewall_backend
```

For each iteration, update the checkout deliberately, review the changes, and
run the script as that same build account; it requests sudo for service control
and binary installation:

```sh
git pull --ff-only
bash upgrade.sh
```

The script runs `cargo +stable build --locked --target
x86_64-unknown-linux-gnu -p netcontrold` with incremental compilation enabled.
The debug-profile binary avoids release optimization time. Build outputs live
under `target/in-place-upgrade`, and Cargo's downloads remain in the account's
normal Cargo cache. Do not clean these between iterations. The first build is
expensive; dependency/toolchain changes can also trigger larger rebuilds.
Compiler memory/CPU load and the larger debug binary are development trade-offs.
The native GNU binary is built for this Ubuntu host, not a static distribution
artifact. Keep environment/toolchain settings consistent to reuse the cache.

Use `bash upgrade.sh --build-only` to compile and run the binary's
`--help` smoke check without sudo or a service restart. Failed builds/smoke
checks leave the running daemon untouched. A checkout-local lock rejects
concurrent invocations; do not run other installers or upgrades, including
from another checkout, at the same time.

Full deployment runs the installer's shared conntrack, native link-diagnostics and appliance-service
permission setup, then reloads systemd as root after the build and service-path
check, before staging/replacing/stopping the daemon.
Keep `install.sh` beside `upgrade.sh` from the same reviewed checkout.
`--build-only` performs no conntrack/diagnostics/service setup or host changes. See
[conntrack host prerequisites](#conntrack-host-prerequisites) for persistence,
failure limitations and accounting behavior.

For deployment, the script stages the new binary beside the destination,
saves `<installed-executable>.previous` if a binary exists (overwritten on each deployment),
stops the service, atomically renames the staged binary and starts the service.
It requires the unit to remain active across five one-second checks. Failed
restart/checks or catchable interruption trigger best-effort binary restoration.
Before recovery stops the replacement, the script prints the failed deployment
phase/exit code, systemd result/main-process exit status and the last 60 service
journal lines. Diagnostic-command failures do not prevent restoration. Review
these logs for sensitive runtime details before sharing them. For a failure from
an older script, inspect `journalctl -u netcontrold.service -n 100 --no-pager -o short-iso`
before retrying; the generic recovery message alone does not identify the cause.
A previously active service is restarted; a previously inactive service stays
stopped. With no previous binary, a failed first deployment removes the new
binary. A newly installed unit/directories remain for inspection and retry;
state and credentials are never deleted. Setup failures do not start the daemon.
Boot enablement is unchanged, including on first installation. Restoration
failure is reported explicitly. A power loss or
`SIGKILL` cannot be recovered automatically by shell traps.

Use a local console or the OS's independent SSH service, not netcontrold's
configuration SSH listener, which restarts with the daemon. Expect interruption
to managed networking/workers. The supplied unit runs native host mode, listens
on all interfaces at HTTP port 8080, and uses state/credentials under
`/var/lib/netcontrol`; restrict management access before deployment. If adopting
an existing binary with nonstandard state paths, review the supplied unit first.
Active systemd status is only a startup check:
verify the management API, logs and actual network connectivity afterward.
The new daemon can change persisted state during startup; binary restoration
does not undo those changes or guarantee an older binary can load that state.
Review persisted-contract changes and take protected, consistent backups before
deploying them. No backward-compatibility or automatic state reset is provided.

### Startup reports a state checksum mismatch

Preserve the saved state and a protected, consistent backup; do not delete it,
recalculate its checksum, run factory reset or import live NIC settings to make
an upgrade start. A bug in the loader verified checksums after decoding into
current Rust types. New fields such as `ipv6_enabled` could therefore change
the bytes being checked and falsely reject an unchanged journal. The corrected
loader verifies the saved JSON payload before typed decoding and does not write
the file during verification. Rebuild from source containing this fix before
retrying the ordinary upgrade. Actual checksum corruption and incompatible
payloads still fail explicitly; this is not automatic state repair/conversion.

Repeated `IFLA_INET6_CONF` warnings about 236 versus 240 bytes come from the
older netlink decoder encountering extra kernel data; they are separate from
the fatal state checksum error. This fix does not upgrade or silence that
dependency. If systemd reports changed units/drop-ins, run
`sudo systemctl daemon-reload` before retrying. Check
`sudo systemctl status netcontrold.service --no-pager` and its journal after
binary recovery; a restoration message alone does not prove service health.

For manual binary recovery from the local console (state compatibility still
must be checked), set `installed` to the exact destination printed by the script.
The following example uses the repository installer's default destination:

```sh
installed=/usr/local/sbin/netcontrold
sudo systemctl stop netcontrold.service
sudo install -o root -g root -m 0755 "$installed.previous" "$installed"
sudo systemctl start netcontrold.service
sudo journalctl -u netcontrold.service -n 50 --no-pager
```

## Offline Date-Revision State Conversion

If deployment reports `incompatible state schema "netcontrol-rust-state-v1"`,
the saved journal still uses numeric revisions. The daemon requires date-based
v2 state. IPv6 `IFLA_INET6_CONF` size warnings are separate and do not cause this
schema failure. Do **not** delete configuration or rename the schema string:
transaction bases, committed revisions and restore provenance must also change.

The explicitly authorized `netcontrol-state-convert --date-revisions` operation
converts valid numeric v1 state offline, preserving desired configuration and
every historical transaction/configuration. It uses initialization/commit UTC
dates and the current date-version allocator, mapping numeric revision 0 to the
initial date's iteration 1. Subsequent commits increment the saved date's
iteration when commit UTC is earlier or equal, or start at iteration 1 when UTC
advances beyond that date high-water mark. Backward clock corrections therefore
preserve increasing revision IDs without rewriting actual timestamps.
Transaction IDs, actors, statuses and
timestamps remain; base/committed/restore revision references become strings.
The preview and private backup manifest include the exact revision mapping.
No old numeric aliases, normal-startup compatibility path or automatic reset
is introduced. Already-v2 input with this flag is rejected.

Use the reviewed updated checkout on the appliance and a local console or
independent OS SSH. Inspect the effective unit paths first; examples below use
the supplied unit's defaults. Build before stopping, then preview offline:

```sh
bash upgrade.sh --build-only
sudo systemctl stop netcontrold.service
sudo target/in-place-upgrade/x86_64-unknown-linux-gnu/debug/netcontrol-state-convert \
  --state /var/lib/netcontrol/native-state.json \
  --services-state-dir /var/lib/netcontrol/services --date-revisions
```

Preview never writes source data. Review the mapping and affected file paths
privately. A valid preview can then be applied with a **new** private backup
directory (the command prompts for `CONVERT`):

```sh
sudo target/in-place-upgrade/x86_64-unknown-linux-gnu/debug/netcontrol-state-convert \
  --state /var/lib/netcontrol/native-state.json \
  --services-state-dir /var/lib/netcontrol/services --date-revisions \
  --apply --backup-dir /var/lib/netcontrol/date-revisions-backup
bash upgrade.sh
sudo systemctl status netcontrold.service --no-pager
sudo journalctl -u netcontrold.service -n 50 --no-pager
```

Keep the service stopped between conversion and installing the matching new
binary. Do not start the previous binary against converted v2 state. Because
the upgrade starts from a stopped service, a failed deployment leaves the old
installation stopped rather than claiming a working rollback. If replacement
startup fails, stop it, preserve diagnostics, restore **all** originals from the
conversion bundle as described below, and only then start the matching previous
binary. A binary rollback by itself does not roll back this offline conversion.

The shared converter holds journal/native locks, verifies original checksums,
validates all history and current native ownership/adoption, backs up every
affected file before publication and refuses changed sources. It rejects active
transactions/native intents, incomplete history, invalid commit timestamps,
unknown fields, nonempty retired policy rules and scope/config mismatches.
Finish/recover pending work with the previous binary first; do not bypass the
checks or discard history. The same explicit operation can remove **empty**
retired `policy_rules` fields if present; it never removes nonempty rules.
Credentials, host identities, service counters and unrelated files are not reset.
See the [shared backup/publication/recovery details](#offline-policy-rule-state-conversion).

## Offline Policy-Rule State Conversion

The explicitly authorized `netcontrol-state-convert` tool removes retired empty
`policy_rules` arrays from an otherwise valid saved Rust journal and its native
metadata. This is an operator-run exception, not a normal startup/API/import
compatibility path. It does not reset configuration, import live networking,
repair corrupt checksums, stop/start services or change the kernel.

Build the tool from the reviewed current checkout **before** stopping the daemon:

```sh
CARGO_TARGET_DIR=target/in-place-upgrade cargo +stable build --locked \
  --target x86_64-unknown-linux-gnu -p netcontrold --bin netcontrol-state-convert
```

Use a local console or independent OS SSH, never Netcontrol's own SSH listener.
Review the effective unit/state paths, ensure no manual/self-upgrade worker or
other state writer is active, then stop the daemon. These are the supplied
Ubuntu unit's defaults; substitute the effective paths if customized:

```sh
sudo systemctl stop netcontrold.service
sudo target/in-place-upgrade/x86_64-unknown-linux-gnu/debug/netcontrol-state-convert \
  --state /var/lib/netcontrol/native-state.json \
  --services-state-dir /var/lib/netcontrol/services
```

No `--apply` means **preview only**: JSON lists exact snapshot locations, removed
rule counts and affected file paths. It may create adjacent lock files, but does
not change source state or create a backup bundle. Reports can contain transaction
IDs/file paths; keep them private. The main journal's original checksum must be
valid. Inputs and immediate parent directories must be private, owned by the
invoking user (normally root), and free of symlinks; files cannot be hard-linked.
Do not change permissions blindly or share state/backup contents.

Conversion refuses active core transactions, native `intent.json`, incomplete
adoption, scope/configuration mismatches, invalid history/unknown fields, duplicate
JSON keys and **any non-empty `policy_rules` array**, including historical ones.
Do not bypass these checks. Review/decommission current source routing with the
previous binary; non-empty archived rules need a separately reviewed conversion
plan, not history deletion. View filters/normal firewall policy are unrelated.

After reviewing a fully valid empty-rule preview, use a **new** backup directory:

```sh
sudo target/in-place-upgrade/x86_64-unknown-linux-gnu/debug/netcontrol-state-convert \
  --state /var/lib/netcontrol/native-state.json \
  --services-state-dir /var/lib/netcontrol/services \
  --apply --backup-dir /var/lib/netcontrol/policy-removal-backup
```

Type `CONVERT` to confirm; empty/other input cancels. `--apply --yes` is an explicit
unattended confirmation; never put it on an unreviewed command. Without
`--backup-dir`, apply chooses a unique sibling directory beside the main journal.
An existing backup directory is refused rather than reused/overwritten.

The tool holds the normal journal/native locks through confirmation and apply.
It converts only `desired`, every transaction's `previous`/`candidate`, native
`ownership.json`'s `committed_config`, and optional `adoption.json`'s `config` and
`ownership_before.committed_config`. Native operational snapshots are re-encoded
using the current operational model. Other fields, credentials, service counters,
Ethernet/IPv6 recovery evidence and key material are not edited. Transaction IDs,
revision identifiers, statuses, provenance and timestamps remain; archived configuration
payloads are intentionally converted, with exact originals retained in backup.
The separate explicit `--date-revisions` operation described above additionally
rewrites revision identifiers/references; its manifest operation is `date-revisions`.

Before replacing any source file, the private bundle contains `manifest.json`,
numbered `*.original` byte-for-byte backups and `*.converted` replacements, with
SHA-256 values and absolute original paths. Files are 0600 and the bundle 0700;
files and directories are synchronized. Publication uses adjacent staging plus
atomic rename per file, **not an atomic transaction across all files**. A
`completed` marker is written only after all replacements have been synchronized.

If conversion errors/is interrupted or the marker is missing, **do not start the
daemon or rerun upgrade blindly**. Preserve the whole bundle; inspect its manifest
privately and restore **all** numbered originals to their recorded paths with
0600 permissions from the stopped/offline state, then use the matching previous
binary. Never restore only the main journal or recompute hashes to force loading.
Adjacent `.conversion-*` staging files from interruption are not live state; keep
them for inspection. Backups are never automatically deleted. There is no automatic
multi-file rollback or boot recovery in this operator tool.

After successful conversion, keep the bundle and run the ordinary `bash upgrade.sh`
from this fixed checkout. If systemd warns about changed units, first run
`sudo systemctl daemon-reload`. Since the service was stopped, explicitly start it
after deployment with `sudo systemctl start netcontrold.service`, then inspect
status/journal, API data, saved configuration and connectivity. The tool itself
does not deploy a binary or prove appliance startup/network health.

## Native link diagnostics prerequisites

Linux native mode continuously collects qdisc/socket diagnostics and bounded
plaintext TCP headers in Rust; no external collector or eBPF runtime is required.
Ubuntu `install.sh` and full `upgrade.sh` run the shared
`configure_link_diagnostics` before provisioning/replacing the daemon. It loads
`af_packet`, `inet_diag`, `tcp_diag` (built-in implementations are valid) and
persists those names in root-owned mode-0644
`/etc/modules-load.d/netcontrol-link-diagnostics.conf`. Symlink/non-regular
targets are refused; unrelated module files are preserved. Missing modules,
commands or persistence errors abort deployment before daemon replacement.
Already-loaded modules/host prerequisites are not rolled back on later failure.
`--build-only` does not load modules or modify the host.

Kernel requirements are `CONFIG_PACKET`, `CONFIG_INET_DIAG`,
`CONFIG_INET_TCP_DIAG`, routing-netlink qdisc statistics and IPv4/IPv6 socket
diagnostics. The existing root daemon needs CAP_NET_RAW; entering a separate
network namespace also needs appropriate SYS_ADMIN permissions. Restricted
containers/capability overrides must allow the corresponding sockets/setns.
Neither script enables unprivileged BPF, installs BCC/bpftrace/ss/tc collectors,
mounts tracefs/bpffs, or weakens AppArmor/lockdown. No reboot is normally required.
No API or collector-side host sysctl/module mutation is added.

Other deployment paths (signed packages, HTTPS self-updates, OpenRC/manual binaries)
require operator-provided kernel support/modules. Missing support produces an
explicit unavailable diagnostic sample with retries, not a healthy zero, service
crash or configuration-write lock. Verify with authenticated
`GET /api/v1/statistics/link-diagnostics` or
`show statistics link-diagnostics`, and generate real traffic. Runtime collection
is approximately one second; MQTT retains its configured publication interval.
Do not treat lack of TCP sockets on a forwarding router as a missing collector:
local TCP diagnostics and forwarded packet-header coverage are distinct.
See the [canonical measurement/limits contract](../FRONTEND_SPEC.md#native-link-diagnostics).

## Conntrack host prerequisites

Native host installation captures all nine supported conntrack tuning values
into owned configuration before console takeover. Normal saved-host startup,
including source and HTTPS upgrades, preserves/reapplies existing saved values
and captures/claims every missing tuning key. This is mandatory ownership,
not automatic performance tuning or replacement of operator-selected values.
See the [scopes/ranges and startup contract](../FRONTEND_SPEC.md#conntrack-limits-and-timeouts).

Captured originals remain in private native ownership state for rollback.
Missing-key startup additions use a durable verified system transaction,
advancing the configuration revision once with no confirmation timer.
Repetition with all nine keys owned does not recapture or create a revision.
Interrupted claims recover before a new claim; failures preserve the intent/
previous configuration under existing recovery semantics. A pending transaction
blocks a missing-key claim instead of being overwritten or confirmed.

Missing, unreadable, unwritable or unsupported live tuning values abort takeover/
startup explicitly; correct the kernel prerequisites or values from an independent
console and retry. Do not reset state, delete history or clamp values to bypass
failure. Build-only performs no capture or ownership changes. Simulator and
explicit lab namespaces do not auto-own. Removing a tuning key restores its
original, but native host restart captures/owns it again. Later external sysctl
writes to owned values are drift, not new configuration; boot reconciliation
reapplies saved values. No unrelated sysctl files/services are removed.
The fresh installer verifies the downloaded daemon advertises
`conntrack-tuning-ownership`; a release lacking this required host contract
is rejected instead of silently installing without ownership capture.

The Ubuntu fresh installer and full development upgrade load `nf_conntrack`,
apply and read back these host-network-namespace settings before provisioning
or replacing the daemon, and persist them across boot:

| Setting | Value | Purpose |
| --- | --- | --- |
| `net.netfilter.nf_conntrack_acct` | `1` | Per-direction packet/byte accounting for new connections |
| `net.netfilter.nf_conntrack_checksum` | `1` | Validate incoming checksums during connection tracking |

Root-owned, mode `0644` files are installed at
`/etc/sysctl.d/90-netcontrol-conntrack.conf` (the two settings) and
`/etc/modules-load.d/netcontrol-conntrack.conf` (`nf_conntrack`), so systemd can
load the module before boot-time sysctls. These Netcontrol-owned files are
replaced on each install/full upgrade; symlinks and non-regular destinations
are refused. Unrelated configuration files are not rewritten. Later-sorted
operator sysctl files can override these settings at boot; resolve conflicts
deliberately and check the effective values after reboot.

`kmod` supplies `modprobe`; `procps` supplies `sysctl`. Fresh installation installs
both. Existing installations need both available before a full upgrade; the
upgrade does not install packages. Missing commands/module/kernel support,
failed writes/readback or persistence errors abort before daemon replacement or
fresh provisioning. Host changes are not a multi-file/kernel transaction: a
failed setup can leave already-applied settings or a configuration file, and
later deployment failure does not undo these prerequisites. Inspect the error
and retry after correcting it. Do not unload conntrack or flush connections as
recovery. Saved desired configuration, credentials and revision history are not
reset by this setup.

Accounting is not retroactive. Existing entries can retain null counters until
they expire naturally; generate new traffic to verify counters. It adds
per-connection memory overhead. No table flush or reboot is needed for new
connections to receive accounting after successful setup. Verify on the host:

```sh
sysctl net.netfilter.nf_conntrack_acct net.netfilter.nf_conntrack_checksum
```

The profile leaves table capacity/hash sizing, timeouts, TCP loose/liberal
tracking policy, automatic helpers, event delivery and timestamp extensions
unchanged. Capacity/timeouts require workload and RAM sizing; events/timestamps
are not needed by the current dump-based API. It never enables automatic
helpers or relaxes TCP validation. Other deployment paths and isolated network
namespaces require explicit operator setup in the appropriate namespace; the
read-only connections API never changes these settings itself. No package,
daemon-startup, factory-reset or browser hook is added by this shell setup.

## Ubuntu Self-Upgrade

Optional self-upgrade supports Ubuntu amd64, root-run `netcontrold.service`,
and the Linux host appliance backend only. It downloads a specific GitHub release
from an operator-configured repository; requests cannot supply URLs, repositories,
keys, tokens, installation paths, scripts or force/downgrade flags. This is a
daemon-binary update, not an OS/package update or `.ncpkg`/OpenRC installation.
It does not build source, invoke Git/APT, replace the main service unit, or reset
configuration, credentials, keys or revision history. There is no approved
release baseline or published update channel established by this change.

### Trust and Bootstrap

Ubuntu self-updates use the fixed GitHub repository over verified HTTPS, **without
publisher signatures**. SHA-256 checks consistency with the same-source manifest,
not independent authenticity. Compromise of the trusted GitHub repository/account
can supply an accepted executable. This user-selected trust model does not change
the separate signed `.ncpkg` package format.

Fresh `install.sh` and source `upgrade.sh` runs automatically create or validate
root-owned mode `0600` `/etc/netcontrol/updates.json` and enable
`NETCONTROL_UPGRADE_CONFIG=/etc/netcontrol/updates.json` in the managed service
drop-in. Source upgrades run the staged new daemon's bootstrap **before stopping
the previous service**; bootstrap failure aborts replacement. The helper is:
`netcontrold --configure-updates /etc/netcontrol/updates.json`. It exits without
starting a daemon, fetching releases or changing saved networking. It creates
the following defaults only when the file is absent:

```json
{
  "repository": "mayberryjp/firewall_backend",
  "token_file": null
}
```

For private repositories, `token_file` is an absolute path to a root-owned mode
`0600` file containing a GitHub token with read-only repository release access.
Never include its value in API requests, URLs, documentation or logs. Public
releases need no token. Configuration/token ancestors must be root-owned,
not writable by other users and not symlinks. Do not put them in temporary or
user-writable directories. Unknown configuration fields are rejected.

Existing valid configuration is preserved byte-for-byte, including custom
repository/token paths. Existing invalid, unsafe, symlink or hard-linked files
are rejected, not reset. The current schema contains only `repository` and
optional `token_file`: remove a former `public_key` field explicitly before
deployment; do not delete unrelated key files or change a pending worker's
configuration. Finish/recover active upgrades using their matching binary first.
No signing key, signature asset or key-generation setup is needed.

Manual/custom deployments can set `--upgrade-config PATH` explicitly; a command
line value takes precedence over the service environment. The managed drop-in
does not replace existing unit arguments/state paths. Restart from an independent
OS SSH session/local console. Invalid/unsafe configuration fails startup
explicitly. Without the option/environment, installation stays disabled (but
release discovery works independently). A simulator/lab namespace cannot enable
installation. `--build-only` makes no service/configuration changes. Keep `kmod`
and `procps` installed. Successful API upgrades apply/persist the same conntrack
accounting/checksum prerequisites as the shell paths before binary replacement;
those host prerequisite changes are not rolled back on later failure.

### Release Assets

Public software versions are canonical `yyyy.mm.dd.iteration`: a real UTC date,
zero-padded month/day, and iteration 1..4294967295 without leading zeroes.
The embedded `RELEASE_VERSION` in [version.rs](../crates/netcontrol-core/src/version.rs)
is generated by [the build script](../crates/netcontrol-core/build.rs). The
immutable [seed](../crates/netcontrol-core/release-version) starts at
`2026.10.30.6` on its first default-branch commit; a later UTC commit day starts
at iteration 1. Each following first-parent commit advances the iteration,
including docs-only commits. Dates use the commit's UTC timestamp, not CI
completion time; retries/detached checkouts produce the same version. Backward
dates, overflow, changed seed, missing Git and shallow/history-free builds fail.
Uncommitted edits retain HEAD's version. Before the seed's initial commit only,
the new seed is an explicitly warned development label, not a published release.
Do not manually bump the seed or source constant for later tasks.
Cargo's three-part package version remains internal. Use the compiled version
from the daemon being published. No prerelease/build suffix or `v` prefix is accepted in
manifests/API bodies; the GitHub tag adds `v` to that exact version.

Build the daemon as a static amd64 Linux musl executable and use the package
tool's offline asset builder on the publishing machine:

```sh
daemon=target/x86_64-unknown-linux-musl/release/netcontrold
version="$("$daemon" --version)"
version="${version#netcontrold }"
netcontrol-package build-update \
  --daemon "$daemon" \
  --version "$version" \
  --output-dir ubuntu-update-assets
```

The output directory must not already exist. The command validates the static
ELF and creates exactly these assets; it does not upload, tag or release:

- `netcontrold-ubuntu-amd64`: executable, maximum 256 MiB.
- `netcontrol-ubuntu-amd64.json`: strict manifest, maximum 4096 bytes, containing
  `schema: 1`, `version`, `target: "ubuntu-amd64-systemd"`, numeric `size` in bytes
  and lowercase hexadecimal `sha256`.

No `.sig` is produced or required. `build-update` has no signing-key argument.
CI automatically retains these assets as `netcontrol-release-<commit>` and
publishes them for each validated default-branch commit. Optional manual
development uploads remain `netcontrol-ubuntu-updates-<commit>`.

The [automatic release workflow](#automatic-builds-and-releases) publishes those
two files together as a stable release in this repository. A different configured
repository still needs matching published releases. The daemon uses
GitHub's HTTPS release/asset API, including private-release authentication when
configured. It checks the tag, unique asset names/sizes, manifest version/target,
binary size/digest/ELF, replacement `--help` support for `--upgrade-config` and
exact embedded `--version` match before installation. HTTPS certificate verification stays enabled; credentials
are sensitive headers, not URLs, and are not forwarded to a different redirect
host. Requests have 15-second connect and 300-second per-request total timeouts,
at most five HTTPS redirects and bounded response bodies. No release is
published by enabling this feature.

### Request, Status and Recovery

Use an API key with `system.upgrade` to submit JSON:

```http
POST /api/v1/system/upgrade
Authorization: Bearer <API_KEY>
Content-Type: application/json

{"version":"2026.10.29.2"}
```

`202` acknowledges a durable queued job, not successful verification/installation.
`Location` is `/api/v1/system/upgrade`; poll `GET` there with `state.read`.
The API retains the latest job only. It exposes `last_successful_version`, not
a claim about the currently running binary: manual deployments can change that
binary. The current embedded build version is saved at `desired.software.version`
in API state. Requests at or below either the running version or last successful
API-upgrade version are rejected. There is no force/downgrade/cancel endpoint.
Unknown/duplicate JSON fields, malformed versions or query parameters are `400`;
invalid keys `401`, missing permission `403`, unsupported methods `405`, active
job/transaction or non-newer version `409`, disabled/preparation failure `503`.
Asynchronous errors appear in job status, not a later HTTP error from the POST.

### Daily Release Discovery and Configuration Versions

The daemon checks GitHub's latest published stable release at startup and every
24 hours by default, asynchronously and without installing it. Without installation
configuration it uses `mayberryjp/firewall_backend` anonymously; configured
self-upgrades supply their fixed repository and optional private token.
`--disable-release-checks` explicitly disables scheduled/manual discovery,
not a configured installation manager. No browser-supplied
repository/token/URL is accepted. HTTPS requests refuse redirects, use a 10-second
connect/30-second total timeout and limit JSON to 1 MiB. Tags must be canonical
`vyyyy.mm.dd.iteration`; errors (including no published release or rate limiting)
are logged and saved, not turned into "no update".

To check immediately without restarting or installing anything, use authenticated
`POST /api/v1/system/upgrade/check` with `system.upgrade`, no query and an empty
body. `202 {"status":"check_requested"}` queues work on the same single-flight
worker; `Location: /api/v1/revisions/latest` identifies where to read
`config.software` with `state.read`. The previous result remains until completion.
An already queued/running manual or scheduled check returns `409`; explicitly disabled
or unavailable checking returns `503`. No repository/token/version override is
accepted. The daily timer is unchanged; shutdown cancels outstanding checks.
This action neither downloads assets nor invokes the installation path.

The master configuration's daemon-managed `software` object saves running
`version`, nullable `repository`, `latest_version`, `update_available`,
`last_checked_at` and `error`. Null availability means disabled, pending or failed,
distinguished by repository/time/error; it never means up to date. Metadata is
reset to the running build at startup and atomically refreshed without a
configuration revision or network apply. Upgrades validate binary/manifest integrity
separately. No real release publication/discovery or appliance upgrade is implied
by tests. See [field/UI details](../FRONTEND_SPEC.md#46-software-version-and-daily-release-checks).

Configuration revision IDs independently use the same UTC date format. Initial
configuration and each new UTC day's first confirmation allocate iteration 1;
same-day confirmations increment it. Copy server-issued strings for conflict
checks and history cursors; use `committed_revision` on confirmed transactions
rather than adding one. Backward UTC correction retains the saved revision date
and advances its iteration, allowing submission/confirmation/restore and restart
without rewriting history. A newer UTC date beyond that high-water mark starts
iteration 1. Actual commit timestamps still use corrected UTC; iteration exhaustion
fails explicitly and rollback remains available. Keep the host UTC clock accurate;
the configured display/host timezone does not affect allocation. This does not
relax the separate software-build rejection of regressed Git commit dates.

Current network journals use `netcontrol-rust-state-v2`. Numeric-revision v1
journals are incompatible, rejected unchanged, and are not converted by the
default policy-rule-removal operation. Use the explicitly authorized
[offline date conversion](#offline-date-revision-state-conversion) before
deploying this state contract over a v1 journal, with private backups; do not
delete/reset data or recompute checksums to force loading. No automatic migration
or compatibility window is provided. Frontend and backend must deploy the new
string-revision contract together.

The original daemon must be the service's `MainPID`, and its effective `ExecStart`
must directly name the current regular root-owned executable. New configuration
transactions/actions, including configuration-SSH writes and DHCP retry, are
blocked with `409` while a job is active; reads and existing protocol workers
continue until restart. No active configuration transaction may be interrupted
by acceptance. Do not run other installers/upgraders concurrently: shell/package
tools do not share this API's maintenance gate.

Private state lives at `/var/lib/netcontrol-updates`: latest `job.json`, copied
helper/configuration, candidate, previous executable and readiness information.
Downloaded release binaries remain limited to 256 MiB. Installed source/debug
executables can be larger: readiness hashing and local helper/backup/recovery
copies stream through a 64 KiB buffer rather than applying the download cap or
loading the entire file into memory. Allow disk space for multiple full local
copies as well as downloaded candidates; staging/backup failure does not
intentionally replace the installed executable. An independent transient
systemd worker verifies/downloads first, applies conntrack prerequisites, durably
backs up the executable, records installation intent, stops the daemon, atomically
replaces the binary beside its existing destination, and starts the same service.
The replacement must report its initialized PID/digest and remain the same active
PID for at least five seconds within the readiness budget. This is startup
readiness, not an independent proof of management-path or packet connectivity.

Before accepting the first job, the API installs/enables
`netcontrol-upgrade-recovery.service` plus the owned
`50-netcontrol-upgrade-recovery.conf` dependency drop-in. Differing existing owned
units/drop-ins are refused; other operator drop-ins and `ExecStart` are preserved.
The recovery helper remains separate from the replaced binary. On boot, recovery
runs before and is required by the daemon. An interrupted pre-install job fails
without binary replacement; interrupted install/check phases restore the
digest-verified previous executable. Recovery failure blocks startup and requires
local-console intervention. On ordinary replacement/readiness failure, the worker
attempts the same binary restoration and restart. A corrupt backup is not installed.

Job statuses: `queued`, `downloading`, `installing`, `checking`, `succeeded`,
`failed`, `rolled_back`, `recovery_required`. Only the first three terminal
outcomes (`succeeded`, `failed`, `rolled_back`) release the maintenance gate;
`recovery_required` does not. Treat API/SSH disconnection during restart as
expected, reconnect and poll the accepted job instead of resubmitting blindly.
Inspect `journalctl -u netcontrol-upgrade-worker.service` and the main/recovery
service journals locally; review them for sensitive details before sharing.

Binary recovery does **not** undo persisted-state changes, guarantee that an
older binary can read newer state, restore network connectivity, or replace
consistent protected backups. Publishers/operators must review the release's
state/deployment contract and test recovery before approving deployment. Never
delete state or flush connections to force an update. Automated systemd restart,
boot/power-loss, authenticated release-download and frontend acceptance still
require a disposable Ubuntu VM; container build/unit/filesystem tests do not
prove these behaviors. See the [current journal](journal/2026-10-29.md#automatic-github-https-updates)
and [original recovery design](journal/2026-10-24.md#signed-ubuntu-self-upgrade).

## AppArmor disablement

Fresh `install.sh` prepares AppArmor disablement before downloading the release
or provisioning Netcontrol, without requiring a reboot to continue.
Full source `upgrade.sh` uses the same policy after
building and before kernel/service setup, old-daemon shutdown or binary replacement.
This deliberately removes mandatory-access-control
confinement, not a security improvement. Use a local console and take a protected
snapshot first. All packages, profiles and caches remain, including AppArmor,
`ubuntu-server-minimal` and required libraries. No custom kernel is installed.

The installer requires a supported GRUB layout: `update-grub`, regular
`/etc/default/grub` and `/boot/grub/grub.cfg`, and non-symlink configuration/
cleanup paths. It writes root-owned mode-0644
`/etc/default/grub.d/99-netcontrol-apparmor.cfg`, appending `apparmor=0` to
`GRUB_CMDLINE_LINUX`, runs `update-grub` and checks every generated
`linux`/`linuxefi`/`linux16` command ends its explicit AppArmor parameters with
`apparmor=0`. A generation/readback failure restores the prior drop-in (or removes
the new one) and aborts; inspect generated GRUB output before rebooting.

If `/sys/module/apparmor/parameters/enabled` reports `Y`/`1`, or a readable
kernel LSM list includes AppArmor, either script **continues deployment with a
visible warning**. Reboot manually from a local console after Netcontrol is
installed to apply `apparmor=0`; this reboot may be deferred and no installer
or upgrade rerun is needed. There is no automatic reboot, interactive reboot
confirmation or claim that stopping the service disables running kernel
enforcement. Existing confinement may remain active until reboot.
The live parameter may also report `N`/`0`, or the AppArmor module may be absent.
Unknown/missing module parameters, unsupported boot layouts and unreadable
state still fail explicitly.

Both scripts use the shared preparation regardless of whether AppArmor is active:

- Stops/disables and persistently masks `apparmor.service`, including an absent
  unit, verifying inactive/failed state and persistent `masked` enablement.
- Preserves all packages, profiles, caches and APT preferences. AppArmor setup
  performs no package queries, purge, autoremove, pin writing or profile cleanup.
  Existing APT preferences are left untouched, including any previously created
  `99-netcontrol-no-apparmor` file. No APT/dpkg tools are required by this helper.

Actual configuration/inspection errors abort deployment; an active kernel
requiring a later reboot is a warning, not an error. Completed boot/service/package/file changes
are not transactionally rolled back. Repeating preparation is supported; an
already-disabled kernel does not bypass boot/live-state and mask verification.
An earlier installer that reports `Refusing collateral AppArmor dependency
removal: ubuntu-server-minimal` has stopped before purge, boot preparation and
binary replacement. Use the updated disable-only scripts rather than forcing
package removal; complete deployment first and reboot afterward when convenient.
Build-only runs, HTTP/automatic HTTPS upgrades, signed packages, reset and
standalone hardening do not establish this policy. The persisted mask/GRUB
setting remains across ordinary reboots, but a root user, direct package
installation, custom boot entries or a replacement bootloader can override it.
There is no daemon-wide AppArmor worker or guarantee against privileged overrides.
This is disablement, not removal or an absolute promise of permanent absence.

## Ubuntu prebuilt installation (amd64)

The repository provides [install.sh](../install.sh) for an internet-connected
Ubuntu amd64 systemd host. It installs the prebuilt static musl binary from the
latest published stable GitHub Release, not source code or temporary CI artifacts. No
Rust, Cargo, compiler, libclang or build headers are installed on the appliance.

No CI run ID, GitHub CLI/login, artifact upload or workflow dispatch is required.
Fresh installation stops/disables and persistently masks installed
`snapd.service` and `snapd.socket` during service setup, before appliance network
provisioning. It verifies `UnitFileState=masked` and inactive/failed active state;
inspection, stop/disable, mask or verification failures stop installation.
Already-masked units are explicitly stopped; absent units are skipped.
No Snap package or data is purged, and separate Snap application units are not
explicitly stopped. Snap management/installation and refreshes are blocked;
review Snap-dependent workloads before proceeding. Fresh installation also
disables automatic APT checks, downloads and installations, **including security
updates**, using the same verified timer/service masks and periodic/shutdown
configuration described under [automatic APT updates](#automatic-apt-updates).
Manual APT operations (including installer dependency setup) remain available,
as do Netcontrol release checks. Schedule manual OS patching. Running APT jobs
are not forcibly stopped; an active job fails verification, requiring completion
and retry. This is not a full invocation of the optional purge profile.

From a local console, ensure Ubuntu has internet addressing, a default gateway
and working DNS. If `curl` or trusted CA certificates are missing, install them:

```sh
sudo apt-get update && sudo apt-get install --no-install-recommends -y curl ca-certificates
```

Download and inspect the installer before running it as root:

```sh
curl --proto '=https' --tlsv1.2 -fL https://raw.githubusercontent.com/mayberryjp/firewall_backend/main/install.sh -o /tmp/netcontrol-install.sh
# Inspect /tmp/netcontrol-install.sh, then:
sudo bash /tmp/netcontrol-install.sh
```

Downloading fully before execution prevents running a partial response. For a
pinned installer replace `main` in its URL with the reviewed source commit.
The command downloads the script currently on GitHub, not unpushed local edits.
Public HTTPS access to the repository, release API, assets and tagged source is
required; this public-release installer has no private-repository login flow.

The installer installs `ca-certificates`, `python3`, `procps`, `kmod` and `curl`
through APT. Python is used only for installer metadata/binary validation, not
as a runtime networking service. It resolves GitHub's latest stable release
once, rejecting drafts/prereleases, invalid calendar tags and missing, duplicate
or foreign asset URLs. All subsequent downloads are pinned to that version:

- `netcontrol-ubuntu-amd64.json` and `netcontrold-ubuntu-amd64` from the release.
  The manifest must match schema 1, the selected version and
  `ubuntu-amd64-systemd`, with exactly the current fields. Manifest size is at
  most 4096 bytes; binary size is 64 bytes..256 MiB. Duplicate fields, invalid
  types, wrong size/SHA-256 and non-amd64 ELF binaries are rejected.
- `packaging/native/netcontrold.service` from the same immutable release tag's
  source over HTTPS, not from moving `main` or a different release.

Only after verification is the binary executed to check its compiled version
and required provisioning/service options. It is installed at
`/usr/local/sbin/netcontrold`. No installation arguments are required with a
local terminal. The downloaded daemon's `--plan-network FILE` wizard lists every
physical Ethernet port (excluding Wi-Fi/virtual/loopback links) and existing
802.1Q VLAN. At least one physical Ethernet port is required, not two.
It offers additional VLAN creation with explicit name, parent and ID 1..4094;
parents can be physical ports or listed VLANs, including nested VLANs.
Tagged WAN and LAN may share one unaddressed physical trunk.

The wizard then reviews every listed interface:

- Select `wan`, `lan` or `unassigned`; there is no automatic WAN choice.
  One or more WANs and at least one LAN are required.
- Assigned links use DHCPv4 or static IPv4. Unassigned links have no IP and
  remain up for use as trunks. All planned links start at MTU 1500.
- Static addressing requires a canonical usable IPv4 host/prefix, 1..32,
  excluding unspecified, loopback, link-local, multicast/reserved, and subnet/
  broadcast addresses (the latter checks apply below /31). Static WAN also
  requires a different usable on-link gateway and 1..8 unique IPv4 DNS servers.
- Select the management LAN, which must have a private static IPv4 host/prefix,
  8..30 entirely within RFC1918 space. Other LANs may use DHCP clients, not DHCP
  servers. Overlapping static subnets, invalid VLAN identity/parents, duplicate
  parent/ID pairs and cycles are rejected.
- Review the full JSON summary and starter firewall warning; only explicit
  `yes` authorizes network takeover. Empty confirmation, `no` and EOF cancel.
  Field errors are prompted again; invalid combinations retain all selections.
  Choose one listed interface to edit (its previous answers become defaults),
  or leave the edit selection empty to correct only management. Dependencies
  and release downloads occur before the wizard, but
  AppArmor/service/network configuration waits until approval.

Example single-port topology (all names/addresses synthetic):

```text
enp1s0: unassigned, no IP
wan20: VLAN 20, parent enp1s0, WAN, DHCPv4
lan50: VLAN 50, parent enp1s0, LAN, static 192.168.50.1/24, management
lan60: VLAN 60, parent enp1s0, LAN, static 192.168.60.1/24
```

### Installer network plan

For unattended installation use a reviewed private JSON file and explicit
approval; interactive `--network-plan FILE` displays the plan and asks for
`yes`. The old installer `--wan`, `--lan` and `--lan-address` flags are rejected.

```sh
sudo bash /tmp/netcontrol-install.sh --network-plan /root/network-plan.json --yes
```

Plan schema: at most 64 KiB, 1..64 `interfaces`; existing core firewall/interface
limits also apply. `management_interface` and `interfaces` are required.
Each entry requires `name`, `role` and `ipv4`; `vlan` is null/omitted for Ethernet
or `{parent:string,id:integer}` for VLAN. Names use the normal 1..15-byte Linux
interface-name contract. IPv4 uses exactly one of `{"method":"none"}`,
`{"method":"dhcp"}`, or `{"method":"static","address":"CIDR","gateway":null,"dns":[]}`.
Static `address` and `dns` are required; omitted/null gateway means none, but a
static WAN must specify one. LAN gateways are forbidden. Unknown fields, kinds,
addressing methods and non-IPv4 values are rejected, not ignored.

For example, a static tagged WAN and management LAN on one physical trunk:

```json
{
  "management_interface": "lan50",
  "interfaces": [
    {"name":"enp1s0","role":"unassigned","vlan":null,"ipv4":{"method":"none"}},
    {"name":"wan20","role":"wan","vlan":{"parent":"enp1s0","id":20},"ipv4":{"method":"static","address":"198.51.100.2/24","gateway":"198.51.100.1","dns":["192.0.2.53"]}},
    {"name":"lan50","role":"lan","vlan":{"parent":"enp1s0","id":50},"ipv4":{"method":"static","address":"192.168.50.1/24","gateway":null,"dns":[]}}
  ]
}
```

Include every discovered physical Ethernet port and existing VLAN, preserving
each existing VLAN's name/parent/ID. Use the actual name (`lan50`, not
`lan50@enp1s0`). Existing topology is checked before takeover and again against
the imported baseline. New names must not collide with any live link. Unsupported
existing VLAN parents require console correction before installation. Dynamic
DHCP subnet conflicts and reachability cannot be established by static validation.
DHCP uses the normal in-process worker on Ethernet or VLAN. WAN default routes,
whether static or DHCP, use metrics 100, 200, ... in WAN plan order (ignoring
LANs/unassigned trunks). Lower metrics are preferred; no health-based failover
or load balancing is configured. LAN DHCP clients use metric 600 but
`use_default_route:false`, preventing a LAN router from overriding WAN preference.
Other DHCP options are defaulted. Multiple static WANs require distinct,
nonoverlapping subnets just like other static interfaces.
No WAN lease or successful internet probe is required to commit.

The plan replaces imported addresses, routes, DNS and firewall, preserving captured
kernel ownership and system/software metadata. Other imported Ethernet links
(such as Wi-Fi/veth outside physical discovery) are left down, unassigned and
unaddressed; omitted imported virtual topology is removed from desired state.
The starter input policy trusts **all LANs**, not only the management LAN;
HTTP binds only to the management IPv4 on port 8080, SSH stays localhost:2222.
Forwarding allows new traffic only from each LAN out any selected WAN; other
new forwarding, including between LANs, is dropped. WAN input permits only
DHCP UDP/68 when configured; loopback and established/related replies remain
implicit. `allow_all_icmp` is false. IPv4 masquerade on every WAN uses static LAN subnets;
if a LAN uses DHCP, its subnet is unknown so masquerade has no source filter,
with ingress/egress forwarding policy still enforced. No DHCP/DNS server,
IPv6 setup, multi-WAN failover, Wi-Fi association, bridge, bond or PPPoE wizard
is provided. Configure additional supported features through the controller.
All switches/peers must already have matching VLAN tags; installation does not
configure the upstream switch or test physical connectivity.

Use the daemon's `--check-network-plan FILE` to validate the plan against this
host without takeover and print the management IPv4; `--provision-network FILE`
with `--backend linux --appliance` performs initial-only provisioning. The
installer requires a release advertising all three plan options and fails
explicitly for a release without them. Reset and source upgrades keep their
separate contracts; configured journals are never overwritten by initial setup.
There is no
source-build fallback or `--ref` option. No checkout is needed.
Checksums detect corruption; authenticity relies on the reviewed source and
verified HTTPS to the trusted GitHub repository/account, not an independently trusted
publisher signature. This is not a signed `.ncpkg` installation.
An absent release, missing assets/tagged service source, GitHub rate limiting,
exhausted transient download failures, permanent HTTP/TLS failures or invalid contents cause explicit errors, never a fallback
to a CI artifact or source build. HTTPS redirects are restricted to HTTPS;
downloads retain size limits. Each file has at most five attempts with five
seconds between retries, a 30-second connection timeout and a one-hour limit
per attempt (at most about five hours per file). A transfer averaging less than
1 byte/s for five minutes is retried rather than waiting for the full limit.
Slow transfers that continue making progress are not rejected merely for
falling below 1 KiB/s.
Transient DNS/connection/interrupted-transfer errors and HTTP
408/429/500/502/503/504 are retried; missing assets and certificate-validation
errors fail immediately.
Download progress and retry warnings remain visible throughout the download,
including slow transfers and resumed binary attempts.

The version-pinned binary resumes from its partial file between attempts.
If the server refuses ranges, discard that partial file and retry from zero
within the same attempt limit. Metadata, manifests and service files restart
from zero on each attempt, so a partially fetched latest-release response is
never combined with a different response. Downloads are promoted from `.part`
files only after curl succeeds and the size bound is checked; all existing
manifest/size/SHA-256/ELF/compiled-version checks still apply before installation.
Incomplete downloads are not retained across invocations. Completed, verified
binaries are retained in `/var/cache/netcontrol-installer` so rerunning after a
console setup failure does not download the same binary again. The cache is
root-owned mode 0700, with mode-0600 single-link regular files; symlinks, unsafe
permissions and concurrent cache preparation are refused explicitly.

Every invocation still selects the latest published release and downloads its
manifest and tagged service file over HTTPS. A cached binary is reused only when
its manifest exactly matches the newly fetched manifest and its size, SHA-256
and amd64 ELF header pass verification again. Compiled-version and current
feature checks run before setup. A corrupt cache produces a warning and a fresh
download; a changed release replaces the cached binary after validation.
There is no offline fallback to an older release.

Only one binary and its manifest are cached (at most 256 MiB plus 4 KiB); no
version archive, network plan, credentials or appliance data is cached. The
cache survives both setup failure and successful installation. Interrupted
cache writes are revalidated on the next invocation, never executed unchecked.
APT/prerequisite stages and the console wizard run again. Retry remains limited
to fresh installations: existing appliance state/environment still cause
refusal; do not delete them to force setup to restart.
To discard only the installer cache, first ensure no installer is running:

```sh
sudo rm -f -- /var/cache/netcontrol-installer/netcontrold /var/cache/netcontrol-installer/manifest.json
```

CI artifact expiry
does not govern installation. The removed `--run-id` option is rejected.
Existing automated publication checks and distribution licensing obligations
remain unchanged; the installer does not publish or dispatch builds.
An already running daemon causes an explicit stop-and-retry error; the script
does not stop it for you. It installs the systemd unit and private directories
described below, provisions the appliance and starts/enables it. Existing
appliance journals and appliance environment files cause explicit refusal; they
are never removed to force a reinstall. A failed initial capture can leave only
`/var/lib/netcontrol/native-state.json.lock`, before any journal was saved.
When both the journal and appliance environment are absent, the installer may
reuse that lock file only if it is root-owned, mode 0600, empty, regular, not
symlinked, singly linked and currently unlocked. It checks the existing lock
with `flock` (Ubuntu's `util-linux`); missing tooling or a failed lock check
stops installation. The file is never removed or replaced, and the daemon still
acquires its own exclusive lock before reading/initializing state. An active,
unsafe or nonempty lock remains an explicit error. Do not delete state, lock
files or native recovery evidence to force retries. Existing compiler/toolchain
packages from prior source installs are not automatically removed.
The host must be running systemd, not merely have `systemctl` installed.
Before provisioning, it applies the persistent
[conntrack host prerequisites](#conntrack-host-prerequisites). The downloaded
installer remains self-contained; no checkout or extra helper script is needed.

### Sysstat collection

Fresh [installation](../install.sh) stops/disables and persistently masks
`sysstat-collect.timer` and `sysstat-collect.service`. This disables periodic
system activity accounting, including across reboot; historical performance
samples will no longer be collected by these units. Existing sysstat packages,
configuration and statistics files are preserved. Already-masked units are
stopped, and absent units are masked to prevent later package installation
from enabling them. Inspection/control failures, active units or nonpersistent
masks abort installation with diagnostics.

This policy applies only to the installer, not source upgrades, binary updates,
signed packages, hardening or reset. It does not disable fwupd, cron, other
sysstat units or custom collection jobs. Operators can explicitly unmask the
two units and re-enable the timer if collection is wanted again.

### MOTD cleanup

Fresh [installation](../install.sh) and full [source upgrade](../upgrade.sh)
remove standard Ubuntu message-of-the-day output before provisioning or binary
replacement. This is a mandatory host policy, including deletion of custom
content in the targeted locations. Review/save any wanted banners independently
before running either script.

- Stop/disable and persistently mask present `motd.service`, `motd-news.service`,
  `motd-news.timer`, `update-motd.service` and `update-motd.timer`. Already-masked
  units are stopped too; absent standard units are masked to prevent later
  package installs from starting them. Verify inactive/failed state for present
  units and persistent masks for every listed unit. Distribution-owned unit
  definitions and packages are not purged.
- Remove active `pam_motd.so` lines from regular files in `/etc/pam.d`, preserving
  comments, unrelated authentication/session modules and file ownership/mode.
  This disables PAM MOTD display and login-time generation, not OS SSH itself.
- Remove `/etc/motd`, `/etc/motd.dynamic`, `/etc/motd.d`, `/etc/update-motd.d`,
  `/etc/default/motd-news`, `/etc/cron.daily/update-motd`, `/run/motd`,
  `/run/motd.dynamic`, `/run/motd.d`, `/var/cache/motd-news`, `/usr/lib/motd.d`
  and `/usr/share/motd.d`, including generator/directory contents. Leaf symlinks
  are unlinked without removing their targets; unsafe parent-directory symlinks
  and non-regular/symlink PAM files cause explicit failures.

Cleanup is repeatable. Inspection, stop/mask, PAM writes or removal failures
abort deployment; host cleanup already performed is not rolled back by binary
recovery. It does not touch firewall state, credentials, `/etc/issue`, SSH
`Banner` settings or the embedded configuration SSH greeting.

Scope is **only the install and full source-upgrade scripts**. Build-only runs,
HTTP/automatic HTTPS self-upgrades, signed-package installation and standalone
hardening/reset do not add this policy. Later package/operator changes can
recreate PAM configuration or MOTD files; the next full script deployment cleans
them again. Arbitrarily named custom services or banners outside these standard
locations are not discovered or deleted.

### NTP ownership

Fresh [installation](../install.sh) and full [source upgrade](../upgrade.sh)
take ownership of standard OS network time synchronization before provisioning
or replacing the daemon. This applies even when Netcontrol NTP is disabled.
The shared installer helper stops/disables present units, stops already-masked
units, and creates persistent masks for all of these names, including absent units:

- `systemd-timesyncd.service`, `chrony.service`, `chronyd.service`;
- `ntp.service`, `ntpd.service`, `ntpsec.service`, `openntpd.service`,
  `busybox-ntpd.service`;
- `ntpdate.service`, `ntpdate.timer`, `ntpdate-debian.service`;
- `sntp.service`, `sntp.timer`, `ntpdig.service`, `ntpdig.timer`.

Loaded aliases (for example `chronyd.service` pointing to `chrony.service`)
are resolved to unique canonical units and stopped before disablement removes
alias links. Both standard names are still persistently masked and verified.
Identity lookup and genuine stop/disable failures remain fatal.

Each unit must report inactive/failed and `UnitFileState=masked`, not merely a
runtime mask. Package installation or reboot cannot start these masked units
unless an operator explicitly removes the masks. NTP packages, configuration,
drift files and firewall saved state are not deleted.

After stopping units, `pgrep` checks for remaining known timesyncd, chronyd,
ntpd, ntpsec, openntpd, ntpdate, ntpdate-debian, sntp and ntpdig processes.
It uses timesyncd's truncated Linux process name `systemd-timesyn`.
A remaining client, inspection failure, stop/disable failure, mask failure or
failed verification aborts deployment with diagnostics. Unmanaged clients are
not forcibly killed: disable their custom service, cron job or launcher and
retry. Arbitrarily named custom clients/launchers are not discovered or blocked;
operators must disable those independently. This is service ownership, not an
outbound UDP/123 filter, and does not restrict forwarded LAN NTP traffic.

Netcontrol `ntp.enabled` and `ntp.servers` are **not changed automatically**.
All integrations still default disabled. With NTP disabled there is no managed
network clock synchronization, which can affect TLS and other time-sensitive
operations as the clock drifts. Explicitly enable NTP and configure the intended
servers through normal confirmed configuration; the Rust client has no implicit
public pool/fallback and queries only those servers. Running does not prove
synchronization. Configuration rollback restores settings, not clock time.
Disabling Netcontrol NTP does not unmask or restart OS clients.

Fresh install supplies `procps` for `pgrep`; full source upgrades require it
already installed. Host masks remain in place after a later deployment failure
or binary rollback. The setup is repeatable and reapplies masks on the next full
script deployment.

`upgrade.sh --build-only`, HTTP/automatic HTTPS binary self-upgrades,
signed-package installation, manual/OpenRC deployments and standalone
hardening/reset do not establish this systemd policy. Existing appliances must
run the revised full source upgrade; binary self-upgrades retain masks already
installed. Other deployment paths require explicit operator takeover.

Verify on the actual appliance after deployment and reboot:

```sh
systemctl show systemd-timesyncd.service chrony.service chronyd.service ntp.service ntpd.service ntpsec.service openntpd.service busybox-ntpd.service ntpdate.service ntpdate.timer ntpdate-debian.service sntp.service sntp.timer ntpdig.service ntpdig.timer --property ActiveState --property UnitFileState;
pgrep -l -x 'systemd-timesyn|chronyd|ntpd|ntpsec|openntpd|ntpdate|ntpdate-debian|sntp|ntpdig';
```

The process check should print nothing and exit 1; other errors require
investigation. Confirm Netcontrol settings/status and capture host-originated
UDP/123 traffic separately: disabled means no managed NTP queries, enabled means
only configured endpoints. Distinguish forwarded clients from host traffic.
Mocked installer tests do not prove production packet behavior.

### Initial appliance provisioning

Use a local console. Initial provisioning aggressively takes ownership of the
host, including supported settings from networkd or active NetworkManager
connections as a captured recovery baseline. The reviewed installer plan then
replaces interface addressing, routes, DNS and firewall with its explicit
IPv4 choices and LAN-to-WAN starter policy, rather than retaining imported WAN
settings or rules. An unplugged/unleased WAN does not prevent commitment.
systemd and resolved must
be available; competing networking managers are persistently masked and stopped.

The install-time root-only daemon invocation uses `--backend linux --appliance
--provision-network FILE` with the installed state paths. Before this invocation
the installer uses the read-only wizard/host checks and requires explicit plan
approval. See the [complete plan contract](#installer-network-plan) for all
interface/VLAN fields, validation, trust policy and unattended use.
Kernel ownership and system/software metadata are retained, not arbitrary
imported networking. Review trusted LAN selection before exposing management;
successful provisioning is not evidence that the upstream switch/DHCP/DNS works.

The local transaction has `confirmation_deadline: null` and commits after
apply/readback, without connectivity confirmation or a WAN-readiness timer.
Interrupted local provisioning durably resumes the candidate on restart.
Unsupported host features/managers are not automatically restored on loss of
connectivity. Apply failures still use normal transaction recovery to the valid
imported baseline; failures retain explicit errors and private capture for retry.
Configured journals are never recaptured. Explicit factory reset remains a
separate destructive configuration choice with its documented factory policy.

Installation writes root-only `/etc/netcontrol/appliance.env` with
`NETCONTROL_LISTEN=<LAN-IP>:8080`, then enables/starts the systemd service.
Appliance startup reconciles native policy first, then writes and verifies
`net.ipv4.ip_forward=1`. The unit selects this mode on every boot; no separate
sysctl file enables routing before the daemon has reconciled policy. Unprovisioned
LAN/WAN roles fail appliance startup. IPv4 forwarding remains enabled on daemon
stop; the owned kernel firewall/routes remain, while DHCP workers stop. This
is not a fail-closed supervisor or automatic forwarding-drift repair mechanism.
Changing IPv4 forwarding can reset kernel per-interface defaults; apply future
host-hardening settings after that transition. IPv6 forwarding is unchanged.

Installation checks HTTP readiness on the LAN address and IPv4 forwarding; it
does not establish end-to-end forwarding, upstream reachability or reboot safety.
LAN clients need static subnet addresses and the appliance as gateway. No LAN
DHCP server, DNS proxy, IPv6 router advertisements or IPv6 NAT is provisioned.
Complete onboarding from LAN immediately. HTTP is unencrypted; LAN clients are
trusted by the initial allow-all policy. WAN protection is provided by the input
policy, not merely the listener binding. No SSH authentication hardening or
eBPF profile is installed. The optional OS footprint script is a separate
operator action, not part of installation or upgrade.

For a source build, use `bash upgrade.sh --build-only`, install its binary/unit
as documented below, then run the same one-time provisioning invocation locally
with the full installed state paths before starting the appliance service.
The development upgrader is not a fresh-device provisioner.

### Ubuntu systemd service

The installer installs [netcontrold.service](../packaging/native/netcontrold.service)
at `/etc/systemd/system/netcontrold.service`. It creates root-only directories
`/var/lib/netcontrol`, `/var/lib/netcontrol/services` and `/etc/netcontrol/keys`.
The unit runs as root in native host mode, with private file creation (`0077`),
journald logging, restart on failure and a 60-second shutdown allowance.
It orders after `network.target`, not `network-online.target`: Netcontrol restores
its own saved networking rather than waiting for an OS online check first.
The unit and managed install/full-source-upgrade drop-in use `Type=notify`,
`NotifyAccess=main`, `WatchdogSec=60s`, `WatchdogSignal=SIGKILL`,
`TimeoutStartSec=180s`, `Restart=on-failure`, `RestartSec=5s`,
`StartLimitIntervalSec=0`, and `LimitCORE=0`. Repeated failures keep retrying
without resetting saved state; invalid configuration/credentials are never
repaired by deletion. Operator drop-ins can override these settings explicitly.
The daemon sends READY only after the HTTP listener binds, heartbeats at half
the systemd-supplied interval after completed engine deadline ticks, and STOPPING
on listener shutdown. A stalled executor/engine progress path stops heartbeats;
systemd can kill/restart a wedged daemon. Ordinary worker errors, offline
upstreams, alerts and unhealthy labels never request a daemon restart.
The watchdog cannot prove every worker is making progress; task completion and
service errors are separately observable. Long engine-blocking operations can
consume the watchdog budget; qualify/tune the timeout for the appliance workload.
Watchdog termination is abrupt, so normal durable transaction recovery is still
required on restart. The 60-second shutdown allowance applies to normal stops.
Manual launches without NOTIFY_SOCKET/WATCHDOG_USEC keep running without a
systemd watchdog. Non-systemd/OpenRC installs retain their service-manager
supervision, not this heartbeat feature. A binary-only update does not install
unit changes; deploy the packaged unit or run the full source upgrade and reload
systemd. Actual PID-1 hang/restart/reboot acceptance remains a deployment check.
It does not isolate the network namespace: native operations must reach the
host networking. The unit selects `--appliance` and the LAN-address management
listener from `/etc/netcontrol/appliance.env` (default `192.168.0.1:8080`).
The bare unit does not enable API tunables. Install/full upgrade writes the
managed service drop-in that enables host-service/gateway opt-ins and embedded
configuration SSH on localhost TCP 2222 without changing `ExecStart`. Actual protocol
workers remain controlled by saved configuration; SSH uses the existing
API-key authentication and device setup gate.

Persistent paths match the manual Ubuntu startup command:
`/var/lib/netcontrol/native-state.json`, `/var/lib/netcontrol/credentials.json`
and `/var/lib/netcontrol/services`. Existing files are not deleted, reset or
imported from another state path. If you used different paths, retain them in
a reviewed systemd override before startup; do not accidentally onboard into a
new credential store.

The installed Ubuntu listener is unencrypted HTTP on the provisioned LAN address,
not the WAN address. Bare-daemon and Alpine defaults are separate contracts.
Keep console access and leave Ubuntu's Wi-Fi authentication under its existing
supplicant. Explicit first-install provisioning performs physical NIC inheritance
and ownership handover. Subsequent native host startup requires its saved journal
and applies that known configuration, not current interface settings. Startup can
change connectivity; it is not only an HTTP service start.

```sh
sudo systemctl start netcontrold
sudo systemctl status netcontrold --no-pager
sudo journalctl -u netcontrold -f
```

Complete onboarding at `http://<LAN-IP>:8080/`. The appliance installer already
enables boot startup; for a manual/source installation, enable it after provisioning:

```sh
sudo systemctl enable netcontrold
```

#### Network-online boot wait

Fresh installation and full source upgrades stop/disable and persistently mask
`systemd-networkd-wait-online.service`, including an absent unit. They verify
inactive/failed state and persistent masking; inspection/control/verification
failures abort setup. The shared appliance-service setup performs this before
source-upgrade binary replacement. Existing custom units/arguments are preserved;
masking removes the standard networkd wait even if a unit still references
`network-online.target`. No other online-wait implementation or instance is
disabled, and no maximum overall boot time is promised.

This removes networkd's usual two-minute online wait, not network configuration.
It does not stop or disable `systemd-networkd.service`, resolved or Wi-Fi
authentication. Other services using `network-online.target` can now start before
links, addresses or WAN connectivity are ready; review network-dependent local
workloads. Netcontrol readiness still requires successful native recovery and
HTTP listener binding, not internet reachability.

For an existing appliance, apply the same mask from its local console without
restarting Netcontrol or networking:

```sh
sudo systemctl disable --now systemd-networkd-wait-online.service && sudo systemctl mask systemd-networkd-wait-online.service; systemctl show systemd-networkd-wait-online.service --property=ActiveState --property=UnitFileState
```

Expect `ActiveState=inactive` (or `failed`) and `UnitFileState=masked`; inspect
any command error rather than assuming success. Confirm the next reboot from
the console with `systemd-analyze critical-chain netcontrold.service` and real
LAN/WAN checks. Binary-only HTTP/automatic updates, signed packages, reset and
build-only runs do not install this host policy. The packaged unit's dependency
change likewise requires unit deployment, not just a daemon binary update.

Use `sudo systemctl edit netcontrold` for operator drop-ins. To change arguments,
clear `ExecStart=` and supply the complete replacement command under `[Service]`;
then reload systemd and explicitly restart during a safe maintenance window.
The installer accepts an identical existing unit but refuses differing units
or symlinks rather than overwriting operator changes. Drop-ins are preserved.
The fresh appliance installer starts/enables the service after provisioning;
it is not an existing-appliance upgrade mechanism. If changing the LAN management
IP later, coordinate `/etc/netcontrol/appliance.env` and a service restart from
the console. API address changes do not rewrite the process listener binding.

For a previously installed binary without a unit, no rebuild is needed. After
the unit is pushed to GitHub, run the following only when no unit exists at the
destination (the checks refuse to replace one):

```sh
curl -fL https://raw.githubusercontent.com/mayberryjp/firewall_backend/main/packaging/native/netcontrold.service -o /tmp/netcontrold.service
sudo install -d -m 0700 /var/lib/netcontrol /var/lib/netcontrol/services /etc/netcontrol/keys
test ! -e /etc/systemd/system/netcontrold.service && test ! -L /etc/systemd/system/netcontrold.service && sudo install -m 0644 /tmp/netcontrold.service /etc/systemd/system/netcontrold.service
sudo systemctl daemon-reload
```

Stop any foreground instance using the same state before `systemctl start`.

### From an existing checkout

For an internet-connected Ubuntu amd64 server with `rustup` available through
APT (including Ubuntu 26.04), run the following from a trusted checkout's
repository root, not `/etc/netplan`. The initial check stops the command if the
daemon crate is absent. This installs compiler/linker tools, libclang, Linux
headers, CA roots, and stable Rust with the repository's rustfmt/clippy
components before building with the committed lockfile. Rust is installed for
the invoking user; use the same account throughout the build.

```sh
test -f crates/netcontrold/Cargo.toml && sudo apt-get update && sudo apt-get install -y git build-essential pkg-config libclang-dev linux-libc-dev ca-certificates rustup && rustup toolchain install stable --profile minimal --component rustfmt --component clippy && rustup run stable cargo build --release --locked --target x86_64-unknown-linux-gnu -p netcontrold && sudo install -m 0755 target/x86_64-unknown-linux-gnu/release/netcontrold /usr/local/sbin/netcontrold
```

The explicit GNU target uses Ubuntu's native linker and does not require musl
tools. `rustup run stable cargo` does not depend on a shell restart or Cargo's
user-bin directory being on PATH. This is a manual source deployment of the
daemon only, not installation of a signed `.ncpkg`: it does not install the
package tool, OpenRC assets or a systemd unit, start/enable a service, or change
network configuration. The final command replaces any existing binary at
`/usr/local/sbin/netcontrold`; stop an existing daemon before replacing it.
Signed package ownership/recovery guarantees do not apply to this manual path.
Do not use Alpine's OpenRC startup commands on a standard systemd Ubuntu host.
Native startup requirements and management exposure warnings below still apply.

Wi-Fi configured through Netplan/networkd also needs Ubuntu's `wpasupplicant`
package. It is an operating-system connectivity prerequisite, not a Netcontrol
runtime dependency. If Wi-Fi is the only internet connection and the package
is absent, transfer it and its missing dependencies offline before running the
online build command. Netcontrol does not configure Wi-Fi authentication.

## Create a package

The package builder accepts static ELF64 Linux binaries, verifies their
architecture and executable load/entry bounds, and rejects dynamic ELF
interpreters or shared-library dependencies, including dependencies in an ELF
without an interpreter. Static PIE is supported. It includes:

| Installed path | Mode | Purpose |
| --- | --- | --- |
| `/usr/sbin/netcontrold` | 0755 | Rust daemon and embedded website |
| `/usr/sbin/netcontrol-package` | 0755 | Native package tool |
| `/etc/init.d/netcontrold` | 0755 | OpenRC service |
| `/etc/conf.d/netcontrold` | 0644 | Operator-managed daemon arguments |

Example on the build machine:

```sh
tool=target/x86_64-unknown-linux-musl/release/netcontrol-package
umask 077
"$tool" keygen --private-key signing.key --public-key signing.pub
"$tool" build \
  --daemon target/x86_64-unknown-linux-musl/release/netcontrold \
  --installer "$tool" \
  --target x86_64-unknown-linux-musl \
  --signing-key signing.key \
  --output netcontrol-x86_64.ncpkg
"$tool" verify netcontrol-x86_64.ncpkg --public-key signing.pub
```

Key files contain exactly 32 binary bytes, not PEM, JSON, or hexadecimal.
Key generation refuses to overwrite files and creates the private key with
owner-only permissions on Unix. Keep the private key offline/private and never
copy it to deployment artifacts. Establish trust in the public key through a
separate reviewed channel.

The format consists of `NCPKG001`, a little-endian manifest length, a strict
JSON manifest, the explicitly listed payloads, and an Ed25519 signature covering
all preceding bytes. Each manifest entry includes size, mode, and SHA-256.
Package size is limited to 256 MiB; manifest size to 64 KiB. The reader rejects
unsupported formats, targets, paths, permissions, duplicate/unlisted content,
truncation, modified payloads, invalid signatures, and dynamically linked
executables. It does not execute archive-supplied scripts.

## Install on Alpine

Copy the standalone `netcontrol-package` binary, `.ncpkg` file, and reviewed
public key to the Alpine machine. The package tool must match the machine
architecture. Do not treat an untrusted installer as safe merely because it
also receives a trusted signing key.

As root:

```sh
chmod 755 ./netcontrol-package
./netcontrol-package verify netcontrol-x86_64.ncpkg --public-key signing.pub
./netcontrol-package install netcontrol-x86_64.ncpkg --public-key signing.pub
```

Before starting native host mode, ensure `/etc/machine-id` contains a persistent
32-hex-character machine identity. Some minimal Alpine/container installations
do not provision it. On a **new machine with no assigned identity**, provision
one once as root, preserving any existing valid value:

```sh
if [ ! -s /etc/machine-id ]; then
  tr -d '-' < /proc/sys/kernel/random/uuid > /etc/machine-id
  chmod 444 /etc/machine-id
fi
rc-service netcontrold start
rc-service netcontrold status
```

Do not replace an existing identity to work around scope errors. In containers,
preserve the same machine-id file across replacement along with state/services
data. Missing, empty or malformed identity fails startup explicitly.

Installation does not start or enable services automatically. OpenRC must
already be available on the operating system. Package installation does not
configure a LAN address, routing, DHCP, or management firewall access.

The default listener is **HTTP on `0.0.0.0:8080`**, outside the managed network
namespace. Open `http://<machine-LAN-IP>:8080/` directly from your browser.
Create a device account, generate and save an **API key**, and finish setup.
No certificate or SSH tunnel is required.

The wildcard listener includes WAN-facing IPv4 interfaces if reachable.
HTTP sends passwords, session cookies, and API keys without encryption. TLS
remains an explicit optional daemon configuration. Management exposure is an
operator responsibility, not a consequence of configuring an interface as LAN.
An unclaimed device can be claimed by anyone able to reach its website.
Automatic clipboard access may be unavailable on HTTP LAN origins; select and
copy the one-time API key manually if necessary.

The package's OpenRC arguments select native host mode. Startup inventories the
host but does not automatically select NICs or create a usable firewall
configuration. Keep a console available, review the candidate and confirm live
connectivity before enabling unattended startup:

```sh
rc-update add netcontrold default
```

## Native host networking

The native backend manages the network namespace in which the daemon starts:
the appliance host on Alpine, or the container's own network namespace in Docker.
It does not require a separate managed namespace. Root/network-administration
privileges and kernel nftables/link support are required. It never reaches
through an ordinary container to control the Windows or Docker VM host.
Same-namespace native operations require `CAP_NET_ADMIN`; entering a different
lab namespace additionally needs namespace-entry privileges (`CAP_SYS_ADMIN`).
Raw probes/capture and host clock services require their own capabilities and
explicit opt-ins; network-administration access alone does not grant those.

The package supplies native-mode OpenRC arguments. For a manual deployment:

```sh
netcontrold_args="--backend linux \
  --listen 0.0.0.0:8080 \
  --state /var/lib/netcontrol/native-state.json \
  --credential-db /var/lib/netcontrol/credentials.json \
  --keys /etc/netcontrol/keys \
  --services-state-dir /var/lib/netcontrol/services"
```

Use `GET /api/v1/interfaces/discovered` or `show interfaces discovered` to inspect
actual links before making a candidate. Existing Ethernet/veth NICs use
`kind: "ethernet"`; their desired addresses, MTU, up/down state and role must be
explicit. `GET /api/v1/interfaces` remains managed configuration, not discovery.
Discovery itself never brings interfaces up/down or removes addresses.
Use main routing table `254` for ordinary host routes; reserved tables
`10000..19999` remain available for policy routing. Existing foreign routes
are not blanket-deleted. Initial physical-NIC inheritance is the explicit
exception described below; subsequent discovery is not an import operation.
Original and per-operation Ethernet snapshots protect selected static settings.
Changes intrinsic to selected addresses/admin state can affect kernel-connected
or autoconfiguration routes; this is not rollback of another DHCP/routing
manager's state. Stop competing managers on selected ports.

For an isolated lab, `--namespace NAME` explicitly selects an existing namespace;
the daemon does not create it. Use a distinct state/services directory for a
different scope. Simulator state is not native state; incompatible data is
rejected without deletion. Do not run competing interface/address managers on
NICs selected for Netcontrol management. Native DHCPv4 is in-process; DNS
publication uses systemd-resolved in host mode, not an embedded DNS server.

WireGuard private keys must already exist in the private key
directory (see [Creating a WireGuard private key](#creating-a-wireguard-private-key)).
Host mode enables configured host tuning and acquires its exclusive lock
automatically; do not add `--allow-host-tunables` for appliance tuning.
That option is only needed for host-global sysctls from an explicit lab namespace.
Add `--allow-host-services` or `--gateway-monitoring` only after reviewing their host-wide effects and
capabilities. Competing clock/logging services must not retain ownership when
the corresponding native workers are enabled. Syslog TLS needs system CA roots.
These options do not configure networking or enable services by themselves.
Host mode can interrupt the API/SSH connection while applying; use
`commit confirmed`, independent connectivity verification and console access.

See the exact [native ownership/prerequisites](../crates/netcontrol-native/README.md)
and [service restrictions](../crates/netcontrol-services/README.md). On a
disposable Linux host, validate packet forwarding, rollback, management
reachability, DHCP and collector behavior before enabling unattended native
startup. Cross-compilation is not that acceptance test.

### Creating a WireGuard private key

Private keys are never accepted through the API, the CLI or the dashboard; create
them on the appliance with the installed daemon. No extra packages (such as
`wireguard-tools`) are needed. A WireGuard interface's `key_ref` is the **name of a
file** in the private key directory, not the key itself. Run as root, choosing the
reference (letters, digits, `_` and `-`, at most 64 characters):

```sh
sudo /usr/local/sbin/netcontrold --create-wireguard-key wg-wan
```

It prints only the **public key**; give that to the peer. The private key is
generated by the daemon's own WireGuard library and written once with mode `0600`
into `/etc/netcontrol/keys` (created `0700` if missing). It never overwrites an
existing key, rejects invalid names, and does not start the daemon or touch
networking or saved configuration. If the unit passes a different `--keys`
directory, pass the same one here. To show a public key again later:

```sh
sudo /usr/local/sbin/netcontrold --wireguard-public-key wg-wan
```

These flags need a daemon build that includes them (run `bash upgrade.sh`).

Then reference the name: `wireguard key-ref wg-wan` in the CLI, or
`"key_ref": "wg-wan"` in the interface's `wireguard` object. The daemon reads the
file when applying and verifying and rejects it unless it is a regular file owned by
the daemon user, mode `0600` (no group/other bits), at most 128 bytes, containing a
nonzero base64 32-byte key, inside a directory owned by that user and not group- or
world-writable. Run the command as the user the daemon runs as (root on a standard
installation). To rotate a key, create a new file under a new name and change
`key_ref` in a confirmed transaction rather than editing the file in place. Keys
are not part of the configuration journal or its exports, so back up the key
directory separately and keep the backup private. The WireGuard/SSH key files are
retained by factory reset.

### Host Name and Time Zone Prerequisites

The optional `system.hostname` and `system.timezone` settings are applied by the
daemon on the host after a transaction is confirmed (see the
[contract](../FRONTEND_SPEC.md#616-host-name-and-time-zone)). They need Linux host
mode, a daemon running as root (`CAP_SYS_ADMIN` sets the hostname), and the host's
timezone database at `/usr/share/zoneinfo`, normally the `tzdata` package. The
installer and daemon never install packages. Check it with:

```sh
test -f /usr/share/zoneinfo/UTC && echo "timezone database present"
```

Without the database `GET /api/v1/system/timezones` is empty and a timezone change is
rejected with a clear error. Install `tzdata` with the operating system's package
manager if you want to manage the time zone.

The daemon applies and verifies managed values at startup and when the confirmed
value changes. Failed attempts retry after 30 seconds; successful settings are
not polled or reclaimed after external changes. Avoid competing writers; on Ubuntu images
that use cloud-init, set `preserve_hostname: true` in a file under
`/etc/cloud/cloud.cfg.d/` before managing the hostname, and do not combine it with a
DHCP-provided hostname. The daemon writes `/etc/hostname` and the kernel name only;
it does not edit `/etc/hosts`. Clearing a managed value leaves the host as it is.

### Enabling Gateway Monitoring on an Installed Appliance

The current `install.sh` and full `upgrade.sh` automatically enable both required
permissions for host appliance gateway monitors, including DHCP mode. They write
the managed file
`/etc/systemd/system/netcontrold.service.d/50-netcontrol-appliance-services.conf`:

```ini
[Unit]
Requires=netcontrol-syslog.socket
After=netcontrol-syslog.socket systemd-journald.service

[Service]
Sockets=netcontrol-syslog.socket
Environment=NETCONTROL_ALLOW_HOST_SERVICES=true
Environment=NETCONTROL_GATEWAY_MONITORING=true
```

The environment variables are equivalent to `--allow-host-services` and
`--gateway-monitoring`. Absent settings default to false; malformed boolean values
fail daemon argument parsing before state is created. The installer rejects
artifacts without these current environment settings in `--help`.
`--appliance` itself does not imply either permission.

The scripts reload systemd before starting the daemon. The upgrade keeps the
existing base unit, executable path, arguments and unrelated drop-ins; only its
managed environment file is replaced atomically. Symlink/non-regular managed
paths are refused. Setup or reload failure aborts before binary deployment.
Like conntrack prerequisites, this managed permission configuration persists
if a subsequent binary deployment fails; binary recovery does not undo it.
Explicit operator environment overrides can still change the effective settings.
`--build-only` does not install the drop-in, reload systemd or restart anything.

### Host Logging Ownership

The Ubuntu [installer](../install.sh) and full [source upgrade](../upgrade.sh)
configure **journald forwarding**, not `/dev/log` takeover:

```text
Applications -> /dev/log -> journald -> /run/systemd/journal/syslog -> Netcontrol
Kernel + daemon stdout/stderr -> journald -------------------------------^
```

Journald keeps `/dev/log`, kernel capture and its local journal even when native
syslog is disabled. Netcontrol neither binds/unlinks `/dev/log`, reads
`/dev/kmsg`, nor tails `backend.log`; this avoids duplicate kernel/backend
forwarding. Private daemon/native history now uses `logs/netcontrol`, and local
socket history uses `logs/syslog`, below the services state directory.
Performance evidence uses a separate `logs/performance` stream. Each stream
retains four 2 MiB segments with private identity/lock files. Old `backend.log`
and `syslog-host.log` are preserved but no longer written, imported or served.
Messages from
journald are wrapped as RFC5424 records with APP-NAME `journald`; original
forwarded headers stay in message text, not structured journal fields.

The scripts atomically publish these root-owned mode `0644` managed files:

- `/etc/systemd/journald.conf.d/90-netcontrol-syslog.conf`:
  `[Journal]`, `ForwardToSyslog=yes`, `MaxLevelSyslog=debug`, `ReadKMsg=yes`,
  `Storage=persistent`, `SystemMaxUse=128M`, `SystemKeepFree=256M`,
  `RuntimeMaxUse=32M`, `MaxRetentionSec=7day`.
- `/etc/systemd/system/netcontrol-syslog.socket`: a mode `0600` Unix datagram
  receiver at `/run/systemd/journal/syslog`, `Service=netcontrold.service`,
  `FileDescriptorName=netcontrol-syslog`, `RemoveOnStop=yes`,
  `PartOf=netcontrold.service`. Systemd creates and passes the receiver.
- The appliance service drop-in shown above requires/receives that socket.
  `PartOf` propagates service stop/restart to the socket in the same systemd
  transaction, including source upgrades, API upgrades and factory reset.
  It prevents forwarding traffic from reactivating the daemon during maintenance.
  The socket is not independently enabled or started before initial provisioning.

Unrelated files/custom arguments are preserved; unsafe managed paths are refused.
Configuration publication is atomic per file, not a multi-file transaction.
The scripts reload units, stop/persistently mask installed `rsyslog.service`,
`syslog-ng.service`, `syslog.service`, `syslogd.service`, `busybox-syslogd.service`
and the competing vendor `syslog.socket`. They **start/preserve**
`systemd-journald-dev-log.socket` and restart journald to apply forwarding.
They then run `journalctl --flush`; failure explicitly aborts deployment.
Persistent storage creates the journal hierarchy when needed and retains
boot evidence independently of the daemon. The use/reserve/age settings are
journald retention targets, not guaranteed evidence capture or a hard disk cap.
They preserve existing logs; no vacuum, reset or journal deletion is performed.
No journald input is masked and no arbitrary process/socket is killed/unlinked.
Custom receivers must release the forwarding path explicitly. Systemd retains
its normal socket creation/error handling; the Rust worker never steals paths.
After stopping known receivers, setup rejects symlinks/non-sockets and checks
`/proc/net/unix` before removing only a stale unbound forwarding socket. Still-bound
custom receivers and failed ownership inspection abort without removing the path.
Neither setup nor the worker removes `/dev/log`.

During source upgrade, files/reload are prepared before stopping Netcontrol;
competing receivers and journald forwarding are configured after it stops and
before binary replacement. Setup/restart failure aborts deployment and uses
existing binary recovery. Managed configuration and masks persist on failure.
Build-only changes none of this. Later operator drop-ins may override the managed
journald settings; verify the effective configuration and end-to-end capture.
HTTPS binary self-upgrades do not update these host files; deploy the revised
full source installer/upgrade to establish persistence on existing appliances.
Verify both effective policy and retained boot IDs:

```sh
systemd-analyze cat-config systemd/journald.conf; journalctl --disk-usage; journalctl --list-boots --no-pager
```

Keep incident evidence private. An absent previous boot does not establish
kernel panic, OOM, watchdog failure or a daemon/forwarding outage. Inspect
current-boot kernel messages, supported firmware pstore, and separately
retained native daemon/socket histories; missing old volatile logs cannot be
recovered by enabling persistence afterward.

Native syslog requires a systemd launch passing exactly one descriptor named
`netcontrol-syslog`, bound to the forwarding path, with matching `LISTEN_PID`.
Bad activation metadata or socket descriptors fail startup explicitly. Without
activation, enabling syslog fails service preflight; other disabled-syslog
deployments remain possible. There is **no direct/OpenRC fallback**. Direct/manual
systemd deployments must provide the equivalent units/journald settings.
Signed API/package upgrades update binaries, not this deployment setup; provision
it before deploying code with enabled native syslog. Use console/independent OS SSH.

Saved syslog stays opt-in for remote forwarding: disabled means no destination
connections/sends. With host-services opt-in and valid activation, Netcontrol
continues local socket capture into rotating disk history, in addition to
journald's journal. Previously captured records are never forwarded on enable.
The socket queue remains bounded/non-durable during worker stop/restart and may
overflow; daemon stop/restart discards it, not the retained disk history.
No journal replay, exact coverage or remote acknowledgment is provided.
`GET /api/v1/logs/syslog`, `GET /api/v1/logs/netcontrol` and
`GET /api/v1/logs/performance` require `logs.read`
and provide bounded retained-history cursors, not journald cursors.
Restrict log-reading keys: captured third-party messages may contain sensitive
text, and this is not a tamper-evident audit service.

Allow at least 24 MiB for all three streams, plus small identity/lock metadata and
one temporary extra segment per stream during rotation/recovery. Writes use
`sync_data`; rotation/directory changes are synchronized on Linux. High log
volume can still exceed capture/socket/disk throughput, and power/device failure
can leave incomplete history. Storage/ownership/corruption errors are explicit;
partial write errors require restart, and corrupt history requires operator
repair without automatic data deletion/reset. Do not edit/rotate these owned
segment files with an external log-rotation tool. History and cursor identity
survive normal restart and worker repair; current source availability is
reported independently from retained records.

Performance storage opens automatically in native mode, independently of the
host-services opt-in. Existing collectors record positive counter evidence and
enabled explicit/DHCP gateway probe failures; no extra worker, probes or tuning
are enabled. Observation times are not exact packet-drop times, and diagnostic
socket loss is not user traffic loss. Retain the private services state directory
across daemon updates; unavailable/corrupt storage fails explicitly.
See the [performance log contract](../FRONTEND_SPEC.md#performance-evidence-log).

Verify `systemctl status netcontrold netcontrol-syslog.socket systemd-journald`
and effective `systemd-analyze cat-config systemd/journald.conf`, then use a
synthetic `logger` message and remote collector to verify capture once per input.
Confirm journald retains the record and repeat after reboot. Returning to an OS
syslog receiver requires stopping Netcontrol/socket first and deliberately
removing/replacing the managed receiver/service dependencies before unmasking
the appropriate original units. Never run competing receivers at the same path.
An already blocked transaction/failed rollback still needs explicit operator
recovery; these scripts do not clear it.

Host-service permission also permits other native services **when enabled in
saved configuration**. It also permits local syslog capture when its inherited
socket is available, independently of remote forwarding. It does not turn on
NTP/remote syslog/traffic collection, add
monitors or change firewall/routing configuration by itself. Review saved service
settings and competing host-service ownership before deployment.

For an existing installed appliance, run the current checkout's normal upgrade
from independent OS SSH/console access; no manual unit edit is needed:

```sh
bash upgrade.sh
systemctl show netcontrold -p Environment -p ExecStart --no-pager
systemctl status netcontrold --no-pager
```

Restart interrupts API/embedded SSH sessions; do not deploy during an active
configuration transaction or upgrade. Direct/manual daemon deployments outside
these scripts must supply the two flags or equivalent environment variables.
Verify management connectivity and current state, refresh the draft's base
revision, then resubmit and confirm the monitor change. Do not reset state or
add a static probe route for DHCP mode. Missing opt-ins reject the transaction
before native network mutation; the error is still `500` with rollback status.
The current backend preserves underlying apply/rollback causes in the response
and saved transaction. A historical error containing only
`native apply failed; previous configuration restored` does not identify the
original cause; it cannot be reconstructed from that message alone.

## Automatic Physical Interface Inheritance

This unreleased implementation needs Linux build and console-assisted runtime
acceptance before deployment. No runtime acceptance is claimed by local Rust
syntax checks. Build first with `bash upgrade.sh --build-only` on Ubuntu amd64.

Explicit first-install provisioning seeds only a new journal or an untouched
empty initial journal. Configured journals are never reset or recaptured.
Lab namespaces and explicitly read-only parents do not participate. Supported
Ethernet/veth, dummy and standard 802.1Q VLAN topology (including nested VLANs)
is imported as owned configuration with unassigned roles, MTU/up state and
static IPv4. Finite IPv4 becomes DHCPv4, never a saved static lease. Networkd
DHCP settings and active NetworkManager method/DNS/metric are read before their
managers stop; unleased clients are supported. Only representable settings are
imported; inactive manager profiles, private WireGuard keys, DHCP servers and
Wi-Fi association configuration are not translated.

Root, a 64-bit Linux kernel, stable machine identity, trusted persistent state,
systemd D-Bus, resolved, netfilter and BPF administration privileges are required.
Before mutation, private `adoption.json` records the desired import, original
interfaces/IPv6, raw routes/rules/qdiscs/nftables/legacy xtables and action plan.
Keep this receipt plus core/native state; it is evidence for console recovery,
not an automatic connectivity rollback.

Takeover detaches controllers; unsupported links are downed and stripped of
addresses. Unsupported routes and custom policy rules are removed, including
foreign entries in native protocol/priority ranges. Only exact expected native
routes/rules and valid DHCP routes survive subsequent enforcement. Kernel
connected/local routes remain. Custom qdiscs, XDP and ingress/egress TCX programs
are detached. Foreign nftables tables, including an unowned `inet/netcontrol`,
are removed atomically after importing representable policy. Legacy IPv4/IPv6
xtables are captured and made inert with empty ACCEPT chains, not imported.

Firewall import supports a single representable IPv4/inet base chain per input,
forward or postrouting hook, accept/drop policy, exact/prefix IPv4 predicates,
TCP/UDP destination ports, input-interface selection, and source/egress
masquerade. Unsupported traversal, multiple competing base chains, jumps, sets,
extensions and other expressions are reported disabled, not approximated.
Native loopback/established input exceptions remain. IPv6 is disabled globally;
IPv6 addresses/routes/DNS, DHCPv6 and SLAAC are not imported.

Known competing network/firewall/DHCP/RA, VPN, virtual-topology and routing
systemd units are persistently masked and stopped, including installed inactive
units and templates. Known standalone competitors in this network namespace
are terminated using pidfds, with bounded TERM/KILL and respawn verification.
Netcontrol, resolved, SSH and Wi-Fi authentication are retained. The exact
unit/process allowlists are in the [takeover code](../crates/netcontrol-native/src/linux/takeover.rs)
and [process control](../crates/netcontrol-native/src/linux/takeover_processes.rs);
custom launchers, renamed binaries and unrelated namespaces are not a claim of
universal host sanitization. Original OS files/data are retained.

Native runtime exposes `host_takeover` with console mode, phase/error and
per-resource imported/disabled decisions, without raw private captures.
`captured`/`applying`/`owned` are incomplete; `failed` requires console correction
and retry; `complete` follows native reconciliation. Startup reasserts ownership
against the saved desired configuration, not a fresh capture.

Netcontrold must remain running for lease renewal. Stopping/uninstalling it does
not hand IP ownership back to networkd; finite addresses eventually expire.
Do not revert to an older binary or remove ownership files while this daemon is
running. A console-assisted operator hand-back must stop the daemon, preserve
its state, deliberately restore the intended OS topology/firewall/settings,
unmask/restart the chosen manager and verify leases/routes/DNS. Do not simply
unmask every disabled feature. New leases may change addresses.

Operator acceptance: verify current connectivity and DNS before/after first
start, static and DHCP NICs, renew/rebind/NAK/expiry, daemon restart/reboot,
transaction confirmation/timeout rollback, foreign-route protection and an
interrupted handover. Confirm a second startup does not recapture the host.
Do not run the runtime checks over the sole management connection without a
console. Regression tests now cover saved-only startup and explicit reset;
privileged Linux acceptance remains required.

## Factory Configuration Reset

Use the local console: factory reset may immediately disconnect SSH and change
management addressing. It requires an installed Ubuntu amd64 service and a valid
saved core/native configuration containing the selected ports and native
ownership. It is not an identity reset or a repair tool
for corrupt journals. An active core transaction must be recovered or rolled
back before reset; native recovery intents remain authoritative and are replayed.

```sh
sudo bash reset.sh
```

Confirm with `y` or `yes` when prompted. Empty input, any other answer or EOF
cancels before host checks or changes. Use `--yes` only to skip confirmation for
unattended use. Optional paired `--wan`/`--lan` overrides select specific ports.
Omit both port arguments for the install defaults: first and second naturally
ordered physical Ethernet ports, excluding Wi-Fi/virtual links. LAN defaults to
`192.168.0.1/24`; `--lan-address` can explicitly select another valid private host
prefix. WAN becomes DHCPv4. Factory policy permits LAN forwarding without an
egress restriction and enables the global IPv4 ICMP exception; this differs
from the installer's reviewed LAN-to-WAN-only starter policy. Both use input
default-drop, LAN router access and IPv4 masquerade. Other saved Ethernet
interfaces are up, MTU 1500, unassigned,
without configured IPs, DNS or DHCP clients. VLAN/WireGuard, custom routes,
policy, service settings and tunable overrides are removed from current desired
configuration. Supplicant credentials/association definitions are not rewritten.
Re-enable Wi-Fi DHCP through a subsequent confirmed configuration if required.
Initial installation instead uses its reviewed multi-interface network plan and
egress-restricted starter policy; inherited OS settings serve as takeover/recovery
evidence before the initial transaction, not the new desired configuration.

After confirmation, the script stops the daemon and writes a private backup under
`/var/lib/netcontrol/factory-reset.XXXXXX` before changing configuration. It uses
the installed binary by default, reinstalls the canonical appliance unit/binary,
sets the LAN HTTP environment, and starts/enables the service. Credentials,
API keys, WireGuard/SSH key files and transaction history are retained; the
current configuration is replaced through a locally authorized journaled reset,
not by deleting core/native state. Revision increments normally. Reset commits
once native verification succeeds; it does not wait for a WAN lease/default
route. An unplugged WAN must not undo the factory LAN recovery address.

Before invoking native recovery, reset moves the temporary Wi-Fi recovery file
`/run/systemd/network/00-00-wifi-recovery.network`, when present, into that private
backup as `wifi-recovery.network`. Otherwise its earlier filename can override
Netcontrol's networkd exclusion and prevent handover. Native handover reloads
networkd and reconfigures its owned links before checking that networkd has
relinquished them. This explicitly ends temporary networkd Wi-Fi DHCP ownership;
use the console. Symlink/non-regular recovery files are refused. Unrelated
networkd files are not disabled, and normal startup checks are unchanged.
The recovery file stays in the backup even if reset subsequently fails; restore
it manually only when intentionally returning Wi-Fi to networkd.

Explicit reset constructs factory desired configuration directly from the saved
plan, without reading the observation-backed state API first. Existing live
addresses need not match saved addresses: do not remove the LAN recovery address
to satisfy a pre-reset drift check. Native identity/ownership, active-transaction
and rollback checks remain, and the applied factory configuration is verified
before confirmation. Ordinary state/API observation checks are unchanged.

To build a reset-capable binary without first restarting a broken service:

```sh
bash upgrade.sh --build-only
sudo bash reset.sh --yes --wan eno1 --lan enp3s0 \
  --binary target/in-place-upgrade/x86_64-unknown-linux-gnu/debug/netcontrold
```

Failed reset applies use existing transaction/native rollback. A failure after
the reset transaction commits (for example, service/environment setup) retains
the committed factory configuration. The script leaves
the daemon stopped on failure and prints the backup location; it does not copy
backup journals over recovery evidence. Do not run reset/upgrade concurrently.
After success, reconnect at `192.168.0.1`, use the retained credentials, and
refetch desired state/revision before submitting any saved frontend draft.

## Ubuntu OS Footprint Reduction

[hardening.sh](../hardening.sh) starts a conservative Ubuntu amd64/systemd
appliance footprint profile. It is not a complete security-hardening baseline.
Default invocation only reads unit/package state and simulates APT removal:

```sh
sudo bash hardening.sh
```

Review the output, take a device snapshot and use a local console to apply:

```sh
sudo bash hardening.sh --apply
```

The service list is `cups.service`, `cups.socket`, `cups.path`,
`cups-browsed.service`, `avahi-daemon.service`, `avahi-daemon.socket`,
`apport.service` and `whoopsie.service`. Loaded matching units are stopped and
disabled; absent or masked units are skipped. This removes printing, mDNS
discovery and crash-reporting functions, so do not use it on a host needing them.
Use the appliance IP instead of relying on its `.local` discovery name.

The profile additionally handles `snapd.service` and `snapd.socket`: preview lists
the stop/disable and persistent-mask actions, and `--apply` disables/stops loaded
units, explicitly stops already-masked units and persistently masks both present
units. It verifies each is inactive/failed with `UnitFileState=masked`; a runtime
mask alone or an active unit is not success. Absent Snap units are skipped,
including the normal systemd `not-found` exit status. Inspection, service-command
and verification failures stop subsequent actions.

Snap packages/data are not purged and separate Snap application units are not
explicitly stopped. This is not complete Snap-application removal or shutdown.
Snap management/installation and refreshes are blocked, so do not apply while
depending on Snap-managed workloads. Fresh installation applies this narrow
Snap policy automatically; existing installations must run reviewed hardening
explicitly. Ordinary binary/source upgrades do not apply it.

After applying, inspect persistent state:

```sh
systemctl show snapd.service snapd.socket --property ActiveState --property UnitFileState;
systemctl status snapd.service snapd.socket --no-pager;
```

For present units, expect `UnitFileState=masked` and `ActiveState=inactive` (or
`failed` without a running unit). `systemctl status` normally returns a nonzero
exit code for stopped units; use the explicit properties to verify the result.
Skipped absent units still report not-found.

Only installed packages from this list are requested for purge: `cups`,
`cups-browsed`, `cups-daemon`, `cups-client`, `avahi-daemon`, `avahi-utils`,
`apport`, `apport-gtk`, `whoopsie`, `popularity-contest`, `ubuntu-report`.
Essential/protected packages are refused. The English-language APT simulation
must contain recognized removals and may neither install packages nor remove
anything outside that exact selected list. Desktop/metapackage dependency chains
can therefore cause a refusal; the script does not override that guard. It never
runs autoremove, update, upgrade, cache cleanup or broad wildcard purges.

Networkd/resolved, Wi-Fi supplicants, SSH, time synchronization,
firmware, kernels, boot tools, logging, cloud-init, NetworkManager, Bluetooth and
the Rust/build/download toolchain are not targeted. No addresses, routes,
firewall rules, Netcontrol journals/credentials/keys or network configuration are
rewritten. No new protocol worker or external service is installed. This initial
profile deliberately does not strip every package or kernel module.

### Automatic APT Updates

Both fresh installation and hardening `--apply` disable Ubuntu's standard
automatic APT update machinery. **This includes automatic security patching; it
is an operator-selected appliance policy, not a security improvement.** Review
and schedule manual OS patching before applying.

Present `apt-daily.timer` and `apt-daily-upgrade.timer` are disabled/stopped and
persistently masked. Their `apt-daily.service` and `apt-daily-upgrade.service`
jobs are disabled and masked **without stopping running jobs**. Verification
requires every present unit to be inactive/failed and persistently masked.
If an APT job is active, wait for it to finish and rerun; earlier unit changes
may already be applied. Absent units are skipped, but the APT configuration
policy is still written.

The root-owned mode-0644 `/etc/apt/apt.conf.d/99-netcontrol-no-automatic-updates`
is replaced atomically with:

```text
APT::Periodic::Enable "0";
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Download-Upgradeable-Packages "0";
APT::Periodic::Unattended-Upgrade "0";
Unattended-Upgrade::InstallOnShutdown "false";
```

The scripts verify these effective values using `apt-config dump`; conflicting
later settings or inspection failures are errors, not success. No APT or
unattended-upgrades package is removed by this policy. The unattended-upgrades
shutdown watcher may remain running; its install-on-shutdown setting is disabled.
Hardening alone can leave cached login update notices; fresh installation and
full source upgrades separately apply [MOTD cleanup](#motd-cleanup).
The APT policy covers standard Ubuntu APT periodic
and unattended shutdown automation, not arbitrary third-party schedulers or
graphical updaters. Netcontrol's own daily release checks are unchanged.

Preview is still read-only. Ordinary daemon upgrades/reset do not apply this
host policy; existing installations must explicitly apply reviewed hardening.
Manual OS updates remain available:

```sh
sudo apt-get update;
sudo apt-get upgrade;
```

Verify present units and all five effective configuration values:

```sh
systemctl show apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service --property ActiveState --property UnitFileState;
apt-config dump | grep -E '^(APT::Periodic::(Enable|Update-Package-Lists|Download-Upgradeable-Packages|Unattended-Upgrade)|Unattended-Upgrade::InstallOnShutdown) ';
```

### Optional AppArmor Protection Opt-Out

Disabling AppArmor removes mandatory access-control protection; it is not itself
a security improvement. This standalone hardening option is separate from
[mandatory deployment disablement](#apparmor-disablement): it also retains
packages and does not undo deployment masks or verify live kernel disablement
before reporting its own completion.
On an existing host, preview and then apply:

```sh
sudo bash hardening.sh --disable-apparmor
sudo bash hardening.sh --apply --disable-apparmor
```

This requires an existing GRUB installation with `update-grub`, a regular
`/etc/default/grub` and `/boot/grub/grub.cfg`; unsupported boot layouts fail
preflight before any service/package changes. It writes the root-owned `0644`
`/etc/default/grub.d/99-netcontrol-apparmor.cfg` drop-in, appending `apparmor=0`
to `GRUB_CMDLINE_LINUX`, runs `update-grub`, and disables `apparmor.service`
without stopping it. AppArmor packages are retained. Existing kernel enforcement
is not claimed to be disabled until the next boot; no automatic reboot occurs.
Other applications relying on AppArmor confinement lose that protection too.
After a deliberate console-maintenance reboot, inspect `/proc/cmdline` and
`/sys/module/apparmor/parameters/enabled` to verify the actual boot state.

### State Records and Recovery

Apply stores root-only pre-change records under
`/var/lib/netcontrol/os-hardening.XXXXXX`: selected service active/enablement
states, selected package versions, and, for the AppArmor option, its service
state and any previous script drop-in. Present Snap units, including already-masked
units, have pre-change active/enablement records too. Review these when deliberately
restoring Snap. The state record is not a filesystem snapshot: package payloads
and purged application configuration are not backed
up, and reinstalling packages may require network access. APT maintainer scripts
still run; real-device boot and management continuity require separate testing.

Failures stop subsequent steps but earlier service/package changes may remain.
There is no automatic package rollback. Reinstall only the removed packages you
actually need and restore service enablement/activation according to the records;
do not blindly start every recorded unit. Shared dependencies are left alone.
If GRUB generation fails, the previous drop-in is restored (or a newly created
one removed); generated GRUB output may still need repair. Regenerate/inspect
the boot configuration before rebooting, rather than assuming full boot rollback.

To undo the AppArmor option, restore `apparmor-grub.cfg` from the selected backup
if it exists; otherwise remove only the script's
`/etc/default/grub.d/99-netcontrol-apparmor.cfg`. Run `sudo update-grub`, restore
the prior `apparmor.service` enablement (normally `sudo systemctl enable
apparmor.service`), and reboot manually when console recovery is available.
Verify kernel state afterward; stopping/starting the service alone cannot undo
the `apparmor=0` boot parameter.

Do not run hardening concurrently with install, upgrade, reset or APT/dpkg jobs.

The records also include APT timer/service states and the previous owned APT
fragment (`apt-periodic.conf` plus `apt-periodic.state=present`, or just
`apt-periodic.state=absent`). To deliberately restore automatic OS updates,
restore that prior fragment, or remove only the owned
`/etc/apt/apt.conf.d/99-netcontrol-no-automatic-updates` when it was previously
absent. Restore the selected units' prior masks/enablement and timers using their
state records; do not blindly start service jobs or unmask units that were already
masked. Verify effective APT settings and timers afterward. No automatic rollback
is attempted on partial failure.
The script serializes its own apply runs, not other package managers. It is not
automatically invoked by any deployment script. Preview and mocked tests do not
prove the live Ubuntu package plan, bootloader or post-reboot connectivity.

## Native mDNS discovery

Native mDNS/DNS-SD is an in-process Rust service, disabled in saved defaults.
No Avahi/D-Bus package, daemon or service-unit activation is required. It works
in the managed Linux namespace and uses the existing host-service opt-in in
host mode (Ubuntu install/full upgrade supplies it).

Configure `mdns` through a full confirmed transaction with `mdns.write`, selecting
up managed Ethernet/VLAN LAN interfaces and the needed address families. Keep
one active reflector per connected discovery domain; resolve other local UDP
5353 responders before enabling. The service rejects conflicting ownership;
it does not kill competitors or change systemd-resolved.

Restrictive host-input policies need explicit ingress UDP destination port
5353 permits. Current rules cannot narrow these permits to the mDNS multicast
destination; the worker validates packet destination/source/hop metadata.
Discovery does not permit unicast service connections or route IPv6 link-local
addresses. No firewall, NAT, IGMP/MLD routing or forwarding sysctl is changed.
OpenRC is supported for this worker independently of syslog's systemd-only
socket activation.

Read committed config at `/api/v1/services/mdns`; read applied lifecycle/loss
warnings at `/api/v1/services/mdns/status`, even after worker failure. Never
confuse local readiness with successful device discovery. Before production,
validate actual VLAN/nftables/IPv6 membership paths, devices, packet rates,
restart/reboot and management connectivity. See the
[contract](../FRONTEND_SPEC.md#617-native-mdns--dns-sd),
[build/qualification spec](MDNS_SPEC.md) and
[synthetic example](../examples/mdns.json), not a ready-to-apply replacement
configuration.

## Optional configuration SSH server

Ubuntu `install.sh` and full `upgrade.sh` now enable the daemon's **in-process**
configuration SSH server by default using
`Environment=NETCONTROL_SSH_LISTEN=127.0.0.1:2222` in the managed
`50-netcontrol-appliance-services.conf` drop-in. This is not a separate SSH
daemon process, system shell, SFTP server or supervised `sshd`.
`upgrade.sh --build-only` does not change this configuration.

An updated running Linux host device daemon also provides root-console key
creation without a browser or restart:
`sudo netcontrold --create-api-key console`. It prompts for a username and hidden
password on an unclaimed device, finishes onboarding and displays the new API key
once. Existing accounts/passwords are retained. Use that key with
`ssh -p 2222 apikey@127.0.0.1` from the appliance console; the default IPv4
loopback SSH listener is not reachable through LAN/WAN addresses.
The root-only `/run/netcontrol/control.sock` is independent of network
listeners and must have a root-owned mode-0700 directory and mode-0600 socket.
Bind/security failures stop startup. Custom `--control-socket PATH` must match on
daemon and client; no local key creation is available with `--auth-file`.
See [setup and error handling](CLI.md#browser-free-local-key-creation).
Do not record the terminal or redirect the displayed key.

For manual/OpenRC deployments, add `--ssh-listen 127.0.0.1:2222` to
`netcontrold_args` to enable the daemon's native SSH interpreter; add
`--ssh-host-key /var/lib/netcontrol/ssh-host-key`
to select a persistent private Ed25519 host-key file explicitly. Otherwise the
key defaults to `<state>.ssh-key`. Keep this key stable and owner-only; invalid
existing data fails startup rather than being regenerated.

To customize the script-managed listener, add a root-owned
`NETCONTROL_SSH_LISTEN=192.0.2.1:2222` line to `/etc/netcontrol/appliance.env`,
substituting a real management address. Environment-file values override the
managed default; explicit `--ssh-listen` arguments override both. Do not edit
the generated `50-netcontrol-appliance-services.conf`, which full upgrades
refresh.

To disable the environment-provided listener, use an operator-owned systemd
drop-in (for example `systemctl edit netcontrold`) containing:

```ini
[Service]
UnsetEnvironment=NETCONTROL_SSH_LISTEN
```

Also remove any explicit `--ssh-listen` argument from your custom `ExecStart`.
An empty or invalid address is an error, not an off switch. Then reload systemd
and restart from an independent OS SSH session/local console; both API and
embedded SSH sessions are interrupted. Operator-owned drop-ins survive full
upgrades. The bare daemon remains off when neither flag nor environment value
is provided.

Full upgrades replace the managed `0.0.0.0:2222` default with `127.0.0.1:2222`;
direct remote access using that former default stops after restart. Explicit
operator overrides remain effective: remove a non-loopback environment-file
value or `--ssh-listen` argument to use the loopback default. Review host-input
policy if intentionally binding a non-loopback address; wildcard binding includes
WAN addresses. Upgrading preserves the saved firewall and adds no SSH permit or
protective deny. A port
collision or insecure host-key file causes startup failure, not a silent
fallback to disabled SSH. No operating-system SSH service is changed.

Connect locally with `ssh -p 2222 apikey@127.0.0.1`, using an existing API key at the
password prompt after completing website onboarding. Scoped auth-file keys work
with their existing permissions. This does not use a device-account password or
spawn a system shell/sshd. SSH listens in the host management namespace and has
independent encrypted transport; optional SSH does not change HTTP defaults.

The CLI stages a private candidate, then applies/explicitly confirms it through
the existing complete-package transaction engine. It does not modify each
network setting immediately. See the [operator guide](CLI.md) for commands,
rollback, host trust, bounds and deployment acceptance. The package format and
four installed paths are unchanged.

## Package ownership and interrupted installation

The installer takes an exclusive lock under `/var/lib/netcontrol-package/`.
It records package ownership in `installed.json`, and writes a synchronized
`transaction.json` containing rollback data before replacing files.

- Existing unowned files or locally modified package files cause explicit
  failure; they are not overwritten.
- Identical package installation is permitted.
- Updates require the installed files to match their recorded checksums.
  Preserve a customized configuration outside the package transaction and
  explicitly review its deployment rather than expecting silent overwrite.
- The installer rejects symlinks in installation paths.
- Failed writes attempt rollback; rollback failure remains an explicit error
  and preserves recovery information.
- Interrupted installations block further installs until explicit recovery:

```sh
netcontrol-package recover
```

Recovery restores only the four package paths and the package receipt. The
installer never deletes/reset network state, account credentials, private
WireGuard keys, traffic history, or other application data. It does not
automatically import previous persisted schemas.

`--root <existing-directory>` installs/recoveries into an alternate filesystem
root for image construction and tests; installation is still Linux-only and
checks the package target against the running machine.

## Automatic builds and releases

[CI](../.github/workflows/build.yml) selects every new default-branch first-parent
commit in a push, not only its head. Documentation commits count; branch commits
inside a merge are represented by their default-branch merge commit.
History preceding the new immutable version seed is not retroactively released.
Default-branch runs are not auto-cancelled by newer pushes; a failed matrix
entry does not cancel other commits. PRs/other branches validate one head and
never publish.

The [reusable validation workflow](../.github/workflows/validate.yml) checks
release-automation tests, Rust formatting, tests, clippy, and
builds on Ubuntu 24.04 x86-64, and runs privileged Linux integration separately
on the same runner platform. Windows and ARM64 jobs are not run. Successful
checks gate publication, not compilation: each commit's
`x86_64-unknown-linux-musl` package build runs alongside both validation jobs.
Publication still requires all three jobs to succeed. The static daemon is
also used by the Ubuntu amd64 prebuilt installer. Package
format support for other architectures does not imply CI coverage.

Each job restores its own pinned Rust cache: checks, privileged integration and
musl packaging do not share build outputs. Cache keys include the Rust toolchain,
Cargo dependency inputs and relevant Rust environment; musl linker flags are
job-level environment so the cache sees them. Only default-branch runs save
caches, including reusable dependency artifacts from failed runs. Workspace
crates are not cached, so Git-derived software identity is rebuilt for the
selected commit. PRs/other branches can restore available caches but do not
save them. The first run or a toolchain/dependency change can still be cold.
No formatting, tests, Clippy, release build, package verification or serial
privileged-test gates are removed. APT setup remains unchanged.

Artifacts contain the package, standalone installer, public key, commit/target
build information, and SHA-256 checksums.
The amd64 job also prepares `netcontrol-ubuntu-amd64-<commit>` with the static
daemon, systemd unit and strict binary-mode SHA-256 manifest. It uses the same
opt-in upload gate and 14-day retention. Build artifacts can be retained before
the other checks finish; their presence does not establish a successful run or
approve a release. The Ubuntu bootstrap downloads the latest stable release's
binary/manifest rather than requiring a workflow run ID or OpenRC payload.

CI generates a temporary signing key and retains only its public key. This
verifies consistency but is not a stable publisher identity: trust only
artifacts from a reviewed commit and the expected authenticated workflow.
Checksums alone do not establish authenticity. Package artifact upload is
disabled on push/PR and requires the explicit manual `upload_packages` input.
After checks/native/static-package verification pass, CI uses the normal
`GITHUB_TOKEN` with job-scoped contents-write permission to create an immutable
`v<compiled-version>` tag pointing to that exact commit. No PAT/signing key or
version-bump commit is required. A draft holds the two Ubuntu assets until their
GitHub sizes/SHA-256 digests match the verified local binary/manifest; only then
is it published as stable. A failed upload stays draft; reruns repair drafts
and reuse existing matching published releases, never move tags or overwrite
published bytes. Concurrent publishers for the same commit are serialized.

Out-of-order CI completions cannot move `/releases/latest` backward: releases
are published with `make_latest:false`, then a globally serialized job chooses
the highest numeric calendar version on the current default mainline. Failed
commits may leave version gaps. No automatic appliance installation occurs.
Release notes link the exact commit's changelog; CI does not rewrite it or push
release commits, so it cannot create a version-bump loop.

Repository/tag rules must allow the Actions token to create releases/tags.
Do not force-push/rewrite the release mainline or change the immutable seed.
An interrupted/manual run can be retried. To replay a bounded default-branch
range, dispatch this workflow on the default branch with full `from_commit`
(exclusive) and `to_commit` (inclusive) SHAs. Without a range, manual default
runs revalidate/reuse the head release. GitHub's 256-matrix limit is an explicit
failure with batch-replay instructions, never silent truncation.

The native backend links `rustables` under GPL-3.0-or-later. No project
distribution license has been assigned; review combined-work licensing,
corresponding-source and notice obligations before distributing any binaries.
The implementation does not assign a new license on the user's behalf.
Automatic public Ubuntu binary publication is now explicitly authorized by the
user; complete that licensing/source/notice review before activating it.
Signed `.ncpkg` development uploads remain manual and are not attached to
automatic releases. No signed package repository, device deployment or
automatic frontend notification is added. Workflow/code changes alone are not
proof that a GitHub run or release has actually completed.
