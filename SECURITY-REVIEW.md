# Source audit and security review

- Audit date: 2026-12-13. Summary recorded: 2026-12-14.
- Reviewed commit:
  [`d5eab50676149ce53714b672a840119e1d2bdb73`](https://github.com/mayberryjp/firewall_backend/commit/d5eab50676149ce53714b672a840119e1d2bdb73).
- Scope: 201 tracked source/build files, containing 147,803 lines.
- Original result: 122 GitHub issues: 10 high, 97 medium and 15 low priority.
- Full-code validation completed 2026-12-15: 121 issues labeled `validated`;
  [#36](https://github.com/mayberryjp/firewall_backend/issues/36) labeled
  `false_positive`. All 122 remain open.
- Status: recommendations only. This document fixes no implementation issue
  and does not certify the appliance as secure or production-ready.

## Method and limitations

The review considered security, correctness, reliability, performance,
maintainability and useful feature opportunities. Files were reviewed
sequentially, with one primary source-file target at a time. Large files were
read in bounded ranges; narrow caller, helper, test and contract reads were
used to check concrete hypotheses. Files without a supported recommendation
produced no issue. No feature suggestions were forced.

Coverage included all five Rust workspace crates, tests, embedded UI source,
shell tools, service definitions, CI/release automation, Cargo/toolchain
manifests and the vendored DHCP library. Generated build outputs, lockfile
data and documentation were not separate source-review targets; relevant
documentation was consulted as context.

The review produced 126 candidate findings. Two overlapping pairs were combined
into single issues; a repeated clock-dependent test defect was attached to
[#30](https://github.com/mayberryjp/firewall_backend/issues/30); and a
vendored raw-DHCP-release defect with no current Netcontrol caller was not filed.
Unused DHCPv6 functionality was not presented as deployed appliance exposure.

Every created issue was checked for its title, explanation, short code quotation
and immutable reviewed-commit source link. All 126 candidate quotations matched
their cited source ranges. Source locations below refer to the reviewed commit;
they may move when implementation changes land. Issues contain the detailed
trigger, impact, recommendation, evidence and remaining acceptance checks.

Priorities are review triage estimates, not CVSS scores. Confidence values in the
security table are source-review estimates, not proof from live exploitation.
Most findings were established by source tracing; selected boundary, parser,
timing and state-machine probes were models rather than compiled Rust tests.
Future fixes still require focused reproductions and regression tests.

### Validation actually performed

- Passed: complete report coverage for all 201 inventoried files.
- Passed: source-range checks for all 126 candidate quotations.
- Passed: all 122 created issues existed with matching published evidence.
- Passed: `python -B -m unittest discover -s .github\scripts -p test_releases.py`
  (13 tests, isolated temporary Git repositories and a fake GitHub API).
- Focused shell syntax checks and non-mutating probes are recorded in the
  individual issues; these do not constitute a full installer or native suite.
- Not run: Rust tests, builds, Clippy or formatting checks; `cargo` and `rustc`
  were unavailable on PATH during the audit.
- Not run: privileged Linux networking, packet injection, service lifecycle,
  filesystem-crash, live browser or external receiver/collector acceptance.

The audit made no implementation changes and started no services, Docker/WSL
resources, dependency installations or large builds. The requested summary
commit is documentation-only; it does not deploy, tag or publish software.

## Full-code issue validation follow-up

The follow-up scan began on 2026-12-14 and completed on 2026-12-15. It checked
all 122 open issue claims against the complete codebase, following current
callers, validators, operational configuration projections, helpers, dependencies,
tests, recovery and shutdown paths rather than treating the original one-file
reports as proof. Runtime source at the local documentation-only commit matched
the public reviewed source commit above.

Results and GitHub readback:

- 121 issues received `validated`, an everyday-language explanation, a specific
  suggested fix, surrounding-safeguard analysis and validation limits.
- [#36](https://github.com/mayberryjp/firewall_backend/issues/36) received
  `false_positive`. [Operational configuration](crates/netcontrol-core/src/model.rs#L1073)
  removes disabled routes before workers are configured. With no enabled route
  using the monitor, [standalone ownership](crates/netcontrol-services/src/lib.rs#L792)
  creates its named worker and [restart dispatch](crates/netcontrol-native/src/linux.rs#L1790)
  already selects it correctly. Removing the enabled-route predicate would
  introduce the wrong dispatch rather than fix the alleged failure.
- All 122 issue bodies, labels and open states were read back. Each has exactly
  one requested classification label; original issue text was preserved below
  the new validation section. No issue was closed, and no new open issue was
  omitted at final verification.
- All 753 evidence references were checked against existing source ranges.
  Complete validation evidence and safe-check results are retained in each
  issue's validation section.

`validated` means the described problem or useful improvement is supported,
not that every sentence of the original report was accepted unchanged or that
the behavior was reproduced on a deployed appliance. Important corrections:

- [#101](https://github.com/mayberryjp/firewall_backend/issues/101) describes a
  real, intentional first-endpoint limitation, not a violation of the current
  contract. Multi-address failover is an optional enhancement requiring a
  deliberate contract change.
- [#49](https://github.com/mayberryjp/firewall_backend/issues/49) has recurring
  redundant WireGuard updates; quadratic CPU cost in an optimized build and
  actual appliance slowdown were not established.
- [#81](https://github.com/mayberryjp/firewall_backend/issues/81) concerns missing
  uplink-source-address enforcement, not escape through a different WAN device.
- [#103](https://github.com/mayberryjp/firewall_backend/issues/103) suppresses
  cleanup errors, but successful log appends are already synchronized. A failed
  final sync does not establish loss of recent acknowledged records.
- Test-only findings remain test defects, not evidence that the corresponding
  production protection is missing. Protocol/kernel-conditional findings retain
  their actual prerequisites and unexecuted acceptance checks.

Focused checks executed actual shell helpers/assertions with safe mocks where
possible, plus bounded in-memory checks and exact dependency/kernel/protocol
inspection. No Rust tests/builds or privileged Linux acceptance were run:
`cargo` and `rustc` remained unavailable on PATH. Translated models were not
reported as Rust execution. No networking, service, package or clock state was
changed; no fixes were implemented.

## Security-related highlights

These are a subset of the full issue inventory, not all reliability and
performance recommendations. Preconditions and unexecuted runtime checks remain
important: SSH exhaustion needs authentication, relay-agent impersonation
depends on server policy, and the ICMPv6 trigger requires local packet admission.
This table includes availability/resource risks as well as policy and reply
correlation defects; it does not imply unauthenticated remote exposure for each.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| [13](https://github.com/mayberryjp/firewall_backend/issues/13) | 🟠 HIGH | [SSH server](crates/netcontrold/src/ssh.rs#L426) | 426-428 | Authenticated clients can accumulate unbounded queued shell output. | 9/10 |
| [76](https://github.com/mayberryjp/firewall_backend/issues/76) | 🟠 HIGH | [Firewall takeover](crates/netcontrol-native/src/linux/takeover_firewall.rs#L281) | 281-289 | Dormant tables can suppress an active drop policy during import. | 9/10 |
| [91](https://github.com/mayberryjp/firewall_backend/issues/91) | 🟠 HIGH | [mDNS worker](crates/netcontrol-services/src/mdns/linux.rs#L1659) | 1659-1666 | Small repeated queries can retain hundreds of MiB of decoded requester state. | 9/10 |
| [82](https://github.com/mayberryjp/firewall_backend/issues/82) | 🟡 MEDIUM | [DHCP relay](crates/netcontrol-services/src/dhcp.rs#L143) | 143-146 | Clients can forge relay-agent identity in option 82. | 9/10 |
| [88](https://github.com/mayberryjp/firewall_backend/issues/88) | 🟡 MEDIUM | [Gateway socket](crates/netcontrol-services/src/gateway/socket.rs#L80) | 80-84 | Unrelated malformed ICMPv6 traffic can repeatedly reset gateway monitors. | 9/10 |
| [106](https://github.com/mayberryjp/firewall_backend/issues/106) | 🟡 MEDIUM | [Installer](install.sh#L386) | 386-392 | MOTD cleanup can delete unrelated PAM access restrictions. | 10/10 |
| [121](https://github.com/mayberryjp/firewall_backend/issues/121) | 🟡 MEDIUM | [DHCPv4 socket](third_party/mozim/src/dhcpv4/socket.rs#L67) | 67-72 | Reply admission omits client and selected-server identity checks. | 9/10 |

## Complete issue inventory

The table preserves all original issue numbers and priorities. Every entry is
now labeled `validated` except the explicitly disproven
[#36](https://github.com/mayberryjp/firewall_backend/issues/36); the live issue
validation section takes precedence over any qualified original impact claim.

### Core configuration and transactions

| Issue | Priority | Source | Lines | Recommendation |
|---|---|---|---|---|
| [#1](https://github.com/mayberryjp/firewall_backend/issues/1) | 🟠 HIGH | [engine.rs](crates/netcontrol-core/src/engine.rs#L682) | 682-684 | Keep periodic ticks working during active path tests |
| [#2](https://github.com/mayberryjp/firewall_backend/issues/2) | 🟡 MEDIUM | [engine.rs](crates/netcontrol-core/src/engine.rs#L2233) | 2233-2240 | Reserve journal capacity for rollback before applying changes |
| [#3](https://github.com/mayberryjp/firewall_backend/issues/3) | ⚪ LOW | [engine.rs](crates/netcontrol-core/src/engine.rs#L2672) | 2672 | Exclude software metadata from configuration drift |
| [#4](https://github.com/mayberryjp/firewall_backend/issues/4) | 🟡 MEDIUM | [store.rs](crates/netcontrol-core/src/store.rs#L171) | 171-173 | Reclaim staging journals abandoned by process crashes |
| [#5](https://github.com/mayberryjp/firewall_backend/issues/5) | 🟡 MEDIUM | [model.rs](crates/netcontrol-core/src/model.rs#L1049) | 1049 | Exclude default-blackhole metadata from operational change detection |
| [#6](https://github.com/mayberryjp/firewall_backend/issues/6) | 🟡 MEDIUM | [bgp.rs](crates/netcontrol-core/src/bgp.rs#L160) | 160-164 | Reject WireGuard BGP addresses owned by another peer |
| [#7](https://github.com/mayberryjp/firewall_backend/issues/7) | ⚪ LOW | [model_tests.rs](crates/netcontrol-core/src/model_tests.rs#L399) | 399-401 | Use distinct rules in the destination-rewrite limit test |
| [#8](https://github.com/mayberryjp/firewall_backend/issues/8) | 🟡 MEDIUM | [engine_tests.rs](crates/netcontrol-core/src/engine_tests.rs#L2487) | 2487-2491 | Construct a genuinely long path regardless of checkout location |
| [#9](https://github.com/mayberryjp/firewall_backend/issues/9) | ⚪ LOW | [engine_tests.rs](crates/netcontrol-core/src/engine_tests.rs#L4295) | 4295-4298 | Use otherwise-valid JSON to test the request-size limit |

### Management daemon and embedded UI

| Issue | Priority | Source | Lines | Recommendation |
|---|---|---|---|---|
| [#10](https://github.com/mayberryjp/firewall_backend/issues/10) | 🟠 HIGH | [http.rs](crates/netcontrold/src/http.rs#L1276) | 1276-1281 | Release the engine before reading Discord status |
| [#11](https://github.com/mayberryjp/firewall_backend/issues/11) | 🟡 MEDIUM | [http.rs](crates/netcontrold/src/http.rs#L624) | 624-626 | Honor HTTP/2 authority in the same-origin authentication check |
| [#12](https://github.com/mayberryjp/firewall_backend/issues/12) | 🟡 MEDIUM | [http.rs](crates/netcontrold/src/http.rs#L762) | 762-764 | Allow conditional-read headers during CORS preflight |
| [#13](https://github.com/mayberryjp/firewall_backend/issues/13) | 🟠 HIGH | [ssh.rs](crates/netcontrold/src/ssh.rs#L426) | 426-428 | Apply backpressure before queuing more shell output |
| [#14](https://github.com/mayberryjp/firewall_backend/issues/14) | ⚪ LOW | [ssh.rs](crates/netcontrold/src/ssh.rs#L613) | 613-619 | Delete only the final UTF-8 character on backspace |
| [#15](https://github.com/mayberryjp/firewall_backend/issues/15) | ⚪ LOW | [local_control.rs](crates/netcontrold/src/local_control.rs#L465) | 465 | Preserve the selected socket in LAN confirmation instructions |
| [#16](https://github.com/mayberryjp/firewall_backend/issues/16) | 🟡 MEDIUM | [discord.rs](crates/netcontrold/src/discord.rs#L372) | 372-376 | Keep the Discord manager alive when drop capture is disabled |
| [#17](https://github.com/mayberryjp/firewall_backend/issues/17) | 🟡 MEDIUM | [drop_export.rs](crates/netcontrold/src/drop_export.rs#L171) | 171 | Cache DNS timeouts before the HTTP deadline cancels the lookup |
| [#18](https://github.com/mayberryjp/firewall_backend/issues/18) | 🟡 MEDIUM | [drop_export.rs](crates/netcontrold/src/drop_export.rs#L420) | 420 | Restore disabled status when restarting an inactive exporter |
| [#19](https://github.com/mayberryjp/firewall_backend/issues/19) | ⚪ LOW | [dynamic_dns.rs](crates/netcontrold/src/dynamic_dns.rs#L253) | 253 | Reconcile retained statuses on an empty first configuration |
| [#20](https://github.com/mayberryjp/firewall_backend/issues/20) | 🟡 MEDIUM | [health.rs](crates/netcontrold/src/health.rs#L153) | 153-154 | Preserve service warnings when an individual status read fails |
| [#21](https://github.com/mayberryjp/firewall_backend/issues/21) | ⚪ LOW | [health.rs](crates/netcontrold/src/health.rs#L97) | 97-100 | Use interface identity for DHCP relay component IDs |
| [#22](https://github.com/mayberryjp/firewall_backend/issues/22) | 🟡 MEDIUM | [host_system.rs](crates/netcontrold/src/host_system.rs#L80) | 80-84 | Verify both timezone files before reporting a successful apply |
| [#23](https://github.com/mayberryjp/firewall_backend/issues/23) | 🟡 MEDIUM | [mqtt.rs](crates/netcontrold/src/mqtt.rs#L1039) | 1039-1045 | Keep sensor removals replayable for disconnected Home Assistant |
| [#24](https://github.com/mayberryjp/firewall_backend/issues/24) | 🟡 MEDIUM | [provision.rs](crates/netcontrold/src/provision.rs#L384) | 384-386 | Allow automatically captured conntrack settings in the factory LAN check |
| [#25](https://github.com/mayberryjp/firewall_backend/issues/25) | 🟡 MEDIUM | [provision.rs](crates/netcontrold/src/provision.rs#L196) | 196 | Validate tagged takeover using the actual parent MTU |
| [#26](https://github.com/mayberryjp/firewall_backend/issues/26) | 🟡 MEDIUM | [updates.rs](crates/netcontrold/src/updates.rs#L241) | 241-249 | Honor the daemon's startup timeout during upgrades |
| [#27](https://github.com/mayberryjp/firewall_backend/issues/27) | 🟡 MEDIUM | [netcontrol-state-convert.rs](crates/netcontrold/src/bin/netcontrol-state-convert.rs#L531) | 531-536 | Check native replacements against the native reader's size limit |
| [#28](https://github.com/mayberryjp/firewall_backend/issues/28) | ⚪ LOW | [netcontrol-state-convert.rs](crates/netcontrold/src/bin/netcontrol-state-convert.rs#L913) | 913 | Gate successful conversion tests to supported operating systems |
| [#29](https://github.com/mayberryjp/firewall_backend/issues/29) | ⚪ LOW | [index.html](crates/netcontrold/assets/index.html#L20) | 20 | Use the UTF-8 byte minimum when validating setup passwords |
| [#30](https://github.com/mayberryjp/firewall_backend/issues/30) | 🟡 MEDIUM | [cli.rs](crates/netcontrold/tests/cli.rs#L2) | 2-9 | Stop recomputing expected revisions from the wall clock |
| [#31](https://github.com/mayberryjp/firewall_backend/issues/31) | 🟡 MEDIUM | [front_door.rs](crates/netcontrold/tests/front_door.rs#L342) | 342-348 | Capture logs from the blocking HTTP dispatcher |
| [#32](https://github.com/mayberryjp/firewall_backend/issues/32) | 🟡 MEDIUM | [local_control.rs](crates/netcontrold/tests/local_control.rs#L535) | 535-537 | Make the non-root probe send a valid control request |
| [#33](https://github.com/mayberryjp/firewall_backend/issues/33) | 🟡 MEDIUM | [startup.rs](crates/netcontrold/tests/startup.rs#L146) | 146-151 | Give the STOPPING notification loop an overall deadline |
| [#34](https://github.com/mayberryjp/firewall_backend/issues/34) | ⚪ LOW | [startup.rs](crates/netcontrold/tests/startup.rs#L357) | 357-364 | Clear inherited upgrade configuration in startup-error subprocesses |

### Linux networking and telemetry

| Issue | Priority | Source | Lines | Recommendation |
|---|---|---|---|---|
| [#35](https://github.com/mayberryjp/firewall_backend/issues/35) | 🟡 MEDIUM | [linux.rs](crates/netcontrol-native/src/linux.rs#L1794) | 1794-1797 | Reuse the guarded DHCP retry path for process restarts |
| [#36](https://github.com/mayberryjp/firewall_backend/issues/36) | 🟡 MEDIUM (original) | [linux.rs](crates/netcontrol-native/src/linux.rs#L1800) | 1800-1803 | **False positive:** disabled routes are filtered before worker ownership; current restart dispatch is correct |
| [#37](https://github.com/mayberryjp/firewall_backend/issues/37) | 🟡 MEDIUM | [linux.rs](crates/netcontrol-native/src/linux.rs#L1806) | 1806-1807 | Restart only the named gateway instead of the whole route coordinator |
| [#38](https://github.com/mayberryjp/firewall_backend/issues/38) | ⚪ LOW | [conntrack.rs](crates/netcontrol-native/src/conntrack.rs#L230) | 230-231 | Decode TCP state 9 as SYN_SENT2 |
| [#39](https://github.com/mayberryjp/firewall_backend/issues/39) | 🟡 MEDIUM | [experience_analysis.rs](crates/netcontrol-native/src/experience_analysis.rs#L517) | 517-520 | Recognize repeated data-bearing SYNs without resetting the flow |
| [#40](https://github.com/mayberryjp/firewall_backend/issues/40) | 🟡 MEDIUM | [experience_analysis.rs](crates/netcontrol-native/src/experience_analysis.rs#L565) | 565-567 | Keep untracked TCP DNS flows marked incomplete across buckets |
| [#41](https://github.com/mayberryjp/firewall_backend/issues/41) | 🟡 MEDIUM | [experience_analysis.rs](crates/netcontrol-native/src/experience_analysis.rs#L983) | 983-990 | Mark capture coverage incomplete when an ACK crosses an unseen gap |
| [#42](https://github.com/mayberryjp/firewall_backend/issues/42) | 🟡 MEDIUM | [experience_analysis.rs](crates/netcontrol-native/src/experience_analysis.rs#L1195) | 1195-1202 | Retain ambiguity protection for invalidated DNS attempts |
| [#43](https://github.com/mayberryjp/firewall_backend/issues/43) | 🟠 HIGH | [experience_store.rs](crates/netcontrol-native/src/experience_store.rs#L471) | 471-478 | Do not interpret stale request timestamps as clock rollbacks |
| [#44](https://github.com/mayberryjp/firewall_backend/issues/44) | 🟡 MEDIUM | [experience_store.rs](crates/netcontrol-native/src/experience_store.rs#L2370) | 2370-2373 | Defer early post-rollback buckets instead of killing a full store |
| [#45](https://github.com/mayberryjp/firewall_backend/issues/45) | 🟡 MEDIUM | [experience_store.rs](crates/netcontrol-native/src/experience_store.rs#L387) | 387-391 | Publish a new database only after its schema commits |
| [#46](https://github.com/mayberryjp/firewall_backend/issues/46) | 🟡 MEDIUM | [experience_store.rs](crates/netcontrol-native/src/experience_store.rs#L488) | 488-490 | Record forward clock steps as retained discontinuities |
| [#47](https://github.com/mayberryjp/firewall_backend/issues/47) | 🟡 MEDIUM | [link_monitor.rs](crates/netcontrol-native/src/link_monitor.rs#L175) | 175-179 | Exclude TCP resets from receiver-window pressure metrics |
| [#48](https://github.com/mayberryjp/firewall_backend/issues/48) | 🟡 MEDIUM | [adoption.rs](crates/netcontrol-native/src/linux/adoption.rs#L119) | 119-124 | Include repeated address assignments in the source fingerprint |
| [#49](https://github.com/mayberryjp/firewall_backend/issues/49) | 🟡 MEDIUM | [kernel.rs](crates/netcontrol-native/src/linux/bgp/kernel.rs#L200) | 200-205 | Skip unchanged WireGuard peers after processing their entries |
| [#50](https://github.com/mayberryjp/firewall_backend/issues/50) | 🟡 MEDIUM | [mod.rs](crates/netcontrol-native/src/linux/bgp/mod.rs#L329) | 329-332 | Parse buffered messages before rejecting a valid receive burst |
| [#51](https://github.com/mayberryjp/firewall_backend/issues/51) | 🟡 MEDIUM | [mod.rs](crates/netcontrol-native/src/linux/bgp/mod.rs#L658) | 658-662 | Try an eligible alternate when the preferred path fails ownership checks |
| [#52](https://github.com/mayberryjp/firewall_backend/issues/52) | 🟡 MEDIUM | [wire.rs](crates/netcontrol-native/src/linux/bgp/wire.rs#L67) | 67-68 | Ignore padding bits in received IPv4 prefixes |
| [#53](https://github.com/mayberryjp/firewall_backend/issues/53) | 🟡 MEDIUM | [wire.rs](crates/netcontrol-native/src/linux/bgp/wire.rs#L228) | 228-231 | Accept the Partial bit on AGGREGATOR attributes |
| [#54](https://github.com/mayberryjp/firewall_backend/issues/54) | 🟡 MEDIUM | [store.rs](crates/netcontrol-native/src/linux/deny_log/store.rs#L147) | 147 | Load committed notification settings before capture starts |
| [#55](https://github.com/mayberryjp/firewall_backend/issues/55) | 🟠 HIGH | [dhcp_client.rs](crates/netcontrol-native/src/linux/dhcp_client.rs#L723) | 723-725 | Create VLAN devices before initializing their DHCP clients |
| [#56](https://github.com/mayberryjp/firewall_backend/issues/56) | 🟡 MEDIUM | [dhcp_client.rs](crates/netcontrol-native/src/linux/dhcp_client.rs#L796) | 796-797 | Continue DHCP discovery when a rejected lease has no saved file |
| [#57](https://github.com/mayberryjp/firewall_backend/issues/57) | 🟡 MEDIUM | [dhcp_monitors.rs](crates/netcontrol-native/src/linux/dhcp_monitors.rs#L502) | 502-508 | Report failed probe workers instead of waiting for DHCP |
| [#58](https://github.com/mayberryjp/firewall_backend/issues/58) | 🟡 MEDIUM | [dhcp_monitors.rs](crates/netcontrol-native/src/linux/dhcp_monitors.rs#L684) | 684-686 | Do slow monitor work outside the shared DHCP lease lock |
| [#59](https://github.com/mayberryjp/firewall_backend/issues/59) | 🟡 MEDIUM | [experience.rs](crates/netcontrol-native/src/linux/experience.rs#L1426) | 1426-1427 | Discard unfinished transport counters when starting a new configuration epoch |
| [#60](https://github.com/mayberryjp/firewall_backend/issues/60) | 🟡 MEDIUM | [experience.rs](crates/netcontrol-native/src/linux/experience.rs#L969) | 969-970 | Check effective routes before treating a subnet address as directly attached |
| [#61](https://github.com/mayberryjp/firewall_backend/issues/61) | 🟡 MEDIUM | [host_integration.rs](crates/netcontrol-native/src/linux/host_integration.rs#L1418) | 1418-1423 | Make the Ethernet rollback fixture fail after networking changes |
| [#62](https://github.com/mayberryjp/firewall_backend/issues/62) | 🟡 MEDIUM | [integration.rs](crates/netcontrol-native/src/linux/integration.rs#L612) | 612-616 | Wait for relay telemetry before asserting exact counts |
| [#63](https://github.com/mayberryjp/firewall_backend/issues/63) | 🟡 MEDIUM | [ipv6.rs](crates/netcontrol-native/src/linux/ipv6.rs#L258) | 258-260 | Preserve IPv6 route lifetimes when restoring captured routes |
| [#64](https://github.com/mayberryjp/firewall_backend/issues/64) | 🟡 MEDIUM | [link_monitor.rs](crates/netcontrol-native/src/linux/link_monitor.rs#L1513) | 1513-1514 | Compare zero-window observations before combining interfaces |
| [#65](https://github.com/mayberryjp/firewall_backend/issues/65) | ⚪ LOW | [netfilter.rs](crates/netcontrol-native/src/linux/netfilter.rs#L875) | 875-878 | Gate nftables-only tests on the nftables feature |
| [#66](https://github.com/mayberryjp/firewall_backend/issues/66) | 🟡 MEDIUM | [networking.rs](crates/netcontrol-native/src/linux/networking.rs#L2293) | 2293-2297 | Use the updated parent MTU when creating VLANs |
| [#67](https://github.com/mayberryjp/firewall_backend/issues/67) | 🟡 MEDIUM | [networking.rs](crates/netcontrol-native/src/linux/networking.rs#L2405) | 2405-2410 | Install direct next-hop routes before gateway routes |
| [#68](https://github.com/mayberryjp/firewall_backend/issues/68) | 🟡 MEDIUM | [networking.rs](crates/netcontrol-native/src/linux/networking.rs#L2458) | 2458-2463 | Normalize IPv6 zero priority before comparing owned routes |
| [#69](https://github.com/mayberryjp/firewall_backend/issues/69) | 🟠 HIGH | [offloads.rs](crates/netcontrol-native/src/linux/offloads.rs#L293) | 293-296 | Retry kernel updates when only active offload bits differ |
| [#70](https://github.com/mayberryjp/firewall_backend/issues/70) | 🟡 MEDIUM | [path_test.rs](crates/netcontrol-native/src/linux/path_test.rs#L302) | 302-304 | Keep cleanup retryable when unlink succeeds but directory sync fails |
| [#71](https://github.com/mayberryjp/firewall_backend/issues/71) | 🟡 MEDIUM | [permits.rs](crates/netcontrol-native/src/linux/path_test/permits.rs#L264) | 264-266 | Fence cleanup deletions against concurrent firewall edits |
| [#72](https://github.com/mayberryjp/firewall_backend/issues/72) | 🟡 MEDIUM | [route_health.rs](crates/netcontrol-native/src/linux/route_health.rs#L40) | 40-48 | Canonicalize desired route ordering before comparing and saving the ledger |
| [#73](https://github.com/mayberryjp/firewall_backend/issues/73) | 🟡 MEDIUM | [routes.rs](crates/netcontrol-native/src/linux/routes.rs#L54) | 54-56 | Avoid panicking when exporting valid IPv6 tunnel options |
| [#74](https://github.com/mayberryjp/firewall_backend/issues/74) | 🟡 MEDIUM | [takeover.rs](crates/netcontrol-native/src/linux/takeover.rs#L336) | 336-338 | Import DHCP clients on supported VLAN interfaces |
| [#75](https://github.com/mayberryjp/firewall_backend/issues/75) | 🟡 MEDIUM | [takeover.rs](crates/netcontrol-native/src/linux/takeover.rs#L748) | 748-750 | Delete unsupported addresses instead of aborting takeover |
| [#76](https://github.com/mayberryjp/firewall_backend/issues/76) | 🟠 HIGH | [takeover_firewall.rs](crates/netcontrol-native/src/linux/takeover_firewall.rs#L281) | 281-289 | Exclude dormant tables from firewall import |
| [#77](https://github.com/mayberryjp/firewall_backend/issues/77) | 🟡 MEDIUM | [takeover_firewall.rs](crates/netcontrol-native/src/linux/takeover_firewall.rs#L353) | 353-361 | Avoid creating empty input policies for every interface |
| [#78](https://github.com/mayberryjp/firewall_backend/issues/78) | 🟡 MEDIUM | [takeover_legacy.rs](crates/netcontrol-native/src/linux/takeover_legacy.rs#L100) | 100-103 | Disable legacy ARP filters during host takeover |
| [#79](https://github.com/mayberryjp/firewall_backend/issues/79) | 🟡 MEDIUM | [wireguard_dns.rs](crates/netcontrol-native/src/linux/wireguard_dns.rs#L318) | 318-324 | Preserve roaming endpoints when the DNS selection is unchanged |
| [#80](https://github.com/mayberryjp/firewall_backend/issues/80) | 🟡 MEDIUM | [wireguard_uplink.rs](crates/netcontrol-native/src/linux/wireguard_uplink.rs#L88) | 88-93 | Canonicalize zero route metrics before comparing kernel state |
| [#81](https://github.com/mayberryjp/firewall_backend/issues/81) | 🟡 MEDIUM | [wireguard_uplink.rs](crates/netcontrol-native/src/linux/wireguard_uplink.rs#L226) | 226-231 | Require an available uplink source address for direct transport routes |

### In-process protocol services

| Issue | Priority | Source | Lines | Recommendation |
|---|---|---|---|---|
| [#82](https://github.com/mayberryjp/firewall_backend/issues/82) | 🟡 MEDIUM | [dhcp.rs](crates/netcontrol-services/src/dhcp.rs#L143) | 143-146 | Reject forged relay-agent information from downstream clients |
| [#83](https://github.com/mayberryjp/firewall_backend/issues/83) | 🟡 MEDIUM | [dhcp.rs](crates/netcontrol-services/src/dhcp.rs#L296) | 296-300 | Disable reception on the transmit-only packet socket |
| [#84](https://github.com/mayberryjp/firewall_backend/issues/84) | 🟡 MEDIUM | [flow.rs](crates/netcontrol-services/src/flow.rs#L673) | 673-678 | Cap NetFlow v5 datagrams at 30 records |
| [#85](https://github.com/mayberryjp/firewall_backend/issues/85) | 🟡 MEDIUM | [gateway.rs](crates/netcontrol-services/src/gateway.rs#L527) | 527-528 | Preserve the observation time when publishing gateway health |
| [#86](https://github.com/mayberryjp/firewall_backend/issues/86) | ⚪ LOW | [gateway.rs](crates/netcontrol-services/src/gateway.rs#L219) | 219-221 | Update the transition timestamp when health becomes Unknown |
| [#87](https://github.com/mayberryjp/firewall_backend/issues/87) | 🟡 MEDIUM | [socket.rs](crates/netcontrol-services/src/gateway/socket.rs#L58) | 58 | Reject receive timestamps synthesized when the reply is read |
| [#88](https://github.com/mayberryjp/firewall_backend/issues/88) | 🟡 MEDIUM | [socket.rs](crates/netcontrol-services/src/gateway/socket.rs#L80) | 80-84 | Do not treat every raw-socket drop as receive-queue overflow |
| [#89](https://github.com/mayberryjp/firewall_backend/issues/89) | 🟡 MEDIUM | [mdns.rs](crates/netcontrol-services/src/mdns.rs#L629) | 629-635 | Refresh provider-derived instances on every SRV announcement |
| [#90](https://github.com/mayberryjp/firewall_backend/issues/90) | 🟡 MEDIUM | [mdns.rs](crates/netcontrol-services/src/mdns.rs#L573) | 573-574 | Retain shared hosts while any allowed instance still references them |
| [#91](https://github.com/mayberryjp/firewall_backend/issues/91) | 🟠 HIGH | [linux.rs](crates/netcontrol-services/src/mdns/linux.rs#L1659) | 1659-1666 | Avoid retaining requester state for queries that are never sent |
| [#92](https://github.com/mayberryjp/firewall_backend/issues/92) | 🟡 MEDIUM | [linux.rs](crates/netcontrol-services/src/mdns/linux.rs#L1513) | 1513-1517 | Defend established publications against later probe queries |
| [#93](https://github.com/mayberryjp/firewall_backend/issues/93) | 🟡 MEDIUM | [linux.rs](crates/netcontrol-services/src/mdns/linux.rs#L1220) | 1220-1227 | Keep individual unicast routing failures from stopping all mDNS |
| [#94](https://github.com/mayberryjp/firewall_backend/issues/94) | 🟡 MEDIUM | [linux.rs](crates/netcontrol-services/src/mdns/linux.rs#L858) | 858-862 | Reset every global counter on automatic worker retry |
| [#95](https://github.com/mayberryjp/firewall_backend/issues/95) | 🟡 MEDIUM | [ntp.rs](crates/netcontrol-services/src/ntp.rs#L154) | 154-158 | Refresh resolved NTP endpoints after silent failures |
| [#96](https://github.com/mayberryjp/firewall_backend/issues/96) | 🟡 MEDIUM | [ntp.rs](crates/netcontrol-services/src/ntp.rs#L200) | 200 | Limit stored errors from malformed NTP replies |
| [#97](https://github.com/mayberryjp/firewall_backend/issues/97) | ⚪ LOW | [path_test.rs](crates/netcontrol-services/src/path_test.rs#L1278) | 1278-1287 | Preserve failure reasons in received peer TCP trials |
| [#98](https://github.com/mayberryjp/firewall_backend/issues/98) | 🟡 MEDIUM | [resolve.rs](crates/netcontrol-services/src/resolve.rs#L138) | 138-144 | Accept valid nameserver whitespace and trailing comments |
| [#99](https://github.com/mayberryjp/firewall_backend/issues/99) | 🟠 HIGH | [syslog.rs](crates/netcontrol-services/src/syslog.rs#L445) | 445-450 | Isolate local capture from slow collectors |
| [#100](https://github.com/mayberryjp/firewall_backend/issues/100) | 🟡 MEDIUM | [syslog.rs](crates/netcontrol-services/src/syslog.rs#L463) | 463-472 | Drop oversized records without restarting capture |
| [#101](https://github.com/mayberryjp/firewall_backend/issues/101) | 🟡 MEDIUM | [syslog.rs](crates/netcontrol-services/src/syslog.rs#L223) | 223-224 | Try other resolved addresses before failing a collector |
| [#102](https://github.com/mayberryjp/firewall_backend/issues/102) | 🟡 MEDIUM | [syslog.rs](crates/netcontrol-services/src/syslog.rs#L470) | 470-471 | Limit syslog timestamps to microsecond precision |
| [#103](https://github.com/mayberryjp/firewall_backend/issues/103) | 🟡 MEDIUM | [worker.rs](crates/netcontrol-services/src/worker.rs#L171) | 171-173 | Preserve and report worker shutdown failures |

### Signed packaging

| Issue | Priority | Source | Lines | Recommendation |
|---|---|---|---|---|
| [#104](https://github.com/mayberryjp/firewall_backend/issues/104) | 🟡 MEDIUM | [main.rs](crates/netcontrol-package/src/main.rs#L629) | 629-633 | Make the recovery journal support the accepted package size |
| [#105](https://github.com/mayberryjp/firewall_backend/issues/105) | 🟡 MEDIUM | [main.rs](crates/netcontrol-package/src/main.rs#L553) | 553-555 | Persist new directory entries before relying on the rollback journal |

### Installer and operator scripts

| Issue | Priority | Source | Lines | Recommendation |
|---|---|---|---|---|
| [#106](https://github.com/mayberryjp/firewall_backend/issues/106) | 🟡 MEDIUM | [install.sh](install.sh#L386) | 386-392 | Preserve unrelated PAM rules when removing MOTD entries |
| [#107](https://github.com/mayberryjp/firewall_backend/issues/107) | 🟡 MEDIUM | [hardening.sh](hardening.sh#L72) | 72-75 | Abort planning when the package database cannot be queried |
| [#108](https://github.com/mayberryjp/firewall_backend/issues/108) | 🟡 MEDIUM | [reset.sh](reset.sh#L83) | 83 | Validate the LAN host prefix before stopping the daemon |
| [#109](https://github.com/mayberryjp/firewall_backend/issues/109) | 🟡 MEDIUM | [install_tests.sh](packaging/native/install_tests.sh#L2072) | 2072 | Keep plain disable from stopping units in the policy mock |
| [#110](https://github.com/mayberryjp/firewall_backend/issues/110) | 🟡 MEDIUM | [install_tests.sh](packaging/native/install_tests.sh#L1722) | 1722 | Stub journalctl in the upgrade recovery fixture |
| [#111](https://github.com/mayberryjp/firewall_backend/issues/111) | ⚪ LOW | [install_tests.sh](packaging/native/install_tests.sh#L1354) | 1354 | Require help to succeed before testing its output |

### Vendored DHCPv4 client used by Netcontrol

| Issue | Priority | Source | Lines | Recommendation |
|---|---|---|---|---|
| [#112](https://github.com/mayberryjp/firewall_backend/issues/112) | 🟡 MEDIUM | [client.rs](third_party/mozim/src/dhcpv4/client.rs#L67) | 67-73 | Honor the saved lease during client initialization |
| [#113](https://github.com/mayberryjp/firewall_backend/issues/113) | 🟡 MEDIUM | [client.rs](third_party/mozim/src/dhcpv4/client.rs#L174) | 174-185 | Refresh the transaction ID when restarting acquisition |
| [#114](https://github.com/mayberryjp/firewall_backend/issues/114) | 🟡 MEDIUM | [discovery.rs](third_party/mozim/src/dhcpv4/discovery.rs#L27) | 27-35 | Surface permanent discovery errors instead of retrying forever |
| [#115](https://github.com/mayberryjp/firewall_backend/issues/115) | 🟡 MEDIUM | [lease.rs](third_party/mozim/src/dhcpv4/lease.rs#L242) | 242-247 | Constrain timer jitter by the other lease deadlines |
| [#116](https://github.com/mayberryjp/firewall_backend/issues/116) | 🟠 HIGH | [msg.rs](third_party/mozim/src/dhcpv4/msg.rs#L374) | 374-376 | Omit address-selection options from renewals and rebindings |
| [#117](https://github.com/mayberryjp/firewall_backend/issues/117) | 🟡 MEDIUM | [msg.rs](third_party/mozim/src/dhcpv4/msg.rs#L199) | 199-204 | Parse overloaded header fields as DHCP options |
| [#118](https://github.com/mayberryjp/firewall_backend/issues/118) | 🟡 MEDIUM | [option.rs](third_party/mozim/src/dhcpv4/option.rs#L440) | 440-445 | Decode DHCP options strictly within their declared lengths |
| [#119](https://github.com/mayberryjp/firewall_backend/issues/119) | 🟡 MEDIUM | [option.rs](third_party/mozim/src/dhcpv4/option.rs#L466) | 466-468 | Reassemble repeated option fragments before decoding them |
| [#120](https://github.com/mayberryjp/firewall_backend/issues/120) | 🟡 MEDIUM | [option.rs](third_party/mozim/src/dhcpv4/option.rs#L512) | 512-516 | Clear host bits in decoded classless route destinations |
| [#121](https://github.com/mayberryjp/firewall_backend/issues/121) | 🟡 MEDIUM | [socket.rs](third_party/mozim/src/dhcpv4/socket.rs#L67) | 67-72 | Validate client and selected-server identity before honoring replies |
| [#122](https://github.com/mayberryjp/firewall_backend/issues/122) | 🟡 MEDIUM | [socket.rs](third_party/mozim/src/dhcpv4/socket.rs#L254) | 254-256 | Bind the UDP socket to its interface before reserving port 68 |

## Follow-up

Reproduce the selected issue before changing behavior, add a focused regression,
and validate the required Linux paths on disposable, appropriately privileged
resources. Prioritize externally triggerable resource exhaustion and imported
firewall-policy correctness, together with the high-priority availability and
recovery failures. The issue inventory is a starting point for implementation,
not evidence that any recommendation has been fixed.

This documentation introduces no HTTP/API, configuration, authentication,
deployment or frontend contract change. Future fixes must evaluate their own
contract and frontend impact. No frontend handoff is required for this summary.
See the [daily journal](docs/journal/2026-12-14.md) for the authorized summary
commit's scope and validation, and the
[validation follow-up journal](docs/journal/2026-12-15.md) for the later scan
and its separately authorized documentation commit.
