# Acceptance and evidence contract

**Goal:** Prove the delivered features of [PROJECT-SPEC.md](PROJECT-SPEC.md) on exact source, build, package and network environments. This document owns the **test matrix and proof threshold**; Issues own unfinished work and PR/CI/Release artifacts own particular runs and verdicts.

## Evidence rules

- Identify the exact commit, release/archive hash, official upstream sing-box version, OS/kernel/architecture, actual active profile path (without secrets), relevant host baseline, required duration, results and rollback evidence.
- Record **PASS / FAIL / NOT_RUN / UNSUPPORTED** explicitly. Never infer a real foreign VPN path from a healthy sing-box process, Direct internet request, code test, Docker loopback, a Windows client or synthetic network outage.
- Evidence levels differ: **source/unit**, **disposable installed Linux guest**, **independently observed real Iran/foreign field path**, **source-trusted, SHA256-checked distributable artifact**, and **separately authorized production rollout**. A lower level never implies a higher one.
- Privileged/network-affecting implementation needs exact-candidate fault and safety tests and **fresh author-separated high-assurance review**. Production server changes and publication require their own applicable Owner approval. No real customer server is an initial test host.

Owner-approved **proportional recovery** requires representative evidence for normal Disconnect, unexpected Core exit, safe restoration of Direct/off, and common selected-path failures. It does not demand exhaustive fault permutations or a guarantee against arbitrary simultaneous privileged host writers. Unknown ownership still preserves third-party resources and is reported uncertain; unsupported paths are not labeled PASS.

## Change-scoped CI

The [scope selector](../scripts/qa/ci-scope.py) uses the complete effective Git diff, including deletions and renames. Select the smallest relevant qualification; do not repeat an unchanged test merely because the PR was merged.

| Changed inputs | Qualification |
| --- | --- |
| README, contributor instructions, documentation prose and catalog metadata | No product build or test. Only lightweight scope and required-check reconciliation. Executable distribution examples select their own shell fixture checks. |
| Ordinary Go comments and neutral menu captions | Compare parsed tokens, preserving directives and action keys. Shorter/equivalent ASCII word layouts need no product tests; changed wrapping or Unicode selects only the PTY layout check. Safety/status copy, functional edits and uncertain inputs use the affected runtime lanes. |
| Go source | Affected Go package(s), native prerequisites and selected runtime/terminal/installed checks. Internal runtime changes include dependent CLI and journal race checks. |
| Go tests only | Relevant Go package; installed tests only for guest-related or unclassified internal test inputs. |
| Installer, release tools, bundle, dependency and dataset inputs | Relevant package, bootstrap, native online prerequisites and installed checks; shared or unknown inputs qualify conservatively. |
| QA helpers, fixture tests, CI policy | Their corresponding qualification lanes, not unrelated product checks. Hermetic package-contract tests do not build packages; changed field archive drivers use one real Debian 12 bundle. |

Candidate QA runs on pull requests, not again on every merge to main. The existing required check reports success only when the selected unprivileged jobs succeeded and unselected jobs were skipped. The separate installed-host workflow preserves trusted-base, same-repository admission and exact merge-parent validation. Its source comparison helper is also read from the verified base, never executed from the candidate. Unknown runtime inputs select full qualification. Both workflows support explicit full manual qualification; privileged installed-host execution remains separately gated. The release matrix below applies when qualifying a release or a materially affected behavior, not to every documentation edit.

## Required release matrix

| Area | Observable acceptance | Evidence |
| --- | --- | --- |
| Release integrity and support | Actual Official/Mirror source trust through TLS (or trusted offline upload), exact immutable SHA256 and full payload/source/target binding, third-party redistribution compliance and real OS/arch/kernel support; no guessed public URL or claim of independent publisher signature | Exact archive, sidecars, checked manifest and Debian 12/13 installed evidence |
| Three acquisition choices | Official online, operator-hosted **HTTPS mirror** and locally uploaded archives all install/update the **same verified bundle** through one installer; bad mirror/TLS/index/SHA256/redirect/version fails safely. Local archives never download Server Connect/Core/rules project assets. If native prerequisites are missing, the host's already configured trusted Debian APT sources may supply those OS packages (including domestic mirrors); with all prerequisites present, APT is skipped. `--verify-only` never changes packages. Explicit later VPN Connect/probes are a separate path. | Separate official/mirror/local-archive installation records, exact artifact identity, Debian 12/13 missing-only APT and no-APT smoke tests, local-archive source isolation |
| Basic lifecycle | First install defaults Direct; saved profile and routing rules persist across Disconnect/re-enable and ordinary reinstall/update; re-enable revalidates/reapplies saved policy without repeating setup. Explicit Off or guard-confirmed Direct recovery removes all product-owned host-wide routing **and VPN-only blocks**, restoring normal host paths; interrupted update has a recoverable prior state | Packaged host inventory, before/after native routes/rules and enable-off-enable verification |
| Profile and Proxy Only | Accepted sing-box formats validate with real core; selected APT, normal CLI and supported WordPress calls genuinely use the explicit proxy; direct apps unaffected; failed upstream does not leave stale proxy residue or leak selected traffic | Installed pinned core, app-specific requests, negative outage tests |
| Operator menu and CLI | Same behavior in interactive and stable structured CLI: import/select/test profile, Connect/Disconnect, status, rule add/remove/import, selected profile and Direct/VPN path proof, confirmation deadline, health/recovery and explicit unsupported/uncertain states; no credential leakage | Real installed CLI/menu flows and negative input/state cases |
| Smart Routing TUN | Real sing-box TUN carries ordinary host-origin traffic from proxy-unaware applications/aaPanel installer equivalents, APT, Git, WordPress and others **without per-app settings or PID/Job selection**. Distinct Iran Direct and other-public VPN egress are independently observed | Disposable installed Linux kernel/TUN and two-sided packet/exit observations, then representative authorized field paths |
| Rules and datasets | Offline-bundled Iranian IP prefixes, domain/IP/CIDR Direct/VPN overrides and trusted list imports give correct precedence **including port-53 UDP/TCP DNS**; unmatched public DNS remains on the VPN-detoured resolver, while supported private, explicit Direct/VPN and domestic-estimate address decisions must not be preempted by DNS interception. Overlapping/malformed/stale data and raw-IP/domain-only cases cannot silently misroute | Independent DNS/packet observations (ordinary and outage paths), verified version/hash, negative updates; Core config/rule-order tests alone are not packet proof |
| Protocol and leak coverage | TCP, UDP, DNS, IPv4, IPv6, required namespaces and profile transport are genuinely supported or explicitly rejected. **While Smart Routing is active/degraded**, VPN-required foreign flows do not silently bypass Direct after failure. A verified switch to Direct/off instead restores ordinary host routing without residual product VPN-only blocks, with truthful mode/status reporting | Positive/negative path-bound packet capture per advertised combination and distinct confirmed Direct/off transition |
| VPN endpoint/bootstrap | Outer VPN connection and endpoint DNS do not recurse through their own TUN; no false VPN-health proof from Direct path | Underlay and inner data-plane observed separately |
| Hosting and foreign owners | Current/new SSH, aaPanel, inbound HTTP(S) replies to **foreign-client IPs**, Iranian/local networks, Docker/Fail2Ban/other rules survive connect, disconnect, crash and reboot | Live connections plus exact network ownership diff |
| Activation Guard | Independent guard **armed before mutation**; wrong/replayed confirmation, no fresh SSH/console approval, 600-second deadline, crash, reboot and foreign object collisions recover exact owned state without deleting other owners' resources | Systemd/journal/route evidence and new management connection; fault injection at each mutation phase |
| Runtime Health Guard | Actual VPN path failure, core exit, broken DNS, one-site false alarms, dead/masked/hung watchdog and reboot lead to honest state and independently verified safe recovery. On confirmed recoverable failure, bounded backoff/reconnect (initial candidate maximum 3 attempts, configurable) either proves real VPN recovery or ends in Direct/off with no automatic retry loop. Unsafe guard/SSH scenarios bypass retries. No silent Direct bypass **while routed**, no VPN-only blocking **after confirmed Direct/off**, and local failure/attempt/result evidence; external notifications deferred | Separate normal/negative supervisor and selected-route tests, transient recovery/exhaustion/flapping/fatal-stop cases and local status/log inspection |
| Performance | Measure Direct versus Proxy Only versus Smart Routing CPU/RAM, throughput/latency and guard overhead for representative host workloads | Same controlled host/workload before/after |
| Optional foreign Direct-first probing | **Not a prerequisite** for initial static exception support. If shipped, Direct success is path-bound and failures affect only **new** flows, without replaying transactions or flapping | Separate opted-in functional and negative cases |
| Optional Cloudflare website ingress | **Not a first outbound-only release gate.** If advertised later: approved hostname/origin, official cloudflared identity, reachable Cloudflare egress (Direct or verified VPN), fresh uncached **origin** request, independent connector failure/credentials/DNS/TLS checks | Actual external origin receipt plus separated cloudflared/outbound health |

### Native physical acceptance matrix (source-bound)

Use the [Issue #5 field evidence](https://github.com/AChWorks/server-connect/issues/5)
and the [PR #127 test record](https://github.com/AChWorks/server-connect/pull/127)
to determine which of the following are actually proved for the packet-affecting
candidate and which require further testing. Genuine installed IRPT-101
manual-stop and SIGKILL/no-Direct-leak witnesses, independent foreign SSH/HTTP,
and five exact inventories have been recorded for the lifetime guard; older
reboot and Core-exhaustion witnesses retain their original source identities.
Retest a material network-code change rather than silently transferring an
older result. For each applicable remaining case, use independent console,
SSH/HTTP clients, positive packet capture and a reversible host baseline;
classify **PASS / FAIL / NOT_RUN / UNSUPPORTED** without treating prior
authorization as approval for Production.

1. Start Native Smart, reboot while active and verify native Core/timers are
   inactive, owned kernel policy is absent and the baseline is restored; the
   **first Proxy Only Connect** must work without manual Disconnect. Repeat
   Smart/Off and idempotent reconciliation; leave saved rules/profiles intact.
2. Establish selected VPN-path health, cause a recoverable remote-peer
   outage while Core stays running, and observe the authenticated supervisor
   replace the **actual Core PID** under a prearmed OUTPUT barrier. Capture
   no unmarked foreign public Direct packet while TUN is absent/recreated;
   require new-PID, TUN/redirect and positive selected HTTPS proof **together**
   before marking healthy.
3. Force up to three failed replacements with measured backoff/deadline and
   a flapping selected peer; counters must not reset or permit unlimited
   retries, and exhausted sessions must end in exactly verified owned
   Direct/off with ordinary host access restored.
4. During activation/replacement inject loss of Health or Recovery guard,
   an unexpected Core SIGKILL, expired boot/claim, changing kernel owners,
   a conflicting nft/RPDB slot and concurrent operator Disconnect. Verify
   fail-closed, explicit `UNCERTAIN` where needed, no adopted foreign
   resources and no unexpected auto-restart/boot replay.
5. Recheck Iranian Direct, existing/fresh foreign SSH, hosted HTTP reply,
   DNS/UDP/TCP and selected IPv4; positive selected global IPv6 and REALITY
   remain separate **NOT_RUN** until independently supported and tested.

Source regressions alone do **not** replace installed-host or physical
checks. Current test outcomes are recorded per source identity in Issue #5;
not every release-matrix scenario is accepted. No Merge/Release/Production
until author-separated independent review and applicable separate Owner approval.

### Exact-candidate hybrid-IP and dual-stack acceptance

For a candidate that incorporates the two-source Iran country policy, independently verify the **actual pinned source hashes, CIDR intersection, excluded second-source-only cloud addresses, operator `--iran-coverage dbip` fallback, stored CIDR VPN precedence, offline package source/license pair and refusal of missing/tampered members**, plus old installed-release removal/update. Country agreement alone does not prove current physical location. Future GeoSite Direct activation requires authenticated DNS/IP correlation and separate negative source-spoofing evidence.

For a candidate that suppresses AAAA by default when selected IPv6 egress is unverified, prove **ordinary unforced dual-stack HTTPS** on actual WordPress API/download, aaPanel-equivalent and a large download on the exact real selected foreign VPN path, *not* merely `curl -4`. Verify normal A responses and a properly scoped empty AAAA response through the **actual installed TUN**; test literal IPv6 failure and independent underlay no-leak packet counters, before/after selected exit failures; verify protected public SSH and established HTTP replies. On an environment with genuinely working selected exit IPv6, test explicit opt-in positive IPv6 DNS/literal TCP/TLS and failure/no-leak. Mark unavailable global/provider IPv6 **UNSUPPORTED/NOT_RUN**, never a PASS. Retest Core SIGKILL, short provider outage, real reboot and original kernel restoration on the exact candidate before stable release.

### Concurrent Native terminal-stop packet-leak regression

The [real-VM shutdown witness](../scripts/qa/native-stop-concurrent-syn.py)
requires an authorized disposable installed host with independent console,
snapshot, SSH and five original IPv4/IPv6 route/rule/nft inventories.
Prearm its independent failback; make a real selected HTTPS request using
unproxied curl while the official VLESS Core/TUN is active; continually
issue **new unmarked foreign TCP SYNs** throughout healthy, stopping and
TUN removal. Test both `--stop-mode manual` and `--stop-mode sigkill`
(exact authenticated systemd Native MainPID only). A passive Underlay
tcpdump must first capture a positive Direct-mode SYN for the pinned
foreign destination, then **zero** selected Direct SYNs while desired
Smart remains persisted, including after TUN vanishes. Confirm the same
receipt-bound nft OUTPUT filter is active during **healthy Smart** and
Core recovery and is absent only after durable Direct/off. Require actual
Core stop, working SSH and exact restored inventories; report both
phase-bound packet evidence and native status. Also independently verify
automatic Health-exhaustion shutdown and manual Disconnect while degraded
on the same exact candidate; successful TCP-only witnesses do not prove
all UDP/IPv6/PMTUD corner cases. Distinguish VM, external packet peer,
physical-host and production evidence; never upgrade NOT_RUN to PASS.

### Concurrent Native startup packet-leak regression

Use the [rooted disposable-VM packet witness](../scripts/qa/native-startup-concurrent-syn.py)
**only** after independent hypervisor console/snapshot and exact-target
authorization. Against an independently verified real foreign selected
peer, prearm its independent failback, capture underlay TCP SYNs to a pinned
foreign destination, and issue concurrent **unmarked TCP** attempts
immediately after `desired=smart` becomes visible, including **before**
`connect-smart` returns. Require no direct underlay SYNs in the observed
window, a real selected HTTPS exit, actual TUN+kernel readiness before
CLI success, and five byte/semantic-equivalent host inventories plus SSH
after verified Direct/off. Capture/compare the exact installed
source/bundle/OS and packet witness; a lone post-return probe does not
cover this failure. Do not infer no-leak for other peers, protocols, IPv6
or physical hosts from that one destination and VM. Host-wide tests
without independent rescue remain **NOT_RUN**, not PASS.
For a hostname-based selected VPN, also test its bootstrap with a
**temporarily configured public OS resolver** (and a separately armed
DNS/Direct restore), verifying selected foreign HTTPS delivery and
exact original DNS/SSH/profile/kernel state after Off. The temporary
nft barrier must never allow unmarked UDP/TCP 53 to the public resolver
or unmarked application sockets to the selected peer's public IP/port,
even when selected Core bootstrap is allowed by its official output mark.
A single successful VM DNS/provider combination is bounded evidence,
not acceptance for all resolvers or target networks.

## Test lanes and field-regression lessons

These are **different evidence levels**, not interchangeable versions of a PASS:

| Lane | What it can establish | What it cannot establish |
| --- | --- | --- |
| Unit/source and rooted namespaces | Compiler, safety, packet witnesses and negative cases on their tested source | Installed host lifecycle, physical foreign provider/SSH |
| Current Debian 12 installed-host CI lane | Package/install/update and Direct/Proxy Only; current Native `connect-smart` installed acceptance; standalone native `default`/`bypass_iran` DNS/IPv6/MTU packet lab; **actual installed official-Core/Guard/VLESS/Direct/TCP/UDP/DNS/Off and missing-HTTPS automatic fallback**. Each outcome counts as `PASS` only on exact successful candidate CI | Disconnected synthetic fixtures do not prove healthy selected public HTTPS, physical Debian 12 native activation, production hosts, third-party providers or broad IPv6/PMTUD |
| Current Debian 13 installed-host CI lane | Actual installed `connect-smart`/official-Core/Guard selected VLESS, Direct, TCP/UDP/DNS, synthetic missing-HTTPS fallback and exact owned restoration (score only after exact successful CI) | A healthy real selected-provider HTTPS, physical foreign/management paths, arbitrary hosts and production safety |
| Historical Debian 12 and 13 Incus native installation evidence | Native installed-lifecycle/packet/ownership results **only for the recorded source, artifact and guest identities** ([original Issue #2 evidence](https://github.com/AChWorks/server-connect/issues/2#issuecomment-6766057958)) | Transfer of those results to the present CI selector, changed source revisions or physical-host acceptance |
| Historical Debian 13 QEMU/legacy guarded trial | Narrow v4-journal/fresh-SSH and foreign-client witness regression | Acceptance of the newer official-Core-native lifecycle |
| Independently authorized nonproduction physical host | Only the exact installed candidate/real packet paths and original management/hosting behavior actually measured | Other source revisions, untested transports or production permission |

Current source and installed-host checks use [`test-installed-host.sh`](../scripts/qa/test-installed-host.sh) and the [actual installed Native lifecycle](../scripts/qa/host-installed-native-connect.sh). The installed Debian 12/13 systemd guests exercise official-Core VLESS/Direct traffic, independent Health/Recovery and exact five-inventory restoration. The Debian 12 nftables set/chain ordering and TCP-protocol-rendering differences are handled by strict, owner-checked parsers ([Architecture](ARCHITECTURE.md#native-smart-routing-candidate-lifecycle-not-general-host-admitted), [Safety](SAFETY-RECOVERY.md#native-inbound-reply-guard-issue-3-development-candidate)). Treat those as verified **guest-only** behavior only when the exact candidate's installed CI succeeds, never as public-provider or physical-host acceptance.

**Two non-negotiable physical regressions:** An established foreign SSH session passed Direct/off positive controls but was reset during native Apply. Merely marking existing conntrack replies was insufficient when connections predated conntrack or appeared reversed; an **exact accepted TCP socket four-tuple** guard preserved application-level SSH replies without exempting all new outbound traffic to that foreign IP. Separately, Core `SIGKILL` left real orphan RPDB rules: safe cleanup must require its specific current-boot ownership/consumed operation claim and refuse foreign/aliased table references. Source and isolated regressions exist; physical old/new SSH, website replies
and crash recovery must be bound to the actual installed packet-affecting candidate
before claiming a field result. Issue #5 and PR #127 record source-bound
witnesses; a later packet-routing change invalidates their transferability.
See the [physical evidence and fixes in Issue #3](https://github.com/AChWorks/server-connect/issues/3#issuecomment-6987698584) and [original bound field proof in Issue #2](https://github.com/AChWorks/server-connect/issues/2#issuecomment-6807595141).

When a guard returns verified Direct/off, it is a **network restoration** success, not proof that a formerly blocked foreign route now works. Do not repair orphan policy by flushing another owner's tables; report `UNCERTAIN` if exact ownership cannot be proved. Capture the relevant native and provider-side packet paths independently; use passive captures (for example, `tcpdump -p`) so diagnostics do not change link flags.

## Native nonproduction field evidence and remaining release gates

Before any separately authorized physical-host test, identify the exact
installed bundle, disposable host and original SSH/aaPanel/website sessions;
capture routes/rules/nftables and an independent console recovery method.
Run the current `connect-smart` CLI and record `native-status`, real
selected-provider TCP/UDP/DNS/IPv4/IPv6/MTU paths, protected Direct paths
and original inbound hosted replies **before, during and after** routing.
Independent client/provider witnesses must distinguish a dead fixture from
a real selected-VPN outage. Retain saved profiles/rules and prove exact
owned-resource removal after explicit `disconnect` and Core SIGKILL.

The optional read-only
[`vm-foreign-reply-witness.py`](../scripts/qa/vm-foreign-reply-witness.py)
can verify original SSH/HTTP connections across operator-provided stages;
its stage labels are **not** automatic Core/Guard state or permission to
activate the retired v4 trial. Actual current `native-status` and
kernel/client evidence must justify each stage independently. Historical
QEMU/Incus results remain tied to their source/guest/bundle and cannot
substitute for current candidate field acceptance. Production scope is
not authorized by these source instructions.

## Registry-country data boundary

A pinned **DB-IP Country Lite geolocation estimate (October 2026)** is bundled for offline read-only inspection via `smart-routing-data`, with independently tested canonical IPv4/IPv6 prefixes, sorting, overlaps, special-purpose rejection, strict metadata, a pinned source-archive digest and a **separate source-code pin of the exact derived-prefix digest** (not merely a self-rehashed JSON member). **Attribution: [IP Geolocation by DB-IP](https://db-ip.com), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).** Project modifications: extracted IR country-code records from DB-IP Lite CSV and converted source IP intervals into deterministic CIDR lists. DB-IP Lite is a reduced-coverage, imperfect estimate of IP country, not proof of the current origin, reachability or route of any packet; therefore `safe_for_geographic_routing` and `activation_ready` remain **false**. A reproducible local archive generator verifies exact pinned source bytes (including a checksum cross-check against the published mirror) and an offline installed Debian 13 guest verifies that inspection never changes network state. A source hash is not a publisher signature, and checking one source never establishes the precision of all its country assignments. Trustworthy update, rollback, rule precedence and real Iranian/foreign field route validation in the release matrix remain open.

The historical parallel TUN candidate compiler and its synthetic
IPv4/IPv6/Host/SNI exception caps were retired. The accepted Native
compiler uses saved operator rules, strict canonical IP/CIDR/domain
validation and deterministic priority ordering, without importing
a second experimental routing policy or its artificial quotas. Native
VPN-only domain rules are not independently authenticated DNS-to-IP
correlation, so a user-supplied Host or SNI must never create an
unapproved Direct exemption. Registry attribution and live
Iran-vs-foreign path acceptance are separate requirements.

**Historical candidate containment:** an earlier unpublished PR #57 iteration temporarily embedded RIPEstat Country Resource List data, whose service terms prohibit repackaging without written permission. That dataset was replaced with explicitly redistributable CC BY 4.0 DB-IP Lite data **before merge**; never reintroduce the RIPEstat payload into distributable artifacts without explicit written rights. Prior public Git objects may remain accessible by immutable SHA even after branch-history replacement.

## Existing tests and their limits

Use this as a **navigation index for reproducible regressions**, not a record of which SHA passed. Actual PASS/FAIL/NOT_RUN, logs, artifact hashes and independent review verdicts belong to the relevant PR/Actions and linked Issue comments. Every case below is **bounded to its own source, guest, profile and network**.

- **Package and installed-host gate:** [installed systemd workflow](../.github/workflows/installed-host-qa.yml), [installed scenarios](../scripts/qa/test-installed-host.sh), [minimal online guest](../scripts/qa/test-online-minimal-host.sh), and [workflow-policy tests](../scripts/qa/test-installed-workflow-policy.py) exercise source/bundle identities, old/new versioned local installation, target-specific Debian 12/13 lifecycle, prerequisites and native policy restoration. The privileged `pull_request_target` workflow must stay trusted-base, same-repository and **exact-candidate-identity** constrained; it is not fork or production execution authority.
- **Nonproduction field driver:** [Debian 12 lifecycle driver](../scripts/qa/host-debian12-proxy-lifecycle.py) validates its **current complete archive contract**, host/boot/source identity and private evidence without inheriting installed user/profiles. It is **not** a substitute for an independently observed selected Smart Routing field path. Earlier fixture drift must not silently pass a stale inventory.
- **Proxy Only applications:** [APT](../scripts/qa/host-apt-only.sh), [WordPress/FastCGI](../scripts/qa/host-wordpress-fpm.sh) and [Debian 12 lifecycle tests](../scripts/qa/test-debian12-proxy-lifecycle.py) prove explicit proxy-aware behavior, normal Direct coexistence, outage and cleanup. Application proxy settings are **not** proof of transparent host-wide routing.
- **Transparent TUN applications:** [APT/Git](../scripts/qa/tun-native-apps.py), [WordPress/PHP-FPM](../scripts/qa/tun-wordpress-fpm.sh) and [large-payload wire tests](../scripts/qa/tun-payload-wire.py) validate ordinary proxy-unaware traffic and independently observed selected vs Direct paths in disconnected guests. The fixture includes 512-KiB TCP and bounded UDP/underlay MTU cases; it does **not** certify arbitrary fragmentation, PMTUD or real providers.
- **Field-selected tunnel (source-only isolated netns):** [field harness](../scripts/qa/field-selected-tun-netns.sh) guards its temporary namespace/VETH/forwarding resources with independent finite cleanup and leaves the host product Direct/off. Its `--split-exception` and `--wire-matrix` modes separate raw DNS, public Direct overrides, selected VPN, endpoint outage, positive-control packet witnesses and 512-KiB HTTPS. Original host SSH/network restoration must be separately checked. DNS leaks must be attributed to exact observed application questions, not unrelated bootstrap/getent packets; oversized DNS/UDP is **inconclusive** if the Direct positive control already fails.
- **Native dual-stack packet witnesses:** [current Native compiler](../internal/sc/smart_native_policy.go) and [IPv6 wire fixture](../scripts/qa/tun-ipv6-wire.py) test bounded IPv6 Direct/VPN/exception and fail-closed behavior on synthetic guests. Their observations cannot establish physical geolocation, broad fragmentation or PMTUD.
- **Read-only native host inspection:** `host-preflight --with-nftables` with `host-drift` observes native route/rule/link plus validated versioned `nft -j` schema and private policy digests. Changed/malformed foreign policy is reported unverified; a read-only observation is **not atomic host reservation, trustworthy route ownership or Activation Guard**.
- **Resource ownership primitives:** [native nftables CAS test](../internal/sc/smart_tun_native_nft_native_linux_test.go), [native recovery tests](../internal/sc/smart_native_recovery_linux_test.go), [Docker kernel crash/foreign-bridge test](../scripts/qa/host-native-docker-recovery.sh) and [installed native lifecycle](../scripts/qa/host-installed-native-connect.sh) validate real official-Core ownership and exact cleanup. The obsolete precreated addressless/gVisor TUN experiment was retired: its object lifecycle differs from the selected Native `auto_route`/`auto_redirect` path. Unreceipted effects and overlapping foreign changes remain `UNCERTAIN`, not grounds for broad resets.
- **Installed official-Core native lifecycle:** [installed native connect-smoke and health-failure trial](../scripts/qa/host-installed-native-connect.sh) uses the actual systemd-installed `connect-smart` command in separate Debian 12 and 13 disconnected Docker guests. A real synthetic VLESS peer, explicit Direct rule, independent underlay packet counters, UDP/TCP/DNS and foreign hosted replies precede explicit Disconnect with five exact kernel inventory checks. The disconnected fixture has **no authenticated public selected HTTPS target**: `native-status` must truthfully report guarded `starting` during the initial Health grace, then independent `degraded` after a real failed probe while retaining the lifetime traffic guards, followed by precisely verified Direct/off on explicit cleanup. This is not a positive provider-health test, a claim that the provider failed, or evidence of physical-host acceptance.
- **Official-Core native DNS and IPv6 policy:** [native DNS-policy lab](../scripts/qa/host-native-dns-policy.sh) compares both `default` and `bypass_iran` with **positive-controlled UDP/TCP port-53** private/explicit Direct/VPN/country-estimate ordering, selected resolver path and provider-loss no-Direct-leak observations. It also checks bounded IPv6 UDP payloads (1352/1353/2400 bytes) under a reduced guest underlay MTU. A large virtual TUN MTU or healthy HTTPS alone does not prove general IPv6 fragmentation, PMTUD or real Iranian DNS reachability.
- **Current Native Health and Guard:** [installed Native acceptance](../scripts/qa/host-installed-native-connect.sh), [Health policy tests](../internal/sc/smart_native_health_linux_test.go) and [lifecycle tests](../internal/sc/smart_native_lifecycle_linux_test.go) check actual recovery roles, selected HTTPS evidence, no-Direct-leak failure and precise Direct/off. Synthetic QA certificates and peers are not proof of a healthy external selected provider; fresh management SSH and physical recovery still require separate field evidence.
- **Historical persisted records:** The source still strictly recognizes and safely abandons exact unarmed v1 or recovers owned v2/v3 records. A v4/unknown old operation is not migrated or reactivated: fresh Native admission and installation must refuse uncertain retained evidence. Native reboot and recovery obligations use the actual runtime tests and source-bound field evidence; a standalone synthetic timer/boot script is not evidence of the product lifecycle.
- **Host coexistence and fault injection:** real native guest cases must distinguish non-overlapping foreign changes (preserve after Off) from overlapping/unknown ones (refuse cleanup). They exercise new outbound to a foreign hosting client's IP while established inbound replies remain Direct, actual forwarding without stealing other owners' traffic, source-bound fresh IPv6 neighbors, Core SIGKILL orphan rules, interrupted policy deletion and stale recovery state. A Docker restart is **not** physical power loss; the old disconnected Docker `/run` mount-propagation workaround was **fixture-specific**, not an OS deployment recommendation.

**Still unproven by synthetic/install QA alone:** authenticated Iranian geography, arbitrary foreign providers/physical-host control paths, all TCP/UDP/DNS/IPv6 and payload cases, modern native Physical reboot/power-loss, installed identity under every upstream transport, selected-source integrity, legal redistribution clearance and production safety. See the [test matrix](#required-release-matrix), [host-specific recovery contract](SAFETY-RECOVERY.md) and current owning Issues for actual field acceptance.

## Delivery sequence

Official v0.1.0 has been published. Remaining published-byte lifecycle, Mirror parity and applicable field acceptance are owned by [Issue #5](https://github.com/AChWorks/server-connect/issues/5) and the relevant open behavior Issues. Reuse valid source-bound evidence and requalify affected behavior when inputs change; a release must not advertise unimplemented or unverified features.

A failed or incomplete required test remains open in its owning Issue and exact PR/CI evidence. The complete runtime recovery rules are in [SAFETY-RECOVERY.md](SAFETY-RECOVERY.md); packaging trust in [OFFLINE-DISTRIBUTION.md](OFFLINE-DISTRIBUTION.md).
