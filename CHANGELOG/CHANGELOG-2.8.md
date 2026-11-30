# Changelog 2.8

## 2.8.0 - 2026-12-16

> **Important:** Windows Agents running as services or standalone processes must
> be replaced with Pod Agents before upgrading. There is no supported in-place
> migration. See the [Windows installation guide](https://github.com/antrea-io/antrea/blob/v2.8.0/docs/windows.md)
> and [#8455](https://github.com/antrea-io/antrea/pull/8455) for migration and legacy token cleanup.
> This release also removes 32-bit ARM images and binaries. See
> [#8538](https://github.com/antrea-io/antrea/pull/8538).
>
> SFTP uploads for SupportBundleCollection and PacketCapture now require a
> verified server host key by default. Configure `spec.fileServer.hostPublicKey`
> before upgrading, or explicitly set `insecureSkipHostKeyVerification` if
> unverified uploads are intended. See [#8657](https://github.com/antrea-io/antrea/pull/8657).
>
> ExternalIPPool gateway addresses are no longer allocatable. Before upgrading,
> move any Egress or Service using a gateway IP to another available address.
> Gateway and prefix settings also become immutable; changing them requires
> recreating the pool or moving workloads to a replacement. See
> [#8531](https://github.com/antrea-io/antrea/pull/8531).

### Added

- Add `antctl observe` to stream flow records from Flow Aggregator, with Namespace, Pod, Service, IP, label, and direction filters, historical queries, live following, and text, table, and JSON output. ([#8500](https://github.com/antrea-io/antrea/pull/8500), [@salv-orlando])
- Add sequence numbers and resume tokens to FlowStreamService so clients can resume streams and detect buffer overruns or Flow Aggregator restarts. ([#8420](https://github.com/antrea-io/antrea/pull/8420) [#8432](https://github.com/antrea-io/antrea/pull/8432), [@Dyanngg])
- Add a policy outcome filter to FlowStreamService to select allowed, denied, or unprotected flows. ([#8623](https://github.com/antrea-io/antrea/pull/8623), [@Dyanngg])
- Support Antrea Egress in `noEncap` mode, using tunnels for Egress traffic while preserving direct routing for regular Pod-to-Pod traffic. ([#8056](https://github.com/antrea-io/antrea/pull/8056), [@hongliangl])
- Add dual-stack Egress support with IPv4 and IPv6 Egress IPs allocated and scheduled on the same Node. Introduce `crd.antrea.io/v1beta2` for Egress and ExternalIPPool, with dual-stack subnet configuration and IP family selection. When no Egress IP or IP family is specified, allocation from a dual-stack pool defaults to the cluster primary IP family. Deprecate `v1beta1` while continuing to serve it and retain it as the storage version for rollback compatibility. ([#8244](https://github.com/antrea-io/antrea/pull/8244) [#8550](https://github.com/antrea-io/antrea/pull/8550) [#8648](https://github.com/antrea-io/antrea/pull/8648) [#8767](https://github.com/antrea-io/antrea/pull/8767), [@XinShuYang])
- Export and aggregate flows from the host network to Pods, including traffic from hostNetwork Pods and traffic to Services. Connections addressed directly to a Pod on the same Node, such as kubelet probes, are not exported. ([#8619](https://github.com/antrea-io/antrea/pull/8619) [#8764](https://github.com/antrea-io/antrea/pull/8764), [@Dyanngg] [@antoninbas])
- Install host network allow rules for ports and protocols used by Antrea, including tunnels, IPsec, WireGuard, and component APIs, to support Nodes with default-drop host firewall policies. ([#7803](https://github.com/antrea-io/antrea/pull/7803), [@hongliangl])

### Changed

- Wait for NetworkPolicies selecting a new Pod to be realized before enabling its network. By default, the Agent also waits for policy information from the Controller. On Linux, containers do not start until policies are ready; on Windows, containers can start but lack connectivity until policy realization. Set `waitForControllerBeforePodStart` to `false` to skip waiting for the Controller. ([#8720](https://github.com/antrea-io/antrea/pull/8720), [@Dyanngg])
- Populate `AntreaAgentInfo.NodeRef` with the Node or ExternalNode UID, and identify ExternalNodes by kind and Namespace. ([#8736](https://github.com/antrea-io/antrea/pull/8736), [@luolanzone])
- Embed release-matched Multi-cluster deployment manifests in release `antctl` binaries. Downloads of other manifests require a trusted SHA-256 checksum. ([#8683](https://github.com/antrea-io/antrea/pull/8683), [@luolanzone])
- Require SFTP server host key verification for SupportBundleCollection and PacketCapture uploads by default, with an explicit per-resource opt-out. ([#8657](https://github.com/antrea-io/antrea/pull/8657), [@hangyan])
- Update CNI plugins to v1.10.0. ([#8678](https://github.com/antrea-io/antrea/pull/8678), [@luolanzone])
- Migrate the YAML library to v4. ([#8029](https://github.com/antrea-io/antrea/pull/8029), [@SharanRP])
- Authenticate FlowStreamService clients with Kubernetes bearer tokens or client certificates, and authorize access through Kubernetes RBAC on the virtual `flows` and `flows/identity` resources. Apply Namespace-scoped disclosure to endpoints, policy identities, and destination Services. ([#8191](https://github.com/antrea-io/antrea/pull/8191) [#8276](https://github.com/antrea-io/antrea/pull/8276) [#8471](https://github.com/antrea-io/antrea/pull/8471) [#8473](https://github.com/antrea-io/antrea/pull/8473) [#8491](https://github.com/antrea-io/antrea/pull/8491) [#8564](https://github.com/antrea-io/antrea/pull/8564), [@antoninbas] [@Dyanngg])
- Enable FlowStreamService by default in Flow Aggregator Aggregate mode, disable it in Proxy mode, expose readiness and liveness probes, and label the Service for discovery. ([#8292](https://github.com/antrea-io/antrea/pull/8292) [#8456](https://github.com/antrea-io/antrea/pull/8456) [#8467](https://github.com/antrea-io/antrea/pull/8467) [#8502](https://github.com/antrea-io/antrea/pull/8502), [@Dyanngg] [@salv-orlando])
- Remove support for running the Windows Antrea Agent as a Windows service or standalone process. Deploy the Agent as a Pod on Windows Nodes. ([#8455](https://github.com/antrea-io/antrea/pull/8455), [@luolanzone])
- Remove `linux/arm/v7` images and binaries. Antrea v2.6 is the last minor release with working 32-bit ARM support. ([#8538](https://github.com/antrea-io/antrea/pull/8538), [@antoninbas])
- Skip exporting aggregated flow records when no new data has arrived since the previous export. ([#8278](https://github.com/antrea-io/antrea/pull/8278), [@antoninbas])
- Rate-limit IGMP packet-ins with `packetInRate` and limit local multicast memberships to 32 groups per Pod and 128 groups per Node to bound multicast state and OVS group operations. ([#8430](https://github.com/antrea-io/antrea/pull/8430), [@wenyingd])
- Disable IPv6 Router Advertisement processing and SLAAC on container interfaces to prevent extra IPv6 addresses from overriding IPAM configuration. ([#8302](https://github.com/antrea-io/antrea/pull/8302), [@wenqiq])
- Mount host paths read-only in diagnostic Jobs created by `antctl check cluster`. ([#8424](https://github.com/antrea-io/antrea/pull/8424), [@ayushsarode])
- Improve validation messages for missing and malformed NetworkPolicyEvaluation source and destination arguments. ([#8375](https://github.com/antrea-io/antrea/pull/8375), [@sakethalladaaa])
- Clarify IPPool capacity reporting and per-range allocator limits in documentation and CRD printer columns. ([#8303](https://github.com/antrea-io/antrea/pull/8303), [@luolanzone])
- Update iptables-wrapper to v4, including correct `update-alternatives` registration in Ubuntu-based images. ([#8575](https://github.com/antrea-io/antrea/pull/8575), [@antoninbas])
- Upgrade the Go toolchain to Go 1.27. ([#8367](https://github.com/antrea-io/antrea/pull/8367), [@antoninbas])
- Update libovsdb to prevent dropped OVSDB cache updates when the server schema contains columns missing from the client model. ([#8694](https://github.com/antrea-io/antrea/pull/8694), [@hongliangl])
- Update CEL, etcd client utilities, OpenTelemetry, Brotli, compression, `golang.org/x`, `github.com/pkg/sftp`, `github.com/vmware/go-ipfix`, and `github.com/pion/dtls/v3` dependencies to address security vulnerabilities. ([#8318](https://github.com/antrea-io/antrea/pull/8318) [#8319](https://github.com/antrea-io/antrea/pull/8319) [#8326](https://github.com/antrea-io/antrea/pull/8326) [#8346](https://github.com/antrea-io/antrea/pull/8346) [#8433](https://github.com/antrea-io/antrea/pull/8433) [#8488](https://github.com/antrea-io/antrea/pull/8488) [#8546](https://github.com/antrea-io/antrea/pull/8546) [#8590](https://github.com/antrea-io/antrea/pull/8590) [#8591](https://github.com/antrea-io/antrea/pull/8591) [#8612](https://github.com/antrea-io/antrea/pull/8612) [#8624](https://github.com/antrea-io/antrea/pull/8624) [#8674](https://github.com/antrea-io/antrea/pull/8674) [#8679](https://github.com/antrea-io/antrea/pull/8679) [#8686](https://github.com/antrea-io/antrea/pull/8686) [#8729](https://github.com/antrea-io/antrea/pull/8729) [#8754](https://github.com/antrea-io/antrea/pull/8754), [@antoninbas] [@renovatebot])

### Fixed

- Preserve AntreaProxy flows and network configuration for an IP shared by a Service's external and LoadBalancer addresses when it is removed from only one list. ([#8769](https://github.com/antrea-io/antrea/pull/8769), [@hongliangl])
- Remove stale NodeNetworkPolicy ipset members after Agent restart and keep the cache consistent during concurrent or partially failed updates. ([#8724](https://github.com/antrea-io/antrea/pull/8724), [@hongliangl])
- Prevent AntreaAgentInfo deletion races between Nodes and ExternalNodes with the same name, and retry failed stale-resource cleanup. ([#8727](https://github.com/antrea-io/antrea/pull/8727), [@luolanzone])
- Remove stale AntreaProxy flows and network configuration when a Service removes LoadBalancer or external IPs. ([#8756](https://github.com/antrea-io/antrea/pull/8756), [@hongliangl])
- Recover partial secondary network configuration after setup failures, including VLAN and SR-IOV rollback and stale IP allocation cleanup. ([#8512](https://github.com/antrea-io/antrea/pull/8512), [@wenqiq])
- Report PacketCapture as Started only after the capture socket and filter are ready, preventing missed packets when clients send traffic immediately. ([#8711](https://github.com/antrea-io/antrea/pull/8711), [@antoninbas])
- Reject TLS configuration for UDP flow collectors instead of attempting unsupported DTLS connections. ([#8750](https://github.com/antrea-io/antrea/pull/8750), [@salv-orlando])
- Correct Antrea-native NetworkPolicy examples that used the invalid `Deny` action. ([#8746](https://github.com/antrea-io/antrea/pull/8746), [@tausif-ahmed-guardian])
- Fix the Flow Aggregator cluster identity lookup for Antrea installations in a custom Namespace. ([#8668](https://github.com/antrea-io/antrea/pull/8668), [@salv-orlando])
- Prevent periodic iptables synchronization from overwriting Egress SNAT or NodeNetworkPolicy rule updates. ([#8215](https://github.com/antrea-io/antrea/pull/8215), [@hongliangl])
- Limit conversion webhook request bodies to 4 MiB to prevent excessive memory use. ([#8696](https://github.com/antrea-io/antrea/pull/8696), [@antoninbas])
- Recover a stale renamed host interface after an interrupted single-interface secondary OVS bridge setup. ([#8362](https://github.com/antrea-io/antrea/pull/8362), [@slash-init])
- Limit admission webhook request bodies to 7 MiB to prevent excessive memory use. ([#8417](https://github.com/antrea-io/antrea/pull/8417), [@ayushsarode])
- Retry failed OpenFlow replay after an OVS reconnection instead of leaving the datapath incompletely programmed. ([#8562](https://github.com/antrea-io/antrea/pull/8562), [@Dyanngg])
- Fix missing priorities for egress peer groups in rules mixing named and numeric ports, preventing policy ordering errors and Agent panics. ([#8551](https://github.com/antrea-io/antrea/pull/8551), [@Dyanngg])
- Reject policy rules that exceed the conjunctive-action limit of an OpenFlow match flow instead of crashing the Agent. ([#8454](https://github.com/antrea-io/antrea/pull/8454), [@Dyanngg])
- Install hairpin SNAT flows for manually managed Endpoints in the local PodCIDR, preventing failures when Services reuse the same endpoint flows. ([#8517](https://github.com/antrea-io/antrea/pull/8517), [@hongliangl])
- Detect primary CNI configuration updates performed by atomic rename in chaining mode and avoid reprocessing unchanged configurations. ([#8554](https://github.com/antrea-io/antrea/pull/8554) [#8568](https://github.com/antrea-io/antrea/pull/8568), [@PetrMc])
- Reload OVS after port trunk updates so runtime VLAN forwarding reflects the committed OVSDB configuration. ([#8353](https://github.com/antrea-io/antrea/pull/8353), [@luolanzone])
- Retry secondary-network IPPool allocation conflicts using fresh API reads and backoff to reduce multi-NIC Pod setup failures under concurrent allocation. ([#8565](https://github.com/antrea-io/antrea/pull/8565), [@wenqiq])
- Reserve subnet gateway IPs in ExternalIPPool ranges and validate immutable subnet settings to prevent gateway allocation as Egress or Service IPs. ([#8531](https://github.com/antrea-io/antrea/pull/8531), [@XinShuYang])
- Reject invalid ExternalIPPool Node selectors and skip historical invalid selectors during Agent event filtering to prevent panics. ([#8518](https://github.com/antrea-io/antrea/pull/8518), [@luolanzone])
- Restore reply routing for Egress connections to the Egress Node itself when WireGuard encryption is enabled. ([#8298](https://github.com/antrea-io/antrea/pull/8298), [@hongliangl])
- Prevent CPU hot loops in ARP and NDP responders after socket failures and recover from transient packet errors. ([#8315](https://github.com/antrea-io/antrea/pull/8315), [@hangyan])
- Hold the container lock throughout CNI ADD rollback and avoid reentrant locking during cleanup. ([#8309](https://github.com/antrea-io/antrea/pull/8309), [@hangyan])
- Retry raw ICMP socket creation for Node latency monitoring so transient failures do not disable monitoring for the lifetime of the Agent. ([#8310](https://github.com/antrea-io/antrea/pull/8310), [@luolanzone])
- Remove stale multicast remote receivers and OpenFlow state when a Node is deleted without sending IGMP Leave reports. ([#8275](https://github.com/antrea-io/antrea/pull/8275), [@wenyingd])
- Fix concurrent access to Service external IP route references, which could crash the Agent during Service updates. ([#8425](https://github.com/antrea-io/antrea/pull/8425), [@ayushsarode])
- Fix a data race between Multi-cluster ClusterSet reconciliation and periodic status updates. ([#8321](https://github.com/antrea-io/antrea/pull/8321), [@luolanzone])
- Validate LabelIdentity labels and handle malformed entries without panicking in the label group index. ([#8421](https://github.com/antrea-io/antrea/pull/8421), [@Dyanngg])
- Require Pod binding information when approving IPsec certificate requests to prevent unbound Agent ServiceAccount credentials from obtaining certificates for arbitrary Nodes. ([#8532](https://github.com/antrea-io/antrea/pull/8532), [@NopeCharon])
- Set a header read timeout on Service and proxy health check HTTP servers to limit slow-header attacks. ([#8412](https://github.com/antrea-io/antrea/pull/8412), [@ayushsarode])
- Prevent Agent panics when SupportBundleCollection basic authentication is missing and reject unsupported authentication types at admission. ([#8429](https://github.com/antrea-io/antrea/pull/8429) [#8492](https://github.com/antrea-io/antrea/pull/8492), [@wenyingd])
- Remove partial support bundle archives when collection fails. ([#8308](https://github.com/antrea-io/antrea/pull/8308), [@luolanzone])
- Retry initial TLS certificate setup after transient Secret read errors instead of attempting to create an existing Secret and crashing the Controller. ([#8506](https://github.com/antrea-io/antrea/pull/8506), [@T0MASD])
- Remove an unused Agent-side ExternalIPPool controller that repeatedly attempted unauthorized status updates and generated error logs. ([#8585](https://github.com/antrea-io/antrea/pull/8585), [@luolanzone])
- Correct upstream ClusterNetworkPolicy type reporting in flow records, Traceflow, and Agent policy queries. ([#8372](https://github.com/antrea-io/antrea/pull/8372), [@Dyanngg])
- Distinguish Kubernetes NetworkPolicy default drops from Antrea-native deny rules for Service traffic, restoring correct flow verdicts, disclosure, and aggregation. ([#8580](https://github.com/antrea-io/antrea/pull/8580), [@Dyanngg])
- Fix races in external-to-Pod flow correlation that could lose Service information or export duplicate records with the gateway IP as the source. ([#8596](https://github.com/antrea-io/antrea/pull/8596), [@Dyanngg])
- Export inter-Node flows rejected at ingress regardless of record arrival order and keep source and destination Node statistics separate. ([#8511](https://github.com/antrea-io/antrea/pull/8511), [@Dyanngg])
- Reject malformed flow records at the Flow Aggregator gRPC collector instead of crashing on missing required fields. ([#8637](https://github.com/antrea-io/antrea/pull/8637), [@Dyanngg])
- Keep FlowStreamService available during certificate rotation, allow client-certificate authentication to retry while the CA loads, and bound server shutdown time. ([#8509](https://github.com/antrea-io/antrea/pull/8509) [#8522](https://github.com/antrea-io/antrea/pull/8522) [#8576](https://github.com/antrea-io/antrea/pull/8576), [@Dyanngg])
- Match each FlowStreamService filter against a single endpoint, limit historical queries to records held when the stream opens, and cap responses at 4 MiB. ([#8561](https://github.com/antrea-io/antrea/pull/8561) [#8563](https://github.com/antrea-io/antrea/pull/8563) [#8569](https://github.com/antrea-io/antrea/pull/8569), [@antoninbas] [@salv-orlando])
- Make the `antctl get fqdncache --domain` filter case-insensitive to match DNS name semantics. ([#8611](https://github.com/antrea-io/antrea/pull/8611), [@sarankumar1325])

[@antoninbas]: https://github.com/antoninbas
[@ayushsarode]: https://github.com/ayushsarode
[@Dyanngg]: https://github.com/Dyanngg
[@hangyan]: https://github.com/hangyan
[@hongliangl]: https://github.com/hongliangl
[@luolanzone]: https://github.com/luolanzone
[@NopeCharon]: https://github.com/NopeCharon
[@PetrMc]: https://github.com/PetrMc
[@renovatebot]: https://github.com/renovatebot
[@sakethalladaaa]: https://github.com/sakethalladaaa
[@salv-orlando]: https://github.com/salv-orlando
[@sarankumar1325]: https://github.com/sarankumar1325
[@SharanRP]: https://github.com/SharanRP
[@slash-init]: https://github.com/slash-init
[@T0MASD]: https://github.com/T0MASD
[@tausif-ahmed-guardian]: https://github.com/tausif-ahmed-guardian
[@wenqiq]: https://github.com/wenqiq
[@wenyingd]: https://github.com/wenyingd
[@XinShuYang]: https://github.com/XinShuYang
