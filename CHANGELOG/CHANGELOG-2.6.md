# Changelog 2.6

## 2.6.4 - 2026-12-16

### Changed

- Update CNI plugins to v1.10.0. ([#8678](https://github.com/antrea-io/antrea/pull/8678), [@luolanzone])
- Update `github.com/pkg/sftp` to v1.13.13 to address security vulnerabilities. ([#8732](https://github.com/antrea-io/antrea/pull/8732), [@renovatebot])
- Update `golang.org/x/net` to v0.64.0 to address security vulnerabilities. ([#8733](https://github.com/antrea-io/antrea/pull/8733), [@renovatebot])
- Update `github.com/pion/dtls/v3` to v3.1.14 to address security vulnerabilities. ([#8682](https://github.com/antrea-io/antrea/pull/8682) [#8688](https://github.com/antrea-io/antrea/pull/8688), [@renovatebot])
- Update `github.com/vmware/go-ipfix` to v0.18.0 to migrate to DTLS v3 and address CVE-2026-26014. ([#8326](https://github.com/antrea-io/antrea/pull/8326), [@antoninbas])
- Update `github.com/gopacket/gopacket`, `github.com/andybalholm/brotli`, `github.com/klauspost/compress`, `github.com/google/cel-go`, `go.etcd.io/etcd/client/pkg/v3`, OpenTelemetry, `google.golang.org/grpc`, and `golang.org/x` dependencies to address security vulnerabilities. ([#8332](https://github.com/antrea-io/antrea/pull/8332) [#8333](https://github.com/antrea-io/antrea/pull/8333) [#8334](https://github.com/antrea-io/antrea/pull/8334) [#8335](https://github.com/antrea-io/antrea/pull/8335) [#8336](https://github.com/antrea-io/antrea/pull/8336) [#8369](https://github.com/antrea-io/antrea/pull/8369) [#8444](https://github.com/antrea-io/antrea/pull/8444) [#8508](https://github.com/antrea-io/antrea/pull/8508) [#8548](https://github.com/antrea-io/antrea/pull/8548) [#8594](https://github.com/antrea-io/antrea/pull/8594) [#8595](https://github.com/antrea-io/antrea/pull/8595) [#8609](https://github.com/antrea-io/antrea/pull/8609) [#8614](https://github.com/antrea-io/antrea/pull/8614) [#8629](https://github.com/antrea-io/antrea/pull/8629), [@renovatebot])

### Fixed

- Preserve AntreaProxy flows and network configuration for an IP shared by a Service's external and LoadBalancer addresses when it is removed from only one list. ([#8769](https://github.com/antrea-io/antrea/pull/8769), [@hongliangl])
- Remove stale AntreaProxy flows and network configuration when a Service removes LoadBalancer or external IPs. ([#8756](https://github.com/antrea-io/antrea/pull/8756), [@hongliangl])
- Retry failed OpenFlow replay after an OVS reconnection instead of leaving the datapath incompletely programmed. ([#8562](https://github.com/antrea-io/antrea/pull/8562), [@Dyanngg])
- Fix missing priorities for egress rules mixing named and numeric ports, preventing policy ordering errors and Agent panics. ([#8551](https://github.com/antrea-io/antrea/pull/8551), [@Dyanngg])
- Detect primary CNI configuration updates performed by atomic rename in chaining mode and avoid reprocessing unchanged configurations. ([#8554](https://github.com/antrea-io/antrea/pull/8554) [#8568](https://github.com/antrea-io/antrea/pull/8568), [@PetrMc])
- Install hairpin SNAT flows for manually managed Endpoints in the local PodCIDR, preventing failures when Services reuse the same endpoint flows. ([#8517](https://github.com/antrea-io/antrea/pull/8517), [@hongliangl])
- Restore reply routing for Egress connections to the Egress Node itself when WireGuard encryption is enabled. ([#8298](https://github.com/antrea-io/antrea/pull/8298), [@hongliangl])
- Remove stale multicast remote receivers and OpenFlow state when a Node is deleted without sending IGMP Leave reports. ([#8275](https://github.com/antrea-io/antrea/pull/8275), [@wenyingd])
- Correct the error message returned when Multi-cluster Gateway is enabled on an IPv6-only cluster. ([#8566](https://github.com/antrea-io/antrea/pull/8566), [@luolanzone])

## 2.6.3 - 2026-08-15

### Changed

- Add documentation for restricting multicluster ServiceExports to mitigate the risk of arbitrary Namespace imports. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@luolanzone] [@antoninbas])

### Fixed

- Fix host-local IPAM GC releasing in-use Pod IPs. ([#8240](https://github.com/antrea-io/antrea/pull/8240), [@antoninbas])
- Retry AntreaProxy Service synchronization after transient failures to ensure datapath state converges. ([#8206](https://github.com/antrea-io/antrea/pull/8206), [@hongliangl])
- Return the error when adding messages to a bundle fails, so failed OVS flow installations are retried. ([#8211](https://github.com/antrea-io/antrea/pull/8211), [@hongliangl])
- Fix scrambled Aggregate-mode stats/throughput IEs in FlowAggregator IPFIX export. ([#8228](https://github.com/antrea-io/antrea/pull/8228), [@Dyanngg])
- Recover Service group install after a timed-out bundle commit. ([#8190](https://github.com/antrea-io/antrea/pull/8190), [@hongliangl])
- Annotate end-of-initial-events bookmark for watch-list clients to fix cache sync stalled issue on a Rancher cluster. ([#8124](https://github.com/antrea-io/antrea/pull/8124), [@stroebs])
- Stop forwarding antctl caller credentials to Agents, authenticating with a short-lived token minted for the dedicated antctl ServiceAccount instead. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Check requester authorization for SupportBundleCollection authSecret, rejecting requests where the requester cannot read the referenced Secret. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Do not realize Groups whose childGroups are nested too deeply, preventing an antrea-controller crash caused by a ChildGroups cycle. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Check requester authorization for PacketCapture fileServer, rejecting requests where the requester cannot read the file server credentials. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Prevent antrea-agent panic on short reject packets. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Prevent antrea-agent panic on non-echo ICMPv6 packet-in. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Sanitize comment and log-prefix args in iptables rule builder to prevent injection of arbitrary rules. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Bind Windows ovsdb-server to loopback instead of all interfaces. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Prevent antrea-agent panic on short IGMP packets. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Fix antrea-agent panic on Traceflow to a portless Service. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Bound FQDN tracking growth in fqdnController with a single capped cache. ([#8251](https://github.com/antrea-io/antrea/pull/8251), [@antoninbas])
- Update `golang.org/x/text`, `google.golang.org/grpc`, and `github.com/gopacket/gopacket` to address CVEs. ([#8266](https://github.com/antrea-io/antrea/pull/8266), [@luolanzone])

## 2.6.2 - 2026-06-12

### Changed

- Migrate UUID library from google/uuid to gofrs/uuid/v5. ([#8055](https://github.com/antrea-io/antrea/pull/8055), [@hangyan])
- Update lumberjack dependency to use the Antrea fork. ([#8053](https://github.com/antrea-io/antrea/pull/8053), [@hangyan])
- Upgrade Kubernetes dependencies to 1.36.1 and regenerate code. ([#8057](https://github.com/antrea-io/antrea/pull/8057), [@antoninbas])
- Update AWS SDK Go v2 dependencies and migrate the S3 uploader to the transfer manager API. ([#7983](https://github.com/antrea-io/antrea/pull/7983), [#8036](https://github.com/antrea-io/antrea/pull/8036), [@antoninbas] [@luolanzone])
- Update multiple dependencies, including ClickHouse, fsnotify, mdlayher, miekg/dns, Ginkgo, Gomega, Prometheus, logrus, golang.org/x, gRPC, klog, and knftables. ([#8035](https://github.com/antrea-io/antrea/pull/8035), [@luolanzone])
- Update mdlayher dependencies to use Antrea forks. ([#8046](https://github.com/antrea-io/antrea/pull/8046), [@hangyan])
- Update sigs.k8s.io/mcs-api to v0.5.0. ([#8054](https://github.com/antrea-io/antrea/pull/8054), [@luolanzone])
- Migrate YAML dependencies from gopkg.in to go.yaml.in and update YAML handling to v3. ([#7956](https://github.com/antrea-io/antrea/pull/7956), [#7984](https://github.com/antrea-io/antrea/pull/7984), [@SharanRP])
- Remove a few unmaintained dependencies, including lithammer/dedent, davecgh/go-spew, and github.com/munnerz/goautoneg. ([#8032](https://github.com/antrea-io/antrea/pull/8032), [@luolanzone])
- Replace blang/semver with golang.org/x/mod/semver in Antrea code. ([#8031](https://github.com/antrea-io/antrea/pull/8031), [@luolanzone])

### Fixed

- Fix NetworkPolicy stats panic caused by stale OpenFlow flows after pipeline table changes. ([#7952](https://github.com/antrea-io/antrea/pull/7952), [@luolanzone])
- Fix NetworkPolicyEvaluation to exclude host-network and terminated Pods from applicable policy results. ([#8042](https://github.com/antrea-io/antrea/pull/8042), [@Dyanngg])
- Fix WireGuard tunnel destination metadata in Traceflow observations for remote Pod forwarding. ([#8090](https://github.com/antrea-io/antrea/pull/8090), [@xliuxu])
- Strengthen IPPool status update retries to reduce failures under concurrent updates. ([#7996](https://github.com/antrea-io/antrea/pull/7996), [@wenqiq])
- Fix wrong bitmap index in IPPool AllocateRange, which could cause double allocation. ([#7945](https://github.com/antrea-io/antrea/pull/7945), [@OmAmbole009])

## 2.6.1 - 2026-03-31

### Fixed

- Fix OpenAPI schema generation for Antrea API. ([#7901](https://github.com/antrea-io/antrea/pull/7901), [@antoninbas])
- Fix Antrea Controller panic in NodeIPsIndexFunc for Nodes without IPs. ([#7916](https://github.com/antrea-io/antrea/pull/7916), [@antoninbas])
- Update CNI plugins to 1.9.1 with CVE fix. ([#7894](https://github.com/antrea-io/antrea/pull/7894), [@luolanzone])
- Clamp negative IPFIX delta counts to 0 instead of wrapping them on FlowExporter. ([#7883](https://github.com/antrea-io/antrea/pull/7883), [@Denyme24])

## 2.6.0 - 2026-03-20

### Added

- Add support for multiple flow export destinations via `FlowExporterDestination` CRDs, enabling dynamic configuration of flow export targets without requiring Agent restarts. ([#7641](https://github.com/antrea-io/antrea/pull/7641), [@andrew-su] [@Dyanngg])
- Add NetworkInfo field to AntreaAgentInfo CRD. ([#7763](https://github.com/antrea-io/antrea/pull/7763), [@antoninbas])
- Add IPv6 and Dual-Stack support for Antrea NodePortLocal. ([#7594](https://github.com/antrea-io/antrea/pull/7594), [@antoninbas])
- Support Traceflow with WireGuard encryption enabled. ([#7634](https://github.com/antrea-io/antrea/pull/7634), [@xliuxu])
- Support Egress with WireGuard encryption enabled. ([#7628](https://github.com/antrea-io/antrea/pull/7628), [@xliuxu])
- Support IPv6 traffic over IPv4 IPsec tunnel. ([#7759](https://github.com/antrea-io/antrea/pull/7759), [@xliuxu])
- Add nftables information in Agent supportbundle. ([#7547](https://github.com/antrea-io/antrea/pull/7547), [@molegit9])
- Add ipset information to Agent supportbundle. ([#7552](https://github.com/antrea-io/antrea/pull/7552), [@aniskhalfallah])
- Add WireGuard validation test to `antctl check installation`. ([#7809](https://github.com/antrea-io/antrea/pull/7809), [@antoninbas])
- Add IPsec validation test to `antctl check installation`. ([#7757](https://github.com/antrea-io/antrea/pull/7757), [@antoninbas])
- Add init container to apply Antrea-specific sysctl configuration. ([#7651](https://github.com/antrea-io/antrea/pull/7651), [@hongliangl])
- Support NodeSelector in ClusterGroups for both AppliedTo and Rules of NodeNetworkPolicy. ([#7344](https://github.com/antrea-io/antrea/pull/7344), [@petertran-avgo])

### Changed

- Lock feature gates `TopologyAwareHints` and `ServiceTrafficDistribution` to true. ([#7620](https://github.com/antrea-io/antrea/pull/7620), [@hongliangl])
- Install host network rules to allow AntreaProxy health check traffic. ([#7605](https://github.com/antrea-io/antrea/pull/7605), [@hongliangl])
- Remove deprecated L7FlowExporter. ([#7593](https://github.com/antrea-io/antrea/pull/7593), [@antoninbas])
- Remove FlowExporter feature gate from Windows yaml. ([#7606](https://github.com/antrea-io/antrea/pull/7606), [@luolanzone])
- Migrate ServiceExternalIP controller to use EndpointSlice API, replacing the deprecated Endpoints API. ([#7686](https://github.com/antrea-io/antrea/pull/7686), [@xliuxu])
- Migrate from core.Event to events.Event API when creating Events from Antrea. ([#7613](https://github.com/antrea-io/antrea/pull/7613), [@kartikangiras])
- Update to latest iptables-wrapper, which fixes Antrea with recent versions of Talos. ([#7729](https://github.com/antrea-io/antrea/pull/7729) [#7756](https://github.com/antrea-io/antrea/pull/7756), [@antoninbas])
- Improve logging in Agent's NetworkPolicy controller. ([#7456](https://github.com/antrea-io/antrea/pull/7456), [@antoninbas])
- Improve logging and minor refactor in cert provider for FlowAggregator. ([#7648](https://github.com/antrea-io/antrea/pull/7648), [@antoninbas])
- Use reserved OVS controller ports for Antrea SecondaryNetwork. ([#7645](https://github.com/antrea-io/antrea/pull/7645), [@luolanzone])
- Clarify `rp_filter` behavior with some Linux distributions in Egress documentation. ([#7661](https://github.com/antrea-io/antrea/pull/7661), [@hongliangl])
- Upgrade Go to 1.26. ([#7795](https://github.com/antrea-io/antrea/pull/7795), [@antoninbas])
- Update K8s libraries to v1.35.0. ([#7668](https://github.com/antrea-io/antrea/pull/7668), [@antoninbas])
- Update module github.com/containernetworking/plugins to v1.9.0 to address CVEs. ([#7624](https://github.com/antrea-io/antrea/pull/7624), [@renovatebot])

### Fixed

- Fix host tunnel traffic rules ignoring the configured TunnelPort and always using a fixed port value. ([#7824](https://github.com/antrea-io/antrea/pull/7824), [@hongliangl])
- Fix handling of self-connections on Egress Nodes in hybrid mode. ([#7611](https://github.com/antrea-io/antrea/pull/7611), [@hongliangl])
- Fix a bug in hybrid mode where a failed nftables delete for a non-existent Pod CIDR element left stale cached state, preventing OVS flows and routes from being installed when a new Node reused the same Pod CIDR. ([#7760](https://github.com/antrea-io/antrea/pull/7760), [@hongliangl])
- Fix concurrent map access in GetFQDNCache to avoid Antrea agent crash issue. ([#7794](https://github.com/antrea-io/antrea/pull/7794), [@Ady0333])
- Fix premature loop exit in RunPeriodicDeletion method to ensure the function exits cleanly for Antrea FlowExporter. ([#7842](https://github.com/antrea-io/antrea/pull/7842), [@Denyme24])
- Fix default options for audit logging configuration. ([#7825](https://github.com/antrea-io/antrea/pull/7825), [@Denyme24])
- Fix race in ReassignFlowPriorities by adding missing locks. ([#7717](https://github.com/antrea-io/antrea/pull/7717), [@Ady0333])
- Fix incorrect ConfigMap name for FlowAggregator deployment. ([#7687](https://github.com/antrea-io/antrea/pull/7687), [@andrew-su])
- Add missing Service info in AntreaProxy for Pod to Service flows. ([#7614](https://github.com/antrea-io/antrea/pull/7614), [@petertran-avgo])
- Fix FlowAggregator skipping Service UID population for flows from Services without a port name, causing exported flows to be missing Service UID information. ([#7681](https://github.com/antrea-io/antrea/pull/7681), [@luolanzone])
- Fix `antctl mc join` cleanup on error. ([#7649](https://github.com/antrea-io/antrea/pull/7649), [@SharanRP])
- Fix antrea-agent crash due to a nil pointer when AntreaProxy is not enabled. ([#7636](https://github.com/antrea-io/antrea/pull/7636), [@hongliangl])
- Generate self-signed certificates only when required to prevent conflicts in multi-replica flow-aggregator deployments. ([#7559](https://github.com/antrea-io/antrea/pull/7559), [@andrew-su])
- Fix Helm chart to support installing to multiple namespaces without name conflicts for FlowAggregator. ([#7670](https://github.com/antrea-io/antrea/pull/7670), [@andrew-su])

[@Ady0333]: https://github.com/Ady0333
[@andrew-su]: https://github.com/andrew-su
[@aniskhalfallah]: https://github.com/aniskhalfallah
[@antoninbas]: https://github.com/antoninbas
[@Denyme24]: https://github.com/Denyme24
[@Dyanngg]: https://github.com/Dyanngg
[@hangyan]: https://github.com/hangyan
[@hongliangl]: https://github.com/hongliangl
[@kartikangiras]: https://github.com/kartikangiras
[@luolanzone]: https://github.com/luolanzone
[@molegit9]: https://github.com/molegit9
[@OmAmbole009]: https://github.com/OmAmbole009
[@petertran-avgo]: https://github.com/petertran-avgo
[@PetrMc]: https://github.com/PetrMc
[@renovatebot]: https://github.com/renovatebot
[@SharanRP]: https://github.com/SharanRP
[@stroebs]: https://github.com/stroebs
[@wenqiq]: https://github.com/wenqiq
[@wenyingd]: https://github.com/wenyingd
[@xliuxu]: https://github.com/xliuxu
