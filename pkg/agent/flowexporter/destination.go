// Copyright 2026 Antrea Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package flowexporter

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/flowexporter/connection"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/connections"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/exporter"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/priorityqueue"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/utils"
	"antrea.io/antrea/v2/pkg/agent/metrics"
	"antrea.io/antrea/v2/pkg/agent/proxy"
	api "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	"antrea.io/antrea/v2/pkg/querier"
	"antrea.io/antrea/v2/pkg/util/channel"
	k8sutil "antrea.io/antrea/v2/pkg/util/k8s"
	"antrea.io/antrea/v2/pkg/util/objectstore"
)

type exporterProtocol interface {
	Name() string
	TransportProtocol() api.FlowExporterTransportProtocol
}

// podSubnetChecker determines whether an IP belongs to a Pod subnet and
// whether it is a gateway IP. *noderoute.Controller implements this interface.
type podSubnetChecker interface {
	LookupIPInPodSubnets(ip netip.Addr) (isPod bool, isGw bool)
}

type DestinationConfig struct {
	name    string
	address string

	activeFlowTimeout      time.Duration
	idleFlowTimeout        time.Duration
	staleConnectionTimeout time.Duration

	isNetworkPolicyOnly bool
	// localGatewayIPs holds the gateway IPs of this Node. The connections from one of them to a
	// local Pod which are not identified as initiated by the host network of this Node are
	// exported as FROM_EXTERNAL (see findFlowType). It is empty on Windows, where the connections
	// initiated by the host network are never identified, and are not supported.
	localGatewayIPs sets.Set[netip.Addr]
	tlsConfig       *api.FlowExporterTLSConfig

	// allowProtocolFilter specifies whether the incoming connections will be accepted
	allowProtocolFilter []string

	networkPolicyReadyTime time.Time
}

type Destination struct {
	DestinationConfig

	k8sClient          kubernetes.Interface
	ctConnSubscriber   channel.Subscriber
	denyConnSubscriber channel.Subscriber

	conntrackConnStore     *connections.ConntrackConnectionStore
	conntrackPriorityQueue *priorityqueue.ExpirePriorityQueue

	denyConnStore     *connections.DenyConnectionStore
	denyPriorityQueue *priorityqueue.ExpirePriorityQueue

	nodeRouteController podSubnetChecker
	// remotePodQuerier is nil when the connections initiated by the host network of this Node
	// towards the Pods running on other Nodes are not reported.
	remotePodQuerier connections.RemotePodQuerier
	egressQuerier    querier.EgressQuerier

	exp       exporter.Interface
	connected bool

	exportConns      []connection.Connection
	numConnsExported uint64
}

func NewDestination(
	ctConnSubscriber channel.Subscriber,
	denyConnSubscriber channel.Subscriber,
	exporter exporter.Interface,
	k8sClient kubernetes.Interface,
	nodeRouteController podSubnetChecker,
	remotePodQuerier connections.RemotePodQuerier,
	podStore objectstore.PodStore,
	npQuerier querier.AgentNetworkPolicyInfoQuerier,
	proxier proxy.ProxyQuerier,
	egressQuerier querier.EgressQuerier,
	networkPolicyReadyTime time.Time,
	destinationConfig DestinationConfig,
) *Destination {
	connectionStoreConfig := connections.ConnectionStoreConfig{
		ActiveFlowTimeout:      destinationConfig.activeFlowTimeout,
		IdleFlowTimeout:        destinationConfig.idleFlowTimeout,
		StaleConnectionTimeout: destinationConfig.staleConnectionTimeout,
		NetworkPolicyReadyTime: networkPolicyReadyTime,
		AllowedProtocols:       destinationConfig.allowProtocolFilter,
		RemotePodQuerier:       remotePodQuerier,
	}
	// External correlation is now done in the poller before connections are delivered to each
	// destination's connection store, so no ExternalCorrelator is needed here.
	conntrackConnStore := connections.NewConntrackConnectionStore(npQuerier, podStore, proxier, connectionStoreConfig)
	denyConnStore := connections.NewDenyConnectionStore(npQuerier, podStore, proxier, connectionStoreConfig)

	return &Destination{
		DestinationConfig:      destinationConfig,
		ctConnSubscriber:       ctConnSubscriber,
		denyConnSubscriber:     denyConnSubscriber,
		k8sClient:              k8sClient,
		conntrackConnStore:     conntrackConnStore,
		conntrackPriorityQueue: conntrackConnStore.GetPriorityQueue(),
		denyConnStore:          denyConnStore,
		denyPriorityQueue:      denyConnStore.GetPriorityQueue(),

		nodeRouteController: nodeRouteController,
		remotePodQuerier:    remotePodQuerier,
		egressQuerier:       egressQuerier,

		exp:         exporter,
		exportConns: make([]connection.Connection, 0, maxConnsToExport*2),
	}
}

func (d *Destination) getExporterTLSConfig(ctx context.Context) (*exporter.TLSConfig, error) {
	if d.tlsConfig == nil {
		return nil, nil
	}

	var serverName = d.tlsConfig.ServerName
	if serverName == "" {
		host := d.address
		if strings.Contains(d.address, ":") {
			hostPart, _, err := net.SplitHostPort(d.address)
			if err != nil {
				return nil, fmt.Errorf("unable to split host/port for address %q: %w", d.address, err)
			}
			host = hostPart
		}
		serverName = host
	}

	tlsConfig := &exporter.TLSConfig{
		ServerName:    serverName,
		MinTLSVersion: d.tlsConfig.MinTLSVersion,
	}

	// if CA certificate, client certificate and key do not exist during initialization,
	// it will retry to obtain the credentials in next export cycle
	ca, err := getCACert(ctx, d.k8sClient, d.tlsConfig.CAConfigMap.Namespace, d.tlsConfig.CAConfigMap.Name)
	if err != nil {
		return nil, fmt.Errorf("cannot retrieve CA cert: %w", err)
	}
	tlsConfig.CAData = ca

	if d.tlsConfig.ClientSecret != nil {
		cert, key, err := getClientCertKey(ctx, d.k8sClient, d.tlsConfig.ClientSecret.Namespace, d.tlsConfig.ClientSecret.Name)
		if err != nil {
			return nil, fmt.Errorf("cannot retrieve client cert and key: %w", err)
		}
		tlsConfig.CertData = cert
		tlsConfig.KeyData = key
	}

	return tlsConfig, nil
}

func (d *Destination) Connect(ctx context.Context) error {
	klog.V(4).InfoS("Connecting to destination", "address", d.address)

	addr, err := resolveCollectorAddress(ctx, d.k8sClient, d.address)
	if err != nil {
		return err
	}

	var tlsConfig *exporter.TLSConfig
	tlsConfig, err = d.getExporterTLSConfig(ctx)
	if err != nil {
		return err
	}

	if err = d.exp.ConnectToCollector(addr, tlsConfig); err != nil {
		return err
	}

	metrics.ReconnectionsToFlowCollector.Inc()
	d.connected = true
	return nil
}

func (d *Destination) resetFlowExporter() {
	d.exp.CloseConnToCollector()
	d.connected = false
}

func (d *Destination) Run(stopCh <-chan struct{}) {
	klog.InfoS("Started flow exporter for destination", "destination", d.name, "address", d.address)

	ctChannelSubID := d.ctConnSubscriber.Subscribe(d.populateCTStore)
	defer d.ctConnSubscriber.Unsubscribe(ctChannelSubID)
	denyChannelSubID := d.denyConnSubscriber.Subscribe(d.populateDenyStore)
	defer d.denyConnSubscriber.Unsubscribe(denyChannelSubID)

	// Start the goroutine to periodically delete stale deny connections.
	go d.denyConnStore.RunPeriodicDeletion(stopCh)

	exportTicker := time.NewTicker(d.activeFlowTimeout)
	defer exportTicker.Stop()
	for {
		select {
		case <-stopCh:
			d.resetFlowExporter()
			return
		case <-exportTicker.C:
			if !d.connected {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				err := d.Connect(ctx)
				cancel()
				if err != nil {
					klog.ErrorS(err, "Error when connecting flow exporter to destination", "name", d.name)
					d.resetFlowExporter()
					// Initializing flow exporter fails, will retry in next cycle.
					exportTicker.Reset(d.activeFlowTimeout)
					continue
				}
			}

			nextExpireTime, err := d.sendFlowRecords()
			if err != nil {
				klog.ErrorS(err, "Error when sending expired flow records")
				// If there is an error when sending flow records because of
				// intermittent connectivity, we reset the connection to collector
				// and retry in the next export cycle to reinitialize the connection
				// and send flow records.
				d.resetFlowExporter()
				exportTicker.Reset(d.activeFlowTimeout)
				continue
			}
			exportTicker.Reset(nextExpireTime)
		}
	}
}

func (d *Destination) populateCTStore(e any) {
	conns, ok := e.([]*connection.Connection)
	if !ok {
		klog.InfoS("Received unexpected items for ct conn store", "type", fmt.Sprintf("%T", e))
		return
	}

	d.conntrackConnStore.AddOrUpdateConns(conns)
}

func (d *Destination) populateDenyStore(e any) {
	conn, ok := e.(*connection.Connection)
	if !ok {
		klog.InfoS("Received unexpected item for deny conn store", "type", fmt.Sprintf("%T", e))
		return
	}

	d.denyConnStore.AddOrUpdateConn(conn)
}

func (d *Destination) sendFlowRecords() (time.Duration, error) {
	currTime := time.Now()
	var expireTime1, expireTime2 time.Duration
	d.exportConns, expireTime1 = d.denyConnStore.GetExpiredConns(d.exportConns, currTime, maxConnsToExport)
	d.exportConns, expireTime2 = d.conntrackConnStore.GetExpiredConns(d.exportConns, currTime, maxConnsToExport)
	// Select the shorter time out among two connection stores to do the next round of export.
	nextExpireTime := getMinTime(expireTime1, expireTime2)
	for i := range d.exportConns {
		if err := d.exportConn(&d.exportConns[i]); err != nil {
			klog.ErrorS(err, "Error when sending expired flow record")
			return nextExpireTime, err
		}
	}
	// Clear expiredConns slice after exporting. Allocated memory is kept.
	d.exportConns = d.exportConns[:0]
	return nextExpireTime, nil
}

func (d *Destination) exportConn(conn *connection.Connection) error {
	conn.FlowType = d.findFlowType(*conn)
	if conn.FlowType == utils.FlowTypeUnsupported {
		return nil
	}
	if conn.FlowType == utils.FlowTypeToExternal {
		if conn.SourcePodNamespace != "" && conn.SourcePodName != "" {
			d.fillEgressInfo(conn)
		} else {
			// Skip exporting the Pod-to-External connection at the Egress Node if it's different from the Source Node
			return nil
		}
	}
	if err := d.exp.Export(conn); err != nil {
		return err
	}
	d.numConnsExported += 1
	if klog.V(5).Enabled() {
		klog.InfoS("Record for connection sent successfully", "flowKey", conn.FlowKey, "connection", conn)
	}
	return nil
}

func (d *Destination) findFlowType(conn connection.Connection) uint8 {
	if conn.IsFromHostNetwork {
		return d.findHostNetworkFlowType(conn)
	}
	// TODO: support Pod-To-External flows in network policy only mode.
	if d.isNetworkPolicyOnly {
		if conn.SourcePodName == "" || conn.DestinationPodName == "" {
			return utils.FlowTypeInterNode
		}
		return utils.FlowTypeIntraNode
	}

	if d.nodeRouteController == nil {
		klog.V(5).InfoS("Can't find flow type without nodeRouteController")
		return utils.FlowTypeUnspecified
	}
	srcIsPod, srcIsGw := d.nodeRouteController.LookupIPInPodSubnets(conn.FlowKey.SourceAddress)
	dstIsPod, dstIsGw := d.nodeRouteController.LookupIPInPodSubnets(conn.FlowKey.DestinationAddress)
	if dstIsGw {
		klog.V(5).InfoS("Flows where the destination IP is a gateway IP will not be exported")
		return utils.FlowTypeUnsupported
	}
	if srcIsGw {
		if conn.DestinationPodNamespace == "" {
			return utils.FlowTypeUnsupported
		}
		if d.localGatewayIPs.Has(conn.FlowKey.SourceAddress) {
			// The source IP is the gateway IP of this Node, and the destination Pod runs on this
			// Node: the connection came from outside the Pod network through antrea-gw0, but
			// was neither correlated with a connection from an external client nor identified
			// as initiated by the host network of this Node. For example, the host does not
			// track its connections to LoadBalancer IPs and external IPs with proxyAll, the
			// default-zone entry may already be gone when the connection is first polled, and
			// the host may masquerade connections from external clients to a Service that
			// AntreaProxy ignores. No other Node exports a record for the connection, so it is
			// exported as FROM_EXTERNAL, without the source Node name.
			return utils.FlowTypeFromExternal
		}
		// The source IP is the gateway IP of another Node: this is the destination-Node half of
		// either an inter-Node FROM_EXTERNAL connection, or of a connection initiated by the host
		// network of the other Node. Export it as INTER_NODE so the FlowAggregator can use the
		// standard inter-Node correlation path. The FlowAggregator will merge it with the
		// FROM_EXTERNAL source-Node record and restore the final flow type to FROM_EXTERNAL.
		return utils.FlowTypeInterNode
	}
	if !srcIsPod {
		if dstIsPod {
			// Any source that is not a Pod IP and not a gateway IP is treated as FromExternal.
			// This covers external-to-Pod traffic (e.g. a host-network process on the node
			// connecting to a local Pod via the node's transport IP rather than antrea-gw0).
			return utils.FlowTypeFromExternal
		}
		return utils.FlowTypeUnsupported
	}
	if !dstIsPod {
		return utils.FlowTypeToExternal
	}
	if conn.SourcePodName == "" || conn.DestinationPodName == "" {
		return utils.FlowTypeInterNode
	}
	return utils.FlowTypeIntraNode
}

// findHostNetworkFlowType returns the flow type of a connection initiated by the host network of
// this Node, e.g., by kubelet or by a hostNetwork Pod (see connections.FromExternalCorrelator).
// The connections addressed directly to the IP of a Pod running on this Node (e.g., kubelet probes,
// which can account for a large share of the connections) are not exported. The connections to a
// Pod running on this Node through a translated destination (e.g., a Service) are exported as
// FROM_EXTERNAL, as the source is not a Pod, and this is the only record for the flow. The
// connections towards Pods running on other Nodes are exported as FROM_EXTERNAL too: this is the
// source-Node half of the flow, and the exporter sets the source Node name, so that the
// FlowAggregator correlates it with the INTER_NODE record exported by the destination Node (see
// findFlowType). This is only possible if the destination Node reports the connection with the
// same 5-tuple (see connections.RemotePodQuerier), which also decides which of these connections
// the connection store keeps.
func (d *Destination) findHostNetworkFlowType(conn connection.Connection) uint8 {
	// A local Pod is identified by name, as its IP may not belong to a Pod subnet.
	if conn.DestinationPodName != "" {
		// A connection addressed directly to the Pod is skipped here, at export time, rather
		// than when it is added to the connection store. For a connection that the host did not
		// translate (e.g., a kubelet probe), the FromExternalCorrelator only sets
		// IsFromHostNetwork while it sees the default-zone entry of the connection, and the
		// store keeps the classification made in the poll in which it first stored the
		// connection. A connection skipped by the store would not be stored, and would be
		// classified again at every poll: it would be stored, then exported as a connection
		// from the gateway IP (see findFlowType), as soon as its default-zone entry is gone
		// (e.g., when that entry expires between the dumps of the Antrea zone and of the
		// default zone).
		// TODO: export these connections with a dedicated flow type, which consumers can filter.
		if !isDestinationTranslated(&conn) {
			return utils.FlowTypeUnsupported
		}
		return utils.FlowTypeFromExternal
	}
	// remotePodQuerier is nil in networkPolicyOnly mode, as the Pod subnets of the other Nodes are
	// unknown, and when there is no NodeRouteController.
	if d.remotePodQuerier != nil && d.remotePodQuerier.IsRemotePodIP(conn.FlowKey.DestinationAddress) {
		return utils.FlowTypeFromExternal
	}
	return utils.FlowTypeUnsupported
}

// isDestinationTranslated returns whether the destination of a connection initiated by the host
// network of this Node was translated, by the host or by OVS, i.e., whether the host addressed the
// connection to something other than the Pod which received it, such as a Service (a ClusterIP,
// <NodeIP>:<NodePort>, etc.). FlowKey holds the destination after translation, while the original
// destination is the one of the Antrea-zone conntrack entry, or, for a connection that the
// FromExternalCorrelator correlated with its default-zone entry, the one of that entry, i.e., the
// destination before any translation applied by the host.
func isDestinationTranslated(conn *connection.Connection) bool {
	return conn.OriginalDestinationAddress != conn.FlowKey.DestinationAddress ||
		conn.OriginalDestinationPort != conn.FlowKey.DestinationPort
}

func (d *Destination) fillEgressInfo(conn *connection.Connection) {
	egress, err := d.egressQuerier.GetEgress(conn.SourcePodNamespace, conn.SourcePodName)
	if err != nil {
		// Egress is not enabled or no Egress is applied to this Pod
		return
	}
	egressIP := egress.EgressIPByFamily(conn.FlowKey.SourceAddress.Is6())
	if len(egress.EgressIPs) > 0 && egressIP == "" {
		return
	}
	conn.EgressName = egress.Name
	conn.EgressUID = string(egress.UID)
	conn.EgressIP = egressIP
	conn.EgressNodeName = egress.EgressNode
	if klog.V(5).Enabled() {
		klog.InfoS("Filling Egress Info for flow", "Egress", conn.EgressName, "EgressIP", conn.EgressIP, "EgressNode", conn.EgressNodeName, "SourcePod", klog.KRef(conn.SourcePodNamespace, conn.SourcePodName))
	}
}

func getMinTime(t1, t2 time.Duration) time.Duration {
	if t1 <= t2 {
		return t1
	}
	return t2
}

// resolveCollectorAddress resolves the collector address provided to an IP address if applicable or
// DNS name. The collector address can be a namespaced reference to a K8s Service, and hence needs
// resolution (to the Service's ClusterIP).
func resolveCollectorAddress(ctx context.Context, k8sClient kubernetes.Interface, address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	ns, name := k8sutil.SplitNamespacedName(host)
	if ns == "" {
		return address, nil
	}
	svc, err := k8sClient.CoreV1().Services(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("failed to resolve Service: %s/%s: %w", ns, name, err)
	}
	if svc.Spec.ClusterIP == "" {
		return "", fmt.Errorf("ClusterIP is not available for Service: %s/%s", ns, name)
	}
	addr := net.JoinHostPort(svc.Spec.ClusterIP, port)
	klog.V(2).InfoS("Resolved Service address", "address", addr)
	return addr, nil
}
