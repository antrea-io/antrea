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
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/component-base/metrics/legacyregistry"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"antrea.io/antrea/v2/pkg/agent/flowexporter/connection"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/connections"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/exporter"
	exportertesting "antrea.io/antrea/v2/pkg/agent/flowexporter/exporter/testing"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/priorityqueue"
	flowexportertesting "antrea.io/antrea/v2/pkg/agent/flowexporter/testing"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/utils"
	"antrea.io/antrea/v2/pkg/agent/metrics"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	queriertest "antrea.io/antrea/v2/pkg/querier/testing"
	objectstoretest "antrea.io/antrea/v2/pkg/util/objectstore/testing"
)

const (
	testActiveFlowTimeout = 3 * time.Second
	testIdleFlowTimeout   = 1 * time.Second
)

// TODO: This test needs to be fixed
// - It used subtests but they depend on each other, which is not a good pattern
// - The subtests should not share a gomock Controller
// - The expectation for Export should not use gomock.Any()
func runSendFlowRecordTests(t *testing.T, destination *Destination, isIPv6 bool) {
	ctrl := gomock.NewController(t)
	mockExporter := exportertesting.NewMockInterface(ctrl)
	destination.exp = mockExporter
	startTime := time.Now()

	tests := []struct {
		name               string
		isDenyConn         bool
		isConnPresent      bool
		tcpState           string
		statusFlag         uint32
		protoID            uint8
		originalPackets    uint64
		reversePackets     uint64
		prevPackets        uint64
		prevReversePackets uint64
		activeExpireTime   time.Time
		idleExpireTime     time.Time
	}{
		{
			name:               "conntrack connection being active time out",
			isDenyConn:         false,
			isConnPresent:      true,
			tcpState:           "SYN_SENT",
			statusFlag:         4,
			protoID:            6,
			originalPackets:    1,
			reversePackets:     1,
			prevPackets:        0,
			prevReversePackets: 0,
			activeExpireTime:   startTime.Add(-testActiveFlowTimeout),
			idleExpireTime:     startTime.Add(10 * testIdleFlowTimeout),
		},
		{
			name:               "conntrack connection being idle time out and becoming inactive",
			isDenyConn:         false,
			isConnPresent:      true,
			tcpState:           "SYN_SENT",
			statusFlag:         4,
			protoID:            6,
			originalPackets:    0,
			reversePackets:     0,
			prevPackets:        0,
			prevReversePackets: 0,
			activeExpireTime:   startTime.Add(10 * testActiveFlowTimeout),
			idleExpireTime:     startTime.Add(-testIdleFlowTimeout),
		},
		{
			name:               "conntrack connection with deleted connection",
			isDenyConn:         false,
			isConnPresent:      false,
			tcpState:           "TIME_WAIT",
			statusFlag:         204,
			protoID:            6,
			originalPackets:    0,
			reversePackets:     0,
			prevPackets:        0,
			prevReversePackets: 0,
			activeExpireTime:   startTime.Add(-testActiveFlowTimeout),
			idleExpireTime:     startTime.Add(-testIdleFlowTimeout),
		},
		{
			name:               "deny connection being active time out",
			isDenyConn:         true,
			isConnPresent:      false,
			tcpState:           "TIME_WAIT",
			statusFlag:         204,
			protoID:            6,
			originalPackets:    1,
			reversePackets:     0,
			prevPackets:        0,
			prevReversePackets: 0,
			activeExpireTime:   startTime.Add(-testActiveFlowTimeout),
			idleExpireTime:     startTime.Add(10 * testIdleFlowTimeout),
		},
		{
			name:               "deny connection being active time out and becoming inactive",
			isDenyConn:         true,
			isConnPresent:      false,
			tcpState:           "TIME_WAIT",
			statusFlag:         204,
			protoID:            6,
			originalPackets:    1,
			reversePackets:     0,
			prevPackets:        1,
			prevReversePackets: 0,
			activeExpireTime:   startTime.Add(-testActiveFlowTimeout),
			idleExpireTime:     startTime.Add(10 * testIdleFlowTimeout),
		},
		{
			name:               "deny connection being idle time out",
			isDenyConn:         true,
			isConnPresent:      false,
			tcpState:           "TIME_WAIT",
			statusFlag:         204,
			protoID:            6,
			originalPackets:    0,
			reversePackets:     0,
			prevPackets:        0,
			prevReversePackets: 0,
			activeExpireTime:   startTime.Add(10 * testActiveFlowTimeout),
			idleExpireTime:     startTime.Add(-testIdleFlowTimeout),
		},
	}
	for id, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := connections.ConnectionStoreConfig{
				ActiveFlowTimeout:      testActiveFlowTimeout,
				IdleFlowTimeout:        testIdleFlowTimeout,
				StaleConnectionTimeout: 1,
			}
			destination.conntrackConnStore = connections.NewConntrackConnectionStore(nil, nil, nil, config)
			destination.denyConnStore = connections.NewDenyConnectionStore(nil, nil, nil, config)
			destination.conntrackPriorityQueue = destination.conntrackConnStore.GetPriorityQueue()
			destination.denyPriorityQueue = destination.denyConnStore.GetPriorityQueue()
			destination.numConnsExported = 0
			var conn, denyConn *connection.Connection
			var pqItem *priorityqueue.ItemToExpire

			if !tt.isDenyConn {
				// Prepare connection map
				conn = flowexportertesting.GetConnection(isIPv6, tt.isConnPresent, tt.statusFlag, tt.protoID, tt.tcpState)
				connKey := connection.NewConnectionKey(conn)
				conn.OriginalPackets = tt.originalPackets
				conn.ReversePackets = tt.reversePackets
				destination.conntrackConnStore.AddOrUpdateConn(conn)
				conn, _ = destination.conntrackConnStore.GetConnByKey(connKey)
				require.NotNil(t, conn)
				assert.Equalf(t, getNumOfConntrackConns(destination.conntrackConnStore), 1, "connection is expected to be in the connection map")
				assert.Equalf(t, destination.conntrackPriorityQueue.Len(), 1, "pqItem is expected to be in the expire priority queue")
				conn.PrevPackets = tt.prevPackets
				conn.PrevReversePackets = tt.prevReversePackets
				pqItem = destination.conntrackPriorityQueue.KeyToItem[connKey]
				pqItem.ActiveExpireTime = tt.activeExpireTime
				pqItem.IdleExpireTime = tt.idleExpireTime
			} else {
				// Prepare deny connection map
				denyConn = flowexportertesting.GetDenyConnection(isIPv6, tt.protoID)
				connKey := connection.NewConnectionKey(denyConn)
				destination.denyConnStore.AddOrUpdateConn(denyConn)
				denyConn, _ = destination.denyConnStore.GetConnByKey(connKey)
				require.NotNil(t, denyConn)
				assert.Equalf(t, getNumOfDenyConns(destination.denyConnStore), 1, "deny connection is expected to be in the connection map")
				assert.Equalf(t, destination.denyPriorityQueue.Len(), 1, "pqItem is expected to be in the expire priority queue")
				denyConn.PrevPackets = tt.prevPackets
				pqItem = destination.denyPriorityQueue.KeyToItem[connKey]
				pqItem.ActiveExpireTime = tt.activeExpireTime
				pqItem.IdleExpireTime = tt.idleExpireTime
			}

			mockExporter.EXPECT().Export(gomock.Any())

			_, err := destination.sendFlowRecords()
			assert.NoError(t, err)
			assert.Equalf(t, uint64(1), destination.numConnsExported, "1 data set should have been sent.")

			switch id {
			case 0: // conntrack connection being active time out
				assert.True(t, pqItem.ActiveExpireTime.After(startTime))
				assert.Equal(t, conn.OriginalPackets, conn.PrevPackets)
				assert.Equalf(t, 1, destination.conntrackPriorityQueue.Len(), "Length of expire priority queue should be 1")
			case 1: // conntrack connection being idle time out and becoming inactive
				assert.False(t, conn.IsActive)
				assert.Equalf(t, 0, destination.conntrackPriorityQueue.Len(), "Length of expire priority queue should be 0")
			case 2: // conntrack connection with deleted connection
				assert.True(t, conn.ReadyToDelete)
				assert.Equalf(t, 0, destination.conntrackPriorityQueue.Len(), "Length of expire priority queue should be 0")
			case 3: // deny connection being active time out
				assert.True(t, pqItem.ActiveExpireTime.After(startTime))
				assert.Equal(t, denyConn.OriginalPackets, denyConn.PrevPackets)
				assert.Equalf(t, 1, destination.denyPriorityQueue.Len(), "Length of expire priority queue should be 1")
			case 4: // deny connection being active time out and becoming inactive
				assert.False(t, denyConn.IsActive)
				assert.Equalf(t, 0, destination.denyPriorityQueue.Len(), "Length of expire priority queue should be 0")
			case 5: // deny connection being idle time out
				assert.Equal(t, true, denyConn.ReadyToDelete)
				assert.Equalf(t, 0, destination.denyPriorityQueue.Len(), "Length of expire priority queue should be 0")
			}
		})
	}
}

func TestDestination_sendFlowRecords(t *testing.T) {
	for _, tc := range []struct {
		v4Enabled bool
		v6Enabled bool
	}{
		{true, false},
		{false, true},
		{true, true},
	} {
		testSendFlowRecords(t, tc.v4Enabled, tc.v6Enabled)
	}
}

func TestDestination_fillEgressInfo(t *testing.T) {
	testCases := []struct {
		name                   string
		sourcePodNamespace     string
		sourcePodName          string
		expectedEgressName     string
		expectedEgressUID      string
		expectedEgressIP       string
		expectedEgressNodeName string
		expectedErr            string
		sourceAddress          string
		egressIPs              []string
		differentFamily        bool
	}{
		{
			name:                   "EgressName, EgressIP and EgressNodeName filled",
			sourcePodNamespace:     "namespaceA",
			sourcePodName:          "podA",
			expectedEgressName:     "test-egress",
			expectedEgressUID:      "test-egress-uid",
			expectedEgressIP:       "172.18.0.1",
			expectedEgressNodeName: "test-egress-node",
		},
		{
			name:                   "IPv6 flow with dual-stack Egress",
			sourcePodNamespace:     "namespaceA",
			sourcePodName:          "podA",
			sourceAddress:          "fd00::10",
			egressIPs:              []string{"172.18.0.1", "2001:db8::10"},
			expectedEgressName:     "test-egress",
			expectedEgressUID:      "test-egress-uid",
			expectedEgressIP:       "2001:db8::10",
			expectedEgressNodeName: "test-egress-node",
		},
		{
			name:                   "IPv6 flow with IPv4-only Egress",
			sourcePodNamespace:     "namespaceA",
			sourcePodName:          "podA",
			sourceAddress:          "fd00::10",
			expectedEgressName:     "test-egress",
			expectedEgressUID:      "test-egress-uid",
			expectedEgressIP:       "172.18.0.1",
			expectedEgressNodeName: "test-egress-node",
			differentFamily:        true,
		},
		{
			name:               "No Egress Information filled",
			sourcePodNamespace: "namespaceA",
			sourcePodName:      "podC",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			egressQuerier := queriertest.NewMockEgressQuerier(ctrl)
			dest := &Destination{
				egressQuerier: egressQuerier,
			}
			conn := connection.Connection{
				SourcePodNamespace: tc.sourcePodNamespace,
				SourcePodName:      tc.sourcePodName,
			}
			if tc.sourceAddress != "" {
				conn.FlowKey.SourceAddress = netip.MustParseAddr(tc.sourceAddress)
			}
			if tc.expectedEgressName != "" {
				ips := tc.egressIPs
				if ips == nil {
					ips = []string{tc.expectedEgressIP}
				}
				egressQuerier.EXPECT().GetEgress(conn.SourcePodNamespace, conn.SourcePodName).Return(agenttypes.EgressConfig{
					Name:       tc.expectedEgressName,
					UID:        types.UID(tc.expectedEgressUID),
					EgressIPs:  ips,
					EgressNode: tc.expectedEgressNodeName,
				}, nil)
			} else {
				egressQuerier.EXPECT().GetEgress(conn.SourcePodNamespace, conn.SourcePodName).Return(agenttypes.EgressConfig{}, fmt.Errorf("no Egress applied to Pod %s", conn.SourcePodName))
			}
			dest.fillEgressInfo(&conn)
			if tc.differentFamily {
				assert.Empty(t, conn.EgressName)
				assert.Empty(t, conn.EgressUID)
				assert.Empty(t, conn.EgressIP)
				assert.Empty(t, conn.EgressNodeName)
				return
			}
			assert.Equal(t, tc.expectedEgressName, conn.EgressName)
			assert.Equal(t, tc.expectedEgressUID, conn.EgressUID)
			assert.Equal(t, tc.expectedEgressIP, conn.EgressIP)
			assert.Equal(t, tc.expectedEgressNodeName, conn.EgressNodeName)
		})
	}
}

func testSendFlowRecords(t *testing.T, v4Enabled bool, v6Enabled bool) {
	destination := &Destination{}

	if v4Enabled {
		runSendFlowRecordTests(t, destination, false)
	}
	if v6Enabled {
		runSendFlowRecordTests(t, destination, true)
	}
}

// fakePodSubnetChecker is a test implementation of podSubnetChecker that
// returns pre-configured (isPod, isGw) results for specific IP addresses.
type fakePodSubnetChecker struct {
	results map[netip.Addr]struct{ isPod, isGw bool }
}

func (f *fakePodSubnetChecker) LookupIPInPodSubnets(ip netip.Addr) (bool, bool) {
	if r, ok := f.results[ip]; ok {
		return r.isPod, r.isGw
	}
	return false, false
}

// fakeRemotePodQuerier is a test implementation of connections.RemotePodQuerier for a fixed set of
// IPs of Pods running on other Nodes.
type fakeRemotePodQuerier struct {
	remotePodIPs sets.Set[netip.Addr]
}

func (f *fakeRemotePodQuerier) IsRemotePodIP(ip netip.Addr) bool {
	return f.remotePodIPs.Has(ip)
}

func TestDestination_findFlowType(t *testing.T) {
	podIP := netip.MustParseAddr("10.10.0.2")
	podIP2 := netip.MustParseAddr("10.10.0.3")
	podIPv6 := netip.MustParseAddr("fd00:10:10::2")
	// The gateway IPs of this Node.
	gwIP := netip.MustParseAddr("10.10.0.1")
	gwIPv6 := netip.MustParseAddr("fd00:10:10::1")
	// The gateway IP of another Node.
	remoteGwIP := netip.MustParseAddr("10.10.1.1")
	externalIP := netip.MustParseAddr("8.8.8.8")
	// Not in fakePodSubnetChecker: simulates a Node host IP or other non-Pod, non-gateway address.
	nodeHostIP := netip.MustParseAddr("192.168.1.10")
	clusterIP := netip.MustParseAddr("10.96.0.10")

	checker := &fakePodSubnetChecker{
		results: map[netip.Addr]struct{ isPod, isGw bool }{
			podIP:      {isPod: true, isGw: false},
			podIP2:     {isPod: true, isGw: false},
			podIPv6:    {isPod: true, isGw: false},
			gwIP:       {isPod: true, isGw: true},
			gwIPv6:     {isPod: true, isGw: true},
			remoteGwIP: {isPod: true, isGw: true},
		},
	}
	// podIP2 is the IP of a Pod running on another Node.
	remotePods := &fakeRemotePodQuerier{remotePodIPs: sets.New(podIP2)}
	// The other Node does not see the gateway IP of this Node as the source of the connections
	// initiated by its host network, e.g., in noEncap mode.
	untunneledRemotePods := &fakeRemotePodQuerier{}

	tests := []struct {
		name                string
		isNetworkPolicyOnly bool
		checker             podSubnetChecker
		remotePodQuerier    connections.RemotePodQuerier
		// noLocalGatewayIPs is true if the gateway IPs of this Node are not provided, as on
		// Windows.
		noLocalGatewayIPs bool
		conn              connection.Connection
		expectedFlowType  uint8
	}{
		{
			name:                "NetworkPolicyOnly mode - IntraNode",
			isNetworkPolicyOnly: true,
			conn:                connection.Connection{SourcePodName: "podA", DestinationPodName: "podB"},
			expectedFlowType:    utils.FlowTypeIntraNode,
		},
		{
			name:                "NetworkPolicyOnly mode - InterNode (no dst pod)",
			isNetworkPolicyOnly: true,
			conn:                connection.Connection{SourcePodName: "podA", DestinationPodName: ""},
			expectedFlowType:    utils.FlowTypeInterNode,
		},
		{
			name:                "NetworkPolicyOnly mode - local host network to local Pod - Unsupported",
			isNetworkPolicyOnly: true,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: podIP,
				OriginalDestinationPort:    8080,
				DestinationPodName:         "podB",
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:                "NetworkPolicyOnly mode - local host network to Service with local Endpoint - FromExternal",
			isNetworkPolicyOnly: true,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: clusterIP,
				OriginalDestinationPort:    80,
				DestinationPodName:         "podB",
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			name:                "NetworkPolicyOnly mode - non-Pod source to local Pod - InterNode",
			isNetworkPolicyOnly: true,
			conn:                connection.Connection{DestinationPodName: "podB"},
			expectedFlowType:    utils.FlowTypeInterNode,
		},
		{
			// The Pod subnets of the other Nodes are unknown.
			name:                "NetworkPolicyOnly mode - local host network to non-local IP - Unsupported",
			isNetworkPolicyOnly: true,
			checker:             checker,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: podIP2},
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:    "Nil nodeRouteController - local host network to local Pod - Unsupported",
			checker: nil,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: podIP,
				OriginalDestinationPort:    8080,
				DestinationPodName:         "podB",
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:    "Nil nodeRouteController - local host network to non-local IP - Unsupported",
			checker: nil,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP2},
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:             "Nil nodeRouteController - Unspecified",
			checker:          nil,
			conn:             connection.Connection{SourcePodName: "podA", DestinationPodName: "podB"},
			expectedFlowType: utils.FlowTypeUnspecified,
		},
		{
			name:    "Pod to Pod on same node - IntraNode",
			checker: checker,
			conn: connection.Connection{
				FlowKey:            connection.Tuple{SourceAddress: podIP, DestinationAddress: podIP2},
				SourcePodName:      "podA",
				DestinationPodName: "podB",
			},
			expectedFlowType: utils.FlowTypeIntraNode,
		},
		{
			name:    "Pod to Pod on different node - InterNode",
			checker: checker,
			conn: connection.Connection{
				FlowKey:            connection.Tuple{SourceAddress: podIP, DestinationAddress: podIP2},
				SourcePodName:      "podA",
				DestinationPodName: "",
			},
			expectedFlowType: utils.FlowTypeInterNode,
		},
		{
			name:    "Pod to external - ToExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:       connection.Tuple{SourceAddress: podIP, DestinationAddress: externalIP},
				SourcePodName: "podA",
			},
			expectedFlowType: utils.FlowTypeToExternal,
		},
		{
			name:    "Destination is gateway - Unsupported",
			checker: checker,
			conn: connection.Connection{
				FlowKey:       connection.Tuple{SourceAddress: podIP, DestinationAddress: gwIP},
				SourcePodName: "podA",
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:    "Source is remote gateway with destination Pod namespace - InterNode (destination-node from-external)",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                 connection.Tuple{SourceAddress: remoteGwIP, DestinationAddress: podIP},
				DestinationPodNamespace: "default",
				DestinationPodName:      "podB",
			},
			// When the source is the gateway IP of another Node and the destination Pod is
			// local, the agent exports FlowTypeInterNode so that the FlowAggregator can
			// correlate it with the FROM_EXTERNAL source-node record without needing gateway IP
			// knowledge.
			expectedFlowType: utils.FlowTypeInterNode,
		},
		{
			name:    "Source is remote gateway without destination Pod namespace - Unsupported",
			checker: checker,
			conn: connection.Connection{
				FlowKey: connection.Tuple{SourceAddress: remoteGwIP, DestinationAddress: podIP},
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			// For example, a connection from the host network of this Node to a LoadBalancer
			// IP with proxyAll, which the host does not track, or whose default-zone entry was
			// already gone. No other Node exports a record for it.
			name:    "Source is local gateway with destination Pod namespace - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                 connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP},
				DestinationPodNamespace: "default",
				DestinationPodName:      "podB",
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			name:    "Source is local IPv6 gateway with destination Pod namespace - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                 connection.Tuple{SourceAddress: gwIPv6, DestinationAddress: podIPv6},
				DestinationPodNamespace: "default",
				DestinationPodName:      "podB",
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			name:              "Source is local gateway with destination Pod namespace without local gateway IPs - InterNode",
			checker:           checker,
			noLocalGatewayIPs: true,
			conn: connection.Connection{
				FlowKey:                 connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP},
				DestinationPodNamespace: "default",
				DestinationPodName:      "podB",
			},
			expectedFlowType: utils.FlowTypeInterNode,
		},
		{
			name:    "Source is local gateway without destination Pod namespace - Unsupported",
			checker: checker,
			conn: connection.Connection{
				FlowKey: connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP},
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			// For example, a kubelet probe.
			name:    "Source is local host network with local destination Pod - Unsupported",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: podIP,
				OriginalDestinationPort:    8080,
				DestinationPodNamespace:    "default",
				DestinationPodName:         "podB",
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			// For example, a client bound to the Node IP, which the host masquerades with the
			// gateway IP. The connection was correlated with its default-zone entry, whose
			// original destination is the Pod.
			name:    "Source is local host network IP with local destination Pod - Unsupported",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: podIP,
				OriginalDestinationPort:    8080,
				DestinationPodNamespace:    "default",
				DestinationPodName:         "podB",
				IsFromExternal:             true,
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			// The connection was translated by the host (e.g., by kube-proxy for a ClusterIP),
			// and correlated with its default-zone entry, whose original destination is the
			// ClusterIP. This is the only record for the flow.
			name:    "Source is local host network IP with Service with local Endpoint - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: clusterIP,
				OriginalDestinationPort:    80,
				DestinationPodNamespace:    "default",
				DestinationPodName:         "podB",
				IsFromExternal:             true,
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			// For example, a connection to a ClusterIP handled by AntreaProxy with proxyAll, which
			// only OVS translates.
			name:    "Source is local host network with Service with local Endpoint - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: clusterIP,
				OriginalDestinationPort:    80,
				DestinationPodNamespace:    "default",
				DestinationPodName:         "podB",
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			// The connection was translated by the host for a NodePort on the Node IP (e.g., by
			// kube-proxy, or by the host and OVS with proxyAll), and correlated with its
			// default-zone entry, whose original destination is the NodePort.
			name:    "Source is local host network IP with NodePort with local Endpoint - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: nodeHostIP,
				OriginalDestinationPort:    30080,
				DestinationPodNamespace:    "default",
				DestinationPodName:         "podB",
				IsFromExternal:             true,
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			// No known path translates only the destination port, but any translation of the
			// destination means that the connection is not addressed directly to the Pod.
			name:    "Source is local host network with local destination Pod and translated port - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP, DestinationPort: 8080},
				OriginalDestinationAddress: podIP,
				OriginalDestinationPort:    80,
				DestinationPodNamespace:    "default",
				DestinationPodName:         "podB",
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			name:             "Source is local host network with remote destination Pod - FromExternal",
			checker:          checker,
			remotePodQuerier: remotePods,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP2},
				IsFromHostNetwork: true,
			},
			// Source-Node half of an inter-Node flow, correlated in the FlowAggregator with the
			// INTER_NODE record exported by the destination Node.
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			// For example, a connection to a Service handled by AntreaProxy in noEncap mode,
			// which the destination Node reports on its own.
			name:             "Source is local host network with untunneled remote destination Pod - Unsupported",
			checker:          checker,
			remotePodQuerier: untunneledRemotePods,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP2},
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:             "Source is local host network with non-Pod destination - Unsupported",
			checker:          checker,
			remotePodQuerier: remotePods,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: gwIP, DestinationAddress: externalIP},
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			// For example, a local Pod whose IP is not allocated from the Pod subnet.
			name:    "Source is local host network with Service with local Endpoint outside Pod subnets - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:                    connection.Tuple{SourceAddress: gwIP, DestinationAddress: externalIP, DestinationPort: 8080},
				OriginalDestinationAddress: clusterIP,
				OriginalDestinationPort:    80,
				DestinationPodNamespace:    "default",
				DestinationPodName:         "podB",
				IsFromHostNetwork:          true,
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			name:             "Source is local host network with gateway destination - Unsupported",
			checker:          checker,
			remotePodQuerier: remotePods,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: gwIP, DestinationAddress: gwIP},
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			// The connection was translated by the host (e.g., by kube-proxy), and correlated
			// with its default-zone entry, which reports the IP used by the host before SNAT.
			name:             "Source is local host network IP with remote destination Pod - FromExternal",
			checker:          checker,
			remotePodQuerier: remotePods,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: podIP2},
				IsFromExternal:    true,
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			// The connection store keeps the correlated connections, but they are only
			// exported if the destination Node reports them with the same 5-tuple.
			name:             "Source is local host network IP with untunneled remote destination Pod - Unsupported",
			checker:          checker,
			remotePodQuerier: untunneledRemotePods,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: podIP2},
				IsFromExternal:    true,
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:             "Source is local host network IP with gateway destination - Unsupported",
			checker:          checker,
			remotePodQuerier: remotePods,
			conn: connection.Connection{
				FlowKey:           connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: gwIP},
				IsFromExternal:    true,
				IsFromHostNetwork: true,
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
		{
			name:    "External source to Pod destination - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:            connection.Tuple{SourceAddress: externalIP, DestinationAddress: podIP},
				DestinationPodName: "podB",
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			name:    "Non-Pod source (e.g. Node host IP) to Pod - FromExternal",
			checker: checker,
			conn: connection.Connection{
				FlowKey:            connection.Tuple{SourceAddress: nodeHostIP, DestinationAddress: podIP},
				DestinationPodName: "podB",
			},
			expectedFlowType: utils.FlowTypeFromExternal,
		},
		{
			name:    "External source to external destination - Unsupported",
			checker: checker,
			conn: connection.Connection{
				FlowKey: connection.Tuple{SourceAddress: externalIP, DestinationAddress: externalIP},
			},
			expectedFlowType: utils.FlowTypeUnsupported,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			localGatewayIPs := sets.New(gwIP, gwIPv6)
			if tc.noLocalGatewayIPs {
				localGatewayIPs = nil
			}
			dest := &Destination{
				DestinationConfig: DestinationConfig{
					isNetworkPolicyOnly: tc.isNetworkPolicyOnly,
					localGatewayIPs:     localGatewayIPs,
				},
				nodeRouteController: tc.checker,
				remotePodQuerier:    tc.remotePodQuerier,
			}
			flowType := dest.findFlowType(tc.conn)
			assert.Equal(t, tc.expectedFlowType, flowType)
		})
	}
}

func TestDestination_Connect(t *testing.T) {
	metrics.InitializeConnectionMetrics()
	ctrl := gomock.NewController(t)
	mockExporter := exportertesting.NewMockInterface(ctrl)
	collectorAddr := "127.0.0.1:4739"
	exp := &Destination{
		DestinationConfig: DestinationConfig{
			address: collectorAddr,
		},
		exp: mockExporter,
	}
	// TODO: test the TLS case (requires certificates)
	mockExporter.EXPECT().ConnectToCollector(collectorAddr, nil)
	require.NoError(t, exp.Connect(context.Background()))
	assert.True(t, exp.connected)
	checkTotalReconnectionsMetric(t)
	metrics.ReconnectionsToFlowCollector.Dec()
}

func checkTotalReconnectionsMetric(t *testing.T) {
	expected := `
	# HELP antrea_agent_flow_collector_reconnection_count [ALPHA] Number of re-connections between Flow Exporter and flow collector. This metric gets updated whenever the connection is re-established between the Flow Exporter and the flow collector (e.g. the Flow Aggregator).
	# TYPE antrea_agent_flow_collector_reconnection_count gauge
	antrea_agent_flow_collector_reconnection_count 1
	`
	err := testutil.GatherAndCompare(legacyregistry.DefaultGatherer, strings.NewReader(expected), "antrea_agent_flow_collector_reconnection_count")
	assert.NoError(t, err)
}

func getNumOfConntrackConns(connStore *connections.ConntrackConnectionStore) int {
	count := 0
	countNumOfConns := func(key connection.ConnectionKey, conn *connection.Connection) error {
		count++
		return nil
	}
	connStore.ForAllConnectionsDo(countNumOfConns)
	return count
}

func getNumOfDenyConns(connStore *connections.DenyConnectionStore) int {
	count := 0
	countNumOfConns := func(key connection.ConnectionKey, conn *connection.Connection) error {
		count++
		return nil
	}
	connStore.ForAllConnectionsDo(countNumOfConns)
	return count
}

func TestDestination_getExporterTLSConfig(t *testing.T) {
	caConfigMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ca-cm",
			Namespace: "test-ns",
		},
		Data: map[string]string{
			"ca.crt": "ca data",
		},
	}
	badCAConfigMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "bad-ca-cm",
			Namespace: "test-ns",
		},
		Data: map[string]string{},
	}
	clientTLSSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "client-tls",
			Namespace: "test-ns",
		},
		Data: map[string][]byte{
			"tls.crt": []byte("client-cert"),
			"tls.key": []byte("client-key"),
		},
	}
	badClientTLSSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "bad-client-tls",
			Namespace: "test-ns",
		},
		Data: map[string][]byte{
			"tls.crt": []byte("client-cert"),
			"tls.key": []byte("client-key"),
		},
	}
	destinationHost := "foo.example.com"
	destinationPort := "4739"
	destinationAddr := destinationHost + ":" + destinationPort

	tests := []struct {
		name              string
		tlsConfig         *v1alpha1.FlowExporterTLSConfig
		expectedTLSConfig *exporter.TLSConfig
		expectErr         bool
	}{
		{
			name:              "no tls configuration",
			expectedTLSConfig: nil,
			expectErr:         false,
		}, {
			name: "ca configmap defined",
			tlsConfig: &v1alpha1.FlowExporterTLSConfig{
				ServerName: "foobar",
				CAConfigMap: v1alpha1.NamespacedName{
					Name:      caConfigMap.Name,
					Namespace: caConfigMap.Namespace,
				},
			},
			expectedTLSConfig: &exporter.TLSConfig{
				ServerName: "foobar",
				CAData:     []byte(caConfigMap.Data["ca.crt"]),
			},
		}, {
			name: "ca configmap errors - does not exist",
			tlsConfig: &v1alpha1.FlowExporterTLSConfig{
				ServerName: "foobar",
				CAConfigMap: v1alpha1.NamespacedName{
					Name:      "unknown",
					Namespace: "unknown",
				},
			},
			expectErr: true,
		}, {
			name: "ca configmap errors - bad data",
			tlsConfig: &v1alpha1.FlowExporterTLSConfig{
				ServerName: "foobar",
				CAConfigMap: v1alpha1.NamespacedName{
					Name:      badCAConfigMap.Name,
					Namespace: badCAConfigMap.Namespace,
				},
			},
			expectErr: true,
		}, {
			name:      "ca configmap not defined",
			tlsConfig: &v1alpha1.FlowExporterTLSConfig{},
			expectErr: true,
		}, {
			name: "client secret defined",
			tlsConfig: &v1alpha1.FlowExporterTLSConfig{
				CAConfigMap: v1alpha1.NamespacedName{
					Name:      caConfigMap.Name,
					Namespace: caConfigMap.Namespace,
				},
				ClientSecret: &v1alpha1.NamespacedName{
					Name:      clientTLSSecret.Name,
					Namespace: clientTLSSecret.Namespace,
				},
			},
			expectedTLSConfig: &exporter.TLSConfig{
				ServerName: destinationHost,
				CAData:     []byte(caConfigMap.Data["ca.crt"]),
				CertData:   clientTLSSecret.Data["tls.crt"],
				KeyData:    clientTLSSecret.Data["tls.key"],
			},
		}, {
			name: "client secret errors - bad data",
			tlsConfig: &v1alpha1.FlowExporterTLSConfig{
				CAConfigMap: v1alpha1.NamespacedName{
					Name:      caConfigMap.Name,
					Namespace: caConfigMap.Namespace,
				},
				ClientSecret: &v1alpha1.NamespacedName{
					Name:      badClientTLSSecret.Name,
					Namespace: badClientTLSSecret.Namespace,
				},
			},
			expectErr: true,
		}, {
			name: "client secret errors - does not exist",
			tlsConfig: &v1alpha1.FlowExporterTLSConfig{
				CAConfigMap: v1alpha1.NamespacedName{
					Name:      caConfigMap.Name,
					Namespace: caConfigMap.Namespace,
				},
				ClientSecret: &v1alpha1.NamespacedName{
					Name:      "unknown",
					Namespace: "unknown",
				},
			},
			expectErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := fake.NewClientset(caConfigMap, clientTLSSecret)
			d := &Destination{
				k8sClient: fakeClient,
				DestinationConfig: DestinationConfig{
					address:   destinationAddr,
					tlsConfig: tt.tlsConfig,
				},
			}
			tlsConfig, err := d.getExporterTLSConfig(context.Background())
			if tt.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedTLSConfig, tlsConfig)
		})
	}
}

func TestFlowExporter_resolveCollectorAddress(t *testing.T) {
	ctx := context.Background()

	k8sClient := fake.NewSimpleClientset(
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "svc1",
				Namespace: "ns",
			},
			Spec: corev1.ServiceSpec{
				Type:       corev1.ServiceTypeClusterIP,
				ClusterIP:  "10.96.1.201",
				ClusterIPs: []string{"10.96.1.201"},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "svc2",
				Namespace: "ns",
			},
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeClusterIP,
				// missing ClusterIP
			},
		},
	)

	testCases := []struct {
		name               string
		inputAddr          string
		expectedAddr       string
		expectedServerName string
		expectedErr        string
	}{
		{
			name:         "IP address",
			inputAddr:    "10.96.1.100:4739",
			expectedAddr: "10.96.1.100:4739",
		},
		{
			name:               "Service name",
			inputAddr:          "ns/svc1:4739",
			expectedAddr:       "10.96.1.201:4739",
			expectedServerName: "svc1.ns.svc",
		},
		{
			name:        "Service without ClusterIP",
			inputAddr:   "ns/svc2:4739",
			expectedErr: "ClusterIP is not available for Service",
		},
		{
			name:        "Missing Service",
			inputAddr:   "ns/svc3:4739",
			expectedErr: "failed to resolve Service",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := resolveCollectorAddress(ctx, k8sClient, tc.inputAddr)
			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expectedAddr, addr)
			}
		})
	}
}

// TestDestination_HostNetworkToLocalPodNotExported validates that a connection initiated by the
// host network of this Node and addressed directly to a local Pod (e.g., a kubelet probe) is never
// exported, including after its default-zone entry is gone, in which case the
// FromExternalCorrelator no longer identifies it (see findHostNetworkFlowType).
func TestDestination_HostNetworkToLocalPodNotExported(t *testing.T) {
	gwIP := netip.MustParseAddr("10.10.0.1")
	podIP := netip.MustParseAddr("10.10.0.2")
	ctrl := gomock.NewController(t)
	// No call to Export is expected.
	mockExporter := exportertesting.NewMockInterface(ctrl)
	mockPodStore := objectstoretest.NewMockPodStore(ctrl)
	localPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "podB", Namespace: "default", UID: "podB-uid"}}
	mockPodStore.EXPECT().GetPodByIPAndTime(podIP.String(), gomock.Any()).Return(localPod, true).AnyTimes()
	mockPodStore.EXPECT().GetPodByIPAndTime(gomock.Any(), gomock.Any()).Return(nil, false).AnyTimes()
	config := connections.ConnectionStoreConfig{
		ActiveFlowTimeout:      testActiveFlowTimeout,
		IdleFlowTimeout:        testIdleFlowTimeout,
		StaleConnectionTimeout: time.Hour,
	}
	conntrackConnStore := connections.NewConntrackConnectionStore(nil, mockPodStore, nil, config)
	denyConnStore := connections.NewDenyConnectionStore(nil, mockPodStore, nil, config)
	d := &Destination{
		DestinationConfig: DestinationConfig{
			localGatewayIPs: sets.New(gwIP),
		},
		conntrackConnStore:     conntrackConnStore,
		conntrackPriorityQueue: conntrackConnStore.GetPriorityQueue(),
		denyConnStore:          denyConnStore,
		denyPriorityQueue:      denyConnStore.GetPriorityQueue(),
		nodeRouteController: &fakePodSubnetChecker{
			results: map[netip.Addr]struct{ isPod, isGw bool }{
				podIP: {isPod: true, isGw: false},
				gwIP:  {isPod: true, isGw: true},
			},
		},
		exp: mockExporter,
	}
	correlator := connections.NewFromExternalCorrelator(nil, nil, sets.New(gwIP))

	startTime := time.Now()
	flowKey := connection.Tuple{SourceAddress: gwIP, DestinationAddress: podIP, Protocol: 6, SourcePort: 40000, DestinationPort: 80}
	newConn := func(zone uint16, packets uint64) *connection.Connection {
		return &connection.Connection{
			ID:                         uint32(zone) + 1,
			Zone:                       zone,
			FlowKey:                    flowKey,
			OriginalDestinationAddress: flowKey.DestinationAddress,
			OriginalDestinationPort:    flowKey.DestinationPort,
			OriginalPackets:            packets,
			TCPState:                   "ESTABLISHED",
			StartTime:                  startTime,
			StopTime:                   startTime,
		}
	}
	// poll mimics a poll of the conntrack table, followed by an export of the expired connections.
	poll := func(defaultZoneConns []*connection.Connection, antreaZoneConn *connection.Connection) {
		correlator.Correlate(defaultZoneConns, []*connection.Connection{antreaZoneConn})
		require.NoError(t, d.conntrackConnStore.AddOrUpdateConns([]*connection.Connection{antreaZoneConn}))
		storedConn, exists := d.conntrackConnStore.GetConnByKey(flowKey)
		require.True(t, exists)
		assert.True(t, storedConn.IsFromHostNetwork)
		assert.Equal(t, antreaZoneConn.OriginalPackets, storedConn.OriginalPackets)
		// Make the connection expire, so that its export is attempted.
		pqItem := d.conntrackPriorityQueue.KeyToItem[flowKey]
		require.NotNil(t, pqItem)
		pqItem.ActiveExpireTime = time.Now().Add(-testActiveFlowTimeout)
		_, err := d.sendFlowRecords()
		require.NoError(t, err)
		assert.Zero(t, d.numConnsExported)
	}

	// First poll: both entries are present, and the connection is identified.
	poll([]*connection.Connection{newConn(connections.DefaultZone, 1)}, newConn(openflow.CtZone, 1))
	// Second poll: the default-zone entry is gone, and the connection is no longer identified.
	poll(nil, newConn(openflow.CtZone, 2))
}
