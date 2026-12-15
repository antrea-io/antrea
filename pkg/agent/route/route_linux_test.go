// Copyright 2022 Antrea Authors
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

package route

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"go.uber.org/mock/gomock"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/sets"
	utilnet "k8s.io/utils/net"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/knftables"

	"antrea.io/antrea/v2/pkg/agent/client"
	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	servicecidrtest "antrea.io/antrea/v2/pkg/agent/servicecidr/testing"
	"antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/agent/util/ipset"
	ipsettest "antrea.io/antrea/v2/pkg/agent/util/ipset/testing"
	"antrea.io/antrea/v2/pkg/agent/util/iptables"
	iptablestest "antrea.io/antrea/v2/pkg/agent/util/iptables/testing"
	netlinktest "antrea.io/antrea/v2/pkg/agent/util/netlink/testing"
	"antrea.io/antrea/v2/pkg/agent/util/nftables"
	"antrea.io/antrea/v2/pkg/apis"
	binding "antrea.io/antrea/v2/pkg/ovs/openflow"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	"antrea.io/antrea/v2/pkg/util/ip"
)

var (
	nodeConfig = &config.NodeConfig{GatewayConfig: &config.GatewayConfig{LinkIndex: 10}}

	externalIPv4Addr1 = "1.1.1.1"
	externalIPv4Addr2 = "1.1.1.2"
	externalIPv6Addr1 = "fd00:1234:5678:dead:beaf::1"
	externalIPv6Addr2 = "fd00:1234:5678:dead:beaf::a"

	ipv4Route1 = generateRoute(net.ParseIP(externalIPv4Addr1), 32, config.VirtualServiceIPv4, 10, netlink.SCOPE_UNIVERSE, nil, nil)
	ipv4Route2 = generateRoute(net.ParseIP(externalIPv4Addr2), 32, config.VirtualServiceIPv4, 10, netlink.SCOPE_UNIVERSE, nil, nil)
	ipv6Route1 = generateRoute(net.ParseIP(externalIPv6Addr1), 128, config.VirtualServiceIPv6, 10, netlink.SCOPE_UNIVERSE, nil, nil)
	ipv6Route2 = generateRoute(net.ParseIP(externalIPv6Addr2), 128, config.VirtualServiceIPv6, 10, netlink.SCOPE_UNIVERSE, nil, nil)

	serviceIPSets = map[string]*sync.Map{
		antreaNodePortIPSet:    {},
		antreaNodePortIP6Set:   {},
		antreaExternalIPIPSet:  {},
		antreaExternalIPIP6Set: {},
	}
)

func TestSyncRoutes(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockNetlink := netlinktest.NewMockInterface(ctrl)

	nodeRoute1 := &netlink.Route{Dst: ip.MustParseCIDR("192.168.1.0/24"), Gw: net.ParseIP("1.1.1.1")}
	nodeRoute2 := &netlink.Route{Dst: ip.MustParseCIDR("192.168.2.0/24"), Gw: net.ParseIP("1.1.1.2")}
	serviceRoute1 := &netlink.Route{Dst: ip.MustParseCIDR("169.254.0.253/32"), LinkIndex: 10}
	serviceRoute2 := &netlink.Route{Dst: ip.MustParseCIDR("169.254.0.252/32"), Gw: net.ParseIP("169.254.0.253")}
	egressRoute1 := &netlink.Route{Scope: netlink.SCOPE_LINK, Dst: ip.MustParseCIDR("10.10.10.0/24"), LinkIndex: 10, Table: 101}
	egressRoute2 := &netlink.Route{Gw: net.ParseIP("10.10.10.1"), LinkIndex: 10, Table: 101}
	mockNetlink.EXPECT().RouteList(nil, netlink.FAMILY_ALL).Return([]netlink.Route{*nodeRoute1, *serviceRoute1, *egressRoute1}, nil)
	mockNetlink.EXPECT().RouteReplace(nodeRoute2)
	mockNetlink.EXPECT().RouteReplace(serviceRoute2)
	mockNetlink.EXPECT().RouteReplace(egressRoute2)
	mockNetlink.EXPECT().RouteReplace(&netlink.Route{
		LinkIndex: 10,
		Dst:       ip.MustParseCIDR("192.168.0.0/24"),
		Src:       net.ParseIP("192.168.0.1"),
		Scope:     netlink.SCOPE_LINK,
	})
	mockNetlink.EXPECT().RouteReplace(&netlink.Route{
		LinkIndex: 10,
		Dst:       ip.MustParseCIDR("aabb:ccdd::/64"),
		Src:       net.ParseIP("aabb:ccdd::1"),
		Scope:     netlink.SCOPE_LINK,
	})
	mockNetlink.EXPECT().RouteReplace(&netlink.Route{
		LinkIndex: 10,
		Dst:       ip.MustParseCIDR("fe80::/64"),
		Scope:     netlink.SCOPE_LINK,
	})

	c := &Client{
		netlink:       mockNetlink,
		proxyAll:      true,
		nodeRoutes:    sync.Map{},
		serviceRoutes: sync.Map{},
		nodeConfig: &config.NodeConfig{
			GatewayConfig: &config.GatewayConfig{LinkIndex: 10, IPv4: net.ParseIP("192.168.0.1"), IPv6: net.ParseIP("aabb:ccdd::1")},
			PodIPv4CIDR:   ip.MustParseCIDR("192.168.0.0/24"),
			PodIPv6CIDR:   ip.MustParseCIDR("aabb:ccdd::/64"),
		},
	}
	c.nodeRoutes.Store("192.168.1.0/24", []*netlink.Route{nodeRoute1})
	c.nodeRoutes.Store("192.168.2.0/24", []*netlink.Route{nodeRoute2})
	c.serviceRoutes.Store("169.254.0.253/32", serviceRoute1)
	c.serviceRoutes.Store("169.254.0.252/32", serviceRoute2)
	c.egressRoutes.Store(101, []*netlink.Route{egressRoute1, egressRoute2})

	assert.NoError(t, c.syncRoute())
}

func TestSyncNeighbors(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockNetlink := netlinktest.NewMockInterface(ctrl)

	c := &Client{
		netlink:          mockNetlink,
		proxyAll:         true,
		nodeNeighbors:    sync.Map{},
		serviceNeighbors: sync.Map{},
		nodeConfig: &config.NodeConfig{
			GatewayConfig: &config.GatewayConfig{LinkIndex: 10, IPv4: net.ParseIP("192.168.0.1"), IPv6: net.ParseIP("aabb:ccdd::1")},
			PodIPv4CIDR:   ip.MustParseCIDR("192.168.0.0/24"),
			PodIPv6CIDR:   ip.MustParseCIDR("aabb:ccdd::/64"),
		},
	}

	tamperedMAC, _ := net.ParseMAC("de:ad:be:ef:12:34")
	tamperedNodeNeighbor1 := &netlink.Neigh{LinkIndex: 10, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT, IP: net.ParseIP("aabb:ccee::1"), HardwareAddr: tamperedMAC}
	nodeNeighbor1 := &netlink.Neigh{LinkIndex: 10, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT, IP: net.ParseIP("aabb:ccee::1"), HardwareAddr: globalVMAC}
	nodeNeighbor2 := &netlink.Neigh{LinkIndex: 10, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT, IP: net.ParseIP("aabb:ccdd::1"), HardwareAddr: globalVMAC}
	serviceNeighbor1 := &netlink.Neigh{LinkIndex: 10, Family: netlink.FAMILY_V4, State: netlink.NUD_PERMANENT, IP: config.VirtualServiceIPv4, HardwareAddr: globalVMAC}
	serviceNeighbor2 := &netlink.Neigh{LinkIndex: 10, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT, IP: config.VirtualServiceIPv6, HardwareAddr: globalVMAC}
	mockNetlink.EXPECT().NeighListExecute(netlink.Ndmsg{Family: netlink.FAMILY_ALL, Index: 10, State: netlink.NUD_PERMANENT}).Return([]netlink.Neigh{*tamperedNodeNeighbor1, *serviceNeighbor1}, nil)
	mockNetlink.EXPECT().NeighSet(nodeNeighbor1)
	mockNetlink.EXPECT().NeighSet(nodeNeighbor2)
	mockNetlink.EXPECT().NeighSet(serviceNeighbor2)

	c.nodeNeighbors.Store("aabb:ccee::1", nodeNeighbor1)
	c.nodeNeighbors.Store("aabb:ccdd::1", nodeNeighbor2)
	c.serviceNeighbors.Store(config.VirtualServiceIPv4.String(), serviceNeighbor1)
	c.serviceNeighbors.Store(config.VirtualServiceIPv6.String(), serviceNeighbor2)

	assert.NoError(t, c.syncNeighbor())
}

func TestSyncIPRules(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockNetlink := netlinktest.NewMockInterface(ctrl)

	c := &Client{
		netlink:     mockNetlink,
		egressRules: sync.Map{},
	}

	rule1 := &netlink.Rule{Family: netlink.FAMILY_V4, Table: 100, Mark: uint32(0xf), Mask: ptr.To(uint32(0xf))}
	rule2 := &netlink.Rule{Family: netlink.FAMILY_V6, Table: 101, Mark: uint32(0xf), Mask: ptr.To(uint32(0xf))}
	mockNetlink.EXPECT().RuleList(netlink.FAMILY_ALL).Return([]netlink.Rule{*rule1}, nil)
	mockNetlink.EXPECT().RuleAdd(rule2)

	c.egressRules.Store(100, rule1)
	c.egressRules.Store(101, rule2)

	assert.NoError(t, c.syncIPRule())
}

func TestRestoreEgressRoutesAndRules(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockNetlink := netlinktest.NewMockInterface(ctrl)

	// route1 and route2 should be removed
	route1 := &netlink.Route{Scope: netlink.SCOPE_LINK, Dst: ip.MustParseCIDR("10.10.10.0/24"), LinkIndex: 10, Table: 101}
	route2 := &netlink.Route{Gw: net.ParseIP("10.10.10.1"), LinkIndex: 10, Table: 101}
	route3 := &netlink.Route{Dst: ip.MustParseCIDR("192.168.1.0/24"), Gw: net.ParseIP("1.1.1.1")}
	route4 := &netlink.Route{Gw: net.ParseIP("192.168.1.1"), LinkIndex: 8}
	// rule1 should be removed
	rule1 := netlink.NewRule()
	rule1.Table = 101
	rule1.Mark = 1
	rule1.Mask = ptr.To(types.SNATIPMarkMask)
	rule2 := netlink.NewRule()
	rule2.Table = 50
	rule2.Mark = 10
	rule2.Mask = ptr.To(types.SNATIPMarkMask)

	mockNetlink.EXPECT().RouteList(nil, netlink.FAMILY_ALL).Return([]netlink.Route{*route1, *route2, *route3, *route4}, nil)
	mockNetlink.EXPECT().RuleList(netlink.FAMILY_ALL).Return([]netlink.Rule{*rule1, *rule2}, nil)
	mockNetlink.EXPECT().RouteDel(route1)
	mockNetlink.EXPECT().RouteDel(route2)
	mockNetlink.EXPECT().RuleDel(rule1)
	c := &Client{
		netlink:       mockNetlink,
		proxyAll:      true,
		nodeRoutes:    sync.Map{},
		serviceRoutes: sync.Map{},
		nodeConfig: &config.NodeConfig{
			GatewayConfig: &config.GatewayConfig{LinkIndex: 10, IPv4: net.ParseIP("192.168.0.1"), IPv6: net.ParseIP("aabb:ccdd::1")},
			PodIPv4CIDR:   ip.MustParseCIDR("192.168.0.0/24"),
			PodIPv6CIDR:   ip.MustParseCIDR("aabb:ccdd::/64"),
		},
	}
	assert.NoError(t, c.RestoreEgressRoutesAndRules(101, 120))
}

func TestSyncIPSet(t *testing.T) {
	podCIDRStr := "172.16.10.0/24"
	_, podCIDR, _ := net.ParseCIDR(podCIDRStr)
	podCIDRv6Str := "2001:ab03:cd04:55ef::/64"
	_, podCIDRv6, _ := net.ParseCIDR(podCIDRv6Str)
	addEntryErr := fmt.Errorf("add entry failed")
	tests := []struct {
		name                        string
		proxyAll                    bool
		multicastEnabled            bool
		connectUplinkToBridge       bool
		nodeNetworkPolicyEnabled    bool
		networkConfig               *config.NetworkConfig
		nodeConfig                  *config.NodeConfig
		serviceIPSets               map[string][]string
		clusterNodeIPs              map[string]string
		clusterNodeIP6s             map[string]string
		nodeNetworkPolicyIPSetsIPv4 map[string]sets.Set[string]
		nodeNetworkPolicyIPSetsIPv6 map[string]sets.Set[string]
		expectedCalls               func(ipset *ipsettest.MockInterfaceMockRecorder)
		expectedErr                 error
	}{
		{
			name: "networkPolicyOnly",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeNetworkPolicyOnly,
			},
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {},
		},
		{
			name: "noencap",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeNoEncap,
				IPv4Enabled:      true,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: podCIDR,
				PodIPv6CIDR: podCIDRv6,
			},
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(antreaPodIPSet, ipset.HashNet, false)
				mockIPSet.CreateIPSet(antreaPodIP6Set, ipset.HashNet, true)
				mockIPSet.AddEntry(antreaPodIPSet, podCIDRStr)
				mockIPSet.AddEntry(antreaPodIP6Set, podCIDRv6Str)
			},
		},
		{
			name:                     "encap, proxyAll=true, multicastEnabled=true, nodeNetworkPolicy=true",
			proxyAll:                 true,
			multicastEnabled:         true,
			nodeNetworkPolicyEnabled: true,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeEncap,
				IPv4Enabled:      true,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: podCIDR,
				PodIPv6CIDR: podCIDRv6,
			},
			serviceIPSets: map[string][]string{
				antreaNodePortIPSet:    {"192.168.0.2,tcp:10000", "127.0.0.1,tcp:10000"},
				antreaNodePortIP6Set:   {"fe80::e643:4bff:fe44:ee,tcp:10000", "::1,tcp:10000"},
				antreaExternalIPIPSet:  {"192.168.0.200", "192.168.0.201", "192.168.0.150", "192.168.0.151"},
				antreaExternalIPIP6Set: {"2001::192:168:0:200", "2001::192:168:0:201", "2001::192:168:0:150", "2001::192:168:0:151"},
			},
			clusterNodeIPs:              map[string]string{"172.16.3.0/24": "192.168.0.3", "172.16.4.0/24": "192.168.0.4"},
			clusterNodeIP6s:             map[string]string{"2001:ab03:cd04:5503::/64": "fe80::e643:4bff:fe03", "2001:ab03:cd04:5504::/64": "fe80::e643:4bff:fe04"},
			nodeNetworkPolicyIPSetsIPv4: map[string]sets.Set[string]{"ANTREA-POL-RULE1-4": sets.New[string]("1.1.1.1/32", "2.2.2.2/32")},
			nodeNetworkPolicyIPSetsIPv6: map[string]sets.Set[string]{"ANTREA-POL-RULE1-6": sets.New[string]("fec0::1111/128", "fec0::2222/128")},
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(antreaPodIPSet, ipset.HashNet, false)
				mockIPSet.CreateIPSet(antreaPodIP6Set, ipset.HashNet, true)
				mockIPSet.AddEntry(antreaPodIPSet, podCIDRStr)
				mockIPSet.AddEntry(antreaPodIP6Set, podCIDRv6Str)
				mockIPSet.CreateIPSet(antreaNodePortIPSet, ipset.HashIPPort, false)
				mockIPSet.CreateIPSet(antreaNodePortIP6Set, ipset.HashIPPort, true)
				mockIPSet.AddEntry(antreaNodePortIPSet, "192.168.0.2,tcp:10000")
				mockIPSet.AddEntry(antreaNodePortIPSet, "127.0.0.1,tcp:10000")
				mockIPSet.AddEntry(antreaNodePortIP6Set, "fe80::e643:4bff:fe44:ee,tcp:10000")
				mockIPSet.AddEntry(antreaNodePortIP6Set, "::1,tcp:10000")
				mockIPSet.CreateIPSet(antreaExternalIPIPSet, ipset.HashIP, false)
				mockIPSet.CreateIPSet(antreaExternalIPIP6Set, ipset.HashIP, true)
				mockIPSet.AddEntry(antreaExternalIPIPSet, "192.168.0.150")
				mockIPSet.AddEntry(antreaExternalIPIPSet, "192.168.0.151")
				mockIPSet.AddEntry(antreaExternalIPIP6Set, "2001::192:168:0:150")
				mockIPSet.AddEntry(antreaExternalIPIP6Set, "2001::192:168:0:151")
				mockIPSet.AddEntry(antreaExternalIPIPSet, "192.168.0.200")
				mockIPSet.AddEntry(antreaExternalIPIPSet, "192.168.0.201")
				mockIPSet.AddEntry(antreaExternalIPIP6Set, "2001::192:168:0:200")
				mockIPSet.AddEntry(antreaExternalIPIP6Set, "2001::192:168:0:201")
				mockIPSet.CreateIPSet(clusterNodeIPSet, ipset.HashIP, false)
				mockIPSet.CreateIPSet(clusterNodeIP6Set, ipset.HashIP, true)
				mockIPSet.AddEntry(clusterNodeIPSet, "192.168.0.3")
				mockIPSet.AddEntry(clusterNodeIPSet, "192.168.0.4")
				mockIPSet.AddEntry(clusterNodeIP6Set, "fe80::e643:4bff:fe03")
				mockIPSet.AddEntry(clusterNodeIP6Set, "fe80::e643:4bff:fe04")
				mockIPSet.CreateIPSet("ANTREA-POL-RULE1-4", ipset.HashNet, false)
				mockIPSet.CreateIPSet("ANTREA-POL-RULE1-6", ipset.HashNet, true)
				mockIPSet.AddEntry("ANTREA-POL-RULE1-4", "1.1.1.1/32")
				mockIPSet.AddEntry("ANTREA-POL-RULE1-4", "2.2.2.2/32")
				mockIPSet.AddEntry("ANTREA-POL-RULE1-6", "fec0::1111/128")
				mockIPSet.AddEntry("ANTREA-POL-RULE1-6", "fec0::2222/128")
			},
		},
		{
			name:                  "noencap, connectUplinkToBridge=true",
			connectUplinkToBridge: true,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeNoEncap,
				IPv4Enabled:      true,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: podCIDR,
				PodIPv6CIDR: podCIDRv6,
			},
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(antreaPodIPSet, ipset.HashNet, false)
				mockIPSet.CreateIPSet(antreaPodIP6Set, ipset.HashNet, true)
				mockIPSet.AddEntry(antreaPodIPSet, podCIDRStr)
				mockIPSet.AddEntry(antreaPodIP6Set, podCIDRv6Str)
				mockIPSet.CreateIPSet(localAntreaFlexibleIPAMPodIPSet, ipset.HashIP, false)
				mockIPSet.CreateIPSet(localAntreaFlexibleIPAMPodIP6Set, ipset.HashIP, true)
			},
		},
		{
			name:                     "nodeNetworkPolicy AddEntry error",
			nodeNetworkPolicyEnabled: true,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeNetworkPolicyOnly,
			},
			nodeNetworkPolicyIPSetsIPv4: map[string]sets.Set[string]{
				"ANTREA-POL-RULE1-4": sets.New[string]("1.1.1.1/32"),
			},
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet("ANTREA-POL-RULE1-4", ipset.HashNet, false)
				mockIPSet.AddEntry("ANTREA-POL-RULE1-4", "1.1.1.1/32").Return(addEntryErr)
			},
			expectedErr: addEntryErr,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			ipset := ipsettest.NewMockInterface(ctrl)
			c := &Client{ipset: ipset,
				networkConfig:            tt.networkConfig,
				nodeConfig:               tt.nodeConfig,
				proxyAll:                 tt.proxyAll,
				multicastEnabled:         tt.multicastEnabled,
				connectUplinkToBridge:    tt.connectUplinkToBridge,
				nodeNetworkPolicyEnabled: tt.nodeNetworkPolicyEnabled,
				clusterNodeIPs:           sync.Map{},
				clusterNodeIP6s:          sync.Map{},
				serviceIPSets:            make(map[string]*sync.Map),
			}
			for ipsetName, ipsetEntries := range tt.serviceIPSets {
				c.serviceIPSets[ipsetName] = &sync.Map{}
				for _, entry := range ipsetEntries {
					c.serviceIPSets[ipsetName].Store(entry, struct{}{})
				}
			}
			for cidr, nodeIP := range tt.clusterNodeIPs {
				c.clusterNodeIPs.Store(cidr, nodeIP)
			}
			for cidr, nodeIP := range tt.clusterNodeIP6s {
				c.clusterNodeIP6s.Store(cidr, nodeIP)
			}
			for set, ips := range tt.nodeNetworkPolicyIPSetsIPv4 {
				c.nodeNetworkPolicyIPSetsIPv4.Store(set, ips)
			}
			for set, ips := range tt.nodeNetworkPolicyIPSetsIPv6 {
				c.nodeNetworkPolicyIPSetsIPv6.Store(set, ips)
			}
			tt.expectedCalls(ipset.EXPECT())
			err := c.syncIPSet()
			if tt.expectedErr != nil {
				assert.ErrorIs(t, err, tt.expectedErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestNewClientCopiesHostNetworkPorts(t *testing.T) {
	hostNetworkPortRules := NewHostNetworkPortRules().Allow(10350, FeatureAgentAPIServer)
	c, err := NewClient(&config.NetworkConfig{}, false, false, false, false, false, false, false, false, false,
		false, nil, nil, hostNetworkPortRules)
	require.NoError(t, err)

	// Registering a port after the Client was created must not change its ports: they are only read when
	// Initialize installs the rules, so the change would silently apply until then and silently do
	// nothing afterwards.
	hostNetworkPortRules.Allow(10351, FeatureAgentClusterMembership)
	assert.Equal(t, map[feature]int32{featureAgentAPIServer: 10350}, c.hostNetworkPortRules)
	assert.Equal(t, int32(apis.AntreaControllerAPIPort), c.controllerAPIServerPortForHealthCheck.Load())
}

func TestCleanupOrphanNodeNetworkPolicyChains(t *testing.T) {
	const orphanChain = "ANTREA-POL-RULE-ORPHAN"

	// A run is one call to cleanupOrphanNodeNetworkPolicyChains.
	type run struct {
		cachedChain     string
		deleteError     error
		expectedDeletes []string
	}
	tests := []struct {
		name                     string
		nodeNetworkPolicyEnabled bool
		chainsInDatapath         []string
		runs                     []run
	}{
		{
			name:                     "delete a chain which is not in the cache",
			nodeNetworkPolicyEnabled: true,
			// The first chain is cached by initNodeNetworkPolicy, the last one is not Antrea's.
			chainsInDatapath: []string{config.NodeNetworkPolicyIngressRulesChain, orphanChain, "KUBE-SERVICES"},
			runs: []run{
				{expectedDeletes: []string{orphanChain}},
			},
		},
		{
			name:                     "keep a cached chain",
			nodeNetworkPolicyEnabled: true,
			chainsInDatapath:         []string{orphanChain},
			runs: []run{
				{cachedChain: orphanChain},
			},
		},
		{
			name:                     "retry a chain whose deletion failed",
			nodeNetworkPolicyEnabled: true,
			chainsInDatapath:         []string{orphanChain},
			runs: []run{
				{deleteError: fmt.Errorf("chain is not empty"), expectedDeletes: []string{orphanChain}},
				{expectedDeletes: []string{orphanChain}},
			},
		},
		{
			// The caches are empty when the feature is disabled, so every chain is an orphan.
			name:                     "delete the chains a previous run left behind when the feature is disabled",
			nodeNetworkPolicyEnabled: false,
			chainsInDatapath:         []string{config.NodeNetworkPolicyIngressRulesChain, orphanChain, "KUBE-SERVICES"},
			runs: []run{
				{expectedDeletes: []string{config.NodeNetworkPolicyIngressRulesChain, orphanChain}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPTables := iptablestest.NewMockInterface(ctrl)
			c := &Client{
				networkConfig:            &config.NetworkConfig{IPv4Enabled: true},
				nodeNetworkPolicyEnabled: tt.nodeNetworkPolicyEnabled,
				iptablesCache:            newIPTablesCache(),
				iptables:                 mockIPTables,
			}
			cache := c.iptablesCache.ipv4[featureNodeNetworkPolicy]
			if tt.nodeNetworkPolicyEnabled {
				// initNodeNetworkPolicy seeds the core chains, and only runs when the feature is on.
				cache.Store(config.NodeNetworkPolicyIngressRulesChain, []string{})
			}

			for i, r := range tt.runs {
				if r.cachedChain != "" {
					cache.Store(r.cachedChain, []string{})
				}
				mockIPTables.EXPECT().ListChains(iptables.ProtocolIPv4, iptables.FilterTable).Return(
					map[iptables.Protocol][]string{iptables.ProtocolIPv4: tt.chainsInDatapath}, nil)
				if len(r.expectedDeletes) > 0 {
					iptablesData := "*filter\n"
					for _, chain := range r.expectedDeletes {
						iptablesData += "-F " + chain + "\n"
					}
					for _, chain := range r.expectedDeletes {
						iptablesData += "-X " + chain + "\n"
					}
					iptablesData += "COMMIT\n"
					mockIPTables.EXPECT().Restore(iptablesData, false, false).Return(r.deleteError)
				}

				c.iptablesMutex.Lock()
				c.cleanupOrphanNodeNetworkPolicyChains()
				c.iptablesMutex.Unlock()
				assert.Truef(t, ctrl.Satisfied(), "Unexpected calls in run %d", i)
			}
		})
	}
}

func TestSyncIPTables(t *testing.T) {
	mockIPTablesListRulesOfChains := func(mockIPTables *iptablestest.MockInterfaceMockRecorder,
		protocol iptables.Protocol,
		allChains map[string][]string) {
		for table, chains := range allChains {
			for _, chain := range chains {
				mockIPTables.ListRules(protocol, table, chain).Return(nil, nil)
			}
		}
	}
	tests := []struct {
		name                      string
		isCloudEKS                bool
		proxyAll                  bool
		multicastEnabled          bool
		connectUplinkToBridge     bool
		nodeNetworkPolicyEnabled  bool
		nodeLatencyMonitorEnabled bool
		networkConfig             *config.NetworkConfig
		nodeConfig                *config.NodeConfig
		nodeSNATRandomFully       bool
		markToSNATIP              map[uint32]string
		wireguardPort             int32
		proxyHealthCheckPort      int32
		expectedCalls             func(iptables *iptablestest.MockInterfaceMockRecorder)
	}{
		{
			name:                      "encap,wireguard,egress=true,multicastEnabled=true,proxyAll=true,nodeNetworkPolicy=true,nodeLatencyMonitor=true,nodeSNATRandomFully=true,proxyHealthCheck",
			proxyAll:                  true,
			multicastEnabled:          true,
			nodeNetworkPolicyEnabled:  true,
			nodeLatencyMonitorEnabled: true,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:      config.TrafficEncapModeEncap,
				TrafficEncryptionMode: config.TrafficEncryptionModeWireGuard,
				TunnelType:            ovsconfig.GeneveTunnel,
				IPv4Enabled:           true,
				IPv6Enabled:           true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("172.16.10.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("2001:ab03:cd04:55ef::/64"),
				GatewayConfig: &config.GatewayConfig{
					Name: "antrea-gw0",
				},
			},
			nodeSNATRandomFully: true,
			markToSNATIP: map[uint32]string{
				1: "1.1.1.1",
				2: "fe80::e643:4bff:fe02",
			},
			wireguardPort:        51820,
			proxyHealthCheckPort: 10256,
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaForwardChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.ForwardChain, []string{"-j", antreaForwardChain, "-m", "comment", "--comment", "Antrea: jump to Antrea forwarding rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.NATTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.ListRules(iptables.ProtocolDual, iptables.NATTable, iptables.PreRoutingChain).Return(
					map[iptables.Protocol][]string{
						iptables.ProtocolIPv4: {
							"-A " + iptables.PreRoutingChain + " -j " + kubeProxyServiceChain,
							"-A " + iptables.PreRoutingChain + " -j " + antreaPreRoutingChain,
						},
						iptables.ProtocolIPv6: {
							"-A " + iptables.PreRoutingChain + " -j " + antreaPreRoutingChain,
							"-A " + iptables.PreRoutingChain + " -j " + kubeProxyServiceChain,
						},
					}, nil)
				mockIPTables.DeleteRule(iptables.ProtocolIPv4, iptables.NATTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.ListRules(iptables.ProtocolDual, iptables.NATTable, iptables.OutputChain).Return(
					map[iptables.Protocol][]string{
						iptables.ProtocolIPv4: {
							"-A " + iptables.OutputChain + " -j " + antreaOutputChain,
							"-A " + iptables.OutputChain + " -j " + kubeProxyServiceChain,
						},
						iptables.ProtocolIPv6: {
							"-A " + iptables.OutputChain + " -j " + kubeProxyServiceChain,
							"-A " + iptables.OutputChain + " -j " + antreaOutputChain,
						},
					}, nil)
				mockIPTables.DeleteRule(iptables.ProtocolIPv6, iptables.NATTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPreRoutingChain)
				mockIPTables.InsertRule(iptables.ProtocolDual, iptables.NATTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaOutputChain)
				mockIPTables.InsertRule(iptables.ProtocolDual, iptables.NATTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaInputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.InputChain, []string{"-j", antreaInputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea input rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --src-type LOCAL -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: drop Pod multicast traffic forwarded via underlay network" -m set --match-set CLUSTER-NODE-IP src -d 224.0.0.0/4 -j DROP
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP dst -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track reply packets sourced from external IPs" -m set --match-set ANTREA-EXTERNAL-IP src -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP dst -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 172.16.10.0/24 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POL-EGRESS-RULES - [0:0]
:ANTREA-POL-INGRESS-RULES - [0:0]
:ANTREA-POL-PRE-EGRESS-RULES - [0:0]
:ANTREA-POL-PRE-INGRESS-RULES - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow WireGuard input packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmp --icmp-type 8 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmp --icmp-type 0 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow proxy health check input packets" -p tcp --dport 10256 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: jump to static ingress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-INGRESS-RULES
-A ANTREA-INPUT -m comment --comment "Antrea: jump to ingress NodeNetworkPolicy rules" -j ANTREA-POL-INGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow WireGuard output packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmp --icmp-type 8 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmp --icmp-type 0 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow proxy health check reply packets" -p tcp --sport 10256 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to static egress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-EGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to egress NodeNetworkPolicy rules" -j ANTREA-POL-EGRESS-RULES
-A ANTREA-POL-INGRESS-RULES -j ACCEPT -m comment --comment "mock rule"
-A ANTREA-POL-PRE-EGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow egress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-EGRESS-RULES -o lo -m comment --comment "Antrea: allow egress packets to loopback" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow ingress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -i lo -m comment --comment "Antrea: allow ingress packets from loopback" -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-PREROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: DNAT external to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP dst,dst -j DNAT --to-destination 169.254.0.252
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -m comment --comment "Antrea: DNAT local to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP dst,dst -j DNAT --to-destination 169.254.0.252
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000001/0x000000ff -j SNAT --to 1.1.1.1
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 172.16.10.0/24 -m set ! --match-set ANTREA-POD-IP dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade OVS virtual source IP" -s 169.254.0.253 -j MASQUERADE
COMMIT
`, false, false)
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --src-type LOCAL -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP6 dst -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track reply packets sourced from external IPs" -m set --match-set ANTREA-EXTERNAL-IP6 src -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP6 dst -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 2001:ab03:cd04:55ef::/64 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POL-EGRESS-RULES - [0:0]
:ANTREA-POL-INGRESS-RULES - [0:0]
:ANTREA-POL-PRE-EGRESS-RULES - [0:0]
:ANTREA-POL-PRE-INGRESS-RULES - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow WireGuard input packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmpv6 --icmpv6-type 128 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmpv6 --icmpv6-type 129 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow proxy health check input packets" -p tcp --dport 10256 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: jump to static ingress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-INGRESS-RULES
-A ANTREA-INPUT -m comment --comment "Antrea: jump to ingress NodeNetworkPolicy rules" -j ANTREA-POL-INGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow WireGuard output packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmpv6 --icmpv6-type 128 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmpv6 --icmpv6-type 129 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow proxy health check reply packets" -p tcp --sport 10256 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to static egress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-EGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to egress NodeNetworkPolicy rules" -j ANTREA-POL-EGRESS-RULES
-A ANTREA-POL-INGRESS-RULES -j ACCEPT -m comment --comment "mock rule"
-A ANTREA-POL-PRE-EGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow egress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-EGRESS-RULES -o lo -m comment --comment "Antrea: allow egress packets to loopback" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow ingress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -i lo -m comment --comment "Antrea: allow ingress packets from loopback" -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-PREROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: DNAT external to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP6 dst,dst -j DNAT --to-destination fc01::aabb:ccdd:eefe
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -m comment --comment "Antrea: DNAT local to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP6 dst,dst -j DNAT --to-destination fc01::aabb:ccdd:eefe
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000002/0x000000ff -j SNAT --to fe80::e643:4bff:fe02
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 2001:ab03:cd04:55ef::/64 -m set ! --match-set ANTREA-POD-IP6 dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade OVS virtual source IP" -s fc01::aabb:ccdd:eeff -j MASQUERADE
COMMIT
`, false, true)
				mockIPTablesListRulesOfChains(mockIPTables,
					iptables.ProtocolDual,
					map[string][]string{
						iptables.RawTable:    {iptables.PreRoutingChain, iptables.OutputChain},
						iptables.MangleTable: {iptables.InputChain, iptables.ForwardChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.NATTable:    {iptables.PreRoutingChain, iptables.InputChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.FilterTable: {iptables.InputChain, iptables.ForwardChain, iptables.OutputChain},
					})
				mockIPTables.ListRules(iptables.ProtocolDual, iptables.MangleTable, iptables.PreRoutingChain).Return(map[iptables.Protocol][]string{
					iptables.ProtocolIPv4: {
						`-A PREROUTING -m comment --comment "Antrea: jump to Antrea mangle rules" -j ANTREA-MANGLE`,
					},
					iptables.ProtocolIPv6: {
						`-A PREROUTING -m comment --comment "Antrea: jump to Antrea mangle rules" -j ANTREA-MANGLE`,
					},
				}, nil)
				mockIPTables.DeleteRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PreRoutingChain, []string{"-j", "ANTREA-MANGLE", "-m", "comment", "--comment", "Antrea: jump to Antrea mangle rules"})
				mockIPTables.DeleteChain(iptables.ProtocolDual, iptables.MangleTable, "ANTREA-MANGLE")
			},
		},
		{
			name:                     "encap,wireguard,egress=true,multicastEnabled=false,proxyAll=false,nodeNetworkPolicy=false,nodeSNATRandomFully=true",
			proxyAll:                 false,
			multicastEnabled:         false,
			nodeNetworkPolicyEnabled: false,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:      config.TrafficEncapModeEncap,
				TrafficEncryptionMode: config.TrafficEncryptionModeWireGuard,
				TunnelType:            ovsconfig.VXLANTunnel,
				IPv4Enabled:           true,
				IPv6Enabled:           true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("172.16.10.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("2001:ab03:cd04:55ef::/64"),
				GatewayConfig: &config.GatewayConfig{
					Name: "antrea-gw0",
				},
			},
			nodeSNATRandomFully: true,
			markToSNATIP: map[uint32]string{
				1: "1.1.1.1",
				2: "fe80::e643:4bff:fe02",
			},
			wireguardPort: 51820,
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaForwardChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.ForwardChain, []string{"-j", antreaForwardChain, "-m", "comment", "--comment", "Antrea: jump to Antrea forwarding rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.NATTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaInputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.InputChain, []string{"-j", antreaInputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea input rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 4789 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 4789 -m addrtype --src-type LOCAL -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 172.16.10.0/24 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 4789 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow WireGuard input packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 4789 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow WireGuard output packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000001/0x000000ff -j SNAT --to 1.1.1.1
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 172.16.10.0/24 -m set ! --match-set ANTREA-POD-IP dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
COMMIT
`, false, false)
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 4789 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 4789 -m addrtype --src-type LOCAL -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 2001:ab03:cd04:55ef::/64 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 4789 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow WireGuard input packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 4789 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow WireGuard output packets" -p udp --dport 51820 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000002/0x000000ff -j SNAT --to fe80::e643:4bff:fe02
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 2001:ab03:cd04:55ef::/64 -m set ! --match-set ANTREA-POD-IP6 dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
COMMIT
`, false, true)
				mockIPTablesListRulesOfChains(mockIPTables,
					iptables.ProtocolDual,
					map[string][]string{
						iptables.RawTable:    {iptables.PreRoutingChain, iptables.OutputChain},
						iptables.MangleTable: {iptables.PreRoutingChain, iptables.InputChain, iptables.ForwardChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.NATTable:    {iptables.PreRoutingChain, iptables.InputChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.FilterTable: {iptables.InputChain, iptables.ForwardChain, iptables.OutputChain},
					})
			},
		},
		{
			name:                      "hybrid,egress=true,multicastEnabled=true,proxyAll=true,nodeNetworkPolicy=true,nodeLatencyMonitor=true,nodeSNATRandomFully=true",
			proxyAll:                  true,
			multicastEnabled:          true,
			nodeNetworkPolicyEnabled:  true,
			nodeLatencyMonitorEnabled: true,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeHybrid,
				TunnelType:       ovsconfig.GeneveTunnel,
				TunnelPort:       6082,
				IPv4Enabled:      true,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("172.16.10.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("2001:ab03:cd04:55ef::/64"),
				GatewayConfig: &config.GatewayConfig{
					Name: "antrea-gw0",
				},
			},
			nodeSNATRandomFully: true,
			markToSNATIP: map[uint32]string{
				1: "1.1.1.1",
				2: "fe80::e643:4bff:fe02",
			},
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaForwardChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.ForwardChain, []string{"-j", antreaForwardChain, "-m", "comment", "--comment", "Antrea: jump to Antrea forwarding rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.NATTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.ListRules(iptables.ProtocolDual, iptables.NATTable, iptables.PreRoutingChain).Return(
					map[iptables.Protocol][]string{
						iptables.ProtocolIPv4: {
							"-A " + iptables.PreRoutingChain + " -j " + kubeProxyServiceChain,
							"-A " + iptables.PreRoutingChain + " -j " + antreaPreRoutingChain,
						},
						iptables.ProtocolIPv6: {
							"-A " + iptables.PreRoutingChain + " -j " + antreaPreRoutingChain,
							"-A " + iptables.PreRoutingChain + " -j " + kubeProxyServiceChain,
						},
					}, nil)
				mockIPTables.DeleteRule(iptables.ProtocolIPv4, iptables.NATTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.ListRules(iptables.ProtocolDual, iptables.NATTable, iptables.OutputChain).Return(
					map[iptables.Protocol][]string{
						iptables.ProtocolIPv4: {
							"-A " + iptables.OutputChain + " -j " + antreaOutputChain,
							"-A " + iptables.OutputChain + " -j " + kubeProxyServiceChain,
						},
						iptables.ProtocolIPv6: {
							"-A " + iptables.OutputChain + " -j " + kubeProxyServiceChain,
							"-A " + iptables.OutputChain + " -j " + antreaOutputChain,
						},
					}, nil)
				mockIPTables.DeleteRule(iptables.ProtocolIPv6, iptables.NATTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPreRoutingChain)
				mockIPTables.InsertRule(iptables.ProtocolDual, iptables.NATTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaOutputChain)
				mockIPTables.InsertRule(iptables.ProtocolDual, iptables.NATTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaInputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.InputChain, []string{"-j", antreaInputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea input rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 6082 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 6082 -m addrtype --src-type LOCAL -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: drop Pod multicast traffic forwarded via underlay network" -m set --match-set CLUSTER-NODE-IP src -d 224.0.0.0/4 -j DROP
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP dst -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track reply packets sourced from external IPs" -m set --match-set ANTREA-EXTERNAL-IP src -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP dst -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 172.16.10.0/24 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POL-EGRESS-RULES - [0:0]
:ANTREA-POL-INGRESS-RULES - [0:0]
:ANTREA-POL-PRE-EGRESS-RULES - [0:0]
:ANTREA-POL-PRE-INGRESS-RULES - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6082 -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmp --icmp-type 8 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmp --icmp-type 0 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: jump to static ingress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-INGRESS-RULES
-A ANTREA-INPUT -m comment --comment "Antrea: jump to ingress NodeNetworkPolicy rules" -j ANTREA-POL-INGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6082 -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmp --icmp-type 8 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmp --icmp-type 0 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to static egress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-EGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to egress NodeNetworkPolicy rules" -j ANTREA-POL-EGRESS-RULES
-A ANTREA-POL-INGRESS-RULES -j ACCEPT -m comment --comment "mock rule"
-A ANTREA-POL-PRE-EGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow egress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-EGRESS-RULES -o lo -m comment --comment "Antrea: allow egress packets to loopback" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow ingress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -i lo -m comment --comment "Antrea: allow ingress packets from loopback" -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-PREROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: DNAT external to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP dst,dst -j DNAT --to-destination 169.254.0.252
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -m comment --comment "Antrea: DNAT local to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP dst,dst -j DNAT --to-destination 169.254.0.252
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: skip masquerade for multicast traffic" -s 172.16.10.0/24 -d 224.0.0.0/4 -j RETURN
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000001/0x000000ff -j SNAT --to 1.1.1.1
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 172.16.10.0/24 -m set ! --match-set ANTREA-POD-IP dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade OVS virtual source IP" -s 169.254.0.253 -j MASQUERADE
COMMIT
`, false, false)
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 6082 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 6082 -m addrtype --src-type LOCAL -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP6 dst -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track reply packets sourced from external IPs" -m set --match-set ANTREA-EXTERNAL-IP6 src -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track request packets destined to external IPs" -m set --match-set ANTREA-EXTERNAL-IP6 dst -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 2001:ab03:cd04:55ef::/64 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POL-EGRESS-RULES - [0:0]
:ANTREA-POL-INGRESS-RULES - [0:0]
:ANTREA-POL-PRE-EGRESS-RULES - [0:0]
:ANTREA-POL-PRE-INGRESS-RULES - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6082 -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmpv6 --icmpv6-type 128 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -i antrea-gw0 -p icmpv6 --icmpv6-type 129 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: jump to static ingress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-INGRESS-RULES
-A ANTREA-INPUT -m comment --comment "Antrea: jump to ingress NodeNetworkPolicy rules" -j ANTREA-POL-INGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6082 -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmpv6 --icmpv6-type 128 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -o antrea-gw0 -p icmpv6 --icmpv6-type 129 -m comment --comment "Antrea: allow ICMP probes from NodeLatencyMonitor" -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to static egress NodeNetworkPolicy rules" -j ANTREA-POL-PRE-EGRESS-RULES
-A ANTREA-OUTPUT -m comment --comment "Antrea: jump to egress NodeNetworkPolicy rules" -j ANTREA-POL-EGRESS-RULES
-A ANTREA-POL-INGRESS-RULES -j ACCEPT -m comment --comment "mock rule"
-A ANTREA-POL-PRE-EGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow egress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-EGRESS-RULES -o lo -m comment --comment "Antrea: allow egress packets to loopback" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "Antrea: allow ingress established or related packets" -j ACCEPT
-A ANTREA-POL-PRE-INGRESS-RULES -i lo -m comment --comment "Antrea: allow ingress packets from loopback" -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-PREROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: DNAT external to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP6 dst,dst -j DNAT --to-destination fc01::aabb:ccdd:eefe
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -m comment --comment "Antrea: DNAT local to NodePort packets" -m set --match-set ANTREA-NODEPORT-IP6 dst,dst -j DNAT --to-destination fc01::aabb:ccdd:eefe
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000002/0x000000ff -j SNAT --to fe80::e643:4bff:fe02
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 2001:ab03:cd04:55ef::/64 -m set ! --match-set ANTREA-POD-IP6 dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade OVS virtual source IP" -s fc01::aabb:ccdd:eeff -j MASQUERADE
COMMIT
`, false, true)
				mockIPTablesListRulesOfChains(mockIPTables,
					iptables.ProtocolDual,
					map[string][]string{
						iptables.RawTable:    {iptables.PreRoutingChain, iptables.OutputChain},
						iptables.MangleTable: {iptables.PreRoutingChain, iptables.InputChain, iptables.ForwardChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.NATTable:    {iptables.PreRoutingChain, iptables.InputChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.FilterTable: {iptables.InputChain, iptables.ForwardChain, iptables.OutputChain},
					})
			},
		},
		{
			name:                     "hybrid,egress=true,multicastEnabled=false,proxyAll=false,nodeNetworkPolicy=false,nodeSNATRandomFully=true",
			proxyAll:                 false,
			multicastEnabled:         false,
			nodeNetworkPolicyEnabled: false,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeHybrid,
				TunnelType:       ovsconfig.VXLANTunnel,
				TunnelPort:       4790,
				IPv4Enabled:      true,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("172.16.10.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("2001:ab03:cd04:55ef::/64"),
				GatewayConfig: &config.GatewayConfig{
					Name: "antrea-gw0",
				},
			},
			nodeSNATRandomFully: true,
			markToSNATIP: map[uint32]string{
				1: "1.1.1.1",
				2: "fe80::e643:4bff:fe02",
			},
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaForwardChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.ForwardChain, []string{"-j", antreaForwardChain, "-m", "comment", "--comment", "Antrea: jump to Antrea forwarding rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.NATTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaInputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.InputChain, []string{"-j", antreaInputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea input rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 4790 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 4790 -m addrtype --src-type LOCAL -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 172.16.10.0/24 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 4790 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 4790 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000001/0x000000ff -j SNAT --to 1.1.1.1
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 172.16.10.0/24 -m set ! --match-set ANTREA-POD-IP dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
COMMIT
`, false, false)
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 4790 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 4790 -m addrtype --src-type LOCAL -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 2001:ab03:cd04:55ef::/64 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 4790 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 4790 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: SNAT Pod to external packets" ! -o antrea-gw0 -m mark --mark 0x00000002/0x000000ff -j SNAT --to fe80::e643:4bff:fe02
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 2001:ab03:cd04:55ef::/64 -m set ! --match-set ANTREA-POD-IP6 dst ! -o antrea-gw0 -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
COMMIT
`, false, true)
				mockIPTablesListRulesOfChains(mockIPTables,
					iptables.ProtocolDual,
					map[string][]string{
						iptables.RawTable:    {iptables.PreRoutingChain, iptables.OutputChain},
						iptables.MangleTable: {iptables.PreRoutingChain, iptables.InputChain, iptables.ForwardChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.NATTable:    {iptables.PreRoutingChain, iptables.InputChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.FilterTable: {iptables.InputChain, iptables.ForwardChain, iptables.OutputChain},
					})
			},
		},
		{
			name:       "encap,eks",
			isCloudEKS: true,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeEncap,
				TunnelType:       ovsconfig.GeneveTunnel,
				IPv4Enabled:      true,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("172.16.10.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("2001:ab03:cd04:55ef::/64"),
				GatewayConfig: &config.GatewayConfig{
					Name: "antrea-gw0",
				},
			},
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.RawTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.RawTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaForwardChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.ForwardChain, []string{"-j", antreaForwardChain, "-m", "comment", "--comment", "Antrea: jump to Antrea forwarding rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.NATTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.MangleTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.MangleTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.NATTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.NATTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaInputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.InputChain, []string{"-j", antreaInputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea input rules"})
				mockIPTables.EnsureChain(iptables.ProtocolDual, iptables.FilterTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolDual, iptables.FilterTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --src-type LOCAL -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: AWS, primary ENI" -i antrea-gw0 -j CONNMARK --restore-mark --nfmask 0x80 --ctmask 0x80
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-PREROUTING - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 172.16.10.0/24 -m set ! --match-set ANTREA-POD-IP dst ! -o antrea-gw0 -j MASQUERADE
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
-A ANTREA-PREROUTING -i antrea-gw0 -m comment --comment "Antrea: AWS, outbound connections" -j AWS-CONNMARK-CHAIN-0
-A ANTREA-PREROUTING -m comment --comment "Antrea: AWS, CONNMARK (first packet)" -j CONNMARK --restore-mark --nfmask 0x80 --ctmask 0x80
COMMIT
`, false, false)
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
-A ANTREA-PREROUTING -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --dst-type LOCAL -j NOTRACK
-A ANTREA-OUTPUT -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp -p udp --dport 6081 -m addrtype --src-type LOCAL -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6081 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s ::1/128 -d ::1/128 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s ::1/128 -d ::1/128 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-PREROUTING - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 2001:ab03:cd04:55ef::/64 -m set ! --match-set ANTREA-POD-IP6 dst ! -o antrea-gw0 -j MASQUERADE
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
COMMIT
`, false, true)
				mockIPTablesListRulesOfChains(mockIPTables,
					iptables.ProtocolDual,
					map[string][]string{
						iptables.RawTable:    {iptables.PreRoutingChain, iptables.OutputChain},
						iptables.MangleTable: {iptables.PreRoutingChain, iptables.InputChain, iptables.ForwardChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.NATTable:    {iptables.PreRoutingChain, iptables.InputChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.FilterTable: {iptables.ForwardChain},
					})
				mockIPTables.ListRules(iptables.ProtocolDual, iptables.FilterTable, iptables.InputChain).Return(map[iptables.Protocol][]string{
					iptables.ProtocolIPv4: {
						fmt.Sprintf(`-A INPUT -m comment --comment "Antrea: jump to Antrea input rules" -j %s`, antreaInputChain),
					},
					iptables.ProtocolIPv6: {
						fmt.Sprintf(`-A INPUT -m comment --comment "Antrea: jump to Antrea input rules" -j %s`, antreaInputChain),
					},
				}, nil)
				mockIPTables.ListRules(iptables.ProtocolDual, iptables.FilterTable, iptables.OutputChain).Return(map[iptables.Protocol][]string{
					iptables.ProtocolIPv4: {
						fmt.Sprintf(`-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j %s`, antreaOutputChain),
					},
					iptables.ProtocolIPv6: {
						fmt.Sprintf(`-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j %s`, antreaOutputChain),
					},
				}, nil)
			},
		},
		{
			name:                  "noencap,connectUplinkToBridge=true",
			connectUplinkToBridge: true,
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeNoEncap,
				IPv4Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("172.16.10.0/24"),
				GatewayConfig: &config.GatewayConfig{
					Name: "antrea-gw0",
				},
			},
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.RawTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.RawTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.RawTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.RawTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.FilterTable, antreaForwardChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.FilterTable, iptables.ForwardChain, []string{"-j", antreaForwardChain, "-m", "comment", "--comment", "Antrea: jump to Antrea forwarding rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.NATTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.NATTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.MangleTable, antreaPreRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.MangleTable, iptables.PreRoutingChain, []string{"-j", antreaPreRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea prerouting rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.MangleTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.MangleTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.FilterTable, antreaInputChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.FilterTable, iptables.InputChain, []string{"-j", antreaInputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea input rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.FilterTable, antreaOutputChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.FilterTable, iptables.OutputChain, []string{"-j", antreaOutputChain, "-m", "comment", "--comment", "Antrea: jump to Antrea output rules"})
				mockIPTables.EnsureChain(iptables.ProtocolIPv4, iptables.MangleTable, antreaPostRoutingChain)
				mockIPTables.AppendRule(iptables.ProtocolIPv4, iptables.MangleTable, iptables.PostRoutingChain, []string{"-j", antreaPostRoutingChain, "-m", "comment", "--comment", "Antrea: jump to Antrea postrouting rules"})
				mockIPTables.Restore(`*raw
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
COMMIT
*mangle
:ANTREA-PREROUTING - [0:0]
:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -i antrea-gw0 ! -s 172.16.10.0/24 -m conntrack --ctstate NEW -m mark ! --mark 0x00000000/0x000000ff -j CONNMARK --set-mark 0x40000000/0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o antrea-gw0 -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -o  -j MARK --or-mark 0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
COMMIT
*filter
:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local Pods" -i antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local Pods" -o antrea-gw0 -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets from local AntreaFlexibleIPAM Pods" -m set --match-set LOCAL-FLEXIBLE-IPAM-POD-IP src -j ACCEPT
-A ANTREA-FORWARD -m comment --comment "Antrea: accept packets to local AntreaFlexibleIPAM Pods" -m set --match-set LOCAL-FLEXIBLE-IPAM-POD-IP dst -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent APIServer input packets" -p tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent APIServer reply packets" -p tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -p tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -p tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -p udp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check request input packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-INPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -i lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply input packets" -m multiport --sports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check request output packets" -m multiport --dports 10350 -j ACCEPT
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: allow localhost API health check reply output packets" -m multiport --sports 10350 -j ACCEPT
COMMIT
*nat
:ANTREA-POSTROUTING - [0:0]
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade Pod to external packets" -s 172.16.10.0/24 -m set ! --match-set ANTREA-POD-IP dst ! -o antrea-gw0 -j MASQUERADE
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade LOCAL traffic" -o antrea-gw0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
-A ANTREA-POSTROUTING -m comment --comment "Antrea: masquerade traffic to local AntreaIPAM hostPort Pod" ! -s 172.16.10.0/24 -m set --match-set LOCAL-FLEXIBLE-IPAM-POD-IP dst -j MASQUERADE
COMMIT
`, false, false)
				mockIPTablesListRulesOfChains(mockIPTables,
					iptables.ProtocolIPv4,
					map[string][]string{
						iptables.RawTable:    {iptables.PreRoutingChain, iptables.OutputChain},
						iptables.MangleTable: {iptables.PreRoutingChain, iptables.InputChain, iptables.ForwardChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.NATTable:    {iptables.PreRoutingChain, iptables.InputChain, iptables.OutputChain, iptables.PostRoutingChain},
						iptables.FilterTable: {iptables.InputChain, iptables.ForwardChain, iptables.OutputChain},
					})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPTables := iptablestest.NewMockInterface(ctrl)
			c := &Client{iptables: mockIPTables,
				networkConfig:            tt.networkConfig,
				nodeConfig:               tt.nodeConfig,
				proxyAll:                 tt.proxyAll,
				isCloudEKS:               tt.isCloudEKS,
				multicastEnabled:         tt.multicastEnabled,
				connectUplinkToBridge:    tt.connectUplinkToBridge,
				nodeNetworkPolicyEnabled: tt.nodeNetworkPolicyEnabled,
				egressEnabled:            true,
				nodeSNATRandomFully:      tt.nodeSNATRandomFully,
				iptablesHasRandomFully:   true,
				deterministic:            true,
				iptablesCache:            newIPTablesCache(),
				hostNetworkPortRules: map[feature]int32{
					featureWireguard:              tt.wireguardPort,
					featureProxyHealthCheck:       tt.proxyHealthCheckPort,
					featureAgentClusterMembership: apis.AntreaAgentClusterMembershipPort,
					featureAgentAPIServer:         apis.AntreaAgentAPIPort,
				},
			}
			for mark, snatIP := range tt.markToSNATIP {
				c.markToSNATIP.Store(mark, net.ParseIP(snatIP))
			}
			if tt.nodeNetworkPolicyEnabled {
				c.initNodeNetworkPolicy()
				c.iptablesCache.ipv4[featureNodeNetworkPolicy].Store(config.NodeNetworkPolicyIngressRulesChain, []string{
					`-A ANTREA-POL-INGRESS-RULES -j ACCEPT -m comment --comment "mock rule"`})
				c.iptablesCache.ipv6[featureNodeNetworkPolicy].Store(config.NodeNetworkPolicyIngressRulesChain, []string{
					`-A ANTREA-POL-INGRESS-RULES -j ACCEPT -m comment --comment "mock rule"`})
			}
			if tt.networkConfig.TrafficEncryptionMode == config.TrafficEncryptionModeWireGuard {
				c.initWireguardHostNetworkFilterRules()
			}
			if tt.networkConfig.TrafficEncapMode.SupportsEncap() {
				c.initTunnelHostNetworkFilterRules()
			}
			if tt.nodeLatencyMonitorEnabled {
				c.initNodeLatencyHostNetworkFilterRules()
			}
			if c.proxyAll && tt.proxyHealthCheckPort != 0 {
				c.initProxyHealthCheckHostNetworkFilterRules()
			}
			if c.egressEnabled {
				c.initAgentClusterMembershipHostNetworkFilterRules()
			}
			c.initAgentAPIServerHostNetworkFilterRules()
			tt.expectedCalls(mockIPTables.EXPECT())
			mockIPTables.EXPECT().ListChains(gomock.Any(), iptables.FilterTable).Do(func(iptables.Protocol, string) {
				assertIPTablesMutexHeld(t, c)
			}).Return(nil, nil)
			assert.NoError(t, c.syncIPTables(true))
		})
	}
}

func TestAPIServerHealthCheckRules(t *testing.T) {
	tests := []struct {
		name           string
		agentPort      int32
		controllerPort int32
		expectedPorts  []int32
		expectedRaw    string
	}{
		{
			name:          "no API ports",
			expectedPorts: []int32{},
		},
		{
			name:          "Agent API port",
			agentPort:     20350,
			expectedPorts: []int32{20350},
			expectedRaw: `-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 20350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 20350 -j NOTRACK
`,
		},
		{
			name:           "Agent and Controller API ports",
			agentPort:      10350,
			controllerPort: 10349,
			expectedPorts:  []int32{10349, 10350},
			expectedRaw: `-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10349,10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10349,10350 -j NOTRACK
`,
		},
		{
			name:           "duplicate API ports",
			agentPort:      10350,
			controllerPort: 10350,
			expectedPorts:  []int32{10350},
			expectedRaw: `-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check request packets" -m multiport --dports 10350 -j NOTRACK
-A ANTREA-OUTPUT -s 127.0.0.0/8 -d 127.0.0.0/8 -o lo -p tcp -m comment --comment "Antrea: do not track localhost API health check reply packets" -m multiport --sports 10350 -j NOTRACK
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{hostNetworkPortRules: map[feature]int32{featureAgentAPIServer: tt.agentPort}}
			c.controllerAPIServerPortForHealthCheck.Store(tt.controllerPort)

			ports := c.apiServerHealthCheckPorts()
			assert.Equal(t, tt.expectedPorts, ports)

			rawData := bytes.NewBuffer(nil)
			writeAPIServerHealthCheckNoTrackRules(rawData, ports, false)
			assert.Equal(t, tt.expectedRaw, rawData.String())

		})
	}
}

func TestInitIPRoutes(t *testing.T) {
	ipv4, nodeTransPortIPv4Addr, _ := net.ParseCIDR("172.16.10.2/24")
	nodeTransPortIPv4Addr.IP = ipv4
	ipv6, nodeTransPortIPv6Addr, _ := net.ParseCIDR("fe80::e643:4bff:fe44:ee/64")
	nodeTransPortIPv6Addr.IP = ipv6

	tests := []struct {
		name          string
		networkConfig *config.NetworkConfig
		nodeConfig    *config.NodeConfig
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:          "networkPolicyOnly",
			networkConfig: &config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeNetworkPolicyOnly},
			nodeConfig: &config.NodeConfig{
				GatewayConfig:         &config.GatewayConfig{Name: "antrea-gw0"},
				NodeTransportIPv4Addr: nodeTransPortIPv4Addr,
				NodeTransportIPv6Addr: nodeTransPortIPv6Addr,
			},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("antrea-gw0")
				_, ipv4, _ := net.ParseCIDR("172.16.10.2/32")
				mockNetlink.AddrReplace(gomock.Any(), &netlink.Addr{IPNet: ipv4})
				_, ipv6, _ := net.ParseCIDR("fe80::e643:4bff:fe44:ee/128")
				mockNetlink.AddrReplace(gomock.Any(), &netlink.Addr{IPNet: ipv6})
			},
		},
		{
			name:          "encap",
			networkConfig: &config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeEncap},
			nodeConfig: &config.NodeConfig{
				GatewayConfig:         &config.GatewayConfig{Name: "antrea-gw0"},
				NodeTransportIPv4Addr: nodeTransPortIPv4Addr,
				NodeTransportIPv6Addr: nodeTransPortIPv6Addr,
			},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			c := &Client{netlink: mockNetlink,
				networkConfig: tt.networkConfig,
				nodeConfig:    tt.nodeConfig,
			}
			tt.expectedCalls(mockNetlink.EXPECT())
			assert.NoError(t, c.initIPRoutes())
		})
	}
}

func TestInitServiceIPRoutes(t *testing.T) {
	tests := []struct {
		name          string
		networkConfig *config.NetworkConfig
		nodeConfig    *config.NodeConfig
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name: "encap",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeEncap,
				IPv4Enabled:      true,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0", LinkIndex: 10},
			},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.NeighSet(&netlink.Neigh{
					LinkIndex:    10,
					Family:       netlink.FAMILY_V4,
					State:        netlink.NUD_PERMANENT,
					IP:           config.VirtualServiceIPv4,
					HardwareAddr: globalVMAC,
				})
				mockNetlink.RouteReplace(&netlink.Route{
					Dst: &net.IPNet{
						IP:   config.VirtualServiceIPv4,
						Mask: net.CIDRMask(32, 32),
					},
					Scope:     netlink.SCOPE_LINK,
					LinkIndex: 10,
				})
				mockNetlink.RouteReplace(&netlink.Route{
					Dst: &net.IPNet{
						IP:   config.VirtualNodePortDNATIPv4,
						Mask: net.CIDRMask(32, 32),
					},
					Gw:        config.VirtualServiceIPv4,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
				mockNetlink.NeighSet(&netlink.Neigh{
					LinkIndex:    10,
					Family:       netlink.FAMILY_V6,
					State:        netlink.NUD_PERMANENT,
					IP:           config.VirtualServiceIPv6,
					HardwareAddr: globalVMAC,
				})
				mockNetlink.RouteReplace(&netlink.Route{
					Dst: &net.IPNet{
						IP:   config.VirtualServiceIPv6,
						Mask: net.CIDRMask(128, 128),
					},
					Scope:     netlink.SCOPE_LINK,
					LinkIndex: 10,
				})
				mockNetlink.RouteReplace(&netlink.Route{
					Dst: &net.IPNet{
						IP:   config.VirtualNodePortDNATIPv6,
						Mask: net.CIDRMask(128, 128),
					},
					Gw:        config.VirtualServiceIPv6,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			mockServiceCIDRProvider := servicecidrtest.NewMockInterface(ctrl)
			c := &Client{netlink: mockNetlink,
				networkConfig:       tt.networkConfig,
				nodeConfig:          tt.nodeConfig,
				serviceCIDRProvider: mockServiceCIDRProvider,
			}
			tt.expectedCalls(mockNetlink.EXPECT())
			mockServiceCIDRProvider.EXPECT().AddEventHandler(gomock.Any())
			assert.NoError(t, c.initServiceIPRoutes())
		})
	}
}

func TestReconcile(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockNetlink := netlinktest.NewMockInterface(ctrl)
	mockIPSet := ipsettest.NewMockInterface(ctrl)
	c := &Client{netlink: mockNetlink,
		ipset:         mockIPSet,
		proxyAll:      true,
		networkConfig: &config.NetworkConfig{},
		nodeConfig: &config.NodeConfig{
			PodIPv4CIDR:   ip.MustParseCIDR("192.168.10.0/24"),
			PodIPv6CIDR:   ip.MustParseCIDR("2001:ab03:cd04:55ee:100a::/80"),
			GatewayConfig: &config.GatewayConfig{LinkIndex: 10},
		},
	}
	podCIDRs := []string{"192.168.0.0/24", "192.168.1.0/24", "2001:ab03:cd04:55ee:1001::/80", "2001:ab03:cd04:55ee:1002::/80"}

	mockIPSet.EXPECT().ListEntries(antreaPodIPSet).Return([]string{
		"192.168.0.0/24", // existing podCIDR, should not be deleted.
		"192.168.2.0/24", // non-existing podCIDR, should be deleted.
	}, nil)
	mockIPSet.EXPECT().ListEntries(antreaPodIP6Set).Return([]string{
		"2001:ab03:cd04:55ee:1001::/80", // existing podCIDR, should not be deleted.
		"2001:ab03:cd04:55ee:1003::/80", // non-existing podCIDR, should be deleted.
	}, nil)
	mockIPSet.EXPECT().DelEntry(antreaPodIPSet, "192.168.2.0/24")
	mockIPSet.EXPECT().DelEntry(antreaPodIP6Set, "2001:ab03:cd04:55ee:1003::/80")
	mockNetlink.EXPECT().RouteDel(&netlink.Route{Dst: ip.MustParseCIDR("192.168.2.0/24")})
	mockNetlink.EXPECT().RouteDel(&netlink.Route{Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:1003::/80")})

	mockNetlink.EXPECT().RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{
		{Dst: ip.MustParseCIDR("192.168.10.0/24")},  // local podCIDR, should not be deleted.
		{Dst: ip.MustParseCIDR("192.168.1.0/24")},   // existing podCIDR, should not be deleted.
		{Dst: ip.MustParseCIDR("169.254.0.253/32")}, // service route, should not be deleted.
		{Dst: ip.MustParseCIDR("192.168.11.0/24")},  // non-existing podCIDR, should be deleted.
	}, nil)
	mockNetlink.EXPECT().RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{
		{Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:100a::/80")},   // local podCIDR, should not be deleted.
		{Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::1/128")}, // existing podCIDR, should not be deleted.
		{Dst: ip.MustParseCIDR("fc01::aabb:ccdd:eeff/128")},        // service route, should not be deleted.
		{Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:100b::/80")},   // non-existing podCIDR, should be deleted.
		{Dst: ip.MustParseCIDR("fe80::/80")},                       // link-local route, should not be deleted.
	}, nil)
	mockNetlink.EXPECT().RouteDel(&netlink.Route{Dst: ip.MustParseCIDR("192.168.11.0/24")})
	mockNetlink.EXPECT().RouteDel(&netlink.Route{Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:100b::/80")})

	mockNetlink.EXPECT().NeighList(10, netlink.FAMILY_V6).Return([]netlink.Neigh{
		{IP: net.ParseIP("2001:ab03:cd04:55ee:1001::1")}, // existing podCIDR, should not be deleted.
		{IP: net.ParseIP("fc01::aabb:ccdd:eeff")},        // virtual service IP, should not be deleted.
		{IP: net.ParseIP("2001:ab03:cd04:55ee:100b::1")}, // non-existing podCIDR, should be deleted.
	}, nil)
	mockNetlink.EXPECT().NeighDel(&netlink.Neigh{IP: net.ParseIP("2001:ab03:cd04:55ee:100b::1")})
	assert.NoError(t, c.Reconcile(podCIDRs))
}

func TestAddRoutes(t *testing.T) {
	ipv4, nodeTransPortIPv4Addr, _ := net.ParseCIDR("172.16.10.2/24")
	nodeTransPortIPv4Addr.IP = ipv4
	ipv6, nodeTransPortIPv6Addr, _ := net.ParseCIDR("fe80::e643:4bff:fe44:ee/64")
	nodeTransPortIPv6Addr.IP = ipv6

	tests := []struct {
		name                 string
		networkConfig        *config.NetworkConfig
		nodeConfig           *config.NodeConfig
		podCIDR              *net.IPNet
		nodeName             string
		nodeIP               net.IP
		nodeGwIP             net.IP
		expectedIPSetCalls   func(mockNetlink *ipsettest.MockInterfaceMockRecorder)
		expectedNetlinkCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name: "wireGuard IPv4",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:      config.TrafficEncapModeEncap,
				TrafficEncryptionMode: config.TrafficEncryptionModeWireGuard,
				IPv4Enabled:           true,
			},
			nodeConfig: &config.NodeConfig{
				GatewayConfig: &config.GatewayConfig{
					Name:      "antrea-gw0",
					IPv4:      net.ParseIP("1.1.1.1"),
					LinkIndex: 10,
				},
				WireGuardConfig:       &config.WireGuardConfig{LinkIndex: 11},
				NodeTransportIPv4Addr: nodeTransPortIPv4Addr,
			},
			podCIDR:  ip.MustParseCIDR("192.168.10.0/24"),
			nodeName: "node0",
			nodeIP:   net.ParseIP("1.1.1.10"),
			nodeGwIP: net.ParseIP("192.168.10.1"),
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(antreaPodIPSet, "192.168.10.0/24")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Src:       net.ParseIP("1.1.1.1"),
					Dst:       ip.MustParseCIDR("192.168.10.0/24"),
					Scope:     netlink.SCOPE_LINK,
					LinkIndex: 11,
				})
			},
		},
		{
			name: "wireGuard IPv6",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:      config.TrafficEncapModeEncap,
				TrafficEncryptionMode: config.TrafficEncryptionModeWireGuard,
				IPv6Enabled:           true,
			},
			nodeConfig: &config.NodeConfig{
				GatewayConfig: &config.GatewayConfig{
					Name:      "antrea-gw0",
					IPv6:      net.ParseIP("fe80::e643:4bff:fe44:1"),
					LinkIndex: 10,
				},
				WireGuardConfig:       &config.WireGuardConfig{LinkIndex: 11},
				NodeTransportIPv6Addr: nodeTransPortIPv6Addr,
			},
			podCIDR:  ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			nodeName: "node0",
			nodeIP:   net.ParseIP("fe80::e643:4bff:fe44:2"),
			nodeGwIP: net.ParseIP("2001:ab03:cd04:55ee:1001::1"),
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(antreaPodIP6Set, "2001:ab03:cd04:55ee:1001::/80")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Src:       net.ParseIP("fe80::e643:4bff:fe44:1"),
					Dst:       ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
					Scope:     netlink.SCOPE_LINK,
					LinkIndex: 11,
				})
				mockNetlink.RouteDel(&netlink.Route{
					Dst: &net.IPNet{IP: net.ParseIP("2001:ab03:cd04:55ee:1001::1"), Mask: net.CIDRMask(128, 128)},
				})
				mockNetlink.NeighDel(&netlink.Neigh{
					LinkIndex: 10,
					Family:    netlink.FAMILY_V6,
					IP:        net.ParseIP("2001:ab03:cd04:55ee:1001::1"),
				})
			},
		},
		{
			name: "encap IPv4",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeEncap,
				IPv4Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				GatewayConfig: &config.GatewayConfig{
					Name:      "antrea-gw0",
					IPv4:      net.ParseIP("1.1.1.1"),
					LinkIndex: 10,
				},
				NodeTransportIPv4Addr: nodeTransPortIPv4Addr,
			},
			podCIDR:  ip.MustParseCIDR("192.168.10.0/24"),
			nodeName: "node0",
			nodeIP:   net.ParseIP("1.1.1.10"),
			nodeGwIP: net.ParseIP("192.168.10.1"),
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(antreaPodIPSet, "192.168.10.0/24")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Gw:        net.ParseIP("192.168.10.1"),
					Dst:       ip.MustParseCIDR("192.168.10.0/24"),
					Flags:     int(netlink.FLAG_ONLINK),
					LinkIndex: 10,
				})
			},
		},
		{
			name: "encap IPv6",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeEncap,
				IPv6Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				GatewayConfig: &config.GatewayConfig{
					Name:      "antrea-gw0",
					IPv6:      net.ParseIP("fe80::e643:4bff:fe44:1"),
					LinkIndex: 10,
				},
				NodeTransportIPv6Addr: nodeTransPortIPv6Addr,
			},
			podCIDR:  ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			nodeName: "node0",
			nodeIP:   net.ParseIP("fe80::e643:4bff:fe44:2"),
			nodeGwIP: net.ParseIP("2001:ab03:cd04:55ee:1001::1"),
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(antreaPodIP6Set, "2001:ab03:cd04:55ee:1001::/80")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Dst:       ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::1/128"),
					LinkIndex: 10,
				})
				mockNetlink.RouteReplace(&netlink.Route{
					Gw:        net.ParseIP("2001:ab03:cd04:55ee:1001::1"),
					Dst:       ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
					LinkIndex: 10,
				})
				mockNetlink.NeighSet(&netlink.Neigh{
					LinkIndex:    10,
					Family:       netlink.FAMILY_V6,
					State:        netlink.NUD_PERMANENT,
					IP:           net.ParseIP("2001:ab03:cd04:55ee:1001::1"),
					HardwareAddr: globalVMAC,
				})
			},
		},
		{
			name: "noencap IPv4, direct routing",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:              config.TrafficEncapModeNoEncap,
				IPv4Enabled:                   true,
				EnableHostNetworkAcceleration: true,
			},
			nodeConfig: &config.NodeConfig{
				GatewayConfig: &config.GatewayConfig{
					Name:      "antrea-gw0",
					IPv4:      net.ParseIP("192.168.1.1"),
					LinkIndex: 10,
				},
				NodeTransportIPv4Addr:      nodeTransPortIPv4Addr,
				NodeTransportInterfaceName: "eth0",
				PodIPv4CIDR:                ip.MustParseCIDR("192.168.0.0/24"),
			},
			podCIDR:  ip.MustParseCIDR("192.168.10.0/24"),
			nodeName: "node0",
			nodeIP:   net.ParseIP("172.16.10.3"), // In the same subnet as local Node IP.
			nodeGwIP: net.ParseIP("192.168.10.1"),
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(antreaPodIPSet, "192.168.10.0/24")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Gw:  net.ParseIP("172.16.10.3"),
					Dst: ip.MustParseCIDR("192.168.10.0/24"),
				})
			},
		},
		{
			name: "noencap IPv4, no direct routing",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeNoEncap,
				IPv4Enabled:      true,
			},
			nodeConfig: &config.NodeConfig{
				GatewayConfig: &config.GatewayConfig{
					Name:      "antrea-gw0",
					IPv4:      net.ParseIP("192.168.1.1"),
					LinkIndex: 10,
				},
				NodeTransportIPv4Addr: nodeTransPortIPv4Addr,
			},
			podCIDR:  ip.MustParseCIDR("192.168.10.0/24"),
			nodeName: "node0",
			nodeIP:   net.ParseIP("172.16.11.3"), // In different subnet from local Node IP.
			nodeGwIP: net.ParseIP("192.168.10.1"),
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(antreaPodIPSet, "192.168.10.0/24")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			mockNFTables, err := newMockNFTables(tt.networkConfig.IPv4Enabled, tt.networkConfig.IPv6Enabled)
			require.NoError(t, err)
			c := &Client{netlink: mockNetlink,
				ipset:         mockIPSet,
				networkConfig: tt.networkConfig,
				nodeConfig:    tt.nodeConfig,
				nftables:      mockNFTables,
				hostNetworkAccelerationEnabled: tt.networkConfig.EnableHostNetworkAcceleration &&
					(tt.networkConfig.TrafficEncapMode == config.TrafficEncapModeNoEncap ||
						tt.networkConfig.TrafficEncapMode == config.TrafficEncapModeHybrid),
			}
			if c.hostNetworkAccelerationEnabled {
				require.NoError(t, c.syncNFTables(context.TODO()))
			}

			tt.expectedIPSetCalls(mockIPSet.EXPECT())
			tt.expectedNetlinkCalls(mockNetlink.EXPECT())
			assert.NoError(t, c.AddRoutes(tt.podCIDR, tt.nodeName, tt.nodeIP, tt.nodeGwIP))

			if c.hostNetworkAccelerationEnabled {
				expectedElements := []*knftables.Element{{
					Set: antreaNFTablesSetPeerPodCIDR,
					Key: []string{tt.podCIDR.String()},
				}}
				for _, nft := range c.nftables.All() {
					gotElements, err := nft.ListElements(context.TODO(), "set", antreaNFTablesSetPeerPodCIDR)
					require.NoError(t, err)
					assert.ElementsMatch(t, expectedElements, gotElements)
				}
			}
		})
	}
}

func TestDeleteRoutes(t *testing.T) {
	tests := []struct {
		name                  string
		podCIDR               *net.IPNet
		ipv4Enabled           bool
		ipv6Enabled           bool
		existingNodeRoutes    map[string][]*netlink.Route
		existingNodeNeighbors map[string]*netlink.Neigh
		existingPodCIDRs      []*net.IPNet
		expectedPodCIDRs      []string
		nodeName              string
		expectedIPSetCalls    func(mockNetlink *ipsettest.MockInterfaceMockRecorder)
		expectedNetlinkCalls  func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:        "IPv4",
			ipv4Enabled: true,
			podCIDR:     ip.MustParseCIDR("192.168.10.0/24"),
			existingNodeRoutes: map[string][]*netlink.Route{
				"192.168.10.0/24": {{Gw: net.ParseIP("172.16.10.3"), Dst: ip.MustParseCIDR("192.168.10.0/24")}},
				"192.168.11.0/24": {{Gw: net.ParseIP("172.16.10.4"), Dst: ip.MustParseCIDR("192.168.11.0/24")}},
			},
			existingPodCIDRs: []*net.IPNet{
				ip.MustParseCIDR("192.168.10.0/24"),
				ip.MustParseCIDR("192.168.11.0/24"),
			},
			expectedPodCIDRs: []string{"192.168.11.0/24"},
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.DelEntry(antreaPodIPSet, "192.168.10.0/24")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteDel(&netlink.Route{Gw: net.ParseIP("172.16.10.3"), Dst: ip.MustParseCIDR("192.168.10.0/24")})
			},
		},
		{
			name:        "IPv6",
			ipv6Enabled: true,
			podCIDR:     ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			existingNodeRoutes: map[string][]*netlink.Route{
				"2001:ab03:cd04:55ee:1001::/80": {{Gw: net.ParseIP("fe80::e643:4bff:fe44:1"), Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80")}},
				"2001:ab03:cd04:55ee:1002::/80": {{Gw: net.ParseIP("fe80::e643:4bff:fe44:2"), Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:1002::/80")}},
			},
			existingPodCIDRs: []*net.IPNet{
				ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
				ip.MustParseCIDR("2001:ab03:cd04:55ee:1002::/80"),
			},
			expectedPodCIDRs:      []string{"2001:ab03:cd04:55ee:1002::/80"},
			existingNodeNeighbors: map[string]*netlink.Neigh{},
			expectedIPSetCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.DelEntry(antreaPodIP6Set, "2001:ab03:cd04:55ee:1001::/80")
			},
			expectedNetlinkCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteDel(&netlink.Route{Gw: net.ParseIP("fe80::e643:4bff:fe44:1"), Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80")})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			mockNFTables, err := newMockNFTables(tt.ipv4Enabled, tt.ipv6Enabled)
			require.NoError(t, err)
			c := &Client{netlink: mockNetlink,
				ipset:         mockIPSet,
				nodeRoutes:    sync.Map{},
				nodeNeighbors: sync.Map{},
				networkConfig: &config.NetworkConfig{
					TrafficEncapMode:              config.TrafficEncapModeNoEncap,
					EnableHostNetworkAcceleration: true,
					IPv4Enabled:                   tt.ipv4Enabled,
					IPv6Enabled:                   tt.ipv6Enabled,
				},
				nodeConfig: &config.NodeConfig{
					GatewayConfig: &config.GatewayConfig{
						Name: "antrea-gw0",
					},
					NodeTransportInterfaceName: "eth0",
				},
				nftables:                       mockNFTables,
				hostNetworkAccelerationEnabled: true,
			}
			for podCIDR, nodeRoute := range tt.existingNodeRoutes {
				c.nodeRoutes.Store(podCIDR, nodeRoute)
			}
			for podCIDR, nodeNeighbor := range tt.existingNodeNeighbors {
				c.nodeNeighbors.Store(podCIDR, nodeNeighbor)
			}
			require.NoError(t, c.syncNFTables(context.TODO()))

			for _, podCIDR := range tt.existingPodCIDRs {
				isIPv6 := utilnet.IsIPv6(podCIDR.IP)
				element := &knftables.Element{
					Set: antreaNFTablesSetPeerPodCIDR,
					Key: []string{podCIDR.String()},
				}

				var nft knftables.Interface
				var tx *knftables.Transaction
				if isIPv6 {
					nft = mockNFTables.IPv6
					tx = nft.NewTransaction()
					c.podCIDRNFTablesSetIPv6.Store(podCIDR.String(), podCIDR)
				} else {
					nft = mockNFTables.IPv4
					tx = nft.NewTransaction()
					c.podCIDRNFTablesSetIPv4.Store(podCIDR.String(), podCIDR)
				}
				tx.Add(element)
				require.NoError(t, nft.Run(context.TODO(), tx))
			}

			tt.expectedIPSetCalls(mockIPSet.EXPECT())
			tt.expectedNetlinkCalls(mockNetlink.EXPECT())
			assert.NoError(t, c.DeleteRoutes(tt.podCIDR))

			var expectedElements []*knftables.Element
			for _, cidr := range tt.expectedPodCIDRs {
				expectedElements = append(expectedElements, &knftables.Element{
					Set: antreaNFTablesSetPeerPodCIDR,
					Key: []string{cidr},
				})
			}
			for _, nft := range c.nftables.All() {
				gotElements, err := nft.ListElements(context.TODO(), "set", antreaNFTablesSetPeerPodCIDR)
				require.NoError(t, err)
				assert.ElementsMatch(t, expectedElements, gotElements)
			}
		})
	}
}

func generateNFTablesSetElement(set string, key string) *knftables.Element {
	return &knftables.Element{
		Set: set,
		Key: []string{key},
	}
}

func TestAddPeerPodCIDRToNFTablesSet(t *testing.T) {
	tests := []struct {
		name             string
		podCIDRToAdd     *net.IPNet
		ipv4Enabled      bool
		ipv6Enabled      bool
		existingElements []*knftables.Element
		expectedElements []*knftables.Element
	}{
		{
			name:         "IPv4",
			ipv4Enabled:  true,
			podCIDRToAdd: ip.MustParseCIDR("192.168.10.0/24"),
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.10.0/24"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
		},
		{
			name:         "IPv6",
			ipv6Enabled:  true,
			podCIDRToAdd: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1001::/80"),
			},
		},
		{
			name:         "IPv4, existing element",
			ipv4Enabled:  true,
			podCIDRToAdd: ip.MustParseCIDR("192.168.10.0/24"),
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.10.0/24"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.10.0/24"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
		},
		{
			name:         "IPv6, element enforced",
			podCIDRToAdd: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			ipv6Enabled:  true,
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1001::/80"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1001::/80"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockNFTables, err := newMockNFTables(tt.ipv4Enabled, tt.ipv6Enabled)
			require.NoError(t, err)
			c := &Client{
				nftables:                       mockNFTables,
				hostNetworkAccelerationEnabled: true,
				nodeConfig: &config.NodeConfig{
					GatewayConfig: &config.GatewayConfig{
						Name: "antrea-gw0",
					},
					NodeTransportInterfaceName: "eth0",
				},
			}
			require.NoError(t, c.syncNFTables(context.TODO()))

			// Prepare enforced nftables set and elements.
			isIPv6 := utilnet.IsIPv6(tt.podCIDRToAdd.IP)
			var nft knftables.Interface
			if isIPv6 {
				nft = mockNFTables.IPv6
			} else {
				nft = mockNFTables.IPv4
			}
			tx := nft.NewTransaction()
			for _, element := range tt.existingElements {
				tx.Add(element)
			}
			require.NoError(t, nft.Run(context.TODO(), tx))

			assert.NoError(t, c.addPeerPodCIDRToNFTablesSet(tt.podCIDRToAdd))

			for _, nft := range c.nftables.All() {
				gotElements, err := nft.ListElements(context.TODO(), "set", antreaNFTablesSetPeerPodCIDR)
				require.NoError(t, err)
				assert.ElementsMatch(t, tt.expectedElements, gotElements)
			}
		})
	}
}

func TestDeletePeerPodCIDRFromNFTablesSet(t *testing.T) {
	tests := []struct {
		name                  string
		podCIDRToDelete       *net.IPNet
		ipv4Enabled           bool
		ipv6Enabled           bool
		existingPodCIDRCached []string
		existingElements      []*knftables.Element
		expectedElements      []*knftables.Element
	}{
		{
			name:                  "IPv4, Pod CIDR cached, element enforced",
			podCIDRToDelete:       ip.MustParseCIDR("192.168.10.0/24"),
			ipv4Enabled:           true,
			existingPodCIDRCached: []string{"192.168.10.0/24", "192.168.11.0/24"},
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.10.0/24"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
		},
		{
			name:                  "IPv6, Pod CIDR cached, element enforced",
			ipv6Enabled:           true,
			podCIDRToDelete:       ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			existingPodCIDRCached: []string{"2001:ab03:cd04:55ee:1000::/80", "2001:ab03:cd04:55ee:1001::/80"},
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1001::/80"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
			},
		},
		{
			name:            "IPv4, Pod CIDR not cached, element not enforced",
			ipv4Enabled:     true,
			podCIDRToDelete: ip.MustParseCIDR("192.168.10.0/24"),
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
		},
		{
			name:            "IPv6, Pod CIDR not cached, element not enforced",
			ipv6Enabled:     true,
			podCIDRToDelete: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
			},
		},
		{
			name:                  "IPv4, Pod CIDR cached, element not enforced",
			ipv4Enabled:           true,
			podCIDRToDelete:       ip.MustParseCIDR("192.168.10.0/24"),
			existingPodCIDRCached: []string{"192.168.10.0/24", "192.168.11.0/24"},
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "192.168.11.0/24"),
			},
		},
		{
			name:                  "IPv6, Pod CIDR cached, element not enforced",
			ipv6Enabled:           true,
			podCIDRToDelete:       ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"),
			existingPodCIDRCached: []string{"2001:ab03:cd04:55ee:1000::/80", "2001:ab03:cd04:55ee:1001::/80"},
			existingElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
			},
			expectedElements: []*knftables.Element{
				generateNFTablesSetElement(antreaNFTablesSetPeerPodCIDR, "2001:ab03:cd04:55ee:1000::/80"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockNFTables, err := newMockNFTables(tt.ipv4Enabled, tt.ipv6Enabled)
			require.NoError(t, err)
			c := &Client{
				nftables:                       mockNFTables,
				hostNetworkAccelerationEnabled: true,
				nodeConfig: &config.NodeConfig{
					GatewayConfig: &config.GatewayConfig{
						Name: "antrea-gw0",
					},
					NodeTransportInterfaceName: "eth0",
				},
			}
			require.NoError(t, c.syncNFTables(context.TODO()))

			// Prepare enforced nftables set and elements.
			isIPv6 := utilnet.IsIPv6(tt.podCIDRToDelete.IP)
			var nft knftables.Interface
			if isIPv6 {
				nft = mockNFTables.IPv6
			} else {
				nft = mockNFTables.IPv4
			}
			tx := nft.NewTransaction()
			for _, element := range tt.existingElements {
				tx.Add(element)
			}
			require.NoError(t, nft.Run(context.TODO(), tx))
			// Prepare cached Pod CIDRs.
			for _, podCIDR := range tt.existingPodCIDRCached {
				if isIPv6 {
					c.podCIDRNFTablesSetIPv6.Store(podCIDR, podCIDR)
				} else {
					c.podCIDRNFTablesSetIPv4.Store(podCIDR, podCIDR)
				}
			}

			assert.NoError(t, c.deletePeerPodCIDRFromNFTablesSet(tt.podCIDRToDelete))

			for _, nft := range c.nftables.All() {
				gotElements, err := nft.ListElements(context.TODO(), "set", antreaNFTablesSetPeerPodCIDR)
				require.NoError(t, err)
				assert.ElementsMatch(t, tt.expectedElements, gotElements)
			}
		})
	}
}

func TestMigrateRoutesToGw(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockNetlink := netlinktest.NewMockInterface(ctrl)
	mockIPSet := ipsettest.NewMockInterface(ctrl)

	gwLinkName := "antrea-gw0"
	gwLink := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 11}}
	linkName := "eth0"
	link := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 10}}
	linkAddr1, _ := netlink.ParseAddr("192.168.10.1/32")
	linkAddr2, _ := netlink.ParseAddr("169.254.0.2/32") // LinkLocalUnicast address should not be migrated.
	linkAddr3, _ := netlink.ParseAddr("2001:ab03:cd04:55ee:1001::1/80")
	linkAddr4, _ := netlink.ParseAddr("fe80:ab03:cd04:55ee:1001::1/80") // LinkLocalUnicast address should not be migrated.

	mockNetlink.EXPECT().LinkByName(gwLinkName).Return(gwLink, nil)
	mockNetlink.EXPECT().LinkByName(linkName).Return(link, nil)
	mockNetlink.EXPECT().RouteList(link, netlink.FAMILY_V4).Return([]netlink.Route{
		{Gw: net.ParseIP("172.16.1.10"), Dst: ip.MustParseCIDR("192.168.10.0/24"), LinkIndex: 10},
	}, nil)
	mockNetlink.EXPECT().RouteList(link, netlink.FAMILY_V6).Return([]netlink.Route{
		{Gw: net.ParseIP("fe80::e643:4bff:fe44:1"), Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"), LinkIndex: 10},
	}, nil)
	mockNetlink.EXPECT().RouteReplace(&netlink.Route{Gw: net.ParseIP("172.16.1.10"), Dst: ip.MustParseCIDR("192.168.10.0/24"), LinkIndex: 11})
	mockNetlink.EXPECT().RouteReplace(&netlink.Route{Gw: net.ParseIP("fe80::e643:4bff:fe44:1"), Dst: ip.MustParseCIDR("2001:ab03:cd04:55ee:1001::/80"), LinkIndex: 11})
	mockNetlink.EXPECT().AddrList(link, netlink.FAMILY_V4).Return([]netlink.Addr{*linkAddr1, *linkAddr2}, nil)
	mockNetlink.EXPECT().AddrList(link, netlink.FAMILY_V6).Return([]netlink.Addr{*linkAddr3, *linkAddr4}, nil)
	mockNetlink.EXPECT().AddrDel(link, linkAddr1)
	mockNetlink.EXPECT().AddrReplace(gwLink, linkAddr1)
	mockNetlink.EXPECT().AddrDel(link, linkAddr3)
	mockNetlink.EXPECT().AddrReplace(gwLink, linkAddr3)

	c := &Client{
		netlink: mockNetlink,
		ipset:   mockIPSet,
		nodeConfig: &config.NodeConfig{
			GatewayConfig: &config.GatewayConfig{Name: gwLinkName},
		},
	}
	c.MigrateRoutesToGw(linkName)
}

func TestUnMigrateRoutesToGw(t *testing.T) {
	gwLink := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 11}}
	link := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 10}}
	tests := []struct {
		name          string
		nodeConfig    *config.NodeConfig
		route         string
		link          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:       "link provided",
			route:      "192.168.10.0/24",
			link:       "eth0",
			nodeConfig: &config.NodeConfig{GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"}},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("antrea-gw0").Return(gwLink, nil)
				mockNetlink.LinkByName("eth0").Return(link, nil)
				mockNetlink.RouteList(gwLink, netlink.FAMILY_V4).Return([]netlink.Route{
					{Gw: net.ParseIP("172.16.1.10"), Dst: ip.MustParseCIDR("192.168.10.0/24"), LinkIndex: 11},
				}, nil)
				mockNetlink.RouteReplace(&netlink.Route{Gw: net.ParseIP("172.16.1.10"), Dst: ip.MustParseCIDR("192.168.10.0/24"), LinkIndex: 10})
			},
		},
		{
			name:       "link not provided",
			route:      "192.168.10.0/24",
			link:       "",
			nodeConfig: &config.NodeConfig{GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"}},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("antrea-gw0").Return(gwLink, nil)
				mockNetlink.RouteList(gwLink, netlink.FAMILY_V4).Return([]netlink.Route{
					{Gw: net.ParseIP("172.16.1.10"), Dst: ip.MustParseCIDR("192.168.10.0/24"), LinkIndex: 11},
				}, nil)
				mockNetlink.RouteDel(&netlink.Route{Gw: net.ParseIP("172.16.1.10"), Dst: ip.MustParseCIDR("192.168.10.0/24"), LinkIndex: 11})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			c := &Client{
				netlink:    mockNetlink,
				nodeConfig: tt.nodeConfig,
			}
			tt.expectedCalls(mockNetlink.EXPECT())
			c.UnMigrateRoutesFromGw(ip.MustParseCIDR(tt.route), tt.link)
		})
	}
}

func TestAddSNATRule(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockIPTables := iptablestest.NewMockInterface(ctrl)
	c := &Client{
		iptables:   mockIPTables,
		nodeConfig: &config.NodeConfig{GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"}},
	}
	snatIPv4 := net.ParseIP("1.1.1.1")
	snatIPv6 := net.ParseIP("fe80::e643:4bff:fe44:1")
	mockIPTables.EXPECT().InsertRule(iptables.ProtocolIPv4, iptables.NATTable, antreaPostRoutingChain, []string{
		"-m", "comment", "--comment", "Antrea: SNAT Pod to external packets",
		"!", "-o", "antrea-gw0",
		"-m", "mark", "--mark", fmt.Sprintf("%#08x/%#08x", 10, types.SNATIPMarkMask),
		"-j", iptables.SNATTarget, "--to", "1.1.1.1",
	}).Do(func(iptables.Protocol, string, string, []string) {
		assertIPTablesMutexHeld(t, c)
	}).Return(nil)
	mockIPTables.EXPECT().InsertRule(iptables.ProtocolIPv6, iptables.NATTable, antreaPostRoutingChain, []string{
		"-m", "comment", "--comment", "Antrea: SNAT Pod to external packets",
		"!", "-o", "antrea-gw0",
		"-m", "mark", "--mark", fmt.Sprintf("%#08x/%#08x", 11, types.SNATIPMarkMask),
		"-j", iptables.SNATTarget, "--to", "fe80::e643:4bff:fe44:1",
	}).Do(func(iptables.Protocol, string, string, []string) {
		assertIPTablesMutexHeld(t, c)
	}).Return(nil)
	assert.NoError(t, c.AddSNATRule(snatIPv4, 10))
	assert.NoError(t, c.AddSNATRule(snatIPv6, 11))
	assert.Equal(t, map[uint32]net.IP{10: snatIPv4, 11: snatIPv6}, getMarkToSNATIP(c))

	insertErr := fmt.Errorf("insert failed")
	mockIPTables.EXPECT().InsertRule(iptables.ProtocolIPv4, iptables.NATTable, antreaPostRoutingChain, []string{
		"-m", "comment", "--comment", "Antrea: SNAT Pod to external packets",
		"!", "-o", "antrea-gw0",
		"-m", "mark", "--mark", fmt.Sprintf("%#08x/%#08x", 12, types.SNATIPMarkMask),
		"-j", iptables.SNATTarget, "--to", "1.1.1.1",
	}).Return(insertErr)
	assert.ErrorIs(t, c.AddSNATRule(snatIPv4, 12), insertErr)
	assert.Equal(t, map[uint32]net.IP{10: snatIPv4, 11: snatIPv6}, getMarkToSNATIP(c))
}

func TestDeleteSNATRule(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockIPTables := iptablestest.NewMockInterface(ctrl)
	c := &Client{
		iptables:   mockIPTables,
		nodeConfig: &config.NodeConfig{GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"}},
	}
	snatIPv4 := net.ParseIP("1.1.1.1")
	snatIPv6 := net.ParseIP("fe80::e643:4bff:fe44:1")
	c.markToSNATIP.Store(uint32(10), snatIPv4)
	c.markToSNATIP.Store(uint32(11), snatIPv6)

	deleteErr := fmt.Errorf("delete failed")
	mockIPTables.EXPECT().DeleteRule(iptables.ProtocolIPv4, iptables.NATTable, antreaPostRoutingChain, []string{
		"-m", "comment", "--comment", "Antrea: SNAT Pod to external packets",
		"!", "-o", "antrea-gw0",
		"-m", "mark", "--mark", fmt.Sprintf("%#08x/%#08x", 10, types.SNATIPMarkMask),
		"-j", iptables.SNATTarget, "--to", "1.1.1.1",
	}).Return(deleteErr)
	assert.ErrorIs(t, c.DeleteSNATRule(10), deleteErr)
	assert.Equal(t, map[uint32]net.IP{10: snatIPv4, 11: snatIPv6}, getMarkToSNATIP(c))

	mockIPTables.EXPECT().DeleteRule(iptables.ProtocolIPv4, iptables.NATTable, antreaPostRoutingChain, []string{
		"-m", "comment", "--comment", "Antrea: SNAT Pod to external packets",
		"!", "-o", "antrea-gw0",
		"-m", "mark", "--mark", fmt.Sprintf("%#08x/%#08x", 10, types.SNATIPMarkMask),
		"-j", iptables.SNATTarget, "--to", "1.1.1.1",
	}).Do(func(iptables.Protocol, string, string, []string) {
		assertIPTablesMutexHeld(t, c)
	}).Return(nil)
	mockIPTables.EXPECT().DeleteRule(iptables.ProtocolIPv6, iptables.NATTable, antreaPostRoutingChain, []string{
		"-m", "comment", "--comment", "Antrea: SNAT Pod to external packets",
		"!", "-o", "antrea-gw0",
		"-m", "mark", "--mark", fmt.Sprintf("%#08x/%#08x", 11, types.SNATIPMarkMask),
		"-j", iptables.SNATTarget, "--to", "fe80::e643:4bff:fe44:1",
	}).Do(func(iptables.Protocol, string, string, []string) {
		assertIPTablesMutexHeld(t, c)
	}).Return(nil)
	assert.NoError(t, c.DeleteSNATRule(10))
	assert.NoError(t, c.DeleteSNATRule(12))
	assert.NoError(t, c.DeleteSNATRule(11))
	assert.Empty(t, getMarkToSNATIP(c))

	c.egressSNATRandomFully = true
	c.markToSNATIP.Store(uint32(10), snatIPv4)
	mockIPTables.EXPECT().DeleteRule(iptables.ProtocolIPv4, iptables.NATTable, antreaPostRoutingChain, []string{
		"-m", "comment", "--comment", "Antrea: SNAT Pod to external packets",
		"!", "-o", "antrea-gw0",
		"-m", "mark", "--mark", fmt.Sprintf("%#08x/%#08x", 10, types.SNATIPMarkMask),
		"-j", iptables.SNATTarget, "--to", "1.1.1.1", "--random-fully",
	}).Return(nil)
	assert.NoError(t, c.DeleteSNATRule(10))
	assert.Empty(t, getMarkToSNATIP(c))
}

func TestAddNodePortConfigs(t *testing.T) {
	tests := []struct {
		name              string
		nodePortAddresses []net.IP
		port              uint16
		protocol          binding.Protocol
		expectedCalls     func(ipset *ipsettest.MockInterfaceMockRecorder)
	}{
		{
			name: "ipv4 tcp",
			nodePortAddresses: []net.IP{
				net.ParseIP("1.1.1.1"),
				net.ParseIP("1.1.2.2"),
			},
			port:     30000,
			protocol: binding.ProtocolTCP,
			expectedCalls: func(ipset *ipsettest.MockInterfaceMockRecorder) {
				ipset.AddEntry(antreaNodePortIPSet, "1.1.1.1,tcp:30000")
				ipset.AddEntry(antreaNodePortIPSet, "1.1.2.2,tcp:30000")
			},
		},
		{
			name: "ipv6 udp",
			nodePortAddresses: []net.IP{
				net.ParseIP("fd00:1234:5678:dead:beaf::1"),
				net.ParseIP("fd00:1234:5678:dead:beaf::2"),
			},
			port:     30001,
			protocol: binding.ProtocolUDPv6,
			expectedCalls: func(ipset *ipsettest.MockInterfaceMockRecorder) {
				ipset.AddEntry(antreaNodePortIP6Set, "fd00:1234:5678:dead:beaf::1,udp:30001")
				ipset.AddEntry(antreaNodePortIP6Set, "fd00:1234:5678:dead:beaf::2,udp:30001")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			ipset := ipsettest.NewMockInterface(ctrl)
			c := &Client{ipset: ipset,
				serviceIPSets: map[string]*sync.Map{
					antreaNodePortIPSet:  {},
					antreaNodePortIP6Set: {},
				}}
			tt.expectedCalls(ipset.EXPECT())
			assert.NoError(t, c.AddNodePortConfigs(tt.nodePortAddresses, tt.port, tt.protocol))
		})
	}
}

func TestDeleteNodePortConfigs(t *testing.T) {
	tests := []struct {
		name              string
		nodePortAddresses []net.IP
		port              uint16
		protocol          binding.Protocol
		expectedCalls     func(ipset *ipsettest.MockInterfaceMockRecorder)
	}{
		{
			name: "ipv4 tcp",
			nodePortAddresses: []net.IP{
				net.ParseIP("1.1.1.1"),
				net.ParseIP("1.1.2.2"),
			},
			port:     30000,
			protocol: binding.ProtocolTCP,
			expectedCalls: func(ipset *ipsettest.MockInterfaceMockRecorder) {
				ipset.DelEntry(antreaNodePortIPSet, "1.1.1.1,tcp:30000")
				ipset.DelEntry(antreaNodePortIPSet, "1.1.2.2,tcp:30000")
			},
		},
		{
			name: "ipv6 udp",
			nodePortAddresses: []net.IP{
				net.ParseIP("fd00:1234:5678:dead:beaf::1"),
				net.ParseIP("fd00:1234:5678:dead:beaf::2"),
			},
			port:     30001,
			protocol: binding.ProtocolUDPv6,
			expectedCalls: func(ipset *ipsettest.MockInterfaceMockRecorder) {
				ipset.DelEntry(antreaNodePortIP6Set, "fd00:1234:5678:dead:beaf::1,udp:30001")
				ipset.DelEntry(antreaNodePortIP6Set, "fd00:1234:5678:dead:beaf::2,udp:30001")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			ipset := ipsettest.NewMockInterface(ctrl)
			c := &Client{ipset: ipset, serviceIPSets: serviceIPSets}
			tt.expectedCalls(ipset.EXPECT())
			assert.NoError(t, c.DeleteNodePortConfigs(tt.nodePortAddresses, tt.port, tt.protocol))
		})
	}
}

func TestAddNodePortConfigsNFTablesMode(t *testing.T) {
	tests := []struct {
		name              string
		nodePortAddresses []net.IP
		port              uint16
		enableIPv4        bool
		enableIPv6        bool
		protocol          binding.Protocol
		expectedElements  []*knftables.Element
	}{
		{
			name: "ipv4 tcp",
			nodePortAddresses: []net.IP{
				net.ParseIP("1.1.1.1"),
				net.ParseIP("1.1.2.2"),
			},
			port:       30000,
			enableIPv4: true,
			protocol:   binding.ProtocolTCP,
			expectedElements: []*knftables.Element{
				{
					Set: antreaNFTablesSetNodePort,
					Key: []string{"1.1.1.1 . tcp . 30000"},
				},
				{
					Set: antreaNFTablesSetNodePort,
					Key: []string{"1.1.2.2 . tcp . 30000"},
				},
			},
		},
		{
			name: "ipv6 udp",
			nodePortAddresses: []net.IP{
				net.ParseIP("fd00:1234:5678:dead:beaf::1"),
				net.ParseIP("fd00:1234:5678:dead:beaf::2"),
			},
			port:       30001,
			enableIPv6: true,
			protocol:   binding.ProtocolUDPv6,
			expectedElements: []*knftables.Element{
				{
					Set: antreaNFTablesSetNodePort6,
					Key: []string{"fd00:1234:5678:dead:beaf::1 . udp . 30001"},
				},
				{
					Set: antreaNFTablesSetNodePort6,
					Key: []string{"fd00:1234:5678:dead:beaf::2 . udp . 30001"},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nftables, err := newMockNFTables(tt.enableIPv4, tt.enableIPv6)
			require.NoError(t, err)
			c := &Client{
				nftables: nftables,
				serviceNFTablesSets: map[string]*sync.Map{
					antreaNFTablesSetExternalIP:  {},
					antreaNFTablesSetExternalIP6: {},
					antreaNFTablesSetNodePort:    {},
					antreaNFTablesSetNodePort6:   {},
				},
				hostNetworkNFTables: true,
				proxyAll:            true,
			}
			require.NoError(t, c.syncNFTables(context.TODO()))
			require.NoError(t, c.AddNodePortConfigs(tt.nodePortAddresses, tt.port, tt.protocol))
			for _, nft := range c.nftables.All() {
				nftablesSet := getNodePortNFTablesSet(tt.enableIPv6)

				gotElements, err := nft.ListElements(context.TODO(), "set", nftablesSet)
				require.NoError(t, err)
				assert.ElementsMatch(t, tt.expectedElements, gotElements)

				_, ok := c.serviceNFTablesSets[nftablesSet].Load(fmt.Sprintf("%s-%d", tt.protocol, tt.port))
				assert.True(t, ok)
			}
		})
	}
}

func TestDeleteNodePortConfigsNFTablesMode(t *testing.T) {
	tests := []struct {
		name              string
		nodePortAddresses []net.IP
		port              uint16
		enableIPv4        bool
		enableIPv6        bool
		protocol          binding.Protocol
		existingElements  []*knftables.Element
	}{
		{
			name: "ipv4 tcp",
			nodePortAddresses: []net.IP{
				net.ParseIP("1.1.1.1"),
				net.ParseIP("1.1.2.2"),
			},
			port:       30000,
			enableIPv4: true,
			protocol:   binding.ProtocolTCP,
			existingElements: []*knftables.Element{
				{
					Set: antreaNFTablesSetNodePort,
					Key: []string{"1.1.1.1 . tcp . 30000"},
				},
				{
					Set: antreaNFTablesSetNodePort,
					Key: []string{"1.1.2.2 . tcp . 30000"},
				},
			},
		},
		{
			name: "ipv6 udp",
			nodePortAddresses: []net.IP{
				net.ParseIP("fd00:1234:5678:dead:beaf::1"),
				net.ParseIP("fd00:1234:5678:dead:beaf::2"),
			},
			port:       30001,
			enableIPv6: true,
			protocol:   binding.ProtocolUDPv6,
			existingElements: []*knftables.Element{
				{
					Set: antreaNFTablesSetNodePort6,
					Key: []string{"fd00:1234:5678:dead:beaf::1 . udp . 30001"},
				},
				{
					Set: antreaNFTablesSetNodePort6,
					Key: []string{"fd00:1234:5678:dead:beaf::2 . udp . 30001"},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nftables, err := newMockNFTables(tt.enableIPv4, tt.enableIPv6)
			require.NoError(t, err)
			c := &Client{
				nftables: nftables,
				serviceNFTablesSets: map[string]*sync.Map{
					antreaNFTablesSetExternalIP:  {},
					antreaNFTablesSetExternalIP6: {},
					antreaNFTablesSetNodePort:    {},
					antreaNFTablesSetNodePort6:   {},
				},
				hostNetworkNFTables: true,
				proxyAll:            true,
			}
			c.serviceNFTablesSets[getNodePortNFTablesSet(tt.enableIPv6)].Store(strconv.Itoa(int(tt.port)), tt.existingElements)

			require.NoError(t, c.syncNFTables(context.TODO()))
			require.NoError(t, c.DeleteNodePortConfigs(tt.nodePortAddresses, tt.port, tt.protocol))
			for _, nft := range c.nftables.All() {
				nftablesSet := getNodePortNFTablesSet(tt.enableIPv6)

				gotElements, err := nft.ListElements(context.TODO(), "set", getNodePortNFTablesSet(tt.enableIPv6))
				require.NoError(t, err)
				assert.ElementsMatch(t, []*knftables.Element{}, gotElements)

				_, ok := c.serviceNFTablesSets[nftablesSet].Load(fmt.Sprintf("%s-%d", tt.protocol, tt.port))
				require.False(t, ok)
			}
		})
	}
}

func TestAddServiceCIDRRoute(t *testing.T) {
	_, serviceIPv4CIDR1, _ := net.ParseCIDR("10.96.0.1/32")
	_, serviceIPv4CIDR2, _ := net.ParseCIDR("10.96.0.0/28")
	_, serviceIPv6CIDR1, _ := net.ParseCIDR("fd00:1234:5678:dead:beaf::1/128")
	_, serviceIPv6CIDR2, _ := net.ParseCIDR("fd00:1234:5678:dead:beaf::/124")
	nodeConfig := &config.NodeConfig{GatewayConfig: &config.GatewayConfig{LinkIndex: 10}}
	tests := []struct {
		name               string
		curServiceIPv4CIDR *net.IPNet
		curServiceIPv6CIDR *net.IPNet
		newServiceIPv4CIDR *net.IPNet
		newServiceIPv6CIDR *net.IPNet
		expectedCalls      func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:               "Add route for Service IPv4 CIDR",
			curServiceIPv4CIDR: nil,
			newServiceIPv4CIDR: serviceIPv4CIDR1,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("10.96.0.1").To4(), Mask: net.CIDRMask(32, 32)},
					Gw:        config.VirtualServiceIPv4,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
				mockNetlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{
					{Dst: ip.MustParseCIDR("10.96.0.0/24"), Gw: config.VirtualServiceIPv4},
				}, nil)
				mockNetlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{}, nil)
				mockNetlink.RouteDel(&netlink.Route{
					Dst: ip.MustParseCIDR("10.96.0.0/24"), Gw: config.VirtualServiceIPv4,
				})
			},
		},
		{
			name:               "Add route for Service IPv4 CIDR and clean up stale routes",
			curServiceIPv4CIDR: nil,
			newServiceIPv4CIDR: ip.MustParseCIDR("10.96.0.0/28"),
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("10.96.0.0").To4(), Mask: net.CIDRMask(28, 32)},
					Gw:        config.VirtualServiceIPv4,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
				mockNetlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{
					{Dst: ip.MustParseCIDR("10.96.0.0/24"), Gw: config.VirtualServiceIPv4},
					{Dst: ip.MustParseCIDR("10.96.0.0/30"), Gw: config.VirtualServiceIPv4},
				}, nil)
				mockNetlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{}, nil)
				mockNetlink.RouteDel(&netlink.Route{
					Dst: ip.MustParseCIDR("10.96.0.0/24"), Gw: config.VirtualServiceIPv4,
				})
				mockNetlink.RouteDel(&netlink.Route{
					Dst: ip.MustParseCIDR("10.96.0.0/30"), Gw: config.VirtualServiceIPv4,
				})
			},
		},
		{
			name:               "Update route for Service IPv4 CIDR",
			curServiceIPv4CIDR: serviceIPv4CIDR1,
			newServiceIPv4CIDR: serviceIPv4CIDR2,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("10.96.0.0").To4(), Mask: net.CIDRMask(28, 32)},
					Gw:        config.VirtualServiceIPv4,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
				mockNetlink.RouteDel(&netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("10.96.0.1").To4(), Mask: net.CIDRMask(32, 32)},
					Gw:        config.VirtualServiceIPv4,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
			},
		},
		{
			name:               "Add route for Service IPv6 CIDR",
			curServiceIPv6CIDR: nil,
			newServiceIPv6CIDR: serviceIPv6CIDR1,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("fd00:1234:5678:dead:beaf::1"), Mask: net.CIDRMask(128, 128)},
					Gw:        config.VirtualServiceIPv6,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
				mockNetlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{}, nil)
				mockNetlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{LinkIndex: 10}, netlink.RT_FILTER_OIF).Return([]netlink.Route{
					{Dst: ip.MustParseCIDR("fd00:1234:5678:dead:beaf::/80"), Gw: config.VirtualServiceIPv6},
				}, nil)
				mockNetlink.RouteDel(&netlink.Route{
					Dst: ip.MustParseCIDR("fd00:1234:5678:dead:beaf::/80"), Gw: config.VirtualServiceIPv6,
				})
			},
		},
		{
			name:               "Update route for Service IPv6 CIDR",
			curServiceIPv6CIDR: serviceIPv6CIDR1,
			newServiceIPv6CIDR: serviceIPv6CIDR2,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("fd00:1234:5678:dead:beaf::"), Mask: net.CIDRMask(124, 128)},
					Gw:        config.VirtualServiceIPv6,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
				mockNetlink.RouteDel(&netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("fd00:1234:5678:dead:beaf::1"), Mask: net.CIDRMask(128, 128)},
					Gw:        config.VirtualServiceIPv6,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			c := &Client{
				netlink:    mockNetlink,
				nodeConfig: nodeConfig,
			}
			tt.expectedCalls(mockNetlink.EXPECT())

			if tt.curServiceIPv4CIDR != nil {
				c.serviceRoutes.Store(serviceIPv4CIDRKey, &netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("10.96.0.1").To4(), Mask: net.CIDRMask(32, 32)},
					Gw:        config.VirtualServiceIPv4,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
			}
			if tt.curServiceIPv6CIDR != nil {
				c.serviceRoutes.Store(serviceIPv6CIDRKey, &netlink.Route{
					Dst:       &net.IPNet{IP: net.ParseIP("fd00:1234:5678:dead:beaf::1"), Mask: net.CIDRMask(128, 128)},
					Gw:        config.VirtualServiceIPv6,
					Scope:     netlink.SCOPE_UNIVERSE,
					LinkIndex: 10,
				})
			}

			if tt.newServiceIPv4CIDR != nil {
				assert.NoError(t, c.addServiceCIDRRoute(tt.newServiceIPv4CIDR))
			}
			if tt.newServiceIPv6CIDR != nil {
				assert.NoError(t, c.addServiceCIDRRoute(tt.newServiceIPv6CIDR))
			}
		})
	}
}

func TestAddExternalIPConfigs(t *testing.T) {
	tests := []struct {
		name                                string
		svcToExternalIPs                    map[string][]string
		expectedCalls                       func(mockNetlink *netlinktest.MockInterfaceMockRecorder, mockIPSet *ipsettest.MockInterfaceMockRecorder)
		expectedServiceExternalIPReferences map[string]sets.Set[string]
	}{
		{
			name: "IPv4",
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv4Addr1},
				"svc2": {externalIPv4Addr2},
				"svc3": {externalIPv4Addr1, externalIPv4Addr2},
			},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder, mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(ipv4Route1)
				mockNetlink.RouteReplace(ipv4Route2)
				mockIPSet.AddEntry(antreaExternalIPIPSet, externalIPv4Addr1)
				mockIPSet.AddEntry(antreaExternalIPIPSet, externalIPv4Addr2)
			},
			expectedServiceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv4Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv4Addr2: sets.New[string]("svc2", "svc3"),
			},
		},
		{
			name: "IPv6",
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv6Addr1},
				"svc2": {externalIPv6Addr2},
				"svc3": {externalIPv6Addr1, externalIPv6Addr2},
			},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder, mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(ipv6Route1)
				mockNetlink.RouteReplace(ipv6Route2)
				mockIPSet.AddEntry(antreaExternalIPIP6Set, externalIPv6Addr1)
				mockIPSet.AddEntry(antreaExternalIPIP6Set, externalIPv6Addr2)
			},
			expectedServiceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv6Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv6Addr2: sets.New[string]("svc2", "svc3"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			c := &Client{
				ipset:                       mockIPSet,
				netlink:                     mockNetlink,
				nodeConfig:                  nodeConfig,
				serviceExternalIPReferences: make(map[string]sets.Set[string]),
				serviceIPSets: map[string]*sync.Map{
					antreaExternalIPIPSet:  {},
					antreaExternalIPIP6Set: {},
				},
			}
			tt.expectedCalls(mockNetlink.EXPECT(), mockIPSet.EXPECT())

			for svcInfo, externalIPs := range tt.svcToExternalIPs {
				for _, externalIP := range externalIPs {
					assert.NoError(t, c.AddExternalIPConfigs(svcInfo, net.ParseIP(externalIP)))
				}
			}
			assert.Equal(t, tt.expectedServiceExternalIPReferences, c.serviceExternalIPReferences)
		})
	}
}

func TestDeleteExternalIPRoute(t *testing.T) {
	tests := []struct {
		name                        string
		svcToExternalIPs            map[string][]string
		serviceRoutes               map[string]*netlink.Route
		serviceExternalIPReferences map[string]sets.Set[string]
		externalIPs                 []string
		expectedCalls               func(mockNetlink *netlinktest.MockInterfaceMockRecorder, mockIPSet *ipsettest.MockInterfaceMockRecorder)
	}{
		{
			name: "IPv4",
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv4Addr1},
				"svc2": {externalIPv4Addr2},
				"svc3": {externalIPv4Addr1, externalIPv4Addr2},
			},
			serviceRoutes: map[string]*netlink.Route{
				externalIPv4Addr1: ipv4Route1,
				externalIPv4Addr2: ipv4Route2,
			},
			serviceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv4Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv4Addr2: sets.New[string]("svc2", "svc3"),
			},
			externalIPs: []string{externalIPv4Addr1, externalIPv4Addr2},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder, mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockNetlink.RouteDel(ipv4Route1)
				mockNetlink.RouteDel(ipv4Route2)
				mockIPSet.DelEntry(antreaExternalIPIPSet, externalIPv4Addr1)
				mockIPSet.DelEntry(antreaExternalIPIPSet, externalIPv4Addr2)
			},
		},
		{
			name: "IPv6",
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv6Addr1},
				"svc2": {externalIPv6Addr2},
				"svc3": {externalIPv6Addr1, externalIPv6Addr2},
			},
			serviceRoutes: map[string]*netlink.Route{
				externalIPv6Addr1: ipv6Route1,
				externalIPv6Addr2: ipv6Route2,
			},
			serviceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv6Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv6Addr2: sets.New[string]("svc2", "svc3"),
			},
			externalIPs: []string{externalIPv6Addr1, externalIPv6Addr2},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder, mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockNetlink.RouteDel(ipv6Route1)
				mockNetlink.RouteDel(ipv6Route2)
				mockIPSet.DelEntry(antreaExternalIPIP6Set, externalIPv6Addr1)
				mockIPSet.DelEntry(antreaExternalIPIP6Set, externalIPv6Addr2)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			c := &Client{
				ipset:                       mockIPSet,
				netlink:                     mockNetlink,
				nodeConfig:                  nodeConfig,
				serviceExternalIPReferences: tt.serviceExternalIPReferences,
				serviceIPSets: map[string]*sync.Map{
					antreaExternalIPIPSet:  {},
					antreaExternalIPIP6Set: {},
				},
			}
			for ipStr, route := range tt.serviceRoutes {
				c.serviceRoutes.Store(ipStr, route)
				if utilnet.IsIPv6String(ipStr) {
					c.serviceIPSets[antreaExternalIPIP6Set].Store(ipStr, struct{}{})
				} else {
					c.serviceIPSets[antreaExternalIPIPSet].Store(ipStr, struct{}{})
				}
			}

			tt.expectedCalls(mockNetlink.EXPECT(), mockIPSet.EXPECT())
			for svcInfo, externalIPs := range tt.svcToExternalIPs {
				for _, externalIP := range externalIPs {
					assert.NoError(t, c.DeleteExternalIPConfigs(svcInfo, net.ParseIP(externalIP)))
				}
			}
			assert.Equal(t, make(map[string]sets.Set[string]), c.serviceExternalIPReferences)
		})
	}
}

func TestAddExternalIPConfigsNFTablesMode(t *testing.T) {
	tests := []struct {
		name                                string
		enableIPv4                          bool
		enableIPv6                          bool
		svcToExternalIPs                    map[string][]string
		expectedCalls                       func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		expectedServiceExternalIPReferences map[string]sets.Set[string]
		expectedElements                    []*knftables.Element
	}{
		{
			name:       "IPv4",
			enableIPv4: true,
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv4Addr1},
				"svc2": {externalIPv4Addr2},
				"svc3": {externalIPv4Addr1, externalIPv4Addr2},
			},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(ipv4Route1)
				mockNetlink.RouteReplace(ipv4Route2)
			},
			expectedServiceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv4Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv4Addr2: sets.New[string]("svc2", "svc3"),
			},
			expectedElements: []*knftables.Element{
				{
					Set: antreaNFTablesSetExternalIP,
					Key: []string{externalIPv4Addr1},
				},
				{
					Set: antreaNFTablesSetExternalIP,
					Key: []string{externalIPv4Addr2},
				},
			},
		},
		{
			name:       "IPv6",
			enableIPv6: true,
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv6Addr1},
				"svc2": {externalIPv6Addr2},
				"svc3": {externalIPv6Addr1, externalIPv6Addr2},
			},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(ipv6Route1)
				mockNetlink.RouteReplace(ipv6Route2)
			},
			expectedServiceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv6Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv6Addr2: sets.New[string]("svc2", "svc3"),
			},
			expectedElements: []*knftables.Element{
				{
					Set: antreaNFTablesSetExternalIP6,
					Key: []string{externalIPv6Addr1},
				},
				{
					Set: antreaNFTablesSetExternalIP6,
					Key: []string{externalIPv6Addr2},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			nftables, err := newMockNFTables(tt.enableIPv4, tt.enableIPv6)
			require.NoError(t, err)
			c := &Client{
				nftables:                    nftables,
				netlink:                     mockNetlink,
				nodeConfig:                  nodeConfig,
				serviceExternalIPReferences: make(map[string]sets.Set[string]),
				serviceNFTablesSets: map[string]*sync.Map{
					antreaNFTablesSetExternalIP:  {},
					antreaNFTablesSetExternalIP6: {},
					antreaNFTablesSetNodePort:    {},
					antreaNFTablesSetNodePort6:   {},
				},
				hostNetworkNFTables: true,
				proxyAll:            true,
			}
			require.NoError(t, c.syncNFTables(context.TODO()))
			tt.expectedCalls(mockNetlink.EXPECT())

			for svcInfo, externalIPs := range tt.svcToExternalIPs {
				for _, externalIP := range externalIPs {
					assert.NoError(t, c.AddExternalIPConfigs(svcInfo, net.ParseIP(externalIP)))
				}
			}
			assert.Equal(t, tt.expectedServiceExternalIPReferences, c.serviceExternalIPReferences)
			for _, nft := range c.nftables.All() {
				gotElements, err := nft.ListElements(context.TODO(), "set", getExternalIPNFTablesSet(tt.enableIPv6))
				require.NoError(t, err)
				assert.ElementsMatch(t, tt.expectedElements, gotElements)
			}
		})
	}
}

func TestDeleteExternalIPRouteNFTablesMode(t *testing.T) {
	tests := []struct {
		name                        string
		enableIPv4                  bool
		enableIPv6                  bool
		svcToExternalIPs            map[string][]string
		serviceRoutes               map[string]*netlink.Route
		serviceExternalIPReferences map[string]sets.Set[string]
		externalIPs                 []string
		expectedCalls               func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:       "IPv4",
			enableIPv4: true,
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv4Addr1},
				"svc2": {externalIPv4Addr2},
				"svc3": {externalIPv4Addr1, externalIPv4Addr2},
			},
			serviceRoutes: map[string]*netlink.Route{
				externalIPv4Addr1: ipv4Route1,
				externalIPv4Addr2: ipv4Route2,
			},
			serviceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv4Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv4Addr2: sets.New[string]("svc2", "svc3"),
			},
			externalIPs: []string{externalIPv4Addr1, externalIPv4Addr2},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteDel(ipv4Route1)
				mockNetlink.RouteDel(ipv4Route2)
			},
		},
		{
			name:       "IPv6",
			enableIPv6: true,
			svcToExternalIPs: map[string][]string{
				"svc1": {externalIPv6Addr1},
				"svc2": {externalIPv6Addr2},
				"svc3": {externalIPv6Addr1, externalIPv6Addr2},
			},
			serviceRoutes: map[string]*netlink.Route{
				externalIPv6Addr1: ipv6Route1,
				externalIPv6Addr2: ipv6Route2,
			},
			serviceExternalIPReferences: map[string]sets.Set[string]{
				externalIPv6Addr1: sets.New[string]("svc1", "svc3"),
				externalIPv6Addr2: sets.New[string]("svc2", "svc3"),
			},
			externalIPs: []string{externalIPv6Addr1, externalIPv6Addr2},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteDel(ipv6Route1)
				mockNetlink.RouteDel(ipv6Route2)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			nftables, err := newMockNFTables(tt.enableIPv4, tt.enableIPv6)
			require.NoError(t, err)
			c := &Client{
				nftables:                    nftables,
				netlink:                     mockNetlink,
				nodeConfig:                  nodeConfig,
				serviceExternalIPReferences: tt.serviceExternalIPReferences,
				serviceNFTablesSets: map[string]*sync.Map{
					antreaNFTablesSetExternalIP:  {},
					antreaNFTablesSetExternalIP6: {},
					antreaNFTablesSetNodePort:    {},
					antreaNFTablesSetNodePort6:   {},
				},
				hostNetworkNFTables: true,
				proxyAll:            true,
			}
			for ipStr, route := range tt.serviceRoutes {
				c.serviceRoutes.Store(ipStr, route)
				if utilnet.IsIPv6String(ipStr) {
					c.serviceNFTablesSets[antreaNFTablesSetExternalIP6].Store(ipStr, []*knftables.Element{{
						Set: antreaNFTablesSetExternalIP6,
						Key: []string{ipStr},
					}})
				} else {
					c.serviceNFTablesSets[antreaNFTablesSetExternalIP].Store(ipStr, []*knftables.Element{{
						Set: antreaNFTablesSetExternalIP,
						Key: []string{ipStr},
					}})
				}
			}
			require.NoError(t, c.syncNFTables(context.TODO()))
			tt.expectedCalls(mockNetlink.EXPECT())

			for svcInfo, externalIPs := range tt.svcToExternalIPs {
				for _, externalIP := range externalIPs {
					assert.NoError(t, c.DeleteExternalIPConfigs(svcInfo, net.ParseIP(externalIP)))
				}
			}
			assert.Equal(t, make(map[string]sets.Set[string]), c.serviceExternalIPReferences)
			for _, nft := range c.nftables.All() {
				gotElements, err := nft.ListElements(context.TODO(), "set", getExternalIPNFTablesSet(tt.enableIPv6))
				require.NoError(t, err)
				assert.ElementsMatch(t, []*knftables.Element{}, gotElements)
			}
		})
	}
}

func TestExternalIPConfigsConcurrentAccess(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockNetlink := netlinktest.NewMockInterface(ctrl)
	mockIPSet := ipsettest.NewMockInterface(ctrl)
	c := &Client{
		ipset:                       mockIPSet,
		netlink:                     mockNetlink,
		nodeConfig:                  nodeConfig,
		serviceExternalIPReferences: make(map[string]sets.Set[string]),
		serviceIPSets: map[string]*sync.Map{
			antreaExternalIPIPSet:  {},
			antreaExternalIPIP6Set: {},
		},
	}

	const workers = 32
	ipv4 := net.ParseIP(externalIPv4Addr1)
	ipv6 := net.ParseIP(externalIPv6Addr1)

	mockNetlink.EXPECT().RouteReplace(ipv4Route1)
	mockNetlink.EXPECT().RouteReplace(ipv6Route1)
	mockIPSet.EXPECT().AddEntry(antreaExternalIPIPSet, externalIPv4Addr1)
	mockIPSet.EXPECT().AddEntry(antreaExternalIPIP6Set, externalIPv6Addr1)
	mockNetlink.EXPECT().RouteDel(ipv4Route1)
	mockNetlink.EXPECT().RouteDel(ipv6Route1)
	mockIPSet.EXPECT().DelEntry(antreaExternalIPIPSet, externalIPv4Addr1)
	mockIPSet.EXPECT().DelEntry(antreaExternalIPIP6Set, externalIPv6Addr1)

	var wg sync.WaitGroup
	wg.Add(workers * 2)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			assert.NoError(t, c.AddExternalIPConfigs(fmt.Sprintf("svc-v4-%d", id), ipv4))
		}(i)
		go func(id int) {
			defer wg.Done()
			assert.NoError(t, c.AddExternalIPConfigs(fmt.Sprintf("svc-v6-%d", id), ipv6))
		}(i)
	}
	wg.Wait()

	expectedV4 := sets.New[string]()
	expectedV6 := sets.New[string]()
	for i := 0; i < workers; i++ {
		expectedV4.Insert(fmt.Sprintf("svc-v4-%d", i))
		expectedV6.Insert(fmt.Sprintf("svc-v6-%d", i))
	}
	assert.Equal(t, map[string]sets.Set[string]{
		externalIPv4Addr1: expectedV4,
		externalIPv6Addr1: expectedV6,
	}, c.serviceExternalIPReferences)

	wg.Add(workers * 2)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			assert.NoError(t, c.DeleteExternalIPConfigs(fmt.Sprintf("svc-v4-%d", id), ipv4))
		}(i)
		go func(id int) {
			defer wg.Done()
			assert.NoError(t, c.DeleteExternalIPConfigs(fmt.Sprintf("svc-v6-%d", id), ipv6))
		}(i)
	}
	wg.Wait()
	assert.Empty(t, c.serviceExternalIPReferences)
}

func TestAddLocalAntreaFlexibleIPAMPodRule(t *testing.T) {
	tests := []struct {
		name                  string
		nodeConfig            *config.NodeConfig
		connectUplinkToBridge bool
		podAddresses          []net.IP
		expectedCalls         func(mockIPSet *ipsettest.MockInterfaceMockRecorder)
	}{
		{
			name: "connectUplinkToBridge=false",
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("1.1.1.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("aabb::/64"),
			},
			connectUplinkToBridge: false,
			podAddresses:          []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("aabb::1")},
			expectedCalls:         func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {},
		},
		{
			name: "connectUplinkToBridge=true,nodeIPAMPod",
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("1.1.1.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("aabb::/64"),
			},
			connectUplinkToBridge: false,
			podAddresses:          []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("aabb::1")},
			expectedCalls:         func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {},
		},
		{
			name: "connectUplinkToBridge=true,antreaIPAMPod",
			nodeConfig: &config.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("1.1.1.0/24"),
				PodIPv6CIDR: ip.MustParseCIDR("aabb::/64"),
			},
			connectUplinkToBridge: true,
			podAddresses:          []net.IP{net.ParseIP("1.1.2.1"), net.ParseIP("aabc::1")},
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(localAntreaFlexibleIPAMPodIPSet, "1.1.2.1")
				mockIPSet.AddEntry(localAntreaFlexibleIPAMPodIP6Set, "aabc::1")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			c := &Client{
				ipset:                 mockIPSet,
				nodeConfig:            tt.nodeConfig,
				connectUplinkToBridge: tt.connectUplinkToBridge,
			}
			tt.expectedCalls(mockIPSet.EXPECT())

			assert.NoError(t, c.AddLocalAntreaFlexibleIPAMPodRule(tt.podAddresses))
		})
	}
}

func TestDeleteLocalAntreaFlexibleIPAMPodRule(t *testing.T) {
	nodeConfig := &config.NodeConfig{GatewayConfig: &config.GatewayConfig{LinkIndex: 10}}
	tests := []struct {
		name                  string
		connectUplinkToBridge bool
		podAddresses          []net.IP
		expectedCalls         func(mockIPSet *ipsettest.MockInterfaceMockRecorder)
	}{
		{
			name:                  "connectUplinkToBridge=false",
			connectUplinkToBridge: false,
			podAddresses:          []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("aabb::1")},
			expectedCalls:         func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {},
		},
		{
			name:                  "connectUplinkToBridge=true",
			connectUplinkToBridge: true,
			podAddresses:          []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("aabb::1")},
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.DelEntry(localAntreaFlexibleIPAMPodIPSet, "1.1.1.1")
				mockIPSet.DelEntry(localAntreaFlexibleIPAMPodIP6Set, "aabb::1")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			c := &Client{
				ipset:                 mockIPSet,
				nodeConfig:            nodeConfig,
				connectUplinkToBridge: tt.connectUplinkToBridge,
			}
			tt.expectedCalls(mockIPSet.EXPECT())

			assert.NoError(t, c.DeleteLocalAntreaFlexibleIPAMPodRule(tt.podAddresses))
		})
	}
}

func TestAddAndDeleteNodeIP(t *testing.T) {
	tests := []struct {
		name             string
		multicastEnabled bool
		networkConfig    *config.NetworkConfig
		podCIDR          *net.IPNet
		nodeIP           net.IP
		expectedCalls    func(mockIPSet *ipsettest.MockInterfaceMockRecorder)
	}{
		{
			name:             "IPv4",
			multicastEnabled: true,
			networkConfig:    &config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeEncap},
			podCIDR:          ip.MustParseCIDR("192.168.0.0/24"),
			nodeIP:           net.ParseIP("1.1.1.1"),
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(clusterNodeIPSet, "1.1.1.1")
				mockIPSet.DelEntry(clusterNodeIPSet, "1.1.1.1")
			},
		},
		{
			name:             "IPv6",
			multicastEnabled: true,
			networkConfig:    &config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeEncap},
			podCIDR:          ip.MustParseCIDR("1122:3344::/80"),
			nodeIP:           net.ParseIP("aabb:ccdd::1"),
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.AddEntry(clusterNodeIP6Set, "aabb:ccdd::1")
				mockIPSet.DelEntry(clusterNodeIP6Set, "aabb:ccdd::1")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			c := &Client{
				ipset:            mockIPSet,
				networkConfig:    tt.networkConfig,
				multicastEnabled: tt.multicastEnabled,
			}
			tt.expectedCalls(mockIPSet.EXPECT())

			ipv6 := tt.nodeIP.To4() == nil
			assert.NoError(t, c.addNodeIP(tt.podCIDR, tt.nodeIP))
			var exists bool
			if ipv6 {
				_, exists = c.clusterNodeIP6s.Load(tt.podCIDR.String())
			} else {
				_, exists = c.clusterNodeIPs.Load(tt.podCIDR.String())
			}
			assert.True(t, exists)

			assert.NoError(t, c.deleteNodeIP(tt.podCIDR))
			if ipv6 {
				_, exists = c.clusterNodeIP6s.Load(tt.podCIDR.String())
			} else {
				_, exists = c.clusterNodeIPs.Load(tt.podCIDR.String())
			}
			assert.False(t, exists)
		})
	}
}

func TestEgressRoutes(t *testing.T) {
	tests := []struct {
		name          string
		tableID       uint32
		dev           int
		gateway       net.IP
		prefixLength  int
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:         "IPv4",
			tableID:      101,
			dev:          10,
			gateway:      net.ParseIP("1.1.1.1"),
			prefixLength: 24,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{Dst: ip.MustParseCIDR("1.1.1.0/24"), Scope: netlink.SCOPE_LINK, LinkIndex: 10, Table: 101})
				mockNetlink.RouteReplace(&netlink.Route{Gw: net.ParseIP("1.1.1.1"), LinkIndex: 10, Table: 101})

				mockNetlink.RouteDel(&netlink.Route{Dst: ip.MustParseCIDR("1.1.1.0/24"), Scope: netlink.SCOPE_LINK, LinkIndex: 10, Table: 101})
				mockNetlink.RouteDel(&netlink.Route{Gw: net.ParseIP("1.1.1.1"), LinkIndex: 10, Table: 101})
			},
		},
		{
			name:         "IPv6",
			tableID:      102,
			dev:          11,
			gateway:      net.ParseIP("1122:3344::5566"),
			prefixLength: 80,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteReplace(&netlink.Route{Dst: ip.MustParseCIDR("1122:3344::/80"), Scope: netlink.SCOPE_LINK, LinkIndex: 11, Table: 102})
				mockNetlink.RouteReplace(&netlink.Route{Gw: net.ParseIP("1122:3344::5566"), LinkIndex: 11, Table: 102})

				mockNetlink.RouteDel(&netlink.Route{Dst: ip.MustParseCIDR("1122:3344::/80"), Scope: netlink.SCOPE_LINK, LinkIndex: 11, Table: 102})
				mockNetlink.RouteDel(&netlink.Route{Gw: net.ParseIP("1122:3344::5566"), LinkIndex: 11, Table: 102})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			c := &Client{
				netlink:    mockNetlink,
				nodeConfig: nodeConfig,
			}
			tt.expectedCalls(mockNetlink.EXPECT())

			assert.NoError(t, c.AddEgressRoutes(tt.tableID, tt.dev, tt.gateway, tt.prefixLength))
			assert.NoError(t, c.DeleteEgressRoutes(tt.tableID))
			c.egressRoutes.Range(func(key, value any) bool {
				t.Errorf("The egressRoutes should be empty but contains %v:%v", key, value)
				return true
			})
		})
	}
}

func TestEgressRule(t *testing.T) {
	tests := []struct {
		name          string
		tableID       uint32
		mark          uint32
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:    "normal",
			tableID: 101,
			mark:    1,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				rule := netlink.NewRule()
				rule.Table = 101
				rule.Mark = 1
				rule.Mask = ptr.To(types.SNATIPMarkMask)
				rule.Family = netlink.FAMILY_V4
				mockNetlink.RuleAdd(rule)
				mockNetlink.RuleDel(rule)
			},
		},
		{
			name:    "not found",
			tableID: 101,
			mark:    1,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				rule := netlink.NewRule()
				rule.Table = 101
				rule.Mark = 1
				rule.Mask = ptr.To(types.SNATIPMarkMask)
				rule.Family = netlink.FAMILY_V4
				mockNetlink.RuleAdd(rule)
				mockNetlink.RuleDel(rule).Return(fmt.Errorf("no such process"))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			c := &Client{
				netlink:    mockNetlink,
				nodeConfig: nodeConfig,
			}
			tt.expectedCalls(mockNetlink.EXPECT())

			assert.NoError(t, c.AddEgressRule(tt.tableID, tt.mark, false))
			assert.NoError(t, c.DeleteEgressRule(tt.tableID, tt.mark, false))
		})
	}
}

func TestAddAndDeleteNodeNetworkPolicyIPSet(t *testing.T) {
	ipv4SetName := "TEST-IPSET-4"
	ipv4Net1 := "1.1.1.1/32"
	ipv4Net2 := "2.2.2.2/32"
	ipv4Net3 := "3.3.3.3/32"
	ipv6SetName := "TEST-IPSET-6"
	ipv6Net1 := "fec0::1111/128"
	ipv6Net2 := "fec0::2222/128"
	ipv6Net3 := "fec0::3333/128"

	listErr := fmt.Errorf("list entries failed")
	tests := []struct {
		name             string
		ipsetName        string
		prevIPSetEntries sets.Set[string]
		curIPSetEntries  sets.Set[string]
		isIPv6           bool
		expectedCalls    func(mockIPSet *ipsettest.MockInterfaceMockRecorder)
		wantErr          bool
		expectedErr      error
	}{
		{
			name:            "IPv4, add an ipset and delete it",
			ipsetName:       ipv4SetName,
			curIPSetEntries: sets.New[string](ipv4Net1, ipv4Net3),
			isIPv6:          false,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv4SetName, ipset.HashNet, false).Times(1)
				mockIPSet.ListEntries(ipv4SetName).Return(nil, nil).Times(1)
				mockIPSet.AddEntry(ipv4SetName, ipv4Net1).Times(1)
				mockIPSet.AddEntry(ipv4SetName, ipv4Net3).Times(1)
				mockIPSet.DestroyIPSet(ipv4SetName).Times(1)
			},
		},
		{
			name:            "IPv4, cache miss with stale kernel entries (Agent restart)",
			ipsetName:       ipv4SetName,
			curIPSetEntries: sets.New[string](ipv4Net1, ipv4Net3),
			isIPv6:          false,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv4SetName, ipset.HashNet, false).Times(1)
				// ipset list omits /32 for single-host hash:net entries.
				mockIPSet.ListEntries(ipv4SetName).Return([]string{"1.1.1.1", "2.2.2.2"}, nil).Times(1)
				mockIPSet.AddEntry(ipv4SetName, ipv4Net3).Times(1)
				mockIPSet.DelEntry(ipv4SetName, ipv4Net2).Times(1)
				mockIPSet.DestroyIPSet(ipv4SetName).Times(1)
			},
		},
		{
			name:             "IPv4, update an ipset and delete it",
			ipsetName:        ipv4SetName,
			prevIPSetEntries: sets.New[string](ipv4Net1, ipv4Net2),
			curIPSetEntries:  sets.New[string](ipv4Net1, ipv4Net3),
			isIPv6:           false,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv4SetName, ipset.HashNet, false).Times(1)
				mockIPSet.AddEntry(ipv4SetName, ipv4Net3).Times(1)
				mockIPSet.DelEntry(ipv4SetName, ipv4Net2).Times(1)
				mockIPSet.DestroyIPSet(ipv4SetName).Times(1)
			},
		},
		{
			name:            "IPv6, add an ipset and delete it",
			ipsetName:       ipv6SetName,
			curIPSetEntries: sets.New[string](ipv6Net1, ipv6Net3),
			isIPv6:          true,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv6SetName, ipset.HashNet, true).Times(1)
				mockIPSet.ListEntries(ipv6SetName).Return(nil, nil).Times(1)
				mockIPSet.AddEntry(ipv6SetName, ipv6Net1).Times(1)
				mockIPSet.AddEntry(ipv6SetName, ipv6Net3).Times(1)
				mockIPSet.DestroyIPSet(ipv6SetName).Times(1)
			},
		},
		{
			name:            "IPv6, cache miss with stale kernel entries (Agent restart)",
			ipsetName:       ipv6SetName,
			curIPSetEntries: sets.New[string](ipv6Net1, ipv6Net3),
			isIPv6:          true,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv6SetName, ipset.HashNet, true).Times(1)
				// ipset list omits /128 for single-host hash:net entries.
				mockIPSet.ListEntries(ipv6SetName).Return([]string{"fec0::1111", "fec0::2222"}, nil).Times(1)
				mockIPSet.AddEntry(ipv6SetName, ipv6Net3).Times(1)
				mockIPSet.DelEntry(ipv6SetName, ipv6Net2).Times(1)
				mockIPSet.DestroyIPSet(ipv6SetName).Times(1)
			},
		},
		{
			name:             "IPv6, update an ipset and delete it",
			ipsetName:        ipv6SetName,
			prevIPSetEntries: sets.New[string](ipv6Net1, ipv6Net2),
			curIPSetEntries:  sets.New[string](ipv6Net1, ipv6Net3),
			isIPv6:           true,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv6SetName, ipset.HashNet, true).Times(1)
				mockIPSet.AddEntry(ipv6SetName, ipv6Net3).Times(1)
				mockIPSet.DelEntry(ipv6SetName, ipv6Net2).Times(1)
				mockIPSet.DestroyIPSet(ipv6SetName).Times(1)
			},
		},
		{
			name:      "IPv4, list entries error on cache miss",
			ipsetName: ipv4SetName,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv4SetName, ipset.HashNet, false).Times(1)
				mockIPSet.ListEntries(ipv4SetName).Return(nil, listErr).Times(1)
			},
			wantErr:     true,
			expectedErr: listErr,
		},
		{
			name:      "IPv4, invalid kernel entry on cache miss",
			ipsetName: ipv4SetName,
			expectedCalls: func(mockIPSet *ipsettest.MockInterfaceMockRecorder) {
				mockIPSet.CreateIPSet(ipv4SetName, ipset.HashNet, false).Times(1)
				mockIPSet.ListEntries(ipv4SetName).Return([]string{"invalid"}, nil).Times(1)
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPSet := ipsettest.NewMockInterface(ctrl)
			c := &Client{ipset: mockIPSet}
			tt.expectedCalls(mockIPSet.EXPECT())

			if tt.prevIPSetEntries != nil {
				if tt.isIPv6 {
					c.nodeNetworkPolicyIPSetsIPv6.Store(tt.ipsetName, tt.prevIPSetEntries)
				} else {
					c.nodeNetworkPolicyIPSetsIPv4.Store(tt.ipsetName, tt.prevIPSetEntries)
				}
			}

			err := c.AddOrUpdateNodeNetworkPolicyIPSet(tt.ipsetName, tt.curIPSetEntries, tt.isIPv6)
			if tt.wantErr {
				require.Error(t, err)
				if tt.expectedErr != nil {
					require.ErrorIs(t, err, tt.expectedErr)
				}
				var exists bool
				if tt.isIPv6 {
					_, exists = c.nodeNetworkPolicyIPSetsIPv6.Load(tt.ipsetName)
				} else {
					_, exists = c.nodeNetworkPolicyIPSetsIPv4.Load(tt.ipsetName)
				}
				assert.False(t, exists)
				return
			}
			require.NoError(t, err)
			var exists bool
			if tt.isIPv6 {
				_, exists = c.nodeNetworkPolicyIPSetsIPv6.Load(tt.ipsetName)
			} else {
				_, exists = c.nodeNetworkPolicyIPSetsIPv4.Load(tt.ipsetName)
			}
			assert.True(t, exists)

			assert.NoError(t, c.DeleteNodeNetworkPolicyIPSet(tt.ipsetName, tt.isIPv6))
			if tt.isIPv6 {
				_, exists = c.nodeNetworkPolicyIPSetsIPv6.Load(tt.ipsetName)
			} else {
				_, exists = c.nodeNetworkPolicyIPSetsIPv4.Load(tt.ipsetName)
			}
			assert.False(t, exists)
		})
	}
}

func TestAddAndDeleteNodeNetworkPolicyIPTables(t *testing.T) {
	ingressChain := config.NodeNetworkPolicyIngressRulesChain
	ingressRules := []string{
		"-A ANTREA-POL-INGRESS-RULES -p tcp --dport 80 -j ACCEPT",
	}
	svcChain := "ANTREA-POL-12619C0214FB0845"
	svcRules := []string{
		"-A ANTREA-POL-12619C0214FB0845 -p tcp --dport 80 -j ACCEPT",
		"-A ANTREA-POL-12619C0214FB0845 -p tcp --dport 443 -j ACCEPT",
	}

	tests := []struct {
		name          string
		isIPv6        bool
		expectedCalls func(mockIPTables *iptablestest.MockInterfaceMockRecorder)
		expectedRules map[string][]string
	}{
		{
			name:   "IPv4",
			isIPv6: false,
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.Restore(`*filter
:ANTREA-POL-INGRESS-RULES - [0:0]
-A ANTREA-POL-INGRESS-RULES -p tcp --dport 80 -j ACCEPT
COMMIT
`, false, false)
				mockIPTables.Restore(`*filter
:ANTREA-POL-12619C0214FB0845 - [0:0]
-A ANTREA-POL-12619C0214FB0845 -p tcp --dport 80 -j ACCEPT
-A ANTREA-POL-12619C0214FB0845 -p tcp --dport 443 -j ACCEPT
COMMIT
`, false, false)
				mockIPTables.DeleteChain(iptables.ProtocolIPv4, iptables.FilterTable, svcChain).Times(1)
				mockIPTables.Restore(`*filter
:ANTREA-POL-INGRESS-RULES - [0:0]
COMMIT
`, false, false)
			},
		},

		{
			name:   "IPv6",
			isIPv6: true,
			expectedCalls: func(mockIPTables *iptablestest.MockInterfaceMockRecorder) {
				mockIPTables.Restore(`*filter
:ANTREA-POL-INGRESS-RULES - [0:0]
-A ANTREA-POL-INGRESS-RULES -p tcp --dport 80 -j ACCEPT
COMMIT
`, false, true)
				mockIPTables.Restore(`*filter
:ANTREA-POL-12619C0214FB0845 - [0:0]
-A ANTREA-POL-12619C0214FB0845 -p tcp --dport 80 -j ACCEPT
-A ANTREA-POL-12619C0214FB0845 -p tcp --dport 443 -j ACCEPT
COMMIT
`, false, true)
				mockIPTables.DeleteChain(iptables.ProtocolIPv6, iptables.FilterTable, svcChain).Times(1)
				mockIPTables.Restore(`*filter
:ANTREA-POL-INGRESS-RULES - [0:0]
COMMIT
`, false, true)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPTables := iptablestest.NewMockInterface(ctrl)
			c := &Client{iptables: mockIPTables,
				networkConfig: &config.NetworkConfig{
					IPv4Enabled: true,
					IPv6Enabled: true,
				},
				iptablesCache: newIPTablesCache(),
			}
			c.initNodeNetworkPolicy()

			tt.expectedCalls(mockIPTables.EXPECT())

			assert.NoError(t, c.AddOrUpdateNodeNetworkPolicyIPTables([]string{ingressChain}, [][]string{ingressRules}, tt.isIPv6))
			var gotRules any
			var exists bool
			if tt.isIPv6 {
				gotRules, exists = c.iptablesCache.ipv6[featureNodeNetworkPolicy].Load(ingressChain)
			} else {
				gotRules, exists = c.iptablesCache.ipv4[featureNodeNetworkPolicy].Load(ingressChain)
			}
			assert.True(t, exists)
			assert.EqualValues(t, ingressRules, gotRules)

			assert.NoError(t, c.AddOrUpdateNodeNetworkPolicyIPTables([]string{svcChain}, [][]string{svcRules}, tt.isIPv6))
			if tt.isIPv6 {
				gotRules, exists = c.iptablesCache.ipv6[featureNodeNetworkPolicy].Load(svcChain)
			} else {
				gotRules, exists = c.iptablesCache.ipv4[featureNodeNetworkPolicy].Load(svcChain)
			}
			assert.True(t, exists)
			assert.EqualValues(t, svcRules, gotRules)

			assert.NoError(t, c.DeleteNodeNetworkPolicyIPTables([]string{svcChain}, tt.isIPv6))
			if tt.isIPv6 {
				_, exists = c.iptablesCache.ipv6[featureNodeNetworkPolicy].Load(svcChain)
			} else {
				_, exists = c.iptablesCache.ipv4[featureNodeNetworkPolicy].Load(svcChain)
			}
			assert.False(t, exists)

			assert.NoError(t, c.AddOrUpdateNodeNetworkPolicyIPTables([]string{ingressChain}, [][]string{nil}, tt.isIPv6))
			if tt.isIPv6 {
				gotRules, exists = c.iptablesCache.ipv6[featureNodeNetworkPolicy].Load(ingressChain)
			} else {
				gotRules, exists = c.iptablesCache.ipv4[featureNodeNetworkPolicy].Load(ingressChain)
			}
			assert.True(t, exists)
			assert.EqualValues(t, []string(nil), gotRules)
		})
	}
}

func TestClearConntrackEntryForService(t *testing.T) {
	testCases := []struct {
		name          string
		svcIP         net.IP
		svcPort       uint16
		endpointIP    net.IP
		protocol      binding.Protocol
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
	}{
		{
			name:       "TCPv4 with all parameters",
			svcIP:      net.ParseIP("192.168.1.1"),
			svcPort:    80,
			endpointIP: net.ParseIP("10.10.0.2"),
			protocol:   binding.ProtocolTCP,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				filter := &netlink.ConntrackFilter{}
				filter.AddProtocol(unix.IPPROTO_TCP)
				filter.AddZone(openflow.CtZone)
				filter.AddIP(netlink.ConntrackOrigDstIP, net.ParseIP("192.168.1.1"))
				filter.AddPort(netlink.ConntrackOrigDstPort, 80)
				filter.AddIP(netlink.ConntrackReplySrcIP, net.ParseIP("10.10.0.2"))
				mockNetlink.ConntrackDeleteFilter(netlink.ConntrackTableType(netlink.ConntrackTable), netlink.InetFamily(unix.AF_INET), filter).Times(1)
			},
		},
		{
			name:       "UDPv4 with svcIP and svcPort",
			svcIP:      net.ParseIP("192.168.1.1"),
			svcPort:    53,
			endpointIP: nil,
			protocol:   binding.ProtocolUDP,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				filter := &netlink.ConntrackFilter{}
				filter.AddProtocol(unix.IPPROTO_UDP)
				filter.AddZone(openflow.CtZone)
				filter.AddIP(netlink.ConntrackOrigDstIP, net.ParseIP("192.168.1.1"))
				filter.AddPort(netlink.ConntrackOrigDstPort, 53)
				mockNetlink.ConntrackDeleteFilter(netlink.ConntrackTableType(netlink.ConntrackTable), netlink.InetFamily(unix.AF_INET), filter).Times(1)
			},
		},
		{
			name:       "SCTPv6 with endpointIP",
			svcIP:      nil,
			svcPort:    0,
			endpointIP: net.ParseIP("fec0::2"),
			protocol:   binding.ProtocolSCTPv6,
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				filter := &netlink.ConntrackFilter{}
				filter.AddProtocol(unix.IPPROTO_SCTP)
				filter.AddZone(openflow.CtZoneV6)
				filter.AddIP(netlink.ConntrackReplySrcIP, net.ParseIP("fec0::2"))
				mockNetlink.ConntrackDeleteFilter(netlink.ConntrackTableType(netlink.ConntrackTable), netlink.InetFamily(unix.AF_INET6), filter).Times(1)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockNetlink := netlinktest.NewMockInterface(ctrl)
			c := &Client{
				netlink: mockNetlink,
			}
			tc.expectedCalls(mockNetlink.EXPECT())
			assert.NoError(t, c.ClearConntrackEntryForService(tc.svcIP, tc.svcPort, tc.endpointIP, tc.protocol))
		})
	}
}

// fakeEndpointResolver implements endpointResolver for testing Enqueue.
type fakeEndpointResolver struct {
	url *url.URL
}

func (f *fakeEndpointResolver) CurrentEndpointURL() *url.URL {
	return f.url
}

func (f *fakeEndpointResolver) AddListener(_ client.Listener) {}

func TestEnqueue(t *testing.T) {
	const controllerPort = 10349

	tests := []struct {
		name             string
		endpointResolver endpointResolver
		networkConfig    *config.NetworkConfig
		// expectRules is whether the accept rules are expected to be installed, expectSync whether the
		// cache is expected to be programmed. They differ when the Endpoint is resolved but unusable:
		// the rules are then removed, which still requires a sync.
		expectRules             bool
		expectSync              bool
		expectedHealthCheckPort int32
	}{
		{
			name:             "nil endpoint resolver",
			endpointResolver: nil,
			networkConfig: &config.NetworkConfig{
				IPv4Enabled: true,
			},
		},
		{
			name:             "nil endpoint URL",
			endpointResolver: &fakeEndpointResolver{url: nil},
			networkConfig: &config.NetworkConfig{
				IPv4Enabled: true,
			},
			expectSync:              true,
			expectedHealthCheckPort: apis.AntreaControllerAPIPort,
		},
		{
			name: "empty port",
			endpointResolver: &fakeEndpointResolver{
				url: &url.URL{Scheme: "https", Host: "antrea.kube-system.svc"},
			},
			networkConfig: &config.NetworkConfig{
				IPv4Enabled: true,
			},
			expectSync:              true,
			expectedHealthCheckPort: apis.AntreaControllerAPIPort,
		},
		{
			name: "invalid port",
			endpointResolver: &fakeEndpointResolver{
				url: &url.URL{Scheme: "https", Host: "antrea.kube-system.svc:not-a-number"},
			},
			networkConfig: &config.NetworkConfig{
				IPv4Enabled: true,
			},
			expectSync:              true,
			expectedHealthCheckPort: apis.AntreaControllerAPIPort,
		},
		{
			name: "valid port IPv4",
			endpointResolver: &fakeEndpointResolver{
				url: &url.URL{Scheme: "https", Host: fmt.Sprintf("antrea.kube-system.svc:%d", controllerPort)},
			},
			networkConfig: &config.NetworkConfig{
				IPv4Enabled: true,
			},
			expectRules:             true,
			expectSync:              true,
			expectedHealthCheckPort: controllerPort,
		},
		{
			name: "valid port IPv6",
			endpointResolver: &fakeEndpointResolver{
				url: &url.URL{Scheme: "https", Host: fmt.Sprintf("[::1]:%d", controllerPort)},
			},
			networkConfig: &config.NetworkConfig{
				IPv6Enabled: true,
			},
			expectRules:             true,
			expectSync:              true,
			expectedHealthCheckPort: controllerPort,
		},
		{
			name: "valid port dual stack",
			endpointResolver: &fakeEndpointResolver{
				url: &url.URL{Scheme: "https", Host: fmt.Sprintf("antrea.kube-system.svc:%d", controllerPort)},
			},
			networkConfig: &config.NetworkConfig{
				IPv4Enabled: true,
				IPv6Enabled: true,
			},
			expectRules:             true,
			expectSync:              true,
			expectedHealthCheckPort: controllerPort,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockIPTables := iptablestest.NewMockInterface(ctrl)
			mockIPTables.EXPECT().ListChains(gomock.Any(), iptables.FilterTable).Return(nil, nil).AnyTimes()
			// The content of the sync is covered by TestSyncIPTables, only the fact that it runs matters
			// here: the rules must be programmed, not only cached.
			mockIPTables.EXPECT().EnsureChain(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			mockIPTables.EXPECT().AppendRule(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			mockIPTables.EXPECT().InsertRule(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			if tt.expectSync {
				mockIPTables.EXPECT().Restore(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).MinTimes(1)
			} else {
				mockIPTables.EXPECT().Restore(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).Times(0)
			}
			// Report iptables as initialized, so that Enqueue syncs the rules instead of only caching
			// them.
			iptablesInitialized := make(chan struct{})
			close(iptablesInitialized)
			c := &Client{
				endpointResolver:    tt.endpointResolver,
				networkConfig:       tt.networkConfig,
				iptablesCache:       newIPTablesCache(),
				iptables:            mockIPTables,
				iptablesInitialized: iptablesInitialized,
				nodeConfig:          &config.NodeConfig{GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"}},
			}
			c.Enqueue()
			if tt.expectedHealthCheckPort > 0 {
				assert.Equal(t, []int32{tt.expectedHealthCheckPort}, c.apiServerHealthCheckPorts())
			} else {
				assert.Empty(t, c.apiServerHealthCheckPorts())
			}

			expectedInputRules := []string{
				`-A ANTREA-INPUT -m comment --comment "Antrea: allow Controller APIServer input packets" -p tcp --dport 10349 -j ACCEPT`,
				`-A ANTREA-INPUT -m comment --comment "Antrea: allow Controller APIServer reply input packets" -p tcp --sport 10349 -m conntrack --ctstate ESTABLISHED -j ACCEPT`,
			}
			expectedOutputRules := []string{
				`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Controller APIServer output packets" -p tcp --dport 10349 -j ACCEPT`,
				`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow Controller APIServer reply packets" -p tcp --sport 10349 -m conntrack --ctstate ESTABLISHED -j ACCEPT`,
			}
			if !tt.expectRules {
				// An Endpoint which cannot be used removes the rules, so that the port of a Controller
				// which is gone does not stay open.
				expectedInputRules, expectedOutputRules = nil, nil
			}

			verifyCacheFn := func(family string, cache *sync.Map, key string, expectedRules []string) {
				rules, ok := cache.Load(key)
				if !tt.expectSync {
					// Nothing was cached at all, and nothing was programmed.
					assert.False(t, ok, "%s: no rules should be stored for chain %s", family, key)
					return
				}
				require.True(t, ok, "%s: rules should be stored for chain %s", family, key)
				rulesSlice, ok := rules.([]string)
				require.True(t, ok, "%s: cached value for chain %s should be []string, got %T", family, key, rules)
				assert.Equal(t, expectedRules, rulesSlice, "%s: chain %s rules mismatch", family, key)
			}
			if tt.networkConfig.IPv4Enabled {
				verifyCacheFn("IPv4", c.iptablesCache.ipv4[featureControllerAPIServer], antreaInputChain, expectedInputRules)
				verifyCacheFn("IPv4", c.iptablesCache.ipv4[featureControllerAPIServer], antreaOutputChain, expectedOutputRules)
			}
			if tt.networkConfig.IPv6Enabled {
				verifyCacheFn("IPv6", c.iptablesCache.ipv6[featureControllerAPIServer], antreaInputChain, expectedInputRules)
				verifyCacheFn("IPv6", c.iptablesCache.ipv6[featureControllerAPIServer], antreaOutputChain, expectedOutputRules)
			}
		})
	}
}

// TestEnqueueRemovesRulesWhenEndpointGoesAway covers the transition on a single Client: the rules are
// installed for a resolved Endpoint, then removed once no Endpoint is resolved any more. TestEnqueue only
// checks each state on a fresh Client, so it would not catch a change returning early instead of storing
// the empty rules.
func TestEnqueueRemovesRulesWhenEndpointGoesAway(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockIPTables := iptablestest.NewMockInterface(ctrl)
	mockIPTables.EXPECT().ListChains(gomock.Any(), iptables.FilterTable).Return(nil, nil).AnyTimes()
	mockIPTables.EXPECT().EnsureChain(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	mockIPTables.EXPECT().AppendRule(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	mockIPTables.EXPECT().InsertRule(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	var restoredData []string
	// Once for the Endpoint being resolved, once for it going away.
	mockIPTables.EXPECT().Restore(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(data string, _, _ bool) error {
			restoredData = append(restoredData, data)
			return nil
		},
	).Times(2)

	iptablesInitialized := make(chan struct{})
	close(iptablesInitialized)
	resolver := &fakeEndpointResolver{url: &url.URL{Scheme: "https", Host: "antrea.kube-system.svc:20349"}}
	c := &Client{
		endpointResolver:    resolver,
		networkConfig:       &config.NetworkConfig{IPv4Enabled: true},
		iptablesCache:       newIPTablesCache(),
		iptables:            mockIPTables,
		iptablesInitialized: iptablesInitialized,
		nodeConfig:          &config.NodeConfig{GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"}},
	}

	getRules := func(chain string) []string {
		value, ok := c.iptablesCache.ipv4[featureControllerAPIServer].Load(chain)
		require.True(t, ok, "rules should be stored for chain %s", chain)
		return value.([]string)
	}

	c.Enqueue()
	assert.Len(t, getRules(antreaInputChain), 2)
	assert.Len(t, getRules(antreaOutputChain), 2)
	require.Len(t, restoredData, 1)
	assert.Contains(t, restoredData[0], `--dports 20349 -j NOTRACK`)
	assert.Contains(t, restoredData[0], `--sports 20349 -j NOTRACK`)
	assert.Contains(t, restoredData[0], `--dports 20349 -j ACCEPT`)

	resolver.url = nil
	c.Enqueue()
	assert.Empty(t, getRules(antreaInputChain), "the rules must be removed when no Endpoint is resolved")
	assert.Empty(t, getRules(antreaOutputChain), "the rules must be removed when no Endpoint is resolved")
	require.Len(t, restoredData, 2)
	assert.Contains(t, restoredData[1], `--dports 10349 -j NOTRACK`)
	assert.Contains(t, restoredData[1], `--sports 10349 -j NOTRACK`)
	assert.Contains(t, restoredData[1], `--dports 10349 -j ACCEPT`)
	assert.NotContains(t, restoredData[1], "20349")
}

func TestInitIPsecHostNetworkFilterRules(t *testing.T) {
	c := &Client{
		networkConfig: &config.NetworkConfig{
			IPv4Enabled: true,
			IPv6Enabled: true,
		},
		iptablesCache: newIPTablesCache(),
	}
	c.initIPsecHostNetworkFilterRules()

	expectedInputRules := []string{
		`-A ANTREA-INPUT -m comment --comment "Antrea: allow IPsec ESP input packets" -p esp -j ACCEPT`,
		`-A ANTREA-INPUT -m comment --comment "Antrea: allow IPsec AH input packets" -p ah -j ACCEPT`,
		`-A ANTREA-INPUT -m comment --comment "Antrea: allow IPsec IKE input packets" -p udp --dport 500 -j ACCEPT`,
		`-A ANTREA-INPUT -m comment --comment "Antrea: allow IPsec NAT traversal input packets" -p udp --dport 4500 -j ACCEPT`,
	}
	expectedOutputRules := []string{
		`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow IPsec ESP output packets" -p esp -j ACCEPT`,
		`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow IPsec AH output packets" -p ah -j ACCEPT`,
		`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow IPsec IKE output packets" -p udp --dport 500 -j ACCEPT`,
		`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow IPsec NAT traversal output packets" -p udp --dport 4500 -j ACCEPT`,
	}
	for _, cache := range []*sync.Map{c.iptablesCache.ipv4[featureIPsec], c.iptablesCache.ipv6[featureIPsec]} {
		inputRules, ok := cache.Load(antreaInputChain)
		require.True(t, ok)
		assert.Equal(t, expectedInputRules, inputRules.([]string))
		outputRules, ok := cache.Load(antreaOutputChain)
		require.True(t, ok)
		assert.Equal(t, expectedOutputRules, outputRules.([]string))
	}
}

func TestInitTunnelHostNetworkFilterRules(t *testing.T) {
	tests := []struct {
		name                string
		tunnelType          ovsconfig.TunnelType
		tunnelPort          int32
		expectedInputRules  []string
		expectedOutputRules []string
	}{
		{
			name:       "Geneve with default port",
			tunnelType: ovsconfig.GeneveTunnel,
			expectedInputRules: []string{
				`-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6081 -j ACCEPT`,
			},
			expectedOutputRules: []string{
				`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6081 -j ACCEPT`,
			},
		},
		{
			name:       "Geneve with custom port",
			tunnelType: ovsconfig.GeneveTunnel,
			tunnelPort: 6082,
			expectedInputRules: []string{
				`-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 6082 -j ACCEPT`,
			},
			expectedOutputRules: []string{
				`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 6082 -j ACCEPT`,
			},
		},
		{
			name:       "VXLAN with default port",
			tunnelType: ovsconfig.VXLANTunnel,
			expectedInputRules: []string{
				`-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p udp --dport 4789 -j ACCEPT`,
			},
			expectedOutputRules: []string{
				`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p udp --dport 4789 -j ACCEPT`,
			},
		},
		{
			name:       "STT with default port",
			tunnelType: ovsconfig.STTTunnel,
			expectedInputRules: []string{
				`-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p tcp --dport 7471 -j ACCEPT`,
			},
			expectedOutputRules: []string{
				`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p tcp --dport 7471 -j ACCEPT`,
			},
		},
		{
			// GRE has no port, so the rules match the protocol only, and a custom tunnel port is ignored.
			name:       "GRE ignores the tunnel port",
			tunnelType: ovsconfig.GRETunnel,
			tunnelPort: 6082,
			expectedInputRules: []string{
				`-A ANTREA-INPUT -m comment --comment "Antrea: allow tunnel input packets" -p gre -j ACCEPT`,
			},
			expectedOutputRules: []string{
				`-A ANTREA-OUTPUT -m comment --comment "Antrea: allow tunnel output packets" -p gre -j ACCEPT`,
			},
		},
		{
			name:       "unknown tunnel type installs no rule",
			tunnelType: "foo",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{
				networkConfig: &config.NetworkConfig{
					IPv4Enabled: true,
					TunnelType:  tt.tunnelType,
					TunnelPort:  tt.tunnelPort,
				},
				iptablesCache: newIPTablesCache(),
			}
			c.initTunnelHostNetworkFilterRules()

			getRules := func(chain string) []string {
				value, ok := c.iptablesCache.ipv4[featureTunnel].Load(chain)
				if !ok {
					return nil
				}
				return value.([]string)
			}
			assert.Equal(t, tt.expectedInputRules, getRules(antreaInputChain))
			assert.Equal(t, tt.expectedOutputRules, getRules(antreaOutputChain))
		})
	}
}

func newMockNFTables(enableIPv4, enableIPv6 bool) (*nftables.Client, error) {
	mockNFTables := &nftables.Client{}
	if enableIPv4 {
		mockNFTables.IPv4 = knftables.NewFake(knftables.IPv4Family, "antrea-test")
	}
	if enableIPv6 {
		mockNFTables.IPv6 = knftables.NewFake(knftables.IPv6Family, "antrea-test")
	}
	for _, nft := range mockNFTables.All() {
		tx := nft.NewTransaction()
		tx.Add(&knftables.Table{
			Comment: ptr.To("Rules for Antrea"),
		})
		if err := nft.Run(context.TODO(), tx); err != nil {
			return nil, err
		}
	}

	return mockNFTables, nil
}

func assertIPTablesMutexHeld(t *testing.T, c *Client) {
	t.Helper()
	if c.iptablesMutex.TryLock() {
		c.iptablesMutex.Unlock()
		t.Error("iptablesMutex should be held while writing iptables rules")
	}
}

func getMarkToSNATIP(c *Client) map[uint32]net.IP {
	markToSNATIP := map[uint32]net.IP{}
	c.markToSNATIP.Range(func(key, value interface{}) bool {
		markToSNATIP[key.(uint32)] = value.(net.IP)
		return true
	})
	return markToSNATIP
}

// startConcurrent runs fn in a goroutine and waits briefly so it executes immediately
// if not blocked by a lock, returning a wait function for its result.
func startConcurrent(fn func() error) func() error {
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = fn()
	}()
	select {
	case <-done:
	case <-time.After(50 * time.Millisecond):
	}
	return func() error {
		<-done
		return err
	}
}

func TestNodeNetworkPolicyIPSetSyncDeleteRace(t *testing.T) {
	const setName = "ANTREA-POL-RULE1-4"
	oldMembers := sets.New[string]("1.1.1.1/32", "2.2.2.2/32")
	newMembers := sets.New[string]("3.3.3.3/32", "4.4.4.4/32")

	tests := []struct {
		name string
		run  func(t *testing.T, c *Client, fake *ipsettest.FakeIPSet)
	}{
		{
			name: "sequential delete then sync (control)",
			run: func(t *testing.T, c *Client, _ *ipsettest.FakeIPSet) {
				require.NoError(t, c.DeleteNodeNetworkPolicyIPSet(setName, false))
				require.NoError(t, c.syncIPSet())
			},
		},
		{
			// The sync has loaded the cache entry, then a delete attempts to run before CreateIPSet.
			name: "delete between sync's cache read and CreateIPSet",
			run: func(t *testing.T, c *Client, fake *ipsettest.FakeIPSet) {
				var waitDelete func() error
				fake.BeforeCreate = func(name string) {
					if name != setName {
						return
					}
					fake.BeforeCreate = nil
					waitDelete = startConcurrent(func() error {
						return c.DeleteNodeNetworkPolicyIPSet(setName, false)
					})
				}

				require.NoError(t, c.syncIPSet())
				require.NotNil(t, waitDelete)
				require.NoError(t, waitDelete())
			},
		},
		{
			// The delete has destroyed the set, then a sync attempts to run before the cache entry is removed.
			name: "sync between delete's DestroyIPSet and cache delete",
			run: func(t *testing.T, c *Client, fake *ipsettest.FakeIPSet) {
				var waitSync func() error
				fake.AfterDestroy = func(name string) {
					if name != setName {
						return
					}
					fake.AfterDestroy = nil
					waitSync = startConcurrent(c.syncIPSet)
				}

				require.NoError(t, c.DeleteNodeNetworkPolicyIPSet(setName, false))
				require.NotNil(t, waitSync)
				require.NoError(t, waitSync())
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := ipsettest.NewFakeIPSet()
			c := &Client{
				ipset:                    fake,
				networkConfig:            &config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeNetworkPolicyOnly},
				nodeNetworkPolicyEnabled: true,
			}

			require.NoError(t, c.AddOrUpdateNodeNetworkPolicyIPSet(setName, oldMembers.Clone(), false))
			entries, exists := fake.Entries(setName)
			require.True(t, exists)
			require.Equal(t, oldMembers, entries)

			tt.run(t, c, fake)

			_, cached := c.nodeNetworkPolicyIPSetsIPv4.Load(setName)
			assert.False(t, cached, "ipset should not be cached after it was deleted")
			entries, exists = fake.Entries(setName)
			assert.False(t, exists, "ipset should not exist after it was deleted, kernel members: %v", sets.List(entries))

			// The rule ID, hence the ipset name, is reused with different members.
			require.NoError(t, c.AddOrUpdateNodeNetworkPolicyIPSet(setName, newMembers.Clone(), false))
			entries, exists = fake.Entries(setName)
			require.True(t, exists)
			assert.Equal(t, sets.List(newMembers), sets.List(entries), "reused ipset should only contain the new members")
		})
	}
}

// failingIPSet wraps FakeIPSet and fails the n-th AddEntry or DelEntry call (1-based) once.
type failingIPSet struct {
	*ipsettest.FakeIPSet
	failAddOnCall int
	failDelOnCall int
	addCalls      int
	delCalls      int
}

func (f *failingIPSet) AddEntry(name, entry string) error {
	f.addCalls++
	if f.addCalls == f.failAddOnCall {
		return fmt.Errorf("injected AddEntry failure for %s", entry)
	}
	return f.FakeIPSet.AddEntry(name, entry)
}

func (f *failingIPSet) DelEntry(name, entry string) error {
	f.delCalls++
	if f.delCalls == f.failDelOnCall {
		return fmt.Errorf("injected DelEntry failure for %s", entry)
	}
	return f.FakeIPSet.DelEntry(name, entry)
}

func TestNodeNetworkPolicyIPSetPartialFailure(t *testing.T) {
	const setName = "ANTREA-POL-RULE1-4"
	initialMembers := sets.New[string]("1.1.1.1/32")
	failedMembers := sets.New[string]("2.2.2.2/32", "3.3.3.3/32")
	finalMembers := sets.New[string]("4.4.4.4/32")

	tests := []struct {
		name          string
		failAddOnCall int
		failDelOnCall int
	}{
		{
			name:          "DelEntry fails after adds",
			failDelOnCall: 1,
		},
		{
			name:          "second AddEntry fails",
			failAddOnCall: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &failingIPSet{
				FakeIPSet: ipsettest.NewFakeIPSet(),
			}
			c := &Client{
				ipset:                    fake,
				networkConfig:            &config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeNetworkPolicyOnly},
				nodeNetworkPolicyEnabled: true,
			}
			require.NoError(t, c.AddOrUpdateNodeNetworkPolicyIPSet(setName, initialMembers.Clone(), false))

			fake.addCalls = 0
			fake.delCalls = 0
			fake.failAddOnCall = tt.failAddOnCall
			fake.failDelOnCall = tt.failDelOnCall
			require.Error(t, c.AddOrUpdateNodeNetworkPolicyIPSet(setName, failedMembers.Clone(), false))

			// The retry reconciles the same rule (same ipset name) with newer members.
			require.NoError(t, c.AddOrUpdateNodeNetworkPolicyIPSet(setName, finalMembers.Clone(), false))
			entries, exists := fake.Entries(setName)
			require.True(t, exists)
			assert.Equal(t, sets.List(finalMembers), sets.List(entries), "ipset should only contain the latest desired members")
		})
	}
}
