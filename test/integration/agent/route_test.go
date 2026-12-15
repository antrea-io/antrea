//go:build linux
// +build linux

// Copyright 2019 Antrea Authors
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

package agent

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/nettest"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"

	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/route"
	"antrea.io/antrea/v2/pkg/agent/servicecidr"
	"antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/agent/util"
	"antrea.io/antrea/v2/pkg/agent/util/ipset"
	"antrea.io/antrea/v2/pkg/agent/util/iptables"
	"antrea.io/antrea/v2/pkg/apis"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	utilip "antrea.io/antrea/v2/pkg/util/ip"
)

func ExecOutputTrim(cmd string) (string, error) {
	out, err := exec.Command("bash", "-c", cmd).Output()
	if err != nil {
		return "", err
	}
	return strings.Join(strings.Fields(string(out)), ""), nil
}

var (
	_, podCIDR, _            = net.ParseCIDR("10.10.10.0/24")
	nodeIPv4, _, nodeIntf, _ = util.GetIPNetDeviceFromIP(func() *utilip.DualStackIPs {
		conn, _ := net.Dial("udp", "8.8.8.8:80")
		defer conn.Close()
		return &utilip.DualStackIPs{IPv4: conn.LocalAddr().(*net.UDPAddr).IP}
	}(), sets.New[string]())
	nodeLink, _  = netlink.LinkByName(nodeIntf.Name)
	localPeerIP  = ip.NextIP(nodeIPv4.IP)
	remotePeerIP = net.ParseIP("50.50.50.1")
	gwIP         = net.ParseIP("10.10.10.1")
	gwMAC, _     = net.ParseMAC("12:34:56:78:bb:cc")
	gwName       = "antrea-gw0"
	gwConfig     = &config.GatewayConfig{IPv4: gwIP, MAC: gwMAC, Name: gwName}
	nodeConfig   = &config.NodeConfig{
		Name:                       "test",
		PodIPv4CIDR:                podCIDR,
		NodeIPv4Addr:               nodeIPv4,
		NodeTransportIPv4Addr:      nodeIPv4,
		GatewayConfig:              gwConfig,
		NodeTransportInterfaceName: nodeIntf.Name,
	}
)

func createDummyGW(t *testing.T) netlink.Link {
	// create dummy gw interface
	gwLink := &netlink.Dummy{}
	gwLink.Name = gwName
	assert.NoError(t, netlink.LinkAdd(gwLink))
	link, _ := netlink.LinkByName(gwLink.Name)
	assert.NoError(t, netlink.LinkSetUp(link))
	nodeConfig.GatewayConfig.LinkIndex = link.Attrs().Index
	nodeConfig.GatewayConfig.Name = gwLink.Attrs().Name
	return link
}

func skipIfNotInContainer(t *testing.T) {
	if _, incontainer := os.LookupEnv("INCONTAINER"); !incontainer {
		// test changes file system, routing table. Run in container only
		t.Skipf("Skipping test which is run only in container")
	}
}

type routeClientOptions struct {
	noSNAT              bool
	nodeSNATRandomFully bool
	proxyAll            bool
}

func newTestRouteClient(networkConfig *config.NetworkConfig, options routeClientOptions) (*route.Client, error) {
	return route.NewClient(networkConfig,
		options.noSNAT,
		options.proxyAll,
		false,
		false,
		false,
		false,
		true,
		false,
		options.nodeSNATRandomFully,
		false,
		&servicecidr.Discoverer{},
		nil,
		route.NewHostNetworkPortRules().
			Allow(apis.AntreaAgentAPIPort, route.FeatureAgentAPIServer).
			Allow(apis.AntreaAgentClusterMembershipPort, route.FeatureAgentClusterMembership).
			Allow(apis.WireGuardListenPort, route.FeatureWireguard).
			Allow(apis.AntreaProxyHealthServerPort, route.FeatureProxyHealthCheck),
	)
}

func TestInitialize(t *testing.T) {
	skipIfNotInContainer(t)

	link := createDummyGW(t)
	defer netlink.LinkDel(link)

	tcs := []struct {
		name                 string
		networkConfig        *config.NetworkConfig
		noSNAT               bool
		nodeSNATRandomFully  bool
		xtablesHoldDuration  time.Duration
		expectNoTrackRules   bool
		expectUDPPortInRules int
		proxyAll             bool
	}{
		{
			name: "noEncap",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:              config.TrafficEncapModeNoEncap,
				IPv4Enabled:                   true,
				EnableHostNetworkAcceleration: true,
			},
			expectNoTrackRules: false,
		},
		{
			name: "hybrid with noSNAT",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:              config.TrafficEncapModeHybrid,
				TunnelType:                    ovsconfig.GeneveTunnel,
				IPv4Enabled:                   true,
				EnableHostNetworkAcceleration: true,
			},
			noSNAT:               true,
			expectNoTrackRules:   true,
			expectUDPPortInRules: 6081,
		},
		{
			name: "encap",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeEncap,
				TunnelType:       ovsconfig.VXLANTunnel,
				IPv4Enabled:      true,
			},
			expectNoTrackRules:   true,
			expectUDPPortInRules: 4789,
		},
		{
			name: "noEncap lock contention",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:              config.TrafficEncapModeNoEncap,
				IPv4Enabled:                   true,
				EnableHostNetworkAcceleration: true,
			},
			xtablesHoldDuration: 5 * time.Second,
			expectNoTrackRules:  false,
		},
		{
			name: "encap with random ports for SNAT",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode: config.TrafficEncapModeEncap,
				TunnelType:       ovsconfig.GeneveTunnel,
				IPv4Enabled:      true,
			},
			nodeSNATRandomFully:  true,
			expectNoTrackRules:   true,
			expectUDPPortInRules: 6081,
		},
		{
			name: "noEncap with proxyAll nftables supporting",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:              config.TrafficEncapModeNoEncap,
				IPv4Enabled:                   true,
				EnableHostNetworkAcceleration: true,
				HostNetworkMode:               config.HostNetworkModeNFTables,
			},
			proxyAll: true,
		},
		{
			name: "encap with IPsec",
			networkConfig: &config.NetworkConfig{
				TrafficEncapMode:      config.TrafficEncapModeEncap,
				TrafficEncryptionMode: config.TrafficEncryptionModeIPSec,
				TunnelType:            ovsconfig.GeneveTunnel,
				IPv4Enabled:           true,
			},
			expectNoTrackRules:   true,
			expectUDPPortInRules: 6081,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Logf("Running Initialize test with mode %s node config %s", tc.networkConfig.TrafficEncapMode, nodeConfig)
			routeClient, err := newTestRouteClient(tc.networkConfig, routeClientOptions{
				noSNAT:              tc.noSNAT,
				nodeSNATRandomFully: tc.nodeSNATRandomFully,
				proxyAll:            tc.proxyAll})
			require.NoError(t, err)

			var xtablesReleasedTime, initializedTime time.Time
			if tc.xtablesHoldDuration > 0 {
				closeFn, err := iptables.Lock(iptables.XtablesLockFilePath, 1*time.Second)
				require.NoError(t, err)
				go func() {
					time.Sleep(tc.xtablesHoldDuration)
					xtablesReleasedTime = time.Now()
					closeFn()
				}()
			}
			inited1 := make(chan struct{})
			err = routeClient.Initialize(nodeConfig, func() {
				initializedTime = time.Now()
				close(inited1)
			})
			assert.NoError(t, err)

			select {
			case <-time.After(tc.xtablesHoldDuration + 3*time.Second):
				t.Errorf("Initialize didn't finish in time when the xtables was held by others for %v", tc.xtablesHoldDuration)
			case <-inited1:
			}

			if tc.xtablesHoldDuration > 0 {
				assert.True(t, initializedTime.After(xtablesReleasedTime), "Initialize shouldn't finish before xtables lock was released")
			}
			inited2 := make(chan struct{})
			t.Log("Calling Initialize twice and verify no duplicates")
			err = routeClient.Initialize(nodeConfig, func() {
				close(inited2)
			})
			assert.NoError(t, err)

			select {
			case <-time.After(3 * time.Second):
				t.Errorf("Initialize didn't finish in time when the xtables was not held by others")
			case <-inited2:
			}

			ipset := ipset.NewClient()
			// verify ipset
			err = exec.Command("ipset", "list", "ANTREA-POD-IP").Run()
			assert.NoError(t, err, "ipset not exist")
			entries, err := ipset.ListEntries("ANTREA-POD-IP")
			assert.NoError(t, err, "list ipset entries failed")
			assert.Contains(t, entries, podCIDR.String(), "entry should be in ipset")

			// verify iptables
			expectedIPTables := map[string]string{
				"raw": `:ANTREA-OUTPUT - [0:0]
:ANTREA-PREROUTING - [0:0]
-A PREROUTING -m comment --comment "Antrea: jump to Antrea prerouting rules" -j ANTREA-PREROUTING
-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j ANTREA-OUTPUT
`,
				"filter": `:ANTREA-FORWARD - [0:0]
-A FORWARD -m comment --comment "Antrea: jump to Antrea forwarding rules" -j ANTREA-FORWARD
-A ANTREA-FORWARD -i antrea-gw0 -m comment --comment "Antrea: accept packets from local Pods" -j ACCEPT
-A ANTREA-FORWARD -o antrea-gw0 -m comment --comment "Antrea: accept packets to local Pods" -j ACCEPT
`,
				"mangle": `:ANTREA-OUTPUT - [0:0]
:ANTREA-PREROUTING - [0:0]
-A PREROUTING -m comment --comment "Antrea: jump to Antrea prerouting rules" -j ANTREA-PREROUTING
-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j ANTREA-OUTPUT
-A ANTREA-OUTPUT -o antrea-gw0 -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -j MARK --set-xmark 0x80000000/0x80000000
`,
			}
			if tc.networkConfig.TrafficEncapMode == config.TrafficEncapModeHybrid ||
				tc.networkConfig.TrafficEncapMode == config.TrafficEncapModeNoEncap {
				expectedIPTables["mangle"] = `:ANTREA-OUTPUT - [0:0]
:ANTREA-POSTROUTING - [0:0]
:ANTREA-PREROUTING - [0:0]
-A PREROUTING -m comment --comment "Antrea: jump to Antrea prerouting rules" -j ANTREA-PREROUTING
-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j ANTREA-OUTPUT
-A POSTROUTING -m comment --comment "Antrea: jump to Antrea postrouting rules" -j ANTREA-POSTROUTING
-A ANTREA-OUTPUT -o antrea-gw0 -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -j MARK --set-xmark 0x80000000/0x80000000
-A ANTREA-OUTPUT -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-POSTROUTING -m comment --comment "Antrea: clear fwmark from reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -j MARK --set-xmark 0x0/0x40000000
-A ANTREA-PREROUTING -m comment --comment "Antrea: restore fwmark from connmark for reply Egress packets to remote Pods" -m conntrack --ctstate ESTABLISHED -m conntrack --ctdir REPLY -m connmark --mark 0x40000000/0x40000000 -j CONNMARK --restore-mark --nfmask 0x40000000 --ctmask 0x40000000
-A ANTREA-PREROUTING ! -s 10.10.10.0/24 -i antrea-gw0 -m comment --comment "Antrea: persist connmark for the first request Egress packet from remote Pods" -m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff -j CONNMARK --set-xmark 0x40000000/0x40000000
`
			} else {
				expectedIPTables["mangle"] = `:ANTREA-OUTPUT - [0:0]
:ANTREA-PREROUTING - [0:0]
-A PREROUTING -m comment --comment "Antrea: jump to Antrea prerouting rules" -j ANTREA-PREROUTING
-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j ANTREA-OUTPUT
-A ANTREA-OUTPUT -o antrea-gw0 -m comment --comment "Antrea: mark LOCAL output packets" -m addrtype --src-type LOCAL -j MARK --set-xmark 0x80000000/0x80000000
`
			}
			if tc.noSNAT {
				expectedIPTables["nat"] = `:ANTREA-POSTROUTING - [0:0]
-A POSTROUTING -m comment --comment "Antrea: jump to Antrea postrouting rules" -j ANTREA-POSTROUTING
-A ANTREA-POSTROUTING -o antrea-gw0 -m comment --comment "Antrea: masquerade LOCAL traffic" -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
`
			} else {
				expectedIPTables["nat"] = `:ANTREA-POSTROUTING - [0:0]
-A POSTROUTING -m comment --comment "Antrea: jump to Antrea postrouting rules" -j ANTREA-POSTROUTING
-A ANTREA-POSTROUTING -s 10.10.10.0/24 ! -o antrea-gw0 -m comment --comment "Antrea: masquerade Pod to external packets" -m set ! --match-set ANTREA-POD-IP dst -j MASQUERADE`
				if tc.nodeSNATRandomFully {
					expectedIPTables["nat"] += ` --random-fully`
				}
				expectedIPTables["nat"] += `
-A ANTREA-POSTROUTING -o antrea-gw0 -m comment --comment "Antrea: masquerade LOCAL traffic" -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE --random-fully
`
			}

			if tc.expectNoTrackRules {
				expectedIPTables["raw"] = fmt.Sprintf(`:ANTREA-OUTPUT - [0:0]
:ANTREA-PREROUTING - [0:0]
-A PREROUTING -m comment --comment "Antrea: jump to Antrea prerouting rules" -j ANTREA-PREROUTING
-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j ANTREA-OUTPUT
-A ANTREA-OUTPUT -p udp -m comment --comment "Antrea: do not track outgoing encapsulation packets" -m udp --dport %d -m addrtype --src-type LOCAL -j NOTRACK
-A ANTREA-PREROUTING -p udp -m comment --comment "Antrea: do not track incoming encapsulation packets" -m udp --dport %d -m addrtype --dst-type LOCAL -j NOTRACK
`, tc.expectUDPPortInRules, tc.expectUDPPortInRules)
			}
			expectedIPTables["filter"] = `:ANTREA-FORWARD - [0:0]
:ANTREA-INPUT - [0:0]
:ANTREA-OUTPUT - [0:0]
-A INPUT -m comment --comment "Antrea: jump to Antrea input rules" -j ANTREA-INPUT
-A FORWARD -m comment --comment "Antrea: jump to Antrea forwarding rules" -j ANTREA-FORWARD
-A OUTPUT -m comment --comment "Antrea: jump to Antrea output rules" -j ANTREA-OUTPUT
-A ANTREA-FORWARD -i antrea-gw0 -m comment --comment "Antrea: accept packets from local Pods" -j ACCEPT
-A ANTREA-FORWARD -o antrea-gw0 -m comment --comment "Antrea: accept packets to local Pods" -j ACCEPT
`
			if tc.networkConfig.TrafficEncapMode.SupportsEncap() {
				expectedIPTables["filter"] += fmt.Sprintf(`-A ANTREA-INPUT -p udp -m comment --comment "Antrea: allow tunnel input packets" -m udp --dport %d -j ACCEPT
`, tc.expectUDPPortInRules)
			}
			if tc.networkConfig.TrafficEncryptionMode == config.TrafficEncryptionModeIPSec {
				expectedIPTables["filter"] += `-A ANTREA-INPUT -p esp -m comment --comment "Antrea: allow IPsec ESP input packets" -j ACCEPT
-A ANTREA-INPUT -p ah -m comment --comment "Antrea: allow IPsec AH input packets" -j ACCEPT
-A ANTREA-INPUT -p udp -m comment --comment "Antrea: allow IPsec IKE input packets" -m udp --dport 500 -j ACCEPT
-A ANTREA-INPUT -p udp -m comment --comment "Antrea: allow IPsec NAT traversal input packets" -m udp --dport 4500 -j ACCEPT
`
			}
			if tc.proxyAll {
				expectedIPTables["filter"] += `-A ANTREA-INPUT -p tcp -m comment --comment "Antrea: allow proxy health check input packets" -m tcp --dport 10256 -j ACCEPT
`
			}
			expectedIPTables["filter"] += `-A ANTREA-INPUT -p tcp -m comment --comment "Antrea: allow Agent APIServer input packets" -m tcp --dport 10350 -j ACCEPT
-A ANTREA-INPUT -p tcp -m comment --comment "Antrea: allow Agent cluster memberships TCP input packets" -m tcp --dport 10351 -j ACCEPT
-A ANTREA-INPUT -p tcp -m comment --comment "Antrea: allow Agent cluster memberships TCP reply input packets" -m tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-INPUT -p udp -m comment --comment "Antrea: allow Agent cluster memberships UDP input packets" -m udp --dport 10351 -j ACCEPT
`
			if tc.networkConfig.TrafficEncapMode.SupportsEncap() {
				expectedIPTables["filter"] += fmt.Sprintf(`-A ANTREA-OUTPUT -p udp -m comment --comment "Antrea: allow tunnel output packets" -m udp --dport %d -j ACCEPT
`, tc.expectUDPPortInRules)
			}
			if tc.networkConfig.TrafficEncryptionMode == config.TrafficEncryptionModeIPSec {
				expectedIPTables["filter"] += `-A ANTREA-OUTPUT -p esp -m comment --comment "Antrea: allow IPsec ESP output packets" -j ACCEPT
-A ANTREA-OUTPUT -p ah -m comment --comment "Antrea: allow IPsec AH output packets" -j ACCEPT
-A ANTREA-OUTPUT -p udp -m comment --comment "Antrea: allow IPsec IKE output packets" -m udp --dport 500 -j ACCEPT
-A ANTREA-OUTPUT -p udp -m comment --comment "Antrea: allow IPsec NAT traversal output packets" -m udp --dport 4500 -j ACCEPT
`
			}
			if tc.proxyAll {
				expectedIPTables["filter"] += `-A ANTREA-OUTPUT -p tcp -m comment --comment "Antrea: allow proxy health check reply packets" -m tcp --sport 10256 -m conntrack --ctstate ESTABLISHED -j ACCEPT
`
			}
			expectedIPTables["filter"] += `-A ANTREA-OUTPUT -p tcp -m comment --comment "Antrea: allow Agent APIServer reply packets" -m tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -p tcp -m comment --comment "Antrea: allow Agent cluster memberships TCP output packets" -m tcp --dport 10351 -j ACCEPT
-A ANTREA-OUTPUT -p tcp -m comment --comment "Antrea: allow Agent cluster memberships TCP reply packets" -m tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A ANTREA-OUTPUT -p udp -m comment --comment "Antrea: allow Agent cluster memberships UDP output packets" -m udp --dport 10351 -j ACCEPT
`

			for table, expectedData := range expectedIPTables {
				// #nosec G204: ignore in test code
				actualData, err := exec.Command(
					"bash", "-c", fmt.Sprintf("iptables-save -t %s | grep -i antrea", table),
				).Output()
				assert.NoError(t, err, "error executing iptables-save")
				assert.Equal(t, expectedData, string(actualData), "mismatch iptables data in table %s", table)
			}

			expectedNFTablesSets := make(map[string]string)
			expectedNFTablesFlowtables := make(map[string]string)
			expectedNFTablesChains := make(map[string]string)
			if tc.networkConfig.EnableHostNetworkAcceleration {
				expectedNFTablesSets["peer-pod-cidr"] = `table ip antrea {
	set peer-pod-cidr {
		type ipv4_addr
		flags interval
		comment "Set containing IPv4 peer Pods CIDRs"
	}
}
`
				expectedNFTablesFlowtables["fastpath"] = `table ip antrea {
	flowtable fastpath {
		hook ingress priority filter
		devices = { antrea-gw0, eth0 }
	}
}
`
				expectedNFTablesChains["forward-offload"] = `table ip antrea {
	chain forward-offload {
		comment "Forward chain containing rules to match connections eligible for flowtable acceleration"
		type filter hook forward priority filter; policy accept;
		iif "antrea-gw0" ip saddr 10.10.10.0/24 oif "eth0" ip daddr @peer-pod-cidr flow add @fastpath counter packets 0 bytes 0 comment "Accelerate IPv4 connections: local Pod CIDR to remote Pod CIDRs"
		iif "eth0" ip saddr @peer-pod-cidr oif "antrea-gw0" ip daddr 10.10.10.0/24 flow add @fastpath counter packets 0 bytes 0 comment "Accelerate IPv4 connections: remote Pod CIDRs to local Pod CIDR"
	}
}
`
			}
			if tc.proxyAll && tc.networkConfig.HostNetworkMode == config.HostNetworkModeNFTables {
				expectedNFTablesSets["nodeport"] = `table ip antrea {
	set nodeport {
		type ipv4_addr . inet_proto . inet_service
		comment "Set containing NodePort tuples (ip, protocol, port)"
	}
}
`
				expectedNFTablesSets["externalip"] = `table ip antrea {
	set externalip {
		type ipv4_addr
		comment "Set containing external IPs"
	}
}
`
				expectedNFTablesChains["raw-prerouting-proxy-all"] = `table ip antrea {
	chain raw-prerouting-proxy-all {
		comment "Raw prerouting for proxyAll"
		type filter hook prerouting priority raw; policy accept;
		ip daddr @externalip counter packets 0 bytes 0 notrack comment "Do not track request packets destined to external IPs"
		ip saddr @externalip counter packets 0 bytes 0 notrack comment "Do not track reply packets sourced from external IPs"
	}
}
`
				expectedNFTablesChains["raw-output-proxy-all"] = `table ip antrea {
	chain raw-output-proxy-all {
		comment "Raw output for proxyAll"
		type filter hook output priority raw; policy accept;
		ip daddr @externalip counter packets 0 bytes 0 notrack comment "Do not track request packets destined to external IPs"
	}
}
`
				expectedNFTablesChains["nat-prerouting-proxy-all"] = `table ip antrea {
	chain nat-prerouting-proxy-all {
		comment "NAT prerouting for proxyAll"
		type nat hook prerouting priority dstnat - 1; policy accept;
		ip daddr . ip protocol . th dport @nodeport counter packets 0 bytes 0 dnat to 169.254.0.252 comment "DNAT external to NodePort packets"
	}
}
`
				expectedNFTablesChains["nat-output-proxy-all"] = `table ip antrea {
	chain nat-output-proxy-all {
		comment "NAT output for proxyAll"
		type nat hook output priority dstnat - 1; policy accept;
		ip daddr . ip protocol . th dport @nodeport counter packets 0 bytes 0 dnat to 169.254.0.252 comment "DNAT local to NodePort packets"
	}
}
`
				expectedNFTablesChains["nat-postrouting-proxy-all"] = `table ip antrea {
	chain nat-postrouting-proxy-all {
		comment "NAT postrouting for proxyAll"
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 169.254.0.253 counter packets 0 bytes 0 masquerade comment "Masquerade OVS virtual source IP"
	}
}
`
			}

			for set, expected := range expectedNFTablesSets {
				output, err := exec.Command("nft", "list", "set", "antrea", set).Output()
				require.NoError(t, err, "error executing nft")
				assert.Equal(t, expected, string(output))
			}
			for flowtable, expected := range expectedNFTablesFlowtables {
				output, err := exec.Command("nft", "list", "flowtable", "antrea", flowtable).Output()
				require.NoError(t, err, "error executing nft")
				assert.Equal(t, expected, string(output))
			}
			for chain, expected := range expectedNFTablesChains {
				output, err := exec.Command("nft", "list", "chain", "antrea", chain).Output()
				require.NoError(t, err, "error executing nft")
				assert.Equal(t, expected, string(output))
			}

			// Cleanup the nftables.
			if len(expectedNFTablesSets) > 0 ||
				len(expectedNFTablesFlowtables) > 0 ||
				len(expectedNFTablesChains) > 0 {
				err = exec.Command("nft", "delete", "table", "ip", "antrea").Run()
				assert.NoError(t, err, "error deleting nft table")
			}
		})
	}
}

func TestIpTablesSync(t *testing.T) {
	skipIfNotInContainer(t)
	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	routeClient, err := newTestRouteClient(&config.NetworkConfig{
		TrafficEncapMode: config.TrafficEncapModeEncap,
		TunnelType:       ovsconfig.GeneveTunnel,
		IPv4Enabled:      true},
		routeClientOptions{})
	require.NoError(t, err)

	inited := make(chan struct{})
	err = routeClient.Initialize(nodeConfig, func() {
		close(inited)
	})
	assert.NoError(t, err)
	<-inited // Node network initialized

	snatIP := net.ParseIP("1.1.1.1")
	mark := uint32(1)
	assert.NoError(t, routeClient.AddSNATRule(snatIP, mark))

	tcs := []struct {
		RuleSpec, Cmd, Table, Chain string
	}{
		{Table: "raw", Cmd: "-A", Chain: "OUTPUT", RuleSpec: "-m comment --comment \"Antrea: jump to Antrea output rules\" -j ANTREA-OUTPUT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-FORWARD", RuleSpec: "-i antrea-gw0 -m comment --comment \"Antrea: accept packets from local Pods\" -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-INPUT", RuleSpec: "-p udp -m comment --comment \"Antrea: allow tunnel input packets\" -m udp --dport 6081 -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-INPUT", RuleSpec: "-p tcp -m comment --comment \"Antrea: allow Agent APIServer input packets\" -m tcp --dport 10350 -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-INPUT", RuleSpec: "-p tcp -m comment --comment \"Antrea: allow Agent cluster memberships TCP input packets\" -m tcp --dport 10351 -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-INPUT", RuleSpec: "-p tcp -m comment --comment \"Antrea: allow Agent cluster memberships TCP reply input packets\" -m tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-OUTPUT", RuleSpec: "-p udp -m comment --comment \"Antrea: allow tunnel output packets\" -m udp --dport 6081 -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-OUTPUT", RuleSpec: "-p tcp -m comment --comment \"Antrea: allow Agent cluster memberships TCP output packets\" -m tcp --dport 10351 -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-OUTPUT", RuleSpec: "-p tcp -m comment --comment \"Antrea: allow Agent cluster memberships TCP reply packets\" -m tcp --sport 10351 -m conntrack --ctstate ESTABLISHED -j ACCEPT"},
		{Table: "filter", Cmd: "-A", Chain: "ANTREA-OUTPUT", RuleSpec: "-p tcp -m comment --comment \"Antrea: allow Agent APIServer reply packets\" -m tcp --sport 10350 -m conntrack --ctstate ESTABLISHED -j ACCEPT"},
		{Table: "nat", Cmd: "-A", Chain: "ANTREA-POSTROUTING", RuleSpec: fmt.Sprintf("! -o antrea-gw0 -m comment --comment \"Antrea: SNAT Pod to external packets\" -m mark --mark %#x/0xff -j SNAT --to-source %s", mark, snatIP)},
	}
	assertRulesInstalled := func(c *assert.CollectT) {
		for _, tc := range tcs {
			saveCmd := fmt.Sprintf("iptables-save -t %s | grep -e '%s %s'", tc.Table, tc.Cmd, tc.Chain)
			// #nosec G204: ignore in test code
			actualData, err := exec.Command("bash", "-c", saveCmd).Output()
			assert.NoError(c, err, "error executing iptables-save cmd")
			contains := fmt.Sprintf("%s %s %s", tc.Cmd, tc.Chain, tc.RuleSpec)
			assert.Contains(c, string(actualData), contains, "%s command's output did not contain rule: %s", saveCmd, contains)
		}
	}

	// we delete some rules, start the sync goroutine, and wait for the sync operation to restore them.
	for _, tc := range tcs {
		delCmd := fmt.Sprintf("iptables -t %s -D %s  %s", tc.Table, tc.Chain, tc.RuleSpec)
		// #nosec G204: ignore in test code
		actualData, err := exec.Command("bash", "-c", delCmd).Output()
		assert.NoError(t, err, "error executing iptables cmd: %s", delCmd)
		assert.Equal(t, "", string(actualData), "failed to remove iptables rule for %v", tc)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	route.SyncInterval = 2 * time.Second
	go routeClient.Run(ctx)
	assert.EventuallyWithT(t, assertRulesInstalled, 5*time.Second, 100*time.Millisecond, "iptables rules were not restored")
}

func TestNFTablesSync(t *testing.T) {
	skipIfNotInContainer(t)
	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	routeClient, err := newTestRouteClient(&config.NetworkConfig{
		TrafficEncapMode:              config.TrafficEncapModeNoEncap,
		IPv4Enabled:                   true,
		EnableHostNetworkAcceleration: true,
	}, routeClientOptions{})
	require.NoError(t, err)

	inited := make(chan struct{})
	err = routeClient.Initialize(nodeConfig, func() {
		close(inited)
	})
	assert.NoError(t, err)
	<-inited // Node network initialized

	// Flush the rules in the "forward-offload" chain, wait for sync operation to restore them.
	err = exec.Command("nft", "flush", "chain", "ip", "antrea", "forward-offload").Run()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	route.SyncInterval = 2 * time.Second
	go routeClient.Run(ctx)

	expected := `table ip antrea {
	comment "Rules for Antrea"
	set peer-pod-cidr {
		type ipv4_addr
		flags interval
		comment "Set containing IPv4 peer Pods CIDRs"
	}

	flowtable fastpath {
		hook ingress priority filter
		devices = { antrea-gw0, eth0 }
	}

	chain forward-offload {
		comment "Forward chain containing rules to match connections eligible for flowtable acceleration"
		type filter hook forward priority filter; policy accept;
		iif "antrea-gw0" ip saddr 10.10.10.0/24 oif "eth0" ip daddr @peer-pod-cidr flow add @fastpath counter packets 0 bytes 0 comment "Accelerate IPv4 connections: local Pod CIDR to remote Pod CIDRs"
		iif "eth0" ip saddr @peer-pod-cidr oif "antrea-gw0" ip daddr 10.10.10.0/24 flow add @fastpath counter packets 0 bytes 0 comment "Accelerate IPv4 connections: remote Pod CIDRs to local Pod CIDR"
	}
}
`
	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		got, err := exec.Command("nft", "list", "table", "ip", "antrea").Output()
		require.NoError(t, err)
		require.Equal(t, expected, string(got))
	}, 5*time.Second, 1*time.Second)

	// Cleanup the nftables.
	err = exec.Command("nft", "delete", "table", "ip", "antrea").Run()
	assert.NoError(t, err, "error deleting nft table")
}

func TestAddAndDeleteSNATRule(t *testing.T) {
	skipIfNotInContainer(t)
	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	routeClient, err := newTestRouteClient(&config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeEncap, IPv4Enabled: true}, routeClientOptions{})
	require.NoError(t, err)

	inited := make(chan struct{})
	err = routeClient.Initialize(nodeConfig, func() {
		close(inited)
	})
	assert.NoError(t, err)
	<-inited // Node network initialized

	snatIP := net.ParseIP("1.1.1.1")
	mark := uint32(1)
	expectedRule := fmt.Sprintf("! -o antrea-gw0 -m comment --comment \"Antrea: SNAT Pod to external packets\" -m mark --mark %#x/0xff -j SNAT --to-source %s", mark, snatIP)

	assert.NoError(t, routeClient.AddSNATRule(snatIP, mark))
	saveCmd := "iptables-save -t nat | grep ANTREA-POSTROUTING"
	// #nosec G204: ignore in test code
	actualData, err := exec.Command("bash", "-c", saveCmd).Output()
	assert.NoError(t, err, "error executing iptables-save cmd")
	assert.Contains(t, string(actualData), expectedRule)

	assert.NoError(t, routeClient.DeleteSNATRule(mark))
	// #nosec G204: ignore in test code
	actualData, err = exec.Command("bash", "-c", saveCmd).Output()
	assert.NoError(t, err, "error executing iptables-save cmd")
	assert.NotContains(t, string(actualData), expectedRule)
}

func TestAddAndDeleteRoutes(t *testing.T) {
	skipIfNotInContainer(t)

	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	tcs := []struct {
		// variations
		mode     config.TrafficEncapModeType
		nodeName string
		peerCIDR string
		peerIP   net.IP
		// expectations
		uplink netlink.Link // indicates outbound of the route.
	}{
		{mode: config.TrafficEncapModeEncap, nodeName: "node0", peerCIDR: "10.10.20.0/24", peerIP: localPeerIP, uplink: gwLink},
		{mode: config.TrafficEncapModeNoEncap, nodeName: "node1", peerCIDR: "10.10.30.0/24", peerIP: localPeerIP, uplink: nodeLink},
		{mode: config.TrafficEncapModeNoEncap, nodeName: "node2", peerCIDR: "10.10.40.0/24", peerIP: remotePeerIP, uplink: nil},
		{mode: config.TrafficEncapModeHybrid, nodeName: "node3", peerCIDR: "10.10.50.0/24", peerIP: localPeerIP, uplink: nodeLink},
		{mode: config.TrafficEncapModeHybrid, nodeName: "node4", peerCIDR: "10.10.60.0/24", peerIP: remotePeerIP, uplink: gwLink},
	}

	for _, tc := range tcs {
		t.Logf("Running test with mode %s peer cidr %s peer ip %s node config %s", tc.mode, tc.peerCIDR, tc.peerIP, nodeConfig)
		routeClient, err := newTestRouteClient(&config.NetworkConfig{TrafficEncapMode: tc.mode, IPv4Enabled: true}, routeClientOptions{})
		require.NoError(t, err)
		err = routeClient.Initialize(nodeConfig, func() {})
		assert.NoError(t, err)

		_, peerCIDR, _ := net.ParseCIDR(tc.peerCIDR)
		nhCIDRIP := ip.NextIP(peerCIDR.IP)
		assert.NoError(t, routeClient.AddRoutes(peerCIDR, tc.nodeName, tc.peerIP, nhCIDRIP), "adding routes failed")

		expRouteStr := ""
		if tc.uplink != nil {
			nhIP := nhCIDRIP
			onlink := "onlink"
			if tc.uplink.Attrs().Name != gwName {
				nhIP = tc.peerIP
				onlink = ""
			}
			expRouteStr = fmt.Sprintf("%s via %s dev %s %s", peerCIDR, nhIP, tc.uplink.Attrs().Name, onlink)
			expRouteStr = strings.Join(strings.Fields(expRouteStr), "")
		}
		ipRoute, _ := ExecOutputTrim(fmt.Sprintf("ip route show | grep %s", tc.peerCIDR))
		if len(ipRoute) > len(expRouteStr) {
			ipRoute = ipRoute[:len(expRouteStr)]
		}
		assert.Equal(t, expRouteStr, ipRoute, "route mismatch")

		ipset := ipset.NewClient()

		entries, err := ipset.ListEntries("ANTREA-POD-IP")
		assert.NoError(t, err, "list ipset entries failed")
		assert.Contains(t, entries, tc.peerCIDR, "entry should be in ipset")

		assert.NoError(t, routeClient.DeleteRoutes(peerCIDR), "deleting routes failed")
		output, err := ExecOutputTrim(fmt.Sprintf("ip route show table main exact %s", peerCIDR))
		assert.NoError(t, err)
		assert.Equal(t, "", output, "expected no routes to %s", peerCIDR)
		entries, err = ipset.ListEntries("ANTREA-POD-IP")
		assert.NoError(t, err, "list ipset entries failed")
		assert.NotContains(t, entries, tc.peerCIDR, "entry should not be in ipset")
	}
}

func TestSyncRoutes(t *testing.T) {
	skipIfNotInContainer(t)
	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	tcs := []struct {
		// variations
		mode     config.TrafficEncapModeType
		nodeName string
		peerCIDR string
		peerIP   net.IP
		// expectations
		uplink netlink.Link // indicates outbound of the route.
	}{
		{mode: config.TrafficEncapModeEncap, nodeName: "node0", peerCIDR: "10.10.20.0/24", peerIP: localPeerIP, uplink: gwLink},
		{mode: config.TrafficEncapModeNoEncap, nodeName: "node1", peerCIDR: "10.10.30.0/24", peerIP: localPeerIP, uplink: nodeLink},
		{mode: config.TrafficEncapModeNoEncap, nodeName: "node2", peerCIDR: "10.10.40.0/24", peerIP: remotePeerIP, uplink: nil},
		{mode: config.TrafficEncapModeHybrid, nodeName: "node3", peerCIDR: "10.10.50.0/24", peerIP: localPeerIP, uplink: nodeLink},
		{mode: config.TrafficEncapModeHybrid, nodeName: "node4", peerCIDR: "10.10.60.0/24", peerIP: remotePeerIP, uplink: gwLink},
	}

	for _, tc := range tcs {
		t.Logf("Running test with mode %s peer cidr %s peer ip %s node config %s", tc.mode, tc.peerCIDR, tc.peerIP, nodeConfig)
		routeClient, err := newTestRouteClient(&config.NetworkConfig{TrafficEncapMode: tc.mode, IPv4Enabled: true}, routeClientOptions{})
		require.NoError(t, err)
		err = routeClient.Initialize(nodeConfig, func() {})
		assert.NoError(t, err)

		_, peerCIDR, _ := net.ParseCIDR(tc.peerCIDR)
		nhCIDRIP := ip.NextIP(peerCIDR.IP)
		assert.NoError(t, routeClient.AddRoutes(peerCIDR, tc.nodeName, tc.peerIP, nhCIDRIP), "adding routes failed")

		listCmd := fmt.Sprintf("ip route show table main exact %s", peerCIDR)
		expOutput, err := exec.Command("bash", "-c", listCmd).Output()
		assert.NoError(t, err, "error executing ip route command: %s", listCmd)

		if len(expOutput) > 0 {
			delCmd := fmt.Sprintf("ip route del %s", peerCIDR.String())
			_, err = exec.Command("bash", "-c", delCmd).Output()
			assert.NoError(t, err, "error executing ip route command: %s", delCmd)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		route.SyncInterval = 2 * time.Second
		go routeClient.Run(ctx)
		time.Sleep(route.SyncInterval) // wait for one iteration of sync operation.

		output, err := exec.Command("bash", "-c", listCmd).Output()
		assert.NoError(t, err, "error executing ip route command: %s", listCmd)
		assert.Equal(t, expOutput, output, "error syncing route")
	}
}

// TestSyncGatewayKernelRoute verifies that the route auto-configured by the kernel when an IP
// address is assigned to the gateway is periodically sync'ed and restored if missing.
func TestSyncGatewayKernelRoute(t *testing.T) {
	skipIfNotInContainer(t)
	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)
	gwNet := &net.IPNet{
		IP:   gwIP,
		Mask: net.CIDRMask(24, 32), // /24
	}
	require.NoError(t, netlink.AddrAdd(gwLink, &netlink.Addr{IPNet: gwNet}), "configuring gw IP failed")

	routeClient, err := newTestRouteClient(&config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeEncap, IPv4Enabled: true}, routeClientOptions{})
	require.NoError(t, err)
	err = routeClient.Initialize(nodeConfig, func() {})
	assert.NoError(t, err)

	listCmd := fmt.Sprintf("ip route show table main exact %s", podCIDR)

	err = wait.PollUntilContextTimeout(context.Background(), 100*time.Millisecond, 2*time.Second, true, func(ctx context.Context) (done bool, err error) {
		expOutput, err := exec.Command("bash", "-c", listCmd).Output()
		if err != nil {
			return false, err
		}
		return len(expOutput) > 0, nil
	})
	require.NoError(t, err, "error when waiting for autoconf'd route")

	delCmd := fmt.Sprintf("ip route del %s", podCIDR)
	_, err = exec.Command("bash", "-c", delCmd).Output()
	require.NoError(t, err, "error executing ip route command: %s", delCmd)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	route.SyncInterval = 2 * time.Second
	go routeClient.Run(ctx)

	err = wait.PollUntilContextTimeout(context.Background(), 1*time.Second, 2*route.SyncInterval, false, func(ctx context.Context) (done bool, err error) {
		expOutput, err := exec.Command("bash", "-c", listCmd).Output()
		if err != nil {
			return false, err
		}
		return len(expOutput) > 0, nil
	})
	assert.NoError(t, err, "error when waiting for route to be restored")
}

func TestReconcile(t *testing.T) {
	skipIfNotInContainer(t)

	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	type peer struct {
		peerCIDR string
		peerIP   net.IP
	}
	tcs := []struct {
		// variations
		mode             config.TrafficEncapModeType
		nodeName         string
		addedRoutes      []peer
		desiredPeerCIDRs []string
		desiredNodeIPs   []string
		// expectations
		expRoutes map[string]netlink.Link
	}{
		{
			mode:     config.TrafficEncapModeEncap,
			nodeName: "nodeEncap",
			addedRoutes: []peer{
				{peerCIDR: "10.10.20.0/24", peerIP: remotePeerIP},
				{peerCIDR: "10.10.30.0/24", peerIP: ip.NextIP((remotePeerIP))},
			},
			desiredPeerCIDRs: []string{"10.10.20.0/24"},
			desiredNodeIPs:   []string{remotePeerIP.String()},
			expRoutes:        map[string]netlink.Link{"10.10.20.0/24": gwLink, "10.10.30.0/24": nil},
		},
		{
			mode:     config.TrafficEncapModeNoEncap,
			nodeName: "nodeNoEncap",
			addedRoutes: []peer{
				{peerCIDR: "10.10.20.0/24", peerIP: localPeerIP},
				{peerCIDR: "10.10.30.0/24", peerIP: ip.NextIP((localPeerIP))},
			},
			desiredPeerCIDRs: []string{"10.10.20.0/24"},
			desiredNodeIPs:   []string{localPeerIP.String()},
			expRoutes:        map[string]netlink.Link{"10.10.20.0/24": nodeLink, "10.10.30.0/24": nil},
		},
		{
			mode:     config.TrafficEncapModeHybrid,
			nodeName: "nodeHybrid",
			addedRoutes: []peer{
				{peerCIDR: "10.10.20.0/24", peerIP: localPeerIP},
				{peerCIDR: "10.10.30.0/24", peerIP: ip.NextIP((localPeerIP))},
				{peerCIDR: "10.10.40.0/24", peerIP: remotePeerIP},
				{peerCIDR: "10.10.50.0/24", peerIP: ip.NextIP((remotePeerIP))},
			},
			desiredPeerCIDRs: []string{"10.10.20.0/24", "10.10.40.0/24"},
			desiredNodeIPs:   []string{localPeerIP.String(), remotePeerIP.String()},
			expRoutes:        map[string]netlink.Link{"10.10.20.0/24": nodeLink, "10.10.30.0/24": nil, "10.10.40.0/24": gwLink, "10.10.50.0/24": nil},
		},
	}

	for _, tc := range tcs {
		t.Logf("Running test with mode %s added routes %v desired routes %v", tc.mode, tc.addedRoutes, tc.desiredPeerCIDRs)
		routeClient, err := newTestRouteClient(&config.NetworkConfig{TrafficEncapMode: tc.mode, IPv4Enabled: true}, routeClientOptions{})
		require.NoError(t, err)
		err = routeClient.Initialize(nodeConfig, func() {})
		assert.NoError(t, err)

		for _, route := range tc.addedRoutes {
			_, peerNet, _ := net.ParseCIDR(route.peerCIDR)
			peerGwIP := ip.NextIP(peerNet.IP)
			assert.NoError(t, routeClient.AddRoutes(peerNet, tc.nodeName, route.peerIP, peerGwIP), "adding routes failed")
		}

		assert.NoError(t, routeClient.Reconcile(tc.desiredPeerCIDRs), "reconcile failed")

		for dst, uplink := range tc.expRoutes {
			expNum := 0
			if uplink != nil {
				output, err := ExecOutputTrim(fmt.Sprintf("ip route show table main exact %s", dst))
				assert.NoError(t, err)
				assert.Contains(t, output, fmt.Sprintf("dev%s", uplink.Attrs().Name))
				expNum = 1
			}
			output, err := ExecOutputTrim(fmt.Sprintf("ip route show table main exact %s | wc -l", dst))
			assert.NoError(t, err)
			assert.Equal(t, fmt.Sprint(expNum), output, "mismatch number of routes to %s", dst)
		}

		ipset := ipset.NewClient()
		entries, err := ipset.ListEntries("ANTREA-POD-IP")
		assert.NoError(t, err, "list ipset entries failed")
		assert.ElementsMatch(t, entries, tc.desiredPeerCIDRs, "mismatch ipset entries")
	}
}

func TestRouteTablePolicyOnly(t *testing.T) {
	skipIfNotInContainer(t)

	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	routeClient, err := newTestRouteClient(&config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeNetworkPolicyOnly, IPv4Enabled: true}, routeClientOptions{})
	require.NoError(t, err)
	err = routeClient.Initialize(nodeConfig, func() {})
	assert.NoError(t, err)
	// Verify gw IP
	gwName := nodeConfig.GatewayConfig.Name
	gwIPOut, err := ExecOutputTrim(fmt.Sprintf("ip addr show %s", gwName))
	assert.NoError(t, err)
	gwIP := util.NewIPNet(nodeConfig.NodeIPv4Addr.IP)
	assert.Contains(t, gwIPOut, gwIP.String())

	cLink := &netlink.Dummy{}
	cLink.Name = "containerLink"
	assert.NoError(t, netlink.LinkAdd(cLink), "creating linked failed")
	assert.NoError(t, netlink.LinkSetUp(cLink), "setting-up link failed")

	_, ipAddr, _ := net.ParseCIDR("10.10.1.1/32")
	_, hostRt, _ := net.ParseCIDR("10.10.1.2/32")
	assert.NoError(t, netlink.AddrAdd(cLink, &netlink.Addr{IPNet: ipAddr}), "configuring IP on link failed")
	rt := &netlink.Route{
		LinkIndex: cLink.Index,
		Scope:     netlink.SCOPE_LINK,
		Dst:       hostRt,
	}
	if assert.NoError(t, netlink.RouteAdd(rt)) {
		t.Logf("route added: %v - output interface index: %d - input interface index: %d", rt, rt.LinkIndex, rt.ILinkIndex)
	}

	// verify route is migrated.
	assert.NoError(t, routeClient.MigrateRoutesToGw(cLink.Name))
	expRoute := strings.Join(strings.Fields(
		fmt.Sprintf("%s dev %s scope link", hostRt.IP, gwName)), "")
	output, _ := ExecOutputTrim("ip route show")
	assert.Containsf(t, output, expRoute, output)
	output, _ = ExecOutputTrim(fmt.Sprintf("ip add show %s", gwName))
	assert.Containsf(t, output, ipAddr.String(), output)

	// verify route being removed after unmigrate
	assert.NoError(t, routeClient.UnMigrateRoutesFromGw(hostRt, ""))
	output, _ = ExecOutputTrim("ip route show")
	assert.NotContainsf(t, output, expRoute, output)
	// note unmigrate does not remove ip addresses given to antrea-gw0
	output, _ = ExecOutputTrim(fmt.Sprintf("ip add show %s", gwName))
	assert.Containsf(t, output, ipAddr.String(), output)
	_ = netlink.LinkDel(gwLink)
}

func TestIPv6RoutesAndNeighbors(t *testing.T) {
	skipIfNotInContainer(t)
	if !nettest.SupportsIPv6() {
		t.Skipf("Skipping test as IPv6 is not supported")
	}

	gwLink := createDummyGW(t)
	defer netlink.LinkDel(gwLink)

	routeClient, err := newTestRouteClient(&config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeEncap, IPv4Enabled: true, IPv6Enabled: true}, routeClientOptions{})
	require.NoError(t, err)
	_, ipv6Subnet, _ := net.ParseCIDR("fd74:ca9b:172:19::/64")
	gwIPv6 := net.ParseIP("fd74:ca9b:172:19::1")
	dualGWConfig := &config.GatewayConfig{IPv4: gwIP, IPv6: gwIPv6, MAC: gwMAC, Name: gwName, LinkIndex: gwLink.Attrs().Index}
	dualNodeConfig := &config.NodeConfig{
		Name:          "test",
		PodIPv4CIDR:   podCIDR,
		PodIPv6CIDR:   ipv6Subnet,
		NodeIPv4Addr:  nodeIPv4,
		GatewayConfig: dualGWConfig,
	}
	err = routeClient.Initialize(dualNodeConfig, func() {})
	assert.Nil(t, err)

	tcs := []struct {
		// variations
		nodeName string
		peerCIDR string
		// expectations
		uplink netlink.Link
	}{
		{peerCIDR: "10.10.20.0/24", nodeName: "node0", uplink: gwLink},
		{peerCIDR: "fd74:ca9b:172:18::/64", nodeName: "node1", uplink: gwLink},
	}

	for _, tc := range tcs {
		_, peerCIDR, _ := net.ParseCIDR(tc.peerCIDR)
		nhCIDRIP := ip.NextIP(peerCIDR.IP)
		assert.NoError(t, routeClient.AddRoutes(peerCIDR, tc.nodeName, localPeerIP, nhCIDRIP), "adding routes failed")

		link := tc.uplink
		nhIP := nhCIDRIP
		var expRouteStr, ipRoute, expNeighStr, ipNeigh string
		if nhIP.To4() != nil {
			onlink := "onlink"
			expRouteStr = fmt.Sprintf("%s via %s dev %s %s", peerCIDR, nhIP, link.Attrs().Name, onlink)
			ipRoute, _ = ExecOutputTrim(fmt.Sprintf("ip route show | grep %s", tc.peerCIDR))
		} else {
			expRouteStr = fmt.Sprintf("%s via %s dev %s", peerCIDR, nhIP, link.Attrs().Name)
			ipRoute, _ = ExecOutputTrim(fmt.Sprintf("ip -6 route show | grep %s", tc.peerCIDR))
			expNeighStr = fmt.Sprintf("%s dev %s lladdr aa:bb:cc:dd:ee:ff PERMANENT", nhIP, link.Attrs().Name)
			ipNeigh, _ = ExecOutputTrim(fmt.Sprintf("ip -6 neighbor show | grep %s", nhIP))
		}
		expRouteStr = strings.Join(strings.Fields(expRouteStr), "")
		if len(ipRoute) > len(expRouteStr) {
			ipRoute = ipRoute[:len(expRouteStr)]
		}
		assert.Equal(t, expRouteStr, ipRoute, "route mismatch")
		if expNeighStr != "" {
			expNeighStr = strings.Join(strings.Fields(expNeighStr), "")
			if len(ipNeigh) > len(expNeighStr) {
				ipNeigh = ipNeigh[:len(expNeighStr)]
			}
			assert.Equal(t, expNeighStr, ipNeigh, "IPv6 Neighbor mismatch")
		}
		assert.NoError(t, routeClient.DeleteRoutes(peerCIDR), "deleting routes failed")
		output, err := ExecOutputTrim(fmt.Sprintf("ip route show table main exact %s", peerCIDR))
		assert.NoError(t, err)
		assert.Equal(t, "", output, "expected no routes to %s", peerCIDR)
	}
}

// TestRestoreEgressRoutesAndRules verifies that a new route client, as created when antrea-agent restarts, deletes the
// routes and rules that the previous one created for Egress IPs from a separate subnet. The routes are not in the main
// table, which is the only table listed when routes are not filtered by table.
func TestRestoreEgressRoutesAndRules(t *testing.T) {
	skipIfNotInContainer(t)

	networkConfig := &config.NetworkConfig{TrafficEncapMode: config.TrafficEncapModeEncap, IPv4Enabled: true, IPv6Enabled: true}
	tcs := []struct {
		name    string
		addr    string
		gateway string
		tableID uint32
		mark    uint32
		family  int
	}{
		{name: "IPv4", addr: "10.10.10.5/24", gateway: "10.10.10.1", tableID: 101, mark: 1, family: netlink.FAMILY_V4},
		{name: "IPv6", addr: "fd00:10:10:10::5/64", gateway: "fd00:10:10:10::1", tableID: 120, mark: 2, family: netlink.FAMILY_V6},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.family == netlink.FAMILY_V6 && !nettest.SupportsIPv6() {
				t.Skipf("Skipping test as IPv6 is not supported")
			}
			// The interface to which the Egress IPs from the subnet are assigned, a VLAN sub-interface in practice.
			require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "antrea-ext.10"}}))
			link, err := netlink.LinkByName("antrea-ext.10")
			require.NoError(t, err)
			defer netlink.LinkDel(link)
			require.NoError(t, netlink.LinkSetUp(link))
			addr, err := netlink.ParseAddr(tc.addr)
			require.NoError(t, err)
			require.NoError(t, netlink.AddrAdd(link, addr))

			listRoutes := func() []netlink.Route {
				routes, err := netlink.RouteListFiltered(tc.family, &netlink.Route{Table: int(tc.tableID)}, netlink.RT_FILTER_TABLE)
				require.NoError(t, err)
				return routes
			}
			listRules := func() []netlink.Rule {
				rules, err := netlink.RuleListFiltered(tc.family, &netlink.Rule{Table: int(tc.tableID)}, netlink.RT_FILTER_TABLE)
				require.NoError(t, err)
				return rules
			}
			prefixLength, _ := addr.Mask.Size()

			routeClient, err := newTestRouteClient(networkConfig, routeClientOptions{})
			require.NoError(t, err)
			require.NoError(t, routeClient.AddEgressRoutes(tc.tableID, link.Attrs().Index, net.ParseIP(tc.gateway), prefixLength))
			require.NoError(t, routeClient.AddEgressRule(tc.tableID, tc.mark, tc.family == netlink.FAMILY_V6))
			require.Len(t, listRoutes(), 2, "expected a subnet route and a default route in table %d", tc.tableID)
			require.Len(t, listRules(), 1, "expected an ip rule for table %d", tc.tableID)

			// antrea-agent restarts with a new route client.
			routeClient, err = newTestRouteClient(networkConfig, routeClientOptions{})
			require.NoError(t, err)
			require.NoError(t, routeClient.RestoreEgressRoutesAndRules(types.MinRequestEgressRouteTable, types.MaxRequestEgressRouteTable))
			assert.Empty(t, listRoutes(), "expected no routes in table %d", tc.tableID)
			assert.Empty(t, listRules(), "expected no ip rules for table %d", tc.tableID)
		})
	}
}
