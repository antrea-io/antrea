// Copyright 2026 Antrea Authors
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
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"sigs.k8s.io/knftables"

	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/util/iptables"
	iptablestest "antrea.io/antrea/v2/pkg/agent/util/iptables/testing"
	"antrea.io/antrea/v2/pkg/util/ip"
)

// awsCNISNATMarkChainJSON is "nft --json list chain ip aws-cni snat-mark" for a VPC CIDR, one
// excluded address and the mark rule.
const awsCNISNATMarkChainJSON = `{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}},
{"chain": {"family": "ip", "table": "aws-cni", "name": "snat-mark", "handle": 2}},
{"rule": {"family": "ip", "table": "aws-cni", "chain": "snat-mark", "handle": 5, "expr": [{"counter": {"packets": 12, "bytes": 720}}, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 16}}}}, {"return": null}]}},
{"rule": {"family": "ip", "table": "aws-cni", "chain": "snat-mark", "handle": 6, "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.0.2.10"}}, {"return": null}]}},
{"rule": {"family": "ip", "table": "aws-cni", "chain": "snat-mark", "handle": 7, "expr": [{"counter": {"packets": 3, "bytes": 180}}, {"mangle": {"key": {"ct": {"key": "mark"}}, "value": {"|": [{"ct": {"key": "mark"}}, 128]}}}]}}]}`

// awsCNISNATMarkChainNodeJSON was listed with nft 1.0.4 on a Node running VPC CNI v1.23.3.
const awsCNISNATMarkChainNodeJSON = `{"nftables": [{"metainfo": {"version": "1.0.4", "release_name": "Lester Gooch #3", "json_schema_version": 1}}, {"chain": {"family": "ip", "table": "aws-cni", "name": "snat-mark", "handle": 2}}, {"rule": {"family": "ip", "table": "aws-cni", "chain": "snat-mark", "handle": 14, "expr": [{"counter": {"packets": 3815808, "bytes": 228983494}}, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 16}}}}, {"return": null}]}}, {"rule": {"family": "ip", "table": "aws-cni", "chain": "snat-mark", "handle": 15, "expr": [{"counter": {"packets": 40735, "bytes": 2444100}}, {"mangle": {"key": {"ct": {"key": "mark"}}, "value": {"|": [{"ct": {"key": "mark"}}, 128]}}}]}}]}`

const (
	nftExemptRule  = `{"rule": {"expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.0.2.20"}}, {"return": null}]}}`
	nftSetMarkRule = `{"rule": {"expr": [{"mangle": {"key": {"ct": {"key": "mark"}}, "value": {"|": [{"ct": {"key": "mark"}}, 256]}}}]}}`
)

func nftChainJSON(rules ...string) string {
	return `{"nftables": [` + strings.Join(rules, ", ") + `]}`
}

// awsCNISNATMarkChainWithoutMarkJSON is awsCNISNATMarkChainJSON without its last rule.
var awsCNISNATMarkChainWithoutMarkJSON = awsCNISNATMarkChainJSON[:strings.LastIndex(awsCNISNATMarkChainJSON, ",\n")] + "]}"

// awsConnmarkChainRules is "iptables -t nat -S AWS-CONNMARK-CHAIN-0" for VPC CNI v1.16.2 to v1.22.
var awsConnmarkChainRules = []string{
	"-N AWS-CONNMARK-CHAIN-0",
	`-A AWS-CONNMARK-CHAIN-0 -d 10.0.0.0/16 -m comment --comment "AWS CONNMARK CHAIN, VPC CIDR" -j RETURN`,
	`-A AWS-CONNMARK-CHAIN-0 -m comment --comment "AWS, CONNMARK" -j CONNMARK --set-xmark 0x80/0x80`,
}

func TestParseAWSCNISNATMarkChain(t *testing.T) {
	tests := []struct {
		name          string
		data          string
		expectedCIDRs []string
		expectedMark  uint32
	}{
		{name: "VPC CNI rules", data: awsCNISNATMarkChainJSON, expectedCIDRs: []string{"10.0.0.0/16", "192.0.2.10/32"}, expectedMark: 0x80},
		{name: "listed on a Node", data: awsCNISNATMarkChainNodeJSON, expectedCIDRs: []string{"10.0.0.0/16"}, expectedMark: 0x80},
		{name: "no counters, custom mark", data: nftChainJSON(nftExemptRule, nftSetMarkRule), expectedCIDRs: []string{"192.0.2.20/32"}, expectedMark: 0x100},
		{name: "no mark rule", data: awsCNISNATMarkChainWithoutMarkJSON},
		{name: "no exempt destination", data: nftChainJSON(nftSetMarkRule)},
		{name: "empty chain", data: `{"nftables": [{"chain": {"family": "ip", "table": "aws-cni", "name": "snat-mark", "handle": 2}}]}`},
		{name: "rule after the mark rule", data: nftChainJSON(nftExemptRule, nftSetMarkRule, nftExemptRule)},
		{name: "two mark rules", data: nftChainJSON(nftExemptRule, nftSetMarkRule, nftSetMarkRule)},
		{
			name: "return rule with another predicate",
			data: nftChainJSON(`{"rule": {"expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth1"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.0.2.20"}}, {"return": null}]}}`, nftSetMarkRule),
		},
		{
			name: "return rule matching a set",
			data: nftChainJSON(`{"rule": {"expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "@exempt"}}, {"return": null}]}}`, nftSetMarkRule),
		},
		{
			name: "source address",
			data: nftChainJSON(`{"rule": {"expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "192.0.2.20"}}, {"return": null}]}}`, nftSetMarkRule),
		},
		{
			name: "accept instead of return",
			data: nftChainJSON(`{"rule": {"expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.0.2.20"}}, {"accept": null}]}}`, nftSetMarkRule),
		},
		{
			name: "mark set without or",
			data: nftChainJSON(nftExemptRule, `{"rule": {"expr": [{"mangle": {"key": {"ct": {"key": "mark"}}, "value": 128}}]}}`),
		},
		{
			name: "zero mark",
			data: nftChainJSON(nftExemptRule, strings.Replace(nftSetMarkRule, "256", "0", 1)),
		},
		{
			name: "invalid address",
			data: nftChainJSON(strings.Replace(nftExemptRule, "192.0.2.20", "999.0.2.20", 1), nftSetMarkRule),
		},
		{name: "invalid JSON", data: `{"nftables": `},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cidrs, mark, err := parseAWSCNISNATMarkChain([]byte(tt.data))
			if tt.expectedMark == 0 {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedCIDRs, cidrs)
			assert.Equal(t, tt.expectedMark, mark)
		})
	}
}

func TestParseAWSConnmarkChainRules(t *testing.T) {
	tests := []struct {
		name         string
		rules        []string
		expectedNext string
		expectedMark uint32
		expectedErr  bool
	}{
		{name: "VPC CNI v1.16.2 to v1.22", rules: awsConnmarkChainRules, expectedMark: 0x80},
		{
			name: "custom mark",
			rules: []string{
				"-N AWS-CONNMARK-CHAIN-0",
				`-A AWS-CONNMARK-CHAIN-0 -d 10.0.0.0/16 -m comment --comment "AWS CONNMARK CHAIN" -j RETURN`,
				`-A AWS-CONNMARK-CHAIN-0 -m comment --comment "AWS, CONNMARK" -j CONNMARK --set-xmark 0x100/0x100`,
			},
			expectedMark: 0x100,
		},
		{
			name: "one chain per destination, VPC CNI v1.16.1 and earlier",
			rules: []string{
				"-N AWS-CONNMARK-CHAIN-0",
				`-A AWS-CONNMARK-CHAIN-0 ! -d 10.0.0.0/16 -m comment --comment "AWS CONNMARK CHAIN, VPC CIDR" -j AWS-CONNMARK-CHAIN-1`,
			},
			expectedNext: "AWS-CONNMARK-CHAIN-1",
		},
		{name: "flushed", rules: []string{"-N AWS-CONNMARK-CHAIN-0"}, expectedErr: true},
		{name: "no mark rule", rules: awsConnmarkChainRules[:2], expectedErr: true},
		{name: "mark rule not last", rules: []string{awsConnmarkChainRules[0], awsConnmarkChainRules[2], awsConnmarkChainRules[1]}, expectedErr: true},
		{
			name:        "value and mask differ",
			rules:       []string{awsConnmarkChainRules[1], `-A AWS-CONNMARK-CHAIN-0 -j CONNMARK --set-xmark 0x80/0xff`},
			expectedErr: true,
		},
		{
			name:        "unexpected rule",
			rules:       []string{`-A AWS-CONNMARK-CHAIN-0 -j ACCEPT`, awsConnmarkChainRules[2]},
			expectedErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next, mark, err := parseAWSConnmarkChainRules(awsConnmarkChain, tt.rules)
			if tt.expectedErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedNext, next)
			assert.Equal(t, tt.expectedMark, mark)
		})
	}
}

func fakeAWSCNISNATMarkChain(t *testing.T, data string, found bool, err error) {
	original := listAWSCNISNATMarkChain
	t.Cleanup(func() { listAWSCNISNATMarkChain = original })
	listAWSCNISNATMarkChain = func(context.Context) ([]byte, bool, error) {
		return []byte(data), found, err
	}
}

func eksNFTablesRules(nft *knftables.Fake) map[string][]string {
	if nft.Table == nil {
		return nil
	}
	rules := map[string][]string{}
	for name, chain := range nft.Table.Chains {
		rules[name] = []string{}
		for _, rule := range chain.Rules {
			rules[name] = append(rules[name], rule.Rule)
		}
	}
	return rules
}

func expectedEKSNFTablesRules(mark string, cidrs ...string) map[string][]string {
	snatMark := []string{}
	for _, cidr := range cidrs {
		snatMark = append(snatMark, "ip daddr "+cidr+" return")
	}
	return map[string][]string{
		eksNFTablesPreRoutingChain: {
			"fib daddr type local return",
			"iifname antrea-gw0 jump snat-mark",
			"iifname antrea-gw0 ct mark and " + mark + " == " + mark + " meta mark set meta mark or " + mark,
		},
		eksNFTablesSNATMarkChain: append(snatMark, "ct mark set ct mark or "+mark),
	}
}

func TestSyncEKSNFTables(t *testing.T) {
	nft := knftables.NewFake(knftables.IPv4Family, eksNFTablesTable)
	c := &Client{
		nodeConfig:  &config.NodeConfig{GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"}},
		eksNFTables: nft,
	}
	state := eksConnmarkState{exemptCIDRs: []string{"10.0.0.0/16", "192.0.2.10/32"}, mark: 0x80}

	// The VPC CNI sets the mark in nftables: Antrea sets it for its gateway.
	require.NoError(t, c.syncEKSNFTables(context.TODO(), state))
	assert.Equal(t, expectedEKSNFTablesRules("0x80", "10.0.0.0/16", "192.0.2.10/32"), eksNFTablesRules(nft))
	prerouting := nft.Table.Chains[eksNFTablesPreRoutingChain]
	assert.Equal(t, knftables.NATType, *prerouting.Type)
	assert.Equal(t, knftables.PreroutingHook, *prerouting.Hook)
	assert.Equal(t, knftables.DNATPriority+"+10", *prerouting.Priority)

	// A second sync with other destinations and another mark replaces the rules.
	state = eksConnmarkState{exemptCIDRs: []string{"10.0.0.0/16"}, mark: 0x100}
	require.NoError(t, c.syncEKSNFTables(context.TODO(), state))
	assert.Equal(t, expectedEKSNFTablesRules("0x100", "10.0.0.0/16"), eksNFTablesRules(nft))

	// The VPC CNI sets the mark in iptables: the table is removed.
	state = eksConnmarkState{iptables: true, mark: 0x80}
	require.NoError(t, c.syncEKSNFTables(context.TODO(), state))
	assert.Nil(t, nft.Table)
	require.NoError(t, c.syncEKSNFTables(context.TODO(), state))
	assert.Nil(t, nft.Table)
}

func newEKSTestClient(t *testing.T) (*Client, *iptablestest.MockInterface, *knftables.Fake) {
	ctrl := gomock.NewController(t)
	mockIPTables := iptablestest.NewMockInterface(ctrl)
	mockIPTables.EXPECT().EnsureChain(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	mockIPTables.EXPECT().AppendRule(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	mockIPTables.EXPECT().ListChains(gomock.Any(), iptables.FilterTable).Return(nil, nil).AnyTimes()
	nft := knftables.NewFake(knftables.IPv4Family, eksNFTablesTable)
	c := &Client{
		iptables: mockIPTables,
		networkConfig: &config.NetworkConfig{
			TrafficEncapMode: config.TrafficEncapModeNetworkPolicyOnly,
			IPv4Enabled:      true,
		},
		nodeConfig: &config.NodeConfig{
			PodIPv4CIDR:   ip.MustParseCIDR("172.16.10.0/24"),
			GatewayConfig: &config.GatewayConfig{Name: "antrea-gw0"},
		},
		isCloudEKS:    true,
		deterministic: true,
		iptablesCache: newIPTablesCache(),
		eksNFTables:   nft,
	}
	return c, mockIPTables, nft
}

func expectAWSConnmarkChains(mockIPTables *iptablestest.MockInterface, chains map[string][]string) {
	mockIPTables.EXPECT().ChainExists(iptables.ProtocolIPv4, iptables.NATTable, awsConnmarkChain).Return(chains != nil, nil)
	for chain, rules := range chains {
		mockIPTables.EXPECT().ListRules(iptables.ProtocolIPv4, iptables.NATTable, chain).Return(map[iptables.Protocol][]string{iptables.ProtocolIPv4: rules}, nil)
	}
}

func eksMangleRule(mark string) string {
	return `-A ANTREA-PREROUTING -m comment --comment "Antrea: AWS, primary ENI" -i antrea-gw0 -j CONNMARK --restore-mark --nfmask ` + mark + ` --ctmask ` + mark
}

func eksNATRules(mark string) string {
	return `-A ANTREA-PREROUTING -i antrea-gw0 -m comment --comment "Antrea: AWS, outbound connections" -j AWS-CONNMARK-CHAIN-0
-A ANTREA-PREROUTING -m comment --comment "Antrea: AWS, CONNMARK (first packet)" -j CONNMARK --restore-mark --nfmask ` + mark + ` --ctmask ` + mark
}

func TestSyncIPTablesEKSConnmark(t *testing.T) {
	customMarkJSON := strings.Replace(awsCNISNATMarkChainJSON, "128]", "256]", 1)
	tests := []struct {
		name          string
		nftData       string
		nftFound      bool
		nftErr        error
		iptablesCalls bool
		// nil when awsConnmarkChain does not exist.
		iptablesChains   map[string][]string
		expectedErr      bool
		expectedMark     string
		expectedNATRules bool
		expectedNFTRules map[string][]string
	}{
		{
			name:             "VPC CNI marks in nftables",
			nftData:          awsCNISNATMarkChainJSON,
			nftFound:         true,
			expectedMark:     "0x80",
			expectedNFTRules: expectedEKSNFTablesRules("0x80", "10.0.0.0/16", "192.0.2.10/32"),
		},
		{
			name:             "VPC CNI marks in nftables with a custom mark",
			nftData:          customMarkJSON,
			nftFound:         true,
			expectedMark:     "0x100",
			expectedNFTRules: expectedEKSNFTablesRules("0x100", "10.0.0.0/16", "192.0.2.10/32"),
		},
		{
			name:             "VPC CNI marks in iptables",
			iptablesCalls:    true,
			iptablesChains:   map[string][]string{awsConnmarkChain: awsConnmarkChainRules},
			expectedMark:     "0x80",
			expectedNATRules: true,
		},
		{
			name:          "VPC CNI marks in iptables with a custom mark",
			iptablesCalls: true,
			iptablesChains: map[string][]string{awsConnmarkChain: {
				awsConnmarkChainRules[0], awsConnmarkChainRules[1],
				`-A AWS-CONNMARK-CHAIN-0 -m comment --comment "AWS, CONNMARK" -j CONNMARK --set-xmark 0x100/0x100`,
			}},
			expectedMark:     "0x100",
			expectedNATRules: true,
		},
		{
			name:          "VPC CNI marks in iptables with one chain per destination",
			iptablesCalls: true,
			iptablesChains: map[string][]string{
				awsConnmarkChain:       {`-A AWS-CONNMARK-CHAIN-0 ! -d 10.0.0.0/16 -j AWS-CONNMARK-CHAIN-1`},
				"AWS-CONNMARK-CHAIN-1": {`-A AWS-CONNMARK-CHAIN-1 -j CONNMARK --set-xmark 0x80/0x80`},
			},
			expectedMark:     "0x80",
			expectedNATRules: true,
		},
		{
			// The iptables chain is not checked.
			name:        "invalid nftables chain",
			nftData:     awsCNISNATMarkChainWithoutMarkJSON,
			nftFound:    true,
			expectedErr: true,
		},
		{
			name:           "flushed iptables chain",
			iptablesCalls:  true,
			iptablesChains: map[string][]string{awsConnmarkChain: {"-N AWS-CONNMARK-CHAIN-0"}},
			expectedErr:    true,
		},
		{
			name:          "no VPC CNI rules",
			iptablesCalls: true,
			expectedErr:   true,
		},
		{
			name:        "nftables error",
			nftErr:      errors.New("nft failed"),
			expectedErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, mockIPTables, nft := newEKSTestClient(t)
			fakeAWSCNISNATMarkChain(t, tt.nftData, tt.nftFound, tt.nftErr)
			if tt.iptablesCalls {
				expectAWSConnmarkChains(mockIPTables, tt.iptablesChains)
			}
			var restored string
			if !tt.expectedErr {
				mockIPTables.EXPECT().Restore(gomock.Any(), false, false).DoAndReturn(func(data string, _, _ bool) error {
					restored = data
					return nil
				})
			}

			err := c.syncIPTables(false)
			if tt.expectedErr {
				assert.Error(t, err)
				assert.Nil(t, nft.Table)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, restored, eksMangleRule(tt.expectedMark))
			if tt.expectedNATRules {
				assert.Contains(t, restored, eksNATRules(tt.expectedMark))
			} else {
				assert.NotContains(t, restored, "AWS-CONNMARK-CHAIN-0")
				assert.NotContains(t, restored, "Antrea: AWS, CONNMARK (first packet)")
			}
			assert.Equal(t, tt.expectedNFTRules, eksNFTablesRules(nft))
		})
	}
}

// TestSyncIPTablesEKSConnmarkTransition checks the order of the iptables and nftables changes
// when the VPC CNI moves the mark between iptables and nftables, and that a failed check keeps
// the rules from the last successful one.
func TestSyncIPTablesEKSConnmarkTransition(t *testing.T) {
	c, mockIPTables, nft := newEKSTestClient(t)
	nftRules := expectedEKSNFTablesRules("0x80", "10.0.0.0/16", "192.0.2.10/32")
	expectRestore := func(check func(data string)) {
		mockIPTables.EXPECT().Restore(gomock.Any(), false, false).DoAndReturn(func(data string, _, _ bool) error {
			check(data)
			return nil
		})
	}

	// The VPC CNI marks in iptables.
	fakeAWSCNISNATMarkChain(t, "", false, nil)
	expectAWSConnmarkChains(mockIPTables, map[string][]string{awsConnmarkChain: awsConnmarkChainRules})
	expectRestore(func(data string) { assert.Contains(t, data, eksNATRules("0x80")) })
	require.NoError(t, c.syncIPTables(false))
	assert.Nil(t, nft.Table)

	// The VPC CNI marks in nftables: the nftables rules exist before the jump is removed.
	fakeAWSCNISNATMarkChain(t, awsCNISNATMarkChainJSON, true, nil)
	expectRestore(func(data string) {
		assert.Equal(t, nftRules, eksNFTablesRules(nft))
		assert.NotContains(t, data, "AWS-CONNMARK-CHAIN-0")
	})
	require.NoError(t, c.syncIPTables(false))

	// The VPC CNI chain cannot be checked: all rules are kept, and the error is returned.
	fakeAWSCNISNATMarkChain(t, strings.Replace(awsCNISNATMarkChainWithoutMarkJSON, "192.0.2.10", "192.0.2.11", 1), true, nil)
	expectRestore(func(data string) {
		assert.Contains(t, data, eksMangleRule("0x80"))
		assert.NotContains(t, data, "AWS-CONNMARK-CHAIN-0")
	})
	assert.ErrorContains(t, c.syncIPTables(false), "keeping the rules from the last successful check")
	assert.Equal(t, nftRules, eksNFTablesRules(nft))

	// The VPC CNI marks in iptables again: the jump exists before the nftables rules are removed.
	fakeAWSCNISNATMarkChain(t, "", false, nil)
	expectAWSConnmarkChains(mockIPTables, map[string][]string{awsConnmarkChain: awsConnmarkChainRules})
	expectRestore(func(data string) {
		assert.Contains(t, data, eksNATRules("0x80"))
		assert.Equal(t, nftRules, eksNFTablesRules(nft))
	})
	require.NoError(t, c.syncIPTables(false))
	assert.Nil(t, nft.Table)
}

// failingNFTables fails every transaction while err is set.
type failingNFTables struct {
	*knftables.Fake
	err error
}

func (f *failingNFTables) Run(ctx context.Context, tx *knftables.Transaction) error {
	if f.err != nil {
		return f.err
	}
	return f.Fake.Run(ctx, tx)
}

// TestSyncIPTablesEKSConnmarkFailedInstall checks that when the rules for a new VPC CNI state fail
// to install, and the next check fails, the rules are written for the state that is installed.
func TestSyncIPTablesEKSConnmarkFailedInstall(t *testing.T) {
	nftRules := expectedEKSNFTablesRules("0x80", "10.0.0.0/16", "192.0.2.10/32")
	tests := []struct {
		name string
		// installedNFTData is the VPC CNI nftables chain when the rules are installed, or empty
		// when the VPC CNI marks in iptables.
		installedNFTData string
		// nextNFTData is the VPC CNI nftables chain when the rules fail to install.
		nextNFTData string
		// failRestore fails iptables-restore instead of the nftables transaction.
		failRestore      bool
		expectedNATRules bool
		expectedNFTRules map[string][]string
	}{
		{
			name:             "from iptables to nftables, nftables fails",
			nextNFTData:      awsCNISNATMarkChainJSON,
			expectedNATRules: true,
		},
		{
			name:             "from iptables to nftables, iptables-restore fails",
			nextNFTData:      awsCNISNATMarkChainJSON,
			failRestore:      true,
			expectedNATRules: true,
			expectedNFTRules: nftRules,
		},
		{
			name:             "new mark in nftables, nftables fails",
			installedNFTData: awsCNISNATMarkChainJSON,
			nextNFTData:      strings.Replace(awsCNISNATMarkChainJSON, "128]", "256]", 1),
			expectedNFTRules: nftRules,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, mockIPTables, nft := newEKSTestClient(t)
			nftables := &failingNFTables{Fake: nft}
			c.eksNFTables = nftables

			// The rules are installed.
			if tt.installedNFTData != "" {
				fakeAWSCNISNATMarkChain(t, tt.installedNFTData, true, nil)
			} else {
				fakeAWSCNISNATMarkChain(t, "", false, nil)
				expectAWSConnmarkChains(mockIPTables, map[string][]string{awsConnmarkChain: awsConnmarkChainRules})
			}
			mockIPTables.EXPECT().Restore(gomock.Any(), false, false).Return(nil)
			require.NoError(t, c.syncIPTables(false))

			// The rules for a new state fail to install.
			fakeAWSCNISNATMarkChain(t, tt.nextNFTData, true, nil)
			if tt.failRestore {
				mockIPTables.EXPECT().Restore(gomock.Any(), false, false).Return(errors.New("iptables-restore failed"))
			} else {
				nftables.err = errors.New("nft failed")
			}
			require.Error(t, c.syncIPTables(false))
			nftables.err = nil

			// The check fails: the rules are written for the installed state.
			fakeAWSCNISNATMarkChain(t, "", false, errors.New("nft failed"))
			var restored string
			mockIPTables.EXPECT().Restore(gomock.Any(), false, false).DoAndReturn(func(data string, _, _ bool) error {
				restored = data
				return nil
			})
			assert.ErrorContains(t, c.syncIPTables(false), "keeping the rules from the last successful check")
			assert.Contains(t, restored, eksMangleRule("0x80"))
			if tt.expectedNATRules {
				assert.Contains(t, restored, eksNATRules("0x80"))
			} else {
				assert.NotContains(t, restored, "AWS-CONNMARK-CHAIN-0")
			}
			assert.Equal(t, tt.expectedNFTRules, eksNFTablesRules(nft))
		})
	}
}
