// Copyright 2020 Antrea Authors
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

package querier

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"antrea.io/antrea/v2/pkg/agent/config"
	interfacestoretest "antrea.io/antrea/v2/pkg/agent/interfacestore/testing"
	openflowtest "antrea.io/antrea/v2/pkg/agent/openflow/testing"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	binding "antrea.io/antrea/v2/pkg/ovs/openflow"
	ovsconfigtest "antrea.io/antrea/v2/pkg/ovs/ovsconfig/testing"
	queriertest "antrea.io/antrea/v2/pkg/querier/testing"
)

const (
	ovsVersion          = "2.10.0"
	defaultNPLPortRange = "61000-62001"
)

func getIPNet(ip string) *net.IPNet {
	_, ipNet, _ := net.ParseCIDR(ip)
	return ipNet
}

// getIPNetWithIP parses a CIDR string and returns an IPNet with the original host IP
// (not the network address). For example, "10.10.0.10/24" will have IP=10.10.0.10
// instead of IP=10.10.0.0 which is what ParseCIDR normally returns.
func getIPNetWithIP(ipStr string) *net.IPNet {
	ip, ipNet, _ := net.ParseCIDR(ipStr)
	ipNet.IP = ip
	return ipNet
}

func TestAgentQuerierGetAgentInfo(t *testing.T) {
	ctrl := gomock.NewController(t)
	interfaceStore := interfacestoretest.NewMockInterfaceStore(ctrl)
	interfaceStore.EXPECT().GetContainerInterfaceNum().Return(2).AnyTimes()

	ofClient := openflowtest.NewMockClient(ctrl)
	ofClient.EXPECT().GetFlowTableStatus().Return([]binding.TableStatus{
		{
			ID:        1,
			Name:      "1",
			FlowCount: 2,
		},
	}).AnyTimes()
	ofClient.EXPECT().IsConnected().Return(true).AnyTimes()

	ovsBridgeClient := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
	ovsBridgeClient.EXPECT().GetOVSVersion().Return(ovsVersion, nil).AnyTimes()

	networkPolicyInfoQuerier := queriertest.NewMockAgentNetworkPolicyInfoQuerier(ctrl)
	networkPolicyInfoQuerier.EXPECT().GetNetworkPolicyNum().Return(10).AnyTimes()
	networkPolicyInfoQuerier.EXPECT().GetAppliedToGroupNum().Return(20).AnyTimes()
	networkPolicyInfoQuerier.EXPECT().GetAddressGroupNum().Return(30).AnyTimes()
	networkPolicyInfoQuerier.EXPECT().GetControllerConnectionStatus().Return(true).AnyTimes()

	tests := []struct {
		name              string
		nodeConfig        *config.NodeConfig
		networkConfig     *config.NetworkConfig
		apiPort           int
		partial           bool
		expectedAgentInfo *v1beta1.AntreaAgentInfo
	}{
		{
			name: "networkPolicyOnly-mode non-partial",
			nodeConfig: &config.NodeConfig{
				UID:                        "node-uid",
				Name:                       "foo",
				OVSBridge:                  "br-int",
				NodeTransportInterfaceName: "eth0",
				NodeTransportInterfaceMTU:  1500,
				NodeTransportIPv4Addr:      getIPNetWithIP("10.10.0.10/24"),
			},
			networkConfig: &config.NetworkConfig{
				InterfaceMTU: 1450,
			},
			apiPort: 10350,
			partial: false,
			expectedAgentInfo: &v1beta1.AntreaAgentInfo{
				ObjectMeta:  v1.ObjectMeta{Name: "foo"},
				NodeRef:     corev1.ObjectReference{Kind: "Node", Name: "foo", UID: "node-uid"},
				NodeSubnets: []string{},
				OVSInfo: v1beta1.OVSInfo{
					Version:    ovsVersion,
					BridgeName: "br-int",
					FlowTable:  map[string]int32{"1": 2},
				},
				NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
					NetworkPolicyNum:  10,
					AppliedToGroupNum: 20,
					AddressGroupNum:   30,
				},
				LocalPodNum: 2,
				AgentConditions: []v1beta1.AgentCondition{
					{
						Type:   v1beta1.AgentHealthy,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.ControllerConnectionUp,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.OVSDBConnectionUp,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.OpenflowConnectionUp,
						Status: corev1.ConditionTrue,
					},
				},
				APIPort:                10350,
				NodePortLocalPortRange: defaultNPLPortRange,
				Version:                "UNKNOWN",
				NetworkInfo: v1beta1.NetworkInfo{
					TransportInterface:    "eth0",
					TransportInterfaceMTU: 1500,
					PodMTU:                1450,
					TransportInterfaceIPs: []string{"10.10.0.10/24"},
				},
			},
		},
		{
			name: "encap-mode non-partial",
			nodeConfig: &config.NodeConfig{
				UID:                        "node-uid",
				Name:                       "foo",
				OVSBridge:                  "br-int",
				PodIPv4CIDR:                getIPNet("20.20.20.0/24"),
				PodIPv6CIDR:                getIPNet("2001:ab03:cd04:55ef::/64"),
				NodeTransportInterfaceName: "eth0",
				NodeTransportInterfaceMTU:  1500,
				NodeTransportIPv4Addr:      getIPNetWithIP("10.10.0.10/24"),
				NodeTransportIPv6Addr:      getIPNetWithIP("2001:ab03:cd04:55ef::10/64"),
			},
			networkConfig: &config.NetworkConfig{
				InterfaceMTU: 1450,
			},
			apiPort: 10350,
			partial: false,
			expectedAgentInfo: &v1beta1.AntreaAgentInfo{
				ObjectMeta:  v1.ObjectMeta{Name: "foo"},
				NodeRef:     corev1.ObjectReference{Kind: "Node", Name: "foo", UID: "node-uid"},
				NodeSubnets: []string{"20.20.20.0/24", "2001:ab03:cd04:55ef::/64"},
				OVSInfo: v1beta1.OVSInfo{
					Version:    ovsVersion,
					BridgeName: "br-int",
					FlowTable:  map[string]int32{"1": 2},
				},
				NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
					NetworkPolicyNum:  10,
					AppliedToGroupNum: 20,
					AddressGroupNum:   30,
				},
				LocalPodNum: 2,
				AgentConditions: []v1beta1.AgentCondition{
					{
						Type:   v1beta1.AgentHealthy,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.ControllerConnectionUp,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.OVSDBConnectionUp,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.OpenflowConnectionUp,
						Status: corev1.ConditionTrue,
					},
				},
				APIPort:                10350,
				NodePortLocalPortRange: defaultNPLPortRange,
				Version:                "UNKNOWN",
				NetworkInfo: v1beta1.NetworkInfo{
					TransportInterface:    "eth0",
					TransportInterfaceMTU: 1500,
					PodMTU:                1450,
					TransportInterfaceIPs: []string{"10.10.0.10/24", "2001:ab03:cd04:55ef::10/64"},
				},
			},
		},
		{
			name: "externalNode non-partial",
			nodeConfig: &config.NodeConfig{
				UID:       "external-node-uid",
				Name:      "vm-foo",
				Namespace: "vm-ns",
				Type:      config.ExternalNode,
				OVSBridge: "br-int",
			},
			networkConfig: &config.NetworkConfig{},
			apiPort:       10350,
			partial:       false,
			expectedAgentInfo: &v1beta1.AntreaAgentInfo{
				ObjectMeta: v1.ObjectMeta{Name: "vm-foo"},
				NodeRef: corev1.ObjectReference{
					Kind:      "ExternalNode",
					Namespace: "vm-ns",
					Name:      "vm-foo",
					UID:       "external-node-uid",
				},
				NodeSubnets: []string{},
				OVSInfo: v1beta1.OVSInfo{
					Version:    ovsVersion,
					BridgeName: "br-int",
					FlowTable:  map[string]int32{"1": 2},
				},
				NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
					NetworkPolicyNum:  10,
					AppliedToGroupNum: 20,
					AddressGroupNum:   30,
				},
				LocalPodNum: 2,
				AgentConditions: []v1beta1.AgentCondition{
					{
						Type:   v1beta1.AgentHealthy,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.ControllerConnectionUp,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.OVSDBConnectionUp,
						Status: corev1.ConditionTrue,
					},
					{
						Type:   v1beta1.OpenflowConnectionUp,
						Status: corev1.ConditionTrue,
					},
				},
				APIPort:                10350,
				NodePortLocalPortRange: defaultNPLPortRange,
				Version:                "UNKNOWN",
				NetworkInfo: v1beta1.NetworkInfo{
					TransportInterfaceIPs: []string{},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			aq := agentQuerier{
				nodeConfig:               tt.nodeConfig,
				networkConfig:            tt.networkConfig,
				interfaceStore:           interfaceStore,
				ofClient:                 ofClient,
				ovsBridgeClient:          ovsBridgeClient,
				networkPolicyInfoQuerier: networkPolicyInfoQuerier,
				apiPort:                  tt.apiPort,
				nplRange:                 defaultNPLPortRange,
			}
			agentInfo := &v1beta1.AntreaAgentInfo{}
			aq.GetAgentInfo(agentInfo, tt.partial)
			// Check AgentConditions separately as it contains timestamp we cannot predict.
			assert.Equal(t, len(tt.expectedAgentInfo.AgentConditions), len(agentInfo.AgentConditions))
			for i := range agentInfo.AgentConditions {
				assert.Equal(t, tt.expectedAgentInfo.AgentConditions[i].Status, agentInfo.AgentConditions[i].Status)
				assert.Equal(t, tt.expectedAgentInfo.AgentConditions[i].Type, agentInfo.AgentConditions[i].Type)
			}
			// Exclude AgentConditions before comparing the whole objects.
			tt.expectedAgentInfo.AgentConditions = nil
			agentInfo.AgentConditions = nil
			assert.Equal(t, tt.expectedAgentInfo, agentInfo)
		})
	}
}
