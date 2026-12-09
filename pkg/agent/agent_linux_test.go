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

package agent

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	mock "go.uber.org/mock/gomock"

	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	ovsconfigtest "antrea.io/antrea/v2/pkg/ovs/ovsconfig/testing"
)

func mockSetInterfaceMTU(t *testing.T, returnErr error) {
}

func mockGetInterfaceByName(t *testing.T, ipDevice *net.Interface) {
	prevGetInterfaceByName := getInterfaceByName
	getInterfaceByName = func(name string) (*net.Interface, error) {
		return ipDevice, nil
	}
	t.Cleanup(func() { getInterfaceByName = prevGetInterfaceByName })
}

func TestPrepareOVSBridgeForK8sNode(t *testing.T) {
	macAddr, _ := net.ParseMAC("00:00:5e:00:53:01")
	_, nodeIPNet, _ := net.ParseCIDR("192.168.10.10/24")
	ipDevice := &net.Interface{
		Index:        10,
		MTU:          1500,
		Name:         "ens160",
		HardwareAddr: macAddr,
	}
	datapathID := "0000" + strings.ReplaceAll(macAddr.String(), ":", "")
	nodeConfig := &config.NodeConfig{
		UplinkNetConfig: &config.AdapterNetConfig{},
		NodeIPv4Addr:    nodeIPNet,
	}

	tests := []struct {
		name                  string
		connectUplinkToBridge bool
		expectedCalls         func(m *ovsconfigtest.MockOVSBridgeClient)
		expectedErr           string
	}{
		{
			name: "connectUplinkToBridge is false, do nothing",
		},
		{
			name:                  "failed to set datapath_id",
			connectUplinkToBridge: true,
			expectedCalls: func(m *ovsconfigtest.MockOVSBridgeClient) {
				m.EXPECT().SetDatapathID(datapathID).Return(fmt.Errorf("unable to set datapath_id"))
			},
			expectedErr: fmt.Sprintf("failed to set datapath_id %s: err=unable to set datapath_id", datapathID),
		},
		{
			name:                  "local port does not exist",
			connectUplinkToBridge: true,
			expectedCalls: func(m *ovsconfigtest.MockOVSBridgeClient) {
				m.EXPECT().SetDatapathID(datapathID).Return(nil)
				m.EXPECT().GetOFPort(ipDevice.Name).Return(int32(0), fmt.Errorf("interface not found"))
			},
		},
		{
			name:                  "uplink interface found",
			connectUplinkToBridge: true,
			expectedCalls: func(m *ovsconfigtest.MockOVSBridgeClient) {
				m.EXPECT().SetDatapathID(datapathID).Return(nil)
				mock.InOrder(
					m.EXPECT().GetOFPort(ipDevice.Name).Return(int32(config.DefaultHostInterfaceOFPort), nil),
					m.EXPECT().GetOFPort(ipDevice.Name+"~").Return(int32(config.DefaultUplinkOFPort), nil),
				)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			controller := mock.NewController(t)
			mockOVSBridgeClient := ovsconfigtest.NewMockOVSBridgeClient(controller)
			store := interfacestore.NewInterfaceStore()
			initializer := newAgentInitializer(mockOVSBridgeClient, store)
			initializer.nodeType = config.K8sNode
			initializer.connectUplinkToBridge = tt.connectUplinkToBridge
			initializer.nodeConfig = nodeConfig
			mockGetIPNetDeviceFromIP(t, nodeIPNet, ipDevice)
			mockGetInterfaceByName(t, ipDevice)
			if tt.expectedCalls != nil {
				tt.expectedCalls(mockOVSBridgeClient)
			}
			err := initializer.prepareOVSBridgeForK8sNode()
			if tt.expectedErr != "" {
				assert.ErrorContains(t, err, tt.expectedErr)
			} else {
				require.NoError(t, err)
				if tt.connectUplinkToBridge {
					assert.EqualValues(t, config.DefaultUplinkOFPort, initializer.nodeConfig.UplinkNetConfig.OFPort)
					assert.EqualValues(t, config.DefaultHostInterfaceOFPort, initializer.nodeConfig.HostInterfaceOFPort)
				}
			}
		})
	}
}

func TestConnectUplinkToOVSBridgeRetriesRenameMarkerCleanup(t *testing.T) {
	ctrl := mock.NewController(t)
	bridge := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
	bridge.EXPECT().CreateUplinkPort("eth0~", int32(0), map[string]string{
		"antrea-type": interfacestore.AntreaUplink,
	}).Return("uplink-uuid", nil)
	bridge.EXPECT().GetOFPort("eth0~").Return(int32(5), nil)

	origPrepare := prepareHostInterfaceConnectionFn
	prepareCalls := 0
	prepareHostInterfaceConnectionFn = func(ovsconfig.OVSBridgeClient, string, int32, map[string]string, int) (string, bool, error) {
		prepareCalls++
		return "eth0~", prepareCalls == 2, nil
	}
	t.Cleanup(func() { prepareHostInterfaceConnectionFn = origPrepare })

	store := interfacestore.NewInterfaceStore()
	origClear := clearHostInterfaceRenameMarkerFn
	clearCalls := 0
	clearHostInterfaceRenameMarkerFn = func(name string) error {
		require.Equal(t, "eth0~", name)
		_, exists := store.GetInterfaceByName(name)
		require.True(t, exists, "uplink must be registered before marker cleanup")
		clearCalls++
		return errors.New("temporary marker cleanup failure")
	}
	t.Cleanup(func() { clearHostInterfaceRenameMarkerFn = origClear })

	initializer := newAgentInitializer(bridge, store)
	initializer.connectUplinkToBridge = true
	initializer.nodeConfig = &config.NodeConfig{UplinkNetConfig: &config.AdapterNetConfig{Name: "eth0"}}

	require.NoError(t, initializer.ConnectUplinkToOVSBridge())
	uplinkInterface, exists := store.GetInterfaceByName("eth0~")
	require.True(t, exists)
	require.NotNil(t, uplinkInterface.OVSPortConfig)
	require.Equal(t, int32(5), uplinkInterface.OVSPortConfig.OFPort)
	// The second call takes the existing-uplink branch and retries cleanup
	// without creating a duplicate OVS port or adding another store entry.
	require.NoError(t, initializer.ConnectUplinkToOVSBridge())
	assert.Equal(t, 2, prepareCalls)
	assert.Equal(t, 2, clearCalls)
}

func TestConnectUplinkToOVSBridgePropagatesSetupErrors(t *testing.T) {
	for _, test := range []struct {
		name        string
		setupBridge func(*ovsconfigtest.MockOVSBridgeClient)
		wantErr     string
	}{
		{
			name: "create uplink port",
			setupBridge: func(bridge *ovsconfigtest.MockOVSBridgeClient) {
				bridge.EXPECT().CreateUplinkPort("eth0~", int32(0), map[string]string{
					"antrea-type": interfacestore.AntreaUplink,
				}).Return("", errors.New("create failed"))
			},
			wantErr: "create failed",
		},
		{
			name: "get uplink OFPort",
			setupBridge: func(bridge *ovsconfigtest.MockOVSBridgeClient) {
				bridge.EXPECT().CreateUplinkPort("eth0~", int32(0), map[string]string{
					"antrea-type": interfacestore.AntreaUplink,
				}).Return("uplink-uuid", nil)
				bridge.EXPECT().GetOFPort("eth0~").Return(int32(0), errors.New("ofport unavailable"))
			},
			wantErr: "ofport unavailable",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctrl := mock.NewController(t)
			bridge := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
			test.setupBridge(bridge)
			store := interfacestore.NewInterfaceStore()
			initializer := newAgentInitializer(bridge, store)
			initializer.connectUplinkToBridge = true
			initializer.nodeConfig = &config.NodeConfig{UplinkNetConfig: &config.AdapterNetConfig{Name: "eth0"}}

			origPrepare := prepareHostInterfaceConnectionFn
			prepareHostInterfaceConnectionFn = func(ovsconfig.OVSBridgeClient, string, int32, map[string]string, int) (string, bool, error) {
				return "eth0~", false, nil
			}
			t.Cleanup(func() { prepareHostInterfaceConnectionFn = origPrepare })
			clearCalls := 0
			origClear := clearHostInterfaceRenameMarkerFn
			clearHostInterfaceRenameMarkerFn = func(string) error {
				clearCalls++
				return nil
			}
			t.Cleanup(func() { clearHostInterfaceRenameMarkerFn = origClear })

			err := initializer.ConnectUplinkToOVSBridge()
			require.ErrorContains(t, err, test.wantErr)
			assert.Zero(t, clearCalls, "marker cleanup must not run before successful OVS setup")
			_, exists := store.GetInterfaceByName("eth0~")
			assert.False(t, exists)
		})
	}
}
