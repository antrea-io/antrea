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

package cniserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
	"uuid"

	cnitypes "github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"

	"antrea.io/antrea/v2/pkg/agent/cniserver/ipam"
	ipamtest "antrea.io/antrea/v2/pkg/agent/cniserver/ipam/testing"
	cniservertest "antrea.io/antrea/v2/pkg/agent/cniserver/testing"
	types "antrea.io/antrea/v2/pkg/agent/cniserver/types"
	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	openflowtest "antrea.io/antrea/v2/pkg/agent/openflow/testing"
	routetest "antrea.io/antrea/v2/pkg/agent/route/testing"
	typestest "antrea.io/antrea/v2/pkg/agent/types/testing"
	"antrea.io/antrea/v2/pkg/agent/util"
	cnipb "antrea.io/antrea/v2/pkg/apis/cni/v1beta1"
	ovsconfigtest "antrea.io/antrea/v2/pkg/ovs/ovsconfig/testing"
	"antrea.io/antrea/v2/pkg/util/channel"
	utilip "antrea.io/antrea/v2/pkg/util/ip"
)

var mockCNIDeleteChecker *typestest.MockCNIDeleteChecker

var (
	// pod4 reports an IP in its status, but has no corresponding interface in the interface
	// store.
	pod4 = &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "p4",
			Namespace: testPodNamespace,
		},
		Spec: v1.PodSpec{
			NodeName: nodeName,
		},
		Status: v1.PodStatus{
			PodIPs: []v1.PodIP{
				{IP: "1.1.1.3"},
			},
		},
	}
	// undeletableInterface corresponds to a Pod which no longer exists, but which cannot be
	// removed from the interface store because deleting the OVS port fails.
	undeletableInterface = &interfacestore.InterfaceConfig{
		InterfaceName: "iface5",
		Type:          interfacestore.ContainerInterface,
		IPs:           []net.IP{net.ParseIP("1.1.1.4")},
		MAC:           utilip.MustParseMAC("00:11:22:33:44:03"),
		OVSPortConfig: &interfacestore.OVSPortConfig{
			PortUUID: generateUUID(),
			OFPort:   int32(5),
		},
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
			PodName:      "another-non-existing-pod",
			PodNamespace: testPodNamespace,
			ContainerID:  generateUUID(),
			NetNS:        "netns4",
		},
	}
)

func TestValidatePrevResult(t *testing.T) {
	cniServer := newCNIServer(t)
	cniVersion := supportedCNIVersion
	networkCfg := generateNetworkConfiguration("", cniVersion, "", testIpamType)
	k8sPodArgs := &types.K8sArgs{}
	cnitypes.LoadArgs(args, k8sPodArgs)
	networkCfg.PrevResult = nil
	ipamResult := ipamtest.GenerateIPAMResult(ips, routes, dns)
	networkCfg.RawPrevResult, _ = translateRawPrevResult(ipamResult, cniVersion)

	prevResult, _ := cniServer.parsePrevResultFromRequest(networkCfg)
	containerIface := &current.Interface{Name: ifname, Sandbox: netns}
	containerID := uuid.NewV4().String()
	hostIfaceName := util.GenerateContainerInterfaceName(testPodNameA, testPodNamespace, containerID)
	hostIface := &current.Interface{Name: hostIfaceName}
	prevResult.Interfaces = []*current.Interface{hostIface, containerIface}

	baseCNIConfig := func() *CNIConfig {
		cniConfig := &CNIConfig{NetworkConfig: networkCfg, CniCmdArgs: &cnipb.CniCmdArgs{Args: args}}
		cniConfig.ContainerId = containerID
		return cniConfig
	}

	t.Run("Invalid container interface veth", func(t *testing.T) {
		cniConfig := baseCNIConfig()
		cniConfig.Ifname = "invalid_iface" // invalid
		sriovVFDeviceID := ""
		response := cniServer.validatePrevResult(cniConfig.CniCmdArgs, prevResult, sriovVFDeviceID)
		checkErrorResponse(
			t, response, cnipb.ErrorCode_INVALID_NETWORK_CONFIG,
			"prevResult does not match network configuration",
		)
	})

	t.Run("Invalid container interface SR-IOV VF", func(t *testing.T) {
		cniConfig := baseCNIConfig()
		cniConfig.Ifname = "invalid_iface" // invalid
		sriovVFDeviceID := "0000:03:00.6"
		response := cniServer.validatePrevResult(cniConfig.CniCmdArgs, prevResult, sriovVFDeviceID)
		checkErrorResponse(
			t, response, cnipb.ErrorCode_INVALID_NETWORK_CONFIG,
			"prevResult does not match network configuration",
		)
	})

	t.Run("Interface check failure veth", func(t *testing.T) {
		cniConfig := baseCNIConfig()
		cniConfig.Ifname = ifname
		cniConfig.Netns = "invalid_netns"
		sriovVFDeviceID := ""
		cniServer.podConfigurator, _ = newPodConfigurator(nil, nil, nil, nil, nil, nil, "", false, false, channel.NewSubscribableChannel("PodUpdate", 100), nil, nil)
		response := cniServer.validatePrevResult(cniConfig.CniCmdArgs, prevResult, sriovVFDeviceID)
		checkErrorResponse(t, response, cnipb.ErrorCode_CHECK_INTERFACE_FAILURE, "")
	})

	t.Run("Interface check failure SR-IOV VF", func(t *testing.T) {
		cniConfig := baseCNIConfig()
		cniConfig.Ifname = ifname
		cniConfig.Netns = "invalid_netns"
		sriovVFDeviceID := "0000:03:00.6"
		prevResult.Interfaces = []*current.Interface{hostIface, containerIface}
		cniServer.podConfigurator, _ = newPodConfigurator(nil, nil, nil, nil, nil, nil, "", true, false, channel.NewSubscribableChannel("PodUpdate", 100), nil, nil)
		response := cniServer.validatePrevResult(cniConfig.CniCmdArgs, prevResult, sriovVFDeviceID)
		checkErrorResponse(t, response, cnipb.ErrorCode_CHECK_INTERFACE_FAILURE, "")
	})
}

func TestRemoveInterface(t *testing.T) {
	controller := gomock.NewController(t)
	mockOVSBridgeClient = ovsconfigtest.NewMockOVSBridgeClient(controller)
	mockOFClient = openflowtest.NewMockClient(controller)
	ifaceStore = interfacestore.NewInterfaceStore()
	mockRoute = routetest.NewMockInterface(controller)
	gwMAC, _ := net.ParseMAC("00:00:11:11:11:11")
	podConfigurator, err := newPodConfigurator(nil, mockOVSBridgeClient, mockOFClient, mockRoute, ifaceStore, gwMAC, "system", false, false, channel.NewSubscribableChannel("PodUpdate", 100), nil, nil)
	require.Nil(t, err, "No error expected in podConfigurator constructor")

	containerMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	containerIP := net.ParseIP("1.1.1.1")

	var containerID string
	var podName string
	var hostIfaceName string
	var fakePortUUID string

	newContainerConfig := func(name string) *interfacestore.InterfaceConfig {
		containerID = uuid.NewV4().String()
		podName = name
		hostIfaceName = util.GenerateContainerInterfaceName(podName, testPodNamespace, containerID)
		fakePortUUID = uuid.NewV4().String()

		containerConfig := interfacestore.NewContainerInterface(
			hostIfaceName,
			containerID,
			podName,
			testPodNamespace,
			"eth0",
			"netns1",
			containerMAC,
			[]net.IP{containerIP},
			0)
		containerConfig.OVSPortConfig = &interfacestore.OVSPortConfig{PortUUID: fakePortUUID, OFPort: 0}
		return containerConfig
	}

	t.Run("Successful removal", func(t *testing.T) {
		containerCfg := newContainerConfig("test1")
		ifaceStore.AddInterface(containerCfg)

		mockOFClient.EXPECT().UninstallPodFlows(hostIfaceName).Return(nil)
		mockOVSBridgeClient.EXPECT().DeletePort(fakePortUUID).Return(nil)
		mockRoute.EXPECT().DeleteLocalAntreaFlexibleIPAMPodRule([]net.IP{containerIP}).Return(nil).Times(1)

		err := podConfigurator.removeInterfaces(containerID)
		require.Nil(t, err, "Failed to remove interface")
		_, found := ifaceStore.GetContainerInterface(containerID)
		assert.False(t, found, "Interface should not be in the local cache anymore")
	})

	t.Run("Error in OVS port delete", func(t *testing.T) {
		containerCfg := newContainerConfig("test2")
		ifaceStore.AddInterface(containerCfg)

		mockOVSBridgeClient.EXPECT().DeletePort(fakePortUUID).Return(fmt.Errorf("error while deleting OVS port"))
		mockOFClient.EXPECT().UninstallPodFlows(hostIfaceName).Return(nil)

		err := podConfigurator.removeInterfaces(containerID)
		require.NotNil(t, err, "Expected interface remove to fail")
		_, found := ifaceStore.GetContainerInterface(containerID)
		assert.True(t, found, "Interface should still be in local cache because of port deletion failure")
	})

	t.Run("Error in Pod flows delete", func(t *testing.T) {
		containerCfg := newContainerConfig("test3")
		ifaceStore.AddInterface(containerCfg)

		mockOFClient.EXPECT().UninstallPodFlows(hostIfaceName).Return(fmt.Errorf("failed to delete openflow entry"))

		err := podConfigurator.removeInterfaces(containerID)
		require.NotNil(t, err, "Expected interface remove to fail")
		_, found := ifaceStore.GetContainerInterface(containerID)
		assert.True(t, found, "Interface should still be in local cache because of flow deletion failure")
	})
}

func newMockCNIServer(t *testing.T, controller *gomock.Controller, ipamDriver ipam.IPAMDriver, ipamType string, enableSecondaryNetworkIPAM, isChaining, enableSecondaryNetwork bool) *CNIServer {
	mockOVSBridgeClient = ovsconfigtest.NewMockOVSBridgeClient(controller)
	mockOFClient = openflowtest.NewMockClient(controller)
	ifaceStore = interfacestore.NewInterfaceStore()
	mockRoute = routetest.NewMockInterface(controller)
	ipam.ResetIPAMDriver(ipamType, ipamDriver)
	cniServer := newCNIServer(t)
	cniServer.routeClient = mockRoute
	_, nodePodCIDRv4, _ := net.ParseCIDR("192.168.1.0/24")
	gwMAC, _ := net.ParseMAC("00:00:11:11:11:11")
	gateway := &config.GatewayConfig{Name: "", IPv4: gwIPv4, MAC: gwMAC}
	cniServer.nodeConfig = &config.NodeConfig{Name: "node1", PodIPv4CIDR: nodePodCIDRv4, GatewayConfig: gateway}
	cniServer.podConfigurator, _ = newPodConfigurator(nil, mockOVSBridgeClient, mockOFClient, mockRoute, ifaceStore, gwMAC, "system", false, false, channel.NewSubscribableChannel("PodUpdate", 100), nil, nil)
	cniServer.enableSecondaryNetworkIPAM = enableSecondaryNetworkIPAM
	cniServer.isChaining = isChaining
	if enableSecondaryNetwork {
		mockCNIDeleteChecker = typestest.NewMockCNIDeleteChecker(controller)
		cniServer.cniDeleteChecker = mockCNIDeleteChecker
	}
	cniServer.networkConfig = &config.NetworkConfig{InterfaceMTU: 1450}
	return cniServer
}

func createCNIRequestAndInterfaceName(t *testing.T, name string, cniType string, result *current.Result, ipamType string, withPreviousResult bool) (*cnipb.CniCmdRequest, string) {
	networkCfg := generateNetworkConfiguration("", supportedCNIVersion, cniType, ipamType)
	networkCfg.DNS = cnitypes.DNS{
		Nameservers: dns,
	}
	if withPreviousResult {
		networkCfg.RawPrevResult, _ = translateRawPrevResult(result, supportedCNIVersion)
	}
	podArgs := cniservertest.GenerateCNIArgs(name, testPodNamespace, testPodInfraContainerID)
	requestMsg, _ := newRequest(podArgs, networkCfg, "", t)
	return requestMsg, util.GenerateContainerInterfaceName(name, testPodNamespace, testPodInfraContainerID)
}

func TestCmdAdd(t *testing.T) {
	ctx := context.TODO()

	versionedIPAMResult, err := ipamResult.GetAsVersion(supportedCNIVersion)
	assert.NoError(t, err)

	for _, tc := range []struct {
		name                       string
		ipamType                   string
		ipamAdd                    bool
		ipamError                  error
		cniType                    string
		enableSecondaryNetworkIPAM bool
		isChaining                 bool
		connectOVS                 bool
		migrateRoute               bool
		addLocalIPAMRoute          bool
		addLocalIPAMRouteError     error
		containerIfaceExist        bool
		response                   *cnipb.CniCmdResponse
	}{
		{
			name:                       "secondary-IPAM",
			ipamType:                   ipam.AntreaIPAMType,
			cniType:                    "cniType",
			enableSecondaryNetworkIPAM: true,
			isChaining:                 false,
			ipamAdd:                    true,
			response:                   resultToResponse(versionedIPAMResult),
		}, {
			name:                       "secondary-IPAM-failure",
			ipamType:                   ipam.AntreaIPAMType,
			cniType:                    "cniType",
			enableSecondaryNetworkIPAM: true,
			isChaining:                 false,
			ipamAdd:                    true,
			ipamError:                  fmt.Errorf("failed to parse static addresses in the IPAM config"),
			response: &cnipb.CniCmdResponse{
				Error: &cnipb.Error{
					Code:    cnipb.ErrorCode_IPAM_FAILURE,
					Message: "failed to parse static addresses in the IPAM config",
				},
			},
		}, {
			name:                       "chaining",
			ipamType:                   "test-cni-ipam",
			enableSecondaryNetworkIPAM: false,
			isChaining:                 true,
			connectOVS:                 true,
			migrateRoute:               true,
			containerIfaceExist:        true,
		}, {
			name:                       "add-general-cni",
			ipamType:                   "test-cni-ipam",
			ipamAdd:                    true,
			enableSecondaryNetworkIPAM: false,
			isChaining:                 false,
			connectOVS:                 true,
			addLocalIPAMRoute:          true,
			containerIfaceExist:        true,
		}, {
			name:                       "add-general-cni-failure",
			ipamType:                   "test-cni-ipam",
			ipamAdd:                    true,
			enableSecondaryNetworkIPAM: false,
			isChaining:                 false,
			connectOVS:                 true,
			addLocalIPAMRoute:          true,
			addLocalIPAMRouteError:     fmt.Errorf("failed to configure route"),
			containerIfaceExist:        false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer mockGetNSPath(nil)()
			ipam.ResetIPAMResults()
			controller := gomock.NewController(t)
			ipamMock := ipamtest.NewMockIPAMDriver(controller)
			cniserver := newMockCNIServer(t, controller, ipamMock, tc.ipamType, tc.enableSecondaryNetworkIPAM, tc.isChaining, false)
			testIfaceConfigurator := newTestInterfaceConfigurator()
			requestMsg, hostInterfaceName := createCNIRequestAndInterfaceName(t, testPodNameA, tc.cniType, ipamResult, tc.ipamType, true)
			testIfaceConfigurator.hostIfaceName = hostInterfaceName
			cniserver.podConfigurator.ifConfigurator = testIfaceConfigurator
			if tc.ipamAdd {
				if tc.enableSecondaryNetworkIPAM {
					mockIPAMResult := ipamResult
					if tc.ipamError != nil {
						mockIPAMResult = nil
					}
					ipamSecondaryNetworkAdd = func(cniArgs *cnipb.CniCmdArgs, k8sArgs *types.K8sArgs, networkConfig *types.NetworkConfig) (*current.Result, error) {
						return mockIPAMResult, tc.ipamError
					}
					defer func() {
						ipamSecondaryNetworkAdd = ipam.SecondaryNetworkAdd
					}()
				} else {
					ipamMock.EXPECT().Add(gomock.Any(), gomock.Any(), gomock.Any()).Return(true, &ipam.IPAMResult{Result: *ipamResult}, tc.ipamError).Times(1)
				}
			}
			if tc.migrateRoute {
				mockRoute.EXPECT().MigrateRoutesToGw(hostInterfaceName).Return(nil).Times(1)
			}
			if tc.addLocalIPAMRoute {
				mockRoute.EXPECT().AddLocalAntreaFlexibleIPAMPodRule(gomock.Any()).Return(tc.addLocalIPAMRouteError).Times(1)
			}
			ovsPortID := generateUUID()
			if tc.connectOVS {
				mockOVSBridgeClient.EXPECT().CreatePort(hostInterfaceName, gomock.Any(), gomock.Any()).Return(ovsPortID, nil).Times(1)
				mockOVSBridgeClient.EXPECT().GetOFPort(hostInterfaceName).Return(int32(100), nil).Times(1)
				mockOFClient.EXPECT().InstallPodFlows(hostInterfaceName, gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
			}
			if tc.addLocalIPAMRouteError != nil {
				mockOFClient.EXPECT().UninstallPodFlows(hostInterfaceName).Return(nil).Times(1)
				mockOVSBridgeClient.EXPECT().DeletePort(ovsPortID).Return(nil).Times(1)
				ipamMock.EXPECT().Del(gomock.Any(), gomock.Any(), gomock.Any()).Return(true, nil).Times(1)
			}
			resp, err := cniserver.CmdAdd(ctx, requestMsg)
			assert.NoError(t, err)
			assert.NotNil(t, resp)
			containerID := requestMsg.CniArgs.ContainerId
			_, exists := ifaceStore.GetContainerInterface(containerID)
			assert.Equal(t, exists, tc.containerIfaceExist)
			if tc.response != nil {
				assert.Equal(t, tc.response, resp)
			} else if tc.addLocalIPAMRouteError != nil {
				assert.Equal(t, cnipb.ErrorCode_CONFIG_INTERFACE_FAILURE, resp.Error.Code)
				assert.Equal(t, "", testIfaceConfigurator.hostIfaceName)
			} else if !tc.isChaining {
				// The response with chaining mode uses the previous result provided in the CmdAdd request, so
				// it is not checked in the test.
				cniResult := *ipamResult
				cniResult.Interfaces = []*current.Interface{
					{Name: hostInterfaceName, Mac: hostIfaceMAC, Sandbox: ""},
					{Name: "eth0", Mac: containerMAC, Sandbox: cniserver.hostNetNsPath(requestMsg.CniArgs.Netns)},
				}
				versionedResult, err := cniResult.GetAsVersion(supportedCNIVersion)
				assert.NoError(t, err)
				successResponse := resultToResponse(versionedResult)
				assert.Equal(t, successResponse, resp)
			}
		})
	}
}

func newTestPodLister(t *testing.T, pods ...*v1.Pod) corelisters.PodLister {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, pod := range pods {
		require.NoError(t, indexer.Add(pod))
	}
	return corelisters.NewPodLister(indexer)
}

func TestCmdAddWaitForPodPolicyRealization(t *testing.T) {
	ctx := context.TODO()
	const podUIDFromRuntime = k8stypes.UID("pod-uid-from-runtime")
	const podUIDFromLister = k8stypes.UID("pod-uid-from-lister")
	notReceivedErr := errors.New("waiting for antrea-controller to report the NetworkPolicies of the Pod")
	notRealizedErr := errors.New("waiting for rule r1 of NetworkPolicy K8sNetworkPolicy:ns1/np1 to be realized")

	for _, tc := range []struct {
		name       string
		isChaining bool
		// podUIDArg is the Pod UID provided by the container runtime in the CNI args.
		podUIDArg k8stypes.UID
		// receivedErr is the error of the wait before the Pod's interface is created.
		receivedErr error
		// realizationErr is the error of the wait once the Pod's interface is created.
		realizationErr error
		// configErr is the error of the configuration of the Pod's interface.
		configErr error
		// noPrevResult indicates that the request has no prevResult, which is invalid in
		// chaining mode.
		noPrevResult bool
		expPodUID    k8stypes.UID
	}{
		{
			name:      "NetworkPolicies realized",
			podUIDArg: podUIDFromRuntime,
			expPodUID: podUIDFromRuntime,
		}, {
			name:      "NetworkPolicies realized without Pod UID in CNI args",
			expPodUID: podUIDFromLister,
		}, {
			// Nothing has been set up yet, so there is nothing to roll back.
			name:        "NetworkPolicies not received",
			podUIDArg:   podUIDFromRuntime,
			receivedErr: notReceivedErr,
			expPodUID:   podUIDFromRuntime,
		}, {
			name:           "NetworkPolicies not realized",
			podUIDArg:      podUIDFromRuntime,
			realizationErr: notRealizedErr,
			expPodUID:      podUIDFromRuntime,
		}, {
			// The interface is not going to be created: the waiter must forget it.
			name:      "interface configuration failed",
			podUIDArg: podUIDFromRuntime,
			configErr: fmt.Errorf("failed to configure route"),
			expPodUID: podUIDFromRuntime,
		}, {
			name:       "chaining NetworkPolicies realized",
			isChaining: true,
			podUIDArg:  podUIDFromRuntime,
			expPodUID:  podUIDFromRuntime,
		}, {
			name:        "chaining NetworkPolicies not received",
			isChaining:  true,
			podUIDArg:   podUIDFromRuntime,
			receivedErr: notReceivedErr,
			expPodUID:   podUIDFromRuntime,
		}, {
			name:           "chaining NetworkPolicies not realized",
			isChaining:     true,
			podUIDArg:      podUIDFromRuntime,
			realizationErr: notRealizedErr,
			expPodUID:      podUIDFromRuntime,
		},
		{
			// The request fails before the interface is connected: the waiter must
			// forget it.
			name:         "chaining without prevResult",
			isChaining:   true,
			podUIDArg:    podUIDFromRuntime,
			noPrevResult: true,
			expPodUID:    podUIDFromRuntime,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer mockGetNSPath(nil)()
			ipam.ResetIPAMResults()
			controller := gomock.NewController(t)
			ipamMock := ipamtest.NewMockIPAMDriver(controller)
			ipamType := "test-cni-ipam"
			cniserver := newMockCNIServer(t, controller, ipamMock, ipamType, false, tc.isChaining, false)
			podPolicyWaiter := &fakePodPolicyWaiter{errs: map[string]error{
				waitForPoliciesReceived: tc.receivedErr,
				waitForRealization:      tc.realizationErr,
			}}
			cniserver.podPolicyWaiter = podPolicyWaiter
			recorder := record.NewFakeRecorder(10)
			cniserver.podConfigurator.policyEventRecorder = recorder
			cniserver.podConfigurator.podLister = newTestPodLister(t, &v1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: testPodNameA, Namespace: testPodNamespace, UID: podUIDFromLister},
			})
			testIfaceConfigurator := newTestInterfaceConfigurator()
			requestMsg, hostInterfaceName := createCNIRequestAndInterfaceName(t, testPodNameA, "", ipamResult, ipamType, !tc.noPrevResult)
			if tc.podUIDArg != "" {
				requestMsg.CniArgs.Args += ";K8S_POD_UID=" + string(tc.podUIDArg)
			}
			testIfaceConfigurator.hostIfaceName = hostInterfaceName
			cniserver.podConfigurator.ifConfigurator = testIfaceConfigurator

			ovsPortID := generateUUID()
			if tc.receivedErr == nil && !tc.noPrevResult {
				mockOVSBridgeClient.EXPECT().CreatePort(hostInterfaceName, gomock.Any(), gomock.Any()).Return(ovsPortID, nil).Times(1)
				mockOVSBridgeClient.EXPECT().GetOFPort(hostInterfaceName).Return(int32(100), nil).Times(1)
				mockOFClient.EXPECT().InstallPodFlows(hostInterfaceName, gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).Times(1)
				if tc.isChaining {
					mockRoute.EXPECT().MigrateRoutesToGw(hostInterfaceName).Return(nil).Times(1)
				} else {
					ipamMock.EXPECT().Add(gomock.Any(), gomock.Any(), gomock.Any()).Return(true, &ipam.IPAMResult{Result: *ipamResult}, nil).Times(1)
					mockRoute.EXPECT().AddLocalAntreaFlexibleIPAMPodRule(gomock.Any()).Return(tc.configErr).Times(1)
				}
			}
			if tc.realizationErr != nil || tc.configErr != nil {
				// The Pod network configuration is rolled back.
				mockOFClient.EXPECT().UninstallPodFlows(hostInterfaceName).Return(nil).Times(1)
				mockOVSBridgeClient.EXPECT().DeletePort(ovsPortID).Return(nil).Times(1)
				if tc.isChaining {
					mockRoute.EXPECT().UnMigrateRoutesFromGw(gomock.Any(), "").Return(nil).Times(len(ipamResult.IPs))
				} else {
					if tc.configErr == nil {
						mockRoute.EXPECT().DeleteLocalAntreaFlexibleIPAMPodRule(gomock.Any()).Return(nil).Times(1)
					}
					ipamMock.EXPECT().Del(gomock.Any(), gomock.Any(), gomock.Any()).Return(true, nil).Times(1)
				}
			}

			resp, err := cniserver.CmdAdd(ctx, requestMsg)
			require.NoError(t, err)
			containerID := requestMsg.CniArgs.ContainerId
			waitCall := func(method string) podPolicyWaitCall {
				return podPolicyWaitCall{
					method:       method,
					podNamespace: testPodNamespace,
					podName:      testPodNameA,
					podUID:       tc.expPodUID,
					containerID:  containerID,
				}
			}
			forgetCall := podPolicyWaitCall{method: forgetWait, containerID: containerID}
			var expCalls []podPolicyWaitCall
			var waitErr error
			switch {
			case tc.receivedErr != nil:
				// The waiter forgets the interface by itself when the wait fails.
				expCalls = []podPolicyWaitCall{waitCall(waitForPoliciesReceived)}
				waitErr = tc.receivedErr
			case tc.configErr != nil || tc.noPrevResult:
				expCalls = []podPolicyWaitCall{waitCall(waitForPoliciesReceived), forgetCall}
			case tc.realizationErr != nil:
				expCalls = []podPolicyWaitCall{waitCall(waitForPoliciesReceived), waitCall(waitForRealization), forgetCall}
				waitErr = tc.realizationErr
			default:
				expCalls = []podPolicyWaitCall{waitCall(waitForPoliciesReceived), waitCall(waitForRealization)}
			}
			assertPodPolicyWaitCalls(t, expCalls, podPolicyWaiter)

			_, exists := ifaceStore.GetContainerInterface(containerID)
			var gotEvent string
			select {
			case gotEvent = <-recorder.Events:
			default:
			}
			if waitErr != nil {
				require.NotNil(t, resp.Error)
				assert.Equal(t, cnipb.ErrorCode_TRY_AGAIN_LATER, resp.Error.Code)
				assert.Equal(t, "NetworkPolicies of the Pod are not realized yet: "+waitErr.Error(), resp.Error.Message)
				assert.False(t, exists)
				assert.Equal(t, "Warning NetworkPolicyNotRealized Pod network not enabled because the NetworkPolicies of the Pod are not realized: "+waitErr.Error(), gotEvent)
				return
			}
			assert.Empty(t, gotEvent)
			if tc.noPrevResult {
				require.NotNil(t, resp.Error)
				assert.Equal(t, cnipb.ErrorCode_UNSUPPORTED_FIELD, resp.Error.Code)
				assert.False(t, exists)
				return
			}
			if tc.configErr != nil {
				require.NotNil(t, resp.Error)
				assert.Equal(t, cnipb.ErrorCode_CONFIG_INTERFACE_FAILURE, resp.Error.Code)
				assert.False(t, exists)
				return
			}
			assert.Nil(t, resp.Error)
			assert.NotEmpty(t, resp.CniResult)
			assert.True(t, exists)
		})
	}
}

func TestCmdDel(t *testing.T) {
	ovsPortID := generateUUID()
	ovsPort := int32(100)
	ctx := context.TODO()

	for _, tc := range []struct {
		name                       string
		ipamType                   string
		ipamDel                    bool
		ipamError                  error
		cniType                    string
		enableSecondaryNetworkIPAM bool
		enableSecondaryNetwork     bool
		isChaining                 bool
		disconnectOVS              bool
		disconnectOVSErr           error
		migrateRoute               bool
		delLocalIPAMRoute          bool
		delLocalIPAMRouteError     error
		response                   *cnipb.CniCmdResponse
	}{
		{
			name:                       "secondary-IPAM",
			ipamType:                   ipam.AntreaIPAMType,
			cniType:                    "cniType",
			ipamDel:                    true,
			enableSecondaryNetworkIPAM: true,
			isChaining:                 false,
			response:                   emptyResponse,
		},
		{
			name:                       "secondary-IPAM-failure",
			ipamType:                   ipam.AntreaIPAMType,
			cniType:                    "cniType",
			ipamDel:                    true,
			ipamError:                  fmt.Errorf("failed to delete secondary IPAM response"),
			enableSecondaryNetworkIPAM: true,
			isChaining:                 false,
			response: &cnipb.CniCmdResponse{
				Error: &cnipb.Error{
					Code:    cnipb.ErrorCode_IPAM_FAILURE,
					Message: "failed to delete secondary IPAM response",
				},
			},
		},
		{
			name:                       "IPAM-failure",
			ipamType:                   "host-local",
			ipamDel:                    true,
			ipamError:                  fmt.Errorf("failed to release IP"),
			enableSecondaryNetworkIPAM: false,
			isChaining:                 false,
			disconnectOVS:              true,
			delLocalIPAMRoute:          true,
			response: &cnipb.CniCmdResponse{
				Error: &cnipb.Error{
					Code:    cnipb.ErrorCode_IPAM_FAILURE,
					Message: "failed to release IP",
				},
			},
		},
		{
			name:                       "del-ovs-failure",
			ipamType:                   "host-local",
			enableSecondaryNetworkIPAM: false,
			isChaining:                 false,
			disconnectOVS:              true,
			disconnectOVSErr:           fmt.Errorf("failed to delete port"),
			ipamDel:                    false,
			delLocalIPAMRoute:          false,
			response: &cnipb.CniCmdResponse{
				Error: &cnipb.Error{
					Code:    cnipb.ErrorCode_CONFIG_INTERFACE_FAILURE,
					Message: fmt.Sprintf("failed to delete OVS port for container %s interface A-1-b0d460: failed to delete port", testPodInfraContainerID),
				},
			},
		},
		{
			name:                       "chaining",
			ipamType:                   "test-delete",
			enableSecondaryNetworkIPAM: false,
			isChaining:                 true,
			migrateRoute:               true,
			disconnectOVS:              true,
		},
		{
			name:                       "del-general-cni",
			ipamType:                   "test-delete",
			ipamDel:                    true,
			enableSecondaryNetworkIPAM: false,
			isChaining:                 false,
			disconnectOVS:              true,
			delLocalIPAMRoute:          true,
		},
		{
			name:                       "del-general-cni-failure",
			ipamType:                   "test-delete",
			ipamDel:                    false,
			enableSecondaryNetworkIPAM: false,
			isChaining:                 false,
			disconnectOVS:              true,
			delLocalIPAMRoute:          true,
			delLocalIPAMRouteError:     fmt.Errorf("unable to delete flexible IPAM rule"),
		},
		{
			name:                       "del-failure-with-secondary-network",
			ipamType:                   "test-delete",
			ipamDel:                    false,
			enableSecondaryNetworkIPAM: false,
			enableSecondaryNetwork:     true,
			isChaining:                 false,
			disconnectOVS:              true,
			delLocalIPAMRoute:          true,
			response: &cnipb.CniCmdResponse{
				Error: &cnipb.Error{
					Code:    cnipb.ErrorCode_TRY_AGAIN_LATER,
					Message: "Server is busy, please retry later",
				},
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controller := gomock.NewController(t)
			ipamMock := ipamtest.NewMockIPAMDriver(controller)
			cniserver := newMockCNIServer(t, controller, ipamMock, tc.ipamType, tc.enableSecondaryNetworkIPAM, tc.isChaining, tc.enableSecondaryNetwork)
			requestMsg, hostInterfaceName := createCNIRequestAndInterfaceName(t, testPodNameA, tc.cniType, ipamResult, tc.ipamType, true)
			containerID := requestMsg.CniArgs.ContainerId
			containerIfaceConfig := interfacestore.NewContainerInterface(hostInterfaceName, containerID,
				testPodNameA, testPodNamespace, "eth0", "netns1",
				containerVethMac, []net.IP{net.ParseIP("10.1.2.100")}, 0)
			containerIfaceConfig.OVSPortConfig = &interfacestore.OVSPortConfig{PortUUID: ovsPortID, OFPort: ovsPort}
			ifaceStore.AddInterface(containerIfaceConfig)
			testIfaceConfigurator := newTestInterfaceConfigurator()
			testIfaceConfigurator.hostIfaceName = hostInterfaceName
			cniserver.podConfigurator.ifConfigurator = testIfaceConfigurator
			if tc.ipamDel {
				if tc.enableSecondaryNetworkIPAM {
					ipamSecondaryNetworkDel = func(cniArgs *cnipb.CniCmdArgs, k8sArgs *types.K8sArgs, networkConfig *types.NetworkConfig) error {
						return tc.ipamError
					}
					defer func() {
						ipamSecondaryNetworkDel = ipam.SecondaryNetworkDel
					}()
				} else {
					ipamMock.EXPECT().Del(gomock.Any(), gomock.Any(), gomock.Any()).Return(true, tc.ipamError).Times(1)
				}
			}
			if tc.disconnectOVS {
				mockOVSBridgeClient.EXPECT().DeletePort(ovsPortID).Return(tc.disconnectOVSErr).Times(1)
				mockOFClient.EXPECT().UninstallPodFlows(hostInterfaceName).Return(nil).Times(1)
			}
			if tc.migrateRoute {
				mockRoute.EXPECT().UnMigrateRoutesFromGw(gomock.Any(), "").Return(nil).Times(1)
			}
			if tc.delLocalIPAMRoute {
				mockRoute.EXPECT().DeleteLocalAntreaFlexibleIPAMPodRule(gomock.Any()).Return(tc.delLocalIPAMRouteError).Times(1)
			}
			if tc.enableSecondaryNetwork {
				mockCNIDeleteChecker.EXPECT().AllowCNIDelete(gomock.Any(), gomock.Any()).Return(false).Times(1)
			}
			resp, err := cniserver.CmdDel(ctx, requestMsg)
			assert.NoError(t, err)
			if tc.response != nil {
				assert.Equal(t, tc.response, resp)
			} else {
				if tc.delLocalIPAMRouteError != nil {
					assert.Equal(t, cnipb.ErrorCode_CONFIG_INTERFACE_FAILURE, resp.Error.Code)
				} else {
					assert.Equal(t, emptyResponse, resp)
				}
			}
		})
	}
}

func TestCmdCheck(t *testing.T) {
	controller := gomock.NewController(t)
	ipamMock := ipamtest.NewMockIPAMDriver(controller)
	ovsPortID := generateUUID()
	ovsPort := int32(100)
	ctx := context.TODO()

	prepareRequest := func(name string, cniType string, ipamType string, withPreviousResult bool) (*cnipb.CniCmdRequest, string) {
		hostInterfaceName := util.GenerateContainerInterfaceName(name, testPodNamespace, testPodInfraContainerID)
		networkCfg := generateNetworkConfiguration("", supportedCNIVersion, cniType, ipamType)
		if withPreviousResult {
			prevResult := ipamResult
			prevResult.Interfaces = []*current.Interface{
				{Name: hostInterfaceName},
				{Name: "eth0", Sandbox: netns, Mac: "01:02:03:04:05:06"},
			}
			networkCfg.RawPrevResult, _ = translateRawPrevResult(prevResult, supportedCNIVersion)
		}
		podArgs := cniservertest.GenerateCNIArgs(name, testPodNamespace, testPodInfraContainerID)
		requestMsg, containerID := newRequest(podArgs, networkCfg, "", t)
		containerIfaceConfig := interfacestore.NewContainerInterface(hostInterfaceName, containerID,
			name, testPodNamespace, "eth0", "netns1",
			containerVethMac, []net.IP{net.ParseIP("10.1.2.100")}, 0)
		containerIfaceConfig.OVSPortConfig = &interfacestore.OVSPortConfig{PortUUID: ovsPortID, OFPort: ovsPort}
		ifaceStore.AddInterface(containerIfaceConfig)
		return requestMsg, hostInterfaceName
	}
	t.Run("secondary-IPAM", func(t *testing.T) {
		ipamType := ipam.AntreaIPAMType
		cniserver := newMockCNIServer(t, controller, ipamMock, ipamType, true, false, false)
		requestMsg, _ := prepareRequest("pod0", "cniType", ipamType, false)
		ipamSecondaryNetworkCheck = func(cniArgs *cnipb.CniCmdArgs, k8sArgs *types.K8sArgs, networkConfig *types.NetworkConfig) error {
			return nil
		}
		defer func() {
			ipamSecondaryNetworkCheck = ipam.SecondaryNetworkCheck
		}()
		resp, err := cniserver.CmdCheck(ctx, requestMsg)
		assert.NoError(t, err)
		assert.Equal(t, emptyResponse, resp)
	})
	t.Run("secondary-IPAM-failure", func(t *testing.T) {
		ipamType := ipam.AntreaIPAMType
		cniserver := newMockCNIServer(t, controller, ipamMock, ipamType, true, false, false)
		requestMsg, _ := prepareRequest("pod0", "cniType", ipamType, false)
		ipamSecondaryNetworkCheck = func(cniArgs *cnipb.CniCmdArgs, k8sArgs *types.K8sArgs, networkConfig *types.NetworkConfig) error {
			return errors.New("failed to check secondary IPAM response")
		}
		defer func() {
			ipamSecondaryNetworkCheck = ipam.SecondaryNetworkCheck
		}()
		resp, err := cniserver.CmdCheck(ctx, requestMsg)
		assert.NoError(t, err)
		expResponse := &cnipb.CniCmdResponse{
			Error: &cnipb.Error{
				Code:    cnipb.ErrorCode_IPAM_FAILURE,
				Message: "failed to check secondary IPAM response",
			},
		}
		assert.Equal(t, expResponse, resp)
	})
	t.Run("chaining", func(t *testing.T) {
		ipamType := "test-check"
		cniserver := newMockCNIServer(t, controller, ipamMock, ipamType, false, true, false)
		requestMsg, hostInterfaceName := prepareRequest("pod1", "", ipamType, true)
		testIfaceConfigurator := newTestInterfaceConfigurator()
		testIfaceConfigurator.hostIfaceName = hostInterfaceName
		cniserver.podConfigurator.ifConfigurator = testIfaceConfigurator
		resp, err := cniserver.CmdCheck(ctx, requestMsg)
		assert.NoError(t, err)
		assert.Equal(t, emptyResponse, resp)
	})
	t.Run("check-general-cni", func(t *testing.T) {
		ipamType := "test-check"
		cniserver := newMockCNIServer(t, controller, ipamMock, ipamType, false, false, false)
		requestMsg, hostInterfaceName := prepareRequest("pod2", "", ipamType, true)
		testIfaceConfigurator := newTestInterfaceConfigurator()
		testIfaceConfigurator.hostIfaceName = hostInterfaceName
		testIfaceConfigurator.containerVethPair = &vethPair{
			name:      "eth0",
			ifIndex:   20,
			peerIndex: 40,
		}
		cniserver.podConfigurator.ifConfigurator = testIfaceConfigurator
		ipamMock.EXPECT().Check(gomock.Any(), gomock.Any(), gomock.Any()).Return(true, nil).Times(1)
		resp, err := cniserver.CmdCheck(ctx, requestMsg)
		assert.NoError(t, err)
		assert.Equal(t, emptyResponse, resp)
	})
}

func TestReconcile(t *testing.T) {
	controller := gomock.NewController(t)
	kubeClient := fakeclientset.NewClientset(pod1, pod2, pod3, pod4)
	mockOVSBridgeClient = ovsconfigtest.NewMockOVSBridgeClient(controller)
	mockOFClient = openflowtest.NewMockClient(controller)
	ifaceStore = interfacestore.NewInterfaceStore()
	mockRoute = routetest.NewMockInterface(controller)
	cniServer := newCNIServer(t)
	cniServer.routeClient = mockRoute
	cniServer.podConfigurator, _ = newPodConfigurator(nil, mockOVSBridgeClient, mockOFClient, mockRoute, ifaceStore, gwMAC, "system", false, false, channel.NewSubscribableChannel("PodUpdate", 100), nil, nil)
	cniServer.podConfigurator.ifConfigurator = newTestInterfaceConfigurator()
	cniServer.nodeConfig = &config.NodeConfig{
		Name: nodeName,
	}
	cniServer.kubeClient = kubeClient
	for _, containerIface := range []*interfacestore.InterfaceConfig{normalInterface, staleInterface, unconnectedInterface, undeletableInterface} {
		ifaceStore.AddInterface(containerIface)
	}
	podFlowsInstalled := make(chan struct{})
	mockOFClient.EXPECT().InstallPodFlows(normalInterface.InterfaceName, normalInterface.IPs, normalInterface.MAC, uint32(normalInterface.OFPort), uint16(0), nil).
		Do(func(_ string, _ []net.IP, _ net.HardwareAddr, _ uint32, _ uint16, _ *uint32) {
			close(podFlowsInstalled)
		}).Times(1)
	mockOFClient.EXPECT().UninstallPodFlows(staleInterface.InterfaceName).Return(nil).Times(1)
	mockOFClient.EXPECT().UninstallPodFlows(unconnectedInterface.InterfaceName).Return(nil).Times(1)
	mockOFClient.EXPECT().UninstallPodFlows(undeletableInterface.InterfaceName).Return(nil).Times(1)
	mockOVSBridgeClient.EXPECT().DeletePort(staleInterface.PortUUID).Return(nil).Times(1)
	mockOVSBridgeClient.EXPECT().DeletePort(unconnectedInterface.PortUUID).Return(nil).Times(1)
	mockOVSBridgeClient.EXPECT().DeletePort(undeletableInterface.PortUUID).Return(fmt.Errorf("transaction error")).Times(1)
	mockRoute.EXPECT().DeleteLocalAntreaFlexibleIPAMPodRule(gomock.Any()).Return(nil).Times(2)
	var gcIPs sets.Set[string]
	oriGarbageCollectContainerIPs := garbageCollectContainerIPs
	garbageCollectContainerIPs = func(network string, ipsInUse sets.Set[string]) error {
		gcIPs = ipsInUse
		return nil
	}
	t.Cleanup(func() {
		garbageCollectContainerIPs = oriGarbageCollectContainerIPs
	})
	err := cniServer.reconcile()
	assert.NoError(t, err)
	// pod1 does not report an IP in its status: its IP is only protected from garbage
	// collection because normalInterface is present in the interface store. pod4 reports an IP
	// in its status but has no interface. The IP of undeletableInterface is protected because
	// that interface could not be removed from the interface store. The IP of
	// unconnectedInterface is not protected, as that interface is deleted during reconciliation.
	assert.Equal(t, sets.New[string]("1.1.1.1", "1.1.1.3", "1.1.1.4"), gcIPs)
	_, exists := ifaceStore.GetInterfaceByName(staleInterface.InterfaceName)
	assert.False(t, exists)
	_, exists = ifaceStore.GetInterfaceByName(unconnectedInterface.InterfaceName)
	assert.False(t, exists)
	_, exists = ifaceStore.GetInterfaceByName(undeletableInterface.InterfaceName)
	assert.True(t, exists)
	select {
	case <-podFlowsInstalled:
	case <-time.After(500 * time.Millisecond):
		t.Errorf("InstallPodFlows for %s should be called but was not", normalInterface.InterfaceName)
	}
}
