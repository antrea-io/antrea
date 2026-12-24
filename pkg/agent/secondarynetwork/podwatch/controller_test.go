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

//go:build !windows
// +build !windows

package podwatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"text/template"
	"time"
	"uuid"

	current "github.com/containernetworking/cni/pkg/types/100"
	netdefv1 "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/apis/k8s.cni.cncf.io/v1"
	netdefclientfake "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/client/clientset/versioned/fake"
	netdefutils "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/informers"
	clientset "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"

	"antrea.io/antrea/v2/pkg/agent/cniserver"
	"antrea.io/antrea/v2/pkg/agent/cniserver/ipam"
	cnitypes "antrea.io/antrea/v2/pkg/agent/cniserver/types"
	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	podwatchtesting "antrea.io/antrea/v2/pkg/agent/secondarynetwork/podwatch/testing"
	"antrea.io/antrea/v2/pkg/agent/types"
	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	fakecrd "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	ovsconfigtest "antrea.io/antrea/v2/pkg/ovs/ovsconfig/testing"
)

const (
	testNamespace = "nsA"
	testNode      = "test-node"

	// The IPAM information is not actually used when testing, given that we
	// use a mock IPAMAllocator. But this is what the IPAM information would
	// look like when using the actual Antrea IPAM implementation.
	netAttachTemplate = `{
    "cniVersion": "{{.CNIVersion}}",
    "type": "{{.CNIType}}",
    "networkType": "{{.NetworkType}}",
    "mtu": {{.MTU}},
    "vlan": {{.VLAN}},
    "ipam": {
        "type": "{{.IPAMType}}",
        "ippools": [ "ipv4-pool-1", "ipv6-pool-1" ]
    }
}`

	netAttachNoIPAMTemplate = `{
    "cniVersion": "{{.CNIVersion}}",
    "type": "{{.CNIType}}",
    "networkType": "{{.NetworkType}}",
    "mtu": {{.MTU}},
    "vlan": {{.VLAN}}
}`

	defaultCNIVersion  = "0.3.0"
	defaultMTU         = 1500
	sriovResourceName1 = "intel.com/intel_sriov_netdevice"
	sriovResourceName2 = "mellanox.com/mlnx_connectx5"
	sriovDeviceID11    = "sriov-device-id-11"
	sriovDeviceID12    = "sriov-device-id-12"
	sriovDeviceID21    = "sriov-device-id-21"
	podName            = "pod1"
	containerID        = "container1"
	podIP              = "1.2.3.4"
	networkName        = "net"
	interfaceName      = "eth2"
	gatewayIP          = "1.1.1.1"
)

func testNetwork(name string, networkType networkType) *netdefv1.NetworkAttachmentDefinition {
	return testNetworkExt(name, "", "", networkType, "", "", 0, 0, false)
}

func testNetworkExt(name, cniVersion, cniType string, networkType networkType, resourceName, ipamType string, mtu, vlan int, noIPAM bool) *netdefv1.NetworkAttachmentDefinition {
	if cniVersion == "" {
		cniVersion = defaultCNIVersion
	}
	if cniType == "" {
		cniType = "antrea"
	}
	if networkType == sriovNetworkType && resourceName == "" {
		resourceName = sriovResourceName1
	}
	if ipamType == "" {
		ipamType = ipam.AntreaIPAMType
	}
	data := struct {
		CNIVersion  string
		CNIType     string
		NetworkType string
		IPAMType    string
		MTU         int
		VLAN        int
	}{cniVersion, cniType, string(networkType), ipamType, mtu, vlan}

	var tmpl *template.Template
	if !noIPAM {
		tmpl = template.Must(template.New("test").Parse(netAttachTemplate))
	} else {
		tmpl = template.Must(template.New("test").Parse(netAttachNoIPAMTemplate))
	}
	var b bytes.Buffer
	tmpl.Execute(&b, &data)
	annotations := make(map[string]string)
	if resourceName != "" {
		annotations[resourceNameAnnotationKey] = resourceName
	}
	return &netdefv1.NetworkAttachmentDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: annotations,
		},
		Spec: netdefv1.NetworkAttachmentDefinitionSpec{
			Config: b.String(),
		},
	}
}

func containerNetNS(container string) string {
	return fmt.Sprintf("/var/run/netns/%s", container)
}

func testPod(name string, container string, podIP string, networks ...netdefv1.NetworkSelectionElement) (*corev1.Pod, *podCNIInfo) {
	annotations := make(map[string]string)
	if len(networks) > 0 {
		annotation, _ := json.Marshal(networks)
		annotations[netdefv1.NetworkAttachmentAnnot] = string(annotation)
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   testNamespace,
			Annotations: annotations,
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: container,
			}},
			NodeName: testNode,
		},
	}
	if podIP != "" {
		pod.Status = corev1.PodStatus{
			Conditions: []corev1.PodCondition{
				{
					Type:   corev1.PodReady,
					Status: corev1.ConditionTrue,
				},
			},
			PodIP: podIP,
			PodIPs: []corev1.PodIP{
				{IP: podIP},
			},
		}
	}
	cniInfo := &podCNIInfo{
		containerID: container,
		netNS:       containerNetNS(container),
	}
	return pod, cniInfo
}

func testIPAMResultWithSRIOV(cidr string, vlan int, sriov *current.Interface) *ipam.IPAMResult {
	result := testIPAMResult(cidr, vlan)
	result.Interfaces = []*current.Interface{
		{
			Name: "eth1",
		},
		sriov,
	}
	return result
}

func testIPAMResult(cidr string, vlan int) *ipam.IPAMResult {
	ip, _, _ := net.ParseCIDR(cidr)
	bits := 32
	if ip.To4() == nil {
		bits = 128
	}
	mask := net.CIDRMask(bits, bits)
	ipNet := net.IPNet{
		IP:   ip.Mask(mask),
		Mask: mask,
	}
	return &ipam.IPAMResult{
		Result: current.Result{
			IPs: []*current.IPConfig{
				{
					Address:   ipNet,
					Interface: current.Int(1),
				},
			},
		},
		VLANID: uint16(vlan),
	}
}

func testDualStackIPAMResult(ipv4CIDR, ipv6CIDR string, vlan int) *ipam.IPAMResult {
	ipv4Result := testIPAMResult(ipv4CIDR, vlan)
	ipv6Result := testIPAMResult(ipv6CIDR, 0)
	ipv4Result.IPs = append(ipv4Result.IPs, ipv6Result.IPs...)
	return ipv4Result
}

func init() {
	getPodContainerDeviceIDsFn = func(name string, namespace string) (map[string][]string, error) {
		return map[string][]string{
			sriovResourceName1: {sriovDeviceID11, sriovDeviceID12},
			sriovResourceName2: {sriovDeviceID21},
		}, nil
	}
}

func TestCleanUpStaleIPAddressesByInterface(t *testing.T) {
	activeOwner := &crdv1beta1.PodOwner{
		Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: "eth1",
	}
	staleOwner := &crdv1beta1.PodOwner{
		Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: "eth2",
	}
	deletedPodOwner := &crdv1beta1.PodOwner{
		Name: "deleted-pod", Namespace: testNamespace, ContainerID: "deleted-container", IFName: "eth1",
	}
	deletedPodOwner2 := &crdv1beta1.PodOwner{
		Name: "deleted-pod", Namespace: testNamespace, ContainerID: "deleted-container", IFName: "eth2",
	}
	primaryOwner := &crdv1beta1.PodOwner{
		Name: podName, Namespace: testNamespace, ContainerID: containerID,
	}
	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "secondary-network-pool"},
		Spec: crdv1beta1.IPPoolSpec{
			IPRanges:   []crdv1beta1.IPRange{{Start: "10.2.2.10", End: "10.2.2.20"}},
			SubnetInfo: crdv1beta1.SubnetInfo{Gateway: "10.2.2.1", PrefixLength: 24},
		},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{
			{IPAddress: "10.2.2.10", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: activeOwner}},
			{IPAddress: "10.2.2.11", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: staleOwner}},
			{IPAddress: "10.2.2.12", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: deletedPodOwner}},
			{IPAddress: "10.2.2.13", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: primaryOwner}},
			{IPAddress: "10.2.2.14", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: deletedPodOwner2}},
		}},
	}

	ctrl := gomock.NewController(t)
	pc, mockIPAM, _, _ := testPodController(ctrl)
	localPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: podName, Namespace: testNamespace},
		Spec:       corev1.PodSpec{NodeName: testNode},
	}
	kubeClient := fake.NewSimpleClientset(localPod)
	var podGets []string
	kubeClient.PrependReactor("get", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		podGets = append(podGets, action.(ktesting.GetAction).GetName())
		return false, nil, nil
	})
	pc.kubeClient = kubeClient
	pc.nodeConfig.Name = testNode
	// The local Pod informer provides the initial filter for cleanup candidates.
	require.NoError(t, pc.podInformer.GetIndexer().Add(localPod))
	activeInterface := interfacestore.NewContainerInterface(
		"host-eth1", containerID, podName, testNamespace, "eth1", containerNetNS(containerID), nil, nil, 0)
	pc.interfaceStore.AddInterface(activeInterface)

	crdClient := fakecrd.NewSimpleClientset(pool)
	informerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	poolInformer := informerFactory.Crd().V1beta1().IPPools()
	pc.ipPoolLister = poolInformer.Lister()
	stopCh := make(chan struct{})
	t.Cleanup(func() { close(stopCh) })
	informerFactory.Start(stopCh)
	informerFactory.WaitForCacheSync(stopCh)

	// The first pass only records stale candidates: the active interface and
	// primary network allocation are preserved, and nothing is released yet.
	pc.cleanUpStaleIPAddresses()

	// The stale eth2 allocation must be released even though eth1 uses the same
	// container ID. Deleted Pod allocations belong to the Controller's GC.
	mockIPAM.EXPECT().SecondaryNetworkRelease(staleOwner).Return(nil)
	pc.cleanUpStaleIPAddresses()

	// Only the confirmed local candidate needs a GET.
	assert.Equal(t, []string{podName}, podGets)
	assert.Equal(t, map[staleAllocationKey]struct{}{
		{poolName: pool.Name, ip: "10.2.2.11", containerID: containerID, ifName: "eth2"}: {},
	}, pc.staleIPAllocations)
}

func TestCleanUpStaleIPAddressesProtectsInFlightAllocation(t *testing.T) {
	inFlightOwner := &crdv1beta1.PodOwner{
		Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: "eth2",
	}
	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "secondary-network-pool"},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{
			{IPAddress: "10.2.2.10", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: inFlightOwner}},
		}},
	}

	ctrl := gomock.NewController(t)
	pc, _, _, _ := testPodController(ctrl)
	localPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: podName, Namespace: testNamespace},
		Spec:       corev1.PodSpec{NodeName: testNode},
	}
	pc.kubeClient = fake.NewSimpleClientset(localPod)
	pc.nodeConfig.Name = testNode
	require.NoError(t, pc.podInformer.GetIndexer().Add(localPod))

	crdClient := fakecrd.NewSimpleClientset(pool)
	informerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	pc.ipPoolLister = informerFactory.Crd().V1beta1().IPPools().Lister()
	stopCh := make(chan struct{})
	t.Cleanup(func() { close(stopCh) })
	informerFactory.Start(stopCh)
	informerFactory.WaitForCacheSync(stopCh)

	// First pass: the interface is not in the store yet (configuration is in
	// flight), so the allocation is recorded as a stale candidate, not released.
	pc.cleanUpStaleIPAddresses()

	// The interface configuration completes before the next pass.
	inFlightInterface := interfacestore.NewContainerInterface(
		"host-eth2", containerID, podName, testNamespace, "eth2", containerNetNS(containerID), nil, nil, 0)
	pc.interfaceStore.AddInterface(inFlightInterface)

	// The allocation must never be released (no SecondaryNetworkRelease call is
	// expected), no matter how many passes run.
	pc.cleanUpStaleIPAddresses()
	pc.cleanUpStaleIPAddresses()
}

func TestCleanUpStaleIPAddressesPreservesRemotePod(t *testing.T) {
	remotePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "remote-pod", Namespace: testNamespace},
		Spec:       corev1.PodSpec{NodeName: "remote-node"},
	}
	remoteOwner := &crdv1beta1.PodOwner{
		Name: remotePod.Name, Namespace: remotePod.Namespace, ContainerID: "remote-container", IFName: "eth1",
	}
	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "secondary-network-pool"},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{
			{
				IPAddress: "10.2.2.10",
				Phase:     crdv1beta1.IPAddressPhaseAllocated,
				Owner:     crdv1beta1.IPAddressOwner{Pod: remoteOwner},
			},
		}},
	}

	ctrl := gomock.NewController(t)
	pc, mockIPAM, _, _ := testPodController(ctrl)
	pc.kubeClient = fake.NewSimpleClientset(remotePod)
	pc.nodeConfig.Name = testNode

	crdClient := fakecrd.NewSimpleClientset(pool)
	informerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	pc.ipPoolLister = informerFactory.Crd().V1beta1().IPPools().Lister()
	stopCh := make(chan struct{})
	t.Cleanup(func() { close(stopCh) })
	informerFactory.Start(stopCh)
	informerFactory.WaitForCacheSync(stopCh)

	mockIPAM.EXPECT().SecondaryNetworkRelease(remoteOwner).Times(0)
	// No matter how many passes run, a live Pod on another Node must keep its
	// allocation.
	pc.cleanUpStaleIPAddresses()
	pc.cleanUpStaleIPAddresses()
	assert.Empty(t, pc.kubeClient.(*fake.Clientset).Actions(), "remote Pods must not cause API requests")
	assert.Empty(t, pc.staleIPAllocations, "remote allocations must not become local cleanup candidates")

	// Preserve the ownership boundary even if the informer contains a remote Pod.
	require.NoError(t, pc.podInformer.GetIndexer().Add(remotePod))
	pc.cleanUpStaleIPAddresses()
	pc.cleanUpStaleIPAddresses()
	assert.Empty(t, pc.kubeClient.(*fake.Clientset).Actions())
	assert.Empty(t, pc.staleIPAllocations)
}

func TestCleanUpStaleIPAddressesDuringConfiguration(t *testing.T) {
	for _, configuredBeforeRelease := range []bool{false, true} {
		t.Run(fmt.Sprintf("configuration completes before release=%t", configuredBeforeRelease), func(t *testing.T) {
			pod, cniInfo := testPod(podName, containerID, podIP)
			owner := &crdv1beta1.PodOwner{
				Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: "eth1",
			}
			pool := &crdv1beta1.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "configuration-race-pool"},
				Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{{
					IPAddress: "10.2.2.10", Phase: crdv1beta1.IPAddressPhaseAllocated,
					Owner: crdv1beta1.IPAddressOwner{Pod: owner},
				}}},
			}
			ctrl := gomock.NewController(t)
			pc, mockIPAM, configurator, _ := testPodController(ctrl)
			pc.nodeConfig.Name = testNode
			pc.kubeClient = fake.NewSimpleClientset(pod)
			require.NoError(t, pc.podInformer.GetIndexer().Add(pod))
			poolInformer := crdinformers.NewSharedInformerFactory(fakecrd.NewSimpleClientset(), 0).Crd().V1beta1().IPPools()
			require.NoError(t, poolInformer.Informer().GetIndexer().Add(pool))
			pc.ipPoolLister = poolInformer.Lister()
			iface := interfacestore.NewContainerInterface("host-eth1", containerID,
				podName, testNamespace, "eth1", cniInfo.netNS, nil, nil, 0)
			// A failed attempt can leave a candidate which is still present when
			// configuration retries. The next pass must not release its IP.
			pc.cleanUpStaleIPAddresses()
			if configuredBeforeRelease {
				// Configuration can complete after a candidate is selected. The
				// final store check under the cleanup lock must preserve its IP.
				pc.interfaceStore.AddInterface(iface)
				require.NoError(t, pc.releaseStaleIPAllocation(owner))
			} else {
				network := &netdefv1.NetworkSelectionElement{Name: "net1", InterfaceRequest: "eth1"}
				conf, err := validateNetworkConfig([]byte(testNetwork("net1", vlanNetworkType).Spec.Config))
				require.NoError(t, err)
				result := testIPAMResult("10.2.2.10/24", 0)
				mockIPAM.EXPECT().SecondaryNetworkAllocate(owner, gomock.Any()).Return(result, nil)
				configurator.EXPECT().ConfigureVLANSecondaryInterface(podName, testNamespace, containerID,
					cniInfo.netNS, "eth1", interfaceDefaultMTU, result, nil).DoAndReturn(func(
					_, _, _, _, _ string, _ int, _ *ipam.IPAMResult, _ net.HardwareAddr,
				) error {
					pc.cleanUpStaleIPAddresses()
					pc.cleanUpStaleIPAddresses()
					pc.interfaceStore.AddInterface(iface)
					return nil
				})
				_, err = pc.configureSecondaryInterface(pod, network, "", cniInfo, conf, nil)
				require.NoError(t, err)
			}
			// No SecondaryNetworkRelease call is expected for the active interface.
			pc.cleanUpStaleIPAddresses()
		})
	}
}

func TestPodControllerRun(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pod-a",
			Namespace: testNamespace,
		},
		Spec: corev1.PodSpec{NodeName: "fakeNode"},
	}

	stalePodOwner := &crdv1beta1.PodOwner{
		Name:        pod.Name,
		Namespace:   pod.Namespace,
		ContainerID: "staleContainerID",
		IFName:      interfaceName,
	}

	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: uuid.NewV4().String()},
		Spec: crdv1beta1.IPPoolSpec{
			IPRanges: []crdv1beta1.IPRange{
				{
					Start: "10.2.2.100",
					End:   "10.2.2.110",
				},
			},
			SubnetInfo: crdv1beta1.SubnetInfo{
				Gateway:      "10.2.2.1",
				PrefixLength: 24,
			},
		},
		Status: crdv1beta1.IPPoolStatus{
			IPAddresses: []crdv1beta1.IPAddressState{
				{
					IPAddress: "10.2.2.12",
					Phase:     crdv1beta1.IPAddressPhaseAllocated,
					Owner: crdv1beta1.IPAddressOwner{
						Pod: stalePodOwner,
					},
				},
			},
		},
	}

	ctrl := gomock.NewController(t)
	client := fake.NewSimpleClientset(pod)
	crdClient := fakecrd.NewSimpleClientset(pool)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	poolInformer := crdInformerFactory.Crd().V1beta1().IPPools()
	if _, err := ipam.InitializeAntreaIPAMController(crdClient, nil, poolInformer, nil, false); err != nil {
		require.NoError(t, err)
	}
	netdefclient := netdefclientfake.NewSimpleClientset().K8sCniCncfIoV1()
	mockOVSBridgeClient := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
	mockOVSBridgeClient.EXPECT().GetPortList().Return(nil, nil).AnyTimes()
	primaryInterfaceStore := interfacestore.NewInterfaceStore()
	informerFactory := informers.NewSharedInformerFactory(client, resyncPeriod)
	interfaceConfigurator := podwatchtesting.NewMockInterfaceConfigurator(ctrl)
	mockIPAM := podwatchtesting.NewMockIPAMAllocator(ctrl)
	gateway := &config.GatewayConfig{Name: "", IPv4: net.ParseIP(gatewayIP)}
	nodeConfig := &config.NodeConfig{Name: pod.Spec.NodeName, PodIPv4CIDR: nil, GatewayConfig: gateway}
	podController, _ := NewPodController(
		client,
		netdefclient,
		informerFactory.Core().V1().Pods().Informer(),
		nil, primaryInterfaceStore, nodeConfig, poolInformer)
	podController.ovsBridgeClient = mockOVSBridgeClient
	podController.interfaceConfigurator = interfaceConfigurator
	podController.ipamAllocator = mockIPAM
	cniCache := &podController.cniCache
	interfaceStore := podController.interfaceStore

	stopCh := make(chan struct{})
	informerFactory.Start(stopCh)
	informerFactory.WaitForCacheSync(stopCh)
	crdInformerFactory.Start(stopCh)
	crdInformerFactory.WaitForCacheSync(stopCh)

	staleAllocationReleased := make(chan struct{})
	mockIPAM.EXPECT().SecondaryNetworkRelease(stalePodOwner).Do(func(*crdv1beta1.PodOwner) {
		close(staleAllocationReleased)
	}).Return(nil)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		podController.Run(stopCh)
	}()
	t.Cleanup(func() {
		close(stopCh)
		wg.Wait()
	})
	// Wait for cleanup before configuration can acquire secondaryNetworkMutex.
	select {
	case <-staleAllocationReleased:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stale IPAM allocation cleanup")
	}
	pod, cniInfo := testPod(podName, containerID, podIP, netdefv1.NetworkSelectionElement{
		Name:             networkName,
		InterfaceRequest: interfaceName,
	})
	podKey := podKeyGet(pod.Name, pod.Namespace)
	network := testNetwork(networkName, sriovNetworkType)
	ipamResult := testIPAMResultWithSRIOV("148.14.24.100/24", 0, &current.Interface{PciID: sriovDeviceID11})
	podOwner := &crdv1beta1.PodOwner{
		Name:        pod.Name,
		Namespace:   pod.Namespace,
		ContainerID: containerID,
		IFName:      interfaceName}
	containerConfig := interfacestore.NewContainerInterface(interfaceName, containerID,
		pod.Name, pod.Namespace, interfaceName, cniInfo.netNS, nil, nil, 0)

	// CNI Add event.
	event := types.PodUpdate{
		IsAdd:        true,
		PodName:      pod.Name,
		PodNamespace: pod.Namespace,
		ContainerID:  containerID,
		NetNS:        cniInfo.netNS,
	}
	podController.processCNIUpdate(event)
	cniObj, _ := cniCache.Load(podKey)
	assert.NotNil(t, cniObj)
	assert.Equal(t, cniInfo, cniObj.(*podCNIInfo))

	var interfaceConfigured int32
	interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
		podName,
		testNamespace,
		containerID,
		containerNetNS(containerID),
		interfaceName,
		defaultMTU,
		sriovDeviceID11,
		&ipamResult.Result,
	).Do(func(string, string, string, string, string, int, string, *current.Result) {
		atomic.AddInt32(&interfaceConfigured, 1)
		interfaceStore.AddInterface(containerConfig)
	})
	mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(ipamResult, nil)

	// The NetworkAttachmentDefinition must be created before the Pod: if handleAddUpdatePod
	// runs before the NetworkAttachmentDefinition has been created, it will return an
	// error. The Pod will then be requeued, but the Poll below will timeout before the Pod has
	// a chance to be processed again. Rather than increase the timeout or change the queue's
	// minRetryDelay for tests, we ensure that the NetworkAttachmentDefinition exists by the
	// time handleAddUpdatePod runs.
	_, err := netdefclient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(), network, metav1.CreateOptions{})
	require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
	_, err = client.CoreV1().Pods(testNamespace).Create(context.Background(), pod, metav1.CreateOptions{})
	require.NoError(t, err, "error when creating test Pod")

	// Wait for ConfigureSriovSecondaryInterface to be called.
	assert.Eventually(t, func() bool {
		return atomic.LoadInt32(&interfaceConfigured) == 1
	}, 1*time.Second, 10*time.Millisecond)
	_, exists := podController.vfDeviceIDUsageMap.Load(podKey)
	assert.True(t, exists)

	podController.processCNIUpdate(event)
	interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
		podName,
		testNamespace,
		containerID,
		containerNetNS(containerID),
		interfaceName,
		defaultMTU,
		sriovDeviceID11,
		&ipamResult.Result,
	).Do(func(string, string, string, string, string, int, string, *current.Result) {
		atomic.AddInt32(&interfaceConfigured, 1)
		interfaceStore.AddInterface(containerConfig)
	})
	mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(ipamResult, nil)

	interfaceStore.DeleteInterface(containerConfig)
	// Since interface is not saved to the interface store, interface creation should be
	// triggered again.
	podController.processCNIUpdate(event)
	assert.Eventually(t, func() bool {
		return atomic.LoadInt32(&interfaceConfigured) == 2
	}, 1*time.Second, 10*time.Millisecond)

	interfaceConfigurator.EXPECT().DeleteSriovSecondaryInterface(containerConfig).
		Do(func(*interfacestore.InterfaceConfig) {
			interfaceStore.DeleteInterface(containerConfig)
			atomic.AddInt32(&interfaceConfigured, -1)
		})
	mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner)
	require.NoError(t, client.CoreV1().Pods(testNamespace).Delete(context.Background(),
		podName, metav1.DeleteOptions{}), "error when deleting test Pod")

	assert.Eventually(t, func() bool {
		return atomic.LoadInt32(&interfaceConfigured) == 1
	}, 1*time.Second, 10*time.Millisecond)
	_, exists = podController.vfDeviceIDUsageMap.Load(podKey)
	assert.False(t, exists)

	// CNI Del event.
	event.IsAdd = false
	podController.processCNIUpdate(event)
	_, exists = cniCache.Load(podKey)
	assert.False(t, exists)
}

func TestProcessCNIUpdateDelayedDelete(t *testing.T) {
	pc, _, _, _ := testPodController(gomock.NewController(t))
	podKey := podKeyGet(podName, testNamespace)
	add := types.PodUpdate{
		IsAdd:        true,
		PodName:      podName,
		PodNamespace: testNamespace,
		ContainerID:  containerID,
		NetNS:        containerNetNS(containerID),
	}
	pc.processCNIUpdate(add)

	del := add
	del.IsAdd = false
	del.ContainerID = "old-container"
	pc.processCNIUpdate(del)

	current, found := pc.cniCache.Load(podKey)
	require.True(t, found, "a delayed DEL must preserve the replacement sandbox")
	assert.Equal(t, &podCNIInfo{containerID: add.ContainerID, netNS: add.NetNS}, current)

	del.ContainerID = add.ContainerID
	pc.processCNIUpdate(del)
	_, found = pc.cniCache.Load(podKey)
	assert.False(t, found, "DEL for the current sandbox must still remove it")
}

func TestConfigurePodSecondaryNetwork(t *testing.T) {
	element1 := &netdefv1.NetworkSelectionElement{
		Name:             networkName,
		Namespace:        testNamespace,
		InterfaceRequest: interfaceName,
	}
	element2 := &netdefv1.NetworkSelectionElement{
		Name:             networkName,
		Namespace:        testNamespace,
		InterfaceRequest: interfaceName,
		MacRequest:       "02:42:ac:11:00:02",
	}
	element3 := &netdefv1.NetworkSelectionElement{
		Name:             networkName,
		Namespace:        testNamespace,
		InterfaceRequest: interfaceName,
		MacRequest:       "invalid-mac",
	}
	podOwner := &crdv1beta1.PodOwner{
		Name:        podName,
		Namespace:   testNamespace,
		ContainerID: containerID,
		IFName:      interfaceName,
	}

	ctrl := gomock.NewController(t)

	primaryInterface := &interfacestore.InterfaceConfig{
		InterfaceName: "fake-primary-interface-name",
		IPs:           []net.IP{net.ParseIP("192.168.1.2")},
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
			ContainerID:  containerID,
			PodName:      podName,
			PodNamespace: testNamespace,
			IFDev:        "eth0",
		},
	}
	primaryNetworkStatus := netdefv1.NetworkStatus{
		Name:      cniserver.AntreaCNIType,
		Interface: "eth0",
		IPs:       []string{"192.168.1.2"},
		Default:   true,
		Gateway:   []string{gatewayIP},
	}

	tests := []struct {
		name                       string
		element                    *netdefv1.NetworkSelectionElement
		cniVersion                 string
		cniType                    string
		networkType                networkType
		ipamType                   string
		mtu                        int
		vlan                       int
		noIPAM                     bool
		draining                   bool
		noBridgeClient             bool
		doNotCreateNetwork         bool
		expectedNetworkStatusAnnot []netdefv1.NetworkStatus
		expectedErr                string
		expectedCalls              func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator)
	}{
		{
			name:        "VLAN network",
			networkType: vlanNetworkType,
			mtu:         1600,
			vlan:        101,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 0), nil)
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1600,
					testIPAMResult("148.14.24.100/24", 101),
					nil,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"148.14.24.100"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:        "VLAN network rejected while bridge is draining",
			networkType: vlanNetworkType,
			draining:    true,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
			},
			expectedErr: "OVS bridge br-old is draining",
		},
		{
			name:           "VLAN network rejected while draining without bridge client",
			networkType:    vlanNetworkType,
			draining:       true,
			noBridgeClient: true,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
			},
			// The nil check must come before the draining check, otherwise the
			// draining error message would dereference a nil bridge client.
			expectedErr: "OVS bridge not available",
		},
		{
			name:        "VLAN in IPPool",
			networkType: vlanNetworkType,
			vlan:        0,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				// IPAM returns the VLAN ID in the IPPool subnet.
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 101), nil)
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					testIPAMResult("148.14.24.100/24", 101),
					nil,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"148.14.24.100"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:        "network VLAN overrides IPPool VLAN",
			networkType: vlanNetworkType,
			vlan:        101,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 102), nil)
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					testIPAMResult("148.14.24.100/24", 101),
					nil,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"148.14.24.100"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:        "no IPAM",
			networkType: vlanNetworkType,
			noIPAM:      true,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					&ipam.IPAMResult{},
					nil,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:        "SRIOV network",
			networkType: sriovNetworkType,
			mtu:         1500,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResultWithSRIOV("148.14.24.100/24", 0, &current.Interface{PciID: "sriov-device-id-11"}), nil)
				mockIC.EXPECT().ConfigureSriovSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					sriovDeviceID11,
					&testIPAMResultWithSRIOV("148.14.24.100/24", 0, &current.Interface{PciID: "sriov-device-id-11"}).Result,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"148.14.24.100"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:               "network not found",
			networkType:        vlanNetworkType,
			mtu:                1500,
			vlan:               100,
			doNotCreateNetwork: true,
			expectedErr:        "\"net\" not found",
		},
		{
			name:        "unsupported CNI version",
			cniVersion:  "0.5.0",
			networkType: vlanNetworkType,
			mtu:         1500,
			vlan:        100,
		},
		{
			name:        "non-Antrea network",
			cniType:     "non-antrea",
			networkType: vlanNetworkType,
			mtu:         1500,
			vlan:        100,
		},
		{
			name:        "unsupported network",
			networkType: "unsupported",
		},
		{
			name:        "non-Antrea IPAM",
			networkType: vlanNetworkType,
			ipamType:    "non-antrea",
		},
		{
			name:        "negative MTU",
			networkType: sriovNetworkType,
			mtu:         -1,
		},
		{
			name:        "invalid VLAN",
			networkType: vlanNetworkType,
			vlan:        4095,
		},
		{
			name:        "negative VLAN",
			networkType: vlanNetworkType,
			vlan:        -200,
		},
		{
			name:        "IPAM failure",
			networkType: sriovNetworkType,
			mtu:         1500,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 0), errors.New("failure"))
			},
			expectedErr: "secondary network IPAM failed",
		},
		{
			name:        "interface failure",
			networkType: vlanNetworkType,
			mtu:         1600,
			vlan:        101,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 0), nil)
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1600,
					testIPAMResult("148.14.24.100/24", 101),
					nil,
				).Return(errors.New("interface creation failure"))
				mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner)
			},
			expectedErr: "interface creation failure",
		},
		{
			name:        "interface failure with no IPAM",
			networkType: vlanNetworkType,
			noIPAM:      true,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					&ipam.IPAMResult{},
					nil,
				).Return(errors.New("interface creation failure"))
			},
			expectedErr: "interface creation failure",
		},
		{
			name:        "static MAC address configured",
			element:     element2,
			networkType: vlanNetworkType,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				expectedMAC, _ := net.ParseMAC("02:42:ac:11:00:02")
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 0), nil)
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					gomock.Any(),
					testIPAMResult("148.14.24.100/24", 0),
					expectedMAC,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"148.14.24.100"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:        "invalid MAC address fails",
			element:     element3,
			networkType: vlanNetworkType,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				// Expect no call to interface configurator
			},
			expectedErr: "",
		},
		{
			name:        "VLAN network with IPv6",
			networkType: vlanNetworkType,
			mtu:         1500,
			vlan:        101,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResult("fd00:192:168:100::10/128", 0), nil)
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					testIPAMResult("fd00:192:168:100::10/128", 101),
					nil,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"fd00:192:168:100::10"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:        "VLAN network with dual-stack",
			networkType: vlanNetworkType,
			mtu:         1500,
			vlan:        101,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testDualStackIPAMResult("148.14.24.100/24", "fd00:192:168:100::10/128", 0), nil)
				mockIC.EXPECT().ConfigureVLANSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					testDualStackIPAMResult("148.14.24.100/24", "fd00:192:168:100::10/128", 101),
					nil,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"148.14.24.100", "fd00:192:168:100::10"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
		{
			name:        "SRIOV network with IPv6",
			networkType: sriovNetworkType,
			mtu:         1500,
			expectedCalls: func(mockIPAM *podwatchtesting.MockIPAMAllocator, mockIC *podwatchtesting.MockInterfaceConfigurator) {
				mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner, gomock.Any()).Return(testIPAMResultWithSRIOV("fd00:192:168:100::10/128", 0, &current.Interface{PciID: "sriov-device-id-11"}), nil)
				mockIC.EXPECT().ConfigureSriovSecondaryInterface(
					podName,
					testNamespace,
					containerID,
					containerNetNS(containerID),
					interfaceName,
					1500,
					sriovDeviceID11,
					&testIPAMResultWithSRIOV("fd00:192:168:100::10/128", 0, &current.Interface{PciID: "sriov-device-id-11"}).Result,
				)
			},
			expectedNetworkStatusAnnot: []netdefv1.NetworkStatus{{
				Name: "net",
				IPs:  []string{"fd00:192:168:100::10"},
				DNS:  netdefv1.DNS{},
			}, primaryNetworkStatus},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			element := tc.element
			if element == nil {
				element = element1
			}

			pod, cniInfo := testPod(podName, containerID, podIP, *element)
			pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
			if tc.draining {
				pc.ovsBridgeDraining = true
			}
			if tc.noBridgeClient {
				pc.ovsBridgeClient = nil
			}
			_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(context.TODO(), pod, metav1.CreateOptions{})
			require.NoError(t, err)

			pc.primaryInterfaceStore.AddInterface(primaryInterface)

			if !tc.doNotCreateNetwork {
				network1 := testNetworkExt(networkName, tc.cniVersion, tc.cniType,
					tc.networkType, "", tc.ipamType, tc.mtu, tc.vlan, tc.noIPAM)
				pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
					network1, metav1.CreateOptions{})
			}
			if tc.expectedCalls != nil {
				tc.expectedCalls(mockIPAM, interfaceConfigurator)
			}
			netStatus, err := pc.configurePodSecondaryNetwork(pod, []*netdefv1.NetworkSelectionElement{element}, cniInfo)
			if tc.expectedErr == "" {
				assert.NoError(t, err)
			} else {
				assert.True(t, strings.Contains(err.Error(), tc.expectedErr))
			}
			err = pc.updatePodNetworkStatusAnnotation(netStatus, pod)
			assert.NoError(t, err)
			if tc.expectedNetworkStatusAnnot != nil {
				updatedPod, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Get(context.TODO(), pod.Name, metav1.GetOptions{})
				require.NoError(t, err)
				networkStatusAnnot, _ := netdefutils.GetNetworkStatus(updatedPod)
				assertEqualPodNetworkStatus(t, networkStatusAnnot, tc.expectedNetworkStatusAnnot)
			}
		})
	}
}

func assertEqualPodNetworkStatus(t *testing.T, actualStatus, expectedStatus []netdefv1.NetworkStatus) {
	assert.Equal(t, len(expectedStatus), len(actualStatus))
	for i := range expectedStatus {
		if expectedStatus[i].DeviceInfo != nil && actualStatus[i].DeviceInfo != nil {
			assert.Equal(t, expectedStatus[i].DeviceInfo.Pci, actualStatus[i].DeviceInfo.Pci)
			expectedStatus[i].DeviceInfo = nil
			actualStatus[i].DeviceInfo = nil
			// Remove the pointer of DeviceInfo so that we can compare the rest of the fields.
			assert.Equal(t, expectedStatus[i], actualStatus[i])
		}
	}
}

func TestConfigurePodSecondaryNetworkMultipleSriovDevices(t *testing.T) {
	ctx := context.Background()
	element1 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net1",
		InterfaceRequest: "eth10",
	}
	element2 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net2",
		InterfaceRequest: "eth11",
	}
	pod, cniInfo := testPod(podName, containerID, podIP, element1, element2)
	ctrl := gomock.NewController(t)
	pc, _, interfaceConfigurator := testPodControllerStart(ctrl)

	_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(context.TODO(), pod, metav1.CreateOptions{})
	require.NoError(t, err)

	network1 := testNetworkExt("net1", "", "", sriovNetworkType, sriovResourceName1, "", 1500, 0, true /* noIPAM */)
	pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network1, metav1.CreateOptions{})
	network2 := testNetworkExt("net2", "", "", sriovNetworkType, sriovResourceName2, "", 1500, 0, true /* noIPAM */)
	pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network2, metav1.CreateOptions{})

	gomock.InOrder(
		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName,
			testNamespace,
			containerID,
			containerNetNS(containerID),
			element2.InterfaceRequest,
			1500,
			sriovDeviceID21,
			gomock.Any(),
		),
		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName,
			testNamespace,
			containerID,
			containerNetNS(containerID),
			element1.InterfaceRequest,
			1500,
			sriovDeviceID11,
			gomock.Any(),
		),
	)
	_, err = pc.configurePodSecondaryNetwork(pod, []*netdefv1.NetworkSelectionElement{&element2, &element1}, cniInfo)
	assert.NoError(t, err)

	podKey := podKeyGet(pod.Name, pod.Namespace)
	deviceCache, ok := pc.vfDeviceIDUsageMap.Load(podKey)
	require.True(t, ok)
	expectedDeviceCache := []podSriovVFDeviceIDInfo{
		{
			resourceName: sriovResourceName1,
			vfDeviceID:   sriovDeviceID11,
			ifName:       element1.InterfaceRequest,
		},
		{
			resourceName: sriovResourceName1,
			vfDeviceID:   sriovDeviceID12,
			ifName:       "",
		},
		{
			resourceName: sriovResourceName2,
			vfDeviceID:   sriovDeviceID21,
			ifName:       element2.InterfaceRequest,
		},
	}
	assert.ElementsMatch(t, expectedDeviceCache, deviceCache.([]podSriovVFDeviceIDInfo))
}

func TestConfigurePodSecondaryNetworkFirstFailureEvent(t *testing.T) {
	pod, cniInfo := testPod(podName, containerID, podIP)
	network := &netdefv1.NetworkSelectionElement{Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1"}
	ctrl := gomock.NewController(t)
	pc, mockIPAM, _, _ := testPodController(ctrl)
	_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(
		context.Background(), testNetwork("net1", vlanNetworkType), metav1.CreateOptions{})
	require.NoError(t, err)
	ipamErr := errors.New("IPPool update failed")
	mockIPAM.EXPECT().SecondaryNetworkAllocate(gomock.Any(), gomock.Any()).Return(nil, ipamErr)
	_, err = pc.configurePodSecondaryNetwork(pod, []*netdefv1.NetworkSelectionElement{network}, cniInfo)
	require.ErrorContains(t, err, ipamErr.Error())
	select {
	case event := <-pc.recorder.(*events.FakeRecorder).Events:
		assert.Contains(t, event, "Warning SecondaryNetworkNotReady")
		assert.Contains(t, event, ipamErr.Error())
	default:
		t.Fatal("expected a warning event for the first interface failure")
	}
}

func TestConfigurePodSecondaryNetworkPartialFailureRollback(t *testing.T) {
	ctx := context.Background()
	element1 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net1",
		InterfaceRequest: "eth1",
	}
	element2 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net2",
		InterfaceRequest: "eth2",
	}
	element3 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net3",
		InterfaceRequest: "eth3",
	}
	pod, cniInfo := testPod(podName, containerID, podIP, element1, element2, element3)
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)

	_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	require.NoError(t, err)

	network1 := testNetworkExt("net1", "", "", vlanNetworkType, "", "", 1500, 101, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network1, metav1.CreateOptions{})
	require.NoError(t, err)
	network2 := testNetworkExt("net2", "", "", vlanNetworkType, "", "", 1500, 102, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network2, metav1.CreateOptions{})
	require.NoError(t, err)
	network3 := testNetworkExt("net3", "", "", vlanNetworkType, "", "", 1500, 103, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network3, metav1.CreateOptions{})
	require.NoError(t, err)

	podOwner1 := &crdv1beta1.PodOwner{
		Name:        podName,
		Namespace:   testNamespace,
		ContainerID: containerID,
		IFName:      element1.InterfaceRequest,
	}
	podOwner2 := &crdv1beta1.PodOwner{
		Name:        podName,
		Namespace:   testNamespace,
		ContainerID: containerID,
		IFName:      element2.InterfaceRequest,
	}

	configuredInterface1 := &interfacestore.InterfaceConfig{
		InterfaceName: "fake-vlan-host-interface",
		IPs:           []net.IP{net.ParseIP("148.14.24.101")},
		OVSPortConfig: &interfacestore.OVSPortConfig{PortUUID: "fake-uuid-1"},
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
			ContainerID:  containerID,
			PodName:      podName,
			PodNamespace: testNamespace,
			IFDev:        element1.InterfaceRequest,
		},
	}

	// 1. First network allocation succeeds and configures interface
	mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner1, gomock.Any()).Return(testIPAMResult("148.14.24.101/24", 101), nil)
	interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
		podName,
		testNamespace,
		containerID,
		containerNetNS(containerID),
		element1.InterfaceRequest,
		1500,
		testIPAMResult("148.14.24.101/24", 101),
		nil,
	).DoAndReturn(func(
		podName, podNamespace, containerID, containerNetNS, containerInterfaceName string,
		mtu int,
		ipamResult *ipam.IPAMResult,
		mac net.HardwareAddr,
	) error {
		pc.interfaceStore.AddInterface(configuredInterface1)
		return nil
	})

	// 2. Second network allocation fails (e.g. IPPool conflict).
	// Because of immediate loop break, net3 (element3) is never processed.
	ipamErr := errors.New("secondary network IPAM failed: conflict on IPPool")
	mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner2, gomock.Any()).Return(nil, ipamErr)

	// 3. Rollback expectation: net1 must be deleted and its IPAM released
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(configuredInterface1).DoAndReturn(deleteInterfaceFromStore(pc.interfaceStore))
	mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner1).Return(nil)

	netStatus, err := pc.configurePodSecondaryNetwork(pod, []*netdefv1.NetworkSelectionElement{&element1, &element2, &element3}, cniInfo)
	assert.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "conflict on IPPool"))
	assert.Nil(t, netStatus)

	// Ensure interface store has no remaining interfaces for this Pod after rollback
	assert.Empty(t, pc.interfaceStore.GetContainerInterfacesByPod(podName, testNamespace))
}

func TestConfigurePodSecondaryNetworkValidatesBeforeConfiguring(t *testing.T) {
	ctx := context.Background()
	element1 := netdefv1.NetworkSelectionElement{
		Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1",
	}
	element2 := netdefv1.NetworkSelectionElement{
		Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth2",
	}
	pod, cniInfo := testPod(podName, containerID, podIP, element1, element2)
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)

	_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	require.NoError(t, err)

	// net2 does not exist yet.
	network1 := testNetworkExt("net1", "", "", vlanNetworkType, "", "", 1500, 101, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network1, metav1.CreateOptions{})
	require.NoError(t, err)

	// No IPAM allocation or interface configuration call is expected:
	// validation fails before anything is configured, so retries while net2 is
	// missing cause no create/delete churn.
	_, err = pc.configurePodSecondaryNetwork(pod, []*netdefv1.NetworkSelectionElement{&element1, &element2}, cniInfo)
	require.ErrorContains(t, err, `"net2" not found`)
	assert.Empty(t, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))

	// Once the missing NetworkAttachmentDefinition is created, both networks
	// are configured.
	network2 := testNetworkExt("net2", "", "", vlanNetworkType, "", "", 1500, 102, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network2, metav1.CreateOptions{})
	require.NoError(t, err)
	for i, element := range []netdefv1.NetworkSelectionElement{element1, element2} {
		result := testIPAMResult(fmt.Sprintf("148.14.24.%d/24", 101+i), 101+i)
		mockIPAM.EXPECT().SecondaryNetworkAllocate(&crdv1beta1.PodOwner{
			Name: pod.Name, Namespace: pod.Namespace, ContainerID: containerID, IFName: element.InterfaceRequest,
		}, gomock.Any()).Return(result, nil)
		interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
			podName, testNamespace, containerID, cniInfo.netNS, element.InterfaceRequest, 1500, result, nil,
		)
	}
	status, err := pc.configurePodSecondaryNetwork(pod, []*netdefv1.NetworkSelectionElement{&element1, &element2}, cniInfo)
	require.NoError(t, err)
	assert.Len(t, status, 2)
}

func TestConfigurePodSecondaryNetworkValidatesSriovResourceBeforeConfiguring(t *testing.T) {
	for _, tc := range []struct {
		name        string
		annotations map[string]string
	}{
		{name: "missing resource annotation"},
		{name: "empty resource annotation", annotations: map[string]string{resourceNameAnnotationKey: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, _, _, _ := testPodController(ctrl)
			pod, cniInfo := testPod(podName, containerID, podIP)
			elements := []*netdefv1.NetworkSelectionElement{
				{Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1"},
				{Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth2"},
			}
			sriovNetwork := testNetwork("net2", sriovNetworkType)
			sriovNetwork.Annotations = tc.annotations
			for _, network := range []*netdefv1.NetworkAttachmentDefinition{
				testNetwork("net1", vlanNetworkType), sriovNetwork,
			} {
				_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(
					context.Background(), network, metav1.CreateOptions{})
				require.NoError(t, err)
			}

			// Repeated validation failures must not allocate or configure net1.
			for range 2 {
				status, err := pc.configurePodSecondaryNetwork(pod, elements, cniInfo)
				require.ErrorContains(t, err, "missing annotation: "+resourceNameAnnotationKey)
				assert.Nil(t, status)
				assert.Empty(t, pc.interfaceStore.ListInterfaces())
			}

			sriovNetwork.Annotations = map[string]string{resourceNameAnnotationKey: sriovResourceName1}
			_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Update(
				context.Background(), sriovNetwork, metav1.UpdateOptions{})
			require.NoError(t, err)
			validated, err := pc.validatePodSecondaryNetworks(pod, elements)
			require.NoError(t, err)
			require.Len(t, validated, 2)
			assert.Equal(t, sriovResourceName1, validated[1].resourceName)
		})
	}
}

func TestConfigurePodSecondaryNetworkSkipsEquivalentMACAddresses(t *testing.T) {
	for _, requestedMAC := range []string{
		"02:42:ac:11:00:02",
		"02:42:AC:11:00:02",
		"02-42-ac-11-00-02",
		"0242.ac11.0002",
	} {
		t.Run(requestedMAC, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, mockIPAM, configurator, _ := testPodController(ctrl)
			pod, cniInfo := testPod(podName, containerID, podIP)
			elements := []*netdefv1.NetworkSelectionElement{
				{Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1", MacRequest: "02:42:ac:11:00:02"},
				{Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth2", MacRequest: requestedMAC},
				{Namespace: testNamespace, Name: "net3", InterfaceRequest: "eth3", MacRequest: "02:42:ac:11:00:03"},
			}
			for _, element := range elements {
				_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(
					context.Background(), testNetwork(element.Name, vlanNetworkType), metav1.CreateOptions{})
				require.NoError(t, err)
			}

			// Equivalent spellings must skip net2 before IPAM, while a distinct
			// address on net3 must still be configured.
			for i, element := range []*netdefv1.NetworkSelectionElement{elements[0], elements[2]} {
				mac, err := net.ParseMAC(element.MacRequest)
				require.NoError(t, err)
				result := testIPAMResult(fmt.Sprintf("10.2.2.%d/24", 10+i), 0)
				mockIPAM.EXPECT().SecondaryNetworkAllocate(&crdv1beta1.PodOwner{
					Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: element.InterfaceRequest,
				}, gomock.Any()).Return(result, nil)
				configurator.EXPECT().ConfigureVLANSecondaryInterface(podName, testNamespace, containerID,
					cniInfo.netNS, element.InterfaceRequest, interfaceDefaultMTU, result, mac)
			}
			status, err := pc.configurePodSecondaryNetwork(pod, elements, cniInfo)
			require.NoError(t, err)
			require.Len(t, status, 2)
			assert.Equal(t, "net1", status[0].Name)
			assert.Equal(t, "net3", status[1].Name)
		})
	}
}

func TestConfigurePodSecondaryNetworkSkipsDuplicateInterfaceNames(t *testing.T) {
	ctx := context.Background()
	elements := []*netdefv1.NetworkSelectionElement{
		{Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1"},
		{Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth1"},
		{Namespace: testNamespace, Name: "net3"},
	}
	pod, cniInfo := testPod(podName, containerID, podIP)
	ctrl := gomock.NewController(t)
	pc, mockIPAM, configurator, _ := testPodController(ctrl)
	for _, element := range elements {
		_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(
			ctx, testNetwork(element.Name, vlanNetworkType), metav1.CreateOptions{})
		require.NoError(t, err)
	}
	// Only the duplicate entry is skipped. The next unnamed interface gets eth2,
	// and no rollback or release is expected for the valid networks.
	for i, ifName := range []string{"eth1", "eth2"} {
		result := testIPAMResult(fmt.Sprintf("10.2.2.%d/24", 10+i), 0)
		mockIPAM.EXPECT().SecondaryNetworkAllocate(&crdv1beta1.PodOwner{
			Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: ifName,
		}, gomock.Any()).Return(result, nil)
		configurator.EXPECT().ConfigureVLANSecondaryInterface(podName, testNamespace, containerID,
			cniInfo.netNS, ifName, interfaceDefaultMTU, result, nil)
	}
	status, err := pc.configurePodSecondaryNetwork(pod, elements, cniInfo)
	require.NoError(t, err)
	require.Len(t, status, 2)
	assert.Equal(t, "net1", status[0].Name)
	assert.Equal(t, "net3", status[1].Name)
}

func TestConfigurePodSecondaryNetworkSriovPartialFailureRollback(t *testing.T) {
	ctx := context.Background()
	element1 := netdefv1.NetworkSelectionElement{
		Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1",
	}
	element2 := netdefv1.NetworkSelectionElement{
		Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth2",
	}
	pod, cniInfo := testPod(podName, containerID, podIP, element1, element2)
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
	networks := []*netdefv1.NetworkSelectionElement{&element1, &element2}
	_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx,
		testNetworkExt("net1", "", "", sriovNetworkType, sriovResourceName1, "", 1500, 0, true),
		metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx,
		testNetworkExt("net2", "", "", vlanNetworkType, "", "", 1500, 101, false),
		metav1.CreateOptions{})
	require.NoError(t, err)

	// Only one VF is available, so retry must reuse the device released by rollback.
	podKey := podKeyGet(pod.Name, pod.Namespace)
	pc.vfDeviceIDUsageMap.Store(podKey, []podSriovVFDeviceIDInfo{{
		resourceName: sriovResourceName1, vfDeviceID: sriovDeviceID11,
	}})
	iface := interfacestore.NewContainerInterface("sriov-interface", containerID,
		pod.Name, pod.Namespace, element1.InterfaceRequest, cniInfo.netNS, nil, nil, 0)
	podOwner1 := &crdv1beta1.PodOwner{
		Name: pod.Name, Namespace: pod.Namespace, ContainerID: containerID, IFName: element1.InterfaceRequest,
	}
	podOwner2 := &crdv1beta1.PodOwner{
		Name: pod.Name, Namespace: pod.Namespace, ContainerID: containerID, IFName: element2.InterfaceRequest,
	}
	ipamErr := errors.New("secondary network IPAM failed")
	result := testIPAMResult("148.14.24.101/24", 101)
	gomock.InOrder(
		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName, testNamespace, containerID, cniInfo.netNS, element1.InterfaceRequest,
			1500, sriovDeviceID11, gomock.Any(),
		).DoAndReturn(func(string, string, string, string, string, int, string, *current.Result) error {
			pc.interfaceStore.AddInterface(iface)
			return nil
		}),
		mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner2, gomock.Any()).Return(nil, ipamErr),
		interfaceConfigurator.EXPECT().DeleteSriovSecondaryInterface(iface).
			DoAndReturn(deleteInterfaceFromStore(pc.interfaceStore)),
		mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner1).Return(nil),
		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName, testNamespace, containerID, cniInfo.netNS, element1.InterfaceRequest,
			1500, sriovDeviceID11, gomock.Any(),
		).DoAndReturn(func(string, string, string, string, string, int, string, *current.Result) error {
			pc.interfaceStore.AddInterface(iface)
			return nil
		}),
		mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner2, gomock.Any()).Return(result, nil),
		interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
			podName, testNamespace, containerID, cniInfo.netNS, element2.InterfaceRequest,
			1500, result, nil,
		),
	)

	status, err := pc.configurePodSecondaryNetwork(pod, networks, cniInfo)
	require.ErrorContains(t, err, ipamErr.Error())
	assert.Nil(t, status)
	assert.Empty(t, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
	deviceCache, ok := pc.vfDeviceIDUsageMap.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, []podSriovVFDeviceIDInfo{{
		resourceName: sriovResourceName1, vfDeviceID: sriovDeviceID11,
	}}, deviceCache, "rollback must clear the VF interface assignment")

	status, err = pc.configurePodSecondaryNetwork(pod, networks, cniInfo)
	require.NoError(t, err)
	assert.Len(t, status, 2)
	deviceCache, ok = pc.vfDeviceIDUsageMap.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, []podSriovVFDeviceIDInfo{{
		resourceName: sriovResourceName1, vfDeviceID: sriovDeviceID11, ifName: element1.InterfaceRequest,
	}}, deviceCache, "retry must reassign the released VF")
}

func TestConfigurePodSecondaryNetworkRollbackError(t *testing.T) {
	ctx := context.Background()
	element1 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net1",
		InterfaceRequest: "eth1",
	}
	element2 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net2",
		InterfaceRequest: "eth2",
	}
	pod, cniInfo := testPod(podName, containerID, podIP, element1, element2)
	pod.UID = "pod-uid"
	// A previous sandbox's status must not suppress rollback retries.
	pod.Annotations[netdefv1.NetworkStatusAnnot] = `[{"name":"old-network","interface":"eth1","default":false}]`
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)

	_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	require.NoError(t, err)

	network1 := testNetworkExt("net1", "", "", vlanNetworkType, "", "", 1500, 101, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network1, metav1.CreateOptions{})
	require.NoError(t, err)
	network2 := testNetworkExt("net2", "", "", vlanNetworkType, "", "", 1500, 102, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network2, metav1.CreateOptions{})
	require.NoError(t, err)

	podOwner1 := &crdv1beta1.PodOwner{
		Name:        podName,
		Namespace:   testNamespace,
		ContainerID: containerID,
		IFName:      element1.InterfaceRequest,
	}
	podOwner2 := &crdv1beta1.PodOwner{
		Name:        podName,
		Namespace:   testNamespace,
		ContainerID: containerID,
		IFName:      element2.InterfaceRequest,
	}

	configuredInterface1 := &interfacestore.InterfaceConfig{
		InterfaceName: "fake-vlan-host-interface",
		IPs:           []net.IP{net.ParseIP("148.14.24.101")},
		OVSPortConfig: &interfacestore.OVSPortConfig{PortUUID: "fake-uuid-1"},
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
			ContainerID:  containerID,
			PodName:      podName,
			PodNamespace: testNamespace,
			IFDev:        element1.InterfaceRequest,
		},
	}

	mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner1, gomock.Any()).Return(testIPAMResult("148.14.24.101/24", 101), nil)
	interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
		podName,
		testNamespace,
		containerID,
		containerNetNS(containerID),
		element1.InterfaceRequest,
		1500,
		testIPAMResult("148.14.24.101/24", 101),
		nil,
	).DoAndReturn(func(
		podName, podNamespace, containerID, containerNetNS, containerInterfaceName string,
		mtu int,
		ipamResult *ipam.IPAMResult,
		mac net.HardwareAddr,
	) error {
		pc.interfaceStore.AddInterface(configuredInterface1)
		return nil
	})

	ipamErr := errors.New("secondary network IPAM failed: conflict on IPPool")
	mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner2, gomock.Any()).Return(nil, ipamErr)

	// Rollback fails when deleting VLAN interface
	deleteErr := errors.New("failed to delete OVS port")
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(configuredInterface1).Return(deleteErr)

	netStatus, err := pc.configurePodSecondaryNetwork(pod, []*netdefv1.NetworkSelectionElement{&element1, &element2}, cniInfo)
	assert.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "conflict on IPPool"))
	assert.True(t, strings.Contains(err.Error(), "failed to roll back partially configured secondary interfaces"))
	assert.Nil(t, netStatus)
	podKey := podKeyGet(pod.Name, pod.Namespace)
	_, pending := pc.pendingRollbacks.Load(podKey)
	require.True(t, pending, "failed rollback must be retried")

	// Another cleanup failure must keep the rollback pending.
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(configuredInterface1).Return(deleteErr)
	err = pc.handleAddUpdatePod(pod, cniInfo, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
	require.ErrorIs(t, err, deleteErr)
	_, pending = pc.pendingRollbacks.Load(podKey)
	require.True(t, pending)

	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(configuredInterface1).
		DoAndReturn(deleteInterfaceFromStore(pc.interfaceStore))
	mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner1).Return(nil)
	for i, owner := range []*crdv1beta1.PodOwner{podOwner1, podOwner2} {
		result := testIPAMResult(fmt.Sprintf("148.14.24.%d/24", 101+i), 101+i)
		mockIPAM.EXPECT().SecondaryNetworkAllocate(owner, gomock.Any()).Return(result, nil)
		interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
			podName, testNamespace, containerID, containerNetNS(containerID), owner.IFName, 1500, result, nil,
		).DoAndReturn(func(
			podName, podNamespace, containerID, containerNetNS, containerInterfaceName string,
			mtu int, result *ipam.IPAMResult, mac net.HardwareAddr,
		) error {
			iface := interfacestore.NewContainerInterface(
				"host-"+containerInterfaceName, containerID, podName, podNamespace,
				containerInterfaceName, containerNetNS, nil, nil, 0)
			iface.OVSPortConfig = &interfacestore.OVSPortConfig{}
			pc.interfaceStore.AddInterface(iface)
			return nil
		})
	}
	err = pc.handleAddUpdatePod(pod, cniInfo, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
	require.NoError(t, err)
	_, pending = pc.pendingRollbacks.Load(podKey)
	assert.False(t, pending)
	assert.Len(t, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace), 2)
	// An informer snapshot can still carry the old annotation after successful setup.
	require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo,
		pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)))
}

func TestHandleAddUpdatePodCleansUpLeftoverInterfaces(t *testing.T) {
	ctx := context.Background()
	element1 := netdefv1.NetworkSelectionElement{
		Namespace:        testNamespace,
		Name:             "net1",
		InterfaceRequest: "eth1",
	}
	pod, cniInfo := testPod(podName, containerID, podIP, element1)
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)

	_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	require.NoError(t, err)

	network1 := testNetworkExt("net1", "", "", vlanNetworkType, "", "", 1500, 101, false)
	_, err = pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network1, metav1.CreateOptions{})
	require.NoError(t, err)

	podOwner1 := &crdv1beta1.PodOwner{
		Name:        podName,
		Namespace:   testNamespace,
		ContainerID: containerID,
		IFName:      element1.InterfaceRequest,
	}

	leftoverInterface := &interfacestore.InterfaceConfig{
		InterfaceName: "fake-vlan-host-interface",
		IPs:           []net.IP{net.ParseIP("148.14.24.101")},
		OVSPortConfig: &interfacestore.OVSPortConfig{PortUUID: "fake-uuid-1"},
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
			ContainerID:  containerID,
			PodName:      podName,
			PodNamespace: testNamespace,
			IFDev:        element1.InterfaceRequest,
		},
	}
	pc.interfaceStore.AddInterface(leftoverInterface)
	pc.pendingRollbacks.Store(podKeyGet(pod.Name, pod.Namespace), secondaryNetworkRollbackState{
		podUID: pod.UID, containerID: cniInfo.containerID,
	})

	// Expect cleanup of leftover interface from failed previous attempt
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(leftoverInterface).DoAndReturn(deleteInterfaceFromStore(pc.interfaceStore))
	mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner1).Return(nil)

	// Expect new clean configuration of secondary interface
	mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner1, gomock.Any()).Return(testIPAMResult("148.14.24.101/24", 101), nil)
	interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
		podName,
		testNamespace,
		containerID,
		containerNetNS(containerID),
		element1.InterfaceRequest,
		1500,
		testIPAMResult("148.14.24.101/24", 101),
		nil,
	).Return(nil)

	err = pc.handleAddUpdatePod(pod, cniInfo, []*interfacestore.InterfaceConfig{leftoverInterface})
	assert.NoError(t, err)
}

func TestHandleAddUpdatePodPreservesInterfacesWithSkippedNetworks(t *testing.T) {
	for _, tc := range []struct {
		name       string
		network    *netdefv1.NetworkAttachmentDefinition
		macRequest string
	}{
		{
			name:    "non-Antrea network",
			network: testNetworkExt("net2", "", "other-cni", vlanNetworkType, "", "", 1500, 101, false),
		},
		{
			name: "invalid CNI configuration",
			network: &netdefv1.NetworkAttachmentDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "net2"},
				Spec:       netdefv1.NetworkAttachmentDefinitionSpec{Config: "<invalid>"},
			},
		},
		{
			name:    "unsupported network type",
			network: testNetworkExt("net2", "", "", "unsupported", "", "", 1500, 101, false),
		},
		{
			name:       "invalid MAC address",
			network:    testNetworkExt("net2", "", "", vlanNetworkType, "", "", 1500, 101, false),
			macRequest: "invalid-mac",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			ctrl := gomock.NewController(t)
			pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
			pod, cniInfo := testPod(podName, containerID, podIP,
				netdefv1.NetworkSelectionElement{Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1"},
				netdefv1.NetworkSelectionElement{
					Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth2", MacRequest: tc.macRequest,
				})
			_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{})
			require.NoError(t, err)
			for _, network := range []*netdefv1.NetworkAttachmentDefinition{
				testNetworkExt("net1", "", "", vlanNetworkType, "", "", 1500, 101, false), tc.network,
			} {
				_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx, network,
					metav1.CreateOptions{})
				require.NoError(t, err)
			}

			result := testIPAMResult("148.14.24.101/24", 101)
			mockIPAM.EXPECT().SecondaryNetworkAllocate(&crdv1beta1.PodOwner{
				Name: pod.Name, Namespace: pod.Namespace, ContainerID: containerID, IFName: "eth1",
			}, gomock.Any()).Return(result, nil)
			configured := interfacestore.NewContainerInterface("host-eth1", containerID,
				pod.Name, pod.Namespace, "eth1", cniInfo.netNS, nil, []net.IP{net.ParseIP("148.14.24.101")}, 101)
			configured.OVSPortConfig = &interfacestore.OVSPortConfig{}
			interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
				podName, testNamespace, containerID, cniInfo.netNS, "eth1", 1500, result, nil,
			).DoAndReturn(func(string, string, string, string, string, int, *ipam.IPAMResult, net.HardwareAddr) error {
				pc.interfaceStore.AddInterface(configured)
				return nil
			})
			require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo, nil))
			stored := pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)
			require.Equal(t, []*interfacestore.InterfaceConfig{configured}, stored)
			// Ignored attachments do not make the successful configuration incomplete.
			// No further configuration, deletion, or IPAM calls are expected.
			for range 3 {
				require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo,
					pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)))
				assert.Equal(t, stored, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
			}
		})
	}
}

func TestHandleAddUpdatePodPreservesInterfacesAfterNetworkAnnotationUpdate(t *testing.T) {
	elements := []netdefv1.NetworkSelectionElement{
		{Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1"},
		{Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth2"},
		{Namespace: testNamespace, Name: "net3", InterfaceRequest: "eth3"},
	}
	for _, tc := range []struct {
		name     string
		networks []netdefv1.NetworkSelectionElement
	}{
		{name: "more attachments", networks: elements},
		{name: "fewer attachments", networks: elements[:1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			ctrl := gomock.NewController(t)
			pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
			pod, cniInfo := testPod(podName, containerID, podIP, elements[:2]...)
			_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{})
			require.NoError(t, err)
			for index, element := range elements[:2] {
				_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(ctx,
					testNetworkExt(element.Name, "", "", vlanNetworkType, "", "", 1500, 101, false),
					metav1.CreateOptions{})
				require.NoError(t, err)
				result := testIPAMResult(fmt.Sprintf("148.14.24.%d/24", 101+index), 101)
				mockIPAM.EXPECT().SecondaryNetworkAllocate(&crdv1beta1.PodOwner{
					Name: pod.Name, Namespace: pod.Namespace, ContainerID: containerID, IFName: element.InterfaceRequest,
				}, gomock.Any()).Return(result, nil)
				interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
					podName, testNamespace, containerID, cniInfo.netNS, element.InterfaceRequest, 1500, result, nil,
				).DoAndReturn(func(
					podName, podNamespace, containerID, netNS, ifName string,
					mtu int, result *ipam.IPAMResult, mac net.HardwareAddr,
				) error {
					iface := interfacestore.NewContainerInterface("host-"+ifName, containerID,
						podName, podNamespace, ifName, netNS, nil, []net.IP{result.IPs[0].Address.IP}, 101)
					iface.OVSPortConfig = &interfacestore.OVSPortConfig{}
					pc.interfaceStore.AddInterface(iface)
					return nil
				})
			}
			require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo, nil))
			stored := pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)
			require.Len(t, stored, 2)
			annotation, err := json.Marshal(tc.networks)
			require.NoError(t, err)
			pod.Annotations[netdefv1.NetworkAttachmentAnnot] = string(annotation)
			// Nonempty annotation updates must preserve the original interfaces and IPs.
			for range 3 {
				require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo,
					pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)))
				assert.ElementsMatch(t, stored, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
			}
		})
	}
}

func TestHandleAddUpdatePodPreservesRestoredInterfaces(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, _, _ := testPodController(ctrl)
	pod, cniInfo := testPod(podName, containerID, podIP,
		netdefv1.NetworkSelectionElement{Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1"},
		netdefv1.NetworkSelectionElement{Namespace: testNamespace, Name: "net2", InterfaceRequest: "eth2"})
	restored := interfacestore.NewContainerInterface("host-eth1", containerID,
		pod.Name, pod.Namespace, "eth1", cniInfo.netNS, nil, nil, 0)
	restored.OVSPortConfig = &interfacestore.OVSPortConfig{}
	pc.interfaceStore.AddInterface(restored)
	// After a restart there is no rollback record. The annotation may have changed
	// since setup, so a count mismatch alone must not cause interface deletion.
	_, pending := pc.pendingRollbacks.Load(podKeyGet(pod.Name, pod.Namespace))
	require.False(t, pending)
	for range 3 {
		require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo,
			pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)))
		assert.Equal(t, []*interfacestore.InterfaceConfig{restored},
			pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
	}
}

func TestHandleAddUpdatePodRemovesInterfacesWithoutNetworkAnnotation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		annotations map[string]string
	}{
		{name: "annotation removed"},
		{name: "annotation emptied", annotations: map[string]string{netdefv1.NetworkAttachmentAnnot: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
			pod, cniInfo := testPod(podName, containerID, podIP)
			pod.Annotations[netdefv1.NetworkStatusAnnot] = `[{"name":"net1","interface":"eth1","default":false}]`
			for key, value := range tc.annotations {
				pod.Annotations[key] = value
			}
			_, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Create(context.Background(), pod, metav1.CreateOptions{})
			require.NoError(t, err)
			iface := interfacestore.NewContainerInterface("host-eth1", containerID,
				pod.Name, pod.Namespace, "eth1", cniInfo.netNS, nil, nil, 0)
			iface.OVSPortConfig = &interfacestore.OVSPortConfig{}
			pc.interfaceStore.AddInterface(iface)
			interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(iface).
				DoAndReturn(deleteInterfaceFromStore(pc.interfaceStore))
			mockIPAM.EXPECT().SecondaryNetworkRelease(&crdv1beta1.PodOwner{
				Name: pod.Name, Namespace: pod.Namespace, ContainerID: containerID, IFName: "eth1",
			}).Return(nil)
			require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo, []*interfacestore.InterfaceConfig{iface}))
			assert.Empty(t, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
			updated, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Get(context.Background(), pod.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.NotContains(t, updated.Annotations, netdefv1.NetworkStatusAnnot)
		})
	}
}

func TestHandleAddUpdatePodPreservesInterfacesAfterStatusFailure(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
	element := netdefv1.NetworkSelectionElement{
		Namespace: testNamespace, Name: "net1", InterfaceRequest: "eth1",
	}
	pod, cniInfo := testPod(podName, containerID, podIP, element)
	network := testNetworkExt("net1", "", "", vlanNetworkType, "", "", 1500, 101, false)
	_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).
		Create(context.Background(), network, metav1.CreateOptions{})
	require.NoError(t, err)

	originalSetNetworkStatus := setNetworkStatus
	t.Cleanup(func() { setNetworkStatus = originalSetNetworkStatus })
	statusUpdates := 0
	setNetworkStatus = func(clientset.Interface, *corev1.Pod, []netdefv1.NetworkStatus) error {
		statusUpdates++
		return errors.New("status update failed")
	}
	result := testIPAMResult("148.14.24.101/24", 101)
	mockIPAM.EXPECT().SecondaryNetworkAllocate(gomock.Any(), gomock.Any()).Return(result, nil)
	interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
		podName, testNamespace, containerID, containerNetNS(containerID), "eth1", 1500, result, nil,
	).DoAndReturn(func(
		podName, podNamespace, containerID, containerNetNS, containerInterfaceName string,
		mtu int, result *ipam.IPAMResult, mac net.HardwareAddr,
	) error {
		iface := interfacestore.NewContainerInterface("host-eth1", containerID, podName, podNamespace,
			containerInterfaceName, containerNetNS, nil, nil, 0)
		iface.OVSPortConfig = &interfacestore.OVSPortConfig{}
		pc.interfaceStore.AddInterface(iface)
		return nil
	})
	require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo, nil))
	require.Equal(t, 1, statusUpdates)
	stored := pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)
	require.Len(t, stored, 1)
	// No delete, release, or configure calls are expected on subsequent syncs.
	require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo, stored))
	assert.Equal(t, stored, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace))
}

func TestHandleAddUpdatePodIgnoresPreviousRollback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state secondaryNetworkRollbackState
	}{
		{name: "previous Pod", state: secondaryNetworkRollbackState{podUID: "old-uid", containerID: containerID}},
		{name: "previous sandbox", state: secondaryNetworkRollbackState{podUID: "current-uid", containerID: "old-container"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, _, _, _ := testPodController(ctrl)
			pod, cniInfo := testPod(podName, containerID, podIP, netdefv1.NetworkSelectionElement{
				Name: "net1", InterfaceRequest: "eth1",
			})
			pod.UID = "current-uid"
			iface := interfacestore.NewContainerInterface("host-eth1", containerID, podName, testNamespace,
				"eth1", cniInfo.netNS, nil, nil, 0)
			pc.interfaceStore.AddInterface(iface)
			podKey := podKeyGet(pod.Name, pod.Namespace)
			pc.pendingRollbacks.Store(podKey, tc.state)
			require.NoError(t, pc.handleAddUpdatePod(pod, cniInfo, []*interfacestore.InterfaceConfig{iface}))
			_, pending := pc.pendingRollbacks.Load(podKey)
			assert.False(t, pending)
			assert.Len(t, pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace), 1)
		})
	}
}

func TestSyncPodDropsDeletedPodRollback(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, _, _ := testPodController(ctrl)
	podKey := podKeyGet(podName, testNamespace)
	pc.pendingRollbacks.Store(podKey, secondaryNetworkRollbackState{
		podUID: "deleted-uid", containerID: containerID,
	})
	require.NoError(t, pc.syncPod(podKey))
	_, pending := pc.pendingRollbacks.Load(podKey)
	assert.False(t, pending)
}

func TestPodControllerAddPod(t *testing.T) {
	pod, _ := testPod(podName, containerID, podIP, netdefv1.NetworkSelectionElement{
		Name:             networkName,
		InterfaceRequest: interfaceName,
	})
	podKey := podKeyGet(podName, testNamespace)

	primaryInterface := &interfacestore.InterfaceConfig{
		InterfaceName: interfaceName,
		IPs:           []net.IP{net.ParseIP("192.168.1.2")},
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
			ContainerID:  containerID,
			PodName:      podName,
			PodNamespace: testNamespace,
			IFDev:        "eth0",
		},
	}
	// Create Pod and wait for Informer cache updated.
	createPodFn := func(pc *PodController, pod *corev1.Pod) {
		_, err := pc.kubeClient.CoreV1().Pods(testNamespace).Create(context.Background(),
			pod, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test Pod")
		assert.Eventually(t, func() bool {
			_, ok, err := pc.podInformer.GetIndexer().GetByKey(podKey)
			return ok == true && err == nil
		}, 1*time.Second, 10*time.Millisecond)
	}
	deletePodFn := func(pc *PodController, podName string) {
		require.NoError(t, pc.kubeClient.CoreV1().Pods(testNamespace).Delete(context.Background(),
			podName, metav1.DeleteOptions{}), "error when deleting test Pod")
		assert.Eventually(t, func() bool {
			_, ok, err := pc.podInformer.GetIndexer().GetByKey(podKey)
			return !ok && err == nil
		}, 1*time.Second, 10*time.Millisecond)
	}

	t.Run("multiple network interfaces", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
		pod, cniConfig := testPod(
			podName,
			containerID,
			podIP,
			netdefv1.NetworkSelectionElement{
				Name:             "net1",
				InterfaceRequest: "eth10",
			},
			netdefv1.NetworkSelectionElement{
				Name:             "net2",
				InterfaceRequest: "eth11",
			},
		)
		network1 := testNetwork("net1", sriovNetworkType)
		testVLAN := 100
		network2 := testNetworkExt("net2", "", "", vlanNetworkType, "", "", defaultMTU, testVLAN, false)
		netNS := containerNetNS(containerID)

		podOwner1 := &crdv1beta1.PodOwner{Name: podName, Namespace: testNamespace,
			ContainerID: containerID, IFName: "eth10"}
		podOwner2 := &crdv1beta1.PodOwner{Name: podName, Namespace: testNamespace,
			ContainerID: containerID, IFName: "eth11"}
		containerConfig1 := interfacestore.NewContainerInterface("interface1", containerID,
			pod.Name, pod.Namespace, "eth10", netNS, nil, nil, 0)
		containerConfig2 := interfacestore.NewContainerInterface("interface2", containerID,
			pod.Name, pod.Namespace, "eth11", netNS, nil, nil, 0)
		// VLAN interface should have OVSPortConfig.
		containerConfig2.OVSPortConfig = &interfacestore.OVSPortConfig{}

		staleContainerID := containerID + "-stale"
		stalePodOwner1 := &crdv1beta1.PodOwner{Name: podName, Namespace: testNamespace,
			ContainerID: staleContainerID, IFName: "eth1"}
		stalePodOwner2 := &crdv1beta1.PodOwner{Name: podName, Namespace: testNamespace,
			ContainerID: staleContainerID, IFName: "eth2"}
		staleConfig1 := interfacestore.NewContainerInterface("interface1", staleContainerID,
			pod.Name, pod.Namespace, "eth1", containerNetNS(staleContainerID), nil, nil, 0)
		staleConfig2 := interfacestore.NewContainerInterface("interface2", staleContainerID,
			pod.Name, pod.Namespace, "eth2", containerNetNS(staleContainerID), nil, nil, 0)
		staleConfig1.OVSPortConfig = &interfacestore.OVSPortConfig{}

		networkConfig1 := cnitypes.NetworkConfig{
			CNIVersion: "0.3.0",
			Name:       "net1",
			Type:       "antrea",
			MTU:        1500,
			IPAM: &cnitypes.IPAMConfig{
				Type:    "antrea",
				IPPools: []string{"ipv4-pool-1", "ipv6-pool-1"},
			},
		}
		networkConfig2 := networkConfig1
		networkConfig2.Name = "net2"

		podController.interfaceStore.AddInterface(staleConfig1)
		podController.interfaceStore.AddInterface(staleConfig2)
		deleteInterface := deleteInterfaceFromStore(podController.interfaceStore)
		// Stale interfaces in the interface store should be deleted first.
		mockIPAM.EXPECT().SecondaryNetworkRelease(stalePodOwner1)
		mockIPAM.EXPECT().SecondaryNetworkRelease(stalePodOwner2)
		interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(staleConfig1).DoAndReturn(deleteInterface)
		interfaceConfigurator.EXPECT().DeleteSriovSecondaryInterface(staleConfig2).DoAndReturn(deleteInterface)

		podController.cniCache.Store(podKey, cniConfig)
		createPodFn(podController, pod)
		podController.primaryInterfaceStore.AddInterface(primaryInterface)
		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName,
			testNamespace,
			containerID,
			netNS,
			"eth10",
			interfaceDefaultMTU,
			gomock.Any(),
			&testIPAMResult("148.14.24.100/24", 0).Result,
		)
		interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
			podName,
			testNamespace,
			containerID,
			netNS,
			"eth11",
			defaultMTU,
			testIPAMResult("148.14.24.101/24", 100),
			nil,
		)
		mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner1, &networkConfig1).Return(testIPAMResult("148.14.24.100/24", 0), nil)
		mockIPAM.EXPECT().SecondaryNetworkAllocate(podOwner2, &networkConfig2).Return(testIPAMResult("148.14.24.101/24", 0), nil)

		_, err := podController.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
			network1, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		_, err = podController.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
			network2, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		assert.NoError(t, podController.syncPod(podKey))

		podController.interfaceStore.AddInterface(containerConfig1)
		podController.interfaceStore.AddInterface(containerConfig2)
		mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner1)
		mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner2)
		interfaceConfigurator.EXPECT().DeleteSriovSecondaryInterface(containerConfig1).DoAndReturn(deleteInterface)
		interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(containerConfig2).DoAndReturn(deleteInterface)

		deletePodFn(podController, pod.Name)
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("CNI delete removes residual interface", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, mockIPAM, interfaceConfigurator, _ := testPodController(ctrl)
		_, cniConfig := testPod(podName, containerID, podIP, netdefv1.NetworkSelectionElement{
			Name:             networkName,
			InterfaceRequest: interfaceName,
		})
		podOwner := &crdv1beta1.PodOwner{
			Name:        podName,
			Namespace:   testNamespace,
			ContainerID: containerID,
			IFName:      interfaceName,
		}
		containerConfig := interfacestore.NewContainerInterface(
			interfaceName,
			containerID,
			podName,
			testNamespace,
			interfaceName,
			cniConfig.netNS,
			nil,
			nil,
			0)

		// Leave the interface in the store to emulate an earlier delete path that did not
		// update the local store. CNI DEL should still trigger the residual cleanup.
		podController.interfaceStore.AddInterface(containerConfig)
		podController.cniCache.Store(podKey, cniConfig)
		interfaceConfigurator.EXPECT().DeleteSriovSecondaryInterface(containerConfig).DoAndReturn(deleteInterfaceFromStore(podController.interfaceStore))
		mockIPAM.EXPECT().SecondaryNetworkRelease(podOwner)

		podController.processCNIUpdate(types.PodUpdate{
			IsAdd:        false,
			PodName:      podName,
			PodNamespace: testNamespace,
			ContainerID:  containerID,
			NetNS:        cniConfig.netNS,
		})
		_, exists := podController.cniCache.Load(podKey)
		assert.False(t, exists)
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("no network interfaces", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, _, _ := testPodControllerStart(ctrl)
		pod, cniConfig := testPod(podName, containerID, podIP)

		podController.cniCache.Store(podKey, cniConfig)
		createPodFn(podController, pod)
		podController.primaryInterfaceStore.AddInterface(primaryInterface)
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("missing CNI cache entry", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, _, _ := testPodControllerStart(ctrl)
		network := testNetwork(networkName, sriovNetworkType)

		_, err := podController.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
			network, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		createPodFn(podController, pod)
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("missing Status.PodIPs", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, _, _ := testPodControllerStart(ctrl)
		pod, cniConfig := testPod(podName, containerID, "")
		network := testNetwork(networkName, sriovNetworkType)

		_, err := podController.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
			network, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		createPodFn(podController, pod)
		podController.cniCache.Store(podKey, cniConfig)
		podController.primaryInterfaceStore.AddInterface(primaryInterface)
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("different Namespace for Pod and NetworkAttachmentDefinition", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
		networkNamespace := "nsB"
		network := testNetwork(networkName, sriovNetworkType)
		network.Namespace = networkNamespace

		pod, cniConfig := testPod(podName, containerID, podIP, netdefv1.NetworkSelectionElement{
			Namespace:        networkNamespace,
			Name:             networkName,
			InterfaceRequest: interfaceName,
		})

		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName,
			testNamespace,
			containerID,
			containerNetNS(containerID),
			interfaceName,
			defaultMTU,
			sriovDeviceID11,
			gomock.Any(),
		)
		mockIPAM.EXPECT().SecondaryNetworkAllocate(gomock.Any(), gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 0), nil)

		_, err := podController.netAttachDefClient.NetworkAttachmentDefinitions(networkNamespace).Create(context.Background(),
			network, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		createPodFn(podController, pod)
		podController.primaryInterfaceStore.AddInterface(primaryInterface)
		podController.cniCache.Store(podKey, cniConfig)
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("no interface name", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, mockIPAM, interfaceConfigurator := testPodControllerStart(ctrl)
		pod, cniConfig := testPod(
			podName,
			containerID,
			podIP,
			netdefv1.NetworkSelectionElement{
				Name:             networkName,
				InterfaceRequest: "",
			},
			netdefv1.NetworkSelectionElement{
				Name:             networkName,
				InterfaceRequest: "",
			},
		)
		network := testNetwork(networkName, sriovNetworkType)

		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName,
			testNamespace,
			containerID,
			containerNetNS(containerID),
			"eth1",
			defaultMTU,
			gomock.Any(),
			gomock.Any(),
		)
		interfaceConfigurator.EXPECT().ConfigureSriovSecondaryInterface(
			podName,
			testNamespace,
			containerID,
			containerNetNS(containerID),
			"eth2",
			defaultMTU,
			gomock.Any(),
			gomock.Any(),
		)

		mockIPAM.EXPECT().SecondaryNetworkAllocate(gomock.Any(), gomock.Any()).Return(testIPAMResult("148.14.24.100/24", 0), nil)
		mockIPAM.EXPECT().SecondaryNetworkAllocate(gomock.Any(), gomock.Any()).Return(testIPAMResult("148.14.24.101/24", 0), nil)

		_, err := podController.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
			network, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		createPodFn(podController, pod)
		podController.primaryInterfaceStore.AddInterface(primaryInterface)
		podController.cniCache.Store(podKey, cniConfig)
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("invalid CNI config", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, _, _ := testPodControllerStart(ctrl)
		pod, cniConfig := testPod(
			podName,
			containerID,
			podIP,
			netdefv1.NetworkSelectionElement{
				Name: "net1",
			},
		)
		network := &netdefv1.NetworkAttachmentDefinition{
			ObjectMeta: metav1.ObjectMeta{
				Name: "net1",
			},
			Spec: netdefv1.NetworkAttachmentDefinitionSpec{
				// The template is not a valid CNI config spec.
				Config: netAttachTemplate,
			},
		}

		_, err := podController.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
			network, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		createPodFn(podController, pod)
		podController.primaryInterfaceStore.AddInterface(primaryInterface)
		podController.cniCache.Store(podKey, cniConfig)
		// We don't expect an error here, no requeuing.
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("invalid networks annotation", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, _, _ := testPodControllerStart(ctrl)
		pod, cniConfig := testPod(podName, containerID, podIP)
		pod.Annotations = map[string]string{
			netdefv1.NetworkAttachmentAnnot: "<invalid>",
		}
		network := testNetwork(networkName, sriovNetworkType)

		_, err := podController.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
			network, metav1.CreateOptions{})
		require.NoError(t, err, "error when creating test NetworkAttachmentDefinition")
		createPodFn(podController, pod)
		podController.primaryInterfaceStore.AddInterface(primaryInterface)
		podController.cniCache.Store(podKey, cniConfig)
		// We don't expect an error here, no requeuing.
		assert.NoError(t, podController.syncPod(podKey))
	})

	t.Run("updating deviceID cache per Pod", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		podController, _, _, _ := testPodController(ctrl)
		tmpPodName := "poda"
		tmpPodNamespace := "testns"
		tmpPodKey := podKeyGet(tmpPodName, tmpPodNamespace)
		_, err := podController.assignSriovVFDeviceID(tmpPodName, tmpPodNamespace, sriovResourceName1, interfaceName)
		require.NoError(t, err, "error while assigning unused VfDevice ID")
		vfDeviceIDInfoCache, exists := podController.vfDeviceIDUsageMap.Load(tmpPodKey)
		assert.True(t, exists)
		vfDeviceIDsInfo := vfDeviceIDInfoCache.([]podSriovVFDeviceIDInfo)
		assert.Contains(t, vfDeviceIDsInfo, podSriovVFDeviceIDInfo{
			resourceName: sriovResourceName1,
			vfDeviceID:   sriovDeviceID11,
			ifName:       interfaceName,
		}, "expected interface assignment not found in cache")
		// The second call would get the assigned SR-IOV device ID directly.
		deviceID, err := podController.assignSriovVFDeviceID(tmpPodName, tmpPodNamespace, sriovResourceName1, interfaceName)
		_, exists = podController.vfDeviceIDUsageMap.Load(tmpPodKey)
		assert.True(t, exists)
		assert.Equal(t, sriovDeviceID11, deviceID, "incorrect device ID")
		require.NoError(t, err, "error while getting assigned VfDevice ID")
		podController.releaseSriovVFDeviceID(tmpPodName, tmpPodNamespace, interfaceName)
		_, exists = podController.vfDeviceIDUsageMap.Load(tmpPodKey)
		assert.True(t, exists)
		podController.deleteVFDeviceIDListPerPod(tmpPodName, tmpPodNamespace)
		_, exists = podController.vfDeviceIDUsageMap.Load(tmpPodKey)
		assert.False(t, exists)
	})
}

func testPodController(ctrl *gomock.Controller) (
	*PodController, *podwatchtesting.MockIPAMAllocator,
	*podwatchtesting.MockInterfaceConfigurator, *ovsconfigtest.MockOVSBridgeClient) {
	client := fake.NewSimpleClientset()
	netdefclient := netdefclientfake.NewSimpleClientset().K8sCniCncfIoV1()
	informerFactory := informers.NewSharedInformerFactory(client, resyncPeriod)
	crdClient := fakecrd.NewSimpleClientset()
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	ipPoolInformer := crdInformerFactory.Crd().V1beta1().IPPools()
	if _, err := ipam.InitializeAntreaIPAMController(crdClient, nil, ipPoolInformer, nil, false); err != nil {
		ctrl.T.Fatalf("Failed to initialize IPPool index: %v", err)
	}
	interfaceConfigurator := podwatchtesting.NewMockInterfaceConfigurator(ctrl)
	mockIPAM := podwatchtesting.NewMockIPAMAllocator(ctrl)
	mockOVSBridgeClient := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
	mockOVSBridgeClient.EXPECT().GetBridgeName().Return("br-old").AnyTimes()

	gatewayIP := "1.1.1.1"
	gateway := &config.GatewayConfig{Name: "", IPv4: net.ParseIP(gatewayIP)}
	nodeConfig := &config.NodeConfig{Name: "", PodIPv4CIDR: nil, GatewayConfig: gateway}

	queue := workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.NewTypedItemExponentialFailureRateLimiter[string](minRetryDelay, maxRetryDelay),
		workqueue.TypedRateLimitingQueueConfig[string]{
			Name: "podcontroller",
		},
	)
	if cleanup, ok := ctrl.T.(interface{ Cleanup(func()) }); ok {
		cleanup.Cleanup(queue.ShutDown)
	}

	// PodController without event handlers.
	return &PodController{
		kubeClient:            client,
		ovsBridgeClient:       mockOVSBridgeClient,
		netAttachDefClient:    netdefclient,
		queue:                 queue,
		podInformer:           informerFactory.Core().V1().Pods().Informer(),
		podLister:             informerFactory.Core().V1().Pods().Lister(),
		ipPoolInformer:        ipPoolInformer,
		ipPoolLister:          ipPoolInformer.Lister(),
		interfaceConfigurator: interfaceConfigurator,
		ipamAllocator:         mockIPAM,
		interfaceStore:        interfacestore.NewInterfaceStore(),
		primaryInterfaceStore: interfacestore.NewInterfaceStore(),
		recorder:              events.NewFakeRecorder(100),
		nodeConfig:            nodeConfig,
	}, mockIPAM, interfaceConfigurator, mockOVSBridgeClient
}

// Create a test PodController and start informerFactory.
func testPodControllerStart(ctrl *gomock.Controller) (
	*PodController, *podwatchtesting.MockIPAMAllocator,
	*podwatchtesting.MockInterfaceConfigurator) {
	podController, mockIPAM, interfaceConfigurator, _ := testPodController(ctrl)
	informerFactory := informers.NewSharedInformerFactory(podController.kubeClient, resyncPeriod)
	podController.podInformer = informerFactory.Core().V1().Pods().Informer()
	stopCh := make(chan struct{})
	informerFactory.Start(stopCh)
	informerFactory.WaitForCacheSync(stopCh)
	return podController, mockIPAM, interfaceConfigurator
}

func createTestInterfaces() ([]ovsconfig.OVSPortData, []*interfacestore.InterfaceConfig) {
	uuid1 := uuid.NewV4().String()
	uuid2 := uuid.NewV4().String()
	uuid3 := uuid.NewV4().String()
	uuid4 := uuid.NewV4().String()

	p1MAC, p1IP := "11:22:33:44:55:66", "192.168.1.10"
	p2MAC, p2IP := "11:22:33:44:55:77", "192.168.1.11"

	p1NetMAC, _ := net.ParseMAC(p1MAC)
	p1NetIP := net.ParseIP(p1IP)
	p2NetMAC, _ := net.ParseMAC(p2MAC)
	p2NetIP := net.ParseIP(p2IP)

	// Create InterfaceConfig objects directly.
	containerConfig1 := interfacestore.NewContainerInterface("p1", uuid1, "Pod1", "nsA", "eth0", "netns1", p1NetMAC, []net.IP{p1NetIP}, 100)
	containerConfig1.OVSPortConfig = &interfacestore.OVSPortConfig{
		OFPort: 11,
	}
	containerConfig2 := interfacestore.NewContainerInterface("p2", uuid2, "Pod2", "nsA", "eth0", "netns2", p2NetMAC, []net.IP{p2NetIP}, 100)
	containerConfig2.OVSPortConfig = &interfacestore.OVSPortConfig{
		OFPort: 12,
	}
	containerConfig3 := interfacestore.NewContainerInterface("p3", uuid3, "Pod3", "nsA", "eth0", "netns3", p2NetMAC, []net.IP{p2NetIP}, 100)
	containerConfig3.OVSPortConfig = &interfacestore.OVSPortConfig{
		OFPort: -1,
	}
	// SR-IOV interface.
	containerConfig4 := interfacestore.NewContainerInterface("p4", uuid4, "Pod4", "nsA", "eth1", "netns4", p2NetMAC, []net.IP{p2NetIP}, 0)

	ovsPort1 := ovsconfig.OVSPortData{
		UUID: uuid1, Name: "p1", OFPort: 11,
		ExternalIDs: cniserver.BuildOVSPortExternalIDs(
			containerConfig1)}

	ovsPort2 := ovsconfig.OVSPortData{
		UUID: uuid2, Name: "p2", OFPort: 12,
		ExternalIDs: cniserver.BuildOVSPortExternalIDs(
			containerConfig2)}

	ovsPort3 := ovsconfig.OVSPortData{
		UUID: uuid3, Name: "p3", OFPort: -1,
		ExternalIDs: cniserver.BuildOVSPortExternalIDs(
			containerConfig3)}

	ovsPort4 := ovsconfig.OVSPortData{
		UUID:   uuid4,
		Name:   "unknownIface",
		OFPort: 20,
		ExternalIDs: map[string]string{
			"unknownKey": "unknownValue"}}

	return []ovsconfig.OVSPortData{ovsPort1, ovsPort2, ovsPort3, ovsPort4}, []*interfacestore.InterfaceConfig{containerConfig1, containerConfig2, containerConfig3, containerConfig4}
}

func TestLoadOVSContainerInterfaces(t *testing.T) {
	ctrl := gomock.NewController(t)
	_, _, _, mockOVSBridgeClient := testPodController(ctrl)
	ovsPorts, interfaces := createTestInterfaces()
	mockOVSBridgeClient.EXPECT().GetPortList().Return(ovsPorts, nil)

	loadedInterfaces, err := loadOVSContainerInterfaces(mockOVSBridgeClient)
	require.NoError(t, err)
	require.Len(t, loadedInterfaces, 3, "only valid container interfaces should be loaded")
	for i, intf := range loadedInterfaces {
		assert.Equal(t, interfaces[i].ContainerID, intf.ContainerID)
		assert.Equal(t, ovsPorts[i].UUID, intf.PortUUID)
		assert.Equal(t, ovsPorts[i].OFPort, intf.OFPort)
	}
}

func TestInitializeOVSBridgeLoadsInterfaces(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, _, mockOVSBridgeClient := testPodController(ctrl)
	ovsPorts, _ := createTestInterfaces()
	mockOVSBridgeClient.EXPECT().GetPortList().Return(ovsPorts[:2], nil)

	pc.interfaceConfigurator.(*podwatchtesting.MockInterfaceConfigurator).
		EXPECT().
		SetOVSBridgeClient(mockOVSBridgeClient)
	require.NoError(t, pc.InitializeOVSBridge(mockOVSBridgeClient))

	assert.Equal(t, 2, pc.interfaceStore.Len())
	assert.Equal(t, mockOVSBridgeClient, pc.ovsBridgeClient)
}

func TestInitializeOVSBridgeWithoutStartupBridge(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, _, _ := testPodController(ctrl)
	pc.ovsBridgeClient = nil

	require.NoError(t, pc.InitializeOVSBridge(nil))

	assert.Nil(t, pc.ovsBridgeClient)
	assert.Zero(t, pc.interfaceStore.Len())
}

func TestInitializeOVSBridgeCanRetryLoadFailure(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, interfaceConfigurator, ovsBridgeClient := testPodController(ctrl)
	pc.ovsBridgeClient = nil
	ovsPorts, _ := createTestInterfaces()
	loadErr := errors.New("failed to load OVS ports")
	gomock.InOrder(
		ovsBridgeClient.EXPECT().GetPortList().Return(nil, loadErr),
		ovsBridgeClient.EXPECT().GetPortList().Return(ovsPorts[:1], nil),
		interfaceConfigurator.EXPECT().SetOVSBridgeClient(ovsBridgeClient),
	)

	require.ErrorIs(t, pc.InitializeOVSBridge(ovsBridgeClient), loadErr)
	assert.Nil(t, pc.ovsBridgeClient)
	assert.Zero(t, pc.interfaceStore.Len())

	require.NoError(t, pc.InitializeOVSBridge(ovsBridgeClient))
	assert.Equal(t, ovsBridgeClient, pc.ovsBridgeClient)
	assert.Equal(t, 1, pc.interfaceStore.Len())
}

func TestSetOVSBridgeClientDoesNotModifyInterfaceStore(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, interfaceConfigurator, _ := testPodController(ctrl)
	_, interfaces := createTestInterfaces()
	pc.interfaceStore.AddInterface(interfaces[0])
	pc.interfaceStore.AddInterface(interfaces[3])
	newOVSBridgeClient := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
	interfaceConfigurator.EXPECT().SetOVSBridgeClient(newOVSBridgeClient)

	pc.SetOVSBridgeClient(newOVSBridgeClient)

	assert.Equal(t, newOVSBridgeClient, pc.ovsBridgeClient)
	assert.Equal(t, 2, pc.interfaceStore.Len(),
		"runtime bridge client updates must not restore or reconcile the InterfaceStore")
}

func TestDrainOVSBridge(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator, oldOVSBridgeClient := testPodController(ctrl)
	_, interfaces := createTestInterfaces()
	ovsInterface := interfaces[0]
	pc.interfaceStore.AddInterface(ovsInterface)
	pc.ovsBridgeClient = oldOVSBridgeClient

	drained := pc.DrainOVSBridge()
	assert.False(t, drained)
	assert.Equal(t, oldOVSBridgeClient, pc.ovsBridgeClient)
	assert.True(t, pc.ovsBridgeDraining)

	deleteInterface := deleteInterfaceFromStore(pc.interfaceStore)
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(ovsInterface).DoAndReturn(deleteInterface)
	mockIPAM.EXPECT().SecondaryNetworkRelease(podOwnerForInterface(ovsInterface)).Return(nil)
	require.NoError(t, pc.removeInterfaces([]*interfacestore.InterfaceConfig{ovsInterface}))

	interfaceConfigurator.EXPECT().SetOVSBridgeClient(nil)
	drained = pc.DrainOVSBridge()
	assert.True(t, drained)
	assert.Nil(t, pc.ovsBridgeClient)
	assert.False(t, pc.ovsBridgeDraining)

	// A retried drain with no client installed (e.g. bridge deletion failed and
	// the retry runs again) reports drained without re-setting the draining
	// flag; new VLAN interfaces are rejected by the nil-client check in
	// configureSecondaryInterface.
	drained = pc.DrainOVSBridge()
	assert.True(t, drained)
	assert.False(t, pc.ovsBridgeDraining)
}

func TestSetOVSBridgeClientCancelsDrain(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, _, oldOVSBridgeClient := testPodController(ctrl)
	_, interfaces := createTestInterfaces()
	pc.interfaceStore.AddInterface(interfaces[0])
	pc.ovsBridgeClient = oldOVSBridgeClient
	drained := pc.DrainOVSBridge()
	assert.False(t, drained)

	pc.SetOVSBridgeClient(oldOVSBridgeClient)
	assert.False(t, pc.ovsBridgeDraining)
	assert.Equal(t, oldOVSBridgeClient, pc.ovsBridgeClient)
}

func TestDrainDoesNotWaitForIPAMRelease(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator, oldOVSBridgeClient := testPodController(ctrl)
	_, interfaces := createTestInterfaces()
	ovsInterface := interfaces[0]
	pc.interfaceStore.AddInterface(ovsInterface)
	pc.ovsBridgeClient = oldOVSBridgeClient
	drained := pc.DrainOVSBridge()
	assert.False(t, drained)

	releaseErr := errors.New("IPAM release failed")
	deleteInterface := deleteInterfaceFromStore(pc.interfaceStore)
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(ovsInterface).DoAndReturn(deleteInterface)
	releaseStarted := make(chan struct{})
	allowRelease := make(chan struct{})
	mockIPAM.EXPECT().SecondaryNetworkRelease(podOwnerForInterface(ovsInterface)).DoAndReturn(func(*crdv1beta1.PodOwner) error {
		close(releaseStarted)
		<-allowRelease
		return releaseErr
	})
	removeDone := make(chan error, 1)
	go func() {
		removeDone <- pc.removeInterfaces([]*interfacestore.InterfaceConfig{ovsInterface})
	}()
	select {
	case <-releaseStarted:
	case <-time.After(time.Second):
		t.Fatal("IPAM release did not start")
	}

	interfaceConfigurator.EXPECT().SetOVSBridgeClient(nil)
	bridgeDrainDone := make(chan bool, 1)
	go func() {
		bridgeDrainDone <- pc.DrainOVSBridge()
	}()
	select {
	case drained := <-bridgeDrainDone:
		assert.True(t, drained)
	case <-time.After(time.Second):
		close(allowRelease)
		<-removeDone
		t.Fatal("IPAM release blocked bridge drain")
	}
	assert.False(t, pc.ovsBridgeDraining)
	close(allowRelease)
	require.NoError(t, <-removeDone)
}

func podOwnerForInterface(interfaceConfig *interfacestore.InterfaceConfig) *crdv1beta1.PodOwner {
	return &crdv1beta1.PodOwner{
		Name:        interfaceConfig.PodName,
		Namespace:   interfaceConfig.PodNamespace,
		ContainerID: interfaceConfig.ContainerID,
		IFName:      interfaceConfig.IFDev,
	}
}

func deleteInterfaceFromStore(store interfacestore.InterfaceStore) func(*interfacestore.InterfaceConfig) error {
	return func(interfaceConfig *interfacestore.InterfaceConfig) error {
		store.DeleteInterface(interfaceConfig)
		return nil
	}
}

func TestRemoveInterfaces(t *testing.T) {
	releaseErr := errors.New("IPAM release failed")
	deleteErr := errors.New("interface deletion failed")
	tests := []struct {
		name           string
		vlanDeleteErr  error
		vlanReleaseErr error
	}{
		{
			name: "delete VLAN and SR-IOV interfaces",
		},
		{
			name:           "ignore release failure and continue releasing IPs",
			vlanReleaseErr: releaseErr,
		},
		{
			name:          "return deletion error, keep store entry and skip release",
			vlanDeleteErr: deleteErr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, mockIPAM, interfaceConfigurator, _ := testPodController(ctrl)
			_, containerConfigs := createTestInterfaces()
			vlanInterface := containerConfigs[1]
			sriovInterface := containerConfigs[3]
			interfaces := []*interfacestore.InterfaceConfig{vlanInterface, sriovInterface}

			pc.interfaceStore.AddInterface(vlanInterface)
			pc.interfaceStore.AddInterface(sriovInterface)
			deleteInterface := deleteInterfaceFromStore(pc.interfaceStore)
			if tt.vlanDeleteErr != nil {
				interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(vlanInterface).Return(tt.vlanDeleteErr)
			} else {
				interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(vlanInterface).DoAndReturn(deleteInterface)
				mockIPAM.EXPECT().SecondaryNetworkRelease(podOwnerForInterface(vlanInterface)).Return(tt.vlanReleaseErr)
			}
			interfaceConfigurator.EXPECT().DeleteSriovSecondaryInterface(sriovInterface).DoAndReturn(deleteInterface)
			mockIPAM.EXPECT().SecondaryNetworkRelease(podOwnerForInterface(sriovInterface)).Return(nil)

			err := pc.removeInterfaces(interfaces)
			if tt.vlanDeleteErr != nil {
				require.ErrorIs(t, err, deleteErr)
				_, found := pc.interfaceStore.GetContainerInterface(vlanInterface.ContainerID)
				assert.True(t, found, "VLAN interface should be kept in interfaceStore when deletion fails")
			} else {
				require.NoError(t, err)
				_, found := pc.interfaceStore.GetContainerInterface(vlanInterface.ContainerID)
				assert.False(t, found, "VLAN interface should be removed from interfaceStore")
			}
			_, found := pc.interfaceStore.GetContainerInterface(sriovInterface.ContainerID)
			assert.False(t, found, "SR-IOV interface should be removed from interfaceStore")
		})
	}
}

func TestReconcileSecondaryInterfaces(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, mockIPAM, interfaceConfigurator, _ := testPodController(ctrl)
	_, containerConfigs := createTestInterfaces()

	// Add the interfaces to primary store.
	pc.primaryInterfaceStore.AddInterface(containerConfigs[0])
	pc.primaryInterfaceStore.AddInterface(containerConfigs[2])

	// Add interfaces to controller secondaryInterfaceStore.
	pc.interfaceStore.AddInterface(containerConfigs[0])
	// Interface (container ID) is not added to the primary interface store.
	pc.interfaceStore.AddInterface(containerConfigs[1])
	// Case when OFPort == -1.
	pc.interfaceStore.AddInterface(containerConfigs[2])
	// SR-IOV interface without a primary interface.
	pc.interfaceStore.AddInterface(containerConfigs[3])

	deleteInterface := deleteInterfaceFromStore(pc.interfaceStore)
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(containerConfigs[1]).DoAndReturn(deleteInterface).Times(1)
	interfaceConfigurator.EXPECT().DeleteVLANSecondaryInterface(containerConfigs[2]).DoAndReturn(deleteInterface).Times(1)
	interfaceConfigurator.EXPECT().DeleteSriovSecondaryInterface(containerConfigs[3]).DoAndReturn(deleteInterface).Times(1)
	mockIPAM.EXPECT().SecondaryNetworkRelease(gomock.Any()).Return(nil).Times(3)

	pc.initializeCNICache()
	pc.reconcileSecondaryInterfaces()

	// Check CNI Cache.
	podCount := 0
	pc.cniCache.Range(func(key, value interface{}) bool {
		podCount++
		return true
	})
	assert.Equal(t, 2, podCount, "CNI cache should contain two Pods")

	checkPodCNIInfo := func(t *testing.T, config *interfacestore.InterfaceConfig) {
		t.Helper()
		key := fmt.Sprintf("%s/%s", config.PodNamespace, config.PodName)
		value, foundPod := pc.cniCache.Load(key)
		require.True(t, foundPod, "CNI cache should contain "+key)
		podCNIInfo, ok := value.(*podCNIInfo)
		require.True(t, ok, "CNI cache entry should contain podCNIInfo")
		assert.Equal(t, config.ContainerID, podCNIInfo.containerID)
		assert.Equal(t, config.NetNS, podCNIInfo.netNS)
	}
	checkPodCNIInfo(t, containerConfigs[0])
	checkPodCNIInfo(t, containerConfigs[2])

	// Pod2 is not added to the primary store.
	_, found := pc.cniCache.Load("nsA/Pod2")
	assert.False(t, found, "Pod should not be added to CNI cache")
}

func TestInitializeSRIOVSecondaryInterfaceStore(t *testing.T) {
	pod1, _ := testPod("Pod1", containerID, podIP, netdefv1.NetworkSelectionElement{
		Name:             networkName,
		InterfaceRequest: interfaceName,
	})
	pod1.Annotations[netdefv1.NetworkStatusAnnot] = `[{
    "name": "antrea",
    "interface": "eth0",
    "ips": [
        "192.0.1.18"
    ],
    "mac": "02:79:48:39:4d:12",
    "default": true,
    "dns": {},
    "gateway": [
        "192.0.1.1"
    ]
    },{
    "name": "net",
    "ips": [
        "148.14.24.100"
    ],
    "dns": {},
    "device-info": {
        "type": "pci",
        "pci": {
            "pci-address": "sriov-device-id-11"
        }
    }
}]`
	// A Pod without NetworkStatus annotations should not be added to the store.
	pod2, _ := testPod("Pod2", containerID, podIP, netdefv1.NetworkSelectionElement{
		Name:             networkName,
		InterfaceRequest: interfaceName,
	})
	// A Pod without a corresponding NetworkAttachmentDefinition should not be added to the store.
	pod3, _ := testPod("Pod3", containerID, podIP)

	client := fake.NewSimpleClientset(pod1, pod2, pod3)
	netdefclient := netdefclientfake.NewSimpleClientset().K8sCniCncfIoV1()
	informerFactory := informers.NewSharedInformerFactory(client, resyncPeriod)

	pc := &PodController{
		kubeClient:            client,
		netAttachDefClient:    netdefclient,
		podInformer:           informerFactory.Core().V1().Pods().Informer(),
		podLister:             informerFactory.Core().V1().Pods().Lister(),
		interfaceStore:        interfacestore.NewInterfaceStore(),
		primaryInterfaceStore: interfacestore.NewInterfaceStore(),
	}

	stopCh := make(chan struct{})
	defer close(stopCh)
	informerFactory.Start(stopCh)
	informerFactory.WaitForCacheSync(stopCh)

	primaryStore := pc.primaryInterfaceStore
	_, containerConfigs := createTestInterfaces()
	primaryStore.AddInterface(containerConfigs[0])
	primaryStore.AddInterface(containerConfigs[1])
	primaryStore.AddInterface(containerConfigs[2])

	network1 := testNetworkExt(networkName, "", "", sriovNetworkType, sriovResourceName1, "", 1500, 0, true)
	_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(context.Background(),
		network1, metav1.CreateOptions{})
	assert.NoError(t, err, "error when creating test NetworkAttachmentDefinition")

	err = pc.initializeSRIOVSecondaryInterfaceStore()
	require.NoError(t, err, "failed to initialize SR-IOV interface store")
	require.Equal(t, 1, pc.interfaceStore.Len())
	_, ok := pc.vfDeviceIDUsageMap.Load(podKeyGet(pod1.Name, pod1.Namespace))
	require.Equal(t, true, ok)
}

func TestPodControllerRunCleansUpStaleIPsBeforeWorkers(t *testing.T) {
	pod1, cniInfo1 := testPod(podName, containerID, podIP, netdefv1.NetworkSelectionElement{
		Name: networkName, InterfaceRequest: interfaceName,
	})
	pod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-stale", Namespace: testNamespace},
		Spec:       corev1.PodSpec{NodeName: testNode},
	}
	stalePod2Owner := &crdv1beta1.PodOwner{
		Name: pod2.Name, Namespace: pod2.Namespace, ContainerID: "stale-container-id", IFName: interfaceName,
	}
	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "pool-1"},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{{
			IPAddress: "10.2.2.10", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: stalePod2Owner},
		}}},
	}

	ctrl := gomock.NewController(t)
	client := fake.NewSimpleClientset(pod1, pod2)
	crdClient := fakecrd.NewSimpleClientset(pool)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	ipPoolInformer := crdInformerFactory.Crd().V1beta1().IPPools()
	_, err := ipam.InitializeAntreaIPAMController(crdClient, nil, ipPoolInformer, nil, false)
	require.NoError(t, err)
	netdefclient := netdefclientfake.NewSimpleClientset().K8sCniCncfIoV1()
	_, err = netdefclient.NetworkAttachmentDefinitions(testNamespace).Create(
		t.Context(), testNetwork(networkName, vlanNetworkType), metav1.CreateOptions{})
	require.NoError(t, err)

	informerFactory := informers.NewSharedInformerFactory(client, resyncPeriod)
	mockOVSBridgeClient := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
	interfaceConfigurator := podwatchtesting.NewMockInterfaceConfigurator(ctrl)
	mockIPAM := podwatchtesting.NewMockIPAMAllocator(ctrl)
	pc, err := NewPodController(
		client, netdefclient, informerFactory.Core().V1().Pods().Informer(), nil,
		interfacestore.NewInterfaceStore(),
		&config.NodeConfig{Name: testNode, GatewayConfig: &config.GatewayConfig{IPv4: net.ParseIP(gatewayIP)}},
		ipPoolInformer,
	)
	require.NoError(t, err)
	pc.interfaceConfigurator = interfaceConfigurator
	pc.ipamAllocator = mockIPAM
	mockOVSBridgeClient.EXPECT().GetPortList().Return(nil, nil).Times(1)
	interfaceConfigurator.EXPECT().SetOVSBridgeClient(mockOVSBridgeClient).Times(1)
	require.NoError(t, pc.InitializeOVSBridge(mockOVSBridgeClient))

	// Simulate CNI ADD arriving before PodController.Run starts workers (e.g., right after Node reboot).
	pc.processCNIUpdate(types.PodUpdate{
		IsAdd: true, PodName: pod1.Name, PodNamespace: pod1.Namespace,
		ContainerID: cniInfo1.containerID, NetNS: cniInfo1.netNS,
	})

	var staleReleased, configured, allocatedAfterRelease atomic.Bool
	pod1Owner := &crdv1beta1.PodOwner{
		Name: pod1.Name, Namespace: pod1.Namespace, ContainerID: cniInfo1.containerID, IFName: interfaceName,
	}
	ipamResult := testIPAMResult("10.2.2.10/24", 0)
	mockIPAM.EXPECT().SecondaryNetworkRelease(stalePod2Owner).DoAndReturn(func(*crdv1beta1.PodOwner) error {
		staleReleased.Store(true)
		return nil
	}).Times(1)
	mockIPAM.EXPECT().SecondaryNetworkAllocate(pod1Owner, gomock.Any()).DoAndReturn(
		func(*crdv1beta1.PodOwner, *cnitypes.NetworkConfig) (*ipam.IPAMResult, error) {
			allocatedAfterRelease.Store(staleReleased.Load())
			return ipamResult, nil
		}).Times(1)
	interfaceConfigurator.EXPECT().ConfigureVLANSecondaryInterface(
		pod1.Name, pod1.Namespace, cniInfo1.containerID, cniInfo1.netNS,
		interfaceName, defaultMTU, ipamResult, nil,
	).Do(func(string, string, string, string, string, int, *ipam.IPAMResult, net.HardwareAddr) {
		pc.interfaceStore.AddInterface(interfacestore.NewContainerInterface(
			interfaceName, cniInfo1.containerID, pod1.Name, pod1.Namespace, interfaceName, cniInfo1.netNS, nil, nil, 0))
		configured.Store(true)
	}).Times(1)

	stopCh := make(chan struct{})
	informerFactory.Start(stopCh)
	informerFactory.WaitForCacheSync(stopCh)

	done := make(chan struct{})
	go func() {
		defer close(done)
		pc.Run(stopCh)
	}()
	t.Cleanup(func() {
		close(stopCh)
		<-done
	})

	// Start the IPPool informer after Run begins to verify Run waits for its cache sync.
	time.Sleep(20 * time.Millisecond)
	crdInformerFactory.Start(stopCh)

	require.Eventually(t, configured.Load, 5*time.Second, 10*time.Millisecond)
	assert.True(t, staleReleased.Load(), "stale IP should be released at startup")
	assert.True(t, allocatedAfterRelease.Load(), "stale IP cleanup must complete before workers allocate new IPs")
}

func TestCleanUpStaleIPAddressesOnStartup(t *testing.T) {
	localPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: podName, Namespace: testNamespace, UID: "local-pod-uid"},
		Spec:       corev1.PodSpec{NodeName: testNode},
	}
	owner := &crdv1beta1.PodOwner{
		Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: interfaceName,
	}
	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "pool-1"},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{{
			IPAddress: "10.2.2.10", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: owner},
		}}},
	}
	staleKey := staleAllocationKey{
		poolName: pool.Name, ip: "10.2.2.10", containerID: containerID, ifName: interfaceName,
	}
	for _, tt := range []struct {
		name            string
		replacementNode string
		podDeleted      bool
		podGetFails     bool
		hasPrimary      bool
		expectRelease   bool
		releaseErr      error
		expectRetained  bool
	}{
		{name: "old local sandbox", expectRelease: true},
		{name: "release error retained for next pass", expectRelease: true, releaseErr: errors.New("transient error"), expectRetained: true},
		{name: "same-node replacement", replacementNode: testNode, expectRelease: true},
		{name: "remote replacement", replacementNode: "other-node"},
		{name: "deletion confirmed by API server", podDeleted: true, expectRelease: true},
		{name: "API error retained for next pass", podGetFails: true, expectRetained: true},
		{name: "active sandbox with unrestored secondary interface", hasPrimary: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, mockIPAM, _, _ := testPodController(ctrl)
			pc.nodeConfig.Name = testNode
			livePod := localPod.DeepCopy()
			if tt.replacementNode != "" {
				livePod.UID = "replacement-pod-uid"
				livePod.Spec.NodeName = tt.replacementNode
			}
			client := fake.NewSimpleClientset()
			if !tt.podDeleted {
				require.NoError(t, client.Tracker().Add(livePod))
			}
			if tt.podGetFails {
				client.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("transient API error")
				})
			}
			pc.kubeClient = client
			require.NoError(t, pc.podInformer.GetIndexer().Add(localPod))
			require.NoError(t, pc.ipPoolInformer.Informer().GetIndexer().Add(pool))
			if tt.hasPrimary {
				pc.primaryInterfaceStore.AddInterface(interfacestore.NewContainerInterface(
					"host-primary", containerID, podName, testNamespace, "eth0", containerNetNS(containerID), nil, nil, 0))
			}
			if tt.expectRelease {
				mockIPAM.EXPECT().SecondaryNetworkRelease(owner).Return(tt.releaseErr)
			}

			pc.cleanUpStaleIPAddressesOnStartup()

			if tt.expectRetained {
				assert.Contains(t, pc.staleIPAllocations, staleKey)
			} else {
				assert.NotContains(t, pc.staleIPAllocations, staleKey)
			}
			if tt.releaseErr != nil {
				// Retained candidate must be retried on the very next periodic pass.
				mockIPAM.EXPECT().SecondaryNetworkRelease(owner).Return(nil)
				pc.cleanUpStaleIPAddresses()
			}
			if tt.replacementNode == "other-node" {
				// A stale local Pod must also be preserved across periodic scans.
				pc.cleanUpStaleIPAddresses()
				pc.cleanUpStaleIPAddresses()
			}
		})
	}
}

func TestPreserveActiveVLANAllocationWithoutBridge(t *testing.T) {
	ctrl := gomock.NewController(t)
	pc, _, _, _ := testPodController(ctrl)
	pc.nodeConfig.Name = testNode
	pc.ovsBridgeClient = nil

	pod, _ := testPod(podName, containerID, podIP, netdefv1.NetworkSelectionElement{
		Name: networkName, InterfaceRequest: interfaceName,
	})
	pod.Spec.NodeName = testNode

	owner := &crdv1beta1.PodOwner{
		Name: podName, Namespace: testNamespace, ContainerID: containerID, IFName: interfaceName,
	}
	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "pool-1"},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{{
			IPAddress: "10.2.2.10", Phase: crdv1beta1.IPAddressPhaseAllocated, Owner: crdv1beta1.IPAddressOwner{Pod: owner},
		}}},
	}

	require.NoError(t, pc.podInformer.GetIndexer().Add(pod))
	require.NoError(t, pc.ipPoolInformer.Informer().GetIndexer().Add(pool))
	_, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(testNamespace).Create(
		t.Context(), testNetwork(networkName, vlanNetworkType), metav1.CreateOptions{})
	require.NoError(t, err)
	pc.primaryInterfaceStore.AddInterface(interfacestore.NewContainerInterface(
		"host-primary", containerID, podName, testNamespace, "eth0", containerNetNS(containerID), nil, nil, 0))
	pc.initializeCNICache()

	// Bridge initialization failed and is retrying: ovsBridgeClient is nil and interfaceStore is empty.
	// Neither startup cleanup nor worker sync may allocate or release the active sandbox's IP.
	pc.cleanUpStaleIPAddressesOnStartup()
	err = pc.syncPod(podKeyGet(podName, testNamespace))
	require.ErrorContains(t, err, "OVS bridge not available")
}

func TestCleanUpStaleIPAddressesForPod(t *testing.T) {
	podOwner := func(name, cid, ifName string) *crdv1beta1.PodOwner {
		return &crdv1beta1.PodOwner{Name: name, Namespace: testNamespace, ContainerID: cid, IFName: ifName}
	}
	localPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: podName, Namespace: testNamespace, UID: "local-pod-uid"},
		Spec:       corev1.PodSpec{NodeName: testNode},
	}
	staleOwner := podOwner(podName, "old-cid", interfaceName)
	activePrimaryOwner := podOwner(podName, "active-other-cid", interfaceName)
	pool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "pool-1"},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{
			{IPAddress: "10.2.2.10", Owner: crdv1beta1.IPAddressOwner{Pod: staleOwner}},
			{IPAddress: "10.2.2.11", Owner: crdv1beta1.IPAddressOwner{Pod: podOwner(podName, containerID, interfaceName)}},
			{IPAddress: "10.2.2.12", Owner: crdv1beta1.IPAddressOwner{Pod: podOwner("other-pod", "other-cid", interfaceName)}},
			{IPAddress: "10.2.2.13", Owner: crdv1beta1.IPAddressOwner{Pod: podOwner(podName, "old-cid", "")}},
			{IPAddress: "10.2.2.14", Owner: crdv1beta1.IPAddressOwner{Pod: activePrimaryOwner}},
		}},
	}
	unrelatedPool := &crdv1beta1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "pool-unrelated"},
		Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{
			{IPAddress: "10.3.3.10", Owner: crdv1beta1.IPAddressOwner{Pod: podOwner("other-pod", "other-cid", interfaceName)}},
		}},
	}

	t.Run("no stale allocations skips API call", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		pc, _, _, _ := testPodController(ctrl)
		pc.nodeConfig.Name = testNode
		require.NoError(t, pc.ipPoolInformer.Informer().GetIndexer().Add(unrelatedPool))

		proceed, err := pc.cleanUpStaleIPAddressesForPod(localPod, containerID)
		require.NoError(t, err)
		assert.True(t, proceed)
		assert.Empty(t, pc.kubeClient.(*fake.Clientset).Actions())
	})

	for _, tt := range []struct {
		name       string
		releaseErr error
	}{
		{name: "releases stale secondary IP via Pod index"},
		{name: "continues when release fails after verifying Pod", releaseErr: errors.New("api error")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, mockIPAM, _, _ := testPodController(ctrl)
			pc.nodeConfig.Name = testNode
			pc.kubeClient = fake.NewSimpleClientset(localPod)
			// Nil out ipPoolLister to prove per-Pod cleanup relies solely on the Pod index.
			pc.ipPoolLister = nil
			pc.primaryInterfaceStore.AddInterface(interfacestore.NewContainerInterface(
				"host-primary", activePrimaryOwner.ContainerID, podName, testNamespace, "eth0", containerNetNS(activePrimaryOwner.ContainerID), nil, nil, 0))
			require.NoError(t, pc.ipPoolInformer.Informer().GetIndexer().Add(pool))
			require.NoError(t, pc.ipPoolInformer.Informer().GetIndexer().Add(unrelatedPool))

			mockIPAM.EXPECT().SecondaryNetworkRelease(staleOwner).Return(tt.releaseErr).Times(1)

			proceed, err := pc.cleanUpStaleIPAddressesForPod(localPod, containerID)
			require.NoError(t, err)
			assert.True(t, proceed)
		})
	}

	for _, tt := range []struct {
		name            string
		podDeleted      bool
		replacementNode string
	}{
		{name: "remote replacement Pod is protected", replacementNode: "other-node"},
		{name: "same-node replacement with new UID skips stale Pod", replacementNode: testNode},
		{name: "deleted Pod is skipped", podDeleted: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pc, _, _, _ := testPodController(ctrl)
			pc.nodeConfig.Name = testNode
			oldPod, oldCNIInfo := testPod("sts-0", "old-local-cid", podIP, netdefv1.NetworkSelectionElement{
				Name: networkName, InterfaceRequest: interfaceName,
			})
			oldPod.UID = "old-uid"
			client := fake.NewSimpleClientset()
			if !tt.podDeleted {
				livePod := oldPod.DeepCopy()
				livePod.UID = "new-uid"
				livePod.Spec.NodeName = tt.replacementNode
				require.NoError(t, client.Tracker().Add(livePod))
			}
			pc.kubeClient = client
			require.NoError(t, pc.podInformer.GetIndexer().Add(oldPod))
			require.NoError(t, pc.ipPoolInformer.Informer().GetIndexer().Add(&crdv1beta1.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "pool-1"},
				Status: crdv1beta1.IPPoolStatus{IPAddresses: []crdv1beta1.IPAddressState{{
					IPAddress: "10.2.2.20",
					Owner: crdv1beta1.IPAddressOwner{Pod: &crdv1beta1.PodOwner{
						Name: oldPod.Name, Namespace: oldPod.Namespace, ContainerID: "replacement-cid", IFName: interfaceName,
					}},
				}}},
			}))
			pc.processCNIUpdate(types.PodUpdate{
				IsAdd: true, PodName: oldPod.Name, PodNamespace: oldPod.Namespace,
				ContainerID: oldCNIInfo.containerID, NetNS: oldCNIInfo.netNS,
			})

			// Neither release nor configuration should occur for the obsolete Pod.
			require.NoError(t, pc.syncPod(podKeyGet(oldPod.Name, oldPod.Namespace)))
		})
	}
}
