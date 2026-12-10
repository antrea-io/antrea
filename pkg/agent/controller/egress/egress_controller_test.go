//go:build !windows

// Copyright 2021 Antrea Authors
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

package egress

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/workqueue"

	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/ipassigner"
	"antrea.io/antrea/v2/pkg/agent/ipassigner/linkmonitor"
	ipassignertest "antrea.io/antrea/v2/pkg/agent/ipassigner/testing"
	"antrea.io/antrea/v2/pkg/agent/memberlist"
	openflowtest "antrea.io/antrea/v2/pkg/agent/openflow/testing"
	routetest "antrea.io/antrea/v2/pkg/agent/route/testing"
	servicecidrtest "antrea.io/antrea/v2/pkg/agent/servicecidr/testing"
	"antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/agent/util"
	cpv1b2 "antrea.io/antrea/v2/pkg/apis/controlplane/v1beta2"
	crdv1b1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	crdv1b2 "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
	"antrea.io/antrea/v2/pkg/client/clientset/versioned"
	fakeversioned "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	"antrea.io/antrea/v2/pkg/util/channel"
	"antrea.io/antrea/v2/pkg/util/ip"
	"antrea.io/antrea/v2/pkg/util/k8s"
)

const (
	fakeLocalEgressIP1  = "1.1.1.1"
	fakeLocalEgressIP2  = "1.1.1.2"
	fakeRemoteEgressIP1 = "1.1.1.3"
	fakeGatewayIP       = "1.1.0.1"
	fakeGatewayIP2      = "1.1.0.2"
	fakeNode            = "node1"
	fakeNode2           = "node2"
	fakeExternalIPPool  = "external-ip-pool"
)

var (
	fakeBandwidth = crdv1b2.Bandwidth{
		Rate:  "500k",
		Burst: "500k",
	}
	newFakeBandwidth = crdv1b2.Bandwidth{
		Rate:  "10M",
		Burst: "20M",
	}
)

type fakeLocalIPDetector struct {
	localIPs sets.Set[string]
}

func (d *fakeLocalIPDetector) IsLocalIP(ip string) bool {
	return d.localIPs.Has(ip)
}

func (d *fakeLocalIPDetector) Run(stopCh <-chan struct{}) {
	<-stopCh
}

func (d *fakeLocalIPDetector) AddEventHandler(handler ipassigner.LocalIPEventHandler) {
}

func (d *fakeLocalIPDetector) HasSynced() bool {
	return true
}

var _ ipassigner.LocalIPDetector = &fakeLocalIPDetector{}

type antreaClientGetter struct {
	clientset versioned.Interface
}

func (g *antreaClientGetter) GetAntreaClient() (versioned.Interface, error) {
	return g.clientset, nil
}

type fakeSingleNodeCluster struct {
	node string
}

func (c *fakeSingleNodeCluster) ShouldSelectIP(ip string, pool string, filters ...func(node string) bool) (bool, error) {
	selectedNode, err := c.SelectNodeForIP(ip, pool, filters...)
	if err != nil {
		return false, err
	}
	return selectedNode == c.node, nil
}

func (c *fakeSingleNodeCluster) SelectNodeForIP(ip, externalIPPool string, filters ...func(string) bool) (string, error) {
	for _, filter := range filters {
		if !filter(c.node) {
			return "", memberlist.ErrNoNodeAvailable
		}
	}
	return c.node, nil
}

func (c *fakeSingleNodeCluster) AliveNodes() sets.Set[string] {
	return sets.New(c.node)
}

func (c *fakeSingleNodeCluster) AddClusterEventHandler(handler memberlist.ClusterNodeEventHandler) {}

func (c *fakeSingleNodeCluster) Ready() bool { return true }

func mockNewIPAssigner(ipAssigner ipassigner.IPAssigner) func() {
	originalNewIPAssigner := newIPAssigner
	newIPAssigner = func(_, _ string, _ linkmonitor.Interface, _ bool) (ipassigner.IPAssigner, error) {
		return ipAssigner, nil
	}
	return func() {
		newIPAssigner = originalNewIPAssigner
	}
}

type fakeController struct {
	*EgressController
	mockController           *gomock.Controller
	mockOFClient             *openflowtest.MockClient
	mockRouteClient          *routetest.MockInterface
	crdClient                *fakeversioned.Clientset
	crdInformerFactory       crdinformers.SharedInformerFactory
	informerFactory          informers.SharedInformerFactory
	mockIPAssigner           *ipassignertest.MockIPAssigner
	mockServiceCIDRInterface *servicecidrtest.MockInterface
	podUpdateChannel         *channel.SubscribableChannel
}

// newFakeCRDClient emulates storage-version status requests for fixtures stored as v1beta2 objects.
func newFakeCRDClient(t *testing.T, objects ...runtime.Object) *fakeversioned.Clientset {
	client := fakeversioned.NewSimpleClientset(objects...)
	client.PrependReactor("*", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetResource().Version != "v1beta1" {
			return false, nil, nil
		}
		var name string
		switch action := action.(type) {
		case k8stesting.GetAction:
			name = action.GetName()
		case k8stesting.UpdateAction:
			if action.GetSubresource() != "status" {
				return false, nil, nil
			}
			name = action.GetObject().(*crdv1b1.Egress).Name
		default:
			return false, nil, nil
		}
		gvr := crdv1b2.SchemeGroupVersion.WithResource("egresses")
		stored, err := client.Tracker().Get(gvr, "", name)
		if err != nil {
			return true, nil, err
		}
		legacy := &crdv1b1.Egress{}
		require.NoError(t, convertEgressVersion(stored, crdv1b2.SchemeGroupVersion.String(), crdv1b1.SchemeGroupVersion.String(), legacy))
		if update, ok := action.(k8stesting.UpdateAction); ok {
			// Like the status subresource, retain stored spec and metadata, including conversion data.
			legacy.Status = update.GetObject().(*crdv1b1.Egress).Status
			updated := &crdv1b2.Egress{}
			require.NoError(t, convertEgressVersion(legacy, crdv1b1.SchemeGroupVersion.String(), crdv1b2.SchemeGroupVersion.String(), updated))
			updated.TypeMeta = stored.(*crdv1b2.Egress).TypeMeta
			if err := client.Tracker().Update(gvr, updated, ""); err != nil {
				return true, nil, err
			}
		}
		return true, legacy, nil
	})
	return client
}

func newFakeController(t *testing.T, initObjects []runtime.Object) *fakeController {
	controller := gomock.NewController(t)

	mockOFClient := openflowtest.NewMockClient(controller)
	mockRouteClient := routetest.NewMockInterface(controller)
	mockIPAssigner := ipassignertest.NewMockIPAssigner(controller)
	defer mockNewIPAssigner(mockIPAssigner)()
	mockCluster := &fakeSingleNodeCluster{fakeNode}

	clientset := &fakeversioned.Clientset{}
	crdClient := newFakeCRDClient(t, initObjects...)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	egressInformer := crdInformerFactory.Crd().V1beta2().Egresses()
	externalIPPoolInformer := crdInformerFactory.Crd().V1beta2().ExternalIPPools()
	k8sClient := fake.NewSimpleClientset()
	informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
	nodeInformer := informerFactory.Core().V1().Nodes()
	localIPDetector := &fakeLocalIPDetector{localIPs: sets.New(fakeLocalEgressIP1, fakeLocalEgressIP2)}

	ifaceStore := interfacestore.NewInterfaceStore()
	addPodInterface(ifaceStore, "ns1", "pod1", 1)
	addPodInterface(ifaceStore, "ns2", "pod2", 2)
	addPodInterface(ifaceStore, "ns3", "pod3", 3)
	addPodInterface(ifaceStore, "ns4", "pod4", 4)

	podUpdateChannel := channel.NewSubscribableChannel("PodUpdate", 100)
	mockServiceCIDRProvider := servicecidrtest.NewMockInterface(controller)
	mockServiceCIDRProvider.EXPECT().AddEventHandler(gomock.Any())
	egressController, _ := NewEgressController(mockOFClient,
		k8sClient,
		&antreaClientGetter{clientset},
		crdClient,
		ifaceStore,
		mockRouteClient,
		fakeNode,
		"eth0",
		mockCluster,
		egressInformer,
		externalIPPoolInformer,
		nodeInformer,
		podUpdateChannel,
		mockServiceCIDRProvider,
		255,
		true,
		true,
		nil,
		true,
	)
	egressController.localIPDetector = localIPDetector
	// The workqueue and the event broadcaster start background goroutines on creation. These tests
	// never call Run, which is what normally stops them, so they must be stopped explicitly:
	// otherwise synctest.Test panics with "deadlock: main bubble goroutine has exited but blocked
	// goroutines remain".
	t.Cleanup(egressController.queue.ShutDown)
	t.Cleanup(egressController.eventBroadcaster.Shutdown)
	return &fakeController{
		EgressController:         egressController,
		mockController:           controller,
		mockOFClient:             mockOFClient,
		mockRouteClient:          mockRouteClient,
		crdClient:                crdClient,
		crdInformerFactory:       crdInformerFactory,
		informerFactory:          informerFactory,
		mockIPAssigner:           mockIPAssigner,
		mockServiceCIDRInterface: mockServiceCIDRProvider,
		podUpdateChannel:         podUpdateChannel,
	}
}

// startInformers must be called from within a synctest bubble. It starts the informers and relies
// on synctest.Wait, rather than the informers' WaitForCacheSync, to deterministically wait for the
// initial ADD events to be delivered to the event handlers: WaitForCacheSync only guarantees that
// the local caches are populated, not that the registered event handlers have run.
func (c *fakeController) startInformers(stopCh <-chan struct{}) {
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.Start(stopCh)
	synctest.Wait()
}

func TestSubnetInfoForIP(t *testing.T) {
	dualStackSubnetInfo := []crdv1b2.SubnetInfo{
		{Gateway: "192.168.1.1", PrefixLength: 24, VLAN: 10},
		{Gateway: "2001:db8::1", PrefixLength: 64, VLAN: 20},
	}
	tests := []struct {
		name        string
		subnetInfo  []crdv1b2.SubnetInfo
		ip          string
		expected    *crdv1b2.SubnetInfo
		expectedErr string
	}{
		{
			name: "no subnet info",
			ip:   "192.168.1.10",
		},
		{
			name:       "single-stack subnet",
			subnetInfo: []crdv1b2.SubnetInfo{{Gateway: "192.168.1.1", PrefixLength: 24, VLAN: 10}},
			ip:         "192.168.1.10",
			expected:   &crdv1b2.SubnetInfo{Gateway: "192.168.1.1", PrefixLength: 24, VLAN: 10},
		},
		{
			name:       "IPv4 gateway",
			subnetInfo: dualStackSubnetInfo,
			ip:         "192.168.1.10",
			expected:   &crdv1b2.SubnetInfo{Gateway: "192.168.1.1", PrefixLength: 24, VLAN: 10},
		},
		{
			name:       "IPv6 gateway",
			subnetInfo: dualStackSubnetInfo,
			ip:         "2001:db8::10",
			expected:   &crdv1b2.SubnetInfo{Gateway: "2001:db8::1", PrefixLength: 64, VLAN: 20},
		},
		{
			name:        "missing gateway family",
			subnetInfo:  dualStackSubnetInfo[:1],
			ip:          "2001:db8::10",
			expectedErr: "no subnet gateway for IP address 2001:db8::10",
		},
		{
			name:        "invalid IP",
			subnetInfo:  dualStackSubnetInfo,
			ip:          "invalid",
			expectedErr: "invalid IP address invalid",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual, err := subnetInfoForIP(tt.subnetInfo, tt.ip)
			if tt.expectedErr != "" {
				assert.EqualError(t, err, tt.expectedErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, actual)
		})
	}
}

func TestSyncEgress(t *testing.T) {
	tests := []struct {
		name                   string
		supportSeparateSubnet  bool
		maxEgressIPsPerNode    int
		existingExternalIPPool *crdv1b2.ExternalIPPool
		existingEgress         *crdv1b2.Egress
		newExternalIPPool      *crdv1b2.ExternalIPPool
		newEgress              *crdv1b2.Egress
		existingEgressGroup    *cpv1b2.EgressGroup
		newEgressGroup         *cpv1b2.EgressGroup
		newLocalIPs            sets.Set[string]
		expectedEgresses       []*crdv1b2.Egress
		expectedCalls          func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner)
		expectedEvents         []string
	}{
		{
			name: "Local IP becomes non local",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			newLocalIPs: sets.New[string](),
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
				mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)
				mockOFClient.EXPECT().UninstallEgressQoS(uint32(1))

				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(0))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(0))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)
			},
		},
		{
			name: "Non local IP becomes local",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			newLocalIPs: sets.New(fakeRemoteEgressIP1),
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, Bandwidth: &fakeBandwidth},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeRemoteEgressIP1}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
				mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
				mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1).Return(false, nil)
			},
		},
		{
			name: "Change from local Egress IP to another local one",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, Bandwidth: &fakeBandwidth},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, Bandwidth: &fakeBandwidth},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP2}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().UninstallEgressQoS(uint32(1))
				mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
				mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP2).Return(false, nil)

				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP2).Return(false, nil)
			},
		},
		{
			name: "Change from local Egress IP to a remote one",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, Bandwidth: &fakeBandwidth},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
				mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)
				mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1).Return(false, nil)
				mockOFClient.EXPECT().UninstallEgressQoS(uint32(1))

				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
				mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1).Return(false, nil)
			},
		},
		{
			name: "Change from remote Egress IP to a local one",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
				mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
				mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1).Return(false, nil)
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)
			},
		},
		{
			name: "Add an Egress having overlapping Pods",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP2}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)

				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP2).Return(false, nil)

				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP2).Return(false, nil)
			},
		},
		{
			name: "Add an Egress sharing the same Egress IP and having overlapping Pods",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil).Times(3)
			},
		},
		{
			name:                "Not exceed maxEgressIPsPerNode",
			maxEgressIPsPerNode: 1,
			// It's on this Node but doesn't occupy the quota as it's not allocated from an ExternalIPPool.
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, ExternalIPPool: fakeExternalIPPool},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, ExternalIPPool: fakeExternalIPPool},
					Status: crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP2}, EgressNode: fakeNode, Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIP is successfully assigned to EgressNode"},
					}},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP2, nil, true).Return(true, nil)
				// forceAdvertise depends on how fast the Egress status update is reflected in the informer cache, which doesn't really matter.
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP2, nil, gomock.Any()).Return(false, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
			},
			expectedEvents: []string{
				"Assigned Egress egressB with IP 1.1.1.2 on Node node1",
			},
		},
		{
			name:                "Exceed maxEgressIPsPerNode",
			maxEgressIPsPerNode: 1,
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
					Status: crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode, Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIP is successfully assigned to EgressNode"},
					}},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: fakeExternalIPPool},
					Status: crdv1b2.EgressStatus{Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAssigned, Status: metav1.ConditionFalse, Reason: "AssignmentError", Message: "Failed to assign the IP to EgressNode: no Node available"},
					}},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, nil, true).Return(true, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
			},
			expectedEvents: []string{
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
			},
		},
		{
			name:                "Remove Egress IP",
			maxEgressIPsPerNode: 1,
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{ExternalIPPool: fakeExternalIPPool},
				Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{ExternalIPPool: fakeExternalIPPool},
					Status:     crdv1b2.EgressStatus{},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, nil, true).Return(true, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))

				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(true, nil)
				mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
				mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
			},
			expectedEvents: []string{
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
				"Unassigned Egress egressA with IP 1.1.1.1 from Node node1",
			},
		},
		{
			name: "Update Egress from non-rate-limited to rate-limited",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil).Times(3)

				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
			},
		},
		{
			name: "Update Egress from rate-limited to non-rate-limited",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil).Times(3)

				mockOFClient.EXPECT().UninstallEgressQoS(uint32(1))
			},
		},
		{
			name: "Update Egress rate-limited config",
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &fakeBandwidth},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &newFakeBandwidth},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, Bandwidth: &newFakeBandwidth},
					Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil).Times(3)
				mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(10000), uint32(20000))
			},
		},
		{
			name:                  "Add SubnetInfo to ExternalIPPool",
			supportSeparateSubnet: true,
			existingExternalIPPool: &crdv1b2.ExternalIPPool{
				ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uid"},
				Spec: crdv1b2.ExternalIPPoolSpec{
					IPRanges: []crdv1b2.IPRange{{Start: fakeLocalEgressIP1, End: fakeRemoteEgressIP1}},
				},
			},
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			newExternalIPPool: &crdv1b2.ExternalIPPool{
				ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uid"},
				Spec: crdv1b2.ExternalIPPoolSpec{
					IPRanges: []crdv1b2.IPRange{{Start: fakeLocalEgressIP1, End: fakeRemoteEgressIP1}},
					Subnets:  []crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}},
				},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
					Status: crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode, Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIP is successfully assigned to EgressNode"},
					}},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, nil, true).Return(true, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))

				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, true).Return(true, nil)
				mockIPAssigner.EXPECT().GetInterfaceID(&crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}).Return(20, true)
				mockRouteClient.EXPECT().AddEgressRoutes(uint32(101), 20, net.ParseIP(fakeGatewayIP), 16)
				mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(1), false)

				// forceAdvertise depends on how fast the Egress status update is reflected in the informer cache, which doesn't really matter.
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, gomock.Any()).Return(false, nil)
			},
			expectedEvents: []string{
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
				// Expect a second Event after adding the SubnetInfo to the EIP.
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
			},
		},
		{
			name:                  "Update SubnetInfo of ExternalIPPool",
			supportSeparateSubnet: true,
			existingExternalIPPool: &crdv1b2.ExternalIPPool{
				ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uid"},
				Spec: crdv1b2.ExternalIPPoolSpec{
					IPRanges: []crdv1b2.IPRange{{Start: fakeLocalEgressIP1, End: fakeRemoteEgressIP1}},
					Subnets:  []crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}},
				},
			},
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			newExternalIPPool: &crdv1b2.ExternalIPPool{
				ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uid"},
				Spec: crdv1b2.ExternalIPPoolSpec{
					IPRanges: []crdv1b2.IPRange{{Start: fakeLocalEgressIP1, End: fakeRemoteEgressIP1}},
					Subnets:  []crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP2, PrefixLength: 16}},
				},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
					Status: crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode, Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIP is successfully assigned to EgressNode"},
					}},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, true).Return(true, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().GetInterfaceID(&crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}).Return(20, true)
				mockRouteClient.EXPECT().AddEgressRoutes(uint32(101), 20, net.ParseIP(fakeGatewayIP), 16)
				mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(1), false)

				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP2, PrefixLength: 16}, true).Return(true, nil)
				mockRouteClient.EXPECT().DeleteEgressRule(uint32(101), uint32(1), false)
				mockRouteClient.EXPECT().DeleteEgressRoutes(uint32(101))
				mockIPAssigner.EXPECT().GetInterfaceID(&crdv1b2.SubnetInfo{Gateway: fakeGatewayIP2, PrefixLength: 16}).Return(30, true)
				mockRouteClient.EXPECT().AddEgressRoutes(uint32(101), 30, net.ParseIP(fakeGatewayIP2), 16)
				mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(1), false)

				// forceAdvertise depends on how fast the Egress status update is reflected in the informer cache, which doesn't really matter.
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP2, PrefixLength: 16}, gomock.Any()).Return(false, nil)
			},
			expectedEvents: []string{
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
				// Expect a second Event after updating the SubnetInfo of the EIP.
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
			},
		},
		{
			name:                  "Add Egress having same SubnetInfo",
			supportSeparateSubnet: true,
			existingExternalIPPool: &crdv1b2.ExternalIPPool{
				ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uid"},
				Spec: crdv1b2.ExternalIPPoolSpec{
					IPRanges: []crdv1b2.IPRange{{Start: fakeLocalEgressIP1, End: fakeRemoteEgressIP1}},
					Subnets:  []crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}},
				},
			},
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, ExternalIPPool: fakeExternalIPPool},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			newEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
					Status: crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode, Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIP is successfully assigned to EgressNode"},
					}},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, ExternalIPPool: fakeExternalIPPool},
					Status: crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP2}, EgressNode: fakeNode, Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIP is successfully assigned to EgressNode"},
					}},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, true).Return(true, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().GetInterfaceID(&crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}).Return(20, true)
				mockRouteClient.EXPECT().AddEgressRoutes(uint32(101), 20, net.ParseIP(fakeGatewayIP), 16)
				mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(1), false)

				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP2, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, true).Return(true, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP2)}, uint32(2))
				mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(2), false)

				// forceAdvertise depends on how fast the Egress status update is reflected in the informer cache, which doesn't really matter.
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP2, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, gomock.Any()).Return(false, nil)
			},
			expectedEvents: []string{
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
				"Assigned Egress egressB with IP 1.1.1.2 on Node node1",
			},
		},
		{
			name:                  "Remove Egress IP with SubnetInfo ",
			supportSeparateSubnet: true,
			existingEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			},
			existingExternalIPPool: &crdv1b2.ExternalIPPool{
				ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uid"},
				Spec: crdv1b2.ExternalIPPoolSpec{
					IPRanges: []crdv1b2.IPRange{{Start: fakeLocalEgressIP1, End: fakeRemoteEgressIP1}},
					Subnets:  []crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}},
				},
			},
			newEgress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec:       crdv1b2.EgressSpec{ExternalIPPool: fakeExternalIPPool},
			},
			existingEgressGroup: &cpv1b2.EgressGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				GroupMembers: []cpv1b2.GroupMember{
					{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				},
			},
			expectedEgresses: []*crdv1b2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec:       crdv1b2.EgressSpec{ExternalIPPool: fakeExternalIPPool},
				},
			},
			expectedCalls: func(mockOFClient *openflowtest.MockClient, mockRouteClient *routetest.MockInterface, mockIPAssigner *ipassignertest.MockIPAssigner) {
				mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, true).Return(true, nil)
				mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
				mockIPAssigner.EXPECT().GetInterfaceID(&crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}).Return(20, true)
				mockRouteClient.EXPECT().AddEgressRoutes(uint32(101), 20, net.ParseIP(fakeGatewayIP), 16)
				mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(1), false)

				mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(true, nil)
				mockRouteClient.EXPECT().DeleteEgressRule(uint32(101), uint32(1), false)
				mockRouteClient.EXPECT().DeleteEgressRoutes(uint32(101))
				mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
				mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
				mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
			},
			expectedEvents: []string{
				"Assigned Egress egressA with IP 1.1.1.1 on Node node1",
				"Unassigned Egress egressA with IP 1.1.1.1 from Node node1",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				initObjects := []runtime.Object{tt.existingEgress}
				if tt.existingExternalIPPool != nil {
					initObjects = append(initObjects, tt.existingExternalIPPool)
				}
				c := newFakeController(t, initObjects)
				c.supportSeparateSubnet = tt.supportSeparateSubnet
				c.trafficShapingEnabled = true
				if tt.maxEgressIPsPerNode > 0 {
					c.egressIPScheduler.maxEgressIPsPerNode = tt.maxEgressIPsPerNode
				}
				events := make([]*eventsv1.Event, 0)
				var eventsMutex sync.Mutex
				c.eventBroadcaster.StartEventWatcher(func(e runtime.Object) {
					eventsMutex.Lock()
					defer eventsMutex.Unlock()
					events = append(events, e.(*eventsv1.Event))
				})
				getEventMessages := func() []string {
					eventsMutex.Lock()
					defer eventsMutex.Unlock()
					messages := make([]string, len(events))
					for idx := range events {
						messages[idx] = events[idx].Note
					}
					return messages
				}

				stopCh := make(chan struct{})
				defer close(stopCh)
				c.startInformers(stopCh)
				c.addEgressGroup(tt.existingEgressGroup)

				tt.expectedCalls(c.mockOFClient, c.mockRouteClient, c.mockIPAssigner)
				c.egressIPScheduler.schedule()
				err := c.syncEgress(tt.existingEgress.Name)
				assert.NoError(t, err)

				if tt.newEgress.Name == tt.existingEgress.Name {
					c.crdClient.CrdV1beta2().Egresses().Update(context.TODO(), tt.newEgress, metav1.UpdateOptions{})
				} else {
					c.crdClient.CrdV1beta2().Egresses().Create(context.TODO(), tt.newEgress, metav1.CreateOptions{})
				}
				if tt.newExternalIPPool != nil {
					if tt.existingExternalIPPool != nil && tt.existingExternalIPPool.Name == tt.newExternalIPPool.Name {
						c.crdClient.CrdV1beta2().ExternalIPPools().Update(context.TODO(), tt.newExternalIPPool, metav1.UpdateOptions{})
					} else {
						c.crdClient.CrdV1beta2().ExternalIPPools().Create(context.TODO(), tt.newExternalIPPool, metav1.CreateOptions{})
					}
				}

				if tt.newEgressGroup != nil {
					c.addEgressGroup(tt.newEgressGroup)
				}
				if tt.newLocalIPs != nil {
					c.localIPDetector = &fakeLocalIPDetector{localIPs: tt.newLocalIPs}
				}
				// Wait for the updates above to be reflected in the local caches.
				synctest.Wait()
				if tt.newExternalIPPool != nil {
					pool, _ := c.externalIPPoolLister.Get(tt.newExternalIPPool.Name)
					assert.Equal(t, tt.newExternalIPPool, pool)
				}
				updatedEgress, _ := c.egressLister.Get(tt.newEgress.Name)
				assert.Equal(t, tt.newEgress, updatedEgress)

				c.egressIPScheduler.schedule()
				err = c.syncEgress(tt.newEgress.Name)
				assert.NoError(t, err)
				// Call it one more time to ensure it's idempotent, no extra datapath calls are supposed to be made.
				err = c.syncEgress(tt.newEgress.Name)
				assert.NoError(t, err)
				for _, expectedEgress := range tt.expectedEgresses {
					gotEgress, err := c.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), expectedEgress.Name, metav1.GetOptions{})
					require.NoError(t, err)
					assert.True(t, k8s.SemanticIgnoringTime.DeepEqual(expectedEgress, gotEgress))
				}
				// Wait for the events to be delivered to the event watcher.
				synctest.Wait()
				messages := getEventMessages()
				if len(tt.expectedEvents) == 0 {
					assert.Empty(t, messages, "Expected no events")
				} else {
					assert.Equal(t, tt.expectedEvents, messages)
				}
			})
		})
	}
}

func TestSyncEgressStatusFailureDoesNotBlockPodFlows(t *testing.T) {
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
		Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
		Status:     crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1}, EgressNode: fakeNode2},
	}
	c := newFakeController(t, []runtime.Object{egress})
	require.NoError(t, c.egressInformer.GetIndexer().Add(egress))
	pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
	require.NoError(t, c.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer().GetIndexer().Add(pool))
	group := &cpv1b2.EgressGroup{
		ObjectMeta: egress.ObjectMeta,
		GroupMembers: []cpv1b2.GroupMember{
			{Pod: &cpv1b2.PodReference{Namespace: "ns1", Name: "pod1"}},
			{Pod: &cpv1b2.PodReference{Namespace: "ns2", Name: "pod2"}},
		},
	}
	c.addEgressGroup(group)
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New[string]()}
	c.egressIPScheduler.scheduleResults[egress.Name] = &scheduleResult{egress: egress, ips: []string{fakeLocalEgressIP1}, node: fakeNode2}
	c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1).Return(false, nil)
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(0))
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(0))
	require.NoError(t, c.syncEgress(egress.Name))

	// Simulate failover to this Node while the API server rejects status writes.
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(fakeLocalEgressIP1)}
	c.egressIPScheduler.scheduleResults[egress.Name].node = fakeNode
	group = group.DeepCopy()
	group.GroupMembers[1].Pod = &cpv1b2.PodReference{Namespace: "ns3", Name: "pod3"}
	c.addEgressGroup(group)
	statusUnavailable := true
	statusUpdates := 0
	c.crdClient.PrependReactor("update", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "status" {
			return false, nil, nil
		}
		statusUpdates++
		state, exists := c.getEgressState(egress.Name)
		require.True(t, exists)
		// Flows must be reconciled before even attempting the potentially blocking status write.
		assert.Equal(t, uint32(1), state.mark)
		assert.Equal(t, sets.New[int32](1, 3), state.ofPorts)
		assert.Equal(t, sets.New("ns1/pod1", "ns3/pod3"), state.pods)
		if statusUnavailable {
			return true, nil, errors.NewServiceUnavailable("API server unavailable")
		}
		return false, nil, nil
	})
	c.mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, nil, true).Return(true, nil)
	c.mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
	c.mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
	removed1 := c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
	removed2 := c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1)).After(removed1).After(removed2)
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1)).After(removed1).After(removed2)
	require.ErrorContains(t, c.syncEgress(egress.Name), "API server unavailable")
	assert.Equal(t, 1, statusUpdates)
	assert.NotContains(t, c.egressBindings, "ns2/pod2")

	// Retrying a failed status write must preserve the installed flows without installing duplicates.
	c.mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, nil, true).Return(false, nil)
	require.ErrorContains(t, c.syncEgress(egress.Name), "API server unavailable")
	assert.Equal(t, 2, statusUpdates)
	statusUnavailable = false
	c.mockIPAssigner.EXPECT().AssignIP(fakeLocalEgressIP1, nil, true).Return(false, nil)
	require.NoError(t, c.syncEgress(egress.Name))
	assert.Equal(t, 3, statusUpdates)
	updated, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, fakeNode, updated.Status.EgressNode)
	assert.Equal(t, []string{fakeLocalEgressIP1}, updated.Status.EgressIPs)
}

func TestPodUpdateShouldSyncEgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		egress := &crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
		}
		egressGroup := &cpv1b2.EgressGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			GroupMembers: []cpv1b2.GroupMember{
				{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				{Pod: &cpv1b2.PodReference{Name: "pendingPod", Namespace: "ns1"}},
			},
		}
		c := newFakeController(t, []runtime.Object{egress})
		stopCh := make(chan struct{})
		defer close(stopCh)
		go c.podUpdateChannel.Run(stopCh)
		c.startInformers(stopCh)
		c.egressIPScheduler.schedule()
		// Drain the ADD event generated by the informer for the existing Egress, so that the
		// assertions below only observe the events triggered by the test itself.
		checkQueueItemExistence(t, c.queue, egress.Name)

		c.mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
		c.addEgressGroup(egressGroup)
		synctest.Wait()
		require.Equal(t, 1, c.queue.Len())
		item, _ := c.queue.Get()
		require.Equal(t, egress.Name, item)
		require.NoError(t, c.syncEgress(item))
		c.queue.Done(item)

		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(10), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
		// Mock CNIServer
		addPodInterface(c.ifaceStore, "ns1", "pendingPod", 10)
		ev := types.PodUpdate{
			PodName:      "pendingPod",
			PodNamespace: "ns1",
		}
		c.podUpdateChannel.Notify(ev)
		synctest.Wait()
		require.Equal(t, 1, c.queue.Len())
		item, _ = c.queue.Get()
		require.Equal(t, egress.Name, item)
		require.NoError(t, c.syncEgress(item))
		c.queue.Done(item)
	})
}

func TestExternalIPPoolUpdateShouldSyncEgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		egress1 := &crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
		}
		egress2 := &crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, ExternalIPPool: fakeExternalIPPool},
		}
		egress3 := &crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressC", UID: "uidC"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: "another-pool"},
		}
		c := newFakeController(t, []runtime.Object{egress1, egress2, egress3})
		stopCh := make(chan struct{})
		defer close(stopCh)
		go c.podUpdateChannel.Run(stopCh)
		c.startInformers(stopCh)

		// The ADD events generated by the informer for the existing Egresses.
		checkQueueItemExistence(t, c.queue, egress1.Name, egress2.Name, egress3.Name)

		// Creating the pool with subnetInfo should trigger Egress sync.
		externalIPPool := &crdv1b2.ExternalIPPool{
			ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uidA"},
			Spec:       crdv1b2.ExternalIPPoolSpec{Subnets: []crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 2}}},
		}
		c.crdClient.CrdV1beta2().ExternalIPPools().Create(context.TODO(), externalIPPool, metav1.CreateOptions{})
		checkQueueItemExistence(t, c.queue, egress1.Name, egress2.Name)

		// Updating the pool's subnetInfo should trigger Egress sync.
		updateExternalIPPool := externalIPPool.DeepCopy()
		updateExternalIPPool.Spec.Subnets[0].VLAN = 10
		c.crdClient.CrdV1beta2().ExternalIPPools().Update(context.TODO(), updateExternalIPPool, metav1.UpdateOptions{})
		checkQueueItemExistence(t, c.queue, egress1.Name, egress2.Name)

		// Updating the pool's annotation should not trigger Egress sync.
		updateExternalIPPool = updateExternalIPPool.DeepCopy()
		updateExternalIPPool.Annotations = map[string]string{"foo": "bar"}
		c.crdClient.CrdV1beta2().ExternalIPPools().Update(context.TODO(), updateExternalIPPool, metav1.UpdateOptions{})
		checkQueueEmpty(t, c.queue)
	})
}

func TestSyncOverlappingEgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		egress1 := &crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
		}
		egressGroup1 := &cpv1b2.EgressGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			GroupMembers: []cpv1b2.GroupMember{
				{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
			},
		}
		// egress2 shares a Pod with egress1.
		egress2 := &crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}},
		}
		egressGroup2 := &cpv1b2.EgressGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
			GroupMembers: []cpv1b2.GroupMember{
				{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
				{Pod: &cpv1b2.PodReference{Name: "pod3", Namespace: "ns3"}},
			},
		}
		// egress3 shares a Pod with egress1 and has the same EgressIP.
		egress3 := &crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressC", UID: "uidC"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
		}
		egressGroup3 := &cpv1b2.EgressGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "egressC", UID: "uidC"},
			GroupMembers: []cpv1b2.GroupMember{
				{Pod: &cpv1b2.PodReference{Name: "pod2", Namespace: "ns2"}},
				{Pod: &cpv1b2.PodReference{Name: "pod4", Namespace: "ns4"}},
			},
		}
		c := newFakeController(t, []runtime.Object{egress1, egress2, egress3})
		stopCh := make(chan struct{})
		defer close(stopCh)
		c.startInformers(stopCh)
		c.egressIPScheduler.schedule()
		// Drain the ADD events generated by the informers for the existing Egresses, so that the
		// assertions below only observe the events triggered by the test itself.
		checkQueueItemExistence(t, c.queue, egress1.Name, egress2.Name, egress3.Name)
		c.addEgressGroup(egressGroup1)
		c.addEgressGroup(egressGroup2)
		c.addEgressGroup(egressGroup3)
		checkQueueItemExistence(t, c.queue, egress1.Name, egress2.Name, egress3.Name)

		c.mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
		err := c.syncEgress(egress1.Name)
		assert.NoError(t, err)

		// egress2's IP is not local and pod1 has enforced egress1, so only one Pod SNAT flow is expected.
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(3), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
		c.mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1)
		err = c.syncEgress(egress2.Name)
		assert.NoError(t, err)

		// egress3 shares the same IP as egress1 and pod2 has enforced egress1, so only one Pod SNAT flow is expected.
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(4), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
		err = c.syncEgress(egress3.Name)
		assert.NoError(t, err)

		// After deleting egress1, pod1 and pod2 no longer enforces egress1. The Egress IP shouldn't be released as egress3
		// is still referring to it.
		// egress2 and egress3 are expected to be triggered for resync.
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
		c.crdClient.CrdV1beta2().Egresses().Delete(context.TODO(), egress1.Name, metav1.DeleteOptions{})
		checkQueueItemExistence(t, c.queue, egress1.Name)
		err = c.syncEgress(egress1.Name)
		assert.NoError(t, err)
		checkQueueItemExistence(t, c.queue, egress2.Name, egress3.Name)

		// pod1 is expected to enforce egress2.
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeRemoteEgressIP1)}, uint32(0))
		c.mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1)
		err = c.syncEgress(egress2.Name)
		assert.NoError(t, err)

		// pod2 is expected to enforce egress3.
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(2), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
		c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
		err = c.syncEgress(egress3.Name)
		assert.NoError(t, err)

		// After deleting egress2, pod1 and pod3 no longer enforces any Egress.
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(3))
		c.crdClient.CrdV1beta2().Egresses().Delete(context.TODO(), egress2.Name, metav1.DeleteOptions{})
		c.mockIPAssigner.EXPECT().UnassignIP(fakeRemoteEgressIP1)
		checkQueueItemExistence(t, c.queue, egress2.Name)
		err = c.syncEgress(egress2.Name)
		assert.NoError(t, err)
		checkQueueEmpty(t, c.queue)

		// After deleting egress3, pod2 and pod4 no longer enforces any Egress. The Egress IP should be released.
		c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
		c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(2))
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(4))
		c.crdClient.CrdV1beta2().Egresses().Delete(context.TODO(), egress3.Name, metav1.DeleteOptions{})
		c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
		checkQueueItemExistence(t, c.queue, egress3.Name)
		err = c.syncEgress(egress3.Name)
		assert.NoError(t, err)
		checkQueueEmpty(t, c.queue)

		assert.Len(t, c.egressBindings, 0)
		assert.Len(t, c.egressStates, 0)
		assert.Len(t, c.egressIPGroups, 0)
	})
}

func addPodInterface(ifaceStore interfacestore.InterfaceStore, podNamespace, podName string, ofPort int32) {
	containerName := k8s.NamespacedName(podNamespace, podName)
	ifaceStore.AddInterface(&interfacestore.InterfaceConfig{
		InterfaceName:            util.GenerateContainerInterfaceName(podName, podNamespace, containerName),
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{PodName: podName, PodNamespace: podNamespace, ContainerID: containerName},
		OVSPortConfig:            &interfacestore.OVSPortConfig{OFPort: ofPort},
	})
}

func TestUpdateEgressStatusWithoutConversionWebhook(t *testing.T) {
	for _, tt := range []struct {
		name   string
		ip     string
		family corev1.IPFamily
	}{
		{name: "legacy IPv4", ip: "192.0.2.10"},
		{name: "legacy IPv6", ip: "2001:db8::10"},
		{name: "v1beta2 IPv4", ip: "192.0.2.10", family: corev1.IPv4Protocol},
		{name: "v1beta2 IPv6", ip: "2001:db8::10", family: corev1.IPv6Protocol},
	} {
		t.Run(tt.name, func(t *testing.T) {
			egress := &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{
					Name: "egress", ResourceVersion: "1", Generation: 7,
					Annotations: map[string]string{"example.com/owner": "test"},
				},
				Spec: crdv1b2.EgressSpec{EgressIPs: []string{tt.ip}, ExternalIPPool: "pool"},
				Status: crdv1b2.EgressStatus{
					EgressIPs: []string{tt.ip}, EgressNode: fakeNode2,
					Conditions: []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue,
						Reason: "Allocated", Message: "allocated", LastTransitionTime: metav1.NewTime(time.Unix(1000, 0))}},
				},
			}
			if tt.family != "" {
				egress.Spec.IPFamilies = []corev1.IPFamily{tt.family}
				egress.Status.Conditions[0].ObservedGeneration = egress.Generation
			}
			stored := &crdv1b1.Egress{}
			require.NoError(t, convertEgressVersion(egress, crdv1b2.SchemeGroupVersion.String(), crdv1b1.SchemeGroupVersion.String(), stored))
			client := fakeversioned.NewSimpleClientset(stored)
			updates, gets := 0, 0
			client.PrependReactor("*", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
				if action.GetResource().Version != "v1beta1" {
					t.Error("status publication must not use v1beta2 while the webhook is unavailable")
					return true, nil, errors.NewServiceUnavailable("conversion webhook unavailable")
				}
				if action.GetVerb() == "get" {
					gets++
				}
				if action.GetVerb() == "update" {
					updates++
					candidate := action.(k8stesting.UpdateAction).GetObject().(*crdv1b1.Egress)
					require.Equal(t, "status", action.GetSubresource())
					assert.Equal(t, stored.Annotations, candidate.Annotations)
					if updates == 1 {
						// A concurrent update forces the Agent to fetch the storage version before retrying.
						latest := stored.DeepCopy()
						latest.ResourceVersion = "2"
						latest.Labels = map[string]string{"concurrent": "preserved"}
						require.NoError(t, client.Tracker().Update(crdv1b1.SchemeGroupVersion.WithResource("egresses"), latest, ""))
						return true, nil, errors.NewConflict(crdv1b1.Resource("egresses"), stored.Name, fmt.Errorf("concurrent update"))
					}
					assert.Equal(t, "2", candidate.ResourceVersion)
				}
				return false, nil, nil
			})
			c := &EgressController{
				crdClient: client, nodeName: fakeNode,
				localIPDetector: &fakeLocalIPDetector{localIPs: sets.New(tt.ip)},
			}
			require.NoError(t, c.updateEgressStatus(egress, []string{tt.ip}, "", nil))
			assert.Equal(t, 2, updates)
			assert.Equal(t, 1, gets)
			updated, err := client.CrdV1beta1().Egresses().Get(context.Background(), stored.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, stored.Annotations, updated.Annotations)
			assert.Equal(t, "preserved", updated.Labels["concurrent"])
			view := &crdv1b2.Egress{}
			require.NoError(t, convertEgressVersion(updated, crdv1b1.SchemeGroupVersion.String(), crdv1b2.SchemeGroupVersion.String(), view))
			assert.Equal(t, egress.Spec, view.Spec)
			assert.Equal(t, []string{tt.ip}, view.Status.EgressIPs)
			assert.Equal(t, fakeNode, view.Status.EgressNode)
			allocated := meta.FindStatusCondition(view.Status.Conditions, crdv1b2.IPAllocated)
			require.NotNil(t, allocated)
			assert.Equal(t, egress.Status.Conditions[0], *allocated)
			assigned := meta.FindStatusCondition(view.Status.Conditions, crdv1b2.IPAssigned)
			require.NotNil(t, assigned)
			assert.Equal(t, metav1.ConditionTrue, assigned.Status)
			require.NoError(t, c.updateEgressStatus(view, []string{tt.ip}, "", nil))
			assert.Equal(t, 2, updates, "unchanged status must not be written again")
		})
	}
}

func TestUpdateEgressStatus(t *testing.T) {
	getError := fmt.Errorf("fake get Egress error")
	updateConflictError := &errors.StatusError{ErrStatus: metav1.Status{Reason: metav1.StatusReasonConflict, Message: "update Egress conflict"}}
	updateError := fmt.Errorf("update Egress error")
	tests := []struct {
		name                 string
		egress               *crdv1b2.Egress
		egressIP             string
		scheduleErr          error
		updateErrorNum       int
		updateError          error
		getErrorNum          int
		selectedNodeForIP    string
		egressNode           string
		expectedUpdateCalled int
		expectedGetCalled    int
		expectedError        error
		expectedEgressStatus crdv1b2.EgressStatus
	}{
		{
			name: "updating static Egress succeeds immediately",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			egressIP:             fakeLocalEgressIP1,
			expectedUpdateCalled: 1,
			expectedEgressStatus: crdv1b2.EgressStatus{
				EgressNode: fakeNode,
				EgressIPs:  []string{fakeLocalEgressIP1},
			},
		},
		{
			name: "updating static Egress succeeds after one update conflict failure",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			egressIP:             fakeLocalEgressIP1,
			updateErrorNum:       1,
			updateError:          updateConflictError,
			expectedUpdateCalled: 2,
			expectedGetCalled:    1,
			expectedEgressStatus: crdv1b2.EgressStatus{
				EgressNode: fakeNode,
				EgressIPs:  []string{fakeLocalEgressIP1},
			},
		},
		{
			name: "updating static Egress fails after one update failure",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			egressIP:             fakeLocalEgressIP1,
			updateErrorNum:       1,
			updateError:          updateError,
			expectedUpdateCalled: 1,
			expectedError:        updateError,
		},
		{
			name: "updating static Egress fails after one update conflict failure and one get failure",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
			},
			egressIP:             fakeLocalEgressIP1,
			updateErrorNum:       1,
			updateError:          updateConflictError,
			getErrorNum:          1,
			expectedUpdateCalled: 1,
			expectedGetCalled:    1,
			expectedError:        getError,
		},
		{
			name: "updating static Egress with remote IP does nothing",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}},
			},
			egressIP: fakeRemoteEgressIP1,
		},
		{
			name: "updating HA Egress with local IP succeeds immediately",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{
					Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
					},
				},
			},
			egressIP:             fakeLocalEgressIP1,
			expectedUpdateCalled: 1,
			expectedEgressStatus: crdv1b2.EgressStatus{
				EgressNode: fakeNode,
				EgressIPs:  []string{fakeLocalEgressIP1},
				Conditions: []metav1.Condition{
					{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIP is successfully assigned to EgressNode"},
					{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
				},
			},
		},
		{
			name: "updating HA Egress with remote IP does nothing",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{
					Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
					},
				},
			},
			egressIP: fakeRemoteEgressIP1,
			expectedEgressStatus: crdv1b2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
				},
			},
		},
		{
			name: "updating HA Egress with schedule error succeeds immediately",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{
					Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
					},
				},
			},
			scheduleErr:          memberlist.ErrNoNodeAvailable,
			selectedNodeForIP:    fakeNode,
			expectedUpdateCalled: 1,
			expectedEgressStatus: crdv1b2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: crdv1b2.IPAssigned, Status: metav1.ConditionFalse, Reason: "AssignmentError", Message: "Failed to assign the IP to EgressNode: no Node available"},
					{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
				},
			},
		},
		{
			name: "updating HA Egress with schedule error succeeds after one update conflict failure",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{
					Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
					},
				},
			},
			scheduleErr:          memberlist.ErrNoNodeAvailable,
			selectedNodeForIP:    fakeNode,
			updateError:          updateConflictError,
			updateErrorNum:       2,
			expectedUpdateCalled: 3,
			expectedGetCalled:    2,
			expectedEgressStatus: crdv1b2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: crdv1b2.IPAssigned, Status: metav1.ConditionFalse, Reason: "AssignmentError", Message: "Failed to assign the IP to EgressNode: no Node available"},
					{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
				},
			},
		},
		{
			name: "updating HA Egress with schedule error does nothing when the Node is not selected to update",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA", ResourceVersion: "fake-ResourceVersion"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{
					Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
					},
				},
			},
			scheduleErr:       memberlist.ErrNoNodeAvailable,
			selectedNodeForIP: fakeNode2, // Not this Node.
			expectedEgressStatus: crdv1b2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
				},
			},
		},
		{
			name: "Egress Node reports detection failure when another Node is the default reporter",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{
					EgressNode: fakeNode,
					EgressIPs:  []string{fakeLocalEgressIP1, fakeLocalEgressIPv6},
					Conditions: []metav1.Condition{
						{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated"},
					},
				},
			},
			egressNode:           fakeNode,
			selectedNodeForIP:    fakeNode2,
			scheduleErr:          errEgressIPDetectionTimeout,
			expectedUpdateCalled: 1,
			expectedEgressStatus: crdv1b2.EgressStatus{Conditions: []metav1.Condition{
				{Type: crdv1b2.IPAssigned, Status: metav1.ConditionFalse, Reason: "AssignmentError", Message: "Failed to assign the IP to EgressNode: local Egress IP detection timed out"},
				{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated"},
			}},
		},
		{
			name: "default reporter cannot publish detection failure for another Egress Node",
			egress: &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{EgressNode: fakeNode2, EgressIPs: []string{fakeLocalEgressIP1}, Conditions: []metav1.Condition{
					{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned"},
				}},
			},
			egressNode:        fakeNode2,
			selectedNodeForIP: fakeNode,
			scheduleErr:       errEgressIPDetectionTimeout,
			expectedEgressStatus: crdv1b2.EgressStatus{EgressNode: fakeNode2, EgressIPs: []string{fakeLocalEgressIP1}, Conditions: []metav1.Condition{
				{Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned"},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := newFakeCRDClient(t, tt.egress)
			getCalled := 0
			fakeClient.PrependReactor("get", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
				getCalled += 1
				if getCalled <= tt.getErrorNum {
					return true, nil, getError
				}
				return false, nil, nil
			})
			updateCalled := 0
			fakeClient.PrependReactor("update", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
				updateCalled += 1
				if updateCalled <= tt.updateErrorNum {
					return true, nil, tt.updateError
				}
				return false, nil, nil
			})

			localIPDetector := &fakeLocalIPDetector{localIPs: sets.New(fakeLocalEgressIP1)}
			cluster := newFakeMemberlistCluster([]string{tt.selectedNodeForIP})
			c := &EgressController{crdClient: fakeClient, nodeName: fakeNode, localIPDetector: localIPDetector, cluster: cluster}
			var ips []string
			if tt.egressIP != "" {
				ips = []string{tt.egressIP}
			}
			err := c.updateEgressStatus(tt.egress, ips, tt.egressNode, tt.scheduleErr)
			if err != tt.expectedError {
				t.Errorf("Update Egress error not match, got: %v, expected: %v", err, tt.expectedError)
			}
			assert.Equal(t, tt.expectedGetCalled, getCalled, "Get called num not match")
			assert.Equal(t, tt.expectedUpdateCalled, updateCalled, "Update called num not match")
			gotEgress, _ := c.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), tt.egress.Name, metav1.GetOptions{})
			assert.True(t, k8s.SemanticIgnoringTime.DeepEqual(tt.expectedEgressStatus, gotEgress.Status), "Expected:\n%v\nGot:\n%v", tt.expectedEgressStatus, gotEgress.Status)
		})
	}
}

func TestGetEgress(t *testing.T) {
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
		Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
		Status: crdv1b2.EgressStatus{
			EgressNode: fakeNode,
			EgressIPs:  []string{fakeLocalEgressIP1},
		},
	}
	egressGroup := &cpv1b2.EgressGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
		GroupMembers: []cpv1b2.GroupMember{
			{Pod: &cpv1b2.PodReference{Name: "pod1", Namespace: "ns1"}},
		},
	}

	c := newFakeController(t, []runtime.Object{egress})
	stopCh := make(chan struct{})
	defer close(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)
	c.egressIPScheduler.schedule()
	c.addEgressGroup(egressGroup)
	c.mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), []net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
	c.mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
	c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
	err := c.syncEgress(egress.Name)
	require.NoError(t, err)

	type args struct {
		ns      string
		podName string
	}
	tests := []struct {
		name           string
		args           args
		expectedEgress *crdv1b2.Egress
		expectedErr    string
	}{
		{
			name: "local egress applied on a pod",
			args: args{
				ns:      "ns1",
				podName: "pod1",
			},
			expectedEgress: egress,
		},
		{
			name: "no local egress applied on a pod",
			args: args{
				ns:      "ns2",
				podName: "pod2",
			},
			expectedErr: "no Egress applied to Pod ns2/pod2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotEgress, err := c.GetEgress(tt.args.ns, tt.args.podName)
			if tt.expectedErr == "" {
				require.NoError(t, err)
				assert.Equal(t, types.EgressConfig{
					Name:       tt.expectedEgress.Name,
					UID:        tt.expectedEgress.UID,
					EgressIPs:  tt.expectedEgress.Status.EgressIPs,
					EgressNode: tt.expectedEgress.Status.EgressNode,
				}, gotEgress)
			} else {
				require.EqualError(t, err, tt.expectedErr)
			}
		})
	}
}

func TestGetEgressIPByMark(t *testing.T) {
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
		Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}},
	}

	c := newFakeController(t, []runtime.Object{egress})
	stopCh := make(chan struct{})
	defer close(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)
	c.egressIPScheduler.schedule()
	c.mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
	c.mockRouteClient.EXPECT().AddSNATRules([]net.IP{net.ParseIP(fakeLocalEgressIP1)}, uint32(1))
	c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
	err := c.syncEgress(egress.Name)
	require.NoError(t, err)

	tests := []struct {
		name             string
		mark             uint32
		expectedEgressIP string
		expectedErr      string
	}{
		{
			name:             "snatMark associated with local egressIP",
			mark:             uint32(1),
			expectedEgressIP: fakeLocalEgressIP1,
		},
		{
			name:        "snatMark not associated with any local egressIP",
			mark:        uint32(2),
			expectedErr: "no EgressIP associated with mark 2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotEgressIP, err := c.GetEgressIPByMark(tt.mark, false)
			if tt.expectedErr == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tt.expectedErr)
			}
			assert.Equal(t, tt.expectedEgressIP, gotEgressIP)
		})
	}
}

func TestUpdateServiceCIDRs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeController(t, nil)
		stopCh := make(chan struct{})
		defer close(stopCh)

		serviceCIDRs := []*net.IPNet{
			ip.MustParseCIDR("10.96.0.0/16"),
			ip.MustParseCIDR("1096::/64"),
		}
		assert.Len(t, c.serviceCIDRUpdateCh, 0)
		// Call the handler the 1st time, it should enqueue an event.
		c.onServiceCIDRUpdate(serviceCIDRs)
		assert.Len(t, c.serviceCIDRUpdateCh, 1)
		// Call the handler the 2nd time, it should not block and should discard the event.
		c.onServiceCIDRUpdate(serviceCIDRs)
		assert.Len(t, c.serviceCIDRUpdateCh, 1)

		// In the 1st round, returning the ServiceCIDRs fails, it should not retry.
		c.mockServiceCIDRInterface.EXPECT().GetServiceCIDRs().Return(nil, fmt.Errorf("not initialized"))

		go c.updateServiceCIDRs(stopCh)

		// Wait for the event to be processed.
		synctest.Wait()
		assert.Len(t, c.serviceCIDRUpdateCh, 0)
		// No retry is expected after a GetServiceCIDRs failure: advancing the clock well beyond
		// serviceCIDRUpdateRetryDelay should not cause any further call. No mock call is expected at
		// this point, so a retry would fail the test.
		synctest.Sleep(time.Hour)

		// In the 2nd round, returning the ServiceCIDR succeeds but installing flows fails, it should
		// retry after serviceCIDRUpdateRetryDelay.
		c.mockServiceCIDRInterface.EXPECT().GetServiceCIDRs().Return(serviceCIDRs, nil)
		c.mockOFClient.EXPECT().InstallSNATBypassServiceFlows(serviceCIDRs).Return(fmt.Errorf("transient error"))
		// In the 3rd round, both succeed.
		finishCh := make(chan struct{})
		c.mockServiceCIDRInterface.EXPECT().GetServiceCIDRs().Return(serviceCIDRs, nil)
		c.mockOFClient.EXPECT().InstallSNATBypassServiceFlows(serviceCIDRs).Do(func(_ []*net.IPNet) { close(finishCh) }).Return(nil)
		// Enqueue only one event as the 2nd failure is supposed to trigger a retry.
		c.onServiceCIDRUpdate(serviceCIDRs)
		synctest.Wait()
		synctest.Sleep(c.serviceCIDRUpdateRetryDelay - time.Nanosecond)
		select {
		case <-finishCh:
			t.Fatal("InstallSNATBypassServiceFlows was retried before serviceCIDRUpdateRetryDelay elapsed")
		default:
		}

		// The retry should happen exactly when serviceCIDRUpdateRetryDelay has elapsed.
		synctest.Sleep(time.Nanosecond)
		select {
		case <-finishCh:
		default:
			t.Error("InstallSNATBypassServiceFlows was not retried after serviceCIDRUpdateRetryDelay elapsed")
		}
	})
}

// checkQueueEmpty must be called from within a synctest bubble. Like checkQueueItemExistence, it
// relies on synctest.Wait to ensure that all the events triggered so far have already been
// delivered to the queue.
func checkQueueEmpty[T comparable](t *testing.T, queue workqueue.TypedRateLimitingInterface[T]) {
	t.Helper()
	synctest.Wait()
	assert.Equal(t, 0, queue.Len(), "Expected the queue to be empty")
}

// checkQueueItemExistence must be called from within a synctest bubble. synctest.Wait blocks until
// every goroutine in the bubble (including the informers' processing loops) is durably blocked,
// which guarantees that all events triggered so far have already been delivered to the queue.
func checkQueueItemExistence[T comparable](t *testing.T, queue workqueue.TypedRateLimitingInterface[T], items ...T) {
	t.Helper()
	synctest.Wait()
	expectedItems := sets.New(items...)
	require.Equal(t, expectedItems.Len(), queue.Len(), "Unexpected number of items in the queue")
	actualItems := sets.New[T]()
	for i := 0; i < len(expectedItems); i++ {
		key, _ := queue.Get()
		actualItems.Insert(key)
		queue.Done(key)
	}
	assert.Equal(t, expectedItems, actualItems)
}

func TestCompareEgressStatus(t *testing.T) {
	newCondition := func(t string, c metav1.ConditionStatus, reason string, message string) metav1.Condition {
		return metav1.Condition{
			Type:    t,
			Status:  c,
			Message: message,
			Reason:  reason,
		}
	}
	tests := []struct {
		name           string
		status1        *crdv1b2.EgressStatus
		status2        *crdv1b2.EgressStatus
		expectedReturn bool // true if equal, false if not
	}{
		{
			name: "Different EgressIP",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.2"},
				EgressNode: "node1",
			},
			expectedReturn: false,
		},
		{
			name: "EgressIPs order follows spec",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"10.0.0.1", "2001:db8::1"},
				EgressNode: "node1",
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"2001:db8::1", "10.0.0.1"},
				EgressNode: "node1",
			},
			expectedReturn: false,
		},
		{
			name: "Different dual-stack EgressIPs",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"10.0.0.1", "2001:db8::1"},
				EgressNode: "node1",
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"2001:db8::2", "10.0.0.1"},
				EgressNode: "node1",
			},
			expectedReturn: false,
		},
		{
			name: "Different EgressNode",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node2",
			},
			expectedReturn: false,
		},
		{
			name: "Egresses are the same",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{
					newCondition(crdv1b2.IPAssigned, metav1.ConditionTrue, "Assigned", "EgressIP is successfully assigned to EgressNode"),
				},
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{
					newCondition(crdv1b2.IPAssigned, metav1.ConditionTrue, "Assigned", "EgressIP is successfully assigned to EgressNode"),
				},
			},
			expectedReturn: true,
		},
		{
			name: "EgressStatus Condition is different",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{
					newCondition(crdv1b2.IPAssigned, metav1.ConditionTrue, "Assigned", "EgressIP is successfully assigned to EgressNode"),
				},
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{
					newCondition(crdv1b2.IPAssigned, metav1.ConditionFalse, "NoAvailableNode", "No available Node can be elected as EgressNode"),
				},
			},
			expectedReturn: false,
		},
		{
			name: "New Status has relevant Condition that old one doesn't",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{},
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{
					newCondition(crdv1b2.IPAssigned, metav1.ConditionTrue, "Assigned", "EgressIP is successfully assigned to EgressNode"),
				},
			},
			expectedReturn: false,
		},
		{
			name: "New Status has irrelevant Condition that old one doesn't",
			status1: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{},
			},
			status2: &crdv1b2.EgressStatus{
				EgressIPs:  []string{"1.1.1.1"},
				EgressNode: "node1",
				Conditions: []metav1.Condition{
					newCondition(crdv1b2.IPAllocated, metav1.ConditionTrue, "Allocated", "EgressIP is successfully allocated"),
				},
			},
			expectedReturn: true,
		},
		{
			name:           "nils are the same",
			expectedReturn: true,
		},
		{
			name: "nil and non empty one are different",
			status2: &crdv1b2.EgressStatus{
				EgressIPs: []string{"1.1.1.1"},
			},
			expectedReturn: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := compareEgressStatus(tt.status1, tt.status2)
			assert.Equal(t, tt.expectedReturn, result)
		})
	}
}

func TestEgressControllerReplaceEgressIPs(t *testing.T) {
	c := newFakeController(t, []runtime.Object{
		&crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			Status:     crdv1b2.EgressStatus{EgressNode: fakeNode, EgressIPs: []string{fakeLocalEgressIP1}},
		},
		&crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP2}, ExternalIPPool: fakeExternalIPPool},
			Status:     crdv1b2.EgressStatus{EgressNode: fakeNode, EgressIPs: []string{fakeLocalEgressIP2}},
		},
		// Should not be included.
		&crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressC", UID: "uidA"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeRemoteEgressIP1}, ExternalIPPool: fakeExternalIPPool},
			Status:     crdv1b2.EgressStatus{EgressNode: fakeNode2, EgressIPs: []string{fakeRemoteEgressIP1}},
		},
		&crdv1b2.Egress{
			ObjectMeta: metav1.ObjectMeta{Name: "egressD", UID: "uidA"},
			Spec:       crdv1b2.EgressSpec{EgressIPs: []string{"1.2.3.4"}, ExternalIPPool: "other-pool"},
			Status:     crdv1b2.EgressStatus{EgressNode: fakeNode, EgressIPs: []string{"1.2.3.4"}},
		},
		&crdv1b2.ExternalIPPool{
			ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool, UID: "pool-uidA"},
			Spec:       crdv1b2.ExternalIPPoolSpec{Subnets: []crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 2}}},
		},
		&crdv1b2.ExternalIPPool{
			ObjectMeta: metav1.ObjectMeta{Name: "other-pool", UID: "pool-uidB"},
			Spec:       crdv1b2.ExternalIPPoolSpec{},
		},
	})
	stopCh := make(chan struct{})
	defer close(stopCh)
	go c.podUpdateChannel.Run(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)

	c.mockIPAssigner.EXPECT().InitIPs(map[string]*crdv1b2.SubnetInfo{
		fakeLocalEgressIP1: {Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 2},
		fakeLocalEgressIP2: {Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 2},
		"1.2.3.4":          nil,
	})
	c.egressIPScheduler.schedule()
	require.NoError(t, c.replaceEgressIPs())
}

func TestEgressControllerReplaceEgressIPsWithInvalidSubnet(t *testing.T) {
	initError := fmt.Errorf("failed to initialize IPs")
	for _, tc := range []struct {
		name        string
		statusIP    string
		validEgress bool
		initError   error
	}{
		{name: "stale IPv4 status with IPv6 pool", statusIP: fakeLocalEgressIP2, validEgress: true},
		{name: "invalid status IP", statusIP: "invalid", validEgress: true},
		{name: "all Egresses skipped still initializes IPs", statusIP: fakeLocalEgressIP2},
		{name: "IP assigner error is propagated", statusIP: fakeLocalEgressIP2, validEgress: true, initError: initError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := []runtime.Object{
				&crdv1b2.Egress{
					ObjectMeta: metav1.ObjectMeta{Name: "stale"},
					Spec: crdv1b2.EgressSpec{
						EgressIPs:      []string{"2001:db8::2"},
						ExternalIPPool: "ipv6-pool",
					},
					Status: crdv1b2.EgressStatus{EgressNode: fakeNode, EgressIPs: []string{tc.statusIP}},
				},
				&crdv1b2.ExternalIPPool{
					ObjectMeta: metav1.ObjectMeta{Name: "ipv6-pool"},
					Spec: crdv1b2.ExternalIPPoolSpec{
						Subnets: []crdv1b2.SubnetInfo{{Gateway: "2001:db8::1", PrefixLength: 64, VLAN: 3}},
					},
				},
			}
			desiredIPs := map[string]*crdv1b2.SubnetInfo{}
			if tc.validEgress {
				subnet := crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 2}
				objects = append(objects,
					&crdv1b2.Egress{
						ObjectMeta: metav1.ObjectMeta{Name: "valid"},
						Spec: crdv1b2.EgressSpec{
							EgressIPs:      []string{fakeLocalEgressIP1},
							ExternalIPPool: fakeExternalIPPool,
						},
						Status: crdv1b2.EgressStatus{EgressNode: fakeNode, EgressIPs: []string{fakeLocalEgressIP1}},
					},
					&crdv1b2.ExternalIPPool{
						ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool},
						Spec:       crdv1b2.ExternalIPPoolSpec{Subnets: []crdv1b2.SubnetInfo{subnet}},
					},
				)
				desiredIPs[fakeLocalEgressIP1] = &subnet
			}
			c := newFakeController(t, objects)
			stopCh := make(chan struct{})
			defer close(stopCh)
			c.crdInformerFactory.Start(stopCh)
			c.crdInformerFactory.WaitForCacheSync(stopCh)

			// InitIPs must run even with no valid Egresses, so it can remove stale IPs from the Node.
			c.mockIPAssigner.EXPECT().InitIPs(desiredIPs).Return(tc.initError)
			c.egressIPScheduler.schedule()
			err := c.replaceEgressIPs()
			if tc.initError != nil {
				require.ErrorIs(t, err, tc.initError)
			} else {
				require.NoError(t, err)
			}
			_, exists := c.getEgressState("stale")
			assert.False(t, exists, "the skipped Egress must not be recorded as initialized")
			if tc.validEgress {
				state, exists := c.getEgressState("valid")
				require.True(t, exists)
				assert.Equal(t, []string{fakeLocalEgressIP1}, state.egressIPs)
			}
		})
	}
}
