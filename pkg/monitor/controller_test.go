// Copyright 2023 Antrea Authors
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

package monitor

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	errortesting "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	cgtesting "k8s.io/client-go/testing"
	fakepolicyversioned "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/fake"
	policyinformers "sigs.k8s.io/network-policy-api/pkg/client/informers/externalversions"

	"antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	fakeclientset "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	"antrea.io/antrea/v2/pkg/controller/grouping"
	"antrea.io/antrea/v2/pkg/controller/labelidentity"
	"antrea.io/antrea/v2/pkg/controller/networkpolicy"
	"antrea.io/antrea/v2/pkg/controller/networkpolicy/store"
	"antrea.io/antrea/v2/pkg/controller/querier"
)

const (
	informerDefaultResync = 12 * time.Hour
)

type fakeController struct {
	controllerMonitor  *controllerMonitor
	crdClient          *fakeclientset.Clientset
	client             *fake.Clientset
	informerFactory    informers.SharedInformerFactory
	crdInformerFactory crdinformers.SharedInformerFactory
}

func newControllerMonitor(crdClient *fakeclientset.Clientset) *fakeController {
	client := fake.NewSimpleClientset()
	policyClient := fakepolicyversioned.NewSimpleClientset()
	informerFactory := informers.NewSharedInformerFactory(client, informerDefaultResync)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, informerDefaultResync)
	policyInformerFactory := policyinformers.NewSharedInformerFactory(policyClient, informerDefaultResync)
	namespaceInformer := informerFactory.Core().V1().Namespaces()
	serviceInformer := informerFactory.Core().V1().Services()
	networkPolicyInformer := informerFactory.Networking().V1().NetworkPolicies()
	nodeInformer := informerFactory.Core().V1().Nodes()
	acnpInformer := crdInformerFactory.Crd().V1beta1().ClusterNetworkPolicies()
	annpInformer := crdInformerFactory.Crd().V1beta1().NetworkPolicies()
	adminNPInformer := policyInformerFactory.Policy().V1alpha1().AdminNetworkPolicies()
	banpInformer := policyInformerFactory.Policy().V1alpha1().BaselineAdminNetworkPolicies()
	cnpInformer := policyInformerFactory.Policy().V1alpha2().ClusterNetworkPolicies()
	tierInformer := crdInformerFactory.Crd().V1beta1().Tiers()
	cgInformer := crdInformerFactory.Crd().V1beta1().ClusterGroups()
	grpInformer := crdInformerFactory.Crd().V1beta1().Groups()
	externalNodeInformer := crdInformerFactory.Crd().V1alpha1().ExternalNodes()

	addressGroupStore := store.NewAddressGroupStore()
	appliedToGroupStore := store.NewAppliedToGroupStore()
	networkPolicyStore := store.NewNetworkPolicyStore()
	groupStore := store.NewGroupStore()
	groupEntityIndex := grouping.NewGroupEntityIndex()
	labelIdentityIndex := labelidentity.NewLabelIdentityIndex()

	networkPolicyController := networkpolicy.NewNetworkPolicyController(client,
		crdClient,
		groupEntityIndex,
		labelIdentityIndex,
		namespaceInformer,
		serviceInformer,
		networkPolicyInformer,
		nodeInformer,
		acnpInformer,
		annpInformer,
		adminNPInformer,
		banpInformer,
		cnpInformer,
		tierInformer,
		cgInformer,
		grpInformer,
		addressGroupStore,
		appliedToGroupStore,
		networkPolicyStore,
		groupStore,
		false)

	controllerQuerier := querier.NewControllerQuerier(networkPolicyController, 10349)
	externalNodeEnabled := true
	controllerMonitor := NewControllerMonitor(crdClient, nodeInformer, externalNodeInformer, controllerQuerier, externalNodeEnabled)

	return &fakeController{
		controllerMonitor,
		crdClient,
		client,
		informerFactory,
		crdInformerFactory,
	}
}

func initController(controller *fakeController, stopCh chan struct{}) {
	controller.informerFactory.Start(stopCh)
	controller.crdInformerFactory.Start(stopCh)
	controller.informerFactory.WaitForCacheSync(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)
}

func TestSyncAgentInfo(t *testing.T) {
	ctx := context.Background()
	en := &v1alpha1.ExternalNode{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "TestExternalNode",
			Namespace: "ns1",
			Labels:    map[string]string{"en": "vm2"},
		},
	}
	node := &v1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "TestNode",
			Labels: map[string]string{"en": "vm2"},
		},
	}
	tc := []struct {
		name                 string
		targetName           string
		existingNode         *v1.Node
		existingExternalNode *v1alpha1.ExternalNode
		expectedAgentCR      *v1beta1.AntreaAgentInfo
	}{
		{
			name:       "Owner does not exist",
			targetName: "vm2-e8be5",
		},
		{
			name:                 "ExternalNode exists",
			targetName:           en.Name,
			existingExternalNode: en,
			expectedAgentCR: &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{
					Name: en.Name,
				},
			},
		},
		{
			name:         "Node exists",
			targetName:   node.Name,
			existingNode: node,
			expectedAgentCR: &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{
					Name: node.Name,
				},
			},
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			var clientset *fakeclientset.Clientset
			if tt.existingExternalNode != nil {
				clientset = fakeclientset.NewSimpleClientset(tt.existingExternalNode)
			} else {
				clientset = fakeclientset.NewSimpleClientset()
			}
			clientset.Resources = []*metav1.APIResourceList{
				{
					GroupVersion: v1beta1.SchemeGroupVersion.String(),
					APIResources: []metav1.APIResource{{Name: agentInfoResourceKind}},
				},
			}
			controller := newControllerMonitor(clientset)
			t.Cleanup(controller.controllerMonitor.queue.ShutDown)
			if tt.existingNode != nil {
				controller.client = fake.NewSimpleClientset(tt.existingNode)
				controller.informerFactory = informers.NewSharedInformerFactory(controller.client, informerDefaultResync)
				controller.controllerMonitor.nodeInformer = controller.informerFactory.Core().V1().Nodes()
				controller.controllerMonitor.nodeLister = controller.controllerMonitor.nodeInformer.Lister()
			}
			stopCh := make(chan struct{})
			initController(controller, stopCh)
			defer close(stopCh)
			err := controller.controllerMonitor.syncAgentInfo(tt.targetName)
			require.NoError(t, err)
			if tt.expectedAgentCR == nil {
				_, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, tt.targetName, metav1.GetOptions{})
				assert.True(t, errortesting.IsNotFound(err))
			} else {
				crd, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, tt.expectedAgentCR.Name, metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, tt.expectedAgentCR, crd)
			}
		})
	}
}

func TestDeleteAgentCRD(t *testing.T) {
	ctx := context.Background()
	testAgentCRD := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "testAgentCRD",
			ResourceVersion: "0",
			Generation:      0,
		},
		NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
			NetworkPolicyNum:  1,
			AddressGroupNum:   1,
			AppliedToGroupNum: 1,
		},
	}
	tc := []struct {
		name             string
		existingAgentCRD *v1beta1.AntreaAgentInfo
		prepareReactor   func(clientset *fakeclientset.Clientset)
		expectedError    string
	}{
		{
			name:             "deleted CRD AntreaAgentInfo with given name successfully",
			prepareReactor:   func(clientset *fakeclientset.Clientset) {},
			existingAgentCRD: testAgentCRD,
			expectedError:    "",
		},
		{
			name:           "no-ops when the CRD AntreaAgentInfo with given name does not exist",
			prepareReactor: func(clientset *fakeclientset.Clientset) {},
			expectedError:  "",
		},
		{
			name:             "fail to delete CRD AntreaAgentInfo with given name due to error",
			existingAgentCRD: testAgentCRD,
			prepareReactor: func(clientset *fakeclientset.Clientset) {
				clientset.PrependReactor("delete", "antreaagentinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
					return true, &v1beta1.AntreaAgentInfo{}, errors.New("error deleting agent crd")
				})
			},
			expectedError: "error deleting agent crd",
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			clientset := fakeclientset.NewSimpleClientset()
			if tt.existingAgentCRD != nil {
				clientset = fakeclientset.NewSimpleClientset(tt.existingAgentCRD)
			}
			tt.prepareReactor(clientset)
			controller := newControllerMonitor(clientset)
			stopCh := make(chan struct{})
			initController(controller, stopCh)
			defer close(stopCh)
			err := controller.controllerMonitor.deleteAgentCRD("testAgentCRD")
			if tt.expectedError != "" {
				assert.EqualError(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
				_, err = controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, "testAgentCRD", metav1.GetOptions{})
				assert.True(t, errortesting.IsNotFound(err))
			}
		})
	}
}

func TestDeleteStaleAgentCRDsRequeuesOnError(t *testing.T) {
	for _, externalNodeEnabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("externalNode=%t", externalNodeEnabled), func(t *testing.T) {
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: "stale-node", UID: "report1", ResourceVersion: "10"},
			}
			controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
			t.Cleanup(controller.controllerMonitor.queue.ShutDown)
			controller.controllerMonitor.externalNodeEnabled = externalNodeEnabled
			failed := false
			controller.crdClient.PrependReactor("delete", "antreaagentinfos", func(cgtesting.Action) (bool, runtime.Object, error) {
				if failed {
					return false, nil, nil
				}
				failed = true
				return true, nil, errors.New("temporary API failure")
			})
			controller.controllerMonitor.deleteStaleAgentCRDs()
			assert.True(t, failed)
			assert.Equal(t, 1, controller.controllerMonitor.queue.NumRequeues(report.Name))
			require.NoError(t, controller.controllerMonitor.syncAgentInfo(report.Name))
			_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(
				context.Background(), report.Name, metav1.GetOptions{})
			assert.True(t, errortesting.IsNotFound(err))
		})
	}
}

func TestStaleAgentRetryPreservesExternalNode(t *testing.T) {
	report := &v1beta1.AntreaAgentInfo{ObjectMeta: metav1.ObjectMeta{Name: "external-node"}}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
	t.Cleanup(controller.controllerMonitor.queue.ShutDown)
	require.NoError(t, controller.crdInformerFactory.Crd().V1alpha1().ExternalNodes().Informer().GetIndexer().Add(
		&v1alpha1.ExternalNode{ObjectMeta: metav1.ObjectMeta{Name: report.Name, Namespace: "ns1"}}))
	require.NoError(t, controller.controllerMonitor.syncAgentInfo(report.Name))
	_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(
		context.Background(), report.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Zero(t, controller.controllerMonitor.queue.Len())
}

func TestStaleAgentRetryConvergesAfterExternalNodeCreation(t *testing.T) {
	for _, removeOwner := range []bool{false, true} {
		t.Run(fmt.Sprintf("removeOwner=%t", removeOwner), func(t *testing.T) {
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: "external-node", UID: "report1", ResourceVersion: "10"},
			}
			controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
			monitor := controller.controllerMonitor
			t.Cleanup(monitor.queue.ShutDown)
			externalNode := &v1alpha1.ExternalNode{
				ObjectMeta: metav1.ObjectMeta{Name: report.Name, Namespace: "ns1"},
			}
			enqueued := false
			controller.crdClient.PrependReactor("delete", "antreaagentinfos", func(cgtesting.Action) (bool, runtime.Object, error) {
				if !enqueued {
					enqueued = true
					// The ExternalNode arrives while deletion is in flight.
					// Because both Node and ExternalNode share one workqueue keyed by name,
					// enqueueExternalNode marks the key dirty instead of running concurrently.
					require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Add(externalNode))
					monitor.enqueueExternalNode(externalNode)
				}
				return false, nil, nil
			})
			monitor.queue.Add(report.Name)
			require.True(t, monitor.processNextWorkItem())
			_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(
				context.Background(), report.Name, metav1.GetOptions{})
			require.True(t, errortesting.IsNotFound(err), "stale report must be deleted before recreating")
			require.Equal(t, 1, monitor.queue.Len(), "dirty key must be re-queued after Done")
			if removeOwner {
				require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Delete(externalNode))
			}
			require.True(t, monitor.processNextWorkItem())
			_, err = controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(
				context.Background(), report.Name, metav1.GetOptions{})
			if removeOwner {
				assert.True(t, errortesting.IsNotFound(err), "A deleted owner must not leave an orphan report")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestCreateAgentCRD(t *testing.T) {
	ctx := context.Background()
	testAgentCRD := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "testAgentCRD",
			ResourceVersion: "",
			Generation:      0,
		},
		NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
			NetworkPolicyNum:  0,
			AddressGroupNum:   0,
			AppliedToGroupNum: 0,
		},
	}
	tc := []struct {
		name             string
		existingAgentCRD *v1beta1.AntreaAgentInfo
		prepareReactor   func(clientset *fakeclientset.Clientset)
		expectedAgentCRD *v1beta1.AntreaAgentInfo
		expectedError    string
	}{
		{
			name:             "created CRD AntreaAgentInfo with given name successfully",
			prepareReactor:   func(clientset *fakeclientset.Clientset) {},
			expectedAgentCRD: testAgentCRD,
			expectedError:    "",
		},
		{
			name:             "no-ops when the CRD AntreaAgentInfo with given name already exists",
			prepareReactor:   func(clientset *fakeclientset.Clientset) {},
			existingAgentCRD: testAgentCRD,
			expectedAgentCRD: testAgentCRD,
			expectedError:    "",
		},
		{
			name: "fail to create CRD AntreaAgentInfo with given name due to error",
			prepareReactor: func(clientset *fakeclientset.Clientset) {
				clientset.PrependReactor("create", "antreaagentinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
					return true, &v1beta1.AntreaAgentInfo{}, errors.New("error creating agent crd as crd already exists")
				})
			},
			existingAgentCRD: testAgentCRD,
			expectedError:    "error creating agent crd as crd already exists",
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			clientset := fakeclientset.NewSimpleClientset()
			if tt.existingAgentCRD != nil {
				clientset = fakeclientset.NewSimpleClientset(tt.existingAgentCRD)
			}
			tt.prepareReactor(clientset)
			controller := newControllerMonitor(clientset)
			stopCh := make(chan struct{})
			initController(controller, stopCh)
			defer close(stopCh)
			err := controller.controllerMonitor.createAgentCRD("testAgentCRD")
			if tt.expectedError != "" {
				assert.EqualError(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
				crd, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, tt.expectedAgentCRD.Name, metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, tt.expectedAgentCRD, crd)
			}
		})
	}
}

func TestDeleteStaleAgentCRD(t *testing.T) {
	ctx := context.Background()
	tc := []struct {
		name                 string
		agentCRDs            []string
		existingExternalNode *v1alpha1.ExternalNode
		prepareReactor       func(clientset *fakeclientset.Clientset)
		expectedError        string
		remainingAgentCRDs   []string
	}{
		{
			name:               "No external Nodes present",
			agentCRDs:          []string{"testAgentCRD1", "testAgentCRD2", "testAgentCRD3", "testAgentCRD4"},
			prepareReactor:     func(clientset *fakeclientset.Clientset) {},
			remainingAgentCRDs: []string{},
		},
		{
			name: "No Agent CRDs present",
			prepareReactor: func(clientset *fakeclientset.Clientset) {
				clientset.PrependReactor("list", "antreaagentinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
					return true, &v1beta1.AntreaAgentInfoList{}, errors.New("error getting agent crds")
				})
			},
			expectedError: "error getting agent crds",
		},
		{
			name:      "Both Agent CRDs and external Node present",
			agentCRDs: []string{"testAgentCRD1", "testAgentCRD2"},
			existingExternalNode: &v1alpha1.ExternalNode{ObjectMeta: metav1.ObjectMeta{
				Name:      "testAgentCRD1",
				Namespace: "ns1",
				Labels:    map[string]string{"en": "vm2"},
			},
			},
			prepareReactor:     func(clientset *fakeclientset.Clientset) {},
			remainingAgentCRDs: []string{"testAgentCRD1"},
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			clientset := fakeclientset.NewSimpleClientset()
			if tt.existingExternalNode != nil {
				clientset = fakeclientset.NewSimpleClientset(tt.existingExternalNode)
			}
			clientset.Resources = []*metav1.APIResourceList{
				{
					GroupVersion: v1beta1.SchemeGroupVersion.String(),
					APIResources: []metav1.APIResource{{Name: agentInfoResourceKind}},
				},
			}
			tt.prepareReactor(clientset)
			controller := newControllerMonitor(clientset)
			stopCh := make(chan struct{})
			initController(controller, stopCh)
			defer close(stopCh)
			controller.controllerMonitor.externalNodeEnabled = true
			for _, crd := range tt.agentCRDs {
				agentCRD := new(v1beta1.AntreaAgentInfo)
				agentCRD.Name = crd
				agentCRD.ResourceVersion = "0"
				_, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Create(ctx, agentCRD, metav1.CreateOptions{})
				assert.NoError(t, err)
			}
			controller.controllerMonitor.deleteStaleAgentCRDs()
			crds, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().List(ctx, metav1.ListOptions{ResourceVersion: "0"})
			if tt.expectedError != "" {
				assert.EqualError(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
				remainingAgentCRDs := []string{}
				for _, crd := range crds.Items {
					remainingAgentCRDs = append(remainingAgentCRDs, crd.Name)
				}
				assert.Equal(t, tt.remainingAgentCRDs, remainingAgentCRDs)
			}
		})
	}
}

func TestSyncControllerCRD(t *testing.T) {
	ctx := context.Background()
	crdName := v1beta1.AntreaControllerInfoResourceName
	existingCRD := &v1beta1.AntreaControllerInfo{
		ObjectMeta: metav1.ObjectMeta{
			Name: crdName,
		},
		NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
			NetworkPolicyNum: 1,
		},
		APIPort: 0,
	}
	partiallyUpdatedCRD := &v1beta1.AntreaControllerInfo{
		ObjectMeta: metav1.ObjectMeta{
			Name: crdName,
		},
		NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
			NetworkPolicyNum: 0,
		},
		APIPort: 0,
	}
	entirelyUpdatedCRD := &v1beta1.AntreaControllerInfo{
		ObjectMeta: metav1.ObjectMeta{
			Name: crdName,
		},
		NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
			NetworkPolicyNum: 0,
		},
		APIPort: 10349,
	}
	newCRD := &v1beta1.AntreaControllerInfo{
		ObjectMeta: metav1.ObjectMeta{
			Name: crdName,
		},
		Version: "UNKNOWN",
		NodeRef: v1.ObjectReference{
			Kind: "Node",
		},
		ServiceRef: v1.ObjectReference{
			Kind: "Service",
			Name: "antrea",
		},
		NetworkPolicyControllerInfo: v1beta1.NetworkPolicyControllerInfo{
			NetworkPolicyNum:  0,
			AddressGroupNum:   0,
			AppliedToGroupNum: 0,
		},
		APIPort: 10349,
	}
	t.Run("partial update-success", func(t *testing.T) {
		clientset := fakeclientset.NewSimpleClientset(existingCRD)
		controller := newControllerMonitor(clientset)
		stopCh := make(chan struct{})
		initController(controller, stopCh)
		defer close(stopCh)
		controller.controllerMonitor.controllerCRD = existingCRD
		controller.controllerMonitor.syncControllerCRD()
		crd, err := controller.controllerMonitor.client.CrdV1beta1().AntreaControllerInfos().Get(ctx, crdName, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, partiallyUpdatedCRD.NetworkPolicyControllerInfo.NetworkPolicyNum, crd.NetworkPolicyControllerInfo.NetworkPolicyNum)
	})
	t.Run("partial update-failure", func(t *testing.T) {
		clientset := fakeclientset.NewSimpleClientset(existingCRD)
		clientset.PrependReactor("update", "antreacontrollerinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
			return true, &v1beta1.AntreaControllerInfo{}, errors.New("error updating controller crd")
		})
		controller := newControllerMonitor(clientset)
		stopCh := make(chan struct{})
		initController(controller, stopCh)
		defer close(stopCh)
		controller.controllerMonitor.controllerCRD = existingCRD
		controller.controllerMonitor.syncControllerCRD()
		assert.Nil(t, controller.controllerMonitor.controllerCRD)
	})
	t.Run("get-failure", func(t *testing.T) {
		clientset := fakeclientset.NewSimpleClientset()
		clientset.PrependReactor("get", "antreacontrollerinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
			return true, &v1beta1.AntreaControllerInfo{}, errors.New("error getting controller crd")
		})
		controller := newControllerMonitor(clientset)
		stopCh := make(chan struct{})
		initController(controller, stopCh)
		defer close(stopCh)
		controller.controllerMonitor.syncControllerCRD()
		assert.Nil(t, controller.controllerMonitor.controllerCRD)
	})
	t.Run("create-success", func(t *testing.T) {
		clientset := fakeclientset.NewSimpleClientset()
		controller := newControllerMonitor(clientset)
		stopCh := make(chan struct{})
		initController(controller, stopCh)
		defer close(stopCh)
		controller.controllerMonitor.querier.GetControllerInfo(newCRD, false)
		controller.controllerMonitor.syncControllerCRD()
		crd, err := controller.controllerMonitor.client.CrdV1beta1().AntreaControllerInfos().Get(ctx, crdName, metav1.GetOptions{})
		newCRD.ControllerConditions[0].LastHeartbeatTime.Time = crd.ControllerConditions[0].LastHeartbeatTime.Time
		require.NoError(t, err)
		assert.Equal(t, newCRD, crd)
	})
	t.Run("create-failure", func(t *testing.T) {
		clientset := fakeclientset.NewSimpleClientset()
		clientset.PrependReactor("create", "antreacontrollerinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
			return true, &v1beta1.AntreaControllerInfo{}, errors.New("error in creating controller crd")
		})
		controller := newControllerMonitor(clientset)
		stopCh := make(chan struct{})
		initController(controller, stopCh)
		defer close(stopCh)
		controller.controllerMonitor.syncControllerCRD()
		assert.Nil(t, controller.controllerMonitor.controllerCRD)
	})
	t.Run("entire update-success", func(t *testing.T) {
		clientset := fakeclientset.NewSimpleClientset(existingCRD)
		controller := newControllerMonitor(clientset)
		stopCh := make(chan struct{})
		initController(controller, stopCh)
		defer close(stopCh)
		controller.controllerMonitor.syncControllerCRD()
		crd, err := controller.controllerMonitor.client.CrdV1beta1().AntreaControllerInfos().Get(ctx, crdName, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, entirelyUpdatedCRD.APIPort, crd.APIPort)
	})
	t.Run("entire update-failure", func(t *testing.T) {
		clientset := fakeclientset.NewSimpleClientset(existingCRD)
		clientset.PrependReactor("update", "antreacontrollerinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
			return true, &v1beta1.AntreaControllerInfo{}, errors.New("error updating controller crd")
		})
		controller := newControllerMonitor(clientset)
		stopCh := make(chan struct{})
		initController(controller, stopCh)
		defer close(stopCh)
		controller.controllerMonitor.syncControllerCRD()
		assert.Nil(t, controller.controllerMonitor.controllerCRD)
	})
}

func TestEnqueueNode(t *testing.T) {
	node := &v1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "TestNode",
			Labels: map[string]string{"en": "vm2"},
		},
	}
	clientset := fakeclientset.NewSimpleClientset()
	controller := newControllerMonitor(clientset)
	t.Cleanup(controller.controllerMonitor.queue.ShutDown)
	controller.controllerMonitor.enqueueNode(node)
	key, _ := controller.controllerMonitor.queue.Get()
	assert.Equal(t, node.Name, key)
	controller.controllerMonitor.queue.Done(key)
}

func TestEnqueueExternalNode(t *testing.T) {
	externalNode := &v1alpha1.ExternalNode{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "TestExternalNode",
			Namespace: "ns1",
			Labels:    map[string]string{"en": "vm2"},
		},
	}
	clientset := fakeclientset.NewSimpleClientset()
	controller := newControllerMonitor(clientset)
	t.Cleanup(controller.controllerMonitor.queue.ShutDown)
	controller.controllerMonitor.enqueueExternalNode(externalNode)
	key, _ := controller.controllerMonitor.queue.Get()
	assert.Equal(t, externalNode.Name, key)
	controller.controllerMonitor.queue.Done(key)
}

func TestAntreaAgentInfoAPIAvailable(t *testing.T) {
	for _, tc := range []struct {
		name         string
		resources    []*metav1.APIResourceList
		expectResult bool
	}{
		{
			name: "AntreaAgentInfo API unavailable",
			resources: []*metav1.APIResourceList{
				{
					GroupVersion: v1beta1.SchemeGroupVersion.String(),
				},
			},
			expectResult: false,
		}, {
			name: "AntreaAgentInfo API available",
			resources: []*metav1.APIResourceList{
				{
					GroupVersion: v1beta1.SchemeGroupVersion.String(),
					APIResources: []metav1.APIResource{{Kind: agentInfoResourceKind}},
				},
			},
			expectResult: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientset := fakeclientset.NewSimpleClientset()
			clientset.Resources = tc.resources
			c := &controllerMonitor{client: clientset}
			stopCh := make(chan struct{})
			assert.Equal(t, tc.expectResult, c.antreaAgentInfoAPIAvailable(stopCh))
		})
	}
}

func TestSyncDeletedOwnerPreservesSurvivingSameNameOwnerReport(t *testing.T) {
	ctx := context.Background()
	const name = "shared-node"
	for _, tt := range []struct {
		name                  string
		survivingNode         *v1.Node
		survivingExternalNode *v1alpha1.ExternalNode
	}{
		{
			name:                  "Node deleted with surviving ExternalNode",
			survivingExternalNode: &v1alpha1.ExternalNode{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "vm-ns"}},
		},
		{
			name:          "ExternalNode deleted with surviving Node",
			survivingNode: &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "node-uid"}},
		},
		{
			name:                  "ExternalNode deleted with surviving ExternalNode in another namespace",
			survivingExternalNode: &v1alpha1.ExternalNode{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "second"}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: name, UID: "report-uid", ResourceVersion: "10"},
			}
			controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
			monitor := controller.controllerMonitor
			t.Cleanup(monitor.queue.ShutDown)
			if tt.survivingNode != nil {
				require.NoError(t, monitor.nodeInformer.Informer().GetIndexer().Add(tt.survivingNode))
			}
			if tt.survivingExternalNode != nil {
				require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Add(tt.survivingExternalNode))
			}
			controller.client.ClearActions()
			controller.crdClient.ClearActions()
			monitor.queue.Add(name)
			require.True(t, monitor.processNextWorkItem())
			actual, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, report, actual)
			assert.Empty(t, controller.client.Actions(), "surviving owner in cache must not query Node apiserver")
			assert.Zero(t, monitor.queue.Len())
		})
	}
}

func TestSyncDeletedExternalNodeDoesNotRequeueAbsentOwners(t *testing.T) {
	ctx := context.Background()
	const name = "vm-only"
	report := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: "report-uid", ResourceVersion: "10"},
		NodeRef:    v1.ObjectReference{Kind: "Node", Name: name},
	}
	deletedEN := &v1alpha1.ExternalNode{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "vm-ns"}}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
	monitor := controller.controllerMonitor
	t.Cleanup(monitor.queue.ShutDown)
	monitor.enqueueExternalNode(deletedEN)
	require.True(t, monitor.processNextWorkItem())
	_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, name, metav1.GetOptions{})
	assert.True(t, errortesting.IsNotFound(err))
	assert.Zero(t, monitor.queue.Len())
}
