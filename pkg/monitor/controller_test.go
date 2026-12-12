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
	controllerMonitor := NewControllerMonitor(crdClient, client.CoreV1().Nodes(), nodeInformer, externalNodeInformer, controllerQuerier, externalNodeEnabled)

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

func TestSyncExternalNode(t *testing.T) {
	ctx := context.Background()
	en := &v1alpha1.ExternalNode{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "TestExternalNode",
			Namespace: "ns1",
			Labels:    map[string]string{"en": "vm2"},
		},
	}
	tc := []struct {
		name                 string
		key                  string
		existingExternalNode *v1alpha1.ExternalNode
		expectedAgentCR      *v1beta1.AntreaAgentInfo
		expectedError        string
	}{
		{
			name:          "Invalid key format",
			key:           "namespace/name/error",
			expectedError: "unexpected key format: \"namespace/name/error\"",
		},
		{
			name:          "Key does not exist",
			key:           "default/vm2-e8be5",
			expectedError: "",
		},
		{
			name:                 "Key exists",
			key:                  "ns1/TestExternalNode",
			existingExternalNode: en,
			expectedAgentCR: &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{
					Name: "TestExternalNode",
				},
			},
			expectedError: "",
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
			stopCh := make(chan struct{})
			initController(controller, stopCh)
			defer close(stopCh)
			err := controller.controllerMonitor.syncExternalNode(tt.key)
			if tt.expectedError != "" {
				assert.EqualError(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
				if tt.expectedAgentCR == nil {
					_, name, _ := splitKeyFunc(tt.key)
					_, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, name, metav1.GetOptions{})
					assert.True(t, errortesting.IsNotFound(err))
				} else {
					crd, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, tt.expectedAgentCR.Name, metav1.GetOptions{})
					require.NoError(t, err)
					assert.Equal(t, tt.expectedAgentCR, crd)
				}
			}
		})
	}
}

func TestSyncNode(t *testing.T) {
	ctx := context.Background()
	node := &v1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "TestNode",
			Labels: map[string]string{"en": "vm2"},
		},
	}
	tc := []struct {
		name             string
		key              string
		existingNode     *v1.Node
		expectedAgentCRD *v1beta1.AntreaAgentInfo
		expectedError    string
	}{
		{
			name:          "Invalid key format",
			key:           "namespace/name/error",
			expectedError: "unexpected key format: \"namespace/name/error\"",
		},
		{
			name:          "Key does not exist",
			key:           "default/vm2-e8be5",
			expectedError: "",
		},
		{
			name:         "Key exists",
			key:          "default/TestNode",
			existingNode: node,
			expectedAgentCRD: &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{
					Name: "TestNode",
				},
			},
			expectedError: "",
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			clientset := fakeclientset.NewSimpleClientset()
			clientset.Resources = []*metav1.APIResourceList{
				{
					GroupVersion: v1beta1.SchemeGroupVersion.String(),
					APIResources: []metav1.APIResource{{Name: agentInfoResourceKind}},
				},
			}
			controller := newControllerMonitor(clientset)
			if tt.existingNode != nil {
				controller.client = fake.NewSimpleClientset(node)
				controller.controllerMonitor.nodeClient = controller.client.CoreV1().Nodes()
				controller.informerFactory = informers.NewSharedInformerFactory(controller.client, informerDefaultResync)
				controller.controllerMonitor.nodeInformer = controller.informerFactory.Core().V1().Nodes()
				controller.controllerMonitor.nodeLister = controller.controllerMonitor.nodeInformer.Lister()
			}
			stopCh := make(chan struct{})
			initController(controller, stopCh)
			defer close(stopCh)
			err := controller.controllerMonitor.syncNode(tt.key)
			if tt.expectedError != "" {
				assert.EqualError(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
				if tt.expectedAgentCRD == nil {
					_, name, _ := splitKeyFunc(tt.key)
					_, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, name, metav1.GetOptions{})
					assert.True(t, errortesting.IsNotFound(err))
				} else {
					crd, err := controller.controllerMonitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, tt.expectedAgentCRD.Name, metav1.GetOptions{})
					require.NoError(t, err)
					assert.Equal(t, tt.expectedAgentCRD, crd)
				}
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
		expectedDeleted  bool
		expectedError    string
	}{
		{
			name:             "deleted CRD AntreaAgentInfo with given name successfully",
			prepareReactor:   func(clientset *fakeclientset.Clientset) {},
			existingAgentCRD: testAgentCRD,
			expectedDeleted:  true,
			expectedError:    "",
		},
		{
			name:            "no-ops when the CRD AntreaAgentInfo with given name does not exist",
			prepareReactor:  func(clientset *fakeclientset.Clientset) {},
			expectedDeleted: false,
			expectedError:   "",
		},
		{
			name:             "fail to delete CRD AntreaAgentInfo with given name due to error",
			existingAgentCRD: testAgentCRD,
			prepareReactor: func(clientset *fakeclientset.Clientset) {
				clientset.PrependReactor("delete", "antreaagentinfos", func(action cgtesting.Action) (handled bool, ret runtime.Object, err error) {
					return true, &v1beta1.AntreaAgentInfo{}, errors.New("error deleting agent crd")
				})
			},
			expectedDeleted: false,
			expectedError:   "error deleting agent crd",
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
			deleted, err := controller.controllerMonitor.deleteAgentCRD("testAgentCRD")
			assert.Equal(t, tt.expectedDeleted, deleted)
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

func TestAgentCRDSurvivesStaleNodeCache(t *testing.T) {
	for _, startup := range []bool{false, true} {
		name := "node-event"
		if startup {
			name = "startup-cleanup"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: "node1", UID: "report1", ResourceVersion: "10"},
			}
			controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
			t.Cleanup(controller.controllerMonitor.nodeQueue.ShutDown)
			t.Cleanup(controller.controllerMonitor.externalNodeQueue.ShutDown)
			_, err := controller.client.CoreV1().Nodes().Create(ctx, &v1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: report.Name},
			}, metav1.CreateOptions{})
			require.NoError(t, err)
			// Leave informers stopped to model a Node recreation not yet reflected in the cache.
			if startup {
				controller.controllerMonitor.deleteStaleAgentCRDs()
			} else {
				require.NoError(t, controller.controllerMonitor.syncNode(report.Name))
			}
			actual, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, report.Name, metav1.GetOptions{})
			require.NoError(t, err, "a live Node must retain its durable status report")
			assert.Equal(t, report, actual)
		})
	}
}

func TestDeleteAgentCRDChecksNodeBeforeDelete(t *testing.T) {
	for _, tt := range []struct {
		name      string
		nodeError error
	}{
		{name: "absent Node"},
		{name: "Node API unavailable", nodeError: errors.New("Node API unavailable")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: "node1", UID: "report1", ResourceVersion: "10"},
			}
			controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
			t.Cleanup(controller.controllerMonitor.nodeQueue.ShutDown)
			t.Cleanup(controller.controllerMonitor.externalNodeQueue.ShutDown)
			if tt.nodeError != nil {
				controller.client.PrependReactor("get", "nodes", func(action cgtesting.Action) (bool, runtime.Object, error) {
					return true, nil, tt.nodeError
				})
			}
			controller.crdClient.PrependReactor("delete", "antreaagentinfos", func(action cgtesting.Action) (bool, runtime.Object, error) {
				options := action.(cgtesting.DeleteAction).GetDeleteOptions()
				require.NotNil(t, options.Preconditions)
				assert.Equal(t, &report.UID, options.Preconditions.UID)
				assert.Equal(t, &report.ResourceVersion, options.Preconditions.ResourceVersion)
				return false, nil, nil
			})
			deleted, err := controller.controllerMonitor.deleteAgentCRD(report.Name)
			if tt.nodeError != nil {
				assert.False(t, deleted)
				require.ErrorIs(t, err, tt.nodeError)
				actual, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, report.Name, metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, report, actual)
			} else {
				assert.True(t, deleted)
				require.NoError(t, err)
				_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, report.Name, metav1.GetOptions{})
				assert.True(t, errortesting.IsNotFound(err))
			}
		})
	}
}

func TestDeleteAgentCRDPreservesConcurrentStatusPublication(t *testing.T) {
	for _, recreate := range []bool{false, true} {
		name := "updated report"
		if recreate {
			name = "recreated report"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: "node1", UID: "report1", ResourceVersion: "10"},
			}
			controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
			t.Cleanup(controller.controllerMonitor.nodeQueue.ShutDown)
			t.Cleanup(controller.controllerMonitor.externalNodeQueue.ShutDown)
			replacement := report.DeepCopy()
			replacement.ResourceVersion = "11"
			if recreate {
				replacement.UID = "report2"
				// Keep the version equal to isolate protection provided by the UID precondition.
				replacement.ResourceVersion = report.ResourceVersion
			}
			resource := v1beta1.SchemeGroupVersion.WithResource("antreaagentinfos")
			controller.client.PrependReactor("get", "nodes", func(action cgtesting.Action) (bool, runtime.Object, error) {
				// Publish after the Node read has observed absence, before it returns to the monitor.
				require.NoError(t, controller.crdClient.Tracker().Update(resource, replacement, ""))
				return true, nil, errortesting.NewNotFound(v1.Resource("nodes"), report.Name)
			})
			// The fake client does not enforce server-side deletion preconditions.
			controller.crdClient.PrependReactor("delete", "antreaagentinfos", func(action cgtesting.Action) (bool, runtime.Object, error) {
				options := action.(cgtesting.DeleteAction).GetDeleteOptions()
				current, err := controller.crdClient.Tracker().Get(resource, "", report.Name)
				require.NoError(t, err)
				actual := current.(*v1beta1.AntreaAgentInfo)
				if p := options.Preconditions; p != nil &&
					((p.UID != nil && *p.UID != actual.UID) ||
						(p.ResourceVersion != nil && *p.ResourceVersion != actual.ResourceVersion)) {
					return true, nil, errortesting.NewConflict(resource.GroupResource(), report.Name, errors.New("precondition failed"))
				}
				return false, nil, nil
			})
			deleted, err := controller.controllerMonitor.deleteAgentCRD(report.Name)
			assert.False(t, deleted)
			require.True(t, errortesting.IsConflict(err), "concurrent publication must reject deletion, got %v", err)
			actual, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, report.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, replacement, actual)
		})
	}
}

func TestDeleteStaleAgentCRDsRequeuesOnError(t *testing.T) {
	for _, externalNodeEnabled := range []bool{false, true} {
		for _, conflict := range []bool{false, true} {
			t.Run(fmt.Sprintf("externalNode=%t/conflict=%t", externalNodeEnabled, conflict), func(t *testing.T) {
				report := &v1beta1.AntreaAgentInfo{
					ObjectMeta: metav1.ObjectMeta{Name: "stale-node", UID: "report1", ResourceVersion: "10"},
				}
				controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
				t.Cleanup(controller.controllerMonitor.nodeQueue.ShutDown)
				t.Cleanup(controller.controllerMonitor.externalNodeQueue.ShutDown)
				controller.controllerMonitor.externalNodeEnabled = externalNodeEnabled
				failed := false
				if conflict {
					controller.crdClient.PrependReactor("delete", "antreaagentinfos", func(cgtesting.Action) (bool, runtime.Object, error) {
						if failed {
							return false, nil, nil
						}
						failed = true
						return true, nil, errortesting.NewConflict(v1beta1.Resource("antreaagentinfos"), report.Name,
							errors.New("heartbeat changed resourceVersion"))
					})
				} else {
					controller.client.PrependReactor("get", "nodes", func(cgtesting.Action) (bool, runtime.Object, error) {
						if failed {
							return false, nil, nil
						}
						failed = true
						return true, nil, errors.New("temporary Node API failure")
					})
				}
				controller.controllerMonitor.deleteStaleAgentCRDs()
				assert.True(t, failed)
				assert.Equal(t, 1, controller.controllerMonitor.nodeQueue.NumRequeues(report.Name))
				require.NoError(t, controller.controllerMonitor.syncNode(report.Name))
				_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(
					context.Background(), report.Name, metav1.GetOptions{})
				assert.True(t, errortesting.IsNotFound(err))
			})
		}
	}
}

func TestStaleAgentRetryPreservesExternalNode(t *testing.T) {
	report := &v1beta1.AntreaAgentInfo{ObjectMeta: metav1.ObjectMeta{Name: "external-node"}}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
	t.Cleanup(controller.controllerMonitor.nodeQueue.ShutDown)
	t.Cleanup(controller.controllerMonitor.externalNodeQueue.ShutDown)
	require.NoError(t, controller.crdInformerFactory.Crd().V1alpha1().ExternalNodes().Informer().GetIndexer().Add(
		&v1alpha1.ExternalNode{ObjectMeta: metav1.ObjectMeta{Name: report.Name, Namespace: "ns1"}}))
	require.NoError(t, controller.controllerMonitor.syncNode(report.Name))
	_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(
		context.Background(), report.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Zero(t, controller.controllerMonitor.nodeQueue.Len())
	assert.Zero(t, controller.controllerMonitor.externalNodeQueue.Len())
}

func TestStaleAgentRetryConvergesAfterExternalNodeCreation(t *testing.T) {
	for _, removeOwner := range []bool{false, true} {
		t.Run(fmt.Sprintf("removeOwner=%t", removeOwner), func(t *testing.T) {
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: "external-node", UID: "report1", ResourceVersion: "10"},
				NodeRef:    v1.ObjectReference{Kind: "Node", Name: "external-node", UID: "deleted-node-uid"},
			}
			controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
			monitor := controller.controllerMonitor
			t.Cleanup(monitor.nodeQueue.ShutDown)
			t.Cleanup(monitor.externalNodeQueue.ShutDown)
			externalNode := &v1alpha1.ExternalNode{
				ObjectMeta: metav1.ObjectMeta{Name: report.Name, Namespace: "ns1"},
			}
			controller.client.PrependReactor("get", "nodes", func(cgtesting.Action) (bool, runtime.Object, error) {
				// The ExternalNode arrives while the owner lookup is in flight.
				require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Add(externalNode))
				require.NoError(t, monitor.syncExternalNode("ns1/"+report.Name))
				return true, nil, errortesting.NewNotFound(v1.Resource("nodes"), report.Name)
			})
			monitor.nodeQueue.Add(report.Name)
			require.True(t, monitor.processNextNodeWorkItem())
			_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(
				context.Background(), report.Name, metav1.GetOptions{})
			require.True(t, errortesting.IsNotFound(err), "Only the ExternalNode worker may recreate its report")
			require.Equal(t, 1, monitor.externalNodeQueue.Len(), "Cleanup must requeue the new owner")
			if removeOwner {
				require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Delete(externalNode))
			}
			require.True(t, monitor.processNextExternalNodeWorkItem())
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
			Name:      "TestNode",
			Namespace: "ns1",
			Labels:    map[string]string{"en": "vm2"},
		},
	}
	clientset := fakeclientset.NewSimpleClientset()
	controller := newControllerMonitor(clientset)
	controller.controllerMonitor.enqueueNode(node)
	expectedkey, _ := keyFunc(node)
	key, _ := controller.controllerMonitor.nodeQueue.Get()
	assert.Equal(t, expectedkey, key)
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
	controller.controllerMonitor.enqueueExternalNode(externalNode)
	expectedkey, _ := keyFunc(externalNode)
	key, _ := controller.controllerMonitor.externalNodeQueue.Get()
	assert.Equal(t, expectedkey, key)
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

func TestDeleteAgentCRDOwnerIdentity(t *testing.T) {
	ctx := context.Background()
	node := &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: "shared-name", UID: "node-uid"}}
	externalNode := &v1alpha1.ExternalNode{
		ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: "vm-ns", UID: "external-uid"},
	}
	for _, tt := range []struct {
		name                 string
		ref                  v1.ObjectReference
		node                 *v1.Node
		externalNode         *v1alpha1.ExternalNode
		externalNodeDisabled bool
		apiError             bool
		externalNodeAPIError bool
		preserve             bool
	}{
		{
			name:     "live Node owner",
			ref:      v1.ObjectReference{Kind: "Node", Name: node.Name, UID: node.UID},
			node:     node,
			preserve: true,
		},
		{
			name:         "deleted Node owner with same-name ExternalNode",
			ref:          v1.ObjectReference{Kind: "Node", Name: node.Name, UID: node.UID},
			externalNode: externalNode,
		},
		{
			name: "recreated Node owner",
			ref:  v1.ObjectReference{Kind: "Node", Name: node.Name, UID: "old-node-uid"},
			node: node,
		},
		{
			name:         "live ExternalNode owner",
			ref:          v1.ObjectReference{Kind: "ExternalNode", Namespace: externalNode.Namespace, Name: node.Name, UID: externalNode.UID},
			externalNode: externalNode,
			preserve:     true,
		},
		{
			name: "deleted ExternalNode with same-name Node",
			ref:  v1.ObjectReference{Kind: "ExternalNode", Namespace: externalNode.Namespace, Name: node.Name, UID: externalNode.UID},
			node: node,
		},
		{
			name:         "recreated ExternalNode owner",
			ref:          v1.ObjectReference{Kind: "ExternalNode", Namespace: externalNode.Namespace, Name: node.Name, UID: "old-external-uid"},
			externalNode: externalNode,
		},
		{
			name:         "deleted ExternalNode with same-name ExternalNode in another namespace",
			ref:          v1.ObjectReference{Kind: "ExternalNode", Namespace: "other-ns", Name: node.Name, UID: "old-external-uid"},
			externalNode: externalNode,
		},
		{
			name:                 "ExternalNode with feature disabled",
			ref:                  v1.ObjectReference{Kind: "ExternalNode", Namespace: externalNode.Namespace, Name: node.Name, UID: externalNode.UID},
			externalNode:         externalNode,
			externalNodeDisabled: true,
		},
		{
			name:                 "ExternalNode API failure preserves known owner",
			ref:                  v1.ObjectReference{Kind: "ExternalNode", Namespace: externalNode.Namespace, Name: node.Name, UID: externalNode.UID},
			externalNodeAPIError: true,
			preserve:             true,
		},
		{
			name:     "unknown legacy identity with live Node",
			node:     node,
			preserve: true,
		},
		{
			name:         "legacy ExternalNode report without UID",
			ref:          v1.ObjectReference{Kind: "Node", Name: node.Name},
			externalNode: externalNode,
			preserve:     true,
		},
		{
			name:     "unknown kind with live Node",
			ref:      v1.ObjectReference{Kind: "Other", Name: node.Name, UID: "unknown-uid"},
			node:     node,
			preserve: true,
		},
		{
			name:     "Node API failure preserves known owner",
			ref:      v1.ObjectReference{Kind: "Node", Name: node.Name, UID: node.UID},
			apiError: true,
			preserve: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := &v1beta1.AntreaAgentInfo{
				ObjectMeta: metav1.ObjectMeta{Name: node.Name, UID: "report-uid", ResourceVersion: "10"},
				NodeRef:    tt.ref,
			}
			objects := []runtime.Object{report}
			if tt.externalNode != nil {
				objects = append(objects, tt.externalNode)
			}
			crdClient := fakeclientset.NewSimpleClientset(objects...)
			controller := newControllerMonitor(crdClient)
			t.Cleanup(controller.controllerMonitor.nodeQueue.ShutDown)
			t.Cleanup(controller.controllerMonitor.externalNodeQueue.ShutDown)
			if tt.externalNodeDisabled {
				controller.controllerMonitor.externalNodeEnabled = false
			}
			if tt.externalNode != nil {
				require.NoError(t, controller.controllerMonitor.externalNodeInformer.Informer().GetIndexer().Add(tt.externalNode))
			}
			if tt.node != nil {
				_, err := controller.client.CoreV1().Nodes().Create(ctx, tt.node, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			unavailable := errors.New("owner API unavailable")
			if tt.apiError {
				controller.client.PrependReactor("get", "nodes", func(cgtesting.Action) (bool, runtime.Object, error) {
					return true, nil, unavailable
				})
			}
			if tt.externalNodeAPIError {
				crdClient.PrependReactor("get", "externalnodes", func(cgtesting.Action) (bool, runtime.Object, error) {
					return true, nil, unavailable
				})
			}
			controller.client.ClearActions()
			deleted, err := controller.controllerMonitor.deleteAgentCRD(report.Name)
			assert.Equal(t, !tt.preserve, deleted)
			if tt.ref.Kind == "ExternalNode" {
				assert.Empty(t, controller.client.Actions(), "ExternalNode ref must not query Kubernetes Node API")
			}
			if tt.apiError || tt.externalNodeAPIError {
				require.ErrorIs(t, err, unavailable)
			} else {
				require.NoError(t, err)
			}
			actual, err := crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, report.Name, metav1.GetOptions{})
			if tt.preserve {
				require.NoError(t, err)
				assert.Equal(t, report, actual)
			} else {
				assert.True(t, errortesting.IsNotFound(err), "stale original owner must not be protected by a same-name resource: %v", err)
			}
		})
	}
}

func TestSyncNodeReplacesDeletedOwnerReport(t *testing.T) {
	ctx := context.Background()
	report := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: "reused-name", UID: "report-uid", ResourceVersion: "10"},
		NodeRef:    v1.ObjectReference{Kind: "Node", Name: "reused-name", UID: "deleted-node-uid"},
	}
	externalNode1 := &v1alpha1.ExternalNode{
		ObjectMeta: metav1.ObjectMeta{Name: report.Name, Namespace: "vm-ns-1", UID: "external-uid-1"},
	}
	externalNode2 := &v1alpha1.ExternalNode{
		ObjectMeta: metav1.ObjectMeta{Name: report.Name, Namespace: "vm-ns-2", UID: "external-uid-2"},
	}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report, externalNode1, externalNode2))
	monitor := controller.controllerMonitor
	t.Cleanup(monitor.nodeQueue.ShutDown)
	t.Cleanup(monitor.externalNodeQueue.ShutDown)
	require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Add(externalNode1))
	require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Add(externalNode2))
	require.NoError(t, monitor.syncNode(report.Name))
	assert.Zero(t, monitor.nodeQueue.Len())
	require.Equal(t, 2, monitor.externalNodeQueue.Len(), "cleanup must requeue every surviving ExternalNode")
	// Remove one surviving ExternalNode before processing to verify the remaining one still recovers the report.
	require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Delete(externalNode1))
	for monitor.externalNodeQueue.Len() > 0 {
		require.True(t, monitor.processNextExternalNodeWorkItem())
	}
	current, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, report.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Empty(t, current.NodeRef.UID, "the deleted Node's identity must not survive ExternalNode recovery")
}

func TestExternalNodeDeletionRecoversNodeReport(t *testing.T) {
	ctx := context.Background()
	report := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: "reused-name", UID: "report-uid", ResourceVersion: "10"},
		NodeRef:    v1.ObjectReference{Kind: "Node", Name: "reused-name", UID: "deleted-node-uid"},
	}
	node := &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: report.Name, UID: "node-uid"}}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
	monitor := controller.controllerMonitor
	t.Cleanup(monitor.nodeQueue.ShutDown)
	t.Cleanup(monitor.externalNodeQueue.ShutDown)
	_, err := controller.client.CoreV1().Nodes().Create(ctx, node, metav1.CreateOptions{})
	require.NoError(t, err)
	require.NoError(t, monitor.nodeInformer.Informer().GetIndexer().Add(node))
	require.NoError(t, monitor.syncNode(node.Name))
	require.NoError(t, monitor.syncExternalNode("vm-ns/"+node.Name))
	assert.Zero(t, monitor.externalNodeQueue.Len())
	require.Equal(t, 1, monitor.nodeQueue.Len())
	for monitor.nodeQueue.Len() > 0 {
		require.True(t, monitor.processNextNodeWorkItem())
	}
	current, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, node.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Empty(t, current.NodeRef.UID, "the deleted Node's identity must not survive Node recovery")
}

func TestExternalNodeDeletionRecoversOtherNamespaceExternalNode(t *testing.T) {
	ctx := context.Background()
	report := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: "reused-name", UID: "report-uid", ResourceVersion: "10"},
		NodeRef:    v1.ObjectReference{Kind: "Node", Name: "reused-name", UID: "deleted-node-uid"},
	}
	other := &v1alpha1.ExternalNode{
		ObjectMeta: metav1.ObjectMeta{Name: report.Name, Namespace: "second", UID: "external-uid"},
	}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report, other))
	monitor := controller.controllerMonitor
	t.Cleanup(monitor.nodeQueue.ShutDown)
	t.Cleanup(monitor.externalNodeQueue.ShutDown)
	require.NoError(t, monitor.externalNodeInformer.Informer().GetIndexer().Add(other))
	require.NoError(t, monitor.syncExternalNode("first/"+report.Name))
	assert.Zero(t, monitor.nodeQueue.Len())
	require.Equal(t, 1, monitor.externalNodeQueue.Len())
	for monitor.externalNodeQueue.Len() > 0 {
		require.True(t, monitor.processNextExternalNodeWorkItem())
	}
	current, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, report.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Empty(t, current.NodeRef.UID, "the deleted Node's identity must not survive ExternalNode recovery")
}

func TestSyncDeletedExternalNodePreservesReportInAnotherNamespace(t *testing.T) {
	ctx := context.Background()
	const name = "shared-node"
	report := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		NodeRef:    v1.ObjectReference{Kind: "Node", Name: name},
	}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
	t.Cleanup(controller.controllerMonitor.nodeQueue.ShutDown)
	t.Cleanup(controller.controllerMonitor.externalNodeQueue.ShutDown)
	other := &v1alpha1.ExternalNode{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "second"}}
	require.NoError(t, controller.controllerMonitor.externalNodeInformer.Informer().GetIndexer().Add(other))
	require.NoError(t, controller.controllerMonitor.syncExternalNode("first/"+name))
	actual, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, report, actual)
	assert.Empty(t, controller.client.Actions(), "surviving ExternalNode in cache should preserve CR without a live Node API call")
	assert.Zero(t, controller.controllerMonitor.nodeQueue.Len())
	assert.Zero(t, controller.controllerMonitor.externalNodeQueue.Len())
}

func TestSyncDeletedExternalNodeDoesNotRequeueAbsentOwners(t *testing.T) {
	ctx := context.Background()
	const name = "vm-only"
	report := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: "report-uid", ResourceVersion: "10"},
		NodeRef:    v1.ObjectReference{Kind: "Node", Name: name},
	}
	controller := newControllerMonitor(fakeclientset.NewSimpleClientset(report))
	monitor := controller.controllerMonitor
	t.Cleanup(monitor.nodeQueue.ShutDown)
	t.Cleanup(monitor.externalNodeQueue.ShutDown)
	require.NoError(t, monitor.syncExternalNode("vm-ns/"+name))
	_, err := controller.crdClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, name, metav1.GetOptions{})
	assert.True(t, errortesting.IsNotFound(err))
	assert.Zero(t, monitor.nodeQueue.Len())
	assert.Zero(t, monitor.externalNodeQueue.Len())
}
