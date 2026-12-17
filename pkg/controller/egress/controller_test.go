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
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admv1 "k8s.io/api/admission/v1"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	"antrea.io/antrea/v2/pkg/apis/controlplane"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
	"antrea.io/antrea/v2/pkg/client/clientset/versioned"
	fakeversioned "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	"antrea.io/antrea/v2/pkg/controller/egress/store"
	"antrea.io/antrea/v2/pkg/controller/externalippool"
	"antrea.io/antrea/v2/pkg/controller/grouping"
	"antrea.io/antrea/v2/pkg/util/k8s"
)

var (
	node1 = "node1"
	node2 = "node2"
	node3 = "node3"
	// Fake Pods
	podFoo1                 = newPod("default", "podFoo1", map[string]string{"app": "foo"}, node1, "1.1.1.1", false)
	podFoo2                 = newPod("default", "podFoo2", map[string]string{"app": "foo"}, node2, "1.1.2.1", false)
	podBar1                 = newPod("default", "podBar1", map[string]string{"app": "bar"}, node1, "1.1.1.2", false)
	podFoo1InOtherNamespace = newPod("other", "podFoo1", map[string]string{"app": "foo"}, node1, "1.1.1.3", false)
	podUnscheduled          = newPod("default", "podUnscheduled", map[string]string{"app": "foo"}, "", "", false)
	podNonIP                = newPod("default", "podNonIP", map[string]string{"app": "foo"}, node1, "", false)
	podWithHostNetwork      = newPod("default", "podHostNetwork", map[string]string{"app": "bar"}, node1, "172.16.100.1", true)
	// Fake Namespaces
	nsDefault = newNamespace("default", map[string]string{"company": "default"})
	nsOther   = newNamespace("other", map[string]string{"company": "other"})
	// Fake ExternalIPPools
	eipFoo1 = newExternalIPPool("pool1", "1.1.1.0/24", "", "")
	eipFoo2 = newExternalIPPool("pool2", "", "2.2.2.10", "2.2.2.20")
)

func newEgress(name, egressIP, externalIPPool string, podSelector, namespaceSelector *metav1.LabelSelector, bandwidth *v1beta2.Bandwidth) *v1beta2.Egress {
	egress := &v1beta2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1beta2.EgressSpec{
			AppliedTo: v1beta2.EgressAppliedTo{
				PodSelector:       podSelector,
				NamespaceSelector: namespaceSelector,
			},
			ExternalIPPool: externalIPPool,
			Bandwidth:      bandwidth,
		},
	}
	if egressIP != "" {
		egress.Spec.EgressIPs = []string{egressIP}
	}
	return egress
}

func newExternalIPPool(name, cidr, start, end string) *v1beta2.ExternalIPPool {
	pool := &v1beta2.ExternalIPPool{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
	}
	if len(cidr) > 0 {
		pool.Spec.IPRanges = append(pool.Spec.IPRanges, v1beta2.IPRange{CIDR: cidr})
	}
	if len(start) > 0 && len(end) > 0 {
		pool.Spec.IPRanges = append(pool.Spec.IPRanges, v1beta2.IPRange{Start: start, End: end})
	}
	return pool
}

func newNamespace(name string, labels map[string]string) *v1.Namespace {
	return &v1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
	}
}

func newPod(namespace, name string, labels map[string]string, nodeName string, ip string, hostNetwork bool) *v1.Pod {
	pod := &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			Labels:    labels,
		},
		Spec: v1.PodSpec{
			NodeName:    nodeName,
			HostNetwork: hostNetwork,
		},
	}
	if len(ip) > 0 {
		pod.Status.PodIP = ip
		pod.Status.PodIPs = []v1.PodIP{{IP: ip}}
	}
	return pod
}

type egressController struct {
	*EgressController
	client              kubernetes.Interface
	crdClient           versioned.Interface
	informerFactory     informers.SharedInformerFactory
	crdInformerFactory  crdinformers.SharedInformerFactory
	groupingController  *grouping.GroupEntityController
	externalIPAllocator *externalippool.ExternalIPPoolController
}

// objects is an initial set of K8s objects that is exposed through the client.
func newController(objects, crdObjects []runtime.Object) *egressController {
	client := fake.NewSimpleClientset(objects...)
	crdClient := fakeversioned.NewSimpleClientset(crdObjects...)
	// These reactors are in charge of incrementing Generation for Egress resources, so that
	// changes done through crdClient are not ignored by the EgressController.
	egressUpdateReactor, egressPatchReactor := func() (k8stesting.ReactionFunc, k8stesting.ReactionFunc) {
		// We use a map to ensure different generation counters for different Egress
		// resources. We do not reset the map when a resource is deleted and re-created with
		// the same name as it is not necessary for tests (it could easily be done with
		// delete & create reactors).
		generation := map[string]int64{}
		updateReactor := func(action k8stesting.Action) (handled bool, ret runtime.Object, err error) {
			ua := action.(k8stesting.UpdateAction)
			egress := ua.GetObject().(*v1beta2.Egress)
			generation[egress.Name] += 1
			egress.Generation = generation[egress.Name]
			return false, egress, nil
		}
		patchReactor := func(action k8stesting.Action) (handled bool, ret runtime.Object, err error) {
			pa := action.(k8stesting.PatchActionImpl)
			patchType := pa.GetPatchType()
			// This is the only patch type we support, and the only one used in the
			// Egress controller.
			if patchType != types.MergePatchType {
				return true, nil, fmt.Errorf("unsupported patch type: %v", patchType)
			}
			patch := map[string]interface{}{}
			json.Unmarshal(pa.GetPatch(), &patch)
			name := pa.GetName()
			generation[name] += 1
			metadata, ok := patch["metadata"].(map[string]interface{})
			if !ok {
				metadata = map[string]interface{}{}
				patch["metadata"] = metadata
			}
			metadata["generation"] = generation[name]
			pa.Patch, _ = json.Marshal(patch)
			// Because action is an object and not a pointer, we cannot mutate it
			// directly. So we need the following to apply our updated patch.
			return k8stesting.ObjectReaction(crdClient.Tracker())(pa)
		}
		return updateReactor, patchReactor
	}()
	crdClient.PrependReactor("update", "egresses", egressUpdateReactor)
	crdClient.PrependReactor("patch", "egresses", egressPatchReactor)
	informerFactory := informers.NewSharedInformerFactory(client, resyncPeriod)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, resyncPeriod)
	externalIPAllocator := externalippool.NewExternalIPPoolController(crdClient, crdInformerFactory.Crd().V1beta2().ExternalIPPools())
	egressGroupStore := store.NewEgressGroupStore()
	egressInformer := crdInformerFactory.Crd().V1beta2().Egresses()
	groupEntityIndex := grouping.NewGroupEntityIndex()
	groupingController := grouping.NewGroupEntityController(groupEntityIndex,
		informerFactory.Core().V1().Pods(),
		informerFactory.Core().V1().Namespaces(),
		crdInformerFactory.Crd().V1alpha2().ExternalEntities())
	controller := NewEgressController(
		crdClient, groupEntityIndex, egressInformer, informerFactory.Core().V1().Services(), externalIPAllocator, egressGroupStore)
	return &egressController{
		controller,
		client,
		crdClient,
		informerFactory,
		crdInformerFactory,
		groupingController,
		externalIPAllocator,
	}
}

func TestEgressIndexersRejectUnexpectedObjects(t *testing.T) {
	controller := newController(nil, nil)
	indexers := controller.egressIndexer.GetIndexers()
	for _, name := range []string{externalIPPoolIndex, egressIPIndex} {
		t.Run(name, func(t *testing.T) {
			for _, obj := range []runtime.Object{&v1beta2.ExternalIPPool{}, (*v1beta2.Egress)(nil)} {
				assert.NotPanics(t, func() {
					keys, err := indexers[name](obj)
					assert.Error(t, err)
					assert.Empty(t, keys)
				})
			}
		})
	}
}

func TestAddEgress(t *testing.T) {
	podSucceeded := newPod("default", "succeeded-pod", map[string]string{"app": "foo"}, node1, "1.1.5.1", false)
	podSucceeded.Status.Phase = v1.PodSucceeded
	podFailed := newPod("default", "failed-pod", map[string]string{"app": "foo"}, node1, "1.1.5.2", false)
	podFailed.Status.Phase = v1.PodFailed

	tests := []struct {
		name                 string
		inputEgress          *v1beta2.Egress
		expectedEgressIP     string
		expectedEgressGroups map[string]*controlplane.EgressGroup
	}{
		{
			name: "Egress with podSelector and namespaceSelector",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					AppliedTo: v1beta2.EgressAppliedTo{
						PodSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "foo"},
						},
						NamespaceSelector: &metav1.LabelSelector{
							MatchLabels: nsDefault.Labels,
						},
					},
					EgressIPs: []string{"1.1.1.1"},
				},
			},
			expectedEgressIP: "1.1.1.1",
			expectedEgressGroups: map[string]*controlplane.EgressGroup{
				node1: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo1.Name, Namespace: podFoo1.Namespace}},
						{Pod: &controlplane.PodReference{Name: podNonIP.Name, Namespace: podNonIP.Namespace}},
					},
				},
				node2: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo2.Name, Namespace: podFoo2.Namespace}},
					},
				},
				node3: nil,
			},
		},
		{
			name: "Egress with namespaceSelector",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					AppliedTo: v1beta2.EgressAppliedTo{
						NamespaceSelector: &metav1.LabelSelector{
							MatchLabels: nsDefault.Labels,
						},
					},
					EgressIPs: []string{"1.1.1.1"},
				},
			},
			expectedEgressIP: "1.1.1.1",
			expectedEgressGroups: map[string]*controlplane.EgressGroup{
				node1: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo1.Name, Namespace: podFoo1.Namespace}},
						{Pod: &controlplane.PodReference{Name: podBar1.Name, Namespace: podBar1.Namespace}},
						{Pod: &controlplane.PodReference{Name: podNonIP.Name, Namespace: podNonIP.Namespace}},
					},
				},
				node2: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo2.Name, Namespace: podFoo2.Namespace}},
					},
				},
				node3: nil,
			},
		},
		{
			name: "Egress with podSelector",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					AppliedTo: v1beta2.EgressAppliedTo{
						PodSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "foo"},
						},
					},
					EgressIPs: []string{"1.1.1.1"},
				},
			},
			expectedEgressIP: "1.1.1.1",
			expectedEgressGroups: map[string]*controlplane.EgressGroup{
				node1: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo1.Name, Namespace: podFoo1.Namespace}},
						{Pod: &controlplane.PodReference{Name: podFoo1InOtherNamespace.Name, Namespace: podFoo1InOtherNamespace.Namespace}},
						{Pod: &controlplane.PodReference{Name: podNonIP.Name, Namespace: podNonIP.Namespace}},
					},
				},
				node2: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo2.Name, Namespace: podFoo2.Namespace}},
					},
				},
				node3: nil,
			},
		},
		{
			name: "Egress with podSelector and empty EgressIP",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					AppliedTo: v1beta2.EgressAppliedTo{
						PodSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "foo"},
						},
					},
					EgressIPs:      nil,
					ExternalIPPool: eipFoo1.Name,
				},
			},
			expectedEgressIP: "1.1.1.1",
			expectedEgressGroups: map[string]*controlplane.EgressGroup{
				node1: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo1.Name, Namespace: podFoo1.Namespace}},
						{Pod: &controlplane.PodReference{Name: podFoo1InOtherNamespace.Name, Namespace: podFoo1InOtherNamespace.Namespace}},
						{Pod: &controlplane.PodReference{Name: podNonIP.Name, Namespace: podNonIP.Namespace}},
					},
				},
				node2: {
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					GroupMembers: []controlplane.GroupMember{
						{Pod: &controlplane.PodReference{Name: podFoo2.Name, Namespace: podFoo2.Namespace}},
					},
				},
				node3: nil,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var fakeObjects []runtime.Object
			fakeObjects = append(fakeObjects, nsDefault, nsOther)
			fakeObjects = append(fakeObjects, podFoo1, podFoo2, podBar1, podFoo1InOtherNamespace, podUnscheduled, podNonIP, podWithHostNetwork, podSucceeded, podFailed)
			var fakeCRDObjects []runtime.Object
			fakeCRDObjects = append(fakeCRDObjects, eipFoo1)
			controller := newController(fakeObjects, fakeCRDObjects)
			controller.informerFactory.Start(stopCh)
			controller.crdInformerFactory.Start(stopCh)
			controller.informerFactory.WaitForCacheSync(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.externalIPAllocator.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
			go controller.groupingInterface.Run(stopCh)
			go controller.groupingController.Run(stopCh)
			go controller.Run(stopCh)

			controller.crdClient.CrdV1beta2().Egresses().Create(context.TODO(), tt.inputEgress, metav1.CreateOptions{})

			for nodeName, expectedEgressGroup := range tt.expectedEgressGroups {
				watcher, err := controller.egressGroupStore.Watch(context.TODO(), "", nil, fields.ParseSelectorOrDie(fmt.Sprintf("nodeName=%s", nodeName)))
				require.NoError(t, err)
				gotEgressGroup := func() *controlplane.EgressGroup {
					for {
						select {
						case <-stopCh:
							return nil
						case <-time.After(500 * time.Millisecond):
							return nil
						case event := <-watcher.ResultChan():
							if event.Type == watch.Added {
								return event.Object.(*controlplane.EgressGroup)
							}
						}
					}
				}()

				if expectedEgressGroup == nil {
					assert.Nil(t, gotEgressGroup)
				} else {
					require.NotNil(t, gotEgressGroup)
					assert.Equal(t, expectedEgressGroup.ObjectMeta, gotEgressGroup.ObjectMeta)
					assert.ElementsMatch(t, expectedEgressGroup.GroupMembers, gotEgressGroup.GroupMembers)
				}
			}

			gotEgress, err := controller.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), tt.inputEgress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, tt.expectedEgressIP, singleEgressIPFromSpec(&gotEgress.Spec))
			if gotEgress.Spec.ExternalIPPool != "" && singleEgressIPFromSpec(&gotEgress.Spec) != "" {
				checkExternalIPPoolUsed(t, controller, gotEgress.Spec.ExternalIPPool, 1)
			}
		})
	}
}

func TestAutomaticEgressAllocationWaitsForPool(t *testing.T) {
	for _, tc := range []struct {
		name      string
		emptyPool bool
		family    v1.IPFamily
		cidr      string
		ip        string
	}{
		{name: "missing pool", cidr: "192.0.2.0/24", ip: "192.0.2.1"},
		{name: "empty pool", emptyPool: true, cidr: "192.0.2.0/24", ip: "192.0.2.1"},
		{name: "missing pool with IPv6 selection", family: v1.IPv6Protocol, cidr: "2001:db8::/120", ip: "2001:db8::1"},
		{
			name:      "empty pool with IPv6 selection",
			emptyPool: true,
			family:    v1.IPv6Protocol,
			cidr:      "2001:db8::/120",
			ip:        "2001:db8::1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				egress := newEgress("pending", "", "pool", &metav1.LabelSelector{}, nil, nil)
				if tc.family != "" {
					egress.Spec.IPFamilies = []v1.IPFamily{tc.family}
				}
				objects := []runtime.Object{egress}
				if tc.emptyPool {
					objects = append(objects, newExternalIPPool("pool", "", "", ""))
				}
				controller := newController(nil, objects)
				defer controller.egressGroupStore.Stop()
				stopCh := make(chan struct{})
				defer close(stopCh)
				controller.informerFactory.Start(stopCh)
				controller.crdInformerFactory.Start(stopCh)
				controller.informerFactory.WaitForCacheSync(stopCh)
				controller.crdInformerFactory.WaitForCacheSync(stopCh)
				go controller.externalIPAllocator.Run(stopCh)
				require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
				go controller.groupingInterface.Run(stopCh)
				go controller.groupingController.Run(stopCh)
				go controller.Run(stopCh)

				// Allocation must remain pending without assigning an IP while the Pool is unavailable.
				time.Sleep(time.Minute)
				synctest.Wait()
				stored, err := controller.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
				require.NoError(t, err)
				condition := meta.FindStatusCondition(stored.Status.Conditions, v1beta2.IPAllocated)
				require.NotNil(t, condition)
				assert.Empty(t, stored.Spec.EgressIPs)
				assert.Equal(t, metav1.ConditionFalse, condition.Status)
				assert.Equal(t, "AllocationError", condition.Reason)

				pool := newExternalIPPool("pool", tc.cidr, "", "")
				if tc.emptyPool {
					existing, err := controller.crdClient.CrdV1beta2().ExternalIPPools().Get(context.Background(), pool.Name, metav1.GetOptions{})
					require.NoError(t, err)
					existing.Spec.IPRanges = pool.Spec.IPRanges
					_, err = controller.crdClient.CrdV1beta2().ExternalIPPools().Update(context.Background(), existing, metav1.UpdateOptions{})
					require.NoError(t, err)
				} else {
					_, err := controller.crdClient.CrdV1beta2().ExternalIPPools().Create(context.Background(), pool, metav1.CreateOptions{})
					require.NoError(t, err)
				}

				// Allocation must recover after the Pool is created or its ranges are updated.
				time.Sleep(time.Minute)
				synctest.Wait()
				stored, err = controller.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
				require.NoError(t, err)
				condition = meta.FindStatusCondition(stored.Status.Conditions, v1beta2.IPAllocated)
				require.NotNil(t, condition)
				assert.Equal(t, tc.ip, singleEgressIPFromSpec(&stored.Spec))
				assert.Equal(t, metav1.ConditionTrue, condition.Status)
				assert.Equal(t, "Allocated", condition.Reason)
				checkExternalIPPoolUsed(t, controller, pool.Name, 1)
			})
		})
	}
}

func TestUpdateEgress(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)
	controller := newController([]runtime.Object{nsDefault, podFoo1}, []runtime.Object{eipFoo1, eipFoo2})
	controller.informerFactory.Start(stopCh)
	controller.crdInformerFactory.Start(stopCh)
	controller.informerFactory.WaitForCacheSync(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)
	go controller.externalIPAllocator.Run(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
	go controller.groupingInterface.Run(stopCh)
	go controller.groupingController.Run(stopCh)
	go controller.Run(stopCh)

	egress := &v1beta2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
		Spec: v1beta2.EgressSpec{
			AppliedTo: v1beta2.EgressAppliedTo{
				PodSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": "foo"},
				},
			},
			EgressIPs:      nil,
			ExternalIPPool: eipFoo1.Name,
		},
	}
	controller.crdClient.CrdV1beta2().Egresses().Create(context.TODO(), egress, metav1.CreateOptions{})

	watcher, err := controller.egressGroupStore.Watch(context.TODO(), "", nil, fields.ParseSelectorOrDie(fmt.Sprintf("nodeName=%s", node1)))
	assert.NoError(t, err)

	getEvent := func() *watch.Event {
		for {
			select {
			case <-stopCh:
				return nil
			case <-time.After(500 * time.Millisecond):
				return nil
			case event := <-watcher.ResultChan():
				if event.Type != watch.Bookmark {
					return &event
				}
			}
		}
	}

	getEgressIP := func() string {
		var err error
		egress, err = controller.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), egress.Name, metav1.GetOptions{})
		if err != nil {
			return ""
		}
		return singleEgressIPFromSpec(&egress.Spec)
	}

	assert.Equal(t, &watch.Event{
		Type: watch.Added,
		Object: &controlplane.EgressGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			GroupMembers: []controlplane.GroupMember{
				{Pod: &controlplane.PodReference{Name: podFoo1.Name, Namespace: podFoo1.Namespace}},
			},
		},
	}, getEvent())
	assert.Equal(t, "1.1.1.1", getEgressIP())
	checkExternalIPPoolUsed(t, controller, eipFoo1.Name, 1)

	// Add a Pod matching the Egress's selector and running on this Node.
	controller.client.CoreV1().Pods(podFoo1InOtherNamespace.Namespace).Create(context.TODO(), podFoo1InOtherNamespace, metav1.CreateOptions{})
	assert.Equal(t, &watch.Event{
		Type: watch.Modified,
		Object: &controlplane.EgressGroupPatch{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			AddedGroupMembers: []controlplane.GroupMember{
				{Pod: &controlplane.PodReference{Name: podFoo1InOtherNamespace.Name, Namespace: podFoo1InOtherNamespace.Namespace}},
			},
		},
	}, getEvent())

	// Delete the above Pod.
	controller.client.CoreV1().Pods(podFoo1InOtherNamespace.Namespace).Delete(context.TODO(), podFoo1InOtherNamespace.Name, metav1.DeleteOptions{})
	assert.Equal(t, &watch.Event{
		Type: watch.Modified,
		Object: &controlplane.EgressGroupPatch{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
			RemovedGroupMembers: []controlplane.GroupMember{
				{Pod: &controlplane.PodReference{Name: podFoo1InOtherNamespace.Name, Namespace: podFoo1InOtherNamespace.Namespace}},
			},
		},
	}, getEvent())

	// Updating the Egress's spec to make it match no Pods on this Node and use a new ExternalIPPool.
	egress.Spec.AppliedTo = v1beta2.EgressAppliedTo{
		PodSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "non-existing-app"},
		},
	}
	egress.Spec.ExternalIPPool = eipFoo2.Name
	egress.Spec.EgressIPs = nil
	controller.crdClient.CrdV1beta2().Egresses().Update(context.TODO(), egress, metav1.UpdateOptions{})
	assert.Equal(t, &watch.Event{
		Type: watch.Deleted,
		Object: &controlplane.EgressGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
		},
	}, getEvent())
	assert.Equal(t, "2.2.2.10", getEgressIP())
	checkExternalIPPoolUsed(t, controller, eipFoo1.Name, 0)
	checkExternalIPPoolUsed(t, controller, eipFoo2.Name, 1)

	// Delete the IPPool in use. The EgressIP should be released.
	controller.crdClient.CrdV1beta2().ExternalIPPools().Delete(context.TODO(), eipFoo2.Name, metav1.DeleteOptions{})
	assert.Eventually(t, func() bool {
		_, exists := controller.getIPAllocation(egress.Name)
		if exists {
			return false
		}
		ip := getEgressIP()
		return ip == ""
	}, time.Second, 50*time.Millisecond, "EgressIP was not deleted after the ExternalIPPool was deleted")

	// Recreate the ExternalIPPool. An EgressIP should be allocated.
	controller.crdClient.CrdV1beta2().ExternalIPPools().Create(context.TODO(), eipFoo2, metav1.CreateOptions{})
	assert.Eventually(t, func() bool {
		_, exists := controller.getIPAllocation(egress.Name)
		return exists
	}, time.Second, 50*time.Millisecond, "IP was not allocated after the ExternalIPPool was created")
	checkExternalIPPoolUsed(t, controller, eipFoo2.Name, 1)

	// Delete the Egress. The EgressIP should be released.
	controller.crdClient.CrdV1beta2().Egresses().Delete(context.TODO(), egress.Name, metav1.DeleteOptions{})
	assert.Eventually(t, func() bool {
		_, exists := controller.getIPAllocation(egress.Name)
		return !exists
	}, time.Second, 50*time.Millisecond, "IP allocation was not deleted after the Egress was deleted")
	checkExternalIPPoolUsed(t, controller, eipFoo2.Name, 0)
}

// TestRecreateExternalIPPoolWithNewRange tests the case where an ExternalIPPool is deleted, then
// immediately recreated with a different IP range. Specifically we test the scenario where
// syncEgress / syncEgressIP are called only once because the DELETE and CREATE events are merged in
// the workqueue. Ideally, the behavior observed by the user should be the same irrespective of
// whether the events are merged or not.
// Note that in an actual cluster, it is very unlikely that both events would be merged.
func TestRecreateExternalIPPoolWithNewRange(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)

	eipFoo1 := newExternalIPPool("pool1", "1.1.1.0/24", "", "")
	egress := &v1beta2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
		Spec: v1beta2.EgressSpec{
			AppliedTo: v1beta2.EgressAppliedTo{
				PodSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": "foo"},
				},
			},
			EgressIPs:      nil,
			ExternalIPPool: eipFoo1.Name,
		},
	}

	controller := newController(nil, []runtime.Object{eipFoo1, egress})
	controller.informerFactory.Start(stopCh)
	controller.crdInformerFactory.Start(stopCh)
	controller.informerFactory.WaitForCacheSync(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)
	go controller.externalIPAllocator.Run(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
	controller.restoreIPAllocations([]*v1beta2.Egress{egress})

	require.True(t, controller.externalIPAllocator.IPPoolExists(eipFoo1.Name))
	getEgressIP, egress, err := controller.syncEgressIP(egress)
	require.NoError(t, err)
	assert.Equal(t, []net.IP{net.ParseIP("1.1.1.1")}, getEgressIP)

	// Delete and recreate the ExternalIPPool immediately with a different IP range. We do not
	// call syncEgressIP in-between, so the Egress controller doesn't have a chance to process
	// both changes independently.
	controller.crdClient.CrdV1beta2().ExternalIPPools().Delete(context.TODO(), eipFoo1.Name, metav1.DeleteOptions{})
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		assert.False(t, controller.externalIPAllocator.IPPoolExists(eipFoo1.Name))
	}, 1*time.Second, 10*time.Millisecond)

	eipFoo1 = newExternalIPPool("pool1", "1.1.2.0/24", "", "")
	controller.crdClient.CrdV1beta2().ExternalIPPools().Create(context.TODO(), eipFoo1, metav1.CreateOptions{})
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		assert.True(t, controller.externalIPAllocator.IPPoolExists(eipFoo1.Name))
	}, 1*time.Second, 10*time.Millisecond)

	getEgressIP, _, err = controller.syncEgressIP(egress)
	require.NoError(t, err)
	assert.Equal(t, []net.IP{net.ParseIP("1.1.2.1")}, getEgressIP)
}

func TestSyncEgressIPReservedGateway(t *testing.T) {
	for _, tt := range []struct {
		name         string
		cidr         string
		gateway      string
		prefixLength int32
	}{
		{name: "IPv4", cidr: "192.0.2.0/29", gateway: "192.0.2.1", prefixLength: 29},
		{name: "IPv6", cidr: "2001:db8::/125", gateway: "2001:db8::1", prefixLength: 125},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stopCh := make(chan struct{})
				pool := newExternalIPPool("pool", tt.cidr, "", "")
				pool.Spec.Subnets = []v1beta2.SubnetInfo{{Gateway: tt.gateway, PrefixLength: tt.prefixLength}}
				egress := newEgress("egress", tt.gateway, pool.Name, nil, nil, nil)
				controller := newController(nil, []runtime.Object{pool, egress})
				defer func() {
					close(stopCh)
					controller.queue.ShutDown()
					controller.egressGroupStore.Stop()
					controller.crdInformerFactory.Shutdown()
					controller.informerFactory.Shutdown()
				}()
				controller.crdInformerFactory.Start(stopCh)
				controller.crdInformerFactory.WaitForCacheSync(stopCh)
				go controller.externalIPAllocator.Run(stopCh)
				require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
				controller.restoreIPAllocations([]*v1beta2.Egress{egress})

				expectedError := fmt.Sprintf("error allocating IP %s for Egress %s from ExternalIPPool %s: IP %s is reserved as the subnet gateway in ExternalIPPool %s", tt.gateway, egress.Name, pool.Name, tt.gateway, pool.Name)
				ip, updated, err := controller.syncEgressIP(egress)
				require.EqualError(t, err, expectedError)
				assert.Nil(t, ip)
				assert.Equal(t, []string{tt.gateway}, updated.Spec.EgressIPs)
				require.Error(t, controller.syncEgress(egress.Name))
				actual, err := controller.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), egress.Name, metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, []string{tt.gateway}, actual.Spec.EgressIPs, "a reserved static IP must not be replaced")
				_, exists := controller.getIPAllocation(egress.Name)
				assert.False(t, exists)
				condition := meta.FindStatusCondition(actual.Status.Conditions, v1beta2.IPAllocated)
				require.NotNil(t, condition)
				assert.Equal(t, metav1.ConditionFalse, condition.Status)
				assert.Equal(t, "AllocationError", condition.Reason)
				assert.Equal(t, "Cannot allocate EgressIP from ExternalIPPool: "+expectedError, condition.Message)
			})
		})
	}
}

func TestSyncEgressIP(t *testing.T) {
	tests := []struct {
		name                       string
		existingEgresses           []*v1beta2.Egress
		existingExternalIPPool     *v1beta2.ExternalIPPool
		inputEgress                *v1beta2.Egress
		expectedEgressIP           string
		expectedExternalIPPoolUsed int
		expectErr                  bool
	}{
		{
			name: "Egress with empty EgressIP and existing ExternalIPPool",
			existingEgresses: []*v1beta2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec: v1beta2.EgressSpec{
						EgressIPs:      []string{"1.1.1.1"},
						ExternalIPPool: "ipPoolA",
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
					Spec: v1beta2.EgressSpec{
						EgressIPs:      []string{"1.1.1.2"},
						ExternalIPPool: "ipPoolA",
					},
				},
			},
			// The first IPRange 1.1.1.0/30 should be occupied by the existing Egresses. The input Egress's IP should
			// be allocated from the second IPRange 1.1.2.10-1.1.2.20.
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/30", "1.1.2.10", "1.1.2.20"),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressC", UID: "uidC"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      nil,
					ExternalIPPool: "ipPoolA",
				},
			},
			expectedEgressIP:           "1.1.2.10",
			expectedExternalIPPoolUsed: 3,
			expectErr:                  false,
		},
		{
			name:                   "Egress with empty EgressIP and non-existing ExternalIPPool",
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/24", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      nil,
					ExternalIPPool: "ipPoolB",
				},
			},
			expectedEgressIP:           "",
			expectedExternalIPPoolUsed: 0,
			expectErr:                  true,
		},
		{
			name:                   "[IPv6]Egress with empty EgressIP and proper ExternalIPPool",
			existingExternalIPPool: newExternalIPPool("ipPoolA", "2021:2::aaa0/124", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					ExternalIPPool: "ipPoolA",
				},
			},
			expectedEgressIP:           "2021:2::aaa1",
			expectedExternalIPPoolUsed: 1,
			expectErr:                  false,
		},
		{
			name:                   "Single-stack Egress selects IPv6 from a dual-stack ExternalIPPool",
			existingExternalIPPool: newDualStackExternalIPPool("ipPoolA"),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					ExternalIPPool: "ipPoolA",
					IPFamilies:     []v1.IPFamily{v1.IPv6Protocol},
				},
			},
			expectedEgressIP:           "2001:db8:10::1",
			expectedExternalIPPoolUsed: 1,
			expectErr:                  false,
		},
		{
			name:                   "Egress with non-empty EgressIP and proper ExternalIPPool",
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/24", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.2"},
					ExternalIPPool: "ipPoolA",
				},
			},
			expectedEgressIP:           "1.1.1.2",
			expectedExternalIPPoolUsed: 1,
			expectErr:                  false,
		},
		{
			name:                   "Egress with non-empty EgressIP and improper ExternalIPPool",
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/24", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.2.2"},
					ExternalIPPool: "ipPoolA",
				},
			},
			expectedEgressIP:           "",
			expectedExternalIPPoolUsed: 0,
			expectErr:                  true,
		},
		{
			name: "Egress with updated EgressIP",
			existingEgresses: []*v1beta2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec: v1beta2.EgressSpec{
						EgressIPs:      []string{"1.1.1.2"},
						ExternalIPPool: "ipPoolA",
					},
				},
			},
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/24", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.3"},
					ExternalIPPool: "ipPoolA",
				},
			},
			expectedEgressIP:           "1.1.1.3",
			expectedExternalIPPoolUsed: 1,
			expectErr:                  false,
		},
		{
			name: "Egress with unchanged EgressIP",
			existingEgresses: []*v1beta2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec: v1beta2.EgressSpec{
						EgressIPs:      []string{"1.1.1.2"},
						ExternalIPPool: "ipPoolA",
					},
				},
			},
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/24", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.2"},
					ExternalIPPool: "ipPoolA",
				},
			},
			expectedEgressIP:           "1.1.1.2",
			expectedExternalIPPoolUsed: 1,
			expectErr:                  false,
		},
		{
			name: "Egress with conflicting EgressIP",
			existingEgresses: []*v1beta2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec: v1beta2.EgressSpec{
						EgressIPs:      []string{"1.1.1.2"},
						ExternalIPPool: "ipPoolA",
					},
				},
			},
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/24", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressB", UID: "uidB"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.2"},
					ExternalIPPool: "ipPoolA",
				},
			},
			expectedEgressIP:           "",
			expectedExternalIPPoolUsed: 1,
			expectErr:                  true,
		},
		{
			name: "Egress with empty ExternalIPPool",
			existingEgresses: []*v1beta2.Egress{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
					Spec: v1beta2.EgressSpec{
						EgressIPs:      []string{"1.1.1.2"},
						ExternalIPPool: "ipPoolA",
					},
				},
			},
			existingExternalIPPool: newExternalIPPool("ipPoolA", "1.1.1.0/24", "", ""),
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs: []string{"10.10.10.10"},
				},
			},
			expectedEgressIP:           "10.10.10.10",
			expectedExternalIPPoolUsed: 0,
			expectErr:                  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var fakeObjects []runtime.Object
			fakeObjects = append(fakeObjects, tt.inputEgress, tt.existingExternalIPPool)
			controller := newController(nil, fakeObjects)
			controller.informerFactory.Start(stopCh)
			controller.crdInformerFactory.Start(stopCh)
			controller.informerFactory.WaitForCacheSync(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.externalIPAllocator.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
			controller.restoreIPAllocations(tt.existingEgresses)
			getEgressIP, _, err := controller.syncEgressIP(tt.inputEgress)
			if tt.expectErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			var expectedIPs []net.IP
			if tt.expectedEgressIP != "" {
				expectedIPs = []net.IP{net.ParseIP(tt.expectedEgressIP)}
			}
			assert.Equal(t, expectedIPs, getEgressIP)
			checkExternalIPPoolUsed(t, controller, tt.existingExternalIPPool.Name, tt.expectedExternalIPPoolUsed)
		})
	}
}

func TestRequiresDualStackEgress(t *testing.T) {
	tests := []struct {
		name     string
		egress   *v1beta2.Egress
		required bool
	}{
		{
			name: "explicit dual-stack IPs",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				EgressIPs: []string{"10.10.10.1", "2001:db8:10::1"},
			}},
			required: true,
		},
		{
			name: "explicit dual-stack families",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				ExternalIPPool: "dual-stack",
				IPFamilies:     []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol},
			}},
			required: true,
		},
		{
			name: "IPv6-first dual-stack families",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				ExternalIPPool: "dual-stack",
				IPFamilies:     []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol},
			}},
			required: true,
		},
		{
			name: "single-stack pool without family selection",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				ExternalIPPool: "single-stack",
			}},
		},
		{
			name: "dual-stack families without a pool",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				IPFamilies: []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol},
			}},
			required: true,
		},
		{
			name: "one family with dual-stack pool",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				ExternalIPPool: "dual-stack",
				IPFamilies:     []v1.IPFamily{v1.IPv6Protocol},
			}},
		},
		{
			name: "legacy Egress without family selection",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				ExternalIPPool: "dual-stack",
			}},
		},
		{
			name: "one explicit IP with dual-stack pool",
			egress: &v1beta2.Egress{Spec: v1beta2.EgressSpec{
				EgressIPs:      []string{"10.10.10.1"},
				ExternalIPPool: "dual-stack",
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.required, requiresDualStackEgress(tt.egress))
		})
	}
}

func checkExternalIPPoolUsed(t *testing.T, controller *egressController, poolName string, used int) {
	exists := controller.externalIPAllocator.IPPoolExists(poolName)
	require.True(t, exists)
	err := wait.PollUntilContextTimeout(context.Background(), 50*time.Millisecond, 2*time.Second, true,
		func(ctx context.Context) (found bool, err error) {
			eip, err := controller.crdClient.CrdV1beta2().ExternalIPPools().Get(context.TODO(), poolName, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			return eip.Status.Usage.Used == int64(used), nil
		})
	assert.NoError(t, err)
}

func TestUpdateEgressAllocatedCondition(t *testing.T) {
	tests := []struct {
		name           string
		inputEgress    *v1beta2.Egress
		inputErr       error
		expectedStatus v1beta2.EgressStatus
	}{
		{
			name: "allocating IP succeeds",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.1"},
					ExternalIPPool: "pool1",
				},
			},
			expectedStatus: v1beta2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: v1beta2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
				},
			},
		},
		{
			name: "allocating IP fails",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					ExternalIPPool: "pool1",
				},
			},
			inputErr: fmt.Errorf("no available IP"),
			expectedStatus: v1beta2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: v1beta2.IPAllocated, Status: metav1.ConditionFalse, Reason: "AllocationError", Message: "Cannot allocate EgressIP from ExternalIPPool: no available IP"},
				},
			},
		},
		{
			name: "specifying IP fails",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.1"},
					ExternalIPPool: "pool1",
				},
			},
			inputErr: fmt.Errorf("IP already used"),
			expectedStatus: v1beta2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: v1beta2.IPAllocated, Status: metav1.ConditionFalse, Reason: "AllocationError", Message: "Cannot allocate EgressIP from ExternalIPPool: IP already used"},
				},
			},
		},
		{
			name: "updating condition succeeds",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.1"},
					ExternalIPPool: "pool1",
				},
				Status: v1beta2.EgressStatus{
					Conditions: []metav1.Condition{
						{Type: v1beta2.IPAllocated, Status: metav1.ConditionFalse, Reason: "AllocationError", Message: "Cannot allocate EgressIPs from ExternalIPPool: no available IP"},
					},
				},
			},
			expectedStatus: v1beta2.EgressStatus{
				Conditions: []metav1.Condition{
					{Type: v1beta2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated", Message: "EgressIP is successfully allocated"},
				},
			},
		},
		{
			name: "removing condition succeeds",
			inputEgress: &v1beta2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egressA", UID: "uidA"},
				Spec: v1beta2.EgressSpec{
					EgressIPs:      []string{"1.1.1.1"},
					ExternalIPPool: "", // ExternalIPPool is removed.
				},
				Status: v1beta2.EgressStatus{
					Conditions: []metav1.Condition{
						{Type: v1beta2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIPs are successfully allocated"},
						{Type: v1beta2.IPAllocated, Status: metav1.ConditionFalse, Reason: "Allocated", Message: "EgressIPs are successfully allocated"},
					},
				},
			},
			expectedStatus: v1beta2.EgressStatus{
				Conditions: []metav1.Condition{ // It should only delete IPAllocated condition.
					{Type: v1beta2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned", Message: "EgressIPs are successfully allocated"},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			controller := newController(nil, []runtime.Object{tt.inputEgress})
			require.NoError(t, controller.updateEgressAllocatedCondition(tt.inputEgress, tt.inputErr))
			gotEgress, err := controller.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), tt.inputEgress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.True(t, k8s.SemanticIgnoringTime.DeepEqual(tt.expectedStatus, gotEgress.Status), "Expected:\n%v\ngot:\n%v", tt.expectedStatus, gotEgress.Status)
		})
	}
}

func TestDeleteEgress_Tombstone(t *testing.T) {
	egress := newEgress("egressA", "", "", &metav1.LabelSelector{}, nil, nil)
	egress.UID = "uidA"
	controller := newController(nil, []runtime.Object{egress})

	// Simulate the controller having processed the Egress ADD event.
	controller.addEgress(egress)
	_, found, _ := controller.egressGroupStore.Get(egress.Name)
	require.True(t, found)

	// Deliver the delete as a cache.DeletedFinalStateUnknown tombstone, as the
	// informer does after a watch reconnect. This exercises the tombstone path
	// in deleteEgress rather than the direct *Egress type assertion.
	controller.deleteEgress(cache.DeletedFinalStateUnknown{
		Key: egress.Name,
		Obj: egress,
	})
}

func singleEgressIPFromSpec(spec *v1beta2.EgressSpec) string {
	if len(spec.EgressIPs) != 1 {
		return ""
	}
	return spec.EgressIPs[0]
}

func TestSyncEgressIPs(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ips        []string
		families   []v1.IPFamily
		manual     bool
		singlePool bool
		conflict   bool
		patchError bool
		want       []string
		wantUsed   int
		wantErr    string
	}{
		{
			name: "allocate IPv4 first", families: []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol},
			want: []string{"10.10.10.1", "2001:db8:10::1"}, wantUsed: 2,
		},
		{
			name: "allocate IPv6 first", families: []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol},
			want: []string{"2001:db8:10::1", "10.10.10.1"}, wantUsed: 2,
		},
		{
			name: "reserve explicit IPs", ips: []string{"2001:db8:10::2", "10.10.10.2"},
			want: []string{"2001:db8:10::2", "10.10.10.2"}, wantUsed: 2,
		},
		{
			name: "manually assigned IPs", manual: true, ips: []string{"2001:db8:10::2", "10.10.10.2"},
			want: []string{"2001:db8:10::2", "10.10.10.2"},
		},
		{
			name: "rollback when second family unavailable", singlePool: true,
			families: []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol}, wantErr: "error allocating IP for Egress",
		},
		{
			name: "rollback when second requested IP occupied", conflict: true,
			ips: []string{"10.10.10.2", "2001:db8:10::2"}, wantErr: "error allocating IP 2001:db8:10::2", wantUsed: 1,
		},
		{
			name: "rollback when patch fails", patchError: true,
			families: []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol}, wantErr: "patch failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := newDualStackExternalIPPool("pool")
			if tc.singlePool {
				pool = newExternalIPPool("pool", "10.10.10.0/24", "", "")
			}
			egress := newDualStackEgress("egress", pool.Name, tc.ips)
			egress.Spec.IPFamilies = tc.families
			if tc.manual {
				egress.Spec.ExternalIPPool = ""
			}
			controller := startEgressIPController(t, pool, egress)
			var existing []*v1beta2.Egress
			if tc.conflict {
				existing = append(existing, newEgress("other", "2001:db8:10::2", pool.Name, nil, nil, nil))
			}
			controller.restoreIPAllocations(existing)
			if tc.patchError {
				client := controller.crdClient.(*fakeversioned.Clientset)
				client.Lock()
				client.PrependReactor("patch", "egresses", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, fmt.Errorf("patch failed")
				})
				client.Unlock()
			}
			ips, updated, err := controller.syncEgressIP(egress)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				_, exists := controller.getIPAllocation(egress.Name)
				assert.False(t, exists, "an incomplete allocation must not be recorded")
			} else {
				require.NoError(t, err)
				var values []string
				for _, ip := range ips {
					values = append(values, ip.String())
				}
				assert.Equal(t, tc.want, values)
				assert.Equal(t, tc.want, updated.Spec.EgressIPs)
				// Reconciliation must retain both addresses without attempting duplicate reservations.
				again, _, err := controller.syncEgressIP(updated)
				require.NoError(t, err)
				assert.Equal(t, ips, again)
			}
			checkExternalIPPoolUsed(t, controller, pool.Name, tc.wantUsed)
		})
	}
}

func TestSyncEgressIPRetainsAddressDuringUpdate(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	egress := newDualStackEgress("egress", pool.Name, []string{"10.10.10.1", "2001:db8:10::1"})
	controller := startEgressIPController(t, pool, egress)
	controller.restoreIPAllocations([]*v1beta2.Egress{egress})

	retainedIP := net.ParseIP(egress.Spec.EgressIPs[0])
	oldIP := net.ParseIP(egress.Spec.EgressIPs[1])
	newIP := net.ParseIP("2001:db8:10::2")
	require.NoError(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, newIP))

	current := egress.DeepCopy()
	current.Spec.EgressIPs = []string{retainedIP.String(), newIP.String()}
	_, err := controller.crdClient.CrdV1beta2().Egresses().Update(context.Background(), current, metav1.UpdateOptions{})
	require.NoError(t, err)

	_, _, err = controller.syncEgressIP(current)
	require.ErrorContains(t, err, "error allocating IP "+newIP.String())
	allocation, exists := controller.getIPAllocation(egress.Name)
	require.True(t, exists)
	require.Equal(t, []net.IP{retainedIP}, allocation.ips)
	require.Error(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, retainedIP))
	require.NoError(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, oldIP))
	require.NoError(t, controller.externalIPAllocator.ReleaseIP(pool.Name, oldIP))

	require.NoError(t, controller.externalIPAllocator.ReleaseIP(pool.Name, newIP))
	ips, _, err := controller.syncEgressIP(current)
	require.NoError(t, err)
	require.Equal(t, []net.IP{retainedIP, newIP}, ips)
	checkExternalIPPoolUsed(t, controller, pool.Name, 2)
}

func TestSyncEgressRetriesAllocationStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newDualStackExternalIPPool("pool")
		egress := newDualStackEgress("egress", pool.Name, []string{"10.10.10.1", "2001:db8:10::1"})
		controller := startEgressIPController(t, pool, egress)
		controller.restoreIPAllocations(nil)
		client := controller.crdClient.(*fakeversioned.Clientset)
		writeErr := fmt.Errorf("status write failed")
		first := true
		client.Lock()
		client.PrependReactor("update", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
			if first && action.GetSubresource() == "status" {
				first = false
				return true, nil, writeErr
			}
			return false, nil, nil
		})
		client.Unlock()
		require.ErrorIs(t, controller.syncEgress(egress.Name), writeErr)
		require.NoError(t, controller.syncEgress(egress.Name))
		stored, err := client.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.True(t, meta.IsStatusConditionTrue(stored.Status.Conditions, v1beta2.IPAllocated))
	})
}

func TestEgressAllocationConditionChangeQueuesSync(t *testing.T) {
	allocated := newDualStackEgress("egress", "pool", []string{"10.10.10.1", "2001:db8:10::1"})
	allocated.Status.Conditions = []metav1.Condition{{Type: v1beta2.IPAllocated, Status: metav1.ConditionTrue}}
	failed := allocated.DeepCopy()
	failed.Status.Conditions[0].Status = metav1.ConditionFalse
	controller := newController(nil, nil)
	t.Cleanup(controller.egressGroupStore.Stop)
	t.Cleanup(controller.queue.ShutDown)

	// A delayed status event must trigger reconciliation even when the spec is unchanged.
	controller.updateEgress(allocated, failed)
	require.Equal(t, 1, controller.queue.Len())
	key, quit := controller.queue.Get()
	require.False(t, quit)
	require.Equal(t, allocated.Name, key)
	controller.queue.Done(key)

	// Agent-only status updates must not enqueue allocation work.
	assigned := failed.DeepCopy()
	assigned.Status.EgressNode = "node1"
	controller.updateEgress(failed, assigned)
	assert.Zero(t, controller.queue.Len())
}

func TestSyncEgressIPsRetainsAllocationWithStaleSpec(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	observed := newDualStackEgress("egress", pool.Name, nil)
	observed.Spec.IPFamilies = []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol}
	controller := startEgressIPController(t, pool, observed)
	controller.restoreIPAllocations(nil)

	ips, updated, err := controller.syncEgressIP(observed)
	require.NoError(t, err)
	require.Len(t, updated.Spec.EgressIPs, 2)

	// Keep reconciling the pre-patch object. The fake API server must reject any stale write,
	// as it would for a merge patch with an out-of-date resourceVersion.
	client := controller.crdClient.(*fakeversioned.Clientset)
	client.Lock()
	client.PrependReactor("patch", "egresses", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.NewConflict(v1beta2.Resource("egresses"), observed.Name, fmt.Errorf("resource version changed"))
	})
	client.Unlock()
	require.Empty(t, observed.Spec.EgressIPs)
	again, current, err := controller.syncEgressIP(observed)
	require.NoError(t, err)
	assert.Equal(t, ips, again)
	assert.Equal(t, updated.Spec.EgressIPs, current.Spec.EgressIPs)
	stillReserved, exists := controller.getIPAllocation(observed.Name)
	require.True(t, exists)
	assert.Equal(t, pool.Name, stillReserved.ipPool)
	assert.Equal(t, ips, stillReserved.ips)
	for _, ip := range ips {
		require.Error(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, ip))
	}
}

func TestSyncEgressIPReadFailurePreservesAllocation(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	previous := newDualStackEgress("egress", pool.Name, []string{"10.10.10.1", "2001:db8:10::1"})
	observed := previous.DeepCopy()
	observed.Spec.EgressIPs = nil
	observed.Status.Conditions = []metav1.Condition{{Type: v1beta2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated"}}
	controller := startEgressIPController(t, pool, observed)
	controller.restoreIPAllocations([]*v1beta2.Egress{previous})

	client := controller.crdClient.(*fakeversioned.Clientset)
	readErr := errors.NewServiceUnavailable("Egress read failed")
	client.Lock()
	client.PrependReactor("get", "egresses", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, readErr
	})
	client.Unlock()
	require.ErrorIs(t, controller.syncEgress(observed.Name), readErr)
	stored, err := client.Tracker().Get(v1beta2.SchemeGroupVersion.WithResource("egresses"), "", observed.Name)
	require.NoError(t, err)
	assert.Equal(t, observed.Status, stored.(*v1beta2.Egress).Status)
	allocation, exists := controller.getIPAllocation(observed.Name)
	require.True(t, exists)
	require.Len(t, allocation.ips, 2)
	for _, ip := range allocation.ips {
		require.Error(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, ip))
	}
}

func TestSyncEgressIPsConcurrentFamilyChange(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	observed := newDualStackEgress("egress", pool.Name, nil)
	observed.ResourceVersion = "1"
	observed.Spec.IPFamilies = []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol}
	controller := startEgressIPController(t, pool, observed)
	controller.restoreIPAllocations(nil)
	client := controller.crdClient.(*fakeversioned.Clientset)

	// The user changes the requested families after the controller observes the Egress.
	current := observed.DeepCopy()
	current.ResourceVersion = "2"
	current.Spec.IPFamilies = []v1.IPFamily{v1.IPv6Protocol}
	_, err := client.CrdV1beta2().Egresses().Update(context.Background(), current, metav1.UpdateOptions{})
	require.NoError(t, err)
	// The fake tracker does not enforce resource versions. Model the API server's conflict check
	// when a merge patch supplies an observed resource version.
	client.Lock()
	client.PrependReactor("patch", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
		patchAction := action.(k8stesting.PatchAction)
		var patch struct {
			Metadata metav1.ObjectMeta `json:"metadata"`
		}
		if err := json.Unmarshal(patchAction.GetPatch(), &patch); err != nil {
			return true, nil, err
		}
		obj, err := client.Tracker().Get(v1beta2.SchemeGroupVersion.WithResource("egresses"), "", patchAction.GetName())
		if err != nil {
			return true, nil, err
		}
		latest := obj.(*v1beta2.Egress)
		if patch.Metadata.ResourceVersion != "" && patch.Metadata.ResourceVersion != latest.ResourceVersion {
			return true, nil, errors.NewConflict(v1beta2.Resource("egresses"), latest.Name, fmt.Errorf("resource version changed"))
		}
		return false, nil, nil
	})

	client.Unlock()
	_, _, err = controller.syncEgressIP(observed)
	require.True(t, errors.IsConflict(err), "stale allocation should conflict: %v", err)
	_, exists := controller.getIPAllocation(observed.Name)
	assert.False(t, exists, "stale allocation must not be recorded")
	checkExternalIPPoolUsed(t, controller, pool.Name, 0)
	current, err = client.CrdV1beta2().Egresses().Get(context.Background(), observed.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, []v1.IPFamily{v1.IPv6Protocol}, current.Spec.IPFamilies)
	assert.Empty(t, current.Spec.EgressIPs)

	// Retrying the current request allocates only the requested IPv6 address.
	ips, updated, err := controller.syncEgressIP(current)
	require.NoError(t, err)
	assert.Equal(t, []net.IP{net.ParseIP("2001:db8:10::1")}, ips)
	assert.Equal(t, []string{"2001:db8:10::1"}, updated.Spec.EgressIPs)
	assert.Equal(t, []v1.IPFamily{v1.IPv6Protocol}, updated.Spec.IPFamilies)
	checkExternalIPPoolUsed(t, controller, pool.Name, 1)
}

func TestRestoreEgressIPs(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(fmt.Sprintf("partial=%t", partial), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := newDualStackExternalIPPool("pool")
				egress := newDualStackEgress("egress", pool.Name, []string{"2001:db8:10::2", "10.10.10.2"})
				controller := startEgressIPController(t, pool, egress)
				existing := []*v1beta2.Egress{egress}
				if partial {
					existing = append([]*v1beta2.Egress{newEgress("other", "10.10.10.2", pool.Name, nil, nil, nil)}, existing...)
				}
				controller.restoreIPAllocations(existing)
				allocation, exists := controller.getIPAllocation(egress.Name)
				if partial {
					require.True(t, exists)
					assert.Empty(t, allocation.ips)
					// Only the other Egress's reservation survives a failed restoration.
					checkExternalIPPoolUsed(t, controller, pool.Name, 1)
					_, _, err := controller.syncEgressIP(egress)
					require.Error(t, err)
					checkExternalIPPoolUsed(t, controller, pool.Name, 1)
					return
				}
				require.True(t, exists)
				assert.Equal(t, pool.Name, allocation.ipPool)
				assert.Equal(t, []net.IP{net.ParseIP(egress.Spec.EgressIPs[0]), net.ParseIP(egress.Spec.EgressIPs[1])}, allocation.ips)
				_, _, err := controller.syncEgressIP(egress)
				require.NoError(t, err)
				checkExternalIPPoolUsed(t, controller, pool.Name, 2)
				// Deleting the Egress releases both addresses.
				require.NoError(t, controller.crdClient.CrdV1beta2().Egresses().Delete(context.Background(), egress.Name, metav1.DeleteOptions{}))
				synctest.Wait()
				_, err = controller.egressLister.Get(egress.Name)
				require.True(t, errors.IsNotFound(err))
				require.NoError(t, controller.syncEgress(egress.Name))
				checkExternalIPPoolUsed(t, controller, pool.Name, 0)
			})
		})
	}
}

func startEgressIPController(t *testing.T, objects ...runtime.Object) *egressController {
	t.Helper()
	controller := newController(nil, objects)
	controller.clusterPrimaryIPFamily = v1.IPv4Protocol
	t.Cleanup(controller.egressGroupStore.Stop)
	t.Cleanup(controller.queue.ShutDown)
	stopCh := make(chan struct{})
	t.Cleanup(func() { close(stopCh) })
	controller.crdInformerFactory.Start(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)
	go controller.externalIPAllocator.Run(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
	return controller
}

func TestSyncEgressIPsRecreatedPool(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newDualStackExternalIPPool("pool")
		egress := newDualStackEgress("egress", pool.Name, []string{"2001:db8:10::2", "10.10.10.2"})
		controller := startEgressIPController(t, pool, egress)
		controller.restoreIPAllocations([]*v1beta2.Egress{egress})
		require.NoError(t, controller.crdClient.CrdV1beta2().ExternalIPPools().Delete(context.Background(), pool.Name, metav1.DeleteOptions{}))
		synctest.Wait()
		require.False(t, controller.externalIPAllocator.IPPoolExists(pool.Name))
		pool.Spec.IPRanges = []v1beta2.IPRange{{CIDR: "192.0.2.0/24"}, {CIDR: "2001:db8:20::/120"}}
		_, err := controller.crdClient.CrdV1beta2().ExternalIPPools().Create(context.Background(), pool, metav1.CreateOptions{})
		require.NoError(t, err)
		synctest.Wait()
		require.True(t, controller.externalIPAllocator.IPPoolExists(pool.Name))
		_, updated, err := controller.syncEgressIP(egress)
		require.NoError(t, err)
		assert.Equal(t, []string{"2001:db8:20::1", "192.0.2.1"}, updated.Spec.EgressIPs)
		assert.Equal(t, []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol}, updated.Spec.IPFamilies)
		checkExternalIPPoolUsed(t, controller, pool.Name, 2)
	})
}

func TestSyncEgressIPsRecreatedPoolWithUnchangedIPv4Range(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newDualStackExternalIPPool("pool")
		pool.UID = "old-pool"
		egress := newDualStackEgress("egress", pool.Name, []string{"2001:db8:10::2", "10.10.10.2"})
		controller := startEgressIPController(t, pool, egress)
		controller.restoreIPAllocations([]*v1beta2.Egress{egress})

		pools := controller.crdClient.CrdV1beta2().ExternalIPPools()
		require.NoError(t, pools.Delete(context.Background(), pool.Name, metav1.DeleteOptions{}))
		synctest.Wait()
		replacement := pool.DeepCopy()
		replacement.UID = "new-pool"
		replacement.Spec.IPRanges = []v1beta2.IPRange{{CIDR: "10.10.10.0/24"}, {CIDR: "2001:db8:20::/120"}}
		_, err := pools.Create(context.Background(), replacement, metav1.CreateOptions{})
		require.NoError(t, err)
		synctest.Wait()

		// Another consumer takes the old IPv4 address in the new pool before Egress syncs.
		occupiedIP := net.ParseIP(egress.Spec.EgressIPs[1])
		require.NoError(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, occupiedIP))
		_, updated, err := controller.syncEgressIP(egress)
		require.NoError(t, err)
		assert.Equal(t, []string{"2001:db8:20::1", "10.10.10.1"}, updated.Spec.EgressIPs)
		require.Error(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, occupiedIP))
		checkExternalIPPoolUsed(t, controller, pool.Name, 3)
	})
}

func TestSyncEgressAllocatesDualStack(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	egress := newEgress("egress", "", pool.Name, nil, nil, nil)
	egress.Spec.IPFamilies = []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol}
	controller := startEgressIPController(t, pool, egress)
	controller.restoreIPAllocations(nil)
	require.NoError(t, controller.syncEgress(egress.Name))
	stored, err := controller.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, []string{"2001:db8:10::1", "10.10.10.1"}, stored.Spec.EgressIPs)
	condition := meta.FindStatusCondition(stored.Status.Conditions, v1beta2.IPAllocated)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionTrue, condition.Status)
	assert.Equal(t, "Allocated", condition.Reason)
	checkExternalIPPoolUsed(t, controller, pool.Name, 2)
}

func TestAutomaticEgressPrimaryIPFamily(t *testing.T) {
	const ipv4, ipv6 = "10.10.10.1", "2001:db8:10::1"
	for _, tc := range []struct {
		name, clusterIP, want, wantErr string
		reverse, exhaust, singleStack  bool
		families                       []v1.IPFamily
	}{
		{name: "IPv4 primary with IPv6 first", clusterIP: "10.96.0.1", reverse: true, want: ipv4},
		{name: "IPv6 primary with IPv4 first", clusterIP: "fd00::1", want: ipv6},
		{name: "exhausted primary does not fall back", clusterIP: "fd00::1", exhaust: true, wantErr: "allocate IPv6"},
		{name: "single-stack pool keeps its family", clusterIP: "fd00::1", singleStack: true, want: ipv4},
		{name: "explicit family takes precedence", clusterIP: "10.96.0.1", families: []v1.IPFamily{v1.IPv6Protocol}, want: ipv6},
		{name: "missing Kubernetes Service", wantErr: "determining the primary IP family"},
		{name: "invalid Kubernetes ClusterIP", clusterIP: "None", wantErr: "invalid ClusterIP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := newDualStackExternalIPPool("pool")
				pool.Spec.IPRanges = []v1beta2.IPRange{{Start: ipv4, End: ipv4}, {Start: ipv6, End: ipv6}}
				if tc.singleStack {
					pool.Spec.IPRanges = pool.Spec.IPRanges[:1]
				}
				if tc.reverse {
					pool.Spec.IPRanges[0], pool.Spec.IPRanges[1] = pool.Spec.IPRanges[1], pool.Spec.IPRanges[0]
				}
				egress := newDualStackEgress("egress", pool.Name, nil)
				egress.Spec.IPFamilies = tc.families
				controller := startEgressIPController(t, pool, egress)
				controller.clusterPrimaryIPFamily = ""
				controller.restoreIPAllocations(nil)
				service := &v1.Service{
					ObjectMeta: metav1.ObjectMeta{Namespace: metav1.NamespaceDefault, Name: "kubernetes"},
					Spec:       v1.ServiceSpec{ClusterIP: tc.clusterIP},
				}
				serviceIndexer := controller.informerFactory.Core().V1().Services().Informer().GetIndexer()
				if tc.clusterIP != "" {
					require.NoError(t, serviceIndexer.Add(service))
				}
				if _, err := controller.getClusterPrimaryIPFamily(); err == nil {
					// Allocation should use the cached family even if the Service is gone from the cache.
					require.NoError(t, serviceIndexer.Delete(service))
				}
				if tc.exhaust {
					require.NoError(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, net.ParseIP(ipv6)))
				}
				err := controller.syncEgress(egress.Name)
				stored, getErr := controller.crdClient.CrdV1beta2().Egresses().Get(t.Context(), egress.Name, metav1.GetOptions{})
				require.NoError(t, getErr)
				condition := meta.FindStatusCondition(stored.Status.Conditions, v1beta2.IPAllocated)
				require.NotNil(t, condition)
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
					assert.Empty(t, stored.Spec.EgressIPs)
					assert.Equal(t, metav1.ConditionFalse, condition.Status)
					if tc.exhaust {
						checkExternalIPPoolUsed(t, controller, pool.Name, 1)
					}
					return
				}
				require.NoError(t, err)
				assert.Equal(t, []string{tc.want}, stored.Spec.EgressIPs)
				assert.Equal(t, tc.families, stored.Spec.IPFamilies)
				assert.Equal(t, metav1.ConditionTrue, condition.Status)
			})
		})
	}
}

func TestAutomaticEgressPrimaryIPFamilyRecoversWhenServiceAppears(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newDualStackExternalIPPool("pool")
		egress := newEgress("egress", "", pool.Name, nil, nil, nil)
		controller := newController(nil, []runtime.Object{pool, egress})
		defer controller.egressGroupStore.Stop()
		stopCh := make(chan struct{})
		defer close(stopCh)
		controller.informerFactory.Start(stopCh)
		controller.crdInformerFactory.Start(stopCh)
		go controller.externalIPAllocator.Run(stopCh)
		go controller.groupingInterface.Run(stopCh)
		go controller.groupingController.Run(stopCh)
		go controller.Run(stopCh)

		time.Sleep(time.Second)
		synctest.Wait()
		egresses := controller.crdClient.CrdV1beta2().Egresses()
		stored, err := egresses.Get(t.Context(), egress.Name, metav1.GetOptions{})
		require.NoError(t, err)
		condition := meta.FindStatusCondition(stored.Status.Conditions, v1beta2.IPAllocated)
		require.NotNil(t, condition)
		assert.Equal(t, metav1.ConditionFalse, condition.Status)
		assert.Contains(t, condition.Message, "determining the primary IP family")

		services := controller.client.CoreV1().Services(metav1.NamespaceDefault)
		_, err = services.Create(t.Context(), &v1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: metav1.NamespaceDefault},
			Spec:       v1.ServiceSpec{ClusterIP: "fd00::1"},
		}, metav1.CreateOptions{})
		require.NoError(t, err)

		time.Sleep(minRetryDelay)
		synctest.Wait()
		stored, err = egresses.Get(t.Context(), egress.Name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, []string{"2001:db8:10::1"}, stored.Spec.EgressIPs)
		assert.True(t, meta.IsStatusConditionTrue(stored.Status.Conditions, v1beta2.IPAllocated))
	})
}

func TestAutomaticEgressPrimaryIPFamilyWithReplacedPoolInLister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newDualStackExternalIPPool("pool")
		pool.UID = "old-pool"
		pool.Spec.IPRanges = []v1beta2.IPRange{{CIDR: "2001:db8:10::/120"}, {CIDR: "10.10.10.0/24"}}
		egress := newEgress("egress", "", pool.Name, nil, nil, nil)
		controller := startEgressIPController(t, pool, egress)
		controller.restoreIPAllocations(nil)
		synctest.Wait()

		// Simulate the informer cache observing the replacement before the allocator handles the event.
		replacement := newExternalIPPool(pool.Name, "10.10.10.0/24", "", "")
		replacement.UID = "new-pool"
		poolIndexer := controller.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer().GetIndexer()
		require.NoError(t, poolIndexer.Update(replacement))

		allocated, _, err := controller.syncEgressIP(egress)
		require.NoError(t, err)
		require.Len(t, allocated, 1)
		assert.Equal(t, "10.10.10.1", allocated[0].String())
	})
}

func TestAutomaticEgressAllocationWithExistingIPGroup(t *testing.T) {
	for _, tt := range []struct {
		name     string
		manual   []string
		families []v1.IPFamily
		expected []string
		ranges   []v1beta2.IPRange
	}{
		{
			name:     "dual-stack skips a manual single-stack IP",
			manual:   []string{"10.10.10.1"},
			families: []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol},
			expected: []string{"2001:db8:10::1", "10.10.10.2"},
		},
		{
			name:     "dual-stack skips a manual pair instead of looking for its partner",
			manual:   []string{"10.10.10.1", "2001:db8:10::2"},
			families: []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol},
			expected: []string{"10.10.10.2", "2001:db8:10::1"},
		},
		{
			name:     "dual-stack skips a manual pair even when both IPs are the first choices",
			manual:   []string{"10.10.10.1", "2001:db8:10::1"},
			families: []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol},
			expected: []string{"2001:db8:10::2", "10.10.10.2"},
		},
		{
			name:     "single-stack skips an IP from a manual pair",
			manual:   []string{"10.10.10.1", "2001:db8:10::1"},
			expected: []string{"10.10.10.2"},
		},
		{
			name:     "single-stack skips a manual single-stack IP",
			manual:   []string{"10.10.10.1"},
			expected: []string{"10.10.10.2"},
		},
		{
			name:     "exhausting the second family releases all reservations",
			manual:   []string{"10.10.10.1"},
			families: []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol},
			ranges: []v1beta2.IPRange{
				{Start: "10.10.10.1", End: "10.10.10.1"},
				{Start: "2001:db8:10::1", End: "2001:db8:10::1"},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pool := newDualStackExternalIPPool("pool")
			if tt.ranges != nil {
				pool.Spec.IPRanges = tt.ranges
			}
			manual := newDualStackEgress("manual", "", tt.manual)
			egress := newDualStackEgress("automatic", pool.Name, nil)
			egress.Spec.IPFamilies = tt.families
			controller := startEgressIPController(t, pool, manual, egress)
			controller.restoreIPAllocations(nil)
			// Use a separate client for the admission lookup because the fake client holds
			// its lock while running patch reactors.
			validator := &EgressController{
				crdClient:           fakeversioned.NewSimpleClientset(manual),
				egressIndexer:       controller.egressIndexer,
				externalIPAllocator: controller.externalIPAllocator,
			}
			client := controller.crdClient.(*fakeversioned.Clientset)
			patches := 0
			client.Lock()
			client.PrependReactor("patch", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
				patches++
				var patch struct {
					Spec v1beta2.EgressSpec `json:"spec"`
				}
				if err := json.Unmarshal(action.(k8stesting.PatchAction).GetPatch(), &patch); err != nil {
					return true, nil, err
				}
				candidate := egress.DeepCopy()
				candidate.Spec.EgressIPs = patch.Spec.EgressIPs
				if allowed, reason := validator.validateV1beta2EgressRequest(admv1.Update, egress, candidate); !allowed {
					return true, nil, errors.NewForbidden(v1beta2.Resource("egresses"), egress.Name, fmt.Errorf("%s", reason))
				}
				if patches == 1 {
					return true, nil, errors.NewConflict(v1beta2.Resource("egresses"), egress.Name, fmt.Errorf("resource version changed"))
				}
				return false, nil, nil
			})
			client.Unlock()
			if len(tt.expected) == 0 {
				require.Error(t, controller.syncEgress(egress.Name))
				assert.Zero(t, patches)
				for _, ipRange := range tt.ranges {
					ip := net.ParseIP(ipRange.Start)
					require.NoError(t, controller.externalIPAllocator.UpdateIPAllocation(pool.Name, ip))
					require.NoError(t, controller.externalIPAllocator.ReleaseIP(pool.Name, ip))
				}
				return
			}
			err := controller.syncEgress(egress.Name)
			require.True(t, errors.IsConflict(err), "expected an injected patch conflict, got %v", err)
			checkExternalIPPoolUsed(t, controller, pool.Name, 0)
			require.NoError(t, controller.syncEgress(egress.Name))
			stored, err := client.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, tt.expected, stored.Spec.EgressIPs)
			assert.Equal(t, tt.families, stored.Spec.IPFamilies)
			checkExternalIPPoolUsed(t, controller, pool.Name, len(tt.expected))
		})
	}
}

func TestRestoreEgressIPsAfterPoolChange(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ipv6CIDR   string
		newRequest bool
	}{
		{name: "all previous IPs are stale", ipv6CIDR: "2001:db8:20::/120"},
		{name: "one previous IP is stale", ipv6CIDR: "2001:db8:10::/120"},
		{name: "do not overwrite a new explicit request", ipv6CIDR: "2001:db8:20::/120", newRequest: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := newExternalIPPool("pool", "192.0.2.0/24", "", "")
			pool.Spec.IPRanges = append(pool.Spec.IPRanges, v1beta2.IPRange{CIDR: tc.ipv6CIDR})
			egress := newDualStackEgress("egress", pool.Name, []string{"2001:db8:10::2", "10.10.10.2"})
			controller := startEgressIPController(t, pool, egress)
			controller.restoreIPAllocations([]*v1beta2.Egress{egress})
			checkExternalIPPoolUsed(t, controller, pool.Name, 0)
			if tc.newRequest {
				egress = egress.DeepCopy()
				egress.Spec.EgressIPs = []string{"2001:db8:30::1000", "192.0.2.3"}
				_, updated, err := controller.syncEgressIP(egress)
				require.Error(t, err)
				assert.Equal(t, egress.Spec.EgressIPs, updated.Spec.EgressIPs)
				checkExternalIPPoolUsed(t, controller, pool.Name, 0)
				return
			}
			_, updated, err := controller.syncEgressIP(egress)
			require.NoError(t, err)
			ipv6 := "2001:db8:20::1"
			if tc.ipv6CIDR == "2001:db8:10::/120" {
				ipv6 = "2001:db8:10::1"
			}
			assert.Equal(t, []string{ipv6, "192.0.2.1"}, updated.Spec.EgressIPs)
			assert.Equal(t, []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol}, updated.Spec.IPFamilies)
			checkExternalIPPoolUsed(t, controller, pool.Name, 2)
		})
	}
}

func TestRestoreEgressIPsAfterPoolDeletion(t *testing.T) {
	egress := newDualStackEgress("egress", "pool", []string{"2001:db8:10::2", "10.10.10.2"})
	controller := startEgressIPController(t, egress)
	controller.restoreIPAllocations([]*v1beta2.Egress{egress})
	_, cleared, err := controller.syncEgressIP(egress)
	require.EqualError(t, err, "ExternalIPPool pool does not exist")
	assert.Empty(t, cleared.Spec.EgressIPs)
	assert.Equal(t, []v1.IPFamily{v1.IPv6Protocol, v1.IPv4Protocol}, cleared.Spec.IPFamilies)

	// A second restart after cleanup must still allocate two addresses in the original order.
	restarted := startEgressIPController(t, newDualStackExternalIPPool("pool"), cleared)
	restarted.restoreIPAllocations([]*v1beta2.Egress{cleared})
	_, updated, err := restarted.syncEgressIP(cleared)
	require.NoError(t, err)
	assert.Equal(t, []string{"2001:db8:10::1", "10.10.10.1"}, updated.Spec.EgressIPs)
	checkExternalIPPoolUsed(t, restarted, "pool", 2)
}

func TestRecreateSingleStackPoolWithDifferentFamily(t *testing.T) {
	for _, tt := range []struct {
		name, oldIP, newCIDR, newIP string
	}{
		{name: "IPv4 to IPv6", oldIP: "192.0.2.1", newCIDR: "2001:db8::/120", newIP: "2001:db8::1"},
		{name: "IPv6 to IPv4", oldIP: "2001:db8::1", newCIDR: "192.0.2.0/24", newIP: "192.0.2.1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			egress := newEgress("egress", tt.oldIP, "pool", nil, nil, nil)
			controller := startEgressIPController(t, egress)
			controller.restoreIPAllocations([]*v1beta2.Egress{egress})
			_, cleared, err := controller.syncEgressIP(egress)
			require.Error(t, err)
			assert.Empty(t, cleared.Spec.EgressIPs)
			assert.Empty(t, cleared.Spec.IPFamilies)

			// Recreating the pool after cleanup or a restart must retain default single-stack allocation.
			restarted := startEgressIPController(t, newExternalIPPool("pool", tt.newCIDR, "", ""), cleared)
			restarted.restoreIPAllocations([]*v1beta2.Egress{cleared})
			_, updated, err := restarted.syncEgressIP(cleared)
			require.NoError(t, err)
			assert.Equal(t, []string{tt.newIP}, updated.Spec.EgressIPs)
			assert.Empty(t, updated.Spec.IPFamilies)
			checkExternalIPPoolUsed(t, restarted, "pool", 1)
		})
	}
}

func TestSyncEgressConflictPreservesAllocatedCondition(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	egress := newDualStackEgress("egress", pool.Name, nil)
	egress.Spec.IPFamilies = []v1.IPFamily{v1.IPv4Protocol, v1.IPv6Protocol}
	egress.Status.Conditions = []metav1.Condition{{Type: v1beta2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated"}}
	controller := startEgressIPController(t, pool, egress)
	controller.restoreIPAllocations(nil)
	client := controller.crdClient.(*fakeversioned.Clientset)
	client.Lock()
	client.PrependReactor("patch", "egresses", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.NewConflict(v1beta2.Resource("egresses"), egress.Name, fmt.Errorf("concurrent spec update"))
	})
	client.Unlock()
	require.True(t, errors.IsConflict(controller.syncEgress(egress.Name)))
	stored, err := client.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, egress.Status.Conditions, stored.Status.Conditions)
	checkExternalIPPoolUsed(t, controller, pool.Name, 0)
}
