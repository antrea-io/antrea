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

package ipam

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	crdv1b1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	fakecrd "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	listers "antrea.io/antrea/v2/pkg/client/listers/crd/v1beta1"
	annotation "antrea.io/antrea/v2/pkg/ipam"
	"antrea.io/antrea/v2/pkg/util/k8s"
)

type fakeAntreaIPAMController struct {
	*AntreaIPAMController
	fakeK8sClient      *fake.Clientset
	fakeCRDClient      *fakecrd.Clientset
	informerFactory    informers.SharedInformerFactory
	crdInformerFactory crdinformers.SharedInformerFactory
	poolLister         listers.IPPoolLister
}

func newFakeAntreaIPAMController(pool *crdv1b1.IPPool, namespace *corev1.Namespace, statefulSet *appsv1.StatefulSet) *fakeAntreaIPAMController {
	crdClient := fakecrd.NewSimpleClientset(pool)
	k8sClient := fake.NewSimpleClientset(namespace, statefulSet)

	informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
	namespaceInformer := informerFactory.Core().V1().Namespaces()
	podInformer := informerFactory.Core().V1().Pods()
	statefulSetInformer := informerFactory.Apps().V1().StatefulSets()
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	poolInformer := crdInformerFactory.Crd().V1beta1().IPPools()
	poolLister := poolInformer.Lister()

	controller := NewAntreaIPAMController(crdClient, poolInformer, namespaceInformer, podInformer, statefulSetInformer)
	return &fakeAntreaIPAMController{
		AntreaIPAMController: controller,
		fakeK8sClient:        k8sClient,
		fakeCRDClient:        crdClient,
		informerFactory:      informerFactory,
		crdInformerFactory:   crdInformerFactory,
		poolLister:           poolLister,
	}
}

func initTestObjects(annotateNamespace bool, annotateStatefulSet bool, replicas int32) (*corev1.Namespace, *crdv1b1.IPPool, *appsv1.StatefulSet) {
	namespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: uuid.NewV4().String(),
		},
	}
	ipRange := crdv1b1.IPRange{
		Start: "10.2.2.100",
		End:   "10.2.2.110",
	}

	subnetInfo := crdv1b1.SubnetInfo{
		Gateway:      "10.2.2.1",
		PrefixLength: 24,
	}

	pool := &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: uuid.NewV4().String()},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges:   []crdv1b1.IPRange{ipRange},
			SubnetInfo: subnetInfo,
		},
	}

	if annotateNamespace {
		namespace.Annotations = map[string]string{annotation.AntreaIPAMAnnotationKey: pool.Name}
	}

	statefulSet := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      uuid.NewV4().String(),
			Namespace: namespace.Name,
		},
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Name:        namespace.Name,
					Annotations: map[string]string{annotation.AntreaIPAMAnnotationKey: pool.Name},
				},
			},
			Replicas: &replicas,
		},
	}

	if annotateStatefulSet {
		statefulSet.Spec.Template.Annotations = map[string]string{annotation.AntreaIPAMAnnotationKey: pool.Name}
	}

	return namespace, pool, statefulSet
}

func verifyPoolAllocatedSize(ctx context.Context, t *testing.T, poolName string, poolLister listers.IPPoolLister, size int) {
	err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 1*time.Second, true,
		func(ctx context.Context) (bool, error) {
			pool, err := poolLister.Get(poolName)
			if err != nil {
				return false, nil
			}
			if len(pool.Status.IPAddresses) == size {
				return true, nil
			}

			return false, nil
		})

	require.NoError(t, err)
}

func TestStatefulSetLifecycle(t *testing.T) {
	tests := []struct {
		name                string
		dedicatedPool       bool
		replicas            int32
		expectAllocatedSize int
	}{
		{
			name:                "Dedicated pool",
			dedicatedPool:       true,
			replicas:            5,
			expectAllocatedSize: 5,
		},
		{
			name:                "Full reservation of dedicated pool",
			dedicatedPool:       true,
			replicas:            11,
			expectAllocatedSize: 11,
		},
		{
			name:                "Namespace pool",
			dedicatedPool:       false,
			replicas:            7,
			expectAllocatedSize: 7,
		},
		{
			name:                "No enough IPs",
			dedicatedPool:       false,
			replicas:            20,
			expectAllocatedSize: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			stopCh := make(chan struct{})
			defer close(stopCh)

			namespace, pool, statefulSet := initTestObjects(!tt.dedicatedPool, tt.dedicatedPool, tt.replicas)
			controller := newFakeAntreaIPAMController(pool, namespace, statefulSet)
			controller.informerFactory.Start(stopCh)
			controller.crdInformerFactory.Start(stopCh)
			controller.informerFactory.WaitForCacheSync(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)

			go controller.Run(stopCh)

			// Verify create event was handled by the controller
			verifyPoolAllocatedSize(ctx, t, pool.Name, controller.poolLister, tt.expectAllocatedSize)

			// Delete StatefulSet
			controller.fakeK8sClient.AppsV1().StatefulSets(namespace.Name).Delete(ctx, statefulSet.Name, metav1.DeleteOptions{})

			// Verify Delete event was processed
			verifyPoolAllocatedSize(ctx, t, pool.Name, controller.poolLister, 0)
		})
	}
}

// Test for cleanup on controller startup: stale addresses that belong no StatefulSet objects
// that no longer exist should be cleaned up.
func TestReleaseStaleAddresses(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)

	namespace, pool, statefulSet := initTestObjects(true, false, 0)

	activeSetOwner := crdv1b1.StatefulSetOwner{
		Name:      statefulSet.Name,
		Namespace: namespace.Name,
	}

	staleSetOwner := crdv1b1.StatefulSetOwner{
		Name:      uuid.NewV4().String(),
		Namespace: namespace.Name,
	}

	stalePodOwner := crdv1b1.PodOwner{
		Name:      uuid.NewV4().String(),
		Namespace: namespace.Name,
	}

	activePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "active-pod",
			Namespace: namespace.Name,
		},
	}

	addresses := []crdv1b1.IPAddressState{
		{IPAddress: "10.2.2.12",
			Phase: crdv1b1.IPAddressPhaseReserved,
			Owner: crdv1b1.IPAddressOwner{StatefulSet: &activeSetOwner}},
		{IPAddress: "20.2.2.13",
			Phase: crdv1b1.IPAddressPhaseReserved,
			Owner: crdv1b1.IPAddressOwner{StatefulSet: &staleSetOwner}},
		{IPAddress: "20.2.2.14",
			Phase: crdv1b1.IPAddressPhaseReserved,
			Owner: crdv1b1.IPAddressOwner{StatefulSet: &staleSetOwner}},
		{IPAddress: "20.2.2.15",
			Phase: crdv1b1.IPAddressPhaseAllocated,
			Owner: crdv1b1.IPAddressOwner{StatefulSet: &activeSetOwner,
				Pod: &stalePodOwner},
		},
	}

	pool.Status = crdv1b1.IPPoolStatus{
		IPAddresses: addresses,
	}

	controller := newFakeAntreaIPAMController(pool, namespace, statefulSet)
	controller.informerFactory.Start(stopCh)
	controller.crdInformerFactory.Start(stopCh)
	controller.informerFactory.WaitForCacheSync(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)

	terminatedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      uuid.NewV4().String(),
			Namespace: namespace.Name,
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodFailed,
		},
	}
	_, err := controller.fakeK8sClient.CoreV1().Pods(namespace.Name).Create(context.Background(), terminatedPod, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = controller.fakeK8sClient.CoreV1().Pods(namespace.Name).Create(context.Background(), activePod, metav1.CreateOptions{})
	require.NoError(t, err)

	go controller.Run(stopCh)

	// verify two stale entries were deleted, one updated to Reserved status
	err = wait.PollUntilContextTimeout(context.Background(), 100*time.Millisecond, 2*time.Second, true, func(ctx context.Context) (bool, error) {
		pool, err := controller.poolLister.Get(pool.Name)
		if err != nil {
			return false, nil
		}

		if len(pool.Status.IPAddresses) != 2 {
			t.Logf("IP Pool status: %v", pool.Status.IPAddresses)
			return false, nil
		}

		for _, addr := range pool.Status.IPAddresses {
			if addr.Phase != crdv1b1.IPAddressPhaseReserved {
				return true, fmt.Errorf("Incorrect phase %s after cleanup", addr.Phase)
			}
		}

		return true, nil
	})

	require.NoError(t, err)
}

func TestCleanUpStaleSecondaryIPAddresses(t *testing.T) {
	namespace, pool, statefulSet := initTestObjects(false, false, 0)
	localPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "local-pod", Namespace: namespace.Name},
		Spec:       corev1.PodSpec{NodeName: "local-node"},
	}
	remotePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "remote-pod", Namespace: namespace.Name},
		Spec:       corev1.PodSpec{NodeName: "remote-node"},
	}
	terminatedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "terminated-pod", Namespace: namespace.Name},
		Spec:       corev1.PodSpec{NodeName: "remote-node"},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	for i, owner := range []crdv1b1.PodOwner{
		{Name: localPod.Name, Namespace: namespace.Name, ContainerID: "local-container", IFName: "eth1"},
		{Name: remotePod.Name, Namespace: namespace.Name, ContainerID: "remote-container", IFName: "eth1"},
		{Name: remotePod.Name, Namespace: namespace.Name, ContainerID: "remote-container", IFName: "eth2"},
		{Name: "deleted-pod", Namespace: namespace.Name, ContainerID: "deleted-container", IFName: "eth1"},
		{Name: terminatedPod.Name, Namespace: namespace.Name, ContainerID: "terminated-container", IFName: "eth1"},
	} {
		pool.Status.IPAddresses = append(pool.Status.IPAddresses, crdv1b1.IPAddressState{
			IPAddress: fmt.Sprintf("10.2.2.%d", 100+i),
			Phase:     crdv1b1.IPAddressPhaseAllocated,
			Owner:     crdv1b1.IPAddressOwner{Pod: &owner},
		})
	}
	c := newFakeAntreaIPAMController(pool, namespace, statefulSet)
	poolStore := c.ipPoolInformer.Informer().GetIndexer()
	require.NoError(t, poolStore.Add(pool))
	podStore := c.informerFactory.Core().V1().Pods().Informer().GetIndexer()
	for _, pod := range []*corev1.Pod{localPod, remotePod, terminatedPod} {
		require.NoError(t, podStore.Add(pod))
	}

	// The Controller's global cache preserves live Pods on every Node, and
	// reclaims secondary allocations for deleted or terminated Pods.
	c.cleanUpStaleIPAddresses()
	updated, err := c.fakeCRDClient.CrdV1beta1().IPPools().Get(context.Background(), pool.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, pool.Status.IPAddresses[:3], updated.Status.IPAddresses)

	require.NoError(t, poolStore.Update(updated))
	require.NoError(t, podStore.Delete(remotePod))
	c.cleanUpStaleIPAddresses()
	updated, err = c.fakeCRDClient.CrdV1beta1().IPPools().Get(context.Background(), pool.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, pool.Status.IPAddresses[:1], updated.Status.IPAddresses)
	assert.Empty(t, c.fakeK8sClient.Actions(), "global Pod cleanup must use the informer cache")
}

func TestAntreaIPAMController_getIPPoolsForStatefulSet(t *testing.T) {
	tests := []struct {
		name          string
		prepareFunc   func(*appsv1.StatefulSet)
		hasIPPool     bool
		expectedIPs   []net.IP
		wantErrSubstr string
	}{
		{
			name: "no annotation",
			prepareFunc: func(sts *appsv1.StatefulSet) {
				delete(sts.Spec.Template.Annotations, annotation.AntreaIPAMAnnotationKey)
			},
			hasIPPool:   false,
			expectedIPs: nil,
		},
		{
			name:        "ippool",
			prepareFunc: func(sts *appsv1.StatefulSet) {},
			hasIPPool:   true,
			expectedIPs: nil,
		},
		{
			name: "valid ip",
			prepareFunc: func(sts *appsv1.StatefulSet) {
				sts.Spec.Template.Annotations[annotation.AntreaIPAMPodIPAnnotationKey] = "10.2.2.109"
			},
			hasIPPool:   true,
			expectedIPs: []net.IP{net.ParseIP("10.2.2.109")},
		},
		{
			name: "invalid ip",
			prepareFunc: func(sts *appsv1.StatefulSet) {
				sts.Spec.Template.Annotations[annotation.AntreaIPAMPodIPAnnotationKey] = "10.2.2.109, a.b.c.d"
			},
			wantErrSubstr: `invalid IP "a.b.c.d"`,
		},
		{
			name: "duplicate ipv4",
			prepareFunc: func(sts *appsv1.StatefulSet) {
				sts.Spec.Template.Annotations[annotation.AntreaIPAMPodIPAnnotationKey] = "10.2.2.109,10.2.2.110"
			},
			wantErrSubstr: fmt.Sprintf("multiple IPv4 addresses in %s annotation", annotation.AntreaIPAMPodIPAnnotationKey),
		},
		{
			name: "duplicate ipv6",
			prepareFunc: func(sts *appsv1.StatefulSet) {
				sts.Spec.Template.Annotations[annotation.AntreaIPAMPodIPAnnotationKey] = "fd00::1,fd00::2"
			},
			wantErrSubstr: fmt.Sprintf("multiple IPv6 addresses in %s annotation", annotation.AntreaIPAMPodIPAnnotationKey),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			namespace, pool, statefulSet := initTestObjects(false, true, 1)
			tt.prepareFunc(statefulSet)
			controller := newFakeAntreaIPAMController(pool, namespace, statefulSet)
			controller.informerFactory.Start(stopCh)
			controller.crdInformerFactory.Start(stopCh)
			controller.informerFactory.WaitForCacheSync(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)

			gotIPPools, gotIPs, err := controller.getIPPoolsForStatefulSet(statefulSet)
			if tt.wantErrSubstr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantErrSubstr)
				require.Nil(t, gotIPPools)
				require.Nil(t, gotIPs)
				return
			}
			require.NoError(t, err)
			var want []string
			if tt.hasIPPool {
				want = []string{pool.Name}
			}
			assert.Equalf(t, want, gotIPPools, "Unexpected IPPool result")
			assert.Equalf(t, tt.expectedIPs, gotIPs, "Unexpected IP result")
		})
	}
}

// Creates fake IPPools with N addresses each
func makeFakeIPPools(poolCount, ipsPerPool int) []*crdv1b1.IPPool {
	var pools []*crdv1b1.IPPool
	for i := 0; i < poolCount; i++ {
		pool := &crdv1b1.IPPool{
			ObjectMeta: metav1.ObjectMeta{
				Name: fmt.Sprintf("pool-%d", i),
			},
			Status: crdv1b1.IPPoolStatus{
				IPAddresses: []crdv1b1.IPAddressState{},
			},
		}

		for j := 0; j < ipsPerPool; j++ {
			ip := crdv1b1.IPAddressState{
				IPAddress: fmt.Sprintf("10.0.%d.%d", i, j),
				Phase:     crdv1b1.IPAddressPhaseAllocated,
			}
			// Randomly assign Pod/StatefulSet owner
			ip.Owner.Pod = &crdv1b1.PodOwner{
				Namespace:   "default",
				Name:        fmt.Sprintf("pod-%d-%d", i, j),
				ContainerID: fmt.Sprintf("container-%d-%d", i, j),
			}
			ip.Owner.StatefulSet = &crdv1b1.StatefulSetOwner{
				Namespace: "default",
				Name:      fmt.Sprintf("ss-%d", i),
				Index:     1,
			}
			pool.Status.IPAddresses = append(pool.Status.IPAddresses, ip)
		}
		pools = append(pools, pool)
	}
	return pools
}

func BenchmarkCleanUpStaleIPAddresses(b *testing.B) {
	benchmarks := []struct {
		name       string
		poolCount  int
		ipsPerPool int
	}{
		// Sample result for small:
		//   1515	    764513 ns/op	  292771 B/op	    5255 allocs/op
		{"Small", 10, 50},
		// Sample result for medium:
		// 39	  27798675 ns/op	10321643 B/op	  202300 allocs/op
		{"Medium", 100, 200},
		// Sample result for large:
		// 5	 205046442 ns/op	126322694 B/op	 2510655 allocs/op
		{"Large", 500, 500},
	}

	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			stopCh := make(chan struct{})
			defer close(stopCh)

			c := newFakeAntreaIPAMController(&crdv1b1.IPPool{}, &corev1.Namespace{}, &appsv1.StatefulSet{})
			watcher := watch.NewFake()
			c.fakeCRDClient.PrependWatchReactor("ippools", k8stesting.DefaultWatchReactor(watcher, nil))
			c.informerFactory.Start(stopCh)
			c.crdInformerFactory.Start(stopCh)
			c.informerFactory.WaitForCacheSync(stopCh)
			c.crdInformerFactory.WaitForCacheSync(stopCh)

			pools := makeFakeIPPools(bm.poolCount, bm.ipsPerPool)
			for _, p := range pools {
				_, _ = c.fakeCRDClient.CrdV1beta1().IPPools().Create(context.TODO(), p, metav1.CreateOptions{})
				watcher.Add(p)
			}
			cache.WaitForCacheSync(stopCh, c.ipPoolInformer.Informer().HasSynced)

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c.cleanUpStaleIPAddresses()
			}
		})
	}
}

func TestEnqueueStatefulSetDeleteEvent_Tombstone(t *testing.T) {
	namespace, pool, statefulSet := initTestObjects(false, true, 3)
	controller := newFakeAntreaIPAMController(pool, namespace, statefulSet)

	expectedKey := k8s.NamespacedName(statefulSet.Namespace, statefulSet.Name)

	// Deliver the delete as a tombstone, as the informer does after a watch reconnect.
	controller.enqueueStatefulSetDeleteEvent(cache.DeletedFinalStateUnknown{
		Key: expectedKey,
		Obj: statefulSet,
	})

	require.Equal(t, 1, controller.statefulSetQueue.Len())
	key, _ := controller.statefulSetQueue.Get()
	assert.Equal(t, expectedKey, key)
}
