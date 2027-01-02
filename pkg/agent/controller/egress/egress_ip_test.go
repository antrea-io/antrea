//go:build !windows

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

package egress

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/events"

	"antrea.io/antrea/v2/pkg/agent/memberlist"
	cpv1b2 "antrea.io/antrea/v2/pkg/apis/controlplane/v1beta2"
	crdv1b2 "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
)

const fakeLocalEgressIPv6 = "2001:db8::10"

func parseEgressTestIPs(ips []string) []net.IP {
	parsed := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		parsed = append(parsed, net.ParseIP(ip))
	}
	return parsed
}

func newIPGroupTestController(t *testing.T, objects ...runtime.Object) *fakeController {
	c := newFakeController(t, objects)
	t.Cleanup(c.queue.ShutDown)
	t.Cleanup(c.egressIPScheduler.queue.ShutDown)
	t.Cleanup(c.eventBroadcaster.Shutdown)
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(fakeLocalEgressIP1, fakeLocalEgressIPv6)}
	for _, object := range objects {
		switch object := object.(type) {
		case *crdv1b2.Egress:
			require.NoError(t, c.egressInformer.GetIndexer().Add(object))
		case *crdv1b2.ExternalIPPool:
			require.NoError(t, c.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer().GetIndexer().Add(object))
		}
	}
	return c
}

func TestEgressIPIndexSkipsInvalidIPs(t *testing.T) {
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "egress"},
		Spec:       crdv1b2.EgressSpec{EgressIPs: []string{"invalid", "2001:0db8::10"}},
	}
	c := newIPGroupTestController(t, egress)
	indexer := c.egressInformer.GetIndexer()
	objects, err := indexer.ByIndex(egressIPIndex, "<nil>")
	require.NoError(t, err)
	assert.Empty(t, objects)
	objects, err = indexer.ByIndex(egressIPIndex, fakeLocalEgressIPv6)
	require.NoError(t, err)
	assert.Equal(t, []interface{}{egress}, objects)
}

func TestSyncEgressIPGroup(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("IPv6First=%t", reverse), func(t *testing.T) {
			ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
			if reverse {
				slices.Reverse(ips)
			}
			egress := &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "dual-stack"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool, Bandwidth: &fakeBandwidth},
				Status:     crdv1b2.EgressStatus{Conditions: []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated"}}},
			}
			pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
			c := newIPGroupTestController(t, egress, pool)
			c.egressIPScheduler.schedule()
			c.addEgressGroup(&cpv1b2.EgressGroup{ObjectMeta: egress.ObjectMeta,
				GroupMembers: []cpv1b2.GroupMember{{Pod: &cpv1b2.PodReference{Namespace: "ns1", Name: "pod1"}}}})
			parsedIPs := []net.IP{net.ParseIP(ips[0]), net.ParseIP(ips[1])}
			c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
			for _, ip := range ips {
				c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(true, nil)
			}
			c.mockOFClient.EXPECT().InstallSNATMarkFlows(parsedIPs, uint32(1))
			c.mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
			c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), parsedIPs, uint32(1))
			require.NoError(t, c.syncEgress(egress.Name))

			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), egress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, ips, stored.Status.EgressIPs)
			assert.Equal(t, fakeNode, stored.Status.EgressNode)
			assert.Equal(t, metav1.ConditionTrue, meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAssigned).Status)
			assert.Equal(t, metav1.ConditionTrue, meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAllocated).Status)
			for _, family := range []bool{false, true} {
				ip, err := c.GetEgressIPByMark(1, family)
				require.NoError(t, err)
				assert.Equal(t, family, net.ParseIP(ip).To4() == nil)
			}

			// A later sync is idempotent and does not reinstall either family's datapath.
			require.NoError(t, c.egressInformer.GetIndexer().Update(stored))
			for _, ip := range ips {
				c.mockIPAssigner.EXPECT().AssignIP(ip, nil, false).Return(false, nil)
			}
			require.NoError(t, c.syncEgress(egress.Name))

			c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
			c.mockOFClient.EXPECT().UninstallEgressQoS(uint32(1))
			c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
			c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
			for _, ip := range ips {
				c.mockIPAssigner.EXPECT().UnassignIP(ip)
			}
			require.NoError(t, c.egressInformer.GetIndexer().Delete(stored))
			require.NoError(t, c.syncEgress(egress.Name))
			assert.Empty(t, c.egressIPGroups)
			assert.Empty(t, c.egressStates)
		})
	}
}

func TestAssignEgressIPGroupFailureRespectsRetryDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
		egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "dual"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool}}
		pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
		c := newIPGroupTestController(t, egress, pool)
		localIPs := sets.New[string]()
		c.localIPDetector = &fakeLocalIPDetector{localIPs: localIPs}
		c.egressIPScheduler.schedule()

		c.mockIPAssigner.EXPECT().AssignIP(ips[0], nil, true).DoAndReturn(func(string, *crdv1b2.SubnetInfo, bool) (bool, error) {
			if localIPs.Has(ips[0]) {
				return false, nil
			}
			localIPs.Insert(ips[0])
			c.onLocalIPUpdate(ips[0], true)
			return true, nil
		}).Times(2)
		c.mockIPAssigner.EXPECT().AssignIP(ips[1], nil, true).Return(false, fmt.Errorf("second assignment failed")).Times(2)
		c.mockIPAssigner.EXPECT().UnassignIP(ips[0]).DoAndReturn(func(string) (bool, error) {
			localIPs.Delete(ips[0])
			c.onLocalIPUpdate(ips[0], false)
			return true, nil
		}).AnyTimes()

		require.True(t, c.processNextWorkItem())
		require.Equal(t, 1, c.queue.Len(), "the first address addition can trigger one immediate sync")
		require.True(t, c.processNextWorkItem())
		require.Zero(t, c.queue.Len(), "repeated assignment failures must not enqueue another immediate sync")
		assert.True(t, localIPs.Has(ips[0]))
		synctest.Wait()
		time.Sleep(minRetryDelay)
		synctest.Wait()
		require.Equal(t, 1, c.queue.Len(), "the failed Egress should retry after the delay")

		require.NoError(t, c.egressInformer.GetIndexer().Delete(egress))
		c.mockIPAssigner.EXPECT().UnassignIP(ips[1])
		require.True(t, c.processNextWorkItem())
		assert.Empty(t, localIPs, "deletion should remove the partially assigned address")
		assert.Empty(t, c.egressIPGroups)
	})
}

func TestSyncEgressStatusVersionAfterConflict(t *testing.T) {
	pair := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	for _, tt := range []struct {
		name     string
		specIPs  []string
		result   scheduleResult
		versions []string
	}{
		{"dual-stack scheduler result", pair, scheduleResult{ips: pair, node: fakeNode}, []string{"v1beta2", "v1beta2"}},
		{"clearing assignment after a status-only conflict", pair[:1], scheduleResult{err: fmt.Errorf("no Node available")}, []string{"v1beta1", "v1beta2"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stale := &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egress", ResourceVersion: "1"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: tt.specIPs, ExternalIPPool: fakeExternalIPPool},
				Status: crdv1b2.EgressStatus{Conditions: []metav1.Condition{
					{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue},
				}},
			}
			if tt.result.err != nil {
				// Keep the same owner across the conflict so the retry can exercise the API version change.
				stale.Status.EgressNode = fakeNode2
				stale.Status.EgressIPs = tt.specIPs
			}
			c := newIPGroupTestController(t, stale, &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}})
			tt.result.egress = stale
			c.egressIPScheduler.scheduleResults[stale.Name] = &tt.result
			latest := stale.DeepCopy()
			latest.ResourceVersion = "2"
			latest.Status = crdv1b2.EgressStatus{
				EgressNode: fakeNode2,
				EgressIPs:  pair,
				Conditions: []metav1.Condition{{
					Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue, Reason: "Allocated",
					LastTransitionTime: metav1.NewTime(time.Unix(1000, 0)),
				}},
			}
			require.NoError(t, c.crdClient.Tracker().Update(crdv1b2.SchemeGroupVersion.WithResource("egresses"), latest, ""))
			var versions []string
			c.crdClient.PrependReactor("update", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
				require.Equal(t, "status", action.GetSubresource())
				versions = append(versions, action.GetResource().Version)
				if len(versions) == 1 {
					return true, nil, apierrors.NewConflict(crdv1b2.Resource("egresses"), stale.Name, fmt.Errorf("concurrent update"))
				}
				return false, nil, nil
			})
			ips := tt.result.ips
			for _, ip := range ips {
				c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true)
			}
			if len(ips) > 0 {
				c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
				c.mockOFClient.EXPECT().InstallSNATMarkFlows(parseEgressTestIPs(ips), uint32(1))
			}
			require.NoError(t, c.syncEgress(stale.Name))
			assert.Equal(t, tt.versions, versions)
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), stale.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, ips, stored.Status.EgressIPs)
			assert.Equal(t, latest.Spec, stored.Spec)
			assert.Equal(t, &latest.Status.Conditions[0], meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAllocated))
		})
	}
}

func TestUpdateEgressStatusConflictPreservesNewAssignment(t *testing.T) {
	pair := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	for _, tt := range []struct {
		name       string
		ips        []string
		assignErr  error
		noNode     bool
		change     func(*crdv1b2.Egress)
		apiVersion string
	}{
		{
			name:       "another Node took over after a local failure",
			ips:        pair,
			assignErr:  fmt.Errorf("replacement failed"),
			apiVersion: "v1beta2",
		},
		{
			name:       "another Node assigned the IPs after scheduling found no Node",
			ips:        pair,
			assignErr:  memberlist.ErrNoNodeAvailable,
			noNode:     true,
			apiVersion: "v1beta2",
		},
		{
			name: "dual-stack addresses changed",
			ips:  pair,
			change: func(egress *crdv1b2.Egress) {
				egress.Spec.EgressIPs = []string{fakeLocalEgressIP2, "2001:db8::20"}
			},
			apiVersion: "v1beta2",
		},
		{
			name: "allocator rejected the group during assignment",
			ips:  pair,
			change: func(egress *crdv1b2.Egress) {
				egress.Status.Conditions = []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionFalse}}
			},
			apiVersion: "v1beta2",
		},
		{
			name:      "pool changed after scheduling failure",
			ips:       pair[:1],
			assignErr: fmt.Errorf("no Node available"),
			change: func(egress *crdv1b2.Egress) {
				egress.Spec.ExternalIPPool = "new-pool"
			},
			apiVersion: "v1beta1",
		},
		{
			name: "Egress recreated with the same spec",
			ips:  pair[:1],
			change: func(egress *crdv1b2.Egress) {
				egress.UID = "new-uid"
			},
			apiVersion: "v1beta1",
		},
		{
			name: "requested IP families changed",
			ips:  pair[:1],
			change: func(egress *crdv1b2.Egress) {
				egress.Spec.IPFamilies = append(egress.Spec.IPFamilies, "IPv4")
			},
			apiVersion: "v1beta1",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stale := &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "egress", UID: "old-uid", ResourceVersion: "1"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: tt.ips, ExternalIPPool: fakeExternalIPPool},
			}
			latest := stale.DeepCopy()
			latest.ResourceVersion = "2"
			if tt.change != nil {
				tt.change(latest)
			}
			latest.Status.EgressIPs = latest.Spec.EgressIPs
			latest.Status.EgressNode = fakeNode2
			c := newIPGroupTestController(t, latest)
			conflict := apierrors.NewConflict(crdv1b2.Resource("egresses"), stale.Name, fmt.Errorf("concurrent update"))
			firstWrite := true
			c.crdClient.PrependReactor("update", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
				require.Equal(t, "status", action.GetSubresource())
				if firstWrite {
					firstWrite = false
					return true, nil, conflict
				}
				return false, nil, nil
			})
			assignedIPs := tt.ips
			if tt.assignErr != nil {
				assignedIPs = nil
			}
			egressNode := fakeNode
			if tt.noNode {
				egressNode = ""
			}
			assert.ErrorIs(t, c.updateEgressStatus(stale, assignedIPs, egressNode, tt.assignErr), conflict)
			actions := c.crdClient.Actions()
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), stale.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, latest.Status, stored.Status)
			require.Len(t, actions, 2, "expected one status update and one refresh")
			assert.True(t, actions[0].Matches("update", "egresses"))
			assert.True(t, actions[1].Matches("get", "egresses"))
			for _, action := range actions {
				assert.Equal(t, tt.apiVersion, action.GetResource().Version)
			}
		})
	}
}

func TestEgressIPGroupSharingAndOverlap(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	first := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "first"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, Bandwidth: &fakeBandwidth}}
	second := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "second"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips}}
	c := newIPGroupTestController(t, first, second)
	require.NoError(t, c.referenceEgressIPs("first", ips))
	reversed := []string{fakeLocalEgressIPv6, fakeLocalEgressIP1}
	require.NoError(t, c.referenceEgressIPs("second", reversed))
	assert.Len(t, c.egressIPGroups, 1)
	for _, partial := range [][]string{{fakeLocalEgressIP1}, {fakeLocalEgressIPv6}, {fakeLocalEgressIP1, "2001:db8::11"}, {"1.1.1.2", fakeLocalEgressIPv6}} {
		require.ErrorContains(t, c.referenceEgressIPs("overlap", partial), "already used by a different IP group")
	}
	c.mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(ips[0]), net.ParseIP(ips[1])}, uint32(1))
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	mark, err := c.realizeEgressIPs(&egressState{egressIPs: ips}, []*crdv1b2.SubnetInfo{nil, nil}, "")
	require.NoError(t, err)
	assert.Equal(t, uint32(1), mark)
	mark, err = c.realizeEgressIPs(&egressState{egressIPs: reversed}, []*crdv1b2.SubnetInfo{nil, nil}, "")
	require.NoError(t, err)
	assert.Equal(t, uint32(1), mark)
	c.mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
	firstState := c.newEgressState("first", ips)
	secondState := c.newEgressState("second", reversed)
	require.NoError(t, c.realizeEgressFlows(first, firstState, nil, mark))
	require.NoError(t, c.realizeEgressFlows(second, secondState, nil, mark))
	// The first deletion must retain addresses, flows, meter and mark for the remaining Egress.
	require.NoError(t, c.unrealizeEgressIPs("first", ips, nil))
	assert.Len(t, c.egressIPGroups, 1)
	assert.Equal(t, 1, c.queue.Len(), "a remaining reference must reconcile its bandwidth")
	second.Spec.Bandwidth = &newFakeBandwidth
	require.NoError(t, c.egressInformer.GetIndexer().Update(second))
	c.mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(10000), uint32(20000))
	require.NoError(t, c.realizeEgressFlows(second, secondState, nil, mark))
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().UnassignIP(ip)
	}
	c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
	c.mockOFClient.EXPECT().UninstallEgressQoS(uint32(1))
	require.NoError(t, c.unrealizeEgressIPs("second", reversed, nil))
	assert.Empty(t, c.egressIPGroups)
}

func TestEgressIPGroupCleanupRetry(t *testing.T) {
	c := newIPGroupTestController(t)
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	require.NoError(t, c.referenceEgressIPs("dual", ips))
	c.mockOFClient.EXPECT().InstallSNATMarkFlows(gomock.Any(), uint32(1))
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	_, err := c.realizeEgressIPs(&egressState{egressIPs: ips}, []*crdv1b2.SubnetInfo{nil, nil}, "")
	require.NoError(t, err)
	deleteErr := fmt.Errorf("IPv6 deletion failed")
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1)).Return(deleteErr)
	require.ErrorIs(t, c.unrealizeEgressIPs("dual", ips, nil), deleteErr)
	assert.Equal(t, uint32(1), c.egressIPGroups[egressIPGroupKey(ips)].mark)
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
	c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().UnassignIP(ip)
	}
	require.NoError(t, c.unrealizeEgressIPs("dual", ips, nil))
	assert.Empty(t, c.egressIPGroups)
	mark, err := c.markAllocator.allocate()
	require.NoError(t, err)
	assert.Equal(t, uint32(1), mark)
}

func TestEgressIPGroupRequiresColocation(t *testing.T) {
	c := newIPGroupTestController(t)
	ips := []string{fakeLocalEgressIP1, "2001:db8::11"}
	require.NoError(t, c.referenceEgressIPs("dual", ips))
	state := &egressState{egressIPs: ips}
	_, err := c.realizeEgressIPs(state, []*crdv1b2.SubnetInfo{nil, nil}, "")
	require.ErrorIs(t, err, errEgressIPsPending)
	state.ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
	_, err = c.realizeEgressIPs(state, []*crdv1b2.SubnetInfo{nil, nil}, "")
	require.ErrorContains(t, err, "must be assigned together")
	_, err = c.GetEgressIPByMark(0, true)
	require.Error(t, err, "unrealized IPs must not be returned for the reserved zero mark")
}

func TestReplaceEgressIPGroup(t *testing.T) {
	ips := []string{fakeLocalEgressIPv6, fakeLocalEgressIP1}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "dual"},
		Spec:   crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool},
		Status: crdv1b2.EgressStatus{EgressIPs: ips, EgressNode: fakeNode}}
	pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool},
		Spec: crdv1b2.ExternalIPPoolSpec{Subnets: []crdv1b2.SubnetInfo{
			{Gateway: fakeGatewayIP, PrefixLength: 16}, {Gateway: "2001:db8::1", PrefixLength: 64}}}}
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprintf("missingPool=%t", missing), func(t *testing.T) {
			var objects []runtime.Object
			objects = append(objects, egress)
			if !missing {
				objects = append(objects, pool)
			}
			c := newIPGroupTestController(t, objects...)
			desired := map[string]*crdv1b2.SubnetInfo{}
			if !missing {
				desired[ips[0]] = &pool.Spec.Subnets[1]
				desired[ips[1]] = &pool.Spec.Subnets[0]
			}
			c.mockIPAssigner.EXPECT().InitIPs(desired)
			c.egressIPScheduler.schedule()
			// The Controller can publish the allocation after scheduling but before
			// the Agent restores the previously assigned IPs.
			allocated := egress.DeepCopy()
			allocated.Status.Conditions = []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue}}
			require.NoError(t, c.egressInformer.GetIndexer().Update(allocated))
			require.NoError(t, c.replaceEgressIPs())
			if missing {
				assert.Empty(t, c.egressIPGroups)
			} else {
				require.NoError(t, c.egressInformer.GetIndexer().Delete(egress))
				for _, ip := range ips {
					c.mockIPAssigner.EXPECT().UnassignIP(ip)
				}
				require.NoError(t, c.syncEgress(egress.Name))
				assert.Empty(t, c.egressIPGroups)
			}
		})
	}
}

func TestReplaceEgressIPsAfterAllocationChanges(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "dual"},
		Spec:       crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: pool.Name},
		Status: crdv1b2.EgressStatus{
			EgressIPs: ips, EgressNode: fakeNode,
			Conditions: []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionFalse}},
		},
	}
	owner := egress.DeepCopy()
	owner.Name = "owner"
	owner.Status = crdv1b2.EgressStatus{
		Conditions: []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue}},
	}
	c := newIPGroupTestController(t, egress, owner, pool)
	c.egressIPScheduler.schedule()
	require.ErrorContains(t, c.egressIPScheduler.getScheduleResult(egress.Name).err, "conflict with Egress owner")

	// The reservation transfers before the scheduler handles the informer events.
	require.NoError(t, c.egressInformer.GetIndexer().Delete(owner))
	allocated := egress.DeepCopy()
	allocated.Status.Conditions[0].Status = metav1.ConditionTrue
	require.NoError(t, c.egressInformer.GetIndexer().Update(allocated))
	c.mockIPAssigner.EXPECT().InitIPs(map[string]*crdv1b2.SubnetInfo{ips[0]: nil, ips[1]: nil})
	require.NoError(t, c.replaceEgressIPs())
}

func TestSyncEgressIPGroupLosesOneFamily(t *testing.T) {
	for _, managed := range []bool{false, true} {
		t.Run(fmt.Sprintf("managed=%t", managed), func(t *testing.T) {
			ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
			egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "dual"},
				Spec: crdv1b2.EgressSpec{EgressIPs: ips, Bandwidth: &fakeBandwidth}}
			objects := []runtime.Object{egress}
			if managed {
				egress.Spec.ExternalIPPool = fakeExternalIPPool
				objects = append(objects, &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}})
			}
			c := newIPGroupTestController(t, objects...)
			c.egressIPScheduler.schedule()
			c.addEgressGroup(&cpv1b2.EgressGroup{ObjectMeta: egress.ObjectMeta,
				GroupMembers: []cpv1b2.GroupMember{{Pod: &cpv1b2.PodReference{Namespace: "ns1", Name: "pod1"}}}})
			c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
			c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
			for _, ip := range ips {
				if managed {
					c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(false, nil)
				} else {
					c.mockIPAssigner.EXPECT().UnassignIP(ip).Times(3)
				}
			}
			c.mockOFClient.EXPECT().InstallSNATMarkFlows(gomock.Any(), uint32(1))
			c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), gomock.Any(), uint32(1))
			c.mockOFClient.EXPECT().InstallEgressQoS(uint32(1), uint32(500), uint32(500))
			require.NoError(t, c.syncEgress(egress.Name))

			if managed {
				stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
				require.NoError(t, err)
				require.Equal(t, fakeNode, stored.Status.EgressNode)
				require.NoError(t, c.egressInformer.GetIndexer().Update(stored))
				// Assignment can fail even while both addresses and the realized datapath are intact.
				assignErr := fmt.Errorf("assignment temporarily unavailable")
				c.mockIPAssigner.EXPECT().AssignIP(ips[0], nil, false).Return(false, assignErr)
				require.ErrorIs(t, c.syncEgress(egress.Name), assignErr)
				after, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, stored.Status, after.Status)
				state, _ := c.getEgressState(egress.Name)
				require.True(t, state.ofPorts.Has(1))
				require.Equal(t, uint32(1), state.mark)
			}
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(fakeLocalEgressIP1)}
			expectedError := "must be assigned together"
			if !managed {
				require.NoError(t, c.syncEgress(egress.Name))
				state, _ := c.getEgressState(egress.Name)
				require.True(t, state.ofPorts.Has(1))
				state.ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
			} else {
				expectedError = "replacement failed"
				c.mockIPAssigner.EXPECT().AssignIP(ips[0], nil, false).Return(false, nil)
				c.mockIPAssigner.EXPECT().AssignIP(ips[1], nil, false).Return(false, fmt.Errorf("replacement failed"))
			}
			c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
			c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
			c.mockOFClient.EXPECT().UninstallEgressQoS(uint32(1))
			require.ErrorContains(t, c.syncEgress(egress.Name), expectedError)
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Empty(t, stored.Status.EgressNode)
			assert.Empty(t, stored.Status.EgressIPs)
			condition := meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAssigned)
			require.NotNil(t, condition)
			assert.Equal(t, metav1.ConditionFalse, condition.Status)
			assert.Contains(t, condition.Message, expectedError)
			state, exists := c.getEgressState(egress.Name)
			require.True(t, exists)
			assert.Empty(t, state.ofPorts)
			assert.Nil(t, c.egressIPGroups[egressIPGroupKey(ips)].rateLimitMeter)
			_, err = c.GetEgressIPByMark(1, false)
			require.Error(t, err)
		})
	}
}

func TestReplaceEgressIPsSkipsConflictingGroup(t *testing.T) {
	pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "dual"},
		Spec:   crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}, ExternalIPPool: fakeExternalIPPool},
		Status: crdv1b2.EgressStatus{EgressIPs: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}, EgressNode: fakeNode}}
	c := newIPGroupTestController(t, egress, pool)
	// The existing reservation makes restoration of a partially overlapping group fail.
	require.NoError(t, c.referenceEgressIPs("other", []string{fakeLocalEgressIP1}))
	c.mockIPAssigner.EXPECT().InitIPs(map[string]*crdv1b2.SubnetInfo{})
	c.egressIPScheduler.schedule()
	require.NoError(t, c.replaceEgressIPs(), "conflicts must not prevent stale address cleanup")
}

func TestChangedSubnetRollsBackStaleDatapath(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "egress"},
		Spec: crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool}}
	pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
	c := newIPGroupTestController(t, egress, pool)
	c.egressIPScheduler.schedule()
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true)
	}
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	c.mockOFClient.EXPECT().InstallSNATMarkFlows(gomock.Any(), uint32(1))
	require.NoError(t, c.syncEgress(egress.Name))

	changed := []*crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16, VLAN: 10}, nil}
	assignErr := fmt.Errorf("VLAN interface unavailable")
	c.mockIPAssigner.EXPECT().AssignIP(ips[0], changed[0], true).Return(false, assignErr)
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
	c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
	state, _ := c.getEgressState(egress.Name)
	_, err := c.reconcileEgressIPGroup(egress, state, changed, fakeNode)
	require.ErrorIs(t, err, assignErr)
	assert.Zero(t, c.getEgressIPGroup(ips).mark)
}

func TestEgressIPGroupPolicyRouteRollback(t *testing.T) {
	for _, failRoutes := range []bool{false, true} {
		t.Run(fmt.Sprintf("failRoutes=%t", failRoutes), func(t *testing.T) {
			c := newIPGroupTestController(t)
			ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
			subnets := []*crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16}, {Gateway: "2001:db8::1", PrefixLength: 64}}
			require.NoError(t, c.referenceEgressIPs("dual", ips))
			routeErr := fmt.Errorf("IPv6 policy route failed")
			c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
			c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
			for i, ip := range ips {
				table := uint32(101 + i)
				c.mockIPAssigner.EXPECT().AssignIP(ip, subnets[i], true).Return(false, nil)
				c.mockIPAssigner.EXPECT().GetInterfaceID(subnets[i]).Return(2, true)
				call := c.mockRouteClient.EXPECT().AddEgressRoutes(table, 2, net.ParseIP(subnets[i].Gateway), int(subnets[i].PrefixLength))
				if i == 1 && failRoutes {
					call.Return(routeErr)
				} else {
					call.Return(nil)
					ruleCall := c.mockRouteClient.EXPECT().AddEgressRule(table, uint32(1), i == 1)
					if i == 1 {
						ruleCall.Return(routeErr)
					}
				}
				c.mockRouteClient.EXPECT().DeleteEgressRule(table, uint32(1), i == 1)
				c.mockRouteClient.EXPECT().DeleteEgressRoutes(table)
			}
			egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "dual"}}
			_, err := c.reconcileEgressIPGroup(egress, c.newEgressState(egress.Name, ips), subnets, fakeNode)
			require.ErrorIs(t, err, routeErr)
			assert.Empty(t, c.egressRouteTables)
			assert.Equal(t, uint32(0), c.egressIPGroups[egressIPGroupKey(ips)].mark)
			for _, table := range []uint32{101, 102} {
				id, err := c.tableAllocator.allocate()
				require.NoError(t, err)
				assert.Equal(t, table, id, "both route table IDs must be available after rollback")
			}
		})
	}
}

func TestSharedEgressIPGroupPolicyRouteRetry(t *testing.T) {
	c := newIPGroupTestController(t)
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	subnets := []*crdv1b2.SubnetInfo{{Gateway: fakeGatewayIP, PrefixLength: 16}, {Gateway: "2001:db8::1", PrefixLength: 64}}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "first"}}
	for _, name := range []string{egress.Name, "second"} {
		require.NoError(t, c.referenceEgressIPs(name, ips))
	}
	state := c.newEgressState(egress.Name, ips)
	for i, ip := range ips {
		c.mockIPAssigner.EXPECT().AssignIP(ip, subnets[i], true).Times(3)
	}
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	for i, subnet := range subnets {
		c.mockIPAssigner.EXPECT().GetInterfaceID(subnet).Return(2, true)
		c.mockRouteClient.EXPECT().AddEgressRoutes(uint32(101+i), 2, net.ParseIP(subnet.Gateway), int(subnet.PrefixLength))
	}
	ruleErr := fmt.Errorf("IPv6 policy rule failed")
	gomock.InOrder(
		c.mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(1), false),
		c.mockRouteClient.EXPECT().AddEgressRule(uint32(102), uint32(1), true).Return(ruleErr),
	)
	_, err := c.reconcileEgressIPGroup(egress, state, subnets, fakeNode)
	require.ErrorIs(t, err, ruleErr)
	group := c.getEgressIPGroup(ips)
	assert.Equal(t, uint32(1), group.mark, "shared ownership must survive the failure")
	assert.False(t, group.flowsInstalled)
	require.NotNil(t, group.ips[1].subnetInfo, "retain partially configured state for cleanup")

	// Retry the missing rule before publishing mark flows. The IPv4 rule is already installed.
	c.mockIPAssigner.EXPECT().GetInterfaceID(subnets[1]).Return(2, true)
	gomock.InOrder(
		c.mockRouteClient.EXPECT().DeleteEgressRule(uint32(102), uint32(1), true),
		c.mockRouteClient.EXPECT().DeleteEgressRoutes(uint32(102)),
		c.mockRouteClient.EXPECT().AddEgressRoutes(uint32(102), 2, net.ParseIP(subnets[1].Gateway), int(subnets[1].PrefixLength)),
		c.mockRouteClient.EXPECT().AddEgressRule(uint32(102), uint32(1), true),
		c.mockOFClient.EXPECT().InstallSNATMarkFlows(parseEgressTestIPs(ips), uint32(1)),
	)
	mark, err := c.reconcileEgressIPGroup(egress, state, subnets, fakeNode)
	require.NoError(t, err)
	assert.Equal(t, uint32(1), mark)
	assert.True(t, group.flowsInstalled)
	// Once installed, the same subnet must not cause more route or rule operations.
	_, err = c.reconcileEgressIPGroup(egress, state, subnets, fakeNode)
	require.NoError(t, err)
}

func TestEgressRouteTableRetryAcrossIPGroups(t *testing.T) {
	c := newIPGroupTestController(t)
	firstIPs, secondIPs := []string{fakeLocalEgressIP1}, []string{fakeLocalEgressIP2}
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(firstIPs[0], secondIPs[0])}
	subnet := &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16}
	subnets := []*crdv1b2.SubnetInfo{subnet}
	first := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "first"}}
	second := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "second"}}
	require.NoError(t, c.referenceEgressIPs(first.Name, firstIPs))
	c.mockIPAssigner.EXPECT().AssignIP(firstIPs[0], subnet, true)
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(firstIPs), uint32(1))
	c.mockIPAssigner.EXPECT().GetInterfaceID(subnet).Return(2, true)
	addErr, deleteErr := fmt.Errorf("route add failed"), fmt.Errorf("route rollback failed")
	gomock.InOrder(
		c.mockRouteClient.EXPECT().AddEgressRoutes(uint32(101), 2, net.ParseIP(subnet.Gateway), 16).Return(addErr),
		c.mockRouteClient.EXPECT().DeleteEgressRule(uint32(101), uint32(1), false),
		c.mockRouteClient.EXPECT().DeleteEgressRoutes(uint32(101)).Return(deleteErr),
	)
	_, err := c.reconcileEgressIPGroup(first, c.newEgressState(first.Name, firstIPs), subnets, fakeNode)
	require.ErrorIs(t, err, addErr)
	require.ErrorIs(t, err, deleteErr)

	require.NoError(t, c.referenceEgressIPs(second.Name, secondIPs))
	c.mockIPAssigner.EXPECT().AssignIP(secondIPs[0], subnet, true)
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(secondIPs), uint32(2))
	c.mockIPAssigner.EXPECT().GetInterfaceID(subnet).Return(2, true)
	gomock.InOrder(
		c.mockRouteClient.EXPECT().AddEgressRoutes(uint32(101), 2, net.ParseIP(subnet.Gateway), 16),
		c.mockRouteClient.EXPECT().AddEgressRule(uint32(101), uint32(2), false),
		c.mockOFClient.EXPECT().InstallSNATMarkFlows(parseEgressTestIPs(secondIPs), uint32(2)),
	)
	_, err = c.reconcileEgressIPGroup(second, c.newEgressState(second.Name, secondIPs), subnets, fakeNode)
	require.NoError(t, err)

	// The first group's cleanup must leave the recovered table in use by the second.
	c.mockRouteClient.EXPECT().DeleteEgressRule(uint32(101), uint32(1), false)
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
	c.mockIPAssigner.EXPECT().UnassignIP(firstIPs[0])
	require.NoError(t, c.unrealizeEgressIPs(first.Name, firstIPs, first))
	assert.Equal(t, sets.New(uint32(2)), c.egressRouteTables[*subnet].marks)
}

func TestPolicyRouteCleanupAfterTableRemovalByAnotherGroup(t *testing.T) {
	c := newIPGroupTestController(t)
	subnet := &crdv1b2.SubnetInfo{Gateway: fakeGatewayIP, PrefixLength: 16}
	gateway := net.ParseIP(subnet.Gateway)
	first, second := &egressIPState{}, &egressIPState{}
	const table, firstMark, secondMark uint32 = 101, 1, 2
	deleteErr := fmt.Errorf("route deletion failed")
	gomock.InOrder(
		c.mockIPAssigner.EXPECT().GetInterfaceID(subnet).Return(2, true),
		c.mockRouteClient.EXPECT().AddEgressRoutes(table, 2, gateway, 16),
		c.mockRouteClient.EXPECT().AddEgressRule(table, firstMark, false),
		c.mockRouteClient.EXPECT().DeleteEgressRule(table, firstMark, false),
		c.mockRouteClient.EXPECT().DeleteEgressRoutes(table).Return(deleteErr),
		c.mockIPAssigner.EXPECT().GetInterfaceID(subnet).Return(2, true),
		c.mockRouteClient.EXPECT().AddEgressRoutes(table, 2, gateway, 16),
		c.mockRouteClient.EXPECT().AddEgressRule(table, secondMark, false),
		c.mockRouteClient.EXPECT().DeleteEgressRule(table, secondMark, false),
		c.mockRouteClient.EXPECT().DeleteEgressRoutes(table),
	)
	require.NoError(t, c.installPolicyRoute(first, subnet, firstMark))
	require.ErrorIs(t, c.uninstallPolicyRoute(first, firstMark), deleteErr)
	require.NoError(t, c.installPolicyRoute(second, subnet, secondMark))
	require.NoError(t, c.uninstallPolicyRoute(second, secondMark))
	require.NoError(t, c.installPolicyRoute(first, nil, firstMark))
	assert.Nil(t, first.subnetInfo)
	assert.False(t, first.policyRouteInstalled)
}

func TestEgressIPGroupEquivalentIPv6(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, "2001:0db8:0:0:0:0:0:10"}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "dual"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips}}
	c := newIPGroupTestController(t, egress)
	c.egressIPScheduler.schedule()
	key, _ := c.queue.Get()
	c.queue.Done(key)
	c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIP1)
	c.mockIPAssigner.EXPECT().UnassignIP(fakeLocalEgressIPv6)
	c.mockOFClient.EXPECT().InstallSNATMarkFlows([]net.IP{net.ParseIP(ips[0]), net.ParseIP(ips[1])}, uint32(1))
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	require.NoError(t, c.syncEgress(egress.Name))
	assert.Equal(t, uint32(1), c.egressIPGroups[egressIPGroupKey([]string{fakeLocalEgressIPv6, fakeLocalEgressIP1})].mark)
	stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, ips, stored.Status.EgressIPs)
	c.onLocalIPUpdate(fakeLocalEgressIPv6, false)
	assert.Equal(t, 1, c.queue.Len(), "canonical local-IP events must find non-canonical Egress spec addresses")
}

func TestAssignEgressIPGroupEvents(t *testing.T) {
	for _, tt := range []struct {
		name          string
		ips           []string
		local         bool
		failSecondIP  bool
		expectedEvent string
	}{
		{name: "single-stack", ips: []string{fakeLocalEgressIP1}, local: true,
			expectedEvent: "Normal IPAssigned Assigned Egress egress with IP " + fakeLocalEgressIP1 + " on Node " + fakeNode},
		{name: "dual-stack", ips: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}, local: true,
			expectedEvent: "Normal IPAssigned Assigned Egress egress with IPs " + fakeLocalEgressIP1 + ", " + fakeLocalEgressIPv6 + " on Node " + fakeNode},
		{name: "IPv6-first unassignment", ips: []string{fakeLocalEgressIPv6, fakeLocalEgressIP1},
			expectedEvent: "Normal IPUnassigned Unassigned Egress egress with IPs " + fakeLocalEgressIPv6 + ", " + fakeLocalEgressIP1 + " from Node " + fakeNode},
		{name: "partial assignment", ips: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}, local: true, failSecondIP: true,
			expectedEvent: "Normal IPAssigned Assigned Egress egress with IP " + fakeLocalEgressIP1 + " on Node " + fakeNode},
		{name: "partial unassignment", ips: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}, failSecondIP: true,
			expectedEvent: "Normal IPUnassigned Unassigned Egress egress with IP " + fakeLocalEgressIP1 + " from Node " + fakeNode},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newIPGroupTestController(t)
			recorder := events.NewFakeRecorder(2)
			c.record = recorder
			require.NoError(t, c.referenceEgressIPs("egress", tt.ips))
			node := "other-node"
			if tt.local {
				node = fakeNode
			}
			for i, ip := range tt.ips {
				var err error
				if i == 1 && tt.failSecondIP {
					err = fmt.Errorf("assignment error")
				}
				if tt.local {
					c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(err == nil, err)
				} else {
					c.mockIPAssigner.EXPECT().UnassignIP(ip).Return(err == nil, err)
				}
			}
			err := c.assignEgressIPs(&crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "egress"}}, tt.ips, make([]*crdv1b2.SubnetInfo, len(tt.ips)), node, false)
			if tt.failSecondIP {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if tt.expectedEvent != "" {
				require.Len(t, recorder.Events, 1)
				assert.Equal(t, tt.expectedEvent, <-recorder.Events)
			}
			assert.Empty(t, recorder.Events)
		})
	}
}

func TestSNATRulesPrecedeMarkFlows(t *testing.T) {
	c := newIPGroupTestController(t)
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	require.NoError(t, c.referenceEgressIPs("egress", ips))
	gomock.InOrder(
		c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1)),
		c.mockOFClient.EXPECT().InstallSNATMarkFlows(gomock.Any(), uint32(1)),
	)
	_, err := c.realizeEgressIPs(&egressState{egressIPs: ips}, make([]*crdv1b2.SubnetInfo, len(ips)), "")
	require.NoError(t, err)
}

func TestFailedSNATRestoreRetainsMarkUntilCleanup(t *testing.T) {
	c := newIPGroupTestController(t)
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "egress"}}
	require.NoError(t, c.referenceEgressIPs(egress.Name, ips))
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().UnassignIP(ip)
	}
	restoreErr, deleteErr := fmt.Errorf("restore failed"), fmt.Errorf("delete failed")
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1)).Return(restoreErr)
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1)).Return(deleteErr)
	_, err := c.reconcileEgressIPGroup(egress, c.newEgressState(egress.Name, ips), make([]*crdv1b2.SubnetInfo, len(ips)), "")
	require.ErrorIs(t, err, restoreErr)
	require.ErrorIs(t, err, deleteErr)
	group := c.egressIPGroups[egressIPGroupKey(ips)]
	assert.Equal(t, uint32(1), group.mark)
	assert.True(t, group.rulesPending)
	mark, err := c.markAllocator.allocate()
	require.NoError(t, err)
	assert.Equal(t, uint32(2), mark, "a failed deletion must not make the old mark reusable")
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
	require.NoError(t, c.uninstallEgressIPGroup(group))
	mark, err = c.markAllocator.allocate()
	require.NoError(t, err)
	assert.Equal(t, uint32(1), mark)
}

func TestSharedEgressFailurePreservesOtherReference(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	first := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "first"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool}}
	second := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "second"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool}}
	pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
	c := newIPGroupTestController(t, first, second, pool)
	c.egressIPScheduler.schedule()
	c.addEgressGroup(&cpv1b2.EgressGroup{ObjectMeta: first.ObjectMeta,
		GroupMembers: []cpv1b2.GroupMember{{Pod: &cpv1b2.PodReference{Namespace: "ns1", Name: "pod1"}}}})
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(false, nil)
	}
	c.mockOFClient.EXPECT().InstallSNATMarkFlows(gomock.Any(), uint32(1))
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), gomock.Any(), uint32(1))
	require.NoError(t, c.syncEgress(first.Name))
	c.mockIPAssigner.EXPECT().AssignIP(ips[0], nil, true).Return(false, nil)
	assignErr := fmt.Errorf("assignment failed")
	c.mockIPAssigner.EXPECT().AssignIP(ips[1], nil, true).Return(false, assignErr)
	require.ErrorIs(t, c.syncEgress(second.Name), assignErr)
	group := c.egressIPGroups[egressIPGroupKey(ips)]
	assert.Equal(t, uint32(1), group.mark)
	assert.True(t, group.flowsInstalled)
	state, exists := c.getEgressState(first.Name)
	require.True(t, exists)
	assert.True(t, state.ofPorts.Has(1))
	ip, err := c.GetEgressIPByMark(1, true)
	require.NoError(t, err)
	assert.Equal(t, fakeLocalEgressIPv6, ip)
}

func TestSharedEgressFailuresRespectRetryDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
		first := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "first"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips}}
		second := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "second"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips}}
		c := newIPGroupTestController(t, first, second)
		c.egressIPScheduler.schedule()
		checkQueueItemExistence(t, c.queue, first.Name, second.Name)
		c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips[0])}
		names := []string{first.Name, second.Name}
		for _, name := range names {
			require.NoError(t, c.referenceEgressIPs(name, ips))
			c.newEgressState(name, ips).ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
		}
		for _, ip := range ips {
			c.mockIPAssigner.EXPECT().UnassignIP(ip).Times(2)
		}
		for _, name := range names {
			c.queue.Add(name)
			require.True(t, c.processNextWorkItem())
			require.Zero(t, c.queue.Len(), "a failure must not enqueue the peer immediately")
			assert.Equal(t, 1, c.queue.NumRequeues(name))
		}
		synctest.Wait()
		time.Sleep(minRetryDelay)
		synctest.Wait()
		assert.Equal(t, len(names), c.queue.Len(), "both failed keys should retry after the delay")
	})
}

func TestSharedEgressTimeoutCleansUpDatapath(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	first := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "first"},
		Spec: crdv1b2.EgressSpec{EgressIPs: ips, Bandwidth: &fakeBandwidth}}
	second := first.DeepCopy()
	second.Name = "second"
	c := newIPGroupTestController(t, first, second)
	c.egressIPScheduler.schedule()
	c.addEgressGroup(&cpv1b2.EgressGroup{ObjectMeta: second.ObjectMeta,
		GroupMembers: []cpv1b2.GroupMember{{Pod: &cpv1b2.PodReference{Namespace: "ns1", Name: "pod1"}}}})
	const mark uint32 = 1
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().UnassignIP(ip).Times(6)
	}
	parsedIPs := parseEgressTestIPs(ips)
	gomock.InOrder(
		c.mockRouteClient.EXPECT().AddSNATRules(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallSNATMarkFlows(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallEgressQoS(mark, uint32(500), uint32(500)),
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), parsedIPs, mark),
		c.mockRouteClient.EXPECT().DeleteSNATRules(mark),
		c.mockOFClient.EXPECT().UninstallSNATMarkFlows(mark),
		c.mockOFClient.EXPECT().UninstallEgressQoS(mark),
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1)),
		c.mockRouteClient.EXPECT().AddSNATRules(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallSNATMarkFlows(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallEgressQoS(mark, uint32(500), uint32(500)),
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), parsedIPs, mark),
	)
	require.NoError(t, c.syncEgress(first.Name))
	require.NoError(t, c.syncEgress(second.Name))
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips[0])}
	require.NoError(t, c.syncEgress(first.Name))
	group := c.getEgressIPGroup(ips)
	require.Equal(t, mark, group.mark, "retain group resources during the grace period")
	state, _ := c.getEgressState(first.Name)
	secondState, _ := c.getEgressState(second.Name)
	state.ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
	require.ErrorIs(t, c.syncEgress(first.Name), errEgressIPDetectionTimeout)
	assert.Equal(t, mark, group.mark, "do not recycle a mark that peer Pod flows still use")
	assert.False(t, group.rulesConfigured)
	assert.False(t, group.flowsInstalled)
	assert.Nil(t, group.rateLimitMeter)
	assert.Len(t, group.egressNames, 2)
	// An in-flight worker must discard the mark it read before cleanup.
	require.ErrorContains(t, c.realizeEgressFlows(second, secondState, nil, mark), "changed during reconciliation")
	secondState.ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
	require.ErrorIs(t, c.syncEgress(second.Name), errEgressIPDetectionTimeout)
	assert.Zero(t, group.mark)
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips...)}
	require.NoError(t, c.syncEgress(second.Name))
	// A sync which observed this group with no local addresses may also be stale.
	require.ErrorContains(t, c.realizeEgressFlows(first, state, nil, 0), "changed during reconciliation")
}

func TestManagedEgressWaitsForAddressDetection(t *testing.T) {
	for _, detected := range [][]string{nil, {fakeLocalEgressIP1}} {
		t.Run(fmt.Sprint(detected), func(t *testing.T) {
			ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
			egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "egress"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool}}
			c := newIPGroupTestController(t, egress, &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}})
			c.egressIPScheduler.schedule()
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(detected...)}
			for _, ip := range ips {
				c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(true, nil)
			}
			require.NoError(t, c.syncEgress(egress.Name), "address detection lag must not be reported as an assignment error")
			assert.Zero(t, c.egressIPGroups[egressIPGroupKey(ips)].mark)
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips...)}
			c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
			for _, ip := range ips {
				c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(false, nil)
			}
			c.mockOFClient.EXPECT().InstallSNATMarkFlows(gomock.Any(), uint32(1))
			require.NoError(t, c.syncEgress(egress.Name))
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, ips, stored.Status.EgressIPs)
		})
	}
}

func TestSyncEgressWaitsForUpdatedSchedule(t *testing.T) {
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "egress"},
		Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1}, ExternalIPPool: fakeExternalIPPool},
	}
	c := newIPGroupTestController(t, egress)
	c.egressIPScheduler.schedule()

	updated := egress.DeepCopy()
	updated.Spec.ExternalIPPool = "new-pool"
	require.NoError(t, c.egressInformer.GetIndexer().Update(updated))
	require.NoError(t, c.syncEgress(egress.Name))
	assert.Empty(t, c.egressIPGroups, "the old result must not assign an IP using the new pool")
}

func TestScheduleRespectsPoolReservation(t *testing.T) {
	for _, tc := range []struct {
		name, ipv4 string
	}{
		{"partial overlap", fakeLocalEgressIP2},
		{"same pair in reverse order", fakeLocalEgressIP1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "a"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}, ExternalIPPool: fakeExternalIPPool},
			}
			owner := first.DeepCopy()
			owner.Name = "b"
			owner.Spec.EgressIPs = []string{"2001:0db8::10", tc.ipv4}
			owner.Status.Conditions = []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionTrue}}
			c := newIPGroupTestController(t, first, owner)
			s := c.egressIPScheduler
			s.schedule()
			denied := first.DeepCopy()
			denied.Status.Conditions = []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionFalse}}
			require.NoError(t, c.egressInformer.GetIndexer().Update(denied))
			s.updateEgress(first, denied)
			require.Equal(t, 1, s.queue.Len())
			require.False(t, s.getScheduleResult(first.Name).matches(denied))
			s.schedule()
			assert.ErrorContains(t, s.getScheduleResult(first.Name).err, "conflict with Egress b")
			assert.Equal(t, fakeNode, s.getScheduleResult(owner.Name).node)
		})
	}
}

func TestFailedAllocationWithoutEgressOwner(t *testing.T) {
	// An allocation can fail because a Service already owns one of the addresses.
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "dual"},
		Spec:       crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool},
		Status: crdv1b2.EgressStatus{
			EgressIPs: ips, EgressNode: fakeNode,
			Conditions: []metav1.Condition{{Type: crdv1b2.IPAllocated, Status: metav1.ConditionFalse}},
		},
	}
	pool := &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}}
	c := newIPGroupTestController(t, egress, pool)
	s := c.egressIPScheduler
	s.schedule()
	rejected := s.getScheduleResult(egress.Name)
	require.ErrorContains(t, rejected.err, "allocation failed")
	require.Empty(t, rejected.ips)
	require.Empty(t, rejected.node)
	c.mockIPAssigner.EXPECT().InitIPs(map[string]*crdv1b2.SubnetInfo{})
	require.NoError(t, c.replaceEgressIPs())
	require.NoError(t, c.syncEgress(egress.Name))
	require.Empty(t, c.egressIPGroups)
	stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.Empty(t, stored.Status.EgressIPs)
	require.Empty(t, stored.Status.EgressNode)
	assigned := meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAssigned)
	require.NotNil(t, assigned)
	require.Equal(t, metav1.ConditionFalse, assigned.Status)

	recovered := stored.DeepCopy()
	allocated := meta.FindStatusCondition(recovered.Status.Conditions, crdv1b2.IPAllocated)
	require.NotNil(t, allocated)
	allocated.Status = metav1.ConditionTrue
	require.NoError(t, c.egressInformer.GetIndexer().Update(recovered))
	s.updateEgress(egress, recovered)
	require.Equal(t, 1, s.queue.Len())
	require.False(t, rejected.matches(recovered))
	s.schedule()
	result := s.getScheduleResult(egress.Name)
	require.NoError(t, result.err)
	require.Equal(t, ips, result.ips)
	require.Equal(t, fakeNode, result.node)
}

func TestEgressClearedBeforeAgentStartup(t *testing.T) {
	egress := &crdv1b2.Egress{
		ObjectMeta: metav1.ObjectMeta{Name: "dual"},
		Spec:       crdv1b2.EgressSpec{ExternalIPPool: fakeExternalIPPool},
		Status:     crdv1b2.EgressStatus{EgressNode: fakeNode, EgressIPs: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}},
	}
	c := newIPGroupTestController(t, egress)
	c.addEgress(egress)
	require.Equal(t, 1, c.queue.Len())
	require.True(t, c.processNextWorkItem())
	stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.Empty(t, stored.Status.EgressIPs)
	require.Empty(t, stored.Status.EgressNode)
	c.addEgress(stored)
	require.Zero(t, c.queue.Len(), "pending allocations do not need a status update")
}

func TestFormerEgressNodeWithdrawsAssignment(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	for _, tc := range []struct {
		name, pool  string
		takeover    bool
		unassignErr error
	}{
		{name: "both manual IPs removed"},
		{name: "rescheduled before new owner is ready", pool: fakeExternalIPPool},
		{name: "another Node publishes its assignment concurrently", pool: fakeExternalIPPool, takeover: true},
		{name: "handoff fails after rolling back the old datapath", pool: fakeExternalIPPool, unassignErr: fmt.Errorf("unassign failed")},
		{name: "handoff fails while the new owner publishes its assignment", pool: fakeExternalIPPool, takeover: true, unassignErr: fmt.Errorf("unassign failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			egress := &crdv1b2.Egress{
				ObjectMeta: metav1.ObjectMeta{Name: "dual", ResourceVersion: "1"},
				Spec:       crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: tc.pool},
				Status:     crdv1b2.EgressStatus{EgressNode: fakeNode, EgressIPs: ips},
			}
			c := newIPGroupTestController(t, egress)
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New[string]()}
			c.egressIPScheduler.cluster = &fakeSingleNodeCluster{fakeNode2}
			c.egressIPScheduler.schedule()
			if tc.unassignErr != nil {
				state := c.newEgressState(egress.Name, ips)
				state.ipDetectionNode = fakeNode
				state.realizedSubnets = make([]*crdv1b2.SubnetInfo, len(ips))
				state.ofPorts.Insert(1)
				c.mockIPAssigner.EXPECT().UnassignIP(ips[0]).Return(false, tc.unassignErr)
				c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1))
			} else {
				for _, ip := range ips {
					c.mockIPAssigner.EXPECT().UnassignIP(ip)
				}
			}
			if tc.takeover {
				latest := egress.DeepCopy()
				latest.ResourceVersion = "2"
				latest.Status.EgressNode = fakeNode2
				gvr := crdv1b2.SchemeGroupVersion.WithResource("egresses")
				require.NoError(t, c.crdClient.Tracker().Update(gvr, latest, ""))
				c.crdClient.PrependReactor("update", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
					if action.(k8stesting.UpdateAction).GetObject().(*crdv1b2.Egress).ResourceVersion == "1" {
						return true, nil, apierrors.NewConflict(crdv1b2.Resource("egresses"), egress.Name, fmt.Errorf("new owner"))
					}
					return false, nil, nil
				})
			}
			err := c.syncEgress(egress.Name)
			if tc.takeover {
				require.True(t, apierrors.IsConflict(err), "expected a conflict, got %v", err)
			}
			if tc.unassignErr != nil {
				require.ErrorIs(t, err, tc.unassignErr)
			} else if !tc.takeover {
				require.NoError(t, err)
			}
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			if tc.takeover {
				require.Equal(t, fakeNode2, stored.Status.EgressNode)
				require.Equal(t, ips, stored.Status.EgressIPs)
			} else {
				require.Empty(t, stored.Status.EgressNode)
				require.Empty(t, stored.Status.EgressIPs)
				require.Nil(t, meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAssigned))
			}
		})
	}
}

func TestReadvertiseEgressIPsAfterTakeover(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lostIPs bool
	}{
		{name: "still the owner"},
		{name: "ownership lost before the delay", lostIPs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ip := fakeLocalEgressIP1
				egress := &crdv1b2.Egress{
					ObjectMeta: metav1.ObjectMeta{Name: "egress"},
					Spec:       crdv1b2.EgressSpec{EgressIPs: []string{ip}, ExternalIPPool: fakeExternalIPPool},
					Status:     crdv1b2.EgressStatus{EgressNode: fakeNode2, EgressIPs: []string{ip}},
				}
				c := newIPGroupTestController(t, egress, &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}})
				c.egressIPScheduler.schedule()

				c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(false, nil)
				c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs([]string{ip}), uint32(1))
				c.mockOFClient.EXPECT().InstallSNATMarkFlows(gomock.Any(), uint32(1))
				require.True(t, c.processNextWorkItem())
				stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
				require.NoError(t, err)
				require.Equal(t, fakeNode, stored.Status.EgressNode)
				require.NoError(t, c.egressInformer.GetIndexer().Update(stored))

				time.Sleep(egressIPReadvertiseDelay / 2)
				if tc.lostIPs {
					c.egressIPScheduler.cluster = &fakeSingleNodeCluster{fakeNode2}
					c.egressIPScheduler.schedule()
					c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New[string]()}
					c.mockIPAssigner.EXPECT().UnassignIP(ip).Return(true, nil).MinTimes(1)
					c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
					c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1))
				} else {
					// An unrelated sync must neither advertise the IP early nor cancel the pending advertisement.
					c.mockIPAssigner.EXPECT().AssignIP(ip, nil, false).Return(false, nil)
				}
				require.NoError(t, c.syncEgress(egress.Name))

				time.Sleep(egressIPReadvertiseDelay / 2)
				synctest.Wait()
				if !tc.lostIPs {
					c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true).Return(false, nil)
				}
				require.Equal(t, 1, c.queue.Len())
				require.True(t, c.processNextWorkItem())

				// The IP is only advertised once more.
				time.Sleep(2 * egressIPReadvertiseDelay)
				synctest.Wait()
				assert.Zero(t, c.queue.Len())
			})
		})
	}
}

func TestConflictingEgressClaims(t *testing.T) {
	for _, tc := range []struct {
		name, firstPool, secondPool string
		secondIPs                   []string
	}{
		{"partial overlap", fakeExternalIPPool, fakeExternalIPPool, []string{fakeLocalEgressIP2, fakeLocalEgressIPv6}},
		{"manual overlaps pool", fakeExternalIPPool, "", []string{fakeLocalEgressIPv6, fakeLocalEgressIP1}},
		{"pool overlaps manual", "", fakeExternalIPPool, []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "a"},
				Spec: crdv1b2.EgressSpec{EgressIPs: []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}, ExternalIPPool: tc.firstPool}}
			second := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "b"},
				Spec:   crdv1b2.EgressSpec{EgressIPs: tc.secondIPs, ExternalIPPool: tc.secondPool},
				Status: crdv1b2.EgressStatus{EgressIPs: tc.secondIPs, EgressNode: fakeNode}}
			c := newIPGroupTestController(t, second, first)
			var updates []string
			c.egressIPScheduler.AddEventHandler(func(name string) { updates = append(updates, name) })
			c.egressIPScheduler.schedule()
			require.NoError(t, c.egressIPScheduler.getScheduleResult(first.Name).err)
			c.mockIPAssigner.EXPECT().InitIPs(map[string]*crdv1b2.SubnetInfo{})
			require.NoError(t, c.replaceEgressIPs())
			require.NoError(t, c.syncEgress(second.Name))
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), second.Name, metav1.GetOptions{})
			require.NoError(t, err)
			condition := meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAssigned)
			require.NotNil(t, condition)
			assert.Equal(t, metav1.ConditionFalse, condition.Status)
			assert.Contains(t, condition.Message, "conflict with Egress a")
			assert.Empty(t, c.egressIPGroups)

			updates = nil
			c.egressIPScheduler.schedule()
			assert.Empty(t, updates)
			require.NoError(t, c.egressInformer.GetIndexer().Delete(first))
			c.egressIPScheduler.schedule()
			assert.Contains(t, updates, second.Name)
			result := c.egressIPScheduler.getScheduleResult(second.Name)
			require.NoError(t, result.err)
			assert.Equal(t, tc.secondIPs, result.ips)
			assert.Equal(t, tc.secondPool != "", result.node != "")

			// A recreated Egress has lower priority even if its name and spec are unchanged.
			recreated := first.DeepCopy()
			recreated.UID = "new"
			recreated.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))
			require.NoError(t, c.egressInformer.GetIndexer().Add(recreated))
			c.egressIPScheduler.updateEgress(first, recreated)
			require.Equal(t, 1, c.egressIPScheduler.queue.Len())
			c.egressIPScheduler.schedule()
			require.ErrorContains(t, c.egressIPScheduler.getScheduleResult(first.Name).err, second.Name)
		})
	}
}

func TestEgressIPGroupOverlapPreservesStatus(t *testing.T) {
	pair := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	for _, dual := range []bool{false, true} {
		t.Run(fmt.Sprintf("dual=%t", dual), func(t *testing.T) {
			requested, existing := pair[:1], pair
			if dual {
				requested, existing = pair, pair[:1]
			}
			egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "overlap"}, Spec: crdv1b2.EgressSpec{EgressIPs: requested}}
			if dual {
				egress.Spec.ExternalIPPool = fakeExternalIPPool
				egress.Status = crdv1b2.EgressStatus{
					EgressIPs:  requested,
					EgressNode: fakeNode,
					Conditions: []metav1.Condition{{
						Type: crdv1b2.IPAssigned, Status: metav1.ConditionTrue, Reason: "Assigned",
					}},
				}
			}
			c := newIPGroupTestController(t, egress)
			c.egressIPScheduler.schedule()
			require.NoError(t, c.referenceEgressIPs("existing", existing))
			require.ErrorContains(t, c.syncEgress(egress.Name), "already used by a different IP group")
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, egress.Status, stored.Status)
		})
	}
}

func TestManagedEgressWaitsForAddressRemoval(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	for _, detected := range [][]string{ips, ips[:1]} {
		t.Run(fmt.Sprint(detected), func(t *testing.T) {
			egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "egress"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool}}
			c := newIPGroupTestController(t, egress)
			require.NoError(t, c.referenceEgressIPs(egress.Name, ips))
			state := c.newEgressState(egress.Name, ips)
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(detected...)}
			for _, ip := range ips {
				c.mockIPAssigner.EXPECT().UnassignIP(ip).Times(2)
			}
			_, err := c.reconcileEgressIPGroup(egress, state, []*crdv1b2.SubnetInfo{nil, nil}, "other-node")
			require.ErrorIs(t, err, errEgressIPsPending)
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New[string]()}
			mark, err := c.reconcileEgressIPGroup(egress, state, []*crdv1b2.SubnetInfo{nil, nil}, "other-node")
			require.NoError(t, err)
			assert.Zero(t, mark)
		})
	}
}

func TestReschedulingRestartsAddressDetection(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "rescheduled"}}
	c := newIPGroupTestController(t, egress)
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips[0])}
	require.NoError(t, c.referenceEgressIPs(egress.Name, ips))
	state := c.newEgressState(egress.Name, ips)
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().UnassignIP(ip)
		c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true)
	}
	subnets := make([]*crdv1b2.SubnetInfo, len(ips))
	_, err := c.reconcileEgressIPGroup(egress, state, subnets, fakeNode2)
	require.ErrorIs(t, err, errEgressIPsPending)
	state.ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
	_, err = c.reconcileEgressIPGroup(egress, state, subnets, fakeNode)
	require.ErrorIs(t, err, errEgressIPsPending)
}

func TestEgressIPGroupsDoNotBlockEachOther(t *testing.T) {
	for _, removing := range []bool{false, true} {
		t.Run(fmt.Sprintf("removing=%t", removing), func(t *testing.T) {
			c := newIPGroupTestController(t)
			first := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
			second := []string{fakeLocalEgressIP2, "2001:db8::20"}
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(append(slices.Clone(first), second...)...)}
			require.NoError(t, c.referenceEgressIPs("first", first))
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			var workers sync.WaitGroup
			unblock := func() { once.Do(func() { close(release) }) }
			defer func() { unblock(); workers.Wait() }()
			blocked := func() error { close(entered); <-release; return nil }
			if removing {
				c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(first), uint32(1))
				c.mockOFClient.EXPECT().InstallSNATMarkFlows(parseEgressTestIPs(first), uint32(1))
				_, err := c.realizeEgressIPs(&egressState{egressIPs: first}, make([]*crdv1b2.SubnetInfo, 2), "")
				require.NoError(t, err)
				c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1)).DoAndReturn(func(uint32) error { return blocked() })
				c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1))
				for _, ip := range first {
					c.mockIPAssigner.EXPECT().UnassignIP(ip)
				}
			} else {
				c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(first), uint32(1)).DoAndReturn(func([]net.IP, uint32) error { return blocked() })
				c.mockOFClient.EXPECT().InstallSNATMarkFlows(parseEgressTestIPs(first), uint32(1))
			}
			firstResult := make(chan error, 1)
			workers.Add(1)
			go func() {
				defer workers.Done()
				if removing {
					firstResult <- c.unrealizeEgressIPs("first", first, nil)
				} else {
					_, err := c.realizeEgressIPs(&egressState{egressIPs: first}, make([]*crdv1b2.SubnetInfo, 2), "")
					firstResult <- err
				}
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("SNAT operation did not start")
			}
			lookup := make(chan string, 1)
			workers.Add(1)
			go func() { defer workers.Done(); ip, _ := c.GetEgressIPByMark(1, true); lookup <- ip }()
			select {
			case ip := <-lookup:
				assert.Equal(t, first[1], ip)
			case <-time.After(time.Second):
				t.Fatal("Traceflow lookup blocked on SNAT restore")
			}
			c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(second), uint32(2))
			c.mockOFClient.EXPECT().InstallSNATMarkFlows(parseEgressTestIPs(second), uint32(2))
			secondResult := make(chan error, 1)
			workers.Add(1)
			go func() {
				defer workers.Done()
				if err := c.referenceEgressIPs("second", second); err != nil {
					secondResult <- err
					return
				}
				_, err := c.realizeEgressIPs(&egressState{egressIPs: second}, make([]*crdv1b2.SubnetInfo, 2), "")
				secondResult <- err
			}()
			select {
			case err := <-secondResult:
				require.NoError(t, err)
			case <-time.After(time.Second):
				t.Fatal("another group blocked on SNAT restore")
			}
			unblock()
			require.NoError(t, <-firstResult)
		})
	}
}

func TestPersistentAddressDetectionMismatch(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	egress := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "egress"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, ExternalIPPool: fakeExternalIPPool}}
	c := newIPGroupTestController(t, egress, &crdv1b2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: fakeExternalIPPool}})
	c.egressIPScheduler.schedule()
	// The Pool selected this Node, but the cluster-wide failure reporter is another Node.
	c.cluster = newFakeMemberlistCluster([]string{fakeNode2})
	c.addEgressGroup(&cpv1b2.EgressGroup{ObjectMeta: egress.ObjectMeta,
		GroupMembers: []cpv1b2.GroupMember{{Pod: &cpv1b2.PodReference{Namespace: "ns1", Name: "pod1"}}}})
	parsedIPs := parseEgressTestIPs(ips)
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true)
		c.mockIPAssigner.EXPECT().AssignIP(ip, nil, false).Times(2)
	}
	c.mockRouteClient.EXPECT().AddSNATRules(parsedIPs, uint32(1))
	c.mockOFClient.EXPECT().InstallSNATMarkFlows(parsedIPs, uint32(1))
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), parsedIPs, uint32(1))
	require.NoError(t, c.syncEgress(egress.Name))
	stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.NoError(t, c.egressInformer.GetIndexer().Update(stored))

	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips[0])}
	require.NoError(t, c.syncEgress(egress.Name), "allow a brief address notification delay")
	state, _ := c.getEgressState(egress.Name)
	require.True(t, state.ofPorts.Has(1))
	group := c.getEgressIPGroup(ips)
	assert.True(t, group.flowsInstalled)
	state.ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
	gomock.InOrder(
		c.mockOFClient.EXPECT().UninstallPodSNATFlows(uint32(1)),
		c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1)),
		c.mockOFClient.EXPECT().UninstallSNATMarkFlows(uint32(1)),
	)
	require.ErrorIs(t, c.syncEgress(egress.Name), errEgressIPDetectionTimeout)
	assert.Empty(t, state.ofPorts)
	assert.Zero(t, group.mark)
	assert.False(t, group.flowsInstalled)
	stored, err = c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Empty(t, stored.Status.EgressIPs)
	condition := meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAssigned)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionFalse, condition.Status)
	assert.Equal(t, "AssignmentError", condition.Reason)
	require.NoError(t, c.egressInformer.GetIndexer().Update(stored))
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips...)}
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().AssignIP(ip, nil, true)
	}
	c.mockRouteClient.EXPECT().AddSNATRules(parsedIPs, uint32(1))
	c.mockOFClient.EXPECT().InstallSNATMarkFlows(parsedIPs, uint32(1))
	c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), parsedIPs, uint32(1))
	require.NoError(t, c.syncEgress(egress.Name))
	assert.True(t, state.ipDetectionStartTime.IsZero())
	stored, err = c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, metav1.ConditionTrue, meta.FindStatusCondition(stored.Status.Conditions, crdv1b2.IPAssigned).Status)
}

func TestStaleEgressIPGroupCleanupPreservesReplacement(t *testing.T) {
	c := newIPGroupTestController(t)
	ips := []string{fakeLocalEgressIP1}
	key := egressIPGroupKey(ips)
	require.NoError(t, c.referenceEgressIPs("old", ips))
	old := c.getEgressIPGroup(ips)
	c.mockIPAssigner.EXPECT().UnassignIP(ips[0])
	require.NoError(t, c.unrealizeEgressIPs("old", ips, nil))
	require.NoError(t, c.referenceEgressIPs("replacement", ips))
	replacement := c.getEgressIPGroup(ips)
	require.NotSame(t, old, replacement)

	// Resume a cleanup worker that captured the old group before waiting on its mutex.
	require.NoError(t, c.cleanupUnreferencedEgressIPGroup(key, old, ips, nil))
	assert.Same(t, replacement, c.getEgressIPGroup(ips))
	assert.Equal(t, []string{"replacement"}, c.egressIPGroupNames(replacement))
}

func TestNewReferenceRestoresRulesAfterFailedCleanup(t *testing.T) {
	c := newIPGroupTestController(t)
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	require.NoError(t, c.referenceEgressIPs("first", ips))
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	c.mockOFClient.EXPECT().InstallSNATMarkFlows(parseEgressTestIPs(ips), uint32(1))
	_, err := c.realizeEgressIPs(&egressState{egressIPs: ips}, make([]*crdv1b2.SubnetInfo, 2), "")
	require.NoError(t, err)
	c.mockRouteClient.EXPECT().DeleteSNATRules(uint32(1)).Return(fmt.Errorf("restore failed"))
	require.Error(t, c.unrealizeEgressIPs("first", ips, nil))
	require.NoError(t, c.referenceEgressIPs("second", ips))
	c.mockRouteClient.EXPECT().AddSNATRules(parseEgressTestIPs(ips), uint32(1))
	mark, err := c.realizeEgressIPs(&egressState{egressIPs: ips}, make([]*crdv1b2.SubnetInfo, 2), "")
	require.NoError(t, err)
	assert.Equal(t, uint32(1), mark)
}

func TestReplacementRestoresQoSAfterFailedCleanup(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	first := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "first"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips, Bandwidth: &fakeBandwidth}}
	replacement := first.DeepCopy()
	replacement.Name = "replacement"
	c := newIPGroupTestController(t, first, replacement)
	c.egressIPScheduler.schedule()
	parsedIPs := parseEgressTestIPs(ips)
	const mark uint32 = 1
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().UnassignIP(ip).Times(3)
	}
	c.addEgressGroup(&cpv1b2.EgressGroup{ObjectMeta: replacement.ObjectMeta,
		GroupMembers: []cpv1b2.GroupMember{{Pod: &cpv1b2.PodReference{Namespace: "ns1", Name: "pod1"}}}})
	deleteErr := fmt.Errorf("meter deletion failed")
	gomock.InOrder(
		c.mockRouteClient.EXPECT().AddSNATRules(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallSNATMarkFlows(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallEgressQoS(mark, uint32(500), uint32(500)),
		c.mockRouteClient.EXPECT().DeleteSNATRules(mark),
		c.mockOFClient.EXPECT().UninstallSNATMarkFlows(mark),
		c.mockOFClient.EXPECT().UninstallEgressQoS(mark).Return(deleteErr),
		c.mockRouteClient.EXPECT().AddSNATRules(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallSNATMarkFlows(parsedIPs, mark),
		c.mockOFClient.EXPECT().InstallEgressQoS(mark, uint32(500), uint32(500)),
		c.mockOFClient.EXPECT().InstallPodSNATFlows(uint32(1), parsedIPs, mark),
	)
	require.NoError(t, c.syncEgress(first.Name))
	require.NoError(t, c.egressInformer.GetIndexer().Delete(first))
	require.ErrorIs(t, c.syncEgress(first.Name), deleteErr)
	require.NoError(t, c.syncEgress(replacement.Name))
	require.NoError(t, c.syncEgress(first.Name))
	require.NoError(t, c.syncEgress(replacement.Name))
}

func TestManualEgressMovePreservesNewOwnerStatus(t *testing.T) {
	ips := []string{fakeLocalEgressIP1, fakeLocalEgressIPv6}
	old := &crdv1b2.Egress{ObjectMeta: metav1.ObjectMeta{Name: "manual", ResourceVersion: "1"}, Spec: crdv1b2.EgressSpec{EgressIPs: ips}}
	c := newIPGroupTestController(t, old)
	c.egressIPScheduler.schedule()
	c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New(ips[0])}
	c.newEgressState(old.Name, ips).ipDetectionStartTime = time.Now().Add(-egressIPDetectionGracePeriod)
	for _, ip := range ips {
		c.mockIPAssigner.EXPECT().UnassignIP(ip)
	}
	current := old.DeepCopy()
	current.ResourceVersion = "2"
	current.Status.EgressIPs = ips
	current.Status.EgressNode = fakeNode2
	require.NoError(t, c.crdClient.Tracker().Update(crdv1b2.SchemeGroupVersion.WithResource("egresses"), current, ""))
	attempts := 0
	c.crdClient.PrependReactor("update", "egresses", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		attempts++
		if attempts == 1 {
			c.localIPDetector = &fakeLocalIPDetector{localIPs: sets.New[string]()}
			return true, nil, apierrors.NewConflict(crdv1b2.Resource("egresses"), old.Name, fmt.Errorf("the new owner reported success"))
		}
		return false, nil, nil
	})
	err := c.syncEgress(old.Name)
	require.ErrorIs(t, err, errEgressIPDetectionTimeout)
	require.True(t, apierrors.IsConflict(err))
	require.Equal(t, 1, attempts)
	for _, action := range c.crdClient.Actions() {
		assert.False(t, action.Matches("get", "egresses"), "a single-attempt status update does not need a refresh")
	}
	got, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), old.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, fakeNode2, got.Status.EgressNode, "a stale partial-locality observation must not erase a new owner's status")
}
