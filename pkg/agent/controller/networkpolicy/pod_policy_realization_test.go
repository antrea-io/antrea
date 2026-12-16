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

package networkpolicy

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	k8stesting "k8s.io/client-go/testing"

	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/apis/controlplane/v1beta2"
	"antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
)

const (
	testPodName         = "podA"
	testPodNamespace    = "nsA"
	testPodUID          = types.UID("uidPodA")
	testContainerID     = "containerA"
	testAppliedToGroup  = "appliedToGroup1"
	testAppliedToGroup2 = "appliedToGroup2"
	testAddressGroup    = "addressGroup1"
	// testWaitTimeout is the time limit of the waits in the tests, as in CNI ADD. As the tests
	// run in a synctest bubble, a wait that is expected to fail does not take that long.
	testWaitTimeout = 30 * time.Second
)

type podPolicyWaiterTest struct {
	controller *Controller
	waiter     *podPolicyWaiter
	clientset  *fake.Clientset
	ifaceStore interfacestore.InterfaceStore
	reconciler *mockReconciler
	// reconciles is the number of rule reconciliations, counted once runWorkers has been called.
	reconciles atomic.Int32
}

// newPodPolicyWaiterTest returns a Controller whose podPolicyWaiter uses a real interface store. It
// must be called in a synctest bubble: everything that it starts is stopped when the test ends.
func newPodPolicyWaiterTest(t *testing.T, requireController bool) *podPolicyWaiterTest {
	prepareMockTables()
	c, clientset, reconciler, groupIDUpdates := newTestControllerWithGroupIDUpdates()
	ifaceStore := interfacestore.NewInterfaceStore()
	c.podPolicyWaiter = newPodPolicyWaiter(ifaceStore, &antreaClientGetter{clientset}, c.ruleCache, requireController)
	tc := &podPolicyWaiterTest{
		controller: c,
		waiter:     c.podPolicyWaiter,
		clientset:  clientset,
		ifaceStore: ifaceStore,
		reconciler: reconciler,
	}
	t.Cleanup(func() {
		c.queue.ShutDown()
		c.fqdnController.idAllocator.deleteQueue.ShutDown()
		c.statusManager.(*StatusController).queue.ShutDown()
		close(groupIDUpdates)
		// Stop the goroutines of the interfaces left waiting.
		tc.waiter.mutex.Lock()
		defer tc.waiter.mutex.Unlock()
		for _, iface := range tc.waiter.waiting {
			tc.waiter.unregisterLocked(iface, false)
		}
	})
	return tc
}

// runWorkers processes the rules marked dirty, as the Controller does after its initial sync, until
// the test ends.
func (tc *podPolicyWaiterTest) runWorkers(t *testing.T) {
	stopCh := tc.runRuleSyncTracker(t)
	// The mockReconciler blocks once its channels are full: drain them.
	go func() {
		for {
			select {
			case <-tc.reconciler.updated:
				tc.reconciles.Add(1)
			case <-tc.reconciler.deleted:
			case <-stopCh:
				return
			}
		}
	}()
	go tc.controller.worker()
}

// runRuleSyncTracker consumes the rule realization updates sent to the fqdnController when rules are
// synced, until the test ends. syncRule blocks otherwise. It returns a channel closed when the test
// ends.
func (tc *podPolicyWaiterTest) runRuleSyncTracker(t *testing.T) <-chan struct{} {
	stopCh := make(chan struct{})
	go tc.controller.fqdnController.runRuleSyncTracker(stopCh)
	t.Cleanup(func() { close(stopCh) })
	return stopCh
}

func (tc *podPolicyWaiterTest) addPodInterface(containerID string, ofPort int32) {
	iface := interfacestore.NewContainerInterface("iface-"+containerID, containerID, testPodName, testPodNamespace, "eth0", "netns", nil, nil, 0)
	iface.OVSPortConfig = &interfacestore.OVSPortConfig{OFPort: ofPort}
	tc.ifaceStore.AddInterface(iface)
}

// createPodInterface adds the interface of the given container to the interface store, and publishes
// the Pod update event, as the CNI server does on Linux once it has created the interface.
func (tc *podPolicyWaiterTest) createPodInterface(containerID string, ofPort int32) {
	tc.addPodInterface(containerID, ofPort)
	tc.controller.ruleCache.processPodUpdate(agenttypes.PodUpdate{
		PodNamespace: testPodNamespace,
		PodName:      testPodName,
		ContainerID:  containerID,
		IsAdd:        true,
	})
}

// setControllerResponse makes the fake antrea-controller answer PodPolicyRealization requests with
// the result of the given function.
func (tc *podPolicyWaiterTest) setControllerResponse(f func() (*v1beta2.PodPolicyRealization, error)) {
	tc.clientset.PrependReactor("get", "podpolicyrealizations", func(action k8stesting.Action) (bool, runtime.Object, error) {
		ppr, err := f()
		return true, ppr, err
	})
}

// isWaiting returns whether the interface owned by the given container is waiting.
func (tc *podPolicyWaiterTest) isWaiting(containerID string) bool {
	tc.waiter.mutex.Lock()
	defer tc.waiter.mutex.Unlock()
	_, waiting := tc.waiter.waiting[containerID]
	return waiting
}

// newTestPodPolicyRealization returns what antrea-controller reports for the test Pod. The
// AppliedToGroups reported for each policy are those of the policy that select the Pod.
func newTestPodPolicyRealization(uid types.UID, appliedToGroups []string, policies ...*v1beta2.NetworkPolicy) *v1beta2.PodPolicyRealization {
	ppr := &v1beta2.PodPolicyRealization{
		ObjectMeta:      v1.ObjectMeta{Name: testPodName, Namespace: testPodNamespace, UID: uid},
		AppliedToGroups: appliedToGroups,
	}
	for _, policy := range policies {
		groups := sets.New(appliedToGroups...).Intersection(sets.New(policy.AppliedToGroups...))
		ppr.NetworkPolicies = append(ppr.NetworkPolicies, v1beta2.PolicyRealizationRef{
			UID:             policy.UID,
			Generation:      policy.Generation,
			AppliedToGroups: sets.List(groups),
		})
	}
	return ppr
}

func newTestPolicy(generation int64, appliedToGroups ...string) *v1beta2.NetworkPolicy {
	if len(appliedToGroups) == 0 {
		appliedToGroups = []string{testAppliedToGroup}
	}
	policy := newNetworkPolicy("npA", "uidA", []string{testAddressGroup}, nil, appliedToGroups, nil)
	policy.Generation = generation
	return policy
}

func newTestAppliedToGroupWithName(name string, podNames ...string) *v1beta2.AppliedToGroup {
	var members []v1beta2.GroupMember
	for _, podName := range podNames {
		members = append(members, *newAppliedToGroupMemberPod(podName, testPodNamespace))
	}
	return newAppliedToGroup(name, members)
}

func newTestAppliedToGroup(podNames ...string) *v1beta2.AppliedToGroup {
	return newTestAppliedToGroupWithName(testAppliedToGroup, podNames...)
}

func newTestAddressGroup() *v1beta2.AddressGroup {
	return newAddressGroup(testAddressGroup, []v1beta2.GroupMember{*newAddressGroupMember("1.1.1.1")})
}

func policyRuleIDs(c *ruleCache, policy *v1beta2.NetworkPolicy) sets.Set[string] {
	ruleIDs := sets.New[string]()
	for _, r := range c.getEffectiveRulesByNetworkPolicy(string(policy.UID)) {
		ruleIDs.Insert(r.ID)
	}
	return ruleIDs
}

func TestPodPolicyWaiterCheck(t *testing.T) {
	policy := newTestPolicy(2)
	tests := []struct {
		name              string
		requireController bool
		// notCreated indicates that the interface has not been created yet.
		notCreated bool
		// prepare sets up the rule cache, and returns the requirement reported by
		// antrea-controller and the rules realized for the Pod interface.
		prepare     func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string])
		fetchErr    error
		expectedErr string
	}{
		{
			name: "no NetworkPolicy received",
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				return nil, nil
			},
		},
		{
			name: "received rule not realized for the Pod",
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return nil, nil
			},
			expectedErr: "waiting for rule",
		},
		{
			// Rules are only realized once the interface has been created.
			name:       "received rule not realized for the Pod before its interface is created",
			notCreated: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return nil, nil
			},
		},
		{
			name: "received rule realized for the Pod",
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return nil, policyRuleIDs(c, policy)
			},
		},
		{
			name: "received rule that does not apply to the Pod",
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup("otherPod"))
				return nil, nil
			},
		},
		{
			name:              "requirement not reported by antrea-controller",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				return nil, nil
			},
			fetchErr:    errPodNotProcessed,
			expectedErr: "waiting for antrea-controller to report the NetworkPolicies of the Pod: antrea-controller has not processed the Pod yet",
		},
		{
			name:              "requirement not reported by antrea-controller before the interface is created",
			requireController: true,
			notCreated:        true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				return nil, nil
			},
			fetchErr:    errPodNotProcessed,
			expectedErr: "waiting for antrea-controller to report the NetworkPolicies of the Pod: antrea-controller has not processed the Pod yet",
		},
		{
			name:              "no NetworkPolicy applies to the Pod",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				return newTestPodPolicyRealization(testPodUID, nil), nil
			},
		},
		{
			name:              "AppliedToGroup not received",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
			expectedErr: "waiting for AppliedToGroup appliedToGroup1 to be received with the Pod as a member",
		},
		{
			name:              "AppliedToGroup not received before the interface is created",
			requireController: true,
			notCreated:        true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
			expectedErr: "waiting for AppliedToGroup appliedToGroup1 to be received with the Pod as a member",
		},
		{
			name:              "AppliedToGroup received without the Pod",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup("otherPod"))
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), policyRuleIDs(c, policy)
			},
			expectedErr: "waiting for AppliedToGroup appliedToGroup1 to be received with the Pod as a member",
		},
		{
			name:              "NetworkPolicy not received",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
			expectedErr: "waiting for NetworkPolicy uidA to be received",
		},
		{
			name:              "NetworkPolicy received at an older generation",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(newTestPolicy(1))
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), policyRuleIDs(c, policy)
			},
			expectedErr: "waiting for generation 2 of NetworkPolicy K8sNetworkPolicy:ns1/npA to be received, current generation is 1",
		},
		{
			// antrea-controller adds an AppliedToGroup, and a rule using it, to a policy
			// without changing its generation, and the agent receives the AppliedToGroup
			// before the policy update.
			name:              "NetworkPolicy received without a rule for an AppliedToGroup",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				c.AddAppliedToGroup(newTestAppliedToGroupWithName(testAppliedToGroup2, testPodName))
				required := newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup, testAppliedToGroup2},
					newTestPolicy(2, testAppliedToGroup, testAppliedToGroup2))
				return required, policyRuleIDs(c, policy)
			},
			expectedErr: "waiting for NetworkPolicy K8sNetworkPolicy:ns1/npA to be received with a rule applied to AppliedToGroup appliedToGroup2",
		},
		{
			name:              "NetworkPolicy received with a rule for each AppliedToGroup",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				policy := newTestPolicy(2, testAppliedToGroup, testAppliedToGroup2)
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				c.AddAppliedToGroup(newTestAppliedToGroupWithName(testAppliedToGroup2, testPodName))
				required := newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup, testAppliedToGroup2}, policy)
				return required, policyRuleIDs(c, policy)
			},
		},
		{
			name:              "NetworkPolicy received but not realized for the Pod",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
			expectedErr: "of NetworkPolicy K8sNetworkPolicy:ns1/npA to be realized",
		},
		{
			name:              "NetworkPolicy received before the interface is created",
			requireController: true,
			notCreated:        true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
		},
		{
			name:              "NetworkPolicy realized for the Pod",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), policyRuleIDs(c, policy)
			},
		},
		{
			// The rules received by the agent are enforced even if antrea-controller does
			// not know about them yet, for example if they come from a NetworkPolicy update
			// that antrea-controller has processed after reporting the requirement.
			name:              "received rule not reported by antrea-controller",
			requireController: true,
			prepare: func(c *ruleCache) (*v1beta2.PodPolicyRealization, sets.Set[string]) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
				return newTestPodPolicyRealization(testPodUID, nil), nil
			},
			expectedErr: "waiting for rule",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newPodPolicyWaiterTest(t, tt.requireController)
				required, realizedRules := tt.prepare(tc.controller.ruleCache)
				if realizedRules == nil {
					realizedRules = sets.New[string]()
				}
				iface := &waitingInterface{
					podNamespace:  testPodNamespace,
					podName:       testPodName,
					podUID:        testPodUID,
					containerID:   testContainerID,
					realizedRules: realizedRules,
					required:      required,
					fetchErr:      tt.fetchErr,
				}
				err := tc.waiter.check(iface, !tt.notCreated)
				if tt.expectedErr == "" {
					assert.NoError(t, err)
				} else {
					assert.ErrorContains(t, err, tt.expectedErr)
				}
			})
		})
	}
}

func TestPodPolicyWaiterInterfacesToRealize(t *testing.T) {
	completedRule := &CompletedRule{
		rule:          &rule{ID: "rule1"},
		TargetMembers: v1beta2.NewGroupMemberSet(newAppliedToGroupMemberPod(testPodName, testPodNamespace)),
	}
	tests := []struct {
		name     string
		prepare  func(tc *podPolicyWaiterTest)
		expected sets.Set[string]
	}{
		{
			name: "no interface is waiting",
			prepare: func(tc *podPolicyWaiterTest) {
				tc.addPodInterface(testContainerID, 10)
			},
			expected: nil,
		},
		{
			name: "waiting interface",
			prepare: func(tc *podPolicyWaiterTest) {
				tc.addPodInterface(testContainerID, 10)
				tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)
			},
			expected: sets.New[string](testContainerID),
		},
		{
			// The interface is registered before it is created, while waiting for
			// antrea-controller.
			name: "waiting interface not created yet",
			prepare: func(tc *podPolicyWaiterTest) {
				tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, false)
			},
			expected: sets.New[string](),
		},
		{
			// On Windows, the OpenFlow port of a Pod is only known once the container
			// interface has been created, and the reconciler cannot realize a rule for
			// the Pod before that.
			name: "waiting interface without an OpenFlow port",
			prepare: func(tc *podPolicyWaiterTest) {
				tc.addPodInterface(testContainerID, 0)
				tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)
			},
			expected: sets.New[string](),
		},
		{
			// The Pod's sandbox has been recreated: the rule is realized for the
			// interface of the new sandbox, not for the one that is waiting.
			name: "waiting interface replaced",
			prepare: func(tc *podPolicyWaiterTest) {
				tc.addPodInterface(testContainerID, 10)
				tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)
				iface, _ := tc.ifaceStore.GetContainerInterface(testContainerID)
				tc.ifaceStore.DeleteInterface(iface)
				tc.addPodInterface("containerB", 11)
			},
			expected: sets.New[string](),
		},
		{
			name: "waiting interface of a Pod the rule does not apply to",
			prepare: func(tc *podPolicyWaiterTest) {
				iface := interfacestore.NewContainerInterface("iface-containerB", "containerB", "otherPod", testPodNamespace, "eth0", "netns", nil, nil, 0)
				iface.OVSPortConfig = &interfacestore.OVSPortConfig{OFPort: 11}
				tc.ifaceStore.AddInterface(iface)
				tc.waiter.register(testPodNamespace, "otherPod", "", "containerB", true)
			},
			expected: sets.New[string](),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newPodPolicyWaiterTest(t, false)
				tt.prepare(tc)
				assert.Equal(t, tt.expected, tc.waiter.interfacesToRealize(completedRule))
			})
		})
	}
}

func TestPodPolicyWaiterSetRuleRealization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, false)
		tc.addPodInterface(testContainerID, 10)
		iface := tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)

		tc.waiter.setRuleRealization("rule1", sets.New[string](testContainerID))
		tc.waiter.setRuleRealization("rule2", sets.New[string](testContainerID))
		assert.Equal(t, sets.New[string]("rule1", "rule2"), iface.realizedRules)

		// The rule has been reconciled again, without the interface.
		tc.waiter.setRuleRealization("rule1", sets.New[string]("containerB"))
		assert.Equal(t, sets.New[string]("rule2"), iface.realizedRules)

		// The rule has been removed, or has failed to be reconciled.
		tc.waiter.setRuleRealization("rule2", nil)
		assert.Empty(t, iface.realizedRules)
	})
}

// TestPodPolicyWaiterRegisterMarksRulesDirty tests that registering an interface for the first time
// once it has been created marks the rules of the Pod dirty, so that they are reconciled, and
// recorded as realized, with the interface waiting. The rules may have been reconciled for the
// interface before it was registered.
func TestPodPolicyWaiterRegisterMarksRulesDirty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, false)
		policy := newTestPolicy(1)
		tc.controller.ruleCache.AddNetworkPolicy(policy)
		tc.controller.ruleCache.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
		ruleIDs := policyRuleIDs(tc.controller.ruleCache, policy)
		require.NotEmpty(t, ruleIDs)

		var mutex sync.Mutex
		dirtied := sets.New[string]()
		tc.controller.ruleCache.dirtyRuleHandler = func(ruleID string) {
			mutex.Lock()
			defer mutex.Unlock()
			dirtied.Insert(ruleID)
			// The interface must be registered by the time the rule is marked dirty, or the
			// reconciliation that follows would not record the rule as realized for it.
			assert.Contains(t, tc.waiter.waiting, testContainerID)
		}
		getDirtied := func() sets.Set[string] {
			mutex.Lock()
			defer mutex.Unlock()
			return dirtied.Clone()
		}

		// Registering an interface before it is created does not mark the rules dirty: they
		// cannot be realized for it yet. Registering it again once it has been created does
		// not either: the Pod update event that the CNI server publishes once it has created
		// the interface does.
		tc.waiter.register(testPodNamespace, testPodName, testPodUID, "containerB", false)
		tc.addPodInterface("containerB", 11)
		tc.waiter.register(testPodNamespace, testPodName, testPodUID, "containerB", true)
		assert.Empty(t, getDirtied())

		tc.addPodInterface(testContainerID, 10)
		tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)
		assert.Equal(t, ruleIDs, getDirtied())
	})
}

func TestPodPolicyWaiterProcessPodUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, false)
		tc.addPodInterface(testContainerID, 10)
		tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)
		// containerD is waited for before its interface is created.
		tc.waiter.register(testPodNamespace, testPodName, testPodUID, "containerD", false)
		// The interface of containerB is never added to the interface store.
		tc.waiter.register(testPodNamespace, "otherPod", "", "containerB", true)

		tc.waiter.processPodUpdate(agenttypes.PodUpdate{PodNamespace: testPodNamespace, PodName: testPodName, ContainerID: testContainerID, IsAdd: true})
		assert.Len(t, tc.waiter.waiting, 3)
		tc.waiter.processPodUpdate(agenttypes.PodUpdate{PodNamespace: testPodNamespace, PodName: testPodName, ContainerID: testContainerID, IsAdd: false})
		assert.NotContains(t, tc.waiter.waiting, testContainerID)
		assert.Contains(t, tc.waiter.waiting, "containerB")

		// An interface whose deletion was missed is forgotten when a new interface is
		// registered, but not an interface that has not been created yet.
		tc.addPodInterface("containerC", 12)
		tc.waiter.register(testPodNamespace, testPodName, testPodUID, "containerC", true)
		assert.NotContains(t, tc.waiter.waiting, "containerB")
		assert.Contains(t, tc.waiter.waiting, "containerC")
		assert.Contains(t, tc.waiter.waiting, "containerD")

		// An interface that the CNI server gives up on is forgotten explicitly, whether or not it
		// has been created: if its deletion fails, no Pod update event is published for it.
		tc.waiter.Forget("containerD")
		assert.NotContains(t, tc.waiter.waiting, "containerD")
		tc.waiter.Forget("containerC")
		assert.NotContains(t, tc.waiter.waiting, "containerC")
		// Forget does nothing for an interface that is not tracked.
		tc.waiter.Forget("containerC")
		tc.waiter.Forget("unknown")
		assert.Empty(t, tc.waiter.waiting)
	})
}

// waitAsync calls WaitForPodPolicyRealization in a goroutine, with the given time limit.
func waitAsync(t *testing.T, tc *podPolicyWaiterTest, podUID types.UID, timeout time.Duration) <-chan error {
	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		errCh <- tc.controller.WaitForPodPolicyRealization(ctx, testPodNamespace, testPodName, podUID, testContainerID)
	}()
	return errCh
}

func TestWaitForPodPolicyRealization(t *testing.T) {
	policy := newTestPolicy(1)
	tests := []struct {
		name              string
		requireController bool
		// podUID is the UID of the Pod known by the agent, testPodUID if empty.
		podUID types.UID
		// controllerResponse is the response of antrea-controller, nil if it is unavailable.
		controllerResponse func() (*v1beta2.PodPolicyRealization, error)
		// prepare sets up the rule cache before the Pod waits.
		prepare func(c *ruleCache)
		// update updates the rule cache while the Pod waits.
		update      func(c *ruleCache)
		expectedErr string
	}{
		{
			name: "no NetworkPolicy",
		},
		{
			name: "NetworkPolicy received",
			prepare: func(c *ruleCache) {
				c.AddNetworkPolicy(policy)
				c.AddAddressGroup(newTestAddressGroup())
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
			},
		},
		{
			// The rule cannot be realized until the AddressGroup it references is received.
			name: "AddressGroup not received",
			prepare: func(c *ruleCache) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
			},
			expectedErr: "waiting for rule",
		},
		{
			name: "AddressGroup received while waiting",
			prepare: func(c *ruleCache) {
				c.AddNetworkPolicy(policy)
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
			},
			update: func(c *ruleCache) {
				c.AddAddressGroup(newTestAddressGroup())
			},
		},
		{
			// When antrea-controller is not waited for, the Pod only waits for the
			// NetworkPolicies received by the agent.
			name:               "antrea-controller unavailable and not required",
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) { return nil, fmt.Errorf("connection refused") },
			prepare: func(c *ruleCache) {
				c.AddNetworkPolicy(policy)
				c.AddAddressGroup(newTestAddressGroup())
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
			},
		},
		{
			name:               "antrea-controller unavailable",
			requireController:  true,
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) { return nil, fmt.Errorf("connection refused") },
			expectedErr:        "waiting for antrea-controller to report the NetworkPolicies of the Pod: failed to get the NetworkPolicies of the Pod from antrea-controller: connection refused",
		},
		{
			name:              "Pod not processed by antrea-controller",
			requireController: true,
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				return nil, apierrors.NewNotFound(v1beta2.Resource("podpolicyrealizations"), testPodName)
			},
			expectedErr: "waiting for antrea-controller to report the NetworkPolicies of the Pod: antrea-controller has not processed the Pod yet",
		},
		{
			// antrea-controller reports a previous Pod with the same name.
			name:              "previous Pod reported by antrea-controller",
			requireController: true,
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				return newTestPodPolicyRealization("uidPreviousPodA", nil), nil
			},
			expectedErr: "antrea-controller has not processed the Pod yet",
		},
		{
			// The container runtime reports the UID of a static Pod, and antrea-controller
			// reports its mirror Pod.
			name:              "static Pod reported through its mirror Pod",
			requireController: true,
			podUID:            "uidStaticPodA",
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				ppr := newTestPodPolicyRealization("uidMirrorPodA", nil)
				ppr.StaticPodUID = "uidStaticPodA"
				return ppr, nil
			},
		},
		{
			name:              "mirror Pod of another static Pod reported by antrea-controller",
			requireController: true,
			podUID:            "uidStaticPodA",
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				ppr := newTestPodPolicyRealization("uidMirrorPodA", nil)
				ppr.StaticPodUID = "uidPreviousStaticPodA"
				return ppr, nil
			},
			expectedErr: "antrea-controller has not processed the Pod yet",
		},
		{
			name:              "no NetworkPolicy applies to the Pod",
			requireController: true,
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				return newTestPodPolicyRealization(testPodUID, nil), nil
			},
		},
		{
			name:              "NetworkPolicy reported by antrea-controller and received",
			requireController: true,
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
			prepare: func(c *ruleCache) {
				c.AddNetworkPolicy(policy)
				c.AddAddressGroup(newTestAddressGroup())
				c.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
			},
		},
		{
			name:              "NetworkPolicy reported by antrea-controller and received while waiting",
			requireController: true,
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
			prepare: func(c *ruleCache) {
				c.AddNetworkPolicy(policy)
				c.AddAddressGroup(newTestAddressGroup())
				c.AddAppliedToGroup(newTestAppliedToGroup("otherPod"))
			},
			update: func(c *ruleCache) {
				c.PatchAppliedToGroup(&v1beta2.AppliedToGroupPatch{
					ObjectMeta:        v1.ObjectMeta{Name: testAppliedToGroup},
					AddedGroupMembers: []v1beta2.GroupMember{*newAppliedToGroupMemberPod(testPodName, testPodNamespace)},
				})
			},
		},
		{
			name:              "NetworkPolicy reported by antrea-controller and not received",
			requireController: true,
			controllerResponse: func() (*v1beta2.PodPolicyRealization, error) {
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			},
			expectedErr: "waiting for AppliedToGroup appliedToGroup1 to be received with the Pod as a member",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newPodPolicyWaiterTest(t, tt.requireController)
				if tt.controllerResponse != nil {
					tc.setControllerResponse(tt.controllerResponse)
				}
				if tt.prepare != nil {
					tt.prepare(tc.controller.ruleCache)
				}
				tc.runWorkers(t)
				tc.addPodInterface(testContainerID, 10)
				podUID := tt.podUID
				if podUID == "" {
					podUID = testPodUID
				}

				errCh := waitAsync(t, tc, podUID, testWaitTimeout)
				if tt.update != nil {
					// Let the waiter process the initial state first.
					synctest.Wait()
					select {
					case err := <-errCh:
						require.Fail(t, "WaitForPodPolicyRealization returned before the update", "err: %v", err)
					default:
					}
					tt.update(tc.controller.ruleCache)
				}
				err := <-errCh
				if tt.expectedErr == "" {
					require.NoError(t, err)
					// The interface is no longer tracked once its NetworkPolicies have
					// been realized.
					assert.False(t, tc.isWaiting(testContainerID))
				} else {
					assert.ErrorContains(t, err, tt.expectedErr)
					// The interface is still tracked: a subsequent wait resumes where
					// the previous one stopped.
					assert.True(t, tc.isWaiting(testContainerID))
				}
			})
		})
	}
}

// TestWaitForPodPoliciesReceived tests that the CNI server can wait for antrea-controller before
// creating the Pod's interface, and for the rules to be realized once it is created.
func TestWaitForPodPoliciesReceived(t *testing.T) {
	policy := newTestPolicy(1)
	waitForPoliciesReceived := func(t *testing.T, tc *podPolicyWaiterTest) error {
		ctx, cancel := context.WithTimeout(t.Context(), testWaitTimeout)
		defer cancel()
		return tc.controller.WaitForPodPoliciesReceived(ctx, testPodNamespace, testPodName, testPodUID, testContainerID)
	}

	t.Run("antrea-controller unavailable", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := newPodPolicyWaiterTest(t, true)
			tc.setControllerResponse(func() (*v1beta2.PodPolicyRealization, error) { return nil, fmt.Errorf("connection refused") })
			tc.runWorkers(t)

			err := waitForPoliciesReceived(t, tc)
			assert.ErrorContains(t, err, "waiting for antrea-controller to report the NetworkPolicies of the Pod")
			// Nothing else would stop tracking the interface, which is not going to be
			// created.
			assert.False(t, tc.isWaiting(testContainerID))
		})
	})

	t.Run("NetworkPolicies received", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := newPodPolicyWaiterTest(t, true)
			var requests atomic.Int32
			tc.setControllerResponse(func() (*v1beta2.PodPolicyRealization, error) {
				requests.Add(1)
				return newTestPodPolicyRealization(testPodUID, []string{testAppliedToGroup}, policy), nil
			})
			tc.controller.ruleCache.AddNetworkPolicy(policy)
			tc.controller.ruleCache.AddAddressGroup(newTestAddressGroup())
			tc.controller.ruleCache.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
			tc.runWorkers(t)

			// The rules are not realized for the interface, which does not exist yet.
			require.NoError(t, waitForPoliciesReceived(t, tc))
			assert.True(t, tc.isWaiting(testContainerID))
			assert.Equal(t, int32(1), requests.Load())

			// Another interface registered in the meantime does not make the waiter forget
			// the interface, which is not in the interface store yet.
			tc.addPodInterface("containerB", 11)
			tc.waiter.register(testPodNamespace, "podB", "", "containerB", true)
			assert.True(t, tc.isWaiting(testContainerID))
			synctest.Wait()
			tc.waiter.processPodUpdate(agenttypes.PodUpdate{PodNamespace: testPodNamespace, PodName: "podB", ContainerID: "containerB", IsAdd: false})
			requestsBefore := requests.Load()

			// The interface is created, and the Pod update event that the CNI server publishes
			// then makes the rules reconciled for it, and realized.
			reconciles := tc.reconciles.Load()
			tc.createPodInterface(testContainerID, 10)
			synctest.Wait()
			require.Greater(t, tc.reconciles.Load(), reconciles)
			reconciles = tc.reconciles.Load()
			require.NoError(t, <-waitAsync(t, tc, testPodUID, testWaitTimeout))
			assert.False(t, tc.isWaiting(testContainerID))
			// The interface was waiting when the rules were reconciled: they are not reconciled
			// again.
			synctest.Wait()
			assert.Equal(t, reconciles, tc.reconciles.Load())
			// The requirement fetched before the interface was created was used.
			assert.Equal(t, requestsBefore, requests.Load())
		})
	})
}

// TestCheckPodPolicyRealization tests the non-blocking check used on Windows Nodes, where the network
// of a Pod is enabled after CNI ADD.
func TestCheckPodPolicyRealization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, false)
		policy := newTestPolicy(1)
		tc.controller.ruleCache.AddNetworkPolicy(policy)
		tc.controller.ruleCache.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
		tc.runWorkers(t)
		tc.addPodInterface(testContainerID, 10)

		var notified atomic.Int32
		onRealized := func() { notified.Add(1) }
		check := func() (time.Duration, error) {
			return tc.controller.CheckPodPolicyRealization(testPodNamespace, testPodName, testPodUID, testContainerID, onRealized)
		}

		// The rule cannot be realized until the AddressGroup it references is received.
		waited, err := check()
		require.ErrorContains(t, err, "waiting for rule")
		assert.Equal(t, time.Duration(0), waited)
		// The check reports how long the Pod has been waiting since the first check.
		time.Sleep(5 * time.Second)
		waited, err = check()
		require.ErrorContains(t, err, "waiting for rule")
		assert.Equal(t, 5*time.Second, waited)
		synctest.Wait()
		assert.Equal(t, int32(0), notified.Load())

		tc.controller.ruleCache.AddAddressGroup(newTestAddressGroup())
		synctest.Wait()
		// The caller is notified once, even though it checked twice.
		assert.Equal(t, int32(1), notified.Load())
		waited, err = check()
		require.NoError(t, err)
		assert.Equal(t, time.Duration(0), waited)
		assert.False(t, tc.isWaiting(testContainerID))
		// The NetworkPolicies are not checked again for the interface.
		_, err = check()
		require.NoError(t, err)
	})
}

// TestCheckPodPolicyRealizationPodUIDChange tests that what antrea-controller reports for a Pod is
// fetched again when the UID of the Pod known by the agent changes, as it is read from the Pod
// informer every time the network of a Windows Pod is checked.
func TestCheckPodPolicyRealizationPodUIDChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, true)
		var reportedUID atomic.Value
		reportedUID.Store(types.UID("uidPreviousPodA"))
		tc.setControllerResponse(func() (*v1beta2.PodPolicyRealization, error) {
			return newTestPodPolicyRealization(reportedUID.Load().(types.UID), nil), nil
		})
		tc.runWorkers(t)
		tc.addPodInterface(testContainerID, 10)
		getRequired := func(iface *waitingInterface) (*v1beta2.PodPolicyRealization, error) {
			tc.waiter.mutex.Lock()
			defer tc.waiter.mutex.Unlock()
			return iface.required, iface.fetchErr
		}

		// The Pod informer does not have the Pod yet, and its UID is unknown: what
		// antrea-controller reports for the previous Pod with the same name is accepted.
		iface := tc.waiter.register(testPodNamespace, testPodName, "", testContainerID, true)
		synctest.Wait()
		required, _ := getRequired(iface)
		require.NotNil(t, required)
		assert.Equal(t, types.UID("uidPreviousPodA"), required.UID)

		// Once the UID is known, what was reported for the previous Pod is discarded.
		tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)
		required, _ = getRequired(iface)
		assert.Nil(t, required)
		synctest.Wait()
		required, fetchErr := getRequired(iface)
		assert.Nil(t, required)
		assert.ErrorIs(t, fetchErr, errPodNotProcessed)
		_, err := tc.controller.CheckPodPolicyRealization(testPodNamespace, testPodName, testPodUID, testContainerID, func() {})
		require.ErrorContains(t, err, "waiting for antrea-controller to report the NetworkPolicies of the Pod")

		// antrea-controller processes the new Pod.
		reportedUID.Store(testPodUID)
		time.Sleep(podPolicyMaxRetryDelay)
		synctest.Wait()
		required, _ = getRequired(iface)
		require.NotNil(t, required)
		assert.Equal(t, testPodUID, required.UID)
		_, err = tc.controller.CheckPodPolicyRealization(testPodNamespace, testPodName, testPodUID, testContainerID, func() {})
		require.NoError(t, err)
	})
}

// errorReconciler is a mockReconciler that fails to reconcile rules while fail is true.
type errorReconciler struct {
	*mockReconciler
	mutex sync.Mutex
	fail  bool
}

func (r *errorReconciler) setFail(fail bool) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.fail = fail
}

func (r *errorReconciler) Reconcile(rule *CompletedRule) error {
	r.mutex.Lock()
	fail := r.fail
	r.mutex.Unlock()
	if fail {
		return fmt.Errorf("failed to install flows")
	}
	return r.mockReconciler.Reconcile(rule)
}

// TestWaitForPodPolicyRealizationRuleNotRealized tests that a rule that cannot be realized keeps the
// Pod waiting: there is no timeout after which the Pod's network is enabled anyway.
func TestWaitForPodPolicyRealizationRuleNotRealized(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, false)
		reconciler := &errorReconciler{mockReconciler: tc.reconciler, fail: true}
		tc.controller.podReconciler = reconciler
		policy := newTestPolicy(1)
		tc.controller.ruleCache.AddNetworkPolicy(policy)
		tc.controller.ruleCache.AddAddressGroup(newTestAddressGroup())
		tc.controller.ruleCache.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
		tc.runWorkers(t)
		tc.addPodInterface(testContainerID, 10)

		err := <-waitAsync(t, tc, testPodUID, testWaitTimeout)
		require.ErrorContains(t, err, "waiting for rule")
		// The interface is still tracked: a subsequent wait resumes where the previous one
		// stopped.
		assert.True(t, tc.isWaiting(testContainerID))

		// The rule is realized once the reconciler recovers. Do not wait for the retry backoff.
		reconciler.setFail(false)
		for ruleID := range policyRuleIDs(tc.controller.ruleCache, policy) {
			tc.controller.enqueueRule(ruleID)
		}
		require.NoError(t, <-waitAsync(t, tc, testPodUID, testWaitTimeout))
	})
}

// TestWaitForPodPolicyRealizationAlreadyRealized tests that NetworkPolicies are only waited for once
// for a Pod interface: the network of a Windows Pod's interface can be enabled again, every time its
// OpenFlow port is reported.
func TestWaitForPodPolicyRealizationAlreadyRealized(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, true)
		var requests atomic.Int32
		tc.setControllerResponse(func() (*v1beta2.PodPolicyRealization, error) {
			requests.Add(1)
			return newTestPodPolicyRealization(testPodUID, nil), nil
		})
		tc.runWorkers(t)
		tc.addPodInterface(testContainerID, 10)

		require.NoError(t, <-waitAsync(t, tc, testPodUID, testWaitTimeout))
		require.Equal(t, int32(1), requests.Load())

		// The interface is not waited for again, even if antrea-controller is unavailable.
		tc.setControllerResponse(func() (*v1beta2.PodPolicyRealization, error) {
			requests.Add(1)
			return nil, fmt.Errorf("antrea-controller is unavailable")
		})
		require.NoError(t, <-waitAsync(t, tc, testPodUID, testWaitTimeout))
		assert.Equal(t, int32(1), requests.Load())

		// Once the interface is deleted, an interface with the same container ID is waited for.
		tc.waiter.processPodUpdate(agenttypes.PodUpdate{PodNamespace: testPodNamespace, PodName: testPodName, ContainerID: testContainerID, IsAdd: false})
		err := <-waitAsync(t, tc, testPodUID, testWaitTimeout)
		require.ErrorContains(t, err, "waiting for antrea-controller to report the NetworkPolicies of the Pod: failed to get the NetworkPolicies of the Pod from antrea-controller: antrea-controller is unavailable")
	})
}

// TestWaitForPodPolicyRealizationRuleReinstalled tests that a rule realized for the Pod, then removed,
// does not count as realized when it is installed again: the Pod must wait for it to be realized
// again.
func TestWaitForPodPolicyRealizationRuleReinstalled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newPodPolicyWaiterTest(t, false)
		tc.runRuleSyncTracker(t)
		reconciler := &errorReconciler{mockReconciler: tc.reconciler}
		tc.controller.podReconciler = reconciler
		policy := newTestPolicy(1)
		tc.controller.ruleCache.AddNetworkPolicy(policy)
		tc.controller.ruleCache.AddAddressGroup(newTestAddressGroup())
		tc.controller.ruleCache.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
		tc.addPodInterface(testContainerID, 10)
		iface := tc.waiter.register(testPodNamespace, testPodName, testPodUID, testContainerID, true)
		ruleIDs := policyRuleIDs(tc.controller.ruleCache, policy)
		for ruleID := range ruleIDs {
			require.NoError(t, tc.controller.syncRule(ruleID))
		}
		require.NoError(t, tc.waiter.check(iface, true))

		// The rule is removed, as its AppliedToGroup is removed.
		tc.controller.ruleCache.DeleteAppliedToGroup(newTestAppliedToGroup(testPodName))
		for ruleID := range ruleIDs {
			require.NoError(t, tc.controller.syncRule(ruleID))
		}
		// The rule is installed again, but fails to be realized.
		reconciler.setFail(true)
		tc.controller.ruleCache.AddAppliedToGroup(newTestAppliedToGroup(testPodName))
		for ruleID := range ruleIDs {
			require.Error(t, tc.controller.syncRule(ruleID))
		}
		assert.ErrorContains(t, tc.waiter.check(iface, true), "waiting for rule")
	})
}
