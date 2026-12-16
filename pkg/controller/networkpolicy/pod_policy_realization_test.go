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
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/tools/cache"

	"antrea.io/antrea/v2/pkg/apis/controlplane"
	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	"antrea.io/antrea/v2/pkg/controller/networkpolicy/store"
	antreatypes "antrea.io/antrea/v2/pkg/controller/types"
)

func newLabeledPod(name, ns, nodeName string, labels map[string]string, hostNetwork bool) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels, UID: types.UID("uid-" + ns + "-" + name)},
		Spec: corev1.PodSpec{
			NodeName:    nodeName,
			HostNetwork: hostNetwork,
			Containers:  []corev1.Container{{Name: "c", Ports: []corev1.ContainerPort{{ContainerPort: 80, Protocol: "TCP"}}}},
		},
		// A Pod being set up by the CNI server has no IP in its status yet. The appliedTo
		// computation must not depend on it, otherwise the agent could never be told what to
		// wait for before setting up the Pod's network.
		Status: corev1.PodStatus{},
	}
}

// getPodPolicyRealization calls GetPodPolicyRealization and unpacks its result.
func getPodPolicyRealization(c *networkPolicyController, ns, name string) ([]string, []controlplane.PolicyRealizationRef, bool) {
	realization, processed := c.GetPodPolicyRealization(ns, name)
	if !processed {
		return nil, nil, false
	}
	return realization.AppliedToGroups, realization.NetworkPolicies, true
}

// newSynctestController returns a networkPolicyController whose stores are stopped when the test ends.
// It must be called in a synctest bubble.
func newSynctestController(t *testing.T, k8sObjects, crdObjects []runtime.Object) *networkPolicyController {
	_, c := newController(k8sObjects, crdObjects)
	t.Cleanup(func() {
		c.addressGroupStore.Stop()
		c.appliedToGroupStore.Stop()
		c.internalGroupStore.Stop()
		c.internalNetworkPolicyStore.Stop()
	})
	return c
}

// startInformers starts the informers and the grouping controllers of c until the test ends. It must
// be called in a synctest bubble. If run is true, it also runs c.
func startInformers(t *testing.T, c *networkPolicyController, run bool) chan struct{} {
	stopCh := make(chan struct{})
	t.Cleanup(func() { close(stopCh) })
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	go c.groupingInterface.Run(stopCh)
	go c.groupingController.Run(stopCh)
	if run {
		go c.Run(stopCh)
	} else {
		// Run shuts down the queues when it stops.
		t.Cleanup(c.shutDownQueues)
	}
	return stopCh
}

func (c *networkPolicyController) shutDownQueues() {
	c.appliedToGroupQueue.ShutDown()
	c.addressGroupQueue.ShutDown()
	c.internalNetworkPolicyQueue.ShutDown()
	c.internalGroupQueue.ShutDown()
}

// waitForProcessing lets the controllers process all the pending events. The informer caches and the
// grouping controller are polled every 100ms until they have synced.
func waitForProcessing() {
	time.Sleep(time.Second)
	synctest.Wait()
}

func TestGetPodPolicyRealizationUnknownPod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		knownPod := newLabeledPod("podB", "nsA", "nodeA", nil, false)
		c := newSynctestController(t, []runtime.Object{knownPod}, nil)
		startInformers(t, c, true)
		waitForProcessing()

		// The Pods that the grouping interface knows are processed.
		_, _, processed := getPodPolicyRealization(c, "nsA", "podB")
		require.True(t, processed)
		// A Pod that has not reached the grouping interface must be reported as not processed,
		// so that the agent retries rather than concluding that no policy applies to it.
		_, _, processed = getPodPolicyRealization(c, "nsA", "nonExistentPod")
		assert.False(t, processed)
	})
}

// TestGetPodPolicyRealizationUnscheduledPod verifies that a Pod whose scheduling decision has not
// reached this antrea-controller yet is reported as not processed. Its Node, and therefore the
// AppliedToGroups it will belong to, are unknown, so an empty result would be wrong: it would be
// indistinguishable from "no policy applies to this Pod".
func TestGetPodPolicyRealizationUnscheduledPod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pod := newLabeledPod("podA", "nsA", "", map[string]string{"app": "web"}, false)
		c := newSynctestController(t, []runtime.Object{pod}, nil)
		startInformers(t, c, true)
		waitForProcessing()

		_, _, processed := getPodPolicyRealization(c, "nsA", "podA")
		assert.False(t, processed, "an unscheduled Pod must not be reported as processed")

		// The same Pod is reported once it has a Node.
		pod = pod.DeepCopy()
		pod.Spec.NodeName = "nodeA"
		_, err := c.kubeClient.CoreV1().Pods("nsA").Update(t.Context(), pod, metav1.UpdateOptions{})
		require.NoError(t, err)
		waitForProcessing()
		_, _, processed = getPodPolicyRealization(c, "nsA", "podA")
		assert.True(t, processed)
	})
}

// TestGetPodPolicyRealizationInitialSync verifies that nothing is reported until the internal
// NetworkPolicies that exist when antrea-controller starts have been processed. Before that, their
// AppliedToGroups are not known, and an empty result would let the agent enable the network of a Pod
// before its NetworkPolicies are enforced.
func TestGetPodPolicyRealizationInitialSync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pod := newLabeledPod("podA", "nsA", "nodeA", map[string]string{"app": "web"}, false)
		np := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "npA", Namespace: "nsA", UID: "uidA"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
			},
		}
		c := newSynctestController(t, []runtime.Object{pod, np}, nil)
		stopCh := startInformers(t, c, false)
		waitForProcessing()
		// The grouping interface has synced, but the NetworkPolicy has not been processed.
		require.True(t, c.groupingInterface.HasSynced())
		_, _, processed := getPodPolicyRealization(c, "nsA", "podA")
		assert.False(t, processed)

		go c.Run(stopCh)
		waitForProcessing()
		groups, policies, processed := getPodPolicyRealization(c, "nsA", "podA")
		require.True(t, processed)
		assert.Len(t, groups, 1)
		assert.Len(t, policies, 1)
	})
}

func TestGetPodPolicyRealizationWithK8sNetworkPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		selectedPod := newLabeledPod("podA", "nsA", "nodeA", map[string]string{"app": "web"}, false)
		otherPod := newLabeledPod("podB", "nsA", "nodeA", map[string]string{"app": "db"}, false)
		otherPod.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "uidStaticPodB"}
		hostNetworkPod := newLabeledPod("podC", "nsA", "nodeA", map[string]string{"app": "web"}, true)

		c := newSynctestController(t, []runtime.Object{selectedPod, otherPod, hostNetworkPod}, nil)
		startInformers(t, c, true)

		_, err := c.kubeClient.NetworkingV1().NetworkPolicies("nsA").Create(t.Context(), &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "npA", Namespace: "nsA", UID: "uidA"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
			},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		waitForProcessing()

		groups, policies, processed := getPodPolicyRealization(c, "nsA", "podA")
		require.True(t, processed)
		require.Len(t, policies, 1)
		require.Len(t, groups, 1)
		// The reported generation is what the agent must have received before the Pod's network
		// is enabled, so it has to come from the internal policy rather than being left at zero.
		objs, err := c.internalNetworkPolicyStore.GetByIndex(store.AppliedToGroupIndex, groups[0])
		require.NoError(t, err)
		require.Len(t, objs, 1)
		internalPolicy := objs[0].(*antreatypes.NetworkPolicy)
		assert.Equal(t, controlplane.PolicyRealizationRef{
			UID:        internalPolicy.UID,
			Generation: internalPolicy.Generation,
			// The rule applies to the AppliedToGroup of the policy.
			AppliedToGroups: groups,
		}, policies[0])
		// The result identifies the Pod it was computed for, so that the agent can ignore a
		// result computed for a previous Pod with the same name.
		realization, processed := c.GetPodPolicyRealization("nsA", "podA")
		require.True(t, processed)
		assert.Equal(t, metav1.ObjectMeta{Namespace: "nsA", Name: "podA", UID: selectedPod.UID}, realization.ObjectMeta)
		assert.Empty(t, realization.StaticPodUID)

		// A Pod that no policy selects is processed with an empty result. That result is
		// authoritative: it is what lets the agent enable the Pod's network immediately.
		groups, policies, processed = getPodPolicyRealization(c, "nsA", "podB")
		assert.True(t, processed)
		assert.Empty(t, groups)
		assert.Empty(t, policies)
		// The result for a mirror Pod includes the UID of its static Pod, which is what the
		// container runtime reports to the agent.
		realization, processed = c.GetPodPolicyRealization("nsA", "podB")
		require.True(t, processed)
		assert.Equal(t, types.UID("uidStaticPodB"), realization.StaticPodUID)
		assert.Equal(t, metav1.ObjectMeta{Namespace: "nsA", Name: "podB", UID: otherPod.UID}, realization.ObjectMeta)

		// A hostNetwork Pod can never be an AppliedToGroup member, so it must be reported as
		// processed with nothing to wait for, not as unprocessed.
		_, _, processed = getPodPolicyRealization(c, "nsA", "podC")
		assert.True(t, processed)

		// A policy that could not be synced is not sent to any Node: it is not reported, as
		// the agent would wait for it forever.
		updatedPolicy := *internalPolicy
		updatedPolicy.SyncError = fmt.Errorf("failed to sync")
		require.NoError(t, c.internalNetworkPolicyStore.Update(&updatedPolicy))
		groups, policies, processed = getPodPolicyRealization(c, "nsA", "podA")
		require.True(t, processed)
		assert.Len(t, groups, 1)
		assert.Empty(t, policies)
	})
}

func TestGetPodPolicyRealizationWithClusterGroupAppliedTo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		selectedPod := newLabeledPod("podA", "nsA", "nodeA", map[string]string{"app": "web"}, false)

		// childGroup selects the Pod; parentGroup is what the policy applies to. The grouping
		// interface only associates the Pod with childGroup, so the parent has to be reached
		// through the child, otherwise the agent would never be told to wait for the policy.
		childGroup := &crdv1beta1.ClusterGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "childGroup", UID: "childGroupUID"},
			Spec: crdv1beta1.GroupSpec{
				PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			},
		}
		parentGroup := &crdv1beta1.ClusterGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "parentGroup", UID: "parentGroupUID"},
			Spec: crdv1beta1.GroupSpec{
				ChildGroups: []crdv1beta1.ClusterGroupReference{"childGroup"},
			},
		}

		c := newSynctestController(t, []runtime.Object{selectedPod}, []runtime.Object{childGroup, parentGroup})
		startInformers(t, c, true)

		_, err := c.crdClient.CrdV1beta1().ClusterNetworkPolicies().Create(t.Context(), &crdv1beta1.ClusterNetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "acnpA", UID: "acnpUIDA"},
			Spec: crdv1beta1.ClusterNetworkPolicySpec{
				AppliedTo: []crdv1beta1.AppliedTo{{Group: "parentGroup"}},
				Ingress: []crdv1beta1.Rule{
					{Action: &dropAction},
				},
			},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		waitForProcessing()

		groups, policies, processed := getPodPolicyRealization(c, "nsA", "podA")
		require.True(t, processed)
		assert.Equal(t, []string{"parentGroup"}, groups)
		require.Len(t, policies, 1)
		assert.Equal(t, []string{"parentGroup"}, policies[0].AppliedToGroups)
	})
}

// TestGetPodPolicyRealizationInitialSyncPolicyBeforeGroup verifies that, after a restart, a policy
// applied to a ClusterGroup is not processed before the event handler of the ClusterGroup informer
// has created the internal Group. The policy would get no AppliedToGroup for the ClusterGroup until
// the sync of the Group enqueues it again, and the Pods selected by the ClusterGroup would be reported
// without the policy in the meantime.
func TestGetPodPolicyRealizationInitialSyncPolicyBeforeGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pod := newLabeledPod("podA", "nsA", "nodeA", map[string]string{"app": "web"}, false)
		cg := &crdv1beta1.ClusterGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "cgA", UID: "cgUIDA"},
			Spec: crdv1beta1.GroupSpec{
				PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			},
			// The status reported before the restart, which the sync of the Group leaves as is.
			Status: crdv1beta1.GroupStatus{
				Conditions: []crdv1beta1.GroupCondition{groupMembersComputedCondition(corev1.ConditionTrue)},
			},
		}
		acnp := &crdv1beta1.ClusterNetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "acnpA", UID: "acnpUIDA"},
			Spec: crdv1beta1.ClusterNetworkPolicySpec{
				AppliedTo: []crdv1beta1.AppliedTo{{Group: "cgA"}},
				Ingress:   []crdv1beta1.Rule{{Action: &dropAction}},
			},
		}
		c := newSynctestController(t, []runtime.Object{pod}, nil)
		stopCh := startInformers(t, c, false)
		waitForProcessing()
		// The test calls the event handlers itself, so that the policy is enqueued before the
		// internal Group is created. The informer caches have the objects, but their handlers are
		// not notified.
		require.NoError(t, c.acnpInformer.Informer().GetIndexer().Add(acnp))
		require.NoError(t, c.cgInformer.Informer().GetIndexer().Add(cg))
		registration := &fakeHandlerRegistration{synced: make(chan struct{})}
		c.initialPolicySync = newInitialSyncTracker()
		c.initialPolicySync.addHandler(registration, nil)
		go c.Run(stopCh)

		c.addACNP(acnp)
		waitForProcessing()
		assert.Empty(t, c.internalNetworkPolicyStore.List(), "the policy must not be processed before the handlers have synced")
		_, _, processed := getPodPolicyRealization(c, "nsA", "podA")
		assert.False(t, processed)

		c.addClusterGroup(cg)
		// All the initial keys have been enqueued.
		close(registration.synced)
		waitForProcessing()
		groups, policies, processed := getPodPolicyRealization(c, "nsA", "podA")
		require.True(t, processed)
		assert.Equal(t, []string{"cgA"}, groups)
		require.Len(t, policies, 1)
		assert.Equal(t, types.UID("acnpUIDA"), policies[0].UID)
	})
}

// TestGetPodPolicyRealizationInitialSyncServiceReference verifies that, after a restart, a
// ClusterGroup with a serviceReference is not processed before the Service lister has synced. The
// internal Group would select no Pod until the Service event is processed, and the Pods behind the
// Service would be reported without the policies applied to the ClusterGroup in the meantime.
func TestGetPodPolicyRealizationInitialSyncServiceReference(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pod := newLabeledPod("podA", "nsA", "nodeA", map[string]string{"app": "web"}, false)
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "svcA", Namespace: "nsA"},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "web"}},
		}
		// TODO: apply a policy to the ClusterGroup and check the reported policies once
		// https://github.com/antrea-io/antrea/issues/8755 is fixed. The sync of its AppliedToGroup
		// would read the selector of the internal Group, which processServiceReference sets in
		// place, and the race detector would report it.
		cg := &crdv1beta1.ClusterGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "cgA", UID: "cgUIDA"},
			Spec: crdv1beta1.GroupSpec{
				ServiceReference: &crdv1beta1.NamespacedName{Name: "svcA", Namespace: "nsA"},
			},
		}
		c := newSynctestController(t, []runtime.Object{pod}, []runtime.Object{cg})
		// The Service lister has not synced yet. The Service is added to it below, without
		// notifying the event handlers of the Service informer.
		var serviceListerSynced atomic.Bool
		c.serviceListerSynced = serviceListerSynced.Load
		startInformers(t, c, true)
		waitForProcessing()
		_, _, processed := getPodPolicyRealization(c, "nsA", "podA")
		assert.False(t, processed)

		require.NoError(t, c.serviceStore.Add(svc))
		serviceListerSynced.Store(true)
		waitForProcessing()
		_, _, processed = getPodPolicyRealization(c, "nsA", "podA")
		require.True(t, processed)
		// The internal Group selects the Pod, so GetPodPolicyRealization would report the policies
		// applied to the ClusterGroup.
		groups, _ := c.groupingInterface.GetGroupsForPod("nsA", "podA", AppliedToGroupExcludedPodFilter)
		assert.Equal(t, []string{"cgA"}, groups[internalGroupType])
	})
}

// TestInitialSyncTierPriority verifies that, after a restart, an Antrea-native policy is not
// processed before the Tier lister has synced. Its priority is read from its Tier, and no Tier event
// syncs the policy again, so a policy processed before its Tier is in the lister would keep the
// default Tier priority.
func TestInitialSyncTierPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tier := &crdv1beta1.Tier{
			ObjectMeta: metav1.ObjectMeta{Name: "tierA", UID: "tierUIDA"},
			Spec:       crdv1beta1.TierSpec{Priority: 10},
		}
		acnp := &crdv1beta1.ClusterNetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "acnpA", UID: "acnpUIDA"},
			Spec: crdv1beta1.ClusterNetworkPolicySpec{
				Tier: "tierA",
				AppliedTo: []crdv1beta1.AppliedTo{
					{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
				},
				Ingress: []crdv1beta1.Rule{{Action: &dropAction}},
			},
		}
		c := newSynctestController(t, nil, []runtime.Object{acnp})
		// The Tier lister has not synced yet. The Tier is added to it below, without notifying the
		// event handlers of the Tier informer.
		var tierListerSynced atomic.Bool
		c.tierListerSynced = tierListerSynced.Load
		startInformers(t, c, true)
		waitForProcessing()
		assert.Empty(t, c.internalNetworkPolicyStore.List(), "the policy must not be processed before the Tier lister has synced")

		require.NoError(t, c.tierStore.Add(tier))
		tierListerSynced.Store(true)
		waitForProcessing()
		policies := c.internalNetworkPolicyStore.List()
		require.Len(t, policies, 1)
		tierPriority := policies[0].(*antreatypes.NetworkPolicy).TierPriority
		require.NotNil(t, tierPriority)
		assert.Equal(t, int32(10), *tierPriority)
	})
}

// TestDropUnrealizableAppliedToGroups verifies that an AppliedToGroup whose members
// antrea-controller cannot compute, which is what a misconfigured Group or ClusterGroup produces, is
// not reported to the agent. Such an AppliedToGroup is never dispatched to any Node, so reporting it
// would keep the Pod from starting for a policy that is not enforced anywhere.
func TestDropUnrealizableAppliedToGroups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSynctestController(t, nil, nil)
		t.Cleanup(c.shutDownQueues)
		c.appliedToGroupStore.Create(&antreatypes.AppliedToGroup{
			UID:  "goodUID",
			Name: "goodATG",
		})
		c.appliedToGroupStore.Create(&antreatypes.AppliedToGroup{
			UID:       "badUID",
			Name:      "badATG",
			SyncError: fmt.Errorf("Group nsA/groupA with Pods in other Namespaces can not be used as AppliedTo"),
		})

		appliedToGroups := sets.New[string]("goodATG", "badATG", "deletedATG")
		c.dropUnrealizableAppliedToGroups(appliedToGroups, "nsA", "podA")
		assert.Equal(t, sets.New[string]("goodATG"), appliedToGroups)
	})
}

func TestRuleAppliedToGroups(t *testing.T) {
	podGroups := sets.New[string]("atg1", "atg3")
	tests := []struct {
		name     string
		policy   *antreatypes.NetworkPolicy
		expected []string
	}{
		{
			name: "rules without AppliedToGroups",
			policy: &antreatypes.NetworkPolicy{
				AppliedToGroups: []string{"atg1", "atg2", "atg3"},
				Rules:           []controlplane.NetworkPolicyRule{{}},
			},
			expected: []string{"atg1", "atg3"},
		},
		{
			// The per-Namespace AppliedToGroup atg3 has no rule: the agent must not wait for
			// one.
			name: "rules with AppliedToGroups",
			policy: &antreatypes.NetworkPolicy{
				AppliedToGroups: []string{"atg1", "atg2", "atg3"},
				Rules: []controlplane.NetworkPolicyRule{
					{AppliedToGroups: []string{"atg1"}},
					{AppliedToGroups: []string{"atg2"}},
				},
			},
			expected: []string{"atg1"},
		},
		{
			name: "rules with and without AppliedToGroups",
			policy: &antreatypes.NetworkPolicy{
				AppliedToGroups: []string{"atg1", "atg3"},
				Rules: []controlplane.NetworkPolicyRule{
					{AppliedToGroups: []string{"atg2"}},
					{},
				},
			},
			expected: []string{"atg1", "atg3"},
		},
		{
			// The policy-level AppliedToGroups of a policy applied per rule are not sent to the
			// agent, so a rule without AppliedToGroups does not inherit them: the agent would
			// never receive a rule for atg3, and would wait for one forever.
			name: "applied per rule, rules with and without AppliedToGroups",
			policy: &antreatypes.NetworkPolicy{
				AppliedToPerRule: true,
				AppliedToGroups:  []string{"atg1", "atg3"},
				Rules: []controlplane.NetworkPolicyRule{
					{AppliedToGroups: []string{"atg1"}},
					{},
				},
			},
			expected: []string{"atg1"},
		},
		{
			name: "no rule",
			policy: &antreatypes.NetworkPolicy{
				AppliedToGroups: []string{"atg1"},
			},
			expected: []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, ruleAppliedToGroups(tt.policy, podGroups))
		})
	}
}

// fakeHandlerRegistration is a cache.ResourceEventHandlerRegistration whose HasSynced result is set
// by the test.
type fakeHandlerRegistration struct {
	synced chan struct{}
}

func (r *fakeHandlerRegistration) HasSynced() bool {
	select {
	case <-r.synced:
		return true
	default:
		return false
	}
}

func (r *fakeHandlerRegistration) HasSyncedChecker() cache.DoneChecker {
	return r
}

func (r *fakeHandlerRegistration) Name() string {
	return "fakeHandlerRegistration"
}

func (r *fakeHandlerRegistration) Done() <-chan struct{} {
	return r.synced
}

func TestInitialSyncTracker(t *testing.T) {
	policy := controlplane.NetworkPolicyReference{Type: controlplane.K8sNetworkPolicy, Namespace: "nsA", Name: "npA"}

	t.Run("initial keys", func(t *testing.T) {
		tracker := newInitialSyncTracker()
		registration := &fakeHandlerRegistration{synced: make(chan struct{})}
		tracker.addHandler(registration, nil)
		tracker.policyEnqueued(policy)
		tracker.groupEnqueued("groupA")
		assert.False(t, tracker.handlersSynced())

		// The handlers have been notified of the initial list of their informers.
		close(registration.synced)
		require.True(t, tracker.handlersSynced())
		tracker.setListed()
		assert.False(t, tracker.hasSynced())

		// Keys enqueued from now on are not waited for, whether they were enqueued before (e.g.
		// a policy that the sync of a Group enqueues again) or not (e.g. a Group whose members
		// change). Waiting for them could delay the initial sync indefinitely.
		tracker.policyEnqueued(policy)
		tracker.groupEnqueued("groupB")
		tracker.groupProcessed("groupA")
		assert.False(t, tracker.hasSynced())
		tracker.policyProcessed(policy)
		assert.True(t, tracker.hasSynced())
	})

	t.Run("no initial key", func(t *testing.T) {
		tracker := newInitialSyncTracker()
		tracker.setListed()
		assert.True(t, tracker.hasSynced())
	})
}
