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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"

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

// waitForPodPolicyRealization polls until the Pod is reported as processed and the expected number
// of AppliedToGroups is reported.
func waitForPodPolicyRealization(t *testing.T, c *networkPolicyController, ns, name string, wantGroups int) ([]string, []controlplane.PolicyRealizationRef) {
	t.Helper()
	var groups []string
	var policies []controlplane.PolicyRealizationRef
	err := wait.PollUntilContextTimeout(context.Background(), 50*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		var processed bool
		groups, policies, processed = getPodPolicyRealization(c, ns, name)
		return processed && len(groups) == wantGroups, nil
	})
	require.NoError(t, err, "expected %d AppliedToGroups for Pod %s/%s, last result: groups=%v policies=%v", wantGroups, ns, name, groups, policies)
	return groups, policies
}

func TestGetPodPolicyRealizationUnknownPod(t *testing.T) {
	_, c := newController(nil, nil)
	stopCh := make(chan struct{})
	defer close(stopCh)
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	go c.groupingInterface.Run(stopCh)
	go c.groupingController.Run(stopCh)

	// A Pod that has not reached the grouping interface must be reported as not processed, so
	// that the agent retries rather than concluding that no policy applies to it.
	_, _, processed := getPodPolicyRealization(c, "nsA", "nonExistentPod")
	assert.False(t, processed)
}

// TestGetPodPolicyRealizationUnscheduledPod verifies that a Pod whose scheduling decision has not
// reached this antrea-controller yet is reported as not processed. Its Node, and therefore the
// AppliedToGroups it will belong to, are unknown, so an empty result would be wrong: it would be
// indistinguishable from "no policy applies to this Pod".
func TestGetPodPolicyRealizationUnscheduledPod(t *testing.T) {
	unscheduledPod := newLabeledPod("podA", "nsA", "", map[string]string{"app": "web"}, false)

	_, c := newController([]runtime.Object{unscheduledPod}, nil)
	stopCh := make(chan struct{})
	defer close(stopCh)
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	go c.groupingInterface.Run(stopCh)
	go c.groupingController.Run(stopCh)

	assert.Eventually(t, func() bool {
		_, _, processed := getPodPolicyRealization(c, "nsA", "podA")
		return !processed
	}, 2*time.Second, 50*time.Millisecond, "an unscheduled Pod must never be reported as processed")
}

func TestGetPodPolicyRealizationWithK8sNetworkPolicy(t *testing.T) {
	selectedPod := newLabeledPod("podA", "nsA", "nodeA", map[string]string{"app": "web"}, false)
	otherPod := newLabeledPod("podB", "nsA", "nodeA", map[string]string{"app": "db"}, false)
	hostNetworkPod := newLabeledPod("podC", "nsA", "nodeA", map[string]string{"app": "web"}, true)

	_, c := newController([]runtime.Object{selectedPod, otherPod, hostNetworkPod}, nil)
	stopCh := make(chan struct{})
	defer close(stopCh)
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	go c.groupingInterface.Run(stopCh)
	go c.groupingController.Run(stopCh)
	go c.Run(stopCh)

	_, err := c.kubeClient.NetworkingV1().NetworkPolicies("nsA").Create(context.TODO(), &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "npA", Namespace: "nsA", UID: "uidA"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	groups, policies := waitForPodPolicyRealization(t, c, "nsA", "podA", 1)
	require.Len(t, policies, 1)
	require.Len(t, groups, 1)
	// The reported generation is what the agent must have received before the Pod's network is
	// enabled, so it has to come from the internal policy rather than being left at zero.
	objs, err := c.internalNetworkPolicyStore.GetByIndex(store.AppliedToGroupIndex, groups[0])
	require.NoError(t, err)
	require.Len(t, objs, 1)
	internalPolicy := objs[0].(*antreatypes.NetworkPolicy)
	assert.Equal(t, internalPolicy.UID, policies[0].UID)
	assert.Equal(t, internalPolicy.Generation, policies[0].Generation)
	// The result identifies the Pod it was computed for, so that the agent can ignore a result
	// computed for a previous Pod with the same name.
	realization, processed := c.GetPodPolicyRealization("nsA", "podA")
	require.True(t, processed)
	assert.Equal(t, metav1.ObjectMeta{Namespace: "nsA", Name: "podA", UID: selectedPod.UID}, realization.ObjectMeta)

	// A Pod that no policy selects is processed with an empty result. That result is
	// authoritative: it is what lets the agent enable the Pod's network immediately.
	groups, policies, processed = getPodPolicyRealization(c, "nsA", "podB")
	assert.True(t, processed)
	assert.Empty(t, groups)
	assert.Empty(t, policies)

	// A hostNetwork Pod can never be an AppliedToGroup member, so it must be reported as
	// processed with nothing to wait for, not as unprocessed.
	_, _, processed = getPodPolicyRealization(c, "nsA", "podC")
	assert.True(t, processed)
}

func TestGetPodPolicyRealizationWithClusterGroupAppliedTo(t *testing.T) {
	selectedPod := newLabeledPod("podA", "nsA", "nodeA", map[string]string{"app": "web"}, false)

	// childGroup selects the Pod; parentGroup is what the policy applies to. The grouping
	// interface only associates the Pod with childGroup, so the parent has to be reached through
	// the child, otherwise the agent would never be told to wait for the policy.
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

	_, c := newController([]runtime.Object{selectedPod}, []runtime.Object{childGroup, parentGroup})
	stopCh := make(chan struct{})
	defer close(stopCh)
	c.informerFactory.Start(stopCh)
	c.crdInformerFactory.Start(stopCh)
	c.informerFactory.WaitForCacheSync(stopCh)
	c.crdInformerFactory.WaitForCacheSync(stopCh)
	go c.groupingInterface.Run(stopCh)
	go c.groupingController.Run(stopCh)
	go c.Run(stopCh)

	_, err := c.crdClient.CrdV1beta1().ClusterNetworkPolicies().Create(context.TODO(), &crdv1beta1.ClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "acnpA", UID: "acnpUIDA"},
		Spec: crdv1beta1.ClusterNetworkPolicySpec{
			AppliedTo: []crdv1beta1.AppliedTo{{Group: "parentGroup"}},
			Ingress: []crdv1beta1.Rule{
				{Action: &dropAction},
			},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	groups, policies := waitForPodPolicyRealization(t, c, "nsA", "podA", 1)
	assert.Equal(t, []string{"parentGroup"}, groups)
	require.Len(t, policies, 1)
}

// TestDropUnrealizableAppliedToGroups verifies that an AppliedToGroup whose members
// antrea-controller cannot compute, which is what a misconfigured Group or ClusterGroup produces, is
// not reported to the agent. Such an AppliedToGroup is never dispatched to any Node, so reporting it
// would keep the Pod from starting for a policy that is not enforced anywhere.
func TestDropUnrealizableAppliedToGroups(t *testing.T) {
	_, c := newController(nil, nil)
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
}
