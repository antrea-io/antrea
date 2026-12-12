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
	"sync"
	"sync/atomic"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/apis/controlplane"
	"antrea.io/antrea/v2/pkg/controller/networkpolicy/store"
	antreatypes "antrea.io/antrea/v2/pkg/controller/types"
	"antrea.io/antrea/v2/pkg/util/k8s"
)

// AppliedToGroupExcludedPodFilter returns true for Pods that can never be members of an
// AppliedToGroup. It must stay in sync with the conditions under which syncAppliedToGroup skips a
// Pod. Note that, unlike AddressGroupExcludedPodFilter, it does not require the Pod to have an IP:
// AppliedToGroup members are computed without IPs (see podToGroupMember), which is what allows a
// Pod's appliedTo policies to be known before its network is set up.
func AppliedToGroupExcludedPodFilter(pod *v1.Pod) bool {
	return !isPodScheduled(pod) || pod.Spec.HostNetwork || k8s.IsPodTerminated(pod)
}

// isPodScheduled returns whether this antrea-controller has seen the Pod's scheduling decision.
// syncAppliedToGroup skips a Pod that is not scheduled, but unlike the other conditions it checks,
// this one is transient: it only means the Pod update that assigned it to a Node has not reached
// this antrea-controller yet.
func isPodScheduled(pod *v1.Pod) bool {
	return pod.Spec.NodeName != ""
}

// GetPodPolicyRealization returns the AppliedToGroups that select the given Pod and the internal
// NetworkPolicies applied to it through those groups, which antrea-agent must have received and
// realized before enabling a new Pod's network. Its UID is the Pod's UID. The returned boolean is
// false if the Pod has not been processed yet, in which case the caller must retry: an empty result
// would mean that no policy applies to the Pod.
func (n *NetworkPolicyController) GetPodPolicyRealization(namespace, name string) (*controlplane.PodPolicyRealization, bool) {
	if !n.groupingInterface.HasSynced() {
		return nil, false
	}
	// After a restart, the AppliedToGroups and the internal Groups are only registered with the
	// grouping interface once the internal NetworkPolicies and Groups have been processed again.
	// Until then, a result would be empty or partial, and the agent would take it as complete.
	if !n.initialPolicySync.hasSynced() {
		return nil, false
	}
	// podScheduled is set by the exclusion filter, which the grouping interface calls with the
	// Pod it holds. It tells the transient exclusion condition apart from the permanent ones: a
	// Pod this antrea-controller has not seen scheduled yet has no known Node, so the
	// AppliedToGroups it will belong to cannot be determined and the caller must retry.
	// Reporting an empty result instead would be indistinguishable from "no policy applies to
	// this Pod", and would let the agent enable the Pod's network before its policies are known.
	podScheduled := false
	var podUID types.UID
	var staticPodUID types.UID
	excludePod := func(pod *v1.Pod) bool {
		podUID = pod.UID
		podScheduled = isPodScheduled(pod)
		// kubelet and the container runtime know a static Pod by its own UID, not by the UID
		// of its mirror Pod, which the API server assigns. The agent may only have the former.
		staticPodUID = types.UID(pod.Annotations[v1.MirrorPodAnnotationKey])
		return AppliedToGroupExcludedPodFilter(pod)
	}
	groups, exists := n.groupingInterface.GetGroupsForPod(namespace, name, excludePod)
	if !exists || !podScheduled {
		return nil, false
	}
	// An empty result here is authoritative: the Pod is known to the grouping interface, and either
	// no group selects it or it can never be an AppliedToGroup member (e.g. hostNetwork).
	appliedToGroups := sets.New[string](groups[appliedToGroupType]...)
	// An AppliedToGroup derived from a Group or ClusterGroup is not registered with the grouping
	// interface under its own name; the internal Group is. Expand every internal Group the Pod
	// belongs to, together with its parent Groups, into the AppliedToGroups that source it.
	for _, groupName := range groups[internalGroupType] {
		for _, group := range n.getAssociatedGroupsByName(groupName) {
			if group.ChildGroupsNestingExceeded {
				// The Group resolves to no member at all, so neither does the
				// AppliedToGroup it sources. See dropUnrealizableAppliedToGroups.
				klog.V(2).InfoS("Ignoring Group with too many levels of nesting for Pod policy realization",
					"Group", group.SourceReference.ToGroupName(), "Pod", klog.KRef(namespace, name))
				continue
			}
			n.collectAppliedToGroupsForSourceGroup(group, appliedToGroups)
		}
	}
	n.dropUnrealizableAppliedToGroups(appliedToGroups, namespace, name)
	policies := make([]controlplane.PolicyRealizationRef, 0)
	seen := sets.New[string]()
	for _, atgName := range sets.List(appliedToGroups) {
		objs, err := n.internalNetworkPolicyStore.GetByIndex(store.AppliedToGroupIndex, atgName)
		if err != nil {
			klog.ErrorS(err, "Failed to get internal NetworkPolicies by AppliedToGroup", "AppliedToGroup", atgName)
			return nil, false
		}
		for _, obj := range objs {
			policy := obj.(*antreatypes.NetworkPolicy)
			if seen.Has(policy.Name) {
				continue
			}
			seen.Insert(policy.Name)
			if policy.SyncError != nil {
				// Such a policy is not sent to any Node (its span is empty), so it is not
				// in effect for any Pod, and the agent would wait for it forever. See
				// dropUnrealizableAppliedToGroups.
				klog.V(2).InfoS("Ignoring internal NetworkPolicy that could not be synced for Pod policy realization",
					"policy", policy.SourceRef.ToString(), "Pod", klog.KRef(namespace, name), "err", policy.SyncError)
				continue
			}
			policies = append(policies, controlplane.PolicyRealizationRef{
				UID:             policy.UID,
				Generation:      policy.Generation,
				AppliedToGroups: ruleAppliedToGroups(policy, appliedToGroups),
			})
		}
	}
	return &controlplane.PodPolicyRealization{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			UID:       podUID,
		},
		AppliedToGroups: sets.List(appliedToGroups),
		NetworkPolicies: policies,
		StaticPodUID:    staticPodUID,
	}, true
}

// ruleAppliedToGroups returns the AppliedToGroups among the given ones that a rule of the given
// internal NetworkPolicy applies to. A rule without AppliedToGroups applies to the AppliedToGroups of
// the policy, as on the agent.
func ruleAppliedToGroups(policy *antreatypes.NetworkPolicy, appliedToGroups sets.Set[string]) []string {
	used := sets.New[string]()
	for i := range policy.Rules {
		ruleGroups := policy.Rules[i].AppliedToGroups
		if len(ruleGroups) == 0 {
			ruleGroups = policy.AppliedToGroups
		}
		for _, group := range ruleGroups {
			if appliedToGroups.Has(group) {
				used.Insert(group)
			}
		}
	}
	return sets.List(used)
}

// dropUnrealizableAppliedToGroups removes the AppliedToGroups that antrea-controller cannot compute
// the members of, e.g. because their source Group or ClusterGroup is misconfigured, and those that no
// longer exist. Such a group, and the policies using it, are not sent to any Node, so they are not
// enforced for any Pod, and waiting for them would keep the Pod from starting for no benefit. This
// deliberately fails open, but only for policies that are not enforced anywhere.
func (n *NetworkPolicyController) dropUnrealizableAppliedToGroups(appliedToGroups sets.Set[string], namespace, name string) {
	for _, atgName := range sets.List(appliedToGroups) {
		obj, found, _ := n.appliedToGroupStore.Get(atgName)
		if !found {
			klog.V(2).InfoS("Ignoring unknown AppliedToGroup for Pod policy realization",
				"AppliedToGroup", atgName, "Pod", klog.KRef(namespace, name))
			appliedToGroups.Delete(atgName)
			continue
		}
		if err := obj.(*antreatypes.AppliedToGroup).SyncError; err != nil {
			klog.V(2).InfoS("Ignoring AppliedToGroup that could not be computed for Pod policy realization",
				"AppliedToGroup", atgName, "Pod", klog.KRef(namespace, name), "err", err)
			appliedToGroups.Delete(atgName)
		}
	}
}

// initialSyncTracker tracks whether the internal NetworkPolicies and Groups that exist when
// antrea-controller starts have been processed. Processing them once is not enough: the result of
// processing a key can depend on the order in which the keys are processed, and the key is then
// enqueued again. For example, a policy applied to a Group whose internal Group does not exist yet
// gets no AppliedToGroup for it, until the sync of the Group enqueues the policy again. The initial
// sync is done once the event handlers of the policy and group informers have been notified of the
// initial list of their informers, and none of the keys enqueued until then is waiting to be
// processed or being processed. Keys enqueued for other reasons in the meantime, e.g. by a
// NetworkPolicy update, are waited for as well: they can only delay the initial sync until the
// queues are idle.
type initialSyncTracker struct {
	// handlers are the registrations of the event handlers that enqueue the initial internal
	// NetworkPolicies and Groups.
	handlers []cache.ResourceEventHandlerRegistration
	synced   atomic.Bool

	mutex sync.Mutex
	// listed is set once all the initial keys have been enqueued.
	listed bool
	// pendingPolicies and pendingGroups hold the keys that have been enqueued, and have not been
	// taken from their queue since.
	pendingPolicies sets.Set[controlplane.NetworkPolicyReference]
	pendingGroups   sets.Set[string]
	// processing is the number of keys taken from their queue and not processed yet.
	processing int
}

func newInitialSyncTracker() *initialSyncTracker {
	return &initialSyncTracker{
		pendingPolicies: sets.New[controlplane.NetworkPolicyReference](),
		pendingGroups:   sets.New[string](),
	}
}

// addHandler adds the registration of an event handler that enqueues internal NetworkPolicies or
// Groups. It must be called before run. An informer whose CRD may not be installed must not be
// added, as its handler would never be notified of an initial list.
func (t *initialSyncTracker) addHandler(registration cache.ResourceEventHandlerRegistration, err error) {
	if err != nil {
		// This only happens if the informer has been stopped already.
		klog.ErrorS(err, "Failed to add event handler")
		return
	}
	t.handlers = append(t.handlers, registration)
}

// run waits for the event handlers to have been notified of the initial list of their informers,
// i.e. for all the initial keys to have been enqueued.
func (t *initialSyncTracker) run(stopCh <-chan struct{}) {
	handlersSynced := make([]cache.InformerSynced, 0, len(t.handlers))
	for _, handler := range t.handlers {
		handlersSynced = append(handlersSynced, handler.HasSynced)
	}
	if !cache.WaitForCacheSync(stopCh, handlersSynced...) {
		return
	}
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.listed = true
	t.updateSyncedLocked()
}

func (t *initialSyncTracker) updateSyncedLocked() {
	if t.listed && t.pendingPolicies.Len() == 0 && t.pendingGroups.Len() == 0 && t.processing == 0 && !t.synced.Load() {
		klog.InfoS("Processed the initial internal NetworkPolicies and Groups")
		t.synced.Store(true)
	}
}

func (t *initialSyncTracker) hasSynced() bool {
	return t.synced.Load()
}

// policyEnqueued records an internal NetworkPolicy key. It must be called before the key is added
// to the queue, so that it cannot be processed first.
func (t *initialSyncTracker) policyEnqueued(key controlplane.NetworkPolicyReference) {
	if t.synced.Load() {
		return
	}
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.pendingPolicies.Insert(key)
}

// policyDequeued records that an internal NetworkPolicy key has been taken from the queue. It must
// be called before the key is processed, and processed must be called once it has been. If the key
// is enqueued again before it has been processed, it is pending again: the queue hands it out again
// once it has been processed, and the processing in progress may have missed what enqueued it.
func (t *initialSyncTracker) policyDequeued(key controlplane.NetworkPolicyReference) {
	if t.synced.Load() {
		return
	}
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.pendingPolicies.Delete(key)
	t.processing++
}

// groupEnqueued is the equivalent of policyEnqueued for an internal Group key.
func (t *initialSyncTracker) groupEnqueued(key string) {
	if t.synced.Load() {
		return
	}
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.pendingGroups.Insert(key)
}

// groupDequeued is the equivalent of policyDequeued for an internal Group key.
func (t *initialSyncTracker) groupDequeued(key string) {
	if t.synced.Load() {
		return
	}
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.pendingGroups.Delete(key)
	t.processing++
}

// processed records that a key taken from its queue has been processed. A key whose processing
// fails and which is added back to the queue with a delay is considered processed.
func (t *initialSyncTracker) processed() {
	// Once the initial sync is done, which is final, nothing is recorded anymore.
	if t.synced.Load() {
		return
	}
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.processing--
	t.updateSyncedLocked()
}

func (n *NetworkPolicyController) collectAppliedToGroupsForSourceGroup(group antreatypes.Group, appliedToGroups sets.Set[string]) {
	sourceGroup := group.SourceReference.ToGroupName()
	objs, err := n.appliedToGroupStore.GetByIndex(store.SourceGroupIndex, sourceGroup)
	if err != nil {
		klog.ErrorS(err, "Failed to get AppliedToGroups by source Group", "Group", sourceGroup)
		return
	}
	for _, obj := range objs {
		appliedToGroups.Insert(obj.(*antreatypes.AppliedToGroup).Name)
	}
}
