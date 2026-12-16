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
	"k8s.io/client-go/tools/cache/synctrack"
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
// the policy, as on the agent, unless the policy is applied per rule: the AppliedToGroups of such a
// policy are only used for indexing and span calculation, so they are not sent to the agent, and a
// rule without AppliedToGroups applies to none (see store.ToNetworkPolicyMsg).
func ruleAppliedToGroups(policy *antreatypes.NetworkPolicy, appliedToGroups sets.Set[string]) []string {
	used := sets.New[string]()
	for i := range policy.Rules {
		ruleGroups := policy.Rules[i].AppliedToGroups
		if len(ruleGroups) == 0 && !policy.AppliedToPerRule {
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
// antrea-controller starts have all been processed once. Run only starts the workers once the event
// handlers of the policy and group informers have been notified of the initial list of their
// informers: by then, these handlers have created every internal Group and enqueued every initial
// key. The keys enqueued until then are recorded, and the initial sync is done once each of them has
// been processed. Processing them once is enough because no key is processed before the internal
// Groups exist and the listers used to process them have synced: whatever the order in which the
// keys are processed, a policy applied to a Group finds the internal Group and gets an AppliedToGroup
// for it. Keys enqueued afterwards, e.g. by the sync of a Group or for a Pod that a Group selects, are
// not waited for, so the initial sync only depends on the initial keys.
type initialSyncTracker struct {
	// handlers are the registrations of the event handlers that enqueue the initial internal
	// NetworkPolicies and Groups.
	handlers []cache.ResourceEventHandlerRegistration
	// listed is set once all the initial keys have been enqueued.
	listed    atomic.Bool
	keys      *synctrack.AsyncTracker[initialSyncKey]
	logSynced sync.Once
}

// initialSyncKey is the key of either an internal NetworkPolicy or an internal Group.
type initialSyncKey struct {
	policy controlplane.NetworkPolicyReference
	group  string
}

func newInitialSyncTracker() *initialSyncTracker {
	return &initialSyncTracker{
		keys: synctrack.NewAsyncTracker[initialSyncKey]("initialPolicySync"),
	}
}

// addHandler adds the registration of an event handler that enqueues internal NetworkPolicies or
// Groups. It must be called before Run. An informer whose CRD may not be installed must not be
// added: its handler would never be notified of an initial list, and Run would never start the
// workers.
func (t *initialSyncTracker) addHandler(registration cache.ResourceEventHandlerRegistration, err error) {
	if err != nil {
		// This only happens if the informer has been stopped already.
		klog.ErrorS(err, "Failed to add event handler")
		return
	}
	t.handlers = append(t.handlers, registration)
}

// handlersSynced returns whether the event handlers have been notified of the initial list of their
// informers.
func (t *initialSyncTracker) handlersSynced() bool {
	for _, handler := range t.handlers {
		if !handler.HasSynced() {
			return false
		}
	}
	return true
}

// setListed records that all the initial keys have been enqueued. It must be called once
// handlersSynced returns true, and before any key is processed.
func (t *initialSyncTracker) setListed() {
	t.listed.Store(true)
	t.keys.UpstreamHasSynced()
	t.logIfSynced()
}

func (t *initialSyncTracker) hasSynced() bool {
	return t.keys.HasSynced()
}

func (t *initialSyncTracker) logIfSynced() {
	if t.keys.HasSynced() {
		t.logSynced.Do(func() {
			klog.InfoS("Processed the initial internal NetworkPolicies and Groups")
		})
	}
}

// enqueued records a key until all the initial keys have been enqueued. It must be called before the
// key is added to its queue, so that the key cannot be processed before it is recorded. A key
// enqueued while setListed is called may still be recorded, which only makes the initial sync wait
// for it to be processed as well.
func (t *initialSyncTracker) enqueued(key initialSyncKey) {
	if !t.listed.Load() {
		t.keys.Start(key)
	}
}

// processed records that a key has been processed. A key whose processing fails, and which is added
// back to its queue with a delay, is considered processed.
func (t *initialSyncTracker) processed(key initialSyncKey) {
	if t.keys.HasSynced() {
		return
	}
	t.keys.Finished(key)
	t.logIfSynced()
}

func (t *initialSyncTracker) policyEnqueued(key controlplane.NetworkPolicyReference) {
	t.enqueued(initialSyncKey{policy: key})
}

func (t *initialSyncTracker) policyProcessed(key controlplane.NetworkPolicyReference) {
	t.processed(initialSyncKey{policy: key})
}

func (t *initialSyncTracker) groupEnqueued(key string) {
	t.enqueued(initialSyncKey{group: key})
}

func (t *initialSyncTracker) groupProcessed(key string) {
	t.processed(initialSyncKey{group: key})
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
