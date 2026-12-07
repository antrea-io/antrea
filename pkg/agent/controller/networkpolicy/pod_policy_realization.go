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
	"errors"
	"fmt"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/client"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/metrics"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/apis/controlplane/v1beta2"
)

const (
	// podPolicyRefreshInterval is how often the NetworkPolicies of a Pod are fetched again from
	// antrea-controller while the Pod is waiting for them. The requirement reported by
	// antrea-controller can become impossible to satisfy, for example if a NetworkPolicy is
	// deleted or if the Pod's labels change after it was computed, and refreshing it prevents the
	// Pod from waiting for something that is never going to happen.
	podPolicyRefreshInterval = 5 * time.Second
	// podPolicyRequestTimeout bounds a single request to antrea-controller.
	podPolicyRequestTimeout = 5 * time.Second
	// The retry delays of a failed request to antrea-controller, typically because it has not
	// processed the Pod yet, which normally only takes a few milliseconds. The delay is increased
	// exponentially so that an unavailable antrea-controller is not overloaded with requests.
	podPolicyMinRetryDelay = 50 * time.Millisecond
	podPolicyMaxRetryDelay = 2 * time.Second
	// podPolicyRecheckInterval is how often a waiter evaluates the realization state of its Pod,
	// in addition to every time it is notified of a change. Most changes that affect a waiting
	// Pod are followed by a rule sync, which notifies the waiters, but not all of them: for
	// example, an AppliedToGroup update that adds the Pod to a group which no rule references
	// yet does not trigger one.
	podPolicyRecheckInterval = time.Second
)

// errPodNotProcessed is returned when antrea-controller has not computed the NetworkPolicies of a
// Pod yet.
var errPodNotProcessed = errors.New("antrea-controller has not processed the Pod yet, or it is too old to report the NetworkPolicies of a Pod")

// podPolicyWaiter lets the CNI server wait for the NetworkPolicies that select a new Pod through
// their appliedTo to be realized, with the Pod's interface included, before enabling its network.
// It always waits for the rules this Node has already received for the Pod and, if
// requireController is true, also for the AppliedToGroups and NetworkPolicies that
// antrea-controller reports for the Pod. Realization is tracked per interface (container ID), as a
// recreated sandbox gets a new OpenFlow port. There is no timeout: callers bound each wait and retry.
type podPolicyWaiter struct {
	ifaceStore           interfacestore.InterfaceStore
	antreaClientProvider client.AntreaClientProvider
	ruleCache            *ruleCache
	// requireController indicates whether to wait for antrea-controller to report the
	// NetworkPolicies that apply to a Pod.
	requireController bool

	// mutex protects waiting, realized and changed, and the fields of the waitingInterfaces.
	mutex sync.Mutex
	// waiting holds the Pod interfaces whose NetworkPolicies are waited for, keyed by container ID.
	waiting map[string]*waitingInterface
	// realized holds the container IDs of the Pod interfaces whose NetworkPolicies have been
	// realized. NetworkPolicies are only waited for before the network of a new interface is
	// enabled: the network of a Windows Pod's interface can be enabled again later, every time its
	// OpenFlow port is reported, and it must not wait for NetworkPolicies again then.
	realized sets.Set[string]
	// changed is closed, and replaced with a new channel, whenever the state of the waiting
	// interfaces may have changed, to wake up the waiters.
	changed chan struct{}
}

// waitingInterface is the state of a Pod interface whose NetworkPolicies are waited for.
type waitingInterface struct {
	podNamespace string
	podName      string
	// podUID is the UID of the Pod, empty if unknown. When it is known, it is used to ignore what
	// antrea-controller reports about a previous Pod with the same name.
	podUID      types.UID
	containerID string
	// since is when the agent started waiting for the interface.
	since time.Time
	// realizedRules holds the IDs of the rules that have been realized with the interface
	// included.
	realizedRules sets.Set[string]
	// required is what antrea-controller reported for the Pod. It is nil until it could be
	// fetched, which is not the same as an empty requirement: an empty requirement means that no
	// NetworkPolicy applies to the Pod.
	required *v1beta2.PodPolicyRealization
	// fetchErr is the error of the last attempt to fetch required, nil if it succeeded.
	fetchErr error
	// stopFetch stops fetching required, nil if required is not needed.
	stopFetch context.CancelFunc
}

func newPodPolicyWaiter(
	ifaceStore interfacestore.InterfaceStore,
	antreaClientProvider client.AntreaClientProvider,
	ruleCache *ruleCache,
	requireController bool,
) *podPolicyWaiter {
	return &podPolicyWaiter{
		ifaceStore:           ifaceStore,
		antreaClientProvider: antreaClientProvider,
		ruleCache:            ruleCache,
		requireController:    requireController,
		waiting:              map[string]*waitingInterface{},
		realized:             sets.New[string](),
		changed:              make(chan struct{}),
	}
}

// Wait blocks until the NetworkPolicies that apply to the Pod interface owned by containerID have
// been realized, or until ctx is done, in which case it returns an error describing what the Pod is
// still waiting for. podUID can be empty if the Pod's UID is unknown.
//
// The interface is tracked until Wait succeeds or the interface is deleted, so that a subsequent
// call for the same interface resumes where a previous one stopped. Once Wait has succeeded for an
// interface, subsequent calls for the same interface return immediately, until it is deleted.
func (w *podPolicyWaiter) Wait(ctx context.Context, podNamespace, podName string, podUID types.UID, containerID string) error {
	iface := w.register(podNamespace, podName, podUID, containerID)
	if iface == nil {
		return nil
	}
	ticker := time.NewTicker(podPolicyRecheckInterval)
	defer ticker.Stop()
	for {
		// Get the channel before evaluating the state, so that a change that happens in
		// between is not missed.
		changed := w.changedCh()
		err := w.check(iface)
		if err == nil {
			w.unregister(iface, true)
			return nil
		}
		select {
		case <-ctx.Done():
			klog.V(2).InfoS("Stopped waiting for the NetworkPolicies of the Pod to be realized", "Pod", klog.KRef(podNamespace, podName),
				"container", containerID, "reason", err)
			return err
		case <-changed:
		case <-ticker.C:
		}
	}
}

// register starts tracking the given Pod interface, if it is not tracked already. It returns nil if
// the NetworkPolicies of the interface have been realized already.
func (w *podPolicyWaiter) register(podNamespace, podName string, podUID types.UID, containerID string) *waitingInterface {
	w.mutex.Lock()
	if w.realized.Has(containerID) {
		w.mutex.Unlock()
		return nil
	}
	iface, exists := w.waiting[containerID]
	if !exists {
		// Forget the interfaces that have been deleted without a Pod update event being
		// received for them, as a safety net.
		for id, waiting := range w.waiting {
			if _, found := w.ifaceStore.GetContainerInterface(id); !found {
				w.unregisterLocked(waiting, false)
			}
		}
		for id := range w.realized {
			if _, found := w.ifaceStore.GetContainerInterface(id); !found {
				w.realized.Delete(id)
			}
		}
		iface = &waitingInterface{
			podNamespace:  podNamespace,
			podName:       podName,
			podUID:        podUID,
			containerID:   containerID,
			since:         time.Now(),
			realizedRules: sets.New[string](),
		}
		if w.requireController {
			fetchCtx, cancel := context.WithCancel(context.Background())
			iface.stopFetch = cancel
			go w.fetchRequirement(fetchCtx, iface)
		}
		w.waiting[containerID] = iface
		metrics.PodPolicyRealizationPendingCount.Set(float64(len(w.waiting)))
	}
	w.mutex.Unlock()
	if !exists {
		klog.V(2).InfoS("Waiting for the NetworkPolicies of the Pod to be realized", "Pod", klog.KRef(podNamespace, podName),
			"container", containerID)
		// The rules that apply to the Pod may have been reconciled for its interface before
		// the interface was registered, in which case they were not recorded as realized for
		// it. Mark them dirty so that they are reconciled again, now that it is registered.
		w.ruleCache.processPodUpdate(agenttypes.PodUpdate{
			PodNamespace: podNamespace,
			PodName:      podName,
			ContainerID:  containerID,
			IsAdd:        true,
		})
	}
	return iface
}

// unregister stops tracking the given Pod interface. realized indicates whether its NetworkPolicies
// have been realized.
func (w *podPolicyWaiter) unregister(iface *waitingInterface, realized bool) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.unregisterLocked(iface, realized)
}

func (w *podPolicyWaiter) unregisterLocked(iface *waitingInterface, realized bool) {
	// The interface may have been unregistered already, and even registered again, by a
	// concurrent call.
	if w.waiting[iface.containerID] != iface {
		return
	}
	delete(w.waiting, iface.containerID)
	if iface.stopFetch != nil {
		iface.stopFetch()
	}
	metrics.PodPolicyRealizationPendingCount.Set(float64(len(w.waiting)))
	if realized {
		w.realized.Insert(iface.containerID)
		duration := time.Since(iface.since)
		metrics.PodPolicyRealizationDuration.Observe(duration.Seconds())
		klog.V(2).InfoS("NetworkPolicies of the Pod have been realized", "Pod", klog.KRef(iface.podNamespace, iface.podName),
			"container", iface.containerID, "duration", duration)
	}
}

// processPodUpdate is called when the CNI server publishes a Pod update event. It stops tracking the
// interfaces that are deleted.
func (w *podPolicyWaiter) processPodUpdate(e interface{}) {
	podEvent := e.(agenttypes.PodUpdate)
	if podEvent.IsAdd {
		return
	}
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if iface, exists := w.waiting[podEvent.ContainerID]; exists {
		w.unregisterLocked(iface, false)
	}
	w.realized.Delete(podEvent.ContainerID)
}

func (w *podPolicyWaiter) changedCh() <-chan struct{} {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.changed
}

func (w *podPolicyWaiter) notifyLocked() {
	close(w.changed)
	w.changed = make(chan struct{})
}

// fetchRequirement fetches from antrea-controller the AppliedToGroups and NetworkPolicies that
// apply to the Pod, until ctx is done.
func (w *podPolicyWaiter) fetchRequirement(ctx context.Context, iface *waitingInterface) {
	retryDelay := podPolicyMinRetryDelay
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		required, err := w.getPodPolicyRealization(ctx, iface)
		if ctx.Err() != nil {
			return
		}
		w.mutex.Lock()
		// A requirement fetched previously remains valid if a refresh fails: it is what
		// antrea-controller computed after it had processed the Pod.
		if err == nil {
			iface.required = required
		}
		iface.fetchErr = err
		w.notifyLocked()
		w.mutex.Unlock()
		if err == nil {
			retryDelay = podPolicyMinRetryDelay
			timer.Reset(podPolicyRefreshInterval)
		} else {
			klog.V(2).InfoS("Failed to get the NetworkPolicies of the Pod from antrea-controller", "Pod", klog.KRef(iface.podNamespace, iface.podName),
				"err", err, "retryDelay", retryDelay)
			timer.Reset(retryDelay)
			retryDelay = min(2*retryDelay, podPolicyMaxRetryDelay)
		}
	}
}

func (w *podPolicyWaiter) getPodPolicyRealization(ctx context.Context, iface *waitingInterface) (*v1beta2.PodPolicyRealization, error) {
	antreaClient, err := w.antreaClientProvider.GetAntreaClient()
	if err != nil {
		return nil, fmt.Errorf("failed to get antrea-controller client: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, podPolicyRequestTimeout)
	defer cancel()
	required, err := antreaClient.ControlplaneV1beta2().PodPolicyRealizations(iface.podNamespace).Get(ctx, iface.podName, metav1.GetOptions{})
	if err != nil {
		// antrea-controller returns NotFound for a Pod it has not processed yet. A version of
		// antrea-controller that does not serve this resource does the same, and the agent
		// cannot tell the two cases apart.
		if apierrors.IsNotFound(err) {
			return nil, errPodNotProcessed
		}
		return nil, fmt.Errorf("failed to get the NetworkPolicies of the Pod from antrea-controller: %w", err)
	}
	// antrea-controller may not have received the deletion of a previous Pod with the same name
	// yet, as is the case for a StatefulSet Pod that has just been recreated. Its NetworkPolicies
	// are not necessarily the same as this Pod's, as the labels can differ.
	if iface.podUID != "" && required.UID != iface.podUID {
		return nil, errPodNotProcessed
	}
	return required, nil
}

// check returns nil if the NetworkPolicies that apply to the given Pod interface have been realized,
// or an error describing what the interface is waiting for otherwise.
func (w *podPolicyWaiter) check(iface *waitingInterface) error {
	w.mutex.Lock()
	required := iface.required
	fetchErr := iface.fetchErr
	realizedRules := iface.realizedRules.Clone()
	w.mutex.Unlock()

	if w.requireController && required == nil {
		if fetchErr == nil {
			return fmt.Errorf("waiting for antrea-controller to report the NetworkPolicies of the Pod")
		}
		return fmt.Errorf("waiting for antrea-controller to report the NetworkPolicies of the Pod: %w", fetchErr)
	}

	groups := w.ruleCache.getAppliedToGroupsForPod(iface.podNamespace, iface.podName)
	if required != nil {
		// The AppliedToGroups must have been received with the Pod as a member. Checking the
		// policies alone would not be enough: a group's rules can be realized while the group
		// membership update that adds the Pod is still in flight.
		for _, group := range required.AppliedToGroups {
			if !groups.Has(group) {
				return fmt.Errorf("waiting for AppliedToGroup %s to be received with the Pod as a member", group)
			}
		}
		// The policies must have been received, at least at the generation antrea-controller
		// computed the requirement from. Without this check, rules that have not been received
		// yet would look the same as no rule at all.
		for _, ref := range required.NetworkPolicies {
			policy := w.ruleCache.getNetworkPolicy(string(ref.UID))
			if policy == nil {
				return fmt.Errorf("waiting for NetworkPolicy %s to be received", ref.UID)
			}
			if policy.Generation < ref.Generation {
				return fmt.Errorf("waiting for generation %d of NetworkPolicy %s to be received, current generation is %d",
					ref.Generation, policyName(policy), policy.Generation)
			}
		}
	}

	// Every rule that applies to the Pod must have been realized with the Pod's interface
	// included. The rules are sorted so that the same state always produces the same error.
	rules := w.ruleCache.getRulesByAppliedToGroups(groups)
	for _, ruleID := range sets.List(sets.KeySet(rules)) {
		if !realizedRules.Has(ruleID) {
			r := rules[ruleID]
			return fmt.Errorf("waiting for rule %s of NetworkPolicy %s to be realized", ruleName(r), policyNameFromRule(r))
		}
	}
	return nil
}

// interfacesToRealize returns the container IDs of the waiting interfaces that the given rule
// selects and whose OpenFlow port is known, i.e. that the reconciler can include in the rule now.
// It must be called before the rule is reconciled, so that the result is a subset of what the
// reconciler includes; an interface added in between is recorded at the next reconciliation.
func (w *podPolicyWaiter) interfacesToRealize(rule *CompletedRule) sets.Set[string] {
	w.mutex.Lock()
	waiting := make([]*waitingInterface, 0, len(w.waiting))
	for _, iface := range w.waiting {
		waiting = append(waiting, iface)
	}
	w.mutex.Unlock()
	if len(waiting) == 0 {
		return nil
	}
	containerIDs := sets.New[string]()
	for _, iface := range waiting {
		member := &v1beta2.GroupMember{Pod: &v1beta2.PodReference{Name: iface.podName, Namespace: iface.podNamespace}}
		if !rule.TargetMembers.Has(member) {
			continue
		}
		ifConfig, found := w.ifaceStore.GetContainerInterface(iface.containerID)
		if !found || ifConfig.OVSPortConfig == nil || ifConfig.OFPort <= 0 {
			continue
		}
		containerIDs.Insert(iface.containerID)
	}
	return containerIDs
}

// setRuleRealization records that the given rule has been realized for the interfaces owned by the
// given containers, and for no other waiting interface. It must be called after every attempt to
// realize or to remove the rule: a rule that failed to be realized, or that has been removed, must
// not count as realized if the same rule is installed again later.
func (w *podPolicyWaiter) setRuleRealization(ruleID string, containerIDs sets.Set[string]) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if len(w.waiting) == 0 {
		return
	}
	for containerID, iface := range w.waiting {
		if containerIDs.Has(containerID) {
			iface.realizedRules.Insert(ruleID)
		} else {
			iface.realizedRules.Delete(ruleID)
		}
	}
	w.notifyLocked()
}

func policyName(policy *v1beta2.NetworkPolicy) string {
	if policy.SourceRef != nil {
		return policy.SourceRef.ToString()
	}
	return string(policy.UID)
}

func policyNameFromRule(r *rule) string {
	if r.SourceRef != nil {
		return r.SourceRef.ToString()
	}
	return string(r.PolicyUID)
}

func ruleName(r *rule) string {
	if r.Name != "" {
		return r.Name
	}
	return r.ID
}
