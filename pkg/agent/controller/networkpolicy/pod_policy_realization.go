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
	"slices"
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
	containerID  string
	// podUID is the UID of the Pod, empty if unknown. When it is known, it is used to ignore what
	// antrea-controller reports about a previous Pod with the same name.
	podUID types.UID
	// since is when the agent started waiting for the interface.
	since time.Time
	// preCreation indicates that the interface was registered before it was created, to wait
	// for what antrea-controller reports for the Pod before setting up the Pod's network. Until
	// it is registered again after its creation, it is not in the interface store, and it is
	// only unregistered explicitly.
	preCreation bool
	// activeWaits is the number of calls to Wait in progress for the interface.
	activeWaits int
	// watching indicates whether a goroutine started by watch is evaluating the interface.
	watching bool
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
	// done is closed when the interface is unregistered. It stops the goroutines started for it.
	done chan struct{}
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
// If created is false, the interface has not been created yet, and Wait only waits for what does
// not depend on it: the NetworkPolicies that antrea-controller reports for the Pod, and the
// AppliedToGroups that select it, must have been received. This lets the CNI server wait for
// antrea-controller before setting up the Pod's network, which it would have to roll back if
// antrea-controller is unavailable. Once Wait has succeeded for an interface that has not been
// created yet, the caller must either call Wait again once it has been created, or call Forget.
//
// The interface is tracked until Wait succeeds with created set to true or the interface is deleted,
// so that a subsequent call for the same interface resumes where a previous one stopped. Once Wait
// has succeeded for an interface, subsequent calls for the same interface return immediately, until
// it is deleted.
func (w *podPolicyWaiter) Wait(ctx context.Context, podNamespace, podName string, podUID types.UID, containerID string, created bool) error {
	iface := w.register(podNamespace, podName, podUID, containerID, created)
	if iface == nil {
		return nil
	}
	w.mutex.Lock()
	iface.activeWaits++
	w.mutex.Unlock()
	err := w.wait(ctx, iface, created)
	w.mutex.Lock()
	iface.activeWaits--
	// Nothing else unregisters an interface that has not been created: if the caller gives up
	// on the Pod, the interface is never going to be created.
	if err != nil && iface.preCreation && iface.activeWaits == 0 {
		w.unregisterLocked(iface, false)
	}
	w.mutex.Unlock()
	if err != nil {
		metrics.PodPolicyRealizationTimeoutCount.Inc()
		klog.V(2).InfoS("Stopped waiting for the NetworkPolicies of the Pod to be realized", "Pod", klog.KRef(podNamespace, podName),
			"container", containerID, "reason", err)
		return err
	}
	if created {
		w.unregister(iface, true)
	}
	return nil
}

func (w *podPolicyWaiter) wait(ctx context.Context, iface *waitingInterface, created bool) error {
	ticker := time.NewTicker(podPolicyRecheckInterval)
	defer ticker.Stop()
	for {
		// Get the channel before evaluating the state, so that a change that happens in
		// between is not missed.
		changed := w.changedCh()
		err := w.check(iface, created)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-iface.done:
			return fmt.Errorf("the interface of the Pod has been deleted")
		case <-changed:
		case <-ticker.C:
		}
	}
}

// Check is the non-blocking version of Wait, for an interface that has been created. It returns nil
// if the NetworkPolicies that apply to the Pod interface owned by containerID have been realized, or
// an error describing what the Pod is waiting for otherwise, along with how long the Pod has been
// waiting. In the latter case, onRealized is called once, from another goroutine, when they may have
// been realized, so that the caller can call Check again. onRealized is not called if the interface
// is deleted first.
func (w *podPolicyWaiter) Check(podNamespace, podName string, podUID types.UID, containerID string, onRealized func()) (time.Duration, error) {
	iface := w.register(podNamespace, podName, podUID, containerID, true)
	if iface == nil {
		return 0, nil
	}
	if err := w.check(iface, true); err != nil {
		w.watch(iface, onRealized)
		return time.Since(iface.since), err
	}
	w.unregister(iface, true)
	return 0, nil
}

// watch starts a goroutine which calls onRealized once the NetworkPolicies of the given interface
// have been realized, unless one is running already. The goroutine stops if the interface is
// unregistered first.
func (w *podPolicyWaiter) watch(iface *waitingInterface, onRealized func()) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.waiting[iface.containerID] != iface || iface.watching {
		return
	}
	iface.watching = true
	go func() {
		ticker := time.NewTicker(podPolicyRecheckInterval)
		defer ticker.Stop()
		for {
			changed := w.changedCh()
			if w.check(iface, true) == nil {
				w.mutex.Lock()
				iface.watching = false
				// The interface may have been unregistered while it was being checked, in
				// which case the caller must not be notified, see Check.
				stillWaiting := w.waiting[iface.containerID] == iface
				w.mutex.Unlock()
				if stillWaiting {
					onRealized()
				}
				return
			}
			select {
			case <-iface.done:
				return
			case <-changed:
			case <-ticker.C:
			}
		}
	}()
}

// Forget stops tracking the Pod interface owned by containerID, whether or not it has been created.
// The CNI server calls it when it gives up on setting up an interface it has waited for, as the
// sandbox is not going to be set up again with the same container ID. An interface that has been
// created is also unregistered when it is deleted, but this is not guaranteed to happen right away:
// the deletion can fail, in which case no Pod update event is published for it, and the interface
// would otherwise remain tracked, along with its goroutine fetching from antrea-controller.
func (w *podPolicyWaiter) Forget(containerID string) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if iface, exists := w.waiting[containerID]; exists {
		w.unregisterLocked(iface, false)
	}
}

// register starts tracking the given Pod interface, if it is not tracked already. It returns nil if
// the NetworkPolicies of the interface have been realized already.
func (w *podPolicyWaiter) register(podNamespace, podName string, podUID types.UID, containerID string, created bool) *waitingInterface {
	w.mutex.Lock()
	if w.realized.Has(containerID) {
		w.mutex.Unlock()
		return nil
	}
	iface, exists := w.waiting[containerID]
	// The rules that apply to the Pod must be reconciled again, with the interface registered,
	// when it is registered for the first time after it was created, as on Windows: they may
	// have been reconciled for the interface before, in which case they were not recorded as
	// realized for it. An interface registered before it was created, as on Linux, does not need
	// this: the CNI server publishes a Pod update event once it has added the interface to the
	// interface store, which makes the rules reconciled again with the interface registered.
	markRulesDirty := created && !exists
	if !exists {
		// Forget the interfaces that have been deleted without a Pod update event being
		// received for them, as a safety net.
		for id, waiting := range w.waiting {
			if waiting.preCreation || waiting.activeWaits > 0 {
				continue
			}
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
			preCreation:   !created,
			realizedRules: sets.New[string](),
			done:          make(chan struct{}),
		}
		w.startFetchLocked(iface)
		w.waiting[containerID] = iface
		metrics.PodPolicyRealizationPendingCount.Set(float64(len(w.waiting)))
		klog.V(2).InfoS("Waiting for the NetworkPolicies of the Pod to be realized", "Pod", klog.KRef(podNamespace, podName),
			"container", containerID)
	} else {
		if created {
			iface.preCreation = false
		}
		// On Windows, the UID comes from the Pod informer every time the Pod's network is
		// checked, and the one passed initially may have been empty, or the UID of a previous
		// Pod with the same name. What was fetched for another UID must be discarded.
		if podUID != "" && podUID != iface.podUID {
			klog.InfoS("UID of the Pod has changed while waiting for its NetworkPolicies to be realized", "Pod", klog.KRef(podNamespace, podName),
				"container", containerID, "oldUID", iface.podUID, "newUID", podUID)
			iface.podUID = podUID
			iface.required = nil
			iface.fetchErr = nil
			w.startFetchLocked(iface)
			w.notifyLocked()
		}
	}
	w.mutex.Unlock()
	if markRulesDirty {
		w.ruleCache.processPodUpdate(agenttypes.PodUpdate{
			PodNamespace: podNamespace,
			PodName:      podName,
			ContainerID:  containerID,
			IsAdd:        true,
		})
	}
	return iface
}

// startFetchLocked starts fetching the requirement of the given interface from antrea-controller, if
// it is needed, and stops fetching it for a previous UID of the Pod.
func (w *podPolicyWaiter) startFetchLocked(iface *waitingInterface) {
	if !w.requireController {
		return
	}
	if iface.stopFetch != nil {
		iface.stopFetch()
	}
	ctx, cancel := context.WithCancel(context.Background())
	iface.stopFetch = cancel
	go w.fetchRequirement(ctx, iface)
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
	close(iface.done)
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
		w.mutex.Lock()
		podUID := iface.podUID
		w.mutex.Unlock()
		required, err := w.getPodPolicyRealization(ctx, iface, podUID)
		w.mutex.Lock()
		// ctx is canceled with the mutex held, when the interface is unregistered or when the
		// UID of the Pod changes: what was fetched must not be stored then.
		if ctx.Err() != nil {
			w.mutex.Unlock()
			return
		}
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

func (w *podPolicyWaiter) getPodPolicyRealization(ctx context.Context, iface *waitingInterface, podUID types.UID) (*v1beta2.PodPolicyRealization, error) {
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
	// are not necessarily the same as this Pod's, as the labels can differ. The container runtime
	// reports the UID of a static Pod, which kubelet derives from its manifest, while
	// antrea-controller computes the requirement for its mirror Pod, which has another UID.
	if podUID != "" && required.UID != podUID && required.StaticPodUID != podUID {
		return nil, errPodNotProcessed
	}
	return required, nil
}

// check returns nil if the NetworkPolicies that apply to the given Pod interface have been realized,
// or an error describing what the interface is waiting for otherwise. If created is false, it only
// checks what does not depend on the interface, see Wait.
func (w *podPolicyWaiter) check(iface *waitingInterface, created bool) error {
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
		// computed the requirement from, and with a rule for each AppliedToGroup of the Pod
		// that their rules apply to. Without this check, rules that have not been received yet
		// would look the same as no rule at all.
		for _, ref := range required.NetworkPolicies {
			policy := w.ruleCache.getNetworkPolicy(string(ref.UID))
			if policy == nil {
				return fmt.Errorf("waiting for NetworkPolicy %s to be received", ref.UID)
			}
			if policy.Generation < ref.Generation {
				return fmt.Errorf("waiting for generation %d of NetworkPolicy %s to be received, current generation is %d",
					ref.Generation, policyName(policy), policy.Generation)
			}
			// antrea-controller can add an AppliedToGroup, and the rules using it, to a
			// policy without changing its generation, and the AppliedToGroup can be
			// received before the policy update.
			for _, group := range ref.AppliedToGroups {
				if !hasRuleAppliedToGroup(policy, group) {
					return fmt.Errorf("waiting for NetworkPolicy %s to be received with a rule applied to AppliedToGroup %s",
						policyName(policy), group)
				}
			}
		}
	}
	if !created {
		return nil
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

// hasRuleAppliedToGroup returns whether a rule of the given NetworkPolicy applies to the given
// AppliedToGroup. A rule without AppliedToGroups applies to the AppliedToGroups of the policy, see
// toRule.
func hasRuleAppliedToGroup(policy *v1beta2.NetworkPolicy, group string) bool {
	for i := range policy.Rules {
		groups := policy.Rules[i].AppliedToGroups
		if len(groups) == 0 {
			groups = policy.AppliedToGroups
		}
		if slices.Contains(groups, group) {
			return true
		}
	}
	return false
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
