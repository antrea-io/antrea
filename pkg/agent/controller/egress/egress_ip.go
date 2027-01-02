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
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/utils/ptr"

	crdv1b2 "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
)

var (
	errEgressIPsPending         = errors.New("waiting for local Egress IP detection")
	errEgressIPDetectionTimeout = errors.New("local Egress IP detection timed out")
)

// egressIPGroupState owns the resources shared by all Egresses with the same IPs.
// A group uses one mark across IP families and one OpenFlow transaction for its mark flows.
// Group rule state and per-IP route state are retained so cleanup can resume after a failure.
type egressIPGroupState struct {
	// mutex serializes this group's I/O without blocking other groups or Traceflow.
	mutex sync.Mutex
	// egressNames uses the registry lock. Mark writes hold both locks for non-blocking lookups.
	// The address values are immutable. The mutex protects subnet and group datapath
	// state, as well as the mark and Pod flows of each referencing Egress.
	rulesConfigured bool
	rulesPending    bool
	ips             []*egressIPState
	egressNames     sets.Set[string]
	mark            uint32
	flowsInstalled  bool
	// Retain the meter through incomplete installs or removals for retry and cleanup.
	rateLimitMeter *rateLimitMeter
	qosInstalled   bool
}

func egressIPGroupKey(ips []string) string {
	canonicalIPs := make([]string, len(ips))
	for i, ip := range ips {
		canonicalIPs[i] = net.ParseIP(ip).String()
	}
	return joinEgressIPGroupKey(canonicalIPs)
}

func joinEgressIPGroupKey(canonicalIPs []string) string {
	slices.Sort(canonicalIPs)
	return strings.Join(canonicalIPs, ",")
}

// referenceEgressIPs reserves a whole group under the same lock as mark allocation.
// A previously accepted overlapping group may still be installed while workers apply new scheduling results.
func (c *EgressController) referenceEgressIPs(egressName string, ips []string) error {
	parsedIPs := make([]net.IP, len(ips))
	canonicalIPs := make([]string, len(ips))
	for i, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return fmt.Errorf("error reserving Egress IP %s: invalid IP address", ip)
		}
		parsedIPs[i] = parsed
		canonicalIPs[i] = parsed.String()
	}
	key := joinEgressIPGroupKey(canonicalIPs)

	c.egressIPGroupsMutex.Lock()
	defer c.egressIPGroupsMutex.Unlock()

	if group, exists := c.egressIPGroups[key]; exists {
		group.egressNames.Insert(egressName)
		return nil
	}
	ipStates := make([]*egressIPState, 0, len(ips))
	for i, originalIP := range ips {
		ip := parsedIPs[i]
		for _, group := range c.egressIPGroups {
			for _, existing := range group.ips {
				if ip.Equal(existing.egressIP) {
					return fmt.Errorf("error reserving Egress IP %s: already used by a different IP group", originalIP)
				}
			}
		}
		ipStates = append(ipStates, &egressIPState{egressIP: ip})
	}
	c.egressIPGroups[key] = &egressIPGroupState{ips: ipStates, egressNames: sets.New(egressName)}
	return nil
}

// getEgressIPGroup returns a reserved group. Callers hold a reference until their sync finishes.
func (c *EgressController) getEgressIPGroup(ips []string) *egressIPGroupState {
	c.egressIPGroupsMutex.RLock()
	defer c.egressIPGroupsMutex.RUnlock()
	return c.egressIPGroups[egressIPGroupKey(ips)]
}

func (c *EgressController) egressIPGroupNames(group *egressIPGroupState) []string {
	c.egressIPGroupsMutex.RLock()
	defer c.egressIPGroupsMutex.RUnlock()
	return sets.List(group.egressNames)
}

func (c *EgressController) egressSubnetInfos(egress *crdv1b2.Egress, ips []string, enabled bool) ([]*crdv1b2.SubnetInfo, error) {
	subnets := make([]*crdv1b2.SubnetInfo, len(ips))
	if !enabled || egress.Spec.ExternalIPPool == "" {
		return subnets, nil
	}
	pool, err := c.externalIPPoolLister.Get(egress.Spec.ExternalIPPool)
	if err != nil {
		return nil, err
	}
	for i, ip := range ips {
		subnets[i], err = subnetInfoForIP(pool.Spec.Subnets, ip)
		if err != nil {
			return nil, err
		}
	}
	return subnets, nil
}

// assignEgressIPs updates the addresses independently. If a later assignment fails, keeping
// the earlier addresses avoids repeated add and delete events that bypass the retry backoff.
// The Egress state tracks all addresses for cleanup, and datapath realization requires the whole group.
func (c *EgressController) assignEgressIPs(egress *crdv1b2.Egress, ips []string, subnets []*crdv1b2.SubnetInfo, node string, readvertise bool) error {
	group := c.getEgressIPGroup(ips)
	group.mutex.Lock()
	defer group.mutex.Unlock()
	var assignedIPs []string
	var unassignedIPs []string
	defer func() {
		c.recordIPAssignmentEvent(egress, assignedIPs, true)
		c.recordIPAssignmentEvent(egress, unassignedIPs, false)
	}()
	for i, value := range ips {
		ip := net.ParseIP(value).String()
		if node == c.nodeName {
			assigned, err := c.ipAssigner.AssignIP(ip, subnets[i], readvertise || egress.Status.EgressNode != c.nodeName)
			if err != nil {
				return err
			}
			if assigned {
				assignedIPs = append(assignedIPs, ip)
			}
		} else {
			unassigned, err := c.ipAssigner.UnassignIP(ip)
			if err != nil {
				return err
			}
			if unassigned {
				unassignedIPs = append(unassignedIPs, ip)
			}
		}
	}
	return nil
}

// recordIPAssignmentEvent emits one event for the changed addresses: the broadcaster aggregates
// events with the same object, reason and action even when their notes contain different IPs.
func (c *EgressController) recordIPAssignmentEvent(egress *crdv1b2.Egress, ips []string, assigned bool) {
	if egress == nil || len(ips) == 0 {
		return
	}
	reason, verb, preposition := "IPAssigned", "Assigned", "on"
	if !assigned {
		reason, verb, preposition = "IPUnassigned", "Unassigned", "from"
	}
	ipLabel := "IP"
	if len(ips) > 1 {
		ipLabel = "IPs"
	}
	c.record.Eventf(egress, nil, corev1.EventTypeNormal, reason, "NodeAssignment", "%s Egress %s with %s %s %s Node %s", verb, egress.Name, ipLabel, strings.Join(ips, ", "), preposition, c.nodeName)
}

// reconcileEgressIPGroup rolls back failed installs and stale assignments while preserving
// datapaths that still serve the Egress or another reference to the group.
func (c *EgressController) reconcileEgressIPGroup(egress *crdv1b2.Egress, state *egressState, subnets []*crdv1b2.SubnetInfo, node string) (mark uint32, err error) {
	nodeChanged := state.ipDetectionNode != node
	if nodeChanged {
		state.ipDetectionNode = node
		state.ipDetectionStartTime = time.Time{}
	}
	defer func() {
		if err == nil || errors.Is(err, errEgressIPsPending) {
			return
		}
		if !nodeChanged && !errors.Is(err, errEgressIPDetectionTimeout) && c.hasCurrentEgressDatapath(state, node, subnets) {
			return
		}
		group := c.getEgressIPGroup(state.egressIPs)
		group.mutex.Lock()
		defer group.mutex.Unlock()
		if cleanupErr := c.uninstallPodFlows(egress.Name, state, state.ofPorts, state.pods); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("error removing stale Pod flows: %w", cleanupErr))
			return
		}
		state.realizedSubnets = nil
		c.egressIPGroupsMutex.RLock()
		shared := group.egressNames.Len() > 1
		c.egressIPGroupsMutex.RUnlock()
		timedOut := errors.Is(err, errEgressIPDetectionTimeout)
		if shared && (!timedOut || c.localEgressIPCount(state.egressIPs) == len(state.egressIPs)) {
			// A peer can still use the group after an individual failure or after address recovery.
			return
		}
		if cleanupErr := c.uninstallEgressIPGroup(group); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("error rolling back Egress IP datapath: %w", cleanupErr))
		}
	}()
	readvertise := !state.readvertiseTime.IsZero() && !time.Now().Before(state.readvertiseTime)
	if err := c.assignEgressIPs(egress, state.egressIPs, subnets, node, readvertise); err != nil {
		return 0, err
	}
	if readvertise || node != c.nodeName {
		state.readvertiseTime = time.Time{}
	}
	return c.realizeEgressIPs(state, subnets, node)
}

func (c *EgressController) localEgressIPCount(ips []string) int {
	count := 0
	for _, ip := range ips {
		if c.localIPDetector.IsLocalIP(net.ParseIP(ip).String()) {
			count++
		}
	}
	return count
}

func (c *EgressController) hasCurrentEgressDatapath(state *egressState, node string, subnets []*crdv1b2.SubnetInfo) bool {
	if !slices.EqualFunc(state.realizedSubnets, subnets, ptr.Equal[crdv1b2.SubnetInfo]) {
		return false
	}
	local := state.mark != 0
	if node != "" && local != (node == c.nodeName) {
		return false
	}
	count := c.localEgressIPCount(state.egressIPs)
	return (local && count == len(state.egressIPs)) || (!local && count == 0)
}

func (c *EgressController) realizeEgressIPs(state *egressState, subnets []*crdv1b2.SubnetInfo, node string) (uint32, error) {
	ips := state.egressIPs
	group := c.getEgressIPGroup(ips)
	group.mutex.Lock()
	defer group.mutex.Unlock()

	localCount := c.localEgressIPCount(ips)
	partial := localCount > 0 && localCount < len(ips)
	if partial || (node != "" && (node == c.nodeName) != (localCount == len(ips))) {
		if state.ipDetectionStartTime.IsZero() {
			state.ipDetectionStartTime = time.Now()
		}
		if time.Since(state.ipDetectionStartTime) < egressIPDetectionGracePeriod {
			return 0, errEgressIPsPending
		}
		if node == "" {
			return 0, fmt.Errorf("Egress IPs %v must be assigned together to the same Node: %w", ips, errEgressIPDetectionTimeout)
		}
		return 0, fmt.Errorf("error detecting Egress IPs %v for scheduled Node %s: %w", ips, node, errEgressIPDetectionTimeout)
	}
	state.ipDetectionStartTime = time.Time{}
	if localCount == 0 {
		if err := c.uninstallEgressIPGroup(group); err != nil {
			return 0, err
		}
		return 0, nil
	}
	if group.mark == 0 {
		mark, err := c.markAllocator.allocate()
		if err != nil {
			return 0, fmt.Errorf("error allocating mark for Egress IPs %v: %w", ips, err)
		}
		c.egressIPGroupsMutex.Lock()
		group.mark = mark
		c.egressIPGroupsMutex.Unlock()
	}
	parsedIPs := make([]net.IP, 0, len(group.ips))
	for _, ip := range group.ips {
		parsedIPs = append(parsedIPs, ip.egressIP)
	}
	if !group.rulesConfigured {
		// A failed restore may have applied one family. Retain ownership until batch cleanup succeeds.
		group.rulesPending = true
		if err := c.routeClient.AddSNATRules(parsedIPs, group.mark); err != nil {
			return 0, fmt.Errorf("error installing SNAT rules for IPs %v: %w", ips, err)
		}
		group.rulesConfigured = true
		group.rulesPending = false
	}

	for i, ip := range ips {
		// The group may have been created by an Egress with the opposite IP order.
		for _, ipState := range group.ips {
			if !ipState.egressIP.Equal(net.ParseIP(ip)) {
				continue
			}
			if err := c.installPolicyRoute(ipState, subnets[i], group.mark); err != nil {
				return 0, fmt.Errorf("error installing policy route for IP %s: %w", ip, err)
			}
		}
	}
	if !group.flowsInstalled {
		if err := c.ofClient.InstallSNATMarkFlows(parsedIPs, group.mark); err != nil {
			return 0, fmt.Errorf("error installing SNAT mark flows for IPs %v: %w", ips, err)
		}
		group.flowsInstalled = true
	}
	return group.mark, nil
}

// uninstallEgressIPGroup retains unfinished work until all rules and flows have been removed.
// Callers hold group.mutex. Keep the mark reserved until cleanup succeeds.
func (c *EgressController) uninstallEgressIPGroup(group *egressIPGroupState) error {
	for _, ip := range group.ips {
		if err := c.uninstallPolicyRoute(ip, group.mark); err != nil {
			return err
		}
	}
	if group.rulesConfigured || group.rulesPending {
		// Delete also removes the desired rules. A new reference must restore them if cleanup fails.
		group.rulesConfigured = false
		group.rulesPending = true
		if err := c.routeClient.DeleteSNATRules(group.mark); err != nil {
			return err
		}
		group.rulesPending = false
	}

	if group.flowsInstalled {
		if err := c.ofClient.UninstallSNATMarkFlows(group.mark); err != nil {
			return err
		}
		group.flowsInstalled = false
	}
	if err := c.uninstallEgressQoS(group); err != nil {
		return err
	}
	return c.releaseEgressIPGroupMark(group)
}

// releaseEgressIPGroupMark frees the mark after group cleanup and after every
// peer has removed its Pod flows that use the mark. The caller holds group.mutex.
func (c *EgressController) releaseEgressIPGroupMark(group *egressIPGroupState) error {
	if group.mark == 0 {
		return nil
	}
	// Keep group membership stable while looking up peer states by name.
	c.egressIPGroupsMutex.Lock()
	defer c.egressIPGroupsMutex.Unlock()
	for name := range group.egressNames {
		if state, ok := c.getEgressState(name); ok && state.mark == group.mark && state.ofPorts.Len() > 0 {
			return nil
		}
	}
	if err := c.markAllocator.release(group.mark); err != nil {
		return err
	}
	group.mark = 0
	return nil
}

func (c *EgressController) unrealizeEgressIPs(egressName string, ips []string, egress *crdv1b2.Egress) error {
	key := egressIPGroupKey(ips)
	c.egressIPGroupsMutex.Lock()
	group, exists := c.egressIPGroups[key]
	if !exists {
		c.egressIPGroupsMutex.Unlock()
		return nil
	}
	group.egressNames.Delete(egressName)
	names := sets.List(group.egressNames)
	c.egressIPGroupsMutex.Unlock()
	if len(names) > 0 {
		// Reconcile bandwidth after removing a reference that may have supplied it.
		for _, name := range names {
			c.queue.Add(name)
		}
		return nil
	}
	return c.cleanupUnreferencedEgressIPGroup(key, group, ips, egress)
}

func (c *EgressController) cleanupUnreferencedEgressIPGroup(key string, group *egressIPGroupState, ips []string, egress *crdv1b2.Egress) error {
	group.mutex.Lock()
	defer group.mutex.Unlock()
	// A reference may have been added, or the group may have been replaced while we waited.
	c.egressIPGroupsMutex.RLock()
	canCleanup := c.egressIPGroups[key] == group && group.egressNames.Len() == 0
	c.egressIPGroupsMutex.RUnlock()
	if !canCleanup {
		return nil
	}
	if err := c.uninstallEgressIPGroup(group); err != nil {
		return err
	}
	// A new reference can reserve the group now, but it must take this mutex before assigning IPs.
	var unassignedIPs []string
	defer func() { c.recordIPAssignmentEvent(egress, unassignedIPs, false) }()
	for _, value := range ips {
		ip := net.ParseIP(value).String()
		unassigned, err := c.ipAssigner.UnassignIP(ip)
		if err != nil {
			return err
		}
		if unassigned {
			unassignedIPs = append(unassignedIPs, ip)
		}
	}
	c.egressIPGroupsMutex.Lock()
	if c.egressIPGroups[key] == group && group.egressNames.Len() == 0 {
		delete(c.egressIPGroups, key)
	}
	c.egressIPGroupsMutex.Unlock()
	return nil
}
