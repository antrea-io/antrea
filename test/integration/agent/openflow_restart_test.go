//go:build linux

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

package agent

import (
	"fmt"
	"maps"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	agentconfig "antrea.io/antrea/v2/pkg/agent/config"
	nodeiptest "antrea.io/antrea/v2/pkg/agent/nodeip/testing"
	ofClient "antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/apis/controlplane/v1beta2"
	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	ofconfig "antrea.io/antrea/v2/pkg/ovs/openflow"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	"antrea.io/antrea/v2/pkg/ovs/ovsctl"
	ofTestUtils "antrea.io/antrea/v2/test/integration/ovs"
	k8sproxy "antrea.io/antrea/v2/third_party/proxy"
)

const (
	restartBridge = "br-restart"
	restartOFPort = int32(100)
	// numLoggingGroups is the number of groups installed by Initialize, for NetworkPolicy logging.
	numLoggingGroups = 4
)

var (
	restartOVSCtl   = ovsctl.NewClient(restartBridge)
	traceGroupRegex = regexp.MustCompile(`group:(\d+)`)
)

// agentRun represents a run of the antrea-agent container. The bridge, and ovs-vswitchd, are
// preserved between runs.
type agentRun struct {
	ofClient.Client
	round    uint64
	groupIDs ofClient.GroupAllocator
	// serviceGroups are the IDs of the groups installed by this run for Services.
	serviceGroups []uint32
}

// startAgentRun starts a run of the Agent. There is no previous round if prevRound is 0.
func startAgentRun(t *testing.T, round, prevRound uint64) *agentRun {
	t.Helper()
	groupIDs := ofClient.NewGroupAllocator()
	client := ofClient.NewClient(restartBridge, ofconfig.GetMgmtAddress(ovsconfig.DefaultOVSRunDir, restartBridge), nodeiptest.NewFakeNodeIPChecker(),
		true, true, false, true, true, false, false, false, false, false, false, false, groupIDs, false, defaultPacketInRate)
	roundInfo := types.RoundInfo{RoundNum: round}
	if prevRound != 0 {
		roundInfo.PrevRoundNum = &prevRound
	}
	cfg := prepareConfiguration(true, false, false)
	_, err := client.Initialize(roundInfo, cfg.nodeConfig,
		&agentconfig.NetworkConfig{TrafficEncapMode: agentconfig.TrafficEncapModeEncap, IPv4Enabled: true},
		&agentconfig.EgressConfig{}, &agentconfig.ServiceConfig{}, &agentconfig.L7NetworkPolicyConfig{})
	require.NoError(t, err, "Failed to initialize OFClient")
	return &agentRun{Client: client, round: round, groupIDs: groupIDs}
}

// crash simulates a crash of the Agent: nothing is cleaned up in OVS.
func (r *agentRun) crash(t *testing.T) {
	t.Helper()
	require.NoError(t, r.Disconnect())
	ofClient.CleanOFTableCache()
	ofClient.ResetOFTable()
}

func serviceIP(i int) string {
	return fmt.Sprintf("10.96.0.%d", i)
}

func (r *agentRun) installServiceWithEndpoints(t *testing.T, i int, endpoints []k8sproxy.Endpoint) {
	t.Helper()
	groupID := r.groupIDs.Allocate()
	require.NoError(t, r.InstallServiceGroup(groupID, false, endpoints))
	require.NoError(t, r.InstallServiceFlows(&types.ServiceConfig{
		ServiceIP:      net.ParseIP(serviceIP(i)),
		ServicePort:    80,
		Protocol:       ofconfig.ProtocolTCP,
		ClusterGroupID: groupID,
	}))
	r.serviceGroups = append(r.serviceGroups, uint32(groupID))
}

func (r *agentRun) installService(t *testing.T, i int) {
	t.Helper()
	endpoints := []k8sproxy.Endpoint{
		k8sproxy.NewBaseEndpointInfo(fmt.Sprintf("192.168.10.%d", i), 8080, false, true, true, false, nil, nil),
	}
	require.NoError(t, r.InstallEndpointFlows(ofconfig.ProtocolTCP, endpoints))
	r.installServiceWithEndpoints(t, i, endpoints)
}

func largeEndpoints(n int) []k8sproxy.Endpoint {
	var endpoints []k8sproxy.Endpoint
	for i := range n {
		ip := fmt.Sprintf("192.168.%d.%d", 100+i/250, 1+i%250)
		endpoints = append(endpoints, k8sproxy.NewBaseEndpointInfo(ip, 8080, false, true, true, false, nil, nil))
	}
	return endpoints
}

func policyClientIP(i int) string {
	return fmt.Sprintf("192.168.6.%d", i)
}

// installPolicies installs a Drop rule with logging enabled and a Reject rule, both referencing a
// logging group, in a single batch like the NetworkPolicy controller does on startup.
func (r *agentRun) installPolicies(t *testing.T) {
	t.Helper()
	// Consecutive rounds use different rule IDs, like in the NetworkPolicy controller.
	firstRuleID := 100 + uint32(r.round%2)*1000
	tcp, port := v1beta2.ProtocolTCP, intstr.FromInt32(8080)
	var rules []*types.PolicyRule
	for i, action := range []crdv1beta1.RuleAction{crdv1beta1.RuleActionDrop, crdv1beta1.RuleActionReject} {
		priority := uint16(30000 + i)
		rules = append(rules, &types.PolicyRule{
			Direction:     v1beta2.DirectionIn,
			From:          prepareIPAddresses([]string{policyClientIP(i + 1)}),
			To:            []types.Address{ofClient.NewOFPortAddress(restartOFPort)},
			Service:       []v1beta2.Service{{Protocol: &tcp, Port: &port}},
			Action:        &action,
			Priority:      &priority,
			FlowID:        firstRuleID + uint32(i),
			TableID:       ofClient.AntreaPolicyIngressRuleTable.GetID(),
			EnableLogging: action == crdv1beta1.RuleActionDrop,
			PolicyRef: &v1beta2.NetworkPolicyReference{
				Type:      v1beta2.AntreaNetworkPolicy,
				Namespace: "ns1",
				Name:      "annp1",
				UID:       "uid1",
			},
		})
	}
	require.NoError(t, r.BatchInstallPolicyRuleFlows(rules))
}

func (r *agentRun) installEgressQoS(t *testing.T, mark, rate uint32) {
	t.Helper()
	if ofClient.OVSMetersAreSupported() {
		require.NoError(t, r.InstallEgressQoS(mark, rate, 2*rate))
	}
}

func (r *agentRun) installAll(t *testing.T) {
	t.Helper()
	r.installPolicies(t)
	r.installService(t, 1)
	r.installService(t, 2)
	r.installEgressQoS(t, 1, 100)
	r.installEgressQoS(t, 2, 100)
}

func restartOfctl(t *testing.T, args ...string) string {
	t.Helper()
	// #nosec G204: the arguments are built by this test.
	out, err := exec.Command("ovs-ofctl", append([]string{"-O", "OpenFlow15"}, args...)...).CombinedOutput()
	require.NoError(t, err, "Error when running ovs-ofctl %v: %s", args, out)
	return string(out)
}

func numFlowsForRound(t *testing.T, round uint64) int {
	t.Helper()
	cookie := fmt.Sprintf("cookie=0x%x/0xffff000000000000", round<<48)
	return strings.Count(restartOfctl(t, "dump-flows", restartBridge, cookie), "cookie=")
}

func dumpGroupIDs(t *testing.T) []uint32 {
	t.Helper()
	refCounts, err := restartOVSCtl.DumpGroupRefCounts()
	require.NoError(t, err)
	return slices.Sorted(maps.Keys(refCounts))
}

// traceGroup traces a packet starting from the given table, and returns the first group it hits, or 0,
// along with the trace.
func traceGroup(t *testing.T, packet string, table uint8) (uint32, string) {
	t.Helper()
	out, err := exec.Command("ovs-appctl", "ofproto/trace-packet-out", restartBridge, packet, fmt.Sprintf("resubmit(,%d)", table)).CombinedOutput()
	require.NoError(t, err, string(out))
	matches := traceGroupRegex.FindStringSubmatch(string(out))
	if matches == nil {
		return 0, string(out)
	}
	groupID, err := strconv.ParseUint(matches[1], 10, 32)
	require.NoError(t, err)
	return uint32(groupID), string(out)
}

func traceService(t *testing.T, i int) (uint32, string) {
	t.Helper()
	packet := fmt.Sprintf("tcp,nw_src=192.168.1.10,nw_dst=%s,tcp_dst=80,reg4=0x10000", serviceIP(i))
	return traceGroup(t, packet, ofClient.ServiceLBTable.GetID())
}

// checkTraffic verifies that the given Services are load-balanced to the right Endpoint, and that the
// Drop and Reject rules are enforced.
func checkTraffic(t *testing.T, step string, services ...int) {
	t.Helper()
	for _, i := range services {
		groupID, trace := traceService(t, i)
		if !assert.NotZero(t, groupID, "%s: Service %d is not load-balanced: %s", step, i, trace) {
			continue
		}
		// The trace stops at the group, as OVS recirculates packets to select a bucket. Only this group
		// is dumped, as OVS cannot report the description of the ones with many buckets.
		group := restartOfctl(t, "dump-groups", restartBridge, strconv.Itoa(int(groupID)))
		// 192.168.10.0 is 0xc0a80a00.
		assert.Contains(t, group, fmt.Sprintf("set_field:0xc0a80a%02x->reg3", i), "%s: wrong Endpoint for Service %d", step, i)
	}
	for i := 1; i <= 2; i++ {
		packet := fmt.Sprintf("tcp,nw_src=%s,nw_dst=192.168.1.20,tcp_dst=8080,reg1=%d", policyClientIP(i), restartOFPort)
		groupID, trace := traceGroup(t, packet, ofClient.AntreaPolicyIngressRuleTable.GetID())
		assert.NotZero(t, groupID, "%s: policy rule %d is not enforced: %s", step, i, trace)
	}
}

// checkOnlyRun verifies that OVS only has the entries installed by this run. meters are the IDs of
// the expected Egress QoS meters.
func (r *agentRun) checkOnlyRun(t *testing.T, meters ...uint32) {
	t.Helper()
	numFlows := strings.Count(restartOfctl(t, "dump-flows", restartBridge), "cookie=")
	assert.Equal(t, numFlows, numFlowsForRound(t, r.round), "All flows should be from round %d", r.round)
	groupIDs := dumpGroupIDs(t)
	assert.Len(t, groupIDs, numLoggingGroups+len(r.serviceGroups), "Only the groups of round %d should exist", r.round)
	assert.Subset(t, groupIDs, r.serviceGroups)
	if ofClient.OVSMetersAreSupported() {
		meterIDs, err := restartOVSCtl.DumpMeterIDs()
		require.NoError(t, err)
		meters = append(meters, uint32(ofClient.PacketInMeterIDNP), uint32(ofClient.PacketInMeterIDTF),
			uint32(ofClient.PacketInMeterIDDNS), uint32(ofClient.PacketInMeterIDIGMP))
		assert.ElementsMatch(t, meters, meterIDs)
	}
}

func setupRestartTest(t *testing.T) {
	require.NoError(t, ofTestUtils.PrepareOVSBridge(restartBridge))
	t.Cleanup(func() {
		assert.NoError(t, ofTestUtils.DeleteOVSBridge(restartBridge))
	})
}

// TestAgentRestartPreservesFlows verifies that when the Agent restarts, but not ovs-vswitchd, the
// flows which are still needed are never missing, and what is no longer needed is deleted.
func TestAgentRestartPreservesFlows(t *testing.T) {
	setupRestartTest(t)
	run := startAgentRun(t, 1, 0)
	run.installAll(t)
	require.NoError(t, run.DeleteStaleFlows())
	checkTraffic(t, "first run", 1, 2)
	run.checkOnlyRun(t, 1, 2)
	numFlows := numFlowsForRound(t, 1)

	for round := uint64(2); round <= 5; round++ {
		prevGroupIDs := dumpGroupIDs(t)
		run.crash(t)
		checkTraffic(t, "Agent is down", 1, 2)
		deletions := flowDeletions(t, restartBridge, func() {
			run = startAgentRun(t, round, round-1)
			// Traffic is handled by the flows from the previous round until they are replaced.
			checkTraffic(t, "Agent is initialized", 1, 2)
			run.installPolicies(t)
			checkTraffic(t, "policies are installed", 1, 2)
			run.installService(t, 1)
			checkTraffic(t, "first Service is installed", 1, 2)
			run.installService(t, 2)
			run.installEgressQoS(t, 1, 100)
			run.installEgressQoS(t, 2, 100)
			checkTraffic(t, "everything is installed", 1, 2)
		})
		assert.Empty(t, deletions, "No flow should be deleted before DeleteStaleFlows")
		for _, groupID := range run.serviceGroups {
			assert.NotContains(t, prevGroupIDs, groupID, "The ID of an existing group should not be allocated")
		}

		deletions = flowDeletions(t, restartBridge, func() {
			require.NoError(t, run.DeleteStaleFlows())
		})
		for _, deletion := range deletions {
			assert.Contains(t, deletion, "reason=delete ", "Flows should not be deleted because a group or meter is deleted")
			assert.Contains(t, deletion, fmt.Sprintf("cookie=0x%x", round-1), "Only stale flows should be deleted")
		}
		checkTraffic(t, "stale flows are deleted", 1, 2)
		run.checkOnlyRun(t, 1, 2)
		assert.Equal(t, numFlows, numFlowsForRound(t, round))
		// IDs are reused, and do not increase after every restart.
		assert.LessOrEqual(t, slices.Max(dumpGroupIDs(t)), uint32(2*(numLoggingGroups+2)))
	}
	run.crash(t)
}

// TestAgentRestartConfigChange verifies that what is no longer needed after a restart is deleted, and
// that what changed is updated.
func TestAgentRestartConfigChange(t *testing.T) {
	setupRestartTest(t)
	run := startAgentRun(t, 1, 0)
	run.installAll(t)
	require.NoError(t, run.DeleteStaleFlows())
	run.crash(t)

	run = startAgentRun(t, 2, 1)
	run.installPolicies(t)
	// Service 1 and the Egress with mark 1 have been deleted, and Service 3 has been created. The
	// rate of the Egress with mark 2 has changed.
	run.installService(t, 2)
	run.installService(t, 3)
	run.installEgressQoS(t, 2, 300)
	checkTraffic(t, "before stale flows are deleted", 1, 2, 3)
	require.NoError(t, run.DeleteStaleFlows())
	checkTraffic(t, "after stale flows are deleted", 2, 3)
	groupID, _ := traceService(t, 1)
	assert.Zero(t, groupID, "Deleted Service should not be load-balanced")
	run.checkOnlyRun(t, 2)
	if ofClient.OVSMetersAreSupported() {
		assert.Regexp(t, `meter=2 kbps burst bands=\s+type=drop rate=300 burst_size=600`, restartOfctl(t, "dump-meters", restartBridge))
	}
	// The IDs of the deleted groups can be reused.
	run.installService(t, 4)
	checkTraffic(t, "after ID reuse", 2, 3, 4)
	run.crash(t)
}

// TestAgentCrashLoop verifies that groups do not accumulate when the Agent crashes repeatedly before
// stale flows can be deleted, in which case all the runs use the same round number.
func TestAgentCrashLoop(t *testing.T) {
	setupRestartTest(t)
	run := startAgentRun(t, 1, 0)
	run.installAll(t)
	require.NoError(t, run.DeleteStaleFlows())
	run.crash(t)
	const numGroups = numLoggingGroups + 2
	for i := range 8 {
		run = startAgentRun(t, 2, 1)
		run.installPolicies(t)
		if i%2 == 0 {
			run.installService(t, 1)
		}
		// These are at most the groups of the first run, those of this run, and those of the
		// previous run if OVS had not deleted its flows yet when groups were listed.
		assert.LessOrEqual(t, len(dumpGroupIDs(t)), 3*numGroups, "Groups accumulate after %d crashes", i)
		run.crash(t)
	}
	run = startAgentRun(t, 2, 1)
	run.installAll(t)
	require.NoError(t, run.DeleteStaleFlows())
	checkTraffic(t, "after crash loop", 1, 2)
	run.checkOnlyRun(t, 1, 2)
	run.crash(t)
}

// TestAgentRestartReplay verifies that an OVS reconnection before stale flows are deleted neither
// disrupts the flows from the previous round, nor affects their deletion.
func TestAgentRestartReplay(t *testing.T) {
	setup := func(t *testing.T) *agentRun {
		setupRestartTest(t)
		run := startAgentRun(t, 1, 0)
		run.installAll(t)
		require.NoError(t, run.DeleteStaleFlows())
		run.crash(t)
		// The Agent has not installed all its flows yet when it reconnects.
		run = startAgentRun(t, 2, 1)
		run.installPolicies(t)
		run.installService(t, 2)
		run.installEgressQoS(t, 2, 100)
		return run
	}
	finish := func(t *testing.T, run *agentRun) {
		run.installService(t, 1)
		run.installEgressQoS(t, 1, 100)
		require.NoError(t, run.DeleteStaleFlows())
		checkTraffic(t, "stale flows are deleted", 1, 2)
		run.checkOnlyRun(t, 1, 2)
		run.crash(t)
	}

	t.Run("OVS did not restart", func(t *testing.T) {
		run := setup(t)
		requireNoFlowDeletion(t, restartBridge, func() {
			// The second replay is what happens when the first one fails.
			require.NoError(t, run.ReplayFlows())
			require.NoError(t, run.ReplayFlows())
		})
		// Service 1 is still handled by the flow and the group from the previous round.
		checkTraffic(t, "after replay", 1, 2)
		finish(t, run)
	})

	t.Run("OVS restarted", func(t *testing.T) {
		run := setup(t)
		// Everything is lost, including the stale groups and meters.
		restartOfctl(t, "del-flows", restartBridge)
		restartOfctl(t, "del-groups", restartBridge)
		if ofClient.OVSMetersAreSupported() {
			restartOfctl(t, "del-meters", restartBridge)
		}
		require.NoError(t, run.ReplayFlows())
		checkTraffic(t, "after replay", 2)
		finish(t, run)
	})
}

// TestAgentRestartLargeGroups verifies that the Agent can restart regardless of the size of existing
// groups. OVS cannot report the description of a group with more than around 1000 buckets, nor its
// statistics when it has more than 4092 buckets.
func TestAgentRestartLargeGroups(t *testing.T) {
	for _, tc := range []struct {
		numBuckets int
		// preserved is false if existing groups cannot be listed, in which case they are deleted. It
		// is nil if this depends on the order in which OVS reports the groups.
		preserved *bool
	}{
		{1500, ptr.To(true)},
		{4092, ptr.To(true)},
		// ovs-ofctl reports no error if this group is the last one, but its ID is missing.
		{4094, ptr.To(false)},
		{4200, nil},
	} {
		t.Run(fmt.Sprintf("%d buckets", tc.numBuckets), func(t *testing.T) {
			setupRestartTest(t)
			run := startAgentRun(t, 1, 0)
			run.installAll(t)
			run.installServiceWithEndpoints(t, 100, largeEndpoints(tc.numBuckets))
			run.crash(t)

			deletions := flowDeletions(t, restartBridge, func() {
				run = startAgentRun(t, 2, 1)
			})
			if tc.preserved != nil {
				assert.Equal(t, *tc.preserved, len(deletions) == 0, "Unexpected flow deletions: %v", deletions)
			}
			if len(deletions) == 0 {
				checkTraffic(t, "Agent is initialized", 1, 2)
			}
			run.installAll(t)
			checkTraffic(t, "everything is installed", 1, 2)
			require.NoError(t, run.DeleteStaleFlows())
			checkTraffic(t, "stale flows are deleted", 1, 2)
			run.checkOnlyRun(t, 1, 2)
			run.crash(t)
		})
	}
}

// TestDumpGroupRefCountsLargeGroup verifies that DumpGroupRefCounts never omits a group silently. A
// group is the only one in this test, hence the last one in the reply from OVS: this is when ovs-ofctl
// may succeed even if it cannot decode the reply.
func TestDumpGroupRefCountsLargeGroup(t *testing.T) {
	setupRestartTest(t)
	run := startAgentRun(t, 1, 0)
	defer run.crash(t)
	for i, tc := range []struct {
		numBuckets  int
		expectError bool
	}{
		{4092, false},
		{4093, true},
		{4094, true},
		{4095, true},
		{4096, false},
	} {
		t.Run(fmt.Sprintf("%d buckets", tc.numBuckets), func(t *testing.T) {
			restartOfctl(t, "del-groups", restartBridge)
			run.installServiceWithEndpoints(t, 100+i, largeEndpoints(tc.numBuckets))
			refCounts, err := restartOVSCtl.DumpGroupRefCounts()
			if tc.expectError {
				assert.ErrorContains(t, err, "failed to dump group stats")
				return
			}
			require.NoError(t, err)
			groupID := run.serviceGroups[len(run.serviceGroups)-1]
			assert.Equal(t, map[uint32]uint32{groupID: 1}, refCounts)
		})
	}
}
