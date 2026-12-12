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

package antreanodeconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	cgtesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	clientset "antrea.io/antrea/v2/pkg/client/clientset/versioned"
	fakeclient "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	nodeconfigutil "antrea.io/antrea/v2/pkg/util/antreanodeconfig"
)

const readyConditionType = string(crdv1alpha1.AntreaNodeConfigConditionReady)

func statusFixture(now time.Time) (*crdv1alpha1.AntreaNodeConfig, *corev1.Node, *crdv1beta1.AntreaNodeConfigStatus) {
	cfg := &crdv1alpha1.AntreaNodeConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", UID: "config-uid", Generation: 2, CreationTimestamp: metav1.NewTime(now)},
		Spec:       crdv1alpha1.AntreaNodeConfigSpec{NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "one"}}},
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node", UID: "node-uid", Labels: map[string]string{"pool": "one"}}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
	report := &crdv1beta1.AntreaNodeConfigStatus{
		Name: cfg.Name, UID: cfg.UID,
		Conditions: []metav1.Condition{{Type: readyConditionType, Status: metav1.ConditionTrue, Reason: "Reconciled", ObservedGeneration: cfg.Generation, LastTransitionTime: metav1.NewTime(now)}},
	}
	return cfg, node, report
}

func statusInfo(node *corev1.Node, report *crdv1beta1.AntreaNodeConfigStatus) *crdv1beta1.AntreaAgentInfo {
	return &crdv1beta1.AntreaAgentInfo{
		ObjectMeta:       metav1.ObjectMeta{Name: node.Name},
		NodeRef:          corev1.ObjectReference{Kind: "Node", Name: node.Name, UID: node.UID},
		AgentConditions:  []crdv1beta1.AgentCondition{{Type: crdv1beta1.AgentHealthy, Status: corev1.ConditionTrue, LastHeartbeatTime: report.Conditions[0].LastTransitionTime}},
		AntreaNodeConfig: report,
	}
}

func TestCalculateStatus(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name        string
		change      func(*crdv1alpha1.AntreaNodeConfig, *corev1.Node, *crdv1beta1.AntreaAgentInfo)
		wantStatus  metav1.ConditionStatus
		wantReason  string
		wantMessage string
		realized    int32
	}{
		{name: "realized", wantStatus: metav1.ConditionTrue, wantReason: "Reconciled", wantMessage: "Configuration has been realized on all selected Nodes", realized: 1},
		{name: "missing report", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig = nil
		}, wantStatus: metav1.ConditionUnknown, wantReason: "ReportUnavailable"},
		{name: "legacy agent without report or node UID", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig = nil
			info.NodeRef.UID = ""
		}, wantStatus: metav1.ConditionUnknown, wantReason: "ReportUnavailable"},
		{name: "missing report with expired heartbeat", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig = nil
			info.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now.Add(-4 * time.Minute))
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "missing report from recreated node", change: func(_ *crdv1alpha1.AntreaNodeConfig, node *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig = nil
			node.UID = "new-node"
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "missing report from offline node", change: func(_ *crdv1alpha1.AntreaNodeConfig, node *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig = nil
			node.Status.Conditions[0].Status = corev1.ConditionFalse
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "report without node UID", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.NodeRef.UID = ""
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "old generation", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig.Conditions[0].ObservedGeneration--
		}, wantStatus: metav1.ConditionUnknown, wantReason: "GenerationNotObserved"},
		{name: "generation not reported", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig.Conditions[0].ObservedGeneration = 0
		}, wantStatus: metav1.ConditionUnknown, wantReason: "GenerationNotObserved"},
		{name: "recreated configuration", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig.UID = "previous-uid"
		}, wantStatus: metav1.ConditionUnknown, wantReason: "GenerationNotObserved"},
		{name: "recreated node", change: func(_ *crdv1alpha1.AntreaNodeConfig, n *corev1.Node, _ *crdv1beta1.AntreaAgentInfo) {
			n.UID = "new-node"
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "expired heartbeat", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now.Add(-4 * time.Minute))
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "future heartbeat", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now.Add(2 * time.Minute))
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "missing heartbeat", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AgentConditions = nil
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "node offline", change: func(_ *crdv1alpha1.AntreaNodeConfig, n *corev1.Node, _ *crdv1beta1.AntreaAgentInfo) {
			n.Status.Conditions[0].Status = corev1.ConditionFalse
		}, wantStatus: metav1.ConditionUnknown, wantReason: "AgentUnavailable"},
		{name: "missing condition", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig.Conditions = nil
		}, wantStatus: metav1.ConditionUnknown, wantReason: "ConfigurationUnavailable"},
		{name: "feature failure", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig.Conditions[0].Status = metav1.ConditionFalse
			info.AntreaNodeConfig.Conditions[0].Reason = "SecondaryNetworkNotReady"
		}, wantStatus: metav1.ConditionFalse, wantReason: "SecondaryNetworkNotReady", wantMessage: "Secondary network configuration is not ready; check secondaryNetwork conditions in the selected Nodes' AntreaAgentInfo resources"},
		{name: "waiting for feature", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig.Conditions[0].Status = metav1.ConditionUnknown
			info.AntreaNodeConfig.Conditions[0].Reason = "WaitingForSecondaryNetworkStatus"
		}, wantStatus: metav1.ConditionUnknown, wantReason: "WaitingForSecondaryNetworkStatus"},
		{name: "static override", change: func(_ *crdv1alpha1.AntreaNodeConfig, _ *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			info.AntreaNodeConfig.Conditions[0].Status = metav1.ConditionFalse
			info.AntreaNodeConfig.Conditions[0].Reason = "OverriddenByStaticConfig"
		}, wantStatus: metav1.ConditionFalse, wantReason: "OverriddenByStaticConfig"},
		{name: "windows node by label", change: func(_ *crdv1alpha1.AntreaNodeConfig, n *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			n.Labels[corev1.LabelOSStable] = "windows"
			info.AntreaNodeConfig = nil
		}, wantStatus: metav1.ConditionFalse, wantReason: "UnsupportedNode", wantMessage: "AntreaNodeConfig is not supported on Windows Nodes"},
		{name: "windows node by nodeInfo", change: func(_ *crdv1alpha1.AntreaNodeConfig, n *corev1.Node, info *crdv1beta1.AntreaAgentInfo) {
			n.Status.NodeInfo.OperatingSystem = "windows"
			info.AntreaNodeConfig = nil
		}, wantStatus: metav1.ConditionFalse, wantReason: "UnsupportedNode", wantMessage: "AntreaNodeConfig is not supported on Windows Nodes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, node, report := statusFixture(now)
			info := statusInfo(node, report)
			if tt.change != nil {
				tt.change(cfg, node, info)
			}
			cfg.Status.Conditions = []metav1.Condition{{
				Type: readyConditionType, Status: tt.wantStatus, Reason: tt.wantReason,
				Message: "previous aggregate message", LastTransitionTime: metav1.NewTime(now.Add(-time.Hour)),
			}}
			nodes := []*corev1.Node{node}
			status := calculateStatus(cfg, nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg}), nodes, map[string]*crdv1beta1.AntreaAgentInfo{node.Name: info}, now)
			ready := meta.FindStatusCondition(status.Conditions, "Ready")
			require.NotNil(t, ready)
			assert.Equal(t, tt.wantStatus, ready.Status)
			assert.Equal(t, tt.wantReason, ready.Reason)
			assert.Equal(t, tt.wantMessage, ready.Message)
			assert.Equal(t, tt.realized, status.RealizedNodes)
			assert.Equal(t, int32(1), status.DesiredNodes)
			assert.Equal(t, cfg.Generation, ready.ObservedGeneration)
		})
	}
}

func TestCurrentMembershipAndPrecedence(t *testing.T) {
	now := time.Now()
	cfg, node, report := statusFixture(now)
	shadowed := node.DeepCopy()
	shadowed.Name, shadowed.UID = "shadowed", "shadowed-uid"
	shadowed.Labels = map[string]string{"pool": "one", "older": "true"}
	older := cfg.DeepCopy()
	older.Name, older.UID = "older", "older-uid"
	older.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
	older.Spec.NodeSelector.MatchLabels = map[string]string{"older": "true"}
	unrelated := node.DeepCopy()
	unrelated.Name, unrelated.UID, unrelated.Labels = "unrelated", "unrelated-uid", map[string]string{"pool": "other"}
	nodes := []*corev1.Node{node, shadowed, unrelated}
	configs := []*crdv1alpha1.AntreaNodeConfig{cfg, older}
	infos := map[string]*crdv1beta1.AntreaAgentInfo{node.Name: statusInfo(node, report)}
	status := calculateStatus(cfg, nodeconfigutil.SelectConfigs(nodes, configs), nodes, infos, now)
	require.Len(t, status.Conditions, 1)
	assert.Equal(t, int32(1), status.DesiredNodes, "Only effective current members form the denominator")
	assert.Equal(t, int32(1), status.RealizedNodes)
	assert.True(t, meta.IsStatusConditionTrue(status.Conditions, readyConditionType))
	cfg.Status = status
	node.Labels = map[string]string{"pool": "other"}
	status = calculateStatus(cfg, nodeconfigutil.SelectConfigs(nodes, configs), nodes, infos, now)
	assert.Zero(t, status.DesiredNodes)
	assert.Zero(t, status.RealizedNodes)
	assert.Equal(t, "ConfigurationNotSelected", meta.FindStatusCondition(status.Conditions, readyConditionType).Reason)
	assert.Empty(t, meta.FindStatusCondition(status.Conditions, readyConditionType).Message)
	shadowed.Labels = map[string]string{"pool": "other"}
	status = calculateStatus(cfg, nodeconfigutil.SelectConfigs(nodes, configs), nodes, infos, now)
	assert.Equal(t, "NoMatchingNodes", meta.FindStatusCondition(status.Conditions, readyConditionType).Reason)
	assert.Empty(t, meta.FindStatusCondition(status.Conditions, readyConditionType).Message)
	status = calculateStatus(cfg, nil, nil, infos, now)
	assert.Zero(t, status.DesiredNodes, "Removed Nodes do not remain in the denominator")
	assert.Zero(t, status.RealizedNodes)
}

func TestInvalidSelector(t *testing.T) {
	now := time.Now()
	cfg, node, report := statusFixture(now)
	cfg.Spec.NodeSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "key", Operator: metav1.LabelSelectorOpIn}}
	nodes := []*corev1.Node{node}
	status := calculateStatus(cfg, nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg}), nodes, map[string]*crdv1beta1.AntreaAgentInfo{node.Name: statusInfo(node, report)}, now)
	assert.Zero(t, status.DesiredNodes)
	assert.True(t, meta.IsStatusConditionFalse(status.Conditions, readyConditionType))
	assert.Equal(t, "InvalidNodeSelector", meta.FindStatusCondition(status.Conditions, readyConditionType).Reason)
	assert.Empty(t, meta.FindStatusCondition(status.Conditions, readyConditionType).Message)
}

func TestRetainedEmptyConfiguration(t *testing.T) {
	now := time.Now()
	cfg, node, report := statusFixture(now)
	cfg.Spec.SecondaryNetwork = &crdv1alpha1.SecondaryNetworkConfig{}
	cfg.Generation++
	nodes := []*corev1.Node{node}
	selected := nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg})
	infos := map[string]*crdv1beta1.AntreaAgentInfo{node.Name: statusInfo(node, report)}
	status := calculateStatus(cfg, selected, nodes, infos, now)
	assert.Equal(t, "GenerationNotObserved", meta.FindStatusCondition(status.Conditions, readyConditionType).Reason)
	report.Conditions[0].ObservedGeneration = cfg.Generation
	report.Conditions[0].Status, report.Conditions[0].Reason = metav1.ConditionFalse, "BridgeInUse"

	status = calculateStatus(cfg, selected, nodes, infos, now)
	assert.Equal(t, "BridgeInUse", meta.FindStatusCondition(status.Conditions, readyConditionType).Reason)
	assert.Zero(t, status.RealizedNodes)
	report.Conditions[0].Status, report.Conditions[0].Reason = metav1.ConditionTrue, "Reconciled"

	status = calculateStatus(cfg, selected, nodes, infos, now)
	assert.Equal(t, int32(1), status.DesiredNodes)
	assert.Equal(t, int32(1), status.RealizedNodes)
	assert.True(t, meta.IsStatusConditionTrue(status.Conditions, readyConditionType))
}

func TestDeterministicRepresentative(t *testing.T) {
	now := time.Now()
	cfg, base, report := statusFixture(now)
	var nodes []*corev1.Node
	infos := make(map[string]*crdv1beta1.AntreaAgentInfo)
	for i, name := range []string{"a-unknown", "b-draining", "c-failed", "d-ready"} {
		node := base.DeepCopy()
		node.Name, node.UID = name, types.UID(name)
		nodes = append(nodes, node)
		if i == 0 {
			continue
		}
		r := report.DeepCopy()
		if i < 3 {
			r.Conditions[0].Status = metav1.ConditionFalse
			r.Conditions[0].Reason = "BridgeInUse"
			if i == 2 {
				r.Conditions[0].Reason = "ReconcileFailed"
			}
			r.Conditions[0].Message = strings.Repeat("bridge error ", 100)
		}
		infos[name] = statusInfo(node, r)
	}
	selected := nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg})
	expected := calculateStatus(cfg, selected, nodes, infos, now)
	assert.Equal(t, int32(4), expected.DesiredNodes)
	assert.Equal(t, int32(1), expected.RealizedNodes)
	ready := meta.FindStatusCondition(expected.Conditions, readyConditionType)
	assert.Equal(t, "BridgeInUse", ready.Reason, "False outranks Unknown, then the first Node by name supplies the reason")
	assert.Empty(t, ready.Message)
	for range len(nodes) {
		assert.Equal(t, expected, calculateStatus(cfg, selected, nodes, infos, now))
		slices.Reverse(nodes)
		assert.Equal(t, expected, calculateStatus(cfg, selected, nodes, infos, now))
		slices.Reverse(nodes)
		nodes = append(nodes[1:], nodes[0])
	}
}

func TestStatusSizeWithFiveThousandNodes(t *testing.T) {
	now := time.Now()
	cfg, node, _ := statusFixture(now)
	cfg.Status.Conditions = []metav1.Condition{{Type: "Obsolete", Status: metav1.ConditionTrue, Reason: "OldStatus", Message: strings.Repeat("old status ", 1000)}}
	nodes := make([]*corev1.Node, 5000)
	for i := range nodes {
		n := node.DeepCopy()
		n.Name, n.UID = fmt.Sprintf("node-%04d", i), types.UID(fmt.Sprintf("uid-%04d", i))
		nodes[i] = n
	}
	selected := nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg})
	status := calculateStatus(cfg, selected, nodes, nil, now)
	assert.Equal(t, int32(5000), status.DesiredNodes)
	assert.Zero(t, status.RealizedNodes)
	require.Len(t, status.Conditions, 1)
	encoded, err := json.Marshal(status)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &fields))
	assert.ElementsMatch(t, []string{"observedGeneration", "desiredNodes", "realizedNodes", "conditions"}, slices.Collect(maps.Keys(fields)))
	one, err := json.Marshal(calculateStatus(cfg, selected, nodes[:1], nil, now))
	require.NoError(t, err)
	assert.Equal(t, len(one)+3, len(encoded), "Status grows only by the decimal digits of the count")
}

func TestStatusControllerUsesOnlyStatusWrites(t *testing.T) {
	now := time.Now()
	cfg, node, report := statusFixture(now)
	cfg.Finalizers = []string{"example.com/unrelated"}
	original := cfg.DeepCopy()
	info := statusInfo(node, report)
	client := fakeclient.NewSimpleClientset(cfg, info)
	coreClient := k8sfake.NewSimpleClientset(node)
	factory := crdinformers.NewSharedInformerFactory(client, 0)
	kfactory := informers.NewSharedInformerFactory(coreClient, 0)
	ancInformer, infoInformer, nodeInformer := factory.Crd().V1alpha1().AntreaNodeConfigs(), factory.Crd().V1beta1().AntreaAgentInfos(), kfactory.Core().V1().Nodes()
	c := NewStatusController(client, ancInformer, infoInformer, nodeInformer)
	t.Cleanup(c.queue.ShutDown)
	require.NoError(t, ancInformer.Informer().GetStore().Add(cfg))
	require.NoError(t, infoInformer.Informer().GetStore().Add(info))
	require.NoError(t, nodeInformer.Informer().GetStore().Add(node))
	client.PrependReactor("*", "*", func(action cgtesting.Action) (bool, runtime.Object, error) {
		if action.GetVerb() != "update" || action.GetSubresource() != "status" {
			return true, nil, fmt.Errorf("unexpected API operation %s %s", action.GetVerb(), action.GetResource().Resource)
		}
		return false, nil, nil
	})
	require.NoError(t, c.syncStatus(context.Background(), cfg.Name))
	require.Len(t, client.Actions(), 1)
	updated := client.Actions()[0].(cgtesting.UpdateAction).GetObject().(*crdv1alpha1.AntreaNodeConfig)
	assert.Equal(t, original.ObjectMeta, updated.ObjectMeta, "Status observation must not mutate metadata or add finalizers")
	assert.True(t, meta.IsStatusConditionTrue(updated.Status.Conditions, readyConditionType))
	require.NoError(t, ancInformer.Informer().GetStore().Update(updated))
	require.NoError(t, c.syncStatus(context.Background(), cfg.Name))
	require.Len(t, client.Actions(), 1, "An unchanged summary must not be written")
	require.NoError(t, infoInformer.Informer().GetStore().Delete(info))
	require.NoError(t, c.syncStatus(context.Background(), cfg.Name))
	require.Len(t, client.Actions(), 2)
	updated = client.Actions()[1].(cgtesting.UpdateAction).GetObject().(*crdv1alpha1.AntreaNodeConfig)
	assert.Equal(t, metav1.ConditionUnknown, meta.FindStatusCondition(updated.Status.Conditions, readyConditionType).Status)
	assert.Equal(t, original.ObjectMeta, cfg.ObjectMeta, "Cached objects must remain immutable")
	assert.Empty(t, coreClient.Actions(), "Aggregation must not read Nodes from the live API")
}

func TestReportHeartbeatFiltering(t *testing.T) {
	now := time.Now()
	_, node, report := statusFixture(now)
	before := statusInfo(node, report)
	after := before.DeepCopy()
	after.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now.Add(time.Minute))
	assert.False(t, reportNeedsSync(before, after, now.Add(time.Minute)))
	futureHeartbeat := before.DeepCopy()
	futureHeartbeat.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now.Add(2 * time.Minute))
	recoveredHeartbeat := futureHeartbeat.DeepCopy()
	recoveredHeartbeat.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now)
	assert.True(t, reportNeedsSync(futureHeartbeat, recoveredHeartbeat, now),
		"Recovery from a future-skewed heartbeat must refresh readiness promptly")
	for _, tt := range []struct {
		name   string
		change func(*crdv1beta1.AntreaAgentInfo)
	}{
		{name: "feature omitted", change: func(info *crdv1beta1.AntreaAgentInfo) { info.AntreaNodeConfig = nil }},
		{name: "ready omitted", change: func(info *crdv1beta1.AntreaAgentInfo) { info.AntreaNodeConfig.Conditions = nil }},
		{name: "feature generation", change: func(info *crdv1beta1.AntreaAgentInfo) { info.AntreaNodeConfig.Conditions[0].ObservedGeneration++ }},
		{name: "common identity", change: func(info *crdv1beta1.AntreaAgentInfo) { info.AntreaNodeConfig.UID = "new-config" }},
		{name: "node identity", change: func(info *crdv1beta1.AntreaAgentInfo) { info.NodeRef.UID = "new-node" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := before.DeepCopy()
			tt.change(changed)
			assert.True(t, reportNeedsSync(before, changed, now))
		})
	}
	before.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now.Add(-4 * time.Minute))
	assert.True(t, reportNeedsSync(before, after, now), "Recovery from a stale report must refresh readiness promptly")
	stillStale := before.DeepCopy()
	stillStale.LocalPodNum = 5
	assert.False(t, reportNeedsSync(before, stillStale, now), "Unrelated updates while still stale must not trigger sync")
	fresh := statusInfo(node, report)
	expired := fresh.DeepCopy()
	expired.AgentConditions[0].LastHeartbeatTime = metav1.NewTime(now.Add(-4 * time.Minute))
	assert.True(t, reportNeedsSync(fresh, expired, now), "Fresh-to-expired heartbeat transition must trigger sync")
	missingHeartbeat := fresh.DeepCopy()
	missingHeartbeat.AgentConditions = nil
	assert.True(t, reportNeedsSync(fresh, missingHeartbeat, now), "Fresh-to-missing heartbeat transition must trigger sync")
	assert.True(t, reportNeedsSync(before, nil, now))
	assert.True(t, reportNeedsSync(nil, after, now))
	assert.False(t, reportNeedsSync(nil, nil, now))
}

func TestClampConditionReason(t *testing.T) {
	now := time.Now()
	cfg, node, report := statusFixture(now)
	report.Conditions[0].Status = metav1.ConditionFalse
	report.Conditions[0].Reason = strings.Repeat("Reason", 40)
	nodes := []*corev1.Node{node}
	status := calculateStatus(cfg, nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg}), nodes, map[string]*crdv1beta1.AntreaAgentInfo{node.Name: statusInfo(node, report)}, now)
	ready := meta.FindStatusCondition(status.Conditions, readyConditionType)
	require.NotNil(t, ready)
	assert.LessOrEqual(t, len(ready.Reason), maxConditionReasonLength)

	multiByte := strings.Repeat("é", 100)
	clamped := clampConditionReason(multiByte)
	assert.LessOrEqual(t, len(clamped), maxConditionReasonLength)
	assert.Equal(t, strings.Repeat("é", 64), clamped)
}

func TestStatusControllerShutdownCancelsRequests(t *testing.T) {
	started := make(chan string, 1)
	canceled := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("Read update request: %v", err)
			return
		}
		started <- r.Method + " " + r.URL.Path
		<-r.Context().Done()
		canceled <- struct{}{}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(server.CloseClientConnections)
	client, err := clientset.NewForConfig(&rest.Config{Host: server.URL})
	require.NoError(t, err)
	cfg, _, _ := statusFixture(time.Now())
	factory := crdinformers.NewSharedInformerFactory(fakeclient.NewSimpleClientset(), 0)
	kfactory := informers.NewSharedInformerFactory(k8sfake.NewSimpleClientset(), 0)
	ancInformer := factory.Crd().V1alpha1().AntreaNodeConfigs()
	c := NewStatusController(client, ancInformer, factory.Crd().V1beta1().AntreaAgentInfos(), kfactory.Core().V1().Nodes())
	require.NoError(t, ancInformer.Informer().GetStore().Add(cfg))
	c.synced = []cache.InformerSynced{func() bool { return true }}
	stopCh := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	})
	done := make(chan struct{})
	go func() { c.Run(stopCh); close(done) }()
	select {
	case request := <-started:
		assert.Equal(t, "PUT /apis/crd.antrea.io/v1alpha1/antreanodeconfigs/"+cfg.Name+"/status", request)
	case <-time.After(5 * time.Second):
		t.Fatal("Controller did not start the status request")
	}
	close(stopCh)
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("Controller shutdown did not cancel the in-flight status request")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Controller did not stop")
	}
	assert.Zero(t, c.queue.NumRequeues(cfg.Name), "Shutdown must not retry canceled requests")
}

func TestAgentInfoEventsRouteCurrentMembership(t *testing.T) {
	for _, tt := range []struct {
		name      string
		initial   bool
		nilBefore bool
		remove    bool
		nilAfter  bool
		newName   string
	}{
		{name: "add missing report", nilAfter: true},
		{name: "add obsolete identity", newName: "obsolete"},
		{name: "clear report", initial: true, nilAfter: true},
		{name: "replace report", initial: true, newName: "replacement"},
		{name: "delete report", initial: true, remove: true},
		{name: "delete missing report", initial: true, nilBefore: true, remove: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, node, report := statusFixture(time.Now())
			shadowed := cfg.DeepCopy()
			shadowed.Name, shadowed.UID = "shadowed", "shadowed-uid"
			shadowed.CreationTimestamp = metav1.NewTime(cfg.CreationTimestamp.Add(time.Hour))
			client := fakeclient.NewSimpleClientset()
			factory := crdinformers.NewSharedInformerFactory(client, 0)
			kfactory := informers.NewSharedInformerFactory(k8sfake.NewSimpleClientset(), 0)
			ancInformer, infoInformer, nodeInformer := factory.Crd().V1alpha1().AntreaNodeConfigs(), factory.Crd().V1beta1().AntreaAgentInfos(), kfactory.Core().V1().Nodes()
			c := NewStatusController(client, ancInformer, infoInformer, nodeInformer)
			t.Cleanup(c.queue.ShutDown)
			require.NoError(t, ancInformer.Informer().GetStore().Add(cfg))
			require.NoError(t, ancInformer.Informer().GetStore().Add(shadowed))
			require.NoError(t, nodeInformer.Informer().GetStore().Add(node))
			// Only the AgentInfo informer runs. There are no unrelated initial
			// Node or configuration events which could hide a routing failure.
			stop := make(chan struct{})
			t.Cleanup(func() { close(stop) })
			go infoInformer.Informer().Run(stop)
			require.True(t, cache.WaitForCacheSync(stop, infoInformer.Informer().HasSynced))
			info := &crdv1beta1.AntreaAgentInfo{ObjectMeta: metav1.ObjectMeta{Name: node.Name}, AntreaNodeConfig: report.DeepCopy()}
			info.AntreaNodeConfig.Name, info.AntreaNodeConfig.UID = "previous", "previous-config-uid"
			if tt.initial {
				if tt.nilBefore {
					info.AntreaNodeConfig = nil
				}
				_, err := client.CrdV1beta1().AntreaAgentInfos().Create(context.Background(), info, metav1.CreateOptions{})
				require.NoError(t, err)
				want := []string{cfg.Name}
				if !tt.nilBefore {
					want = append(want, "previous")
				}
				assertQueued(t, c, want)
			}
			want := []string{cfg.Name}
			if tt.remove {
				require.NoError(t, client.CrdV1beta1().AntreaAgentInfos().Delete(context.Background(), info.Name, metav1.DeleteOptions{}))
				if !tt.nilBefore {
					want = append(want, "previous")
				}
			} else {
				if tt.nilAfter {
					info.AntreaNodeConfig = nil
				} else {
					info.AntreaNodeConfig.Name = tt.newName
					want = append(want, tt.newName)
				}
				if tt.initial {
					_, err := client.CrdV1beta1().AntreaAgentInfos().Update(context.Background(), info, metav1.UpdateOptions{})
					require.NoError(t, err)
					want = append(want, "previous")
				} else {
					_, err := client.CrdV1beta1().AntreaAgentInfos().Create(context.Background(), info, metav1.CreateOptions{})
					require.NoError(t, err)
				}
			}
			assertQueued(t, c, want)
		})
	}
}

func assertQueued(t *testing.T, c *StatusController, want []string) {
	t.Helper()
	require.Eventually(t, func() bool { return c.queue.Len() >= len(want) }, 5*time.Second, time.Millisecond,
		"Report event did not promptly enqueue current matching configurations")
	var got []string
	for c.queue.Len() > 0 {
		key, shutdown := c.queue.Get()
		require.False(t, shutdown)
		got = append(got, key)
		c.queue.Done(key)
	}
	assert.ElementsMatch(t, want, got)
}

func TestNodeEventsInvalidateCurrentMembership(t *testing.T) {
	cfg, node, _ := statusFixture(time.Now())
	other := cfg.DeepCopy()
	other.Name, other.UID = "other", "other-uid"
	other.Spec.NodeSelector.MatchLabels = map[string]string{"pool": "other"}
	client := fakeclient.NewSimpleClientset()
	coreClient := k8sfake.NewSimpleClientset()
	factory := crdinformers.NewSharedInformerFactory(client, 0)
	kfactory := informers.NewSharedInformerFactory(coreClient, 0)
	ancInformer, nodeInformer := factory.Crd().V1alpha1().AntreaNodeConfigs(), kfactory.Core().V1().Nodes()
	c := NewStatusController(client, ancInformer, factory.Crd().V1beta1().AntreaAgentInfos(), nodeInformer)
	t.Cleanup(c.queue.ShutDown)
	require.NoError(t, ancInformer.Informer().GetStore().Add(cfg))
	require.NoError(t, ancInformer.Informer().GetStore().Add(other))
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go nodeInformer.Informer().Run(stop)
	require.True(t, cache.WaitForCacheSync(stop, nodeInformer.Informer().HasSynced))
	_, err := coreClient.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{})
	require.NoError(t, err)
	assertQueued(t, c, []string{cfg.Name, other.Name})
	version := c.selectionVersion.Load()
	node.Status.Conditions[0].Status = corev1.ConditionFalse
	_, err = coreClient.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{})
	require.NoError(t, err)
	assertQueued(t, c, []string{cfg.Name})
	assert.Equal(t, version, c.selectionVersion.Load(), "Node readiness must not invalidate selection")
	node.Status.NodeInfo.OperatingSystem = "windows"
	_, err = coreClient.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{})
	require.NoError(t, err)
	assertQueued(t, c, []string{cfg.Name})
	assert.Equal(t, version, c.selectionVersion.Load(), "Node OS update must not invalidate selection")
	node.Labels["pool"] = "other"
	_, err = coreClient.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{})
	require.NoError(t, err)
	assertQueued(t, c, []string{cfg.Name, other.Name})
	assert.Greater(t, c.selectionVersion.Load(), version)
	version = c.selectionVersion.Load()
	require.NoError(t, coreClient.CoreV1().Nodes().Delete(context.Background(), node.Name, metav1.DeleteOptions{}))
	assertQueued(t, c, []string{cfg.Name, other.Name})
	assert.Greater(t, c.selectionVersion.Load(), version)
}

func TestCalculateStatusMixedPlatformNodes(t *testing.T) {
	now := time.Now()
	cfg, linuxNode, report := statusFixture(now)
	linuxNode.Name, linuxNode.UID = "linux-node", "linux-uid"
	linuxNode.Labels[corev1.LabelOSStable] = "linux"

	winNode := linuxNode.DeepCopy()
	winNode.Name, winNode.UID = "windows-node", "windows-uid"
	winNode.Labels = map[string]string{"pool": "one", corev1.LabelOSStable: "windows"}
	winInfo := statusInfo(winNode, report)
	winInfo.AntreaNodeConfig = nil

	nodes := []*corev1.Node{linuxNode, winNode}
	selected := nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg})

	// Healthy Linux Node realized + healthy Windows Node without ANC report.
	infos := map[string]*crdv1beta1.AntreaAgentInfo{
		linuxNode.Name: statusInfo(linuxNode, report),
		winNode.Name:   winInfo,
	}
	status := calculateStatus(cfg, selected, nodes, infos, now)
	assert.Equal(t, int32(2), status.DesiredNodes)
	assert.Equal(t, int32(1), status.RealizedNodes)
	ready := meta.FindStatusCondition(status.Conditions, readyConditionType)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionFalse, ready.Status)
	assert.Equal(t, "UnsupportedNode", ready.Reason)
	assert.Equal(t, "AntreaNodeConfig is not supported on Windows Nodes", ready.Message)

	// Missing Linux report (Unknown) + Windows Node (False) -> False/UnsupportedNode wins.
	status = calculateStatus(cfg, selected, nodes, map[string]*crdv1beta1.AntreaAgentInfo{winNode.Name: winInfo}, now)
	assert.Equal(t, int32(2), status.DesiredNodes)
	assert.Zero(t, status.RealizedNodes)
	ready = meta.FindStatusCondition(status.Conditions, readyConditionType)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionFalse, ready.Status)
	assert.Equal(t, "UnsupportedNode", ready.Reason)
}

func TestDeletingConfiguration(t *testing.T) {
	now := time.Now()
	cfg, node, _ := statusFixture(now)
	cfg.DeletionTimestamp = &metav1.Time{Time: now}
	nodes := []*corev1.Node{node}
	status := calculateStatus(cfg, nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg}), nodes, nil, now)
	assert.Zero(t, status.DesiredNodes)
	assert.Zero(t, status.RealizedNodes)
	ready := meta.FindStatusCondition(status.Conditions, readyConditionType)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionFalse, ready.Status)
	assert.Equal(t, "Deleting", ready.Reason)
}

func TestSelectionCacheBeforeNodeEvent(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprintf("replace=%t", replace), func(t *testing.T) {
			cfg, node, report := statusFixture(time.Now())
			client := fakeclient.NewSimpleClientset(cfg)
			factory := crdinformers.NewSharedInformerFactory(client, 0)
			kfactory := informers.NewSharedInformerFactory(k8sfake.NewSimpleClientset(), 0)
			ancInformer, infoInformer, nodeInformer := factory.Crd().V1alpha1().AntreaNodeConfigs(), factory.Crd().V1beta1().AntreaAgentInfos(), kfactory.Core().V1().Nodes()
			c := NewStatusController(client, ancInformer, infoInformer, nodeInformer)
			t.Cleanup(c.queue.ShutDown)
			require.NoError(t, ancInformer.Informer().GetStore().Add(cfg))
			if replace {
				previous := node.DeepCopy()
				previous.UID = "previous-node"
				require.NoError(t, nodeInformer.Informer().GetStore().Add(previous))
			}
			require.NoError(t, c.syncStatus(context.Background(), cfg.Name))
			// Update the store without delivering a Node event, reproducing the
			// informer window before its handler invalidates the selection cache.
			require.NoError(t, nodeInformer.Informer().GetStore().Update(node))
			require.NoError(t, infoInformer.Informer().GetStore().Add(statusInfo(node, report)))
			version := c.selectionVersion.Load()
			require.NoError(t, c.syncStatus(context.Background(), cfg.Name))
			assert.Equal(t, version, c.selectionVersion.Load())
			actions := client.Actions()
			updated := actions[len(actions)-1].(cgtesting.UpdateAction).GetObject().(*crdv1alpha1.AntreaNodeConfig)
			assert.Equal(t, int32(1), updated.Status.DesiredNodes)
			assert.Equal(t, int32(1), updated.Status.RealizedNodes)
			assert.True(t, meta.IsStatusConditionTrue(updated.Status.Conditions, readyConditionType))
		})
	}
}

func TestConfigEventsInvalidateSelection(t *testing.T) {
	cfg, _, _ := statusFixture(time.Now())
	other := cfg.DeepCopy()
	other.Name, other.UID = "other", "other-uid"
	client := fakeclient.NewSimpleClientset(cfg, other)
	factory := crdinformers.NewSharedInformerFactory(client, 0)
	kfactory := informers.NewSharedInformerFactory(k8sfake.NewSimpleClientset(), 0)
	ancInformer := factory.Crd().V1alpha1().AntreaNodeConfigs()
	c := NewStatusController(client, ancInformer, factory.Crd().V1beta1().AntreaAgentInfos(), kfactory.Core().V1().Nodes())
	t.Cleanup(c.queue.ShutDown)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go ancInformer.Informer().Run(stop)
	require.True(t, cache.WaitForCacheSync(stop, ancInformer.Informer().HasSynced))
	assertQueued(t, c, []string{cfg.Name, other.Name})
	version := c.selectionVersion.Load()
	cfg = cfg.DeepCopy()
	cfg.Generation++
	cfg.Spec.SecondaryNetwork = &crdv1alpha1.SecondaryNetworkConfig{}
	_, err := client.CrdV1alpha1().AntreaNodeConfigs().Update(context.Background(), cfg, metav1.UpdateOptions{})
	require.NoError(t, err)
	assertQueued(t, c, []string{cfg.Name})
	assert.Equal(t, version, c.selectionVersion.Load(), "Feature-only updates must preserve the selection cache")
	cfg = cfg.DeepCopy()
	cfg.Generation++
	cfg.Spec.NodeSelector.MatchLabels = map[string]string{"pool": "other"}
	_, err = client.CrdV1alpha1().AntreaNodeConfigs().Update(context.Background(), cfg, metav1.UpdateOptions{})
	require.NoError(t, err)
	assertQueued(t, c, []string{cfg.Name, other.Name})
	assert.Greater(t, c.selectionVersion.Load(), version)
}

func TestUnobservedGenerationAndUnavailableNode(t *testing.T) {
	now := time.Now()
	cfg, offline, report := statusFixture(now)
	offline.Name = "a-offline"
	pending := offline.DeepCopy()
	pending.Name, pending.UID = "b-pending", "pending-uid"
	report.Conditions[0].ObservedGeneration--
	nodes := []*corev1.Node{pending, offline}
	selected := nodeconfigutil.SelectConfigs(nodes, []*crdv1alpha1.AntreaNodeConfig{cfg})
	status := calculateStatus(cfg, selected, nodes, map[string]*crdv1beta1.AntreaAgentInfo{pending.Name: statusInfo(pending, report)}, now)
	ready := meta.FindStatusCondition(status.Conditions, readyConditionType)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionUnknown, ready.Status)
	assert.Equal(t, "AgentUnavailable", ready.Reason)
}
