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

package monitor

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/yaml"

	"antrea.io/antrea/v2/pkg/agent/antreanodeconfig"
	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	fakeclientset "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
)

type testANCProvider struct {
	mu       sync.RWMutex
	snapshot *antreanodeconfig.Snapshot
	updates  chan struct{}
}

func (p *testANCProvider) GetAntreaNodeConfigSnapshot() *antreanodeconfig.Snapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.snapshot.DeepCopy()
}
func (p *testANCProvider) AntreaNodeConfigSnapshotUpdates() <-chan struct{} { return p.updates }
func (p *testANCProvider) set(snapshot *antreanodeconfig.Snapshot) {
	p.mu.Lock()
	p.snapshot = snapshot
	p.mu.Unlock()
	p.updates <- struct{}{}
}

func currentANCSnapshot() *antreanodeconfig.Snapshot {
	return antreanodeconfig.NewSnapshot(&crdv1alpha1.AntreaNodeConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "current-config", UID: "current-uid", Generation: 2},
		Spec: crdv1alpha1.AntreaNodeConfigSpec{
			SecondaryNetwork: &crdv1alpha1.SecondaryNetworkConfig{
				OVSBridges: []crdv1alpha1.OVSBridgeConfig{{BridgeName: "br-current"}},
			},
		},
	}, true)
}

func TestAntreaNodeConfigPublication(t *testing.T) {
	for _, tt := range []struct {
		name          string
		change        func(*testANCProvider, *testSecondaryNetworkProvider)
		disabled      bool
		noTarget      bool
		status        metav1.ConditionStatus
		reason        string
		featureStatus metav1.ConditionStatus
		featureReason string
	}{
		{
			name: "ready", status: metav1.ConditionTrue, reason: "Reconciled",
			featureStatus: metav1.ConditionTrue, featureReason: "Reconciled",
		},
		{
			name: "reconcile failure",
			change: func(_ *testANCProvider, p *testSecondaryNetworkProvider) {
				p.report.Conditions[0].Status = metav1.ConditionFalse
				p.report.Conditions[0].Reason = "BridgeInUse"
				p.report.Conditions[0].Message = "old bridge still has Pods"
			},
			status:        metav1.ConditionFalse,
			reason:        "SecondaryNetworkNotReady",
			featureStatus: metav1.ConditionFalse,
		},
		{
			name: "old generation",
			change: func(_ *testANCProvider, p *testSecondaryNetworkProvider) {
				p.report.Conditions[0].ObservedGeneration--
			},
			status:        metav1.ConditionUnknown,
			reason:        "WaitingForSecondaryNetworkStatus",
			featureStatus: metav1.ConditionUnknown,
		},
		{
			name: "recreated ANC same generation",
			change: func(p *testANCProvider, _ *testSecondaryNetworkProvider) {
				p.snapshot.AntreaNodeConfig.UID = "new-uid"
			},
			status:        metav1.ConditionUnknown,
			reason:        "WaitingForSecondaryNetworkStatus",
			featureStatus: metav1.ConditionUnknown,
		},
		{
			name:          "missing feature",
			change:        func(_ *testANCProvider, p *testSecondaryNetworkProvider) { p.report = nil },
			status:        metav1.ConditionUnknown,
			reason:        "WaitingForSecondaryNetworkStatus",
			featureStatus: metav1.ConditionUnknown,
		},
		{
			name: "idle pre-ANC result waits for new ANC",
			change: func(_ *testANCProvider, p *testSecondaryNetworkProvider) {
				p.report.ConfigSource = ""
				p.report.CurrentBridge = ""
				p.report.Conditions[0].ObservedGeneration = 0
			},
			status:        metav1.ConditionUnknown,
			reason:        "WaitingForSecondaryNetworkStatus",
			featureStatus: metav1.ConditionUnknown,
			featureReason: "ConfigurationUnavailable",
		},
		{
			name: "non-ANC bridge drain preserved while new ANC pending",
			change: func(_ *testANCProvider, p *testSecondaryNetworkProvider) {
				p.report.ConfigSource = ""
				p.report.Conditions[0].Status = metav1.ConditionFalse
				p.report.Conditions[0].Reason = "BridgeInUse"
				p.report.Conditions[0].ObservedGeneration = 0
			},
			status:        metav1.ConditionUnknown,
			reason:        "WaitingForSecondaryNetworkStatus",
			featureStatus: metav1.ConditionFalse,
			featureReason: "BridgeInUse",
		},
		{
			name: "static success",
			change: func(_ *testANCProvider, p *testSecondaryNetworkProvider) {
				p.report.ConfigSource = v1beta1.SecondaryNetworkConfigSourceAgentConfig
				p.report.Conditions[0].ObservedGeneration = 0
			},
			status:        metav1.ConditionFalse,
			reason:        "OverriddenByStaticConfig",
			featureStatus: metav1.ConditionTrue,
		},
		{
			name: "static failure",
			change: func(_ *testANCProvider, p *testSecondaryNetworkProvider) {
				p.report.ConfigSource = v1beta1.SecondaryNetworkConfigSourceAgentConfig
				p.report.Conditions[0].ObservedGeneration = 0
				p.report.Conditions[0].Status = metav1.ConditionFalse
			},
			status:        metav1.ConditionFalse,
			reason:        "OverriddenByStaticConfig",
			featureStatus: metav1.ConditionFalse,
		},
		{
			name: "static config does not override ANC without secondary network",
			change: func(anc *testANCProvider, p *testSecondaryNetworkProvider) {
				anc.snapshot.AntreaNodeConfig.Spec.SecondaryNetwork = nil
				p.report.ConfigSource = v1beta1.SecondaryNetworkConfigSourceAgentConfig
				p.report.Conditions[0].ObservedGeneration = 0
			},
			status:        metav1.ConditionTrue,
			reason:        "Reconciled",
			featureStatus: metav1.ConditionTrue,
		},
		{
			name:     "disabled with secondary network configured",
			disabled: true,
			status:   metav1.ConditionFalse,
			reason:   "SecondaryNetworkDisabled",
		},
		{
			name: "disabled without secondary network configured",
			change: func(anc *testANCProvider, _ *testSecondaryNetworkProvider) {
				anc.snapshot.AntreaNodeConfig.Spec.SecondaryNetwork = nil
			},
			disabled: true,
			status:   metav1.ConditionTrue,
			reason:   "Reconciled",
		},
		{
			name: "ANC deleted",
			change: func(p *testANCProvider, _ *testSecondaryNetworkProvider) {
				p.snapshot = antreanodeconfig.NewSnapshot(nil, true)
			},
			noTarget:      true,
			featureStatus: metav1.ConditionUnknown,
		},
		{
			name: "snapshot unavailable",
			change: func(p *testANCProvider, _ *testSecondaryNetworkProvider) {
				p.snapshot = antreanodeconfig.NewSnapshot(nil, false)
			},
			noTarget:      true,
			featureStatus: metav1.ConditionUnknown,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			info := &v1beta1.AntreaAgentInfo{ObjectMeta: metav1.ObjectMeta{Name: "testAgentCRD"}}
			client := fakeclientset.NewSimpleClientset(info)
			monitor := newAgentMonitor(client, t)
			ancProvider := &testANCProvider{snapshot: currentANCSnapshot()}
			secNetProvider := &testSecondaryNetworkProvider{report: readySecondaryNetworkReport()}
			if tt.change != nil {
				tt.change(ancProvider, secNetProvider)
			}
			monitor.antreaNodeConfigSnapshotProvider = ancProvider
			if !tt.disabled {
				monitor.secondaryNetworkStatusProvider = secNetProvider
			}
			original := secNetProvider.report.DeepCopy()
			monitor.syncAgentCRD(context.Background())
			published, err := client.CrdV1beta1().AntreaAgentInfos().Get(context.Background(), info.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, original, secNetProvider.report, "Publication must not mutate feature results")
			if tt.disabled {
				assert.Nil(t, published.SecondaryNetwork)
			} else {
				require.NotNil(t, published.SecondaryNetwork)
				assert.Equal(t, tt.featureStatus, published.SecondaryNetwork.Conditions[0].Status)
				if tt.featureStatus == metav1.ConditionUnknown {
					assert.Empty(t, published.SecondaryNetwork.ConfigSource)
					assert.Zero(t, published.SecondaryNetwork.Conditions[0].ObservedGeneration)
					assert.Empty(t, published.SecondaryNetwork.CurrentBridge)
					assert.Empty(t, published.SecondaryNetwork.DesiredBridge)
				}
				if tt.featureReason != "" {
					assert.Equal(t, tt.featureReason, published.SecondaryNetwork.Conditions[0].Reason)
				}
			}
			if tt.noTarget {
				assert.Nil(t, published.AntreaNodeConfig)
				return
			}
			require.NotNil(t, published.AntreaNodeConfig)
			assert.Equal(t, ancProvider.snapshot.AntreaNodeConfig.UID, published.AntreaNodeConfig.UID)
			ready := meta.FindStatusCondition(published.AntreaNodeConfig.Conditions, "Ready")
			require.NotNil(t, ready)
			assert.Equal(t, tt.status, ready.Status)
			assert.Equal(t, tt.reason, ready.Reason)
			assert.Equal(t, int64(2), ready.ObservedGeneration)
			assert.Empty(t, ready.Message)
			assert.False(t, ready.LastTransitionTime.IsZero())
			monitor.syncAgentCRD(context.Background())
			assert.Equal(t, ready.LastTransitionTime, monitor.agentCRD.AntreaNodeConfig.Conditions[0].LastTransitionTime)
			copy := published.DeepCopy()
			copy.AntreaNodeConfig.Conditions[0].Message = "changed"
			assert.Empty(t, published.AntreaNodeConfig.Conditions[0].Message)
		})
	}
}

func TestReplacementANCGetsNewTransitionTime(t *testing.T) {
	oldTime := metav1.NewTime(time.Now().Add(-time.Hour))
	info := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: "testAgentCRD"},
		AntreaNodeConfig: &v1beta1.AntreaNodeConfigStatus{
			Name: "current-config", UID: "deleted-uid", Conditions: []metav1.Condition{{
				Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", LastTransitionTime: oldTime,
			}},
		},
	}
	monitor := newAgentMonitor(fakeclientset.NewSimpleClientset(info), t)
	monitor.antreaNodeConfigSnapshotProvider = &testANCProvider{snapshot: currentANCSnapshot()}
	monitor.secondaryNetworkStatusProvider = &testSecondaryNetworkProvider{report: readySecondaryNetworkReport()}
	require.True(t, monitor.syncAgentCRD(context.Background()))
	ready := meta.FindStatusCondition(monitor.agentCRD.AntreaNodeConfig.Conditions, "Ready")
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionTrue, ready.Status)
	assert.True(t, ready.LastTransitionTime.After(oldTime.Time))
}

func TestSelectionUpdatePublishesBeforeFeatureCompletion(t *testing.T) {
	info := &v1beta1.AntreaAgentInfo{ObjectMeta: metav1.ObjectMeta{Name: "testAgentCRD"}}
	client := fakeclientset.NewSimpleClientset(info)
	monitor := newAgentMonitor(client, t)
	target := &testANCProvider{snapshot: currentANCSnapshot(), updates: make(chan struct{}, 1)}
	monitor.antreaNodeConfigSnapshotProvider = target
	monitor.secondaryNetworkStatusProvider = &testSecondaryNetworkProvider{report: readySecondaryNetworkReport()}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); monitor.Run(stop) }()
	defer func() { close(stop); <-done }()
	require.Eventually(t, func() bool {
		current, err := client.CrdV1beta1().AntreaAgentInfos().Get(context.Background(), info.Name, metav1.GetOptions{})
		return err == nil && current.AntreaNodeConfig != nil && meta.IsStatusConditionTrue(current.AntreaNodeConfig.Conditions, "Ready")
	}, time.Second, time.Millisecond)
	next := currentANCSnapshot()
	next.AntreaNodeConfig.UID = "new-uid"
	target.set(next)
	require.Eventually(t, func() bool {
		current, err := client.CrdV1beta1().AntreaAgentInfos().Get(context.Background(), info.Name, metav1.GetOptions{})
		return err == nil && current.AntreaNodeConfig != nil && current.AntreaNodeConfig.UID == "new-uid" &&
			meta.IsStatusConditionPresentAndEqual(current.AntreaNodeConfig.Conditions, "Ready", metav1.ConditionUnknown) &&
			meta.IsStatusConditionPresentAndEqual(current.SecondaryNetwork.Conditions, "Ready", metav1.ConditionUnknown)
	}, time.Second, time.Millisecond)
}

func TestStaleFeatureResultDoesNotResetUnknownTransitionTime(t *testing.T) {
	ctx := context.Background()
	lastTransition := metav1.NewTime(time.Now().Add(-time.Minute))
	info := &v1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{Name: "testAgentCRD"},
		SecondaryNetwork: &v1beta1.SecondaryNetworkStatus{
			ConfigSource: v1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig,
			Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionUnknown,
				Reason: "ConfigurationUnavailable", LastTransitionTime: lastTransition}},
		},
	}
	client := fakeclientset.NewSimpleClientset(info)
	monitor := newAgentMonitor(client, t)
	monitor.querier.GetNodeConfig().UID = "node-uid"
	monitor.antreaNodeConfigSnapshotProvider = &testANCProvider{snapshot: currentANCSnapshot()}
	stale := readySecondaryNetworkReport()
	stale.Conditions[0].ObservedGeneration = 1
	monitor.secondaryNetworkStatusProvider = &testSecondaryNetworkProvider{report: stale}

	monitor.syncAgentCRD(ctx)
	firstTransition := meta.FindStatusCondition(monitor.agentCRD.SecondaryNetwork.Conditions, "Ready").LastTransitionTime
	monitor.syncAgentCRD(ctx)
	secondTransition := meta.FindStatusCondition(monitor.agentCRD.SecondaryNetwork.Conditions, "Ready").LastTransitionTime
	assert.Equal(t, lastTransition, firstTransition)
	assert.Equal(t, firstTransition, secondTransition)
}

func newAgentInfoSchemaValidator(t *testing.T) validation.SchemaValidator {
	t.Helper()
	data, err := os.ReadFile("../../build/charts/antrea/crds/antreaagentinfo.yaml")
	require.NoError(t, err)
	var crd apiextensionsv1.CustomResourceDefinition
	require.NoError(t, yaml.Unmarshal(data, &crd))
	var schema apiextensions.JSONSchemaProps
	require.NoError(t, apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(
		crd.Spec.Versions[0].Schema.OpenAPIV3Schema, &schema, nil))
	_, exists := schema.Properties["secondaryNetwork"]
	require.True(t, exists)
	validator, _, err := validation.NewSchemaValidator(&schema)
	require.NoError(t, err)
	return validator
}

func TestAntreaNodeConfigSchema(t *testing.T) {
	validator := newAgentInfoSchemaValidator(t)
	info := &v1beta1.AntreaAgentInfo{
		AntreaNodeConfig: &v1beta1.AntreaNodeConfigStatus{
			Name: "config",
			UID:  "uid",
			Conditions: []metav1.Condition{
				{
					Type:               "Ready",
					Status:             metav1.ConditionTrue,
					Reason:             "Reconciled",
					ObservedGeneration: 2,
					LastTransitionTime: metav1.Now(),
				},
			},
		},
	}
	for _, message := range []string{"", "future condition message"} {
		info.AntreaNodeConfig.Conditions[0].Message = message
		data, err := json.Marshal(info)
		require.NoError(t, err)
		var object map[string]interface{}
		require.NoError(t, json.Unmarshal(data, &object))
		errs := validation.ValidateCustomResource(field.NewPath(""), object, validator)
		assert.Empty(t, errs, "schema validation failed for message %q", message)
	}
}

func TestNodeRecreationRetainsStartupIdentity(t *testing.T) {
	for _, tt := range []struct {
		name            string
		startupUID      types.UID
		publishBefore   bool
		rereadAgentInfo bool
	}{
		{name: "partial publication", startupUID: "node-uid", publishBefore: true},
		{name: "replacement before first publication", startupUID: "node-uid"},
		{name: "full publication after rereading another Agent report", startupUID: "node-uid", publishBefore: true, rereadAgentInfo: true},
		{name: "missing startup identity"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			info := &v1beta1.AntreaAgentInfo{ObjectMeta: metav1.ObjectMeta{Name: "testAgentCRD"}}
			client := fakeclientset.NewSimpleClientset(info)
			monitor := newAgentMonitor(client, t)
			monitor.querier.GetNodeConfig().UID = tt.startupUID
			monitor.antreaNodeConfigSnapshotProvider = &testANCProvider{snapshot: currentANCSnapshot()}
			monitor.secondaryNetworkStatusProvider = &testSecondaryNetworkProvider{report: readySecondaryNetworkReport()}
			if tt.publishBefore {
				monitor.syncAgentCRD(ctx)
				first, err := client.CrdV1beta1().AntreaAgentInfos().Get(ctx, info.Name, metav1.GetOptions{})
				require.NoError(t, err)
				require.Equal(t, tt.startupUID, first.NodeRef.UID)
				require.True(t, meta.IsStatusConditionTrue(first.AntreaNodeConfig.Conditions, "Ready"))
			}

			const replacementUID types.UID = "replacement-node"
			if tt.rereadAgentInfo {
				published, err := client.CrdV1beta1().AntreaAgentInfos().Get(ctx, info.Name, metav1.GetOptions{})
				require.NoError(t, err)
				published.NodeRef.UID = replacementUID
				_, err = client.CrdV1beta1().AntreaAgentInfos().Update(ctx, published, metav1.UpdateOptions{})
				require.NoError(t, err)
				monitor.agentCRD = nil
			}
			monitor.syncAgentCRD(ctx)
			published, err := client.CrdV1beta1().AntreaAgentInfos().Get(ctx, info.Name, metav1.GetOptions{})
			require.NoError(t, err)
			require.Equal(t, tt.startupUID, published.NodeRef.UID,
				"the original Agent must retain its startup Node identity")
			require.True(t, meta.IsStatusConditionTrue(published.AntreaNodeConfig.Conditions, "Ready"))

			replacementMonitor := newAgentMonitor(client, t)
			replacementMonitor.querier.GetNodeConfig().UID = replacementUID
			replacementMonitor.antreaNodeConfigSnapshotProvider = &testANCProvider{snapshot: currentANCSnapshot()}
			replacementMonitor.secondaryNetworkStatusProvider = &testSecondaryNetworkProvider{report: readySecondaryNetworkReport()}
			replacementMonitor.syncAgentCRD(ctx)
			published, err = client.CrdV1beta1().AntreaAgentInfos().Get(ctx, info.Name, metav1.GetOptions{})
			require.NoError(t, err)
			require.Equal(t, replacementUID, published.NodeRef.UID)
			require.True(t, meta.IsStatusConditionTrue(published.AntreaNodeConfig.Conditions, "Ready"))
		})
	}
}
