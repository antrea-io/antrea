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

package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/authorization/path"

	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
)

func TestAllowedPathsAuthorizer(t *testing.T) {
	auth, err := path.NewAuthorizer(allowedPaths)
	require.NoError(t, err, "failed to create authorizer with allowedPaths")

	tests := []struct {
		name             string
		path             string
		resourceRequest  bool
		expectedDecision authorizer.Decision
	}{
		{
			name:             "healthz endpoint",
			path:             "/healthz",
			expectedDecision: authorizer.DecisionAllow,
		},
		{
			name:             "livez endpoint",
			path:             "/livez",
			expectedDecision: authorizer.DecisionAllow,
		},
		{
			name:             "readyz endpoint",
			path:             "/readyz",
			expectedDecision: authorizer.DecisionAllow,
		},
		{
			name:             "mutating webhook arbitrary resource",
			path:             "/mutate/customresource",
			expectedDecision: authorizer.DecisionAllow,
		},
		{
			name:             "validating webhook arbitrary resource",
			path:             "/validate/customresource",
			expectedDecision: authorizer.DecisionAllow,
		},
		{
			name:             "crd conversion webhook arbitrary resource",
			path:             "/convert/customresource",
			expectedDecision: authorizer.DecisionAllow,
		},
		{
			name:             "unauthorized root path",
			path:             "/",
			expectedDecision: authorizer.DecisionNoOpinion,
		},
		{
			name:             "unauthorized generic path",
			path:             "/unauthorized",
			expectedDecision: authorizer.DecisionNoOpinion,
		},
		{
			name:             "bare validate path without subpath",
			path:             "/validate",
			expectedDecision: authorizer.DecisionNoOpinion,
		},
		{
			name:             "bare mutate path without subpath",
			path:             "/mutate",
			expectedDecision: authorizer.DecisionNoOpinion,
		},
		{
			name:             "bare convert path without subpath",
			path:             "/convert",
			expectedDecision: authorizer.DecisionNoOpinion,
		},
		{
			name:             "path with prefix elsewhere in url",
			path:             "/other/validate/resource",
			expectedDecision: authorizer.DecisionNoOpinion,
		},
		{
			name:             "control plane resource request with allowed path",
			path:             "/validate/customresource",
			resourceRequest:  true,
			expectedDecision: authorizer.DecisionNoOpinion,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			attrs := authorizer.AttributesRecord{
				Path:            tc.path,
				ResourceRequest: tc.resourceRequest,
			}
			decision, reason, err := auth.Authorize(context.Background(), attrs)
			require.NoError(t, err)
			assert.Equal(t, tc.expectedDecision, decision, "unexpected authorization decision, reason: %s", reason)
		})
	}
}

func TestTrimAgentInfo(t *testing.T) {
	info := &crdv1beta1.AntreaAgentInfo{
		ObjectMeta: metav1.ObjectMeta{
			Name: "node-a", ResourceVersion: "1",
			ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "antrea-agent"}},
		},
		NodeRef: corev1.ObjectReference{Name: "node-a", UID: "node-uid"},
		AgentConditions: []crdv1beta1.AgentCondition{{
			Type: crdv1beta1.AgentHealthy, LastHeartbeatTime: metav1.Now(),
		}},
		AntreaNodeConfig: &crdv1beta1.AntreaNodeConfigStatus{
			Name: "config-a", UID: "config-uid",
			Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}},
		},
		OVSInfo:          crdv1beta1.OVSInfo{FlowTable: map[string]int32{"table-a": 100}},
		APICABundle:      []byte("unused certificate"),
		SecondaryNetwork: &crdv1beta1.SecondaryNetworkStatus{CurrentBridge: "br-secondary"},
	}
	original := info.DeepCopy()
	transformed, err := trimAgentInfo(info)
	require.NoError(t, err)
	trimmed := transformed.(*crdv1beta1.AntreaAgentInfo)
	expectedMeta := info.ObjectMeta.DeepCopy()
	expectedMeta.ManagedFields = nil
	assert.Equal(t, *expectedMeta, trimmed.ObjectMeta)
	assert.Equal(t, info.NodeRef, trimmed.NodeRef)
	assert.Equal(t, info.AgentConditions, trimmed.AgentConditions)
	assert.Equal(t, info.AntreaNodeConfig, trimmed.AntreaNodeConfig)
	assert.Empty(t, trimmed.OVSInfo)
	assert.Empty(t, trimmed.APICABundle)
	assert.Nil(t, trimmed.SecondaryNetwork)
	assert.Equal(t, original, info, "Trimming must not alter the original AgentInfo")
	again, err := trimAgentInfo(trimmed)
	require.NoError(t, err)
	assert.Equal(t, trimmed, again, "Trimming must be idempotent")
}
