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

package podpolicyrealization

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/endpoints/request"

	"antrea.io/antrea/v2/pkg/apis/controlplane"
	"antrea.io/antrea/v2/pkg/util/k8s"
)

type fakeQuerier struct {
	// processed maps "namespace/name" to the result for that Pod. A Pod that is absent is
	// reported as not processed yet.
	processed map[string]*controlplane.PodPolicyRealization
}

func (q fakeQuerier) GetPodPolicyRealization(namespace, name string) (*controlplane.PodPolicyRealization, bool) {
	result, ok := q.processed[k8s.NamespacedName(namespace, name)]
	return result, ok
}

func TestREST(t *testing.T) {
	r := NewREST(nil)
	assert.Equal(t, &controlplane.PodPolicyRealization{}, r.New())
	assert.True(t, r.NamespaceScoped())
	assert.Equal(t, "podpolicyrealization", r.GetSingularName())
}

func TestRESTGet(t *testing.T) {
	policedPod := &controlplane.PodPolicyRealization{
		ObjectMeta:      metav1.ObjectMeta{Namespace: "default", Name: "policed-pod", UID: "pod-uid1"},
		AppliedToGroups: []string{"atg1", "atg2"},
		NetworkPolicies: []controlplane.PolicyRealizationRef{{UID: "uid1", Generation: 3}},
	}
	unpolicedPod := &controlplane.PodPolicyRealization{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "unpoliced-pod", UID: "pod-uid2"},
	}
	querier := fakeQuerier{processed: map[string]*controlplane.PodPolicyRealization{
		"default/policed-pod":   policedPod,
		"default/unpoliced-pod": unpolicedPod,
	}}

	tests := []struct {
		name         string
		podName      string
		expectedObj  *controlplane.PodPolicyRealization
		expectedCode int32
	}{
		{
			name:        "Pod selected by policies",
			podName:     "policed-pod",
			expectedObj: policedPod,
		},
		{
			name:    "Pod selected by no policy",
			podName: "unpoliced-pod",
			// An empty result is authoritative and must not be an error: it is what
			// lets the agent enable the network of a Pod that no policy applies to.
			expectedObj: unpolicedPod,
		},
		{
			name:    "Pod not processed yet",
			podName: "unknown-pod",
			// NotFound rather than an empty result, so the agent retries instead of
			// concluding that no policy applies to the Pod.
			expectedCode: 404,
		},
	}
	rest := NewREST(querier)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj, err := rest.Get(request.NewDefaultContext(), tt.podName, &metav1.GetOptions{})
			if tt.expectedCode != 0 {
				require.Error(t, err)
				statusErr, ok := err.(apierrors.APIStatus)
				require.True(t, ok, "expected an APIStatus error, got %v", err)
				assert.Equal(t, tt.expectedCode, statusErr.Status().Code)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedObj, obj)
		})
	}
}

func TestRESTGetWithoutNamespace(t *testing.T) {
	rest := NewREST(fakeQuerier{})
	_, err := rest.Get(request.WithNamespace(request.NewContext(), ""), "pod", &metav1.GetOptions{})
	require.Error(t, err)
	assert.True(t, apierrors.IsBadRequest(err))
}
