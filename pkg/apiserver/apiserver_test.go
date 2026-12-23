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

package apiserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admv1 "k8s.io/api/admission/v1"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/apiserver/pkg/server/mux"
	featuregatetesting "k8s.io/component-base/featuregate/testing"

	"antrea.io/antrea/v2/pkg/features"
)

func TestAntreaNodeConfigValidationWebhook(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("feature enabled=%t", enabled), func(t *testing.T) {
			featuregatetesting.SetFeatureGatesDuringTest(t, features.DefaultFeatureGate, featuregatetesting.FeatureOverrides{
				"AllAlpha":                false,
				"AllBeta":                 false,
				features.AntreaNodeConfig: enabled,
			})
			handler := mux.NewPathRecorderMux("test")
			installHandlers(&ExtraConfig{}, &genericapiserver.GenericAPIServer{
				Handler: &genericapiserver.APIServerHandler{NonGoRestfulMux: handler},
			})

			tests := []struct {
				name         string
				allowedVLANs string
				wantAllowed  bool
			}{
				{name: "valid VLAN range", allowedVLANs: "100-200", wantAllowed: true},
				{name: "inverted VLAN range", allowedVLANs: "200-100", wantAllowed: false},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					body := fmt.Sprintf(`{
						"apiVersion": "admission.k8s.io/v1",
						"kind": "AdmissionReview",
						"request": {
							"uid": "anc-create",
							"operation": "CREATE",
							"object": {
								"apiVersion": "crd.antrea.io/v1alpha1",
								"kind": "AntreaNodeConfig",
								"metadata": {"name": "anc"},
								"spec": {
									"nodeSelector": {"matchLabels": {"role": "worker"}},
									"secondaryNetwork": {"ovsBridges": [{
										"bridgeName": "br-secondary",
										"physicalInterfaces": [{"name": "eth1", "allowedVLANs": [%q]}]
									}]}
								}
							}
						}
					}`, tt.allowedVLANs)
					request := httptest.NewRequest(http.MethodPost, "/validate/antreanodeconfig", strings.NewReader(body))
					request.Header.Set("Content-Type", "application/json")
					recorder := httptest.NewRecorder()
					handler.ServeHTTP(recorder, request)

					require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
					var review admv1.AdmissionReview
					require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &review))
					require.NotNil(t, review.Response)
					assert.EqualValues(t, "anc-create", review.Response.UID)
					assert.Equal(t, tt.wantAllowed, review.Response.Allowed)
					if !tt.wantAllowed {
						require.NotNil(t, review.Response.Result)
						assert.Contains(t, review.Response.Result.Message, "VLAN range start 200 is greater than end 100")
					}
				})
			}
		})
	}
}
