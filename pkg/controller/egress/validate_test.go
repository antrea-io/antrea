// Copyright 2021 Antrea Authors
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
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	crdv1beta2 "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
	fakeversioned "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	"antrea.io/antrea/v2/pkg/client/clientset/versioned/scheme"
	"antrea.io/antrea/v2/pkg/controller/crdconversion"
	"antrea.io/antrea/v2/pkg/controller/externalippool"
)

// marshal encodes API objects with their registered apiVersion and kind.
func marshal(t *testing.T, object runtime.Object) []byte {
	t.Helper()
	kinds, _, err := scheme.Scheme.ObjectKinds(object)
	require.NoError(t, err)
	require.Len(t, kinds, 1)
	raw, err := runtime.Encode(scheme.Codecs.LegacyCodec(kinds[0].GroupVersion()), object)
	require.NoError(t, err)
	return raw
}

func newEgressWithIPFamilies(name, egressIP, externalIPPool string, families ...corev1.IPFamily) *crdv1beta2.Egress {
	egress := newEgress(name, egressIP, externalIPPool, nil, nil, nil)
	egress.Spec.IPFamilies = families
	return egress
}

func newDualStackEgress(name, externalIPPool string, egressIPs []string) *crdv1beta2.Egress {
	egress := newEgress(name, "", externalIPPool, nil, nil, nil)
	egress.Spec.EgressIPs = egressIPs
	return egress
}

func newDualStackExternalIPPool(name string) *crdv1beta2.ExternalIPPool {
	pool := newExternalIPPool(name, "10.10.10.0/24", "", "")
	pool.Spec.IPRanges = append(pool.Spec.IPRanges, crdv1beta2.IPRange{CIDR: "2001:db8:10::/64"})
	return pool
}

func TestParseSpecifiedEgressIPs(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		family corev1.IPFamily
		errMsg string
	}{
		{
			name:   "IPv4",
			value:  "192.0.2.1",
			family: corev1.IPv4Protocol,
		},
		{
			name:   "IPv6",
			value:  "2001:db8::1",
			family: corev1.IPv6Protocol,
		},
		{
			name:   "IPv4-mapped IPv6 dotted notation",
			value:  "::ffff:192.0.2.1",
			errMsg: "address ::ffff:192.0.2.1 is IPv4-mapped IPv6; use 192.0.2.1 instead",
		},
		{
			name:   "IPv4-mapped IPv6 hexadecimal notation",
			value:  "::ffff:c000:201",
			errMsg: "address ::ffff:c000:201 is IPv4-mapped IPv6; use 192.0.2.1 instead",
		},
		{
			name:   "IPv4-mapped IPv6 expanded notation",
			value:  "0:0:0:0:0:ffff:c000:201",
			errMsg: "address 0:0:0:0:0:ffff:c000:201 is IPv4-mapped IPv6; use 192.0.2.1 instead",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := parseSpecifiedEgressIPs(&crdv1beta2.EgressSpec{EgressIPs: []string{tt.value}})
			if tt.errMsg != "" {
				require.EqualError(t, err, tt.errMsg)
				return
			}
			require.NoError(t, err)
			require.Len(t, parsed, 1)
			assert.Equal(t, tt.value, parsed[0].ip.String())
			assert.Equal(t, tt.family, parsed[0].family)
		})
	}
}

func TestValidateEgressUnsupportedAPIVersion(t *testing.T) {
	for _, version := range []string{"", "v1alpha1"} {
		for _, operation := range []admv1.Operation{admv1.Create, admv1.Update, admv1.Delete} {
			t.Run(fmt.Sprintf("%q/%s", version, operation), func(t *testing.T) {
				c := newController(nil, nil)
				egress := newEgress("egress", "192.0.2.1", "", nil, nil, nil)
				egress.APIVersion, egress.Kind = crdv1beta2.SchemeGroupVersion.String(), "Egress"
				if version != "" {
					egress.APIVersion = "crd.antrea.io/" + version
				}
				// Encode directly to preserve the deliberately unsupported version.
				raw, err := json.Marshal(egress)
				require.NoError(t, err)
				request := &admv1.AdmissionRequest{
					Operation: operation,
					Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: version, Resource: "egresses"},
				}
				if operation != admv1.Delete {
					request.Object.Raw = raw
				}
				if operation != admv1.Create {
					request.OldObject.Raw = raw
				}
				response := c.ValidateEgress(&admv1.AdmissionReview{Request: request})
				require.False(t, response.Allowed)
				require.NotNil(t, response.Result)
				assert.Equal(t, fmt.Sprintf("unsupported Egress API version %q", version), response.Result.Message)
			})
		}
	}
}

func TestEgressControllerValidateEgress(t *testing.T) {
	var (
		bandwidth = crdv1beta2.Bandwidth{
			Rate:  "500k",
			Burst: "10M",
		}
		invalidBandwidthRate = crdv1beta2.Bandwidth{
			Rate:  "500A",
			Burst: "10G",
		}
		invalidBandwidthBurst = crdv1beta2.Bandwidth{
			Rate:  "1.5G",
			Burst: "10b",
		}
		legacyV1beta1Egress = &crdv1beta1.Egress{
			TypeMeta: metav1.TypeMeta{APIVersion: "crd.antrea.io/v1beta1", Kind: "Egress"},
			ObjectMeta: metav1.ObjectMeta{
				Name: "legacy",
			},
			Spec: crdv1beta1.EgressSpec{
				AppliedTo: crdv1beta1.AppliedTo{},
				EgressIP:  "10.10.10.1",
			},
		}
		legacyV1beta1PluralEgress = &crdv1beta1.Egress{
			TypeMeta:   metav1.TypeMeta{APIVersion: "crd.antrea.io/v1beta1", Kind: "Egress"},
			ObjectMeta: metav1.ObjectMeta{Name: "legacy-plural"},
			Spec: crdv1beta1.EgressSpec{
				AppliedTo: crdv1beta1.AppliedTo{},
				EgressIPs: []string{"10.10.10.1"},
			},
		}
		legacyV1beta1PoolOnlyEgress = &crdv1beta1.Egress{
			TypeMeta:   metav1.TypeMeta{APIVersion: "crd.antrea.io/v1beta1", Kind: "Egress"},
			ObjectMeta: metav1.ObjectMeta{Name: "legacy-pool-only"},
			Spec: crdv1beta1.EgressSpec{
				AppliedTo:      crdv1beta1.AppliedTo{},
				ExternalIPPool: "missing",
			},
		}
	)
	tests := []struct {
		name                   string
		existingExternalIPPool *crdv1beta2.ExternalIPPool
		request                *admv1.AdmissionRequest
		expectedResponse       *admv1.AdmissionResponse
	}{
		{
			name: "A v1beta1 Egress using egressIP should remain valid",
			request: &admv1.AdmissionRequest{
				Name:      "legacy",
				Operation: "CREATE",
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "egresses"},
				Object:    runtime.RawExtension{Raw: marshal(t, legacyV1beta1Egress)},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "A v1beta1 Egress using unsupported egressIPs should remain rejected",
			request: &admv1.AdmissionRequest{
				Name:            "legacy-plural",
				Operation:       admv1.Create,
				Resource:        metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "egresses"},
				RequestResource: &metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "egresses"},
				Object:          runtime.RawExtension{Raw: marshal(t, legacyV1beta1PluralEgress)},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{Message: "spec.egressIPs is not supported yet"}},
		},
		{
			name: "A v1beta1 pool-only Egress keeps historical validation behavior",
			request: &admv1.AdmissionRequest{
				Name:      "legacy-pool-only",
				Operation: admv1.Create,
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "egresses"},
				Object:    runtime.RawExtension{Raw: marshal(t, legacyV1beta1PoolOnlyEgress)},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "Requesting IP from non-existing ExternalIPPool should not be allowed",
			existingExternalIPPool: nil,
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "nonExistingPool", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result: &metav1.Status{
					Message: "ExternalIPPool nonExistingPool does not exist",
				},
			},
		},
		{
			name:                   "Requesting IP out of range should not be allowed",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.11.1", "bar", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result: &metav1.Status{
					Message: "IP 10.10.11.1 is not within the IP range",
				},
			},
		},
		{
			name:                   "Requesting normal IP should be allowed",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "bar", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "Requesting explicit dual-stack IPs should be allowed",
			existingExternalIPPool: newDualStackExternalIPPool("dual-stack"),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newDualStackEgress("foo", "dual-stack",
					[]string{"10.10.10.1", "2001:db8:10::1"}))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "IPv6-first dual-stack IPs should be allowed",
			existingExternalIPPool: newDualStackExternalIPPool("dual-stack"),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newDualStackEgress("foo", "dual-stack",
					[]string{"2001:db8:10::1", "10.10.10.1"}))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "Explicit dual-stack allocation from a dual-stack pool should be allowed",
			existingExternalIPPool: newDualStackExternalIPPool("dual-stack"),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "", "dual-stack", corev1.IPv4Protocol, corev1.IPv6Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "SingleStack automatic IPv6 allocation from a dual-stack pool should be allowed",
			existingExternalIPPool: newDualStackExternalIPPool("dual-stack"),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "", "dual-stack",
					corev1.IPv6Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "Unavailable IP family should not be allowed",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "", "bar",
					corev1.IPv6Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{
				Message: "IP family IPv6 is not available in ExternalIPPool bar",
			}},
		},
		{
			name:                   "Legacy explicit IP selects one family from a dual-stack pool",
			existingExternalIPPool: newDualStackExternalIPPool("dual-stack"),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "2001:db8:10::1", "dual-stack", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "Dual-stack pool without family selection preserves single IP allocation",
			existingExternalIPPool: newDualStackExternalIPPool("dual-stack"),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "", "dual-stack", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "Single-stack pool without family selection should be allowed",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "", "bar", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "Non-existing ExternalIPPool without an explicit IP should be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "", "nonExistingPool", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "egressIPs with duplicate families should not be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newDualStackEgress("foo", "",
					[]string{"10.10.10.1", "10.10.10.2"}))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result:  &metav1.Status{Message: "spec.egressIPs contains multiple addresses for IP family IPv4"},
			},
		},
		{
			name: "Invalid ipFamilies entry should not be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "10.10.10.1", "",
					corev1.IPFamily("invalid")))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{
				Message: "spec.ipFamilies entries must be IPv4 or IPv6",
			}},
		},
		{
			name: "Duplicate ipFamilies entries should not be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "10.10.10.1", "",
					corev1.IPv4Protocol, corev1.IPv4Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{
				Message: "spec.ipFamilies contains duplicate IP family IPv4",
			}},
		},
		{
			name: "Different IP and family ordering should not be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, func() *crdv1beta2.Egress {
					egress := newDualStackEgress("foo", "", []string{"10.10.10.1", "2001:db8:10::1"})
					egress.Spec.IPFamilies = []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol}
					return egress
				}())},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{
				Message: "spec.egressIPs[0] has IP family IPv4 which does not match spec.ipFamilies[0] IPv6",
			}},
		},
		{
			name: "IP and family counts must match",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "10.10.10.1", "",
					corev1.IPv4Protocol, corev1.IPv6Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{
				Message: "spec.egressIPs and spec.ipFamilies must contain the same number of entries",
			}},
		},
		{
			name: "egressIPs must match ipFamilies",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "10.10.10.1", "",
					corev1.IPv6Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{
				Message: "spec.egressIPs[0] has IP family IPv4 which does not match spec.ipFamilies[0] IPv6",
			}},
		},
		{
			name: "IPv4-mapped IPv6 addresses should not be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "::ffff:10.10.10.1", "",
					corev1.IPv6Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{
				Message: "address ::ffff:10.10.10.1 is IPv4-mapped IPv6; use 10.10.10.1 instead",
			}},
		},
		{
			name:                   "Dual-stack families require a dual-stack pool",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgressWithIPFamilies("foo", "", "bar", corev1.IPv4Protocol, corev1.IPv6Protocol))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result: &metav1.Status{
					Message: "IP family IPv6 is not available in ExternalIPPool bar",
				},
			},
		},
		{
			name: "IPv6-first explicit IPs without a pool should be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newDualStackEgress("foo", "",
					[]string{"2001:db8:10::1", "10.10.10.1"}))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "A single address in egressIPs should be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newDualStackEgress("foo", "",
					[]string{"10.10.10.1"}))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "More than two addresses in egressIPs should not be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object: runtime.RawExtension{Raw: marshal(t, newDualStackEgress("foo", "",
					[]string{"10.10.10.1", "2001:db8:10::1", "10.10.10.2"}))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result:  &metav1.Status{Message: "spec.egressIPs must contain at most two addresses, one for each IP family"},
			},
		},
		{
			name:                   "Updating EgressIP to invalid one should not be allowed",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "UPDATE",
				OldObject: runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "bar", nil, nil, nil))},
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.11.1", "bar", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result: &metav1.Status{
					Message: "IP 10.10.11.1 is not within the IP range",
				},
			},
		},
		{
			name:                   "Updating EgressIP to valid one should be allowed",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "UPDATE",
				OldObject: runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "bar", nil, nil, nil))},
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.2", "bar", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name:                   "Updating podSelector should be allowed",
			existingExternalIPPool: newExternalIPPool("bar", "10.10.10.0/24", "", ""),
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "UPDATE",
				OldObject: runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "bar", nil, nil, nil))},
				Object: runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.2", "bar", &metav1.LabelSelector{
					MatchLabels: map[string]string{"foo": "bar"},
				}, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "DELETE operation should be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "DELETE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.2", "bar", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "Creating an Egress with bandwidth should be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "", nil, nil, &bandwidth))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "Update an Egress bandwidth config should be allowed",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "UPDATE",
				OldObject: runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "", nil, nil, &bandwidth))},
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "", nil, nil, nil))},
			},
			expectedResponse: &admv1.AdmissionResponse{Allowed: true},
		},
		{
			name: "Create an Egress with invalid bandwidth rate",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "", nil, nil, &invalidBandwidthRate))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result: &metav1.Status{
					Message: "Rate 500A in Egress foo is invalid: quantities must match the regular expression '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'",
				},
			},
		},
		{
			name: "Create an Egress with invalid bandwidth burst",
			request: &admv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Name:      "foo",
				Operation: "CREATE",
				Object:    runtime.RawExtension{Raw: marshal(t, newEgress("foo", "10.10.10.1", "", nil, nil, &invalidBandwidthBurst))},
			},
			expectedResponse: &admv1.AdmissionResponse{
				Allowed: false,
				Result: &metav1.Status{
					Message: "Burst 10b in Egress foo is invalid: quantities must match the regular expression '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'",
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var objs []runtime.Object
			if tt.existingExternalIPPool != nil {
				objs = append(objs, tt.existingExternalIPPool)
			}
			controller := newController(nil, objs)
			controller.informerFactory.Start(stopCh)
			controller.crdInformerFactory.Start(stopCh)
			controller.informerFactory.WaitForCacheSync(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.externalIPAllocator.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))
			controller.externalIPAllocator.RestoreIPAllocations(nil)
			review := &admv1.AdmissionReview{
				Request: tt.request,
			}
			gotResponse := controller.ValidateEgress(review)
			assert.Equal(t, tt.expectedResponse, gotResponse)
		})
	}
}

func TestValidateEgressWithUnavailablePool(t *testing.T) {
	emptyPool := newExternalIPPool("pool", "", "", "")
	for _, tc := range []struct {
		name     string
		pool     *crdv1beta2.ExternalIPPool
		ip       string
		families []corev1.IPFamily
		apiError error
		err      string
	}{
		{name: "automatic allocation before pool creation"},
		{name: "IPv6 allocation before pool creation", families: []corev1.IPFamily{corev1.IPv6Protocol}},
		{name: "automatic allocation from an empty pool", pool: emptyPool},
		{
			name:     "IPv6 allocation from an empty pool",
			pool:     emptyPool,
			families: []corev1.IPFamily{corev1.IPv6Protocol},
		},
		{
			name: "explicit IP requires an existing pool",
			ip:   "192.0.2.10",
			err:  "ExternalIPPool pool does not exist",
		},
		{
			name: "explicit IP requires pool ranges",
			pool: emptyPool,
			ip:   "192.0.2.10",
			err:  "ExternalIPPool pool does not contain any IP ranges",
		},
		{name: "invalid IP before pool creation", ip: "invalid", err: "IP invalid is not valid"},
		{
			name:     "invalid family before pool creation",
			families: []corev1.IPFamily{"invalid"},
			err:      "spec.ipFamilies entries must be IPv4 or IPv6",
		},
		{
			name:     "duplicate families before pool creation",
			families: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv4Protocol},
			err:      "spec.ipFamilies contains duplicate IP family IPv4",
		},
		{
			name:     "dual-stack allocation from an empty pool can wait for ranges",
			pool:     emptyPool,
			families: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol},
		},
		{
			name:     "pool lookup errors are not treated as missing pools",
			apiError: apierrors.NewServiceUnavailable("API server unavailable"),
			err:      "API server unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objects []runtime.Object
			if tc.pool != nil {
				objects = append(objects, tc.pool)
			}
			c := newController(nil, objects)
			if tc.apiError != nil {
				c.crdClient.(*fakeversioned.Clientset).PrependReactor("get", "externalippools",
					func(action k8stesting.Action) (bool, runtime.Object, error) {
						return true, nil, tc.apiError
					})
			}
			for _, operation := range []admv1.Operation{admv1.Create, admv1.Update} {
				t.Run(string(operation), func(t *testing.T) {
					egress := newEgressWithIPFamilies("egress", tc.ip, "pool", tc.families...)
					request := &admv1.AdmissionRequest{
						Operation: operation,
						Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
						Object:    runtime.RawExtension{Raw: marshal(t, egress)},
					}
					if operation == admv1.Update {
						old := newEgress("egress", "", "old-pool", nil, nil, nil)
						request.OldObject.Raw = marshal(t, old)
					}
					response := c.ValidateEgress(&admv1.AdmissionReview{Request: request})
					if tc.err == "" {
						require.True(t, response.Allowed, "%+v", response.Result)
						assert.Nil(t, response.Result)
					} else {
						require.False(t, response.Allowed)
						require.NotNil(t, response.Result)
						assert.Contains(t, response.Result.Message, tc.err)
					}
				})
			}
		})
	}
}

func TestValidateEgressBeforePoolAllocatorInitialization(t *testing.T) {
	tests := []struct {
		name        string
		ipRange     crdv1beta2.IPRange
		ip          string
		cached      bool
		missingPool bool
		apiError    error
		errMsg      string
	}{
		{
			name:    "IPv4 CIDR before cache update",
			ipRange: crdv1beta2.IPRange{CIDR: "192.0.2.0/24"},
			ip:      "192.0.2.10",
		},
		{
			name:    "IPv6 CIDR at allocator limit",
			ipRange: crdv1beta2.IPRange{CIDR: "2001:db8::/64"},
			ip:      "2001:db8::1:0",
		},
		{
			name:    "IPv4 range includes start",
			ipRange: crdv1beta2.IPRange{Start: "192.0.2.10", End: "192.0.2.20"},
			ip:      "192.0.2.10",
		},
		{
			name:    "IPv6 range includes end",
			ipRange: crdv1beta2.IPRange{Start: "2001:db8::10", End: "2001:db8::20"},
			ip:      "2001:db8::20",
		},
		{
			name:    "cache updated before allocator initialization",
			ipRange: crdv1beta2.IPRange{CIDR: "192.0.2.0/24"},
			ip:      "192.0.2.10",
			cached:  true,
		},
		{
			name:    "address outside pool",
			ipRange: crdv1beta2.IPRange{CIDR: "192.0.2.0/24"},
			ip:      "192.0.3.10",
			errMsg:  "IP 192.0.3.10 is not within the IP range",
		},
		{
			name:    "IPv4 CIDR first address remains excluded",
			ipRange: crdv1beta2.IPRange{CIDR: "192.0.2.0/24"},
			ip:      "192.0.2.0",
			errMsg:  "IP 192.0.2.0 is not within the IP range",
		},
		{
			name:    "IPv6 CIDR first address remains excluded",
			ipRange: crdv1beta2.IPRange{CIDR: "2001:db8::/64"},
			ip:      "2001:db8::",
			errMsg:  "IP 2001:db8:: is not within the IP range",
		},
		{
			name:    "IPv6 CIDR beyond allocator limit",
			ipRange: crdv1beta2.IPRange{CIDR: "2001:db8::/64"},
			ip:      "2001:db8::1:1",
			errMsg:  "IP 2001:db8::1:1 is not within the IP range",
		},
		{
			name:    "range beyond allocator limit",
			ipRange: crdv1beta2.IPRange{Start: "10.0.0.0", End: "10.2.0.0"},
			ip:      "10.1.0.0",
			errMsg:  "IP 10.1.0.0 is not within the IP range",
		},
		{
			name:     "API error during membership lookup",
			ipRange:  crdv1beta2.IPRange{CIDR: "192.0.2.0/24"},
			ip:       "192.0.2.10",
			cached:   true,
			apiError: apierrors.NewServiceUnavailable("API server unavailable"),
			errMsg:   "API server unavailable",
		},
		{
			name:        "pool deleted before membership lookup",
			ipRange:     crdv1beta2.IPRange{CIDR: "192.0.2.0/24"},
			ip:          "192.0.2.10",
			cached:      true,
			missingPool: true,
			errMsg:      "ExternalIPPool pool does not exist",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pool := &crdv1beta2.ExternalIPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "pool"},
				Spec:       crdv1beta2.ExternalIPPoolSpec{IPRanges: []crdv1beta2.IPRange{tt.ipRange}},
			}
			var objects []runtime.Object
			if !tt.missingPool {
				objects = append(objects, pool)
			}
			c := newController(nil, objects)
			// Keep the informer stopped to reproduce both cache and allocator delays deterministically.
			if tt.cached {
				require.NoError(t, c.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer().GetIndexer().Add(pool))
			}
			if tt.apiError != nil {
				client := c.crdClient.(*fakeversioned.Clientset)
				client.PrependReactor("get", "externalippools", func(action k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, tt.apiError
				})
			}
			require.False(t, c.externalIPAllocator.IPPoolExists(pool.Name))
			egress := newEgress("static", tt.ip, pool.Name, nil, nil, nil)
			egress.TypeMeta = metav1.TypeMeta{APIVersion: crdv1beta2.SchemeGroupVersion.String(), Kind: "Egress"}
			response := c.ValidateEgress(&admv1.AdmissionReview{Request: &admv1.AdmissionRequest{
				Operation: admv1.Create,
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
				Object:    runtime.RawExtension{Raw: marshal(t, egress)},
			}})
			if tt.errMsg == "" {
				assert.True(t, response.Allowed, "unexpected rejection: %+v", response.Result)
				assert.Nil(t, response.Result)
			} else {
				require.False(t, response.Allowed)
				require.NotNil(t, response.Result)
				assert.Contains(t, response.Result.Message, tt.errMsg)
			}
			assert.False(t, c.externalIPAllocator.IPPoolExists(pool.Name), "admission must not initialize the Pool allocator")
		})
	}
}

func TestCleanupDeletedPoolWithAdmission(t *testing.T) {
	for _, ips := range [][]string{
		{"10.10.10.1"},
		{"10.10.10.1", "2001:db8:10::1"},
		{"2001:db8:10::1", "10.10.10.1"},
	} {
		t.Run(fmt.Sprint(ips), func(t *testing.T) {
			egress := newDualStackEgress("cleanup", "deleted-pool", ips)
			c := newController(nil, []runtime.Object{egress})
			// Use a separate client for Pool lookups, as fake clients hold their lock while invoking reactors.
			c.externalIPAllocator = externalippool.NewExternalIPPoolController(
				fakeversioned.NewSimpleClientset(), c.crdInformerFactory.Crd().V1beta2().ExternalIPPools())
			c.EgressController.externalIPAllocator = c.externalIPAllocator
			// Validate the Controller's actual clearing patch before the tracker accepts it.
			c.crdClient.(*fakeversioned.Clientset).PrependReactor("patch", "egresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
				patch := action.(k8stesting.PatchAction)
				require.Equal(t, "v1beta2", patch.GetResource().Version)
				var body struct {
					Spec crdv1beta2.EgressSpec `json:"spec"`
				}
				require.NoError(t, json.Unmarshal(patch.GetPatch(), &body))
				next := egress.DeepCopy()
				next.Spec.EgressIPs = body.Spec.EgressIPs
				next.Spec.IPFamilies = body.Spec.IPFamilies
				response := c.ValidateEgress(&admv1.AdmissionReview{Request: &admv1.AdmissionRequest{
					Operation: admv1.Update,
					Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta2", Resource: "egresses"},
					Object:    runtime.RawExtension{Raw: marshal(t, next)}, OldObject: runtime.RawExtension{Raw: marshal(t, egress)},
				}})
				if !response.Allowed {
					return true, nil, fmt.Errorf("admission rejected cleanup: %s", response.Result.Message)
				}
				return false, nil, nil
			})
			_, _, err := c.syncEgressIP(egress)
			require.EqualError(t, err, "ExternalIPPool deleted-pool does not exist")
			stored, err := c.crdClient.CrdV1beta2().Egresses().Get(context.Background(), egress.Name, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Empty(t, stored.Spec.EgressIPs)
			parsed, err := parseSpecifiedEgressIPs(&egress.Spec)
			require.NoError(t, err)
			var wantFamilies []corev1.IPFamily
			if len(parsed) == 2 {
				for _, ip := range parsed {
					wantFamilies = append(wantFamilies, ip.family)
				}
			}
			assert.Equal(t, wantFamilies, stored.Spec.IPFamilies, "cleanup must retain dual-stack order and leave implicit single-stack selection unset")
		})
	}
}

func TestValidateClearingEgressIP(t *testing.T) {
	for _, tc := range []struct {
		name           string
		pool           *crdv1beta2.ExternalIPPool
		oldIP          string
		changePool     bool
		changeFamilies bool
		allowed        bool
	}{
		{name: "deleted pool", oldIP: "10.10.10.1", allowed: true},
		{name: "automatic allocation from a new missing pool", oldIP: "10.10.10.1", changePool: true, allowed: true},
		{name: "family change before pool creation", oldIP: "10.10.10.1", changeFamilies: true, allowed: true},
		{name: "family change incompatible with existing pool", pool: newExternalIPPool("pool", "10.10.10.0/24", "", ""), oldIP: "10.10.10.1", changeFamilies: true},
		{name: "recreated empty pool", pool: &crdv1beta2.ExternalIPPool{ObjectMeta: metav1.ObjectMeta{Name: "pool"}}, oldIP: "10.10.10.1", allowed: true},
		{name: "recreated dual-stack pool with obsolete IP", pool: newDualStackExternalIPPool("pool"), oldIP: "192.0.2.1", allowed: true},
		{name: "valid IP in dual-stack pool can be reallocated", pool: newDualStackExternalIPPool("pool"), oldIP: "10.10.10.1", allowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objects []runtime.Object
			if tc.pool != nil {
				objects = append(objects, tc.pool)
			}
			c := newController(nil, objects)
			stopCh := make(chan struct{})
			defer close(stopCh)
			c.crdInformerFactory.Start(stopCh)
			c.crdInformerFactory.WaitForCacheSync(stopCh)
			go c.externalIPAllocator.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, c.externalIPAllocator.HasSynced))
			old := newEgress("cleanup", tc.oldIP, "pool", nil, nil, nil)
			next := old.DeepCopy()
			next.Spec.EgressIPs = nil
			if tc.changePool {
				next.Spec.ExternalIPPool = "another-pool"
			}
			if tc.changeFamilies {
				next.Spec.IPFamilies = []corev1.IPFamily{corev1.IPv6Protocol}
			}
			err := c.validateEgressConfiguration(old, next)
			if tc.allowed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestValidateEgressIPFamilyOrdering(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ips      []string
		families []corev1.IPFamily
		err      string
	}{
		{
			name: "IPv4 first", ips: []string{"192.0.2.10", "2001:db8::10"},
			families: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol},
		},
		{
			name: "IPv6 first", ips: []string{"2001:db8::10", "192.0.2.10"},
			families: []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol},
		},
		{
			name: "IPv4 first with reversed families", ips: []string{"192.0.2.10", "2001:db8::10"},
			families: []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol},
			err:      "spec.egressIPs[0] has IP family IPv4 which does not match spec.ipFamilies[0] IPv6",
		},
		{
			name: "IPv6 first with reversed families", ips: []string{"2001:db8::10", "192.0.2.10"},
			families: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol},
			err:      "spec.egressIPs[0] has IP family IPv6 which does not match spec.ipFamilies[0] IPv4",
		},
		{
			name: "IPv4 first without families", ips: []string{"192.0.2.10", "2001:db8::10"},
		},
		{
			name: "IPv6 first without families", ips: []string{"2001:db8::10", "192.0.2.10"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			egress := newDualStackEgress("test", "", tc.ips)
			egress.Spec.IPFamilies = tc.families
			controller := &EgressController{}
			// Either ordering is accepted when addresses match the requested families.
			err := controller.validateEgressConfiguration(&crdv1beta2.Egress{}, egress)
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tc.err)
			}
		})
	}
}

func TestValidateV1beta1EgressProjection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		oldIPs      []string
		families    []corev1.IPFamily
		newIP       string
		changeIP    bool
		newPool     string
		deletedPool bool
		nativeV1    bool
		err         string
	}{
		{name: "IPv4 allocation conflicts with IPv6", families: []corev1.IPFamily{corev1.IPv6Protocol}, changeIP: true, newIP: "10.10.10.20", err: "IP family IPv4 which does not match spec.ipFamilies[0] IPv6"},
		{name: "IPv6 allocation conflicts with IPv4", families: []corev1.IPFamily{corev1.IPv4Protocol}, changeIP: true, newIP: "2001:db8:10::20", err: "IP family IPv6 which does not match spec.ipFamilies[0] IPv4"},
		{name: "IPv4-mapped allocation is rejected", families: []corev1.IPFamily{corev1.IPv6Protocol}, changeIP: true, newIP: "::ffff:10.10.10.20", err: "address ::ffff:10.10.10.20 is IPv4-mapped IPv6; use 10.10.10.20 instead"},
		{name: "replacing IPv6 with IPv4", oldIPs: []string{"2001:db8:10::10"}, families: []corev1.IPFamily{corev1.IPv6Protocol}, changeIP: true, newIP: "10.10.10.20", err: "IP family IPv4 which does not match spec.ipFamilies[0] IPv6"},
		{name: "allocate matching IPv6", families: []corev1.IPFamily{corev1.IPv6Protocol}, changeIP: true, newIP: "2001:db8:10::20"},
		{name: "replace matching IPv6", oldIPs: []string{"2001:db8:10::10"}, families: []corev1.IPFamily{corev1.IPv6Protocol}, changeIP: true, newIP: "2001:db8:10::20"},
		{name: "clear IPv6", oldIPs: []string{"2001:db8:10::10"}, families: []corev1.IPFamily{corev1.IPv6Protocol}, changeIP: true},
		{name: "clear IPv6 after pool deletion", oldIPs: []string{"2001:db8:10::10"}, families: []corev1.IPFamily{corev1.IPv6Protocol}, changeIP: true, deletedPool: true},
		{name: "change to compatible pool before allocation", families: []corev1.IPFamily{corev1.IPv6Protocol}, newPool: "ipv6-pool"},
		{name: "change to incompatible pool before allocation", families: []corev1.IPFamily{corev1.IPv6Protocol}, newPool: "ipv4-pool", err: "IP family IPv6 is not available in ExternalIPPool ipv4-pool"},
		{name: "change to missing pool before allocation", families: []corev1.IPFamily{corev1.IPv6Protocol}, newPool: "missing-pool"},
		{name: "change pool and allocated IPv6", oldIPs: []string{"2001:db8:10::10"}, families: []corev1.IPFamily{corev1.IPv6Protocol}, newPool: "ipv6-pool", changeIP: true, newIP: "2001:db8:20::20"},
		{name: "change pool keeping an IP outside its ranges", oldIPs: []string{"10.10.10.10"}, families: []corev1.IPFamily{corev1.IPv4Protocol}, newPool: "ipv4-pool", err: "IP 10.10.10.10 is not within the IP range"},
		{name: "metadata update after pool deletion", oldIPs: []string{"2001:db8:10::10"}, families: []corev1.IPFamily{corev1.IPv6Protocol}, deletedPool: true},
		{name: "no explicit family remains unspecified", changeIP: true, newIP: "10.10.10.20"},
		{name: "native v1beta1 may change IP family", oldIPs: []string{"2001:db8:10::10"}, nativeV1: true, changeIP: true, newIP: "10.10.10.20"},
		{name: "native v1beta1 may reference a missing pool without an IP", nativeV1: true, newPool: "missing-pool"},
		{name: "dual-stack metadata update", oldIPs: []string{"10.10.10.10", "2001:db8:10::10"}, families: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol}},
		{name: "dual-stack IP update cannot discard hidden IP", oldIPs: []string{"10.10.10.10", "2001:db8:10::10"}, changeIP: true, newIP: "10.10.10.20", err: "v1beta1 clients cannot change the IP configuration of a dual-stack Egress"},
		{name: "dual-stack IP clearing cannot discard hidden IP", oldIPs: []string{"10.10.10.10", "2001:db8:10::10"}, changeIP: true, err: "v1beta1 clients cannot change the IP configuration of a dual-stack Egress"},
		{name: "dual-stack pool update cannot discard hidden IP", oldIPs: []string{"10.20.10.10", "2001:db8:10::10"}, newPool: "ipv4-pool", deletedPool: true, err: "v1beta1 clients cannot change the IP configuration of a dual-stack Egress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := []runtime.Object{
				newExternalIPPool("ipv4-pool", "10.20.10.0/24", "", ""),
				newExternalIPPool("ipv6-pool", "2001:db8:20::/64", "", ""),
			}
			if !tc.deletedPool {
				objects = append(objects, newDualStackExternalIPPool("pool"))
			}
			c := newController(nil, objects)
			stopCh := make(chan struct{})
			defer close(stopCh)
			c.crdInformerFactory.Start(stopCh)
			c.crdInformerFactory.WaitForCacheSync(stopCh)
			go c.externalIPAllocator.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, c.externalIPAllocator.HasSynced))

			original := newDualStackEgress("projection", "pool", tc.oldIPs)
			original.Spec.IPFamilies = tc.families
			original.APIVersion, original.Kind = crdv1beta2.SchemeGroupVersion.String(), "Egress"
			var object unstructured.Unstructured
			require.NoError(t, json.Unmarshal(marshal(t, original), &object))
			legacy, status := crdconversion.ConvertEgress(&object, crdv1beta1.SchemeGroupVersion.String())
			require.Equal(t, metav1.StatusSuccess, status.Status)
			if tc.nativeV1 {
				legacy.SetAnnotations(nil)
			}
			next := legacy.DeepCopy()
			next.SetLabels(map[string]string{"app": "updated"})
			if tc.changeIP {
				require.NoError(t, unstructured.SetNestedField(next.Object, tc.newIP, "spec", "egressIP"))
			}
			if tc.newPool != "" {
				require.NoError(t, unstructured.SetNestedField(next.Object, tc.newPool, "spec", "externalIPPool"))
			}
			response := c.ValidateEgress(&admv1.AdmissionReview{Request: &admv1.AdmissionRequest{
				Operation: admv1.Update,
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "egresses"},
				Object:    runtime.RawExtension{Raw: marshal(t, next)}, OldObject: runtime.RawExtension{Raw: marshal(t, legacy)},
			}})
			if tc.err != "" {
				require.False(t, response.Allowed)
				require.NotNil(t, response.Result)
				assert.Contains(t, response.Result.Message, tc.err)
				return
			}
			require.True(t, response.Allowed, "%+v", response.Result)
			converted, status := crdconversion.ConvertEgress(next, crdv1beta2.SchemeGroupVersion.String())
			require.Equal(t, metav1.StatusSuccess, status.Status)
			var restored crdv1beta2.Egress
			require.NoError(t, json.Unmarshal(marshal(t, converted), &restored))
			if !tc.nativeV1 {
				assert.Equal(t, tc.families, restored.Spec.IPFamilies)
			}
			if tc.changeIP {
				if tc.newIP == "" {
					assert.Empty(t, restored.Spec.EgressIPs)
				} else {
					assert.Equal(t, []string{tc.newIP}, restored.Spec.EgressIPs)
				}
			} else {
				assert.Equal(t, tc.oldIPs, restored.Spec.EgressIPs)
			}
		})
	}
}

func TestValidateEgressConversionAnnotation(t *testing.T) {
	v2 := newEgress("projection", "10.10.10.1", "", nil, nil, nil)
	v2.Spec.IPFamilies = []corev1.IPFamily{corev1.IPv4Protocol}
	v2.APIVersion, v2.Kind = crdv1beta2.SchemeGroupVersion.String(), "Egress"
	var object unstructured.Unstructured
	require.NoError(t, json.Unmarshal(marshal(t, v2), &object))
	legacy, status := crdconversion.ConvertEgress(&object, crdv1beta1.SchemeGroupVersion.String())
	require.Equal(t, metav1.StatusSuccess, status.Status)
	for _, tc := range []struct {
		name    string
		mutate  func(*unstructured.Unstructured)
		allowed bool
	}{
		{name: "ordinary label update", allowed: true, mutate: func(o *unstructured.Unstructured) { o.SetLabels(map[string]string{"app": "updated"}) }},
		{name: "old client changes visible IP", allowed: true, mutate: func(o *unstructured.Unstructured) {
			require.NoError(t, unstructured.SetNestedField(o.Object, "10.10.10.2", "spec", "egressIP"))
		}},
		{name: "annotation changes hidden IP", mutate: func(o *unstructured.Unstructured) {
			annotations := o.GetAnnotations()
			var envelope map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(annotations["crd.antrea.io/conversion-data"]), &envelope))
			envelope["data"].(map[string]interface{})["egressIPs"] = []interface{}{"192.0.2.99"}
			raw, err := json.Marshal(envelope)
			require.NoError(t, err)
			annotations["crd.antrea.io/conversion-data"] = string(raw)
			o.SetAnnotations(annotations)
		}},
		{name: "annotation removed", mutate: func(o *unstructured.Unstructured) { o.SetAnnotations(nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := legacy.DeepCopy()
			tc.mutate(next)
			c := newController(nil, nil)
			response := c.ValidateEgress(&admv1.AdmissionReview{Request: &admv1.AdmissionRequest{
				Operation: admv1.Update,
				Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: "v1beta1", Resource: "egresses"},
				Object:    runtime.RawExtension{Raw: marshal(t, next)}, OldObject: runtime.RawExtension{Raw: marshal(t, legacy)},
			}})
			assert.Equal(t, tc.allowed, response.Allowed, "%+v", response.Result)
		})
	}
}

func TestEgressControllerValidateEgressGateway(t *testing.T) {
	const gateway = "192.168.1.145"
	pool := newExternalIPPool("bar", "192.168.1.144/28", "", "")
	pool.Spec.Subnets = []crdv1beta2.SubnetInfo{{Gateway: gateway, PrefixLength: 28}}
	for _, tt := range []struct {
		name    string
		ip      string
		oldIP   string
		legacy  bool
		allowed bool
	}{
		{name: "v1beta2 create with gateway", ip: gateway},
		{name: "v1beta1 create with gateway", ip: gateway, legacy: true},
		{name: "update IP to gateway", ip: gateway, oldIP: "192.168.1.146"},
		{name: "v1beta2 selector update retaining gateway", ip: gateway, oldIP: gateway, allowed: true},
		{name: "v1beta1 selector update retaining gateway", ip: gateway, oldIP: gateway, legacy: true, allowed: true},
		{name: "clear gateway IP", oldIP: gateway, allowed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stopCh := make(chan struct{})
				controller := newController(nil, []runtime.Object{pool.DeepCopy()})
				defer func() {
					close(stopCh)
					controller.queue.ShutDown()
					controller.egressGroupStore.Stop()
					controller.crdInformerFactory.Shutdown()
				}()
				controller.crdInformerFactory.Start(stopCh)
				controller.crdInformerFactory.WaitForCacheSync(stopCh)
				go controller.externalIPAllocator.Run(stopCh)
				require.True(t, cache.WaitForCacheSync(stopCh, controller.externalIPAllocator.HasSynced))

				version := crdv1beta2.SchemeGroupVersion.Version
				if tt.legacy {
					version = crdv1beta1.SchemeGroupVersion.Version
				}
				makeEgress := func(ip string, selector *metav1.LabelSelector) runtime.Object {
					if tt.legacy {
						return &crdv1beta1.Egress{
							ObjectMeta: metav1.ObjectMeta{Name: "foo"},
							Spec: crdv1beta1.EgressSpec{
								EgressIP: ip, ExternalIPPool: pool.Name,
								AppliedTo: crdv1beta1.AppliedTo{PodSelector: selector},
							},
						}
					}
					return newEgress("foo", ip, pool.Name, selector, nil, nil)
				}
				selector := &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}}
				request := &admv1.AdmissionRequest{
					Resource:  metav1.GroupVersionResource{Group: "crd.antrea.io", Version: version, Resource: "egresses"},
					Name:      "foo",
					Operation: admv1.Create,
					Object:    runtime.RawExtension{Raw: marshal(t, makeEgress(tt.ip, selector))},
				}
				if tt.oldIP != "" {
					request.Operation = admv1.Update
					request.OldObject = runtime.RawExtension{Raw: marshal(t, makeEgress(tt.oldIP, nil))}
				}
				expected := &admv1.AdmissionResponse{Allowed: tt.allowed}
				if !tt.allowed {
					expected.Result = &metav1.Status{Message: "IP " + gateway + " is reserved as the subnet gateway in ExternalIPPool " + pool.Name}
				}
				assert.Equal(t, expected, controller.ValidateEgress(&admv1.AdmissionReview{Request: request}))
			})
		})
	}
}

func TestValidateClearingDualStackEgressIPs(t *testing.T) {
	for _, tc := range []struct {
		name        string
		oldFamilies []corev1.IPFamily
		newFamilies []corev1.IPFamily
		allowed     bool
	}{
		{
			name: "preserve explicit families", oldFamilies: []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol},
			newFamilies: []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol}, allowed: true,
		},
		{
			name: "infer families from obsolete IPs", newFamilies: []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol}, allowed: true,
		},
		{
			name: "do not exempt a family change", oldFamilies: []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol},
			newFamilies: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol},
		},
		{
			name: "do not exempt families that differ from obsolete IPs", newFamilies: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The Pool has been recreated with only IPv4 ranges. Clearing stale addresses must be admitted
			// even though allocating the requested IPv6 replacement is not currently possible.
			pool := newExternalIPPool("pool", "192.0.2.0/24", "", "")
			controller := startEgressIPController(t, pool)
			old := newDualStackEgress("egress", pool.Name, []string{"2001:db8:10::2", "10.10.10.2"})
			old.Spec.IPFamilies = tc.oldFamilies
			next := old.DeepCopy()
			next.Spec.EgressIPs = nil
			next.Spec.IPFamilies = tc.newFamilies
			err := controller.validateEgressConfiguration(old, next)
			if tc.allowed {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "IP family IPv6 is not available")
			}
		})
	}
}

func TestValidateEgressIPOverlap(t *testing.T) {
	for _, tt := range []struct {
		name                string
		existing, requested []string
		allowed             bool
	}{
		{name: "single-stack sharing", existing: []string{"192.0.2.1"}, requested: []string{"192.0.2.1"}, allowed: true},
		{name: "dual-stack sharing in opposite order", existing: []string{"192.0.2.1", "2001:db8::1"}, requested: []string{"2001:db8::1", "192.0.2.1"}, allowed: true},
		{name: "canonical IPv6 sharing", existing: []string{"2001:db8::1"}, requested: []string{"2001:0db8:0000::1"}, allowed: true},
		{name: "disjoint IPs", existing: []string{"192.0.2.1", "2001:db8::1"}, requested: []string{"192.0.2.2", "2001:db8::2"}, allowed: true},
		{name: "single-stack overlaps dual-stack", existing: []string{"192.0.2.1", "2001:db8::1"}, requested: []string{"192.0.2.1"}},
		{name: "dual-stack overlaps single-stack", existing: []string{"192.0.2.1"}, requested: []string{"192.0.2.1", "2001:db8::1"}},
		{name: "different IPv6 peer", existing: []string{"192.0.2.1", "2001:db8::1"}, requested: []string{"192.0.2.1", "2001:db8::2"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			existing := newDualStackEgress("existing", "", tt.existing)
			c := newController(nil, []runtime.Object{existing})
			require.NoError(t, c.egressIndexer.Add(existing))
			requested := newDualStackEgress("requested", "", tt.requested)
			allowed, msg := c.validateV1beta2EgressRequest(admv1.Create, &crdv1beta2.Egress{}, requested)
			assert.Equal(t, tt.allowed, allowed, msg)
			if !tt.allowed {
				assert.Contains(t, msg, "partially overlap with Egress existing")
			}
			if len(tt.requested) == 1 {
				legacy := &crdv1beta1.Egress{ObjectMeta: requested.ObjectMeta, Spec: crdv1beta1.EgressSpec{EgressIP: tt.requested[0]}}
				allowed, msg = c.validateV1beta1EgressRequest(admv1.Create, &crdv1beta1.Egress{}, legacy)
				assert.Equal(t, tt.allowed, allowed, msg)
			}
		})
	}
}

func TestValidateEgressIPOverlapUsesIndex(t *testing.T) {
	var objects []runtime.Object
	for i := range 1000 {
		objects = append(objects, newDualStackEgress(fmt.Sprintf("egress-%d", i), "", []string{fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)}))
	}
	c := newController(nil, objects)
	for _, object := range objects {
		require.NoError(t, c.egressIndexer.Add(object))
	}
	client := c.crdClient.(*fakeversioned.Clientset)
	require.NoError(t, c.validateEgressIPOverlap("new", "", []string{"192.0.2.1", "2001:db8::1"}, true))
	require.NoError(t, c.validateEgressIPOverlap("shared", "", []string{"10.0.0.1"}, true))
	assert.Empty(t, client.Actions(), "disjoint allocations and complete sharing must use only the index")
	require.ErrorContains(t, c.validateEgressIPOverlap("overlap", "", []string{"10.0.0.1", "2001:db8::1"}, true), "partially overlap")
	require.Len(t, client.Actions(), 1)
	assert.Equal(t, "get", client.Actions()[0].GetVerb())
	assert.Equal(t, "egress-0", client.Actions()[0].(k8stesting.GetAction).GetName())
}

func TestPoolChangeRejectsDuplicateEgressReservation(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	ips := []string{"10.10.10.1"}
	owner := newDualStackEgress("owner", pool.Name, ips)
	c := startEgressIPController(t, pool, owner)
	old := newDualStackEgress("second", "", ips)
	next := old.DeepCopy()
	next.Spec.ExternalIPPool = pool.Name
	allowed, reason := c.validateV1beta2EgressRequest(admv1.Update, old, next)
	require.False(t, allowed)
	assert.Contains(t, reason, "pool reservations cannot be shared")

	legacy := &crdv1beta1.Egress{ObjectMeta: old.ObjectMeta, Spec: crdv1beta1.EgressSpec{EgressIP: ips[0]}}
	updated := legacy.DeepCopy()
	updated.Spec.ExternalIPPool = pool.Name
	allowed, reason = c.validateV1beta1EgressRequest(admv1.Update, legacy, updated)
	require.False(t, allowed)
	assert.Contains(t, reason, "pool reservations cannot be shared")
}

func TestValidateEgressIPOverlapStaleCandidate(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		t.Run(fmt.Sprintf("deleted=%t", deleted), func(t *testing.T) {
			stale := newDualStackEgress("existing", "", []string{"192.0.2.1"})
			var objects []runtime.Object
			if !deleted {
				objects = append(objects, newDualStackEgress("existing", "", []string{"192.0.2.2"}))
			}
			c := newController(nil, objects)
			require.NoError(t, c.egressIndexer.Add(stale))
			require.NoError(t, c.validateEgressIPOverlap("new", "", []string{"192.0.2.1", "2001:db8::1"}, true))
		})
	}
}

func TestPoolOnlyUpdateWithExistingPartialOverlap(t *testing.T) {
	pool := newDualStackExternalIPPool("destination")
	owner := newDualStackEgress("owner", "", []string{"10.10.10.1", "2001:db8:10::1"})
	c := startEgressIPController(t, pool, owner)
	old := newDualStackEgress("existing", "source", []string{"10.10.10.1"})
	legacy := &crdv1beta1.Egress{ObjectMeta: old.ObjectMeta, Spec: crdv1beta1.EgressSpec{
		EgressIP: old.Spec.EgressIPs[0], ExternalIPPool: old.Spec.ExternalIPPool,
	}}
	for _, destination := range []string{"", pool.Name} {
		next := old.DeepCopy()
		next.Spec.ExternalIPPool = destination
		allowed, reason := c.validateV1beta2EgressRequest(admv1.Update, old, next)
		updated := legacy.DeepCopy()
		updated.Spec.ExternalIPPool = destination
		legacyAllowed, legacyReason := c.validateV1beta1EgressRequest(admv1.Update, legacy, updated)
		if destination == "" {
			assert.True(t, allowed, reason)
			assert.True(t, legacyAllowed, legacyReason)
		} else {
			assert.False(t, allowed)
			assert.Contains(t, reason, "managed by an ExternalIPPool cannot be shared")
			assert.False(t, legacyAllowed)
			assert.Contains(t, legacyReason, "managed by an ExternalIPPool cannot be shared")
		}
	}
}

func TestValidateEgressIPOverlapWithPoolManagedIPs(t *testing.T) {
	pool := newDualStackExternalIPPool("pool")
	otherPool := newDualStackExternalIPPool("other-pool")
	ips := []string{"10.10.10.1", "2001:db8:10::1"}
	for _, tt := range []struct {
		name, existingPool, newPool string
	}{
		{"manual with pool-managed", pool.Name, ""},
		{"pool-managed with manual", "", pool.Name},
		{"different pools", pool.Name, otherPool.Name},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The initial objects model pools with overlapping ranges already present in the API.
			owner := newDualStackEgress("owner", tt.existingPool, ips)
			c := startEgressIPController(t, pool, otherPool, owner)
			request := newDualStackEgress("request", tt.newPool, []string{"2001:0db8:10::1", ips[0]})
			allowed, reason := c.validateV1beta2EgressRequest(admv1.Create, &crdv1beta2.Egress{}, request)
			assert.False(t, allowed)
			assert.Contains(t, reason, "managed by an ExternalIPPool cannot be shared")
		})
	}
}
