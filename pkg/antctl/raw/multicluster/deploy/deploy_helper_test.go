// Copyright 2022 Antrea Authors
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

package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakedisco "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/restmapper"
	coretesting "k8s.io/client-go/testing"

	mcscheme "antrea.io/antrea/v2/pkg/antctl/raw/multicluster/scheme"
)

func TestCreateResources(t *testing.T) {
	fakeDynamicClient := dynamicfake.NewSimpleDynamicClient(mcscheme.Scheme)
	fakeDynamicClient.PrependReactor("create", "customresourcedefinitions", func(action coretesting.Action) (bool, runtime.Object, error) {
		crd := action.(coretesting.CreateAction).GetObject().(*unstructured.Unstructured)
		metadata, ok := crd.UnstructuredContent()["metadata"].(map[string]interface{})
		if ok && metadata["name"] == "clustersets.multicluster.crd.antrea.io" {
			return true, nil, k8serrors.NewAlreadyExists(schema.GroupResource{Resource: "customresourcedefinitions"}, "clustersets")
		}
		return true, nil, nil
	})
	fakeDynamicClient.PrependReactor("get", "customresourcedefinitions", func(action coretesting.Action) (bool, runtime.Object, error) {
		if action.(coretesting.GetAction).GetName() == "clustersets.multicluster.crd.antrea.io" {
			return true, &unstructured.Unstructured{
				Object: map[string]interface{}{
					"apiVersion": "apiextensions.k8s.io/v1",
					"kind":       "customresourcedefinitions",
					"metadata": map[string]interface{}{
						"name": "clustersets.multicluster.crd.antrea.io",
					},
				},
			}, nil
		}
		return true, nil, nil
	})
	fakeDynamicClient.PrependReactor("update", "customresourcedefinitions", func(action coretesting.Action) (bool, runtime.Object, error) {
		crd := action.(coretesting.UpdateAction).GetObject().(*unstructured.Unstructured)
		metadata, ok := crd.UnstructuredContent()["metadata"].(map[string]interface{})
		if ok && metadata["name"] == "clustersets.multicluster.crd.antrea.io" {
			return true, &unstructured.Unstructured{
				Object: map[string]interface{}{
					"apiVersion": "apiextensions.k8s.io/v1",
					"kind":       "customresourcedefinitions",
					"metadata": map[string]interface{}{
						"name":            "clustersets.multicluster.crd.antrea.io",
						"resourceVersion": "100",
					},
				},
			}, nil
		}
		return true, nil, nil
	})
	fakeDiscoveryClient := &fakedisco.FakeDiscovery{Fake: &coretesting.Fake{}}
	fakeDiscoveryClient.Resources = []*metav1.APIResourceList{
		{
			GroupVersion: apiextensionsv1.SchemeGroupVersion.String(),
			APIResources: []metav1.APIResource{
				{Name: "customresourcedefinitions", Namespaced: false, Kind: "CustomResourceDefinition"},
			},
		},
	}
	apiGroupResources, _ := restmapper.GetAPIGroupResources(fakeDiscoveryClient)
	cmd := &cobra.Command{}
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	file := filepath.Join("..", "..", "..", "..", "..", "multicluster", "build", "yamls", "antrea-multicluster-leader-global.yml")
	content, err := os.ReadFile(file)
	if err != nil {
		t.Errorf("Failed to open the file %s", file)
	}
	err = createResources(cmd, apiGroupResources, fakeDynamicClient, content)
	assert.NoError(t, err)
	assert.Contains(t, buf.String(), "CustomResourceDefinition/clustersets.multicluster.crd.antrea.io configured\n")
}

func TestDeployVerifiedManifest(t *testing.T) {
	const content = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: verified\n  namespace: kube-system\ndata:\n  key: value\n"
	checksum := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	for _, tt := range []struct {
		name     string
		explicit bool
		local    bool
		tampered bool
		embedded bool
	}{
		{name: "embedded default", embedded: true},
		{name: "embedded matching checksum", embedded: true, explicit: true},
		{name: "embedded wrong checksum", embedded: true, explicit: true, tampered: true},
		{name: "caller checksum", explicit: true},
		{name: "local checksum", explicit: true, local: true},
		{name: "tampered download", explicit: true, tampered: true},
		{name: "tampered local file", explicit: true, local: true, tampered: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var received []map[string]interface{}
			var requests int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				requests++
				namespace := "custom"
				if tt.local {
					namespace = "kube-system"
				}
				assert.Equal(t, "/api/v1/namespaces/"+namespace+"/configmaps", req.URL.Path)
				assert.Equal(t, http.MethodPost, req.Method)
				var obj map[string]interface{}
				if !assert.NoError(t, json.NewDecoder(req.Body).Decode(&obj)) {
					return
				}
				received = append(received, obj)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				assert.NoError(t, json.NewEncoder(w).Encode(obj))
			}))
			defer server.Close()
			config := filepath.Join(t.TempDir(), "kubeconfig")
			configData := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: %s
  name: test
contexts:
- context:
    cluster: test
    user: test
  name: test
current-context: test
users:
- name: test
  user: {}
`, server.URL)
			require.NoError(t, os.WriteFile(config, []byte(configData), 0600))
			cmd := &cobra.Command{}
			cmd.SetContext(context.Background())
			cmd.Flags().String("kubeconfig", config, "")
			output := new(bytes.Buffer)
			cmd.SetOut(output)

			previous := getAPIGroupResources
			getAPIGroupResources = func(k8sClient kubernetes.Interface) ([]*restmapper.APIGroupResources, error) {
				if tt.tampered {
					t.Error("Kubernetes discovery called before integrity verification")
				}
				return []*restmapper.APIGroupResources{{
					Group:              metav1.APIGroup{Versions: []metav1.GroupVersionForDiscovery{{GroupVersion: "v1", Version: "v1"}}, PreferredVersion: metav1.GroupVersionForDiscovery{GroupVersion: "v1", Version: "v1"}},
					VersionedResources: map[string][]metav1.APIResource{"v1": {{Name: "configmaps", SingularName: "configmap", Namespaced: true, Kind: "ConfigMap"}}},
				}}, nil
			}
			t.Cleanup(func() { getAPIGroupResources = previous })
			body := content
			if tt.tampered {
				body += "# changed\n"
			}
			setEmbeddedManifests(t, nil, nil)
			if tt.embedded {
				embeddedLeaderManifest = []byte("leader")
				embeddedMemberManifest = []byte(body)
			}
			setManifestTransport(t, func(req *http.Request) (*http.Response, error) {
				if tt.embedded || tt.local {
					t.Errorf("unexpected manifest download %s", req.URL)
				}
				return manifestResponse(body), nil
			})
			filename := ""
			if tt.local {
				filename = filepath.Join(t.TempDir(), "manifest.yml")
				require.NoError(t, os.WriteFile(filename, []byte(body), 0600))
			}
			expectedChecksum := ""
			if tt.explicit {
				expectedChecksum = checksum
			}
			releaseVersion := "v2.4.0"
			if tt.embedded {
				releaseVersion = ""
			}
			releaseVersion, err := validateManifestOptions(releaseVersion, filename, expectedChecksum)
			require.NoError(t, err)
			err = deploy(cmd, memberRole, releaseVersion, "custom", filename, expectedChecksum)
			if tt.tampered {
				require.ErrorContains(t, err, "SHA-256 mismatch")
				assert.Zero(t, requests, "failed verification must not contact Kubernetes")
				assert.Empty(t, output.String())
				return
			}
			require.NoError(t, err)
			require.Len(t, received, 1)
			metadata := received[0]["metadata"].(map[string]interface{})
			assert.Equal(t, "verified", metadata["name"])
			namespace := "custom"
			if tt.local {
				namespace = "kube-system"
			}
			assert.Equal(t, namespace, metadata["namespace"])
			assert.Contains(t, output.String(), "ConfigMap/verified created")
		})
	}
}
