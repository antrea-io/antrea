// Copyright 2023 Antrea Authors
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

package webhook

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

var (
	unstructuredTestData = map[string]interface{}{
		"kind":       "kind",
		"apiVersion": "apiVersion",
	}
	invalidTestData = map[string]interface{}{
		"test": "test",
	}
	unsupportedGVKTestData = &unstructured.Unstructured{
		Object: map[string]interface{}{
			"kind":       "APIVersions",
			"apiVersion": "v1",
		},
	}

	rawData, _        = json.Marshal(unstructuredTestData)
	invalidRawData, _ = json.Marshal(invalidTestData)

	testConvertFunc = func(Object *unstructured.Unstructured, version string) (*unstructured.Unstructured, metav1.Status) {
		if Object.GetAPIVersion() == "" || Object.GetKind() == "" {
			return nil, metav1.Status{
				Status: metav1.StatusFailure,
			}
		}
		return &unstructured.Unstructured{}, metav1.Status{
			Status: metav1.StatusSuccess,
		}
	}

	dummyTarget = "http://127.0.0.1"
)

func TestHandleCRDConversion(t *testing.T) {
	testCases := []struct {
		name               string
		contentType        string
		requestBody        interface{}
		expectedStatusCode int
		expectedBody       string
	}{
		{
			name:               "invalid content type",
			contentType:        contentTypeHtml,
			expectedStatusCode: http.StatusUnsupportedMediaType,
		},
		{
			name:               "invalid request body",
			contentType:        contentTypeJson,
			expectedStatusCode: http.StatusBadRequest,
		},
		{
			name:               "unsupported GVK",
			contentType:        contentTypeJson,
			expectedStatusCode: http.StatusBadRequest,
			requestBody:        unsupportedGVKTestData,
		},
		// The handler reports conversion failures with a 200 status code, so the success
		// cases also check the conversion result.
		{
			name:               "conversion successful",
			contentType:        contentTypeJson,
			expectedStatusCode: http.StatusOK,
			requestBody:        newTestConversionReview(rawData),
			expectedBody:       `"status":"Success"`,
		},
		{
			name:               "large object within limit",
			contentType:        contentTypeJson,
			expectedStatusCode: http.StatusOK,
			requestBody:        newTestConversionReview(newLargeTestObject(3 * 1024 * 1024)),
			expectedBody:       `"status":"Success"`,
		},
		{
			name:               "request body too large",
			contentType:        contentTypeJson,
			expectedStatusCode: http.StatusBadRequest,
			requestBody:        newTestConversionReview(newLargeTestObject(maxConversionRequestBodySize)),
			expectedBody:       "failed to read request body",
		},
	}

	fn := HandleCRDConversion(testConvertFunc)
	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			resp := httptest.NewRecorder()
			b, _ := json.Marshal(tt.requestBody)
			request := httptest.NewRequest("", dummyTarget, bytes.NewReader(b))
			request.Header.Add("content-Type", tt.contentType)
			fn(resp, request)
			assert.Equal(t, tt.expectedStatusCode, resp.Code)
			if tt.expectedBody != "" {
				assert.Contains(t, resp.Body.String(), tt.expectedBody)
			}
		})
	}
}

func TestDoConversionV1(t *testing.T) {
	testCases := []struct {
		name                   string
		requestBody            []byte
		convertFunc            func(Object *unstructured.Unstructured, version string) (*unstructured.Unstructured, metav1.Status)
		expectedResponseStatus string
	}{
		{
			name:                   "conversion successful",
			requestBody:            rawData,
			convertFunc:            testConvertFunc,
			expectedResponseStatus: metav1.StatusSuccess,
		},
		{
			name:                   "conversion failed",
			requestBody:            invalidRawData,
			convertFunc:            testConvertFunc,
			expectedResponseStatus: metav1.StatusFailure,
		},
	}

	for _, tt := range testCases {
		req := &apiextensionsv1.ConversionRequest{
			UID:               "uid",
			DesiredAPIVersion: "v1",
			Objects: []runtime.RawExtension{
				{
					Raw: tt.requestBody,
				},
			},
		}
		t.Run(tt.name, func(t *testing.T) {
			resp := doConversionV1(req, tt.convertFunc)
			assert.Equal(t, tt.expectedResponseStatus, resp.Result.Status)
		})
	}
}

func TestGetOutputSerializer(t *testing.T) {
	testCases := []struct {
		name       string
		accept     string
		expectNil  bool
		expectYAML bool
		expectJSON bool
	}{
		{
			name:       "empty accept defaults to JSON",
			accept:     "",
			expectJSON: true,
		},
		{
			name:       "explicit JSON",
			accept:     "application/json",
			expectJSON: true,
		},
		{
			name:       "explicit YAML",
			accept:     "application/yaml",
			expectYAML: true,
		},
		{
			name:       "wildcard defaults to JSON",
			accept:     "*/*",
			expectJSON: true,
		},
		{
			name:       "YAML preferred over JSON via q-value",
			accept:     "application/json;q=0.5, application/yaml;q=0.9",
			expectYAML: true,
		},
		{
			name:       "JSON preferred via q-value",
			accept:     "application/json;q=0.9, application/yaml;q=0.5",
			expectJSON: true,
		},
		{
			name:      "unsupported media type",
			accept:    "text/html",
			expectNil: true,
		},
	}
	jsonSerializer := serializers[mediaType{"application", "json"}]
	yamlSerializer := serializers[mediaType{"application", "yaml"}]
	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			got := getOutputSerializer(tt.accept)
			switch {
			case tt.expectNil:
				assert.Nil(t, got)
			case tt.expectYAML:
				assert.Equal(t, yamlSerializer, got)
			case tt.expectJSON:
				assert.Equal(t, jsonSerializer, got)
			default:
				assert.Contains(t, []runtime.Serializer{jsonSerializer, yamlSerializer}, got)
			}
		})
	}
}

func newTestConversionReview(data []byte) *apiextensionsv1.ConversionReview {
	return &apiextensionsv1.ConversionReview{
		TypeMeta: metav1.TypeMeta{
			Kind:       "ConversionReview",
			APIVersion: "apiextensions.k8s.io/v1",
		},
		Request: &apiextensionsv1.ConversionRequest{
			UID:               "uid",
			DesiredAPIVersion: "v1",
			Objects: []runtime.RawExtension{
				{
					Raw: data,
				},
			},
		},
	}
}

// newLargeTestObject returns a valid object for testConvertFunc, padded with a field of
// size bytes.
func newLargeTestObject(size int) []byte {
	return []byte(`{"kind":"kind","apiVersion":"apiVersion","data":"` + strings.Repeat("a", size) + `"}`)
}
