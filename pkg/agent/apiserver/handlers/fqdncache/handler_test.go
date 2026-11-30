// Copyright 2025 Antrea Authors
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

package fqdncache

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"antrea.io/antrea/v2/pkg/agent/apis"
	"antrea.io/antrea/v2/pkg/agent/types"
	queriertest "antrea.io/antrea/v2/pkg/querier/testing"
)

func TestFqdnCacheQuery(t *testing.T) {
	expirationTime := time.Now().Add(1 * time.Hour).UTC()
	tests := []struct {
		name                 string
		filteredCacheEntries []types.DnsCacheEntry
		expectedResponse     []apis.FQDNCacheResponse
	}{
		{
			name: "FQDN cache exists - multiple addresses multiple domains",
			filteredCacheEntries: []types.DnsCacheEntry{
				{
					FQDNName:       "example.com",
					IPAddress:      net.ParseIP("10.0.0.1"),
					ExpirationTime: expirationTime,
				},
				{
					FQDNName:       "foo.com",
					IPAddress:      net.ParseIP("10.0.0.4"),
					ExpirationTime: expirationTime,
				},
				{
					FQDNName:       "bar.com",
					IPAddress:      net.ParseIP("10.0.0.5"),
					ExpirationTime: expirationTime,
				},
			},
			expectedResponse: []apis.FQDNCacheResponse{
				{
					FQDNName:       "example.com",
					IPAddress:      "10.0.0.1",
					ExpirationTime: expirationTime,
				},
				{
					FQDNName:       "foo.com",
					IPAddress:      "10.0.0.4",
					ExpirationTime: expirationTime,
				},
				{
					FQDNName:       "bar.com",
					IPAddress:      "10.0.0.5",
					ExpirationTime: expirationTime,
				},
			},
		},
		{
			name:                 "FQDN cache does not exist",
			filteredCacheEntries: []types.DnsCacheEntry{},
			expectedResponse:     []apis.FQDNCacheResponse{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			q := queriertest.NewMockAgentNetworkPolicyInfoQuerier(ctrl)
			q.EXPECT().GetFQDNCache(nil).Return(tt.filteredCacheEntries)
			handler := HandleFunc(q)
			req, err := http.NewRequest(http.MethodGet, "", nil)
			require.NoError(t, err)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			var receivedResponse []apis.FQDNCacheResponse
			err = json.Unmarshal(recorder.Body.Bytes(), &receivedResponse)
			require.NoError(t, err)
			assert.Equal(t, tt.expectedResponse, receivedResponse)
		})
	}
}

func TestNewFilterFromURLQuery(t *testing.T) {
	assert.Nil(t, newFilterFromURLQuery(url.Values{}), "an empty query has no filter")

	for _, tc := range []struct {
		name       string
		domain     string
		matches    []string
		notMatches []string
	}{
		{
			name:       "exact name",
			domain:     "example.com",
			matches:    []string{"example.com"},
			notMatches: []string{"sub.example.com", "example.com.evil", "exampleXcom"},
		},
		{
			name:       "wildcard",
			domain:     "*.example.com",
			matches:    []string{"a.example.com", "a.b.example.com"},
			notMatches: []string{"example.com", "a.example.org", "aXexample.com"},
		},
		{
			// The cache stores lowercase names, so a name copied from a
			// policy finds the entries that the policy matches.
			name:       "mixed case",
			domain:     "*.Example.COM",
			matches:    []string{"a.example.com"},
			notMatches: []string{"example.com"},
		},
		{
			name:       "surrounding spaces",
			domain:     "  example.com ",
			matches:    []string{"example.com"},
			notMatches: []string{" example.com"},
		},
		{
			// Only "*" is a wildcard; regexp metacharacters are literal.
			name:       "regexp metacharacters are literal",
			domain:     "^example(abc$",
			matches:    []string{"^example(abc$"},
			notMatches: []string{"exampleabc", "example(abc"},
		},
		{
			name:       "regexp character class is literal",
			domain:     "[a-z].example.com",
			matches:    []string{"[a-z].example.com"},
			notMatches: []string{"a.example.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := newFilterFromURLQuery(url.Values{"domain": {tc.domain}})
			require.NotNil(t, result)
			for _, name := range tc.matches {
				assert.True(t, result.DomainRegex.MatchString(name), "%q should match %q", tc.domain, name)
			}
			for _, name := range tc.notMatches {
				assert.False(t, result.DomainRegex.MatchString(name), "%q should not match %q", tc.domain, name)
			}
		})
	}
}
