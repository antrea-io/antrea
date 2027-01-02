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

package pki

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/server/options"

	pkitesting "antrea.io/antrea/v2/pkg/util/pki/testing"
)

func TestMaybeDefaultWithSelfSignedCerts(t *testing.T) {
	loopbackIPs := []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback}
	tests := []struct {
		name string
		// mutate is applied to the default SecureServingOptions, with the certificate
		// directory cleared as Antrea does.
		mutate           func(s *options.SecureServingOptions)
		nilOptions       bool
		expectedErr      string
		expectGenerated  bool
		expectedDNSNames []string
		expectedIPs      []net.IP
	}{
		{
			name:       "nil options",
			nilOptions: true,
		},
		{
			name: "no bind port and no listener",
			mutate: func(s *options.SecureServingOptions) {
				s.BindPort = 0
			},
		},
		{
			name: "certificate files set",
			mutate: func(s *options.SecureServingOptions) {
				s.BindPort = 10349
				s.ServerCert.CertKey.CertFile = "/tmp/foo.crt"
				s.ServerCert.CertKey.KeyFile = "/tmp/foo.key"
			},
		},
		{
			name: "certificate directory set",
			mutate: func(s *options.SecureServingOptions) {
				s.BindPort = 10349
				s.ServerCert.CertDirectory = "/tmp"
			},
			expectedErr: "writing self-signed certificates to a directory is not supported",
		},
		{
			name: "fixture directory set",
			mutate: func(s *options.SecureServingOptions) {
				s.BindPort = 10349
				s.ServerCert.FixtureDirectory = "/tmp"
			},
			expectedErr: "reading self-signed certificates from a fixture directory is not supported",
		},
		{
			name: "unspecified bind address",
			mutate: func(s *options.SecureServingOptions) {
				s.BindAddress = net.IPv4zero
				s.BindPort = 10349
			},
			expectGenerated:  true,
			expectedDNSNames: []string{"localhost", "localhost"},
			expectedIPs:      loopbackIPs,
		},
		{
			name: "specific bind address",
			mutate: func(s *options.SecureServingOptions) {
				s.BindAddress = net.ParseIP("127.0.0.1")
				s.BindPort = 10349
			},
			expectGenerated:  true,
			expectedDNSNames: []string{"localhost"},
			expectedIPs:      append(append([]net.IP{}, loopbackIPs...), net.ParseIP("127.0.0.1")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s *options.SecureServingOptions
			if !tt.nilOptions {
				s = options.NewSecureServingOptions()
				s.ServerCert.CertDirectory = ""
				tt.mutate(s)
			}
			// Pass a copy of loopbackIPs, as the function may append to it.
			err := MaybeDefaultWithSelfSignedCerts(s, "localhost", nil, append([]net.IP{}, loopbackIPs...))
			if tt.expectedErr != "" {
				assert.ErrorContains(t, err, tt.expectedErr)
				return
			}
			require.NoError(t, err)
			if s == nil {
				return
			}
			if !tt.expectGenerated {
				assert.Nil(t, s.ServerCert.GeneratedCert, "no certificate should have been generated")
				return
			}
			require.NotNil(t, s.ServerCert.GeneratedCert, "a certificate should have been generated")
			certPEM, keyPEM := s.ServerCert.GeneratedCert.CurrentCertKeyContent()
			pkitesting.VerifySelfSignedCertKey(t, certPEM, keyPEM, tt.expectedDNSNames, tt.expectedIPs)
		})
	}
}
