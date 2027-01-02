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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkitesting "antrea.io/antrea/v2/pkg/util/pki/testing"
)

func TestGenerateRSAKey(t *testing.T) {
	key, err := GenerateRSAKey()
	require.NoError(t, err)
	pkitesting.AssertRSAKeySize(t, key, "unexpected RSA key size")
}

func TestSignatureAlgorithmForKey(t *testing.T) {
	// The rule only depends on the key type, so a 2048-bit RSA key is enough and is faster to
	// generate than a key of RSAKeySize.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name string
		key  crypto.PrivateKey
		// signs is true if the key can be used to sign a certificate.
		signs                     bool
		expectedTemplateAlgorithm x509.SignatureAlgorithm
		expectedSignedAlgorithm   x509.SignatureAlgorithm
	}{
		{
			name:                      "RSA",
			key:                       rsaKey,
			signs:                     true,
			expectedTemplateAlgorithm: x509.SHA384WithRSA,
			expectedSignedAlgorithm:   x509.SHA384WithRSA,
		},
		{
			name:                      "ECDSA P-384",
			key:                       ecdsaKey,
			signs:                     true,
			expectedTemplateAlgorithm: x509.UnknownSignatureAlgorithm,
			expectedSignedAlgorithm:   x509.ECDSAWithSHA384,
		},
		{
			name:                      "Ed25519",
			key:                       ed25519Key,
			signs:                     true,
			expectedTemplateAlgorithm: x509.UnknownSignatureAlgorithm,
			expectedSignedAlgorithm:   x509.PureEd25519,
		},
		{
			name:                      "not a signer",
			key:                       "not a key",
			expectedTemplateAlgorithm: x509.UnknownSignatureAlgorithm,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			algorithm := SignatureAlgorithmForKey(tt.key)
			assert.Equal(t, tt.expectedTemplateAlgorithm, algorithm, "unexpected template signature algorithm")
			if !tt.signs {
				return
			}
			// Sign a self-signed certificate with the key, using the returned algorithm, to
			// make sure that x509.CreateCertificate accepts it.
			signer := tt.key.(crypto.Signer)
			template := &x509.Certificate{
				SerialNumber:       big.NewInt(1),
				Subject:            pkix.Name{CommonName: "test"},
				NotBefore:          time.Now(),
				NotAfter:           time.Now().Add(time.Hour),
				SignatureAlgorithm: algorithm,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
			require.NoError(t, err, "failed to sign a certificate with the returned signature algorithm")
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			assert.Equal(t, tt.expectedSignedAlgorithm, cert.SignatureAlgorithm, "unexpected certificate signature algorithm")
			assert.NoError(t, cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature),
				"the certificate signature does not verify")
		})
	}
}

func TestGenerateSelfSignedCertKey(t *testing.T) {
	loopbackIPs := []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback}
	tests := []struct {
		name             string
		host             string
		alternateIPs     []net.IP
		alternateDNS     []string
		expectedDNSNames []string
		expectedIPs      []net.IP
	}{
		{
			name:             "DNS host",
			host:             "localhost",
			alternateIPs:     loopbackIPs,
			alternateDNS:     []string{"antrea.kube-system.svc"},
			expectedDNSNames: []string{"localhost", "antrea.kube-system.svc"},
			expectedIPs:      loopbackIPs,
		},
		{
			name:             "IP host",
			host:             "10.0.0.1",
			alternateIPs:     loopbackIPs,
			expectedDNSNames: nil,
			expectedIPs:      append([]net.IP{net.ParseIP("10.0.0.1")}, loopbackIPs...),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certPEM, keyPEM, err := GenerateSelfSignedCertKey(tt.host, tt.alternateIPs, tt.alternateDNS)
			require.NoError(t, err)
			leaf := pkitesting.VerifySelfSignedCertKey(t, certPEM, keyPEM, tt.expectedDNSNames, tt.expectedIPs)
			assert.Regexp(t, `^`+regexp.QuoteMeta(tt.host)+`@\d+$`, leaf.Subject.CommonName, "unexpected serving certificate common name")
			assert.Regexp(t, `^`+regexp.QuoteMeta(tt.host)+`-ca@\d+$`, leaf.Issuer.CommonName, "unexpected CA common name")
		})
	}
}
