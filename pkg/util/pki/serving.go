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
	"fmt"
	"net"

	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	"k8s.io/apiserver/pkg/server/options"
	"k8s.io/klog/v2"
)

// MaybeDefaultWithSelfSignedCerts replaces the MaybeDefaultWithSelfSignedCerts method of
// options.SecureServingOptions, for servers which keep their self-signed serving certificate in
// memory. It generates the certificate with GenerateSelfSignedCertKey instead of the client-go
// function, and otherwise behaves the same way: it does nothing if the options are nil, if
// neither a bind port nor a listener is set, or if a certificate or key file is set; and it adds
// localhost to the DNS names if the bind address is unspecified, or the bind address to the IPs
// otherwise. Unlike the Kubernetes method, it supports neither ServerCert.CertDirectory nor
// ServerCert.FixtureDirectory, and it returns an error if one of them is set.
//
// It is adapted from
// https://github.com/kubernetes/apiserver/blob/v0.36.1/pkg/server/options/serving.go
func MaybeDefaultWithSelfSignedCerts(
	s *options.SecureServingOptions,
	publicAddress string,
	alternateDNS []string,
	alternateIPs []net.IP,
) error {
	if s == nil || (s.BindPort == 0 && s.Listener == nil) {
		return nil
	}
	keyCert := &s.ServerCert.CertKey
	if len(keyCert.CertFile) != 0 || len(keyCert.KeyFile) != 0 {
		return nil
	}
	if len(s.ServerCert.CertDirectory) > 0 {
		return fmt.Errorf("writing self-signed certificates to a directory is not supported")
	}
	if len(s.ServerCert.FixtureDirectory) > 0 {
		return fmt.Errorf("reading self-signed certificates from a fixture directory is not supported")
	}

	// Add either the bind address or localhost to the valid alternates.
	if s.BindAddress.IsUnspecified() {
		alternateDNS = append(alternateDNS, "localhost")
	} else {
		alternateIPs = append(alternateIPs, s.BindAddress)
	}

	cert, key, err := GenerateSelfSignedCertKey(publicAddress, alternateIPs, alternateDNS)
	if err != nil {
		return fmt.Errorf("unable to generate self signed cert: %w", err)
	}
	s.ServerCert.GeneratedCert, err = dynamiccertificates.NewStaticCertKeyContent("Generated self signed cert", cert, key)
	if err != nil {
		return err
	}
	klog.InfoS("Generated self-signed cert in-memory")
	return nil
}
