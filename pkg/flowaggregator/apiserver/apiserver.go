// Copyright 2020 Antrea Authors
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
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/apiserver/pkg/server/healthz"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	basecompatibility "k8s.io/component-base/compatibility"

	"antrea.io/antrea/v2/pkg/apis"
	systeminstall "antrea.io/antrea/v2/pkg/apis/system/install"
	"antrea.io/antrea/v2/pkg/apiserver/handlers/loglevel"
	"antrea.io/antrea/v2/pkg/flowaggregator/apiserver/handlers/flowrecords"
	"antrea.io/antrea/v2/pkg/flowaggregator/apiserver/handlers/recordmetrics"
	"antrea.io/antrea/v2/pkg/flowaggregator/querier"
	"antrea.io/antrea/v2/pkg/util/pki"
	"antrea.io/antrea/v2/pkg/version"
)

const (
	Name = "flow-aggregator-api"
	// authenticationTimeout specifies a time limit for requests made by the authorization webhook client
	// The default value (10 seconds) is not long enough as defined in
	// https://pkg.go.dev/k8s.io/apiserver@v0.21.0/pkg/server/options#NewDelegatingAuthenticationOptions
	// A value of zero means no timeout.
	authenticationTimeout = 0
)

var (
	// Scheme defines methods for serializing and deserializing API objects.
	scheme = runtime.NewScheme()
	// Codecs provides methods for retrieving codecs and serializers for specific
	// versions and content types.
	codecs = serializer.NewCodecFactory(scheme)
)

func init() {
	systeminstall.Install(scheme)
	metav1.AddToGroupVersion(scheme, schema.GroupVersion{Version: "v1"})
}

type flowAggregatorAPIServer struct {
	GenericAPIServer *genericapiserver.GenericAPIServer
}

func (s *flowAggregatorAPIServer) Run(ctx context.Context) error {
	return s.GenericAPIServer.PrepareRun().RunWithContext(ctx)
}

func installHandlers(s *genericapiserver.GenericAPIServer, faq querier.FlowAggregatorQuerier) {
	s.Handler.NonGoRestfulMux.HandleFunc("/flowrecords", flowrecords.HandleFunc(faq))
	s.Handler.NonGoRestfulMux.HandleFunc("/recordmetrics", recordmetrics.HandleFunc(faq))
	s.Handler.NonGoRestfulMux.HandleFunc("/loglevel", loglevel.HandleFunc())
}

// installHealthChecks registers checks reflecting FlowStreamService's state:
//   - "flowstreamservice-live" on healthz, livez and readyz (AddHealthChecks). It fails only once
//     FlowStreamService has failed, i.e. could not start, stopped serving on its own, or could not
//     update its certificate. Restarting the whole container, collectors included, is the
//     intended recovery rather than a side effect.
//     It is also on readyz, as a Pod that needs a restart cannot be ready.
//   - "flowstreamservice-ready" on readyz only (AddReadyzChecks). It fails whenever
//     FlowStreamService is not serving, including while starting and while stopping, neither of
//     which a restart would help: livez must not fail for those.
//
// This must run before GenericAPIServer.PrepareRun installs the actual endpoint handlers (called
// from flowAggregatorAPIServer.Run), which New's own caller does separately and later, so
// registering here, inside New, is always in time.
func installHealthChecks(s *genericapiserver.GenericAPIServer, faq querier.FlowAggregatorQuerier) error {
	if err := s.AddHealthChecks(healthz.NamedCheck("flowstreamservice-live", func(_ *http.Request) error {
		if !faq.FlowStreamServiceLive() {
			return errors.New("FlowStreamService has failed")
		}
		return nil
	})); err != nil {
		return err
	}
	return s.AddReadyzChecks(healthz.NamedCheck("flowstreamservice-ready", func(_ *http.Request) error {
		if !faq.FlowStreamServiceReady() {
			return errors.New("FlowStreamService is not serving")
		}
		return nil
	}))
}

// New creates an APIServer for running in flow aggregator.
func New(faq querier.FlowAggregatorQuerier, bindPort int, cipherSuites []uint16, tlsMinVersion uint16) (*flowAggregatorAPIServer, error) {
	cfg, err := newConfig(bindPort)
	if err != nil {
		return nil, err
	}
	s, err := cfg.New(Name, genericapiserver.NewEmptyDelegate())
	if err != nil {
		return nil, err
	}
	s.SecureServingInfo.CipherSuites = cipherSuites
	s.SecureServingInfo.MinTLSVersion = tlsMinVersion
	installHandlers(s, faq)
	if err := installHealthChecks(s, faq); err != nil {
		return nil, err
	}
	return &flowAggregatorAPIServer{GenericAPIServer: s}, nil
}

// newSecureServingOptions returns the secure serving options of the API server, with an
// in-memory self-signed serving certificate.
func newSecureServingOptions(bindPort int) (*genericoptions.SecureServingOptionsWithLoopback, error) {
	secureServing := genericoptions.NewSecureServingOptions().WithLoopback()
	// Set the PairName but leave certificate directory blank to generate in-memory by default.
	secureServing.ServerCert.CertDirectory = ""
	secureServing.ServerCert.PairName = Name
	secureServing.BindAddress = net.IPv4zero
	secureServing.BindPort = bindPort

	loopbackIPs := []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback}
	if err := pki.MaybeDefaultWithSelfSignedCerts(secureServing.SecureServingOptions, "localhost", nil, loopbackIPs); err != nil {
		return nil, fmt.Errorf("error creating self-signed certificates: %v", err)
	}
	return secureServing, nil
}

func newConfig(bindPort int) (*genericapiserver.CompletedConfig, error) {
	secureServing, err := newSecureServingOptions(bindPort)
	if err != nil {
		return nil, err
	}
	authentication := genericoptions.NewDelegatingAuthenticationOptions()
	authorization := genericoptions.NewDelegatingAuthorizationOptions().WithAlwaysAllowPaths("/healthz", "/livez", "/readyz")

	authentication.WithRequestTimeout(authenticationTimeout)

	serverConfig := genericapiserver.NewConfig(codecs)
	if err := secureServing.ApplyTo(&serverConfig.SecureServing, &serverConfig.LoopbackClientConfig); err != nil {
		return nil, err
	}
	if err := authentication.ApplyTo(&serverConfig.Authentication, serverConfig.SecureServing, nil); err != nil {
		return nil, err
	}
	if err := authorization.ApplyTo(&serverConfig.Authorization); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(path.Dir(apis.APIServerLoopbackTokenPath), os.ModeDir); err != nil {
		return nil, fmt.Errorf("error when creating dirs of token file: %v", err)
	}
	if err := os.WriteFile(apis.APIServerLoopbackTokenPath, []byte(serverConfig.LoopbackClientConfig.BearerToken), 0600); err != nil {
		return nil, fmt.Errorf("error when writing loopback access token to file: %v", err)
	}
	serverConfig.EffectiveVersion = basecompatibility.NewEffectiveVersionFromString(version.GetFullVersion(), "", "")

	completedServerCfg := serverConfig.Complete(nil)
	return &completedServerCfg, nil
}
