// Copyright 2024 Antrea Authors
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

package certificate

import (
	"context"
	"errors"
	"math"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	certutil "k8s.io/client-go/util/cert"
	clocktesting "k8s.io/utils/clock/testing"

	"antrea.io/antrea/v2/pkg/util/env"
	pkitesting "antrea.io/antrea/v2/pkg/util/pki/testing"
)

const (
	testServiceName     = "svc-foo"
	testPairName        = "foo"
	testSecretName      = "secret-foo"
	testSecretNamespace = "ns-foo"
)

var (
	// self-signed certs valid for one year.
	testOneYearCert, testOneYearKey, _   = certutil.GenerateSelfSignedCertKeyWithFixtures("localhost", loopbackAddresses, nil, "")
	testOneYearCert2, testOneYearKey2, _ = certutil.GenerateSelfSignedCertKeyWithFixtures("localhost", loopbackAddresses, nil, "")
	testOneYearCert3, testOneYearKey3, _ = certutil.GenerateSelfSignedCertKeyWithFixtures("localhost", loopbackAddresses, nil, "")
)

// generateTestCertKey returns a pre-generated certificate and key. Tests which do not depend on the
// generated certificate use it instead of the default generator, as generating the RSA keys is slow.
func generateTestCertKey(_ string, _ []net.IP, _ []string) ([]byte, []byte, error) {
	return testOneYearCert2, testOneYearKey2, nil
}

// newTestSelfSignedCertProvider creates a provider which generates certificates with
// generateTestCertKey, unless another generator is provided in options.
func newTestSelfSignedCertProvider(t *testing.T, client *fakeclientset.Clientset, tlsSecretName string, minValidDuration time.Duration, options ...providerOption) *selfSignedCertProvider {
	options = append([]providerOption{withGenerateSelfSignedCertKeyFn(generateTestCertKey)}, options...)
	secureServing := genericoptions.NewSecureServingOptions().WithLoopback()
	caConfig := &CAConfig{
		TLSSecretName:     tlsSecretName,
		SelfSignedCertDir: t.TempDir(),
		MinValidDuration:  minValidDuration,
		ServiceName:       testServiceName,
		PairName:          testPairName,
	}
	p, err := newSelfSignedCertProvider(client, secureServing, caConfig, options...)
	require.NoError(t, err)
	// Not every caller runs the provider, and Run, which shuts the queue down, may never be called. ShutDown is
	// idempotent, so this is safe for callers that do.
	t.Cleanup(p.queue.ShutDown)
	return p
}

func TestSelfSignedCertProviderShouldRotateCertificate(t *testing.T) {
	tests := []struct {
		name             string
		certBytes        []byte
		minValidDuration time.Duration
		shouldRotate     bool
	}{
		{
			name:             "empty cert should rotate",
			minValidDuration: time.Hour,
			shouldRotate:     true,
		},
		{
			name:             "invalid cert should rotate",
			minValidDuration: time.Hour,
			certBytes:        []byte("invalid cert"),
			shouldRotate:     true,
		},
		{
			name:             "minValidDuration greater than maxAge",
			minValidDuration: time.Hour * 24 * 366,
			certBytes:        testOneYearCert,
			shouldRotate:     true,
		},
		{
			name:             "maxAge greater than minValidDuration",
			minValidDuration: time.Hour * 24 * 300,
			certBytes:        testOneYearCert,
			shouldRotate:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestSelfSignedCertProvider(t, fakeclientset.NewSimpleClientset(), "", tt.minValidDuration)
			assert.Equal(t, tt.shouldRotate, p.shouldRotateCertificate(tt.certBytes))
		})
	}
}

// The provider generates certificates with pki.GenerateSelfSignedCertKey by default.
func TestSelfSignedCertProviderDefaultGenerator(t *testing.T) {
	t.Setenv(env.PodNamespaceEnvKey, testSecretNamespace)
	client := fakeclientset.NewSimpleClientset()
	secureServing := genericoptions.NewSecureServingOptions().WithLoopback()
	caConfig := &CAConfig{
		TLSSecretName:     testSecretName,
		SelfSignedCertDir: t.TempDir(),
		MinValidDuration:  time.Hour * 24 * 90,
		ServiceName:       testServiceName,
		PairName:          testPairName,
	}
	p, err := newSelfSignedCertProvider(client, secureServing, caConfig)
	require.NoError(t, err)
	t.Cleanup(p.queue.ShutDown)

	certPEM := p.CurrentCABundleContent()
	keyPEM, err := os.ReadFile(p.secureServing.ServerCert.CertKey.KeyFile)
	require.NoError(t, err)
	pkitesting.VerifySelfSignedCertKey(t, certPEM, keyPEM, []string{testServiceName, testServiceName + "." + testSecretNamespace + ".svc"}, loopbackAddresses)

	gotSecret, err := client.CoreV1().Secrets(testSecretNamespace).Get(t.Context(), testSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, certPEM, gotSecret.Data[corev1.TLSCertKey], "the Secret should contain the generated certificate")
	assert.Equal(t, keyPEM, gotSecret.Data[corev1.TLSPrivateKeyKey], "the Secret should contain the generated key")
}

func TestSelfSignedCertProviderRotate(t *testing.T) {
	t.Setenv(env.PodNamespaceEnvKey, testSecretNamespace)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := fakeclientset.NewSimpleClientset()
	fakeClock := clocktesting.NewFakeClock(time.Now())
	p := newTestSelfSignedCertProvider(t, client, testSecretName, time.Hour*24*90, withClock(fakeClock))
	certInFile, err := os.ReadFile(p.secureServing.ServerCert.CertKey.CertFile)
	require.NoError(t, err)
	keyInFile, _ := os.ReadFile(p.secureServing.ServerCert.CertKey.KeyFile)
	require.NoError(t, err)
	gotSecret, err := client.CoreV1().Secrets(testSecretNamespace).Get(ctx, testSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       certInFile,
			corev1.TLSPrivateKeyKey: keyInFile,
		},
	}, gotSecret, "Secret doesn't match")

	go p.Run(ctx, 1)
	// Wait for cache to have synced to make sure that no event is lost in case the Secret
	// update happens between the List and Watch operations in the informer.
	cache.WaitForCacheSync(ctx.Done(), p.secretInformer.HasSynced)

	// Update the Secret, it should update the serving one.
	gotSecret.Data[corev1.TLSCertKey] = testOneYearCert
	gotSecret.Data[corev1.TLSPrivateKeyKey] = testOneYearKey
	client.CoreV1().Secrets(gotSecret.Namespace).Update(ctx, gotSecret, metav1.UpdateOptions{})
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, testOneYearCert, p.CurrentCABundleContent())
		certInFile, _ := os.ReadFile(p.secureServing.ServerCert.CertKey.CertFile)
		keyInFile, _ := os.ReadFile(p.secureServing.ServerCert.CertKey.KeyFile)
		assert.Equal(c, testOneYearCert, certInFile)
		assert.Equal(c, testOneYearKey, keyInFile)
	}, 5*time.Second, 100*time.Millisecond)

	// Trigger a resync, nothing should change.
	p.enqueue()
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, testOneYearCert, p.CurrentCABundleContent())
	certInFile, _ = os.ReadFile(p.secureServing.ServerCert.CertKey.CertFile)
	keyInFile, _ = os.ReadFile(p.secureServing.ServerCert.CertKey.KeyFile)
	assert.Equal(t, testOneYearCert, certInFile)
	assert.Equal(t, testOneYearKey, keyInFile)

	// Step 280 days, the cert should be rotated.
	fakeClock.Step(time.Hour * 24 * 280)
	p.enqueue()
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.NotEqual(c, testOneYearCert, p.CurrentCABundleContent())
		certInFile, _ := os.ReadFile(p.secureServing.ServerCert.CertKey.CertFile)
		keyInFile, _ := os.ReadFile(p.secureServing.ServerCert.CertKey.KeyFile)
		assert.NotEqual(c, testOneYearCert, certInFile)
		assert.NotEqual(c, testOneYearKey, keyInFile)
		gotSecret, err := client.CoreV1().Secrets(testSecretNamespace).Get(ctx, testSecretName, metav1.GetOptions{})
		require.NoError(c, err)
		assert.NotEqual(c, map[string][]byte{
			corev1.TLSCertKey:       testOneYearCert,
			corev1.TLSPrivateKeyKey: testOneYearKey,
		}, gotSecret.Data, "Secret should not match")
	}, 5*time.Second, 100*time.Millisecond)
}

func copyAndMutateSecret(secret *corev1.Secret, mutator func(_ *corev1.Secret)) *corev1.Secret {
	s := secret.DeepCopy()
	mutator(s)
	return s
}

func TestSelfSignedCertProviderRun(t *testing.T) {
	t.Setenv(env.PodNamespaceEnvKey, testSecretNamespace)
	testSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       testOneYearCert,
			corev1.TLSPrivateKeyKey: testOneYearKey,
		},
	}
	testSecret2 := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       testOneYearCert2,
			corev1.TLSPrivateKeyKey: testOneYearKey2,
		},
	}
	testSecret3 := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       testOneYearCert3,
			corev1.TLSPrivateKeyKey: testOneYearKey3,
		},
	}

	tests := []struct {
		name             string
		tlsSecretName    string
		existingSecret   *corev1.Secret
		updatedSecret    *corev1.Secret
		expectedSecret   *corev1.Secret
		expectedCert     []byte
		expectedKey      []byte
		minValidDuration time.Duration
		shouldRotate     bool
	}{
		{
			name:             "should use TLS from secret",
			tlsSecretName:    testSecretName,
			existingSecret:   testSecret,
			expectedSecret:   testSecret,
			minValidDuration: time.Hour * 24 * 90,
			expectedCert:     testOneYearCert,
			expectedKey:      testOneYearKey,
		},
		{
			name:             "should rotate TLS and update secret",
			tlsSecretName:    testSecretName,
			existingSecret:   testSecret,
			expectedSecret:   testSecret2,
			minValidDuration: time.Hour * 24 * 370,
			expectedCert:     testOneYearCert2,
			expectedKey:      testOneYearKey2,
		},
		{
			name:          "should not update secret type when secret is opaque",
			tlsSecretName: testSecretName,
			existingSecret: copyAndMutateSecret(testSecret, func(s *corev1.Secret) {
				s.Type = corev1.SecretTypeOpaque
			}),
			expectedSecret: copyAndMutateSecret(testSecret2, func(s *corev1.Secret) {
				s.Type = corev1.SecretTypeOpaque
			}),
			minValidDuration: time.Hour * 24 * 370,
			expectedCert:     testOneYearCert2,
			expectedKey:      testOneYearKey2,
		},
		{
			name:             "should generate TLS and update secret when secret is empty",
			tlsSecretName:    testSecretName,
			expectedSecret:   testSecret2,
			minValidDuration: time.Hour * 24 * 90,
			expectedCert:     testOneYearCert2,
			expectedKey:      testOneYearKey2,
		},
		{
			name:          "should generate TLS and update secret when secret is invalid",
			tlsSecretName: testSecretName,
			existingSecret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
				Type:       corev1.SecretTypeTLS,
				Data: map[string][]byte{
					corev1.TLSCertKey:       []byte("invalid-cert"),
					corev1.TLSPrivateKeyKey: []byte("invalid-key"),
				},
			},
			expectedSecret:   testSecret2,
			minValidDuration: time.Hour * 24 * 90,
			expectedCert:     testOneYearCert2,
			expectedKey:      testOneYearKey2,
		},
		{
			name:             "should use updated secret after it's updated",
			tlsSecretName:    testSecretName,
			existingSecret:   testSecret,
			updatedSecret:    testSecret3,
			minValidDuration: time.Hour * 24 * 90,
			expectedSecret:   testSecret3,
			expectedCert:     testOneYearCert3,
			expectedKey:      testOneYearKey3,
		},
		{
			name:             "should generate TLS",
			minValidDuration: time.Hour * 24 * 90,
			expectedCert:     testOneYearCert2,
			expectedKey:      testOneYearKey2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var objs []runtime.Object
			if tt.existingSecret != nil {
				objs = append(objs, tt.existingSecret)
			}
			client := fakeclientset.NewSimpleClientset(objs...)
			p := newTestSelfSignedCertProvider(t, client, tt.tlsSecretName, tt.minValidDuration)
			go p.Run(ctx, 1)
			if tt.tlsSecretName != "" {
				cache.WaitForCacheSync(ctx.Done(), p.secretInformer.HasSynced)
			}
			if tt.updatedSecret != nil {
				client.CoreV1().Secrets(tt.updatedSecret.Namespace).Update(ctx, tt.updatedSecret, metav1.UpdateOptions{})
			}
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				if tt.expectedSecret != nil {
					gotSecret, _ := client.CoreV1().Secrets(tt.expectedSecret.Namespace).Get(ctx, tt.expectedSecret.Name, metav1.GetOptions{})
					assert.Equal(c, tt.expectedSecret, gotSecret, "Secret doesn't match")
				}
				assert.Equal(c, tt.expectedCert, p.CurrentCABundleContent(), "CA bundle doesn't match")
				certInFile, _ := os.ReadFile(p.secureServing.ServerCert.CertKey.CertFile)
				keyInFile, _ := os.ReadFile(p.secureServing.ServerCert.CertKey.KeyFile)
				assert.Equal(c, tt.expectedCert, certInFile)
				assert.Equal(c, tt.expectedKey, keyInFile)
			}, 5*time.Second, 100*time.Millisecond)
		})
	}
}

// failSecretGets makes the first n GETs of a Secret fail the way they do while the API is not reachable yet.
func failSecretGets(client *fakeclientset.Clientset, n int) {
	client.PrependReactor("get", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if n > 0 {
			n--
			return true, nil, errors.New("dial tcp 10.96.0.1:443: connect: connection refused")
		}
		return false, nil, nil
	})
}

func secretCreates(client *fakeclientset.Clientset) int {
	n := 0
	for _, action := range client.Actions() {
		if action.Matches("create", "secrets") {
			n++
		}
	}
	return n
}

// A Secret that cannot be read must not be treated as missing: the existing certificate is kept and no Secret is
// created over it.
func TestSelfSignedCertProviderRotateSecretGetError(t *testing.T) {
	t.Setenv(env.PodNamespaceEnvKey, testSecretNamespace)
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       testOneYearCert,
			corev1.TLSPrivateKeyKey: testOneYearKey,
		},
	}
	client := fakeclientset.NewSimpleClientset(existing)
	p := newTestSelfSignedCertProvider(t, client, testSecretName, time.Hour*24*90)
	require.Equal(t, testOneYearCert, p.CurrentCABundleContent())

	failSecretGets(client, 1)
	client.ClearActions()
	err := p.rotateSelfSignedCertificate()
	require.ErrorContains(t, err, "connection refused")
	assert.Equal(t, testOneYearCert, p.CurrentCABundleContent(), "the serving certificate must not change")
	assert.Zero(t, secretCreates(client), "no Secret may be created when the existing one could not be read")
}

// At startup, a Secret that cannot be read yet is retried until it can, rather than failing the provider.
func TestSelfSignedCertProviderStartupSecretGetError(t *testing.T) {
	t.Setenv(env.PodNamespaceEnvKey, testSecretNamespace)
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       testOneYearCert,
			corev1.TLSPrivateKeyKey: testOneYearKey,
		},
	}
	synctest.Test(t, func(t *testing.T) {
		client := fakeclientset.NewSimpleClientset(existing)
		failSecretGets(client, 3)

		secureServing := genericoptions.NewSecureServingOptions().WithLoopback()
		caConfig := &CAConfig{
			TLSSecretName:     testSecretName,
			SelfSignedCertDir: t.TempDir(),
			MinValidDuration:  time.Hour * 24 * 90,
			CertReadyTimeout:  2 * time.Minute,
			ServiceName:       testServiceName,
			PairName:          testPairName,
		}
		start := time.Now()
		p, err := newSelfSignedCertProvider(client, secureServing, caConfig)
		require.NoError(t, err)
		// Run, which shuts the queue down, is never called.
		t.Cleanup(p.queue.ShutDown)
		assert.Equal(t, 3*selfSignedCertInitRetryInterval, time.Since(start), "each failed read must wait one retry interval")
		assert.Equal(t, testOneYearCert, p.CurrentCABundleContent(), "the persisted certificate must be used once it can be read")
		assert.Zero(t, secretCreates(client))
	})
}

// When the Secret stays unreadable, startup fails after CertReadyTimeout with an error saying how long it was
// retried and why.
//
// This is the error returned once the retries are exhausted, and the last read error alone ("connection refused")
// does not say that it was retried or for how long. With the default manifests, the liveness probe usually restarts
// the container before then; the per-attempt log already says what is failing.
func TestSelfSignedCertProviderStartupSecretGetErrorTimeout(t *testing.T) {
	t.Setenv(env.PodNamespaceEnvKey, testSecretNamespace)
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSecretNamespace, Name: testSecretName},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       testOneYearCert,
			corev1.TLSPrivateKeyKey: testOneYearKey,
		},
	}
	synctest.Test(t, func(t *testing.T) {
		client := fakeclientset.NewSimpleClientset(existing)
		failSecretGets(client, math.MaxInt)

		secureServing := genericoptions.NewSecureServingOptions().WithLoopback()
		caConfig := &CAConfig{
			TLSSecretName:     testSecretName,
			SelfSignedCertDir: t.TempDir(),
			MinValidDuration:  time.Hour * 24 * 90,
			CertReadyTimeout:  2 * time.Minute,
			ServiceName:       testServiceName,
			PairName:          testPairName,
		}
		start := time.Now()
		_, err := newSelfSignedCertProvider(client, secureServing, caConfig)
		assert.Equal(t, caConfig.CertReadyTimeout, time.Since(start), "startup must retry for exactly CertReadyTimeout")
		require.Error(t, err)
		assert.ErrorContains(t, err, "still failing after retrying for 2m0s")
		assert.ErrorContains(t, err, "connection refused", "the underlying read error must be kept")
		assert.Zero(t, secretCreates(client), "no Secret may be created when the existing one could never be read")
	})
}
