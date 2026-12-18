// Copyright 2021 Antrea Authors.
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

package integration

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	mcs "sigs.k8s.io/mcs-api/pkg/apis/v1alpha1"

	"antrea.io/antrea/v2/multicluster/apis/multicluster/constants"
	mcsv1alpha1 "antrea.io/antrea/v2/multicluster/apis/multicluster/v1alpha1"
	"antrea.io/antrea/v2/multicluster/controllers/multicluster/leader"
)

// This file contains test cases for below basic scenarios:
//  * Create ResourceImports when two ResourceExports are created
//  * Update ResourceImports when one ResourceExports are removed
//  * Delete ResourceImport when all ResourceExports are removed

var (
	testLeaderNS = "leaderns-one"
)

var _ = Describe("ResourceExport controller", func() {
	const (
		timeout   = time.Second * 15
		interval  = time.Second * 1
		namespace = "kube-system"
	)
	svcName, epName := "busybox", "busybox"
	clusteraID := "clustera"
	clusterbID := "clusterb"
	svcResExportNameA := clusteraID + "-" + namespace + "-" + svcName + "-service"
	epResExportNameA := clusteraID + "-" + namespace + "-" + epName + "-endpoints"
	svcResExportNameB := clusterbID + "-" + namespace + "-" + svcName + "-service"
	epResExportNameB := clusterbID + "-" + namespace + "-" + epName + "-endpoints"

	leaderNamespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: testLeaderNS,
		},
	}

	svcResExportA := &mcsv1alpha1.ResourceExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:      svcResExportNameA,
			Namespace: testLeaderNS,
			Labels: map[string]string{
				constants.SourceNamespace: namespace,
				constants.SourceName:      svcName,
				constants.SourceKind:      constants.ServiceKind,
				constants.SourceClusterID: clusteraID,
			},
			Generation: 1,
			Finalizers: []string{constants.LegacyResourceExportFinalizer},
		},
		Spec: mcsv1alpha1.ResourceExportSpec{
			ClusterID: clusteraID,
			Name:      svcName,
			Namespace: namespace,
			Kind:      constants.ServiceKind,
			Service: &mcsv1alpha1.ServiceExport{
				ServiceSpec: corev1.ServiceSpec{
					Ports: svcPorts,
				},
			},
		},
	}
	reReady := true
	reProtocol := corev1.ProtocolTCP
	rePort80 := int32(80)
	epResExportA := &mcsv1alpha1.ResourceExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:      epResExportNameA,
			Namespace: testLeaderNS,
			Labels: map[string]string{
				constants.SourceNamespace: namespace,
				constants.SourceName:      epName,
				constants.SourceKind:      constants.EndpointsKind,
				constants.SourceClusterID: clusteraID,
			},
			Generation: 1,
			Finalizers: []string{constants.ResourceExportFinalizer},
		},
		Spec: mcsv1alpha1.ResourceExportSpec{
			ClusterID: clusteraID,
			Name:      epName,
			Namespace: namespace,
			Kind:      constants.EndpointsKind,
			Endpoints: &mcsv1alpha1.EndpointsExport{
				EndpointSlices: []mcsv1alpha1.EndpointSlice{{Endpoints: []discovery.Endpoint{
					{
						Addresses:  []string{addr1.IP},
						Conditions: discovery.EndpointConditions{Ready: &reReady},
					},
				}, Ports: []discovery.EndpointPort{
					{
						Name:     ptr.To("http"),
						Port:     &rePort80,
						Protocol: &reProtocol,
					},
				}}},
			},
		},
	}
	svcResExportB := &mcsv1alpha1.ResourceExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:      svcResExportNameB,
			Namespace: testLeaderNS,
			Labels: map[string]string{
				constants.SourceNamespace: namespace,
				constants.SourceName:      svcName,
				constants.SourceKind:      constants.ServiceKind,
				constants.SourceClusterID: clusterbID,
			},
			Generation: 1,
			Finalizers: []string{constants.LegacyResourceExportFinalizer},
		},
		Spec: mcsv1alpha1.ResourceExportSpec{
			ClusterID: clusterbID,
			Name:      epName,
			Namespace: namespace,
			Kind:      constants.ServiceKind,
			Service: &mcsv1alpha1.ServiceExport{
				ServiceSpec: corev1.ServiceSpec{
					Ports: svcPorts,
				},
			},
		},
	}
	epResExportB := &mcsv1alpha1.ResourceExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:      epResExportNameB,
			Namespace: testLeaderNS,
			Labels: map[string]string{
				constants.SourceNamespace: namespace,
				constants.SourceName:      epName,
				constants.SourceKind:      constants.EndpointsKind,
				constants.SourceClusterID: clusterbID,
			},
			Generation: 1,
			Finalizers: []string{constants.ResourceExportFinalizer},
		},
		Spec: mcsv1alpha1.ResourceExportSpec{
			ClusterID: clusterbID,
			Name:      epName,
			Namespace: namespace,
			Kind:      constants.EndpointsKind,
			Endpoints: &mcsv1alpha1.EndpointsExport{
				EndpointSlices: []mcsv1alpha1.EndpointSlice{{Endpoints: []discovery.Endpoint{
					{
						Addresses:  []string{addr2.IP},
						Conditions: discovery.EndpointConditions{Ready: &reReady},
					},
					{
						Addresses:  []string{addr3.IP},
						Conditions: discovery.EndpointConditions{Ready: &reReady},
					},
				}, Ports: []discovery.EndpointPort{
					{
						Name:     ptr.To("http"),
						Port:     &rePort80,
						Protocol: &reProtocol,
					},
				}}},
			},
		},
	}
	svcResImportName := leader.GetResourceImportName(svcResExportA)
	epResImportName := leader.GetResourceImportName(epResExportA)
	expectedSvcImportSpec := mcs.ServiceImportSpec{
		Ports: leader.SvcPortsConverter(svcPorts),
		Type:  mcs.ClusterSetIP,
	}
	ctx := context.Background()
	It("Should create ResourceImports when two ResourceExports are created", func() {
		By("By exposing two Clusters' ResourceExports")
		Expect(k8sClient.Create(ctx, leaderNamespace)).Should(Succeed())
		err := k8sClient.Create(ctx, svcResExportA, &client.CreateOptions{})
		Expect(err == nil).Should(BeTrue())
		err = k8sClient.Create(ctx, epResExportA, &client.CreateOptions{})
		Expect(err == nil).Should(BeTrue())

		svcResImport := &mcsv1alpha1.ResourceImport{}
		Eventually(func() bool {
			err = k8sClient.Get(ctx, svcResImportName, svcResImport)
			return err == nil
		}, timeout, interval).Should(BeTrue())
		Expect(svcResImport.Spec.ServiceImport.Spec).Should(Equal(expectedSvcImportSpec))

		epResImport := &mcsv1alpha1.ResourceImport{}
		Eventually(func() bool {
			err = k8sClient.Get(ctx, epResImportName, epResImport)
			return err == nil
		}, timeout, interval).Should(BeTrue())
		Expect(epResImport.Spec.Endpoints.EndpointSlices[0].Endpoints).Should(Equal(epResExportA.Spec.Endpoints.EndpointSlices[0].Endpoints))
		Expect(epResImport.Spec.Endpoints.EndpointSlices[0].Ports).Should(Equal(epResExportA.Spec.Endpoints.EndpointSlices[0].Ports))
		Expect(epResImport.Spec.Endpoints.Subsets).Should(Not(BeEmpty()))

		expectedEndpoints := append(epResExportA.Spec.Endpoints.EndpointSlices[0].Endpoints, epResExportB.Spec.Endpoints.EndpointSlices[0].Endpoints...)
		err = k8sClient.Create(ctx, svcResExportB, &client.CreateOptions{})
		Expect(err == nil).Should(BeTrue())
		err = k8sClient.Create(ctx, epResExportB, &client.CreateOptions{})
		Expect(err == nil).Should(BeTrue())

		// wait 2s for ResourceImport update
		time.Sleep(2 * time.Second)
		err = k8sClient.Get(ctx, epResImportName, epResImport)
		Expect(elementsMatch(epResImport.Spec.Endpoints.EndpointSlices[0].Endpoints, expectedEndpoints)).Should(BeTrue())
		Expect(epResImport.Spec.Endpoints.Subsets).Should(Not(BeEmpty()))
	})

	It("Should update ResourceImports when a member cluster's ResourceExports are removed", func() {
		By("By deleting one member cluster's ResourceExports")
		err := k8sClient.Delete(ctx, &mcsv1alpha1.ResourceExport{ObjectMeta: metav1.ObjectMeta{Namespace: testLeaderNS, Name: svcResExportNameA}}, &client.DeleteOptions{})
		Expect(err == nil).Should(BeTrue())
		err = k8sClient.Delete(ctx, &mcsv1alpha1.ResourceExport{ObjectMeta: metav1.ObjectMeta{Namespace: testLeaderNS, Name: epResExportNameA}}, &client.DeleteOptions{})
		Expect(err == nil).Should(BeTrue())

		// wait 5s for ResourceImport update
		time.Sleep(5 * time.Second)
		epResImport := &mcsv1alpha1.ResourceImport{}
		err = k8sClient.Get(ctx, epResImportName, epResImport)
		Expect(err == nil).Should(BeTrue())
		Expect(epResImport.Spec.Endpoints.EndpointSlices[0].Endpoints).Should(Equal(epResExportB.Spec.Endpoints.EndpointSlices[0].Endpoints))
		Expect(epResImport.Spec.Endpoints.EndpointSlices[0].Ports).Should(Equal(epResExportB.Spec.Endpoints.EndpointSlices[0].Ports))
		svcResImport := &mcsv1alpha1.ResourceImport{}
		err = k8sClient.Get(ctx, svcResImportName, svcResImport)
		Expect(err == nil).Should(BeTrue())
		Expect(svcResImport.Spec.ServiceImport.Spec).Should(Equal(expectedSvcImportSpec))
	})

	It("Should delete ResourceImport when all member cluster's ResourceExports are removed", func() {
		By("By deleting all member cluster's ResourceExports")
		err := k8sClient.Delete(ctx, &mcsv1alpha1.ResourceExport{ObjectMeta: metav1.ObjectMeta{Namespace: testLeaderNS, Name: svcResExportNameB}}, &client.DeleteOptions{})
		Expect(err == nil).Should(BeTrue())
		err = k8sClient.Delete(ctx, &mcsv1alpha1.ResourceExport{ObjectMeta: metav1.ObjectMeta{Namespace: testLeaderNS, Name: epResExportNameB}}, &client.DeleteOptions{})
		Expect(err == nil).Should(BeTrue())

		// wait 2s for ResourceImport deletion
		time.Sleep(2 * time.Second)
		resImp := &mcsv1alpha1.ResourceImport{}
		err = k8sClient.Get(ctx, epResImportName, resImp)
		Expect(apierrors.IsNotFound(err)).Should(BeTrue())
		err = k8sClient.Get(ctx, svcResImportName, resImp)
		Expect(apierrors.IsNotFound(err)).Should(BeTrue())
	})

	It("Should dual-write Endpoints and Subsets when member exports only legacy Subsets", func() {
		legacySvcName := "legacy-svc"
		legacyEPResExportName := "clusterc-" + namespace + "-" + legacySvcName + "-endpoints"
		legacySvcResExportName := "clusterc-" + namespace + "-" + legacySvcName + "-service"

		legacySvcResExport := &mcsv1alpha1.ResourceExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:      legacySvcResExportName,
				Namespace: testLeaderNS,
				Labels: map[string]string{
					constants.SourceNamespace: namespace,
					constants.SourceName:      legacySvcName,
					constants.SourceKind:      constants.ServiceKind,
					constants.SourceClusterID: "clusterc",
				},
				Generation: 1,
				Finalizers: []string{constants.ResourceExportFinalizer},
			},
			Spec: mcsv1alpha1.ResourceExportSpec{
				ClusterID: "clusterc",
				Name:      legacySvcName,
				Namespace: namespace,
				Kind:      constants.ServiceKind,
				Service: &mcsv1alpha1.ServiceExport{
					ServiceSpec: corev1.ServiceSpec{
						Ports: svcPorts,
					},
				},
			},
		}

		legacyEPResExport := &mcsv1alpha1.ResourceExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:      legacyEPResExportName,
				Namespace: testLeaderNS,
				Labels: map[string]string{
					constants.SourceNamespace: namespace,
					constants.SourceName:      legacySvcName,
					constants.SourceKind:      constants.EndpointsKind,
					constants.SourceClusterID: "clusterc",
				},
				Generation: 1,
				Finalizers: []string{constants.ResourceExportFinalizer},
			},
			Spec: mcsv1alpha1.ResourceExportSpec{
				ClusterID: "clusterc",
				Name:      legacySvcName,
				Namespace: namespace,
				Kind:      constants.EndpointsKind,
				Endpoints: &mcsv1alpha1.EndpointsExport{
					Subsets: []corev1.EndpointSubset{
						{
							Addresses: []corev1.EndpointAddress{{IP: "10.244.1.10"}},
							Ports:     []corev1.EndpointPort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}},
						},
					},
				},
			},
		}

		Expect(k8sClient.Create(ctx, legacySvcResExport)).Should(Succeed())
		Expect(k8sClient.Create(ctx, legacyEPResExport)).Should(Succeed())

		legacyEPResImportName := leader.GetResourceImportName(legacyEPResExport)
		legacyEPResImport := &mcsv1alpha1.ResourceImport{}
		Eventually(func() bool {
			err := k8sClient.Get(ctx, legacyEPResImportName, legacyEPResImport)
			return err == nil && legacyEPResImport.Spec.Endpoints != nil
		}, timeout, interval).Should(BeTrue())

		Expect(legacyEPResImport.Spec.Endpoints.EndpointSlices[0].Endpoints).Should(HaveLen(1))
		Expect(legacyEPResImport.Spec.Endpoints.EndpointSlices[0].Endpoints[0].Addresses).Should(Equal([]string{"10.244.1.10"}))
		Expect(legacyEPResImport.Spec.Endpoints.EndpointSlices[0].Ports).Should(HaveLen(1))
		Expect(*legacyEPResImport.Spec.Endpoints.EndpointSlices[0].Ports[0].Port).Should(Equal(int32(80)))
		Expect(legacyEPResImport.Spec.Endpoints.Subsets).Should(HaveLen(1))
		Expect(legacyEPResImport.Spec.Endpoints.Subsets[0].Addresses[0].IP).Should(Equal("10.244.1.10"))

		// Cleanup
		Expect(k8sClient.Delete(ctx, legacySvcResExport)).Should(Succeed())
		Expect(k8sClient.Delete(ctx, legacyEPResExport)).Should(Succeed())
	})
})

type dummyT struct{}

func (t dummyT) Errorf(string, ...interface{}) {}

// compare array ignoring the order of elements.
func elementsMatch(listA, listB interface{}) bool {
	return assert.ElementsMatch(dummyT{}, listA, listB)
}
