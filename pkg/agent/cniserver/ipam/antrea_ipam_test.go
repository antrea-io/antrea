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

package ipam

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/containernetworking/cni/pkg/invoke"
	cnitypes "github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	k8suuid "k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/informers"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	cniservertest "antrea.io/antrea/v2/pkg/agent/cniserver/testing"
	argtypes "antrea.io/antrea/v2/pkg/agent/cniserver/types"
	crdv1b1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	annotations "antrea.io/antrea/v2/pkg/ipam"
	fakepoolclient "antrea.io/antrea/v2/pkg/ipam/poolallocator/testing"
)

var (
	testApple          = "apple"
	testOrange         = "orange"
	testPear           = "pear"
	testDualStack      = "dualstack"
	testMultiV4        = "multiv4"
	testExhaustV4      = "exhaustv4"
	testFallbackV4     = "fallbackv4"
	testNoAnnotation   = "empty"
	testJunkAnnotation = "junk"

	testCNIVersion = current.ImplementedSpecVersion
)

func createIPPools(crdClient *fakepoolclient.IPPoolClientset) {

	ipRangeApple := crdv1b1.IPRange{
		Start: "10.2.2.100",
		End:   "10.2.2.200",
	}

	subnetInfoApple := crdv1b1.SubnetInfo{
		Gateway:      "10.2.2.1",
		PrefixLength: 24,
	}

	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: testApple,
			UID: k8suuid.NewUUID()},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges:   []crdv1b1.IPRange{ipRangeApple},
			SubnetInfo: subnetInfoApple,
		},
	}, metav1.CreateOptions{})

	ipRangeOrange := crdv1b1.IPRange{
		Start: "20::2",
		End:   "20::20",
	}

	subnetInfoOrange := crdv1b1.SubnetInfo{
		Gateway:      "20::1",
		PrefixLength: 64,
	}

	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: testOrange,
			UID: k8suuid.NewUUID()},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges:   []crdv1b1.IPRange{ipRangeOrange},
			SubnetInfo: subnetInfoOrange,
		},
	}, metav1.CreateOptions{})

	// Dedicated Pools for unit tests:
	// - testMultiV4 references two IPv4 Pools and should receive a single IPv4 address.
	// - testExhaustV4 references a single IPv4 Pool with only one available IP; the
	//   second allocation should fail.
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "multiv4-pool-a"},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges: []crdv1b1.IPRange{{
				Start: "10.10.0.10",
				End:   "10.10.0.10",
			}},
			SubnetInfo: crdv1b1.SubnetInfo{
				Gateway:      "10.10.0.1",
				PrefixLength: 24,
			},
		},
	}, metav1.CreateOptions{})
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "multiv4-pool-b"},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges: []crdv1b1.IPRange{{
				Start: "10.10.0.20",
				End:   "10.10.0.20",
			}},
			SubnetInfo: crdv1b1.SubnetInfo{
				Gateway:      "10.10.0.1",
				PrefixLength: 24,
			},
		},
	}, metav1.CreateOptions{})
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "exhaustv4-pool"},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges: []crdv1b1.IPRange{{
				Start: "10.20.0.10",
				End:   "10.20.0.10",
			}},
			SubnetInfo: crdv1b1.SubnetInfo{
				Gateway:      "10.20.0.1",
				PrefixLength: 24,
			},
		},
	}, metav1.CreateOptions{})

	// testFallbackV4: two IPv4 Pools with 1 IP each. When the first Pool
	// is exhausted a second Pod should fall back to the second Pool.
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "fallbackv4-pool-a"},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges: []crdv1b1.IPRange{{
				Start: "10.30.0.10",
				End:   "10.30.0.10",
			}},
			SubnetInfo: crdv1b1.SubnetInfo{
				Gateway:      "10.30.0.1",
				PrefixLength: 24,
			},
		},
	}, metav1.CreateOptions{})
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "fallbackv4-pool-b"},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges: []crdv1b1.IPRange{{
				Start: "10.30.0.20",
				End:   "10.30.0.20",
			}},
			SubnetInfo: crdv1b1.SubnetInfo{
				Gateway:      "10.30.0.1",
				PrefixLength: 24,
			},
		},
	}, metav1.CreateOptions{})

	ipRangePear := crdv1b1.IPRange{
		Start: "10.2.3.100",
		End:   "10.2.3.200",
	}
	subnetInfoPear := crdv1b1.SubnetInfo{
		Gateway:      "10.2.3.1",
		PrefixLength: 24,
		VLAN:         100,
	}
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: testPear},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges:   []crdv1b1.IPRange{ipRangePear},
			SubnetInfo: subnetInfoPear,
		},
		Status: crdv1b1.IPPoolStatus{IPAddresses: []crdv1b1.IPAddressState{{
			IPAddress: "10.2.3.198",
			Phase:     crdv1b1.IPAddressPhaseReserved,
			Owner: crdv1b1.IPAddressOwner{StatefulSet: &crdv1b1.StatefulSetOwner{
				Name:      "pear-sts",
				Namespace: testPear,
				Index:     8,
			}},
		}, {
			IPAddress: "10.2.3.197",
			Phase:     crdv1b1.IPAddressPhaseReserved,
			Owner: crdv1b1.IPAddressOwner{
				Pod: &crdv1b1.PodOwner{
					Name:        "pear-sts-9",
					Namespace:   testPear,
					ContainerID: "pear-sts-9-container",
				},
				StatefulSet: &crdv1b1.StatefulSetOwner{
					Name:      "pear-sts",
					Namespace: testPear,
					Index:     9,
				}},
		}, {
			IPAddress: "10.2.3.196",
			Phase:     crdv1b1.IPAddressPhaseReserved,
			Owner: crdv1b1.IPAddressOwner{
				Pod: &crdv1b1.PodOwner{
					Name:        "pear10",
					Namespace:   testPear,
					ContainerID: "pear10-container",
				}},
		}}},
	}, metav1.CreateOptions{})
}

func initTestClients() (*fake.Clientset, *fakepoolclient.IPPoolClientset) {
	crdClient := fakepoolclient.NewIPPoolClient()

	bTrue := true
	k8sClient := fake.NewSimpleClientset(
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testApple,
				Annotations: map[string]string{annotations.AntreaIPAMAnnotationKey: testApple, "junk": "garbage"},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testOrange,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testOrange},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testPear,
				Annotations: map[string]string{"junk": "garbage"},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testDualStack,
				Annotations: map[string]string{annotations.AntreaIPAMAnnotationKey: testApple + "," + testOrange},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testMultiV4,
				Annotations: map[string]string{annotations.AntreaIPAMAnnotationKey: "multiv4-pool-a,multiv4-pool-b"},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testExhaustV4,
				Annotations: map[string]string{annotations.AntreaIPAMAnnotationKey: "exhaustv4-pool"},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testFallbackV4,
				Annotations: map[string]string{annotations.AntreaIPAMAnnotationKey: "fallbackv4-pool-a,fallbackv4-pool-b"},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        testJunkAnnotation,
				Annotations: map[string]string{annotations.AntreaIPAMAnnotationKey: testJunkAnnotation},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: testNoAnnotation,
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "apple1",
				Namespace: testApple,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "apple2",
				Namespace: testApple,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "apple-sts-0",
				Namespace:       testApple,
				OwnerReferences: []metav1.OwnerReference{{Controller: &bTrue, Kind: "StatefulSet"}},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "orange1",
				Namespace: testOrange,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "orange2",
				Namespace: testOrange,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "pear1",
				Namespace:   testPear,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testPear},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "pear2",
				Namespace:   testPear,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testPear, annotations.AntreaIPAMPodIPAnnotationKey: " "},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "pear3",
				Namespace:   testPear,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testPear, annotations.AntreaIPAMPodIPAnnotationKey: "10.2.3.199"},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				// conflict
				Name:        "pear4",
				Namespace:   testPear,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testPear, annotations.AntreaIPAMPodIPAnnotationKey: "10.2.3.199"},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				// out of range
				Name:        "pear5",
				Namespace:   testPear,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testPear, annotations.AntreaIPAMPodIPAnnotationKey: "10.2.4.199"},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				// invalid IP
				Name:        "pear6",
				Namespace:   testPear,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testPear, annotations.AntreaIPAMPodIPAnnotationKey: "junk"},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				// invalid IPPool
				Name:        "pear7",
				Namespace:   testPear,
				Annotations: map[string]string{"junk": "garbage", annotations.AntreaIPAMAnnotationKey: testJunkAnnotation},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "pear-sts-8",
				Namespace:       testPear,
				Annotations:     map[string]string{annotations.AntreaIPAMAnnotationKey: testPear},
				OwnerReferences: []metav1.OwnerReference{{Controller: &bTrue, Kind: "StatefulSet"}},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "dualstack1",
				Namespace: testDualStack,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "multiv4-1",
				Namespace: testMultiV4,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "exhaustv4-1",
				Namespace: testExhaustV4,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "exhaustv4-2",
				Namespace: testExhaustV4,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "fallbackv4-1",
				Namespace: testFallbackV4,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "fallbackv4-2",
				Namespace: testFallbackV4,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      testNoAnnotation,
				Namespace: testNoAnnotation,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      testJunkAnnotation,
				Namespace: testJunkAnnotation,
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		})

	return k8sClient, crdClient
}

func TestAntreaIPAMDriver(t *testing.T) {
	stopCh := make(chan struct{})

	k8sClient, crdClient := initTestClients()

	informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	listOptions := func(options *metav1.ListOptions) {
		options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
	}
	localPodInformer := coreinformers.NewFilteredPodInformer(
		k8sClient,
		metav1.NamespaceAll,
		0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc}, // NamespaceIndex is used in NPLController.
		listOptions,
	)

	antreaIPAMController, err := InitializeAntreaIPAMController(crdClient, informerFactory.Core().V1().Namespaces(), crdInformerFactory.Crd().V1beta1().IPPools(), localPodInformer, true)
	require.NoError(t, err, "Expected no error in initialization for Antrea IPAM Controller")
	informerFactory.Start(stopCh)
	go localPodInformer.Run(stopCh)

	createIPPools(crdClient)

	informerFactory.WaitForCacheSync(stopCh)

	go antreaIPAMController.Run(stopCh)
	crdInformerFactory.Start(stopCh)
	crdInformerFactory.WaitForCacheSync(stopCh)

	// Test the driver singleton that was assigned to global variable
	testDriver := antreaIPAMDriver

	networkConfig := []byte("'name': 'testCfg', 'cniVersion': '0.4.0', 'type': 'antrea', 'ipam': {'type': 'antrea'}}")

	cniArgsMap := make(map[string]*invoke.Args)
	k8sArgsMap := make(map[string]*argtypes.K8sArgs)
	vlanArgsMap := map[string]uint16{"pear1": 100, "pear2": 100, "pear3": 100, "pear-sts-8": 100}
	for _, test := range []string{"apple1", "apple2", "apple-sts-0", "orange1", "orange2", testNoAnnotation, testJunkAnnotation, "pear1", "pear2", "pear3", "pear4", "pear5", "pear6", "pear7", "pear-sts-8", "pear-sts-9", "pear10", "dualstack1", "multiv4-1", "exhaustv4-1", "exhaustv4-2", "fallbackv4-1", "fallbackv4-2"} {
		// extract Namespace by removing numerals.
		// Some test Pods include a hyphen before the numeric suffix, which would
		// otherwise leave a trailing '-' (e.g. "multiv4-1" -> "multiv4-").
		re := regexp.MustCompile("(-sts-)*[0-9]*$")
		namespace := re.ReplaceAllString(test, "")
		switch {
		case regexp.MustCompile("^multiv4-").MatchString(test):
			namespace = testMultiV4
		case regexp.MustCompile("^exhaustv4-").MatchString(test):
			namespace = testExhaustV4
		case regexp.MustCompile("^fallbackv4-").MatchString(test):
			namespace = testFallbackV4
		}
		args := argtypes.K8sArgs{}
		cnitypes.LoadArgs(cniservertest.GenerateCNIArgs(test, namespace, uuid.NewV4().String()), &args)
		k8sArgsMap[test] = &args
		cniArgsMap[test] = &invoke.Args{
			ContainerID: fmt.Sprintf("%s-container", test),
		}
	}

	type expectedIPInfo struct {
		ip   string
		gw   string
		mask string
	}

	verifyAddResult := func(test string, result *IPAMResult, expectedIPs []expectedIPInfo) {
		require.Len(t, result.IPs, len(expectedIPs))
		require.Len(t, result.Routes, len(expectedIPs))

		for i, exp := range expectedIPs {
			assert.Equal(t, exp.ip, result.IPs[i].Address.IP.String())
			assert.Equal(t, exp.mask, result.IPs[i].Address.Mask.String())
			assert.Equal(t, exp.gw, result.IPs[i].Gateway.String())
		}

		if vlanID, ok := vlanArgsMap[test]; ok {
			assert.Equal(t, vlanID, result.VLANID)
		} else {
			assert.Equal(t, uint16(0), result.VLANID)
		}
	}

	testAdd := func(test string, isReserved bool, expectedIPs ...expectedIPInfo) {
		owns, result, err := testDriver.Add(cniArgsMap[test], k8sArgsMap[test], networkConfig)
		require.NoError(t, err, "expected no error in Add call")
		assert.True(t, owns)
		verifyAddResult(test, result, expectedIPs)

		// Only validate the IPPool owner information for single-stack cases, in which
		// the Namespace name and the IPPool name are identical. For dual-stack
		// Namespaces, which reference multiple IPPools, the IP ownership is verified
		// via other tests.
		if len(expectedIPs) != 1 {
			return
		}

		expectedIP := expectedIPs[0].ip
		podNamespace := string(k8sArgsMap[test].K8S_POD_NAMESPACE)
		podName := string(k8sArgsMap[test].K8S_POD_NAME)
		// Only validate the IPPool owner information when the Namespace name and
		// the IPPool name are identical (single-stack cases).
		if podNamespace != testApple && podNamespace != testOrange && podNamespace != testPear {
			return
		}
		err = wait.PollUntilContextTimeout(context.Background(), time.Millisecond*200, time.Second, false, func(ctx context.Context) (bool, error) {
			ipPool, err := antreaIPAMController.ipPoolLister.Get(podNamespace)
			if err != nil || ipPool == nil {
				return false, nil
			}
			found := false
			for _, ipAddress := range ipPool.Status.IPAddresses {
				if expectedIP == ipAddress.IPAddress {
					assert.Equal(t, ipAddress.Owner.StatefulSet != nil, isReserved)
					if ipAddress.Owner.StatefulSet != nil {
						assert.Equal(t, podName, fmt.Sprintf("%s-%d", ipAddress.Owner.StatefulSet.Name, ipAddress.Owner.StatefulSet.Index))
						assert.Equal(t, podNamespace, ipAddress.Owner.StatefulSet.Namespace)
					}
					assert.Equal(t, podName, ipAddress.Owner.Pod.Name)
					assert.Equal(t, podNamespace, ipAddress.Owner.Pod.Namespace)
					found = true
					break
				}
			}
			return found == true, nil
		})
		assert.Nil(t, err)
	}

	testAddError := func(test string) {
		owns, _, err := testDriver.Add(cniArgsMap[test], k8sArgsMap[test], networkConfig)
		assert.True(t, owns)
		require.Error(t, err, "expected error in Add call")
	}

	testDel := func(test string, isReserved bool) {
		owns, err := testDriver.Del(cniArgsMap[test], k8sArgsMap[test], networkConfig)
		assert.True(t, owns)
		require.NoError(t, err, "expected no error in Del call")

		podNamespace := string(k8sArgsMap[test].K8S_POD_NAMESPACE)
		// Only validate the IPPool owner information when the Namespace name and
		// the IPPool name are identical (single-stack cases).
		if podNamespace != testApple && podNamespace != testOrange && podNamespace != testPear {
			return
		}
		podName := string(k8sArgsMap[test].K8S_POD_NAME)
		err = wait.PollUntilContextTimeout(context.Background(), time.Millisecond*200, time.Second, false, func(ctx context.Context) (bool, error) {
			ipPool, err := antreaIPAMController.ipPoolLister.Get(podNamespace)
			if err != nil || ipPool == nil {
				return false, nil
			}
			found := false
			for _, ipAddress := range ipPool.Status.IPAddresses {
				if ipAddress.Owner.Pod != nil && ipAddress.Owner.Pod.Name == podName && ipAddress.Owner.Pod.Namespace == podNamespace {
					t.Logf("IP allocation is not removed")
					return false, nil
				}
				if ipAddress.Owner.StatefulSet != nil && podName == fmt.Sprintf("%s-%d", ipAddress.Owner.StatefulSet.Name, ipAddress.Owner.StatefulSet.Index) && podNamespace == ipAddress.Owner.StatefulSet.Namespace {
					found = true
					break
				}
			}
			return found == isReserved, nil
		})
		assert.Nil(t, err)
	}

	testCheck := func(test string, shouldExist bool) {
		if shouldExist {
			err := wait.PollUntilContextTimeout(context.Background(), 200*time.Millisecond, 2*time.Second, false, func(ctx context.Context) (bool, error) {
				owns, err := testDriver.Check(cniArgsMap[test], k8sArgsMap[test], networkConfig)
				if err != nil {
					return false, nil
				}
				return owns, nil
			})
			require.NoError(t, err, "expected no error in Check call")
		} else {
			owns, err := testDriver.Check(cniArgsMap[test], k8sArgsMap[test], networkConfig)
			assert.True(t, owns)
			require.Error(t, err, "expected an error on Check call")
		}
	}

	// Run several adds from two Namespaces that have pool annotations
	ipv6Mask := "ffffffffffffffff0000000000000000"
	testAdd("apple1", false, expectedIPInfo{ip: "10.2.2.100", gw: "10.2.2.1", mask: "ffffff00"})

	// introduce new IP Pool in mid-action
	testAdd("orange1", false, expectedIPInfo{ip: "20::2", gw: "20::1", mask: ipv6Mask})
	testAdd("orange2", false, expectedIPInfo{ip: "20::3", gw: "20::1", mask: ipv6Mask})
	testAdd("apple2", false, expectedIPInfo{ip: "10.2.2.101", gw: "10.2.2.1", mask: "ffffff00"})
	testAdd("apple-sts-0", true, expectedIPInfo{ip: "10.2.2.102", gw: "10.2.2.1", mask: "ffffff00"})
	testAdd("pear1", false, expectedIPInfo{ip: "10.2.3.100", gw: "10.2.3.1", mask: "ffffff00"})
	testAdd("pear2", false, expectedIPInfo{ip: "10.2.3.101", gw: "10.2.3.1", mask: "ffffff00"})
	testAdd("pear3", false, expectedIPInfo{ip: "10.2.3.199", gw: "10.2.3.1", mask: "ffffff00"})
	testAdd("pear-sts-8", true, expectedIPInfo{ip: "10.2.3.198", gw: "10.2.3.1", mask: "ffffff00"})

	// Make sure the driver does not own request without pool annotation
	owns, _, err := testDriver.Add(cniArgsMap[testNoAnnotation], k8sArgsMap[testNoAnnotation], networkConfig)
	require.NoError(t, err, "expected no error in Add call without pool annotation")
	assert.False(t, owns)

	// Verify that annotation for non existent pool errors out
	owns, _, err = testDriver.Add(cniArgsMap[testJunkAnnotation], k8sArgsMap[testJunkAnnotation], networkConfig)
	require.NotNil(t, err, "expected error in Add call due to non-existent pool")
	assert.True(t, owns)

	// Verify that annotation for conflict ip errors
	owns, _, err = testDriver.Add(cniArgsMap["pear4"], k8sArgsMap["pear4"], networkConfig)
	require.NotNil(t, err, "expected error in Add call due to conflict ip")
	assert.True(t, owns)

	// Verify that annotation for ip out of range errors
	owns, _, err = testDriver.Add(cniArgsMap["pear5"], k8sArgsMap["pear5"], networkConfig)
	require.NotNil(t, err, "expected error in Add call due to ip out of range")
	assert.True(t, owns)

	// Verify that annotation for invalid ip errors
	owns, _, err = testDriver.Add(cniArgsMap["pear6"], k8sArgsMap["pear6"], networkConfig)
	require.NotNil(t, err, "expected error in Add call due to invalid ip")
	assert.True(t, owns)

	// Verify that annotation for non existent pool errors out
	owns, _, err = testDriver.Add(cniArgsMap["pear7"], k8sArgsMap["pear7"], networkConfig)
	require.NotNil(t, err, "expected error in Add call due to non-existent pool")
	assert.True(t, owns)

	// Del two of the Pods
	testDel("apple1", false)
	testDel("orange2", false)
	testDel("pear3", false)
	testDel("apple-sts-0", true)
	testDel("pear-sts-8", true)
	testDel("pear-sts-9", true)
	testDel("pear10", false)

	// Verify last update was propagated to informer
	err = wait.PollUntilContextTimeout(context.Background(), 100*time.Millisecond, 1*time.Second, true,
		func(ctx context.Context) (bool, error) {
			owns, err := testDriver.Check(cniArgsMap["orange2"], k8sArgsMap["orange2"], networkConfig)
			if err != nil {
				// container already relelased
				return true, nil
			}
			return !owns, nil
		})

	require.NoError(t, err, "orange2 pod was not released")

	// Verify Check call according to the status
	testCheck("apple1", false)
	testCheck("apple2", true)
	testCheck("orange1", true)
	testCheck("orange2", false)
	testCheck("pear1", true)
	testCheck("pear2", true)
	testCheck("pear3", false)
	testCheck("apple-sts-0", false)
	testCheck("pear-sts-8", false)

	// Make sure Del call with irrelevant container ID is ignored
	cniArgsBadContainer := &invoke.Args{
		ContainerID: uuid.NewV4().String(),
	}

	owns, err = testDriver.Del(cniArgsBadContainer, k8sArgsMap["orange1"], networkConfig)
	assert.False(t, owns)
	require.NoError(t, err, "expected no error in Del call")

	// Make sure repeated Add works for Pod that was previously released
	testAdd("apple1", false, expectedIPInfo{ip: "10.2.2.100", gw: "10.2.2.1", mask: "ffffff00"})
	testAdd("apple-sts-0", true, expectedIPInfo{ip: "10.2.2.102", gw: "10.2.2.1", mask: "ffffff00"})

	// Make sure repeated call for previous container gets identical result
	testAdd("apple2", false, expectedIPInfo{ip: "10.2.2.101", gw: "10.2.2.1", mask: "ffffff00"})

	// Make sure repeated Add works for pod that was previously released
	testAdd("pear3", false, expectedIPInfo{ip: "10.2.3.199", gw: "10.2.3.1", mask: "ffffff00"})

	// Make sure repeated call without previous container results in error
	testAddError("pear3")

	// Test dual-stack allocation for primary network: a pod in a namespace
	// annotated with both an IPv4 and an IPv6 pool should receive two IPs.
	testAdd("dualstack1", false,
		expectedIPInfo{ip: "10.2.2.103", gw: "10.2.2.1", mask: "ffffff00"},
		expectedIPInfo{ip: "20::3", gw: "20::1", mask: ipv6Mask},
	)
	testCheck("dualstack1", true)

	// Multiple Pools of the same family: allocate at most one IPv4 address.
	testAdd("multiv4-1", false, expectedIPInfo{ip: "10.10.0.10", gw: "10.10.0.1", mask: "ffffff00"})
	err = wait.PollUntilContextTimeout(context.Background(), time.Millisecond*200, time.Second, false, func(ctx context.Context) (bool, error) {
		ipPool, _ := antreaIPAMController.ipPoolLister.Get("multiv4-pool-b")
		for _, ipAddress := range ipPool.Status.IPAddresses {
			if ipAddress.Owner.Pod != nil && ipAddress.Owner.Pod.ContainerID == cniArgsMap["multiv4-1"].ContainerID {
				return false, nil
			}
		}
		return true, nil
	})
	require.NoError(t, err, "multiv4-pool-b should not have any allocation for multiv4-1")

	// Pool exists but no v4 IP is available: the second allocation should
	// return an error indicating all IPPools are exhausted.
	testAdd("exhaustv4-1", false, expectedIPInfo{ip: "10.20.0.10", gw: "10.20.0.1", mask: "ffffff00"})
	owns, _, err = testDriver.Add(cniArgsMap["exhaustv4-2"], k8sArgsMap["exhaustv4-2"], networkConfig)
	assert.True(t, owns)
	require.Error(t, err, "expected error in Add call")
	assert.ErrorContains(t, err, "failed to allocate IPv4 address")
	assert.ErrorContains(t, err, "all IPPools exhausted")

	// Two IPv4 Pools: the first Pod gets an IP from pool-a; the second Pod
	// should fall back to pool-b because pool-a is now exhausted.
	testAdd("fallbackv4-1", false, expectedIPInfo{ip: "10.30.0.10", gw: "10.30.0.1", mask: "ffffff00"})
	testAdd("fallbackv4-2", false, expectedIPInfo{ip: "10.30.0.20", gw: "10.30.0.1", mask: "ffffff00"})

	owns, err = testDriver.Del(cniArgsMap["dualstack1"], k8sArgsMap["dualstack1"], networkConfig)
	assert.True(t, owns)
	require.NoError(t, err, "expected no error in dual-stack Del call")

	err = wait.PollUntilContextTimeout(context.Background(), 100*time.Millisecond, 1*time.Second, true,
		func(ctx context.Context) (bool, error) {
			_, err := testDriver.Check(cniArgsMap["dualstack1"], k8sArgsMap["dualstack1"], networkConfig)
			return err != nil, nil
		})
	require.NoError(t, err, "dualstack1 pod was not released")
	testCheck("dualstack1", false)
}

func TestSecondaryNetworkAdd(t *testing.T) {
	testCases := []struct {
		name        string
		networkConf *argtypes.NetworkConfig
		initFunc    func(stopCh chan struct{}) *AntreaIPAM
		expectedRes error
	}{
		{
			name: "Both Antrea IPPool and static address are empty",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					IPPools: []string{},
				},
			},
			expectedRes: fmt.Errorf("at least one Antrea IPPool or static address must be specified"),
		},
		{
			name: "Specify the static IP Address",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					Addresses: []argtypes.Address{
						{Address: "192.168.1.1/24"},
					},
				},
			},
		},
		{
			name: "Antrea IPAM driver not ready",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					IPPools: []string{
						testApple,
					},
				},
			},
			expectedRes: fmt.Errorf("Antrea IPAM driver not ready: context deadline exceeded"),
		},
		{
			name: "Add secondary network successfully",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					IPPools: []string{
						testApple,
					},
				},
			},
			expectedRes: nil,
			initFunc: func(stopCh chan struct{}) *AntreaIPAM {
				k8sClient, crdClient := initTestClients()

				informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
				crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
				listOptions := func(options *metav1.ListOptions) {
					options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
				}
				localPodInformer := coreinformers.NewFilteredPodInformer(
					k8sClient,
					metav1.NamespaceAll,
					0,
					cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc}, // NamespaceIndex is used in NPLController.
					listOptions,
				)

				antreaIPAMController, err := InitializeAntreaIPAMController(crdClient,
					informerFactory.Core().V1().Namespaces(),
					crdInformerFactory.Crd().V1beta1().IPPools(),
					localPodInformer,
					true,
				)
				require.NoError(t, err, "Expected no error in initialization for Antrea IPAM Controller")
				createIPPools(crdClient)

				go antreaIPAMController.Run(stopCh)
				crdInformerFactory.Start(stopCh)
				crdInformerFactory.WaitForCacheSync(stopCh)

				return &AntreaIPAM{
					controller:      antreaIPAMController,
					controllerMutex: sync.RWMutex{},
				}
			},
		},
		{
			name: "Add secondary network with IPv6 pool successfully",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					IPPools: []string{
						testOrange,
					},
				},
			},
			expectedRes: nil,
			initFunc: func(stopCh chan struct{}) *AntreaIPAM {
				k8sClient, crdClient := initTestClients()

				informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
				crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
				listOptions := func(options *metav1.ListOptions) {
					options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
				}
				localPodInformer := coreinformers.NewFilteredPodInformer(
					k8sClient,
					metav1.NamespaceAll,
					0,
					cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
					listOptions,
				)

				antreaIPAMController, err := InitializeAntreaIPAMController(crdClient,
					informerFactory.Core().V1().Namespaces(),
					crdInformerFactory.Crd().V1beta1().IPPools(),
					localPodInformer,
					true,
				)
				require.NoError(t, err, "Expected no error in initialization for Antrea IPAM Controller")
				createIPPools(crdClient)

				go antreaIPAMController.Run(stopCh)
				crdInformerFactory.Start(stopCh)
				crdInformerFactory.WaitForCacheSync(stopCh)

				return &AntreaIPAM{
					controller:      antreaIPAMController,
					controllerMutex: sync.RWMutex{},
				}
			},
		},
		{
			name: "Add secondary network with dual-stack pools successfully",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					IPPools: []string{
						testApple,
						testOrange,
					},
				},
			},
			expectedRes: nil,
			initFunc: func(stopCh chan struct{}) *AntreaIPAM {
				k8sClient, crdClient := initTestClients()

				informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
				crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
				listOptions := func(options *metav1.ListOptions) {
					options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
				}
				localPodInformer := coreinformers.NewFilteredPodInformer(
					k8sClient,
					metav1.NamespaceAll,
					0,
					cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
					listOptions,
				)

				antreaIPAMController, err := InitializeAntreaIPAMController(crdClient,
					informerFactory.Core().V1().Namespaces(),
					crdInformerFactory.Crd().V1beta1().IPPools(),
					localPodInformer,
					true,
				)
				require.NoError(t, err, "Expected no error in initialization for Antrea IPAM Controller")
				createIPPools(crdClient)

				go antreaIPAMController.Run(stopCh)
				crdInformerFactory.Start(stopCh)
				crdInformerFactory.WaitForCacheSync(stopCh)

				return &AntreaIPAM{
					controller:      antreaIPAMController,
					controllerMutex: sync.RWMutex{},
				}
			},
		},
		{
			name: "Add secondary network with dual-stack pools but IPv4 exhausted",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					IPPools: []string{
						"exhaustv4-pool",
						testOrange,
					},
				},
			},
			expectedRes: fmt.Errorf("failed to allocate IPv4 address for Pod test-ns/test-pod: all IPPools exhausted"),
			initFunc: func(stopCh chan struct{}) *AntreaIPAM {
				k8sClient, crdClient := initTestClients()

				informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
				crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
				listOptions := func(options *metav1.ListOptions) {
					options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
				}
				localPodInformer := coreinformers.NewFilteredPodInformer(
					k8sClient,
					metav1.NamespaceAll,
					0,
					cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
					listOptions,
				)

				antreaIPAMController, err := InitializeAntreaIPAMController(crdClient,
					informerFactory.Core().V1().Namespaces(),
					crdInformerFactory.Crd().V1beta1().IPPools(),
					localPodInformer,
					true,
				)
				require.NoError(t, err, "Expected no error in initialization for Antrea IPAM Controller")
				createIPPools(crdClient)

				go antreaIPAMController.Run(stopCh)
				crdInformerFactory.Start(stopCh)
				crdInformerFactory.WaitForCacheSync(stopCh)

				allocator, err := antreaIPAMController.getPoolAllocatorByName("exhaustv4-pool")
				require.NoError(t, err)
				_, _, err = allocator.AllocateNext(crdv1b1.IPAddressPhaseAllocated, crdv1b1.IPAddressOwner{
					Pod: &crdv1b1.PodOwner{
						Name:        "prealloc-pod",
						Namespace:   "prealloc-ns",
						ContainerID: "prealloc-container",
					},
				})
				require.NoError(t, err)

				return &AntreaIPAM{
					controller:      antreaIPAMController,
					controllerMutex: sync.RWMutex{},
				}
			},
		},
		{
			name: "Add secondary network with conflicting VLAN IDs",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					IPPools: []string{
						testPear,
						"vlan200-pool",
					},
				},
			},
			expectedRes: fmt.Errorf("IPPools have conflicting VLAN IDs 100 and 200 for dual-stack allocation"),
			initFunc: func(stopCh chan struct{}) *AntreaIPAM {
				k8sClient, crdClient := initTestClients()

				informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
				crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
				listOptions := func(options *metav1.ListOptions) {
					options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
				}
				localPodInformer := coreinformers.NewFilteredPodInformer(
					k8sClient,
					metav1.NamespaceAll,
					0,
					cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
					listOptions,
				)

				antreaIPAMController, err := InitializeAntreaIPAMController(crdClient,
					informerFactory.Core().V1().Namespaces(),
					crdInformerFactory.Crd().V1beta1().IPPools(),
					localPodInformer,
					true,
				)
				require.NoError(t, err, "Expected no error in initialization for Antrea IPAM Controller")
				createIPPools(crdClient)
				crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
					ObjectMeta: metav1.ObjectMeta{Name: "vlan200-pool"},
					Spec: crdv1b1.IPPoolSpec{
						IPRanges: []crdv1b1.IPRange{{
							Start: "30::2",
							End:   "30::20",
						}},
						SubnetInfo: crdv1b1.SubnetInfo{
							Gateway:      "30::1",
							PrefixLength: 64,
							VLAN:         200,
						},
					},
				}, metav1.CreateOptions{})

				go antreaIPAMController.Run(stopCh)
				crdInformerFactory.Start(stopCh)
				crdInformerFactory.WaitForCacheSync(stopCh)

				return &AntreaIPAM{
					controller:      antreaIPAMController,
					controllerMutex: sync.RWMutex{},
				}
			},
		},
		{
			name: "Specify static IPv6 address",
			networkConf: &argtypes.NetworkConfig{
				CNIVersion: testCNIVersion,
				IPAM: &argtypes.IPAMConfig{
					Addresses: []argtypes.Address{
						{Address: "fd00::1/64"},
					},
				},
			},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			var d *AntreaIPAM
			if tt.initFunc == nil {
				d = &AntreaIPAM{}
			} else {
				stopCh := make(chan struct{})
				d = tt.initFunc(stopCh)
				defer close(stopCh)
			}

			args := &invoke.Args{
				ContainerID: "container-id",
			}
			k8sArgs := &argtypes.K8sArgs{
				CommonArgs:        cnitypes.CommonArgs{},
				K8S_POD_NAME:      "test-pod",
				K8S_POD_NAMESPACE: "test-ns",
			}

			_, err := d.secondaryNetworkAdd(args, k8sArgs, tt.networkConf)
			if tt.expectedRes == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.expectedRes.Error())
			}
		})
	}
}

func TestSecondaryNetworkReleaseWithStaleInformer(t *testing.T) {
	for _, tc := range []struct {
		name           string
		pools          []string
		otherInterface bool
	}{
		{name: "empty owner index", pools: []string{testApple}},
		{name: "target interface missing", pools: []string{testApple}, otherInterface: true},
		{name: "multiple pools", pools: []string{testApple, testOrange}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			client := fakepoolclient.NewIPPoolClient()
			createIPPools(client)
			poolInformer := crdinformers.NewSharedInformerFactory(client, 0).Crd().V1beta1().IPPools()
			indexer := poolInformer.Informer().GetIndexer()
			require.NoError(t, indexer.AddIndexers(cache.Indexers{podIndex: podIndexFunc}))
			owner := &crdv1b1.PodOwner{
				Name: "test-pod", Namespace: "test-ns", ContainerID: "container-id", IFName: "eth1",
			}
			for _, name := range tc.pools {
				pool, err := client.CrdV1beta1().IPPools().Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				if tc.otherInterface {
					otherOwner := *owner
					otherOwner.IFName = "eth0"
					pool.Status.IPAddresses = []crdv1b1.IPAddressState{{
						IPAddress: "10.2.2.100", Phase: crdv1b1.IPAddressPhaseAllocated,
						Owner: crdv1b1.IPAddressOwner{Pod: &otherOwner},
					}}
					pool, err = client.CrdV1beta1().IPPools().UpdateStatus(ctx, pool, metav1.UpdateOptions{})
					require.NoError(t, err)
				}
				require.NoError(t, indexer.Add(pool))
			}
			d := &AntreaIPAM{controller: &AntreaIPAMController{
				crdClient: client, ipPoolInformer: poolInformer, ipPoolLister: poolInformer.Lister(),
			}}
			_, err := d.SecondaryNetworkAllocate(owner, &argtypes.NetworkConfig{
				IPAM: &argtypes.IPAMConfig{IPPools: tc.pools},
			})
			require.NoError(t, err)
			// Do not run the informer: ownership discovery cannot see the new allocation.
			allocators, err := d.controller.getPoolAllocatorsByOwner(owner)
			require.NoError(t, err)
			require.Empty(t, allocators)

			// A failed release must retain the known pools so that it can be retried.
			failRelease := true
			client.PrependReactor("update", "ippools", func(action k8stesting.Action) (bool, runtime.Object, error) {
				pool := action.(k8stesting.UpdateAction).GetObject().(*crdv1b1.IPPool)
				if failRelease && pool.Name == tc.pools[len(tc.pools)-1] {
					return true, nil, fmt.Errorf("release failed")
				}
				return false, nil, nil
			})
			require.ErrorContains(t, d.SecondaryNetworkRelease(owner), "release failed")
			_, retained := d.secondaryAllocators.Load(*owner)
			require.True(t, retained)
			failRelease = false
			require.NoError(t, d.SecondaryNetworkRelease(owner))
			_, retained = d.secondaryAllocators.Load(*owner)
			assert.False(t, retained)
			for _, name := range tc.pools {
				pool, err := client.CrdV1beta1().IPPools().Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				cachedPool, err := poolInformer.Lister().Get(name)
				require.NoError(t, err)
				assert.Equal(t, cachedPool.Status.IPAddresses, pool.Status.IPAddresses,
					"release must remove only the new allocation and preserve other interfaces")
			}
		})
	}
}

func TestGetIPPoolsByPod_SkipEmptyIPTokens(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)

	k8sClient, crdClient := initTestClients()

	// Pod with trailing comma in AntreaIPAMPodIP annotation.
	_, err := k8sClient.CoreV1().Pods(testPear).Create(context.Background(), &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pear-trailing-comma",
			Namespace: testPear,
			Annotations: map[string]string{
				annotations.AntreaIPAMAnnotationKey:      testPear,
				annotations.AntreaIPAMPodIPAnnotationKey: "10.2.3.199,",
			},
		},
		Spec: corev1.PodSpec{NodeName: "fakeNode"},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	listOptions := func(options *metav1.ListOptions) {
		options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
	}
	localPodInformer := coreinformers.NewFilteredPodInformer(
		k8sClient,
		metav1.NamespaceAll,
		0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
		listOptions,
	)

	c, err := InitializeAntreaIPAMController(
		crdClient,
		informerFactory.Core().V1().Namespaces(),
		crdInformerFactory.Crd().V1beta1().IPPools(),
		localPodInformer,
		true,
	)
	require.NoError(t, err)

	informerFactory.Start(stopCh)
	go localPodInformer.Run(stopCh)
	crdInformerFactory.Start(stopCh)

	informerFactory.WaitForCacheSync(stopCh)
	crdInformerFactory.WaitForCacheSync(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, localPodInformer.HasSynced), "failed to sync localPodInformer cache")

	pools, ips, reservedOwner, ipErr := c.getIPPoolsByPod(testPear, "pear-trailing-comma")
	require.NoError(t, ipErr)
	require.Nil(t, reservedOwner)

	require.Equal(t, []string{testPear}, pools)
	require.Len(t, ips, 1)
	require.NotNil(t, ips[0])
	require.Equal(t, "10.2.3.199", ips[0].String())
}

func TestGetIPPoolsByPod_PodIPAnnotationPerFamilyLimit(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)

	cases := []struct {
		podName       string
		podIPAnnot    string
		wantErrSubstr string
		wantIPs       []string
	}{
		{
			podName:       "pear-podip-two-v4",
			podIPAnnot:    "10.2.3.199,10.2.3.198",
			wantErrSubstr: fmt.Sprintf("multiple IPv4 addresses in %s annotation", annotations.AntreaIPAMPodIPAnnotationKey),
		},
		{
			podName:       "pear-podip-two-v6",
			podIPAnnot:    "fd00::1,fd00::2",
			wantErrSubstr: fmt.Sprintf("multiple IPv6 addresses in %s annotation", annotations.AntreaIPAMPodIPAnnotationKey),
		},
		{
			podName:    "pear-podip-dual-stack",
			podIPAnnot: "10.2.3.199,fd00::1",
			wantIPs:    []string{"10.2.3.199", "fd00::1"},
		},
		{
			podName:       "pear-podip-v4-v6-v4",
			podIPAnnot:    "10.2.3.199,fd00::1,10.2.3.198",
			wantErrSubstr: fmt.Sprintf("multiple IPv4 addresses in %s annotation", annotations.AntreaIPAMPodIPAnnotationKey),
		},
		{
			podName:       "pear-podip-wrong-delimiter",
			podIPAnnot:    "10.2.3.199;fd00::1",
			wantErrSubstr: fmt.Sprintf("invalid IP %q in %s annotation", "10.2.3.199;fd00::1", annotations.AntreaIPAMPodIPAnnotationKey),
		},
	}
	k8sClient, crdClient := initTestClients()

	for _, tc := range cases {
		tc := tc
		_, err := k8sClient.CoreV1().Pods(testPear).Create(context.Background(), &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      tc.podName,
				Namespace: testPear,
				Annotations: map[string]string{
					annotations.AntreaIPAMAnnotationKey:      testPear,
					annotations.AntreaIPAMPodIPAnnotationKey: tc.podIPAnnot,
				},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
	}

	informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	listOptions := func(options *metav1.ListOptions) {
		options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
	}
	localPodInformer := coreinformers.NewFilteredPodInformer(
		k8sClient,
		metav1.NamespaceAll,
		0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
		listOptions,
	)

	c, err := InitializeAntreaIPAMController(
		crdClient,
		informerFactory.Core().V1().Namespaces(),
		crdInformerFactory.Crd().V1beta1().IPPools(),
		localPodInformer,
		true,
	)
	require.NoError(t, err)

	informerFactory.Start(stopCh)
	go localPodInformer.Run(stopCh)
	crdInformerFactory.Start(stopCh)

	informerFactory.WaitForCacheSync(stopCh)
	crdInformerFactory.WaitForCacheSync(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, localPodInformer.HasSynced), "failed to sync localPodInformer cache")

	for _, tc := range cases {
		tc := tc
		t.Run(tc.podName, func(t *testing.T) {
			pools, ips, reservedOwner, ipErr := c.getIPPoolsByPod(testPear, tc.podName)
			require.Nil(t, reservedOwner)
			require.Equal(t, []string{testPear}, pools)
			if tc.wantErrSubstr != "" {
				require.Error(t, ipErr)
				require.Contains(t, ipErr.Error(), tc.wantErrSubstr)
				require.Nil(t, ips)
				return
			}
			require.NoError(t, ipErr)
			require.Len(t, ips, len(tc.wantIPs))
			for i, want := range tc.wantIPs {
				require.True(t, ips[i].Equal(net.ParseIP(want)), "got %s want %s", ips[i].String(), want)
			}
		})
	}
}

func TestGetPoolAllocatorsByPod_RequestedIPPoolFamilyValidation(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)

	k8sClient, crdClient := initTestClients()
	createIPPools(crdClient)

	// Extra IPv6 pools for cases that combine one IPv4 pool with multiple IPv6 pools.
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "ippool-family-val-ipv6-a"},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges: []crdv1b1.IPRange{{
				Start: "fd00:aa::10",
				End:   "fd00:aa::20",
			}},
			SubnetInfo: crdv1b1.SubnetInfo{
				Gateway:      "fd00:aa::1",
				PrefixLength: 64,
			},
		},
	}, metav1.CreateOptions{})
	crdClient.CrdV1beta1().IPPools().Create(context.Background(), &crdv1b1.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "ippool-family-val-ipv6-b"},
		Spec: crdv1b1.IPPoolSpec{
			IPRanges: []crdv1b1.IPRange{{
				Start: "fd00:bb::10",
				End:   "fd00:bb::20",
			}},
			SubnetInfo: crdv1b1.SubnetInfo{
				Gateway:      "fd00:bb::1",
				PrefixLength: 64,
			},
		},
	}, metav1.CreateOptions{})

	cases := []struct {
		name             string
		podName          string
		ipamAnnot        string
		podIPAnnot       string
		wantErrSubstr    string
		wantAllocatorLen int
	}{
		{
			name:          "requested IPv4 with two IPv4 pools",
			podName:       "pool-val-req-v4-two-v4",
			ipamAnnot:     "multiv4-pool-a,multiv4-pool-b",
			podIPAnnot:    "10.10.0.10",
			wantErrSubstr: "multiple IPv4 IPPools configured with requested IPv4 address(es)",
		},
		{
			// Only an IPv4 address is requested; no IPv6 address is requested, so
			// having multiple IPv6 pools does not trigger the single-pool constraint.
			name:             "requested IPv4 only, one IPv4 pool and two IPv6 pools",
			podName:          "pool-val-req-v4-multi-v6",
			ipamAnnot:        "multiv4-pool-a,ippool-family-val-ipv6-a,ippool-family-val-ipv6-b",
			podIPAnnot:       "10.10.0.10",
			wantAllocatorLen: 3,
		},
		{
			name:          "dual-stack requested with two IPv4 pools",
			podName:       "pool-val-dual-two-v4",
			ipamAnnot:     "multiv4-pool-a,multiv4-pool-b",
			podIPAnnot:    "10.10.0.10,20::5",
			wantErrSubstr: "multiple IPv4 IPPools configured with requested IPv4 address(es)",
		},
		{
			name:          "dual-stack requested with two IPv6 pools",
			podName:       "pool-val-dual-two-v6",
			ipamAnnot:     "multiv4-pool-a,ippool-family-val-ipv6-a,ippool-family-val-ipv6-b",
			podIPAnnot:    "10.10.0.10,fd00:aa::10",
			wantErrSubstr: "multiple IPv6 IPPools configured with requested IPv6 address(es)",
		},
	}

	for _, tc := range cases {
		tc := tc
		_, err := k8sClient.CoreV1().Pods(testMultiV4).Create(context.Background(), &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      tc.podName,
				Namespace: testMultiV4,
				Annotations: map[string]string{
					annotations.AntreaIPAMAnnotationKey:      tc.ipamAnnot,
					annotations.AntreaIPAMPodIPAnnotationKey: tc.podIPAnnot,
				},
			},
			Spec: corev1.PodSpec{NodeName: "fakeNode"},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
	}

	informerFactory := informers.NewSharedInformerFactory(k8sClient, 0)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	listOptions := func(options *metav1.ListOptions) {
		options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", "fakeNode").String()
	}
	localPodInformer := coreinformers.NewFilteredPodInformer(
		k8sClient,
		metav1.NamespaceAll,
		0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
		listOptions,
	)

	c, err := InitializeAntreaIPAMController(
		crdClient,
		informerFactory.Core().V1().Namespaces(),
		crdInformerFactory.Crd().V1beta1().IPPools(),
		localPodInformer,
		true,
	)
	require.NoError(t, err)

	informerFactory.Start(stopCh)
	go localPodInformer.Run(stopCh)
	crdInformerFactory.Start(stopCh)

	informerFactory.WaitForCacheSync(stopCh)
	crdInformerFactory.WaitForCacheSync(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, localPodInformer.HasSynced), "failed to sync localPodInformer cache")

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			mt, allocators, _, _, err := c.getPoolAllocatorsByPod(testMultiV4, tc.podName)
			if tc.wantErrSubstr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.wantErrSubstr)
				require.Nil(t, allocators)
				require.Equal(t, mineTrue, mt)
				return
			}
			require.NoError(t, err)
			require.Equal(t, mineTrue, mt)
			require.Len(t, allocators, tc.wantAllocatorLen)
		})
	}
}
