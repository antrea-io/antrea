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

package cniserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	coreinformers "k8s.io/client-go/informers/core/v1"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"

	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	openflowtest "antrea.io/antrea/v2/pkg/agent/openflow/testing"
	"antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/util/channel"
	"antrea.io/antrea/v2/pkg/util/env"
)

var (
	podIfName           = "test"
	podIPs              = []net.IP{net.ParseIP("192.168.9.10")}
	podMac, _           = net.ParseMAC("00:15:5D:B2:6F:38")
	podInfraContainerID = "261a1970-5b6c-11ed-8caf-000c294e5d03"

	pod = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testPodNameA,
			Namespace: testPodNamespace,
			UID:       "test-pod-uid",
		},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
		},
	}

	portStatusMsg = &openflow15.PortStatus{
		Reason: openflow15.PR_MODIFY,
		Desc: openflow15.Port{
			PortNo: 1,
			Length: 72,
			Name:   []byte(fmt.Sprintf("%s\x00", podIfName)),
			State:  openflow15.PS_LIVE,
		},
	}
)

type mockClients struct {
	kubeClient       *fakeclientset.Clientset
	localPodInformer cache.SharedIndexInformer
	podLister        corelisters.PodLister
	podListerSynced  cache.InformerSynced
	ofClient         *openflowtest.MockClient
	recorder         *events.FakeRecorder
	// policyEventRecorder receives the events reporting that the NetworkPolicies of a Pod are
	// not realized, which use the core/v1 Event API.
	policyEventRecorder *record.FakeRecorder
}

func newMockClients(ctrl *gomock.Controller, nodeName string, objects ...runtime.Object) *mockClients {
	kubeClient := fakeclientset.NewClientset(objects...)

	localPodInformer := coreinformers.NewFilteredPodInformer(
		kubeClient,
		metav1.NamespaceAll,
		0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
		func(options *metav1.ListOptions) {
			options.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", nodeName).String()
		},
	)
	podLister := corelisters.NewPodLister(localPodInformer.GetIndexer())
	ofClient := openflowtest.NewMockClient(ctrl)
	recorder := events.NewFakeRecorder(100)
	policyEventRecorder := record.NewFakeRecorder(100)

	return &mockClients{
		kubeClient:          kubeClient,
		localPodInformer:    localPodInformer,
		podLister:           podLister,
		podListerSynced:     localPodInformer.HasSynced,
		ofClient:            ofClient,
		recorder:            recorder,
		policyEventRecorder: policyEventRecorder,
	}
}

func (c *mockClients) startInformers(stopCh chan struct{}) {
	go c.localPodInformer.Run(stopCh)
	cache.WaitForCacheSync(stopCh, c.localPodInformer.HasSynced)
}

type asyncWaiter struct {
	podName     string
	containerID string
	waitCh      chan struct{}
	notifier    *channel.SubscribableChannel
}

func (w *asyncWaiter) notify(e interface{}) {
	podUpdate := e.(types.PodUpdate)
	if podUpdate.PodName == w.podName && podUpdate.ContainerID == w.containerID {
		w.waitCh <- struct{}{}
	}
}

func (w *asyncWaiter) waitUntil(timeout time.Duration) bool {
	select {
	case <-w.waitCh:
		return true
	case <-time.After(timeout):
		return false
	}
}

func newAsyncWaiter(podName, containerID string, stopCh chan struct{}) *asyncWaiter {
	waiter := &asyncWaiter{
		podName:     podName,
		containerID: containerID,
		waitCh:      make(chan struct{}),
		notifier:    channel.NewSubscribableChannel("PodUpdate", 100),
	}
	waiter.notifier.Subscribe(waiter.notify)
	go waiter.notifier.Run(stopCh)
	return waiter
}

// podPolicyWaitCall records a call to fakePodPolicyWaiter.WaitForPodPolicyRealization.
type podPolicyWaitCall struct {
	podNamespace string
	podName      string
	podUID       k8stypes.UID
	containerID  string
	// hasDeadline indicates whether the context of the call has a deadline.
	hasDeadline bool
}

// fakePodPolicyWaiter is a PodPolicyRealizationWaiter which records its calls and returns err.
type fakePodPolicyWaiter struct {
	err   error
	calls []podPolicyWaitCall
}

func (w *fakePodPolicyWaiter) WaitForPodPolicyRealization(ctx context.Context, podNamespace, podName string, podUID k8stypes.UID, containerID string) error {
	_, hasDeadline := ctx.Deadline()
	w.calls = append(w.calls, podPolicyWaitCall{
		podNamespace: podNamespace,
		podName:      podName,
		podUID:       podUID,
		containerID:  containerID,
		hasDeadline:  hasDeadline,
	})
	return w.err
}

func mockRetryInterval(t *testing.T) {
	oriRetryInterval := retryInterval
	retryInterval = -1
	t.Cleanup(func() {
		retryInterval = oriRetryInterval
	})
}

func newTestPodConfigurator(testClients *mockClients, waiter *asyncWaiter) *podConfigurator {
	interfaceStore := interfacestore.NewInterfaceStore()
	eventBroadcaster := events.NewBroadcaster(&events.EventSinkImpl{
		Interface: testClients.kubeClient.EventsV1(),
	})
	queue := workqueue.NewTypedDelayingQueueWithConfig[string](
		workqueue.TypedDelayingQueueConfig[string]{
			Name: "podConfigurator",
		},
	)
	podCfg := &podConfigurator{
		kubeClient:          testClients.kubeClient,
		ofClient:            testClients.ofClient,
		podLister:           testClients.podLister,
		podListerSynced:     testClients.podListerSynced,
		ifaceStore:          interfaceStore,
		eventBroadcaster:    eventBroadcaster,
		recorder:            testClients.recorder,
		policyEventRecorder: testClients.policyEventRecorder,
		unreadyPortQueue:    queue,
		containerAccess:     newContainerAccessArbitrator(),
	}
	if waiter != nil {
		podCfg.podUpdateNotifier = waiter.notifier
	}
	return podCfg
}

func TestUpdateUnreadyPod(t *testing.T) {
	mockRetryInterval(t)

	podPolicyNotRealizedErr := errors.New("waiting for rule r1 of NetworkPolicy K8sNetworkPolicy:ns1/np1 to be realized")
	for _, tc := range []struct {
		name               string
		ofPortAssigned     bool
		podIfaceIsCached   bool
		noPodPolicyWaiter  bool
		podPolicyWaitErr   error
		expPodPolicyWait   bool
		installFlow        bool
		flowInstalled      bool
		installOpenFlowErr error
		expErr             string
		expEvent           string
		expPolicyEvent     string
	}{
		{
			name:             "updated Port is not in interface store",
			podIfaceIsCached: false,
			installFlow:      false,
		}, {
			name:             "OpenFlow port is not assigned",
			podIfaceIsCached: true,
			ofPortAssigned:   false,
			installFlow:      false,
			expErr:           "pod's OpenFlow port is not ready yet",
			expEvent:         "Warning NetworkNotReady Pod network forwarding rules not installed",
		}, {
			name:               "failed to install OpenFlow entries for updated Port",
			podIfaceIsCached:   true,
			ofPortAssigned:     true,
			expPodPolicyWait:   true,
			installFlow:        true,
			installOpenFlowErr: fmt.Errorf("failure to install flow"),
			expErr:             "failed to add Openflow entries for OVS port test: failure to install flow",
			expEvent:           "Warning NetworkNotReady Pod network forwarding rules not installed",
		}, {
			name:             "NetworkPolicies of the Pod not realized",
			podIfaceIsCached: true,
			ofPortAssigned:   true,
			podPolicyWaitErr: podPolicyNotRealizedErr,
			expPodPolicyWait: true,
			installFlow:      false,
			expErr:           "NetworkPolicies of the Pod are not realized: " + podPolicyNotRealizedErr.Error(),
			expPolicyEvent:   "Warning NetworkPolicyNotRealized Pod network not enabled because the NetworkPolicies of the Pod are not realized: " + podPolicyNotRealizedErr.Error(),
		}, {
			name:               "succeeded",
			podIfaceIsCached:   true,
			ofPortAssigned:     true,
			expPodPolicyWait:   true,
			installFlow:        true,
			installOpenFlowErr: nil,
			expEvent:           "Normal NetworkReady Installed Pod network forwarding rules",
		}, {
			name:               "succeeded without NetworkPolicy waiter",
			podIfaceIsCached:   true,
			ofPortAssigned:     true,
			noPodPolicyWaiter:  true,
			installFlow:        true,
			installOpenFlowErr: nil,
			expEvent:           "Normal NetworkReady Installed Pod network forwarding rules",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controller := gomock.NewController(t)
			stopCh := make(chan struct{})
			defer close(stopCh)

			waiter := newAsyncWaiter(testPodNameA, podInfraContainerID, stopCh)

			testClients := newMockClients(controller, nodeName, pod)
			testClients.startInformers(stopCh)
			fakeOFClient := testClients.ofClient

			configurator := newTestPodConfigurator(testClients, waiter)
			podPolicyWaiter := &fakePodPolicyWaiter{err: tc.podPolicyWaitErr}
			if !tc.noPodPolicyWaiter {
				configurator.podPolicyWaiter = podPolicyWaiter
			}

			flowInstalled := false

			ifConfig := interfacestore.InterfaceConfig{
				InterfaceName: podIfName,
				ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
					PodNamespace: testPodNamespace,
					PodName:      testPodNameA,
					ContainerID:  podInfraContainerID,
				},
				OVSPortConfig: &interfacestore.OVSPortConfig{
					PortUUID: "test-port-uuid",
				},
				IPs: podIPs,
				MAC: podMac,
			}

			if tc.ofPortAssigned {
				ifConfig.OVSPortConfig.OFPort = int32(1)
			}

			if tc.podIfaceIsCached {
				configurator.ifaceStore.AddInterface(&ifConfig)
			}

			if tc.installFlow {
				fakeOFClient.EXPECT().InstallPodFlows(podIfName, podIPs, podMac, portStatusMsg.Desc.PortNo, uint16(0), nil).Times(1).Return(tc.installOpenFlowErr)
				if tc.installOpenFlowErr == nil {
					flowInstalled = true
				}
			}

			err := configurator.updateUnreadyPod(podIfName)
			if tc.expErr == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tc.expErr)
			}

			if flowInstalled {
				assert.True(t, waiter.waitUntil(5*time.Second))
			}
			if tc.expPodPolicyWait {
				assert.Equal(t, []podPolicyWaitCall{{
					podNamespace: testPodNamespace,
					podName:      testPodNameA,
					podUID:       pod.UID,
					containerID:  podInfraContainerID,
					hasDeadline:  true,
				}}, podPolicyWaiter.calls)
			} else {
				assert.Empty(t, podPolicyWaiter.calls)
			}

			var gotEvent string
			select {
			case gotEvent = <-testClients.recorder.Events:
			default:
			}
			require.Equal(t, tc.expEvent, gotEvent)

			var gotPolicyEvent string
			select {
			case gotPolicyEvent = <-testClients.policyEventRecorder.Events:
			default:
			}
			require.Equal(t, tc.expPolicyEvent, gotPolicyEvent)
		})
	}
}

func TestRecordPodPolicyNotRealizedEvent(t *testing.T) {
	t.Setenv(env.NodeNameEnvKey, nodeName)
	controller := gomock.NewController(t)
	stopCh := make(chan struct{})
	defer close(stopCh)
	testClients := newMockClients(controller, nodeName, pod)
	testClients.startInformers(stopCh)
	configurator := newTestPodConfigurator(testClients, nil)
	// Replace the fake recorder with the one that antrea-agent uses.
	configurator.initPolicyEventRecorder()
	stopRecording := configurator.startPolicyEventRecording()
	defer stopRecording()

	// What a Pod waits for can change while it waits, and each event must report what the Pod was
	// waiting for when it was recorded.
	reasons := []string{
		"waiting for antrea-controller to report the NetworkPolicies of the Pod",
		"waiting for rule r1 of NetworkPolicy K8sNetworkPolicy:ns1/np1 to be realized",
	}
	for _, reason := range reasons {
		configurator.recordPodPolicyNotRealizedEvent(pod.Namespace, pod.Name, errors.New(reason))
	}
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		events, err := testClients.kubeClient.CoreV1().Events(pod.Namespace).List(context.TODO(), metav1.ListOptions{})
		if !assert.NoError(c, err) {
			return
		}
		var messages []string
		for _, event := range events.Items {
			assert.Equal(c, corev1.EventTypeWarning, event.Type)
			assert.Equal(c, "NetworkPolicyNotRealized", event.Reason)
			assert.Equal(c, pod.UID, event.InvolvedObject.UID)
			assert.Equal(c, corev1.EventSource{Component: "AntreaPodConfigurator", Host: nodeName}, event.Source)
			messages = append(messages, event.Message)
		}
		assert.ElementsMatch(c, []string{
			"Pod network not enabled because the NetworkPolicies of the Pod are not realized: " + reasons[0],
			"Pod network not enabled because the NetworkPolicies of the Pod are not realized: " + reasons[1],
		}, messages)
	}, 5*time.Second, 50*time.Millisecond)
}

func TestProcessNextWorkItem(t *testing.T) {
	mockRetryInterval(t)

	for _, tc := range []struct {
		name               string
		installOpenFlowErr error
		expEvent           string
		expRequeue         bool
	}{
		{
			name:               "failed to install OpenFlow entries for updated Port",
			installOpenFlowErr: fmt.Errorf("failure to install flow"),
			expRequeue:         true,
		}, {
			name:               "succeeded",
			installOpenFlowErr: nil,
			expRequeue:         false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controller := gomock.NewController(t)
			stopCh := make(chan struct{})
			defer close(stopCh)

			waiter := newAsyncWaiter(testPodNameA, podInfraContainerID, stopCh)

			testClients := newMockClients(controller, nodeName, pod)
			testClients.startInformers(stopCh)
			fakeOFClient := testClients.ofClient

			configurator := newTestPodConfigurator(testClients, waiter)
			defer configurator.unreadyPortQueue.ShutDown()

			configurator.ifaceStore.AddInterface(&interfacestore.InterfaceConfig{
				InterfaceName: podIfName,
				ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
					PodNamespace: testPodNamespace,
					PodName:      testPodNameA,
					ContainerID:  podInfraContainerID,
				},
				OVSPortConfig: &interfacestore.OVSPortConfig{
					PortUUID: "test-port-uuid",
					OFPort:   int32(1),
				},
				IPs: podIPs,
				MAC: podMac,
			})

			fakeOFClient.EXPECT().InstallPodFlows(podIfName, podIPs, podMac, portStatusMsg.Desc.PortNo, uint16(0), nil).Times(1).Return(tc.installOpenFlowErr)
			configurator.unreadyPortQueue.Add(podIfName)

			configurator.processNextWorkItem()

			if tc.installOpenFlowErr != nil {
				require.Equal(t, 1, configurator.unreadyPortQueue.Len())
				key, _ := configurator.unreadyPortQueue.Get()
				assert.Equal(t, key, podIfName)
			} else {
				require.Equal(t, 0, configurator.unreadyPortQueue.Len())
			}
		})
	}
}

func TestProcessPortStatusMessage(t *testing.T) {
	validOFPort := int32(1)
	invalidOFPort := int32(0)
	for _, tc := range []struct {
		name            string
		status          *openflow15.PortStatus
		ovsPortName     string
		ifaceInStore    bool
		expEnqueue      bool
		expOFportNumber *int32
	}{
		{
			name: "Add OF port if port status is live",
			status: &openflow15.PortStatus{
				Desc: openflow15.Port{
					PortNo: 1,
					Length: 72,
					Name:   []byte(podIfName),
					State:  openflow15.PS_LIVE,
				},
			},
			ovsPortName:     podIfName,
			ifaceInStore:    true,
			expEnqueue:      true,
			expOFportNumber: &validOFPort,
		}, {
			name: "Add OF port with suffix in name",
			status: &openflow15.PortStatus{
				Desc: openflow15.Port{
					PortNo: 1,
					Length: 72,
					Name:   []byte(fmt.Sprintf("%s\x00", podIfName)),
					State:  openflow15.PS_LIVE,
				},
			},
			ovsPortName:     podIfName,
			ifaceInStore:    true,
			expEnqueue:      true,
			expOFportNumber: &validOFPort,
		}, {
			name: "Ignore OF port if port is not live",
			status: &openflow15.PortStatus{
				Desc: openflow15.Port{
					PortNo: 1,
					Length: 72,
					Name:   []byte(fmt.Sprintf("%s\x00", podIfName)),
					State:  openflow15.PS_BLOCKED,
				},
			},
			ovsPortName:     podIfName,
			ifaceInStore:    true,
			expEnqueue:      false,
			expOFportNumber: &invalidOFPort,
		}, {
			name: "Not enqueue OF port status message if the interface config does not exist",
			status: &openflow15.PortStatus{
				Desc: openflow15.Port{
					PortNo: 1,
					Length: 72,
					Name:   []byte(podIfName),
					State:  openflow15.PS_LIVE,
				},
			},
			ovsPortName:     podIfName,
			ifaceInStore:    false,
			expEnqueue:      false,
			expOFportNumber: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queue := workqueue.NewTypedDelayingQueueWithConfig[string](
				workqueue.TypedDelayingQueueConfig[string]{
					Name: "podMonitor",
				})
			podCfg := &podConfigurator{
				ifaceStore:       interfacestore.NewInterfaceStore(),
				statusCh:         make(chan *openflow15.PortStatus),
				unreadyPortQueue: queue,
				containerAccess:  newContainerAccessArbitrator(),
			}
			defer podCfg.unreadyPortQueue.ShutDown()

			if tc.ifaceInStore {
				podCfg.ifaceStore.AddInterface(&interfacestore.InterfaceConfig{
					InterfaceName: podIfName,
					ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{
						PodNamespace: testPodNamespace,
						PodName:      testPodNameA,
						ContainerID:  podInfraContainerID,
					},
					OVSPortConfig: &interfacestore.OVSPortConfig{
						PortUUID: "test-port-uuid",
					},
					IPs: podIPs,
					MAC: podMac,
				})
			}

			podCfg.processPortStatusMessage(tc.status)
			if tc.expEnqueue {
				require.Equal(t, 1, queue.Len())
				key, _ := queue.Get()
				assert.Equal(t, tc.ovsPortName, key)
			} else {
				require.Equal(t, 0, queue.Len())
			}

			if tc.expOFportNumber != nil {
				ifaceCfg, ok := podCfg.ifaceStore.GetInterfaceByName(podIfName)
				require.True(t, ok)
				assert.Equal(t, *tc.expOFportNumber, ifaceCfg.OFPort)
			}
		})
	}
}
