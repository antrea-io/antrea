//go:build !windows
// +build !windows

// Copyright 2024 Antrea Authors.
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

package packetcapture

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/ssh"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/util"
	"antrea.io/antrea/v2/pkg/apis"
	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	fakeversioned "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	"antrea.io/antrea/v2/pkg/util/k8s"
	sftptesting "antrea.io/antrea/v2/pkg/util/sftp/testing"
)

var (
	pod1IPv4 = "192.168.10.10"
	pod2IPv4 = "192.168.11.10"
	pod3IPv4 = "192.168.12.10"

	pod1IPv6 = "fd00:10:244::10"
	pod2IPv6 = "fd00:10:244::11"
	pod3IPv6 = "fd00:10:244::12"

	pod1MAC, _               = net.ParseMAC("aa:bb:cc:dd:ee:0f")
	pod2MAC, _               = net.ParseMAC("aa:bb:cc:dd:ee:00")
	ofPortPod1               = uint32(1)
	ofPortPod2               = uint32(2)
	testCaptureTimeout       = int32(1)
	testCaptureNum     int32 = 15

	tcpProto     = intstr.FromString("TCP")
	icmpProto    = intstr.FromString("ICMP")
	icmpv6Proto  = intstr.FromString("ICMPv6")
	invalidProto = intstr.FromString("INVALID")
	testFTPUrl   = "sftp://127.0.0.1:22/path"

	pod1 = v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pod-1",
			Namespace: "default",
		},
		Status: v1.PodStatus{
			PodIPs: []v1.PodIP{
				{IP: pod1IPv4},
				{IP: pod1IPv6},
			},
		},
	}
	pod2 = v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pod-2",
			Namespace: "default",
		},
		Status: v1.PodStatus{
			PodIPs: []v1.PodIP{
				{IP: pod2IPv4},
				{IP: pod2IPv6},
			},
		},
	}
	pod3 = v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pod-3",
			Namespace: "default",
		},
		Status: v1.PodStatus{
			PodIPs: []v1.PodIP{
				{IP: pod3IPv4},
				{IP: pod3IPv6},
			},
		},
	}

	secret1 = v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      apis.AntreaPacketCaptureFileServerAuthSecretName,
			Namespace: "kube-system",
		},
		Data: map[string][]byte{
			"username": []byte("username"),
			"password": []byte("password"),
		},
	}
)

func testHostPublicKey(t *testing.T) []byte {
	t.Helper()
	key, _, err := sftptesting.GenerateEd25519Key()
	require.NoError(t, err)
	return key.Marshal()
}

func genTestCR(t *testing.T, name string, num int32) *crdv1alpha1.PacketCapture {
	t.Helper()
	result := &crdv1alpha1.PacketCapture{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(fmt.Sprintf("uid-%s", name))},
		Spec: crdv1alpha1.PacketCaptureSpec{
			Source: crdv1alpha1.Source{
				Pod: &crdv1alpha1.PodReference{
					Namespace: pod1.Namespace,
					Name:      pod1.Name,
				},
			},
			Destination: crdv1alpha1.Destination{
				Pod: &crdv1alpha1.PodReference{
					Namespace: pod2.Namespace,
					Name:      pod2.Name,
				},
			},
			CaptureConfig: crdv1alpha1.CaptureConfig{
				FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
					Number: num,
				},
			},
			Packet: &crdv1alpha1.Packet{
				Protocol: &icmpProto,
			},
			FileServer: &crdv1alpha1.PacketCaptureFileServer{
				URL:           testFTPUrl,
				HostPublicKey: testHostPublicKey(t),
			},
			Timeout:      &testCaptureTimeout,
			CapturePoint: crdv1alpha1.CapturePointDestination,
		},
	}
	return result
}

type testUploader struct {
	url      string
	fileName string
	hostKey  ssh.PublicKey
}

func (uploader *testUploader) Upload(url string, fileName string, config *ssh.ClientConfig, outputFile io.Reader) error {
	if url != uploader.url {
		return fmt.Errorf("expected url: %s for uploader, got: %s", uploader.url, url)
	}
	if uploader.fileName != "" && fileName != uploader.fileName {
		return fmt.Errorf("expected filename: %s, got: %s ", uploader.fileName, fileName)
	}
	if uploader.hostKey != nil {
		if config.HostKeyAlgorithms != nil && !slices.Equal(config.HostKeyAlgorithms, []string{uploader.hostKey.Type()}) {
			return fmt.Errorf("unsupported host key algorithm")
		}
		if err := config.HostKeyCallback("", nil, uploader.hostKey); err != nil {
			return fmt.Errorf("invalid host key: %w", err)
		}
	}
	return nil
}

func craftTestPacket() gopacket.Packet {
	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{}
	rawBytes := []byte{10, 20, 30}
	gopacket.SerializeLayers(buffer, options,
		&layers.Ethernet{
			SrcMAC: net.HardwareAddr{0xFF, 0xAA, 0xFA, 0xAA, 0xFF, 0xAA},
			DstMAC: net.HardwareAddr{0xBD, 0xBD, 0xBD, 0xBD, 0xBD, 0xBD},
		},
		&layers.IPv4{
			SrcIP: net.IP{127, 0, 0, 1},
			DstIP: net.IP{8, 8, 8, 8},
		},
		&layers.TCP{
			SrcPort: layers.TCPPort(4321),
			DstPort: layers.TCPPort(80),
		},
		gopacket.Payload(rawBytes),
	)
	return gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.NoCopy)
}

type testCapture struct {
}

func (p *testCapture) Capture(ctx context.Context, device string, snapLen int, srcIP, dstIP net.IP, packet *crdv1alpha1.Packet, direction crdv1alpha1.CaptureDirection) (chan gopacket.Packet, error) {
	ch := make(chan gopacket.Packet, testCaptureNum)
	for i := 0; i < 15; i++ {
		ch <- craftTestPacket()
	}
	return ch, nil
}

// blockingCapture emulates the time taken by Capture to open the capture socket and install
// the BPF filter: Capture does not return until ready is closed. It then fails with err if
// err is not nil.
type blockingCapture struct {
	ready chan struct{}
	err   error
}

func (p *blockingCapture) Capture(ctx context.Context, device string, snapLen int, srcIP, dstIP net.IP, packet *crdv1alpha1.Packet, direction crdv1alpha1.CaptureDirection) (chan gopacket.Packet, error) {
	select {
	case <-p.ready:
		if p.err != nil {
			return nil, p.err
		}
		return make(chan gopacket.Packet), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type fakePacketCaptureController struct {
	*Controller
	kubeClient         kubernetes.Interface
	mockController     *gomock.Controller
	crdClient          *fakeversioned.Clientset
	crdInformerFactory crdinformers.SharedInformerFactory
	informerFactory    informers.SharedInformerFactory
}

func newFakePacketCaptureController(t *testing.T, runtimeObjects []runtime.Object, initObjects []runtime.Object) *fakePacketCaptureController {
	controller := gomock.NewController(t)
	objs := append(runtimeObjects, &pod1, &pod2, &pod3, &secret1)
	kubeClient := fake.NewSimpleClientset(objs...)
	crdClient := fakeversioned.NewSimpleClientset(initObjects...)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, 0)
	packetCaptureInformer := crdInformerFactory.Crd().V1alpha1().PacketCaptures()
	informerFactory := informers.NewSharedInformerFactory(kubeClient, 0)

	ifaceStore := interfacestore.NewInterfaceStore()
	addPodInterface(ifaceStore, pod1.Namespace, pod1.Name, []string{pod1IPv4, pod1IPv6}, pod1MAC.String(), int32(ofPortPod1))
	addPodInterface(ifaceStore, pod2.Namespace, pod2.Name, []string{pod2IPv4, pod2IPv6}, pod2MAC.String(), int32(ofPortPod2))

	// NewPacketCaptureController dont work on windows
	pcController, err := NewPacketCaptureController(kubeClient, crdClient, packetCaptureInformer, ifaceStore)
	if err != nil {
		pcController = &Controller{
			kubeClient:            kubeClient,
			crdClient:             crdClient,
			packetCaptureInformer: packetCaptureInformer,
			packetCaptureLister:   packetCaptureInformer.Lister(),
			packetCaptureSynced:   packetCaptureInformer.Informer().HasSynced,
			interfaceStore:        ifaceStore,
			captures:              make(map[string]*packetCaptureState),
		}
		packetCaptureInformer.Informer().AddEventHandlerWithResyncPeriod(cache.ResourceEventHandlerFuncs{
			AddFunc:    pcController.addPacketCapture,
			UpdateFunc: pcController.updatePacketCapture,
			DeleteFunc: pcController.deletePacketCapture,
		}, resyncPeriod)
	}

	pcController.sftpUploader = &testUploader{}
	pcController.captureInterface = &testCapture{}
	if pcController.queue != nil {
		// Stop the goroutines of the queue being replaced.
		pcController.queue.ShutDown()
	}
	pcController.queue = workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.NewTypedItemExponentialFailureRateLimiter[string](time.Millisecond*50, time.Millisecond*200),
		workqueue.TypedRateLimitingQueueConfig[string]{Name: "packetcapture"},
	)

	t.Setenv("POD_NAME", "antrea-agent")
	t.Setenv("POD_NAMESPACE", "kube-system")
	return &fakePacketCaptureController{
		Controller:         pcController,
		kubeClient:         kubeClient,
		mockController:     controller,
		crdClient:          crdClient,
		crdInformerFactory: crdInformerFactory,
		informerFactory:    informerFactory,
	}
}

func addPodInterface(ifaceStore interfacestore.InterfaceStore, podNamespace, podName string, podIPs []string, podMac string, ofPort int32) {
	containerName := k8s.NamespacedName(podNamespace, podName)
	var ifIPs []net.IP
	for _, ip := range podIPs {
		ifIPs = append(ifIPs, net.ParseIP(ip))
	}
	mac, _ := net.ParseMAC(podMac)
	ifaceStore.AddInterface(&interfacestore.InterfaceConfig{
		IPs:                      ifIPs,
		MAC:                      mac,
		InterfaceName:            util.GenerateContainerInterfaceName(podName, podNamespace, containerName),
		ContainerInterfaceConfig: &interfacestore.ContainerInterfaceConfig{PodName: podName, PodNamespace: podNamespace, ContainerID: containerName},
		OVSPortConfig:            &interfacestore.OVSPortConfig{OFPort: ofPort},
	})
}

func TestMultiplePacketCaptures(t *testing.T) {
	defaultFS = afero.NewMemMapFs()
	defer func() {
		defaultFS = afero.NewOsFs()
	}()
	nameFunc := func(id int) string {
		return fmt.Sprintf("pc-%d", id)
	}
	var objs []runtime.Object
	for i := 0; i < 20; i++ {
		objs = append(objs, genTestCR(t, nameFunc(i), testCaptureNum))
	}
	pcc := newFakePacketCaptureController(t, nil, objs)
	pcc.sftpUploader = &testUploader{url: testFTPUrl}
	stopCh := make(chan struct{})
	defer close(stopCh)
	pcc.crdInformerFactory.Start(stopCh)
	pcc.crdInformerFactory.WaitForCacheSync(stopCh)
	pcc.informerFactory.Start(stopCh)
	pcc.informerFactory.WaitForCacheSync(stopCh)
	go pcc.Run(stopCh)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		list, _ := pcc.crdClient.CrdV1alpha1().PacketCaptures().List(context.Background(), metav1.ListOptions{})
		for _, item := range list.Items {
			var startedStatus, completeStatus, uploadStatus metav1.ConditionStatus
			for _, cond := range item.Status.Conditions {
				if cond.Type == crdv1alpha1.PacketCaptureStarted {
					startedStatus = cond.Status
				}
				if cond.Type == crdv1alpha1.PacketCaptureComplete {
					completeStatus = cond.Status
				}
				if cond.Type == crdv1alpha1.PacketCaptureFileUploaded {
					uploadStatus = cond.Status
				}
			}
			assert.Equal(c, metav1.ConditionTrue, startedStatus)
			assert.Equal(c, metav1.ConditionTrue, completeStatus)
			assert.Equal(c, metav1.ConditionTrue, uploadStatus)
		}
		pcc.mutex.Lock()
		defer pcc.mutex.Unlock()
		assert.Equal(c, 0, pcc.numRunningCaptures)
		assert.Equal(c, 20, len(pcc.captures))
	}, 5*time.Second, 50*time.Millisecond)

	for i := 0; i < 20; i++ {
		err := pcc.crdClient.CrdV1alpha1().PacketCaptures().Delete(context.TODO(), nameFunc(i), metav1.DeleteOptions{})
		require.NoError(t, err)
	}
	assert.Eventually(t, func() bool {
		pcc.mutex.Lock()
		defer pcc.mutex.Unlock()
		return len(pcc.captures) == 0
	}, 2*time.Second, 20*time.Millisecond)

}

// newBlockingCaptureController returns a controller, with its informers started and its queue
// drained, which uses capture for the PacketCapture it returns. It must be called inside a
// synctest bubble.
func newBlockingCaptureController(t *testing.T, capture *blockingCapture) (*fakePacketCaptureController, *crdv1alpha1.PacketCapture) {
	pc := genTestCR(t, "pc-blocking", testCaptureNum)
	pcc := newFakePacketCaptureController(t, nil, []runtime.Object{pc})
	pcc.captureInterface = capture
	pcc.sftpUploader = &testUploader{url: testFTPUrl}
	stopCh := make(chan struct{})
	t.Cleanup(func() {
		// Stop the capture goroutine, the informers and the queue, so that all goroutines
		// in the bubble can exit.
		pcc.cleanupPacketCapture(pc.Name)
		close(stopCh)
		pcc.queue.ShutDown()
	})
	pcc.crdInformerFactory.Start(stopCh)
	pcc.crdInformerFactory.WaitForCacheSync(stopCh)
	synctest.Wait()
	// Drain the key added by the informer's ADD event.
	key, _ := pcc.queue.Get()
	pcc.queue.Done(key)
	return pcc, pc
}

// syncAndAssertStatus syncs the PacketCapture and checks the resulting status.
func syncAndAssertStatus(t *testing.T, pcc *fakePacketCaptureController, name string, expectedSyncErr string, expected crdv1alpha1.PacketCaptureStatus) {
	t.Helper()
	err := pcc.syncPacketCapture(name)
	if expectedSyncErr == "" {
		require.NoError(t, err)
	} else {
		require.ErrorContains(t, err, expectedSyncErr)
	}
	updatedPC, err := pcc.crdClient.CrdV1alpha1().PacketCaptures().Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.True(t, crdv1alpha1.PacketCaptureStatusEqual(expected, updatedPC.Status), "Expected: %+v\nGot: %+v", expected, updatedPC.Status)
}

// TestStartedAfterCaptureReady validates that the Started condition is only reported once
// Capture has returned, i.e., once packets can be captured.
func TestStartedAfterCaptureReady(t *testing.T) {
	defaultFS = afero.NewMemMapFs()
	defer func() {
		defaultFS = afero.NewOsFs()
	}()
	synctest.Test(t, func(t *testing.T) {
		capture := &blockingCapture{ready: make(chan struct{})}
		pcc, pc := newBlockingCaptureController(t, capture)

		// The capture cannot start while the maximum number of captures are running.
		func() {
			pcc.mutex.Lock()
			defer pcc.mutex.Unlock()
			pcc.numRunningCaptures = maxConcurrentCaptures
		}()
		syncAndAssertStatus(t, pcc, pc.Name, "running count reach limit", crdv1alpha1.PacketCaptureStatus{
			Conditions: []crdv1alpha1.PacketCaptureCondition{
				{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionFalse, Reason: "NotStarted", Message: "PacketCapture running count reach limit"},
			},
		})
		func() {
			pcc.mutex.Lock()
			defer pcc.mutex.Unlock()
			pcc.numRunningCaptures = 0
		}()

		// The capture goroutine is started, but Capture has not returned yet. The error
		// from the previous attempt is no longer reported.
		syncAndAssertStatus(t, pcc, pc.Name, "", crdv1alpha1.PacketCaptureStatus{
			Conditions: []crdv1alpha1.PacketCaptureCondition{
				{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionFalse, Reason: "Pending"},
			},
		})
		synctest.Wait()
		assert.Equal(t, 0, pcc.queue.Len())

		close(capture.ready)
		synctest.Wait()
		// The capture goroutine requeues the PacketCapture once Capture has returned.
		assert.Equal(t, 1, pcc.queue.Len())
		syncAndAssertStatus(t, pcc, pc.Name, "", crdv1alpha1.PacketCaptureStatus{
			Conditions: []crdv1alpha1.PacketCaptureCondition{
				{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionTrue, Reason: "Started"},
				{Type: crdv1alpha1.PacketCaptureComplete, Status: metav1.ConditionFalse, Reason: "Progressing"},
			},
		})
	})
}

// TestNotStartedWhenCaptureFails validates that the Started condition is False when Capture
// fails, as no packet can be captured.
func TestNotStartedWhenCaptureFails(t *testing.T) {
	defaultFS = afero.NewMemMapFs()
	defer func() {
		defaultFS = afero.NewOsFs()
	}()
	synctest.Test(t, func(t *testing.T) {
		capture := &blockingCapture{ready: make(chan struct{}), err: fmt.Errorf("failed to open capture socket")}
		pcc, pc := newBlockingCaptureController(t, capture)

		syncAndAssertStatus(t, pcc, pc.Name, "", crdv1alpha1.PacketCaptureStatus{
			Conditions: []crdv1alpha1.PacketCaptureCondition{
				{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionFalse, Reason: "Pending"},
			},
		})

		close(capture.ready)
		synctest.Wait()
		// The capture goroutine requeues the PacketCapture when it exits.
		assert.Equal(t, 1, pcc.queue.Len())
		syncAndAssertStatus(t, pcc, pc.Name, "", crdv1alpha1.PacketCaptureStatus{
			Conditions: []crdv1alpha1.PacketCaptureCondition{
				{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionFalse, Reason: "NotStarted", Message: "failed to open capture socket"},
				{Type: crdv1alpha1.PacketCaptureComplete, Status: metav1.ConditionTrue, Reason: "Failed", Message: "failed to open capture socket"},
			},
		})
	})
}

// TestPacketCaptureControllerRun was used to validate the whole run process is working.
// channelCapture returns the provided channel, and records the context passed to Capture.
type channelCapture struct {
	packets chan gopacket.Packet
	ctx     context.Context
}

func (p *channelCapture) Capture(ctx context.Context, device string, snapLen int, srcIP, dstIP net.IP, packet *crdv1alpha1.Packet, direction crdv1alpha1.CaptureDirection) (chan gopacket.Packet, error) {
	p.ctx = ctx
	return p.packets, nil
}

func TestPerformCapture(t *testing.T) {
	tests := []struct {
		name string
		// numPackets is the number of packets sent before the channel is closed.
		numPackets          int32
		expectedCapturedAny bool
		expectedErr         string
	}{
		{
			name:                "target number reached",
			numPackets:          testCaptureNum,
			expectedCapturedAny: true,
		},
		{
			name:                "channel closed after some packets",
			numPackets:          1,
			expectedCapturedAny: true,
			expectedErr:         "packet channel was closed",
		},
		{
			name:        "channel closed without packets",
			expectedErr: "packet channel was closed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture := &channelCapture{packets: make(chan gopacket.Packet, testCaptureNum)}
			for range tt.numPackets {
				capture.packets <- craftTestPacket()
			}
			close(capture.packets)
			pc := genTestCR(t, "pc", testCaptureNum)
			pcc := newFakePacketCaptureController(t, nil, []runtime.Object{pc})
			defer pcc.queue.ShutDown()
			pcc.captureInterface = capture
			file, err := afero.NewMemMapFs().Create("pc.pcapng")
			require.NoError(t, err)

			state := &packetCaptureState{targetCapturedPacketsNum: testCaptureNum}
			capturedAny, err := pcc.performCapture(t.Context(), pc, state, file, "eth0")
			assert.Equal(t, tt.expectedCapturedAny, capturedAny)
			if tt.expectedErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.expectedErr)
			}
			// The context must be canceled, as this is what stops the capture.
			assert.ErrorIs(t, capture.ctx.Err(), context.Canceled)
		})
	}
}

func TestPacketCaptureControllerRun(t *testing.T) {
	pcs := []struct {
		name                 string
		pc                   *crdv1alpha1.PacketCapture
		expectStartedStatus  metav1.ConditionStatus
		expectCompleteStatus metav1.ConditionStatus
		expectUploadStatus   metav1.ConditionStatus
		expectUploadError    string
	}{
		{
			name:                 "pod-to-pod with file server",
			expectStartedStatus:  metav1.ConditionTrue,
			expectCompleteStatus: metav1.ConditionTrue,
			expectUploadStatus:   metav1.ConditionTrue,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc1", UID: "uid1"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod2.Namespace,
							Name:      pod2.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						Protocol: &icmpProto,
					},
					FileServer: &crdv1alpha1.PacketCaptureFileServer{
						URL:           "sftp://127.0.0.1:22/aaa",
						HostPublicKey: testHostPublicKey(t),
					},
					Timeout:      &testCaptureTimeout,
					CapturePoint: crdv1alpha1.CapturePointDestination,
				},
			},
		},
		{
			name:                 "pod-to-pod without file server",
			expectStartedStatus:  metav1.ConditionTrue,
			expectCompleteStatus: metav1.ConditionTrue,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc2", UID: "uid2"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod3.Namespace,
							Name:      pod3.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						Protocol: &icmpProto,
					},
					Timeout:      &testCaptureTimeout,
					CapturePoint: crdv1alpha1.CapturePointSource,
				},
			},
		},
		{
			name:                "invalid proto",
			expectStartedStatus: metav1.ConditionFalse,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc4", UID: "uid4"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod2.Namespace,
							Name:      pod2.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						Protocol: &invalidProto,
					},
					FileServer: &crdv1alpha1.PacketCaptureFileServer{
						URL:           "sftp://127.0.0.1:22/aaa",
						HostPublicKey: testHostPublicKey(t),
					},
					Timeout: &testCaptureTimeout,
				},
			},
		},
		{
			name:                 "pod-to-pod-ipv6-tcp",
			expectStartedStatus:  metav1.ConditionTrue,
			expectCompleteStatus: metav1.ConditionTrue,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-ipv6-tcp", UID: "uid-ipv6-tcp"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod2.Namespace,
							Name:      pod2.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						IPFamily: v1.IPv6Protocol,
						Protocol: &tcpProto,
						TransportHeader: crdv1alpha1.TransportHeader{
							TCP: &crdv1alpha1.TCPHeader{
								DstPort: &[]int32{80}[0],
							},
						},
					},
					Timeout:      &testCaptureTimeout,
					CapturePoint: crdv1alpha1.CapturePointDestination,
				},
			},
		},
		{
			name:                 "ipv6-icmpv6-str",
			expectStartedStatus:  metav1.ConditionTrue,
			expectCompleteStatus: metav1.ConditionTrue,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-icmpv6-string", UID: "uid-icmpv6-string"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod2.Namespace,
							Name:      pod2.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						IPFamily: v1.IPv6Protocol,
						Protocol: &icmpv6Proto,
						TransportHeader: crdv1alpha1.TransportHeader{
							ICMPv6: &crdv1alpha1.ICMPv6Header{
								Messages: []crdv1alpha1.ICMPv6MsgMatcher{
									{Type: intstr.FromString("icmpv6-echo")},
								}}},
					},
					Timeout: &testCaptureTimeout,
				},
			},
		},
		{
			name:                 "ipv6-icmpv6-int",
			expectStartedStatus:  metav1.ConditionTrue,
			expectCompleteStatus: metav1.ConditionTrue,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-icmpv6-int", UID: "uid-icmpv6-int"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod2.Namespace,
							Name:      pod2.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						IPFamily: v1.IPv6Protocol,
						Protocol: &icmpv6Proto,
						TransportHeader: crdv1alpha1.TransportHeader{
							ICMPv6: &crdv1alpha1.ICMPv6Header{
								Messages: []crdv1alpha1.ICMPv6MsgMatcher{
									{Type: intstr.FromInt(129)}, // Echo Reply
								}}},
					},
					Timeout:      &testCaptureTimeout,
					CapturePoint: crdv1alpha1.CapturePointDestination,
				},
			},
		},
		{
			name:                "invalid-icmpv6-str",
			expectStartedStatus: metav1.ConditionFalse,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-invalid-icmpv6-str", UID: "uid-invalid-icmpv6-str"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod2.Namespace,
							Name:      pod2.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						IPFamily: v1.IPv6Protocol,
						Protocol: &icmpv6Proto,
						TransportHeader: crdv1alpha1.TransportHeader{
							ICMPv6: &crdv1alpha1.ICMPv6Header{
								Messages: []crdv1alpha1.ICMPv6MsgMatcher{
									{Type: intstr.FromString("invalid-type")},
								}}},
					},
					Timeout: &testCaptureTimeout,
				},
			},
		},
		{
			name:                 "upload failed",
			expectUploadError:    "expected url: sftp://127.0.0.1:22/aaa for uploader, got: sftp://127.0.0.1:22/aaa-invalid",
			expectStartedStatus:  metav1.ConditionTrue,
			expectCompleteStatus: metav1.ConditionTrue,
			expectUploadStatus:   metav1.ConditionFalse,
			pc: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc5", UID: "uid5"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source: crdv1alpha1.Source{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod1.Namespace,
							Name:      pod1.Name,
						},
					},
					Destination: crdv1alpha1.Destination{
						Pod: &crdv1alpha1.PodReference{
							Namespace: pod2.Namespace,
							Name:      pod2.Name,
						},
					},
					CaptureConfig: crdv1alpha1.CaptureConfig{
						FirstN: &crdv1alpha1.PacketCaptureFirstNConfig{
							Number: 15,
						},
					},
					Packet: &crdv1alpha1.Packet{
						Protocol: &icmpProto,
					},
					FileServer: &crdv1alpha1.PacketCaptureFileServer{
						URL:           "sftp://127.0.0.1:22/aaa-invalid",
						HostPublicKey: testHostPublicKey(t),
					},
					Timeout: &testCaptureTimeout,
				},
			},
		},
	}

	objs := []runtime.Object{}
	for _, pc := range pcs {
		objs = append(objs, pc.pc)
	}
	pcc := newFakePacketCaptureController(t, nil, objs)
	pcc.sftpUploader = &testUploader{url: "sftp://127.0.0.1:22/aaa"}
	stopCh := make(chan struct{})
	defer close(stopCh)
	defer defaultFS.Remove(packetDirectory)
	pcc.crdInformerFactory.Start(stopCh)
	pcc.crdInformerFactory.WaitForCacheSync(stopCh)
	pcc.informerFactory.Start(stopCh)
	pcc.informerFactory.WaitForCacheSync(stopCh)
	go pcc.Run(stopCh)
	for _, item := range pcs {
		t.Run(item.name, func(t *testing.T) {
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				result, err := pcc.crdClient.CrdV1alpha1().PacketCaptures().Get(context.Background(), item.pc.Name, metav1.GetOptions{})
				require.NoError(c, err)
				var startedStatus, completeStatus, uploadStatus metav1.ConditionStatus
				for _, cond := range result.Status.Conditions {
					if cond.Type == crdv1alpha1.PacketCaptureStarted {
						startedStatus = cond.Status
					}
					if cond.Type == crdv1alpha1.PacketCaptureComplete {
						completeStatus = cond.Status
					}
					if cond.Type == crdv1alpha1.PacketCaptureFileUploaded {
						uploadStatus = cond.Status
						if item.expectUploadError != "" {
							assert.Contains(c, cond.Message, item.expectUploadError)
						}
					}
				}
				assert.Equal(c, item.expectStartedStatus, startedStatus)
				assert.Equal(c, item.expectUploadStatus, uploadStatus)
				assert.Equal(c, item.expectCompleteStatus, completeStatus)
				assert.Equal(c, item.expectUploadStatus, uploadStatus)
				if item.expectCompleteStatus == metav1.ConditionTrue {
					assert.Equal(c, testCaptureNum, result.Status.NumberCaptured)
				}
			}, 2*time.Second, 20*time.Millisecond)
		})
	}
}

func TestGetTargetCaptureDevice(t *testing.T) {
	pod1Ref := &crdv1alpha1.PodReference{Namespace: pod1.Namespace, Name: pod1.Name}
	pod2Ref := &crdv1alpha1.PodReference{Namespace: pod2.Namespace, Name: pod2.Name}

	pcc := newFakePacketCaptureController(t, nil, nil)
	pod1Device := pcc.interfaceStore.GetContainerInterfacesByPod(pod1Ref.Name, pod1Ref.Namespace)[0].InterfaceName
	pod2Device := pcc.interfaceStore.GetContainerInterfacesByPod(pod2Ref.Name, pod2Ref.Namespace)[0].InterfaceName
	require.NotEmpty(t, pod1Device)
	require.NotEmpty(t, pod2Device)

	pccPod1Only := newFakePacketCaptureController(t, nil, nil)
	pccPod1Only.interfaceStore = interfacestore.NewInterfaceStore()
	addPodInterface(pccPod1Only.interfaceStore, pod1.Namespace, pod1.Name, []string{pod1IPv4}, pod1MAC.String(), int32(ofPortPod1))

	testCases := []struct {
		name           string
		controller     *Controller
		pcSpec         crdv1alpha1.PacketCaptureSpec
		expectedDevice string
	}{
		{
			name:       "Source capture, source Pod is local",
			controller: pcc.Controller,
			pcSpec: crdv1alpha1.PacketCaptureSpec{
				Source:       crdv1alpha1.Source{Pod: pod1Ref},
				CapturePoint: crdv1alpha1.CapturePointSource,
			},
			expectedDevice: pod1Device,
		},
		{
			name:       "Source capture, source Pod is remote",
			controller: pccPod1Only.Controller,
			pcSpec: crdv1alpha1.PacketCaptureSpec{
				Source:       crdv1alpha1.Source{Pod: pod2Ref},
				CapturePoint: crdv1alpha1.CapturePointSource,
			},
			expectedDevice: "",
		},
		{
			name:       "Destination capture, destination Pod is local",
			controller: pcc.Controller,
			pcSpec: crdv1alpha1.PacketCaptureSpec{
				Destination:  crdv1alpha1.Destination{Pod: pod2Ref},
				CapturePoint: crdv1alpha1.CapturePointDestination,
			},
			expectedDevice: pod2Device,
		},
		{
			name:       "Default point (source only)",
			controller: pcc.Controller,
			pcSpec: crdv1alpha1.PacketCaptureSpec{
				Source: crdv1alpha1.Source{Pod: pod1Ref},
			},
			expectedDevice: pod1Device,
		},
		{
			name:       "Default point (destination only)",
			controller: pcc.Controller,
			pcSpec: crdv1alpha1.PacketCaptureSpec{
				Destination: crdv1alpha1.Destination{Pod: pod1Ref},
			},
			expectedDevice: pod1Device,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pc := &crdv1alpha1.PacketCapture{Spec: tc.pcSpec}
			device := tc.controller.getTargetCaptureDevice(pc)
			assert.Equal(t, tc.expectedDevice, device)
		})
	}
}

func TestUpdateStatus(t *testing.T) {
	pod1Ref := &crdv1alpha1.PodReference{Namespace: pod1.Namespace, Name: pod1.Name}
	pod2Ref := &crdv1alpha1.PodReference{Namespace: pod2.Namespace, Name: pod2.Name}

	testCases := []struct {
		name           string
		initialPC      *crdv1alpha1.PacketCapture
		state          packetCaptureState
		expectedStatus crdv1alpha1.PacketCaptureStatus
	}{
		{
			name: "Pending with init error",
			initialPC: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-pending-err"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source:      crdv1alpha1.Source{Pod: pod1Ref},
					Destination: crdv1alpha1.Destination{Pod: pod2Ref},
					FileServer:  &crdv1alpha1.PacketCaptureFileServer{URL: testFTPUrl},
				},
			},
			state: packetCaptureState{
				phase:      packetCapturePhasePending,
				captureErr: fmt.Errorf("PacketCapture running count reach limit"),
			},
			expectedStatus: crdv1alpha1.PacketCaptureStatus{
				Conditions: []crdv1alpha1.PacketCaptureCondition{
					{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionFalse, Reason: "NotStarted", Message: "PacketCapture running count reach limit"},
				},
			},
		},
		{
			name: "Starting",
			initialPC: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-starting"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source:      crdv1alpha1.Source{Pod: pod1Ref},
					Destination: crdv1alpha1.Destination{Pod: pod2Ref},
					FileServer:  &crdv1alpha1.PacketCaptureFileServer{URL: testFTPUrl},
				},
			},
			state: packetCaptureState{
				phase: packetCapturePhaseStarting,
			},
			expectedStatus: crdv1alpha1.PacketCaptureStatus{
				Conditions: []crdv1alpha1.PacketCaptureCondition{
					{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionFalse, Reason: "Pending"},
				},
			},
		},
		{
			name: "Started and progressing",
			initialPC: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-started"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source:       crdv1alpha1.Source{Pod: pod1Ref},
					Destination:  crdv1alpha1.Destination{Pod: pod2Ref},
					CapturePoint: crdv1alpha1.CapturePointSource,
					FileServer:   &crdv1alpha1.PacketCaptureFileServer{URL: testFTPUrl},
				},
			},
			state: packetCaptureState{
				phase:              packetCapturePhaseStarted,
				capturedPacketsNum: 5,
			},
			expectedStatus: crdv1alpha1.PacketCaptureStatus{
				NumberCaptured: 5,
				Conditions: []crdv1alpha1.PacketCaptureCondition{
					{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionTrue, Reason: "Started"},
					{Type: crdv1alpha1.PacketCaptureComplete, Status: metav1.ConditionFalse, Reason: "Progressing"},
				},
			},
		},
		{
			name: "Destination point success",
			initialPC: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-dst-success"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Destination:  crdv1alpha1.Destination{Pod: pod2Ref},
					CapturePoint: crdv1alpha1.CapturePointDestination,
					FileServer:   &crdv1alpha1.PacketCaptureFileServer{URL: testFTPUrl},
				},
			},
			state: packetCaptureState{
				phase:              packetCapturePhaseComplete,
				captureStarted:     true,
				captureErr:         nil,
				capturedPacketsNum: 10,
				filePath:           "path/to/pc-dst-success.pcapng",
			},
			expectedStatus: crdv1alpha1.PacketCaptureStatus{
				NumberCaptured: 10,
				FilePath:       "path/to/pc-dst-success.pcapng",
				Conditions: []crdv1alpha1.PacketCaptureCondition{
					{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionTrue, Reason: "Started"},
					{Type: crdv1alpha1.PacketCaptureComplete, Status: metav1.ConditionTrue, Reason: "Succeed"},
					{Type: crdv1alpha1.PacketCaptureFileUploaded, Status: metav1.ConditionTrue, Reason: "Succeed"},
				},
			},
		},
		{
			name: "Complete without starting",
			initialPC: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-not-started"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source:      crdv1alpha1.Source{Pod: pod1Ref},
					Destination: crdv1alpha1.Destination{Pod: pod2Ref},
					FileServer:  &crdv1alpha1.PacketCaptureFileServer{URL: testFTPUrl},
				},
			},
			state: packetCaptureState{
				phase:      packetCapturePhaseComplete,
				captureErr: fmt.Errorf("failed to get Pod default/pod-2: not found"),
			},
			expectedStatus: crdv1alpha1.PacketCaptureStatus{
				Conditions: []crdv1alpha1.PacketCaptureCondition{
					{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionFalse, Reason: "NotStarted", Message: "failed to get Pod default/pod-2: not found"},
					{Type: crdv1alpha1.PacketCaptureComplete, Status: metav1.ConditionTrue, Reason: "Failed", Message: "failed to get Pod default/pod-2: not found"},
				},
			},
		},
		{
			name: "No status change",
			initialPC: &crdv1alpha1.PacketCapture{
				ObjectMeta: metav1.ObjectMeta{Name: "pc-no-change"},
				Spec: crdv1alpha1.PacketCaptureSpec{
					Source:       crdv1alpha1.Source{Pod: pod1Ref},
					Destination:  crdv1alpha1.Destination{Pod: pod2Ref},
					CapturePoint: crdv1alpha1.CapturePointSource,
					FileServer:   &crdv1alpha1.PacketCaptureFileServer{URL: testFTPUrl},
				},
				Status: crdv1alpha1.PacketCaptureStatus{
					NumberCaptured: 5,
					Conditions: []crdv1alpha1.PacketCaptureCondition{
						{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionTrue, Reason: "Started"},
						{Type: crdv1alpha1.PacketCaptureComplete, Status: metav1.ConditionFalse, Reason: "Progressing"},
					},
				},
			},
			state: packetCaptureState{
				phase:              packetCapturePhaseStarted,
				capturedPacketsNum: 5,
			},
			expectedStatus: crdv1alpha1.PacketCaptureStatus{
				NumberCaptured: 5,
				Conditions: []crdv1alpha1.PacketCaptureCondition{
					{Type: crdv1alpha1.PacketCaptureStarted, Status: metav1.ConditionTrue, Reason: "Started"},
					{Type: crdv1alpha1.PacketCaptureComplete, Status: metav1.ConditionFalse, Reason: "Progressing"},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pcc := newFakePacketCaptureController(t, nil, []runtime.Object{tc.initialPC})
			err := pcc.updateStatus(context.Background(), tc.initialPC, tc.state)
			require.NoError(t, err)

			updatedPC, err := pcc.crdClient.CrdV1alpha1().PacketCaptures().Get(context.Background(), tc.initialPC.Name, metav1.GetOptions{})
			require.NoError(t, err)

			assert.True(t, crdv1alpha1.PacketCaptureStatusEqual(tc.expectedStatus, updatedPC.Status), "Expected: %+v\nGot: %+v", tc.expectedStatus, updatedPC.Status)
		})
	}
}

func TestMergeConditions(t *testing.T) {
	tt := []struct {
		name     string
		new      []crdv1alpha1.PacketCaptureCondition
		old      []crdv1alpha1.PacketCaptureCondition
		expected []crdv1alpha1.PacketCaptureCondition
	}{

		{
			name: "use-old",
			new: []crdv1alpha1.PacketCaptureCondition{
				{
					Type:               crdv1alpha1.PacketCaptureComplete,
					LastTransitionTime: metav1.Now(),
				},
				{
					Type:               crdv1alpha1.PacketCaptureFileUploaded,
					LastTransitionTime: metav1.Now(),
				},
			},
			old: []crdv1alpha1.PacketCaptureCondition{
				{
					Type:               crdv1alpha1.PacketCaptureComplete,
					LastTransitionTime: metav1.Now(),
				},
			},
			expected: []crdv1alpha1.PacketCaptureCondition{
				{
					Type:               crdv1alpha1.PacketCaptureComplete,
					LastTransitionTime: metav1.Now(),
				},
				{
					Type:               crdv1alpha1.PacketCaptureFileUploaded,
					LastTransitionTime: metav1.Now(),
				},
			},
		},
		{
			name: "use-new",
			new: []crdv1alpha1.PacketCaptureCondition{
				{
					Type:               crdv1alpha1.PacketCaptureComplete,
					LastTransitionTime: metav1.Now(),
					Status:             metav1.ConditionTrue,
				},
				{
					Type:               crdv1alpha1.PacketCaptureFileUploaded,
					LastTransitionTime: metav1.Now(),
				},
			},
			old: []crdv1alpha1.PacketCaptureCondition{
				{
					Type:               crdv1alpha1.PacketCaptureComplete,
					LastTransitionTime: metav1.Now(),
					Status:             metav1.ConditionFalse,
				},
			},
			expected: []crdv1alpha1.PacketCaptureCondition{
				{
					Type:               crdv1alpha1.PacketCaptureComplete,
					LastTransitionTime: metav1.Now(),
					Status:             metav1.ConditionTrue,
				},
				{
					Type:               crdv1alpha1.PacketCaptureFileUploaded,
					LastTransitionTime: metav1.Now(),
				},
			},
		},
	}

	for _, item := range tt {
		t.Run(item.name, func(t *testing.T) {
			result := mergeConditions(item.old, item.new)
			assert.True(t, crdv1alpha1.ConditionSliceEqualsIgnoreLastTransitionTime(item.expected, result))
		})
	}
}

func TestUploadPackets(t *testing.T) {
	ctx := context.Background()

	generateHostKey := func(t *testing.T) ssh.PublicKey {
		publicKey, _, err := sftptesting.GenerateEd25519Key()
		require.NoError(t, err)
		return publicKey
	}
	hostKey1 := generateHostKey(t)
	hostKey2 := generateHostKey(t)

	fs := afero.NewMemMapFs()

	testCases := []struct {
		name                    string
		serverHostKey           ssh.PublicKey
		expectedHostKey         []byte
		skipHostKeyVerification bool
		expectedErr             string
	}{
		{
			name:            "matching key",
			serverHostKey:   hostKey1,
			expectedHostKey: hostKey1.Marshal(),
		},
		{
			name:            "non matching key",
			serverHostKey:   hostKey2,
			expectedHostKey: hostKey1.Marshal(),
			expectedErr:     "host key mismatch",
		},
		{
			name:                    "explicit opt-out",
			serverHostKey:           hostKey2,
			skipHostKeyVerification: true,
		},
		{
			name:            "missing host key",
			serverHostKey:   hostKey1,
			expectedHostKey: nil,
			expectedErr:     "specify hostPublicKey or set insecureSkipHostKeyVerification to true",
		},
		{
			name:            "invalid key format",
			serverHostKey:   hostKey1,
			expectedHostKey: []byte("abc"),
			expectedErr:     "invalid host public key",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pc := genTestCR(t, "foo", testCaptureNum)
			pcc := newFakePacketCaptureController(t, nil, nil)
			pcc.sftpUploader = &testUploader{
				url:      testFTPUrl,
				fileName: pcc.generatePacketsPathForServer(pc.Name),
				hostKey:  tc.serverHostKey,
			}
			pc.Spec.FileServer.HostPublicKey = tc.expectedHostKey
			pc.Spec.FileServer.InsecureSkipHostKeyVerification = tc.skipHostKeyVerification
			f, err := afero.TempFile(fs, "", "upload-test")
			require.NoError(t, err)
			defer f.Close()
			err = pcc.uploadPackets(ctx, pc, f)
			if tc.expectedErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.expectedErr)
			}
		})
	}
}
