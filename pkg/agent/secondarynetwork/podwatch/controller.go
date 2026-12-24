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

package podwatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	current "github.com/containernetworking/cni/pkg/types/100"
	netdefv1 "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/apis/k8s.cni.cncf.io/v1"
	netdefclient "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/client/clientset/versioned/typed/k8s.cni.cncf.io/v1"
	netdefutils "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/utils"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	clientset "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/cniserver"
	"antrea.io/antrea/v2/pkg/agent/cniserver/ipam"
	cnitypes "antrea.io/antrea/v2/pkg/agent/cniserver/types"
	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/types"
	agentutil "antrea.io/antrea/v2/pkg/agent/util"
	crdv1b1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions/crd/v1beta1"
	crdlisters "antrea.io/antrea/v2/pkg/client/listers/crd/v1beta1"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	"antrea.io/antrea/v2/pkg/util/channel"
)

const (
	controllerName = "SecondaryNetworkController"
	minRetryDelay  = 2 * time.Second
	maxRetryDelay  = 120 * time.Second
	numWorkers     = 4
	// Set resyncPeriod to 0 to disable resyncing.
	resyncPeriod = 0 * time.Minute
	// cleanupInterval is the period between two stale IPAM allocation cleanup
	// passes.
	cleanupInterval = 5 * time.Minute
)

const (
	resourceNameAnnotationKey = "k8s.v1.cni.cncf.io/resourceName"
	startIfaceIndex           = 1
	endIfaceIndex             = 101

	interfaceDefaultMTU = 1500
	vlanIDMax           = 4094
)

type InterfaceConfigurator interface {
	ConfigureSriovSecondaryInterface(podName, podNamespace, containerID, containerNetNS, containerInterfaceName string, mtu int, podSriovVFDeviceID string, result *current.Result) error
	DeleteSriovSecondaryInterface(interfaceConfig *interfacestore.InterfaceConfig) error
	ConfigureVLANSecondaryInterface(podName, podNamespace, containerID, containerNetNS, containerInterfaceName string, mtu int, ipamResult *ipam.IPAMResult, mac net.HardwareAddr) error
	DeleteVLANSecondaryInterface(interfaceConfig *interfacestore.InterfaceConfig) error
	SetOVSBridgeClient(ovsBridgeClient ovsconfig.OVSBridgeClient)
}

type IPAMAllocator interface {
	SecondaryNetworkAllocate(podOwner *crdv1b1.PodOwner, networkConfig *cnitypes.NetworkConfig) (*ipam.IPAMResult, error)
	SecondaryNetworkRelease(podOwner *crdv1b1.PodOwner) error
}

type podCNIInfo struct {
	containerID string
	netNS       string
}

type secondaryNetworkRollbackState struct {
	podUID      k8stypes.UID
	containerID string
}

// staleAllocationKey identifies an IPPool address entry that was found stale in
// a cleanup pass.
type staleAllocationKey struct {
	poolName    string
	ip          string
	containerID string
	ifName      string
}

type PodController struct {
	kubeClient          clientset.Interface
	netAttachDefClient  netdefclient.K8sCniCncfIoV1Interface
	queue               workqueue.TypedRateLimitingInterface[string]
	podInformer         cache.SharedIndexInformer
	podLister           corelisters.PodLister
	ipPoolInformer      crdinformers.IPPoolInformer
	ipPoolLister        crdlisters.IPPoolLister
	podUpdateSubscriber channel.Subscriber
	// bridgeMutex protects the OVS bridge lifecycle state, ovsBridgeClient, and
	// interfaceConfigurator. VLAN interface configuration and interface deletion
	// hold a read lock while accessing bridge state. SR-IOV interface configuration
	// does not hold the lock as it does not access the OVS bridge client.
	bridgeMutex           sync.RWMutex
	ovsBridgeClient       ovsconfig.OVSBridgeClient
	ovsBridgeDraining     bool
	interfaceStore        interfacestore.InterfaceStore
	primaryInterfaceStore interfacestore.InterfaceStore
	interfaceConfigurator InterfaceConfigurator
	ipamAllocator         IPAMAllocator
	// Map from "namespace/pod" to podCNIInfo.
	cniCache           sync.Map
	vfDeviceIDUsageMap sync.Map
	// Map from "namespace/pod" to secondaryNetworkRollbackState. Only failed
	// rollbacks are retained; status annotations are not configuration state.
	// Known limitation: this state is in-memory only. If the agent restarts
	// while a Pod is partially configured (e.g. a crash between two interfaces,
	// or after a failed rollback), the restored interfaces make the Pod look
	// configured and the missing networks are never retried until the Pod is
	// recreated.
	pendingRollbacks sync.Map
	// staleIPAllocations records the IPPool allocations that looked stale in the
	// previous cleanup pass. Only written and read by the cleanup goroutine.
	staleIPAllocations map[staleAllocationKey]struct{}
	// secondaryNetworkMutex coordinates stale IP cleanup with interface configuration.
	// Configurations hold a read lock so that different Pods can proceed concurrently.
	secondaryNetworkMutex sync.RWMutex
	// cleanupInitialDelay delays the first cleanup pass so that all agents do
	// not hit the API server at the same time after a rollout.
	cleanupInitialDelay time.Duration
	eventBroadcaster    events.EventBroadcaster
	recorder            events.EventRecorder
	nodeConfig          *config.NodeConfig
}

func NewPodController(
	kubeClient clientset.Interface,
	netAttachDefClient netdefclient.K8sCniCncfIoV1Interface,
	podInformer cache.SharedIndexInformer,
	podUpdateSubscriber channel.Subscriber,
	primaryInterfaceStore interfacestore.InterfaceStore,
	nodeConfig *config.NodeConfig,
	ipPoolInformer crdinformers.IPPoolInformer,
) (*PodController, error) {
	ifaceStore := interfacestore.NewInterfaceStore()
	interfaceConfigurator, err := cniserver.NewSecondaryInterfaceConfigurator(ifaceStore)
	if err != nil {
		return nil, fmt.Errorf("failed to create SecondaryInterfaceConfigurator: %v", err)
	}
	podLister := corelisters.NewPodLister(podInformer.GetIndexer())
	eventBroadcaster := events.NewBroadcaster(&events.EventSinkImpl{Interface: kubeClient.EventsV1()})
	pc := PodController{
		kubeClient:         kubeClient,
		netAttachDefClient: netAttachDefClient,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](minRetryDelay, maxRetryDelay),
			workqueue.TypedRateLimitingQueueConfig[string]{
				Name: "podcontroller",
			},
		),
		podInformer:           podInformer,
		podLister:             podLister,
		ipPoolInformer:        ipPoolInformer,
		ipPoolLister:          ipPoolInformer.Lister(),
		podUpdateSubscriber:   podUpdateSubscriber,
		interfaceStore:        ifaceStore,
		primaryInterfaceStore: primaryInterfaceStore,
		interfaceConfigurator: interfaceConfigurator,
		ipamAllocator:         ipam.GetSecondaryNetworkAllocator(),
		// #nosec G404: randomness only staggers cleanup requests to the API server; it is not used for security.
		cleanupInitialDelay: time.Duration(rand.Float64() * float64(cleanupInterval)),
		eventBroadcaster:    eventBroadcaster,
		recorder:            eventBroadcaster.NewRecorder(scheme.Scheme, controllerName),
		nodeConfig:          nodeConfig,
	}
	podInformer.AddEventHandlerWithResyncPeriod(
		cache.ResourceEventHandlerFuncs{
			AddFunc:    pc.enqueuePod,
			DeleteFunc: pc.enqueuePod,
			UpdateFunc: func(old, cur interface{}) { pc.enqueuePod(cur) },
		},
		resyncPeriod,
	)

	pc.initializeCNICache()

	// podUpdateSubscriber can be nil with test code.
	if podUpdateSubscriber != nil {
		// Subscribe Pod CNI add/del events.
		podUpdateSubscriber.Subscribe(pc.processCNIUpdate)
	}
	return &pc, nil
}

func podKeyGet(podName, podNamespace string) string {
	return podNamespace + "/" + podName
}

func allocatePodSecondaryIfaceName(usedIFNames sets.Set[string]) (string, error) {
	// Generate new interface name (eth1,eth2..eth100) and return to caller.
	for ifaceIndex := startIfaceIndex; ifaceIndex < endIfaceIndex; ifaceIndex++ {
		ifName := fmt.Sprintf("%s%d", "eth", ifaceIndex)
		if !usedIFNames.Has(ifName) {
			usedIFNames.Insert(ifName)
			return ifName, nil
		}
	}
	return "", fmt.Errorf("no more interface names")
}

func (pc *PodController) enqueuePod(obj interface{}) {
	pod, isPod := obj.(*corev1.Pod)
	if !isPod {
		podDeletedState, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			klog.ErrorS(nil, "Received unexpected object", "obj", obj)
			return
		}
		pod, ok = podDeletedState.Obj.(*corev1.Pod)
		if !ok {
			klog.ErrorS(nil, "DeletedFinalStateUnknown object is not of type Pod", "obj", podDeletedState.Obj)
			return
		}
	}
	podKey := podKeyGet(pod.Name, pod.Namespace)
	pc.queue.Add(podKey)
}

// processCNIUpdate will be called when CNIServer publishes a Pod update event.
func (pc *PodController) processCNIUpdate(e interface{}) {
	event := e.(types.PodUpdate)
	podKey := podKeyGet(event.PodName, event.PodNamespace)
	if event.IsAdd {
		pc.cniCache.Store(podKey, &podCNIInfo{containerID: event.ContainerID, netNS: event.NetNS})
	} else {
		// A delayed DEL for an old sandbox can arrive after its replacement's ADD.
		if current, loaded := pc.cniCache.Load(podKey); loaded && current.(*podCNIInfo).containerID == event.ContainerID {
			pc.cniCache.CompareAndDelete(podKey, current)
		}
	}
	pc.queue.Add(podKey)
}

// handleAddUpdatePod handles Pod Add, Update events and updates annotation if required.
func (pc *PodController) handleAddUpdatePod(pod *corev1.Pod, podCNIInfo *podCNIInfo, storedSecondaryInterfaces []*interfacestore.InterfaceConfig) error {
	if len(pod.Status.PodIPs) == 0 {
		// Primary network configuration is not complete yet. Return nil here to dequeue the
		// Pod event. Secondary network configuration will be handled with the following Pod
		// update events.
		return nil
	}

	podKey := podKeyGet(pod.Name, pod.Namespace)
	if state, pending := pc.pendingRollbacks.Load(podKey); pending {
		if state == (secondaryNetworkRollbackState{podUID: pod.UID, containerID: podCNIInfo.containerID}) {
			if err := pc.removeInterfaces(storedSecondaryInterfaces); err != nil {
				return fmt.Errorf("failed to finish secondary interface rollback for Pod %s/%s: %w", pod.Namespace, pod.Name, err)
			}
			storedSecondaryInterfaces = nil
		}
		// A new Pod or sandbox must not inherit a previous rollback request.
		pc.pendingRollbacks.Delete(podKey)
	}

	var networkList []*netdefv1.NetworkSelectionElement
	secondaryNetwork, ok := checkForPodSecondaryNetworkAttachment(pod)
	if !ok {
		klog.V(2).InfoS("Pod does not have a NetworkAttachmentDefinition", "Pod", klog.KObj(pod))
	} else {
		// Parse Pod annotation and proceed with the secondary network configuration.
		var err error
		networkList, err = netdefutils.ParseNetworkAnnotation(secondaryNetwork, pod.Namespace)
		if err != nil {
			klog.ErrorS(err, "Error when parsing network annotation", "annotation", secondaryNetwork)
			// Do not return an error as a retry is not appropriate.
			// When the annotation is fixed, the Pod will be enqueued again.
			return nil
		}
	}

	if len(storedSecondaryInterfaces) > 0 {
		if len(networkList) > 0 {
			// Annotation entries may be ignored during configuration, and secondary network
			// updates are not supported. A difference in interface counts does not prove
			// incomplete setup, so only an explicit pending rollback permits rebuilding.
			klog.V(1).InfoS("Secondary network already configured on this Pod. Changes to secondary network configuration are not supported, skipping update",
				"Pod", klog.KObj(pod))
			return nil
		}
		// Removing the network attachment annotation explicitly requests interface cleanup.
		if err := pc.removeInterfaces(storedSecondaryInterfaces); err != nil {
			return err
		}
	}

	var netStatus []netdefv1.NetworkStatus
	if len(networkList) > 0 {
		proceed, err := pc.cleanUpStaleIPAddressesForPod(pod, podCNIInfo.containerID)
		if err != nil {
			return err
		}
		if !proceed {
			return nil
		}
		netStatus, err = pc.configurePodSecondaryNetwork(pod, networkList, podCNIInfo)
		if err != nil {
			return err
		}
	}

	if netStatus != nil {
		// Intentionally ignore errors from updating the Pod's network status annotation here.
		// Failure to update the annotation does not affect the actual network setup for the Pod.
		// The annotation is mainly used for status reporting and restoring SR-IOV interface
		// information after agent restarts.
		_ = pc.updatePodNetworkStatusAnnotation(netStatus, pod)
	} else {
		_ = pc.deletePodNetworkStatusAnnotation(pod)
	}
	return nil
}

func (pc *PodController) deletePodNetworkStatusAnnotation(pod *corev1.Pod) error {
	resultErr := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		pod, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Get(context.TODO(), pod.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if _, ok := pod.Annotations[netdefv1.NetworkStatusAnnot]; ok {
			delete(pod.Annotations, netdefv1.NetworkStatusAnnot)
			_, err = pc.kubeClient.CoreV1().Pods(pod.Namespace).UpdateStatus(context.TODO(), pod, metav1.UpdateOptions{})
			return err
		}
		return nil
	})
	if resultErr != nil {
		klog.ErrorS(resultErr, "Pod network status annotation delete failed", "Pod", klog.KObj(pod))
		return fmt.Errorf("status delete failed for pod %s/%s: %v", pod.Namespace, pod.Name, resultErr)
	}
	klog.V(2).InfoS("Pod network status annotation deleted", "Pod", klog.KObj(pod))
	return nil
}

var (
	setNetworkStatus = netdefutils.SetNetworkStatus
)

// updatePodNetworkStatusAnnotation update the Pod's network status annotation
func (pc *PodController) updatePodNetworkStatusAnnotation(netStatus []netdefv1.NetworkStatus, pod *corev1.Pod) error {
	storedPrimaryInterfaces := pc.primaryInterfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace)
	if len(storedPrimaryInterfaces) > 0 {
		primaryInterface := storedPrimaryInterfaces[0]
		primaryNetworkStatus := netdefv1.NetworkStatus{
			Name:      cniserver.AntreaCNIType,
			Interface: primaryInterface.IFDev,
			Mac:       primaryInterface.MAC.String(),
			Default:   true,
		}
		if pc.nodeConfig.GatewayConfig.IPv4 != nil {
			primaryNetworkStatus.Gateway = append(primaryNetworkStatus.Gateway, pc.nodeConfig.GatewayConfig.IPv4.String())
		}
		if pc.nodeConfig.GatewayConfig.IPv6 != nil {
			primaryNetworkStatus.Gateway = append(primaryNetworkStatus.Gateway, pc.nodeConfig.GatewayConfig.IPv6.String())
		}
		for _, ip := range primaryInterface.IPs {
			primaryNetworkStatus.IPs = append(primaryNetworkStatus.IPs, ip.String())
		}
		netStatus = append(netStatus, primaryNetworkStatus)
	}

	// Update the Pod's network status annotation
	if err := setNetworkStatus(pc.kubeClient, pod, netStatus); err != nil {
		klog.ErrorS(err, "Pod network status annotation update failed", "Pod", klog.KObj(pod))
		return err
	}
	klog.V(2).InfoS("Pod network status annotation updated", "Pod", klog.KObj(pod), "NetworkStatus", netStatus)
	return nil
}

func (pc *PodController) removeInterfaces(interfaces []*interfacestore.InterfaceConfig) error {
	pc.bridgeMutex.RLock()

	var savedErr error
	var interfacesToRelease []*interfacestore.InterfaceConfig
	for _, interfaceConfig := range interfaces {
		podName := interfaceConfig.PodName
		podNamespace := interfaceConfig.PodNamespace
		klog.V(1).InfoS("Deleting secondary interface",
			"Pod", klog.KRef(podNamespace, podName), "interface", interfaceConfig.IFDev)

		var err error
		// Since only VLAN and SR-IOV interfaces are supported by now, we judge the
		// interface type by checking interfaceConfig.OVSPortConfig is set or not.
		if interfaceConfig.OVSPortConfig != nil {
			err = pc.interfaceConfigurator.DeleteVLANSecondaryInterface(interfaceConfig)
		} else {
			err = pc.deleteSriovSecondaryInterface(interfaceConfig)
		}
		if err != nil {
			klog.ErrorS(err, "Error when deleting secondary interface",
				"Pod", klog.KRef(podNamespace, podName), "interface", interfaceConfig.IFDev)
			savedErr = err
			continue
		}
		interfacesToRelease = append(interfacesToRelease, interfaceConfig)
	}
	pc.bridgeMutex.RUnlock()

	for _, interfaceConfig := range interfacesToRelease {
		podOwner := &crdv1b1.PodOwner{
			Name:        interfaceConfig.PodName,
			Namespace:   interfaceConfig.PodNamespace,
			ContainerID: interfaceConfig.ContainerID,
			IFName:      interfaceConfig.IFDev,
		}
		if err := pc.ipamAllocator.SecondaryNetworkRelease(podOwner); err != nil {
			// The interface store entry has already been removed, so a Pod sync retry
			// cannot retry the release. Periodic cleanup will reclaim any stale allocation.
			klog.ErrorS(err, "Error when releasing IPAM allocation",
				"Pod", klog.KRef(podOwner.Namespace, podOwner.Name), "interface", podOwner.IFName)
		}
	}
	return savedErr
}

func (pc *PodController) syncPod(key string) error {
	var pod *corev1.Pod
	var cniInfo *podCNIInfo
	podExists := false

	if cniObj, cniAdded := pc.cniCache.Load(key); cniAdded {
		podObj, ok, err := pc.podInformer.GetIndexer().GetByKey(key)
		if err != nil {
			return err
		}
		if ok {
			pod = podObj.(*corev1.Pod)
			cniInfo = cniObj.(*podCNIInfo)
			podExists = true
		}
	}

	namespacePod := strings.Split(key, "/")
	podNamespace := namespacePod[0]
	podName := namespacePod[1]
	storedSecondaryInterfaces := pc.interfaceStore.GetContainerInterfacesByPod(podName, podNamespace)
	if len(storedSecondaryInterfaces) > 0 {
		// Pod or its primary interface has been deleted. Remove secondary interfaces too.
		if !podExists ||
			// Interfaces created for a previous Pod with the same Namespace/name are
			// not deleted yet. First delete them before processing the new Pod's
			// secondary networks.
			storedSecondaryInterfaces[0].ContainerID != cniInfo.containerID {
			if err := pc.removeInterfaces(storedSecondaryInterfaces); err != nil {
				return err
			}
			storedSecondaryInterfaces = nil
		}
	}

	if !podExists {
		pc.pendingRollbacks.Delete(key)
		pc.deleteVFDeviceIDListPerPod(podName, podNamespace)
		return nil
	}
	return pc.handleAddUpdatePod(pod, cniInfo, storedSecondaryInterfaces)
}

func (pc *PodController) Worker() {
	for pc.processNextWorkItem() {
	}
}

func (pc *PodController) processNextWorkItem() bool {
	key, quit := pc.queue.Get()
	if quit {
		return false
	}
	defer pc.queue.Done(key)
	if err := pc.syncPod(key); err == nil {
		pc.queue.Forget(key)
	} else {
		klog.ErrorS(err, "Error syncing Pod for SecondaryNetwork, requeuing", "key", key)
		pc.queue.AddRateLimited(key)
	}
	return true
}

// Configure Secondary Network Interface.
func (pc *PodController) configureSecondaryInterface(
	pod *corev1.Pod,
	network *netdefv1.NetworkSelectionElement,
	resourceName string,
	podCNIInfo *podCNIInfo,
	networkConfig *SecondaryNetworkConfig,
	mac net.HardwareAddr,
) (*current.Result, error) {
	pc.secondaryNetworkMutex.RLock()
	defer pc.secondaryNetworkMutex.RUnlock()

	if networkConfig.NetworkType == vlanNetworkType {
		// Check bridge availability under bridgeMutex before IPAM allocation, so an
		// unavailable or draining bridge fails fast without triggering deferred IPAM
		// release on an existing sandbox allocation (e.g., during startup bridge retry).
		pc.bridgeMutex.RLock()
		defer pc.bridgeMutex.RUnlock()

		if pc.ovsBridgeClient == nil {
			return nil, fmt.Errorf("OVS bridge not available, cannot configure VLAN interface")
		}
		if pc.ovsBridgeDraining {
			return nil, fmt.Errorf("OVS bridge %s is draining, cannot configure VLAN interface", pc.ovsBridgeClient.GetBridgeName())
		}
	}

	var ipamResult *ipam.IPAMResult
	var ifConfigErr error
	if networkConfig.IPAM != nil {
		var err error
		podOwner := &crdv1b1.PodOwner{
			Name:        pod.Name,
			Namespace:   pod.Namespace,
			ContainerID: podCNIInfo.containerID,
			IFName:      network.InterfaceRequest,
		}
		ipamResult, err = pc.ipamAllocator.SecondaryNetworkAllocate(podOwner, &networkConfig.NetworkConfig)
		if err != nil {
			return nil, fmt.Errorf("secondary network IPAM failed: %v", err)
		}
		defer func() {
			if ifConfigErr != nil {
				// Interface creation failed. Free allocated IP address
				if err := pc.ipamAllocator.SecondaryNetworkRelease(podOwner); err != nil {
					klog.ErrorS(err, "IPAM de-allocation failed", "podOwner", podOwner)
				}
			}
		}()
		for _, ip := range ipamResult.IPs {
			ip.Interface = current.Int(1)
		}
	} else {
		ipamResult = &ipam.IPAMResult{}
	}

	switch networkConfig.NetworkType {
	case sriovNetworkType:
		ifConfigErr = pc.configureSriovAsSecondaryInterface(pod, network, resourceName, podCNIInfo, networkConfig.MTU, &ipamResult.Result)
	case vlanNetworkType:
		if networkConfig.VLAN > 0 {
			// Let VLAN ID in the CNI network configuration override the IPPool subnet
			// VLAN.
			ipamResult.VLANID = uint16(networkConfig.VLAN)
		}
		ifConfigErr = pc.interfaceConfigurator.ConfigureVLANSecondaryInterface(
			pod.Name, pod.Namespace,
			podCNIInfo.containerID, podCNIInfo.netNS, network.InterfaceRequest,
			networkConfig.MTU, ipamResult, mac)
	}
	return &ipamResult.Result, ifConfigErr
}

// validatedSecondaryNetwork holds the validated configuration of one requested
// secondary network, ready for interface configuration.
type validatedSecondaryNetwork struct {
	network       *netdefv1.NetworkSelectionElement
	networkConfig *SecondaryNetworkConfig
	resourceName  string
	mac           net.HardwareAddr
}

// validatePodSecondaryNetworks resolves and validates all requested networks
// without allocating any resource. Networks with deterministic configuration
// errors (invalid CNI config, unsupported network type, duplicate MAC, ...)
// are skipped and never retried. A retryable error (a missing or incomplete
// NetworkAttachmentDefinition which may be created or fixed later) fails the
// whole validation, so that no interface is configured until all networks which
// are not skipped have passed validation.
func (pc *PodController) validatePodSecondaryNetworks(pod *corev1.Pod, networkList []*netdefv1.NetworkSelectionElement) ([]*validatedSecondaryNetwork, error) {
	usedIFNames := sets.New[string]()
	validatedIFNames := sets.New[string]()
	usedIFMAC := sets.New[string]()
	for _, network := range networkList {
		if network.InterfaceRequest != "" {
			usedIFNames.Insert(network.InterfaceRequest)
		}
	}

	var savedErr error
	validated := make([]*validatedSecondaryNetwork, 0, len(networkList))
	for _, network := range networkList {
		klog.V(2).InfoS("Secondary Network attached to Pod", "network", network, "Pod", klog.KObj(pod))
		netAttachDef, err := pc.netAttachDefClient.NetworkAttachmentDefinitions(network.Namespace).Get(context.TODO(), network.Name, metav1.GetOptions{})
		if err != nil {
			klog.ErrorS(err, "Failed to get NetworkAttachmentDefinition", "network", network, "Pod", klog.KObj(pod))
			// Retry as the NetworkAttachmentDefinition may not have been created yet.
			// Note that NetworkAttachmentDefinition events do not requeue the Pod.
			savedErr = err
			continue
		}

		cniConfig, err := netdefutils.GetCNIConfig(netAttachDef, "")
		if err != nil {
			klog.ErrorS(err, "Failed to parse NetworkAttachmentDefinition", "network", network, "Pod", klog.KObj(pod))
			// NetworkAttachmentDefinition Spec.Config parsing failed. Do not retry.
			continue
		}

		networkConfig, err := validateNetworkConfig(cniConfig)
		if err != nil {
			if networkConfig != nil && networkConfig.Type != cniserver.AntreaCNIType {
				// Ignore non-Antrea CNI type.
				klog.InfoS("Not Antrea CNI type in NetworkAttachmentDefinition, ignoring",
					"NetworkAttachmentDefinition", klog.KObj(netAttachDef), "Pod", klog.KObj(pod))
			} else {
				klog.ErrorS(err, "NetworkConfig validation failed",
					"NetworkAttachmentDefinition", klog.KObj(netAttachDef), "Pod", klog.KObj(pod))
			}
			continue
		}

		var resourceName string
		if networkConfig.NetworkType == sriovNetworkType {
			v, ok := netAttachDef.Annotations[resourceNameAnnotationKey]
			if !ok || v == "" {
				// This annotation is required for SRIOV devices, otherwise there is
				// no way to make sure that we allocate the "right" type of device.
				err := fmt.Errorf("missing annotation: %s", resourceNameAnnotationKey)
				klog.ErrorS(err, "Invalid NetworkAttachmentDefinition", "NetworkAttachmentDefinition", klog.KObj(netAttachDef))
				// It is probably worth retrying as the NetworkAttachmentDefinition
				// may eventually be updated with the missing annotation.
				savedErr = err
				continue
			}
			resourceName = v
		}

		// Generate a new interface name, if the secondary interface name was not provided in the
		// Pod annotation.
		if network.InterfaceRequest == "" {
			var err error
			if network.InterfaceRequest, err = allocatePodSecondaryIfaceName(usedIFNames); err != nil {
				klog.ErrorS(err, "Cannot generate interface name", "Pod", klog.KObj(pod))
				// Do not return error: no need to requeue.
				continue
			}
		}
		if validatedIFNames.Has(network.InterfaceRequest) {
			klog.ErrorS(fmt.Errorf("duplicate interface name: %s", network.InterfaceRequest),
				"Invalid secondary network interface name", "Pod", klog.KObj(pod), "network", network.Name)
			continue
		}

		// Get and validate the MAC from annotation, ignore for SR-IOV
		getRequestedMAC := func() (net.HardwareAddr, error) {
			if network.MacRequest == "" {
				return nil, nil // No MAC requested, skip
			}

			if networkConfig.NetworkType == sriovNetworkType {
				klog.InfoS("User-defined MAC address is not supported for SR-IOV networks, ignoring it",
					"MAC", network.MacRequest, "Pod", klog.KObj(pod), "network", network.Name)
				return nil, nil
			}

			mac, err := net.ParseMAC(network.MacRequest)
			if err != nil {
				return nil, fmt.Errorf("invalid MAC address: %w", err)
			}

			if usedIFMAC.Has(mac.String()) {
				return nil, fmt.Errorf("duplicate MAC address: %s", network.MacRequest)
			}
			usedIFMAC.Insert(mac.String())
			return mac, nil
		}

		mac, err := getRequestedMAC()
		if err != nil {
			klog.ErrorS(err, "Failed to process requested MAC address", "MAC", network.MacRequest, "Pod", klog.KObj(pod), "network", network.Name)
			// Do not return error: no need to requeue.
			continue
		}

		validatedIFNames.Insert(network.InterfaceRequest)
		validated = append(validated, &validatedSecondaryNetwork{
			network:       network,
			networkConfig: networkConfig,
			resourceName:  resourceName,
			mac:           mac,
		})
	}
	return validated, savedErr
}

func (pc *PodController) configurePodSecondaryNetwork(pod *corev1.Pod, networkList []*netdefv1.NetworkSelectionElement, podCNIInfo *podCNIInfo) ([]netdefv1.NetworkStatus, error) {
	// Validate every requested network before configuring anything, so that
	// configuration errors fail fast without create/delete churn and retries
	// after a validation failure require no rollback.
	validated, err := pc.validatePodSecondaryNetworks(pod, networkList)
	if err != nil {
		pc.recorder.Eventf(pod, nil, corev1.EventTypeWarning, "SecondaryNetworkNotReady", "SecondaryNetworkConfiguration",
			"Secondary network validation failed, will retry: %v", err)
		return nil, err
	}

	var savedErr error
	interfacesConfigured := 0
	var netStatus []netdefv1.NetworkStatus

	for _, vn := range validated {
		network, networkConfig := vn.network, vn.networkConfig
		// Secondary network information retrieved from API server. Proceed to configure secondary interface now.
		res, err := pc.configureSecondaryInterface(pod, network, vn.resourceName, podCNIInfo, networkConfig, vn.mac)
		if err != nil {
			klog.ErrorS(err, "Secondary interface configuration failed",
				"Pod", klog.KObj(pod), "interface", network.InterfaceRequest,
				"networkType", networkConfig.NetworkType)
			savedErr = err
			break
		}
		status := &netdefv1.NetworkStatus{
			Name:    network.Name,
			Default: false, // Secondary interfaces are not for the default Pod network
		}

		if networkConfig.NetworkType == sriovNetworkType && len(res.Interfaces) > 1 {
			status.DeviceInfo = &netdefv1.DeviceInfo{
				Type: netdefv1.DeviceInfoTypePCI,
				Pci:  &netdefv1.PciDevice{PciAddress: res.Interfaces[1].PciID},
			}
		}

		for _, iface := range res.Interfaces {
			if iface.Sandbox != "" {
				status.Interface = iface.Name
				status.Mac = iface.Mac
			}
		}

		for _, ip := range res.IPs {
			status.IPs = append(status.IPs, ip.Address.IP.String())
		}

		netStatus = append(netStatus, *status)
		interfacesConfigured++
	}

	if savedErr != nil {
		if interfacesConfigured == 0 {
			pc.recorder.Eventf(pod, nil, corev1.EventTypeWarning, "SecondaryNetworkNotReady", "SecondaryNetworkConfiguration",
				"Failed to configure secondary interface, will retry: %v", savedErr)
		} else {
			// Roll back any partially configured secondary interfaces so that the Pod
			// does not end up running with missing interfaces and can be cleanly reconciled
			// on retry.
			klog.InfoS("Rolling back partially configured secondary interfaces due to configuration failure",
				"Pod", klog.KObj(pod), "interfacesConfigured", interfacesConfigured)
			pc.recorder.Eventf(pod, nil, corev1.EventTypeWarning, "SecondaryNetworkNotReady", "SecondaryNetworkConfiguration",
				"Rolling back %d partially configured secondary interfaces after a failure, will retry: %v", interfacesConfigured, savedErr)
			var storedInterfaces []*interfacestore.InterfaceConfig
			for _, iface := range pc.interfaceStore.GetContainerInterfacesByPod(pod.Name, pod.Namespace) {
				if iface.ContainerID == podCNIInfo.containerID {
					storedInterfaces = append(storedInterfaces, iface)
				}
			}
			if err := pc.removeInterfaces(storedInterfaces); err != nil {
				pc.pendingRollbacks.Store(podKeyGet(pod.Name, pod.Namespace), secondaryNetworkRollbackState{
					podUID: pod.UID, containerID: podCNIInfo.containerID,
				})
				klog.ErrorS(err, "Failed to remove partially configured secondary interfaces", "Pod", klog.KObj(pod))
				return nil, errors.Join(savedErr, fmt.Errorf("failed to roll back partially configured secondary interfaces: %w", err))
			}
		}
		return nil, savedErr
	}

	return netStatus, nil
}

func validateNetworkConfig(cniConfig []byte) (*SecondaryNetworkConfig, error) {
	var networkConfig SecondaryNetworkConfig
	if err := json.Unmarshal(cniConfig, &networkConfig); err != nil {
		return nil, fmt.Errorf("invalid CNI configuration: %v", err)
	}
	if !cniserver.IsCNIVersionSupported(networkConfig.CNIVersion) {
		return &networkConfig, fmt.Errorf("unsupported CNI version %s", networkConfig.CNIVersion)
	}
	if networkConfig.Type != cniserver.AntreaCNIType {
		return &networkConfig, fmt.Errorf("not Antrea CNI type '%s'", networkConfig.Type)
	}
	if networkConfig.NetworkType != sriovNetworkType && networkConfig.NetworkType != vlanNetworkType {
		return &networkConfig, fmt.Errorf("secondary network type '%s' not supported", networkConfig.NetworkType)
	}
	if networkConfig.NetworkType == vlanNetworkType {
		if networkConfig.VLAN > vlanIDMax || networkConfig.VLAN < 0 {
			return &networkConfig, fmt.Errorf("invalid VLAN ID %d", networkConfig.VLAN)
		}
	}
	if networkConfig.MTU < 0 {
		return &networkConfig, fmt.Errorf("invalid MTU %d", networkConfig.MTU)
	}
	if networkConfig.IPAM != nil {
		if networkConfig.IPAM.Type != ipam.AntreaIPAMType {
			return &networkConfig, fmt.Errorf("unsupported IPAM type %s", networkConfig.IPAM.Type)
		}
	}

	if networkConfig.MTU == 0 {
		// TODO: use the physical interface MTU as the default.
		networkConfig.MTU = interfaceDefaultMTU
	}
	return &networkConfig, nil
}

func (pc *PodController) Run(stopCh <-chan struct{}) {
	defer func() {
		klog.InfoS("Shutting down", "controller", controllerName)
		pc.queue.ShutDown()
	}()
	klog.InfoS("Starting ", "controller", controllerName)
	if !cache.WaitForNamedCacheSync(controllerName, stopCh, pc.podInformer.HasSynced, pc.ipPoolInformer.Informer().HasSynced) {
		return
	}
	pc.eventBroadcaster.StartStructuredLogging(0)
	pc.eventBroadcaster.StartRecordingToSink(stopCh)
	defer pc.eventBroadcaster.Shutdown()

	// Failure of initializeSRIOVSecondaryInterfaceStore() won't stop agent from starting.
	if err := pc.initializeSRIOVSecondaryInterfaceStore(); err != nil {
		klog.ErrorS(err, "Failed to initialize secondary interface store for SR-IOV devices")
		return
	}

	pc.reconcileSecondaryInterfaces()

	// Clean up stale secondary IP allocations synchronously before starting workers, so
	// that after a Node reboot (when OVSDB is lost and the interface store is empty)
	// stale IPs from previous container IDs are released before workers allocate new IPs.
	pc.cleanUpStaleIPAddressesOnStartup()

	go func() {
		delay := pc.cleanupInitialDelay
		if delay <= 0 {
			delay = cleanupInterval
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-stopCh:
			return
		case <-timer.C:
		}
		wait.NonSlidingUntil(pc.cleanUpStaleIPAddresses, cleanupInterval, stopCh)
	}()

	for i := 0; i < numWorkers; i++ {
		go wait.Until(pc.Worker, time.Second, stopCh)
	}

	<-stopCh
}

func checkForPodSecondaryNetworkAttachment(pod *corev1.Pod) (string, bool) {
	annotations := pod.GetAnnotations()
	if annotations == nil {
		return "", false
	}
	netObj, netObjExists := annotations[netdefv1.NetworkAttachmentAnnot]
	return netObj, netObjExists && netObj != ""
}

// When a Kubernetes Node reboots and the OVSDB file is not properly restored,
// the primary and secondary OVS ports in OVSDB are lost. Pods may temporarily
// appear as "unknown" and later get recreated on the same Node with new container IDs.
// staleIPAllocationCandidate is a secondary IPAM allocation of a Pod on this Node
// whose interface is not in interfaceStore.
type staleIPAllocationCandidate struct {
	key   staleAllocationKey
	owner *crdv1b1.PodOwner
	// pod is the owner Pod from the local Pod informer cache.
	pod *corev1.Pod
}

// listStaleIPAllocationCandidates returns the secondary IPAM allocations which may
// be stale: the owner Pod is scheduled to this Node according to the Pod informer
// cache, but the allocated interface is not in interfaceStore. When
// skipActiveSandboxes is true, allocations of sandboxes which are still active in
// primaryInterfaceStore are skipped as well.
//
// The IPPool cache is cluster-wide, but the Pod informer and interface store are
// local to this Node. Skip Pods missing from the local cache to avoid a live GET
// for every remote Pod on every Node. Controller GC handles deleted Pods that
// are already absent from the local cache.
func (pc *PodController) listStaleIPAllocationCandidates(skipActiveSandboxes bool) ([]staleIPAllocationCandidate, error) {
	pools, err := pc.ipPoolLister.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	var candidates []staleIPAllocationCandidate
	for _, ipPool := range pools {
		for _, address := range ipPool.Status.IPAddresses {
			podOwner := address.Owner.Pod
			if podOwner == nil {
				klog.InfoS("IPAM allocation found with no Pod owner", "IPPool", ipPool.Name)
				continue
			}
			// Only consider SecondaryNetwork interfaces.
			if podOwner.IFName == "" {
				continue
			}
			interfaceKey := agentutil.GenerateContainerInterfaceKey(podOwner.ContainerID, podOwner.IFName)
			if _, found := pc.interfaceStore.GetInterface(interfaceKey); found {
				continue
			}
			if skipActiveSandboxes {
				if _, active := pc.primaryInterfaceStore.GetContainerInterface(podOwner.ContainerID); active {
					continue
				}
			}
			pod, err := pc.podLister.Pods(podOwner.Namespace).Get(podOwner.Name)
			if err != nil {
				if !apierrors.IsNotFound(err) {
					klog.ErrorS(err, "Failed to get local Pod before releasing stale IPAM allocation",
						"Pod", klog.KRef(podOwner.Namespace, podOwner.Name), "interface", podOwner.IFName)
				}
				continue
			}
			if pod.Spec.NodeName != pc.nodeConfig.Name {
				continue
			}
			candidates = append(candidates, staleIPAllocationCandidate{
				key: staleAllocationKey{
					poolName:    ipPool.Name,
					ip:          address.IPAddress,
					containerID: podOwner.ContainerID,
					ifName:      podOwner.IFName,
				},
				owner: podOwner,
				pod:   pod,
			})
		}
	}
	return candidates, nil
}

// newLivePodGetter returns a function which gets a Pod from the API server, at
// most once per Pod during the lifetime of the returned function. A deleted Pod
// is returned as nil with no error.
//
// The IPPool watch may have seen a replacement Pod's IP on another Node before
// the local Pod watch sees deletion of the original Pod, so a candidate must be
// confirmed with the API server before its allocation is released.
func (pc *PodController) newLivePodGetter() func(pod *corev1.Pod) (*corev1.Pod, error) {
	type result struct {
		pod *corev1.Pod
		err error
	}
	results := make(map[string]result)
	return func(pod *corev1.Pod) (*corev1.Pod, error) {
		podKey := podKeyGet(pod.Name, pod.Namespace)
		if r, ok := results[podKey]; ok {
			return r.pod, r.err
		}
		livePod, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Get(context.TODO(), pod.Name, metav1.GetOptions{})
		if err != nil {
			livePod = nil
			if apierrors.IsNotFound(err) {
				err = nil
			} else {
				klog.ErrorS(err, "Failed to verify local Pod before releasing stale IPAM allocation", "Pod", klog.KObj(pod))
			}
		}
		results[podKey] = result{pod: livePod, err: err}
		return livePod, err
	}
}

// cleanUpStaleIPAddressesOnStartup releases stale secondary IPAM allocations of
// Pods on this Node in a single pass. It must be called before workers start.
//
// The cleanup of secondary interfaces during agent restart depends on the
// InterfaceStores being initialized with existing OVS ports. If the OVSDB file is
// missing (e.g., after an abrupt Node reboot), the primary InterfaceStore is
// empty, preventing the secondary InterfaceStore from initializing correctly.
// Consequently, secondary IPs assigned to previous sandboxes of existing Pods are
// not released, and the Antrea Controller does not reclaim them as the Pods still
// exist. Releasing them before workers start avoids IPPool exhaustion when the
// new sandboxes are configured.
//
// Compared with the periodic cleanup, no two-pass confirmation is needed as no
// interface configuration can be in flight yet. Instead, allocations of sandboxes
// which are still active in primaryInterfaceStore are skipped, as their VLAN or
// SR-IOV interfaces may not have been restored to interfaceStore yet (e.g., while
// OVS bridge initialization retries or when NetworkStatus was not persisted).
// Allocations which fail verification or release are recorded so that the first
// periodic pass retries them without waiting for another confirmation pass.
func (pc *PodController) cleanUpStaleIPAddressesOnStartup() {
	candidates, err := pc.listStaleIPAllocationCandidates(true)
	if err != nil {
		klog.ErrorS(err, "Failed to list IPPools for stale IPAM allocation cleanup on startup")
		return
	}
	getLivePod := pc.newLivePodGetter()
	staleAllocations := make(map[staleAllocationKey]struct{})
	for _, c := range candidates {
		livePod, err := getLivePod(c.pod)
		if err != nil {
			staleAllocations[c.key] = struct{}{}
			continue
		}
		// A replacement Pod on another Node may be using this allocation.
		// If the API server confirms deletion, release it before workers start
		// instead of waiting for Controller GC.
		if livePod != nil && livePod.Spec.NodeName != pc.nodeConfig.Name {
			continue
		}
		if err := pc.releaseStaleIPAllocation(c.owner); err != nil {
			staleAllocations[c.key] = struct{}{}
			klog.ErrorS(err, "Error when releasing IPAM allocation",
				"Pod", klog.KRef(c.owner.Namespace, c.owner.Name), "interface", c.owner.IFName)
		}
	}
	pc.staleIPAllocations = staleAllocations
}

// cleanUpStaleIPAddresses periodically releases stale secondary IPAM allocations
// of Pods on this Node, e.g., when a release failed after an interface was
// deleted. An allocation is released only after it has looked stale in two
// consecutive passes, as it may belong to an interface which is still being
// configured. Releases also synchronize with configuration, as a retry can reuse
// an allocation which was already a candidate in the previous pass.
func (pc *PodController) cleanUpStaleIPAddresses() {
	candidates, err := pc.listStaleIPAllocationCandidates(false)
	if err != nil {
		klog.ErrorS(err, "Failed to list IPPools for stale IPAM allocation cleanup")
		return
	}
	getLivePod := pc.newLivePodGetter()
	staleAllocations := make(map[staleAllocationKey]struct{})
	for _, c := range candidates {
		staleAllocations[c.key] = struct{}{}
		if _, stale := pc.staleIPAllocations[c.key]; !stale {
			// First time this allocation looks stale; wait for the next pass to confirm.
			continue
		}
		livePod, err := getLivePod(c.pod)
		if err != nil || livePod == nil || livePod.Spec.NodeName != pc.nodeConfig.Name || livePod.UID != c.pod.UID {
			continue
		}
		if err := pc.releaseStaleIPAllocation(c.owner); err != nil {
			klog.ErrorS(err, "Error when releasing IPAM allocation",
				"Pod", klog.KRef(c.owner.Namespace, c.owner.Name), "interface", c.owner.IFName)
		}
	}
	pc.staleIPAllocations = staleAllocations
}

// cleanUpStaleIPAddressesForPod releases stale secondary IPAM allocations in IPPools
// belonging to previous sandboxes of pod (containerID != activeContainerID) before
// configuring new interfaces. When stale candidates exist, it verifies the live Pod
// UID and Node with the API server so a stale local Pod watch cannot release a live
// replacement Pod's allocation on another Node. Returns false when pod is confirmed
// deleted or replaced and should not be configured. Once Pod ownership is verified,
// release failures are logged without blocking configuration of new interfaces, so
// unrelated IPPools or static networks can proceed while periodic cleanup retries.
func (pc *PodController) cleanUpStaleIPAddressesForPod(pod *corev1.Pod, activeContainerID string) (bool, error) {
	pools, err := ipam.GetIPPoolsForPod(pc.ipPoolInformer, pod.Namespace, pod.Name)
	if err != nil {
		return false, fmt.Errorf("failed to list IPPools for Pod %s/%s: %w", pod.Namespace, pod.Name, err)
	}
	var staleOwners []*crdv1b1.PodOwner
	for _, ipPool := range pools {
		for _, address := range ipPool.Status.IPAddresses {
			podOwner := address.Owner.Pod
			if podOwner == nil || podOwner.IFName == "" {
				continue
			}
			if podOwner.Namespace != pod.Namespace || podOwner.Name != pod.Name || podOwner.ContainerID == activeContainerID {
				continue
			}
			interfaceKey := agentutil.GenerateContainerInterfaceKey(podOwner.ContainerID, podOwner.IFName)
			if _, found := pc.interfaceStore.GetInterface(interfaceKey); found {
				continue
			}
			if _, active := pc.primaryInterfaceStore.GetContainerInterface(podOwner.ContainerID); active {
				continue
			}
			staleOwners = append(staleOwners, podOwner)
		}
	}
	if len(staleOwners) == 0 {
		return true, nil
	}
	currentPod, err := pc.kubeClient.CoreV1().Pods(pod.Namespace).Get(context.TODO(), pod.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("failed to verify Pod %s/%s before releasing stale IPAM allocations: %w", pod.Namespace, pod.Name, err)
	}
	if currentPod.UID != pod.UID || currentPod.Spec.NodeName != pc.nodeConfig.Name {
		return false, nil
	}
	for _, podOwner := range staleOwners {
		klog.V(2).InfoS("Releasing stale IPAM allocation for Pod before configuring new interfaces",
			"Pod", klog.KObj(pod), "staleContainerID", podOwner.ContainerID,
			"activeContainerID", activeContainerID, "interface", podOwner.IFName)
		if err := pc.ipamAllocator.SecondaryNetworkRelease(podOwner); err != nil {
			// Do not block configuring new interfaces (which may use other IPPools or static
			// addresses); if the target IPPool is exhausted, allocation will fail and retry.
			klog.ErrorS(err, "Error when releasing stale IPAM allocation for Pod",
				"Pod", klog.KObj(pod), "containerID", podOwner.ContainerID, "interface", podOwner.IFName)
		}
	}
	return true, nil
}

// releaseStaleIPAllocation rechecks interface state while excluding configuration.
func (pc *PodController) releaseStaleIPAllocation(owner *crdv1b1.PodOwner) error {
	// Do not wait for in-flight configuration, which may still fail and leave
	// an allocation to retry. Cleanup can reconsider it on the next pass.
	if !pc.secondaryNetworkMutex.TryLock() {
		return nil
	}
	defer pc.secondaryNetworkMutex.Unlock()
	key := agentutil.GenerateContainerInterfaceKey(owner.ContainerID, owner.IFName)
	if _, found := pc.interfaceStore.GetInterface(key); found {
		return nil
	}
	klog.V(2).InfoS("Releasing stale IPAM allocation", "Pod", klog.KRef(owner.Namespace, owner.Name),
		"containerID", owner.ContainerID, "interface", owner.IFName)
	return pc.ipamAllocator.SecondaryNetworkRelease(owner)
}

func (pc *PodController) initializeCNICache() {
	knownInterfaces := pc.primaryInterfaceStore.GetInterfacesByType(interfacestore.ContainerInterface)
	for _, containerConfig := range knownInterfaces {
		config := containerConfig.ContainerInterfaceConfig
		podKey := podKeyGet(config.PodName, config.PodNamespace)
		pc.cniCache.Store(podKey, &podCNIInfo{
			containerID: config.ContainerID,
			netNS:       config.NetNS,
		})
	}
}

// loadOVSContainerInterfaces loads Antrea container interfaces from the current
// ports on the given bridge without modifying the interface store.
func loadOVSContainerInterfaces(client ovsconfig.OVSBridgeClient) ([]*interfacestore.InterfaceConfig, error) {
	ovsPorts, err := client.GetPortList()
	if err != nil {
		return nil, fmt.Errorf("failed to list OVS ports for the secondary bridge: %w", err)
	}

	ifaceList := make([]*interfacestore.InterfaceConfig, 0, len(ovsPorts))
	for index := range ovsPorts {
		port := &ovsPorts[index]
		ovsPort := &interfacestore.OVSPortConfig{
			PortUUID: port.UUID,
			OFPort:   port.OFPort,
		}

		interfaceType, ok := port.ExternalIDs[interfacestore.AntreaInterfaceTypeKey]
		if !ok {
			klog.InfoS("Interface type is not set for the secondary bridge", "interfaceName", port.Name)
			continue
		}

		var intf *interfacestore.InterfaceConfig
		switch interfaceType {
		case interfacestore.AntreaContainer:
			intf = cniserver.ParseOVSPortInterfaceConfig(port, ovsPort)
		default:
			klog.InfoS("Unknown Antrea interface type for the secondary bridge", "type", interfaceType)
			continue
		}
		if intf != nil {
			ifaceList = append(ifaceList, intf)
		}
	}
	return ifaceList, nil
}

// InitializeOVSBridge restores the InterfaceStore from the bridge found at
// Agent startup and installs its client. It may be retried after an OVS query
// failure. The caller must invoke it only until initialization succeeds.
func (pc *PodController) InitializeOVSBridge(startupBridgeClient ovsconfig.OVSBridgeClient) error {
	pc.bridgeMutex.Lock()
	defer pc.bridgeMutex.Unlock()

	if startupBridgeClient == nil {
		klog.InfoS("Initialized secondary OVS bridge state", "bridgePresent", false)
		return nil
	}

	observedInterfaces, err := loadOVSContainerInterfaces(startupBridgeClient)
	if err != nil {
		return err
	}
	pc.interfaceStore.AddInterfaces(observedInterfaces)
	pc.ovsBridgeClient = startupBridgeClient
	pc.interfaceConfigurator.SetOVSBridgeClient(startupBridgeClient)
	klog.InfoS("Initialized secondary OVS bridge state", "bridgePresent", true)
	return nil
}

// DrainOVSBridge switches the installed OVS bridge to draining mode and reports
// whether all Pod interfaces have been removed. Existing Pod interfaces can
// still be deleted through the normal Pod deletion path while new VLAN
// interfaces are rejected. Once drained, the bridge client is detached from
// the PodController.
func (pc *PodController) DrainOVSBridge() bool {
	pc.bridgeMutex.Lock()
	defer pc.bridgeMutex.Unlock()

	if pc.ovsBridgeClient == nil {
		return true
	}

	// Reject new VLAN interfaces while the bridge is draining. The flag is
	// cleared when the drain completes below, or when the drain is canceled
	// via SetOVSBridgeClient.
	pc.ovsBridgeDraining = true

	for _, interfaceConfig := range pc.interfaceStore.ListInterfaces() {
		if interfaceConfig.OVSPortConfig != nil {
			klog.InfoS("Waiting for Pod interfaces to be removed before deleting secondary bridge",
				"bridge", pc.ovsBridgeClient.GetBridgeName())
			return false
		}
	}

	pc.ovsBridgeClient = nil
	pc.interfaceConfigurator.SetOVSBridgeClient(nil)
	pc.ovsBridgeDraining = false
	return true
}

// SetOVSBridgeClient replaces the OVS bridge client used by the PodController
// and its interface configurator. Runtime bridge changes do not restore or
// modify the InterfaceStore.
func (pc *PodController) SetOVSBridgeClient(client ovsconfig.OVSBridgeClient) {
	pc.bridgeMutex.Lock()
	defer pc.bridgeMutex.Unlock()

	if pc.ovsBridgeClient != client {
		pc.ovsBridgeClient = client
		pc.interfaceConfigurator.SetOVSBridgeClient(client)
	}
	// Always clear the draining flag, even when the client is unchanged: the
	// same bridge client is re-attached to cancel an in-progress drain when the
	// desired bridge name changes back to the current name.
	pc.ovsBridgeDraining = false
	klog.V(1).InfoS("Updated secondary OVS bridge client", "bridgePresent", client != nil)
}

// initializeSRIOVSecondaryInterfaceStore restores secondary interfaceStore for SR-IOV interfaces
// when agent restarts. It will get the Pod info from the store of primary interfaces, and check
// the NetworkStatus annotation of a Pod, then restore the SR-IOV interfaces based on the NetworkAttachmentDefinition
// name and device's pci_address in the NetworkStatus.
func (pc *PodController) initializeSRIOVSecondaryInterfaceStore() error {
	knownInterfaces := pc.primaryInterfaceStore.GetInterfacesByType(interfacestore.ContainerInterface)
	for _, ifconf := range knownInterfaces {
		podNamespace := ifconf.ContainerInterfaceConfig.PodNamespace
		podName := ifconf.ContainerInterfaceConfig.PodName
		podRef := klog.KRef(podNamespace, podName)
		pod, err := pc.podLister.Pods(podNamespace).Get(podName)
		if err != nil {
			klog.ErrorS(err, "Failed to get Pod", "Pod", podRef)
			continue
		}
		_, found := checkForPodSecondaryNetworkAttachment(pod)
		if !found {
			klog.V(2).InfoS("Pod does not have a NetworkAttachmentDefinition", "Pod", podRef)
			continue
		}
		netStatus, err := netdefutils.GetNetworkStatus(pod)
		if err != nil {
			klog.ErrorS(err, "Failed to get NetworkStatus for Pod", "Pod", podRef)
			continue
		}

		cache, err := pc.buildVFDeviceIDListPerPod(podName, podNamespace)
		if err != nil {
			return err
		}

		for _, status := range netStatus {
			if status.DeviceInfo == nil || status.DeviceInfo.Pci == nil {
				continue
			}

			for idx := range cache {
				if cache[idx].vfDeviceID != status.DeviceInfo.Pci.PciAddress {
					continue
				}
				cache[idx].ifName = status.Interface
				// Add the interface to the Secondary interfaceStore.
				containerMAC, _ := net.ParseMAC(status.Mac)
				secondaryInterfaceConfig := interfacestore.NewContainerInterface(
					cache[idx].vfDeviceID,
					ifconf.ContainerInterfaceConfig.ContainerID,
					podName,
					podNamespace,
					status.Interface,
					ifconf.ContainerInterfaceConfig.NetNS,
					containerMAC,
					parseIPs(status.IPs),
					0)
				klog.InfoS("Adding secondary interface to interfaceStore", "Pod", podRef, "interface", status.Interface)
				pc.interfaceStore.AddInterface(secondaryInterfaceConfig)
			}
		}
	}
	klog.InfoS("Successfully initialized the secondary interface store for SR-IOV devices")
	return nil
}

func parseIPs(ips []string) []net.IP {
	containerIPs := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if parsedIP := net.ParseIP(ip); parsedIP != nil {
			containerIPs = append(containerIPs, parsedIP)
		} else {
			klog.ErrorS(nil, "Failed to parse IP address", "ip", ip)
		}
	}
	return containerIPs
}

// reconcileSecondaryInterfaces deletes stale secondary interfaces after agent restarts.
func (pc *PodController) reconcileSecondaryInterfaces() {
	var staleInterfaces []*interfacestore.InterfaceConfig
	// secondaryInterfaces is the list of interfaces currently in the secondary local cache.
	secondaryInterfaces := pc.interfaceStore.GetInterfacesByType(interfacestore.ContainerInterface)
	for _, containerConfig := range secondaryInterfaces {
		_, exists := pc.primaryInterfaceStore.GetContainerInterface(containerConfig.ContainerID)
		if !exists || (containerConfig.OVSPortConfig != nil && containerConfig.OFPort == -1) {
			// Delete an interface when the primary interface has already been deleted,
			// and delete the OVS port when a secondary interface is missing
			// (OFPort == -1).
			// In a normal case, a SR-IOV interface should not be included here, as the
			// primary interface cannot be deleted until the Pod's SR-IOV interfaces are
			// all deleted.
			staleInterfaces = append(staleInterfaces, containerConfig)
		}
	}

	// If there are any stale interfaces, pass them to removeInterfaces()
	if len(staleInterfaces) > 0 {
		if err := pc.removeInterfaces(staleInterfaces); err != nil {
			klog.ErrorS(err, "Failed to remove stale secondary interfaces", "staleInterfaces", staleInterfaces)
		}
	}
}
