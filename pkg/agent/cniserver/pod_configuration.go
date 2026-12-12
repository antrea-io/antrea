// Copyright 2019 Antrea Authors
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
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"antrea.io/libOpenflow/openflow15"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/cni/pkg/version"
	corev1 "k8s.io/api/core/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	clientset "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	v1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/cniserver/ipam"
	"antrea.io/antrea/v2/pkg/agent/cniserver/types"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/route"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/agent/util"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	"antrea.io/antrea/v2/pkg/util/channel"
	"antrea.io/antrea/v2/pkg/util/env"
	"antrea.io/antrea/v2/pkg/util/k8s"
	"antrea.io/antrea/v2/pkg/util/wait"
)

type vethPair struct {
	name      string
	ifIndex   int
	peerIndex int
}

const (
	ovsExternalIDMAC          = "attached-mac"
	ovsExternalIDIP           = "ip-address"
	ovsExternalIDContainerID  = "container-id"
	ovsExternalIDPodName      = "pod-name"
	ovsExternalIDPodNamespace = "pod-namespace"
	ovsExternalIDIFDev        = "if-dev"
	ovsExternalIDNetNS        = "net-ns"
	// ovsExternalIDNetworkPending is set, to "true", for a Pod whose network has not been enabled
	// yet, see interfacestore.ContainerInterfaceConfig.NetworkPending.
	ovsExternalIDNetworkPending = "network-pending"
)

const (
	defaultIFDevName = "eth0"
)

var (
	getNSPath = util.GetNSPath
	// retryInterval is the interval to re-install Pod OpenFlow entries if any error happened.
	// Note, using a variable rather than constant for retryInterval because we may use a shorter time in the
	// test code.
	retryInterval = 5 * time.Second
	// garbageCollectContainerIPs is declared as a variable so that it can be overridden by the
	// test code.
	garbageCollectContainerIPs = ipam.GarbageCollectContainerIPs
)

type podConfigurator struct {
	ovsBridgeClient ovsconfig.OVSBridgeClient
	ofClient        openflow.Client
	routeClient     route.Interface
	ifaceStore      interfacestore.InterfaceStore
	gatewayMAC      net.HardwareAddr
	ifConfigurator  podInterfaceConfigurator
	// podUpdateNotifier is used for notifying updates of local Pods to other components which may benefit from this
	// information, i.e. NetworkPolicyController, EgressController.
	podUpdateNotifier channel.Notifier
	// isSecondaryNetwork is true if this instance of podConfigurator is used to configure
	// Pod secondary network interfaces.
	isSecondaryNetwork bool

	containerAccess  *containerAccessArbitrator
	eventBroadcaster events.EventBroadcaster
	recorder         events.EventRecorder
	// policyEventBroadcaster and policyEventRecorder record the events reporting that a Pod's
	// network is not enabled because its NetworkPolicies are not realized. They use the core/v1
	// Event API rather than events/v1: the events/v1 client library folds the repeated events of
	// a Pod into a series that keeps the message of the first event, while what the Pod is
	// waiting for, which the message describes, can change. The core/v1 client library keeps the
	// latest message.
	policyEventBroadcaster record.EventBroadcaster
	policyEventRecorder    record.EventRecorder
	podListerSynced        cache.InformerSynced
	podLister              v1.PodLister
	kubeClient             clientset.Interface
	unreadyPortQueue       workqueue.TypedDelayingInterface[string]
	statusCh               chan *openflow15.PortStatus
	// podPolicyWaiter is used to wait for the NetworkPolicies that apply to a new Pod to be
	// realized before enabling the Pod's network, when the network is enabled asynchronously. It
	// can be nil.
	podPolicyWaiter PodPolicyRealizationWaiter
	// podNetworkWait notifies that the network is ready, so that the network of Pods can be
	// enabled. It can be nil.
	podNetworkWait *wait.Group
}

func newPodConfigurator(
	kubeClient clientset.Interface,
	ovsBridgeClient ovsconfig.OVSBridgeClient,
	ofClient openflow.Client,
	routeClient route.Interface,
	ifaceStore interfacestore.InterfaceStore,
	gatewayMAC net.HardwareAddr,
	ovsDatapathType ovsconfig.OVSDatapathType,
	isOvsHardwareOffloadEnabled bool,
	disableTXChecksumOffload bool,
	podUpdateNotifier channel.Notifier,
	podInformer cache.SharedIndexInformer,
	containerAccess *containerAccessArbitrator,
) (*podConfigurator, error) {
	ifConfigurator, err := newInterfaceConfigurator(ovsDatapathType, isOvsHardwareOffloadEnabled, disableTXChecksumOffload)
	if err != nil {
		return nil, err
	}
	pc := &podConfigurator{
		ovsBridgeClient:   ovsBridgeClient,
		ofClient:          ofClient,
		routeClient:       routeClient,
		ifaceStore:        ifaceStore,
		gatewayMAC:        gatewayMAC,
		ifConfigurator:    ifConfigurator,
		podUpdateNotifier: podUpdateNotifier,
		kubeClient:        kubeClient,
		containerAccess:   containerAccess,
	}
	if podInformer != nil {
		pc.podLister = v1.NewPodLister(podInformer.GetIndexer())
		pc.podListerSynced = podInformer.HasSynced
	}
	pc.initPolicyEventRecorder()
	// Initiate the PortStatus message listener. This function is a no-op except on Windows.
	pc.initPortStatusMonitor(podInformer)
	return pc, nil
}

func parseContainerIPs(ipcs []*current.IPConfig) ([]net.IP, error) {
	var ips []net.IP
	for _, ipc := range ipcs {
		ips = append(ips, ipc.Address.IP)
	}
	if len(ips) > 0 {
		return ips, nil
	}
	return nil, fmt.Errorf("failed to find a valid IP address")
}

func buildContainerConfig(
	interfaceName, containerID, podName, podNamespace, netNS string,
	containerIface *current.Interface,
	ips []*current.IPConfig,
	vlanID uint16) *interfacestore.InterfaceConfig {
	// A secondary interface can be created without IPs. Ignore the IP parsing error here.
	containerIPs, _ := parseContainerIPs(ips)
	// containerIface.Mac should be a valid MAC string, otherwise it should throw error before
	containerMAC, _ := net.ParseMAC(containerIface.Mac)
	return interfacestore.NewContainerInterface(
		interfaceName,
		containerID,
		podName,
		podNamespace,
		containerIface.Name,
		netNS,
		containerMAC,
		containerIPs,
		vlanID)
}

// BuildOVSPortExternalIDs parses OVS port external_ids from InterfaceConfig.
// external_ids are used to compare and sync container interface configuration.
func BuildOVSPortExternalIDs(containerConfig *interfacestore.InterfaceConfig) map[string]string {
	externalIDs := make(map[string]string)
	externalIDs[interfacestore.AntreaInterfaceTypeKey] = interfacestore.AntreaContainer
	externalIDs[ovsExternalIDMAC] = containerConfig.MAC.String()
	externalIDs[ovsExternalIDContainerID] = containerConfig.ContainerID
	externalIDs[ovsExternalIDIP] = getContainerIPsString(containerConfig.IPs)
	externalIDs[ovsExternalIDPodName] = containerConfig.PodName
	externalIDs[ovsExternalIDPodNamespace] = containerConfig.PodNamespace
	if containerConfig.IFDev != defaultIFDevName {
		// Save interface name for a secondary interface.
		externalIDs[ovsExternalIDIFDev] = containerConfig.IFDev
	}
	// Save NetNS which is needed for secondary interface creation.
	externalIDs[ovsExternalIDNetNS] = containerConfig.NetNS
	if containerConfig.NetworkPending {
		externalIDs[ovsExternalIDNetworkPending] = "true"
	}
	return externalIDs
}

func getContainerIPsString(ips []net.IP) string {
	var containerIPs []string
	for _, ip := range ips {
		containerIPs = append(containerIPs, ip.String())
	}
	return strings.Join(containerIPs, ",")
}

// ParseOVSPortInterfaceConfig reads the Pod properties saved in the OVS port
// external_ids, initializes and returns an InterfaceConfig struct.
// nil will be returned, if the OVS port does not have external IDs or it is
// not created for a Pod interface.
func ParseOVSPortInterfaceConfig(portData *ovsconfig.OVSPortData, portConfig *interfacestore.OVSPortConfig) *interfacestore.InterfaceConfig {
	if portData.ExternalIDs == nil {
		klog.V(2).InfoS("OVS port has no external_ids", "port", portData.Name)
		return nil
	}

	containerID, found := portData.ExternalIDs[ovsExternalIDContainerID]
	if !found {
		klog.V(2).InfoS("OVS port has no containerID in external_ids", "port", portData.Name)
		return nil
	}

	var containerIPs []net.IP
	// A secondary interface may not have an IP assigned.
	if portData.ExternalIDs[ovsExternalIDIP] != "" {
		containerIPStrs := strings.Split(portData.ExternalIDs[ovsExternalIDIP], ",")
		for _, ipStr := range containerIPStrs {
			containerIPs = append(containerIPs, net.ParseIP(ipStr))
		}
	}

	containerMAC, err := net.ParseMAC(portData.ExternalIDs[ovsExternalIDMAC])
	if err != nil {
		klog.ErrorS(err, "Failed to parse MAC address from OVS external config")
	}
	podName := portData.ExternalIDs[ovsExternalIDPodName]
	podNamespace := portData.ExternalIDs[ovsExternalIDPodNamespace]
	ifDev := portData.ExternalIDs[ovsExternalIDIFDev]
	netNS := portData.ExternalIDs[ovsExternalIDNetNS]

	interfaceConfig := interfacestore.NewContainerInterface(
		portData.Name,
		containerID,
		podName,
		podNamespace,
		ifDev,
		netNS,
		containerMAC,
		containerIPs,
		portData.VLANID)
	interfaceConfig.OVSPortConfig = portConfig
	interfaceConfig.NetworkPending = portData.ExternalIDs[ovsExternalIDNetworkPending] == "true"
	return interfaceConfig
}

func (pc *podConfigurator) configureInterfacesCommon(
	podName, podNamespace, containerID, containerNetNS string,
	containerIFDev string, mtu int, sriovVFDeviceID string,
	result *ipam.IPAMResult, containerAccess *containerAccessArbitrator, mac net.HardwareAddr) error {
	err := pc.ifConfigurator.configureContainerLink(
		podName, podNamespace, containerID, containerNetNS,
		containerIFDev, mtu, sriovVFDeviceID, "", &result.Result, containerAccess, mac)
	if err != nil {
		return err
	}

	hostIface := result.Interfaces[0]
	containerIface := result.Interfaces[1]
	// Delete veth pair if any failure occurs in later manipulation.
	success := false
	defer func() {
		if !success {
			_ = pc.ifConfigurator.removeContainerLink(containerID, hostIface.Name)
		}
	}()

	var containerConfig *interfacestore.InterfaceConfig
	if containerConfig, err = pc.connectInterfaceToOVS(podName, podNamespace, containerID, containerNetNS,
		hostIface, containerIface, result.IPs, result.VLANID, containerAccess); err != nil {
		return fmt.Errorf("failed to connect to ovs for container %s: %v", containerID, err)
	}
	defer func() {
		if !success {
			_ = pc.disconnectInterfaceFromOVS(containerConfig)
		}
	}()

	// Not needed for a secondary network interface.
	if !pc.isSecondaryNetwork {
		if err := pc.routeClient.AddLocalAntreaFlexibleIPAMPodRule(containerConfig.IPs); err != nil {
			return err
		}
	}

	// Note that the IP address should be advertised after Pod OpenFlow entries are installed, otherwise the packet might
	// be dropped by OVS.
	if err := pc.ifConfigurator.advertiseContainerAddr(containerNetNS, containerIface.Name, &result.Result); err != nil {
		// Do not return an error and fail the interface creation.
		klog.ErrorS(err, "Failed to advertise IP address for container", "container", containerID)
	}

	// Mark the manipulation as success to cancel deferred operations.
	success = true
	klog.InfoS("Configured container interface", "Pod", klog.KRef(podNamespace, podName),
		"container", containerID, "interface", containerIface.Name, "hostInterface", hostIface.Name)
	return nil
}

func (pc *podConfigurator) createOVSPort(ovsPortName string, ovsAttachInfo map[string]string, vlanID uint16) (string, error) {
	var portUUID string
	var err error

	if vlanID == 0 {
		portUUID, err = pc.ovsBridgeClient.CreatePort(ovsPortName, ovsPortName, ovsAttachInfo)
	} else {
		portUUID, err = pc.ovsBridgeClient.CreateAccessPort(ovsPortName, ovsPortName, ovsAttachInfo, vlanID)
	}
	if err != nil {
		klog.Errorf("Failed to add OVS port %s, remove from local cache: %v", ovsPortName, err)
		return "", err
	}
	return portUUID, nil
}

func (pc *podConfigurator) removeInterfaces(containerID string) error {
	containerConfig, found := pc.ifaceStore.GetContainerInterface(containerID)
	if !found {
		klog.V(2).InfoS("Did not find the port for container in local cache", "container", containerID)
		return nil
	}

	// Deleting veth devices and OVS port must be called after Openflows are uninstalled.
	// Otherwise there could be a race condition:
	// 1. Pod A's ofport was released
	// 2. Pod B got the ofport released above
	// 3. Flows for Pod B were installed
	// 4. Flows for Pod A were uninstalled
	// Because Pod A and Pod B had same ofport, they had overlapping flows, e.g. the
	// classifier flow in table 0 which has only in_port as the match condition, then
	// step 4 can remove flows owned by Pod B by mistake.
	// Note that deleting the interface attached to an OVS port can release the ofport.
	if err := pc.disconnectInterfaceFromOVS(containerConfig); err != nil {
		return err
	}

	if err := pc.ifConfigurator.removeContainerLink(containerID, containerConfig.InterfaceName); err != nil {
		return err
	}

	if err := pc.routeClient.DeleteLocalAntreaFlexibleIPAMPodRule(containerConfig.IPs); err != nil {
		return err
	}

	return nil
}

func (pc *podConfigurator) checkInterfaces(
	containerID, containerNetNS string,
	containerIface *current.Interface,
	prevResult *current.Result, sriovVFDeviceID string) error {
	if link, err := pc.ifConfigurator.checkContainerInterface(
		containerNetNS,
		containerID,
		containerIface,
		prevResult.IPs,
		prevResult.Routes,
		sriovVFDeviceID); err != nil {
		return err
	} else if err := pc.checkHostInterface(
		containerID,
		containerIface,
		link,
		prevResult.IPs,
		prevResult.Interfaces,
		sriovVFDeviceID); err != nil {
		return err
	}
	return nil
}

func (pc *podConfigurator) checkHostInterface(
	containerID string,
	containerIntf *current.Interface,
	containerIfKind interface{},
	containerIPs []*current.IPConfig,
	interfaces []*current.Interface,
	sriovVFDeviceID string,
) error {
	var ifname string
	if sriovVFDeviceID != "" {
		vfRep, errlink := pc.ifConfigurator.validateVFRepInterface(sriovVFDeviceID)
		if errlink != nil {
			klog.Errorf("Failed to check container %s interface on the host: %v",
				containerID, errlink)
			return errlink
		}
		ifname = vfRep
	} else {
		containerVeth := containerIfKind.(*vethPair)
		hostVeth, errlink := pc.ifConfigurator.validateContainerPeerInterface(interfaces, containerVeth)
		if errlink != nil {
			klog.Errorf("Failed to check container %s interface on the host: %v",
				containerID, errlink)
			return errlink
		}
		ifname = hostVeth.name
	}
	if err := pc.validateOVSInterfaceConfig(containerID, containerIntf.Mac, containerIPs); err != nil {
		klog.Errorf("Failed to check host link %s for container %s attaching status on ovs. err: %v",
			ifname, containerID, err)
		return err
	}
	return nil
}

func (pc *podConfigurator) validateOVSInterfaceConfig(containerID string, containerMAC string, ips []*current.IPConfig) error {
	if containerConfig, found := pc.ifaceStore.GetContainerInterface(containerID); found {
		if containerConfig.MAC.String() != containerMAC {
			return fmt.Errorf("interface MAC %s does not match container %s MAC",
				containerConfig.MAC.String(), containerID)
		}

		for _, ipc := range ips {
			if ipc.Address.IP.To4() != nil {
				ipv4Addr := util.GetIPv4Addr(containerConfig.IPs)
				if ipv4Addr != nil && ipv4Addr.Equal(ipc.Address.IP) {
					return nil
				}
			}
		}
		return fmt.Errorf("interface IP %s does not match container %s IP",
			getContainerIPsString(containerConfig.IPs), containerID)
	}
	return fmt.Errorf("container %s interface not found from local cache", containerID)
}

func parsePrevResult(conf *types.NetworkConfig) error {
	if conf.RawPrevResult == nil {
		return nil
	}

	resultBytes, err := json.Marshal(conf.RawPrevResult)
	if err != nil {
		return fmt.Errorf("could not serialize prevResult: %v", err)
	}
	conf.RawPrevResult = nil
	conf.PrevResult, err = version.NewResult(conf.CNIVersion, resultBytes)
	if err != nil {
		return fmt.Errorf("could not parse prevResult: %v", err)
	}
	return nil
}

func (pc *podConfigurator) reconcile(pods []corev1.Pod, containerAccess *containerAccessArbitrator, podNetworkWait, flowRestoreCompleteWait *wait.Group) error {
	// desiredPods is the set of Pods that should be present, based on the
	// current list of Pods got from the Kubernetes API.
	desiredPods := sets.New[string]()
	// ipsInUse is the set of IPs which must not be released by IPAM garbage collection: the union
	// of the IPs reported in the status of the Pods scheduled to this Node and the IPs assigned to
	// the Pod interfaces which are not deleted as part of reconciliation.
	//
	// Pod IPs are reported to the K8s API asynchronously by kubelet, *after* the CNI ADD has returned,
	// so an agent restart in that window yields a running Pod with an empty Status.PodIPs even though
	// its IP is already reserved by host-local. The interface store is restored from OVSDB and does not
	// have this delay, so including it guarantees that we never release an IP claimed by a live local
	// Pod interface, which host-local could then assign to a second Pod.
	//
	// The interface store only adds reasons to keep an IP: candidate IPs still come exclusively from the
	// host-local data (one file per allocated IP), so an IP which is in neither the Pod statuses nor the
	// interface store - e.g. because of an Antrea bug - is still released. Erring on the side of keeping
	// an IP is the right trade-off, as an IP kept while no longer in use is reclaimed by a later CNI DEL
	// or agent restart, while an IP released while in-use causes 2 Pods to share an IP until an operator
	// intervenes.
	ipsInUse := sets.New[string]()
	// knownInterfaces is the list of interfaces currently in the local cache.
	knownInterfaces := pc.ifaceStore.GetInterfacesByType(interfacestore.ContainerInterface)

	var podWg sync.WaitGroup

	for _, pod := range pods {
		desiredPods.Insert(k8s.NamespacedName(pod.Namespace, pod.Name))
		for _, podIP := range pod.Status.PodIPs {
			ipsInUse.Insert(podIP.IP)
		}
	}

	missingIfConfigs := make([]*interfacestore.InterfaceConfig, 0)
	var pendingIfConfigs []*interfacestore.InterfaceConfig
	for _, containerConfig := range knownInterfaces {
		namespace := containerConfig.PodNamespace
		name := containerConfig.PodName
		namespacedName := k8s.NamespacedName(namespace, name)

		// retainIPs adds the IPs assigned to the interface to ipsInUse, so that they are not
		// released by IPAM garbage collection. We log these IPs at the Info level, along with
		// the provided reason, as it is useful information when troubleshooting IPAM issues.
		retainIPs := func(reason string) {
			for _, ip := range containerConfig.IPs {
				ipStr := ip.String()
				if ipsInUse.Has(ipStr) {
					continue
				}
				klog.InfoS("Excluding IP from IPAM garbage collection", "reason", reason, "IP", ipStr, "Pod", klog.KRef(namespace, name), "container", containerConfig.ContainerID)
				ipsInUse.Insert(ipStr)
			}
		}

		// Find the OVS ports corresponding to Pods which no longer exist. This includes the case that the Pod using the
		// Namespaced name constructed from OVSDB does not exist in kube-apiserver, and the case that a Pod with the
		// same Namespaced name exists in kube-apiserver but the host interface is disconnected.
		// Note: a Pod's host interface is generated by both Pod name and the sandbox container ID, so the new Pod with
		// the same name would have a different host interface associated to it.
		if !desiredPods.Has(namespacedName) || pc.isInterfaceInvalid(containerConfig) {
			klog.V(4).InfoS("Deleting interface", "Pod", klog.KRef(namespace, name), "iface", containerConfig.InterfaceName)
			// This code is executed synchronously as part of cniServer.Initialize and prior to the call to cniServer.Run.
			// As a result, concurrent calls to CNI ADD / DEL are not possible.
			if err := pc.removeInterfaces(containerConfig.ContainerID); err != nil {
				klog.ErrorS(err, "Failed to delete interface", "Pod", klog.KRef(namespace, name), "iface", containerConfig.InterfaceName)
				// The OVS port may still be present, so we conservatively choose not to
				// reclaim the IPs assigned to the interface. They will be reclaimed during
				// a future reconciliation, once the interface is no longer in the
				// interface store.
				retainIPs("Interface could not be deleted")
			}
			continue
		}

		// The interface matches an existing Pod, hence the IPs assigned to it are in use and must be
		// preserved by IPAM garbage collection. An IP missing from the Pod status is not necessarily
		// an error: this is expected for a Pod whose IP has not been reported to the K8s API yet.
		retainIPs("IP is assigned to a local Pod interface but is missing from the Pod status")

		// This should only happen on Windows Nodes because if this condition (OFPort is -1) is satisfied on Linux,
		// the call to isInterfaceInvalid above will return true and the interface will be removed, and this code will
		// not be executed. On Windows, an OVS port may be created without connecting to the host interface when agent
		// is down, so OVS has no chance to allocate a valid OpenFlow port to the interface.
		if containerConfig.OFPort == -1 {
			missingIfConfigs = append(missingIfConfigs, containerConfig)
			continue
		}
		// This should also only happen on Windows Nodes, where the network of a new Pod is enabled
		// after CNI ADD, once its NetworkPolicies are realized: the Pod was still waiting for them
		// when antrea-agent stopped. Its network must not be enabled before they are realized.
		if containerConfig.NetworkPending {
			pendingIfConfigs = append(pendingIfConfigs, containerConfig)
			continue
		}

		podWg.Add(1)
		go func(containerID, pod, namespace string) {
			defer podWg.Done()
			// Do not install Pod flows until all preconditions are met.
			podNetworkWait.Wait()
			// To avoid race condition with CNIServer CNI event handlers.
			containerAccess.lockContainer(containerID)
			defer containerAccess.unlockContainer(containerID)

			containerConfig, exists := pc.ifaceStore.GetContainerInterface(containerID)
			if !exists {
				klog.InfoS("The container interface had been deleted, skip installing flows for Pod", "Pod", klog.KRef(namespace, name), "containerID", containerID)
				return
			}
			// This interface matches an existing Pod.
			// We rely on the interface cache / store - which is initialized from the persistent
			// OVSDB - to map the Pod to its interface configuration. The interface
			// configuration includes the parameters we need to replay the flows.
			klog.InfoS("Syncing Pod interface", "Pod", klog.KRef(namespace, name), "iface", containerConfig.InterfaceName)
			if err := pc.ofClient.InstallPodFlows(
				containerConfig.InterfaceName,
				containerConfig.IPs,
				containerConfig.MAC,
				uint32(containerConfig.OFPort),
				containerConfig.VLANID,
				nil,
			); err != nil {
				klog.ErrorS(err, "Error when re-installing flows for Pod", "Pod", klog.KRef(namespace, name))
			}
		}(containerConfig.ContainerID, name, namespace)
	}
	go func() {
		defer flowRestoreCompleteWait.Done()
		podWg.Wait()
	}()
	if len(missingIfConfigs) > 0 {
		pc.reconcileMissingPods(missingIfConfigs, containerAccess)
	}
	if len(pendingIfConfigs) > 0 {
		pc.reconcilePendingPods(pendingIfConfigs)
	}

	// clean-up IPs that may still be allocated
	klog.V(4).InfoS("Running IPAM garbage collection for unused Pod IPs")
	if err := garbageCollectContainerIPs(AntreaCNIType, ipsInUse); err != nil {
		klog.ErrorS(err, "Error when garbage collecting previously-allocated IPs")
	}

	return nil
}

// disconnectInterfaceFromOVS disconnects an existing interface from ovs br-int.
func (pc *podConfigurator) disconnectInterfaceFromOVS(containerConfig *interfacestore.InterfaceConfig) error {
	containerID := containerConfig.ContainerID
	klog.V(2).InfoS("Deleting Openflow entries for container", "container", containerID)
	if !pc.isSecondaryNetwork {
		if err := pc.ofClient.UninstallPodFlows(containerConfig.InterfaceName); err != nil {
			return fmt.Errorf("failed to delete Openflow entries for container %s: %v", containerID, err)
			// We should not delete OVS port if Pod flows deletion fails, otherwise
			// it is possible a new Pod will reuse the reclaimed ofport number, and
			// the OVS flows added for the new Pod can conflict with the stale
			// flows of the deleted Pod.
		}
	}

	// TODO: handle error and introduce garbage collection for failure on deletion
	if err := pc.ovsBridgeClient.DeletePort(containerConfig.PortUUID); err != nil {
		return fmt.Errorf("failed to delete OVS port for container %s interface %s: %v", containerID, containerConfig.InterfaceName, err)
	}

	// Remove container configuration from cache.
	pc.ifaceStore.DeleteInterface(containerConfig)
	if !pc.isSecondaryNetwork {
		event := agenttypes.PodUpdate{
			PodName:      containerConfig.PodName,
			PodNamespace: containerConfig.PodNamespace,
			ContainerID:  containerConfig.ContainerID,
			IsAdd:        false,
		}
		pc.podUpdateNotifier.Notify(event)
	}
	klog.InfoS("Deleted container OVS port", "container", containerID, "interface", containerConfig.InterfaceName)
	return nil
}

// connectInterceptedInterface connects intercepted interface to ovs br-int.
func (pc *podConfigurator) connectInterceptedInterface(
	podName string,
	podNamespace string,
	containerID string,
	containerNetNS string,
	containerIFDev string,
	containerIPs []*current.IPConfig,
	containerAccess *containerAccessArbitrator,
) error {
	sandbox, err := getNSPath(containerNetNS)
	if err != nil {
		return err
	}
	containerIface, hostIface, err := pc.ifConfigurator.getInterceptedInterfaces(sandbox, containerNetNS, containerIFDev)
	if err != nil {
		return err
	}
	if err = pc.routeClient.MigrateRoutesToGw(hostIface.Name); err != nil {
		return fmt.Errorf("connectInterceptedInterface failed to migrate: %w", err)
	}
	_, err = pc.connectInterfaceToOVS(podName, podNamespace, containerID, containerNetNS,
		hostIface, containerIface, containerIPs, 0, containerAccess)
	return err
}

// disconnectInterceptedInterface disconnects intercepted interface from ovs br-int.
func (pc *podConfigurator) disconnectInterceptedInterface(podName, podNamespace, containerID string) error {
	containerConfig, found := pc.ifaceStore.GetContainerInterface(containerID)
	if !found {
		klog.V(2).InfoS("Did not find the port for container in local cache", "container", containerID)
		return nil
	}
	for _, ip := range containerConfig.IPs {
		ipNet := util.NewIPNet(ip)
		if err := pc.routeClient.UnMigrateRoutesFromGw(ipNet, ""); err != nil {
			return fmt.Errorf("connectInterceptedInterface failed to migrate: %w", err)
		}
	}
	return pc.disconnectInterfaceFromOVS(containerConfig)
	// TODO recover pre-connect state? repatch vethpair to original bridge etc ?? to make first CNI happy??
}

func (pc *podConfigurator) processNextWorkItem() bool {
	key, quit := pc.unreadyPortQueue.Get()
	if quit {
		return false
	}
	defer pc.unreadyPortQueue.Done(key)

	if err := pc.updateUnreadyPod(key); err != nil {
		klog.ErrorS(err, "Failed install OpenFlow entries for OVS port interface", "name", key)
		// Put the item back on the workqueue to handle any transient errors.
		pc.unreadyPortQueue.AddAfter(key, retryInterval)
	}
	return true
}

func (pc *podConfigurator) updateUnreadyPod(ovsPort string) error {
	ifConfig, found := pc.ifaceStore.GetInterfaceByName(ovsPort)
	if !found {
		klog.InfoS("Interface config is not found, skip processing the port", "name", ovsPort)
		return nil
	}

	pc.containerAccess.lockContainer(ifConfig.ContainerID)
	defer pc.containerAccess.unlockContainer(ifConfig.ContainerID)
	// Get the InterfaceConfig again after the lock to avoid race conditions.
	ifConfig, found = pc.ifaceStore.GetInterfaceByName(ovsPort)
	if !found {
		klog.InfoS("Interface config is not found, skip processing the port", "name", ovsPort)
		return nil
	}

	if ifConfig.OFPort == 0 {
		// Add Pod not-ready event if the pod flows are not successfully installed, and the OpenFlow port is not allocated.
		// Returns error so that we can have a retry after 5s.
		pc.recordPodEvent(ifConfig, false)
		return fmt.Errorf("pod's OpenFlow port is not ready yet")
	}

	// Do not enable the network of a new Pod until the NetworkPolicies that apply to the Pod have
	// been realized. The Pod's containers may be running already, as the CNI Add request has
	// completed, but they have no connectivity until the Pod's OpenFlow entries are installed.
	// The check does not block, so that a Pod waiting for its NetworkPolicies does not hold up
	// the other Pods: the port is processed again once they may have been realized, and the
	// state of the wait is kept in between.
	if ifConfig.NetworkPending && pc.podPolicyWaiter != nil {
		waited, err := pc.podPolicyWaiter.CheckPodPolicyRealization(ifConfig.PodNamespace, ifConfig.PodName,
			pc.getPodUID(ifConfig.PodNamespace, ifConfig.PodName), ifConfig.ContainerID, func() {
				pc.unreadyPortQueue.Add(ovsPort)
			})
		if err != nil {
			// The first check for a new Pod normally fails, as it only starts fetching and
			// realizing the NetworkPolicies of the Pod. As on Linux, where CNI ADD waits for
			// podPolicyRealizationTimeout, the Pod is only reported as stuck after that. Until
			// then, the port is processed again when the NetworkPolicies may have been realized,
			// or when the timeout expires, whichever comes first.
			if waited < podPolicyRealizationTimeout {
				klog.V(2).InfoS("NetworkPolicies of the Pod are not realized yet", "Pod", klog.KRef(ifConfig.PodNamespace, ifConfig.PodName),
					"port", ovsPort, "reason", err)
				pc.unreadyPortQueue.AddAfter(ovsPort, podPolicyRealizationTimeout-waited)
				return nil
			}
			pc.recordPodPolicyNotRealizedEvent(ifConfig.PodNamespace, ifConfig.PodName, err)
			return fmt.Errorf("NetworkPolicies of the Pod are not realized after %v: %w", waited.Truncate(time.Second), err)
		}
	}

	// Install OpenFlow entries for the Pod.
	klog.V(2).InfoS("Setting up Openflow entries for OVS port", "port", ovsPort)
	if err := pc.ofClient.InstallPodFlows(ovsPort, ifConfig.IPs, ifConfig.MAC, uint32(ifConfig.OFPort), ifConfig.VLANID, nil); err != nil {
		// Add Pod not-ready event if the pod flows installation fails.
		// Returns error so that we can have a retry after 5s.
		pc.recordPodEvent(ifConfig, false)
		return fmt.Errorf("failed to add Openflow entries for OVS port %s: %v", ovsPort, err)
	}
	if ifConfig.NetworkPending {
		if err := pc.clearNetworkPending(ifConfig); err != nil {
			// The Pod's network is enabled, but it would not be enabled again after a
			// restart of antrea-agent before the NetworkPolicies of the Pod are realized.
			return fmt.Errorf("failed to record that the network of the Pod is enabled for OVS port %s: %w", ovsPort, err)
		}
	}

	// Notify the Pod update event to required components.
	event := agenttypes.PodUpdate{
		PodName:      ifConfig.PodName,
		PodNamespace: ifConfig.PodNamespace,
		IsAdd:        true,
		ContainerID:  ifConfig.ContainerID,
	}
	pc.podUpdateNotifier.Notify(event)

	pc.recordPodEvent(ifConfig, true)
	return nil
}

func (pc *podConfigurator) recordPodEvent(ifConfig *interfacestore.InterfaceConfig, installed bool) {
	pod, err := pc.podLister.Pods(ifConfig.PodNamespace).Get(ifConfig.PodName)
	if err != nil {
		klog.InfoS("Unable to get Pod, skip recording Pod event", "Pod", klog.KRef(ifConfig.PodNamespace, ifConfig.PodName))
		return
	}

	if installed {
		// Add normal event to record Pod network is ready.
		pc.recorder.Eventf(pod, nil, corev1.EventTypeNormal, "NetworkReady", "NetworkConfiguration", "Installed Pod network forwarding rules")
		return
	}

	pc.recorder.Eventf(pod, nil, corev1.EventTypeWarning, "NetworkNotReady", "NetworkConfiguration", "Pod network forwarding rules not installed")
}

// clearNetworkPending records, in the external IDs of the OVS port and in the interface store, that
// the network of the Pod has been enabled.
func (pc *podConfigurator) clearNetworkPending(ifConfig *interfacestore.InterfaceConfig) error {
	externalIDs, err := pc.ovsBridgeClient.GetPortExternalIDs(ifConfig.InterfaceName)
	if err != nil {
		return err
	}
	if _, ok := externalIDs[ovsExternalIDNetworkPending]; ok {
		delete(externalIDs, ovsExternalIDNetworkPending)
		if err := pc.ovsBridgeClient.SetPortExternalIDs(ifConfig.InterfaceName, externalIDs); err != nil {
			return err
		}
	}
	newIfConfig := ifConfig.DeepCopy()
	newIfConfig.NetworkPending = false
	pc.ifaceStore.UpdateInterface(newIfConfig)
	return nil
}

// getPodUID returns the UID of the given Pod, or an empty string if the Pod is not found in the
// local Pod informer, which may not have received the Pod yet.
func (pc *podConfigurator) getPodUID(namespace, name string) k8stypes.UID {
	if pc.podLister == nil {
		return ""
	}
	pod, err := pc.podLister.Pods(namespace).Get(name)
	if err != nil {
		return ""
	}
	return pod.UID
}

// recordPodPolicyNotRealizedEvent records an event to report that the Pod's network cannot be
// enabled, because the NetworkPolicies that apply to the Pod are not realized yet.
func (pc *podConfigurator) recordPodPolicyNotRealizedEvent(namespace, name string, reason error) {
	if pc.policyEventRecorder == nil || pc.podLister == nil {
		return
	}
	pod, err := pc.podLister.Pods(namespace).Get(name)
	if err != nil {
		klog.InfoS("Unable to get Pod, skip recording Pod event", "Pod", klog.KRef(namespace, name))
		return
	}
	pc.policyEventRecorder.Eventf(pod, corev1.EventTypeWarning, "NetworkPolicyNotRealized",
		"Pod network not enabled because the NetworkPolicies of the Pod are not realized: %v", reason)
}

// initPolicyEventRecorder creates policyEventBroadcaster and policyEventRecorder, which record events
// with the Node name as source host. It does nothing if there is no K8s client.
func (pc *podConfigurator) initPolicyEventRecorder() {
	if pc.kubeClient == nil {
		return
	}
	eventSource := corev1.EventSource{Component: "AntreaPodConfigurator"}
	if nodeName, err := env.GetNodeName(); err != nil {
		klog.ErrorS(err, "Failed to get Node name, recording Pod events without it")
	} else {
		eventSource.Host = nodeName
	}
	pc.policyEventBroadcaster = record.NewBroadcaster()
	pc.policyEventRecorder = pc.policyEventBroadcaster.NewRecorder(scheme.Scheme, eventSource)
}

// startPolicyEventRecording starts sending the events of policyEventRecorder to the K8s API, and
// returns a function that stops it.
func (pc *podConfigurator) startPolicyEventRecording() func() {
	if pc.policyEventBroadcaster == nil {
		return func() {}
	}
	pc.policyEventBroadcaster.StartStructuredLogging(0)
	pc.policyEventBroadcaster.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: pc.kubeClient.CoreV1().Events("")})
	return pc.policyEventBroadcaster.Shutdown
}

func (pc *podConfigurator) processPortStatusMessage(status *openflow15.PortStatus) {
	ofPort := status.Desc.PortNo
	state := status.Desc.State
	// Update Pod OpenFlow entries only after the OpenFlow port state is live or down.
	// Accepting Port state "openflow15.PS_LINK_DOWN" is a workaround for Windows OVS issue https://github.com/openvswitch/ovs-issues/issues/351.
	// In which OVS does not correctly implement function netdev_windows_update_flags, so OVS doesn't update ifp_flags
	// after a new OpenFlow port is successfully installed. Since this OVS issue doesn't have side impact on datapath
	// packets forwarding, antrea-agent will ignore the bad state to ensure the Pod's OpenFlow entries are installed as
	// long as the port number is allocated.
	if state != openflow15.PS_LIVE && state != openflow15.PS_LINK_DOWN {
		klog.InfoS("Ignoring the OVS port status message with undesired state", "ofPort", ofPort, "state", state)
		return
	}

	if ofPort == 0 {
		klog.InfoS("Ignoring the OVS port status message with undesired port number", "ofPort", ofPort, "state", state)
		return
	}

	ovsPort := string(bytes.Trim(status.Desc.Name, "\x00"))
	klog.InfoS("Processing OVS port status message", "ovsPort", ovsPort, "ofPort", ofPort, "state", state)

	ifConfig, found := pc.ifaceStore.GetInterfaceByName(ovsPort)
	if !found {
		klog.InfoS("Interface config is not found", "ovsPort", ovsPort)
		return
	}

	func() {
		pc.containerAccess.lockContainer(ifConfig.ContainerID)
		defer pc.containerAccess.unlockContainer(ifConfig.ContainerID)
		// Get the InterfaceConfig again after the lock to avoid race conditions.
		ifConfig, found = pc.ifaceStore.GetInterfaceByName(ovsPort)
		if !found {
			klog.InfoS("Interface config is not found", "ovsPort", ovsPort)
			return
		}
		// Update interface config with the ofPort.
		newIfConfig := ifConfig.DeepCopy()
		newIfConfig.OVSPortConfig.OFPort = int32(ofPort)
		pc.ifaceStore.UpdateInterface(newIfConfig)
	}()

	pc.unreadyPortQueue.Add(ovsPort)
}
