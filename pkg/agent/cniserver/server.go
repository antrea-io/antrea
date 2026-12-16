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
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	cnitypes "github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/cni/pkg/version"
	"github.com/containernetworking/plugins/pkg/ip"
	"google.golang.org/grpc"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	clientset "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/cniserver/ipam"
	"antrea.io/antrea/v2/pkg/agent/cniserver/types"
	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/route"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/agent/util"
	cnipb "antrea.io/antrea/v2/pkg/apis/cni/v1beta1"
	"antrea.io/antrea/v2/pkg/cni"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	"antrea.io/antrea/v2/pkg/util/channel"
	"antrea.io/antrea/v2/pkg/util/wait"
)

const (
	AntreaCNIType = "antrea"

	// networkReadyTimeout is the maximum time the CNI server will wait for network ready when processing CNI Add
	// requests. If timeout occurs, tryAgainLaterResponse will be returned.
	// The default runtime request timeout of kubelet is 2 minutes.
	// https://github.com/kubernetes/kubernetes/blob/v1.19.3/staging/src/k8s.io/kubelet/config/v1beta1/types.go#L451
	// networkReadyTimeout is set to a shorter time so it returns a clear message to the runtime.
	networkReadyTimeout = 30 * time.Second
	// podPolicyRealizationTimeout is the maximum time the CNI server will wait for the
	// NetworkPolicies that apply to a Pod to be realized when processing CNI Add requests. If
	// timeout occurs, an error is returned, the Pod network configuration is rolled back, and the
	// runtime retries later. Like networkReadyTimeout, it is shorter than the runtime request
	// timeout of kubelet, so that a clear message is returned to the runtime. On Windows, where
	// CNI Add does not wait, it is how long a Pod waits before it is reported as stuck.
	podPolicyRealizationTimeout = 30 * time.Second
)

// PodPolicyRealizationWaiter waits for the NetworkPolicies that apply to a Pod to be realized.
type PodPolicyRealizationWaiter interface {
	// WaitForPodPoliciesReceived blocks until antrea-agent has received the NetworkPolicies
	// that antrea-controller reports for the Pod, or until ctx is done, in which case it
	// returns an error describing what the Pod is waiting for. It does not depend on the Pod
	// interface owned by the given container, which does not have to be created yet. Once it
	// has succeeded, either WaitForPodPolicyRealization or ForgetPodPolicyWait must be called.
	// podUID can be empty if the Pod's UID is unknown.
	WaitForPodPoliciesReceived(ctx context.Context, podNamespace, podName string, podUID k8stypes.UID, containerID string) error
	// WaitForPodPolicyRealization blocks until the NetworkPolicies that apply to the Pod
	// interface owned by the given container have been realized, or until ctx is done, in which
	// case it returns an error describing what the Pod is waiting for. podUID can be empty if
	// the Pod's UID is unknown.
	WaitForPodPolicyRealization(ctx context.Context, podNamespace, podName string, podUID k8stypes.UID, containerID string) error
	// CheckPodPolicyRealization is the non-blocking version of WaitForPodPolicyRealization. If
	// the NetworkPolicies have not been realized, it returns an error describing what the Pod is
	// waiting for, along with how long the Pod has been waiting, and calls onRealized once, from
	// another goroutine, when they may have been realized.
	CheckPodPolicyRealization(podNamespace, podName string, podUID k8stypes.UID, containerID string, onRealized func()) (time.Duration, error)
	// ForgetPodPolicyWait stops tracking the Pod interface owned by the given container, for
	// which WaitForPodPoliciesReceived has succeeded, when the CNI Add request gives up on it,
	// whether or not the interface has been created.
	ForgetPodPolicyWait(containerID string)
}

// containerAccessArbitrator is used to ensure that concurrent goroutines cannot perform operations
// on the same containerID. Other parts of the code make this assumption (in particular the
// InstallPodFlows / UninstallPodFlows methods of the OpenFlow client, which are invoked
// respectively by CmdAdd and CmdDel). The idea is to simply the locking requirements for the rest
// of the code by ensuring that all the requests for a given container are serialized.
type containerAccessArbitrator struct {
	mutex             sync.Mutex
	cond              *sync.Cond
	busyContainerKeys map[string]bool // used as a set of container keys
}

func newContainerAccessArbitrator() *containerAccessArbitrator {
	arbitrator := &containerAccessArbitrator{
		busyContainerKeys: make(map[string]bool),
	}
	arbitrator.cond = sync.NewCond(&arbitrator.mutex)
	return arbitrator
}

// lockContainer prevents other goroutines from accessing containerKey. If containerKey is already
// locked by another goroutine, this function will block until the container is available. Every
// call to lockContainer must be followed by a call to unlockContainer on the same containerKey.
func (arbitrator *containerAccessArbitrator) lockContainer(containerKey string) {
	arbitrator.cond.L.Lock()
	defer arbitrator.cond.L.Unlock()
	for {
		_, ok := arbitrator.busyContainerKeys[containerKey]
		if !ok {
			break
		}
		arbitrator.cond.Wait()
	}
	arbitrator.busyContainerKeys[containerKey] = true
}

// unlockContainer releases access to containerKey.
func (arbitrator *containerAccessArbitrator) unlockContainer(containerKey string) {
	arbitrator.cond.L.Lock()
	defer arbitrator.cond.L.Unlock()
	delete(arbitrator.busyContainerKeys, containerKey)
	arbitrator.cond.Broadcast()
}

type CNIServer struct {
	// CNIServer must embed UnimplementedCniServer. It is required by the code generated by
	// protoc-gen-go-grpc (although it is possible to opt-out). It technically enables
	// forward-compatibility when new methods are added to the gRPC service but are not
	// implemented yet.
	cnipb.UnimplementedCniServer
	cniSocket          string
	serverVersion      string
	nodeConfig         *config.NodeConfig
	hostProcPathPrefix string
	podInformer        cache.SharedIndexInformer
	kubeClient         clientset.Interface
	containerAccess    *containerAccessArbitrator
	podConfigurator    *podConfigurator
	routeClient        route.Interface
	isChaining         bool
	enableBridgingMode bool
	// Enable AntreaIPAM for secondary networks implemented by other CNIs.
	enableSecondaryNetworkIPAM bool
	cniDeleteChecker           agenttypes.CNIDeleteChecker
	disableTXChecksumOffload   bool
	networkConfig              *config.NetworkConfig
	// podNetworkWait notifies that the network is ready so new Pods can be created. Therefore, CmdAdd waits for it.
	podNetworkWait *wait.Group
	// flowRestoreCompleteWait will be decremented and Pod reconciliation is completed.
	flowRestoreCompleteWait *wait.Group
	// podPolicyWaiter is used to wait for the NetworkPolicies that apply to a new Pod to be
	// realized before enabling the Pod's network. It can be nil.
	podPolicyWaiter PodPolicyRealizationWaiter
}

var supportedCNIVersionSet map[string]bool

type CNIConfig struct {
	*types.NetworkConfig
	// AntreaIPAM for an interface not managed by Antrea CNI.
	secondaryNetworkIPAM bool
	// CniCmdArgs received from the CNI plugin. IPAM data in CniCmdArgs can be updated with the
	// Node's Pod CIDRs for NodeIPAM.
	*cnipb.CniCmdArgs
	// K8s CNI_ARGS passed to the CNI plugin.
	*types.K8sArgs
}

func IsCNIVersionSupported(reqVersion string) bool {
	_, exist := supportedCNIVersionSet[reqVersion]
	return exist
}

// updateResultIfaceConfig processes the result from the IPAM plugin and does the following:
//   - updates the IP configuration for each assigned IP address: this includes computing the
//     gateway (if missing) based on the subnet and setting the interface pointer to the container
//     interface
//   - if there is no default route, add one using the provided default gateway
func updateResultIfaceConfig(result *current.Result, defaultIPv4Gateway net.IP, defaultIPv6Gateway net.IP) {
	for _, ipc := range result.IPs {
		// result.Interfaces[0] is host interface, and result.Interfaces[1] is container interface
		ipc.Interface = current.Int(1)
		if ipc.Gateway == nil {
			ipn := ipc.Address
			netID := ipn.IP.Mask(ipn.Mask)
			ipc.Gateway = ip.NextIP(netID)
		}
	}

	foundV4DefaultRoute := false
	foundV6DefaultRoute := false
	defaultV4RouteDst := "0.0.0.0/0"
	defaultV6RouteDst := "::/0"
	if result.Routes != nil {
		for _, rt := range result.Routes {
			if rt.Dst.String() == defaultV4RouteDst {
				foundV4DefaultRoute = true
			} else if rt.Dst.String() == defaultV6RouteDst {
				foundV6DefaultRoute = true
			}
		}
	} else {
		result.Routes = []*cnitypes.Route{}
	}

	if (!foundV4DefaultRoute) && (defaultIPv4Gateway != nil) {
		_, defaultV4RouteDstNet, _ := net.ParseCIDR(defaultV4RouteDst)
		result.Routes = append(result.Routes, &cnitypes.Route{Dst: *defaultV4RouteDstNet, GW: defaultIPv4Gateway})
	}
	if (!foundV6DefaultRoute) && (defaultIPv6Gateway != nil) {
		_, defaultV6RouteDstNet, _ := net.ParseCIDR(defaultV6RouteDst)
		result.Routes = append(result.Routes, &cnitypes.Route{Dst: *defaultV6RouteDstNet, GW: defaultIPv6Gateway})
	}
}

func resultToResponse(result cnitypes.Result) *cnipb.CniCmdResponse {
	var resultBytes bytes.Buffer
	_ = result.PrintTo(&resultBytes)
	return &cnipb.CniCmdResponse{CniResult: resultBytes.Bytes()}
}

func (s *CNIServer) loadNetworkConfig(request *cnipb.CniCmdRequest) (*CNIConfig, error) {
	cniConfig := CNIConfig{}
	if err := json.Unmarshal(request.CniArgs.NetworkConfiguration, &cniConfig); err != nil {
		return nil, err
	}
	cniConfig.K8sArgs = &types.K8sArgs{}
	if err := cnitypes.LoadArgs(request.CniArgs.Args, cniConfig.K8sArgs); err != nil {
		return nil, err
	}
	if cniConfig.MTU == 0 {
		cniConfig.MTU = s.networkConfig.InterfaceMTU
	}
	cniConfig.CniCmdArgs = request.CniArgs
	klog.V(3).InfoS("Loaded network configuration", "conf", cniConfig)
	return &cniConfig, nil
}

func (s *CNIServer) validateCNIAndIPAMType(cniConfig *CNIConfig) *cnipb.CniCmdResponse {
	var ipamType string
	if cniConfig.IPAM != nil {
		ipamType = cniConfig.IPAM.Type
	}
	if cniConfig.Type == AntreaCNIType {
		if s.isChaining {
			return nil
		}
		if !ipam.IsIPAMTypeValid(ipamType) {
			klog.ErrorS(nil, "Unsupported IPAM type", "type", ipamType)
			return s.unsupportedFieldResponse("ipam/type", ipamType)
		}
		if s.enableBridgingMode {
			// When the bridging mode is enabled, Antrea ignores IPAM type from request.
			cniConfig.IPAM.Type = ipam.AntreaIPAMType

		}
		return nil
	}

	if !s.enableSecondaryNetworkIPAM {
		return s.unsupportedFieldResponse("type", cniConfig.Type)
	}
	if ipamType != ipam.AntreaIPAMType {
		klog.ErrorS(nil, "Unsupported IPAM type", "type", ipamType)
		return s.unsupportedFieldResponse("ipam/type", ipamType)
	}
	// IPAM for an interface not managed by Antrea CNI.
	cniConfig.secondaryNetworkIPAM = true
	return nil
}

func (s *CNIServer) validateRequestMessage(request *cnipb.CniCmdRequest) (*CNIConfig, *cnipb.CniCmdResponse) {
	cniConfig, err := s.loadNetworkConfig(request)
	if err != nil {
		klog.ErrorS(err, "Failed to parse network configuration")
		return nil, s.decodingFailureResponse("network config")
	}

	cniVersion := cniConfig.CNIVersion
	// Check if CNI version in the request is supported
	if !IsCNIVersionSupported(cniVersion) {
		klog.ErrorS(nil, "Unsupported CNI version", "requested", cniVersion, "supported", version.All.SupportedVersions())
		return nil, s.incompatibleCniVersionResponse(cniVersion)
	}

	if resp := s.validateCNIAndIPAMType(cniConfig); resp != nil {
		return nil, resp
	}
	if !s.isChaining && !cniConfig.secondaryNetworkIPAM {
		s.updateLocalIPAMSubnet(cniConfig)
	}
	return cniConfig, nil
}

// updateLocalIPAMSubnet updates CNIConfig.CniCmdArgs with this Node's Pod CIDRs, which will be
// passed to the IPAM driver.
func (s *CNIServer) updateLocalIPAMSubnet(cniConfig *CNIConfig) {
	if (s.nodeConfig.GatewayConfig.IPv4 != nil) && (s.nodeConfig.PodIPv4CIDR != nil) {
		cniConfig.NetworkConfig.IPAM.Ranges = append(cniConfig.NetworkConfig.IPAM.Ranges,
			types.RangeSet{types.Range{Subnet: s.nodeConfig.PodIPv4CIDR.String(), Gateway: s.nodeConfig.GatewayConfig.IPv4.String()}})
	}
	if (s.nodeConfig.GatewayConfig.IPv6 != nil) && (s.nodeConfig.PodIPv6CIDR != nil) {
		cniConfig.NetworkConfig.IPAM.Ranges = append(cniConfig.NetworkConfig.IPAM.Ranges,
			types.RangeSet{types.Range{Subnet: s.nodeConfig.PodIPv6CIDR.String(), Gateway: s.nodeConfig.GatewayConfig.IPv6.String()}})
	}
	cniConfig.NetworkConfiguration, _ = json.Marshal(cniConfig.NetworkConfig)
}

func (s *CNIServer) generateCNIErrorResponse(cniErrorCode cnipb.ErrorCode, cniErrorMsg string) *cnipb.CniCmdResponse {
	return &cnipb.CniCmdResponse{
		Error: &cnipb.Error{
			Code:    cniErrorCode,
			Message: cniErrorMsg,
		},
	}
}

func (s *CNIServer) decodingFailureResponse(what string) *cnipb.CniCmdResponse {
	return s.generateCNIErrorResponse(
		cnipb.ErrorCode_DECODING_FAILURE,
		fmt.Sprintf("Failed to decode %s", what),
	)
}

func (s *CNIServer) incompatibleCniVersionResponse(cniVersion string) *cnipb.CniCmdResponse {
	cniErrorCode := cnipb.ErrorCode_INCOMPATIBLE_CNI_VERSION
	cniErrorMsg := fmt.Sprintf("Unsupported CNI version [%s], supported versions %s", cniVersion, version.All.SupportedVersions())
	return s.generateCNIErrorResponse(cniErrorCode, cniErrorMsg)
}

func (s *CNIServer) unsupportedFieldResponse(key string, value interface{}) *cnipb.CniCmdResponse {
	cniErrorCode := cnipb.ErrorCode_UNSUPPORTED_FIELD
	cniErrorMsg := fmt.Sprintf("Network configuration does not support %s=%v", key, value)
	return s.generateCNIErrorResponse(cniErrorCode, cniErrorMsg)
}

func (s *CNIServer) tryAgainLaterResponse() *cnipb.CniCmdResponse {
	cniErrorCode := cnipb.ErrorCode_TRY_AGAIN_LATER
	cniErrorMsg := "Server is busy, please retry later"
	return s.generateCNIErrorResponse(cniErrorCode, cniErrorMsg)
}

func (s *CNIServer) ipamFailureResponse(err error) *cnipb.CniCmdResponse {
	cniErrorCode := cnipb.ErrorCode_IPAM_FAILURE
	cniErrorMsg := err.Error()
	return s.generateCNIErrorResponse(cniErrorCode, cniErrorMsg)
}

func (s *CNIServer) configInterfaceFailureResponse(err error) *cnipb.CniCmdResponse {
	cniErrorCode := cnipb.ErrorCode_CONFIG_INTERFACE_FAILURE
	cniErrorMsg := err.Error()
	return s.generateCNIErrorResponse(cniErrorCode, cniErrorMsg)
}

func (s *CNIServer) checkInterfaceFailureResponse(err error) *cnipb.CniCmdResponse {
	cniErrorCode := cnipb.ErrorCode_CHECK_INTERFACE_FAILURE
	cniErrorMsg := err.Error()
	return s.generateCNIErrorResponse(cniErrorCode, cniErrorMsg)
}

func (s *CNIServer) invalidNetworkConfigResponse(msg string) *cnipb.CniCmdResponse {
	return s.generateCNIErrorResponse(
		cnipb.ErrorCode_INVALID_NETWORK_CONFIG,
		msg,
	)
}

func buildVersionSet() map[string]bool {
	versionSet := make(map[string]bool)
	for _, ver := range version.All.SupportedVersions() {
		versionSet[strings.Trim(ver, " ")] = true
	}
	return versionSet
}

func (s *CNIServer) parsePrevResultFromRequest(networkConfig *types.NetworkConfig) (*current.Result, *cnipb.CniCmdResponse) {
	if networkConfig.PrevResult == nil && networkConfig.RawPrevResult == nil {
		klog.ErrorS(nil, "Previous network configuration not specified")
		return nil, s.unsupportedFieldResponse("prevResult", "")
	}

	if err := parsePrevResult(networkConfig); err != nil {
		klog.ErrorS(err, "Failed to parse previous network configuration")
		return nil, s.decodingFailureResponse("prevResult")
	}
	// Convert whatever the result was into the current Result type (for the current CNI
	// version)
	prevResult, err := current.NewResultFromResult(networkConfig.PrevResult)
	if err != nil {
		klog.ErrorS(err, "Failed to construct prevResult using previous network configuration")
		return nil, s.unsupportedFieldResponse("prevResult", networkConfig.PrevResult)
	}
	prevResult.CNIVersion = networkConfig.CNIVersion
	return prevResult, nil
}

// validatePrevResult validates container and host interfaces configuration
// the return value is nil if prevResult is valid
func (s *CNIServer) validatePrevResult(cfgArgs *cnipb.CniCmdArgs, prevResult *current.Result, sriovVFDeviceID string) *cnipb.CniCmdResponse {
	containerID := cfgArgs.ContainerId
	netNS := s.hostNetNsPath(cfgArgs.Netns)

	// Find interfaces from previous configuration
	containerIntf := parseContainerIfaceFromResults(cfgArgs, prevResult)
	if containerIntf == nil {
		klog.ErrorS(nil, "Failed to find interface of container", "interface", cfgArgs.Ifname, "container", containerID)
		return s.invalidNetworkConfigResponse("prevResult does not match network configuration")
	}
	if err := s.podConfigurator.checkInterfaces(
		containerID,
		netNS,
		containerIntf,
		prevResult,
		sriovVFDeviceID); err != nil {
		return s.checkInterfaceFailureResponse(err)
	}

	return nil
}

// Declared variables for testing
var (
	ipamSecondaryNetworkAdd   = ipam.SecondaryNetworkAdd
	ipamSecondaryNetworkDel   = ipam.SecondaryNetworkDel
	ipamSecondaryNetworkCheck = ipam.SecondaryNetworkCheck
)

// Antrea IPAM for secondary network.
func (s *CNIServer) ipamAdd(cniConfig *CNIConfig) (*cnipb.CniCmdResponse, error) {
	ipamResult, err := ipamSecondaryNetworkAdd(cniConfig.CniCmdArgs, cniConfig.K8sArgs, cniConfig.NetworkConfig)
	if err != nil {
		return s.ipamFailureResponse(err), nil
	}
	cniResult, _ := ipamResult.GetAsVersion(cniConfig.CNIVersion)
	klog.InfoS("Allocated IP addresses", "container", cniConfig.ContainerId, "result", ipamResult)
	return resultToResponse(cniResult), nil
}

func (s *CNIServer) ipamDel(cniConfig *CNIConfig) (*cnipb.CniCmdResponse, error) {
	if err := ipamSecondaryNetworkDel(cniConfig.CniCmdArgs, cniConfig.K8sArgs, cniConfig.NetworkConfig); err != nil {
		return s.ipamFailureResponse(err), nil
	}
	return &cnipb.CniCmdResponse{CniResult: []byte("")}, nil
}

func (s *CNIServer) ipamCheck(cniConfig *CNIConfig) (*cnipb.CniCmdResponse, error) {
	if err := ipamSecondaryNetworkCheck(cniConfig.CniCmdArgs, cniConfig.K8sArgs, cniConfig.NetworkConfig); err != nil {
		return s.ipamFailureResponse(err), nil
	}
	// CNI CHECK is not implemented for secondary network IPAM, and so the func will always
	// return an error, but never reach here.
	return &cnipb.CniCmdResponse{CniResult: []byte("")}, nil
}

func (s *CNIServer) CmdAdd(ctx context.Context, request *cnipb.CniCmdRequest) (*cnipb.CniCmdResponse, error) {
	klog.InfoS("Received CmdAdd request", "request", request)
	cniConfig, response := s.validateRequestMessage(request)
	if response != nil {
		return response, nil
	}

	infraContainer := cniConfig.getInfraContainer()
	if cniConfig.secondaryNetworkIPAM {
		klog.InfoS("Antrea IPAM add", "CNI", cniConfig.Type, "network", cniConfig.Name)
		s.containerAccess.lockContainer(infraContainer)
		resp, err := s.ipamAdd(cniConfig)
		s.containerAccess.unlockContainer(infraContainer)
		return resp, err
	}

	if err := s.podNetworkWait.WaitWithTimeout(networkReadyTimeout); err != nil {
		klog.ErrorS(err, "Cannot process CmdAdd request for container because network is not ready", "container", cniConfig.ContainerId, "timeout", networkReadyTimeout)
		return s.tryAgainLaterResponse(), nil
	}

	result := &ipam.IPAMResult{Result: current.Result{CNIVersion: current.ImplementedSpecVersion}}
	netNS := s.hostNetNsPath(cniConfig.Netns)
	if err := validateRuntime(netNS); err != nil {
		return nil, fmt.Errorf("failed to validate container runtime for CmdAdd request: %w", err)
	}
	isInfraContainer := isInfraContainer(netNS)

	// The NetworkPolicies of the Pod are waited for in two steps, within the same time limit.
	// What antrea-controller reports for the Pod does not depend on the Pod's interface, and it
	// is waited for before anything is set up, so that there is nothing to roll back if
	// antrea-controller is unavailable. The realization of the rules, which needs the Pod's
	// OpenFlow port, is waited for once the interface has been created.
	policyWait := s.newPodPolicyWait(ctx, cniConfig)
	if policyWait != nil {
		defer policyWait.cancel()
		if errResp := policyWait.waitForPoliciesReceived(); errResp != nil {
			return errResp, nil
		}
	}

	// Serialize CNI calls for one Pod.
	s.containerAccess.lockContainer(infraContainer)
	defer s.containerAccess.unlockContainer(infraContainer)

	success := false
	defer func() {
		// Rollback to delete configurations if ADD fails.
		if !success {
			if isInfraContainer {
				klog.InfoS("CmdAdd for container failed, trying to rollback", "container", cniConfig.ContainerId)
				if _, err := s.cmdDel(ctx, cniConfig); err != nil {
					klog.ErrorS(err, "Failed to rollback after CNI add failure", "container", cniConfig.ContainerId)
				}
			} else {
				klog.InfoS("CmdAdd for container failed", "container", cniConfig.ContainerId)
			}
			if policyWait != nil {
				policyWait.forget()
			}
		}
	}()

	if s.isChaining {
		resp, err := s.interceptAdd(cniConfig)
		if err == nil && resp.GetError() == nil && policyWait != nil {
			if errResp := policyWait.waitForRealization(); errResp != nil {
				return errResp, nil
			}
		}
		// interceptAdd can fail with an error response and no error, e.g. if prevResult is
		// missing. The deferred function must then run, so that the waiter forgets the
		// interface. Its rollback does nothing then, as no interface has been connected.
		if err == nil && resp.GetError() == nil {
			success = true
		}
		return resp, err
	}

	var ipamResult *ipam.IPAMResult
	var err error
	// Only allocate IP when handling CNI request from infra container.
	// On Windows platform, CNI plugin is called for all containers in a Pod.
	if !isInfraContainer {
		if ipamResult, _ = ipam.GetIPFromCache(infraContainer); ipamResult == nil {
			return nil, fmt.Errorf("allocated IP address not found")
		}
	} else {
		// Request IP Address from IPAM driver.
		ipamResult, err = ipam.ExecIPAMAdd(cniConfig.CniCmdArgs, cniConfig.K8sArgs, cniConfig.IPAM.Type, infraContainer)
		if err != nil {
			klog.ErrorS(err, "Failed to request IP addresses for container", "container", cniConfig.ContainerId)
			return s.ipamFailureResponse(err), nil
		}
	}
	klog.InfoS("Allocated IP addresses", "container", cniConfig.ContainerId, "result", ipamResult)
	result.IPs = ipamResult.IPs
	result.Routes = ipamResult.Routes
	result.VLANID = ipamResult.VLANID
	// Ensure interface gateway setting and mapping relations between result.Interfaces and result.IPs
	updateResultIfaceConfig(&result.Result, s.nodeConfig.GatewayConfig.IPv4, s.nodeConfig.GatewayConfig.IPv6)
	updateResultDNSConfig(&result.Result, cniConfig)

	// Setup pod interfaces and connect to ovs bridge
	podName := string(cniConfig.K8S_POD_NAME)
	podNamespace := string(cniConfig.K8S_POD_NAMESPACE)
	if err = s.podConfigurator.configureInterfaces(
		podName,
		podNamespace,
		cniConfig.ContainerId,
		netNS,
		cniConfig.Ifname,
		cniConfig.MTU,
		cniConfig.DeviceID,
		result,
		isInfraContainer,
		s.containerAccess,
		nil,
	); err != nil {
		klog.ErrorS(err, "Failed to configure interfaces for container", "container", cniConfig.ContainerId)
		return s.configInterfaceFailureResponse(err), nil
	}
	if policyWait != nil {
		if errResp := policyWait.waitForRealization(); errResp != nil {
			return errResp, nil
		}
	}
	cniVersion := cniConfig.CNIVersion
	cniResult, _ := result.Result.GetAsVersion(cniVersion)

	klog.InfoS("CmdAdd for container succeeded", "container", cniConfig.ContainerId)
	// mark success as true to avoid rollback
	success = true

	return resultToResponse(cniResult), nil
}

// podPolicyWait waits, in a CNI Add request, for the NetworkPolicies that apply to the Pod to be
// realized, so that the Pod is isolated by its NetworkPolicies from the moment its containers start,
// as required by the K8s NetworkPolicy API: the runtime does not start the Pod's containers until the
// CNI Add request completes.
type podPolicyWait struct {
	server       *CNIServer
	ctx          context.Context
	cancel       context.CancelFunc
	podNamespace string
	podName      string
	podUID       k8stypes.UID
	containerID  string
}

// newPodPolicyWait returns a podPolicyWait for the given CNI Add request, or nil if the request does
// not wait for the NetworkPolicies of the Pod. Its waits share a time limit, which starts now.
func (s *CNIServer) newPodPolicyWait(ctx context.Context, cniConfig *CNIConfig) *podPolicyWait {
	// On Windows, the Pod's network is enabled asynchronously, once the Pod's OpenFlow port is
	// ready, which only happens after the CNI Add request has completed. The NetworkPolicies are
	// waited for at that point instead, see updateUnreadyPod.
	if !waitForPodPolicyRealizationOnCmdAdd || s.podPolicyWaiter == nil {
		return nil
	}
	podName := string(cniConfig.K8S_POD_NAME)
	podNamespace := string(cniConfig.K8S_POD_NAMESPACE)
	podUID := k8stypes.UID(cniConfig.K8S_POD_UID)
	if podUID == "" {
		// Not all container runtimes provide the Pod UID.
		podUID = s.podConfigurator.getPodUID(podNamespace, podName)
	}
	ctx, cancel := context.WithTimeout(ctx, podPolicyRealizationTimeout)
	return &podPolicyWait{
		server:       s,
		ctx:          ctx,
		cancel:       cancel,
		podNamespace: podNamespace,
		podName:      podName,
		podUID:       podUID,
		containerID:  cniConfig.ContainerId,
	}
}

// waitForPoliciesReceived waits for what does not depend on the Pod's interface, see
// PodPolicyRealizationWaiter.WaitForPodPoliciesReceived. It returns an error response if it is not
// done in time, and nil otherwise.
func (w *podPolicyWait) waitForPoliciesReceived() *cnipb.CniCmdResponse {
	return w.response(w.server.podPolicyWaiter.WaitForPodPoliciesReceived(w.ctx, w.podNamespace, w.podName, w.podUID, w.containerID))
}

// waitForRealization waits for the NetworkPolicies of the Pod to be realized, once the Pod's
// interface has been created. It returns an error response if they are not realized in time, and nil
// otherwise.
func (w *podPolicyWait) waitForRealization() *cnipb.CniCmdResponse {
	return w.response(w.server.podPolicyWaiter.WaitForPodPolicyRealization(w.ctx, w.podNamespace, w.podName, w.podUID, w.containerID))
}

// forget must be called if the CNI Add request fails.
func (w *podPolicyWait) forget() {
	w.server.podPolicyWaiter.ForgetPodPolicyWait(w.containerID)
}

func (w *podPolicyWait) response(err error) *cnipb.CniCmdResponse {
	if err == nil {
		return nil
	}
	klog.ErrorS(err, "Cannot set up the network of the Pod because its NetworkPolicies are not realized",
		"Pod", klog.KRef(w.podNamespace, w.podName), "container", w.containerID, "timeout", podPolicyRealizationTimeout)
	w.server.podConfigurator.recordPodPolicyNotRealizedEvent(w.podNamespace, w.podName, err)
	return w.server.generateCNIErrorResponse(cnipb.ErrorCode_TRY_AGAIN_LATER,
		fmt.Sprintf("NetworkPolicies of the Pod are not realized yet: %v", err))
}

// cmdDel deletes the Pod's network configuration. The caller must hold the
// containerAccess lock for the Pod's infra container: it is invoked both by
// CmdDel and by the CmdAdd rollback path, which must not release the lock
// between the failed ADD and the rollback.
func (s *CNIServer) cmdDel(_ context.Context, cniConfig *CNIConfig) (*cnipb.CniCmdResponse, error) {
	if cniConfig.secondaryNetworkIPAM {
		klog.InfoS("Antrea IPAM del", "CNI", cniConfig.Type, "network", cniConfig.Name)
		return s.ipamDel(cniConfig)
	}

	if s.isChaining {
		return s.interceptDel(cniConfig)
	}

	// Remove host interface and OVS configuration
	if err := s.podConfigurator.removeInterfaces(cniConfig.ContainerId); err != nil {
		klog.ErrorS(err, "Failed to remove interfaces for container", "container", cniConfig.ContainerId)
		return s.configInterfaceFailureResponse(err), nil
	}
	klog.InfoS("Deleted interfaces for container", "container", cniConfig.ContainerId)

	// Ensure all SR-IOV devices in a Pod are detached before removing the primary interface.
	// If the primary interface is deleted without checking SR-IOV devices, the container's
	// network namespace will be deleted soon, and then SecondaryNetwork controller will not
	// be able to restore the SR-IOV devices' names, as it won't find devices in the container
	// network namespace.
	// We observed the first CNI del can fail due to un-detached SR-IOV devices, when a Pod has two
	// or more SR-IOV devices attached. In the future, we may improve the implementation to detach
	// SR-IOV devices first and avoid the CNI del failure and retry.
	if s.cniDeleteChecker != nil {
		if !s.cniDeleteChecker.AllowCNIDelete(string(cniConfig.K8S_POD_NAME), string(cniConfig.K8S_POD_NAMESPACE)) {
			klog.ErrorS(nil, "The container still has SR-IOV devices attached, retrying cmdDel()")
			return s.tryAgainLaterResponse(), nil
		}
	}

	// Release IP to IPAM driver
	infraContainer := cniConfig.getInfraContainer()
	if err := ipam.ExecIPAMDelete(cniConfig.CniCmdArgs, cniConfig.K8sArgs, cniConfig.IPAM.Type, infraContainer); err != nil {
		klog.ErrorS(err, "Failed to delete IP addresses for container", "container", cniConfig.ContainerId)
		return s.ipamFailureResponse(err), nil
	}

	klog.InfoS("CmdDel for container succeeded", "container", cniConfig.ContainerId)

	return &cnipb.CniCmdResponse{CniResult: []byte("")}, nil
}

func (s *CNIServer) CmdDel(ctx context.Context, request *cnipb.CniCmdRequest) (*cnipb.CniCmdResponse, error) {
	klog.InfoS("Received CmdDel request", "request", request)

	cniConfig, response := s.validateRequestMessage(request)
	if response != nil {
		return response, nil
	}

	netNS := s.hostNetNsPath(cniConfig.Netns)
	if err := validateRuntime(netNS); err != nil {
		return nil, fmt.Errorf("failed to validate container runtime for CmdDel request: %w", err)
	}

	infraContainer := cniConfig.getInfraContainer()
	s.containerAccess.lockContainer(infraContainer)
	defer s.containerAccess.unlockContainer(infraContainer)

	return s.cmdDel(ctx, cniConfig)
}

func (s *CNIServer) CmdCheck(_ context.Context, request *cnipb.CniCmdRequest) (
	*cnipb.CniCmdResponse, error) {
	klog.InfoS("Received CmdCheck request", "request", request)

	cniConfig, response := s.validateRequestMessage(request)
	if response != nil {
		return response, nil
	}

	netNS := s.hostNetNsPath(cniConfig.Netns)
	if err := validateRuntime(netNS); err != nil {
		return nil, fmt.Errorf("failed to validate container runtime for CmdCheck request: %w", err)
	}

	infraContainer := cniConfig.getInfraContainer()
	s.containerAccess.lockContainer(infraContainer)
	defer s.containerAccess.unlockContainer(infraContainer)

	if cniConfig.secondaryNetworkIPAM {
		klog.InfoS("Antrea IPAM check", "CNI", cniConfig.Type, "network", cniConfig.Name)
		return s.ipamCheck(cniConfig)
	}

	if s.isChaining {
		return s.interceptCheck(cniConfig)
	}

	if err := ipam.ExecIPAMCheck(cniConfig.CniCmdArgs, cniConfig.K8sArgs, cniConfig.IPAM.Type); err != nil {
		klog.ErrorS(err, "Failed to check IPAM configuration for container", "container", cniConfig.ContainerId)
		return s.ipamFailureResponse(err), nil
	}

	cniVersion := cniConfig.CNIVersion
	if valid, _ := version.GreaterThanOrEqualTo(cniVersion, "0.4.0"); valid {
		if prevResult, response := s.parsePrevResultFromRequest(cniConfig.NetworkConfig); response != nil {
			return response, nil
		} else if response := s.validatePrevResult(cniConfig.CniCmdArgs, prevResult, cniConfig.DeviceID); response != nil {
			return response, nil
		}
	}
	klog.InfoS("CmdCheck for container succeeded", "container", cniConfig.ContainerId)
	return &cnipb.CniCmdResponse{CniResult: []byte("")}, nil
}

func New(
	cniSocket, hostProcPathPrefix string,
	nodeConfig *config.NodeConfig,
	podInformer cache.SharedIndexInformer,
	kubeClient clientset.Interface,
	routeClient route.Interface,
	isChaining, enableBridgingMode, enableSecondaryNetworkIPAM, disableTXChecksumOffload bool,
	networkConfig *config.NetworkConfig,
	podNetworkWait, flowRestoreCompleteWait *wait.Group,
	cniDeleteChecker agenttypes.CNIDeleteChecker,
	podPolicyWaiter PodPolicyRealizationWaiter,
) *CNIServer {
	return &CNIServer{
		cniSocket:                  cniSocket,
		serverVersion:              cni.AntreaCNIVersion,
		nodeConfig:                 nodeConfig,
		hostProcPathPrefix:         hostProcPathPrefix,
		podInformer:                podInformer,
		kubeClient:                 kubeClient,
		containerAccess:            newContainerAccessArbitrator(),
		routeClient:                routeClient,
		isChaining:                 isChaining,
		enableBridgingMode:         enableBridgingMode,
		disableTXChecksumOffload:   disableTXChecksumOffload,
		enableSecondaryNetworkIPAM: enableSecondaryNetworkIPAM,
		networkConfig:              networkConfig,
		podNetworkWait:             podNetworkWait,
		flowRestoreCompleteWait:    flowRestoreCompleteWait.Increment(),
		cniDeleteChecker:           cniDeleteChecker,
		podPolicyWaiter:            podPolicyWaiter,
	}
}

func (s *CNIServer) Initialize(
	ovsBridgeClient ovsconfig.OVSBridgeClient,
	ofClient openflow.Client,
	ifaceStore interfacestore.InterfaceStore,
	podUpdateNotifier channel.Notifier,
) error {
	var err error
	s.podConfigurator, err = newPodConfigurator(
		s.kubeClient, ovsBridgeClient, ofClient, s.routeClient, ifaceStore, s.nodeConfig.GatewayConfig.MAC,
		ovsBridgeClient.GetOVSDatapathType(), ovsBridgeClient.IsHardwareOffloadEnabled(),
		s.disableTXChecksumOffload, podUpdateNotifier, s.podInformer, s.containerAccess)
	if err != nil {
		return fmt.Errorf("error during initialize podConfigurator: %v", err)
	}
	s.podConfigurator.podPolicyWaiter = s.podPolicyWaiter
	s.podConfigurator.podNetworkWait = s.podNetworkWait
	if err := s.reconcile(); err != nil {
		return fmt.Errorf("error during initial reconciliation for CNI server: %v", err)
	}
	return nil
}

func (s *CNIServer) Run(stopCh <-chan struct{}) {
	klog.InfoS("Starting CNI server")
	defer klog.InfoS("Shutting down CNI server")

	go s.podConfigurator.Run(stopCh)

	listener, err := util.ListenLocalSocket(s.cniSocket)
	if err != nil {
		klog.Fatalf("Failed to bind on %s: %v", s.cniSocket, err)
	}
	rpcServer := grpc.NewServer()

	cnipb.RegisterCniServer(rpcServer, s)
	klog.InfoS("CNI server is listening ...")
	go func() {
		if err := rpcServer.Serve(listener); err != nil {
			klog.ErrorS(err, "Failed to serve connections")
		}
	}()
	<-stopCh
}

// interceptAdd handles Add request in policy only mode. Another CNI must already
// be called prior to Antrea CNI to allocate IP and ports. Antrea takes allocated port
// and hooks it to OVS br-int.
func (s *CNIServer) interceptAdd(cniConfig *CNIConfig) (*cnipb.CniCmdResponse, error) {
	klog.InfoS("CNI Chaining: add for container", "container", cniConfig.ContainerId)
	prevResult, response := s.parsePrevResultFromRequest(cniConfig.NetworkConfig)
	if response != nil {
		klog.InfoS("Failed to parse prev result", "container", cniConfig.ContainerId)
		return response, nil
	}
	podName := string(cniConfig.K8S_POD_NAME)
	podNamespace := string(cniConfig.K8S_POD_NAMESPACE)
	if err := s.podConfigurator.connectInterceptedInterface(
		podName,
		podNamespace,
		cniConfig.ContainerId,
		s.hostNetNsPath(cniConfig.Netns),
		cniConfig.Ifname,
		prevResult.IPs,
		s.containerAccess); err != nil {
		return &cnipb.CniCmdResponse{CniResult: []byte("")}, fmt.Errorf("failed to connect container %s to ovs: %w", cniConfig.ContainerId, err)
	}

	// Packets for multi-cluster traffic will always be encapsulated and sent through
	// tunnels. So here we need to reduce interface MTU for different tunnel types.
	if s.networkConfig.MTUDeduction != 0 {
		if err := s.podConfigurator.ifConfigurator.changeContainerMTU(
			s.hostNetNsPath(cniConfig.Netns),
			cniConfig.Ifname,
			s.networkConfig.MTUDeduction,
		); err != nil {
			return &cnipb.CniCmdResponse{CniResult: []byte("")}, fmt.Errorf("failed to change container %s's MTU: %w", cniConfig.ContainerId, err)
		}
	}

	// we return prevResult, which should be exactly what we received from
	// the runtime, potentially converted to the current CNI version used by
	// Antrea.
	return resultToResponse(prevResult), nil
}

func (s *CNIServer) interceptDel(cniConfig *CNIConfig) (*cnipb.CniCmdResponse, error) {
	klog.InfoS("CNI Chaining: delete for container", "container", cniConfig.ContainerId)
	return &cnipb.CniCmdResponse{CniResult: []byte("")}, s.podConfigurator.disconnectInterceptedInterface(
		string(cniConfig.K8S_POD_NAME),
		string(cniConfig.K8S_POD_NAMESPACE),
		cniConfig.ContainerId)
}

func (s *CNIServer) interceptCheck(cniConfig *CNIConfig) (*cnipb.CniCmdResponse, error) {
	klog.InfoS("CNI Chaining: check for container", "container", cniConfig.ContainerId)
	// TODO, check for host interface setup later
	return &cnipb.CniCmdResponse{CniResult: []byte("")}, nil
}

// reconcile performs startup reconciliation for the CNI server. The CNI server is in charge of
// installing Pod flows, so as part of this reconciliation process we retrieve the Pod list from the
// K8s apiserver and replay the necessary flows.
// The Pods are processed in reconcile as below,
// | Pod Type                         | Spec.HostNetwork | windowsOptions.hostProcess | OVS interface needed? | List Pods in reconcile     |
// | Normal Pod (non-HostNetwork)     | false            | false or N/A               | Yes                   | Yes                        |
// | Linux HostNetwork Pod            | true             | N/A                        | No                    | No                         |
// | Windows HostNetwork Pod          | true             | false                      | Yes                   | Yes                        |
// | Windows HostProcess Pod          | true             | true                       | No                    | Yes                        |
func (s *CNIServer) reconcile() error {
	klog.InfoS("Starting reconciliation for CNI server")
	podListOption := metav1.ListOptions{
		FieldSelector: fmt.Sprintf("spec.nodeName=%s", s.nodeConfig.Name),
		// For performance reasons, use ResourceVersion="0" in the ListOptions to ensure the request is served from
		// the watch cache in kube-apiserver.
		ResourceVersion: "0",
	}
	pods, err := s.kubeClient.CoreV1().Pods("").List(context.TODO(), podListOption)
	if err != nil {
		return fmt.Errorf("failed to list Pods running on Node %s: %v", s.nodeConfig.Name, err)
	}
	filteredPods := s.filterPodsForReconcile(pods)
	return s.podConfigurator.reconcile(filteredPods, s.containerAccess, s.podNetworkWait, s.flowRestoreCompleteWait)
}

func init() {
	supportedCNIVersionSet = buildVersionSet()
}
