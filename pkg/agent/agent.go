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

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/containernetworking/plugins/pkg/ip"
	"github.com/spf13/afero"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	apitypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	clientset "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
	"k8s.io/klog/v2"
	clockutils "k8s.io/utils/clock"

	"antrea.io/antrea/v2/pkg/agent/cniserver"
	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/controller/noderoute"
	"antrea.io/antrea/v2/pkg/agent/controller/trafficcontrol"
	"antrea.io/antrea/v2/pkg/agent/externalnode"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/openflow/cookie"
	"antrea.io/antrea/v2/pkg/agent/route"
	"antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/agent/util"
	"antrea.io/antrea/v2/pkg/agent/wireguard"
	"antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	"antrea.io/antrea/v2/pkg/client/clientset/versioned"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	"antrea.io/antrea/v2/pkg/ovs/ovsctl"
	"antrea.io/antrea/v2/pkg/util/env"
	utilip "antrea.io/antrea/v2/pkg/util/ip"
	"antrea.io/antrea/v2/pkg/util/k8s"
	utilwait "antrea.io/antrea/v2/pkg/util/wait"
)

const (
	// Default name of the default tunnel interface on the OVS bridge.
	defaultTunInterfaceName = "antrea-tun0"
	maxRetryForHostLink     = 5
	// ipsecPSKEnvKey is environment variable.
	ipsecPSKEnvKey          = "ANTREA_IPSEC_PSK"
	roundNumKey             = "roundNum" // round number key in externalIDs.
	initialRoundNum         = 1
	maxRetryForRoundNumSave = 5
	// On Linux, OVS configures the MTU for tunnel interfaces to 65000.
	// See https://github.com/openvswitch/ovs/blame/3e666ba000b5eff58da8abb4e8c694ac3f7b08d6/lib/dpif-netlink-rtnl.c#L348-L360
	// There are some edge cases (e.g., Kind clusters) where the transport Node's MTU may be
	// larger than that (e.g., 65535), and packets may be dropped. To account for this, we use
	// 65000 as an upper bound for the MTU calculated in getInterfaceMTU, when encap is
	// supported. For simplicity's sake, we also use this upper bound for Windows, even if it
	// does not apply.
	ovsTunnelMaxMTU = 65000
	// staleFlowDeleteRetryInterval is the wait between DeleteStaleFlows attempts on error.
	staleFlowDeleteRetryInterval = 2 * time.Second
	// ovsRestoreInitialRetryDelay and ovsRestoreMaxRetryDelay bound the exponential backoff
	// between attempts to restore the OVS state after a reconnection, see
	// restoreOVSOnReconnection.
	ovsRestoreInitialRetryDelay = 1 * time.Second
	ovsRestoreMaxRetryDelay     = 30 * time.Second
)

var (
	// getIPNetDeviceFromIP is meant to be overridden for testing.
	getIPNetDeviceFromIP = util.GetIPNetDeviceFromIP

	// getIPNetDeviceByV4CIDR is meant to be overridden for testing.
	getIPNetDeviceByCIDRs = util.GetIPNetDeviceByCIDRs

	// getTransportIPNetDeviceByNameFn is meant to be overridden for testing.
	getTransportIPNetDeviceByNameFn = getTransportIPNetDeviceByName

	// setLinkUp is meant to be overridden for testing
	setLinkUp = util.SetLinkUp

	// configureLinkAddresses is meant to be overridden for testing
	configureLinkAddresses = util.ConfigureLinkAddresses
)

// otherConfigKeysForIPsecCertificates are configurations added to OVS bridge when AuthenticationMode is "cert" and
// need to be deleted when changing to "psk".
var otherConfigKeysForIPsecCertificates = []string{"certificate", "private_key", "ca_cert", "remote_cert", "remote_name"}

var (
	// Declared as variables for testing.
	defaultFs                       = afero.NewOsFs()
	clock     clockutils.WithTicker = &clockutils.RealClock{}

	// Maximum time to wait when retrieving the Node object from the K8s API and checking the
	// presence of PodCIDR(s).
	getNodeTimeout = 60 * time.Second
)

// Initializer knows how to setup host networking, OpenVSwitch, and Openflow.
type Initializer struct {
	client                   clientset.Interface
	crdClient                versioned.Interface
	ovsBridgeClient          ovsconfig.OVSBridgeClient
	ovsCtlClient             ovsctl.OVSCtlClient
	ofClient                 openflow.Client
	routeClient              route.Interface
	wireGuardClient          wireguard.Interface
	ifaceStore               interfacestore.InterfaceStore
	ovsBridge                string
	hostGateway              string // name of gateway port on the OVS bridge
	mtu                      int
	networkConfig            *config.NetworkConfig
	nodeConfig               *config.NodeConfig
	wireGuardConfig          *config.WireGuardConfig
	egressConfig             *config.EgressConfig
	serviceConfig            *config.ServiceConfig
	l7NetworkPolicyConfig    *config.L7NetworkPolicyConfig
	enableL7NetworkPolicy    bool
	connectUplinkToBridge    bool
	enableAntreaProxy        bool
	disableTXChecksumOffload bool
	// podNetworkWait should be decremented once the Node's network is ready.
	// The CNI server will wait for it before handling any CNI Add requests.
	podNetworkWait *utilwait.Group
	// flowRestoreCompleteWait is used to indicate that required flows have
	// been installed. We use it to determine whether flows from previous
	// rounds can be deleted.
	flowRestoreCompleteWait *utilwait.Group
	// staleFlowsDeletedWait is created by the caller with NewGroup().Increment();
	// the stale-flow cleanup goroutine in initOpenFlowPipeline calls Done when
	// deletion has finished (or the goroutine exits after a failed delete).
	// Components that must not observe stale flows from a previous agent round
	// should wait on this group before starting.
	staleFlowsDeletedWait *utilwait.Group
	// flowRestoreCompleteCh is closed by FlowRestoreComplete after startup has installed the
	// essential flows. The reconnection goroutine owns removing flow-restore-wait and waits for
	// this signal before doing so.
	flowRestoreCompleteCh    chan struct{}
	flowRestoreCompleteOnce  sync.Once
	flowRestoreWaitRemovedCh chan error
	stopCh                   <-chan struct{}
	nodeType                 config.NodeType
	externalNodeNamespace    string
}

func NewInitializer(
	k8sClient clientset.Interface,
	crdClient versioned.Interface,
	ovsBridgeClient ovsconfig.OVSBridgeClient,
	ovsCtlClient ovsctl.OVSCtlClient,
	ofClient openflow.Client,
	routeClient route.Interface,
	ifaceStore interfacestore.InterfaceStore,
	ovsBridge string,
	hostGateway string,
	mtu int,
	networkConfig *config.NetworkConfig,
	wireGuardConfig *config.WireGuardConfig,
	egressConfig *config.EgressConfig,
	serviceConfig *config.ServiceConfig,
	podNetworkWait *utilwait.Group,
	flowRestoreCompleteWait *utilwait.Group,
	staleFlowsDeletedWait *utilwait.Group,
	stopCh <-chan struct{},
	nodeType config.NodeType,
	externalNodeNamespace string,
	connectUplinkToBridge bool,
	enableAntreaProxy bool,
	enableL7NetworkPolicy bool,
	disableTXChecksumOffload bool,
) *Initializer {
	return &Initializer{
		ovsBridgeClient:          ovsBridgeClient,
		ovsCtlClient:             ovsCtlClient,
		client:                   k8sClient,
		crdClient:                crdClient,
		ifaceStore:               ifaceStore,
		ofClient:                 ofClient,
		routeClient:              routeClient,
		ovsBridge:                ovsBridge,
		hostGateway:              hostGateway,
		mtu:                      mtu,
		networkConfig:            networkConfig,
		wireGuardConfig:          wireGuardConfig,
		egressConfig:             egressConfig,
		serviceConfig:            serviceConfig,
		l7NetworkPolicyConfig:    &config.L7NetworkPolicyConfig{},
		podNetworkWait:           podNetworkWait,
		flowRestoreCompleteWait:  flowRestoreCompleteWait,
		staleFlowsDeletedWait:    staleFlowsDeletedWait,
		flowRestoreCompleteCh:    make(chan struct{}),
		flowRestoreWaitRemovedCh: make(chan error, 1),
		stopCh:                   stopCh,
		nodeType:                 nodeType,
		externalNodeNamespace:    externalNodeNamespace,
		connectUplinkToBridge:    connectUplinkToBridge,
		enableAntreaProxy:        enableAntreaProxy,
		enableL7NetworkPolicy:    enableL7NetworkPolicy,
		disableTXChecksumOffload: disableTXChecksumOffload,
	}
}

// GetNodeConfig returns the NodeConfig.
func (i *Initializer) GetNodeConfig() *config.NodeConfig {
	return i.nodeConfig
}

// GetWireGuardClient returns the Wireguard client.
func (i *Initializer) GetWireGuardClient() wireguard.Interface {
	return i.wireGuardClient
}

// setupOVSBridge sets up the OVS bridge and create host gateway interface and tunnel port
func (i *Initializer) setupOVSBridge() error {
	if err := i.ovsBridgeClient.Create(); err != nil {
		klog.ErrorS(err, "Failed to create OVS bridge")
		return err
	}

	// Wait for the datapath ID for the bridge to be available, as it indicates that the bridge
	// has been configured and that we should be able to query supported datapath features.
	if _, err := i.ovsBridgeClient.WaitForDatapathID(5 * time.Second); err != nil {
		return fmt.Errorf("error when waiting for OVS bridge datapath ID: %w", err)
	}

	if err := i.validateSupportedDPFeatures(); err != nil {
		return err
	}

	if err := i.prepareOVSBridge(); err != nil {
		return err
	}

	// Initialize interface cache
	if err := i.initInterfaceStore(); err != nil {
		return err
	}

	if i.nodeType == config.K8sNode {
		if err := i.setupDefaultTunnelInterface(); err != nil {
			return err
		}
		// Set up host gateway interface
		err := i.setupGatewayInterface()
		if err != nil {
			return err
		}
	}

	return nil
}

func (i *Initializer) validateSupportedDPFeatures() error {
	gotFeatures, err := i.ovsCtlClient.GetDPFeatures()
	if err != nil {
		return err
	}
	// Basic requirements.
	requiredFeatures := []ovsctl.DPFeature{
		ovsctl.CTStateFeature,
		ovsctl.CTZoneFeature,
		ovsctl.CTMarkFeature,
		ovsctl.CTLabelFeature,
	}
	// AntreaProxy requires CTStateNAT feature.
	if i.enableAntreaProxy {
		requiredFeatures = append(requiredFeatures, ovsctl.CTStateNATFeature)
	}

	for _, feature := range requiredFeatures {
		supported, found := gotFeatures[feature]
		if !found {
			return fmt.Errorf("the required OVS DP feature '%s' support is unknown", feature)
		}
		if !supported {
			return fmt.Errorf("the required OVS DP feature '%s' is not supported", feature)
		}
	}
	return nil
}

// initInterfaceStore initializes InterfaceStore with all OVS ports retrieved
// from the OVS bridge.
func (i *Initializer) initInterfaceStore() error {
	ovsPorts, err := i.ovsBridgeClient.GetPortList()
	if err != nil {
		klog.ErrorS(err, "Failed to list OVS ports")
		return err
	}

	parseGatewayInterfaceFunc := func(port *ovsconfig.OVSPortData, ovsPort *interfacestore.OVSPortConfig) *interfacestore.InterfaceConfig {
		intf := &interfacestore.InterfaceConfig{
			Type:          interfacestore.GatewayInterface,
			InterfaceName: port.Name,
			MAC:           port.MAC,
			OVSPortConfig: ovsPort}
		if intf.InterfaceName != i.hostGateway {
			klog.InfoS("The discovered gateway interface name is different from the configured value", "discovered", intf.InterfaceName, "configured", i.hostGateway)
			// Set the gateway interface name to the discovered name.
			i.hostGateway = intf.InterfaceName
		}
		return intf
	}
	parseUplinkInterfaceFunc := func(port *ovsconfig.OVSPortData, ovsPort *interfacestore.OVSPortConfig) *interfacestore.InterfaceConfig {
		return &interfacestore.InterfaceConfig{
			Type:          interfacestore.UplinkInterface,
			InterfaceName: port.Name,
			OVSPortConfig: ovsPort,
		}
	}
	parseTunnelInterfaceFunc := func(port *ovsconfig.OVSPortData, ovsPort *interfacestore.OVSPortConfig) *interfacestore.InterfaceConfig {
		intf := noderoute.ParseTunnelInterfaceConfig(port, ovsPort)
		// This function can be called for both the "regular" tunnel port or an IPsec tunnel
		// port, but the rest of the function only applies to the "regular" tunnel port.
		if intf != nil && intf.Type == interfacestore.TunnelInterface && intf.InterfaceName != i.nodeConfig.DefaultTunName {
			klog.InfoS("The discovered default tunnel interface name is different from the default value", "discovered", intf.InterfaceName, "default", i.nodeConfig.DefaultTunName)
			// Set the default tunnel interface name to the discovered name.
			i.nodeConfig.DefaultTunName = intf.InterfaceName
		}
		return intf
	}
	ifaceList := make([]*interfacestore.InterfaceConfig, 0, len(ovsPorts))
	for index := range ovsPorts {
		port := &ovsPorts[index]
		ovsPort := &interfacestore.OVSPortConfig{
			PortUUID: port.UUID,
			OFPort:   port.OFPort}
		var intf *interfacestore.InterfaceConfig
		interfaceType, ok := port.ExternalIDs[interfacestore.AntreaInterfaceTypeKey]
		if !ok {
			klog.ErrorS(nil, "Interface type is not set, you may be trying to upgrade from an Antrea version which is too old", "interfaceName", intf.InterfaceName)
			continue
		}
		switch interfaceType {
		case interfacestore.AntreaGateway:
			intf = parseGatewayInterfaceFunc(port, ovsPort)
		case interfacestore.AntreaUplink:
			intf = parseUplinkInterfaceFunc(port, ovsPort)
		case interfacestore.AntreaTunnel:
			fallthrough
		case interfacestore.AntreaIPsecTunnel:
			intf = parseTunnelInterfaceFunc(port, ovsPort)
		case interfacestore.AntreaHost:
			if i.nodeType == config.ExternalNode {
				var err error
				intf, err = externalnode.ParseHostInterfaceConfig(i.ovsBridgeClient, port, ovsPort)
				if err != nil {
					return fmt.Errorf("failed to get interfaceConfig by port %s: %v", port.Name, err)
				}
			} else {
				// No need to load the OVS host Interface to the interfaceStore
				intf = nil
			}
		case interfacestore.AntreaContainer:
			// The port should be for a container interface.
			intf = cniserver.ParseOVSPortInterfaceConfig(port, ovsPort)
		case interfacestore.AntreaTrafficControl:
			intf = trafficcontrol.ParseTrafficControlInterfaceConfig(port, ovsPort)
		default:
			klog.InfoS("Unknown Antrea interface type", "type", interfaceType)
		}
		if intf != nil {
			klog.V(2).InfoS("Adding interface to cache", "interfaceName", intf.InterfaceName)
			ifaceList = append(ifaceList, intf)
		}
	}

	i.ifaceStore.AddInterfaces(ifaceList)
	return nil
}

// restorePortConfigs sets the no-flood config of the IPsec tunnel and TrafficControl ports. It
// tries every port even if some fail, and returns all the errors. It is idempotent.
func (i *Initializer) restorePortConfigs() error {
	var errs []error
	interfaces := i.ifaceStore.ListInterfaces()
	for _, intf := range interfaces {
		switch intf.Type {
		case interfacestore.IPSecTunnelInterface:
			fallthrough
		case interfacestore.TrafficControlInterface:
			if intf.OFPort < 0 {
				klog.InfoS("Skipped setting no-flood for port due to invalid ofPort", "port", intf.InterfaceName, "ofport", intf.OFPort)
				continue
			}
			if err := i.ovsCtlClient.SetPortNoFlood(int(intf.OFPort)); err != nil {
				errs = append(errs, fmt.Errorf("failed to set no-flood for port %s: %w", intf.InterfaceName, err))
				continue
			}
			klog.InfoS("Set no-flood for port", "port", intf.InterfaceName)
		}
	}
	return errors.Join(errs...)
}

// Initialize sets up agent initial configurations.
func (i *Initializer) Initialize(ctx context.Context) error {
	klog.Info("Setting up node network")
	if err := i.initNodeLocalConfig(ctx); err != nil {
		return err
	}

	if err := i.prepareHostNetwork(); err != nil {
		return err
	}

	if err := i.setupOVSBridge(); err != nil {
		return err
	}

	if err := i.restorePortConfigs(); err != nil {
		return err
	}

	if i.enableL7NetworkPolicy {
		// prepareL7EngineInterfaces must be executed after setupOVSBridge since it requires interfaceStore.
		if err := i.prepareL7EngineInterfaces(); err != nil {
			return err
		}
	}

	// initializeWireGuard must be executed after setupOVSBridge as it requires gateway addresses on the OVS bridge.
	if i.networkConfig.TrafficEncryptionMode == config.TrafficEncryptionModeWireGuard {
		if err := i.initializeWireGuard(); err != nil {
			return err
		}
	}
	// TODO: clean up WireGuard related configurations.

	// Initialize for IPsec PSK mode.
	if i.networkConfig.TrafficEncryptionMode == config.TrafficEncryptionModeIPSec &&
		i.networkConfig.IPsecConfig.AuthenticationMode == config.IPsecAuthenticationModePSK {
		if err := i.waitForIPsecMonitorDaemon(); err != nil {
			return err
		}
		if err := i.readIPSecPSK(); err != nil {
			return err
		}
	}

	// Initialize for IPsec Certificate mode.
	if i.networkConfig.TrafficEncryptionMode == config.TrafficEncryptionModeIPSec &&
		i.networkConfig.IPsecConfig.AuthenticationMode == config.IPsecAuthenticationModeCert {
		if err := i.waitForIPsecMonitorDaemon(); err != nil {
			return err
		}
	} else {
		configs, err := i.ovsBridgeClient.GetOVSOtherConfig()
		if err != nil {
			return fmt.Errorf("failed to get OVS other configs: %w", err)
		}
		// Clean up certificate and private key files.
		if configs["certificate"] != "" {
			if err := os.Remove(configs["certificate"]); err != nil && !os.IsNotExist(err) {
				klog.ErrorS(err, "Failed to delete unused IPsec certificate", "file", configs["certificate"])
			}
		}
		if configs["private_key"] != "" {
			if err := os.Remove(configs["private_key"]); err != nil && !os.IsNotExist(err) {
				klog.ErrorS(err, "Failed to delete unused IPsec private key", "file", configs["private_key"])
			}
		}
		// Clean up stale configs in OVS database.
		if err := i.ovsBridgeClient.DeleteOVSOtherConfig(otherConfigKeysForIPsecCertificates); err != nil {
			return fmt.Errorf("failed to clean up OVS other configs: %w", err)
		}
	}

	if i.nodeType == config.K8sNode {
		i.podNetworkWait.Increment()
		// routeClient.Initialize() should be after i.setupOVSBridge() which
		// creates the host gateway interface.
		if err := i.routeClient.Initialize(i.nodeConfig, i.podNetworkWait.Done); err != nil {
			return err
		}

		// Install OpenFlow entries on OVS bridge.
		if err := i.initOpenFlowPipeline(); err != nil {
			return err
		}
	} else {
		// Install OpenFlow entries on OVS bridge.
		if err := i.initOpenFlowPipeline(); err != nil {
			return err
		}
	}
	klog.Infof("Agent initialized NodeConfig=%v, NetworkConfig=%v", i.nodeConfig, i.networkConfig)
	return nil
}

// persistRoundNum will save the provided round number to OVSDB as an external ID. To account for
// transient failures, this (synchronous) function includes a retry mechanism.
func persistRoundNum(num uint64, bridgeClient ovsconfig.OVSBridgeClient, interval time.Duration, maxRetries int) {
	klog.Infof("Persisting round number %d to OVSDB", num)
	retry := 0
	for {
		err := saveRoundNum(num, bridgeClient)
		if err == nil {
			klog.Infof("Round number %d was persisted to OVSDB", num)
			return // success
		}
		klog.Errorf("Error when writing round number to OVSDB: %v", err)
		if retry >= maxRetries {
			break
		}
		time.Sleep(interval)
	}
	klog.Errorf("Unable to persist round number %d to OVSDB after %d tries", num, maxRetries+1)
}

// deleteStaleFlowsWithRetry calls DeleteStaleFlows until it succeeds or stopCh is closed
// during the wait before another attempt. It returns false when the new round number must not
// be persisted (agent shutting down before stale flows could be deleted).
func (i *Initializer) deleteStaleFlowsWithRetry() bool {
	var lastErr error
	for attempt := 1; ; attempt++ {
		lastErr = i.ofClient.DeleteStaleFlows()
		if lastErr == nil {
			return true
		}
		klog.ErrorS(lastErr, "Error when deleting stale flows from previous round", "attempt", attempt)
		select {
		case <-i.stopCh:
			klog.InfoS("Stopped retrying stale flow deletion; agent shutting down")
			return false
		case <-time.After(staleFlowDeleteRetryInterval):
		}
	}
}

// initOpenFlowPipeline sets up necessary Openflow entries, including pipeline, classifiers, conn_track, and gateway flows
// Every time the agent is (re)started, we go through the following sequence:
//  1. agent determines the new round number (this is done by incrementing the round number
//     persisted in OVSDB, or if it's not available by picking round 1).
//  2. any existing flow for which the round number matches the round number obtained from step 1
//     is deleted.
//  3. all required flows are installed, using the round number obtained from step 1.
//  4. after convergence, all existing flows for which the round number matches the previous round
//     number (i.e. the round number which was persisted in OVSDB, if any) are deleted.
//  5. the new round number obtained from step 1 is persisted to OVSDB.
//
// The rationale for not persisting the new round number until after all previous flows have been
// deleted is to avoid a situation in which some stale flows are never deleted because of successive
// agent restarts (with the agent crashing before step 4 can be completed). With the sequence
// described above, We guarantee that at most two rounds of flows exist in the switch at any given
// time.
func (i *Initializer) initOpenFlowPipeline() error {
	roundInfo := getRoundInfo(i.ovsBridgeClient)

	// Set up all basic flows.
	ofConnCh, err := i.ofClient.Initialize(roundInfo, i.nodeConfig, i.networkConfig, i.egressConfig, i.serviceConfig, i.l7NetworkPolicyConfig)
	if err != nil {
		klog.Errorf("Failed to initialize openflow client: %v", err)
		return err
	}

	if i.nodeType == config.ExternalNode {
		if err := i.installVMInitialFlows(); err != nil {
			return err
		}
	}

	go func() {
		// Delete stale flows from previous round. We need to wait long enough to ensure
		// that all the flow which are still required have received an updated cookie (with
		// the new round number), otherwise we would disrupt the dataplane. Unfortunately,
		// the time required for convergence may be large and there is no simple way to
		// determine when is a right time to perform the cleanup task.
		// We took a first step towards introducing a deterministic mechanism through which
		// the different entities responsible for installing flows can notify the agent that
		// this deletion operation can take place. i.flowRestoreCompleteWait.Wait() will
		// block until some key flows (NetworkPolicy flows, Pod flows, Node route flows)
		// have been installed. But not all entities responsible for installing flows
		// currently use this wait group, so we block for a minimum of 10 seconds.
		//
		// staleFlowsDeletedWait is satisfied when this goroutine exits so that
		// components which must not see stale flows (e.g. the NP stats
		// collector) can delay their start until cleanup is guaranteed.
		defer i.staleFlowsDeletedWait.Done()
		time.Sleep(10 * time.Second)
		i.flowRestoreCompleteWait.Wait()
		klog.Info("Deleting stale flows from previous round if any")
		if !i.deleteStaleFlowsWithRetry() {
			return
		}
		persistRoundNum(roundInfo.RoundNum, i.ovsBridgeClient, 1*time.Second, maxRetryForRoundNumSave)
	}()

	go i.restoreOVSOnReconnection(ofConnCh)

	return nil
}

// restoreOVSOnReconnection restores the OVS state every time ofConnCh notifies a reconnection to
// OVS, until ofConnCh or stopCh is closed. It runs these steps, which are all idempotent:
//   - Replay the flows, groups and meters cached by the OpenFlow client.
//   - Restore the OF port configs, which are lost when OVS resets the bridge.
//   - Remove the flow-restore-wait config, but only once the flows have been replayed since the
//     last reconnection (see below).
//
// A step can fail, e.g. a flow replay can fail part way if OVS is too slow to acknowledge a
// bundle before it times out. Because ReplayFlows starts by deleting all groups and meters, a
// failed replay can leave OVS without entries that are never installed again otherwise, such as
// the NetworkPolicy logging groups, which would cause all subsequent installations of flows
// referencing them to fail. Failed steps are therefore retried with exponential backoff, with
// no limit on the number of retries, until they succeed. A step which succeeded is not run again
// until the next reconnection, which runs all the steps again and resets the backoff. No step is
// retried while the OpenFlow connection is down, as the next reconnection runs all of them.
//
// The flow-restore-wait config is set by start_ovs whenever it starts ovs-vswitchd, which then
// has empty flow tables. After a reconnection to an ovs-vswitchd which did not restart, there is
// nothing to remove. While the config is set, ovs-vswitchd neither flushes nor expires the
// existing datapath flows, but it does not handle the packets which miss them either. Packets
// which match an existing datapath flow, as most packets of established connections do, are
// still forwarded. Other packets are dropped, which blocks new connections, and can also cause
// brief drops for established ones.
//
// The config is only removed once a replay has succeeded since the last reconnection, as on
// Agent startup, where the config is removed after the initial flows have been installed. If the
// config was removed while flows are still missing, ovs-vswitchd would handle packets with an
// incomplete pipeline. That can leave existing connections with a conntrack state that outlives
// the replay (see #625), and lets through traffic which a missing NetworkPolicy flow should deny.
//
// This favors correctness over availability. Replay retries are unbounded, so if the replay keeps
// failing after ovs-vswitchd restarts, the config stays set, and new connections through this
// Node fail until a retry succeeds. Giving up after some time and removing the config would
// restore some connectivity, but through a pipeline which may lack default flows, in which case
// most packets would be dropped anyway, or NetworkPolicy flows, in which case traffic would
// bypass these policies. The replayed entries were all accepted by OVS when first installed, so a
// replay which keeps failing points to an OVS issue that needs fixing. The error logged on every
// retry surfaces it.
//
// removeFlowRestoreWait waits for the OVSDB connection, which the OVSDB client restores on its
// own, so it only fails on other errors, e.g. a failed transaction. These are retried like the
// other failed steps.
func (i *Initializer) restoreOVSOnReconnection(ofConnCh <-chan struct{}) {
	startupFlowsPending := i.flowRestoreCompleteCh != nil
	flowRestoreCompleteCh := i.flowRestoreCompleteCh
	// Whether each step has yet to succeed since the last reconnection.
	var replayPending, portConfigsPending bool
	flowRestoreWaitPending := startupFlowsPending
	flowRestoreWaitNotified := false
	var retryCh <-chan time.Time
	retryDelay := ovsRestoreInitialRetryDelay
	for {
		select {
		case _, ok := <-ofConnCh:
			if !ok {
				return
			}
			klog.Info("Reconnected to OVS, restoring OVS state")
			replayPending, portConfigsPending, flowRestoreWaitPending = true, true, true
			retryDelay = ovsRestoreInitialRetryDelay
		case _, ok := <-flowRestoreCompleteCh:
			if !ok {
				startupFlowsPending = false
				flowRestoreCompleteCh = nil
			}
		case <-retryCh:
			if !i.ofClient.IsConnected() {
				// The steps would fail again, e.g. because ovs-vswitchd went away again.
				// The next reconnection runs all of them.
				klog.Info("Not connected to OVS, OVS state will be restored after reconnection")
				retryCh = nil
				continue
			}
			// Retry the steps which are still pending.
		case <-i.stopCh:
			return
		}

		if replayPending {
			klog.Info("Replaying OF flows to OVS bridge")
			if err := i.ofClient.ReplayFlows(); err != nil {
				klog.ErrorS(err, "Failed to replay OF flows, will retry", "retryDelay", retryDelay)
			} else {
				klog.Info("Flow replay completed")
				replayPending = false
			}
		}
		// Restoring the OF port configs does not depend on the flow replay.
		if portConfigsPending {
			klog.Info("Restoring OF port configs to OVS bridge")
			if err := i.restorePortConfigs(); err != nil {
				klog.ErrorS(err, "Failed to restore OF port configs, will retry", "retryDelay", retryDelay)
			} else {
				klog.Info("Port configs restoration completed")
				portConfigsPending = false
			}
		}
		// Removing flow-restore-wait depends on the flow replay: the config must be kept until
		// the flows have been replayed.
		switch {
		case !flowRestoreWaitPending:
			// Already removed since the last reconnection.
		case startupFlowsPending:
			klog.Info("Keeping flow-restore-wait config, if set, until startup flows are installed")
		case replayPending:
			klog.Info("Keeping flow-restore-wait config, if set, until OF flows are replayed")
		default:
			if err := i.removeFlowRestoreWait(); err != nil {
				klog.ErrorS(err, "Failed to remove flow-restore-wait config, will retry", "retryDelay", retryDelay)
			} else {
				flowRestoreWaitPending = false
				if i.flowRestoreWaitRemovedCh != nil && !flowRestoreWaitNotified {
					i.flowRestoreWaitRemovedCh <- nil
					flowRestoreWaitNotified = true
				}
			}
		}

		if !replayPending && !portConfigsPending && !flowRestoreWaitPending {
			retryCh = nil
			continue
		}
		retryCh = time.After(retryDelay)
		retryDelay = min(2*retryDelay, ovsRestoreMaxRetryDelay)
	}
}

// FlowRestoreComplete signals that startup has installed the essential flows and waits until
// flow-restore-wait has been removed by the OVS restoration goroutine.
func (i *Initializer) FlowRestoreComplete() error {
	if i.flowRestoreCompleteCh == nil {
		return nil
	}
	i.flowRestoreCompleteOnce.Do(func() { close(i.flowRestoreCompleteCh) })
	select {
	case err := <-i.flowRestoreWaitRemovedCh:
		return err
	case <-i.stopCh:
		return nil
	}
}

func (i *Initializer) removeFlowRestoreWait() error {
	// Issue #1600: A rare case has been found that the "flow-restore-wait" config was still true even though the delete
	// call below was considered success. At the moment we don't know if it's a race condition caused by "ovs-vsctl set
	// --no-wait" or a problem with OVSDB golang lib or OVSDB itself. To work around it, we check if the config is true
	// before deleting it and if it is false after deleting it, and we will log warnings and retry a few times if
	// anything unexpected happens.
	// If the issue can still happen, it must be that some other code sets the config back after it's deleted.
	getFlowRestoreWait := func() (bool, error) {
		otherConfig, err := i.ovsBridgeClient.GetOVSOtherConfig()
		if err != nil {
			return false, fmt.Errorf("error when getting OVS other config")
		}
		return otherConfig["flow-restore-wait"] == "true", nil
	}

	// "flow-restore-wait" is supposed to be true here.
	err := wait.PollUntilContextTimeout(context.TODO(), 200*time.Millisecond, 2*time.Second, true,
		func(ctx context.Context) (done bool, err error) {
			flowRestoreWait, err := getFlowRestoreWait()
			if err != nil {
				return false, err
			}
			if !flowRestoreWait {
				// If the log is seen and the config becomes true later, we should look at why "ovs-vsctl set --no-wait"
				// doesn't take effect on ovsdb immediately.
				klog.InfoS("flow-restore-wait was not true before the delete call was made, will retry")
				return false, nil
			}
			return true, nil
		})
	if err != nil {
		if wait.Interrupted(err) {
			// This could happen if the method is triggered by OVS disconnection event, in which OVS doesn't restart.
			klog.Info("flow-restore-wait was not true, skip cleaning it up")
			return nil
		}
		return err
	}
	for retries := 0; retries < 3; retries++ {
		// ovs-vswitchd is started with flow-restore-wait set to true for the following reasons:
		// 1. It prevents packets from being mishandled by ovs-vswitchd in its default fashion,
		//    which could affect existing connections' conntrack state and cause issues like #625.
		// 2. It prevents ovs-vswitchd from flushing or expiring previously set datapath flows,
		//    so existing connections can achieve 0 downtime during OVS restart.
		// As a result, we remove the config here after restoring necessary flows.
		klog.Info("Cleaning up flow-restore-wait config")
		if err := i.ovsBridgeClient.DeleteOVSOtherConfig([]string{"flow-restore-wait"}); err != nil {
			return fmt.Errorf("error when cleaning up flow-restore-wait config: %v", err)
		}
		flowRestoreWait, err := getFlowRestoreWait()
		if err != nil {
			return err
		}
		if flowRestoreWait {
			// If it is seen, we should look at OVSDB golang lib and OVS.
			klog.InfoS("flow-restore-wait was still true even though the delete call was considered success")
			continue
		}
		klog.Info("Cleaned up flow-restore-wait config")
		return nil
	}
	return fmt.Errorf("error when cleaning up flow-restore-wait config: delete calls failed to take effect")
}

// setupGatewayInterface creates the host gateway interface which is an internal port on OVS. The ofport for host
// gateway interface is predefined, so invoke CreateInternalPort with a specific ofport_request
func (i *Initializer) setupGatewayInterface() error {
	// Create host Gateway port if it does not exist
	gatewayIface, portExists := i.ifaceStore.GetInterface(i.hostGateway)
	if !portExists {
		klog.V(2).Infof("Creating gateway port %s on OVS bridge", i.hostGateway)
		externalIDs := map[string]string{
			interfacestore.AntreaInterfaceTypeKey: interfacestore.AntreaGateway,
		}
		mac := util.GenerateRandomMAC()
		gwPortUUID, err := i.ovsBridgeClient.CreateInternalPort(i.hostGateway, config.DefaultHostGatewayOFPort, mac.String(), externalIDs)
		if err != nil {
			klog.ErrorS(err, "Failed to create gateway port on OVS bridge", "port", i.hostGateway)
			return err
		}
		gwPort, err := i.ovsBridgeClient.GetOFPort(i.hostGateway)
		if err != nil {
			klog.ErrorS(err, "Failed to get gateway ofport", "port", i.hostGateway)
			return err
		}
		klog.InfoS("Allocated OpenFlow port for gateway interface", "port", i.hostGateway, "ofPort", gwPort)
		gatewayIface = interfacestore.NewGatewayInterface(i.hostGateway, mac)
		gatewayIface.OVSPortConfig = &interfacestore.OVSPortConfig{PortUUID: gwPortUUID, OFPort: gwPort}
		i.ifaceStore.AddInterface(gatewayIface)
	} else {
		klog.V(2).InfoS("Gateway port already exists on OVS bridge", "name", i.hostGateway, "ofPort", gatewayIface.OFPort)
	}

	// Idempotent operation to set the gateway's MTU: we perform this operation regardless of
	// whether the gateway interface already exists, as the desired MTU may change across
	// restarts.
	klog.V(4).Infof("Setting gateway interface %s MTU to %d", i.hostGateway, i.networkConfig.InterfaceMTU)

	if err := i.configureGatewayInterface(gatewayIface); err != nil {
		return err
	}
	if err := i.setInterfaceMTU(i.hostGateway, i.networkConfig.InterfaceMTU); err != nil {
		return err
	}
	// Set arp_announce to 1 on Linux platform to make the ARP requests sent on the gateway
	// interface always use the gateway IP as the source IP, otherwise the ARP requests would be
	// dropped by ARP SpoofGuard flow.
	if i.nodeConfig.GatewayConfig.IPv4 != nil {
		if err := setInterfaceARPAnnounce(gatewayIface.InterfaceName, 1); err != nil {
			return err
		}
	}
	if err := i.setTXChecksumOffloadOnGateway(); err != nil {
		return err
	}

	return nil
}

func (i *Initializer) configureGatewayInterface(gatewayIface *interfacestore.InterfaceConfig) error {
	var gwMAC net.HardwareAddr
	var gwLinkIdx int
	var err error
	// Host link might not be queried at once after creating OVS internal port; retry max 5 times with 1s
	// delay each time to ensure the link is ready.
	for retry := 0; retry < maxRetryForHostLink; retry++ {
		gwMAC, gwLinkIdx, err = setLinkUp(i.hostGateway)
		if err == nil {
			break
		}
		if _, ok := err.(util.LinkNotFound); ok {
			klog.V(2).Infof("Not found host link for gateway %s, retry after 1s", i.hostGateway)
			time.Sleep(1 * time.Second)
			continue
		}
		return err
	}

	if err != nil {
		klog.Errorf("Failed to find host link for gateway %s: %v", i.hostGateway, err)
		return err
	}
	// Persist the MAC configured in the network interface when the gatewayIface.MAC is not set. This may
	// happen in upgrade case.
	// Note the "mac" field in Windows OVS internal Interface has no impact on the network adapter's actual MAC,
	// set it to the same value just to keep consistency.
	if !bytes.Equal(gatewayIface.MAC, gwMAC) {
		gatewayIface.MAC = gwMAC
		if err := i.ovsBridgeClient.SetInterfaceMAC(gatewayIface.InterfaceName, gwMAC); err != nil {
			klog.ErrorS(err, "Failed to persist interface MAC address", "interface", gatewayIface.InterfaceName, "mac", gwMAC)
		}
	}
	i.nodeConfig.GatewayConfig = &config.GatewayConfig{
		Name:      i.hostGateway,
		MAC:       gwMAC,
		LinkIndex: gwLinkIdx,
		OFPort:    uint32(gatewayIface.OFPort),
	}
	gatewayIface.IPs = []net.IP{}
	if i.networkConfig.TrafficEncapMode.IsNetworkPolicyOnly() {
		// Assign IP to gw as required by SpoofGuard.
		if i.nodeConfig.NodeIPv4Addr != nil {
			i.nodeConfig.GatewayConfig.IPv4 = i.nodeConfig.NodeTransportIPv4Addr.IP
			gatewayIface.IPs = append(gatewayIface.IPs, i.nodeConfig.NodeTransportIPv4Addr.IP)
		}
		if i.nodeConfig.NodeIPv6Addr != nil {
			i.nodeConfig.GatewayConfig.IPv6 = i.nodeConfig.NodeTransportIPv6Addr.IP
			gatewayIface.IPs = append(gatewayIface.IPs, i.nodeConfig.NodeTransportIPv6Addr.IP)
		}
		// No need to assign local CIDR to gw0 because local CIDR is not managed by Antrea
		return nil
	}

	// Allocate the gateway IP address for each Pod CIDR allocated to the Node. For each CIDR,
	// the first address in the subnet is assigned to the host gateway interface.
	podCIDRs := []*net.IPNet{i.nodeConfig.PodIPv4CIDR, i.nodeConfig.PodIPv6CIDR}
	if err := i.allocateGatewayAddresses(podCIDRs, gatewayIface); err != nil {
		return err
	}

	return nil
}

func (i *Initializer) setupDefaultTunnelInterface() error {
	tunnelPortName := i.nodeConfig.DefaultTunName
	tunnelIface, portExists := i.ifaceStore.GetInterface(tunnelPortName)
	localIP := i.getTunnelPortLocalIP()
	localIPStr := ""
	if localIP != nil {
		localIPStr = localIP.String()
	}

	// The correct OVS tunnel type to use GRE with an IPv6 overlay is
	// "ip6gre" and not "gre". While it would be possible to support GRE for
	// an IPv6-only cluster (by simply setting the tunnel type to "ip6gre"),
	// things would be more complicated for a dual-stack cluster. For such a
	// cluster, we have both IPv4 and IPv6 tunnels for inter-Node
	// traffic. We would therefore need to create 2 default tunnel ports:
	// one with type "gre" and one with type "ip6gre". This would introduce
	// some complexity as the code currently assumes that we have a single
	// default tunnel port. So for now, we just reject configurations that
	// request a GRE tunnel when the Node network supports IPv6.
	// See https://github.com/antrea-io/antrea/issues/3150
	if (i.networkConfig.TrafficEncapMode.SupportsEncap() ||
		i.networkConfig.TrafficEncapMode == config.TrafficEncapModeNoEncap && i.networkConfig.EnableEgress) &&
		i.networkConfig.TunnelType == ovsconfig.GRETunnel &&
		i.nodeConfig.NodeIPv6Addr != nil {
		return fmt.Errorf("GRE tunnel type is not supported for IPv6 overlay")
	}

	// Enabling UDP checksum can greatly improve the performance for Geneve and
	// VXLAN tunnels by triggering GRO on the receiver for old Linux kernel versions.
	// It's not necessary for new Linux kernel versions with the following patch:
	// https://github.com/torvalds/linux/commit/89e5c58fc1e2857ccdaae506fb8bc5fed57ee063.
	shouldEnableCsum := i.networkConfig.TunnelCsum && (i.networkConfig.TunnelType == ovsconfig.GeneveTunnel || i.networkConfig.TunnelType == ovsconfig.VXLANTunnel)
	createTunnelInterface := i.networkConfig.NeedsTunnelInterface()

	// Check the default tunnel port.
	if portExists {
		if createTunnelInterface &&
			tunnelIface.TunnelInterfaceConfig.Type == i.networkConfig.TunnelType &&
			tunnelIface.TunnelInterfaceConfig.DestinationPort == i.networkConfig.TunnelPort &&
			tunnelIface.TunnelInterfaceConfig.LocalIP.Equal(localIP) {
			klog.V(2).InfoS("Tunnel port already exists on OVS bridge", "name", tunnelPortName, "ofPort", tunnelIface.OFPort)
			if shouldEnableCsum != tunnelIface.TunnelInterfaceConfig.Csum {
				klog.InfoS("Updating csum for tunnel port", "port", tunnelPortName, "csum", shouldEnableCsum)
				if err := i.setTunnelCsum(tunnelPortName, shouldEnableCsum); err != nil {
					return fmt.Errorf("failed to update csum for tunnel port %s to %v: %v", tunnelPortName, shouldEnableCsum, err)
				}
				tunnelIface.TunnelInterfaceConfig.Csum = shouldEnableCsum
			}
			i.nodeConfig.TunnelOFPort = uint32(tunnelIface.OFPort)
			return nil
		}

		if err := i.ovsBridgeClient.DeletePort(tunnelIface.PortUUID); err != nil {
			if createTunnelInterface {
				return fmt.Errorf("failed to remove tunnel port %s with wrong tunnel type: %s", tunnelPortName, err)
			}
			klog.Errorf("Failed to remove tunnel port %s in NoEncapMode: %v", tunnelPortName, err)
		} else {
			klog.Infof("Removed tunnel port %s with tunnel type: %s", tunnelPortName, tunnelIface.TunnelInterfaceConfig.Type)
			i.ifaceStore.DeleteInterface(tunnelIface)
		}
	}

	// Create the default tunnel port and interface.
	if createTunnelInterface {
		if tunnelPortName != defaultTunInterfaceName {
			// Reset the tunnel interface name to the desired name before
			// recreating the tunnel port and interface.
			tunnelPortName = defaultTunInterfaceName
			i.nodeConfig.DefaultTunName = tunnelPortName
		}
		externalIDs := map[string]string{
			interfacestore.AntreaInterfaceTypeKey: interfacestore.AntreaTunnel,
		}
		extraOptions := map[string]string{}
		if i.networkConfig.TunnelPort != 0 {
			extraOptions["dst_port"] = strconv.Itoa(int(i.networkConfig.TunnelPort))
		}
		tunnelPortUUID, err := i.ovsBridgeClient.CreateTunnelPortExt(tunnelPortName,
			i.networkConfig.TunnelType, config.DefaultTunOFPort, shouldEnableCsum, localIPStr, "", "", "", extraOptions, externalIDs)
		if err != nil {
			klog.ErrorS(err, "Failed to create tunnel port on OVS bridge", "port", tunnelPortName, "type", i.networkConfig.TunnelType)
			return err
		}
		tunPort, err := i.ovsBridgeClient.GetOFPort(tunnelPortName)
		if err != nil {
			klog.ErrorS(err, "Failed to get tunnel ofport on OVS bridge", "port", tunnelPortName, "type", i.networkConfig.TunnelType)
			return err
		}
		klog.InfoS("Allocated OpenFlow port for tunnel interface", "port", tunnelPortName, "ofPort", tunPort)
		ovsPortConfig := &interfacestore.OVSPortConfig{PortUUID: tunnelPortUUID, OFPort: tunPort}
		tunnelIface = interfacestore.NewTunnelInterface(tunnelPortName, i.networkConfig.TunnelType, i.networkConfig.TunnelPort, localIP, shouldEnableCsum, ovsPortConfig)
		i.ifaceStore.AddInterface(tunnelIface)
		i.nodeConfig.TunnelOFPort = uint32(tunPort)
	}
	return nil
}

func (i *Initializer) setTunnelCsum(tunnelPortName string, enable bool) error {
	options, err := i.ovsBridgeClient.GetInterfaceOptions(tunnelPortName)
	if err != nil {
		return fmt.Errorf("error getting interface options: %w", err)
	}

	updatedOptions := make(map[string]string)
	for k, v := range options {
		updatedOptions[k] = v
	}
	updatedOptions["csum"] = strconv.FormatBool(enable)
	return i.ovsBridgeClient.SetInterfaceOptions(tunnelPortName, updatedOptions)
}

func (i *Initializer) waitForK8sNode(ctx context.Context, nodeName string) (*v1.Node, error) {
	ctx, cancel := context.WithTimeout(ctx, getNodeTimeout)
	defer cancel()
	var node *v1.Node
	if err := wait.PollUntilContextCancel(ctx, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		var err error
		// Use a 10s timeout instead of relying on the default dial timeout of 30s. This way we can avoid long
		// TCP retry intervals when using the ClusterIP to access the K8s API and when kube-proxy has not
		// installed the rules for the kubernetes Service yet.
		// If we exceed the deadline, we will have the opportunity to retry several times before the deadline
		// for the parent context is exceeded.
		// Note that because 10s is greater than the poll interval (5s), the condition function will be called
		// again immediately.
		clientCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		node, err = i.client.CoreV1().Nodes().Get(clientCtx, nodeName, metav1.GetOptions{})
		if errors.Is(err, context.DeadlineExceeded) {
			klog.InfoS("Waiting for K8s API to become available")
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("failed to get Node with name %q from K8s: %w", nodeName, err)
		}
		return true, nil
	}); err != nil {
		if wait.Interrupted(err) {
			return nil, fmt.Errorf("K8s API did not become available: %w", err)
		}
		return nil, err
	}
	if i.networkConfig.TrafficEncapMode.IsNetworkPolicyOnly() {
		return node, nil
	}
	hasPodCIDR := func(node *v1.Node) bool {
		return len(node.Spec.PodCIDRs) > 0 || len(node.Spec.PodCIDR) > 0
	}
	if hasPodCIDR(node) {
		return node, nil
	}
	// Immediate is false because we just checked the condition by calling hasPodCIDR on a
	// "fresh" Node object, and there is no point in getting the Node again until we wait for
	// one interval.
	if err := wait.PollUntilContextCancel(ctx, 5*time.Second, false, func(ctx context.Context) (bool, error) {
		var err error
		node, err = i.client.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
		if err != nil {
			return false, fmt.Errorf("failed to get Node with name %q from K8s: %w", nodeName, err)
		}
		return hasPodCIDR(node), nil
	}); err != nil {
		if wait.Interrupted(err) {
			klog.ErrorS(err, "Spec.PodCIDR is empty for Node. Please make sure --allocate-node-cidrs is enabled "+
				"for kube-controller-manager and --cluster-cidr specifies a sufficient CIDR range, or nodeIPAM is "+
				"enabled for antrea-controller", "nodeName", nodeName)
			return nil, fmt.Errorf("Spec.PodCIDR is empty for Node %q", nodeName)
		}
	}
	return node, nil
}

// initK8sNodeLocalConfig retrieves node's subnet CIDR from node.spec.PodCIDR, which is used for IPAM and setup
// host gateway interface.
func (i *Initializer) initK8sNodeLocalConfig(ctx context.Context, nodeName string) error {
	node, err := i.waitForK8sNode(ctx, nodeName)
	if err != nil {
		return err
	}

	// nodeInterface is the interface that has K8s Node IP. transportInterface is the interface that is used for
	// tunneling or routing the traffic across Nodes. It defaults to nodeInterface and can be overridden by the
	// configuration parameters TransportInterface and TransportInterfaceCIDRs.
	var nodeInterface, transportInterface *net.Interface
	// nodeIPv4Addr and nodeIPv6Addr are the IP addresses of nodeInterface.
	// transportIPv4Addr and transportIPv6Addr are the IP addresses of transportInterface.
	var nodeIPv4Addr, nodeIPv6Addr, transportIPv4Addr, transportIPv6Addr *net.IPNet
	// Find the interface configured with Node IP and use it for Pod traffic.
	ipAddrs, err := k8s.GetNodeAddrs(node)
	if err != nil {
		return fmt.Errorf("failed to obtain local IP addresses from K8s: %w", err)
	}
	nodeIPv4Addr, nodeIPv6Addr, nodeInterface, err = i.getNodeInterfaceFromIP(ipAddrs)
	if err != nil {
		return fmt.Errorf("failed to get local IPNet device with IP %v: %v", ipAddrs, err)
	}
	transportIPv4Addr = nodeIPv4Addr
	transportIPv6Addr = nodeIPv6Addr
	transportInterface = nodeInterface
	if i.networkConfig.TransportIface != "" {
		// Find the configured transport interface, and update its IP address in Node's annotation.
		transportIPv4Addr, transportIPv6Addr, transportInterface, err = getTransportIPNetDeviceByNameFn(i.networkConfig.TransportIface, i.ovsBridge)
		if err != nil {
			return fmt.Errorf("failed to get local IPNet device with transport interface %s: %v", i.networkConfig.TransportIface, err)
		}
		klog.InfoS("Updating Node transport addresses annotation")
		var ips []string
		if transportIPv4Addr != nil {
			ips = append(ips, transportIPv4Addr.IP.String())
		}
		if transportIPv6Addr != nil {
			ips = append(ips, transportIPv6Addr.IP.String())
		}
		if err := i.patchNodeAnnotations(nodeName, types.NodeTransportAddressAnnotationKey, strings.Join(ips, ",")); err != nil {
			return err
		}
	} else if len(i.networkConfig.TransportIfaceCIDRs) > 0 {
		transportIPv4Addr, transportIPv6Addr, transportInterface, err = getIPNetDeviceByCIDRs(i.networkConfig.TransportIfaceCIDRs)
		if err != nil {
			return fmt.Errorf("failed to get local IPNet device with transport Address CIDR %s: %v", i.networkConfig.TransportIfaceCIDRs, err)
		}
		var ips []string
		if transportIPv4Addr != nil {
			ips = append(ips, transportIPv4Addr.IP.String())
		}
		if transportIPv6Addr != nil {
			ips = append(ips, transportIPv6Addr.IP.String())
		}
		klog.InfoS("Updating Node transport addresses annotation")
		if err := i.patchNodeAnnotations(nodeName, types.NodeTransportAddressAnnotationKey, strings.Join(ips, ",")); err != nil {
			return err
		}
	} else {
		// Remove the existing annotation "transport-address" if transportInterface is not set in the configuration.
		if node.Annotations[types.NodeTransportAddressAnnotationKey] != "" {
			klog.InfoS("Removing Node transport address annotation")
			i.patchNodeAnnotations(nodeName, types.NodeTransportAddressAnnotationKey, nil)
		}
	}

	// Update the Node's MAC address in the annotations of the Node. The MAC address will be used for direct routing by
	// OVS in noencap case on Windows Nodes. As a mixture of Linux and Windows nodes is possible, Linux Nodes' MAC
	// addresses should be reported too to make them discoverable for Windows Nodes.
	if i.networkConfig.TrafficEncapMode.SupportsNoEncap() {
		klog.InfoS("Updating Node MAC annotation")
		if err := i.patchNodeAnnotations(nodeName, types.NodeMACAddressAnnotationKey, transportInterface.HardwareAddr.String()); err != nil {
			return err
		}
	}

	i.nodeConfig = &config.NodeConfig{
		UID:                        node.UID,
		Name:                       nodeName,
		Type:                       config.K8sNode,
		OVSBridge:                  i.ovsBridge,
		DefaultTunName:             defaultTunInterfaceName,
		NodeIPv4Addr:               nodeIPv4Addr,
		NodeIPv6Addr:               nodeIPv6Addr,
		NodeTransportInterfaceName: transportInterface.Name,
		NodeTransportIPv4Addr:      transportIPv4Addr,
		NodeTransportIPv6Addr:      transportIPv6Addr,
		UplinkNetConfig:            new(config.AdapterNetConfig),
		NodeTransportInterfaceMTU:  transportInterface.MTU,
		WireGuardConfig:            i.wireGuardConfig,
	}

	i.networkConfig.InterfaceMTU, err = i.getInterfaceMTU(transportInterface)
	if err != nil {
		return err
	}
	klog.InfoS("Got Interface MTU", "MTU", i.networkConfig.InterfaceMTU)

	if i.networkConfig.TrafficEncapMode.IsNetworkPolicyOnly() {
		return nil
	}

	// Parse all PodCIDRs first, so that we can support IPv4/IPv6 dual-stack configurations.
	if node.Spec.PodCIDRs != nil {
		for _, podCIDR := range node.Spec.PodCIDRs {
			_, localSubnet, err := net.ParseCIDR(podCIDR)
			if err != nil {
				klog.ErrorS(err, "Failed to parse subnet from Pod CIDR string", "CIDR", podCIDR)
				return err
			}
			if localSubnet.IP.To4() != nil {
				if i.nodeConfig.PodIPv4CIDR != nil {
					klog.InfoS("One IPv4 PodCIDR is already configured on this Node, ignoring the IPv4 Subnet CIDR", "subnet", localSubnet)
				} else {
					i.nodeConfig.PodIPv4CIDR = localSubnet
					klog.V(2).InfoS("Configured IPv4 Subnet CIDR on this Node", "subnet", localSubnet)
				}
				continue
			}
			if i.nodeConfig.PodIPv6CIDR != nil {
				klog.InfoS("One IPv6 PodCIDR is already configured on this Node, ignoring the IPv6 Subnet CIDR", "subnet", localSubnet)
			} else {
				i.nodeConfig.PodIPv6CIDR = localSubnet
				klog.V(2).InfoS("Configured IPv6 Subnet CIDR on this Node", "subnet", localSubnet)
			}
		}
		return nil
	}
	// at this stage, node.Spec.PodCIDR is guaranteed to NOT be empty
	_, localSubnet, err := net.ParseCIDR(node.Spec.PodCIDR)
	if err != nil {
		return fmt.Errorf("failed to parse subnet from CIDR string %s: %w", node.Spec.PodCIDR, err)
	}
	if localSubnet.IP.To4() != nil {
		i.nodeConfig.PodIPv4CIDR = localSubnet
	} else {
		i.nodeConfig.PodIPv6CIDR = localSubnet
	}
	return nil
}

// waitForIPsecMonitorDaemon checks if preconditions are met for using IPsec.
func (i *Initializer) waitForIPsecMonitorDaemon() error {
	// At the time the agent is initialized and this code is executed, the
	// OVS daemons are already running given that we have successfully
	// connected to OVSDB. Given that the start_ovs script deletes existing
	// PID files before starting the OVS daemons, it is safe to assume that
	// if this file exists, the IPsec monitor is indeed running.
	const ovsMonitorIPSecPID = "/var/run/openvswitch/ovs-monitor-ipsec.pid"
	timer := clock.NewTimer(10 * time.Second)
	defer timer.Stop()
	ticker := clock.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		if _, err := defaultFs.Stat(ovsMonitorIPSecPID); err == nil {
			klog.V(2).Infof("OVS IPsec monitor seems to be present")
			break
		}
		select {
		case <-ticker.C():
			continue
		case <-timer.C():
			return fmt.Errorf("IPsec was requested, but the OVS IPsec monitor does not seem to be running")
		}
	}
	return nil
}

// initializeWireguard checks if preconditions are met for using WireGuard and initializes WireGuard client or cleans up.
func (i *Initializer) initializeWireGuard() error {
	i.wireGuardConfig.MTU = i.nodeConfig.NodeTransportInterfaceMTU - i.networkConfig.WireGuardMTUDeduction
	// The Windows implementation of wireguard.New always returns an error, but
	// this code is shared across platforms, hence the SA4023 suppressions below.
	wgClient, err := wireguard.New(i.nodeConfig, i.wireGuardConfig) //nolint:staticcheck // SA4023
	if err != nil {                                                 //nolint:staticcheck // SA4023
		return err
	}

	i.wireGuardClient = wgClient
	publicKey, err := i.wireGuardClient.Init(nil, nil)
	if err != nil {
		return err
	}

	patch, _ := json.Marshal(map[string]interface{}{
		"metadata": map[string]interface{}{
			"annotations": map[string]string{
				types.NodeWireGuardPublicAnnotationKey: publicKey,
			},
		},
	})
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		_, err := i.client.CoreV1().Nodes().Patch(context.TODO(), i.nodeConfig.Name, apitypes.MergePatchType, patch, metav1.PatchOptions{}, "status")
		return err
	}); err != nil {
		return fmt.Errorf("error when patching the Node with the '%s' annotation: %w", types.NodeWireGuardPublicAnnotationKey, err)
	}
	return err
}

// readIPSecPSK reads the IPsec PSK value from environment variable ANTREA_IPSEC_PSK
func (i *Initializer) readIPSecPSK() error {
	i.networkConfig.IPsecConfig.PSK = os.Getenv(ipsecPSKEnvKey)
	if i.networkConfig.IPsecConfig.PSK == "" {
		return fmt.Errorf("IPsec PSK environment variable '%s' is not set or is empty", ipsecPSKEnvKey)
	}

	// Usually one does not want to log the secret data.
	klog.V(4).Infof("IPsec PSK value: %s", i.networkConfig.IPsecConfig.PSK)
	return nil
}

func getLastRoundNum(bridgeClient ovsconfig.OVSBridgeClient) (uint64, error) {
	extIDs, ovsCfgErr := bridgeClient.GetExternalIDs()
	if ovsCfgErr != nil {
		return 0, fmt.Errorf("error getting external IDs: %w", ovsCfgErr)
	}
	roundNumValue, exists := extIDs[roundNumKey]
	if !exists {
		return 0, fmt.Errorf("no round number found in OVSDB")
	}
	num, err := strconv.ParseUint(roundNumValue, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("error parsing last round number %v: %w", num, err)
	}
	return num, nil
}

func saveRoundNum(num uint64, bridgeClient ovsconfig.OVSBridgeClient) error {
	extIDs, ovsCfgErr := bridgeClient.GetExternalIDs()
	if ovsCfgErr != nil {
		return fmt.Errorf("error getting external IDs: %w", ovsCfgErr)
	}
	updatedExtIDs := make(map[string]string)
	for k, v := range extIDs {
		updatedExtIDs[k] = v
	}
	updatedExtIDs[roundNumKey] = fmt.Sprint(num)
	return bridgeClient.SetExternalIDs(updatedExtIDs)
}

func getRoundInfo(bridgeClient ovsconfig.OVSBridgeClient) types.RoundInfo {
	roundInfo := types.RoundInfo{}
	num, err := getLastRoundNum(bridgeClient)
	if err != nil {
		klog.Infof("No round number found in OVSDB, using %v", initialRoundNum)
		// We use a fixed value instead of a randomly-generated value to ensure that stale
		// flows can be properly deleted in case of multiple rapid restarts when the agent
		// is first deployed to a Node.
		num = initialRoundNum
	} else {
		roundInfo.PrevRoundNum = new(uint64)
		*roundInfo.PrevRoundNum = num
		num++
	}

	num %= 1 << cookie.BitwidthRound
	klog.Infof("Using round number %d", num)
	roundInfo.RoundNum = num

	return roundInfo
}

func (i *Initializer) getInterfaceMTU(transportInterface *net.Interface) (int, error) {
	if i.mtu != 0 {
		return i.mtu, nil
	}
	mtu := transportInterface.MTU
	// Make sure MTU is set on the interface.
	if mtu <= 0 {
		return 0, fmt.Errorf("failed to fetch Node MTU: %d", mtu)
	}

	isIPv6 := i.nodeConfig.NodeIPv6Addr != nil
	mtu -= i.networkConfig.CalculateMTUDeduction(isIPv6)
	if i.networkConfig.TrafficEncapMode.SupportsEncap() ||
		i.networkConfig.TrafficEncapMode == config.TrafficEncapModeNoEncap && i.networkConfig.EnableEgress {
		// See comment for ovsTunnelMaxMTU constant above.
		mtu = min(mtu, ovsTunnelMaxMTU)
	}

	return mtu, nil
}

func (i *Initializer) allocateGatewayAddresses(localSubnets []*net.IPNet, gatewayIface *interfacestore.InterfaceConfig) error {
	var gwIPs []*net.IPNet
	for _, localSubnet := range localSubnets {
		if localSubnet == nil {
			continue
		}
		subnetID := localSubnet.IP.Mask(localSubnet.Mask)
		gwIP := &net.IPNet{IP: ip.NextIP(subnetID), Mask: localSubnet.Mask}
		gwIPs = append(gwIPs, gwIP)
	}
	if len(gwIPs) == 0 {
		return nil
	}

	// Check IP address configuration on existing interface first, return if the interface has the desired addresses.
	// We perform this check unconditionally, even if the OVS port does not exist when this function is called
	// (i.e. portExists is false). Indeed, it may be possible for the interface to exist even if the OVS bridge does
	// not exist.
	// Configure any missing IP address on the interface. Remove any extra IP address that may exist.
	if err := configureLinkAddresses(i.nodeConfig.GatewayConfig.LinkIndex, gwIPs); err != nil {
		return err
	}
	// Periodically check whether IP configuration of the gateway is correct.
	// Terminate when stopCh is closed.
	go wait.Until(func() {
		if err := configureLinkAddresses(i.nodeConfig.GatewayConfig.LinkIndex, gwIPs); err != nil {
			klog.Errorf("Failed to check IP configuration of the gateway: %v", err)
		}
	}, 60*time.Second, i.stopCh)

	for _, gwIP := range gwIPs {
		if gwIP.IP.To4() != nil {
			i.nodeConfig.GatewayConfig.IPv4 = gwIP.IP
		} else {
			i.nodeConfig.GatewayConfig.IPv6 = gwIP.IP
		}

		gatewayIface.IPs = append(gatewayIface.IPs, gwIP.IP)
	}

	return nil
}

func (i *Initializer) patchNodeAnnotations(nodeName, key string, value interface{}) error {
	patch, _ := json.Marshal(map[string]interface{}{
		"metadata": map[string]interface{}{
			"annotations": map[string]interface{}{
				key: value,
			},
		},
	})
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		_, err := i.client.CoreV1().Nodes().Patch(context.TODO(), nodeName, apitypes.MergePatchType, patch, metav1.PatchOptions{}, "status")
		return err
	}); err != nil {
		klog.ErrorS(err, "Failed to patch Node annotation", "key", key, "value", value)
		return err
	}
	return nil
}

// getNodeInterfaceFromIP returns the IPv4/IPv6 configuration, and the associated interface according the give nodeIPs.
// When searching the Node interface, antrea-gw0 is ignored because it is configured with the same address as Node IP
// with NetworkPolicyOnly mode on public cloud setup, e.g., EKS.
func (i *Initializer) getNodeInterfaceFromIP(nodeIPs *utilip.DualStackIPs) (v4IPNet *net.IPNet, v6IPNet *net.IPNet, iface *net.Interface, err error) {
	return getIPNetDeviceFromIP(nodeIPs, sets.New[string](i.hostGateway))
}

func (i *Initializer) initNodeLocalConfig(ctx context.Context) error {
	nodeName, err := env.GetNodeName()
	if err != nil {
		return err
	}
	if i.nodeType == config.K8sNode {
		if err := i.initK8sNodeLocalConfig(ctx, nodeName); err != nil {
			return err
		}

		i.networkConfig.IPv4Enabled, err = config.IsIPv4Enabled(i.nodeConfig, i.networkConfig.TrafficEncapMode)
		if err != nil {
			return err
		}
		i.networkConfig.IPv6Enabled, err = config.IsIPv6Enabled(i.nodeConfig, i.networkConfig.TrafficEncapMode)
		if err != nil {
			return err
		}

		return nil
	}
	if err := i.initVMLocalConfig(nodeName); err != nil {
		return err
	}
	// Only IPv4 is supported on a VM Node.
	i.networkConfig.IPv4Enabled = true
	return nil
}

func (i *Initializer) initVMLocalConfig(nodeName string) error {
	var en *v1alpha1.ExternalNode
	klog.InfoS("Initializing VM config", "ExternalNode", nodeName)
	if err := wait.PollUntilContextCancel(wait.ContextForChannel(i.stopCh), 10*time.Second, true, func(ctx context.Context) (done bool, err error) {
		en, err = i.crdClient.CrdV1alpha1().ExternalNodes(i.externalNodeNamespace).Get(context.TODO(), nodeName, metav1.GetOptions{})
		if err != nil {
			return false, nil
		}
		return true, nil
	}); err != nil {
		klog.Info("Stopped waiting for ExternalNode")
		return err
	}

	if err := i.setVMNodeConfig(en, nodeName); err != nil {
		return err
	}
	klog.InfoS("Finished VM config initialization", "ExternalNode", nodeName)
	return nil
}

// prepareOVSBridge operates OVS bridge.
func (i *Initializer) prepareOVSBridge() error {
	if i.nodeType == config.K8sNode {
		return i.prepareOVSBridgeForK8sNode()
	}
	return i.prepareOVSBridgeForVM()
}

// setOVSDatapath generates a static datapath ID for OVS bridge so that the OFSwitch identifier is not
// changed after the physical interface is attached on the switch.
func (i *Initializer) setOVSDatapath() error {
	otherConfig, err := i.ovsBridgeClient.GetOVSOtherConfig()
	if err != nil {
		klog.ErrorS(err, "Failed to read OVS bridge other_config")
		return err
	}
	// Check if "datapath-id" exists in "other_config" on OVS bridge or not, and return directly if yes.
	// Note: function `ovsBridgeClient.GetDatapathID` is not used here, because OVS always has data in "datapath_id"
	// field. If "datapath-id" is not explicitly set in "other_config", the datapath ID in use may change when uplink
	// is attached on OVS.
	if _, exists := otherConfig[ovsconfig.OVSOtherConfigDatapathIDKey]; exists {
		return nil
	}
	datapathID := util.GenerateOVSDatapathID("")
	if err := i.ovsBridgeClient.SetDatapathID(datapathID); err != nil {
		klog.ErrorS(err, "Failed to set OVS bridge datapath_id", "datapathID", datapathID)
		return err
	}
	return nil
}
