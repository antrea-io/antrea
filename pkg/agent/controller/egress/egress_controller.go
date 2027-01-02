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

package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/client"
	"antrea.io/antrea/v2/pkg/agent/interfacestore"
	"antrea.io/antrea/v2/pkg/agent/ipassigner"
	"antrea.io/antrea/v2/pkg/agent/ipassigner/linkmonitor"
	"antrea.io/antrea/v2/pkg/agent/memberlist"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/route"
	"antrea.io/antrea/v2/pkg/agent/servicecidr"
	"antrea.io/antrea/v2/pkg/agent/types"
	cpv1b2 "antrea.io/antrea/v2/pkg/apis/controlplane/v1beta2"
	crdv1b1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	crdv1b2 "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
	clientsetversioned "antrea.io/antrea/v2/pkg/client/clientset/versioned"
	"antrea.io/antrea/v2/pkg/client/clientset/versioned/scheme"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions/crd/v1beta2"
	crdlisters "antrea.io/antrea/v2/pkg/client/listers/crd/v1beta2"
	"antrea.io/antrea/v2/pkg/controller/crdconversion"
	"antrea.io/antrea/v2/pkg/controller/metrics"
	"antrea.io/antrea/v2/pkg/util/channel"
	"antrea.io/antrea/v2/pkg/util/k8s"
)

const (
	controllerName = "AntreaAgentEgressController"
	// How long to wait before retrying the processing of an Egress change.
	minRetryDelay = 5 * time.Second
	maxRetryDelay = 300 * time.Second
	// Allow independent address notifications to arrive before reporting a detection failure.
	egressIPDetectionGracePeriod   = 5 * time.Second
	egressIPDetectionRetryInterval = time.Second
	// How long to wait before advertising the Egress IPs again after taking them over. It matches
	// the interval between ARP announcements (ANNOUNCE_INTERVAL) in RFC 5227.
	egressIPReadvertiseDelay = 2 * time.Second
	// Default number of workers processing an Egress change.
	defaultWorkers = 4
	// Disable resyncing.
	resyncPeriod time.Duration = 0
	// minEgressMark is the minimum mark of Egress IPs can be configured on a Node.
	minEgressMark = 1
	// maxEgressMark is the maximum mark of Egress IPs can be configured on a Node.
	maxEgressMark = 255

	egressIPIndex       = "egressIP"
	externalIPPoolIndex = "externalIPPool"

	// egressDummyDevice is the dummy device that holds the Egress IPs configured to the system by antrea-agent.
	egressDummyDevice = "antrea-egress0"
)

var maxSubnetsPerNodes = types.MaxRequestEgressRouteTable - types.MinRequestEgressRouteTable + 1

var emptyWatch = watch.NewEmptyWatch()

var newIPAssigner = ipassigner.NewIPAssigner

// egressState keeps the actual state of an Egress that has been realized.
type egressState struct {
	// The realized IPs, in spec order. A change requires removing the previous Pod flows.
	egressIPs []string
	// The per-family subnet configuration of the realized datapath, in spec order.
	realizedSubnets []*crdv1b2.SubnetInfo
	// The actual datapath mark of this Egress. Used to check if the mark changes since last process.
	mark uint32
	// The actual openflow ports for which we have installed SNAT rules. Used to identify stale openflow ports when
	// updating or deleting an Egress.
	ofPorts sets.Set[int32]
	// The actual Pods of the Egress. Used to identify stale Pods when updating or deleting an Egress.
	pods sets.Set[string]
	// Track the detection grace period for the current assignment.
	ipDetectionNode      string
	ipDetectionStartTime time.Time
	// When to advertise the IPs again after this Node took them over. Zero if not needed.
	readvertiseTime time.Time
}

type rateLimitMeter struct {
	MeterID uint32
	Rate    uint32
	Burst   uint32
}

func (r *rateLimitMeter) Equals(rateLimit *rateLimitMeter) bool {
	if r == nil && rateLimit == nil {
		return true
	}
	if r == nil || rateLimit == nil {
		return false
	}
	return r.MeterID == rateLimit.MeterID && r.Rate == rateLimit.Rate && r.Burst == rateLimit.Burst
}

// egressIPState keeps the per-IP SNAT rule and policy route state within an IP group.
type egressIPState struct {
	egressIP net.IP
	// The subnet the Egress IP is associated with.
	subnetInfo *crdv1b2.SubnetInfo
	// Whether the policy routes and rule have all been installed successfully.
	policyRouteInstalled bool
}

// egressRouteTable tracks the shared routes and marks for a subnet.
type egressRouteTable struct {
	// The route table ID.
	tableID uint32
	// The marks referencing the table. Once it's empty, the route table should be deleted.
	marks           sets.Set[uint32]
	routesInstalled bool
}

// egressBinding keeps the Egresses applying to a Pod.
// There is one effective Egress for a Pod at any given time.
type egressBinding struct {
	effectiveEgress     string
	alternativeEgresses sets.Set[string]
}

type EgressController struct {
	ofClient             openflow.Client
	routeClient          route.Interface
	k8sClient            kubernetes.Interface
	crdClient            clientsetversioned.Interface
	antreaClientProvider client.AntreaClientProvider

	egressInformer     cache.SharedIndexInformer
	egressLister       crdlisters.EgressLister
	egressListerSynced cache.InformerSynced
	queue              workqueue.TypedRateLimitingInterface[string]

	externalIPPoolLister       crdlisters.ExternalIPPoolLister
	externalIPPoolListerSynced cache.InformerSynced

	// Use an interface for IP detector to enable testing.
	localIPDetector ipassigner.LocalIPDetector
	ifaceStore      interfacestore.InterfaceStore
	nodeName        string
	markAllocator   *idAllocator

	egressGroups      map[string]sets.Set[string]
	egressGroupsMutex sync.RWMutex

	egressBindings      map[string]*egressBinding
	egressBindingsMutex sync.RWMutex

	egressStates map[string]*egressState
	// egressStatesMutex protects the map. The workqueue serializes reconciliation of each Egress.
	// Mark release reads peer Egresses' mark and ofPorts under the IP group's mutex.
	// Hold that mutex when updating either field after publishing the state.
	egressStatesMutex sync.RWMutex

	// Protect reservations, references and mark publication; never hold this lock for datapath I/O.
	egressIPGroups      map[string]*egressIPGroupState
	egressIPGroupsMutex sync.RWMutex

	cluster    memberlist.Interface
	ipAssigner ipassigner.IPAssigner

	egressIPScheduler *egressIPScheduler

	serviceCIDRInterface servicecidr.Interface
	serviceCIDRUpdateCh  chan struct{}
	// Declared for testing.
	serviceCIDRUpdateRetryDelay time.Duration

	trafficShapingEnabled bool

	eventBroadcaster events.EventBroadcaster
	record           events.EventRecorder
	// Whether to support non-default subnets.
	supportSeparateSubnet bool
	// Used to allocate route table ID.
	tableAllocator *idAllocator
	// Each subnet has its own route table.
	egressRouteTables      map[crdv1b2.SubnetInfo]*egressRouteTable
	egressRouteTablesMutex sync.Mutex

	linkMonitor linkmonitor.Interface
}

func NewEgressController(
	ofClient openflow.Client,
	k8sClient kubernetes.Interface,
	antreaClientGetter client.AntreaClientProvider,
	crdClient clientsetversioned.Interface,
	ifaceStore interfacestore.InterfaceStore,
	routeClient route.Interface,
	nodeName string,
	nodeTransportInterface string,
	cluster memberlist.Interface,
	egressInformer crdinformers.EgressInformer,
	externalIPPoolInformer crdinformers.ExternalIPPoolInformer,
	nodeInformers coreinformers.NodeInformer,
	podUpdateSubscriber channel.Subscriber,
	serviceCIDRInterface servicecidr.Interface,
	maxEgressIPsPerNode int,
	trafficShapingEnabled bool,
	supportSeparateSubnet bool,
	linkMonitor linkmonitor.Interface,
	uniqueMACForSubInterfaces bool,
) (*EgressController, error) {
	if trafficShapingEnabled && !openflow.OVSMetersAreSupported() {
		klog.Info("EgressTrafficShaping feature gate is enabled, but it is ignored because OVS meters are not supported.")
	}

	eventBroadcaster := events.NewBroadcaster(&events.EventSinkImpl{
		Interface: k8sClient.EventsV1(),
	})
	recorder := eventBroadcaster.NewRecorder(scheme.Scheme, controllerName)

	c := &EgressController{
		ofClient:             ofClient,
		routeClient:          routeClient,
		k8sClient:            k8sClient,
		antreaClientProvider: antreaClientGetter,
		crdClient:            crdClient,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](minRetryDelay, maxRetryDelay),
			workqueue.TypedRateLimitingQueueConfig[string]{
				Name: "egressgroup",
			},
		),
		egressInformer:       egressInformer.Informer(),
		egressLister:         egressInformer.Lister(),
		egressListerSynced:   egressInformer.Informer().HasSynced,
		nodeName:             nodeName,
		ifaceStore:           ifaceStore,
		egressGroups:         map[string]sets.Set[string]{},
		egressStates:         map[string]*egressState{},
		egressIPGroups:       map[string]*egressIPGroupState{},
		egressBindings:       map[string]*egressBinding{},
		localIPDetector:      ipassigner.NewLocalIPDetector(),
		markAllocator:        newIDAllocator(minEgressMark, maxEgressMark),
		cluster:              cluster,
		serviceCIDRInterface: serviceCIDRInterface,
		// One buffer is enough as we just use it to ensure the target handler is executed once.
		serviceCIDRUpdateCh:         make(chan struct{}, 1),
		serviceCIDRUpdateRetryDelay: 10 * time.Second,

		trafficShapingEnabled: openflow.OVSMetersAreSupported() && trafficShapingEnabled,

		eventBroadcaster: eventBroadcaster,
		record:           recorder,

		externalIPPoolLister:       externalIPPoolInformer.Lister(),
		externalIPPoolListerSynced: externalIPPoolInformer.Informer().HasSynced,
		supportSeparateSubnet:      supportSeparateSubnet,
		linkMonitor:                linkMonitor,
	}
	if supportSeparateSubnet {
		c.egressRouteTables = map[crdv1b2.SubnetInfo]*egressRouteTable{}
		c.tableAllocator = newIDAllocator(types.MinRequestEgressRouteTable, types.MaxRequestEgressRouteTable)
		externalIPPoolInformer.Informer().AddEventHandlerWithResyncPeriod(
			cache.ResourceEventHandlerFuncs{
				AddFunc:    c.addExternalIPPool,
				UpdateFunc: c.updateExternalIPPool,
			},
			resyncPeriod,
		)
	}
	ipAssigner, err := newIPAssigner(nodeTransportInterface, egressDummyDevice, linkMonitor, uniqueMACForSubInterfaces)
	if err != nil {
		return nil, fmt.Errorf("initializing egressIP assigner failed: %v", err)
	}
	c.ipAssigner = ipAssigner

	c.egressIPScheduler = NewEgressIPScheduler(cluster, egressInformer, nodeInformers, maxEgressIPsPerNode)

	c.egressInformer.AddIndexers(
		cache.Indexers{
			// egressIPIndex will be used to get all Egresses sharing the same Egress IP.
			egressIPIndex: func(obj interface{}) ([]string, error) {
				egress, ok := obj.(*crdv1b2.Egress)
				if !ok {
					return nil, fmt.Errorf("obj is not Egress: %+v", obj)
				}
				var egressIPs []string
				for _, egressIP := range egress.Spec.EgressIPs {
					if ip := net.ParseIP(egressIP); ip != nil {
						egressIPs = append(egressIPs, ip.String())
					}
				}
				return egressIPs, nil
			},
			externalIPPoolIndex: func(obj interface{}) ([]string, error) {
				egress, ok := obj.(*crdv1b2.Egress)
				if !ok {
					return nil, fmt.Errorf("obj is not Egress: %+v", obj)
				}
				if egress.Spec.ExternalIPPool == "" {
					return nil, nil
				}
				return []string{egress.Spec.ExternalIPPool}, nil
			},
		})
	c.egressInformer.AddEventHandlerWithResyncPeriod(
		cache.ResourceEventHandlerFuncs{
			AddFunc:    c.addEgress,
			UpdateFunc: c.updateEgress,
			DeleteFunc: c.deleteEgress,
		},
		resyncPeriod,
	)
	// Subscribe Pod update events from CNIServer to enforce Egress earlier, instead of waiting for their IPs are
	// reported to kube-apiserver and processed by antrea-controller.
	podUpdateSubscriber.Subscribe(c.processPodUpdate)
	c.localIPDetector.AddEventHandler(c.onLocalIPUpdate)
	c.egressIPScheduler.AddEventHandler(c.onEgressIPSchedule)
	c.serviceCIDRInterface.AddEventHandler(c.onServiceCIDRUpdate)
	return c, nil
}

// onEgressIPSchedule will be called when EgressIPScheduler reschedules an Egress's IP.
func (c *EgressController) onEgressIPSchedule(egress string) {
	c.queue.Add(egress)
}

// onServiceCIDRUpdate will be called when ServiceCIDRs change.
// It ensures updateServiceCIDRs will be executed once after this call.
func (c *EgressController) onServiceCIDRUpdate(_ []*net.IPNet) {
	select {
	case c.serviceCIDRUpdateCh <- struct{}{}:
	default:
		// The previous event is not processed yet, discard the new event.
	}
}

func (c *EgressController) updateServiceCIDRs(stopCh <-chan struct{}) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	<-timer.C // Consume the first tick.
	for {
		select {
		case <-stopCh:
			return
		case <-c.serviceCIDRUpdateCh:
			klog.V(2).InfoS("Received service CIDR update")
		case <-timer.C:
			klog.V(2).InfoS("Service CIDR update timer expired")
		}
		serviceCIDRs, err := c.serviceCIDRInterface.GetServiceCIDRs()
		if err != nil {
			klog.ErrorS(err, "Failed to get Service CIDRs")
			// No need to retry in this case as the Service CIDRs won't be available until it receives a service CIDRs update.
			continue
		}
		err = c.ofClient.InstallSNATBypassServiceFlows(serviceCIDRs)
		if err != nil {
			klog.ErrorS(err, "Failed to install SNAT bypass flows for Service CIDRs, will retry", "serviceCIDRs", serviceCIDRs)
			// Schedule a retry as it should be transient error.
			timer.Reset(c.serviceCIDRUpdateRetryDelay)
		}
	}
}

// processPodUpdate will be called when CNIServer publishes a Pod update event.
// It triggers reconciling the effective Egress of the Pod.
func (c *EgressController) processPodUpdate(e interface{}) {
	c.egressBindingsMutex.Lock()
	defer c.egressBindingsMutex.Unlock()
	podEvent := e.(types.PodUpdate)
	pod := k8s.NamespacedName(podEvent.PodNamespace, podEvent.PodName)
	binding, exists := c.egressBindings[pod]
	if !exists {
		return
	}
	c.queue.Add(binding.effectiveEgress)
}

// addEgress processes Egress ADD events.
func (c *EgressController) addEgress(obj interface{}) {
	egress := obj.(*crdv1b2.Egress)
	// An allocation may have been cleared while the Agent was down. Reconcile any
	// remaining assignment so BGP can withdraw the old addresses.
	if len(egress.Spec.EgressIPs) == 0 && len(egress.Status.EgressIPs) == 0 {
		return
	}
	c.queue.Add(egress.Name)
	klog.V(2).InfoS("Processed Egress ADD event", "egress", klog.KObj(egress))
}

// updateEgress processes Egress UPDATE events.
func (c *EgressController) updateEgress(old, cur interface{}) {
	oldEgress := old.(*crdv1b2.Egress)
	curEgress := cur.(*crdv1b2.Egress)
	// Ignore handling the Egress Status change if Egress IP already has been assigned on current node.
	if curEgress.Status.EgressNode == c.nodeName && oldEgress.GetGeneration() == curEgress.GetGeneration() {
		return
	}
	c.queue.Add(curEgress.Name)
	klog.V(2).InfoS("Processed Egress UPDATE event", "egress", klog.KObj(curEgress))
}

// deleteEgress processes Egress DELETE events.
func (c *EgressController) deleteEgress(obj interface{}) {
	egress, ok := obj.(*crdv1b2.Egress)
	if !ok {
		deletedState, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			klog.Errorf("Received unexpected object: %v", obj)
			return
		}
		egress, ok = deletedState.Obj.(*crdv1b2.Egress)
		if !ok {
			klog.Errorf("DeletedFinalStateUnknown contains non-Egress object: %v", deletedState.Obj)
			return
		}
	}
	c.queue.Add(egress.Name)
	klog.V(2).InfoS("Processed Egress DELETE event", "egress", klog.KObj(egress))
}

func (c *EgressController) addExternalIPPool(obj interface{}) {
	pool := obj.(*crdv1b2.ExternalIPPool)
	if pool.Spec.Subnets == nil {
		return
	}
	c.onExternalIPPoolUpdated(pool.Name)
	klog.V(2).InfoS("Processed ExternalIPPool ADD event", "externalIPPool", klog.KObj(pool))
}

func (c *EgressController) updateExternalIPPool(old, cur interface{}) {
	oldPool := old.(*crdv1b2.ExternalIPPool)
	curPool := cur.(*crdv1b2.ExternalIPPool)
	// We only care about subnets here.
	if crdv1b2.CompareExternalIPPoolSubnets(oldPool.Spec.Subnets, curPool.Spec.Subnets, false) {
		return
	}
	c.onExternalIPPoolUpdated(curPool.Name)
	klog.V(2).InfoS("Processed ExternalIPPool UPDATE event", "externalIPPool", klog.KObj(curPool))
}

func (c *EgressController) onExternalIPPoolUpdated(pool string) {
	egresses, _ := c.egressInformer.GetIndexer().ByIndex(externalIPPoolIndex, pool)
	for _, obj := range egresses {
		egress := obj.(*crdv1b2.Egress)
		c.queue.Add(egress.Name)
	}
}

func subnetInfoForIP(subnets []crdv1b2.SubnetInfo, ip string) (*crdv1b2.SubnetInfo, error) {
	if len(subnets) == 0 {
		return nil, nil
	}
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return nil, fmt.Errorf("invalid IP address %s", ip)
	}
	for i := range subnets {
		subnet := subnets[i]
		parsedGateway := net.ParseIP(subnet.Gateway)
		if parsedGateway == nil || (parsedGateway.To4() == nil) != (parsedIP.To4() == nil) {
			continue
		}
		return &subnet, nil
	}
	return nil, fmt.Errorf("no subnet gateway for IP address %s", ip)
}

func (c *EgressController) onLocalIPUpdate(ip string, added bool) {
	egresses, _ := c.egressInformer.GetIndexer().ByIndex(egressIPIndex, ip)
	if len(egresses) == 0 {
		return
	}
	if added {
		klog.Infof("Detected Egress IP address %s added to this Node", ip)
	} else {
		klog.Infof("Detected Egress IP address %s deleted from this Node", ip)
	}
	for _, obj := range egresses {
		egress := obj.(*crdv1b2.Egress)
		c.queue.Add(egress.Name)
	}
}

// Run will create defaultWorkers workers (go routines) which will process the Egress events from the
// workqueue.
func (c *EgressController) Run(stopCh <-chan struct{}) {
	defer c.queue.ShutDown()

	klog.Infof("Starting %s", controllerName)
	defer klog.Infof("Shutting down %s", controllerName)

	c.eventBroadcaster.StartStructuredLogging(0)
	c.eventBroadcaster.StartRecordingToSink(stopCh)
	defer c.eventBroadcaster.Shutdown()

	go c.localIPDetector.Run(stopCh)
	go c.egressIPScheduler.Run(stopCh)
	go c.ipAssigner.Run(stopCh)
	if !cache.WaitForNamedCacheSync(controllerName, stopCh, c.egressListerSynced, c.externalIPPoolListerSynced, c.localIPDetector.HasSynced, c.egressIPScheduler.HasScheduled, c.linkMonitor.HasSynced) {
		return
	}

	if err := c.replaceEgressIPs(); err != nil {
		klog.ErrorS(err, "Failed to replace Egress IPs")
	}
	if err := c.routeClient.RestoreEgressRoutesAndRules(types.MinRequestEgressRouteTable, types.MaxRequestEgressRouteTable); err != nil {
		klog.ErrorS(err, "Failed to restore Egress routes and rules")
	}

	go wait.NonSlidingUntil(c.watchEgressGroup, 5*time.Second, stopCh)

	go c.updateServiceCIDRs(stopCh)

	for i := 0; i < defaultWorkers; i++ {
		go wait.Until(c.worker, time.Second, stopCh)
	}
	<-stopCh
}

// replaceEgressIPs unassigns stale Egress IPs that shouldn't be present on this Node and assigns the missing IPs
// on this node. The unassigned IPs are from Egresses that were either deleted from the Kubernetes API or migrated
// to other Nodes when the agent on this Node was not running.
func (c *EgressController) replaceEgressIPs() error {
	desiredLocalEgressIPs := map[string]*crdv1b2.SubnetInfo{}
	egresses, _ := c.egressLister.List(labels.Everything())
	// InitIPs removes omitted addresses. Evaluate conflicts against the same
	// snapshot used to select addresses for restoration.
	results := c.egressIPScheduler.scheduleEgresses(egresses)
	for _, egress := range egresses {
		if !isEgressSchedulable(egress) || egress.Status.EgressNode != c.nodeName || len(egress.Status.EgressIPs) == 0 {
			continue
		}
		result := results[egress.Name]
		if _, rejected := result.err.(egressIPClaimError); rejected ||
			egressIPGroupKey(egress.Spec.EgressIPs) != egressIPGroupKey(egress.Status.EgressIPs) {
			continue
		}
		subnets, err := c.egressSubnetInfos(egress, egress.Status.EgressIPs, true)
		if err != nil {
			klog.ErrorS(err, "Failed to get subnet information for Egress IPs, skipping initialization of this Egress", "egress", klog.KObj(egress))
			continue
		}
		if err := c.referenceEgressIPs(egress.Name, egress.Status.EgressIPs); err != nil {
			klog.ErrorS(err, "Skipping initialization of conflicting Egress IPs", "egress", klog.KObj(egress))
			continue
		}
		for i, ip := range egress.Status.EgressIPs {
			desiredLocalEgressIPs[net.ParseIP(ip).String()] = subnets[i]
		}
		// Track every restored address so deletion also cleans it up before the first sync.
		c.newEgressState(egress.Name, egress.Status.EgressIPs)
	}
	if err := c.ipAssigner.InitIPs(desiredLocalEgressIPs); err != nil {
		return err
	}
	return nil
}

// worker is a long-running function that will continually call the processNextWorkItem function in
// order to read and process a message on the workqueue.
func (c *EgressController) worker() {
	for c.processNextWorkItem() {
	}
}

func (c *EgressController) processNextWorkItem() bool {
	key, quit := c.queue.Get()
	if quit {
		return false
	}
	defer c.queue.Done(key)

	if err := c.syncEgress(key); err == nil {
		// If no error occurs we Forget this item so it does not get queued again until
		// another change happens.
		c.queue.Forget(key)
	} else {
		// Put the item back on the workqueue to handle any transient errors.
		c.queue.AddRateLimited(key)
		klog.Errorf("Error syncing Egress %s, requeuing. Error: %v", key, err)
	}
	return true
}

// installPolicyRoute ensures Egress traffic with the given mark access external network via the subnet's gateway, and
// tagged with the subnet's VLAN ID if present.
func (c *EgressController) installPolicyRoute(ipState *egressIPState, subnetInfo *crdv1b2.SubnetInfo, mark uint32) error {
	if !c.supportSeparateSubnet {
		return nil
	}
	if crdv1b2.CompareSubnetInfo(ipState.subnetInfo, subnetInfo, false) &&
		(subnetInfo == nil || ipState.policyRouteInstalled) {
		return nil
	}
	// Deletes stale policy route first.
	if err := c.uninstallPolicyRoute(ipState, mark); err != nil {
		return err
	}
	// If the subnetInfo is nil, policy routing is not needed. The Egress IP should just use the main route table.
	if subnetInfo == nil {
		return nil
	}

	c.egressRouteTablesMutex.Lock()
	defer c.egressRouteTablesMutex.Unlock()
	subnetGateway := net.ParseIP(subnetInfo.Gateway)
	// Get or create a route table for this subnet.
	rt, exists := c.egressRouteTables[*subnetInfo]
	var devID int
	if !exists || !rt.routesInstalled {
		// Resolve the interface before reserving a route table ID.
		var ok bool
		devID, ok = c.ipAssigner.GetInterfaceID(subnetInfo)
		if !ok {
			return fmt.Errorf("interface for subnet %v not found", subnetInfo)
		}
	}
	if !exists {
		tableID, err := c.tableAllocator.allocate()
		if err != nil {
			return fmt.Errorf("error allocating table for subnet %v due to exceeding max allowed subnets %d: %w", subnetInfo, maxSubnetsPerNodes, err)
		}
		rt = &egressRouteTable{tableID: tableID, marks: sets.New[uint32]()}
		c.egressRouteTables[*subnetInfo] = rt
	}
	// Record ownership before programming routes so rollback can clean a partial install.
	rt.marks.Insert(mark)
	ipState.subnetInfo = subnetInfo
	if !rt.routesInstalled {
		if err := c.routeClient.AddEgressRoutes(rt.tableID, devID, subnetGateway, int(subnetInfo.PrefixLength)); err != nil {
			return fmt.Errorf("error installing routes for subnet %v: %w", subnetInfo, err)
		}
		rt.routesInstalled = true
	}
	// Add an IP rule to make the marked Egress traffic look up the table.
	if err := c.routeClient.AddEgressRule(rt.tableID, mark, subnetGateway.To4() == nil); err != nil {
		return fmt.Errorf("error adding ip rule for mark %v: %w", mark, err)
	}
	ipState.policyRouteInstalled = true
	return nil
}

// uninstallPolicyRoute deletes the policy route of the Egress IP.
func (c *EgressController) uninstallPolicyRoute(ipState *egressIPState, mark uint32) error {
	if !c.supportSeparateSubnet {
		return nil
	}
	if ipState.subnetInfo == nil {
		return nil
	}
	c.egressRouteTablesMutex.Lock()
	defer c.egressRouteTablesMutex.Unlock()
	// A failed removal may have deleted the rule, so a later install must not skip it.
	ipState.policyRouteInstalled = false
	rt, exists := c.egressRouteTables[*ipState.subnetInfo]
	if !exists {
		ipState.subnetInfo = nil
		return nil
	}
	subnetGateway := net.ParseIP(ipState.subnetInfo.Gateway)
	if err := c.routeClient.DeleteEgressRule(rt.tableID, mark, subnetGateway.To4() == nil); err != nil {
		return fmt.Errorf("error deleting ip rule for mark %v: %w", mark, err)
	}
	rt.marks.Delete(mark)
	// Delete the route table if it is not used by any Egress.
	if rt.marks.Len() == 0 {
		// Even a failed deletion may have removed some of the routes.
		rt.routesInstalled = false
		if err := c.routeClient.DeleteEgressRoutes(rt.tableID); err != nil {
			return fmt.Errorf("error deleting route table for subnet %v: %w", ipState.subnetInfo, err)
		}
		if err := c.tableAllocator.release(rt.tableID); err != nil {
			return err
		}
		delete(c.egressRouteTables, *ipState.subnetInfo)
	}
	ipState.subnetInfo = nil
	return nil
}

func bandwidthToRateLimitMeter(bandwidth *crdv1b2.Bandwidth, meterID uint32) *rateLimitMeter {
	if bandwidth == nil {
		return nil
	}
	rate, err := resource.ParseQuantity(bandwidth.Rate)
	if err != nil {
		klog.ErrorS(err, "Invalid bandwidth rate configured for Egress", "rate", bandwidth.Rate)
		return nil
	}
	burst, err := resource.ParseQuantity(bandwidth.Burst)
	if err != nil {
		klog.ErrorS(err, "Invalid bandwidth burst size configured for Egress", "burst", bandwidth.Burst)
		return nil
	}
	return &rateLimitMeter{
		MeterID: meterID,
		Rate:    uint32(rate.Value() / 1000),
		Burst:   uint32(burst.Value() / 1000),
	}
}

// realizeEgressQoS applies the group's bandwidth limit. The caller holds group.mutex.
func (c *EgressController) realizeEgressQoS(egressName string, group *egressIPGroupState, mark uint32, bandwidth *crdv1b2.Bandwidth) error {
	if !c.trafficShapingEnabled {
		if bandwidth != nil {
			klog.InfoS("Bandwidth in the Egress is ignored because OVS meters are not supported or trafficShaping is not enabled in Antrea-agent config.", "EgressName", egressName)
		}
		return nil
	}
	var desiredRateLimit *rateLimitMeter
	if mark != 0 {
		// Shared IPs use one meter. Pick a configured bandwidth deterministically, so an
		// Egress without bandwidth cannot remove another reference's rate limit.
		for _, name := range c.egressIPGroupNames(group) {
			candidate := bandwidth
			if name != egressName {
				egress, err := c.egressLister.Get(name)
				if apierrors.IsNotFound(err) {
					continue
				}
				if err != nil {
					return err
				}
				candidate = egress.Spec.Bandwidth
			}
			if candidate != nil {
				desiredRateLimit = bandwidthToRateLimitMeter(candidate, mark)
				break
			}
		}
	}
	if desiredRateLimit == nil {
		return c.uninstallEgressQoS(group)
	}
	if group.qosInstalled && group.rateLimitMeter.Equals(desiredRateLimit) {
		return nil
	}
	group.rateLimitMeter = desiredRateLimit
	group.qosInstalled = false
	if err := c.ofClient.InstallEgressQoS(mark, desiredRateLimit.Rate, desiredRateLimit.Burst); err != nil {
		return err
	}
	group.qosInstalled = true
	return nil
}

// uninstallEgressQoS removes the group's QoS. Callers hold group.mutex.
func (c *EgressController) uninstallEgressQoS(group *egressIPGroupState) error {
	if group.rateLimitMeter == nil {
		return nil
	}
	// The flow can be removed even if deleting the meter fails.
	group.qosInstalled = false
	if err := c.ofClient.UninstallEgressQoS(group.rateLimitMeter.MeterID); err != nil {
		return err
	}
	group.rateLimitMeter = nil
	return nil
}

func (c *EgressController) getEgressState(egressName string) (*egressState, bool) {
	c.egressStatesMutex.RLock()
	defer c.egressStatesMutex.RUnlock()
	state, exists := c.egressStates[egressName]
	return state, exists
}

func (c *EgressController) deleteEgressState(egressName string) {
	c.egressStatesMutex.Lock()
	defer c.egressStatesMutex.Unlock()
	delete(c.egressStates, egressName)
}

func (c *EgressController) newEgressState(egressName string, egressIPs []string) *egressState {
	c.egressStatesMutex.Lock()
	defer c.egressStatesMutex.Unlock()
	state := &egressState{
		egressIPs: slices.Clone(egressIPs),
		ofPorts:   sets.New[int32](),
		pods:      sets.New[string](),
	}
	c.egressStates[egressName] = state
	return state
}

// bindPodEgress binds the Pod with the Egress and returns whether this Egress is the effective one for the Pod.
func (c *EgressController) bindPodEgress(pod, egress string) bool {
	c.egressBindingsMutex.Lock()
	defer c.egressBindingsMutex.Unlock()

	binding, exists := c.egressBindings[pod]
	if !exists {
		// Promote itself as the effective Egress if there was not one.
		c.egressBindings[pod] = &egressBinding{
			effectiveEgress:     egress,
			alternativeEgresses: sets.New[string](),
		}
		return true
	}
	if binding.effectiveEgress == egress {
		return true
	}
	if !binding.alternativeEgresses.Has(egress) {
		binding.alternativeEgresses.Insert(egress)
	}
	return false
}

// unbindPodEgress unbinds the Pod with the Egress.
// If the unbound Egress was the effective one for the Pod and there are any alternative ones, it will return the new
// effective Egress and true. Otherwise it return empty string and false.
func (c *EgressController) unbindPodEgress(pod, egress string) (string, bool) {
	c.egressBindingsMutex.Lock()
	defer c.egressBindingsMutex.Unlock()

	// The binding must exist.
	binding := c.egressBindings[pod]
	if binding.effectiveEgress == egress {
		var popped bool
		binding.effectiveEgress, popped = binding.alternativeEgresses.PopAny()
		if !popped {
			// Remove the Pod's binding if there is no alternative.
			delete(c.egressBindings, pod)
			return "", false
		}
		return binding.effectiveEgress, true
	}
	binding.alternativeEgresses.Delete(egress)
	return "", false
}

func (c *EgressController) updateEgressStatus(egress *crdv1b2.Egress, egressIPs []string, egressNode string, scheduleErr error) error {
	isLocal := len(egressIPs) > 0
	for _, ip := range egressIPs {
		isLocal = isLocal && c.localIPDetector.IsLocalIP(net.ParseIP(ip).String())
	}

	desiredStatus := &crdv1b2.EgressStatus{}
	if isLocal {
		desiredStatus.EgressNode = c.nodeName
		desiredStatus.EgressIPs = slices.Clone(egressIPs)
		if isEgressSchedulable(egress) {
			message := "EgressIP is successfully assigned to EgressNode"
			if len(egressIPs) > 1 {
				message = "EgressIPs are successfully assigned to EgressNode"
			}
			desiredStatus.Conditions = []metav1.Condition{
				{
					Type:               crdv1b2.IPAssigned,
					Status:             metav1.ConditionTrue,
					LastTransitionTime: metav1.Now(),
					Reason:             "Assigned",
					Message:            message,
				},
			}
		}
	} else if len(egressIPs) == 0 {
		// A known Egress Node reports its own assignment failures, including missing local
		// addresses. Only elect a cluster-wide reporter when no Egress Node was selected.
		nodeToUpdateStatus := egressNode
		if nodeToUpdateStatus == "" {
			key := egress.Name
			if len(egress.Spec.EgressIPs) > 0 {
				key = slices.Min(egress.Spec.EgressIPs)
			} else if len(egress.Status.EgressIPs) == 0 {
				// Wait for allocation without publishing a transient assignment failure.
				return nil
			}
			var err error
			nodeToUpdateStatus, err = c.cluster.SelectNodeForIP(key, "")
			if err != nil {
				return err
			}
		}
		// Skip if the Node is not the selected one.
		if nodeToUpdateStatus != c.nodeName {
			return nil
		}
		desiredStatus.EgressNode = ""
		desiredStatus.EgressIPs = nil
		// If the error is nil, it means the Egress hasn't been processed yet.
		// The scheduler will get a result for the Egress very soon regardless of success or failure and trigger the
		// controller to process it another time, so we avoid generating a transient state here, which may lead to some
		// back-off retries due to updating conflict.
		if scheduleErr != nil {
			ipCount := max(len(egress.Spec.EgressIPs), len(egress.Spec.IPFamilies))
			if ipCount == 0 {
				ipCount = len(egress.Status.EgressIPs)
			}
			ipLabel := "IP"
			if ipCount > 1 {
				ipLabel = "IPs"
			}
			desiredStatus.Conditions = []metav1.Condition{
				{
					Type:               crdv1b2.IPAssigned,
					Status:             metav1.ConditionFalse,
					LastTransitionTime: metav1.Now(),
					Reason:             "AssignmentError",
					Message:            fmt.Sprintf("Failed to assign the %s to EgressNode: %v", ipLabel, scheduleErr),
				},
			}
		}
	} else {
		// The Egress IP is assigned to a Node (egressIP != "") but it's not this Node (isLocal == false), do nothing.
		return nil
	}

	backoff := retry.DefaultRetry
	if egress.Spec.ExternalIPPool == "" && errors.Is(scheduleErr, errEgressIPDetectionTimeout) {
		if c.localEgressIPCount(egress.Spec.EgressIPs) != 1 {
			return nil
		}
		// On conflict, let the worker recheck the assignment before reporting a manual pair as split.
		backoff.Steps = 1
	}
	toUpdate := egress.DeepCopy()
	var updateErr error
	var useV1beta2 bool
	if err := retry.RetryOnConflict(backoff, func() error {
		// Refresh only when another attempt follows a conflicting status write.
		if apierrors.IsConflict(updateErr) {
			if useV1beta2 {
				current, err := c.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), egress.Name, metav1.GetOptions{})
				if err != nil {
					return err
				}
				toUpdate = current
			} else {
				legacy, err := c.crdClient.CrdV1beta1().Egresses().Get(context.TODO(), egress.Name, metav1.GetOptions{})
				if err != nil {
					return err
				}
				toUpdate = &crdv1b2.Egress{}
				if err := convertEgressVersion(legacy, crdv1b1.SchemeGroupVersion.String(), crdv1b2.SchemeGroupVersion.String(), toUpdate); err != nil {
					return err
				}
			}
			// A withdrawal or assignment failure must not clear a new owner's assignment.
			if len(egressIPs) == 0 && toUpdate.Status.EgressNode != egress.Status.EgressNode {
				return nil
			}
			if !sameSchedulingInputs(toUpdate, egress) || !slices.Equal(toUpdate.Spec.IPFamilies, egress.Spec.IPFamilies) {
				// End this retry loop and return the original conflict to the worker.
				return nil
			}
			updateErr = nil
		}
		if compareEgressStatus(&toUpdate.Status, desiredStatus) {
			return nil
		}
		// Check the current object's status before replacing it, including after a conflict refresh.
		// A v1beta1 status write cannot add a second IP because it retains the stored conversion annotation.
		useV1beta2 = len(desiredStatus.EgressIPs) > 1 || len(toUpdate.Spec.EgressIPs) > 1 ||
			len(toUpdate.Spec.IPFamilies) > 1 || len(toUpdate.Status.EgressIPs) > 1
		// Must make a copy here as we will append more conditions. If it's appended to desiredStatus directly, there
		// would be duplicate conditions when the function retries.
		statusToUpdate := desiredStatus.DeepCopy()
		// Copy conditions other than crdv1b2.IPAssigned to statusToUpdate.
		for _, c := range toUpdate.Status.Conditions {
			if c.Type != crdv1b2.IPAssigned {
				statusToUpdate.Conditions = append(statusToUpdate.Conditions, c)
			}
		}
		klog.V(2).InfoS("Updating Egress status", "Egress", egress.Name, "oldNode", toUpdate.Status.EgressNode, "newNode", statusToUpdate.EgressNode)
		toUpdate.Status = *statusToUpdate

		if useV1beta2 {
			_, updateErr = c.crdClient.CrdV1beta2().Egresses().UpdateStatus(context.TODO(), toUpdate, metav1.UpdateOptions{})
			return updateErr
		}

		// Until storage migration, publish the Agent's status through v1beta1 so BGP failover does not
		// depend on the conversion webhook. Convert locally to preserve the existing condition representation.
		legacy := &crdv1b1.Egress{}
		if err := convertEgressVersion(toUpdate, crdv1b2.SchemeGroupVersion.String(), crdv1b1.SchemeGroupVersion.String(), legacy); err != nil {
			return err
		}
		_, updateErr = c.crdClient.CrdV1beta1().Egresses().UpdateStatus(context.TODO(), legacy, metav1.UpdateOptions{})
		return updateErr
	}); err != nil {
		return err
	}
	if updateErr != nil {
		return updateErr
	}
	klog.V(2).InfoS("Updated Egress status", "Egress", egress.Name)
	metrics.AntreaEgressStatusUpdates.Inc()
	return nil
}

func convertEgressVersion(object runtime.Object, fromVersion, toVersion string, result runtime.Object) error {
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		return err
	}
	unstructuredObject := &unstructured.Unstructured{Object: raw}
	unstructuredObject.SetAPIVersion(fromVersion)
	unstructuredObject.SetKind("Egress")
	converted, status := crdconversion.ConvertEgress(unstructuredObject, toVersion)
	if status.Status != metav1.StatusSuccess {
		return fmt.Errorf("converting Egress to %s locally: %s", toVersion, status.Message)
	}
	return runtime.DefaultUnstructuredConverter.FromUnstructured(converted.Object, result)
}

func (c *EgressController) syncEgress(egressName string) error {
	startTime := time.Now()
	defer func() {
		klog.V(4).Infof("Finished syncing Egress for %s. (%v)", egressName, time.Since(startTime))
	}()

	egress, err := c.egressLister.Get(egressName)
	if err != nil {
		// The Egress has been removed, clean it up.
		if apierrors.IsNotFound(err) {
			eState, exist := c.getEgressState(egressName)
			// The Egress hasn't been installed, do nothing.
			if !exist {
				return nil
			}
			if err := c.uninstallEgress(egressName, eState, egress); err != nil {
				return err
			}
			return nil
		}
		return err
	}

	var desiredEgressIPs []string
	var desiredNode string
	var scheduleErr error
	if len(egress.Spec.EgressIPs) > 0 {
		result := c.egressIPScheduler.getScheduleResult(egressName)
		if !result.matches(egress) {
			// The next scheduling round will notify us when the current spec is evaluated.
			return nil
		}
		desiredEgressIPs, desiredNode, scheduleErr = result.ips, result.node, result.err
	}

	eState, exist := c.getEgressState(egressName)
	// If the EgressIP changes, uninstalls this Egress first.
	if exist && !slices.Equal(eState.egressIPs, desiredEgressIPs) {
		if err := c.uninstallEgress(egressName, eState, egress); err != nil {
			return err
		}
		exist = false
	}
	// Do not proceed if EgressIP is empty.
	if len(desiredEgressIPs) == 0 {
		if err := c.updateEgressStatus(egress, nil, desiredNode, scheduleErr); err != nil {
			return fmt.Errorf("update Egress %s status error: %w", egressName, err)
		}
		return nil
	}
	// Retry if an overlapping local group still needs to be removed.
	if err := c.referenceEgressIPs(egressName, desiredEgressIPs); err != nil {
		return err
	}
	if !exist {
		eState = c.newEgressState(egressName, desiredEgressIPs)
	}

	subnetInfos, err := c.egressSubnetInfos(egress, desiredEgressIPs, desiredNode == c.nodeName && c.supportSeparateSubnet)
	if err != nil {
		return err
	}
	mark, err := c.reconcileEgressIPGroup(egress, eState, subnetInfos, desiredNode)
	if errors.Is(err, errEgressIPsPending) {
		c.queue.AddAfter(egressName, egressIPDetectionRetryInterval)
		return nil
	}
	if err != nil {
		timedOut := errors.Is(err, errEgressIPDetectionTimeout)
		if timedOut && desiredNode == "" {
			// A Node observing a split manual group can report the colocation failure.
			desiredNode = c.nodeName
		}
		// Rollback clears realizedSubnets after removing the Pod flows. Withdraw the
		// local assignment used by BGP even if AssignIP failed before detection.
		lostAssignment := egress.Status.EgressNode == c.nodeName && eState.realizedSubnets == nil
		if desiredNode == c.nodeName && (timedOut || lostAssignment) {
			return errors.Join(err, c.updateEgressStatus(egress, nil, desiredNode, err))
		}
		if lostAssignment {
			return errors.Join(err, c.updateEgressStatus(egress, nil, c.nodeName, nil))
		}
		return err
	}

	if err := c.realizeEgressFlows(egress, eState, subnetInfos, mark); err != nil {
		return err
	}
	if mark == 0 {
		// Remote Pod flows do not imply that another Node has taken ownership.
		// Withdraw our own stale advertisement even if no new owner reports success.
		if egress.Status.EgressNode != c.nodeName {
			return nil
		}
		desiredEgressIPs, desiredNode = nil, c.nodeName
	}
	// Update status after reconciling flows so conversion webhook failures do not interrupt Pod SNAT.
	if err := c.updateEgressStatus(egress, desiredEgressIPs, desiredNode, nil); err != nil {
		return fmt.Errorf("update Egress %s status error: %w", egressName, err)
	}
	if mark != 0 && desiredNode == c.nodeName {
		if egress.Status.EgressNode != c.nodeName {
			// Until the previous owner learns that it must release the IPs, it may advertise them
			// after we do, without us being notified. Advertise them again once it has settled.
			eState.readvertiseTime = time.Now().Add(egressIPReadvertiseDelay)
		}
		if !eState.readvertiseTime.IsZero() {
			c.queue.AddAfter(egressName, time.Until(eState.readvertiseTime))
		}
	}
	return nil
}

func (c *EgressController) realizeEgressFlows(egress *crdv1b2.Egress, eState *egressState, subnetInfos []*crdv1b2.SubnetInfo, mark uint32) error {
	group := c.getEgressIPGroup(eState.egressIPs)
	group.mutex.Lock()
	defer group.mutex.Unlock()
	// A peer may have torn down the datapath since reconciliation returned the mark.
	// Serialize QoS and Pod flow updates with mark release.
	local := mark != 0
	if group.rulesPending || group.rulesConfigured != local || group.flowsInstalled != local ||
		(local && group.mark != mark) {
		return fmt.Errorf("Egress IP group %v changed during reconciliation", eState.egressIPs)
	}
	egressName := egress.Name
	if err := c.realizeEgressQoS(egressName, group, mark, egress.Spec.Bandwidth); err != nil {
		return err
	}

	// If the mark changes, uninstall all of the Egress's Pod flows first, then installs them with new mark.
	// It could happen when the Egress IP is added to or removed from the Node.
	if eState.mark != mark {
		// Uninstall all of its Pod flows.
		if err := c.uninstallPodFlows(egressName, eState, eState.ofPorts, eState.pods); err != nil {
			return err
		}
		eState.mark = mark
	}
	eState.realizedSubnets = subnetInfos
	if !local {
		if err := c.releaseEgressIPGroupMark(group); err != nil {
			return err
		}
	}

	// Copy the previous ofPorts and Pods. They will be used to identify stale ofPorts and Pods.
	staleOFPorts := eState.ofPorts.Union(nil)
	stalePods := eState.pods.Union(nil)

	// Get a copy of the desired Pods.
	pods := func() sets.Set[string] {
		c.egressGroupsMutex.RLock()
		defer c.egressGroupsMutex.RUnlock()
		pods, exist := c.egressGroups[egressName]
		if !exist {
			return nil
		}
		return pods.Union(nil)
	}()

	egressIPs := make([]net.IP, 0, len(eState.egressIPs))
	for _, ip := range eState.egressIPs {
		egressIPs = append(egressIPs, net.ParseIP(ip))
	}
	// Install SNAT flows for desired Pods.
	for pod := range pods {
		eState.pods.Insert(pod)
		stalePods.Delete(pod)

		// If the Egress is not the effective one for the Pod, do nothing.
		if !c.bindPodEgress(pod, egressName) {
			continue
		}

		// Get the Pod's openflow port.
		parts := strings.Split(pod, "/")
		podNamespace, podName := parts[0], parts[1]
		ifaces := c.ifaceStore.GetContainerInterfacesByPod(podName, podNamespace)
		if len(ifaces) == 0 {
			klog.Infof("Interfaces of Pod %s/%s not found", podNamespace, podName)
			continue
		}

		ofPort := ifaces[0].OFPort
		if eState.ofPorts.Has(ofPort) {
			staleOFPorts.Delete(ofPort)
			continue
		}
		if err := c.ofClient.InstallPodSNATFlows(uint32(ofPort), egressIPs, mark); err != nil {
			return err
		}
		eState.ofPorts.Insert(ofPort)
	}

	// Uninstall SNAT flows for stale Pods.
	return c.uninstallPodFlows(egressName, eState, staleOFPorts, stalePods)
}

func (c *EgressController) uninstallEgress(egressName string, eState *egressState, egress *crdv1b2.Egress) error {
	// Uninstall all of its Pod flows.
	group := c.getEgressIPGroup(eState.egressIPs)
	if group != nil {
		group.mutex.Lock()
	}
	err := c.uninstallPodFlows(egressName, eState, eState.ofPorts, eState.pods)
	if group != nil {
		group.mutex.Unlock()
	}
	if err != nil {
		return err
	}
	// Release the EgressIP's mark if the Egress is the last one referring to it.
	if err := c.unrealizeEgressIPs(egressName, eState.egressIPs, egress); err != nil {
		return err
	}
	// Remove the Egress's state.
	c.deleteEgressState(egressName)
	return nil
}

func (c *EgressController) uninstallPodFlows(egressName string, egressState *egressState, ofPorts sets.Set[int32], pods sets.Set[string]) error {
	for ofPort := range ofPorts {
		if err := c.ofClient.UninstallPodSNATFlows(uint32(ofPort)); err != nil {
			return err
		}
		egressState.ofPorts.Delete(ofPort)
	}

	// Remove Pods from the Egress state after uninstalling Pod's flows to avoid overlapping. Otherwise another Egress
	// may install new flows for the Pod before this Egress uninstalls its previous flows, causing conflicts.
	// For each Pod, if the Egress was the Pod's effective Egress and there are other Egresses applying to it, it will
	// pick one and trigger its resync.
	newEffectiveEgresses := sets.New[string]()
	for pod := range pods {
		delete(egressState.pods, pod)
		newEffectiveEgress, exists := c.unbindPodEgress(pod, egressName)
		if exists {
			newEffectiveEgresses.Insert(newEffectiveEgress)
		}
	}
	// Trigger resyncing of the new effective Egresses of the removed Pods.
	for egress := range newEffectiveEgresses {
		c.queue.Add(egress)
	}
	return nil
}

func (c *EgressController) watchEgressGroup() {
	klog.Info("Starting watch for EgressGroup")
	antreaClient, err := c.antreaClientProvider.GetAntreaClient()
	if err != nil {
		klog.ErrorS(err, "Failed to get antrea client")
		return
	}
	options := metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("nodeName", c.nodeName).String(),
	}
	watcher, err := antreaClient.ControlplaneV1beta2().EgressGroups().Watch(context.TODO(), options)
	if err != nil {
		klog.ErrorS(err, "Failed to start watch for EgressGroup")
		return
	}
	// Watch method doesn't return error but "emptyWatch" in case of some partial data errors,
	// e.g. timeout error. Make sure that watcher is not empty and log error otherwise.
	if reflect.TypeOf(watcher) == reflect.TypeOf(emptyWatch) {
		klog.ErrorS(nil, "Failed to start watch for EgressGroup, please ensure antrea service is reachable for the agent")
		return
	}

	klog.Info("Started watch for EgressGroup")
	eventCount := 0
	defer func() {
		klog.Infof("Stopped watch for EgressGroup, total items received: %d", eventCount)
		watcher.Stop()
	}()

	// First receive init events from the result channel and buffer them until
	// a Bookmark event is received, indicating that all init events have been
	// received.
	var initObjects []*cpv1b2.EgressGroup
loop:
	for {
		event, ok := <-watcher.ResultChan()
		if !ok {
			klog.InfoS("Result channel for EgressGroup was closed")
			return
		}
		switch event.Type {
		case watch.Added:
			klog.V(2).Infof("Added EgressGroup (%#v)", event.Object)
			initObjects = append(initObjects, event.Object.(*cpv1b2.EgressGroup))
		case watch.Bookmark:
			break loop
		}
	}
	klog.Infof("Received %d init events for EgressGroup", len(initObjects))

	eventCount += len(initObjects)
	c.replaceEgressGroups(initObjects)

	for {
		event, ok := <-watcher.ResultChan()
		if !ok {
			return
		}
		switch event.Type {
		case watch.Added:
			c.addEgressGroup(event.Object.(*cpv1b2.EgressGroup))
			klog.V(2).Infof("Added EgressGroup (%#v)", event.Object)
		case watch.Modified:
			c.patchEgressGroup(event.Object.(*cpv1b2.EgressGroupPatch))
			klog.V(2).Infof("Updated EgressGroup (%#v)", event.Object)
		case watch.Deleted:
			c.deleteEgressGroup(event.Object.(*cpv1b2.EgressGroup))
			klog.V(2).Infof("Removed EgressGroup (%#v)", event.Object)
		default:
			klog.Errorf("Unknown event: %v", event)
			return
		}
		eventCount++
	}
}

func (c *EgressController) replaceEgressGroups(groups []*cpv1b2.EgressGroup) {
	c.egressGroupsMutex.Lock()
	defer c.egressGroupsMutex.Unlock()

	oldGroupKeys := make(sets.Set[string], len(c.egressGroups))
	for key := range c.egressGroups {
		oldGroupKeys.Insert(key)
	}

	for _, group := range groups {
		oldGroupKeys.Delete(group.Name)
		pods := sets.New[string]()
		for _, member := range group.GroupMembers {
			pods.Insert(k8s.NamespacedName(member.Pod.Namespace, member.Pod.Name))
		}
		prevPods := c.egressGroups[group.Name]
		if pods.Equal(prevPods) {
			continue
		}
		c.egressGroups[group.Name] = pods
		c.queue.Add(group.Name)
	}

	for key := range oldGroupKeys {
		delete(c.egressGroups, key)
		c.queue.Add(key)
	}
}

func (c *EgressController) addEgressGroup(group *cpv1b2.EgressGroup) {
	pods := sets.New[string]()
	for _, member := range group.GroupMembers {
		pods.Insert(k8s.NamespacedName(member.Pod.Namespace, member.Pod.Name))
	}

	c.egressGroupsMutex.Lock()
	defer c.egressGroupsMutex.Unlock()

	c.egressGroups[group.Name] = pods
	c.queue.Add(group.Name)
}

func (c *EgressController) patchEgressGroup(patch *cpv1b2.EgressGroupPatch) {
	c.egressGroupsMutex.Lock()
	defer c.egressGroupsMutex.Unlock()

	for _, member := range patch.AddedGroupMembers {
		c.egressGroups[patch.Name].Insert(k8s.NamespacedName(member.Pod.Namespace, member.Pod.Name))

	}
	for _, member := range patch.RemovedGroupMembers {
		c.egressGroups[patch.Name].Delete(k8s.NamespacedName(member.Pod.Namespace, member.Pod.Name))
	}
	c.queue.Add(patch.Name)
}

func (c *EgressController) deleteEgressGroup(group *cpv1b2.EgressGroup) {
	c.egressGroupsMutex.Lock()
	defer c.egressGroupsMutex.Unlock()

	delete(c.egressGroups, group.Name)
	c.queue.Add(group.Name)
}

// GetEgressIPByMark returns the Egress IP associated with the snatMark.
func (c *EgressController) GetEgressIPByMark(mark uint32, isIPv6 bool) (string, error) {
	c.egressIPGroupsMutex.RLock()
	defer c.egressIPGroupsMutex.RUnlock()
	for _, group := range c.egressIPGroups {
		if mark == 0 || group.mark != mark {
			continue
		}
		for _, ip := range group.ips {
			if (ip.egressIP.To4() == nil) == isIPv6 {
				return ip.egressIP.String(), nil
			}
		}
	}
	return "", fmt.Errorf("no EgressIP associated with mark %v", mark)
}

// GetEgress returns the Egress configuration applied to this Pod.
// If no Egress is applied to the Pod, an error will be returned.
func (c *EgressController) GetEgress(ns, podName string) (types.EgressConfig, error) {
	if c == nil {
		return types.EgressConfig{}, fmt.Errorf("Egress is not enabled")
	}
	pod := k8s.NamespacedName(ns, podName)
	egressName, exists := func() (string, bool) {
		c.egressBindingsMutex.RLock()
		defer c.egressBindingsMutex.RUnlock()
		binding, exists := c.egressBindings[pod]
		if !exists {
			return "", false
		}
		return binding.effectiveEgress, true
	}()
	if !exists {
		return types.EgressConfig{}, fmt.Errorf("no Egress applied to Pod %v", pod)
	}
	egress, err := c.egressLister.Get(egressName)
	if err != nil {
		return types.EgressConfig{}, err
	}
	return types.EgressConfig{
		Name:       egressName,
		UID:        egress.UID,
		EgressIPs:  slices.Clone(egress.Status.EgressIPs),
		EgressNode: egress.Status.EgressNode,
	}, nil
}

// An Egress is schedulable if its Egress IP is allocated from ExternalIPPool.
func isEgressSchedulable(egress *crdv1b2.Egress) bool {
	return len(egress.Spec.EgressIPs) > 0 && egress.Spec.ExternalIPPool != ""
}

// compareEgressStatus compares two Egress Statuses, ignoring LastTransitionTime and conditions other than IPAssigned, returns true if they are equal.
func compareEgressStatus(currentStatus, desiredStatus *crdv1b2.EgressStatus) bool {
	if currentStatus == nil && desiredStatus == nil {
		return true
	}
	if currentStatus == nil || desiredStatus == nil {
		return false
	}
	if !slices.Equal(currentStatus.EgressIPs, desiredStatus.EgressIPs) ||
		currentStatus.EgressNode != desiredStatus.EgressNode {
		return false
	}
	currentIPAssignedCondition := meta.FindStatusCondition(currentStatus.Conditions, crdv1b2.IPAssigned)
	desiredIPAssignedCondition := meta.FindStatusCondition(desiredStatus.Conditions, crdv1b2.IPAssigned)
	if currentIPAssignedCondition == nil && desiredIPAssignedCondition == nil {
		return true
	}
	if currentIPAssignedCondition == nil || desiredIPAssignedCondition == nil {
		return false
	}
	return currentIPAssignedCondition.Status == desiredIPAssignedCondition.Status && currentIPAssignedCondition.Reason == desiredIPAssignedCondition.Reason && currentIPAssignedCondition.Message == desiredIPAssignedCondition.Message
}
