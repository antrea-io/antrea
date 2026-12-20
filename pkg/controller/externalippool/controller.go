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

package externalippool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"
	utilnet "k8s.io/utils/net"

	antreacrds "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
	clientset "antrea.io/antrea/v2/pkg/client/clientset/versioned"
	antreainformers "antrea.io/antrea/v2/pkg/client/informers/externalversions/crd/v1beta2"
	antrealisters "antrea.io/antrea/v2/pkg/client/listers/crd/v1beta2"
	"antrea.io/antrea/v2/pkg/controller/metrics"
	"antrea.io/antrea/v2/pkg/controller/validation"
	"antrea.io/antrea/v2/pkg/ipam/ipallocator"
	iputil "antrea.io/antrea/v2/pkg/util/ip"
)

const (
	controllerName = "ExternalIPPoolController"
	// Set resyncPeriod to 0 to disable resyncing.
	resyncPeriod time.Duration = 0
	// How long to wait before retrying the processing of an ExternalIPPool change.
	minRetryDelay = 5 * time.Second
	maxRetryDelay = 300 * time.Second
	// Default number of workers processing an ExternalIPPool change.
	defaultWorkers = 4
)

var (
	ErrExternalIPPoolNotFound = errors.New("ExternalIPPool not found")
)

// IPAllocation contains the IP and the IP Pool which allocates it.
type IPAllocation struct {
	// ObjectReference is useful to track the owner of this IP allocation.
	ObjectReference corev1.ObjectReference
	// IPPoolName is the name of the IP pool.
	IPPoolName string
	// PoolUID, when set, limits restoration to this instance of the pool.
	PoolUID *types.UID
	// IP is the allocated IP.
	IP net.IP
}

// ExternalIPPoolEventHandler defines a consumer to subscribe for external ExternalIPPool events.
type ExternalIPPoolEventHandler func(externalIPPool string)

type ExternalIPAllocator interface {
	// Allocation and release methods accept an optional UID to restrict the operation
	// to the specified pool instance.
	// AddEventHandler adds a consumer for ExternalIPPool events. It will block other consumers from allocating new IPs by
	// AllocateIPFromPool() until it calls RestoreIPAllocations().
	AddEventHandler(handler ExternalIPPoolEventHandler)
	// RestoreIPAllocations is used to restore the previous allocated IPs after controller restarts. It will return the
	// succeeded IP Allocations.
	RestoreIPAllocations(allocations []IPAllocation) []IPAllocation
	// AllocateIPFromPool allocates an IP from the given IP pool.
	AllocateIPFromPool(externalIPPool string, poolUID ...types.UID) (net.IP, error)
	// AllocateIPFromPoolWithFamily allocates an IP of the requested family from the given IP pool.
	AllocateIPFromPoolWithFamily(externalIPPool string, family corev1.IPFamily, poolUID ...types.UID) (net.IP, error)
	// IPPoolExists checks whether the IP pool exists.
	IPPoolExists(externalIPPool string) bool
	// IPPoolUID returns the UID of the pool backing the current allocator.
	IPPoolUID(externalIPPool string) (types.UID, bool)
	// IPPoolIPFamilies reads families from the allocator for the given UID, or from the pool spec when no UID is supplied.
	IPPoolIPFamilies(externalIPPool string, poolUID ...types.UID) (sets.Set[corev1.IPFamily], error)
	// IPPoolHasIP checks whether the IP pool contains the given IP and it is not reserved.
	IPPoolHasIP(externalIPPool string, ip net.IP) bool
	// IPPoolReservesIP checks whether the IP is reserved by the pool and unavailable for allocation.
	IPPoolReservesIP(externalIPPool string, ip net.IP) bool
	// ValidateIPFromCache checks whether the local allocator can allocate the IP, ignoring existing allocations.
	ValidateIPFromCache(externalIPPool string, ip net.IP) error
	// ValidateIP checks pool membership and reservations with an API fallback for stale allocator state.
	ValidateIP(externalIPPool string, ip net.IP) error
	// UpdateIPAllocation marks the IP in the specified ExternalIPPool as occupied.
	UpdateIPAllocation(externalIPPool string, ip net.IP, poolUID ...types.UID) error
	// ReleaseIP releases the IP to the IP pool.
	// It returns ErrExternalIPPoolNotFound if the externalIPPool does not exist.
	// Any other error indicates that the IP was not allocated, or is not currently allocated.
	// In case of an error, there is no reason to try again with the same arguments, as
	// transient errors are not possible.
	ReleaseIP(externalIPPool string, ip net.IP, poolUID ...types.UID) error
	// HasSynced indicates ExternalIPAllocator has finished syncing all ExternalIPPool resources.
	HasSynced() bool
}

var _ ExternalIPAllocator = (*ExternalIPPoolController)(nil)

type poolAllocator struct {
	uid       types.UID
	allocator ipallocator.MultiIPAllocator
}

// ExternalIPPoolController is responsible for synchronizing the ExternalIPPool resources.
type ExternalIPPoolController struct {
	crdClient                  clientset.Interface
	externalIPPoolLister       antrealisters.ExternalIPPoolLister
	externalIPPoolListerSynced cache.InformerSynced

	// ipAllocatorMap tracks the allocator and UID of each ExternalIPPool.
	ipAllocatorMap   map[string]poolAllocator
	ipAllocatorMutex sync.RWMutex

	// ipAllocatorInitialized stores a boolean value, which tracks if the ipAllocatorMap has been initialized
	// with the full list of ExternalIPPool.
	ipAllocatorInitialized *atomic.Value

	// handlers is an array of handlers will be notified when ExternalIPPool updates.
	handlers          []ExternalIPPoolEventHandler
	handlersWaitGroup sync.WaitGroup

	// queue maintains the ExternalIPPool objects that need to be synced.
	queue workqueue.TypedRateLimitingInterface[string]
}

// NewExternalIPPoolController returns a new *ExternalIPPoolController.
func NewExternalIPPoolController(crdClient clientset.Interface, externalIPPoolInformer antreainformers.ExternalIPPoolInformer) *ExternalIPPoolController {
	c := &ExternalIPPoolController{
		crdClient:                  crdClient,
		externalIPPoolLister:       externalIPPoolInformer.Lister(),
		externalIPPoolListerSynced: externalIPPoolInformer.Informer().HasSynced,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](minRetryDelay, maxRetryDelay),
			workqueue.TypedRateLimitingQueueConfig[string]{
				Name: "externalIPPool",
			},
		),
		ipAllocatorInitialized: &atomic.Value{},
		ipAllocatorMap:         make(map[string]poolAllocator),
	}
	externalIPPoolInformer.Informer().AddEventHandlerWithResyncPeriod(
		cache.ResourceEventHandlerFuncs{
			AddFunc:    c.addExternalIPPool,
			UpdateFunc: c.updateExternalIPPool,
			DeleteFunc: c.deleteExternalIPPool,
		},
		resyncPeriod,
	)
	c.ipAllocatorInitialized.Store(false)
	return c
}

func (c *ExternalIPPoolController) HasSynced() bool {
	return c.ipAllocatorInitialized.Load().(bool)
}

func (c *ExternalIPPoolController) AddEventHandler(handler ExternalIPPoolEventHandler) {
	c.handlers = append(c.handlers, handler)
	c.handlersWaitGroup.Add(1)
}

func (c *ExternalIPPoolController) RestoreIPAllocations(allocations []IPAllocation) []IPAllocation {
	var succeeded []IPAllocation
	for _, allocation := range allocations {
		var poolUID []types.UID
		if allocation.PoolUID != nil {
			poolUID = append(poolUID, *allocation.PoolUID)
		}
		if err := c.UpdateIPAllocation(allocation.IPPoolName, allocation.IP, poolUID...); err != nil {
			klog.ErrorS(err, "Failed to restore IP allocation", "ip", allocation.IP, "ipPool", allocation.IPPoolName)
		} else {
			succeeded = append(succeeded, allocation)
		}
	}
	c.handlersWaitGroup.Done()
	return succeeded
}

// Run begins watching and syncing of the ExternalIPPoolController.
func (c *ExternalIPPoolController) Run(stopCh <-chan struct{}) {
	defer c.queue.ShutDown()

	klog.Infof("Starting %s", controllerName)
	defer klog.Infof("Shutting down %s", controllerName)

	cacheSyncs := []cache.InformerSynced{c.externalIPPoolListerSynced}
	if !cache.WaitForNamedCacheSync(controllerName, stopCh, cacheSyncs...) {
		return
	}

	// Initialize the ipAllocatorMap with the existing ExternalIPPools.
	ipPools, _ := c.externalIPPoolLister.List(labels.Everything())
	for _, ipPool := range ipPools {
		c.createOrUpdateIPAllocator(ipPool)
	}

	c.ipAllocatorInitialized.Store(true)

	for i := 0; i < defaultWorkers; i++ {
		go wait.Until(c.worker, time.Second, stopCh)
	}
	<-stopCh
}

// createOrUpdateIPAllocator creates or updates the IP allocator based on the provided ExternalIPPool.
// Currently it's assumed that only new ranges will be added and existing ranges should not be deleted.
// TODO: Use validation webhook to ensure it.
func (c *ExternalIPPoolController) createOrUpdateIPAllocator(ipPool *antreacrds.ExternalIPPool) bool {
	changed := false
	c.ipAllocatorMutex.Lock()
	defer c.ipAllocatorMutex.Unlock()

	existingIPRanges := sets.New[string]()
	entry, exists := c.ipAllocatorMap[ipPool.Name]
	if !exists || entry.uid != ipPool.UID {
		entry = poolAllocator{uid: ipPool.UID}
		changed = true
	} else {
		existingIPRanges.Insert(entry.allocator.Names()...)
	}

	gatewayIPs := poolGatewayIPs(ipPool)

	for _, ipRange := range ipPool.Spec.IPRanges {
		ipAllocator, err := newRangeAllocator(ipRange, gatewayIPs, existingIPRanges)
		if err != nil {
			klog.ErrorS(err, "Failed to create IPAllocator", "ipRange", ipRange)
			continue
		}
		// The IP range already exists in multiIPAllocator.
		if ipAllocator == nil {
			continue
		}
		entry.allocator = append(entry.allocator, ipAllocator)
		changed = true
	}
	c.ipAllocatorMap[ipPool.Name] = entry
	c.queue.Add(ipPool.Name)
	return changed
}

func poolGatewayIPs(pool *antreacrds.ExternalIPPool) []net.IP {
	var ips []net.IP
	for _, subnet := range pool.Spec.Subnets {
		ips = append(ips, net.ParseIP(subnet.Gateway))
	}
	return ips
}

// newRangeAllocator skips ranges already tracked by the controller.
func newRangeAllocator(ipRange antreacrds.IPRange, gatewayIPs []net.IP, existingRanges sets.Set[string]) (*ipallocator.SingleIPAllocator, error) {
	if ipRange.CIDR != "" {
		_, ipNet, err := net.ParseCIDR(ipRange.CIDR)
		if err != nil {
			return nil, err
		}
		// Existing pools may specify non-canonical CIDRs. Compare their normalized names.
		if existingRanges.Has(ipNet.String()) {
			return nil, nil
		}
		reservedIPs := gatewayIPs
		if utilnet.IsIPv4CIDR(ipNet) {
			reservedIPs = append(slices.Clone(gatewayIPs), iputil.GetLocalBroadcastIP(ipNet))
		}
		return ipallocator.NewCIDRAllocator(ipNet, reservedIPs)
	}
	start, end := net.ParseIP(ipRange.Start), net.ParseIP(ipRange.End)
	if start == nil || end == nil {
		return nil, fmt.Errorf("invalid IP range %s-%s", ipRange.Start, ipRange.End)
	}
	if existingRanges.Has(fmt.Sprintf("%s-%s", start, end)) {
		return nil, nil
	}
	return ipallocator.NewIPRangeAllocator(start, end, gatewayIPs...)
}

// deleteIPAllocator deletes the IP allocator of the given IP pool.
func (c *ExternalIPPoolController) deleteIPAllocator(poolName string, poolUID types.UID) {
	c.ipAllocatorMutex.Lock()
	defer c.ipAllocatorMutex.Unlock()
	if entry, exists := c.ipAllocatorMap[poolName]; exists && entry.uid == poolUID {
		delete(c.ipAllocatorMap, poolName)
	}
}

// getIPAllocator gets the IP allocator of the given IP pool.
func (c *ExternalIPPoolController) getIPAllocator(poolName string, poolUID ...types.UID) (ipallocator.MultiIPAllocator, bool) {
	c.ipAllocatorMutex.RLock()
	defer c.ipAllocatorMutex.RUnlock()
	entry, exists := c.ipAllocatorMap[poolName]
	return entry.allocator, exists && (len(poolUID) == 0 || entry.uid == poolUID[0])
}

func (c *ExternalIPPoolController) IPPoolUID(poolName string) (types.UID, bool) {
	c.ipAllocatorMutex.RLock()
	defer c.ipAllocatorMutex.RUnlock()
	entry, exists := c.ipAllocatorMap[poolName]
	return entry.uid, exists
}

// AllocateIPFromPool allocates an IP from the the given IP pool.
func (c *ExternalIPPoolController) AllocateIPFromPool(ipPoolName string, poolUID ...types.UID) (net.IP, error) {
	c.handlersWaitGroup.Wait()
	ipAllocator, exists := c.getIPAllocator(ipPoolName, poolUID...)
	if !exists {
		return nil, ErrExternalIPPoolNotFound
	}
	ip, err := ipAllocator.AllocateNext()
	if err != nil {
		return ip, err
	}
	c.queue.Add(ipPoolName)
	return ip, nil
}

// AllocateIPFromPoolWithFamily allocates an IP of the requested family from the given IP pool.
func (c *ExternalIPPoolController) AllocateIPFromPoolWithFamily(ipPoolName string, family corev1.IPFamily, poolUID ...types.UID) (net.IP, error) {
	c.handlersWaitGroup.Wait()
	ipAllocator, exists := c.getIPAllocator(ipPoolName, poolUID...)
	if !exists {
		return nil, ErrExternalIPPoolNotFound
	}
	var allocatorFamily utilnet.IPFamily
	switch family {
	case corev1.IPv4Protocol:
		allocatorFamily = utilnet.IPv4
	case corev1.IPv6Protocol:
		allocatorFamily = utilnet.IPv6
	default:
		return nil, fmt.Errorf("unsupported IP family %q", family)
	}
	ip, err := ipAllocator.AllocateNextWithFamily(allocatorFamily)
	if err != nil {
		return nil, err
	}
	c.queue.Add(ipPoolName)
	return ip, nil
}

// UpdateIPAllocation sets the IP in the specified ExternalIPPool.
func (c *ExternalIPPoolController) UpdateIPAllocation(poolName string, ip net.IP, poolUID ...types.UID) error {
	ipAllocator, exists := c.getIPAllocator(poolName, poolUID...)
	if !exists {
		return ErrExternalIPPoolNotFound
	}
	if ipAllocator.IsReserved(ip) {
		return c.reservedIPError(poolName, ip)
	}
	err := ipAllocator.AllocateIP(ip)
	if err != nil {
		return err
	}
	c.queue.Add(poolName)
	return nil
}

func (c *ExternalIPPoolController) updateExternalIPPoolStatus(poolName string) error {
	eip, err := c.externalIPPoolLister.Get(poolName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	ipAllocator, exists := c.getIPAllocator(eip.Name)
	if !exists {
		return ErrExternalIPPoolNotFound
	}
	total, used := ipAllocator.Total(), ipAllocator.Used()
	toUpdate := eip.DeepCopy()
	var getErr error
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		actualStatus := eip.Status
		usage := antreacrds.IPPoolUsage{Total: int64(total), Used: int64(used)}
		if actualStatus.Usage == usage {
			return nil
		}
		klog.V(2).InfoS("Updating ExternalIPPool status", "ExternalIPPool", poolName, "usage", usage)
		toUpdate.Status.Usage = usage
		if _, updateErr := c.crdClient.CrdV1beta2().ExternalIPPools().UpdateStatus(context.TODO(), toUpdate, metav1.UpdateOptions{}); updateErr != nil && apierrors.IsConflict(updateErr) {
			toUpdate, getErr = c.crdClient.CrdV1beta2().ExternalIPPools().Get(context.TODO(), poolName, metav1.GetOptions{})
			if getErr != nil {
				return getErr
			}
			return updateErr
		}
		return nil
	}); err != nil {
		return fmt.Errorf("updating ExternalIPPool %s status error: %v", poolName, err)
	}
	klog.V(2).InfoS("Updated ExternalIPPool status", "ExternalIPPool", poolName)
	metrics.AntreaExternalIPPoolStatusUpdates.Inc()
	return nil
}

// ReleaseIP releases the IP to the pool.
func (c *ExternalIPPoolController) ReleaseIP(poolName string, ip net.IP, poolUID ...types.UID) error {
	allocator, exists := c.getIPAllocator(poolName, poolUID...)
	if !exists {
		return ErrExternalIPPoolNotFound
	}
	if err := allocator.Release(ip); err != nil {
		return err
	}
	c.queue.Add(poolName)
	return nil
}

func (c *ExternalIPPoolController) IPPoolHasIP(poolName string, ip net.IP) bool {
	allocator, exists := c.getIPAllocator(poolName)
	if !exists {
		return false
	}
	return allocator.Has(ip) && !allocator.IsReserved(ip)
}

// IPPoolReservesIP reports whether the allocator reserves the address.
func (c *ExternalIPPoolController) IPPoolReservesIP(poolName string, ip net.IP) bool {
	allocator, exists := c.getIPAllocator(poolName)
	return exists && allocator.IsReserved(ip)
}

// ValidateIPFromCache checks pool membership and reservations using the local allocator.
func (c *ExternalIPPoolController) ValidateIPFromCache(poolName string, ip net.IP) error {
	_, err := c.validateIPFromCache(poolName, ip)
	return err
}

// validateIPFromCache reports whether a cache miss warrants checking a fresh Pool for admission.
func (c *ExternalIPPoolController) validateIPFromCache(poolName string, ip net.IP) (cacheMiss bool, err error) {
	if ip.To16() == nil {
		return false, apierrors.NewBadRequest(fmt.Sprintf("IP %v is not valid", ip))
	}
	allocator, exists := c.getIPAllocator(poolName)
	if !exists {
		return true, apierrors.NewBadRequest(fmt.Sprintf("ExternalIPPool %s does not exist", poolName))
	}
	if allocator.IsReserved(ip) {
		return false, apierrors.NewBadRequest(c.reservedIPError(poolName, ip).Error())
	}
	if allocator.Has(ip) {
		return false, nil
	}
	return true, apierrors.NewBadRequest(fmt.Sprintf("IP %s is not within the IP range", ip))
}

// ValidateIP checks pool membership and reservations, using the API if the allocator may be stale.
func (c *ExternalIPPoolController) ValidateIP(poolName string, ip net.IP) error {
	cacheMiss, cachedErr := c.validateIPFromCache(poolName, ip)
	if !cacheMiss || c.crdClient == nil {
		return cachedErr
	}
	// The informer handler may not have installed all ranges yet. Check a fresh Pool without
	// modifying the allocator used for reconciliation.
	pool, err := c.crdClient.CrdV1beta2().ExternalIPPools().Get(context.TODO(), poolName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return apierrors.NewBadRequest(fmt.Sprintf("ExternalIPPool %s does not exist", poolName))
	}
	if err != nil {
		return fmt.Errorf("failed to get ExternalIPPool %s: %w", poolName, err)
	}
	gatewayIPs := poolGatewayIPs(pool)
	for _, ipRange := range pool.Spec.IPRanges {
		rangeAllocator, err := newRangeAllocator(ipRange, gatewayIPs, nil)
		if err != nil {
			return fmt.Errorf("failed to check IP %s in ExternalIPPool %s: %w", ip, poolName, err)
		}
		if rangeAllocator.IsReserved(ip) {
			return apierrors.NewBadRequest(reservedIPError(poolName, ip, pool.Spec.Subnets).Error())
		}
		if rangeAllocator.Has(ip) {
			return nil
		}
	}
	return apierrors.NewBadRequest(fmt.Sprintf("IP %s is not within the IP range", ip))
}

func (c *ExternalIPPoolController) reservedIPError(poolName string, ip net.IP) error {
	var subnets []antreacrds.SubnetInfo
	pool, err := c.externalIPPoolLister.Get(poolName)
	if err == nil {
		subnets = pool.Spec.Subnets
	}
	return reservedIPError(poolName, ip, subnets)
}

func reservedIPError(poolName string, ip net.IP, subnets []antreacrds.SubnetInfo) error {
	for _, subnet := range subnets {
		if ip.Equal(net.ParseIP(subnet.Gateway)) {
			return fmt.Errorf("IP %s is reserved as the subnet gateway in ExternalIPPool %s", ip, poolName)
		}
	}
	return fmt.Errorf("IP %s is reserved in ExternalIPPool %s", ip, poolName)
}

func (c *ExternalIPPoolController) IPPoolExists(pool string) bool {
	_, exists := c.getIPAllocator(pool)
	return exists
}

// IPPoolIPFamilies returns the families represented by the specified pool instance or pool spec.
func (c *ExternalIPPoolController) IPPoolIPFamilies(pool string, poolUID ...types.UID) (sets.Set[corev1.IPFamily], error) {
	if len(poolUID) > 0 {
		allocator, exists := c.getIPAllocator(pool, poolUID...)
		if !exists {
			return nil, ErrExternalIPPoolNotFound
		}
		families := sets.New[corev1.IPFamily]()
		for _, ipRange := range allocator {
			switch family := ipRange.IPFamily(); family {
			case utilnet.IPv4:
				families.Insert(corev1.IPv4Protocol)
			case utilnet.IPv6:
				families.Insert(corev1.IPv6Protocol)
			default:
				return nil, fmt.Errorf("unsupported IP family %q in ExternalIPPool %s", family, pool)
			}
		}
		return families, nil
	}

	externalIPPool, err := c.externalIPPoolLister.Get(pool)
	if apierrors.IsNotFound(err) && c.crdClient != nil {
		// A newly created Pool may not have been observed by the informer cache yet.
		externalIPPool, err = c.crdClient.CrdV1beta2().ExternalIPPools().Get(context.TODO(), pool, metav1.GetOptions{})
	}
	if err != nil {
		return nil, err
	}
	return validation.IPFamiliesForRanges(externalIPPool.Spec.IPRanges)
}

func (c *ExternalIPPoolController) worker() {
	for c.processNextWorkItem() {
	}
}

func (c *ExternalIPPoolController) processNextWorkItem() bool {
	key, quit := c.queue.Get()
	if quit {
		return false
	}
	defer c.queue.Done(key)

	if err := c.updateExternalIPPoolStatus(key); err != nil {
		// Put the item back in the workqueue to handle any transient errors.
		c.queue.AddRateLimited(key)
		klog.ErrorS(err, "Failed to sync ExternalIPPool status", "ExternalIPPool", key)
		return true
	}
	// If no error occurs we Forget this item so it does not get queued again until
	// another change happens.
	c.queue.Forget(key)
	return true
}

// addExternalIPPool processes ExternalIPPool ADD events. It creates an IPAllocator for the pool and triggers
// reconciliation of consumers that refer to the pool.
func (c *ExternalIPPoolController) addExternalIPPool(obj interface{}) {
	pool := obj.(*antreacrds.ExternalIPPool)
	klog.InfoS("Processing ExternalIPPool ADD event", "pool", pool.Name, "ipRanges", pool.Spec.IPRanges)
	c.createOrUpdateIPAllocator(pool)
	for _, h := range c.handlers {
		h(pool.Name)
	}
}

// updateExternalIPPool processes ExternalIPPool UPDATE events. It updates the IPAllocator for the pool and triggers
// reconciliation of consumers that refer to the pool if the IPAllocator changes.
func (c *ExternalIPPoolController) updateExternalIPPool(_, cur interface{}) {
	pool := cur.(*antreacrds.ExternalIPPool)
	klog.InfoS("Processing ExternalIPPool UPDATE event", "pool", pool.Name, "ipRanges", pool.Spec.IPRanges)
	if c.createOrUpdateIPAllocator(pool) {
		for _, h := range c.handlers {
			h(pool.Name)
		}
	}
}

// deleteExternalIPPool processes ExternalIPPool DELETE events. It deletes the IPAllocator for the pool and triggers
// reconciliation of all consumers that refer to the pool.
func (c *ExternalIPPoolController) deleteExternalIPPool(obj interface{}) {
	pool, ok := obj.(*antreacrds.ExternalIPPool)
	if !ok {
		tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			klog.ErrorS(nil, "Error decoding object when deleting ExternalIPPool, invalid type", "object", obj)
			return
		}
		pool, ok = tombstone.Obj.(*antreacrds.ExternalIPPool)
		if !ok {
			klog.ErrorS(nil, "Error decoding object tombstone when deleting ExternalIPPool, invalid type", "object", tombstone.Obj)
			return
		}
	}
	klog.InfoS("Processing ExternalIPPool DELETE event", "pool", pool.Name, "ipRanges", pool.Spec.IPRanges)
	c.deleteIPAllocator(pool.Name, pool.UID)
	// Call consumers to reclaim the IPs allocated from the pool.
	for _, h := range c.handlers {
		h(pool.Name)
	}
}
