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
	"fmt"
	"net"
	"strings"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/sets"
	coreinformers "k8s.io/client-go/informers/core/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"
	utilnet "k8s.io/utils/net"

	crdv1b1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	clientsetversioned "antrea.io/antrea/v2/pkg/client/clientset/versioned"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions/crd/v1beta1"
	crdlisters "antrea.io/antrea/v2/pkg/client/listers/crd/v1beta1"
	annotation "antrea.io/antrea/v2/pkg/ipam"
	"antrea.io/antrea/v2/pkg/ipam/poolallocator"
	"antrea.io/antrea/v2/pkg/util/k8s"
)

const (
	controllerName = "AntreaIPAMController"
	// Pod index name for IPPool cache.
	podIndex = "pod"
)

// Antrea IPAM Controller maintains map of Namespace annotations using
// Namespace informer. In future, which Antrea IPAM support expands,
// this controller can be used to store annotations for other objects,
// such as Statefulsets.
type AntreaIPAMController struct {
	crdClient         clientsetversioned.Interface
	ipPoolInformer    crdinformers.IPPoolInformer
	ipPoolLister      crdlisters.IPPoolLister
	namespaceInformer coreinformers.NamespaceInformer
	namespaceLister   corelisters.NamespaceLister
	podInformer       cache.SharedIndexInformer
	podLister         corelisters.PodLister
}

func podIndexFunc(obj interface{}) ([]string, error) {
	ipPool, ok := obj.(*crdv1b1.IPPool)
	if !ok {
		return nil, fmt.Errorf("obj is not IPPool: %+v", obj)
	}
	podNames := sets.New[string]()
	for _, ipAddress := range ipPool.Status.IPAddresses {
		if ipAddress.Owner.Pod != nil {
			podNames.Insert(k8s.NamespacedName(ipAddress.Owner.Pod.Namespace, ipAddress.Owner.Pod.Name))
		}
	}
	return podNames.UnsortedList(), nil
}

func InitializeAntreaIPAMController(crdClient clientsetversioned.Interface,
	namespaceInformer coreinformers.NamespaceInformer,
	ipPoolInformer crdinformers.IPPoolInformer,
	podInformer cache.SharedIndexInformer, ipamAnnotations bool) (*AntreaIPAMController, error) {
	// Order of init causes antreaIPAMDriver to be initialized first
	// After controller is initialized by agent init, we need to make it
	// know to the driver
	if antreaIPAMDriver == nil {
		return nil, fmt.Errorf("Antrea IPAM driver failed to initialize")
	}

	var antreaIPAMController *AntreaIPAMController
	if err := ipPoolInformer.Informer().AddIndexers(cache.Indexers{podIndex: podIndexFunc}); err != nil {
		return nil, fmt.Errorf("failed to add Pod index to IPPool informer: %w", err)
	}

	// Create podInformer/Lister and namespaceInformer/Lister if need to read the AntreaIPAM
	// annotation on Pods and Namespaces.
	if ipamAnnotations {
		antreaIPAMController = &AntreaIPAMController{
			crdClient:         crdClient,
			ipPoolInformer:    ipPoolInformer,
			ipPoolLister:      ipPoolInformer.Lister(),
			namespaceInformer: namespaceInformer,
			namespaceLister:   namespaceInformer.Lister(),
			podInformer:       podInformer,
			podLister:         corelisters.NewPodLister(podInformer.GetIndexer()),
		}
	} else {
		antreaIPAMController = &AntreaIPAMController{
			crdClient:      crdClient,
			ipPoolInformer: ipPoolInformer,
			ipPoolLister:   ipPoolInformer.Lister(),
		}
	}
	return antreaIPAMController, nil
}

// Run starts to watch and process Namespace updates for the Node where Antrea Agent
// is running, and maintain a mapping between Namespace name and IPAM annotations.
func (c *AntreaIPAMController) Run(stopCh <-chan struct{}) {
	defer func() {
		klog.V(2).InfoS("Shutting down", "controller", controllerName)
	}()

	klog.InfoS("Starting", "controller", controllerName)
	cacheSyncs := []cache.InformerSynced{c.ipPoolInformer.Informer().HasSynced}
	if c.podInformer != nil && c.namespaceInformer != nil {
		cacheSyncs = append(cacheSyncs, c.podInformer.HasSynced, c.namespaceInformer.Informer().HasSynced)
	}
	if !cache.WaitForNamedCacheSync(controllerName, stopCh, cacheSyncs...) {
		return
	}
	antreaIPAMDriver.setController(c)

	<-stopCh
}

// Look up IPPools from the Pod annotation.
func (c *AntreaIPAMController) getIPPoolsByPod(namespace, name string) ([]string, []net.IP, *crdv1b1.IPAddressOwner, error) {
	var ips []net.IP
	var reservedOwner *crdv1b1.IPAddressOwner
	pod, err := c.podLister.Pods(namespace).Get(name)
	if err != nil {
		return nil, nil, nil, err
	}

	annotations, exists := pod.Annotations[annotation.AntreaIPAMAnnotationKey]
	if !exists {
		// Find IPPool by Namespace
		ns, err := c.namespaceLister.Get(namespace)
		if err != nil {
			return nil, nil, nil, nil
		}
		annotations, exists = ns.Annotations[annotation.AntreaIPAMAnnotationKey]
		if !exists {
			return nil, nil, nil, nil
		}
	}

	// Collect specified IPs from the AntreaIPAMPodIP annotation.
	// At most one IPv4 and one IPv6 address may be specified; duplicates
	// within the same family are rejected.
	ipStrings := pod.Annotations[annotation.AntreaIPAMPodIPAnnotationKey]
	ipStrings = strings.ReplaceAll(ipStrings, " ", "")
	var ipErr error
	if ipStrings != "" {
		var hasV4, hasV6 bool
		splittedIPStrings := strings.Split(ipStrings, annotation.AntreaIPAMAnnotationDelimiter)
		for _, ipString := range splittedIPStrings {
			if ipString == "" {
				continue
			}
			ip := net.ParseIP(ipString)
			if ip == nil {
				ipErr = fmt.Errorf("invalid IP %q in %s annotation %q", ipString, annotation.AntreaIPAMPodIPAnnotationKey, ipStrings)
				ips = nil
				break
			}
			if ip.To4() != nil {
				if hasV4 {
					ipErr = fmt.Errorf("multiple IPv4 addresses in %s annotation %q", annotation.AntreaIPAMPodIPAnnotationKey, ipStrings)
					ips = nil
					break
				}
				hasV4 = true
			} else {
				if hasV6 {
					ipErr = fmt.Errorf("multiple IPv6 addresses in %s annotation %q", annotation.AntreaIPAMPodIPAnnotationKey, ipStrings)
					ips = nil
					break
				}
				hasV6 = true
			}
			ips = append(ips, ip)
		}
	}

ownerReferenceLoop:
	for _, ownerReference := range pod.OwnerReferences {
		if ownerReference.Controller != nil && *ownerReference.Controller {
			switch ownerReference.Kind {
			case "StatefulSet":
				// Parse StatefulSet name/index from Pod name
				statefulSetName, index, err := k8s.ParseStatefulSetName(name)
				if err != nil {
					// This should not occur unless user creates an invalid Pod manually
					klog.InfoS("Invalid StatefulSet name", "name", name)
					break ownerReferenceLoop
				}
				reservedOwner = &crdv1b1.IPAddressOwner{StatefulSet: &crdv1b1.StatefulSetOwner{
					Name:      statefulSetName,
					Namespace: namespace,
					Index:     index,
				}}
				break ownerReferenceLoop
			}
		}
	}

	return strings.Split(annotations, annotation.AntreaIPAMAnnotationDelimiter), ips, reservedOwner, ipErr
}

// getPoolAllocatorsByPod looks up IPPools from the Pod annotation and returns
// allocators for all valid pools. This supports IPv4, IPv6, and dual-stack
// configurations where multiple pools (one per IP family) may be specified.
// When specific IPs are requested, it validates and ensures that at most one
// pool is configured for each requested IP family.
func (c *AntreaIPAMController) getPoolAllocatorsByPod(namespace, podName string) (mineType, []*poolallocator.IPPoolAllocator, []net.IP, *crdv1b1.IPAddressOwner, error) {
	poolNames, ips, reservedOwner, err := c.getIPPoolsByPod(namespace, podName)
	if err != nil {
		return mineUnknown, nil, nil, nil, err
	} else if len(poolNames) == 0 {
		return mineFalse, nil, nil, nil, nil
	}

	var allocators []*poolallocator.IPPoolAllocator
	for _, p := range poolNames {
		allocator, err := poolallocator.NewIPPoolAllocator(p, c.crdClient, c.ipPoolLister)
		if err != nil {
			if !errors.IsNotFound(err) {
				return mineTrue, nil, nil, nil, fmt.Errorf("failed to get IPPool %s: %v", p, err)
			}
			klog.InfoS("IPPool not found", "pool", p)
			continue
		}
		allocators = append(allocators, allocator)
	}
	if len(allocators) == 0 {
		return mineTrue, nil, nil, nil, fmt.Errorf("no valid IPPool found for configured pools: [%s]", strings.Join(poolNames, ", "))
	}

	if len(ips) > 0 {
		var requestedV4, requestedV6 string
		for _, ip := range ips {
			if ip.To4() != nil {
				requestedV4 = ip.String()
			} else {
				requestedV6 = ip.String()
			}
		}
		var v4Pools, v6Pools int
		var v4PoolNames, v6PoolNames []string
		for _, a := range allocators {
			if a.IPVersion == utilnet.IPv4 {
				v4Pools++
				v4PoolNames = append(v4PoolNames, a.Name())
			} else {
				v6Pools++
				v6PoolNames = append(v6PoolNames, a.Name())
			}
		}
		if requestedV4 != "" && v4Pools > 1 {
			return mineTrue, nil, nil, nil, fmt.Errorf("multiple IPv4 IPPools configured with requested IPv4 address(es) [%s]; configured IPv4 IPPools (%d): [%s]; specifying an IP restricts the selection to exactly one IPPool of that corresponding IP family", requestedV4, v4Pools, strings.Join(v4PoolNames, ", "))
		}
		if requestedV6 != "" && v6Pools > 1 {
			return mineTrue, nil, nil, nil, fmt.Errorf("multiple IPv6 IPPools configured with requested IPv6 address(es) [%s]; configured IPv6 IPPools (%d): [%s]; specifying an IP restricts the selection to exactly one IPPool of that corresponding IP family", requestedV6, v6Pools, strings.Join(v6PoolNames, ", "))
		}
	}

	return mineTrue, allocators, ips, reservedOwner, nil
}

// GetIPPoolsForPod returns the cached IPPools with allocations for the named Pod.
// The informer must be indexed by InitializeAntreaIPAMController.
func GetIPPoolsForPod(informer crdinformers.IPPoolInformer, namespace, name string) ([]*crdv1b1.IPPool, error) {
	items, err := informer.Informer().GetIndexer().ByIndex(podIndex, k8s.NamespacedName(namespace, name))
	if err != nil {
		return nil, err
	}
	var pools []*crdv1b1.IPPool
	for _, item := range items {
		pools = append(pools, item.(*crdv1b1.IPPool))
	}
	return pools, nil
}

// Look up IPPools by matching PodOwner.
func (c *AntreaIPAMController) getPoolAllocatorsByOwner(podOwner *crdv1b1.PodOwner) ([]*poolallocator.IPPoolAllocator, error) {
	ipPools, err := GetIPPoolsForPod(c.ipPoolInformer, podOwner.Namespace, podOwner.Name)
	if err != nil {
		return nil, err
	}
	var allocators []*poolallocator.IPPoolAllocator
	for _, ipPool := range ipPools {
		for _, ipAddress := range ipPool.Status.IPAddresses {
			savedPod := ipAddress.Owner.Pod
			if savedPod != nil && savedPod.ContainerID == podOwner.ContainerID && savedPod.IFName == podOwner.IFName {
				allocator, err := poolallocator.NewIPPoolAllocator(ipPool.Name, c.crdClient, c.ipPoolLister)
				if err != nil {
					return nil, err
				}
				allocators = append(allocators, allocator)
			}
		}
	}
	return allocators, nil
}

func (c *AntreaIPAMController) getPoolAllocatorByName(poolName string) (*poolallocator.IPPoolAllocator, error) {
	return poolallocator.NewIPPoolAllocator(poolName, c.crdClient, c.ipPoolLister)
}
