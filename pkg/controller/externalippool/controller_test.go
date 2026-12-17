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
	"net"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	antreacrds "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
	"antrea.io/antrea/v2/pkg/client/clientset/versioned"
	fakeversioned "antrea.io/antrea/v2/pkg/client/clientset/versioned/fake"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions"
	"antrea.io/antrea/v2/pkg/ipam/ipallocator"
)

func newExternalIPPool(name, cidr, start, end string) *antreacrds.ExternalIPPool {
	pool := &antreacrds.ExternalIPPool{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
	}
	if len(cidr) > 0 {
		pool.Spec.IPRanges = append(pool.Spec.IPRanges, antreacrds.IPRange{CIDR: cidr})
	}
	if len(start) > 0 && len(end) > 0 {
		pool.Spec.IPRanges = append(pool.Spec.IPRanges, antreacrds.IPRange{Start: start, End: end})
	}
	return pool
}

type controller struct {
	*ExternalIPPoolController
	crdClient          versioned.Interface
	crdInformerFactory crdinformers.SharedInformerFactory
}

// objects is an initial set of K8s objects that is exposed through the client.
func newController(crdObjects []runtime.Object) *controller {
	crdClient := fakeversioned.NewSimpleClientset(crdObjects...)
	crdInformerFactory := crdinformers.NewSharedInformerFactory(crdClient, resyncPeriod)
	externalIPPoolController := NewExternalIPPoolController(crdClient, crdInformerFactory.Crd().V1beta2().ExternalIPPools())
	return &controller{
		externalIPPoolController,
		crdClient,
		crdInformerFactory,
	}
}

func TestAllocateIPFromPool(t *testing.T) {
	tests := []struct {
		name        string
		ipPools     []*antreacrds.ExternalIPPool
		allocatedIP []struct {
			ip   string
			pool string
		}
		allocateFrom         string
		expectedIP           string
		expectError          bool
		expectedIPPoolStatus []antreacrds.IPPoolUsage
	}{
		{
			name: "allocate from proper IP pool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			allocatedIP:  nil,
			allocateFrom: "eip1",
			expectedIP:   "10.10.10.2",
			expectError:  false,
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 1},
			},
		},
		{
			name: "allocate from exhausted IP pool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			allocatedIP: []struct {
				ip   string
				pool string
			}{
				{"10.10.10.2", "eip1"},
				{"10.10.10.3", "eip1"},
			},
			allocateFrom: "eip1",
			expectedIP:   "",
			expectError:  true,
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 2},
			},
		},
		{
			name: "allocate from non existing IP pool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			allocatedIP:  nil,
			allocateFrom: "eip2",
			expectedIP:   "",
			expectError:  true,
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 0},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var fakeCRDObjects []runtime.Object
			for _, p := range tt.ipPools {
				fakeCRDObjects = append(fakeCRDObjects, p)
			}
			controller := newController(fakeCRDObjects)
			controller.crdInformerFactory.Start(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))
			for _, alloc := range tt.allocatedIP {
				require.NoError(t, controller.UpdateIPAllocation(alloc.pool, net.ParseIP(alloc.ip)))
			}
			ipGot, err := controller.AllocateIPFromPool(tt.allocateFrom)
			assert.Equal(t, tt.expectError, err != nil)
			assert.Equal(t, net.ParseIP(tt.expectedIP), ipGot)
			for idx, pool := range tt.ipPools {
				checkExternalIPPoolStatus(t, controller, pool.Name, tt.expectedIPPoolStatus[idx])
			}
		})
	}
}

func TestAllocateIPFromPoolWithFamily(t *testing.T) {
	pool := newExternalIPPool("dual-stack", "10.10.10.0/30", "", "")
	pool.Spec.IPRanges = append(pool.Spec.IPRanges, antreacrds.IPRange{
		Start: "2001:db8::10",
		End:   "2001:db8::11",
	})
	controller := newController([]runtime.Object{pool})
	stopCh := make(chan struct{})
	defer close(stopCh)
	controller.crdInformerFactory.Start(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)
	go controller.Run(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))

	ip, err := controller.AllocateIPFromPoolWithFamily(pool.Name, v1.IPv6Protocol)
	require.NoError(t, err)
	assert.Equal(t, net.ParseIP("2001:db8::10"), ip)
	ip, err = controller.AllocateIPFromPoolWithFamily(pool.Name, v1.IPv4Protocol)
	require.NoError(t, err)
	assert.Equal(t, net.ParseIP("10.10.10.1"), ip)
	_, err = controller.AllocateIPFromPoolWithFamily(pool.Name, v1.IPFamily("invalid"))
	require.Error(t, err)
}

func TestReleaseIP(t *testing.T) {
	tests := []struct {
		name        string
		ipPools     []*antreacrds.ExternalIPPool
		allocatedIP []struct {
			ip   string
			pool string
		}
		ipPoolToRelease      string
		ipToRelease          string
		expectError          bool
		expectedIPPoolStatus []antreacrds.IPPoolUsage
	}{
		{
			name: "release IP to pool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			allocatedIP: []struct {
				ip   string
				pool string
			}{
				{"10.10.10.2", "eip1"},
				{"10.10.10.3", "eip1"},
			},
			ipPoolToRelease: "eip1",
			ipToRelease:     "10.10.10.2",
			expectError:     false,
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 1},
			},
		},
		{
			name: "release unknown IP to pool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			allocatedIP: []struct {
				ip   string
				pool string
			}{
				{"10.10.10.2", "eip1"},
				{"10.10.10.3", "eip1"},
			},
			ipPoolToRelease: "eip1",
			ipToRelease:     "10.10.11.2",
			expectError:     true,
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 2},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var fakeCRDObjects []runtime.Object
			for _, p := range tt.ipPools {
				fakeCRDObjects = append(fakeCRDObjects, p)
			}
			controller := newController(fakeCRDObjects)
			controller.crdInformerFactory.Start(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))
			for _, alloc := range tt.allocatedIP {
				require.NoError(t, controller.UpdateIPAllocation(alloc.pool, net.ParseIP(alloc.ip)))
			}
			err := controller.ReleaseIP(tt.ipPoolToRelease, net.ParseIP(tt.ipToRelease))
			assert.Equal(t, tt.expectError, err != nil)
			for idx, pool := range tt.ipPools {
				checkExternalIPPoolStatus(t, controller, pool.Name, tt.expectedIPPoolStatus[idx])
			}
		})
	}
}

func TestCreateOrUpdateIPAllocator(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)
	controller := newController(nil)
	controller.crdInformerFactory.Start(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)

	ipPool := newExternalIPPool("ipPoolA", "1.1.1.0/30", "", "")
	changed := controller.createOrUpdateIPAllocator(ipPool)
	assert.True(t, changed)
	allocator, exists := controller.getIPAllocator(ipPool.Name)
	require.True(t, exists)
	assert.Equal(t, 1, len(allocator))
	assert.Equal(t, 2, allocator.Total())

	// Append a non-strict CIDR, it should handle it correctly.
	ipPool.Spec.IPRanges = append(ipPool.Spec.IPRanges, antreacrds.IPRange{CIDR: "1.1.2.1/30"})
	changed = controller.createOrUpdateIPAllocator(ipPool)
	assert.True(t, changed)
	allocator, exists = controller.getIPAllocator(ipPool.Name)
	require.True(t, exists)
	assert.Equal(t, 2, len(allocator))
	assert.Equal(t, 4, allocator.Total())

	ipPool.Spec.IPRanges = append(ipPool.Spec.IPRanges, antreacrds.IPRange{Start: "1.1.3.1", End: "1.1.3.10"})
	changed = controller.createOrUpdateIPAllocator(ipPool)
	assert.True(t, changed)
	allocator, exists = controller.getIPAllocator(ipPool.Name)
	require.True(t, exists)
	assert.Equal(t, 3, len(allocator))
	assert.Equal(t, 14, allocator.Total())

	// IPv6 CIDR shouldn't exclude broadcast address, so total should be increased by 15.
	ipPool.Spec.IPRanges = append(ipPool.Spec.IPRanges, antreacrds.IPRange{CIDR: "2021:3::aaa1/124"})
	changed = controller.createOrUpdateIPAllocator(ipPool)
	assert.True(t, changed)
	allocator, exists = controller.getIPAllocator(ipPool.Name)
	require.True(t, exists)
	assert.Equal(t, 4, len(allocator))
	assert.Equal(t, 29, allocator.Total())

	// When there is no change, the method should do nothing and the return value should be false.
	changed = controller.createOrUpdateIPAllocator(ipPool)
	assert.False(t, changed)
	allocator, exists = controller.getIPAllocator(ipPool.Name)
	require.True(t, exists)
	assert.Equal(t, 4, len(allocator))
	assert.Equal(t, 29, allocator.Total())
}

func TestCreateOrUpdateIPAllocatorGateway(t *testing.T) {
	tests := []struct {
		name      string
		ipRange   antreacrds.IPRange
		gateway   string
		wantTotal int
		wantFirst string
	}{
		{
			name:      "IPv4 gateway and broadcast in CIDR",
			ipRange:   antreacrds.IPRange{CIDR: "192.168.1.144/28"},
			gateway:   "192.168.1.145",
			wantTotal: 13,
			wantFirst: "192.168.1.146",
		},
		{
			name:      "IPv6 gateway in non-canonical start-end range",
			ipRange:   antreacrds.IPRange{Start: "2001:0db8:0:0:0:0:0:1", End: "2001:0db8:0:0:0:0:0:f"},
			gateway:   "2001:db8::1",
			wantTotal: 14,
			wantFirst: "2001:db8::2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newController(nil)
			pool := newExternalIPPool("pool", "", "", "")
			pool.Spec.IPRanges = []antreacrds.IPRange{tt.ipRange}
			pool.Spec.Subnets = []antreacrds.SubnetInfo{{Gateway: tt.gateway, PrefixLength: 24}}
			if net.ParseIP(tt.gateway).To4() == nil {
				pool.Spec.Subnets[0].PrefixLength = 64
			}
			require.True(t, c.createOrUpdateIPAllocator(pool))
			allocator, exists := c.getIPAllocator(pool.Name)
			require.True(t, exists)
			assert.Equal(t, tt.wantTotal, allocator.Total())
			assert.Zero(t, allocator.Used())
			require.Error(t, c.UpdateIPAllocation(pool.Name, net.ParseIP(tt.gateway)))
			assert.Zero(t, allocator.Used())
			ip, err := c.AllocateIPFromPool(pool.Name)
			require.NoError(t, err)
			assert.Equal(t, tt.wantFirst, ip.String())
			// Reusing an existing range must preserve allocations and reservations.
			assert.False(t, c.createOrUpdateIPAllocator(pool))
			assert.Equal(t, 1, allocator.Used())
			for i := 1; i < tt.wantTotal; i++ {
				ip, err := c.AllocateIPFromPool(pool.Name)
				require.NoError(t, err)
				assert.NotEqual(t, tt.gateway, ip.String())
			}
			_, err = c.AllocateIPFromPool(pool.Name)
			require.Error(t, err)
			assert.Equal(t, tt.wantTotal, allocator.Used())
			require.Error(t, c.ReleaseIP(pool.Name, net.ParseIP(tt.gateway)))
		})
	}
}

func TestCreateOrUpdateIPAllocatorGatewayNewRange(t *testing.T) {
	c := newController(nil)
	pool := newExternalIPPool("pool", "192.168.1.128/28", "", "")
	pool.Spec.Subnets = []antreacrds.SubnetInfo{{Gateway: "192.168.1.145", PrefixLength: 24}}
	require.True(t, c.createOrUpdateIPAllocator(pool))
	ip, err := c.AllocateIPFromPool(pool.Name)
	require.NoError(t, err)
	pool.Spec.IPRanges = append(pool.Spec.IPRanges, antreacrds.IPRange{CIDR: "192.168.1.144/28"})
	require.True(t, c.createOrUpdateIPAllocator(pool))
	allocator, exists := c.getIPAllocator(pool.Name)
	require.True(t, exists)
	assert.Equal(t, 27, allocator.Total())
	assert.Equal(t, 1, allocator.Used())
	assert.Error(t, c.UpdateIPAllocation(pool.Name, ip))
	assert.Error(t, c.UpdateIPAllocation(pool.Name, net.ParseIP(pool.Spec.Subnets[0].Gateway)))
}

func TestCreateOrUpdateIPAllocatorDualStackGateways(t *testing.T) {
	c := newController(nil)
	defer c.queue.ShutDown()
	pool := newExternalIPPool("pool", "192.0.2.0/29", "", "")
	pool.Spec.IPRanges = append(pool.Spec.IPRanges, antreacrds.IPRange{CIDR: "2001:db8::/125"})
	pool.Spec.Subnets = []antreacrds.SubnetInfo{
		{Gateway: "192.0.2.1", PrefixLength: 29},
		{Gateway: "2001:db8::1", PrefixLength: 125},
	}
	require.NoError(t, c.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer().GetStore().Add(pool))
	require.True(t, c.createOrUpdateIPAllocator(pool))
	allocator, exists := c.getIPAllocator(pool.Name)
	require.True(t, exists)
	assert.Equal(t, 11, allocator.Total())
	for _, subnet := range pool.Spec.Subnets {
		gateway := net.ParseIP(subnet.Gateway)
		assert.False(t, c.IPPoolHasIP(pool.Name, gateway))
		require.EqualError(t, c.ValidateIP(pool.Name, gateway), "IP "+subnet.Gateway+" is reserved as the subnet gateway in ExternalIPPool "+pool.Name)
		require.Error(t, c.UpdateIPAllocation(pool.Name, gateway))
	}
	assert.Zero(t, allocator.Used())
	for _, tt := range []struct {
		family v1.IPFamily
		first  string
	}{
		{family: v1.IPv4Protocol, first: "192.0.2.2"},
		{family: v1.IPv6Protocol, first: "2001:db8::2"},
	} {
		ip, err := c.AllocateIPFromPoolWithFamily(pool.Name, tt.family)
		require.NoError(t, err)
		assert.Equal(t, tt.first, ip.String())
	}
}

func TestRestoreIPAllocationsGateway(t *testing.T) {
	c := newController(nil)
	pool := newExternalIPPool("pool", "192.168.1.144/28", "", "")
	pool.Spec.Subnets = []antreacrds.SubnetInfo{{Gateway: "192.168.1.145", PrefixLength: 28}}
	c.createOrUpdateIPAllocator(pool)
	c.AddEventHandler(func(string) {})
	allocations := []IPAllocation{
		{IPPoolName: pool.Name, IP: net.ParseIP("192.168.1.145")},
		{IPPoolName: pool.Name, IP: net.ParseIP("192.168.1.146")},
	}
	assert.Equal(t, allocations[1:], c.RestoreIPAllocations(allocations))
	ip, err := c.AllocateIPFromPool(pool.Name)
	require.NoError(t, err)
	assert.Equal(t, "192.168.1.147", ip.String())
}

func TestValidateIPInvalidAddress(t *testing.T) {
	c := newController(nil)
	defer c.queue.ShutDown()
	for _, ip := range []net.IP{nil, {192, 0, 2}} {
		err := c.ValidateIP("pool", ip)
		require.ErrorContains(t, err, "is not valid")
		assert.True(t, apierrors.IsBadRequest(err))
	}
	assert.Empty(t, c.crdClient.(*fakeversioned.Clientset).Actions(), "invalid IPs must not trigger a pool lookup")
}

func TestValidateIP(t *testing.T) {
	pool := newExternalIPPool("pool", "192.0.2.0/29", "", "")
	pool.Spec.Subnets = []antreacrds.SubnetInfo{{Gateway: "192.0.2.1", PrefixLength: 29}}
	apiErr := apierrors.NewServiceUnavailable("API server unavailable")
	const gatewayErr = "IP 192.0.2.1 is reserved as the subnet gateway in ExternalIPPool pool"
	for _, tt := range []struct {
		name   string
		ip     string
		cached bool
		apiErr error
		errMsg string
	}{
		{name: "fallback rejects gateway", ip: "192.0.2.1", errMsg: gatewayErr},
		{name: "fallback rejects broadcast", ip: "192.0.2.7", errMsg: "IP 192.0.2.7 is reserved in ExternalIPPool pool"},
		{name: "fallback accepts valid IP", ip: "192.0.2.2"},
		{name: "fallback propagates API error", ip: "192.0.2.2", apiErr: apiErr},
		{name: "cached gateway avoids GET", ip: "192.0.2.1", cached: true, errMsg: gatewayErr},
		{name: "cached valid IP avoids GET", ip: "192.0.2.2", cached: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newController([]runtime.Object{pool.DeepCopy()})
			defer c.queue.ShutDown()
			client := c.crdClient.(*fakeversioned.Clientset)
			if tt.cached {
				require.NoError(t, c.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer().GetIndexer().Add(pool))
				c.createOrUpdateIPAllocator(pool)
			}
			if tt.apiErr != nil {
				client.PrependReactor("get", "externalippools", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, tt.apiErr
				})
			}

			err := c.ValidateIP(pool.Name, net.ParseIP(tt.ip))
			switch {
			case tt.errMsg != "":
				require.EqualError(t, err, tt.errMsg)
				assert.True(t, apierrors.IsBadRequest(err))
			case tt.apiErr != nil:
				require.ErrorIs(t, err, tt.apiErr)
			default:
				require.NoError(t, err)
			}
			actions := client.Actions()
			if tt.cached {
				assert.Empty(t, actions)
			} else {
				require.Len(t, actions, 1)
				assert.True(t, actions[0].Matches("get", "externalippools"))
				assert.False(t, c.IPPoolExists(pool.Name), "admission must not initialize the allocator")
			}
		})
	}
}

func TestIPPoolHasIPReserved(t *testing.T) {
	c := newController(nil)
	defer c.queue.ShutDown()
	pool := newExternalIPPool("pool", "192.168.1.144/28", "", "")
	pool.Spec.Subnets = []antreacrds.SubnetInfo{{Gateway: "192.168.1.145", PrefixLength: 28}}
	_, err := c.crdClient.CrdV1beta2().ExternalIPPools().Create(context.Background(), pool, metav1.CreateOptions{})
	require.NoError(t, err)
	require.NoError(t, c.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer().GetStore().Add(pool))
	c.createOrUpdateIPAllocator(pool)

	for _, tt := range []struct {
		name    string
		ip      string
		message string
	}{
		{name: "gateway", ip: "192.168.1.145", message: "IP 192.168.1.145 is reserved as the subnet gateway in ExternalIPPool pool"},
		{name: "broadcast", ip: "192.168.1.159", message: "IP 192.168.1.159 is reserved in ExternalIPPool pool"},
		{name: "outside range", ip: "192.168.2.1", message: "IP 192.168.2.1 is not within the IP range"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			assert.False(t, c.IPPoolHasIP(pool.Name, ip))
			require.EqualError(t, c.ValidateIP(pool.Name, ip), tt.message)
			err := c.UpdateIPAllocation(pool.Name, ip)
			require.Error(t, err)
			if tt.name != "outside range" {
				assert.EqualError(t, err, tt.message)
			}
		})
	}
	ip := net.ParseIP("192.168.1.146")
	assert.True(t, c.IPPoolHasIP(pool.Name, ip))
	require.NoError(t, c.ValidateIP(pool.Name, ip))
	allocator, exists := c.getIPAllocator(pool.Name)
	require.True(t, exists)
	assert.Zero(t, allocator.Used(), "validation and rejected allocations must not consume IPs")
	require.NoError(t, c.UpdateIPAllocation(pool.Name, ip))
	assert.True(t, c.IPPoolHasIP(pool.Name, ip), "allocated IPs must remain valid members of the pool")
	require.NoError(t, c.ValidateIP(pool.Name, ip))
	assert.Equal(t, 1, allocator.Used())
	assert.False(t, c.IPPoolHasIP("missing", ip))
	require.EqualError(t, c.ValidateIP("missing", ip), "ExternalIPPool missing does not exist")
	require.ErrorIs(t, c.UpdateIPAllocation("missing", ip), ErrExternalIPPoolNotFound)
}

func TestIPPoolEvents(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)
	context, cancel := context.WithCancel(context.Background())
	defer cancel()
	controller := newController(nil)
	consumerCh := make(chan string)
	controller.AddEventHandler(
		func(ippool string) {
			consumerCh <- ippool
		})
	controller.crdInformerFactory.Start(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)
	go controller.Run(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))
	// ADD event
	eip, err := controller.crdClient.CrdV1beta2().ExternalIPPools().Create(context,
		newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
		metav1.CreateOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, "eip1", <-consumerCh)
	// UPDATE event
	eip.Spec.IPRanges[0].End = "10.10.10.4"
	eip, err = controller.crdClient.CrdV1beta2().ExternalIPPools().Update(context,
		eip,
		metav1.UpdateOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, "eip1", <-consumerCh)
	// DELETE event
	err = controller.crdClient.CrdV1beta2().ExternalIPPools().Delete(context,
		eip.Name,
		metav1.DeleteOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, "eip1", <-consumerCh)
}

func TestConsumersRestoreIPAllocation(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)
	eip := newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.10")
	controller := newController([]runtime.Object{eip})
	controller.AddEventHandler(func(ippool string) {})
	controller.AddEventHandler(func(ippool string) {})
	controller.crdInformerFactory.Start(stopCh)
	controller.crdInformerFactory.WaitForCacheSync(stopCh)
	go controller.Run(stopCh)
	require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))
	allocatedIPCh := make(chan string)
	go func() {
		allocatedIPs := []IPAllocation{
			{
				IPPoolName: "eip1",
				IP:         net.ParseIP("10.10.10.2"),
			},
		}
		restored := controller.RestoreIPAllocations(allocatedIPs)
		assert.Equal(t, allocatedIPs, restored)
		ip, err := controller.AllocateIPFromPool("eip1")
		assert.NoError(t, err)
		allocatedIPCh <- ip.String()
	}()
	go func() {
		allocatedIPs := []IPAllocation{
			{
				IPPoolName: "eip1",
				IP:         net.ParseIP("10.10.10.3"),
			},
		}
		restored := controller.RestoreIPAllocations(allocatedIPs)
		assert.Equal(t, allocatedIPs, restored)
		ip, err := controller.AllocateIPFromPool("eip1")
		assert.NoError(t, err)
		allocatedIPCh <- ip.String()
	}()
	var allocated [2]string
	for idx := 0; idx < len(allocated); idx++ {
		allocated[idx] = <-allocatedIPCh
	}
	sort.Strings(allocated[:])
	assert.Equal(t, "10.10.10.4", allocated[0])
	assert.Equal(t, "10.10.10.5", allocated[1])
}

func TestIPPoolExists(t *testing.T) {
	tests := []struct {
		name           string
		ipPools        []*antreacrds.ExternalIPPool
		ipPoolToCheck  string
		expectedExists bool
	}{
		{
			name: "check for existing IPPool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			ipPoolToCheck:  "eip1",
			expectedExists: true,
		},
		{
			name: "check for non-existing IPPool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			ipPoolToCheck:  "eip2",
			expectedExists: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var fakeCRDObjects []runtime.Object
			for _, p := range tt.ipPools {
				fakeCRDObjects = append(fakeCRDObjects, p)
			}
			controller := newController(fakeCRDObjects)
			controller.crdInformerFactory.Start(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))
			exists := controller.IPPoolExists(tt.ipPoolToCheck)
			assert.Equal(t, tt.expectedExists, exists)
		})
	}
}

func TestIPPoolIPFamilies(t *testing.T) {
	pool := newExternalIPPool("dual-stack", "10.10.10.0/24", "2001:db8::10", "2001:db8::20")
	apiError := apierrors.NewServiceUnavailable("API server unavailable")
	tests := []struct {
		name         string
		cached       bool
		apiObjects   []runtime.Object
		apiError     error
		noClient     bool
		wantNotFound bool
		wantAPIGet   bool
	}{
		{
			name:   "cache hit avoids API query",
			cached: true,
		},
		{
			name:       "cache miss falls back to API",
			apiObjects: []runtime.Object{pool},
			wantAPIGet: true,
		},
		{
			name:         "pool does not exist",
			wantNotFound: true,
			wantAPIGet:   true,
		},
		{
			name:       "API error is preserved",
			apiError:   apiError,
			wantAPIGet: true,
		},
		{
			name:         "cache miss without client",
			noClient:     true,
			wantNotFound: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			controller := newController(tt.apiObjects)
			client := controller.crdClient.(*fakeversioned.Clientset)
			// Keep the informer stopped so cache misses do not depend on event timing.
			if tt.cached {
				informer := controller.crdInformerFactory.Crd().V1beta2().ExternalIPPools().Informer()
				require.NoError(t, informer.GetIndexer().Add(pool))
			}
			if tt.apiError != nil {
				client.PrependReactor("get", "externalippools", func(action k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, tt.apiError
				})
			}
			if tt.noClient {
				controller.ExternalIPPoolController.crdClient = nil
			}

			families, err := controller.IPPoolIPFamilies(pool.Name)
			switch {
			case tt.wantNotFound:
				require.Error(t, err)
				assert.True(t, apierrors.IsNotFound(err), "expected NotFound, got %v", err)
				assert.Nil(t, families)
			case tt.apiError != nil:
				assert.ErrorIs(t, err, tt.apiError)
				assert.Nil(t, families)
			default:
				require.NoError(t, err)
				assert.Equal(t, sets.New(v1.IPv4Protocol, v1.IPv6Protocol), families)
			}
			if tt.wantAPIGet {
				actions := client.Actions()
				require.Len(t, actions, 1)
				assert.True(t, actions[0].Matches("get", "externalippools"))
				assert.Equal(t, antreacrds.SchemeGroupVersion.WithResource("externalippools"), actions[0].GetResource())
				assert.Equal(t, pool.Name, actions[0].(k8stesting.GetAction).GetName())
			} else {
				assert.Empty(t, client.Actions())
			}
		})
	}
}

func TestIPPoolIPFamiliesWithUID(t *testing.T) {
	pool := newExternalIPPool("dual-stack", "10.10.10.0/24", "2001:db8::10", "2001:db8::20")
	pool.UID = "current-pool"
	controller := newController([]runtime.Object{pool})
	client := controller.crdClient.(*fakeversioned.Clientset)
	// Install the allocator while leaving the informer cache empty.
	require.True(t, controller.createOrUpdateIPAllocator(pool))

	families, err := controller.IPPoolIPFamilies(pool.Name, pool.UID)
	require.NoError(t, err)
	assert.Equal(t, sets.New(v1.IPv4Protocol, v1.IPv6Protocol), families)

	_, err = controller.IPPoolIPFamilies(pool.Name, "old-pool")
	assert.ErrorIs(t, err, ErrExternalIPPoolNotFound)

	// A range with an unknown family must not be interpreted as IPv6.
	entry := controller.ipAllocatorMap[pool.Name]
	entry.allocator = append(entry.allocator, &ipallocator.SingleIPAllocator{})
	controller.ipAllocatorMap[pool.Name] = entry
	families, err = controller.IPPoolIPFamilies(pool.Name, pool.UID)
	require.ErrorContains(t, err, "unsupported IP family")
	assert.Nil(t, families)
	assert.Empty(t, client.Actions())
}

func TestIPPoolHasIP(t *testing.T) {
	tests := []struct {
		name           string
		ipPools        []*antreacrds.ExternalIPPool
		ipPoolToCheck  string
		ipToCheck      net.IP
		expectedExists bool
	}{
		{
			name: "check for existing IP in IPPool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			ipPoolToCheck:  "eip1",
			ipToCheck:      net.ParseIP("10.10.10.2"),
			expectedExists: true,
		},
		{
			name: "check for non-existing IP in IPPool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
			},
			ipPoolToCheck:  "eip1",
			ipToCheck:      net.ParseIP("10.10.10.1"),
			expectedExists: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var fakeCRDObjects []runtime.Object
			for _, p := range tt.ipPools {
				fakeCRDObjects = append(fakeCRDObjects, p)
			}
			controller := newController(fakeCRDObjects)
			controller.crdInformerFactory.Start(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))
			exists := controller.IPPoolHasIP(tt.ipPoolToCheck, tt.ipToCheck)
			assert.Equal(t, tt.expectedExists, exists)
		})
	}
}

func checkExternalIPPoolStatus(t *testing.T, controller *controller, poolName string, expectedStatus antreacrds.IPPoolUsage) {
	exists := controller.IPPoolExists(poolName)
	require.True(t, exists)
	err := wait.PollUntilContextTimeout(context.Background(), 50*time.Millisecond, 2*time.Second, true, func(ctx context.Context) (found bool, err error) {
		eip, err := controller.crdClient.CrdV1beta2().ExternalIPPools().Get(context.TODO(), poolName, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		return eip.Status.Usage == expectedStatus, nil
	})
	assert.NoError(t, err)
}

func TestExternalIPPoolController_RestoreIPAllocations(t *testing.T) {
	tests := []struct {
		name                 string
		ipPools              []*antreacrds.ExternalIPPool
		allocations          []IPAllocation
		allocationsToRestore []IPAllocation
		expectedSucceeded    []IPAllocation
		expectedIPPoolStatus []antreacrds.IPPoolUsage
	}{
		{
			name: "restore all IP successfully",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
				newExternalIPPool("eip2", "", "10.10.11.2", "10.10.11.3"),
			},
			allocations: nil,
			allocationsToRestore: []IPAllocation{
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-1",
					},
					IPPoolName: "eip1",
					IP:         net.ParseIP("10.10.10.2"),
				},
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-2",
					},
					IPPoolName: "eip2",
					IP:         net.ParseIP("10.10.11.2"),
				},
			},
			expectedSucceeded: []IPAllocation{
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-1",
					},
					IPPoolName: "eip1",
					IP:         net.ParseIP("10.10.10.2"),
				},
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-2",
					},
					IPPoolName: "eip2",
					IP:         net.ParseIP("10.10.11.2"),
				},
			},
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 1},
				{Total: 2, Used: 1},
			},
		},
		{
			name: "restore IP conflict",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
				newExternalIPPool("eip2", "", "10.10.11.2", "10.10.11.3"),
			},
			allocations: []IPAllocation{
				{
					ObjectReference: v1.ObjectReference{
						Name: "other-service-1",
					},
					IPPoolName: "eip1",
					IP:         net.ParseIP("10.10.10.2"),
				},
			},
			allocationsToRestore: []IPAllocation{
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-1",
					},
					IPPoolName: "eip1",
					IP:         net.ParseIP("10.10.10.2"),
				},
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-2",
					},
					IPPoolName: "eip2",
					IP:         net.ParseIP("10.10.11.2"),
				},
			},
			expectedSucceeded: []IPAllocation{
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-2",
					},
					IPPoolName: "eip2",
					IP:         net.ParseIP("10.10.11.2"),
				},
			},
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 1},
				{Total: 2, Used: 1},
			},
		},
		{
			name: "restore IP from unknown IP pool",
			ipPools: []*antreacrds.ExternalIPPool{
				newExternalIPPool("eip1", "", "10.10.10.2", "10.10.10.3"),
				newExternalIPPool("eip2", "", "10.10.11.2", "10.10.11.3"),
			},
			allocations: nil,
			allocationsToRestore: []IPAllocation{
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-1",
					},
					IPPoolName: "eip2",
					IP:         net.ParseIP("10.10.11.2"),
				},
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-2",
					},
					IPPoolName: "eip3",
					IP:         net.ParseIP("10.10.12.2"),
				},
			},
			expectedSucceeded: []IPAllocation{
				{
					ObjectReference: v1.ObjectReference{
						Name: "egress-1",
					},
					IPPoolName: "eip2",
					IP:         net.ParseIP("10.10.11.2"),
				},
			},
			expectedIPPoolStatus: []antreacrds.IPPoolUsage{
				{Total: 2, Used: 0},
				{Total: 2, Used: 1},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopCh := make(chan struct{})
			defer close(stopCh)
			var fakeCRDObjects []runtime.Object
			for _, p := range tt.ipPools {
				fakeCRDObjects = append(fakeCRDObjects, p)
			}
			controller := newController(fakeCRDObjects)
			controller.AddEventHandler(
				func(ippool string) {
				})
			controller.crdInformerFactory.Start(stopCh)
			controller.crdInformerFactory.WaitForCacheSync(stopCh)
			go controller.Run(stopCh)
			require.True(t, cache.WaitForCacheSync(stopCh, controller.HasSynced))
			for _, alloc := range tt.allocations {
				err := controller.UpdateIPAllocation(alloc.IPPoolName, alloc.IP)
				require.NoError(t, err)
			}
			succeeded := controller.RestoreIPAllocations(tt.allocationsToRestore)
			assert.Equal(t, tt.expectedSucceeded, succeeded)
			for idx, pool := range tt.ipPools {
				checkExternalIPPoolStatus(t, controller, pool.Name, tt.expectedIPPoolStatus[idx])
			}
		})
	}
}

func TestDeleteExternalIPPool_Tombstone(t *testing.T) {
	pool := newExternalIPPool("pool1", "10.10.10.0/24", "", "")
	c := newController([]runtime.Object{pool})

	// Simulate the controller having created an allocator for the pool.
	c.createOrUpdateIPAllocator(pool)
	require.True(t, c.IPPoolExists(pool.Name))

	// Deliver the delete as a tombstone, as the informer does after a watch reconnect.
	c.deleteExternalIPPool(cache.DeletedFinalStateUnknown{
		Key: pool.Name,
		Obj: pool,
	})
	assert.False(t, c.IPPoolExists(pool.Name))
}
