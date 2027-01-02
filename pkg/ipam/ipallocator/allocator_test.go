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

package ipallocator

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	utilnet "k8s.io/utils/net"
)

func newCIDRAllocator(cidr string, reservedIPs []string) *SingleIPAllocator {
	_, ipNet, _ := net.ParseCIDR(cidr)
	var parsedIPs []net.IP
	for _, ip := range reservedIPs {
		parsedIPs = append(parsedIPs, net.ParseIP(ip))
	}
	allocator, _ := NewCIDRAllocator(ipNet, parsedIPs)
	return allocator
}

func newIPRangeAllocator(start, end string) *SingleIPAllocator {
	allocator, _ := NewIPRangeAllocator(net.ParseIP(start), net.ParseIP(end))
	return allocator
}

func TestAllocateNext(t *testing.T) {
	tests := []struct {
		name        string
		ipAllocator IPAllocator
		ipRanges    []string
		wantNum     int
		wantFirst   net.IP
		wantLast    net.IP
	}{
		{
			name:        "IPv4-CIDR-prefix-24",
			ipAllocator: newCIDRAllocator("10.10.10.0/24", []string{"10.10.10.255"}),
			wantNum:     254,
			wantFirst:   net.ParseIP("10.10.10.1"),
			wantLast:    net.ParseIP("10.10.10.254"),
		},
		{
			name:        "IPv4-CIDR-prefix-30",
			ipAllocator: newCIDRAllocator("10.10.10.128/30", nil),
			wantNum:     3,
			wantFirst:   net.ParseIP("10.10.10.129"),
			wantLast:    net.ParseIP("10.10.10.131"),
		},
		{
			name:        "IPv4-range",
			ipAllocator: newIPRangeAllocator("1.1.1.10", "1.1.1.20"),
			wantNum:     11,
			wantFirst:   net.ParseIP("1.1.1.10"),
			wantLast:    net.ParseIP("1.1.1.20"),
		},
		{
			name:        "IPv4-multiple",
			ipAllocator: MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newCIDRAllocator("10.10.10.128/30", []string{"10.10.10.131"})},
			wantNum:     13,
			wantFirst:   net.ParseIP("1.1.1.10"),
			wantLast:    net.ParseIP("10.10.10.130"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotFirst, err := tt.ipAllocator.AllocateNext()
			require.NoError(t, err)
			assert.Equal(t, tt.wantFirst, gotFirst)
			for i := 0; i < tt.wantNum-2; i++ {
				_, err := tt.ipAllocator.AllocateNext()
				require.NoError(t, err)
			}
			gotLast, err := tt.ipAllocator.AllocateNext()
			require.NoError(t, err)
			assert.Equal(t, tt.wantLast, gotLast)

			_, err = tt.ipAllocator.AllocateNext()
			require.Error(t, err)
		})
	}
}

func TestAllocateNextWithFamily(t *testing.T) {
	allocator := MultiIPAllocator{
		newIPRangeAllocator("10.10.10.1", "10.10.10.2"),
		newIPRangeAllocator("2001:db8::1", "2001:db8::2"),
	}

	ip, err := allocator.AllocateNextWithFamily(utilnet.IPv6)
	require.NoError(t, err)
	assert.Equal(t, net.ParseIP("2001:db8::1"), ip)
	ip, err = allocator.AllocateNextWithFamily(utilnet.IPv6)
	require.NoError(t, err)
	assert.Equal(t, net.ParseIP("2001:db8::2"), ip)
	_, err = allocator.AllocateNextWithFamily(utilnet.IPv6)
	require.Error(t, err, "allocation must not fall back to another IP family")
	assert.ErrorContains(t, err, "cannot allocate IPv6 address in any range")
	ip, err = allocator.AllocateNextWithFamily(utilnet.IPv4)
	require.NoError(t, err)
	assert.Equal(t, net.ParseIP("10.10.10.1"), ip)
}

func TestAllocateIP(t *testing.T) {
	tests := []struct {
		name         string
		ipAllocator  IPAllocator
		allocatedIP1 net.IP
		allocatedIP2 net.IP
		wantErr1     bool
		wantErr2     bool
	}{
		{
			name:         "IPv4-duplicate",
			ipAllocator:  newCIDRAllocator("10.10.10.0/24", nil),
			allocatedIP1: net.ParseIP("10.10.10.1"),
			allocatedIP2: net.ParseIP("10.10.10.1"),
			wantErr1:     false,
			wantErr2:     true,
		},
		{
			name:         "IPv4-no-duplicate",
			ipAllocator:  MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newCIDRAllocator("10.10.10.128/30", nil)},
			allocatedIP1: net.ParseIP("1.1.1.10"),
			allocatedIP2: net.ParseIP("10.10.10.130"),
			wantErr1:     false,
			wantErr2:     false,
		},
		{
			name:         "IPv4-out-of-scope",
			ipAllocator:  MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newCIDRAllocator("10.10.10.128/30", []string{"10.10.10.128"})},
			allocatedIP1: net.ParseIP("1.1.1.21"),
			allocatedIP2: net.ParseIP("10.10.10.127"),
			wantErr1:     true,
			wantErr2:     true,
		},
		{
			name:         "IPv4-reserved",
			ipAllocator:  MultiIPAllocator{newCIDRAllocator("10.10.10.128/30", []string{"10.10.10.1", "10.10.10.5"})},
			allocatedIP1: net.ParseIP("10.10.10.1"),
			allocatedIP2: net.ParseIP("10.10.10.5"),
			wantErr1:     true,
			wantErr2:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.ipAllocator.AllocateIP(tt.allocatedIP1)
			if tt.wantErr1 {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			err = tt.ipAllocator.AllocateIP(tt.allocatedIP2)
			if tt.wantErr2 {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestIPv6OffsetsDoNotWrap(t *testing.T) {
	tests := []struct {
		name      string
		allocator *SingleIPAllocator
	}{
		{"CIDR", newCIDRAllocator("2001:db8:0:1::/125", nil)},
		{"range", newIPRangeAllocator("2001:db8:0:1::1", "2001:db8:0:1::7")},
	}
	// These offsets differ from the first usable address by positive and negative multiples of 2^64.
	invalidIPs := []net.IP{net.ParseIP("2001:db8:0:2::1"), net.ParseIP("2001:db8::1")}
	validIP := net.ParseIP("2001:db8:0:1::1")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, ip := range invalidIPs {
				assert.False(t, tt.allocator.Has(ip), "IP %s must be outside the allocator", ip)
				require.Error(t, tt.allocator.AllocateIP(ip))
			}
			assert.Zero(t, tt.allocator.Used())
			require.NoError(t, tt.allocator.AllocateIP(validIP))
			for _, ip := range invalidIPs {
				require.Error(t, tt.allocator.Release(ip))
				assert.Equal(t, 1, tt.allocator.Used())
			}
			require.Error(t, tt.allocator.AllocateIP(validIP), "invalid releases must preserve the valid allocation")
			require.NoError(t, tt.allocator.Release(validIP))
			ip, err := tt.allocator.AllocateNext()
			require.NoError(t, err)
			assert.True(t, validIP.Equal(ip))
		})
	}
}

func TestIPv6RangeSize(t *testing.T) {
	for _, tt := range []struct {
		name    string
		start   string
		end     string
		total   int
		wantErr bool
	}{
		// The offset (2^63-1) fits in an int64, but the +1 after it wraps to a
		// negative size.
		{"2^63 addresses", "2001:db8::", "2001:db8::7fff:ffff:ffff:ffff", 65536, false},
		// The rest of a /64: the offset (2^64-2) overflows the Int64 conversion.
		{"rest of a /64", "2001:db8::1", "2001:db8::ffff:ffff:ffff:ffff", 65536, false},
		// More than 2^64 addresses: the old code silently returned an allocator of 6 IPs.
		{"more than 2^64 addresses", "2001:db8::", "2001:db8:1::5", 65536, false},
		{"small range", "2001:db8::", "2001:db8::5", 6, false},
		// Reversed range: the old truncation accepted it as 6 IPs starting at the start address.
		{"reversed range", "2001:db8:0:1::", "2001:db8::5", 0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			allocator, err := NewIPRangeAllocator(net.ParseIP(tt.start), net.ParseIP(tt.end))
			if tt.wantErr {
				require.ErrorContains(t, err, "invalid IP range")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.total, allocator.Total())
			assert.Equal(t, tt.total, allocator.Free())
			ip, err := allocator.AllocateNext()
			require.NoError(t, err)
			assert.Equal(t, tt.start, ip.String())
		})
	}
}

func TestIPv6AddressInIPv4Range(t *testing.T) {
	allocator := newCIDRAllocator("10.0.0.0/24", nil)
	// Truncating this address's offset to 64 bits would alias 10.0.0.5.
	invalidIP := net.ParseIP("2001:db8::ffff:a00:5")
	validIP := net.ParseIP("10.0.0.5")
	assert.False(t, allocator.Has(invalidIP))
	require.Error(t, allocator.AllocateIP(invalidIP))
	assert.Zero(t, allocator.Used())
	require.NoError(t, allocator.AllocateIP(validIP))
	require.Error(t, allocator.Release(invalidIP))
	assert.Equal(t, 1, allocator.Used())
	require.Error(t, allocator.AllocateIP(validIP), "an invalid release must not free the IPv4 address")
	require.NoError(t, allocator.Release(validIP))
}

func TestAllocateRelease(t *testing.T) {
	tests := []struct {
		name        string
		ipAllocator IPAllocator
	}{
		{
			name:        "IPv4-single",
			ipAllocator: newCIDRAllocator("10.10.10.0/24", []string{"10.10.10.1", "10.10.10.255"}),
		},
		{
			name:        "IPv4-multiple",
			ipAllocator: MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newCIDRAllocator("10.10.10.128/30", nil)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got1, err := tt.ipAllocator.AllocateNext()
			require.NoError(t, err)
			assert.Equal(t, 1, tt.ipAllocator.Used())

			err = tt.ipAllocator.Release(got1)
			require.NoError(t, err)
			assert.Equal(t, 0, tt.ipAllocator.Used())

			err = tt.ipAllocator.Release(got1)
			require.Error(t, err)

			got2, err := tt.ipAllocator.AllocateNext()
			require.NoError(t, err)
			assert.Equal(t, got1, got2)
		})
	}
}

func TestHas(t *testing.T) {
	tests := []struct {
		name        string
		ipAllocator IPAllocator
		ip          net.IP
		expectedHas bool
	}{
		{
			name:        "IPv4-single",
			ipAllocator: newCIDRAllocator("10.10.10.0/24", nil),
			ip:          net.ParseIP("10.10.10.0"),
			expectedHas: false,
		},
		{
			name:        "IPv4-multiple",
			ipAllocator: MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newCIDRAllocator("10.10.10.128/30", nil)},
			ip:          net.ParseIP("10.10.10.130"),
			expectedHas: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expectedHas, tt.ipAllocator.Has(tt.ip))
		})
	}
}

func TestAllocateRange(t *testing.T) {
	tests := []struct {
		name        string
		ipAllocator IPAllocator
		size        int
		prevIPs     []net.IP
		wantError   bool
		wantFirst   net.IP
		wantLast    net.IP
	}{
		{
			name:        "IPv4-CIDR-Empty-OK",
			ipAllocator: newCIDRAllocator("10.10.10.0/24", []string{"10.10.10.255"}),
			wantError:   false,
			size:        15,
			wantFirst:   net.ParseIP("10.10.10.1"),
			wantLast:    net.ParseIP("10.10.10.15"),
		},
		{
			name:        "IPv4-CIDR-Middle-OK",
			ipAllocator: newCIDRAllocator("10.10.10.0/24", nil),
			wantError:   false,
			prevIPs:     []net.IP{net.ParseIP("10.10.10.13"), net.ParseIP("10.10.10.30")},
			size:        15,
			wantFirst:   net.ParseIP("10.10.10.14"),
			wantLast:    net.ParseIP("10.10.10.28"),
		},
		{
			name:        "IPv4-Range-Error",
			ipAllocator: newIPRangeAllocator("1.1.1.10", "1.1.1.20"),
			wantError:   true,
			prevIPs:     []net.IP{net.ParseIP("1.1.1.12"), net.ParseIP("1.1.1.16")},
			size:        5,
		},
		{
			name:        "IPv4-Multiple-OK",
			ipAllocator: MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newCIDRAllocator("10.10.10.128/30", nil)},
			wantError:   false,
			prevIPs:     []net.IP{net.ParseIP("1.1.1.12")},
			size:        5,
			wantFirst:   net.ParseIP("1.1.1.13"),
			wantLast:    net.ParseIP("1.1.1.17"),
		},
		{
			name:        "IPv4-Multiple-Second-OK",
			ipAllocator: MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newIPRangeAllocator("2.2.2.10", "2.2.2.30")},
			wantError:   false,
			prevIPs:     []net.IP{net.ParseIP("1.1.1.15"), net.ParseIP("2.2.2.15"), net.ParseIP("2.2.2.16")},
			size:        10,
			wantFirst:   net.ParseIP("2.2.2.17"),
			wantLast:    net.ParseIP("2.2.2.26"),
		},
		{
			name:        "IPv6-Multiple-Full-Range-OK",
			ipAllocator: MultiIPAllocator{newIPRangeAllocator("1000::2", "1000::5"), newIPRangeAllocator("1000::10", "1000::12"), newIPRangeAllocator("1000::20", "1000::29")},
			wantError:   false,
			size:        10,
			wantFirst:   net.ParseIP("1000::20"),
			wantLast:    net.ParseIP("1000::29"),
		},
		{
			name:        "IPv6-Multiple-Error",
			ipAllocator: MultiIPAllocator{newIPRangeAllocator("1000::2", "1000::5"), newIPRangeAllocator("1000::10", "1000::12"), newIPRangeAllocator("1000::20", "1000::30")},
			wantError:   true,
			prevIPs:     []net.IP{net.ParseIP("1000::23"), net.ParseIP("1000::2d"), net.ParseIP("1000::30")},
			size:        10,
			wantFirst:   net.ParseIP("1000::20"),
			wantLast:    net.ParseIP("1000::2a"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// preallocate IPs for the test
			for _, ip := range tt.prevIPs {
				err := tt.ipAllocator.AllocateIP(ip)
				require.NoError(t, err)
			}
			prevUsed := tt.ipAllocator.Used()
			ips, err := tt.ipAllocator.AllocateRange(tt.size)
			if tt.wantError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantFirst, ips[0])
			assert.Equal(t, tt.wantLast, ips[len(ips)-1])
			assert.Equal(t, prevUsed+len(ips), tt.ipAllocator.Used())

			// Verify every returned IP is marked allocated and cannot be re-allocated.
			for _, ip := range ips {
				err := tt.ipAllocator.AllocateIP(ip)
				assert.Errorf(t, err, "expected error re-allocating %v, but got nil", ip)
			}
		})
	}
}

func TestNameAndTotal(t *testing.T) {
	ma := MultiIPAllocator{newIPRangeAllocator("1.1.1.10", "1.1.1.20"), newCIDRAllocator("10.10.10.128/30", nil)}
	assert.Equal(t, []string{"1.1.1.10-1.1.1.20", "10.10.10.128/30"}, ma.Names())
	assert.Equal(t, 14, ma.Total())
}

func TestInvalidIPs(t *testing.T) {
	for _, tt := range []struct {
		name string
		ip   net.IP
	}{
		{name: "nil"},
		{name: "empty", ip: net.IP{}},
		{name: "invalid length", ip: net.IP{1, 2, 3}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Include :: so invalid IPs converted to zero cannot pass as valid addresses.
			a, err := NewIPRangeAllocator(net.ParseIP("::"), net.ParseIP("::3"), tt.ip, net.ParseIP("::1"))
			require.NoError(t, err)
			assert.Equal(t, 3, a.Total(), "invalid reservations must not reduce capacity")
			assert.False(t, a.Has(tt.ip))
			assert.False(t, a.IsReserved(tt.ip))
			require.Error(t, a.AllocateIP(tt.ip))
			ip, err := a.AllocateNext()
			require.NoError(t, err)
			assert.Equal(t, "::", ip.String())
			require.Error(t, a.Release(tt.ip))
			assert.Equal(t, 1, a.Used(), "invalid releases must preserve the allocation")
		})
	}
}

func TestIsReserved(t *testing.T) {
	ma := MultiIPAllocator{
		newCIDRAllocator("192.0.2.0/29", []string{"192.0.2.1", "192.0.2.7", "192.0.2.8"}),
		newCIDRAllocator("2001:db8::/125", []string{"2001:db8::1"}),
	}
	require.NoError(t, ma.AllocateIP(net.ParseIP("192.0.2.2")))
	for _, tt := range []struct {
		ip       string
		has      bool
		reserved bool
	}{
		{ip: "192.0.2.1", has: true, reserved: true},
		{ip: "192.0.2.7", has: true, reserved: true},
		{ip: "192.0.2.2", has: true},
		{ip: "192.0.2.3", has: true},
		{ip: "192.0.2.8"},
		{ip: "2001:0db8:0:0:0:0:0:1", has: true, reserved: true},
		{ip: "2001:db8::2", has: true},
	} {
		t.Run(tt.ip, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			assert.Equal(t, tt.has, ma.Has(ip))
			assert.Equal(t, tt.reserved, ma.IsReserved(ip))
		})
	}
}

func TestReservedIPs(t *testing.T) {
	tests := []struct {
		name     string
		cidr     string
		start    string
		end      string
		reserved []string
		wantIPs  []string
	}{
		{
			name:     "IPv4 CIDR",
			cidr:     "10.10.10.0/29",
			reserved: []string{"10.10.10.0", "10.10.10.1", "10.10.10.1", "10.10.10.7", "10.10.10.8"},
			wantIPs:  []string{"10.10.10.2", "10.10.10.3", "10.10.10.4", "10.10.10.5", "10.10.10.6"},
		},
		{
			name:     "IPv6 CIDR",
			cidr:     "fd00::/125",
			reserved: []string{"fd00::", "fd00::1", "fd00:0:0:0:0:0:0:1", "fd00::7", "fd00::8"},
			wantIPs:  []string{"fd00::2", "fd00::3", "fd00::4", "fd00::5", "fd00::6"},
		},
		{
			name:     "IPv4 range",
			start:    "10.10.10.0",
			end:      "10.10.10.4",
			reserved: []string{"10.10.9.255", "10.10.10.0", "10.10.10.2", "10.10.10.2", "10.10.10.5"},
			wantIPs:  []string{"10.10.10.1", "10.10.10.3", "10.10.10.4"},
		},
		{
			name:     "IPv6 range",
			start:    "fd00::",
			end:      "fd00::4",
			reserved: []string{"fcff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fd00::", "fd00::2", "fd00::2", "fd00::5"},
			wantIPs:  []string{"fd00::1", "fd00::3", "fd00::4"},
		},
		{
			name:     "all IPs reserved",
			start:    "10.10.10.1",
			end:      "10.10.10.1",
			reserved: []string{"10.10.10.1", "10.10.10.1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reservedIPs []net.IP
			for _, ip := range tt.reserved {
				reservedIPs = append(reservedIPs, net.ParseIP(ip))
			}
			var allocator *SingleIPAllocator
			var err error
			if tt.cidr != "" {
				_, ipNet, parseErr := net.ParseCIDR(tt.cidr)
				require.NoError(t, parseErr)
				allocator, err = NewCIDRAllocator(ipNet, reservedIPs)
			} else {
				allocator, err = NewIPRangeAllocator(net.ParseIP(tt.start), net.ParseIP(tt.end), reservedIPs...)
			}
			require.NoError(t, err)
			assert.Equal(t, len(tt.wantIPs), allocator.Total())
			assert.Equal(t, len(tt.wantIPs), allocator.Free())
			for _, ip := range reservedIPs {
				require.Error(t, allocator.AllocateIP(ip), "reserved or out-of-range IP %s must not be allocated", ip)
			}
			assert.Zero(t, allocator.Used())
			for i, wantIP := range tt.wantIPs {
				ip, err := allocator.AllocateNext()
				require.NoError(t, err)
				assert.Equal(t, wantIP, ip.String())
				assert.Equal(t, i+1, allocator.Used())
				assert.Equal(t, len(tt.wantIPs)-i-1, allocator.Free())
			}
			_, err = allocator.AllocateNext()
			require.Error(t, err)
			if len(tt.wantIPs) > 0 {
				ip := net.ParseIP(tt.wantIPs[0])
				require.NoError(t, allocator.Release(ip))
				require.NoError(t, allocator.AllocateIP(ip))
				assert.Zero(t, allocator.Free())
			}
		})
	}
}

func TestSetReservedIPs(t *testing.T) {
	firstIP := net.ParseIP("10.10.10.1")
	secondIP := net.ParseIP("10.10.10.2")
	allocator, err := NewIPRangeAllocator(firstIP, net.ParseIP("10.10.10.3"), firstIP)
	require.NoError(t, err)

	// Repeating the same reservations must not reduce capacity.
	allocator.setReservedIPs([]net.IP{firstIP})
	assert.Equal(t, 2, allocator.Total())
	assert.Equal(t, 2, allocator.Free())

	// Replacing reservations must make the previously reserved IP allocatable.
	allocator.setReservedIPs([]net.IP{secondIP, secondIP})
	assert.False(t, allocator.IsReserved(firstIP))
	assert.True(t, allocator.IsReserved(secondIP))
	assert.Equal(t, 2, allocator.Total())
	assert.Equal(t, 2, allocator.Free())
	require.NoError(t, allocator.AllocateIP(firstIP))
	require.NoError(t, allocator.Release(firstIP))

	// Both nil and empty inputs must clear previous reservations.
	for _, ips := range [][]net.IP{nil, {}} {
		allocator.setReservedIPs([]net.IP{secondIP})
		allocator.setReservedIPs(ips)
		assert.False(t, allocator.IsReserved(secondIP))
		assert.Equal(t, 3, allocator.Total())
		assert.Equal(t, 3, allocator.Free())
	}
}

func TestReservedIPsWithLimitedRange(t *testing.T) {
	tests := []struct {
		name    string
		cidr    string
		start   string
		end     string
		first   string
		last    string
		outside string
	}{
		{
			name:    "IPv4 CIDR",
			cidr:    "10.10.0.0/15",
			first:   "10.10.0.1",
			last:    "10.11.0.0",
			outside: "10.11.0.1",
		},
		{
			name:    "IPv6 CIDR",
			cidr:    "fd00::/64",
			first:   "fd00::1",
			last:    "fd00::1:0",
			outside: "fd00::1:1",
		},
		{
			name:    "IPv4 range",
			start:   "10.10.0.0",
			end:     "10.11.0.1",
			first:   "10.10.0.0",
			last:    "10.10.255.255",
			outside: "10.11.0.0",
		},
		{
			name:    "IPv6 range",
			start:   "fd00::",
			end:     "fd00::1:1",
			first:   "fd00::",
			last:    "fd00::ffff",
			outside: "fd00::1:0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reservedIPs := []net.IP{
				net.ParseIP(tt.first), net.ParseIP(tt.first), net.ParseIP(tt.last), net.ParseIP(tt.outside),
			}
			var allocator *SingleIPAllocator
			var err error
			if tt.cidr != "" {
				_, ipNet, parseErr := net.ParseCIDR(tt.cidr)
				require.NoError(t, parseErr)
				allocator, err = NewCIDRAllocator(ipNet, reservedIPs)
			} else {
				allocator, err = NewIPRangeAllocator(net.ParseIP(tt.start), net.ParseIP(tt.end), reservedIPs...)
			}
			require.NoError(t, err)
			assert.Equal(t, 65534, allocator.Total())
			assert.Equal(t, 65534, allocator.Free())
			for _, ip := range reservedIPs {
				require.Error(t, allocator.AllocateIP(ip))
			}
			ips, err := allocator.AllocateRange(65534)
			require.NoError(t, err)
			assert.Len(t, ips, 65534)
			assert.Equal(t, 65534, allocator.Used())
			assert.Zero(t, allocator.Free())
			_, err = allocator.AllocateNext()
			require.Error(t, err)
		})
	}
}

func TestRejectIPOutsideRange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cidr    string
		valid   string
		foreign string
	}{
		{
			name: "IPv6 prefix above range", cidr: "2001:db8:20::/120",
			valid: "2001:db8:20::2", foreign: "2001:db8:30::2",
		},
		{
			name: "IPv6 prefix below range", cidr: "2001:db8:20::/120",
			valid: "2001:db8:20::2", foreign: "2001:db8:10::2",
		},
		{
			name: "IPv6 address aliases IPv4 range", cidr: "192.0.2.0/24",
			valid: "192.0.2.2", foreign: "::c000:202",
		},
		{
			name: "IPv4 address aliases IPv6 range", cidr: "::c000:200/120",
			valid: "::c000:202", foreign: "192.0.2.2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allocator := newCIDRAllocator(tc.cidr, nil)
			valid, foreign := net.ParseIP(tc.valid), net.ParseIP(tc.foreign)
			capacity := allocator.Total()
			allocator.setReservedIPs([]net.IP{foreign})
			assert.Equal(t, capacity, allocator.Total())
			assert.False(t, allocator.IsReserved(foreign))
			require.True(t, allocator.Has(valid))
			assert.False(t, allocator.Has(foreign))
			require.NoError(t, allocator.AllocateIP(valid))
			require.Error(t, allocator.Release(foreign), "an out-of-range IP must not release another address")
			assert.Equal(t, 1, allocator.Used())
			require.NoError(t, allocator.Release(valid))
			require.Error(t, allocator.AllocateIP(foreign))
			assert.Zero(t, allocator.Used())
		})
	}
}
