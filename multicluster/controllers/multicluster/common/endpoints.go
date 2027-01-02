// Copyright 2026 Antrea Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package common

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/utils/ptr"

	mcv1alpha1 "antrea.io/antrea/v2/multicluster/apis/multicluster/v1alpha1"
)

// SubsetsToEndpointSlices converts ready IPv4 addresses and preserves their port definitions.
func SubsetsToEndpointSlices(subsets []corev1.EndpointSubset) []mcv1alpha1.EndpointSlice {
	var slices []mcv1alpha1.EndpointSlice
	for _, subset := range subsets {
		var slice mcv1alpha1.EndpointSlice
		for _, addr := range subset.Addresses {
			if ip := net.ParseIP(addr.IP); ip != nil && ip.To4() != nil {
				slice.Endpoints = append(slice.Endpoints, discoveryv1.Endpoint{
					Addresses:  []string{addr.IP},
					Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
				})
			}
		}
		for _, p := range subset.Ports {
			proto := p.Protocol
			if proto == "" {
				proto = corev1.ProtocolTCP
			}
			var name *string
			if p.Name != "" {
				name = ptr.To(p.Name)
			}
			slice.Ports = append(slice.Ports, discoveryv1.EndpointPort{
				Name: name, Port: ptr.To(p.Port), Protocol: ptr.To(proto), AppProtocol: p.AppProtocol,
			})
		}
		if len(slice.Endpoints) > 0 {
			slices = append(slices, slice)
		}
	}
	return MergeEndpointSlices(slices)
}

// EndpointSlicesToSubsets converts each endpoint group without changing its port assignments.
func EndpointSlicesToSubsets(slices []mcv1alpha1.EndpointSlice) []corev1.EndpointSubset {
	var subsets []corev1.EndpointSubset
	for _, slice := range slices {
		var subset corev1.EndpointSubset
		seen := make(map[string]bool)
		for _, ep := range slice.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			for _, addr := range ep.Addresses {
				if !seen[addr] {
					seen[addr] = true
					subset.Addresses = append(subset.Addresses, corev1.EndpointAddress{IP: addr})
				}
			}
		}
		for _, p := range slice.Ports {
			port := corev1.EndpointPort{Protocol: corev1.ProtocolTCP, AppProtocol: p.AppProtocol}
			if p.Name != nil {
				port.Name = *p.Name
			}
			if p.Port != nil {
				port.Port = *p.Port
			}
			if p.Protocol != nil && *p.Protocol != "" {
				port.Protocol = *p.Protocol
			}
			subset.Ports = append(subset.Ports, port)
		}
		if len(subset.Addresses) > 0 || len(subset.Ports) > 0 {
			subsets = append(subsets, subset)
		}
	}
	return subsets
}

// MergeEndpointSlices groups endpoints by their complete, order-independent port definitions.
// It returns independent copies in deterministic order.
func MergeEndpointSlices(slices []mcv1alpha1.EndpointSlice) []mcv1alpha1.EndpointSlice {
	groups := make(map[string]*mcv1alpha1.EndpointSlice)
	for _, slice := range slices {
		if len(slice.Endpoints) == 0 {
			continue
		}
		copy := slice.DeepCopy()
		if len(copy.Ports) == 0 {
			copy.Ports = nil
		}
		for i := range copy.Ports {
			p := &copy.Ports[i]
			if p.Name == nil {
				p.Name = ptr.To("")
			}
			if p.Protocol == nil || *p.Protocol == "" {
				p.Protocol = ptr.To(corev1.ProtocolTCP)
			}
		}
		sort.Slice(copy.Ports, func(i, j int) bool {
			return EndpointPortsKey(copy.Ports[i:i+1]) < EndpointPortsKey(copy.Ports[j:j+1])
		})
		key := EndpointPortsKey(copy.Ports)
		if group, ok := groups[key]; ok {
			group.Endpoints = append(group.Endpoints, copy.Endpoints...)
		} else {
			groups[key] = copy
		}
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var merged []mcv1alpha1.EndpointSlice
	for _, key := range keys {
		merged = append(merged, *groups[key])
	}
	return merged
}

// EndpointPortsKey returns the key for an already normalized port list.
func EndpointPortsKey(ports []discoveryv1.EndpointPort) string {
	// EndpointPort contains only primitive fields and has no failing JSON encodings.
	data, err := json.Marshal(ports)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// SanitizeEndpoint strips fields that reference objects in the source cluster
// (NodeName, TargetRef, Hostname, Hints, DeprecatedTopology), retaining only
// Addresses and Conditions.
func SanitizeEndpoint(ep discoveryv1.Endpoint) discoveryv1.Endpoint {
	var addrs []string
	if ep.Addresses != nil {
		addrs = make([]string, len(ep.Addresses))
		copy(addrs, ep.Addresses)
	}
	return discoveryv1.Endpoint{
		Addresses:  addrs,
		Conditions: ep.Conditions,
	}
}

// EndpointAddressType derives the EndpointSlice addressType from the addresses.
// It returns an error if an invalid IP or mixed address families are detected.
func EndpointAddressType(endpoints []discoveryv1.Endpoint) (discoveryv1.AddressType, error) {
	hasIPv4 := false
	hasIPv6 := false
	for _, ep := range endpoints {
		for _, addr := range ep.Addresses {
			ip := net.ParseIP(addr)
			if ip == nil {
				return "", fmt.Errorf("invalid IP address %q", addr)
			}
			if ip.To4() != nil {
				hasIPv4 = true
			} else {
				hasIPv6 = true
			}
		}
	}
	if hasIPv4 && hasIPv6 {
		return "", fmt.Errorf("mixed address families found in endpoints")
	}
	if hasIPv6 {
		return discoveryv1.AddressTypeIPv6, nil
	}
	return discoveryv1.AddressTypeIPv4, nil
}
