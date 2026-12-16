// Copyright 2026 Antrea Authors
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

package ipassigner

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"k8s.io/apimachinery/pkg/util/sets"

	"antrea.io/antrea/v2/pkg/agent/ipassigner/responder"
	crdv1b2 "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
)

type recordingResponder struct {
	responder.Responder
	added []netip.Addr
	err   error
}

func (r *recordingResponder) AddIP(ip netip.Addr) error {
	r.added = append(r.added, ip)
	return r.err
}

func TestAssignIPRestoresResponders(t *testing.T) {
	const ipv4, ipv6 = "192.0.2.10", "2001:db8::10"
	arp := &recordingResponder{}
	ndp := &recordingResponder{err: errors.New("failed to join multicast group")}
	// Simulate loadIPAddresses finding both addresses on the dummy device after an Agent restart.
	a := &ipAssigner{
		defaultAssignee: &assignee{
			link:         &netlink.Dummy{},
			arpResponder: arp,
			ndpResponder: ndp,
			ips:          sets.New(ipv4, ipv6),
		},
		assignedIPs: map[string]*crdv1b2.SubnetInfo{ipv4: nil, ipv6: nil},
	}
	changed, err := a.AssignIP(ipv4, nil, false)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, []netip.Addr{netip.MustParseAddr(ipv4)}, arp.added)

	changed, err = a.AssignIP(ipv6, nil, true)
	require.ErrorContains(t, err, ndp.err.Error())
	require.False(t, changed)
	require.Contains(t, a.AssignedIPs(), ipv6)

	// A regular sync must repair registration even without a forced advertisement.
	ndp.err = nil
	changed, err = a.AssignIP(ipv6, nil, false)
	require.NoError(t, err)
	require.False(t, changed)
	ip := netip.MustParseAddr(ipv6)
	require.Equal(t, []netip.Addr{ip, ip}, ndp.added)
}

func TestAssignIPWithoutLinkDoesNotCacheFailedRegistration(t *testing.T) {
	a := &ipAssigner{
		defaultAssignee: &assignee{
			ndpResponder: &recordingResponder{err: errors.New("failed to join multicast group")},
			ips:          sets.New[string](),
		},
		assignedIPs: map[string]*crdv1b2.SubnetInfo{},
	}
	changed, err := a.AssignIP("2001:db8::10", nil, true)
	require.Error(t, err)
	require.False(t, changed)
	require.Empty(t, a.AssignedIPs())
	require.Empty(t, a.defaultAssignee.ips)
}
