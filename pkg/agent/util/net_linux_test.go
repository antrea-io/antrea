//go:build linux
// +build linux

// Copyright 2023 Antrea Authors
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

package util

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"testing"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"go.uber.org/mock/gomock"

	netlinktest "antrea.io/antrea/v2/pkg/agent/util/netlink/testing"
	ovsconfigtest "antrea.io/antrea/v2/pkg/ovs/ovsconfig/testing"
)

func TestDeleteOVSPortsUsesSingleTransaction(t *testing.T) {
	originalExecCommand := execCommand
	t.Cleanup(func() { execCommand = originalExecCommand })

	var command string
	var args []string
	execCommand = func(name string, commandArgs ...string) *exec.Cmd {
		command = name
		args = append([]string(nil), commandArgs...)
		return exec.Command("true")
	}

	require.NoError(t, deleteOVSPorts("br-secondary", "eth1", "eth1~"))
	assert.Equal(t, "ovs-vsctl", command)
	assert.Equal(t, []string{
		"--if-exists", "del-port", "br-secondary", "eth1",
		"--",
		"--if-exists", "del-port", "br-secondary", "eth1~",
	}, args)
}

type mockLink struct {
	index        int
	name         string
	masterIndex  int
	hardwareAddr net.HardwareAddr
	altNames     []string
	alias        string
}

func (l mockLink) Attrs() *netlink.LinkAttrs {
	return &netlink.LinkAttrs{
		Index:        l.index,
		Name:         l.name,
		MasterIndex:  l.masterIndex,
		HardwareAddr: l.hardwareAddr,
		AltNames:     l.altNames,
		Alias:        l.alias,
	}
}

func TestRemoveInterfaceAltNameDoesNotModifyLinkFoundByAlternateName(t *testing.T) {
	ctrl := gomock.NewController(t)
	link := mockLink{name: "eth1~", altNames: []string{"eth1"}}
	cleanup := mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		mockNetlink.LinkByName("eth1").Return(link, nil)
	})
	t.Cleanup(cleanup)

	err := RemoveInterfaceAltName("eth1", "eth1")
	require.ErrorContains(t, err, "resolved to alternate name of eth1~")
}

func TestHostInterfaceRenameMarkerLifecycle(t *testing.T) {
	marker := hostInterfaceRenameAltName(17)
	originalAlias := "configured-by-admin"
	link := mockLink{name: "eth1", index: 17, alias: originalAlias}
	markedLink := mockLink{name: "eth1", index: 17, alias: originalAlias, altNames: []string{marker}}
	ctrl := gomock.NewController(t)
	cleanup := mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		gomock.InOrder(
			mockNetlink.LinkByName("eth1").Return(link, nil),
			mockNetlink.LinkAddAltName(link, marker).Return(nil),
		)
	})
	t.Cleanup(cleanup)
	require.NoError(t, setHostInterfaceRenameMarker("eth1"))

	ctrl = gomock.NewController(t)
	cleanup = mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		mockNetlink.LinkByName("eth1").Return(markedLink, nil)
	})
	t.Cleanup(cleanup)
	// Adding an existing marker is idempotent.
	require.NoError(t, setHostInterfaceRenameMarker("eth1"))

	ctrl = gomock.NewController(t)
	cleanup = mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		mockNetlink.LinkByName("eth1").Return(markedLink, nil)
	})
	t.Cleanup(cleanup)
	marked, err := HasHostInterfaceRenameMarker("eth1")
	require.NoError(t, err)
	assert.True(t, marked)

	ctrl = gomock.NewController(t)
	cleanup = mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		mockNetlink.LinkByName("eth1").Return(markedLink, nil)
		mockNetlink.LinkDelAltName(markedLink, marker).Return(nil)
	})
	t.Cleanup(cleanup)
	require.NoError(t, ClearHostInterfaceRenameMarker("eth1"))
	assert.Equal(t, originalAlias, markedLink.Attrs().Alias)

	ctrl = gomock.NewController(t)
	cleanup = mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		mockNetlink.LinkByName("eth1").Return(link, nil)
	})
	t.Cleanup(cleanup)
	// Clearing an absent marker is idempotent.
	require.NoError(t, ClearHostInterfaceRenameMarker("eth1"))
}

func TestHostInterfaceRenameMarkerAltNameIsPerInterface(t *testing.T) {
	assert.NotEqual(t, hostInterfaceRenameAltName(1), hostInterfaceRenameAltName(2))
}

func TestHostInterfaceRenameMarkerContinuesIfAltNameCannotBeAdded(t *testing.T) {
	link := mockLink{name: "eth1", index: 17, alias: "configured-by-admin"}
	ctrl := gomock.NewController(t)
	cleanup := mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		mockNetlink.LinkByName("eth1").Return(link, nil)
		mockNetlink.LinkAddAltName(link, hostInterfaceRenameAltName(link.index)).Return(fmt.Errorf("operation not supported"))
	})
	t.Cleanup(cleanup)
	require.NoError(t, setHostInterfaceRenameMarker("eth1"))
	assert.Equal(t, "configured-by-admin", link.Attrs().Alias)
}

func TestHostInterfaceRenameMarkerDoesNotTouchUnrelatedAltNames(t *testing.T) {
	ctrl := gomock.NewController(t)
	link := mockLink{
		name:     "eth1",
		index:    17,
		altNames: []string{"admin-name", hostInterfaceRenameAltName(18)},
		alias:    "admin-alias",
	}
	marker := hostInterfaceRenameAltName(link.index)
	markedLink := mockLink{
		name:     link.name,
		index:    link.index,
		altNames: append(append([]string(nil), link.altNames...), marker),
		alias:    link.alias,
	}
	cleanup := mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		gomock.InOrder(
			mockNetlink.LinkByName("eth1").Return(link, nil),
			mockNetlink.LinkByName("eth1").Return(link, nil),
			mockNetlink.LinkAddAltName(link, marker).Return(nil),
			mockNetlink.LinkByName("eth1").Return(markedLink, nil),
			mockNetlink.LinkDelAltName(markedLink, marker).Return(nil),
		)
	})
	t.Cleanup(cleanup)
	marked, err := HasHostInterfaceRenameMarker("eth1")
	require.NoError(t, err)
	assert.False(t, marked)
	require.NoError(t, setHostInterfaceRenameMarker("eth1"))
	require.NoError(t, ClearHostInterfaceRenameMarker("eth1"))
	assert.Equal(t, []string{"admin-name", hostInterfaceRenameAltName(18)}, markedLink.Attrs().AltNames[:2])
	assert.Equal(t, "admin-alias", markedLink.Attrs().Alias)
}

func TestHostInterfaceRenameMarkerRejectsAlternateNameLookup(t *testing.T) {
	link := mockLink{name: "eth1~", index: 17, altNames: []string{"eth1", hostInterfaceRenameAltName(17)}}
	ctrl := gomock.NewController(t)
	cleanup := mockUtilNetlink(ctrl, func(m *netlinktest.MockInterfaceMockRecorder) {
		m.LinkByName("eth1").Return(link, nil).Times(3)
	})
	t.Cleanup(cleanup)

	marked, err := HasHostInterfaceRenameMarker("eth1")
	require.NoError(t, err)
	assert.False(t, marked)
	assert.Error(t, setHostInterfaceRenameMarker("eth1"))
	assert.NoError(t, ClearHostInterfaceRenameMarker("eth1"))
}

func TestHostInterfaceRenameMarkerPropagatesLookupErrors(t *testing.T) {
	lookupErr := errors.New("link lookup failed")
	for _, test := range []struct {
		name string
		call func() error
	}{
		{name: "has", call: func() error { _, err := HasHostInterfaceRenameMarker("eth1"); return err }},
		{name: "set", call: func() error { return setHostInterfaceRenameMarker("eth1") }},
		{name: "clear", call: func() error { return ClearHostInterfaceRenameMarker("eth1") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			cleanup := mockUtilNetlink(ctrl, func(m *netlinktest.MockInterfaceMockRecorder) {
				m.LinkByName("eth1").Return(nil, lookupErr)
			})
			t.Cleanup(cleanup)
			assert.ErrorIs(t, test.call(), lookupErr)
		})
	}
}

func TestPrepareHostInterfaceConnectionPreservesMarkerIfRenameCleanupNameIsMissing(t *testing.T) {
	for _, test := range []struct {
		name                   string
		oldNameIsAlternateName bool
	}{
		{name: "old name resolves as alternate name", oldNameIsAlternateName: true},
		{name: "old name is absent"},
	} {
		t.Run(test.name, func(t *testing.T) {
			marker := hostInterfaceRenameAltName(17)
			mac := net.HardwareAddr{0, 1, 2, 3, 4, 5}
			physical := mockLink{name: "eth1", index: 17, hardwareAddr: mac}
			markedPhysical := mockLink{name: "eth1", index: 17, hardwareAddr: mac, altNames: []string{marker}}
			renamed := mockLink{name: "eth1~", index: 17, hardwareAddr: mac, altNames: []string{marker, "eth1"}}
			renamedWithoutOldName := mockLink{name: "eth1~", index: 17, hardwareAddr: mac, altNames: []string{marker}}
			restored := mockLink{name: "eth1", index: 17, hardwareAddr: mac, altNames: []string{marker}}

			originalNetInterfaceByName := netInterfaceByName
			netInterfaceByName = func(string) (*net.Interface, error) {
				return &net.Interface{Name: "eth1", Index: 17, HardwareAddr: mac}, nil
			}
			originalInterfaceAddrs := netInterfaceAddrs
			netInterfaceAddrs = func(*net.Interface) ([]net.Addr, error) { return nil, nil }
			t.Cleanup(func() {
				netInterfaceByName = originalNetInterfaceByName
				netInterfaceAddrs = originalInterfaceAddrs
			})

			ctrl := gomock.NewController(t)
			bridge := ovsconfigtest.NewMockOVSBridgeClient(ctrl)
			bridge.EXPECT().GetOFPort("eth1~").Return(int32(0), client.ErrNotFound)
			cleanup := mockUtilNetlink(ctrl, func(m *netlinktest.MockInterfaceMockRecorder) {
				calls := []any{
					m.LinkByIndex(17).Return(physical, nil),
					m.RouteList(physical, netlink.FAMILY_ALL).Return(nil, nil),
					m.LinkByName("eth1").Return(physical, nil),
					m.LinkAddAltName(physical, marker).Return(nil),
					m.LinkByName("eth1").Return(markedPhysical, nil),
					m.LinkSetDown(markedPhysical).Return(nil),
					m.LinkSetName(markedPhysical, "eth1~").Return(nil),
					m.LinkSetUp(markedPhysical).Return(nil),
					m.LinkByName("eth1~").Return(renamed, nil),
					m.LinkDelAltName(renamed, "eth1").Return(errTestInvalid),
				}
				oldNameLookup := m.LinkByName("eth1")
				if test.oldNameIsAlternateName {
					oldNameLookup.Return(renamed, nil)
				} else {
					// Model a concurrent removal of the old altname after its
					// deletion failed but before cleanup looks up the old name.
					oldNameLookup.Return(nil, netlink.LinkNotFoundError{})
				}
				calls = append(calls, oldNameLookup)
				if test.oldNameIsAlternateName {
					calls = append(calls, m.LinkByName("eth1~").Return(renamed, nil)) // HasHostInterfaceRenameMarker.
				} else {
					calls = append(calls, m.LinkByName("eth1~").Return(renamedWithoutOldName, nil)) // Concurrent removal completed.
				}
				gomock.InOrder(calls...)
			})
			t.Cleanup(cleanup)

			_, _, err := PrepareHostInterfaceConnection(bridge, "eth1", 0, nil, 0)
			require.ErrorIs(t, err, errTestInvalid, "the original rename error must be returned")
			marked, markerErr := HasHostInterfaceRenameMarker("eth1~")
			require.NoError(t, markerErr)
			assert.True(t, marked, "the marker must survive the partial rename")
			assert.Equal(t, 17, renamed.Attrs().Index)

			// Recovery removes the conflicting old-name altname when present, then
			// restores the same interface and clears its marker.
			if test.oldNameIsAlternateName {
				ctrl = gomock.NewController(t)
				cleanup = mockUtilNetlink(ctrl, func(m *netlinktest.MockInterfaceMockRecorder) {
					m.LinkByName("eth1~").Return(renamed, nil)
					m.LinkDelAltName(renamed, "eth1").Return(nil)
				})
				t.Cleanup(cleanup)
				require.NoError(t, RemoveInterfaceAltName("eth1~", "eth1"))
			}

			ctrl = gomock.NewController(t)
			cleanup = mockUtilNetlink(ctrl, func(m *netlinktest.MockInterfaceMockRecorder) {
				linkForRename := renamedWithoutOldName
				gomock.InOrder(
					m.LinkByName("eth1~").Return(linkForRename, nil),
					m.LinkSetDown(linkForRename).Return(nil),
					m.LinkSetName(linkForRename, "eth1").Return(nil),
					m.LinkSetUp(linkForRename).Return(nil),
					m.LinkByName("eth1").Return(restored, nil), // RemoveInterfaceAltName in RenameInterface.
					m.LinkByName("eth1").Return(restored, nil), // ClearHostInterfaceRenameMarker.
					m.LinkDelAltName(restored, marker).Return(nil),
				)
			})
			t.Cleanup(cleanup)
			require.NoError(t, RenameInterface("eth1~", "eth1"))
			require.NoError(t, ClearHostInterfaceRenameMarker("eth1"))
			assert.Equal(t, 17, restored.Attrs().Index)
		})
	}
}

func (l mockLink) Type() string {
	return "mock"
}

type mockNetNS struct {
	file string
}

func (ns *mockNetNS) Do(toRun func(ns.NetNS) error) error {
	return toRun(ns)
}

func (ns *mockNetNS) Set() error {
	return nil
}

func (ns *mockNetNS) Path() string {
	return ns.file
}

func (ns *mockNetNS) Fd() uintptr {
	return 0
}

func (ns *mockNetNS) Close() error {
	return nil
}

func TestGetNSPeerDevBridge(t *testing.T) {
	testNetInterface := generateNetInterface("0")
	tests := []struct {
		name                string
		getNSErr            error
		getVethPeerErr      error
		testNetInterfaceErr error
		expectedCalls       func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErrStr          string
		wantName            string
	}{
		{
			name: "Get Bridge",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(2).Return(mockLink{masterIndex: 1}, nil)
				mockNetlink.LinkByIndex(1).Return((netlink.Link)(&netlink.Bridge{
					LinkAttrs: netlink.LinkAttrs{
						Name: "test-b0",
					},
				}), nil)
			},
			wantName: "test-b0",
		},
		{
			name:       "Get NS Err",
			getNSErr:   errTestInvalid,
			wantErrStr: "failed to get NS for path",
		},
		{
			name:           "Get V-eth Peer Err",
			getVethPeerErr: errTestInvalid,
			wantErrStr:     "failed to get peer idx for dev",
		},
		{
			name:                "Get Interface Err",
			testNetInterfaceErr: errTestInvalid,
			wantErrStr:          "failed to get interface for idx",
		},
		{
			name: "Get Link Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(2).Return(nil, errTestInvalid)
			},
			wantErrStr: "failed to get link for idx",
		},
		{
			name: "Not Attached to Bridge",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(2).Return(mockLink{masterIndex: -1}, nil)
			},
		},
		{
			name: "Get Bridge Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(2).Return(mockLink{masterIndex: 1}, nil)
				mockNetlink.LinkByIndex(1).Return(nil, errTestInvalid)
			},
			wantErrStr: "failed to get master link for dev",
		},
		{
			name: "Master Link not Bridge",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(2).Return(mockLink{masterIndex: 1}, nil)
				mockNetlink.LinkByIndex(1).Return(mockLink{}, nil)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			defer mockGetNS(&mockNetNS{}, tc.getNSErr)()
			defer mockNetNSDo()()
			defer mockGetVethPeerIfindex(nil, 2, tc.getVethPeerErr)()
			defer mockNetInterfaceByIndex(&testNetInterface, tc.testNetInterfaceErr)()
			gotInterface, gotName, gotErr := GetNSPeerDevBridge("test-path", "test-dev")
			assert.Equal(t, tc.wantName, gotName)
			if tc.wantErrStr == "" {
				assert.EqualValues(t, testNetInterface, *gotInterface)
				require.NoError(t, gotErr)
			} else {
				assert.Nil(t, gotInterface)
				assert.ErrorContains(t, gotErr, tc.wantErrStr)
			}
		})
	}
}

func TestGetNSDevInterface(t *testing.T) {
	testNetInterface := generateNetInterface("0")
	tests := []struct {
		name                string
		getNSErr            error
		testNetInterfaceErr error
		wantErrStr          string
	}{
		{
			name: "Get Interface",
		},
		{
			name:       "Get NS Err",
			getNSErr:   errTestInvalid,
			wantErrStr: "failed to get NS for path",
		},
		{
			name:                "Get Interface Err",
			testNetInterfaceErr: errTestInvalid,
			wantErrStr:          "failed to get interface",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer mockGetNS(&mockNetNS{}, tc.getNSErr)()
			defer mockNetNSDo()()
			defer mockNetInterfaceByName(&testNetInterface, tc.testNetInterfaceErr)()
			gotInterface, gotErr := GetNSDevInterface("test-path", "test-dev")
			if tc.wantErrStr == "" {
				assert.EqualValues(t, testNetInterface, *gotInterface)
				require.NoError(t, gotErr)
			} else {
				assert.Nil(t, gotInterface)
				assert.ErrorContains(t, gotErr, tc.wantErrStr)
			}
		})
	}
}

func TestGetNSPath(t *testing.T) {
	testPath := "test-path"
	testNetNS := &mockNetNS{file: testPath}
	tests := []struct {
		name       string
		getNSErr   error
		wantPath   string
		wantErrStr string
	}{
		{
			name:     "Get NS Path",
			wantPath: testPath,
		},
		{
			name:       "Get NS Err",
			getNSErr:   errTestInvalid,
			wantErrStr: "failed to open netns",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer mockGetNS(testNetNS, tc.getNSErr)()
			defer mockNetNSPath(testNetNS)()
			defer mockNetNSClose(testNetNS)()
			gotPath, gotErr := GetNSPath(testPath)
			assert.Equal(t, tc.wantPath, gotPath)
			if tc.wantErrStr == "" {
				require.NoError(t, gotErr)
			} else {
				assert.ErrorContains(t, gotErr, tc.wantErrStr)
			}
		})
	}
}

func TestSetLinkUp(t *testing.T) {
	testLink := mockLink{
		index:        1,
		name:         "antrea-en0",
		hardwareAddr: testMACAddr,
	}
	tests := []struct {
		name          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErr       error
		wantMac       net.HardwareAddr
		wantIndex     int
	}{
		{
			name: "Set Link Up Normal",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("antrea-en0").Return(testLink, nil)
				mockNetlink.LinkSetUp(testLink).Return(nil)
			},
			wantMac:   testMACAddr,
			wantIndex: 1,
		},
		{
			name: "Get Link Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("antrea-en0").Return(nil, errTestInvalid)
			},
			wantErr:   errTestInvalid,
			wantIndex: 0,
		},
		{
			name: "Get Link Not Found",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("antrea-en0").Return(nil, netlink.LinkNotFoundError{})
			},
			wantErr: LinkNotFound{
				fmt.Errorf("link antrea-en0 not found"),
			},
			wantIndex: 0,
		},
		{
			name: "Setup Link Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("antrea-en0").Return(testLink, nil)
				mockNetlink.LinkSetUp(testLink).Return(errTestInvalid)
			},
			wantErr:   errTestInvalid,
			wantIndex: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			defer mockUtilNetlinkAttrs(testLink)()
			gotMac, gotIndex, gotErr := SetLinkUp("antrea-en0")
			assert.Equal(t, tc.wantMac, gotMac)
			assert.Equal(t, tc.wantIndex, gotIndex)
			assert.Equal(t, tc.wantErr, gotErr)
		})
	}
}

func TestConfigureLinkAddresses(t *testing.T) {
	testLink := mockLink{name: "test-en0"}
	testPublicAddr := netlink.Addr{IPNet: &ipv4PublicIPNet}
	testZeroAddr := netlink.Addr{IPNet: &ipv4ZeroIPNet}
	testPublicAddrList := []netlink.Addr{testPublicAddr}
	testLocalAddrList := append(testPublicAddrList, netlink.Addr{
		IPNet: &net.IPNet{
			IP:   net.ParseIP("169.254.0.0"),
			Mask: net.CIDRMask(32, 32),
		}})
	tests := []struct {
		name          string
		ipNets        []*net.IPNet
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErr       error
	}{
		{
			name:   "Configure Link Addr",
			ipNets: []*net.IPNet{&ipv4ZeroIPNet},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(testLink, nil)
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testPublicAddrList, nil)
				mockNetlink.AddrDel(testLink, &testPublicAddr).Return(nil)
				mockNetlink.AddrAdd(testLink, &testZeroAddr).Return(nil)
			},
		},
		{
			name:   "Configure Link Addr with link-local",
			ipNets: []*net.IPNet{&ipv4ZeroIPNet},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(testLink, nil)
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testLocalAddrList, nil)
				mockNetlink.AddrDel(testLink, &testPublicAddr).Return(nil)
				mockNetlink.AddrAdd(testLink, &testZeroAddr).Return(nil)
			},
		},
		{
			name:   "Net Interface Err",
			ipNets: []*net.IPNet{},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(testLink, errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
		{
			name:   "Link Addr Err",
			ipNets: []*net.IPNet{},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(testLink, nil)
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testPublicAddrList, errTestInvalid)
			},
			wantErr: fmt.Errorf("failed to query address list for interface test-en0: invalid"),
		},
		{
			name:   "Link Addr No Change",
			ipNets: []*net.IPNet{&ipv4PublicIPNet},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(testLink, nil)
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testPublicAddrList, nil)
			},
		},
		{
			name:   "Link Addr Remove Err",
			ipNets: []*net.IPNet{&ipv4ZeroIPNet},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(testLink, nil)
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testPublicAddrList, nil)
				mockNetlink.AddrDel(testLink, &testPublicAddr).Return(errTestInvalid)
			},
			wantErr: fmt.Errorf("failed to remove address 8.8.8.8/32 from interface test-en0: invalid"),
		},
		{
			name:   "Link Addr Add Err",
			ipNets: []*net.IPNet{&ipv4ZeroIPNet},
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(testLink, nil)
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testPublicAddrList, nil)
				mockNetlink.AddrDel(testLink, &testPublicAddr).Return(nil)
				mockNetlink.AddrAdd(testLink, &testZeroAddr).Return(errTestInvalid)
			},
			wantErr: fmt.Errorf("failed to add address 0.0.0.0/32 to interface test-en0: invalid"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			defer mockUtilNetlinkAttrs(testLink)()
			gotErr := ConfigureLinkAddresses(0, tc.ipNets)
			assert.Equal(t, tc.wantErr, gotErr)
		})
	}
}

func TestSetAdapterMACAddress(t *testing.T) {
	testLink := mockLink{name: "test-en0"}
	tests := []struct {
		name          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErr       error
	}{
		{
			name: "Set adapter MAC",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test-en0").Return(testLink, nil)
				mockNetlink.LinkSetHardwareAddr(testLink, testMACAddr).Return(nil)
			},
		},
		{
			name: "Get Link Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test-en0").Return(nil, errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
		{
			name: "Set Hardware Addr Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test-en0").Return(testLink, nil)
				mockNetlink.LinkSetHardwareAddr(testLink, testMACAddr).Return(errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			gotErr := SetAdapterMACAddress("test-en0", &testMACAddr)
			assert.Equal(t, tc.wantErr, gotErr)
		})
	}
}

func TestHostInterfaceExists(t *testing.T) {
	tests := []struct {
		name          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantExists    bool
	}{
		{
			name: "Interface Exists",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test-en0").Return(mockLink{name: "test-en0"}, nil)
			},
			wantExists: true,
		},
		{
			name: "Interface Fail",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test-en0").Return(nil, errTestInvalid)
			},
			wantExists: false,
		},
		{
			name: "Interface Not Exist",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test-en0").Return(nil, netlink.LinkNotFoundError{})
			},
			wantExists: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			gotExists := HostInterfaceExists("test-en0")
			assert.Equal(t, tc.wantExists, gotExists)
		})
	}
}

func TestGetInterfaceConfig(t *testing.T) {
	routes := []netlink.Route{{
		LinkIndex: 0,
	}}
	testRoutes := createTestRoutes(routes)
	testNetInterface := generateNetInterface("0")
	tests := []struct {
		name                string
		testNetInterfaceErr error
		testNetAddrsErr     error
		expectedCalls       func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantAddrs           []*net.IPNet
		wantRoutes          []interface{}
		wantErrStr          string
	}{
		{
			name: "Get Interface Config Success",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(mockLink{name: "test-en0"}, nil)
				mockNetlink.RouteList(mockLink{name: "test-en0"}, netlink.FAMILY_ALL).Return(routes, nil)
			},
			wantAddrs: []*net.IPNet{
				{
					IP:   ipv4Public,
					Mask: net.CIDRMask(32, 32),
				},
			},
			wantRoutes: testRoutes,
		},
		{
			name:                "Interface Err",
			testNetInterfaceErr: errTestInvalid,
			wantErrStr:          "failed to get interface by name 0",
		},
		{
			name:            "Get Address Err",
			testNetAddrsErr: errTestInvalid,
			wantErrStr:      "failed to get address for interface 0",
		},
		{
			name: "Net Link Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(nil, errTestInvalid)
			},
			wantErrStr: "failed to get routes for iface.Index 0",
		},
		{
			name: "Route List Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByIndex(0).Return(mockLink{name: "test-en0"}, nil)
				mockNetlink.RouteList(mockLink{name: "test-en0"}, netlink.FAMILY_ALL).Return(nil, errTestInvalid)
			},
			wantErrStr: "failed to get routes for iface.Index 0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			defer mockNetInterfaceByName(&testNetInterface, tc.testNetInterfaceErr)()
			defer mockNetInterfaceAddrs(testNetInterface, tc.testNetAddrsErr)()
			gotInterface, gotAddrs, gotRoutes, gotErr := GetInterfaceConfig("0")
			assert.Equal(t, tc.wantAddrs, gotAddrs)
			assert.EqualValues(t, tc.wantRoutes, gotRoutes)
			if tc.wantErrStr == "" {
				assert.EqualValues(t, testNetInterface, *gotInterface)
				require.NoError(t, gotErr)
			} else {
				assert.Nil(t, gotInterface)
				assert.ErrorContains(t, gotErr, tc.wantErrStr)
			}
		})
	}
}

func TestRenameInterface(t *testing.T) {
	renameFailErr := fmt.Errorf("failed to rename host interface name test1 to test2: %w", errTestInvalid)
	removeAltNameFailErr := fmt.Errorf("failed to remove AltName test1 on interface test2: %w", errTestInvalid)
	tests := []struct {
		name          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErr       error
	}{
		{
			name: "Rename Interface Success",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test1").Return(mockLink{name: "test1"}, nil)
				mockNetlink.LinkSetDown(mockLink{name: "test1"}).Return(nil)
				mockNetlink.LinkSetName(mockLink{name: "test1"}, "test2").Return(nil)
				mockNetlink.LinkSetUp(mockLink{name: "test1"}).Return(nil)
				mockNetlink.LinkByName("test2").Return(mockLink{name: "test2", altNames: []string{}}, nil)
			},
		},
		{
			name: "Rename Interface Success with AltName",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test1").Return(mockLink{name: "test1"}, nil)
				mockNetlink.LinkSetDown(mockLink{name: "test1"}).Return(nil)
				mockNetlink.LinkSetName(mockLink{name: "test1"}, "test2").Return(nil)
				mockNetlink.LinkSetUp(mockLink{name: "test1"}).Return(nil)
				mockNetlink.LinkByName("test2").Return(mockLink{name: "test2", altNames: []string{"test1"}}, nil)
				mockNetlink.LinkDelAltName(mockLink{name: "test2", altNames: []string{"test1"}}, "test1").Return(nil)
			},
		},
		{
			name: "Interface Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test1").Return(mockLink{name: "test1"}, errTestInvalid).AnyTimes()
			},
			wantErr: renameFailErr,
		},
		{
			name: "Set Down Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test1").Return(mockLink{name: "test1"}, nil).AnyTimes()
				mockNetlink.LinkSetDown(mockLink{name: "test1"}).Return(errTestInvalid).AnyTimes()
			},
			wantErr: renameFailErr,
		},
		{
			name: "Set Name Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test1").Return(mockLink{name: "test1"}, nil).AnyTimes()
				mockNetlink.LinkSetDown(mockLink{name: "test1"}).Return(nil).AnyTimes()
				mockNetlink.LinkSetName(mockLink{name: "test1"}, "test2").Return(errTestInvalid).AnyTimes()
			},
			wantErr: renameFailErr,
		},
		{
			name: "Set Up Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test1").Return(mockLink{name: "test1"}, nil).AnyTimes()
				mockNetlink.LinkSetDown(mockLink{name: "test1"}).Return(nil).AnyTimes()
				mockNetlink.LinkSetName(mockLink{name: "test1"}, "test2").Return(nil).AnyTimes()
				mockNetlink.LinkSetUp(mockLink{name: "test1"}).Return(errTestInvalid).AnyTimes()
			},
			wantErr: renameFailErr,
		},
		{
			name: "Remove AltName Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.LinkByName("test1").Return(mockLink{name: "test1"}, nil)
				mockNetlink.LinkSetDown(mockLink{name: "test1"}).Return(nil)
				mockNetlink.LinkSetName(mockLink{name: "test1"}, "test2").Return(nil)
				mockNetlink.LinkSetUp(mockLink{name: "test1"}).Return(nil)
				mockNetlink.LinkByName("test2").Return(mockLink{name: "test2", altNames: []string{"test1"}}, nil)
				mockNetlink.LinkDelAltName(mockLink{name: "test2", altNames: []string{"test1"}}, "test1").Return(errTestInvalid)
			},
			wantErr: removeAltNameFailErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			gotErr := RenameInterface("test1", "test2")
			assert.Equal(t, tc.wantErr, gotErr)
		})
	}
}

func TestRestoreHostInterfaceConfigurationRetainsConfigAcrossRenameRetry(t *testing.T) {
	originalExecCommand := execCommand
	originalNetInterfaceByName := netInterfaceByName
	originalNetInterfaceAddrs := netInterfaceAddrs
	t.Cleanup(func() {
		execCommand = originalExecCommand
		netInterfaceByName = originalNetInterfaceByName
		netInterfaceAddrs = originalNetInterfaceAddrs
		clearPendingHostInterfaceRestore("eth1")
	})

	var internalPortPresent = true
	execCommand = func(string, ...string) *exec.Cmd {
		internalPortPresent = false
		return exec.Command("true")
	}
	netInterfaceByName = func(name string) (*net.Interface, error) {
		if name == "eth1" && internalPortPresent {
			return &net.Interface{Index: 10, Name: "eth1"}, nil
		}
		return nil, errors.New("no such interface")
	}
	savedIP := &net.IPNet{IP: ipv4PublicIPNet.IP, Mask: ipv4PublicIPNet.Mask}
	netInterfaceAddrs = func(*net.Interface) ([]net.Addr, error) {
		return []net.Addr{savedIP}, nil
	}

	savedRoute := netlink.Route{
		LinkIndex: 10,
		Dst:       &net.IPNet{IP: net.ParseIP("10.20.0.0"), Mask: net.CIDRMask(16, 32)},
		Gw:        net.ParseIP("192.168.1.1"),
	}
	internalLink := mockLink{index: 10, name: "eth1"}
	uplink := mockLink{index: 20, name: "eth1~"}
	restoredLink := mockLink{index: 20, name: "eth1"}
	var renamed bool
	failRename := true
	var addedAddrs []*net.IPNet
	var addedRoutes []netlink.Route

	ctrl := gomock.NewController(t)
	defer mockUtilNetlink(ctrl, func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
		mockNetlink.LinkByName("eth1~").DoAndReturn(func(string) (netlink.Link, error) {
			if renamed {
				return nil, netlink.LinkNotFoundError{}
			}
			return uplink, nil
		}).AnyTimes()
		mockNetlink.LinkByName("eth1").DoAndReturn(func(string) (netlink.Link, error) {
			if renamed {
				return restoredLink, nil
			}
			if internalPortPresent {
				return internalLink, nil
			}
			return nil, netlink.LinkNotFoundError{}
		}).AnyTimes()
		mockNetlink.LinkByIndex(10).Return(internalLink, nil).AnyTimes()
		mockNetlink.LinkByIndex(20).Return(restoredLink, nil).AnyTimes()
		mockNetlink.RouteList(internalLink, netlink.FAMILY_ALL).Return([]netlink.Route{savedRoute}, nil)
		mockNetlink.LinkSetDown(uplink).Return(nil).AnyTimes()
		mockNetlink.LinkSetUp(uplink).Return(nil).AnyTimes()
		mockNetlink.LinkSetName(uplink, "eth1").DoAndReturn(func(netlink.Link, string) error {
			if failRename {
				return errTestInvalid
			}
			renamed = true
			return nil
		}).AnyTimes()
		mockNetlink.AddrList(restoredLink, netlink.FAMILY_ALL).Return(nil, nil).Times(1)
		mockNetlink.AddrAdd(restoredLink, gomock.Any()).DoAndReturn(func(_ netlink.Link, addr *netlink.Addr) error {
			addedAddrs = append(addedAddrs, addr.IPNet)
			return nil
		}).Times(1)
		mockNetlink.RouteAdd(gomock.Any()).DoAndReturn(func(rt *netlink.Route) error {
			addedRoutes = append(addedRoutes, *rt)
			return nil
		}).Times(1)
	})()

	// Attempt 1: OVS ports are deleted, then rename fails. Saved config must be retained.
	err := RestoreHostInterfaceConfiguration("br-secondary", "eth1")
	require.ErrorIs(t, err, errTestInvalid)
	assert.False(t, internalPortPresent)
	assert.False(t, renamed)

	// Attempt 2: internal port eth1 is already gone, but retry renames eth1~ -> eth1
	// and restores the saved IP and route.
	failRename = false
	require.NoError(t, RestoreHostInterfaceConfiguration("br-secondary", "eth1"))
	assert.True(t, renamed)
	assert.Equal(t, []*net.IPNet{savedIP}, addedAddrs)
	expectedRoute := savedRoute
	expectedRoute.LinkIndex = restoredLink.index
	assert.Equal(t, []netlink.Route{expectedRoute}, addedRoutes)
	ips, routes := loadPendingHostInterfaceRestore("eth1")
	assert.Empty(t, ips)
	assert.Empty(t, routes)
}

func TestRemoveLinkIPs(t *testing.T) {
	testLink := mockLink{name: "test"}
	testAddrList := []netlink.Addr{{IPNet: &ipv4PublicIPNet}}
	tests := []struct {
		name          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErr       error
	}{
		{
			name: "Remove Link IP Success",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testAddrList, nil)
				mockNetlink.AddrDel(testLink, &testAddrList[0]).Return(nil)
			},
		},
		{
			name: "Addr List Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testAddrList, errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
		{
			name: "Addr Del Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.AddrList(testLink, netlink.FAMILY_ALL).Return(testAddrList, nil)
				mockNetlink.AddrDel(testLink, &testAddrList[0]).Return(errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			gotErr := RemoveLinkIPs(mockLink{name: "test"})
			assert.Equal(t, tc.wantErr, gotErr)
		})
	}
}

func TestRemoveLinkRoutes(t *testing.T) {
	testLink := mockLink{name: "test"}
	testRoute := netlink.Route{LinkIndex: 0}
	tests := []struct {
		name          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErr       error
	}{
		{
			name: "Remove Link Route Success",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteList(testLink, netlink.FAMILY_ALL).Return([]netlink.Route{testRoute}, nil)
				mockNetlink.RouteDel(&testRoute).Return(nil)
			},
		},
		{
			name: "Route List Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteList(testLink, netlink.FAMILY_ALL).Return(nil, errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
		{
			name: "Route Del Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteList(testLink, netlink.FAMILY_ALL).Return([]netlink.Route{testRoute}, nil)
				mockNetlink.RouteDel(&testRoute).Return(errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			gotErr := RemoveLinkRoutes(mockLink{name: "test"})
			assert.Equal(t, tc.wantErr, gotErr)
		})
	}
}

func TestConfigureLinkRoutes(t *testing.T) {
	routes := []netlink.Route{{LinkIndex: 0}}
	testRoutes := createTestRoutes(routes)
	routes[0].LinkIndex = 1
	testLink := mockLink{index: 1}
	tests := []struct {
		name          string
		expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)
		wantErr       error
	}{
		{
			name: "Configure Link Route Success",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteAdd(&routes[0]).Return(nil)
			},
		},
		{
			name: "Configure Link Route with file exists error",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteAdd(&routes[0]).Return(fmt.Errorf("RTNETLINK answers: File exists"))
			},
		},
		{
			name: "Route Add Err",
			expectedCalls: func(mockNetlink *netlinktest.MockInterfaceMockRecorder) {
				mockNetlink.RouteAdd(&routes[0]).Return(errTestInvalid)
			},
			wantErr: errTestInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer mockUtilNetlink(ctrl, tc.expectedCalls)()
			defer mockUtilNetlinkAttrs(testLink)()
			gotErr := ConfigureLinkRoutes(testLink, testRoutes)
			assert.Equal(t, tc.wantErr, gotErr)
		})
	}
}

func createTestRoutes(routes []netlink.Route) []interface{} {
	testRoutes := make([]interface{}, len(routes))
	for i, v := range routes {
		testRoutes[i] = v
	}
	return testRoutes
}

func mockUtilNetlink(ctrl *gomock.Controller, expectedCalls func(mockNetlink *netlinktest.MockInterfaceMockRecorder)) func() {
	originalNetlinkInterface := netlinkUtil
	testNetlinkInterface := netlinktest.NewMockInterface(ctrl)
	netlinkUtil = testNetlinkInterface
	if expectedCalls != nil {
		expectedCalls(testNetlinkInterface.EXPECT())
	}
	return func() {
		netlinkUtil = originalNetlinkInterface
	}
}

func mockUtilNetlinkAttrs(testLink netlink.Link) func() {
	originalNetlinkAttrs := netlinkAttrs
	netlinkAttrs = func(link netlink.Link) *netlink.LinkAttrs {
		return testLink.Attrs()
	}
	return func() {
		netlinkAttrs = originalNetlinkAttrs
	}
}

func mockGetNS(testNS ns.NetNS, err error) func() {
	originalGetNS := getNS
	getNS = func(nspath string) (ns.NetNS, error) {
		return testNS, err
	}
	return func() {
		getNS = originalGetNS
	}
}

func mockNetNSDo() func() {
	originalNetNSDo := netNSDo
	netNSDo = func(netNS ns.NetNS, f func(ns.NetNS) error) error {
		return f(netNS)
	}
	return func() {
		netNSDo = originalNetNSDo
	}
}

func mockNetNSPath(testNS ns.NetNS) func() {
	originalNetNSPath := netNSPath
	netNSPath = func(netNS ns.NetNS) string {
		return testNS.Path()
	}
	return func() {
		netNSPath = originalNetNSPath
	}
}

func mockNetNSClose(testNS ns.NetNS) func() {
	originalNetNSClose := netNSClose
	netNSClose = func(netNS ns.NetNS) error {
		return testNS.Close()
	}
	return func() {
		netNSClose = originalNetNSClose
	}
}

func mockGetVethPeerIfindex(testLink netlink.Link, ifindex int, err error) func() {
	originalGetVethPeerIfindex := getVethPeerIfindex
	getVethPeerIfindex = func(ifName string) (netlink.Link, int, error) {
		return testLink, ifindex, err
	}
	return func() {
		getVethPeerIfindex = originalGetVethPeerIfindex
	}
}
