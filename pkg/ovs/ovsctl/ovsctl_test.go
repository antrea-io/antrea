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

package ovsctl

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"
)

var (
	testDatapath1 = []byte(
		`system@ovs-system:
lookups: hit:37994604 missed:218759 lost:0
flows: 5
masks: hit:39862430 total:5 hit/pkt:1.04
port 0: ovs-system (internal)
port 1: vbr0 (internal)
port 2: gre_sys (gre)
port 3: net2`)
	testDatapath2 = []byte(
		`system@ovs-system:
lookups: hit:37994604 missed:218759 lost:0
flows: 5
masks: hit:39862430 total:5 hit/pkt:1.04
port 1: vbr0 (internal)
port 2: gre_sys (gre)
port 3: net2`)
	testDumpFlows = []string{
		"cookie=0xa000000000000, duration=13489003.061s, table=0, priority=200, n_packets=143, n_bytes=6006, idle_age=15512, hard_age=65534,arp actions=resubmit(,1)",
		"cookie=0xa010000000000, duration=13489003.042s, table=1, priority=200, n_packets=12, n_bytes=504, idle_age=17282, hard_age=65534,arp,in_port=32769,arp_spa=192.168.1.1,arp_sha=16:92:82:a4:69:50 actions=resubmit(,2)",
		"cookie=0xa000000000000, duration=13489003.061s, table=2, priority=0, n_packets=0, n_bytes=0, idle_age=65534, hard_age=65534, actions=drop",
		"cookie=0xa010000000000, duration=13489003.042s, table=3, priority=200, n_packets=29233419, n_bytes=2703471860, idle_age=8, hard_age=65534,in_port=32769 actions=load:0x2->NXM_NX_REG0[0..3],resubmit(,4)",
		"cookie=0xa010000000000, duration=13489003.042s, table=3, priority=200, n_packets=0, n_bytes=0, idle_age=65534, hard_age=65534,in_port=32768 actions=load:0x1->reg0",
	}
	testDumpFlowsWithoutTableNames = []string{
		"cookie=0xa000000000000, duration=13489003.061s, table=0, priority=200, n_packets=143, n_bytes=6006, idle_age=15512, hard_age=65534,arp actions=resubmit(,1)",
		"cookie=0xa010000000000, duration=13489003.042s, table=1, priority=200, n_packets=12, n_bytes=504, idle_age=17282, hard_age=65534,arp,in_port=32769,arp_spa=192.168.1.1,arp_sha=16:92:82:a4:69:50 actions=resubmit(,2)",
		"cookie=0xa010000000000, duration=13489003.042s, table=3, priority=200, n_packets=29233419, n_bytes=2703471860, idle_age=8, hard_age=65534,in_port=32769 actions=load:0x2->NXM_NX_REG0[0..3],resubmit(,4)",
	}
	testDumpGroups = []string{
		"",
		"group_id=1,type=select,bucket=bucket_id:1,weight:100,actions=load:0xa0a0002->NXM_NX_REG3[],load:0x23c1->NXM_NX_REG4[0..15],resubmit(,EndpointDNAT),bucket=bucket_id:2,weight:100,actions=load:0xa0a0007->NXM_NX_REG3[],load:0x23c1->NXM_NX_REG4[0..15],resubmit(,EndpointDNAT)",
		"group_id=2,type=indirect,bucket=bucket_id:1,mod_dl_src=00:00:00:99:11:11,mod_dl_dst=00:00:00:99:22:22,output:2",
		"group_id=3,type=select,bucket=bucket_id:1,output:1,bucket=bucket_id:2,output:2,bucket=bucket_id:3,output:3,bucket=bucket_id:4,output:4",
		"group_id=4,type=ff,bucket=bucket_id:1,watch_port:2,watch_group:2,output:3,bucket=bucket_id:2,watch_port:3,watch_group:3,output:4",
	}
	testDumpPortsDesc = []string{
		"OFPST_PORT_DESC reply (xid=0x2):",
		"1(p2p1): addr:b8:59:9f:d2:1c:ba",
		"     config:     0",
		"     state:      0",
		"    current:    AUTO_NEG",
		"     advertised: 1GB-FD 10GB-FD AUTO_NEG",
		"    supported:  1GB-FD 10GB-FD AUTO_NEG AUTO_PAUSE",
		"     speed: 0 Mbps now, 10000 Mbps max",
		"2(vnet0): addr:fe:54:00:11:8f:ea",
		"     config:     0",
		"     state:      0",
		"     current:    10MB-FD COPPER",
		"    speed: 10 Mbps now, 0 Mbps max",
		"LOCAL(ovs_pvp_br0): addr:b8:59:9f:d2:1c:ba",
		"     config:     PORT_DOWN",
		"     state:      LINK_DOWN",
		"     speed: 0 Mbps now, 0 Mbps max",
	}
)

func TestOvsCtlClientGetDPFeatures(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockOVSAppctlRunner := NewMockOVSAppctlRunner(ctrl)
	tests := []struct {
		name   string
		output string
		want   map[DPFeature]bool
	}{
		{
			name: "fully supported",
			output: `Masked set action: Yes
Tunnel push pop: No
Ufid: Yes
Truncate action: Yes
Clone action: No
Sample nesting: 10
Conntrack eventmask: Yes
Conntrack clear: Yes
Max dp_hash algorithm: 0
Check pkt length action: No
Conntrack timeout policy: No
Explicit Drop action: No
Optimized Balance TCP mode: No
Max VLAN headers: 2
Max MPLS depth: 1
Recirc: Yes
CT state: Yes
CT zone: Yes
CT mark: Yes
CT label: Yes
CT state NAT: Yes
CT orig tuple: Yes
CT orig tuple for IPv6: Yes
IPv6 ND Extension: No`,
			want: map[DPFeature]bool{
				CTStateFeature:    true,
				CTZoneFeature:     true,
				CTMarkFeature:     true,
				CTLabelFeature:    true,
				CTStateNATFeature: true,
			},
		},
		{
			name: "partially supported",
			output: `Masked set action: Yes
Tunnel push pop: No
Ufid: Yes
Truncate action: No
Clone action: No
Sample nesting: 3
Conntrack eventmask: No
Conntrack clear: No
Max dp_hash algorithm: 0
Check pkt length action: No
Conntrack timeout policy: No
Explicit Drop action: No
Optimized Balance TCP mode: No
Max VLAN headers: 1
Max MPLS depth: 1
Recirc: Yes
CT state: Yes
CT zone: Yes
CT mark: Yes
CT label: Yes
CT state NAT: No
CT orig tuple: No
CT orig tuple for IPv6: No
IPv6 ND Extension: No`,
			want: map[DPFeature]bool{
				CTStateFeature:    true,
				CTZoneFeature:     true,
				CTMarkFeature:     true,
				CTLabelFeature:    true,
				CTStateNATFeature: false,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &ovsCtlClient{
				bridge:          "br-int",
				ovsAppctlRunner: mockOVSAppctlRunner,
			}
			mockOVSAppctlRunner.EXPECT().RunAppctlCmd("dpif/show-dp-features", true).Return([]byte(tt.output), nil)
			got, err := c.GetDPFeatures()
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestTrace(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:11:11:11:11:11")
	dstMAC, _ := net.ParseMAC("11:11:11:11:11:22")
	srcIP := net.ParseIP("1.1.1.2")
	dstIP := net.ParseIP("2.2.2.2")
	tc := []struct {
		name          string
		req           *TracingRequest
		expectedFlow  string
		expectedError string
	}{
		{
			name: "Trace IP Packet-success",
			req: &TracingRequest{
				InPort:              "3",
				SrcIP:               srcIP,
				DstIP:               dstIP,
				SrcMAC:              srcMAC,
				DstMAC:              dstMAC,
				Flow:                "in_port=32770,tcp,tcp_dst=22,",
				AllowOverrideInPort: true,
			},
			expectedFlow: "dl_src=11:11:11:11:11:11,dl_dst=11:11:11:11:11:22,in_port=32770,tcp,tcp_dst=22,,nw_ttl=64,nw_src=1.1.1.2,nw_dst=2.2.2.2,",
		},
		{
			name: "no-ops due to source and destination IP error for non-IP packet",
			req: &TracingRequest{
				InPort: "9",
				SrcIP:  srcIP,
				Flow:   "table=10, n_packets=0, n_bytes=0, priority=200,arp,actions=resubmit(,20)",
			},
			expectedError: "source and destination must not be specified for non-IP packet",
		},
		{
			name: "no-ops due to duplicated source IP error",
			req: &TracingRequest{
				InPort: "9",
				SrcIP:  srcIP,
				Flow:   "nw_src=1.1.1.2,tcp,tcp_dst=22,",
			},
			expectedError: "duplicated 'nw_src' in flow",
		},
		{
			name: "no-ops due to duplicated destination IP error",
			req: &TracingRequest{
				InPort: "9",
				DstIP:  dstIP,
				Flow:   "nw_dst=2.2.2.2,tcp,tcp_dst=22,",
			},
			expectedError: "duplicated 'nw_dst' in flow",
		},
		{
			name: "no-ops due to duplicated in_port error",
			req: &TracingRequest{
				InPort:              "9",
				Flow:                "in_port=32770,tcp,tcp_dst=22,",
				AllowOverrideInPort: false,
			},
			expectedError: "duplicated 'in_port' in flow",
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockOVSAppctlRunner := NewMockOVSAppctlRunner(ctrl)
			client := &ovsCtlClient{
				bridge:          "br-int",
				ovsAppctlRunner: mockOVSAppctlRunner,
			}
			if tt.expectedFlow != "" {
				mockOVSAppctlRunner.EXPECT().RunAppctlCmd("ofproto/trace", true, tt.expectedFlow)
			}
			_, err := client.Trace(tt.req)
			if tt.expectedError != "" {
				assert.EqualError(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDeleteDPInterface(t *testing.T) {
	t.Run("delete interface", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSAppctlRunner := NewMockOVSAppctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:          "br-int",
			ovsAppctlRunner: mockOVSAppctlRunner,
		}
		mockOVSAppctlRunner.EXPECT().RunAppctlCmd("dpctl/show ovs-system", false).Return(testDatapath1, nil)
		mockOVSAppctlRunner.EXPECT().RunAppctlCmd("dpctl/del-if ovs-system 0", false).Return([]byte{}, nil)
		err := client.DeleteDPInterface("ovs-system")
		require.NoError(t, err)
	})
	t.Run("unknown interface", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSAppctlRunner := NewMockOVSAppctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:          "br-int",
			ovsAppctlRunner: mockOVSAppctlRunner,
		}
		mockOVSAppctlRunner.EXPECT().RunAppctlCmd("dpctl/show ovs-system", false).Return(testDatapath2, nil)
		err := client.DeleteDPInterface("ovs-system")
		require.NoError(t, err)
	})
}

func TestOfCtl(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)
	t.Run("Dump Flows", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		DumpFlows := func() ([]byte, error) {
			return []byte(strings.Join(testDumpFlows, "\n")), nil
		}
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-flows", "--names").Return(DumpFlows())
		got, err := client.DumpFlows()
		require.NoError(err)
		assert.Equal(testDumpFlows, got)
	})
	t.Run("Dump Flows Without Table Names", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		DumpFlowsWithoutTableNames := func() ([]byte, error) {
			return []byte(strings.Join(testDumpFlowsWithoutTableNames, "\n")), nil
		}
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-flows", "--no-names").Return(DumpFlowsWithoutTableNames())
		got, err := client.DumpFlowsWithoutTableNames()
		require.NoError(err)
		assert.Equal(testDumpFlowsWithoutTableNames, got)
	})
	t.Run("Dump Matched Flow", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		DumpMatchedFlow := func() ([]byte, error) {
			return []byte(strings.Join(testDumpFlows, "\n")), nil
		}
		matchFlow := "cookie=0xa000000000000, duration=13489003.061s, table=2, priority=0, n_packets=0, n_bytes=0, idle_age=65534, hard_age=65534, actions=drop"
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-flows", matchFlow, "--names").Return(DumpMatchedFlow())
		out, err := client.DumpMatchedFlow(matchFlow)
		require.NoError(err)
		assert.Equal(testDumpFlows[2], out)

	})
	t.Run("Dump Table Flows", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		DumpTableFlows := func() ([]byte, error) {
			var x = []byte{}
			table := "table=3"
			for i := 0; i < len(testDumpFlows); i++ {
				if !strings.Contains(testDumpFlows[i], table) {
					continue
				}
				x = append(x, []byte(testDumpFlows[i])...)
				x = append(x, "\n"...)
			}
			return x, nil
		}
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-flows", "table=3", "--names").Return(DumpTableFlows())
		out, err := client.DumpTableFlows(uint8(3))
		require.NoError(err)
		assert.Equal([]string{testDumpFlows[3], testDumpFlows[4]}, out)
	})
	t.Run("Dump Table Flows With Filters", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		DumpTableFlowsFiltered := func() ([]byte, error) {
			var x = []byte{}
			table := "table=3"
			cookie := "cookie=0xa010000000000"
			for i := 0; i < len(testDumpFlows); i++ {
				if !strings.Contains(testDumpFlows[i], table) || !strings.Contains(testDumpFlows[i], cookie) {
					continue
				}
				x = append(x, []byte(testDumpFlows[i])...)
				x = append(x, "\n"...)
			}
			return x, nil
		}
		match := fmt.Sprintf("table=3,cookie=0xa010000000000/0x%x", ^uint64(0))
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-flows", match, "--names").Return(DumpTableFlowsFiltered())
		filter := fmt.Sprintf("cookie=0xa010000000000/0x%x", ^uint64(0))
		out, err := client.DumpTableFlows(3, filter)
		require.NoError(err)
		assert.Equal([]string{testDumpFlows[3], testDumpFlows[4]}, out)
	})
	t.Run("Dump Groups", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		DumpGroups := func() ([]byte, error) {
			return []byte(strings.Join(testDumpGroups, "\n")), nil
		}
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-groups").Return(DumpGroups())
		out, err := client.DumpGroups()
		require.NoError(err)
		expectedGroups := []string{
			"group_id=1,type=select,bucket=bucket_id:1,weight:100,actions=load:0xa0a0002->NXM_NX_REG3[],load:0x23c1->NXM_NX_REG4[0..15],resubmit(,EndpointDNAT),bucket=bucket_id:2,weight:100,actions=load:0xa0a0007->NXM_NX_REG3[],load:0x23c1->NXM_NX_REG4[0..15],resubmit(,EndpointDNAT)",
			"group_id=2,type=indirect,bucket=bucket_id:1,mod_dl_src=00:00:00:99:11:11,mod_dl_dst=00:00:00:99:22:22,output:2",
			"group_id=3,type=select,bucket=bucket_id:1,output:1,bucket=bucket_id:2,output:2,bucket=bucket_id:3,output:3,bucket=bucket_id:4,output:4",
			"group_id=4,type=ff,bucket=bucket_id:1,watch_port:2,watch_group:2,output:3,bucket=bucket_id:2,watch_port:3,watch_group:3,output:4",
		}
		assert.Equal(expectedGroups, out)
	})
	t.Run("Dump Group", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		groupID := uint32(3)
		DumpGroup := func(id string) ([]byte, error) {
			var x = []byte{}
			for i := 0; i < len(testDumpGroups); i++ {
				if !strings.Contains(testDumpGroups[i], id) {
					continue
				}
				x = append(x, []byte(testDumpGroups[i])...)
				x = append(x, "\n"...)
			}
			return x, nil
		}
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-groups", strconv.FormatUint(uint64(groupID), 10)).Return(DumpGroup(fmt.Sprintf("%d", groupID)))
		out, err := client.DumpGroup(groupID)
		require.NoError(err)
		expectedGroup := "group_id=3,type=select,bucket=bucket_id:1,output:1,bucket=bucket_id:2,output:2,bucket=bucket_id:3,output:3,bucket=bucket_id:4,output:4"
		assert.Equal(expectedGroup, out)
	})
	t.Run("Dump Ports Desc", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockOVSOfctlRunner := NewMockOVSOfctlRunner(ctrl)
		client := &ovsCtlClient{
			bridge:         "br-int",
			ovsOfctlRunner: mockOVSOfctlRunner,
		}
		DumpPortsDesc := func() ([]byte, error) {
			return []byte(strings.Join(testDumpPortsDesc, "\n")), nil
		}
		mockOVSOfctlRunner.EXPECT().RunOfctlCmd("dump-ports-desc").Return(DumpPortsDesc())
		out, err := client.DumpPortsDesc()
		require.NoError(err)
		expectedDesc := [][]string([][]string{
			{
				"1(p2p1): addr:b8:59:9f:d2:1c:ba",
				"     config:     0", "     state:      0",
				"    current:    AUTO_NEG",
				"     advertised: 1GB-FD 10GB-FD AUTO_NEG",
				"    supported:  1GB-FD 10GB-FD AUTO_NEG AUTO_PAUSE",
				"     speed: 0 Mbps now, 10000 Mbps max",
			},
			{
				"2(vnet0): addr:fe:54:00:11:8f:ea",
				"     config:     0", "     state:      0",
				"     current:    10MB-FD COPPER",
				"    speed: 10 Mbps now, 0 Mbps max",
			},
			{
				"LOCAL(ovs_pvp_br0): addr:b8:59:9f:d2:1c:ba",
				"     config:     PORT_DOWN",
				"     state:      LINK_DOWN",
				"     speed: 0 Mbps now, 0 Mbps max",
			},
		})
		assert.Equal(expectedDesc, out)
	})
}

func TestDumpGroupRefCounts(t *testing.T) {
	const header = "OFPST_GROUP reply (OF1.5) (xid=0x6):\n"
	// The line for this group is longer than bufio.MaxScanTokenSize.
	var largeGroup strings.Builder
	largeGroup.WriteString(" group_id=2,duration=1.5s,ref_count=3,packet_count=0,byte_count=0")
	for i := range 4000 {
		fmt.Fprintf(&largeGroup, ",bucket%d:packet_count=0,byte_count=0", i)
	}
	largeGroup.WriteString("\n")
	require.Greater(t, largeGroup.Len(), bufio.MaxScanTokenSize)

	testCases := []struct {
		name          string
		output        string
		cmdErr        error
		expected      map[uint32]uint32
		expectedError string
	}{
		{
			name:     "no group",
			output:   header,
			expected: map[uint32]uint32{},
		},
		{
			name: "multiple groups",
			output: header +
				" group_id=4294967040,duration=0.044s,ref_count=0,packet_count=0,byte_count=0\n" +
				" group_id=1,duration=0.044s,ref_count=12,packet_count=2,byte_count=108,bucket0:packet_count=2,byte_count=108\n",
			expected: map[uint32]uint32{1: 12, 4294967040: 0},
		},
		{
			name: "large group",
			output: header +
				" group_id=1,duration=1.5s,ref_count=1,packet_count=0,byte_count=0\n" +
				largeGroup.String() +
				" group_id=3,duration=1.5s,ref_count=0,packet_count=0,byte_count=0\n",
			expected: map[uint32]uint32{1: 1, 2: 3, 3: 0},
		},
		{
			name:          "command failure",
			cmdErr:        errors.New("exit status 1"),
			expectedError: "failed to dump group stats: exit status 1",
		},
		{
			// This is the output when the last group has 4094 buckets. The command succeeds.
			name: "undecodable reply",
			output: "OFPST_GROUP reply (OF1.5) (xid=0x6): flags=[more]\n" +
				" group_id=1,duration=0.044s,ref_count=1,packet_count=0,byte_count=0\n" +
				"OFPST_GROUP reply (OF1.5) (xid=0x6): ***parse error***\n***decode error: OFPBRC_BAD_LEN***\n",
			expectedError: "failed to dump group stats: ovs-ofctl dump-group-stats could not decode a reply",
		},
		{
			name:          "missing reference count",
			output:        header + " group_id=1,duration=0.044s,packet_count=0,byte_count=0\n",
			expectedError: "failed to parse group stats: group_id=1,duration=0.044s",
		},
		{
			name:          "invalid group ID",
			output:        header + " group_id=4294967296,duration=0.044s,ref_count=0,packet_count=0,byte_count=0\n",
			expectedError: "failed to parse group stats",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			runner := NewMockOVSOfctlRunner(gomock.NewController(t))
			client := &ovsCtlClient{bridge: "br-int", ovsOfctlRunner: runner}
			runner.EXPECT().RunOfctlCmd("dump-group-stats").Return([]byte(tc.output), tc.cmdErr)
			refCounts, err := client.DumpGroupRefCounts()
			if tc.expectedError != "" {
				require.ErrorContains(t, err, tc.expectedError)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, refCounts)
		})
	}
}

func TestDumpMeterIDs(t *testing.T) {
	const header = "OFPST_METER_CONFIG reply (OF1.5) (xid=0x2):\n"
	testCases := []struct {
		name          string
		output        string
		cmdErr        error
		expected      []uint32
		expectedError string
	}{
		{
			name:   "no meter",
			output: header,
		},
		{
			name: "multiple meters",
			output: header +
				"meter=256 pktps burst bands=\ntype=drop rate=500 burst_size=1000\n\n" +
				"meter=5 kbps burst bands=\ntype=drop rate=100 burst_size=200\n",
			expected: []uint32{256, 5},
		},
		{
			name:          "command failure",
			cmdErr:        errors.New("exit status 1"),
			expectedError: "failed to dump meters: exit status 1",
		},
		{
			name:          "undecodable reply",
			output:        "OFPST_METER_CONFIG reply (OF1.5) (xid=0x2): ***decode error: OFPBRC_BAD_LEN***\n",
			expectedError: "failed to dump meters: ovs-ofctl dump-meters could not decode a reply",
		},
		{
			name:          "invalid meter",
			output:        header + "meter=controller pktps bands=\n",
			expectedError: "failed to parse meter",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			runner := NewMockOVSOfctlRunner(gomock.NewController(t))
			client := &ovsCtlClient{bridge: "br-int", ovsOfctlRunner: runner}
			runner.EXPECT().RunOfctlCmd("dump-meters").Return([]byte(tc.output), tc.cmdErr)
			meterIDs, err := client.DumpMeterIDs()
			if tc.expectedError != "" {
				require.ErrorContains(t, err, tc.expectedError)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, meterIDs)
		})
	}
}
