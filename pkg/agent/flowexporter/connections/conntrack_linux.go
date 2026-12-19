//go:build linux
// +build linux

// Copyright 2020 Antrea Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package connections

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/cpu"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/flowexporter/connection"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/util/sysctl"
)

// connTrackSystem implements ConnTrackDumper. This is for linux kernel datapath.
var _ ConnTrackDumper = new(connTrackSystem)

type connTrackSystem struct {
	nodeConfig           *config.NodeConfig
	serviceCIDRv4        netip.Prefix
	serviceCIDRv6        netip.Prefix
	isAntreaProxyEnabled bool
	connTrack            NetFilterConnTrack
}

// TODO: detect the endianness of the system when initializing conntrack dumper to handle situations on big-endian platforms.
// All connection labels are required to store in little endian format in conntrack dumper.
func NewConnTrackSystem(nodeConfig *config.NodeConfig, serviceCIDRv4 netip.Prefix, serviceCIDRv6 netip.Prefix, isAntreaProxyEnabled bool) *connTrackSystem {
	if err := SetupConntrackParameters(); err != nil {
		// Do not fail, but continue after logging an error as we can still dump flows with missing information.
		klog.Errorf("Error when setting up conntrack parameters, some information may be missing from exported flows: %v", err)
	}

	return &connTrackSystem{
		nodeConfig,
		serviceCIDRv4,
		serviceCIDRv6,
		isAntreaProxyEnabled,
		&netFilterConnTrack{},
	}
}

// DumpFlows opens netlink connection and dumps all the flows in Antrea ZoneID of conntrack table.
func (ct *connTrackSystem) DumpFlows(zoneFilter uint16) ([]*connection.Connection, int, error) {
	svcCIDR := ct.serviceCIDRv4
	if zoneFilter == openflow.CtZoneV6 {
		svcCIDR = ct.serviceCIDRv6
	}
	// Get connection to netlink socket
	err := ct.connTrack.Dial()
	if err != nil {
		return nil, 0, fmt.Errorf("error when getting netlink socket: %w", err)
	}
	defer ct.connTrack.Close()

	// The kernel only honors the zone filter of a dump request since Linux 6.8. Older
	// kernels return the whole conntrack table, so filterAntreaConns also checks the zone.
	conns, err := ct.connTrack.DumpFlowsInCtZone(zoneFilter)
	if err != nil {
		return nil, 0, fmt.Errorf("error when dumping flows from conntrack: %w", err)
	}

	filteredConns := filterAntreaConns(conns, ct.nodeConfig, svcCIDR, zoneFilter, ct.isAntreaProxyEnabled)
	klog.V(2).InfoS("Finished filtering flows from conntrack", "zone", zoneFilter, "numConns", len(filteredConns))

	return filteredConns, len(conns), nil
}

// NetFilterConnTrack interface helps for testing the code that contains the third party library functions ("github.com/ti-mo/conntrack")
type NetFilterConnTrack interface {
	Dial() error
	Close() error
	DumpFlowsInCtZone(zoneFilter uint16) ([]*connection.Connection, error)
}

// conntrackDumpBufferSize is the size of the fixed buffer used to receive netlink datagrams
// when dumping conntrack. Without a fixed buffer, the netlink library peeks at every datagram
// to size a new buffer, which costs an extra recvmsg call per datagram. The kernel also sizes
// dump datagrams after the largest buffer passed to recvmsg, capped at a little under 32KiB
// since Linux 4.9 (see netlink_recvmsg and netlink_dump in net/netlink/af_netlink.c), so a
// large buffer means up to about 8 times fewer datagrams than with the default size (one
// page, at most 8KiB). As the kernel never sends larger dump datagrams, 64KiB leaves ample
// headroom; a datagram larger than the buffer would make the dump fail with an error rather
// than silently drop entries.
const conntrackDumpBufferSize = 64 * 1024

type netFilterConnTrack struct {
	netlinkConn *conntrack.Conn
}

func (nfct *netFilterConnTrack) Dial() error {
	// Get netlink client in current namespace
	conn, err := conntrack.Dial(&netlink.Config{MessageBufferSize: conntrackDumpBufferSize})
	if err != nil {
		return err
	}
	nfct.netlinkConn = conn
	return nil
}

func (nfct *netFilterConnTrack) Close() error {
	return nfct.netlinkConn.Close()
}

func (nfct *netFilterConnTrack) DumpFlowsInCtZone(zoneFilter uint16) ([]*connection.Connection, error) {
	conns, err := nfct.netlinkConn.DumpFilter(conntrack.NewFilter().Zone(zoneFilter), nil)
	if err != nil {
		return nil, err
	}
	antreaConns := make([]*connection.Connection, len(conns))
	for i := range conns {
		antreaConns[i] = NetlinkFlowToAntreaConnection(&conns[i])
	}

	klog.V(2).InfoS("Finished dumping from conntrack", "zone", zoneFilter, "numConns", len(antreaConns))

	return antreaConns, nil
}

func NetlinkFlowToAntreaConnection(conn *conntrack.Flow) *connection.Connection {
	// Only populate Proxy SNAT fields when SNAT was applied on this hop (e.g. kube-proxy /
	// Antrea proxy masquerade), so we don't label ordinary symmetric flows with a misleading
	// proxy SNAT IP/port. The check (TupleReply.dst != TupleOrig.src or port mismatch) is
	// plain SNAT detection.
	var proxySnatIP netip.Addr
	var proxySnatPort uint16
	if conn.TupleReply.IP.DestinationAddress != conn.TupleOrig.IP.SourceAddress ||
		conn.TupleReply.Proto.DestinationPort != conn.TupleOrig.Proto.SourcePort {
		proxySnatIP = conn.TupleReply.IP.DestinationAddress
		proxySnatPort = conn.TupleReply.Proto.DestinationPort
	}

	newConn := connection.Connection{
		ID:         conn.ID,
		Timeout:    conn.Timeout,
		StartTime:  conn.Timestamp.Start,
		IsPresent:  true,
		Zone:       conn.Zone,
		Mark:       conn.Mark,
		Labels:     conn.Labels,
		LabelsMask: conn.LabelsMask,
		StatusFlag: uint32(conn.Status),
		FlowKey: connection.Tuple{
			SourceAddress:      conn.TupleOrig.IP.SourceAddress,
			DestinationAddress: conn.TupleReply.IP.SourceAddress,
			Protocol:           conn.TupleOrig.Proto.Protocol,
			SourcePort:         conn.TupleOrig.Proto.SourcePort,
			DestinationPort:    conn.TupleReply.Proto.SourcePort,
		},
		ProxySnatIP:                proxySnatIP,
		ProxySnatPort:              proxySnatPort,
		OriginalDestinationAddress: conn.TupleOrig.IP.DestinationAddress,
		OriginalDestinationPort:    conn.TupleOrig.Proto.DestinationPort,
		OriginalPackets:            conn.CountersOrig.Packets,
		OriginalBytes:              conn.CountersOrig.Bytes,
		ReversePackets:             conn.CountersReply.Packets,
		ReverseBytes:               conn.CountersReply.Bytes,
		SourcePodNamespace:         "",
		SourcePodName:              "",
		DestinationPodNamespace:    "",
		DestinationPodName:         "",
		TCPState:                   "",
	}
	// github.com/ti-mo/conntrack uses native endianness (binary.NativeEndian), but we require a
	// big-endian representation for the Labels / LabelsMask fields in connection.Connection.
	if !cpu.IsBigEndian {
		slices.Reverse(newConn.Labels)
		slices.Reverse(newConn.LabelsMask)
	}
	if conn.ProtoInfo.TCP != nil {
		newConn.TCPState = stateToString(conn.ProtoInfo.TCP.State)
	}

	// Get the stop time from dumped connection if the connection is terminated(dying state).
	if conn.Status.Dying() {
		newConn.StopTime = conn.Timestamp.Stop
	} else {
		newConn.StopTime = time.Now()
	}

	return &newConn
}

func SetupConntrackParameters() error {
	parametersWithErrors := []string{}
	if sysctl.EnsureSysctlNetValue("netfilter/nf_conntrack_acct", 1) != nil {
		parametersWithErrors = append(parametersWithErrors, "net.netfilter.nf_conntrack_acct")
	}
	if sysctl.EnsureSysctlNetValue("netfilter/nf_conntrack_timestamp", 1) != nil {
		parametersWithErrors = append(parametersWithErrors, "net.netfilter.nf_conntrack_timestamp")
	}
	if len(parametersWithErrors) > 0 {
		return fmt.Errorf("the following kernel parameters could not be verified / set: %v", parametersWithErrors)
	}
	return nil
}

func (ct *connTrackSystem) GetMaxConnections() (int, error) {
	maxConns, err := sysctl.GetSysctlNet("netfilter/nf_conntrack_max")
	return maxConns, err
}

// reference: https://github.com/torvalds/linux/blob/master/net/netfilter/nf_conntrack_proto_tcp.c#L51-L62
func stateToString(state uint8) string {
	stateList := []string{
		"NONE",
		"SYN_SENT",
		"SYN_RECV",
		"ESTABLISHED",
		"FIN_WAIT",
		"CLOSE_WAIT",
		"LAST_ACK",
		"TIME_WAIT",
		"CLOSE",
		"SYN_SENT2",
	}
	if state > uint8(9) { // invalid state number
		return ""
	}
	return stateList[state]
}
