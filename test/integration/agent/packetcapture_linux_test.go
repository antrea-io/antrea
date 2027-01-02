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

package agent

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"antrea.io/antrea/v2/pkg/agent/packetcapture/capture"
	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
)

// countPacketSockets returns the number of packet sockets bound to the given interface.
func countPacketSockets(t require.TestingT, ifaceIndex int) int {
	data, err := os.ReadFile("/proc/net/packet")
	require.NoError(t, err)
	count := 0
	// Format: sk RefCnt Type Proto Iface R Rmem User Inode
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 4 && fields[4] == strconv.Itoa(ifaceIndex) {
			count++
		}
	}
	return count
}

// TestPacketCaptureSocketClosed validates that the capture socket is closed once the capture is
// stopped, even if no packet is received.
func TestPacketCaptureSocketClosed(t *testing.T) {
	ifaceName := createTestInterface(t, "test-pcap")
	defer deleteTestInterface(t, ifaceName)
	iface, err := net.InterfaceByName(ifaceName)
	require.NoError(t, err)

	pcapCapture, err := capture.NewPcapCapture()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srcIP, dstIP := net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")
	_, err = pcapCapture.Capture(ctx, ifaceName, 65536, srcIP, dstIP, &crdv1alpha1.Packet{}, crdv1alpha1.CaptureDirectionSourceToDestination)
	require.NoError(t, err)
	require.Equal(t, 1, countPacketSockets(t, iface.Index))

	cancel()
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, 0, countPacketSockets(c, iface.Index))
	}, 5*time.Second, 50*time.Millisecond)
}
