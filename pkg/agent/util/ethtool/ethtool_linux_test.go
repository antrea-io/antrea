//go:build linux
// +build linux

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

package ethtool

import (
	"bytes"
	"errors"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestIfReqLayout(t *testing.T) {
	assert.Equal(t, unsafe.Sizeof(unix.Ifreq{}), unsafe.Sizeof(ifReq{}))
	var req ifReq
	assert.Equal(t, uintptr(0), unsafe.Offsetof(req.Name))
	assert.Equal(t, uintptr(IFNAMSIZ), unsafe.Offsetof(req.Data))
}

func TestEthtoolTXHWCsumOff(t *testing.T) {
	origOpen := openEthtoolSocket
	origClose := closeEthtoolSocket
	origIoctl := ioctlEthtool
	defer func() {
		openEthtoolSocket = origOpen
		closeEthtoolSocket = origClose
		ioctlEthtool = origIoctl
	}()

	t.Run("interface name too long", func(t *testing.T) {
		err := EthtoolTXHWCsumOff("interface-name-too-long")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds IFNAMSIZ")
	})

	t.Run("socket open failure", func(t *testing.T) {
		openEthtoolSocket = func() (int, error) {
			return -1, errors.New("permission denied")
		}
		err := EthtoolTXHWCsumOff("eth0")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "error when opening socket")
	})

	t.Run("success and pointer liveness across GC", func(t *testing.T) {
		closedFD := -1
		openEthtoolSocket = func() (int, error) {
			return 99, nil
		}
		closeEthtoolSocket = func(fd int) error {
			closedFD = fd
			return nil
		}
		ioctlEthtool = func(fd int, request *ifReq) syscall.Errno {
			assert.Equal(t, 99, fd)
			// Trigger GC before dereferencing request.Data to verify that Go's GC
			// tracks request.Data (unsafe.Pointer) and keeps ethtoolValue alive.
			runtime.GC()
			nameLen := bytes.IndexByte(request.Name[:], 0)
			require.Greater(t, nameLen, 0)
			assert.Equal(t, "eth0", string(request.Name[:nameLen]))
			require.NotNil(t, request.Data)
			val := (*ethtoolValue)(request.Data)
			assert.Equal(t, uint32(ETHTOOL_STXCSUM), val.Cmd)
			assert.Equal(t, uint32(0), val.Data)
			return 0
		}

		require.NoError(t, EthtoolTXHWCsumOff("eth0"))
		assert.Equal(t, 99, closedFD)
	})

	t.Run("ioctl failure", func(t *testing.T) {
		openEthtoolSocket = func() (int, error) {
			return 100, nil
		}
		closeEthtoolSocket = func(fd int) error {
			return nil
		}
		ioctlEthtool = func(fd int, request *ifReq) syscall.Errno {
			return syscall.EOPNOTSUPP
		}

		err := EthtoolTXHWCsumOff("eth0")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ioctl call failed")
	})
}
