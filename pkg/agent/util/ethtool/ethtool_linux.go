// Copyright 2019 Antrea Authors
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
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	IFNAMSIZ        = unix.IFNAMSIZ        // defined in linux/if.h
	SIOCETHTOOL     = unix.SIOCETHTOOL     // ethtool interface, defined in linux/sockios.h
	ETHTOOL_STXCSUM = unix.ETHTOOL_STXCSUM // set TX hw csum enable, defined in linux/ethtool.h
)

// ifReq mirrors Linux struct ifreq (defined in linux/if.h) for pointer-carrying ioctls.
// Data is kept as unsafe.Pointer rather than uintptr to preserve pointer-ness for Go's
// garbage collector and stack mover, and trailing padding matches the full kernel struct
// ifreq size so copy_from_user never reads past the object boundary.
type ifReq struct {
	Name [IFNAMSIZ]byte
	Data unsafe.Pointer
	_    [unsafe.Sizeof(unix.Ifreq{}) - IFNAMSIZ - unsafe.Sizeof(unsafe.Pointer(nil))]byte
}

// Compile-time assertions verifying ifReq matches the kernel struct ifreq size.
var (
	_ [unsafe.Sizeof(unix.Ifreq{}) - unsafe.Sizeof(ifReq{})]byte
	_ [unsafe.Sizeof(ifReq{}) - unsafe.Sizeof(unix.Ifreq{})]byte
)

// defined in linux/ethtool.h (struct ethtool_value)
type ethtoolValue struct {
	Cmd  uint32
	Data uint32
}

var (
	openEthtoolSocket = func() (int, error) {
		return syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_IP)
	}
	closeEthtoolSocket = syscall.Close
	ioctlEthtool       = func(fd int, request *ifReq) syscall.Errno {
		_, _, errno := syscall.RawSyscall(
			syscall.SYS_IOCTL,
			uintptr(fd),
			uintptr(SIOCETHTOOL),
			uintptr(unsafe.Pointer(request)),
		)
		runtime.KeepAlive(request)
		return errno
	}
)

// EthtoolTXHWCsumOff disables TX checksum offload on the specified interface.
func EthtoolTXHWCsumOff(name string) error {
	if len(name)+1 > IFNAMSIZ {
		return fmt.Errorf("name '%s' exceeds IFNAMSIZ (%d)", name, IFNAMSIZ)
	}

	fd, err := openEthtoolSocket()
	if err != nil {
		return fmt.Errorf("error when opening socket: %v", err)
	}
	defer closeEthtoolSocket(fd)

	value := ethtoolValue{
		Cmd:  ETHTOOL_STXCSUM,
		Data: 0,
	}
	request := ifReq{
		Data: unsafe.Pointer(&value),
	}
	copy(request.Name[:], name)

	// We perform the call unconditionally: if TX checksum offload is already disabled the call
	// will be a no-op and there will be no error.
	errno := ioctlEthtool(fd, &request)
	runtime.KeepAlive(&value)
	runtime.KeepAlive(&request)
	if errno != 0 {
		return fmt.Errorf("ioctl call failed: %v", errno)
	}

	return nil
}
