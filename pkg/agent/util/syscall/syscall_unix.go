//go:build linux && (arm64 || amd64)
// +build linux
// +build arm64 amd64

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

package syscall

import (
	"runtime"
	"syscall"
	"unsafe"
)

// Compile-time assertions verifying Go struct sizes match the Linux kernel UAPI sizes.
var (
	_ [SizeofMfcctl - unsafe.Sizeof(Mfcctl{})]byte
	_ [unsafe.Sizeof(Mfcctl{}) - SizeofMfcctl]byte
	_ [SizeofVifctl - unsafe.Sizeof(Vifctl{})]byte
	_ [unsafe.Sizeof(Vifctl{}) - SizeofVifctl]byte
	_ [SizeofSiocSgReq - unsafe.Sizeof(SiocSgReq{})]byte
	_ [unsafe.Sizeof(SiocSgReq{}) - SizeofSiocSgReq]byte
)

var (
	setsockoptFunc = setsockopt
	ioctlPtrFunc   = ioctlPtr
)

// setsockopt is modified from https://github.com/golang/sys/blob/5a964db013201115fcba5c3d31ade965d0969335/unix/zsyscall_linux_amd64.go#L520.
// Note check differences of setsockopt in zsyscall_OS_ARCH.go first if you want to add new platforms support.
// Change of build tag directly may won't work.
func setsockopt(s int, level int, name int, val unsafe.Pointer, vallen uintptr) (err error) {
	_, _, e1 := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(s), uintptr(level), uintptr(name), uintptr(val), uintptr(vallen), 0)
	runtime.KeepAlive(val)
	if e1 != 0 {
		return e1
	}
	return
}

func ioctlPtr(fd int, req uint, arg unsafe.Pointer) (err error) {
	_, _, e1 := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	runtime.KeepAlive(arg)
	if e1 != 0 {
		return e1
	}
	return
}

func SetsockoptMfcctl(fd, level, opt int, mfcctl *Mfcctl) error {
	err := setsockoptFunc(fd, level, opt, unsafe.Pointer(mfcctl), SizeofMfcctl)
	runtime.KeepAlive(mfcctl)
	return err
}

func SetsockoptVifctl(fd, level, opt int, vifctl *Vifctl) error {
	err := setsockoptFunc(fd, level, opt, unsafe.Pointer(vifctl), SizeofVifctl)
	runtime.KeepAlive(vifctl)
	return err
}

func IoctlGetSiocSgReq(fd int, siocsgreq *SiocSgReq) error {
	err := ioctlPtrFunc(fd, SIOCGETSGCNT, unsafe.Pointer(siocsgreq))
	runtime.KeepAlive(siocsgreq)
	return err
}
