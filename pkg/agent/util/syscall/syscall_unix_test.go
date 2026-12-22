//go:build linux && (arm64 || amd64)
// +build linux
// +build arm64 amd64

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

package syscall

import (
	"encoding/binary"
	"syscall"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStructSizesAndOffsets(t *testing.T) {
	assert.Equal(t, uintptr(SizeofMfcctl), unsafe.Sizeof(Mfcctl{}))
	assert.Equal(t, uintptr(SizeofVifctl), unsafe.Sizeof(Vifctl{}))
	assert.Equal(t, uintptr(SizeofSiocSgReq), unsafe.Sizeof(SiocSgReq{}))

	// On 64-bit Linux (LP64), kernel struct sioc_sg_req is 32 bytes:
	// src (4B) + grp (4B) + pktcnt (8B) + bytecnt (8B) + wrong_if (8B).
	var req SiocSgReq
	assert.Equal(t, uintptr(32), unsafe.Sizeof(req))
	assert.Equal(t, uintptr(0), unsafe.Offsetof(req.Src))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(req.Grp))
	assert.Equal(t, uintptr(8), unsafe.Offsetof(req.Pktcnt))
	assert.Equal(t, uintptr(16), unsafe.Offsetof(req.Bytecnt))
	assert.Equal(t, uintptr(24), unsafe.Offsetof(req.Wrong_if))
}

func TestIoctlGetSiocSgReq(t *testing.T) {
	origIoctl := ioctlPtrFunc
	defer func() {
		ioctlPtrFunc = origIoctl
	}()

	// Place SiocSgReq next to a canary field to ensure a full 32-byte kernel
	// copy_to_user write does not overflow into adjacent memory.
	holder := struct {
		req    SiocSgReq
		canary uint64
	}{
		req: SiocSgReq{
			Src: [4]byte{10, 0, 0, 1},
			Grp: [4]byte{224, 1, 1, 1},
		},
		canary: 0xdeadbeefcafebabe,
	}

	ioctlPtrFunc = func(fd int, req uint, arg unsafe.Pointer) error {
		assert.Equal(t, 42, fd)
		assert.Equal(t, uint(SIOCGETSGCNT), req)
		// Simulate the 64-bit Linux kernel writing sizeof(struct sioc_sg_req) == 32 bytes.
		buf := unsafe.Slice((*byte)(arg), 32)
		assert.Equal(t, []byte{10, 0, 0, 1}, buf[0:4])
		assert.Equal(t, []byte{224, 1, 1, 1}, buf[4:8])
		binary.NativeEndian.PutUint64(buf[8:16], 0x100000005)
		binary.NativeEndian.PutUint64(buf[16:24], 0x200000100)
		binary.NativeEndian.PutUint64(buf[24:32], 7)
		return nil
	}

	err := IoctlGetSiocSgReq(42, &holder.req)
	require.NoError(t, err)
	assert.Equal(t, uint64(0x100000005), holder.req.Pktcnt)
	assert.Equal(t, uint64(0x200000100), holder.req.Bytecnt)
	assert.Equal(t, uint64(7), holder.req.Wrong_if)
	assert.Equal(t, uint64(0xdeadbeefcafebabe), holder.canary)

	ioctlPtrFunc = func(fd int, req uint, arg unsafe.Pointer) error {
		return syscall.EINVAL
	}
	assert.ErrorIs(t, IoctlGetSiocSgReq(42, &holder.req), syscall.EINVAL)
}

func TestSetsockoptMfcctlAndVifctl(t *testing.T) {
	origSetsockopt := setsockoptFunc
	defer func() {
		setsockoptFunc = origSetsockopt
	}()

	var gotLen uintptr
	setsockoptFunc = func(s int, level int, name int, val unsafe.Pointer, vallen uintptr) error {
		gotLen = vallen
		require.NotNil(t, val)
		return nil
	}

	mfc := &Mfcctl{Parent: 2}
	require.NoError(t, SetsockoptMfcctl(10, syscall.IPPROTO_IP, MRT_ADD_MFC, mfc))
	assert.Equal(t, uintptr(SizeofMfcctl), gotLen)

	vif := &Vifctl{Vifi: 1}
	require.NoError(t, SetsockoptVifctl(10, syscall.IPPROTO_IP, MRT_ADD_VIF, vif))
	assert.Equal(t, uintptr(SizeofVifctl), gotLen)

	setsockoptFunc = func(s int, level int, name int, val unsafe.Pointer, vallen uintptr) error {
		return syscall.EPERM
	}
	assert.ErrorIs(t, SetsockoptMfcctl(10, syscall.IPPROTO_IP, MRT_ADD_MFC, mfc), syscall.EPERM)
	assert.ErrorIs(t, SetsockoptVifctl(10, syscall.IPPROTO_IP, MRT_ADD_VIF, vif), syscall.EPERM)
}
