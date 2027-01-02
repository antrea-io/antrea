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

package openflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	binding "antrea.io/antrea/v2/pkg/ovs/openflow"
)

func TestGroupAllocator(t *testing.T) {
	a := NewGroupAllocator()
	allocate := func(expected binding.GroupIDType) {
		t.Helper()
		assert.Equal(t, expected, a.Next())
		assert.Equal(t, expected, a.Allocate())
	}
	allocate(1)
	allocate(2)
	allocate(3)
	a.Release(1)
	a.Release(2)
	// Recycled IDs are allocated first.
	allocate(2)
	allocate(1)
	allocate(4)
}

func TestGroupAllocatorReserve(t *testing.T) {
	a := NewGroupAllocator()
	allocate := func(expected binding.GroupIDType) {
		t.Helper()
		assert.Equal(t, expected, a.Next())
		assert.Equal(t, expected, a.Allocate())
	}
	a.Reserve(1, 2, 4)
	a.Reserve(7)
	a.Reserve()
	allocate(3)
	allocate(5)
	// 2 has been skipped, so it must be recycled. 7 has not been reached yet, so it must not be
	// recycled, or it would be allocated twice.
	a.Release(7)
	a.Release(2)
	allocate(2)
	allocate(6)
	allocate(7)
	allocate(8)
	a.Release(4)
	a.Release(1)
	allocate(1)
	allocate(4)
	allocate(9)
	// IDs which were reserved can be released again after being allocated.
	a.Release(4)
	allocate(4)
	allocate(10)
}

// TestGroupAllocatorRestarts simulates consecutive runs of the Agent, and verifies that the IDs used by
// a run are never allocated by the next one until they are released, and that IDs do not increase
// forever.
func TestGroupAllocatorRestarts(t *testing.T) {
	const numGroups = 100
	var existing []binding.GroupIDType
	for range 10 {
		a := NewGroupAllocator()
		a.Reserve(existing...)
		inUse := make(map[binding.GroupIDType]struct{})
		for _, id := range existing {
			inUse[id] = struct{}{}
		}
		var allocated []binding.GroupIDType
		allocate := func() {
			id := a.Allocate()
			assert.NotContains(t, inUse, id)
			assert.LessOrEqual(t, id, binding.GroupIDType(2*numGroups))
			inUse[id] = struct{}{}
			allocated = append(allocated, id)
		}
		for range numGroups / 2 {
			allocate()
		}
		for _, id := range existing {
			a.Release(id)
			delete(inUse, id)
		}
		for range numGroups / 2 {
			allocate()
		}
		existing = allocated
	}
}
