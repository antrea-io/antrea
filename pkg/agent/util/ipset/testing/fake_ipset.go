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

package testing

import (
	"bytes"
	"fmt"
	"sort"
	"sync"

	"k8s.io/apimachinery/pkg/util/sets"

	"antrea.io/antrea/v2/pkg/agent/util/ipset"
)

type fakeSet struct {
	setType ipset.SetType
	isIPv6  bool
	entries sets.Set[string]
}

// FakeIPSet is an in-memory ipset.Interface modeling kernel ipset semantics:
// create -exist keeps existing members, destroy removes the set, and add/del/list
// fail on a missing set. Optional hooks let tests inject concurrent calls.
type FakeIPSet struct {
	mu           sync.Mutex
	kernelSets   map[string]*fakeSet
	BeforeCreate func(name string)
	AfterDestroy func(name string)
}

var _ ipset.Interface = &FakeIPSet{}

func NewFakeIPSet() *FakeIPSet {
	return &FakeIPSet{
		kernelSets: make(map[string]*fakeSet),
	}
}

func (f *FakeIPSet) CreateIPSet(name string, setType ipset.SetType, isIPv6 bool) error {
	if f.BeforeCreate != nil {
		f.BeforeCreate(name)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.kernelSets[name]; !ok {
		f.kernelSets[name] = &fakeSet{
			setType: setType,
			isIPv6:  isIPv6,
			entries: sets.New[string](),
		}
	}
	return nil
}

func (f *FakeIPSet) DestroyIPSet(name string) error {
	f.mu.Lock()
	delete(f.kernelSets, name)
	f.mu.Unlock()
	if f.AfterDestroy != nil {
		f.AfterDestroy(name)
	}
	return nil
}

func (f *FakeIPSet) AddEntry(name, entry string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.kernelSets[name]
	if !ok {
		return fmt.Errorf("ipset %s does not exist", name)
	}
	s.entries.Insert(entry)
	return nil
}

func (f *FakeIPSet) DelEntry(name, entry string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.kernelSets[name]
	if !ok {
		return fmt.Errorf("ipset %s does not exist", name)
	}
	s.entries.Delete(entry)
	return nil
}

func (f *FakeIPSet) ListEntries(name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.kernelSets[name]
	if !ok {
		return nil, fmt.Errorf("ipset %s does not exist", name)
	}
	return sets.List(s.entries), nil
}

func (f *FakeIPSet) Save() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]string, 0, len(f.kernelSets))
	for name := range f.kernelSets {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		s := f.kernelSets[name]
		family := "inet"
		if s.isIPv6 {
			family = "inet6"
		}
		fmt.Fprintf(&buf, "create %s %s family %s\n", name, s.setType, family)
		for _, entry := range sets.List(s.entries) {
			fmt.Fprintf(&buf, "add %s %s\n", name, entry)
		}
	}
	return buf.Bytes(), nil
}

// Entries returns a copy of the members in the named set, or false if the set does not exist.
func (f *FakeIPSet) Entries(name string) (sets.Set[string], bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.kernelSets[name]
	if !ok {
		return nil, false
	}
	return s.entries.Clone(), true
}
