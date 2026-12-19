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

package antreanodeconfig

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
)

// Snapshot is an immutable view of the AntreaNodeConfig that applies to this Node
// (nodeSelector match, oldest creationTimestamp wins), as computed by the
// AntreaNodeConfig controller. Subscribers use it together with feature-specific
// static configuration.
type Snapshot struct {
	// AntreaNodeConfig is a deep copy of the effective AntreaNodeConfig for this
	// Node at snapshot build time, or nil when none matches or Ready is false.
	AntreaNodeConfig *crdv1alpha1.AntreaNodeConfig
	// Ready indicates whether the AntreaNodeConfig snapshot is ready to be consumed.
	// It is false when listing AntreaNodeConfigs failed.
	Ready bool
}

// NewSnapshot returns a snapshot with deep-copied API objects suitable for
// passing to subscribers and for reflect.DeepEqual deduplication.
func NewSnapshot(antreaNodeConfig *crdv1alpha1.AntreaNodeConfig, ready bool) *Snapshot {
	s := &Snapshot{Ready: ready}
	if ready && antreaNodeConfig != nil {
		s.AntreaNodeConfig = antreaNodeConfig.DeepCopy()
		// Status and metadata-only updates must not trigger data-plane reconciliation.
		s.AntreaNodeConfig.ObjectMeta = metav1.ObjectMeta{
			Name:              antreaNodeConfig.Name,
			UID:               antreaNodeConfig.UID,
			Generation:        antreaNodeConfig.Generation,
			CreationTimestamp: antreaNodeConfig.CreationTimestamp,
		}
		s.AntreaNodeConfig.Status = crdv1alpha1.AntreaNodeConfigStatus{}
	}
	return s
}

// DeepCopy returns a deep copy of the snapshot.
func (s *Snapshot) DeepCopy() *Snapshot {
	if s == nil {
		return nil
	}
	out := &Snapshot{Ready: s.Ready}
	if s.AntreaNodeConfig != nil {
		out.AntreaNodeConfig = s.AntreaNodeConfig.DeepCopy()
	}
	return out
}
