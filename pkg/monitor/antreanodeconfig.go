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

package monitor

import (
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
)

// updateNodeConfigStatus joins one selection snapshot with one reconciliation result.
func (monitor *agentMonitor) updateNodeConfigStatus() {
	var selected *crdv1alpha1.AntreaNodeConfig
	if provider := monitor.antreaNodeConfigSnapshotProvider; provider != nil {
		if snapshot := provider.GetAntreaNodeConfigSnapshot(); snapshot != nil {
			selected = snapshot.AntreaNodeConfig
		}
	}

	var feature *v1beta1.SecondaryNetworkStatus
	if provider := monitor.secondaryNetworkStatusProvider; provider != nil {
		agentSecNetStatus := provider.GetSecondaryNetworkStatus()
		feature = assembleSecondaryNetworkStatus(selected, agentSecNetStatus)
	}

	info := monitor.agentCRD
	if feature != nil {
		var previous []metav1.Condition
		if info.SecondaryNetwork != nil {
			previous = info.SecondaryNetwork.Conditions
		}
		setPublishedTransitionTime(feature.Conditions, previous)
	}
	info.SecondaryNetwork = feature

	if selected == nil {
		info.AntreaNodeConfig = nil
		return
	}
	ready := antreaNodeConfigReady(selected.Generation, feature)
	report := &v1beta1.AntreaNodeConfigStatus{
		Name: selected.Name, UID: selected.UID, Conditions: []metav1.Condition{ready},
	}
	var previous []metav1.Condition
	if info.AntreaNodeConfig != nil && info.AntreaNodeConfig.UID == selected.UID {
		previous = info.AntreaNodeConfig.Conditions
	}
	setPublishedTransitionTime(report.Conditions, previous)
	info.AntreaNodeConfig = report
}

// setPublishedTransitionTime dates Ready transitions from the last published report.
func setPublishedTransitionTime(conditions, previous []metav1.Condition) {
	ready := meta.FindStatusCondition(conditions, "Ready")
	if ready == nil {
		return
	}
	if old := meta.FindStatusCondition(previous, "Ready"); old != nil && old.Status == ready.Status {
		ready.LastTransitionTime = old.LastTransitionTime
	} else {
		ready.LastTransitionTime = metav1.Now()
	}
}

func assembleSecondaryNetworkStatus(
	selected *crdv1alpha1.AntreaNodeConfig, agentSecNetStatus *agenttypes.SecondaryNetworkStatus,
) *v1beta1.SecondaryNetworkStatus {
	if agentSecNetStatus == nil && selected == nil {
		return nil
	}
	if agentSecNetStatus != nil {
		feature := agentSecNetStatus.SecondaryNetworkStatus
		ready := meta.FindStatusCondition(feature.Conditions, "Ready")
		switch feature.ConfigSource {
		case v1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig:
			if selected != nil && agentSecNetStatus.ConfigUID == selected.UID && ready.ObservedGeneration == selected.Generation {
				return feature
			}
		case v1beta1.SecondaryNetworkConfigSourceAgentConfig:
			return feature
		default:
			// Preserve ongoing cleanup. An idle success cannot realize a newly selected ANC.
			if selected == nil || ready.Status != metav1.ConditionTrue {
				return feature
			}
		}
	}

	return &v1beta1.SecondaryNetworkStatus{Conditions: []metav1.Condition{{
		Type: "Ready", Status: metav1.ConditionUnknown, Reason: "ConfigurationUnavailable",
		Message: "Waiting for the secondary network reconciliation result",
	}}}
}

func antreaNodeConfigReady(generation int64, feature *v1beta1.SecondaryNetworkStatus) metav1.Condition {
	ready := metav1.Condition{Type: "Ready", ObservedGeneration: generation,
		Status: metav1.ConditionUnknown, Reason: "WaitingForFeatureResults"}
	switch {
	case feature == nil:
		ready.Status, ready.Reason = metav1.ConditionFalse, "SecondaryNetworkDisabled"
	case feature.ConfigSource == v1beta1.SecondaryNetworkConfigSourceAgentConfig:
		ready.Status, ready.Reason = metav1.ConditionFalse, "OverriddenByStaticConfig"
	case feature.ConfigSource == v1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig:
		switch meta.FindStatusCondition(feature.Conditions, "Ready").Status {
		case metav1.ConditionFalse:
			ready.Status, ready.Reason = metav1.ConditionFalse, "FeaturesNotReady"
		case metav1.ConditionTrue:
			ready.Status, ready.Reason = metav1.ConditionTrue, "Reconciled"
		}
	}
	return ready
}
