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

// updateNodeConfigStatus updates secondary network and NodeConfig status.
func (monitor *agentMonitor) updateNodeConfigStatus() {
	var selected *crdv1alpha1.AntreaNodeConfig
	if provider := monitor.antreaNodeConfigSnapshotProvider; provider != nil {
		if snapshot := provider.GetAntreaNodeConfigSnapshot(); snapshot != nil && snapshot.Ready {
			selected = snapshot.AntreaNodeConfig
		}
	}

	var secNetworkStatus *v1beta1.SecondaryNetworkStatus
	if provider := monitor.secondaryNetworkStatusProvider; provider != nil {
		agentSecNetStatus := provider.GetSecondaryNetworkStatus()
		secNetworkStatus = assembleSecondaryNetworkStatus(selected, agentSecNetStatus)
	}

	info := monitor.agentCRD
	if secNetworkStatus != nil {
		var previous []metav1.Condition
		if info.SecondaryNetwork != nil {
			previous = info.SecondaryNetwork.Conditions
		}
		setPublishedTransitionTime(secNetworkStatus.Conditions, previous)
	}
	info.SecondaryNetwork = secNetworkStatus

	// Clear AntreaNodeConfig status when no config is selected or the snapshot is not ready,
	// rather than retaining a potentially stale report from an earlier config or Agent run.
	if selected == nil {
		info.AntreaNodeConfig = nil
		return
	}
	ready := antreaNodeConfigReady(selected, secNetworkStatus)
	configStatus := &v1beta1.AntreaNodeConfigStatus{
		Name:       selected.Name,
		UID:        selected.UID,
		Conditions: []metav1.Condition{ready},
	}
	var previous []metav1.Condition
	if info.AntreaNodeConfig != nil && info.AntreaNodeConfig.UID == selected.UID {
		previous = info.AntreaNodeConfig.Conditions
	}
	setPublishedTransitionTime(configStatus.Conditions, previous)
	info.AntreaNodeConfig = configStatus
}

// setPublishedTransitionTime preserves LastTransitionTime while Ready status is
// unchanged (per Kubernetes Condition semantics), and updates it on status changes.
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
		secNetworkStatus := &agentSecNetStatus.SecondaryNetworkStatus
		ready := meta.FindStatusCondition(secNetworkStatus.Conditions, "Ready")
		switch secNetworkStatus.ConfigSource {
		case v1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig:
			if selected != nil &&
				agentSecNetStatus.ConfigUID == selected.UID &&
				ready.ObservedGeneration == selected.Generation {
				return secNetworkStatus
			}
		case v1beta1.SecondaryNetworkConfigSourceAgentConfig:
			return secNetworkStatus
		case "":
			// Empty ConfigSource holds non-ANC states such as post-deletion bridge cleanup
			// (e.g. BridgeInUse) or an unavailable snapshot. Keep those visible, but do not
			// treat an idle Ready=True status as realizing a newly selected ANC.
			if selected == nil || ready.Status != metav1.ConditionTrue {
				return secNetworkStatus
			}
		}
	}

	// Replace missing or stale ANC results (UID/generation mismatch or deleted ANC) with
	// Unknown so an earlier config's result cannot be misattributed to the current target.
	return &v1beta1.SecondaryNetworkStatus{
		Conditions: []metav1.Condition{
			{
				Type:    "Ready",
				Status:  metav1.ConditionUnknown,
				Reason:  "ConfigurationUnavailable",
				Message: "Waiting for the secondary network reconciliation result",
			},
		},
	}
}

func hasSecondaryNetworkConfig(cfg *crdv1alpha1.AntreaNodeConfig) bool {
	return cfg.Spec.SecondaryNetwork != nil && len(cfg.Spec.SecondaryNetwork.OVSBridges) > 0
}

func antreaNodeConfigReady(
	selected *crdv1alpha1.AntreaNodeConfig,
	secNetworkStatus *v1beta1.SecondaryNetworkStatus,
) metav1.Condition {
	ready := metav1.Condition{
		Type:               "Ready",
		ObservedGeneration: selected.Generation,
		Status:             metav1.ConditionUnknown,
		Reason:             "WaitingForSecondaryNetworkStatus",
	}
	switch {
	case secNetworkStatus == nil:
		if !hasSecondaryNetworkConfig(selected) {
			ready.Status = metav1.ConditionTrue
			ready.Reason = "Reconciled"
		} else {
			ready.Status = metav1.ConditionFalse
			ready.Reason = "SecondaryNetworkDisabled"
		}
	case secNetworkStatus.ConfigSource == v1beta1.SecondaryNetworkConfigSourceAgentConfig:
		if !hasSecondaryNetworkConfig(selected) {
			ready.Status = metav1.ConditionTrue
			ready.Reason = "Reconciled"
		} else {
			ready.Status = metav1.ConditionFalse
			ready.Reason = "OverriddenByStaticConfig"
		}
	case secNetworkStatus.ConfigSource == v1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig:
		switch meta.FindStatusCondition(secNetworkStatus.Conditions, "Ready").Status {
		case metav1.ConditionFalse:
			ready.Status = metav1.ConditionFalse
			ready.Reason = "SecondaryNetworkNotReady"
		case metav1.ConditionTrue:
			ready.Status = metav1.ConditionTrue
			ready.Reason = "Reconciled"
		}
	}
	return ready
}
