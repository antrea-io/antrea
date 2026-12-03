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

	"antrea.io/antrea/v2/pkg/agent/antreanodeconfig"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
)

func (monitor *agentMonitor) assembleAntreaNodeConfigStatus(
	ancSnapshot *antreanodeconfig.Snapshot,
	secNetStatus *agenttypes.SecondaryNetworkStatus,
	prevSecNetReady *metav1.Condition,
	prevANCReady *metav1.Condition,
) {
	monitor.agentCRD.AntreaNodeConfig = nil
	updatedSecNetStatus := monitor.agentCRD.SecondaryNetwork
	readyConditionType := string(v1beta1.SecondaryNetworkConditionReady)
	var secNetReady *metav1.Condition
	if updatedSecNetStatus != nil {
		secNetReady = meta.FindStatusCondition(updatedSecNetStatus.Conditions, readyConditionType)
	}

	ancSnapshotReady := ancSnapshot != nil && ancSnapshot.Ready
	var updatedANCStatus *v1beta1.AntreaNodeConfigStatus
	var ancGeneration int64
	if ancSnapshotReady && ancSnapshot.AntreaNodeConfig != nil {
		selectedANC := ancSnapshot.AntreaNodeConfig
		updatedANCStatus = &v1beta1.AntreaNodeConfigStatus{Name: selectedANC.Name, UID: selectedANC.UID}
		ancGeneration = selectedANC.Generation
	}

	// When SecondaryNetwork reports status from an AntreaNodeConfig, verify it
	// matches the currently selected AntreaNodeConfig UID and generation. Checking
	// UID is required because generation restarts from 1 when an AntreaNodeConfig
	// is deleted and recreated with the same name.
	staleSecNetANCResult := updatedSecNetStatus != nil &&
		updatedSecNetStatus.ConfigSource == v1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig &&
		(updatedANCStatus == nil || secNetStatus == nil || secNetStatus.ConfigUID != updatedANCStatus.UID ||
			secNetReady == nil || secNetReady.ObservedGeneration != ancGeneration)
	// When no static config or AntreaNodeConfig previously applied, ConfigSource is
	// empty. If SecondaryNetwork still reports Ready=True with an empty ConfigSource
	// after a new AntreaNodeConfig is selected, mark it Unknown until the new
	// AntreaNodeConfig is reconciled. Failures from non-ANC states (such as
	// BridgeInUse or FeatureDisabled) remain visible until replaced.
	staleSecNetNoConfigResult := updatedANCStatus != nil && updatedSecNetStatus != nil &&
		updatedSecNetStatus.ConfigSource == "" && secNetReady != nil && secNetReady.Status == metav1.ConditionTrue
	if staleSecNetANCResult || staleSecNetNoConfigResult {
		unknownCondition := metav1.Condition{
			Type:    readyConditionType,
			Status:  metav1.ConditionUnknown,
			Reason:  "ConfigurationUnavailable",
			Message: "Waiting for reconciliation of the selected AntreaNodeConfig",
		}
		if !ancSnapshotReady {
			unknownCondition.Message = "AntreaNodeConfig snapshot is unavailable"
		} else if updatedANCStatus == nil {
			unknownCondition.Message = "Waiting for reconciliation after AntreaNodeConfig removal"
		}
		updatedSecNetStatus.Conditions = nil
		if prevSecNetReady != nil {
			updatedSecNetStatus.Conditions = []metav1.Condition{*prevSecNetReady}
		}
		meta.SetStatusCondition(&updatedSecNetStatus.Conditions, unknownCondition)
		updatedSecNetStatus.CurrentBridge, updatedSecNetStatus.DesiredBridge = "", ""
		if updatedANCStatus == nil {
			updatedSecNetStatus.ConfigSource = ""
		}
		secNetReady = meta.FindStatusCondition(updatedSecNetStatus.Conditions, readyConditionType)
	}
	if updatedANCStatus == nil {
		return
	}

	secNetContribution := metav1.Condition{Status: metav1.ConditionUnknown, ObservedGeneration: ancGeneration}
	switch {
	case updatedSecNetStatus != nil && updatedSecNetStatus.ConfigSource == v1beta1.SecondaryNetworkConfigSourceAgentConfig:
		secNetContribution.Status, secNetContribution.Reason = metav1.ConditionFalse, "OverriddenByStaticConfig"
	case secNetReady != nil && secNetReady.Status == metav1.ConditionFalse && secNetReady.Reason == "FeatureDisabled":
		secNetContribution.Status = metav1.ConditionFalse
	case updatedSecNetStatus != nil && updatedSecNetStatus.ConfigSource == v1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig &&
		secNetStatus != nil && secNetStatus.ConfigUID == updatedANCStatus.UID &&
		secNetReady != nil && secNetReady.ObservedGeneration == ancGeneration:
		secNetContribution = *secNetReady
	}
	ancReadyCondition := aggregateFeatureConditions(ancGeneration, secNetContribution)
	if prevANCReady != nil {
		updatedANCStatus.Conditions = append(updatedANCStatus.Conditions, *prevANCReady)
	}
	meta.SetStatusCondition(&updatedANCStatus.Conditions, ancReadyCondition)
	monitor.agentCRD.AntreaNodeConfig = updatedANCStatus
}

func aggregateFeatureConditions(generation int64, features ...metav1.Condition) metav1.Condition {
	condition := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue,
		ObservedGeneration: generation, Reason: "Reconciled"}
	if len(features) == 0 {
		condition.Status, condition.Reason = metav1.ConditionUnknown, "WaitingForFeatureResults"
	}
	for _, feature := range features {
		if feature.ObservedGeneration != generation || feature.Status == metav1.ConditionUnknown || feature.Status == "" {
			if condition.Status == metav1.ConditionTrue {
				condition.Status, condition.Reason = metav1.ConditionUnknown, "WaitingForFeatureResults"
			}
			continue
		}
		if feature.Status == metav1.ConditionFalse {
			condition.Status = metav1.ConditionFalse
			if feature.Reason == "OverriddenByStaticConfig" {
				condition.Reason = feature.Reason
			} else if condition.Reason != "OverriddenByStaticConfig" {
				condition.Reason = "FeaturesNotReady"
			}
		}
	}
	return condition
}
