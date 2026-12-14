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

package secondarynetwork

import (
	"errors"
	"reflect"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"antrea.io/antrea/v2/pkg/agent/antreanodeconfig"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
)

// GetSecondaryNetworkStatus returns an independent copy of the latest reconciliation result,
// or nil when no applicable secondary network status is available.
func (c *Controller) GetSecondaryNetworkStatus() *agenttypes.SecondaryNetworkStatus {
	c.statusMutex.RLock()
	defer c.statusMutex.RUnlock()
	return c.secondaryNetworkStatus.DeepCopy()
}

// SecondaryNetworkStatusUpdates signals changes in reconciliation status.
func (c *Controller) SecondaryNetworkStatusUpdates() <-chan struct{} {
	return c.statusUpdates
}

func (c *Controller) notifySecondaryNetworkStatusUpdate() {
	select {
	case c.statusUpdates <- struct{}{}:
	default:
	}
}

func (c *Controller) updateSecondaryNetworkStatus(
	snap *antreanodeconfig.Snapshot,
	desired *agenttypes.OVSBridgeConfig,
	err error,
) {
	staticConfig := c.secNetConfig != nil && len(c.secNetConfig.OVSBridges) > 0
	ancSnapshotReady := !c.dynamicBridgeReconcile || (snap != nil && snap.Ready)
	hasSelectedANC := snap != nil && snap.Ready && snap.AntreaNodeConfig != nil
	if !staticConfig && ancSnapshotReady && !hasSelectedANC && desired == nil && c.ovsBridgeClient == nil && err == nil {
		c.statusMutex.Lock()
		changed := c.secondaryNetworkStatus != nil
		c.secondaryNetworkStatus = nil
		c.statusMutex.Unlock()
		if changed {
			c.notifySecondaryNetworkStatusUpdate()
		}
		return
	}

	report := &agenttypes.SecondaryNetworkStatus{}
	var generation int64
	if staticConfig {
		report.ConfigSource = crdv1beta1.SecondaryNetworkConfigSourceAgentConfig
	} else if hasSelectedANC {
		cfg := snap.AntreaNodeConfig
		report.ConfigSource = crdv1beta1.SecondaryNetworkConfigSourceAntreaNodeConfig
		report.ConfigUID = cfg.UID
		generation = cfg.Generation
	}
	if desired != nil {
		report.DesiredBridge = desired.BridgeName
	}
	if c.ovsBridgeClient != nil {
		report.CurrentBridge = c.ovsBridgeClient.GetBridgeName()
	}
	readyCondition := string(crdv1beta1.SecondaryNetworkConditionReady)
	condition := metav1.Condition{
		Type:               readyCondition,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: generation,
		Reason:             "Reconciled",
		Message:            "Secondary network configuration has been realized",
	}
	available := staticConfig || ancSnapshotReady
	switch {
	case !available:
		condition.Status = metav1.ConditionUnknown
		condition.Reason = "ConfigurationUnavailable"
		condition.Message = "AntreaNodeConfig snapshot is unavailable"
	case err != nil:
		condition.Status = metav1.ConditionFalse
		condition.Reason = "ReconcileFailed"
		condition.Message = err.Error()
	}
	if available && errors.Is(err, errStaleBridgeInUse) {
		condition.Reason = "BridgeInUse"
		condition.Message = "Waiting for Pod secondary interfaces to be removed before deleting the bridge"
	}
	c.statusMutex.Lock()
	previous := c.secondaryNetworkStatus
	if previous != nil {
		if prevReady := meta.FindStatusCondition(previous.Conditions, readyCondition); prevReady != nil {
			report.Conditions = append(report.Conditions, *prevReady)
		}
	}
	meta.SetStatusCondition(&report.Conditions, condition)
	changed := !reflect.DeepEqual(previous, report)
	c.secondaryNetworkStatus = report
	c.statusMutex.Unlock()
	if changed {
		c.notifySecondaryNetworkStatusUpdate()
	}
}
