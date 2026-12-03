// Copyright 2020 Antrea Authors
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
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/agent/antreanodeconfig"
	"antrea.io/antrea/v2/pkg/agent/config"
	agentquerier "antrea.io/antrea/v2/pkg/agent/querier"
	agenttypes "antrea.io/antrea/v2/pkg/agent/types"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	clientset "antrea.io/antrea/v2/pkg/client/clientset/versioned"
)

type agentMonitor struct {
	secondaryNetworkStatusProvider   SecondaryNetworkStatusProvider
	antreaNodeConfigSnapshotProvider AntreaNodeConfigSnapshotProvider
	client                           clientset.Interface
	querier                          agentquerier.AgentQuerier
	// apiCertData is not provided by the querier to avoid a circular dependency between
	// apiServer and querier.
	apiCertData []byte
	// agentCRD is the desired state of agent monitoring CRD which agentMonitor expects.
	agentCRD *v1beta1.AntreaAgentInfo
}

// SecondaryNetworkStatusProvider exposes the latest secondary network reconciliation result.
type SecondaryNetworkStatusProvider interface {
	GetSecondaryNetworkStatus() *agenttypes.SecondaryNetworkStatus
	SecondaryNetworkStatusUpdates() <-chan struct{}
}

// AntreaNodeConfigSnapshotProvider exposes the latest AntreaNodeConfig snapshot for this Node.
type AntreaNodeConfigSnapshotProvider interface {
	GetAntreaNodeConfigSnapshot() *antreanodeconfig.Snapshot
	AntreaNodeConfigSnapshotUpdates() <-chan struct{}
}

// NewAgentMonitor creates a new agent monitor.
// Providers are optional and must be nil when their controllers are disabled.
func NewAgentMonitor(
	client clientset.Interface,
	querier agentquerier.AgentQuerier,
	apiCertData []byte,
	secondaryNetworkStatusProvider SecondaryNetworkStatusProvider,
	antreaNodeConfigSnapshotProvider AntreaNodeConfigSnapshotProvider,
) *agentMonitor {
	return &agentMonitor{
		client:                           client,
		querier:                          querier,
		apiCertData:                      apiCertData,
		secondaryNetworkStatusProvider:   secondaryNetworkStatusProvider,
		antreaNodeConfigSnapshotProvider: antreaNodeConfigSnapshotProvider,
	}
}

// Run publishes AgentInfo updates every minute and on configuration status notifications.
func (monitor *agentMonitor) Run(stopCh <-chan struct{}) {
	klog.Info("Starting Antrea Agent Monitor")
	ctx := wait.ContextForChannel(stopCh)

	var secNetStatusUpdates, ancSnapshotUpdates <-chan struct{}
	if monitor.secondaryNetworkStatusProvider != nil {
		secNetStatusUpdates = monitor.secondaryNetworkStatusProvider.SecondaryNetworkStatusUpdates()
	}
	if monitor.antreaNodeConfigSnapshotProvider != nil {
		ancSnapshotUpdates = monitor.antreaNodeConfigSnapshotProvider.AntreaNodeConfigSnapshotUpdates()
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	retryDelay := time.Second
	retryTimer := time.NewTimer(time.Hour)
	retryTimer.Stop()
	defer retryTimer.Stop()
	var retry <-chan time.Time
	syncAndScheduleRetry := func() {
		retryTimer.Stop()
		if monitor.syncAgentCRD(ctx) {
			retryDelay = time.Second
			retry = nil
			return
		}
		retryTimer.Reset(retryDelay)
		retry = retryTimer.C
		retryDelay = min(retryDelay*2, time.Minute)
	}
	syncAndScheduleRetry()
	for {
		select {
		case <-secNetStatusUpdates:
		case <-ancSnapshotUpdates:
		case <-ticker.C:
		case <-retry:
			retry = nil
		case <-stopCh:
			return
		}
		if ctx.Err() != nil {
			return
		}
		syncAndScheduleRetry()
	}
}

func (monitor *agentMonitor) syncAgentCRD(ctx context.Context) bool {
	var err error
	if monitor.agentCRD != nil {
		if monitor.agentCRD, err = monitor.updateAgentCRD(ctx, true); err == nil {
			return true
		}
		klog.ErrorS(err, "Failed to partially update agent monitoring CRD")
		monitor.agentCRD = nil
	}

	monitor.agentCRD, err = monitor.getAgentCRD(ctx)
	if err != nil {
		klog.ErrorS(err, "Failed to get agent monitoring CRD")
		monitor.agentCRD = nil
		return false
	}

	monitor.agentCRD, err = monitor.updateAgentCRD(ctx, false)
	if err != nil {
		klog.ErrorS(err, "Failed to entirely update agent monitoring CRD")
		monitor.agentCRD = nil
		return false
	}
	return true
}

// getAgentCRD is used to check the existence of agent monitoring CRD.
// So when the pod restarts, it will update this monitoring CRD instead of creating a new one.
func (monitor *agentMonitor) getAgentCRD(ctx context.Context) (*v1beta1.AntreaAgentInfo, error) {
	crdName := monitor.querier.GetNodeConfig().Name
	klog.V(2).InfoS("Getting agent monitoring CRD", "name", crdName)
	return monitor.client.CrdV1beta1().AntreaAgentInfos().Get(ctx, crdName, metav1.GetOptions{})
}

// updateAgentCRD updates the monitoring CRD.
func (monitor *agentMonitor) updateAgentCRD(ctx context.Context, partial bool) (*v1beta1.AntreaAgentInfo, error) {
	readyCondition := string(v1beta1.SecondaryNetworkConditionReady)
	var prevSecNetReady *metav1.Condition
	if prevSecNet := monitor.agentCRD.SecondaryNetwork; prevSecNet != nil {
		prevSecNetReady = meta.FindStatusCondition(prevSecNet.Conditions, readyCondition)
	}
	var prevANCReady *metav1.Condition
	if prevANC := monitor.agentCRD.AntreaNodeConfig; prevANC != nil {
		prevANCReady = meta.FindStatusCondition(prevANC.Conditions, "Ready")
	}
	var ancSnapshot *antreanodeconfig.Snapshot
	if monitor.antreaNodeConfigSnapshotProvider != nil {
		ancSnapshot = monitor.antreaNodeConfigSnapshotProvider.GetAntreaNodeConfigSnapshot()
	}
	var secNetStatus *agenttypes.SecondaryNetworkStatus
	if monitor.secondaryNetworkStatusProvider != nil {
		secNetStatus = monitor.secondaryNetworkStatusProvider.GetSecondaryNetworkStatus().DeepCopy()
	}
	monitor.querier.GetAgentInfo(monitor.agentCRD, partial)

	hasSelectedANC := ancSnapshot != nil && ancSnapshot.Ready && ancSnapshot.AntreaNodeConfig != nil
	var updatedSecNetStatus *v1beta1.SecondaryNetworkStatus
	if secNetStatus != nil {
		updatedSecNetStatus = secNetStatus.SecondaryNetworkStatus
	}
	var fallbackCondition *metav1.Condition
	if monitor.querier.GetNodeConfig().Type == config.K8sNode {
		if !hasSelectedANC {
			// Without a selected AntreaNodeConfig, omit SecondaryNetwork status when
			// the feature is disabled or when no valid status exists.
			if monitor.secondaryNetworkStatusProvider == nil ||
				updatedSecNetStatus == nil || meta.FindStatusCondition(updatedSecNetStatus.Conditions, readyCondition) == nil {
				updatedSecNetStatus = nil
			}
		} else {
			switch {
			case monitor.secondaryNetworkStatusProvider == nil:
				fallbackCondition = &metav1.Condition{Type: readyCondition, Status: metav1.ConditionFalse,
					Reason: "FeatureDisabled", Message: "SecondaryNetwork is disabled on this Agent"}
			case updatedSecNetStatus == nil || meta.FindStatusCondition(updatedSecNetStatus.Conditions, readyCondition) == nil:
				fallbackCondition = &metav1.Condition{Type: readyCondition, Status: metav1.ConditionUnknown,
					Reason: "ConfigurationUnavailable", Message: "Agent configuration reconciliation is not available"}
			}
		}
		if fallbackCondition != nil {
			// Unavailable status must not inherit a previous Ready condition or bridge state.
			// Disabled reports also carry no ConfigSource.
			if updatedSecNetStatus == nil || fallbackCondition.Reason != "ConfigurationUnavailable" {
				updatedSecNetStatus = &v1beta1.SecondaryNetworkStatus{}
			}
			updatedSecNetStatus.CurrentBridge, updatedSecNetStatus.DesiredBridge = "", ""
			updatedSecNetStatus.Conditions = nil
			if prevSecNetReady != nil {
				updatedSecNetStatus.Conditions = append(updatedSecNetStatus.Conditions, *prevSecNetReady)
			}
			meta.SetStatusCondition(&updatedSecNetStatus.Conditions, *fallbackCondition)
		}
	}
	if updatedSecNetStatus != nil && fallbackCondition == nil {
		if ready := meta.FindStatusCondition(updatedSecNetStatus.Conditions, readyCondition); ready != nil {
			// Align Ready transition time with the previously published AgentInfo so
			// status transitions (such as Unknown -> True while a new ANC generation
			// reconciles) advance monotonically and Agent restarts preserve unchanged
			// transition times.
			updated := *ready
			if prevSecNetReady != nil && prevSecNetReady.Status != updated.Status &&
				!updated.LastTransitionTime.After(prevSecNetReady.LastTransitionTime.Time) {
				updated.LastTransitionTime = metav1.Time{}
			}
			var conditions []metav1.Condition
			if prevSecNetReady != nil {
				conditions = append(conditions, *prevSecNetReady)
			}
			for _, cond := range updatedSecNetStatus.Conditions {
				if cond.Type != readyCondition {
					conditions = append(conditions, cond)
				}
			}
			meta.SetStatusCondition(&conditions, updated)
			updatedSecNetStatus.Conditions = conditions
		}
	}
	monitor.agentCRD.SecondaryNetwork = updatedSecNetStatus
	monitor.assembleAntreaNodeConfigStatus(ancSnapshot, secNetStatus, prevSecNetReady, prevANCReady)
	monitor.agentCRD.APICABundle = monitor.apiCertData
	klog.V(2).InfoS("Updating agent monitoring CRD", "name", klog.KObj(monitor.agentCRD), "partial", partial)
	return monitor.client.CrdV1beta1().AntreaAgentInfos().Update(ctx, monitor.agentCRD, metav1.UpdateOptions{})
}
