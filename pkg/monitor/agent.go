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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/workqueue"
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
	queue    workqueue.TypedRateLimitingInterface[string]
}

// SecondaryNetworkStatusProvider exposes the latest secondary network reconciliation result.
type SecondaryNetworkStatusProvider interface {
	// GetSecondaryNetworkStatus returns an independent copy of the latest result and its Ready
	// condition, or nil if there is no result.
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
	const syncKey = "agentInfo"
	monitor.queue = workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.NewTypedItemExponentialFailureRateLimiter[string](time.Second, time.Minute),
		workqueue.TypedRateLimitingQueueConfig[string]{Name: "agentInfo"},
	)
	defer monitor.queue.ShutDown()
	monitor.queue.Add(syncKey)
	go func() {
		defer monitor.queue.ShutDown()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-secNetStatusUpdates:
			case <-ancSnapshotUpdates:
			case <-ticker.C:
			}
			monitor.queue.Add(syncKey)
		}
	}()
	for monitor.processNextWorkItem(ctx) {
	}
}

func (monitor *agentMonitor) processNextWorkItem(ctx context.Context) bool {
	key, shutdown := monitor.queue.Get()
	if shutdown {
		return false
	}
	defer monitor.queue.Done(key)

	if ctx.Err() != nil {
		return false
	}
	if monitor.syncAgentCRD(ctx) {
		monitor.queue.Forget(key)
	} else {
		if ctx.Err() != nil {
			return false
		}
		monitor.queue.AddRateLimited(key)
	}
	return true
}

func (monitor *agentMonitor) syncAgentCRD(ctx context.Context) bool {
	var err error
	if monitor.agentCRD != nil {
		if monitor.agentCRD, err = monitor.updateAgentCRD(ctx, true); err == nil {
			return true
		}
		klog.ErrorS(err, "Failed to partially update agent monitoring CRD")
		// Discard the cached copy and fall through to refresh and perform a full update
		// immediately in the same sync, so stale resourceVersion conflicts or recreated
		// AgentInfo objects recover without waiting for backoff. If the API server is
		// unavailable, getAgentCRD fails immediately and the workqueue retries with backoff.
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
	monitor.querier.GetAgentInfo(monitor.agentCRD, partial)
	if monitor.querier.GetNodeConfig().Type == config.K8sNode {
		monitor.updateNodeConfigStatus()
	} else {
		monitor.agentCRD.SecondaryNetwork = nil
		monitor.agentCRD.AntreaNodeConfig = nil
	}
	monitor.agentCRD.APICABundle = monitor.apiCertData
	klog.V(2).InfoS("Updating agent monitoring CRD", "name", klog.KObj(monitor.agentCRD), "partial", partial)
	return monitor.client.CrdV1beta1().AntreaAgentInfos().Update(ctx, monitor.agentCRD, metav1.UpdateOptions{})
}
