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
	"context"
	"reflect"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	coreinformers "k8s.io/client-go/informers/core/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	clientset "antrea.io/antrea/v2/pkg/client/clientset/versioned"
	crdinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions/crd/v1alpha1"
	infoinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions/crd/v1beta1"
	crdlisters "antrea.io/antrea/v2/pkg/client/listers/crd/v1alpha1"
	infolisters "antrea.io/antrea/v2/pkg/client/listers/crd/v1beta1"
	nodeconfigutil "antrea.io/antrea/v2/pkg/util/antreanodeconfig"
)

const (
	agentReportTimeout       = 3 * time.Minute
	statusResyncInterval     = 30 * time.Second
	maxConditionReasonLength = 128
)

// StatusController aggregates Agent reports into AntreaNodeConfig status.
type StatusController struct {
	client           clientset.Interface
	ancLister        crdlisters.AntreaNodeConfigLister
	infoLister       infolisters.AntreaAgentInfoLister
	nodeLister       corelisters.NodeLister
	synced           []cache.InformerSynced
	queue            workqueue.TypedRateLimitingInterface[string]
	selectionVersion atomic.Uint64
	// The selection cache is accessed only by the status worker. Heartbeat updates
	// do not invalidate it, as they cannot change configuration precedence.
	cachedVersion uint64
	selected      map[types.UID]*crdv1alpha1.AntreaNodeConfig
}

// NewStatusController registers configuration, Node, and Agent report event handlers.
func NewStatusController(client clientset.Interface, ancInformer crdinformers.AntreaNodeConfigInformer,
	infoInformer infoinformers.AntreaAgentInfoInformer, nodeInformer coreinformers.NodeInformer) *StatusController {
	c := &StatusController{
		client: client, ancLister: ancInformer.Lister(), infoLister: infoInformer.Lister(), nodeLister: nodeInformer.Lister(),
		synced: []cache.InformerSynced{ancInformer.Informer().HasSynced, infoInformer.Informer().HasSynced, nodeInformer.Informer().HasSynced},
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](time.Second, 30*time.Second),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: "antreanodeconfigstatus"}),
	}
	ancInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(interface{}) { c.selectionVersion.Add(1); c.enqueueAll() },
		DeleteFunc: func(interface{}) { c.selectionVersion.Add(1); c.enqueueAll() },
		UpdateFunc: func(old, current interface{}) {
			before, after := old.(*crdv1alpha1.AntreaNodeConfig), current.(*crdv1alpha1.AntreaNodeConfig)
			if before.UID != after.UID || !before.CreationTimestamp.Equal(&after.CreationTimestamp) ||
				!reflect.DeepEqual(before.Spec.NodeSelector, after.Spec.NodeSelector) ||
				!reflect.DeepEqual(before.DeletionTimestamp, after.DeletionTimestamp) {
				c.selectionVersion.Add(1)
				c.enqueueAll()
			} else if before.Generation != after.Generation || !reflect.DeepEqual(before.Spec, after.Spec) {
				c.queue.Add(after.Name)
			}
		},
	})
	infoInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) { c.enqueueReport(obj.(*crdv1beta1.AntreaAgentInfo)) },
		DeleteFunc: func(obj interface{}) {
			if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = tombstone.Obj
			}
			if info, ok := obj.(*crdv1beta1.AntreaAgentInfo); ok {
				c.enqueueReport(info)
			}
		},
		UpdateFunc: func(old, current interface{}) {
			before, after := old.(*crdv1beta1.AntreaAgentInfo), current.(*crdv1beta1.AntreaAgentInfo)
			if reportNeedsSync(before, after, time.Now()) {
				c.enqueueReport(before)
				c.enqueueReport(after)
			}
		},
	})
	nodeInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(interface{}) { c.selectionVersion.Add(1); c.enqueueAll() },
		DeleteFunc: func(interface{}) { c.selectionVersion.Add(1); c.enqueueAll() },
		UpdateFunc: func(old, current interface{}) {
			before, after := old.(*corev1.Node), current.(*corev1.Node)
			if before.UID != after.UID || !reflect.DeepEqual(before.Labels, after.Labels) {
				c.selectionVersion.Add(1)
				c.enqueueAll()
			} else if nodeReadiness(before) != nodeReadiness(after) || isUnsupportedNode(before) != isUnsupportedNode(after) {
				c.enqueueNode(after)
			}
		},
	})
	return c
}

func reportNeedsSync(before, after *crdv1beta1.AntreaAgentInfo, now time.Time) bool {
	if before == nil || after == nil {
		return before != after
	}
	// Stable heartbeats do not change realization. Heartbeat freshness transitions
	// must refresh readiness without waiting for the periodic resync.
	return before.NodeRef.UID != after.NodeRef.UID ||
		!reflect.DeepEqual(before.AntreaNodeConfig, after.AntreaNodeConfig) ||
		heartbeatFresh(before, now) != heartbeatFresh(after, now)
}

func heartbeatFresh(info *crdv1beta1.AntreaAgentInfo, now time.Time) bool {
	if info == nil {
		return false
	}
	heartbeat := agentHeartbeat(info)
	return !heartbeat.IsZero() && now.Sub(heartbeat.Time) <= agentReportTimeout && !heartbeat.After(now.Add(time.Minute))
}

func agentHeartbeat(info *crdv1beta1.AntreaAgentInfo) metav1.Time {
	for _, condition := range info.AgentConditions {
		if condition.Type == crdv1beta1.AgentHealthy {
			return condition.LastHeartbeatTime
		}
	}
	return metav1.Time{}
}

func nodeReadiness(node *corev1.Node) corev1.ConditionStatus {
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady {
			return condition.Status
		}
	}
	return corev1.ConditionUnknown
}

func isUnsupportedNode(node *corev1.Node) bool {
	return node.Labels[corev1.LabelOSStable] == "windows" ||
		strings.EqualFold(node.Status.NodeInfo.OperatingSystem, "windows")
}

func (c *StatusController) enqueueAll() {
	configs, err := c.ancLister.List(labels.Everything())
	if err != nil {
		klog.ErrorS(err, "Failed to list AntreaNodeConfigs for status updates")
		return
	}
	for _, cfg := range configs {
		c.queue.Add(cfg.Name)
	}
}

func (c *StatusController) enqueueNode(node *corev1.Node) {
	configs, err := c.ancLister.List(labels.Everything())
	if err != nil {
		klog.ErrorS(err, "Failed to list AntreaNodeConfigs for Node status update")
		return
	}
	if cfg := nodeconfigutil.SelectConfig(node, configs); cfg != nil {
		c.queue.Add(cfg.Name)
	}
}

func (c *StatusController) enqueueReport(info *crdv1beta1.AntreaAgentInfo) {
	if report := info.AntreaNodeConfig; report != nil && report.Name != "" {
		c.queue.Add(report.Name)
	}
	// AgentInfo is named after its Node. A missing or obsolete report still
	// invalidates the configuration currently selecting that Node.
	node, err := c.nodeLister.Get(info.Name)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			klog.ErrorS(err, "Failed to get Node for Agent configuration report", "node", info.Name)
		}
		return
	}
	c.enqueueNode(node)
}

// Run updates configuration status on relevant events and expires stale reports.
func (c *StatusController) Run(stopCh <-chan struct{}) {
	ctx := wait.ContextForChannel(stopCh)
	defer c.queue.ShutDown()
	if !cache.WaitForNamedCacheSync("AntreaNodeConfigStatus", stopCh, c.synced...) {
		return
	}
	c.enqueueAll()
	go wait.UntilWithContext(ctx, func(ctx context.Context) {
		for c.processNextItem(ctx) {
		}
	}, time.Second)
	<-stopCh
}

func (c *StatusController) processNextItem(ctx context.Context) bool {
	key, shutdown := c.queue.Get()
	if shutdown {
		return false
	}
	defer c.queue.Done(key)
	if ctx.Err() != nil {
		c.queue.Forget(key)
		return false
	}
	err := c.syncStatus(ctx, key)
	if ctx.Err() != nil {
		c.queue.Forget(key)
		return false
	}
	if err != nil {
		if apierrors.IsNotFound(err) {
			c.queue.Forget(key)
			return true
		}
		klog.ErrorS(err, "Failed to aggregate AntreaNodeConfig status", "antreaNodeConfig", key)
		c.queue.AddRateLimited(key)
	} else {
		c.queue.Forget(key)
		c.queue.AddAfter(key, statusResyncInterval)
	}
	return true
}

func (c *StatusController) syncStatus(ctx context.Context, name string) error {
	version := c.selectionVersion.Load()
	cfg, err := c.ancLister.Get(name)
	if err != nil {
		return err
	}
	nodes, err := c.nodeLister.List(labels.Everything())
	if err != nil {
		return err
	}
	selectionCurrent := c.selected != nil && c.cachedVersion == version && len(c.selected) == len(nodes)
	if selectionCurrent {
		for _, node := range nodes {
			if _, exists := c.selected[node.UID]; !exists {
				selectionCurrent = false
				break
			}
		}
	}
	// The informer store can contain a new or recreated Node before its event
	// handler invalidates the cache. Check membership as well as the version.
	if !selectionCurrent {
		configs, err := c.ancLister.List(labels.Everything())
		if err != nil {
			return err
		}
		c.selected, c.cachedVersion = nodeconfigutil.SelectConfigs(nodes, configs), version
	}
	// AgentInfo is indexed by Node name. Only selected Nodes contribute reports
	// to this configuration, so avoid listing every AgentInfo for each sync.
	agentInfos := make(map[string]*crdv1beta1.AntreaAgentInfo)
	for _, node := range nodes {
		selected := c.selected[node.UID]
		if selected == nil || selected.UID != cfg.UID || isUnsupportedNode(node) {
			continue
		}
		info, err := c.infoLister.Get(node.Name)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		agentInfos[node.Name] = info
	}
	status := calculateStatus(cfg, c.selected, nodes, agentInfos, time.Now())
	if reflect.DeepEqual(cfg.Status, status) {
		return nil
	}
	updated := cfg.DeepCopy()
	updated.Status = status
	_, err = c.client.CrdV1alpha1().AntreaNodeConfigs().UpdateStatus(ctx, updated, metav1.UpdateOptions{})
	return err
}

func calculateStatus(cfg *crdv1alpha1.AntreaNodeConfig, selectedConfigs map[types.UID]*crdv1alpha1.AntreaNodeConfig,
	nodes []*corev1.Node, agentInfos map[string]*crdv1beta1.AntreaAgentInfo, now time.Time) crdv1alpha1.AntreaNodeConfigStatus {
	status := crdv1alpha1.AntreaNodeConfigStatus{ObservedGeneration: cfg.Generation}
	aggregate := metav1.Condition{
		Type: string(crdv1alpha1.AntreaNodeConfigConditionReady), Status: metav1.ConditionTrue,
		ObservedGeneration: cfg.Generation, Reason: "Reconciled", LastTransitionTime: metav1.NewTime(now),
	}
	selector, selectorErr := metav1.LabelSelectorAsSelector(&cfg.Spec.NodeSelector)
	hasOverriddenNodes := false
	var representative string
	for _, node := range nodes {
		effective := selectedConfigs[node.UID]
		if effective == nil || effective.UID != cfg.UID {
			if cfg.DeletionTimestamp == nil && selectorErr == nil && selector.Matches(labels.Set(node.Labels)) {
				hasOverriddenNodes = true
			}
			continue
		}
		status.DesiredNodes++
		condition := selectedNodeCondition(cfg, node, agentInfos[node.Name], now)
		if condition.Status == metav1.ConditionTrue {
			status.RealizedNodes++
			continue
		}
		// A failure takes precedence over an unavailable report. Within either
		// class, the first Node by name supplies a stable, useful reason.
		if aggregate.Status == metav1.ConditionTrue ||
			(condition.Status == metav1.ConditionFalse && aggregate.Status != metav1.ConditionFalse) ||
			(condition.Status == aggregate.Status && node.Name < representative) {
			aggregate.Status, aggregate.Reason = condition.Status, condition.Reason
			representative = node.Name
		}
	}
	if cfg.DeletionTimestamp != nil {
		aggregate.Status, aggregate.Reason = metav1.ConditionFalse, "Deleting"
	} else if selectorErr != nil {
		aggregate.Status, aggregate.Reason = metav1.ConditionFalse, "InvalidNodeSelector"
	} else if status.DesiredNodes == 0 {
		aggregate.Status, aggregate.Reason = metav1.ConditionFalse, "NoMatchingNodes"
		if hasOverriddenNodes {
			aggregate.Reason = "ConfigurationNotSelected"
		}
	}
	if aggregate.Status == metav1.ConditionTrue {
		aggregate.Message = "Configuration has been realized on all selected Nodes"
	} else if aggregate.Reason == "SecondaryNetworkNotReady" {
		aggregate.Message = "Secondary network configuration is not ready; check secondaryNetwork conditions in the selected Nodes' AntreaAgentInfo resources"
	} else if aggregate.Reason == "UnsupportedNode" {
		aggregate.Message = "AntreaNodeConfig is not supported on Windows Nodes"
	}
	if previous := meta.FindStatusCondition(cfg.Status.Conditions, aggregate.Type); previous != nil {
		status.Conditions = append(status.Conditions, *previous)
	}
	meta.SetStatusCondition(&status.Conditions, aggregate)
	return status
}

func selectedNodeCondition(cfg *crdv1alpha1.AntreaNodeConfig, node *corev1.Node,
	info *crdv1beta1.AntreaAgentInfo, now time.Time) metav1.Condition {
	if isUnsupportedNode(node) {
		return metav1.Condition{Status: metav1.ConditionFalse, Reason: "UnsupportedNode"}
	}
	condition := metav1.Condition{Status: metav1.ConditionUnknown,
		Reason: "AgentUnavailable"}
	if info == nil || !heartbeatFresh(info, now) || nodeReadiness(node) != corev1.ConditionTrue {
		return condition
	}
	if info.NodeRef.UID != "" && info.NodeRef.UID != node.UID {
		return condition
	}
	report := info.AntreaNodeConfig
	if report == nil {
		condition.Reason = "ReportUnavailable"
		return condition
	}
	if info.NodeRef.UID != node.UID {
		return condition
	}
	condition.Reason = "ConfigurationUnavailable"
	ready := meta.FindStatusCondition(report.Conditions, "Ready")
	if ready == nil {
		return condition
	}
	if report.UID != cfg.UID || ready.ObservedGeneration <= 0 || ready.ObservedGeneration != cfg.Generation {
		condition.Reason = "GenerationNotObserved"
		return condition
	}
	condition.Status, condition.Reason = ready.Status, clampConditionReason(ready.Reason)
	return condition
}

func clampConditionReason(reason string) string {
	if len(reason) <= maxConditionReasonLength {
		return reason
	}
	end := maxConditionReasonLength
	for end > 0 && !utf8.RuneStart(reason[end]) {
		end--
	}
	return reason[:end]
}
