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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	coreinformers "k8s.io/client-go/informers/core/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	"antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	clientset "antrea.io/antrea/v2/pkg/client/clientset/versioned"
	externalnodeinformers "antrea.io/antrea/v2/pkg/client/informers/externalversions/crd/v1alpha1"
	externalnodelisters "antrea.io/antrea/v2/pkg/client/listers/crd/v1alpha1"
	controllerquerier "antrea.io/antrea/v2/pkg/controller/querier"
)

const (
	controllerName = "AntreaControllerMonitor"
	// How long to wait before retrying the processing of a Node/ExternalNode change.
	minRetryDelay = 5 * time.Second
	maxRetryDelay = 300 * time.Second
	// Default number of workers processing a Node/ExternalNode change.
	defaultWorkers        = 4
	agentInfoResourceKind = "AntreaAgentInfo"
)

var (
	keyFunc      = cache.DeletionHandlingMetaNamespaceKeyFunc
	splitKeyFunc = cache.SplitMetaNamespaceKey
)

type controllerMonitor struct {
	client       clientset.Interface
	nodeClient   coreclient.NodeInterface
	nodeInformer coreinformers.NodeInformer
	nodeLister   corelisters.NodeLister
	// nodeListerSynced is a function which returns true if the node shared informer has been synced at least once.
	nodeListerSynced cache.InformerSynced

	externalNodeInformer     externalnodeinformers.ExternalNodeInformer
	externalNodeLister       externalnodelisters.ExternalNodeLister
	externalNodeListerSynced cache.InformerSynced

	externalNodeEnabled bool

	nodeQueue         workqueue.TypedRateLimitingInterface[string]
	externalNodeQueue workqueue.TypedRateLimitingInterface[string]

	querier controllerquerier.ControllerQuerier
	// controllerCRD is the desired state of controller monitoring CRD which controllerMonitor expects.
	controllerCRD *v1beta1.AntreaControllerInfo
}

// NewControllerMonitor creates a new controller monitor.
func NewControllerMonitor(
	client clientset.Interface,
	nodeClient coreclient.NodeInterface,
	nodeInformer coreinformers.NodeInformer,
	externalNodeInformer externalnodeinformers.ExternalNodeInformer,
	querier controllerquerier.ControllerQuerier,
	externalNodeEnabled bool,
) *controllerMonitor {
	m := &controllerMonitor{
		client:           client,
		nodeClient:       nodeClient,
		nodeInformer:     nodeInformer,
		nodeLister:       nodeInformer.Lister(),
		nodeListerSynced: nodeInformer.Informer().HasSynced,
		nodeQueue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](minRetryDelay, maxRetryDelay),
			workqueue.TypedRateLimitingQueueConfig[string]{
				Name: "node",
			},
		),
		querier:             querier,
		controllerCRD:       nil,
		externalNodeEnabled: externalNodeEnabled,
	}
	nodeInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    m.enqueueNode,
		UpdateFunc: nil,
		DeleteFunc: m.enqueueNode,
	})
	// Register Informer and add handlers for ExternalNode events only if the feature is enabled.
	if externalNodeEnabled {
		m.externalNodeInformer = externalNodeInformer
		m.externalNodeLister = externalNodeInformer.Lister()
		m.externalNodeListerSynced = externalNodeInformer.Informer().HasSynced
		m.externalNodeQueue = workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](minRetryDelay, maxRetryDelay),
			workqueue.TypedRateLimitingQueueConfig[string]{
				Name: "externalNode",
			},
		)
		externalNodeInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    m.enqueueExternalNode,
			UpdateFunc: nil,
			DeleteFunc: m.enqueueExternalNode,
		})
	}

	return m
}

// Run creates AntreaControllerInfo CRD first after controller is running.
// Then updates AntreaControllerInfo CRD every 60 seconds if there is any change.
func (monitor *controllerMonitor) Run(stopCh <-chan struct{}) {
	klog.InfoS("Starting", "controllerName", controllerName)
	defer klog.InfoS("Shutting down", "controllerName", controllerName)

	cacheSyncs := []cache.InformerSynced{monitor.nodeListerSynced}
	// Only wait for externalNodeListerSynced when ExternalNode feature is enabled.
	if monitor.externalNodeEnabled {
		cacheSyncs = append(cacheSyncs, monitor.externalNodeListerSynced)
	}
	if !cache.WaitForNamedCacheSync(controllerName, stopCh, cacheSyncs...) {
		return
	}

	// Sync controller monitoring CRD every minute util stopCh is closed.
	go wait.Until(monitor.syncControllerCRD, time.Minute, stopCh)

	if !monitor.antreaAgentInfoAPIAvailable(stopCh) {
		klog.InfoS("The AntreaAgentInfo API is unavailable, will not run node workers")
		return
	}
	monitor.deleteStaleAgentCRDs()
	for i := 0; i < defaultWorkers; i++ {
		go wait.Until(monitor.nodeWorker, time.Second, stopCh)
		if monitor.externalNodeEnabled {
			go wait.Until(monitor.externalNodeWorker, time.Second, stopCh)
		}
	}

	<-stopCh
}

func (monitor *controllerMonitor) syncControllerCRD() {
	var err error
	if monitor.controllerCRD != nil {
		if monitor.controllerCRD, err = monitor.updateControllerCRD(true); err == nil {
			return
		}
		klog.ErrorS(err, "Failed to partially update controller monitoring CRD")
		monitor.controllerCRD = nil
	}

	monitor.controllerCRD, err = monitor.getControllerCRD(v1beta1.AntreaControllerInfoResourceName)

	if errors.IsNotFound(err) {
		monitor.controllerCRD, err = monitor.createControllerCRD(v1beta1.AntreaControllerInfoResourceName)
		if err != nil {
			klog.ErrorS(err, "Failed to create controller monitoring CRD")
			monitor.controllerCRD = nil
		}
		return
	}

	if err != nil {
		klog.ErrorS(err, "Failed to get controller monitoring CRD")
		monitor.controllerCRD = nil
		return
	}

	monitor.controllerCRD, err = monitor.updateControllerCRD(false)
	if err != nil {
		klog.ErrorS(err, "Failed to entirely update controller monitoring CRD")
		monitor.controllerCRD = nil
	}
}

// getControllerCRD is used to check the existence of controller monitoring CRD.
// So when the Pod restarts, it will update this monitoring CRD instead of creating a new one.
func (monitor *controllerMonitor) getControllerCRD(crdName string) (*v1beta1.AntreaControllerInfo, error) {
	return monitor.client.CrdV1beta1().AntreaControllerInfos().Get(context.TODO(), crdName, metav1.GetOptions{})
}

func (monitor *controllerMonitor) createControllerCRD(crdName string) (*v1beta1.AntreaControllerInfo, error) {
	controllerCRD := new(v1beta1.AntreaControllerInfo)
	controllerCRD.Name = crdName
	monitor.querier.GetControllerInfo(controllerCRD, false)
	klog.V(2).InfoS("Creating controller monitoring CRD", "name", klog.KObj(controllerCRD))
	return monitor.client.CrdV1beta1().AntreaControllerInfos().Create(context.TODO(), controllerCRD, metav1.CreateOptions{})
}

// updateControllerCRD updates the monitoring CRD.
func (monitor *controllerMonitor) updateControllerCRD(partial bool) (*v1beta1.AntreaControllerInfo, error) {
	monitor.querier.GetControllerInfo(monitor.controllerCRD, partial)
	klog.V(2).InfoS("Updating controller monitoring CRD", "name", klog.KObj(monitor.controllerCRD), "partial", partial)
	return monitor.client.CrdV1beta1().AntreaControllerInfos().Update(context.TODO(), monitor.controllerCRD, metav1.UpdateOptions{})
}

func (monitor *controllerMonitor) deleteStaleAgentCRDs() {
	crds, err := monitor.client.CrdV1beta1().AntreaAgentInfos().List(context.TODO(), metav1.ListOptions{
		ResourceVersion: "0",
	})
	if err != nil {
		klog.ErrorS(err, "Failed to list AntreaAgentInfo CRs")
		return
	}
	existingNames := sets.New[string]()
	for _, crd := range crds.Items {
		existingNames.Insert(crd.Name)
	}
	// Delete stale AntreaAgentInfo CRs based on existing Nodes and ExternalNodes.
	expectedNames := sets.New[string]()
	nodes, err := monitor.nodeLister.List(labels.Everything())
	if err != nil {
		klog.ErrorS(err, "Failed to list nodes")
		return
	}
	for _, node := range nodes {
		expectedNames.Insert(node.Name)
	}
	if monitor.externalNodeEnabled {
		externalNodes, err := monitor.externalNodeLister.List(labels.Everything())
		if err != nil {
			klog.ErrorS(err, "Failed to list ExternalNode CRDs")
			return
		}
		for _, en := range externalNodes {
			expectedNames.Insert(en.Name)
		}
	}
	staleSet := existingNames.Difference(expectedNames)
	for _, name := range sets.List(staleSet) {
		if _, err := monitor.deleteAgentCRD(name); err != nil {
			klog.ErrorS(err, "Failed to delete stale AntreaAgentInfo CR", "name", name)
			monitor.nodeQueue.AddRateLimited(name)
		}
	}
}

func (monitor *controllerMonitor) enqueueNode(obj interface{}) {
	node, isNode := obj.(*corev1.Node)
	if !isNode {
		deletedState, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			klog.Errorf("Received unexpected object: %v", obj)
			return
		}
		node, ok = deletedState.Obj.(*corev1.Node)
		if !ok {
			klog.Errorf("DeletedFinalStateUnknown contains non-Node object: %v", deletedState.Obj)
			return
		}
	}

	key, _ := keyFunc(node)
	monitor.nodeQueue.Add(key)
}

func (monitor *controllerMonitor) enqueueExternalNode(obj interface{}) {
	en, isExternalNode := obj.(*v1alpha1.ExternalNode)
	if !isExternalNode {
		deletedState, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			klog.Errorf("Received unexpected object: %v", obj)
			return
		}
		en, ok = deletedState.Obj.(*v1alpha1.ExternalNode)
		if !ok {
			klog.Errorf("DeletedFinalStateUnknown contains non-ExternalNode object: %v", deletedState.Obj)
			return
		}
	}
	key, _ := keyFunc(en)
	monitor.externalNodeQueue.Add(key)
}

func (n *controllerMonitor) nodeWorker() {
	for n.processNextNodeWorkItem() {
	}
}

func (n *controllerMonitor) externalNodeWorker() {
	for n.processNextExternalNodeWorkItem() {
	}
}

func (c *controllerMonitor) processNextNodeWorkItem() bool {
	key, quit := c.nodeQueue.Get()
	if quit {
		return false
	}
	defer c.nodeQueue.Done(key)

	if err := c.syncNode(key); err == nil {
		// If no error occurs we Forget this item so it does not get queued again until
		// another change happens.
		c.nodeQueue.Forget(key)
	} else {
		// Put the item back on the workqueue to handle any transient errors.
		c.nodeQueue.AddRateLimited(key)
		klog.ErrorS(err, "Error syncing Node", "Node", key)
	}
	return true
}

func (c *controllerMonitor) processNextExternalNodeWorkItem() bool {
	key, quit := c.externalNodeQueue.Get()
	if quit {
		return false
	}
	defer c.externalNodeQueue.Done(key)

	if err := c.syncExternalNode(key); err == nil {
		// If no error occurs we Forget this item so it does not get queued again until
		// another change happens.
		c.externalNodeQueue.Forget(key)
	} else {
		// Put the item back on the workqueue to handle any transient errors.
		c.externalNodeQueue.AddRateLimited(key)
		klog.ErrorS(err, "Error syncing ExternalNode", "ExternalNode", key)
	}
	return true
}

func (c *controllerMonitor) syncNode(key string) error {
	_, name, err := splitKeyFunc(key)
	if err != nil {
		// This err should not occur.
		return err
	}
	_, err = c.nodeLister.Get(name)
	if err == nil {
		return c.createAgentCRD(name)
	}
	if !errors.IsNotFound(err) {
		return err
	}
	deleted, err := c.deleteAgentCRD(name)
	if err != nil {
		return err
	}
	if deleted {
		return c.requeueSurvivingOwners(name)
	}
	return nil
}

// requeueSurvivingOwners enqueues any existing Node or ExternalNode sharing name after an
// AntreaAgentInfo CR is deleted, in case its worker previously saw the stale CR and skipped
// creation.
func (c *controllerMonitor) requeueSurvivingOwners(name string) error {
	if _, err := c.nodeLister.Get(name); err == nil {
		c.nodeQueue.Add(name)
	} else if !errors.IsNotFound(err) {
		return err
	}
	externalNodes, err := c.externalNodesForName(name)
	if err != nil {
		return err
	}
	for _, node := range externalNodes {
		c.enqueueExternalNode(node)
	}
	return nil
}

func (c *controllerMonitor) externalNodesForName(name string) ([]*v1alpha1.ExternalNode, error) {
	if !c.externalNodeEnabled {
		return nil, nil
	}
	externalNodes, err := c.externalNodeLister.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	var matching []*v1alpha1.ExternalNode
	for _, node := range externalNodes {
		if node.Name == name {
			matching = append(matching, node)
		}
	}
	return matching, nil
}

func (c *controllerMonitor) syncExternalNode(key string) error {
	namespace, name, err := splitKeyFunc(key)
	if err != nil {
		// This err should not occur.
		return err
	}
	_, err = c.externalNodeLister.ExternalNodes(namespace).Get(name)
	if err != nil {
		if errors.IsNotFound(err) {
			deleted, err := c.deleteAgentCRD(name)
			if err != nil {
				return err
			}
			if deleted {
				return c.requeueSurvivingOwners(name)
			}
			return nil
		}
		return err
	}
	return c.createAgentCRD(name)
}

func (monitor *controllerMonitor) createAgentCRD(name string) error {
	klog.InfoS("Creating AntreaAgentInfo CR", "name", name)
	agentCRD := new(v1beta1.AntreaAgentInfo)
	agentCRD.Name = name
	_, err := monitor.client.CrdV1beta1().AntreaAgentInfos().Create(context.TODO(), agentCRD, metav1.CreateOptions{})
	if err != nil {
		if errors.IsAlreadyExists(err) {
			klog.InfoS("Skipping creating AntreaAgentInfo CR as it already exists", "name", name)
		} else {
			return err
		}
	}
	return nil
}

func (monitor *controllerMonitor) deleteAgentCRD(name string) (bool, error) {
	// Read the report first so the owner check and the deletion refer to the same version.
	agentCRD, err := monitor.client.CrdV1beta1().AntreaAgentInfos().Get(context.TODO(), name, metav1.GetOptions{})
	if errors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if exists, err := monitor.agentInfoOwnerExists(agentCRD); err != nil {
		return false, err
	} else if exists {
		klog.V(2).InfoS("Skipping deleting AntreaAgentInfo CR as its owner still exists", "name", name)
		return false, nil
	}
	// Delete only the version checked above. A concurrent update or recreation must trigger a retry.
	options := metav1.DeleteOptions{Preconditions: &metav1.Preconditions{
		UID:             &agentCRD.UID,
		ResourceVersion: &agentCRD.ResourceVersion,
	}}
	klog.InfoS("Deleting AntreaAgentInfo CR", "name", name)
	err = monitor.client.CrdV1beta1().AntreaAgentInfos().Delete(context.TODO(), name, options)
	if err != nil {
		if errors.IsNotFound(err) {
			klog.InfoS("Skipping deleting AntreaAgentInfo CR as it is not found", "name", name)
			return true, nil
		}
		return false, err
	}
	return true, nil
}

func (monitor *controllerMonitor) agentInfoOwnerExists(info *v1beta1.AntreaAgentInfo) (bool, error) {
	// Older Agents (and ExternalNode Agents prior to setting Kind "ExternalNode") report
	// NodeRef.Kind "Node" with empty Namespace and UID, and newly created CRs have an empty
	// NodeRef. When NodeRef identifies a specific Kubernetes Node (with UID) or ExternalNode,
	// check only that owner.
	ref := info.NodeRef
	if ref.Kind == "Node" && ref.UID != "" {
		node, err := monitor.nodeClient.Get(context.TODO(), info.Name, metav1.GetOptions{})
		if errors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return node.UID == ref.UID, nil
	}
	if ref.Kind == "ExternalNode" {
		if !monitor.externalNodeEnabled {
			return false, nil
		}
		en, err := monitor.client.CrdV1alpha1().ExternalNodes(ref.Namespace).Get(
			context.TODO(), info.Name, metav1.GetOptions{},
		)
		if errors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return en.UID == ref.UID, nil
	}
	// Without a complete owner reference (uninitialized CRs or legacy reports with empty
	// UID), preserve the CR while any same-name ExternalNode or Kubernetes Node exists.
	// Check the local ExternalNode informer cache first to avoid an unnecessary apiserver
	// call to get the Node.
	if monitor.externalNodeEnabled {
		externalNodes, err := monitor.externalNodesForName(info.Name)
		if err != nil {
			return false, err
		}
		if len(externalNodes) > 0 {
			return true, nil
		}
	}
	_, err := monitor.nodeClient.Get(context.TODO(), info.Name, metav1.GetOptions{})
	if errors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (monitor *controllerMonitor) antreaAgentInfoAPIAvailable(stopCh <-chan struct{}) bool {
	groupVersion := v1beta1.SchemeGroupVersion.String()
	checkFunc := func() (done bool, err error) {
		resources, err := monitor.client.Discovery().ServerResourcesForGroupVersion(groupVersion)
		if err != nil {
			if !errors.IsNotFound(err) {
				return false, err
			}
			klog.InfoS("No server resources found for GroupVersion", "groupVersion", groupVersion)
			return false, nil
		}
		for _, resource := range resources.APIResources {
			if resource.Kind == agentInfoResourceKind {
				return true, nil
			}
		}
		return false, nil
	}

	found := false
	if err := wait.PollUntilContextCancel(wait.ContextForChannel(stopCh), time.Second*10, true, func(ctx context.Context) (done bool, err error) {
		var checkErr error
		found, checkErr = checkFunc()
		if checkErr != nil {
			klog.ErrorS(err, "Error getting server resources for GroupVersion, will retry after 10s", "groupVersion", groupVersion)
			return false, nil
		}
		return true, nil
	}); err != nil {
		klog.ErrorS(err, "Failed to get server resources for GroupVersion", "groupVersion", groupVersion)
		found = false
	}
	return found
}
