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

package e2esecondary

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"

	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	crdv1alpha1client "antrea.io/antrea/v2/pkg/client/clientset/versioned/typed/crd/v1alpha1"
	antreae2e "antrea.io/antrea/v2/test/e2e"
)

var webhookRetryBackoff = wait.Backoff{
	Steps:    5,
	Duration: 2 * time.Second,
	Factor:   1.5,
}

func isTransientWebhookError(err error) bool {
	return errors.IsInternalError(err) && strings.Contains(err.Error(), "failed calling webhook")
}

func createAntreaNodeConfig(
	ctx context.Context,
	client crdv1alpha1client.AntreaNodeConfigInterface,
	cfg *crdv1alpha1.AntreaNodeConfig,
) (*crdv1alpha1.AntreaNodeConfig, error) {
	var created *crdv1alpha1.AntreaNodeConfig
	err := retry.OnError(webhookRetryBackoff, isTransientWebhookError, func() error {
		var createErr error
		created, createErr = client.Create(ctx, cfg.DeepCopy(), metav1.CreateOptions{})
		return createErr
	})
	return created, err
}

// TestAntreaNodeConfigStatus verifies realization, generation changes, failures,
// draining with a retained empty ANC, selector migration, and asynchronous deletion.
// The runner enables SecondaryNetwork and leaves the static bridge list empty.
func TestAntreaNodeConfigStatus(t *testing.T) {
	require.GreaterOrEqual(t, antreae2e.NodeCount(), 2)
	e2eData, err := antreae2e.SetupTest(t)
	require.NoError(t, err)
	defer antreae2e.TeardownTest(t, e2eData)
	ctx := context.Background()
	client := e2eData.CRDClient.CrdV1alpha1().AntreaNodeConfigs()
	k8sClient, err := kubernetes.NewForConfig(e2eData.KubeConfig)
	require.NoError(t, err)
	const name, bridge = "status-test", "br-status"
	nodeName := antreae2e.NodeName(0)
	otherNode := antreae2e.NodeName(1)
	cfg := &crdv1alpha1.AntreaNodeConfig{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: crdv1alpha1.AntreaNodeConfigSpec{
			NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/hostname": nodeName}},
			SecondaryNetwork: &crdv1alpha1.SecondaryNetworkConfig{
				OVSBridges: []crdv1alpha1.OVSBridgeConfig{{BridgeName: bridge}},
			},
		},
	}
	cfg, err = createAntreaNodeConfig(ctx, client, cfg)
	require.NoError(t, err)
	defer func() {
		if err := client.Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !errors.IsNotFound(err) {
			t.Errorf("Delete test ANC: %v", err)
		}
	}()
	data := &testData{e2eTestData: e2eData, networkType: networkTypeVLAN}
	waitStatus := func(t *testing.T, generation int64, status metav1.ConditionStatus, reason string) *crdv1alpha1.AntreaNodeConfig {
		t.Helper()
		var current *crdv1alpha1.AntreaNodeConfig
		err := wait.PollUntilContextTimeout(ctx, time.Second, 90*time.Second, true, func(ctx context.Context) (bool, error) {
			var err error
			current, err = client.Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			ready := meta.FindStatusCondition(current.Status.Conditions, "Ready")
			return ready != nil &&
				current.Status.ObservedGeneration == generation &&
				ready.ObservedGeneration == generation &&
				ready.Status == status &&
				(reason == "" || ready.Reason == reason), nil
		})
		require.NoError(t, err,
			"Waiting for ANC generation %d Ready=%s reason=%s; last object: %+v",
			generation, status, reason, current)
		return current
	}
	update := func(t *testing.T, change func(*crdv1alpha1.AntreaNodeConfig)) *crdv1alpha1.AntreaNodeConfig {
		t.Helper()
		var updated *crdv1alpha1.AntreaNodeConfig
		err := retry.OnError(webhookRetryBackoff, func(err error) bool {
			return errors.IsConflict(err) || isTransientWebhookError(err)
		}, func() error {
			current, err := client.Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			change(current)
			updated, err = client.Update(ctx, current, metav1.UpdateOptions{})
			return err
		})
		require.NoError(t, err)
		return updated
	}
	verifyReport := func(t *testing.T, node string, current *crdv1alpha1.AntreaNodeConfig) {
		t.Helper()
		info, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, node, metav1.GetOptions{})
		require.NoError(t, err)
		require.NotNil(t, info.SecondaryNetwork)
		require.NotNil(t, info.AntreaNodeConfig)
		ready := meta.FindStatusCondition(info.SecondaryNetwork.Conditions, "Ready")
		require.NotNil(t, ready)
		assert.Equal(t, current.UID, info.AntreaNodeConfig.UID)
		assert.Equal(t, current.Generation, ready.ObservedGeneration)
		assert.Equal(t, metav1.ConditionTrue, ready.Status)
		currentNode, err := k8sClient.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, currentNode.UID, info.NodeRef.UID)
	}
	waitBridgeAbsent := func(t *testing.T, node string) {
		t.Helper()
		require.Eventually(t, func() bool {
			stdout, _, err := e2eData.RunCommandFromAntreaPodOnNode(node, []string{"ovs-vsctl", "list-br"})
			if err != nil {
				return false
			}
			for _, br := range strings.Fields(stdout) {
				if br == bridge {
					return false
				}
			}
			return true
		}, 30*time.Second, time.Second, "Bridge %s must be absent on Node %s", bridge, node)
	}
	cfg = waitStatus(t, cfg.Generation, metav1.ConditionTrue, "Reconciled")
	assert.Equal(t, int32(1), cfg.Status.DesiredNodes)
	assert.Equal(t, int32(1), cfg.Status.RealizedNodes)
	assert.Empty(t, cfg.Finalizers)
	verifyReport(t, nodeName, cfg)
	require.NoError(t, data.waitForOVSBridge(nodeName, bridge))

	if !t.Run("AgentRestart", func(t *testing.T) {
		before, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, nodeName, metav1.GetOptions{})
		require.NoError(t, err)
		require.NoError(t, e2eData.RestartAntreaAgentPods(60*time.Second))
		require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 60*time.Second, true, func(ctx context.Context) (bool, error) {
			info, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, nodeName, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			if info.SecondaryNetwork == nil || info.AntreaNodeConfig == nil {
				return false, nil
			}
			ready := meta.FindStatusCondition(info.SecondaryNetwork.Conditions, "Ready")
			return info.PodRef.Name != before.PodRef.Name && info.AntreaNodeConfig.UID == cfg.UID &&
				ready != nil && ready.ObservedGeneration == cfg.Generation && ready.Status == metav1.ConditionTrue, nil
		}))
		cfg = waitStatus(t, cfg.Generation, metav1.ConditionTrue, "Reconciled")
		verifyReport(t, nodeName, cfg)
	}) {
		return
	}

	if !t.Run("MissingBridge", func(t *testing.T) {
		info, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, nodeName, metav1.GetOptions{})
		require.NoError(t, err)
		pods := k8sClient.CoreV1().Pods(info.PodRef.Namespace)
		getAgentPod := func() (*corev1.Pod, corev1.ContainerStatus) {
			t.Helper()
			pod, err := pods.Get(ctx, info.PodRef.Name, metav1.GetOptions{})
			require.NoError(t, err)
			for _, status := range pod.Status.ContainerStatuses {
				if status.Name == "antrea-agent" {
					return pod, status
				}
			}
			t.Fatalf("Pod %s has no antrea-agent container status", pod.Name)
			return nil, corev1.ContainerStatus{}
		}
		bridgeUUID := func() string {
			t.Helper()
			stdout, _, err := e2eData.RunCommandFromAntreaPodOnNode(nodeName, []string{"ovs-vsctl", "get", "Bridge", bridge, "_uuid"})
			require.NoError(t, err)
			uuid := strings.TrimSpace(stdout)
			require.NotEmpty(t, uuid)
			return uuid
		}
		beforePod, beforeContainer := getAgentPod()
		require.NotEmpty(t, beforeContainer.ContainerID)
		beforeBridgeUUID := bridgeUUID()

		_, _, err = e2eData.RunCommandFromAntreaPodOnNode(nodeName, []string{"ovs-vsctl", "del-br", bridge})
		require.NoError(t, err)
		cfg = update(t, func(current *crdv1alpha1.AntreaNodeConfig) {
			current.Spec.NodeSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{
				Key: "kubernetes.io/hostname", Operator: metav1.LabelSelectorOpExists,
			}}
		})
		cfg = waitStatus(t, cfg.Generation, metav1.ConditionTrue, "Reconciled")
		require.NoError(t, data.waitForOVSBridge(nodeName, bridge))
		verifyReport(t, nodeName, cfg)
		assert.NotEqual(t, beforeBridgeUUID, bridgeUUID(), "the bridge must be recreated")
		afterPod, afterContainer := getAgentPod()
		assert.Equal(t, beforePod.UID, afterPod.UID)
		assert.Equal(t, beforeContainer.ContainerID, afterContainer.ContainerID)
		assert.Equal(t, beforeContainer.RestartCount, afterContainer.RestartCount)
	}) {
		return
	}

	if !t.Run("FailureAndRecovery", func(t *testing.T) {
		cfg = update(t, func(current *crdv1alpha1.AntreaNodeConfig) {
			current.Spec.SecondaryNetwork.OVSBridges[0].PhysicalInterfaces = []crdv1alpha1.OVSPhysicalInterfaceConfig{
				{Name: "missing-status"},
			}
		})
		failed := waitStatus(t, cfg.Generation, metav1.ConditionFalse, "SecondaryNetworkNotReady")
		assert.Zero(t, failed.Status.RealizedNodes)
		cfg = update(t, func(current *crdv1alpha1.AntreaNodeConfig) {
			current.Spec.SecondaryNetwork.OVSBridges[0].PhysicalInterfaces = nil
		})
		cfg = waitStatus(t, cfg.Generation, metav1.ConditionTrue, "Reconciled")
	}) {
		return
	}

	if !t.Run("RemoveSecondaryNetworkWhileInUse", func(t *testing.T) {
		pod := &testPodInfo{podName: "status-drain", nodeName: nodeName, interfaceNetworks: map[string]string{"eth1": "vlan-net1"}}
		data.pods = []*testPodInfo{pod}
		require.NoError(t, data.createPods(t, e2eData.GetTestNamespace()))
		require.NoError(t, data.verifySecondaryInterfaces(t, ipFamilyIPv4), "Wait for a secondary interface before requesting cleanup")
		uid := cfg.UID
		cfg = update(t, func(current *crdv1alpha1.AntreaNodeConfig) { current.Spec.SecondaryNetwork = nil })
		blocked := waitStatus(t, cfg.Generation, metav1.ConditionFalse, "SecondaryNetworkNotReady")
		assert.Equal(t, uid, blocked.UID)
		assert.Nil(t, blocked.Spec.SecondaryNetwork)
		assert.Equal(t, int32(1), blocked.Status.DesiredNodes)
		assert.Zero(t, blocked.Status.RealizedNodes)
		require.NoError(t, data.waitForOVSBridge(nodeName, bridge), "In-use bridge must remain while draining")
		beforeRestart, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, nodeName, metav1.GetOptions{})
		require.NoError(t, err)
		require.NotNil(t, beforeRestart.SecondaryNetwork)
		require.NoError(t, e2eData.RestartAntreaAgentPods(60*time.Second))
		require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 60*time.Second, true, func(ctx context.Context) (bool, error) {
			info, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, nodeName, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			if info.SecondaryNetwork == nil || info.AntreaNodeConfig == nil {
				return false, nil
			}
			report := info.SecondaryNetwork
			ready := meta.FindStatusCondition(report.Conditions, "Ready")
			return info.PodRef.Name != beforeRestart.PodRef.Name &&
				info.AntreaNodeConfig.UID == uid && ready != nil && ready.ObservedGeneration == cfg.Generation &&
				ready.Status == metav1.ConditionFalse && ready.Reason == "BridgeInUse", nil
		}))
		blocked = waitStatus(t, cfg.Generation, metav1.ConditionFalse, "SecondaryNetworkNotReady")
		assert.Equal(t, uid, blocked.UID)
		info, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, nodeName, metav1.GetOptions{})
		require.NoError(t, err)
		require.NotNil(t, info.SecondaryNetwork)
		require.NotNil(t, info.AntreaNodeConfig)
		assert.Equal(t, uid, info.AntreaNodeConfig.UID)
		ready := meta.FindStatusCondition(info.SecondaryNetwork.Conditions, "Ready")
		require.NotNil(t, ready)
		assert.Equal(t, cfg.Generation, ready.ObservedGeneration)
		assert.Equal(t, bridge, info.SecondaryNetwork.CurrentBridge)
		assert.Empty(t, info.SecondaryNetwork.DesiredBridge)
		require.NoError(t, e2eData.DeletePod(e2eData.GetTestNamespace(), pod.podName))
		cfg = waitStatus(t, cfg.Generation, metav1.ConditionTrue, "Reconciled")
		waitBridgeAbsent(t, nodeName)
		verifyReport(t, nodeName, cfg)
	}) {
		return
	}

	if !t.Run("SelectorMigration", func(t *testing.T) {
		cfg = update(t, func(current *crdv1alpha1.AntreaNodeConfig) {
			current.Spec.SecondaryNetwork = &crdv1alpha1.SecondaryNetworkConfig{
				OVSBridges: []crdv1alpha1.OVSBridgeConfig{{BridgeName: bridge}},
			}
		})
		cfg = waitStatus(t, cfg.Generation, metav1.ConditionTrue, "Reconciled")
		cfg = update(t, func(current *crdv1alpha1.AntreaNodeConfig) {
			current.Spec.NodeSelector.MatchLabels["kubernetes.io/hostname"] = otherNode
		})
		cfg = waitStatus(t, cfg.Generation, metav1.ConditionTrue, "Reconciled")
		assert.Equal(t, int32(1), cfg.Status.DesiredNodes)
		assert.Equal(t, int32(1), cfg.Status.RealizedNodes)
		waitBridgeAbsent(t, nodeName)
		require.NoError(t, data.waitForOVSBridge(otherNode, bridge))
		verifyReport(t, otherNode, cfg)
	}) {
		return
	}

	if !t.Run("DeleteWhileInUse", func(t *testing.T) {
		pod := &testPodInfo{podName: "status-delete", nodeName: otherNode, interfaceNetworks: map[string]string{"eth1": "vlan-net1"}}
		data.pods = []*testPodInfo{pod}
		require.NoError(t, data.createPods(t, e2eData.GetTestNamespace()))
		require.NoError(t, data.verifySecondaryInterfaces(t, ipFamilyIPv4), "Wait for a secondary interface before requesting cleanup")
		require.NoError(t, client.Delete(ctx, name, metav1.DeleteOptions{}))
		require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 30*time.Second, true, func(ctx context.Context) (bool, error) {
			_, err := client.Get(ctx, name, metav1.GetOptions{})
			if errors.IsNotFound(err) {
				return true, nil
			}
			return false, err
		}))
		require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 30*time.Second, true, func(ctx context.Context) (bool, error) {
			info, err := e2eData.CRDClient.CrdV1beta1().AntreaAgentInfos().Get(ctx, otherNode, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			if info.SecondaryNetwork == nil {
				return false, nil
			}
			report := info.SecondaryNetwork
			ready := meta.FindStatusCondition(report.Conditions, "Ready")
			return info.AntreaNodeConfig == nil &&
				ready != nil &&
				ready.Status == metav1.ConditionFalse &&
				ready.Reason == "BridgeInUse", nil
		}))
		require.NoError(t, data.waitForOVSBridge(otherNode, bridge))
		require.NoError(t, e2eData.DeletePod(e2eData.GetTestNamespace(), pod.podName))
		waitBridgeAbsent(t, otherNode)
	}) {
		return
	}
}

// TestAntreaNodeConfigStaticOverride verifies that a rendered ANC is not reported
// ready when the Agent's static secondary bridge configuration takes precedence.
func TestAntreaNodeConfigStaticOverride(t *testing.T) {
	data, err := antreae2e.SetupTest(t)
	require.NoError(t, err)
	defer antreae2e.TeardownTest(t, data)
	const name = "secondary-network-node-pool-all-linux"
	ctx := context.Background()
	require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 90*time.Second, true, func(ctx context.Context) (bool, error) {
		cfg, err := data.CRDClient.CrdV1alpha1().AntreaNodeConfigs().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		ready := meta.FindStatusCondition(cfg.Status.Conditions, "Ready")
		if ready == nil || ready.ObservedGeneration != cfg.Generation || ready.Status != metav1.ConditionFalse ||
			ready.Reason != "OverriddenByStaticConfig" || cfg.Status.RealizedNodes != 0 {
			return false, nil
		}
		infos, err := data.CRDClient.CrdV1beta1().AntreaAgentInfos().List(ctx, metav1.ListOptions{})
		if err != nil {
			return false, err
		}
		for _, info := range infos.Items {
			feature := info.SecondaryNetwork
			if feature == nil || feature.ConfigSource != crdv1beta1.SecondaryNetworkConfigSourceAgentConfig {
				continue
			}
			featureReady := meta.FindStatusCondition(feature.Conditions, "Ready")
			if featureReady != nil && featureReady.Status == metav1.ConditionTrue &&
				featureReady.ObservedGeneration == 0 {
				return true, nil
			}
		}
		return false, nil
	}))
}

// TestAntreaNodeConfigDisabledStatus verifies that disabled Agents report their
// capability explicitly and an ANC which was never applied can be deleted.
// The runner disables SecondaryNetwork while keeping AntreaNodeConfig enabled.
func TestAntreaNodeConfigDisabledStatus(t *testing.T) {
	data, err := antreae2e.SetupTest(t)
	require.NoError(t, err)
	defer antreae2e.TeardownTest(t, data)
	ctx := context.Background()
	client := data.CRDClient.CrdV1alpha1().AntreaNodeConfigs()
	cfg, err := createAntreaNodeConfig(ctx, client, &crdv1alpha1.AntreaNodeConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "status-disabled"},
		Spec: crdv1alpha1.AntreaNodeConfigSpec{
			NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/os": "linux"}},
			SecondaryNetwork: &crdv1alpha1.SecondaryNetworkConfig{
				OVSBridges: []crdv1alpha1.OVSBridgeConfig{{BridgeName: "br-disabled"}},
			},
		},
	})
	require.NoError(t, err)
	defer func() {
		if err := client.Delete(ctx, cfg.Name, metav1.DeleteOptions{}); err != nil && !errors.IsNotFound(err) {
			t.Errorf("Delete disabled ANC: %v", err)
		}
	}()
	require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 60*time.Second, true, func(ctx context.Context) (bool, error) {
		current, err := client.Get(ctx, cfg.Name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		ready := meta.FindStatusCondition(current.Status.Conditions, "Ready")
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "SecondaryNetworkDisabled" ||
			ready.ObservedGeneration != current.Generation || current.Status.ObservedGeneration != current.Generation ||
			current.Status.DesiredNodes == 0 || current.Status.RealizedNodes != 0 || len(current.Finalizers) != 0 {
			return false, nil
		}
		infos, err := data.CRDClient.CrdV1beta1().AntreaAgentInfos().List(ctx, metav1.ListOptions{})
		if err != nil {
			return false, err
		}
		var disabledNodes int32
		for _, info := range infos.Items {
			common := info.AntreaNodeConfig
			if common == nil || common.Name != current.Name || common.UID != current.UID {
				continue
			}
			commonReady := meta.FindStatusCondition(common.Conditions, "Ready")
			if commonReady == nil ||
				commonReady.Status != metav1.ConditionFalse ||
				commonReady.Reason != "SecondaryNetworkDisabled" ||
				commonReady.ObservedGeneration != current.Generation ||
				commonReady.Message != "" ||
				info.SecondaryNetwork != nil {
				return false, nil
			}
			disabledNodes++
		}
		return disabledNodes == current.Status.DesiredNodes, nil
	}))
	require.NoError(t, client.Delete(ctx, cfg.Name, metav1.DeleteOptions{}))
	require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := client.Get(ctx, cfg.Name, metav1.GetOptions{})
		if errors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}))
}
