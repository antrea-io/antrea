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

// Package antreanodeconfig provides shared AntreaNodeConfig selection logic.
package antreanodeconfig

import (
	"cmp"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"

	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
)

// SelectConfig returns the oldest non-terminating configuration matching the Node,
// using the name to break ties. It returns nil when no configuration matches.
func SelectConfig(node *corev1.Node, configs []*crdv1alpha1.AntreaNodeConfig) *crdv1alpha1.AntreaNodeConfig {
	nodeLabels := labels.Set(node.Labels)
	var selected *crdv1alpha1.AntreaNodeConfig
	for _, cfg := range configs {
		if cfg == nil || cfg.DeletionTimestamp != nil {
			continue
		}
		if selected != nil && compareConfigs(cfg, selected) >= 0 {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&cfg.Spec.NodeSelector)
		if err != nil {
			klog.V(2).InfoS("Skipping AntreaNodeConfig with invalid nodeSelector", "config", cfg.Name, "err", err)
			continue
		}
		if sel.Matches(nodeLabels) {
			selected = cfg
		}
	}
	return selected
}

func selectConfig(node *corev1.Node, parsed []parsedConfig) *crdv1alpha1.AntreaNodeConfig {
	nodeLabels := labels.Set(node.Labels)
	for _, cfg := range parsed {
		if cfg.selector.Matches(nodeLabels) {
			return cfg.config
		}
	}
	return nil
}

// SelectConfigs returns the effective configuration for each Node UID.
// Selectors are parsed and configurations sorted once for the whole batch. Nodes
// without a matching configuration have a nil entry in the returned map.
func SelectConfigs(nodes []*corev1.Node, configs []*crdv1alpha1.AntreaNodeConfig) map[types.UID]*crdv1alpha1.AntreaNodeConfig {
	parsed := parseConfigs(configs)
	selected := make(map[types.UID]*crdv1alpha1.AntreaNodeConfig, len(nodes))
	for _, node := range nodes {
		selected[node.UID] = selectConfig(node, parsed)
	}
	return selected
}

type parsedConfig struct {
	config   *crdv1alpha1.AntreaNodeConfig
	selector labels.Selector
}

func parseConfigs(configs []*crdv1alpha1.AntreaNodeConfig) []parsedConfig {
	var parsed []parsedConfig
	for _, cfg := range configs {
		if cfg == nil || cfg.DeletionTimestamp != nil {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&cfg.Spec.NodeSelector)
		if err != nil {
			klog.V(2).InfoS("Skipping AntreaNodeConfig with invalid nodeSelector", "config", cfg.Name, "err", err)
			continue
		}
		parsed = append(parsed, parsedConfig{config: cfg, selector: sel})
	}
	slices.SortFunc(parsed, func(first, second parsedConfig) int {
		return compareConfigs(first.config, second.config)
	})
	return parsed
}

func compareConfigs(a, b *crdv1alpha1.AntreaNodeConfig) int {
	if a.CreationTimestamp.Before(&b.CreationTimestamp) {
		return -1
	}
	if b.CreationTimestamp.Before(&a.CreationTimestamp) {
		return 1
	}
	return cmp.Compare(a.Name, b.Name)
}
